// SPDX-License-Identifier: AGPL-3.0-only

package bisat

import (
	"context"
	crand "crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/confund0/siproxygo-lib/internal/xmpp"
	"github.com/confund0/siproxygo-lib/internal/xmpp/stanza"
	"github.com/confund0/siproxygo-lib/internal/xmpp/stream"
)

const maxRetryDelay = 5 * time.Minute

const shortSession = 60 * time.Second

type retryRun struct {
	ctx    context.Context
	cancel context.CancelFunc
	wake   chan struct{}
	n      int
	addr   string
	loc    string
}

const maxRedirects = 5

func retryDelay(n int) time.Duration {
	if n == 0 {
		return rand.N(time.Second + 1)
	}
	d := maxRetryDelay
	if n < 9 {
		d = min(d, time.Second<<n)
	}
	return d/2 + rand.N(d/2+1)
}

type tls13Cache struct {
	tls.ClientSessionCache
	log *slog.Logger
}

func (c tls13Cache) Put(key string, cs *tls.ClientSessionState) {
	if cs != nil {
		v, ok := sessionVersion(cs)
		if !ok || v != tls.VersionTLS13 {
			c.log.Debug("TLS session not cached", "event", "tls_session_skip", "version", tls.VersionName(v))
			return
		}
	}
	c.ClientSessionCache.Put(key, cs)
}

func sessionVersion(cs *tls.ClientSessionState) (uint16, bool) {
	_, st, err := cs.ResumptionState()
	if err != nil || st == nil {
		return 0, false
	}
	b, err := st.Bytes()
	if err != nil || len(b) < 2 {
		return 0, false
	}
	return binary.BigEndian.Uint16(b), true
}

func (c *Client) startRetry() {
	ctx, cancel := context.WithCancel(context.Background())
	n, life := 0, time.Since(c.upAt)
	if life < c.shortSession {
		n = c.upN + 1
		c.log.Debug("short session, backoff kept", "event", "retry_carry", "n", n, "lifetime", life)
	} else {
		c.log.Debug("backoff reset", "event", "retry_reset", "lifetime", life)
	}
	rt := &retryRun{ctx: ctx, cancel: cancel, wake: make(chan struct{}, 1), n: n, loc: c.smLocation()}
	c.retry = rt
	go c.reconnect(rt)
}

func (c *Client) stopRetry(reason string) {
	if c.retry == nil {
		return
	}
	c.retry.cancel()
	c.retry = nil
	c.log.Debug("retry loop stopped", "event", "retry_stop", "reason", reason)
}

func (c *Client) reconnect(rt *retryRun) {
	defer func() {
		if r := recover(); r != nil {
			err := fmt.Errorf("bisat: panic in reconnect: %v", r)
			c.log.Debug("panic recovered", "event", "panic", "err", err)
			c.mu.Lock()
			live := c.retry == rt
			c.mu.Unlock()
			if live {
				c.end(StateFailed, err)
			}
		}
	}()
	for {
		c.mu.Lock()
		if c.retry != rt {
			c.mu.Unlock()
			return
		}
		n, down, delay := rt.n, c.netDown, c.retryDelay
		c.mu.Unlock()
		var timer <-chan time.Time
		if down {
			c.log.Debug("network down, no attempt", "event", "retry_wait", "n", n, "network_up", false)
		} else {
			d := delay(n)
			c.log.Debug("retry wait", "event", "retry_wait", "n", n, "delay", d)
			timer = time.After(d)
		}
		select {
		case <-rt.ctx.Done():
			return
		case <-rt.wake:
		case <-timer:
		}
		c.attempt(rt)
	}
}

func (c *Client) attempt(rt *retryRun) {
	c.mu.Lock()
	if c.retry != rt || c.netDown {
		c.mu.Unlock()
		return
	}
	ctx, cancel := context.WithCancel(rt.ctx)
	defer cancel()
	run := &connectRun{cancel: cancel, addr: rt.addr, location: rt.loc}
	rt.addr, rt.loc = "", ""
	c.run = run
	c.log.Debug("retry attempt", "event", "retry_start", "n", rt.n)
	c.setState(StateConnecting, nil)
	c.mu.Unlock()
	c.connect(ctx, run)
}

func (c *Client) NetworkChanged(up bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.log.Debug("network changed", "event", "network", "up", up)
	c.netDown = !up
	if !up {
		return
	}
	if c.retry != nil {
		c.retry.n = 0
		wake(c.retry.wake)
	}
	if c.sess != nil {
		wake(c.sessWake)
	}
}

func wake(ch chan struct{}) {
	select {
	case ch <- struct{}{}:
	default:
	}
}

type tlsDone struct{ error }

func (e tlsDone) Unwrap() error { return e.error }

func (c *Client) openTargets(ctx context.Context, addr, location string) (*xmpp.Session, error) {
	n := 0
	if addr != "" {
		n = 1
	}
	rebound := false
	for {
		c.mu.Lock()
		t := target{addr: addr, local: c.local}
		c.mu.Unlock()

		loc := n == 0 && location != ""
		if loc {
			t.addr, location = location, ""
			c.log.Debug("sm location dialed", "event", "sm_location", "dialed", t.addr)
		}
		sess, err := c.openFn(c.traceCtx(ctx), t)
		if err == nil || ctx.Err() != nil {
			return sess, err
		}
		if loc && !errors.Is(err, ErrAuth) {

			c.log.Debug("sm location failed", "event", "sm_location_failed", "err", err)
			continue
		}

		td, verified := err.(tlsDone)
		if verified {
			err = td.error
		}
		if addr = c.redirect(err, verified, n); addr != "" {
			n++
			continue
		}
		var se stanza.Error
		if !rebound && errors.As(err, &se) && se.Condition == stanza.Conflict {

			rebound = true
			c.mu.Lock()
			c.newResource()
			c.mu.Unlock()
			continue
		}
		return nil, err
	}
}

func (c *Client) redirect(err error, verified bool, n int) string {
	var se *StreamError
	if !errors.As(err, &se) || se.Condition != stream.SeeOtherHost.Err {
		return ""
	}
	reason := ""
	host, port, perr := splitHost(se.Host)
	switch {
	case !verified:
		reason = "no_tls"
	case n >= maxRedirects:
		reason = "limit"
	case perr != nil:
		reason = "parse"
	}
	if reason != "" {
		c.log.Debug("redirect not followed", "event", "redirect_refused", "reason", reason, "host", se.Host)
		return ""
	}
	addr := net.JoinHostPort(host, port)
	c.log.Debug("redirect", "event", "redirect", "host", addr, "n", n+1)
	return addr
}

func (c *Client) retarget(err error) {
	var se *StreamError
	if !errors.As(err, &se) {
		return
	}
	switch se.Condition {
	case stream.SeeOtherHost.Err:

		if addr := c.redirect(err, true, 0); addr != "" {
			c.retry.addr = addr
			if c.retry.n == 0 {
				wake(c.retry.wake)
			} else {
				c.log.Debug("redirect after backoff", "event", "redirect_wait", "n", c.retry.n)
			}
		}
	case stream.Conflict.Err:
		if c.jid.Resourcepart() == "" {

			c.uaReset.Store(true)
			c.log.Debug("user-agent id reset queued", "event", "sasl2_ua_reset_queued")
			break
		}

		c.newResource()
	}
}

func (c *Client) newResource() {
	j, err := c.jid.WithResource(c.jid.Resourcepart() + "." + crand.Text()[:4])
	if err != nil {
		c.log.Debug("new resource failed", "event", "resource_change_failed", "err", err)
		return
	}
	c.local = j
	c.log.Debug("resource changed", "event", "resource_changed", "resource", j.Resourcepart())
}

func splitHost(s string) (host, port string, err error) {
	s = strings.TrimSpace(s)
	if !strings.Contains(s, ":") || strings.HasSuffix(s, "]") {
		s += ":5222"
	}
	host, port, err = net.SplitHostPort(s)
	if err != nil {
		return "", "", err
	}
	if p, err := strconv.ParseUint(port, 10, 16); err != nil || p == 0 || host == "" {
		return "", "", fmt.Errorf("bisat: bad host %q", s)
	}
	return host, port, nil
}
