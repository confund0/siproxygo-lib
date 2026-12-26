// SPDX-License-Identifier: AGPL-3.0-only

package bisat

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/confund0/siproxygo-lib/internal/xmpp"
	"github.com/confund0/siproxygo-lib/internal/xmpp/jid"
	"github.com/confund0/siproxygo-lib/internal/xmpp/ping"
	"github.com/confund0/siproxygo-lib/internal/xmpp/stanza"
)

var clockStart = time.Now()

func now() time.Duration { return time.Since(clockStart) }

const writeStall = 30 * time.Second

type liveConn struct {
	net.Conn
	last  atomic.Int64
	ping  atomic.Int64
	out   *lane
	stall time.Duration
	log   *slog.Logger

	mu      sync.Mutex
	err     error
	closing bool
}

func (c *Client) newLiveConn(raw net.Conn) *liveConn {
	return &liveConn{Conn: raw, out: c.r.out, stall: c.stall, log: c.log}
}

func (c *liveConn) Write(b []byte) (int, error) {
	c.mu.Lock()
	err := c.err
	if c.closing && err == nil {
		err = net.ErrClosed
	}
	c.mu.Unlock()
	if err != nil {
		return 0, err
	}
	p := bytes.Clone(b)
	c.out.push(func() { c.write(p) })
	return len(b), nil
}

func (c *liveConn) write(p []byte) {
	c.mu.Lock()
	err := c.err
	c.mu.Unlock()
	if err != nil {
		return
	}
	t := time.AfterFunc(c.stall, func() {
		c.log.Warn("socket write stalled, conn closed", "event", "write_stall", "after", c.stall)
		c.Conn.Close()
	})
	_, err = c.Conn.Write(p)
	t.Stop()
	if err == nil {
		return
	}
	c.log.Debug("socket write failed", "event", "write_failed", "err", err)
	c.fail(err)
}

func (c *liveConn) fail(err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.err == nil {
		c.err = err
	}
}

func (c *liveConn) Close() error {
	c.mu.Lock()
	closing := c.closing
	c.closing = true
	c.mu.Unlock()
	if closing {
		return nil
	}
	t := time.AfterFunc(c.stall, func() { c.Conn.Close() })
	c.out.push(func() {
		t.Stop()
		c.fail(net.ErrClosed)
		c.Conn.Close()
	})
	return nil
}

func (c *liveConn) abort() {
	c.fail(net.ErrClosed)
	c.Conn.Close()
}

func closeNow(sess *xmpp.Session) {
	if lc := liveConnOf(sess); lc != nil {
		lc.abort()
	}
	sess.Conn().Close()
}

func (c *liveConn) SetDeadline(t time.Time) error {
	return c.Conn.SetReadDeadline(t)
}

func (c *liveConn) SetWriteDeadline(t time.Time) error {
	return nil
}

func (c *liveConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	if n > 0 {
		c.last.Store(int64(now()))
	}
	return n, err
}

func (c *liveConn) lastRead() time.Duration { return time.Duration(c.last.Load()) }

func liveConnOf(sess *xmpp.Session) *liveConn {
	conn := sess.Conn()
	for {
		if lc, ok := conn.(*liveConn); ok {
			return lc
		}
		nc, ok := conn.(interface{ NetConn() net.Conn })
		if !ok {
			return nil
		}
		conn = nc.NetConn()
	}
}

func (c *Client) keepalive(sess *xmpp.Session, done <-chan struct{}) {
	defer func() {
		if r := recover(); r != nil {
			err := fmt.Errorf("bisat: panic in keepalive: %v", r)
			c.log.Debug("keepalive panic", "event", "keepalive_panic", "err", err)
			c.dropSess(sess, StateFailed, err)
		}
	}()

	c.mu.Lock()
	ctx, wake, ok := c.sessCtx, c.sessWake, c.sess == sess
	c.mu.Unlock()
	if !ok {
		return
	}
	lc := liveConnOf(sess)
	if lc == nil {
		c.log.Debug("no liveConn, keepalive skipped", "event", "keepalive_no_liveconn")
		return
	}
	last := now()
	timer := time.NewTimer(c.pingInterval)
	defer timer.Stop()
	for {
		select {
		case <-done:
			return
		case <-wake:
			c.log.Debug("ping on network change or unanswered send", "event", "ping_wake")
		case <-timer.C:
			last = max(last, lc.lastRead())
			if wait := c.pingInterval - (now() - last); wait > 0 {
				timer.Reset(wait)
				continue
			}
		}
		if ctx.Err() != nil {
			return
		}
		last = now()
		lc.ping.Store(int64(last))
		c.ping(ctx, sess, lc, last)
		timer.Reset(c.pingInterval - (now() - last))
	}
}

func (c *Client) ping(sessCtx context.Context, sess *xmpp.Session, lc *liveConn, start time.Duration) {
	var replied atomic.Bool
	timer := time.AfterFunc(c.pingTimeout, func() {
		if sessCtx.Err() != nil || replied.Load() || lc.lastRead() > start {
			return
		}
		c.log.Debug("no data after ping", "event", "ping_timeout", "timeout", c.pingTimeout)
		c.dropSess(sess, StateDisconnected, ErrPingTimeout)
	})
	ctx, cancel := context.WithTimeout(sessCtx, c.pingTimeout)
	defer cancel()
	c.log.Debug("ping sent", "event", "ping_sent")
	err := c.probe(ctx, sess)
	var se stanza.Error
	switch {
	case err == nil:
		replied.Store(true)
		timer.Stop()
		c.log.Debug("ping answered", "event", "ping_ok", "rtt", now()-start)
	case errors.As(err, &se):
		replied.Store(true)
		timer.Stop()
		c.log.Debug("ping error reply", "event", "ping_failed", "err", err)
	case sessCtx.Err() != nil:
		timer.Stop()
		c.log.Debug("session ended during ping", "event", "ping_ended")
	default:

		c.log.Debug("ping not answered", "event", "ping_no_reply", "err", err)
	}
}

func (c *Client) probe(ctx context.Context, sess *xmpp.Session) error {
	if sess.SMEnabled() {
		return sess.AwaitAck(ctx)
	}
	return ping.Send(ctx, sess, jid.JID{})
}

func (c *Client) watchSend(sess *xmpp.Session) {
	lc := liveConnOf(sess)
	if lc == nil {
		return
	}
	sent := now()
	time.AfterFunc(c.pingTimeout, func() {

		if lc.lastRead() > sent || time.Duration(lc.ping.Load()) > sent {
			return
		}
		c.mu.Lock()
		defer c.mu.Unlock()
		if c.sess == sess {
			c.log.Debug("no data after send", "event", "ping_after_send", "timeout", c.pingTimeout)
			wake(c.sessWake)
		}
	})
}

func (c *Client) dropSess(sess *xmpp.Session, st State, err error) {
	c.mu.Lock()
	if c.sess == sess {
		c.drop = sessDrop{sess: sess, st: st, err: err}
		c.sessStop()
	}
	c.mu.Unlock()
	closeNow(sess)
}
