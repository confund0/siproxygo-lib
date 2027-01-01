// SPDX-License-Identifier: AGPL-3.0-only

package bisat

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/confund0/siproxygo-lib/internal/xmpp"
	"github.com/confund0/siproxygo-lib/internal/xmpp/stream"
)

type openResult struct {
	sess *xmpp.Session
	err  error
}

type retryStub struct {
	c     *Client
	ch    chan Event
	in    chan target
	res   chan openResult
	ns    chan int
	delay time.Duration
	log   syncWriter
}

func newRetryStub(t *testing.T) *retryStub {
	t.Helper()
	s := &retryStub{
		ch:  make(chan Event, 32),
		in:  make(chan target, 16),
		res: make(chan openResult, 16),
		ns:  make(chan int, 16),
	}
	cfg := testConfig()
	cfg.OnEvent = func(e Event) { s.ch <- e }
	cfg.Logger = slog.New(slog.NewTextHandler(&s.log, &slog.HandlerOptions{Level: slog.LevelDebug}))
	c, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	c.openFn = func(ctx context.Context, tg target) (*xmpp.Session, error) {
		s.in <- tg
		select {
		case r := <-s.res:
			return r.sess, r.err
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	c.retryDelay = func(n int) time.Duration {
		s.ns <- n
		return s.delay
	}
	c.shortSession = 0
	s.c = c
	t.Cleanup(func() { c.Close() })
	return s
}

func (s *retryStub) session(t *testing.T) (*xmpp.Session, net.Conn) {
	t.Helper()
	sess, peer := pipeSession(t, s.c)
	go answerPings(peer, nil)
	return sess, peer
}

func (s *retryStub) connect(t *testing.T) net.Conn {
	t.Helper()
	sess, peer := s.session(t)
	s.res <- openResult{sess: sess}
	if err := s.c.Connect(context.Background()); err != nil {
		t.Fatal(err)
	}
	<-s.in
	s.wantStates(t, StateConnecting, StateConnected)
	return peer
}

func (s *retryStub) wantStates(t *testing.T, want ...State) {
	t.Helper()
	var got []State
	for len(got) < len(want) {
		e := waitEvent(t, s.ch)
		if _, ok := e.(CatchUpEnded); ok {
			continue
		}
		sc, ok := e.(StateChanged)
		if !ok {
			t.Fatalf("event %#v, want StateChanged", e)
		}
		got = append(got, sc.State)
	}
	if !slices.Equal(got, want) {
		t.Fatalf("states %v, want %v", got, want)
	}
}

func (s *retryStub) wantN(t *testing.T, want int) {
	t.Helper()
	select {
	case n := <-s.ns:
		if n != want {
			t.Fatalf("retryDelay n = %d, want %d", n, want)
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("no retryDelay call within 5s, want n = %d", want)
	}
}

func (s *retryStub) waitOpen(t *testing.T) target {
	t.Helper()
	select {
	case tg := <-s.in:
		return tg
	case <-time.After(5 * time.Second):
		t.Fatal("no openFn call within 5s")
	}
	return target{}
}

func (s *retryStub) quiet(t *testing.T, d time.Duration) {
	t.Helper()
	select {
	case <-s.in:
		t.Fatal("openFn called, want no call")
	case e := <-s.ch:
		t.Fatalf("event %#v, want none", e)
	case <-time.After(d):
	}
}

func TestRFC6120_3_3_FirstRetryRandom(t *testing.T) {
	t.Parallel()
	seen := map[time.Duration]bool{}
	for range 50 {
		d := retryDelay(0)
		if d < 0 || d > time.Second {
			t.Fatalf("retryDelay(0) = %v, want in [0, 1s]", d)
		}
		seen[d] = true
	}
	if len(seen) < 2 {
		t.Fatalf("50 draws of retryDelay(0) all gave %v", seen)
	}
}

func TestRFC6120_3_3_BackoffGrows(t *testing.T) {
	t.Parallel()
	for _, n := range []int{1, 2, 3, 8, 9, 10, 63, 64, 1000} {
		d := maxRetryDelay
		if n < 9 {
			d = time.Second << n
		}
		for range 20 {
			if got := retryDelay(n); got < d/2 || got > d {
				t.Fatalf("retryDelay(%d) = %v, want in [%v, %v]", n, got, d/2, d)
			}
		}
	}
	if maxRetryDelay != 5*time.Minute {
		t.Fatalf("maxRetryDelay %v, want 5m0s", maxRetryDelay)
	}
}

func TestRFC6120_3_3_TLSSessionCache(t *testing.T) {
	t.Parallel()
	c, err := New(testConfig())
	if err != nil {
		t.Fatal(err)
	}
	if c.tls.ClientSessionCache == nil {
		t.Fatal("New set no TLS session cache")
	}
	cache := tls.NewLRUClientSessionCache(1)
	cfg := testConfig()
	cfg.TLS = &tls.Config{ClientSessionCache: cache}
	if c, err = New(cfg); err != nil {
		t.Fatal(err)
	}
	if tc, ok := c.tls.ClientSessionCache.(tls13Cache); !ok || tc.ClientSessionCache != cache {
		t.Fatal("New does not use the TLS session cache of Config.TLS")
	}
}

func resumes(t *testing.T, c *Client, srv *tls.Config) bool {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				s := tls.Server(conn, srv)
				s.Write([]byte("x"))
				io.Copy(io.Discard, s)
				s.Close()
			}()
		}
	}()
	var did bool
	for range 2 {
		conn, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		cl := tls.Client(conn, c.tls)
		if _, err := io.ReadFull(cl, make([]byte, 1)); err != nil {
			t.Fatal(err)
		}
		did = cl.ConnectionState().DidResume
		cl.Close()
	}
	return did
}

func TestRFC6120_3_3_ResumeTLS13Only(t *testing.T) {
	t.Parallel()
	cert := selfSigned(t, "example.net")
	roots := x509.NewCertPool()
	roots.AddCert(cert.Leaf)
	for _, v := range []uint16{tls.VersionTLS12, tls.VersionTLS13} {
		cfg := testConfig()
		cfg.TLS = &tls.Config{RootCAs: roots}
		c, err := New(cfg)
		if err != nil {
			t.Fatal(err)
		}
		got := resumes(t, c, &tls.Config{Certificates: []tls.Certificate{cert}, MaxVersion: v})
		if want := v == tls.VersionTLS13; got != want {
			t.Errorf("%s: resumed %v, want %v", tls.VersionName(v), got, want)
		}
	}
}

func TestReconnect_AfterDrop(t *testing.T) {
	t.Parallel()
	s := newRetryStub(t)
	peer1 := s.connect(t)
	sess2, _ := s.session(t)
	s.res <- openResult{sess: sess2}
	peer1.Close()
	s.wantStates(t, StateDisconnected, StateConnecting, StateConnected)
	s.wantN(t, 0)
	s.waitOpen(t)
	s.c.mu.Lock()
	sess, retry := s.c.sess, s.c.retry
	s.c.mu.Unlock()
	if sess != sess2 || retry != nil {
		t.Fatalf("sess %p (want %p), retry %v; want the new session and no loop", sess, sess2, retry)
	}
}

func TestReconnect_BackoffAfterFailures(t *testing.T) {
	t.Parallel()
	s := newRetryStub(t)
	peer1 := s.connect(t)
	sess2, _ := s.session(t)
	s.res <- openResult{err: errors.New("dial 1")}
	s.res <- openResult{err: errors.New("dial 2")}
	s.res <- openResult{sess: sess2}
	peer1.Close()
	s.wantStates(t, StateDisconnected,
		StateConnecting, StateDisconnected,
		StateConnecting, StateDisconnected,
		StateConnecting, StateConnected)
	for n := range 3 {
		s.wantN(t, n)
	}
}

func TestReconnect_AuthErrorStops(t *testing.T) {
	t.Parallel()
	s := newRetryStub(t)
	peer1 := s.connect(t)
	s.res <- openResult{err: &AuthError{Condition: "not-authorized"}}
	peer1.Close()
	s.wantStates(t, StateDisconnected, StateConnecting, StateFailed)
	s.waitOpen(t)
	s.quiet(t, 300*time.Millisecond)
}

func TestReconnect_NoMechanismStops(t *testing.T) {
	t.Parallel()
	s := newRetryStub(t)
	peer1 := s.connect(t)
	s.res <- openResult{err: fmt.Errorf("%w: %w", ErrNoMechanism, xmpp.ErrNoMechanisms)}
	peer1.Close()
	s.wantStates(t, StateDisconnected, StateConnecting, StateFailed)
	s.waitOpen(t)
	s.quiet(t, 300*time.Millisecond)
}

func TestReconnect_ClientCertStops(t *testing.T) {
	t.Parallel()
	s := newRetryStub(t)
	peer1 := s.connect(t)
	s.res <- openResult{err: fmt.Errorf("%w: %w", ErrClientCert, tls.AlertError(48))}
	peer1.Close()
	s.wantStates(t, StateDisconnected, StateConnecting, StateFailed)
	s.waitOpen(t)
	s.quiet(t, 300*time.Millisecond)
}

func TestReconnect_CloseDuringWait(t *testing.T) {
	t.Parallel()
	s := newRetryStub(t)
	s.delay = time.Hour
	peer1 := s.connect(t)
	peer1.Close()
	s.wantStates(t, StateDisconnected)
	s.wantN(t, 0)
	s.c.Close()
	s.wantStates(t, StateDisconnected)
	s.quiet(t, 300*time.Millisecond)
}

func TestReconnect_CloseDuringAttempt(t *testing.T) {
	t.Parallel()
	s := newRetryStub(t)
	peer1 := s.connect(t)
	peer1.Close()
	s.wantStates(t, StateDisconnected, StateConnecting)
	s.waitOpen(t)
	s.c.Close()
	s.wantStates(t, StateDisconnected)
	s.quiet(t, 300*time.Millisecond)
}

func TestReconnect_ConnectDuringWait(t *testing.T) {
	t.Parallel()
	s := newRetryStub(t)
	s.delay = time.Hour
	peer1 := s.connect(t)
	peer1.Close()
	s.wantStates(t, StateDisconnected)
	s.wantN(t, 0)
	sess2, _ := s.session(t)
	s.res <- openResult{sess: sess2}
	if err := s.c.Connect(context.Background()); err != nil {
		t.Fatalf("Connect during the wait: %v", err)
	}
	s.waitOpen(t)
	s.wantStates(t, StateConnecting, StateConnected)
	s.quiet(t, 300*time.Millisecond)
	s.c.mu.Lock()
	sess, retry := s.c.sess, s.c.retry
	s.c.mu.Unlock()
	if sess != sess2 || retry != nil {
		t.Fatalf("sess %p (want %p), retry %v; want one session and no loop", sess, sess2, retry)
	}
}

func TestReconnect_NoLoopAfterClose(t *testing.T) {
	t.Parallel()
	s := newRetryStub(t)
	s.connect(t)
	s.c.Close()
	s.wantStates(t, StateDisconnected)
	s.quiet(t, 300*time.Millisecond)
	if len(s.ns) != 0 {
		t.Fatal("retryDelay called after Close")
	}
}

func TestReconnect_NoLoopAfterFailedConnect(t *testing.T) {
	t.Parallel()
	s := newRetryStub(t)
	s.res <- openResult{err: errors.New("dial")}
	if err := s.c.Connect(context.Background()); err == nil {
		t.Fatal("Connect gave no error")
	}
	s.waitOpen(t)
	s.wantStates(t, StateConnecting, StateFailed)
	s.quiet(t, 300*time.Millisecond)
	if len(s.ns) != 0 {
		t.Fatal("retryDelay called after a failed Connect")
	}
}

func TestNetworkChanged_DownPauses(t *testing.T) {
	t.Parallel()
	s := newRetryStub(t)
	peer1 := s.connect(t)
	s.c.NetworkChanged(false)
	peer1.Close()
	s.wantStates(t, StateDisconnected)
	s.quiet(t, 300*time.Millisecond)
	sess2, _ := s.session(t)
	s.res <- openResult{sess: sess2}
	s.c.NetworkChanged(true)
	s.waitOpen(t)
	s.wantStates(t, StateConnecting, StateConnected)
}

func TestNetworkChanged_UpRetriesNow(t *testing.T) {
	t.Parallel()
	s := newRetryStub(t)
	peer1 := s.connect(t)
	s.res <- openResult{err: errors.New("dial 1")}
	s.c.mu.Lock()
	s.c.retryDelay = func(n int) time.Duration {
		s.ns <- n
		if n == 0 {
			return 0
		}
		return time.Hour
	}
	s.c.mu.Unlock()
	peer1.Close()
	s.wantStates(t, StateDisconnected, StateConnecting, StateDisconnected)
	s.wantN(t, 0)
	s.wantN(t, 1)
	s.res <- openResult{err: errors.New("dial 2")}
	s.c.NetworkChanged(true)
	s.wantStates(t, StateConnecting, StateDisconnected)
	s.wantN(t, 1)
}

func TestNetworkChanged_UpProbes(t *testing.T) {
	t.Parallel()
	s := newRetryStub(t)
	sess, peer := pipeSession(t, s.c)
	pinged := make(chan struct{}, 1)
	go answerPings(peer, func(string) string {
		select {
		case pinged <- struct{}{}:
		default:
		}
		return ""
	})
	s.res <- openResult{sess: sess}
	if err := s.c.Connect(context.Background()); err != nil {
		t.Fatal(err)
	}
	s.c.NetworkChanged(true)
	select {
	case <-pinged:
	case <-time.After(time.Second):
		t.Fatal("no ping within 1s after NetworkChanged(true)")
	}
}

func TestReconnect_PanicFails(t *testing.T) {
	t.Parallel()
	s := newRetryStub(t)
	peer1 := s.connect(t)
	s.c.mu.Lock()
	s.c.openFn = func(context.Context, target) (*xmpp.Session, error) { panic("boom") }
	s.c.mu.Unlock()
	peer1.Close()
	s.wantStates(t, StateDisconnected, StateConnecting, StateFailed)
	s.quiet(t, 300*time.Millisecond)
	if !strings.Contains(s.log.String(), "event=retry_stop reason=panic") {
		t.Fatalf("log wants event=retry_stop reason=panic:\n%s", s.log.String())
	}
}

func TestXEP0386_3_2_ConflictResetsUserAgentID(t *testing.T) {
	t.Parallel()
	c, err := New(bareConfig())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	before, err := c.userAgentID()
	if err != nil {
		t.Fatal(err)
	}
	se := &StreamError{Condition: stream.Conflict.Err}
	c.mu.Lock()
	c.retarget(se)
	local := c.local
	c.mu.Unlock()
	if local.Resourcepart() != "" {
		t.Errorf("c.local = %q, want a bare JID (Bind2 picks the resource)", local)
	}
	after := c.sasl2Config(nil, nil, "").UserAgent.ID
	if after == before {
		t.Error("user-agent id unchanged after a conflict, want a new one")
	}
}

func TestXEP0386_3_2_ConflictFullJIDUnchanged(t *testing.T) {
	t.Parallel()
	c, err := New(testConfig())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	se := &StreamError{Condition: stream.Conflict.Err}
	c.mu.Lock()
	c.retarget(se)
	local := c.local
	c.mu.Unlock()
	if local.Resourcepart() == c.jid.Resourcepart() {
		t.Errorf("c.local = %q, want a suffixed resource", local)
	}
}
