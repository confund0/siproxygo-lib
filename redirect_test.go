// SPDX-License-Identifier: AGPL-3.0-only

package bisat

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/xml"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/confund0/siproxygo-lib/internal/xmpp"
	"github.com/confund0/siproxygo-lib/internal/xmpp/stanza"
)

func redirectErr(host string, verified bool) error {
	err := fmt.Errorf("bisat: connect: %w", &StreamError{Condition: "see-other-host", Host: host})
	if verified {
		return tlsDone{err}
	}
	return err
}

const serverHeader = `<stream:stream xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams' from='example.net' id='s1' version='1.0'>`

func fakeServer(t *testing.T, fn func(conn net.Conn, d *xml.Decoder, header xml.StartElement, addr string)) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	addr := ln.Addr().String()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				conn.SetDeadline(time.Now().Add(5 * time.Second))
				d := xml.NewDecoder(conn)
				if start, ok := nextStart(d); ok {
					fn(conn, d, start, addr)
				}
			}()
		}
	}()
	return addr
}

func nextStart(d *xml.Decoder) (xml.StartElement, bool) {
	for {
		tok, err := d.Token()
		if err != nil {
			return xml.StartElement{}, false
		}
		if start, ok := tok.(xml.StartElement); ok {
			return start, true
		}
	}
}

func redirectTo(t *testing.T, cfg Config, addr string) (*Client, *atomic.Int32) {
	t.Helper()
	c, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	calls := new(atomic.Int32)
	c.openFn = func(ctx context.Context, tg target) (*xmpp.Session, error) {
		if calls.Add(1) == 1 {
			return nil, redirectErr(addr, true)
		}
		return c.open(ctx, tg)
	}
	t.Cleanup(func() { c.Close() })
	return c, calls
}

func TestRFC6120_4_9_3_19_SplitHost(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ in, host, port string }{
		{"h", "h", "5222"},
		{" h ", "h", "5222"},
		{"h:5223", "h", "5223"},
		{"[::1]", "::1", "5222"},
		{"[::1]:5223", "::1", "5223"},
		{"1.2.3.4:1", "1.2.3.4", "1"},
		{"", "", ""},
		{"h:", "", ""},
		{"h:x", "", ""},
		{":5222", "", ""},
		{"h:70000", "", ""},
		{"h:0", "", ""},
		{"h:+5", "", ""},
	} {
		host, port, err := splitHost(tc.in)
		if tc.host == "" {
			if err == nil {
				t.Errorf("splitHost(%q) = %q, %q; want an error", tc.in, host, port)
			}
			continue
		}
		if err != nil || host != tc.host || port != tc.port {
			t.Errorf("splitHost(%q) = %q, %q, %v; want %q, %q", tc.in, host, port, err, tc.host, tc.port)
		}
	}
}

func TestRFC6120_4_9_3_19_FollowsRedirect(t *testing.T) {
	t.Parallel()
	s := newRetryStub(t)
	sess, _ := s.session(t)
	s.res <- openResult{err: redirectErr("other.example", true)}
	s.res <- openResult{sess: sess}
	if err := s.c.Connect(context.Background()); err != nil {
		t.Fatal(err)
	}
	if tg := s.waitOpen(t); tg.addr != "" {
		t.Fatalf("first target %q, want none", tg.addr)
	}
	if tg := s.waitOpen(t); tg.addr != "other.example:5222" {
		t.Fatalf("second target %q, want other.example:5222", tg.addr)
	}
	s.wantStates(t, StateConnecting, StateConnected)
	if len(s.ns) != 0 {
		t.Fatal("retryDelay called, want an attempt at once")
	}
	if !strings.Contains(s.log.String(), "event=redirect host=other.example:5222 n=1") {
		t.Fatalf("log wants event=redirect host=other.example:5222 n=1:\n%s", s.log.String())
	}
}

func TestRFC6120_4_9_3_19_SamePolicies(t *testing.T) {
	t.Parallel()
	type seen struct{ to, sni string }
	got := make(chan seen, 1)
	addr := fakeServer(t, func(conn net.Conn, d *xml.Decoder, header xml.StartElement, _ string) {
		var to string
		for _, a := range header.Attr {
			if a.Name.Local == "to" {
				to = a.Value
			}
		}
		conn.Write([]byte(serverHeader + `<stream:features><starttls xmlns='urn:ietf:params:xml:ns:xmpp-tls'><required/></starttls></stream:features>`))
		if _, ok := nextStart(d); !ok {
			return
		}
		conn.Write([]byte(`<proceed xmlns='urn:ietf:params:xml:ns:xmpp-tls'/>`))
		tls.Server(conn, &tls.Config{GetConfigForClient: func(h *tls.ClientHelloInfo) (*tls.Config, error) {
			got <- seen{to: to, sni: h.ServerName}
			return nil, errors.New("stop")
		}}).Handshake()
	})
	c, calls := redirectTo(t, testConfig(), addr)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := c.Connect(ctx); err == nil {
		t.Fatal("Connect gave no error")
	}
	select {
	case s := <-got:
		if s.to != "example.net" || s.sni != "example.net" {
			t.Fatalf("stream to %q, SNI %q; want example.net for both", s.to, s.sni)
		}
	default:
		t.Fatal("no STARTTLS ClientHello on the redirect dial")
	}
	if n := calls.Load(); n != 2 {
		t.Fatalf("%d opens, want 2", n)
	}
}

func tlsServer(t *testing.T, cert tls.Certificate) string {
	t.Helper()
	return fakeServer(t, func(conn net.Conn, d *xml.Decoder, _ xml.StartElement, _ string) {
		conn.Write([]byte(serverHeader + `<stream:features><starttls xmlns='urn:ietf:params:xml:ns:xmpp-tls'><required/></starttls></stream:features>`))
		if _, ok := nextStart(d); !ok {
			return
		}
		conn.Write([]byte(`<proceed xmlns='urn:ietf:params:xml:ns:xmpp-tls'/>`))
		tc := tls.Server(conn, &tls.Config{Certificates: []tls.Certificate{cert}})
		if _, ok := nextStart(xml.NewDecoder(tc)); !ok {
			return
		}
		tc.Write([]byte(serverHeader + `<stream:error><see-other-host xmlns='urn:ietf:params:xml:ns:xmpp-streams'>other.invalid</see-other-host></stream:error></stream:stream>`))
	})
}

func tlsRedirect(t *testing.T, cfgTLS *tls.Config, cert tls.Certificate) ([]target, error) {
	t.Helper()
	cfg := testConfig()
	cfg.TLS = cfgTLS
	c, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	addr := tlsServer(t, cert)
	var mu sync.Mutex
	var targets []target
	c.openFn = func(ctx context.Context, tg target) (*xmpp.Session, error) {
		mu.Lock()
		targets = append(targets, tg)
		n := len(targets)
		mu.Unlock()
		switch n {
		case 1:
			return nil, redirectErr(addr, true)
		case 2:
			return c.open(ctx, tg)
		}
		return nil, errors.New("third open")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	err = c.Connect(ctx)
	mu.Lock()
	defer mu.Unlock()
	return targets, err
}

func TestRFC6120_4_9_3_19_FollowedAfterTLS(t *testing.T) {
	t.Parallel()
	cert := selfSigned(t, "example.net")
	roots := x509.NewCertPool()
	roots.AddCert(cert.Leaf)
	targets, err := tlsRedirect(t, &tls.Config{RootCAs: roots}, cert)
	if len(targets) != 3 || targets[2].addr != "other.invalid:5222" {
		t.Fatalf("targets %+v (Connect: %v), want a third to other.invalid:5222", targets, err)
	}
}

func TestRFC6120_4_9_3_19_FailedPinNotVerified(t *testing.T) {
	t.Parallel()
	cert := selfSigned(t, "example.net")
	roots := x509.NewCertPool()
	roots.AddCert(cert.Leaf)
	pin := func(tls.ConnectionState) error { return errors.New("pin mismatch") }
	targets, err := tlsRedirect(t, &tls.Config{RootCAs: roots, VerifyConnection: pin}, cert)
	if err == nil || !strings.Contains(err.Error(), "pin mismatch") || len(targets) != 2 {
		t.Fatalf("Connect: %v, %d opens; want the pin error and 2 opens", err, len(targets))
	}
}

func TestRFC6120_4_9_3_19_NotFollowedBeforeTLS(t *testing.T) {
	t.Parallel()
	addr := fakeServer(t, func(conn net.Conn, _ *xml.Decoder, _ xml.StartElement, addr string) {
		conn.Write([]byte(serverHeader + `<stream:error><see-other-host xmlns='urn:ietf:params:xml:ns:xmpp-streams'>` +
			addr + `</see-other-host></stream:error></stream:stream>`))
	})
	var log syncWriter
	cfg := testConfig()
	cfg.Logger = slog.New(slog.NewTextHandler(&log, &slog.HandlerOptions{Level: slog.LevelDebug}))
	c, calls := redirectTo(t, cfg, addr)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	err := c.Connect(ctx)
	var se *StreamError
	if !errors.As(err, &se) || se.Condition != "see-other-host" {
		t.Fatalf("Connect: %v (%T), want *StreamError see-other-host", err, err)
	}
	if n := calls.Load(); n != 2 {
		t.Fatalf("%d opens, want 2 (the stub and one dial)", n)
	}
	if !strings.Contains(log.String(), "event=redirect_refused reason=no_tls") {
		t.Fatalf("log wants event=redirect_refused reason=no_tls:\n%s", log.String())
	}
}

func TestRFC6120_4_9_3_19_RedirectLimit(t *testing.T) {
	t.Parallel()
	s := newRetryStub(t)
	for range 6 {
		s.res <- openResult{err: redirectErr("other.example:5223", true)}
	}
	err := s.c.Connect(context.Background())
	var se *StreamError
	if !errors.As(err, &se) || se.Condition != "see-other-host" {
		t.Fatalf("Connect: %v (%T), want *StreamError see-other-host", err, err)
	}
	if errors.As(err, new(tlsDone)) {
		t.Fatal("Connect error keeps the internal tlsDone mark")
	}
	for i := range 6 {
		want := "other.example:5223"
		if i == 0 {
			want = ""
		}
		if tg := s.waitOpen(t); tg.addr != want {
			t.Fatalf("target %d: %q, want %q", i, tg.addr, want)
		}
	}
	if len(s.in) != 0 {
		t.Fatal("more than 6 opens")
	}
	s.wantStates(t, StateConnecting, StateFailed)
	if !strings.Contains(s.log.String(), "event=redirect_refused reason=limit") {
		t.Fatalf("log wants event=redirect_refused reason=limit:\n%s", s.log.String())
	}
}

func TestRFC6120_4_9_3_19_MidSessionRedirect(t *testing.T) {
	t.Parallel()
	s := newRetryStub(t)
	s.delay = time.Hour
	peer := s.connect(t)
	go func() {
		peer.Write([]byte(`<error xmlns='http://etherx.jabber.org/streams'>` +
			`<see-other-host xmlns="urn:ietf:params:xml:ns:xmpp-streams">[::1]:5223</see-other-host></error>`))
		peer.Close()
	}()
	s.wantStates(t, StateDisconnected, StateConnecting)
	if tg := s.waitOpen(t); tg.addr != "[::1]:5223" {
		t.Fatalf("target %q, want [::1]:5223", tg.addr)
	}
	s.res <- openResult{err: errors.New("dial failed")}
	s.wantStates(t, StateDisconnected)
	s.c.NetworkChanged(true)
	if tg := s.waitOpen(t); tg.addr != "" {
		t.Fatalf("target after a failed redirect %q, want none", tg.addr)
	}
}

func TestRFC6120_4_9_3_19_DialFollowsRedirect(t *testing.T) {
	t.Parallel()
	s := newRetryStub(t)
	s.c.dial = func(context.Context, string) (net.Conn, error) { return nil, errors.New("not used") }
	s.res <- openResult{err: redirectErr("other.example", true)}
	s.res <- openResult{err: errors.New("dial failed")}
	err := s.c.Connect(context.Background())
	if err == nil || !strings.Contains(err.Error(), "dial failed") {
		t.Fatalf("Connect: %v, want the second dial error", err)
	}
	s.waitOpen(t)
	if tg := s.waitOpen(t); tg.addr != "other.example:5222" {
		t.Fatalf("target %q, want other.example:5222", tg.addr)
	}
	if strings.Contains(s.log.String(), "event=redirect_refused") {
		t.Fatalf("log should not refuse the redirect:\n%s", s.log.String())
	}
}

func TestRFC6120_4_9_3_19_DialGetsAddr(t *testing.T) {
	t.Parallel()
	c, err := New(testConfig())
	if err != nil {
		t.Fatal(err)
	}
	var got string
	c.dial = func(ctx context.Context, addr string) (net.Conn, error) {
		got = addr
		a, b := net.Pipe()
		t.Cleanup(func() { a.Close(); b.Close() })
		return a, nil
	}
	ctx := context.Background()

	c.addr = "h.example:5223"
	if _, _, _, stop, err := c.dialTLS(ctx, target{addr: "other.example:5222"}); err != nil {
		t.Fatal(err)
	} else {
		stop()
	}
	if got != "other.example:5222" {
		t.Fatalf("addr %q, want other.example:5222", got)
	}

	if _, _, _, stop, err := c.dialTLS(ctx, target{}); err != nil {
		t.Fatal(err)
	} else {
		stop()
	}
	if got != "h.example:5223" {
		t.Fatalf("addr %q, want h.example:5223", got)
	}

	c.addr = ""
	if _, _, _, stop, err := c.dialTLS(ctx, target{}); err != nil {
		t.Fatal(err)
	} else {
		stop()
	}
	if got != "" {
		t.Fatalf("addr %q, want empty", got)
	}
}

func wantNewResource(t *testing.T, s *retryStub, tg target) {
	t.Helper()
	r := tg.local.Resourcepart()
	if tg.local.Bare().String() != "alice@example.net" || !strings.HasPrefix(r, "phone.") || len(r) != len("phone.")+4 {
		t.Fatalf("local %s, want alice@example.net/phone.<4 chars>", tg.local)
	}
	if !strings.Contains(s.log.String(), "event=resource_changed resource="+r) {
		t.Fatalf("log wants event=resource_changed resource=%s:\n%s", r, s.log.String())
	}
}

func TestRFC6120_4_9_3_3_NewResourceAfterBindConflict(t *testing.T) {
	t.Parallel()
	s := newRetryStub(t)
	sess, _ := s.session(t)
	bindErr := fmt.Errorf("xmpp: bind: error IQ: %w", stanza.Error{Type: stanza.Cancel, Condition: stanza.Conflict})
	s.res <- openResult{err: fmt.Errorf("bisat: connect: %w", bindErr)}
	s.res <- openResult{sess: sess}
	if err := s.c.Connect(context.Background()); err != nil {
		t.Fatal(err)
	}
	if tg := s.waitOpen(t); tg.local.String() != "alice@example.net/phone" {
		t.Fatalf("first local %s, want alice@example.net/phone", tg.local)
	}
	wantNewResource(t, s, s.waitOpen(t))
	if len(s.ns) != 0 {
		t.Fatal("retryDelay called, want an attempt at once")
	}
}

func TestRFC6120_4_9_3_3_StreamConflict(t *testing.T) {
	t.Parallel()
	s := newRetryStub(t)
	peer := s.connect(t)
	go func() {
		peer.Write([]byte(`<error xmlns='http://etherx.jabber.org/streams'>` +
			`<conflict xmlns='urn:ietf:params:xml:ns:xmpp-streams'/></error>`))
		peer.Close()
	}()
	s.wantStates(t, StateDisconnected, StateConnecting)
	wantNewResource(t, s, s.waitOpen(t))
}
