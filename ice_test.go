// SPDX-License-Identifier: AGPL-3.0-only

package bisat

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"log/slog"
	"net"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/confund0/siproxygo-lib/internal/proxytest"
)

func iceEcho(t *testing.T) (host string, port int) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				io.Copy(c, c)
				c.Close()
			}(conn)
		}
	}()
	host, p, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	port, err = strconv.Atoi(p)
	if err != nil {
		t.Fatal(err)
	}
	return host, port
}

func iceTLSEcho(t *testing.T, cert tls.Certificate) (port int, sni func() string) {
	t.Helper()
	var mu sync.Mutex
	var seen string
	lcfg := &tls.Config{
		GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			mu.Lock()
			seen = hello.ServerName
			mu.Unlock()
			return &tls.Config{Certificates: []tls.Certificate{cert}}, nil
		},
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", lcfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				io.Copy(c, c)
				c.Close()
			}(conn)
		}
	}()
	_, p, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	port, err = strconv.Atoi(p)
	if err != nil {
		t.Fatal(err)
	}
	return port, func() string {
		mu.Lock()
		defer mu.Unlock()
		return seen
	}
}

func TestICEConfig_Map(t *testing.T) {
	t.Parallel()
	c, err := New(testConfig())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })

	svcs := []ExternalService{
		{Type: "bogus", Host: "x.example.net", Port: 1},
		{Type: "stun", Host: "stun.example.net"},
		{Type: "stuns", Host: "stuns.example.net", Port: 5000},
		{Type: "stuns", Host: "bad.example.net", Transport: "udp"},
		{Type: "turn", Host: "turn.example.net", Username: "u", Password: "p"},
		{Type: "turn", Host: "turn2.example.net", Port: 4000, Transport: "tcp", Username: "u2", Password: "p2"},
		{Type: "turn", Host: "nocreds.example.net"},
		{Type: "turns", Host: "turns.example.net", Username: "u3", Password: "p3"},
		{Type: "turns", Host: "bad2.example.net", Transport: "udp", Username: "u4", Password: "p4"},
		{Type: "turn", Host: "::1", Port: 3478, Transport: "udp", Username: "u5", Password: "p5"},
	}

	ice, err := c.ICEConfig(svcs)
	if err != nil {
		t.Fatal(err)
	}
	if ice.RelayOnly {
		t.Fatal("RelayOnly, want false")
	}
	want := []ICEServer{
		{URL: "stun:stun.example.net:3478"},
		{URL: "stuns:stuns.example.net:5000"},
		{URL: "turn:turn.example.net:3478?transport=udp", Username: "u", Password: "p"},
		{URL: "turn:turn2.example.net:4000?transport=tcp", Username: "u2", Password: "p2"},
		{URL: "turns:turns.example.net:5349?transport=tcp", Username: "u3", Password: "p3"},
		{URL: "turn:[::1]:3478?transport=udp", Username: "u5", Password: "p5"},
	}
	if !reflect.DeepEqual(ice.Servers, want) {
		t.Fatalf("Servers = %+v, want %+v", ice.Servers, want)
	}
	if err := ice.Close(); err != nil {
		t.Fatalf("Close: %v, want nil", err)
	}
}

func TestICEConfig_ProxyRelayOnly(t *testing.T) {
	t.Parallel()

	t.Run("proxy", func(t *testing.T) {
		t.Parallel()
		srv := proxytest.Start(t, "socks5", "", "", func(string) (string, string) { return "", "" })
		cfg := testConfig()
		cfg.Proxy = srv.URL
		c, err := New(cfg)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })

		svcs := []ExternalService{
			{Type: "stun", Host: "stun.example.net"},
			{Type: "turn", Host: "turn.example.net", Transport: "udp", Username: "u", Password: "p"},
			{Type: "turn", Host: "turn.example.net", Transport: "tcp", Username: "u", Password: "p"},
			{Type: "turns", Host: "turns.example.net", Username: "u2", Password: "p2"},
		}
		ice, err := c.ICEConfig(svcs)
		if err != nil {
			t.Fatal(err)
		}
		defer ice.Close()
		if !ice.RelayOnly {
			t.Fatal("RelayOnly, want true")
		}
		if len(ice.Servers) != 2 {
			t.Fatalf("Servers = %+v, want 2", ice.Servers)
		}
		wantCreds := [][2]string{{"u", "p"}, {"u2", "p2"}}
		for i, s := range ice.Servers {
			if !strings.HasPrefix(s.URL, "turn:127.0.0.1:") || !strings.HasSuffix(s.URL, "?transport=tcp") {
				t.Fatalf("Servers[%d].URL = %q, want turn:127.0.0.1:<port>?transport=tcp", i, s.URL)
			}
			if s.Username != wantCreds[i][0] || s.Password != wantCreds[i][1] {
				t.Fatalf("Servers[%d] creds = %q/%q, want %q/%q", i, s.Username, s.Password, wantCreds[i][0], wantCreds[i][1])
			}
		}
	})

	t.Run("onlyStunUDPEmpty", func(t *testing.T) {
		t.Parallel()
		srv := proxytest.Start(t, "socks5", "", "", func(string) (string, string) { return "", "" })
		cfg := testConfig()
		cfg.Proxy = srv.URL
		c, err := New(cfg)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })

		svcs := []ExternalService{
			{Type: "stun", Host: "stun.example.net"},
			{Type: "turn", Host: "turn.example.net", Transport: "udp", Username: "u", Password: "p"},
		}
		ice, err := c.ICEConfig(svcs)
		if err != nil {
			t.Fatal(err)
		}
		defer ice.Close()
		if !ice.RelayOnly {
			t.Fatal("RelayOnly, want true")
		}
		if len(ice.Servers) != 0 {
			t.Fatalf("Servers = %+v, want empty", ice.Servers)
		}
	})

	t.Run("dialOnlyNoRelay", func(t *testing.T) {
		t.Parallel()
		cfg := testConfig()
		cfg.Dial = func(ctx context.Context, addr string) (net.Conn, error) {
			return nil, io.ErrClosedPipe
		}
		c, err := New(cfg)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })

		svcs := []ExternalService{
			{Type: "turn", Host: "turn.example.net", Port: 3478, Transport: "tcp", Username: "u", Password: "p"},
			{Type: "turn", Host: "turn.example.net", Port: 3478, Transport: "udp", Username: "u", Password: "p"},
		}
		ice, err := c.ICEConfig(svcs)
		if err != nil {
			t.Fatal(err)
		}
		defer ice.Close()
		if ice.RelayOnly {
			t.Fatal("RelayOnly, want false (Config.Dial alone)")
		}
		want := []ICEServer{
			{URL: "turn:turn.example.net:3478?transport=tcp", Username: "u", Password: "p"},
			{URL: "turn:turn.example.net:3478?transport=udp", Username: "u", Password: "p"},
		}
		if !reflect.DeepEqual(ice.Servers, want) {
			t.Fatalf("Servers = %+v, want %+v", ice.Servers, want)
		}
	})
}

func TestTURNForward_ThroughProxy(t *testing.T) {
	t.Parallel()
	for _, scheme := range []string{"socks5", "http"} {
		t.Run(scheme, func(t *testing.T) {
			t.Parallel()
			host, port := iceEcho(t)
			target := net.JoinHostPort("turn.test", strconv.Itoa(port))
			user, pass := "", ""
			if scheme == "http" {
				user, pass = "u", "secret"
			}
			srv := proxytest.Start(t, scheme, user, pass, func(tg string) (string, string) {
				if tg == target {
					return "tcp", net.JoinHostPort(host, strconv.Itoa(port))
				}
				return "", ""
			})
			cfg := testConfig()
			cfg.Proxy = srv.URL
			c, err := New(cfg)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { c.Close() })

			f, err := c.newTurnForward("turn", "turn.test", port)
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close()

			conn, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(f.port())))
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			frame := chanData(0x4000, []byte("hello"))
			if _, err := conn.Write(frame); err != nil {
				t.Fatal(err)
			}
			buf := make([]byte, len(frame))
			if _, err := io.ReadFull(conn, buf); err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(buf, frame) {
				t.Fatalf("got %x, want %x", buf, frame)
			}
			want := []proxytest.Request{{Target: target, Name: true, User: user}}
			if got := srv.Requests(); !reflect.DeepEqual(got, want) {
				t.Fatalf("Requests() = %+v, want %+v", got, want)
			}
		})
	}
}

func TestTURNForward_TLS(t *testing.T) {
	t.Parallel()

	t.Run("ok", func(t *testing.T) {
		t.Parallel()
		cert := selfSigned(t, "turn.test")
		port, sni := iceTLSEcho(t, cert)
		target := net.JoinHostPort("turn.test", strconv.Itoa(port))
		srv := proxytest.Start(t, "socks5", "", "", func(tg string) (string, string) {
			if tg == target {
				return "tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
			}
			return "", ""
		})
		cfg := testConfig()
		cfg.Proxy = srv.URL
		roots := x509.NewCertPool()
		roots.AddCert(cert.Leaf)
		cfg.TLS = &tls.Config{RootCAs: roots}
		c, err := New(cfg)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })

		f, err := c.newTurnForward("turns", "turn.test", port)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()

		conn, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(f.port())))
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		frame := chanData(0x4000, []byte("ping"))
		if _, err := conn.Write(frame); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, len(frame))
		if _, err := io.ReadFull(conn, buf); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(buf, frame) {
			t.Fatalf("got %x, want %x", buf, frame)
		}
		if got := sni(); got != "turn.test" {
			t.Fatalf("SNI = %q, want turn.test", got)
		}
	})

	t.Run("wrongName", func(t *testing.T) {
		t.Parallel()
		cert := selfSigned(t, "other.test")
		port, _ := iceTLSEcho(t, cert)
		target := net.JoinHostPort("turn.test", strconv.Itoa(port))
		srv := proxytest.Start(t, "socks5", "", "", func(tg string) (string, string) {
			if tg == target {
				return "tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
			}
			return "", ""
		})
		var lb logBuf
		cfg := testConfig()
		cfg.Proxy = srv.URL
		cfg.Logger = slog.New(slog.NewTextHandler(&lb, &slog.HandlerOptions{Level: slog.LevelDebug}))
		c, err := New(cfg)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })

		f, err := c.newTurnForward("turns", "turn.test", port)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()

		conn, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(f.port())))
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		one := make([]byte, 1)
		if _, err := conn.Read(one); err != io.EOF {
			t.Fatalf("Read() = %v, want EOF", err)
		}
		if !strings.Contains(lb.String(), "turn_forward_failed") {
			t.Fatalf("log wants turn_forward_failed:\n%s", lb.String())
		}
	})
}

func TestTURNForward_Close(t *testing.T) {
	t.Parallel()

	setup := func(t *testing.T) (c *Client, ice *ICEConfig, addr string) {
		t.Helper()
		host, port := iceEcho(t)
		target := net.JoinHostPort("turn.test", strconv.Itoa(port))
		srv := proxytest.Start(t, "socks5", "", "", func(tg string) (string, string) {
			if tg == target {
				return "tcp", net.JoinHostPort(host, strconv.Itoa(port))
			}
			return "", ""
		})
		cfg := testConfig()
		cfg.Proxy = srv.URL
		c, err := New(cfg)
		if err != nil {
			t.Fatal(err)
		}
		ice, err = c.ICEConfig([]ExternalService{
			{Type: "turn", Host: "turn.test", Port: port, Transport: "tcp", Username: "u", Password: "p"},
		})
		if err != nil {
			t.Fatal(err)
		}
		if len(ice.Servers) != 1 {
			t.Fatalf("Servers = %+v, want one", ice.Servers)
		}
		addr = strings.TrimSuffix(strings.TrimPrefix(ice.Servers[0].URL, "turn:"), "?transport=tcp")
		return c, ice, addr
	}

	t.Run("endsLiveConn", func(t *testing.T) {
		t.Parallel()
		c, ice, addr := setup(t)
		t.Cleanup(func() { c.Close() })

		conn, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		frame := chanData(0x4000, []byte("hi"))
		if _, err := conn.Write(frame); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, len(frame))
		if _, err := io.ReadFull(conn, buf); err != nil {
			t.Fatal(err)
		}

		if err := ice.Close(); err != nil {
			t.Fatalf("Close: %v, want nil", err)
		}

		conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		one := make([]byte, 1)
		if _, err := conn.Read(one); err != io.EOF {
			t.Fatalf("Read() = %v, want EOF", err)
		}
		if _, err := net.DialTimeout("tcp", addr, 2*time.Second); err == nil {
			t.Fatal("port still open after Close")
		}
		if err := ice.Close(); err != nil {
			t.Fatalf("second Close: %v, want nil", err)
		}
	})

	t.Run("clientClose", func(t *testing.T) {
		t.Parallel()
		c, _, addr := setup(t)
		if err := c.Close(); err != nil {
			t.Fatal(err)
		}
		if _, err := net.DialTimeout("tcp", addr, 2*time.Second); err == nil {
			t.Fatal("port still open after Client.Close")
		}
	})
}

func TestTURNForward_AltServer(t *testing.T) {
	t.Parallel()

	first := chanData(0x4000, []byte("one"))
	alt := bytes.Join([][]byte{
		first,
		stunMsg(0x0113, errorCodeAttr(3, 0), altServerAttr("192.0.2.7", 3478)),
		chanData(0x4000, []byte("two")),
	}, nil)

	check := func(t *testing.T, lb *logBuf, f *turnForward) {
		t.Helper()
		conn, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(f.port())))
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		if _, err := conn.Write(alt); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, len(first))
		if _, err := io.ReadFull(conn, buf); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(buf, first) {
			t.Fatalf("got %x, want %x", buf, first)
		}
		conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		one := make([]byte, 1)
		if _, err := conn.Read(one); err != io.EOF {
			t.Fatalf("Read() = %v, want EOF", err)
		}
		if !strings.Contains(lb.String(), "turn_forward_alt_server") {
			t.Fatalf("log wants turn_forward_alt_server:\n%s", lb.String())
		}
		if strings.Contains(lb.String(), "192.0.2.7") {
			t.Fatalf("log holds the alternate server address:\n%s", lb.String())
		}
	}

	t.Run("turn", func(t *testing.T) {
		t.Parallel()
		host, port := iceEcho(t)
		target := net.JoinHostPort("turn.test", strconv.Itoa(port))
		srv := proxytest.Start(t, "socks5", "", "", func(tg string) (string, string) {
			if tg == target {
				return "tcp", net.JoinHostPort(host, strconv.Itoa(port))
			}
			return "", ""
		})
		var lb logBuf
		cfg := testConfig()
		cfg.Proxy = srv.URL
		cfg.Logger = slog.New(slog.NewTextHandler(&lb, &slog.HandlerOptions{Level: slog.LevelDebug}))
		c, err := New(cfg)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })

		f, err := c.newTurnForward("turn", "turn.test", port)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		check(t, &lb, f)
	})

	t.Run("turns", func(t *testing.T) {
		t.Parallel()
		cert := selfSigned(t, "turn.test")
		port, _ := iceTLSEcho(t, cert)
		target := net.JoinHostPort("turn.test", strconv.Itoa(port))
		srv := proxytest.Start(t, "socks5", "", "", func(tg string) (string, string) {
			if tg == target {
				return "tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
			}
			return "", ""
		})
		var lb logBuf
		cfg := testConfig()
		cfg.Proxy = srv.URL
		roots := x509.NewCertPool()
		roots.AddCert(cert.Leaf)
		cfg.TLS = &tls.Config{RootCAs: roots}
		cfg.Logger = slog.New(slog.NewTextHandler(&lb, &slog.HandlerOptions{Level: slog.LevelDebug}))
		c, err := New(cfg)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })

		f, err := c.newTurnForward("turns", "turn.test", port)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		check(t, &lb, f)
	})
}

func TestICEConfig_NoSecretsInLog(t *testing.T) {
	t.Parallel()
	var lb logBuf
	cfg := testConfig()
	cfg.Logger = slog.New(slog.NewTextHandler(&lb, &slog.HandlerOptions{Level: slog.LevelDebug}))
	c, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })

	svcs := []ExternalService{
		{Type: "turn", Host: "turn.example.net", Username: "secretuser", Password: "secretpass"},
		{Type: "turns", Host: "turns.example.net", Username: "secretuser2", Password: "secretpass2"},
	}
	ice, err := c.ICEConfig(svcs)
	if err != nil {
		t.Fatal(err)
	}
	defer ice.Close()
	s := lb.String()
	for _, secret := range []string{"secretuser", "secretpass", "secretuser2", "secretpass2"} {
		if strings.Contains(s, secret) {
			t.Fatalf("log holds a credential (%s):\n%s", secret, s)
		}
	}
	if !strings.Contains(s, "event=ice_service_kept") {
		t.Fatalf("log wants ice_service_kept:\n%s", s)
	}
}

func stuckHTTPProxy(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var conns []net.Conn
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			conns = append(conns, conn)
			mu.Unlock()
			go io.Copy(io.Discard, conn)
		}
	}()
	t.Cleanup(func() {
		ln.Close()
		mu.Lock()
		for _, c := range conns {
			c.Close()
		}
		mu.Unlock()
	})
	return "http://" + ln.Addr().String()
}

func TestTURNForward_CloseCancelsDial(t *testing.T) {
	t.Parallel()
	var lb logBuf
	cfg := testConfig()
	cfg.Proxy = stuckHTTPProxy(t)
	cfg.Logger = slog.New(slog.NewTextHandler(&lb, &slog.HandlerOptions{Level: slog.LevelDebug}))
	c, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })

	f, err := c.newTurnForward("turn", "turn.test", 3478)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(f.port())))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := conn.Write([]byte("x")); err != nil {
		t.Fatal(err)
	}
	time.Sleep(100 * time.Millisecond)

	start := time.Now()
	f.Close()
	for time.Now().Before(start.Add(3 * time.Second)) {
		if strings.Contains(lb.String(), "turn_forward_failed") {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	took := time.Since(start)
	if !strings.Contains(lb.String(), "turn_forward_failed") {
		t.Fatalf("dial did not end after Close within %s:\n%s", took, lb.String())
	}
	if took >= turnDialTimeout {
		t.Fatalf("Close took %s to cancel the dial, want well under turnDialTimeout (%s)", took, turnDialTimeout)
	}
}

func TestICEConfig_EndRace(t *testing.T) {
	t.Parallel()
	c, err := New(testConfig())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })

	c.mu.Lock()
	gen := c.iceGen
	c.mu.Unlock()

	c.mu.Lock()
	c.iceGen++
	c.mu.Unlock()

	s := &ICEConfig{c: c}
	got, err := c.iceRegister(s, gen)
	if got != nil || !errors.Is(err, ErrNotConnected) {
		t.Fatalf("iceRegister() = %v, %v, want nil, ErrNotConnected", got, err)
	}
	if !s.closed {
		t.Fatal("s not closed after losing the race")
	}
	c.mu.Lock()
	_, registered := c.iceSets[s]
	c.mu.Unlock()
	if registered {
		t.Fatal("s registered despite losing the race")
	}
}
