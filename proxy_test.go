// SPDX-License-Identifier: AGPL-3.0-only

package bisat

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/confund0/siproxygo-lib/internal/proxydial"
	"github.com/confund0/siproxygo-lib/internal/proxytest"
)

func TestProxy_NoLocalDNS(t *testing.T) {
	t.Parallel()
	srv := proxytest.Start(t, "socks5", "", "", func(target string) (string, string) {
		return "", ""
	})

	cfg := Config{JID: "alice@example.invalid/a", Password: "secret", Proxy: srv.URL}
	c, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := c.Connect(ctx); !errors.Is(err, proxydial.ErrTarget) || errors.Is(err, ErrProxy) {
		t.Fatalf("Connect: %v, want proxydial.ErrTarget, not ErrProxy", err)
	}
	want := []proxytest.Request{{Target: "example.invalid:5222", Name: true}}
	if got := srv.Requests(); !reflect.DeepEqual(got, want) {
		t.Fatalf("Requests() = %+v, want %+v", got, want)
	}
}

func TestRFC6120_4_9_3_19_RedirectThroughProxy(t *testing.T) {
	t.Parallel()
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
			conn.Close()
		}
	}()

	srv := proxytest.Start(t, "socks5", "", "", func(target string) (string, string) {
		return "tcp", ln.Addr().String()
	})
	cfg := testConfig()
	cfg.Proxy = srv.URL
	c, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	if _, _, _, stop, err := c.dialTLS(ctx, target{addr: "other.invalid:5333"}); err != nil {
		t.Fatal(err)
	} else {
		stop()
	}
	c.addr = "h.invalid:5223"
	if _, _, _, stop, err := c.dialTLS(ctx, target{}); err != nil {
		t.Fatal(err)
	} else {
		stop()
	}

	want := []proxytest.Request{
		{Target: "other.invalid:5333", Name: true},
		{Target: "h.invalid:5223", Name: true},
	}
	if got := srv.Requests(); !reflect.DeepEqual(got, want) {
		t.Fatalf("Requests() = %+v, want %+v", got, want)
	}
}

func TestNew_ProxyConfig(t *testing.T) {
	t.Parallel()
	cfg := testConfig()
	cfg.Proxy = "ftp://bad"
	if _, err := New(cfg); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("bad Proxy: err = %v, want ErrInvalidArgument", err)
	}

	cfg = testConfig()
	cfg.Proxy = "socks5://127.0.0.1:1"
	cfg.Dial = func(context.Context, string) (net.Conn, error) { return nil, errors.New("not used") }
	if _, err := New(cfg); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("Proxy with Dial: err = %v, want ErrInvalidArgument", err)
	}

	cfg = testConfig()
	cfg.Proxy = "socks5://127.0.0.1:1"
	cfg.DirectTLS = true
	if _, err := New(cfg); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("DirectTLS with Proxy, no Addr: err = %v, want ErrInvalidArgument", err)
	}

	rcfg := RegisterConfig{Domain: "example.net", Proxy: "ftp://bad"}
	if _, err := RegistrationForm(context.Background(), rcfg); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("RegisterConfig bad Proxy: err = %v, want ErrInvalidArgument", err)
	}

	rcfg = RegisterConfig{
		Domain: "example.net",
		Proxy:  "socks5://127.0.0.1:1",
		Dial:   func(context.Context, string) (net.Conn, error) { return nil, errors.New("not used") },
	}
	if _, err := RegistrationForm(context.Background(), rcfg); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("RegisterConfig Proxy with Dial: err = %v, want ErrInvalidArgument", err)
	}

	rcfg = RegisterConfig{Domain: "example.net", Proxy: "socks5://127.0.0.1:1", DirectTLS: true}
	if _, err := RegistrationForm(context.Background(), rcfg); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("RegisterConfig DirectTLS with Proxy, no Addr: err = %v, want ErrInvalidArgument", err)
	}
}

func TestProxy_UnreachableErrProxy(t *testing.T) {
	t.Parallel()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()

	var logs strings.Builder
	cfg := testConfig()
	cfg.Proxy = fmt.Sprintf("socks5://u:secret@%s", addr)
	cfg.Logger = slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	c, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cerr := c.Connect(ctx)
	if !errors.Is(cerr, ErrProxy) {
		t.Fatalf("Connect: %v, want ErrProxy", cerr)
	}
	if strings.Contains(cerr.Error(), "secret") {
		t.Fatalf("error text holds the password: %v", cerr)
	}
	if strings.Contains(logs.String(), "secret") {
		t.Fatalf("log holds the password:\n%s", logs.String())
	}
}
