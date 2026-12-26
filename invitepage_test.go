// SPDX-License-Identifier: AGPL-3.0-only

package bisat

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/confund0/siproxygo-lib/internal/proxydial"
	"github.com/confund0/siproxygo-lib/internal/proxytest"
)

func newInvitePageSrv(t *testing.T, handler http.HandlerFunc) (*httptest.Server, inviteNet) {
	t.Helper()
	srv := httptest.NewTLSServer(handler)
	t.Cleanup(srv.Close)
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	n := inviteNet{
		roots: pool,
		dial: func(ctx context.Context, _, addr string) (net.Conn, error) {
			if addr != "invite.example.com:443" {
				return nil, errors.New(addr)
			}
			return (&net.Dialer{}).DialContext(ctx, "tcp", srv.Listener.Addr().String())
		},
	}
	return srv, n
}

func TestInvitePage_LinkHeader(t *testing.T) {
	t.Parallel()
	_, n := newInvitePageSrv(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodHead {
			t.Errorf("method = %s, want HEAD", r.Method)
		}
		w.Header().Add("Link", `<https://invite.example.com/x>; rel="alternate", <xmpp:alice@example.com?roster;preauth=TOKEN;ibr=y>; rel="alternate"`)
	})
	a, err := fetchInvitePage(context.Background(), "https://invite.example.com/i", n, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	if a.Kind != AddressPerson || a.Action != ActionRoster || a.Preauth != "TOKEN" || !a.IBR {
		t.Fatalf("Address = %+v, want person/roster Preauth TOKEN IBR true", a)
	}
}

func TestInvitePage_FirstXMPPLink(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name   string
		values []string
		want   string
	}{
		{"two entries one value", []string{`<https://a>; rel="alternate", <xmpp:a@example.com>`}, "xmpp:a@example.com"},
		{"two values second holds it", []string{`<https://a>`, `<xmpp:b@example.com>`}, "xmpp:b@example.com"},
		{"quoted param holds a fake entry", []string{`<https://invite.example.com/x>; title="a, <xmpp:evil@example.com>", <xmpp:real@example.com>`}, "xmpp:real@example.com"},
		{"escaped quote in a param", []string{`<https://invite.example.com/x>; title="a \" , b", <xmpp:real@example.com>`}, "xmpp:real@example.com"},
		{"uppercase scheme", []string{`<XMPP:a@example.com>`}, "XMPP:a@example.com"},
		{"no xmpp entry", []string{`<https://a>`}, ""},
		{"no closing bracket", []string{`<xmpp:a@example.com`}, ""},
		{"empty value", []string{""}, ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := firstXMPPLink(tc.values); got != tc.want {
				t.Fatalf("firstXMPPLink(%q) = %q, want %q", tc.values, got, tc.want)
			}
		})
	}
}

func TestInvitePage_NoLink(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name   string
		header http.Header
	}{
		{"no Link header", nil},
		{"only https entries", http.Header{"Link": {`<https://a>; rel="alternate"`}}},
		{"first xmpp entry has no address", http.Header{"Link": {`<xmpp:?message;body=Hi>, <xmpp:good@example.com>`}}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, n := newInvitePageSrv(t, func(w http.ResponseWriter, r *http.Request) {
				for k, vs := range tc.header {
					for _, v := range vs {
						w.Header().Add(k, v)
					}
				}
			})
			_, err := fetchInvitePage(context.Background(), "https://invite.example.com/x", n, slog.New(slog.DiscardHandler))
			if !errors.Is(err, ErrNoInviteLink) {
				t.Fatalf("err = %v, want ErrNoInviteLink", err)
			}
		})
	}
}

func TestInvitePage_Status(t *testing.T) {
	t.Parallel()
	for _, status := range []int{404, 405} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			t.Parallel()
			_, n := newInvitePageSrv(t, func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(status)
			})
			_, err := fetchInvitePage(context.Background(), "https://invite.example.com/x", n, slog.New(slog.DiscardHandler))
			if !errors.Is(err, ErrNoInviteLink) {
				t.Fatalf("status %d: err = %v, want ErrNoInviteLink", status, err)
			}
		})
	}
	t.Run("redirect never followed", func(t *testing.T) {
		t.Parallel()
		var otherHit int
		_, n := newInvitePageSrv(t, func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/other" {
				otherHit++
				w.Header().Add("Link", `<xmpp:a@example.com>`)
				return
			}
			w.Header().Set("Location", "/other")
			w.WriteHeader(http.StatusFound)
		})
		_, err := fetchInvitePage(context.Background(), "https://invite.example.com/x", n, slog.New(slog.DiscardHandler))
		if !errors.Is(err, ErrNoInviteLink) {
			t.Fatalf("302: err = %v, want ErrNoInviteLink", err)
		}
		if otherHit != 0 {
			t.Fatalf("redirect target was requested %d times, want 0", otherHit)
		}
	})
}

func TestInvitePage_Timeout(t *testing.T) {
	t.Parallel()
	block := make(chan struct{})
	_, n := newInvitePageSrv(t, func(w http.ResponseWriter, r *http.Request) {
		<-block
	})
	t.Cleanup(func() { close(block) })

	start := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	_, err := fetchInvitePage(ctx, "https://invite.example.com/x", n, slog.New(slog.DiscardHandler))
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v, want context.DeadlineExceeded", err)
	}
	if d := time.Since(start); d >= 4*time.Second {
		t.Fatalf("fetchInvitePage took %v, want under 4s", d)
	}
}

func TestInvitePage_NotEligible(t *testing.T) {
	t.Parallel()
	n := inviteNet{dial: func(context.Context, string, string) (net.Conn, error) {
		t.Error("dial called for a link that is not an invite page")
		return nil, errors.New("not reached")
	}}
	for _, in := range []string{
		"xmpp:a@example.com",
		"http://invite.example.com/x",
		"https://127.0.0.1/x",
		"https://invite.example.com/#x",
	} {
		_, err := fetchInvitePage(context.Background(), in, n, slog.New(slog.DiscardHandler))
		if !errors.Is(err, ErrInvalidArgument) {
			t.Fatalf("fetchInvitePage(%q): err = %v, want ErrInvalidArgument", in, err)
		}
	}
}

func TestInvitePage_PublicAddr(t *testing.T) {
	t.Parallel()
	falseFor := []string{
		"127.0.0.1", "10.1.2.3", "172.16.0.1", "192.168.1.1", "169.254.1.1",
		"0.0.0.0", "100.64.0.1", "255.255.255.255",
		"::1", "::", "fe80::1", "fc00::1", "fd12::1", "fec0::1",
		"::ffff:127.0.0.1", "::ffff:192.168.0.1", "ff02::1",
	}
	for _, s := range falseFor {
		if publicAddr(mustParseAddr(t, s)) {
			t.Errorf("publicAddr(%s) = true, want false", s)
		}
	}
	trueFor := []string{"8.8.8.8", "203.0.113.5", "2001:4860:4860::8888"}
	for _, s := range trueFor {
		if !publicAddr(mustParseAddr(t, s)) {
			t.Errorf("publicAddr(%s) = false, want true", s)
		}
	}
}

func TestInvitePage_RefusesLocalAddress(t *testing.T) {
	t.Parallel()
	ln, err := net.ListenTCP("tcp", &net.TCPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	n := newInviteNet(nil)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if _, derr := n.dial(ctx, "tcp", ln.Addr().String()); !errors.Is(derr, errLocalAddress) {
		t.Fatalf("dial(%s) = %v, want errLocalAddress", ln.Addr(), derr)
	}

	_, port, _ := net.SplitHostPort(ln.Addr().String())
	if _, derr := n.dial(ctx, "tcp", "localhost:"+port); !errors.Is(derr, errLocalAddress) {
		t.Fatalf("dial(localhost:%s) = %v, want errLocalAddress", port, derr)
	}

	if serr := ln.SetDeadline(time.Now().Add(200 * time.Millisecond)); serr != nil {
		t.Fatal(serr)
	}
	if conn, aerr := ln.Accept(); aerr == nil {
		conn.Close()
		t.Fatal("listener accepted a connection: the refused dial still connected")
	}
}

func TestInvitePage_ThroughProxy(t *testing.T) {
	t.Parallel()
	for _, scheme := range []string{"socks5", "http"} {
		t.Run(scheme, func(t *testing.T) {
			t.Parallel()
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Add("Link", `<xmpp:alice@example.com?roster>`)
			}))
			t.Cleanup(srv.Close)
			pool := x509.NewCertPool()
			pool.AddCert(srv.Certificate())

			proxy := proxytest.Start(t, scheme, "", "", func(target string) (string, string) {
				if target != "invite.example.com:443" {
					return "", ""
				}
				return "tcp", srv.Listener.Addr().String()
			})
			d, err := proxydial.New(proxy.URL)
			if err != nil {
				t.Fatal(err)
			}
			n := newInviteNet(d)
			n.roots = pool

			a, ferr := fetchInvitePage(context.Background(), "https://invite.example.com/x", n, slog.New(slog.DiscardHandler))
			if ferr != nil {
				t.Fatal(ferr)
			}
			if a.JID != "alice@example.com" {
				t.Fatalf("Address = %+v, want alice@example.com", a)
			}
			want := []proxytest.Request{{Target: "invite.example.com:443", Name: true}}
			if got := proxy.Requests(); !reflect.DeepEqual(got, want) {
				t.Fatalf("Requests() = %+v, want %+v", got, want)
			}
		})
	}
}

func TestInvitePage_ProxyDown(t *testing.T) {
	t.Parallel()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, ferr := FetchInvitePage(ctx, "https://invite.example.com/x", "socks5://"+addr); !errors.Is(ferr, ErrProxy) {
		t.Fatalf("closed proxy port: err = %v, want ErrProxy", ferr)
	}
	if _, ferr := FetchInvitePage(ctx, "https://invite.example.com/x", "ftp://x"); !errors.Is(ferr, ErrInvalidArgument) {
		t.Fatalf("bad proxy scheme: err = %v, want ErrInvalidArgument", ferr)
	}
}

func TestInvitePage_NoServerBytesInError(t *testing.T) {
	t.Parallel()
	_, n := newInvitePageSrv(t, func(w http.ResponseWriter, r *http.Request) {
		conn, buf, err := http.NewResponseController(w).Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		buf.WriteString("PAYLOADSTATUS" + strings.Repeat("B", 2000) + "\r\n\r\n")
		buf.Flush()
	})
	_, err := fetchInvitePage(context.Background(), "https://invite.example.com/x", n, slog.New(slog.DiscardHandler))
	if err == nil || strings.Contains(err.Error(), "PAYLOAD") {
		t.Fatalf("error = %v, want one with no server bytes", err)
	}
}

func TestInvitePage_NoLinkInErrors(t *testing.T) {
	t.Parallel()
	const link = "https://invite.example.com/TOKEN123"

	n1 := inviteNet{dial: func(context.Context, string, string) (net.Conn, error) {
		return nil, errors.New("dial refused")
	}}
	if _, err := fetchInvitePage(context.Background(), link, n1, slog.New(slog.DiscardHandler)); err == nil || strings.Contains(err.Error(), "TOKEN123") {
		t.Fatalf("dial error = %v, holds the token", err)
	}

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	t.Cleanup(srv.Close)
	n2 := inviteNet{dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", srv.Listener.Addr().String())
	}}
	_, err2 := fetchInvitePage(context.Background(), link, n2, slog.New(slog.DiscardHandler))
	var cv *tls.CertificateVerificationError
	if !errors.As(err2, &cv) {
		t.Fatalf("TLS error = %v, want *tls.CertificateVerificationError", err2)
	}
	if strings.Contains(err2.Error(), "TOKEN123") {
		t.Fatalf("TLS error holds the token: %v", err2)
	}

	_, n3 := newInvitePageSrv(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	})
	err3 := func() error {
		_, err := fetchInvitePage(context.Background(), link, n3, slog.New(slog.DiscardHandler))
		return err
	}()
	if !errors.Is(err3, ErrNoInviteLink) || strings.Contains(err3.Error(), "TOKEN123") {
		t.Fatalf("404 error = %v, want ErrNoInviteLink with no token", err3)
	}
}

func TestInvitePage_LogsHostOnly(t *testing.T) {
	t.Parallel()
	_, n := newInvitePageSrv(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Add("Link", `<xmpp:alice@example.com?roster>`)
	})
	var buf bytes.Buffer
	log := slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	if _, err := fetchInvitePage(context.Background(), "https://invite.example.com/TOKEN123?k=SECRET", n, log); err != nil {
		t.Fatal(err)
	}
	s := buf.String()
	if !strings.Contains(s, "invite.example.com") {
		t.Fatalf("log = %q, want invite.example.com", s)
	}
	if strings.Contains(s, "TOKEN123") || strings.Contains(s, "SECRET") {
		t.Fatalf("log holds the path or query: %q", s)
	}
}

func TestInvitePage_IgnoresEnvironmentProxy(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	t.Setenv("HTTPS_PROXY", "http://"+addr)

	_, n := newInvitePageSrv(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Add("Link", `<xmpp:alice@example.com?roster>`)
	})
	if _, err := fetchInvitePage(context.Background(), "https://invite.example.com/x", n, slog.New(slog.DiscardHandler)); err != nil {
		t.Fatal(err)
	}
}

func mustParseAddr(t *testing.T, s string) netip.Addr {
	t.Helper()
	addr, err := netip.ParseAddr(s)
	if err != nil {
		t.Fatalf("parse %q: %v", s, err)
	}
	return addr
}
