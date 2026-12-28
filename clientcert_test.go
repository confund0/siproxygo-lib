// SPDX-License-Identifier: AGPL-3.0-only

package bisat

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/xml"
	"errors"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

func TestClientCert_AlertStopsRetry(t *testing.T) {
	t.Parallel()
	run := func(t *testing.T, directTLS bool) {
		t.Helper()
		cert := selfSigned(t, "example.net")
		clientCert := selfSigned(t, "juliet")
		p1, p2 := net.Pipe()
		srvErrCh := make(chan error, 1)
		go func() {
			conn := net.Conn(p2)
			if !directTLS {
				conn.Write([]byte(`<?xml version='1.0'?><stream:stream xmlns='jabber:client' ` +
					`xmlns:stream='http://etherx.jabber.org/streams' id='s1' from='example.net' version='1.0'>` +
					`<stream:features><starttls xmlns='urn:ietf:params:xml:ns:xmpp-tls'><required/></starttls></stream:features>`))
				d := xml.NewDecoder(conn)
				for {
					tok, terr := d.Token()
					if terr != nil {
						srvErrCh <- terr
						return
					}
					if start, ok := tok.(xml.StartElement); ok && start.Name.Local == "starttls" {
						break
					}
				}
				conn.Write([]byte(`<proceed xmlns='urn:ietf:params:xml:ns:xmpp-tls'/>`))
			}
			srv := tls.Server(conn, &tls.Config{
				Certificates: []tls.Certificate{cert},
				ClientAuth:   tls.RequireAndVerifyClientCert,
				ClientCAs:    x509.NewCertPool(),
			})
			srvErrCh <- srv.Handshake()
			srv.Close()
		}()

		roots := x509.NewCertPool()
		roots.AddCert(cert.Leaf)
		cfg := testConfig()
		cfg.DirectTLS = directTLS
		cfg.TLS = &tls.Config{RootCAs: roots, Certificates: []tls.Certificate{clientCert}}
		var dials atomic.Int32
		cfg.Dial = func(context.Context, string) (net.Conn, error) {
			dials.Add(1)
			return p1, nil
		}
		c, err := New(cfg)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })

		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		connErr := c.Connect(ctx)

		select {
		case <-srvErrCh:
		case <-time.After(5 * time.Second):
			t.Fatal("no server handshake result")
		}

		if !errors.Is(connErr, ErrClientCert) {
			t.Fatalf("Connect = %v, want ErrClientCert", connErr)
		}
		var ac tls.AlertError
		if !errors.As(connErr, &ac) {
			t.Fatalf("Connect = %v, want a tls.AlertError in the chain", connErr)
		}
		if ac != 48 {
			t.Errorf("alert = %d, want 48 (unknown_ca)", ac)
		}
		c.mu.Lock()
		st := c.state
		c.mu.Unlock()
		if st != StateFailed {
			t.Errorf("state = %s, want StateFailed", st)
		}
		if n := dials.Load(); n != 1 {
			t.Errorf("dials = %d, want 1 (no second dial)", n)
		}
	}
	t.Run("STARTTLS", func(t *testing.T) { t.Parallel(); run(t, false) })
	t.Run("direct TLS", func(t *testing.T) { t.Parallel(); run(t, true) })
}

func TestClientCert_AlertTable(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		code uint8
		text string
		want bool
	}{
		{"bad_certificate", 42, "bad certificate", true},
		{"unsupported_certificate", 43, "unsupported certificate", true},
		{"certificate_revoked", 44, "revoked certificate", true},
		{"certificate_expired", 45, "expired certificate", true},
		{"certificate_unknown", 46, "unknown certificate", true},
		{"unknown_ca", 48, "unknown certificate authority", true},
		{"certificate_required", 116, "certificate required", true},
		{"handshake_failure", 40, "handshake failure", false},
	} {
		err := error(&net.OpError{Op: "remote error", Err: errors.New("tls: " + tc.text)})
		ac, ok := clientCertAlert(err)
		if ok != tc.want {
			t.Errorf("%s: ok = %v, want %v", tc.name, ok, tc.want)
			continue
		}
		if ok && ac != tls.AlertError(tc.code) {
			t.Errorf("%s: alert = %d, want %d", tc.name, ac, tc.code)
		}
	}

	local := error(&net.OpError{Op: "local error", Err: errors.New("tls: bad certificate")})
	if _, ok := clientCertAlert(local); ok {
		t.Error("local alert: ok = true, want false")
	}
}
