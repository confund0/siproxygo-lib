// SPDX-License-Identifier: AGPL-3.0-only

package bisat

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestRFC6120_7_6_BoundJIDMismatch(t *testing.T) {
	t.Parallel()
	t.Run("legacy bind", func(t *testing.T) {
		t.Parallel()
		srv := newSMServer(t)
		srv.iq = func(inner string) (string, string) {
			if strings.Contains(inner, "xmpp-bind") {
				return "result", `<bind xmlns='urn:ietf:params:xml:ns:xmpp-bind'><jid>other@example.com/x</jid></bind>`
			}
			return "", ""
		}
		cfg := testConfig()
		cfg.JID = "test@example.com/x"
		c, _ := smClient(t, cfg, srv)
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		err := c.Connect(ctx)
		if !errors.Is(err, ErrAuth) {
			t.Fatalf("Connect = %v, want ErrAuth", err)
		}
		if !strings.Contains(err.Error(), "other@example.com") || !strings.Contains(err.Error(), "test@example.com") {
			t.Errorf("err %v, want both bare JIDs named", err)
		}
	})
	t.Run("Bind2", func(t *testing.T) {
		t.Parallel()
		cfg := bareConfig()
		cfg.JID = "test@example.net"
		c, err := New(cfg)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		c.omemo.backends = nil
		inline := `<inline><bind xmlns='urn:xmpp:bind:0'/></inline>`
		success := `<success xmlns='urn:xmpp:sasl:2'><bound xmlns='urn:xmpp:bind:0'/>` +
			`<authorization-identifier>other@example.net/x</authorization-identifier></success><stream:features/>`
		conn, _ := newSASL2Peer(t, inline, success, nil)
		sasl2TestOpen(c, conn)
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		err = c.Connect(ctx)
		if !errors.Is(err, ErrAuth) {
			t.Fatalf("Connect = %v, want ErrAuth", err)
		}
		if !strings.Contains(err.Error(), "other@example.net") || !strings.Contains(err.Error(), "test@example.net") {
			t.Errorf("err %v, want both bare JIDs named", err)
		}
	})
}

func saslMechNames(c *Client, pw string) []string {
	mechs := c.saslMechanisms(pw)
	names := make([]string, len(mechs))
	for i, m := range mechs {
		names[i] = m.Name
	}
	return names
}

func TestXEP0178_2_MechanismOrder(t *testing.T) {
	t.Parallel()
	cert := selfSigned(t, "example.net")
	getCert := func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return &cert, nil }
	for _, tc := range []struct {
		name string
		edit func(*Config)
		pw   string
		want []string
	}{
		{"cert (Certificates) + pw", func(c *Config) {
			c.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
		}, "secret", []string{"SCRAM-SHA-256-PLUS", "SCRAM-SHA-256"}},
		{"cert (GetClientCertificate) + no pw", func(c *Config) {
			c.TLS = &tls.Config{GetClientCertificate: getCert}
			c.Password = ""
		}, "", []string{"EXTERNAL"}},
		{"no cert + pw", func(c *Config) {}, "secret",
			[]string{"SCRAM-SHA-256-PLUS", "SCRAM-SHA-256"}},
		{"no cert + pw + AllowSHA1", func(c *Config) { c.AllowSHA1 = true }, "secret",
			[]string{"SCRAM-SHA-256-PLUS", "SCRAM-SHA-256", "SCRAM-SHA-1-PLUS", "SCRAM-SHA-1"}},
		{"cert + pw + AllowSHA1", func(c *Config) {
			c.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
			c.AllowSHA1 = true
		}, "secret", []string{"SCRAM-SHA-256-PLUS", "SCRAM-SHA-256", "SCRAM-SHA-1-PLUS", "SCRAM-SHA-1"}},
	} {
		cfg := testConfig()
		tc.edit(&cfg)
		c, err := New(cfg)
		if err != nil {
			t.Fatalf("%s: New: %v", tc.name, err)
		}
		if got := saslMechNames(c, tc.pw); !slices.Equal(got, tc.want) {
			t.Errorf("%s: mechanisms = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestXEP0178_2_NewNeedsPasswordOrCert(t *testing.T) {
	t.Parallel()
	cert := selfSigned(t, "example.net")
	cfg := testConfig()
	cfg.Password = ""
	if _, err := New(cfg); !errors.Is(err, ErrInvalidArgument) {
		t.Errorf("no password, no cert: err = %v, want ErrInvalidArgument", err)
	}
	cfg.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	if _, err := New(cfg); err != nil {
		t.Errorf("Certificates set, no password: New failed: %v", err)
	}
	cfg.TLS = &tls.Config{GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return &cert, nil }}
	if _, err := New(cfg); err != nil {
		t.Errorf("GetClientCertificate set, no password: New failed: %v", err)
	}
}

func TestXEP0178_2_CertInDirectTLS(t *testing.T) {
	t.Parallel()
	cert := selfSigned(t, "example.net")
	clientCert := selfSigned(t, "juliet")
	roots := x509.NewCertPool()
	roots.AddCert(cert.Leaf)
	p1, p2 := net.Pipe()
	var written bytes.Buffer
	copyDone := make(chan struct{})
	peerCert := make(chan *x509.Certificate, 1)
	go func() {
		srv := tls.Server(p2, &tls.Config{
			Certificates:           []tls.Certificate{cert},
			ClientAuth:             tls.RequireAnyClientCert,
			SessionTicketsDisabled: true,
		})
		if err := srv.Handshake(); err != nil {
			peerCert <- nil
			close(copyDone)
			return
		}
		cs := srv.ConnectionState()
		if len(cs.PeerCertificates) > 0 {
			peerCert <- cs.PeerCertificates[0]
		} else {
			peerCert <- nil
		}

		srv.Write([]byte(`<?xml version='1.0'?><stream:stream xmlns='jabber:client' ` +
			`xmlns:stream='http://etherx.jabber.org/streams' id='s1' from='example.net' version='1.0'>` +
			`<stream:features><mechanisms xmlns='urn:ietf:params:xml:ns:xmpp-sasl'>` +
			`<mechanism>EXTERNAL</mechanism><mechanism>SCRAM-SHA-256</mechanism></mechanisms></stream:features>`))
		buf := make([]byte, 4096)
		for {
			n, rerr := srv.Read(buf)
			written.Write(buf[:n])
			if rerr != nil || strings.Contains(written.String(), "<auth") {
				break
			}
		}
		close(copyDone)
	}()
	cfg := testConfig()
	cfg.Password = ""
	cfg.DirectTLS = true
	cfg.TLS = &tls.Config{RootCAs: roots, Certificates: []tls.Certificate{clientCert}}
	cfg.Dial = func(context.Context, string) (net.Conn, error) { return p1, nil }
	c, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	connDone := make(chan error, 1)
	go func() { connDone <- c.Connect(ctx) }()

	got := <-peerCert
	if got == nil || !bytes.Equal(got.Raw, clientCert.Leaf.Raw) {
		t.Errorf("server did not see the client cert")
	}

	<-copyDone
	p2.Close()
	p1.Close()
	<-connDone
	s := written.String()
	if !strings.Contains(s, `mechanism="EXTERNAL"`) {
		t.Errorf("want <auth mechanism=EXTERNAL>, got %q", s)
	}
	if !strings.Contains(s, ">=</auth>") {
		t.Errorf("want \"=\" as the EXTERNAL content (no authzid), got %q", s)
	}
}

func TestRFC6120_7_6_BoundJIDMismatchNoResume(t *testing.T) {
	cfg := bareConfig()
	cfg.JID = "test@example.net"
	c, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	c.omemo.backends = nil
	inline := `<inline><sm xmlns='urn:xmpp:sm:3'/></inline><inline><bind xmlns='urn:xmpp:bind:0'>` +
		`<inline><feature var='urn:xmpp:sm:3'/></inline></bind></inline>`
	success := `<success xmlns='urn:xmpp:sasl:2'><bound xmlns='urn:xmpp:bind:0'>` +
		`<enabled xmlns='urn:xmpp:sm:3' id='smX' resume='true'/></bound>` +
		`<authorization-identifier>other@example.net/x</authorization-identifier></success><stream:features/>`
	conn, _ := newSASL2Peer(t, inline, success, nil)
	sasl2TestOpen(c, conn)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := c.Connect(ctx); !errors.Is(err, ErrAuth) {
		t.Fatalf("Connect 1 = %v, want ErrAuth", err)
	}

	inline2 := `<inline><sm xmlns='urn:xmpp:sm:3'/></inline>`
	success2 := `<success xmlns='urn:xmpp:sasl:2'><resumed xmlns='urn:xmpp:sm:3' previd='smX' h='0'/></success>`
	conn2, p2 := newSASL2Peer(t, inline2, success2, nil)
	sasl2TestOpen(c, conn2)
	err = c.Connect(ctx)
	if err == nil {
		p2.mu.Lock()
		w := p2.written.String()
		p2.mu.Unlock()
		t.Errorf("Connect 2 resumed the wrong account's session; written: %.300q", w)
	}
}
