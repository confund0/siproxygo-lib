// SPDX-License-Identifier: AGPL-3.0-only

package bisat

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/xml"
	"errors"
	"net"
	"testing"
	"time"
)

func TestXEP0368_3_NoStartTLSOverDirectTLS(t *testing.T) {
	t.Parallel()
	cert := selfSigned(t, "example.net")
	roots := x509.NewCertPool()
	roots.AddCert(cert.Leaf)
	p1, p2 := net.Pipe()
	defer p2.Close()
	next := make(chan string, 1)
	go func() {
		srv := tls.Server(p2, &tls.Config{Certificates: []tls.Certificate{cert}, SessionTicketsDisabled: true})
		if err := srv.Handshake(); err != nil {
			next <- ""
			return
		}
		srv.Write([]byte(`<?xml version='1.0'?><stream:stream xmlns='jabber:client' ` +
			`xmlns:stream='http://etherx.jabber.org/streams' id='s1' from='example.net' version='1.0'>` +
			`<stream:features>` +
			`<starttls xmlns='urn:ietf:params:xml:ns:xmpp-tls'><required/></starttls>` +
			`<mechanisms xmlns='urn:ietf:params:xml:ns:xmpp-sasl'>` +
			`<mechanism>SCRAM-SHA-256</mechanism></mechanisms></stream:features>`))
		d := xml.NewDecoder(srv)
		for {
			tok, err := d.Token()
			if err != nil {
				next <- ""
				return
			}
			if start, ok := tok.(xml.StartElement); ok && start.Name.Local != "stream" {
				next <- start.Name.Local
				return
			}
		}
	}()
	cfg := testConfig()
	cfg.DirectTLS = true
	cfg.TLS = &tls.Config{RootCAs: roots}
	cfg.Dial = func(context.Context, string) (net.Conn, error) { return p1, nil }
	c, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	res := make(chan error, 1)
	go func() { res <- c.Connect(ctx) }()
	select {
	case name := <-next:
		if name != "auth" {
			t.Errorf("first client stanza after direct TLS is %q, want auth (no STARTTLS)", name)
		}
	case <-ctx.Done():
		t.Fatal("no stanza from client")
	}
	c.Close()
	<-res
}

func TestXEP0368_6_SharedTLSSetup(t *testing.T) {
	t.Parallel()
	cert := selfSigned(t, "example.net")
	roots := x509.NewCertPool()
	roots.AddCert(cert.Leaf)

	connect := func(t *testing.T, directTLS bool, tlsCfg *tls.Config) (sni string, err error) {
		t.Helper()
		p1, p2 := net.Pipe()
		defer p2.Close()
		snis := make(chan string, 1)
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
						snis <- ""
						return
					}
					if start, ok := tok.(xml.StartElement); ok && start.Name.Local == "starttls" {
						break
					}
				}
				conn.Write([]byte(`<proceed xmlns='urn:ietf:params:xml:ns:xmpp-tls'/>`))
			}
			srv := tls.Server(conn, &tls.Config{
				Certificates:           []tls.Certificate{cert},
				SessionTicketsDisabled: true,
				GetConfigForClient: func(h *tls.ClientHelloInfo) (*tls.Config, error) {
					snis <- h.ServerName
					return nil, nil
				},
			})
			srv.Handshake()
			srv.Close()
		}()
		cfg := testConfig()
		cfg.DirectTLS = directTLS
		cfg.TLS = tlsCfg
		cfg.Dial = func(context.Context, string) (net.Conn, error) { return p1, nil }
		c, cerr := New(cfg)
		if cerr != nil {
			t.Fatal(cerr)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		err = c.Connect(ctx)
		select {
		case sni = <-snis:
		case <-time.After(2 * time.Second):
			t.Fatal("no ClientHello")
		}
		return sni, err
	}

	for _, directTLS := range []bool{false, true} {
		var verr *tls.CertificateVerificationError

		sni, err := connect(t, directTLS, nil)
		if sni != "example.net" {
			t.Errorf("directTLS=%v: SNI %q, want example.net", directTLS, sni)
		}
		if !errors.As(err, &verr) {
			t.Errorf("directTLS=%v: untrusted cert err = %v, want a CertificateVerificationError", directTLS, err)
		}

		sni, err = connect(t, directTLS, &tls.Config{RootCAs: roots})
		if sni != "example.net" {
			t.Errorf("directTLS=%v: SNI %q, want example.net", directTLS, sni)
		}
		if err == nil || errors.As(err, &verr) {
			t.Errorf("directTLS=%v: trusted cert: err = %v, want an error after the handshake", directTLS, err)
		}
	}
}
