// SPDX-License-Identifier: AGPL-3.0-only

package bisat

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/xml"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestRFC6120_13_7_2_PinAcceptsUntrusted(t *testing.T) {
	t.Parallel()
	connect := func(t *testing.T, directTLS bool, cert tls.Certificate, tlsCfg *tls.Config, pin string) (err, srvErr error) {
		t.Helper()
		p1, p2 := net.Pipe()
		defer p2.Close()
		done := make(chan error, 1)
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
						done <- terr
						return
					}
					if start, ok := tok.(xml.StartElement); ok && start.Name.Local == "starttls" {
						break
					}
				}
				conn.Write([]byte(`<proceed xmlns='urn:ietf:params:xml:ns:xmpp-tls'/>`))
			}
			srv := tls.Server(conn, &tls.Config{Certificates: []tls.Certificate{cert}, SessionTicketsDisabled: true})
			hErr := srv.Handshake()
			srv.Close()
			done <- hErr
		}()
		cfg := testConfig()
		cfg.DirectTLS = directTLS
		cfg.TLS = tlsCfg
		cfg.TLSPin = pin
		cfg.Dial = func(context.Context, string) (net.Conn, error) { return p1, nil }
		c, cerr := New(cfg)
		if cerr != nil {
			t.Fatal(cerr)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		err = c.Connect(ctx)
		select {
		case srvErr = <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("no server handshake result")
		}
		return err, srvErr
	}

	for _, directTLS := range []bool{false, true} {
		var ce *CertError

		cert := selfSigned(t, "example.net")
		err, srvErr := connect(t, directTLS, cert, nil, spkiHex(cert.Leaf))
		if errors.As(err, &ce) {
			t.Errorf("directTLS=%v: untrusted cert with matching pin: err = %v, want no *CertError", directTLS, err)
		}
		if srvErr != nil {
			t.Errorf("directTLS=%v: untrusted cert with matching pin: server handshake = %v, want nil", directTLS, srvErr)
		}

		cert2 := selfSigned(t, "other.net")
		roots2 := x509.NewCertPool()
		roots2.AddCert(cert2.Leaf)
		err, srvErr = connect(t, directTLS, cert2, &tls.Config{RootCAs: roots2}, spkiHex(cert2.Leaf))
		if errors.As(err, &ce) {
			t.Errorf("directTLS=%v: name mismatch with matching pin: err = %v, want no *CertError", directTLS, err)
		}
		if srvErr != nil {
			t.Errorf("directTLS=%v: name mismatch with matching pin: server handshake = %v, want nil", directTLS, srvErr)
		}
	}
}

func TestRFC6120_13_7_2_ValidChainAnyPin(t *testing.T) {
	t.Parallel()
	cert := selfSigned(t, "example.net")
	roots := x509.NewCertPool()
	roots.AddCert(cert.Leaf)
	p1, p2 := net.Pipe()
	defer p2.Close()
	done := make(chan error, 1)
	go func() {
		srv := tls.Server(p2, &tls.Config{Certificates: []tls.Certificate{cert}, SessionTicketsDisabled: true})
		done <- srv.Handshake()
		p2.Close()
	}()
	cfg := testConfig()
	cfg.DirectTLS = true
	cfg.TLS = &tls.Config{RootCAs: roots}
	cfg.TLSPin = strings.Repeat("0", 64)
	cfg.Dial = func(context.Context, string) (net.Conn, error) { return p1, nil }
	c, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	err = c.Connect(ctx)
	var ce *CertError
	if err == nil || errors.As(err, &ce) {
		t.Errorf("trusted cert with a non-matching pin: err = %v, want an error after the handshake, not a *CertError", err)
	}
	select {
	case srvErr := <-done:
		if srvErr != nil {
			t.Errorf("server handshake = %v, want nil", srvErr)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no server handshake result")
	}
}

func TestRFC6120_13_7_2_PinMismatch(t *testing.T) {
	t.Parallel()
	cert := selfSigned(t, "example.net")
	p1, p2 := net.Pipe()
	defer p2.Close()
	go func() {
		tls.Server(p2, &tls.Config{Certificates: []tls.Certificate{cert}, SessionTicketsDisabled: true}).Handshake()
		p2.Close()
	}()
	cfg := testConfig()
	cfg.DirectTLS = true
	cfg.TLSPin = strings.Repeat("0", 64)
	cfg.Dial = func(context.Context, string) (net.Conn, error) { return p1, nil }
	c, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	err = c.Connect(ctx)
	var ce *CertError
	if !errors.As(err, &ce) {
		t.Fatalf("Connect: err = %v, want *CertError", err)
	}
	if want := spkiHex(cert.Leaf); ce.SPKI != want {
		t.Errorf("CertError.SPKI = %s, want %s", ce.SPKI, want)
	}
	var verr *tls.CertificateVerificationError
	if !errors.As(err, &verr) {
		t.Errorf("Connect: err = %v, want a *tls.CertificateVerificationError in its chain", err)
	}
}

func TestRFC6120_13_7_2_NoPinCertError(t *testing.T) {
	t.Parallel()
	cert := selfSigned(t, "example.net")
	p1, p2 := net.Pipe()
	defer p2.Close()
	go func() {
		tls.Server(p2, &tls.Config{Certificates: []tls.Certificate{cert}, SessionTicketsDisabled: true}).Handshake()
		p2.Close()
	}()
	cfg := testConfig()
	cfg.DirectTLS = true
	cfg.Dial = func(context.Context, string) (net.Conn, error) { return p1, nil }
	c, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	err = c.Connect(ctx)
	var ce *CertError
	if !errors.As(err, &ce) {
		t.Fatalf("Connect: err = %v, want *CertError", err)
	}
	if want := spkiHex(cert.Leaf); ce.SPKI != want {
		t.Errorf("CertError.SPKI = %s, want %s", ce.SPKI, want)
	}
}

func TestTLSPin_InvalidArgument(t *testing.T) {
	t.Parallel()
	validPin := strings.Repeat("0", 64)

	cfg := testConfig()
	cfg.TLSPin = "xyz"
	if _, err := New(cfg); !errors.Is(err, ErrInvalidArgument) {
		t.Errorf("TLSPin not hex: err = %v, want ErrInvalidArgument", err)
	}

	cfg = testConfig()
	cfg.TLSPin = strings.Repeat("a", 62)
	if _, err := New(cfg); !errors.Is(err, ErrInvalidArgument) {
		t.Errorf("TLSPin 62 hex chars: err = %v, want ErrInvalidArgument", err)
	}

	cfg = testConfig()
	cfg.TLS = &tls.Config{InsecureSkipVerify: true}
	cfg.TLSPin = validPin
	if _, err := New(cfg); !errors.Is(err, ErrInvalidArgument) {
		t.Errorf("TLSPin with InsecureSkipVerify: err = %v, want ErrInvalidArgument", err)
	}

	cfg = testConfig()
	cfg.HTTPClient = &http.Client{Transport: stubRoundTripper{}}
	cfg.TLSPin = validPin
	if _, err := New(cfg); !errors.Is(err, ErrInvalidArgument) {
		t.Errorf("TLSPin with a non-*http.Transport RoundTripper: err = %v, want ErrInvalidArgument", err)
	}

	cfg = testConfig()
	cfg.HTTPClient = &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
	cfg.TLSPin = validPin
	if _, err := New(cfg); !errors.Is(err, ErrInvalidArgument) {
		t.Errorf("TLSPin with the app's HTTPClient already InsecureSkipVerify: err = %v, want ErrInvalidArgument", err)
	}

	cfg = testConfig()
	cfg.HTTPClient = &http.Client{Transport: &http.Transport{
		DialTLSContext: func(ctx context.Context, network, addr string) (net.Conn, error) { return nil, nil },
	}}
	cfg.TLSPin = validPin
	if _, err := New(cfg); !errors.Is(err, ErrInvalidArgument) {
		t.Errorf("TLSPin with the app's DialTLSContext: err = %v, want ErrInvalidArgument", err)
	}

	rcfg := RegisterConfig{Domain: "example.net", TLSPin: "xyz"}
	rcfg.Dial = func(context.Context, string) (net.Conn, error) {
		t.Fatal("dial called with a bad TLSPin")
		return nil, nil
	}
	if _, err := RegistrationForm(context.Background(), rcfg); !errors.Is(err, ErrInvalidArgument) {
		t.Errorf("RegistrationForm with a bad TLSPin: err = %v, want ErrInvalidArgument", err)
	}
}

func TestTLSPin_HTTPS(t *testing.T) {
	t.Parallel()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("ok"))
	}))
	defer srv.Close()
	spki := spkiHex(srv.Certificate())

	do := func(cfg Config) error {
		c, err := New(cfg)
		if err != nil {
			t.Fatal(err)
		}
		req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, srv.URL, nil)
		if err != nil {
			t.Fatal(err)
		}
		_, err = c.httpClient().Do(req)
		if err != nil {
			err = httpErr(err)
		}
		return err
	}

	cfg := testConfig()
	cfg.TLSPin = spki
	if err := do(cfg); err != nil {
		t.Errorf("matching pin: err = %v, want nil", err)
	}

	var ce *CertError
	cfg = testConfig()
	cfg.TLSPin = strings.Repeat("0", 64)
	if err := do(cfg); !errors.As(err, &ce) || ce.SPKI != spki {
		t.Errorf("wrong pin: err = %v, want *CertError{SPKI: %s}", err, spki)
	}

	cfg = testConfig()
	if err := do(cfg); !errors.As(err, &ce) || ce.SPKI != spki {
		t.Errorf("no pin: err = %v, want *CertError{SPKI: %s}", err, spki)
	}

	appHC := &http.Client{Transport: &http.Transport{}}
	cfg = testConfig()
	cfg.HTTPClient = appHC
	cfg.TLSPin = spki
	c, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}

	if tr := appHC.Transport.(*http.Transport); tr.TLSClientConfig != nil && tr.TLSClientConfig.InsecureSkipVerify {
		t.Errorf("TLSPin applied to the app's own Transport: %+v", tr.TLSClientConfig)
	} else if tr.TLSClientConfig != nil && tr.TLSClientConfig.VerifyConnection != nil {
		t.Errorf("our VerifyConnection installed on the app's own Transport")
	}
	if c.httpClient().Transport == appHC.Transport {
		t.Errorf("New reused the app's own Transport instead of a clone")
	}
}

func TestTLSPin_ResumedSessionChecked(t *testing.T) {
	t.Parallel()
	cert := selfSigned(t, "example.net")
	srvCfg := &tls.Config{Certificates: []tls.Certificate{cert}}
	cache := tls.NewLRUClientSessionCache(4)
	hs := func(pin string) (resumed bool, err error) {
		cfg := &tls.Config{ServerName: "example.net", ClientSessionCache: cache}
		p, perr := parsePin(pin)
		if perr != nil {
			t.Fatal(perr)
		}
		if err := applyPin(cfg, p, slog.New(slog.DiscardHandler)); err != nil {
			t.Fatal(err)
		}
		ln, lerr := net.Listen("tcp", "127.0.0.1:0")
		if lerr != nil {
			t.Fatal(lerr)
		}
		defer ln.Close()
		go func() {
			b, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			s := tls.Server(b, srvCfg)
			s.Handshake()
			s.Write([]byte("x"))
			s.Close()
		}()
		a, derr := net.Dial("tcp", ln.Addr().String())
		if derr != nil {
			t.Fatal(derr)
		}
		c := tls.Client(a, cfg)
		err = c.Handshake()
		if err == nil {
			c.Read(make([]byte, 1))
		}
		resumed = c.ConnectionState().DidResume
		c.Close()
		return resumed, err
	}

	pin := spkiHex(cert.Leaf)
	if _, err := hs(pin); err != nil {
		t.Fatalf("first handshake (matching pin): %v", err)
	}
	resumed, err := hs(pin)
	if err != nil {
		t.Fatalf("second handshake (matching pin): %v", err)
	}
	if !resumed {
		t.Fatal("second handshake did not resume: cannot test VerifyConnection on a resumed session")
	}

	resumed, err = hs(strings.Repeat("0", 64))
	var ce *CertError
	if !errors.As(err, &ce) {
		t.Fatalf("resumed=%v: wrong pin: err = %v, want *CertError", resumed, err)
	}
}
