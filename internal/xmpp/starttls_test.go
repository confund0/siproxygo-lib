// Copyright 2016 The Mellium Contributors.
// Use of this source code is governed by the BSD 2-clause
// license that can be found in the LICENSE file.

package xmpp_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/confund0/siproxygo-lib/internal/xmpp"
	"github.com/confund0/siproxygo-lib/internal/xmpp/internal/ns"
	"github.com/confund0/siproxygo-lib/internal/xmpp/internal/xmpptest"
	"github.com/confund0/siproxygo-lib/internal/xmpp/jid"
)

func TestStartTLSList(t *testing.T) {
	stls := xmpp.StartTLS(nil)
	var b bytes.Buffer
	e := xml.NewEncoder(&b)
	start := xml.StartElement{Name: xml.Name{Space: ns.StartTLS, Local: "starttls"}}
	r, err := stls.List(context.Background(), e, start)
	switch {
	case err != nil:
		t.Fatal(err)
	case !r:
		t.Error("Expected StartTLS listing to be required")
	}
	if err = e.Flush(); err != nil {
		t.Fatal(err)
	}

	d := xml.NewDecoder(&b)
	tok, err := d.Token()
	if err != nil {
		t.Fatal(err)
	}
	se := tok.(xml.StartElement)
	switch {
	case se.Name != xml.Name{Space: ns.StartTLS, Local: "starttls"}:
		t.Errorf("Expected starttls to start with %+v token but got %+v", ns.StartTLS, se.Name)
	case len(se.Attr) != 1:
		t.Errorf("Expected starttls start element to have 1 attribute (xmlns), but got %+v", se.Attr)
	}
	tok, err = d.Token()
	if err != nil {
		t.Fatal(err)
	}
	reqStart := tok.(xml.StartElement)
	switch {
	case reqStart.Name != xml.Name{Space: ns.StartTLS, Local: "required"}:
		t.Errorf("Expected required start element but got %+v", se)
	case len(reqStart.Attr) > 0:
		t.Errorf("Expected starttls required to have no attributes but got %d", len(reqStart.Attr))
	}
	tok, err = d.Token()
	if err != nil {
		t.Fatal(err)
	}
	ee := tok.(xml.EndElement)
	switch {
	case reqStart.Name != xml.Name{Space: ns.StartTLS, Local: "required"}:
		t.Errorf("Expected required end element but got %+v", ee)
	}
	tok, err = d.Token()
	if err != nil {
		t.Fatal(err)
	}
	ee = tok.(xml.EndElement)
	switch {
	case se.Name != xml.Name{Space: ns.StartTLS, Local: "starttls"}:
		t.Errorf("Expected starttls end element but got %+v", ee)
	}
}

func TestStartTLSParse(t *testing.T) {
	stls := xmpp.StartTLS(nil)
	for i, test := range [...]struct {
		msg string
		req bool
		err bool
	}{
		0: {`<starttls xmlns="urn:ietf:params:xml:ns:xmpp-tls"/>`, false, false},
		1: {`<starttls xmlns="urn:ietf:params:xml:ns:xmpp-tls"></starttls>`, false, false},
		2: {`<starttls xmlns="urn:ietf:params:xml:ns:xmpp-tls"><required/></starttls>`, true, false},
		3: {`<starttls xmlns="urn:ietf:params:xml:ns:xmpp-tls"><required></required></starttls>`, true, false},
		4: {`<endtls xmlns="urn:ietf:params:xml:ns:xmpp-tls"/>`, false, true},
		5: {`<starttls xmlns="badurn"/>`, false, true},
	} {
		t.Run(fmt.Sprintf("%d", i), func(t *testing.T) {
			d := xml.NewDecoder(bytes.NewBufferString(test.msg))
			tok, _ := d.Token()
			se := tok.(xml.StartElement)
			req, _, err := stls.Parse(context.Background(), d, &se)
			switch {
			case test.err && (err == nil):
				t.Error("Expected starttls.Parse to error")
			case !test.err && (err != nil):
				t.Error(err)
			case req != test.req:
				t.Errorf("STARTTLS required was wrong; expected %v but got %v", test.req, req)
			}
		})
	}
}

type nopRWC struct {
	io.Reader
	io.Writer
}

func (nopRWC) Close() error {
	return nil
}

func TestNegotiateServer(t *testing.T) {
	stls := xmpp.StartTLS(&tls.Config{})
	var b bytes.Buffer
	c := xmpptest.NewClientSession(xmpp.Received, jid.MustParse(`test@example.net`), jid.MustParse(`example.net`), nopRWC{&b, &b})
	_, rw, err := stls.Negotiate(context.Background(), c, nil)
	switch {
	case err != nil:
		t.Fatal(err)
	case rw == nil:
		t.Fatal("Expected a new ReadWriter when negotiating STARTTLS as a server")
	}

	proceed := struct {
		XMLName xml.Name `xml:"urn:ietf:params:xml:ns:xmpp-tls proceed"`
	}{}
	d := xml.NewDecoder(&b)
	if err = d.Decode(&proceed); err != nil {
		t.Error(err)
	}
}

func TestNegotiateClient(t *testing.T) {
	for i, test := range [...]struct {
		responses []string
		err       bool
		rw        bool
		state     xmpp.SessionState
	}{
		0: {[]string{`<proceed xmlns="badns"/>`}, true, false, xmpp.Secure},
		1: {[]string{`<proceed xmlns='urn:ietf:params:xml:ns:xmpp-tls'/>`}, false, true, xmpp.Secure},
		2: {[]string{`<proceed xmlns='urn:ietf:params:xml:ns:xmpp-tls'></bad>`}, true, false, 0},
		3: {[]string{`<failure xmlns='urn:ietf:params:xml:ns:xmpp-tls'/>`}, true, false, 0},
		4: {[]string{`<failure xmlns='urn:ietf:params:xml:ns:xmpp-tls'></bad>`}, true, false, 0},
		5: {[]string{`</somethingbadhappened>`}, true, false, 0},
		6: {[]string{`<notproceedorfailure xmlns='urn:ietf:params:xml:ns:xmpp-tls'/>`}, true, false, 0},
		7: {[]string{`chardata not start element`}, true, false, 0},
	} {
		t.Run(fmt.Sprintf("%d", i), func(t *testing.T) {
			stls := xmpp.StartTLS(&tls.Config{})
			r := strings.NewReader(strings.Join(test.responses, "\n"))
			var b bytes.Buffer
			c := xmpptest.NewClientSession(0, jid.MustParse(`test@example.net`), jid.MustParse(`example.net`), nopRWC{r, &b})
			mask, rw, err := stls.Negotiate(context.Background(), c, nil)
			switch {
			case test.err && err == nil:
				t.Error("Expected an error from starttls client negotiation")
				return
			case !test.err && err != nil:
				t.Error(err)
				return
			case test.err && err != nil:
				return
			case b.String() != `<starttls xmlns='urn:ietf:params:xml:ns:xmpp-tls'/>`:
				t.Errorf("Expected client to send starttls element but got `%s`", b.String())
			case test.state != mask:
				t.Errorf("Expected session state mask %v but got %v", test.state, mask)
			case test.rw && rw == nil:
				t.Error("Expected a new ReadWriter when negotiating STARTTLS as a client")
			case !test.rw && rw != nil:
				t.Error("Did not expect a new ReadWriter when negotiating STARTTLS as a client")
			}
		})
	}
}

func TestRFC6120_11_7_StartTLSWhitespace(t *testing.T) {
	for i, test := range [...]struct {
		in  string
		err bool
	}{
		0: {"\n  <proceed xmlns='urn:ietf:params:xml:ns:xmpp-tls'/>", false},
		1: {"chardata <proceed xmlns='urn:ietf:params:xml:ns:xmpp-tls'/>", true},
	} {
		t.Run(fmt.Sprintf("%d", i), func(t *testing.T) {
			stls := xmpp.StartTLS(&tls.Config{})
			var b bytes.Buffer
			c := xmpptest.NewClientSession(0, jid.MustParse(`test@example.net`), jid.MustParse(`example.net`), nopRWC{strings.NewReader(test.in), &b})
			mask, rw, err := stls.Negotiate(context.Background(), c, nil)
			switch {
			case test.err && err == nil:
				t.Error("Expected an error from starttls client negotiation")
			case test.err:
			case err != nil:
				t.Error(err)
			case mask != xmpp.Secure:
				t.Errorf("Expected session state mask %v but got %v", xmpp.Secure, mask)
			case rw == nil:
				t.Error("Expected a new ReadWriter when negotiating STARTTLS as a client")
			}
		})
	}
}

func testCert(t *testing.T, name string) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: name},
		DNSNames:              []string{name},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, pool
}

func TestRFC6120_5_4_3_1_BadCertFails(t *testing.T) {
	good, goodPool := testCert(t, "example.net")
	other, otherPool := testCert(t, "other.example")
	for name, tc := range map[string]struct {
		cert  tls.Certificate
		roots *x509.CertPool
		fail  bool
	}{
		"good":       {cert: good, roots: goodPool},
		"wrong name": {cert: other, roots: otherPool, fail: true},
		"unknown CA": {cert: good, roots: x509.NewCertPool(), fail: true},
	} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()

			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatalf("listen: %v", err)
			}
			defer ln.Close()
			clientConn, err := net.Dial("tcp", ln.Addr().String())
			if err != nil {
				t.Fatalf("dial: %v", err)
			}
			serverConn, err := ln.Accept()
			if err != nil {
				t.Fatalf("accept: %v", err)
			}
			done := make(chan struct{})
			go func() {
				defer close(done)
				defer serverConn.Close()
				srvCfg := &tls.Config{Certificates: []tls.Certificate{tc.cert}, MinVersion: tls.VersionTLS12}
				_, _ = xmpp.ReceiveClientSession(ctx, jid.MustParse("example.net"), serverConn, xmpp.StartTLS(srvCfg))
			}()
			cliCfg := &tls.Config{ServerName: "example.net", RootCAs: tc.roots, MinVersion: tls.VersionTLS12}
			_, err = xmpp.NewClientSession(ctx, jid.MustParse("test@example.net/res"), clientConn, xmpp.StartTLS(cliCfg))
			clientConn.Close()
			<-done
			var verr *tls.CertificateVerificationError
			switch {
			case tc.fail && !errors.As(err, &verr):
				t.Errorf("want a certificate error, got %v", err)
			case !tc.fail && err != nil:
				t.Errorf("negotiate: %v", err)
			}
		})
	}
}

type helloConn struct {
	net.Conn
	r io.Reader
}

func (c helloConn) Read(p []byte) (int, error)  { return c.r.Read(p) }
func (c helloConn) Write(p []byte) (int, error) { return len(p), nil }

func sniOf(t *testing.T, feature xmpp.StreamFeature, origin string) string {
	t.Helper()
	var b bytes.Buffer
	in := strings.NewReader(`<proceed xmlns='urn:ietf:params:xml:ns:xmpp-tls'/>`)
	c := xmpptest.NewClientSession(0, jid.MustParse(origin), jid.MustParse(origin).Domain(), nopRWC{in, &b})
	_, rw, err := feature.Negotiate(context.Background(), c, nil)
	if err != nil {
		t.Fatalf("negotiate: %v", err)
	}
	start := b.Len()

	_ = rw.(*tls.Conn).Handshake()
	var sni string
	srv := tls.Server(helloConn{r: bytes.NewReader(b.Bytes()[start:])}, &tls.Config{
		GetConfigForClient: func(h *tls.ClientHelloInfo) (*tls.Config, error) {
			sni = h.ServerName
			return nil, errors.New("hello read")
		},
	})
	_ = srv.Handshake()
	return sni
}

func TestStartTLS_NilConfigServerNamePerSession(t *testing.T) {
	feature := xmpp.StartTLS(nil)
	for _, domain := range []string{"example.net", "other.example"} {
		if got := sniOf(t, feature, "test@"+domain); got != domain {
			t.Errorf("wrong server name: want=%s, got=%s", domain, got)
		}
	}
}
