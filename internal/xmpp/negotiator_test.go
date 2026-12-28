// SPDX-License-Identifier: AGPL-3.0-only

package xmpp_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/xml"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/confund0/siproxygo-lib/internal/xmpp"
	intstream "github.com/confund0/siproxygo-lib/internal/xmpp/internal/stream"
	"github.com/confund0/siproxygo-lib/internal/xmpp/jid"
	"github.com/confund0/siproxygo-lib/internal/xmpp/stream"
	"mellium.im/sasl"
)

func TestRFC6120_4_7_1_ClientFromBareJID(t *testing.T) {
	const (
		in   = `<stream:stream id='316732270768047465' version='1.0' xml:lang='en' xmlns:stream='http://etherx.jabber.org/streams' xmlns='jabber:client' from='example.net' to='test@example.net'><stream:features><ready xmlns='urn:example'/></stream:features>`
		want = `<?xml version="1.0" encoding="UTF-8"?><stream:stream xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams' version='1.0' to='example.net' from='test@example.net'>`
	)
	buf := &bytes.Buffer{}
	rw := struct {
		io.Reader
		io.Writer
	}{
		Reader: strings.NewReader(in),
		Writer: buf,
	}
	negotiator := xmpp.NewNegotiator(func(*xmpp.Session, *xmpp.StreamConfig) xmpp.StreamConfig {
		return xmpp.StreamConfig{
			Features: []xmpp.StreamFeature{readyFeature},
		}
	})
	session, err := xmpp.NewSession(context.Background(), jid.MustParse("example.net"), jid.MustParse("test@example.net/res"), rw, xmpp.Secure, negotiator)
	if err != nil {
		t.Fatalf("negotiate: %v", err)
	}
	if out := buf.String(); out != want {
		t.Errorf("wrong output:\nwant=%q,\n got=%q", want, out)
	}
	if s := session.State(); s != xmpp.Secure|xmpp.Ready {
		t.Errorf("wrong state: want=%v, got=%v", xmpp.Secure|xmpp.Ready, s)
	}

	if got := session.LocalAddr().String(); got != "test@example.net/res" {
		t.Errorf("wrong local address: want=test@example.net/res, got=%s", got)
	}
}

func testHeader(attrs string) string {
	return `<stream:stream id='316732270768047465' xmlns:stream='http://etherx.jabber.org/streams' xmlns='jabber:client' to='test@example.net' ` + attrs + `>`
}

const readyFeatures = `<stream:features><ready xmlns='urn:example'/></stream:features>`

type closeRecorder struct {
	in     io.Reader
	out    bytes.Buffer
	closed bool
}

func (c *closeRecorder) Read(p []byte) (int, error)  { return c.in.Read(p) }
func (c *closeRecorder) Write(p []byte) (int, error) { return c.out.Write(p) }
func (c *closeRecorder) Close() error                { c.closed = true; return nil }

func readyNegotiator() xmpp.Negotiator {
	return xmpp.NewNegotiator(func(*xmpp.Session, *xmpp.StreamConfig) xmpp.StreamConfig {
		return xmpp.StreamConfig{Features: []xmpp.StreamFeature{readyFeature}}
	})
}

func TestRFC6120_4_7_1_NoFromBeforeTLS(t *testing.T) {
	const want = `<?xml version="1.0" encoding="UTF-8"?><stream:stream xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams' version='1.0' to='example.net'>`
	rw := &closeRecorder{in: strings.NewReader(testHeader(`version='1.0' from='example.net'`) + readyFeatures)}
	_, err := xmpp.NewSession(context.Background(), jid.MustParse("example.net"), jid.MustParse("test@example.net/res"), rw, 0, readyNegotiator())
	if err != nil {
		t.Fatalf("negotiate: %v", err)
	}
	if out := rw.out.String(); out != want {
		t.Errorf("wrong output:\nwant=%q,\n got=%q", want, out)
	}
}

func TestRFC6120_4_7_1_ServerFromMissingAccepted(t *testing.T) {
	for name, attrs := range map[string]string{
		"missing": `version='1.0'`,
		"other":   `version='1.0' from='other.example'`,
	} {
		t.Run(name, func(t *testing.T) {
			rw := &closeRecorder{in: strings.NewReader(testHeader(attrs) + readyFeatures)}
			s, err := xmpp.NewSession(context.Background(), jid.MustParse("example.net"), jid.MustParse("test@example.net/res"), rw, 0, readyNegotiator())
			if err != nil {
				t.Fatalf("negotiate: %v", err)
			}
			if got := s.In().From.String(); got != "example.net" {
				t.Errorf("wrong input from: want=example.net, got=%s", got)
			}
		})
	}
}

func TestRFC6120_4_7_4_HeaderLangEn(t *testing.T) {
	const want = `<?xml version="1.0" encoding="UTF-8"?><stream:stream xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams' version='1.0' to='example.net' xml:lang='en'>`
	rw := &closeRecorder{in: strings.NewReader(testHeader(`version='1.0' from='example.net'`) + readyFeatures)}
	_, err := xmpp.NewClientSession(context.Background(), jid.MustParse("test@example.net/res"), rw, readyFeature)
	if err != nil {
		t.Fatalf("negotiate: %v", err)
	}
	if out := rw.out.String(); out != want {
		t.Errorf("wrong output:\nwant=%q,\n got=%q", want, out)
	}
}

func TestRFC6120_4_7_4_PeerLangParsed(t *testing.T) {
	rw := &closeRecorder{in: strings.NewReader(testHeader(`version='1.0' from='example.net' xml:lang='de'`) + readyFeatures)}
	s, err := xmpp.NewSession(context.Background(), jid.MustParse("example.net"), jid.MustParse("test@example.net/res"), rw, 0, readyNegotiator())
	if err != nil {
		t.Fatalf("negotiate: %v", err)
	}
	if got := s.In().Lang; got != "de" {
		t.Errorf("wrong input lang: want=de, got=%q", got)
	}
}

func TestRFC6120_4_7_5_MinorVersionAccepted(t *testing.T) {
	for version, wantErr := range map[string]error{
		"1.1":  nil,
		"1.42": nil,
		"2.0":  stream.UnsupportedVersion,
		"0.9":  stream.UnsupportedVersion,
	} {
		t.Run(version, func(t *testing.T) {
			rw := &closeRecorder{in: strings.NewReader(testHeader(`version='`+version+`' from='example.net'`) + readyFeatures)}
			_, err := xmpp.NewSession(context.Background(), jid.MustParse("example.net"), jid.MustParse("test@example.net/res"), rw, 0, readyNegotiator())
			if (wantErr == nil && err != nil) || (wantErr != nil && !errors.Is(err, wantErr)) {
				t.Errorf("wrong error: want=%v, got=%v", wantErr, err)
			}
		})
	}
}

func TestRFC6120_6_3_1_NoSASLFails(t *testing.T) {
	rw := &closeRecorder{in: strings.NewReader(testHeader(`version='1.0' from='example.net'`) + `<stream:features/>`)}
	_, err := xmpp.NewClientSession(context.Background(), jid.MustParse("test@example.net/res"), rw, xmpp.SASL("", "pass", sasl.ScramSha256))
	if err == nil {
		t.Fatal("negotiate without SASL: want error, got nil")
	}
	if !rw.closed {
		t.Error("conn not closed")
	}
}

func TestRFC6120_7_1_NoBindFails(t *testing.T) {
	rw := &closeRecorder{in: strings.NewReader(testHeader(`version='1.0' from='example.net'`) + `<stream:features/>`)}
	_, err := xmpp.NewClientSession(context.Background(), jid.MustParse("test@example.net/res"), rw, xmpp.BindResource())
	if err == nil {
		t.Fatal("negotiate without bind: want error, got nil")
	}
	if !rw.closed {
		t.Error("conn not closed")
	}
}

func nextStart(d *xml.Decoder) (xml.StartElement, error) {
	for {
		tok, err := d.Token()
		if err != nil {
			return xml.StartElement{}, err
		}
		if se, ok := tok.(xml.StartElement); ok {
			return se, nil
		}
	}
}

func TestRFC6120_4_7_1_NoFromDomainOrigin(t *testing.T) {
	cert, pool := testCert(t, "example.net")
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

	var gotFrom, gotFrom2 string
	var sawOpen bool
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer serverConn.Close()

		d := xml.NewDecoder(serverConn)
		se, err := nextStart(d)
		if err != nil {
			t.Errorf("read client open: %v", err)
			return
		}
		var info stream.Info
		if err := info.FromStartElement(se); err != nil {
			t.Errorf("parse client open: %v", err)
			return
		}
		gotFrom = info.From.String()
		sawOpen = true

		out := &stream.Info{XMLNS: "jabber:client"}
		if err := intstream.Send(serverConn, out, false, stream.DefaultVersion, "", "example.net", "", "srv1"); err != nil {
			t.Errorf("send server open: %v", err)
			return
		}

		if _, err := io.WriteString(serverConn, `<stream:features><starttls xmlns='urn:ietf:params:xml:ns:xmpp-tls'><required/></starttls></stream:features>`); err != nil {
			t.Errorf("send starttls feature: %v", err)
			return
		}
		if _, err := nextStart(d); err != nil {
			t.Errorf("read starttls: %v", err)
			return
		}
		if _, err := io.WriteString(serverConn, `<proceed xmlns='urn:ietf:params:xml:ns:xmpp-tls'/>`); err != nil {
			t.Errorf("send proceed: %v", err)
			return
		}

		tlsConn := tls.Server(serverConn, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12})
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			t.Errorf("tls handshake: %v", err)
			return
		}
		d2 := xml.NewDecoder(tlsConn)
		se2, err := nextStart(d2)
		if err != nil {
			t.Errorf("read restarted open: %v", err)
			return
		}
		var info2 stream.Info
		if err := info2.FromStartElement(se2); err != nil {
			t.Errorf("parse restarted open: %v", err)
			return
		}
		gotFrom2 = info2.From.String()
		out2 := &stream.Info{XMLNS: "jabber:client"}
		if err := intstream.Send(tlsConn, out2, false, stream.DefaultVersion, "", "example.net", "", "srv2"); err != nil {
			t.Errorf("send restarted server open: %v", err)
			return
		}
		if _, err := io.WriteString(tlsConn, `<stream:features><mechanisms xmlns='urn:ietf:params:xml:ns:xmpp-sasl'><mechanism>PLAIN</mechanism></mechanisms></stream:features>`); err != nil {
			t.Errorf("send mechanisms feature: %v", err)
		}
	}()

	cliCfg := &tls.Config{ServerName: "example.net", RootCAs: pool, MinVersion: tls.VersionTLS12}
	session, err := xmpp.NewClientSession(ctx, jid.MustParse("example.net"), clientConn, xmpp.StartTLS(cliCfg))

	<-done
	clientConn.Close()
	if err != nil {
		t.Fatalf("negotiate: %v", err)
	}
	if s := session.State(); s&xmpp.Ready != xmpp.Ready {
		t.Errorf("wrong state: want Ready set, got %v", s)
	}
	if !sawOpen {
		t.Fatal("server never read the client's stream open")
	}
	if gotFrom != "" {
		t.Errorf("wrong from: want none for a domain-only origin, got %q", gotFrom)
	}
	if gotFrom2 != "" {
		t.Errorf("wrong from on the restarted open: want none for a domain-only origin, got %q", gotFrom2)
	}
}
