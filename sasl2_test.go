// SPDX-License-Identifier: AGPL-3.0-only

package bisat

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/xml"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"mellium.im/sasl"

	"github.com/confund0/siproxygo-lib/internal/xmpp"
	"github.com/confund0/siproxygo-lib/internal/xmpp/jid"
	"github.com/confund0/siproxygo-lib/internal/xmpp/stanza"
)

func TestXEP0388_3_NoPlain(t *testing.T) {
	t.Parallel()
	cert := selfSigned(t, "example.net")
	roots := x509.NewCertPool()
	roots.AddCert(cert.Leaf)
	p1, p2 := net.Pipe()
	var written bytes.Buffer
	copyDone := make(chan struct{})
	go func() {
		srv := tls.Server(p2, &tls.Config{Certificates: []tls.Certificate{cert}, SessionTicketsDisabled: true})
		go func() {
			io.Copy(&written, srv)
			close(copyDone)
		}()
		srv.Write([]byte(`<?xml version='1.0'?><stream:stream xmlns='jabber:client' ` +
			`xmlns:stream='http://etherx.jabber.org/streams' id='s1' from='example.net' version='1.0'>` +
			`<stream:features><authentication xmlns='urn:xmpp:sasl:2'><mechanism>PLAIN</mechanism></authentication>` +
			`<mechanisms xmlns='urn:ietf:params:xml:ns:xmpp-sasl'><mechanism>PLAIN</mechanism></mechanisms></stream:features>`))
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
	connErr := c.Connect(ctx)
	if connErr == nil {
		t.Fatal("Connect: want an error, got nil")
	}

	if !strings.Contains(connErr.Error(), "no matching SASL mechanisms") {
		t.Errorf("Connect error %v, want a no-mechanisms error (the features were read)", connErr)
	}

	p2.Close()
	p1.Close()
	<-copyDone
	if s := written.String(); strings.Contains(s, "<authenticate") || strings.Contains(s, "<auth ") {
		t.Errorf("want no <authenticate/> or <auth/>, got %q", s)
	}
}

var sasl2TestMech = sasl.Mechanism{
	Name: "X-BISAT-TEST",
	Start: func(*sasl.Negotiator) (bool, []byte, interface{}, error) {
		return false, []byte("x"), nil, nil
	},
}

var sasl2TestSecure = xmpp.StreamFeature{
	Name:       xml.Name{Space: "urn:test:secure", Local: "secure"},
	Prohibited: xmpp.Secure,
	Parse: func(_ context.Context, d *xml.Decoder, _ *xml.StartElement) (bool, any, error) {
		return true, nil, d.Skip()
	},
	Negotiate: func(context.Context, *xmpp.Session, any) (xmpp.SessionState, io.ReadWriter, error) {
		return xmpp.Secure, nil, nil
	},
}

const sasl2PeerHeader = `<stream:stream xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams' id='s1' version='1.0' from='example.net'>`

type sasl2Peer struct {
	mu      sync.Mutex
	written bytes.Buffer
	got     []string
}

func newSASL2Peer(t *testing.T, inline, success string, reply func(start xml.StartElement, inner string) string) (net.Conn, *sasl2Peer) {
	t.Helper()
	ours, theirs := net.Pipe()
	p := &sasl2Peer{}

	w := make(chan string, 64)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for out := range w {
			if _, err := io.WriteString(theirs, out); err != nil {
				return
			}
		}
	}()
	go func() {
		defer close(w)
		r := io.TeeReader(theirs, &teeWriter{p: p})
		d := xml.NewDecoder(r)
		for {
			tok, err := d.Token()
			if err != nil {
				return
			}
			start, ok := tok.(xml.StartElement)
			if !ok {
				continue
			}
			switch start.Name.Local {
			case "stream":
				features := `<stream:features><secure xmlns='urn:test:secure'/></stream:features>` +
					`<stream:features><authentication xmlns='urn:xmpp:sasl:2'><mechanism>X-BISAT-TEST</mechanism>` +
					inline + `</authentication></stream:features>`
				w <- sasl2PeerHeader + features
				continue
			case "authenticate":
				if d.Skip() != nil {
					return
				}
				w <- success
				continue
			}
			var el struct {
				Inner string `xml:",innerxml"`
			}
			if d.DecodeElement(&el, &start) != nil {
				return
			}
			p.mu.Lock()
			p.got = append(p.got, el.Inner)
			p.mu.Unlock()
			out := ""
			if reply != nil {
				out = reply(start, el.Inner)
			}
			if out == "" {
				out = sasl2DefaultReply(start, el.Inner)
			}
			if out != "" {
				w <- out
			}
		}
	}()
	t.Cleanup(func() {
		ours.Close()
		theirs.Close()
		<-done
	})
	return ours, p
}

type teeWriter struct{ p *sasl2Peer }

func (w *teeWriter) Write(b []byte) (int, error) {
	w.p.mu.Lock()
	defer w.p.mu.Unlock()
	return w.p.written.Write(b)
}

func sasl2DefaultReply(start xml.StartElement, inner string) string {
	if start.Name.Local != "iq" {
		return ""
	}
	id := attrOf(start, "id")
	switch {
	case strings.Contains(inner, "disco#info"):
		return `<iq type='result' id='` + id + `'><query xmlns='http://jabber.org/protocol/disco#info'/></iq>`
	case strings.Contains(inner, "jabber:iq:roster"):
		return `<iq type='result' id='` + id + `'><query xmlns='jabber:iq:roster'/></iq>`
	}
	return `<iq type='result' id='` + id + `'/>`
}

func sasl2TestOpen(c *Client, conn net.Conn) {
	c.openFn = func(ctx context.Context, tg target) (*xmpp.Session, error) {
		c.mu.Lock()
		sm := c.sm
		c.mu.Unlock()
		raw := conn
		if _, ok := raw.(*liveConn); !ok {
			raw = c.newLiveConn(raw)
		}
		sess, err := xmpp.NewClientSession(ctx, tg.local, raw, sasl2TestSecure,
			xmpp.SASL2(c.sasl2Config([]sasl.Mechanism{sasl2TestMech}, sm, c.password)),
			xmpp.StreamManagement(sm),
			xmpp.BindResource(),
		)
		if err == nil {
			sess.SetLogger(c.log)
			err = c.setup(ctx, sess)
		}
		return sess, err
	}
}

func bareConfig() Config {
	cfg := testConfig()
	cfg.JID = "alice@example.net"
	return cfg
}

func TestXEP0386_3_2_CarbonsNotEnabledTwice(t *testing.T) {
	t.Parallel()
	cfg := bareConfig()
	c, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	c.omemo.backends = nil
	inline := `<inline><bind xmlns='urn:xmpp:bind:0'><inline><feature var='urn:xmpp:carbons:2'/></inline></bind></inline>`

	success := `<success xmlns='urn:xmpp:sasl:2'><bound xmlns='urn:xmpp:bind:0'>` +
		`<enabled xmlns='urn:xmpp:carbons:2'/></bound>` +
		`<authorization-identifier>alice@example.net/bisat~1</authorization-identifier></success><stream:features/>`
	reply := func(start xml.StartElement, inner string) string {
		if start.Name.Local != "iq" || !strings.Contains(inner, "disco#info") {
			return ""
		}
		id := attrOf(start, "id")
		return `<iq type='result' id='` + id + `'><query xmlns='http://jabber.org/protocol/disco#info'>` +
			`<feature var='urn:xmpp:carbons:2'/></query></iq>`
	}
	conn, p := newSASL2Peer(t, inline, success, reply)
	sasl2TestOpen(c, conn)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := c.Connect(ctx); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "chat init", func() bool {
		c.mu.Lock()
		defer c.mu.Unlock()
		return c.chatInitOK
	})
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, inner := range p.got {
		if strings.Contains(inner, "urn:xmpp:carbons:2") && strings.Contains(inner, "enable") {
			t.Errorf("a carbons enable IQ was sent, want none (inline already enabled them): %q", inner)
		}
	}
}

func TestXEP0386_4_TagNoPrivateInfo(t *testing.T) {
	t.Parallel()
	cfg := bareConfig()
	cfg.ClientName = "bisat"
	c, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	c.omemo.backends = nil
	inline := `<inline><bind xmlns='urn:xmpp:bind:0'/></inline>`
	success := `<success xmlns='urn:xmpp:sasl:2'><bound xmlns='urn:xmpp:bind:0'/>` +
		`<authorization-identifier>alice@example.net/bisat~1</authorization-identifier></success><stream:features/>`
	conn, p := newSASL2Peer(t, inline, success, nil)
	sasl2TestOpen(c, conn)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := c.Connect(ctx); err != nil {
		t.Fatal(err)
	}
	p.mu.Lock()
	written := p.written.String()
	p.mu.Unlock()
	if !strings.Contains(written, `<tag xmlns="urn:xmpp:bind:0">bisat</tag>`) {
		t.Errorf("want the tag bisat, got %q", written)
	}
	if !strings.Contains(written, ">bisat</software>") {
		t.Errorf("want the software bisat, got %q", written)
	}
	if strings.Contains(written, "<device") {
		t.Errorf("want no device element, got %q", written)
	}
}

func TestXEP0386_4_NoTagOrSoftwareWithoutClientName(t *testing.T) {
	t.Parallel()
	cfg := bareConfig()
	c, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	c.omemo.backends = nil
	inline := `<inline><bind xmlns='urn:xmpp:bind:0'/></inline>`
	success := `<success xmlns='urn:xmpp:sasl:2'><bound xmlns='urn:xmpp:bind:0'/>` +
		`<authorization-identifier>alice@example.net/bisat~1</authorization-identifier></success><stream:features/>`
	conn, p := newSASL2Peer(t, inline, success, nil)
	sasl2TestOpen(c, conn)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := c.Connect(ctx); err != nil {
		t.Fatal(err)
	}
	p.mu.Lock()
	written := p.written.String()
	p.mu.Unlock()
	if strings.Contains(written, "<tag") {
		t.Errorf("want no tag element, got %q", written)
	}
	if strings.Contains(written, "<software") {
		t.Errorf("want no software element, got %q", written)
	}
}

func TestSASL2_ResumeKeepsFeatureFlags(t *testing.T) {
	t.Parallel()
	cfg := testConfig()
	c, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	c.omemo.backends = nil
	c.mu.Lock()
	c.sm = xmpp.NewSM(xmpp.SMState{ID: "sm1", JID: jid.MustParse("alice@example.net/res1")})
	c.preApproval, c.csi = true, true
	c.mu.Unlock()
	inline := `<inline><sm xmlns='urn:xmpp:sm:3'/></inline>`
	success := `<success xmlns='urn:xmpp:sasl:2'><resumed xmlns='urn:xmpp:sm:3' previd='sm1' h='0'/></success>`
	conn, _ := newSASL2Peer(t, inline, success, nil)
	sasl2TestOpen(c, conn)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := c.Connect(ctx); err != nil {
		t.Fatal(err)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.preApproval || !c.csi {
		t.Errorf("preApproval=%v csi=%v, want both true (kept from before the resume)", c.preApproval, c.csi)
	}
}

func TestXEP0386_3_2_HeldReplyDroppedOnFreshEnable(t *testing.T) {
	t.Parallel()
	cfg := bareConfig()
	c, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	c.omemo.backends = nil
	old := xmpp.NewSM(xmpp.SMState{ID: "sm1", JID: jid.MustParse("alice@example.net/res1")})
	c.mu.Lock()
	c.sm = old
	oldGen := c.smGen
	c.held = append(c.held, heldReply{oldGen, stanza.IQ{ID: "heldiq1", Type: stanza.ResultIQ}.Wrap(nil)})
	c.mu.Unlock()
	inline := `<inline><sm xmlns='urn:xmpp:sm:3'/></inline><inline><bind xmlns='urn:xmpp:bind:0'>` +
		`<inline><feature var='urn:xmpp:sm:3'/></inline></bind></inline>`
	success := `<success xmlns='urn:xmpp:sasl:2'><bound xmlns='urn:xmpp:bind:0'>` +
		`<enabled xmlns='urn:xmpp:sm:3' id='sm2' resume='true'/></bound>` +
		`<authorization-identifier>alice@example.net/bisat~1</authorization-identifier>` +
		`<failed xmlns='urn:xmpp:sm:3'/></success><stream:features/>`
	conn, p := newSASL2Peer(t, inline, success, nil)
	sasl2TestOpen(c, conn)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := c.Connect(ctx); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "chat init", func() bool {
		c.mu.Lock()
		defer c.mu.Unlock()
		return c.chatInitOK
	})
	c.mu.Lock()
	gen := c.smGen
	c.mu.Unlock()
	if gen == oldGen {
		t.Error("smGen unchanged after a fresh inline enable, want it bumped")
	}
	p.mu.Lock()
	written := p.written.String()
	p.mu.Unlock()
	if strings.Contains(written, "heldiq1") {
		t.Errorf("held reply went out on the new SM session, want dropped: %q", written)
	}
}
