// SPDX-License-Identifier: AGPL-3.0-only

package xmpp_test

import (
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"io"
	"log/slog"
	"math"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/confund0/siproxygo-lib/internal/xmpp"
	"github.com/confund0/siproxygo-lib/internal/xmpp/internal/xmpptest"
	"github.com/confund0/siproxygo-lib/internal/xmpp/jid"
	"github.com/confund0/siproxygo-lib/internal/xmpp/stanza"
	"mellium.im/xmlstream"
)

const (
	smHeader = `<stream:stream xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams' id='s1' version='1.0' from='example.net'>`

	smAuth = `<stream:features><auth xmlns='urn:test:auth'/></stream:features>`

	smAfterAuth = `<stream:features><sm xmlns='urn:xmpp:sm:3'/><bind xmlns='urn:ietf:params:xml:ns:xmpp-bind'/></stream:features>`
)

var smOrigin = jid.MustParse("alice@example.net/res")

var smFakeAuth = xmpp.StreamFeature{
	Name:       xml.Name{Space: "urn:test:auth", Local: "auth"},
	Prohibited: xmpp.Authn,
	Parse: func(_ context.Context, d *xml.Decoder, _ *xml.StartElement) (bool, any, error) {
		return true, nil, d.Skip()
	},
	Negotiate: func(context.Context, *xmpp.Session, any) (xmpp.SessionState, io.ReadWriter, error) {
		return xmpp.Authn, nil, nil
	},
}

type smPeer struct {
	conn net.Conn
	got  chan xml.StartElement
}

func newSMPeer(t *testing.T, features string, reply func(xml.StartElement) string) (net.Conn, *smPeer) {
	t.Helper()
	ours, theirs := net.Pipe()
	p := &smPeer{conn: theirs, got: make(chan xml.StartElement, 256)}
	done := make(chan struct{})
	go func() {
		defer close(done)
		d := xml.NewDecoder(theirs)
		for {
			tok, err := d.Token()
			if err != nil {
				return
			}
			start, ok := tok.(xml.StartElement)
			if !ok {
				continue
			}
			if start.Name.Local == "stream" {
				if _, err := io.WriteString(theirs, smHeader+features); err != nil {
					return
				}
				continue
			}
			if d.Skip() != nil {
				return
			}
			p.got <- start.Copy()
			if reply == nil {
				continue
			}
			if r := reply(start); r != "" {
				if _, err := io.WriteString(theirs, r); err != nil {
					return
				}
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

func (p *smPeer) next(t *testing.T) xml.StartElement {
	t.Helper()
	select {
	case start := <-p.got:
		return start
	case <-time.After(5 * time.Second):
		t.Fatal("timeout waiting for an element from the client")
	}
	return xml.StartElement{}
}

func (p *smPeer) expect(t *testing.T, local string) xml.StartElement {
	t.Helper()
	start := p.next(t)
	if start.Name.Local != local {
		t.Fatalf("want <%s/>, got <%s/> %v", local, start.Name.Local, start.Attr)
	}
	return start
}

func (p *smPeer) write(t *testing.T, s string) {
	t.Helper()
	if _, err := io.WriteString(p.conn, s); err != nil {
		t.Fatal(err)
	}
}

func smAttr(start xml.StartElement, local string) string {
	for _, a := range start.Attr {
		if a.Name.Local == local {
			return a.Value
		}
	}
	return ""
}

func smBindReply(start xml.StartElement) string {
	if start.Name.Local != "iq" {
		return ""
	}
	return `<iq type='result' id='` + smAttr(start, "id") + `'><bind xmlns='urn:ietf:params:xml:ns:xmpp-bind'><jid>` + smOrigin.String() + `</jid></bind></iq>`
}

func smCtx(t *testing.T) context.Context {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	t.Cleanup(cancel)
	return ctx
}

func smNewClient(t *testing.T, conn net.Conn, sm *xmpp.SM) (*xmpp.Session, error) {
	return xmpp.NewClientSession(smCtx(t), smOrigin, conn, smFakeAuth, xmpp.StreamManagement(sm), xmpp.BindResource())
}

func smEnabled(t *testing.T, sm *xmpp.SM, enabled string, reply func(xml.StartElement) string) (*xmpp.Session, *smPeer, net.Conn) {
	t.Helper()
	ours, p := newSMPeer(t, "", func(start xml.StartElement) string {
		if start.Name.Local == "enable" {
			return enabled
		}
		if reply != nil {
			return reply(start)
		}
		return ""
	})
	s := xmpptest.NewClientSession(0, smOrigin, jid.MustParse("example.net"), ours)
	if err := s.EnableSM(smCtx(t), sm); err != nil {
		t.Fatalf("EnableSM: %v", err)
	}
	p.expect(t, "enable")
	p.expect(t, "r")
	return s, p, ours
}

func smEnabledErr(t *testing.T, sm *xmpp.SM, enabled string, reply func(xml.StartElement) string) (*xmpp.Session, *smPeer, net.Conn, error) {
	t.Helper()
	ours, p := newSMPeer(t, "", func(start xml.StartElement) string {
		if start.Name.Local == "enable" {
			return enabled
		}
		if reply != nil {
			return reply(start)
		}
		return ""
	})
	s := xmpptest.NewClientSession(0, smOrigin, jid.MustParse("example.net"), ours)
	err := s.EnableSM(smCtx(t), sm)
	return s, p, ours, err
}

func smServe(t *testing.T, s *xmpp.Session, ours net.Conn) {
	done := make(chan struct{})
	go func() {
		defer close(done)

		s.Serve(nil)
	}()
	t.Cleanup(func() {
		ours.Close()
		<-done
	})
}

func smSendMsg(t *testing.T, s *xmpp.Session, id string) {
	t.Helper()
	err := s.Send(smCtx(t), stanza.Message{ID: id, Type: stanza.ChatMessage}.Wrap(nil))
	if err != nil {
		t.Fatal(err)
	}
}

type smAckedIDs struct {
	t  *testing.T
	ch chan string
}

func newSMAcked(t *testing.T, sm *xmpp.SM) *smAckedIDs {
	a := &smAckedIDs{t: t, ch: make(chan string, 64)}
	sm.OnAcked = func(raw []byte) {
		var msg stanza.Message
		if err := xml.Unmarshal(raw, &msg); err != nil || msg.XMLName.Space != stanza.NSClient {
			t.Errorf("raw does not decode alone: %q, err=%v", raw, err)
		}
		a.ch <- msg.ID
	}
	return a
}

func (a *smAckedIDs) want(ids ...string) {
	a.t.Helper()
	for _, id := range ids {
		select {
		case got := <-a.ch:
			if got != id {
				a.t.Fatalf("acked: want=%s, got=%s", id, got)
			}
		case <-time.After(5 * time.Second):
			a.t.Fatalf("timeout waiting for ack of %s", id)
		}
	}
}

func (a *smAckedIDs) none() {
	a.t.Helper()
	if len(a.ch) != 0 {
		a.t.Fatalf("want no acked stanza, got %d", len(a.ch))
	}
}

func smRequest(t *testing.T, p *smPeer) string {
	t.Helper()
	p.write(t, `<r xmlns='urn:xmpp:sm:3'/>`)
	return smAttr(p.expect(t, "a"), "h")
}

func smStateEq(a, b xmpp.SMState) bool {
	return a.ID == b.ID && a.JID.Equal(b.JID) && a.Location == b.Location && a.In == b.In
}

type smLockedBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (b *smLockedBuf) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.Write(p)
}

func (b *smLockedBuf) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.String()
}

func TestXEP0198_3_ResumeBoolean(t *testing.T) {
	for _, tc := range []struct {
		attr      string
		resumable bool
	}{
		{attr: ` resume='true'`, resumable: true},
		{attr: ` resume='1'`, resumable: true},
		{attr: ` resume='false'`},
		{attr: ` resume='0'`},
		{attr: ``},
	} {
		t.Run(tc.attr, func(t *testing.T) {
			sm := xmpp.NewSM(xmpp.SMState{})
			s, _, _ := smEnabled(t, sm, `<enabled xmlns='urn:xmpp:sm:3' id='sm1' location='h.example:5222'`+tc.attr+`/>`, nil)
			want := xmpp.SMState{JID: smOrigin}
			if tc.resumable {
				want.ID, want.Location = "sm1", "h.example:5222"
			}
			if got := sm.State(); !smStateEq(got, want) {
				t.Errorf("state: want=%+v, got=%+v", want, got)
			}
			if !s.SMEnabled() || s.SMResumed() {
				t.Errorf("want enabled and not resumed, got %v %v", s.SMEnabled(), s.SMResumed())
			}
		})
	}
}

func TestXEP0198_3_NotBeforeAuth(t *testing.T) {
	sm := xmpp.NewSM(xmpp.SMState{ID: "old", JID: smOrigin})
	features := `<stream:features><sm xmlns='urn:xmpp:sm:3'/><auth xmlns='urn:test:auth'/></stream:features>` +
		`<stream:features><bind xmlns='urn:ietf:params:xml:ns:xmpp-bind'/></stream:features>`
	ours, p := newSMPeer(t, features, smBindReply)
	s, err := smNewClient(t, ours, sm)
	if err != nil {
		t.Fatal(err)
	}
	p.expect(t, "iq")
	if s.SMEnabled() || s.SMResumed() {
		t.Error("SM negotiated before auth")
	}
}

func TestXEP0198_3_EnableAfterBind(t *testing.T) {
	sm := xmpp.NewSM(xmpp.SMState{})
	ours, p := newSMPeer(t, smAuth+smAfterAuth, func(start xml.StartElement) string {
		if start.Name.Local == "enable" {
			return `<enabled xmlns='urn:xmpp:sm:3' id='e1' resume='true'/>`
		}
		return smBindReply(start)
	})
	s, err := smNewClient(t, ours, sm)
	if err != nil {
		t.Fatal(err)
	}
	p.expect(t, "iq")
	if err := s.EnableSM(smCtx(t), sm); err != nil {
		t.Fatal(err)
	}
	enable := p.expect(t, "enable")
	if enable.Name.Space != xmpp.NSSM || smAttr(enable, "resume") != "true" {
		t.Errorf("want <enable xmlns=%s resume='true'/>, got %v", xmpp.NSSM, enable)
	}
	p.expect(t, "r")
	if !s.SMEnabled() || sm.State().ID != "e1" {
		t.Errorf("want SM enabled with id e1, got %v %+v", s.SMEnabled(), sm.State())
	}
}

func TestXEP0198_4_StanzaBeforeEnabled(t *testing.T) {
	sm := xmpp.NewSM(xmpp.SMState{})
	s, p, ours := smEnabled(t, sm, `<presence xmlns='jabber:client' from='room@muc.example/x' type='unavailable'><x xmlns='urn:example'/></presence><enabled xmlns='urn:xmpp:sm:3'/>`, nil)
	got := make(chan string, 4)
	done := make(chan error, 1)
	go func() {
		done <- s.Serve(xmpp.HandlerFunc(func(_ xmlstream.TokenReadEncoder, start *xml.StartElement) error {
			got <- start.Name.Local
			return nil
		}))
	}()
	t.Cleanup(func() {
		ours.Close()
		<-done
	})
	p.write(t, `<message xmlns='jabber:client' from='b@example.net/r' id='m1'/>`)
	if h := smRequest(t, p); h != "1" {
		t.Errorf("want h=1 (the message only), got %q", h)
	}
	for _, want := range []string{"presence", "message"} {
		select {
		case name := <-got:
			if name != want {
				t.Fatalf("handler got %s, want %s", name, want)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("handler got no %s", want)
		}
	}
}

func TestXEP0198_4_StanzaBeforeFailed(t *testing.T) {
	sm := xmpp.NewSM(xmpp.SMState{})
	ours, p := newSMPeer(t, "", func(xml.StartElement) string {
		return `<presence xmlns='jabber:client' from='room@muc.example/x' type='unavailable'/>` +
			`<failed xmlns='urn:xmpp:sm:3'><unexpected-request xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'/></failed>`
	})
	s := xmpptest.NewClientSession(0, smOrigin, jid.MustParse("example.net"), ours)
	if err := s.EnableSM(smCtx(t), sm); err == nil {
		t.Fatal("want an error for <failed/>")
	}
	got := make(chan string, 4)
	done := make(chan error, 1)
	go func() {
		done <- s.Serve(xmpp.HandlerFunc(func(_ xmlstream.TokenReadEncoder, start *xml.StartElement) error {
			got <- start.Name.Local
			return nil
		}))
	}()
	t.Cleanup(func() {
		ours.Close()
		<-done
	})
	p.write(t, `<message xmlns='jabber:client' from='b@example.net/r' id='m1'/>`)
	for _, want := range []string{"presence", "message"} {
		select {
		case name := <-got:
			if name != want {
				t.Fatalf("handler got %s, want %s", name, want)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("handler got no %s", want)
		}
	}
}

func TestXEP0198_3_EnableOnce(t *testing.T) {
	t.Run("enabled", func(t *testing.T) {
		sm := xmpp.NewSM(xmpp.SMState{})
		s, p, _ := smEnabled(t, sm, `<enabled xmlns='urn:xmpp:sm:3'/>`, nil)
		if err := s.EnableSM(smCtx(t), sm); err == nil {
			t.Fatal("second EnableSM: want an error")
		}
		if err := s.SendAckRequest(smCtx(t)); err != nil {
			t.Fatal(err)
		}
		p.expect(t, "r")
	})
	t.Run("failed", func(t *testing.T) {
		sm := xmpp.NewSM(xmpp.SMState{})
		ours, p := newSMPeer(t, "", func(xml.StartElement) string {
			return `<failed xmlns='urn:xmpp:sm:3'><unexpected-request xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'/></failed>`
		})
		s := xmpptest.NewClientSession(0, smOrigin, jid.MustParse("example.net"), ours)
		if err := s.EnableSM(smCtx(t), sm); err == nil {
			t.Fatal("want an error for <failed/>")
		}
		p.expect(t, "enable")
		if err := s.EnableSM(smCtx(t), sm); err == nil {
			t.Fatal("second EnableSM: want an error")
		}
		smSendMsg(t, s, "m1")
		p.expect(t, "message")
	})
}

func TestXEP0198_4_AckHasH(t *testing.T) {
	sm := xmpp.NewSM(xmpp.SMState{})
	var buf smLockedBuf
	sm.SetLogger(slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug})))
	acked := newSMAcked(t, sm)
	s, p, ours := smEnabled(t, sm, `<enabled xmlns='urn:xmpp:sm:3'/>`, nil)
	smServe(t, s, ours)
	smSendMsg(t, s, "m1")
	p.expect(t, "message")
	p.write(t, `<a xmlns='urn:xmpp:sm:3'/>`)
	if h := smRequest(t, p); h != "0" {
		t.Errorf("our <a/>: want h=0, got %q", h)
	}
	acked.none()
	if !strings.Contains(buf.String(), "event=sm_ack_no_h") {
		t.Errorf("want a sm_ack_no_h line, got %q", buf.String())
	}
}

func TestXEP0198_4_AwaitAckSkipsStale(t *testing.T) {
	sm := xmpp.NewSM(xmpp.SMState{})
	s, p, ours := smEnabled(t, sm, `<enabled xmlns='urn:xmpp:sm:3'/>`, nil)
	smServe(t, s, ours)
	smSendMsg(t, s, "m1")
	p.expect(t, "message")
	done := make(chan error, 1)
	go func() { done <- s.AwaitAck(smCtx(t)) }()
	p.expect(t, "r")

	p.write(t, `<a xmlns='urn:xmpp:sm:3' h='0'/>`)
	smRequest(t, p)
	select {
	case err := <-done:
		t.Fatalf("AwaitAck returned on a stale <a/>: %v", err)
	default:
	}
	p.write(t, `<a xmlns='urn:xmpp:sm:3' h='1'/>`)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestXEP0198_4_AwaitAckCancel(t *testing.T) {
	sm := xmpp.NewSM(xmpp.SMState{})
	s, p, ours := smEnabled(t, sm, `<enabled xmlns='urn:xmpp:sm:3'/>`, nil)
	smServe(t, s, ours)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := s.AwaitAck(ctx); err == nil {
		t.Fatal("want an error on an ended context")
	}
	if n := xmpp.SMWaiters(sm); n != 0 {
		t.Errorf("after a failed <r/>: want 0 waiters, got %d", n)
	}

	ctx, cancel = context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.AwaitAck(ctx) }()
	p.expect(t, "r")
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("want context.Canceled, got %v", err)
	}
	if n := xmpp.SMWaiters(sm); n != 0 {
		t.Errorf("after the context ended: want 0 waiters, got %d", n)
	}
}

func TestXEP0198_4_CounterWrap(t *testing.T) {
	sm := xmpp.NewSM(xmpp.SMState{ID: "w", JID: smOrigin, In: math.MaxUint32})
	acked := newSMAcked(t, sm)
	ours, p := newSMPeer(t, smAuth+smAfterAuth, func(start xml.StartElement) string {
		if start.Name.Local == "resume" {
			return `<resumed xmlns='urn:xmpp:sm:3' previd='w' h='4294967295'/>`
		}
		return ""
	})
	s, err := smNewClient(t, ours, sm)
	if err != nil {
		t.Fatal(err)
	}
	if h := smAttr(p.expect(t, "resume"), "h"); h != "4294967295" {
		t.Errorf("resume: want h=4294967295, got %q", h)
	}
	p.expect(t, "r")
	smServe(t, s, ours)

	p.write(t, `<message id='i1'/><message id='i2'/>`)
	if h := smRequest(t, p); h != "1" {
		t.Errorf("inbound across the wrap: want h=1, got %q", h)
	}

	smSendMsg(t, s, "o1")
	smSendMsg(t, s, "o2")
	p.expect(t, "message")
	p.expect(t, "message")
	p.write(t, `<a xmlns='urn:xmpp:sm:3' h='1'/>`)
	acked.want("o1", "o2")
}

func TestXEP0198_4_AnswersRequest(t *testing.T) {
	sm := xmpp.NewSM(xmpp.SMState{})
	s, p, ours := smEnabled(t, sm, `<enabled xmlns='urn:xmpp:sm:3'/>`, nil)
	smServe(t, s, ours)
	if h := smRequest(t, p); h != "0" {
		t.Errorf("want h=0, got %q", h)
	}
	p.write(t, `<message id='i1'><body>x</body></message><presence/>`)
	if h := smRequest(t, p); h != "2" {
		t.Errorf("want h=2, got %q", h)
	}
}

func TestXEP0198_4_CountsIQResponse(t *testing.T) {
	sm := xmpp.NewSM(xmpp.SMState{})
	s, p, ours := smEnabled(t, sm, `<enabled xmlns='urn:xmpp:sm:3'/>`, func(start xml.StartElement) string {
		if start.Name.Local == "iq" {
			return `<iq type='result' id='` + smAttr(start, "id") + `'/>`
		}
		return ""
	})
	smServe(t, s, ours)
	resp, err := s.SendIQ(smCtx(t), stanza.IQ{ID: "q1", Type: stanza.GetIQ}.Wrap(nil))
	if err != nil {
		t.Fatal(err)
	}
	resp.Close()
	p.expect(t, "iq")
	if h := smRequest(t, p); h != "1" {
		t.Errorf("want h=1 after an IQ result, got %q", h)
	}
}

func TestXEP0198_4_UnsolicitedAck(t *testing.T) {
	sm := xmpp.NewSM(xmpp.SMState{})
	acked := newSMAcked(t, sm)
	s, p, ours := smEnabled(t, sm, `<enabled xmlns='urn:xmpp:sm:3'/>`, nil)
	smServe(t, s, ours)
	smSendMsg(t, s, "a1")
	smSendMsg(t, s, "a2")
	p.expect(t, "message")
	p.expect(t, "message")
	p.write(t, `<a xmlns='urn:xmpp:sm:3' h='1'/>`)
	acked.want("a1")
	p.write(t, `<a xmlns='urn:xmpp:sm:3' h='2'/>`)
	acked.want("a2")

	done := make(chan error, 1)
	go func() { done <- s.AwaitAck(smCtx(t)) }()
	p.expect(t, "r")
	p.write(t, `<a xmlns='urn:xmpp:sm:3' h='2'/>`)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	acked.none()
}

func TestXEP0198_5_OpaqueID(t *testing.T) {
	id := `a"b'c&d<e>` + strings.Repeat("x", 3000)
	var esc bytes.Buffer
	if err := xml.EscapeText(&esc, []byte(id)); err != nil {
		t.Fatal(err)
	}
	sm := xmpp.NewSM(xmpp.SMState{})
	smEnabled(t, sm, `<enabled xmlns='urn:xmpp:sm:3' resume='1' id='`+esc.String()+`'/>`, nil)
	if got := sm.State().ID; got != id {
		t.Fatalf("SM-ID changed: got %q", got)
	}

	ours, p := newSMPeer(t, smAuth+smAfterAuth, func(start xml.StartElement) string {
		if start.Name.Local == "resume" {
			return `<resumed xmlns='urn:xmpp:sm:3' h='0' previd='` + esc.String() + `'/>`
		}
		return ""
	})
	if _, err := smNewClient(t, ours, sm); err != nil {
		t.Fatal(err)
	}
	if got := smAttr(p.expect(t, "resume"), "previd"); got != id {
		t.Errorf("previd differs from the SM-ID: got %q", got)
	}
}

func TestXEP0198_5_ResumeSkipsBind(t *testing.T) {
	phone := jid.MustParse("alice@example.net/phone")
	sm := xmpp.NewSM(xmpp.SMState{ID: "r1", JID: phone, In: 7})
	ours, p := newSMPeer(t, smAuth+smAfterAuth, func(start xml.StartElement) string {
		if start.Name.Local == "resume" {
			return `<resumed xmlns='urn:xmpp:sm:3' previd='r1' h='0'/>`
		}
		return smBindReply(start)
	})
	s, err := smNewClient(t, ours, sm)
	if err != nil {
		t.Fatal(err)
	}
	resume := p.expect(t, "resume")
	if resume.Name.Space != xmpp.NSSM || smAttr(resume, "previd") != "r1" || smAttr(resume, "h") != "7" {
		t.Errorf("want <resume previd='r1' h='7'/>, got %v", resume)
	}
	p.expect(t, "r")
	if !s.SMResumed() || !s.SMEnabled() {
		t.Error("want a resumed session")
	}
	if !s.LocalAddr().Equal(phone) {
		t.Errorf("LocalAddr: want=%s, got=%s", phone, s.LocalAddr())
	}
	if st := sm.State(); st.ID != "r1" {
		t.Errorf("state after resumed: got %+v", st)
	}
}

func TestXEP0198_5_ResumedWrongPrevid(t *testing.T) {
	for name, resumed := range map[string]string{
		"wrong previd": `<resumed xmlns='urn:xmpp:sm:3' previd='other' h='0'/>`,
		"no h":         `<resumed xmlns='urn:xmpp:sm:3' previd='r1'/>`,
	} {
		t.Run(name, func(t *testing.T) {
			sm := xmpp.NewSM(xmpp.SMState{ID: "r1", JID: smOrigin})
			ours, p := newSMPeer(t, smAuth+smAfterAuth, func(start xml.StartElement) string {
				if start.Name.Local == "resume" {
					return resumed
				}
				return ""
			})
			if _, err := smNewClient(t, ours, sm); err == nil {
				t.Fatal("want an error")
			}

			p.expect(t, "resume")
			if len(p.got) != 0 {
				t.Errorf("want nothing after <resume/>, got <%s/>", (<-p.got).Name.Local)
			}
		})
	}
}

func smSentUnacked(t *testing.T, sm *xmpp.SM, ids ...string) {
	t.Helper()
	s, p, _ := smEnabled(t, sm, `<enabled xmlns='urn:xmpp:sm:3' id='old' resume='true'/>`, nil)
	for _, id := range ids {
		smSendMsg(t, s, id)
		p.expect(t, "message")
	}
}

func TestXEP0198_5_FailedWithH(t *testing.T) {
	sm := xmpp.NewSM(xmpp.SMState{})
	acked := newSMAcked(t, sm)
	smSentUnacked(t, sm, "f1", "f2")

	ours, p := newSMPeer(t, smAuth+smAfterAuth, func(start xml.StartElement) string {
		if start.Name.Local == "resume" {
			return `<failed xmlns='urn:xmpp:sm:3' h='1'><item-not-found xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'/></failed>`
		}
		return smBindReply(start)
	})
	s, err := smNewClient(t, ours, sm)
	if err != nil {
		t.Fatal(err)
	}
	p.expect(t, "resume")
	p.expect(t, "iq")
	acked.want("f1")
	acked.none()
	if !smStateEq(sm.State(), xmpp.SMState{}) {
		t.Errorf("state after failed: want empty, got %+v", sm.State())
	}
	if s.SMResumed() || s.SMEnabled() {
		t.Error("want no SM on the stream after failed")
	}
}

func TestXEP0198_5_ResendAfterResumed(t *testing.T) {
	sm := xmpp.NewSM(xmpp.SMState{})
	acked := newSMAcked(t, sm)
	smSentUnacked(t, sm, "r1", "r2", "r3")

	ours, p := newSMPeer(t, smAuth+smAfterAuth, func(start xml.StartElement) string {
		if start.Name.Local == "resume" {
			return `<resumed xmlns='urn:xmpp:sm:3' previd='old' h='1'/>`
		}
		return ""
	})
	s, err := smNewClient(t, ours, sm)
	if err != nil {
		t.Fatal(err)
	}
	p.expect(t, "resume")
	acked.want("r1")
	for _, id := range []string{"r2", "r3"} {
		msg := p.expect(t, "message")
		if got := smAttr(msg, "id"); got != id || msg.Name.Space != stanza.NSClient {
			t.Errorf("resent: want id %s in %s, got %v", id, stanza.NSClient, msg)
		}
	}
	p.expect(t, "r")

	smServe(t, s, ours)
	p.write(t, `<a xmlns='urn:xmpp:sm:3' h='3'/>`)
	acked.want("r2", "r3")
}

func TestXEP0198_5_IQWaiterAfterResume(t *testing.T) {
	t.Run("reply after resume", func(t *testing.T) {
		sm := xmpp.NewSM(xmpp.SMState{})
		s, p, ours := smEnabled(t, sm, `<enabled xmlns='urn:xmpp:sm:3' id='old' resume='true'/>`, nil)
		smServe(t, s, ours)
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		done := make(chan error, 1)
		go func() {
			_, err := s.SendIQ(ctx, stanza.IQ{ID: "q1", Type: stanza.GetIQ}.Wrap(nil))
			done <- err
		}()
		p.expect(t, "iq")
		ours.Close()

		ours2, p2 := newSMPeer(t, smAuth+smAfterAuth, func(start xml.StartElement) string {
			if start.Name.Local == "resume" {
				return `<resumed xmlns='urn:xmpp:sm:3' previd='old' h='1'/>`
			}
			return ""
		})
		s2, err := smNewClient(t, ours2, sm)
		if err != nil {
			t.Fatal(err)
		}
		p2.expect(t, "resume")
		p2.expect(t, "r")
		smServe(t, s2, ours2)
		p2.write(t, `<iq type='result' id='q1'/>`)
		select {
		case err := <-done:
			if err != nil {
				t.Fatalf("SendIQ after the resume: %v", err)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("SendIQ did not return after the resume")
		}
	})
	t.Run("queued, write failed", func(t *testing.T) {
		sm := xmpp.NewSM(xmpp.SMState{})
		s, _, ours := smEnabled(t, sm, `<enabled xmlns='urn:xmpp:sm:3' id='old' resume='true'/>`, nil)
		ours.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		done := make(chan error, 1)
		go func() {
			_, err := s.SendIQ(ctx, stanza.IQ{ID: "q2", Type: stanza.GetIQ}.Wrap(nil))
			done <- err
		}()

		for len(sm.Unacked()) == 0 {
			time.Sleep(time.Millisecond)
		}

		ours2, p2 := newSMPeer(t, smAuth+smAfterAuth, func(start xml.StartElement) string {
			if start.Name.Local == "resume" {
				return `<resumed xmlns='urn:xmpp:sm:3' previd='old' h='0'/>`
			}
			return ""
		})
		s2, err := smNewClient(t, ours2, sm)
		if err != nil {
			t.Fatal(err)
		}
		p2.expect(t, "resume")
		p2.expect(t, "iq")
		smServe(t, s2, ours2)
		p2.write(t, `<iq type='result' id='q2'/>`)
		select {
		case err := <-done:
			if err != nil {
				t.Fatalf("SendIQ after the resume: %v", err)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("SendIQ did not return after the resume")
		}
	})
}

func TestXEP0198_5_IQWaiterFailsWithNoResume(t *testing.T) {
	t.Run("new enable", func(t *testing.T) {
		sm := xmpp.NewSM(xmpp.SMState{})
		s, p, ours := smEnabled(t, sm, `<enabled xmlns='urn:xmpp:sm:3' id='old' resume='true'/>`, nil)
		smServe(t, s, ours)
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		done := make(chan error, 1)
		go func() {
			_, err := s.SendIQ(ctx, stanza.IQ{ID: "qn1", Type: stanza.GetIQ}.Wrap(nil))
			done <- err
		}()
		p.expect(t, "iq")

		smEnabled(t, sm, `<enabled xmlns='urn:xmpp:sm:3' id='new' resume='true'/>`, nil)

		select {
		case err := <-done:
			if !errors.Is(err, xmpp.ErrOutputStreamClosed) {
				t.Fatalf("SendIQ after a new enable: %v, want ErrOutputStreamClosed", err)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("SendIQ did not return after the new enable")
		}
	})
	t.Run("failed resume", func(t *testing.T) {
		sm := xmpp.NewSM(xmpp.SMState{})
		s, p, ours := smEnabled(t, sm, `<enabled xmlns='urn:xmpp:sm:3' id='old' resume='true'/>`, nil)
		smServe(t, s, ours)
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		done := make(chan error, 1)
		go func() {
			_, err := s.SendIQ(ctx, stanza.IQ{ID: "qf1", Type: stanza.GetIQ}.Wrap(nil))
			done <- err
		}()
		p.expect(t, "iq")
		ours.Close()

		ours2, p2 := newSMPeer(t, smAuth+smAfterAuth, func(start xml.StartElement) string {
			if start.Name.Local == "resume" {
				return `<failed xmlns='urn:xmpp:sm:3'><item-not-found xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'/></failed>`
			}
			return smBindReply(start)
		})
		if _, err := smNewClient(t, ours2, sm); err != nil {
			t.Fatal(err)
		}
		p2.expect(t, "resume")

		select {
		case err := <-done:
			if !errors.Is(err, xmpp.ErrOutputStreamClosed) {
				t.Fatalf("SendIQ after a failed resume: %v, want ErrOutputStreamClosed", err)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("SendIQ did not return after the failed resume")
		}
	})
	t.Run("no SM, stream end", func(t *testing.T) {
		ours, p := newSMPeer(t, "", nil)
		s := xmpptest.NewClientSession(0, smOrigin, jid.MustParse("example.net"), ours)
		done := make(chan error, 1)
		go func() { done <- s.Serve(nil) }()
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		errc := make(chan error, 1)
		go func() {
			_, err := s.SendIQ(ctx, stanza.IQ{ID: "qn2", Type: stanza.GetIQ}.Wrap(nil))
			errc <- err
		}()
		p.expect(t, "iq")
		ours.Close()
		<-done

		select {
		case err := <-errc:
			if !errors.Is(err, xmpp.ErrOutputStreamClosed) {
				t.Fatalf("SendIQ after the stream end: %v, want ErrOutputStreamClosed", err)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("SendIQ did not return after the stream end")
		}
	})
}

func TestXEP0198_5_UnackedCopy(t *testing.T) {
	sm := xmpp.NewSM(xmpp.SMState{})
	smSentUnacked(t, sm, "u1", "u2")
	got := sm.Unacked()
	if len(got) != 2 || !bytes.Contains(got[0], []byte(`id="u1"`)) || !bytes.Contains(got[1], []byte(`id="u2"`)) {
		t.Fatalf("want u1 and u2, got %q", got)
	}

	got[0] = nil
	if again := sm.Unacked(); len(again) != 2 || again[0] == nil {
		t.Errorf("queue changed through the copy: %q", again)
	}
}

func TestXEP0198_6_EnableFailedRecoverable(t *testing.T) {
	sm := xmpp.NewSM(xmpp.SMState{})
	ours, p := newSMPeer(t, "", func(start xml.StartElement) string {
		if start.Name.Local == "enable" {
			return `<failed xmlns='urn:xmpp:sm:3'><feature-not-implemented xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'/></failed>`
		}
		return ""
	})
	s := xmpptest.NewClientSession(0, smOrigin, jid.MustParse("example.net"), ours)
	err := s.EnableSM(smCtx(t), sm)
	var se stanza.Error
	if !errors.As(err, &se) || se.Condition != stanza.FeatureNotImplemented {
		t.Fatalf("want a feature-not-implemented error, got %v", err)
	}
	p.expect(t, "enable")
	if s.SMEnabled() {
		t.Error("SM enabled after failed")
	}

	smSendMsg(t, s, "m1")
	p.expect(t, "message")
}

func TestXEP0198_6_HandledTooHigh(t *testing.T) {
	sm := xmpp.NewSM(xmpp.SMState{})
	var buf smLockedBuf
	sm.SetLogger(slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug})))
	acked := newSMAcked(t, sm)
	s, p, ours := smEnabled(t, sm, `<enabled xmlns='urn:xmpp:sm:3'/>`, nil)
	smServe(t, s, ours)
	smSendMsg(t, s, "t1")
	p.expect(t, "message")
	p.write(t, `<a xmlns='urn:xmpp:sm:3' h='5'/>`)
	acked.want("t1")
	if !strings.Contains(buf.String(), "event=sm_ack_too_high h=5 sent=1") {
		t.Errorf("want a sm_ack_too_high line, got %q", buf.String())
	}

	if h := smRequest(t, p); h != "0" {
		t.Errorf("want h=0, got %q", h)
	}
}

func TestXEP0198_6_HandledTooLow(t *testing.T) {
	sm := xmpp.NewSM(xmpp.SMState{})
	var buf smLockedBuf
	sm.SetLogger(slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug})))
	acked := newSMAcked(t, sm)
	s, p, ours := smEnabled(t, sm, `<enabled xmlns='urn:xmpp:sm:3'/>`, nil)
	smServe(t, s, ours)
	for _, id := range []string{"t1", "t2", "t3"} {
		smSendMsg(t, s, id)
		p.expect(t, "message")
	}
	p.write(t, `<a xmlns='urn:xmpp:sm:3' h='1'/>`)
	acked.want("t1")

	p.write(t, `<a xmlns='urn:xmpp:sm:3' h='0'/>`)
	smRequest(t, p)
	acked.none()
	if !strings.Contains(buf.String(), "event=sm_ack_too_low h=0 acked=1") {
		t.Errorf("want a sm_ack_too_low line, got %q", buf.String())
	}
	p.write(t, `<a xmlns='urn:xmpp:sm:3' h='3'/>`)
	acked.want("t2", "t3")
}

func TestSM_OnRequestNoInlineAck(t *testing.T) {
	sm := xmpp.NewSM(xmpp.SMState{})
	req := make(chan *xmpp.Session, 1)
	sm.OnRequest = func(s *xmpp.Session) { req <- s }
	s, p, ours := smEnabled(t, sm, `<enabled xmlns='urn:xmpp:sm:3'/>`, nil)
	smServe(t, s, ours)
	p.write(t, `<message id='i1'><body>x</body></message><r xmlns='urn:xmpp:sm:3'/>`)
	select {
	case got := <-req:
		if got != s {
			t.Fatal("OnRequest got another session")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("OnRequest did not run")
	}

	select {
	case el := <-p.got:
		t.Fatalf("client wrote <%s/>, want nothing", el.Name.Local)
	case <-time.After(200 * time.Millisecond):
	}
	if err := s.SendAck(smCtx(t)); err != nil {
		t.Fatal(err)
	}
	if h := smAttr(p.expect(t, "a"), "h"); h != "1" {
		t.Errorf("want h=1, got %q", h)
	}
}

func TestSec_SM_EarlyStanzasAtCap(t *testing.T) {
	sm := xmpp.NewSM(xmpp.SMState{})
	early := strings.Repeat(`<presence xmlns='jabber:client' from='b@example.net/r'/>`, 500)
	_, _, _, err := smEnabledErr(t, sm, early+`<enabled xmlns='urn:xmpp:sm:3'/>`, nil)
	if err != nil {
		t.Fatalf("EnableSM: %v, want nil", err)
	}
}

func TestSec_SM_EarlyStanzasOverCap(t *testing.T) {
	sm := xmpp.NewSM(xmpp.SMState{})
	early := strings.Repeat(`<presence xmlns='jabber:client' from='b@example.net/r'/>`, 501)
	_, _, _, err := smEnabledErr(t, sm, early+`<enabled xmlns='urn:xmpp:sm:3'/>`, nil)
	if !errors.Is(err, xmpp.ErrSMEarlyLimit) {
		t.Fatalf("EnableSM err=%v, want ErrSMEarlyLimit", err)
	}
}

func TestSec_SM_EarlyBytesOverCap(t *testing.T) {
	sm := xmpp.NewSM(xmpp.SMState{})
	body := strings.Repeat("a", 6<<20)
	msg := `<message xmlns='jabber:client' from='b@example.net/r'><body>` + body + `</body></message>`
	_, _, _, err := smEnabledErr(t, sm, msg+msg+`<enabled xmlns='urn:xmpp:sm:3'/>`, nil)
	if !errors.Is(err, xmpp.ErrSMEarlyLimit) {
		t.Fatalf("EnableSM err=%v, want ErrSMEarlyLimit", err)
	}
}
