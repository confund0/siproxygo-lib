// SPDX-License-Identifier: AGPL-3.0-only

package bisat

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/confund0/siproxygo-lib/internal/jingle"
	"github.com/confund0/siproxygo-lib/internal/xmpp/jid"
	"github.com/confund0/siproxygo-lib/internal/xmpp/stanza"
)

const callPeerJID = "bob@example.net/res"

type callPeer struct {
	t    *testing.T
	c    *Client
	peer net.Conn
	d    *xml.Decoder
	ch   chan Event
}

func newCallPeer(t *testing.T) *callPeer {
	t.Helper()
	p := newCallPeerIdle(t)
	p.startSender()
	return p
}

func newCallPeerIdle(t *testing.T) *callPeer {
	t.Helper()
	ch := make(chan Event, 64)
	cfg := testConfig()
	cfg.OnEvent = func(e Event) { ch <- e }
	return newCallPeerCfg(t, cfg, ch)
}

func newCallPeerCfg(t *testing.T, cfg Config, ch chan Event) *callPeer {
	t.Helper()
	c, peer, d := servedClient(t, cfg)
	return &callPeer{t: t, c: c, peer: peer, d: d, ch: ch}
}

func (p *callPeer) startSender() {
	p.c.mu.Lock()
	defer p.c.mu.Unlock()
	p.c.startCallSender(p.c.sess)
}

type callStanza struct {
	XMLName  xml.Name
	ID       string         `xml:"id,attr"`
	To       string         `xml:"to,attr"`
	Type     string         `xml:"type,attr"`
	Jingle   *jingle.Jingle `xml:"urn:xmpp:jingle:1 jingle"`
	Store    *struct{}      `xml:"urn:xmpp:hints store"`
	Err      *stanza.Error  `xml:"error"`
	IBBOpen  *ibbOpen       `xml:"http://jabber.org/protocol/ibb open"`
	IBBData  *ibbData       `xml:"http://jabber.org/protocol/ibb data"`
	IBBClose *ibbClose      `xml:"http://jabber.org/protocol/ibb close"`
	JMI      *jingle.JMI    `xml:",any"`
}

func (p *callPeer) write(raw string) {
	p.t.Helper()
	if _, err := io.WriteString(p.peer, raw); err != nil {
		p.t.Fatal(err)
	}
}

func (p *callPeer) read() callStanza {
	p.t.Helper()
	var s callStanza
	if err := p.d.Decode(&s); err != nil {
		p.t.Fatal(err)
	}
	return s
}

func (p *callPeer) readJMI(name string) callStanza {
	p.t.Helper()
	s := p.read()
	if s.XMLName.Local != "message" || s.JMI == nil || s.JMI.XMLName.Local != name || s.JMI.XMLName.Space != jingle.NSJMI {
		p.t.Fatalf("read %s %+v, want a %s message", s.XMLName.Local, s.JMI, name)
	}
	return s
}

func (p *callPeer) readJingle(action string) callStanza {
	p.t.Helper()
	s := p.read()
	if s.XMLName.Local != "iq" || s.Type != "set" || s.Jingle == nil || s.Jingle.Action != action {
		p.t.Fatalf("read %s type %q %+v, want a %s set", s.XMLName.Local, s.Type, s.Jingle, action)
	}
	return s
}

func (p *callPeer) readReply(id string) (s callStanza, cond string) {
	p.t.Helper()
	s = p.read()
	if s.XMLName.Local != "iq" || s.ID != id || s.Type != "result" && s.Type != "error" {
		p.t.Fatalf("read %s id %q type %q, want the reply to %s", s.XMLName.Local, s.ID, s.Type, id)
	}
	if s.Type == "error" {
		if s.Err == nil {
			p.t.Fatalf("error reply to %s without error", id)
		}
		return s, string(s.Err.Condition)
	}
	return s, ""
}

func (p *callPeer) result(id string) {
	p.t.Helper()
	if _, cond := p.readReply(id); cond != "" {
		p.t.Fatalf("reply to %s: %s, want a result", id, cond)
	}
}

func (p *callPeer) ack(s callStanza) {
	p.t.Helper()
	p.write(`<iq xmlns="jabber:client" type="result" id="` + s.ID + `" from="` + s.To + `" to="alice@example.net/phone"/>`)
}

func (p *callPeer) quiet() {
	p.t.Helper()
	if err := p.peer.SetReadDeadline(time.Now().Add(100 * time.Millisecond)); err != nil {
		p.t.Fatal(err)
	}
	var s callStanza
	if err := p.d.Decode(&s); err == nil {
		p.t.Fatalf("read %s %+v %+v, want nothing", s.XMLName.Local, s.Jingle, s.JMI)
	}
}

func fixture(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func jmiFrom(from, inner string) string {
	return `<message xmlns="jabber:client" type="chat" id="` + rand.Text() + `" from="` + from +
		`" to="alice@example.net/phone">` + inner + `<store xmlns="urn:xmpp:hints"/></message>`
}

func jmiEl(name, sid, inner string) string {
	return `<` + name + ` xmlns="urn:xmpp:jingle-message:0" id="` + sid + `">` + inner + `</` + name + `>`
}

func proposeEl(sid string, media ...string) string {
	s := ""
	for _, m := range media {
		s += `<description xmlns="urn:xmpp:jingle:apps:rtp:1" media="` + m + `"/>`
	}
	return jmiEl("propose", sid, s)
}

func jingleIQ(id, sid, action, inner string) string {
	return `<iq xmlns="jabber:client" type="set" id="` + id + `" from="` + callPeerJID + `" to="alice@example.net/phone">` +
		`<jingle xmlns="urn:xmpp:jingle:1" action="` + action + `" sid="` + sid + `">` + inner + `</jingle></iq>`
}

func ibbIQ(id, inner string) string {
	return `<iq xmlns="jabber:client" type="set" id="` + id + `" from="` + callPeerJID + `" to="alice@example.net/phone">` + inner + `</iq>`
}

func peerSet(t *testing.T, id string, j *jingle.Jingle) string {
	t.Helper()
	b, err := xml.Marshal(j)
	if err != nil {
		t.Fatal(err)
	}
	return `<iq xmlns="jabber:client" type="set" id="` + id + `" from="` + callPeerJID + `" to="alice@example.net/phone">` + string(b) + `</iq>`
}

func peerOffer(t *testing.T, sid string) *jingle.Jingle {
	t.Helper()
	j, err := jingle.FromSDP(nil, fixture(t, "call-offer.sdp"), nil)
	if err != nil {
		t.Fatal(err)
	}
	j.Action, j.SID, j.Initiator = jingle.ActionSessionInitiate, sid, callPeerJID
	return j
}

func candidateEl(name, ufrag, ip string) string {
	return `<content creator="initiator" name="` + name + `"><transport xmlns="urn:xmpp:jingle:transports:ice-udp:1" ufrag="` + ufrag + `" pwd="pwdpwdpwdpwdpwdpwdpwdpwd">` +
		`<candidate component="1" foundation="1" generation="0" id="c1" ip="` + ip + `" port="6000" priority="2130706431" protocol="udp" type="host"/></transport></content>`
}

func candidateSDP(ip string) string {
	return "candidate:1 1 udp 2130706431 " + ip + " 6000 typ host generation 0"
}

func (p *callPeer) outgoing(media ...string) string {
	p.t.Helper()
	sid, err := p.c.Call("bob@example.net", media, "")
	if err != nil {
		p.t.Fatal(err)
	}
	p.readJMI("propose")
	p.write(jmiFrom(callPeerJID, jmiEl("proceed", sid, "")))
	if a := nextEvent[CallAccepted](p.t, p.ch); a.SID != sid || a.From != callPeerJID {
		p.t.Fatalf("got %+v, want CallAccepted from %s", a, callPeerJID)
	}
	return sid
}

func (p *callPeer) initiated() (string, callStanza) {
	p.t.Helper()
	sid := p.outgoing("audio")
	if err := p.c.OfferCall(sid, fixture(p.t, "call-offer.sdp")); err != nil {
		p.t.Fatal(err)
	}
	s := p.readJingle(jingle.ActionSessionInitiate)
	p.ack(s)
	return sid, s
}

func (p *callPeer) active() (string, CallAnswer) {
	p.t.Helper()
	sid, s := p.initiated()
	j, err := jingle.FromSDP(nil, fixture(p.t, "call-answer.sdp"), s.Jingle)
	if err != nil {
		p.t.Fatal(err)
	}
	j.Action, j.SID, j.Responder = jingle.ActionSessionAccept, sid, callPeerJID
	p.write(peerSet(p.t, "acc-"+sid, j))
	p.result("acc-" + sid)
	a := nextEvent[CallAnswer](p.t, p.ch)
	if a.SID != sid {
		p.t.Fatalf("got %+v, want the answer of %s", a, sid)
	}
	return sid, a
}

func (p *callPeer) incoming(media ...string) string {
	p.t.Helper()
	sid := newCallSID()
	p.write(jmiFrom(callPeerJID, proposeEl(sid, media...)))
	if in := nextEvent[CallIncoming](p.t, p.ch); in.SID != sid || in.From != callPeerJID || !slices.Equal(in.Media, media) {
		p.t.Fatalf("got %+v, want CallIncoming %s from %s with %v", in, sid, callPeerJID, media)
	}
	return sid
}

func (p *callPeer) offered() (string, CallOffer) {
	p.t.Helper()
	sid := p.incoming("audio")
	if err := p.c.AcceptCall(sid); err != nil {
		p.t.Fatal(err)
	}
	p.readJMI("proceed")
	p.write(peerSet(p.t, "ini-"+sid, peerOffer(p.t, sid)))
	p.result("ini-" + sid)
	o := nextEvent[CallOffer](p.t, p.ch)
	if o.SID != sid || o.From != callPeerJID {
		p.t.Fatalf("got %+v, want the offer of %s", o, sid)
	}
	return sid, o
}

func (p *callPeer) hangUp(sid string, reason CallReason) {
	p.t.Helper()
	if err := p.c.EndCall(sid, ""); err != nil {
		p.t.Fatal(err)
	}
	p.ack(p.readJingle(jingle.ActionSessionTerminate))
	p.readJMI("finish")
	p.ended(sid, reason)
}

func (p *callPeer) ended(sid string, reason CallReason) CallEnded {
	p.t.Helper()
	e := nextEvent[CallEnded](p.t, p.ch)
	if e.SID != sid || e.Reason != reason {
		p.t.Fatalf("got %+v, want CallEnded %s %s", e, sid, reason)
	}
	return e
}

func chatHint(t *testing.T, s callStanza, to string) {
	t.Helper()
	if s.Type != "chat" || s.Store == nil || s.To != to {
		t.Fatalf("%s: type %q store %v to %q, want chat with a store hint to %s", s.JMI.XMLName.Local, s.Type, s.Store != nil, s.To, to)
	}
}

func TestXEP0353_3_ChatWithStoreHint(t *testing.T) {
	t.Parallel()
	p := newCallPeer(t)
	sid, err := p.c.Call("bob@example.net/x", []string{"audio"}, "")
	if err != nil {
		t.Fatal(err)
	}
	chatHint(t, p.readJMI("propose"), "bob@example.net")
	if err := p.c.EndCall(sid, ""); err != nil {
		t.Fatal(err)
	}
	chatHint(t, p.readJMI("retract"), "bob@example.net")
	p.ended(sid, ReasonCancel)

	in := p.incoming("audio")
	if err := p.c.AcceptCall(in); err != nil {
		t.Fatal(err)
	}
	chatHint(t, p.readJMI("proceed"), callPeerJID)
	if err := p.c.EndCall(in, ""); err != nil {
		t.Fatal(err)
	}
	chatHint(t, p.readJMI("reject"), callPeerJID)
	p.ended(in, ReasonBusy)

	sid, _ = p.initiated()
	if err := p.c.EndCall(sid, ""); err != nil {
		t.Fatal(err)
	}
	p.readJingle(jingle.ActionSessionTerminate)
	chatHint(t, p.readJMI("finish"), callPeerJID)
}

func TestXEP0353_3_1_ProposeID(t *testing.T) {
	t.Parallel()
	uuid := regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
	p := newCallPeer(t)
	seen := map[string]bool{}
	for range 3 {
		sid, err := p.c.Call("bob@example.net", []string{"audio"}, "")
		if err != nil {
			t.Fatal(err)
		}
		s := p.readJMI("propose")
		if !uuid.MatchString(sid) || s.JMI.ID != sid || s.ID != "jm-propose-"+sid || seen[sid] {
			t.Fatalf("sid %q, propose id %q, message id %q: want a new UUIDv4 in both", sid, s.JMI.ID, s.ID)
		}
		seen[sid] = true
	}
	for range 1000 {
		sid := newCallSID()
		if !uuid.MatchString(sid) || seen[sid] {
			t.Fatalf("sid %q: want a new UUIDv4", sid)
		}
		seen[sid] = true
	}
}

func TestXEP0353_3_1_AppSID(t *testing.T) {
	t.Parallel()
	p := newCallPeer(t)
	const app = "Qm9iJ3MgY2FsbCBpZDE2"
	sid, err := p.c.Call("bob@example.net", []string{"audio"}, app)
	if err != nil {
		t.Fatal(err)
	}
	if s := p.readJMI("propose"); sid != app || s.JMI.ID != app || s.ID != "jm-propose-"+app {
		t.Fatalf("sid %q, propose id %q, message id %q: want %q", sid, s.JMI.ID, s.ID, app)
	}

	if _, err := p.c.Call("bob@example.net", []string{"audio"}, app); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("Call with open sid: %v, want ErrInvalidArgument", err)
	}
	if err := p.c.EndCall(app, ""); err != nil {
		t.Fatal(err)
	}
	p.readJMI("retract")
	p.ended(app, ReasonCancel)
	in := p.incoming("audio")
	for _, used := range []string{app, in} {
		if _, err := p.c.Call("bob@example.net", []string{"audio"}, used); !errors.Is(err, ErrInvalidArgument) {
			t.Fatalf("Call with used sid %q: %v, want ErrInvalidArgument", used, err)
		}
	}
}

func TestCall_RoomJIDRefused(t *testing.T) {
	t.Parallel()
	p := newCallPeer(t)
	p.c.roomsMu.Lock()
	p.c.rooms[testRoom] = &mucRoom{jid: jid.MustParse(testRoom), nick: "alice", state: RoomStateJoined}
	p.c.roomsJoined["left@conference.example.net"] = true
	p.c.roomsMu.Unlock()
	for _, to := range []string{testRoom, testRoom + "/bob", "left@conference.example.net"} {
		if _, err := p.c.Call(to, []string{"audio"}, ""); !errors.Is(err, ErrInvalidArgument) {
			t.Fatalf("Call(%q): %v, want ErrInvalidArgument", to, err)
		}
	}
	p.c.mu.Lock()
	n := len(p.c.calls)
	p.c.mu.Unlock()
	if n != 0 {
		t.Fatalf("%d calls open, want none", n)
	}
}

func TestXEP0353_3_1_DescriptionPerMedia(t *testing.T) {
	t.Parallel()
	p := newCallPeer(t)
	sid, err := p.c.Call("bob@example.net", []string{"audio", "video"}, "")
	if err != nil {
		t.Fatal(err)
	}
	s := p.readJMI("propose")
	var got []string
	for _, d := range s.JMI.Descriptions {
		if d.XMLName.Space != jingle.NSRTP {
			t.Fatalf("description %+v, want the RTP namespace", d)
		}
		got = append(got, d.Media)
	}
	if !slices.Equal(got, []string{"audio", "video"}) {
		t.Fatalf("descriptions %v, want audio and video", got)
	}
	for _, bad := range [][]string{nil, {"text"}, {"audio", "audio"}} {
		if _, err := p.c.Call("bob@example.net", bad, ""); !errors.Is(err, ErrInvalidArgument) {
			t.Fatalf("Call with media %v: %v, want ErrInvalidArgument", bad, err)
		}
	}

	if err := p.c.EndCall(sid, ""); err != nil {
		t.Fatal(err)
	}
	p.readJMI("retract")
	p.ended(sid, ReasonCancel)

	p.incoming("audio", "video")
	p.write(jmiFrom(callPeerJID, jmiEl("propose", newCallSID(), `<description xmlns="urn:example:other" media="audio"/>`)))
	p.write(jmiFrom(callPeerJID, proposeEl(newCallSID(), "text")))
	p.write(jmiFrom(callPeerJID, proposeEl(newCallSID())))
	noEvent(t, p.ch)
}

func TestXEP0353_3_3_RetractReason(t *testing.T) {
	t.Parallel()
	p := newCallPeer(t)
	sid, err := p.c.Call("bob@example.net", []string{"audio"}, "")
	if err != nil {
		t.Fatal(err)
	}
	p.readJMI("propose")
	if err := p.c.EndCall(sid, ""); err != nil {
		t.Fatal(err)
	}
	s := p.readJMI("retract")
	if s.JMI.ID != sid || s.JMI.Reason == nil || s.JMI.Reason.Condition != "cancel" {
		t.Fatalf("retract %+v, want sid %s with <cancel/>", s.JMI, sid)
	}
	p.ended(sid, ReasonCancel)

	in := p.incoming("audio")
	p.write(jmiFrom(callPeerJID, jmiEl("retract", in, "")))
	p.ended(in, ReasonCancel)
}

func TestXEP0353_3_5_RejectReason(t *testing.T) {
	t.Parallel()
	p := newCallPeer(t)
	in := p.incoming("audio")
	if err := p.c.EndCall(in, ""); err != nil {
		t.Fatal(err)
	}
	s := p.readJMI("reject")
	if s.To != callPeerJID || s.JMI.ID != in || s.JMI.Reason == nil || s.JMI.Reason.Condition != "busy" {
		t.Fatalf("reject to %s %+v, want sid %s with <busy/> to %s", s.To, s.JMI, in, callPeerJID)
	}
	p.ended(in, ReasonBusy)

	sid, err := p.c.Call("bob@example.net", []string{"audio"}, "")
	if err != nil {
		t.Fatal(err)
	}
	p.readJMI("propose")
	p.write(jmiFrom(callPeerJID, jmiEl("reject", sid, "")))
	p.ended(sid, ReasonBusy)
}

func TestXEP0353_3_7_Finish(t *testing.T) {
	t.Parallel()
	p := newCallPeer(t)

	sid, _ := p.active()
	if err := p.c.EndCall(sid, ""); err != nil {
		t.Fatal(err)
	}
	term := p.readJingle(jingle.ActionSessionTerminate)
	fin := p.readJMI("finish")
	if term.Jingle.Reason == nil || term.Jingle.Reason.Condition != "success" || fin.To != callPeerJID ||
		fin.JMI.ID != sid || fin.JMI.Reason == nil || fin.JMI.Reason.Condition != "success" {
		t.Fatalf("terminate %+v, finish to %s %+v: want <success/> in both", term.Jingle.Reason, fin.To, fin.JMI)
	}
	p.ack(term)
	p.ended(sid, ReasonSuccess)

	sid, _ = p.active()
	p.write(jingleIQ("t1", sid, jingle.ActionSessionTerminate, `<reason><expired/></reason>`))
	p.result("t1")
	fin = p.readJMI("finish")
	if fin.JMI.ID != sid || fin.JMI.Reason == nil || fin.JMI.Reason.Condition != "expired" {
		t.Fatalf("finish %+v, want %s with <expired/>", fin.JMI, sid)
	}
	p.ended(sid, ReasonExpired)

	sid, _ = p.offered()
	p.write(jmiFrom(callPeerJID, jmiEl("finish", sid, `<reason xmlns="urn:xmpp:jingle:1"><success/></reason>`)))
	p.ended(sid, ReasonSuccess)
}

func TestXEP0353_6_NoAutoProceed(t *testing.T) {
	t.Parallel()
	p := newCallPeer(t)
	p.c.mu.Lock()
	p.c.contacts = map[string]string{"bob@example.net": "both"}
	p.c.mu.Unlock()
	p.incoming("audio")
	p.quiet()
}

func TestXEP0353_3_6_InitiateMatchesPropose(t *testing.T) {
	t.Parallel()
	p := newCallPeer(t)
	sid := p.incoming("video")
	if err := p.c.AcceptCall(sid); err != nil {
		t.Fatal(err)
	}
	p.readJMI("proceed")
	p.write(peerSet(t, "i1", peerOffer(t, sid)))
	p.result("i1")
	term := p.readJingle(jingle.ActionSessionTerminate)
	if term.Jingle.Reason == nil || term.Jingle.Reason.Condition != "security-error" {
		t.Fatalf("terminate %+v, want <security-error/>", term.Jingle.Reason)
	}
	p.readJMI("finish")
	if e := p.ended(sid, ReasonSecurityError); e.By != CallEndedByLocal {
		t.Fatalf("got %+v, want By local", e)
	}
}

func TestXEP0166_6_3_1_AckInitiate(t *testing.T) {
	t.Parallel()
	p := newCallPeer(t)
	sid := newCallSID()
	p.write(peerSet(t, "i1", peerOffer(t, sid)))
	p.result("i1")
	in := nextEvent[CallIncoming](t, p.ch)
	if in.SID != sid || in.From != callPeerJID || !slices.Equal(in.Media, []string{"audio"}) {
		t.Fatalf("got %+v, want CallIncoming %s audio from %s", in, sid, callPeerJID)
	}
	o := nextEvent[CallOffer](t, p.ch)
	if o.SID != sid || !strings.Contains(o.SDP, "a=ice-ufrag:abcd") {
		t.Fatalf("got %+v, want the offer SDP", o)
	}

	if err := p.c.AcceptCall(sid); err != nil {
		t.Fatal(err)
	}
	p.quiet()
}

func TestXEP0166_6_3_1_AckThenTerminate(t *testing.T) {
	t.Parallel()
	p := newCallPeer(t)
	bad := func(sid string) *jingle.Jingle {
		j := peerOffer(t, sid)
		j.Contents[0].Description.PayloadTypes = nil
		return j
	}

	sid := newCallSID()
	p.write(peerSet(t, "i1", bad(sid)))
	p.result("i1")
	term := p.readJingle(jingle.ActionSessionTerminate)
	if term.To != callPeerJID || term.Jingle.SID != sid || term.Jingle.Reason == nil || term.Jingle.Reason.Condition != "failed-application" {
		t.Fatalf("terminate to %s %+v, want %s <failed-application/>", term.To, term.Jingle, sid)
	}
	p.ack(term)
	p.readJMI("finish")
	noEvent(t, p.ch)

	sid = p.incoming("audio")
	if err := p.c.AcceptCall(sid); err != nil {
		t.Fatal(err)
	}
	p.readJMI("proceed")
	p.write(peerSet(t, "i2", bad(sid)))
	p.result("i2")
	p.readJingle(jingle.ActionSessionTerminate)
	p.ended(sid, ReasonFailedApplication)
}

func TestXEP0166_6_3_2_Malformed(t *testing.T) {
	t.Parallel()
	p := newCallPeer(t)
	for i, raw := range []string{
		`<iq xmlns="jabber:client" type="set" id="m0" from="` + callPeerJID + `"><jingle xmlns="urn:xmpp:jingle:1" action="session-initiate"/></iq>`,
		jingleIQ("m1", "s1", "session-begin", ""),
		jingleIQ("m2", "s2", jingle.ActionTransportInfo, `<content creator="initiator" name="0"><transport xmlns="urn:xmpp:jingle:transports:ice-udp:1"><candidate port="x"/></transport></content>`),
	} {
		p.write(raw)
		s, cond := p.readReply(fmt.Sprintf("m%d", i))
		if cond != string(stanza.BadRequest) || s.Err.Type != stanza.Cancel {
			t.Fatalf("request %d: %s %s, want cancel bad-request", i, s.Err.Type, cond)
		}
	}
	noEvent(t, p.ch)
}

func TestXEP0166_6_7_Terminate(t *testing.T) {
	t.Parallel()
	p := newCallPeer(t)
	sid, _ := p.initiated()
	if err := p.c.EndCall(sid, ""); err != nil {
		t.Fatal(err)
	}

	if err := p.c.AddCallCandidate(sid, ICECandidate{Candidate: candidateSDP("192.0.2.1"), Mid: "0"}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("AddCallCandidate after EndCall: %v, want ErrNotFound", err)
	}
	term := p.readJingle(jingle.ActionSessionTerminate)
	if term.Jingle.Reason == nil || term.Jingle.Reason.Condition != "cancel" {
		t.Fatalf("terminate %+v, want <cancel/> before session-accept", term.Jingle.Reason)
	}
	p.ack(term)
	p.readJMI("finish")
	p.ended(sid, ReasonCancel)

	sid, _ = p.offered()
	if err := p.c.EndCall(sid, ""); err != nil {
		t.Fatal(err)
	}
	term = p.readJingle(jingle.ActionSessionTerminate)
	if term.Jingle.Reason == nil || term.Jingle.Reason.Condition != "decline" {
		t.Fatalf("terminate %+v, want <decline/>", term.Jingle.Reason)
	}
	p.ended(sid, ReasonDecline)
}

func TestXEP0166_6_7_AckTerminate(t *testing.T) {
	t.Parallel()
	p := newCallPeer(t)
	sid, _ := p.offered()
	p.write(jingleIQ("t1", sid, jingle.ActionSessionTerminate, `<reason><busy/><text>later</text></reason>`))
	p.result("t1")
	p.readJMI("finish")
	if e := p.ended(sid, ReasonBusy); e.Text != "later" {
		t.Fatalf("got %+v, want Text later", e)
	}
}

func TestXEP0166_6_7_UnknownAfterTerminate(t *testing.T) {
	t.Parallel()
	p := newCallPeer(t)
	sid, _ := p.initiated()
	if err := p.c.EndCall(sid, ""); err != nil {
		t.Fatal(err)
	}
	p.ack(p.readJingle(jingle.ActionSessionTerminate))
	p.readJMI("finish")
	p.ended(sid, ReasonCancel)
	p.write(jingleIQ("x1", sid, jingle.ActionTransportInfo, candidateEl("0", "wxyz", "192.0.2.1")))
	s, cond := p.readReply("x1")
	if cond != string(stanza.ItemNotFound) || s.Err.App != jingle.CondUnknownSession {
		t.Fatalf("reply %s %+v, want item-not-found with unknown-session", cond, s.Err)
	}

	sid, _ = p.initiated()
	p.write(strings.Replace(jingleIQ("x2", sid, jingle.ActionTransportInfo, ""), callPeerJID, "mallory@example.net/x", 1))
	if s, cond := p.readReply("x2"); cond != string(stanza.ItemNotFound) || s.Err.App != jingle.CondUnknownSession {
		t.Fatalf("reply %s %+v, want item-not-found with unknown-session", cond, s.Err)
	}
}

func TestXEP0166_6_7_TerminateReplyIgnored(t *testing.T) {
	t.Parallel()
	var logs lockedBuf
	ch := make(chan Event, 64)
	cfg := testConfig()
	cfg.OnEvent = func(e Event) { ch <- e }
	cfg.Logger = slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	p := newCallPeerCfg(t, cfg, ch)
	p.startSender()
	sid, _ := p.initiated()
	if err := p.c.EndCall(sid, ""); err != nil {
		t.Fatal(err)
	}
	term := p.readJingle(jingle.ActionSessionTerminate)
	p.readJMI("finish")
	p.ended(sid, ReasonCancel)
	p.write(`<iq xmlns="jabber:client" type="error" id="` + term.ID + `" from="` + term.To + `"><error type="cancel">` +
		`<item-not-found xmlns="urn:ietf:params:xml:ns:xmpp-stanzas"/></error></iq>`)

	p.write(jingleIQ("x1", sid, jingle.ActionTransportInfo, candidateEl("0", "wxyz", "192.0.2.1")))
	if s, cond := p.readReply("x1"); cond != string(stanza.ItemNotFound) || s.Err.App != jingle.CondUnknownSession {
		t.Fatalf("reply %s %+v, want item-not-found with unknown-session", cond, s.Err)
	}
	noEvent(t, p.ch)
	p.quiet()
	for _, l := range strings.Split(logs.String(), "\n") {
		if strings.Contains(l, "event=call_iq ") && strings.Contains(l, "action=session-terminate") {
			t.Fatalf("got a call_iq event for the terminate, want none (it keeps no waiter): %s", l)
		}
	}
}

func TestXEP0166_6_8_SessionPing(t *testing.T) {
	t.Parallel()
	p := newCallPeer(t)
	sid, _ := p.active()
	p.write(jingleIQ("p1", sid, jingle.ActionSessionInfo, ""))
	p.result("p1")
	p.write(jingleIQ("p2", sid, jingle.ActionDescriptionInfo, ""))
	p.result("p2")
	noEvent(t, p.ch)
}

func TestXEP0166_6_8_UnsupportedInfo(t *testing.T) {
	t.Parallel()
	p := newCallPeer(t)
	sid, _ := p.active()
	p.write(jingleIQ("u1", sid, jingle.ActionSessionInfo, `<foo xmlns="urn:example:info"/>`))
	s, cond := p.readReply("u1")
	if cond != string(stanza.FeatureNotImplemented) || s.Err.App != jingle.CondUnsupportedInfo || s.Err.Type != stanza.Modify {
		t.Fatalf("reply %s %+v, want modify feature-not-implemented with unsupported-info", cond, s.Err)
	}
}

func TestXEP0166_7_1_InitiatorAttr(t *testing.T) {
	t.Parallel()
	p := newCallPeer(t)
	sid, s := p.initiated()
	if s.Jingle.Initiator != "alice@example.net/phone" || s.Jingle.Responder != "" {
		t.Fatalf("session-initiate initiator %q responder %q, want our full JID and none", s.Jingle.Initiator, s.Jingle.Responder)
	}
	p.hangUp(sid, ReasonCancel)
	sid, _ = p.offered()
	if err := p.c.AnswerCall(sid, fixture(t, "call-answer.sdp")); err != nil {
		t.Fatal(err)
	}
	s = p.readJingle(jingle.ActionSessionAccept)
	if s.Jingle.Responder != "alice@example.net/phone" || s.Jingle.Initiator != "" {
		t.Fatalf("session-accept initiator %q responder %q, want none and our full JID", s.Jingle.Initiator, s.Jingle.Responder)
	}
}

func TestXEP0166_7_1_FromNotInitiator(t *testing.T) {
	t.Parallel()
	p := newCallPeer(t)
	sid := newCallSID()
	j := peerOffer(t, sid)
	j.Initiator = "mallory@example.org/x"
	p.write(peerSet(t, "i1", j))
	p.result("i1")
	if in := nextEvent[CallIncoming](t, p.ch); in.From != callPeerJID {
		t.Fatalf("got %+v, want From = the IQ from", in)
	}
	if o := nextEvent[CallOffer](t, p.ch); o.From != callPeerJID {
		t.Fatalf("got %+v, want From = the IQ from", o)
	}
	if err := p.c.AnswerCall(sid, fixture(t, "call-answer.sdp")); err != nil {
		t.Fatal(err)
	}
	if s := p.readJingle(jingle.ActionSessionAccept); s.To != callPeerJID {
		t.Fatalf("session-accept to %s, want %s", s.To, callPeerJID)
	}
}

func TestXEP0166_7_2_Actions(t *testing.T) {
	t.Parallel()
	n := 0
	for _, a := range []string{"content-accept", "content-add", "content-modify", "content-reject", "content-remove",
		"description-info", "security-info", "session-accept", "session-info", "session-initiate", "session-terminate",
		"transport-accept", "transport-info", "transport-reject", "transport-replace"} {
		if !jingle.ValidAction(a) {
			t.Errorf("ValidAction(%q) false, want true", a)
		}
		n++
	}
	if n != 15 || jingle.ValidAction("session-start") || jingle.ValidAction("") {
		t.Fatal("ValidAction takes an action XEP-0166 7.2 does not define")
	}
	p := newCallPeer(t)
	sid, _ := p.active()
	p.write(jingleIQ("a1", sid, "session-start", ""))
	if s, cond := p.readReply("a1"); cond != string(stanza.BadRequest) {
		t.Fatalf("reply %s %+v, want bad-request", cond, s.Err)
	}
}

func TestXEP0166_11_Features(t *testing.T) {
	t.Parallel()
	c, _ := handlerClient(t)
	out := feedOut(t, c, `<iq xmlns="jabber:client" type="get" id="d1" from="bob@example.net/x"><query xmlns="http://jabber.org/protocol/disco#info"/></iq>`)
	_, inf := ownInfoReply(t, out)
	var got []string
	for _, f := range inf.Features {
		got = append(got, f.Var)
	}
	for _, want := range []string{jingle.NS, jingle.NSRTP, jingle.NSAudio, jingle.NSVideo, jingle.NSICEUDP,
		jingle.NSDTLS, jingle.NSRTCPFB, jingle.NSHdrExt, jingle.NSRFC5576, jingle.NSJMI} {
		if !slices.Contains(got, want) {
			t.Errorf("features %v, want %s", got, want)
		}
	}
}

func TestXEP0167_5_CallFlow(t *testing.T) {
	t.Parallel()
	p := newCallPeer(t)

	sid, a := p.active()
	if !strings.Contains(a.SDP, "a=ice-ufrag:wxyz") {
		t.Fatalf("answer SDP %q, want bob's ufrag", a.SDP)
	}
	p.hangUp(sid, ReasonSuccess)

	sid, o := p.offered()
	if !strings.Contains(o.SDP, "a=ice-ufrag:abcd") {
		t.Fatalf("offer SDP %q, want bob's ufrag", o.SDP)
	}
	if err := p.c.AnswerCall(sid, fixture(t, "call-answer.sdp")); err != nil {
		t.Fatal(err)
	}
	s := p.readJingle(jingle.ActionSessionAccept)
	if s.Jingle.SID != sid || len(s.Jingle.Contents) != 1 || s.Jingle.Contents[0].Transport == nil || s.Jingle.Contents[0].Transport.Ufrag != "wxyz" {
		t.Fatalf("session-accept %+v, want sid %s with our ufrag", s.Jingle, sid)
	}
	p.ack(s)
	if err := p.c.AnswerCall(sid, fixture(t, "call-answer.sdp")); !errors.Is(err, ErrCallState) {
		t.Fatalf("second AnswerCall: %v, want ErrCallState", err)
	}
}

func TestXEP0176_5_5_CandidatesInInitiate(t *testing.T) {
	t.Parallel()
	p := newCallPeerIdle(t)
	sid, err := p.c.Call("bob@example.net", []string{"audio"}, "")
	if err != nil {
		t.Fatal(err)
	}
	p.write(jmiFrom(callPeerJID, jmiEl("proceed", sid, "")))
	nextEvent[CallAccepted](t, p.ch)
	cand := func(ip string) ICECandidate {
		return ICECandidate{Candidate: "candidate:1 1 udp 2130706431 " + ip + " 5000 typ host", Mid: "0"}
	}

	if err := p.c.AddCallCandidate(sid, cand("10.0.0.1")); err != nil {
		t.Fatal(err)
	}
	if err := p.c.OfferCall(sid, fixture(t, "call-offer.sdp")); err != nil {
		t.Fatal(err)
	}

	if err := p.c.AddCallCandidate(sid, cand("10.0.0.2")); err != nil {
		t.Fatal(err)
	}
	if err := p.c.AddCallCandidate(sid, ICECandidate{Candidate: "candidate:1 1 udp 2130706431 10.0.0.3 5000 typ host", MLineIndex: 0}); err != nil {
		t.Fatal(err)
	}
	if err := p.c.AddCallCandidate(sid, ICECandidate{Candidate: "candidate:1 1 tcp 2130706431 10.0.0.4 5000 typ host tcptype passive", Mid: "0"}); err != nil {
		t.Fatal(err)
	}
	if err := p.c.AddCallCandidate(sid, ICECandidate{}); err != nil {
		t.Fatal(err)
	}
	if err := p.c.AddCallCandidate(sid, ICECandidate{Candidate: "candidate:1 1 udp 1 10.0.0.5 5000 typ host", Mid: "9"}); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("candidate of an unknown mid: %v, want ErrInvalidArgument", err)
	}
	p.startSender()
	p.readJMI("propose")
	ini := p.readJingle(jingle.ActionSessionInitiate)
	ips := func(j *jingle.Jingle) []string {
		var s []string
		for _, c := range j.Contents[0].Transport.Candidates {
			s = append(s, c.IP)
		}
		return s
	}
	if got := ips(ini.Jingle); !slices.Equal(got, []string{"192.168.1.100", "10.0.0.1"}) {
		t.Fatalf("session-initiate candidates %v, want the offer's and 10.0.0.1", got)
	}
	p.ack(ini)
	ti := p.readJingle(jingle.ActionTransportInfo)
	ct := ti.Jingle.Contents
	if len(ct) != 1 || ct[0].Name != "0" || ct[0].Creator != "initiator" || ct[0].Transport.Ufrag != "abcd" || ct[0].Transport.Pwd != "1234567890abcdefghij" {
		t.Fatalf("transport-info %+v, want one content 0 with our ufrag and pwd", ct)
	}
	if got := ips(ti.Jingle); !slices.Equal(got, []string{"10.0.0.2", "10.0.0.3"}) {
		t.Fatalf("transport-info candidates %v, want 10.0.0.2 and 10.0.0.3 in one stanza", got)
	}
}

func TestXEP0176_5_8_AckCandidate(t *testing.T) {
	t.Parallel()
	p := newCallPeer(t)
	sid, s := p.initiated()

	p.write(jingleIQ("t1", sid, jingle.ActionTransportInfo, candidateEl("0", "wxyz", "192.0.2.1")))
	p.result("t1")
	noEvent(t, p.ch)
	j, err := jingle.FromSDP(nil, fixture(t, "call-answer.sdp"), s.Jingle)
	if err != nil {
		t.Fatal(err)
	}
	j.Action, j.SID = jingle.ActionSessionAccept, sid
	p.write(peerSet(t, "a1", j))
	p.result("a1")
	nextEvent[CallAnswer](t, p.ch)
	want := CallCandidate{SID: sid, Candidate: ICECandidate{Candidate: candidateSDP("192.0.2.1"), Mid: "0", MLineIndex: 0, Ufrag: "wxyz"}}
	if got := nextEvent[CallCandidate](t, p.ch); got != want {
		t.Fatalf("got %+v, want %+v", got, want)
	}

	p.write(jingleIQ("t2", sid, jingle.ActionTransportInfo, candidateEl("0", "wxyz", "192.0.2.2")+candidateEl("7", "wxyz", "192.0.2.3")))
	p.result("t2")
	want.Candidate.Candidate = candidateSDP("192.0.2.2")
	if got := nextEvent[CallCandidate](t, p.ch); got != want {
		t.Fatalf("got %+v, want %+v", got, want)
	}
	p.write(jingleIQ("t3", sid, jingle.ActionTransportInfo, strings.Replace(candidateEl("0", "wxyz", "192.0.2.4"), `"udp"`, `"tcp"`, 1)))
	p.result("t3")
	noEvent(t, p.ch)
}

func TestCall_ResponderHoldsCandidates(t *testing.T) {
	t.Parallel()
	p := newCallPeer(t)
	sid, _ := p.offered()
	p.write(jingleIQ("t1", sid, jingle.ActionTransportInfo, candidateEl("0", "abcd", "192.0.2.1")))
	p.result("t1")
	p.write(jingleIQ("t2", sid, jingle.ActionTransportInfo, candidateEl("0", "abcd", "192.0.2.2")))
	p.result("t2")
	noEvent(t, p.ch)
	if err := p.c.AnswerCall(sid, fixture(t, "call-answer.sdp")); err != nil {
		t.Fatal(err)
	}
	for _, ip := range []string{"192.0.2.1", "192.0.2.2"} {
		if got := nextEvent[CallCandidate](t, p.ch); got.Candidate.Candidate != candidateSDP(ip) {
			t.Fatalf("got %+v, want %s", got, ip)
		}
	}
	p.ack(p.readJingle(jingle.ActionSessionAccept))
	p.write(jingleIQ("t3", sid, jingle.ActionTransportInfo, candidateEl("0", "abcd", "192.0.2.3")))
	p.result("t3")
	if got := nextEvent[CallCandidate](t, p.ch); got.Candidate.Candidate != candidateSDP("192.0.2.3") {
		t.Fatalf("got %+v, want 192.0.2.3", got)
	}
}

func TestCall_IQErrorEndsCall(t *testing.T) {
	t.Parallel()
	p := newCallPeer(t)
	for _, tc := range []struct {
		cond   string
		reason CallReason
	}{
		{"service-unavailable", ReasonConnectivityError},
		{"item-not-found", ReasonFailedApplication},
	} {
		sid := p.outgoing("audio")
		if err := p.c.OfferCall(sid, fixture(t, "call-offer.sdp")); err != nil {
			t.Fatal(err)
		}
		s := p.readJingle(jingle.ActionSessionInitiate)
		p.write(`<iq xmlns="jabber:client" type="error" id="` + s.ID + `" from="` + s.To + `"><error type="cancel"><` + tc.cond +
			` xmlns="urn:ietf:params:xml:ns:xmpp-stanzas"/></error></iq>`)
		if e := p.ended(sid, tc.reason); e.Text != tc.cond {
			t.Fatalf("got %+v, want Text %s", e, tc.cond)
		}
	}

	p.quiet()
}

func TestCall_NewSessionEndsCalls(t *testing.T) {
	t.Parallel()
	srv := newSMServer(t)
	c, ch := smClient(t, testConfig(), srv)
	smConnect(t, c, srv)
	waitConnected(t, ch)
	sid := newCallSID()
	srv.toClient(t, jmiFrom(callPeerJID, proposeEl(sid, "audio")))
	eventOf[CallIncoming](t, ch, func(e CallIncoming) bool { return e.SID == sid })

	srv.drop()
	if evs := waitConnected(t, ch); !evs[len(evs)-1].(StateChanged).Resumed {
		t.Fatal("want a resumed session")
	}
	if err := c.AcceptCall(sid); err != nil {
		t.Fatalf("AcceptCall after a resume: %v", err)
	}
	srv.mu.Lock()
	srv.failResume = true
	srv.mu.Unlock()
	srv.drop()
	evs := waitConnected(t, ch)
	if evs[len(evs)-1].(StateChanged).Resumed {
		t.Fatal("want a new session")
	}

	isEnd := func(e CallEnded) bool { return e.SID == sid }
	var ce CallEnded
	if i := slices.IndexFunc(evs, func(e Event) bool { c, ok := e.(CallEnded); return ok && isEnd(c) }); i >= 0 {
		ce = evs[i].(CallEnded)
	} else {
		ce = eventOf(t, ch, isEnd)
	}
	if ce.Reason != ReasonConnectivityError || ce.By != CallEndedByLocal {
		t.Fatalf("got %+v, want CallEnded %s connectivity-error by local", ce, sid)
	}
	if err := c.EndCall(sid, ""); !errors.Is(err, ErrNotFound) {
		t.Fatalf("EndCall after a new session: %v, want ErrNotFound", err)
	}
}

func (p *callPeer) blockOut() {
	p.t.Helper()
	p.write(`<iq xmlns="jabber:client" type="get" id="blk" from="example.net"><ping xmlns="urn:xmpp:ping"/></iq>`)

	time.Sleep(50 * time.Millisecond)
}

func (p *callPeer) resumeSender() {
	p.t.Helper()

	time.Sleep(100 * time.Millisecond)
	p.c.mu.Lock()
	p.c.sessStop()
	p.c.sessCtx, p.c.sessStop = context.WithCancel(context.Background())
	p.c.mu.Unlock()
	p.startSender()
}

func TestCall_DropKeepsJMI(t *testing.T) {
	t.Parallel()
	p := newCallPeer(t)
	sid := p.incoming("audio")
	p.blockOut()
	if err := p.c.AcceptCall(sid); err != nil {
		t.Fatal(err)
	}
	p.resumeSender()
	p.result("blk")
	p.readJMI("proceed")
	p.write(peerSet(t, "ini-"+sid, peerOffer(t, sid)))
	p.result("ini-" + sid)
	if o := nextEvent[CallOffer](t, p.ch); o.SID != sid {
		t.Fatalf("got %+v, want the offer of %s", o, sid)
	}
}

func TestCall_DropKeepsIQ(t *testing.T) {
	t.Parallel()
	p := newCallPeer(t)
	sid := p.outgoing("audio")
	p.blockOut()
	if err := p.c.OfferCall(sid, fixture(t, "call-offer.sdp")); err != nil {
		t.Fatal(err)
	}
	p.resumeSender()
	p.result("blk")
	s := p.readJingle(jingle.ActionSessionInitiate)
	if s.Jingle.SID != sid {
		t.Fatalf("session-initiate of %s, want %s", s.Jingle.SID, sid)
	}
	p.ack(s)
}

type cutConn struct {
	net.Conn
	cut *atomic.Bool
}

func (c cutConn) Write(b []byte) (int, error) {
	if bytes.Contains(b, []byte("session-initiate")) && c.cut.CompareAndSwap(false, true) {
		c.Conn.Close()
		return 0, net.ErrClosed
	}
	return c.Conn.Write(b)
}

func TestCall_ResendCutStanza(t *testing.T) {
	t.Parallel()
	srv := newSMServer(t)
	var cut atomic.Bool
	srv.wrap = func(c net.Conn) net.Conn { return cutConn{c, &cut} }
	inits := make(chan string, 4)
	srv.iq = func(inner string) (string, string) {
		if strings.Contains(inner, "session-initiate") {
			inits <- inner
			return "result", ""
		}
		return "", ""
	}
	c, ch := smClient(t, testConfig(), srv)
	smConnect(t, c, srv)
	waitConnected(t, ch)
	sid, err := c.Call("bob@example.net", []string{"audio"}, "")
	if err != nil {
		t.Fatal(err)
	}
	srv.toClient(t, jmiFrom(callPeerJID, jmiEl("proceed", sid, "")))
	eventOf(t, ch, func(e CallAccepted) bool { return e.SID == sid })

	offer := strings.TrimRight(fixture(t, "call-offer.sdp"), "\n")
	for i := range 80 {
		offer += fmt.Sprintf("\na=candidate:%d 1 UDP 2130706431 192.168.1.%d %d typ host generation 0", i+2, i+2, 50000+i)
	}
	if err := c.OfferCall(sid, offer+"\n"); err != nil {
		t.Fatal(err)
	}
	if evs := waitConnected(t, ch); !evs[len(evs)-1].(StateChanged).Resumed {
		t.Fatal("want a resumed session")
	}
	select {
	case in := <-inits:
		if !strings.Contains(in, sid) {
			t.Fatalf("session-initiate %.80s, want sid %s", in, sid)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no session-initiate on the resumed stream")
	}
	if !cut.Load() {
		t.Fatal("the stream was not cut")
	}
}

func TestCall_EndCallBadReason(t *testing.T) {
	t.Parallel()
	p := newCallPeer(t)
	sid := p.incoming("audio")
	if err := p.c.EndCall(sid, "hang up"); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("EndCall with a bad reason: %v, want ErrInvalidArgument", err)
	}
	if err := p.c.EndCall(sid, ""); err != nil {
		t.Fatal(err)
	}
	if s := p.readJMI("reject"); s.JMI.Reason == nil || s.JMI.Reason.Condition != string(ReasonBusy) {
		t.Fatalf("reject reason %+v, want busy", s.JMI.Reason)
	}
}

func TestCall_RetractFromOtherResource(t *testing.T) {
	t.Parallel()
	p := newCallPeer(t)
	sid := p.incoming("audio")
	p.write(jmiFrom("bob@example.net/other", jmiEl("retract", sid, `<reason xmlns="urn:xmpp:jingle:1"><cancel/><text>other</text></reason>`)))
	p.write(jmiFrom(callPeerJID, jmiEl("retract", sid, `<reason xmlns="urn:xmpp:jingle:1"><cancel/><text>peer</text></reason>`)))
	if e := p.ended(sid, ReasonCancel); e.Text != "peer" {
		t.Fatalf("got %+v, want the retract of %s", e, callPeerJID)
	}
}

func TestCall_NotBehindSlowChat(t *testing.T) {
	p := newCallPeer(t)
	release, open := gate(t)
	p.c.r.pushChat("bob@example.net", func() { <-release })
	p.write(chatFrom(callPeerJID, "m1", "hi"))
	sid := newCallSID()
	start := time.Now()
	p.write(jmiFrom(callPeerJID, proposeEl(sid, "audio")))
	if in := nextEvent[CallIncoming](t, p.ch); in.SID != sid {
		t.Fatalf("got %+v, want CallIncoming %s", in, sid)
	}
	if d := time.Since(start); d > laneSlowCall {
		t.Fatalf("CallIncoming after %v behind a busy chat lane, want at most %v", d, laneSlowCall)
	}
	open()
	nextEvent[MessageReceived](t, p.ch)
}

func TestCall_CallbackFromOnEvent(t *testing.T) {
	ch := make(chan Event, 64)
	errs := make(chan error, 16)
	var c *Client
	answer := fixture(t, "call-answer.sdp")
	timed := func(name string, f func() error) {
		start := time.Now()
		if err := f(); err != nil {
			errs <- fmt.Errorf("%s: %w", name, err)
		} else if d := time.Since(start); d > laneSlowCall {
			errs <- fmt.Errorf("%s took %v, want it at once", name, d)
		}
	}
	cfg := testConfig()
	cfg.OnEvent = func(e Event) {
		switch e := e.(type) {
		case CallIncoming:
			timed("RingingCall", func() error { return c.RingingCall(e.SID) })
			timed("AcceptCall", func() error { return c.AcceptCall(e.SID) })
		case CallOffer:
			timed("AnswerCall", func() error { return c.AnswerCall(e.SID, answer) })
			timed("AddCallCandidate", func() error {
				return c.AddCallCandidate(e.SID, ICECandidate{Candidate: "candidate:1 1 udp 1 10.0.0.1 5000 typ host", Mid: "0"})
			})
			timed("EndCall", func() error { return c.EndCall(e.SID, "") })
		}
		ch <- e
	}
	p := newCallPeerCfg(t, cfg, ch)
	c = p.c
	p.startSender()
	sid := p.incoming("audio")
	p.readJMI("ringing")
	p.readJMI("proceed")
	p.write(peerSet(t, "i1", peerOffer(t, sid)))
	nextEvent[CallOffer](t, p.ch)
	p.ended(sid, ReasonSuccess)

	var got []string
	for len(got) < 4 {
		s := p.read()
		switch {
		case s.ID == "i1" && s.Type == "result":
		case s.Jingle != nil:
			got = append(got, s.Jingle.Action)
		case s.JMI != nil:
			got = append(got, s.JMI.XMLName.Local)
		}
	}
	if want := []string{"session-accept", "transport-info", "session-terminate", "finish"}; !slices.Equal(got, want) {
		t.Fatalf("read %v, want %v", got, want)
	}
	close(errs)
	for err := range errs {
		t.Error(err)
	}
}

func TestCall_NotBehindBlockedOnEvent(t *testing.T) {
	t.Parallel()
	ch := make(chan Event, 64)
	release := make(chan struct{})
	var once sync.Once
	open := func() { once.Do(func() { close(release) }) }
	cfg := testConfig()
	cfg.OnEvent = func(e Event) {
		if _, ok := e.(MessageReceived); ok {
			<-release
		}
		ch <- e
	}
	p := newCallPeerCfg(t, cfg, ch)
	t.Cleanup(open)
	p.write(chatFrom(callPeerJID, "m1", "hi"))
	sid := newCallSID()
	p.write(jmiFrom(callPeerJID, proposeEl(sid, "audio")))
	if in := nextEvent[CallIncoming](t, p.ch); in.SID != sid {
		t.Fatalf("got %+v, want CallIncoming %s while OnEvent blocks on a message", in, sid)
	}
	open()
	nextEvent[MessageReceived](t, p.ch)
}

func avOffer(t *testing.T) string {
	t.Helper()
	s := strings.Replace(fixture(t, "call-offer.sdp"), "BUNDLE 0", "BUNDLE 0 1", 1)
	v := s[strings.Index(s, "m=audio"):]
	v = strings.ReplaceAll(v, "111", "96")
	v = strings.NewReplacer("m=audio", "m=video", "a=mid:0", "a=mid:1", "opus/48000/2", "VP8/90000").Replace(v)
	return s + v
}

func infoEl(name, attrs string) string {
	return `<` + name + ` xmlns="urn:xmpp:jingle:apps:rtp:info:1"` + attrs + `/>`
}

func (p *callPeer) iqError(s callStanza, cond string) {
	p.t.Helper()
	p.write(`<iq xmlns="jabber:client" type="error" id="` + s.ID + `" from="` + s.To + `"><error type="cancel"><` + cond +
		` xmlns="urn:ietf:params:xml:ns:xmpp-stanzas"/></error></iq>`)
}

func (p *callPeer) replyCond(id string, cond stanza.Condition, app xml.Name) {
	p.t.Helper()
	s, got := p.readReply(id)
	if got != string(cond) || s.Err.App != app {
		p.t.Fatalf("reply to %s: %s %+v, want %s with %v", id, got, s.Err, cond, app)
	}
}

func twoEvents(t *testing.T, ch <-chan Event) (CallEnded, CallIncoming) {
	t.Helper()
	var end CallEnded
	var in CallIncoming
	for range 2 {
		switch e := waitEvent(t, ch).(type) {
		case CallEnded:
			end = e
		case CallIncoming:
			in = e
		default:
			t.Fatalf("got %#v, want CallEnded or CallIncoming", e)
		}
	}
	return end, in
}

func TestXEP0166_6_8_SessionInfoSend(t *testing.T) {
	t.Parallel()
	p := newCallPeer(t)
	if err := p.c.SendCallInfo("nosuch", CallInfoHold, ""); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unknown sid: %v, want ErrNotFound", err)
	}
	sid := p.outgoing("audio", "video")
	if err := p.c.SendCallInfo(sid, CallInfoHold, ""); !errors.Is(err, ErrCallState) {
		t.Fatalf("before session-initiate: %v, want ErrCallState", err)
	}
	if err := p.c.OfferCall(sid, avOffer(t)); err != nil {
		t.Fatal(err)
	}
	p.ack(p.readJingle(jingle.ActionSessionInitiate))
	for _, tc := range []struct {
		info        CallInfoKind
		media, name string
	}{
		{CallInfoMute, "audio", "0"},
		{CallInfoUnmute, "video", "1"},
		{CallInfoMute, "", ""},
		{CallInfoHold, "", ""},
		{CallInfoUnhold, "", ""},
		{CallInfoActive, "", ""},
	} {
		if err := p.c.SendCallInfo(sid, tc.info, tc.media); err != nil {
			t.Fatal(err)
		}
		s := p.readJingle(jingle.ActionSessionInfo)
		creator := ""
		if tc.name != "" {
			creator = "initiator"
		}
		want := jingle.Info{XMLName: xml.Name{Space: jingle.NSRTPInfo, Local: string(tc.info)}, Name: tc.name, Creator: creator}
		if len(s.Jingle.Info) != 1 || s.Jingle.Info[0] != want || s.Jingle.SID != sid || s.To != callPeerJID {
			t.Fatalf("%s %q: session-info %+v to %s, want %+v", tc.info, tc.media, s.Jingle, s.To, want)
		}
		if s.Jingle.Initiator != "alice@example.net/phone" {
			t.Fatalf("session-info initiator %q, want ours", s.Jingle.Initiator)
		}
		p.ack(s)
	}
	for _, tc := range []struct {
		info  CallInfoKind
		media string
	}{{"ringing", ""}, {"talk", ""}, {CallInfoHold, "audio"}, {CallInfoActive, "video"}, {CallInfoMute, "screen"}} {
		if err := p.c.SendCallInfo(sid, tc.info, tc.media); !errors.Is(err, ErrInvalidArgument) {
			t.Fatalf("%s %q: %v, want ErrInvalidArgument", tc.info, tc.media, err)
		}
	}

	audio, _ := p.initiated()
	if err := p.c.SendCallInfo(audio, CallInfoMute, "video"); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("mute video in an audio call: %v, want ErrInvalidArgument", err)
	}
	p.quiet()
}

func TestXEP0167_8_InfoAck(t *testing.T) {
	t.Parallel()
	p := newCallPeer(t)
	sid, _ := p.active()
	for i, k := range []CallInfoKind{CallInfoActive, CallInfoHold, CallInfoUnhold, CallInfoMute, CallInfoUnmute} {
		id := fmt.Sprint("i", i)
		p.write(jingleIQ(id, sid, jingle.ActionSessionInfo, infoEl(string(k), "")))
		p.result(id)
		if got := nextEvent[CallInfo](t, p.ch); got != (CallInfo{SID: sid, Info: k}) {
			t.Fatalf("got %+v, want %s", got, k)
		}
	}
	for i, payload := range []string{infoEl("talk", ""), `<mute xmlns="urn:example:info"/>`} {
		id := fmt.Sprint("u", i)
		p.write(jingleIQ(id, sid, jingle.ActionSessionInfo, payload))
		p.replyCond(id, stanza.FeatureNotImplemented, jingle.CondUnsupportedInfo)
	}
	noEvent(t, p.ch)

	if err := p.c.SendCallInfo(sid, CallInfoHold, ""); err != nil {
		t.Fatal(err)
	}
	p.iqError(p.readJingle(jingle.ActionSessionInfo), "feature-not-implemented")
	noEvent(t, p.ch)
	if err := p.c.EndCall(sid, ""); err != nil {
		t.Fatal(err)
	}
	p.ended(sid, ReasonSuccess)
}

func TestXEP0167_8_3_MuteName(t *testing.T) {
	t.Parallel()
	p := newCallPeer(t)
	sid := p.outgoing("audio", "video")
	if err := p.c.OfferCall(sid, avOffer(t)); err != nil {
		t.Fatal(err)
	}
	p.ack(p.readJingle(jingle.ActionSessionInitiate))
	p.write(jingleIQ("m1", sid, jingle.ActionSessionInfo, infoEl("mute", ` name="1" creator="initiator"`)))
	p.result("m1")
	if got, want := nextEvent[CallInfo](t, p.ch), (CallInfo{SID: sid, Info: CallInfoMute, Media: "video", Mid: "1"}); got != want {
		t.Fatalf("got %+v, want %+v", got, want)
	}
	p.write(jingleIQ("m2", sid, jingle.ActionSessionInfo, infoEl("unmute", "")))
	p.result("m2")
	if got, want := nextEvent[CallInfo](t, p.ch), (CallInfo{SID: sid, Info: CallInfoUnmute}); got != want {
		t.Fatalf("got %+v, want %+v", got, want)
	}
	p.write(jingleIQ("m3", sid, jingle.ActionSessionInfo, infoEl("mute", ` name="9" creator="initiator"`)))
	p.result("m3")
	noEvent(t, p.ch)
}

func TestXEP0167_12_2_Ringing(t *testing.T) {
	t.Parallel()
	p := newCallPeer(t)

	sid := newCallSID()
	p.write(peerSet(t, "i1", peerOffer(t, sid)))
	p.result("i1")
	nextEvent[CallIncoming](t, p.ch)
	nextEvent[CallOffer](t, p.ch)
	if err := p.c.RingingCall(sid); err != nil {
		t.Fatal(err)
	}
	s := p.readJingle(jingle.ActionSessionInfo)
	if want := (jingle.Info{XMLName: xml.Name{Space: jingle.NSRTPInfo, Local: "ringing"}}); len(s.Jingle.Info) != 1 || s.Jingle.Info[0] != want || s.To != callPeerJID {
		t.Fatalf("session-info %+v to %s, want ringing to %s", s.Jingle, s.To, callPeerJID)
	}
	p.ack(s)
	if err := p.c.AnswerCall(sid, fixture(t, "call-answer.sdp")); err != nil {
		t.Fatal(err)
	}
	p.ack(p.readJingle(jingle.ActionSessionAccept))
	if err := p.c.RingingCall(sid); !errors.Is(err, ErrCallState) {
		t.Fatalf("RingingCall after the answer: %v, want ErrCallState", err)
	}

	out, _ := p.initiated()
	p.write(jingleIQ("r1", out, jingle.ActionSessionInfo, infoEl("ringing", "")))
	p.result("r1")
	if got := nextEvent[CallRinging](t, p.ch); got != (CallRinging{SID: out, From: callPeerJID}) {
		t.Fatalf("got %+v, want CallRinging of %s", got, out)
	}
	p.write(jingleIQ("r2", out, jingle.ActionSessionInfo, infoEl("ringing", "")))
	p.result("r2")
	noEvent(t, p.ch)
}

func TestXEP0167_9_DescriptionInfo(t *testing.T) {
	t.Parallel()
	p := newCallPeer(t)
	sid, _ := p.active()
	p.write(jingleIQ("d1", sid, jingle.ActionDescriptionInfo, `<content creator="initiator" name="0"><description xmlns="urn:xmpp:jingle:apps:rtp:1" media="audio">`+
		`<payload-type id="111" name="opus" clockrate="48000" channels="2"><parameter name="maxplaybackrate" value="16000"/></payload-type></description></content>`))
	p.result("d1")
	noEvent(t, p.ch)

	p.write(jingleIQ("t1", sid, jingle.ActionTransportInfo, candidateEl("0", "wxyz", "192.0.2.1")))
	p.result("t1")
	if got := nextEvent[CallCandidate](t, p.ch); got.SID != sid {
		t.Fatalf("got %+v, want a candidate of %s", got, sid)
	}
}

const videoContent = `<content creator="responder" name="1" senders="both"><description xmlns="urn:xmpp:jingle:apps:rtp:1" media="video">` +
	`<payload-type id="96" name="VP8" clockrate="90000"/></description>` +
	`<transport xmlns="urn:xmpp:jingle:transports:ice-udp:1" ufrag="vvvv" pwd="pwdpwdpwdpwdpwdpwdpwdpwd">` +
	`<candidate component="1" foundation="1" generation="0" id="c1" ip="192.0.2.8" port="6000" priority="2130706431" protocol="udp" type="host"/></transport></content>`

func TestXEP0166_7_2_3_NoContentAccept(t *testing.T) {
	t.Parallel()
	p := newCallPeer(t)
	sid, _ := p.active()
	p.write(jingleIQ("m0", sid, jingle.ActionContentModify, `<content creator="initiator" name="0" senders="initiator"/>`))
	p.result("m0")
	p.renegotiate(sid, true, RenegotiateContentModify)
	if err := p.c.AnswerRenegotiation(sid, editSDP(fixture(t, "call-offer.sdp"), "", "a=sendonly")); err != nil {
		t.Fatal(err)
	}
	p.write(jingleIQ("m1", sid, jingle.ActionSecurityInfo, `<content creator="initiator" name="0" senders="initiator"/>`))
	p.replyCond("m1", stanza.FeatureNotImplemented, xml.Name{})
	noEvent(t, p.ch)
	p.quiet()
}

func TestXEP0166_7_2_15_TransportReject(t *testing.T) {
	t.Parallel()
	p := newCallPeer(t)
	sid, _ := p.active()
	p.write(jingleIQ("r1", sid, jingle.ActionTransportReplace, candidateEl("0", "newu", "192.0.2.9")))
	p.result("r1")
	s := p.readJingle(jingle.ActionTransportReject)
	ct := s.Jingle.Contents
	if len(ct) != 1 || ct[0].Creator != "initiator" || ct[0].Name != "0" || ct[0].Transport == nil || ct[0].Transport.Ufrag != "newu" || len(ct[0].Transport.Candidates) != 1 {
		t.Fatalf("transport-reject %+v, want content 0 with the received transport", s.Jingle)
	}
	p.iqError(s, "feature-not-implemented")
	for i, a := range []string{jingle.ActionTransportAccept, jingle.ActionTransportReject, jingle.ActionContentAccept, jingle.ActionContentReject} {
		id := fmt.Sprint("o", i)
		p.write(jingleIQ(id, sid, a, candidateEl("0", "newu", "192.0.2.9")))
		p.replyCond(id, stanza.UnexpectedRequest, jingle.CondOutOfOrder)
	}
	noEvent(t, p.ch)
}

func tieBreak(t *testing.T, s callStanza, sid, to string) {
	t.Helper()
	if s.JMI.ID != sid || s.To != to || s.JMI.Reason == nil || s.JMI.Reason.Condition != "expired" || s.JMI.TieBreak == nil {
		t.Fatalf("%s %+v to %s, want sid %s to %s with expired and tie-break", s.JMI.XMLName.Local, s.JMI, s.To, sid, to)
	}
}

func TestXEP0353_4_1_TieBreak(t *testing.T) {
	t.Parallel()
	const low, high = "00000000-0000-4000-8000-000000000000", "ffffffff-ffff-4fff-bfff-ffffffffffff"
	p := newCallPeer(t)
	call := func(to string) string {
		t.Helper()
		sid, err := p.c.Call(to, []string{"audio"}, "")
		if err != nil {
			t.Fatal(err)
		}
		p.readJMI("propose")
		return sid
	}

	sid := call("bob@example.net")
	p.write(jmiFrom(callPeerJID, proposeEl(low, "audio")))
	tieBreak(t, p.readJMI("retract"), sid, "bob@example.net")
	end, in := twoEvents(t, p.ch)
	if end != (CallEnded{SID: sid, Reason: ReasonExpired, By: CallEndedByLocal}) || in.SID != low || in.Replaces != sid || in.From != callPeerJID {
		t.Fatalf("got %+v and %+v, want ours ended expired and theirs replacing it", end, in)
	}

	sid = call("bob@example.net")
	p.write(jmiFrom(callPeerJID, proposeEl(high, "audio")))
	tieBreak(t, p.readJMI("reject"), high, callPeerJID)
	noEvent(t, p.ch)
	p.write(jmiFrom(callPeerJID, jmiEl("proceed", sid, "")))
	if a := nextEvent[CallAccepted](t, p.ch); a.SID != sid {
		t.Fatalf("got %+v, want CallAccepted of %s", a, sid)
	}

	sid = call("bob@example.net")
	p.write(jmiFrom(callPeerJID, proposeEl(sid, "audio")))
	tieBreak(t, p.readJMI("reject"), sid, callPeerJID)
	noEvent(t, p.ch)

	sid = call("aaron@example.net")
	p.write(jmiFrom("aaron@example.net/x", proposeEl(sid, "audio")))
	tieBreak(t, p.readJMI("retract"), sid, "aaron@example.net")
	p.ended(sid, ReasonExpired)
	if in := nextEvent[CallIncoming](t, p.ch); in.SID != sid || in.Replaces != sid || in.From != "aaron@example.net/x" {
		t.Fatalf("got %+v, want CallIncoming %s from aaron replacing ours", in, sid)
	}
	if err := p.c.AcceptCall(sid); err != nil {
		t.Fatal(err)
	}
	if s := p.readJMI("proceed"); s.To != "aaron@example.net/x" {
		t.Fatalf("proceed to %s, want aaron@example.net/x", s.To)
	}
}

func TestXEP0353_4_2_ExistingSession(t *testing.T) {
	t.Parallel()
	p := newCallPeer(t)
	old, _ := p.active()
	nsid := newCallSID()
	p.write(jmiFrom("bob@example.net/res2", proposeEl(nsid, "audio")))
	term := p.readJingle(jingle.ActionSessionTerminate)
	if term.To != callPeerJID || term.Jingle.SID != old || term.Jingle.Reason == nil || term.Jingle.Reason.Condition != "expired" {
		t.Fatalf("session-terminate %+v to %s, want %s expired to %s", term.Jingle, term.To, old, callPeerJID)
	}
	fin := p.readJMI("finish")
	if fin.To != callPeerJID || fin.JMI.ID != old || fin.JMI.Reason == nil || fin.JMI.Reason.Condition != "expired" || fin.JMI.Migrated == nil || fin.JMI.Migrated.To != nsid {
		t.Fatalf("finish %+v to %s, want %s expired migrated to %s", fin.JMI, fin.To, old, nsid)
	}
	p.ack(term)
	end, in := twoEvents(t, p.ch)
	if end != (CallEnded{SID: old, Reason: ReasonExpired, By: CallEndedByLocal}) || in.SID != nsid || in.Replaces != old || in.From != "bob@example.net/res2" {
		t.Fatalf("got %+v and %+v, want the old call ended expired and the new one replacing it", end, in)
	}

	p.quiet()
}

func TestXEP0353_5_DelayedPropose(t *testing.T) {
	t.Parallel()
	p := newCallPeer(t)

	for i, age := range []time.Duration{time.Hour, 2 * time.Hour} {
		from := fmt.Sprintf("delay%d@example.net/r", i)
		sid := newCallSID()
		stamp := time.Now().Add(-age).Format(time.RFC3339)
		p.write(jmiFrom(from, proposeEl(sid, "audio")+delayEl(stamp)))
		ping := p.readPing()
		p.ack(ping)
		want, _ := time.Parse(time.RFC3339, stamp)
		if in := nextEvent[CallIncoming](t, p.ch); in.SID != sid || !in.Delay.Equal(want) {
			t.Fatalf("got %+v, want %s with Delay %s", in, sid, stamp)
		}
	}
	sid := newCallSID()
	p.write(jmiFrom("delay2@example.net/r", proposeEl(sid, "audio")))
	if in := nextEvent[CallIncoming](t, p.ch); in.SID != sid || !in.Delay.IsZero() {
		t.Fatalf("got %+v, want %s with no Delay", in, sid)
	}
}

func ownCarbon(kind, from, to, inner string) string {
	return `<message xmlns="jabber:client" from="alice@example.net" to="alice@example.net/phone"><` + kind + ` xmlns="urn:xmpp:carbons:2">` +
		`<forwarded xmlns="urn:xmpp:forward:0"><message xmlns="jabber:client" type="chat" from="` + from + `" to="` + to + `">` + inner +
		`</message></forwarded></` + kind + `></message>`
}

func TestCall_OwnDevice(t *testing.T) {
	t.Parallel()
	const own = "alice@example.net/tablet"
	p := newCallPeer(t)
	elsewhere := func(sid string, reason CallReason) {
		t.Helper()
		if e := p.ended(sid, reason); !e.Elsewhere || e.By != CallEndedByLocal {
			t.Fatalf("got %+v, want Elsewhere by local", e)
		}
	}

	sid := p.incoming("audio")
	p.write(ownCarbon("sent", own, callPeerJID, jmiEl("proceed", sid, "")))
	elsewhere(sid, ReasonSuccess)
	if err := p.c.AcceptCall(sid); !errors.Is(err, ErrNotFound) {
		t.Fatalf("AcceptCall: %v, want ErrNotFound", err)
	}

	sid = p.incoming("audio")
	p.write(ownCarbon("sent", own, "bob@example.net", jmiEl("reject", sid, `<reason xmlns="urn:xmpp:jingle:1"><decline/></reason>`)))
	elsewhere(sid, ReasonDecline)

	sid = p.incoming("audio")
	p.write(strings.Replace(jmiFrom(own, jmiEl("accept", sid, "")), `to="alice@example.net/phone"`, `to="alice@example.net"`, 1))
	elsewhere(sid, ReasonSuccess)

	rings := p.incoming("audio")
	p.write(jmiFrom("alice@example.net/phone", jmiEl("accept", rings, "")))
	noEvent(t, p.ch)

	act, _ := p.active()
	p.write(ownCarbon("sent", own, callPeerJID, jmiEl("finish", act, `<reason xmlns="urn:xmpp:jingle:1"><success/></reason>`)))
	p.write(ownCarbon("received", callPeerJID, own, jmiEl("finish", act, `<reason xmlns="urn:xmpp:jingle:1"><success/></reason>`)))

	p.write(ownCarbon("sent", own, "bob@example.net", proposeEl(newCallSID(), "audio")))
	p.write(ownCarbon("received", callPeerJID, own, proposeEl(newCallSID(), "audio")))
	noEvent(t, p.ch)

	if err := p.c.EndCall(rings, ""); err != nil {
		t.Fatal(err)
	}
	p.ended(rings, ReasonBusy)
	if err := p.c.EndCall(act, ""); err != nil {
		t.Fatal(err)
	}
	p.ended(act, ReasonSuccess)
}

func msgError(id, from, cond string) string {
	return `<message xmlns="jabber:client" type="error" id="` + id + `" from="` + from + `" to="alice@example.net/phone">` +
		`<error type="cancel"><` + cond + ` xmlns="urn:ietf:params:xml:ns:xmpp-stanzas"/></error></message>`
}

func TestCall_ProceedError(t *testing.T) {
	t.Parallel()
	p := newCallPeer(t)

	sid := p.incoming("audio")
	if err := p.c.AcceptCall(sid); err != nil {
		t.Fatal(err)
	}
	s := p.readJMI("proceed")
	p.write(msgError(s.ID, callPeerJID, "service-unavailable"))
	if e := p.ended(sid, ReasonConnectivityError); e.Text != "service-unavailable" {
		t.Fatalf("got %+v, want Text service-unavailable", e)
	}
	noEvent(t, p.ch)

	sid, err := p.c.Call("bob@example.net", []string{"audio"}, "")
	if err != nil {
		t.Fatal(err)
	}
	s = p.readJMI("propose")
	p.write(msgError(s.ID, "bob@example.net", "remote-server-not-found"))
	p.ended(sid, ReasonConnectivityError)
	noEvent(t, p.ch)

	if sid, err = p.c.Call("bob@example.net", []string{"audio"}, ""); err != nil {
		t.Fatal(err)
	}
	s = p.readJMI("propose")
	p.write(jmiFrom(callPeerJID, jmiEl("ringing", sid, "")))
	nextEvent[CallRinging](t, p.ch)
	p.write(msgError(s.ID, "bob@example.net", "service-unavailable"))
	noEvent(t, p.ch)
	if err := p.c.EndCall(sid, ""); err != nil {
		t.Fatal(err)
	}
	p.ended(sid, ReasonCancel)
}

func TestCall_ProceedUnknown(t *testing.T) {
	t.Parallel()
	p := newCallPeer(t)
	p.write(`<message xmlns="jabber:client" type="chat" id="pu1" from="` + callPeerJID + `" to="alice@example.net/phone">` + jmiEl("proceed", "nosuch", "") + `</message>`)
	s := p.read()
	if s.XMLName.Local != "message" || s.Type != "error" || s.ID != "pu1" || s.To != callPeerJID || s.Err == nil || s.Err.Condition != stanza.ItemNotFound || s.Err.Type != stanza.Cancel {
		t.Fatalf("read %s type %q id %q to %s %+v, want a cancel item-not-found message error", s.XMLName.Local, s.Type, s.ID, s.To, s.Err)
	}
	noEvent(t, p.ch)

	sid := p.incoming("audio")
	p.write(jmiFrom(callPeerJID, jmiEl("proceed", sid, "")))
	noEvent(t, p.ch)
	p.quiet()
}

func untilMsg(t *testing.T, srv *smServer, id string) []string {
	t.Helper()
	var ids []string
	for {
		els := srv.until(t, "message")
		got := attrOf(els[len(els)-1], "id")
		if got == id {
			return ids
		}
		ids = append(ids, got)
	}
}

func TestCall_ResendProposal(t *testing.T) {
	t.Parallel()
	srv := newSMServer(t)
	srv.noAck = true
	c, ch := smClient(t, testConfig(), srv)
	smConnect(t, c, srv)
	waitConnected(t, ch)
	rung, err := c.Call("carol@example.net", []string{"audio"}, "")
	if err != nil {
		t.Fatal(err)
	}
	plain, err := c.Call("bob@example.net", []string{"audio"}, "")
	if err != nil {
		t.Fatal(err)
	}
	srv.toClient(t, jmiFrom("carol@example.net/x", jmiEl("ringing", rung, "")))
	eventOf(t, ch, func(e CallRinging) bool { return e.SID == rung })
	in := newCallSID()
	srv.toClient(t, jmiFrom("dave@example.net/d", proposeEl(in, "audio")))
	eventOf(t, ch, func(e CallIncoming) bool { return e.SID == in })
	if err := c.AcceptCall(in); err != nil {
		t.Fatal(err)
	}
	untilMsg(t, srv, "jm-proceed-"+in)
	srv.mu.Lock()
	srv.failResume = true
	srv.mu.Unlock()
	srv.drop()
	evs := waitConnected(t, ch)
	if evs[len(evs)-1].(StateChanged).Resumed {
		t.Fatal("want a new session")
	}
	isEnd := func(e CallEnded) bool { return e.SID == in && e.Reason == ReasonConnectivityError }
	if !slices.ContainsFunc(evs, func(e Event) bool { ce, ok := e.(CallEnded); return ok && isEnd(ce) }) {
		eventOf(t, ch, isEnd)
	}

	if ids := untilMsg(t, srv, "jm-propose-"+plain); slices.Contains(ids, "jm-propose-"+rung) {
		t.Fatalf("messages %v: the proposal with ringing went again", ids)
	}
	select {
	case el := <-srv.got:
		if attrOf(el, "id") == "jm-propose-"+rung {
			t.Fatal("the proposal with ringing went again")
		}
	case <-time.After(200 * time.Millisecond):
	}
	for _, sid := range []string{rung, plain} {
		if err := c.EndCall(sid, ""); err != nil {
			t.Fatalf("EndCall %s after a new session: %v, want the call kept", sid, err)
		}
	}
	for range 2 {
		eventOf(t, ch, func(e CallEnded) bool { return (e.SID == rung || e.SID == plain) && e.Reason == ReasonCancel })
	}
}

func TestCall_EndedSIDIgnored(t *testing.T) {
	t.Parallel()
	p := newCallPeer(t)
	sid := p.incoming("audio")
	if err := p.c.EndCall(sid, ""); err != nil {
		t.Fatal(err)
	}
	p.readJMI("reject")
	p.ended(sid, ReasonBusy)

	p.write(jmiFrom(callPeerJID, proposeEl(sid, "audio")))
	noEvent(t, p.ch)

	p.write(peerSet(t, "i1", peerOffer(t, sid)))
	p.replyCond("i1", stanza.ItemNotFound, jingle.CondUnknownSession)
	noEvent(t, p.ch)
}

func TestCall_ResendUnackedProposal(t *testing.T) {

	srv := newSMServer(t)
	srv.noAck = true
	c, ch := smClient(t, testConfig(), srv)
	smConnect(t, c, srv)
	waitConnected(t, ch)
	acked, err := c.Call("bob@example.net", []string{"audio"}, "")
	if err != nil {
		t.Fatal(err)
	}
	untilMsg(t, srv, "jm-propose-"+acked)
	srv.mu.Lock()
	h := srv.h
	srv.mu.Unlock()
	srv.toClient(t, fmt.Sprintf(`<a xmlns='urn:xmpp:sm:3' h='%d'/>`, h))
	waitFor(t, "propose acked", func() bool {
		c.mu.Lock()
		defer c.mu.Unlock()
		return c.calls[acked] != nil && c.calls[acked].acked
	})
	unacked, err := c.Call("carol@example.net", []string{"audio"}, "")
	if err != nil {
		t.Fatal(err)
	}
	untilMsg(t, srv, "jm-propose-"+unacked)
	srv.mu.Lock()
	srv.failResume = true
	srv.mu.Unlock()
	srv.drop()
	if evs := waitConnected(t, ch); evs[len(evs)-1].(StateChanged).Resumed {
		t.Fatal("want a new session")
	}
	if ids := untilMsg(t, srv, "jm-propose-"+unacked); slices.Contains(ids, "jm-propose-"+acked) {
		t.Fatalf("messages %v: the acked proposal went again", ids)
	}
	select {
	case el := <-srv.got:
		if attrOf(el, "id") == "jm-propose-"+acked {
			t.Fatal("the acked proposal went again")
		}
	case <-time.After(200 * time.Millisecond):
	}
	if err := c.EndCall(acked, ""); err != nil {
		t.Fatalf("EndCall of the acked proposal: %v, want the call kept", err)
	}
}

func TestCall_OwnDeviceCarbonGuards(t *testing.T) {
	t.Parallel()
	p := newCallPeer(t)
	sid := p.incoming("audio")
	forged := strings.Replace(ownCarbon("sent", "alice@example.net/tablet", callPeerJID, jmiEl("proceed", sid, "")),
		`from="alice@example.net" to="alice@example.net/phone"`, `from="mallory@example.net" to="alice@example.net/phone"`, 1)
	p.write(forged)
	p.write(ownCarbon("received", "mallory@example.net/x", "alice@example.net/tablet", jmiEl("retract", sid, "")))
	noEvent(t, p.ch)
	if err := p.c.AcceptCall(sid); err != nil {
		t.Fatalf("AcceptCall: %v, want the call still ringing", err)
	}
	p.readJMI("proceed")
}

func TestCall_EndedBy_PeerTerminate(t *testing.T) {
	t.Parallel()
	p := newCallPeer(t)

	sid, _ := p.active()
	p.write(jingleIQ("t1", sid, jingle.ActionSessionTerminate, `<reason><success/></reason>`))
	p.result("t1")
	p.readJMI("finish")
	if e := p.ended(sid, ReasonSuccess); e.By != CallEndedByPeer {
		t.Fatalf("got %+v, want By peer", e)
	}

	sid, _ = p.offered()
	p.write(jmiFrom(callPeerJID, jmiEl("finish", sid, `<reason xmlns="urn:xmpp:jingle:1"><success/></reason>`)))
	if e := p.ended(sid, ReasonSuccess); e.By != CallEndedByPeer {
		t.Fatalf("got %+v, want By peer", e)
	}
}

func TestCall_EndedBy_PeerRetractReject(t *testing.T) {
	t.Parallel()
	p := newCallPeer(t)

	in := p.incoming("audio")
	p.write(jmiFrom(callPeerJID, jmiEl("retract", in, "")))
	if e := p.ended(in, ReasonCancel); e.By != CallEndedByPeer {
		t.Fatalf("got %+v, want By peer", e)
	}

	sid, err := p.c.Call("bob@example.net", []string{"audio"}, "")
	if err != nil {
		t.Fatal(err)
	}
	p.readJMI("propose")
	p.write(jmiFrom(callPeerJID, jmiEl("reject", sid, "")))
	if e := p.ended(sid, ReasonBusy); e.By != CallEndedByPeer {
		t.Fatalf("got %+v, want By peer", e)
	}
}

func TestCall_EndedBy_Local(t *testing.T) {
	t.Parallel()
	p := newCallPeer(t)

	sid, _ := p.active()
	if err := p.c.EndCall(sid, ""); err != nil {
		t.Fatal(err)
	}
	term := p.readJingle(jingle.ActionSessionTerminate)
	p.readJMI("finish")
	p.ack(term)
	if e := p.ended(sid, ReasonSuccess); e.By != CallEndedByLocal {
		t.Fatalf("got %+v, want By local", e)
	}

	sid = p.outgoing("audio")
	if err := p.c.OfferCall(sid, fixture(t, "call-offer.sdp")); err != nil {
		t.Fatal(err)
	}
	s := p.readJingle(jingle.ActionSessionInitiate)
	p.write(`<iq xmlns="jabber:client" type="error" id="` + s.ID + `" from="` + s.To + `"><error type="cancel"><item-not-found` +
		` xmlns="urn:ietf:params:xml:ns:xmpp-stanzas"/></error></iq>`)
	if e := p.ended(sid, ReasonFailedApplication); e.By != CallEndedByLocal {
		t.Fatalf("got %+v, want By local", e)
	}

	sid = p.incoming("audio")
	if err := p.c.AcceptCall(sid); err != nil {
		t.Fatal(err)
	}
	pr := p.readJMI("proceed")
	p.write(msgError(pr.ID, callPeerJID, "service-unavailable"))
	if e := p.ended(sid, ReasonConnectivityError); e.By != CallEndedByLocal {
		t.Fatalf("got %+v, want By local", e)
	}

	bad := func(s string) *jingle.Jingle {
		j := peerOffer(t, s)
		j.Contents[0].Description.PayloadTypes = nil
		return j
	}
	sid = p.incoming("audio")
	if err := p.c.AcceptCall(sid); err != nil {
		t.Fatal(err)
	}
	p.readJMI("proceed")
	p.write(peerSet(t, "b1", bad(sid)))
	p.result("b1")
	p.readJingle(jingle.ActionSessionTerminate)
	p.readJMI("finish")
	if e := p.ended(sid, ReasonFailedApplication); e.By != CallEndedByLocal {
		t.Fatalf("got %+v, want By local", e)
	}

	sid, s = p.initiated()
	j, err := jingle.FromSDP(nil, fixture(t, "call-answer.sdp"), s.Jingle)
	if err != nil {
		t.Fatal(err)
	}
	j.Action, j.SID, j.Responder = jingle.ActionSessionAccept, sid, callPeerJID
	j.Contents[0].Description.PayloadTypes = nil
	p.write(peerSet(t, "bad-"+sid, j))
	p.result("bad-" + sid)
	p.readJingle(jingle.ActionSessionTerminate)
	if e := p.ended(sid, ReasonFailedApplication); e.By != CallEndedByLocal {
		t.Fatalf("got %+v, want By local", e)
	}
}

func TestInvalidArgument_Calls(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name  string
		setup func(p *callPeer) string
		call  func(p *callPeer, sid string) error
	}{
		{"Call bad JID", nil, func(p *callPeer, sid string) error {
			_, err := p.c.Call("@example.net", []string{"audio"}, "")
			return err
		}},
		{"Call no media", nil, func(p *callPeer, sid string) error {
			_, err := p.c.Call("bob@example.net", nil, "")
			return err
		}},
		{"OfferCall bad SDP", func(p *callPeer) string { return p.outgoing("audio") },
			func(p *callPeer, sid string) error { return p.c.OfferCall(sid, "not sdp") }},
		{"OfferCall media differ", func(p *callPeer) string { return p.outgoing("audio") },
			func(p *callPeer, sid string) error { return p.c.OfferCall(sid, avOffer(t)) }},
		{"AnswerCall bad SDP", func(p *callPeer) string { sid, _ := p.offered(); return sid },
			func(p *callPeer, sid string) error { return p.c.AnswerCall(sid, "not sdp") }},
		{"AddCallCandidate bad candidate", func(p *callPeer) string { sid, _ := p.offered(); return sid },
			func(p *callPeer, sid string) error {
				return p.c.AddCallCandidate(sid, ICECandidate{Candidate: "not a candidate"})
			}},
		{"RenegotiateCall bad SDP", func(p *callPeer) string { sid, _ := p.active(); return sid },
			func(p *callPeer, sid string) error { return p.c.RenegotiateCall(sid, "not sdp") }},
	} {
		p := newCallPeer(t)
		var sid string
		if tc.setup != nil {
			sid = tc.setup(p)
		}
		if err := tc.call(p, sid); !errors.Is(err, ErrInvalidArgument) {
			t.Fatalf("%s: %v, want ErrInvalidArgument", tc.name, err)
		}
		p.quiet()
	}
}

func TestXEP0353_4_2_RoomOccupantNoReplace(t *testing.T) {
	t.Parallel()
	p := newCallPeer(t)
	const room = "room@conference.example.net"
	alice, mallory := room+"/alice", room+"/mallory"
	p.c.roomsMu.Lock()
	p.c.rooms[room] = &mucRoom{jid: jid.MustParse(room), nick: "alice", state: RoomStateJoined}
	p.c.roomsMu.Unlock()

	sid := newCallSID()
	raw := strings.ReplaceAll(peerSet(t, "ini", peerOffer(t, sid)), callPeerJID, alice)
	p.write(raw)
	p.result("ini")
	in := nextEvent[CallIncoming](t, p.ch)
	if in.SID != sid || in.From != alice {
		t.Fatalf("got %+v, want CallIncoming %s from %s", in, sid, alice)
	}
	o := nextEvent[CallOffer](t, p.ch)
	if o.SID != sid || o.From != alice {
		t.Fatalf("got %+v, want CallOffer %s from %s", o, sid, alice)
	}

	sid2 := newCallSID()
	p.write(jmiFrom(mallory, proposeEl(sid2, "audio")))
	p.write(jmiFrom(mallory, jmiEl("finish", sid, "")))
	p.quiet()
	noEvent(t, p.ch)
}

func TestXEP0353_3_1_RoomOccupantProposeIgnored(t *testing.T) {
	t.Parallel()
	p := newCallPeer(t)
	const room = "room@conference.example.net"
	mallory := room + "/mallory"
	p.c.roomsMu.Lock()
	p.c.rooms[room] = &mucRoom{jid: jid.MustParse(room), nick: "alice", state: RoomStateJoined}
	p.c.roomsMu.Unlock()

	sid1 := newCallSID()
	p.write(jmiFrom(mallory, proposeEl(sid1, "audio")))
	noEvent(t, p.ch)

	sid2 := newCallSID()
	stamp := time.Now().Add(-time.Hour).Format(time.RFC3339)
	p.write(jmiFrom(mallory, proposeEl(sid2, "audio")+delayEl(stamp)))
	p.quiet()
	noEvent(t, p.ch)

	p.incoming("audio")
}
