// SPDX-License-Identifier: AGPL-3.0-only

package bisat

import (
	"context"
	"encoding/xml"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/confund0/siproxygo-lib/internal/xmpp/disco/info"
	"github.com/confund0/siproxygo-lib/internal/xmpp/jid"
)

type sentMarkMsg struct {
	ID        string    `xml:"id,attr"`
	To        string    `xml:"to,attr"`
	Type      string    `xml:"type,attr"`
	Markable  *struct{} `xml:"urn:xmpp:chat-markers:0 markable"`
	Displayed *struct {
		ID string `xml:"id,attr"`
	} `xml:"urn:xmpp:chat-markers:0 displayed"`
	Store     *struct{} `xml:"urn:xmpp:hints store"`
	NoStore   *struct{} `xml:"urn:xmpp:hints no-store"`
	Active    *struct{} `xml:"http://jabber.org/protocol/chatstates active"`
	Composing *struct{} `xml:"http://jabber.org/protocol/chatstates composing"`
	Paused    *struct{} `xml:"http://jabber.org/protocol/chatstates paused"`
	Inactive  *struct{} `xml:"http://jabber.org/protocol/chatstates inactive"`
	Gone      *struct{} `xml:"http://jabber.org/protocol/chatstates gone"`
}

func sendMsgAndRead(t *testing.T, c *Client, d *xml.Decoder, to string) (string, sentMarkMsg) {
	t.Helper()
	idc, errc := make(chan string, 1), make(chan error, 1)
	go func() {
		id, err := c.SendMessage(context.Background(), to, "hi", nil)
		idc <- id
		errc <- err
	}()
	var m sentMarkMsg
	if err := d.Decode(&m); err != nil {
		t.Fatal(err)
	}
	id := <-idc
	if err := <-errc; err != nil {
		t.Fatal(err)
	}
	return id, m
}

func TestXEP0333_3_Feature(t *testing.T) {
	t.Parallel()
	c, _ := handlerClient(t)
	out := feedOut(t, c, `<iq xmlns="jabber:client" type="get" id="d1" from="bob@example.net/x"><query xmlns="http://jabber.org/protocol/disco#info"/></iq>`)
	_, inf := ownInfoReply(t, out)
	if !slices.ContainsFunc(inf.Features, func(f info.Feature) bool { return f.Var == nsMarkers }) {
		t.Fatalf("features %v, want %s", inf.Features, nsMarkers)
	}
}

func TestXEP0333_4_1_MarkableHasID(t *testing.T) {
	t.Parallel()
	c, _, d := servedClient(t, testConfig())
	id, m := sendMsgAndRead(t, c, d, "bob@example.net/a")
	if m.Markable == nil || m.ID != id {
		t.Fatalf("got %+v, want a markable and an id (4.1)", m)
	}
	_, m = sendMsgAndRead(t, c, d, "alice@example.net")
	if m.Markable != nil {
		t.Fatalf("got %+v, want no markable to our own bare JID", m)
	}
	c.roomsMu.Lock()
	c.rooms[testRoom] = &mucRoom{jid: jid.MustParse(testRoom), state: RoomStateJoined}
	c.roomsMu.Unlock()
	_, m = sendMsgAndRead(t, c, d, testRoom+"/bob")
	if m.Markable != nil {
		t.Fatalf("got %+v, want no markable to a MUC PM", m)
	}

	n := newOMEMONet()
	c2, _, d2 := netClient(t, n, testConfig())
	bob, _ := n.add(t, omemoBob, nil, 0)
	meet(t, c2.omemo, omemoV2, bob)
	freshList(c2, omemoBob)
	_, pm := sendServed(t, c2, d2, omemoBob, "hi")
	kids := msgChildren(t, pm.Inner)
	if !slices.ContainsFunc(kids, func(k msgChild) bool { return k.name == (xml.Name{Space: nsMarkers, Local: "markable"}) }) {
		t.Fatalf("children %q, want markable", childNames(kids))
	}
}

func TestXEP0333_4_2_DisplayedID(t *testing.T) {
	t.Parallel()
	c, _, d := servedClient(t, testConfig())
	c.mu.Lock()
	c.contacts["bob@example.net"] = "both"
	c.mu.Unlock()
	m := MessageReceived{ID: "m1", From: "bob@example.net/a", Type: "chat", Markable: true}
	errc := make(chan error, 1)
	go func() { errc <- c.SendDisplayed(context.Background(), m) }()
	var got sentMarkMsg
	if err := d.Decode(&got); err != nil {
		t.Fatal(err)
	}
	if err := <-errc; err != nil {
		t.Fatal(err)
	}
	if got.Displayed == nil || got.Displayed.ID != "m1" || got.Store == nil {
		t.Fatalf("got %+v, want displayed id=m1 and a store hint", got)
	}
}

func TestXEP0333_4_2_ToBareJID(t *testing.T) {
	t.Parallel()
	c, _, d := servedClient(t, testConfig())
	c.mu.Lock()
	c.contacts["bob@example.net"] = "both"
	c.mu.Unlock()
	m := MessageReceived{ID: "m1", From: "bob@example.net/a", Type: "chat", Markable: true}
	errc := make(chan error, 1)
	go func() { errc <- c.SendDisplayed(context.Background(), m) }()
	var got sentMarkMsg
	if err := d.Decode(&got); err != nil {
		t.Fatal(err)
	}
	if err := <-errc; err != nil {
		t.Fatal(err)
	}
	if got.To != "bob@example.net" {
		t.Fatalf("to %q, want the bare JID bob@example.net (4.2 MAY)", got.To)
	}
}

func TestXEP0333_4_2_NoMarkerForMarker(t *testing.T) {
	t.Parallel()
	c, ch, _ := msgClient(t)
	feed(t, c, `<message xmlns="jabber:client" id="m1" type="chat" from="bob@example.net/a"><body>hi</body>`+
		`<markable xmlns="urn:xmpp:chat-markers:0"/><displayed xmlns="urn:xmpp:chat-markers:0" id="m0"/></message>`)
	waitEvent(t, ch)
	e, ok := waitEvent(t, ch).(MessageReceived)
	if !ok || e.Markable {
		t.Fatalf("got %#v, want Markable false: a displayed message is never itself markable (4.2)", e)
	}
}

func TestXEP0333_4_3_RoomUsesStanzaID(t *testing.T) {
	t.Parallel()
	c, _, d := servedClient(t, testConfig())
	c.roomsMu.Lock()
	c.rooms[testRoom] = &mucRoom{jid: jid.MustParse(testRoom), nick: "alice", state: RoomStateJoined}
	c.roomsMu.Unlock()

	m := MessageReceived{ID: "m1", From: testRoom + "/bob", Type: "groupchat", StanzaID: "sid1"}
	errc := make(chan error, 1)
	go func() { errc <- c.SendDisplayed(context.Background(), m) }()
	var got sentMarkMsg
	if err := d.Decode(&got); err != nil {
		t.Fatal(err)
	}
	if err := <-errc; err != nil {
		t.Fatal(err)
	}
	if got.Displayed == nil || got.Displayed.ID != "sid1" || got.To != testRoom || got.Type != "groupchat" {
		t.Fatalf("got %+v, want displayed id=sid1 to the room, type groupchat (4.3 MUST)", got)
	}
}

func TestXEP0333_4_3_RoomStanzaIDNeedsSid(t *testing.T) {
	t.Parallel()
	c, _, _ := servedClient(t, testConfig())
	c.roomsMu.Lock()
	c.rooms[testRoom] = &mucRoom{jid: jid.MustParse(testRoom), nick: "alice", state: RoomStateJoined}
	c.roomsMu.Unlock()
	m := MessageReceived{ID: "m1", From: testRoom + "/bob", Type: "groupchat"}
	if err := c.SendDisplayed(context.Background(), m); !errors.Is(err, ErrNotAllowed) {
		t.Fatalf("got %v, want ErrNotAllowed: the room does not announce urn:xmpp:sid:0", err)
	}
}

func TestXEP0333_5_NoMarkerForOwn(t *testing.T) {
	t.Parallel()
	c, _, _ := servedClient(t, testConfig())
	m := MessageReceived{ID: "m1", From: "alice@example.net/other", Type: "chat", Markable: true, Sent: true}
	if err := c.SendDisplayed(context.Background(), m); !errors.Is(err, ErrNotAllowed) {
		t.Fatalf("got %v, want ErrNotAllowed for our own message", err)
	}
}

func TestXEP0333_5_NoOpportunistic1to1(t *testing.T) {
	t.Parallel()
	c, _, _ := servedClient(t, testConfig())
	c.mu.Lock()
	c.contacts["bob@example.net"] = "both"
	c.mu.Unlock()
	m := MessageReceived{ID: "m1", From: "bob@example.net/a", Type: "chat"}
	if err := c.SendDisplayed(context.Background(), m); !errors.Is(err, ErrNotAllowed) {
		t.Fatalf("got %v, want ErrNotAllowed: no opportunistic 1:1 marker", err)
	}
}

func TestXEP0333_7_NoMarkerToStranger(t *testing.T) {
	t.Parallel()
	c, _, _ := servedClient(t, testConfig())
	m := MessageReceived{ID: "m1", From: "bob@example.net/a", Type: "chat", Markable: true}
	if err := c.SendDisplayed(context.Background(), m); !errors.Is(err, ErrNotAllowed) {
		t.Fatalf("got %v, want ErrNotAllowed: no presence from bob", err)
	}
}

func TestXEP0333_7_RoomMarkerRealJID(t *testing.T) {
	t.Parallel()
	c, ch, _ := msgClient(t)
	c.roomsMu.Lock()
	c.rooms[testRoom] = &mucRoom{jid: jid.MustParse(testRoom), nick: "alice", state: RoomStateJoined,
		occupants: map[string]Occupant{"bob": {Nick: "bob", JID: "bob@example.net/res"}}}
	c.roomsMu.Unlock()
	feed(t, c, roomMsg("bob", "m1", `<displayed xmlns="urn:xmpp:chat-markers:0" id="sid1"/>`))
	e, ok := waitEvent(t, ch).(MessageDisplayed)
	if !ok || e.JID != "bob@example.net" || e.ID != "sid1" || e.From != testRoom+"/bob" {
		t.Fatalf("got %#v, want MessageDisplayed with the real bare JID (7)", e)
	}
	if k := eventKey(e); k != roomKey(testRoom) {
		t.Fatalf("key %+v, want the room key", k)
	}
}

func TestMarker_OwnCarbonSent(t *testing.T) {
	t.Parallel()
	c, ch, _ := msgClient(t)
	inner := `<message xmlns="jabber:client" id="c1" type="chat" from="alice@example.net/other" to="bob@example.net">` +
		`<displayed xmlns="urn:xmpp:chat-markers:0" id="m1"/></message>`
	feed(t, c, carbon("sent", "", "", inner))
	e, ok := waitEvent(t, ch).(MessageDisplayed)
	if !ok || !e.Sent || e.To != "bob@example.net" || e.ID != "m1" {
		t.Fatalf("got %#v, want MessageDisplayed{Sent: true, To: bob@example.net, ID: m1}", e)
	}
	if k := eventKey(e); k != (Key{Kind: KeyJID, JID: "bob@example.net"}) {
		t.Fatalf("key %+v, want bob's JID key", k)
	}
}

func TestMarker_FromMAM(t *testing.T) {
	t.Parallel()
	m := newMAMTest(t, nil)
	setRec(t, m.c, mamRec{Top: "r0"})
	done := runCatchup(m.c, false)
	inner := `<message xmlns="jabber:client" id="c1" type="chat" from="bob@example.net/a" to="alice@example.net/phone">` +
		`<displayed xmlns="urn:xmpp:chat-markers:0" id="m1"/></message>`
	answer(t, m.peer, readMAM(t, m.d), []mamRes{{"r1", stamp(1), inner}}, true)
	e, ok := waitEvent(t, m.ch).(MessageDisplayed)
	if !ok || e.ID != "m1" || e.From != "bob@example.net/a" {
		t.Fatalf("got %#v, want MessageDisplayed from the MAM catch-up", e)
	}
	waitDone(t, done)
}

func TestOMEMO2_PlainMarkableTrue(t *testing.T) {
	t.Parallel()
	r := newRecvTest(t, omemoV2, nil)
	raw := strings.Replace(r.stanza(t, "m1", []byte(omemoTestBody)), "</message>",
		`<markable xmlns="urn:xmpp:chat-markers:0"/></message>`, 1)
	feed(t, r.c, raw)
	e, ok := nextMsg(t, r.ch).(MessageReceived)
	if !ok || !e.Markable {
		t.Fatalf("got %#v, want Markable true (plain markable outside <encrypted/>)", e)
	}
}

func TestXEP0333_4_3_RoomNotJoined(t *testing.T) {
	t.Parallel()
	c, _, _ := servedClient(t, testConfig())
	m := MessageReceived{ID: "m1", From: testRoom + "/bob", Type: "groupchat", StanzaID: "sid1"}
	if err := c.SendDisplayed(context.Background(), m); !errors.Is(err, ErrNotAllowed) {
		t.Fatalf("got %v, want ErrNotAllowed: not joined to the room (fix 7)", err)
	}
}
