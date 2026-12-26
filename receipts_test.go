// SPDX-License-Identifier: AGPL-3.0-only

package bisat

import (
	"context"
	"encoding/xml"
	"errors"
	"net"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/confund0/siproxygo-lib/internal/xmpp/crypto"
	"github.com/confund0/siproxygo-lib/internal/xmpp/disco"
	"github.com/confund0/siproxygo-lib/internal/xmpp/disco/info"
	"github.com/confund0/siproxygo-lib/internal/xmpp/jid"
	"github.com/confund0/siproxygo-lib/internal/xmpp/stanza"
)

type sentReqXML struct {
	ID      string    `xml:"id,attr"`
	To      string    `xml:"to,attr"`
	Request *struct{} `xml:"urn:xmpp:receipts request"`
}

func sendAndRead(t *testing.T, c *Client, d *xml.Decoder, to string) (string, sentReqXML) {
	t.Helper()
	idc, errc := make(chan string, 1), make(chan error, 1)
	go func() {
		id, err := c.SendMessage(context.Background(), to, "hi", nil)
		idc <- id
		errc <- err
	}()
	var m sentReqXML
	if err := d.Decode(&m); err != nil {
		t.Fatal(err)
	}
	id := <-idc
	if err := <-errc; err != nil {
		t.Fatal(err)
	}
	return id, m
}

func TestXEP0184_5_1_RequestOnChat(t *testing.T) {
	t.Parallel()
	c, _, d := servedClient(t, testConfig())
	id, m := sendAndRead(t, c, d, "bob@example.net/a")
	if m.Request == nil || m.ID == "" || m.ID != id {
		t.Fatalf("got %+v, want a request and an id (7)", m)
	}

	_, m = sendAndRead(t, c, d, "carol@example.net")
	if m.Request == nil {
		t.Fatalf("got %+v, want a request to a bare JID", m)
	}
	_, m = sendAndRead(t, c, d, "alice@example.net")
	if m.Request != nil {
		t.Fatalf("got %+v, want no request to our own bare JID", m)
	}
}

func TestXEP0184_5_2_NoRequestWithoutFeature(t *testing.T) {
	t.Parallel()
	c, _, d := servedClient(t, testConfig())
	full := "bob@example.net/a"
	c.mu.Lock()
	c.peerCaps[full] = capsRef{hash: crypto.SHA1, node: peerCapsNode, ver: "v1"}
	c.jidInfo[full] = jidCaps{ver: "v1", info: disco.Info{}}
	c.mu.Unlock()
	_, m := sendAndRead(t, c, d, full)
	if m.Request != nil {
		t.Fatalf("got %+v, want no request: the cached caps lack the feature", m)
	}
	_, m = sendAndRead(t, c, d, "bob@example.net/b")
	if m.Request == nil {
		t.Fatalf("got %+v, want a request: unknown caps", m)
	}
}

func TestXEP0184_5_3_NoRequestInRoom(t *testing.T) {
	t.Parallel()
	srv := newSMServer(t)
	c, _ := smRoomClient(t, srv)
	if _, err := c.SendRoomMessage(context.Background(), testRoom, "hi all", nil); err != nil {
		t.Fatal(err)
	}
	kids := msgChildren(t, <-srv.msgs)
	if slices.ContainsFunc(kids, func(k msgChild) bool { return k.name == (xml.Name{Space: nsReceipts, Local: "request"}) }) {
		t.Fatalf("children %q, want no request", childNames(kids))
	}
}

func TestXEP0184_5_3_GroupchatRequestNoAck(t *testing.T) {
	t.Parallel()
	c, ch, _ := msgClient(t)
	c.roomsMu.Lock()
	c.rooms[testRoom] = &mucRoom{jid: jid.MustParse(testRoom), nick: "alice", state: RoomStateJoined}
	c.roomsMu.Unlock()
	out := feedOut(t, c, `<message xmlns="jabber:client" from="`+testRoom+`/bob" to="alice@example.net/phone" type="groupchat" id="m1">`+
		`<body>hi</body><request xmlns="urn:xmpp:receipts"/></message>`)
	if strings.Contains(out, "<received") {
		t.Fatalf("got %q, want no ack for a groupchat message", out)
	}
	if _, ok := waitEvent(t, ch).(MessageReceived); !ok {
		t.Fatal("want a MessageReceived for the room message")
	}
}

func TestXEP0184_5_5_CatchupAckOnce(t *testing.T) {
	t.Parallel()
	c, peer, d := servedClient(t, testConfig())
	c.mu.Lock()
	sess := c.sess
	c.mu.Unlock()
	bob := jid.MustParse("bob@example.net/a")
	r := &mamRun{
		c: c,
		pending: map[pendingKey]pendingAck{
			{bare: "bob@example.net", id: "m1"}: {to: bob, typ: stanza.ChatMessage},
			{bare: "bob@example.net", id: "m2"}: {to: bob, typ: stanza.ChatMessage},
		},
		answered: map[pendingKey]bool{{bare: "bob@example.net", id: "m2"}: true},
	}
	done := make(chan struct{})
	go func() {
		c.endCatchup(sess, true, false, r)
		close(done)
	}()
	if err := peer.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	var got recvAckXML
	if err := d.Decode(&got); err != nil {
		t.Fatal(err)
	}
	<-done
	if got.Received == nil || got.Received.ID != "m1" || got.To != "bob@example.net/a" || got.Type != "chat" {
		t.Fatalf("got %+v, want one ack for m1", got)
	}
	if err := peer.SetReadDeadline(time.Now().Add(50 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if n, err := peer.Read(make([]byte, 1)); n > 0 || !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("got more data (n=%d err=%v), want none: m2 was already answered", n, err)
	}
}

func TestXEP0184_5_5_CatchupAckAfterSessionChange(t *testing.T) {
	t.Parallel()
	c, _, _ := servedClient(t, testConfig())
	c.mu.Lock()
	sess1 := c.sess
	c.mu.Unlock()
	sess2, peer2 := pipeSession(t, c)
	c.mu.Lock()
	c.sess = sess2
	c.mu.Unlock()

	bob := jid.MustParse("bob@example.net/a")
	r := &mamRun{c: c, pending: map[pendingKey]pendingAck{{bare: "bob@example.net", id: "m1"}: {to: bob, typ: stanza.ChatMessage}}}
	done := make(chan struct{})
	go func() {

		c.endCatchup(sess1, true, false, r)
		close(done)
	}()
	if err := peer2.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	var got recvAckXML
	if err := xml.NewDecoder(peer2).Decode(&got); err != nil {
		t.Fatal(err)
	}
	<-done
	if got.Received == nil || got.Received.ID != "m1" || got.To != "bob@example.net/a" {
		t.Fatalf("got %+v, want the ack on the new session", got)
	}
}

func TestXEP0184_6_Feature(t *testing.T) {
	t.Parallel()
	c, _ := handlerClient(t)
	out := feedOut(t, c, `<iq xmlns="jabber:client" type="get" id="d1" from="bob@example.net/x"><query xmlns="http://jabber.org/protocol/disco#info"/></iq>`)
	_, inf := ownInfoReply(t, out)
	if !slices.ContainsFunc(inf.Features, func(f info.Feature) bool { return f.Var == nsReceipts }) {
		t.Fatalf("features %v, want %s", inf.Features, nsReceipts)
	}
}

type recvAckXML struct {
	To       string `xml:"to,attr"`
	Type     string `xml:"type,attr"`
	Received *struct {
		ID string `xml:"id,attr"`
	} `xml:"urn:xmpp:receipts received"`
	Store   *struct{} `xml:"urn:xmpp:hints store"`
	Request *struct{} `xml:"urn:xmpp:receipts request"`
}

func liveAck(t *testing.T, c *Client, from, typ string) recvAckXML {
	t.Helper()
	out := feedOut(t, c, `<message xmlns="jabber:client" from="`+from+`" to="alice@example.net/phone" type="`+typ+
		`" id="m1"><body>hi</body><request xmlns="urn:xmpp:receipts"/></message>`)
	var got recvAckXML
	if out == "" {
		return got
	}
	if err := xml.Unmarshal([]byte(out), &got); err != nil {
		t.Fatalf("decode %s: %v", out, err)
	}
	return got
}

func TestXEP0184_7_NoReceiptWithoutRequest(t *testing.T) {
	t.Parallel()
	c, ch, _ := msgClient(t)
	c.mu.Lock()
	c.contacts["bob@example.net"] = "both"
	c.mu.Unlock()
	out := feedOut(t, c, `<message xmlns="jabber:client" from="bob@example.net/a" to="alice@example.net/phone" type="chat" id="m1"><body>hi</body></message>`)
	if out != "" {
		t.Fatalf("got %q, want no ack: no request", out)
	}
	if _, ok := waitEvent(t, ch).(MessageReceived); !ok {
		t.Fatal("want a MessageReceived")
	}
}

func TestXEP0184_7_AckEchoesID(t *testing.T) {
	t.Parallel()
	c, _, _ := msgClient(t)
	c.mu.Lock()
	c.contacts["bob@example.net"] = "both"
	c.mu.Unlock()
	got := liveAck(t, c, "bob@example.net/a", "chat")
	if got.Received == nil || got.Received.ID != "m1" || got.To != "bob@example.net/a" || got.Type != "chat" {
		t.Fatalf("got %+v, want an ack for m1 to bob@example.net/a type chat", got)
	}
}

func TestXEP0184_5_4_AckHasNoRequest(t *testing.T) {
	t.Parallel()
	c, _, _ := msgClient(t)
	c.mu.Lock()
	c.contacts["bob@example.net"] = "both"
	c.mu.Unlock()
	got := liveAck(t, c, "bob@example.net/a", "chat")
	if got.Received == nil || got.Store == nil || got.Request != nil {
		t.Fatalf("got %+v, want <received> and <store>, no <request>", got)
	}
}

func TestXEP0184_7_AcceptAnyType(t *testing.T) {
	t.Parallel()
	c, ch, _ := msgClient(t)
	feed(t, c, `<message xmlns="jabber:client" from="bob@example.net/a" to="alice@example.net/phone" type="normal" id="m1"><received xmlns="urn:xmpp:receipts" id="r1"/></message>`)
	d, ok := waitEvent(t, ch).(MessageDelivered)
	if !ok || d.ID != "r1" || d.From != "bob@example.net/a" {
		t.Fatalf("got %#v, want MessageDelivered{ID: r1, From: bob@example.net/a}", d)
	}
}

func TestXEP0184_8_NoAckToStranger(t *testing.T) {
	t.Parallel()
	for _, sub := range []string{"none", "to"} {
		c, _, _ := msgClient(t)
		c.mu.Lock()
		c.contacts["bob@example.net"] = sub
		c.mu.Unlock()
		if got := liveAck(t, c, "bob@example.net/a", "chat"); got.Received != nil {
			t.Fatalf("subscription %s: got ack %+v, want none", sub, got)
		}
	}
	for _, sub := range []string{"from", "both"} {
		c, _, _ := msgClient(t)
		c.mu.Lock()
		c.contacts["bob@example.net"] = sub
		c.mu.Unlock()
		if got := liveAck(t, c, "bob@example.net/a", "chat"); got.Received == nil {
			t.Fatalf("subscription %s: got no ack, want one", sub)
		}
	}

	c, _, _ := msgClient(t)
	c.roomsMu.Lock()
	c.rooms[testRoom] = &mucRoom{jid: jid.MustParse(testRoom), state: RoomStateJoined}
	c.roomsMu.Unlock()
	if got := liveAck(t, c, testRoom+"/bob", "chat"); got.Received == nil {
		t.Fatalf("MUC PM: got no ack, want one")
	}
}

func TestReceipt_CarbonNoAck(t *testing.T) {
	t.Parallel()
	c, ch, _ := msgClient(t)
	c.mu.Lock()
	c.contacts["bob@example.net"] = "both"
	c.mu.Unlock()
	inner := `<message xmlns="jabber:client" id="c1" type="chat" from="bob@example.net/a" to="alice@example.net/other"><body>hi</body><request xmlns="urn:xmpp:receipts"/></message>`
	out := feedOut(t, c, carbon("received", "", "", inner))
	if out != "" {
		t.Fatalf("got %q, want no ack for a carbon", out)
	}
	if _, ok := waitEvent(t, ch).(MessageReceived); !ok {
		t.Fatal("want a MessageReceived for the carbon")
	}
}

func TestReceipt_DuplicateNoAck(t *testing.T) {
	t.Parallel()
	c, ch, _ := msgClient(t)
	c.mu.Lock()
	c.contacts["bob@example.net"] = "both"
	c.mu.Unlock()
	raw := `<message xmlns="jabber:client" from="bob@example.net/a" to="alice@example.net/phone" type="chat" id="m1"><body>hi</body><request xmlns="urn:xmpp:receipts"/></message>`
	out1 := feedOut(t, c, raw)
	if !strings.Contains(out1, "<received") {
		t.Fatalf("got %q, want an ack for the first copy", out1)
	}
	waitEvent(t, ch)
	out2 := feedOut(t, c, raw)
	if out2 != "" {
		t.Fatalf("got %q, want no ack for the duplicate", out2)
	}
	noEvent(t, ch)
}

func TestReceipt_OwnReceiptNoEvent(t *testing.T) {
	t.Parallel()
	c, ch, log := msgClient(t)
	feed(t, c, `<message xmlns="jabber:client" from="alice@example.net/other" to="alice@example.net/phone" type="chat" id="m1"><received xmlns="urn:xmpp:receipts" id="r1"/></message>`)
	noEvent(t, ch)
	if !strings.Contains(log.String(), "event=receipt_in") || !strings.Contains(log.String(), "reason=own") {
		t.Fatalf("no receipt_in/own debug line:\n%s", log)
	}
}

func TestReceipt_CarbonReceiptEvent(t *testing.T) {
	t.Parallel()
	c, ch, _ := msgClient(t)
	inner := `<message xmlns="jabber:client" id="c1" type="chat" from="bob@example.net/b" to="alice@example.net/other"><received xmlns="urn:xmpp:receipts" id="r1"/></message>`
	feed(t, c, carbon("received", "", "", inner))
	d, ok := waitEvent(t, ch).(MessageDelivered)
	if !ok || d.ID != "r1" || d.From != "bob@example.net/b" {
		t.Fatalf("got %#v, want MessageDelivered{ID: r1, From: bob@example.net/b}", d)
	}
}

func reqMsg(from, to, id, body string) string {
	return `<message xmlns="jabber:client" id="` + id + `" type="chat" from="` + from + `" to="` + to +
		`"><body>` + body + `</body><request xmlns="urn:xmpp:receipts"/></message>`
}

func ackMsg(from, to, id string) string {
	return `<message xmlns="jabber:client" id="x" type="chat" from="` + from + `" to="` + to +
		`"><received xmlns="urn:xmpp:receipts" id="` + id + `"/></message>`
}

func readAcks(t *testing.T, peer net.Conn, d *xml.Decoder, n int) []recvAckXML {
	t.Helper()
	if err := peer.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	got := make([]recvAckXML, n)
	for i := range n {
		if err := d.Decode(&got[i]); err != nil {
			t.Fatal(err)
		}
	}
	return got
}

func wantAck(t *testing.T, acks []recvAckXML, to, id string) {
	t.Helper()
	if !slices.ContainsFunc(acks, func(a recvAckXML) bool { return a.To == to && a.Received != nil && a.Received.ID == id }) {
		t.Fatalf("acks %+v, want one to %s for id %s", acks, to, id)
	}
}

func TestXEP0184_5_5_DeliverKeysByPeer(t *testing.T) {
	t.Parallel()
	m := newMAMTest(t, nil)
	const alice, bobFull, carolFull = "alice@example.net/phone", "bob@example.net/a", "carol@example.net/a"
	m.c.mu.Lock()
	m.c.contacts["bob@example.net"], m.c.contacts["carol@example.net"] = "both", "both"
	m.c.mu.Unlock()

	setRec(t, m.c, mamRec{Top: "a0", TopTime: minute(0)})
	done := runCatchup(m.c, false)
	q := readMAM(t, m.d)
	answer(t, m.peer, q, []mamRes{
		{id: "a1", stamp: stamp(1), inner: reqMsg(bobFull, alice, "1", "hi-bob")},
		{id: "a2", stamp: stamp(2), inner: reqMsg(carolFull, alice, "1", "hi-carol")},
	}, true)

	if got := strings.Fields(bodies(t, m.ch, 2)); !slices.Contains(got, "hi-bob") || !slices.Contains(got, "hi-carol") {
		t.Fatalf("bodies %q, want hi-bob and hi-carol", got)
	}

	acks := readAcks(t, m.peer, m.d, 2)
	waitDone(t, done)
	wantAck(t, acks, bobFull, "1")
	wantAck(t, acks, carolFull, "1")

	done = runCatchup(m.c, false)
	q = readMAM(t, m.d)
	answer(t, m.peer, q, []mamRes{
		{id: "a3", stamp: stamp(3), inner: reqMsg(bobFull, alice, "1", "hi-bob-2")},
		{id: "a4", stamp: stamp(4), inner: reqMsg(carolFull, alice, "1", "hi-carol-2")},
		{id: "a5", stamp: stamp(5), inner: ackMsg(alice, carolFull, "1")},
	}, true)
	if got := strings.Fields(bodies(t, m.ch, 2)); !slices.Contains(got, "hi-bob-2") || !slices.Contains(got, "hi-carol-2") {
		t.Fatalf("bodies %q, want hi-bob-2 and hi-carol-2", got)
	}
	acks = readAcks(t, m.peer, m.d, 1)
	waitDone(t, done)
	wantAck(t, acks, bobFull, "1")
	if err := m.peer.SetReadDeadline(time.Now().Add(50 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if n, err := m.peer.Read(make([]byte, 1)); n > 0 || !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("got more data (n=%d err=%v), want none: carol's was answered already", n, err)
	}
}
