// SPDX-License-Identifier: AGPL-3.0-only

package bisat

import (
	"context"
	"encoding/xml"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/confund0/siproxygo-lib/internal/xmpp/crypto"
	"github.com/confund0/siproxygo-lib/internal/xmpp/disco"
	"github.com/confund0/siproxygo-lib/internal/xmpp/disco/info"
	"github.com/confund0/siproxygo-lib/internal/xmpp/history"
	"github.com/confund0/siproxygo-lib/internal/xmpp/jid"
)

func chattyCaps(c *Client, full string) {
	c.mu.Lock()
	c.peerCaps[full] = capsRef{hash: crypto.SHA1, node: peerCapsNode, ver: "v1"}
	c.jidInfo[full] = jidCaps{ver: "v1", info: disco.Info{Features: []info.Feature{{Var: nsChatStates}}}}
	c.mu.Unlock()
}

func TestXEP0085_4_Feature(t *testing.T) {
	t.Parallel()
	c, _ := handlerClient(t)
	out := feedOut(t, c, `<iq xmlns="jabber:client" type="get" id="d1" from="bob@example.net/x"><query xmlns="http://jabber.org/protocol/disco#info"/></iq>`)
	_, inf := ownInfoReply(t, out)
	if !slices.ContainsFunc(inf.Features, func(f info.Feature) bool { return f.Var == nsChatStates }) {
		t.Fatalf("features %v, want %s", inf.Features, nsChatStates)
	}
}

func TestXEP0085_2_UnknownStateRefused(t *testing.T) {
	t.Parallel()
	c, _, _ := servedClient(t, testConfig())
	c.mu.Lock()
	c.contacts["bob@example.net"] = "both"
	c.mu.Unlock()
	full := "bob@example.net/a"
	chattyCaps(c, full)
	bad := ChatState(`composing/><body>hi</body><active`)
	if err := c.SendChatState(context.Background(), full, bad); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("got %v, want ErrInvalidArgument", err)
	}
}

func TestXEP0085_5_1_NeedsFeature(t *testing.T) {
	t.Parallel()
	c, _, d := servedClient(t, testConfig())
	c.mu.Lock()
	c.contacts["bob@example.net"] = "both"
	c.mu.Unlock()

	if err := c.SendChatState(context.Background(), "bob@example.net/a", ChatComposing); !errors.Is(err, ErrNotAllowed) {
		t.Fatalf("got %v, want ErrNotAllowed: no caps known", err)
	}
	full := "bob@example.net/a"
	chattyCaps(c, full)
	errc := make(chan error, 1)
	go func() { errc <- c.SendChatState(context.Background(), full, ChatComposing) }()
	var got sentMarkMsg
	if err := d.Decode(&got); err != nil {
		t.Fatal(err)
	}
	if err := <-errc; err != nil {
		t.Fatalf("got %v, want no error: bob advertises chatstates", err)
	}
}

func TestXEP0085_5_3_NoRepeat(t *testing.T) {
	t.Parallel()
	c, _, d := servedClient(t, testConfig())
	c.mu.Lock()
	c.contacts["bob@example.net"] = "both"
	c.mu.Unlock()
	full := "bob@example.net/a"
	chattyCaps(c, full)

	errc := make(chan error, 1)
	go func() { errc <- c.SendChatState(context.Background(), full, ChatComposing) }()
	var got sentMarkMsg
	if err := d.Decode(&got); err != nil {
		t.Fatal(err)
	}
	if err := <-errc; err != nil {
		t.Fatal(err)
	}
	if got.Composing == nil {
		t.Fatalf("got %+v, want composing", got)
	}

	if err := c.SendChatState(context.Background(), full, ChatComposing); err != nil {
		t.Fatal(err)
	}

	go func() { errc <- c.SendChatState(context.Background(), full, ChatPaused) }()
	if err := d.Decode(&got); err != nil {
		t.Fatal(err)
	}
	if err := <-errc; err != nil {
		t.Fatal(err)
	}
	if got.Paused == nil {
		t.Fatalf("got %+v, want paused", got)
	}
}

func TestXEP0085_5_3_ActiveOnContent(t *testing.T) {
	t.Parallel()
	c, _, d := servedClient(t, testConfig())
	full := "bob@example.net/a"
	c.mu.Lock()
	c.contacts["bob@example.net"] = "both"
	c.mu.Unlock()
	chattyCaps(c, full)

	errc := make(chan error, 1)
	go func() { errc <- c.SendChatState(context.Background(), full, ChatComposing) }()
	var got sentMarkMsg
	if err := d.Decode(&got); err != nil {
		t.Fatal(err)
	}
	if err := <-errc; err != nil {
		t.Fatal(err)
	}

	_, m := sendMsgAndRead(t, c, d, full)
	if m.Active == nil || m.Composing != nil {
		t.Fatalf("got %+v, want only active on a content message (5.3, 5.6)", m)
	}
}

func TestXEP0085_5_4_Type(t *testing.T) {
	t.Parallel()
	c, ch, _ := msgClient(t)
	feed(t, c, `<message xmlns="jabber:client" id="m1" type="chat" from="bob@example.net/a"><composing xmlns="http://jabber.org/protocol/chatstates"/></message>`)
	if s, ok := waitEvent(t, ch).(ChatStateChanged); !ok || s.State != ChatComposing {
		t.Fatalf("got %#v, want ChatStateChanged composing for a chat message", s)
	}
	feed(t, c, `<message xmlns="jabber:client" id="m2" type="headline" from="bob@example.net/a"><composing xmlns="http://jabber.org/protocol/chatstates"/></message>`)
	noEvent(t, ch)

	c.roomsMu.Lock()
	c.rooms[testRoom] = &mucRoom{jid: jid.MustParse(testRoom), nick: "alice", state: RoomStateJoined}
	c.roomsMu.Unlock()
	feed(t, c, roomMsg("bob", "m3", `<composing xmlns="http://jabber.org/protocol/chatstates"/>`))
	s, ok := waitEvent(t, ch).(ChatStateChanged)
	if !ok || s.State != ChatComposing {
		t.Fatalf("got %#v, want ChatStateChanged composing for a groupchat message", s)
	}
	if k := eventKey(s); k != roomKey(testRoom) {
		t.Fatalf("key %+v, want the room key", k)
	}
}

func TestXEP0085_5_5_Room(t *testing.T) {
	t.Parallel()
	srv := newSMServer(t)
	c, _ := smRoomClient(t, srv)
	if err := c.SendChatState(context.Background(), testRoom, ChatComposing); err != nil {
		t.Fatal(err)
	}
	kids := msgChildren(t, <-srv.msgs)
	if !slices.ContainsFunc(kids, func(k msgChild) bool { return k.name == (xml.Name{Space: nsChatStates, Local: "composing"}) }) {
		t.Fatalf("children %q, want composing", childNames(kids))
	}
}

func TestXEP0085_5_5_NoGoneInRoom(t *testing.T) {
	t.Parallel()
	srv := newSMServer(t)
	c, _ := smRoomClient(t, srv)
	if err := c.SendChatState(context.Background(), testRoom, ChatGone); !errors.Is(err, ErrNotAllowed) {
		t.Fatalf("got %v, want ErrNotAllowed: no gone in a room (5.5)", err)
	}
}

func TestXEP0085_5_5_IgnoreGoneInRoom(t *testing.T) {
	t.Parallel()
	c, ch, _ := msgClient(t)
	c.roomsMu.Lock()
	c.rooms[testRoom] = &mucRoom{jid: jid.MustParse(testRoom), nick: "alice", state: RoomStateJoined}
	c.roomsMu.Unlock()
	feed(t, c, roomMsg("bob", "m1", `<gone xmlns="http://jabber.org/protocol/chatstates"/>`))
	noEvent(t, ch)
}

func TestXEP0085_5_6_OneState(t *testing.T) {
	t.Parallel()
	c, ch, _ := msgClient(t)
	feed(t, c, `<message xmlns="jabber:client" id="m1" type="chat" from="bob@example.net/a">`+
		`<composing xmlns="http://jabber.org/protocol/chatstates"/><active xmlns="http://jabber.org/protocol/chatstates"/></message>`)
	noEvent(t, ch)

	c2, _, d := servedClient(t, testConfig())
	full := "carol@example.net/a"
	c2.mu.Lock()
	c2.contacts["carol@example.net"] = "both"
	c2.mu.Unlock()
	chattyCaps(c2, full)
	errc := make(chan error, 1)
	go func() { errc <- c2.SendChatState(context.Background(), full, ChatComposing) }()
	var got sentMarkMsg
	if err := d.Decode(&got); err != nil {
		t.Fatal(err)
	}
	if err := <-errc; err != nil {
		t.Fatal(err)
	}
	if got.Composing == nil || got.Active != nil || got.Paused != nil || got.Inactive != nil || got.Gone != nil {
		t.Fatalf("got %+v, want exactly one state child (5.6)", got)
	}
}

func TestXEP0085_5_6_StandaloneOnlyState(t *testing.T) {
	t.Parallel()
	c, _, d := servedClient(t, testConfig())
	full := "bob@example.net/a"
	c.mu.Lock()
	c.contacts["bob@example.net"] = "both"
	c.mu.Unlock()
	chattyCaps(c, full)
	errc := make(chan error, 1)
	go func() { errc <- c.SendChatState(context.Background(), full, ChatComposing) }()
	var got sentMarkMsg
	if err := d.Decode(&got); err != nil {
		t.Fatal(err)
	}
	if err := <-errc; err != nil {
		t.Fatal(err)
	}
	if got.Composing == nil || got.NoStore == nil || got.Store != nil || got.Markable != nil {
		t.Fatalf("got %+v, want composing and no-store only (5.6)", got)
	}
}

func TestXEP0085_9_NoStateToStranger(t *testing.T) {
	t.Parallel()
	c, _, _ := servedClient(t, testConfig())
	full := "bob@example.net/a"
	chattyCaps(c, full)
	if err := c.SendChatState(context.Background(), full, ChatComposing); !errors.Is(err, ErrNotAllowed) {
		t.Fatalf("got %v, want ErrNotAllowed: no presence from bob (9)", err)
	}
}

func TestChatState_CarbonSent(t *testing.T) {
	t.Parallel()
	c, ch, _ := msgClient(t)
	inner := `<message xmlns="jabber:client" id="c1" type="chat" from="alice@example.net/other" to="bob@example.net">` +
		`<paused xmlns="http://jabber.org/protocol/chatstates"/></message>`
	feed(t, c, carbon("sent", "", "", inner))
	s, ok := waitEvent(t, ch).(ChatStateChanged)
	if !ok || s.State != ChatPaused || !s.Sent || s.To != "bob@example.net" {
		t.Fatalf("got %#v, want ChatStateChanged{State: paused, Sent: true, To: bob@example.net}", s)
	}
	if k := eventKey(s); k != (Key{Kind: KeyJID, JID: "bob@example.net"}) {
		t.Fatalf("key %+v, want bob's JID key", k)
	}
}

func TestChatState_NoneFromMAM(t *testing.T) {
	t.Parallel()
	m := newMAMTest(t, nil)
	setRec(t, m.c, mamRec{Top: "r0"})
	done := runCatchup(m.c, false)
	inner := `<message xmlns="jabber:client" id="c1" type="chat" from="bob@example.net/a" to="alice@example.net/phone">` +
		`<composing xmlns="http://jabber.org/protocol/chatstates"/></message>`
	answer(t, m.peer, readMAM(t, m.d), []mamRes{{"r1", stamp(1), inner}}, true)
	waitDone(t, done)
	nextEvent[CatchUpEnded](t, m.ch)
	noEvent(t, m.ch)
}

func TestOMEMO2_InnerStateAndMarker(t *testing.T) {
	t.Parallel()
	r := newRecvTest(t, omemoV2, nil)
	r.c.mu.Lock()
	r.c.contacts[omemoBob] = "both"
	r.c.mu.Unlock()

	children := []byte(`<composing xmlns="http://jabber.org/protocol/chatstates"/>` +
		`<markable xmlns="urn:xmpp:chat-markers:0"/><request xmlns="urn:xmpp:receipts"/>`)
	out := feedOut(t, r.c, r.stanza(t, "m1", children))
	if out != "" {
		t.Fatalf("got %q, want no ack for a body-less message", out)
	}
	s, ok := waitEvent(t, r.ch).(ChatStateChanged)
	if !ok || s.State != ChatComposing {
		t.Fatalf("got %#v, want ChatStateChanged composing", s)
	}
	noMsg(t, r.ch)

	children2 := []byte(`<body xmlns="jabber:client">hi</body><request xmlns="urn:xmpp:receipts"/>`)
	out2 := feedOut(t, r.c, r.stanza(t, "m2", children2))
	if !strings.Contains(out2, "<received") || !strings.Contains(out2, `id="m2"`) {
		t.Fatalf("got %q, want a XEP-0184 ack for the inner request on a body message", out2)
	}
	nextMsg(t, r.ch)
}

func TestOMEMO2_NoStateFromMAM(t *testing.T) {
	t.Parallel()
	r := newRecvTest(t, omemoV2, nil)
	accountFeatures(r.c, history.NS, nsSID)
	setRec(t, r.c, mamRec{Top: "r0"})
	done := runCatchup(r.c, false)
	inner := r.stanza(t, "m1", []byte(`<composing xmlns="http://jabber.org/protocol/chatstates"/>`))
	answer(t, r.peer, readMAM(t, r.d), []mamRes{{"r1", stamp(1), inner}}, true)
	waitDone(t, done)

	timeout := time.After(300 * time.Millisecond)
	for {
		select {
		case e := <-r.ch:
			if s, ok := e.(ChatStateChanged); ok {
				t.Fatalf("got %#v, want no ChatStateChanged from a MAM catch-up", s)
			}
		case <-timeout:
			return
		}
	}
}

func TestXEP0085_5_3_StoreOnlyAfterSend(t *testing.T) {
	t.Parallel()
	c, _, d := servedClient(t, testConfig())
	full := "bob@example.net/a"
	c.mu.Lock()
	c.contacts["bob@example.net"] = "both"
	c.mu.Unlock()
	chattyCaps(c, full)

	c.mu.Lock()
	sess := c.sess
	c.sess = nil
	c.mu.Unlock()
	if err := c.SendChatState(context.Background(), full, ChatComposing); !errors.Is(err, ErrNotConnected) {
		t.Fatalf("got %v, want ErrNotConnected", err)
	}
	c.mu.Lock()
	c.sess = sess
	c.mu.Unlock()

	errc := make(chan error, 1)
	go func() { errc <- c.SendChatState(context.Background(), full, ChatComposing) }()
	var got sentMarkMsg
	if err := d.Decode(&got); err != nil {
		t.Fatal(err)
	}
	if err := <-errc; err != nil {
		t.Fatal(err)
	}
	if got.Composing == nil {
		t.Fatalf("got %+v, want composing sent after the failed attempt", got)
	}
}

func TestXEP0085_5_1_ImplicitFromReply(t *testing.T) {
	t.Parallel()
	c, _, d := servedClient(t, testConfig())
	c.mu.Lock()
	c.contacts["bob@example.net"] = "both"
	c.mu.Unlock()
	feed(t, c, `<message xmlns="jabber:client" id="m1" type="chat" from="bob@example.net/a"><body>hi</body>`+
		`<active xmlns="http://jabber.org/protocol/chatstates"/></message>`)

	errc := make(chan error, 1)
	go func() { errc <- c.SendChatState(context.Background(), "bob@example.net/a", ChatComposing) }()
	var got sentMarkMsg
	if err := d.Decode(&got); err != nil {
		t.Fatal(err)
	}
	if err := <-errc; err != nil {
		t.Fatalf("got %v, want no error: bob's reply showed support (5.1 implicit discovery)", err)
	}
}

func TestXEP0085_5_1_ReplyWithoutState(t *testing.T) {
	t.Parallel()
	c, _, _ := servedClient(t, testConfig())
	c.mu.Lock()
	c.contacts["bob@example.net"] = "both"
	c.mu.Unlock()
	feed(t, c, `<message xmlns="jabber:client" id="m1" type="chat" from="bob@example.net/a"><body>hi</body>`+
		`<active xmlns="http://jabber.org/protocol/chatstates"/></message>`)
	feed(t, c, `<message xmlns="jabber:client" id="m2" type="chat" from="bob@example.net/a"><body>no state now</body></message>`)
	if err := c.SendChatState(context.Background(), "bob@example.net/a", ChatComposing); !errors.Is(err, ErrNotAllowed) {
		t.Fatalf("got %v, want ErrNotAllowed: bob's reply dropped the state (5.1)", err)
	}
}

func TestXEP0085_5_1_ReplyWithFileClearsImplicit(t *testing.T) {
	t.Parallel()
	c, _, _ := servedClient(t, testConfig())
	c.mu.Lock()
	c.contacts["bob@example.net"] = "both"
	c.mu.Unlock()
	feed(t, c, `<message xmlns="jabber:client" id="m1" type="chat" from="bob@example.net/a"><body>hi</body>`+
		`<active xmlns="http://jabber.org/protocol/chatstates"/></message>`)
	feed(t, c, `<message xmlns="jabber:client" id="m2" type="chat" from="bob@example.net/a">`+
		`<file-sharing xmlns="urn:xmpp:sfs:0"><file xmlns="urn:xmpp:file:metadata:0"><name>a.jpg</name></file></file-sharing></message>`)
	if err := c.SendChatState(context.Background(), "bob@example.net/a", ChatComposing); !errors.Is(err, ErrNotAllowed) {
		t.Fatalf("got %v, want ErrNotAllowed: bob's file reply dropped the state (5.1)", err)
	}
}

func TestXEP0085_5_5_NoPMToOccupant(t *testing.T) {
	t.Parallel()
	c, _, _ := servedClient(t, testConfig())
	c.roomsMu.Lock()
	c.rooms[testRoom] = &mucRoom{jid: jid.MustParse(testRoom), nick: "alice", state: RoomStateJoined}
	c.roomsMu.Unlock()
	if err := c.SendChatState(context.Background(), testRoom+"/bob", ChatComposing); !errors.Is(err, ErrNotAllowed) {
		t.Fatalf("got %v, want ErrNotAllowed: a PM address, not the room", err)
	}
}

func TestXEP0085_5_1_ImplicitNeedsPresence(t *testing.T) {
	t.Parallel()
	c, _, _ := servedClient(t, testConfig())
	feed(t, c, `<message xmlns="jabber:client" id="m1" type="chat" from="bob@example.net/a"><body>hi</body>`+
		`<active xmlns="http://jabber.org/protocol/chatstates"/></message>`)
	c.mu.Lock()
	c.contacts["bob@example.net"] = "both"
	c.mu.Unlock()
	if err := c.SendChatState(context.Background(), "bob@example.net/a", ChatComposing); !errors.Is(err, ErrNotAllowed) {
		t.Fatalf("got %v, want ErrNotAllowed: the state came before we had presence from bob", err)
	}
}

func TestXEP0085_5_3_ConcurrentSendOneStanza(t *testing.T) {
	t.Parallel()
	c, peer, d := servedClient(t, testConfig())
	full := "bob@example.net/a"
	c.mu.Lock()
	c.contacts["bob@example.net"] = "both"
	c.mu.Unlock()
	chattyCaps(c, full)

	if err := peer.SetReadDeadline(time.Now().Add(500 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	count := make(chan int)
	go func() {
		n := 0
		for {
			var got sentMarkMsg
			if d.Decode(&got) != nil {
				count <- n
				return
			}
			n++
		}
	}()
	errc := make(chan error, 2)
	go func() { errc <- c.SendChatState(context.Background(), full, ChatComposing) }()
	go func() { errc <- c.SendChatState(context.Background(), full, ChatComposing) }()
	for range 2 {
		if err := <-errc; err != nil {
			t.Fatal(err)
		}
	}
	if n := <-count; n != 1 {
		t.Fatalf("got %d stanzas, want 1: two concurrent sends of one state", n)
	}
}

func TestXEP0085_5_1_OMEMOClearsImplicit(t *testing.T) {
	t.Parallel()
	r := newRecvTest(t, omemoV2, nil)
	r.c.mu.Lock()
	r.c.contacts[omemoBob] = "both"
	r.c.mu.Unlock()
	feed(t, r.c, `<message xmlns="jabber:client" id="m1" type="chat" from="`+omemoBob+`/a"><body>hi</body>`+
		`<active xmlns="http://jabber.org/protocol/chatstates"/></message>`)
	if !r.c.chatImplicitHas(omemoBob) {
		t.Fatal("want implicit discovery set after a plain state reply")
	}
	feed(t, r.c, r.stanza(t, "m2", []byte(omemoTestBody)))
	nextMsg(t, r.ch)
	if err := r.c.SendChatState(context.Background(), omemoBob, ChatComposing); !errors.Is(err, ErrNotAllowed) {
		t.Fatalf("got %v, want ErrNotAllowed: the OMEMO body had no state, implicit discovery cleared", err)
	}
}
