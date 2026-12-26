// SPDX-License-Identifier: AGPL-3.0-only

package bisat

import (
	"strings"
	"testing"
)

func nickMsg(nick string) string {
	return `<nick xmlns="http://jabber.org/protocol/nick">` + nick + `</nick>`
}

func TestXEP0172_4_2_MessageNickLive(t *testing.T) {
	t.Parallel()
	c, ch, _ := msgClient(t)
	feed(t, c, `<message xmlns="jabber:client" id="m1" type="chat" from="bob@example.net/a" to="alice@example.net/phone">`+
		`<body>hi</body>`+nickMsg(" Bob ")+`</message>`)
	n := nextEvent[NickChanged](t, ch)
	want := NickChanged{JID: "bob@example.net", Nick: "Bob", Source: "message"}
	if n != want {
		t.Fatalf("got %+v, want %+v", n, want)
	}
	m := nextEvent[MessageReceived](t, ch)
	if m.ID != "m1" || m.Body != "hi" {
		t.Fatalf("got %+v, want ID m1, Body hi", m)
	}

	feed(t, c, `<message xmlns="jabber:client" id="m2" type="chat" from="bob@example.net/a" to="alice@example.net/phone">`+
		`<active xmlns="http://jabber.org/protocol/chatstates"/>`+nickMsg("Bob")+`</message>`)
	nextEvent[NickChanged](t, ch)
}

func TestXEP0172_4_2_MessageNickHeld(t *testing.T) {
	t.Parallel()
	c, ch, _ := msgClient(t)
	feed(t, c, `<message xmlns="jabber:client" id="m1" type="chat" from="bob@example.net/a" to="alice@example.net/phone">`+
		`<delay xmlns="urn:xmpp:delay" from="example.net" stamp="2026-01-01T00:00:00Z"/><body>hi</body>`+nickMsg("Bob")+`</message>`)
	n := nextEvent[NickChanged](t, ch)
	want := NickChanged{JID: "bob@example.net", Nick: "Bob", Source: "message"}
	if n != want {
		t.Fatalf("got %+v, want %+v", n, want)
	}
	m := nextEvent[MessageReceived](t, ch)
	if m.Source != SourceHeld {
		t.Fatalf("got Source %v, want SourceHeld", m.Source)
	}
}

func TestXEP0172_4_2_MessageNickReceivedCarbon(t *testing.T) {
	t.Parallel()
	c, ch, _ := msgClient(t)
	inner := `<message xmlns="jabber:client" id="c1" type="chat" from="bob@example.net/a" to="alice@example.net/other">` +
		`<body>hi</body>` + nickMsg("Bob") + `</message>`
	feed(t, c, carbon("received", "", "", inner))
	n := nextEvent[NickChanged](t, ch)
	want := NickChanged{JID: "bob@example.net", Nick: "Bob", Source: "message"}
	if n != want {
		t.Fatalf("got %+v, want %+v", n, want)
	}
}

func TestXEP0172_4_2_MessageNickGroupchatIgnored(t *testing.T) {
	t.Parallel()
	c, peer, d, ch, _ := roomClient(t)
	joinRoom(t, c, peer, d, ch)
	writeRaw(t, peer, roomMsg("bob", "g1", `<body>hi</body>`+nickMsg("Bob")))
	nextEvent[MessageReceived](t, ch)
	noEvent(t, ch)
}

func TestXEP0172_4_2_MessageNickIgnored(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		feed string
		room bool
	}{
		{
			name: "sent carbon",
			feed: carbon("sent", "", "", `<message xmlns="jabber:client" id="c1" type="chat" from="alice@example.net/other" to="bob@example.net/a">`+
				`<body>hi</body>`+nickMsg("Bob")+`</message>`),
		},
		{
			name: "MUC PM",
			feed: `<message xmlns="jabber:client" type="chat" id="pm1" from="` + testRoom + `/bob" to="alice@example.net/phone">` +
				`<body>hi</body>` + nickMsg("Bob") + `</message>`,
			room: true,
		},
		{
			name: "room bare JID",
			feed: `<message xmlns="jabber:client" id="r1" from="` + testRoom + `" to="alice@example.net/phone">` +
				`<body>hi</body>` + nickMsg("Bob") + `</message>`,
			room: true,
		},
		{
			name: "empty nick",
			feed: `<message xmlns="jabber:client" id="m1" type="chat" from="bob@example.net/a" to="alice@example.net/phone">` +
				`<body>hi</body>` + nickMsg("") + `</message>`,
		},
		{
			name: "white space nick",
			feed: `<message xmlns="jabber:client" id="m1" type="chat" from="bob@example.net/a" to="alice@example.net/phone">` +
				`<body>hi</body>` + nickMsg("   ") + `</message>`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			c, ch, _ := msgClient(t)
			if tc.room {
				joinedRoom(t, c)
			}
			feed(t, c, tc.feed)
			nextEvent[MessageReceived](t, ch)
			noEvent(t, ch)
		})
	}
}

func TestXEP0172_4_2_MessageNickArchiveIgnored(t *testing.T) {
	t.Parallel()
	m := newMAMTest(t, nil)
	setRec(t, m.c, mamRec{Top: "r0"})
	done := runCatchup(m.c, false)
	q := readMAM(t, m.d)
	inner := `<message xmlns="jabber:client" id="m1" type="chat" from="bob@example.net/a"><body>hi</body>` + nickMsg("Bob") + `</message>`
	answer(t, m.peer, q, []mamRes{{"r1", stamp(1), inner}}, true)
	e := nextEvent[MessageReceived](t, m.ch)
	if e.Source != SourceCatchUp {
		t.Fatalf("Source %v, want SourceCatchUp", e.Source)
	}
	nextEvent[CatchUpEnded](t, m.ch)
	waitDone(t, done)
}

func TestXEP0172_4_2_MessageNickDuplicate(t *testing.T) {
	t.Parallel()
	c, ch, _ := msgClient(t)
	raw := `<message xmlns="jabber:client" id="m1" type="chat" from="bob@example.net/a" to="alice@example.net/phone">` +
		`<body>hi</body>` + nickMsg("Bob") + `</message>`
	feed(t, c, raw)
	nextEvent[NickChanged](t, ch)
	nextEvent[MessageReceived](t, ch)
	feed(t, c, raw)
	noEvent(t, ch)
}

func TestXEP0172_4_2_MessageNickNotLogged(t *testing.T) {
	t.Parallel()
	c, ch, log := msgClient(t)
	feed(t, c, `<message xmlns="jabber:client" id="m1" type="chat" from="bob@example.net/a" to="alice@example.net/phone">`+
		`<body>hi</body>`+nickMsg("Bob")+`</message>`)
	nextEvent[NickChanged](t, ch)
	nextEvent[MessageReceived](t, ch)
	out := log.String()
	if !strings.Contains(out, "event=nick_changed") {
		t.Fatalf("no nick_changed line:\n%s", out)
	}
	if strings.Contains(out, "Bob") {
		t.Fatalf("log carries the nick text:\n%s", out)
	}
}
