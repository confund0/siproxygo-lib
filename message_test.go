// SPDX-License-Identifier: AGPL-3.0-only

package bisat

import (
	"context"
	"crypto/sha256"
	"encoding/xml"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/confund0/siproxygo-lib/internal/omemo"
	"github.com/confund0/siproxygo-lib/internal/xmpp"
)

func msgClient(t *testing.T) (*Client, <-chan Event, *lockedBuf) {
	t.Helper()
	log := &lockedBuf{}
	ch := make(chan Event, 16)
	cfg := testConfig()
	cfg.OnEvent = func(e Event) { ch <- e }
	cfg.Logger = slog.New(slog.NewTextHandler(log, &slog.HandlerOptions{Level: slog.LevelDebug}))
	c, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return c, ch, log
}

func carbon(kind, from, delay, inner string) string {
	f, d := "", ""
	if from != "" {
		f = ` from="` + from + `"`
	}
	if delay != "" {
		d = `<delay xmlns="urn:xmpp:delay" stamp="` + delay + `"/>`
	}
	return `<message xmlns="jabber:client"` + f + ` to="alice@example.net/phone" type="chat"><` + kind +
		` xmlns="urn:xmpp:carbons:2"><forwarded xmlns="urn:xmpp:forward:0">` + d + inner +
		`</forwarded></` + kind + `></message>`
}

func accountSID(c *Client) {
	s := new(xmpp.Session)
	c.mu.Lock()
	c.sess, c.pepSess, c.pepInfo = s, s, DiscoInfo{Features: []string{nsSID}}
	c.mu.Unlock()
}

func wantMsg(t *testing.T, e Event, want MessageReceived) {
	t.Helper()
	got, ok := e.(MessageReceived)
	if !ok || !got.Delay.Equal(want.Delay) {
		t.Fatalf("got %#v, want %+v", e, want)
	}
	got.Delay, want.Delay = time.Time{}, time.Time{}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v, want %+v", got, want)
	}
}

func TestXEP0280_11_SpoofedCarbonIgnored(t *testing.T) {
	t.Parallel()
	c, ch, log := msgClient(t)
	inner := `<message xmlns="jabber:client" id="c1" type="chat" from="bob@example.net/a" to="alice@example.net/other"><body>hi</body></message>`
	for _, from := range []string{"bob@example.net", "alice@example.net/other", "example.net"} {
		feed(t, c, carbon("received", from, "", inner))
		feed(t, c, carbon("sent", from, "", inner))
	}
	noEvent(t, ch)
	if n := strings.Count(log.String(), "event=carbon_dropped reason=from"); n != 6 {
		t.Fatalf("%d carbon_dropped lines with reason from, want 6:\n%s", n, log)
	}
}

func TestXEP0280_7_ReceivedCarbon(t *testing.T) {
	t.Parallel()
	c, ch, _ := msgClient(t)
	inner := `<message xmlns="jabber:client" id="c1" type="chat" from="bob@example.net/a" to="alice@example.net/other"><body>hi</body><origin-id xmlns="urn:xmpp:sid:0" id="o1"/></message>`
	feed(t, c, carbon("received", "", "2026-01-02T03:04:05Z", inner))
	wantMsg(t, waitEvent(t, ch), MessageReceived{ID: "c1", From: "bob@example.net/a", To: "alice@example.net/other", Type: "chat", Body: "hi",
		OriginID: "o1", Delay: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC), Source: SourceCarbon})

	feed(t, c, carbon("received", "alice@example.net", "", strings.ReplaceAll(inner, `"o1"`, `"o2"`)))
	wantMsg(t, waitEvent(t, ch), MessageReceived{ID: "c1", From: "bob@example.net/a", To: "alice@example.net/other", Type: "chat", Body: "hi", OriginID: "o2", Source: SourceCarbon})
}

func TestXEP0280_8_SentCarbon(t *testing.T) {
	t.Parallel()
	c, ch, _ := msgClient(t)

	inner := `<message xmlns="jabber:client" id="c1" type="chat" from="alice@example.net/other" to="bob@example.net"><body>hi</body><delay xmlns="urn:xmpp:delay" stamp="2026-01-01T00:00:00Z"/></message>`
	feed(t, c, carbon("sent", "", "2026-01-02T03:04:05Z", inner))
	wantMsg(t, waitEvent(t, ch), MessageReceived{ID: "c1", From: "alice@example.net/other", To: "bob@example.net", Type: "chat", Body: "hi",
		Sent: true, Delay: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), Source: SourceCarbon})
}

func TestXEP0203_5_HeldOnlyFromOwnServer(t *testing.T) {
	t.Parallel()
	for _, from := range []string{"example.net", "alice@example.net"} {
		t.Run(from, func(t *testing.T) {
			t.Parallel()
			c, ch, _ := msgClient(t)
			feed(t, c, `<message xmlns="jabber:client" id="m1" type="chat" from="bob@example.net/a">`+
				`<body>hi</body><delay xmlns="urn:xmpp:delay" stamp="2026-01-01T00:00:00Z" from="`+from+`"/></message>`)
			if e := waitEvent(t, ch).(MessageReceived); e.Source != SourceHeld {
				t.Fatalf("delay from %q: Source %v, want SourceHeld", from, e.Source)
			}
		})
	}
	live := []struct{ name, msg string }{
		{"other_bare", `<message xmlns="jabber:client" id="m1" type="chat" from="bob@example.net/a">` +
			`<body>hi</body><delay xmlns="urn:xmpp:delay" stamp="2026-01-01T00:00:00Z" from="bob@example.net"/></message>`},
		{"muc_domain", `<message xmlns="jabber:client" id="m1" type="chat" from="bob@example.net/a">` +
			`<body>hi</body><delay xmlns="urn:xmpp:delay" stamp="2026-01-01T00:00:00Z" from="conference.example.net"/></message>`},
		{"no_from", `<message xmlns="jabber:client" id="m1" type="chat" from="bob@example.net/a">` +
			`<body>hi</body><delay xmlns="urn:xmpp:delay" stamp="2026-01-01T00:00:00Z"/></message>`},
		{"no_delay", `<message xmlns="jabber:client" id="m1" type="chat" from="bob@example.net/a"><body>hi</body></message>`},
	}
	for _, tc := range live {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			c, ch, _ := msgClient(t)
			feed(t, c, tc.msg)
			if e := waitEvent(t, ch).(MessageReceived); e.Source != SourceLive {
				t.Fatalf("%s: Source %v, want SourceLive", tc.name, e.Source)
			}
		})
	}
}

func TestXEP0280_6_1_MUCPMCarbonIgnored(t *testing.T) {
	t.Parallel()
	c, ch, log := msgClient(t)
	inner := `<message xmlns="jabber:client" id="c1" type="chat" from="room@conference.example.net/bob" to="alice@example.net/other"><body>pm</body><x xmlns="http://jabber.org/protocol/muc#user"/></message>`
	feed(t, c, carbon("received", "", "", inner))
	noEvent(t, ch)
	if !strings.Contains(log.String(), "event=carbon_dropped reason=muc") {
		t.Fatalf("no carbon_dropped line with reason muc:\n%s", log)
	}
}

func TestXEP0280_8_SentCarbonForeignFromDropped(t *testing.T) {
	t.Parallel()
	c, ch, log := msgClient(t)
	inner := `<message xmlns="jabber:client" id="c1" type="chat" from="bob@example.net/a" to="alice@example.net/phone"><body>hi</body></message>`
	feed(t, c, carbon("sent", "", "", inner))
	noEvent(t, ch)
	if !strings.Contains(log.String(), "event=carbon_dropped reason=sent_from") {
		t.Fatalf("no carbon_dropped line with reason sent_from:\n%s", log)
	}
}

func TestCarbon_EmptyOrErrorDropped(t *testing.T) {
	t.Parallel()
	c, ch, log := msgClient(t)
	feed(t, c, `<message xmlns="jabber:client" type="chat"><received xmlns="urn:xmpp:carbons:2"/></message>`)
	feed(t, c, carbon("received", "", "", ""))
	feed(t, c, carbon("received", "", "", `<message xmlns="jabber:client" id="c1" type="error" from="bob@example.net/a"><body>hi</body><error type="cancel"><item-not-found xmlns="urn:ietf:params:xml:ns:xmpp-stanzas"/></error></message>`))
	noEvent(t, ch)
	out := log.String()
	if strings.Count(out, "event=carbon_dropped reason=empty") != 2 || !strings.Contains(out, "event=carbon_dropped reason=error") {
		t.Fatalf("want two carbon_dropped lines with reason empty and one with error:\n%s", out)
	}
}

func chatInitPeer(t *testing.T, account, server []string) (*Client, net.Conn, *xml.Decoder, *lockedBuf, <-chan struct{}) {
	t.Helper()
	log := &lockedBuf{}
	cfg := testConfig()
	cfg.Logger = slog.New(slog.NewTextHandler(log, &slog.HandlerOptions{Level: slog.LevelDebug}))
	c, peer, d := servedClient(t, cfg)
	c.mu.Lock()
	sess := c.sess
	c.mu.Unlock()
	done := make(chan struct{})
	go func() {
		defer close(done)
		c.chatInit(context.Background(), sess)
	}()
	q := readIQ(t, d, "disco#info")
	if q.To != "alice@example.net" {
		t.Fatalf("first disco#info to %q, want our bare JID", q.To)
	}
	replyIQ(t, peer, q, "result", ownDisco(account...))
	q = readIQ(t, d, "disco#info")
	if q.To != "example.net" {
		t.Fatalf("second disco#info to %q, want the server", q.To)
	}
	replyIQ(t, peer, q, "result", ownDisco(server...))
	return c, peer, d, log, done
}

func waitDone(t *testing.T, done <-chan struct{}) {
	t.Helper()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("chatInit did not end")
	}
}

func TestXEP0280_4_EnableWhenAdvertised(t *testing.T) {
	t.Parallel()
	c, peer, d, log, done := chatInitPeer(t, []string{nsSID}, []string{"urn:xmpp:carbons:2"})
	q := readIQ(t, d, `<enable xmlns="urn:xmpp:carbons:2"`)
	if q.Type != "set" {
		t.Fatalf("carbons enable type %q, want set", q.Type)
	}
	replyIQ(t, peer, q, "result", "")
	waitDone(t, done)
	if !c.accountHas(nsSID) {
		t.Fatal("account features not kept")
	}
	if !strings.Contains(log.String(), "event=carbons_enabled") {
		t.Fatalf("no carbons_enabled line:\n%s", log)
	}
}

func TestXEP0280_4_NoEnableWithoutFeature(t *testing.T) {
	t.Parallel()
	c, peer, d, log, done := chatInitPeer(t, nil, nil)
	waitDone(t, done)
	if c.accountHas(nsSID) {
		t.Fatal("accountHas(sid:0) true, the account did not announce it")
	}

	if err := peer.SetReadDeadline(time.Now().Add(200 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	var q peerIQ
	if err := d.Decode(&q); err == nil {
		t.Fatalf("client wrote %+v, want nothing", q)
	}
	if !strings.Contains(log.String(), "event=carbons_unsupported") {
		t.Fatalf("no carbons_unsupported line:\n%s", log)
	}
}

func TestXEP0297_7_1_UnprovokedForwardIgnored(t *testing.T) {
	t.Parallel()
	c, ch, _ := msgClient(t)
	var calls int
	c.onPEP("urn:test", func(pepEvent) { calls++ })
	feed(t, c, `<message xmlns="jabber:client" id="f1" type="chat" from="bob@example.net/a"><body>outer</body>`+
		`<forwarded xmlns="urn:xmpp:forward:0"><message xmlns="jabber:client" id="i1" type="chat" from="carol@example.net"><body>x</body>`+
		`<event xmlns="http://jabber.org/protocol/pubsub#event"><items node="urn:test"><item id="1"><n xmlns="urn:test"/></item></items></event>`+
		`<received xmlns="urn:xmpp:carbons:2"><forwarded xmlns="urn:xmpp:forward:0"><message xmlns="jabber:client" id="i2" from="carol@example.net/c"><body>y</body></message></forwarded></received>`+
		`</message></forwarded>`+
		`<forwarded xmlns="urn:xmpp:forward:0"><presence xmlns="jabber:client" from="carol@example.net/c"/></forwarded></message>`)
	wantMsg(t, waitEvent(t, ch), MessageReceived{ID: "f1", From: "bob@example.net/a", To: "alice@example.net/phone", Type: "chat", Body: "outer"})
	noEvent(t, ch)
	if calls != 0 {
		t.Fatalf("%d PEP handler calls for a forwarded event, want 0", calls)
	}
}

type sentOrigin struct {
	ID       string `xml:"id,attr"`
	OriginID []struct {
		ID string `xml:"id,attr"`
	} `xml:"urn:xmpp:sid:0 origin-id"`
}

func sendPlain(t *testing.T, c *Client, d *xml.Decoder, n int) ([]string, []sentOrigin) {
	t.Helper()
	ids := make(chan string, n)
	go func() {
		for range n {
			id, err := c.SendMessage(context.Background(), "bob@example.net/a", "hi", nil)
			if err != nil {
				t.Error(err)
				break
			}
			ids <- id
		}
		close(ids)
	}()
	var msgs []sentOrigin
	for range n {
		var m sentOrigin
		if err := d.Decode(&m); err != nil {
			t.Fatal(err)
		}
		msgs = append(msgs, m)
	}
	var got []string
	for id := range ids {
		got = append(got, id)
	}
	return got, msgs
}

func TestXEP0359_2_2_OriginIDIsMessageID(t *testing.T) {
	t.Parallel()
	c, _, d := servedClient(t, testConfig())
	ids, msgs := sendPlain(t, c, d, 1)
	if len(ids) != 1 || msgs[0].ID != ids[0] || len(msgs[0].OriginID) != 1 || msgs[0].OriginID[0].ID != ids[0] {
		t.Fatalf("sent %+v, SendMessage gave %v; want one origin-id with the message id", msgs[0], ids)
	}
}

func TestXEP0359_2_2_CallerID(t *testing.T) {
	t.Parallel()
	srv := newSMServer(t)
	c, ch := smClient(t, testConfig(), srv)
	srv.mu.Lock()
	srv.noAck = true
	srv.mu.Unlock()
	smConnect(t, c, srv)
	waitConnected(t, ch)
	const wantID = "caller-id-1"
	id, kids := sendChatKids(t, c, srv, "bob@example.net", "hi", &SendOptions{ID: wantID})
	if id != wantID {
		t.Fatalf("id %q, want %q", id, wantID)
	}
	var origin string
	for _, k := range kids {
		if k.name == (xml.Name{Space: nsSID, Local: "origin-id"}) {
			origin, _ = k.attrValue("id")
		}
	}
	if origin != wantID {
		t.Fatalf("origin-id %q, want %q", origin, wantID)
	}
	if ids := outboxIDs(t, c); len(ids) != 1 || ids[0] != wantID {
		t.Fatalf("outbox %v, want [%s]", ids, wantID)
	}
	srv.mu.Lock()
	srv.noAck = false
	srv.mu.Unlock()
	if _, err := c.SendMessage(context.Background(), "bob@example.net", "hi", nil); err != nil {
		t.Fatal(err)
	}
	eventOf(t, ch, func(e MessageAcked) bool { return e.ID == wantID })
}

func TestXEP0359_2_1_CallerIDBad(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name    string
		id      string
		replace string
	}{
		{name: "too long", id: strings.Repeat("a", 65)},
		{name: "space", id: "has space"},
		{name: "angle bracket", id: "a<b"},
		{name: "non-ascii", id: "café"},
		{name: "equals replace", id: "same-id", replace: "same-id"},
	} {
		o := &SendOptions{ID: tc.id, Replace: tc.replace}
		t.Run(tc.name+"/chat", func(t *testing.T) {
			t.Parallel()
			c, peer, _ := servedClient(t, testConfig())
			_, err := c.SendMessage(context.Background(), "bob@example.net", "hi", o)
			if !errors.Is(err, ErrInvalidArgument) {
				t.Fatalf("err %v, want ErrInvalidArgument", err)
			}
			wantNothingSent(t, peer)
		})
		t.Run(tc.name+"/groupchat", func(t *testing.T) {
			t.Parallel()
			c, peer, _ := servedClient(t, testConfig())
			joinedRoom(t, c)
			_, err := c.SendRoomMessage(context.Background(), testRoom, "hi", o)
			if !errors.Is(err, ErrInvalidArgument) {
				t.Fatalf("err %v, want ErrInvalidArgument", err)
			}
			wantNothingSent(t, peer)
		})
		t.Run(tc.name+"/encrypted", func(t *testing.T) {
			t.Parallel()
			c, peer, _ := servedClient(t, testConfig())
			_, err := c.SendEncrypted(context.Background(), "bob@example.net", "hi", o)
			if !errors.Is(err, ErrInvalidArgument) {
				t.Fatalf("err %v, want ErrInvalidArgument", err)
			}
			wantNothingSent(t, peer)
		})
	}
	t.Run("64 bytes passes", func(t *testing.T) {
		t.Parallel()
		c, _, d := servedClient(t, testConfig())
		id64 := strings.Repeat("a", 64)
		res := async(func() (string, error) {
			return c.SendMessage(context.Background(), "bob@example.net", "hi", &SendOptions{ID: id64})
		})
		m := readEl(t, d, "message")
		id, err := wait(t, res)
		if err != nil || id != id64 || m.ID != id64 {
			t.Fatalf("send: %v, id %q, sent %q, want %q", err, id, m.ID, id64)
		}
	})
}

func TestXEP0359_2_1_OriginIDUnique(t *testing.T) {
	t.Parallel()
	c, _, d := servedClient(t, testConfig())
	ids, msgs := sendPlain(t, c, d, 1000)
	seen := map[string]bool{}
	for i, m := range msgs {
		if len(m.OriginID) != 1 || m.OriginID[0].ID != m.ID || m.ID != ids[i] {
			t.Fatalf("message %d: %+v, SendMessage gave %q", i, m, ids[i])
		}

		if len(m.ID) < 22 || seen[m.ID] {
			t.Fatalf("message %d: id %q short or seen before", i, m.ID)
		}
		seen[m.ID] = true
	}
}

func TestXEP0359_6_StanzaIDNeedsSidFeature(t *testing.T) {
	t.Parallel()
	c, ch, _ := msgClient(t)
	msg := func(id string) string {
		return `<message xmlns="jabber:client" id="` + id + `" type="chat" from="bob@example.net/a"><body>hi</body>` +
			`<stanza-id xmlns="urn:xmpp:sid:0" by="evil@example.net" id="e-` + id + `"/>` +
			`<stanza-id xmlns="urn:xmpp:sid:0" by="alice@example.net" id="s-` + id + `"/></message>`
	}
	feed(t, c, msg("m1"))
	if e := waitEvent(t, ch).(MessageReceived); e.StanzaID != "" {
		t.Fatalf("StanzaID %q without urn:xmpp:sid:0 on the account, want none", e.StanzaID)
	}
	accountSID(c)
	feed(t, c, msg("m2"))
	if e := waitEvent(t, ch).(MessageReceived); e.StanzaID != "s-m2" {
		t.Fatalf("StanzaID %q, want s-m2 (by our account)", e.StanzaID)
	}
	feed(t, c, `<message xmlns="jabber:client" id="m3" type="chat" from="bob@example.net/a"><body>hi</body><stanza-id xmlns="urn:xmpp:sid:0" by="bob@example.net" id="b3"/></message>`)
	if e := waitEvent(t, ch).(MessageReceived); e.StanzaID != "" {
		t.Fatalf("StanzaID %q by another JID, want none", e.StanzaID)
	}
}

func plainMsg(from, id, oid, body string) string {
	o := ""
	if oid != "" {
		o = `<origin-id xmlns="urn:xmpp:sid:0" id="` + oid + `"/>`
	}
	return `<message xmlns="jabber:client" id="` + id + `" type="chat" from="` + from + `"><body>` + body + `</body>` + o + `</message>`
}

func TestDedup_StanzaID(t *testing.T) {
	t.Parallel()
	c, ch, log := msgClient(t)
	accountSID(c)
	sid := `<stanza-id xmlns="urn:xmpp:sid:0" by="alice@example.net" id="s1"/>`
	feed(t, c, `<message xmlns="jabber:client" id="m1" type="chat" from="bob@example.net/a"><body>hi</body>`+sid+`</message>`)
	waitEvent(t, ch)

	feed(t, c, `<message xmlns="jabber:client" id="m2" type="chat" from="carol@example.net/c"><body>ho</body>`+sid+`</message>`)
	noEvent(t, ch)
	if !strings.Contains(log.String(), "key=stanza-id") {
		t.Fatalf("no duplicate line with key stanza-id:\n%s", log)
	}
}

func TestDedup_OriginIDSameSender(t *testing.T) {
	t.Parallel()
	c, ch, log := msgClient(t)
	feed(t, c, plainMsg("bob@example.net/a", "m1", "o1", "hi"))
	waitEvent(t, ch)

	feed(t, c, plainMsg("bob@example.net/a", "m2", "o1", "hi"))
	noEvent(t, ch)

	feed(t, c, plainMsg("bob@example.net/a", "m3", "", "hi"))
	waitEvent(t, ch)
	feed(t, c, plainMsg("bob@example.net/a", "m3", "", "hi"))
	noEvent(t, ch)
	out := log.String()
	if !strings.Contains(out, "key=origin-id") || !strings.Contains(out, "key=id") {
		t.Fatalf("want duplicate lines with key origin-id and key id:\n%s", out)
	}
}

func wantBoth(t *testing.T, c *Client, ch <-chan Event, a, b string) {
	t.Helper()
	for _, raw := range []string{a, b} {
		feed(t, c, raw)
		if _, ok := waitEvent(t, ch).(MessageReceived); !ok {
			t.Fatalf("no MessageReceived for %s", raw)
		}
	}
}

func TestDedup_SameIDOtherStanzaIDKept(t *testing.T) {
	t.Parallel()
	c, ch, _ := msgClient(t)
	accountSID(c)

	msg := func(sid string) string {
		return `<message xmlns="jabber:client" id="m1" type="chat" from="bob@example.net/a"><body>hi</body>` +
			`<stanza-id xmlns="urn:xmpp:sid:0" by="alice@example.net" id="` + sid + `"/></message>`
	}
	wantBoth(t, c, ch, msg("s1"), msg("s2"))
}

func TestDedup_OtherResourceKept(t *testing.T) {
	t.Parallel()
	c, ch, _ := msgClient(t)
	wantBoth(t, c, ch, plainMsg("bob@example.net/a", "m1", "", "hi"), plainMsg("bob@example.net/b", "m1", "", "hi"))
}

func TestDedup_SameIDOtherBodyKept(t *testing.T) {
	t.Parallel()
	c, ch, _ := msgClient(t)

	wantBoth(t, c, ch, plainMsg("bob@example.net/a", "m1", "o1", "hi"), plainMsg("bob@example.net/a", "m1", "o1", "ho"))
}

func TestDedup_BodylessNoKey(t *testing.T) {
	t.Parallel()
	c, ch, log := msgClient(t)
	state := `<message xmlns="jabber:client" id="m1" type="chat" from="bob@example.net/a"><active xmlns="http://jabber.org/protocol/chatstates"/></message>`
	feed(t, c, state)
	feed(t, c, state)
	feed(t, c, plainMsg("bob@example.net/a", "m1", "", "hi"))

	waitEvent(t, ch)
	waitEvent(t, ch)
	if _, ok := waitEvent(t, ch).(MessageReceived); !ok {
		t.Fatal("no MessageReceived after two chat states with its id")
	}
	if strings.Contains(log.String(), "message_duplicate") {
		t.Fatalf("duplicate line for a message with no body:\n%s", log)
	}
}

func TestXEP0280_4_EnableAfterResume(t *testing.T) {
	t.Parallel()
	srv := newSMServer(t)
	enables := 0
	srv.iq = func(inner string) (string, string) {
		switch {
		case strings.Contains(inner, "urn:xmpp:carbons:2"):
			enables++
			if enables == 1 {
				return "-", ""
			}
			return "result", ""
		case strings.Contains(inner, "disco#info"):
			return "result", ownDisco("urn:xmpp:carbons:2")
		}
		return "", ""
	}
	log := &lockedBuf{}
	cfg := testConfig()
	cfg.Logger = slog.New(slog.NewTextHandler(log, &slog.HandlerOptions{Level: slog.LevelDebug}))
	c, ch := smClient(t, cfg, srv)
	if err := c.Connect(context.Background()); err != nil {
		t.Fatal(err)
	}
	waitConnected(t, ch)
	for end := time.Now().Add(5 * time.Second); ; time.Sleep(time.Millisecond) {
		srv.mu.Lock()
		n := enables
		srv.mu.Unlock()
		if n == 1 {
			break
		}
		if time.Now().After(end) {
			t.Fatal("no carbons enable within 5s")
		}
	}
	srv.drop()
	if sc := waitConnected(t, ch); !sc[len(sc)-1].(StateChanged).Resumed {
		t.Fatalf("got %+v, want a resume", sc)
	}
	for end := time.Now().Add(5 * time.Second); !strings.Contains(log.String(), "event=carbons_enabled"); time.Sleep(time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("carbons not enabled after the resume:\n%s", log)
		}
	}
	if !c.accountHas("urn:xmpp:carbons:2") {
		t.Fatal("account info not on the resumed session")
	}
}

func TestDedup_OtherSenderKept(t *testing.T) {
	t.Parallel()
	c, ch, _ := msgClient(t)
	feed(t, c, plainMsg("bob@example.net/a", "m1", "o1", "hi"))
	waitEvent(t, ch)
	feed(t, c, plainMsg("carol@example.net/a", "m1", "o1", "hi"))
	if e := waitEvent(t, ch).(MessageReceived); e.From != "carol@example.net/a" {
		t.Fatalf("got %+v, want the message of carol", e)
	}
}

func TestDedup_OwnSentID(t *testing.T) {
	t.Parallel()
	log := &lockedBuf{}
	ch := make(chan Event, 16)
	cfg := testConfig()
	cfg.OnEvent = func(e Event) { ch <- e }
	cfg.Logger = slog.New(slog.NewTextHandler(log, &slog.HandlerOptions{Level: slog.LevelDebug}))
	c, _, d := servedClient(t, cfg)
	ids, _ := sendPlain(t, c, d, 1)

	inner := `<message xmlns="jabber:client" id="` + ids[0] + `" type="chat" from="alice@example.net/phone" to="bob@example.net/a"><body>hi</body><origin-id xmlns="urn:xmpp:sid:0" id="` + ids[0] + `"/></message>`
	feed(t, c, carbon("sent", "", "", inner))
	for {
		select {
		case e := <-ch:
			if m, ok := e.(MessageReceived); ok {
				t.Fatalf("got %+v, want no event for our own message", m)
			}
			continue
		case <-time.After(50 * time.Millisecond):
		}
		break
	}
	if !strings.Contains(log.String(), "event=message_duplicate id="+ids[0]+" key=origin-id source=carbon") {
		t.Fatalf("no duplicate line for our id:\n%s", log)
	}
}

func TestDedup_EvictsOldest(t *testing.T) {
	t.Parallel()
	s := newSeenSet(2)
	k := func(id string) seenKey { return seenKey{"id", sha256.Sum256([]byte(id))} }
	for _, id := range []string{"a", "b", "c"} {
		if _, dup := s.check([]seenKey{k(id)}); dup {
			t.Fatalf("%s seen on first check", id)
		}
	}
	if _, dup := s.check([]seenKey{k("a")}); dup {
		t.Fatal("a still seen, want it evicted")
	}

	if kind, dup := s.check([]seenKey{k("c")}); !dup || kind != "id" {
		t.Fatalf("c: dup %v kind %q, want seen with kind id", dup, kind)
	}
	if _, dup := s.check([]seenKey{k("b")}); dup {
		t.Fatal("b still seen, want it evicted")
	}
}

func TestDedup_WarnLine(t *testing.T) {
	t.Parallel()
	var buf lockedBuf
	ch := make(chan Event, 16)
	cfg := testConfig()
	cfg.OnEvent = func(e Event) { ch <- e }

	cfg.Logger = slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelWarn}))
	c, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	feed(t, c, plainMsg("bob@example.net/a", "m1", "o1", "secret-body"))
	waitEvent(t, ch)
	feed(t, c, plainMsg("bob@example.net/a", "m1", "o1", "secret-body"))
	noEvent(t, ch)
	want := ` level=WARN msg="duplicate message dropped" event=message_duplicate id=m1 key=origin-id source=live` + "\n"
	if out := buf.String(); strings.Count(out, "\n") != 1 || !strings.HasSuffix(out, want) {
		t.Fatalf("log %q, want one line that ends with %q", out, want)
	}
}

func TestXEP0280_8_OwnCarbonsSent(t *testing.T) {
	t.Parallel()
	c, ch, _ := msgClient(t)
	own := `<message xmlns="jabber:client" id="c1" type="chat" from="alice@example.net/alice2" to="bob@example.net"><body>hi</body></message>`
	feed(t, c, carbon("sent", "", "", own))
	wantMsg(t, waitEvent(t, ch), MessageReceived{ID: "c1", From: "alice@example.net/alice2", To: "bob@example.net", Type: "chat", Body: "hi", Sent: true, Source: SourceCarbon})

	feed(t, c, carbon("sent", "", "", `<message xmlns="jabber:client" id="c2" type="chat" from="alice@example.net/alice2" to="bob@example.net"><composing xmlns="http://jabber.org/protocol/chatstates"/></message>`))
	if s, ok := waitEvent(t, ch).(ChatStateChanged); !ok || s.State != ChatComposing || !s.Sent || s.To != "bob@example.net" {
		t.Fatalf("got %#v, want ChatStateChanged{State: composing, Sent: true, To: bob@example.net}", s)
	}
	noEvent(t, ch)

	feed(t, c, carbon("received", "", "", `<message xmlns="jabber:client" id="c3" type="chat" from="alice@example.net/alice2" to="alice@example.net/other"><body>note</body></message>`))
	wantMsg(t, waitEvent(t, ch), MessageReceived{ID: "c3", From: "alice@example.net/alice2", To: "alice@example.net/other", Type: "chat", Body: "note", Sent: true, Source: SourceCarbon})
}

func TestXEP0461_4_1_RefID(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		m    MessageReceived
		want string
	}{
		{"groupchat uses StanzaID", MessageReceived{Type: "groupchat", ID: "i1", OriginID: "o1", StanzaID: "s1"}, "s1"},
		{"1:1 uses OriginID", MessageReceived{Type: "chat", ID: "i1", OriginID: "o1"}, "o1"},
		{"1:1 falls back to ID", MessageReceived{Type: "chat", ID: "i1"}, "i1"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.m.RefID(); got != tc.want {
				t.Fatalf("RefID() = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestXEP0461_3_1_StripFallback(t *testing.T) {
	t.Parallel()
	c, ch, _ := msgClient(t)
	quote := "&gt; quote\n"
	n := len([]rune("> quote\n"))
	inner := `<message xmlns="jabber:client" id="r1" type="chat" from="bob@example.net/a" to="alice@example.net/phone">` +
		`<body>` + quote + `text</body><reply xmlns="urn:xmpp:reply:0" to="alice@example.net" id="m1"/>` +
		`<fallback xmlns="urn:xmpp:fallback:0" for="urn:xmpp:reply:0"><body start="0" end="` + fmt.Sprint(n) + `"/></fallback></message>`
	feed(t, c, inner)
	wantMsg(t, waitEvent(t, ch), MessageReceived{ID: "r1", From: "bob@example.net/a", To: "alice@example.net/phone", Type: "chat",
		Body: "text", ReplyTo: "alice@example.net", ReplyID: "m1", ReplyFallback: "> quote\n"})

	feed(t, c, `<message xmlns="jabber:client" id="r2" type="chat" from="bob@example.net/a" to="alice@example.net/phone">`+
		`<body>`+quote+`</body><reply xmlns="urn:xmpp:reply:0" to="alice@example.net" id="m1"/>`+
		`<fallback xmlns="urn:xmpp:fallback:0" for="urn:xmpp:reply:0"/></message>`)
	wantMsg(t, waitEvent(t, ch), MessageReceived{ID: "r2", From: "bob@example.net/a", To: "alice@example.net/phone", Type: "chat",
		ReplyTo: "alice@example.net", ReplyID: "m1", ReplyFallback: "> quote\n"})

	feed(t, c, carbon("sent", "", "", `<message xmlns="jabber:client" id="r3" type="chat" from="alice@example.net/other" to="bob@example.net">`+
		`<body>`+quote+`text</body><reply xmlns="urn:xmpp:reply:0" to="bob@example.net" id="m2"/>`+
		`<fallback xmlns="urn:xmpp:fallback:0" for="urn:xmpp:reply:0"><body start="0" end="`+fmt.Sprint(n)+`"/></fallback></message>`))
	wantMsg(t, waitEvent(t, ch), MessageReceived{ID: "r3", From: "alice@example.net/other", To: "bob@example.net", Type: "chat", Sent: true,
		Source: SourceCarbon, Body: "text", ReplyTo: "bob@example.net", ReplyID: "m2", ReplyFallback: "> quote\n"})

	r := newRecvTest(t, VersionOMEMO2, nil)
	feed(t, r.c, r.stanza(t, "r4", []byte(`<body xmlns="jabber:client">`+quote+`text</body>`+
		`<reply xmlns="urn:xmpp:reply:0" to="alice@example.net" id="m3"/>`+
		`<fallback xmlns="urn:xmpp:fallback:0" for="urn:xmpp:reply:0"><body start="0" end="`+fmt.Sprint(n)+`"/></fallback>`)))
	want := MessageReceived{ID: "r4", From: omemoBob + "/x", To: r.c.jid.String(), Type: "chat", Body: "text",
		Device: r.bob.own.DeviceID, Version: VersionOMEMO2, Trust: TrustUndecided, Fingerprint: fingerprint(t, r.bob), ReplyTo: "alice@example.net", ReplyID: "m3", ReplyFallback: "> quote\n"}
	if e := nextMsg(t, r.ch); !reflect.DeepEqual(e, want) {
		t.Fatalf("omemo:2: got %+v, want %+v", e, want)
	}

	r2 := newRecvTest(t, VersionAxolotl, nil)
	raw := r2.stanza(t, "r5", []byte(`<body xmlns="jabber:client">`+quote+`text</body>`))
	raw = strings.Replace(raw, "</message>", `<reply xmlns="urn:xmpp:reply:0" to="alice@example.net" id="m4"/>`+
		`<fallback xmlns="urn:xmpp:fallback:0" for="urn:xmpp:reply:0"><body start="0" end="`+fmt.Sprint(n)+`"/></fallback></message>`, 1)
	feed(t, r2.c, raw)
	want2 := MessageReceived{ID: "r5", From: omemoBob + "/x", To: r2.c.jid.String(), Type: "chat", Body: "text",
		Device: r2.bob.own.DeviceID, Version: VersionAxolotl, Trust: TrustUndecided, Fingerprint: fingerprint(t, r2.bob), ReplyTo: "alice@example.net", ReplyID: "m4", ReplyFallback: "> quote\n"}
	if e := nextMsg(t, r2.ch); !reflect.DeepEqual(e, want2) {
		t.Fatalf("0.3: got %+v, want %+v", e, want2)
	}
}

func TestXEP0308_4_CorrectionIn(t *testing.T) {
	t.Parallel()
	c, ch, _ := msgClient(t)

	feed(t, c, `<message xmlns="jabber:client" id="c2" type="chat" from="bob@example.net/a" to="alice@example.net/phone">`+
		`<body>fixed</body><replace xmlns="urn:xmpp:message-correct:0" id="c1"/></message>`)
	wantMsg(t, waitEvent(t, ch), MessageReceived{ID: "c2", From: "bob@example.net/a", To: "alice@example.net/phone", Type: "chat", Body: "fixed", Replace: "c1"})

	inner := `<message xmlns="jabber:client" id="c4" type="chat" from="alice@example.net/other" to="bob@example.net">` +
		`<body>fixed2</body><replace xmlns="urn:xmpp:message-correct:0" id="c3"/></message>`
	feed(t, c, carbon("sent", "", "", inner))
	wantMsg(t, waitEvent(t, ch), MessageReceived{ID: "c4", From: "alice@example.net/other", To: "bob@example.net", Type: "chat", Body: "fixed2", Sent: true, Source: SourceCarbon, Replace: "c3"})

	var m msgXML
	if err := xml.Unmarshal([]byte(`<message xmlns="jabber:client" id="c6" type="chat" from="bob@example.net/a" to="alice@example.net/phone">`+
		`<body>fixed3</body><replace xmlns="urn:xmpp:message-correct:0" id="c5"/></message>`), &m); err != nil {
		t.Fatal(err)
	}
	c.receiveChat(c.jid, &m, "mam", time.Time{}, "arch1", nil)
	wantMsg(t, waitEvent(t, ch), MessageReceived{ID: "c6", From: "bob@example.net/a", To: "alice@example.net/phone", Type: "chat", Body: "fixed3", StanzaID: "arch1", Source: SourceCatchUp, Replace: "c5"})

	r3 := newRecvTest(t, VersionAxolotl, nil)
	raw := r3.stanza(t, "e1", []byte(`<body xmlns="jabber:client">fixed4</body>`))
	raw = strings.Replace(raw, "</message>", `<replace xmlns="urn:xmpp:message-correct:0" id="e0"/></message>`, 1)
	feed(t, r3.c, raw)
	want := MessageReceived{ID: "e1", From: omemoBob + "/x", To: r3.c.jid.String(), Type: "chat", Body: "fixed4",
		Device: r3.bob.own.DeviceID, Version: VersionAxolotl, Trust: TrustUndecided, Fingerprint: fingerprint(t, r3.bob), Replace: "e0"}
	if e := nextMsg(t, r3.ch); !reflect.DeepEqual(e, want) {
		t.Fatalf("0.3 outer: got %+v, want %+v", e, want)
	}

	r4 := newRecvTest(t, VersionOMEMO2, nil)
	feed(t, r4.c, r4.stanza(t, "e2", []byte(`<body xmlns="jabber:client">fixed5</body><replace xmlns="urn:xmpp:message-correct:0" id="e1"/>`)))
	want = MessageReceived{ID: "e2", From: omemoBob + "/x", To: r4.c.jid.String(), Type: "chat", Body: "fixed5",
		Device: r4.bob.own.DeviceID, Version: VersionOMEMO2, Trust: TrustUndecided, Fingerprint: fingerprint(t, r4.bob), Replace: "e1"}
	if e := nextMsg(t, r4.ch); !reflect.DeepEqual(e, want) {
		t.Fatalf("omemo:2 inner: got %+v, want %+v", e, want)
	}

	raw2 := r4.stanza(t, "e3", []byte(`<body xmlns="jabber:client">fixed6</body>`))
	raw2 = strings.Replace(raw2, "</message>", `<replace xmlns="urn:xmpp:message-correct:0" id="spoof"/></message>`, 1)
	feed(t, r4.c, raw2)
	want = MessageReceived{ID: "e3", From: omemoBob + "/x", To: r4.c.jid.String(), Type: "chat", Body: "fixed6",
		Device: r4.bob.own.DeviceID, Version: VersionOMEMO2, Trust: TrustUndecided, Fingerprint: fingerprint(t, r4.bob)}
	if e := nextMsg(t, r4.ch); !reflect.DeepEqual(e, want) {
		t.Fatalf("omemo:2 outer ignored: got %+v, want %+v", e, want)
	}
}

func TestXEP0424_3_ReasonIn(t *testing.T) {
	t.Parallel()
	c, ch, _ := msgClient(t)
	feed(t, c, `<message xmlns="jabber:client" id="r1" type="chat" from="bob@example.net/a" to="alice@example.net/phone">`+
		`<retract xmlns="urn:xmpp:message-retract:1" id="t1"><reason>oops</reason></retract></message>`)
	got := nextEvent[MessageRetracted](t, ch)
	if got.Target != "t1" || got.Reason != "oops" {
		t.Fatalf("got target %q reason %q, want t1/oops", got.Target, got.Reason)
	}
	feed(t, c, `<message xmlns="jabber:client" id="r2" type="chat" from="bob@example.net/a" to="alice@example.net/phone">`+
		`<retract xmlns="urn:xmpp:message-retract:1" id="t2"/></message>`)
	got = nextEvent[MessageRetracted](t, ch)
	if got.Target != "t2" || got.Reason != "" {
		t.Fatalf("got target %q reason %q, want t2/empty", got.Target, got.Reason)
	}
}

func TestXEP0424_5_NoMessageForRetraction(t *testing.T) {
	t.Parallel()
	retract := func(body string) string {
		b := ""
		if body != "" {
			b = `<body>` + body + `</body>`
		}
		return `<retract xmlns="urn:xmpp:message-retract:1" id="t1"/>` + b
	}
	for _, tc := range []struct {
		name  string
		inner string
	}{
		{"marked", retract("This person attempted to retract a previous message, but your client does not support it.") +
			`<fallback xmlns="urn:xmpp:fallback:0" for="urn:xmpp:message-retract:1"/>`},
		{"unmarked", retract("a legacy fallback body")},
		{"no_body", retract("")},
	} {
		c, ch, _ := msgClient(t)

		feed(t, c, `<message xmlns="jabber:client" id="r1" type="chat" from="bob@example.net/a" to="alice@example.net/phone">`+tc.inner+`</message>`)
		if got := nextEvent[MessageRetracted](t, ch); got.Target != "t1" || got.Sent {
			t.Fatalf("%s live: got %+v, want target t1, not sent", tc.name, got)
		}
		noEvent(t, ch)

		inner := `<message xmlns="jabber:client" id="r2" type="chat" from="alice@example.net/other" to="bob@example.net">` + tc.inner + `</message>`
		feed(t, c, carbon("sent", "", "", inner))
		if got := nextEvent[MessageRetracted](t, ch); got.Target != "t1" || !got.Sent {
			t.Fatalf("%s carbon sent: got %+v, want target t1, sent", tc.name, got)
		}
		noEvent(t, ch)

		var m msgXML
		if err := xml.Unmarshal([]byte(`<message xmlns="jabber:client" id="r3" type="chat" from="bob@example.net/a" to="alice@example.net/phone">`+tc.inner+`</message>`), &m); err != nil {
			t.Fatal(err)
		}
		c.receiveChat(c.jid, &m, "mam", time.Time{}, "arch1", nil)
		if got := nextEvent[MessageRetracted](t, ch); got.Target != "t1" || got.StanzaID != "arch1" {
			t.Fatalf("%s mam: got %+v, want target t1, stanza-id arch1", tc.name, got)
		}
		noEvent(t, ch)
	}

	c2, ch2, _ := msgClient(t)
	live := `<message xmlns="jabber:client" id="d1" type="chat" from="bob@example.net/a" to="alice@example.net/phone">` +
		`<retract xmlns="urn:xmpp:message-retract:1" id="t9"/></message>`
	feed(t, c2, live)
	if got := nextEvent[MessageRetracted](t, ch2); got.Target != "t9" {
		t.Fatalf("dedup live: got %+v, want target t9", got)
	}
	var md msgXML
	if err := xml.Unmarshal([]byte(live), &md); err != nil {
		t.Fatal(err)
	}
	c2.receiveChat(c2.jid, &md, "mam", time.Time{}, "arch9", nil)
	noEvent(t, ch2)

	c3, _, _ := msgClient(t)
	c3.mu.Lock()
	c3.contacts["bob@example.net"] = "both"
	c3.mu.Unlock()
	out := feedOut(t, c3, `<message xmlns="jabber:client" id="a1" type="chat" from="bob@example.net/a" to="alice@example.net/phone">`+
		`<retract xmlns="urn:xmpp:message-retract:1" id="t1"/><request xmlns="urn:xmpp:receipts"/></message>`)
	var ack recvAckXML
	if err := xml.Unmarshal([]byte(out), &ack); err != nil {
		t.Fatal(err)
	}
	if ack.Received == nil || ack.Received.ID != "a1" {
		t.Fatalf("contact: got %+v, want an ack for a1", ack)
	}
	c4, _, _ := msgClient(t)
	out = feedOut(t, c4, `<message xmlns="jabber:client" id="a2" type="chat" from="carol@example.net/a" to="alice@example.net/phone">`+
		`<retract xmlns="urn:xmpp:message-retract:1" id="t1"/><request xmlns="urn:xmpp:receipts"/></message>`)
	if out != "" {
		t.Fatalf("stranger: got %q, want no ack", out)
	}

	r3 := newRecvTest(t, VersionAxolotl, nil)
	raw := r3.stanza(t, "e1", []byte(`<body xmlns="jabber:client">ignored</body>`))
	raw = strings.Replace(raw, "</message>", `<retract xmlns="urn:xmpp:message-retract:1" id="t1"/></message>`, 1)
	feed(t, r3.c, raw)
	if got := nextEvent[MessageRetracted](t, r3.ch); got.Target != "t1" {
		t.Fatalf("0.3 outer retract: got %+v, want target t1", got)
	}
	noEvent(t, r3.ch)

	c5, ch5, log5 := msgClient(t)
	feed(t, c5, `<message xmlns="jabber:client" id="m1" type="chat" from="bob@example.net/a" to="alice@example.net/phone">`+
		`<retract xmlns="urn:xmpp:message-retract:1" id="t1"/><retract xmlns="urn:xmpp:message-retract:1" id="t2"/></message>`)
	noEvent(t, ch5)
	if !strings.Contains(log5.String(), "event=message_dropped reason=retract_count") {
		t.Fatalf("no retract_count drop line:\n%s", log5)
	}
	feed(t, c5, `<message xmlns="jabber:client" id="m2" type="chat" from="bob@example.net/a" to="alice@example.net/phone">`+
		`<retract xmlns="urn:xmpp:message-retract:1"/></message>`)
	noEvent(t, ch5)
	if !strings.Contains(log5.String(), "event=message_dropped reason=retract_no_id") {
		t.Fatalf("no retract_no_id drop line:\n%s", log5)
	}

	for _, tc := range []struct{ name, inner string }{
		{"no_body", retract("")},
		{"unmarked", retract("a legacy fallback body")},
		{"marked", retract("This person attempted to retract a previous message, but your client does not support it.") +
			`<fallback xmlns="urn:xmpp:fallback:0" for="urn:xmpp:message-retract:1"/>`},
	} {
		r := newRecvTest(t, VersionOMEMO2, nil)
		feed(t, r.c, r.stanza(t, "o1", []byte(tc.inner)))
		got := retractEvent(t, r.ch)
		want := MessageRetracted{ID: "o1", From: omemoBob + "/x", To: r.c.jid.String(), Type: "chat", Target: "t1",
			Device: r.bob.own.DeviceID, Version: VersionOMEMO2, Trust: TrustUndecided}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("%s omemo:2 inner: got %+v, want %+v", tc.name, got, want)
		}
		noMsg(t, r.ch)
	}

	r6 := newRecvTest(t, VersionOMEMO2, nil)
	feed(t, r6.c, r6.stanza(t, "o2", []byte(`<retract xmlns="urn:xmpp:message-retract:1" id="t1"/>`+
		`<retract xmlns="urn:xmpp:message-retract:1" id="t2"/>`)))
	noRetract(t, r6.ch)
	feed(t, r6.c, r6.stanza(t, "o3", []byte(`<retract xmlns="urn:xmpp:message-retract:1"/>`)))
	noRetract(t, r6.ch)
}

func TestXEP0424_OuterIgnoredOmemo2(t *testing.T) {
	t.Parallel()
	r := newRecvTest(t, VersionOMEMO2, nil)
	raw := r.stanza(t, "o1", []byte(omemoTestBody))
	raw = strings.Replace(raw, "</message>", `<retract xmlns="urn:xmpp:message-retract:1" id="t1"/></message>`, 1)
	feed(t, r.c, raw)
	e := waitEvent(t, r.ch)
	if _, ok := e.(MessageRetracted); ok {
		t.Fatalf("got %#v, want no MessageRetracted (outer ignored for omemo:2)", e)
	}
	if m, ok := e.(MessageReceived); !ok || m.ID != "o1" || m.Body != "hello" {
		t.Fatalf("got %+v, want MessageReceived body hello", e)
	}
}

func TestXEP0424_BothVersionsOuter(t *testing.T) {
	t.Parallel()
	r := newRecvTest(t, VersionAxolotl, nil)
	twin, _ := r.n.add(t, r.c.omemo.bare, nil, r.c.omemo.own.DeviceID+1)
	meet(t, r.bob, VersionOMEMO2, twin)
	raw := r.stanza(t, "o1", []byte(omemoTestBody))
	raw = strings.Replace(raw, "</message>", `<retract xmlns="urn:xmpp:message-retract:1" id="t1"/></message>`, 1)
	feed(t, r.c, raw)
	got := retractEvent(t, r.ch)
	if got.Target != "t1" {
		t.Fatalf("got %+v, want target t1 (outer kept, both versions present)", got)
	}
	noRetract(t, r.ch)
}

func TestXEP0424_5_RetractNotCorrection(t *testing.T) {
	t.Parallel()
	c, ch, _ := msgClient(t)
	feed(t, c, `<message xmlns="jabber:client" id="r1" type="chat" from="bob@example.net/a" to="alice@example.net/phone">`+
		`<retract xmlns="urn:xmpp:message-retract:1" id="t1"/><replace xmlns="urn:xmpp:message-correct:0" id="t0"/></message>`)
	if got := nextEvent[MessageRetracted](t, ch); got.Target != "t1" {
		t.Fatalf("got %+v, want target t1", got)
	}
	noEvent(t, ch)
}

func TestXEP0424_5_1_NoAgeLimit(t *testing.T) {
	t.Parallel()
	c, ch, _ := msgClient(t)
	var m msgXML
	raw := `<message xmlns="jabber:client" id="r1" type="chat" from="bob@example.net/a" to="alice@example.net/phone">` +
		`<retract xmlns="urn:xmpp:message-retract:1" id="t1"/><delay xmlns="urn:xmpp:delay" stamp="2000-01-01T00:00:00Z"/></message>`
	if err := xml.Unmarshal([]byte(raw), &m); err != nil {
		t.Fatal(err)
	}
	c.receiveChat(c.jid, &m, "mam", time.Time{}, "arch1", nil)
	got := nextEvent[MessageRetracted](t, ch)
	if got.Target != "t1" || got.Delay.Year() != 2000 {
		t.Fatalf("got %+v, want target t1, delay in 2000", got)
	}
}

func TestXEP0444_2_1_Feature(t *testing.T) {
	t.Parallel()
	c, _ := handlerClient(t)
	if !ownFeature(t, c, nsReactions) {
		t.Fatalf("features, want %s", nsReactions)
	}
}

func TestXEP0444_4_DuplicateIn(t *testing.T) {
	t.Parallel()
	c, ch, _ := msgClient(t)
	feed(t, c, `<message xmlns="jabber:client" id="r1" type="chat" from="bob@example.net/a" to="alice@example.net/phone">`+
		`<reactions xmlns="urn:xmpp:reactions:0" id="t1"><reaction>👍</reaction><reaction>😀</reaction><reaction>👍</reaction></reactions></message>`)
	got := nextEvent[ReactionsReceived](t, ch)
	if got.Target != "t1" || !reflect.DeepEqual(got.Reactions, []string{"👍", "😀"}) {
		t.Fatalf("got %+v, want target t1, reactions [👍 😀]", got)
	}
	noEvent(t, ch)

	c2, ch2, log2 := msgClient(t)
	feed(t, c2, `<message xmlns="jabber:client" id="r2" type="chat" from="bob@example.net/a" to="alice@example.net/phone">`+
		`<reactions xmlns="urn:xmpp:reactions:0" id="t1"><reaction>👍</reaction></reactions>`+
		`<reactions xmlns="urn:xmpp:reactions:0" id="t2"><reaction>😀</reaction></reactions><body>hi</body></message>`)
	if m := nextEvent[MessageReceived](t, ch2); m.Body != "hi" {
		t.Fatalf("got %+v, want body hi", m)
	}
	noEvent(t, ch2)
	if !strings.Contains(log2.String(), "event=reactions_dropped") || !strings.Contains(log2.String(), "reason=reactions_count") {
		t.Fatalf("no reactions_dropped reactions_count line:\n%s", log2)
	}

	c3, ch3, log3 := msgClient(t)
	feed(t, c3, `<message xmlns="jabber:client" id="r3" type="chat" from="bob@example.net/a" to="alice@example.net/phone">`+
		`<reactions xmlns="urn:xmpp:reactions:0"><reaction>👍</reaction></reactions><body>hi</body></message>`)
	if m := nextEvent[MessageReceived](t, ch3); m.Body != "hi" {
		t.Fatalf("got %+v, want body hi", m)
	}
	noEvent(t, ch3)
	if !strings.Contains(log3.String(), "event=reactions_dropped") || !strings.Contains(log3.String(), "reason=reactions_no_id") {
		t.Fatalf("no reactions_dropped reactions_no_id line:\n%s", log3)
	}
}

func TestXEP0444_ReactionsIn(t *testing.T) {
	t.Parallel()
	react := func(body string) string {
		b := ""
		if body != "" {
			b = `<body>` + body + `</body>`
		}
		return `<reactions xmlns="urn:xmpp:reactions:0" id="t1"><reaction>👍</reaction></reactions>` + b
	}
	mamDelay := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	for _, tc := range []struct {
		name  string
		inner string
		msg   bool
		body  string
	}{
		{"no_body", react(""), false, ""},
		{"marked", react("legacy fallback body") + `<fallback xmlns="urn:xmpp:fallback:0" for="urn:xmpp:reactions:0"/>`, false, ""},
		{"unmarked", react("legacy text"), true, "legacy text"},
	} {
		c, ch, _ := msgClient(t)

		feed(t, c, `<message xmlns="jabber:client" id="r1" type="chat" from="bob@example.net/a" to="alice@example.net/phone">`+tc.inner+`</message>`)
		got := nextEvent[ReactionsReceived](t, ch)
		if got.Target != "t1" || got.Sent || !reflect.DeepEqual(got.Reactions, []string{"👍"}) {
			t.Fatalf("%s live: got %+v, want target t1, not sent, reactions [👍]", tc.name, got)
		}
		if tc.msg {
			if m := nextEvent[MessageReceived](t, ch); m.ID != "r1" || m.Body != tc.body {
				t.Fatalf("%s live: message %+v, want body %q", tc.name, m, tc.body)
			}
		}
		noEvent(t, ch)

		inner := `<message xmlns="jabber:client" id="r2" type="chat" from="alice@example.net/other" to="bob@example.net">` + tc.inner + `</message>`
		feed(t, c, carbon("sent", "", "", inner))
		got = nextEvent[ReactionsReceived](t, ch)
		if got.Target != "t1" || !got.Sent {
			t.Fatalf("%s carbon sent: got %+v, want target t1, sent", tc.name, got)
		}
		if k := eventKey(got); k != (Key{Kind: KeyJID, JID: "bob@example.net"}) {
			t.Fatalf("%s carbon sent: key %+v, want bob@example.net (Sent gives To)", tc.name, k)
		}
		if tc.msg {
			if m := nextEvent[MessageReceived](t, ch); m.ID != "r2" || m.Body != tc.body || !m.Sent {
				t.Fatalf("%s carbon sent: message %+v, want body %q sent", tc.name, m, tc.body)
			}
		}
		noEvent(t, ch)

		var m msgXML
		raw := `<message xmlns="jabber:client" id="r3" type="chat" from="bob@example.net/a" to="alice@example.net/phone">` + tc.inner + `</message>`
		if err := xml.Unmarshal([]byte(raw), &m); err != nil {
			t.Fatal(err)
		}
		c.receiveChat(c.jid, &m, "mam", mamDelay, "arch1", nil)
		got = nextEvent[ReactionsReceived](t, ch)
		if got.Target != "t1" || got.StanzaID != "arch1" || !got.Delay.Equal(mamDelay) {
			t.Fatalf("%s mam: got %+v, want target t1, stanza-id arch1, delay %v", tc.name, got, mamDelay)
		}
		if k := eventKey(got); k != (Key{Kind: KeyJID, JID: "bob@example.net"}) {
			t.Fatalf("%s mam: key %+v, want bob@example.net", tc.name, k)
		}
		if tc.msg {
			if mr := nextEvent[MessageReceived](t, ch); mr.ID != "r3" || mr.Body != tc.body || mr.StanzaID != "arch1" {
				t.Fatalf("%s mam: message %+v, want body %q stanza-id arch1", tc.name, mr, tc.body)
			}
		}
		noEvent(t, ch)
	}

	c2, ch2, _ := msgClient(t)
	live := `<message xmlns="jabber:client" id="d1" type="chat" from="bob@example.net/a" to="alice@example.net/phone">` + react("") + `</message>`
	feed(t, c2, live)
	if got := nextEvent[ReactionsReceived](t, ch2); got.Target != "t1" {
		t.Fatalf("dedup live: got %+v, want target t1", got)
	}
	var md msgXML
	if err := xml.Unmarshal([]byte(live), &md); err != nil {
		t.Fatal(err)
	}
	c2.receiveChat(c2.jid, &md, "mam", time.Time{}, "arch9", nil)
	noEvent(t, ch2)

	c3, _, _ := msgClient(t)
	c3.mu.Lock()
	c3.contacts["bob@example.net"] = "both"
	c3.mu.Unlock()
	out := feedOut(t, c3, `<message xmlns="jabber:client" id="a1" type="chat" from="bob@example.net/a" to="alice@example.net/phone">`+
		react("")+`<request xmlns="urn:xmpp:receipts"/></message>`)
	var ack recvAckXML
	if err := xml.Unmarshal([]byte(out), &ack); err != nil {
		t.Fatal(err)
	}
	if ack.Received == nil || ack.Received.ID != "a1" {
		t.Fatalf("contact: got %+v, want an ack for a1", ack)
	}
	c4, _, _ := msgClient(t)
	out = feedOut(t, c4, `<message xmlns="jabber:client" id="a2" type="chat" from="carol@example.net/a" to="alice@example.net/phone">`+
		react("")+`<request xmlns="urn:xmpp:receipts"/></message>`)
	if out != "" {
		t.Fatalf("stranger: got %q, want no ack", out)
	}

	c5, _, _ := msgClient(t)
	c5.mu.Lock()
	c5.contacts["bob@example.net"] = "both"
	c5.mu.Unlock()
	out = feedOut(t, c5, `<message xmlns="jabber:client" id="a3" type="chat" from="bob@example.net/a" to="alice@example.net/phone">`+
		react("legacy text")+`<request xmlns="urn:xmpp:receipts"/></message>`)
	if n := strings.Count(out, "<received"); n != 1 {
		t.Fatalf("unmarked: got %d <received>, want 1:\n%s", n, out)
	}

	r := newRecvTest(t, VersionAxolotl, nil)
	raw := r.stanza(t, "o1", []byte(`<body xmlns="jabber:client">secret</body>`))
	raw = strings.Replace(raw, "</message>", react("")+
		`<fallback xmlns="urn:xmpp:fallback:0" for="urn:xmpp:reactions:0"/></message>`, 1)
	feed(t, r.c, raw)
	if got := nextEvent[ReactionsReceived](t, r.ch); got.Target != "t1" {
		t.Fatalf("0.3 encrypted: got %+v, want target t1", got)
	}
	want := MessageReceived{ID: "o1", From: omemoBob + "/x", To: r.c.jid.String(), Type: "chat", Body: "secret",
		Device: r.bob.own.DeviceID, Version: VersionAxolotl, Trust: TrustUndecided, Fingerprint: fingerprint(t, r.bob)}
	if e := nextMsg(t, r.ch); !reflect.DeepEqual(e, want) {
		t.Fatalf("0.3 encrypted: got %+v, want %+v", e, want)
	}

	r2 := newRecvTest(t, VersionOMEMO2, nil)
	raw2 := r2.stanza(t, "o2", []byte(`<body xmlns="jabber:client">secret2</body>`))
	raw2 = strings.Replace(raw2, "</message>", react("")+
		`<fallback xmlns="urn:xmpp:fallback:0" for="urn:xmpp:reactions:0"/></message>`, 1)
	feed(t, r2.c, raw2)
	want2 := MessageReceived{ID: "o2", From: omemoBob + "/x", To: r2.c.jid.String(), Type: "chat", Body: "secret2",
		Device: r2.bob.own.DeviceID, Version: VersionOMEMO2, Trust: TrustUndecided, Fingerprint: fingerprint(t, r2.bob)}
	e := waitEvent(t, r2.ch)
	if _, ok := e.(ReactionsReceived); ok {
		t.Fatalf("omemo:2 encrypted: got %#v, want no ReactionsReceived (outer ignored)", e)
	}
	if !reflect.DeepEqual(e, want2) {
		t.Fatalf("omemo:2 encrypted: got %+v, want %+v", e, want2)
	}

	c6, ch6, _ := msgClient(t)
	const oobURL = "https://example.net/f.jpg"
	feed(t, c6, `<message xmlns="jabber:client" id="f1" type="chat" from="bob@example.net/a" to="alice@example.net/phone">`+
		react("")+`<x xmlns="jabber:x:oob"><url>`+oobURL+`</url></x><body>`+oobURL+`</body></message>`)
	if got := nextEvent[ReactionsReceived](t, ch6); got.Target != "t1" {
		t.Fatalf("x-oob: got %+v, want target t1", got)
	}
	if m := nextEvent[MessageReceived](t, ch6); m.ID != "f1" || m.Body != "" || !reflect.DeepEqual(m.Files, []SharedFile{{URLs: []string{oobURL}}}) {
		t.Fatalf("x-oob: got %+v, want body \"\" and the file", m)
	}
	noEvent(t, ch6)
}

func TestXEP0444_OuterIgnoredOmemo2(t *testing.T) {
	t.Parallel()
	r := newRecvTest(t, VersionOMEMO2, nil)
	raw := r.stanza(t, "o1", []byte(
		`<reactions xmlns="urn:xmpp:reactions:0" id="t1"><reaction>👍</reaction></reactions>`))
	raw = strings.Replace(raw, "</message>",
		`<reactions xmlns="urn:xmpp:reactions:0" id="t1"><reaction>👎</reaction></reactions></message>`, 1)
	feed(t, r.c, raw)
	got := reactEvent(t, r.ch)
	want := ReactionsReceived{ID: "o1", From: omemoBob + "/x", To: r.c.jid.String(), Type: "chat", Target: "t1",
		Reactions: []string{"👍"}, Device: r.bob.own.DeviceID, Version: VersionOMEMO2, Trust: TrustUndecided}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v, want the inner reactions %+v, not the outer one", got, want)
	}

	timeout := time.After(100 * time.Millisecond)
	for {
		select {
		case e := <-r.ch:
			if rr, ok := e.(ReactionsReceived); ok {
				t.Fatalf("got second %#v, want no outer ReactionsReceived", rr)
			}
		case <-timeout:
			return
		}
	}
}

func TestXEP0444_BothVersionsOuter(t *testing.T) {
	t.Parallel()
	r := newRecvTest(t, VersionAxolotl, nil)
	twin, _ := r.n.add(t, r.c.omemo.bare, nil, r.c.omemo.own.DeviceID+1)
	meet(t, r.bob, VersionOMEMO2, twin)
	raw := r.stanza(t, "o1", []byte(omemoTestBody))
	raw = strings.Replace(raw, "</message>",
		`<reactions xmlns="urn:xmpp:reactions:0" id="t1"><reaction>👍</reaction></reactions></message>`, 1)
	feed(t, r.c, raw)
	got := reactEvent(t, r.ch)
	if got.Target != "t1" || !reflect.DeepEqual(got.Reactions, []string{"👍"}) {
		t.Fatalf("got %+v, want target t1, reactions [👍] (outer kept, both versions present)", got)
	}

	timeout := time.After(100 * time.Millisecond)
	for {
		select {
		case e := <-r.ch:
			if rr, ok := e.(ReactionsReceived); ok {
				t.Fatalf("got second %#v, want no outer ReactionsReceived", rr)
			}
		case <-timeout:
			return
		}
	}
}

func sendChatKids(t *testing.T, c *Client, srv *smServer, to, body string, o *SendOptions) (string, []msgChild) {
	t.Helper()
	id, err := c.SendMessage(context.Background(), to, body, o)
	if err != nil {
		t.Fatal(err)
	}
	srv.until(t, "message")
	return id, msgChildren(t, <-srv.msgs)
}

func wantCorrectionKids(t *testing.T, kids []msgChild, id, replaceID, replyTo, replyID string) {
	t.Helper()
	var gotOrigin, gotReplace, gotReplyTo, gotReplyID string
	for _, k := range kids {
		switch k.name {
		case xml.Name{Space: nsSID, Local: "origin-id"}:
			gotOrigin, _ = k.attrValue("id")
		case xml.Name{Space: nsCorrect, Local: "replace"}:
			gotReplace, _ = k.attrValue("id")
		case xml.Name{Space: nsReply, Local: "reply"}:
			gotReplyTo, _ = k.attrValue("to")
			gotReplyID, _ = k.attrValue("id")
		}
	}
	if gotOrigin != id || gotReplace != replaceID || gotReplyTo != replyTo || gotReplyID != replyID {
		t.Fatalf("origin-id %q replace %q reply %q/%q, want %q %q %q/%q",
			gotOrigin, gotReplace, gotReplyTo, gotReplyID, id, replaceID, replyTo, replyID)
	}
}

func TestXEP0308_4_CorrectionStanza(t *testing.T) {
	t.Parallel()
	t.Run("chat", func(t *testing.T) {
		t.Parallel()
		srv := newSMServer(t)
		c, ch := smClient(t, testConfig(), srv)
		smConnect(t, c, srv)
		waitConnected(t, ch)
		o := &SendOptions{Replace: "old1", Reply: &Reply{To: "bob@example.net/a", ID: "r1"}}
		id, err := c.SendMessage(context.Background(), "bob@example.net/a", "fixed", o)
		if err != nil {
			t.Fatal(err)
		}
		els := srv.until(t, "message")
		m := els[len(els)-1]
		if attrOf(m, "id") != id || attrOf(m, "to") != "bob@example.net/a" || attrOf(m, "type") != "chat" {
			t.Fatalf("message %v, want chat to bob with id %s", m.Attr, id)
		}
		wantCorrectionKids(t, msgChildren(t, <-srv.msgs), id, "old1", "bob@example.net/a", "r1")
	})
	t.Run("groupchat", func(t *testing.T) {
		t.Parallel()
		srv := newSMServer(t)
		c, _ := smRoomClient(t, srv)
		o := &SendOptions{Replace: "old2", Reply: &Reply{To: testRoom + "/bob", ID: "r2"}}
		id, err := c.SendRoomMessage(context.Background(), testRoom, "fixed", o)
		if err != nil {
			t.Fatal(err)
		}
		els := srv.until(t, "message")
		m := els[len(els)-1]
		if attrOf(m, "id") != id || attrOf(m, "to") != testRoom || attrOf(m, "type") != "groupchat" {
			t.Fatalf("message %v, want groupchat to the room with id %s", m.Attr, id)
		}
		wantCorrectionKids(t, msgChildren(t, <-srv.msgs), id, "old2", testRoom+"/bob", "r2")
	})
	t.Run("encrypted", func(t *testing.T) {
		t.Parallel()
		n := newOMEMONet()
		srv := newSMServer(t)
		srv.noAck = true
		c, ch := smClient(t, testConfig(), srv)
		smConnect(t, c, srv)
		waitConnected(t, ch)
		omemoReady(t, c, n)
		bob2, _ := n.add(t, omemoBob, nil, 0)
		bob3, _ := n.add(t, omemoBob, nil, 0)
		meet(t, c.omemo, omemoV2, bob2)
		meet(t, c.omemo, omemoAxolotl, bob3)
		freshList(c, omemoBob)

		o := &SendOptions{Replace: "old3", Reply: &Reply{To: omemoBob, ID: "r3", Quote: "earlier"}}
		id, err := c.SendEncrypted(context.Background(), omemoBob, "fixed", o)
		if err != nil {
			t.Fatal(err)
		}
		els := srv.until(t, "message")
		m := els[len(els)-1]
		if attrOf(m, "id") != id || attrOf(m, "to") != omemoBob || attrOf(m, "type") != "chat" {
			t.Fatalf("message %v, want chat to bob with id %s", m.Attr, id)
		}
		kids := msgChildren(t, <-srv.msgs)

		wantCorrectionKids(t, kids, id, "old3", omemoBob, "r3")
		wantBody := "> earlier\nfixed"
		var outerStart, outerEnd string
		for _, k := range kids {
			if k.name == (xml.Name{Space: nsFallback, Local: "fallback"}) {
				var fb fallbackXML
				if err := xml.Unmarshal(k.raw, &fb); err != nil {
					t.Fatal(err)
				}
				if len(fb.Body) == 1 {
					outerStart, outerEnd = fb.Body[0].Start, fb.Body[0].End
				}
			}
		}

		in := omemoIn{Sender: "alice@example.net", From: "alice@example.net/phone", To: omemoBob, Sent: time.Now(),
			Elements: map[string][][]byte{omemo.NS: {kids[1].raw}, omemo.AxolotlNS: {kids[2].raw}}}
		r2, err := bob2.decrypt(in)
		if err != nil {
			t.Fatal(err)
		}
		var innerBody, innerReplace, innerReplyTo, innerReplyID, innerStart, innerEnd string
		for _, k := range msgChildren(t, string(r2.Children)) {
			switch k.name {
			case xml.Name{Space: "jabber:client", Local: "body"}:
				innerBody = k.text
			case xml.Name{Space: nsCorrect, Local: "replace"}:
				innerReplace, _ = k.attrValue("id")
			case xml.Name{Space: nsReply, Local: "reply"}:
				innerReplyTo, _ = k.attrValue("to")
				innerReplyID, _ = k.attrValue("id")
			case xml.Name{Space: nsFallback, Local: "fallback"}:
				var fb fallbackXML
				if err := xml.Unmarshal(k.raw, &fb); err != nil {
					t.Fatal(err)
				}
				if len(fb.Body) == 1 {
					innerStart, innerEnd = fb.Body[0].Start, fb.Body[0].End
				}
			}
		}
		if innerBody != wantBody || innerReplace != "old3" || innerReplyTo != omemoBob || innerReplyID != "r3" {
			t.Fatalf("omemo:2 content body=%q replace=%q reply=%q/%q, want %q old3 %s/r3",
				innerBody, innerReplace, innerReplyTo, innerReplyID, wantBody, omemoBob)
		}
		if innerStart != "0" || outerStart != innerStart || outerEnd != innerEnd {
			t.Fatalf("fallback range outer %s/%s, inner %s/%s, want equal and start 0", outerStart, outerEnd, innerStart, innerEnd)
		}
		r3, err := bob3.decrypt(in)
		if err != nil {
			t.Fatal(err)
		}
		if want := `<body xmlns="jabber:client">&gt; earlier&#xA;fixed</body>`; string(r3.Children) != want {
			t.Fatalf("0.3 content %q, want %q (no replace/reply inside: 0.3 encrypts the body alone)", r3.Children, want)
		}
	})
	t.Run("encrypted_v2only", func(t *testing.T) {
		t.Parallel()
		n := newOMEMONet()
		srv := newSMServer(t)
		srv.noAck = true
		c, ch := smClient(t, testConfig(), srv)
		smConnect(t, c, srv)
		waitConnected(t, ch)
		omemoReady(t, c, n)
		bob2, _ := n.add(t, omemoBob, nil, 0)
		meet(t, c.omemo, omemoV2, bob2)
		freshList(c, omemoBob)

		o := &SendOptions{Replace: "old4", Reply: &Reply{To: omemoBob, ID: "r4", Quote: "earlier"}}
		_, err := c.SendEncrypted(context.Background(), omemoBob, "fixed", o)
		if err != nil {
			t.Fatal(err)
		}
		srv.until(t, "message")
		kids := msgChildren(t, <-srv.msgs)

		for _, k := range kids {
			if k.name == (xml.Name{Space: nsCorrect, Local: "replace"}) ||
				k.name == (xml.Name{Space: nsReply, Local: "reply"}) ||
				k.name == (xml.Name{Space: nsFallback, Local: "fallback"}) {
				t.Fatalf("got a plain %v at the top level with no 0.3 device", k.name)
			}
		}

		in := omemoIn{Sender: "alice@example.net", From: "alice@example.net/phone", To: omemoBob, Sent: time.Now(),
			Elements: map[string][][]byte{omemo.NS: {kids[1].raw}}}
		r2, err := bob2.decrypt(in)
		if err != nil {
			t.Fatal(err)
		}
		var gotReplace, gotReplyTo, gotReplyID string
		var gotFallback bool
		for _, k := range msgChildren(t, string(r2.Children)) {
			switch k.name {
			case xml.Name{Space: nsCorrect, Local: "replace"}:
				gotReplace, _ = k.attrValue("id")
			case xml.Name{Space: nsReply, Local: "reply"}:
				gotReplyTo, _ = k.attrValue("to")
				gotReplyID, _ = k.attrValue("id")
			case xml.Name{Space: nsFallback, Local: "fallback"}:
				gotFallback = true
			}
		}
		if gotReplace != "old4" || gotReplyTo != omemoBob || gotReplyID != "r4" || !gotFallback {
			t.Fatalf("decrypted content replace=%q reply=%q/%q fallback=%v, want old4 %s/r4 true",
				gotReplace, gotReplyTo, gotReplyID, gotFallback, omemoBob)
		}
	})
}

func TestXEP0461_3_ReplyElement(t *testing.T) {
	t.Parallel()
	srv := newSMServer(t)
	c, ch := smClient(t, testConfig(), srv)
	smConnect(t, c, srv)
	waitConnected(t, ch)
	id, kids := sendChatKids(t, c, srv, "bob@example.net/a", "hi", &SendOptions{Reply: &Reply{To: "bob@example.net/a", ID: "r1"}})
	_ = id
	var gotTo, gotID string
	var gotFallback, gotBody bool
	for _, k := range kids {
		switch k.name {
		case xml.Name{Space: nsReply, Local: "reply"}:
			gotTo, _ = k.attrValue("to")
			gotID, _ = k.attrValue("id")
		case xml.Name{Space: nsFallback, Local: "fallback"}:
			gotFallback = true
		case xml.Name{Local: "body"}:
			gotBody = true
			if k.text != "hi" {
				t.Fatalf("body %q, want %q (no quote)", k.text, "hi")
			}
		}
	}
	if gotTo != "bob@example.net/a" || gotID != "r1" || !gotBody {
		t.Fatalf("got reply to=%q id=%q body=%v, want to=bob@example.net/a id=r1 body=true", gotTo, gotID, gotBody)
	}
	if gotFallback {
		t.Fatalf("got a fallback with no Quote")
	}
}

func TestXEP0461_3_1_QuoteFallback(t *testing.T) {
	t.Parallel()
	srv := newSMServer(t)
	c, ch := smClient(t, testConfig(), srv)
	smConnect(t, c, srv)
	waitConnected(t, ch)

	o := &SendOptions{Reply: &Reply{To: "bob@example.net/a", ID: "r1", Quote: "Hi 😀\nthere"}}
	_, kids := sendChatKids(t, c, srv, "bob@example.net/a", "sure", o)
	wantQuote := "> Hi 😀\n> there\n"
	wantBody := wantQuote + "sure"
	wantEnd := len([]rune(wantQuote))
	var gotBody, gotStart, gotEnd, gotFor string
	for _, k := range kids {
		switch k.name {
		case xml.Name{Local: "body"}:
			gotBody = k.text
		case xml.Name{Space: nsFallback, Local: "fallback"}:
			var fb fallbackXML
			if err := xml.Unmarshal(k.raw, &fb); err != nil {
				t.Fatal(err)
			}
			gotFor = fb.For
			if len(fb.Body) == 1 {
				gotStart, gotEnd = fb.Body[0].Start, fb.Body[0].End
			}
		}
	}
	if gotBody != wantBody {
		t.Fatalf("body %q, want %q", gotBody, wantBody)
	}
	if gotFor != nsReply || gotStart != "0" || gotEnd != fmt.Sprint(wantEnd) {
		t.Fatalf("fallback for=%q start=%q end=%q, want for=%q start=0 end=%d", gotFor, gotStart, gotEnd, nsReply, wantEnd)
	}
}

func wantNothingSent(t *testing.T, peer net.Conn) {
	t.Helper()
	if err := peer.SetReadDeadline(time.Now().Add(100 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if n, err := peer.Read(make([]byte, 1)); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("peer read %d bytes, err %v; want nothing sent", n, err)
	}
}

func joinedRoom(t *testing.T, c *Client) {
	t.Helper()
	rj, err := roomJID(testRoom)
	if err != nil {
		t.Fatal(err)
	}
	c.roomsMu.Lock()
	c.rooms[rj.String()] = &mucRoom{}
	c.roomsMu.Unlock()
}

func TestXEP0461_3_NoID(t *testing.T) {
	t.Parallel()
	t.Run("chat", func(t *testing.T) {
		t.Parallel()
		c, peer, _ := servedClient(t, testConfig())
		_, err := c.SendMessage(context.Background(), "bob@example.net/a", "hi", &SendOptions{Reply: &Reply{To: "bob@example.net/a"}})
		if !errors.Is(err, ErrInvalidArgument) {
			t.Fatalf("err %v, want ErrInvalidArgument", err)
		}
		wantNothingSent(t, peer)
	})
	t.Run("groupchat", func(t *testing.T) {
		t.Parallel()
		c, peer, _ := servedClient(t, testConfig())
		joinedRoom(t, c)
		_, err := c.SendRoomMessage(context.Background(), testRoom, "hi", &SendOptions{Reply: &Reply{To: testRoom + "/bob"}})
		if !errors.Is(err, ErrInvalidArgument) {
			t.Fatalf("err %v, want ErrInvalidArgument", err)
		}
		wantNothingSent(t, peer)
	})
	t.Run("encrypted", func(t *testing.T) {
		t.Parallel()
		c, peer, _ := servedClient(t, testConfig())
		_, err := c.SendEncrypted(context.Background(), "bob@example.net", "hi", &SendOptions{Reply: &Reply{To: "bob@example.net"}})
		if !errors.Is(err, ErrInvalidArgument) {
			t.Fatalf("err %v, want ErrInvalidArgument", err)
		}
		wantNothingSent(t, peer)
	})
}

func TestXEP0461_3_1_QuoteWithFilesRefused(t *testing.T) {
	t.Parallel()
	f := SharedFile{Name: "a.jpg", URLs: []string{"https://upload.example.net/a.jpg"}}
	t.Run("chat", func(t *testing.T) {
		t.Parallel()
		c, peer, _ := servedClient(t, testConfig())
		o := &SendOptions{Files: []SharedFile{f}, Reply: &Reply{To: "bob@example.net/a", ID: "r1", Quote: "earlier"}}
		_, err := c.SendMessage(context.Background(), "bob@example.net/a", "", o)
		if !errors.Is(err, ErrInvalidArgument) {
			t.Fatalf("err %v, want ErrInvalidArgument", err)
		}
		wantNothingSent(t, peer)
	})
	t.Run("groupchat", func(t *testing.T) {
		t.Parallel()
		c, peer, _ := servedClient(t, testConfig())
		joinedRoom(t, c)
		o := &SendOptions{Files: []SharedFile{f}, Reply: &Reply{To: testRoom + "/bob", ID: "r1", Quote: "earlier"}}
		_, err := c.SendRoomMessage(context.Background(), testRoom, "", o)
		if !errors.Is(err, ErrInvalidArgument) {
			t.Fatalf("err %v, want ErrInvalidArgument", err)
		}
		wantNothingSent(t, peer)
	})
	t.Run("encrypted", func(t *testing.T) {
		t.Parallel()
		c, peer, _ := servedClient(t, testConfig())
		o := &SendOptions{Files: []SharedFile{f}, Reply: &Reply{To: "bob@example.net", ID: "r1", Quote: "earlier"}}
		_, err := c.SendEncrypted(context.Background(), "bob@example.net", "", o)
		if !errors.Is(err, ErrInvalidArgument) {
			t.Fatalf("err %v, want ErrInvalidArgument", err)
		}
		wantNothingSent(t, peer)
	})
}

func TestInvalidArgument_Message(t *testing.T) {
	c, peer, d := servedClient(t, testConfig())
	for _, tc := range []struct {
		name string
		call func(t *testing.T) error
	}{
		{"chat state bad address", func(t *testing.T) error {
			return c.SendChatState(context.Background(), "@example.net", ChatActive)
		}},
		{"encrypted bad address", func(t *testing.T) error {
			_, err := c.SendEncrypted(context.Background(), "@example.net", "hi", nil)
			return err
		}},
		{"file not https", func(t *testing.T) error {
			f := SharedFile{Name: "a.jpg", URLs: []string{"http://upload.example.net/a.jpg"}}
			_, err := c.SendMessage(context.Background(), "bob@example.net/a", "", &SendOptions{Files: []SharedFile{f}})
			if !errors.Is(err, ErrFileNotHTTPS) {
				t.Errorf("err %v, want also ErrFileNotHTTPS", err)
			}
			return err
		}},
		{"file url not parseable", func(t *testing.T) error {
			f := SharedFile{Name: "a.jpg", URLs: []string{"http://[::1"}}
			_, err := c.SendMessage(context.Background(), "bob@example.net/a", "", &SendOptions{Files: []SharedFile{f}})
			if !errors.Is(err, ErrFileNotHTTPS) {
				t.Errorf("err %v, want also ErrFileNotHTTPS", err)
			}
			return err
		}},
		{"room reply no id", func(t *testing.T) error {
			_, err := c.SendRoomMessage(context.Background(), testRoom, "hi", &SendOptions{Reply: &Reply{}})
			return err
		}},
		{"room encrypted https file", func(t *testing.T) error {
			f := SharedFile{Name: "a.jpg", URLs: []string{"https://upload.example.net/a.jpg"}}
			_, err := c.SendRoomEncrypted(context.Background(), testRoom, "", &SendOptions{Files: []SharedFile{f}})
			return err
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.call(t)
			if !errors.Is(err, ErrInvalidArgument) {
				t.Fatalf("err %v, want ErrInvalidArgument", err)
			}
		})
	}
	noStanza(t, peer, d)
}

func TestXEP0461_3_NoToAttr(t *testing.T) {
	t.Parallel()
	srv := newSMServer(t)
	c, ch := smClient(t, testConfig(), srv)
	smConnect(t, c, srv)
	waitConnected(t, ch)
	_, kids := sendChatKids(t, c, srv, "bob@example.net/a", "hi", &SendOptions{Reply: &Reply{ID: "r1"}})
	for _, k := range kids {
		if k.name == (xml.Name{Space: nsReply, Local: "reply"}) {
			if _, ok := k.attrValue("to"); ok {
				t.Fatalf("got a to attr on the reply with an empty Reply.To")
			}
			if id, _ := k.attrValue("id"); id != "r1" {
				t.Fatalf("reply id %q, want r1", id)
			}
			return
		}
	}
	t.Fatal("no reply element sent")
}
