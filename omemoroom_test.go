// SPDX-License-Identifier: AGPL-3.0-only

package bisat

import (
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/confund0/siproxygo-lib/internal/omemo"
	"github.com/confund0/siproxygo-lib/internal/sce"
	"github.com/confund0/siproxygo-lib/internal/xmpp/history"
	"github.com/confund0/siproxygo-lib/internal/xmpp/muc"
)

func peerRoomStanza(t *testing.T, m *omemoManager, to string, c *Client, id, room, nick string, children []byte, envFrom, stanzaTo string, groupChat bool) string {
	t.Helper()
	elems, skips, err := m.encrypt(t.Context(), []string{to}, children, envFrom, stanzaTo, groupChat, nil)
	if err != nil {
		t.Fatalf("encrypt: %v, skips %+v", err, skips)
	}
	out := parseOut(t, m, elems, nil)
	var b strings.Builder
	b.WriteString(`<message xmlns="jabber:client" type="groupchat" id="` + id + `" from="` + room + `/` + nick +
		`" to="` + c.jid.String() + `"><body>` + omemoFallbackBody + `</body>`)
	for _, ns := range out.ns {
		b.Write(out.raw[ns][0])
	}
	for _, ns := range out.ns {
		b.WriteString(`<encryption xmlns="` + nsEME + `" namespace="` + ns + `"/>`)
	}
	b.WriteString(`</message>`)
	return b.String()
}

func bobJoins(t *testing.T, r *recvTest) {
	t.Helper()
	writeRaw(t, r.peer, roomPres("bob", "", `<item affiliation="member" role="participant" jid="`+omemoBob+`/x"/>`))
	nextEvent[OccupantChanged](t, r.ch)
}

func TestXEP0384_5_8_ReceiveInRoom(t *testing.T) {
	t.Parallel()
	eachVersion(t, func(t *testing.T, v Version) {
		r := newRecvTest(t, v, nil)
		joinRoom(t, r.c, r.peer, r.d, r.ch)
		bobJoins(t, r)
		writeRaw(t, r.peer, peerRoomStanza(t, r.bob, r.c.omemo.bare, r.c, "m1", testRoom, "bob", []byte(omemoTestBody), omemoBob+"/x", testRoom, true))
		e := nextMsg(t, r.ch)
		m, ok := e.(MessageReceived)
		if !ok || m.Type != "groupchat" || m.Body != "hello" || m.Device != r.bob.own.DeviceID || m.Version != v || m.JID != omemoBob {
			t.Fatalf("got %#v, want a decrypted groupchat MessageReceived from %s", e, omemoBob)
		}
		if k := eventKey(m); k != (Key{Kind: KeyRoom, JID: testRoom}) {
			t.Fatalf("key %+v, want the room", k)
		}
	})
}

func TestXEP0384_5_8_ReceiveRoomMAM(t *testing.T) {
	t.Parallel()
	eachVersion(t, func(t *testing.T, v Version) {
		r := newRecvTest(t, v, nil)
		joinRoom(t, r.c, r.peer, r.d, r.ch, history.NS, nsSID)
		q := readMAM(t, r.d)
		inner := peerRoomStanza(t, r.bob, r.c.omemo.bare, r.c, "m-r1", testRoom, "bob", []byte(omemoTestBody), omemoBob+"/x", testRoom, true)
		inner = strings.Replace(inner, "</message>",
			`<x xmlns="http://jabber.org/protocol/muc#user"><item jid="`+omemoBob+`/x"/></x></message>`, 1)
		answer(t, r.peer, q, []mamRes{{"r1", rstamp(1), inner}}, true)
		e := nextMsg(t, r.ch)
		m, ok := e.(MessageReceived)
		if !ok || m.Type != "groupchat" || m.Body != "hello" || m.Source != SourceCatchUp || m.JID != omemoBob {
			t.Fatalf("got %#v, want a decrypted catch-up MessageReceived from %s", e, omemoBob)
		}

		if occ, err := r.c.Occupants(testRoom); err != nil || len(occ) != 1 {
			t.Fatalf("occupants %+v, %v; want only our own", occ, err)
		}
	})
}

func TestXEP0384_5_8_ReceiveNoRealJID(t *testing.T) {
	t.Parallel()
	eachVersion(t, func(t *testing.T, v Version) {
		r := newRecvTest(t, v, nil)
		joinRoom(t, r.c, r.peer, r.d, r.ch)

		writeRaw(t, r.peer, peerRoomStanza(t, r.bob, r.c.omemo.bare, r.c, "m1", testRoom, "bob", []byte(omemoTestBody), omemoBob+"/x", testRoom, true))
		e := nextMsg(t, r.ch)
		df, ok := e.(DecryptFailed)
		if !ok || df.Type != "groupchat" || df.JID != "" {
			t.Fatalf("got %#v, want DecryptFailed Type groupchat, no JID", e)
		}
		if !errors.Is(df.Err, ErrUnknownSender) {
			t.Fatalf("err %v, want ErrUnknownSender", df.Err)
		}
		if k := eventKey(df); k != (Key{Kind: KeyRoom, JID: testRoom}) {
			t.Fatalf("key %+v, want the room", k)
		}
		r.quiet(t)
	})
}

func TestXEP0421_4_DecryptFailedNoRealJIDOccupantID(t *testing.T) {
	t.Parallel()
	r := newRecvTest(t, omemoV2, nil)
	joinRoom(t, r.c, r.peer, r.d, r.ch, nsOccupantID)
	readEl(t, r.d, "presence")

	inner := peerRoomStanza(t, r.bob, r.c.omemo.bare, r.c, "m1", testRoom, "bob", []byte(omemoTestBody), omemoBob+"/x", testRoom, true)
	inner = strings.Replace(inner, "</message>", `<occupant-id xmlns="urn:xmpp:occupant-id:0" id="occ1"/></message>`, 1)
	writeRaw(t, r.peer, inner)
	want := DecryptFailed{ID: "m1", From: testRoom + "/bob", To: r.c.jid.String(), Type: "groupchat", RoomSource: RoomSourceGroupchat, OccupantID: "occ1"}
	wantFailed(t, nextMsg(t, r.ch), ErrUnknownSender, want)
	r.quiet(t)
}

func TestXEP0421_4_DecryptFailedNotForDeviceOccupantID(t *testing.T) {
	t.Parallel()
	r := newRecvTest(t, omemoV2, nil)
	joinRoom(t, r.c, r.peer, r.d, r.ch, nsOccupantID)
	readEl(t, r.d, "presence")
	bobJoins(t, r)

	other, _ := r.n.add(t, r.c.omemo.bare, nil, 0)
	bob2, _ := r.n.add(t, omemoBob, nil, 0)
	meet(t, bob2, omemoV2, other)
	list(t, r.c.omemo, omemoV2, bob2)
	inner := peerRoomStanza(t, bob2, r.c.omemo.bare, r.c, "m1", testRoom, "bob", []byte(omemoTestBody), omemoBob+"/x", testRoom, true)
	inner = strings.Replace(inner, "</message>", `<occupant-id xmlns="urn:xmpp:occupant-id:0" id="occ1"/></message>`, 1)
	writeRaw(t, r.peer, inner)
	want := DecryptFailed{ID: "m1", From: testRoom + "/bob", To: r.c.jid.String(), Type: "groupchat", Device: bob2.own.DeviceID, Version: omemoV2, JID: omemoBob, RoomSource: RoomSourceGroupchat, OccupantID: "occ1"}
	wantFailed(t, nextMsg(t, r.ch), ErrNotForDevice, want)
}

func TestXEP0384_5_8_ReceiveRoomMAMNickReuse(t *testing.T) {
	t.Parallel()
	r := newRecvTest(t, omemoV2, nil)
	joinRoom(t, r.c, r.peer, r.d, r.ch, history.NS, nsSID)
	bobJoins(t, r)

	writeRaw(t, r.peer, roomPres("bob", "unavailable", mucItem("member", "none")))
	nextEvent[OccupantChanged](t, r.ch)
	writeRaw(t, r.peer, roomPres("bob", "", `<item affiliation="member" role="participant" jid="carol@example.net/y"/>`))
	nextEvent[OccupantChanged](t, r.ch)
	q := readMAM(t, r.d)

	inner := peerRoomStanza(t, r.bob, r.c.omemo.bare, r.c, "m-r1", testRoom, "bob", []byte(omemoTestBody), omemoBob+"/x", testRoom, true)
	answer(t, r.peer, q, []mamRes{{"r1", rstamp(1), inner}}, true)
	e := nextMsg(t, r.ch)
	df, ok := e.(DecryptFailed)
	if !ok || df.Type != "groupchat" || df.JID != "" {
		t.Fatalf("got %#v, want DecryptFailed Type groupchat, no JID (not carol's)", e)
	}
	if !errors.Is(df.Err, ErrUnknownSender) {
		t.Fatalf("err %v, want ErrUnknownSender", df.Err)
	}
}

func TestXEP0384_5_5_1_RoomEnvelopeToChecked(t *testing.T) {
	t.Parallel()
	r := newRecvTest(t, omemoV2, nil)
	joinRoom(t, r.c, r.peer, r.d, r.ch)
	bobJoins(t, r)
	for i, tc := range []struct {
		stanzaTo  string
		groupChat bool
	}{
		{"other@conference.example.net", true},
		{"", false},
	} {
		stanza := peerRoomStanza(t, r.bob, r.c.omemo.bare, r.c, "m"+string(rune('1'+i)), testRoom, "bob", []byte(omemoTestBody), omemoBob+"/x", tc.stanzaTo, tc.groupChat)
		writeRaw(t, r.peer, stanza)
		e := nextMsg(t, r.ch)
		df, ok := e.(DecryptFailed)
		if !ok || !errors.Is(df.Err, sce.ErrToMismatch) {
			t.Fatalf("got %#v, want DecryptFailed with sce.ErrToMismatch", e)
		}
	}
}

func TestXEP0384_6_RoomKeyExchangeReplyDirect(t *testing.T) {
	t.Parallel()
	eachVersion(t, func(t *testing.T, v Version) {
		r := newRecvTest(t, v, nil)

		joinRoom(t, r.c, r.peer, r.d, r.ch, "muc_nonanonymous")
		bobJoins(t, r)
		writeRaw(t, r.peer, peerRoomStanza(t, r.bob, r.c.omemo.bare, r.c, "m1", testRoom, "bob", []byte(omemoTestBody), omemoBob+"/x", testRoom, true))
		if _, ok := nextMsg(t, r.ch).(MessageReceived); !ok {
			t.Fatalf("want a decrypted MessageReceived first")
		}

		r.readEmpty(t)
	})
}

func TestReceipt_InnerGroupchatNoEvent(t *testing.T) {
	t.Parallel()
	r := newRecvTest(t, omemoV2, nil)
	joinRoom(t, r.c, r.peer, r.d, r.ch)
	bobJoins(t, r)
	children := []byte(`<received xmlns="urn:xmpp:receipts" id="o1"/>`)
	writeRaw(t, r.peer, peerRoomStanza(t, r.bob, r.c.omemo.bare, r.c, "m1", testRoom, "bob", children, omemoBob+"/x", testRoom, true))
	timeout := time.After(300 * time.Millisecond)
	for {
		select {
		case e := <-r.ch:
			if d, ok := e.(MessageDelivered); ok {
				t.Fatalf("got %#v, want no MessageDelivered for a room receipt", d)
			}
		case <-timeout:
			return
		}
	}
}

func TestXEP0085_5_5_IgnoreGoneInRoomEncrypted(t *testing.T) {
	t.Parallel()
	r := newRecvTest(t, omemoV2, nil)
	joinRoom(t, r.c, r.peer, r.d, r.ch)
	bobJoins(t, r)
	children := []byte(`<gone xmlns="http://jabber.org/protocol/chatstates"/>`)
	writeRaw(t, r.peer, peerRoomStanza(t, r.bob, r.c.omemo.bare, r.c, "m1", testRoom, "bob", children, omemoBob+"/x", testRoom, true))
	timeout := time.After(300 * time.Millisecond)
	for {
		select {
		case e := <-r.ch:
			if s, ok := e.(ChatStateChanged); ok {
				t.Fatalf("got %#v, want no ChatStateChanged for a room's gone", s)
			}
		case <-timeout:
			return
		}
	}
}

func TestXEP0333_7_RoomMarkerRealJIDEncrypted(t *testing.T) {
	t.Parallel()
	r := newRecvTest(t, omemoV2, nil)
	joinRoom(t, r.c, r.peer, r.d, r.ch)
	bobJoins(t, r)
	children := []byte(`<displayed xmlns="urn:xmpp:chat-markers:0" id="d1"/>`)
	writeRaw(t, r.peer, peerRoomStanza(t, r.bob, r.c.omemo.bare, r.c, "m1", testRoom, "bob", children, omemoBob+"/x", testRoom, true))
	timeout := time.After(300 * time.Millisecond)
	for {
		select {
		case e := <-r.ch:
			if d, ok := e.(MessageDisplayed); ok {
				if d.JID != omemoBob || d.ID != "d1" {
					t.Fatalf("got %#v, want MessageDisplayed JID %s, ID d1", d, omemoBob)
				}
				return
			}
		case <-timeout:
			t.Fatal("no MessageDisplayed")
		}
	}
}

func TestXEP0384_5_8_EncryptedSubjectNotTaken(t *testing.T) {
	t.Parallel()
	r := newRecvTest(t, omemoV2, nil)
	joinRoom(t, r.c, r.peer, r.d, r.ch)
	bobJoins(t, r)
	stanza := peerRoomStanza(t, r.bob, r.c.omemo.bare, r.c, "m1", testRoom, "bob", []byte(omemoTestBody), omemoBob+"/x", testRoom, true)

	stanza = strings.Replace(stanza, `<body>`+omemoFallbackBody+`</body>`, "", 1)
	stanza = strings.Replace(stanza, "</message>", `<subject>new topic</subject></message>`, 1)
	writeRaw(t, r.peer, stanza)
	e := nextMsg(t, r.ch)
	m, ok := e.(MessageReceived)
	if !ok || m.Body != "hello" {
		t.Fatalf("got %#v, want a decrypted MessageReceived, not a RoomSubject", e)
	}
}

func drainAdminIQ(t *testing.T, peer net.Conn, d *xml.Decoder, owner, admin, member []string) {
	t.Helper()
	answerOwner(t, peer, d, owner...)
	answerAdmin(t, peer, d, admin...)
	answerMember(t, peer, d, member...)
}

func noMsgOut(t *testing.T, peer net.Conn, d *xml.Decoder) {
	t.Helper()
	if err := peer.SetReadDeadline(time.Now().Add(300 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	for {
		var s sentStanza
		if err := d.Decode(&s); err != nil {
			return
		}
		if s.XMLName.Local == "message" {
			t.Fatalf("client wrote message %s, want none", s.Inner)
		}
	}
}

func TestXEP0384_5_8_3_SendRoomEncrypted(t *testing.T) {
	t.Parallel()
	eachVersion(t, func(t *testing.T, v Version) {
		n := newOMEMONet()
		ch := make(chan Event, 64)
		cfg := testConfig()
		cfg.OnEvent = func(e Event) { ch <- e }
		c, peer, d := netClient(t, n, cfg)
		joinRoom(t, c, peer, d, ch, "muc_nonanonymous", "muc_membersonly")
		drainAdminIQ(t, peer, d, nil, nil, []string{memberItem(omemoBob, "member"), memberItem("carol@example.net", "member")})

		bob, _ := n.add(t, omemoBob, nil, 0)
		carol, _ := n.add(t, "carol@example.net", nil, 0)
		own2, _ := n.add(t, c.omemo.bare, nil, 0)
		meet(t, c.omemo, v, bob)
		meet(t, c.omemo, v, carol)
		meet(t, c.omemo, v, own2)
		freshList(c, omemoBob)
		freshList(c, "carol@example.net")

		sendCh := async(func() (string, error) { return c.SendRoomEncrypted(context.Background(), testRoom, "hi", nil) })
		var m peerMsg
		if err := d.Decode(&m); err != nil {
			t.Fatal(err)
		}
		id, err := wait(t, sendCh)
		if err != nil {
			t.Fatal(err)
		}
		if m.ID != id || m.To != testRoom || m.Type != "groupchat" {
			t.Fatalf("message %+v, want id %s to %s type groupchat", m, id, testRoom)
		}
		kids := msgChildren(t, m.Inner)
		ns := nsOf(v)
		wantNames := []string{" body", ns + " encrypted", nsEME + " encryption", nsHints + " store", nsSID + " origin-id"}
		if got := childNames(kids); !slices.Equal(got, wantNames) {
			t.Fatalf("children %q, want %q", got, wantNames)
		}
		if v == omemoV2 {

			var enc omemo.Encrypted
			if err := xml.Unmarshal(kids[1].raw, &enc); err != nil {
				t.Fatal(err)
			}
			for _, want := range []struct {
				bare string
				id   uint32
			}{
				{omemoBob, bob.own.DeviceID},
				{"carol@example.net", carol.own.DeviceID},
				{c.omemo.bare, own2.own.DeviceID},
			} {
				if _, ok := enc.KeyFor(want.bare, want.id); !ok {
					t.Fatalf("no key for %s/%d", want.bare, want.id)
				}
			}
		}

		in := omemoIn{Sender: c.omemo.bare, From: c.jid.String(), To: testRoom, Sent: time.Now(), GroupChat: true,
			Elements: map[string][][]byte{ns: {kids[1].raw}}}
		for _, peer := range []*omemoManager{bob, carol, own2} {
			r, err := peer.decrypt(in)
			if err != nil {
				t.Fatal(err)
			}
			if want := `<body xmlns="jabber:client">hi</body>`; string(r.Children) != want {
				t.Fatalf("children %q, want %q", r.Children, want)
			}
		}
	})
}

func TestXEP0384_5_8_3_SendRoomLogCounts(t *testing.T) {
	t.Parallel()
	n := newOMEMONet()
	ch := make(chan Event, 64)
	cfg := testConfig()
	cfg.OnEvent = func(e Event) { ch <- e }
	var logs lockedBuf
	cfg.Logger = slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	c, peer, d := netClient(t, n, cfg)
	joinRoom(t, c, peer, d, ch, "muc_nonanonymous", "muc_membersonly")
	drainAdminIQ(t, peer, d, nil, nil, []string{memberItem(omemoBob, "member"), memberItem("carol@example.net", "member")})

	bob, _ := n.add(t, omemoBob, nil, 0)
	carol, _ := n.add(t, "carol@example.net", nil, 0)
	own2, _ := n.add(t, c.omemo.bare, nil, 0)
	meet(t, c.omemo, omemoV2, bob)
	bob2, _ := n.add(t, omemoBob, nil, 0)
	meet(t, c.omemo, omemoV2, carol)
	meet(t, c.omemo, omemoV2, own2)
	list(t, c.omemo, omemoV2, bob, bob2)
	freshList(c, omemoBob)
	freshList(c, "carol@example.net")

	sendCh := async(func() (string, error) { return c.SendRoomEncrypted(context.Background(), testRoom, "hi", nil) })
	var m peerMsg
	if err := d.Decode(&m); err != nil {
		t.Fatal(err)
	}
	id, err := wait(t, sendCh)
	if err != nil {
		t.Fatal(err)
	}
	want := "event=omemo_send id=" + id + " room=" + testRoom + " elements=1 skipped=1 members=2 devices=3"
	if !strings.Contains(logs.String(), want) {
		t.Fatalf("log wants %q:\n%s", want, logs.String())
	}
	if bodyWord.MatchString(logs.String()) {
		t.Fatalf("log holds the message body:\n%s", logs.String())
	}
}

var bodyWord = regexp.MustCompile(`\bhi\b`)

func TestXEP0384_5_8_2_FetchesMemberDevices(t *testing.T) {
	t.Parallel()
	n := newOMEMONet()
	ch := make(chan Event, 64)
	cfg := testConfig()
	cfg.OnEvent = func(e Event) { ch <- e }
	cfg.TrustNewKey = func(Device) Trust { return TrustTrusted }
	c, peer, d := netClient(t, n, cfg)
	c.omemo.backends = []omemoBackend{omemo2{}}
	joinRoom(t, c, peer, d, ch, "muc_nonanonymous", "muc_membersonly")
	drainAdminIQ(t, peer, d, nil, nil, []string{memberItem(omemoBob, "member"), memberItem("carol@example.net", "member")})

	bob, _ := n.add(t, omemoBob, nil, 0)
	carol, _ := n.add(t, "carol@example.net", nil, 0)

	sendCh := async(func() (string, error) { return c.SendRoomEncrypted(context.Background(), testRoom, "hi", nil) })
	q1 := readIQ(t, d, `<items node="`+nsDevices+`">`)
	q2 := readIQ(t, d, `<items node="`+nsDevices+`">`)
	for _, q := range []peerIQ{q1, q2} {
		var dev *omemoManager
		switch q.To {
		case omemoBob:
			dev = bob
		case "carol@example.net":
			dev = carol
		default:
			t.Fatalf("items went to %q, want bob or carol", q.To)
		}
		replyIQ(t, peer, q, "result", itemsReply(nsDevices, listItem(t, omemo2{}, omemo.ListedDevice{ID: dev.own.DeviceID})))
	}
	var m peerMsg
	if err := d.Decode(&m); err != nil {
		t.Fatal(err)
	}
	if _, err := wait(t, sendCh); err != nil {
		t.Fatal(err)
	}
}

func TestXEP0384_5_8_3_MemberWithoutDevice(t *testing.T) {
	t.Parallel()
	n := newOMEMONet()
	ch := make(chan Event, 64)
	cfg := testConfig()
	cfg.OnEvent = func(e Event) { ch <- e }
	c, peer, d := netClient(t, n, cfg)
	c.omemo.backends = []omemoBackend{omemo2{}}
	joinRoom(t, c, peer, d, ch, "muc_nonanonymous", "muc_membersonly")
	drainAdminIQ(t, peer, d, nil, nil, []string{memberItem("carol@example.net", "member"), memberItem("dave@example.net", "member")})

	sendCh := async(func() (string, error) { return c.SendRoomEncrypted(context.Background(), testRoom, "hi", nil) })
	for range 2 {
		replyIQ(t, peer, readIQ(t, d, `<items node="`+nsDevices+`">`), "error", itemNotFound)
	}
	_, err := wait(t, sendCh)
	if !errors.Is(err, ErrNoDevice) {
		t.Fatalf("err = %v, want ErrNoDevice", err)
	}
	if !strings.Contains(err.Error(), "carol@example.net") || !strings.Contains(err.Error(), "dave@example.net") {
		t.Fatalf("err = %v, want it to name carol and dave", err)
	}
	if ids := outboxIDs(t, c); len(ids) != 0 {
		t.Fatalf("outbox %v, want empty", ids)
	}
	noMsgOut(t, peer, d)
}

func TestXEP0384_5_8_3_NoRecipientNoOwnDevice(t *testing.T) {
	t.Parallel()
	c, peer, d, ch, _ := roomClient(t)
	c.omemo.backends = []omemoBackend{omemo2{}}
	joinRoom(t, c, peer, d, ch, "muc_nonanonymous", "muc_membersonly")
	drainAdminIQ(t, peer, d, nil, nil, nil)

	sendCh := async(func() (string, error) { return c.SendRoomEncrypted(context.Background(), testRoom, "hi", nil) })
	replyIQ(t, peer, readIQ(t, d, `<items node="`+nsDevices+`">`), "error", itemNotFound)
	_, err := wait(t, sendCh)
	if !errors.Is(err, ErrNoDevice) {
		t.Fatalf("err = %v, want ErrNoDevice", err)
	}
	if ids := outboxIDs(t, c); len(ids) != 0 {
		t.Fatalf("outbox %v, want empty", ids)
	}
	noMsgOut(t, peer, d)
}

func TestXEP0384_5_8_RoomNotNonAnonymous(t *testing.T) {
	t.Parallel()
	c, peer, d, ch, _ := roomClient(t)
	joinRoom(t, c, peer, d, ch, "muc_membersonly")
	if _, err := c.SendRoomEncrypted(context.Background(), testRoom, "hi", nil); !errors.Is(err, ErrNotAllowed) {
		t.Fatalf("err = %v, want ErrNotAllowed", err)
	}
	noIQ(t, peer, d)
}

func TestXEP0384_5_8_3_HeldDuringRejoin(t *testing.T) {
	t.Parallel()
	n := newOMEMONet()
	ch := make(chan Event, 64)
	cfg := testConfig()
	cfg.OnEvent = func(e Event) { ch <- e }
	c, peer, d := netClient(t, n, cfg)
	joinRoom(t, c, peer, d, ch, "muc_nonanonymous", "muc_membersonly")
	drainAdminIQ(t, peer, d, nil, nil, []string{memberItem(omemoBob, "member")})

	bob, _ := n.add(t, omemoBob, nil, 0)
	meet(t, c.omemo, omemoV2, bob)
	freshList(c, omemoBob)

	rejoinNow(c)
	id, err := c.SendRoomEncrypted(context.Background(), testRoom, "hi", nil)
	if err != nil {
		t.Fatal(err)
	}
	if ids := outboxIDs(t, c); !slices.Equal(ids, []string{id}) {
		t.Fatalf("outbox %v, want [%s]", ids, id)
	}
	stored, err := c.store.get([]byte(outboxNS), []byte(id))
	if err != nil || len(stored) < 8 {
		t.Fatalf("outbox get: %v, raw %x", err, stored)
	}
	var heldMsg peerMsg
	if err := xml.Unmarshal(stored[8:], &heldMsg); err != nil {
		t.Fatal(err)
	}
	heldKids := msgChildren(t, heldMsg.Inner)
	hi := slices.IndexFunc(heldKids, func(k msgChild) bool { return k.name.Local == "encrypted" })
	if hi < 0 {
		t.Fatalf("no encrypted child held in outbox %q", heldMsg.Inner)
	}
	var wantEnc omemo.Encrypted
	if err := xml.Unmarshal(heldKids[hi].raw, &wantEnc); err != nil {
		t.Fatal(err)
	}

	q := readIQ(t, d, "http://jabber.org/protocol/disco#info")
	replyIQ(t, peer, q, "result", roomInfo("muc_nonanonymous", "muc_membersonly"))
	readEl(t, d, "presence")
	writeRaw(t, peer, selfPres)
	nextEvent[RoomJoined](t, ch)

	var m peerMsg
	for {
		var el peerEl
		if err := d.Decode(&el); err != nil {
			t.Fatal(err)
		}
		if el.XMLName.Local == "message" {
			m = peerMsg{ID: el.ID, To: el.To, Type: el.Type, Inner: el.Inner}
			break
		}
		if el.XMLName.Local != "iq" {
			continue
		}
		writeRaw(t, peer, `<iq xmlns="jabber:client" type="result" id="`+el.ID+`" from="`+testRoom+
			`"><query xmlns="http://jabber.org/protocol/muc#admin"></query></iq>`)
	}
	if m.ID != id || !strings.Contains(m.Inner, "urn:xmpp:delay") {
		t.Fatalf("resent message %+v, want id %s with a delay", m, id)
	}
	kids := msgChildren(t, m.Inner)
	i := slices.IndexFunc(kids, func(k msgChild) bool { return k.name.Local == "encrypted" })
	if i < 0 {
		t.Fatalf("no encrypted child in resent %q", m.Inner)
	}
	var gotEnc omemo.Encrypted
	if err := xml.Unmarshal(kids[i].raw, &gotEnc); err != nil {
		t.Fatal(err)
	}

	if !reflect.DeepEqual(gotEnc, wantEnc) {
		t.Fatalf("resent encrypted %+v, want the outbox content %+v", gotEnc, wantEnc)
	}
}

func TestXEP0384_5_8_RoomPMSend(t *testing.T) {
	t.Parallel()
	eachVersion(t, func(t *testing.T, v Version) {
		n := newOMEMONet()
		ch := make(chan Event, 64)
		cfg := testConfig()
		cfg.OnEvent = func(e Event) { ch <- e }
		c, peer, d := netClient(t, n, cfg)
		joinRoom(t, c, peer, d, ch, "muc_nonanonymous")
		writeRaw(t, peer, roomPres("bob", "", `<item affiliation="member" role="participant" jid="`+omemoBob+`/x"/>`))
		nextEvent[OccupantChanged](t, ch)

		bob, _ := n.add(t, omemoBob, nil, 0)
		own2, _ := n.add(t, c.omemo.bare, nil, 0)
		meet(t, c.omemo, v, bob)
		meet(t, c.omemo, v, own2)
		freshList(c, omemoBob)

		sendCh := async(func() (string, error) { return c.SendEncrypted(context.Background(), testRoom+"/bob", "hi", nil) })
		var m peerMsg
		if err := d.Decode(&m); err != nil {
			t.Fatal(err)
		}
		id, err := wait(t, sendCh)
		if err != nil {
			t.Fatal(err)
		}
		if m.ID != id || m.To != testRoom+"/bob" || m.Type != "chat" {
			t.Fatalf("message %+v, want id %s to %s type chat", m, id, testRoom+"/bob")
		}
		kids := msgChildren(t, m.Inner)
		got := childNames(kids)
		for _, want := range []string{muc.NSUser + " x", nsSID + " origin-id"} {
			if !slices.Contains(got, want) {
				t.Fatalf("children %q, want %q", got, want)
			}
		}
		if slices.Contains(got, nsMarkers+" markable") {
			t.Fatalf("children %q, want no markable (XEP-0333 4.1: never a MUC PM)", got)
		}
		ns := nsOf(v)
		i := slices.IndexFunc(kids, func(k msgChild) bool { return k.name.Space == ns && k.name.Local == "encrypted" })
		if i < 0 {
			t.Fatalf("no encrypted child in %q", m.Inner)
		}
		var enc omemo.Encrypted
		if v == omemoV2 {
			err = xml.Unmarshal(kids[i].raw, &enc)
		} else {
			enc, err = omemo.ParseAxolotlElement(kids[i].raw)
		}
		if err != nil {
			t.Fatal(err)
		}

		var got2 []string
		for _, k := range enc.Keys {
			for _, key := range k.Key {
				got2 = append(got2, fmt.Sprintf("%s/%d", k.JID, key.RID))
			}
		}
		slices.Sort(got2)
		want2 := []string{fmt.Sprintf("%s/%d", omemoBob, bob.own.DeviceID), fmt.Sprintf("%s/%d", c.omemo.bare, own2.own.DeviceID)}
		if v != omemoV2 {
			want2 = []string{fmt.Sprintf("/%d", bob.own.DeviceID), fmt.Sprintf("/%d", own2.own.DeviceID)}
		}
		slices.Sort(want2)
		if !slices.Equal(got2, want2) {
			t.Fatalf("keys %q, want %q", got2, want2)
		}
		in := omemoIn{Sender: c.omemo.bare, From: c.jid.String(), To: testRoom + "/bob", Sent: time.Now(), GroupChat: false,
			Elements: map[string][][]byte{ns: {kids[i].raw}}}
		r, err := bob.decrypt(in)
		if err != nil {
			t.Fatal(err)
		}
		if want := `<body xmlns="jabber:client">hi</body>`; v == omemoV2 && string(r.Children) != want {
			t.Fatalf("children %q, want %q", r.Children, want)
		}
		noMsgOut(t, peer, d)
		noIQ(t, peer, d)
	})
}

func TestXEP0384_5_8_RoomPMErrors(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name  string
		setup func(t *testing.T, c *Client, peer net.Conn, d *xml.Decoder, ch chan Event)
		want  error
	}{
		{"anonymous", func(t *testing.T, c *Client, peer net.Conn, d *xml.Decoder, ch chan Event) {
			joinRoom(t, c, peer, d, ch)
		}, ErrNotAllowed},
		{"unknown_occupant", func(t *testing.T, c *Client, peer net.Conn, d *xml.Decoder, ch chan Event) {
			joinRoom(t, c, peer, d, ch, "muc_nonanonymous")
		}, ErrUnknownSender},
		{"no_real_jid", func(t *testing.T, c *Client, peer net.Conn, d *xml.Decoder, ch chan Event) {
			joinRoom(t, c, peer, d, ch, "muc_nonanonymous")
			writeRaw(t, peer, roomPres("bob", "", `<item affiliation="member" role="participant"/>`))
			nextEvent[OccupantChanged](t, ch)
		}, ErrUnknownSender},
		{"not_joined", func(t *testing.T, c *Client, peer net.Conn, d *xml.Decoder, ch chan Event) {
			joinRoom(t, c, peer, d, ch, "muc_nonanonymous")
			writeRaw(t, peer, roomPres("bob", "", `<item affiliation="member" role="participant" jid="`+omemoBob+`/x"/>`))
			nextEvent[OccupantChanged](t, ch)
			rejoinNow(c)
		}, ErrNotJoined},
		{"left", func(t *testing.T, c *Client, peer net.Conn, d *xml.Decoder, ch chan Event) {

			joinRoom(t, c, peer, d, ch, "muc_nonanonymous")
			c.roomsMu.Lock()
			delete(c.rooms, testRoom)
			c.roomsMu.Unlock()
		}, ErrNotJoined},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			c, peer, d, ch, _ := roomClient(t)
			tc.setup(t, c, peer, d, ch)
			if _, err := c.SendEncrypted(context.Background(), testRoom+"/bob", "hi", nil); !errors.Is(err, tc.want) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
			noMsgOut(t, peer, d)
			noIQ(t, peer, d)
		})
	}
}

func TestXEP0384_5_8_RoomPMReceive(t *testing.T) {
	t.Parallel()
	eachVersion(t, func(t *testing.T, v Version) {
		r := newRecvTest(t, v, nil)
		joinRoom(t, r.c, r.peer, r.d, r.ch)
		bobJoins(t, r)
		raw := peerRoomStanza(t, r.bob, r.c.omemo.bare, r.c, "m-pm1", testRoom, "bob", []byte(omemoTestBody), omemoBob+"/x", r.c.jid.String(), false)
		raw = strings.Replace(raw, `type="groupchat"`, `type="chat"`, 1)
		raw = strings.Replace(raw, "</message>", `<active xmlns="http://jabber.org/protocol/chatstates"/></message>`, 1)
		writeRaw(t, r.peer, raw)
		e := nextMsg(t, r.ch)
		m, ok := e.(MessageReceived)
		if !ok || m.Type != "chat" || m.RoomSource != RoomSourcePrivate || m.JID != omemoBob || m.Body != "hello" || m.Device != r.bob.own.DeviceID {
			t.Fatalf("got %#v, want a decrypted room PM from %s", e, omemoBob)
		}
		r.c.mu.Lock()
		room, viaRoom := r.c.chatImplicit[testRoom]
		_, viaPeer := r.c.chatImplicit[omemoBob]
		r.c.mu.Unlock()
		if !viaRoom || !room || viaPeer {
			t.Fatalf("chatImplicit[testRoom]=%v chatImplicit[%s]=%v, want true, false", room, omemoBob, viaPeer)
		}
	})
}

func TestXEP0384_5_8_RoomPMUnknownSender(t *testing.T) {
	t.Parallel()
	eachVersion(t, func(t *testing.T, v Version) {
		r := newRecvTest(t, v, nil)
		joinRoom(t, r.c, r.peer, r.d, r.ch)

		raw := peerRoomStanza(t, r.bob, r.c.omemo.bare, r.c, "m-pm2", testRoom, "bob", []byte(omemoTestBody), omemoBob+"/x", r.c.jid.String(), false)
		raw = strings.Replace(raw, `type="groupchat"`, `type="chat"`, 1)
		writeRaw(t, r.peer, raw)
		e := nextMsg(t, r.ch)
		df, ok := e.(DecryptFailed)
		if !ok || df.Type != "chat" || df.RoomSource != RoomSourcePrivate || df.JID != "" {
			t.Fatalf("got %#v, want DecryptFailed Type chat, RoomSource private, no JID", e)
		}
		if !errors.Is(df.Err, ErrUnknownSender) {
			t.Fatalf("err %v, want ErrUnknownSender", df.Err)
		}
		r.quiet(t)
	})
}

func TestXEP0384_5_5_1_RoomPMNoTo(t *testing.T) {
	t.Parallel()
	r := newRecvTest(t, omemoV2, nil)
	joinRoom(t, r.c, r.peer, r.d, r.ch, "muc_nonanonymous")
	bobJoins(t, r)
	meet(t, r.c.omemo, omemoV2, r.bob)
	freshList(r.c, omemoBob)

	sendCh := async(func() (string, error) { return r.c.SendEncrypted(context.Background(), testRoom+"/bob", "hi", nil) })
	var m peerMsg
	if err := r.d.Decode(&m); err != nil {
		t.Fatal(err)
	}
	if _, err := wait(t, sendCh); err != nil {
		t.Fatal(err)
	}
	kids := msgChildren(t, m.Inner)
	ns := nsOf(omemoV2)
	i := slices.IndexFunc(kids, func(k msgChild) bool { return k.name.Space == ns && k.name.Local == "encrypted" })
	if i < 0 {
		t.Fatalf("no encrypted child in %q", m.Inner)
	}
	in := omemoIn{Sender: r.c.omemo.bare, From: r.c.jid.String(), To: testRoom, Sent: time.Now(), GroupChat: true,
		Elements: map[string][][]byte{ns: {kids[i].raw}}}
	if _, err := r.bob.decrypt(in); !errors.Is(err, sce.ErrToMismatch) {
		t.Fatalf("groupchat decrypt err = %v, want sce.ErrToMismatch", err)
	}

	raw := peerRoomStanza(t, r.bob, r.c.omemo.bare, r.c, "m-pm3", testRoom, "bob", []byte(omemoTestBody), omemoBob+"/x", testRoom, true)
	raw = strings.Replace(raw, `type="groupchat"`, `type="chat"`, 1)
	writeRaw(t, r.peer, raw)
	e := nextMsg(t, r.ch)
	df, ok := e.(DecryptFailed)
	if !ok || !errors.Is(df.Err, sce.ErrToMismatch) {
		t.Fatalf("got %#v, want DecryptFailed wrapping sce.ErrToMismatch", e)
	}
}

func TestXEP0384_5_8_RoomPMSentCarbon(t *testing.T) {
	t.Parallel()
	r := newRecvTest(t, omemoV2, nil)
	joinRoom(t, r.c, r.peer, r.d, r.ch, "muc_nonanonymous")
	bobJoins(t, r)
	own := r.c.omemo
	twin, _ := r.n.add(t, own.bare, nil, 0)
	meet(t, twin, omemoV2, r.bob)
	meet(t, twin, omemoV2, own)
	if _, _, err := own.st.applyDeviceList(own.bare, omemoV2, listed(own.own.DeviceID, twin.own.DeviceID), 0); err != nil {
		t.Fatal(err)
	}
	trustPeer(t, own, twin, trustTrusted)
	elems, skips, err := twin.encrypt(t.Context(), []string{omemoBob}, []byte(omemoTestBody), own.bare+"/other", testRoom+"/bob", false, nil)
	if err != nil {
		t.Fatalf("encrypt: %v, skips %+v", err, skips)
	}
	out := parseOut(t, twin, elems, nil)
	inner := `<message xmlns="jabber:client" id="pm-c1" type="chat" from="` + own.bare + `/other" to="` + testRoom + `/bob"><body>` + omemoFallbackBody + `</body>` +
		string(out.raw[out.ns[0]][0]) + `<encryption xmlns="` + nsEME + `" namespace="` + out.ns[0] + `"/><x xmlns="http://jabber.org/protocol/muc#user"/></message>`
	feed(t, r.c, carbon("sent", "", "", inner))
	e := nextMsg(t, r.ch)
	m, ok := e.(MessageReceived)
	if !ok || !m.Sent || m.Body != "hello" || m.JID != omemoBob || m.RoomSource != RoomSourcePrivate || m.Device != twin.own.DeviceID || m.Version != omemoV2 {
		t.Fatalf("got %#v, want a sent carbon room PM from %s", e, omemoBob)
	}
}
