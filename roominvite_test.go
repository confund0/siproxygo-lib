// SPDX-License-Identifier: AGPL-3.0-only

package bisat

import (
	"context"
	"encoding/xml"
	"errors"
	"net"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"
)

func directInvite(attrs string) string {
	return `<message xmlns="jabber:client" from="bob@example.net/pc" to="alice@example.net/phone" id="d1">` +
		`<x xmlns="jabber:x:conference" ` + attrs + `/></message>`
}

func mediatedInvite(from, typ, x string) string {
	if typ != "" {
		typ = ` type="` + typ + `"`
	}
	return `<message xmlns="jabber:client" from="` + from + `" to="alice@example.net/phone" id="i1"` + typ + `>` +
		`<x xmlns="http://jabber.org/protocol/muc#user">` + x + `</x><body>bob invites you</body></message>`
}

func answerCheck(t *testing.T, peer net.Conn, d *xml.Decoder, room, info string) {
	t.Helper()
	q := readIQ(t, d, "disco#info")
	if q.To != room {
		t.Fatalf("invite check disco#info to %q, want %q", q.To, room)
	}
	replyIQ(t, peer, q, "result", info)
}

func inviteClient(t *testing.T) (*Client, net.Conn, *xml.Decoder, chan Event, *lockedBuf) {
	t.Helper()
	c, peer, d, ch, log := roomClient(t)
	c.mu.Lock()
	c.contacts["bob@example.net"] = "both"
	c.mu.Unlock()
	return c, peer, d, ch, log
}

func noInvite(t *testing.T, ch <-chan Event) {
	t.Helper()
	timer := time.NewTimer(50 * time.Millisecond)
	defer timer.Stop()
	for {
		select {
		case e := <-ch:
			if _, ok := e.(RoomInvite); ok {
				t.Fatalf("got %+v, want no RoomInvite", e)
			}
		case <-timer.C:
			return
		}
	}
}

func TestXEP0249_2_DirectInviteBadJIDDropped(t *testing.T) {
	t.Parallel()
	_, peer, _, ch, log := inviteClient(t)
	for _, attrs := range []string{``, `jid="room@conference.example.net/nick"`, `jid="conference.example.net"`, `jid="@@"`} {
		writeRaw(t, peer, directInvite(attrs))
	}
	waitLog(t, log, "reason=bad_jid", 4)
	noInvite(t, ch)
}

func TestXEP0249_2_DirectInviteFields(t *testing.T) {
	t.Parallel()
	_, peer, d, ch, _ := inviteClient(t)
	writeRaw(t, peer, directInvite(`jid="`+testRoom+`" password="pw" reason="come" continue="true" thread="t1"`))
	answerCheck(t, peer, d, testRoom, roomInfo("http://jabber.org/protocol/muc"))
	want := RoomInvite{Room: testRoom, From: "bob@example.net/pc", Reason: "come", Password: "pw", Thread: "t1", Continue: true, Direct: true}
	if got := waitEvent(t, ch); !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v, want %+v", got, want)
	}
	noEvent(t, ch)
}

func TestXEP0249_2_ContinueBoolean(t *testing.T) {
	t.Parallel()
	_, peer, d, ch, _ := inviteClient(t)
	for i, tc := range []struct {
		v    string
		want bool
	}{{"1", true}, {"true", true}, {"0", false}, {"false", false}} {
		room := "r" + string(rune('a'+i)) + "@conference.example.net"
		writeRaw(t, peer, directInvite(`jid="`+room+`" continue="`+tc.v+`"`))
		answerCheck(t, peer, d, room, roomInfo("http://jabber.org/protocol/muc"))
		if got := nextEvent[RoomInvite](t, ch); got.Room != room || got.Continue != tc.want {
			t.Errorf("continue=%q: got %+v, want Continue %v", tc.v, got, tc.want)
		}
	}
}

func TestXEP0249_3_FeatureAdvertised(t *testing.T) {
	t.Parallel()
	c, _ := handlerClient(t)
	out := feedOut(t, c, `<iq xmlns="jabber:client" type="get" id="d1" from="bob@example.net/pc" to="alice@example.net/phone"><query xmlns="http://jabber.org/protocol/disco#info"/></iq>`)
	if !strings.Contains(out, `var="jabber:x:conference"`) {
		t.Fatalf("disco#info reply %s, want jabber:x:conference", out)
	}
}

func TestXEP0249_4_OneInvitePerRoom(t *testing.T) {
	t.Parallel()
	c, peer, d, ch, log := inviteClient(t)

	invite := func(n int) {
		t.Helper()
		id := func(s, id string) string { return strings.Replace(s, `id="`, `id="`+strconv.Itoa(n)+id, 1) }

		writeRaw(t, peer, id(mediatedInvite(testRoom, "", `<invite from="bob@example.net/pc"/>`), "m"))
		if got := nextEvent[RoomInvite](t, ch); got.Room != testRoom || got.Direct || !got.Unchecked {
			t.Fatalf("got %+v, want the mediated invite, unchecked", got)
		}
		writeRaw(t, peer, id(directInvite(`jid="`+testRoom+`"`), "a"))
		waitLog(t, log, "reason=repeat", n+1)
		writeRaw(t, peer, id(directInvite(`jid="`+testRoom+`"`), "b"))
		waitLog(t, log, "reason=repeat", n+2)
		noEvent(t, ch)
	}
	invite(0)

	res := async(func() (struct{}, error) {
		return struct{}{}, c.DeclineInvite(context.Background(), testRoom, "bob@example.net/pc", "")
	})
	readEl(t, d, "message")
	if _, err := wait(t, res); err != nil {
		t.Fatal(err)
	}
	invite(2)

	c.mu.Lock()
	c.roomsSession(false)
	c.mu.Unlock()
	invite(4)
}

func TestXEP0249_4_DismissInvite(t *testing.T) {
	t.Parallel()
	c, peer, d, ch, log := inviteClient(t)
	if err := c.DismissInvite(testRoom); err != nil {
		t.Fatalf("nothing pending: %v, want nil", err)
	}
	writeRaw(t, peer, directInvite(`jid="`+testRoom+`"`))
	answerCheck(t, peer, d, testRoom, roomInfo("http://jabber.org/protocol/muc"))
	nextEvent[RoomInvite](t, ch)
	if err := c.DismissInvite(testRoom); err != nil {
		t.Fatalf("pending: %v, want nil", err)
	}

	writeRaw(t, peer, strings.Replace(directInvite(`jid="`+testRoom+`"`), `id="d1"`, `id="d2"`, 1))

	answerCheck(t, peer, d, testRoom, roomInfo("http://jabber.org/protocol/muc"))
	nextEvent[RoomInvite](t, ch)
	waitLog(t, log, "event=invite_dismissed", 2)
	waitLog(t, log, "pending=true", 1)
}

func TestXEP0249_4_DismissDuringCheck(t *testing.T) {
	t.Parallel()
	c, peer, d, ch, log := inviteClient(t)
	room := "stale@conference.example.net"
	writeRaw(t, peer, directInvite(`jid="`+room+`"`))
	q := readIQ(t, d, "disco#info")
	if err := c.DismissInvite(room); err != nil {
		t.Fatal(err)
	}
	replyIQ(t, peer, q, "result", roomInfo("http://jabber.org/protocol/muc"))
	waitLog(t, log, "reason=stale", 1)
	noInvite(t, ch)
}

func TestXEP0249_4_InviteToJoinedRoomDiscarded(t *testing.T) {
	t.Parallel()
	c, peer, d, ch, log := inviteClient(t)
	startRoomPinger(c, time.Hour, 5*time.Second)
	joinRoom(t, c, peer, d, ch)
	writeRaw(t, peer, directInvite(`jid="`+testRoom+`"`))
	if q := readIQ(t, d, "urn:xmpp:ping"); q.To != testRoom+"/alice" {
		t.Fatalf("ping to %q, want our occupant JID", q.To)
	}
	noEvent(t, ch)
	waitLog(t, log, "reason=joined", 1)
}

func TestXEP0249_DirectInviteFromRoomDropped(t *testing.T) {
	t.Parallel()
	c, peer, d, ch, log := inviteClient(t)
	joinRoom(t, c, peer, d, ch)
	writeRaw(t, peer, `<message xmlns="jabber:client" from="`+testRoom+`/bob" to="alice@example.net/phone" id="d1">`+
		`<x xmlns="jabber:x:conference" jid="other@conference.example.net"/></message>`)
	waitLog(t, log, "reason=from_room", 1)
	writeRaw(t, peer, `<message xmlns="jabber:client" type="groupchat" from="bob@example.net/pc" to="alice@example.net/phone" id="d2">`+
		`<x xmlns="jabber:x:conference" jid="other@conference.example.net"/></message>`)
	waitLog(t, log, "reason=not_joined", 1)
	noInvite(t, ch)
}

func TestXEP0045_7_8_2_MediatedInviteReceived(t *testing.T) {
	t.Parallel()
	_, peer, _, ch, _ := inviteClient(t)
	writeRaw(t, peer, mediatedInvite(testRoom, "normal", `<invite from="bob@example.net/pc"><reason>hi</reason><continue thread="t1"/></invite><password>pw</password>`))

	want := RoomInvite{Room: testRoom, From: "bob@example.net/pc", Reason: "hi", Password: "pw", Thread: "t1", Continue: true, Unchecked: true}
	if got := waitEvent(t, ch); !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v, want %+v", got, want)
	}

	noEvent(t, ch)

	writeRaw(t, peer, mediatedInvite("other@conference.example.net/carol", "", `<invite from="bob@example.net/pc"/>`))
	writeRaw(t, peer, mediatedInvite("other@conference.example.net", "groupchat", `<invite from="bob@example.net/pc"/>`))
	noInvite(t, ch)
}

func TestXEP0045_7_8_2_InviteToRoom(t *testing.T) {
	t.Parallel()
	c, peer, d, ch, _ := inviteClient(t)
	if err := c.InviteToRoom(context.Background(), testRoom, "bob@example.net/pc", "hi"); !errors.Is(err, ErrNotJoined) {
		t.Fatalf("not joined: %v, want ErrNotJoined", err)
	}
	joinRoom(t, c, peer, d, ch)
	res := async(func() (struct{}, error) {
		return struct{}{}, c.InviteToRoom(context.Background(), testRoom, "bob@example.net/pc", "hi")
	})
	m := readEl(t, d, "message")
	if _, err := wait(t, res); err != nil {
		t.Fatal(err)
	}
	if m.To != testRoom || m.Type != "normal" {
		t.Fatalf("message to %q type %q, want the bare room, type normal", m.To, m.Type)
	}
	for _, want := range []string{`<x xmlns="http://jabber.org/protocol/muc#user">`, `<invite to="bob@example.net">`, `<reason>hi</reason>`} {
		if !strings.Contains(m.Inner, want) {
			t.Errorf("invite %s: no %s", m.Inner, want)
		}
	}
}

func TestXEP0045_7_8_2_DeclineInvite(t *testing.T) {
	t.Parallel()
	c, _, d, _, _ := inviteClient(t)
	decline := func(inviter, reason string) peerEl {
		t.Helper()
		res := async(func() (struct{}, error) {
			return struct{}{}, c.DeclineInvite(context.Background(), testRoom, inviter, reason)
		})
		m := readEl(t, d, "message")
		if _, err := wait(t, res); err != nil {
			t.Fatal(err)
		}
		return m
	}
	m := decline("bob@example.net/pc", "busy")

	if m.To != testRoom || m.Type != "normal" {
		t.Fatalf("decline to %q type %q, want the bare room, type normal", m.To, m.Type)
	}
	if want := `<x xmlns="http://jabber.org/protocol/muc#user"><decline to="bob@example.net/pc"><reason>busy</reason></decline></x>`; m.Inner != want {
		t.Fatalf("decline %s, want %s", m.Inner, want)
	}
	if m := decline("bob@example.net", ""); strings.Contains(m.Inner, "reason") {
		t.Fatalf("decline %s, want no reason", m.Inner)
	}
}

func TestXEP0045_7_8_2_DeclineReceived(t *testing.T) {
	t.Parallel()
	c, peer, d, ch, _ := inviteClient(t)
	joinRoom(t, c, peer, d, ch)
	feed(t, c, mediatedInvite(testRoom, "", `<decline from="bob@example.net/pc"><reason>no</reason></decline>`))
	want := RoomDeclined{Room: testRoom, From: "bob@example.net/pc", Reason: "no"}
	if got := waitEvent(t, ch); got != want {
		t.Fatalf("got %+v, want %+v", got, want)
	}
	noEvent(t, ch)
}

func TestXEP0045_7_8_2_DeclineFromOtherRoomDropped(t *testing.T) {
	t.Parallel()
	c, ch := handlerClient(t)

	feed(t, c, mediatedInvite(testRoom, "", `<decline from="bob@example.net/pc"><reason>no</reason></decline>`))
	noEvent(t, ch)
}

func TestXEP0249_2_DirectInviteWithEmptyMUCUser(t *testing.T) {
	t.Parallel()
	_, peer, d, ch, _ := inviteClient(t)

	writeRaw(t, peer, `<message xmlns="jabber:client" from="bob@example.net" to="alice@example.net/phone" id="d1">`+
		`<x xmlns="http://jabber.org/protocol/muc#user"/><x xmlns="jabber:x:conference" jid="`+testRoom+`"/></message>`)
	answerCheck(t, peer, d, testRoom, roomInfo("http://jabber.org/protocol/muc"))
	if got := nextEvent[RoomInvite](t, ch); got.Room != testRoom || !got.Direct {
		t.Fatalf("got %+v, want the direct invite", got)
	}
}

func TestXEP0249_2_DirectInviteSend(t *testing.T) {
	t.Parallel()
	c, _, d, _, _ := inviteClient(t)
	res := async(func() (struct{}, error) {
		return struct{}{}, c.DirectInvite(context.Background(), testRoom, "bob@example.net", "pw", "hi")
	})
	m := readEl(t, d, "message")
	if _, err := wait(t, res); err != nil {
		t.Fatal(err)
	}
	if m.To != "bob@example.net" || m.Type != "normal" {
		t.Fatalf("message to %q type %q, want bob@example.net, type normal", m.To, m.Type)
	}
	if want := `<x xmlns="jabber:x:conference" jid="room@conference.example.net" password="pw" reason="hi">`; !strings.Contains(m.Inner, want) {
		t.Errorf("invite %s: no %s", m.Inner, want)
	}
	if strings.Contains(m.Inner, "urn:xmpp:hints") {
		t.Errorf("invite %s: unwanted hints", m.Inner)
	}

	res2 := async(func() (struct{}, error) {
		return struct{}{}, c.DirectInvite(context.Background(), testRoom, "bob@example.net", "", "")
	})
	m2 := readEl(t, d, "message")
	if _, err := wait(t, res2); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(m2.Inner, "password") || strings.Contains(m2.Inner, "reason") {
		t.Errorf("invite %s: unwanted password/reason", m2.Inner)
	}
}

func TestXEP0334_4_3_NoCopyOnlyFullJID(t *testing.T) {
	t.Parallel()
	c, _, d, _, _ := inviteClient(t)
	res := async(func() (struct{}, error) {
		return struct{}{}, c.DirectInvite(context.Background(), testRoom, "bob@example.net/pc", "pw", "hi")
	})
	m := readEl(t, d, "message")
	if _, err := wait(t, res); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`<no-store xmlns="urn:xmpp:hints">`, `<no-copy xmlns="urn:xmpp:hints">`} {
		if !strings.Contains(m.Inner, want) {
			t.Errorf("invite %s: no %s", m.Inner, want)
		}
	}

	resBare := async(func() (struct{}, error) {
		return struct{}{}, c.DirectInvite(context.Background(), testRoom, "bob@example.net", "pw", "hi")
	})
	mBare := readEl(t, d, "message")
	if _, err := wait(t, resBare); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(mBare.Inner, "urn:xmpp:hints") {
		t.Errorf("invite %s: unwanted hints to a bare JID", mBare.Inner)
	}
}

func TestXEP0249_2_DirectInviteBadArgs(t *testing.T) {
	t.Parallel()
	c, _, _, _, _ := inviteClient(t)
	ctx := context.Background()
	if err := c.DirectInvite(ctx, "room@conference.example.net/nick", "bob@example.net", "", ""); !errors.Is(err, ErrInvalidArgument) {
		t.Errorf("room with a resourcepart: err = %v, want ErrInvalidArgument", err)
	}
	if err := c.DirectInvite(ctx, "conference.example.net", "bob@example.net", "", ""); !errors.Is(err, ErrInvalidArgument) {
		t.Errorf("room without a localpart: err = %v, want ErrInvalidArgument", err)
	}
	if err := c.DirectInvite(ctx, testRoom, "@@", "", ""); !errors.Is(err, ErrInvalidArgument) {
		t.Errorf("bad to: err = %v, want ErrInvalidArgument", err)
	}

	hc, _ := handlerClient(t)
	if err := hc.DirectInvite(ctx, testRoom, "bob@example.net", "", ""); !errors.Is(err, ErrNotConnected) {
		t.Errorf("no session: err = %v, want ErrNotConnected", err)
	}
}

func TestXEP0249_InviteNotRoomDropped(t *testing.T) {
	t.Parallel()
	_, peer, d, ch, log := inviteClient(t)
	room := "carol@example.net"
	writeRaw(t, peer, directInvite(`jid="`+room+`"`))
	answerCheck(t, peer, d, room, `<query xmlns="http://jabber.org/protocol/disco#info">`+
		`<identity category="account" type="registered"/></query>`)
	waitLog(t, log, "reason=not_room", 1)
	noInvite(t, ch)

	writeRaw(t, peer, directInvite(`jid="`+room+`"`))
	answerCheck(t, peer, d, room, roomInfo())
	waitLog(t, log, "reason=not_room", 2)
	noInvite(t, ch)

	writeRaw(t, peer, directInvite(`jid="`+room+`"`))
	answerCheck(t, peer, d, room, `<query xmlns="http://jabber.org/protocol/disco#info">`+
		`<identity category="account" type="registered"/><feature var="http://jabber.org/protocol/muc"/></query>`)
	waitLog(t, log, "reason=not_room", 3)
	noInvite(t, ch)
}

func TestXEP0249_InviteCheckFailedDropped(t *testing.T) {
	t.Parallel()
	c, peer, d, ch, log := inviteClient(t)
	room := "nosuch@conference.example.net"
	writeRaw(t, peer, directInvite(`jid="`+room+`"`))
	q := readIQ(t, d, "disco#info")
	replyIQ(t, peer, q, "error", stanzaErr("cancel", "item-not-found"))
	waitLog(t, log, "reason=disco_failed", 1)
	noInvite(t, ch)

	c.mu.Lock()
	c.roomJoinTimeout = 50 * time.Millisecond
	c.mu.Unlock()
	room2 := "timeout@conference.example.net"
	writeRaw(t, peer, directInvite(`jid="`+room2+`"`))
	readIQ(t, d, "disco#info")
	waitLog(t, log, "reason=disco_failed", 2)
	noInvite(t, ch)
}

func TestXEP0249_InviteCheckStale(t *testing.T) {
	t.Parallel()
	c, peer, d, ch, log := inviteClient(t)
	room := "stale@conference.example.net"
	writeRaw(t, peer, directInvite(`jid="`+room+`"`))
	q := readIQ(t, d, "disco#info")
	res := async(func() (struct{}, error) {
		return struct{}{}, c.DeclineInvite(context.Background(), room, "bob@example.net", "")
	})
	readEl(t, d, "message")
	if _, err := wait(t, res); err != nil {
		t.Fatal(err)
	}
	replyIQ(t, peer, q, "result", roomInfo("http://jabber.org/protocol/muc"))
	waitLog(t, log, "reason=stale", 1)
	noInvite(t, ch)
}

func TestXEP0045_7_8_2_MediatedInviteNoLocalpartDropped(t *testing.T) {
	t.Parallel()
	_, peer, _, ch, log := inviteClient(t)
	writeRaw(t, peer, mediatedInvite("conference.example.net", "", `<invite from="bob@example.net/pc"/>`))
	waitLog(t, log, "reason=bad_jid", 1)
	noInvite(t, ch)
}

func TestXEP0249_InviteNoSessionDeferred(t *testing.T) {
	t.Parallel()
	c, peer, d, ch, log := inviteClient(t)
	c.mu.Lock()
	sess := c.sess
	c.sess = nil
	c.mu.Unlock()

	feed(t, c, directInvite(`jid="`+testRoom+`"`))
	waitLog(t, log, "event=invite_check_deferred", 1)
	noInvite(t, ch)

	c.mu.Lock()
	c.sess = sess
	c.sessCtx, c.sessStop = context.WithCancel(context.Background())
	c.roomsSession(true)
	c.mu.Unlock()
	answerCheck(t, peer, d, testRoom, roomInfo("http://jabber.org/protocol/muc"))
	if got := nextEvent[RoomInvite](t, ch); got.Room != testRoom || !got.Direct {
		t.Fatalf("got %+v, want the direct invite", got)
	}
	noEvent(t, ch)
}

func TestXEP0249_InviteCheckAfterResume(t *testing.T) {
	for _, resumed := range []bool{true, false} {
		t.Run(strconv.FormatBool(resumed), func(t *testing.T) {
			t.Parallel()
			c, peer, d, ch, log := inviteClient(t)
			writeRaw(t, peer, directInvite(`jid="`+testRoom+`"`))
			q1 := readIQ(t, d, "disco#info")

			c.mu.Lock()
			c.sessStop()
			c.sessCtx, c.sessStop = context.WithCancel(context.Background())
			c.mu.Unlock()
			waitLog(t, log, "event=invite_check_deferred", 1)

			c.mu.Lock()
			c.roomsSession(resumed)
			c.mu.Unlock()
			answerCheck(t, peer, d, testRoom, roomInfo("http://jabber.org/protocol/muc"))
			if got := nextEvent[RoomInvite](t, ch); got.Room != testRoom || !got.Direct {
				t.Fatalf("got %+v, want the direct invite", got)
			}

			replyIQ(t, peer, q1, "result", roomInfo("http://jabber.org/protocol/muc"))
			noInvite(t, ch)
		})
	}
}

func floodInvite(n int, room string) string {
	return strings.Replace(directInvite(`jid="`+room+`"`), `id="d1"`, `id="d`+strconv.Itoa(n)+`"`, 1)
}

func floodRoom(n int) string {
	return "flood" + strconv.Itoa(n) + "@conference.example.net"
}

func TestSec_Invite_CapDropsWhenAllPending(t *testing.T) {
	t.Parallel()
	c, peer, d, _, log := inviteClient(t)
	for i := 0; i < inviteMax; i++ {
		writeRaw(t, peer, floodInvite(i, floodRoom(i)))
		readIQ(t, d, "disco#info")
	}
	room50 := floodRoom(inviteMax)
	writeRaw(t, peer, floodInvite(inviteMax, room50))
	waitLog(t, log, "reason=full", 1)

	c.roomsMu.Lock()
	n := len(c.invited)
	_, has50 := c.invited[room50]
	c.roomsMu.Unlock()
	if n != inviteMax {
		t.Fatalf("len(c.invited) = %d, want %d", n, inviteMax)
	}
	if has50 {
		t.Fatalf("c.invited has an entry for the dropped room %s", room50)
	}
}

func TestSec_Invite_CapEvictsOldestDone(t *testing.T) {
	t.Parallel()
	_, peer, d, ch, log := inviteClient(t)
	for i := 0; i < inviteMax; i++ {
		room := floodRoom(i)
		writeRaw(t, peer, floodInvite(i, room))
		answerCheck(t, peer, d, room, roomInfo("http://jabber.org/protocol/muc"))
		nextEvent[RoomInvite](t, ch)
	}
	room50 := floodRoom(inviteMax)
	writeRaw(t, peer, floodInvite(inviteMax, room50))
	waitLog(t, log, "event=invite_evicted room="+floodRoom(0), 1)
	answerCheck(t, peer, d, room50, roomInfo("http://jabber.org/protocol/muc"))
	nextEvent[RoomInvite](t, ch)

	writeRaw(t, peer, floodInvite(inviteMax+1, floodRoom(0)))
	readIQ(t, d, "disco#info")
}

func TestSec_Invite_CapKeepsPending(t *testing.T) {
	t.Parallel()
	c, peer, d, ch, log := inviteClient(t)
	room0 := floodRoom(0)
	writeRaw(t, peer, floodInvite(0, room0))
	readIQ(t, d, "disco#info")

	for i := 1; i < inviteMax; i++ {
		room := floodRoom(i)
		writeRaw(t, peer, floodInvite(i, room))
		answerCheck(t, peer, d, room, roomInfo("http://jabber.org/protocol/muc"))
		nextEvent[RoomInvite](t, ch)
	}

	room50 := floodRoom(inviteMax)
	writeRaw(t, peer, floodInvite(inviteMax, room50))
	waitLog(t, log, "event=invite_evicted room="+floodRoom(1), 1)

	c.roomsMu.Lock()
	_, has0 := c.invited[room0]
	c.roomsMu.Unlock()
	if !has0 {
		t.Fatalf("c.invited has no entry for the pending room %s, want it kept", room0)
	}
}

func TestSec_Invite_StrangerNotChecked(t *testing.T) {
	t.Parallel()
	_, peer, _, ch, log := roomClient(t)
	writeRaw(t, peer, directInvite(`jid="`+testRoom+`"`))
	want := RoomInvite{Room: testRoom, From: "bob@example.net/pc", Direct: true, Unchecked: true}
	if got := waitEvent(t, ch); !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v, want %+v", got, want)
	}
	if strings.Contains(log.String(), "event=invite_check") {
		t.Fatalf("log has event=invite_check, want no room check for a stranger")
	}
	writeRaw(t, peer, directInvite(`jid="`+testRoom+`"`))
	waitLog(t, log, "reason=repeat", 1)
	noInvite(t, ch)
}

func TestSec_Invite_SubscriptionDecidesCheck(t *testing.T) {
	t.Parallel()
	for _, sub := range []string{"to", "none", "from"} {
		c, peer, d, ch, _ := roomClient(t)
		c.mu.Lock()
		c.contacts["bob@example.net"] = sub
		c.mu.Unlock()
		writeRaw(t, peer, directInvite(`jid="`+testRoom+`"`))
		if sub == "from" {
			answerCheck(t, peer, d, testRoom, roomInfo("http://jabber.org/protocol/muc"))
		}
		got := nextEvent[RoomInvite](t, ch)
		want := (sub == "from")
		if got.Unchecked == want {
			t.Fatalf("sub=%q: Unchecked = %v, want %v", sub, got.Unchecked, !want)
		}
	}
}

func TestSec_Invite_MediatedStrangerNotChecked(t *testing.T) {
	t.Parallel()
	_, peer, _, ch, log := roomClient(t)
	writeRaw(t, peer, mediatedInvite(testRoom, "", `<invite from="eve@example.net/x"/>`))
	want := RoomInvite{Room: testRoom, From: "eve@example.net/x", Unchecked: true}
	if got := waitEvent(t, ch); !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v, want %+v", got, want)
	}
	if strings.Contains(log.String(), "event=invite_check") {
		t.Fatalf("log has event=invite_check, want no room check for a stranger")
	}
}

func TestSec_Invite_MediatedSpoofedInviterUnchecked(t *testing.T) {
	t.Parallel()
	_, peer, _, ch, _ := inviteClient(t)
	writeRaw(t, peer, mediatedInvite("x@evil.example", "", `<invite from="bob@example.net/pc"/>`))
	if got := nextEvent[RoomInvite](t, ch); !got.Unchecked || got.Room != "x@evil.example" {
		t.Fatalf("got %+v, want an Unchecked invite to x@evil.example", got)
	}
}

func TestSec_Invite_UncheckedCapped(t *testing.T) {
	t.Parallel()
	c, peer, _, ch, log := roomClient(t)
	for i := 0; i < inviteMax+10; i++ {
		writeRaw(t, peer, strings.Replace(directInvite(`jid="`+floodRoom(i)+`"`), `id="d1"`, `id="d`+strconv.Itoa(i)+`"`, 1))
		nextEvent[RoomInvite](t, ch)
	}
	waitLog(t, log, "event=invite_evicted", 10)
	c.mu.Lock()
	c.roomsMu.Lock()
	n := len(c.invited)
	c.roomsMu.Unlock()
	c.mu.Unlock()
	if n > inviteMax {
		t.Fatalf("%d invites kept, want at most %d", n, inviteMax)
	}
}

func TestSec_Invite_UncheckedNoSession(t *testing.T) {
	t.Parallel()
	c, peer, _, ch, _ := roomClient(t)
	c.mu.Lock()
	sess := c.sess
	c.sess = nil
	c.mu.Unlock()
	defer func() {
		c.mu.Lock()
		c.sess = sess
		c.mu.Unlock()
	}()
	writeRaw(t, peer, directInvite(`jid="`+testRoom+`"`))
	if got := nextEvent[RoomInvite](t, ch); !got.Unchecked {
		t.Fatalf("got %+v, want Unchecked", got)
	}
	c.mu.Lock()
	c.roomsMu.Lock()
	p := c.invited[testRoom]
	c.roomsMu.Unlock()
	c.mu.Unlock()
	if p == nil || !p.done {
		t.Fatalf("entry %+v, want a done entry (no check on the next session)", p)
	}
}
