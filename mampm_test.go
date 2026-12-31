// SPDX-License-Identifier: AGPL-3.0-only

package bisat

import (
	"strings"
	"testing"
)

func TestXEP0045_7_5_CatchUpRoomPM(t *testing.T) {
	t.Parallel()
	m := newMAMTest(t, nil)
	r := fakeRoom(t, m.c, testRoom, nsSID, nsOccupantID)
	m.c.roomsMu.Lock()
	r.occupants["bob"] = Occupant{JID: "bob@example.net/x", OccupantID: "occ-bob"}
	m.c.roomsMu.Unlock()
	setRec(t, m.c, mamRec{Top: "r0", TopTime: minute(0)})
	done := runCatchup(m.c, false)
	inner := `<message xmlns="jabber:client" type="chat" id="m-p1" from="` + testRoom + `/bob" to="alice@example.net/phone"><body>pm</body><x xmlns="http://jabber.org/protocol/muc#user"/><occupant-id xmlns="urn:xmpp:occupant-id:0" id="occ-bob"/></message>`
	answer(t, m.peer, readMAM(t, m.d), []mamRes{{"p1", stamp(1), inner}}, true)
	got := nextEvent[MessageReceived](t, m.ch)
	if got.Body != "pm" || got.RoomSource != RoomSourcePrivate || got.Source != SourceCatchUp ||
		got.StanzaID != "p1" || !got.Delay.Equal(minute(1)) || got.JID != "bob@example.net" ||
		got.OccupantID != "occ-bob" || got.Sent {
		t.Fatalf("got %+v, want Body pm RoomSource private Source catchup StanzaID p1 Delay %v JID bob@example.net OccupantID occ-bob Sent false",
			got, minute(1))
	}
	waitDone(t, done)
}

func TestXEP0045_7_5_CatchUpSentRoomPM(t *testing.T) {
	t.Parallel()
	m := newMAMTest(t, nil)
	r := fakeRoom(t, m.c, testRoom, nsSID, nsOccupantID)
	m.c.roomsMu.Lock()
	r.occupants["bob"] = Occupant{JID: "bob@example.net/x", OccupantID: "occ-bob"}
	m.c.roomsMu.Unlock()
	setRec(t, m.c, mamRec{Top: "r0", TopTime: minute(0)})
	done := runCatchup(m.c, false)
	inner := `<message xmlns="jabber:client" type="chat" id="m-p2" from="alice@example.net/laptop" to="` + testRoom + `/bob"><body>sent-pm</body><x xmlns="http://jabber.org/protocol/muc#user"/></message>`
	answer(t, m.peer, readMAM(t, m.d), []mamRes{{"p2", stamp(2), inner}}, true)
	got := nextEvent[MessageReceived](t, m.ch)
	if !got.Sent || got.RoomSource != RoomSourcePrivate || got.To != testRoom+"/bob" || got.Source != SourceCatchUp {
		t.Fatalf("got %+v, want Sent RoomSource private To %s Source catchup", got, testRoom+"/bob")
	}
	waitDone(t, done)
}

func TestMAM_CatchUpMUCUserDropped(t *testing.T) {
	t.Parallel()
	m := newMAMTest(t, nil)
	fakeRoom(t, m.c, testRoom, nsSID, nsOccupantID)
	setRec(t, m.c, mamRec{Top: "r0", TopTime: minute(0)})
	done := runCatchup(m.c, false)
	status := `<message xmlns="jabber:client" type="normal" id="m-s1" from="` + testRoom + `" to="alice@example.net/phone"><x xmlns="http://jabber.org/protocol/muc#user"/></message>`
	other := `<message xmlns="jabber:client" type="chat" id="m-o1" from="other@conference.example.net/bob" to="alice@example.net/phone"><body>hi</body><x xmlns="http://jabber.org/protocol/muc#user"/></message>`
	answer(t, m.peer, readMAM(t, m.d), []mamRes{{"s1", stamp(1), status}, {"o1", stamp(2), other}, res("r3", 3)}, true)
	if got := bodies(t, m.ch, 1); got != "r3" {
		t.Fatalf("bodies %q, want r3", got)
	}
	waitDone(t, done)
	noMsg(t, m.ch)
	if n := strings.Count(m.log.String(), "event=mam_result_dropped reason=muc"); n != 2 {
		t.Fatalf("mam_result_dropped reason=muc lines %d, want 2", n)
	}
}
