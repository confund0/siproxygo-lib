// SPDX-License-Identifier: AGPL-3.0-only

package bisat

import (
	"context"
	"encoding/json"
	"encoding/xml"
	"errors"
	"net"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/confund0/siproxygo-lib/internal/xmpp/history"
)

var roomBase = time.Now().UTC().Truncate(time.Minute).Add(-time.Hour)

func rmin(n int) time.Time { return roomBase.Add(time.Duration(n) * time.Minute) }

func rstamp(n int) string { return rmin(n).Format(time.RFC3339) }

func groupMsg(room, nick, id, inner string) string {
	return `<message xmlns="jabber:client" type="groupchat" id="` + id + `" from="` + room + `/` + nick +
		`" to="alice@example.net/phone">` + inner + `</message>`
}

func roomRes(id, nick string, n int) mamRes {
	return mamRes{id, rstamp(n), groupMsg(testRoom, nick, "m-"+id, `<body>`+id+`</body>`)}
}

func roomSID(id string) string {
	return `<stanza-id xmlns="urn:xmpp:sid:0" by="` + testRoom + `" id="` + id + `"/>`
}

func archiveJoin(t *testing.T, m *mamTest, o JoinOptions, features ...string) peerEl {
	t.Helper()
	if features == nil {
		features = []string{history.NS, nsSID}
	}
	res, p := joinStart(t, m.c, m.peer, m.d, o, features...)
	writeRaw(t, m.peer, selfPres)
	if _, err := wait(t, res); err != nil {
		t.Fatal(err)
	}
	nextEvent[RoomJoined](t, m.ch)
	return p
}

func fakeRoom(t *testing.T, c *Client, room string, features ...string) *mucRoom {
	t.Helper()
	j, err := roomJID(room)
	if err != nil {
		t.Fatal(err)
	}
	r := &mucRoom{jid: j, nick: "alice", state: RoomStateJoined, info: DiscoInfo{Features: features},
		occupants: map[string]Occupant{}, done: make(chan struct{}), gen: 1}
	c.roomsMu.Lock()
	c.rooms[room] = r
	c.roomsMu.Unlock()
	return r
}

func startRoomMAM(c *Client, r *mucRoom) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.roomsMu.Lock()
	defer c.roomsMu.Unlock()
	c.roomMAMStart(r)
}

func resumeRooms(c *Client) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.roomsSession(true)
}

func setRoomRec(t *testing.T, c *Client, room string, r mamRec) {
	t.Helper()
	v, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.store.batch([]Op{{NS: []byte(mamNS), Key: c.recKey(room), Value: v}}); err != nil {
		t.Fatal(err)
	}
}

func roomRec(t *testing.T, c *Client, room string) (mamRec, bool) {
	t.Helper()
	r, ok, err := c.loadRec(room)
	if err != nil {
		t.Fatal(err)
	}
	return r, ok
}

func wantRoomRec(t *testing.T, c *Client, room string, want mamRec) {
	t.Helper()
	got, ok := roomRec(t, c, room)
	if !ok || got.Top != want.Top || !got.TopTime.Equal(want.TopTime) || got.GapHigh != want.GapHigh ||
		got.GapLow != want.GapLow || !got.GapTime.Equal(want.GapTime) {
		t.Fatalf("record of %s %+v (ok %v), want %+v", room, got, ok, want)
	}
}

func noStanza(t *testing.T, peer net.Conn, d *xml.Decoder) {
	t.Helper()
	if err := peer.SetReadDeadline(time.Now().Add(200 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	var el peerEl
	if err := d.Decode(&el); err == nil {
		t.Fatalf("client wrote <%s to=%q>%s, want nothing", el.XMLName.Local, el.To, el.Inner)
	}
}

func openQueries(c *Client) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.mamOpen)
}

func TestXEP0313_8_2_RoomWrongFromIgnored(t *testing.T) {
	t.Parallel()
	m := newMAMTest(t, nil)
	archiveJoin(t, m, JoinOptions{})
	q := readMAM(t, m.d)

	writePeer(t, m.peer, resultMsg("evil@conference.example.net", q.QueryID, roomRes("x1", "bob", 1)),
		resultMsg("", q.QueryID, roomRes("x2", "bob", 2)),
		resultMsg(testRoom, q.QueryID, roomRes("r3", "bob", 3)),
		finIQ(q, `complete="true"`, "r3", "r3"))
	if got := bodies(t, m.ch, 1); got != "r3" {
		t.Fatalf("bodies %q, want r3", got)
	}
	waitLog(t, m.log, "event=mam_result_dropped reason=from", 2)
	waitFor(t, "record", func() bool { r, ok := roomRec(t, m.c, testRoom); return ok && r.Top == "r3" })
}

func TestXEP0313_8_2_TwoOpenQueries(t *testing.T) {
	t.Parallel()
	m := newMAMTest(t, nil)
	r := fakeRoom(t, m.c, testRoom, history.NS)
	acct := runCatchup(m.c, false)
	startRoomMAM(m.c, r)
	qa, qr := readMAM(t, m.d), readMAM(t, m.d)
	if qa.To != "" {
		qa, qr = qr, qa
	}
	if qa.To != "" || qr.To != testRoom {
		t.Fatalf("queries to %q and %q, want our account and the room", qa.To, qr.To)
	}

	writePeer(t, m.peer, resultMsg(testRoom, qa.QueryID, roomRes("x1", "bob", 1)),
		resultMsg("", qr.QueryID, res("x2", 2)),
		resultMsg(testRoom, qr.QueryID, roomRes("r1", "bob", 1)),
		resultMsg("", qa.QueryID, res("a1", 1)),
		finIQ(qr, `complete="true"`, "r1", "r1"),
		finIQ(qa, `complete="true"`, "a1", "a1"))
	if got := bodies(t, m.ch, 1); got != "r1" {
		t.Fatalf("bodies %q, want r1", got)
	}
	waitDone(t, acct)

	wantRec(t, m.c, mamRec{Top: "a1", TopTime: minute(1)})
	waitFor(t, "room record", func() bool { r, ok := roomRec(t, m.c, testRoom); return ok && r.Top == "r1" })
	waitLog(t, m.log, "event=mam_result_dropped reason=from", 2)
}

func TestXEP0313_3_3_2_RoomQueryToBareJID(t *testing.T) {
	t.Parallel()
	m := newMAMTest(t, nil)
	setRoomRec(t, m.c, testRoom, mamRec{Top: "r0", TopTime: rmin(0)})
	archiveJoin(t, m, JoinOptions{})
	q := readMAM(t, m.d)
	if q.To != testRoom {
		t.Fatalf("query to %q, want %s", q.To, testRoom)
	}
	wantPage(t, q, "", rstamp(-5), "20")
	answer(t, m.peer, q, []mamRes{roomRes("r0", "bob", 0), roomRes("r1", "bob", 1)}, false)
	if got := bodies(t, m.ch, 1); got != "r1" {
		t.Fatalf("bodies %q, want r1", got)
	}
	waitLog(t, m.log, "event=room_mam_done room="+testRoom, 1)

	v, err := m.c.store.get([]byte(mamNS), append([]byte("room/"), m.c.store.jidKey(testRoom)...))
	if err != nil {
		t.Fatal(err)
	}
	var got mamRec
	if err := json.Unmarshal(v, &got); err != nil || got.Top != "r1" {
		t.Fatalf("record %+v (%v), want top r1", got, err)
	}
	if _, ok, err := m.c.loadRec(""); ok || err != nil {
		t.Fatalf("account record (ok %v, err %v), want none", ok, err)
	}
}

func TestMAM_RoomFirstJoinNewestPage(t *testing.T) {
	t.Parallel()
	m := newMAMTest(t, nil)
	archiveJoin(t, m, JoinOptions{})
	q := readMAM(t, m.d)
	wantPage(t, q, "", "", "20")
	answer(t, m.peer, q, []mamRes{roomRes("r1", "bob", 1), roomRes("r2", "carol", 2)}, false)
	if got := bodies(t, m.ch, 2); got != "r1 r2" {
		t.Fatalf("bodies %q, want r1 r2", got)
	}
	waitLog(t, m.log, "event=room_mam_done room="+testRoom+" probe=true pages=1 count=2", 1)
	wantRoomRec(t, m.c, testRoom, mamRec{Top: "r2", TopTime: rmin(2)})
	noStanza(t, m.peer, m.d)
}

func TestMAM_RoomFirstJoinNoHistoryProbe(t *testing.T) {
	t.Parallel()
	m := newMAMTest(t, nil)
	archiveJoin(t, m, JoinOptions{NoHistory: true})
	q := readMAM(t, m.d)
	wantPage(t, q, "", "", "1")
	answer(t, m.peer, q, []mamRes{roomRes("r9", "bob", 9)}, false)
	waitLog(t, m.log, "event=room_mam_done room="+testRoom+" probe=true pages=1 count=0", 1)
	wantRoomRec(t, m.c, testRoom, mamRec{Top: "r9", TopTime: rmin(9)})
	noMsg(t, m.ch)
}

func TestMAM_RoomFirstJoinMaxStanzas(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		max  int
		want string
	}{{5, "5"}, {50, "50"}, {500, "100"}} {
		m := newMAMTest(t, nil)
		archiveJoin(t, m, JoinOptions{MaxStanzas: tc.max})
		q := readMAM(t, m.d)
		wantPage(t, q, "", "", tc.want)
		answer(t, m.peer, q, nil, true)
		waitLog(t, m.log, "event=room_mam_done", 1)
	}
}

func TestMAM_RoomFirstJoinSince(t *testing.T) {
	t.Parallel()
	m := newMAMTest(t, nil)
	archiveJoin(t, m, JoinOptions{Since: rmin(0), MaxStanzas: 5})
	q := readMAM(t, m.d)
	wantPage(t, q, "", rstamp(0), "5")
	answer(t, m.peer, q, []mamRes{roomRes("r5", "bob", 5)}, false)
	q = readMAM(t, m.d)
	wantPage(t, q, "r5", rstamp(0), "20")
	answer(t, m.peer, q, []mamRes{roomRes("r3", "bob", 3)}, true)
	if got := bodies(t, m.ch, 2); got != "r3 r5" {
		t.Fatalf("bodies %q, want r3 r5", got)
	}
	waitLog(t, m.log, "event=room_mam_done room="+testRoom+" probe=true pages=2 count=2", 1)
	wantRoomRec(t, m.c, testRoom, mamRec{Top: "r5", TopTime: rmin(5)})
	noStanza(t, m.peer, m.d)
}

func TestMAM_RoomRejoinStopsAtTop(t *testing.T) {
	t.Parallel()
	m := newMAMTest(t, nil)
	setRoomRec(t, m.c, testRoom, mamRec{Top: "r0", TopTime: rmin(0)})
	archiveJoin(t, m, JoinOptions{NoHistory: true})
	q := readMAM(t, m.d)
	wantPage(t, q, "", rstamp(-5), "20")
	answer(t, m.peer, q, []mamRes{roomRes("r5", "bob", 5)}, false)
	q = readMAM(t, m.d)
	wantPage(t, q, "r5", rstamp(-5), "20")
	answer(t, m.peer, q, []mamRes{roomRes("r0", "bob", 0), roomRes("r4", "bob", 4)}, false)
	if got := bodies(t, m.ch, 2); got != "r4 r5" {
		t.Fatalf("bodies %q, want r4 r5", got)
	}
	waitLog(t, m.log, "event=room_mam_done room="+testRoom+" probe=false pages=2 count=2", 1)
	wantRoomRec(t, m.c, testRoom, mamRec{Top: "r5", TopTime: rmin(5)})
	noStanza(t, m.peer, m.d)
}

func TestMAM_RoomEmptyPageStops(t *testing.T) {
	t.Parallel()
	m := newMAMTest(t, nil)
	setRoomRec(t, m.c, testRoom, mamRec{Top: "r0", TopTime: rmin(0)})
	archiveJoin(t, m, JoinOptions{NoHistory: true})
	q := readMAM(t, m.d)
	writePeer(t, m.peer, finIQ(q, `complete="false"`, "A", "A"))
	waitLog(t, m.log, "event=mam_catchup_stopped reason=empty", 1)
	e := nextEvent[CatchUpEnded](t, m.ch)
	if e.Room != testRoom || e.Complete || !errors.Is(e.Err, errMAMStop) {
		t.Fatalf("got %+v, want Complete false Err errMAMStop", e)
	}
	wantRoomRec(t, m.c, testRoom, mamRec{Top: "r0", TopTime: rmin(0)})
	noMsg(t, m.ch)
	noStanza(t, m.peer, m.d)
}

func TestMAM_RoomFailedRunDeliversNothing(t *testing.T) {
	t.Parallel()
	m := newMAMTest(t, nil)
	setRoomRec(t, m.c, testRoom, mamRec{Top: "r0", TopTime: rmin(0)})
	archiveJoin(t, m, JoinOptions{})
	q := readMAM(t, m.d)
	answer(t, m.peer, q, []mamRes{roomRes("r5", "bob", 5)}, false)
	writePeer(t, m.peer, errIQ(readMAM(t, m.d), "wait", "internal-server-error"))
	waitLog(t, m.log, "event=mam_catchup_failed", 1)
	e := nextEvent[CatchUpEnded](t, m.ch)
	if e.Room != testRoom || e.Complete {
		t.Fatalf("got %+v, want room %s Complete false", e, testRoom)
	}
	noMsg(t, m.ch)
	wantRoomRec(t, m.c, testRoom, mamRec{Top: "r0", TopTime: rmin(0)})
	if n := strings.Count(m.log.String(), "event=room_mam_done"); n != 0 {
		t.Fatalf("log has event=room_mam_done, want none:\n%s", m.log)
	}
}

func TestMAM_RoomOldGapRestartsAtGapLow(t *testing.T) {
	t.Parallel()
	m := newMAMTest(t, nil)
	setRoomRec(t, m.c, testRoom, mamRec{Top: "r9", TopTime: rmin(9), GapHigh: "r5", GapLow: "r1", GapTime: rmin(1)})
	archiveJoin(t, m, JoinOptions{})
	q := readMAM(t, m.d)
	wantPage(t, q, "", rstamp(-4), "20")
	waitLog(t, m.log, "event=mam_old_gap", 1)
	answer(t, m.peer, q, []mamRes{roomRes("r7", "bob", 7), roomRes("r8", "bob", 8), roomRes("r9", "bob", 9), roomRes("r10", "bob", 10)}, false)
	q = readMAM(t, m.d)
	wantPage(t, q, "r7", rstamp(-4), "20")
	answer(t, m.peer, q, []mamRes{roomRes("r1", "bob", 1), roomRes("r2", "bob", 2), roomRes("r3", "bob", 3)}, false)
	if got := bodies(t, m.ch, 6); got != "r2 r3 r7 r8 r9 r10" {
		t.Fatalf("bodies %q, want r2 r3 r7 r8 r9 r10", got)
	}
	if e := nextEvent[CatchUpEnded](t, m.ch); !e.Complete {
		t.Fatalf("got %+v, want Complete true", e)
	}
	wantRoomRec(t, m.c, testRoom, mamRec{Top: "r10", TopTime: rmin(10)})
	noStanza(t, m.peer, m.d)
}

func TestMAM_RoomFailedRunResumeOnce(t *testing.T) {
	t.Parallel()
	m := newMAMTest(t, nil)
	setRoomRec(t, m.c, testRoom, mamRec{Top: "r0", TopTime: rmin(0)})
	archiveJoin(t, m, JoinOptions{})
	q := readMAM(t, m.d)
	answer(t, m.peer, q, []mamRes{roomRes("r3", "bob", 3), roomRes("r4", "bob", 4)}, false)
	writePeer(t, m.peer, errIQ(readMAM(t, m.d), "wait", "internal-server-error"))
	if e := nextEvent[CatchUpEnded](t, m.ch); e.Complete {
		t.Fatalf("got %+v, want Complete false", e)
	}
	noMsg(t, m.ch)
	writePeer(t, m.peer, liveRoomMsg("r5", "r5"))
	if got := bodies(t, m.ch, 1); got != "r5" {
		t.Fatalf("bodies %q, want r5", got)
	}
	resumeRooms(m.c)
	q = readMAM(t, m.d)
	answer(t, m.peer, q, []mamRes{roomRes("r4", "bob", 4), roomRes("r5", "bob", 5)}, false)
	q = readMAM(t, m.d)
	answer(t, m.peer, q, []mamRes{roomRes("r0", "bob", 0), roomRes("r3", "bob", 3)}, false)
	if got := bodies(t, m.ch, 2); got != "r3 r4" {
		t.Fatalf("bodies %q, want r3 r4", got)
	}
	waitLog(t, m.log, "event=message_duplicate", 1)
	if e := nextEvent[CatchUpEnded](t, m.ch); !e.Complete {
		t.Fatalf("got %+v, want Complete true", e)
	}
	noMsg(t, m.ch)
	wantRoomRec(t, m.c, testRoom, mamRec{Top: "r5", TopTime: rmin(5)})
}

func TestMAM_RoomStopDeliversNothing(t *testing.T) {
	t.Run("no first", func(t *testing.T) {
		t.Parallel()
		m := newMAMTest(t, nil)
		setRoomRec(t, m.c, testRoom, mamRec{Top: "r0", TopTime: rmin(0)})
		archiveJoin(t, m, JoinOptions{})
		q := readMAM(t, m.d)

		writePeer(t, m.peer, resultMsg(q.To, q.QueryID, roomRes("r5", "bob", 5)), finIQ(q, `complete="false"`, "", ""))
		waitLog(t, m.log, "event=mam_catchup_stopped reason=stuck", 1)
		e := nextEvent[CatchUpEnded](t, m.ch)
		if e.Room != testRoom || e.Complete || !errors.Is(e.Err, errMAMStop) {
			t.Fatalf("got %+v, want Complete false Err errMAMStop", e)
		}
		wantRoomRec(t, m.c, testRoom, mamRec{Top: "r0", TopTime: rmin(0)})
		noMsg(t, m.ch)
		noStanza(t, m.peer, m.d)
	})
	t.Run("stuck", func(t *testing.T) {
		t.Parallel()
		m := newMAMTest(t, nil)
		setRoomRec(t, m.c, testRoom, mamRec{Top: "r0", TopTime: rmin(0)})
		archiveJoin(t, m, JoinOptions{})
		answer(t, m.peer, readMAM(t, m.d), []mamRes{roomRes("r5", "bob", 5)}, false)
		q := readMAM(t, m.d)

		writePeer(t, m.peer, resultMsg(q.To, q.QueryID, roomRes("r4", "bob", 4)), finIQ(q, `complete="false"`, "r5", "r4"))
		waitLog(t, m.log, "event=mam_catchup_stopped reason=stuck", 1)
		e := nextEvent[CatchUpEnded](t, m.ch)
		if e.Room != testRoom || e.Complete || !errors.Is(e.Err, errMAMStop) {
			t.Fatalf("got %+v, want Complete false Err errMAMStop", e)
		}
		wantRoomRec(t, m.c, testRoom, mamRec{Top: "r0", TopTime: rmin(0)})
		noMsg(t, m.ch)
		noStanza(t, m.peer, m.d)
	})
	t.Run("unstable", func(t *testing.T) {
		t.Parallel()
		m := newMAMTest(t, nil)
		setRoomRec(t, m.c, testRoom, mamRec{Top: "r0", TopTime: rmin(0)})
		archiveJoin(t, m, JoinOptions{})
		q := readMAM(t, m.d)
		writePeer(t, m.peer, resultMsg(q.To, q.QueryID, roomRes("r5", "bob", 5)), finIQ(q, `complete="false" stable="false"`, "r5", "r5"))
		waitLog(t, m.log, "event=mam_catchup_stopped reason=unstable", 1)
		e := nextEvent[CatchUpEnded](t, m.ch)
		if e.Room != testRoom || e.Complete || !errors.Is(e.Err, errMAMStop) {
			t.Fatalf("got %+v, want Complete false Err errMAMStop", e)
		}
		wantRoomRec(t, m.c, testRoom, mamRec{Top: "r0", TopTime: rmin(0)})
		noMsg(t, m.ch)
		noStanza(t, m.peer, m.d)
	})
}

func TestMAM_RoomOldGapAgeCut(t *testing.T) {
	t.Parallel()
	m := newMAMTest(t, nil)
	gapTime := time.Now().Add(-10 * 24 * time.Hour)
	setRoomRec(t, m.c, testRoom, mamRec{Top: "r9", TopTime: rmin(9), GapHigh: "r5", GapLow: "r0", GapTime: gapTime})
	archiveJoin(t, m, JoinOptions{})
	q := readMAM(t, m.d)
	wantPage(t, q, "", gapTime.Add(-mamStartSlack).UTC().Format(time.RFC3339), "20")
	old := mamRes{"r1", time.Now().Add(-7 * 24 * time.Hour).UTC().Format(time.RFC3339), groupMsg(testRoom, "bob", "m-r1", "<body>r1</body>")}
	answer(t, m.peer, q, []mamRes{old, roomRes("r2", "bob", 2)}, false)
	if got := bodies(t, m.ch, 1); got != "r2" {
		t.Fatalf("bodies %q, want r2", got)
	}
	waitLog(t, m.log, "event=mam_room_depth reason=age", 1)
	if e := nextEvent[CatchUpEnded](t, m.ch); e.Complete {
		t.Fatalf("got %+v, want Complete false", e)
	}
	wantRoomRec(t, m.c, testRoom, mamRec{Top: "r2", TopTime: rmin(2)})
	noStanza(t, m.peer, m.d)
}

func TestXEP0045_7_2_14_ArchiveRoomMaxchars0(t *testing.T) {
	t.Parallel()
	t.Run("join", func(t *testing.T) {
		m := newMAMTest(t, nil)
		p := archiveJoin(t, m, JoinOptions{Since: rmin(0), MaxStanzas: 5})
		if !strings.Contains(p.Inner, `maxchars="0"`) || strings.Contains(p.Inner, "since") || strings.Contains(p.Inner, "maxstanzas") {
			t.Fatalf("join presence %s, want maxchars=0 only", p.Inner)
		}
	})
	t.Run("rejoin", func(t *testing.T) {
		srv := newSMServer(t)
		var mu sync.Mutex
		var sent strings.Builder
		srv.wrap = func(c net.Conn) net.Conn { return teeConn{c, &mu, &sent} }
		_, ch := smRoomClient(t, srv)
		srv.mu.Lock()
		srv.iq = func(inner string) (string, string) {
			switch {
			case strings.Contains(inner, "disco#info"):
				return "result", roomInfo(history.NS, nsSID)
			case strings.Contains(inner, history.NS):
				return "result", `<fin xmlns="urn:xmpp:mam:2" complete="true"><set xmlns="http://jabber.org/protocol/rsm"/></fin>`
			}
			return "", ""
		}
		srv.mu.Unlock()
		srv.toClient(t, roomMsg("bob", "m1", `<body>hi</body><delay xmlns="urn:xmpp:delay" from="`+testRoom+`" stamp="2026-03-04T05:06:07Z"/>`))
		eventOf[MessageReceived](t, ch, nil)
		newRoomSession(t, srv, ch)
		srv.until(t, "presence")
		srv.until(t, "presence")
		srv.toClient(t, selfPres)
		eventOf(t, ch, func(e RoomJoined) bool { return e.Rejoin })
		mu.Lock()
		out := sent.String()
		mu.Unlock()
		if strings.Count(out, `maxchars="0"`) != 1 || strings.Contains(out, "since=") {
			t.Fatalf("rejoin of a room that archives: want maxchars=0 and no since:\n%s", out)
		}
	})
}

func TestMAM_RoomCatchUpAfterRoomJoined(t *testing.T) {
	t.Parallel()
	m := newMAMTest(t, nil)
	res, _ := joinStart(t, m.c, m.peer, m.d, JoinOptions{}, history.NS, nsSID)
	writeRaw(t, m.peer, selfPres)

	if _, err := wait(t, res); err != nil {
		t.Fatal(err)
	}
	j := nextEvent[RoomJoined](t, m.ch)
	q := readMAM(t, m.d)
	answer(t, m.peer, q, []mamRes{roomRes("r1", "bob", 1)}, true)
	e := nextMsgs(t, m.ch, 1)[0]
	if e.Body != "r1" || e.Type != "groupchat" || e.StanzaID != "r1" || e.From != testRoom+"/bob" || e.Delay.IsZero() {
		t.Fatalf("got %+v", e)
	}
	if eventKey(e) != eventKey(j) || eventKey(e) != roomKey(testRoom) {
		t.Fatalf("keys %+v and %+v, want the room key", eventKey(j), eventKey(e))
	}
}

func TestMAM_RoomCatchUpEnded(t *testing.T) {
	t.Parallel()
	m := newMAMTest(t, nil)
	archiveJoin(t, m, JoinOptions{})
	q := readMAM(t, m.d)
	answer(t, m.peer, q, []mamRes{roomRes("r1", "bob", 1)}, true)
	nextEvent[MessageReceived](t, m.ch)
	e := nextEvent[CatchUpEnded](t, m.ch)
	if e.Room != testRoom || e.Count != 1 || !e.Complete || e.Err != nil {
		t.Fatalf("got %+v", e)
	}
	if k := eventKey(e); k != roomKey(testRoom) {
		t.Fatalf("key %+v, want the room key", k)
	}
}

func TestMAM_RoomCatchUpCap(t *testing.T) {
	t.Parallel()
	m := newMAMTest(t, nil)
	var rooms []*mucRoom
	for _, n := range []string{"r1", "r2", "r3", "r4", "r5"} {
		rooms = append(rooms, fakeRoom(t, m.c, n+"@conference.example.net", history.NS))
	}
	for _, r := range rooms {
		startRoomMAM(m.c, r)
	}
	asked := map[string]bool{}
	var open []mamQ
	for len(asked) < len(rooms) {
		for len(open) < mamRoomParallel && len(asked) < len(rooms) {
			q := readMAM(t, m.d)
			if asked[q.To] {
				t.Fatalf("second query to %s", q.To)
			}
			asked[q.To] = true
			open = append(open, q)
		}
		time.Sleep(50 * time.Millisecond)
		if n := openQueries(m.c); n > mamRoomParallel {
			t.Fatalf("%d room queries open, want at most %d", n, mamRoomParallel)
		}
		answer(t, m.peer, open[0], nil, true)
		open = open[1:]
	}
	for _, q := range open {
		answer(t, m.peer, q, nil, true)
	}
	waitLog(t, m.log, "event=room_mam_done", len(rooms))

	for range rooms {
		if e := nextEvent[CatchUpEnded](t, m.ch); !e.Complete {
			t.Fatalf("got %+v, want Complete true", e)
		}
	}
}

func TestMAM_RoomBlockedListenerFreesSlot(t *testing.T) {
	t.Parallel()
	m := newMAMTest(t, nil)
	r1 := fakeRoom(t, m.c, "r1@conference.example.net", history.NS)
	entered, release := make(chan struct{}, 1), make(chan struct{})
	var once sync.Once
	defer once.Do(func() { close(release) })
	cancel := m.c.Listen(Filter{Keys: []Key{roomKey("r1@conference.example.net")}}, func(Event) {
		entered <- struct{}{}
		<-release
	})
	defer cancel()
	startRoomMAM(m.c, r1)
	q := readMAM(t, m.d)
	writePeer(t, m.peer, resultMsg(q.To, q.QueryID, mamRes{"x1", rstamp(1),
		groupMsg("r1@conference.example.net", "bob", "m-x1", "<body>x1</body>")}), finIQ(q, `complete="false"`, "x1", "x1"))
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("no event for r1")
	}

	for _, n := range []string{"r2", "r3", "r4"} {
		startRoomMAM(m.c, fakeRoom(t, m.c, n+"@conference.example.net", history.NS))
	}
	var qs []mamQ
	for range 3 {
		qs = append(qs, readMAM(t, m.d))
	}
	for _, q := range qs {
		answer(t, m.peer, q, nil, true)
	}
	waitLog(t, m.log, "event=room_mam_done", 3)
	once.Do(func() { close(release) })
	waitLog(t, m.log, "event=room_mam_done", 4)
}

func TestMAM_RoomResumeRerunsCut(t *testing.T) {
	t.Parallel()
	m := newMAMTest(t, nil)
	cut := fakeRoom(t, m.c, testRoom, history.NS)
	done := fakeRoom(t, m.c, "other@conference.example.net", history.NS)
	startRoomMAM(m.c, cut)
	startRoomMAM(m.c, done)
	for range 2 {
		q := readMAM(t, m.d)
		if q.To == testRoom {
			writePeer(t, m.peer, errIQ(q, "wait", "internal-server-error"))
		} else {
			answer(t, m.peer, q, nil, true)
		}
	}
	waitLog(t, m.log, "event=room_mam_done", 1)
	waitLog(t, m.log, "event=mam_catchup_failed", 1)

	m.c.mu.Lock()
	m.c.roomsSession(true)
	m.c.mu.Unlock()
	q := readMAM(t, m.d)
	if q.To != testRoom {
		t.Fatalf("query to %q after the resume, want %s", q.To, testRoom)
	}
	answer(t, m.peer, q, nil, true)
	waitLog(t, m.log, "event=room_mam_done", 2)
	noStanza(t, m.peer, m.d)
}

func TestMAM_RoomStaleRunStops(t *testing.T) {
	t.Parallel()
	m := newMAMTest(t, nil)
	setRoomRec(t, m.c, testRoom, mamRec{Top: "r0", TopTime: rmin(0)})
	archiveJoin(t, m, JoinOptions{})
	q := readMAM(t, m.d)

	m.c.roomsMu.Lock()
	m.c.rooms[testRoom].gen++
	m.c.roomsMu.Unlock()
	answer(t, m.peer, q, []mamRes{roomRes("r5", "bob", 5)}, false)
	waitLog(t, m.log, "reason=room_gone", 1)
	wantRoomRec(t, m.c, testRoom, mamRec{Top: "r0", TopTime: rmin(0)})
	noStanza(t, m.peer, m.d)

	noCatchUpEnded(t, m.ch)
}

func TestMAM_RoomLeftDuringCatchUpNoEnd(t *testing.T) {
	t.Parallel()
	m := newMAMTest(t, nil)
	setRoomRec(t, m.c, testRoom, mamRec{Top: "r0", TopTime: rmin(0)})
	archiveJoin(t, m, JoinOptions{})
	q := readMAM(t, m.d)
	m.c.roomsMu.Lock()
	delete(m.c.rooms, testRoom)
	m.c.roomsMu.Unlock()
	answer(t, m.peer, q, []mamRes{roomRes("r5", "bob", 5)}, false)
	waitLog(t, m.log, "reason=room_gone", 1)
	noCatchUpEnded(t, m.ch)
}

func noCatchUpEnded(t *testing.T, ch <-chan Event) {
	t.Helper()
	deadline := time.After(100 * time.Millisecond)
	for {
		select {
		case e := <-ch:
			if _, ok := e.(CatchUpEnded); ok {
				t.Fatalf("got %#v, want no CatchUpEnded", e)
			}
		case <-deadline:
			return
		}
	}
}

func TestXEP0313_6_1_2_OwnRealJIDSent(t *testing.T) {
	t.Parallel()
	m := newMAMTest(t, nil)
	archiveJoin(t, m, JoinOptions{})
	q := readMAM(t, m.d)

	mine := mamRes{"r1", rstamp(1), groupMsg(testRoom, "alice-laptop", "m-r1", `<body>r1</body>`+
		`<x xmlns="http://jabber.org/protocol/muc#user"><item jid="alice@example.net/laptop"/></x>`)}
	answer(t, m.peer, q, []mamRes{mine, roomRes("r2", "bob", 2)}, true)
	got := nextMsgs(t, m.ch, 2)
	if got[0].Body != "r1" || !got[0].Sent || got[1].Body != "r2" || got[1].Sent {
		t.Fatalf("got %+v, want r1 sent, r2 not", got)
	}
}

func TestXEP0313_6_1_2_OwnCopyNoEvent(t *testing.T) {
	t.Parallel()
	m := newMAMTest(t, nil)
	archiveJoin(t, m, JoinOptions{})
	q := readMAM(t, m.d)

	sent := async(func() (string, error) { return m.c.SendRoomMessage(context.Background(), testRoom, "hi", nil) })
	readEl(t, m.d, "message")
	id, err := wait(t, sent)
	if err != nil {
		t.Fatal(err)
	}
	own := mamRes{"r1", rstamp(1), groupMsg(testRoom, "alice", id, `<body>hi</body><origin-id xmlns="urn:xmpp:sid:0" id="`+id+`"/>`)}
	answer(t, m.peer, q, []mamRes{own, roomRes("r2", "bob", 2)}, true)
	if got := bodies(t, m.ch, 1); got != "r2" {
		t.Fatalf("bodies %q, want r2", got)
	}
	wantLog(t, m.log, "event=room_reflection")
}

func TestXEP0313_6_1_2_SubjectNotApplied(t *testing.T) {
	t.Parallel()
	m := newMAMTest(t, nil)
	archiveJoin(t, m, JoinOptions{})
	q := readMAM(t, m.d)
	writePeer(t, m.peer, roomMsg("", "s1", `<subject>now</subject>`))
	if s := nextEvent[RoomSubject](t, m.ch); s.Subject != "now" {
		t.Fatalf("subject %q", s.Subject)
	}
	old := mamRes{"r1", rstamp(1), groupMsg(testRoom, "bob", "m-r1", `<subject>old</subject>`)}
	answer(t, m.peer, q, []mamRes{old, roomRes("r2", "bob", 2)}, true)
	if e := nextEvent[MessageReceived](t, m.ch); e.Body != "r2" {
		t.Fatalf("got %+v, want r2", e)
	}
	waitLog(t, m.log, "event=room_mam_done", 1)
	if rs := m.c.Rooms(); len(rs) != 1 || rs[0].Subject != "now" {
		t.Fatalf("rooms %+v, want subject now", rs)
	}
	wantLog(t, m.log, "event=mam_result_dropped reason=subject")
	nextEvent[CatchUpEnded](t, m.ch)
	noEvent(t, m.ch)
}

func liveRoomMsg(body, sid string) string {
	return roomMsg("bob", "m-"+body, `<body>`+body+`</body>`+roomSID(sid))
}

func TestMAM_RoomLiveThenArchiveOnce(t *testing.T) {
	t.Parallel()
	m := newMAMTest(t, nil)
	setRoomRec(t, m.c, testRoom, mamRec{Top: "r0", TopTime: rmin(0)})
	archiveJoin(t, m, JoinOptions{})
	q := readMAM(t, m.d)
	writePeer(t, m.peer, liveRoomMsg("s5", "s5"))
	if e := nextMsgs(t, m.ch, 1)[0]; e.StanzaID != "s5" {
		t.Fatalf("got %+v, want stanza-id s5", e)
	}
	answer(t, m.peer, q, []mamRes{roomRes("s5", "bob", 5)}, true)
	waitLog(t, m.log, "event=room_mam_done", 1)
	wantLog(t, m.log, "key=stanza-id")
	noMsg(t, m.ch)
}

func TestMAM_RoomArchiveThenLiveOnce(t *testing.T) {
	t.Parallel()
	m := newMAMTest(t, nil)
	setRoomRec(t, m.c, testRoom, mamRec{Top: "r0", TopTime: rmin(0)})
	archiveJoin(t, m, JoinOptions{})
	q := readMAM(t, m.d)
	answer(t, m.peer, q, []mamRes{roomRes("s5", "bob", 5)}, true)
	if got := bodies(t, m.ch, 1); got != "s5" {
		t.Fatalf("bodies %q, want s5", got)
	}
	writePeer(t, m.peer, liveRoomMsg("s5", "s5"))
	waitLog(t, m.log, "event=message_duplicate", 1)
	wantLog(t, m.log, "key=stanza-id")
	noMsg(t, m.ch)
}

func TestMAM_RoomNoSIDDedupByContent(t *testing.T) {
	t.Parallel()
	m := newMAMTest(t, nil)
	setRoomRec(t, m.c, testRoom, mamRec{Top: "r0", TopTime: rmin(0)})
	archiveJoin(t, m, JoinOptions{}, history.NS)
	q := readMAM(t, m.d)
	writePeer(t, m.peer, liveRoomMsg("a5", "a5"))
	if e := nextMsgs(t, m.ch, 1)[0]; e.StanzaID != "" {
		t.Fatalf("got %+v, want no stanza-id: the room does not announce sid:0", e)
	}
	answer(t, m.peer, q, []mamRes{roomRes("a5", "bob", 5)}, true)
	waitLog(t, m.log, "event=room_mam_done", 1)
	wantLog(t, m.log, "key=id")
	noMsg(t, m.ch)
}

func TestXEP0359_StanzaIDScopedByArchive(t *testing.T) {
	t.Parallel()
	m := newMAMTest(t, nil)
	const other = "other@conference.example.net"
	fakeRoom(t, m.c, testRoom, nsSID)
	fakeRoom(t, m.c, other, nsSID)
	writePeer(t, m.peer, liveRoomMsg("one", "s1"),
		groupMsg(other, "bob", "m-two", `<body>two</body><stanza-id xmlns="urn:xmpp:sid:0" by="`+other+`" id="s1"/>`),
		liveMsg("bob@example.net", "three", "s1"))
	got := map[string]string{}
	for _, e := range nextMsgs(t, m.ch, 3) {
		got[e.Body] = e.StanzaID
	}
	if len(got) != 3 || got["one"] != "s1" || got["two"] != "s1" || got["three"] != "s1" {
		t.Fatalf("got %v, want one, two and three with stanza-id s1", got)
	}
}

func roomDone(t *testing.T, m *mamTest) {
	t.Helper()
	setRoomRec(t, m.c, testRoom, mamRec{Top: "r0", TopTime: rmin(0)})
	archiveJoin(t, m, JoinOptions{})
	q := readMAM(t, m.d)

	writePeer(t, m.peer, liveRoomMsg("s1", "s1"))
	nextMsgs(t, m.ch, 1)
	answer(t, m.peer, q, []mamRes{roomRes("r0", "bob", 0)}, false)
	waitLog(t, m.log, "event=room_mam_done", 1)
	wantRoomRec(t, m.c, testRoom, mamRec{Top: "r0", TopTime: rmin(0)})
}

func TestMAM_RoomLiveCursorAfterCatchUp(t *testing.T) {
	t.Parallel()
	m := newMAMTest(t, nil)
	roomDone(t, m)
	writePeer(t, m.peer, liveRoomMsg("s2", "s2"))
	nextMsgs(t, m.ch, 1)
	waitFor(t, "room live cursor", func() bool { r, _ := roomRec(t, m.c, testRoom); return r.Top == "s2" })
	wantLog(t, m.log, "event=mam_cursor_live room="+testRoom)
	if r, _ := roomRec(t, m.c, testRoom); !r.TopTime.Equal(rmin(0)) {
		t.Fatalf("record %+v, want top_time kept", r)
	}
}

func TestMAM_RoomLiveCursorBlockedListener(t *testing.T) {
	t.Parallel()
	m := newMAMTest(t, nil)
	roomDone(t, m)
	entered, release := make(chan struct{}, 1), make(chan struct{})
	var once sync.Once
	defer once.Do(func() { close(release) })
	cancel := m.c.Listen(Filter{Keys: []Key{roomKey(testRoom)}}, func(Event) {
		entered <- struct{}{}
		<-release
	})
	defer cancel()
	writePeer(t, m.peer, liveRoomMsg("s2", "s2"))
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("no event")
	}
	time.Sleep(100 * time.Millisecond)
	if r, _ := roomRec(t, m.c, testRoom); r.Top != "r0" {
		t.Fatalf("record top %q while the listener runs, want r0", r.Top)
	}
	once.Do(func() { close(release) })
	waitFor(t, "room live cursor", func() bool { r, _ := roomRec(t, m.c, testRoom); return r.Top == "s2" })
}

func TestMAM_RoomRecordDeletedOnLeave(t *testing.T) {
	t.Parallel()
	m := newMAMTest(t, nil)
	roomDone(t, m)
	left := async(func() (struct{}, error) { return struct{}{}, m.c.LeaveRoom(context.Background(), testRoom, "") })
	readEl(t, m.d, "presence")
	if _, err := wait(t, left); err != nil {
		t.Fatal(err)
	}
	writePeer(t, m.peer, roomPres("alice", "unavailable", mucItem("member", "none", 110)))
	eventOf[RoomLeft](t, m.ch, nil)
	waitFor(t, "record deleted", func() bool { _, ok := roomRec(t, m.c, testRoom); return !ok })
}

func TestMAM_RoomRecordKeptOnKick(t *testing.T) {
	t.Parallel()
	m := newMAMTest(t, nil)
	roomDone(t, m)
	writePeer(t, m.peer, roomPres("alice", "unavailable", mucItem("none", "none", 110, 307)))
	eventOf[RoomLeft](t, m.ch, nil)
	if err := m.c.r.flushChat(context.Background(), map[string]bool{testRoom: true}); err != nil {
		t.Fatal(err)
	}
	if _, ok := roomRec(t, m.c, testRoom); !ok {
		t.Fatal("record deleted after a kick")
	}
}

func mamDepthPages(t *testing.T, m *mamTest, last func(q mamQ, id int)) {
	t.Helper()
	id := 1000
	for page := 0; page < mamRoomMaxCount/mamPageSize; page++ {
		q := readMAM(t, m.d)
		if q.Max != "20" {
			t.Fatalf("page %d max %s, want 20", page, q.Max)
		}
		var rs []mamRes
		for range 20 {
			rs = append(rs, roomRes("p"+strconv.Itoa(id), "bob", 30))
			id--
		}
		slices.Reverse(rs)

		answer(t, m.peer, q, rs, false)
	}
	last(readMAM(t, m.d), id)
}

func TestMAM_RoomDepthCount(t *testing.T) {
	t.Parallel()
	var n atomic.Int32
	var mu sync.Mutex
	var ids []string
	ch := make(chan Event, 64)
	m := newMAMTest(t, func(cfg *Config) {
		cfg.OnEvent = func(e Event) {
			if r, ok := e.(MessageReceived); ok {
				mu.Lock()
				ids = append(ids, r.StanzaID)
				mu.Unlock()
				n.Add(1)
				return
			}
			ch <- e
		}
	})
	m.ch = ch
	if err := m.peer.SetDeadline(time.Now().Add(30 * time.Second)); err != nil {
		t.Fatal(err)
	}
	setRoomRec(t, m.c, testRoom, mamRec{Top: "r0", TopTime: rmin(0)})
	archiveJoin(t, m, JoinOptions{})
	mamDepthPages(t, m, func(q mamQ, id int) {
		if q.Max != "11" {
			t.Fatalf("last page max %s, want 11", q.Max)
		}
		var rs []mamRes
		for range 11 {
			rs = append(rs, roomRes("p"+strconv.Itoa(id), "bob", 30))
			id--
		}
		slices.Reverse(rs)
		answer(t, m.peer, q, rs, false)
	})
	waitLog(t, m.log, "event=room_mam_done", 1)
	wantLog(t, m.log, "event=mam_room_depth reason=count")
	if got := n.Load(); got != mamRoomMaxCount {
		t.Fatalf("%d messages, want %d", got, mamRoomMaxCount)
	}
	if r, _ := roomRec(t, m.c, testRoom); r.Top != "p1000" || r.GapHigh != "" {
		t.Fatalf("record %+v, want top p1000 and no gap", r)
	}

	if e := nextEvent[CatchUpEnded](t, ch); e.Room != testRoom || e.Count != mamRoomMaxCount || e.Complete {
		t.Fatalf("got %+v, want Count %d and Complete false", e, mamRoomMaxCount)
	}
	var want []string
	for i := 251; i <= 1000; i++ {
		want = append(want, "p"+strconv.Itoa(i))
	}
	mu.Lock()
	got := slices.Clone(ids)
	mu.Unlock()
	if !slices.Equal(got, want) {
		t.Fatalf("stanza-ids %v, want p251..p1000 ascending", got)
	}
	noStanza(t, m.peer, m.d)
}

func TestMAM_RoomDepthCountExactFit(t *testing.T) {
	t.Parallel()
	var n atomic.Int32
	ch := make(chan Event, 64)
	m := newMAMTest(t, func(cfg *Config) {
		cfg.OnEvent = func(e Event) {
			if _, ok := e.(MessageReceived); ok {
				n.Add(1)
				return
			}
			ch <- e
		}
	})
	m.ch = ch
	if err := m.peer.SetDeadline(time.Now().Add(30 * time.Second)); err != nil {
		t.Fatal(err)
	}
	setRoomRec(t, m.c, testRoom, mamRec{Top: "r0", TopTime: rmin(0)})
	archiveJoin(t, m, JoinOptions{})
	mamDepthPages(t, m, func(q mamQ, id int) {
		var rs []mamRes
		for range 10 {
			rs = append(rs, roomRes("p"+strconv.Itoa(id), "bob", 30))
			id--
		}
		slices.Reverse(rs)
		switch q.Max {
		case "11":

			rs = append([]mamRes{roomRes("r0", "bob", 0)}, rs...)
		case "10":

		default:
			t.Fatalf("last page max %s, want 10 or 11", q.Max)
		}
		answer(t, m.peer, q, rs, false)
	})
	waitLog(t, m.log, "event=room_mam_done", 1)
	if strings.Contains(m.log.String(), "event=mam_room_depth") {
		t.Fatalf("log has event=mam_room_depth, want none:\n%s", m.log)
	}
	if got := n.Load(); got != mamRoomMaxCount {
		t.Fatalf("%d messages, want %d", got, mamRoomMaxCount)
	}
	if r, _ := roomRec(t, m.c, testRoom); r.Top != "p1000" || r.GapHigh != "" {
		t.Fatalf("record %+v, want top p1000 and no gap", r)
	}
	if e := nextEvent[CatchUpEnded](t, ch); e.Room != testRoom || e.Count != mamRoomMaxCount || !e.Complete {
		t.Fatalf("got %+v, want Count %d and Complete true", e, mamRoomMaxCount)
	}
	noStanza(t, m.peer, m.d)
}

func TestMAM_RoomEmptyRecordComplete(t *testing.T) {
	t.Parallel()
	m := newMAMTest(t, nil)
	setRoomRec(t, m.c, testRoom, mamRec{})
	archiveJoin(t, m, JoinOptions{NoHistory: true})
	q := readMAM(t, m.d)
	wantPage(t, q, "", "", "20")
	answer(t, m.peer, q, []mamRes{roomRes("r1", "bob", 1), roomRes("r2", "bob", 2)}, true)
	if got := bodies(t, m.ch, 2); got != "r1 r2" {
		t.Fatalf("bodies %q, want r1 r2", got)
	}
	if e := nextEvent[CatchUpEnded](t, m.ch); e.Count != 2 || !e.Complete {
		t.Fatalf("got %+v, want Count 2 Complete true", e)
	}
}

func TestMAM_RoomOldTopTimeStopComplete(t *testing.T) {
	t.Parallel()
	m := newMAMTest(t, nil)
	topTime := time.Now().Add(-10 * 24 * time.Hour)
	setRoomRec(t, m.c, testRoom, mamRec{Top: "r5", TopTime: topTime})
	archiveJoin(t, m, JoinOptions{})
	q := readMAM(t, m.d)
	wantPage(t, q, "", topTime.Add(-mamStartSlack).UTC().Format(time.RFC3339), "20")
	answer(t, m.peer, q, []mamRes{roomRes("r5", "bob", 5), roomRes("r6", "bob", 6)}, false)
	if got := bodies(t, m.ch, 1); got != "r6" {
		t.Fatalf("bodies %q, want r6", got)
	}
	if e := nextEvent[CatchUpEnded](t, m.ch); !e.Complete {
		t.Fatalf("got %+v, want Complete true", e)
	}
	if strings.Contains(m.log.String(), "reason=age") {
		t.Fatal("got reason=age log, want none")
	}
	noStanza(t, m.peer, m.d)
}

func TestMAM_RoomStopBeforeOldResult(t *testing.T) {
	t.Parallel()
	m := newMAMTest(t, nil)
	topTime := time.Now().Add(-mamRoomMaxAge + 2*time.Minute)
	setRoomRec(t, m.c, testRoom, mamRec{Top: "r5", TopTime: topTime})
	archiveJoin(t, m, JoinOptions{})
	q := readMAM(t, m.d)
	wantPage(t, q, "", topTime.Add(-mamStartSlack).UTC().Format(time.RFC3339), "20")
	old := mamRes{"r4", time.Now().Add(-mamRoomMaxAge - 3*time.Minute).UTC().Format(time.RFC3339), groupMsg(testRoom, "bob", "m-r4", "<body>r4</body>")}
	answer(t, m.peer, q, []mamRes{old, roomRes("r5", "bob", 5), roomRes("r6", "bob", 6)}, false)
	if got := bodies(t, m.ch, 1); got != "r6" {
		t.Fatalf("bodies %q, want r6", got)
	}
	if e := nextEvent[CatchUpEnded](t, m.ch); !e.Complete {
		t.Fatalf("got %+v, want Complete true", e)
	}
	if strings.Contains(m.log.String(), "reason=age") {
		t.Fatal("got reason=age log, want none")
	}
	noStanza(t, m.peer, m.d)
}

func TestMAM_RoomNoStampNoAgeCut(t *testing.T) {
	t.Parallel()
	m := newMAMTest(t, nil)
	topTime := time.Now().Add(-10 * 24 * time.Hour)
	setRoomRec(t, m.c, testRoom, mamRec{Top: "r0", TopTime: topTime})
	archiveJoin(t, m, JoinOptions{})
	q := readMAM(t, m.d)
	wantPage(t, q, "", topTime.Add(-mamStartSlack).UTC().Format(time.RFC3339), "20")
	nostamp := mamRes{"r1", "", groupMsg(testRoom, "bob", "m-r1", "<body>r1</body>")}
	answer(t, m.peer, q, []mamRes{nostamp, roomRes("r2", "bob", 2)}, true)
	if got := bodies(t, m.ch, 2); got != "r1 r2" {
		t.Fatalf("bodies %q, want r1 r2", got)
	}
	if e := nextEvent[CatchUpEnded](t, m.ch); !e.Complete {
		t.Fatalf("got %+v, want Complete true", e)
	}
	noStanza(t, m.peer, m.d)
}

func TestMAM_RoomDepthAge(t *testing.T) {
	t.Parallel()
	m := newMAMTest(t, nil)
	topTime := time.Now().Add(-10 * 24 * time.Hour)
	setRoomRec(t, m.c, testRoom, mamRec{Top: "r0", TopTime: topTime})
	archiveJoin(t, m, JoinOptions{})
	q := readMAM(t, m.d)
	wantPage(t, q, "", topTime.Add(-mamStartSlack).UTC().Format(time.RFC3339), "20")
	old := mamRes{"r1", time.Now().Add(-7 * 24 * time.Hour).UTC().Format(time.RFC3339), groupMsg(testRoom, "bob", "m-r1", "<body>r1</body>")}
	answer(t, m.peer, q, []mamRes{old, roomRes("r2", "bob", 2)}, false)
	if got := bodies(t, m.ch, 1); got != "r2" {
		t.Fatalf("bodies %q, want r2", got)
	}
	wantLog(t, m.log, "event=mam_room_depth reason=age")
	if e := nextEvent[CatchUpEnded](t, m.ch); e.Complete {
		t.Fatalf("got %+v, want Complete false", e)
	}
	noStanza(t, m.peer, m.d)
}

func TestMAM_RoomNewRoomRecord(t *testing.T) {
	t.Parallel()
	m := newMAMTest(t, nil)
	res := async(func() (Room, error) {
		return m.c.JoinRoom(context.Background(), testRoom, "alice", JoinOptions{NoHistory: true})
	})
	q := readIQ(t, m.d, "http://jabber.org/protocol/disco#info")
	replyIQ(t, m.peer, q, "error", stanzaErr("cancel", "item-not-found"))
	readEl(t, m.d, "presence")
	writeRaw(t, m.peer, roomPres("alice", "", mucItem("owner", "moderator", 110, 201)))
	q = readIQ(t, m.d, "muc#owner")
	replyIQ(t, m.peer, q, "result", "")
	q = readIQ(t, m.d, "http://jabber.org/protocol/disco#info")
	replyIQ(t, m.peer, q, "result", roomInfo(history.NS, nsSID))
	if _, err := wait(t, res); err != nil {
		t.Fatal(err)
	}
	nextEvent[RoomJoined](t, m.ch)
	mq := readMAM(t, m.d)
	wantPage(t, mq, "", "", "1")
	answer(t, m.peer, mq, nil, true)
	waitLog(t, m.log, "event=room_mam_done room="+testRoom+" probe=true", 1)
	if rs := m.c.Rooms(); len(rs) != 1 || !slices.Contains(rs[0].Info.Features, history.NS) {
		t.Fatalf("rooms %+v, want the features of the new room", rs)
	}

	m.c.mu.Lock()
	m.c.roomsMu.Lock()
	m.c.startJoin(m.c.rooms[testRoom], true)
	m.c.roomsMu.Unlock()
	m.c.mu.Unlock()
	q = readIQ(t, m.d, "http://jabber.org/protocol/disco#info")
	replyIQ(t, m.peer, q, "result", roomInfo(history.NS, nsSID))
	readEl(t, m.d, "presence")
	writeRaw(t, m.peer, selfPres)
	eventOf(t, m.ch, func(e RoomJoined) bool { return e.Rejoin })
	mq = readMAM(t, m.d)
	answer(t, m.peer, mq, []mamRes{roomRes("r1", "bob", 1), roomRes("r2", "bob", 2)}, true)
	if got := bodies(t, m.ch, 2); got != "r1 r2" {
		t.Fatalf("bodies %q, want r1 r2", got)
	}
}

func TestXEP0313_8_2_RoomForeignInnerDropped(t *testing.T) {
	t.Parallel()
	m := newMAMTest(t, nil)
	const other = "other@conference.example.net"
	fakeRoom(t, m.c, other, nsSID)
	setRoomRec(t, m.c, testRoom, mamRec{Top: "r0", TopTime: rmin(0)})
	archiveJoin(t, m, JoinOptions{})

	answer(t, m.peer, readMAM(t, m.d), []mamRes{{"x1", rstamp(1), groupMsg(other, "mallory", "m-x1", `<body>forged</body>`)},
		roomRes("r2", "bob", 2)}, true)
	if got := bodies(t, m.ch, 1); got != "r2" {
		t.Fatalf("bodies %q, want r2", got)
	}
	waitLog(t, m.log, "event=room_mam_done", 1)
	wantLog(t, m.log, "event=mam_result_dropped reason=foreign_inner")

	writePeer(t, m.peer, groupMsg(other, "bob", "m-live", `<body>live</body><stanza-id xmlns="urn:xmpp:sid:0" by="`+other+`" id="x1"/>`))
	if got := bodies(t, m.ch, 1); got != "live" {
		t.Fatalf("bodies %q, want live", got)
	}
}

func TestMAM_RoomLiveCursorNeedsSID(t *testing.T) {
	t.Parallel()
	m := newMAMTest(t, nil)
	setRoomRec(t, m.c, testRoom, mamRec{Top: "r0", TopTime: rmin(0)})
	archiveJoin(t, m, JoinOptions{}, history.NS)
	answer(t, m.peer, readMAM(t, m.d), nil, true)
	waitLog(t, m.log, "event=room_mam_done", 1)

	writePeer(t, m.peer, liveRoomMsg("s2", "s2"), liveRoomMsg("s3", "s3"))
	nextMsgs(t, m.ch, 2)
	m.c.mu.Lock()
	m.c.roomsMu.Lock()
	next := m.c.rooms[testRoom].live.next
	m.c.roomsMu.Unlock()
	m.c.mu.Unlock()
	if next != "" {
		t.Fatalf("live mark %q in a room without sid:0, want none", next)
	}
	wantRoomRec(t, m.c, testRoom, mamRec{Top: "r0", TopTime: rmin(0)})
}

func recCached(c *Client, room string) bool {
	c.mamMu.Lock()
	defer c.mamMu.Unlock()
	_, ok := c.roomRecs[room]
	return ok
}

func TestMAM_RoomRecCacheDroppedOnKick(t *testing.T) {
	t.Parallel()
	m := newMAMTest(t, nil)
	roomDone(t, m)
	writePeer(t, m.peer, roomPres("alice", "unavailable", mucItem("none", "none", 110, 307)))
	eventOf[RoomLeft](t, m.ch, nil)
	if err := m.c.r.flushChat(context.Background(), map[string]bool{testRoom: true}); err != nil {
		t.Fatal(err)
	}
	if recCached(m.c, testRoom) {
		t.Fatal("record still in memory after a kick")
	}
	wantRoomRec(t, m.c, testRoom, mamRec{Top: "r0", TopTime: rmin(0)})
}

func TestMAM_RoomRecCacheDroppedOnFailedRejoin(t *testing.T) {
	t.Parallel()
	m := newMAMTest(t, nil)
	roomDone(t, m)
	rejoinNow(m.c)
	replyIQ(t, m.peer, readIQ(t, m.d, "http://jabber.org/protocol/disco#info"), "result", roomInfo(history.NS, nsSID))
	readEl(t, m.d, "presence")
	writeRaw(t, m.peer, `<presence xmlns="jabber:client" from="`+testRoom+`/alice" type="error">`+stanzaErr("cancel", "forbidden")+`</presence>`)
	eventOf[RoomLeft](t, m.ch, nil)
	if err := m.c.r.flushChat(context.Background(), map[string]bool{testRoom: true}); err != nil {
		t.Fatal(err)
	}
	if recCached(m.c, testRoom) {
		t.Fatal("record still in memory after a failed rejoin")
	}
	wantRoomRec(t, m.c, testRoom, mamRec{Top: "r0", TopTime: rmin(0)})
}

func TestMAM_RoomRejoinMidPageOnce(t *testing.T) {
	t.Parallel()
	m := newMAMTest(t, nil)
	setRoomRec(t, m.c, testRoom, mamRec{Top: "r0", TopTime: rmin(0)})
	archiveJoin(t, m, JoinOptions{})
	old := readMAM(t, m.d)
	rejoinNow(m.c)
	replyIQ(t, m.peer, readIQ(t, m.d, "http://jabber.org/protocol/disco#info"), "result", roomInfo(history.NS, nsSID))
	readEl(t, m.d, "presence")
	writeRaw(t, m.peer, selfPres)
	q := readMAM(t, m.d)
	answer(t, m.peer, old, []mamRes{roomRes("r3", "bob", 3), roomRes("r4", "bob", 4)}, true)
	if got := bodies(t, m.ch, 2); got != "r3 r4" {
		t.Fatalf("bodies %q, want r3 r4", got)
	}
	waitLog(t, m.log, "event=mam_cursor_skipped", 1)
	wantRoomRec(t, m.c, testRoom, mamRec{Top: "r0", TopTime: rmin(0)})
	answer(t, m.peer, q, []mamRes{roomRes("r3", "bob", 3), roomRes("r4", "bob", 4), roomRes("r5", "bob", 5)}, true)
	if got := bodies(t, m.ch, 1); got != "r5" {
		t.Fatalf("bodies %q, want r5", got)
	}
	waitLog(t, m.log, "event=room_mam_done", 1)
	waitLog(t, m.log, "event=message_duplicate", 2)
	noMsg(t, m.ch)
	wantRoomRec(t, m.c, testRoom, mamRec{Top: "r5", TopTime: rmin(5)})
}

func TestXEP0425_3_1_Duplicate(t *testing.T) {
	t.Parallel()
	m := newMAMTest(t, nil)
	archiveJoin(t, m, JoinOptions{})
	q := readMAM(t, m.d)
	retract := `<retract id="t1" xmlns="urn:xmpp:message-retract:1">` +
		`<moderated by="mod@example.net" xmlns="urn:xmpp:message-moderate:1"/></retract>`
	writePeer(t, m.peer, roomMsg("", "mod1", retract+roomSID("sid-1")))
	nextEvent[MessageModerated](t, m.ch)
	answer(t, m.peer, q, []mamRes{{"sid-1", rstamp(1), roomMsg("", "mod1", retract)}}, true)
	nextEvent[CatchUpEnded](t, m.ch)
	noEvent(t, m.ch)
}

func TestXEP0425_4_ArchivedModeration(t *testing.T) {
	t.Parallel()
	m := newMAMTest(t, nil)
	archiveJoin(t, m, JoinOptions{})
	q := readMAM(t, m.d)
	retract := `<retract id="t1" xmlns="urn:xmpp:message-retract:1">` +
		`<moderated by="mod@example.net" xmlns="urn:xmpp:message-moderate:1"/></retract>`
	answer(t, m.peer, q, []mamRes{roomRes("r0", "bob", 1), {"r1", rstamp(2), roomMsg("", "mod1", retract)}}, true)
	msg := nextEvent[MessageReceived](t, m.ch)
	if msg.Source != SourceCatchUp {
		t.Fatalf("message source %v, want SourceCatchUp", msg.Source)
	}
	got := nextEvent[MessageModerated](t, m.ch)
	if got.StanzaID != "r1" || !got.Delay.Equal(rmin(2)) || got.Target != "t1" || got.By != "mod@example.net" || got.Source != SourceCatchUp {
		t.Fatalf("got %+v, want StanzaID r1, Delay %v, Target t1, By mod@example.net, Source SourceCatchUp", got, rmin(2))
	}
}

func TestXEP0425_4_TombstoneNoEvent(t *testing.T) {
	t.Parallel()
	m := newMAMTest(t, nil)
	archiveJoin(t, m, JoinOptions{})
	q := readMAM(t, m.d)
	retracted := `<occupant-id xmlns="urn:xmpp:occupant-id:0" id="ef73b09de9c90a38ba552f7c68cbeef1dca24429"/>` +
		`<retracted stamp="2019-09-20T23:19:12Z" xmlns="urn:xmpp:message-retract:1">` +
		`<moderated by="witch@shakespeare.example" xmlns="urn:xmpp:message-moderate:1">` +
		`<occupant-id xmlns="urn:xmpp:occupant-id:0" id="dd72603deec90a38ba552f7c68cbcc61bca202cd"/></moderated>` +
		`<reason>This message contains inappropriate content for this forum</reason></retracted>`
	tomb1 := mamRes{"sid-1", rstamp(1), roomMsg("oldhag", "message-id-1", retracted)}
	tomb2 := mamRes{"sid-2", rstamp(2), roomMsg("oldhag", "message-id-2",
		`<replace id="message-id-1" xmlns="urn:xmpp:message-correct:0"/>`+retracted)}
	answer(t, m.peer, q, []mamRes{tomb1, tomb2, roomRes("r3", "bob", 3)}, true)
	if got := bodies(t, m.ch, 1); got != "r3" {
		t.Fatalf("bodies %q, want r3", got)
	}
}

func TestSec_RoomMAM_CarbonSpoofIgnored(t *testing.T) {
	t.Parallel()
	cases := map[string]string{
		"received": `<message type="groupchat" from="mallory@evil.example/x" to="alice@example.net/phone" id="z1">` +
			`<received xmlns="urn:xmpp:carbons:2"><forwarded xmlns="urn:xmpp:forward:0">` +
			`<message xmlns="jabber:client" from="` + testRoom + `/bob" type="groupchat"/></forwarded></received>` +
			roomSID("BOGUS") + `</message>`,
		"sent": `<message type="groupchat" from="mallory@evil.example/x" to="alice@example.net/phone" id="z1">` +
			`<sent xmlns="urn:xmpp:carbons:2"><forwarded xmlns="urn:xmpp:forward:0">` +
			`<message xmlns="jabber:client" to="` + testRoom + `" type="groupchat"/></forwarded></sent>` +
			roomSID("BOGUS") + `</message>`,
	}
	for name, spoof := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			m := newMAMTest(t, nil)
			roomDone(t, m)
			writePeer(t, m.peer, spoof, roomMsg("bob", "m-sync", `<body>sync</body>`))
			nextMsgs(t, m.ch, 1)
			m.c.mu.Lock()
			m.c.roomsMu.Lock()
			lv := m.c.rooms[testRoom].live
			run, next := lv.run, lv.next
			m.c.roomsMu.Unlock()
			m.c.mu.Unlock()
			if run || next != "" {
				t.Fatalf("live mark run=%v next=%q, want false and none: the spoof moved the cursor", run, next)
			}
			wantRoomRec(t, m.c, testRoom, mamRec{Top: "r0", TopTime: rmin(0)})
			writePeer(t, m.peer, liveRoomMsg("s2", "s2"))
			nextMsgs(t, m.ch, 1)
			waitFor(t, "room live cursor", func() bool { r, _ := roomRec(t, m.c, testRoom); return r.Top == "s2" })
		})
	}
}
