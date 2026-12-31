// SPDX-License-Identifier: AGPL-3.0-only

package bisat

import (
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/confund0/siproxygo-lib/internal/xmpp/history"
)

func TestXEP0313_4_1_1_HistoryWithPeer(t *testing.T) {
	t.Parallel()
	m := newMAMTest(t, nil)
	id, err := m.c.FetchHistory(HistoryQuery{With: "bob@example.net", Before: "r5"})
	if err != nil {
		t.Fatal(err)
	}
	if id == "" {
		t.Fatal("empty run id")
	}
	q := readMAM(t, m.d)
	if q.To != "" || q.With != "bob@example.net" || q.Before == nil || *q.Before != "r5" || q.Max != "50" {
		t.Fatalf("got %+v", q)
	}
	answer(t, m.peer, q, []mamRes{res("r1", 1), res("r2", 2)}, true)
	for _, want := range []string{"r1", "r2"} {
		e := nextEvent[MessageReceived](t, m.ch)
		if e.Source != SourceHistory || e.StanzaID != want {
			t.Fatalf("got %+v, want StanzaID %s SourceHistory", e, want)
		}
	}
	e := nextEvent[HistoryEnded](t, m.ch)
	if e.ID != id || e.With != "bob@example.net" || e.Room || e.Count != 2 || e.Oldest != "r1" || !e.Complete || e.Err != nil {
		t.Fatalf("got %+v", e)
	}
}

func TestXEP0313_4_3_3_HistoryNewestPage(t *testing.T) {
	t.Parallel()
	m := newMAMTest(t, nil)
	end := time.Date(2026, 1, 1, 12, 0, 0, 500_000_000, time.UTC)
	if _, err := m.c.FetchHistory(HistoryQuery{With: "bob@example.net", End: end}); err != nil {
		t.Fatal(err)
	}
	q := readMAM(t, m.d)
	if q.Before == nil || *q.Before != "" {
		t.Fatalf("before %v, want an empty element", q.Before)
	}
	if q.End != "2026-01-01T12:00:01Z" {
		t.Fatalf("end %q, want 2026-01-01T12:00:01Z", q.End)
	}
	answer(t, m.peer, q, nil, true)
	e := nextEvent[HistoryEnded](t, m.ch)
	if e.Count != 0 || !e.Complete {
		t.Fatalf("got %+v", e)
	}
}

func TestXEP0059_2_3_HistoryPagesBack(t *testing.T) {
	t.Parallel()
	m := newMAMTest(t, nil)
	if _, err := m.c.FetchHistory(HistoryQuery{With: "bob@example.net", Max: 5}); err != nil {
		t.Fatal(err)
	}
	q1 := readMAM(t, m.d)
	if q1.Before == nil || *q1.Before != "" || q1.Max != "5" {
		t.Fatalf("page 1: got %+v", q1)
	}
	answer(t, m.peer, q1, []mamRes{res("r4", 4), res("r5", 5)}, false)
	q2 := readMAM(t, m.d)
	if q2.Before == nil || *q2.Before != "r4" || q2.Max != "3" {
		t.Fatalf("page 2: got %+v", q2)
	}
	answer(t, m.peer, q2, []mamRes{res("r1", 1), res("r2", 2), res("r3", 3)}, false)
	if got := bodies(t, m.ch, 5); got != "r1 r2 r3 r4 r5" {
		t.Fatalf("bodies %q, want r1 r2 r3 r4 r5", got)
	}
	e := nextEvent[HistoryEnded](t, m.ch)
	if e.Count != 5 || e.Complete || e.Oldest != "r1" {
		t.Fatalf("got %+v", e)
	}
}

func TestMAM_HistoryHeldUntilEnd(t *testing.T) {
	t.Parallel()
	m := newMAMTest(t, nil)
	if _, err := m.c.FetchHistory(HistoryQuery{With: "bob@example.net", Max: 5}); err != nil {
		t.Fatal(err)
	}
	q1 := readMAM(t, m.d)
	answer(t, m.peer, q1, []mamRes{res("r4", 4), res("r5", 5)}, false)
	noMsg(t, m.ch)
	q2 := readMAM(t, m.d)
	answer(t, m.peer, q2, []mamRes{res("r1", 1), res("r2", 2), res("r3", 3)}, true)
	if got := bodies(t, m.ch, 5); got != "r1 r2 r3 r4 r5" {
		t.Fatalf("bodies %q, want r1 r2 r3 r4 r5", got)
	}
	e := nextEvent[HistoryEnded](t, m.ch)
	if !e.Complete {
		t.Fatalf("got %+v, want Complete true", e)
	}
}

func TestMAM_HistoryErrorDeliversHeld(t *testing.T) {
	t.Parallel()
	m := newMAMTest(t, nil)
	if _, err := m.c.FetchHistory(HistoryQuery{With: "bob@example.net", Max: 5}); err != nil {
		t.Fatal(err)
	}
	q1 := readMAM(t, m.d)
	answer(t, m.peer, q1, []mamRes{res("r4", 4), res("r5", 5)}, false)
	q2 := readMAM(t, m.d)
	writePeer(t, m.peer, errIQ(q2, "wait", "internal-server-error"))
	if got := bodies(t, m.ch, 2); got != "r4 r5" {
		t.Fatalf("bodies %q, want r4 r5", got)
	}
	e := nextEvent[HistoryEnded](t, m.ch)
	var se *StanzaError
	if !errors.As(e.Err, &se) || se.Condition != "internal-server-error" || e.Count != 2 || e.Oldest != "r4" {
		t.Fatalf("got %+v, want Err internal-server-error, Count 2, Oldest r4", e)
	}
}

func TestXEP0313_4_3_2_HistoryUnstableNotDelivered(t *testing.T) {
	t.Parallel()
	m := newMAMTest(t, nil)
	if _, err := m.c.FetchHistory(HistoryQuery{With: "bob@example.net"}); err != nil {
		t.Fatal(err)
	}
	q := readMAM(t, m.d)
	writePeer(t, m.peer, resultMsg(q.To, q.QueryID, res("r1", 1)), finIQ(q, `complete="false" stable="false"`, "r1", "r1"))
	e := nextEvent[HistoryEnded](t, m.ch)
	if e.Count != 0 || e.Err == nil {
		t.Fatalf("got %+v, want Count 0 and Err set", e)
	}
}

func TestXEP0313_3_3_2_HistoryRoom(t *testing.T) {
	t.Parallel()
	m := newMAMTest(t, nil)
	fakeRoom(t, m.c, testRoom, history.NS, nsSID)
	id, err := m.c.FetchHistory(HistoryQuery{With: testRoom, Room: true})
	if err != nil {
		t.Fatal(err)
	}
	q := readMAM(t, m.d)
	if q.To != testRoom || q.With != "" || q.Start != "" {
		t.Fatalf("got %+v", q)
	}
	answer(t, m.peer, q, []mamRes{roomRes("r1", "bob", 1)}, true)
	e := nextEvent[MessageReceived](t, m.ch)
	if e.Source != SourceHistory || eventKey(e) != roomKey(testRoom) {
		t.Fatalf("got %+v", e)
	}
	end := nextEvent[HistoryEnded](t, m.ch)
	if end.ID != id || !end.Room || end.With != testRoom {
		t.Fatalf("got %+v", end)
	}
}

func TestXEP0313_HistoryRoomReflectionDelivered(t *testing.T) {
	t.Parallel()
	m := newMAMTest(t, nil)
	fakeRoom(t, m.c, testRoom, history.NS, nsSID)
	m.c.sentKey("o1")
	if _, err := m.c.FetchHistory(HistoryQuery{With: testRoom, Room: true}); err != nil {
		t.Fatal(err)
	}
	q := readMAM(t, m.d)
	r := mamRes{"r1", rstamp(1), groupMsg(testRoom, "alice", "o1", `<body>x</body>`)}
	answer(t, m.peer, q, []mamRes{r}, true)
	e := nextEvent[MessageReceived](t, m.ch)
	if e.Source != SourceHistory || !e.Sent {
		t.Fatalf("got %+v, want Source SourceHistory and Sent true", e)
	}
}

func TestXEP0313_HistoryDeliversAlreadySeenMessage(t *testing.T) {
	t.Parallel()
	m := newMAMTest(t, nil)
	live := `<message xmlns="jabber:client" id="m1" type="chat" from="bob@example.net/a"><body>x</body>` +
		`<stanza-id xmlns="urn:xmpp:sid:0" by="alice@example.net" id="s1"/></message>`
	feed(t, m.c, live)
	if e := nextEvent[MessageReceived](t, m.ch); e.Body != "x" || e.StanzaID != "s1" {
		t.Fatalf("live message: got %+v", e)
	}
	if _, err := m.c.FetchHistory(HistoryQuery{With: "bob@example.net"}); err != nil {
		t.Fatal(err)
	}
	q := readMAM(t, m.d)
	r := mamRes{id: "s1", stamp: stamp(1), inner: plainMsg("bob@example.net/a", "m1", "", "x")}
	answer(t, m.peer, q, []mamRes{r}, true)
	e := nextEvent[MessageReceived](t, m.ch)
	if e.Body != "x" || e.Source != SourceHistory || e.StanzaID != "s1" {
		t.Fatalf("history result: got %+v, want the already-seen message delivered", e)
	}
	nextEvent[HistoryEnded](t, m.ch)
}

func TestXEP0313_HistoryEndedKeyMatchesResult(t *testing.T) {
	t.Parallel()
	m := newMAMTest(t, nil)
	id, err := m.c.FetchHistory(HistoryQuery{With: "Bob@EXAMPLE.net"})
	if err != nil {
		t.Fatal(err)
	}
	q := readMAM(t, m.d)
	answer(t, m.peer, q, []mamRes{res("r1", 1)}, true)
	msg := nextEvent[MessageReceived](t, m.ch)
	end := nextEvent[HistoryEnded](t, m.ch)
	if end.ID != id || end.With != "bob@example.net" {
		t.Fatalf("got %+v, want With normalized to bob@example.net", end)
	}
	if eventKey(msg) != eventKey(end) {
		t.Fatalf("result key %+v != HistoryEnded key %+v", eventKey(msg), eventKey(end))
	}
}

func TestXEP0313_HistoryFlushesHiddenPreKeys(t *testing.T) {
	t.Parallel()
	m := newMAMTest(t, nil)
	done := runCatchup(m.c, false)
	answer(t, m.peer, readMAM(t, m.d), nil, true)
	waitDone(t, done)
	nextEvent[CatchUpEnded](t, m.ch)
	if err := m.c.omemo.st.s.batch([]Op{omemoPut(verIDKey(omemoHiddenPKPrefix, omemoV2, 7), make([]byte, 32))}); err != nil {
		t.Fatal(err)
	}
	if _, err := m.c.FetchHistory(HistoryQuery{With: "bob@example.net"}); err != nil {
		t.Fatal(err)
	}
	answer(t, m.peer, readMAM(t, m.d), nil, true)
	nextEvent[HistoryEnded](t, m.ch)
	if got := hiddenIDs(t, m.c.omemo, omemoV2); len(got) != 0 {
		t.Fatalf("hidden PreKeys %v after FetchHistory, want none", got)
	}
}

func TestXEP0313_HistoryBeforeCatchUpKeepsHiddenPreKey(t *testing.T) {
	t.Parallel()
	m := newMAMTest(t, nil)
	if err := m.c.omemo.st.s.batch([]Op{omemoPut(verIDKey(omemoHiddenPKPrefix, omemoV2, 7), make([]byte, 32))}); err != nil {
		t.Fatal(err)
	}

	if _, err := m.c.FetchHistory(HistoryQuery{With: "bob@example.net"}); err != nil {
		t.Fatal(err)
	}
	answer(t, m.peer, readMAM(t, m.d), nil, true)
	nextEvent[HistoryEnded](t, m.ch)
	if got := hiddenIDs(t, m.c.omemo, omemoV2); !slices.Equal(got, []uint32{7}) {
		t.Fatalf("hidden PreKeys %v before the session's own catch-up ended, want [7] kept", got)
	}
}

func TestXEP0313_HistoryKeepsHiddenPreKeysDuringCatchUp(t *testing.T) {
	t.Parallel()
	m := newMAMTest(t, nil)
	if err := m.c.omemo.st.s.batch([]Op{omemoPut(verIDKey(omemoHiddenPKPrefix, omemoV2, 7), make([]byte, 32))}); err != nil {
		t.Fatal(err)
	}
	done := runCatchup(m.c, false)
	qCatchup := readMAM(t, m.d)
	if _, err := m.c.FetchHistory(HistoryQuery{With: "bob@example.net"}); err != nil {
		t.Fatal(err)
	}
	answer(t, m.peer, readMAM(t, m.d), nil, true)
	nextEvent[HistoryEnded](t, m.ch)
	if got := hiddenIDs(t, m.c.omemo, omemoV2); !slices.Equal(got, []uint32{7}) {
		t.Fatalf("hidden PreKeys %v while the catch-up runs, want [7] kept", got)
	}
	answer(t, m.peer, qCatchup, nil, true)
	waitDone(t, done)
	if got := hiddenIDs(t, m.c.omemo, omemoV2); len(got) != 0 {
		t.Fatalf("hidden PreKeys %v after the catch-up ended, want none", got)
	}
}

func TestXEP0313_HistorySessionEndDuringAccountInfo(t *testing.T) {
	t.Parallel()
	ch := make(chan Event, 16)
	cfg := testConfig()
	cfg.OnEvent = func(e Event) { ch <- e }
	c, _, d := servedClient(t, cfg)

	id, err := c.FetchHistory(HistoryQuery{With: "bob@example.net"})
	if err != nil {
		t.Fatal(err)
	}
	readIQ(t, d, "disco#info")
	c.mu.Lock()
	stop := c.sessStop
	c.mu.Unlock()
	stop()
	e := nextEvent[HistoryEnded](t, ch)
	if e.ID != id || !errors.Is(e.Err, ErrNotConnected) {
		t.Fatalf("got %+v, want Err wrapping ErrNotConnected", e)
	}
}

func TestXEP0313_HistoryAccountInfoErrorNotDoubled(t *testing.T) {
	t.Parallel()
	ch := make(chan Event, 16)
	cfg := testConfig()
	cfg.OnEvent = func(e Event) { ch <- e }
	c, peer, d := servedClient(t, cfg)

	id, err := c.FetchHistory(HistoryQuery{With: "bob@example.net"})
	if err != nil {
		t.Fatal(err)
	}
	q := readIQ(t, d, "disco#info")
	replyIQ(t, peer, q, "error", `<error type="wait"><internal-server-error xmlns="urn:ietf:params:xml:ns:xmpp-stanzas"/></error>`)
	e := nextEvent[HistoryEnded](t, ch)
	want := "bisat: fetch history: internal-server-error"
	if e.ID != id || e.Err == nil || e.Err.Error() != want {
		t.Fatalf("got %+v, want Err %q", e, want)
	}
}

func TestMAM_HistoryNotConnected(t *testing.T) {
	t.Parallel()
	ch := make(chan Event, 4)
	cfg := testConfig()
	cfg.OnEvent = func(e Event) { ch <- e }
	c, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.FetchHistory(HistoryQuery{With: "bob@example.net"}); !errors.Is(err, ErrNotConnected) {
		t.Fatalf("err = %v, want ErrNotConnected", err)
	}
	noEvent(t, ch)
}

func TestMAM_HistoryRoomNotJoined(t *testing.T) {
	t.Parallel()
	m := newMAMTest(t, nil)
	if _, err := m.c.FetchHistory(HistoryQuery{With: testRoom, Room: true}); !errors.Is(err, ErrNotJoined) {
		t.Fatalf("err = %v, want ErrNotJoined", err)
	}
	fakeRoom(t, m.c, testRoom, nsSID)
	if _, err := m.c.FetchHistory(HistoryQuery{With: testRoom, Room: true}); !errors.Is(err, ErrNotSupported) {
		t.Fatalf("err = %v, want ErrNotSupported", err)
	}
	noEvent(t, m.ch)
	noStanza(t, m.peer, m.d)
}

func TestMAM_HistoryNoFeature(t *testing.T) {
	t.Parallel()
	m := newMAMTest(t, nil)
	accountFeatures(m.c)
	if _, err := m.c.FetchHistory(HistoryQuery{With: "bob@example.net"}); err != nil {
		t.Fatal(err)
	}
	e := nextEvent[HistoryEnded](t, m.ch)
	if !errors.Is(e.Err, ErrNotSupported) {
		t.Fatalf("got %+v, want Err wrapping ErrNotSupported", e)
	}
	noStanza(t, m.peer, m.d)
}

func TestXEP0313_8_2_HistoryWrongFromIgnored(t *testing.T) {
	t.Parallel()
	m := newMAMTest(t, nil)
	if _, err := m.c.FetchHistory(HistoryQuery{With: "bob@example.net"}); err != nil {
		t.Fatal(err)
	}
	q := readMAM(t, m.d)
	writePeer(t, m.peer, resultMsg("evil@example.net", q.QueryID, res("r1", 1)), finIQ(q, `complete="true"`, "", ""))
	e := nextEvent[HistoryEnded](t, m.ch)
	wantLog(t, m.log, "event=mam_result_dropped reason=from")
	if e.Count != 0 {
		t.Fatalf("got %+v, want Count 0", e)
	}
}

func TestMAM_HistoryBeforeNotFound(t *testing.T) {
	t.Parallel()
	m := newMAMTest(t, nil)
	if _, err := m.c.FetchHistory(HistoryQuery{With: "bob@example.net", Before: "gone"}); err != nil {
		t.Fatal(err)
	}
	q := readMAM(t, m.d)
	writePeer(t, m.peer, errIQ(q, "cancel", "item-not-found"))
	e := nextEvent[HistoryEnded](t, m.ch)
	var se *StanzaError
	if !errors.As(e.Err, &se) || se.Condition != "item-not-found" || e.Complete {
		t.Fatalf("got %+v, want Err a *StanzaError item-not-found and Complete false", e)
	}
}

func TestMAM_HistorySessionEnd(t *testing.T) {
	t.Parallel()
	m := newMAMTest(t, nil)
	if _, err := m.c.FetchHistory(HistoryQuery{With: "bob@example.net"}); err != nil {
		t.Fatal(err)
	}
	readMAM(t, m.d)
	if err := m.peer.Close(); err != nil {
		t.Fatal(err)
	}

	e := eventOf[HistoryEnded](t, m.ch, nil)
	if e.Err == nil {
		t.Fatalf("got %+v, want Err not nil", e)
	}
}

func TestMAM_HistoryRoomLeft(t *testing.T) {
	t.Parallel()
	m := newMAMTest(t, nil)
	r := fakeRoom(t, m.c, testRoom, history.NS, nsSID)
	for i := 0; i < mamRoomParallel; i++ {
		m.c.mamSlots <- struct{}{}
	}
	if _, err := m.c.FetchHistory(HistoryQuery{With: testRoom, Room: true}); err != nil {
		t.Fatal(err)
	}
	m.c.roomsMu.Lock()
	r.gen++
	m.c.roomsMu.Unlock()
	for i := 0; i < mamRoomParallel; i++ {
		<-m.c.mamSlots
	}
	e := nextEvent[HistoryEnded](t, m.ch)
	if !errors.Is(e.Err, ErrNotJoined) {
		t.Fatalf("got %+v, want Err wrapping ErrNotJoined", e)
	}
	noStanza(t, m.peer, m.d)
}

func TestMAM_HistoryNoReceiptNoState(t *testing.T) {
	t.Parallel()
	m := newMAMTest(t, nil)
	m.c.mu.Lock()
	m.c.contacts["bob@example.net"] = "both"
	m.c.mu.Unlock()
	if _, err := m.c.FetchHistory(HistoryQuery{With: "bob@example.net"}); err != nil {
		t.Fatal(err)
	}
	q := readMAM(t, m.d)
	inner := `<message xmlns="jabber:client" id="m1" type="chat" from="bob@example.net/a"><body>hi</body>` +
		`<active xmlns="` + nsChatStates + `"/><request xmlns="urn:xmpp:receipts"/></message>`
	answer(t, m.peer, q, []mamRes{{"r1", stamp(1), inner}}, true)
	e := nextEvent[MessageReceived](t, m.ch)
	if e.Source != SourceHistory || e.Body != "hi" {
		t.Fatalf("got %+v, want Body hi and Source SourceHistory", e)
	}
	nextEvent[HistoryEnded](t, m.ch)
	noStanza(t, m.peer, m.d)
}

func TestMAM_HistoryDecryptFailedSource(t *testing.T) {
	t.Parallel()
	m := newMAMTest(t, nil)
	if _, err := m.c.FetchHistory(HistoryQuery{With: "bob@example.net"}); err != nil {
		t.Fatal(err)
	}
	q := readMAM(t, m.d)
	undecryptable := `<message xmlns="jabber:client" id="m2" type="chat" from="bob@example.net/a">` +
		`<encrypted xmlns="urn:xmpp:omemo:2"><header sid="7"><keys jid="alice@example.net"><key rid="1">AAAA</key></keys></header><payload>AAAA</payload></encrypted></message>`
	answer(t, m.peer, q, []mamRes{{"r2", stamp(2), undecryptable}}, true)
	e := nextEvent[DecryptFailed](t, m.ch)
	if e.Source != SourceHistory || e.StanzaID != "r2" {
		t.Fatalf("got %+v, want StanzaID r2 and Source SourceHistory", e)
	}
	nextEvent[HistoryEnded](t, m.ch)
}
