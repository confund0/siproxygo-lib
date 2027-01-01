// SPDX-License-Identifier: AGPL-3.0-only

package bisat

import (
	"context"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/confund0/siproxygo-lib/internal/omemo"
	"github.com/confund0/siproxygo-lib/internal/xmpp"
	"github.com/confund0/siproxygo-lib/internal/xmpp/history"
)

type mamTest struct {
	c    *Client
	peer net.Conn
	d    *xml.Decoder
	ch   chan Event
	log  *lockedBuf
}

func newMAMTest(t *testing.T, edit func(*Config)) *mamTest {
	t.Helper()
	m := &mamTest{ch: make(chan Event, 256), log: &lockedBuf{}}
	cfg := testConfig()
	cfg.OnEvent = func(e Event) { m.ch <- e }
	cfg.Logger = slog.New(slog.NewTextHandler(m.log, &slog.HandlerOptions{Level: slog.LevelDebug}))
	if edit != nil {
		edit(&cfg)
	}
	m.c, m.peer, m.d = servedClient(t, cfg)
	accountFeatures(m.c, history.NS, nsSID)
	return m
}

func accountFeatures(c *Client, features ...string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.pepSess, c.pepInfo = c.sess, DiscoInfo{Features: features}
}

func runCatchup(c *Client, carbons bool) <-chan struct{} {
	c.mu.Lock()
	sess := c.sess
	c.mu.Unlock()
	done := make(chan struct{})
	go func() {
		defer close(done)
		c.mamCatchup(context.Background(), sess, carbons)
	}()
	return done
}

func setRec(t *testing.T, c *Client, r mamRec) {
	t.Helper()
	v, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.store.batch([]Op{{NS: []byte(mamNS), Key: []byte(cursorKey), Value: v}}); err != nil {
		t.Fatal(err)
	}
}

func getRec(t *testing.T, c *Client) mamRec {
	t.Helper()
	r, ok, err := c.loadRec("")
	if err != nil || !ok {
		t.Fatalf("record: ok %v, err %v", ok, err)
	}
	return r
}

func wantRec(t *testing.T, c *Client, want mamRec) {
	t.Helper()
	got := getRec(t, c)
	if got.Top != want.Top || !got.TopTime.Equal(want.TopTime) || got.GapHigh != want.GapHigh ||
		got.GapLow != want.GapLow || !got.GapTime.Equal(want.GapTime) {
		t.Fatalf("record %+v, want %+v", got, want)
	}
}

type mamQ struct {
	ID, QueryID string
	To          string
	Start       string
	End         string
	With        string
	Before      *string
	After, Max  string
}

func readMAM(t *testing.T, d *xml.Decoder) mamQ {
	t.Helper()
	q := readIQ(t, d, history.NS)
	var x struct {
		QueryID string `xml:"queryid,attr"`
		Fields  []struct {
			Var   string `xml:"var,attr"`
			Value string `xml:"value"`
		} `xml:"jabber:x:data x>field"`
		Set struct {
			Before *struct {
				V string `xml:",chardata"`
			} `xml:"before"`
			After string `xml:"after"`
			Max   string `xml:"max"`
		} `xml:"http://jabber.org/protocol/rsm set"`
	}
	if err := xml.Unmarshal([]byte(q.Inner), &x); err != nil {
		t.Fatal(err)
	}
	out := mamQ{ID: q.ID, QueryID: x.QueryID, To: q.To, After: x.Set.After, Max: x.Set.Max}
	for _, f := range x.Fields {
		switch f.Var {
		case "start":
			out.Start = f.Value
		case "end":
			out.End = f.Value
		case "with":
			out.With = f.Value
		}
	}
	if x.Set.Before != nil {
		out.Before = &x.Set.Before.V
	}
	return out
}

func wantPage(t *testing.T, q mamQ, before, start, max string) {
	t.Helper()
	if q.Before == nil || *q.Before != before || q.After != "" || q.Start != start || q.Max != max {
		b := "<none>"
		if q.Before != nil {
			b = *q.Before
		}
		t.Fatalf("query before=%q after=%q start=%q max=%q, want before=%q start=%q max=%q", b, q.After, q.Start, q.Max, before, start, max)
	}
}

func wantNext(t *testing.T, q mamQ, after, start, max string) {
	t.Helper()
	if q.Before != nil || q.After != after || q.Start != start || q.Max != max {
		b := "<none>"
		if q.Before != nil {
			b = *q.Before
		}
		t.Fatalf("query before=%q after=%q start=%q max=%q, want after=%q start=%q max=%q", b, q.After, q.Start, q.Max, after, start, max)
	}
}

type mamRes struct{ id, stamp, inner string }

func minute(n int) time.Time { return time.Date(2026, 1, 1, 0, n, 0, 0, time.UTC) }

func stamp(n int) string { return minute(n).Format(time.RFC3339) }

func res(id string, n int) mamRes {
	return mamRes{id, stamp(n), plainMsg("bob@example.net/a", "m-"+id, "", id)}
}

func resultMsg(from, qid string, r mamRes) string {
	f, d := "", ""
	if from != "" {
		f = ` from="` + from + `"`
	}
	if r.stamp != "" {
		d = `<delay xmlns="urn:xmpp:delay" stamp="` + r.stamp + `"/>`
	}
	return `<message xmlns="jabber:client"` + f + ` to="alice@example.net/phone"><result xmlns="urn:xmpp:mam:2" queryid="` + qid +
		`" id="` + r.id + `"><forwarded xmlns="urn:xmpp:forward:0">` + d + r.inner + `</forwarded></result></message>`
}

func finIQ(q mamQ, attrs, first, last string) string {
	set := `<set xmlns="http://jabber.org/protocol/rsm">`
	if first != "" {
		set += `<first>` + first + `</first>`
	}
	if last != "" {
		set += `<last>` + last + `</last>`
	}
	return `<iq xmlns="jabber:client" type="result" id="` + q.ID + `"` + fromAttr(q.To) + `><fin xmlns="urn:xmpp:mam:2" ` + attrs + `>` + set + `</set></fin></iq>`
}

func fromAttr(j string) string {
	if j == "" {
		return ""
	}
	return ` from="` + j + `"`
}

func answer(t *testing.T, peer net.Conn, q mamQ, rs []mamRes, complete bool) {
	t.Helper()
	var raws []string
	for _, r := range rs {
		raws = append(raws, resultMsg(q.To, q.QueryID, r))
	}
	first, last := "", ""
	if len(rs) > 0 {
		first, last = rs[0].id, rs[len(rs)-1].id
	}
	raws = append(raws, finIQ(q, `complete="`+strconv.FormatBool(complete)+`"`, first, last))
	writePeer(t, peer, raws...)
}

func errIQ(q mamQ, typ, cond string) string {
	return `<iq xmlns="jabber:client" type="error" id="` + q.ID + `"` + fromAttr(q.To) + `><error type="` + typ + `"><` + cond +
		` xmlns="urn:ietf:params:xml:ns:xmpp-stanzas"/></error></iq>`
}

func bodies(t *testing.T, ch <-chan Event, n int) string {
	t.Helper()
	var out []string
	for _, m := range nextMsgs(t, ch, n) {
		out = append(out, m.Body)
	}
	return strings.Join(out, " ")
}

func wantLog(t *testing.T, log *lockedBuf, s string) {
	t.Helper()
	if !strings.Contains(log.String(), s) {
		t.Fatalf("no %q in the log:\n%s", s, log)
	}
}

func TestXEP0313_3_5_StanzaIDNeedsMAM2(t *testing.T) {
	t.Parallel()
	m := newMAMTest(t, nil)
	accountFeatures(m.c, nsSID)
	waitDone(t, runCatchup(m.c, true))
	wantLog(t, m.log, "event=mam_skipped reason=feature")
	writePeer(t, m.peer, `<message xmlns="jabber:client" id="m1" type="chat" from="bob@example.net/a"><body>hi</body>`+
		`<stanza-id xmlns="urn:xmpp:sid:0" by="alice@example.net" id="s1"/></message>`)
	if e := nextMsgs(t, m.ch, 1)[0]; e.StanzaID != "s1" {
		t.Fatalf("StanzaID %q, want s1", e.StanzaID)
	}

	if err := m.peer.SetReadDeadline(time.Now().Add(200 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	var q peerIQ
	if err := m.d.Decode(&q); err == nil {
		t.Fatalf("client wrote %+v, want nothing", q)
	}
	if _, ok, err := m.c.loadRec(""); ok || err != nil {
		t.Fatalf("record written (ok %v, err %v), want none", ok, err)
	}
}

func TestXEP0313_4_2_ResultIDIsStanzaID(t *testing.T) {
	t.Parallel()
	m := newMAMTest(t, nil)
	setRec(t, m.c, mamRec{Top: "r0"})
	done := runCatchup(m.c, false)
	q := readMAM(t, m.d)
	inner := `<message xmlns="jabber:client" id="m1" type="chat" from="bob@example.net/a"><body>hi</body>` +
		`<stanza-id xmlns="urn:xmpp:sid:0" by="alice@example.net" id="s1"/></message>`
	answer(t, m.peer, q, []mamRes{{"r1", stamp(1), inner}}, true)
	e := nextMsgs(t, m.ch, 1)[0]
	if e.StanzaID != "r1" || !e.Delay.Equal(minute(1)) {
		t.Fatalf("StanzaID %q Delay %v, want r1 %v", e.StanzaID, e.Delay, minute(1))
	}
	waitDone(t, done)
}

func TestXEP0313_4_2_DecryptFailedHasStanzaID(t *testing.T) {
	t.Parallel()
	m := newMAMTest(t, nil)
	setRec(t, m.c, mamRec{Top: "r0"})
	done := runCatchup(m.c, false)
	q := readMAM(t, m.d)
	unsupported := `<message xmlns="jabber:client" id="m1" type="chat" from="bob@example.net/a"><body>?OTR:AAMD</body>` +
		`<encryption xmlns="urn:xmpp:eme:0" namespace="urn:xmpp:otr:0"/></message>`
	undecryptable := `<message xmlns="jabber:client" id="m2" type="chat" from="bob@example.net/a">` +
		`<encrypted xmlns="urn:xmpp:omemo:2"><header sid="7"><keys jid="alice@example.net"><key rid="1">AAAA</key></keys></header><payload>AAAA</payload></encrypted></message>`
	answer(t, m.peer, q, []mamRes{{"r1", stamp(1), unsupported}, {"r2", stamp(2), undecryptable}}, true)
	for i, want := range []DecryptFailed{{ID: "m1", StanzaID: "r1", Delay: minute(1)}, {ID: "m2", StanzaID: "r2", Delay: minute(2)}} {
		var df DecryptFailed
		for ok := false; !ok; df, ok = waitEvent(t, m.ch).(DecryptFailed) {
		}
		if df.ID != want.ID || df.StanzaID != want.StanzaID || !df.Delay.Equal(want.Delay) {
			t.Fatalf("event %d: got ID %q StanzaID %q Delay %v, want %q %q %v", i, df.ID, df.StanzaID, df.Delay, want.ID, want.StanzaID, want.Delay)
		}
	}
	waitDone(t, done)
}

func TestMAM_CatchUpSource(t *testing.T) {
	t.Parallel()
	m := newMAMTest(t, nil)
	setRec(t, m.c, mamRec{Top: "r0"})
	done := runCatchup(m.c, false)
	q := readMAM(t, m.d)
	plain := `<message xmlns="jabber:client" id="m1" type="chat" from="bob@example.net/a"><body>hi</body></message>`
	unsupported := `<message xmlns="jabber:client" id="m2" type="chat" from="bob@example.net/a"><body>?OTR:AAMD</body>` +
		`<encryption xmlns="urn:xmpp:eme:0" namespace="urn:xmpp:otr:0"/></message>`
	retract := `<message xmlns="jabber:client" id="m3" type="chat" from="bob@example.net/a">` +
		`<retract xmlns="urn:xmpp:message-retract:1" id="t1"/></message>`
	reactions := `<message xmlns="jabber:client" id="m4" type="chat" from="bob@example.net/a">` +
		`<reactions xmlns="urn:xmpp:reactions:0" id="t2"><reaction>👍</reaction></reactions></message>`
	answer(t, m.peer, q, []mamRes{{"r1", stamp(1), plain}, {"r2", stamp(2), unsupported}, {"r3", stamp(3), retract}, {"r4", stamp(4), reactions}}, true)
	if e := eventOf[MessageReceived](t, m.ch, nil); e.Source != SourceCatchUp {
		t.Fatalf("MessageReceived Source %v, want SourceCatchUp", e.Source)
	}
	if e := eventOf[DecryptFailed](t, m.ch, nil); e.Source != SourceCatchUp {
		t.Fatalf("DecryptFailed Source %v, want SourceCatchUp", e.Source)
	}
	if e := eventOf[MessageRetracted](t, m.ch, nil); e.Source != SourceCatchUp {
		t.Fatalf("MessageRetracted Source %v, want SourceCatchUp", e.Source)
	}
	if e := eventOf[ReactionsReceived](t, m.ch, nil); e.Source != SourceCatchUp {
		t.Fatalf("ReactionsReceived Source %v, want SourceCatchUp", e.Source)
	}
	waitDone(t, done)
}

func TestMAM_CatchUpEndedComplete(t *testing.T) {
	t.Parallel()
	m := newMAMTest(t, nil)
	setRec(t, m.c, mamRec{Top: "r0", TopTime: minute(0)})
	done := runCatchup(m.c, false)
	q := readMAM(t, m.d)
	answer(t, m.peer, q, []mamRes{res("r1", 1)}, true)
	if got := bodies(t, m.ch, 1); got != "r1" {
		t.Fatalf("bodies %q, want r1", got)
	}
	e := nextEvent[CatchUpEnded](t, m.ch)
	if e.Room != "" || e.Count != 1 || !e.Complete || e.Err != nil {
		t.Fatalf("got %+v", e)
	}
	waitDone(t, done)
}

func TestMAM_CatchUpEndedProbe(t *testing.T) {
	t.Parallel()
	m := newMAMTest(t, nil)
	done := runCatchup(m.c, true)
	answer(t, m.peer, readMAM(t, m.d), []mamRes{res("r9", 9)}, false)
	waitDone(t, done)
	e := nextEvent[CatchUpEnded](t, m.ch)
	if e.Count != 0 || !e.Complete || e.Err != nil {
		t.Fatalf("got %+v", e)
	}
}

func TestMAM_CatchUpEndedError(t *testing.T) {
	t.Parallel()
	m := newMAMTest(t, nil)
	setRec(t, m.c, mamRec{Top: "r0", TopTime: minute(0)})
	done := runCatchup(m.c, false)
	q := readMAM(t, m.d)
	writePeer(t, m.peer, errIQ(q, "wait", "internal-server-error"))
	waitDone(t, done)
	e := nextEvent[CatchUpEnded](t, m.ch)
	if e.Complete {
		t.Fatalf("got %+v, want Complete false", e)
	}
	var se *StanzaError
	if !errors.As(e.Err, &se) {
		t.Fatalf("err %v, want a *StanzaError", e.Err)
	}
}

func TestMAM_CatchUpEndedNoFeature(t *testing.T) {
	t.Parallel()
	m := newMAMTest(t, nil)
	accountFeatures(m.c, nsSID)
	waitDone(t, runCatchup(m.c, true))
	e := nextEvent[CatchUpEnded](t, m.ch)
	if e.Count != 0 || e.Complete || !errors.Is(e.Err, ErrNotSupported) {
		t.Fatalf("got %+v", e)
	}
}

func TestMAM_EndCatchupSessionGone(t *testing.T) {
	t.Parallel()
	m := newMAMTest(t, nil)
	m.c.mu.Lock()
	sess1 := m.c.sess
	m.c.mu.Unlock()
	sess2, _ := pipeSession(t, m.c)
	m.c.mu.Lock()
	m.c.sess = sess2
	m.c.mu.Unlock()
	r := &mamRun{c: m.c, sess: sess1, count: 3}
	done := make(chan struct{})
	go func() {
		m.c.endCatchup(sess1, true, true, r)
		close(done)
	}()
	waitDone(t, done)
	noEvent(t, m.ch)
}

func TestXEP0313_4_3_2_PagesWithoutCount(t *testing.T) {
	t.Parallel()
	m := newMAMTest(t, nil)
	setRec(t, m.c, mamRec{Top: "r0", TopTime: minute(0)})
	done := runCatchup(m.c, true)
	start := minute(-5).Format(time.RFC3339)
	q := readMAM(t, m.d)
	wantNext(t, q, "r0", start, "20")

	answer(t, m.peer, q, []mamRes{res("r1", 1), res("r2", 2)}, false)
	q = readMAM(t, m.d)
	wantNext(t, q, "r2", start, "20")
	answer(t, m.peer, q, []mamRes{res("r3", 3), res("r4", 4)}, true)
	if got := bodies(t, m.ch, 4); got != "r1 r2 r3 r4" {
		t.Fatalf("bodies %q, want the oldest page first", got)
	}
	waitDone(t, done)
	wantRec(t, m.c, mamRec{Top: "r4", TopTime: minute(4)})
	wantLog(t, m.log, "event=mam_catchup_done probe=false pages=2 count=4")
}

func TestXEP0313_4_3_2_UnstableKeepsCursor(t *testing.T) {
	t.Parallel()
	m := newMAMTest(t, nil)
	setRec(t, m.c, mamRec{Top: "r0"})
	done := runCatchup(m.c, true)
	q := readMAM(t, m.d)
	writePeer(t, m.peer, resultMsg("", q.QueryID, res("r1", 1)), finIQ(q, `complete="false" stable="false"`, "r1", "r1"))
	if got := bodies(t, m.ch, 1); got != "r1" {
		t.Fatalf("bodies %q, want r1", got)
	}
	waitDone(t, done)
	wantRec(t, m.c, mamRec{Top: "r0"})
	wantLog(t, m.log, "event=mam_catchup_stopped reason=unstable")
	m.c.mu.Lock()
	live := m.c.mamLive
	m.c.mu.Unlock()
	if live {
		t.Fatal("mamLive true after an unstable page")
	}
}

func TestXEP0313_8_2_UnsolicitedResultIgnored(t *testing.T) {
	t.Parallel()
	m := newMAMTest(t, nil)
	writePeer(t, m.peer, resultMsg("", "q1", res("r1", 1)))
	noMsg(t, m.ch)
	wantLog(t, m.log, "event=mam_result_dropped reason=query")
}

func TestXEP0313_8_2_WrongFromIgnored(t *testing.T) {
	t.Parallel()
	m := newMAMTest(t, nil)
	setRec(t, m.c, mamRec{Top: "r0"})
	done := runCatchup(m.c, false)
	q := readMAM(t, m.d)
	writePeer(t, m.peer, resultMsg("bob@example.net", q.QueryID, res("r1", 1)),
		resultMsg("alice@example.net/other", q.QueryID, res("r2", 2)), finIQ(q, `complete="true"`, "", ""))
	waitDone(t, done)
	noMsg(t, m.ch)
	if n := strings.Count(m.log.String(), "event=mam_result_dropped reason=from"); n != 2 {
		t.Fatalf("%d mam_result_dropped lines with reason from, want 2:\n%s", n, m.log)
	}
}

func TestXEP0313_8_2_UnknownQueryIDIgnored(t *testing.T) {
	t.Parallel()
	m := newMAMTest(t, nil)
	setRec(t, m.c, mamRec{Top: "r0"})
	done := runCatchup(m.c, false)
	q := readMAM(t, m.d)
	writePeer(t, m.peer, resultMsg("", q.QueryID+"x", res("r1", 1)), finIQ(q, `complete="true"`, "", ""))
	waitDone(t, done)
	noMsg(t, m.ch)
	wantLog(t, m.log, "event=mam_result_dropped reason=query")
}

func TestMAM_ProbeOnFirstConnect(t *testing.T) {
	t.Parallel()
	m := newMAMTest(t, nil)
	done := runCatchup(m.c, true)
	q := readMAM(t, m.d)
	wantPage(t, q, "", "", "1")
	answer(t, m.peer, q, []mamRes{res("r9", 9)}, false)
	waitDone(t, done)
	noMsg(t, m.ch)
	wantRec(t, m.c, mamRec{Top: "r9", TopTime: minute(9)})
	wantLog(t, m.log, "event=mam_catchup_done probe=true")
	m.c.mu.Lock()
	live := m.c.mamLive
	m.c.mu.Unlock()
	if !live {
		t.Fatal("mamLive false after the catch-up, want true")
	}
}

func TestMAM_FirstCatchUpDelivers(t *testing.T) {
	t.Parallel()
	m := newMAMTest(t, func(cfg *Config) { cfg.FirstCatchUp = 3 })

	m.c.mu.Lock()
	m.c.contacts["bob@example.net"] = "both"
	m.c.mu.Unlock()
	done := runCatchup(m.c, true)
	q := readMAM(t, m.d)
	wantPage(t, q, "", "", "3")
	r8 := res("r8", 8)
	r8.inner = strings.Replace(r8.inner, "</message>", `<request xmlns="urn:xmpp:receipts"/></message>`, 1)
	answer(t, m.peer, q, []mamRes{res("r7", 7), r8, res("r9", 9)}, false)
	if got := bodies(t, m.ch, 3); got != "r7 r8 r9" {
		t.Fatalf("bodies %q, want r7 r8 r9", got)
	}
	waitDone(t, done)
	wantRec(t, m.c, mamRec{Top: "r9", TopTime: minute(9)})
	e := nextEvent[CatchUpEnded](t, m.ch)
	if e.Count != 3 || !e.Complete || e.Err != nil {
		t.Fatalf("got %+v", e)
	}
	noMsgOut(t, m.peer, m.d)

	if err := m.peer.SetReadDeadline(time.Time{}); err != nil {
		t.Fatal(err)
	}
	d := xml.NewDecoder(m.peer)

	done = runCatchup(m.c, false)
	q = readMAM(t, d)
	wantNext(t, q, "r9", stamp(4), "20")
	answer(t, m.peer, q, []mamRes{res("r10", 10)}, true)
	if got := bodies(t, m.ch, 1); got != "r10" {
		t.Fatalf("bodies %q, want r10", got)
	}
	waitDone(t, done)
	noMsg(t, m.ch)
}

func TestMAM_FirstCatchUpCap(t *testing.T) {
	t.Parallel()
	m := newMAMTest(t, func(cfg *Config) { cfg.FirstCatchUp = 500 })
	done := runCatchup(m.c, true)
	q := readMAM(t, m.d)
	wantPage(t, q, "", "", "100")
	answer(t, m.peer, q, []mamRes{res("r9", 9)}, true)
	waitDone(t, done)
}

func TestMAM_ProbeEmptyArchive(t *testing.T) {
	t.Parallel()
	m := newMAMTest(t, nil)
	done := runCatchup(m.c, true)
	answer(t, m.peer, readMAM(t, m.d), nil, true)
	waitDone(t, done)
	wantRec(t, m.c, mamRec{})

	done = runCatchup(m.c, true)
	q := readMAM(t, m.d)
	wantNext(t, q, "", "", "20")
	answer(t, m.peer, q, []mamRes{res("r1", 1)}, true)
	if got := bodies(t, m.ch, 1); got != "r1" {
		t.Fatalf("bodies %q, want r1", got)
	}
	waitDone(t, done)
	wantRec(t, m.c, mamRec{Top: "r1", TopTime: minute(1)})
}

func TestMAM_StartsAfterStoredID(t *testing.T) {
	t.Parallel()
	m := newMAMTest(t, nil)
	setRec(t, m.c, mamRec{Top: "r2", TopTime: minute(2)})
	done := runCatchup(m.c, false)
	q := readMAM(t, m.d)
	wantNext(t, q, "r2", stamp(-3), "20")
	answer(t, m.peer, q, []mamRes{res("r3", 3), res("r4", 4)}, true)
	if got := bodies(t, m.ch, 2); got != "r3 r4" {
		t.Fatalf("bodies %q, want r3 r4", got)
	}
	waitDone(t, done)
	noMsg(t, m.ch)
	wantRec(t, m.c, mamRec{Top: "r4", TopTime: minute(4)})
}

func TestMAM_NextPageAfterDelivery(t *testing.T) {
	t.Parallel()
	entered, release := make(chan struct{}, 8), make(chan struct{})
	m := newMAMTest(t, func(cfg *Config) {
		next := cfg.OnEvent
		cfg.OnEvent = func(e Event) {
			if _, ok := e.(MessageReceived); ok {
				entered <- struct{}{}
				<-release
			}
			next(e)
		}
	})
	setRec(t, m.c, mamRec{Top: "r0", TopTime: minute(0)})
	done := runCatchup(m.c, true)
	q := readMAM(t, m.d)
	answer(t, m.peer, q, []mamRes{res("r5", 5)}, false)
	<-entered
	time.Sleep(100 * time.Millisecond)

	wantRec(t, m.c, mamRec{Top: "r0", TopTime: minute(0)})
	m.c.mu.Lock()
	open := len(m.c.mamOpen)
	m.c.mu.Unlock()
	if open != 0 {
		t.Fatalf("%d queries open while OnEvent runs, want none", open)
	}
	close(release)
	q = readMAM(t, m.d)
	wantNext(t, q, "r5", minute(-5).Format(time.RFC3339), "20")

	wantRec(t, m.c, mamRec{Top: "r5", TopTime: minute(5)})
	answer(t, m.peer, q, []mamRes{res("r6", 6)}, true)
	if got := bodies(t, m.ch, 2); got != "r5 r6" {
		t.Fatalf("bodies %q, want r5 r6", got)
	}
	waitDone(t, done)
	wantRec(t, m.c, mamRec{Top: "r6", TopTime: minute(6)})
}

func TestMAM_StuckPageStops(t *testing.T) {
	t.Parallel()
	m := newMAMTest(t, nil)
	setRec(t, m.c, mamRec{Top: "r0"})
	done := runCatchup(m.c, true)
	q := readMAM(t, m.d)
	answer(t, m.peer, q, []mamRes{res("r5", 5)}, false)
	q = readMAM(t, m.d)

	writePeer(t, m.peer, resultMsg(q.To, q.QueryID, res("r6", 6)), finIQ(q, `complete="false"`, "r5", "r5"))
	if got := bodies(t, m.ch, 2); got != "r5 r6" {
		t.Fatalf("bodies %q, want r5 r6", got)
	}
	waitDone(t, done)
	wantLog(t, m.log, "event=mam_catchup_stopped reason=stuck")
	wantRec(t, m.c, mamRec{Top: "r5", TopTime: minute(5)})

	e := nextEvent[CatchUpEnded](t, m.ch)
	if e.Complete || !errors.Is(e.Err, errMAMStop) {
		t.Fatalf("got %+v, want Complete false Err errMAMStop", e)
	}
}

func TestMAM_EmptyPageStops(t *testing.T) {
	t.Parallel()
	m := newMAMTest(t, nil)
	setRec(t, m.c, mamRec{Top: "r0"})
	done := runCatchup(m.c, true)
	q := readMAM(t, m.d)
	writePeer(t, m.peer, finIQ(q, `complete="false"`, "A", "A"))
	waitDone(t, done)
	wantLog(t, m.log, "event=mam_catchup_stopped reason=empty")
	wantRec(t, m.c, mamRec{Top: "r0"})
	e := nextEvent[CatchUpEnded](t, m.ch)
	if e.Complete || !errors.Is(e.Err, errMAMStop) {
		t.Fatalf("got %+v, want Complete false Err errMAMStop", e)
	}
}

func TestMAM_CutCatchUpResumesAtTop(t *testing.T) {
	t.Parallel()
	m := newMAMTest(t, nil)
	setRec(t, m.c, mamRec{Top: "r0", TopTime: minute(0)})
	done := runCatchup(m.c, true)
	q := readMAM(t, m.d)
	answer(t, m.peer, q, []mamRes{res("r1", 1), res("r2", 2)}, false)
	q = readMAM(t, m.d)
	writePeer(t, m.peer, errIQ(q, "wait", "internal-server-error"))
	if got := bodies(t, m.ch, 2); got != "r1 r2" {
		t.Fatalf("bodies %q, want r1 r2", got)
	}
	waitDone(t, done)
	wantLog(t, m.log, "event=mam_catchup_failed")
	wantRec(t, m.c, mamRec{Top: "r2", TopTime: minute(2)})
	if e := nextEvent[CatchUpEnded](t, m.ch); e.Complete {
		t.Fatalf("got %+v, want Complete false", e)
	}

	done = runCatchup(m.c, true)
	q = readMAM(t, m.d)
	wantNext(t, q, "r2", stamp(-3), "20")
	answer(t, m.peer, q, []mamRes{res("r3", 3)}, true)
	if got := bodies(t, m.ch, 1); got != "r3" {
		t.Fatalf("bodies %q, want r3", got)
	}
	waitDone(t, done)
	wantRec(t, m.c, mamRec{Top: "r3", TopTime: minute(3)})
	if e := nextEvent[CatchUpEnded](t, m.ch); !e.Complete {
		t.Fatalf("got %+v, want Complete true", e)
	}
}

func TestMAM_OldGapRestartsAtGapLow(t *testing.T) {
	t.Parallel()
	m := newMAMTest(t, nil)
	setRec(t, m.c, mamRec{Top: "r9", TopTime: minute(9), GapHigh: "r5", GapLow: "r1", GapTime: minute(1)})
	done := runCatchup(m.c, true)
	q := readMAM(t, m.d)
	wantNext(t, q, "r1", stamp(-4), "20")
	wantLog(t, m.log, "event=mam_old_gap")
	answer(t, m.peer, q, []mamRes{res("r2", 2), res("r3", 3)}, false)
	q = readMAM(t, m.d)
	wantNext(t, q, "r3", stamp(-4), "20")
	wantRec(t, m.c, mamRec{Top: "r3", TopTime: minute(3)})
	answer(t, m.peer, q, []mamRes{res("r4", 4), res("r5", 5), res("r6", 6), res("r7", 7), res("r8", 8), res("r9", 9), res("r10", 10)}, true)
	if got := bodies(t, m.ch, 9); got != "r2 r3 r4 r5 r6 r7 r8 r9 r10" {
		t.Fatalf("bodies %q, want r2..r10 in order", got)
	}
	waitDone(t, done)
	wantRec(t, m.c, mamRec{Top: "r10", TopTime: minute(10)})
	if e := nextEvent[CatchUpEnded](t, m.ch); !e.Complete {
		t.Fatalf("got %+v, want Complete true", e)
	}
}

func TestMAM_TopGoneRestartsByTime(t *testing.T) {
	t.Parallel()
	m := newMAMTest(t, nil)
	setRec(t, m.c, mamRec{Top: "r5", TopTime: minute(5)})
	done := runCatchup(m.c, true)
	q := readMAM(t, m.d)
	wantNext(t, q, "r5", stamp(0), "20")
	writePeer(t, m.peer, errIQ(q, "cancel", "item-not-found"))
	q = readMAM(t, m.d)
	wantNext(t, q, "", stamp(0), "20")
	answer(t, m.peer, q, []mamRes{res("r6", 6), res("r7", 7)}, true)
	if got := bodies(t, m.ch, 2); got != "r6 r7" {
		t.Fatalf("bodies %q, want r6 r7", got)
	}
	waitDone(t, done)
	wantLog(t, m.log, "event=mam_top_gone")
	wantRec(t, m.c, mamRec{Top: "r7", TopTime: minute(7)})
	if e := nextEvent[CatchUpEnded](t, m.ch); !e.Complete || e.Err != nil {
		t.Fatalf("got %+v, want Complete true Err nil", e)
	}
}

func TestMAM_EmptyPageClearsOldGap(t *testing.T) {
	t.Parallel()
	m := newMAMTest(t, nil)
	setRec(t, m.c, mamRec{Top: "r9", TopTime: minute(9), GapHigh: "r5", GapLow: "r1", GapTime: minute(1)})
	done := runCatchup(m.c, true)
	q := readMAM(t, m.d)
	answer(t, m.peer, q, nil, true)
	waitDone(t, done)
	wantRec(t, m.c, mamRec{Top: "r9", TopTime: minute(9)})
	if e := nextEvent[CatchUpEnded](t, m.ch); !e.Complete {
		t.Fatalf("got %+v, want Complete true", e)
	}
}

func TestMAM_NoStampKeepsStartTime(t *testing.T) {
	t.Parallel()
	m := newMAMTest(t, nil)
	setRec(t, m.c, mamRec{Top: "r9", TopTime: minute(9), GapHigh: "r5", GapLow: "r1", GapTime: minute(1)})
	done := runCatchup(m.c, true)
	q := readMAM(t, m.d)
	answer(t, m.peer, q, []mamRes{res("r2", 2), {"r3", "", plainMsg("bob@example.net/a", "m-r3", "", "r3")}}, false)
	q = readMAM(t, m.d)
	writePeer(t, m.peer, errIQ(q, "wait", "internal-server-error"))
	waitDone(t, done)
	got := getRec(t, m.c)
	if got.TopTime.After(minute(3)) {
		t.Fatalf("TopTime %v newer than Top r3: next start %v skips r4..r8 older than it", got.TopTime, got.TopTime.Add(-mamStartSlack))
	}
}

func TestMAM_LiveCursor(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name         string
		run, carbons bool
		want         string
	}{
		{"before catch-up", false, true, "r0"},
		{"no carbons", true, false, "r0"},
		{"carbons", true, true, "s1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := newMAMTest(t, nil)
			setRec(t, m.c, mamRec{Top: "r0"})
			if tc.run {
				done := runCatchup(m.c, tc.carbons)
				answer(t, m.peer, readMAM(t, m.d), nil, true)
				waitDone(t, done)
			}
			writePeer(t, m.peer, `<message xmlns="jabber:client" id="m1" type="chat" from="bob@example.net/a"><body>hi</body>`+
				`<stanza-id xmlns="urn:xmpp:sid:0" by="alice@example.net" id="s1"/></message>`)
			nextMsgs(t, m.ch, 1)
			if tc.want == "s1" {
				waitFor(t, "live cursor", func() bool { return getRec(t, m.c).Top == "s1" })
				return
			}
			time.Sleep(100 * time.Millisecond)
			wantRec(t, m.c, mamRec{Top: tc.want})
		})
	}
}

func TestMAM_LiveCursorAfterDeliver(t *testing.T) {
	t.Parallel()
	entered, release := make(chan struct{}, 8), make(chan struct{})
	m := newMAMTest(t, func(cfg *Config) {
		next := cfg.OnEvent
		cfg.OnEvent = func(e Event) {
			if r, ok := e.(MessageReceived); ok && r.Body == "slow" {
				entered <- struct{}{}
				<-release
			}
			next(e)
		}
	})
	setRec(t, m.c, mamRec{Top: "r0"})
	done := runCatchup(m.c, true)
	answer(t, m.peer, readMAM(t, m.d), nil, true)
	waitDone(t, done)

	writePeer(t, m.peer, `<message xmlns="jabber:client" id="m1" type="chat" from="bob@example.net/a"><body>slow</body>`+
		`<stanza-id xmlns="urn:xmpp:sid:0" by="alice@example.net" id="s1"/></message>`,
		`<message xmlns="jabber:client" id="m2" type="chat" from="carol@example.net/a"><body>fast</body>`+
			`<stanza-id xmlns="urn:xmpp:sid:0" by="alice@example.net" id="s2"/></message>`)
	<-entered
	if got := bodies(t, m.ch, 1); got != "fast" {
		t.Fatalf("bodies %q, want fast", got)
	}
	time.Sleep(100 * time.Millisecond)
	wantRec(t, m.c, mamRec{Top: "r0"})
	close(release)
	waitFor(t, "live cursor", func() bool { return getRec(t, m.c).Top == "s2" })
}

func liveMsg(from, body, sid string) string {
	return `<message xmlns="jabber:client" id="m-` + sid + `" type="chat" from="` + from + `/a"><body>` + body + `</body>` +
		`<stanza-id xmlns="urn:xmpp:sid:0" by="alice@example.net" id="` + sid + `"/></message>`
}

func TestMAM_BlockedListenerOtherKey(t *testing.T) {
	t.Parallel()
	m := newMAMTest(t, nil)
	entered, release := make(chan struct{}, 1), make(chan struct{})
	defer close(release)
	cancel := m.c.Listen(Filter{Keys: []Key{{Kind: KeyJID, JID: "dave@example.net"}}}, func(Event) {
		entered <- struct{}{}
		<-release
	})
	defer cancel()
	writePeer(t, m.peer, `<presence xmlns="jabber:client" from="dave@example.net/a"/>`)
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("no event for dave")
	}
	setRec(t, m.c, mamRec{Top: "r0", TopTime: minute(0)})
	done := runCatchup(m.c, true)
	q := readMAM(t, m.d)
	answer(t, m.peer, q, []mamRes{res("r5", 5)}, false)
	q = readMAM(t, m.d)
	wantNext(t, q, "r5", minute(-5).Format(time.RFC3339), "20")
	answer(t, m.peer, q, []mamRes{res("r6", 6)}, true)
	if got := bodies(t, m.ch, 2); got != "r5 r6" {
		t.Fatalf("bodies %q, want r5 r6", got)
	}
	waitDone(t, done)
	writePeer(t, m.peer, liveMsg("bob@example.net", "hi", "s1"))
	nextMsgs(t, m.ch, 1)
	waitFor(t, "live cursor", func() bool { return getRec(t, m.c).Top == "s1" })
}

func queued(c *Client, bare string) int {
	c.mu.Lock()
	ls := c.listeners
	c.mu.Unlock()
	n := 0
	for _, l := range ls {
		l.mu.Lock()
		if ln := l.lanes[Key{Kind: KeyJID, JID: bare}]; ln != nil {
			ln.mu.Lock()
			n += len(ln.jobs)
			ln.mu.Unlock()
		}
		l.mu.Unlock()
	}
	return n
}

func newStream(t *testing.T, c *Client) net.Conn {
	t.Helper()
	sess, peer := pipeSession(t, c)
	serveOn(c, sess)
	accountFeatures(c, history.NS, nsSID)
	c.mu.Lock()
	c.mamLive, c.live = true, c.live.carry()
	c.mu.Unlock()
	return peer
}

func liveMarksOf(c *Client) *liveMarks {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.live
}

func TestMAM_LiveCursorOldSession(t *testing.T) {
	t.Parallel()
	entered, relBob, relCarol := make(chan string, 8), make(chan struct{}), make(chan struct{})
	m := newMAMTest(t, func(cfg *Config) {
		next := cfg.OnEvent
		cfg.OnEvent = func(e Event) {
			if r, ok := e.(MessageReceived); ok {
				switch r.Body {
				case "b1":
					entered <- r.Body
					<-relBob
				case "c2":
					entered <- r.Body
					<-relCarol
				}
			}
			next(e)
		}
	})
	setRec(t, m.c, mamRec{Top: "r0"})
	m.c.mu.Lock()
	m.c.mamLive = true
	m.c.mu.Unlock()
	notS1 := func() {
		t.Helper()
		if top := getRec(t, m.c).Top; top == "s1" {
			t.Fatal("Top is s1, the mark of the ended session")
		}
	}

	writePeer(t, m.peer, liveMsg("bob@example.net", "b1", "s1"))
	if got := <-entered; got != "b1" {
		t.Fatalf("entered %q, want b1", got)
	}
	waitFor(t, "cursor 1 waits", func() bool { return queued(m.c, "bob@example.net") == 1 })
	lv1 := liveMarksOf(m.c)
	peer2 := newStream(t, m.c)

	writePeer(t, peer2, liveMsg("carol@example.net", "c2", "s2"))
	if got := <-entered; got != "c2" {
		t.Fatalf("entered %q, want c2", got)
	}
	waitFor(t, "cursor 2 waits", func() bool {
		return queued(m.c, "carol@example.net") == 1 && queued(m.c, "bob@example.net") == 2
	})
	writePeer(t, peer2, liveMsg("carol@example.net", "c3", "s3"))
	waitFor(t, "s3 marked", func() bool {
		m.c.mu.Lock()
		defer m.c.mu.Unlock()
		return m.c.live.next == "s3"
	})
	close(relBob)

	waitFor(t, "s1 not written", func() bool { return strings.Contains(m.log.String(), "event=mam_cursor_skipped") })
	waitFor(t, "cursor 1 ends", func() bool {
		m.c.mu.Lock()
		defer m.c.mu.Unlock()
		return !lv1.run
	})
	notS1()
	m.c.mu.Lock()
	next := m.c.live.next
	m.c.mu.Unlock()
	if next != "s3" {
		t.Fatalf("next mark %q after cursor 1 ended, want s3", next)
	}
	close(relCarol)
	waitFor(t, "live cursor", func() bool { return getRec(t, m.c).Top == "s3" })
}

func TestMAM_LiveCursorResumeWaits(t *testing.T) {
	t.Parallel()
	entered, release := make(chan struct{}, 1), make(chan struct{})
	m := newMAMTest(t, func(cfg *Config) {
		next := cfg.OnEvent
		cfg.OnEvent = func(e Event) {
			if r, ok := e.(MessageReceived); ok && r.Body == "c1" {
				entered <- struct{}{}
				<-release
			}
			next(e)
		}
	})
	setRec(t, m.c, mamRec{Top: "r0"})
	m.c.mu.Lock()
	m.c.mamLive = true
	m.c.mu.Unlock()
	writePeer(t, m.peer, liveMsg("carol@example.net", "c1", "s1"))
	<-entered
	waitFor(t, "cursor A waits", func() bool { return queued(m.c, "carol@example.net") == 1 })

	m.c.mu.Lock()
	stop := m.c.sessStop
	m.c.mu.Unlock()
	stop()
	peer2 := newStream(t, m.c)
	writePeer(t, peer2, liveMsg("bob@example.net", "b2", "s2"))
	if got := bodies(t, m.ch, 1); got != "b2" {
		t.Fatalf("bodies %q, want b2", got)
	}

	waitFor(t, "cursor B waits", func() bool { return queued(m.c, "carol@example.net") == 2 })
	if top := getRec(t, m.c).Top; top != "r0" {
		t.Fatalf("Top %q while the event of c1 runs, want r0", top)
	}
	close(release)
	waitFor(t, "live cursor", func() bool { return getRec(t, m.c).Top == "s2" })
}

func TestMAM_AccountInfoTimeout(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		log := &lockedBuf{}
		cfg := testConfig()
		cfg.Logger = slog.New(slog.NewTextHandler(log, &slog.HandlerOptions{Level: slog.LevelDebug}))
		c, peer, d := servedClient(t, cfg)
		if err := peer.SetDeadline(time.Now().Add(time.Hour)); err != nil {
			t.Fatal(err)
		}
		c.mu.Lock()
		sess := c.sess
		c.acctInfoID, c.acctInfo = "info1", make(chan struct{})
		c.mu.Unlock()
		done := make(chan struct{})
		go func() {
			defer close(done)
			c.chatInit(context.Background(), sess)
		}()
		time.Sleep(capsFetchTimeout)
		synctest.Wait()
		wantLog(t, log, "event=chat_init_failed step=account_info")

		q := readIQ(t, d, "disco#info")
		if q.To != "example.net" {
			t.Fatalf("disco#info to %q, want example.net", q.To)
		}
		replyIQ(t, peer, q, "error", `<error type="cancel"><item-not-found xmlns="urn:ietf:params:xml:ns:xmpp-stanzas"/></error>`)
		<-done
		wantLog(t, log, "event=mam_skipped reason=feature")
	})
}

func TestMAM_OfflineCopyDeduped(t *testing.T) {
	t.Parallel()
	m := newMAMTest(t, nil)
	setRec(t, m.c, mamRec{Top: "r0"})
	inner := `<message xmlns="jabber:client" id="m1" type="chat" from="bob@example.net/a"><body>hi</body>` +
		`<stanza-id xmlns="urn:xmpp:sid:0" by="alice@example.net" id="r1"/></message>`
	writePeer(t, m.peer, inner)
	nextMsgs(t, m.ch, 1)
	done := runCatchup(m.c, false)
	answer(t, m.peer, readMAM(t, m.d), []mamRes{{"r1", stamp(1), inner}}, true)
	waitDone(t, done)
	noMsg(t, m.ch)
	wantLog(t, m.log, "event=message_duplicate id=m1 key=stanza-id source=mam")
}

func TestMAM_OwnResultSent(t *testing.T) {
	t.Parallel()
	m := newMAMTest(t, nil)
	setRec(t, m.c, mamRec{Top: "r0"})
	done := runCatchup(m.c, false)
	inner := `<message xmlns="jabber:client" id="m1" type="chat" from="alice@example.net/alice2" to="bob@example.net"><body>mine</body></message>`
	answer(t, m.peer, readMAM(t, m.d), []mamRes{{"r1", stamp(1), inner}}, true)
	wantMsg(t, nextMsgs(t, m.ch, 1)[0], MessageReceived{ID: "m1", From: "alice@example.net/alice2", To: "bob@example.net", Type: "chat",
		Body: "mine", StanzaID: "r1", Sent: true, Delay: minute(1), Source: SourceCatchUp})
	waitDone(t, done)
}

func TestMAM_OwnSentCopyDropped(t *testing.T) {
	t.Parallel()
	m := newMAMTest(t, nil)
	ids, _ := sendPlain(t, m.c, m.d, 1)
	setRec(t, m.c, mamRec{Top: "r0"})
	done := runCatchup(m.c, false)
	inner := `<message xmlns="jabber:client" id="` + ids[0] + `" type="chat" from="alice@example.net/phone" to="bob@example.net/a"><body>hi</body>` +
		`<origin-id xmlns="urn:xmpp:sid:0" id="` + ids[0] + `"/></message>`
	answer(t, m.peer, readMAM(t, m.d), []mamRes{{"r1", stamp(1), inner}}, true)
	waitDone(t, done)
	noMsg(t, m.ch)
	wantLog(t, m.log, "event=message_duplicate id="+ids[0]+" key=origin-id source=mam")
}

func TestMAM_OwnOMEMONoDecryptFailed(t *testing.T) {
	t.Parallel()
	r := newRecvTest(t, omemoV2, nil)
	meet(t, r.c.omemo, omemoV2, r.bob)
	accountFeatures(r.c, history.NS, nsSID)
	setRec(t, r.c, mamRec{Top: "r0"})
	done := runCatchup(r.c, false)

	inner := peerStanza(t, r.c.omemo, omemoBob, r.c, "m1", []byte(omemoTestBody), r.c.omemo.bare+"/x")
	answer(t, r.peer, readMAM(t, r.d), []mamRes{{"r1", stamp(1), inner}}, true)
	waitDone(t, done)
	noMsg(t, r.ch)
}

func TestMAM_PageOffReadLoop(t *testing.T) {
	t.Parallel()
	const n = mamPageSize
	st := &hookStore{Store: NewMemStore()}
	var count atomic.Int32
	r := newRecvTest(t, omemoV2, func(cfg *Config) {
		cfg.Store, cfg.StoreKey = st, make([]byte, 32)
		next := cfg.OnEvent
		cfg.OnEvent = func(e Event) {
			if _, ok := e.(MessageReceived); ok {
				count.Add(1)
			}
			next(e)
		}
	})
	accountFeatures(r.c, history.NS, nsSID)
	setRec(t, r.c, mamRec{Top: "r0"})
	done := runCatchup(r.c, false)
	q := readMAM(t, r.d)
	raws := make([]string, 0, n+2)
	for i := range n {
		raws = append(raws, resultMsg("", q.QueryID, mamRes{fmt.Sprintf("r%02d", i+1), stamp(i + 1), r.stanza(t, fmt.Sprintf("m%02d", i), []byte(omemoTestBody))}))
	}
	raws = append(raws, finIQ(q, `complete="true"`, "r01", fmt.Sprintf("r%02d", n)),
		`<iq xmlns="jabber:client" type="get" id="page-ping" from="example.net"><ping xmlns="urn:xmpp:ping"/></iq>`)
	st.set(func([]Op) { time.Sleep(5 * time.Millisecond) })

	pong := make(chan time.Time, 1)
	go func() {
		for {
			var s sentStanza
			if err := r.d.Decode(&s); err != nil {
				return
			}
			if s.ID == "page-ping" && s.Type == "result" {
				pong <- time.Now()
			}
		}
	}()
	if err := r.peer.SetDeadline(time.Now().Add(30 * time.Second)); err != nil {
		t.Fatal(err)
	}
	writePeer(t, r.peer, raws...)
	pinged := time.Now()
	select {
	case at := <-pong:
		if dt := at.Sub(pinged); dt > 100*time.Millisecond {
			t.Errorf("pong after %v, want < 100ms", dt)
		}
		if got := count.Load(); got >= n {
			t.Errorf("all %d messages came before the pong, want the page still running", got)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no pong within 5s")
	}
	nextMsgs(t, r.ch, n)
	waitDone(t, done)
}

func TestMAM_ResumeRerunsCutCatchUp(t *testing.T) {
	t.Parallel()
	srv := newSMServer(t)
	queries := 0
	srv.iq = func(inner string) (string, string) {
		switch {
		case strings.Contains(inner, history.NS):
			queries++
			if queries == 1 {
				return "-", ""
			}
			return "result", `<fin xmlns="urn:xmpp:mam:2" complete="true"><set xmlns="http://jabber.org/protocol/rsm"/></fin>`
		case strings.Contains(inner, "disco#info"):
			return "result", ownDisco(history.NS)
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
	nQueries := func() int {
		srv.mu.Lock()
		defer srv.mu.Unlock()
		return queries
	}
	waitFor(t, "a MAM query", func() bool { return nQueries() == 1 })
	srv.drop()
	if sc := waitConnected(t, ch); !sc[len(sc)-1].(StateChanged).Resumed {
		t.Fatalf("got %+v, want a resume", sc)
	}
	waitFor(t, "catch-up done", func() bool { return strings.Contains(log.String(), "event=mam_catchup_done") })
	if n := nQueries(); n != 2 {
		t.Fatalf("%d MAM queries, want 2", n)
	}

	waitFor(t, "chat init ok", func() bool {
		c.mu.Lock()
		defer c.mu.Unlock()
		return c.chatInitOK
	})
	for len(srv.got) > 0 {
		<-srv.got
	}
	els, _ := resumeAfterDrop(t, c, ch, srv)
	if hasElement(els, "iq") {
		t.Fatalf("IQ sent on the resumed stream: %v", names(els))
	}
}

func TestMAM_AccountInfoBeforePresence(t *testing.T) {
	t.Parallel()
	srv := newSMServer(t)
	srv.iq = func(inner string) (string, string) {
		if strings.Contains(inner, "disco#info") {
			return "result", ownDisco(nsSID)
		}
		return "", ""
	}
	c, ch := smClient(t, testConfig(), srv)
	if err := c.Connect(context.Background()); err != nil {
		t.Fatal(err)
	}
	els := srv.until(t, "presence")
	info := false
	for _, el := range els {
		info = info || el.Name.Local == "iq" && attrOf(el, "to") == "alice@example.net"
	}
	if !info {
		t.Fatalf("no IQ to our account before the initial presence: %v", names(els))
	}
	waitConnected(t, ch)
	waitFor(t, "account info", func() bool { return c.accountHas(nsSID) })
}

func TestMAM_OfflineMessageStanzaID(t *testing.T) {
	t.Parallel()
	c, ch := handlerClient(t)
	c.mu.Lock()
	c.sess, c.acctInfoID, c.acctInfo = new(xmpp.Session), "info1", make(chan struct{})
	c.mu.Unlock()
	feed(t, c, `<iq xmlns="jabber:client" type="result" id="info1">`+ownDisco(nsSID)+`</iq>`)
	feed(t, c, `<message xmlns="jabber:client" id="o1" type="chat" from="bob@example.net/a"><body>hi</body>`+
		`<delay xmlns="urn:xmpp:delay" stamp="2026-01-01T00:00:00Z"/><stanza-id xmlns="urn:xmpp:sid:0" by="alice@example.net" id="s1"/></message>`)
	if e := waitEvent(t, ch).(MessageReceived); e.StanzaID != "s1" {
		t.Fatalf("StanzaID %q, want s1", e.StanzaID)
	}
}

func gatedRecvTest(t *testing.T, bare string) (r *recvTest, release func()) {
	t.Helper()
	gate := make(chan struct{})
	var once sync.Once
	release = func() { once.Do(func() { close(gate) }) }
	r = newRecvTest(t, omemoV2, func(cfg *Config) {
		next := cfg.OnEvent
		cfg.OnEvent = func(e Event) {
			if m, ok := e.(MessageReceived); ok && strings.HasPrefix(m.From, bare+"/") {
				<-gate
			}
			next(e)
		}
	})
	t.Cleanup(release)
	r.c.mu.Lock()
	r.c.contacts[bare] = "both"
	r.c.mu.Unlock()
	accountFeatures(r.c, history.NS, nsSID)
	setRec(t, r.c, mamRec{Top: "r0"})
	return r, release
}

func readEmptyTo(t *testing.T, d *xml.Decoder, bare string) {
	t.Helper()
	var m sentStanza
	if err := d.Decode(&m); err != nil {
		t.Fatal(err)
	}
	if m.XMLName.Local != "message" || m.To != bare || !strings.Contains(m.Inner, "encrypted") {
		t.Fatalf("got %s %+v, want an OMEMO message to %s", m.XMLName.Local, m, bare)
	}
}

func TestMAM_KEXFromCatchUpHidden(t *testing.T) {
	t.Parallel()
	r, release := gatedRecvTest(t, omemoBob)
	v := omemoV2
	done := runCatchup(r.c, false)
	answer(t, r.peer, readMAM(t, r.d), []mamRes{{"r1", stamp(1), r.stanza(t, "m1", []byte(omemoTestBody))}}, true)

	if res, err := r.bob.decrypt(r.readEmpty(t)); err != nil || !res.Empty {
		t.Fatalf("reply: %+v, %v; want an empty message", res, err)
	}
	hidden := hiddenIDs(t, r.c.omemo, v)
	if len(hidden) != 1 || slices.Contains(preKeyIDs(mustBundle(t, r.c.omemo, v)), hidden[0]) {
		t.Fatalf("hidden PreKeys %v, want one out of the bundle", hidden)
	}
	release()
	if e, ok := nextMsg(t, r.ch).(MessageReceived); !ok || e.ID != "m1" {
		t.Fatalf("got %#v, want MessageReceived m1", e)
	}
	waitDone(t, done)
	if got := hiddenIDs(t, r.c.omemo, v); len(got) != 0 {
		t.Fatalf("hidden PreKeys %v after the catch-up, want none", got)
	}
	if _, err := r.c.omemo.st.preKey(v, hidden[0]); !errors.Is(err, omemo.ErrUnknownKey) {
		t.Fatalf("PreKey after the catch-up: %v, want ErrUnknownKey", err)
	}

	r = newRecvTest(t, v, nil)
	r.c.mu.Lock()
	r.c.contacts[omemoBob] = "both"
	r.c.mu.Unlock()
	accountFeatures(r.c, history.NS, nsSID)
	setRec(t, r.c, mamRec{Top: "r0"})
	done = runCatchup(r.c, false)
	q := readMAM(t, r.d)
	writePeer(t, r.peer, r.stanza(t, "m1", []byte(omemoTestBody)))
	r.readEmpty(t)
	if ids := preKeyIDs(mustBundle(t, r.c.omemo, v)); len(ids) != omemoNewPreKeys-1 {
		t.Fatalf("%d PreKeys after a live key exchange, want %d", len(ids), omemoNewPreKeys-1)
	}
	if got := hiddenIDs(t, r.c.omemo, v); len(got) != 0 {
		t.Fatalf("hidden PreKeys %v after a live key exchange, want none", got)
	}
	answer(t, r.peer, q, nil, true)
	waitDone(t, done)
}

func TestMAM_LiveKEXDuringCatchUp(t *testing.T) {
	t.Parallel()
	const carolBare = "carol@example.net"
	r, release := gatedRecvTest(t, omemoBob)
	v := omemoV2
	r.c.mu.Lock()
	r.c.contacts[carolBare] = "both"
	r.c.mu.Unlock()
	carol, _ := r.n.add(t, carolBare, nil, 0)
	meet(t, carol, v, r.c.omemo)
	list(t, r.c.omemo, v, carol)
	done := runCatchup(r.c, false)
	answer(t, r.peer, readMAM(t, r.d), []mamRes{{"r1", stamp(1), r.stanza(t, "m1", []byte(omemoTestBody))}}, true)
	r.readEmpty(t)

	writePeer(t, r.peer, peerStanza(t, carol, r.c.omemo.bare, r.c, "c1", []byte(omemoTestBody), carolBare+"/x"))
	readEmptyTo(t, r.d, carolBare)
	if e, ok := nextMsg(t, r.ch).(MessageReceived); !ok || e.ID != "c1" {
		t.Fatalf("got %#v, want MessageReceived c1", e)
	}
	ids := preKeyIDs(mustBundle(t, r.c.omemo, v))
	hidden := hiddenIDs(t, r.c.omemo, v)
	if len(ids) != omemoNewPreKeys-2 || len(hidden) != 1 || slices.Contains(ids, hidden[0]) {
		t.Fatalf("%d PreKeys, hidden %v; want %d and bob's one hidden", len(ids), hidden, omemoNewPreKeys-2)
	}
	release()
	if e, ok := nextMsg(t, r.ch).(MessageReceived); !ok || e.ID != "m1" {
		t.Fatalf("got %#v, want MessageReceived m1", e)
	}
	waitDone(t, done)
	if got := hiddenIDs(t, r.c.omemo, v); len(got) != 0 {
		t.Fatalf("hidden PreKeys %v after the catch-up, want none", got)
	}
}

func TestMAM_CutCatchUpKeepsHidden(t *testing.T) {
	t.Parallel()
	r := newRecvTest(t, omemoV2, nil)
	if err := r.c.omemo.st.s.batch([]Op{omemoPut(verIDKey(omemoHiddenPKPrefix, omemoV2, 7), make([]byte, 32))}); err != nil {
		t.Fatal(err)
	}

	r.c.endCatchup(new(xmpp.Session), true, false, &mamRun{c: r.c})
	if got := hiddenIDs(t, r.c.omemo, omemoV2); !slices.Equal(got, []uint32{7}) {
		t.Fatalf("hidden PreKeys %v, want [7]", got)
	}

	r.c.mu.Lock()
	sess := r.c.sess
	r.c.mu.Unlock()
	r.c.endCatchup(sess, false, false, &mamRun{c: r.c})
	if got := hiddenIDs(t, r.c.omemo, omemoV2); len(got) != 0 {
		t.Fatalf("hidden PreKeys %v, want none", got)
	}
}

func TestMAM_OwnOMEMONotForDeviceSent(t *testing.T) {
	t.Parallel()
	r := newRecvTest(t, omemoV2, nil)
	accountFeatures(r.c, history.NS, nsSID)
	setRec(t, r.c, mamRec{Top: "r0"})

	other, _ := r.n.add(t, r.c.omemo.bare, nil, 0)
	meet(t, other, omemoV2, r.bob)
	inner := strings.Replace(peerStanza(t, other, omemoBob, r.c, "m1", []byte(omemoTestBody), r.c.omemo.bare+"/x"),
		`to="`+r.c.jid.String()+`"`, `to="`+omemoBob+`"`, 1)
	done := runCatchup(r.c, false)
	answer(t, r.peer, readMAM(t, r.d), []mamRes{{"r1", stamp(1), inner}}, true)
	e := nextMsg(t, r.ch)
	wantFailed(t, e, ErrNotForDevice, DecryptFailed{ID: "m1", From: r.c.omemo.bare + "/x", To: omemoBob, Type: "chat", Sent: true,
		StanzaID: "r1", Delay: minute(1), Source: SourceCatchUp, Device: other.own.DeviceID, Version: omemoV2})
	if k := eventKey(e); k != (Key{Kind: KeyJID, JID: omemoBob}) {
		t.Fatalf("key %+v, want bob", k)
	}
	waitDone(t, done)
}

func TestMAM_AccountGroupchatDropped(t *testing.T) {
	t.Parallel()
	m := newMAMTest(t, nil)
	fakeRoom(t, m.c, testRoom, nsSID)
	setRec(t, m.c, mamRec{Top: "r0", TopTime: minute(0)})
	done := runCatchup(m.c, false)

	answer(t, m.peer, readMAM(t, m.d), []mamRes{{"g1", stamp(1), groupMsg(testRoom, "bob", "m-g1", `<body>g1</body>`)}, res("r2", 2)}, true)
	if got := bodies(t, m.ch, 1); got != "r2" {
		t.Fatalf("bodies %q, want r2", got)
	}
	waitDone(t, done)
	noMsg(t, m.ch)
	wantLog(t, m.log, "event=mam_result_dropped reason=groupchat")
}

func TestSec_MAM_ResultsPastLimitDropped(t *testing.T) {
	t.Parallel()
	m := newMAMTest(t, nil)
	setRec(t, m.c, mamRec{Top: "r0", TopTime: minute(0)})
	done := runCatchup(m.c, true)
	q := readMAM(t, m.d)
	if q.Max != "20" {
		t.Fatalf("query max %q, want 20", q.Max)
	}
	var rs []mamRes
	for i := 1; i <= 25; i++ {
		rs = append(rs, res(fmt.Sprintf("r%d", i), i))
	}
	answer(t, m.peer, q, rs, true)
	var want []string
	for i := 1; i <= 20; i++ {
		want = append(want, fmt.Sprintf("r%d", i))
	}
	if got := bodies(t, m.ch, 20); got != strings.Join(want, " ") {
		t.Fatalf("bodies %q, want %s", got, strings.Join(want, " "))
	}
	waitDone(t, done)
	wantLog(t, m.log, "event=mam_results_dropped reason=limit n=5")
	e := nextEvent[CatchUpEnded](t, m.ch)
	if !e.Complete {
		t.Fatalf("got Complete %v, want true", e.Complete)
	}
	noEvent(t, m.ch)
}

func TestSec_MAM_ResultsAtLimitKept(t *testing.T) {
	t.Parallel()
	m := newMAMTest(t, nil)
	setRec(t, m.c, mamRec{Top: "r0", TopTime: minute(0)})
	done := runCatchup(m.c, true)
	q := readMAM(t, m.d)
	var rs []mamRes
	for i := 1; i <= 20; i++ {
		rs = append(rs, res(fmt.Sprintf("r%d", i), i))
	}
	answer(t, m.peer, q, rs, true)
	var want []string
	for i := 1; i <= 20; i++ {
		want = append(want, fmt.Sprintf("r%d", i))
	}
	if got := bodies(t, m.ch, 20); got != strings.Join(want, " ") {
		t.Fatalf("bodies %q, want %s", got, strings.Join(want, " "))
	}
	waitDone(t, done)
	e := nextEvent[CatchUpEnded](t, m.ch)
	if !e.Complete {
		t.Fatalf("got Complete %v, want true", e.Complete)
	}
	if strings.Contains(m.log.String(), "mam_results_dropped") {
		t.Fatalf("log has mam_results_dropped:\n%s", m.log)
	}
	noEvent(t, m.ch)
}
