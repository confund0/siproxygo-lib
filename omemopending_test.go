// SPDX-License-Identifier: AGPL-3.0-only

package bisat

import (
	"bytes"
	"encoding/binary"
	"encoding/xml"
	"errors"
	"log/slog"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"mellium.im/xmlstream"

	"github.com/confund0/siproxygo-lib/internal/xmpp/history"
)

func killedClient(t *testing.T, st Store, key []byte, gateID string) *recvTest {
	t.Helper()
	gate := make(chan struct{})
	t.Cleanup(func() { close(gate) })
	r := newRecvTest(t, omemoV2, func(cfg *Config) {
		cfg.Store, cfg.StoreKey = st, key
		next := cfg.OnEvent
		cfg.OnEvent = func(e Event) {
			if m, ok := e.(MessageReceived); ok && m.ID == gateID {
				<-gate
			}
			next(e)
		}
	})
	r.c.mu.Lock()
	r.c.contacts[omemoBob] = "both"
	r.c.mu.Unlock()
	return r
}

func replayOnNewClient(t *testing.T, r *recvTest, st Store, key []byte, raw string) ([]Event, string) {
	t.Helper()
	ch := make(chan Event, 256)
	cfg := testConfig()
	cfg.Store, cfg.StoreKey = st, key
	cfg.OnEvent = func(e Event) { ch <- e }
	logs := &lockedBuf{}
	cfg.Logger = slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	c2, peer2, d2 := servedClient(t, cfg)
	addToNet(t, r.n, c2)
	accountFeatures(c2, history.NS, nsSID)
	done := runCatchup(c2, false)
	answer(t, peer2, readMAM(t, d2), []mamRes{{"r1", stamp(1), raw}}, true)
	var got []Event
	for {
		e := waitEvent(t, ch)
		switch e.(type) {
		case MessageReceived, DecryptFailed:
			got = append(got, e)
		case CatchUpEnded:
			got = append(got, e)
			waitDone(t, done)
			return got, logs.String()
		}
	}
}

func waitForNoPending(t *testing.T, st Store) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for {
		found := false
		for _, err := range st.Scan([]byte(omemoNS), []byte(omemoPendPrefix), prefixEnd([]byte(omemoPendPrefix)), false, 0) {
			if err != nil {
				t.Fatal(err)
			}
			found = true
		}
		if !found {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("a pend/ key is still there after 2s")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestOMEMOPending_PreKeyReplay(t *testing.T) {
	t.Parallel()
	st, key := NewMemStore(), bytes.Repeat([]byte{7}, 32)
	r := killedClient(t, st, key, "m1")
	accountFeatures(r.c, history.NS, nsSID)
	setRec(t, r.c, mamRec{Top: "r0"})
	raw := r.stanza(t, "m1", []byte(omemoTestBody))
	runCatchup(r.c, false)
	answer(t, r.peer, readMAM(t, r.d), []mamRes{{"r1", stamp(1), raw}}, true)
	r.readEmpty(t)
	time.Sleep(200 * time.Millisecond)

	got, logs := replayOnNewClient(t, r, st, key, raw)
	if len(got) != 2 {
		t.Fatalf("client 2 got %d events, want 2 (MessageReceived, CatchUpEnded): %#v", len(got), got)
	}
	msg, ok := got[0].(MessageReceived)
	if !ok || msg.ID != "m1" || msg.Body != "hello" || msg.Source != SourceCatchUp {
		t.Fatalf("got %#v, want MessageReceived m1 body hello SourceCatchUp", got[0])
	}
	if ce, ok := got[1].(CatchUpEnded); !ok || ce.Count != 1 || !ce.Complete {
		t.Fatalf("got %#v, want CatchUpEnded count=1 complete=true", got[1])
	}
	if strings.Contains(logs, "omemo_empty_sent") || strings.Contains(logs, "omemo_device_unlisted") {
		t.Fatalf("client 2 log has a side effect of the replay: %s", logs)
	}
}

func TestOMEMOPending_RatchetReplay(t *testing.T) {
	t.Parallel()
	st, key := NewMemStore(), bytes.Repeat([]byte{7}, 32)
	r := killedClient(t, st, key, "m2")
	writePeer(t, r.peer, r.stanza(t, "m1", []byte(omemoTestBody)))
	if _, err := r.bob.decrypt(r.readEmpty(t)); err != nil {
		t.Fatal(err)
	}
	if e, ok := nextMsg(t, r.ch).(MessageReceived); !ok || e.ID != "m1" {
		t.Fatalf("got %#v, want m1", e)
	}
	accountFeatures(r.c, history.NS, nsSID)
	setRec(t, r.c, mamRec{Top: "r0"})

	if err := r.c.omemo.st.setTrust(omemoBob, r.bob.own.DeviceID, trustVerified); err != nil {
		t.Fatal(err)
	}
	lastSeen := func() time.Time {
		devs, err := r.c.KnownDevices(omemoBob)
		if err != nil {
			t.Fatal(err)
		}
		i := slices.IndexFunc(devs, func(d Device) bool { return d.ID == r.bob.own.DeviceID })
		if i < 0 {
			t.Fatalf("device %d not known", r.bob.own.DeviceID)
		}
		return devs[i].LastSeen
	}
	before := lastSeen()

	raw := r.stanza(t, "m2", []byte(omemoTestBody))
	raw1 := strings.Replace(raw, "</message>", `<origin-id xmlns="`+nsSID+`" id="o2"/></message>`, 1)
	raw2 := strings.Replace(raw, `id="m2"`, `id="m2-other"`, 1)

	runCatchup(r.c, false)
	answer(t, r.peer, readMAM(t, r.d), []mamRes{{"r1", stamp(1), raw1}}, true)
	time.Sleep(300 * time.Millisecond)

	got, _ := replayOnNewClient(t, r, st, key, raw2)
	if len(got) != 2 {
		t.Fatalf("client 2 got %d events, want 2 (MessageReceived, CatchUpEnded): %#v", len(got), got)
	}
	msg, ok := got[0].(MessageReceived)
	if !ok || msg.ID != "m2" || msg.OriginID != "o2" || msg.Body != "hello" || msg.Source != SourceCatchUp ||
		msg.StanzaID != "r1" || !msg.Delay.Equal(minute(1)) || msg.Trust != TrustVerified {
		t.Fatalf("got %#v, want ID m2 OriginID o2 body hello SourceCatchUp StanzaID r1 Delay %v Trust verified", got[0], minute(1))
	}
	if ce, ok := got[1].(CatchUpEnded); !ok || ce.Count != 1 || !ce.Complete {
		t.Fatalf("got %#v, want CatchUpEnded count=1 complete=true", got[1])
	}
	if after := lastSeen(); !after.Equal(before) {
		t.Fatalf("lastSeen changed by the replay: %v -> %v", before, after)
	}
}

func TestOMEMOPending_NoDoubleEmit(t *testing.T) {
	t.Parallel()
	st, key := NewMemStore(), bytes.Repeat([]byte{7}, 32)
	r := newRecvTest(t, omemoV2, func(cfg *Config) { cfg.Store, cfg.StoreKey = st, key })
	accountFeatures(r.c, history.NS, nsSID)
	setRec(t, r.c, mamRec{Top: "r0"})
	raw := r.stanza(t, "m1", []byte(omemoTestBody))
	runCatchup(r.c, false)
	answer(t, r.peer, readMAM(t, r.d), []mamRes{{"r1", stamp(1), raw}}, true)
	if e, ok := nextMsg(t, r.ch).(MessageReceived); !ok || e.ID != "m1" {
		t.Fatalf("got %#v, want m1", e)
	}
	waitForNoPending(t, st)

	got, _ := replayOnNewClient(t, r, st, key, raw)
	if len(got) != 1 {
		t.Fatalf("client 2 got %d events, want 1 (CatchUpEnded): %#v", len(got), got)
	}
	if _, ok := got[0].(CatchUpEnded); !ok {
		t.Fatalf("got %#v, want CatchUpEnded", got[0])
	}
}

func TestOMEMOPending_EmptyNoCopy(t *testing.T) {
	t.Parallel()
	st, key := NewMemStore(), bytes.Repeat([]byte{7}, 32)
	r := newRecvTest(t, omemoV2, func(cfg *Config) { cfg.Store, cfg.StoreKey = st, key })
	r.c.mu.Lock()
	r.c.contacts[omemoBob] = "both"
	r.c.mu.Unlock()
	feed(t, r.c, r.stanza(t, "m1", []byte(omemoTestBody)))
	if _, err := r.bob.decrypt(r.readEmpty(t)); err != nil {
		t.Fatal(err)
	}
	if e, ok := nextMsg(t, r.ch).(MessageReceived); !ok || e.ID != "m1" {
		t.Fatalf("got %#v, want m1", e)
	}
	waitForNoPending(t, st)

	el, err := r.bob.emptyMessage(omemoV2, r.c.omemo.bare, r.c.omemo.own.DeviceID)
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	enc := xml.NewEncoder(&buf)
	if _, err := xmlstream.Copy(enc, el); err != nil {
		t.Fatal(err)
	}
	if err := enc.Flush(); err != nil {
		t.Fatal(err)
	}
	in := omemoIn{Sender: omemoBob, From: omemoBob + "/x", To: r.c.jid.String(), Sent: time.Now(),
		Elements: map[string][][]byte{nsOf(omemoV2): {buf.Bytes()}}}
	res, err := r.c.omemo.decrypt(in)
	if err != nil || !res.Empty {
		t.Fatalf("decrypt: %+v, %v; want an empty message", res, err)
	}
	found := false
	for _, serr := range st.Scan([]byte(omemoNS), []byte(omemoPendPrefix), prefixEnd([]byte(omemoPendPrefix)), false, 0) {
		if serr != nil {
			t.Fatal(serr)
		}
		found = true
	}
	if found {
		t.Fatal("an empty OMEMO message wrote a pend/ key")
	}
}

func TestOMEMOPending_Record(t *testing.T) {
	t.Parallel()
	s, _ := testOMEMOStore(t, NewMemStore(), 1)
	ik := testCurveIK(t)
	key := s.pendKey(omemoTestBare, "", omemoV2, 7, []byte("ratchet-bytes"))
	want := omemoPending{Written: time.UnixMilli(123456), ID: "m1", OriginID: "o1", Device: 7, Version: omemoV2, IK: ik, Children: []byte("hello")}
	if err := s.s.batch([]Op{s.pendingOp(key, want)}); err != nil {
		t.Fatal(err)
	}
	got, err := s.pending(key)
	if err != nil {
		t.Fatal(err)
	}
	if !got.Written.Equal(want.Written) || got.ID != want.ID || got.OriginID != want.OriginID ||
		got.Device != want.Device || got.Version != want.Version || !bytes.Equal(got.IK, want.IK) || !bytes.Equal(got.Children, want.Children) {
		t.Fatalf("got %+v, want %+v", got, want)
	}
	if err := s.deletePending(key); err != nil {
		t.Fatal(err)
	}
	if _, err := s.pending(key); !errors.Is(err, ErrNotFound) {
		t.Fatalf("after delete: err = %v, want ErrNotFound", err)
	}

	build := func(ms uint64, id, origin string, device uint32, ver byte, ik, children []byte) []byte {
		b := binary.BigEndian.AppendUint64(nil, ms)
		b = binary.AppendUvarint(b, uint64(len(id)))
		b = append(b, id...)
		b = binary.AppendUvarint(b, uint64(len(origin)))
		b = append(b, origin...)
		b = binary.BigEndian.AppendUint32(b, device)
		b = append(b, ver)
		b = binary.AppendUvarint(b, uint64(len(ik)))
		b = append(b, ik...)
		b = binary.AppendUvarint(b, uint64(len(children)))
		b = append(b, children...)
		return b
	}
	huge := append(binary.BigEndian.AppendUint64(nil, 100), 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x01)
	bad := map[string][]byte{
		"ms 0":          build(0, "m1", "o1", 7, byte(omemoV2), ik, nil),
		"ver 3":         build(100, "m1", "o1", 7, 3, ik, nil),
		"ik 31 bytes":   build(100, "m1", "o1", 7, byte(omemoV2), ik[:31], nil),
		"trailing byte": append(build(100, "m1", "o1", 7, byte(omemoV2), ik, nil), 0),
		"huge uvarint":  huge,
	}
	for name, b := range bad {
		if err := s.s.batch([]Op{{NS: []byte(omemoNS), Key: key, Value: b}}); err != nil {
			t.Fatal(err)
		}
		if _, err := s.pending(key); !errors.Is(err, errOMEMORecord) {
			t.Errorf("%s: err = %v, want errOMEMORecord", name, err)
		}
	}
}

func putPend(t *testing.T, s omemoStore, key []byte, written time.Time, ik []byte) {
	t.Helper()
	op := s.pendingOp(key, omemoPending{Written: written, ID: "m", OriginID: "o", Device: 1, Version: omemoV2, IK: ik, Children: []byte("x")})
	if err := s.s.batch([]Op{op}); err != nil {
		t.Fatal(err)
	}
}

func TestOMEMOPending_RoomReplay(t *testing.T) {
	t.Parallel()
	st, key := NewMemStore(), bytes.Repeat([]byte{7}, 32)
	r := killedClient(t, st, key, "m1")
	joinRoom(t, r.c, r.peer, r.d, r.ch, history.NS, nsSID)
	answer(t, r.peer, readMAM(t, r.d), nil, true)
	nextEvent[CatchUpEnded](t, r.ch)
	bobJoins(t, r)
	raw := peerRoomStanza(t, r.bob, r.c.omemo.bare, r.c, "m1", testRoom, "bob", []byte(omemoTestBody), omemoBob+"/x", testRoom, true)
	writeRaw(t, r.peer, raw)
	time.Sleep(200 * time.Millisecond)

	ch2 := make(chan Event, 256)
	cfg2 := testConfig()
	cfg2.Store, cfg2.StoreKey = st, key
	cfg2.OnEvent = func(e Event) { ch2 <- e }
	logs2 := &lockedBuf{}
	cfg2.Logger = slog.New(slog.NewTextHandler(logs2, &slog.HandlerOptions{Level: slog.LevelDebug}))
	c2, peer2, d2 := servedClient(t, cfg2)
	addToNet(t, r.n, c2)
	joinRoom(t, c2, peer2, d2, ch2, history.NS, nsSID)
	inner := strings.Replace(raw, "</message>",
		`<x xmlns="http://jabber.org/protocol/muc#user"><item jid="`+omemoBob+`/x"/></x></message>`, 1)
	answer(t, peer2, readMAM(t, d2), []mamRes{{"r1", rstamp(1), inner}}, true)
	e := nextMsg(t, ch2)
	m, ok := e.(MessageReceived)
	if !ok || m.Type != "groupchat" || m.JID != omemoBob || m.Body != "hello" || m.Source != SourceCatchUp {
		t.Fatalf("got %#v, want a decrypted catch-up groupchat MessageReceived from %s", e, omemoBob)
	}
	nextEvent[CatchUpEnded](t, ch2)
	waitLog(t, logs2, "probe=false", 1)
}

func TestOMEMOPending_CarbonReplay(t *testing.T) {
	t.Parallel()
	st, key := NewMemStore(), bytes.Repeat([]byte{7}, 32)
	r := killedClient(t, st, key, "m1")
	setRec(t, r.c, mamRec{Top: "r0"})
	raw := r.stanza(t, "m1", []byte(omemoTestBody))
	feed(t, r.c, carbon("received", "", "", raw))
	time.Sleep(200 * time.Millisecond)

	got, _ := replayOnNewClient(t, r, st, key, raw)
	if len(got) != 2 {
		t.Fatalf("client 2 got %d events, want 2 (MessageReceived, CatchUpEnded): %#v", len(got), got)
	}
	msg, ok := got[0].(MessageReceived)
	if !ok || msg.ID != "m1" || msg.Body != "hello" || msg.Source != SourceCatchUp {
		t.Fatalf("got %#v, want ID m1 body hello SourceCatchUp", got[0])
	}
	if ce, ok := got[1].(CatchUpEnded); !ok || ce.Count != 1 || !ce.Complete {
		t.Fatalf("got %#v, want CatchUpEnded count=1 complete=true", got[1])
	}
}

func TestOMEMOPending_SweepStore(t *testing.T) {
	t.Parallel()
	s, _ := testOMEMOStore(t, NewMemStore(), 1)
	ik := testCurveIK(t)
	now := time.Now()

	oldKey := s.pendKey(omemoTestBare, "", omemoV2, 1, []byte("k1"))
	putPend(t, s, oldKey, now.Add(-time.Hour), ik)
	newKey := s.pendKey(omemoTestBare, "", omemoV2, 2, []byte("k2"))
	putPend(t, s, newKey, now, ik)
	roomKey := s.pendKey(omemoTestBare, testRoom, omemoV2, 3, []byte("k3"))
	putPend(t, s, roomKey, now.Add(-time.Hour), ik)
	badKey := append(bytes.Clone(s.pendPrefix("")), 0xAA)
	if err := s.s.batch([]Op{{NS: []byte(omemoNS), Key: badKey, Value: []byte("not a record")}}); err != nil {
		t.Fatal(err)
	}

	n, err := s.sweepPending(s.pendPrefix(""), now.Add(-time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if n != 2 {
		t.Fatalf("swept %d, want 2 (the old and the bad record)", n)
	}
	if _, err := s.pending(oldKey); !errors.Is(err, ErrNotFound) {
		t.Fatalf("old key err %v, want ErrNotFound", err)
	}
	if _, err := s.pending(newKey); err != nil {
		t.Fatalf("new key: %v, want it to stay", err)
	}
	if _, err := s.pending(roomKey); err != nil {
		t.Fatalf("room key: %v, want another scope to stay", err)
	}
	if _, err := s.get(badKey); !errors.Is(err, ErrNotFound) {
		t.Fatalf("bad key err %v, want ErrNotFound", err)
	}
}

func TestOMEMOPending_SweepAfterCatchUp(t *testing.T) {
	t.Parallel()
	ik := testCurveIK(t)

	m := newMAMTest(t, nil)
	oldKey := m.c.omemo.st.pendKey(omemoTestBare, "", omemoV2, 1, []byte("k1"))
	putPend(t, m.c.omemo.st, oldKey, time.Now().Add(-time.Hour), ik)
	newKey := m.c.omemo.st.pendKey(omemoTestBare, "", omemoV2, 2, []byte("k2"))
	done := runCatchup(m.c, false)
	q := readMAM(t, m.d)
	time.Sleep(20 * time.Millisecond)
	putPend(t, m.c.omemo.st, newKey, time.Now(), ik)
	time.Sleep(20 * time.Millisecond)
	answer(t, m.peer, q, nil, true)
	waitDone(t, done)
	if _, err := m.c.omemo.st.pending(oldKey); !errors.Is(err, ErrNotFound) {
		t.Fatalf("old copy err %v, want ErrNotFound after a complete catch-up", err)
	}
	if _, err := m.c.omemo.st.pending(newKey); err != nil {
		t.Fatalf("new copy: %v, want it to stay", err)
	}

	m2 := newMAMTest(t, nil)
	oldKey2 := m2.c.omemo.st.pendKey(omemoTestBare, "", omemoV2, 1, []byte("k1"))
	putPend(t, m2.c.omemo.st, oldKey2, time.Now().Add(-time.Hour), ik)
	veryOldKey2 := m2.c.omemo.st.pendKey(omemoTestBare, "", omemoV2, 4, []byte("k4"))
	putPend(t, m2.c.omemo.st, veryOldKey2, time.Now().Add(-31*24*time.Hour), ik)
	done2 := runCatchup(m2.c, false)
	writePeer(t, m2.peer, errIQ(readMAM(t, m2.d), "wait", "internal-server-error"))
	waitDone(t, done2)
	if _, err := m2.c.omemo.st.pending(oldKey2); err != nil {
		t.Fatalf("old copy err %v, want it to stay after an incomplete catch-up", err)
	}
	if _, err := m2.c.omemo.st.pending(veryOldKey2); err != nil {
		t.Fatalf("31-day copy err %v, want it to stay too: the account had MAM, so this was not the no-MAM sweep", err)
	}
}

func TestOMEMOPending_SweepNoMAM(t *testing.T) {
	t.Parallel()
	m := newMAMTest(t, nil)
	accountFeatures(m.c, nsSID)
	ik := testCurveIK(t)
	oldKey := m.c.omemo.st.pendKey(omemoTestBare, "", omemoV2, 1, []byte("k1"))
	putPend(t, m.c.omemo.st, oldKey, time.Now().Add(-31*24*time.Hour), ik)
	newKey := m.c.omemo.st.pendKey(omemoTestBare, "", omemoV2, 2, []byte("k2"))
	putPend(t, m.c.omemo.st, newKey, time.Now().Add(-29*24*time.Hour), ik)

	waitDone(t, runCatchup(m.c, false))
	wantLog(t, m.log, "event=mam_skipped reason=feature")
	if _, err := m.c.omemo.st.pending(oldKey); !errors.Is(err, ErrNotFound) {
		t.Fatalf("31-day copy err %v, want ErrNotFound", err)
	}
	if _, err := m.c.omemo.st.pending(newKey); err != nil {
		t.Fatalf("29-day copy: %v, want it to stay", err)
	}
}

func TestOMEMOPending_SweepRoomOld(t *testing.T) {
	t.Parallel()
	m := newMAMTest(t, nil)
	ik := testCurveIK(t)
	oldKey := m.c.omemo.st.pendKey(omemoTestBare, testRoom, omemoV2, 1, []byte("k1"))
	putPend(t, m.c.omemo.st, oldKey, time.Now().Add(-31*24*time.Hour), ik)
	newKey := m.c.omemo.st.pendKey(omemoTestBare, testRoom, omemoV2, 2, []byte("k2"))
	putPend(t, m.c.omemo.st, newKey, time.Now().Add(-29*24*time.Hour), ik)

	done := runCatchup(m.c, false)
	answer(t, m.peer, readMAM(t, m.d), nil, true)
	waitDone(t, done)
	if _, err := m.c.omemo.st.pending(oldKey); !errors.Is(err, ErrNotFound) {
		t.Fatalf("31-day room copy err %v, want ErrNotFound", err)
	}
	if _, err := m.c.omemo.st.pending(newKey); err != nil {
		t.Fatalf("29-day room copy: %v, want it to stay", err)
	}
}

func TestOMEMOPending_SweepRoomCatchUp(t *testing.T) {
	t.Parallel()
	m := newMAMTest(t, nil)
	ik := testCurveIK(t)
	oldKey := m.c.omemo.st.pendKey(omemoTestBare, testRoom, omemoV2, 1, []byte("k1"))
	putPend(t, m.c.omemo.st, oldKey, time.Now().Add(-time.Hour), ik)
	newKey := m.c.omemo.st.pendKey(omemoTestBare, testRoom, omemoV2, 2, []byte("k2"))
	otherKey := m.c.omemo.st.pendKey(omemoTestBare, "other@conference.example.net", omemoV2, 3, []byte("k3"))
	putPend(t, m.c.omemo.st, otherKey, time.Now().Add(-time.Hour), ik)

	archiveJoin(t, m, JoinOptions{})
	q := readMAM(t, m.d)
	time.Sleep(20 * time.Millisecond)
	putPend(t, m.c.omemo.st, newKey, time.Now(), ik)
	time.Sleep(20 * time.Millisecond)
	answer(t, m.peer, q, nil, true)
	waitLog(t, m.log, "event=room_mam_done", 1)
	if _, err := m.c.omemo.st.pending(oldKey); !errors.Is(err, ErrNotFound) {
		t.Fatalf("old room copy err %v, want ErrNotFound", err)
	}
	if _, err := m.c.omemo.st.pending(newKey); err != nil {
		t.Fatalf("new room copy: %v, want it to stay", err)
	}
	if _, err := m.c.omemo.st.pending(otherKey); err != nil {
		t.Fatalf("other room copy: %v, want another room to stay", err)
	}
}

func TestOMEMOPending_SweepRoomIncomplete(t *testing.T) {
	t.Parallel()
	m := newMAMTest(t, nil)
	ik := testCurveIK(t)
	oldKey := m.c.omemo.st.pendKey(omemoTestBare, testRoom, omemoV2, 1, []byte("k1"))
	putPend(t, m.c.omemo.st, oldKey, time.Now().Add(-time.Hour), ik)

	archiveJoin(t, m, JoinOptions{})
	writePeer(t, m.peer, errIQ(readMAM(t, m.d), "wait", "internal-server-error"))
	nextEvent[CatchUpEnded](t, m.ch)
	time.Sleep(200 * time.Millisecond)
	if _, err := m.c.omemo.st.pending(oldKey); err != nil {
		t.Fatalf("old room copy err %v, want it to stay after an incomplete room catch-up", err)
	}
}

func TestOMEMOPending_SweepRoomOldOnError(t *testing.T) {
	t.Parallel()
	m := newMAMTest(t, nil)
	ik := testCurveIK(t)
	oldKey := m.c.omemo.st.pendKey(omemoTestBare, testRoom, omemoV2, 1, []byte("k1"))
	putPend(t, m.c.omemo.st, oldKey, time.Now().Add(-31*24*time.Hour), ik)

	done := runCatchup(m.c, false)
	writePeer(t, m.peer, errIQ(readMAM(t, m.d), "wait", "internal-server-error"))
	waitDone(t, done)
	if _, err := m.c.omemo.st.pending(oldKey); !errors.Is(err, ErrNotFound) {
		t.Fatalf("31-day room copy err %v, want ErrNotFound after an account catch-up that ended in an error", err)
	}
}

func TestAfterEvents(t *testing.T) {
	t.Parallel()
	c, _, _ := servedClient(t, testConfig())
	k := Key{Kind: KeyJID, JID: "bob@example.net"}

	gate := make(chan struct{})
	started := make(chan struct{}, 1)
	cancel1 := c.Listen(Filter{Keys: []Key{k}}, func(e Event) {
		started <- struct{}{}
		<-gate
	})
	defer cancel1()
	var ran2 atomic.Bool
	cancel2 := c.Listen(Filter{Keys: []Key{k}}, func(e Event) { ran2.Store(true) })
	defer cancel2()

	c.mu.Lock()
	c.emit(MessageReceived{ID: "m1", From: "bob@example.net", To: "alice@example.net/phone"})
	c.mu.Unlock()
	<-started

	done := make(chan struct{})
	c.afterEvents(map[Key]bool{k: true}, func() { close(done) })
	select {
	case <-done:
		t.Fatal("done ran before the gate opened")
	case <-time.After(100 * time.Millisecond):
	}
	close(gate)
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("done did not run once the gate opened")
	}
	if !ran2.Load() {
		t.Fatal("listener 2 never ran")
	}

	done2 := make(chan struct{})
	c.afterEvents(map[Key]bool{{Kind: KeyJID, JID: "nobody@example.net"}: true}, func() { close(done2) })
	select {
	case <-done2:
	case <-time.After(2 * time.Second):
		t.Fatal("done did not run at once with no lanes")
	}

	gate3 := make(chan struct{})
	t.Cleanup(func() { close(gate3) })
	started3 := make(chan struct{}, 1)
	cancel3 := c.Listen(Filter{Keys: []Key{k}}, func(e Event) {
		started3 <- struct{}{}
		<-gate3
	})
	c.mu.Lock()
	c.emit(MessageReceived{ID: "m2", From: "bob@example.net", To: "alice@example.net/phone"})
	c.mu.Unlock()
	<-started3
	cancel3()
	done3 := make(chan struct{})
	c.afterEvents(map[Key]bool{k: true}, func() { close(done3) })
	select {
	case <-done3:
	case <-time.After(2 * time.Second):
		t.Fatal("done was held up by a cancelled listener's lane")
	}
}
