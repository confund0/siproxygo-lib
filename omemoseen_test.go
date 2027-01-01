// SPDX-License-Identifier: AGPL-3.0-only

package bisat

import (
	"bytes"
	"encoding/binary"
	"errors"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/confund0/siproxygo-lib/internal/xmpp/history"
)

func rawSeenRecord(ids []uint32, mss []uint64) []byte {
	b := binary.AppendUvarint(nil, uint64(len(ids)))
	for i, id := range ids {
		b = binary.BigEndian.AppendUint32(b, id)
		b = binary.BigEndian.AppendUint64(b, mss[i])
	}
	return b
}

func isSeenBatch(ops []Op) bool {
	return slices.ContainsFunc(ops, func(op Op) bool { return bytes.HasPrefix(op.Key, []byte(omemoSeenPrefix)) })
}

type seenFailStore struct {
	Store
}

func (s *seenFailStore) Batch(ops []Op) error {
	if isSeenBatch(ops) {
		return errors.New("seen fail store: batch")
	}
	return s.Store.Batch(ops)
}

func pubDevices(t *testing.T, m *omemoManager, bare string) []Device {
	t.Helper()
	defer m.lockBares(bare)()
	devs, err := m.publicDevices(bare)
	if err != nil {
		t.Fatal(err)
	}
	return devs
}

func lastSeenOf(t *testing.T, m *omemoManager, bare string, id uint32) time.Time {
	t.Helper()
	for _, d := range pubDevices(t, m, bare) {
		if d.ID == id {
			return d.LastSeen
		}
	}
	t.Fatalf("no device %d of %s", id, bare)
	return time.Time{}
}

func devLastSeen(t *testing.T, c *Client, bare string, id uint32) time.Time {
	t.Helper()
	devs, err := c.KnownDevices(bare)
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range devs {
		if d.ID == id {
			return d.LastSeen
		}
	}
	t.Fatalf("no device %d of %s", id, bare)
	return time.Time{}
}

func storedSeen(t *testing.T, m *omemoManager, bare string, id uint32) time.Time {
	t.Helper()
	rec, err := m.st.seen(bare)
	if err != nil {
		t.Fatal(err)
	}
	return rec[id]
}

func TestOMEMO_LastSeenRecord(t *testing.T) {
	t.Parallel()
	s, _ := testOMEMOStore(t, NewMemStore(), 1)
	t0 := time.Now().Truncate(time.Millisecond)
	seen := map[uint32]time.Time{7: t0, 9: t0.Add(time.Hour)}
	if err := s.s.batch([]Op{s.seenOp(omemoTestBare, seen)}); err != nil {
		t.Fatal(err)
	}
	got, err := s.seen(omemoTestBare)
	if err != nil || !reflect.DeepEqual(got, seen) {
		t.Fatalf("seen() = %+v, %v; want %+v", got, err, seen)
	}

	ns := []byte(omemoNS)
	bad := map[string][]byte{
		"short":         rawSeenRecord([]uint32{7}, []uint64{1})[:5],
		"unsorted":      rawSeenRecord([]uint32{9, 7}, []uint64{1, 1}),
		"ms zero":       rawSeenRecord([]uint32{7}, []uint64{0}),
		"trailing byte": append(rawSeenRecord([]uint32{7}, []uint64{1}), 9),
	}
	for name, b := range bad {
		if err := s.s.batch([]Op{{NS: ns, Key: s.seenKey(omemoTestBare), Value: b}}); err != nil {
			t.Fatal(err)
		}
		if _, err := s.seen(omemoTestBare); !errors.Is(err, errOMEMORecord) {
			t.Errorf("%s: err = %v, want errOMEMORecord", name, err)
		}
	}
}

func TestOMEMO_LastSeenHugeCount(t *testing.T) {
	s, _ := testOMEMOStore(t, NewMemStore(), 1)
	b := binary.AppendUvarint(nil, 1<<20)
	if err := s.s.batch([]Op{{NS: []byte(omemoNS), Key: s.seenKey(omemoTestBare), Value: b}}); err != nil {
		t.Fatal(err)
	}

	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	_, err := s.seen(omemoTestBare)
	runtime.ReadMemStats(&after)

	if !errors.Is(err, errOMEMORecord) {
		t.Fatalf("err = %v, want errOMEMORecord", err)
	}
	if grew := after.TotalAlloc - before.TotalAlloc; grew > 1<<20 {
		t.Fatalf("seen() allocated %d bytes for an untrusted count, want at most 1 MiB", grew)
	}
}

func TestOMEMO_LastSeenEpochStamp(t *testing.T) {
	t.Parallel()
	eachVersion(t, func(t *testing.T, v Version) {
		n := newOMEMONet()
		alice, _ := n.add(t, omemoAlice, nil, 0)
		bob, _ := n.add(t, omemoTestBare, nil, 0)
		meet(t, alice, v, bob)
		meet(t, bob, v, alice)
		now := time.Now().Truncate(time.Millisecond)
		alice.now = func() time.Time { return now }

		in := mustEncrypt(t, bob, alice.bare).in()
		in.Sent = time.Unix(0, 0)
		mustDecrypt(t, alice, in)

		if _, err := alice.st.seen(bob.bare); err != nil {
			t.Fatalf("seen/ record does not decode: %v", err)
		}
		if got := lastSeenOf(t, alice, bob.bare, bob.own.DeviceID); !got.Equal(now) {
			t.Fatalf("LastSeen = %v, want clamped to now %v", got, now)
		}
	})
}

func TestOMEMO_LastSeenNoRecord(t *testing.T) {
	t.Parallel()
	n := newOMEMONet()
	st := NewMemStore()
	alice1, _ := n.add(t, omemoAlice, st, 0)
	ns := []byte(omemoNS)

	dev := []byte{1, 0, 0, 0, 7, 0, 0, 1, byte(omemoV2), 1}
	if err := alice1.st.s.batch([]Op{{NS: ns, Key: alice1.st.devKey(omemoTestBare), Value: dev}}); err != nil {
		t.Fatal(err)
	}
	devs := pubDevices(t, alice1, omemoTestBare)
	if len(devs) != 1 || !devs[0].LastSeen.IsZero() {
		t.Fatalf("devices = %+v, want one device with LastSeen zero", devs)
	}

	if err := alice1.st.s.batch([]Op{{NS: ns, Key: alice1.st.seenKey(omemoTestBare), Value: []byte{1}}}); err != nil {
		t.Fatal(err)
	}
	alice2, logs2 := n.add(t, omemoAlice, st, 0)
	devs = pubDevices(t, alice2, omemoTestBare)
	if len(devs) != 1 || !devs[0].LastSeen.IsZero() {
		t.Fatalf("devices = %+v, want one device with LastSeen zero", devs)
	}
	if !strings.Contains(logs2.String(), "event=omemo_seen_bad") {
		t.Errorf("no omemo_seen_bad in:\n%s", logs2)
	}
}

func TestOMEMO_LastSeenOnDecrypt(t *testing.T) {
	t.Parallel()
	eachVersion(t, func(t *testing.T, v Version) {
		n := newOMEMONet()
		alice, _ := n.add(t, omemoAlice, nil, 0)
		bob, _ := n.add(t, omemoTestBare, nil, 0)
		meet(t, alice, v, bob)
		meet(t, bob, v, alice)
		t0 := time.Now().Add(-3 * time.Hour).Truncate(time.Millisecond)
		alice.now = func() time.Time { return t0.Add(3 * time.Hour) }

		in := mustEncrypt(t, bob, alice.bare).in()
		in.Sent = t0
		mustDecrypt(t, alice, in)

		if got := lastSeenOf(t, alice, bob.bare, bob.own.DeviceID); !got.Equal(t0) {
			t.Fatalf("memory LastSeen = %v, want %v", got, t0)
		}
		if got := storedSeen(t, alice, bob.bare, bob.own.DeviceID); !got.Equal(t0) {
			t.Fatalf("stored LastSeen = %v, want %v", got, t0)
		}
	})
}

func TestOMEMO_LastSeenOnlyForward(t *testing.T) {
	t.Parallel()
	eachVersion(t, func(t *testing.T, v Version) {
		n := newOMEMONet()
		alice, _ := n.add(t, omemoAlice, nil, 0)
		bob, _ := n.add(t, omemoTestBare, nil, 0)
		meet(t, alice, v, bob)
		meet(t, bob, v, alice)
		t0 := time.Now().Add(-3 * time.Hour).Truncate(time.Millisecond)
		alice.now = func() time.Time { return t0.Add(3 * time.Hour) }

		in := mustEncrypt(t, bob, alice.bare).in()
		in.Sent = t0
		mustDecrypt(t, alice, in)

		old := mustEncrypt(t, bob, alice.bare).in()
		old.Sent = t0.Add(-time.Hour)
		mustDecrypt(t, alice, old)

		if got := lastSeenOf(t, alice, bob.bare, bob.own.DeviceID); !got.Equal(t0) {
			t.Fatalf("memory LastSeen = %v, want unchanged %v", got, t0)
		}
		if got := storedSeen(t, alice, bob.bare, bob.own.DeviceID); !got.Equal(t0) {
			t.Fatalf("stored LastSeen = %v, want unchanged %v", got, t0)
		}
	})
}

func TestOMEMO_LastSeenThrottle(t *testing.T) {
	t.Parallel()
	eachVersion(t, func(t *testing.T, v Version) {
		n := newOMEMONet()
		st := &hookStore{Store: NewMemStore()}
		alice, _ := n.add(t, omemoAlice, st, 0)
		bob, _ := n.add(t, omemoTestBare, nil, 0)
		meet(t, alice, v, bob)
		meet(t, bob, v, alice)
		t0 := time.Now().Add(-3 * time.Hour).Truncate(time.Millisecond)
		alice.now = func() time.Time { return t0.Add(3 * time.Hour) }

		in := mustEncrypt(t, bob, alice.bare).in()
		in.Sent = t0
		mustDecrypt(t, alice, in)

		var sawSeenWrite bool
		st.set(func(ops []Op) {
			if isSeenBatch(ops) {
				sawSeenWrite = true
			}
		})

		in2 := mustEncrypt(t, bob, alice.bare).in()
		in2.Sent = t0.Add(30 * time.Minute)
		mustDecrypt(t, alice, in2)
		if sawSeenWrite {
			t.Fatal("a seen/ write within the throttle window")
		}
		if got := lastSeenOf(t, alice, bob.bare, bob.own.DeviceID); !got.Equal(t0.Add(30 * time.Minute)) {
			t.Fatalf("memory LastSeen = %v, want t0+30m", got)
		}
		if got := storedSeen(t, alice, bob.bare, bob.own.DeviceID); !got.Equal(t0) {
			t.Fatalf("stored LastSeen = %v, want t0 (no write yet)", got)
		}

		in3 := mustEncrypt(t, bob, alice.bare).in()
		in3.Sent = t0.Add(61 * time.Minute)
		mustDecrypt(t, alice, in3)
		if !sawSeenWrite {
			t.Fatal("no seen/ write past the throttle window")
		}
		if got := storedSeen(t, alice, bob.bare, bob.own.DeviceID); !got.Equal(t0.Add(61 * time.Minute)) {
			t.Fatalf("stored LastSeen = %v, want t0+61m", got)
		}

		alice2, _ := n.add(t, omemoAlice, st, 0)
		if got := lastSeenOf(t, alice2, bob.bare, bob.own.DeviceID); !got.Equal(t0.Add(61 * time.Minute)) {
			t.Fatalf("second manager LastSeen = %v, want t0+61m", got)
		}
	})
}

func TestOMEMO_LastSeenFutureClamped(t *testing.T) {
	t.Parallel()
	eachVersion(t, func(t *testing.T, v Version) {
		n := newOMEMONet()
		alice, _ := n.add(t, omemoAlice, nil, 0)
		bob, _ := n.add(t, omemoTestBare, nil, 0)
		meet(t, alice, v, bob)
		meet(t, bob, v, alice)
		now := time.Now().Truncate(time.Millisecond)
		alice.now = func() time.Time { return now }

		in := mustEncrypt(t, bob, alice.bare).in()
		in.Sent = now.Add(time.Hour)
		mustDecrypt(t, alice, in)

		if got := lastSeenOf(t, alice, bob.bare, bob.own.DeviceID); !got.Equal(now) {
			t.Fatalf("LastSeen = %v, want pinned now %v", got, now)
		}
	})
}

func TestOMEMO_LastSeenDuplicateNoMove(t *testing.T) {
	t.Parallel()
	eachVersion(t, func(t *testing.T, v Version) {
		n := newOMEMONet()
		alice, _ := n.add(t, omemoAlice, nil, 0)
		bob, _ := n.add(t, omemoTestBare, nil, 0)
		meet(t, alice, v, bob)
		meet(t, bob, v, alice)
		t0 := time.Now().Add(-time.Hour).Truncate(time.Millisecond)
		alice.now = func() time.Time { return t0.Add(time.Hour) }

		in := mustEncrypt(t, bob, alice.bare).in()
		in.Sent = t0
		mustDecrypt(t, alice, in)

		in.Sent = t0.Add(2 * time.Hour)
		clearPending(t, alice)
		if _, err := alice.decrypt(in); !errors.Is(err, errOMEMODuplicate) {
			t.Fatalf("replay: err = %v, want errOMEMODuplicate", err)
		}
		if got := lastSeenOf(t, alice, bob.bare, bob.own.DeviceID); !got.Equal(t0) {
			t.Fatalf("LastSeen = %v, want unchanged %v", got, t0)
		}
	})
}

func TestOMEMO_LastSeenNoDevicesChanged(t *testing.T) {
	t.Parallel()
	eachVersion(t, func(t *testing.T, v Version) {
		n := newOMEMONet()
		alice, _ := n.add(t, omemoAlice, nil, 0)
		bob, _ := n.add(t, omemoTestBare, nil, 0)
		meet(t, alice, v, bob)
		meet(t, bob, v, alice)
		t0 := time.Now().Truncate(time.Millisecond)
		alice.now = func() time.Time { return t0.Add(time.Hour) }

		in := mustEncrypt(t, bob, alice.bare).in()
		in.Sent = t0
		mustDecrypt(t, alice, in)
		alice.mu.Lock()
		alice.dirty = nil
		alice.mu.Unlock()

		in2 := mustEncrypt(t, bob, alice.bare).in()
		in2.Sent = t0.Add(time.Minute)
		mustDecrypt(t, alice, in2)
		alice.mu.Lock()
		dn := len(alice.dirty)
		alice.mu.Unlock()
		if dn != 0 {
			t.Fatalf("dirty = %d bares, want 0 (no DevicesChanged for a sighting)", dn)
		}
	})
}

func TestOMEMO_LastSeenStoreWriteFails(t *testing.T) {
	t.Parallel()
	eachVersion(t, func(t *testing.T, v Version) {
		n := newOMEMONet()
		st := &seenFailStore{Store: NewMemStore()}
		alice, logs := n.add(t, omemoAlice, st, 0)
		bob, _ := n.add(t, omemoTestBare, nil, 0)
		meet(t, alice, v, bob)
		meet(t, bob, v, alice)
		t0 := time.Now().Truncate(time.Millisecond)
		alice.now = func() time.Time { return t0 }

		in := mustEncrypt(t, bob, alice.bare).in()
		in.Sent = t0
		mustDecrypt(t, alice, in)

		if got := lastSeenOf(t, alice, bob.bare, bob.own.DeviceID); !got.Equal(t0) {
			t.Fatalf("memory LastSeen = %v, want %v", got, t0)
		}
		if !strings.Contains(logs.String(), "action=store_failed") {
			t.Errorf("no action=store_failed in:\n%s", logs)
		}
	})
}

func TestOMEMO_LastSeen1to1Live(t *testing.T) {
	t.Parallel()
	r := newRecvTest(t, omemoV2, nil)
	before := time.Now().Truncate(time.Millisecond)
	feed(t, r.c, r.stanza(t, "m1", []byte(omemoTestBody)))
	if e, ok := nextMsg(t, r.ch).(MessageReceived); !ok {
		t.Fatalf("got %#v, want MessageReceived", e)
	}
	after := time.Now()
	got := devLastSeen(t, r.c, omemoBob, r.bob.own.DeviceID)
	if got.Before(before) || got.After(after) {
		t.Fatalf("LastSeen = %v, want within [%v, %v]", got, before, after)
	}
}

func TestOMEMO_LastSeenOffline(t *testing.T) {
	t.Parallel()
	r := newRecvTest(t, omemoV2, nil)
	raw := r.stanza(t, "m1", []byte(omemoTestBody))
	raw = strings.Replace(raw, "</message>", `<delay xmlns="urn:xmpp:delay" from="example.net" stamp="2026-01-02T03:04:05Z"/></message>`, 1)
	feed(t, r.c, raw)
	e := nextMsg(t, r.ch)
	m, ok := e.(MessageReceived)
	if !ok || m.Source != SourceHeld {
		t.Fatalf("got %#v, want a held MessageReceived", e)
	}
	want := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	got := devLastSeen(t, r.c, omemoBob, r.bob.own.DeviceID)
	if !got.Equal(want) {
		t.Fatalf("LastSeen = %v, want %v", got, want)
	}
}

func TestXEP0280_LastSeenCarbonSent(t *testing.T) {
	t.Parallel()
	r := newRecvTest(t, omemoV2, nil)
	own := r.c.omemo

	twin, _ := r.n.add(t, own.bare, nil, 0)
	meet(t, twin, omemoV2, r.bob)
	meet(t, twin, omemoV2, own)
	if _, _, err := own.st.applyDeviceList(own.bare, omemoV2, listed(own.own.DeviceID, twin.own.DeviceID), 0); err != nil {
		t.Fatal(err)
	}
	trustPeer(t, own, twin, trustTrusted)
	elems, skips, err := twin.encrypt(t.Context(), []string{omemoBob}, []byte(omemoTestBody), own.bare+"/other", omemoBob, false, nil)
	if err != nil {
		t.Fatalf("encrypt: %v, skips %+v", err, skips)
	}
	out := parseOut(t, twin, elems, nil)
	inner := `<message xmlns="jabber:client" id="c1" type="chat" from="` + own.bare + `/other" to="` + omemoBob + `"><body>` + omemoFallbackBody + `</body>` +
		string(out.raw[out.ns[0]][0]) + `<encryption xmlns="` + nsEME + `" namespace="` + out.ns[0] + `"/></message>`
	before := time.Now().Truncate(time.Millisecond)
	feed(t, r.c, carbon("sent", "", "", inner))
	if e, ok := nextMsg(t, r.ch).(MessageReceived); !ok {
		t.Fatalf("got %#v, want MessageReceived", e)
	}
	after := time.Now()
	got := devLastSeen(t, r.c, own.bare, twin.own.DeviceID)
	if got.Before(before) || got.After(after) {
		t.Fatalf("LastSeen = %v, want within [%v, %v]", got, before, after)
	}
}

func TestXEP0280_LastSeenCarbonReceived(t *testing.T) {
	t.Parallel()
	r := newRecvTest(t, omemoV2, nil)
	to := r.c.omemo.bare + "/other"
	elems, skips, err := r.bob.encrypt(t.Context(), []string{r.c.omemo.bare}, []byte(omemoTestBody), omemoBob+"/x", to, false, nil)
	if err != nil {
		t.Fatalf("encrypt: %v, skips %+v", err, skips)
	}
	out := parseOut(t, r.bob, elems, nil)
	inner := `<message xmlns="jabber:client" id="c1" type="chat" from="` + omemoBob + `/x" to="` + to + `"><body>` + omemoFallbackBody + `</body>` +
		string(out.raw[out.ns[0]][0]) + `<encryption xmlns="` + nsEME + `" namespace="` + out.ns[0] + `"/></message>`
	want := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	feed(t, r.c, carbon("received", "", want.Format(time.RFC3339), inner))
	if e, ok := nextMsg(t, r.ch).(MessageReceived); !ok {
		t.Fatalf("got %#v, want MessageReceived", e)
	}
	got := devLastSeen(t, r.c, omemoBob, r.bob.own.DeviceID)
	if !got.Equal(want) {
		t.Fatalf("LastSeen = %v, want %v", got, want)
	}
}

func TestMAM_LastSeenOldStampNoMoveBack(t *testing.T) {
	t.Parallel()
	r := newRecvTest(t, omemoV2, nil)
	r.c.mu.Lock()
	r.c.contacts[omemoBob] = "both"
	r.c.mu.Unlock()
	accountFeatures(r.c, history.NS, nsSID)
	before := time.Now().Truncate(time.Millisecond)
	feed(t, r.c, r.stanza(t, "m1", []byte(omemoTestBody)))
	if e, ok := nextMsg(t, r.ch).(MessageReceived); !ok {
		t.Fatalf("got %#v, want MessageReceived", e)
	}
	after := time.Now()
	live := devLastSeen(t, r.c, omemoBob, r.bob.own.DeviceID)
	if live.Before(before) || live.After(after) {
		t.Fatalf("live LastSeen = %v, want within [%v, %v]", live, before, after)
	}
	r.readEmpty(t)

	setRec(t, r.c, mamRec{Top: "r0"})
	done := runCatchup(r.c, false)
	q := readMAM(t, r.d)
	answer(t, r.peer, q, []mamRes{{"r1", stamp(1), r.stanza(t, "m2", []byte(omemoTestBody))}}, true)
	waitDone(t, done)
	if e, ok := nextMsg(t, r.ch).(MessageReceived); !ok {
		t.Fatalf("got %#v, want MessageReceived for the catch-up result", e)
	}
	if got := devLastSeen(t, r.c, omemoBob, r.bob.own.DeviceID); !got.Equal(live) {
		t.Fatalf("LastSeen moved back to the MAM stamp: got %v, want unchanged %v", got, live)
	}

	r2 := newRecvTest(t, omemoV2, nil)
	accountFeatures(r2.c, history.NS, nsSID)
	setRec(t, r2.c, mamRec{Top: "r0"})
	done2 := runCatchup(r2.c, false)
	q2 := readMAM(t, r2.d)
	answer(t, r2.peer, q2, []mamRes{{"r1", stamp(1), r2.stanza(t, "m1", []byte(omemoTestBody))}}, true)
	waitDone(t, done2)
	if e, ok := nextMsg(t, r2.ch).(MessageReceived); !ok {
		t.Fatalf("got %#v, want MessageReceived for the catch-up result", e)
	}
	want := minute(1)
	if got := devLastSeen(t, r2.c, omemoBob, r2.bob.own.DeviceID); !got.Equal(want) {
		t.Fatalf("LastSeen = %v, want %v", got, want)
	}
}

func TestXEP0384_5_8_LastSeenRoom(t *testing.T) {
	t.Parallel()
	r := newRecvTest(t, omemoV2, nil)
	joinRoom(t, r.c, r.peer, r.d, r.ch)
	bobJoins(t, r)
	before := time.Now().Truncate(time.Millisecond)
	writeRaw(t, r.peer, peerRoomStanza(t, r.bob, r.c.omemo.bare, r.c, "m1", testRoom, "bob", []byte(omemoTestBody), omemoBob+"/x", testRoom, true))
	if e, ok := nextMsg(t, r.ch).(MessageReceived); !ok {
		t.Fatalf("got %#v, want MessageReceived", e)
	}
	after := time.Now()
	got := devLastSeen(t, r.c, omemoBob, r.bob.own.DeviceID)
	if got.Before(before) || got.After(after) {
		t.Fatalf("LastSeen = %v, want within [%v, %v]", got, before, after)
	}
}

func TestOMEMO_LastSeenNoDevicesEvent(t *testing.T) {
	t.Parallel()
	r := newRecvTest(t, omemoV2, nil)
	feed(t, r.c, r.stanza(t, "m1", []byte(omemoTestBody)))

settle:
	for {
		select {
		case <-r.ch:
		case <-time.After(200 * time.Millisecond):
			break settle
		}
	}

	feed(t, r.c, r.stanza(t, "m2", []byte(omemoTestBody)))
	seenMsg := false
	for {
		select {
		case e := <-r.ch:
			if _, ok := e.(DevicesChanged); ok {
				t.Fatalf("got DevicesChanged for a sighting: %#v", e)
			}
			switch e.(type) {
			case MessageReceived:
				seenMsg = true
			case DecryptFailed:
				t.Fatalf("m2 did not decrypt: %#v", e)
			}
		case <-time.After(200 * time.Millisecond):
			if !seenMsg {
				t.Fatal("no MessageReceived within 200ms")
			}
			return
		}
	}
}
