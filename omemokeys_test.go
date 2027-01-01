// SPDX-License-Identifier: AGPL-3.0-only

package bisat

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/confund0/siproxygo-lib/internal/omemo"
)

func verifyBundle(v Version, b omemo.Bundle) error {
	if v == omemoAxolotl {
		return b.VerifyAxolotl()
	}
	return b.Verify()
}

func preKeyIDs(b omemo.Bundle) []uint32 {
	var ids []uint32
	for _, pk := range b.PreKeys {
		ids = append(ids, pk.ID)
	}
	return ids
}

func mustBundle(t *testing.T, m *omemoManager, v Version) omemo.Bundle {
	t.Helper()
	b, err := m.bundle(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func onlyPreKey(t *testing.T, b omemo.Bundle, id uint32) omemo.Bundle {
	t.Helper()
	i := slices.IndexFunc(b.PreKeys, func(pk omemo.BundlePreKey) bool { return pk.ID == id })
	if i < 0 {
		t.Fatalf("bundle has no PreKey %d", id)
	}
	b.PreKeys = []omemo.BundlePreKey{b.PreKeys[i]}
	return b
}

func fixedBundle(m *omemoManager, b omemo.Bundle) {
	m.fetch = func(context.Context, Version, string, uint32) (omemo.Bundle, error) { return b, nil }
}

func TestXEP0384_4_2_PreKeysRefilled(t *testing.T) {
	t.Parallel()
	eachVersion(t, func(t *testing.T, v Version) {
		st := &batchCounter{Store: NewMemStore()}
		m, logs := newOMEMONet().add(t, omemoTestBare, st, 0)
		var ops []Op
		for id := uint32(1); id <= 80; id++ {
			ops = append(ops, Op{NS: []byte(omemoNS), Key: verIDKey(omemoPKPrefix, v, id), Delete: true})
		}
		if err := m.st.s.batch(ops); err != nil {
			t.Fatal(err)
		}
		if err := m.maintain(v); err != nil {
			t.Fatal(err)
		}
		if n := countPrefix(omemoRawKeys(t, st), verKey(omemoPKPrefix, v)); n != omemoNewPreKeys {
			t.Fatalf("%d PreKeys, want %d", n, omemoNewPreKeys)
		}
		for _, id := range []uint32{81, 101, 180} {
			if _, err := m.st.preKey(v, id); err != nil {
				t.Errorf("PreKey %d: %v", id, err)
			}
		}
		if _, err := m.st.preKey(v, 181); !errors.Is(err, omemo.ErrUnknownKey) {
			t.Errorf("PreKey 181: %v, want ErrUnknownKey", err)
		}
		if ids, err := m.st.get(verKey(omemoIDsPrefix, v)); err != nil || !bytes.Equal(ids, []byte{0, 0, 0, 1, 0, 0, 0, 181}) {
			t.Errorf("ids record = %x, %v; want SPK 1, next PreKey 181", ids, err)
		}
		if want := fmt.Sprintf("event=omemo_prekeys_added version=%d n=80", v); !strings.Contains(logs.String(), want) {
			t.Errorf("log wants %q:\n%s", want, logs)
		}
		st.batches = 0
		if err := m.maintain(v); err != nil || st.batches != 0 {
			t.Fatalf("second maintain: %d batches, %v; want none", st.batches, err)
		}
	})
}

func TestXEP0384_4_2_SPKRotatedAfterWeek(t *testing.T) {
	t.Parallel()
	eachVersion(t, func(t *testing.T, v Version) {
		m, logs := newOMEMONet().add(t, omemoTestBare, nil, 0)
		spk, err := m.st.signedPreKey(v, 1)
		if err != nil {
			t.Fatal(err)
		}
		before := mustBundle(t, m, v)
		m.now = func() time.Time { return spk.Created.Add(omemoSPKPeriod - time.Second) }
		if err := m.maintain(v); err != nil {
			t.Fatal(err)
		}
		if b := mustBundle(t, m, v); !sameBundle(b, before) {
			t.Fatalf("bundle changed before 7 days: SPK %d", b.SPKID)
		}
		m.now = func() time.Time { return spk.Created.Add(omemoSPKPeriod) }
		if err := m.maintain(v); err != nil {
			t.Fatal(err)
		}
		b := mustBundle(t, m, v)
		if b.SPKID != 2 || bytes.Equal(b.SPK, before.SPK) || !bytes.Equal(b.IK, before.IK) {
			t.Fatalf("after 7 days: SPK %d, same SPK %v, same IK %v; want SPK 2, a new SPK, the same IK",
				b.SPKID, bytes.Equal(b.SPK, before.SPK), bytes.Equal(b.IK, before.IK))
		}
		if err := verifyBundle(v, b); err != nil {
			t.Fatalf("new SPK signature: %v", err)
		}
		if !slices.Equal(preKeyIDs(b), preKeyIDs(before)) {
			t.Error("PreKeys changed with the SPK")
		}
		if want := fmt.Sprintf("event=omemo_spk_rotated version=%d spk_id=2 deleted=0", v); !strings.Contains(logs.String(), want) {
			t.Errorf("log wants %q:\n%s", want, logs)
		}
	})
}

func TestXEP0384_4_2_OldSPKKeptOnePeriod(t *testing.T) {
	t.Parallel()
	eachVersion(t, func(t *testing.T, v Version) {
		n := newOMEMONet()
		alice, _ := n.add(t, omemoAlice, nil, 0)
		bob, _ := n.add(t, omemoTestBare, nil, 0)
		carol, _ := n.add(t, "carol@localhost", nil, 0)
		meet(t, alice, v, bob)
		meet(t, carol, v, bob)
		spk, err := bob.st.signedPreKey(v, 1)
		if err != nil {
			t.Fatal(err)
		}
		old := mustBundle(t, bob, v)
		rotate := func(periods time.Duration) {
			t.Helper()
			bob.now = func() time.Time { return spk.Created.Add(periods * omemoSPKPeriod) }
			if err := bob.maintain(v); err != nil {
				t.Fatal(err)
			}
		}

		o := mustEncrypt(t, alice, bob.bare)
		rotate(1)
		used := mustDecrypt(t, bob, o.in()).UsedPreKey
		if used == 0 {
			t.Fatal("no PreKey used")
		}

		var pk uint32
		for _, id := range preKeyIDs(old) {
			if id != used {
				pk = id
				break
			}
		}
		fixedBundle(carol, onlyPreKey(t, old, pk))
		o = mustEncrypt(t, carol, bob.bare)
		rotate(2)
		if _, err := bob.decrypt(o.in()); !errors.Is(err, omemo.ErrUnknownKey) {
			t.Fatalf("key exchange on SPK 1 after two rotations: %v, want ErrUnknownKey", err)
		}
		if _, err := bob.st.preKey(v, pk); err != nil {
			t.Fatalf("PreKey %d: %v; want it kept", pk, err)
		}
		if n := countPrefix(omemoRawKeys(t, bob.st.s.s), verKey(omemoSPKPrefix, v)); n != 2 {
			t.Fatalf("%d SPK records, want 2", n)
		}
	})
}

func TestXEP0384_5_6_PreKeyDeleted(t *testing.T) {
	t.Parallel()
	eachVersion(t, func(t *testing.T, v Version) {
		n := newOMEMONet()
		alice, _ := n.add(t, omemoAlice, nil, 0)
		bob, logs := n.add(t, omemoTestBare, nil, 0)
		meet(t, alice, v, bob)
		used := mustDecrypt(t, bob, mustEncrypt(t, alice, bob.bare).in()).UsedPreKey
		if used == 0 {
			t.Fatal("no PreKey used")
		}
		if _, err := bob.st.preKey(v, used); !errors.Is(err, omemo.ErrUnknownKey) {
			t.Fatalf("used PreKey: %v, want ErrUnknownKey", err)
		}
		if ids := preKeyIDs(mustBundle(t, bob, v)); len(ids) != omemoNewPreKeys-1 || slices.Contains(ids, used) {
			t.Fatalf("bundle: %d PreKeys, has %d: %v; want 99 without it", len(ids), used, slices.Contains(ids, used))
		}
		if want := fmt.Sprintf("event=omemo_prekey_used version=%d prekey_id=%d", v, used); !strings.Contains(logs.String(), want) {
			t.Errorf("log wants %q:\n%s", want, logs)
		}
	})
}

func TestXEP0384_8_UsedPreKeyRejected(t *testing.T) {
	t.Parallel()
	eachVersion(t, func(t *testing.T, v Version) {
		n := newOMEMONet()
		alice, _ := n.add(t, omemoAlice, nil, 0)
		bob, _ := n.add(t, omemoTestBare, nil, 0)
		carol, _ := n.add(t, "carol@localhost", nil, 0)
		meet(t, alice, v, bob)
		meet(t, carol, v, bob)
		old := mustBundle(t, bob, v)

		o1 := mustEncrypt(t, alice, bob.bare)
		o2 := mustEncrypt(t, alice, bob.bare)
		used := mustDecrypt(t, bob, o1.in()).UsedPreKey
		if used == 0 {
			t.Fatal("no PreKey used")
		}

		fixedBundle(carol, onlyPreKey(t, old, used))
		if _, err := bob.decrypt(mustEncrypt(t, carol, bob.bare).in()); !errors.Is(err, omemo.ErrUnknownKey) {
			t.Fatalf("carol: %v, want ErrUnknownKey", err)
		}
		mustDecrypt(t, bob, o2.in())
	})
}

func syncAnswer(t *testing.T, r *recvTest) map[string]peerPublish {
	t.Helper()
	ch := async(func() (struct{}, error) {
		r.c.omemoSync(context.Background(), map[Version]omemo.Bundle{}, false, nil)
		return struct{}{}, nil
	})
	own := omemo.ListedDevice{ID: r.c.omemo.ownDev().DeviceID}
	pubs := map[string]peerPublish{}
	for len(pubs) < len(r.c.omemo.backends) {
		var q peerIQ
		if err := r.d.Decode(&q); err != nil {
			t.Fatal(err)
		}
		list := slices.IndexFunc(r.c.omemo.backends, func(be omemoBackend) bool {
			return strings.Contains(q.Inner, `<items node="`+be.devicesNode()+`"`)
		})
		switch {
		case strings.Contains(q.Inner, "<publish "):
			p := readPublish(t, q)
			pubs[p.Node] = p
			replyIQ(t, r.peer, q, "result", "")
		case strings.Contains(q.Inner, "disco#info"):
			replyIQ(t, r.peer, q, "result", ownDisco(nsPublishOptions))
		case list >= 0:
			be := r.c.omemo.backends[list]
			replyIQ(t, r.peer, q, "result", itemsReply(be.devicesNode(), listItem(t, be, own)))
		default:
			replyIQ(t, r.peer, q, "error", itemNotFound)
		}
	}
	wait(t, ch)
	return pubs
}

func TestXEP0384_5_6_RepublishAfterPreKeyUse(t *testing.T) {
	t.Parallel()
	eachVersion(t, func(t *testing.T, v Version) {
		r := newRecvTest(t, v, nil)
		kick := make(chan struct{}, 1)
		r.c.mu.Lock()
		r.c.omemoKick = kick
		r.c.contacts[omemoBob] = "both"
		r.c.mu.Unlock()
		before := preKeyIDs(mustBundle(t, r.c.omemo, v))

		m1 := r.stanza(t, "m1", []byte(omemoTestBody))
		m2 := r.stanza(t, "m2", []byte(omemoTestBody))
		feed(t, r.c, m1)
		if len(kick) != 1 {
			t.Fatal("key exchange: no kick")
		}
		<-kick
		r.readEmpty(t)
		feed(t, r.c, m2)
		if len(kick) != 0 {
			t.Fatal("second key exchange of the session kicked")
		}
		ids := preKeyIDs(mustBundle(t, r.c.omemo, v))
		i := slices.IndexFunc(before, func(id uint32) bool { return !slices.Contains(ids, id) })
		if i < 0 {
			t.Fatal("no PreKey used")
		}
		used := before[i]

		be := r.c.omemo.backend(v)
		node, _ := be.bundleItem(r.c.omemo.ownDev().DeviceID)
		p, ok := syncAnswer(t, r)[node]
		if !ok {
			t.Fatalf("no publish of %s", node)
		}
		got, err := be.parseBundle(p.Item)
		if err != nil {
			t.Fatal(err)
		}
		if ids := preKeyIDs(got); len(ids) != omemoNewPreKeys || slices.Contains(ids, used) {
			t.Fatalf("published %d PreKeys, has %d: %v; want 100 without it", len(ids), used, slices.Contains(ids, used))
		}
		if !sameBundle(got, mustBundle(t, r.c.omemo, v)) {
			t.Fatal("published bundle is not ours")
		}
	})
}

type opsLog struct {
	Store
	batches [][]Op
}

func (l *opsLog) Batch(ops []Op) error {
	l.batches = append(l.batches, slices.Clone(ops))
	return l.Store.Batch(ops)
}

func TestOMEMO_PreKeyUseOneBatch(t *testing.T) {
	t.Parallel()
	eachVersion(t, func(t *testing.T, v Version) {
		n := newOMEMONet()
		st := &opsLog{Store: NewMemStore()}
		alice, _ := n.add(t, omemoAlice, nil, 0)
		bob, _ := n.add(t, omemoTestBare, st, 0)
		meet(t, alice, v, bob)
		o := mustEncrypt(t, alice, bob.bare)
		st.batches = nil
		used := mustDecrypt(t, bob, o.in()).UsedPreKey
		pk := verIDKey(omemoPKPrefix, v, used)
		var withSess, withPK []int
		for i, ops := range st.batches {
			for _, op := range ops {
				if bytes.HasPrefix(op.Key, []byte(omemoSessPrefix)) && !op.Delete {
					withSess = append(withSess, i)
				}
				if bytes.Equal(op.Key, pk) && op.Delete {
					withPK = append(withPK, i)
				}
			}
		}
		if len(withSess) != 1 || !slices.Equal(withSess, withPK) {
			t.Fatalf("session puts in batches %v, PreKey deletes in %v; want one batch with both", withSess, withPK)
		}
	})
}

func TestOMEMO_KeyCheckTicker(t *testing.T) {
	t.Parallel()
	srv := newSMServer(t)
	var fetches atomic.Int32
	srv.iq = func(inner string) (string, string) {
		switch {
		case strings.Contains(inner, `<items node="`+nsDevices+`"`):
			fetches.Add(1)
			return "error", itemNotFound
		case strings.Contains(inner, `<items node="`+nsBundles+`"`):
			return "error", itemNotFound
		case strings.Contains(inner, "disco#info"):
			return "result", ownDisco(nsPublishOptions)
		}
		return "", ""
	}
	cfg := testConfig()
	cfg.Logger = slog.New(slog.DiscardHandler)
	c, ch := smClient(t, cfg, srv)
	defer c.Close()
	c.omemo.backends = []omemoBackend{omemo2{}}
	c.omemo.keyCheck = 50 * time.Millisecond
	smConnect(t, c, srv)
	waitConnected(t, ch)

	for end := time.Now().Add(5 * time.Second); fetches.Load() < 3; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("%d device list fetches in 5s, want 3", fetches.Load())
		}
	}
}

func TestOMEMO_PreKeyClaimedOnce(t *testing.T) {
	t.Parallel()
	eachVersion(t, func(t *testing.T, v Version) {
		n := newOMEMONet()
		st := &hookStore{Store: NewMemStore()}
		bob, _ := n.add(t, omemoTestBare, st, 0)
		alice, _ := n.add(t, omemoAlice, nil, 0)
		carol, _ := n.add(t, "carol@localhost", nil, 0)
		senders := []*omemoManager{alice, carol}
		b := onlyPreKey(t, mustBundle(t, bob, v), 42)
		var ins []omemoIn
		for _, m := range senders {
			meet(t, m, v, bob)
			fixedBundle(m, b)
			ins = append(ins, mustEncrypt(t, m, bob.bare).in())
		}

		st.set(func(ops []Op) {
			if isSessionBatch(ops) {
				time.Sleep(100 * time.Millisecond)
			}
		})
		errs := make([]error, len(ins))
		var wg sync.WaitGroup
		for i, in := range ins {
			wg.Go(func() { _, errs[i] = bob.decrypt(in) })
		}
		wg.Wait()
		won := slices.Index(errs, nil)
		if won < 0 || !errors.Is(errs[1-won], omemo.ErrUnknownKey) {
			t.Fatalf("errs %v, want one nil and one ErrUnknownKey", errs)
		}
		for i, m := range senders {
			_, err := bob.st.session(v, m.bare, m.own.DeviceID)
			if (i == won) != (err == nil) {
				t.Errorf("%s: session err %v; want a session for the first decrypt only", m.bare, err)
			}
		}
	})
}

func setSPKID(t *testing.T, m *omemoManager, v Version, id, next uint32) {
	t.Helper()
	spk, err := m.st.signedPreKey(v, 1)
	if err != nil {
		t.Fatal(err)
	}
	spk.ID = id
	err = m.st.s.batch([]Op{
		{NS: []byte(omemoNS), Key: verIDKey(omemoSPKPrefix, v, 1), Delete: true},
		spkOp(v, spk),
		idsOp(v, id, next),
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestOMEMOStore_SPKIDWraps(t *testing.T) {
	t.Parallel()
	eachVersion(t, func(t *testing.T, v Version) {
		m, _ := newOMEMONet().add(t, omemoTestBare, nil, 0)
		setSPKID(t, m, v, omemoMaxID, 1+omemoNewPreKeys)
		spk, err := m.st.signedPreKey(v, omemoMaxID)
		if err != nil {
			t.Fatal(err)
		}
		m.now = func() time.Time { return spk.Created.Add(omemoSPKPeriod) }
		if err := m.maintain(v); err != nil {
			t.Fatal(err)
		}
		if b := mustBundle(t, m, v); b.SPKID != 1 {
			t.Fatalf("SPK %d after %d, want 1", b.SPKID, uint32(omemoMaxID))
		}
		if _, err := m.st.signedPreKey(v, omemoMaxID); err != nil {
			t.Fatalf("old SPK: %v; want it kept", err)
		}
	})
}

func TestOMEMOStore_PreKeyIDsUsedUp(t *testing.T) {
	t.Parallel()
	eachVersion(t, func(t *testing.T, v Version) {
		m, _ := newOMEMONet().add(t, omemoTestBare, nil, 0)
		del := func(id uint32) {
			t.Helper()
			if err := m.st.s.batch([]Op{{NS: []byte(omemoNS), Key: verIDKey(omemoPKPrefix, v, id), Delete: true}}); err != nil {
				t.Fatal(err)
			}
		}
		next := func(id uint32) {
			t.Helper()
			if err := m.st.s.batch([]Op{idsOp(v, 1, id)}); err != nil {
				t.Fatal(err)
			}
		}

		next(omemoMaxID)
		del(1)
		if err := m.maintain(v); err != nil {
			t.Fatalf("refill to the last id: %v", err)
		}
		if _, err := m.st.preKey(v, omemoMaxID); err != nil {
			t.Fatalf("PreKey %d: %v", uint32(omemoMaxID), err)
		}

		next(omemoMaxID)
		del(2)
		del(3)
		if err := m.maintain(v); !errors.Is(err, errOMEMOIDsUsedUp) {
			t.Fatalf("err %v, want errOMEMOIDsUsedUp", err)
		}
		if n := len(mustBundle(t, m, v).PreKeys); n != omemoNewPreKeys-2 {
			t.Fatalf("%d PreKeys, want %d", n, omemoNewPreKeys-2)
		}
	})
}

func hiddenIDs(t *testing.T, m *omemoManager, v Version) []uint32 {
	t.Helper()
	from := verKey(omemoHiddenPKPrefix, v)
	var ids []uint32
	for kv, err := range m.st.s.scanRange([]byte(omemoNS), from, prefixEnd(from)) {
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, binary.BigEndian.Uint32(kv.Key[len(from):]))
	}
	return ids
}

func catchUpIn(o omemoOut) omemoIn {
	in := o.in()
	in.CatchUp = true
	return in
}

func TestXEP0384_6_CatchUpPostponesDelete(t *testing.T) {
	t.Parallel()
	eachVersion(t, func(t *testing.T, v Version) {
		n := newOMEMONet()
		alice, _ := n.add(t, omemoAlice, nil, 0)
		bob, logs := n.add(t, omemoTestBare, nil, 0)
		carol, _ := n.add(t, "carol@localhost", nil, 0)
		meet(t, alice, v, bob)
		meet(t, carol, v, bob)
		old := mustBundle(t, bob, v)

		used := mustDecrypt(t, bob, catchUpIn(mustEncrypt(t, alice, bob.bare))).UsedPreKey
		if used == 0 {
			t.Fatal("no PreKey used")
		}
		if ids := preKeyIDs(mustBundle(t, bob, v)); len(ids) != omemoNewPreKeys-1 || slices.Contains(ids, used) {
			t.Fatalf("bundle: %d PreKeys, has %d: %v; want 99 without it", len(ids), used, slices.Contains(ids, used))
		}
		if got := hiddenIDs(t, bob, v); !slices.Equal(got, []uint32{used}) {
			t.Fatalf("hidden PreKeys %v, want [%d]", got, used)
		}
		if want := fmt.Sprintf("event=omemo_prekey_used version=%d prekey_id=%d hidden=true", v, used); !strings.Contains(logs.String(), want) {
			t.Errorf("log wants %q:\n%s", want, logs)
		}

		fixedBundle(carol, onlyPreKey(t, old, used))
		mustDecrypt(t, bob, catchUpIn(mustEncrypt(t, carol, bob.bare)))
		if err := bob.endCatchUp(); err != nil {
			t.Fatal(err)
		}
		if _, err := bob.st.preKey(v, used); !errors.Is(err, omemo.ErrUnknownKey) {
			t.Fatalf("PreKey after the catch-up: %v, want ErrUnknownKey", err)
		}
		if got := hiddenIDs(t, bob, v); len(got) != 0 {
			t.Fatalf("hidden PreKeys %v after the catch-up, want none", got)
		}
		if !strings.Contains(logs.String(), "event=omemo_prekeys_flushed n=1") {
			t.Errorf("log wants the flush of 1:\n%s", logs)
		}

		dave, _ := n.add(t, "dave@localhost", nil, 0)
		erin, _ := n.add(t, "erin@localhost", nil, 0)
		meet(t, dave, v, bob)
		meet(t, erin, v, bob)
		old = mustBundle(t, bob, v)
		used = mustDecrypt(t, bob, catchUpIn(mustEncrypt(t, dave, bob.bare))).UsedPreKey
		fixedBundle(erin, onlyPreKey(t, old, used))
		mustDecrypt(t, bob, mustEncrypt(t, erin, bob.bare).in())
		if _, err := bob.st.preKey(v, used); !errors.Is(err, omemo.ErrUnknownKey) {
			t.Fatalf("PreKey after a live use: %v, want ErrUnknownKey", err)
		}
		if got := hiddenIDs(t, bob, v); len(got) != 0 {
			t.Fatalf("hidden PreKeys %v after a live use, want none", got)
		}
	})
}

func TestXEP0384_6_RefillWhileHidden(t *testing.T) {
	t.Parallel()
	eachVersion(t, func(t *testing.T, v Version) {
		n := newOMEMONet()
		alice, _ := n.add(t, omemoAlice, nil, 0)
		bob, _ := n.add(t, omemoTestBare, nil, 0)
		carol, _ := n.add(t, "carol@localhost", nil, 0)
		meet(t, alice, v, bob)
		meet(t, carol, v, bob)
		old := mustBundle(t, bob, v)

		used := mustDecrypt(t, bob, catchUpIn(mustEncrypt(t, alice, bob.bare))).UsedPreKey
		if used == 0 {
			t.Fatal("no PreKey used")
		}
		ids, err := bob.st.get(verKey(omemoIDsPrefix, v))
		if err != nil || len(ids) != 8 {
			t.Fatalf("ids record: %v", err)
		}
		next := binary.BigEndian.Uint32(ids[4:])

		if err := bob.maintain(v); err != nil {
			t.Fatal(err)
		}
		got := preKeyIDs(mustBundle(t, bob, v))
		if len(got) != omemoNewPreKeys || slices.Contains(got, used) {
			t.Fatalf("bundle %v, want %d PreKeys without %d", got, omemoNewPreKeys, used)
		}
		if !slices.Contains(got, next) {
			t.Fatalf("bundle %v, want the new PreKey %d from the old next", got, next)
		}
		if hid := hiddenIDs(t, bob, v); !slices.Equal(hid, []uint32{used}) {
			t.Fatalf("hidden PreKeys %v, want [%d]", hid, used)
		}

		fixedBundle(carol, onlyPreKey(t, old, used))
		mustDecrypt(t, bob, catchUpIn(mustEncrypt(t, carol, bob.bare)))
		if err := bob.endCatchUp(); err != nil {
			t.Fatal(err)
		}
		if _, err := bob.st.preKey(v, used); !errors.Is(err, omemo.ErrUnknownKey) {
			t.Fatalf("PreKey after the catch-up: %v, want ErrUnknownKey", err)
		}
		if hid := hiddenIDs(t, bob, v); len(hid) != 0 {
			t.Fatalf("hidden PreKeys %v after the catch-up, want none", hid)
		}

		before := mustBundle(t, bob, v)
		if err := bob.maintain(v); err != nil {
			t.Fatal(err)
		}
		if after := mustBundle(t, bob, v); !sameBundle(before, after) {
			t.Fatalf("second maintain changed the bundle: %+v -> %+v", before, after)
		}
	})
}

func TestOMEMO_CatchUpHideOneBatch(t *testing.T) {
	t.Parallel()
	eachVersion(t, func(t *testing.T, v Version) {
		n := newOMEMONet()
		st := &opsLog{Store: NewMemStore()}
		alice, _ := n.add(t, omemoAlice, nil, 0)
		bob, _ := n.add(t, omemoTestBare, st, 0)
		meet(t, alice, v, bob)
		o := mustEncrypt(t, alice, bob.bare)
		st.batches = nil
		used := mustDecrypt(t, bob, catchUpIn(o)).UsedPreKey
		has := func(ops []Op, key []byte, del bool) bool {
			return slices.ContainsFunc(ops, func(op Op) bool { return bytes.Equal(op.Key, key) && op.Delete == del })
		}
		i := slices.IndexFunc(st.batches, func(ops []Op) bool {
			return slices.ContainsFunc(ops, func(op Op) bool { return bytes.HasPrefix(op.Key, []byte(omemoSessPrefix)) })
		})
		if i < 0 {
			t.Fatal("no batch writes the session")
		}
		if ops := st.batches[i]; !has(ops, verIDKey(omemoPKPrefix, v, used), true) || !has(ops, verIDKey(omemoHiddenPKPrefix, v, used), false) {
			t.Fatalf("session batch %d has no pk/ delete and pkh/ put of %d", i, used)
		}
		if err := bob.endCatchUp(); err != nil {
			t.Fatal(err)
		}
		st.batches = nil
		if err := bob.endCatchUp(); err != nil || len(st.batches) != 0 {
			t.Fatalf("endCatchUp with no hidden PreKeys: %d batches, %v; want none", len(st.batches), err)
		}
	})
}
