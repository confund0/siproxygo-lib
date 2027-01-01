// SPDX-License-Identifier: AGPL-3.0-only

package bisat

import (
	"bytes"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/confund0/siproxygo-lib/internal/omemo"
)

func isSessionBatch(ops []Op) bool {
	return slices.ContainsFunc(ops, func(op Op) bool { return bytes.HasPrefix(op.Key, []byte(omemoSessPrefix)) })
}

func drainPeer(r *recvTest) {
	go func() {
		for {
			var s sentStanza
			if r.d.Decode(&s) != nil {
				return
			}
		}
	}()
}

func TestOMEMO_ParallelDecryptPerSenderOrder(t *testing.T) {
	t.Parallel()
	const senders, per = 20, 10
	eachVersion(t, func(t *testing.T, v Version) {
		n := newOMEMONet()
		st := &hookStore{Store: NewMemStore()}
		alice, _ := n.add(t, omemoAlice, st, 0)
		var ms []*omemoManager
		ins := make([][]omemoIn, senders)
		for i := range senders {
			m, _ := n.add(t, fmt.Sprintf("s%02d@example.net", i), nil, 0)
			meet(t, m, v, alice)
			meet(t, alice, v, m)

			mustDecrypt(t, alice, mustEncrypt(t, m, alice.bare).in())
			mustDecrypt(t, m, mustEncrypt(t, alice, m.bare).in())
			ms = append(ms, m)
			for range per {
				ins[i] = append(ins[i], mustEncrypt(t, m, alice.bare).in())
			}
		}

		var in, most atomic.Int32
		both, bothOpen := gate(t)
		var first atomic.Bool
		st.set(func(ops []Op) {
			if !isSessionBatch(ops) {
				return
			}
			k := in.Add(1)
			defer in.Add(-1)
			for m := most.Load(); k > m && !most.CompareAndSwap(m, k); m = most.Load() {
			}
			if k >= 2 {
				bothOpen()
			}
			if first.CompareAndSwap(false, true) {
				select {
				case <-both:
				case <-time.After(2 * time.Second):
				}
			}
		})
		errs := make(chan error, senders*per)
		var wg sync.WaitGroup
		for i, m := range ms {
			wg.Go(func() {
				for j, msg := range ins[i] {
					r, err := alice.decrypt(msg)
					if err == nil && (string(r.Children) != omemoTestBody || r.Device != m.own.DeviceID) {
						err = fmt.Errorf("got %q from %d", r.Children, r.Device)
					}
					if err != nil {
						errs <- fmt.Errorf("%s message %d: %w", m.bare, j, err)
					}
				}
			})
		}
		wg.Wait()
		close(errs)
		for err := range errs {
			t.Error(err)
		}
		if most.Load() < 2 {
			t.Errorf("at most %d decrypts at once, want 2 or more", most.Load())
		}
		st.set(nil)
		for _, m := range ms {
			mustDecrypt(t, alice, mustEncrypt(t, m, alice.bare).in())
		}
	})
}

func sentCarbon(t *testing.T, m *omemoManager, c *Client, to, id string) string {
	t.Helper()
	from := m.bare + "/x2"
	elems, skips, err := m.encrypt(t.Context(), []string{to}, []byte(omemoTestBody), from, to, false, nil)
	if err != nil {
		t.Fatalf("encrypt: %v, skips %+v", err, skips)
	}
	out := parseOut(t, m, elems, nil)
	var b bytes.Buffer
	b.WriteString(`<message xmlns="jabber:client" from="` + m.bare + `" to="` + c.jid.String() + `" id="o-` + id + `">` +
		`<sent xmlns="urn:xmpp:carbons:2"><forwarded xmlns="urn:xmpp:forward:0">` +
		`<message xmlns="jabber:client" type="chat" from="` + from + `" to="` + to + `" id="` + id + `">`)
	for _, ns := range out.ns {
		b.Write(out.raw[ns][0])
	}
	b.WriteString(`</message></forwarded></sent></message>`)
	return b.String()
}

func TestOMEMO_SameSenderTwoLanes(t *testing.T) {
	t.Parallel()
	st := &hookStore{Store: NewMemStore()}
	r := newRecvTest(t, omemoV2, func(cfg *Config) { cfg.Store, cfg.StoreKey = st, make([]byte, 32) })
	drainPeer(r)
	m := r.c.omemo
	alice2, _ := r.n.add(t, m.bare, nil, 0)
	carol, _ := r.n.add(t, "carol@example.net", nil, 0)
	meet(t, alice2, omemoV2, m)
	meet(t, alice2, omemoV2, r.bob)
	meet(t, alice2, omemoV2, carol)
	if _, _, err := m.st.applyDeviceList(m.bare, omemoV2, listed(m.own.DeviceID, alice2.own.DeviceID), 0); err != nil {
		t.Fatal(err)
	}
	raws := []string{sentCarbon(t, alice2, r.c, omemoBob, "s1"), sentCarbon(t, alice2, r.c, "carol@example.net", "s2")}
	var in, most atomic.Int32
	var first atomic.Bool
	release, open := gate(t)
	blocked, block := gate(t)
	st.set(func(ops []Op) {
		if !isSessionBatch(ops) {
			return
		}
		k := in.Add(1)
		defer in.Add(-1)
		for m := most.Load(); k > m && !most.CompareAndSwap(m, k); m = most.Load() {
		}
		if first.CompareAndSwap(false, true) {
			block()
			<-release
		}
	})
	writePeer(t, r.peer, raws...)
	waitClosed(t, blocked, "blocked decrypt")
	time.Sleep(100 * time.Millisecond)
	open()
	got := nextMsgs(t, r.ch, 2)
	if k := most.Load(); k != 1 {
		t.Errorf("%d decrypts of one sender at once, want 1", k)
	}
	st.set(nil)
	msgOrder(t, got, omemoBob, "s1")
	msgOrder(t, got, "carol@example.net", "s2")
	writePeer(t, r.peer, sentCarbon(t, alice2, r.c, omemoBob, "s3"))
	msgOrder(t, nextMsgs(t, r.ch, 1), omemoBob, "s3")
}

func TestOMEMO_EncryptWhileDecrypt(t *testing.T) {
	t.Parallel()
	const per = 10
	st := &hookStore{Store: NewMemStore()}
	r := newRecvTest(t, omemoV2, func(cfg *Config) { cfg.Store, cfg.StoreKey = st, make([]byte, 32) })
	trustPeer(t, r.c.omemo, r.bob, trustTrusted)
	freshList(r.c, omemoBob)
	var raws []string
	for i := range per {
		raws = append(raws, r.stanza(t, fmt.Sprintf("b%02d", i), []byte(omemoTestBody)))
	}

	toBob := make(chan string, 4*per)
	go func() {
		for {
			var s sentStanza
			if r.d.Decode(&s) != nil {
				return
			}
			if s.XMLName.Local == "message" && s.To == omemoBob {
				toBob <- s.Inner
			}
		}
	}()
	st.set(func([]Op) { time.Sleep(2 * time.Millisecond) })
	writePeer(t, r.peer, raws...)
	got := nextMsgs(t, r.ch, 1)
	sent := async(func() (string, error) { return r.c.SendEncrypted(t.Context(), omemoBob, "secret", nil) })
	got = append(got, nextMsgs(t, r.ch, per-1)...)
	var ids []string
	for i := range per {
		ids = append(ids, fmt.Sprintf("b%02d", i))
	}
	msgOrder(t, got, omemoBob, ids...)
	if _, err := wait(t, sent); err != nil {
		t.Fatal(err)
	}

	for read := false; !read; {
		select {
		case inner := <-toBob:
			in := omemoIn{Sender: r.c.omemo.bare, From: r.c.jid.String(), To: omemoBob, Sent: time.Now(), Elements: map[string][][]byte{}}
			for _, k := range msgChildren(t, inner) {
				if k.name.Local == "encrypted" {
					in.Elements[k.name.Space] = append(in.Elements[k.name.Space], k.raw)
				}
			}
			res, err := r.bob.decrypt(in)
			if err != nil {
				t.Fatalf("bob: %v", err)
			}
			read = bytes.Contains(res.Children, []byte(">secret<"))
		case <-time.After(5 * time.Second):
			t.Fatal("bob got no message from us within 5s")
		}
	}
	writePeer(t, r.peer, r.stanza(t, "after", []byte(omemoTestBody)))
	msgOrder(t, nextMsgs(t, r.ch, 1), omemoBob, "after")
}

func TestOMEMO_DecryptCap(t *testing.T) {
	t.Parallel()
	st := &hookStore{Store: NewMemStore()}
	n := newOMEMONet()
	ch := make(chan Event, 256)
	cfg := testConfig()
	cfg.Store, cfg.StoreKey = st, make([]byte, 32)
	cfg.OnEvent = func(e Event) { ch <- e }
	c, peer, d := netClient(t, n, cfg)
	r := &recvTest{c: c, peer: peer, d: d, ch: ch, n: n}
	drainPeer(r)
	slots := cap(c.decryptSlots)
	if slots < 2 {
		t.Fatalf("cap %d, want 2 or more", slots)
	}
	var raws []string
	for i := range 2 * slots {
		m, _ := n.add(t, fmt.Sprintf("s%02d@example.net", i), nil, 0)
		meet(t, m, omemoV2, c.omemo)
		meet(t, c.omemo, omemoV2, m)

		mustDecrypt(t, c.omemo, mustEncrypt(t, m, c.omemo.bare).in())
		mustDecrypt(t, m, mustEncrypt(t, c.omemo, m.bare).in())
		raws = append(raws, peerStanza(t, m, c.omemo.bare, c, fmt.Sprintf("s%02d", i), []byte(omemoTestBody), m.bare+"/x"))
	}
	var in, most atomic.Int32
	release, open := gate(t)
	st.set(func(ops []Op) {
		if !isSessionBatch(ops) {
			return
		}
		k := in.Add(1)
		defer in.Add(-1)
		for m := most.Load(); k > m && !most.CompareAndSwap(m, k); m = most.Load() {
		}
		<-release
	})
	if err := peer.SetDeadline(time.Now().Add(30 * time.Second)); err != nil {
		t.Fatal(err)
	}
	writePeer(t, peer, raws...)
	for deadline := time.Now().Add(2 * time.Second); in.Load() < int32(slots) && time.Now().Before(deadline); {
		time.Sleep(time.Millisecond)
	}
	time.Sleep(100 * time.Millisecond)
	if k := most.Load(); k < 2 || k > int32(slots) {
		t.Errorf("%d decrypts at once, want 2 to %d", k, slots)
	}
	open()
	nextMsgs(t, ch, 2*slots)
}

func TestOMEMO_LockBaresNoDeadlock(t *testing.T) {
	t.Parallel()
	m := &omemoManager{}
	done := make(chan struct{})
	go func() {
		var wg sync.WaitGroup
		for _, bares := range [][]string{{"a@x", "b@x"}, {"b@x", "a@x"}} {
			wg.Go(func() {
				for range 10000 {
					m.lockBares(bares...)()
				}
			})
		}
		wg.Wait()
		close(done)
	}()
	waitClosed(t, done, "end of the lock loops")
}

func TestOMEMO_ApplyDevicesWhileDecrypt(t *testing.T) {
	t.Parallel()
	n := newOMEMONet()
	st := &hookStore{Store: NewMemStore()}
	cfg := testConfig()
	cfg.Store, cfg.StoreKey = st, make([]byte, 32)
	c, _, _ := netClient(t, n, cfg)
	m := c.omemo
	bob, _ := n.add(t, omemoBob, nil, 0)
	meet(t, bob, omemoV2, m)
	list(t, m, omemoV2, bob)
	in := mustEncrypt(t, bob, m.bare).in()

	release, open := gate(t)
	blocked, block := gate(t)
	var once sync.Once
	st.set(func(ops []Op) {
		if slices.ContainsFunc(ops, func(op Op) bool { return bytes.HasPrefix(op.Key, []byte(omemoDevPrefix)) }) {
			once.Do(func() {
				block()
				<-release
			})
		}
	})
	dec := async(func() (omemoResult, error) { return m.decrypt(in) })
	waitClosed(t, blocked, "blocked device record write")
	applied := async(func() (bool, error) {
		return c.applyDevices(omemoV2, omemoBob, []omemo.ListedDevice{{ID: bob.own.DeviceID}, {ID: 99}})
	})
	time.Sleep(50 * time.Millisecond)
	open()
	if _, err := wait(t, dec); err != nil {
		t.Fatal(err)
	}
	if _, err := wait(t, applied); err != nil {
		t.Fatal(err)
	}
	devs, err := m.st.devices(omemoBob)
	if err != nil {
		t.Fatal(err)
	}
	i, ok := findDevice(devs, bob.own.DeviceID)
	if !ok || devs[i].IK == nil || !slices.Contains(devs[i].Versions, omemoEntry{V: omemoV2, Active: true, Learned: true}) {
		t.Fatalf("bob's device %+v, want the IK and v2 active and learned", devs)
	}
	if j, ok := findDevice(devs, 99); !ok || !slices.Contains(devs[j].Versions, omemoEntry{V: omemoV2, Active: true}) {
		t.Fatalf("devices %+v, want device 99 active in v2", devs)
	}
}

func TestOMEMO_DecryptPanicFreesSlot(t *testing.T) {
	t.Parallel()
	n := newOMEMONet()
	st := &hookStore{Store: NewMemStore()}
	cfg := testConfig()
	cfg.Store, cfg.StoreKey = st, make([]byte, 32)
	c, _, _ := netClient(t, n, cfg)
	bob, _ := n.add(t, omemoBob, nil, 0)
	meet(t, bob, omemoV2, c.omemo)
	list(t, c.omemo, omemoV2, bob)
	st.set(func(ops []Op) {
		if isSessionBatch(ops) {
			panic("store")
		}
	})
	for range cap(c.decryptSlots) {
		in := mustEncrypt(t, bob, c.omemo.bare).in()
		func() {
			defer func() { _ = recover() }()
			c.decrypt(in)
		}()
	}
	st.set(nil)
	in := mustEncrypt(t, bob, c.omemo.bare).in()
	if _, err := wait(t, async(func() (omemoResult, error) { return c.decrypt(in) })); err != nil {
		t.Fatal(err)
	}
}

type getRace struct {
	Store
	key  []byte
	f    func()
	done bool
}

func (s *getRace) Get(ns, key []byte) ([]byte, error) {
	b, err := s.Store.Get(ns, key)
	if !s.done && s.f != nil && bytes.Equal(key, s.key) {
		s.done = true
		s.f()
	}
	return b, err
}

func TestOMEMO_LiveDecryptRacesEndCatchUp(t *testing.T) {
	t.Parallel()
	eachVersion(t, func(t *testing.T, v Version) {
		n := newOMEMONet()
		dave, _ := n.add(t, "dave@localhost", nil, 0)
		erin, _ := n.add(t, "erin@localhost", nil, 0)
		hook := &getRace{Store: NewMemStore()}
		bob, _ := n.add(t, omemoTestBare, hook, 0)
		meet(t, dave, v, bob)
		meet(t, erin, v, bob)
		old := mustBundle(t, bob, v)

		used := mustDecrypt(t, bob, catchUpIn(mustEncrypt(t, dave, bob.bare))).UsedPreKey
		if used == 0 {
			t.Fatal("no PreKey used")
		}
		fixedBundle(erin, onlyPreKey(t, old, used))
		hook.key, hook.f = verIDKey(omemoHiddenPKPrefix, v, used), func() {
			if err := bob.endCatchUp(); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := bob.decrypt(mustEncrypt(t, erin, bob.bare).in()); !errors.Is(err, omemo.ErrUnknownKey) {
			t.Fatalf("decrypt = %v, want ErrUnknownKey", err)
		}
		if _, err := bob.st.session(v, erin.bare, erin.own.DeviceID); !errors.Is(err, ErrNotFound) {
			t.Fatalf("erin session = %v, want none", err)
		}
		if got := hiddenIDs(t, bob, v); len(got) != 0 {
			t.Fatalf("hidden PreKeys %v, want none", got)
		}

		n2 := newOMEMONet()
		fran, _ := n2.add(t, "fran@localhost", nil, 0)
		gail, _ := n2.add(t, "gail@localhost", nil, 0)
		bob2, logs2 := n2.add(t, omemoTestBare, nil, 0)
		meet(t, fran, v, bob2)
		meet(t, gail, v, bob2)
		old2 := mustBundle(t, bob2, v)
		used2 := mustDecrypt(t, bob2, catchUpIn(mustEncrypt(t, fran, bob2.bare))).UsedPreKey
		fixedBundle(gail, onlyPreKey(t, old2, used2))
		mustDecrypt(t, bob2, mustEncrypt(t, gail, bob2.bare).in())
		if err := bob2.endCatchUp(); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(logs2.String(), "omemo_prekeys_flushed") {
			t.Error("endCatchUp flushed something, want nothing left to flush")
		}
	})
}
