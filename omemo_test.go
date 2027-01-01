// SPDX-License-Identifier: AGPL-3.0-only

package bisat

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/confund0/siproxygo-lib/internal/omemo"
	"github.com/confund0/siproxygo-lib/internal/xmpp/stanza"
	"mellium.im/xmlstream"
)

func eachVersion(t *testing.T, f func(t *testing.T, v Version)) {
	for _, c := range []struct {
		name string
		v    Version
	}{{"omemo2", omemoV2}, {"axolotl", omemoAxolotl}} {
		t.Run(c.name, func(t *testing.T) { f(t, c.v) })
	}
}

func nsOf(v Version) string {
	if v == omemoAxolotl {
		return omemo.AxolotlNS
	}
	return omemo.NS
}

func TestOMEMOVersion_Choice(t *testing.T) {
	t.Parallel()
	e := func(v Version, active bool) omemoEntry { return omemoEntry{V: v, Active: active} }
	l := func(v Version, active bool) omemoEntry { return omemoEntry{V: v, Active: active, Learned: true} }
	const unknown Version = 9
	both, v2only := omemoBackends(), []omemoBackend{omemo2{}}
	tests := []struct {
		name     string
		backends []omemoBackend
		entries  []omemoEntry
		sce      bool
		want     Version
		why      string
		vs       []Version
	}{
		{"v2 active", both, []omemoEntry{e(omemoV2, true)}, false, omemoV2, "single", []Version{omemoV2}},
		{"v2 and 0.3 active", both, []omemoEntry{e(omemoAxolotl, true), e(omemoV2, true)}, false, omemoAxolotl, "fallback", []Version{omemoV2, omemoAxolotl}},
		{"dual, sce", both, []omemoEntry{e(omemoAxolotl, true), e(omemoV2, true)}, true, omemoV2, "caps", []Version{omemoV2, omemoAxolotl}},
		{"dual, v2 learned", both, []omemoEntry{e(omemoAxolotl, true), l(omemoV2, true)}, false, omemoV2, "learned", []Version{omemoV2, omemoAxolotl}},
		{"dual, 0.3 learned, sce", both, []omemoEntry{l(omemoAxolotl, true), e(omemoV2, true)}, true, omemoV2, "caps", []Version{omemoV2, omemoAxolotl}},
		{"dual, 0.3 learned", both, []omemoEntry{l(omemoAxolotl, true), e(omemoV2, true)}, false, omemoAxolotl, "learned", []Version{omemoV2, omemoAxolotl}},
		{"0.3 only", both, []omemoEntry{e(omemoAxolotl, true)}, false, omemoAxolotl, "single", []Version{omemoAxolotl}},
		{"0.3 only, sce", both, []omemoEntry{e(omemoAxolotl, true)}, true, omemoAxolotl, "single", []Version{omemoAxolotl}},
		{"v2 inactive, 0.3 active", both, []omemoEntry{e(omemoAxolotl, true), e(omemoV2, false)}, false, 0, "downgrade", []Version{omemoAxolotl}},
		{"v2 inactive, 0.3 active learned", both, []omemoEntry{l(omemoAxolotl, true), e(omemoV2, false)}, true, 0, "downgrade", []Version{omemoAxolotl}},
		{"v2 active, 0.3 inactive", both, []omemoEntry{e(omemoAxolotl, false), e(omemoV2, true)}, false, omemoV2, "single", []Version{omemoV2}},
		{"all inactive", both, []omemoEntry{e(omemoAxolotl, false), e(omemoV2, false)}, false, 0, "inactive", nil},
		{"no entries", both, nil, false, 0, "inactive", nil},
		{"unknown version skipped", both, []omemoEntry{e(omemoV2, true), e(unknown, true)}, false, omemoV2, "single", []Version{omemoV2}},
		{"only unknown version", both, []omemoEntry{e(unknown, true)}, false, 0, "inactive", nil},
		{"no backend for 0.3", v2only, []omemoEntry{e(omemoAxolotl, true), e(omemoV2, false)}, false, 0, "inactive", nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			d := omemoDevice{ID: 1, Versions: tc.entries}
			b, why := chooseVersion(d, tc.backends, tc.sce)
			var got Version
			if b != nil {
				got = b.version()
			}
			if got != tc.want || why != tc.why {
				t.Errorf("chooseVersion = %d %q, want %d %q", got, why, tc.want, tc.why)
			}
			if vs := versionCandidates(d, tc.backends); !slices.Equal(vs, tc.vs) {
				t.Errorf("versionCandidates = %v, want %v", vs, tc.vs)
			}
		})
	}
}

func hintV2(ms ...*omemoManager) {
	for _, m := range ms {
		m.sceHint = func(string) bool { return true }
	}
}

func TestOMEMO_DualListedFallback03(t *testing.T) {
	t.Parallel()
	n := newOMEMONet()
	alice, logs := n.add(t, omemoAlice, nil, 0)
	bob, _ := n.add(t, omemoTestBare, nil, 0)
	list(t, alice, omemoV2, bob)
	meet(t, alice, omemoAxolotl, bob)
	alice.sceHint = func(string) bool { return false }

	o := mustEncrypt(t, alice, bob.bare)
	if !slices.Equal(o.ns, []string{omemo.AxolotlNS}) || !o.hasKey(omemo.AxolotlNS, bob.bare, bob.own.DeviceID) {
		t.Fatalf("elements %v, want 0.3 with a key for bob", o.ns)
	}
	if n.fetches != 1 {
		t.Fatalf("fetches = %d, want 1 (the 0.3 bundle only)", n.fetches)
	}
	want := fmt.Sprintf("event=omemo_device_version jk=%s device_id=%d version=1 basis=fallback", alice.st.logJK(bob.bare), bob.own.DeviceID)
	if !strings.Contains(logs.String(), want) {
		t.Fatalf("no %q in:\n%s", want, logs)
	}
	if !strings.Contains(logs.String(), "event=omemo_sce_hint jk="+alice.st.logJK(bob.bare)+" hint=false") {
		t.Fatalf("no omemo_sce_hint line in:\n%s", logs)
	}
}

func TestOMEMO_DualListedCapsHintV2(t *testing.T) {
	t.Parallel()
	n := newOMEMONet()
	alice, logs := n.add(t, omemoAlice, nil, 0)
	bob, _ := n.add(t, omemoTestBare, nil, 0)
	list(t, alice, omemoV2, bob)
	meet(t, alice, omemoAxolotl, bob)
	var asked []string
	alice.sceHint = func(bare string) bool {
		asked = append(asked, bare)
		return bare == bob.bare
	}

	o := mustEncrypt(t, alice, bob.bare)
	if !slices.Equal(o.ns, []string{omemo.NS}) || !o.hasKey(omemo.NS, bob.bare, bob.own.DeviceID) {
		t.Fatalf("elements %v, want omemo:2 with a key for bob", o.ns)
	}
	if !slices.Equal(asked, []string{bob.bare, alice.bare}) {
		t.Fatalf("hint asked for %v, want bob and our own JID", asked)
	}
	want := fmt.Sprintf("event=omemo_device_version jk=%s device_id=%d version=2 basis=caps", alice.st.logJK(bob.bare), bob.own.DeviceID)
	if !strings.Contains(logs.String(), want) {
		t.Fatalf("no %q in:\n%s", want, logs)
	}
	if strings.Contains(logs.String(), "bob") {
		t.Fatal("a log line holds the bare JID")
	}
}

func TestOMEMO_LearnedOnDecrypt(t *testing.T) {
	t.Parallel()
	n := newOMEMONet()
	alice, logs := n.add(t, omemoAlice, nil, 0)
	bob, _ := n.add(t, omemoTestBare, nil, 0)
	list(t, alice, omemoV2, bob)
	meet(t, alice, omemoAxolotl, bob)
	alice.sceHint = func(string) bool { return false }
	meet(t, bob, omemoV2, alice)

	o := mustEncrypt(t, bob, alice.bare)
	in := o.in()
	in.To = omemoAlice
	if r := mustDecrypt(t, alice, in); r.Version != omemoV2 {
		t.Fatalf("version = %d, want omemo:2", r.Version)
	}
	o = mustEncrypt(t, alice, bob.bare)
	if !slices.Equal(o.ns, []string{omemo.NS}) || !o.hasKey(omemo.NS, bob.bare, bob.own.DeviceID) {
		t.Fatalf("elements %v, want omemo:2 with a key for bob", o.ns)
	}
	want := fmt.Sprintf("event=omemo_device_version jk=%s device_id=%d version=2 basis=learned", alice.st.logJK(bob.bare), bob.own.DeviceID)
	if !strings.Contains(logs.String(), want) {
		t.Fatalf("no %q in:\n%s", want, logs)
	}
}

func TestOMEMO_LearnedV2KeptAfter03(t *testing.T) {
	t.Parallel()
	n := newOMEMONet()
	alice, _ := n.add(t, omemoAlice, nil, 0)
	bob, _ := n.add(t, omemoTestBare, nil, 0)
	list(t, alice, omemoV2, bob)
	meet(t, alice, omemoAxolotl, bob)
	alice.sceHint = func(string) bool { return false }
	meet(t, bob, omemoV2, alice)
	list(t, bob, omemoAxolotl, alice)

	for _, v := range []Version{VersionOMEMO2, VersionAxolotl} {
		bob.choose = func(Device, []Version) Version { return v }
		o := mustEncrypt(t, bob, alice.bare)
		in := o.in()
		in.To = omemoAlice
		if r := mustDecrypt(t, alice, in); r.Version != v {
			t.Fatalf("version = %d, want %d", r.Version, v)
		}
	}
	devs, err := alice.st.devices(bob.bare)
	if err != nil {
		t.Fatal(err)
	}
	want := []omemoEntry{{V: omemoAxolotl, Active: true, Learned: true}, {V: omemoV2, Active: true, Learned: true}}
	if len(devs) != 1 || !reflect.DeepEqual(devs[0].Versions, want) {
		t.Fatalf("devices %+v, want both versions learned", devs)
	}
	o := mustEncrypt(t, alice, bob.bare)
	if !slices.Equal(o.ns, []string{omemo.NS}) || !o.hasKey(omemo.NS, bob.bare, bob.own.DeviceID) {
		t.Fatalf("elements %v, want omemo:2 with a key for bob", o.ns)
	}
}

const (
	omemoAlice    = "alice@localhost"
	omemoTestBody = `<body xmlns="jabber:client">hello</body>`
)

type omemoNet struct {
	devs    map[string]*omemoManager
	fail    map[Version]bool
	mu      sync.Mutex
	fetches int
	picks   map[string]int
	onFetch func()
}

func newOMEMONet() *omemoNet {
	return &omemoNet{devs: map[string]*omemoManager{}, fail: map[Version]bool{}, picks: map[string]int{}}
}

func (n *omemoNet) fetch(_ context.Context, v Version, bare string, rid uint32) (omemo.Bundle, error) {
	n.mu.Lock()
	n.fetches++
	n.mu.Unlock()
	if n.onFetch != nil {
		n.onFetch()
	}
	if n.fail[v] {
		return omemo.Bundle{}, &StanzaError{Type: string(stanza.Cancel), Condition: string(stanza.ItemNotFound)}
	}
	key := fmt.Sprintf("%s/%d", bare, rid)
	m := n.devs[key]
	if m == nil {
		return omemo.Bundle{}, ErrNotFound
	}
	b, err := m.bundle(v)
	if err != nil || len(b.PreKeys) == 0 {
		return b, err
	}

	n.mu.Lock()
	k := n.picks[key]
	n.picks[key]++
	n.mu.Unlock()
	b.PreKeys = []omemo.BundlePreKey{b.PreKeys[k%len(b.PreKeys)]}
	return b, nil
}

func (n *omemoNet) add(t *testing.T, bare string, st Store, id uint32) (*omemoManager, *bytes.Buffer) {
	t.Helper()
	if st == nil {
		st = NewMemStore()
	}
	s, logs := testOMEMOStore(t, st, 1)
	if id > 0 {
		ik, err := omemo.NewIdentityKey()
		if err != nil {
			t.Fatal(err)
		}
		own := append(binary.BigEndian.AppendUint32(nil, id), ik.Seed()...)
		if err := s.s.batch([]Op{omemoPut([]byte(omemoOwnKey), own)}); err != nil {
			t.Fatal(err)
		}
	}
	m, err := newOMEMOManager(s, bare, omemoBackends(), n.fetch, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	n.devs[fmt.Sprintf("%s/%d", bare, m.own.DeviceID)] = m
	return m, logs
}

func list(t *testing.T, m *omemoManager, v Version, peers ...*omemoManager) {
	t.Helper()
	var ids []uint32
	for _, p := range peers {
		ids = append(ids, p.own.DeviceID)
	}
	bare := omemoTestBare
	if len(peers) > 0 {
		bare = peers[0].bare
	}
	if _, _, err := m.st.applyDeviceList(bare, v, listed(ids...), 0); err != nil {
		t.Fatal(err)
	}
}

func trustPeer(t *testing.T, m, peer *omemoManager, tr omemoTrust) {
	t.Helper()
	ik, err := omemo.CurveIdentity(peer.own.IK.Public())
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := m.st.setIK(peer.bare, peer.own.DeviceID, ik); err != nil {
		t.Fatal(err)
	}
	if err := m.st.setTrust(peer.bare, peer.own.DeviceID, tr); err != nil {
		t.Fatal(err)
	}
}

func meet(t *testing.T, m *omemoManager, v Version, peers ...*omemoManager) {
	t.Helper()
	list(t, m, v, peers...)
	for _, p := range peers {
		trustPeer(t, m, p, trustTrusted)
	}
}

type omemoOut struct {
	from  *omemoManager
	ns    []string
	raw   map[string][][]byte
	enc   map[string]omemo.Encrypted
	skips []omemoSkip
}

func (o omemoOut) hasKey(ns, bare string, rid uint32) bool {
	_, ok := o.enc[ns].KeyFor(bare, rid)
	return ok
}

func (o omemoOut) in() omemoIn {
	return omemoIn{Sender: o.from.bare, From: o.from.bare + "/x", To: omemoTestBare, Sent: time.Now(), Elements: o.raw}
}

func encryptTo(t *testing.T, m *omemoManager, to ...string) (omemoOut, error) {
	t.Helper()
	elems, skips, err := m.encrypt(t.Context(), to, []byte(omemoTestBody), m.bare+"/x", omemoTestBare, false, nil)
	return parseOut(t, m, elems, skips), err
}

func parseOut(t *testing.T, m *omemoManager, elems []omemoElement, skips []omemoSkip) omemoOut {
	t.Helper()
	out := omemoOut{from: m, raw: map[string][][]byte{}, enc: map[string]omemo.Encrypted{}, skips: skips}
	for _, el := range elems {
		var buf bytes.Buffer
		enc := xml.NewEncoder(&buf)
		if _, err := xmlstream.Copy(enc, el.r); err != nil {
			t.Fatal(err)
		}
		if err := enc.Flush(); err != nil {
			t.Fatal(err)
		}
		tok, err := xml.NewDecoder(bytes.NewReader(buf.Bytes())).Token()
		if err != nil {
			t.Fatal(err)
		}
		ns := tok.(xml.StartElement).Name.Space
		if ns != el.ns {
			t.Fatalf("element in namespace %q, named %q", ns, el.ns)
		}
		i := slices.IndexFunc(omemoBackends(), func(b omemoBackend) bool { return b.ns() == ns })
		if i < 0 {
			t.Fatalf("element in namespace %q", ns)
		}
		e, err := omemoBackends()[i].parseElement(buf.Bytes())
		if err != nil {
			t.Fatal(err)
		}
		out.ns = append(out.ns, ns)
		out.raw[ns] = append(out.raw[ns], buf.Bytes())
		out.enc[ns] = e
	}
	return out
}

func mustEncrypt(t *testing.T, m *omemoManager, to ...string) omemoOut {
	t.Helper()
	out, err := encryptTo(t, m, to...)
	if err != nil {
		t.Fatalf("encrypt: %v", err)
	}
	return out
}

func mustDecrypt(t *testing.T, m *omemoManager, in omemoIn) omemoResult {
	t.Helper()
	r, err := m.decrypt(in)
	if err != nil {
		t.Fatalf("decrypt: %v", err)
	}
	if string(r.Children) != omemoTestBody {
		t.Fatalf("children = %q, want %q", r.Children, omemoTestBody)
	}
	return r
}

func clearPending(t *testing.T, m *omemoManager) {
	t.Helper()
	for kv, err := range m.st.s.scanRange([]byte(omemoNS), []byte(omemoPendPrefix), prefixEnd([]byte(omemoPendPrefix))) {
		if err != nil {
			t.Fatal(err)
		}
		if err := m.st.deletePending(kv.Key); err != nil {
			t.Fatal(err)
		}
	}
}

func wantSkips(t *testing.T, got []omemoSkip, want ...omemoSkip) {
	t.Helper()
	if !slices.Equal(got, want) {
		t.Fatalf("skips = %+v, want %+v", got, want)
	}
}

func TestOMEMO_AliceBobRoundTrip(t *testing.T) {
	t.Parallel()
	eachVersion(t, func(t *testing.T, v Version) {
		n := newOMEMONet()
		alice, _ := n.add(t, omemoAlice, nil, 0)
		bob, _ := n.add(t, omemoTestBare, nil, 0)
		meet(t, alice, v, bob)
		meet(t, bob, v, alice)

		o := mustEncrypt(t, alice, bob.bare)
		if k, _ := o.enc[nsOf(v)].KeyFor(bob.bare, bob.own.DeviceID); !k.KEX {
			t.Fatal("first message is not a key exchange")
		}
		r := mustDecrypt(t, bob, o.in())
		if !r.NewSession || r.Version != v || r.Device != alice.own.DeviceID || r.Trust != trustTrusted {
			t.Fatalf("bob got %+v", r)
		}

		o = mustEncrypt(t, bob, alice.bare)
		in := o.in()
		in.To = omemoAlice
		if r := mustDecrypt(t, alice, in); r.NewSession {
			t.Fatal("reply built a new session")
		}

		o = mustEncrypt(t, alice, bob.bare)
		if k, _ := o.enc[nsOf(v)].KeyFor(bob.bare, bob.own.DeviceID); k.KEX {
			t.Fatal("key exchange after the reply")
		}
		if r := mustDecrypt(t, bob, o.in()); r.NewSession {
			t.Fatal("third message built a new session")
		}
		if n.fetches != 1 {
			t.Fatalf("fetches = %d, want 1", n.fetches)
		}
	})
}

func simultaneousKex(t *testing.T, alice, bob *omemoManager) {
	t.Helper()
	oa := mustEncrypt(t, alice, bob.bare)
	ob := mustEncrypt(t, bob, alice.bare)
	mustDecrypt(t, bob, oa.in())
	inb := ob.in()
	inb.To = omemoAlice
	mustDecrypt(t, alice, inb)
}

func TestOMEMO_SimultaneousStart(t *testing.T) {
	t.Parallel()
	eachVersion(t, func(t *testing.T, v Version) {
		n := newOMEMONet()
		alice, _ := n.add(t, omemoAlice, nil, 0)
		bob, _ := n.add(t, omemoTestBare, nil, 0)
		meet(t, alice, v, bob)
		meet(t, bob, v, alice)
		simultaneousKex(t, alice, bob)

		for range 2 {
			oa := mustEncrypt(t, alice, bob.bare)
			mustDecrypt(t, bob, oa.in())
			ob := mustEncrypt(t, bob, alice.bare)
			inb := ob.in()
			inb.To = omemoAlice
			mustDecrypt(t, alice, inb)
		}
	})
}

func TestOMEMO_KexForArchivedSession(t *testing.T) {
	t.Parallel()
	eachVersion(t, func(t *testing.T, v Version) {
		n := newOMEMONet()
		alice, _ := n.add(t, omemoAlice, nil, 0)
		bob, _ := n.add(t, omemoTestBare, nil, 0)
		meet(t, alice, v, bob)

		m1 := mustEncrypt(t, alice, bob.bare)
		m2 := mustEncrypt(t, alice, bob.bare)
		if k, _ := m1.enc[nsOf(v)].KeyFor(bob.bare, bob.own.DeviceID); !k.KEX {
			t.Fatal("m1 is not a key exchange")
		}
		if k, _ := m2.enc[nsOf(v)].KeyFor(bob.bare, bob.own.DeviceID); !k.KEX {
			t.Fatal("m2 is not a key exchange: alice got no reply")
		}
		mustDecrypt(t, bob, m1.in())

		if _, err := bob.resetSession(t.Context(), alice.bare, alice.own.DeviceID); err != nil {
			t.Fatalf("resetSession: %v", err)
		}

		r, err := bob.decrypt(m2.in())
		if err != nil {
			t.Fatalf("m2: %v", err)
		}
		if r.UsedPreKey != 0 {
			t.Fatalf("m2 used a PreKey (%d); want the archived session reused with none", r.UsedPreKey)
		}
	})
}

func TestOMEMO_ArchivedDuplicateIgnored(t *testing.T) {
	t.Parallel()
	eachVersion(t, func(t *testing.T, v Version) {
		n := newOMEMONet()
		alice, _ := n.add(t, omemoAlice, nil, 0)
		bob, _ := n.add(t, omemoTestBare, nil, 0)
		meet(t, alice, v, bob)
		meet(t, bob, v, alice)
		simultaneousKex(t, alice, bob)

		oa := mustEncrypt(t, alice, bob.bare)
		in := oa.in()
		mustDecrypt(t, bob, in)
		clearPending(t, bob)
		if _, err := bob.decrypt(in); !errors.Is(err, errOMEMODuplicate) {
			t.Fatalf("replay: err = %v, want errOMEMODuplicate", err)
		}
	})
}

func TestOMEMO_DuplicateOnPreviousSession(t *testing.T) {
	t.Parallel()
	eachVersion(t, func(t *testing.T, v Version) {
		n := newOMEMONet()
		alice, _ := n.add(t, omemoAlice, nil, 0)
		bob, _ := n.add(t, omemoTestBare, nil, 0)
		meet(t, alice, v, bob)
		meet(t, bob, v, alice)

		kex := mustEncrypt(t, alice, bob.bare)
		mustDecrypt(t, bob, kex.in())

		reply := mustEncrypt(t, bob, alice.bare)
		rin := reply.in()
		rin.To = omemoAlice
		mustDecrypt(t, alice, rin)
		m := mustEncrypt(t, alice, bob.bare)
		if k, _ := m.enc[nsOf(v)].KeyFor(bob.bare, bob.own.DeviceID); k.KEX {
			t.Fatal("m is a key exchange: want the confirmed session")
		}
		mustDecrypt(t, bob, m.in())

		if _, err := alice.resetSession(t.Context(), bob.bare, bob.own.DeviceID); err != nil {
			t.Fatalf("resetSession: %v", err)
		}
		kex2 := mustEncrypt(t, alice, bob.bare)
		if k, _ := kex2.enc[nsOf(v)].KeyFor(bob.bare, bob.own.DeviceID); !k.KEX {
			t.Fatal("kex2 is not a key exchange")
		}
		if r, err := bob.decrypt(kex2.in()); err != nil || !r.NewSession {
			t.Fatalf("kex2: %+v, %v; want a new session", r, err)
		}

		clearPending(t, bob)
		if _, err := bob.decrypt(m.in()); !errors.Is(err, errOMEMODuplicate) {
			t.Fatalf("m again: err = %v, want errOMEMODuplicate", err)
		}
	})
}

func TestOMEMO_ArchivedSessionBadEntrySkipped(t *testing.T) {
	t.Parallel()
	eachVersion(t, func(t *testing.T, v Version) {
		n := newOMEMONet()
		alice, _ := n.add(t, omemoAlice, nil, 0)
		bob, bobLogs := n.add(t, omemoTestBare, nil, 0)
		meet(t, alice, v, bob)
		meet(t, bob, v, alice)
		simultaneousKex(t, alice, bob)

		cur, err := bob.st.session(v, alice.bare, alice.own.DeviceID)
		if err != nil {
			t.Fatal(err)
		}
		good, err := bob.st.prevSessions(v, alice.bare, alice.own.DeviceID)
		if err != nil {
			t.Fatal(err)
		}
		if len(good) != 1 {
			t.Fatalf("archived sessions = %d, want 1", len(good))
		}
		bad := append([][]byte{[]byte("not a session")}, good...)
		if err := bob.st.putSession(v, alice.bare, alice.own.DeviceID, cur, bad, 0, nil, nil); err != nil {
			t.Fatal(err)
		}

		oa := mustEncrypt(t, alice, bob.bare)
		mustDecrypt(t, bob, oa.in())
		if !strings.Contains(bobLogs.String(), "event=omemo_prev_session_bad") {
			t.Errorf("no bad-entry log line:\n%s", bobLogs)
		}

		if _, err := bob.resetSession(t.Context(), alice.bare, alice.own.DeviceID); err != nil {
			t.Fatalf("resetSession: %v", err)
		}
	})
}

func TestOMEMO_PromoteArchivedSession(t *testing.T) {
	t.Parallel()
	eachVersion(t, func(t *testing.T, v Version) {
		n := newOMEMONet()
		alice, aliceLogs := n.add(t, omemoAlice, nil, 0)
		bob, _ := n.add(t, omemoTestBare, nil, 0)
		meet(t, alice, v, bob)
		meet(t, bob, v, alice)
		simultaneousKex(t, alice, bob)

		oa := mustEncrypt(t, alice, bob.bare)
		mustDecrypt(t, bob, oa.in())

		ob := mustEncrypt(t, bob, alice.bare)
		in := ob.in()
		in.To = omemoAlice
		mustDecrypt(t, alice, in)
		if strings.Contains(aliceLogs.String(), "event=omemo_session_promoted") {
			t.Errorf("alice promoted a session; want her own current to decrypt it:\n%s", aliceLogs)
		}
	})
}

func TestOMEMO_IKChangeDropsPrevSessions(t *testing.T) {
	t.Parallel()
	n := newOMEMONet()
	alice, _ := n.add(t, omemoAlice, nil, 0)
	bob, _ := n.add(t, omemoTestBare, nil, 0)
	meet(t, alice, omemoV2, bob)
	meet(t, bob, omemoV2, alice)
	rid := bob.own.DeviceID
	simultaneousKex(t, alice, bob)
	if prev, err := alice.st.prevSessions(omemoV2, omemoTestBare, rid); err != nil || len(prev) != 1 {
		t.Fatalf("prevSessions before the IK change = %v, %v; want one", prev, err)
	}

	newBob, _ := n.add(t, omemoTestBare, nil, rid)
	meet(t, newBob, omemoV2, alice)
	o := mustEncrypt(t, newBob, omemoAlice)
	in := o.in()
	in.To = omemoAlice
	if r := mustDecrypt(t, alice, in); !r.NewSession {
		t.Fatalf("got %+v, want a new session", r)
	}
	if prev, err := alice.st.prevSessions(omemoV2, omemoTestBare, rid); err != nil || prev != nil {
		t.Fatalf("prevSessions after the IK change = %v, %v; want nil", prev, err)
	}
}

func TestOMEMOVersion_OneStanzaTwoElements(t *testing.T) {
	t.Parallel()
	n := newOMEMONet()
	alice, _ := n.add(t, omemoAlice, nil, 0)
	bob1, _ := n.add(t, omemoTestBare, nil, 0)
	bob2, _ := n.add(t, omemoTestBare, nil, 0)
	meet(t, alice, omemoV2, bob1)
	meet(t, alice, omemoAxolotl, bob2)

	o := mustEncrypt(t, alice, omemoTestBare)
	if !slices.Equal(o.ns, []string{omemo.NS, omemo.AxolotlNS}) {
		t.Fatalf("elements %v, want v2 then 0.3", o.ns)
	}
	if !o.hasKey(omemo.NS, omemoTestBare, bob1.own.DeviceID) || o.hasKey(omemo.AxolotlNS, omemoTestBare, bob1.own.DeviceID) {
		t.Error("dev1 key not only in v2")
	}
	if !o.hasKey(omemo.AxolotlNS, omemoTestBare, bob2.own.DeviceID) || o.hasKey(omemo.NS, omemoTestBare, bob2.own.DeviceID) {
		t.Error("dev2 key not only in 0.3")
	}
	if r := mustDecrypt(t, bob1, o.in()); r.Version != omemoV2 {
		t.Errorf("dev1 version = %d", r.Version)
	}
	if r := mustDecrypt(t, bob2, o.in()); r.Version != omemoAxolotl {
		t.Errorf("dev2 version = %d", r.Version)
	}
}

func TestOMEMOVersion_V2DeviceNoFallback(t *testing.T) {
	t.Parallel()
	n := newOMEMONet()
	alice, _ := n.add(t, omemoAlice, nil, 0)
	bob1, _ := n.add(t, omemoTestBare, nil, 0)
	bob2, _ := n.add(t, omemoTestBare, nil, 0)
	list(t, alice, omemoV2, bob1)
	meet(t, alice, omemoAxolotl, bob1, bob2)
	hintV2(alice)
	n.fail[omemoV2] = true

	o := mustEncrypt(t, alice, omemoTestBare)
	if !slices.Equal(o.ns, []string{omemo.AxolotlNS}) || !o.hasKey(omemo.AxolotlNS, omemoTestBare, bob2.own.DeviceID) {
		t.Fatalf("elements %v, want 0.3 with dev2", o.ns)
	}
	if o.hasKey(omemo.AxolotlNS, omemoTestBare, bob1.own.DeviceID) {
		t.Error("dev1 key in the 0.3 element")
	}
	wantSkips(t, o.skips, omemoSkip{omemoTestBare, bob1.own.DeviceID, "bundle"})
}

func TestOMEMOVersion_NoDowngrade(t *testing.T) {
	t.Parallel()
	n := newOMEMONet()
	alice, _ := n.add(t, omemoAlice, nil, 0)
	bob, _ := n.add(t, omemoTestBare, nil, 0)
	list(t, alice, omemoV2, bob)
	list(t, alice, omemoV2)
	meet(t, alice, omemoAxolotl, bob)

	o, err := encryptTo(t, alice, omemoTestBare)
	if !errors.Is(err, ErrNoDevice) || len(o.ns) != 0 {
		t.Fatalf("err = %v, elements %v; want ErrNoDevice, none", err, o.ns)
	}
	wantSkips(t, o.skips, omemoSkip{omemoTestBare, bob.own.DeviceID, "downgrade"})
	if n.fetches != 0 {
		t.Errorf("fetches = %d, want 0", n.fetches)
	}
}

func TestOMEMOVersion_DecryptPicksOwnKey(t *testing.T) {
	t.Parallel()
	n := newOMEMONet()
	alice, _ := n.add(t, omemoAlice, nil, 0)
	bob1, _ := n.add(t, omemoTestBare, nil, 0)
	bob2, _ := n.add(t, omemoTestBare, nil, 0)
	meet(t, alice, omemoV2, bob1)
	meet(t, alice, omemoAxolotl, bob2)

	o := mustEncrypt(t, alice, omemoTestBare)
	o.raw["urn:test:other"] = [][]byte{[]byte(`<encrypted xmlns="urn:test:other"><header sid="1"/></encrypted>`)}
	if r := mustDecrypt(t, bob2, o.in()); r.Version != omemoAxolotl || r.Device != alice.own.DeviceID {
		t.Fatalf("bob2 got %+v, want the 0.3 element", r)
	}
}

func TestOMEMOVersion_TwoElementsOneNS(t *testing.T) {
	t.Parallel()
	n := newOMEMONet()
	alice, _ := n.add(t, omemoAlice, nil, 0)
	bob, _ := n.add(t, omemoTestBare, nil, 0)
	meet(t, alice, omemoV2, bob)

	o := mustEncrypt(t, alice, omemoTestBare)
	o.raw[omemo.NS] = append(o.raw[omemo.NS], o.raw[omemo.NS][0])
	if _, err := bob.decrypt(o.in()); !errors.Is(err, errOMEMOMalformed) {
		t.Fatalf("err = %v, want errOMEMOMalformed", err)
	}
}

func TestXEP0384_5_5_2_OnlyListedDevices(t *testing.T) {
	t.Parallel()
	n := newOMEMONet()
	alice1, _ := n.add(t, omemoAlice, nil, 0)
	alice2, _ := n.add(t, omemoAlice, nil, 0)
	bob1, _ := n.add(t, omemoTestBare, nil, 0)
	bob2, _ := n.add(t, omemoTestBare, nil, 0)
	bob3, _ := n.add(t, omemoTestBare, nil, 0)
	list(t, alice1, omemoV2, alice1, alice2)
	trustPeer(t, alice1, alice2, trustTrusted)
	meet(t, alice1, omemoV2, bob1, bob2)
	list(t, alice1, omemoV2, bob1)

	o := mustEncrypt(t, alice1, omemoTestBare)
	for _, c := range []struct {
		m    *omemoManager
		want bool
	}{{alice1, false}, {alice2, true}, {bob1, true}, {bob2, false}, {bob3, false}} {
		if got := o.hasKey(omemo.NS, c.m.bare, c.m.own.DeviceID); got != c.want {
			t.Errorf("key for %s/%d = %v, want %v", c.m.bare, c.m.own.DeviceID, got, c.want)
		}
	}
	wantSkips(t, o.skips, omemoSkip{omemoTestBare, bob2.own.DeviceID, "inactive"})
	if r := mustDecrypt(t, alice2, o.in()); r.Device != alice1.own.DeviceID {
		t.Errorf("alice2 got %+v", r)
	}
}

func TestXEP0384_6_NoFetchOnNewDevice(t *testing.T) {
	t.Parallel()
	n := newOMEMONet()
	alice, _ := n.add(t, omemoAlice, nil, 0)
	bob, _ := n.add(t, omemoTestBare, nil, 0)
	list(t, alice, omemoV2, bob)
	list(t, alice, omemoAxolotl, bob)
	if n.fetches != 0 {
		t.Fatalf("fetches = %d, want 0", n.fetches)
	}
}

func TestXEP0384_6_SessionBuiltOnSend(t *testing.T) {
	t.Parallel()
	eachVersion(t, func(t *testing.T, v Version) {
		n := newOMEMONet()
		alice, _ := n.add(t, omemoAlice, nil, 0)
		bob, _ := n.add(t, omemoTestBare, nil, 0)
		meet(t, alice, v, bob)
		if n.fetches != 0 {
			t.Fatalf("fetches before send = %d, want 0", n.fetches)
		}
		mustEncrypt(t, alice, omemoTestBare)
		if n.fetches != 1 {
			t.Fatalf("fetches after the first send = %d, want 1", n.fetches)
		}
		mustEncrypt(t, alice, omemoTestBare)
		if n.fetches != 1 {
			t.Fatalf("fetches after the second send = %d, want 1", n.fetches)
		}
	})
}

func TestXEP0384_6_DuplicateIgnored(t *testing.T) {
	t.Parallel()
	eachVersion(t, func(t *testing.T, v Version) {
		n := newOMEMONet()
		alice, _ := n.add(t, omemoAlice, nil, 0)
		bob, _ := n.add(t, omemoTestBare, nil, 0)
		meet(t, alice, v, bob)
		meet(t, bob, v, alice)

		o := mustEncrypt(t, alice, omemoTestBare)
		mustDecrypt(t, bob, o.in())
		clearPending(t, bob)
		if _, err := bob.decrypt(o.in()); !errors.Is(err, errOMEMODuplicate) {
			t.Fatalf("kex again: err = %v, want errOMEMODuplicate", err)
		}

		reply := mustEncrypt(t, bob, omemoAlice)
		in := reply.in()
		in.To = omemoAlice
		mustDecrypt(t, alice, in)
		o = mustEncrypt(t, alice, omemoTestBare)
		mustDecrypt(t, bob, o.in())
		clearPending(t, bob)
		if _, err := bob.decrypt(o.in()); !errors.Is(err, errOMEMODuplicate) {
			t.Fatalf("message again: err = %v, want errOMEMODuplicate", err)
		}
	})
}

func TestXEP0384_8_NoKeyForUndecided(t *testing.T) {
	t.Parallel()
	eachVersion(t, func(t *testing.T, v Version) {
		n := newOMEMONet()
		alice, logs := n.add(t, omemoAlice, nil, 0)
		bob1, _ := n.add(t, omemoTestBare, nil, 0)
		bob2, _ := n.add(t, omemoTestBare, nil, 0)
		list(t, alice, v, bob1, bob2)
		lo, hi := bob1, bob2
		if lo.own.DeviceID > hi.own.DeviceID {
			lo, hi = hi, lo
		}

		o, err := encryptTo(t, alice, omemoTestBare)
		if !errors.Is(err, ErrNoDevice) {
			t.Fatalf("err = %v, want ErrNoDevice", err)
		}
		wantSkips(t, o.skips, omemoSkip{omemoTestBare, lo.own.DeviceID, "undecided"}, omemoSkip{omemoTestBare, hi.own.DeviceID, "undecided"})
		if !strings.Contains(logs.String(), "event=omemo_device_skipped") || !strings.Contains(logs.String(), "reason=undecided") {
			t.Errorf("no skip line in the log:\n%s", logs)
		}

		if _, err := encryptTo(t, alice, omemoTestBare); !errors.Is(err, ErrNoDevice) {
			t.Fatalf("second send: err = %v, want ErrNoDevice", err)
		}
		if n.fetches != 2 {
			t.Fatalf("fetches after the second send = %d, want 2", n.fetches)
		}

		if err := alice.st.setTrust(omemoTestBare, bob1.own.DeviceID, trustTrusted); err != nil {
			t.Fatal(err)
		}
		if err := alice.st.setTrust(omemoTestBare, bob2.own.DeviceID, trustUntrusted); err != nil {
			t.Fatal(err)
		}
		o = mustEncrypt(t, alice, omemoTestBare)
		if !o.hasKey(nsOf(v), omemoTestBare, bob1.own.DeviceID) || o.hasKey(nsOf(v), omemoTestBare, bob2.own.DeviceID) {
			t.Fatal("want a key for the trusted device only")
		}
		wantSkips(t, o.skips, omemoSkip{omemoTestBare, bob2.own.DeviceID, "untrusted"})
	})
}

func TestOMEMO_IKChangedOnKex(t *testing.T) {
	t.Parallel()
	n := newOMEMONet()
	alice, _ := n.add(t, omemoAlice, nil, 0)
	bob, _ := n.add(t, omemoTestBare, nil, 0)
	meet(t, alice, omemoV2, bob)
	mustEncrypt(t, alice, omemoTestBare)
	rid := bob.own.DeviceID
	if err := alice.st.putSession(omemoAxolotl, omemoTestBare, rid, []byte("fake session"), nil, 0, nil, nil); err != nil {
		t.Fatal(err)
	}
	oldIK, err := omemo.CurveIdentity(bob.own.IK.Public())
	if err != nil {
		t.Fatal(err)
	}

	newBob, _ := n.add(t, omemoTestBare, nil, rid)
	meet(t, newBob, omemoV2, alice)
	o := mustEncrypt(t, newBob, omemoAlice)
	in := o.in()
	in.To = omemoAlice
	r := mustDecrypt(t, alice, in)
	if !r.NewSession || r.Trust != trustUndecided {
		t.Fatalf("got %+v, want a new session, undecided", r)
	}
	newIK, err := omemo.CurveIdentity(newBob.own.IK.Public())
	if err != nil {
		t.Fatal(err)
	}
	devs, err := alice.st.devices(omemoTestBare)
	if err != nil || len(devs) != 1 || !bytes.Equal(devs[0].IK, newIK) {
		t.Fatalf("devices = %+v, %v; want the new IK", devs, err)
	}
	if _, err := alice.st.session(omemoAxolotl, omemoTestBare, rid); !errors.Is(err, ErrNotFound) {
		t.Errorf("fake session: err = %v, want ErrNotFound", err)
	}
	b, err := alice.st.session(omemoV2, omemoTestBare, rid)
	if err != nil {
		t.Fatal(err)
	}
	s, err := omemo2{}.loadSession(b)
	if err != nil || !bytes.Equal(s.PeerIdentity(), newIK) {
		t.Fatalf("v2 session: %v; want one with the new IK", err)
	}
	if tr, err := alice.st.trust(omemoTestBare, oldIK); err != nil || tr != trustTrusted {
		t.Errorf("old IK trust = %d, %v; want trusted", tr, err)
	}
}

func TestOMEMO_NoDevice(t *testing.T) {
	t.Parallel()
	n := newOMEMONet()
	alice, _ := n.add(t, omemoAlice, nil, 0)
	o, err := encryptTo(t, alice, "carol@localhost")
	if !errors.Is(err, ErrNoDevice) || len(o.skips) != 0 {
		t.Fatalf("err = %v, skips %+v; want ErrNoDevice, none", err, o.skips)
	}
}

type batchCounter struct {
	Store
	batches, sessions int
}

func (c *batchCounter) Batch(ops []Op) error {
	c.batches++
	if slices.ContainsFunc(ops, func(op Op) bool { return bytes.HasPrefix(op.Key, []byte(omemoSessPrefix)) }) {
		c.sessions++
	}
	return c.Store.Batch(ops)
}

func TestOMEMO_SessionsOneBatch(t *testing.T) {
	t.Parallel()
	n := newOMEMONet()
	st := &batchCounter{Store: NewMemStore()}
	alice, _ := n.add(t, omemoAlice, st, 0)
	var bobs []*omemoManager
	for range 3 {
		b, _ := n.add(t, omemoTestBare, nil, 0)
		bobs = append(bobs, b)
	}
	meet(t, alice, omemoV2, bobs...)

	st.batches, st.sessions = 0, 0
	o := mustEncrypt(t, alice, omemoTestBare)
	if len(o.enc[omemo.NS].Keys) != 1 || len(o.enc[omemo.NS].Keys[0].Key) != 3 {
		t.Fatalf("keys = %+v, want 3 keys under one JID", o.enc[omemo.NS].Keys)
	}
	if st.sessions != 1 {
		t.Fatalf("first send: %d batches with sessions, want 1", st.sessions)
	}
	st.batches = 0
	mustEncrypt(t, alice, omemoTestBare)
	if st.batches != 1 {
		t.Fatalf("second send: %d batches, want 1", st.batches)
	}
}

func TestOMEMO_DuplicateRecipients(t *testing.T) {
	t.Parallel()
	n := newOMEMONet()
	alice, _ := n.add(t, omemoAlice, nil, 0)
	bob1, _ := n.add(t, omemoTestBare, nil, 0)
	bob2, _ := n.add(t, omemoTestBare, nil, 0)
	meet(t, alice, omemoV2, bob1, bob2)

	o := mustEncrypt(t, alice, omemoTestBare, omemoTestBare)
	keys := o.enc[omemo.NS].Keys
	if len(keys) != 1 || len(keys[0].Key) != 2 {
		n := 0
		for _, k := range keys {
			n += len(k.Key)
		}
		t.Fatalf("%d JIDs, %d keys; want one JID with one key per bob device", len(keys), n)
	}
	if n.fetches != 2 {
		t.Fatalf("fetches = %d, want 2", n.fetches)
	}
}

func TestOMEMO_FetchOutsideLock(t *testing.T) {
	t.Parallel()
	n := newOMEMONet()
	alice, _ := n.add(t, omemoAlice, nil, 0)
	bob, _ := n.add(t, omemoTestBare, nil, 0)
	meet(t, alice, omemoV2, bob)
	meet(t, bob, omemoV2, alice)
	kex := mustEncrypt(t, bob, omemoAlice).in()
	kex.To = omemoAlice

	var hookErr error
	n.onFetch = func() {
		n.onFetch = nil
		_, hookErr = alice.decrypt(kex)
	}
	type result struct {
		elems []omemoElement
		err   error
	}
	done := make(chan result, 1)
	go func() {
		elems, _, err := alice.encrypt(context.Background(), []string{omemoTestBare}, []byte(omemoTestBody), omemoAlice+"/x", omemoTestBare, false, nil)
		done <- result{elems, err}
	}()
	var res result
	select {
	case res = <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("encrypt holds the lock during the fetch")
	}
	if res.err != nil || hookErr != nil {
		t.Fatalf("encrypt: %v; decrypt during the fetch: %v", res.err, hookErr)
	}
	o := parseOut(t, alice, res.elems, nil)

	k, ok := o.enc[omemo.NS].KeyFor(omemoTestBare, bob.own.DeviceID)
	if !ok || k.KEX {
		t.Fatalf("key for bob: found %v, kex %v; want a message on bob's session", ok, k.KEX)
	}
	in := o.in()
	if r := mustDecrypt(t, bob, in); r.NewSession {
		t.Fatal("bob built a new session")
	}
}

func TestOMEMO_NoSession(t *testing.T) {
	t.Parallel()
	n := newOMEMONet()
	alice, _ := n.add(t, omemoAlice, nil, 0)
	bob, _ := n.add(t, omemoTestBare, nil, 0)
	meet(t, alice, omemoV2, bob)
	meet(t, bob, omemoV2, alice)
	mustDecrypt(t, bob, mustEncrypt(t, alice, omemoTestBare).in())
	reply := mustEncrypt(t, bob, omemoAlice).in()
	reply.To = omemoAlice
	mustDecrypt(t, alice, reply)
	o := mustEncrypt(t, alice, omemoTestBare)

	newBob, _ := n.add(t, omemoTestBare, nil, bob.own.DeviceID)
	if _, err := newBob.decrypt(o.in()); !errors.Is(err, ErrNoSession) {
		t.Fatalf("err = %v, want ErrNoSession", err)
	}
}

func TestOMEMO_NotForDevice(t *testing.T) {
	t.Parallel()
	n := newOMEMONet()
	alice, _ := n.add(t, omemoAlice, nil, 0)
	bob1, _ := n.add(t, omemoTestBare, nil, 0)
	bob2, _ := n.add(t, omemoTestBare, nil, 0)
	meet(t, alice, omemoV2, bob1)
	o := mustEncrypt(t, alice, omemoTestBare)
	if _, err := bob2.decrypt(o.in()); !errors.Is(err, ErrNotForDevice) {
		t.Fatalf("err = %v, want ErrNotForDevice", err)
	}
}

func TestOMEMO_EmptyIsNoPayload(t *testing.T) {
	t.Parallel()
	n := newOMEMONet()
	alice, _ := n.add(t, omemoAlice, nil, 0)
	bob, _ := n.add(t, omemoTestBare, nil, 0)
	meet(t, alice, omemoV2, bob)

	o := mustEncrypt(t, alice, omemoTestBare)
	e := o.enc[omemo.NS]
	e.Payload = nil
	o.raw[omemo.NS] = [][]byte{[]byte(mustXML(t, e))}
	r, err := bob.decrypt(o.in())
	if err != nil || !r.Empty || r.Children != nil {
		t.Fatalf("got %+v, %v; want an empty message", r, err)
	}
}

func TestOMEMOVersion_ChooseVersionHook(t *testing.T) {
	t.Parallel()
	n := newOMEMONet()
	alice, _ := n.add(t, omemoAlice, nil, 0)
	var bobs []*omemoManager
	for range 5 {
		b, _ := n.add(t, omemoTestBare, nil, 0)
		bobs = append(bobs, b)
		trustPeer(t, alice, b, trustTrusted)
	}
	list(t, alice, omemoV2, bobs[0], bobs[1], bobs[3], bobs[4])
	list(t, alice, omemoV2, bobs[0], bobs[1])
	list(t, alice, omemoAxolotl, bobs[0], bobs[2], bobs[3], bobs[4])
	list(t, alice, omemoAxolotl, bobs[0], bobs[2], bobs[3])
	id := func(i int) uint32 { return bobs[i].own.DeviceID }

	picks := map[uint32]Version{id(0): VersionAxolotl, id(1): VersionNone, id(2): VersionOMEMO2, id(3): VersionAxolotl}
	got := map[uint32][]Version{}
	locked := false
	alice.choose = func(d Device, vs []Version) Version {
		if alice.mu.TryLock() {
			alice.mu.Unlock()
		} else {
			locked = true
		}
		got[d.ID] = vs
		return picks[d.ID]
	}
	o := mustEncrypt(t, alice, omemoTestBare)
	want := map[uint32][]Version{
		id(0): {VersionOMEMO2, VersionAxolotl}, id(1): {VersionOMEMO2},
		id(2): {VersionAxolotl}, id(3): {VersionAxolotl},
	}
	if !reflect.DeepEqual(got, want) || locked {
		t.Fatalf("hook calls %v, m.mu held %v; want %v, not held", got, locked, want)
	}
	if !slices.Equal(o.ns, []string{omemo.AxolotlNS}) {
		t.Fatalf("elements %v, want the 0.3 element only", o.ns)
	}
	for i, want := range []bool{true, false, false, true, false} {
		if o.hasKey(omemo.AxolotlNS, omemoTestBare, id(i)) != want {
			t.Errorf("device %d: 0.3 key %v, want %v", i, !want, want)
		}
	}
	reasons := map[uint32]string{}
	for _, s := range o.skips {
		reasons[s.ID] = s.Reason
	}
	if wantR := map[uint32]string{id(1): "choice", id(2): "choice", id(4): "inactive"}; !reflect.DeepEqual(reasons, wantR) {
		t.Fatalf("skips %v, want %v", reasons, wantR)
	}
}

func fetchBarrier() (onFetch func(), peak func() int) {
	var mu sync.Mutex
	inFlight, max := 0, 0
	release := make(chan struct{})
	var once sync.Once
	onFetch = func() {
		mu.Lock()
		inFlight++
		if inFlight > max {
			max = inFlight
		}
		reached := inFlight >= omemoFetchLimit
		mu.Unlock()
		if reached {
			once.Do(func() { close(release) })
		}
		select {
		case <-release:
		case <-time.After(2 * time.Second):
			once.Do(func() { close(release) })
		}
		mu.Lock()
		inFlight--
		mu.Unlock()
	}
	peak = func() int {
		mu.Lock()
		defer mu.Unlock()
		return max
	}
	return onFetch, peak
}

func TestOMEMO_FetchBundlesParallel(t *testing.T) {
	t.Parallel()
	n := newOMEMONet()
	alice, _ := n.add(t, omemoAlice, nil, 0)
	bobs := make([]*omemoManager, omemoFetchLimit+5)
	for i := range bobs {
		bobs[i], _ = n.add(t, omemoTestBare, nil, 0)
	}
	meet(t, alice, omemoV2, bobs...)

	onFetch, peak := fetchBarrier()
	n.onFetch = onFetch
	mustEncrypt(t, alice, omemoTestBare)
	if got := peak(); got != omemoFetchLimit {
		t.Fatalf("max fetches in flight = %d, want %d", got, omemoFetchLimit)
	}
}

func TestOMEMO_SendSkipsFailedBundle(t *testing.T) {
	t.Parallel()
	c, _ := handlerClient(t)
	n := newOMEMONet()
	addToNet(t, n, c)
	alice := c.omemo
	const deadID = 999
	if _, err := c.applyDevices(omemoV2, omemoTestBare, []omemo.ListedDevice{{ID: deadID}}); err != nil {
		t.Fatal(err)
	}

	o, err := encryptTo(t, alice, omemoTestBare)
	if !errors.Is(err, ErrNoDevice) {
		t.Fatalf("first send: err = %v, want ErrNoDevice", err)
	}
	wantSkips(t, o.skips, omemoSkip{omemoTestBare, deadID, "bundle"})
	if n.fetches != 1 {
		t.Fatalf("fetches = %d, want 1", n.fetches)
	}

	o2, err := encryptTo(t, alice, omemoTestBare)
	if !errors.Is(err, ErrNoDevice) {
		t.Fatalf("second send: err = %v, want ErrNoDevice", err)
	}
	wantSkips(t, o2.skips, omemoSkip{omemoTestBare, deadID, "bundle"})
	if n.fetches != 1 {
		t.Fatalf("fetches = %d, want 1 (no refetch of a failed bundle)", n.fetches)
	}

	const deadID2 = 1000
	if _, err := c.applyDevices(omemoV2, omemoTestBare, []omemo.ListedDevice{{ID: deadID}, {ID: deadID2}}); err != nil {
		t.Fatal(err)
	}
	if _, err := encryptTo(t, alice, omemoTestBare); !errors.Is(err, ErrNoDevice) {
		t.Fatalf("third send: err = %v, want ErrNoDevice", err)
	}
	if n.fetches != 3 {
		t.Fatalf("fetches = %d, want 3 after the list changed", n.fetches)
	}
}

func TestOMEMO_SendRetriesTimedOutBundle(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		err  error
	}{
		{"Deadline", context.DeadlineExceeded},
		{"Wait", wrapIQErr("fetch", stanza.Error{Type: stanza.Wait, Condition: stanza.ResourceConstraint})},
		{"ErrClosed", net.ErrClosed},
		{"EOF", io.EOF},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			n := newOMEMONet()
			alice, _ := n.add(t, omemoAlice, nil, 0)
			bob, _ := n.add(t, omemoTestBare, nil, 0)
			meet(t, alice, omemoV2, bob)

			first := true
			base := alice.fetch
			alice.fetch = func(ctx context.Context, v Version, bare string, rid uint32) (omemo.Bundle, error) {
				if first {
					first = false
					return omemo.Bundle{}, c.err
				}
				return base(ctx, v, bare, rid)
			}

			o, err := encryptTo(t, alice, omemoTestBare)
			if !errors.Is(err, ErrNoDevice) {
				t.Fatalf("first send: err = %v, want ErrNoDevice", err)
			}
			wantSkips(t, o.skips, omemoSkip{omemoTestBare, bob.own.DeviceID, "bundle"})

			o2 := mustEncrypt(t, alice, omemoTestBare)
			if !o2.hasKey(omemo.NS, omemoTestBare, bob.own.DeviceID) {
				t.Fatal("bob key missing after the retry")
			}
			if n.fetches != 1 {
				t.Fatalf("fetches via n.fetch = %d, want 1 (the transient error did not mark it failed)", n.fetches)
			}
		})
	}
}

func TestOMEMO_SendSkipsBadBundle(t *testing.T) {
	t.Parallel()
	n := newOMEMONet()
	alice, _ := n.add(t, omemoAlice, nil, 0)
	bob, _ := n.add(t, omemoTestBare, nil, 0)
	meet(t, alice, omemoV2, bob)

	base := alice.fetch
	alice.fetch = func(ctx context.Context, v Version, bare string, rid uint32) (omemo.Bundle, error) {
		b, err := base(ctx, v, bare, rid)
		if err == nil {
			b.SPKSig = slices.Clone(b.SPKSig)
			b.SPKSig[0] ^= 1
		}
		return b, err
	}

	o, err := encryptTo(t, alice, omemoTestBare)
	if !errors.Is(err, ErrNoDevice) {
		t.Fatalf("first send: err = %v, want ErrNoDevice", err)
	}
	wantSkips(t, o.skips, omemoSkip{omemoTestBare, bob.own.DeviceID, "bundle"})
	if n.fetches != 1 {
		t.Fatalf("fetches = %d, want 1", n.fetches)
	}

	if _, err := encryptTo(t, alice, omemoTestBare); !errors.Is(err, ErrNoDevice) {
		t.Fatalf("second send: err = %v, want ErrNoDevice", err)
	}
	if n.fetches != 1 {
		t.Fatalf("fetches = %d, want 1 (a bad bundle is remembered as failed)", n.fetches)
	}
}

func TestOMEMO_FetchPanicReraised(t *testing.T) {
	t.Parallel()
	n := newOMEMONet()
	alice, _ := n.add(t, omemoAlice, nil, 0)
	alice.fetch = func(context.Context, Version, string, uint32) (omemo.Bundle, error) {
		panic("test: fetch panic")
	}
	panicked := func() (r any) {
		defer func() { r = recover() }()
		alice.fetchBundles(t.Context(), []omemoAddr{{omemoV2, omemoTestBare, 1}})
		return nil
	}()
	if panicked != "test: fetch panic" {
		t.Fatalf("fetchBundles panic = %v, want the fetch panic", panicked)
	}
}
