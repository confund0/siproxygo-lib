// SPDX-License-Identifier: AGPL-3.0-only

package bisat

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/confund0/siproxygo-lib/internal/omemo"
)

const omemoTestBare = "bob@localhost"

func testOMEMOStore(t *testing.T, st Store, key byte) (omemoStore, *bytes.Buffer) {
	t.Helper()
	var buf bytes.Buffer
	log := slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	return omemoStore{s: testSealerKey(t, st, key), log: log, lc: &sync.Map{}}, &buf
}

func omemoRawKeys(t *testing.T, st Store) [][]byte {
	t.Helper()
	var keys [][]byte
	for kv, err := range st.Scan([]byte(omemoNS), nil, nil, false, 0) {
		if err != nil {
			t.Fatal(err)
		}
		keys = append(keys, bytes.Clone(kv.Key))
	}
	return keys
}

func countPrefix(keys [][]byte, p []byte) int {
	n := 0
	for _, k := range keys {
		if bytes.HasPrefix(k, p) {
			n++
		}
	}
	return n
}

func testCurveIK(t *testing.T) []byte {
	t.Helper()
	ik, err := omemo.NewIdentityKey()
	if err != nil {
		t.Fatal(err)
	}
	c, err := omemo.CurveIdentity(ik.Public())
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func idRange(a, b uint32) []uint32 {
	ids := make([]uint32, 0, b-a+1)
	for id := a; id <= b; id++ {
		ids = append(ids, id)
	}
	return ids
}

func listed(ids ...uint32) []omemo.ListedDevice {
	l := make([]omemo.ListedDevice, len(ids))
	for i, id := range ids {
		l[i] = omemo.ListedDevice{ID: id}
	}
	return l
}

func mustApply(t *testing.T, s omemoStore, v Version, ids []uint32, wantNew []uint32) {
	t.Helper()
	got, _, err := s.applyDeviceList(omemoTestBare, v, listed(ids...), 0)
	if err != nil || !slices.Equal(got, wantNew) {
		t.Fatalf("applyDeviceList(%d, %v) = %v, %v; want new %v", v, ids, got, err, wantNew)
	}
}

func mustDevices(t *testing.T, s omemoStore, bare string, want []omemoDevice) {
	t.Helper()
	got, err := s.devices(bare)
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("devices(%s) = %+v, %v; want %+v", bare, got, err, want)
	}
}

func TestXEP0384_5_2_DeviceListCache(t *testing.T) {
	t.Parallel()
	s, logs := testOMEMOStore(t, NewMemStore(), 1)
	on := func(v Version) omemoEntry { return omemoEntry{V: v, Active: true} }
	off := func(v Version) omemoEntry { return omemoEntry{V: v} }

	mustDevices(t, s, omemoTestBare, nil)

	mustApply(t, s, omemoV2, []uint32{3, 1, 2, 2, 0, 1 << 31}, []uint32{1, 2, 3})
	mustDevices(t, s, omemoTestBare, []omemoDevice{
		{ID: 1, Versions: []omemoEntry{on(omemoV2)}},
		{ID: 2, Versions: []omemoEntry{on(omemoV2)}},
		{ID: 3, Versions: []omemoEntry{on(omemoV2)}},
	})
	if n := strings.Count(logs.String(), "event=omemo_device_ids_dropped"); n != 1 {
		t.Errorf("%d omemo_device_ids_dropped lines, want 1", n)
	}
	if !strings.Contains(logs.String(), "range=2 repeat=1 capped=0") {
		t.Errorf("log = %q, want range=2 repeat=1 capped=0", logs.String())
	}

	mustApply(t, s, omemoV2, []uint32{1, 3, 4}, []uint32{4})
	mustApply(t, s, omemoV2, []uint32{1, 3, 4}, nil)
	if !strings.Contains(logs.String(), "event=omemo_device_inactive") {
		t.Error("no omemo_device_inactive line")
	}

	mustApply(t, s, omemoAxolotl, []uint32{2, 5}, []uint32{2, 5})
	mustDevices(t, s, omemoTestBare, []omemoDevice{
		{ID: 1, Versions: []omemoEntry{on(omemoV2)}},
		{ID: 2, Versions: []omemoEntry{on(omemoAxolotl), off(omemoV2)}},
		{ID: 3, Versions: []omemoEntry{on(omemoV2)}},
		{ID: 4, Versions: []omemoEntry{on(omemoV2)}},
		{ID: 5, Versions: []omemoEntry{on(omemoAxolotl)}},
	})

	mustApply(t, s, omemoAxolotl, nil, nil)

	mustApply(t, s, omemoV2, []uint32{1, 2, 3, 4}, nil)
	mustDevices(t, s, omemoTestBare, []omemoDevice{
		{ID: 1, Versions: []omemoEntry{on(omemoV2)}},
		{ID: 2, Versions: []omemoEntry{off(omemoAxolotl), on(omemoV2)}},
		{ID: 3, Versions: []omemoEntry{on(omemoV2)}},
		{ID: 4, Versions: []omemoEntry{on(omemoV2)}},
		{ID: 5, Versions: []omemoEntry{off(omemoAxolotl)}},
	})
	mustDevices(t, s, "carol@localhost", nil)
}

func TestXEP0384_5_3_1_PeerListCapped(t *testing.T) {
	t.Parallel()
	for _, v := range []Version{omemoAxolotl, omemoV2} {
		t.Run(fmt.Sprintf("version=%v", v), func(t *testing.T) {
			t.Parallel()
			s, logs := testOMEMOStore(t, NewMemStore(), 1)

			ids := []uint32{0, 5, 5, 5}
			for i := uint32(1); i <= 250; i++ {
				ids = append(ids, i)
			}
			if _, _, err := s.applyDeviceList(omemoTestBare, v, listed(ids...), 0); err != nil {
				t.Fatal(err)
			}
			devs, err := s.devices(omemoTestBare)
			if err != nil {
				t.Fatal(err)
			}
			if len(devs) != 200 {
				t.Fatalf("devices = %d, want 200", len(devs))
			}
			for i, d := range devs {
				if want := uint32(i + 1); d.ID != want {
					t.Fatalf("device[%d].ID = %d, want %d", i, d.ID, want)
				}
				if !slices.ContainsFunc(d.Versions, func(e omemoEntry) bool { return e.V == v && e.Active }) {
					t.Fatalf("device %d not active", d.ID)
				}
			}
			got := logs.String()
			if n := strings.Count(got, "event=omemo_device_ids_dropped"); n != 1 {
				t.Fatalf("%d omemo_device_ids_dropped lines, want 1", n)
			}
			if !strings.Contains(got, "range=1 repeat=3 capped=50") {
				t.Fatalf("log = %q, want range=1 repeat=3 capped=50", got)
			}

			ids2 := make([]uint32, 0, 210)
			for i := uint32(251); i <= 260; i++ {
				ids2 = append(ids2, i)
			}
			for i := uint32(1); i <= 200; i++ {
				ids2 = append(ids2, i)
			}
			if _, _, err := s.applyDeviceList(omemoTestBare, v, listed(ids2...), 0); err != nil {
				t.Fatal(err)
			}
			devs, err = s.devices(omemoTestBare)
			if err != nil {
				t.Fatal(err)
			}
			activeID := func(id uint32) bool {
				i, ok := findDevice(devs, id)
				if !ok {
					t.Fatalf("device %d not found", id)
				}
				return slices.ContainsFunc(devs[i].Versions, func(e omemoEntry) bool { return e.V == v && e.Active })
			}
			for id := uint32(251); id <= 260; id++ {
				if !activeID(id) {
					t.Errorf("device %d not active, want active", id)
				}
			}
			for id := uint32(1); id <= 190; id++ {
				if !activeID(id) {
					t.Errorf("device %d not active, want active", id)
				}
			}
			for id := uint32(191); id <= 200; id++ {
				if activeID(id) {
					t.Errorf("device %d active, want inactive", id)
				}
			}
		})
	}
}

func TestXEP0384_5_3_1_InactivePruned(t *testing.T) {
	t.Parallel()
	t.Run("count", func(t *testing.T) {
		t.Parallel()
		s, logs := testOMEMOStore(t, NewMemStore(), 1)
		mustApply(t, s, omemoV2, idRange(1, 200), idRange(1, 200))
		mustApply(t, s, omemoV2, idRange(201, 400), idRange(201, 400))
		mustApply(t, s, omemoV2, idRange(401, 410), idRange(401, 410))

		devs, err := s.devices(omemoTestBare)
		if err != nil {
			t.Fatal(err)
		}
		for _, id := range idRange(1, 200) {
			if _, found := findDevice(devs, id); found {
				t.Errorf("device %d in the store, want pruned", id)
			}
		}
		for _, id := range idRange(201, 410) {
			if _, found := findDevice(devs, id); !found {
				t.Errorf("device %d missing, want kept", id)
			}
		}
		got := logs.String()
		if n := strings.Count(got, "event=omemo_devices_pruned"); n != 1 {
			t.Fatalf("%d omemo_devices_pruned lines, want 1", n)
		}
		if !strings.Contains(got, "pruned=200 removed=200") {
			t.Errorf("log = %q, want pruned=200 removed=200", got)
		}
	})

	t.Run("order", func(t *testing.T) {
		t.Parallel()
		s, _ := testOMEMOStore(t, NewMemStore(), 1)
		mustApply(t, s, omemoV2, idRange(1, 200), idRange(1, 200))
		if _, _, err := s.setIK(omemoTestBare, 1, testCurveIK(t)); err != nil {
			t.Fatal(err)
		}
		if err := s.s.batch([]Op{s.seenOp(omemoTestBare, map[uint32]time.Time{2: time.Now()})}); err != nil {
			t.Fatal(err)
		}

		mustApply(t, s, omemoV2, []uint32{201}, []uint32{201})
		mustApply(t, s, omemoV2, []uint32{202}, []uint32{202})
		devs, err := s.devices(omemoTestBare)
		if err != nil {
			t.Fatal(err)
		}
		if _, found := findDevice(devs, 3); found {
			t.Error("device 3 in the store, want pruned first")
		}

		mustApply(t, s, omemoV2, []uint32{203}, []uint32{203})
		devs, err = s.devices(omemoTestBare)
		if err != nil {
			t.Fatal(err)
		}
		if _, found := findDevice(devs, 4); found {
			t.Error("device 4 in the store, want pruned next")
		}
		for _, id := range []uint32{1, 2} {
			if _, found := findDevice(devs, id); !found {
				t.Errorf("device %d pruned, want kept (an IK or a seen time)", id)
			}
		}
	})
}

func TestXEP0384_5_3_1_InactivePruneSessions(t *testing.T) {
	t.Parallel()
	s, _ := testOMEMOStore(t, NewMemStore(), 1)
	mustApply(t, s, omemoAxolotl, []uint32{7}, []uint32{7})
	mustApply(t, s, omemoV2, []uint32{7}, []uint32{7})
	if err := s.putSession(omemoAxolotl, omemoTestBare, 7, []byte("ax-sess"), [][]byte{[]byte("ax-prev")}, 0, nil, nil); err != nil {
		t.Fatal(err)
	}
	if err := s.putSession(omemoV2, omemoTestBare, 7, []byte("v2-sess"), [][]byte{[]byte("v2-prev")}, 0, nil, nil); err != nil {
		t.Fatal(err)
	}
	seen := map[uint32]time.Time{}
	for _, id := range idRange(10, 209) {
		seen[id] = time.Now()
	}
	if err := s.s.batch([]Op{s.seenOp(omemoTestBare, seen)}); err != nil {
		t.Fatal(err)
	}
	mustApply(t, s, omemoV2, idRange(10, 209), idRange(10, 209))
	mustApply(t, s, omemoV2, []uint32{210}, []uint32{210})

	devs, err := s.devices(omemoTestBare)
	if err != nil {
		t.Fatal(err)
	}
	i, found := findDevice(devs, 7)
	if !found {
		t.Fatal("device 7 pruned entirely, want its record kept (the axolotl entry)")
	}
	if want := []omemoEntry{{V: omemoAxolotl, Active: true}}; !reflect.DeepEqual(devs[i].Versions, want) {
		t.Errorf("device 7 versions = %+v, want %+v", devs[i].Versions, want)
	}
	if _, err := s.session(omemoV2, omemoTestBare, 7); !errors.Is(err, ErrNotFound) {
		t.Errorf("v2 session of 7 err = %v, want ErrNotFound", err)
	}
	if p, err := s.prevSessions(omemoV2, omemoTestBare, 7); err != nil || p != nil {
		t.Errorf("v2 prev sessions of 7 = %v, %v; want gone", p, err)
	}
	if b, err := s.session(omemoAxolotl, omemoTestBare, 7); err != nil || string(b) != "ax-sess" {
		t.Errorf("axolotl session of 7 = %q, %v; want kept", b, err)
	}
}

func TestXEP0384_5_3_1_InactivePruneKeepsOwnAndPinned(t *testing.T) {
	t.Parallel()
	s, logs := testOMEMOStore(t, NewMemStore(), 1)
	if _, err := s.pin(omemoTestBare, 8, testCurveIK(t)); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.applyDeviceList(omemoTestBare, omemoV2, listed(append([]uint32{9, 8}, idRange(10, 207)...)...), 9); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.applyDeviceList(omemoTestBare, omemoV2, listed(append([]uint32{9}, idRange(208, 259)...)...), 9); err != nil {
		t.Fatal(err)
	}

	_, changed, err := s.applyDeviceList(omemoTestBare, omemoV2, listed(9999), 9)
	if err != nil {
		t.Fatal(err)
	}
	if !changed {
		t.Error("applyDeviceList changed = false, want true (pruned)")
	}

	devs, err := s.devices(omemoTestBare)
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []uint32{8, 9} {
		if _, found := findDevice(devs, id); !found {
			t.Errorf("device %d pruned, want kept (own or pinned)", id)
		}
	}
	for _, id := range idRange(10, 59) {
		if _, found := findDevice(devs, id); found {
			t.Errorf("device %d in the store, want pruned", id)
		}
	}
	for _, id := range idRange(60, 259) {
		if _, found := findDevice(devs, id); !found {
			t.Errorf("device %d missing, want kept", id)
		}
	}
	if !strings.Contains(logs.String(), "pruned=50 removed=50") {
		t.Errorf("log = %q, want pruned=50 removed=50", logs.String())
	}
}

func TestOMEMOIdentity_CreateOnce(t *testing.T) {
	t.Parallel()
	st := NewMemStore()
	s, logs := testOMEMOStore(t, st, 1)
	now := time.UnixMilli(1765000000123)

	v2only := []omemoBackend{omemo2{}}
	own, err := s.identity(v2only, now)
	if err != nil {
		t.Fatal(err)
	}
	if own.DeviceID < 1 || own.DeviceID > 1<<31-1 {
		t.Errorf("device id %d out of range", own.DeviceID)
	}
	keys := omemoRawKeys(t, st)
	for p, want := range map[string]int{"own": 1, "ids/\x02": 1, "spk/\x02": 1, "pk/\x02": 100, "ids/\x01": 0} {
		if n := countPrefix(keys, []byte(p)); n != want {
			t.Errorf("%d keys %q, want %d", n, p, want)
		}
	}
	if v, err := s.s.get([]byte(omemoNS), []byte("ids/\x02")); err != nil || !bytes.Equal(v, []byte{0, 0, 0, 1, 0, 0, 0, 101}) {
		t.Errorf("ids record = %x, %v; want SPK 1, next PreKey 101", v, err)
	}

	again, err := s.identity(v2only, now)
	if err != nil || again.DeviceID != own.DeviceID || !bytes.Equal(again.IK.Seed(), own.IK.Seed()) {
		t.Fatalf("second call: device %d, err %v; want the same device and IK", again.DeviceID, err)
	}
	if n := len(omemoRawKeys(t, st)); n != len(keys) {
		t.Errorf("second call: %d keys, want %d", n, len(keys))
	}

	both, err := s.identity(omemoBackends(), now)
	if err != nil || both.DeviceID != own.DeviceID || !bytes.Equal(both.IK.Seed(), own.IK.Seed()) {
		t.Fatalf("with the 0.3 backend: device %d, err %v; want the same device and IK", both.DeviceID, err)
	}
	keys = omemoRawKeys(t, st)
	for p, want := range map[string]int{"own": 1, "ids/": 2, "spk/\x01": 1, "pk/\x01": 100, "pk/\x02": 100} {
		if n := countPrefix(keys, []byte(p)); n != want {
			t.Errorf("%d keys %q, want %d", n, p, want)
		}
	}
	spk, err := s.signedPreKey(omemoAxolotl, 1)
	if err == nil {
		var curve []byte
		if curve, err = omemo.CurveIdentity(own.IK.Public()); err == nil {
			err = omemo.Bundle{IK: curve, SPKID: spk.ID, SPK: spk.Priv.PublicKey().Bytes(), SPKSig: spk.Sig}.VerifyAxolotl()
		}
	}
	if err != nil {
		t.Errorf("0.3 SPK not signed by the shared IK: %v", err)
	}

	l := logs.String()
	if n := strings.Count(l, "event=omemo_identity_new"); n != 1 {
		t.Errorf("%d omemo_identity_new lines, want 1", n)
	}
	for _, v := range []string{"version=2", "version=1"} {
		if !strings.Contains(l, "event=omemo_keys_new "+v+" spk_id=1 prekeys=100") {
			t.Errorf("no omemo_keys_new line for %s", v)
		}
	}
}

func TestOMEMOStore_KeyLayout(t *testing.T) {
	t.Parallel()
	st := NewMemStore()
	s, _ := testOMEMOStore(t, st, 1)
	if _, err := s.identity(omemoBackends(), time.Now()); err != nil {
		t.Fatal(err)
	}
	for _, v := range []Version{omemoAxolotl, omemoV2} {
		if err := s.putSession(v, omemoTestBare, 7, []byte("state"), nil, 0, nil, nil); err != nil {
			t.Fatal(err)
		}
	}
	mustApply(t, s, omemoV2, []uint32{7}, []uint32{7})
	ik := testCurveIK(t)
	if _, _, err := s.setIK(omemoTestBare, 7, ik); err != nil {
		t.Fatal(err)
	}
	if err := s.setTrust(omemoTestBare, 7, trustVerified); err != nil {
		t.Fatal(err)
	}

	jk := s.s.jidKey(omemoTestBare)
	if len(jk) != 16 {
		t.Fatalf("jidKey: %d bytes, want 16", len(jk))
	}
	versionOK := func(b byte) bool { return b == byte(omemoAxolotl) || b == byte(omemoV2) }
	for _, k := range omemoRawKeys(t, st) {
		if bytes.Contains(k, []byte(omemoTestBare)) || bytes.Contains(k, []byte("bob")) {
			t.Errorf("key %q holds the bare JID", k)
		}
		var ok bool
		switch {
		case string(k) == "own":
			ok = true
		case bytes.HasPrefix(k, []byte("ids/")):
			ok = len(k) == 5 && versionOK(k[4])
		case bytes.HasPrefix(k, []byte("spk/")):
			ok = len(k) == 9 && versionOK(k[4])
		case bytes.HasPrefix(k, []byte("pk/")):
			ok = len(k) == 8 && versionOK(k[3])
		case bytes.HasPrefix(k, []byte("sess/")):
			ok = len(k) == 26 && bytes.Equal(k[5:21], jk) && bytes.Equal(k[21:25], []byte{0, 0, 0, 7}) && versionOK(k[25])
		case bytes.HasPrefix(k, []byte("dev/")):
			ok = bytes.Equal(k, append([]byte("dev/"), jk...))
		case bytes.HasPrefix(k, []byte("trust/")):
			ok = bytes.Equal(k, slices.Concat([]byte("trust/"), jk, ik))
		}
		if !ok {
			t.Errorf("key %x has a bad layout", k)
		}
	}

	other, _ := testOMEMOStore(t, st, 2)
	if bytes.Equal(other.s.jidKey(omemoTestBare), jk) {
		t.Error("jidKey is the same for two StoreKeys")
	}
	if bytes.Equal(s.s.jidKey("carol@localhost"), jk) {
		t.Error("jidKey is the same for two JIDs")
	}
}

func TestOMEMOStore_OwnKeys(t *testing.T) {
	t.Parallel()
	s, _ := testOMEMOStore(t, NewMemStore(), 1)
	now := time.UnixMilli(1765000000123)
	if _, err := s.identity(omemoBackends(), now); err != nil {
		t.Fatal(err)
	}
	spks := map[Version][]byte{}
	for _, v := range []Version{omemoAxolotl, omemoV2} {
		k := s.ownKeys(v)
		spk, err := k.SignedPreKey(1)
		if err != nil {
			t.Fatalf("version %d: SignedPreKey(1): %v", v, err)
		}
		spks[v] = spk.Bytes()
		for _, id := range []uint32{1, 100} {
			if _, err := k.PreKey(id); err != nil {
				t.Errorf("version %d: PreKey(%d): %v", v, id, err)
			}
		}
		if _, err := k.PreKey(101); !errors.Is(err, omemo.ErrUnknownKey) {
			t.Errorf("version %d: PreKey(101) = %v, want ErrUnknownKey", v, err)
		}
		if _, err := k.SignedPreKey(2); !errors.Is(err, omemo.ErrUnknownKey) {
			t.Errorf("version %d: SignedPreKey(2) = %v, want ErrUnknownKey", v, err)
		}
	}
	if bytes.Equal(spks[omemoAxolotl], spks[omemoV2]) {
		t.Error("both versions have the same SPK")
	}
	if _, err := s.ownKeys(5).SignedPreKey(1); !errors.Is(err, omemo.ErrUnknownKey) {
		t.Errorf("version 5: SignedPreKey(1) = %v, want ErrUnknownKey", err)
	}

	spk, err := s.signedPreKey(omemoV2, 1)
	if err != nil || spk.ID != 1 || len(spk.Sig) != 64 || !spk.Created.Equal(now) || !bytes.Equal(spk.Priv.Bytes(), spks[omemoV2]) {
		t.Errorf("signedPreKey = %v, %v", spk, err)
	}
	if pk, err := s.preKey(omemoV2, 42); err != nil || pk.ID != 42 || pk.Priv == nil {
		t.Errorf("preKey = %v, %v", pk, err)
	}
}

func TestOMEMOStore_SessionRoundTrip(t *testing.T) {
	t.Parallel()
	s, _ := testOMEMOStore(t, NewMemStore(), 1)
	if _, err := s.session(omemoV2, omemoTestBare, 7); !errors.Is(err, ErrNotFound) {
		t.Fatalf("no session: err = %v, want ErrNotFound", err)
	}
	type at struct {
		v    Version
		bare string
		rid  uint32
	}
	all := map[at]string{
		{omemoV2, omemoTestBare, 7}:          "v2",
		{omemoAxolotl, omemoTestBare, 7}:     "fake",
		{omemoV2, omemoTestBare, 8}:          "v2 rid 8",
		{omemoV2, "carol@localhost", 7}:      "carol",
		{omemoAxolotl, omemoTestBare, 8}:     "fake rid 8",
		{omemoAxolotl, "carol@localhost", 9}: "carol fake",
	}
	for a, v := range all {
		if err := s.putSession(a.v, a.bare, a.rid, []byte(v), nil, 0, nil, nil); err != nil {
			t.Fatal(err)
		}
	}
	for a, want := range all {
		if got, err := s.session(a.v, a.bare, a.rid); err != nil || string(got) != want {
			t.Errorf("session%+v = %q, %v; want %q", a, got, err, want)
		}
	}
}

func TestOMEMOStore_PrevSessionsCap(t *testing.T) {
	t.Parallel()
	s, _ := testOMEMOStore(t, NewMemStore(), 1)

	if prev, err := s.prevSessions(omemoV2, omemoTestBare, 7); err != nil || prev != nil {
		t.Fatalf("no record: prev = %v, %v; want nil, nil", prev, err)
	}

	var prev [][]byte
	for i := range 41 {
		prev = slices.Insert(prev, 0, []byte(fmt.Sprintf("state%d", i)))
		if err := s.s.batch([]Op{s.prevSessionsOp(omemoV2, omemoTestBare, 7, prev)}); err != nil {
			t.Fatal(err)
		}
	}
	got, err := s.prevSessions(omemoV2, omemoTestBare, 7)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != omemoMaxPrevSessions {
		t.Fatalf("len(prev) = %d, want %d", len(got), omemoMaxPrevSessions)
	}
	for i, p := range got {
		if want := fmt.Sprintf("state%d", 40-i); string(p) != want {
			t.Errorf("prev[%d] = %q, want %q", i, p, want)
		}
	}

	key := s.prevSessKey(omemoV2, omemoTestBare, 7)
	if err := s.s.batch([]Op{{NS: []byte(omemoNS), Key: key, Value: []byte{1, 2}}}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.prevSessions(omemoV2, omemoTestBare, 7); !errors.Is(err, errOMEMORecord) {
		t.Fatalf("bad record: err = %v, want errOMEMORecord", err)
	}
}

func TestOMEMOStore_IKChanged(t *testing.T) {
	t.Parallel()
	s, logs := testOMEMOStore(t, NewMemStore(), 1)
	ik, other := testCurveIK(t), testCurveIK(t)

	if _, _, err := s.setIK(omemoTestBare, 7, ik); err != nil {
		t.Fatal(err)
	}
	mustDevices(t, s, omemoTestBare, []omemoDevice{{ID: 7, IK: ik}})

	mustApply(t, s, omemoV2, []uint32{7, 8}, []uint32{7, 8})
	entries := []omemoEntry{{V: omemoV2, Active: true}}
	mustDevices(t, s, omemoTestBare, []omemoDevice{{ID: 7, IK: ik, Versions: entries}, {ID: 8, Versions: entries}})

	type at struct {
		v    Version
		bare string
		rid  uint32
	}
	dropped := []at{{omemoV2, omemoTestBare, 7}, {omemoAxolotl, omemoTestBare, 7}}
	kept := []at{{omemoV2, omemoTestBare, 8}, {omemoV2, "carol@localhost", 7}}
	for _, a := range slices.Concat(dropped, kept) {
		if err := s.putSession(a.v, a.bare, a.rid, []byte("state"), nil, 0, nil, nil); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.setTrust(omemoTestBare, 7, trustUntrusted); err != nil {
		t.Fatal(err)
	}

	if _, _, err := s.setIK(omemoTestBare, 7, ik); err != nil {
		t.Fatalf("same IK: %v", err)
	}
	for _, a := range slices.Concat(dropped, kept) {
		if _, err := s.session(a.v, a.bare, a.rid); err != nil {
			t.Errorf("same IK: session%+v: %v", a, err)
		}
	}
	if got, err := s.trust(omemoTestBare, ik); err != nil || got != trustUntrusted {
		t.Errorf("same IK: trust = %d, %v; want untrusted", got, err)
	}

	if _, _, err := s.setIK(omemoTestBare, 7, other); err != nil {
		t.Fatalf("other IK: %v", err)
	}
	mustDevices(t, s, omemoTestBare, []omemoDevice{{ID: 7, IK: other, Versions: entries}, {ID: 8, Versions: entries}})
	for _, a := range dropped {
		if _, err := s.session(a.v, a.bare, a.rid); !errors.Is(err, ErrNotFound) {
			t.Errorf("session%+v after IK change: err = %v, want ErrNotFound", a, err)
		}
	}
	for _, a := range kept {
		if _, err := s.session(a.v, a.bare, a.rid); err != nil {
			t.Errorf("session%+v of another device: %v", a, err)
		}
	}
	if got, err := s.trust(omemoTestBare, other); err != nil || got != trustUndecided {
		t.Errorf("trust in the new IK = %d, %v; want undecided", got, err)
	}

	if _, _, err := s.setIK(omemoTestBare, 7, ik); err != nil {
		t.Fatalf("back to the old IK: %v", err)
	}
	if got, err := s.trust(omemoTestBare, ik); err != nil || got != trustUntrusted {
		t.Errorf("trust in the old IK = %d, %v; want untrusted", got, err)
	}
	l := logs.String()
	if !strings.Contains(l, "event=omemo_ik_changed jk="+s.logJK(omemoTestBare)+" device_id=7 sessions_dropped=2") {
		t.Errorf("no omemo_ik_changed line with 2 sessions in:\n%s", l)
	}
	if strings.Contains(l, "bob") {
		t.Error("a log line holds the bare JID")
	}

	if _, _, err := s.setIK(omemoTestBare, 7, ik[:31]); !errors.Is(err, omemo.ErrBadKey) {
		t.Errorf("31-byte IK: err = %v, want ErrBadKey", err)
	}

	for _, rid := range []uint32{0, 1 << 31} {
		if _, _, err := s.setIK(omemoTestBare, rid, ik); err == nil {
			t.Errorf("setIK(device %d) = nil, want an error", rid)
		}
	}
	mustDevices(t, s, omemoTestBare, []omemoDevice{{ID: 7, IK: ik, Versions: entries}, {ID: 8, Versions: entries}})
	if n := strings.Count(logs.String(), "event=omemo_device_id_dropped"); n != 2 {
		t.Errorf("%d omemo_device_id_dropped lines, want 2", n)
	}
}

func TestOMEMOStore_FindDeviceOrder(t *testing.T) {
	t.Parallel()
	devs := []omemoDevice{{ID: 1}, {ID: 1<<32 - 1}}
	if i, found := findDevice(devs, 1<<32-1); !found || i != 1 {
		t.Errorf("findDevice(2^32-1) = %d, %v; want 1, true", i, found)
	}
	if i, found := findDevice(devs, 1); !found || i != 0 {
		t.Errorf("findDevice(1) = %d, %v; want 0, true", i, found)
	}
}

func TestOMEMOTrust_SharedAcrossVersions(t *testing.T) {
	t.Parallel()
	st := NewMemStore()
	s, logs := testOMEMOStore(t, st, 1)
	mustApply(t, s, omemoV2, []uint32{7}, []uint32{7})
	mustApply(t, s, omemoAxolotl, []uint32{7}, []uint32{7})
	if err := s.setTrust(omemoTestBare, 7, trustTrusted); !errors.Is(err, errOMEMOUnknownDevice) {
		t.Fatalf("device with no IK: err = %v, want errOMEMOUnknownDevice", err)
	}
	if err := s.setTrust(omemoTestBare, 9, trustTrusted); !errors.Is(err, errOMEMOUnknownDevice) {
		t.Fatalf("unknown device: err = %v, want errOMEMOUnknownDevice", err)
	}
	ik := testCurveIK(t)
	if _, _, err := s.setIK(omemoTestBare, 7, ik); err != nil {
		t.Fatal(err)
	}

	check := func(want omemoTrust) {
		t.Helper()
		if got, err := s.trust(omemoTestBare, ik); err != nil || got != want {
			t.Errorf("trust = %d, %v; want %d", got, err, want)
		}
	}
	check(trustUndecided)
	for _, tr := range []omemoTrust{trustTrusted, trustUntrusted, trustVerified} {
		if err := s.setTrust(omemoTestBare, 7, tr); err != nil {
			t.Fatal(err)
		}
		check(tr)
	}
	if n := countPrefix(omemoRawKeys(t, st), []byte("trust/")); n != 1 {
		t.Errorf("%d trust records, want 1 for both versions", n)
	}
	if !strings.Contains(logs.String(), "event=omemo_trust_set") {
		t.Error("no omemo_trust_set line")
	}

	if got, err := s.trust("carol@localhost", ik); err != nil || got != trustUndecided {
		t.Errorf("trust(carol) = %d, %v; want undecided", got, err)
	}
	if err := s.setTrust(omemoTestBare, 7, trustUndecided); err != nil {
		t.Fatal(err)
	}
	check(trustUndecided)
}

func TestOMEMOStore_BadRecord(t *testing.T) {
	t.Parallel()
	s, _ := testOMEMOStore(t, NewMemStore(), 1)
	mustApply(t, s, omemoV2, []uint32{7, 8}, []uint32{7, 8})
	if _, _, err := s.setIK(omemoTestBare, 8, testCurveIK(t)); err != nil {
		t.Fatal(err)
	}
	ns := []byte(omemoNS)
	devKey := append([]byte("dev/"), s.s.jidKey(omemoTestBare)...)
	rec, err := s.s.get(ns, devKey)
	if err != nil {
		t.Fatal(err)
	}
	bad := [][]byte{append(bytes.Clone(rec), 0)}
	for n := range len(rec) {
		bad = append(bad, rec[:n])
	}
	for _, b := range bad {
		if err := s.s.batch([]Op{{NS: ns, Key: devKey, Value: b}}); err != nil {
			t.Fatal(err)
		}
		if _, err := s.devices(omemoTestBare); !errors.Is(err, errOMEMORecord) {
			t.Errorf("dev record %x: err = %v, want errOMEMORecord", b, err)
		}
	}
	if _, _, err := s.applyDeviceList(omemoTestBare, omemoV2, listed(7), 0); !errors.Is(err, errOMEMORecord) {
		t.Errorf("applyDeviceList on a bad record: err = %v, want errOMEMORecord", err)
	}

	if err := s.s.batch([]Op{{NS: ns, Key: devKey, Value: rec}}); err != nil {
		t.Fatal(err)
	}
	devs2, err := s.devices(omemoTestBare)
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range []int{1, 64} {
		bl := binary.AppendUvarint(nil, uint64(len(devs2)))
		for i, d := range devs2 {
			bl = binary.BigEndian.AppendUint32(bl, d.ID)
			bl = binary.AppendUvarint(bl, uint64(len(d.IK)))
			bl = append(bl, d.IK...)
			if i == 0 {
				bl = binary.AppendUvarint(bl, uint64(n))
				bl = append(bl, make([]byte, n)...)
			} else {
				bl = binary.AppendUvarint(bl, 0)
			}
			bl = binary.AppendUvarint(bl, uint64(len(d.Versions)))
			for _, e := range d.Versions {
				var f byte
				if e.Active {
					f |= 1
				}
				if e.Learned {
					f |= 2
				}
				bl = append(bl, byte(e.V), f)
			}
		}
		if err := s.s.batch([]Op{{NS: ns, Key: devKey, Value: bl}}); err != nil {
			t.Fatal(err)
		}
		if _, err := s.devices(omemoTestBare); !errors.Is(err, errOMEMORecord) {
			t.Errorf("label field of %d bytes: err = %v, want errOMEMORecord", n, err)
		}
	}

	ik := testCurveIK(t)
	trustKey := slices.Concat([]byte("trust/"), s.s.jidKey(omemoTestBare), ik)
	if err := s.s.batch([]Op{{NS: ns, Key: trustKey, Value: []byte{9}}}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.trust(omemoTestBare, ik); !errors.Is(err, errOMEMORecord) {
		t.Errorf("trust byte 9: err = %v, want errOMEMORecord", err)
	}

	if err := s.s.batch([]Op{{NS: ns, Key: []byte("own"), Value: make([]byte, 35)}}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.identity(omemoBackends(), time.Now()); !errors.Is(err, errOMEMORecord) {
		t.Errorf("short own record: err = %v, want errOMEMORecord", err)
	}
}

func TestOMEMOStore_LabelRecord(t *testing.T) {
	t.Parallel()
	s, _ := testOMEMOStore(t, NewMemStore(), 1)
	sig := bytes.Repeat([]byte{0x11}, 64)
	devs := []omemoDevice{
		{ID: 7, Label: "Phone", LabelSig: sig, Versions: []omemoEntry{{V: omemoV2, Active: true}}},
		{ID: 8, Versions: []omemoEntry{{V: omemoV2, Active: true}}},
	}
	if err := s.s.batch([]Op{s.devicesOp(omemoTestBare, devs)}); err != nil {
		t.Fatal(err)
	}
	mustDevices(t, s, omemoTestBare, devs)
}

func TestOMEMOStore_LabelNoSig(t *testing.T) {
	t.Parallel()
	s, _ := testOMEMOStore(t, NewMemStore(), 1)
	devs := []omemoDevice{
		{ID: 7, Label: "Phone"},
		{ID: 8},
	}
	if err := s.s.batch([]Op{s.devicesOp(omemoTestBare, devs)}); err != nil {
		t.Fatal(err)
	}
	mustDevices(t, s, omemoTestBare, []omemoDevice{{ID: 7}, {ID: 8}})
}

func TestOMEMOStore_LabelVerified(t *testing.T) {
	t.Parallel()
	k, err := omemo.NewIdentityKey()
	if err != nil {
		t.Fatal(err)
	}
	ik, err := omemo.CurveIdentity(k.Public())
	if err != nil {
		t.Fatal(err)
	}
	other := testCurveIK(t)
	sig := omemo.LabelSig(omemo.SignLabel(k, "Phone"))

	good := omemoDevice{ID: 7, IK: ik, Label: "Phone", LabelSig: sig}
	if got := good.label(); got != "Phone" {
		t.Errorf("label() = %q, want %q", got, "Phone")
	}

	noIK := good
	noIK.IK = nil
	if got := noIK.label(); got != "" {
		t.Errorf("label() with no IK = %q, want \"\"", got)
	}

	wrongIK := good
	wrongIK.IK = other
	if got := wrongIK.label(); got != "" {
		t.Errorf("label() with another IK = %q, want \"\"", got)
	}

	noSig := good
	noSig.LabelSig = nil
	if got := noSig.label(); got != "" {
		t.Errorf("label() with no LabelSig = %q, want \"\"", got)
	}
}

func TestOMEMO_LearnedFlagRecord(t *testing.T) {
	t.Parallel()
	s, _ := testOMEMOStore(t, NewMemStore(), 1)
	ik := testCurveIK(t)
	devs := []omemoDevice{{ID: 7, IK: ik, Versions: []omemoEntry{
		{V: omemoAxolotl, Active: false, Learned: true},
		{V: omemoV2, Active: true, Learned: true},
	}}, {ID: 8, Versions: []omemoEntry{{V: omemoV2, Active: true}}}}
	if err := s.s.batch([]Op{s.devicesOp(omemoTestBare, devs)}); err != nil {
		t.Fatal(err)
	}
	mustDevices(t, s, omemoTestBare, devs)

	ns := []byte(omemoNS)
	old := []byte{1, 0, 0, 0, 7, 0, 0, 2, byte(omemoAxolotl), 0, byte(omemoV2), 1}
	if err := s.s.batch([]Op{{NS: ns, Key: s.devKey(omemoTestBare), Value: old}}); err != nil {
		t.Fatal(err)
	}
	mustDevices(t, s, omemoTestBare, []omemoDevice{{ID: 7, Versions: []omemoEntry{{V: omemoAxolotl}, {V: omemoV2, Active: true}}}})

	for _, flags := range []byte{4, 0xff} {
		bad := []byte{1, 0, 0, 0, 7, 0, 0, 1, byte(omemoV2), flags}
		if err := s.s.batch([]Op{{NS: ns, Key: s.devKey(omemoTestBare), Value: bad}}); err != nil {
			t.Fatal(err)
		}
		if _, err := s.devices(omemoTestBare); !errors.Is(err, errOMEMORecord) {
			t.Errorf("flags %d: err = %v, want errOMEMORecord", flags, err)
		}
	}
}

func TestOMEMO_LearnedClearedOnNewKey(t *testing.T) {
	t.Parallel()
	s, logs := testOMEMOStore(t, NewMemStore(), 1)
	mustApply(t, s, omemoV2, []uint32{7, 8}, []uint32{7, 8})
	mustApply(t, s, omemoAxolotl, []uint32{7}, []uint32{7})
	ik, other := testCurveIK(t), testCurveIK(t)
	if _, _, err := s.setIK(omemoTestBare, 7, ik); err != nil {
		t.Fatal(err)
	}
	for _, l := range []struct {
		rid uint32
		v   Version
		ik  []byte
	}{{7, omemoV2, ik}, {7, omemoAxolotl, ik}, {8, omemoV2, nil}} {
		if err := s.setLearned(omemoTestBare, l.rid, l.v, l.ik); err != nil {
			t.Fatal(err)
		}
	}
	learned := []omemoEntry{{V: omemoAxolotl, Active: true, Learned: true}, {V: omemoV2, Active: true, Learned: true}}
	dev8 := omemoDevice{ID: 8, Versions: []omemoEntry{{V: omemoV2, Active: true, Learned: true}}}
	mustDevices(t, s, omemoTestBare, []omemoDevice{{ID: 7, IK: ik, Versions: learned}, dev8})
	if !strings.Contains(logs.String(), "event=omemo_version_learned jk="+s.logJK(omemoTestBare)+" device_id=7 version=2") {
		t.Errorf("no omemo_version_learned line in:\n%s", logs)
	}

	if _, _, err := s.setIK(omemoTestBare, 7, ik); err != nil {
		t.Fatal(err)
	}
	mustDevices(t, s, omemoTestBare, []omemoDevice{{ID: 7, IK: ik, Versions: learned}, dev8})

	if _, _, err := s.setIK(omemoTestBare, 7, other); err != nil {
		t.Fatal(err)
	}
	cleared := []omemoEntry{{V: omemoAxolotl, Active: true}, {V: omemoV2, Active: true}}
	mustDevices(t, s, omemoTestBare, []omemoDevice{{ID: 7, IK: other, Versions: cleared}, dev8})

	if err := s.setLearned(omemoTestBare, 7, omemoV2, ik); err != nil {
		t.Fatal(err)
	}
	mustDevices(t, s, omemoTestBare, []omemoDevice{{ID: 7, IK: other, Versions: cleared}, dev8})
	if !strings.Contains(logs.String(), "event=omemo_version_learn_skipped jk="+s.logJK(omemoTestBare)+" device_id=7 version=2 reason=ik_changed") {
		t.Errorf("no ik_changed line in:\n%s", logs)
	}
}

func TestOMEMO_LearnedNoEntry(t *testing.T) {
	t.Parallel()
	st := &batchCounter{Store: NewMemStore()}
	s, logs := testOMEMOStore(t, st, 1)
	mustApply(t, s, omemoV2, []uint32{7}, []uint32{7})
	if err := s.setLearned(omemoTestBare, 7, omemoV2, nil); err != nil {
		t.Fatal(err)
	}
	before := st.batches

	if err := s.setLearned(omemoTestBare, 7, omemoAxolotl, nil); err != nil {
		t.Fatal(err)
	}
	if err := s.setLearned(omemoTestBare, 9, omemoV2, nil); err != nil {
		t.Fatal(err)
	}

	if err := s.setLearned(omemoTestBare, 7, omemoV2, nil); err != nil {
		t.Fatal(err)
	}
	if st.batches != before {
		t.Errorf("%d writes, want none", st.batches-before)
	}
	mustDevices(t, s, omemoTestBare, []omemoDevice{{ID: 7, Versions: []omemoEntry{{V: omemoV2, Active: true, Learned: true}}}})
	l := logs.String()
	if n := strings.Count(l, "event=omemo_version_learned "); n != 1 {
		t.Errorf("%d omemo_version_learned lines, want 1", n)
	}
	jk := s.logJK(omemoTestBare)
	for _, want := range []string{
		"event=omemo_version_learn_skipped jk=" + jk + " device_id=7 version=1 reason=no_entry",
		"event=omemo_version_learn_skipped jk=" + jk + " device_id=9 version=2 reason=no_entry",
	} {
		if !strings.Contains(l, want) {
			t.Errorf("no %q in:\n%s", want, l)
		}
	}
}

func TestOMEMO_VerifyFingerprint_PinRecord(t *testing.T) {
	t.Parallel()
	s, _ := testOMEMOStore(t, NewMemStore(), 1)
	mustApply(t, s, omemoV2, []uint32{7, 8, 9}, []uint32{7, 8, 9})
	ik := testCurveIK(t)
	if _, _, err := s.setIK(omemoTestBare, 8, ik); err != nil {
		t.Fatal(err)
	}

	devs, err := s.devices(omemoTestBare)
	if err != nil {
		t.Fatal(err)
	}
	old := binary.AppendUvarint(nil, uint64(len(devs)))
	for _, d := range devs {
		old = binary.BigEndian.AppendUint32(old, d.ID)
		old = binary.AppendUvarint(old, uint64(len(d.IK)))
		old = append(old, d.IK...)
		old = binary.AppendUvarint(old, uint64(len(d.Label)))
		old = append(old, d.Label...)
		old = binary.AppendUvarint(old, uint64(len(d.Versions)))
		for _, e := range d.Versions {
			var f byte
			if e.Active {
				f |= 1
			}
			if e.Learned {
				f |= 2
			}
			old = append(old, byte(e.V), f)
		}
	}
	if got := s.devicesOp(omemoTestBare, devs); !bytes.Equal(got.Value, old) {
		t.Errorf("devicesOp with no pin = %x, want the old-format bytes %x", got.Value, old)
	}

	pin := testCurveIK(t)
	if _, err := s.pin(omemoTestBare, 7, pin); err != nil {
		t.Fatal(err)
	}
	devs, err = s.devices(omemoTestBare)
	if err != nil {
		t.Fatal(err)
	}
	i, found := findDevice(devs, 7)
	if !found || !bytes.Equal(devs[i].Pin, pin) {
		t.Fatalf("device 7 pin = %x, %v; want %x", devs[i].Pin, found, pin)
	}

	clean, err := s.devices(omemoTestBare)
	if err != nil {
		t.Fatal(err)
	}
	for i := range clean {
		clean[i].Pin = nil
	}
	rec := s.devicesOp(omemoTestBare, clean).Value
	pin9 := testCurveIK(t)

	bad := map[string][]byte{
		"p==0": append(bytes.Clone(rec), 0),
		"unknown rid": slices.Concat(rec, binary.AppendUvarint(nil, 1),
			binary.BigEndian.AppendUint32(nil, 99), pin),
		"device with IK": slices.Concat(rec, binary.AppendUvarint(nil, 1),
			binary.BigEndian.AppendUint32(nil, 8), pin),
		"repeated rid": slices.Concat(rec, binary.AppendUvarint(nil, 2),
			binary.BigEndian.AppendUint32(nil, 7), pin,
			binary.BigEndian.AppendUint32(nil, 7), pin),

		"descending rid": slices.Concat(rec, binary.AppendUvarint(nil, 2),
			binary.BigEndian.AppendUint32(nil, 9), pin9,
			binary.BigEndian.AppendUint32(nil, 7), pin),
		"short pin": slices.Concat(rec, binary.AppendUvarint(nil, 1),
			binary.BigEndian.AppendUint32(nil, 7), pin[:31]),
	}
	for name, b := range bad {
		if err := s.s.batch([]Op{{NS: []byte(omemoNS), Key: s.devKey(omemoTestBare), Value: b}}); err != nil {
			t.Fatal(err)
		}
		if _, err := s.devices(omemoTestBare); !errors.Is(err, errOMEMORecord) {
			t.Errorf("%s: devices err = %v, want errOMEMORecord", name, err)
		}
	}
}

func TestOMEMO_VerifyFingerprint_PinMatchOnSetIK(t *testing.T) {
	t.Parallel()
	s, logs := testOMEMOStore(t, NewMemStore(), 1)
	ik := testCurveIK(t)
	if _, err := s.pin(omemoTestBare, 7, ik); err != nil {
		t.Fatal(err)
	}
	changed, pinMismatch, err := s.setIK(omemoTestBare, 7, ik)
	if err != nil || !changed || pinMismatch {
		t.Fatalf("setIK with a matching pin = %v, %v, %v; want true, false, nil", changed, pinMismatch, err)
	}
	devs, err := s.devices(omemoTestBare)
	if err != nil {
		t.Fatal(err)
	}
	i, found := findDevice(devs, 7)
	if !found || devs[i].Pin != nil || !bytes.Equal(devs[i].IK, ik) {
		t.Fatalf("device 7 = pin %x, ik %x, %v; want nil pin, ik %x", devs[i].Pin, devs[i].IK, found, ik)
	}
	if got, err := s.trust(omemoTestBare, ik); err != nil || got != trustVerified {
		t.Errorf("trust = %d, %v; want verified", got, err)
	}
	if !strings.Contains(logs.String(), "event=omemo_pin_matched") {
		t.Errorf("no omemo_pin_matched line in:\n%s", logs.String())
	}
}

func TestOMEMO_VerifyFingerprint_PinMismatchOnSetIK(t *testing.T) {
	t.Parallel()
	s, logs := testOMEMOStore(t, NewMemStore(), 1)
	pin, other := testCurveIK(t), testCurveIK(t)
	if _, err := s.pin(omemoTestBare, 7, pin); err != nil {
		t.Fatal(err)
	}
	changed, pinMismatch, err := s.setIK(omemoTestBare, 7, other)
	if err != nil || !changed || !pinMismatch {
		t.Fatalf("setIK with a wrong pin = %v, %v, %v; want true, true, nil", changed, pinMismatch, err)
	}
	devs, err := s.devices(omemoTestBare)
	if err != nil {
		t.Fatal(err)
	}
	i, found := findDevice(devs, 7)
	if !found || devs[i].Pin != nil || !bytes.Equal(devs[i].IK, other) {
		t.Fatalf("device 7 = pin %x, ik %x, %v; want nil pin, ik %x", devs[i].Pin, devs[i].IK, found, other)
	}
	got, err := s.trust(omemoTestBare, other)
	if err != nil || got != trustHeld {
		t.Fatalf("trust = %d, %v; want held", got, err)
	}
	if pub := got.public(); pub != TrustUndecided {
		t.Errorf("public() = %v, want TrustUndecided", pub)
	}
	if !strings.Contains(logs.String(), "event=omemo_pin_mismatch") {
		t.Errorf("no omemo_pin_mismatch line in:\n%s", logs.String())
	}
}

func TestOMEMO_VerifyFingerprint_PinSetReplace(t *testing.T) {
	t.Parallel()
	s, logs := testOMEMOStore(t, NewMemStore(), 1)
	pin1, pin2 := testCurveIK(t), testCurveIK(t)

	changed, err := s.pin(omemoTestBare, 7, pin1)
	if err != nil || !changed {
		t.Fatalf("pin on an unknown device = %v, %v; want true, nil", changed, err)
	}
	mustDevices(t, s, omemoTestBare, []omemoDevice{{ID: 7, Pin: pin1}})

	changed, err = s.pin(omemoTestBare, 7, pin1)
	if err != nil || changed {
		t.Fatalf("pin again with the same pin = %v, %v; want false, nil", changed, err)
	}

	changed, err = s.pin(omemoTestBare, 7, pin2)
	if err != nil || !changed {
		t.Fatalf("pin with a new pin = %v, %v; want true, nil", changed, err)
	}
	mustDevices(t, s, omemoTestBare, []omemoDevice{{ID: 7, Pin: pin2}})

	if !strings.Contains(logs.String(), "event=omemo_pin_set") {
		t.Errorf("no omemo_pin_set line in:\n%s", logs.String())
	}
	if n := strings.Count(logs.String(), "replaced=true"); n != 1 {
		t.Errorf("%d replaced=true lines, want 1", n)
	}
}

func TestOMEMO_VerifyFingerprint_PinMismatchKeepsTrust(t *testing.T) {
	t.Parallel()
	s, _ := testOMEMOStore(t, NewMemStore(), 1)
	mustApply(t, s, omemoV2, []uint32{5, 7}, []uint32{5, 7})
	x := testCurveIK(t)
	if _, _, err := s.setIK(omemoTestBare, 5, x); err != nil {
		t.Fatal(err)
	}
	if err := s.setTrust(omemoTestBare, 5, trustVerified); err != nil {
		t.Fatal(err)
	}
	if _, err := s.pin(omemoTestBare, 7, testCurveIK(t)); err != nil {
		t.Fatal(err)
	}

	if _, pinMismatch, err := s.setIK(omemoTestBare, 7, x); err != nil || !pinMismatch {
		t.Fatalf("setIK(7, x) = %v, %v; want pinMismatch true, nil", pinMismatch, err)
	}
	if got, err := s.trust(omemoTestBare, x); err != nil || got != trustVerified {
		t.Errorf("trust in x = %d, %v; want still verified", got, err)
	}
}

func TestOMEMO_VerifyFingerprint_PinBadLength(t *testing.T) {
	t.Parallel()
	st := &batchCounter{Store: NewMemStore()}
	s, _ := testOMEMOStore(t, st, 1)
	if _, err := s.pin(omemoTestBare, 7, make([]byte, 31)); !errors.Is(err, omemo.ErrBadKey) {
		t.Fatalf("pin(31 bytes) err = %v, want ErrBadKey", err)
	}
	if st.batches != 0 {
		t.Errorf("%d batches for a refused pin, want 0", st.batches)
	}
	mustDevices(t, s, omemoTestBare, nil)
}

func TestOMEMO_VerifyFingerprint_SetIKOneBatch(t *testing.T) {
	t.Parallel()
	st := &batchCounter{Store: NewMemStore()}
	s, _ := testOMEMOStore(t, st, 1)
	pin := testCurveIK(t)
	if _, err := s.pin(omemoTestBare, 7, pin); err != nil {
		t.Fatal(err)
	}
	before := st.batches
	if _, pinMismatch, err := s.setIK(omemoTestBare, 7, pin); err != nil || pinMismatch {
		t.Fatalf("setIK with a matching pin = %v, %v; want false, nil", pinMismatch, err)
	}
	if n := st.batches - before; n != 1 {
		t.Errorf("%d batches for setIK with a pin, want 1", n)
	}
}

func TestOMEMO_VerifyFingerprint_SetTrustHeldRefused(t *testing.T) {
	t.Parallel()
	s, _ := testOMEMOStore(t, NewMemStore(), 1)
	mustApply(t, s, omemoV2, []uint32{5}, []uint32{5})
	if _, _, err := s.setIK(omemoTestBare, 5, testCurveIK(t)); err != nil {
		t.Fatal(err)
	}
	if err := s.setTrust(omemoTestBare, 5, trustHeld); err == nil {
		t.Error("setTrust(held) = nil, want an error")
	}
}

func TestOMEMO_VerifyFingerprint_SetTrustUndecidedKeepsHeld(t *testing.T) {
	t.Parallel()
	s, _ := testOMEMOStore(t, NewMemStore(), 1)
	pin, other := testCurveIK(t), testCurveIK(t)
	if _, err := s.pin(omemoTestBare, 7, pin); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.setIK(omemoTestBare, 7, other); err != nil {
		t.Fatal(err)
	}
	if err := s.setTrust(omemoTestBare, 7, trustUndecided); err != nil {
		t.Fatal(err)
	}
	if got, err := s.trust(omemoTestBare, other); err != nil || got != trustHeld {
		t.Fatalf("trust after setTrust(undecided) = %d, %v; want held", got, err)
	}
	if err := s.setTrust(omemoTestBare, 7, trustTrusted); err != nil {
		t.Fatal(err)
	}
	if got, err := s.trust(omemoTestBare, other); err != nil || got != trustTrusted {
		t.Fatalf("trust after setTrust(trusted) = %d, %v; want trusted", got, err)
	}
}

func TestOMEMOStore_LabelText(t *testing.T) {
	t.Parallel()
	s, logs := testOMEMOStore(t, NewMemStore(), 1)
	ik, err := omemo.NewIdentityKey()
	if err != nil {
		t.Fatal(err)
	}
	curve, err := omemo.CurveIdentity(ik.Public())
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.setIK(omemoTestBare, 7, curve); err != nil {
		t.Fatal(err)
	}
	for _, label := range []string{"a\tb", "a\x07b", "a\xffb"} {
		l := []omemo.ListedDevice{{ID: 7, Label: label, LabelSig: omemo.SignLabel(ik, label)}}
		if _, _, err := s.applyDeviceList(omemoTestBare, omemoV2, l, 0); err != nil {
			t.Fatal(err)
		}
	}

	if _, _, err := s.applyDeviceList(omemoTestBare, omemoV2, []omemo.ListedDevice{{ID: 7, Label: "secret-phone", LabelSig: "c2ln"}}, 0); err != nil {
		t.Fatal(err)
	}
	mustDevices(t, s, omemoTestBare, []omemoDevice{{ID: 7, IK: curve, Versions: []omemoEntry{{V: omemoV2, Active: true}}}})
	got := logs.String()
	if !strings.Contains(got, "event=omemo_label_dropped") {
		t.Errorf("log = %q, want event=omemo_label_dropped", got)
	}
	for _, bad := range []string{"a\tb", "a\x07b", "a\xffb", "secret-phone"} {
		if strings.Contains(got, bad) {
			t.Errorf("log has the label text %q", bad)
		}
	}
}

func TestXEP0384_5_3_1_PeerLabelTooLong(t *testing.T) {
	t.Parallel()
	s, logs := testOMEMOStore(t, NewMemStore(), 1)
	ik, err := omemo.NewIdentityKey()
	if err != nil {
		t.Fatal(err)
	}
	curve, err := omemo.CurveIdentity(ik.Public())
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.setIK(omemoTestBare, 7, curve); err != nil {
		t.Fatal(err)
	}

	label52 := strings.Repeat("ä", 52)
	l := []omemo.ListedDevice{{ID: 7, Label: label52, LabelSig: omemo.SignLabel(ik, label52)}}
	if _, _, err := s.applyDeviceList(omemoTestBare, omemoV2, l, 0); err != nil {
		t.Fatal(err)
	}
	devs, err := s.devices(omemoTestBare)
	if err != nil {
		t.Fatal(err)
	}
	if got := s.cachedLabel(omemoTestBare, devs[0]); got != label52 {
		t.Fatalf("cachedLabel = %q, want the 52-rune label", got)
	}

	label53 := strings.Repeat("ä", 53)
	l = []omemo.ListedDevice{{ID: 7, Label: label53, LabelSig: omemo.SignLabel(ik, label53)}}
	if _, _, err := s.applyDeviceList(omemoTestBare, omemoV2, l, 0); err != nil {
		t.Fatal(err)
	}
	mustDevices(t, s, omemoTestBare, []omemoDevice{{ID: 7, IK: curve, Versions: []omemoEntry{{V: omemoV2, Active: true}}}})
	got := logs.String()
	if !strings.Contains(got, "reason=length") {
		t.Errorf("log = %q, want reason=length", got)
	}
	if strings.Contains(got, label53) {
		t.Error("log has the label text")
	}
}

func TestOMEMOStore_Label03Ignored(t *testing.T) {
	t.Parallel()
	s, _ := testOMEMOStore(t, NewMemStore(), 1)
	ik, err := omemo.NewIdentityKey()
	if err != nil {
		t.Fatal(err)
	}
	curve, err := omemo.CurveIdentity(ik.Public())
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.setIK(omemoTestBare, 7, curve); err != nil {
		t.Fatal(err)
	}
	label := "phone"
	sig := omemo.SignLabel(ik, label)
	if _, _, err := s.applyDeviceList(omemoTestBare, omemoV2, []omemo.ListedDevice{{ID: 7, Label: label, LabelSig: sig}}, 0); err != nil {
		t.Fatal(err)
	}
	sigBytes := omemo.LabelSig(sig)
	mustDevices(t, s, omemoTestBare, []omemoDevice{{ID: 7, IK: curve, Label: label, LabelSig: sigBytes, Versions: []omemoEntry{{V: omemoV2, Active: true}}}})

	if _, _, err := s.applyDeviceList(omemoTestBare, omemoAxolotl, listed(7), 0); err != nil {
		t.Fatal(err)
	}
	mustDevices(t, s, omemoTestBare, []omemoDevice{{ID: 7, IK: curve, Label: label, LabelSig: sigBytes, Versions: []omemoEntry{
		{V: omemoAxolotl, Active: true},
		{V: omemoV2, Active: true},
	}}})

	if _, _, err := s.applyDeviceList(omemoTestBare, omemoV2, nil, 0); err != nil {
		t.Fatal(err)
	}
	mustDevices(t, s, omemoTestBare, []omemoDevice{{ID: 7, IK: curve, Label: label, LabelSig: sigBytes, Versions: []omemoEntry{
		{V: omemoAxolotl, Active: true},
		{V: omemoV2},
	}}})
}
