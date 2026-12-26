// SPDX-License-Identifier: AGPL-3.0-only

package boltstore_test

import (
	"bytes"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/confund0/siproxygo-lib"
	"github.com/confund0/siproxygo-lib/boltstore"
)

func openStore(t *testing.T) *boltstore.Store {
	t.Helper()
	s, err := boltstore.Open(filepath.Join(t.TempDir(), "store.bolt"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func put(ns, key, value string) bisat.Op {
	return bisat.Op{NS: []byte(ns), Key: []byte(key), Value: []byte(value)}
}

func mustBatch(t *testing.T, s bisat.Store, ops ...bisat.Op) {
	t.Helper()
	if err := s.Batch(ops); err != nil {
		t.Fatal(err)
	}
}

func scanKeys(t *testing.T, s bisat.Store, ns string, from, to []byte, reverse bool, limit int) []string {
	t.Helper()
	var got []string
	for kv, err := range s.Scan([]byte(ns), from, to, reverse, limit) {
		if err != nil {
			t.Fatal(err)
		}
		got = append(got, string(kv.Key))
	}
	return got
}

func TestStore_GetMissing(t *testing.T) {
	s := openStore(t)
	if _, err := s.Get([]byte("ns"), []byte("k")); !errors.Is(err, bisat.ErrNotFound) {
		t.Fatalf("err = %v, want ErrNotFound", err)
	}
	mustBatch(t, s, put("ns", "k", "v"))
	if _, err := s.Get([]byte("other"), []byte("k")); !errors.Is(err, bisat.ErrNotFound) {
		t.Fatalf("other ns: err = %v, want ErrNotFound", err)
	}
}

func TestStore_BatchPutDelete(t *testing.T) {
	s := openStore(t)
	mustBatch(t, s, put("ns", "a", "1"), put("ns", "b", "2"), put("ns", "a", "3"))
	if v, err := s.Get([]byte("ns"), []byte("a")); err != nil || string(v) != "3" {
		t.Fatalf("a = %q, %v; want 3", v, err)
	}
	mustBatch(t, s,
		bisat.Op{NS: []byte("ns"), Key: []byte("b"), Value: []byte("ignored"), Delete: true},
		bisat.Op{NS: []byte("ns"), Key: []byte("missing"), Delete: true},
	)
	if _, err := s.Get([]byte("ns"), []byte("b")); !errors.Is(err, bisat.ErrNotFound) {
		t.Fatalf("b after delete: err = %v, want ErrNotFound", err)
	}
	if v, err := s.Get([]byte("ns"), []byte("a")); err != nil || string(v) != "3" {
		t.Fatalf("a = %q, %v; want 3", v, err)
	}
}

func TestStore_CopiesInOut(t *testing.T) {
	s := openStore(t)
	op := put("ns", "k", "value")
	mustBatch(t, s, op)
	op.Value[0] = 'X'
	op.Key[0] = 'X'
	v, err := s.Get([]byte("ns"), []byte("k"))
	if err != nil || string(v) != "value" {
		t.Fatalf("Get = %q, %v; want value", v, err)
	}
	v[0] = 'Y'
	if v, _ := s.Get([]byte("ns"), []byte("k")); string(v) != "value" {
		t.Fatalf("Get after change of result = %q", v)
	}
	for kv, err := range s.Scan([]byte("ns"), nil, nil, false, 0) {
		if err != nil {
			t.Fatal(err)
		}
		kv.Key[0], kv.Value[0] = 'Z', 'Z'
	}
	if v, err := s.Get([]byte("ns"), []byte("k")); err != nil || string(v) != "value" {
		t.Fatalf("Get after change of Scan result = %q, %v", v, err)
	}
}

func TestStore_ScanRange(t *testing.T) {
	s := openStore(t)
	mustBatch(t, s, put("ns", "c", ""), put("ns", "a", ""), put("ns", "b", ""), put("ns", "d", ""),
		put("other", "b2", ""), put("n", "sb", ""))
	for _, tc := range []struct {
		from, to []byte
		want     []string
	}{
		{nil, nil, []string{"a", "b", "c", "d"}},
		{[]byte("b"), []byte("d"), []string{"b", "c"}},
		{[]byte("b"), nil, []string{"b", "c", "d"}},
		{nil, []byte("c"), []string{"a", "b"}},
		{[]byte("bb"), []byte("c"), nil},
		{[]byte("c"), []byte("c"), nil},
	} {
		if got := scanKeys(t, s, "ns", tc.from, tc.to, false, 0); !slices.Equal(got, tc.want) {
			t.Errorf("Scan [%q, %q) = %q, want %q", tc.from, tc.to, got, tc.want)
		}
	}
	if got := scanKeys(t, s, "missing", nil, nil, false, 0); got != nil {
		t.Errorf("Scan of missing ns = %q", got)
	}
}

func TestStore_ScanReverseLimit(t *testing.T) {
	s := openStore(t)
	mustBatch(t, s, put("ns", "a", ""), put("ns", "b", ""), put("ns", "c", ""), put("ns", "d", ""))
	for _, tc := range []struct {
		from, to []byte
		reverse  bool
		limit    int
		want     []string
	}{
		{nil, nil, true, 0, []string{"d", "c", "b", "a"}},
		{[]byte("b"), []byte("d"), true, 0, []string{"c", "b"}},
		{nil, nil, true, 2, []string{"d", "c"}},
		{nil, nil, false, 3, []string{"a", "b", "c"}},
		{[]byte("b"), nil, false, -1, []string{"b", "c", "d"}},
		{nil, []byte("d"), true, 1, []string{"c"}},

		{nil, []byte("c"), true, 1, []string{"b"}},
	} {
		got := scanKeys(t, s, "ns", tc.from, tc.to, tc.reverse, tc.limit)
		if !slices.Equal(got, tc.want) {
			t.Errorf("Scan [%q, %q) reverse=%v limit=%d = %q, want %q", tc.from, tc.to, tc.reverse, tc.limit, got, tc.want)
		}
	}
}

func TestStore_ScanBreakAndBatch(t *testing.T) {
	s := openStore(t)
	mustBatch(t, s, put("ns", "a", ""), put("ns", "b", ""), put("ns", "c", ""))
	n := 0
	for kv, err := range s.Scan([]byte("ns"), nil, nil, false, 0) {
		if err != nil {
			t.Fatal(err)
		}

		mustBatch(t, s, bisat.Op{NS: []byte("ns"), Key: kv.Key, Delete: true})
		n++
		if n == 2 {
			break
		}
	}
	if n != 2 {
		t.Fatalf("loop ran %d times, want 2", n)
	}
	if got := scanKeys(t, s, "ns", nil, nil, false, 0); !slices.Equal(got, []string{"c"}) {
		t.Fatalf("keys after loop = %q, want [c]", got)
	}
}

func TestStore_Concurrent(t *testing.T) {
	s := openStore(t)
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Go(func() {
			for j := range 50 {
				k := fmt.Sprintf("%d-%d", i, j)
				mustBatch(t, s, put("ns", k, k))
				if v, err := s.Get([]byte("ns"), []byte(k)); err != nil || string(v) != k {
					t.Errorf("Get %s = %q, %v", k, v, err)
				}
				for _, err := range s.Scan([]byte("ns"), nil, nil, j%2 == 0, 5) {
					if err != nil {
						t.Error(err)
					}
				}
			}
		})
	}
	wg.Wait()
	if got := len(scanKeys(t, s, "ns", nil, nil, false, 0)); got != 8*50 {
		t.Fatalf("%d keys, want %d", got, 8*50)
	}
}

func TestStore_Reopen(t *testing.T) {
	path := filepath.Join(t.TempDir(), "store.bolt")
	s, err := boltstore.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	mustBatch(t, s, put("ns", "k", "v"))
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}

	s2, err := boltstore.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Close()
	if v, err := s2.Get([]byte("ns"), []byte("k")); err != nil || string(v) != "v" {
		t.Fatalf("Get after reopen = %q, %v; want v", v, err)
	}
}

func TestStore_SecondOpenErrors(t *testing.T) {
	path := filepath.Join(t.TempDir(), "store.bolt")
	s, err := boltstore.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	start := time.Now()
	_, err = boltstore.Open(path)
	if err == nil {
		t.Fatal("second Open: got nil error, want a timeout error")
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Fatalf("second Open took %v, want well under 5s", d)
	}
}

func TestStore_New_DeviceIDStableAcrossReopen(t *testing.T) {
	path := filepath.Join(t.TempDir(), "store.bolt")
	key := bytes.Repeat([]byte{1}, 32)

	s, err := boltstore.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	c, err := bisat.New(bisat.Config{JID: "alice@localhost/r", Password: "x", Store: s, StoreKey: key})
	if err != nil {
		t.Fatal(err)
	}
	id, fp := c.OMEMODeviceID(), c.OwnFingerprint()
	c.Close()
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}

	s2, err := boltstore.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Close()
	c2, err := bisat.New(bisat.Config{JID: "alice@localhost/r", Password: "x", Store: s2, StoreKey: key})
	if err != nil {
		t.Fatal(err)
	}
	defer c2.Close()
	if got := c2.OMEMODeviceID(); got != id {
		t.Fatalf("device id after reopen = %d, want %d", got, id)
	}
	if got := c2.OwnFingerprint(); got != fp {
		t.Fatalf("fingerprint after reopen = %q, want %q", got, fp)
	}
}
