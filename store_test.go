// SPDX-License-Identifier: AGPL-3.0-only

package bisat

import (
	"bytes"
	"errors"
	"fmt"
	"iter"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"testing"
)

func put(ns, key, value string) Op {
	return Op{NS: []byte(ns), Key: []byte(key), Value: []byte(value)}
}

func mustBatch(t *testing.T, s Store, ops ...Op) {
	t.Helper()
	if err := s.Batch(ops); err != nil {
		t.Fatal(err)
	}
}

func scanKeys(t *testing.T, s Store, ns string, from, to []byte, reverse bool, limit int) []string {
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

func TestMemStore_GetMissing(t *testing.T) {
	t.Parallel()
	s := NewMemStore()
	if _, err := s.Get([]byte("ns"), []byte("k")); !errors.Is(err, ErrNotFound) {
		t.Fatalf("err = %v, want ErrNotFound", err)
	}
	mustBatch(t, s, put("ns", "k", "v"))
	if _, err := s.Get([]byte("other"), []byte("k")); !errors.Is(err, ErrNotFound) {
		t.Fatalf("other ns: err = %v, want ErrNotFound", err)
	}
}

func TestMemStore_BatchPutDelete(t *testing.T) {
	t.Parallel()
	s := NewMemStore()
	mustBatch(t, s, put("ns", "a", "1"), put("ns", "b", "2"), put("ns", "a", "3"))
	if v, err := s.Get([]byte("ns"), []byte("a")); err != nil || string(v) != "3" {
		t.Fatalf("a = %q, %v; want 3", v, err)
	}
	mustBatch(t, s,
		Op{NS: []byte("ns"), Key: []byte("b"), Value: []byte("ignored"), Delete: true},
		Op{NS: []byte("ns"), Key: []byte("missing"), Delete: true},
	)
	if _, err := s.Get([]byte("ns"), []byte("b")); !errors.Is(err, ErrNotFound) {
		t.Fatalf("b after delete: err = %v, want ErrNotFound", err)
	}
	if v, err := s.Get([]byte("ns"), []byte("a")); err != nil || string(v) != "3" {
		t.Fatalf("a = %q, %v; want 3", v, err)
	}
}

func TestMemStore_CopiesInOut(t *testing.T) {
	t.Parallel()
	s := NewMemStore()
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

func TestMemStore_ScanRange(t *testing.T) {
	t.Parallel()
	s := NewMemStore()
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

func TestMemStore_ScanReverseLimit(t *testing.T) {
	t.Parallel()
	s := NewMemStore()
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
	} {
		got := scanKeys(t, s, "ns", tc.from, tc.to, tc.reverse, tc.limit)
		if !slices.Equal(got, tc.want) {
			t.Errorf("Scan [%q, %q) reverse=%v limit=%d = %q, want %q", tc.from, tc.to, tc.reverse, tc.limit, got, tc.want)
		}
	}
}

func TestMemStore_ScanBreakAndBatch(t *testing.T) {
	t.Parallel()
	s := NewMemStore()
	mustBatch(t, s, put("ns", "a", ""), put("ns", "b", ""), put("ns", "c", ""))
	n := 0
	for kv, err := range s.Scan([]byte("ns"), nil, nil, false, 0) {
		if err != nil {
			t.Fatal(err)
		}

		mustBatch(t, s, Op{NS: []byte("ns"), Key: kv.Key, Delete: true})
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

func TestMemStore_Concurrent(t *testing.T) {
	t.Parallel()
	s := NewMemStore()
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

func testSealerKey(t *testing.T, s Store, key byte) sealer {
	t.Helper()
	sl, err := newSealer(s, bytes.Repeat([]byte{key}, 32))
	if err != nil {
		t.Fatal(err)
	}
	return sl
}

func TestStore_SealRoundTrip(t *testing.T) {
	t.Parallel()
	s := NewMemStore()
	sl := testSealerKey(t, s, 7)
	plain := []byte("plain text value")
	if err := sl.batch([]Op{{NS: []byte("ns"), Key: []byte("k"), Value: plain}}); err != nil {
		t.Fatal(err)
	}
	if string(plain) != "plain text value" {
		t.Fatalf("batch changed the caller's value: %q", plain)
	}
	raw1, err := s.Get([]byte("ns"), []byte("k"))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw1, plain) || len(raw1) != len(plain)+28 {
		t.Fatalf("backend value %x is not sealed", raw1)
	}
	got, err := sl.get([]byte("ns"), []byte("k"))
	if err != nil || !bytes.Equal(got, plain) {
		t.Fatalf("get = %q, %v; want %q", got, err, plain)
	}
	if err := sl.batch([]Op{{NS: []byte("ns"), Key: []byte("k"), Value: plain}}); err != nil {
		t.Fatal(err)
	}
	raw2, _ := s.Get([]byte("ns"), []byte("k"))
	if bytes.Equal(raw1, raw2) {
		t.Fatal("two puts of the same value gave the same bytes")
	}
	if _, err := sl.get([]byte("ns"), []byte("missing")); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing: err = %v, want ErrNotFound", err)
	}
}

type reuseStore struct{ Store }

func (s reuseStore) Scan(ns, from, to []byte, reverse bool, limit int) iter.Seq2[KV, error] {
	return func(yield func(KV, error) bool) {
		var buf []byte
		for kv, err := range s.Store.Scan(ns, from, to, reverse, limit) {
			buf = append(buf[:0], kv.Key...)
			kv.Key = buf
			if !yield(kv, err) {
				return
			}
		}
	}
}

func TestStore_ScanKeysKept(t *testing.T) {
	t.Parallel()
	sl := testSealerKey(t, reuseStore{NewMemStore()}, 7)
	if err := sl.batch([]Op{put("ns", "a", "1"), put("ns", "b", "2")}); err != nil {
		t.Fatal(err)
	}
	var kvs []KV
	for kv, err := range sl.scan([]byte("ns")) {
		if err != nil {
			t.Fatal(err)
		}
		kvs = append(kvs, kv)
	}
	if len(kvs) != 2 || string(kvs[0].Key) != "a" || string(kvs[1].Key) != "b" || string(kvs[0].Value) != "1" {
		t.Fatalf("scan gave %q, want a=1, b=2 after the scan", kvs)
	}
}

func TestStore_MovedValueFails(t *testing.T) {
	t.Parallel()
	s := NewMemStore()
	sl := testSealerKey(t, s, 7)
	if err := sl.batch([]Op{{NS: []byte("ab"), Key: []byte("c"), Value: []byte("v")}}); err != nil {
		t.Fatal(err)
	}
	raw, err := s.Get([]byte("ab"), []byte("c"))
	if err != nil {
		t.Fatal(err)
	}

	mustBatch(t, s,
		Op{NS: []byte("ab"), Key: []byte("d"), Value: raw},
		Op{NS: []byte("xx"), Key: []byte("c"), Value: raw},
		Op{NS: []byte("a"), Key: []byte("bc"), Value: raw},
	)
	for _, at := range [][2]string{{"ab", "d"}, {"xx", "c"}, {"a", "bc"}} {
		if _, err := sl.get([]byte(at[0]), []byte(at[1])); !errors.Is(err, ErrStoreKey) {
			t.Errorf("value moved to %s/%s: err = %v, want ErrStoreKey", at[0], at[1], err)
		}
	}
}

func storeConfig(s Store, key byte) Config {
	cfg := testConfig()
	cfg.Store = s
	cfg.StoreKey = bytes.Repeat([]byte{key}, 32)
	return cfg
}

func TestNew_StoreKeyRequired(t *testing.T) {
	t.Parallel()
	for name, cfg := range map[string]Config{
		"store, nil key":    {Store: NewMemStore()},
		"store, short key":  {Store: NewMemStore(), StoreKey: make([]byte, 16)},
		"no store, 16 byte": {StoreKey: make([]byte, 16)},
		"no store, 33 byte": {StoreKey: make([]byte, 33)},
	} {
		cfg.JID, cfg.Password = testConfig().JID, testConfig().Password
		if _, err := New(cfg); err == nil {
			t.Errorf("%s: New gave no error", name)
		}
	}
	if _, err := New(testConfig()); err != nil {
		t.Errorf("no store, nil key: %v", err)
	}
	if _, err := New(storeConfig(NewMemStore(), 1)); err != nil {
		t.Errorf("store, 32-byte key: %v", err)
	}
}

func TestNew_StoreVersionWritten(t *testing.T) {
	t.Parallel()
	var buf bytes.Buffer
	s := NewMemStore()
	cfg := storeConfig(s, 1)
	cfg.Logger = slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	if _, err := New(cfg); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), "event=store_init version=1") {
		t.Errorf("log has no store_init line:\n%s", buf.String())
	}
	raw, err := s.Get([]byte("meta"), []byte("version"))
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) != 1+28 {
		t.Fatalf("version record is %d bytes, want a sealed byte", len(raw))
	}
	v, err := testSealerKey(t, s, 1).get([]byte("meta"), []byte("version"))
	if err != nil || !bytes.Equal(v, []byte{storeVersion}) {
		t.Fatalf("version = %v, %v; want [1]", v, err)
	}

	buf.Reset()
	if _, err := New(cfg); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(buf.String(), "store_init") {
		t.Error("second New wrote the version again")
	}
	if raw2, _ := s.Get([]byte("meta"), []byte("version")); !bytes.Equal(raw, raw2) {
		t.Error("second New changed the version record")
	}
}

func TestNew_StoreWrongKey(t *testing.T) {
	t.Parallel()
	s := NewMemStore()
	if _, err := New(storeConfig(s, 1)); err != nil {
		t.Fatal(err)
	}
	if _, err := New(storeConfig(s, 2)); !errors.Is(err, ErrStoreKey) {
		t.Fatalf("err = %v, want ErrStoreKey", err)
	}
}

func TestNew_StoreVersionUnknown(t *testing.T) {
	t.Parallel()
	s := NewMemStore()
	if err := testSealerKey(t, s, 1).batch([]Op{{NS: []byte("meta"), Key: []byte("version"), Value: []byte{2}}}); err != nil {
		t.Fatal(err)
	}
	if _, err := New(storeConfig(s, 1)); !errors.Is(err, ErrStoreVersion) {
		t.Fatalf("err = %v, want ErrStoreVersion", err)
	}
}
