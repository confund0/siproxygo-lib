// SPDX-License-Identifier: AGPL-3.0-only

package bisat

import (
	"bytes"
	"iter"
	"maps"
	"slices"
	"sync"
)

func NewMemStore() Store {
	return &memStore{m: map[string]map[string][]byte{}}
}

type memStore struct {
	mu sync.RWMutex
	m  map[string]map[string][]byte
}

func (s *memStore) Get(ns, key []byte) ([]byte, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	v, ok := s.m[string(ns)][string(key)]
	if !ok {
		return nil, ErrNotFound
	}
	return bytes.Clone(v), nil
}

func (s *memStore) Batch(ops []Op) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, op := range ops {
		keys := s.m[string(op.NS)]
		if op.Delete {
			delete(keys, string(op.Key))
			continue
		}
		if keys == nil {
			keys = map[string][]byte{}
			s.m[string(op.NS)] = keys
		}
		keys[string(op.Key)] = bytes.Clone(op.Value)
	}
	return nil
}

func (s *memStore) Scan(ns, from, to []byte, reverse bool, limit int) iter.Seq2[KV, error] {
	return func(yield func(KV, error) bool) {
		s.mu.RLock()
		keys := s.m[string(ns)]
		var kvs []KV
		for _, k := range slices.Sorted(maps.Keys(keys)) {
			kb := []byte(k)
			if from != nil && bytes.Compare(kb, from) < 0 || to != nil && bytes.Compare(kb, to) >= 0 {
				continue
			}
			kvs = append(kvs, KV{Key: kb, Value: keys[k]})
		}
		if reverse {
			slices.Reverse(kvs)
		}
		if limit > 0 && len(kvs) > limit {
			kvs = kvs[:limit]
		}
		for i := range kvs {
			kvs[i].Value = bytes.Clone(kvs[i].Value)
		}
		s.mu.RUnlock()

		for _, kv := range kvs {
			if !yield(kv, nil) {
				return
			}
		}
	}
}
