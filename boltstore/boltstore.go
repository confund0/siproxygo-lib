// SPDX-License-Identifier: AGPL-3.0-only

package boltstore

import (
	"bytes"
	"fmt"
	"iter"
	"time"

	"github.com/confund0/siproxygo-lib"
	"go.etcd.io/bbolt"
)

type Store struct {
	db *bbolt.DB
}

func Open(path string) (*Store, error) {
	db, err := bbolt.Open(path, 0600, &bbolt.Options{Timeout: time.Second})
	if err != nil {
		return nil, fmt.Errorf("boltstore: open %s: %w", path, err)
	}
	return &Store{db: db}, nil
}

func (s *Store) Close() error {
	return s.db.Close()
}

func (s *Store) Get(ns, key []byte) ([]byte, error) {
	var v []byte
	err := s.db.View(func(tx *bbolt.Tx) error {
		b := tx.Bucket(ns)
		if b == nil {
			return bisat.ErrNotFound
		}
		val := b.Get(key)
		if val == nil {
			return bisat.ErrNotFound
		}
		v = bytes.Clone(val)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return v, nil
}

func (s *Store) Batch(ops []bisat.Op) error {
	return s.db.Update(func(tx *bbolt.Tx) error {
		for _, op := range ops {
			if op.Delete {
				b := tx.Bucket(op.NS)
				if b == nil {
					continue
				}
				if err := b.Delete(op.Key); err != nil {
					return err
				}
				continue
			}
			b, err := tx.CreateBucketIfNotExists(op.NS)
			if err != nil {
				return err
			}
			if err := b.Put(op.Key, op.Value); err != nil {
				return err
			}
		}
		return nil
	})
}

func (s *Store) Scan(ns, from, to []byte, reverse bool, limit int) iter.Seq2[bisat.KV, error] {
	return func(yield func(bisat.KV, error) bool) {
		var kvs []bisat.KV
		err := s.db.View(func(tx *bbolt.Tx) error {
			b := tx.Bucket(ns)
			if b == nil {
				return nil
			}
			c := b.Cursor()
			if reverse {
				var k, v []byte
				if to == nil {
					k, v = c.Last()
				} else {
					k, v = c.Seek(to)
					if k == nil {
						k, v = c.Last()
					} else if bytes.Compare(k, to) >= 0 {
						k, v = c.Prev()
					}
				}
				for ; k != nil; k, v = c.Prev() {
					if from != nil && bytes.Compare(k, from) < 0 {
						break
					}
					kvs = append(kvs, bisat.KV{Key: bytes.Clone(k), Value: bytes.Clone(v)})
					if limit > 0 && len(kvs) == limit {
						break
					}
				}
				return nil
			}
			var k, v []byte
			if from == nil {
				k, v = c.First()
			} else {
				k, v = c.Seek(from)
			}
			for ; k != nil; k, v = c.Next() {
				if to != nil && bytes.Compare(k, to) >= 0 {
					break
				}
				kvs = append(kvs, bisat.KV{Key: bytes.Clone(k), Value: bytes.Clone(v)})
				if limit > 0 && len(kvs) == limit {
					break
				}
			}
			return nil
		})
		if err != nil {
			yield(bisat.KV{}, err)
			return
		}
		for _, kv := range kvs {
			if !yield(kv, nil) {
				return
			}
		}
	}
}
