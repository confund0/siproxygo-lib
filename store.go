// SPDX-License-Identifier: AGPL-3.0-only

package bisat

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"iter"
	"log/slog"
)

type Store interface {
	Get(ns, key []byte) ([]byte, error)

	Batch(ops []Op) error

	Scan(ns, from, to []byte, reverse bool, limit int) iter.Seq2[KV, error]
}

type Op struct {
	NS, Key, Value []byte
	Delete         bool
}

type KV struct{ Key, Value []byte }

const storeVersion = 1

const (
	metaNS     = "meta"
	versionKey = "version"
	capsNS     = "capsjid"
	oldCapsNS  = "caps"
	rosterNS   = "roster"
	rosterKey  = "roster"
	mamNS      = "mam"
	cursorKey  = "cursor"
	sosNS      = "sos"
	sosAddrKey = "addresses"
)

type sealer struct {
	s     Store
	aead  cipher.AEAD
	names []byte
}

func newSealer(s Store, key []byte) (sealer, error) {
	names, err := hkdf.Key(sha256.New, key, nil, "bisat store names", 32)
	if err != nil {
		return sealer{}, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return sealer{}, err
	}
	aead, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		return sealer{}, err
	}
	return sealer{s: s, aead: aead, names: names}, nil
}

func (s sealer) jidKey(bare string) []byte {
	m := hmac.New(sha256.New, s.names)
	m.Write([]byte(bare))
	return m.Sum(nil)[:16]
}

func aad(ns, key []byte) []byte {
	b := binary.AppendUvarint(nil, uint64(len(ns)))
	b = append(b, ns...)
	return append(b, key...)
}

func (s sealer) get(ns, key []byte) ([]byte, error) {
	v, err := s.s.Get(ns, key)
	if err != nil {
		return nil, err
	}
	p, err := s.aead.Open(nil, nil, v, aad(ns, key))
	if err != nil {
		return nil, fmt.Errorf("bisat: store %s: %w", ns, ErrStoreKey)
	}
	return p, nil
}

func (s sealer) scan(ns []byte) iter.Seq2[KV, error] { return s.scanRange(ns, nil, nil) }

func (s sealer) scanRange(ns, from, to []byte) iter.Seq2[KV, error] {
	return func(yield func(KV, error) bool) {
		for kv, err := range s.s.Scan(ns, from, to, false, 0) {
			if err == nil {
				kv.Key = bytes.Clone(kv.Key)
				if kv.Value, err = s.aead.Open(nil, nil, kv.Value, aad(ns, kv.Key)); err != nil {
					kv, err = KV{}, fmt.Errorf("bisat: store %s: %w", ns, ErrStoreKey)
				}
			}
			if !yield(kv, err) || err != nil {
				return
			}
		}
	}
}

func (s sealer) batch(ops []Op) error {
	sealed := make([]Op, len(ops))
	for i, op := range ops {
		if !op.Delete {
			op.Value = s.aead.Seal(nil, nil, op.Value, aad(op.NS, op.Key))
		}
		sealed[i] = op
	}
	return s.s.Batch(sealed)
}

func (s sealer) init(log *slog.Logger) error {
	v, err := s.get([]byte(metaNS), []byte(versionKey))
	switch {
	case errors.Is(err, ErrNotFound):
		if err := s.batch([]Op{{NS: []byte(metaNS), Key: []byte(versionKey), Value: []byte{storeVersion}}}); err != nil {
			return fmt.Errorf("bisat: store: %w", err)
		}
		log.Debug("store format written", "event", "store_init", "version", storeVersion)
		return nil
	case errors.Is(err, ErrStoreKey):
		log.Debug("store key does not fit", "event", "store_bad", "err", err)
		return err
	case err != nil:
		log.Debug("store read failed", "event", "store_bad", "err", err)
		return fmt.Errorf("bisat: store: %w", err)
	case !bytes.Equal(v, []byte{storeVersion}):

		var b int
		if len(v) > 0 {
			b = int(v[0])
		}
		log.Debug("store format unknown", "event", "store_bad", "version", b)
		return fmt.Errorf("bisat: store version %d: %w", b, ErrStoreVersion)
	}
	return nil
}
