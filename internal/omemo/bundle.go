// SPDX-License-Identifier: AGPL-3.0-only

package omemo

import (
	"crypto/ed25519"
	"fmt"
)

type Bundle struct {
	IK      []byte
	SPKID   uint32
	SPK     []byte
	SPKSig  []byte
	PreKeys []BundlePreKey
}

type BundlePreKey struct {
	ID  uint32
	Pub []byte
}

func (b Bundle) Verify() error {
	if err := b.check(); err != nil {
		return err
	}
	if !ed25519.Verify(b.IK, b.SPK, b.SPKSig) {
		return ErrBadSignature
	}
	return nil
}

func (b Bundle) check() error {
	if len(b.IK) != ed25519.PublicKeySize || len(b.SPK) != 32 || len(b.SPKSig) != ed25519.SignatureSize {
		return fmt.Errorf("%w: bundle key size", ErrBadKey)
	}
	if !validID(b.SPKID) {
		return fmt.Errorf("%w: signed pre key id %d", ErrBadKey, b.SPKID)
	}
	for _, pk := range b.PreKeys {
		if len(pk.Pub) != 32 || !validID(pk.ID) {
			return fmt.Errorf("%w: pre key id %d", ErrBadKey, pk.ID)
		}
	}
	return nil
}
