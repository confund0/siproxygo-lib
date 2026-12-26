// SPDX-License-Identifier: AGPL-3.0-only

package omemo

import (
	"bytes"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"slices"
)

type kexHeader struct {
	PKID, SPKID uint32
	IK, EK      []byte
}

func x3dhActive(own IdentityKey, b Bundle, pk BundlePreKey) (sk, ad []byte, h kexHeader, err error) {
	ek, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, kexHeader{}, err
	}
	return x3dhActiveKey(own, b, pk, ek)
}

func x3dhActiveKey(own IdentityKey, b Bundle, pk BundlePreKey, ek *ecdh.PrivateKey) (sk, ad []byte, h kexHeader, err error) {
	if err := b.Verify(); err != nil {
		return nil, nil, kexHeader{}, err
	}
	ik, err := xPub(b.IK)
	if err != nil {
		return nil, nil, kexHeader{}, err
	}
	if sk, err = x3dhActiveSecret(own, b, pk, ek, ik, "OMEMO X3DH"); err != nil {
		return nil, nil, kexHeader{}, err
	}
	h = kexHeader{PKID: pk.ID, SPKID: b.SPKID, IK: own.Public(), EK: ek.PublicKey().Bytes()}
	return sk, append(own.Public(), b.IK...), h, nil
}

func x3dhActiveSecret(own IdentityKey, b Bundle, pk BundlePreKey, ek *ecdh.PrivateKey, ik *ecdh.PublicKey, info string) ([]byte, error) {

	if !slices.ContainsFunc(b.PreKeys, func(p BundlePreKey) bool { return p.ID == pk.ID && bytes.Equal(p.Pub, pk.Pub) }) {
		return nil, ErrNoPreKey
	}
	spk, err := ecdh.X25519().NewPublicKey(b.SPK)
	if err != nil {
		return nil, ErrBadKey
	}
	opk, err := ecdh.X25519().NewPublicKey(pk.Pub)
	if err != nil {
		return nil, ErrBadKey
	}
	return x3dhSecret([4]dhPair{{xPriv(own), spk}, {ek, ik}, {ek, spk}, {ek, opk}}, info)
}

func x3dhPassive(own IdentityKey, spk, pk *ecdh.PrivateKey, h kexHeader) (sk, ad []byte, err error) {
	ik, err := xPub(h.IK)
	if err != nil {
		return nil, nil, err
	}
	if sk, err = x3dhPassiveSecret(own, spk, pk, ik, h.EK, "OMEMO X3DH"); err != nil {
		return nil, nil, err
	}
	return sk, append(slices.Clone(h.IK), own.Public()...), nil
}

func x3dhPassiveSecret(own IdentityKey, spk, pk *ecdh.PrivateKey, ik *ecdh.PublicKey, ek []byte, info string) ([]byte, error) {
	if pk == nil {
		return nil, ErrNoPreKey
	}
	if spk == nil {
		return nil, ErrBadKey
	}
	epk, err := ecdh.X25519().NewPublicKey(ek)
	if err != nil {
		return nil, ErrBadKey
	}
	return x3dhSecret([4]dhPair{{spk, ik}, {xPriv(own), epk}, {spk, epk}, {pk, epk}}, info)
}

type dhPair struct {
	priv *ecdh.PrivateKey
	pub  *ecdh.PublicKey
}

func x3dhSecret(dh [4]dhPair, info string) ([]byte, error) {
	ikm := bytes.Repeat([]byte{0xff}, 32)
	for _, p := range dh {
		s, err := p.priv.ECDH(p.pub)
		if err != nil {
			return nil, ErrBadKey
		}
		ikm = append(ikm, s...)
	}
	return hkdf.Key(sha256.New, ikm, make([]byte, sha256.Size), info, 32)
}
