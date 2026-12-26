// SPDX-License-Identifier: AGPL-3.0-only

package omemo

import (
	"bytes"
	"crypto/ecdh"
	"errors"
	"testing"
)

func x3dhFixture(t *testing.T) (alice, bob IdentityKey, b Bundle, ek, spk, pk *ecdh.PrivateKey) {
	t.Helper()
	v := loadVectors(t).X3DH
	var err error
	if alice, err = IdentityKeyFromSeed(v.AliceSeed); err != nil {
		t.Fatal(err)
	}
	if bob, err = IdentityKeyFromSeed(v.BobSeed); err != nil {
		t.Fatal(err)
	}
	priv := func(b []byte) *ecdh.PrivateKey {
		k, err := ecdh.X25519().NewPrivateKey(b)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	ek, spk, pk = priv(v.AliceEK), priv(v.BobSPK), priv(v.BobPK)
	b = Bundle{
		IK:      bob.Public(),
		SPKID:   1,
		SPK:     v.BobSPKPub,
		SPKSig:  v.BobSPKSig,
		PreKeys: []BundlePreKey{{ID: 7, Pub: v.BobPKPub}},
	}
	return alice, bob, b, ek, spk, pk
}

func TestXEP0384_4_2_X3DHVector(t *testing.T) {
	v := loadVectors(t).X3DH
	alice, bob, b, ek, spk, pk := x3dhFixture(t)
	if !bytes.Equal(spk.PublicKey().Bytes(), v.BobSPKPub) || !bytes.Equal(pk.PublicKey().Bytes(), v.BobPKPub) {
		t.Fatal("pre key public forms differ from python")
	}

	sk, ad, h, err := x3dhActiveKey(alice, b, b.PreKeys[0], ek)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(sk, v.SK) || !bytes.Equal(ad, v.AD) {
		t.Errorf("active: SK or AD differs from python")
	}
	if h.PKID != 7 || h.SPKID != 1 || !bytes.Equal(h.IK, v.HeaderIK) || !bytes.Equal(h.EK, v.HeaderEK) {
		t.Errorf("active: header = %+v, differs from python", h)
	}

	sk, ad, err = x3dhPassive(bob, spk, pk, h)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(sk, v.SK) || !bytes.Equal(ad, v.AD) {
		t.Errorf("passive: SK or AD differs from python")
	}

	sk, ad, h, err = x3dhActive(alice, b, b.PreKeys[0])
	if err != nil {
		t.Fatal(err)
	}
	sk2, ad2, err := x3dhPassive(bob, spk, pk, h)
	if err != nil || !bytes.Equal(sk, sk2) || !bytes.Equal(ad, ad2) {
		t.Errorf("fresh EK: sides do not agree (err %v)", err)
	}
}

func TestXEP0384_4_2_PreKeyRequired(t *testing.T) {
	alice, bob, b, _, spk, _ := x3dhFixture(t)
	pk := b.PreKeys[0]

	b.PreKeys = nil
	if _, _, _, err := x3dhActive(alice, b, pk); !errors.Is(err, ErrNoPreKey) {
		t.Errorf("x3dhActive without PreKeys = %v, want ErrNoPreKey", err)
	}
	b.PreKeys = []BundlePreKey{{ID: 8, Pub: pk.Pub}}
	if _, _, _, err := x3dhActive(alice, b, pk); !errors.Is(err, ErrNoPreKey) {
		t.Errorf("x3dhActive with a PreKey not in the bundle = %v, want ErrNoPreKey", err)
	}

	h := kexHeader{PKID: 7, SPKID: 1, IK: alice.Public(), EK: spk.PublicKey().Bytes()}
	if _, _, err := x3dhPassive(bob, spk, nil, h); !errors.Is(err, ErrNoPreKey) {
		t.Errorf("x3dhPassive without PreKey = %v, want ErrNoPreKey", err)
	}
}

func TestXEP0384_4_2_BundleVerify(t *testing.T) {
	_, _, good, _, _, _ := x3dhFixture(t)
	if err := good.Verify(); err != nil {
		t.Fatalf("Verify(python bundle) = %v", err)
	}
	flip := func(b []byte) []byte {
		b = bytes.Clone(b)
		b[0] ^= 1
		return b
	}
	for name, tc := range map[string]struct {
		edit func(*Bundle)
		want error
	}{
		"bad signature": {func(b *Bundle) { b.SPKSig = flip(b.SPKSig) }, ErrBadSignature},
		"other SPK":     {func(b *Bundle) { b.SPK = flip(b.SPK) }, ErrBadSignature},
		"short IK":      {func(b *Bundle) { b.IK = b.IK[:31] }, ErrBadKey},
		"short SPK":     {func(b *Bundle) { b.SPK = b.SPK[:31] }, ErrBadKey},
		"short sig":     {func(b *Bundle) { b.SPKSig = b.SPKSig[:63] }, ErrBadKey},
		"short PreKey":  {func(b *Bundle) { b.PreKeys = []BundlePreKey{{ID: 7, Pub: b.PreKeys[0].Pub[:31]}} }, ErrBadKey},
		"SPK id 0":      {func(b *Bundle) { b.SPKID = 0 }, ErrBadKey},
		"SPK id 2^31":   {func(b *Bundle) { b.SPKID = 1 << 31 }, ErrBadKey},
		"PreKey id 0":   {func(b *Bundle) { b.PreKeys = []BundlePreKey{{ID: 0, Pub: b.PreKeys[0].Pub}} }, ErrBadKey},
		"PreKey id max": {func(b *Bundle) { b.PreKeys = []BundlePreKey{{ID: 1<<32 - 1, Pub: b.PreKeys[0].Pub}} }, ErrBadKey},
	} {
		b := good
		tc.edit(&b)
		if err := b.Verify(); !errors.Is(err, tc.want) {
			t.Errorf("%s: Verify = %v, want %v", name, err, tc.want)
		}
		if _, _, _, err := x3dhActive(IdentityKey{}, b, good.PreKeys[0]); err == nil {
			t.Errorf("%s: x3dhActive accepted the bundle", name)
		}
	}
}
