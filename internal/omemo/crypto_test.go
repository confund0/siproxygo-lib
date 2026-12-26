// SPDX-License-Identifier: AGPL-3.0-only

package omemo

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"errors"
	"testing"
)

func TestXEP0384_4_3_KDFVector(t *testing.T) {
	v := loadVectors(t).KDF
	rk, ck, err := kdfRK(v.RK, v.DHOut, "OMEMO Root Chain")
	if err != nil || !bytes.Equal(rk, v.NewRK) || !bytes.Equal(ck, v.NewCK) {
		t.Errorf("kdfRK differs from python (err %v)", err)
	}
	mk, next := kdfCK(v.CK)
	if !bytes.Equal(mk, v.MK) || !bytes.Equal(next, v.NextCK) {
		t.Errorf("kdfCK differs from python")
	}
}

func TestXEP0384_4_3_AEADVector(t *testing.T) {
	for i, v := range loadVectors(t).AEAD {
		h := header{N: v.N, PN: v.PN, DHPub: v.DHPub}
		got, err := aeadEncrypt(v.MK, v.AD, v.Plaintext, h)
		if err != nil || !bytes.Equal(got, v.AuthMessage) {
			t.Errorf("%d: aeadEncrypt differs from python AEADImpl.encrypt (err %v)", i, err)
		}
		pt, err := aeadDecrypt(v.MK, v.AD, v.AuthMessage, h)
		if err != nil || !bytes.Equal(pt, v.Plaintext) {
			t.Errorf("%d: aeadDecrypt(python) = %v", i, err)
		}
	}

	v := loadVectors(t).AEAD[1]
	h := header{N: v.N, PN: v.PN, DHPub: v.DHPub}
	flip := func(b []byte, i int) []byte {
		b = bytes.Clone(b)
		b[i] ^= 1
		return b
	}

	for name, tc := range map[string]struct{ ad, msg []byte }{
		"mac":     {v.AD, flip(v.AuthMessage, 2)},
		"message": {v.AD, flip(v.AuthMessage, 30)},
		"ad":      {flip(v.AD, 63), v.AuthMessage},
	} {
		if _, err := aeadDecrypt(v.MK, tc.ad, tc.msg, h); !errors.Is(err, ErrAuth) {
			t.Errorf("flipped %s: err = %v, want ErrAuth", name, err)
		}
	}
	for name, bad := range map[string]header{
		"n":      {N: v.N + 1, PN: v.PN, DHPub: v.DHPub},
		"pn":     {N: v.N, PN: v.PN + 1, DHPub: v.DHPub},
		"dh_pub": {N: v.N, PN: v.PN, DHPub: flip(v.DHPub, 0)},
	} {
		if _, err := aeadDecrypt(v.MK, v.AD, v.AuthMessage, bad); !errors.Is(err, ErrAuth) {
			t.Errorf("header %s mismatch: err = %v, want ErrAuth", name, err)
		}
	}
	if _, err := aeadDecrypt(v.MK, v.AD, v.AuthMessage[:5], h); !errors.Is(err, ErrMalformed) {
		t.Errorf("truncated: err = %v, want ErrMalformed", err)
	}
}

func TestXEP0384_4_4_PayloadVector(t *testing.T) {
	v := loadVectors(t).Payload
	pt, err := DecryptPayload(v.Ciphertext, v.KeyMaterial)
	if err != nil || !bytes.Equal(pt, v.Plaintext) {
		t.Errorf("DecryptPayload(python) = %q, %v", pt, err)
	}
	if !bytes.Equal(EmptyKeyMaterial(), v.EmptyKeyMaterial) {
		t.Errorf("EmptyKeyMaterial = %x, python %x", EmptyKeyMaterial(), v.EmptyKeyMaterial)
	}

	ct, km, err := EncryptPayload(v.Plaintext)
	if err != nil || len(km) != 48 {
		t.Fatalf("EncryptPayload: %d bytes key material, %v", len(km), err)
	}
	if pt, err := DecryptPayload(ct, km); err != nil || !bytes.Equal(pt, v.Plaintext) {
		t.Errorf("round trip = %q, %v", pt, err)
	}

	km = bytes.Clone(v.KeyMaterial)
	km[40] ^= 1
	if _, err := DecryptPayload(v.Ciphertext, km); !errors.Is(err, ErrAuth) {
		t.Errorf("flipped tag: err = %v, want ErrAuth", err)
	}
	if _, err := DecryptPayload(v.Ciphertext, v.KeyMaterial[:32]); !errors.Is(err, ErrBadKey) {
		t.Errorf("32-byte key material: err = %v, want ErrBadKey", err)
	}

	key := v.KeyMaterial[:32]
	enc, auth, iv, err := splitKeys(key, "OMEMO Payload")
	if err != nil {
		t.Fatal(err)
	}
	block, err := aes.NewCipher(enc)
	if err != nil {
		t.Fatal(err)
	}
	bad := make([]byte, aes.BlockSize)
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(bad, bad)
	if _, err := DecryptPayload(bad, append(bytes.Clone(key), tag(auth, bad)...)); !errors.Is(err, ErrMalformed) {
		t.Errorf("bad padding: err = %v, want ErrMalformed", err)
	}
	if _, err := DecryptPayload(bad[:15], append(bytes.Clone(key), tag(auth, bad[:15])...)); !errors.Is(err, ErrMalformed) {
		t.Errorf("partial block: err = %v, want ErrMalformed", err)
	}
}

func TestPKCS7(t *testing.T) {
	for n := range 33 {
		b := bytes.Repeat([]byte{0xaa}, n)
		p := pkcs7Pad(b)
		if len(p)%16 != 0 || len(p) <= n {
			t.Fatalf("pad(%d) = %d bytes", n, len(p))
		}
		if got, err := pkcs7Unpad(p); err != nil || !bytes.Equal(got, b) {
			t.Errorf("unpad(pad(%d)) = %d bytes, %v", n, len(got), err)
		}
	}
	for name, b := range map[string][]byte{
		"empty":    {},
		"zero":     append(make([]byte, 15), 0),
		"over 16":  append(make([]byte, 15), 17),
		"mixed":    append(make([]byte, 14), 1, 2),
		"not full": make([]byte, 15),
	} {
		if _, err := pkcs7Unpad(b); !errors.Is(err, ErrMalformed) {
			t.Errorf("%s: err = %v, want ErrMalformed", name, err)
		}
	}
}
