// SPDX-License-Identifier: AGPL-3.0-only

package omemo

import (
	"bytes"
	"crypto/ecdh"
	"encoding/base64"
	"encoding/xml"
	"errors"
	"io"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"mellium.im/xmlstream"
)

func newAxolotlDevice(t *testing.T) *device {
	t.Helper()
	d := newDevice(t)
	spk, err := NewAxolotlSignedPreKey(d.ik, 1, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	d.spk = spk
	return d
}

func (d *device) axolotlBundle(t *testing.T) Bundle {
	t.Helper()
	b := d.bundle()
	ik, err := CurveIdentity(b.IK)
	if err != nil {
		t.Fatal(err)
	}
	b.IK = ik
	return b
}

func akm(i int) []byte { return km(i)[:32] }

func reload(t *testing.T, s *Session) *Session {
	t.Helper()
	u, err := UnmarshalAxolotlSession(marshalSession(t, s))
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func axolotlPair(t *testing.T, alice, bob *device) (as, bs *Session) {
	t.Helper()
	as, err := NewAxolotlSession(alice.ik, bob.axolotlBundle(t))
	if err != nil {
		t.Fatal(err)
	}
	bs, d, err := DecryptAxolotlKeyExchange(bob.ik, bob, nil, encrypt(t, as, akm(0), true))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(d.KeyMaterial, akm(0)) || !d.NewSession {
		t.Fatalf("first key exchange: new session %v, key material %x", d.NewSession, d.KeyMaterial)
	}
	return as, bs
}

func swapAD(ad []byte) []byte { return slices.Concat(ad[33:], ad[:33]) }

func axolotlXML(t *testing.T, e Encrypted) string {
	t.Helper()
	var buf bytes.Buffer
	enc := xml.NewEncoder(&buf)
	if _, err := xmlstream.Copy(enc, AxolotlElement(e)); err != nil {
		t.Fatal(err)
	}
	if err := enc.Flush(); err != nil {
		t.Fatal(err)
	}
	return buf.String()
}

func TestAxolotl_XEdDSAVectors(t *testing.T) {
	vs := loadAxolotlVectors(t).XEdDSA
	var bits []byte
	for i, v := range vs {
		ik, err := IdentityKeyFromSeed(v.Seed)
		if err != nil {
			t.Fatal(err)
		}
		bits = append(bits, ik.Public()[31]>>7)
		if curve, err := CurveIdentity(ik.Public()); err != nil || !bytes.Equal(curve, v.CurvePub) {
			t.Fatalf("%d: curve key differs (err %v)", i, err)
		}
		if got := xeddsaSign(ik, v.Msg); !bytes.Equal(got, v.Sig) {
			t.Errorf("%d: xeddsaSign differs from python", i)
		}
		for name, sig := range map[string][]byte{"ours": v.Sig, "libsignal": v.LibsignalSig, "xeddsa": v.XEdDSASig} {
			if !xeddsaVerify(v.CurvePub, v.Msg, sig) {
				t.Errorf("%d %s: python signature does not verify", i, name)
			}
			bad := bytes.Clone(sig)
			bad[63] ^= 0x80
			if xeddsaVerify(v.CurvePub, v.Msg, bad) {
				t.Errorf("%d %s: verifies with the sign bit flipped", i, name)
			}
			if xeddsaVerify(v.CurvePub, v.Msg[1:], sig) {
				t.Errorf("%d %s: verifies another message", i, name)
			}
		}
	}
	if !reflect.DeepEqual(bits, []byte{0, 1}) {
		t.Fatalf("sign bits of the vector keys = %v, want both", bits)
	}

	minusOne := append([]byte{0xec}, bytes.Repeat([]byte{0xff}, 30)...)
	minusOne = append(minusOne, 0x7f)
	if xeddsaVerify(minusOne, vs[0].Msg, vs[0].Sig) || xeddsaVerify(vs[0].CurvePub[:31], vs[0].Msg, vs[0].Sig) {
		t.Error("bad key verifies")
	}
}

func TestAxolotl_BundleVerify(t *testing.T) {
	good := newAxolotlDevice(t).axolotlBundle(t)
	if err := good.VerifyAxolotl(); err != nil {
		t.Fatal(err)
	}
	if err := good.Verify(); err == nil {
		t.Error("a 0.3 bundle passes the omemo:2 Verify")
	}
	v := loadAxolotlVectors(t).X3DH
	bob, err := IdentityKeyFromSeed(v.BobSeed)
	if err != nil {
		t.Fatal(err)
	}
	spk, err := ecdh.X25519().NewPrivateKey(v.BobSPK)
	if err != nil {
		t.Fatal(err)
	}
	ik, _ := CurveIdentity(bob.Public())
	py := Bundle{IK: ik, SPKID: 1, SPK: spk.PublicKey().Bytes(), SPKSig: v.BobSPKSig}
	if err := py.VerifyAxolotl(); err != nil {
		t.Errorf("python bundle: %v", err)
	}

	clone := func(f func(*Bundle)) Bundle {
		b := good
		b.IK, b.SPK, b.SPKSig = bytes.Clone(b.IK), bytes.Clone(b.SPK), bytes.Clone(b.SPKSig)
		b.PreKeys = slices.Clone(b.PreKeys)
		f(&b)
		return b
	}
	for name, tc := range map[string]struct {
		b    Bundle
		want error
	}{
		"bad sig":      {clone(func(b *Bundle) { b.SPKSig[0] ^= 1 }), ErrBadSignature},
		"other spk":    {clone(func(b *Bundle) { b.SPK[0] ^= 1 }), ErrBadSignature},
		"ik 33":        {clone(func(b *Bundle) { b.IK = append([]byte{5}, b.IK...) }), ErrBadKey},
		"spk 33":       {clone(func(b *Bundle) { b.SPK = append([]byte{5}, b.SPK...) }), ErrBadKey},
		"sig 63":       {clone(func(b *Bundle) { b.SPKSig = b.SPKSig[:63] }), ErrBadKey},
		"pre key 31":   {clone(func(b *Bundle) { b.PreKeys[0].Pub = b.PreKeys[0].Pub[:31] }), ErrBadKey},
		"spk id 0":     {clone(func(b *Bundle) { b.SPKID = 0 }), ErrBadKey},
		"spk id 2^31":  {clone(func(b *Bundle) { b.SPKID = 1 << 31 }), ErrBadKey},
		"pre key id 0": {clone(func(b *Bundle) { b.PreKeys[0].ID = 0 }), ErrBadKey},
		"pre key 2^31": {clone(func(b *Bundle) { b.PreKeys[0].ID = 1 << 31 }), ErrBadKey},
	} {
		if err := tc.b.VerifyAxolotl(); !errors.Is(err, tc.want) {
			t.Errorf("%s: err = %v, want %v", name, err, tc.want)
		}
	}
	if _, err := NewAxolotlSignedPreKey(newDevice(t).ik, 0, time.Time{}); !errors.Is(err, ErrBadKey) {
		t.Errorf("signed pre key id 0: err = %v", err)
	}
}

func TestAxolotl_KDFVectors(t *testing.T) {
	vs := loadAxolotlVectors(t)
	v := vs.X3DH
	alice, err := IdentityKeyFromSeed(v.AliceSeed)
	if err != nil {
		t.Fatal(err)
	}
	bob, err := IdentityKeyFromSeed(v.BobSeed)
	if err != nil {
		t.Fatal(err)
	}
	var keys [3]*ecdh.PrivateKey
	for i, b := range [][]byte{v.BobSPK, v.BobPK, v.AliceEK} {
		if keys[i], err = ecdh.X25519().NewPrivateKey(b); err != nil {
			t.Fatal(err)
		}
	}
	spk, pk, ek := keys[0], keys[1], keys[2]
	ik, _ := CurveIdentity(bob.Public())
	b := Bundle{IK: ik, SPKID: 1, SPK: spk.PublicKey().Bytes(), SPKSig: v.BobSPKSig,
		PreKeys: []BundlePreKey{{ID: 1, Pub: pk.PublicKey().Bytes()}}}
	sk, ad, h, err := x3dhAxolotlActiveKey(alice, b, b.PreKeys[0], ek)
	if err != nil || !bytes.Equal(sk, v.SK) || !bytes.Equal(ad, v.AD) {
		t.Fatalf("active X3DH differs from python (err %v)", err)
	}
	sk, ad, err = x3dhAxolotlPassive(bob, spk, pk, h)
	if err != nil || !bytes.Equal(sk, v.SK) || !bytes.Equal(ad, swapAD(v.AD)) {
		t.Fatalf("passive X3DH differs from python (err %v)", err)
	}

	k := vs.KDF
	rk, ck, err := kdfRK(k.RK, k.DHOut, "WhisperRatchet")
	if err != nil || !bytes.Equal(rk, k.NewRK) || !bytes.Equal(ck, k.NewCK) {
		t.Errorf("root chain differs from python (err %v)", err)
	}
	mk, next := kdfCK(k.CK)
	if !bytes.Equal(mk, k.MK) || !bytes.Equal(next, k.NextCK) {
		t.Error("message chain differs from python")
	}
	enc, auth, iv, err := splitKeys(k.MK, "WhisperMessageKeys")
	if err != nil || !bytes.Equal(slices.Concat(enc, auth, iv), k.MessageKeys) {
		t.Errorf("message keys differ from python (err %v)", err)
	}
}

func TestAxolotl_ProtoVectors(t *testing.T) {
	v := loadAxolotlVectors(t).Proto
	h := header{N: v.N, PN: v.PN, DHPub: v.DHPub}
	got, err := axolotlSeal(v.MK, v.AD, v.KeyMaterial, h)
	if err != nil || !bytes.Equal(got, v.Message) {
		t.Fatalf("WhisperMessage differs from python (err %v)", err)
	}
	if got, err := axolotlHeader(v.Message); err != nil || !reflect.DeepEqual(got, h) {
		t.Fatalf("header = %+v, %v", got, err)
	}

	if km, err := axolotlOpen(v.MK, swapAD(v.AD), v.Message, h); err != nil || !bytes.Equal(km, v.KeyMaterial) {
		t.Fatalf("open python message: %v", err)
	}
	if _, err := axolotlOpen(v.MK, v.AD, v.Message, h); !errors.Is(err, ErrAuth) {
		t.Errorf("open with the sender's key order: err = %v, want ErrAuth", err)
	}

	kh := kexHeader{PKID: v.PKID, SPKID: v.SPKID, IK: v.IK, EK: v.EK}
	kex, err := axolotlKex(kh, v.Message)
	if err != nil || !bytes.Equal(kex, v.KeyExchange) {
		t.Fatalf("PreKeyWhisperMessage differs from python (err %v)", err)
	}
	if gh, inner, err := parseAxolotlKex(v.KeyExchange); err != nil || !reflect.DeepEqual(gh, kh) || !bytes.Equal(inner, v.Message) {
		t.Fatalf("parse PreKeyWhisperMessage: %+v, %v", gh, err)
	}

	for _, ver := range []byte{0x32, 0x34, 0x23} {
		bad := bytes.Clone(v.Message)
		bad[0] = ver
		if _, err := axolotlHeader(bad); !errors.Is(err, ErrMalformed) {
			t.Errorf("message version %#x: err = %v", ver, err)
		}
		bad = bytes.Clone(v.KeyExchange)
		bad[0] = ver
		if _, _, err := parseAxolotlKex(bad); !errors.Is(err, ErrMalformed) {
			t.Errorf("key exchange version %#x: err = %v", ver, err)
		}
	}

	body := func(pkid bool) []byte {
		b := []byte{0x33}
		if pkid {
			b = appendUint32(b, 1, v.PKID)
		}
		b = appendBytes(b, 2, axolotlKey(v.EK))
		b = appendBytes(b, 3, axolotlKey(v.IK))
		b = appendBytes(b, 4, v.Message)
		b = appendUint32(b, 5, 4242)
		b = appendUint32(b, 9, 1)
		return appendUint32(b, 6, v.SPKID)
	}
	if gh, inner, err := parseAxolotlKex(body(true)); err != nil || !reflect.DeepEqual(gh, kh) || !bytes.Equal(inner, v.Message) {
		t.Errorf("key exchange with unknown fields: %v", err)
	}
	if _, _, err := parseAxolotlKex(body(false)); !errors.Is(err, ErrNoPreKey) {
		t.Errorf("no pk_id: err = %v, want ErrNoPreKey", err)
	}
	wm := whisperMessage{DHPub: axolotlKey(v.DHPub), N: 1, PN: 2, Ciphertext: []byte{3}}
	if got, err := unmarshalWhisperMessage(appendUint32(wm.marshal(), 9, 7)); err != nil || !reflect.DeepEqual(got, wm) {
		t.Errorf("WhisperMessage with an unknown field: %+v, %v", got, err)
	}
}

func TestAxolotl_TranscriptVectors(t *testing.T) {
	v := loadAxolotlVectors(t).Transcript
	bobIK, err := IdentityKeyFromSeed(v.BobSeed)
	if err != nil {
		t.Fatal(err)
	}
	var keys [3]*ecdh.PrivateKey
	for i, b := range [][]byte{v.BobSPK, v.BobPK, v.BobRatchet} {
		if keys[i], err = ecdh.X25519().NewPrivateKey(b); err != nil {
			t.Fatal(err)
		}
	}
	bob := &device{ik: bobIK, spk: SignedPreKey{ID: v.BobSPKID, Priv: keys[0]}, pks: []PreKey{{ID: v.BobPKID, Priv: keys[1]}}}
	gen := newRatchetKey
	t.Cleanup(func() { newRatchetKey = gen })
	newRatchetKey = func() (*ecdh.PrivateKey, error) { return keys[2], nil }

	s, d, err := DecryptAxolotlKeyExchange(bobIK, bob, nil, v.KeyExchange)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(d.KeyMaterial, v.KeyMaterial[0]) || !d.NewSession || d.UsedPreKey != v.BobPKID {
		t.Fatalf("key exchange: new session %v, pre key %d", d.NewSession, d.UsedPreKey)
	}
	if !bytes.Equal(s.PeerIdentity(), v.AliceIK) {
		t.Fatal("peer identity is not alice's Curve25519 key")
	}
	newRatchetKey = gen

	decrypt(t, s, v.Messages[2], v.KeyMaterial[3])
	decrypt(t, s, v.Messages[0], v.KeyMaterial[1])
	if d := decrypt(t, s, v.Messages[1], v.KeyMaterial[2]); len(d.KeyMaterial) != 16 {
		t.Fatalf("key transport: %d bytes", len(d.KeyMaterial))
	}
	if reply := encrypt(t, s, v.ReplyKeyMaterial, false); !bytes.Equal(reply, v.Reply) {
		t.Fatal("reply differs from python")
	}
}

func TestAxolotl_RoundTrip(t *testing.T) {
	alice, bob := newAxolotlDevice(t), newAxolotlDevice(t)
	as, err := NewAxolotlSession(alice.ik, bob.axolotlBundle(t))
	if err != nil {
		t.Fatal(err)
	}
	as = reload(t, as)
	bs, d, err := DecryptAxolotlKeyExchange(bob.ik, bob, nil, encrypt(t, as, akm(0), true))
	if err != nil || !d.NewSession || !bytes.Equal(d.KeyMaterial, akm(0)) {
		t.Fatalf("first key exchange: err = %v, new session %v", err, d.NewSession)
	}
	if ik, _ := CurveIdentity(alice.ik.Public()); !bytes.Equal(bs.PeerIdentity(), ik) {
		t.Fatal("peer identity is not alice's Curve25519 key")
	}
	as, bs = reload(t, as), reload(t, bs)

	a1 := encrypt(t, as, akm(1), true)
	as = reload(t, as)
	got, d, err := DecryptAxolotlKeyExchange(bob.ik, bob, bs, a1)
	if err != nil || d.NewSession || got != bs || !bytes.Equal(d.KeyMaterial, akm(1)) {
		t.Fatalf("second key exchange: err = %v, new session %v", err, d.NewSession)
	}
	bs = reload(t, bs)
	decrypt(t, as, encrypt(t, bs, akm(2), false), akm(2))
	as, bs = reload(t, as), reload(t, bs)
	if !as.Confirmed() {
		t.Fatal("alice not confirmed after bob's answer")
	}

	a3 := encrypt(t, as, akm(3), false)
	decrypt(t, bs, a3, akm(3))
	bs = reload(t, bs)
	if _, err := bs.Decrypt(a3); !errors.Is(err, ErrDuplicate) {
		t.Fatalf("duplicate: err = %v, want ErrDuplicate", err)
	}
	for i := 4; i < 8; i++ {
		decrypt(t, bs, encrypt(t, as, akm(i), false), akm(i))
		decrypt(t, as, encrypt(t, bs, akm(i+10), false), akm(i+10))
		as, bs = reload(t, as), reload(t, bs)
	}

	if err := new(Session).UnmarshalBinary(marshalSession(t, as)); !errors.Is(err, ErrMalformed) {
		t.Errorf("0.3 state read as omemo:2: err = %v", err)
	}
	o2, _ := confirmed(t)
	if _, err := UnmarshalAxolotlSession(marshalSession(t, o2)); !errors.Is(err, ErrMalformed) {
		t.Errorf("omemo:2 state read as 0.3: err = %v", err)
	}
	for _, bad := range [][]byte{nil, make([]byte, 15), make([]byte, 31), make([]byte, 33), make([]byte, 48)} {
		if _, _, err := as.Encrypt(bad); !errors.Is(err, ErrBadKey) {
			t.Errorf("key material of %d bytes: err = %v", len(bad), err)
		}
	}
}

func TestXEP0384v03_4_5_PayloadAES128GCM(t *testing.T) {
	pt := []byte("hello")
	p1, km1, err := EncryptAxolotlPayload(pt)
	if err != nil {
		t.Fatal(err)
	}
	p2, km2, err := EncryptAxolotlPayload(pt)
	if err != nil {
		t.Fatal(err)
	}
	if p1[0] != 12 || len(p1) != 1+12+len(pt) || len(km1) != 32 {
		t.Fatalf("payload %d bytes, iv %d, key material %d bytes", len(p1), p1[0], len(km1))
	}
	if bytes.Equal(p1[1:13], p2[1:13]) || bytes.Equal(km1[:16], km2[:16]) {
		t.Fatal("key or iv used twice")
	}
	if got, err := DecryptAxolotlPayload(p1, km1); err != nil || !bytes.Equal(got, pt) {
		t.Fatalf("round trip: %v", err)
	}
	for i, v := range loadAxolotlVectors(t).Payload {
		payload := slices.Concat([]byte{byte(len(v.IV))}, v.IV, v.Ciphertext)
		if got, err := DecryptAxolotlPayload(payload, v.KeyMaterial); err != nil || !bytes.Equal(got, v.Plaintext) {
			t.Errorf("%d: python payload with a %d-byte iv: %v", i, len(v.IV), err)
		}
	}
	for _, n := range []int{16, 31, 33, 48} {
		if _, err := DecryptAxolotlPayload(p1, make([]byte, n)); !errors.Is(err, ErrBadKey) {
			t.Errorf("key material of %d bytes: err = %v", n, err)
		}
	}
	for _, bad := range [][]byte{nil, {12}, slices.Concat([]byte{8}, p1[1:]), slices.Concat([]byte{20}, p1[1:])} {
		if _, err := DecryptAxolotlPayload(bad, km1); !errors.Is(err, ErrMalformed) {
			t.Errorf("payload %x: err = %v", bad, err)
		}
	}
}

func TestXEP0384v03_4_5_PreKeyAttribute(t *testing.T) {
	e := Encrypted{SID: 7, Keys: []Keys{{Key: []Key{{RID: 1, KEX: true, Data: []byte{1}}, {RID: 2, Data: []byte{2}}}}},
		Payload: slices.Concat([]byte{12}, make([]byte, 12+3))}
	s := axolotlXML(t, e)
	if strings.Count(s, "prekey=") != 1 || !strings.Contains(s, `prekey="true"`) || strings.Contains(s, "kex=") {
		t.Fatalf("prekey written wrong: %s", s)
	}
	for v, want := range map[string]bool{"true": true, "1": true, "false": false, "0": false} {
		raw := `<encrypted xmlns='eu.siacs.conversations.axolotl'><header sid='7'><key rid='1' prekey='` + v +
			`'>AQ==</key><iv>AAAAAAAAAAAAAAAA</iv></header></encrypted>`
		got, err := ParseAxolotlElement([]byte(raw))
		if err != nil {
			t.Fatalf("prekey=%q: %v", v, err)
		}
		if got.Keys[0].Key[0].KEX != want {
			t.Errorf("prekey=%q read as %v", v, !want)
		}
	}
}

func TestXEP0384v03_4_6_KeyTransportElement(t *testing.T) {
	e := Encrypted{SID: 7, Keys: []Keys{{Key: []Key{{RID: 1, KEX: true, Data: []byte{1, 2}}}}}}
	s := axolotlXML(t, e)
	if strings.Contains(s, "payload") {
		t.Fatalf("key transport has a payload: %s", s)
	}
	var raw struct {
		IV string `xml:"header>iv"`
	}
	if err := xml.Unmarshal([]byte(s), &raw); err != nil {
		t.Fatal(err)
	}
	iv, err := base64.StdEncoding.DecodeString(raw.IV)
	if err != nil || len(iv) != 12 {
		t.Fatalf("iv %q: %v", raw.IV, err)
	}
	got, err := ParseAxolotlElement([]byte(s))
	if err != nil {
		t.Fatal(err)
	}
	if got.Payload != nil || !reflect.DeepEqual(got, Encrypted{SID: 7, Keys: []Keys{{JID: "", Key: e.Keys[0].Key}}, IV: iv}) {
		t.Fatalf("parsed %+v", got)
	}

	as, bs := axolotlPair(t, newAxolotlDevice(t), newAxolotlDevice(t))
	key := bytes.Repeat([]byte{9}, 16)
	decrypt(t, as, encrypt(t, bs, key, false), key)
	if d := decrypt(t, bs, encrypt(t, as, key, false), key); !bytes.Equal(d.KeyMaterial, key) {
		t.Fatalf("0.3 key transport: key material %x", d.KeyMaterial)
	}
}

func TestXEP0384v03_4_6_KeyTransportIV(t *testing.T) {
	iv := bytes.Repeat([]byte{3}, 12)
	e := Encrypted{SID: 7, Keys: []Keys{{Key: []Key{{RID: 1, Data: []byte{1, 2}}}}}, IV: iv}
	s := axolotlXML(t, e)
	if strings.Contains(s, "payload") {
		t.Fatalf("key transport has a payload: %s", s)
	}
	var raw struct {
		IV string `xml:"header>iv"`
	}
	if err := xml.Unmarshal([]byte(s), &raw); err != nil {
		t.Fatal(err)
	}
	if got, err := base64.StdEncoding.DecodeString(raw.IV); err != nil || !bytes.Equal(got, iv) {
		t.Fatalf("iv %q: %v, want %x", raw.IV, err, iv)
	}

	got, err := ParseAxolotlElement([]byte(s))
	if err != nil {
		t.Fatal(err)
	}
	if got.Payload != nil || !bytes.Equal(got.IV, iv) {
		t.Fatalf("parsed %+v, want IV %x", got, iv)
	}
}

func TestXEP0384v03_4_7_ReplaceSession(t *testing.T) {
	alice, bob := newAxolotlDevice(t), newAxolotlDevice(t)
	as, bs := axolotlPair(t, alice, bob)

	as2, err := NewAxolotlSession(alice.ik, bob.axolotlBundle(t))
	if err != nil {
		t.Fatal(err)
	}
	kex2 := encrypt(t, as2, akm(5), true)
	bad := bytes.Clone(kex2)
	bad[len(bad)-1] ^= 1
	got, _, err := DecryptAxolotlKeyExchange(bob.ik, bob, bs, bad)
	if err == nil || got != bs {
		t.Fatalf("failed key exchange: err = %v, old session kept %v", err, got == bs)
	}
	decrypt(t, as, encrypt(t, bs, akm(1), false), akm(1))

	got, d, err := DecryptAxolotlKeyExchange(bob.ik, bob, bs, kex2)
	if err != nil {
		t.Fatal(err)
	}
	if got == bs || !d.NewSession || !bytes.Equal(d.KeyMaterial, akm(5)) {
		t.Fatalf("new key exchange: replaced %v, new session %v", got != bs, d.NewSession)
	}
	decrypt(t, as2, encrypt(t, got, akm(6), false), akm(6))
	if _, err := as.Decrypt(encrypt(t, got, akm(7), false)); err == nil {
		t.Fatal("old alice session decrypts a message of the new session")
	}
}

func TestXEP0384v03_4_7_DiscardBadMessage(t *testing.T) {
	alice, bob := newAxolotlDevice(t), newAxolotlDevice(t)
	as, bs := axolotlPair(t, alice, bob)
	decrypt(t, as, encrypt(t, bs, akm(1), false), akm(1))

	mk, _ := kdfCK(as.sendCK)
	_, auth, _, err := splitKeys(mk, "WhisperMessageKeys")
	if err != nil {
		t.Fatal(err)
	}
	v32, err := axolotlSeal(mk, as.ad, akm(2), header{N: as.ns, PN: as.pn, DHPub: as.dhPriv.PublicKey().Bytes()})
	if err != nil {
		t.Fatal(err)
	}
	v32 = v32[:len(v32)-axolotlMACSize]
	v32[0] = 0x32
	v32 = append(v32, hmacSum(auth, as.ad, v32)[:axolotlMACSize]...)

	msg := encrypt(t, as, akm(2), false)
	if _, err := bs.Decrypt(v32); !errors.Is(err, ErrMalformed) {
		t.Errorf("version 0x32 with a valid mac: err = %v, want ErrMalformed", err)
	}
	mod := func(f func([]byte) []byte) []byte { return f(bytes.Clone(msg)) }
	for name, bad := range map[string][]byte{
		"bad mac":      mod(func(b []byte) []byte { b[len(b)-1] ^= 1; return b }),
		"version 0x32": mod(func(b []byte) []byte { b[0] = 0x32; return b }),
		"version 0x34": mod(func(b []byte) []byte { b[0] = 0x34; return b }),
		"ciphertext":   mod(func(b []byte) []byte { b[len(b)-10] ^= 1; return b }),
		"truncated":    msg[:len(msg)-1],
		"mac only":     msg[len(msg)-8:],
		"garbage":      []byte("garbage, not a SignalMessage"),
		"empty":        nil,
	} {
		before := marshalSession(t, bs)
		if _, err := bs.Decrypt(bad); err == nil {
			t.Errorf("%s: no error", name)
		}
		if !bytes.Equal(marshalSession(t, bs), before) {
			t.Fatalf("%s: session changed", name)
		}
		if got, _, err := DecryptAxolotlKeyExchange(bob.ik, bob, bs, bad); err == nil || got != bs {
			t.Errorf("%s as a key exchange: err = %v, old session kept %v", name, err, got == bs)
		}
	}
	decrypt(t, bs, msg, akm(2))
}

func TestXEP0384v03_4_7_PayloadAuthFails(t *testing.T) {
	payload, km, err := EncryptAxolotlPayload([]byte("hello"))
	if err != nil {
		t.Fatal(err)
	}
	for name, i := range map[string]int{"iv": 1, "ciphertext": len(payload) - 1} {
		bad := bytes.Clone(payload)
		bad[i] ^= 1
		if _, err := DecryptAxolotlPayload(bad, km); !errors.Is(err, ErrAuth) {
			t.Errorf("%s flipped: err = %v, want ErrAuth", name, err)
		}
	}
	for name, i := range map[string]int{"key": 0, "tag": 31} {
		bad := bytes.Clone(km)
		bad[i] ^= 1
		if _, err := DecryptAxolotlPayload(payload, bad); !errors.Is(err, ErrAuth) {
			t.Errorf("%s flipped: err = %v, want ErrAuth", name, err)
		}
	}
}

func TestAxolotl_Element(t *testing.T) {
	payload, _, err := EncryptAxolotlPayload([]byte("hello"))
	if err != nil {
		t.Fatal(err)
	}
	want := Encrypted{SID: 27183, Keys: []Keys{{Key: []Key{{RID: 31415, Data: []byte{1, 2, 3}}, {RID: 1<<31 - 1, KEX: true, Data: []byte{4}}}}}, Payload: payload}
	s := axolotlXML(t, want)
	if !strings.HasPrefix(s, `<encrypted xmlns="eu.siacs.conversations.axolotl"><header sid="27183"><key rid="31415">`) {
		t.Fatalf("element: %s", s)
	}
	got, err := ParseAxolotlElement([]byte(s))
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("round trip: %+v, %v", got, err)
	}
	if k, ok := got.KeyFor("romeo@montague.lit", 31415); !ok || !bytes.Equal(k.Data, []byte{1, 2, 3}) {
		t.Error("KeyFor finds no flat 0.3 key")
	}
	if _, ok := got.KeyFor("romeo@montague.lit", 1); ok {
		t.Error("KeyFor finds a key for another device")
	}
	if _, err := xmlstream.Copy(xml.NewEncoder(io.Discard), AxolotlElement(Encrypted{SID: 1, Payload: []byte{5, 1}})); !errors.Is(err, ErrMalformed) {
		t.Errorf("bad payload: err = %v, want ErrMalformed", err)
	}

	iv := `<iv>AAAAAAAAAAAAAAAA</iv>`
	for name, raw := range map[string]string{
		"no header":      `<encrypted xmlns='eu.siacs.conversations.axolotl'><payload>AQ==</payload></encrypted>`,
		"no sid":         `<encrypted xmlns='eu.siacs.conversations.axolotl'><header><key rid='1'>AQ==</key>` + iv + `</header></encrypted>`,
		"sid 0":          `<encrypted xmlns='eu.siacs.conversations.axolotl'><header sid='0'><key rid='1'>AQ==</key>` + iv + `</header></encrypted>`,
		"no rid":         `<encrypted xmlns='eu.siacs.conversations.axolotl'><header sid='1'><key>AQ==</key>` + iv + `</header></encrypted>`,
		"two iv":         `<encrypted xmlns='eu.siacs.conversations.axolotl'><header sid='1'><key rid='1'>AQ==</key>` + iv + iv + `</header></encrypted>`,
		"bad key base64": `<encrypted xmlns='eu.siacs.conversations.axolotl'><header sid='1'><key rid='1'>A!</key>` + iv + `</header></encrypted>`,
		"bad iv base64":  `<encrypted xmlns='eu.siacs.conversations.axolotl'><header sid='1'><key rid='1'>AQ==</key><iv>A!</iv></header><payload>AQ==</payload></encrypted>`,
		"bad payload":    `<encrypted xmlns='eu.siacs.conversations.axolotl'><header sid='1'><key rid='1'>AQ==</key>` + iv + `</header><payload>A!</payload></encrypted>`,
		"no iv, payload": `<encrypted xmlns='eu.siacs.conversations.axolotl'><header sid='1'><key rid='1'>AQ==</key></header><payload>AQ==</payload></encrypted>`,
		"iv 8, payload":  `<encrypted xmlns='eu.siacs.conversations.axolotl'><header sid='1'><key rid='1'>AQ==</key><iv>AAAAAAAAAAA=</iv></header><payload>AQ==</payload></encrypted>`,
		"omemo:2":        `<encrypted xmlns='urn:xmpp:omemo:2'><header sid='1'><key rid='1'>AQ==</key>` + iv + `</header></encrypted>`,
		"not xml":        `<encrypted`,
	} {
		if _, err := ParseAxolotlElement([]byte(raw)); !errors.Is(err, ErrMalformed) {
			t.Errorf("%s: err = %v, want ErrMalformed", name, err)
		}
	}
	noIV := `<encrypted xmlns='eu.siacs.conversations.axolotl'><header sid='1'><key rid='1'>AQ==</key></header></encrypted>`
	if got, err := ParseAxolotlElement([]byte(noIV)); err != nil || got.Payload != nil {
		t.Errorf("no iv, no payload: %+v, %v", got, err)
	}
}
