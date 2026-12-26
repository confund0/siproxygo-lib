// SPDX-License-Identifier: AGPL-3.0-only

package omemo

import (
	"bytes"
	"crypto/ecdh"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"time"
)

type device struct {
	ik  IdentityKey
	spk SignedPreKey
	pks []PreKey
}

func newDevice(t *testing.T) *device {
	t.Helper()
	ik, err := NewIdentityKey()
	if err != nil {
		t.Fatal(err)
	}
	spk, err := NewSignedPreKey(ik, 1, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	pks, err := NewPreKeys(1, 3)
	if err != nil {
		t.Fatal(err)
	}
	return &device{ik: ik, spk: spk, pks: pks}
}

func (d *device) bundle() Bundle {
	b := Bundle{IK: d.ik.Public(), SPKID: d.spk.ID, SPK: d.spk.Priv.PublicKey().Bytes(), SPKSig: d.spk.Sig}
	for _, pk := range d.pks {
		b.PreKeys = append(b.PreKeys, BundlePreKey{ID: pk.ID, Pub: pk.Priv.PublicKey().Bytes()})
	}
	return b
}

func (d *device) SignedPreKey(id uint32) (*ecdh.PrivateKey, error) {
	if id != d.spk.ID {
		return nil, ErrUnknownKey
	}
	return d.spk.Priv, nil
}

func (d *device) PreKey(id uint32) (*ecdh.PrivateKey, error) {
	for _, pk := range d.pks {
		if pk.ID == id {
			return pk.Priv, nil
		}
	}
	return nil, ErrUnknownKey
}

func km(i int) []byte {
	return bytes.Repeat([]byte{byte(i), byte(i >> 8), 0xaa}, 16)
}

func encrypt(t *testing.T, s *Session, keyMaterial []byte, wantKex bool) []byte {
	t.Helper()
	msg, kex, err := s.Encrypt(keyMaterial)
	if err != nil {
		t.Fatal(err)
	}
	if kex != wantKex {
		t.Fatalf("kex = %v, want %v", kex, wantKex)
	}
	return msg
}

func decrypt(t *testing.T, s *Session, msg, want []byte) Decrypted {
	t.Helper()
	d, err := s.Decrypt(msg)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(d.KeyMaterial, want) {
		t.Fatal("key material differs")
	}
	return d
}

func pair(t *testing.T, alice, bob *device) (as, bs *Session) {
	t.Helper()
	as, err := NewSession(alice.ik, bob.bundle())
	if err != nil {
		t.Fatal(err)
	}
	kex := encrypt(t, as, km(0), true)
	bs, d, err := DecryptKeyExchange(bob.ik, bob, nil, kex)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(d.KeyMaterial, km(0)) || !d.NewSession {
		t.Fatalf("first key exchange: new session %v", d.NewSession)
	}
	return as, bs
}

func marshalSession(t *testing.T, s *Session) []byte {
	t.Helper()
	b, err := s.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func sendMany(t *testing.T, s *Session, first, n int) [][]byte {
	t.Helper()
	var msgs [][]byte
	for i := range n {
		msgs = append(msgs, encrypt(t, s, km(first+i), false))
	}
	return msgs
}

func confirmed(t *testing.T) (as, bs *Session) {
	t.Helper()
	as, bs = pair(t, newDevice(t), newDevice(t))
	decrypt(t, as, encrypt(t, bs, km(1), false), km(1))
	return as, bs
}

func TestXEP0384_4_3_SkippedKeysCap(t *testing.T) {
	as, bs := confirmed(t)

	msgs := sendMany(t, as, 2, 1002)
	if _, err := bs.Decrypt(msgs[1001]); !errors.Is(err, ErrTooManySkipped) {
		t.Fatalf("1001 skipped: err = %v, want ErrTooManySkipped", err)
	}
	decrypt(t, bs, msgs[1000], km(1002))
	if len(bs.skipped) != 1000 {
		t.Fatalf("stored %d skipped keys, want 1000", len(bs.skipped))
	}
	decrypt(t, bs, msgs[0], km(2))
	decrypt(t, bs, msgs[999], km(1001))
}

func TestXEP0384_4_3_SkippedKeysFIFO(t *testing.T) {
	as, bs := confirmed(t)
	msgs := sendMany(t, as, 2, 1003)
	decrypt(t, bs, msgs[1000], km(1002))
	decrypt(t, bs, msgs[1002], km(1004))
	if len(bs.skipped) != 1000 {
		t.Fatalf("stored %d skipped keys, want 1000", len(bs.skipped))
	}
	if _, err := bs.Decrypt(msgs[0]); err == nil {
		t.Fatal("oldest skipped key still decrypts")
	}
	decrypt(t, bs, msgs[1001], km(1003))
	decrypt(t, bs, msgs[1], km(3))
}

func TestXEP0384_5_6_KexReplacesSession(t *testing.T) {
	alice, bob := newDevice(t), newDevice(t)
	as, bs := pair(t, alice, bob)

	as2, err := NewSession(alice.ik, bob.bundle())
	if err != nil {
		t.Fatal(err)
	}
	kex2 := encrypt(t, as2, km(5), true)
	bad := bytes.Clone(kex2)
	bad[len(bad)-1] ^= 1
	got, _, err := DecryptKeyExchange(bob.ik, bob, bs, bad)
	if err == nil || got != bs {
		t.Fatalf("failed key exchange: err = %v, old session kept %v", err, got == bs)
	}
	if _, _, err := DecryptKeyExchange(bob.ik, bob, bs, encrypt(t, as, km(1), true)); err != nil {
		t.Fatal(err)
	}

	got, d, err := DecryptKeyExchange(bob.ik, bob, bs, kex2)
	if err != nil {
		t.Fatal(err)
	}
	if got == bs || !d.NewSession || !bytes.Equal(d.KeyMaterial, km(5)) {
		t.Fatalf("new key exchange: replaced %v, new session %v", got != bs, d.NewSession)
	}
	decrypt(t, as2, encrypt(t, got, km(6), false), km(6))
	if _, err := as.Decrypt(encrypt(t, got, km(7), false)); err == nil {
		t.Fatal("old Alice session decrypts a message of the new session")
	}
}

func TestXEP0384_4_3_PythonTranscript(t *testing.T) {
	v := loadVectors(t).Transcript
	bobIK, err := IdentityKeyFromSeed(v.BobSeed)
	if err != nil {
		t.Fatal(err)
	}
	spk, err := ecdh.X25519().NewPrivateKey(v.BobSPK)
	if err != nil {
		t.Fatal(err)
	}
	pk, err := ecdh.X25519().NewPrivateKey(v.BobPK)
	if err != nil {
		t.Fatal(err)
	}
	keys := &device{ik: bobIK, spk: SignedPreKey{ID: v.BobSPKID, Priv: spk}, pks: []PreKey{{ID: v.BobPKID, Priv: pk}}}

	s, d, err := DecryptKeyExchange(bobIK, keys, nil, v.KeyExchange)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(d.KeyMaterial, v.KeyMaterial[0]) || !d.NewSession || d.UsedPreKey != v.BobPKID {
		t.Fatalf("key exchange: new session %v, pre key %d", d.NewSession, d.UsedPreKey)
	}
	if !bytes.Equal(s.PeerIdentity(), v.AliceIK) {
		t.Fatal("peer identity differs")
	}

	decrypt(t, s, v.Messages[2], v.KeyMaterial[3])
	decrypt(t, s, v.Messages[0], v.KeyMaterial[1])
	if d := decrypt(t, s, v.Messages[1], v.KeyMaterial[2]); !bytes.Equal(d.KeyMaterial, EmptyKeyMaterial()) {
		t.Fatal("empty message: key material is not EmptyKeyMaterial")
	}
}

func TestXEP0384_4_3_RoundTrip(t *testing.T) {
	bob := newDevice(t)
	as, bs := pair(t, newDevice(t), bob)
	a1 := encrypt(t, as, km(1), true)
	a2 := encrypt(t, as, EmptyKeyMaterial(), true)
	if _, d, err := DecryptKeyExchange(bob.ik, bob, bs, a1); err != nil || d.NewSession {
		t.Fatalf("a1: err = %v, new session %v", err, d.NewSession)
	}

	decrypt(t, as, encrypt(t, bs, km(2), false), km(2))
	decrypt(t, as, encrypt(t, bs, EmptyKeyMaterial(), false), EmptyKeyMaterial())
	a3 := encrypt(t, as, km(3), false)
	decrypt(t, bs, a3, km(3))
	if _, d, err := DecryptKeyExchange(bob.ik, bob, bs, a2); err != nil || !bytes.Equal(d.KeyMaterial, EmptyKeyMaterial()) {
		t.Fatalf("a2: err = %v, key material %x", err, d.KeyMaterial)
	}

	b3 := encrypt(t, bs, km(4), false)
	b4 := encrypt(t, bs, km(5), false)
	decrypt(t, as, b4, km(5))
	decrypt(t, as, b3, km(4))
	decrypt(t, bs, encrypt(t, as, km(6), false), km(6))
	decrypt(t, as, encrypt(t, bs, km(7), false), km(7))
}

func TestXEP0384_4_3_KexRepeatedUntilConfirmed(t *testing.T) {
	alice, bob := newDevice(t), newDevice(t)
	as, bs := pair(t, alice, bob)
	if as.Confirmed() || !bs.Confirmed() {
		t.Fatalf("confirmed: active %v, passive %v", as.Confirmed(), bs.Confirmed())
	}
	kex := encrypt(t, as, km(1), true)
	if _, _, err := DecryptKeyExchange(bob.ik, bob, bs, kex); err != nil {
		t.Fatal(err)
	}
	decrypt(t, as, encrypt(t, bs, km(2), false), km(2))
	if !as.Confirmed() {
		t.Fatal("not confirmed after the answer")
	}
	decrypt(t, bs, encrypt(t, as, km(3), false), km(3))
}

func TestXEP0384_4_3_SameEphemeralKeepsSession(t *testing.T) {
	alice, bob := newDevice(t), newDevice(t)
	as, bs := pair(t, alice, bob)
	got, d, err := DecryptKeyExchange(bob.ik, bob, bs, encrypt(t, as, km(1), true))
	if err != nil {
		t.Fatal(err)
	}
	if got != bs || d.NewSession || d.UsedPreKey != 0 || !bytes.Equal(d.KeyMaterial, km(1)) {
		t.Fatalf("same ek: kept %v, new session %v, pre key %d", got == bs, d.NewSession, d.UsedPreKey)
	}
}

func TestXEP0384_4_2_KexUnknownPreKey(t *testing.T) {
	alice, bob := newDevice(t), newDevice(t)
	as, err := NewSession(alice.ik, bob.bundle())
	if err != nil {
		t.Fatal(err)
	}
	kex := encrypt(t, as, km(0), true)

	noPK := *bob
	noPK.pks = nil
	if s, _, err := DecryptKeyExchange(bob.ik, &noPK, nil, kex); !errors.Is(err, ErrUnknownKey) || s != nil {
		t.Fatalf("unknown pre key: err = %v", err)
	}
	noSPK := *bob
	noSPK.spk.ID = 2
	if _, _, err := DecryptKeyExchange(bob.ik, &noSPK, nil, kex); !errors.Is(err, ErrUnknownKey) {
		t.Fatalf("unknown signed pre key: err = %v", err)
	}
}

func TestXEP0384_5_6_KexReportsUsedPreKey(t *testing.T) {
	alice, bob := newDevice(t), newDevice(t)
	as, err := NewSession(alice.ik, bob.bundle())
	if err != nil {
		t.Fatal(err)
	}
	kex := encrypt(t, as, km(0), true)
	kx, err := unmarshalKeyExchange(kex)
	if err != nil {
		t.Fatal(err)
	}
	_, d, err := DecryptKeyExchange(bob.ik, bob, nil, kex)
	if err != nil {
		t.Fatal(err)
	}
	if d.UsedPreKey == 0 || d.UsedPreKey != kx.PKID {
		t.Fatalf("used pre key %d, want %d", d.UsedPreKey, kx.PKID)
	}
}

func TestXEP0384_6_DuplicateMessage(t *testing.T) {
	as, bs := confirmed(t)
	msgs := sendMany(t, as, 2, 3)
	decrypt(t, bs, msgs[0], km(2))
	decrypt(t, bs, msgs[2], km(4))
	decrypt(t, bs, msgs[1], km(3))
	before := marshalSession(t, bs)
	for i, m := range msgs {
		if _, err := bs.Decrypt(m); !errors.Is(err, ErrDuplicate) {
			t.Fatalf("message %d again: err = %v, want ErrDuplicate", i, err)
		}
	}
	if !bytes.Equal(before, marshalSession(t, bs)) {
		t.Fatal("a duplicate changed the session")
	}
}

func TestXEP0384_6_HeartbeatFlag(t *testing.T) {
	bob := newDevice(t)
	as, bs := pair(t, newDevice(t), bob)
	for i := 1; i < 56; i++ {
		m := encrypt(t, as, km(i), true)
		_, d, err := DecryptKeyExchange(bob.ik, bob, bs, m)
		if err != nil {
			t.Fatal(err)
		}
		if want := i == 53; d.Heartbeat != want {
			t.Fatalf("message n=%d: heartbeat %v, want %v", i, d.Heartbeat, want)
		}
	}

	decrypt(t, as, encrypt(t, bs, km(1), false), km(1))
	if d := decrypt(t, bs, encrypt(t, as, km(2), false), km(2)); d.Heartbeat {
		t.Fatal("heartbeat on a new chain")
	}
}

func TestOMEMOSession_HeartbeatOnce(t *testing.T) {
	as, bs := confirmed(t)
	msgs := sendMany(t, as, 0, 62)
	if d := decrypt(t, bs, msgs[60], km(60)); !d.Heartbeat {
		t.Fatal("no heartbeat on the first message with n >= 53")
	}
	for _, i := range []int{53, 0, 61} {
		if d := decrypt(t, bs, msgs[i], km(i)); d.Heartbeat {
			t.Fatalf("message n=%d: second heartbeat on one chain", i)
		}
	}

	decrypt(t, as, encrypt(t, bs, km(1), false), km(1))
	msgs = sendMany(t, as, 0, 54)
	if d := decrypt(t, bs, msgs[52], km(52)); d.Heartbeat {
		t.Fatal("heartbeat at n=52")
	}
	if d := decrypt(t, bs, msgs[53], km(53)); !d.Heartbeat {
		t.Fatal("no heartbeat at n=53 of a new chain")
	}
}

func reload2(t *testing.T, s *Session) *Session {
	t.Helper()
	b := marshalSession(t, s)
	var u Session
	if err := u.UnmarshalBinary(b); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(b, marshalSession(t, &u)) {
		t.Fatal("marshal after unmarshal differs")
	}
	return &u
}

func TestOMEMOSession_DuplicateOldChain(t *testing.T) {
	wantErr := func(t *testing.T, s *Session, m []byte, want error) {
		t.Helper()
		before := marshalSession(t, s)
		if _, err := s.Decrypt(m); !errors.Is(err, want) {
			t.Fatalf("err = %v, want %v", err, want)
		}
		if !bytes.Equal(before, marshalSession(t, s)) {
			t.Fatal("the message changed the session")
		}
	}
	t.Run("chain 2 steps back", func(t *testing.T) {
		as, bs := confirmed(t)
		var first [][]byte
		for c := range 3 {
			msgs := sendMany(t, as, 10*c, 2)
			for i, m := range msgs {
				decrypt(t, bs, m, km(10*c+i))
			}
			if c == 0 {
				first = msgs
			}
			decrypt(t, as, encrypt(t, bs, km(100+c), false), km(100+c))
		}
		u := reload2(t, bs)
		for _, s := range []*Session{bs, u} {
			for _, m := range first {
				wantErr(t, s, m, ErrDuplicate)
			}
			decrypt(t, s, encrypt(t, as, km(50), false), km(50))
		}
	})
	t.Run("key evicted from an old chain", func(t *testing.T) {
		as, bs := confirmed(t)
		x := sendMany(t, as, 2, 2)
		decrypt(t, bs, x[1], km(3))
		decrypt(t, as, encrypt(t, bs, km(4), false), km(4))
		y := sendMany(t, as, 5, 1001)
		decrypt(t, bs, y[1000], km(1005))
		wantErr(t, reload2(t, bs), x[0], ErrTooManySkipped)
	})
	t.Run("keys dropped on a ratchet step", func(t *testing.T) {
		as, bs := confirmed(t)
		x := sendMany(t, as, 2, 1002)
		decrypt(t, bs, x[0], km(2))
		decrypt(t, as, encrypt(t, bs, km(3), false), km(3))
		decrypt(t, bs, encrypt(t, as, km(4), false), km(4))
		wantErr(t, reload2(t, bs), x[5], ErrTooManySkipped)
	})
	t.Run("key evicted from the current chain", func(t *testing.T) {
		as, bs := confirmed(t)
		x := sendMany(t, as, 2, 2001)
		decrypt(t, bs, x[1000], km(1002))
		decrypt(t, bs, x[2000], km(2002))
		u := reload2(t, bs)
		wantErr(t, u, x[0], ErrTooManySkipped)
		decrypt(t, u, x[999], km(1001))
	})
}

func TestXEP0384_8_FailedDecryptKeepsState(t *testing.T) {
	alice, bob := newDevice(t), newDevice(t)
	as, bs := pair(t, alice, bob)
	decrypt(t, as, encrypt(t, bs, km(1), false), km(1))
	m := encrypt(t, as, km(2), false)
	before := marshalSession(t, bs)
	for i := range m {
		bad := bytes.Clone(m)
		bad[i] ^= 0x40
		if _, err := bs.Decrypt(bad); err == nil {
			t.Fatalf("byte %d changed: no error", i)
		}
	}
	if _, err := bs.Decrypt(m[:len(m)-1]); err == nil {
		t.Fatal("truncated: no error")
	}
	if !bytes.Equal(before, marshalSession(t, bs)) {
		t.Fatal("a failed decrypt changed the session")
	}
	decrypt(t, bs, m, km(2))

	as2, err := NewSession(alice.ik, bob.bundle())
	if err != nil {
		t.Fatal(err)
	}
	kex := encrypt(t, as2, km(3), true)
	kex[len(kex)-1] ^= 1
	if s, _, err := DecryptKeyExchange(bob.ik, bob, nil, kex); err == nil || s != nil {
		t.Fatalf("broken key exchange: err = %v, session %v", err, s != nil)
	}
}

func TestXEP0384_5_5_3_EmptyMessage(t *testing.T) {
	as, bs := pair(t, newDevice(t), newDevice(t))
	d := decrypt(t, as, encrypt(t, bs, EmptyKeyMaterial(), false), EmptyKeyMaterial())
	if !bytes.Equal(d.KeyMaterial, EmptyKeyMaterial()) {
		t.Fatal("empty message: key material is not EmptyKeyMaterial")
	}
	for _, bad := range [][]byte{nil, km(1)[:47], append(km(1), 0), bytes.Repeat([]byte{1}, 32)} {
		if _, _, err := as.Encrypt(bad); !errors.Is(err, ErrBadKey) {
			t.Fatalf("%d bytes key material: err = %v, want ErrBadKey", len(bad), err)
		}
	}
}

func TestOMEMOSession_BuiltBy(t *testing.T) {
	t.Run("omemo2", func(t *testing.T) {
		alice, bob, carol := newDevice(t), newDevice(t), newDevice(t)
		as, err := NewSession(alice.ik, bob.bundle())
		if err != nil {
			t.Fatal(err)
		}
		kex := encrypt(t, as, km(0), true)
		bs, _, err := DecryptKeyExchange(bob.ik, bob, nil, kex)
		if err != nil {
			t.Fatal(err)
		}
		if !bs.BuiltBy(kex) {
			t.Fatal("BuiltBy = false, want true for the kex that built the session")
		}
		cs, err := NewSession(carol.ik, bob.bundle())
		if err != nil {
			t.Fatal(err)
		}
		other := encrypt(t, cs, km(0), true)
		if bs.BuiltBy(other) {
			t.Fatal("BuiltBy = true, want false for another kex")
		}
		if as.BuiltBy(kex) {
			t.Fatal("BuiltBy = true, want false for an active session")
		}
	})
	t.Run("axolotl", func(t *testing.T) {
		alice, bob, carol := newAxolotlDevice(t), newAxolotlDevice(t), newAxolotlDevice(t)
		as, err := NewAxolotlSession(alice.ik, bob.axolotlBundle(t))
		if err != nil {
			t.Fatal(err)
		}
		kex := encrypt(t, as, akm(0), true)
		bs, _, err := DecryptAxolotlKeyExchange(bob.ik, bob, nil, kex)
		if err != nil {
			t.Fatal(err)
		}
		if !bs.BuiltBy(kex) {
			t.Fatal("BuiltBy = false, want true for the kex that built the session")
		}
		cs, err := NewAxolotlSession(carol.ik, bob.axolotlBundle(t))
		if err != nil {
			t.Fatal(err)
		}
		other := encrypt(t, cs, akm(0), true)
		if bs.BuiltBy(other) {
			t.Fatal("BuiltBy = true, want false for another kex")
		}
		if as.BuiltBy(kex) {
			t.Fatal("BuiltBy = true, want false for an active session")
		}
	})
}

func TestSessionMarshalRoundTrip(t *testing.T) {
	as, bs := pair(t, newDevice(t), newDevice(t))
	unconfirmed := marshalSession(t, as)
	decrypt(t, as, encrypt(t, bs, km(4), false), km(4))
	msgs := sendMany(t, as, 1, 3)
	decrypt(t, bs, msgs[2], km(3))

	for _, s := range []*Session{as, bs} {
		b := marshalSession(t, s)
		var u Session
		if err := u.UnmarshalBinary(b); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(b, marshalSession(t, &u)) {
			t.Fatal("marshal after unmarshal differs")
		}
		*s = u
		for i := range b {
			if err := new(Session).UnmarshalBinary(b[:i]); !errors.Is(err, ErrMalformed) {
				t.Fatalf("truncated to %d: err = %v", i, err)
			}
		}
		if err := new(Session).UnmarshalBinary(append(b, 0)); !errors.Is(err, ErrMalformed) {
			t.Fatalf("trailing byte: err = %v", err)
		}
	}
	decrypt(t, bs, msgs[0], km(1))
	decrypt(t, bs, encrypt(t, as, km(5), false), km(5))
	decrypt(t, as, encrypt(t, bs, km(6), false), km(6))

	var u Session
	if err := u.UnmarshalBinary(unconfirmed); err != nil {
		t.Fatal(err)
	}
	if u.Confirmed() {
		t.Fatal("unconfirmed session comes back confirmed")
	}
	encrypt(t, &u, km(7), true)
}

func TestSessionRedacted(t *testing.T) {
	as, _ := pair(t, newDevice(t), newDevice(t))
	var buf bytes.Buffer
	slog.New(slog.NewTextHandler(&buf, nil)).Info("x", "s", as)
	for _, out := range []string{fmt.Sprint(as), fmt.Sprintf("%v %+v %#v", as, as, as), buf.String()} {
		if !strings.Contains(out, "redacted") || strings.Contains(out, fmt.Sprintf("%x", as.rk[:4])) {
			t.Fatalf("not redacted: %s", out)
		}
	}
}

func FuzzSessionUnmarshal(f *testing.F) {
	alice, bob := &device{}, &device{}
	var err error
	if alice.ik, err = NewIdentityKey(); err != nil {
		f.Fatal(err)
	}
	if bob.ik, err = NewIdentityKey(); err != nil {
		f.Fatal(err)
	}
	if bob.spk, err = NewSignedPreKey(bob.ik, 1, time.Time{}); err != nil {
		f.Fatal(err)
	}
	if bob.pks, err = NewPreKeys(1, 1); err != nil {
		f.Fatal(err)
	}
	as, err := NewSession(alice.ik, bob.bundle())
	if err != nil {
		f.Fatal(err)
	}
	b, err := as.MarshalBinary()
	if err != nil {
		f.Fatal(err)
	}
	f.Add(b)
	f.Fuzz(func(t *testing.T, b []byte) {
		var s Session
		if s.UnmarshalBinary(b) != nil {
			return
		}
		if _, err := s.MarshalBinary(); err != nil {
			t.Fatal(err)
		}
	})
}
