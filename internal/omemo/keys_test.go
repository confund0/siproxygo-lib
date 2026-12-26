// SPDX-License-Identifier: AGPL-3.0-only

package omemo

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"time"
)

func TestXEP0384_4_2_IdentityKeyRules(t *testing.T) {
	for i, v := range loadVectors(t).Identity {
		k, err := IdentityKeyFromSeed(v.Seed)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(k.Seed(), v.Seed) || !bytes.Equal(k.Public(), v.EdPub) {
			t.Errorf("%d: seed or Ed25519 public key differs from python", i)
		}
		if got := xPriv(k); !bytes.Equal(got.Bytes(), v.XPriv) || !bytes.Equal(got.PublicKey().Bytes(), v.XPub) {
			t.Errorf("%d: X25519 key of the IK differs from python seed_to_priv", i)
		}
		if pub, err := xPub(v.EdPub); err != nil || !bytes.Equal(pub.Bytes(), v.XPub) {
			t.Errorf("%d: xPub differs from python ed25519_pub_to_curve25519_pub (err %v)", i, err)
		}
		if !ed25519.Verify(ed25519.PublicKey(v.EdPub), v.SPKPub, v.XEdDSASig) {
			t.Errorf("%d: python XEdDSA signature does not verify", i)
		}
		if !bytes.Equal(ed25519.Sign(k.priv, v.SPKPub), v.Ed25519Sig) {
			t.Errorf("%d: our signature differs from the one python verified", i)
		}
	}

	p := []byte{0xed, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
		0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f}
	one := make([]byte, 32)
	one[0] = 1
	two := make([]byte, 32)
	two[0] = 2
	for name, b := range map[string][]byte{"short": one[:31], "y=1": one, "y=p": p, "y=2": two} {
		if _, err := xPub(b); !errors.Is(err, ErrBadKey) {
			t.Errorf("xPub(%s) = %v, want ErrBadKey", name, err)
		}
	}
	if _, err := IdentityKeyFromSeed(make([]byte, 31)); !errors.Is(err, ErrBadKey) {
		t.Errorf("IdentityKeyFromSeed(31 bytes) = %v, want ErrBadKey", err)
	}
}

func TestXEP0384_8_FingerprintCurve25519(t *testing.T) {
	for i, v := range loadVectors(t).Identity {
		curve, err := CurveIdentity(v.EdPub)
		if err != nil || !bytes.Equal(curve, v.XPub) {
			t.Fatalf("%d: CurveIdentity = %x, %v; want %x", i, curve, err, v.XPub)
		}
		got, err := Fingerprint(curve)
		if err != nil || got != v.Fingerprint {
			t.Errorf("%d: Fingerprint = %q, %v; want %q", i, got, err, v.Fingerprint)
		}
	}
	if _, err := Fingerprint(make([]byte, 31)); !errors.Is(err, ErrBadKey) {
		t.Errorf("Fingerprint(31 bytes) = %v, want ErrBadKey", err)
	}
}

func TestCurveIdentitySize(t *testing.T) {
	ik, err := NewIdentityKey()
	if err != nil {
		t.Fatal(err)
	}
	if c, err := CurveIdentity(ik.Public()); err != nil || len(c) != 32 {
		t.Errorf("CurveIdentity = %d bytes, %v; want 32", len(c), err)
	}
	for _, n := range []int{0, 31, 33} {
		if _, err := CurveIdentity(make([]byte, n)); !errors.Is(err, ErrBadKey) {
			t.Errorf("CurveIdentity(%d bytes) = %v, want ErrBadKey", n, err)
		}
	}
}

func TestXEP0384_6_DeviceIDRange(t *testing.T) {
	for range 1000 {
		id, err := NewDeviceID()
		if err != nil {
			t.Fatal(err)
		}
		if id == 0 || id >= 1<<31 {
			t.Fatalf("NewDeviceID = %d, out of 1..2^31-1", id)
		}
	}
}

func TestNewKeys(t *testing.T) {
	ik, err := NewIdentityKey()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1700000000, 0)
	spk, err := NewSignedPreKey(ik, 3, now)
	if err != nil {
		t.Fatal(err)
	}
	if spk.ID != 3 || !spk.Created.Equal(now) || !ed25519.Verify(ik.Public(), spk.Priv.PublicKey().Bytes(), spk.Sig) {
		t.Errorf("NewSignedPreKey: bad id, time or signature")
	}
	if _, err := NewSignedPreKey(ik, 0, now); !errors.Is(err, ErrBadKey) {
		t.Errorf("NewSignedPreKey(id 0) = %v, want ErrBadKey", err)
	}

	pks, err := NewPreKeys(1<<31-2, 3)
	if err != nil {
		t.Fatal(err)
	}
	if len(pks) != 3 || pks[0].ID != 1<<31-2 || pks[1].ID != 1<<31-1 || pks[2].ID != 1 {
		t.Errorf("NewPreKeys ids do not wrap inside 1..2^31-1: %v", []uint32{pks[0].ID, pks[1].ID, pks[2].ID})
	}
	if bytes.Equal(pks[0].Priv.Bytes(), pks[1].Priv.Bytes()) {
		t.Error("NewPreKeys gave the same key twice")
	}
	if _, err := NewPreKeys(0, 1); !errors.Is(err, ErrBadKey) {
		t.Errorf("NewPreKeys(id 0) = %v, want ErrBadKey", err)
	}
}

func TestKeysRedacted(t *testing.T) {
	ik, err := IdentityKeyFromSeed(bytes.Repeat([]byte{0xab}, 32))
	if err != nil {
		t.Fatal(err)
	}
	spk, err := NewSignedPreKey(ik, 3, time.Unix(1700000000, 0))
	if err != nil {
		t.Fatal(err)
	}
	pks, err := NewPreKeys(5, 1)
	if err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		v    any
		priv []byte
	}{
		"IdentityKey":  {ik, ik.Seed()},
		"SignedPreKey": {spk, spk.Priv.Bytes()},
		"PreKey":       {pks[0], pks[0].Priv.Bytes()},
	} {
		var text, js bytes.Buffer
		slog.New(slog.NewTextHandler(&text, nil)).Info("k", "key", tc.v)
		slog.New(slog.NewJSONHandler(&js, nil)).Info("k", "key", tc.v)
		for _, out := range []string{fmt.Sprintf("%v", tc.v), fmt.Sprintf("%+v", tc.v), fmt.Sprintf("%#v", tc.v), fmt.Sprint(tc.v), text.String(), js.String()} {
			if !strings.Contains(out, "redacted") {
				t.Errorf("%s: %q is not redacted", name, out)
			}
			for _, secret := range []string{strings.Trim(fmt.Sprint(tc.priv), "[]"), hex.EncodeToString(tc.priv), base64.StdEncoding.EncodeToString(tc.priv)} {
				if strings.Contains(out, secret) {
					t.Errorf("%s: %q holds private bytes", name, out)
				}
			}
		}
	}
}
