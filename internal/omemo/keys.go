// SPDX-License-Identifier: AGPL-3.0-only

package omemo

import (
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha512"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"log/slog"
	"math/big"
	"slices"
	"strings"
	"time"
)

const maxID = 1<<31 - 1

func validID(id uint32) bool { return id >= 1 && id <= maxID }

type IdentityKey struct {
	priv ed25519.PrivateKey
}

func NewIdentityKey() (IdentityKey, error) {
	_, priv, err := ed25519.GenerateKey(nil)
	return IdentityKey{priv}, err
}

func IdentityKeyFromSeed(seed []byte) (IdentityKey, error) {
	if len(seed) != ed25519.SeedSize {
		return IdentityKey{}, ErrBadKey
	}
	return IdentityKey{ed25519.NewKeyFromSeed(seed)}, nil
}

func (k IdentityKey) Seed() []byte { return k.priv.Seed() }

func (k IdentityKey) Public() []byte { return slices.Clone(k.priv[ed25519.SeedSize:]) }

func (k IdentityKey) String() string { return "IdentityKey{priv:redacted}" }

func (k IdentityKey) LogValue() slog.Value { return slog.StringValue(k.String()) }

func (k IdentityKey) GoString() string { return k.String() }

type SignedPreKey struct {
	ID      uint32
	Priv    *ecdh.PrivateKey
	Sig     []byte
	Created time.Time
}

func NewSignedPreKey(ik IdentityKey, id uint32, now time.Time) (SignedPreKey, error) {
	return newSignedPreKey(id, now, func(pub []byte) []byte { return ed25519.Sign(ik.priv, pub) })
}

func newSignedPreKey(id uint32, now time.Time, sign func(pub []byte) []byte) (SignedPreKey, error) {
	if !validID(id) {
		return SignedPreKey{}, ErrBadKey
	}
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return SignedPreKey{}, err
	}
	return SignedPreKey{ID: id, Priv: priv, Sig: sign(priv.PublicKey().Bytes()), Created: now}, nil
}

func (k SignedPreKey) String() string {
	return fmt.Sprintf("SignedPreKey{ID:%d Created:%s priv:redacted}", k.ID, k.Created.Format(time.RFC3339))
}

func (k SignedPreKey) LogValue() slog.Value { return slog.StringValue(k.String()) }

func (k SignedPreKey) GoString() string { return k.String() }

type PreKey struct {
	ID   uint32
	Priv *ecdh.PrivateKey
}

func (k PreKey) String() string { return fmt.Sprintf("PreKey{ID:%d priv:redacted}", k.ID) }

func (k PreKey) LogValue() slog.Value { return slog.StringValue(k.String()) }

func (k PreKey) GoString() string { return k.String() }

func NewPreKeys(firstID uint32, n int) ([]PreKey, error) {
	if !validID(firstID) {
		return nil, ErrBadKey
	}
	var keys []PreKey
	id := firstID
	for range n {
		priv, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		keys = append(keys, PreKey{ID: id, Priv: priv})
		id = id%maxID + 1
	}
	return keys, nil
}

func NewDeviceID() (uint32, error) {
	var b [4]byte
	for {
		if _, err := rand.Read(b[:]); err != nil {
			return 0, err
		}
		if id := binary.BigEndian.Uint32(b[:]) & maxID; id != 0 {
			return id, nil
		}
	}
}

func CurveIdentity(ik []byte) ([]byte, error) {
	pub, err := xPub(ik)
	if err != nil {
		return nil, err
	}
	return pub.Bytes(), nil
}

func Fingerprint(curve []byte) (string, error) {
	if len(curve) != 32 {
		return "", ErrBadKey
	}
	s := hex.EncodeToString(curve)
	groups := make([]string, 0, 8)
	for i := 0; i < len(s); i += 8 {
		groups = append(groups, s[i:i+8])
	}
	return strings.Join(groups, " "), nil
}

func xPriv(k IdentityKey) *ecdh.PrivateKey {
	h := sha512.Sum512(k.priv.Seed())
	h[0] &= 248
	h[31] &= 127
	h[31] |= 64
	priv, _ := ecdh.X25519().NewPrivateKey(h[:32])
	return priv
}

var (
	fieldP = new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 255), big.NewInt(19))
	halfP  = new(big.Int).Rsh(fieldP, 1)

	edwardsD = new(big.Int).Mod(new(big.Int).Mul(big.NewInt(-121665),
		new(big.Int).ModInverse(big.NewInt(121666), fieldP)), fieldP)
)

func xPub(edPub []byte) (*ecdh.PublicKey, error) {
	if len(edPub) != ed25519.PublicKeySize {
		return nil, ErrBadKey
	}
	le := slices.Clone(edPub)
	le[31] &= 0x7f
	slices.Reverse(le)
	y := new(big.Int).SetBytes(le)
	one := big.NewInt(1)
	if y.Cmp(fieldP) >= 0 || y.Cmp(one) == 0 {
		return nil, ErrBadKey
	}

	y2 := new(big.Int).Mul(y, y)
	den := new(big.Int).Mul(edwardsD, y2)
	den.Add(den, one).ModInverse(den, fieldP)
	x2 := new(big.Int).Sub(y2, one)
	x2.Mul(x2, den).Mod(x2, fieldP)
	if x2.Sign() != 0 && new(big.Int).Exp(x2, halfP, fieldP).Cmp(one) != 0 {
		return nil, ErrBadKey
	}

	u := new(big.Int).Sub(one, y)
	u.ModInverse(u, fieldP)
	u.Mul(u, new(big.Int).Add(one, y)).Mod(u, fieldP)
	b := u.FillBytes(make([]byte, 32))
	slices.Reverse(b)
	return ecdh.X25519().NewPublicKey(b)
}
