// SPDX-License-Identifier: AGPL-3.0-only

package omemo

import (
	"crypto/ed25519"
	"math/big"
	"slices"
)

func xeddsaVerify(curvePub, msg, sig []byte) bool {
	if len(curvePub) != 32 || len(sig) != ed25519.SignatureSize {
		return false
	}
	le := slices.Clone(curvePub)
	le[31] &= 0x7f
	slices.Reverse(le)
	u := new(big.Int).SetBytes(le)
	one := big.NewInt(1)
	den := new(big.Int).Add(u, one)
	if den.Mod(den, fieldP).Sign() == 0 {
		return false
	}
	y := new(big.Int).Sub(u, one)
	y.Mul(y, den.ModInverse(den, fieldP)).Mod(y, fieldP)
	pub := y.FillBytes(make([]byte, 32))
	slices.Reverse(pub)
	pub[31] |= sig[63] & 0x80
	s := slices.Clone(sig)
	s[63] &= 0x7f
	return ed25519.Verify(pub, msg, s)
}

func xeddsaSign(k IdentityKey, msg []byte) []byte {
	sig := ed25519.Sign(k.priv, msg)
	sig[63] |= k.Public()[31] & 0x80
	return sig
}
