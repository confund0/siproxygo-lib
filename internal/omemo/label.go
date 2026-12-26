// SPDX-License-Identifier: AGPL-3.0-only

package omemo

import (
	"crypto/ed25519"
	"encoding/base64"
	"slices"
)

func SignLabel(k IdentityKey, label string) string {
	sig := ed25519.Sign(k.priv, []byte(label))
	return base64.StdEncoding.EncodeToString(sig)
}

func LabelSig(s string) []byte {
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil || len(b) != ed25519.SignatureSize {
		return nil
	}
	return b
}

func VerifyLabel(curveIK []byte, label string, sig []byte) bool {
	if len(sig) != ed25519.SignatureSize {
		return false
	}
	msg := []byte(label)
	s := slices.Clone(sig)
	s[63] &= 0x7f
	if xeddsaVerify(curveIK, msg, s) {
		return true
	}
	s[63] |= 0x80
	return xeddsaVerify(curveIK, msg, s)
}
