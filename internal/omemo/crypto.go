// SPDX-License-Identifier: AGPL-3.0-only

package omemo

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
)

const tagSize = 16

type header struct {
	N, PN uint32
	DHPub []byte
}

func kdfRK(rk, dhOut []byte, info string) (newRK, ck []byte, err error) {
	out, err := hkdf.Key(sha256.New, dhOut, rk, info, 64)
	if err != nil {
		return nil, nil, err
	}
	return out[:32], out[32:], nil
}

func kdfCK(ck []byte) (mk, next []byte) {
	return hmacSum(ck, []byte{1}), hmacSum(ck, []byte{2})
}

func hmacSum(key []byte, data ...[]byte) []byte {
	h := hmac.New(sha256.New, key)
	for _, b := range data {
		h.Write(b)
	}
	return h.Sum(nil)
}

func tag(key []byte, data ...[]byte) []byte { return hmacSum(key, data...)[:tagSize] }

func splitKeys(key []byte, info string) (enc, auth, iv []byte, err error) {
	out, err := hkdf.Key(sha256.New, key, make([]byte, sha256.Size), info, 80)
	if err != nil {
		return nil, nil, nil, err
	}
	return out[:32], out[32:64], out[64:], nil
}

func aeadEncrypt(mk, ad, plaintext []byte, h header) ([]byte, error) {
	enc, auth, iv, err := splitKeys(mk, "OMEMO Message Key Material")
	if err != nil {
		return nil, err
	}
	ct, err := cbcEncrypt(enc, iv, plaintext)
	if err != nil {
		return nil, err
	}
	msg := omemoMessage{N: h.N, PN: h.PN, DHPub: h.DHPub, Ciphertext: ct}.marshal()
	return authMessage{MAC: tag(auth, ad, msg), Message: msg}.marshal(), nil
}

func aeadDecrypt(mk, ad, authMsg []byte, h header) ([]byte, error) {
	am, err := unmarshalAuthMessage(authMsg)
	if err != nil {
		return nil, err
	}
	dec, auth, iv, err := splitKeys(mk, "OMEMO Message Key Material")
	if err != nil {
		return nil, err
	}
	if !hmac.Equal(tag(auth, ad, am.Message), am.MAC) {
		return nil, ErrAuth
	}
	m, err := unmarshalOMEMOMessage(am.Message)
	if err != nil {
		return nil, err
	}
	if m.N != h.N || m.PN != h.PN || !bytes.Equal(m.DHPub, h.DHPub) {
		return nil, ErrAuth
	}
	return cbcDecrypt(dec, iv, m.Ciphertext)
}

func EncryptPayload(plaintext []byte) (ciphertext, keyMaterial []byte, err error) {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, nil, err
	}
	enc, auth, iv, err := splitKeys(key, "OMEMO Payload")
	if err != nil {
		return nil, nil, err
	}
	if ciphertext, err = cbcEncrypt(enc, iv, plaintext); err != nil {
		return nil, nil, err
	}
	return ciphertext, append(key, tag(auth, ciphertext)...), nil
}

func DecryptPayload(ciphertext, keyMaterial []byte) ([]byte, error) {
	if len(keyMaterial) != 32+tagSize {
		return nil, ErrBadKey
	}
	dec, auth, iv, err := splitKeys(keyMaterial[:32], "OMEMO Payload")
	if err != nil {
		return nil, err
	}
	if !hmac.Equal(tag(auth, ciphertext), keyMaterial[32:]) {
		return nil, ErrAuth
	}
	return cbcDecrypt(dec, iv, ciphertext)
}

func EmptyKeyMaterial() []byte { return make([]byte, 32) }

func cbcEncrypt(key, iv, plaintext []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	b := pkcs7Pad(plaintext)
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(b, b)
	return b, nil
}

func cbcDecrypt(key, iv, ciphertext []byte) ([]byte, error) {
	if len(ciphertext)%aes.BlockSize != 0 {
		return nil, ErrMalformed
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	b := make([]byte, len(ciphertext))
	cipher.NewCBCDecrypter(block, iv).CryptBlocks(b, ciphertext)
	return pkcs7Unpad(b)
}

func pkcs7Pad(b []byte) []byte {
	n := aes.BlockSize - len(b)%aes.BlockSize
	return append(bytes.Clone(b), bytes.Repeat([]byte{byte(n)}, n)...)
}

func pkcs7Unpad(b []byte) ([]byte, error) {
	if len(b) == 0 || len(b)%aes.BlockSize != 0 {
		return nil, ErrMalformed
	}
	n := int(b[len(b)-1])
	if n == 0 || n > aes.BlockSize || !bytes.Equal(b[len(b)-n:], bytes.Repeat([]byte{byte(n)}, n)) {
		return nil, ErrMalformed
	}
	return b[:len(b)-n], nil
}
