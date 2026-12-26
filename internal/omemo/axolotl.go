// SPDX-License-Identifier: AGPL-3.0-only

package omemo

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/xml"
	"slices"
	"strconv"
	"time"

	"mellium.im/xmlstream"
)

const AxolotlNS = "eu.siacs.conversations.axolotl"

func NewAxolotlSignedPreKey(ik IdentityKey, id uint32, now time.Time) (SignedPreKey, error) {
	return newSignedPreKey(id, now, func(pub []byte) []byte { return xeddsaSign(ik, axolotlKey(pub)) })
}

func (b Bundle) VerifyAxolotl() error {
	if err := b.check(); err != nil {
		return err
	}
	if !xeddsaVerify(b.IK, axolotlKey(b.SPK), b.SPKSig) {
		return ErrBadSignature
	}
	return nil
}

func NewAxolotlSession(own IdentityKey, peer Bundle) (*Session, error) {
	return newSession(own, peer, axolotlWire, x3dhAxolotlActive)
}

func DecryptAxolotlKeyExchange(own IdentityKey, keys OwnKeys, old *Session, msg []byte) (*Session, Decrypted, error) {
	return decryptKeyExchange(own, keys, old, msg, axolotlWire, x3dhAxolotlPassive)
}

func UnmarshalAxolotlSession(b []byte) (*Session, error) {
	s := new(Session)
	if err := s.unmarshal(b, axolotlWire, 66); err != nil {
		return nil, err
	}
	return s, nil
}

func x3dhAxolotlActive(own IdentityKey, b Bundle, pk BundlePreKey) (sk, ad []byte, h kexHeader, err error) {
	ek, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, kexHeader{}, err
	}
	return x3dhAxolotlActiveKey(own, b, pk, ek)
}

func x3dhAxolotlActiveKey(own IdentityKey, b Bundle, pk BundlePreKey, ek *ecdh.PrivateKey) (sk, ad []byte, h kexHeader, err error) {
	if err := b.VerifyAxolotl(); err != nil {
		return nil, nil, kexHeader{}, err
	}
	ik, err := ecdh.X25519().NewPublicKey(b.IK)
	if err != nil {
		return nil, nil, kexHeader{}, ErrBadKey
	}
	if sk, err = x3dhActiveSecret(own, b, pk, ek, ik, "WhisperText"); err != nil {
		return nil, nil, kexHeader{}, err
	}
	ownIK := xPriv(own).PublicKey().Bytes()
	h = kexHeader{PKID: pk.ID, SPKID: b.SPKID, IK: ownIK, EK: ek.PublicKey().Bytes()}
	return sk, slices.Concat(axolotlKey(ownIK), axolotlKey(b.IK)), h, nil
}

func x3dhAxolotlPassive(own IdentityKey, spk, pk *ecdh.PrivateKey, h kexHeader) (sk, ad []byte, err error) {
	ik, err := ecdh.X25519().NewPublicKey(h.IK)
	if err != nil {
		return nil, nil, ErrBadKey
	}
	if sk, err = x3dhPassiveSecret(own, spk, pk, ik, h.EK, "WhisperText"); err != nil {
		return nil, nil, err
	}
	return sk, slices.Concat(axolotlKey(xPriv(own).PublicKey().Bytes()), axolotlKey(h.IK)), nil
}

func EncryptAxolotlPayload(plaintext []byte) (payload, keyMaterial []byte, err error) {
	key, iv := make([]byte, 16), make([]byte, 12)
	if _, err := rand.Read(key); err != nil {
		return nil, nil, err
	}
	if _, err := rand.Read(iv); err != nil {
		return nil, nil, err
	}
	gcm, err := newGCM(key, len(iv))
	if err != nil {
		return nil, nil, err
	}
	sealed := gcm.Seal(nil, iv, plaintext, nil)
	ct, tag := sealed[:len(plaintext)], sealed[len(plaintext):]
	return slices.Concat([]byte{byte(len(iv))}, iv, ct), slices.Concat(key, tag), nil
}

func DecryptAxolotlPayload(payload, keyMaterial []byte) ([]byte, error) {
	if len(keyMaterial) != 32 {
		return nil, ErrBadKey
	}
	iv, ct, err := splitAxolotlPayload(payload)
	if err != nil {
		return nil, err
	}
	gcm, err := newGCM(keyMaterial[:16], len(iv))
	if err != nil {
		return nil, err
	}
	pt, err := gcm.Open(nil, iv, slices.Concat(ct, keyMaterial[16:]), nil)
	if err != nil {
		return nil, ErrAuth
	}
	return pt, nil
}

func splitAxolotlPayload(p []byte) (iv, ct []byte, err error) {
	if len(p) == 0 || (p[0] != 12 && p[0] != 16) || len(p) < 1+int(p[0]) {
		return nil, nil, ErrMalformed
	}
	n := 1 + int(p[0])
	return p[1:n], p[n:], nil
}

func newGCM(key []byte, ivSize int) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCMWithNonceSize(block, ivSize)
}

type errReader struct{ err error }

func (r errReader) Token() (xml.Token, error) { return nil, r.err }

func AxolotlElement(e Encrypted) xml.TokenReader {
	var iv, ct []byte
	if e.Payload != nil {
		var err error
		if iv, ct, err = splitAxolotlPayload(e.Payload); err != nil {
			return errReader{err}
		}
	} else if e.IV != nil {
		if len(e.IV) != 12 && len(e.IV) != 16 {
			return errReader{ErrMalformed}
		}
		iv = e.IV
	} else {

		iv = make([]byte, 12)
		if _, err := rand.Read(iv); err != nil {
			return errReader{err}
		}
	}
	var header []xml.TokenReader
	for _, k := range e.Keys {
		for _, key := range k.Key {
			attrs := []xml.Attr{{Name: xml.Name{Local: "rid"}, Value: strconv.FormatUint(uint64(key.RID), 10)}}
			if key.KEX {
				attrs = append(attrs, xml.Attr{Name: xml.Name{Local: "prekey"}, Value: "true"})
			}
			header = append(header, textElement("key", attrs, key.Data))
		}
	}
	header = append(header, textElement("iv", nil, iv))
	children := []xml.TokenReader{xmlstream.Wrap(xmlstream.MultiReader(header...), xml.StartElement{
		Name: xml.Name{Local: "header"},
		Attr: []xml.Attr{{Name: xml.Name{Local: "sid"}, Value: strconv.FormatUint(uint64(e.SID), 10)}},
	})}
	if e.Payload != nil {
		children = append(children, textElement("payload", nil, ct))
	}
	return xmlstream.Wrap(
		xmlstream.MultiReader(children...),
		xml.StartElement{Name: xml.Name{Space: AxolotlNS, Local: "encrypted"}},
	)
}

func ParseAxolotlElement(raw []byte) (Encrypted, error) {
	var x struct {
		XMLName xml.Name `xml:"eu.siacs.conversations.axolotl encrypted"`
		Header  *struct {
			SID string `xml:"sid,attr"`
			Key []struct {
				RID    string `xml:"rid,attr"`
				PreKey string `xml:"prekey,attr"`
				Data   string `xml:",chardata"`
			} `xml:"eu.siacs.conversations.axolotl key"`
			IV []string `xml:"eu.siacs.conversations.axolotl iv"`
		} `xml:"eu.siacs.conversations.axolotl header"`
		Payload *string `xml:"eu.siacs.conversations.axolotl payload"`
	}
	if err := xml.Unmarshal(raw, &x); err != nil || x.Header == nil || len(x.Header.IV) > 1 {
		return Encrypted{}, ErrMalformed
	}
	var e Encrypted
	var err error
	if e.SID, err = deviceID(x.Header.SID); err != nil {
		return Encrypted{}, err
	}
	var keys []Key
	for _, r := range x.Header.Key {
		var key Key
		if key.RID, err = deviceID(r.RID); err != nil {
			return Encrypted{}, err
		}

		key.KEX = r.PreKey == "true" || r.PreKey == "1"
		if key.Data, err = decode64(r.Data); err != nil {
			return Encrypted{}, err
		}
		keys = append(keys, key)
	}
	if keys != nil {
		e.Keys = []Keys{{Key: keys}}
	}
	var iv []byte
	if len(x.Header.IV) == 1 {
		if iv, err = decode64(x.Header.IV[0]); err != nil {
			return Encrypted{}, err
		}
	}
	if x.Payload != nil {
		if len(iv) != 12 && len(iv) != 16 {
			return Encrypted{}, ErrMalformed
		}
		ct, err := decode64(*x.Payload)
		if err != nil {
			return Encrypted{}, err
		}
		e.Payload = slices.Concat([]byte{byte(len(iv))}, iv, ct)
	} else if iv != nil {
		if len(iv) != 12 && len(iv) != 16 {
			return Encrypted{}, ErrMalformed
		}
		e.IV = iv
	}
	return e, nil
}
