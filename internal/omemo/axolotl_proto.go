// SPDX-License-Identifier: AGPL-3.0-only

package omemo

import (
	"bytes"
	"crypto/hmac"
)

const (
	axolotlVersion = 0x33
	axolotlMACSize = 8

	axolotlKeyType = 0x05
)

var axolotlWire = &wire{
	rootInfo: "WhisperRatchet",
	header:   axolotlHeader,
	seal:     axolotlSeal,
	open:     axolotlOpen,
	kex:      axolotlKex,
	parseKex: parseAxolotlKex,
	keyMat:   func(km []byte) bool { return len(km) == 32 || len(km) == 16 },
}

func axolotlKey(pub []byte) []byte { return append([]byte{axolotlKeyType}, pub...) }

func parseAxolotlKey(b []byte) ([]byte, error) {
	if len(b) != 33 || b[0] != axolotlKeyType {
		return nil, ErrMalformed
	}
	return bytes.Clone(b[1:]), nil
}

type whisperMessage struct {
	DHPub      []byte
	N, PN      uint32
	Ciphertext []byte
}

func (m whisperMessage) marshal() []byte {
	b := appendBytes(nil, 1, m.DHPub)
	b = appendUint32(b, 2, m.N)
	b = appendUint32(b, 3, m.PN)
	return appendBytes(b, 4, m.Ciphertext)
}

func unmarshalWhisperMessage(b []byte) (m whisperMessage, err error) {
	err = parseMessage(b, 1<<1|1<<2|1<<4, func(f field) error {
		var err error
		switch f.num {
		case 1:
			m.DHPub, err = f.bytes()
		case 2:
			m.N, err = f.uint32()
		case 3:
			m.PN, err = f.uint32()
		case 4:
			m.Ciphertext, err = f.bytes()
		}
		return err
	})
	return m, err
}

func whisperHeader(body []byte) (header, []byte, error) {
	if len(body) == 0 || body[0] != axolotlVersion {
		return header{}, nil, ErrMalformed
	}
	m, err := unmarshalWhisperMessage(body[1:])
	if err != nil {
		return header{}, nil, err
	}
	dh, err := parseAxolotlKey(m.DHPub)
	if err != nil {
		return header{}, nil, err
	}
	return header{N: m.N, PN: m.PN, DHPub: dh}, m.Ciphertext, nil
}

func axolotlHeader(msg []byte) (header, error) {
	if len(msg) < axolotlMACSize {
		return header{}, ErrMalformed
	}
	h, _, err := whisperHeader(msg[:len(msg)-axolotlMACSize])
	return h, err
}

func axolotlSeal(mk, ad, km []byte, h header) ([]byte, error) {
	enc, auth, iv, err := splitKeys(mk, "WhisperMessageKeys")
	if err != nil {
		return nil, err
	}
	ct, err := cbcEncrypt(enc, iv, km)
	if err != nil {
		return nil, err
	}
	msg := append([]byte{axolotlVersion}, whisperMessage{DHPub: axolotlKey(h.DHPub), N: h.N, PN: h.PN, Ciphertext: ct}.marshal()...)
	return append(msg, hmacSum(auth, ad, msg)[:axolotlMACSize]...), nil
}

func axolotlOpen(mk, ad, msg []byte, h header) ([]byte, error) {
	if len(msg) < axolotlMACSize {
		return nil, ErrMalformed
	}
	body, mac := msg[:len(msg)-axolotlMACSize], msg[len(msg)-axolotlMACSize:]
	dec, auth, iv, err := splitKeys(mk, "WhisperMessageKeys")
	if err != nil {
		return nil, err
	}
	if !hmac.Equal(hmacSum(auth, ad[33:], ad[:33], body)[:axolotlMACSize], mac) {
		return nil, ErrAuth
	}
	got, ct, err := whisperHeader(body)
	if err != nil {
		return nil, err
	}
	if got.N != h.N || got.PN != h.PN || !bytes.Equal(got.DHPub, h.DHPub) {
		return nil, ErrAuth
	}
	return cbcDecrypt(dec, iv, ct)
}

func axolotlKex(h kexHeader, msg []byte) ([]byte, error) {
	b := appendUint32([]byte{axolotlVersion}, 1, h.PKID)
	b = appendBytes(b, 2, axolotlKey(h.EK))
	b = appendBytes(b, 3, axolotlKey(h.IK))
	b = appendBytes(b, 4, msg)
	return appendUint32(b, 6, h.SPKID), nil
}

func parseAxolotlKex(msg []byte) (kexHeader, []byte, error) {
	if len(msg) == 0 || msg[0] != axolotlVersion {
		return kexHeader{}, nil, ErrMalformed
	}
	var h kexHeader
	var ik, ek, inner []byte
	hasPK := false
	err := parseMessage(msg[1:], 1<<2|1<<3|1<<4|1<<6, func(f field) error {
		var err error
		switch f.num {
		case 1:
			h.PKID, err = f.uint32()
			hasPK = true
		case 2:
			ek, err = f.bytes()
		case 3:
			ik, err = f.bytes()
		case 4:
			inner, err = f.bytes()
		case 6:
			h.SPKID, err = f.uint32()
		}
		return err
	})
	if err != nil {
		return kexHeader{}, nil, err
	}
	if !hasPK {
		return kexHeader{}, nil, ErrNoPreKey
	}
	if h.IK, err = parseAxolotlKey(ik); err != nil {
		return kexHeader{}, nil, err
	}
	if h.EK, err = parseAxolotlKey(ek); err != nil {
		return kexHeader{}, nil, err
	}
	return h, inner, nil
}
