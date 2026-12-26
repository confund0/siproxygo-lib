// SPDX-License-Identifier: AGPL-3.0-only

package omemo

import (
	"bytes"
	"errors"
	"reflect"
	"testing"
)

func TestXEP0384_12_ProtoPython(t *testing.T) {
	v := loadVectors(t).Proto
	h := omemoMessage{DHPub: v.DHPub}
	if got := h.marshal(); !bytes.Equal(got, v.HeaderOnly) {
		t.Errorf("header only = %x, python %x", got, v.HeaderOnly)
	}
	m := omemoMessage{N: 300, PN: 1<<32 - 1, DHPub: v.DHPub, Ciphertext: v.Ciphertext}
	if got := m.marshal(); !bytes.Equal(got, v.Message) {
		t.Errorf("message = %x, python %x", got, v.Message)
	}
	a := authMessage{MAC: v.MAC, Message: v.Message}
	if got := a.marshal(); !bytes.Equal(got, v.AuthMessage) {
		t.Errorf("auth message = %x, python %x", got, v.AuthMessage)
	}
	k := keyExchange{PKID: 1<<31 - 1, SPKID: 1, IK: v.IK, EK: v.EK, Message: a}
	if got := k.marshal(); !bytes.Equal(got, v.KeyExchange) {
		t.Errorf("key exchange = %x, python %x", got, v.KeyExchange)
	}

	if got, err := unmarshalOMEMOMessage(v.HeaderOnly); err != nil || !reflect.DeepEqual(got, h) {
		t.Errorf("decode header only = %+v, %v", got, err)
	}
	if got, err := unmarshalOMEMOMessage(v.Message); err != nil || !reflect.DeepEqual(got, m) {
		t.Errorf("decode message = %+v, %v", got, err)
	}
	if got, err := unmarshalAuthMessage(v.AuthMessage); err != nil || !reflect.DeepEqual(got, a) {
		t.Errorf("decode auth message = %+v, %v", got, err)
	}
	if got, err := unmarshalKeyExchange(v.KeyExchange); err != nil || !reflect.DeepEqual(got, k) {
		t.Errorf("decode key exchange = %+v, %v", got, err)
	}
}

func TestXEP0384_12_ProtoRoundTrip(t *testing.T) {
	m := omemoMessage{N: 1, PN: 2, DHPub: []byte{3}, Ciphertext: []byte{}}
	if got, err := unmarshalOMEMOMessage(m.marshal()); err != nil || !reflect.DeepEqual(got, m) {
		t.Errorf("empty ciphertext round trip = %+v, %v", got, err)
	}

	reordered := []byte{
		0x22, 1, 9,
		0x48, 0x96, 0x01,
		0x1a, 1, 3,
		0x51, 1, 2, 3, 4, 5, 6, 7, 8,
		0x10, 2,
		0x5a, 2, 0xaa, 0xbb,
		0x08, 1,
		0x65, 1, 2, 3, 4,
	}
	want := omemoMessage{N: 1, PN: 2, DHPub: []byte{3}, Ciphertext: []byte{9}}
	if got, err := unmarshalOMEMOMessage(reordered); err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("reordered = %+v, %v; want %+v", got, err, want)
	}

	full := omemoMessage{N: 1, PN: 2, DHPub: []byte{3}}.marshal()
	for name, b := range map[string][]byte{
		"no n":          {0x10, 2, 0x1a, 1, 3},
		"no pn":         {0x08, 1, 0x1a, 1, 3},
		"no dh_pub":     {0x08, 1, 0x10, 2},
		"truncated":     full[:len(full)-1],
		"short varint":  {0x08, 0x80},
		"over uint32":   {0x08, 0x80, 0x80, 0x80, 0x80, 0x10, 0x10, 2, 0x1a, 1, 3},
		"wrong type":    {0x0a, 1, 1, 0x10, 2, 0x1a, 1, 3},
		"field 0":       {0x00, 1, 0x08, 1, 0x10, 2, 0x1a, 1, 3},
		"group":         {0x0b, 0x08, 1, 0x10, 2, 0x1a, 1, 3},
		"short fixed32": {0x08, 1, 0x10, 2, 0x1a, 1, 3, 0x65, 1},
		"long length":   {0x08, 1, 0x10, 2, 0x1a, 0xff, 0xff, 0xff, 0xff, 0x0f, 3},
	} {
		if _, err := unmarshalOMEMOMessage(b); !errors.Is(err, ErrMalformed) {
			t.Errorf("%s: err = %v, want ErrMalformed", name, err)
		}
	}
	if _, err := unmarshalAuthMessage([]byte{0x0a, 1, 1}); !errors.Is(err, ErrMalformed) {
		t.Errorf("auth message without message: err = %v, want ErrMalformed", err)
	}
	kex := keyExchange{PKID: 1, SPKID: 2, IK: []byte{3}, EK: []byte{4}, Message: authMessage{MAC: []byte{5}, Message: []byte{6}}}.marshal()
	if _, err := unmarshalKeyExchange(kex[:len(kex)-8]); !errors.Is(err, ErrMalformed) {
		t.Errorf("key exchange without message: err = %v, want ErrMalformed", err)
	}
	if _, err := unmarshalKeyExchange(append(bytes.Clone(kex[:len(kex)-8]), 0x2a, 1, 0x0a)); !errors.Is(err, ErrMalformed) {
		t.Errorf("key exchange with a bad inner message: err = %v, want ErrMalformed", err)
	}
}

func FuzzProtoDecode(f *testing.F) {
	f.Add(omemoMessage{N: 1, PN: 2, DHPub: []byte{3}, Ciphertext: []byte{4}}.marshal())
	f.Add(keyExchange{PKID: 1, SPKID: 2, IK: []byte{3}, EK: []byte{4}, Message: authMessage{MAC: []byte{5}, Message: []byte{6}}}.marshal())
	f.Fuzz(func(t *testing.T, b []byte) {
		if m, err := unmarshalOMEMOMessage(b); err == nil {
			if _, err := unmarshalOMEMOMessage(m.marshal()); err != nil {
				t.Errorf("re-decode: %v", err)
			}
		}
		_, _ = unmarshalAuthMessage(b)
		_, _ = unmarshalKeyExchange(b)
	})
}
