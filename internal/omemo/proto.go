// SPDX-License-Identifier: AGPL-3.0-only

package omemo

import (
	"bytes"
	"encoding/binary"
	"math"
)

type omemoMessage struct {
	N, PN      uint32
	DHPub      []byte
	Ciphertext []byte
}

type authMessage struct {
	MAC, Message []byte
}

type keyExchange struct {
	PKID, SPKID uint32
	IK, EK      []byte
	Message     authMessage
}

const (
	wireVarint  = 0
	wireFixed64 = 1
	wireBytes   = 2
	wireFixed32 = 5
)

func appendUint32(b []byte, num uint64, v uint32) []byte {
	b = binary.AppendUvarint(b, num<<3|wireVarint)
	return binary.AppendUvarint(b, uint64(v))
}

func appendBytes(b []byte, num uint64, v []byte) []byte {
	b = binary.AppendUvarint(b, num<<3|wireBytes)
	b = binary.AppendUvarint(b, uint64(len(v)))
	return append(b, v...)
}

func (m omemoMessage) marshal() []byte {
	b := appendUint32(nil, 1, m.N)
	b = appendUint32(b, 2, m.PN)
	b = appendBytes(b, 3, m.DHPub)
	if m.Ciphertext != nil {
		b = appendBytes(b, 4, m.Ciphertext)
	}
	return b
}

func (m authMessage) marshal() []byte {
	return appendBytes(appendBytes(nil, 1, m.MAC), 2, m.Message)
}

func (m keyExchange) marshal() []byte {
	b := appendUint32(nil, 1, m.PKID)
	b = appendUint32(b, 2, m.SPKID)
	b = appendBytes(b, 3, m.IK)
	b = appendBytes(b, 4, m.EK)
	return appendBytes(b, 5, m.Message.marshal())
}

type field struct {
	num, typ uint64
	val      uint64
	data     []byte
}

func (f field) uint32() (uint32, error) {
	if f.typ != wireVarint || f.val > math.MaxUint32 {
		return 0, ErrMalformed
	}
	return uint32(f.val), nil
}

func (f field) bytes() ([]byte, error) {
	if f.typ != wireBytes {
		return nil, ErrMalformed
	}
	return bytes.Clone(f.data), nil
}

func parseFields(b []byte, fn func(field) error) error {
	for len(b) > 0 {
		tag, n := binary.Uvarint(b)
		if n <= 0 || tag>>3 == 0 {
			return ErrMalformed
		}
		b = b[n:]
		f := field{num: tag >> 3, typ: tag & 7}
		switch f.typ {
		case wireVarint:
			if f.val, n = binary.Uvarint(b); n <= 0 {
				return ErrMalformed
			}
			b = b[n:]
		case wireFixed64, wireFixed32:
			size := 8
			if f.typ == wireFixed32 {
				size = 4
			}
			if len(b) < size {
				return ErrMalformed
			}
			b = b[size:]
		case wireBytes:
			l, n := binary.Uvarint(b)
			if n <= 0 || l > uint64(len(b)-n) {
				return ErrMalformed
			}
			f.data, b = b[n:n+int(l)], b[n+int(l):]
		default:
			return ErrMalformed
		}
		if err := fn(f); err != nil {
			return err
		}
	}
	return nil
}

func parseMessage(b []byte, required uint64, set func(field) error) error {
	var seen uint64
	err := parseFields(b, func(f field) error {
		seen |= 1 << f.num
		return set(f)
	})
	if err == nil && seen&required != required {
		err = ErrMalformed
	}
	return err
}

func unmarshalOMEMOMessage(b []byte) (m omemoMessage, err error) {
	err = parseMessage(b, 1<<1|1<<2|1<<3, func(f field) error {
		var err error
		switch f.num {
		case 1:
			m.N, err = f.uint32()
		case 2:
			m.PN, err = f.uint32()
		case 3:
			m.DHPub, err = f.bytes()
		case 4:
			m.Ciphertext, err = f.bytes()
		}
		return err
	})
	return m, err
}

func unmarshalAuthMessage(b []byte) (m authMessage, err error) {
	err = parseMessage(b, 1<<1|1<<2, func(f field) error {
		var err error
		switch f.num {
		case 1:
			m.MAC, err = f.bytes()
		case 2:
			m.Message, err = f.bytes()
		}
		return err
	})
	return m, err
}

func unmarshalKeyExchange(b []byte) (m keyExchange, err error) {
	err = parseMessage(b, 1<<1|1<<2|1<<3|1<<4|1<<5, func(f field) error {
		var err error
		switch f.num {
		case 1:
			m.PKID, err = f.uint32()
		case 2:
			m.SPKID, err = f.uint32()
		case 3:
			m.IK, err = f.bytes()
		case 4:
			m.EK, err = f.bytes()
		case 5:
			if f.typ != wireBytes {
				return ErrMalformed
			}
			m.Message, err = unmarshalAuthMessage(f.data)
		}
		return err
	})
	return m, err
}
