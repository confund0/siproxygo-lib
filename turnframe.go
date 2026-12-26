// SPDX-License-Identifier: AGPL-3.0-only

package bisat

import (
	"bufio"
	"encoding/binary"
	"errors"
	"io"
)

var errTURNAltServer = errors.New("turn: 300 try alternate")

const turnFrameMax = 20 + 0xFFFF

func turnFrameSize(h []byte) int {
	if h[0]&0xC0 == 0 {
		return 20 + int(binary.BigEndian.Uint16(h[2:4]))
	}
	n := int(binary.BigEndian.Uint16(h[2:4]))
	if r := n % 4; r != 0 {
		n += 4 - r
	}
	return 4 + n
}

func copyTURNFrames(dst io.Writer, src io.Reader) error {
	br := bufio.NewReaderSize(src, turnFrameMax)
	for {
		h, err := br.Peek(4)
		if err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
		n := turnFrameSize(h)
		frame, err := br.Peek(n)
		if err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
		if stunTryAlternate(frame) {
			return errTURNAltServer
		}
		if _, err := dst.Write(frame); err != nil {
			return err
		}
		if _, err := br.Discard(n); err != nil {
			return err
		}
	}
}

func stunTryAlternate(frame []byte) bool {
	if len(frame) < 20 || frame[0]&0xC0 != 0 {
		return false
	}
	typ := binary.BigEndian.Uint16(frame[0:2])
	if typ&0x0110 != 0x0110 {
		return false
	}
	for off := 20; off+4 <= len(frame); {
		attrType := binary.BigEndian.Uint16(frame[off : off+2])
		attrLen := int(binary.BigEndian.Uint16(frame[off+2 : off+4]))
		val := off + 4
		if val+attrLen > len(frame) {
			return false
		}
		if attrType == 0x0009 && attrLen >= 4 {
			class := frame[val+2] & 0x7
			number := frame[val+3]
			if int(class)*100+int(number) == 300 {
				return true
			}
		}
		pad := attrLen
		if r := pad % 4; r != 0 {
			pad += 4 - r
		}
		off = val + pad
	}
	return false
}
