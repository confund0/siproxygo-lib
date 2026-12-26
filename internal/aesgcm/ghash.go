// Copyright 2024 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in internal/xmpp/LICENSE-GO.
//
// Adapted from Go 1.27 crypto/internal/fips140/aes/gcm/ghash.go: the
// multiplication math (ghashMul, the per-block fold and reduction) is
// copied; the ghash function is turned into an incremental state (block
// by block, with the final padding and length block done in Sum) so a
// large file can be hashed without holding it all in memory.

package aesgcm

import "encoding/binary"

const gcmBlockSize = 16

func ghashMul(x, y uint32) uint64 {

	var xm, ym [4]uint32
	var z [4]uint64

	for i := range 4 {
		xm[i] = x & (0x11111111 << i)
		ym[i] = y & (0x11111111 << i)
	}

	for i := range 4 {
		z[i] = (uint64(xm[0]) * uint64(ym[i])) ^ (uint64(xm[1]) * uint64(ym[(i+3)%4])) ^ (uint64(xm[2]) * uint64(ym[(i+2)%4])) ^ (uint64(xm[3]) * uint64(ym[(i+1)%4]))
		z[i] &= 0x1111111111111111 << i
	}

	return z[0] | z[1] | z[2] | z[3]
}

type ghash struct {
	h       [4]uint32
	y       [4]uint32
	buf     [gcmBlockSize]byte
	bufLen  int
	byteLen uint64
}

func newGHASH(h *[16]byte) *ghash {
	g := &ghash{}
	for i := range 4 {
		g.h[3-i] = binary.BigEndian.Uint32(h[i*4 : (i*4)+4])
	}
	return g
}

func (g *ghash) block(block *[gcmBlockSize]byte) {

	y, h := &g.y, &g.h
	for i := range 4 {
		y[3-i] ^= binary.BigEndian.Uint32(block[i*4 : (i*4)+4])
	}

	var zLo, zHi, zSum [3]uint64

	zLo[0] = ghashMul(y[0], h[0])
	zHi[0] = ghashMul(y[1], h[1])
	zSum[0] = ghashMul(y[0]^y[1], h[0]^h[1])

	zLo[1] = ghashMul(y[2], h[2])
	zHi[1] = ghashMul(y[3], h[3])
	zSum[1] = ghashMul(y[2]^y[3], h[2]^h[3])

	zLo[2] = ghashMul(y[0]^y[2], h[0]^h[2])
	zHi[2] = ghashMul(y[1]^y[3], h[1]^h[3])
	zSum[2] = ghashMul((y[0]^y[2])^(y[1]^y[3]), (h[0]^h[2])^(h[1]^h[3]))

	var result [3][2]uint64
	for i := range 3 {
		mid := zSum[i] ^ zLo[i] ^ zHi[i]

		result[i][0] = zLo[i] ^ (mid << 32)

		result[i][1] = zHi[i] ^ (mid >> 32)
	}

	result[2][0] ^= result[0][0] ^ result[1][0]
	result[2][1] ^= result[0][1] ^ result[1][1]

	result[0][1] ^= result[2][0]

	result[1][0] ^= result[2][1]

	var z [4]uint64
	z[0] = result[0][0] << 1
	z[1] = (result[0][1] << 1) | (result[0][0] >> 63)
	z[2] = (result[1][0] << 1) | (result[0][1] >> 63)
	z[3] = (result[1][1] << 1) | (result[1][0] >> 63)

	for i := range 2 {
		lw := z[i]

		z[i+2] ^= lw ^ (lw >> 1) ^ (lw >> 2) ^ (lw >> 7)

		z[i+1] ^= (lw << 63) ^ (lw << 62) ^ (lw << 57)
	}

	y[0], y[1], y[2], y[3] = uint32(z[2]), uint32(z[2]>>32), uint32(z[3]), uint32(z[3]>>32)
}

func (g *ghash) Update(data []byte) {
	g.byteLen += uint64(len(data))
	if g.bufLen > 0 {
		n := copy(g.buf[g.bufLen:], data)
		g.bufLen += n
		data = data[n:]
		if g.bufLen < gcmBlockSize {
			return
		}
		g.block(&g.buf)
		g.bufLen = 0
	}
	for len(data) >= gcmBlockSize {
		var block [gcmBlockSize]byte
		copy(block[:], data[:gcmBlockSize])
		g.block(&block)
		data = data[gcmBlockSize:]
	}
	g.bufLen = copy(g.buf[:], data)
}

func (g *ghash) Sum() [gcmBlockSize]byte {
	if g.bufLen > 0 {
		for i := g.bufLen; i < gcmBlockSize; i++ {
			g.buf[i] = 0
		}
		g.block(&g.buf)
		g.bufLen = 0
	}
	var lenBlock [gcmBlockSize]byte
	binary.BigEndian.PutUint64(lenBlock[8:], g.byteLen*8)
	g.block(&lenBlock)

	var out [gcmBlockSize]byte
	for i := range 4 {
		binary.BigEndian.PutUint32(out[i*4:(i*4)+4], g.y[3-i])
	}
	return out
}
