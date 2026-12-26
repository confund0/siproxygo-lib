// SPDX-License-Identifier: AGPL-3.0-only

package aesgcm

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"io"
)

var ErrAuth = errors.New("aesgcm: tag mismatch")

var errTooMuchData = errors.New("aesgcm: too much data for one key and iv")

const maxCTRBlocks = (1 << 32) - 2

func setup(key, iv []byte) (block cipher.Block, j0, h [16]byte, err error) {
	if len(key) != 16 && len(key) != 32 {
		return nil, j0, h, errors.New("aesgcm: key must be 16 or 32 bytes")
	}
	if len(iv) != 12 && len(iv) != 16 {
		return nil, j0, h, errors.New("aesgcm: iv must be 12 or 16 bytes")
	}
	block, err = aes.NewCipher(key)
	if err != nil {
		return nil, j0, h, err
	}
	block.Encrypt(h[:], h[:])
	if len(iv) == 12 {
		copy(j0[:12], iv)
		j0[15] = 1
	} else {
		g := newGHASH(&h)
		g.Update(iv)
		j0 = g.Sum()
	}
	return block, j0, h, nil
}

func inc32(b *[16]byte) {
	v := binary.BigEndian.Uint32(b[12:16]) + 1
	binary.BigEndian.PutUint32(b[12:16], v)
}

type ctr struct {
	block  cipher.Block
	ctr    [16]byte
	ks     [16]byte
	ksUsed int
	blocks uint64
}

func newCTR(block cipher.Block, j0 [16]byte) *ctr {
	c := &ctr{block: block, ctr: j0, ksUsed: gcmBlockSize}
	inc32(&c.ctr)
	return c
}

func (c *ctr) XORKeyStream(dst, src []byte) (int, error) {
	done := 0
	for len(src) > 0 {
		if c.ksUsed == gcmBlockSize {
			if c.blocks >= maxCTRBlocks {
				return done, errTooMuchData
			}
			c.block.Encrypt(c.ks[:], c.ctr[:])
			inc32(&c.ctr)
			c.blocks++
			c.ksUsed = 0
		}
		n := len(src)
		if avail := gcmBlockSize - c.ksUsed; n > avail {
			n = avail
		}
		for i := 0; i < n; i++ {
			dst[i] = src[i] ^ c.ks[c.ksUsed+i]
		}
		c.ksUsed += n
		done += n
		dst = dst[n:]
		src = src[n:]
	}
	return done, nil
}

func EncryptReader(r io.Reader, key, iv []byte) (io.Reader, error) {
	block, j0, h, err := setup(key, iv)
	if err != nil {
		return nil, err
	}
	var tagMask [16]byte
	block.Encrypt(tagMask[:], j0[:])
	return &encryptReader{
		r:       r,
		ctr:     newCTR(block, j0),
		gh:      newGHASH(&h),
		tagMask: tagMask,
	}, nil
}

type encryptReader struct {
	r       io.Reader
	ctr     *ctr
	gh      *ghash
	tagMask [16]byte
	tag     []byte
	tagOff  int
}

func (e *encryptReader) Read(p []byte) (int, error) {
	if e.tag != nil {
		if e.tagOff >= len(e.tag) {
			return 0, io.EOF
		}
		n := copy(p, e.tag[e.tagOff:])
		e.tagOff += n
		return n, nil
	}
	if len(p) == 0 {
		return 0, nil
	}
	n, err := e.r.Read(p)
	if n > 0 {
		if _, xerr := e.ctr.XORKeyStream(p[:n], p[:n]); xerr != nil {

			return 0, xerr
		}
		e.gh.Update(p[:n])
	}
	if err == io.EOF {
		s := e.gh.Sum()
		tag := make([]byte, gcmBlockSize)
		for i := range tag {
			tag[i] = s[i] ^ e.tagMask[i]
		}
		e.tag = tag
		err = nil
	}
	return n, err
}

func DecryptWriter(w io.Writer, key, iv []byte) (io.WriteCloser, error) {
	block, j0, h, err := setup(key, iv)
	if err != nil {
		return nil, err
	}
	var tagMask [16]byte
	block.Encrypt(tagMask[:], j0[:])
	return &decryptWriter{
		w:       w,
		ctr:     newCTR(block, j0),
		gh:      newGHASH(&h),
		tagMask: tagMask,
	}, nil
}

type decryptWriter struct {
	w        io.Writer
	ctr      *ctr
	gh       *ghash
	tagMask  [16]byte
	tail     []byte
	err      error
	closed   bool
	closeErr error
}

func (d *decryptWriter) Write(p []byte) (int, error) {
	if d.err != nil {
		return 0, d.err
	}
	d.tail = append(d.tail, p...)
	if len(d.tail) <= gcmBlockSize {
		return len(p), nil
	}
	flush := d.tail[:len(d.tail)-gcmBlockSize]
	if err := d.process(flush); err != nil {
		d.err = err
		return len(p), err
	}
	d.tail = append(d.tail[:0], d.tail[len(flush):]...)
	return len(p), nil
}

func (d *decryptWriter) process(ciphertext []byte) error {
	if len(ciphertext) == 0 {
		return nil
	}
	d.gh.Update(ciphertext)
	pt := make([]byte, len(ciphertext))
	n, err := d.ctr.XORKeyStream(pt, ciphertext)
	if err != nil {
		return err
	}
	_, err = d.w.Write(pt[:n])
	return err
}

func (d *decryptWriter) Close() error {
	if d.closed {
		return d.closeErr
	}
	d.closed = true
	if d.err != nil {
		d.closeErr = d.err
		return d.closeErr
	}
	if len(d.tail) < gcmBlockSize {
		d.closeErr = ErrAuth
		return d.closeErr
	}
	ciphertext := d.tail[:len(d.tail)-gcmBlockSize]
	tag := d.tail[len(d.tail)-gcmBlockSize:]
	if err := d.process(ciphertext); err != nil {
		d.closeErr = err
		return d.closeErr
	}
	s := d.gh.Sum()
	want := make([]byte, gcmBlockSize)
	for i := range want {
		want[i] = s[i] ^ d.tagMask[i]
	}
	if subtle.ConstantTimeCompare(want, tag) != 1 {
		d.closeErr = ErrAuth
	}
	return d.closeErr
}
