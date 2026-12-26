// SPDX-License-Identifier: AGPL-3.0-only

package aesgcm

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"testing"
	"testing/iotest"
)

func roundTrip(t *testing.T, key, iv, plaintext []byte, aead cipher.AEAD) {
	t.Helper()
	want := aead.Seal(nil, iv, plaintext, nil)

	r, err := EncryptReader(bytes.NewReader(plaintext), key, iv)
	if err != nil {
		t.Fatalf("EncryptReader: %v", err)
	}
	got, err := io.ReadAll(r)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("ciphertext+tag differs from stdlib GCM (len got=%d want=%d)", len(got), len(want))
	}

	var out bytes.Buffer
	dw, err := DecryptWriter(&out, key, iv)
	if err != nil {
		t.Fatalf("DecryptWriter: %v", err)
	}
	if _, err := dw.Write(got); err != nil {
		t.Fatalf("write: %v", err)
	}
	if err := dw.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	if !bytes.Equal(out.Bytes(), plaintext) {
		t.Fatal("decrypted plaintext differs")
	}
}

func randBytes(t *testing.T, n int) []byte {
	t.Helper()
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return b
}

func TestXEP0454_3_MatchesStdlibGCM(t *testing.T) {
	for _, size := range []int{0, 1, 15, 16, 17, 1 << 20} {
		key := randBytes(t, 32)
		iv := randBytes(t, 12)
		plaintext := randBytes(t, size)

		block, err := aes.NewCipher(key)
		if err != nil {
			t.Fatal(err)
		}
		aead, err := cipher.NewGCM(block)
		if err != nil {
			t.Fatal(err)
		}
		roundTrip(t, key, iv, plaintext, aead)
	}
}

func TestAESGCM_MatchesStdlibGCM16ByteIV(t *testing.T) {
	for _, size := range []int{0, 1, 16, 17, 1 << 16} {
		key := randBytes(t, 32)
		iv := randBytes(t, 16)
		plaintext := randBytes(t, size)

		block, err := aes.NewCipher(key)
		if err != nil {
			t.Fatal(err)
		}
		aead, err := cipher.NewGCMWithNonceSize(block, 16)
		if err != nil {
			t.Fatal(err)
		}
		roundTrip(t, key, iv, plaintext, aead)
	}
}

func TestAESGCM_AES128RoundTrip(t *testing.T) {
	for _, size := range []int{0, 1, 15, 16, 17, 1 << 16} {
		key := randBytes(t, 16)
		iv := randBytes(t, 12)
		plaintext := randBytes(t, size)

		block, err := aes.NewCipher(key)
		if err != nil {
			t.Fatal(err)
		}
		aead, err := cipher.NewGCM(block)
		if err != nil {
			t.Fatal(err)
		}
		roundTrip(t, key, iv, plaintext, aead)
	}
}

func TestAESGCM_AES128BadTag(t *testing.T) {
	key, iv := randBytes(t, 16), randBytes(t, 12)
	plaintext := randBytes(t, 100)
	r, err := EncryptReader(bytes.NewReader(plaintext), key, iv)
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}
	sealed[len(sealed)-1] ^= 0x01

	var out bytes.Buffer
	dw, err := DecryptWriter(&out, key, iv)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := dw.Write(sealed); err != nil {
		t.Fatal(err)
	}
	if err := dw.Close(); !errors.Is(err, ErrAuth) {
		t.Fatalf("Close = %v, want ErrAuth", err)
	}
}

func TestAESGCM_CounterWrap32Bit(t *testing.T) {
	key := randBytes(t, 32)
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}

	var j0 [16]byte
	copy(j0[:12], []byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12})
	binary.BigEndian.PutUint32(j0[12:], 0xfffffffe)

	c := newCTR(block, j0)
	plaintext := randBytes(t, 2*gcmBlockSize)
	got := make([]byte, len(plaintext))
	if _, err := c.XORKeyStream(got, plaintext); err != nil {
		t.Fatal(err)
	}

	counter1 := j0
	binary.BigEndian.PutUint32(counter1[12:], 0xffffffff)
	counter2 := j0
	binary.BigEndian.PutUint32(counter2[12:], 0x00000000)

	var ks1, ks2 [16]byte
	block.Encrypt(ks1[:], counter1[:])
	block.Encrypt(ks2[:], counter2[:])
	want := make([]byte, 2*gcmBlockSize)
	for i := 0; i < gcmBlockSize; i++ {
		want[i] = plaintext[i] ^ ks1[i]
		want[gcmBlockSize+i] = plaintext[gcmBlockSize+i] ^ ks2[i]
	}

	if !bytes.Equal(got, want) {
		t.Fatal("keystream after the 32-bit wrap does not match a manual AES block at counter 0")
	}
}

func TestAESGCMDecryptWriterShortBody(t *testing.T) {
	for _, n := range []int{0, 1, 15} {
		key, iv := randBytes(t, 32), randBytes(t, 12)
		var out bytes.Buffer
		dw, err := DecryptWriter(&out, key, iv)
		if err != nil {
			t.Fatal(err)
		}
		if n > 0 {
			if _, err := dw.Write(randBytes(t, n)); err != nil {
				t.Fatal(err)
			}
		}
		if err := dw.Close(); !errors.Is(err, ErrAuth) {
			t.Fatalf("n=%d: Close = %v, want ErrAuth", n, err)
		}
	}
}

func TestAESGCM_DecryptWriterTamperedTag(t *testing.T) {
	key, iv := randBytes(t, 32), randBytes(t, 12)
	plaintext := randBytes(t, 100)
	r, err := EncryptReader(bytes.NewReader(plaintext), key, iv)
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}

	for _, flip := range []int{0, len(sealed) / 2, len(sealed) - 1} {
		tampered := bytes.Clone(sealed)
		tampered[flip] ^= 0x01

		var out bytes.Buffer
		dw, err := DecryptWriter(&out, key, iv)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := dw.Write(tampered); err != nil {
			t.Fatal(err)
		}
		if err := dw.Close(); !errors.Is(err, ErrAuth) {
			t.Fatalf("flip at %d: Close = %v, want ErrAuth", flip, err)
		}
	}
}

func TestAESGCM_WriteOddChunkSizes(t *testing.T) {
	key, iv := randBytes(t, 32), randBytes(t, 12)
	plaintext := randBytes(t, 1000)
	r, err := EncryptReader(bytes.NewReader(plaintext), key, iv)
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}

	var out bytes.Buffer
	dw, err := DecryptWriter(&out, key, iv)
	if err != nil {
		t.Fatal(err)
	}
	chunkSizes := []int{1, 3, 5, 7, 9, 11, 13}
	pos, ci := 0, 0
	for pos < len(sealed) {
		n := chunkSizes[ci%len(chunkSizes)]
		ci++
		if pos+n > len(sealed) {
			n = len(sealed) - pos
		}
		if _, err := dw.Write(sealed[pos : pos+n]); err != nil {
			t.Fatal(err)
		}
		pos += n
	}
	if err := dw.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if !bytes.Equal(out.Bytes(), plaintext) {
		t.Fatal("plaintext differs after odd-sized writes")
	}
}

func TestAESGCM_DecryptWriterCloseIsIdempotent(t *testing.T) {
	key, iv := randBytes(t, 32), randBytes(t, 12)
	plaintext := randBytes(t, 50)
	r, err := EncryptReader(bytes.NewReader(plaintext), key, iv)
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}

	var out bytes.Buffer
	dw, err := DecryptWriter(&out, key, iv)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := dw.Write(sealed); err != nil {
		t.Fatal(err)
	}
	first := dw.Close()
	if first != nil {
		t.Fatalf("first Close = %v, want nil", first)
	}
	if second := dw.Close(); second != first {
		t.Fatalf("second Close = %v, want the first result (%v)", second, first)
	}
}

type errAfterWriter struct {
	calls int
	err   error
}

func (w *errAfterWriter) Write([]byte) (int, error) {
	w.calls++
	return 0, w.err
}

func TestAESGCM_DecryptWriterStopsAfterWriteError(t *testing.T) {
	key, iv := randBytes(t, 32), randBytes(t, 12)
	wantErr := errors.New("boom")
	ew := &errAfterWriter{err: wantErr}

	dw, err := DecryptWriter(ew, key, iv)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := dw.Write(randBytes(t, 3*gcmBlockSize)); !errors.Is(err, wantErr) {
		t.Fatalf("Write = %v, want %v", err, wantErr)
	}
	if ew.calls != 1 {
		t.Fatalf("underlying Write calls = %d, want 1", ew.calls)
	}
	if _, err := dw.Write(randBytes(t, 5)); !errors.Is(err, wantErr) {
		t.Fatalf("second Write = %v, want the sticky %v", err, wantErr)
	}
	if err := dw.Close(); !errors.Is(err, wantErr) {
		t.Fatalf("Close = %v, want the sticky %v", err, wantErr)
	}
	if ew.calls != 1 {
		t.Fatalf("underlying Write calls after the retry = %d, want still 1 (no reprocessing)", ew.calls)
	}
}

func TestAESGCM_EncryptReaderShortReads(t *testing.T) {
	key, iv := randBytes(t, 32), randBytes(t, 12)
	plaintext := randBytes(t, 37)

	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	want := aead.Seal(nil, iv, plaintext, nil)

	src := iotest.DataErrReader(iotest.OneByteReader(bytes.NewReader(plaintext)))
	r, err := EncryptReader(src, key, iv)
	if err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatal("ciphertext+tag differs from stdlib GCM with short reads")
	}
}

func TestAESGCM_EncryptReaderTooMuchData(t *testing.T) {
	key, iv := randBytes(t, 32), randBytes(t, 12)
	block, j0, h, err := setup(key, iv)
	if err != nil {
		t.Fatal(err)
	}
	c := newCTR(block, j0)
	c.blocks = maxCTRBlocks - 1

	var tagMask [16]byte
	block.Encrypt(tagMask[:], j0[:])
	er := &encryptReader{
		r:       bytes.NewReader(randBytes(t, 3*gcmBlockSize)),
		ctr:     c,
		gh:      newGHASH(&h),
		tagMask: tagMask,
	}

	if _, err := er.Read(make([]byte, 3*gcmBlockSize)); !errors.Is(err, errTooMuchData) {
		t.Fatalf("Read = %v, want errTooMuchData", err)
	}
}

func TestAESGCM_DecryptWriterTooMuchData(t *testing.T) {
	key, iv := randBytes(t, 32), randBytes(t, 12)
	block, j0, h, err := setup(key, iv)
	if err != nil {
		t.Fatal(err)
	}
	c := newCTR(block, j0)
	c.blocks = maxCTRBlocks - 1

	var tagMask [16]byte
	block.Encrypt(tagMask[:], j0[:])
	var out bytes.Buffer
	dw := &decryptWriter{
		w:       &out,
		ctr:     c,
		gh:      newGHASH(&h),
		tagMask: tagMask,
	}

	if _, err := dw.Write(randBytes(t, 4*gcmBlockSize)); !errors.Is(err, errTooMuchData) {
		t.Fatalf("Write = %v, want errTooMuchData", err)
	}
}
