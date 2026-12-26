// SPDX-License-Identifier: AGPL-3.0-only

package bisat

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/confund0/siproxygo-lib/internal/aesgcm"
)

func downloadClient(t *testing.T, srv *httptest.Server) *Client {
	t.Helper()
	cfg := testConfig()
	cfg.HTTPClient = srv.Client()
	c, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func downloadClientLogged(t *testing.T, srv *httptest.Server, buf *logBuf) *Client {
	t.Helper()
	cfg := testConfig()
	cfg.HTTPClient = srv.Client()
	cfg.Logger = slog.New(slog.NewTextHandler(buf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	c, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestXEP0447_3_2_Download(t *testing.T) {
	t.Parallel()
	data := []byte("hello download")
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write(data)
	}))
	defer srv.Close()
	c := downloadClient(t, srv)
	var buf bytes.Buffer
	n, err := c.Download(context.Background(), SharedFile{URLs: []string{srv.URL + "/f.bin"}, Size: int64(len(data))}, &buf)
	if err != nil {
		t.Fatal(err)
	}
	if n != int64(len(data)) || !bytes.Equal(buf.Bytes(), data) {
		t.Fatalf("Download: n=%d body=%q, want %d matching bytes", n, buf.Bytes(), len(data))
	}
}

func TestXEP0447_6_DownloadHTTPSOnly(t *testing.T) {
	t.Parallel()
	t.Run("HTTPRefused", func(t *testing.T) {
		t.Parallel()
		c, err := New(testConfig())
		if err != nil {
			t.Fatal(err)
		}
		var buf bytes.Buffer
		_, err = c.Download(context.Background(), SharedFile{URLs: []string{"http://example.net/f.bin"}}, &buf)
		if !errors.Is(err, ErrNoSource) {
			t.Fatalf("err %v, want ErrNoSource", err)
		}
	})
	t.Run("RedirectToHTTPRefused", func(t *testing.T) {
		t.Parallel()
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Location", "http://evil.example/secret-path?token=TOPSECRET")
			w.WriteHeader(http.StatusFound)
		}))
		defer srv.Close()
		var logs logBuf
		c := downloadClientLogged(t, srv, &logs)
		var buf bytes.Buffer
		_, err := c.Download(context.Background(), SharedFile{URLs: []string{srv.URL + "/f.bin"}}, &buf)
		if !errors.Is(err, errNonHTTPSRedirect) {
			t.Fatalf("err %v, want errNonHTTPSRedirect", err)
		}
		if strings.Contains(err.Error(), "TOPSECRET") || strings.Contains(logs.String(), "TOPSECRET") {
			t.Fatalf("err or log names the redirect target (its token):\nerr: %v\nlog: %s", err, logs.String())
		}
	})

	t.Run("BadLocationHeader", func(t *testing.T) {
		t.Parallel()
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Location", "https://example.net/%zz?token=TOPSECRET")
			w.WriteHeader(http.StatusFound)
		}))
		defer srv.Close()
		var logs logBuf
		c := downloadClientLogged(t, srv, &logs)
		var buf bytes.Buffer
		_, err := c.Download(context.Background(), SharedFile{URLs: []string{srv.URL + "/f.bin"}}, &buf)
		if !errors.Is(err, errRequestFailed) {
			t.Fatalf("err %v, want errRequestFailed", err)
		}
		if strings.Contains(err.Error(), "TOPSECRET") || strings.Contains(logs.String(), "TOPSECRET") {
			t.Fatalf("err or log names the bad Location header (its token):\nerr: %v\nlog: %s", err, logs.String())
		}
	})
}

func TestXEP0447_6_DownloadHashMismatch(t *testing.T) {
	t.Parallel()
	data := []byte("some file content")
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write(data)
	}))
	defer srv.Close()
	c := downloadClient(t, srv)
	f := SharedFile{URLs: []string{srv.URL + "/f.bin"}, Hashes: map[string][]byte{"sha-256": make([]byte, 32)}}
	var buf bytes.Buffer
	n, err := c.Download(context.Background(), f, &buf)
	if !errors.Is(err, ErrFileMismatch) {
		t.Fatalf("err %v, want ErrFileMismatch", err)
	}
	if n != int64(len(data)) || !bytes.Equal(buf.Bytes(), data) {
		t.Fatalf("Download on hash mismatch: n=%d body=%q, want %d bytes already in w", n, buf.Bytes(), len(data))
	}
}

func TestXEP0454_DownloadBadTag(t *testing.T) {
	t.Parallel()
	key := make([]byte, 32)
	iv := make([]byte, 12)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	if _, err := rand.Read(iv); err != nil {
		t.Fatal(err)
	}
	plain := []byte("secret file bytes")
	er, err := aesgcm.EncryptReader(bytes.NewReader(plain), key, iv)
	if err != nil {
		t.Fatal(err)
	}
	ct, err := io.ReadAll(er)
	if err != nil {
		t.Fatal(err)
	}
	ct[len(ct)-1] ^= 0xff
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write(ct)
	}))
	defer srv.Close()
	var logs logBuf
	c := downloadClientLogged(t, srv, &logs)
	fragment := hex.EncodeToString(append(iv, key...))
	u := "aesgcm://" + strings.TrimPrefix(srv.URL, "https://") + "/f.bin#" + fragment
	var buf bytes.Buffer
	n, err := c.Download(context.Background(), SharedFile{URLs: []string{u}}, &buf)
	if !errors.Is(err, ErrFileMismatch) {
		t.Fatalf("err %v, want ErrFileMismatch", err)
	}
	if n != int64(len(plain)) || !bytes.Equal(buf.Bytes(), plain) {
		t.Fatalf("Download on bad tag: n=%d body=%q, want the plaintext already written", n, buf.Bytes())
	}
	if strings.Contains(err.Error(), fragment) || strings.Contains(logs.String(), fragment) ||
		strings.Contains(err.Error(), u) || strings.Contains(logs.String(), u) {
		t.Fatalf("err or log names the url or its fragment (the key):\nerr: %v\nlog: %s", err, logs.String())
	}
}

func TestXEP0454_DownloadGoodTag(t *testing.T) {
	t.Parallel()
	key := make([]byte, 32)
	iv := make([]byte, 12)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	if _, err := rand.Read(iv); err != nil {
		t.Fatal(err)
	}
	plain := []byte("secret file bytes, this time untouched")
	er, err := aesgcm.EncryptReader(bytes.NewReader(plain), key, iv)
	if err != nil {
		t.Fatal(err)
	}
	ct, err := io.ReadAll(er)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write(ct)
	}))
	defer srv.Close()
	c := downloadClient(t, srv)
	u := "aesgcm://" + strings.TrimPrefix(srv.URL, "https://") + "/f.bin#" + hex.EncodeToString(append(iv, key...))
	var buf bytes.Buffer
	n, err := c.Download(context.Background(), SharedFile{URLs: []string{u}, Size: int64(len(plain))}, &buf)
	if err != nil {
		t.Fatal(err)
	}
	if n != int64(len(plain)) || !bytes.Equal(buf.Bytes(), plain) {
		t.Fatalf("Download: n=%d body=%q, want %d matching bytes", n, buf.Bytes(), len(plain))
	}
}

func TestXEP0447_6_DownloadHashUnknownAlgoSkipped(t *testing.T) {
	t.Parallel()
	data := []byte("some file content")
	sum := sha256.Sum256(data)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write(data)
	}))
	defer srv.Close()
	c := downloadClient(t, srv)
	f := SharedFile{URLs: []string{srv.URL + "/f.bin"}, Hashes: map[string][]byte{
		"sha-256":    sum[:],
		"blake3-256": []byte("not a known algo, skipped"),
	}}
	var buf bytes.Buffer
	n, err := c.Download(context.Background(), f, &buf)
	if err != nil {
		t.Fatal(err)
	}
	if n != int64(len(data)) || !bytes.Equal(buf.Bytes(), data) {
		t.Fatalf("Download: n=%d body=%q, want %d matching bytes", n, buf.Bytes(), len(data))
	}
}

func TestXEP0447_DownloadStatusError(t *testing.T) {
	t.Parallel()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()
	c := downloadClient(t, srv)
	var buf bytes.Buffer
	n, err := c.Download(context.Background(), SharedFile{URLs: []string{srv.URL + "/f.bin"}}, &buf)
	if err == nil {
		t.Fatal("Download: nil, want a status error")
	}
	var se *HTTPStatusError
	if !errors.As(err, &se) || se.Code != http.StatusNotFound {
		t.Fatalf("Download error: %v, want errors.As *HTTPStatusError{Code: 404}", err)
	}
	if want := "bisat: download: status 404 Not Found"; err.Error() != want {
		t.Fatalf("Download error text: %q, want %q", err.Error(), want)
	}
	if n != 0 || buf.Len() != 0 {
		t.Fatalf("Download on a non-2xx status: n=%d body=%q, want nothing written", n, buf.Bytes())
	}
}

func TestXEP0447_DownloadStatusUnknownCode(t *testing.T) {
	t.Parallel()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(599)
	}))
	defer srv.Close()
	c := downloadClient(t, srv)
	var buf bytes.Buffer
	_, err := c.Download(context.Background(), SharedFile{URLs: []string{srv.URL + "/f.bin"}}, &buf)
	if err == nil {
		t.Fatal("Download: nil, want a status error")
	}
	var se *HTTPStatusError
	if !errors.As(err, &se) || se.Code != 599 {
		t.Fatalf("Download error: %v, want errors.As *HTTPStatusError{Code: 599}", err)
	}
	if want := ": status 599"; !strings.HasSuffix(err.Error(), want) {
		t.Fatalf("Download error text: %q, want suffix %q", err.Error(), want)
	}
}

func TestXEP0454_Fragment44And48(t *testing.T) {
	t.Parallel()
	raw44 := make([]byte, 44)
	raw48 := make([]byte, 48)
	for i := range raw44 {
		raw44[i] = byte(i)
	}
	for i := range raw48 {
		raw48[i] = byte(i + 1)
	}
	for _, raw := range [][]byte{raw44, raw48} {
		u := "aesgcm://example.net/f.bin#" + hex.EncodeToString(raw)
		get, iv, key, ok := parseAesgcmURL(u)
		if !ok {
			t.Fatalf("parseAesgcmURL(%q): ok=false, want true", u)
		}
		if get != "https://example.net/f.bin" {
			t.Fatalf("get %q, want https://example.net/f.bin", get)
		}
		wantIV, wantKey := raw[:len(raw)-32], raw[len(raw)-32:]
		if !bytes.Equal(iv, wantIV) || !bytes.Equal(key, wantKey) {
			t.Fatalf("iv=%x key=%x, want iv=%x key=%x", iv, key, wantIV, wantKey)
		}
	}

	for _, u := range []string{
		"aesgcm://example.net/f.bin#" + hex.EncodeToString(make([]byte, 40)),
		"https://example.net/f.bin#" + hex.EncodeToString(raw44),
	} {
		if _, _, _, ok := parseAesgcmURL(u); ok {
			t.Fatalf("parseAesgcmURL(%q): ok=true, want false", u)
		}
	}
}

func TestDownloadSizeMismatch(t *testing.T) {
	t.Parallel()
	data := []byte("short")
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write(data)
	}))
	defer srv.Close()
	c := downloadClient(t, srv)
	f := SharedFile{URLs: []string{srv.URL + "/f.bin"}, Size: int64(len(data)) + 100}
	var buf bytes.Buffer
	n, err := c.Download(context.Background(), f, &buf)
	if !errors.Is(err, ErrFileMismatch) {
		t.Fatalf("err %v, want ErrFileMismatch", err)
	}
	if n != int64(len(data)) || !bytes.Equal(buf.Bytes(), data) {
		t.Fatalf("Download on size mismatch: n=%d body=%q, want %d bytes already in w", n, buf.Bytes(), len(data))
	}
}
