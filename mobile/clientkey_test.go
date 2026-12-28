// SPDX-License-Identifier: AGPL-3.0-only

package mobile

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"errors"
	"fmt"
	"net"
	"path/filepath"
	"testing"
	"time"
)

type fakeClientKey struct {
	der      []byte
	chainErr error
}

func (k *fakeClientKey) ChainDER() ([]byte, error)                             { return k.der, k.chainErr }
func (k *fakeClientKey) Sign(message []byte, algorithm string) ([]byte, error) { return nil, nil }

func TestMobile_ClientKeyJavaAlg(t *testing.T) {
	ecPub := &ecdsa.PublicKey{}
	rsaPub := &rsa.PublicKey{}

	t.Run("ec sha256", func(t *testing.T) {
		got, err := javaAlg(ecPub, crypto.SHA256)
		if err != nil {
			t.Fatalf("javaAlg: %v", err)
		}
		if got != "SHA256withECDSA" {
			t.Fatalf("got %q, want SHA256withECDSA", got)
		}
	})

	t.Run("rsa pss equals hash", func(t *testing.T) {
		opts := &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash, Hash: crypto.SHA256}
		got, err := javaAlg(rsaPub, opts)
		if err != nil {
			t.Fatalf("javaAlg: %v", err)
		}
		if got != "SHA256withRSA/PSS" {
			t.Fatalf("got %q, want SHA256withRSA/PSS", got)
		}
	})

	t.Run("rsa pss salt length 0 unsupported", func(t *testing.T) {
		opts := &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthAuto, Hash: crypto.SHA256}
		if _, err := javaAlg(rsaPub, opts); err == nil {
			t.Fatal("want an error for PSS salt length 0 (PSSSaltLengthAuto)")
		}
	})

	t.Run("rsa pss salt length equals hash size", func(t *testing.T) {
		opts := &rsa.PSSOptions{SaltLength: 32, Hash: crypto.SHA256}
		got, err := javaAlg(rsaPub, opts)
		if err != nil {
			t.Fatalf("javaAlg: %v", err)
		}
		if got != "SHA256withRSA/PSS" {
			t.Fatalf("got %q, want SHA256withRSA/PSS", got)
		}
	})

	t.Run("rsa pkcs1v15 sha384", func(t *testing.T) {
		got, err := javaAlg(rsaPub, crypto.SHA384)
		if err != nil {
			t.Fatalf("javaAlg: %v", err)
		}
		if got != "SHA384withRSA" {
			t.Fatalf("got %q, want SHA384withRSA", got)
		}
	})

	t.Run("sha1 unsupported", func(t *testing.T) {
		if _, err := javaAlg(rsaPub, crypto.SHA1); err == nil {
			t.Fatal("want an error for SHA-1")
		}
	})

	t.Run("ed25519 key unsupported", func(t *testing.T) {
		if _, err := javaAlg(ed25519.PublicKey{}, crypto.SHA256); err == nil {
			t.Fatal("want an error for an ed25519 key")
		}
	})
}

func TestMobile_ClientKeyErrors(t *testing.T) {
	c := &Client{l: nopListener{}}

	t.Run("chain error", func(t *testing.T) {
		getCert := c.getClientCert(&fakeClientKey{chainErr: errors.New("keystore boom")})
		if _, err := getCert(nil); errorCode(err) != "clientKey" {
			t.Fatalf("errorCode = %q, want clientKey", errorCode(err))
		}
	})

	t.Run("empty chain", func(t *testing.T) {
		getCert := c.getClientCert(&fakeClientKey{})
		if _, err := getCert(nil); errorCode(err) != "clientKey" {
			t.Fatalf("errorCode = %q, want clientKey", errorCode(err))
		}
	})

	t.Run("garbage der", func(t *testing.T) {
		getCert := c.getClientCert(&fakeClientKey{der: []byte("not a certificate")})
		if _, err := getCert(nil); errorCode(err) != "clientKey" {
			t.Fatalf("errorCode = %q, want clientKey", errorCode(err))
		}
	})

	t.Run("tls13 flattened signer error", func(t *testing.T) {
		wrapped := fmt.Errorf("%w: keystore boom", errClientKey)
		flat := errors.New("tls: failed to sign handshake: " + wrapped.Error())
		if got := errorCode(flat); got != "clientKey" {
			t.Fatalf("errorCode = %q, want clientKey", got)
		}
	})

	t.Run("tls alert", func(t *testing.T) {
		opErr := &net.OpError{Op: "remote error", Err: errors.New("tls: bad certificate")}
		if got := errorCode(opErr); got != "tls" {
			t.Fatalf("errorCode = %q, want tls", got)
		}
	})
}

func TestStartWork_NoPasswordNoClientKey_Fails(t *testing.T) {
	storePath := filepath.Join(t.TempDir(), "noauth.bolt")
	cfgJSON := fmt.Sprintf(`{"jid":"alice@localhost/test","storePath":%q,"storeKey":%q}`, storePath, validKey())
	l := &fakeListener{}
	c, err := NewClient(cfgJSON, l)
	if err != nil {
		t.Fatalf("NewClient: %v, want it to pass through and fail later", err)
	}
	c.Start()
	st := waitTerminalState(t, l, 2*time.Second)
	if st.State != "failed" {
		t.Fatalf("state = %q, want failed", st.State)
	}
	if st.Error == nil || st.Error.Code != "invalidArgument" {
		t.Fatalf("error = %+v, want code invalidArgument", st.Error)
	}
}
