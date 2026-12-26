// SPDX-License-Identifier: AGPL-3.0-only

package bisat

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
)

type CertError struct {
	SPKI string
	Err  error
}

func (e *CertError) Error() string {
	return "bisat: server certificate not trusted (spki " + e.SPKI + "): " + e.Err.Error()
}

func (e *CertError) Unwrap() error { return e.Err }

func parsePin(pin string) ([]byte, error) {
	if pin == "" {
		return nil, nil
	}
	b, err := hex.DecodeString(pin)
	if err != nil || len(b) != sha256.Size {
		return nil, fmt.Errorf("bisat: TLSPin: not a 64-char hex SHA-256 digest: %w", ErrInvalidArgument)
	}
	return b, nil
}

func spkiHex(c *x509.Certificate) string {
	sum := sha256.Sum256(c.RawSubjectPublicKeyInfo)
	return hex.EncodeToString(sum[:])
}

func applyPin(cfg *tls.Config, pin []byte, log *slog.Logger) error {
	if pin == nil {
		return nil
	}
	if cfg.InsecureSkipVerify {
		return fmt.Errorf("bisat: TLSPin and InsecureSkipVerify: %w", ErrInvalidArgument)
	}
	roots := cfg.RootCAs
	name := cfg.ServerName
	now := cfg.Time
	appVerify := cfg.VerifyConnection
	cfg.InsecureSkipVerify = true
	cfg.VerifyConnection = func(cs tls.ConnectionState) error {
		if len(cs.PeerCertificates) == 0 {
			return errors.New("bisat: no peer certificates")
		}
		leaf := cs.PeerCertificates[0]
		n := name
		if n == "" {
			n = cs.ServerName
		}
		var verr error
		if n == "" {

			verr = errors.New("bisat: no server name for certificate validation")
		} else {
			inter := x509.NewCertPool()
			for _, c := range cs.PeerCertificates[1:] {
				inter.AddCert(c)
			}
			opts := x509.VerifyOptions{Roots: roots, DNSName: n, Intermediates: inter}
			if now != nil {
				opts.CurrentTime = now()
			}
			_, verr = leaf.Verify(opts)
		}
		spki := spkiHex(leaf)
		if verr != nil && !equalPin(pin, leaf) {
			log.Debug("tls pin mismatch", "event", "tls_pin_mismatch", "spki", spki, "err", verr)
			return &CertError{SPKI: spki, Err: &tls.CertificateVerificationError{UnverifiedCertificates: cs.PeerCertificates, Err: verr}}
		}
		if verr != nil {
			log.Debug("tls pin accepted", "event", "tls_pin_accepted", "spki", spki, "err", verr)
		}
		if appVerify != nil {
			return appVerify(cs)
		}
		return nil
	}
	return nil
}

func equalPin(pin []byte, leaf *x509.Certificate) bool {
	sum := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
	return bytes.Equal(pin, sum[:])
}

func asCertError(err error) *CertError {
	var ce *CertError
	if errors.As(err, &ce) {
		return ce
	}
	var verr *tls.CertificateVerificationError
	if !errors.As(err, &verr) {
		return nil
	}
	spki := ""
	if len(verr.UnverifiedCertificates) > 0 {
		spki = spkiHex(verr.UnverifiedCertificates[0])
	}
	return &CertError{SPKI: spki, Err: verr}
}
