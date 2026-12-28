// SPDX-License-Identifier: AGPL-3.0-only

package mobile

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
)

type ClientKey interface {
	ChainDER() ([]byte, error)

	Sign(message []byte, algorithm string) ([]byte, error)
}

func (c *Client) SetClientKey(k ClientKey) {
	c.mu.Lock()
	c.key = k
	c.mu.Unlock()
}

var errClientKey = errors.New("bisat client key")

type keySigner struct {
	k   ClientKey
	pub crypto.PublicKey
	l   Listener
}

func (s keySigner) Public() crypto.PublicKey { return s.pub }

func (s keySigner) SignMessage(_ io.Reader, msg []byte, opts crypto.SignerOpts) ([]byte, error) {
	alg, err := javaAlg(s.pub, opts)
	if err != nil {
		safeLog(s.l, fmt.Sprintf("event=client_key_failed op=sign err=%q", err.Error()))
		return nil, fmt.Errorf("%w: %w", errClientKey, err)
	}
	safeLog(s.l, fmt.Sprintf("event=client_key_sign alg=%s", alg))
	sig, err := s.k.Sign(msg, alg)
	if err != nil {
		safeLog(s.l, fmt.Sprintf("event=client_key_failed op=sign err=%q", err.Error()))
		return nil, fmt.Errorf("%w: %w", errClientKey, err)
	}
	return sig, nil
}

func (s keySigner) Sign(io.Reader, []byte, crypto.SignerOpts) ([]byte, error) {
	return nil, errClientKey
}

func javaAlg(pub crypto.PublicKey, opts crypto.SignerOpts) (string, error) {
	var n int
	switch opts.HashFunc() {
	case crypto.SHA256:
		n = 256
	case crypto.SHA384:
		n = 384
	case crypto.SHA512:
		n = 512
	default:
		return "", fmt.Errorf("unsupported hash %v", opts.HashFunc())
	}
	switch pub.(type) {
	case *ecdsa.PublicKey:
		return fmt.Sprintf("SHA%dwithECDSA", n), nil
	case *rsa.PublicKey:
		if pss, ok := opts.(*rsa.PSSOptions); ok {
			if pss.SaltLength != rsa.PSSSaltLengthEqualsHash && pss.SaltLength != opts.HashFunc().Size() {
				return "", fmt.Errorf("unsupported PSS salt length %d", pss.SaltLength)
			}
			return fmt.Sprintf("SHA%dwithRSA/PSS", n), nil
		}
		return fmt.Sprintf("SHA%dwithRSA", n), nil
	default:
		return "", fmt.Errorf("unsupported key type %T", pub)
	}
}

func (c *Client) getClientCert(k ClientKey) func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
	return func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
		der, err := k.ChainDER()
		if err != nil {
			safeLog(c.l, fmt.Sprintf("event=client_key_failed op=chain err=%q", err.Error()))
			return nil, fmt.Errorf("%w: %w", errClientKey, err)
		}
		certs, err := x509.ParseCertificates(der)
		if err != nil {
			safeLog(c.l, fmt.Sprintf("event=client_key_failed op=chain err=%q", err.Error()))
			return nil, fmt.Errorf("%w: %w", errClientKey, err)
		}
		if len(certs) == 0 {
			safeLog(c.l, "event=client_key_failed op=chain err=\"empty certificate chain\"")
			return nil, fmt.Errorf("%w: empty certificate chain", errClientKey)
		}
		var pub crypto.PublicKey
		var kind string
		switch p := certs[0].PublicKey.(type) {
		case *ecdsa.PublicKey:
			pub, kind = p, "ec"
		case *rsa.PublicKey:
			pub, kind = p, "rsa"
		default:
			safeLog(c.l, fmt.Sprintf("event=client_key_failed op=chain err=%q", fmt.Sprintf("unsupported leaf key type %T", certs[0].PublicKey)))
			return nil, fmt.Errorf("%w: unsupported leaf key type %T", errClientKey, certs[0].PublicKey)
		}
		safeLog(c.l, fmt.Sprintf("event=client_key_chain certs=%d key=%s", len(certs), kind))
		raw := make([][]byte, len(certs))
		for i, cert := range certs {
			raw[i] = cert.Raw
		}
		return &tls.Certificate{Certificate: raw, PrivateKey: keySigner{k: k, pub: pub, l: c.l}, Leaf: certs[0]}, nil
	}
}
