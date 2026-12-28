// SPDX-License-Identifier: AGPL-3.0-only

package xmpp

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"errors"
	"slices"

	"mellium.im/sasl"
)

const (
	htExporterLabel = "EXPORTER-Channel-Binding"
	htExporterLen   = 32
)

var (
	errHTNoTLSState = errors.New("xmpp: HT-SHA-256-EXPR needs a TLS connection")
	errHTResponder  = errors.New("xmpp: HT-SHA-256 responder verification failed")
)

var HTSHA256Expr sasl.Mechanism = newHTMechanism("HT-SHA-256-EXPR", htExprBinding)

var HTSHA256None sasl.Mechanism = newHTMechanism("HT-SHA-256-NONE", htNoneBinding)

func htNoneBinding(_ *sasl.Negotiator) ([]byte, error) { return nil, nil }

func htExprBinding(n *sasl.Negotiator) ([]byte, error) {
	cs := n.TLSState()
	if cs == nil {
		return nil, errHTNoTLSState
	}
	return cs.ExportKeyingMaterial(htExporterLabel, nil, htExporterLen)
}

func htMAC(token, label, cb []byte) []byte {
	m := hmac.New(sha256.New, token)
	m.Write(label)
	m.Write(cb)
	return m.Sum(nil)
}

func newHTMechanism(name string, binding func(*sasl.Negotiator) ([]byte, error)) sasl.Mechanism {
	return sasl.Mechanism{
		Name: name,
		Start: func(n *sasl.Negotiator) (more bool, resp []byte, cache interface{}, err error) {
			username, token, _ := n.Credentials()
			cb, err := binding(n)
			if err != nil {
				return false, nil, nil, err
			}
			mac := htMAC(token, []byte("Initiator"), cb)
			resp = make([]byte, 0, len(username)+1+len(mac))
			resp = append(resp, username...)
			resp = append(resp, 0)
			resp = append(resp, mac...)
			return true, resp, cb, nil
		},
		Next: func(n *sasl.Negotiator, challenge []byte, data interface{}) (more bool, resp []byte, cache interface{}, err error) {
			cb, _ := data.([]byte)
			_, token, _ := n.Credentials()
			want := htMAC(token, []byte("Responder"), cb)
			if !hmac.Equal(want, challenge) {
				return false, nil, nil, errHTResponder
			}
			return false, nil, nil, nil
		},
	}
}

func FASTMechanism(offered []string, cs tls.ConnectionState) (sasl.Mechanism, bool) {
	if slices.Contains(offered, "HT-SHA-256-EXPR") && cs.Version == tls.VersionTLS13 {
		return HTSHA256Expr, true
	}
	if slices.Contains(offered, "HT-SHA-256-NONE") {
		return HTSHA256None, true
	}
	return sasl.Mechanism{}, false
}
