// SPDX-License-Identifier: AGPL-3.0-only

package xmpp_test

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"net"
	"testing"

	"github.com/confund0/siproxygo-lib/internal/xmpp"
	"mellium.im/sasl"
)

func htCreds(username, token []byte) sasl.Option {
	return sasl.Credentials(func() (Username, Password, Identity []byte) {
		return username, token, nil
	})
}

func htMAC(token []byte, label string, cb []byte) []byte {
	m := hmac.New(sha256.New, token)
	m.Write([]byte(label))
	m.Write(cb)
	return m.Sum(nil)
}

func tlsPair(t *testing.T) (tls.ConnectionState, tls.ConnectionState) {
	t.Helper()
	cert, pool := testCert(t, "example.net")
	p1, p2 := net.Pipe()
	t.Cleanup(func() { p1.Close(); p2.Close() })
	cli := tls.Client(p1, &tls.Config{ServerName: "example.net", RootCAs: pool})
	srv := tls.Server(p2, &tls.Config{Certificates: []tls.Certificate{cert}, SessionTicketsDisabled: true})
	hs := make(chan error, 1)
	go func() { hs <- srv.Handshake() }()
	if err := cli.Handshake(); err != nil {
		t.Fatalf("client handshake: %v", err)
	}
	if err := <-hs; err != nil {
		t.Fatalf("server handshake: %v", err)
	}
	return cli.ConnectionState(), srv.ConnectionState()
}

func TestXEP0484_6_PreferChannelBinding(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		offered []string
		cs      tls.ConnectionState
		want    string
		wantOK  bool
	}{
		{"exprOnTLS13", []string{"HT-SHA-256-EXPR", "HT-SHA-256-NONE"}, tls.ConnectionState{Version: tls.VersionTLS13}, "HT-SHA-256-EXPR", true},
		{"noneOnTLS12", []string{"HT-SHA-256-EXPR", "HT-SHA-256-NONE"}, tls.ConnectionState{Version: tls.VersionTLS12}, "HT-SHA-256-NONE", true},
		{"noneNoTLSState", []string{"HT-SHA-256-EXPR", "HT-SHA-256-NONE"}, tls.ConnectionState{}, "HT-SHA-256-NONE", true},
		{"noneExprNotOffered", []string{"HT-SHA-256-NONE"}, tls.ConnectionState{Version: tls.VersionTLS13}, "HT-SHA-256-NONE", true},
		{"noneOnly", []string{"OAUTHBEARER"}, tls.ConnectionState{Version: tls.VersionTLS13}, "", false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			m, ok := xmpp.FASTMechanism(tc.offered, tc.cs)
			if ok != tc.wantOK {
				t.Fatalf("ok = %v, want %v", ok, tc.wantOK)
			}
			if ok && m.Name != tc.want {
				t.Errorf("mechanism = %q, want %q", m.Name, tc.want)
			}
		})
	}
}

func TestHT_InitiatorResponder(t *testing.T) {
	t.Parallel()
	t.Run("NONE", func(t *testing.T) {
		username, token := []byte("alice"), []byte("tok3n-none")
		n := sasl.NewClient(xmpp.HTSHA256None, htCreds(username, token))
		more, resp, err := n.Step(nil)
		if err != nil || !more {
			t.Fatalf("Start: more=%v err=%v", more, err)
		}
		i := bytes.IndexByte(resp, 0)
		if i < 0 || !bytes.Equal(resp[:i], username) {
			t.Fatalf("resp has no username prefix: %x", resp)
		}
		wantInit := htMAC(token, "Initiator", nil)
		if !bytes.Equal(resp[i+1:], wantInit) {
			t.Fatalf("initiator mac = %x, want %x", resp[i+1:], wantInit)
		}
		success := htMAC(token, "Responder", nil)
		more, resp, err = n.Step(success)
		if err != nil || more || resp != nil {
			t.Fatalf("Next: more=%v resp=%x err=%v", more, resp, err)
		}
	})
	t.Run("EXPR", func(t *testing.T) {
		clientCS, serverCS := tlsPair(t)
		username, token := []byte("alice"), []byte("tok3n-expr")
		n := sasl.NewClient(xmpp.HTSHA256Expr, htCreds(username, token), sasl.TLSState(clientCS))
		more, resp, err := n.Step(nil)
		if err != nil || !more {
			t.Fatalf("Start: more=%v err=%v", more, err)
		}
		i := bytes.IndexByte(resp, 0)
		if i < 0 {
			t.Fatalf("resp has no username separator: %x", resp)
		}
		cb, err := serverCS.ExportKeyingMaterial("EXPORTER-Channel-Binding", nil, 32)
		if err != nil {
			t.Fatalf("server export: %v", err)
		}
		wantInit := htMAC(token, "Initiator", cb)
		if !bytes.Equal(resp[i+1:], wantInit) {
			t.Fatalf("initiator mac = %x, want %x", resp[i+1:], wantInit)
		}
		success := htMAC(token, "Responder", cb)
		more, resp, err = n.Step(success)
		if err != nil || more || resp != nil {
			t.Fatalf("Next: more=%v resp=%x err=%v", more, resp, err)
		}
	})
}

func TestHT_ExprNoTLSState(t *testing.T) {
	t.Parallel()
	username, token := []byte("alice"), []byte("tok3n")
	n := sasl.NewClient(xmpp.HTSHA256Expr, htCreds(username, token))
	if _, _, err := n.Step(nil); err == nil {
		t.Fatal("Start with no TLS state: err = nil, want an error")
	}
}

func TestHT_ResponderMismatch(t *testing.T) {
	t.Parallel()
	username, token := []byte("alice"), []byte("tok3n")
	n := sasl.NewClient(xmpp.HTSHA256None, htCreds(username, token))
	if _, _, err := n.Step(nil); err != nil {
		t.Fatalf("Start: %v", err)
	}
	if _, _, err := n.Step([]byte("not the responder mac")); err == nil {
		t.Fatal("Next with a wrong success data: err = nil, want an error")
	}
}
