// SPDX-License-Identifier: AGPL-3.0-only

package bisat

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/xml"
	"errors"
	"io"
	"log/slog"
	"net"
	"strings"
	"testing"
	"time"
)

func preauthServer(t *testing.T, ctx context.Context, cert tls.Certificate, server net.Conn, qs *[]peerIQ, features string, replies ...func(id string) string) <-chan struct{} {
	t.Helper()
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer server.Close()
		srv := tls.Server(server, &tls.Config{Certificates: []tls.Certificate{cert}, SessionTicketsDisabled: true})
		if err := srv.HandshakeContext(ctx); err != nil {
			t.Errorf("handshake: %v", err)
			return
		}
		d := xml.NewDecoder(srv)
		if _, ok := nextStart(d); !ok {
			t.Error("read client open failed")
			return
		}
		if _, err := io.WriteString(srv, `<?xml version='1.0'?><stream:stream xmlns='jabber:client' `+
			`xmlns:stream='http://etherx.jabber.org/streams' id='s1' from='example.net' version='1.0'>`+
			`<stream:features>`+features+`</stream:features>`); err != nil {
			t.Errorf("write greeting: %v", err)
			return
		}
		for _, reply := range replies {
			var q peerIQ
			if err := d.Decode(&q); err != nil {
				t.Errorf("decode iq: %v", err)
				return
			}
			*qs = append(*qs, q)
			if _, err := io.WriteString(srv, reply(q.ID)); err != nil {
				t.Errorf("write reply: %v", err)
				return
			}
		}

		var extra peerIQ
		if err := d.Decode(&extra); err == nil {
			t.Errorf("extra iq sent: %+v", extra)
		}
	}()
	return done
}

const ibrTokenFeature = `<register xmlns="urn:xmpp:ibr-token:0"/>`

func preauthCfg(cert tls.Certificate, token string, client net.Conn) RegisterConfig {
	pool := x509.NewCertPool()
	pool.AddCert(cert.Leaf)
	return RegisterConfig{
		Domain:    "example.net",
		DirectTLS: true,
		TLS:       &tls.Config{RootCAs: pool},
		Dial:      func(context.Context, string) (net.Conn, error) { return client, nil },
		Preauth:   token,
	}
}

func resultReply(id string) string {
	return `<iq xmlns="jabber:client" type="result" id="` + id + `"></iq>`
}

func registerFormReply(id string) string {
	return `<iq xmlns="jabber:client" type="result" id="` + id + `">` +
		`<query xmlns="jabber:iq:register"><username/><password/></query></iq>`
}

func errorReply(id, condition, text string) string {
	inner := `<` + condition + ` xmlns="urn:ietf:params:xml:ns:xmpp-stanzas"/>`
	if text != "" {
		inner += `<text xmlns="urn:ietf:params:xml:ns:xmpp-stanzas">` + text + `</text>`
	}
	return `<iq xmlns="jabber:client" type="error" id="` + id + `"><error type="cancel">` + inner + `</error></iq>`
}

func TestXEP0445_4_PreauthBeforeGet(t *testing.T) {
	t.Parallel()
	cert := selfSigned(t, "example.net")
	client, server := loopbackPair(t)
	defer client.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	var qs []peerIQ
	done := preauthServer(t, ctx, cert, server, &qs, ibrTokenFeature, resultReply, registerFormReply)

	cfg := preauthCfg(cert, "T1", client)
	reg, err := RegistrationForm(ctx, cfg)
	<-done
	if err != nil {
		t.Fatalf("RegistrationForm: %v", err)
	}
	if len(qs) != 2 {
		t.Fatalf("got %d IQs, want 2", len(qs))
	}
	if qs[0].Type != "set" || qs[0].To != "example.net" || !strings.Contains(qs[0].Inner, `urn:xmpp:pars:0`) ||
		!strings.Contains(qs[0].Inner, `token="T1"`) {
		t.Fatalf("IQ 1 = %+v, want a preauth set with token=T1", qs[0])
	}
	if qs[1].Type != "get" || !strings.Contains(qs[1].Inner, "jabber:iq:register") {
		t.Fatalf("IQ 2 = %+v, want the register get", qs[1])
	}
	if got := fieldVars(reg.Form.Fields); !equalStrings(got, []string{"username", "password"}) {
		t.Fatalf("fields = %v, want [username password]", got)
	}
}

func TestXEP0445_4_PreauthBeforeSubmit(t *testing.T) {
	t.Parallel()
	cert := selfSigned(t, "example.net")
	client, server := loopbackPair(t)
	defer client.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	var qs []peerIQ
	done := preauthServer(t, ctx, cert, server, &qs, ibrTokenFeature, resultReply, resultReply)

	cfg := preauthCfg(cert, "T1", client)
	r := Registration{Form: Form{Fields: []FormField{
		{Var: "username", Type: "text-single", Values: []string{"juliet"}},
	}}}
	err := Register(ctx, cfg, r)
	<-done
	if err != nil {
		t.Fatalf("Register: %v", err)
	}
	if len(qs) != 2 {
		t.Fatalf("got %d IQs, want 2", len(qs))
	}
	if qs[0].Type != "set" || !strings.Contains(qs[0].Inner, `token="T1"`) {
		t.Fatalf("IQ 1 = %+v, want the preauth set", qs[0])
	}
	if qs[1].Type != "set" || !strings.Contains(qs[1].Inner, "jabber:iq:register") {
		t.Fatalf("IQ 2 = %+v, want the register set", qs[1])
	}
}

func TestXEP0445_4_RejectedTokenStops(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name, condition, text string
	}{
		{"forbidden", "forbidden", "The invite token is invalid or expired"},
		{"item-not-found", "item-not-found", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			cert := selfSigned(t, "example.net")
			client, server := loopbackPair(t)
			defer client.Close()
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()

			var qs []peerIQ
			done := preauthServer(t, ctx, cert, server, &qs, ibrTokenFeature,
				func(id string) string { return errorReply(id, tc.condition, tc.text) })

			cfg := preauthCfg(cert, "bogus123", client)
			_, err := RegistrationForm(ctx, cfg)
			<-done
			if !errors.Is(err, ErrInviteInvalid) {
				t.Fatalf("RegistrationForm: %v, want ErrInviteInvalid", err)
			}
			var se *StanzaError
			if !errors.As(err, &se) || se.Condition != tc.condition {
				t.Fatalf("RegistrationForm: %v, want a *StanzaError with condition %q", err, tc.condition)
			}
			if len(qs) != 1 {
				t.Fatalf("got %d IQs, want 1 (no register IQ)", len(qs))
			}
		})
	}
}

func TestXEP0445_4_OtherErrorNotInvite(t *testing.T) {
	t.Parallel()
	cert := selfSigned(t, "example.net")
	client, server := loopbackPair(t)
	defer client.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	var qs []peerIQ
	done := preauthServer(t, ctx, cert, server, &qs, ibrTokenFeature,
		func(id string) string { return errorReply(id, "service-unavailable", "") })

	cfg := preauthCfg(cert, "T1", client)
	_, err := RegistrationForm(ctx, cfg)
	<-done
	var se *StanzaError
	if !errors.As(err, &se) {
		t.Fatalf("RegistrationForm: %v, want a *StanzaError", err)
	}
	if errors.Is(err, ErrInviteInvalid) {
		t.Fatalf("RegistrationForm: %v, want not ErrInviteInvalid", err)
	}
	if errors.Is(err, ErrNoInBandRegistration) {
		t.Fatalf("RegistrationForm: %v, want not ErrNoInBandRegistration", err)
	}
	if len(qs) != 1 {
		t.Fatalf("got %d IQs, want 1 (no register IQ)", len(qs))
	}
}

func TestXEP0445_3_NoFeatureNotSupported(t *testing.T) {
	t.Parallel()
	cert := selfSigned(t, "example.net")
	client, server := loopbackPair(t)
	defer client.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	var qs []peerIQ
	done := preauthServer(t, ctx, cert, server, &qs, "")

	cfg := preauthCfg(cert, "T1", client)
	_, err := RegistrationForm(ctx, cfg)
	<-done
	if !errors.Is(err, ErrNotSupported) {
		t.Fatalf("RegistrationForm: %v, want ErrNotSupported", err)
	}
	if len(qs) != 0 {
		t.Fatalf("got %d IQs, want 0", len(qs))
	}
}

func TestXEP0445_BadTokenInvalidArgument(t *testing.T) {
	t.Parallel()
	for _, tok := range []string{"a\x01b", strings.Repeat("a", maxTokenLen+1)} {
		dialed := false
		cfg := RegisterConfig{
			Domain:  "example.net",
			Preauth: tok,
			Dial: func(context.Context, string) (net.Conn, error) {
				dialed = true
				return nil, errors.New("must not dial")
			},
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		_, err := RegistrationForm(ctx, cfg)
		cancel()
		if !errors.Is(err, ErrInvalidArgument) {
			t.Fatalf("RegistrationForm(%d-byte token): %v, want ErrInvalidArgument", len(tok), err)
		}
		if dialed {
			t.Fatalf("Dial was called for a bad %d-byte token", len(tok))
		}
	}
}

func TestXEP0445_NoTokenInLog(t *testing.T) {
	t.Parallel()
	cert := selfSigned(t, "example.net")
	client, server := loopbackPair(t)
	defer client.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	var qs []peerIQ
	done := preauthServer(t, ctx, cert, server, &qs, ibrTokenFeature,
		func(id string) string { return errorReply(id, "forbidden", "The invite token is invalid or expired") })

	var buf logBuf
	cfg := preauthCfg(cert, "secret-token-42", client)
	cfg.Logger = slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	_, err := RegistrationForm(ctx, cfg)
	<-done
	if !errors.Is(err, ErrInviteInvalid) {
		t.Fatalf("RegistrationForm: %v, want ErrInviteInvalid", err)
	}
	if strings.Contains(buf.String(), "secret-token-42") {
		t.Fatalf("log holds the token:\n%s", buf.String())
	}
	if !strings.Contains(buf.String(), "event=prelogin_preauth_failed") {
		t.Fatalf("log wants event=prelogin_preauth_failed:\n%s", buf.String())
	}
}
