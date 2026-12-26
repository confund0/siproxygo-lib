// SPDX-License-Identifier: AGPL-3.0-only

package bisat

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/xml"
	"errors"
	"io"
	"log/slog"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/confund0/siproxygo-lib/internal/xmpp/stanza"
)

var discardLog = slog.New(slog.DiscardHandler)

func parseReply(t *testing.T, raw string) registerReply {
	t.Helper()
	var reply registerReply
	if err := xml.Unmarshal([]byte(raw), &reply); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	return reply
}

func fieldVars(fields []FormField) []string {
	vars := make([]string, len(fields))
	for i, f := range fields {
		vars[i] = f.Var
	}
	return vars
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func TestXEP0077_6_Precedence(t *testing.T) {
	cases := []struct {
		name         string
		raw          string
		legacy       bool
		vars         []string
		instructions string
		url          string
	}{
		{
			name:         "legacy only",
			raw:          `<query xmlns="jabber:iq:register"><instructions>Enter info</instructions><username/><password/></query>`,
			legacy:       true,
			vars:         []string{"username", "password"},
			instructions: "Enter info",
		},
		{
			name: "form and legacy: form wins, no legacy fields",
			raw: `<query xmlns="jabber:iq:register"><username/><x xmlns="jabber:x:data" type="form">` +
				`<field var="username" type="text-single"><required/></field>` +
				`<field var="password" type="text-private"><required/></field></x></query>`,
			legacy: false,
			vars:   []string{"username", "password"},
		},
		{
			name: "form and instructions",
			raw: `<query xmlns="jabber:iq:register"><instructions>Fill the form</instructions>` +
				`<x xmlns="jabber:x:data" type="form"><field var="username" type="text-single"/></x></query>`,
			legacy:       false,
			vars:         []string{"username"},
			instructions: "Fill the form",
		},
		{
			name: "instructions and oob: oob url wins",
			raw: `<query xmlns="jabber:iq:register"><instructions>Some text</instructions>` +
				`<x xmlns="jabber:x:oob"><url>https://example.com/register</url></x></query>`,
			legacy:       false,
			instructions: "Some text",
			url:          "https://example.com/register",
		},
		{
			name: "legacy and oob",
			raw: `<query xmlns="jabber:iq:register"><username/>` +
				`<x xmlns="jabber:x:oob"><url>https://example.com/reg2</url></x></query>`,
			legacy: true,
			vars:   []string{"username"},
			url:    "https://example.com/reg2",
		},
		{
			name: "unknown-namespace child ignored",
			raw: `<query xmlns="jabber:iq:register"><username/>` +
				`<foo xmlns="urn:example:other"/></query>`,
			legacy: true,
			vars:   []string{"username"},
		},
		{
			name: "http oob falls back to instructions https url",
			raw: `<query xmlns="jabber:iq:register"><instructions>Register at https://example.com/reg3 please</instructions>` +
				`<x xmlns="jabber:x:oob"><url>http://example.com/insecure</url></x></query>`,
			instructions: "Register at https://example.com/reg3 please",
			url:          "https://example.com/reg3",
		},
		{
			name: "http oob and no https in instructions: no url",
			raw: `<query xmlns="jabber:iq:register"><instructions>Register at the site</instructions>` +
				`<x xmlns="jabber:x:oob"><url>http://example.com/insecure</url></x></query>`,
			instructions: "Register at the site",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			reg := newRegistration(parseReply(t, tc.raw), discardLog)
			if reg.Legacy != tc.legacy {
				t.Errorf("Legacy = %v, want %v", reg.Legacy, tc.legacy)
			}
			if got := fieldVars(reg.Form.Fields); !equalStrings(got, tc.vars) {
				t.Errorf("fields = %v, want %v", got, tc.vars)
			}
			if reg.Instructions != tc.instructions {
				t.Errorf("Instructions = %q, want %q", reg.Instructions, tc.instructions)
			}
			if reg.URL != tc.url {
				t.Errorf("URL = %q, want %q", reg.URL, tc.url)
			}
		})
	}
}

func TestXEP0077_3_1_LegacyFields(t *testing.T) {
	raw := `<query xmlns="jabber:iq:register"><username/><password/><email/><key>abc123</key></query>`
	reg := newRegistration(parseReply(t, raw), discardLog)
	if !reg.Legacy {
		t.Fatal("Legacy = false, want true")
	}
	want := map[string]FormField{
		"username": {Var: "username", Type: "text-single", Required: true},
		"password": {Var: "password", Type: "text-private", Required: true},
		"email":    {Var: "email", Type: "text-single"},
		"key":      {Var: "key", Type: "hidden", Values: []string{"abc123"}},
	}
	if len(reg.Form.Fields) != len(want) {
		t.Fatalf("got %d fields, want %d", len(reg.Form.Fields), len(want))
	}
	for _, f := range reg.Form.Fields {
		w, ok := want[f.Var]
		if !ok {
			t.Fatalf("unexpected field %q", f.Var)
		}
		if f.Type != w.Type || f.Required != w.Required || !equalStrings(f.Values, w.Values) {
			t.Errorf("field %q = %+v, want %+v", f.Var, f, w)
		}
	}
}

func TestXEP0221_2_MediaParsed(t *testing.T) {
	raw := `<query xmlns="jabber:iq:register"><x xmlns="jabber:x:data" type="form">` +
		`<field var="ocr" type="text-single">` +
		`<media xmlns="urn:xmpp:media-element"><uri type="image/png">http://example.com/a.png</uri></media>` +
		`<media xmlns="urn:xmpp:media:0"><uri type="image/jpeg">http://example.com/b.jpg</uri></media>` +
		`</field></x></query>`
	reg := newRegistration(parseReply(t, raw), discardLog)
	if len(reg.Form.Fields) != 1 {
		t.Fatalf("got %d fields, want 1", len(reg.Form.Fields))
	}
	want := []FormMedia{
		{Type: "image/png", URI: "http://example.com/a.png"},
		{Type: "image/jpeg", URI: "http://example.com/b.jpg"},
	}
	got := reg.Form.Fields[0].Media
	if len(got) != len(want) {
		t.Fatalf("got %d media, want %d: %+v", len(got), len(want), got)
	}
	for i, w := range want {
		if got[i].Type != w.Type || got[i].URI != w.URI || got[i].Data != nil {
			t.Errorf("media[%d] = %+v, want %+v", i, got[i], w)
		}
	}
}

func boxForm(cid, dataText string) string {
	return `<query xmlns="jabber:iq:register">` +
		`<instructions>You need a client that supports x:data and CAPTCHA to register</instructions>` +
		`<x xmlns="jabber:x:data" type="form">` +
		`<field var="ocr" type="text-single" label="Enter the text you see">` +
		`<media xmlns="urn:xmpp:media-element"><uri type="image/png">cid:` + cid + `</uri></media>` +
		`<required/></field></x>` +
		`<data xmlns="urn:xmpp:bob" cid="` + cid + `" max-age="0" type="image/png">` + dataText + `</data>` +
		`</query>`
}

const boxPNG = "iVBORw0KGgoAAAANSUhEUgAAAJQAAAAkCAAAAABKnUx9AAAAgklEQVR42u3YMRKAIAxEUe5/abWxCLIsjhQSfjpxkrwCiGM5fhgF1PKockVYNM" +
	"+bGjZq3wFqH9RMUGgu+oLKjaoLhWTxzuW4QwAqD0olqsauYWtdoeTlCWobVO9yrDe7Wpf1QYF6MchHaoFaH+VA7uNsZCD3hv3jYIBKgeKvC6hJcQL8kvDirE7/" +
	"HQAAAABJRU5ErkJggg=="

func TestXEP0221_2_CIDData(t *testing.T) {
	cid := "sha1+abc@bob.xmpp.org"
	reg := newRegistration(parseReply(t, boxForm(cid, boxPNG)), discardLog)
	if len(reg.Form.Fields) != 1 || len(reg.Form.Fields[0].Media) != 1 {
		t.Fatalf("got %+v, want one field with one media", reg.Form.Fields)
	}
	m := reg.Form.Fields[0].Media[0]
	if m.URI != "cid:"+cid || m.Type != "image/png" {
		t.Fatalf("media = %+v", m)
	}
	want, err := base64.StdEncoding.DecodeString(boxPNG)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(m.Data, want) {
		t.Fatalf("Data = %x, want %x", m.Data, want)
	}
}

func TestXEP0231_2_5_DataDecoded(t *testing.T) {
	cid := "sha1+def@bob.xmpp.org"
	t.Run("whitespace in base64", func(t *testing.T) {
		wrapped := boxPNG[:40] + "\n  " + boxPNG[40:]
		reg := newRegistration(parseReply(t, boxForm(cid, wrapped)), discardLog)
		want, err := base64.StdEncoding.DecodeString(boxPNG)
		if err != nil {
			t.Fatal(err)
		}
		got := reg.Form.Fields[0].Media[0].Data
		if !bytes.Equal(got, want) {
			t.Fatalf("Data = %x, want %x", got, want)
		}
	})
	t.Run("bad base64", func(t *testing.T) {
		reg := newRegistration(parseReply(t, boxForm(cid, "not base64!!!")), discardLog)
		got := reg.Form.Fields[0].Media[0].Data
		if got != nil {
			t.Fatalf("Data = %x, want nil", got)
		}
	})
}

func TestXEP0231_2_5_CIDDecodedOnce(t *testing.T) {
	cid := "sha1+many@bob.xmpp.org"
	var media strings.Builder
	for i := 0; i < 50; i++ {
		media.WriteString(`<media xmlns="urn:xmpp:media-element"><uri type="image/png">cid:` + cid + `</uri></media>`)
	}
	raw := `<query xmlns="jabber:iq:register"><x xmlns="jabber:x:data" type="form">` +
		`<field var="ocr" type="text-single">` + media.String() + `</field></x>` +
		`<data xmlns="urn:xmpp:bob" cid="` + cid + `" max-age="0" type="image/png">` + boxPNG + `</data>` +
		`</query>`
	reg := newRegistration(parseReply(t, raw), discardLog)
	got := reg.Form.Fields[0].Media
	if len(got) != 50 {
		t.Fatalf("got %d media, want 50", len(got))
	}
	if len(got[0].Data) == 0 {
		t.Fatal("media[0].Data is empty")
	}
	for i := 1; i < len(got); i++ {
		if &got[i].Data[0] != &got[0].Data[0] {
			t.Fatalf("media[%d].Data does not share media[0].Data's backing array", i)
		}
	}
}

func TestXEP0077_RegErrClasses(t *testing.T) {
	cases := []struct {
		name string
		cond stanza.Condition
		text string
		want error
	}{
		{"name taken", stanza.Conflict, "", ErrNameTaken},
		{"rate limited", stanza.ResourceConstraint, "", ErrRateLimited},
		{"not allowed", stanza.NotAllowed, "", ErrCaptchaFailed},
		{"weak password", stanza.NotAcceptable, "Password too weak", ErrWeakPassword},
		{"wrong captcha", stanza.NotAcceptable, "Wrong CAPTCHA", ErrCaptchaFailed},
		{"password before captcha", stanza.NotAcceptable, "your password matches the captcha text", ErrWeakPassword},
		{"no in-band registration", stanza.ServiceUnavailable, "", ErrNoInBandRegistration},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			se := stanza.Error{Condition: tc.cond}
			if tc.text != "" {
				se.Text = map[string]string{"en": tc.text}
			}
			err := regErr("registration form", se)
			if !errors.Is(err, tc.want) {
				t.Errorf("regErr = %v, want errors.Is %v", err, tc.want)
			}
			var got *StanzaError
			if !errors.As(err, &got) {
				t.Errorf("regErr = %v, want a *StanzaError in the chain", err)
			}
		})
	}

	if err := regErr("register", stanza.Error{Type: stanza.Wait, Condition: stanza.PolicyViolation}); !errors.Is(err, ErrRateLimited) {
		t.Errorf("regErr wait policy-violation = %v, want errors.Is %v", err, ErrRateLimited)
	}
	if err := regErr("register", stanza.Error{Type: stanza.Cancel, Condition: stanza.PolicyViolation}); errors.Is(err, ErrRateLimited) {
		t.Errorf("regErr cancel policy-violation = %v, want no %v", err, ErrRateLimited)
	}
	plain := wrapIQErr("registration form", stanza.Error{Condition: stanza.Conflict})
	if errors.Is(plain, ErrNameTaken) {
		t.Errorf("wrapIQErr conflict matches ErrNameTaken: %v", plain)
	}

	se := stanza.Error{Condition: stanza.NotAcceptable, Text: map[string]string{"en": "registration closed"}}
	noSentinel := regErr("registration form", se)
	for _, s := range []error{ErrWeakPassword, ErrCaptchaFailed, ErrNameTaken, ErrRateLimited, ErrNoInBandRegistration} {
		if errors.Is(noSentinel, s) {
			t.Errorf("regErr = %v, matches sentinel %v, want none", noSentinel, s)
		}
	}
	var got *StanzaError
	if !errors.As(noSentinel, &got) {
		t.Errorf("regErr = %v, want a *StanzaError in the chain", noSentinel)
	}
}

type connSpy struct {
	net.Conn
	mu  sync.Mutex
	buf bytes.Buffer
}

func (c *connSpy) Write(p []byte) (int, error) {
	c.mu.Lock()
	c.buf.Write(p)
	c.mu.Unlock()
	return c.Conn.Write(p)
}

func (c *connSpy) String() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.buf.String()
}

func loopbackPair(t *testing.T) (client, server net.Conn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	accepted := make(chan net.Conn, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			accepted <- nil
			return
		}
		accepted <- c
	}()
	client, err = net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	server = <-accepted
	if server == nil {
		t.Fatal("accept failed")
	}
	return client, server
}

func TestXEP0077_3_1_GetForm(t *testing.T) {
	t.Parallel()
	cert := selfSigned(t, "example.net")
	pool := x509.NewCertPool()
	pool.AddCert(cert.Leaf)
	client, server := loopbackPair(t)
	defer client.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	done := make(chan struct{})
	var q peerIQ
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
			`<stream:features></stream:features>`); err != nil {
			t.Errorf("write greeting: %v", err)
			return
		}
		if err := d.Decode(&q); err != nil {
			t.Errorf("decode iq: %v", err)
			return
		}
		if _, err := io.WriteString(srv, `<iq xmlns="jabber:client" type="result" id="`+q.ID+`">`+
			`<query xmlns="jabber:iq:register"><username/><password/></query></iq>`); err != nil {
			t.Errorf("write reply: %v", err)
		}
	}()

	cfg := RegisterConfig{
		Domain:    "example.net",
		DirectTLS: true,
		TLS:       &tls.Config{RootCAs: pool},
		Dial:      func(context.Context, string) (net.Conn, error) { return client, nil },
	}
	reg, err := RegistrationForm(ctx, cfg)
	<-done
	if err != nil {
		t.Fatalf("RegistrationForm: %v", err)
	}
	if q.Type != "get" || q.To != "example.net" {
		t.Fatalf("IQ type=%q to=%q, want a get to the domain", q.Type, q.To)
	}
	if want := `<query xmlns="jabber:iq:register"></query>`; q.Inner != want {
		t.Fatalf("IQ query = %s, want %s (no guess at the fields)", q.Inner, want)
	}
	if got := fieldVars(reg.Form.Fields); !equalStrings(got, []string{"username", "password"}) {
		t.Fatalf("fields = %v, want [username password]", got)
	}
}

func TestXEP0077_11_NoTLSNoIQ(t *testing.T) {
	t.Parallel()
	client, server := loopbackPair(t)
	spy := &connSpy{Conn: client}

	done := make(chan struct{})
	go func() {
		defer close(done)
		defer server.Close()
		io.WriteString(server, `<?xml version='1.0'?><stream:stream xmlns='jabber:client' `+
			`xmlns:stream='http://etherx.jabber.org/streams' id='s1' from='example.net' version='1.0'>`+
			`<stream:features></stream:features><failure xmlns='urn:ietf:params:xml:ns:xmpp-tls'/>`)
		io.Copy(io.Discard, server)
	}()

	cfg := RegisterConfig{
		Domain: "example.net",
		Dial:   func(context.Context, string) (net.Conn, error) { return spy, nil },
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, err := RegistrationForm(ctx, cfg)
	<-done
	if err == nil {
		t.Fatal("RegistrationForm: got nil error, want a failure (no starttls offered)")
	}
	if got := spy.String(); strings.Contains(got, "<iq") {
		t.Fatalf("an IQ was written before TLS: %s", got)
	}
}

type traceCounter struct {
	mu sync.Mutex
	n  int
}

func (w *traceCounter) Write(p []byte) (int, error) {
	w.mu.Lock()
	w.n++
	w.mu.Unlock()
	return len(p), nil
}

func (w *traceCounter) count() int {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.n
}

func TestXEP0077_RegisterFlushBeforeReturn(t *testing.T) {
	t.Parallel()
	cert := selfSigned(t, "example.net")
	client, server := loopbackPair(t)

	done := make(chan struct{})
	go func() {
		defer close(done)
		defer server.Close()
		d := xml.NewDecoder(server)
		if _, ok := nextStart(d); !ok {
			return
		}
		io.WriteString(server, `<?xml version='1.0'?><stream:stream xmlns='jabber:client' `+
			`xmlns:stream='http://etherx.jabber.org/streams' id='s1' from='example.net' version='1.0'>`+
			`<stream:features><starttls xmlns='urn:ietf:params:xml:ns:xmpp-tls'><required/></starttls></stream:features>`)
		if _, ok := nextStart(d); !ok {
			return
		}
		io.WriteString(server, `<proceed xmlns='urn:ietf:params:xml:ns:xmpp-tls'/>`)
		tls.Server(server, &tls.Config{Certificates: []tls.Certificate{cert}}).Handshake()
	}()

	w := &traceCounter{}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, err := RegistrationForm(ctx, RegisterConfig{
		Domain:      "example.net",
		StanzaTrace: w,
		Dial:        func(context.Context, string) (net.Conn, error) { return client, nil },
	})
	<-done
	if err == nil {
		t.Fatal("RegistrationForm: got nil error, want a cert failure")
	}
	if n := w.count(); n == 0 {
		t.Fatalf("trace lines at return = %d, want > 0 (flushed before return)", n)
	}
}

func registerServer(t *testing.T, ctx context.Context, cert tls.Certificate, server net.Conn, q *peerIQ, reply func(id string) string) <-chan struct{} {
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
			`<stream:features></stream:features>`); err != nil {
			t.Errorf("write greeting: %v", err)
			return
		}
		if err := d.Decode(q); err != nil {
			t.Errorf("decode iq: %v", err)
			return
		}
		if _, err := io.WriteString(srv, reply(q.ID)); err != nil {
			t.Errorf("write reply: %v", err)
		}
	}()
	return done
}

func TestXEP0077_4_SubmitForm(t *testing.T) {
	t.Parallel()
	cert := selfSigned(t, "example.net")
	pool := x509.NewCertPool()
	pool.AddCert(cert.Leaf)
	client, server := loopbackPair(t)
	defer client.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	var q peerIQ
	done := registerServer(t, ctx, cert, server, &q, func(id string) string {
		return `<iq xmlns="jabber:client" type="result" id="` + id + `"></iq>`
	})

	cfg := RegisterConfig{
		Domain:    "example.net",
		DirectTLS: true,
		TLS:       &tls.Config{RootCAs: pool},
		Dial:      func(context.Context, string) (net.Conn, error) { return client, nil },
	}
	r := Registration{Form: Form{Fields: []FormField{
		{Var: "FORM_TYPE", Type: "hidden", Values: []string{"urn:xmpp:captcha"}},
		{Var: "challenge", Type: "hidden", Values: []string{"ch-1"}},
		{Var: "from", Type: "hidden", Values: []string{"example.net"}},
		{Var: "sid", Type: "hidden", Values: []string{"sid-1"}},
		{Var: "instructions", Type: "fixed", Values: []string{"Prove you are human"}},
		{Var: "ocr", Type: "text-single", Required: true, Values: []string{"7nK3"},
			Media: []FormMedia{{Type: "image/png", URI: "cid:abc@bob.xmpp.org"}}},
	}}}
	err := Register(ctx, cfg, r)
	<-done
	if err != nil {
		t.Fatalf("Register: %v", err)
	}
	if q.Type != "set" || q.To != "example.net" {
		t.Fatalf("IQ type=%q to=%q, want a set to the domain", q.Type, q.To)
	}
	want := `<query xmlns="jabber:iq:register"><x xmlns="jabber:x:data" type="submit">` +
		`<field var="FORM_TYPE" type="hidden"><value>urn:xmpp:captcha</value></field>` +
		`<field var="challenge" type="hidden"><value>ch-1</value></field>` +
		`<field var="from" type="hidden"><value>example.net</value></field>` +
		`<field var="sid" type="hidden"><value>sid-1</value></field>` +
		`<field var="ocr" type="text-single"><value>7nK3</value></field>` +
		`</x></query>`
	if q.Inner != want {
		t.Fatalf("IQ query = %s, want %s", q.Inner, want)
	}
}

func TestXEP0077_3_1_LegacySubmitAll(t *testing.T) {
	t.Parallel()
	cert := selfSigned(t, "example.net")
	pool := x509.NewCertPool()
	pool.AddCert(cert.Leaf)
	client, server := loopbackPair(t)
	defer client.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	var q peerIQ
	done := registerServer(t, ctx, cert, server, &q, func(id string) string {
		return `<iq xmlns="jabber:client" type="result" id="` + id + `"></iq>`
	})

	cfg := RegisterConfig{
		Domain:    "example.net",
		DirectTLS: true,
		TLS:       &tls.Config{RootCAs: pool},
		Dial:      func(context.Context, string) (net.Conn, error) { return client, nil },
	}
	r := Registration{Legacy: true, Form: Form{Fields: []FormField{
		{Var: "username", Type: "text-single", Values: []string{"juliet"}},
		{Var: "password", Type: "text-private"},
		{Var: "key", Type: "hidden", Values: []string{"abc123"}},
	}}}
	err := Register(ctx, cfg, r)
	<-done
	if err != nil {
		t.Fatalf("Register: %v", err)
	}
	want := `<query xmlns="jabber:iq:register"><username>juliet</username><password></password><key>abc123</key></query>`
	if q.Inner != want {
		t.Fatalf("IQ query = %s, want %s", q.Inner, want)
	}
}

func TestXEP0158_3_2_RequiredAnswered(t *testing.T) {
	calls := 0
	cfg := RegisterConfig{
		Domain: "example.net",
		Dial: func(context.Context, string) (net.Conn, error) {
			calls++
			return nil, errors.New("must not dial")
		},
	}
	for _, values := range [][]string{nil, {""}} {
		r := Registration{Form: Form{Fields: []FormField{
			{Var: "username", Type: "text-single", Required: true, Values: []string{"juliet"}},
			{Var: "ocr", Type: "text-single", Required: true, Values: values},
		}}}
		err := Register(context.Background(), cfg, r)
		if !errors.Is(err, ErrInvalidArgument) {
			t.Fatalf("ocr values %q: Register = %v, want ErrInvalidArgument", values, err)
		}
		if !strings.Contains(err.Error(), "ocr") {
			t.Fatalf("Register = %v, want it to name the field \"ocr\"", err)
		}
	}
	if calls != 0 {
		t.Fatalf("Dial called %d times, want 0", calls)
	}

	r := Registration{Form: Form{Fields: []FormField{{Var: "note", Type: "fixed", Required: true}}}}
	if err := Register(context.Background(), cfg, r); errors.Is(err, ErrInvalidArgument) || calls != 1 {
		t.Fatalf("fixed field: Register = %v, dials %d, want a dial error after 1 dial", err, calls)
	}
}

func TestXEP0077_3_1_LegacyBadVar(t *testing.T) {
	cfg := RegisterConfig{Domain: "example.net", Dial: func(context.Context, string) (net.Conn, error) {
		t.Fatal("dialed")
		return nil, nil
	}}
	r := Registration{Legacy: true, Form: Form{Fields: []FormField{{Var: "a><x/"}}}}
	if err := Register(context.Background(), cfg, r); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("Register = %v, want ErrInvalidArgument", err)
	}
}

func TestXEP0077_RegisterErrClasses(t *testing.T) {
	cases := []struct {
		name string
		cond stanza.Condition
		text string
		want error
	}{
		{"conflict", stanza.Conflict, "", ErrNameTaken},
		{"resource constraint", stanza.ResourceConstraint, "", ErrRateLimited},
		{"weak password", stanza.NotAcceptable, "Password too weak", ErrWeakPassword},
		{"invalid captcha", stanza.NotAcceptable, "Invalid captcha", ErrCaptchaFailed},
		{"not allowed", stanza.NotAllowed, "", ErrCaptchaFailed},
		{"service unavailable", stanza.ServiceUnavailable, "", ErrNoInBandRegistration},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			cert := selfSigned(t, "example.net")
			pool := x509.NewCertPool()
			pool.AddCert(cert.Leaf)
			client, server := loopbackPair(t)
			defer client.Close()

			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()

			var q peerIQ
			done := registerServer(t, ctx, cert, server, &q, func(id string) string {
				errXML := `<error type="cancel"><` + string(tc.cond) + ` xmlns="urn:ietf:params:xml:ns:xmpp-stanzas"/>`
				if tc.text != "" {
					errXML += `<text xmlns="urn:ietf:params:xml:ns:xmpp-stanzas">` + tc.text + `</text>`
				}
				errXML += `</error>`
				return `<iq xmlns="jabber:client" type="error" id="` + id + `">` + errXML + `</iq>`
			})

			cfg := RegisterConfig{
				Domain:    "example.net",
				DirectTLS: true,
				TLS:       &tls.Config{RootCAs: pool},
				Dial:      func(context.Context, string) (net.Conn, error) { return client, nil },
			}
			r := Registration{Legacy: true, Form: Form{Fields: []FormField{
				{Var: "username", Type: "text-single", Values: []string{"juliet"}},
				{Var: "password", Type: "text-private", Values: []string{"s3cr3t"}},
			}}}
			err := Register(ctx, cfg, r)
			<-done
			if !errors.Is(err, tc.want) {
				t.Fatalf("Register = %v, want errors.Is %v", err, tc.want)
			}
			var se *StanzaError
			if !errors.As(err, &se) {
				t.Fatalf("Register = %v, want a *StanzaError in the chain", err)
			}
		})
	}
}
