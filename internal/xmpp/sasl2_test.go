// Copyright 2026 The Mellium Contributors.
// Use of this source code is governed by the BSD 2-clause
// license that can be found in the LICENSE file.

package xmpp_test

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/xml"
	"errors"
	"io"
	"log/slog"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/confund0/siproxygo-lib/internal/xmpp"
	"github.com/confund0/siproxygo-lib/internal/xmpp/internal/saslerr"
	"github.com/confund0/siproxygo-lib/internal/xmpp/internal/xmpptest"
	"github.com/confund0/siproxygo-lib/internal/xmpp/jid"
	"mellium.im/sasl"
)

var sasl2OneStep = sasl.Mechanism{
	Name: "X-SASL2-ONE",
	Start: func(*sasl.Negotiator) (bool, []byte, interface{}, error) {
		return false, []byte("x"), nil, nil
	},
}

var sasl2NoInitial = sasl.Mechanism{
	Name: "X-SASL2-EMPTY",
	Start: func(*sasl.Negotiator) (bool, []byte, interface{}, error) {
		return false, nil, nil, nil
	},
}

var sasl2Verify = sasl.Mechanism{
	Name: "X-SASL2-VERIFY",
	Start: func(*sasl.Negotiator) (bool, []byte, interface{}, error) {
		return true, []byte("x"), nil, nil
	},
	Next: func(_ *sasl.Negotiator, challenge []byte, _ interface{}) (bool, []byte, interface{}, error) {
		if string(challenge) != "good" {
			return false, nil, nil, errors.New("sasl2 test: bad verification data")
		}
		return false, nil, nil, nil
	},
}

var sasl2FakeSecure = xmpp.StreamFeature{
	Name:       xml.Name{Space: "urn:test:secure", Local: "secure"},
	Prohibited: xmpp.Secure,
	Parse: func(_ context.Context, d *xml.Decoder, _ *xml.StartElement) (bool, any, error) {
		return true, nil, d.Skip()
	},
	Negotiate: func(context.Context, *xmpp.Session, any) (xmpp.SessionState, io.ReadWriter, error) {
		return xmpp.Secure, nil, nil
	},
}

func sasl2Auth(mechanisms, bindVars []string, inlineSM bool) string {
	var b strings.Builder
	b.WriteString(`<authentication xmlns='urn:xmpp:sasl:2'>`)
	for _, m := range mechanisms {
		b.WriteString(`<mechanism>` + m + `</mechanism>`)
	}
	b.WriteString(`<inline>`)
	if bindVars != nil {
		b.WriteString(`<bind xmlns='urn:xmpp:bind:0'><inline>`)
		for _, v := range bindVars {
			b.WriteString(`<feature var='` + v + `'/>`)
		}
		b.WriteString(`</inline></bind>`)
	}
	if inlineSM {
		b.WriteString(`<sm xmlns='urn:xmpp:sm:3'/>`)
	}
	b.WriteString(`</inline></authentication>`)
	return b.String()
}

func sasl2AuthFast(mechanisms, fastMechs []string) string {
	var b strings.Builder
	b.WriteString(`<authentication xmlns='urn:xmpp:sasl:2'>`)
	for _, m := range mechanisms {
		b.WriteString(`<mechanism>` + m + `</mechanism>`)
	}
	b.WriteString(`<inline><fast xmlns='urn:xmpp:fast:0'>`)
	for _, m := range fastMechs {
		b.WriteString(`<mechanism>` + m + `</mechanism>`)
	}
	b.WriteString(`</fast></inline></authentication>`)
	return b.String()
}

var sasl2OneStepPlus = sasl.Mechanism{
	Name:  "X-SASL2-ONE-PLUS",
	Start: sasl2OneStep.Start,
}

func runSASL2(t *testing.T, cfg xmpp.SASL2Config, authXML, serverScript string, logTo ...io.Writer) (*xmpp.Session, string, xmpp.SessionState, error) {
	t.Helper()
	pd := xml.NewDecoder(strings.NewReader(authXML))
	tok, err := pd.Token()
	if err != nil {
		t.Fatalf("authentication token: %v", err)
	}
	start, ok := tok.(xml.StartElement)
	if !ok {
		t.Fatalf("authentication: want a start element, got %T", tok)
	}
	feature := xmpp.SASL2(cfg)
	_, data, err := feature.Parse(context.Background(), pd, &start)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	var buf bytes.Buffer
	s := xmpptest.NewClientSession(xmpp.Secure, smOrigin, jid.MustParse("example.net"), struct {
		io.Reader
		io.Writer
	}{
		Reader: strings.NewReader(serverScript),
		Writer: &buf,
	})
	for _, w := range logTo {
		s.SetLogger(slog.New(slog.NewTextHandler(w, &slog.HandlerOptions{Level: slog.LevelDebug})))
	}
	mask, _, err := feature.Negotiate(context.Background(), s, data)
	return s, buf.String(), mask, err
}

func sasl2Run(t *testing.T, cfg xmpp.SASL2Config, authXML string, reply func(xml.StartElement) string) (*xmpp.Session, *smPeer, net.Conn, error) {
	t.Helper()
	features := `<stream:features><secure xmlns='urn:test:secure'/></stream:features><stream:features>` + authXML + `</stream:features>`
	ours, p := newSMPeer(t, features, reply)
	s, err := xmpp.NewClientSession(smCtx(t), smOrigin, ours, sasl2FakeSecure, xmpp.SASL2(cfg))
	return s, p, ours, err
}

func TestXEP0388_2_1_PreferSASL2(t *testing.T) {

	for i := 0; i < 30; i++ {
		in := `<stream:stream id='1' version='1.0' xmlns:stream='http://etherx.jabber.org/streams' xmlns='jabber:client'><stream:features><mechanisms xmlns='urn:ietf:params:xml:ns:xmpp-sasl'><mechanism>PLAIN</mechanism></mechanisms>` +
			sasl2Auth([]string{sasl2OneStep.Name}, nil, false) +
			`</stream:features><success xmlns='urn:xmpp:sasl:2'/><stream:features/>`
		buf := &bytes.Buffer{}
		rw := struct {
			io.Reader
			io.Writer
		}{Reader: strings.NewReader(in), Writer: buf}
		negotiator := xmpp.NewNegotiator(func(*xmpp.Session, *xmpp.StreamConfig) xmpp.StreamConfig {
			return xmpp.StreamConfig{
				Features: []xmpp.StreamFeature{
					xmpp.SASL("", "pass", sasl.Plain),
					xmpp.SASL2(xmpp.SASL2Config{Mechanisms: []sasl.Mechanism{sasl2OneStep}}),
				},
			}
		})
		_, err := xmpp.NewSession(context.Background(), jid.MustParse("example.net"), smOrigin, rw, xmpp.Secure, negotiator)
		if err != nil {
			t.Fatalf("run %d: negotiate: %v", i, err)
		}
		if !strings.Contains(buf.String(), "<authenticate") {
			t.Fatalf("run %d: want <authenticate/>, got %q", i, buf.String())
		}
		if strings.Contains(buf.String(), "<auth ") {
			t.Fatalf("run %d: want no legacy <auth/>, got %q", i, buf.String())
		}
	}
}

func TestXEP0388_2_2_Base64NoWhitespace(t *testing.T) {
	cfg := xmpp.SASL2Config{Mechanisms: []sasl.Mechanism{sasl2OneStep}}
	_, written, _, err := runSASL2(t, cfg, sasl2Auth([]string{sasl2OneStep.Name}, nil, false), `<success xmlns='urn:xmpp:sasl:2'/>`)
	if err != nil {
		t.Fatalf("negotiate: %v", err)
	}
	if !strings.Contains(written, ">eA==</initial-response>") {
		t.Errorf("want a tight initial-response, got %q", written)
	}

	cfg2 := xmpp.SASL2Config{Mechanisms: []sasl.Mechanism{sasl2NoInitial}}
	_, written2, _, err := runSASL2(t, cfg2, sasl2Auth([]string{sasl2NoInitial.Name}, nil, false), `<success xmlns='urn:xmpp:sasl:2'/>`)
	if err != nil {
		t.Fatalf("negotiate: %v", err)
	}
	if strings.Contains(written2, "initial-response") {
		t.Errorf("want no initial-response for an empty first response, got %q", written2)
	}
}

func TestXEP0178_2_ExternalSASL2Authzid(t *testing.T) {
	cfg := xmpp.SASL2Config{Mechanisms: []sasl.Mechanism{xmpp.External("juliet@example.com")}}
	_, written, _, err := runSASL2(t, cfg, sasl2Auth([]string{"EXTERNAL"}, nil, false), `<success xmlns='urn:xmpp:sasl:2'/>`)
	if err != nil {
		t.Fatalf("negotiate: %v", err)
	}
	if !strings.Contains(written, `mechanism="EXTERNAL"`) {
		t.Errorf("want mechanism=\"EXTERNAL\", got %q", written)
	}
	if !strings.Contains(written, ">anVsaWV0QGV4YW1wbGUuY29t</initial-response>") {
		t.Errorf("want the authzid initial-response, got %q", written)
	}

	cfgEmpty := xmpp.SASL2Config{Mechanisms: []sasl.Mechanism{xmpp.External("")}}
	_, writtenEmpty, _, err := runSASL2(t, cfgEmpty, sasl2Auth([]string{"EXTERNAL"}, nil, false), `<success xmlns='urn:xmpp:sasl:2'/>`)
	if err != nil {
		t.Fatalf("negotiate: %v", err)
	}
	if !strings.Contains(writtenEmpty, `<initial-response xmlns="urn:xmpp:sasl:2"></initial-response>`) &&
		!strings.Contains(writtenEmpty, `<initial-response xmlns="urn:xmpp:sasl:2"/>`) {
		t.Errorf("want an empty initial-response, got %q", writtenEmpty)
	}

	cfgNil := xmpp.SASL2Config{Mechanisms: []sasl.Mechanism{sasl2NoInitial}}
	_, writtenNil, _, err := runSASL2(t, cfgNil, sasl2Auth([]string{sasl2NoInitial.Name}, nil, false), `<success xmlns='urn:xmpp:sasl:2'/>`)
	if err != nil {
		t.Fatalf("negotiate: %v", err)
	}
	if strings.Contains(writtenNil, "initial-response") {
		t.Errorf("want no initial-response element for a nil first response, got %q", writtenNil)
	}
}

func TestXEP0388_2_3_UserAgent(t *testing.T) {
	cfg := xmpp.SASL2Config{
		Mechanisms: []sasl.Mechanism{sasl2OneStep},
		UserAgent:  xmpp.UserAgent{ID: "11111111-1111-4111-8111-111111111111", Software: "bisat"},
	}
	_, written, _, err := runSASL2(t, cfg, sasl2Auth([]string{sasl2OneStep.Name}, nil, false), `<success xmlns='urn:xmpp:sasl:2'/>`)
	if err != nil {
		t.Fatalf("negotiate: %v", err)
	}
	if !strings.Contains(written, `id="11111111-1111-4111-8111-111111111111"`) {
		t.Errorf("want the user-agent id, got %q", written)
	}
	if !strings.Contains(written, ">bisat</software>") {
		t.Errorf("want the software element, got %q", written)
	}
	if strings.Contains(written, "<device") {
		t.Errorf("want no device element, got %q", written)
	}
}

func TestXEP0388_2_4_OnlyResponses(t *testing.T) {
	cfg := xmpp.SASL2Config{Mechanisms: []sasl.Mechanism{twoStep}}
	_, written, mask, err := runSASL2(t, cfg, sasl2Auth([]string{"X-TWO-STEP"}, nil, false),
		`<challenge xmlns='urn:xmpp:sasl:2'>Yw==</challenge><success xmlns='urn:xmpp:sasl:2'><additional-data></additional-data></success>`)
	if err != nil {
		t.Fatalf("negotiate: %v", err)
	}
	if mask != xmpp.Authn {
		t.Errorf("want Authn, got %v", mask)
	}

	d := xml.NewDecoder(strings.NewReader(written))
	depth := 0
	var top []string
	for {
		tok, err := d.Token()
		if err != nil {
			break
		}
		switch tk := tok.(type) {
		case xml.StartElement:
			if depth == 0 {
				top = append(top, tk.Name.Local)
			}
			depth++
		case xml.EndElement:
			depth--
		case xml.CharData:
			if depth == 0 && len(tk) > 0 {
				t.Errorf("want no stream-level text, got %q", []byte(tk))
			}
		}
	}
	want := []string{"authenticate", "response"}
	if len(top) != len(want) {
		t.Fatalf("want only %v at the top level, got %v", want, top)
	}
	for i, name := range want {
		if top[i] != name {
			t.Errorf("want only %v at the top level, got %v", want, top)
			break
		}
	}
}

func TestXEP0388_2_5_ChallengeResponse(t *testing.T) {
	cfg := xmpp.SASL2Config{Mechanisms: []sasl.Mechanism{twoStep}}
	_, written, mask, err := runSASL2(t, cfg, sasl2Auth([]string{"X-TWO-STEP"}, nil, false),
		`<challenge xmlns='urn:xmpp:sasl:2'>Yw==</challenge><success xmlns='urn:xmpp:sasl:2'><additional-data></additional-data></success>`)
	if err != nil {
		t.Fatalf("negotiate: %v", err)
	}
	if !strings.Contains(written, `mechanism="X-TWO-STEP"`) || !strings.Contains(written, ">YQ==</initial-response>") {
		t.Errorf("want the initial step, got %q", written)
	}
	if !strings.Contains(written, ">cg==</response>") {
		t.Errorf("want the challenge response, got %q", written)
	}
	if mask != xmpp.Authn {
		t.Errorf("want Authn, got %v", mask)
	}
}

func TestXEP0388_2_6_1_AdditionalDataVerified(t *testing.T) {
	cfg := xmpp.SASL2Config{Mechanisms: []sasl.Mechanism{sasl2Verify}}
	_, _, mask, err := runSASL2(t, cfg, sasl2Auth([]string{sasl2Verify.Name}, nil, false),
		`<success xmlns='urn:xmpp:sasl:2'><additional-data>YmFk</additional-data></success>`)
	if err == nil {
		t.Fatal("want an error for bad verification data")
	}
	if mask == xmpp.Authn {
		t.Error("want no Authn on a rejected verification")
	}
}

func TestXEP0388_2_6_2_FailureCondition(t *testing.T) {
	cfg := xmpp.SASL2Config{Mechanisms: []sasl.Mechanism{sasl2OneStep}}
	_, _, _, err := runSASL2(t, cfg, sasl2Auth([]string{sasl2OneStep.Name}, nil, false),
		`<failure xmlns='urn:xmpp:sasl:2'><not-authorized xmlns='urn:ietf:params:xml:ns:xmpp-sasl'/><text xmlns='urn:ietf:params:xml:ns:xmpp-sasl'>bad creds</text></failure>`)
	var sErr saslerr.Error
	if !errors.As(err, &sErr) {
		t.Fatalf("want a saslerr.Error, got %v", err)
	}
	if sErr.Condition != saslerr.ConditionNotAuthorized || sErr.Text != "bad creds" {
		t.Errorf("wrong error: %+v", sErr)
	}
}

func TestXEP0388_2_6_3_ContinueAborts(t *testing.T) {
	cfg := xmpp.SASL2Config{Mechanisms: []sasl.Mechanism{sasl2OneStep}}
	_, written, _, err := runSASL2(t, cfg, sasl2Auth([]string{sasl2OneStep.Name}, nil, false),
		`<continue xmlns='urn:xmpp:sasl:2'><tasks><task>2FA</task></tasks></continue>`)
	if err == nil {
		t.Fatal("want an error naming the task")
	}
	if !strings.Contains(err.Error(), "2FA") {
		t.Errorf("want the task name in the error, got %v", err)
	}
	if !strings.Contains(written, "<abort") {
		t.Errorf("want an abort, got %q", written)
	}
}

func TestXEP0388_3_OnlyAfterTLS(t *testing.T) {
	in := `<stream:stream id='1' version='1.0' xmlns:stream='http://etherx.jabber.org/streams' xmlns='jabber:client'><stream:features>` +
		sasl2Auth([]string{sasl2OneStep.Name}, nil, false) +
		`<ready xmlns='urn:example'/></stream:features>`
	buf := &bytes.Buffer{}
	rw := struct {
		io.Reader
		io.Writer
	}{Reader: strings.NewReader(in), Writer: buf}
	negotiator := xmpp.NewNegotiator(func(*xmpp.Session, *xmpp.StreamConfig) xmpp.StreamConfig {
		return xmpp.StreamConfig{
			Features: []xmpp.StreamFeature{xmpp.SASL2(xmpp.SASL2Config{Mechanisms: []sasl.Mechanism{sasl2OneStep}}), readyFeature},
		}
	})
	s, err := xmpp.NewSession(context.Background(), jid.MustParse("example.net"), smOrigin, rw, 0, negotiator)
	if err != nil {
		t.Fatalf("negotiate: %v", err)
	}
	if strings.Contains(buf.String(), "<authenticate") {
		t.Errorf("want no SASL2 before TLS, got %q", buf.String())
	}
	if _, ok := s.SASL2Info(); ok {
		t.Error("want no SASL2Info before TLS")
	}
}

func TestXEP0386_3_1_InlineOnlyOffered(t *testing.T) {
	cfg := xmpp.SASL2Config{Mechanisms: []sasl.Mechanism{sasl2OneStep}, Bind: true, Carbons: true}
	_, written, _, err := runSASL2(t, cfg,
		sasl2Auth([]string{sasl2OneStep.Name}, []string{"urn:xmpp:sm:3"}, false),
		`<success xmlns='urn:xmpp:sasl:2'><bound xmlns='urn:xmpp:bind:0'/><authorization-identifier>alice@example.net/res</authorization-identifier></success>`)
	if err != nil {
		t.Fatalf("negotiate: %v", err)
	}
	if strings.Contains(written, "urn:xmpp:carbons:2") {
		t.Errorf("want no carbons enable, got %q", written)
	}
	if !strings.Contains(written, `<bind xmlns="urn:xmpp:bind:0"`) {
		t.Errorf("want a bind, got %q", written)
	}
}

func TestXEP0386_3_2_BindInAuthenticate(t *testing.T) {
	cfg := xmpp.SASL2Config{Mechanisms: []sasl.Mechanism{sasl2OneStep}, Bind: true}
	_, written, _, err := runSASL2(t, cfg,
		sasl2Auth([]string{sasl2OneStep.Name}, []string{}, false),
		`<success xmlns='urn:xmpp:sasl:2'><bound xmlns='urn:xmpp:bind:0'/><authorization-identifier>alice@example.net/res</authorization-identifier></success>`)
	if err != nil {
		t.Fatalf("negotiate: %v", err)
	}
	if !strings.Contains(written, `<bind xmlns="urn:xmpp:bind:0">`) {
		t.Errorf("want a bind element inside authenticate, got %q", written)
	}
}

func TestXEP0386_3_2_Tag(t *testing.T) {
	cfg := xmpp.SASL2Config{Mechanisms: []sasl.Mechanism{sasl2OneStep}, Bind: true, Tag: "bisat"}
	_, written, _, err := runSASL2(t, cfg,
		sasl2Auth([]string{sasl2OneStep.Name}, []string{}, false),
		`<success xmlns='urn:xmpp:sasl:2'><bound xmlns='urn:xmpp:bind:0'/><authorization-identifier>alice@example.net/res</authorization-identifier></success>`)
	if err != nil {
		t.Fatalf("negotiate: %v", err)
	}
	if !strings.Contains(written, `<tag xmlns="urn:xmpp:bind:0">bisat</tag>`) {
		t.Errorf("want the tag, got %q", written)
	}
}

func TestXEP0386_3_2_InlineCarbonsSM(t *testing.T) {
	sm := xmpp.NewSM(xmpp.SMState{})
	cfg := xmpp.SASL2Config{Mechanisms: []sasl.Mechanism{sasl2OneStep}, Bind: true, Carbons: true, SM: sm}
	s, written, _, err := runSASL2(t, cfg,
		sasl2Auth([]string{sasl2OneStep.Name}, []string{"urn:xmpp:carbons:2", "urn:xmpp:sm:3"}, false),
		`<success xmlns='urn:xmpp:sasl:2'><bound xmlns='urn:xmpp:bind:0'><enabled xmlns='urn:xmpp:sm:3' resume='true' id='abc'/><enabled xmlns='urn:xmpp:carbons:2'/></bound><authorization-identifier>alice@example.net/res</authorization-identifier></success>`)
	if err != nil {
		t.Fatalf("negotiate: %v", err)
	}
	if !strings.Contains(written, `xmlns="urn:xmpp:carbons:2"`) || !strings.Contains(written, `<enable xmlns="urn:xmpp:sm:3" resume="true">`) {
		t.Errorf("want both inline enables, got %q", written)
	}
	info, ok := s.SASL2Info()
	if !ok || !info.Bound || !info.Carbons {
		t.Errorf("want bound and carbons, got %+v ok=%v", info, ok)
	}
	if !s.SMEnabled() {
		t.Error("want SM enabled")
	}
	if st := sm.State(); st.ID != "abc" {
		t.Errorf("want SM-ID abc, got %+v", st)
	}
}

func TestXEP0386_3_2_CarbonsNoResponse(t *testing.T) {
	cfg := xmpp.SASL2Config{Mechanisms: []sasl.Mechanism{sasl2OneStep}, Bind: true, Carbons: true}
	s, _, _, err := runSASL2(t, cfg,
		sasl2Auth([]string{sasl2OneStep.Name}, []string{"urn:xmpp:carbons:2"}, false),
		`<success xmlns='urn:xmpp:sasl:2'><bound xmlns='urn:xmpp:bind:0'/><authorization-identifier>alice@example.net/res</authorization-identifier></success>`)
	if err != nil {
		t.Fatalf("negotiate: %v", err)
	}
	info, ok := s.SASL2Info()
	if !ok || !info.Bound || !info.Carbons {
		t.Errorf("want carbons on without an <enabled/>, got %+v ok=%v", info, ok)
	}
}

func TestXEP0386_3_2_BoundJID(t *testing.T) {
	cfg := xmpp.SASL2Config{Mechanisms: []sasl.Mechanism{sasl2OneStep}, Bind: true}
	s, _, _, err := sasl2Run(t, cfg,
		sasl2Auth([]string{sasl2OneStep.Name}, []string{}, false),
		func(start xml.StartElement) string {
			if start.Name.Local == "authenticate" {
				return `<success xmlns='urn:xmpp:sasl:2'><bound xmlns='urn:xmpp:bind:0'/><authorization-identifier>alice@example.net/newres</authorization-identifier></success><stream:features/>`
			}
			return ""
		})
	if err != nil {
		t.Fatalf("NewClientSession: %v", err)
	}
	want := jid.MustParse("alice@example.net/newres")
	if !s.LocalAddr().Equal(want) {
		t.Errorf("LocalAddr: want=%s, got=%s", want, s.LocalAddr())
	}
}

func TestXEP0388_2_6_1_UnboundAuthzKeepsResource(t *testing.T) {
	cfg := xmpp.SASL2Config{Mechanisms: []sasl.Mechanism{sasl2OneStep}}
	s, _, _, err := sasl2Run(t, cfg,
		sasl2Auth([]string{sasl2OneStep.Name}, nil, false),
		func(start xml.StartElement) string {
			if start.Name.Local == "authenticate" {
				return `<success xmlns='urn:xmpp:sasl:2'><authorization-identifier>alice@example.net</authorization-identifier></success><stream:features/>`
			}
			return ""
		})
	if err != nil {
		t.Fatalf("NewClientSession: %v", err)
	}
	if want := smOrigin; !s.LocalAddr().Equal(want) {
		t.Errorf("LocalAddr: want=%s, got=%s", want, s.LocalAddr())
	}
}

func TestXEP0386_3_2_BoundSMEnabled(t *testing.T) {
	sm := xmpp.NewSM(xmpp.SMState{})
	cfg := xmpp.SASL2Config{Mechanisms: []sasl.Mechanism{sasl2OneStep}, Bind: true, SM: sm}
	s, _, _, err := sasl2Run(t, cfg,
		sasl2Auth([]string{sasl2OneStep.Name}, []string{"urn:xmpp:sm:3"}, false),
		func(start xml.StartElement) string {
			if start.Name.Local == "authenticate" {
				return `<success xmlns='urn:xmpp:sasl:2'><bound xmlns='urn:xmpp:bind:0'><enabled xmlns='urn:xmpp:sm:3' resume='true' id='xyz' location='loc1'/></bound><authorization-identifier>alice@example.net/res2</authorization-identifier></success><stream:features/>`
			}
			return ""
		})
	if err != nil {
		t.Fatalf("NewClientSession: %v", err)
	}
	if !s.SMEnabled() {
		t.Fatal("want SM enabled")
	}
	st := sm.State()
	want := jid.MustParse("alice@example.net/res2")
	if st.ID != "xyz" || st.Location != "loc1" || !st.JID.Equal(want) {
		t.Errorf("wrong SM state: %+v", st)
	}
}

func TestSession_WithLoggerReachesNegotiation(t *testing.T) {
	cfg := xmpp.SASL2Config{Mechanisms: []sasl.Mechanism{sasl2OneStep}, Bind: true}
	features := `<stream:features><secure xmlns='urn:test:secure'/></stream:features><stream:features>` +
		sasl2Auth([]string{sasl2OneStep.Name}, []string{}, false) + `</stream:features>`
	ours, _ := newSMPeer(t, features, func(start xml.StartElement) string {
		if start.Name.Local == "authenticate" {
			return `<success xmlns='urn:xmpp:sasl:2'><bound xmlns='urn:xmpp:bind:0'/><authorization-identifier>alice@example.net/res</authorization-identifier></success><stream:features/>`
		}
		return ""
	})
	var buf bytes.Buffer
	handler := slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	ctx := xmpp.WithLogger(smCtx(t), handler)
	_, err := xmpp.NewClientSession(ctx, smOrigin, ours, sasl2FakeSecure, xmpp.SASL2(cfg))
	if err != nil {
		t.Fatalf("NewClientSession: %v", err)
	}
	if got := buf.String(); !strings.Contains(got, "event=sasl2_inline") {
		t.Errorf("want sasl2_inline logged during negotiation, got %q", got)
	}
}

func TestXEP0198_9_1_InlineEnable(t *testing.T) {
	sm := xmpp.NewSM(xmpp.SMState{})
	cfg := xmpp.SASL2Config{Mechanisms: []sasl.Mechanism{sasl2OneStep}, Bind: true, SM: sm}
	s, _, _, err := runSASL2(t, cfg,
		sasl2Auth([]string{sasl2OneStep.Name}, []string{"urn:xmpp:sm:3"}, false),
		`<success xmlns='urn:xmpp:sasl:2'><bound xmlns='urn:xmpp:bind:0'><enabled xmlns='urn:xmpp:sm:3' resume='true' id='abc'/></bound><authorization-identifier>alice@example.net/res</authorization-identifier></success>`)
	if err != nil {
		t.Fatalf("negotiate: %v", err)
	}
	if !s.SMEnabled() {
		t.Error("want SM enabled inline")
	}
}

func TestXEP0198_9_1_1_InlineEnableFailed(t *testing.T) {
	sm := xmpp.NewSM(xmpp.SMState{})
	cfg := xmpp.SASL2Config{Mechanisms: []sasl.Mechanism{sasl2OneStep}, Bind: true, SM: sm}
	s, _, mask, err := runSASL2(t, cfg,
		sasl2Auth([]string{sasl2OneStep.Name}, []string{"urn:xmpp:sm:3"}, false),
		`<success xmlns='urn:xmpp:sasl:2'><bound xmlns='urn:xmpp:bind:0'><failed xmlns='urn:xmpp:sm:3'><not-authorized xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'/></failed></bound><authorization-identifier>alice@example.net/res</authorization-identifier></success>`)
	if err != nil {
		t.Fatalf("negotiate: want no error, got %v", err)
	}
	if mask != xmpp.Authn {
		t.Errorf("want Authn, got %v", mask)
	}
	if s.SMEnabled() {
		t.Error("want SM not enabled after a failed inline enable")
	}
	info, ok := s.SASL2Info()
	if !ok || !info.Bound {
		t.Errorf("want bound, got %+v ok=%v", info, ok)
	}
}

func TestXEP0198_9_2_InlineResume(t *testing.T) {
	sm := xmpp.NewSM(xmpp.SMState{})
	acked := newSMAcked(t, sm)
	smSentUnacked(t, sm, "r1", "r2", "r3")

	cfg := xmpp.SASL2Config{Mechanisms: []sasl.Mechanism{sasl2OneStep}, SM: sm}
	s, p, _, err := sasl2Run(t, cfg, sasl2Auth([]string{sasl2OneStep.Name}, nil, true), func(start xml.StartElement) string {
		if start.Name.Local == "authenticate" {
			return `<success xmlns='urn:xmpp:sasl:2'><resumed xmlns='urn:xmpp:sm:3' previd='old' h='1'/></success>`
		}
		return ""
	})
	if err != nil {
		t.Fatalf("NewClientSession: %v", err)
	}
	p.expect(t, "authenticate")
	acked.want("r1")
	for _, id := range []string{"r2", "r3"} {
		msg := p.expect(t, "message")
		if got := smAttr(msg, "id"); got != id {
			t.Errorf("resent: want id %s, got %v", id, msg)
		}
	}
	p.expect(t, "r")
	if !s.SMResumed() || !s.SMEnabled() {
		t.Error("want a resumed session")
	}
	if s.State()&xmpp.Ready == 0 {
		t.Error("want Ready")
	}
}

func TestXEP0198_9_2_ResumedWrongPrevid(t *testing.T) {
	sm := xmpp.NewSM(xmpp.SMState{ID: "r1", JID: smOrigin})
	cfg := xmpp.SASL2Config{Mechanisms: []sasl.Mechanism{sasl2OneStep}, SM: sm}
	_, _, _, err := runSASL2(t, cfg,
		sasl2Auth([]string{sasl2OneStep.Name}, nil, true),
		`<success xmlns='urn:xmpp:sasl:2'><resumed xmlns='urn:xmpp:sm:3' previd='other' h='0'/></success>`)
	if err == nil {
		t.Fatal("want an error for a wrong previd")
	}
}

func TestXEP0198_9_2_1_FailedResumeBinds(t *testing.T) {
	sm := xmpp.NewSM(xmpp.SMState{ID: "r1", JID: smOrigin})
	cfg := xmpp.SASL2Config{Mechanisms: []sasl.Mechanism{sasl2OneStep}, SM: sm, Bind: true}
	s, _, _, err := sasl2Run(t, cfg,
		sasl2Auth([]string{sasl2OneStep.Name}, []string{"urn:xmpp:sm:3"}, true),
		func(start xml.StartElement) string {
			if start.Name.Local == "authenticate" {
				return `<success xmlns='urn:xmpp:sasl:2'><failed xmlns='urn:xmpp:sm:3'><error type='cancel'><item-not-found xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'/><text>Unknown session</text></error></failed><bound xmlns='urn:xmpp:bind:0'><enabled xmlns='urn:xmpp:sm:3' resume='1' id='new1'/></bound><authorization-identifier>alice@example.net/newres</authorization-identifier></success><stream:features/>`
			}
			return ""
		})
	if err != nil {
		t.Fatalf("NewClientSession: %v", err)
	}
	info, ok := s.SASL2Info()
	if !ok || !info.Bound {
		t.Errorf("want bound, got %+v ok=%v", info, ok)
	}
	if !s.SMEnabled() {
		t.Error("want SM enabled from the bind fallback")
	}
	if st := sm.State(); st.ID != "new1" {
		t.Errorf("want the new SM-ID, got %+v", st)
	}
	want := jid.MustParse("alice@example.net/newres")
	if !s.LocalAddr().Equal(want) {
		t.Errorf("LocalAddr: want=%s, got=%s", want, s.LocalAddr())
	}
}

func TestXEP0198_9_2_FeaturesAfterResumeSkipped(t *testing.T) {
	sm := xmpp.NewSM(xmpp.SMState{ID: "old", JID: smOrigin, In: 5})
	cfg := xmpp.SASL2Config{Mechanisms: []sasl.Mechanism{sasl2OneStep}, SM: sm}
	s, p, ours, err := sasl2Run(t, cfg, sasl2Auth([]string{sasl2OneStep.Name}, nil, true), func(start xml.StartElement) string {
		if start.Name.Local == "authenticate" {
			return `<success xmlns='urn:xmpp:sasl:2'><resumed xmlns='urn:xmpp:sm:3' previd='old' h='5'/></success>`
		}
		return ""
	})
	if err != nil {
		t.Fatalf("NewClientSession: %v", err)
	}
	p.expect(t, "authenticate")
	p.expect(t, "r")
	var logBuf smLockedBuf
	s.SetLogger(slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelDebug})))
	smServe(t, s, ours)

	p.write(t, `<stream:features><ver xmlns='jabber:iq:version'/></stream:features>`)
	if h := smRequest(t, p); h != "5" {
		t.Errorf("want h=5 (the skipped features not counted), got %s", h)
	}
	if !strings.Contains(logBuf.String(), "features_skipped") {
		t.Errorf("want a features_skipped debug line, got %q", logBuf.String())
	}
}

func TestXEP0198_9_2_UnaskedResumeIgnored(t *testing.T) {
	cases := []struct {
		name    string
		success string
	}{
		{"ResumedWrongPrevid", `<resumed xmlns='urn:xmpp:sm:3' previd='x' h='0'/>`},
		{"Failed", `<failed xmlns='urn:xmpp:sm:3'/>`},
		{"ResumedNoPrevid", `<resumed xmlns='urn:xmpp:sm:3' h='0'/>`},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			cfg := xmpp.SASL2Config{Mechanisms: []sasl.Mechanism{sasl2OneStep}}
			_, _, mask, err := runSASL2(t, cfg, sasl2Auth([]string{sasl2OneStep.Name}, nil, false),
				`<success xmlns='urn:xmpp:sasl:2'>`+c.success+`</success>`)
			if err != nil {
				t.Fatalf("negotiate: %v", err)
			}
			if mask&xmpp.Ready != 0 {
				t.Errorf("want no Ready from an unasked %s, got %v", c.name, mask)
			}
		})
	}
}

func TestXEP0388_2_6_1_VerifyBeforeApply(t *testing.T) {
	sm := xmpp.NewSM(xmpp.SMState{})
	acked := newSMAcked(t, sm)
	smSentUnacked(t, sm, "v1")
	before := sm.State()
	cfg := xmpp.SASL2Config{Mechanisms: []sasl.Mechanism{sasl2Verify}, SM: sm}
	_, _, _, err := runSASL2(t, cfg, sasl2Auth([]string{sasl2Verify.Name}, nil, true),
		`<success xmlns='urn:xmpp:sasl:2'><additional-data>YmFk</additional-data><resumed xmlns='urn:xmpp:sm:3' previd='old' h='1'/></success>`)
	if err == nil {
		t.Fatal("want an error for bad verification data")
	}
	if st := sm.State(); !smStateEq(st, before) {
		t.Errorf("sm state changed on a failed verification: before=%+v after=%+v", before, st)
	}
	acked.none()
}

func TestXEP0198_9_1_EnableResetsQueue(t *testing.T) {
	sm := xmpp.NewSM(xmpp.SMState{})
	smSentUnacked(t, sm, "stale1", "stale2")
	if len(sm.Unacked()) == 0 {
		t.Fatal("setup: want a stale queue")
	}
	cfg := xmpp.SASL2Config{Mechanisms: []sasl.Mechanism{sasl2OneStep}, Bind: true, SM: sm}
	_, _, _, err := runSASL2(t, cfg,
		sasl2Auth([]string{sasl2OneStep.Name}, []string{"urn:xmpp:sm:3"}, false),
		`<success xmlns='urn:xmpp:sasl:2'><bound xmlns='urn:xmpp:bind:0'><enabled xmlns='urn:xmpp:sm:3' resume='true' id='new'/></bound><authorization-identifier>alice@example.net/res</authorization-identifier></success>`)
	if err != nil {
		t.Fatalf("negotiate: %v", err)
	}
	if got := sm.Unacked(); len(got) != 0 {
		t.Errorf("want the stale queue reset, got %q", got)
	}
}

func TestXEP0198_9_1_FailedSetsSMTried(t *testing.T) {
	sm := xmpp.NewSM(xmpp.SMState{})
	cfg := xmpp.SASL2Config{Mechanisms: []sasl.Mechanism{sasl2OneStep}, Bind: true, SM: sm}
	s, _, _, err := runSASL2(t, cfg,
		sasl2Auth([]string{sasl2OneStep.Name}, []string{"urn:xmpp:sm:3"}, false),
		`<success xmlns='urn:xmpp:sasl:2'><bound xmlns='urn:xmpp:bind:0'><failed xmlns='urn:xmpp:sm:3'><not-authorized xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'/></failed></bound><authorization-identifier>alice@example.net/res</authorization-identifier></success>`)
	if err != nil {
		t.Fatalf("negotiate: %v", err)
	}
	if err := s.EnableSM(smCtx(t), sm); err == nil || !strings.Contains(err.Error(), "one enable attempt") {
		t.Errorf("want 'one enable attempt per stream', got %v", err)
	}
}

func TestXEP0386_3_2_BoundRequiresAuthz(t *testing.T) {
	cfg := xmpp.SASL2Config{Mechanisms: []sasl.Mechanism{sasl2OneStep}, Bind: true}
	_, _, _, err := runSASL2(t, cfg,
		sasl2Auth([]string{sasl2OneStep.Name}, []string{}, false),
		`<success xmlns='urn:xmpp:sasl:2'><bound xmlns='urn:xmpp:bind:0'/></success>`)
	if err == nil {
		t.Fatal("want an error for a bound success without authorization-identifier")
	}
}

func TestXEP0484_3_2_RequestTokenWithPassword(t *testing.T) {
	cfg := xmpp.SASL2Config{
		Mechanisms: []sasl.Mechanism{sasl2OneStep},
		UserAgent:  xmpp.UserAgent{ID: "11111111-1111-4111-8111-111111111111"},
		OnToken:    func(xmpp.FASTToken) {},
	}
	authXML := sasl2AuthFast([]string{sasl2OneStep.Name}, []string{"HT-SHA-256-EXPR", "HT-SHA-256-NONE"})
	_, written, _, err := runSASL2(t, cfg, authXML, `<success xmlns='urn:xmpp:sasl:2'/>`)
	if err != nil {
		t.Fatalf("negotiate: %v", err)
	}
	if !strings.Contains(written, `<request-token xmlns="urn:xmpp:fast:0" mechanism="HT-SHA-256-NONE">`) {
		t.Errorf("want a request-token element, got %q", written)
	}
}

func TestXEP0484_3_2_RequestOfferedMechanism(t *testing.T) {
	t.Run("offered", func(t *testing.T) {
		cfg := xmpp.SASL2Config{
			Mechanisms: []sasl.Mechanism{sasl2OneStep},
			UserAgent:  xmpp.UserAgent{ID: "11111111-1111-4111-8111-111111111111"},
			OnToken:    func(xmpp.FASTToken) {},
		}
		authXML := sasl2AuthFast([]string{sasl2OneStep.Name}, []string{"HT-SHA-256-NONE"})
		_, written, _, err := runSASL2(t, cfg, authXML, `<success xmlns='urn:xmpp:sasl:2'/>`)
		if err != nil {
			t.Fatalf("negotiate: %v", err)
		}
		if !strings.Contains(written, `mechanism="HT-SHA-256-NONE"`) {
			t.Errorf("want the offered mechanism, got %q", written)
		}
	})
	t.Run("downgrade guard", func(t *testing.T) {
		cfg := xmpp.SASL2Config{
			Mechanisms: []sasl.Mechanism{sasl2OneStepPlus},
			UserAgent:  xmpp.UserAgent{ID: "11111111-1111-4111-8111-111111111111"},
			OnToken:    func(xmpp.FASTToken) {},
		}
		authXML := sasl2AuthFast([]string{sasl2OneStepPlus.Name}, []string{"HT-SHA-256-NONE"})
		_, written, _, err := runSASL2(t, cfg, authXML, `<success xmlns='urn:xmpp:sasl:2'/>`)
		if err != nil {
			t.Fatalf("negotiate: %v", err)
		}
		if strings.Contains(written, "request-token") {
			t.Errorf("want no request-token after a -PLUS login with only NONE listed, got %q", written)
		}
	})
}

func TestXEP0484_3_3_TokenParsed(t *testing.T) {
	t.Run("ok", func(t *testing.T) {
		var got xmpp.FASTToken
		calls := 0
		cfg := xmpp.SASL2Config{
			Mechanisms: []sasl.Mechanism{sasl2OneStep},
			UserAgent:  xmpp.UserAgent{ID: "11111111-1111-4111-8111-111111111111"},
			OnToken: func(tok xmpp.FASTToken) {
				calls++
				got = tok
			},
		}
		authXML := sasl2AuthFast([]string{sasl2OneStep.Name}, []string{"HT-SHA-256-NONE"})
		var logBuf bytes.Buffer
		_, _, _, err := runSASL2(t, cfg, authXML,
			`<success xmlns='urn:xmpp:sasl:2'><token xmlns='urn:xmpp:fast:0' token='sekrit' expiry='2027-01-03T00:22:07.844603Z'/></success>`, &logBuf)
		if err != nil {
			t.Fatalf("negotiate: %v", err)
		}

		if log := logBuf.String(); !strings.Contains(log, "fast_token_received") || strings.Contains(log, "sekrit") {
			t.Errorf("want a fast_token_received line without the token, got %q", log)
		}
		if calls != 1 {
			t.Fatalf("want 1 OnToken call, got %d", calls)
		}
		if got.Mechanism != "HT-SHA-256-NONE" || got.Token != "sekrit" {
			t.Errorf("want mechanism=HT-SHA-256-NONE token=sekrit, got %+v", got)
		}
		want, parseErr := time.Parse(time.RFC3339, "2027-01-03T00:22:07.844603Z")
		if parseErr != nil {
			t.Fatalf("parse want expiry: %v", parseErr)
		}
		if !got.Expiry.Equal(want) {
			t.Errorf("want expiry %v, got %v", want, got.Expiry)
		}
	})
	for name, token := range map[string]string{
		"missing token":  `<token xmlns='urn:xmpp:fast:0' expiry='2027-01-03T00:22:07.844603Z'/>`,
		"missing expiry": `<token xmlns='urn:xmpp:fast:0' token='sekrit'/>`,
		"bad expiry":     `<token xmlns='urn:xmpp:fast:0' token='sekrit' expiry='tomorrow'/>`,
	} {
		t.Run(name, func(t *testing.T) {
			calls := 0
			cfg := xmpp.SASL2Config{
				Mechanisms: []sasl.Mechanism{sasl2OneStep},
				UserAgent:  xmpp.UserAgent{ID: "11111111-1111-4111-8111-111111111111"},
				OnToken:    func(xmpp.FASTToken) { calls++ },
			}
			authXML := sasl2AuthFast([]string{sasl2OneStep.Name}, []string{"HT-SHA-256-NONE"})
			_, _, _, err := runSASL2(t, cfg, authXML, `<success xmlns='urn:xmpp:sasl:2'>`+token+`</success>`)
			if err != nil {
				t.Fatalf("negotiate: %v", err)
			}
			if calls != 0 {
				t.Errorf("want no OnToken call, got %d", calls)
			}
		})
	}
}

func TestXEP0484_4_1_FromAndUserAgent(t *testing.T) {
	cfg := xmpp.SASL2Config{
		Mechanisms: []sasl.Mechanism{sasl2OneStep},
		Token:      &xmpp.FASTToken{Mechanism: "HT-SHA-256-NONE", Token: "toksekrit"},
		OnToken:    func(xmpp.FASTToken) {},
	}
	authXML := sasl2AuthFast([]string{sasl2OneStep.Name}, []string{"HT-SHA-256-NONE"})
	_, written, _, err := runSASL2(t, cfg, authXML, `<success xmlns='urn:xmpp:sasl:2'/>`)
	if err != nil {
		t.Fatalf("negotiate: %v", err)
	}
	if strings.Contains(written, "request-token") {
		t.Errorf("want no request-token without a user-agent id, got %q", written)
	}
	if strings.Contains(written, `<fast xmlns="urn:xmpp:fast:0">`) {
		t.Errorf("want no token login without a user-agent id, got %q", written)
	}
	if !strings.Contains(written, `mechanism="X-SASL2-ONE"`) {
		t.Errorf("want the password mechanism, got %q", written)
	}
}

func htResponderMAC(token string) string {
	mac := hmac.New(sha256.New, []byte(token))
	mac.Write([]byte("Responder"))
	return base64.StdEncoding.EncodeToString(mac.Sum(nil))
}

func TestXEP0484_3_4_AuthWithToken(t *testing.T) {
	cfg := xmpp.SASL2Config{
		Mechanisms: []sasl.Mechanism{sasl2OneStep},
		UserAgent:  xmpp.UserAgent{ID: "11111111-1111-4111-8111-111111111111"},
		Token:      &xmpp.FASTToken{Mechanism: "HT-SHA-256-NONE", Token: "toksekrit"},
		OnToken:    func(xmpp.FASTToken) {},
	}
	authXML := sasl2AuthFast([]string{sasl2OneStep.Name}, []string{"HT-SHA-256-NONE"})
	success := `<success xmlns='urn:xmpp:sasl:2'><additional-data>` + htResponderMAC("toksekrit") + `</additional-data></success>`
	_, written, _, err := runSASL2(t, cfg, authXML, success)
	if err != nil {
		t.Fatalf("negotiate: %v", err)
	}
	if !strings.Contains(written, `<authenticate xmlns="urn:xmpp:sasl:2" mechanism="HT-SHA-256-NONE">`) {
		t.Errorf("want the stored mechanism on authenticate, got %q", written)
	}
	if !strings.Contains(written, `<fast xmlns="urn:xmpp:fast:0">`) {
		t.Errorf("want a fast element, got %q", written)
	}
	if strings.Contains(written, "request-token") {
		t.Errorf("want no request-token for a token login, got %q", written)
	}
}

func TestXEP0484_3_4_TokenOnlyWithItsMechanism(t *testing.T) {
	cfg := xmpp.SASL2Config{
		Mechanisms: []sasl.Mechanism{sasl2OneStep},
		UserAgent:  xmpp.UserAgent{ID: "11111111-1111-4111-8111-111111111111"},
		Token:      &xmpp.FASTToken{Mechanism: "HT-SHA-256-EXPR", Token: "toksekrit"},
		OnToken:    func(xmpp.FASTToken) {},
	}
	authXML := sasl2AuthFast([]string{sasl2OneStep.Name}, []string{"HT-SHA-256-NONE"})
	_, written, _, err := runSASL2(t, cfg, authXML, `<success xmlns='urn:xmpp:sasl:2'/>`)
	if err != nil {
		t.Fatalf("negotiate: %v", err)
	}
	if !strings.Contains(written, `mechanism="X-SASL2-ONE"`) {
		t.Errorf("want the password mechanism, got %q", written)
	}
	if strings.Contains(written, `<fast xmlns="urn:xmpp:fast:0">`) {
		t.Errorf("want no token login, got %q", written)
	}
	if !strings.Contains(written, "request-token") {
		t.Errorf("want a request-token from the password path, got %q", written)
	}
}

func TestXEP0484_3_5_RotatedTokenStored(t *testing.T) {
	var got xmpp.FASTToken
	calls := 0
	cfg := xmpp.SASL2Config{
		Mechanisms: []sasl.Mechanism{sasl2OneStep},
		UserAgent:  xmpp.UserAgent{ID: "11111111-1111-4111-8111-111111111111"},
		Token:      &xmpp.FASTToken{Mechanism: "HT-SHA-256-NONE", Token: "toksekrit"},
		OnToken: func(tok xmpp.FASTToken) {
			calls++
			got = tok
		},
	}
	authXML := sasl2AuthFast([]string{sasl2OneStep.Name}, []string{"HT-SHA-256-NONE"})
	success := `<success xmlns='urn:xmpp:sasl:2'><additional-data>` + htResponderMAC("toksekrit") + `</additional-data>` +
		`<token xmlns='urn:xmpp:fast:0' token='newsekrit' expiry='2027-01-03T00:22:07.844603Z'/></success>`
	_, _, _, err := runSASL2(t, cfg, authXML, success)
	if err != nil {
		t.Fatalf("negotiate: %v", err)
	}
	if calls != 1 {
		t.Fatalf("want 1 OnToken call, got %d", calls)
	}
	if got.Mechanism != "HT-SHA-256-NONE" || got.Token != "newsekrit" {
		t.Errorf("want mechanism=HT-SHA-256-NONE token=newsekrit, got %+v", got)
	}
}

func TestXEP0484_4_1_FailedTokenFallsBack(t *testing.T) {
	for _, cond := range []string{"not-authorized", "credentials-expired"} {
		t.Run(cond, func(t *testing.T) {
			failed := 0
			cfg := xmpp.SASL2Config{
				Mechanisms:  []sasl.Mechanism{sasl2OneStep},
				UserAgent:   xmpp.UserAgent{ID: "11111111-1111-4111-8111-111111111111"},
				Token:       &xmpp.FASTToken{Mechanism: "HT-SHA-256-NONE", Token: "toksekrit"},
				OnToken:     func(xmpp.FASTToken) {},
				OnTokenFail: func() { failed++ },
			}
			authXML := sasl2AuthFast([]string{sasl2OneStep.Name}, []string{"HT-SHA-256-NONE"})
			fail := `<failure xmlns='urn:xmpp:sasl:2'><` + cond + ` xmlns='urn:ietf:params:xml:ns:xmpp-sasl'/></failure>`
			var logBuf bytes.Buffer
			_, written, mask, err := runSASL2(t, cfg, authXML, fail+`<success xmlns='urn:xmpp:sasl:2'/>`, &logBuf)
			if err != nil {
				t.Fatalf("negotiate: %v", err)
			}
			if mask&xmpp.Authn == 0 {
				t.Errorf("want Authn after the password fallback, got %v", mask)
			}
			if failed != 1 {
				t.Fatalf("want 1 OnTokenFail call, got %d", failed)
			}

			if log := logBuf.String(); !strings.Contains(log, "fast_token_failed") || strings.Contains(log, "toksekrit") {
				t.Errorf("want a fast_token_failed line without the token, got %q", log)
			}
			if n := strings.Count(written, "<authenticate "); n != 2 {
				t.Fatalf("want 2 authenticate attempts, got %d: %q", n, written)
			}
			if !strings.Contains(written, `mechanism="HT-SHA-256-NONE"`) || !strings.Contains(written, `mechanism="X-SASL2-ONE"`) {
				t.Errorf("want the token mechanism then the password one, got %q", written)
			}
			if !strings.Contains(written, "request-token") {
				t.Errorf("want a request-token on the password fallback, got %q", written)
			}
		})
	}

	t.Run("fallback_fails", func(t *testing.T) {
		cfg := xmpp.SASL2Config{
			Mechanisms:  []sasl.Mechanism{sasl2OneStep},
			UserAgent:   xmpp.UserAgent{ID: "11111111-1111-4111-8111-111111111111"},
			Token:       &xmpp.FASTToken{Mechanism: "HT-SHA-256-NONE", Token: "toksekrit"},
			OnToken:     func(xmpp.FASTToken) {},
			OnTokenFail: func() {},
		}
		authXML := sasl2AuthFast([]string{sasl2OneStep.Name}, []string{"HT-SHA-256-NONE"})
		fail := `<failure xmlns='urn:xmpp:sasl:2'><not-authorized xmlns='urn:ietf:params:xml:ns:xmpp-sasl'/></failure>`
		_, written, _, err := runSASL2(t, cfg, authXML, fail+fail)
		var sErr saslerr.Error
		if !errors.As(err, &sErr) {
			t.Fatalf("want the fallback's own saslerr.Error, got %v", err)
		}
		if n := strings.Count(written, "<authenticate "); n != 2 {
			t.Fatalf("want exactly 2 authenticate attempts, no third, got %d: %q", n, written)
		}
	})
}
