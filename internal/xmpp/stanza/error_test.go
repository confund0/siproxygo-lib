// Copyright 2016 The Mellium Contributors.
// Use of this source code is governed by the BSD 2-clause
// license that can be found in the LICENSE file.

package stanza_test

import (
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"

	"github.com/confund0/siproxygo-lib/internal/xmpp/internal/xmpptest"
	"github.com/confund0/siproxygo-lib/internal/xmpp/jid"
	"github.com/confund0/siproxygo-lib/internal/xmpp/stanza"
	"mellium.im/xmlstream"
)

var (
	_ error               = stanza.Error{}
	_ xmlstream.WriterTo  = stanza.Error{}
	_ xmlstream.Marshaler = stanza.Error{}

	simpleText = map[string]string{
		"": "test",
	}
)

var cmpTests = [...]struct {
	err    error
	target error
	is     bool
}{
	0: {
		err:    stanza.Error{},
		target: errors.New("test"),
	},
	1: {
		err:    stanza.Error{},
		target: stanza.Error{},
		is:     true,
	},
	2: {
		err:    stanza.Error{Type: stanza.Cancel},
		target: stanza.Error{},
		is:     true,
	},
	3: {
		err:    stanza.Error{Condition: stanza.UnexpectedRequest},
		target: stanza.Error{},
		is:     true,
	},
	4: {
		err:    stanza.Error{Type: stanza.Auth, Condition: stanza.UndefinedCondition},
		target: stanza.Error{},
		is:     true,
	},
	5: {
		err:    stanza.Error{Type: stanza.Cancel},
		target: stanza.Error{Type: stanza.Auth},
	},
	6: {
		err:    stanza.Error{Type: stanza.Auth},
		target: stanza.Error{Type: stanza.Auth},
		is:     true,
	},
	7: {
		err:    stanza.Error{Type: stanza.Continue, Condition: stanza.SubscriptionRequired},
		target: stanza.Error{Type: stanza.Continue},
		is:     true,
	},
	8: {
		err:    stanza.Error{Type: stanza.Continue},
		target: stanza.Error{Type: stanza.Continue, Condition: stanza.SubscriptionRequired},
	},
	9: {
		err:    stanza.Error{Condition: stanza.BadRequest},
		target: stanza.Error{Condition: stanza.Conflict},
	},
	10: {
		err:    stanza.Error{Condition: stanza.FeatureNotImplemented},
		target: stanza.Error{Condition: stanza.FeatureNotImplemented},
		is:     true,
	},
	11: {
		err:    stanza.Error{Type: stanza.Continue, Condition: stanza.Forbidden},
		target: stanza.Error{Condition: stanza.Forbidden},
		is:     true,
	},
	12: {
		err:    stanza.Error{Condition: stanza.Forbidden},
		target: stanza.Error{Type: stanza.Continue, Condition: stanza.Forbidden},
	},
}

func TestCmp(t *testing.T) {
	for i, tc := range cmpTests {
		t.Run(fmt.Sprintf("%d", i), func(t *testing.T) {
			is := errors.Is(tc.err, tc.target)
			if is != tc.is {
				t.Errorf("unexpected comparison, want=%t, got=%t", tc.is, is)
			}
		})
	}
}

func TestErrorReturnsCondition(t *testing.T) {
	s := stanza.Error{Condition: "leprosy"}
	if string(s.Condition) != s.Error() {
		t.Errorf("expected stanza error to return condition `leprosy` but got %s", s.Error())
	}
	const expected = "Text"
	s = stanza.Error{Condition: "nope", Text: map[string]string{
		"": expected,
	}}
	if expected != s.Error() {
		t.Errorf("expected stanza error to return text %q but got %q", expected, s.Error())
	}
}

var errorEncodingTests = []xmpptest.EncodingTestCase{
	0: {
		Value:       &stanza.Error{},
		XML:         `<error><undefined-condition xmlns="urn:ietf:params:xml:ns:xmpp-stanzas"></undefined-condition></error>`,
		NoUnmarshal: true,
	},
	1: {
		Value: &stanza.Error{Condition: stanza.UndefinedCondition},
		XML:   `<error><undefined-condition xmlns="urn:ietf:params:xml:ns:xmpp-stanzas"></undefined-condition></error>`,
	},
	2: {
		Value: &stanza.Error{Condition: stanza.UnexpectedRequest},
		XML:   `<error><unexpected-request xmlns="urn:ietf:params:xml:ns:xmpp-stanzas"></unexpected-request></error>`,
	},
	3: {
		Value: &stanza.Error{Type: stanza.Cancel, Condition: stanza.UnexpectedRequest},
		XML:   `<error type="cancel"><unexpected-request xmlns="urn:ietf:params:xml:ns:xmpp-stanzas"></unexpected-request></error>`,
	},
	4: {
		Value: &stanza.Error{Type: stanza.Wait, Condition: stanza.UndefinedCondition},
		XML:   `<error type="wait"><undefined-condition xmlns="urn:ietf:params:xml:ns:xmpp-stanzas"></undefined-condition></error>`,
	},
	5: {
		Value: &stanza.Error{Type: stanza.Modify, By: jid.MustParse("test@example.net"), Condition: stanza.SubscriptionRequired},
		XML:   `<error type="modify" by="test@example.net"><subscription-required xmlns="urn:ietf:params:xml:ns:xmpp-stanzas"></subscription-required></error>`,
	},
	6: {
		Value: &stanza.Error{Type: stanza.Continue, Condition: stanza.ServiceUnavailable, Text: simpleText},
		XML:   `<error type="continue"><service-unavailable xmlns="urn:ietf:params:xml:ns:xmpp-stanzas"></service-unavailable><text xmlns="urn:ietf:params:xml:ns:xmpp-stanzas">test</text></error>`,
	},
	7: {XML: "", Value: &stanza.Error{}, Err: io.EOF, NoMarshal: true},
	8: {
		XML: `<error type="auth"><resource-constraint xmlns="urn:ietf:params:xml:ns:xmpp-stanzas"></resource-constraint><text xmlns="urn:ietf:params:xml:ns:xmpp-stanzas" xml:lang="en">test</text></error>`,
		Value: &stanza.Error{Type: stanza.Auth, Condition: stanza.ResourceConstraint, Text: map[string]string{
			"en": "test",
		}},
	},
	9: {
		Value:     &stanza.Error{By: jid.JID{}, Condition: stanza.RemoteServerNotFound},
		XML:       `<error by=""><remote-server-not-found xmlns="urn:ietf:params:xml:ns:xmpp-stanzas"></remote-server-not-found></error>`,
		NoMarshal: true,
	},
	10: {

		Value:       &stanza.Error{Condition: stanza.Condition("other")},
		XML:         `<error><other xmlns="urn:ietf:params:xml:ns:xmpp-stanzas"></other></error>`,
		NoUnmarshal: true,
	},
	11: {
		XML: `<error type="auth"><resource-constraint xmlns="urn:ietf:params:xml:ns:xmpp-stanzas"></resource-constraint><text xmlns="urn:ietf:params:xml:ns:xmpp-stanzas" xml:lang="de">German</text><text xmlns="urn:ietf:params:xml:ns:xmpp-stanzas" xml:lang="en">test</text></error>`,
		Value: &stanza.Error{Type: stanza.Auth, Condition: stanza.ResourceConstraint, Text: map[string]string{
			"en": "test",
			"de": "German",
		}},
	},
	12: {
		Value:     &stanza.Error{Type: stanza.Continue, Condition: stanza.ServiceUnavailable, Text: simpleText, App: xml.Name{Space: "urn:example:errors", Local: "foo"}},
		XML:       `<error type="continue"><foo xmlns="urn:example:errors"/><service-unavailable xmlns="urn:ietf:params:xml:ns:xmpp-stanzas"></service-unavailable><bar xmlns="urn:example:errors"/><text xmlns="urn:ietf:params:xml:ns:xmpp-stanzas">test</text></error>`,
		NoMarshal: true,
	},
}

func TestEncodeError(t *testing.T) {
	xmpptest.RunEncodingTests(t, errorEncodingTests)
}

func TestWrapError(t *testing.T) {
	stanzaErr := stanza.Error{Condition: stanza.RecipientUnavailable, Text: map[string]string{
		"ac-u": "test",
	}}
	r := stanzaErr.Wrap(xmlstream.Wrap(nil, xml.StartElement{Name: xml.Name{Local: "foo"}}))
	var buf strings.Builder
	e := xml.NewEncoder(&buf)
	_, err := xmlstream.Copy(e, r)
	if err != nil {
		t.Fatalf("error copying tokens: %v", err)
	}
	if err = e.Flush(); err != nil {
		t.Fatalf("error flushing buffer: %v", err)
	}
	const expected = `<error><recipient-unavailable xmlns="urn:ietf:params:xml:ns:xmpp-stanzas"></recipient-unavailable><text xmlns="urn:ietf:params:xml:ns:xmpp-stanzas" xml:lang="ac-u">test</text><foo></foo></error>`
	if out := buf.String(); out != expected {
		t.Errorf("wrong output: want=%v, got=%v", expected, out)
	}
}

func TestRFC6120_8_3_UnmarshalErrorWhitespace(t *testing.T) {
	d := xml.NewDecoder(strings.NewReader("\n  <error type='cancel'><item-not-found xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'/></error>"))
	e, err := stanza.UnmarshalError(d)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if e.Condition != stanza.ItemNotFound {
		t.Errorf("wrong condition: want=%v, got=%v", stanza.ItemNotFound, e.Condition)
	}
}

func unmarshalError(t *testing.T, raw string) stanza.Error {
	t.Helper()
	e, err := stanza.UnmarshalError(xml.NewDecoder(strings.NewReader(raw)))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	return e
}

func TestRFC6120_8_3_2_UnknownConditionIsUndefined(t *testing.T) {
	e := unmarshalError(t, `<error type='cancel'><future-condition xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'/></error>`)
	if e.Condition != stanza.UndefinedCondition {
		t.Errorf("wrong condition: want=%v, got=%v", stanza.UndefinedCondition, e.Condition)
	}
}

func TestRFC6120_8_3_2_MissingConditionIsUndefined(t *testing.T) {
	for _, raw := range []string{
		`<error type='cancel'/>`,
		`<error type='cancel'><text xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'>no condition</text></error>`,
		`<error type='cancel'><service-unavailable xmlns='urn:example'/></error>`,
	} {
		if e := unmarshalError(t, raw); e.Condition != stanza.UndefinedCondition {
			t.Errorf("%s: want=%v, got=%v", raw, stanza.UndefinedCondition, e.Condition)
		}
	}
}

func TestRFC6120_8_3_2_TextNamespaceAndLang(t *testing.T) {
	e := unmarshalError(t, `<error type='cancel'><item-not-found xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'/>`+
		`<text xmlns='urn:ietf:params:xml:ns:xmpp-stanzas' xml:lang='de'>nicht da</text>`+
		`<text xmlns='urn:example'>wrong namespace</text></error>`)
	if e.Condition != stanza.ItemNotFound {
		t.Errorf("wrong condition: want=%v, got=%v", stanza.ItemNotFound, e.Condition)
	}
	if len(e.Text) != 1 || e.Text["de"] != "nicht da" {
		t.Errorf("wrong text: got %v, want map[de:nicht da]", e.Text)
	}
}

func TestRFC6120_8_3_4_AppConditionIgnored(t *testing.T) {
	e := unmarshalError(t, `<error type='modify'><unsupported xmlns='urn:example:app'/>`+
		`<bad-request xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'/>`+
		`<text xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'>bad</text></error>`)
	if e.Condition != stanza.BadRequest || e.Type != stanza.Modify || e.Text[""] != "bad" {
		t.Errorf("got %s/%s/%v, want modify/bad-request/bad", e.Type, e.Condition, e.Text)
	}
}

func TestRFC6120_8_3_4_AppConditionKept(t *testing.T) {
	app := xml.Name{Space: "http://jabber.org/protocol/pubsub#errors", Local: "precondition-not-met"}
	for _, raw := range []string{
		`<error type='cancel'><conflict xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'/>` +
			`<text xmlns='urn:example'>no</text><precondition-not-met xmlns='http://jabber.org/protocol/pubsub#errors'/></error>`,
		`<error type='cancel'><precondition-not-met xmlns='http://jabber.org/protocol/pubsub#errors'/>` +
			`<conflict xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'/></error>`,
	} {
		if e := unmarshalError(t, raw); e.Condition != stanza.Conflict || e.App != app {
			t.Errorf("%s: got %s/%v, want conflict/%v", raw, e.Condition, e.App, app)
		}
	}
	if e := unmarshalError(t, `<error type='cancel'><conflict xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'/></error>`); e.App != (xml.Name{}) {
		t.Errorf("got app %v, want none", e.App)
	}

	var b strings.Builder
	e := stanza.Error{Type: stanza.Cancel, Condition: stanza.Conflict, Text: map[string]string{"": "t"}, App: app}
	if err := xml.NewEncoder(&b).Encode(e); err != nil {
		t.Fatal(err)
	}
	want := `<error type="cancel"><conflict xmlns="urn:ietf:params:xml:ns:xmpp-stanzas"></conflict>` +
		`<text xmlns="urn:ietf:params:xml:ns:xmpp-stanzas">t</text>` +
		`<precondition-not-met xmlns="http://jabber.org/protocol/pubsub#errors"></precondition-not-met></error>`
	if b.String() != want {
		t.Errorf("wrong XML:\nwant=%s\n got=%s", want, b.String())
	}
	if got := unmarshalError(t, b.String()); got.App != app {
		t.Errorf("round trip: got app %v, want %v", got.App, app)
	}
}

func TestRFC6120_8_3_4_AppConditionAttrs(t *testing.T) {
	app := xml.Name{Space: "urn:xmpp:channel-search:0:error", Local: "rate-limit"}
	raw := `<error type='wait'><resource-constraint xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'/>` +
		`<rate-limit xmlns='urn:xmpp:channel-search:0:error' retry-after='60'/></error>`
	e := unmarshalError(t, raw)
	if e.App != app || len(e.AppAttr) != 1 || e.AppAttr[0].Name.Local != "retry-after" || e.AppAttr[0].Value != "60" {
		t.Fatalf("got app %v attr %v, want %v retry-after=60", e.App, e.AppAttr, app)
	}

	var b strings.Builder
	if err := xml.NewEncoder(&b).Encode(e); err != nil {
		t.Fatal(err)
	}
	got := unmarshalError(t, b.String())
	if got.App != app || len(got.AppAttr) != 1 || got.AppAttr[0].Value != "60" {
		t.Errorf("round trip: got app %v attr %v, want retry-after=60", got.App, got.AppAttr)
	}
}

func TestRFC6120_8_3_1_ErrorAfterOriginalPayload(t *testing.T) {
	e := unmarshalError(t, `<query xmlns='jabber:iq:roster'><item jid='a@example.net'><error/></item></query>`+
		`<error type='auth'><forbidden xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'/></error>`)
	if e.Condition != stanza.Forbidden || e.Type != stanza.Auth {
		t.Errorf("got %s/%s, want auth/forbidden", e.Type, e.Condition)
	}
}
