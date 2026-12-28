// Copyright 2016 The Mellium Contributors.
// Use of this source code is governed by the BSD 2-clause
// license that can be found in the LICENSE file.

package xmpp_test

import (
	"bytes"
	"context"
	"encoding/xml"
	"io"
	"strings"
	"testing"

	"github.com/confund0/siproxygo-lib/internal/xmpp"
	"github.com/confund0/siproxygo-lib/internal/xmpp/internal/ns"
	"github.com/confund0/siproxygo-lib/internal/xmpp/internal/saslerr"
	"github.com/confund0/siproxygo-lib/internal/xmpp/internal/xmpptest"
	"mellium.im/sasl"
)

func TestSASLPanicsNoMechanisms(t *testing.T) {
	defer func() {
		if r := recover(); r == nil {
			t.Error("Expected call to SASL() with no mechanisms to panic")
		}
	}()
	_ = xmpp.SASL("", "")
}

func TestSASLList(t *testing.T) {
	b := &bytes.Buffer{}
	e := xml.NewEncoder(b)
	start := xml.StartElement{Name: xml.Name{Space: ns.SASL, Local: "mechanisms"}}
	s := xmpp.SASL("", "", sasl.Plain, sasl.ScramSha256)
	req, err := s.List(context.Background(), e, start)
	switch {
	case err != nil:
		t.Fatal(err)
	case req != true:
		t.Error("Expected SASL to be a required feature")
	}
	if err = e.Flush(); err != nil {
		t.Fatal(err)
	}

	if !bytes.Contains(b.Bytes(), []byte(`<mechanism>PLAIN</mechanism>`)) {
		t.Error("Expected mechanisms list to include PLAIN")
	}
	if !bytes.Contains(b.Bytes(), []byte(`<mechanism>SCRAM-SHA-256</mechanism>`)) {
		t.Error("Expected mechanisms list to include SCRAM-SHA-256")
	}

	d := xml.NewDecoder(b)
	tok, err := d.Token()
	if err != nil {
		t.Fatal(err)
	}
	se := tok.(xml.StartElement)
	if se.Name.Local != "mechanisms" || se.Name.Space != ns.SASL {
		t.Errorf("Unexpected name for mechanisms start element: %+v", se.Name)
	}

	_, err = d.Token()
	if err != nil {
		t.Fatal(err)
	}
	err = d.Skip()
	if err != nil {
		t.Fatal(err)
	}
	_, err = d.Token()
	if err != nil {
		t.Fatal(err)
	}
	err = d.Skip()
	if err != nil {
		t.Fatal(err)
	}

	tok, err = d.Token()
	if err != nil {
		t.Fatal(err)
	}
	_ = tok.(xml.EndElement)
}

func TestSASLParse(t *testing.T) {
	s := xmpp.SASL("", "", sasl.Plain)
	for _, test := range []struct {
		xml   string
		items []string
		err   bool
	}{
		{`<mechanisms xmlns='urn:ietf:params:xml:ns:xmpp-sasl'>
		<mechanism>EXTERNAL</mechanism>
		<mechanism>SCRAM-SHA-1-PLUS</mechanism>
		<mechanism>SCRAM-SHA-1</mechanism>
		<mechanism>PLAIN</mechanism>
		</mechanisms>`, []string{"EXTERNAL", "PLAIN", "SCRAM-SHA-1-PLUS", "SCRAM-SHA-1"}, false},
		{`<oops xmlns='urn:ietf:params:xml:ns:xmpp-sasl'><mechanism>PLAIN</mechanism></oop>`, nil, true},
		{`<mechanisms xmlns='badns'><mechanism>PLAIN</mechanism></mechanisms>`, nil, true},
		{`<mechanisms xmlns='urn:ietf:params:xml:ns:xmpp-sasl'><mechanism xmlns="nope">PLAIN</mechanism></mechanisms>`, []string{}, false},
	} {
		r := strings.NewReader(test.xml)
		d := xml.NewDecoder(r)
		tok, _ := d.Token()
		start := tok.(xml.StartElement)
		req, list, err := s.Parse(context.Background(), d, &start)
		switch {
		case test.err && err == nil:
			t.Error("Expected sasl mechanism parsing to error")
		case !test.err && err != nil:
			t.Error(err)
		case req != true:
			t.Error("Expected parsed SASL feature to be required")
		case len(list.([]string)) != len(test.items):
			t.Errorf("Expected data to contain 4 items, got %d", len(list.([]string)))
		}
		for _, m := range test.items {
			matched := false
			for _, m2 := range list.([]string) {
				if m == m2 {
					matched = true
					break
				}
			}
			if !matched {
				t.Fatalf("Expected data to contain %v", m)
			}
		}
	}
}

func panicPerms(*sasl.Negotiator) bool {
	panic("permissions function should not be called")
}

var saslTestCases = [...]xmpptest.FeatureTestCase{

	0: {
		Feature: xmpp.SASL("", "", sasl.Plain),
		In:      `<abb/>`,
		Out:     `<auth xmlns="urn:ietf:params:xml:ns:xmpp-sasl" mechanism="PLAIN">AHRlc3QA</auth>`,
		Err:     xmpp.ErrUnexpectedPayload,
	},
	1: {
		Feature: xmpp.SASL("", "", sasl.Plain),
		In:      "\t \n",
		Out:     `<auth xmlns="urn:ietf:params:xml:ns:xmpp-sasl" mechanism="PLAIN">AHRlc3QA</auth>`,
		Err:     io.EOF,
	},
	2: {
		Feature: xmpp.SASL("", "", sasl.Plain),
		In:      `<failure xmlns="urn:ietf:params:xml:ns:xmpp-sasl"><not-authorized/></failure>`,
		Out:     `<auth xmlns="urn:ietf:params:xml:ns:xmpp-sasl" mechanism="PLAIN">AHRlc3QA</auth>`,
		Err:     saslerr.Error{Condition: saslerr.ConditionNotAuthorized},
	},
	3: {
		Feature:    xmpp.SASL("", "", sasl.Plain),
		In:         `<success xmlns="urn:ietf:params:xml:ns:xmpp-sasl"/>`,
		Out:        `<auth xmlns="urn:ietf:params:xml:ns:xmpp-sasl" mechanism="PLAIN">AHRlc3QA</auth>`,
		FinalState: xmpp.Authn,
	},

	4: {
		State:   xmpp.Received,
		Feature: xmpp.SASLServer(panicPerms, sasl.Plain),
		In:      `<abb/>`,
		Out:     `<failure xmlns="urn:ietf:params:xml:ns:xmpp-sasl"><malformed-request></malformed-request></failure>`,
		Err:     xmpp.ErrUnexpectedPayload,
	},
	5: {
		State:   xmpp.Received,
		Feature: xmpp.SASLServer(panicPerms, sasl.Plain),
		In:      "\t",
		Err:     xmpp.ErrUnexpectedPayload,
	},
	6: {

		State:   xmpp.Received,
		Feature: xmpp.SASLServer(panicPerms, sasl.Plain),
		In:      `<failure xmlns="urn:ietf:params:xml:ns:xmpp-sasl"><not-authorized/></failure>`,
		Err:     saslerr.Error{Condition: saslerr.ConditionNotAuthorized},
	},
	7: {
		State:   xmpp.Received,
		Feature: xmpp.SASLServer(panicPerms, sasl.Plain),
		In:      `<abort xmlns="urn:ietf:params:xml:ns:xmpp-sasl"><not-authorized/></abort>`,
		Out:     `<failure xmlns="urn:ietf:params:xml:ns:xmpp-sasl"><aborted></aborted></failure>`,
		Err:     xmpp.ErrTerminated,
	},
	8: {
		State: xmpp.Received,
		Feature: xmpp.SASLServer(func(*sasl.Negotiator) bool {
			return false
		}, sasl.Plain),
		In:  `<auth xmlns="urn:ietf:params:xml:ns:xmpp-sasl" mechanism="PLAIN">AHRlc3QA</auth>`,
		Out: `<failure xmlns="urn:ietf:params:xml:ns:xmpp-sasl"><not-authorized></not-authorized></failure>`,
		Err: sasl.ErrAuthn,
	},
	9: {
		State: xmpp.Received,
		Feature: xmpp.SASLServer(func(*sasl.Negotiator) bool {
			return true
		}, sasl.Plain),
		In:         `<auth xmlns="urn:ietf:params:xml:ns:xmpp-sasl" mechanism="PLAIN">AHRlc3QA</auth>`,
		Out:        `<success xmlns="urn:ietf:params:xml:ns:xmpp-sasl"></success>`,
		FinalState: xmpp.Authn,
	},
	10: {
		State: xmpp.Received,
		Feature: xmpp.SASLServer(func(*sasl.Negotiator) bool {
			return true
		}, sasl.Plain),
		In:         `<auth xmlns="urn:ietf:params:xml:ns:xmpp-sasl" mechanism="PLAIN">AHRlcwA=</auth>`,
		Out:        `<success xmlns="urn:ietf:params:xml:ns:xmpp-sasl"></success>`,
		FinalState: xmpp.Authn,
	},
}

func TestSASL(t *testing.T) {
	xmpptest.RunFeatureTests(t, saslTestCases[:])
}

func TestXEP0178_2_ExternalLegacyAuthzid(t *testing.T) {
	xmpptest.RunFeatureTests(t, []xmpptest.FeatureTestCase{
		0: {
			Feature:    xmpp.SASL("", "", xmpp.External("juliet@example.com")),
			In:         `<success xmlns="urn:ietf:params:xml:ns:xmpp-sasl"/>`,
			Out:        `<auth xmlns="urn:ietf:params:xml:ns:xmpp-sasl" mechanism="EXTERNAL">anVsaWV0QGV4YW1wbGUuY29t</auth>`,
			FinalState: xmpp.Authn,
		},
		1: {
			Feature:    xmpp.SASL("", "", xmpp.External("")),
			In:         `<success xmlns="urn:ietf:params:xml:ns:xmpp-sasl"/>`,
			Out:        `<auth xmlns="urn:ietf:params:xml:ns:xmpp-sasl" mechanism="EXTERNAL">=</auth>`,
			FinalState: xmpp.Authn,
		},
	})
}

var twoStep = sasl.Mechanism{
	Name: "X-TWO-STEP",
	Start: func(*sasl.Negotiator) (bool, []byte, interface{}, error) {
		return true, []byte("a"), nil, nil
	},
	Next: func(_ *sasl.Negotiator, challenge []byte, _ interface{}) (bool, []byte, interface{}, error) {
		return string(challenge) == "c", []byte("r"), nil, nil
	},
}

func TestRFC6120_11_7_SASLWhitespace(t *testing.T) {
	xmpptest.RunFeatureTests(t, []xmpptest.FeatureTestCase{
		0: {
			Feature:    xmpp.SASL("", "", sasl.Plain),
			In:         "\n  " + `<success xmlns="urn:ietf:params:xml:ns:xmpp-sasl"/>`,
			Out:        `<auth xmlns="urn:ietf:params:xml:ns:xmpp-sasl" mechanism="PLAIN">AHRlc3QA</auth>`,
			FinalState: xmpp.Authn,
		},
		1: {
			Feature: xmpp.SASL("", "", twoStep),
			In: "\n  " + `<challenge xmlns="urn:ietf:params:xml:ns:xmpp-sasl">Yw==</challenge>` +
				"\n  " + `<success xmlns="urn:ietf:params:xml:ns:xmpp-sasl"/>`,
			Out: `<auth xmlns="urn:ietf:params:xml:ns:xmpp-sasl" mechanism="X-TWO-STEP">YQ==</auth>` +
				`<response xmlns="urn:ietf:params:xml:ns:xmpp-sasl">cg==</response>`,
			FinalState: xmpp.Authn,
		},

		2: {
			Feature: xmpp.SASL("", "", sasl.Plain),
			In:      "\t x\n" + `<success xmlns="urn:ietf:params:xml:ns:xmpp-sasl"/>`,
			Out:     `<auth xmlns="urn:ietf:params:xml:ns:xmpp-sasl" mechanism="PLAIN">AHRlc3QA</auth>`,
			Err:     xmpp.ErrUnexpectedPayload,
		},
		3: {
			Feature: xmpp.SASL("", "", twoStep),
			In:      "\t x\n" + `<challenge xmlns="urn:ietf:params:xml:ns:xmpp-sasl">Yw==</challenge>`,
			Out:     `<auth xmlns="urn:ietf:params:xml:ns:xmpp-sasl" mechanism="X-TWO-STEP">YQ==</auth>`,
			Err:     xmpp.ErrUnexpectedPayload,
		},
	})
}

func TestRFC6120_6_4_6_SASLWaitsForSuccess(t *testing.T) {
	const (
		auth      = `<auth xmlns="urn:ietf:params:xml:ns:xmpp-sasl" mechanism="X-TWO-STEP">YQ==</auth>`
		response  = `<response xmlns="urn:ietf:params:xml:ns:xmpp-sasl">cg==</response>`
		challenge = `<challenge xmlns="urn:ietf:params:xml:ns:xmpp-sasl">eA==</challenge>`
	)
	xmpptest.RunFeatureTests(t, []xmpptest.FeatureTestCase{
		0: {
			Feature: xmpp.SASL("", "", twoStep),
			In:      challenge + `<failure xmlns="urn:ietf:params:xml:ns:xmpp-sasl"><not-authorized/></failure>`,
			Out:     auth + response,
			Err:     saslerr.Error{Condition: saslerr.ConditionNotAuthorized},
		},
		1: {
			Feature:    xmpp.SASL("", "", twoStep),
			In:         challenge + `<success xmlns="urn:ietf:params:xml:ns:xmpp-sasl"/>`,
			Out:        auth + response,
			FinalState: xmpp.Authn,
		},
		2: {
			Feature: xmpp.SASL("", "", twoStep),
			In:      challenge,
			Out:     auth + response,
			Err:     io.EOF,
		},
	})
}

func TestRFC6120_6_4_6_SASLSuccessBeforeDone(t *testing.T) {
	xmpptest.RunFeatureTests(t, []xmpptest.FeatureTestCase{
		0: {
			Feature: xmpp.SASL("", "", twoStep),
			In:      `<success xmlns="urn:ietf:params:xml:ns:xmpp-sasl">Yw==</success>`,
			Out:     `<auth xmlns="urn:ietf:params:xml:ns:xmpp-sasl" mechanism="X-TWO-STEP">YQ==</auth>`,
			Err:     xmpp.ErrUnexpectedPayload,
		},
	})
}
