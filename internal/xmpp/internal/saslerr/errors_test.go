// Copyright 2016 The Mellium Contributors.
// Use of this source code is governed by the BSD 2-clause
// license that can be found in the LICENSE file.

package saslerr_test

import (
	"encoding/xml"
	"testing"

	"github.com/confund0/siproxygo-lib/internal/xmpp/internal/saslerr"
	"github.com/confund0/siproxygo-lib/internal/xmpp/internal/xmpptest"
	"mellium.im/xmlstream"
)

var (
	_ error               = saslerr.Error{}
	_ error               = (*saslerr.Error)(nil)
	_ xml.Marshaler       = saslerr.Error{}
	_ xml.Marshaler       = (*saslerr.Error)(nil)
	_ xml.Unmarshaler     = (*saslerr.Error)(nil)
	_ xmlstream.Marshaler = (*saslerr.Error)(nil)
	_ xmlstream.WriterTo  = (*saslerr.Error)(nil)
	_ xml.Marshaler       = saslerr.Condition(0)
	_ xml.Marshaler       = (*saslerr.Condition)(nil)
	_ xml.Unmarshaler     = (*saslerr.Condition)(nil)
	_ xmlstream.Marshaler = (*saslerr.Condition)(nil)
	_ xmlstream.WriterTo  = (*saslerr.Condition)(nil)
)

func indirect(c saslerr.Condition) *saslerr.Condition {
	return &c
}

var encodingTestCases = []xmpptest.EncodingTestCase{
	0: {
		Value:       &saslerr.Error{},
		XML:         `<failure xmlns="urn:ietf:params:xml:ns:xmpp-sasl"></failure>`,
		NoUnmarshal: true,
	},
	1: {
		Value: &saslerr.Error{
			Condition: saslerr.ConditionAborted,
		},
		XML: `<failure xmlns="urn:ietf:params:xml:ns:xmpp-sasl"><aborted></aborted></failure>`,
	},
	2: {
		Value: &saslerr.Error{
			Condition: saslerr.ConditionAborted,
			Lang:      "pt-BR",
		},
		XML:         `<failure xmlns="urn:ietf:params:xml:ns:xmpp-sasl"><aborted></aborted></failure>`,
		NoUnmarshal: true,
	},
	3: {
		Value: &saslerr.Error{
			Condition: saslerr.ConditionAborted,
			Lang:      "lir",
			Text:      "test",
		},
		XML: `<failure xmlns="urn:ietf:params:xml:ns:xmpp-sasl"><aborted></aborted><text xml:lang="lir">test</text></failure>`,
	},
	4: {
		Value: &saslerr.Error{
			Condition: saslerr.ConditionAborted,
			Text:      "test",
		},
		XML: `<failure xmlns="urn:ietf:params:xml:ns:xmpp-sasl"><aborted></aborted><text>test</text></failure>`,
	},
}

func TestEncoding(t *testing.T) {
	xmpptest.RunEncodingTests(t, encodingTestCases)
}

func TestConditionEncoding(t *testing.T) {
	var condEncodingTestCases = []xmpptest.EncodingTestCase{
		0: {
			Value:       indirect(saslerr.ConditionNone),
			NoUnmarshal: true,
		},
		1: {
			Value:       indirect(saslerr.Condition(100)),
			XML:         "",
			NoUnmarshal: true,
		},
		2: {
			Value:     indirect(saslerr.ConditionNone),
			XML:       "<badcondition/>",
			NoMarshal: true,
		},
	}
	for cond := saslerr.Condition(1); cond < saslerr.Condition(len(saslerr.ConditionIndex)-1); cond++ {
		cond := cond
		condEncodingTestCases = append(condEncodingTestCases, xmpptest.EncodingTestCase{
			Value: &cond,
			XML:   "<" + cond.String() + "></" + cond.String() + ">",
		})
	}
	xmpptest.RunEncodingTests(t, condEncodingTestCases)
}

func TestBadConditionString(t *testing.T) {
	s := saslerr.Condition(100).String()
	const expect = "Condition(100)"
	if s != expect {
		t.Errorf("got wrong condition string: want=%q, got=%q", expect, s)
	}
}

func TestErrorTextOrCondition(t *testing.T) {
	f := saslerr.Error{
		Condition: saslerr.ConditionMechanismTooWeak,
		Text:      "Test",
		Lang:      "bn",
	}
	if f.Error() != f.Text {
		t.Error("Expected Error() to return the value of Text")
	}
	f = saslerr.Error{
		Condition: saslerr.ConditionMechanismTooWeak,
	}
	if f.Error() != f.Condition.String() {
		t.Error("Expected Error() to return the value of Condition if no text")
	}
}

func TestRFC6120_6_5_UnknownConditionNotAuthorized(t *testing.T) {
	for name, in := range map[string]string{
		"unknown": `<failure xmlns="urn:ietf:params:xml:ns:xmpp-sasl"><new-thing/></failure>`,
		"missing": `<failure xmlns="urn:ietf:params:xml:ns:xmpp-sasl"><text>no</text></failure>`,
	} {
		t.Run(name, func(t *testing.T) {
			f := saslerr.Error{}
			if err := xml.Unmarshal([]byte(in), &f); err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if f.Condition != saslerr.ConditionNotAuthorized {
				t.Errorf("wrong condition: want=%v, got=%v", saslerr.ConditionNotAuthorized, f.Condition)
			}
		})
	}
}

func TestRFC6120_6_5_TextLangPick(t *testing.T) {
	const (
		de   = `<text xml:lang="de">nein</text>`
		en   = `<text xml:lang="en">no</text>`
		none = `<text>none</text>`
		fr   = `<text xml:lang="fr">non</text>`
	)
	for _, tc := range []struct {
		texts, lang, text string
	}{
		{de + none + en, "en", "no"},
		{de + none, "", "none"},
		{de + fr, "de", "nein"},
		{"", "", ""},
	} {
		t.Run(tc.text, func(t *testing.T) {
			f := saslerr.Error{}
			in := `<failure xmlns="urn:ietf:params:xml:ns:xmpp-sasl"><aborted/>` + tc.texts + `</failure>`
			if err := xml.Unmarshal([]byte(in), &f); err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if f.Lang != tc.lang || f.Text != tc.text {
				t.Errorf("wrong text: want=%q/%q, got=%q/%q", tc.lang, tc.text, f.Lang, f.Text)
			}
		})
	}
}
