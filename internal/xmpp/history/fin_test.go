// Copyright 2021 The Mellium Contributors.
// Use of this source code is governed by the BSD 2-clause
// license that can be found in the LICENSE file.

package history_test

import (
	"encoding/xml"
	"testing"

	"github.com/confund0/siproxygo-lib/internal/xmpp/history"
	"github.com/confund0/siproxygo-lib/internal/xmpp/internal/xmpptest"
	"github.com/confund0/siproxygo-lib/internal/xmpp/paging"
	"mellium.im/xmlstream"
)

var (
	_ xml.Unmarshaler     = (*history.Query)(nil)
	_ xml.Marshaler       = (*history.Query)(nil)
	_ xmlstream.Marshaler = (*history.Query)(nil)
	_ xmlstream.WriterTo  = (*history.Query)(nil)
)

var resEncodingTestCases = []xmpptest.EncodingTestCase{
	0: {
		Value: &history.Result{
			Set: paging.Set{
				XMLName: xml.Name{Space: paging.NS, Local: "set"},
			},
		},
		XML: `<fin xmlns="urn:xmpp:mam:2" complete="false" stable="true"><set xmlns="http://jabber.org/protocol/rsm"><first></first><last></last></set></fin>`,
	},
}

func TestEncodeResult(t *testing.T) {
	xmpptest.RunEncodingTests(t, resEncodingTestCases)
}

func TestResult_BooleanForms(t *testing.T) {
	for _, tc := range []struct {
		attrs              string
		complete, unstable bool
	}{
		{`complete="true" stable="true"`, true, false},
		{`complete="1" stable="1"`, true, false},
		{`complete="false" stable="false"`, false, true},
		{`complete="0" stable="0"`, false, true},
		{``, false, false},
	} {
		var r history.Result
		in := `<fin xmlns="urn:xmpp:mam:2" ` + tc.attrs + `><set xmlns="http://jabber.org/protocol/rsm"><last>x</last></set></fin>`
		if err := xml.Unmarshal([]byte(in), &r); err != nil {
			t.Fatalf("%s: %v", tc.attrs, err)
		}
		if r.Complete != tc.complete || r.Unstable != tc.unstable {
			t.Errorf("%s: complete=%v unstable=%v, want %v %v", tc.attrs, r.Complete, r.Unstable, tc.complete, tc.unstable)
		}
	}
}

func TestResult_SpaceBeforeSet(t *testing.T) {
	in := "<fin xmlns=\"urn:xmpp:mam:2\" complete=\"true\">\n  <!-- c --> <set xmlns=\"http://jabber.org/protocol/rsm\"><first>a</first><last>b</last></set>\n</fin>"
	var r history.Result
	if err := xml.Unmarshal([]byte(in), &r); err != nil {
		t.Fatal(err)
	}
	if r.Set.First.ID != "a" || r.Set.Last != "b" {
		t.Errorf("set first=%q last=%q, want a b", r.Set.First.ID, r.Set.Last)
	}
}
