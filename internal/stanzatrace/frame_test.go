// SPDX-License-Identifier: AGPL-3.0-only

package stanzatrace

import (
	"bytes"
	"testing"
)

type gotUnit struct {
	kind Kind
	raw  []byte
}

func feedAll(in []byte) []gotUnit {
	var f Framer
	var got []gotUnit
	f.Feed(in, func(k Kind, raw []byte) {
		got = append(got, gotUnit{k, raw})
	})
	return got
}

func checkUnits(t *testing.T, got []gotUnit, want []gotUnit) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("got %d units, want %d: %+v", len(got), len(want), got)
	}
	for i, w := range want {
		if got[i].kind != w.kind {
			t.Errorf("unit %d: kind %d, want %d", i, got[i].kind, w.kind)
		}
		if !bytes.Equal(got[i].raw, w.raw) {
			t.Errorf("unit %d: raw %q, want %q", i, got[i].raw, w.raw)
		}
	}
}

func TestFramer_OpenElementsClose(t *testing.T) {
	const in = `<?xml version='1.0'?><stream:stream xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams'><stream:features/></stream:stream>`
	got := feedAll([]byte(in))
	checkUnits(t, got, []gotUnit{
		{Open, []byte(`<?xml version='1.0'?><stream:stream xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams'>`)},
		{Element, []byte(`<stream:features/>`)},
		{Close, []byte(`</stream:stream>`)},
	})
}

func TestFramer_SplitAnywhere(t *testing.T) {
	const in = `<?xml version='1.0'?><stream:stream xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams'>` +
		`<!-- a comment --><message to='a@b'><body>hi<![CDATA[<raw>]]></body></message><r xmlns='urn:xmpp:sm:3'/></stream:stream>`
	want := feedAll([]byte(in))
	for i := 0; i <= len(in); i++ {
		var f Framer
		var got []gotUnit
		emit := func(k Kind, raw []byte) {
			got = append(got, gotUnit{k, raw})
		}
		f.Feed([]byte(in[:i]), emit)
		f.Feed([]byte(in[i:]), emit)
		checkUnits(t, got, want)
	}
}

func TestFramer_Restart(t *testing.T) {
	const in = `<?xml version='1.0'?><stream:stream xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams'>` +
		`<?xml version='1.0'?><stream:stream xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams'>` +
		`<stream:features/>`
	got := feedAll([]byte(in))
	checkUnits(t, got, []gotUnit{
		{Open, []byte(`<?xml version='1.0'?><stream:stream xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams'>`)},
		{Open, []byte(`<?xml version='1.0'?><stream:stream xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams'>`)},
		{Element, []byte(`<stream:features/>`)},
	})
}

func TestFramer_QuotedGT(t *testing.T) {
	const in = `<open xmlns='urn:ietf:params:xml:ns:xmpp-framing' version='1.0'/>` +
		`<stream:stream xmlns:stream='http://etherx.jabber.org/streams'>` +
		`<a x="1>2" y='3>4'/>` +
		`<b x="5/>6" z='/>'/>`
	got := feedAll([]byte(in))
	checkUnits(t, got, []gotUnit{
		{Element, []byte(`<open xmlns='urn:ietf:params:xml:ns:xmpp-framing' version='1.0'/>`)},
		{Open, []byte(`<stream:stream xmlns:stream='http://etherx.jabber.org/streams'>`)},
		{Element, []byte(`<a x="1>2" y='3>4'/>`)},
		{Element, []byte(`<b x="5/>6" z='/>'/>`)},
	})
}

func TestFramer_EmptyTopLevel(t *testing.T) {
	const in = `<stream:stream xmlns:stream='http://etherx.jabber.org/streams'>` +
		`<r xmlns='urn:xmpp:sm:3'/><a xmlns='urn:xmpp:sm:3' h='3'/>`
	got := feedAll([]byte(in))
	checkUnits(t, got, []gotUnit{
		{Open, []byte(`<stream:stream xmlns:stream='http://etherx.jabber.org/streams'>`)},
		{Element, []byte(`<r xmlns='urn:xmpp:sm:3'/>`)},
		{Element, []byte(`<a xmlns='urn:xmpp:sm:3' h='3'/>`)},
	})
}

func TestFramer_CDATAAndNesting(t *testing.T) {
	const in = `<stream:stream xmlns:stream='http://etherx.jabber.org/streams'>` +
		`<message><body><![CDATA[</body><x>]]></body>` +
		`<forwarded xmlns='urn:xmpp:forward:0'><message><body>inner</body></message></forwarded>` +
		`</message>`
	got := feedAll([]byte(in))
	checkUnits(t, got, []gotUnit{
		{Open, []byte(`<stream:stream xmlns:stream='http://etherx.jabber.org/streams'>`)},
		{Element, []byte(`<message><body><![CDATA[</body><x>]]></body>` +
			`<forwarded xmlns='urn:xmpp:forward:0'><message><body>inner</body></message></forwarded>` +
			`</message>`)},
	})
}

func TestFramer_Whitespace(t *testing.T) {
	const in = "<stream:stream xmlns:stream='http://etherx.jabber.org/streams'>\n  \t" +
		"<message><body>line1\nline2\t.</body></message>\n  "
	got := feedAll([]byte(in))
	checkUnits(t, got, []gotUnit{
		{Open, []byte(`<stream:stream xmlns:stream='http://etherx.jabber.org/streams'>`)},
		{Element, []byte("<message><body>line1\nline2\t.</body></message>")},
	})
}

func TestFramer_StrayEndTag(t *testing.T) {
	const in = `<stream:stream></stream:stream></stream:stream><r/><r/><r/>`
	got := feedAll([]byte(in))
	checkUnits(t, got, []gotUnit{
		{Open, []byte(`<stream:stream>`)},
		{Close, []byte(`</stream:stream>`)},
		{Close, []byte(`</stream:stream>`)},
		{Element, []byte(`<r/>`)},
		{Element, []byte(`<r/>`)},
		{Element, []byte(`<r/>`)},
	})
}
