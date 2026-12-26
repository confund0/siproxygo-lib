// SPDX-License-Identifier: AGPL-3.0-only

package sce_test

import (
	"encoding/xml"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/confund0/siproxygo-lib/internal/sce"
)

const body = `<body xmlns="jabber:client">hi</body>`

func TestXEP0420_4_AffixRoundTrip(t *testing.T) {
	want := sce.Envelope{
		Content: []byte(body),
		RPad:    "abc-_",
		Time:    time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC),
		To:      "juliet@capulet.lit",
		From:    "romeo@montague.lit",
	}
	b, err := want.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	got, dropped, err := sce.Parse(b)
	if err != nil {
		t.Fatalf("parse %s: %v", b, err)
	}
	if len(dropped) != 0 {
		t.Errorf("dropped %v", dropped)
	}
	if string(got.Content) != body || got.RPad != want.RPad || !got.Time.Equal(want.Time) ||
		got.To != want.To || got.From != want.From {
		t.Errorf("got %+v, want %+v", got, want)
	}

	in := `<envelope xmlns="urn:xmpp:sce:1"><content>` + body +
		`</content><custom xmlns="urn:example">x</custom><from jid="a@b"/></envelope>`
	got, _, err = sce.Parse([]byte(in))
	if err != nil || got.From != "a@b" || string(got.Content) != body {
		t.Errorf("unknown affix: %+v, %v", got, err)
	}
}

func TestXEP0420_4_LongRPadAccepted(t *testing.T) {
	long := strings.Repeat("A", 5000)
	in := `<envelope xmlns="urn:xmpp:sce:1"><content>` + body + `</content><rpad>` + long + `</rpad></envelope>`
	got, _, err := sce.Parse([]byte(in))
	if err != nil {
		t.Fatal(err)
	}
	if got.RPad != long {
		t.Errorf("rpad length %d, want %d", len(got.RPad), len(long))
	}

	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	for range 100 {
		p := sce.RPad()
		if len(p) < 1 || len(p) > 200 {
			t.Fatalf("RPad length %d", len(p))
		}
		if strings.Trim(p, alphabet) != "" {
			t.Fatalf("RPad %q has a char outside base64url", p)
		}
	}
}

func TestXEP0420_4_TimeStamp(t *testing.T) {
	e := sce.Envelope{Content: []byte(body), Time: time.Date(2026, 1, 2, 3, 4, 5, 6000, time.FixedZone("x", 3600))}
	b, err := e.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), `stamp="2026-01-02T02:04:05.000006Z"`) {
		t.Errorf("stamp not in UTC XEP-0082 form: %s", b)
	}

	in := `<envelope xmlns="urn:xmpp:sce:1"><content>` + body +
		`</content><time stamp="2026-01-02T05:04:05+02:00"/></envelope>`
	got, _, err := sce.Parse([]byte(in))
	if err != nil {
		t.Fatal(err)
	}
	if want := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC); !got.Time.Equal(want) {
		t.Errorf("time %v, want %v", got.Time, want)
	}

	in = `<envelope xmlns="urn:xmpp:sce:1"><content>` + body + `</content><time stamp="yesterday"/></envelope>`
	if _, _, err := sce.Parse([]byte(in)); !errors.Is(err, sce.ErrInvalidXML) {
		t.Errorf("bad stamp: err %v, want ErrInvalidXML", err)
	}
}

func TestXEP0420_4_TimeSkew(t *testing.T) {
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	for _, tc := range []struct {
		stamp time.Time
		want  error
	}{
		{time.Time{}, nil},
		{now.Add(-time.Hour), nil},
		{now.Add(time.Hour), nil},
		{now.Add(-3 * time.Hour), sce.ErrTimeSkew},
		{now.Add(3 * time.Hour), sce.ErrTimeSkew},
	} {
		err := sce.CheckTime(sce.Envelope{Time: tc.stamp}, now, 2*time.Hour)
		if !errors.Is(err, tc.want) || (tc.want == nil && err != nil) {
			t.Errorf("stamp %v: err %v, want %v", tc.stamp, err, tc.want)
		}
	}
}

func TestXEP0420_4_ToMismatch(t *testing.T) {
	e := sce.Envelope{To: "juliet@capulet.lit"}
	if err := sce.CheckTo(e, "Juliet@capulet.lit/balcony"); err != nil {
		t.Errorf("same bare jid: %v", err)
	}
	if err := sce.CheckTo(e, "nurse@capulet.lit"); !errors.Is(err, sce.ErrToMismatch) {
		t.Errorf("other jid: err %v, want ErrToMismatch", err)
	}
	if err := sce.CheckTo(sce.Envelope{}, "nurse@capulet.lit"); err != nil {
		t.Errorf("no <to/>: %v", err)
	}
}

func TestXEP0420_4_FromMismatch(t *testing.T) {
	e := sce.Envelope{From: "romeo@montague.lit"}
	if err := sce.CheckFrom(e, "romeo@montague.lit/orchard"); err != nil {
		t.Errorf("same bare jid: %v", err)
	}
	if err := sce.CheckFrom(e, "tybalt@capulet.lit/street"); !errors.Is(err, sce.ErrFromMismatch) {
		t.Errorf("other jid: err %v, want ErrFromMismatch", err)
	}
	if err := sce.CheckFrom(e, "not a jid@@"); !errors.Is(err, sce.ErrFromMismatch) {
		t.Errorf("bad stanza jid: err %v, want ErrFromMismatch", err)
	}
	if err := sce.CheckFrom(sce.Envelope{}, "tybalt@capulet.lit"); err != nil {
		t.Errorf("no <from/>: %v", err)
	}
}

const serverElements = `<store xmlns="urn:xmpp:hints"/>` +
	`<stanza-id xmlns="urn:xmpp:sid:0" id="1" by="a@b"/>` +
	`<addresses xmlns="http://jabber.org/protocol/address"><address type="to" jid="a@b"/></addresses>` +
	`<encryption xmlns="urn:xmpp:eme:0" namespace="urn:xmpp:omemo:2"/>`

var serverNames = []xml.Name{
	{Space: "urn:xmpp:hints", Local: "store"},
	{Space: "urn:xmpp:sid:0", Local: "stanza-id"},
	{Space: "http://jabber.org/protocol/address", Local: "addresses"},
	{Space: "urn:xmpp:eme:0", Local: "encryption"},
}

func TestXEP0420_9_DropServerElements(t *testing.T) {
	in := `<envelope xmlns="urn:xmpp:sce:1"><content>` + body + serverElements + `</content></envelope>`
	got, dropped, err := sce.Parse([]byte(in))
	if err != nil {
		t.Fatal(err)
	}
	if string(got.Content) != body {
		t.Errorf("content %s, want %s", got.Content, body)
	}
	if !slices.Equal(dropped, sce.Dropped(serverNames)) {
		t.Errorf("dropped %v, want %v", dropped, serverNames)
	}
}

func TestXEP0420_9_SenderDropsServerElements(t *testing.T) {
	b, err := sce.Envelope{Content: []byte(body + serverElements)}.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	want := `<envelope xmlns="urn:xmpp:sce:1"><content>` + body + `</content></envelope>`
	if string(b) != want {
		t.Errorf("got %s, want %s", b, want)
	}
}

func TestXEP0420_10_ContentNamespace(t *testing.T) {

	in := `<envelope xmlns="urn:xmpp:sce:1"><content><body>hi</body>` +
		`<x:reply xmlns:x="urn:xmpp:reply:0" x:id="1" xml:lang="en"><x:a>1</x:a></x:reply>` +
		body + `</content></envelope>`
	got, dropped, err := sce.Parse([]byte(in))
	if err != nil {
		t.Fatal(err)
	}
	want := []xml.Name{{Space: sce.NS, Local: "body"}}
	if !slices.Equal(dropped, sce.Dropped(want)) {
		t.Errorf("dropped %v, want %v", dropped, want)
	}

	d := xml.NewDecoder(strings.NewReader(string(got.Content)))
	var names []xml.Name
	for {
		tok, err := d.Token()
		if err != nil {
			break
		}
		if s, ok := tok.(xml.StartElement); ok {
			names = append(names, s.Name)
			if s.Name.Local == "reply" {
				for _, a := range s.Attr {
					if a.Name.Local == "lang" && (a.Name.Space != "http://www.w3.org/XML/1998/namespace" || a.Value != "en") {
						t.Errorf("xml:lang attr %+v", a)
					}
				}
			}
		}
	}
	wantNames := []xml.Name{
		{Space: "urn:xmpp:reply:0", Local: "reply"},
		{Space: "urn:xmpp:reply:0", Local: "a"},
		{Space: "jabber:client", Local: "body"},
	}
	if !slices.Equal(names, wantNames) {
		t.Errorf("content %s: names %v, want %v", got.Content, names, wantNames)
	}

	b, err := sce.Envelope{Content: []byte(`<body>hi</body>`)}.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), "body") {
		t.Errorf("unidentified body sent: %s", b)
	}
}

func TestXEP0420_10_EmptyNamespaceKept(t *testing.T) {
	const inner = `<a xmlns="urn:x"><b xmlns="">t</b></a>`
	in := `<envelope xmlns="urn:xmpp:sce:1"><content>` + inner + `</content></envelope>`
	got, _, err := sce.Parse([]byte(in))
	if err != nil {
		t.Fatal(err)
	}
	marshaled, err := sce.Envelope{Content: []byte(inner)}.Marshal()
	if err != nil {
		t.Fatal(err)
	}

	sent, _, err := sce.Parse(marshaled)
	if err != nil {
		t.Fatal(err)
	}
	for name, content := range map[string][]byte{"Parse": got.Content, "Marshal": sent.Content} {
		var a struct {
			B struct {
				XMLName xml.Name
			} `xml:"b"`
		}
		if err := xml.Unmarshal(content, &a); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if a.B.XMLName.Space != "" {
			t.Errorf("%s: %s: <b> in namespace %q, want none", name, content, a.B.XMLName.Space)
		}
	}
}

func TestXEP0420_10_InvalidXMLRejected(t *testing.T) {
	for name, in := range map[string]string{
		"undeclared prefix": `<envelope xmlns="urn:xmpp:sce:1"><content><y:foo>t</y:foo></content></envelope>`,
		"undeclared attr prefix": `<envelope xmlns="urn:xmpp:sce:1"><content>` +
			`<a xmlns="urn:x" y:id="1"/></content></envelope>`,
		"truncated":   `<envelope xmlns="urn:xmpp:sce:1"><content>` + body,
		"bad xml":     `<envelope xmlns="urn:xmpp:sce:1"><content><a></b></content></envelope>`,
		"wrong root":  `<envelope xmlns="urn:example"><content>` + body + `</content></envelope>`,
		"two content": `<envelope xmlns="urn:xmpp:sce:1"><content/><content>` + body + `</content></envelope>`,
		"no content":  `<envelope xmlns="urn:xmpp:sce:1"><rpad>x</rpad></envelope>`,
		"two roots":   `<envelope xmlns="urn:xmpp:sce:1"><content/></envelope><envelope xmlns="urn:xmpp:sce:1"/>`,
		"empty":       ``,
	} {
		if _, _, err := sce.Parse([]byte(in)); !errors.Is(err, sce.ErrInvalidXML) {
			t.Errorf("%s: err %v, want ErrInvalidXML", name, err)
		}
	}
	if _, err := (sce.Envelope{Content: []byte(`<a xmlns="x">`)}).Marshal(); !errors.Is(err, sce.ErrInvalidXML) {
		t.Errorf("Marshal of bad content: err %v, want ErrInvalidXML", err)
	}
}

func FuzzSCEParse(f *testing.F) {
	f.Add([]byte(`<envelope xmlns="urn:xmpp:sce:1"><content>` + body + serverElements +
		`</content><rpad>x</rpad><time stamp="2026-01-02T03:04:05Z"/><to jid="a@b"/><from jid="c@d"/></envelope>`))
	f.Add([]byte(`<envelope xmlns="urn:xmpp:sce:1"><content><body>x</body></content></envelope>`))
	f.Fuzz(func(t *testing.T, b []byte) {
		e, _, err := sce.Parse(b)
		if err != nil {
			return
		}

		if _, err := e.Marshal(); err != nil {
			t.Fatalf("Marshal after Parse: %v", err)
		}
	})
}
