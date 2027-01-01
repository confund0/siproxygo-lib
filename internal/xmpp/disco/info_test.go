// Copyright 2021 The Mellium Contributors.
// Use of this source code is governed by the BSD 2-clause
// license that can be found in the LICENSE file.

package disco_test

import (
	"bytes"
	"crypto/sha1"
	"encoding/base64"
	"encoding/xml"
	"slices"
	"sync"
	"testing"

	"github.com/confund0/siproxygo-lib/internal/xmpp/disco"
	"github.com/confund0/siproxygo-lib/internal/xmpp/disco/info"
	"github.com/confund0/siproxygo-lib/internal/xmpp/form"
)

func TestMarshalQuery(t *testing.T) {
	const expected = `<query xmlns="http://jabber.org/protocol/disco#info" node="test"></query>`
	query := disco.InfoQuery{Node: "test"}
	t.Run("Marshal", func(t *testing.T) {
		b, err := xml.Marshal(query)
		if err != nil {
			t.Fatalf("unexpected error marshaling query: %v", err)
		}
		if !bytes.Equal(b, []byte(expected)) {
			t.Fatalf("wrong output:\nwant=%s,\n got=%s", expected, b)
		}
	})
	t.Run("Encode", func(t *testing.T) {
		var buf bytes.Buffer
		e := xml.NewEncoder(&buf)
		_, err := query.WriteXML(e)
		if err != nil {
			t.Fatalf("unexpected error marshaling query: %v", err)
		}
		err = e.Flush()
		if err != nil {
			t.Fatalf("unexpected error flushing: %v", err)
		}
		if out := buf.String(); out != expected {
			t.Fatalf("wrong output:\nwant=%s,\n got=%s", expected, out)
		}
	})
}

func TestUnmarshal(t *testing.T) {
	const infoXML = `<query node="test" xmlns='http://jabber.org/protocol/disco#info'>
  <identity
      category='conference'
      type='text'
      name='Play-Specific Chatrooms'
			xml:lang='en'/>
  <identity
      category='directory'
      type='chatroom'
      name='Play-Specific Chatrooms'/>
  <feature var='http://jabber.org/protocol/disco#info'/>
  <feature var='http://jabber.org/protocol/disco#items'/>
  <feature var='http://jabber.org/protocol/muc'/>
  <x xmlns='jabber:x:data' type='result'>
    <field var='FORM_TYPE' type='hidden'>
      <value>http://jabber.org/network/serverinfo</value>
    </field>
    <field var='c2s_port'>
      <value>5222</value>
    </field>
  </x>
</query>`
	var infoResp disco.Info
	err := xml.Unmarshal([]byte(infoXML), &infoResp)
	if err != nil {
		t.Fatalf("unexpected error unmarshaling: %v", err)
	}
	if infoResp.Node != "test" {
		t.Errorf("node did not unmarshal correctly: want=test, got=%s", infoResp.Node)
	}
	if l := len(infoResp.Identity); l != 2 {
		t.Errorf("wrong number of identities: want=2, got=%d", l)
	}
	ident := info.Identity{
		XMLName:  xml.Name{Space: disco.NSInfo, Local: "identity"},
		Category: "conference",
		Type:     "text",
		Name:     "Play-Specific Chatrooms",
		Lang:     "en",
	}
	if ident != infoResp.Identity[0] {
		t.Errorf("wrong identity: want=%v, got=%v", ident, infoResp.Identity[0])
	}
	if l := len(infoResp.Features); l != 3 {
		t.Errorf("wrong number of features: want=3, got=%d", l)
	}
	if v := infoResp.Features[0].Var; v != disco.NSInfo {
		t.Errorf("wrong first feature: want=%s, got=%s", disco.NSInfo, v)
	}
	if infoResp.Form == nil {
		t.Errorf("form was not unmarshaled")
	}
	const serverInfo = "http://jabber.org/network/serverinfo"
	if s, ok := infoResp.Form[0].GetString("FORM_TYPE"); !ok || s != serverInfo {
		t.Errorf("wrong value for FORM_TYPE: want=%s, got=%s", serverInfo, s)
	}
	if s, ok := infoResp.Form[0].GetString("c2s_port"); !ok || s != "5222" {
		t.Errorf("wrong value for FORM_TYPE: want=5222, got=%s", s)
	}
}

func TestXEP0115_5_1_HashEmptyForm(t *testing.T) {
	const infoXML = `<query xmlns='http://jabber.org/protocol/disco#info'><identity category='client' type='pc'/><x xmlns='jabber:x:data' type='result'/></query>`
	var infoResp disco.Info
	if err := xml.Unmarshal([]byte(infoXML), &infoResp); err != nil {
		t.Fatalf("unexpected error unmarshaling: %v", err)
	}
	if len(infoResp.Form) != 1 {
		t.Fatalf("wrong number of forms: want=1, got=%d", len(infoResp.Form))
	}
	if h := infoResp.Hash(sha1.New()); h == "" {
		t.Errorf("empty hash")
	}
}

func TestXEP0128_2_InfoTokenReaderForm(t *testing.T) {
	in := disco.Info{
		Identity: []info.Identity{{Category: "client", Type: "pc"}},
		Features: []info.Feature{{Var: "f"}},
		Form: []form.Data{*form.New(form.Result,
			form.Hidden("FORM_TYPE", form.Value("urn:x")),
			form.TextMulti("ip", form.Value("ipv4"), form.Value("ipv6")))},
	}
	b, err := xml.Marshal(in)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if !bytes.Contains(b, []byte(`<x xmlns="jabber:x:data" type="result">`)) {
		t.Fatalf("no result form in %s", b)
	}
	var out disco.Info
	if err := xml.Unmarshal(b, &out); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if len(out.Form) != 1 {
		t.Fatalf("wrong number of forms: want=1, got=%d", len(out.Form))
	}
	if v, _ := out.Form[0].Raw("ip"); !slices.Equal(v, []string{"ipv4", "ipv6"}) {
		t.Errorf("wrong ip values: %v", v)
	}
}

func capsHash(s string) string {
	sum := sha1.Sum([]byte(s))
	return base64.StdEncoding.EncodeToString(sum[:])
}

func TestXEP0115_5_1_FormsSortedByFormType(t *testing.T) {
	in := disco.Info{
		Identity: []info.Identity{{Category: "client", Type: "pc"}},
		Features: []info.Feature{{Var: "f"}},
		Form: []form.Data{
			*form.New(form.Result, form.Hidden("FORM_TYPE", form.Value("urn:b")), form.Text("x", form.Value("1"))),
			*form.New(form.Result, form.Hidden("FORM_TYPE", form.Value("urn:a")), form.Text("y", form.Value("2"))),
		},
	}
	want := capsHash("client/pc//<f<urn:a<y<2<urn:b<x<1<")
	if got := in.Hash(sha1.New()); got != want {
		t.Errorf("wrong hash: want=%s, got=%s", want, got)
	}
}

func TestXEP0115_5_1_FormWithoutHiddenFormTypeSkipped(t *testing.T) {
	in := disco.Info{
		Identity: []info.Identity{{Category: "client", Type: "pc"}},
		Features: []info.Feature{{Var: "f"}},
	}
	want := in.Hash(sha1.New())
	in.Form = []form.Data{
		*form.New(form.Result, form.Text("x", form.Value("1"))),
		*form.New(form.Result, form.Text("FORM_TYPE", form.Value("urn:c"))),
	}
	if got := in.Hash(sha1.New()); got != want {
		t.Errorf("wrong hash: want=%s, got=%s", want, got)
	}
}

func TestXEP0115_5_1_HashKeepsCallerSlices(t *testing.T) {
	in := disco.Info{
		Identity: []info.Identity{{Category: "client", Type: "pc"}, {Category: "client", Type: "bot"}},
		Features: []info.Feature{{Var: "z"}, {Var: "a"}},
	}
	var wg sync.WaitGroup
	for range 2 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			in.Hash(sha1.New())
		}()
	}
	wg.Wait()
	if in.Features[0].Var != "z" || in.Features[1].Var != "a" {
		t.Errorf("features changed: %v", in.Features)
	}
	if in.Identity[0].Type != "pc" || in.Identity[1].Type != "bot" {
		t.Errorf("identities changed: %v", in.Identity)
	}
}

func TestXEP0115_5_1_AppendHashPrefix(t *testing.T) {
	in := disco.Info{Features: []info.Feature{{Var: "f"}}}
	want := "p:" + in.Hash(sha1.New())
	if got := string(in.AppendHash([]byte("p:"), sha1.New())); got != want {
		t.Errorf("wrong output: want=%s, got=%s", want, got)
	}
}

func TestXEP0115_5_1_HashKeepsFormValues(t *testing.T) {
	in := disco.Info{
		Form: []form.Data{*form.New(form.Result,
			form.Hidden("FORM_TYPE", form.Value("urn:x")),
			form.TextMulti("ip", form.Value("z"), form.Value("a")))},
	}
	in.Hash(sha1.New())
	if v, _ := in.Form[0].Raw("ip"); !slices.Equal(v, []string{"z", "a"}) {
		t.Errorf("form values changed: %v", v)
	}
}

func TestXEP0115_5_4_IllFormed(t *testing.T) {
	ident := info.Identity{Category: "client", Type: "pc", Name: "a"}
	hidden := func(vals ...string) form.Field {
		var opts []form.Option
		for _, v := range vals {
			opts = append(opts, form.Value(v))
		}
		return form.Hidden("FORM_TYPE", opts...)
	}
	for _, tc := range []struct {
		name string
		in   disco.Info
		bad  bool
	}{
		{"same identity", disco.Info{Identity: []info.Identity{ident, ident}}, true},
		{"same feature", disco.Info{Features: []info.Feature{{Var: "f"}, {Var: "f"}}}, true},
		{"same FORM_TYPE", disco.Info{Form: []form.Data{*form.New(form.Result, hidden("urn:a")), *form.New(form.Result, hidden("urn:a"))}}, true},
		{"FORM_TYPE values differ", disco.Info{Form: []form.Data{*form.New(form.Result, hidden("urn:a", "urn:b"))}}, true},
		{"identity names differ", disco.Info{Identity: []info.Identity{ident, {Category: "client", Type: "pc", Name: "b"}}}, false},
		{"FORM_TYPE same value twice", disco.Info{Form: []form.Data{*form.New(form.Result, hidden("urn:a", "urn:a"), form.Text("x", form.Value("1")))}}, false},
		{"FORM_TYPE alone", disco.Info{Form: []form.Data{*form.New(form.Result, hidden("urn:a"))}}, true},
		{"forms without FORM_TYPE", disco.Info{Form: []form.Data{
			*form.New(form.Result, form.Text("x", form.Value("1"))),
			*form.New(form.Result, form.Text("x", form.Value("1"))),
		}}, false},
	} {
		if len(tc.in.Identity) == 0 {

			tc.in.Identity = []info.Identity{{Category: "client", Type: "pc"}}
		}
		if err := tc.in.CapsCheck(); (err != nil) != tc.bad {
			t.Errorf("%s: CapsCheck() = %v, want ill-formed %v", tc.name, err, tc.bad)
		}
	}
}

func TestXEP0115_5_1_LtLiteral(t *testing.T) {
	var in disco.Info
	raw := `<query xmlns="http://jabber.org/protocol/disco#info"><identity category="client" type="pc" name="SomeClient&amp;lt;x"/></query>`
	if err := xml.Unmarshal([]byte(raw), &in); err != nil {
		t.Fatal(err)
	}
	if name := in.Identity[0].Name; name != "SomeClient&lt;x" {
		t.Fatalf("name %q, want the four characters &lt;", name)
	}
	if got, want := in.Hash(sha1.New()), capsHash("client/pc//SomeClient&lt;x<"); got != want {
		t.Errorf("wrong hash: want=%s, got=%s", want, got)
	}
}

func TestSec_Caps_LtFeatureCollision(t *testing.T) {
	id := []info.Identity{{Category: "client", Type: "pc", Name: "Victim"}}
	clean := disco.Info{Identity: id, Features: []info.Feature{
		{Var: "http://jabber.org/protocol/caps"},
		{Var: "urn:xmpp:omemo:2"},
		{Var: "urn:xmpp:receipts"},
	}}
	spoofed := disco.Info{Identity: id, Features: []info.Feature{
		{Var: "http://jabber.org/protocol/caps<urn:xmpp:omemo:2<urn:xmpp:receipts"},
	}}
	if got, want := spoofed.Hash(sha1.New()), clean.Hash(sha1.New()); got != want {
		t.Fatalf("no collision: spoofed=%s, clean=%s", got, want)
	}
	if err := spoofed.CapsCheck(); err == nil {
		t.Error("CapsCheck() on the spoofed info = nil, want an error")
	}
	if err := clean.CapsCheck(); err != nil {
		t.Errorf("CapsCheck() on the clean info = %v, want nil", err)
	}
}

func TestSec_Caps_LtAnyFieldRejected(t *testing.T) {
	hiddenForm := func(fields ...form.Field) form.Data {
		all := append([]form.Field{form.Result, form.Hidden("FORM_TYPE", form.Value("urn:a"))}, fields...)
		return *form.New(all...)
	}
	for _, tc := range []struct {
		name string
		in   disco.Info
		bad  bool
	}{
		{"'<' in identity category", disco.Info{Identity: []info.Identity{{Category: "client<x", Type: "pc"}}}, true},
		{"'<' in identity type", disco.Info{Identity: []info.Identity{{Category: "client", Type: "pc<x"}}}, true},
		{"'<' in identity lang", disco.Info{Identity: []info.Identity{{Category: "client", Type: "pc", Lang: "x<y"}}}, true},
		{"'<' in identity name", disco.Info{Identity: []info.Identity{{Category: "client", Type: "pc", Name: "x<y"}}}, true},
		{"'/' in identity category", disco.Info{Identity: []info.Identity{{Category: "client/pc", Type: "x"}}}, true},
		{"'/' in identity type", disco.Info{Identity: []info.Identity{{Category: "client", Type: "pc/x"}}}, true},
		{"'/' in identity lang", disco.Info{Identity: []info.Identity{{Category: "client", Type: "pc", Lang: "x/y"}}}, true},
		{"'<' in feature var", disco.Info{Features: []info.Feature{{Var: "urn:a<urn:b"}}}, true},
		{"'<' in FORM_TYPE value", disco.Info{Form: []form.Data{
			*form.New(form.Result, form.Hidden("FORM_TYPE", form.Value("urn:a<b"))),
		}}, true},
		{"'<' in field var", disco.Info{Form: []form.Data{hiddenForm(form.Text("x<y", form.Value("1")))}}, true},
		{"'<' in field value", disco.Info{Form: []form.Data{hiddenForm(form.Text("x", form.Value("1<2")))}}, true},
		{"':' in identity category", disco.Info{Identity: []info.Identity{{Category: "http:", Type: "pc"}}}, true},
		{"'.' in identity lang", disco.Info{Identity: []info.Identity{{Category: "client", Type: "pc", Lang: "jabber.org"}}}, true},
		{"empty identity type", disco.Info{Identity: []info.Identity{{Category: "client"}}}, true},
		{"language tag en-US", disco.Info{Identity: []info.Identity{{Category: "client", Type: "pc", Lang: "en-US"}}}, false},
		{"'/' in identity name", disco.Info{Identity: []info.Identity{{Category: "client", Type: "pc", Name: "x/y"}}}, false},
		{"name with the four characters &lt;", disco.Info{Identity: []info.Identity{{Category: "client", Type: "pc", Name: "&lt;"}}}, false},
		{"'<' in a value of a form without a hidden FORM_TYPE", disco.Info{
			Form: []form.Data{*form.New(form.Result, form.Text("x", form.Value("1<2")))},
		}, false},
	} {
		if len(tc.in.Identity) == 0 {

			tc.in.Identity = []info.Identity{{Category: "client", Type: "pc"}}
		}
		if err := tc.in.CapsCheck(); (err != nil) != tc.bad {
			t.Errorf("%s: CapsCheck() = %v, want ill-formed %v", tc.name, err, tc.bad)
		}
	}
}

func TestSec_Caps_SectionShiftRejected(t *testing.T) {
	bob := info.Identity{Category: "client", Type: "pc", Name: "Bob"}
	victim := disco.Info{
		Identity: []info.Identity{bob},
		Features: []info.Feature{{Var: "http://jabber.org/protocol/caps"}, {Var: "urn:xmpp:jingle:1"}, {Var: "urn:xmpp:omemo:2"}},
	}
	for name, spoof := range map[string]disco.Info{
		"feature into identity": {
			Identity: []info.Identity{bob, {Category: "http:", Lang: "jabber.org", Name: "protocol/caps"}},
			Features: []info.Feature{{Var: "urn:xmpp:jingle:1"}, {Var: "urn:xmpp:omemo:2"}},
		},
		"identity into feature": {
			Features: []info.Feature{{Var: "client/pc//Bob"}, {Var: "http://jabber.org/protocol/caps"}, {Var: "urn:xmpp:jingle:1"}, {Var: "urn:xmpp:omemo:2"}},
		},
		"feature into a form": {
			Identity: []info.Identity{bob},
			Features: []info.Feature{{Var: "http://jabber.org/protocol/caps"}, {Var: "urn:xmpp:jingle:1"}},
			Form:     []form.Data{*form.New(form.Result, form.Hidden("FORM_TYPE", form.Value("urn:xmpp:omemo:2")))},
		},
	} {
		if spoof.Hash(sha1.New()) != victim.Hash(sha1.New()) {
			t.Fatalf("%s: no collision, the test does not build a spoof", name)
		}
		if spoof.CapsCheck() == nil {
			t.Errorf("%s: CapsCheck passed a spoof of another client's ver", name)
		}
	}
	if err := victim.CapsCheck(); err != nil {
		t.Fatalf("victim: %v, want nil", err)
	}
}
