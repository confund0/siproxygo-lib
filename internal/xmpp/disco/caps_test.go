// Copyright 2021 The Mellium Contributors.
// Use of this source code is governed by the BSD 2-clause
// license that can be found in the LICENSE file.

package disco_test

import (
	"context"
	"crypto/sha1"
	"encoding/xml"
	"hash"
	"strconv"
	"strings"
	"testing"

	"github.com/confund0/siproxygo-lib/internal/xmpp/crypto"
	"github.com/confund0/siproxygo-lib/internal/xmpp/disco"
	"github.com/confund0/siproxygo-lib/internal/xmpp/disco/info"
	"github.com/confund0/siproxygo-lib/internal/xmpp/form"
	"github.com/confund0/siproxygo-lib/internal/xmpp/internal/xmpptest"
	"github.com/confund0/siproxygo-lib/internal/xmpp/muc"
	"github.com/confund0/siproxygo-lib/internal/xmpp/mux"
	"github.com/confund0/siproxygo-lib/internal/xmpp/stanza"
	"mellium.im/xmlstream"
)

func TestVerification(t *testing.T) {
	verificationTestCases := [...]struct {
		info disco.Info
		h    hash.Hash
		out  string
	}{
		0: {
			info: disco.Info{
				Identity: []info.Identity{{
					Type:     "pc",
					Category: "client",
					Name:     "Exodus 0.9.1",
				}},
				Features: []info.Feature{
					{Var: disco.NSInfo},
					{Var: disco.NSCaps},
					{Var: disco.NSItems},
					{Var: muc.NS},
				},
			},
			h:   sha1.New(),
			out: `QgayPKawpkPSDYmwT/WM94uAlu0=`,
		},
		1: {
			info: disco.Info{
				Identity: []info.Identity{
					{
						Lang:     "en",
						Type:     "pc",
						Category: "client",
						Name:     "Psi 0.11",
					},
					{
						Lang:     "el",
						Type:     "pc",
						Category: "client",
						Name:     "Ψ 0.11",
					},
				},
				Features: []info.Feature{
					{Var: disco.NSInfo},
					{Var: disco.NSCaps},
					{Var: disco.NSItems},
					{Var: muc.NS},
				},
				Form: []form.Data{*form.New(
					form.Hidden("FORM_TYPE", form.Value("urn:xmpp:dataforms:softwareinfo")),
					form.TextMulti("ip_version", form.Value("ipv4"), form.Value("ipv6")),
					form.Text("os", form.Value("Mac")),
					form.Text("os_version", form.Value("10.5.1")),
					form.Text("software", form.Value("Psi")),
					form.Text("software_version", form.Value("0.11")),
				),
				}},
			h:   sha1.New(),
			out: `q07IKJEyjvHSyhy//CH0CxmKi8w=`,
		},
	}

	for i, tc := range verificationTestCases {
		t.Run(strconv.Itoa(i), func(t *testing.T) {
			out := tc.info.AppendHash(nil, tc.h)

			if s := string(out); s != tc.out {
				t.Fatalf("wrong hash output: want=%s, got=%s", tc.out, s)
			}
		})
	}

}

type marshalTokenReader struct {
	m xmlstream.Marshaler
}

func (m marshalTokenReader) MarshalXML(e *xml.Encoder, _ xml.StartElement) error {
	_, err := xmlstream.Copy(e, m.m.TokenReader())
	return err
}

var marshalTestCases = []xmpptest.EncodingTestCase{
	0: {
		NoUnmarshal: true,
		Value:       &disco.Caps{},
		Err:         crypto.ErrUnknownAlgo,
	},
	1: {
		NoMarshal: true,
		Value:     &disco.Caps{},
		XML:       `<c xmlns="http://jabber.org/protocol/caps" hash="" node="" ver=""></c>`,
		Err:       crypto.ErrUnknownAlgo,
	},
	2: {
		Value: &disco.Caps{
			Hash: crypto.SHA1,
			Node: "node",
			Ver:  "ver",
		},
		XML: `<c xmlns="http://jabber.org/protocol/caps" hash="sha-1" node="node" ver="ver"></c>`,
	},
	3: {
		NoUnmarshal: true,
		Value: marshalTokenReader{
			m: &disco.Caps{
				Hash: crypto.SHA1,
				Node: "node",
				Ver:  "ver",
			},
		},
		XML: `<c xmlns="http://jabber.org/protocol/caps" hash="sha-1" node="node" ver="ver"></c>`,
	},
	4: {
		NoUnmarshal: true,
		Value: marshalTokenReader{
			m: &disco.Caps{
				Node: "node",
				Ver:  "ver",
			},
		},
		XML: "",
		Err: crypto.ErrUnknownAlgo,
	},
}

func TestEncode(t *testing.T) {
	xmpptest.RunEncodingTests(t, marshalTestCases)
}

type nopEncoder struct {
	xml.TokenReader
}

func (nopEncoder) Encode(interface{}) error                          { return nil }
func (nopEncoder) EncodeElement(interface{}, xml.StartElement) error { return nil }
func (nopEncoder) EncodeToken(xml.Token) error                       { return nil }

func handleCaps(t *testing.T, x string) (got []disco.Caps, sibling int, err error) {
	t.Helper()
	m := mux.New(stanza.NSClient,
		disco.HandleCaps(func(_ stanza.Presence, c disco.Caps) {
			got = append(got, c)
		}),
		mux.PresenceFunc("", xml.Name{Space: "urn:example", Local: "x"}, func(stanza.Presence, xmlstream.TokenReadEncoder) error {
			sibling++
			return nil
		}),
	)
	d := xml.NewDecoder(strings.NewReader(x))
	tok, _ := d.Token()
	start, ok := tok.(xml.StartElement)
	if !ok {
		t.Fatalf("did not get start element, got token %v of type %[1]T", tok)
	}
	err = m.HandleXMPP(nopEncoder{TokenReader: d}, &start)
	return got, sibling, err
}

func TestXEP0115_9_1_HandleCapsSHA1(t *testing.T) {
	got, _, err := handleCaps(t, `<presence xmlns="jabber:client" from="a@b/c"><c xmlns="http://jabber.org/protocol/caps" hash="sha-1" node="n" ver="v"/></presence>`)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	want := disco.Caps{XMLName: xml.Name{Space: disco.NSCaps, Local: "c"}, Hash: crypto.SHA1, Node: "n", Ver: "v"}
	if len(got) != 1 || got[0].Hash != want.Hash || got[0].Node != want.Node || got[0].Ver != want.Ver {
		t.Errorf("wrong caps: want=[%+v], got=%+v", want, got)
	}
}

func TestXEP0115_8_1_UnknownHashAsZero(t *testing.T) {
	got, sibling, err := handleCaps(t, `<presence xmlns="jabber:client" from="a@b/c"><c xmlns="http://jabber.org/protocol/caps" hash="md5" node="n" ver="v"/><x xmlns="urn:example"/></presence>`)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(got) != 1 || got[0].Hash != 0 || got[0].Node != "n" || got[0].Ver != "v" {
		t.Errorf("wrong caps: want one with Hash 0, node n, ver v, got=%+v", got)
	}
	if sibling != 1 {
		t.Errorf("sibling handler calls: want=1, got=%d", sibling)
	}
}

func TestStreamFeature_UnknownHashNoError(t *testing.T) {
	d := xml.NewDecoder(strings.NewReader(`<c xmlns="http://jabber.org/protocol/caps" hash="md5" node="n" ver="v"/>`))
	tok, err := d.Token()
	if err != nil {
		t.Fatal(err)
	}
	start := tok.(xml.StartElement)
	_, data, err := disco.StreamFeature().Parse(context.Background(), d, &start)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if c, ok := data.(disco.Caps); !ok || c.Hash != 0 || c.Node != "n" || c.Ver != "v" {
		t.Errorf("wrong caps: want Hash 0, node n, ver v, got=%+v", data)
	}
}
