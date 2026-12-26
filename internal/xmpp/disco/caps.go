// Copyright 2021 The Mellium Contributors.
// Use of this source code is governed by the BSD 2-clause
// license that can be found in the LICENSE file.

package disco

import (
	"context"
	"encoding/xml"
	"errors"

	"github.com/confund0/siproxygo-lib/internal/xmpp"
	"github.com/confund0/siproxygo-lib/internal/xmpp/crypto"
	"github.com/confund0/siproxygo-lib/internal/xmpp/mux"
	"github.com/confund0/siproxygo-lib/internal/xmpp/stanza"
	"mellium.im/xmlstream"
)

func HandleCaps(f func(stanza.Presence, Caps)) mux.Option {
	return mux.Presence("", xml.Name{Space: NSCaps, Local: "c"}, capsHandler(f))
}

type capsHandler func(stanza.Presence, Caps)

func (f capsHandler) HandlePresence(p stanza.Presence, r xmlstream.TokenReadEncoder) error {
	s := struct {
		stanza.Presence
		Caps Caps
	}{}
	err := xml.NewTokenDecoder(r).Decode(&s)

	if err != nil && !errors.Is(err, crypto.ErrUnknownAlgo) {
		return err
	}
	f(p, s.Caps)
	return nil
}

func StreamFeature() xmpp.StreamFeature {
	return xmpp.StreamFeature{
		Name: xml.Name{Space: NSCaps, Local: "c"},
		Parse: func(ctx context.Context, d *xml.Decoder, start *xml.StartElement) (bool, interface{}, error) {
			c := Caps{}
			err := d.DecodeElement(&c, start)

			if errors.Is(err, crypto.ErrUnknownAlgo) {
				err = nil
			}
			return false, c, err
		},
	}
}

func ServerCaps(s *xmpp.Session) (c Caps, ok bool) {
	data, advertised := s.Feature(NSCaps)
	c, ok = data.(Caps)
	return c, ok && advertised
}

type Caps struct {
	XMLName xml.Name    `xml:"http://jabber.org/protocol/caps c"`
	Hash    crypto.Hash `xml:"hash,attr"`
	Node    string      `xml:"node,attr"`
	Ver     string      `xml:"ver,attr"`
}

func (c Caps) TokenReader() xml.TokenReader {
	tr, err := tokenReader(c)
	if err != nil {
		return xmlstream.ReaderFunc(func() (xml.Token, error) { return nil, err })
	}
	return tr
}

func tokenReader(c Caps) (xml.TokenReader, error) {
	hashAttr, err := c.Hash.MarshalXMLAttr(xml.Name{Local: "hash"})
	return xmlstream.Wrap(nil, xml.StartElement{
		Name: xml.Name{Space: NSCaps, Local: "c"},
		Attr: []xml.Attr{
			hashAttr,
			{Name: xml.Name{Local: "node"}, Value: c.Node},
			{Name: xml.Name{Local: "ver"}, Value: c.Ver},
		},
	}), err
}

func (c Caps) WriteXML(w xmlstream.TokenWriter) (int, error) {
	tr, err := tokenReader(c)
	if err != nil {
		return 0, err
	}
	return xmlstream.Copy(w, tr)
}

func (c Caps) MarshalXML(e *xml.Encoder, start xml.StartElement) error {
	_, err := c.WriteXML(e)
	return err
}

func (c *Caps) UnmarshalXML(d *xml.Decoder, start xml.StartElement) error {
	var hashErr error
	for _, attr := range start.Attr {
		switch attr.Name.Local {
		case "hash":
			hashErr = (&c.Hash).UnmarshalXMLAttr(attr)
		case "node":
			c.Node = attr.Value
		case "ver":
			c.Ver = attr.Value
		}
	}
	if err := xmlstream.Skip(d); err != nil {
		return err
	}
	return hashErr
}
