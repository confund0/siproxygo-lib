// Copyright 2021 The Mellium Contributors.
// Use of this source code is governed by the BSD 2-clause
// license that can be found in the LICENSE file.

//go:generate go run ../internal/genfeature

package forward

import (
	"encoding/xml"
	"fmt"
	"time"

	"github.com/confund0/siproxygo-lib/internal/xmpp/delay"
	"github.com/confund0/siproxygo-lib/internal/xmpp/stanza"
	"mellium.im/xmlstream"
)

const (
	NS = "urn:xmpp:forward:0"
)

type Forwarded struct {
	XMLName xml.Name    `xml:"urn:xmpp:forward:0 forwarded"`
	Delay   delay.Delay `xml:"urn:xmpp:delay delay"`
}

func (f Forwarded) Wrap(r xml.TokenReader) xml.TokenReader {
	return xmlstream.Wrap(
		xmlstream.MultiReader(
			f.Delay.TokenReader(),
			r,
		),
		xml.StartElement{Name: xml.Name{Space: NS, Local: "forwarded"}},
	)
}

func (f Forwarded) TokenReader() xml.TokenReader {
	return f.Wrap(nil)
}

func (f Forwarded) WriteXML(w xmlstream.TokenWriter) (int, error) {
	return xmlstream.Copy(w, f.TokenReader())
}

func Wrap(msg stanza.Message, body string, received time.Time, r xml.TokenReader) xml.TokenReader {
	return msg.Wrap(xmlstream.MultiReader(
		xmlstream.Wrap(xmlstream.Token(xml.CharData(body)), xml.StartElement{Name: xml.Name{Local: "body"}}),
		Forwarded{
			Delay: delay.Delay{
				Time: received,
			},
		}.Wrap(r),
	))
}

type forwardUnwrapper struct {
	d                *xml.Decoder
	del              *delay.Delay
	currentLevel     int
	delayEncountered bool
}

func (f *forwardUnwrapper) Token() (xml.Token, error) {
	token, err := f.d.Token()
	switch v := token.(type) {
	case xml.StartElement:
		f.currentLevel++

		if f.currentLevel == 1 && v.Name.Local == "delay" && v.Name.Space == delay.NS && !f.delayEncountered {
			f.delayEncountered = true
			if f.del == nil {
				if err := xmlstream.Skip(f.d); err != nil {
					return nil, err
				}
			} else if err := f.d.DecodeElement(f.del, &v); err != nil {
				return nil, err
			}
			return f.d.Token()
		}
	case xml.EndElement:
		f.currentLevel--
	}
	return token, err
}

func Unwrap(del *delay.Delay, r xml.TokenReader) (xml.TokenReader, error) {
	token, err := r.Token()
	if err != nil {
		return nil, err
	}
	se, ok := token.(xml.StartElement)
	if !ok {
		return nil, fmt.Errorf("expected a startElement, found %T", token)
	}
	if se.Name.Local != "forwarded" || se.Name.Space != NS {
		return nil, fmt.Errorf("unexpected name for the forwarded element: %+v", se.Name)
	}
	return &forwardUnwrapper{d: xml.NewTokenDecoder(xmlstream.Inner(r)), del: del}, nil
}
