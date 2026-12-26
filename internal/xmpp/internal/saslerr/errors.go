// Copyright 2016 The Mellium Contributors.
// Use of this source code is governed by the BSD 2-clause
// license that can be found in the LICENSE file.

package saslerr

//go:generate go run -tags=tools golang.org/x/tools/cmd/stringer -type=Condition -linecomment

import (
	"encoding/xml"

	"github.com/confund0/siproxygo-lib/internal/xmpp/internal/ns"
	"mellium.im/xmlstream"
)

type Condition uint16

const (
	ConditionNone Condition = iota
	ConditionAborted
	ConditionAccountDisabled
	ConditionCredentialsExpired
	ConditionEncryptionRequired
	ConditionIncorrectEncoding
	ConditionInvalidAuthzID
	ConditionInvalidMechanism
	ConditionMalformedRequest
	ConditionMechanismTooWeak
	ConditionNotAuthorized
	ConditionTemporaryAuthFailure
)

func (c Condition) TokenReader() xml.TokenReader {
	if c == ConditionNone || c >= Condition(len(_Condition_index)-1) {
		return xmlstream.Token(nil)
	}
	return xmlstream.Wrap(
		nil,
		xml.StartElement{Name: xml.Name{Local: c.String()}},
	)
}

func (c Condition) WriteXML(w xmlstream.TokenWriter) (int, error) {
	return xmlstream.Copy(w, c.TokenReader())
}

func (c Condition) MarshalXML(e *xml.Encoder, start xml.StartElement) error {
	_, err := c.WriteXML(e)
	if err != nil {
		return err
	}
	return e.Flush()
}

func (c *Condition) UnmarshalXML(d *xml.Decoder, start xml.StartElement) error {
	for cond := Condition(1); cond < Condition(len(_Condition_index)-1); cond++ {
		if start.Name.Local == cond.String() {
			*c = cond
			break
		}
	}
	return d.Skip()
}

type Error struct {
	Condition Condition
	Lang      string
	Text      string
}

func (f Error) Error() string {
	if f.Text != "" {
		return f.Text
	}
	return f.Condition.String()
}

func (f Error) TokenReader() xml.TokenReader {
	inner := []xml.TokenReader{
		f.Condition.TokenReader(),
	}
	if f.Text != "" {
		var attrs []xml.Attr
		if f.Lang != "" {
			attrs = append(attrs, xml.Attr{
				Name:  xml.Name{Space: ns.XML, Local: "lang"},
				Value: f.Lang,
			})
		}
		inner = append(inner, xmlstream.Wrap(
			xmlstream.Token(xml.CharData(f.Text)),
			xml.StartElement{
				Name: xml.Name{Space: "", Local: "text"},
				Attr: attrs,
			},
		))
	}

	return xmlstream.Wrap(
		xmlstream.MultiReader(inner...),
		xml.StartElement{
			Name: xml.Name{Space: ns.SASL, Local: "failure"},
		},
	)
}

func (f Error) WriteXML(w xmlstream.TokenWriter) (int, error) {
	return xmlstream.Copy(w, f.TokenReader())
}

func (f Error) MarshalXML(e *xml.Encoder, start xml.StartElement) error {
	_, err := f.WriteXML(e)
	if err != nil {
		return err
	}
	return e.Flush()
}

func (f *Error) UnmarshalXML(d *xml.Decoder, start xml.StartElement) error {
	decoded := struct {
		Condition Condition `xml:",any"`
		Text      []struct {
			Lang string `xml:"http://www.w3.org/XML/1998/namespace lang,attr"`
			Data string `xml:",chardata"`
		} `xml:"text"`
	}{}
	if err := d.DecodeElement(&decoded, &start); err != nil {
		return err
	}
	f.Condition = decoded.Condition
	if f.Condition == ConditionNone {
		f.Condition = ConditionNotAuthorized
	}
	rank := func(lang string) int {
		switch lang {
		case "en":
			return 2
		case "":
			return 1
		}
		return 0
	}
	for i, text := range decoded.Text {
		if i == 0 || rank(text.Lang) > rank(f.Lang) {
			f.Lang = text.Lang
			f.Text = text.Data
		}
	}
	return nil
}
