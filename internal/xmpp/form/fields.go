// Copyright 2017 The Mellium Contributors.
// Use of this source code is governed by the BSD 2-clause
// license that can be found in the LICENSE file.

package form

import (
	"encoding/xml"

	"github.com/confund0/siproxygo-lib/internal/xmpp/jid"
	"mellium.im/xmlstream"
)

type FieldType string

const (
	TypeBoolean FieldType = "boolean"

	TypeFixed FieldType = "fixed"

	TypeHidden FieldType = "hidden"

	TypeJIDMulti FieldType = "jid-multi"

	TypeJID FieldType = "jid-single"

	TypeListMulti FieldType = "list-multi"

	TypeList FieldType = "list-single"

	TypeTextMulti FieldType = "text-multi"

	TypeTextPrivate FieldType = "text-private"

	TypeText FieldType = "text-single"
)

type FieldOpt struct {
	Label string `xml:"label,attr"`
	Value string `xml:"value"`
}

type FieldData struct {
	Type     FieldType
	Var      string
	Label    string
	Desc     string
	Required bool

	Raw []string
}

type field struct {
	typ      FieldType
	varName  string
	label    string
	desc     string
	value    []string
	option   []FieldOpt
	required bool
}

func (f *field) UnmarshalXML(d *xml.Decoder, start xml.StartElement) error {
	s := struct {
		Type     FieldType  `xml:"type,attr"`
		Label    string     `xml:"label,attr"`
		Var      string     `xml:"var,attr"`
		Desc     string     `xml:"desc"`
		Required *string    `xml:"required"`
		Value    []string   `xml:"value"`
		Option   []FieldOpt `xml:"option"`
	}{}

	err := d.DecodeElement(&s, &start)
	f.typ = s.Type
	f.label = s.Label
	f.varName = s.Var
	f.desc = s.Desc
	f.required = s.Required != nil
	f.value = s.Value
	f.option = s.Option
	return err
}

func (f *field) TokenReader() xml.TokenReader {
	var attr []xml.Attr

	if f.typ != "" {
		attr = append(attr, xml.Attr{
			Name:  xml.Name{Local: "type"},
			Value: string(f.typ),
		})
	}
	if f.varName != "" {
		attr = append(attr, xml.Attr{
			Name:  xml.Name{Local: "var"},
			Value: f.varName,
		})
	}
	if f.label != "" {
		attr = append(attr, xml.Attr{
			Name:  xml.Name{Local: "label"},
			Value: f.label,
		})
	}
	var child []xml.TokenReader
	if f.desc != "" {
		child = append(child, xmlstream.Wrap(
			xmlstream.Token(xml.CharData(f.desc)),
			xml.StartElement{Name: xml.Name{Local: "desc"}},
		))
	}
	if f.required {
		child = append(child, xmlstream.Wrap(
			nil,
			xml.StartElement{Name: xml.Name{Local: "required"}},
		))
	}
	var firstVal bool
	for _, val := range f.value {
		if val == "" {
			continue
		}

		if firstVal && f.typ != "list-multi" && f.typ != "jid-multi" && f.typ != "text-multi" {
			break
		}
		switch f.typ {
		case TypeBoolean:
			if val != "true" && val != "false" && val != "0" && val != "1" {
				continue
			}
		case TypeJID, TypeJIDMulti:
			_, err := jid.Parse(val)
			if err != nil {
				continue
			}
		}
		child = append(child, xmlstream.Wrap(
			xmlstream.Token(xml.CharData(val)),
			xml.StartElement{Name: xml.Name{Local: "value"}},
		))
		firstVal = true
	}
	if f.typ == "list-single" || f.typ == "list-multi" {
		for _, opt := range f.option {
			child = append(child, xmlstream.Wrap(
				xmlstream.Wrap(
					xmlstream.Token(xml.CharData(opt.Value)),
					xml.StartElement{Name: xml.Name{Local: "value"}},
				),
				xml.StartElement{
					Name: xml.Name{Local: "option"},
					Attr: []xml.Attr{{Name: xml.Name{Local: "label"}, Value: opt.Label}},
				},
			))
		}
	}

	return xmlstream.Wrap(
		xmlstream.MultiReader(child...),
		xml.StartElement{
			Name: xml.Name{Local: "field"},
			Attr: attr,
		},
	)
}

func newField(typ FieldType, id string, o ...Option) func(data *Data) {
	return func(data *Data) {
		f := field{
			typ:     typ,
			varName: id,
		}
		getFieldOpts(&f, o...)
		data.fields = append(data.fields, f)
	}
}

func Boolean(id string, o ...Option) Field {
	return newField(TypeBoolean, id, o...)
}

func Fixed(o ...Option) Field {
	return newField(TypeFixed, "", o...)
}

func Hidden(id string, o ...Option) Field {
	return newField(TypeHidden, id, o...)
}

func JIDMulti(id string, o ...Option) Field {
	return newField(TypeJIDMulti, id, o...)
}

func JID(id string, o ...Option) Field {
	return newField(TypeJID, id, o...)
}

func ListMulti(id string, o ...Option) Field {
	return newField(TypeListMulti, id, o...)
}

func List(id string, o ...Option) Field {
	return newField(TypeList, id, o...)
}

func TextMulti(id string, o ...Option) Field {
	return newField(TypeTextMulti, id, o...)
}

func TextPrivate(id string, o ...Option) Field {
	return newField(TypeTextPrivate, id, o...)
}

func Text(id string, o ...Option) Field {
	return newField(TypeText, id, o...)
}
