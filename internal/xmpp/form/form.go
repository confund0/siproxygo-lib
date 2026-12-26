// Copyright 2017 The Mellium Contributors.
// Use of this source code is governed by the BSD 2-clause
// license that can be found in the LICENSE file.

package form

import (
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/confund0/siproxygo-lib/internal/xmpp/jid"
	"mellium.im/xmlstream"
)

var spaceReplacer = strings.NewReplacer(
	"\r\n", " ",
	"\n\r", " ",
	"\n", " ",
	"\r", " ",
)

type Type string

const (
	TypeForm Type = "form"

	TypeSubmit Type = "submit"

	TypeCancel Type = "cancel"

	TypeResult Type = "result"
)

const NS = "jabber:x:data"

type Data struct {
	title        string
	instructions string
	typ          Type

	fields []field
	values map[string]interface{}
}

func (d *Data) Title() string {
	if d == nil {
		return ""
	}
	return d.title
}

func (d *Data) Instructions() string {
	if d == nil {
		return ""
	}
	return d.instructions
}

func (d *Data) ForFields(f func(FieldData)) {
	if d == nil {
		return
	}
	for _, field := range d.fields {
		f(FieldData{
			Type:     field.typ,
			Var:      field.varName,
			Label:    field.label,
			Desc:     field.desc,
			Required: field.required,
			Raw:      field.value,
		})
	}
}

func (d *Data) UnmarshalXML(decoder *xml.Decoder, start xml.StartElement) error {
	for _, attr := range start.Attr {
		if attr.Name.Local == "type" {
			d.typ = Type(attr.Value)
			break
		}
	}

	d.values = make(map[string]interface{})

	for {
		tok, err := decoder.Token()
		if err != nil && err != io.EOF {
			return err
		}
		if tok == nil && err == io.EOF {
			return nil
		}

		switch t := tok.(type) {
		case xml.StartElement:
			start = t
		case xml.EndElement:
			return nil
		case xml.CharData:

			continue
		default:

			return errors.New("unexpected token type")
		}

		if start.Name.Space != NS && start.Name.Space != "" {
			if err = decoder.Skip(); err != nil {
				return err
			}
			continue
		}
		switch start.Name.Local {
		case "title":
			s := struct {
				XMLName xml.Name `xml:"title"`
				Inner   string   `xml:",chardata"`
			}{}
			err = decoder.DecodeElement(&s, &start)
			if err != nil {
				return err
			}
			d.title = s.Inner
		case "instructions":
			s := struct {
				XMLName xml.Name `xml:"instructions"`
				Inner   string   `xml:",chardata"`
			}{}
			err = decoder.DecodeElement(&s, &start)
			if err != nil {
				return err
			}
			if d.instructions == "" {
				d.instructions = s.Inner
			} else {
				d.instructions += "\n" + s.Inner
			}
		case "field":
			f := field{}
			err = decoder.DecodeElement(&f, &start)
			if err != nil {
				return err
			}
			if f.typ == "" {
				f.typ = TypeText
			}
			d.fields = append(d.fields, f)
		default:

			if err = decoder.Skip(); err != nil {
				return err
			}
		}

		if err == io.EOF {
			break
		}
	}
	return decoder.Skip()
}

func (d *Data) Len() int {
	if d == nil {
		return 0
	}
	return len(d.fields)
}

func (d *Data) Raw(id string) (v []string, ok bool) {
	if d == nil {
		return nil, false
	}
	for _, field := range d.fields {
		if field.varName == id {
			return field.value, true
		}
	}
	return nil, false
}

func (d *Data) GetOptions(id string) (opts []FieldOpt, ok bool) {
	if d == nil {
		return nil, false
	}
	var field *field
	for i, f := range d.fields {
		if f.varName == id {
			field = &d.fields[i]
			break
		}
	}
	if field == nil {
		return opts, false
	}
	return field.option, true
}

func (d *Data) Get(id string) (v interface{}, ok bool) {
	if d == nil {
		return nil, false
	}
	v, ok = d.values[id]
	if ok {
		return v, ok
	}
	fieldIDX := -1
	for i, field := range d.fields {
		if field.varName == id {
			fieldIDX = i
			break
		}
	}

	if fieldIDX == -1 {
		return nil, false
	}

	field := d.fields[fieldIDX]
	switch field.typ {
	case TypeFixed:

		return "", false
	case TypeBoolean:
		for _, vv := range field.value {
			if vv == "false" || vv == "0" {
				return false, true
			}
			if vv == "true" || vv == "1" {
				return true, true
			}
		}
		return false, false
	case TypeText, TypeTextPrivate, TypeHidden, TypeList, "":
		if len(field.value) == 0 {
			return "", false
		}
		return field.value[0], true
	case TypeJID:
		for _, vv := range field.value {
			if j, err := jid.Parse(vv); err == nil {
				return j, true
			}
		}
		return jid.JID{}, false
	case TypeJIDMulti:
		var jids []jid.JID
		for _, vv := range field.value {
			if j, err := jid.Parse(vv); err == nil {
				jids = append(jids, j)
			}
		}
		return jids, len(jids) > 0
	case TypeTextMulti:
		b := &strings.Builder{}
		for i, vv := range field.value {
			if i > 0 {
				b.WriteString("\n")
			}
			b.WriteString(vv)
		}
		return b.String(), len(field.value) > 0
	case TypeListMulti:
		var items []string
		items = append(items, field.value...)
		return items, len(items) > 0
	}
	return nil, false
}

func (d *Data) GetJID(id string) (j jid.JID, ok bool) {
	v, ok := d.Get(id)
	if !ok {
		return j, ok
	}
	j, ok = v.(jid.JID)
	return j, ok
}

func (d *Data) GetString(id string) (s string, ok bool) {
	v, ok := d.Get(id)
	if !ok {
		return s, ok
	}
	s, ok = v.(string)
	return s, ok
}

func (d *Data) GetStrings(id string) (s []string, ok bool) {
	v, ok := d.Get(id)
	if !ok {
		return s, ok
	}
	s, ok = v.([]string)
	return s, ok
}

func (d *Data) GetBool(id string) (b, ok bool) {
	v, ok := d.Get(id)
	if !ok {
		return b, ok
	}
	b, ok = v.(bool)
	return b, ok
}

func (d *Data) GetJIDs(id string) (j []jid.JID, ok bool) {
	v, ok := d.Get(id)
	if !ok {
		return j, ok
	}
	j, ok = v.([]jid.JID)
	return j, ok
}

func (d *Data) Set(id string, v interface{}) (ok bool, err error) {
	if d == nil {
		return false, errors.New("form: nil form")
	}
	var typ FieldType
	for _, field := range d.fields {
		if field.varName == id {
			typ = field.typ
			ok = true
			break
		}
	}
	switch typ {
	case TypeFixed:
		return false, fmt.Errorf("cannot set fixed field")
	case TypeBoolean:
		vv, isTyp := v.(bool)
		if !isTyp {
			return false, fmt.Errorf("expected %T, got %T", vv, v)
		}
	case TypeText, TypeTextPrivate, TypeHidden, TypeList, TypeTextMulti:
		vv, isTyp := v.(string)
		if !isTyp {
			return false, fmt.Errorf("expected %T, got %T", vv, v)
		}
	case TypeJID:
		vv, isTyp := v.(jid.JID)
		if !isTyp {
			return false, fmt.Errorf("expected %T, got %T", vv, v)
		}
	case TypeJIDMulti:
		vv, isTyp := v.([]jid.JID)
		if !isTyp {
			return false, fmt.Errorf("expected %T, got %T", vv, v)
		}
	case TypeListMulti:
		vv, isTyp := v.([]string)
		if !isTyp {
			return false, fmt.Errorf("expected %T, got %T", vv, v)
		}
	}

	if d.values == nil {
		d.values = make(map[string]interface{})
	}
	d.values[id] = v
	return ok, err
}

func (d *Data) Submit() (submission xml.TokenReader, ok bool) {
	if d == nil {
		d = &Data{}
	}
	ok = true
	submissionData := New()
	submissionData.values = d.values
	submissionData.fields = d.fields
	submissionData.typ = TypeSubmit

	for _, f := range submissionData.fields {
		if f.required {
			_, isSet := submissionData.Get(f.varName)
			if !isSet {
				ok = false
			}
		}
	}
	return submissionData.TokenReader(), ok
}

func (d *Data) TokenReader() xml.TokenReader {
	var child []xml.TokenReader

	if d.title != "" {
		child = append(child, xmlstream.Wrap(
			xmlstream.Token(xml.CharData(spaceReplacer.Replace(d.title))),
			xml.StartElement{Name: xml.Name{Local: "title"}},
		))
	}

	instructions := d.instructions
	for {
		idx := strings.IndexAny(instructions, "\r\n")
		line := instructions
		if idx != -1 {
			line = instructions[:idx]
			instructions = instructions[idx+1:]
			if line == "" {
				continue
			}
		}
		if line != "" {
			child = append(child, xmlstream.Wrap(
				xmlstream.Token(xml.CharData(line)),
				xml.StartElement{Name: xml.Name{Local: "instructions"}},
			))
		}
		if idx == -1 {
			break
		}
	}

	for _, f := range d.fields {

		if d.typ == TypeSubmit {
			if f.typ == TypeFixed {
				continue
			}
			vv, isSet := d.Get(f.varName)
			if !f.required && !isSet {
				continue
			}
			value := f.value
			if v, ok := submitValues(vv, f.typ); ok {
				value = v
			}
			child = append(child, (&field{typ: f.typ, varName: f.varName, value: value}).TokenReader())
			continue
		}
		child = append(child, f.TokenReader())
	}

	if d.typ == TypeSubmit {
		var extra []string
		for k := range d.values {
			if !slices.ContainsFunc(d.fields, func(f field) bool { return f.varName == k }) {
				extra = append(extra, k)
			}
		}
		sort.Strings(extra)
		for _, k := range extra {
			v, ok := submitValues(d.values[k], "")
			if !ok {
				continue
			}
			f := field{varName: k, value: v}
			child = append(child, f.TokenReader())
		}
	}

	return xmlstream.Wrap(
		xmlstream.MultiReader(child...),
		xml.StartElement{
			Name: xml.Name{Space: NS, Local: "x"},
			Attr: []xml.Attr{{
				Name:  xml.Name{Local: "type"},
				Value: string(d.typ),
			}},
		},
	)
}

func submitValues(v interface{}, typ FieldType) (values []string, ok bool) {
	switch typed := v.(type) {
	case []string:
		return typed, true
	case string:
		if typ == TypeTextMulti {
			return strings.Split(strings.NewReplacer("\r\n", "\n", "\r", "\n").Replace(typed), "\n"), true
		}
		return []string{typed}, true
	case jid.JID:
		return []string{typed.String()}, true
	case []jid.JID:
		values = make([]string, 0, len(typed))
		for _, j := range typed {
			values = append(values, j.String())
		}
		return values, true
	case bool:
		return []string{strconv.FormatBool(typed)}, true
	}
	return nil, false
}

func (d *Data) WriteXML(w xmlstream.TokenWriter) (int, error) {
	return xmlstream.Copy(w, d.TokenReader())
}

func (d *Data) MarshalXML(e *xml.Encoder, start xml.StartElement) error {
	_, err := d.WriteXML(e)
	if err != nil {
		return err
	}
	return e.Flush()
}

func New(f ...Field) *Data {
	d := &Data{
		typ:    TypeForm,
		values: make(map[string]interface{}),
	}
	for _, field := range f {
		field(d)
	}
	return d
}

func Cancel(title, instructions string) *Data {
	d := New(Title(title), Instructions(instructions))
	d.typ = TypeCancel
	return d
}
