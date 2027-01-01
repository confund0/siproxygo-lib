// Copyright 2021 The Mellium Contributors.
// Use of this source code is governed by the BSD 2-clause
// license that can be found in the LICENSE file.

package disco

import (
	"context"
	"encoding/base64"
	"encoding/xml"
	"errors"
	"fmt"
	"hash"
	"io"
	"slices"
	"sort"
	"strings"

	"github.com/confund0/siproxygo-lib/internal/xmpp"
	"github.com/confund0/siproxygo-lib/internal/xmpp/disco/info"
	"github.com/confund0/siproxygo-lib/internal/xmpp/form"
	"github.com/confund0/siproxygo-lib/internal/xmpp/jid"
	"github.com/confund0/siproxygo-lib/internal/xmpp/mux"
	"github.com/confund0/siproxygo-lib/internal/xmpp/stanza"
	"mellium.im/xmlstream"
)

type InfoQuery struct {
	XMLName xml.Name `xml:"http://jabber.org/protocol/disco#info query"`
	Node    string   `xml:"node,attr,omitempty"`
}

func (q InfoQuery) wrap(r xml.TokenReader) xml.TokenReader {
	start := xml.StartElement{Name: xml.Name{Space: NSInfo, Local: "query"}}
	if q.Node != "" {
		start.Attr = append(start.Attr, xml.Attr{Name: xml.Name{Local: "node"}, Value: q.Node})
	}
	return xmlstream.Wrap(r, start)
}

func (q InfoQuery) TokenReader() xml.TokenReader {
	return q.wrap(nil)
}

func (q InfoQuery) WriteXML(w xmlstream.TokenWriter) (int, error) {
	return xmlstream.Copy(w, q.TokenReader())
}

func (q InfoQuery) MarshalXML(e *xml.Encoder, start xml.StartElement) error {
	_, err := q.WriteXML(e)
	return err
}

type Info struct {
	InfoQuery
	Identity []info.Identity `xml:"identity"`
	Features []info.Feature  `xml:"feature"`
	Form     []form.Data     `xml:"jabber:x:data x,omitempty"`
}

func (i Info) TokenReader() xml.TokenReader {
	var payloads []xml.TokenReader
	for _, f := range i.Features {
		payloads = append(payloads, f.TokenReader())
	}
	for _, ident := range i.Identity {
		payloads = append(payloads, ident.TokenReader())
	}
	for k := range i.Form {
		payloads = append(payloads, (&i.Form[k]).TokenReader())
	}
	return i.InfoQuery.wrap(xmlstream.MultiReader(payloads...))
}

func (i Info) WriteXML(w xmlstream.TokenWriter) (int, error) {
	return xmlstream.Copy(w, i.TokenReader())
}

func (i Info) MarshalXML(e *xml.Encoder, start xml.StartElement) error {
	_, err := i.WriteXML(e)
	return err
}

func (i Info) Hash(h hash.Hash) string {
	return string(i.AppendHash(nil, h))
}

func (i Info) AppendHash(dst []byte, h hash.Hash) []byte {

	idents := slices.Clone(i.Identity)
	sort.Slice(idents, func(a, b int) bool {
		identI, identJ := idents[a], idents[b]
		if identI.Category != identJ.Category {
			return identI.Category < identJ.Category
		}
		if identI.Type != identJ.Type {
			return identI.Type < identJ.Type
		}
		if identI.Lang != identJ.Lang {
			return identI.Lang < identJ.Lang
		}
		return false
	})
	for _, ident := range idents {

		fmt.Fprintf(h, "%s/%s/%s/%s<", ident.Category, ident.Type, ident.Lang, ident.Name)
	}

	features := slices.Clone(i.Features)
	sort.Slice(features, func(a, b int) bool {
		return features[a].Var < features[b].Var
	})
	for _, f := range features {

		io.WriteString(h, f.Var)

		io.WriteString(h, "<")
	}

	type typedForm struct {
		formType string
		data     *form.Data
	}
	var forms []typedForm
	for k := range i.Form {
		infoForm := &i.Form[k]
		var formType string
		found := false
		infoForm.ForFields(func(f form.FieldData) {
			if !found && f.Var == "FORM_TYPE" && f.Type == form.TypeHidden && len(f.Raw) > 0 {
				formType, found = f.Raw[0], true
			}
		})
		if found {
			forms = append(forms, typedForm{formType: formType, data: infoForm})
		}
	}
	sort.SliceStable(forms, func(a, b int) bool {
		return forms[a].formType < forms[b].formType
	})
	for _, tf := range forms {
		infoForm := tf.data
		fields := make([]string, 0, infoForm.Len())
		infoForm.ForFields(func(f form.FieldData) {
			if f.Var == "FORM_TYPE" {
				return
			}
			fields = append(fields, f.Var)
		})
		sort.Strings(fields)

		io.WriteString(h, tf.formType)

		io.WriteString(h, "<")
		for _, f := range fields {

			io.WriteString(h, f)

			io.WriteString(h, "<")
			vals, _ := infoForm.Raw(f)
			vals = slices.Clone(vals)
			sort.Strings(vals)
			for _, val := range vals {

				io.WriteString(h, val)

				io.WriteString(h, "<")
			}
		}
	}

	return base64.StdEncoding.AppendEncode(dst, h.Sum(nil))
}

func (i Info) CapsCheck() error {
	type identKey struct{ category, typ, lang, name string }
	idents := make(map[identKey]bool)
	if len(i.Identity) == 0 {

		return fmt.Errorf("disco: no identity")
	}
	for _, id := range i.Identity {
		if strings.ContainsRune(id.Category, '<') || strings.ContainsRune(id.Type, '<') ||
			strings.ContainsRune(id.Lang, '<') || strings.ContainsRune(id.Name, '<') {
			return fmt.Errorf("disco: '<' in an identity")
		}
		if !identToken(id.Category) || !identToken(id.Type) || (id.Lang != "" && !identToken(id.Lang)) {
			return fmt.Errorf("disco: bad identity category, type or lang")
		}
		k := identKey{id.Category, id.Type, id.Lang, id.Name}
		if idents[k] {
			return errors.New("disco: an identity twice")
		}
		idents[k] = true
	}
	features := make(map[string]bool)
	for _, f := range i.Features {
		if strings.ContainsRune(f.Var, '<') {
			return fmt.Errorf("disco: '<' in a feature")
		}
		if features[f.Var] {
			return errors.New("disco: a feature twice")
		}
		features[f.Var] = true
	}
	formTypes := make(map[string]bool)
	for k := range i.Form {
		var vals []string
		var ltErr error
		fields := 0
		i.Form[k].ForFields(func(f form.FieldData) {
			if f.Var == "FORM_TYPE" {
				if f.Type == form.TypeHidden && vals == nil && len(f.Raw) > 0 {
					vals = f.Raw
				}
			} else {
				fields++
				if strings.ContainsRune(f.Var, '<') {
					ltErr = fmt.Errorf("disco: '<' in a form")
				}
			}
			for _, v := range f.Raw {
				if strings.ContainsRune(v, '<') {
					ltErr = fmt.Errorf("disco: '<' in a form")
				}
			}
		})
		if vals == nil {
			continue
		}
		if ltErr != nil {
			return ltErr
		}
		if fields == 0 {

			return fmt.Errorf("disco: form with only a FORM_TYPE")
		}
		for _, v := range vals[1:] {
			if v != vals[0] {
				return errors.New("disco: a FORM_TYPE with two values")
			}
		}
		if formTypes[vals[0]] {
			return errors.New("disco: a FORM_TYPE twice")
		}
		formTypes[vals[0]] = true
	}
	return nil
}

func GetInfo(ctx context.Context, node string, to jid.JID, s *xmpp.Session) (Info, error) {
	return GetInfoIQ(ctx, node, stanza.IQ{To: to}, s)
}

func GetInfoIQ(ctx context.Context, node string, iq stanza.IQ, s *xmpp.Session) (Info, error) {
	if iq.Type != stanza.GetIQ {
		iq.Type = stanza.GetIQ
	}
	query := InfoQuery{
		Node: node,
	}
	var info Info
	err := s.UnmarshalIQElement(ctx, query.TokenReader(), iq, &info)
	return info, err
}

func CollectInfo(m *mux.ServeMux, node string) (*Info, error) {
	var ret Info
	seen := make(map[string]struct{})
	if err := m.ForFeatures(node, func(f info.Feature) error {
		if _, ok := seen[f.Var]; ok {
			return nil
		}
		seen[f.Var] = struct{}{}
		ret.Features = append(ret.Features, f)
		return nil
	}); err != nil {
		return nil, err
	}
	clear(seen)
	if err := m.ForIdentities(node, func(i info.Identity) error {

		key := i.Category + ":" + i.Type + ":" + i.Lang
		if _, ok := seen[key]; ok {
			return nil
		}
		seen[key] = struct{}{}
		ret.Identity = append(ret.Identity, i)
		return nil
	}); err != nil {
		return nil, err
	}
	if err := m.ForForms(node, func(d *form.Data) error {
		ret.Form = append(ret.Form, *d)
		return nil
	}); err != nil {
		return nil, err
	}
	return &ret, nil
}

func identToken(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-') {
			return false
		}
	}
	return true
}
