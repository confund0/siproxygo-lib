// Copyright 2016 The Mellium Contributors.
// Use of this source code is governed by the BSD 2-clause
// license that can be found in the LICENSE file.

package stanza

import (
	"encoding/xml"
	"errors"
	"io"
	"sort"

	"github.com/confund0/siproxygo-lib/internal/xmpp/internal/ns"
	"github.com/confund0/siproxygo-lib/internal/xmpp/jid"
	"mellium.im/xmlstream"
)

type ErrorType string

const (
	Cancel ErrorType = "cancel"

	Auth ErrorType = "auth"

	Continue ErrorType = "continue"

	Modify ErrorType = "modify"

	Wait ErrorType = "wait"
)

type Condition string

const (
	BadRequest Condition = "bad-request"

	Conflict Condition = "conflict"

	FeatureNotImplemented Condition = "feature-not-implemented"

	Forbidden Condition = "forbidden"

	Gone Condition = "gone"

	InternalServerError Condition = "internal-server-error"

	ItemNotFound Condition = "item-not-found"

	JIDMalformed Condition = "jid-malformed"

	NotAcceptable Condition = "not-acceptable"

	NotAllowed Condition = "not-allowed"

	NotAuthorized Condition = "not-authorized"

	PolicyViolation Condition = "policy-violation"

	RecipientUnavailable Condition = "recipient-unavailable"

	Redirect Condition = "redirect"

	RegistrationRequired Condition = "registration-required"

	RemoteServerNotFound Condition = "remote-server-not-found"

	RemoteServerTimeout Condition = "remote-server-timeout"

	ResourceConstraint Condition = "resource-constraint"

	ServiceUnavailable Condition = "service-unavailable"

	SubscriptionRequired Condition = "subscription-required"

	UndefinedCondition Condition = "undefined-condition"

	UnexpectedRequest Condition = "unexpected-request"
)

type Error struct {
	XMLName   xml.Name
	By        jid.JID
	Type      ErrorType
	Condition Condition
	Text      map[string]string
	App       xml.Name
	AppAttr   []xml.Attr
}

func (se Error) Wrap(payload xml.TokenReader) xml.TokenReader {
	start := xml.StartElement{
		Name: xml.Name{Space: ``, Local: "error"},
		Attr: []xml.Attr{},
	}
	if string(se.Type) != "" {
		start.Attr = append(start.Attr, xml.Attr{Name: xml.Name{Local: "type"}, Value: string(se.Type)})
	}
	a, err := se.By.MarshalXMLAttr(xml.Name{Space: "", Local: "by"})
	if err == nil && a.Value != "" {
		start.Attr = append(start.Attr, a)
	}

	var langs []string
	for lang := range se.Text {
		langs = append(langs, lang)
	}
	sort.Strings(langs)

	var text []xml.TokenReader
	for _, lang := range langs {
		data := se.Text[lang]
		if data == "" {
			continue
		}
		var attrs []xml.Attr

		if lang != "" {
			attrs = []xml.Attr{{
				Name:  xml.Name{Space: ns.XML, Local: "lang"},
				Value: lang,
			}}
		}
		text = append(text, xmlstream.Wrap(
			xmlstream.ReaderFunc(func() (xml.Token, error) {
				return xml.CharData(data), io.EOF
			}),
			xml.StartElement{
				Name: xml.Name{Space: NSError, Local: "text"},
				Attr: attrs,
			},
		))
	}

	if se.Condition == "" {
		se.Condition = UndefinedCondition
	}
	if se.App.Local != "" {
		text = append(text, xmlstream.Wrap(nil, xml.StartElement{Name: se.App, Attr: se.AppAttr}))
	}

	return xmlstream.Wrap(
		xmlstream.MultiReader(
			xmlstream.Wrap(
				nil,
				xml.StartElement{
					Name: xml.Name{Space: NSError, Local: string(se.Condition)},
				},
			),
			xmlstream.MultiReader(text...),
			payload,
		),
		start,
	)
}

func (se Error) Is(target error) bool {
	err, ok := target.(Error)
	if !ok {
		return false
	}

	switch {
	case err.Type == "" && err.Condition == "":
		return true
	case err.Type == "":
		return err.Condition == se.Condition
	case err.Condition == "":
		return err.Type == se.Type
	}
	return err.Condition == se.Condition && err.Type == se.Type
}

func (se Error) Error() string {

	if len(se.Text) == 0 {
		return string(se.Condition)
	}

	var lang, txt string
	for lang, txt = range se.Text {
		if lang == "" {
			break
		}
	}
	return txt
}

func (se Error) TokenReader() xml.TokenReader {
	return se.Wrap(nil)
}

func (se Error) WriteXML(w xmlstream.TokenWriter) (n int, err error) {
	return xmlstream.Copy(w, se.TokenReader())
}

func (se Error) MarshalXML(e *xml.Encoder, _ xml.StartElement) error {
	_, err := se.WriteXML(e)
	if err != nil {
		return err
	}
	return e.Flush()
}

func (c Condition) known() bool {
	switch c {
	case BadRequest, Conflict, FeatureNotImplemented, Forbidden, Gone,
		InternalServerError, ItemNotFound, JIDMalformed, NotAcceptable, NotAllowed,
		NotAuthorized, PolicyViolation, RecipientUnavailable, Redirect,
		RegistrationRequired, RemoteServerNotFound, RemoteServerTimeout,
		ResourceConstraint, ServiceUnavailable, SubscriptionRequired,
		UndefinedCondition, UnexpectedRequest:
		return true
	}
	return false
}

func (se *Error) UnmarshalXML(d *xml.Decoder, start xml.StartElement) error {
	decoded := struct {
		Condition []struct {
			XMLName xml.Name
			Attr    []xml.Attr `xml:",any,attr"`
		} `xml:",any"`
		Type ErrorType `xml:"type,attr"`
		By   jid.JID   `xml:"by,attr"`
		Text []struct {
			Lang string `xml:"http://www.w3.org/XML/1998/namespace lang,attr"`
			Data string `xml:",chardata"`
		} `xml:"urn:ietf:params:xml:ns:xmpp-stanzas text"`
	}{}
	if err := d.DecodeElement(&decoded, &start); err != nil {
		return err
	}
	se.Type = decoded.Type
	se.By = decoded.By

	se.Condition = UndefinedCondition
	se.App = xml.Name{}
	se.AppAttr = nil
	cond := false
	for _, child := range decoded.Condition {
		n := child.XMLName
		switch {
		case n.Space == NSError && !cond:
			cond = true
			if c := Condition(n.Local); c.known() {
				se.Condition = c
			}
		case n.Space != NSError && n.Local != "text" && se.App.Local == "":
			se.App = n
			se.AppAttr = appAttrs(child.Attr)
		}
	}

	for _, text := range decoded.Text {
		if text.Data == "" {
			continue
		}
		if se.Text == nil {
			se.Text = make(map[string]string)
		}
		se.Text[text.Lang] = text.Data
	}
	return nil
}

func appAttrs(attr []xml.Attr) []xml.Attr {
	var out []xml.Attr
	for _, a := range attr {
		if a.Name.Local == "xmlns" || a.Name.Space == "xmlns" {
			continue
		}
		out = append(out, a)
	}
	return out
}

func UnmarshalError(r xml.TokenReader) (Error, error) {
	iter := xmlstream.NewIter(r)
	for iter.Next() {
		start, p := iter.Current()
		if start == nil || start.Name.Local != "error" {
			continue
		}

		d := xml.NewTokenDecoder(xmlstream.Wrap(p, *start))
		var stanzaErr Error
		decodeErr := d.Decode(&stanzaErr)
		return stanzaErr, decodeErr
	}
	if err := iter.Err(); err != nil {
		return Error{}, iter.Err()
	}
	return Error{}, errNoPayload
}

var errNoPayload = errors.New("stanza: expected error payload")
