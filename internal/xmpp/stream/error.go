// Copyright 2015 The Mellium Contributors.
// Use of this source code is governed by the BSD 2-clause
// license that can be found in the LICENSE file.

package stream

import (
	"encoding/xml"
	"io"
	"net"

	"github.com/confund0/siproxygo-lib/internal/xmpp/internal/ns"
	"mellium.im/xmlstream"
)

var (
	BadFormat = Error{Err: "bad-format"}

	BadNamespacePrefix = Error{Err: "bad-namespace-prefix"}

	Conflict = Error{Err: "conflict"}

	ConnectionTimeout = Error{Err: "connection-timeout"}

	HostGone = Error{Err: "host-gone"}

	HostUnknown = Error{Err: "host-unknown"}

	ImproperAddressing = Error{Err: "improper-addressing"}

	InternalServerError = Error{Err: "internal-server-error"}

	InvalidFrom = Error{Err: "invalid-from"}

	InvalidNamespace = Error{Err: "invalid-namespace"}

	InvalidXML = Error{Err: "invalid-xml"}

	NotAuthorized = Error{Err: "not-authorized"}

	NotWellFormed = Error{Err: "not-well-formed"}

	PolicyViolation = Error{Err: "policy-violation"}

	RemoteConnectionFailed = Error{Err: "remote-connection-failed"}

	Reset = Error{Err: "reset"}

	ResourceConstraint = Error{Err: "resource-constraint"}

	RestrictedXML = Error{Err: "restricted-xml"}

	SeeOtherHost = Error{Err: "see-other-host"}

	SystemShutdown = Error{Err: "system-shutdown"}

	UndefinedCondition = Error{Err: "undefined-condition"}

	UnsupportedEncoding = Error{Err: "unsupported-encoding"}

	UnsupportedFeature = Error{Err: "unsupported-feature"}

	UnsupportedStanzaType = Error{Err: "unsupported-stanza-type"}

	UnsupportedVersion = Error{Err: "unsupported-version"}
)

var conditions = map[string]bool{
	"bad-format": true, "bad-namespace-prefix": true, "conflict": true,
	"connection-timeout": true, "host-gone": true, "host-unknown": true,
	"improper-addressing": true, "internal-server-error": true, "invalid-from": true,
	"invalid-namespace": true, "invalid-xml": true, "not-authorized": true,
	"not-well-formed": true, "policy-violation": true, "remote-connection-failed": true,
	"reset": true, "resource-constraint": true, "restricted-xml": true,
	"see-other-host": true, "system-shutdown": true, "undefined-condition": true,
	"unsupported-encoding": true, "unsupported-feature": true,
	"unsupported-stanza-type": true, "unsupported-version": true,
}

func SeeOtherHostError(addr net.Addr) Error {
	cdata := addr.String()

	if ip := net.ParseIP(cdata); ip != nil && ip.To4() == nil && ip.To16() != nil {
		cdata = "[" + cdata + "]"
	}

	return Error{
		Err:     "see-other-host",
		Content: cdata,
	}
}

type Error struct {
	Err  string
	Text []struct {
		Lang  string
		Value string
	}

	Content string

	payload xml.TokenReader
}

func (s Error) Is(err error) bool {
	se, ok := err.(Error)
	if !ok {
		return false
	}

	if se.Err == "" {
		return true
	}
	return se.Err == s.Err
}

func (s Error) Error() string {
	return s.Err
}

func (s *Error) UnmarshalXML(d *xml.Decoder, start xml.StartElement) error {
	for {
		tok, err := d.Token()
		if err == io.EOF {
			err = nil
			if tok == nil {
				return nil
			}
		}
		if err != nil {
			return err
		}

		var start xml.StartElement
		switch tt := tok.(type) {
		case xml.StartElement:
			start = tt
		case xml.EndElement:

			if !conditions[s.Err] {
				s.Err = UndefinedCondition.Err
			}
			return nil
		default:
			continue
		}

		switch {
		case start.Name.Local == "see-other-host" && start.Name.Space == NSError:

			t := struct {
				XMLName xml.Name `xml:"urn:ietf:params:xml:ns:xmpp-streams see-other-host"`
				Text    string   `xml:",chardata"`
			}{}

			err = d.DecodeElement(&t, &start)
			if err != nil {
				return err
			}
			s.Err = start.Name.Local
			s.Content = t.Text

		case start.Name.Local == "text" && start.Name.Space == NSError:
			t := struct {
				XMLName xml.Name `xml:"urn:ietf:params:xml:ns:xmpp-streams text"`
				Lang    string   `xml:"http://www.w3.org/XML/1998/namespace lang,attr"`
				Text    string   `xml:",chardata"`
			}{}
			err = d.DecodeElement(&t, &start)
			if err != nil {
				return err
			}
			s.Text = append(s.Text, struct {
				Lang  string
				Value string
			}{
				Lang:  t.Lang,
				Value: t.Text,
			})
		case start.Name.Space == NSError:
			s.Err = start.Name.Local
			if err = d.Skip(); err != nil {
				return err
			}
		default:
			if err = d.Skip(); err != nil {
				return err
			}
		}
	}
}

func (s Error) MarshalXML(e *xml.Encoder, _ xml.StartElement) error {
	_, err := s.WriteXML(e)
	return err
}

func (s Error) WriteXML(w xmlstream.TokenWriter) (n int, err error) {
	return xmlstream.Copy(w, s.TokenReader())
}

func (s Error) TokenReader() xml.TokenReader {
	inner := xmlstream.Wrap(xmlstream.ReaderFunc(func() (xml.Token, error) {
		return xml.CharData(s.Content), io.EOF
	}), xml.StartElement{Name: xml.Name{Local: s.Err, Space: NSError}})
	if s.payload != nil {
		inner = xmlstream.MultiReader(
			inner,
			s.payload,
		)
	}
	for _, txt := range s.Text {
		start := xml.StartElement{Name: xml.Name{Space: NSError, Local: "text"}}
		if txt.Lang != "" {
			start.Attr = append(start.Attr, xml.Attr{
				Name:  xml.Name{Space: ns.XML, Local: "lang"},
				Value: txt.Lang,
			})
		}
		inner = xmlstream.MultiReader(
			inner,
			xmlstream.Wrap(
				xmlstream.Token(xml.CharData(txt.Value)),
				start,
			),
		)
	}
	return xmlstream.Wrap(
		inner,
		xml.StartElement{
			Name: xml.Name{Local: "error", Space: NS},
		},
	)
}

func (s Error) ApplicationError(r xml.TokenReader) Error {
	s.payload = r
	return s
}
