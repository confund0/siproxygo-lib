// SPDX-License-Identifier: AGPL-3.0-only

package sce

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/confund0/siproxygo-lib/internal/xmpp/jid"
	"github.com/confund0/siproxygo-lib/internal/xmpp/stanza"
)

const NS = "urn:xmpp:sce:1"

var (
	ErrInvalidXML   = errors.New("sce: invalid envelope")
	ErrFromMismatch = errors.New("sce: <from/> does not match the stanza sender")
	ErrToMismatch   = errors.New("sce: <to/> does not match the stanza recipient")
	ErrTimeSkew     = errors.New("sce: <time/> outside the margin")
)

type Envelope struct {
	Content []byte
	RPad    string
	Time    time.Time
	To      string
	From    string
}

type Dropped []xml.Name

func (e Envelope) Marshal() ([]byte, error) {
	var buf bytes.Buffer
	enc := xml.NewEncoder(&buf)
	start := xml.StartElement{Name: xml.Name{Space: NS, Local: "envelope"}}
	content := xml.StartElement{Name: xml.Name{Local: "content"}}
	if err := enc.EncodeToken(start); err != nil {
		return nil, err
	}
	if err := enc.EncodeToken(content); err != nil {
		return nil, err
	}
	if _, err := filter(xml.NewDecoder(bytes.NewReader(e.Content)), enc); err != nil {
		return nil, err
	}
	if err := enc.EncodeToken(content.End()); err != nil {
		return nil, err
	}
	if e.RPad != "" {
		if err := enc.EncodeElement(e.RPad, xml.StartElement{Name: xml.Name{Local: "rpad"}}); err != nil {
			return nil, err
		}
	}
	if !e.Time.IsZero() {
		if err := emptyElement(enc, "time", "stamp", e.Time.UTC().Format(time.RFC3339Nano)); err != nil {
			return nil, err
		}
	}
	if e.To != "" {
		if err := emptyElement(enc, "to", "jid", e.To); err != nil {
			return nil, err
		}
	}
	if e.From != "" {
		if err := emptyElement(enc, "from", "jid", e.From); err != nil {
			return nil, err
		}
	}
	if err := enc.EncodeToken(start.End()); err != nil {
		return nil, err
	}
	if err := enc.Flush(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func emptyElement(enc *xml.Encoder, local, attr, value string) error {
	start := xml.StartElement{
		Name: xml.Name{Local: local},
		Attr: []xml.Attr{{Name: xml.Name{Local: attr}, Value: value}},
	}
	if err := enc.EncodeToken(start); err != nil {
		return err
	}
	return enc.EncodeToken(start.End())
}

func Parse(b []byte) (Envelope, Dropped, error) {
	var e Envelope
	d := xml.NewDecoder(bytes.NewReader(b))
	root, err := nextStart(d)
	if err != nil {
		return e, nil, err
	}
	if root.Name != (xml.Name{Space: NS, Local: "envelope"}) {
		return e, nil, fmt.Errorf("%w: root %s %s", ErrInvalidXML, root.Name.Space, root.Name.Local)
	}
	var dropped Dropped
	seenContent := false
	for {
		tok, err := d.Token()
		if err != nil {
			return e, nil, fmt.Errorf("%w: %v", ErrInvalidXML, err)
		}
		if _, ok := tok.(xml.EndElement); ok {
			break
		}
		start, ok := tok.(xml.StartElement)
		if !ok {
			continue
		}
		if start.Name.Space != NS {
			if err := d.Skip(); err != nil {
				return e, nil, fmt.Errorf("%w: %v", ErrInvalidXML, err)
			}
			continue
		}
		switch start.Name.Local {
		case "content":
			if seenContent {
				return e, nil, fmt.Errorf("%w: two <content/>", ErrInvalidXML)
			}
			seenContent = true
			var buf bytes.Buffer
			enc := xml.NewEncoder(&buf)
			dropped, err = filter(d, enc)
			if err != nil {
				return e, nil, err
			}
			if err := enc.Flush(); err != nil {
				return e, nil, err
			}
			e.Content = buf.Bytes()
			continue
		case "rpad":
			err = d.DecodeElement(&e.RPad, &start)
		case "time":
			var stamp struct {
				Stamp string `xml:"stamp,attr"`
			}
			err = d.DecodeElement(&stamp, &start)
			if err == nil {
				e.Time, err = time.Parse(time.RFC3339, stamp.Stamp)
			}
		case "to", "from":
			var j struct {
				JID string `xml:"jid,attr"`
			}
			err = d.DecodeElement(&j, &start)
			if start.Name.Local == "to" {
				e.To = j.JID
			} else {
				e.From = j.JID
			}
		default:
			err = d.Skip()
		}
		if err != nil {
			return e, nil, fmt.Errorf("%w: %s: %v", ErrInvalidXML, start.Name.Local, err)
		}
	}
	if !seenContent {
		return e, nil, fmt.Errorf("%w: no <content/>", ErrInvalidXML)
	}

	if _, err := nextStart(d); !errors.Is(err, io.EOF) {
		return e, nil, fmt.Errorf("%w: data after the root", ErrInvalidXML)
	}
	return e, dropped, nil
}

func nextStart(d *xml.Decoder) (xml.StartElement, error) {
	for {
		tok, err := d.Token()
		if err == io.EOF {
			return xml.StartElement{}, fmt.Errorf("%w: %w", ErrInvalidXML, io.EOF)
		}
		if err != nil {
			return xml.StartElement{}, fmt.Errorf("%w: %v", ErrInvalidXML, err)
		}
		switch t := tok.(type) {
		case xml.StartElement:
			return t, nil
		case xml.CharData:
			if len(bytes.TrimSpace(t)) != 0 {
				return xml.StartElement{}, fmt.Errorf("%w: text outside the root", ErrInvalidXML)
			}
		}
	}
}

func filter(d *xml.Decoder, enc *xml.Encoder) (Dropped, error) {
	var dropped Dropped
	depth := 0
	for {
		tok, err := d.Token()
		if err == io.EOF {
			return dropped, nil
		}
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrInvalidXML, err)
		}
		switch t := tok.(type) {
		case xml.StartElement:
			if undeclared(t.Name) {
				return nil, fmt.Errorf("%w: undeclared prefix %s", ErrInvalidXML, t.Name.Space)
			}
			if depth == 0 && forbidden(t.Name) {
				dropped = append(dropped, t.Name)
				if err := d.Skip(); err != nil {
					return nil, fmt.Errorf("%w: %v", ErrInvalidXML, err)
				}
				continue
			}
			depth++

			attrs := t.Attr[:0]
			for _, a := range t.Attr {
				if a.Name.Space == "xmlns" || (a.Name.Space == "" && a.Name.Local == "xmlns") {
					continue
				}
				if undeclared(a.Name) {
					return nil, fmt.Errorf("%w: undeclared prefix %s", ErrInvalidXML, a.Name.Space)
				}
				attrs = append(attrs, a)
			}

			if t.Name.Space == "" {
				attrs = append(attrs, xml.Attr{Name: xml.Name{Local: "xmlns"}})
			}
			t.Attr = attrs
			err = enc.EncodeToken(t)
		case xml.EndElement:
			if depth == 0 {
				return dropped, nil
			}
			depth--
			err = enc.EncodeToken(t)
		case xml.CharData:
			if depth > 0 {
				err = enc.EncodeToken(t)
			}
		}
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrInvalidXML, err)
		}
	}
}

func undeclared(n xml.Name) bool {
	return n.Space != "" && !strings.Contains(n.Space, ":")
}

func forbidden(n xml.Name) bool {
	switch n.Space {
	case "", NS, "urn:xmpp:hints", "http://jabber.org/protocol/address", "urn:xmpp:eme:0":
		return true
	case stanza.NSSid:
		return n.Local == "stanza-id"
	}
	return false
}

func RPad() string {
	b := make([]byte, 2+150)
	_, _ = rand.Read(b)
	n := int(binary.BigEndian.Uint16(b))%200 + 1
	return base64.RawURLEncoding.EncodeToString(b[2:])[:n]
}

func CheckFrom(e Envelope, stanzaFrom string) error {
	if e.From == "" || sameBare(e.From, stanzaFrom) {
		return nil
	}
	return ErrFromMismatch
}

func CheckTo(e Envelope, stanzaTo string) error {
	if e.To == "" || sameBare(e.To, stanzaTo) {
		return nil
	}
	return ErrToMismatch
}

func CheckTime(e Envelope, sent time.Time, margin time.Duration) error {
	if e.Time.IsZero() {
		return nil
	}
	diff := e.Time.Sub(sent)
	if diff > margin || diff < -margin {
		return ErrTimeSkew
	}
	return nil
}

func sameBare(a, b string) bool {
	ja, err := jid.Parse(a)
	if err != nil {
		return false
	}
	jb, err := jid.Parse(b)
	if err != nil {
		return false
	}
	return ja.Bare().Equal(jb.Bare())
}
