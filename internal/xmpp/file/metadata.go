// Copyright 2024 The Mellium Contributors.
// Use of this source code is governed by the BSD 2-clause
// license that can be found in the LICENSE file.

package file

import (
	"encoding/base64"
	"encoding/xml"
	"strconv"
	"strings"
	"time"

	"github.com/confund0/siproxygo-lib/internal/xmpp/crypto"
	"mellium.im/xmlstream"
)

const (
	NSMeta = `urn:xmpp:file:metadata:0`
)

type Meta struct {
	MediaType string
	Name      string
	Date      time.Time
	Desc      string
	Size      uint64
	Hashes    []crypto.HashOutput
	Width     uint64
	Height    uint64
	Length    uint64
}

func (m *Meta) TokenReader() xml.TokenReader {
	var children []xml.TokenReader
	if m.MediaType != "" {
		children = append(children, elem("media-type", m.MediaType))
	}
	if m.Name != "" {
		children = append(children, elem("name", m.Name))
	}
	if !m.Date.IsZero() {
		children = append(children, elem("date", m.Date.Format(time.RFC3339)))
	}
	if m.Desc != "" {
		children = append(children, elem("desc", m.Desc))
	}
	if m.Size != 0 {
		children = append(children, elem("size", strconv.FormatUint(m.Size, 10)))
	}
	for _, h := range m.Hashes {
		if h.Hash != 0 {
			children = append(children, h.TokenReader())
		}
	}
	if m.Width != 0 {
		children = append(children, elem("width", strconv.FormatUint(m.Width, 10)))
	}
	if m.Height != 0 {
		children = append(children, elem("height", strconv.FormatUint(m.Height, 10)))
	}
	if m.Length != 0 {
		children = append(children, elem("length", strconv.FormatUint(m.Length, 10)))
	}
	return xmlstream.Wrap(
		xmlstream.MultiReader(children...),
		xml.StartElement{
			Name: xml.Name{Space: NSMeta, Local: "file"},
		},
	)
}

func elem(name, val string) xml.TokenReader {
	return xmlstream.Wrap(
		xmlstream.Token(xml.CharData(val)),
		xml.StartElement{Name: xml.Name{Local: name}},
	)
}

func (m *Meta) WriteXML(w xmlstream.TokenWriter) (n int, err error) {
	return xmlstream.Copy(w, m.TokenReader())
}

func (m *Meta) MarshalXML(e *xml.Encoder, _ xml.StartElement) error {
	_, err := m.WriteXML(e)
	return err
}

func (m *Meta) UnmarshalXML(d *xml.Decoder, start xml.StartElement) error {
	*m = Meta{}
	for {
		tok, err := d.Token()
		if err != nil {
			return err
		}
		switch t := tok.(type) {
		case xml.StartElement:
			if err := m.decodeChild(d, t); err != nil {
				return err
			}
		case xml.EndElement:
			return nil
		}
	}
}

func (m *Meta) decodeChild(d *xml.Decoder, start xml.StartElement) error {
	switch start.Name.Local {
	case "hash":
		var algo string
		for _, a := range start.Attr {
			if a.Name.Local == "algo" {
				algo = a.Value
			}
		}
		var s string
		if err := d.DecodeElement(&s, &start); err != nil {
			return err
		}
		h, err := crypto.Parse(algo)
		if err != nil {
			return nil
		}
		out, err := base64.StdEncoding.DecodeString(s)
		if err != nil {
			return nil
		}
		m.Hashes = append(m.Hashes, crypto.HashOutput{Hash: h, Out: out})
		return nil
	case "media-type", "name", "desc", "date", "size", "width", "height", "length":
		var s string
		if err := d.DecodeElement(&s, &start); err != nil {
			return err
		}
		switch start.Name.Local {
		case "media-type":
			m.MediaType = s
		case "name":
			m.Name = s
		case "desc":
			if m.Desc == "" {
				m.Desc = s
			}
		case "date":
			if parsed, err := time.Parse(time.RFC3339, strings.TrimSpace(s)); err == nil {
				m.Date = parsed
			}
		case "size":
			if n, err := strconv.ParseUint(strings.TrimSpace(s), 10, 64); err == nil {
				m.Size = n
			}
		case "width":
			if n, err := strconv.ParseUint(strings.TrimSpace(s), 10, 64); err == nil {
				m.Width = n
			}
		case "height":
			if n, err := strconv.ParseUint(strings.TrimSpace(s), 10, 64); err == nil {
				m.Height = n
			}
		case "length":
			if n, err := strconv.ParseUint(strings.TrimSpace(s), 10, 64); err == nil {
				m.Length = n
			}
		}
		return nil
	}
	return d.Skip()
}
