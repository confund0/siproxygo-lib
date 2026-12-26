// Copyright 2021 The Mellium Contributors.
// Use of this source code is governed by the BSD 2-clause
// license that can be found in the LICENSE file.

package history

import (
	"encoding/xml"
	"strconv"

	"github.com/confund0/siproxygo-lib/internal/xmpp/paging"
	"mellium.im/xmlstream"
)

type Result struct {
	XMLName  xml.Name
	Complete bool
	Unstable bool
	Set      paging.Set
}

func (r *Result) TokenReader() xml.TokenReader {
	return xmlstream.Wrap(
		r.Set.TokenReader(),
		xml.StartElement{
			Name: xml.Name{Space: NS, Local: "fin"},
			Attr: []xml.Attr{{
				Name:  xml.Name{Local: "complete"},
				Value: strconv.FormatBool(r.Complete),
			}, {
				Name:  xml.Name{Local: "stable"},
				Value: strconv.FormatBool(!r.Unstable),
			}},
		},
	)
}

func (r *Result) WriteXML(w xmlstream.TokenWriter) (int, error) {
	return xmlstream.Copy(w, r.TokenReader())
}

func (r *Result) MarshalXML(e *xml.Encoder, _ xml.StartElement) error {
	_, err := r.WriteXML(e)
	return err
}

func (r *Result) UnmarshalXML(d *xml.Decoder, start xml.StartElement) error {

	for _, attr := range start.Attr {
		switch attr.Name.Local {
		case "complete":
			r.Complete = attr.Value == "true" || attr.Value == "1"
		case "stable":
			r.Unstable = attr.Value == "false" || attr.Value == "0"
		}
	}

	var set paging.Set
	for {
		tok, err := d.Token()
		if err != nil {
			return err
		}
		if _, ok := tok.(xml.EndElement); ok {
			return nil
		}
		if s, ok := tok.(xml.StartElement); ok {
			start = s
			break
		}
	}
	err := d.DecodeElement(&set, &start)
	if err != nil {
		return err
	}
	r.Set = set
	return d.Skip()
}
