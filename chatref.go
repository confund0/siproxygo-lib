// SPDX-License-Identifier: AGPL-3.0-only

package bisat

import (
	"encoding/xml"
	"fmt"
	"strconv"
	"strings"

	"mellium.im/xmlstream"
)

type Reply struct {
	To    string
	ID    string
	Quote string
}

func chatExtras(o *SendOptions, body string) (extra xml.TokenReader, newBody string, err error) {
	newBody = body
	if o == nil {
		return nil, newBody, nil
	}
	if o.ID != "" && (!validMessageID(o.ID) || o.ID == o.Replace) {
		return nil, body, fmt.Errorf("bad message id: %w", ErrInvalidArgument)
	}
	var parts []xml.TokenReader
	if o.Replace != "" {
		parts = append(parts, xmlstream.Wrap(nil, xml.StartElement{
			Name: xml.Name{Space: nsCorrect, Local: "replace"},
			Attr: []xml.Attr{{Name: xml.Name{Local: "id"}, Value: o.Replace}},
		}))
	}
	if r := o.Reply; r != nil {
		if r.ID == "" {
			return nil, body, fmt.Errorf("reply with no id: %w", ErrInvalidArgument)
		}
		if r.Quote != "" && len(o.Files) > 0 && body == "" {
			return nil, body, fmt.Errorf("reply quote with files and no body: %w", ErrInvalidArgument)
		}
		var attr []xml.Attr
		if r.To != "" {
			attr = append(attr, xml.Attr{Name: xml.Name{Local: "to"}, Value: r.To})
		}
		attr = append(attr, xml.Attr{Name: xml.Name{Local: "id"}, Value: r.ID})
		parts = append(parts, xmlstream.Wrap(nil, xml.StartElement{
			Name: xml.Name{Space: nsReply, Local: "reply"},
			Attr: attr,
		}))
		if r.Quote != "" {
			lines := strings.Split(r.Quote, "\n")
			for i, l := range lines {
				lines[i] = "> " + l
			}
			quote := strings.Join(lines, "\n") + "\n"
			newBody = quote + body
			end := strconv.Itoa(len([]rune(quote)))
			parts = append(parts, xmlstream.Wrap(
				xmlstream.Wrap(nil, xml.StartElement{

					Name: xml.Name{Space: nsFallback, Local: "body"},
					Attr: []xml.Attr{{Name: xml.Name{Local: "start"}, Value: "0"}, {Name: xml.Name{Local: "end"}, Value: end}},
				}),
				xml.StartElement{
					Name: xml.Name{Space: nsFallback, Local: "fallback"},
					Attr: []xml.Attr{{Name: xml.Name{Local: "for"}, Value: nsReply}},
				},
			))
		}
	}
	if len(parts) == 0 {
		return nil, newBody, nil
	}
	return xmlstream.MultiReader(parts...), newBody, nil
}

func validMessageID(id string) bool {
	if len(id) == 0 || len(id) > 64 {
		return false
	}
	for i := 0; i < len(id); i++ {
		switch c := id[i]; {
		case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z', c >= '0' && c <= '9':
		case c == '-' || c == '_' || c == '.' || c == ':':
		default:
			return false
		}
	}
	return true
}
