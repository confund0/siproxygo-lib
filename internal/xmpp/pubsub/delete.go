// Copyright 2026 The Mellium Contributors.
// Use of this source code is governed by the BSD 2-clause
// license that can be found in the LICENSE file.

package pubsub

import (
	"context"
	"encoding/xml"

	"mellium.im/xmlstream"

	"github.com/confund0/siproxygo-lib/internal/xmpp"
	"github.com/confund0/siproxygo-lib/internal/xmpp/stanza"
)

func Delete(ctx context.Context, s *xmpp.Session, node, redirect string) error {
	return DeleteIQ(ctx, s, stanza.IQ{}, node, redirect)
}

func DeleteIQ(ctx context.Context, s *xmpp.Session, iq stanza.IQ, node, redirect string) error {
	iq.Type = stanza.SetIQ
	var r xml.TokenReader
	if redirect != "" {
		r = xmlstream.Wrap(nil, xml.StartElement{
			Name: xml.Name{Local: "redirect"},
			Attr: []xml.Attr{{
				Name:  xml.Name{Local: "uri"},
				Value: redirect,
			}},
		})
	}
	return s.UnmarshalIQElement(ctx, xmlstream.Wrap(
		xmlstream.Wrap(r, xml.StartElement{
			Name: xml.Name{Local: "delete"},
			Attr: []xml.Attr{{
				Name:  xml.Name{Local: "node"},
				Value: node,
			}},
		}),
		xml.StartElement{
			Name: xml.Name{Space: NSOwner, Local: "pubsub"},
		},
	), iq, nil)
}
