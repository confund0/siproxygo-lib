// Copyright 2021 The Mellium Contributors.
// Use of this source code is governed by the BSD 2-clause
// license that can be found in the LICENSE file.

package pubsub

import (
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"sort"

	"github.com/confund0/siproxygo-lib/internal/xmpp"
	"github.com/confund0/siproxygo-lib/internal/xmpp/form"
	"github.com/confund0/siproxygo-lib/internal/xmpp/internal/decl"
	"github.com/confund0/siproxygo-lib/internal/xmpp/stanza"
	"mellium.im/xmlstream"
)

type publishResponse struct {
	XMLName xml.Name `xml:"http://jabber.org/protocol/pubsub pubsub"`
	Publish struct {
		Item struct {
			ID string `xml:"id,attr"`
		} `xml:"item"`
	} `xml:"publish"`
}

func Publish(ctx context.Context, s *xmpp.Session, node, id string, item xml.TokenReader) (string, error) {
	return PublishIQ(ctx, s, stanza.IQ{}, node, id, item)
}

func PublishIQ(ctx context.Context, s *xmpp.Session, iq stanza.IQ, node, id string, item xml.TokenReader) (string, error) {
	return PublishOptsIQ(ctx, s, iq, node, id, nil, item)
}

func PublishOptsIQ(ctx context.Context, s *xmpp.Session, iq stanza.IQ, node, id string, opts map[string]string, item xml.TokenReader) (string, error) {
	iq.Type = stanza.SetIQ
	if item == nil {
		return "", errors.New("pubsub: publish: no item")
	}
	tok, err := decl.TrimLeftSpace(item).Token()
	if err != nil {
		return "", fmt.Errorf("pubsub: publish: item: %w", err)
	}
	start, ok := tok.(xml.StartElement)
	if !ok {
		return "", fmt.Errorf("pubsub: publish: item starts with %T, not an element", tok)
	}
	itemAttrs := []xml.Attr{}
	if id != "" {
		itemAttrs = append(itemAttrs, xml.Attr{
			Name:  xml.Name{Local: "id"},
			Value: id,
		})
	}
	payload := xmlstream.Wrap(
		xmlstream.Wrap(
			xmlstream.MultiReader(xmlstream.Token(start), xmlstream.InnerElement(item)),
			xml.StartElement{Name: xml.Name{Local: "item"}, Attr: itemAttrs},
		),
		xml.StartElement{Name: xml.Name{Local: "publish"}, Attr: []xml.Attr{{Name: xml.Name{Local: "node"}, Value: node}}},
	)
	if opts != nil {
		keys := make([]string, 0, len(opts))
		for k := range opts {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		fields := []form.Field{form.Hidden("FORM_TYPE", form.Value(NSPublishOptions))}
		for _, k := range keys {
			fields = append(fields, form.Text(k, form.Value(opts[k])))
		}
		data, _ := form.New(fields...).Submit()
		payload = xmlstream.MultiReader(payload, xmlstream.Wrap(
			data,
			xml.StartElement{Name: xml.Name{Local: "publish-options"}},
		))
	}
	resp := publishResponse{}
	err = s.UnmarshalIQElement(ctx, xmlstream.Wrap(
		payload,
		xml.StartElement{Name: xml.Name{Space: NS, Local: "pubsub"}},
	), iq, &resp)
	if resp.Publish.Item.ID == "" {
		return id, err
	}
	return resp.Publish.Item.ID, err
}
