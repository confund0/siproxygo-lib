// Copyright 2021 The Mellium Contributors.
// Use of this source code is governed by the BSD 2-clause
// license that can be found in the LICENSE file.

package items_test

import (
	"encoding/xml"
	"testing"

	"github.com/confund0/siproxygo-lib/internal/xmpp/disco"
	"github.com/confund0/siproxygo-lib/internal/xmpp/disco/items"
	"github.com/confund0/siproxygo-lib/internal/xmpp/internal/xmpptest"
	"github.com/confund0/siproxygo-lib/internal/xmpp/jid"
	"mellium.im/xmlstream"
)

var (
	_ xml.Marshaler       = items.Item{}
	_ xmlstream.Marshaler = items.Item{}
	_ xmlstream.WriterTo  = items.Item{}
)

func TestEncode(t *testing.T) {
	xmpptest.RunEncodingTests(t, []xmpptest.EncodingTestCase{
		0: {
			Value:       &items.Item{},
			XML:         `<item xmlns="http://jabber.org/protocol/disco#items" jid=""></item>`,
			NoUnmarshal: true,
		},
		1: {
			Value: &items.Item{
				XMLName: xml.Name{Space: disco.NSItems, Local: "item"},
				JID:     jid.MustParse("example.net"),
				Node:    "urn:example",
				Name:    "test",
			},
			XML: `<item xmlns="http://jabber.org/protocol/disco#items" jid="example.net" node="urn:example" name="test"></item>`,
		},
	})
}
