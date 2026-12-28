// SPDX-License-Identifier: AGPL-3.0-only

package pubsub_test

import (
	"context"
	"encoding/xml"
	"strings"
	"testing"

	"github.com/confund0/siproxygo-lib/internal/xmpp/internal/attr"
	"github.com/confund0/siproxygo-lib/internal/xmpp/internal/xmpptest"
	"github.com/confund0/siproxygo-lib/internal/xmpp/pubsub"
	"mellium.im/xmlstream"
)

func replyWith(payload string) xmpptest.Option {
	return xmpptest.ServerHandlerFunc(func(e xmlstream.TokenReadEncoder, start *xml.StartElement) error {
		var req struct{}
		if err := xml.NewTokenDecoder(e).Decode(&req); err != nil {
			return err
		}
		_, id := attr.Get(start.Attr, "id")
		resp := `<iq id="` + id + `" type="result">` + payload + `</iq>`
		_, err := xmlstream.Copy(e, xml.NewDecoder(strings.NewReader(resp)))
		return err
	})
}

func TestXEP0060_8_2_ConfigReplyWithoutForm(t *testing.T) {
	cs := xmpptest.NewClientServer(replyWith(
		`<pubsub xmlns='http://jabber.org/protocol/pubsub#owner'><configure node='n'/></pubsub>`,
	))
	defer cs.Close()
	cfg, err := pubsub.GetConfig(context.Background(), cs.Client, "n")
	if err == nil {
		t.Errorf("want an error for a reply without a form, got form %v", cfg)
	}
}
