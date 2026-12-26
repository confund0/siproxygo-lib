// SPDX-License-Identifier: AGPL-3.0-only

package bisat

import (
	"context"
	"crypto/rand"
	"encoding/xml"
	"fmt"

	"mellium.im/xmlstream"

	"github.com/confund0/siproxygo-lib/internal/xmpp/jid"
	"github.com/confund0/siproxygo-lib/internal/xmpp/stanza"
)

func reactionsPayload(target string, rs []string) xml.TokenReader {
	var children []xml.TokenReader
	for _, r := range dedupKeep(rs) {
		children = append(children, xmlstream.Wrap(xmlstream.Token(xml.CharData(r)), xml.StartElement{Name: xml.Name{Local: "reaction"}}))
	}
	return xmlstream.MultiReader(
		xmlstream.Wrap(xmlstream.MultiReader(children...), xml.StartElement{
			Name: xml.Name{Space: nsReactions, Local: "reactions"},
			Attr: []xml.Attr{{Name: xml.Name{Local: "id"}, Value: target}},
		}),
		xmlstream.Wrap(nil, xml.StartElement{Name: xml.Name{Space: nsHints, Local: "store"}}),
	)
}

func (c *Client) React(ctx context.Context, to, target string, reactions []string) (id string, err error) {
	const op = "react"
	if target == "" {
		return "", fmt.Errorf("bisat: %s: no target: %w", op, ErrInvalidArgument)
	}
	toJID, err := jid.Parse(to)
	if err != nil {
		return "", fmt.Errorf("bisat: %s: address: %w: %w", op, err, ErrInvalidArgument)
	}
	c.mu.Lock()
	sess := c.sess
	c.mu.Unlock()
	if sess == nil {
		return "", fmt.Errorf("bisat: %s: %w", op, ErrNotConnected)
	}
	id = rand.Text()

	c.sentKey(id)
	var x xml.TokenReader
	if c.isPM(toJID) {
		x = pmUserElem()
	}
	msg := stanza.Message{ID: id, To: toJID, Type: stanza.ChatMessage}
	return c.sendMessageStanza(ctx, sess, op, id, msg.Wrap(xmlstream.MultiReader(
		reactionsPayload(target, reactions),
		originID(id),
		x,
	)))
}

func (c *Client) ReactInRoom(ctx context.Context, room, target string, reactions []string) (id string, err error) {
	const op = "react in room"
	if target == "" {
		return "", fmt.Errorf("bisat: %s: no target: %w", op, ErrInvalidArgument)
	}
	return c.sendRoomStanza(ctx, op, room, rand.Text(), func(id, _ string) xml.TokenReader {
		return xmlstream.MultiReader(reactionsPayload(target, reactions), originID(id))
	})
}
