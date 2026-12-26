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

const retractFallbackText = "This person attempted to retract a previous message, but your client does not support it."

const nsModerate = "urn:xmpp:message-moderate:1"

func retractPayload(target string) xml.TokenReader {
	return xmlstream.MultiReader(
		xmlstream.Wrap(nil, xml.StartElement{
			Name: xml.Name{Space: nsRetract, Local: "retract"},
			Attr: []xml.Attr{{Name: xml.Name{Local: "id"}, Value: target}},
		}),
		xmlstream.Wrap(nil, xml.StartElement{
			Name: xml.Name{Space: nsFallback, Local: "fallback"},
			Attr: []xml.Attr{{Name: xml.Name{Local: "for"}, Value: nsRetract}},
		}),
		xmlstream.Wrap(xmlstream.Token(xml.CharData(retractFallbackText)), xml.StartElement{Name: xml.Name{Local: "body"}}),
		xmlstream.Wrap(nil, xml.StartElement{Name: xml.Name{Space: nsHints, Local: "store"}}),
	)
}

func (c *Client) Retract(ctx context.Context, to, target string) (id string, err error) {
	const op = "retract"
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
		retractPayload(target),
		originID(id),
		x,
	)))
}

func (c *Client) RetractInRoom(ctx context.Context, room, target string) (id string, err error) {
	const op = "retract in room"
	if target == "" {
		return "", fmt.Errorf("bisat: %s: no target: %w", op, ErrInvalidArgument)
	}
	return c.sendRoomStanza(ctx, op, room, rand.Text(), func(id, _ string) xml.TokenReader {
		return xmlstream.MultiReader(retractPayload(target), originID(id))
	})
}

func (c *Client) ModerateMessage(ctx context.Context, room, target, reason string) error {
	const op = "moderate message"
	if target == "" {
		return fmt.Errorf("bisat: %s: no target: %w", op, ErrInvalidArgument)
	}
	rj, err := roomJID(room)
	if err != nil {
		return fmt.Errorf("bisat: %s: room: %w: %w", op, err, ErrInvalidArgument)
	}
	var r xml.TokenReader
	if reason != "" {
		r = xmlstream.Wrap(xmlstream.Token(xml.CharData(reason)), xml.StartElement{Name: xml.Name{Local: "reason"}})
	}
	retract := xmlstream.Wrap(nil, xml.StartElement{Name: xml.Name{Space: nsRetract, Local: "retract"}})
	payload := xmlstream.Wrap(xmlstream.MultiReader(retract, r), xml.StartElement{
		Name: xml.Name{Space: nsModerate, Local: "moderate"},
		Attr: []xml.Attr{{Name: xml.Name{Local: "id"}, Value: target}},
	})
	return c.roomAdminIQ(ctx, op, rj, stanza.SetIQ, payload, nil)
}
