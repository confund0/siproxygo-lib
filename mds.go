// SPDX-License-Identifier: AGPL-3.0-only

package bisat

import (
	"context"
	"encoding/xml"
	"errors"
	"fmt"

	"mellium.im/xmlstream"

	"github.com/confund0/siproxygo-lib/internal/xmpp/jid"
	"github.com/confund0/siproxygo-lib/internal/xmpp/stanza"
)

const nsMDS = "urn:xmpp:mds:displayed:0"

type ChatDisplayed struct{ Chat, StanzaID string }

func (c *Client) DisplayedStates(ctx context.Context) ([]ChatDisplayed, error) {
	items, err := c.pepItems(ctx, "", nsMDS, "", 0)
	var se *StanzaError
	if errors.As(err, &se) && se.Condition == "item-not-found" {
		c.log.Debug("mds node missing", "event", "mds_none")
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var list []ChatDisplayed
	for _, it := range items {
		if d, ok := c.toDisplayed(it); ok {
			list = append(list, d)
		}
	}
	return list, nil
}

func (c *Client) toDisplayed(it pepItem) (ChatDisplayed, bool) {
	j, err := jid.Parse(it.ID)
	if err != nil {
		c.log.Debug("mds dropped", "event", "mds_dropped", "reason", "bad_id", "id", it.ID, "err", err)
		return ChatDisplayed{}, false
	}
	if it.Payload == "" {
		c.log.Debug("mds dropped", "event", "mds_dropped", "reason", "no_payload", "id", it.ID)
		return ChatDisplayed{}, false
	}
	var d struct {
		XMLName  xml.Name `xml:"urn:xmpp:mds:displayed:0 displayed"`
		StanzaID []struct {
			ID string `xml:"id,attr"`
		} `xml:"urn:xmpp:sid:0 stanza-id"`
	}
	if err = oneElement(it.Payload); err == nil {
		err = xml.Unmarshal([]byte(it.Payload), &d)
	}
	if err != nil || len(d.StanzaID) != 1 || d.StanzaID[0].ID == "" {
		c.log.Debug("mds dropped", "event", "mds_dropped", "reason", "bad_payload", "id", it.ID)
		return ChatDisplayed{}, false
	}
	return ChatDisplayed{Chat: j.String(), StanzaID: d.StanzaID[0].ID}, true
}

func (c *Client) SetDisplayed(ctx context.Context, m MessageReceived) error {
	const op = "set displayed"
	if m.StanzaID == "" {
		return fmt.Errorf("bisat: %s: no stanza-id: %w", op, ErrInvalidArgument)
	}
	partner := m.From
	if m.Sent {
		partner = m.To
	}
	var itemID string
	var by jid.JID
	switch {
	case m.Type == "groupchat":
		room, err := jid.Parse(m.From)
		if err != nil {
			return fmt.Errorf("bisat: %s: address: %w: %w", op, err, ErrInvalidArgument)
		}
		by = room.Bare()
		itemID = by.String()
	case m.RoomSource == RoomSourcePrivate:
		j, err := jid.Parse(partner)
		if err != nil {
			return fmt.Errorf("bisat: %s: address: %w: %w", op, err, ErrInvalidArgument)
		}
		by = c.jid.Bare()
		itemID = j.String()
	default:
		j, err := jid.Parse(partner)
		if err != nil {
			return fmt.Errorf("bisat: %s: address: %w: %w", op, err, ErrInvalidArgument)
		}
		by = c.jid.Bare()
		itemID = j.Bare().String()
	}
	payload, err := encodePayload(xmlstream.Wrap(
		stanza.ID{ID: m.StanzaID, By: by}.TokenReader(),
		xml.StartElement{Name: xml.Name{Space: nsMDS, Local: "displayed"}},
	))
	if err != nil {
		return fmt.Errorf("bisat: %s: %w", op, err)
	}
	c.log.Debug("mds set", "event", "mds_set", "chat", itemID, "id", m.StanzaID)
	_, err = c.publishPEP(ctx, nsMDS, itemID, payload, privateNodeOpts)
	return err
}

func (c *Client) mdsHandler(e pepEvent) {
	if e.From != c.jid.Bare().String() {
		c.log.Debug("mds event dropped", "event", "mds_event_dropped", "reason", "not_ours", "from", e.From)
		return
	}
	var evs []ChatDisplayed
	for _, it := range e.Items {
		if d, ok := c.toDisplayed(it); ok {
			evs = append(evs, d)
		}
	}
	for _, id := range e.Retracted {
		c.log.Debug("mds dropped", "event", "mds_dropped", "reason", "retract", "id", id)
	}
	if e.Purge {
		c.log.Debug("mds dropped", "event", "mds_dropped", "reason", "purge")
	}
	if e.Delete {
		c.log.Debug("mds dropped", "event", "mds_dropped", "reason", "delete")
	}
	c.mu.Lock()
	for _, ev := range evs {
		c.emit(ev)
	}
	c.mu.Unlock()
}
