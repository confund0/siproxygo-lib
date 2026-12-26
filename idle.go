// SPDX-License-Identifier: AGPL-3.0-only

package bisat

import (
	"context"
	"encoding/xml"
	"errors"
	"time"

	"mellium.im/xmlstream"

	"github.com/confund0/siproxygo-lib/internal/xmpp/stanza"
)

const nsIdle = "urn:xmpp:idle:1"

func (c *Client) SetIdleSince(ctx context.Context, since time.Time) error {
	if err := c.offErr("set idle", FeatureIdle); err != nil {
		return err
	}
	c.presMu.Lock()
	defer c.presMu.Unlock()
	if !since.IsZero() {
		since = since.UTC().Truncate(time.Second)
		if now := time.Now().UTC().Truncate(time.Second); since.After(now) {
			since = now
		}
	}
	c.mu.Lock()
	c.idle = since
	show, status := c.show, c.status
	c.mu.Unlock()
	err := c.sendPresence(ctx, "set idle", stanza.Presence{}, c.presencePayload(show, status, since))
	c.log.Debug("idle set", "event", "idle_set", "idle", !since.IsZero())
	if errors.Is(err, ErrNotConnected) {
		return nil
	}
	if err == nil {
		c.markPresenceSent(show, status, since)
	}
	return err
}

func idleElement(since time.Time) xml.TokenReader {
	if since.IsZero() {
		return nil
	}
	return xmlstream.Wrap(nil, xml.StartElement{Name: xml.Name{Space: nsIdle, Local: "idle"},
		Attr: []xml.Attr{{Name: xml.Name{Local: "since"}, Value: since.UTC().Format(time.RFC3339)}}})
}

func (c *Client) idleTime(since, from string) time.Time {
	t, err := time.Parse(time.RFC3339, since)
	if err != nil {
		c.log.Debug("idle since ignored", "event", "idle_bad", "from", from, "err", err)
		return time.Time{}
	}
	return t.UTC()
}
