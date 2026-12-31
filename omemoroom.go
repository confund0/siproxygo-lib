// SPDX-License-Identifier: AGPL-3.0-only

package bisat

import (
	"context"
	"encoding/xml"
	"fmt"
	"slices"

	"mellium.im/xmlstream"
)

func (c *Client) SendRoomEncrypted(ctx context.Context, room, body string, o *SendOptions) (id string, err error) {
	const op = "send room encrypted"
	if err := c.offErr(op, FeatureOMEMO); err != nil {
		return "", err
	}
	if o != nil && o.Replace != "" {
		if err := c.offErr(op, FeatureCorrection); err != nil {
			return "", err
		}
	}
	ct, err := prepEncrypted(o, body)
	if err != nil {
		return "", fmt.Errorf("bisat: %s: %w", op, err)
	}
	rj, err := roomJID(room)
	if err != nil {
		return "", fmt.Errorf("bisat: %s: room: %w: %w", op, err, ErrInvalidArgument)
	}
	c.mu.Lock()
	sess := c.sess
	c.mu.Unlock()
	if sess == nil {
		return "", fmt.Errorf("bisat: %s: %w", op, ErrNotConnected)
	}
	id, queued, err := c.pickID(o)
	if err != nil {
		return "", fmt.Errorf("bisat: %s: store: %w", op, err)
	}
	if queued {
		return id, nil
	}
	defer c.flushDevices()

	recipients, err := c.roomRecipients(ctx, room)
	if err != nil {
		return "", fmt.Errorf("bisat: %s: %w", op, err)
	}
	bares := append(slices.Clone(recipients), c.omemo.bare)
	if err := c.freshDevices(ctx, bares); err != nil {
		return "", fmt.Errorf("bisat: %s: devices: %w", op, err)
	}
	parts, counts, err := c.encryptedParts(ctx, sess, o, ct, recipients, rj, true, id)
	if err != nil {
		return "", fmt.Errorf("bisat: %s: %w", op, err)
	}
	c.log.Debug("omemo send", "event", "omemo_send", "id", id, "room", rj.String(), "elements", counts.elements, "skipped", counts.skipped, "members", len(recipients), "devices", counts.devices)
	return c.sendRoomStanza(ctx, op, room, id, func(id, key string) xml.TokenReader {
		return xmlstream.MultiReader(append(slices.Clone(parts), originID(id), c.activeIfChatty(key))...)
	})
}
