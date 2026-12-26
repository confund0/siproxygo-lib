// SPDX-License-Identifier: AGPL-3.0-only

package bisat

import (
	"context"
	"fmt"
	"slices"
	"sync"

	"github.com/confund0/siproxygo-lib/internal/xmpp/muc"
)

const nsGateway = "jabber:iq:gateway"

const maxServiceItems = 20

func (c *Client) serviceItems(items []DiscoItem, domain, event string) []string {
	var kept []string
	for _, it := range items {
		if it.Node != "" || it.JID == domain {
			continue
		}
		kept = append(kept, it.JID)
	}
	if len(kept) > maxServiceItems {
		c.log.Debug("server items over limit", "event", event, "n", len(kept), "max", maxServiceItems)
		kept = kept[:maxServiceItems]
	}
	return kept
}

func (c *Client) RoomServices(ctx context.Context) ([]string, error) {
	const op = "room services"
	c.mu.Lock()
	sess := c.sess
	c.mu.Unlock()
	if sess == nil {
		return nil, fmt.Errorf("bisat: %s: %w", op, ErrNotConnected)
	}
	domain := sess.LocalAddr().Domain().String()
	items, err := c.DiscoItems(ctx, domain, "")
	if err != nil {
		return nil, err
	}
	candidates := append([]string{domain}, c.serviceItems(items, domain, "room_services_limit")...)
	infos := make([]DiscoInfo, len(candidates))
	errs := make([]error, len(candidates))
	var wg sync.WaitGroup
	for i, j := range candidates {
		wg.Go(func() {
			infos[i], errs[i] = c.discoInfo(ctx, op, j, "")
		})
	}
	wg.Wait()
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("bisat: %s: %w", op, err)
	}
	var out []string
	for i, j := range candidates {
		if errs[i] != nil {
			c.log.Debug("room services item failed", "event", "room_services_failed", "jid", j, "err", errs[i])
			continue
		}
		if isRoomService(infos[i]) {
			c.log.Debug("room service found", "event", "room_service", "jid", j)
			out = append(out, j)
		}
	}
	return out, nil
}

func isRoomService(inf DiscoInfo) bool {
	text, irc := false, false
	for _, id := range inf.Identities {
		if id.Category != "conference" {
			continue
		}
		switch id.Type {
		case "text":
			text = true
		case "irc":
			irc = true
		}
	}
	if !text || irc {
		return false
	}
	hasMUC := false
	for _, f := range inf.Features {
		switch f {
		case muc.NS:
			hasMUC = true
		case nsGateway:
			return false
		}
	}
	return hasMUC
}

func isRoom(inf DiscoInfo) bool {
	hasID := slices.ContainsFunc(inf.Identities, func(id DiscoIdentity) bool {
		return id.Category == "conference" && id.Type == "text"
	})
	return hasID && slices.Contains(inf.Features, muc.NS)
}
