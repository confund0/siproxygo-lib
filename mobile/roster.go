// SPDX-License-Identifier: AGPL-3.0-only

package mobile

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/confund0/siproxygo-lib"
)

func init() {
	encoders = append(encoders, encodeRosterEvent)
}

type rosterItemJSON struct {
	JID          string   `json:"jid"`
	Name         string   `json:"name"`
	Groups       []string `json:"groups"`
	Subscription string   `json:"subscription"`
	Ask          bool     `json:"ask"`
}

func rosterItemToJSON(it bisat.RosterItem) rosterItemJSON {
	groups := it.Groups
	if groups == nil {
		groups = []string{}
	}
	return rosterItemJSON{
		JID:          it.JID,
		Name:         it.Name,
		Groups:       groups,
		Subscription: it.Subscription,
		Ask:          it.Ask,
	}
}

type rosterEvent struct {
	Items []rosterItemJSON `json:"items"`
}

type rosterChangedEvent struct {
	Item    rosterItemJSON `json:"item"`
	Removed bool           `json:"removed"`
}

func encodeRosterEvent(e bisat.Event) (kind string, payload any, ok bool) {
	switch ev := e.(type) {
	case bisat.RosterReceived:
		items := make([]rosterItemJSON, 0, len(ev.Items))
		for _, it := range ev.Items {
			items = append(items, rosterItemToJSON(it))
		}
		return "roster", rosterEvent{Items: items}, true
	case bisat.RosterChanged:
		return "rosterChanged", rosterChangedEvent{
			Item:    rosterItemToJSON(ev.Item),
			Removed: ev.Removed,
		}, true
	}
	return "", nil, false
}

func (c *Client) SetRosterItem(jid, name, groupsJSON string) (reqID string) {
	defer c.recoverPanic("SetRosterItem")
	var groups []string
	if groupsJSON != "" {
		if err := json.Unmarshal([]byte(groupsJSON), &groups); err != nil {
			return c.doFailed("SetRosterItem", inputError(fmt.Sprintf("groupsJSON: %v", err)))
		}
	}
	return c.do("SetRosterItem", func(ctx context.Context, core *bisat.Client) (any, error) {
		return nil, core.SetRosterItem(ctx, bisat.RosterItem{JID: jid, Name: name, Groups: groups})
	})
}

func (c *Client) RemoveRosterItem(jid string) (reqID string) {
	defer c.recoverPanic("RemoveRosterItem")
	return c.do("RemoveRosterItem", func(ctx context.Context, core *bisat.Client) (any, error) {
		return nil, core.RemoveRosterItem(ctx, jid)
	})
}
