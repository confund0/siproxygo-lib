// SPDX-License-Identifier: AGPL-3.0-only

package mobile

import (
	"context"

	"github.com/confund0/siproxygo-lib"
)

func (c *Client) RoomServices() (reqID string) {
	defer c.recoverPanic("RoomServices")
	return c.do("RoomServices", func(ctx context.Context, core *bisat.Client) (any, error) {
		svcs, err := core.RoomServices(ctx)
		if err != nil {
			return nil, err
		}
		return discoServicesToJSON(svcs), nil
	})
}

func (c *Client) DiscoItems(to, node string) (reqID string) {
	defer c.recoverPanic("DiscoItems")
	return c.do("DiscoItems", func(ctx context.Context, core *bisat.Client) (any, error) {
		items, err := core.DiscoItems(ctx, to, node)
		if err != nil {
			return nil, err
		}
		return discoItemsToJSON(items), nil
	})
}

func (c *Client) DiscoInfo(jid, node string) (reqID string) {
	defer c.recoverPanic("DiscoInfo")
	return c.do("DiscoInfo", func(ctx context.Context, core *bisat.Client) (any, error) {
		inf, err := core.DiscoInfo(ctx, jid, node)
		if err != nil {
			return nil, err
		}
		if j := discoInfoToJSON(inf); j != nil {
			return *j, nil
		}
		return discoInfoJSON{}, nil
	})
}

func discoServicesToJSON(svcs []string) []string {
	out := make([]string, len(svcs))
	copy(out, svcs)
	return out
}

type discoItemJSON struct {
	JID  string `json:"jid"`
	Node string `json:"node,omitempty"`
	Name string `json:"name,omitempty"`
}

func discoItemsToJSON(items []bisat.DiscoItem) []discoItemJSON {
	out := make([]discoItemJSON, len(items))
	for i, it := range items {
		out[i] = discoItemJSON{JID: it.JID, Node: it.Node, Name: it.Name}
	}
	return out
}
