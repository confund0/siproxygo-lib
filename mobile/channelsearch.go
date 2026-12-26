// SPDX-License-Identifier: AGPL-3.0-only

package mobile

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/confund0/siproxygo-lib"
)

type channelQueryInput struct {
	Text          string `json:"text"`
	All           bool   `json:"all"`
	NoName        bool   `json:"noName"`
	NoDescription bool   `json:"noDescription"`
	Order         string `json:"order"`
	Max           int    `json:"max"`
	After         string `json:"after"`
}

type channelJSON struct {
	Address     string `json:"address"`
	Name        string `json:"name"`
	Description string `json:"description"`
	Language    string `json:"language"`
	Users       int    `json:"users"`
	ServiceType string `json:"serviceType"`
	Open        bool   `json:"open"`
	Anonymity   string `json:"anonymity"`
}

type channelPageJSON struct {
	Channels []channelJSON `json:"channels"`
	First    string        `json:"first"`
	Last     string        `json:"last"`
	Total    int           `json:"total"`
}

func channelOrder(order string) string {
	switch order {
	case "users":
		return bisat.ChannelOrderUsers
	case "address":
		return bisat.ChannelOrderAddress
	default:
		return order
	}
}

func channelPageToJSON(p bisat.ChannelPage) channelPageJSON {
	out := make([]channelJSON, len(p.Channels))
	for i, ch := range p.Channels {
		out[i] = channelJSON{
			Address:     ch.Address,
			Name:        ch.Name,
			Description: ch.Description,
			Language:    ch.Language,
			Users:       ch.Users,
			ServiceType: ch.ServiceType,
			Open:        ch.Open,
			Anonymity:   ch.Anonymity,
		}
	}
	return channelPageJSON{Channels: out, First: p.First, Last: p.Last, Total: p.Total}
}

func (c *Client) SearchChannels(service, queryJSON string) (reqID string) {
	defer c.recoverPanic("SearchChannels")
	var in channelQueryInput
	if err := json.Unmarshal([]byte(queryJSON), &in); err != nil {
		return c.doFailed("SearchChannels", inputError(fmt.Sprintf("bad queryJSON: %v", err)))
	}
	q := bisat.ChannelQuery{
		Text:          in.Text,
		All:           in.All,
		NoName:        in.NoName,
		NoDescription: in.NoDescription,
		Order:         channelOrder(in.Order),
		Max:           in.Max,
		After:         in.After,
	}
	return c.do("SearchChannels", func(ctx context.Context, core *bisat.Client) (any, error) {
		page, err := core.SearchChannels(ctx, service, q)
		if err != nil {
			return nil, err
		}
		return channelPageToJSON(page), nil
	})
}
