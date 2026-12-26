// SPDX-License-Identifier: AGPL-3.0-only

package mobile

import (
	"context"

	"github.com/confund0/siproxygo-lib"
)

func init() {
	encoders = append(encoders, encodeNickChanged)
}

type nickEvent struct {
	JID    string `json:"jid"`
	Nick   string `json:"nick"`
	Source string `json:"source"`
}

func encodeNickChanged(e bisat.Event) (string, any, bool) {
	m, ok := e.(bisat.NickChanged)
	if !ok {
		return "", nil, false
	}
	return "nick", nickEvent{JID: m.JID, Nick: m.Nick, Source: m.Source}, true
}

func (c *Client) PublishNick(nick string) (reqID string) {
	defer c.recoverPanic("PublishNick")
	return c.do("PublishNick", func(ctx context.Context, core *bisat.Client) (any, error) {
		return nil, core.PublishNick(ctx, nick)
	})
}
