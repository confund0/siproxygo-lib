// SPDX-License-Identifier: AGPL-3.0-only

package mobile

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/confund0/siproxygo-lib"
)

type pushServiceJSON struct {
	JID     string            `json:"jid"`
	Node    string            `json:"node,omitempty"`
	Options map[string]string `json:"options,omitempty"`
}

func parsePushServiceJSON(s string) (bisat.PushService, error) {
	var p pushServiceJSON
	if err := json.Unmarshal([]byte(s), &p); err != nil {
		return bisat.PushService{}, fmt.Errorf("bad pushJSON: %w", err)
	}
	return bisat.PushService{JID: p.JID, Node: p.Node, Options: p.Options}, nil
}

func (c *Client) EnablePush(pushJSON string) (reqID string) {
	defer c.recoverPanic("EnablePush")
	p, err := parsePushServiceJSON(pushJSON)
	if err != nil {
		return c.doFailed("EnablePush", inputError(err.Error()))
	}
	return c.do("EnablePush", func(ctx context.Context, core *bisat.Client) (any, error) {
		return nil, core.EnablePush(ctx, p)
	})
}

func (c *Client) DisablePush(service, node string) (reqID string) {
	defer c.recoverPanic("DisablePush")
	return c.do("DisablePush", func(ctx context.Context, core *bisat.Client) (any, error) {
		return nil, core.DisablePush(ctx, service, node)
	})
}
