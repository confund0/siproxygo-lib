// SPDX-License-Identifier: AGPL-3.0-only

package mobile

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/confund0/siproxygo-lib"
)

func init() {
	encoders = append(encoders, encodeBlocklistEvent)
}

type blocklistEvent struct {
	JIDs []string `json:"jids"`
}

type blocklistChangedEvent struct {
	JIDs    []string `json:"jids"`
	Blocked bool     `json:"blocked"`
	All     bool     `json:"all"`
}

func jidsOrEmpty(jids []string) []string {
	if jids == nil {
		return []string{}
	}
	return jids
}

func encodeBlocklistEvent(e bisat.Event) (kind string, payload any, ok bool) {
	switch ev := e.(type) {
	case bisat.BlocklistReceived:
		return "blocklist", blocklistEvent{JIDs: jidsOrEmpty(ev.JIDs)}, true
	case bisat.BlocklistChanged:
		return "blocklistChanged", blocklistChangedEvent{
			JIDs:    jidsOrEmpty(ev.JIDs),
			Blocked: ev.Blocked,
			All:     ev.All,
		}, true
	}
	return "", nil, false
}

func parseJIDsJSON(jidsJSON string) ([]string, error) {
	if jidsJSON == "" {
		return nil, nil
	}
	var jids []string
	if err := json.Unmarshal([]byte(jidsJSON), &jids); err != nil {
		return nil, fmt.Errorf("jidsJSON: %w", err)
	}
	return jids, nil
}

func (c *Client) Block(jidsJSON string) (reqID string) {
	defer c.recoverPanic("Block")
	jids, err := parseJIDsJSON(jidsJSON)
	if err != nil {
		return c.doFailed("Block", inputError(err.Error()))
	}
	return c.do("Block", func(ctx context.Context, core *bisat.Client) (any, error) {
		return nil, core.Block(ctx, jids...)
	})
}

func (c *Client) Unblock(jidsJSON string) (reqID string) {
	defer c.recoverPanic("Unblock")
	jids, err := parseJIDsJSON(jidsJSON)
	if err != nil {
		return c.doFailed("Unblock", inputError(err.Error()))
	}
	return c.do("Unblock", func(ctx context.Context, core *bisat.Client) (any, error) {
		return nil, core.Unblock(ctx, jids...)
	})
}
