// SPDX-License-Identifier: AGPL-3.0-only

package mobile

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/confund0/siproxygo-lib"
)

func init() {
	encoders = append(encoders, encodeReactionsReceived)
}

type messageReactionsEvent struct {
	ID          string   `json:"id"`
	From        string   `json:"from"`
	To          string   `json:"to"`
	Type        string   `json:"type"`
	Target      string   `json:"target"`
	Reactions   []string `json:"reactions"`
	OccupantID  string   `json:"occupantId,omitempty"`
	StanzaID    string   `json:"stanzaId,omitempty"`
	Sent        bool     `json:"sent"`
	DelayMillis int64    `json:"delay"`
	Source      string   `json:"source"`
	Device      uint32   `json:"device,omitempty"`
	Version     uint8    `json:"version,omitempty"`
	Trust       int      `json:"trust,omitempty"`
}

func encodeReactionsReceived(e bisat.Event) (string, any, bool) {
	m, ok := e.(bisat.ReactionsReceived)
	if !ok {
		return "", nil, false
	}
	reactions := m.Reactions
	if reactions == nil {
		reactions = []string{}
	}
	return "messageReactions", messageReactionsEvent{
		ID: m.ID, From: m.From, To: m.To, Type: m.Type, Target: m.Target,
		Reactions: reactions, OccupantID: m.OccupantID, StanzaID: m.StanzaID,
		Sent: m.Sent, DelayMillis: unixMillis(m.Delay), Source: sourceString(m.Source),
		Device: m.Device, Version: uint8(m.Version), Trust: int(m.Trust),
	}, true
}

func parseReactions(reactionsJSON string) ([]string, error) {
	var r []string
	if err := json.Unmarshal([]byte(reactionsJSON), &r); err != nil {
		return nil, fmt.Errorf("bad reactionsJSON: %w", err)
	}
	if r == nil {
		return nil, fmt.Errorf("bad reactionsJSON: not an array")
	}
	return r, nil
}

func (c *Client) React(to, target, reactionsJSON string) (reqID string) {
	defer c.recoverPanic("React")
	reactions, err := parseReactions(reactionsJSON)
	if err != nil {
		return c.doFailed("React", inputError(err.Error()))
	}
	return c.do("React", func(ctx context.Context, core *bisat.Client) (any, error) {
		return core.React(ctx, to, target, reactions)
	})
}

func (c *Client) ReactInRoom(room, target, reactionsJSON string) (reqID string) {
	defer c.recoverPanic("ReactInRoom")
	reactions, err := parseReactions(reactionsJSON)
	if err != nil {
		return c.doFailed("ReactInRoom", inputError(err.Error()))
	}
	return c.do("ReactInRoom", func(ctx context.Context, core *bisat.Client) (any, error) {
		return core.ReactInRoom(ctx, room, target, reactions)
	})
}

func (c *Client) Retract(to, target string) (reqID string) {
	defer c.recoverPanic("Retract")
	return c.do("Retract", func(ctx context.Context, core *bisat.Client) (any, error) {
		return core.Retract(ctx, to, target)
	})
}
