// SPDX-License-Identifier: AGPL-3.0-only

package mobile

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/confund0/siproxygo-lib"
)

func init() {
	encoders = append(encoders, encodeChatDisplayed)
}

type chatDisplayedJSON struct {
	Chat     string `json:"chat"`
	StanzaID string `json:"stanzaId"`
}

func encodeChatDisplayed(e bisat.Event) (string, any, bool) {
	m, ok := e.(bisat.ChatDisplayed)
	if !ok {
		return "", nil, false
	}
	return "chatDisplayed", chatDisplayedJSON{Chat: m.Chat, StanzaID: m.StanzaID}, true
}

func (c *Client) DisplayedStates() (reqID string) {
	defer c.recoverPanic("DisplayedStates")
	return c.do("DisplayedStates", func(ctx context.Context, core *bisat.Client) (any, error) {
		states, err := core.DisplayedStates(ctx)
		if err != nil {
			return nil, err
		}
		out := make([]chatDisplayedJSON, len(states))
		for i, s := range states {
			out[i] = chatDisplayedJSON{Chat: s.Chat, StanzaID: s.StanzaID}
		}
		return out, nil
	})
}

func (c *Client) SetDisplayed(messageJSON string) (reqID string) {
	defer c.recoverPanic("SetDisplayed")
	var in sendDisplayedInput
	if err := json.Unmarshal([]byte(messageJSON), &in); err != nil {
		return c.doFailed("SetDisplayed", inputError(fmt.Sprintf("bad messageJSON: %v", err)))
	}
	m := bisat.MessageReceived{
		From: in.From, To: in.To, Type: in.Type, Sent: in.Sent,
		StanzaID: in.StanzaID, RoomSource: bisat.RoomSource(in.RoomSource),
	}
	return c.do("SetDisplayed", func(ctx context.Context, core *bisat.Client) (any, error) {
		return nil, core.SetDisplayed(ctx, m)
	})
}
