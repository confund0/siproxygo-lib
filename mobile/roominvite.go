// SPDX-License-Identifier: AGPL-3.0-only

package mobile

import (
	"context"

	"github.com/confund0/siproxygo-lib"
)

func init() {
	encoders = append(encoders,
		encodeRoomInvite,
		encodeRoomDeclined,
	)
}

type roomInviteEvent struct {
	Room      string `json:"room"`
	From      string `json:"from"`
	Reason    string `json:"reason,omitempty"`
	Password  string `json:"password,omitempty"`
	Direct    bool   `json:"direct"`
	Continue  bool   `json:"continue"`
	Thread    string `json:"thread,omitempty"`
	Unchecked bool   `json:"unchecked"`
}

func encodeRoomInvite(e bisat.Event) (string, any, bool) {
	m, ok := e.(bisat.RoomInvite)
	if !ok {
		return "", nil, false
	}
	return "roomInvite", roomInviteEvent{
		Room: m.Room, From: m.From, Reason: m.Reason, Password: m.Password, Direct: m.Direct,
		Continue: m.Continue, Thread: m.Thread, Unchecked: m.Unchecked,
	}, true
}

type roomDeclinedEvent struct {
	Room   string `json:"room"`
	From   string `json:"from"`
	Reason string `json:"reason,omitempty"`
}

func encodeRoomDeclined(e bisat.Event) (string, any, bool) {
	m, ok := e.(bisat.RoomDeclined)
	if !ok {
		return "", nil, false
	}
	return "roomDeclined", roomDeclinedEvent{Room: m.Room, From: m.From, Reason: m.Reason}, true
}

func (c *Client) InviteToRoom(room, to, reason string) (reqID string) {
	defer c.recoverPanic("InviteToRoom")
	return c.do("InviteToRoom", func(ctx context.Context, core *bisat.Client) (any, error) {
		return nil, core.InviteToRoom(ctx, room, to, reason)
	})
}

func (c *Client) DeclineInvite(room, inviter, reason string) (reqID string) {
	defer c.recoverPanic("DeclineInvite")
	return c.do("DeclineInvite", func(ctx context.Context, core *bisat.Client) (any, error) {
		return nil, core.DeclineInvite(ctx, room, inviter, reason)
	})
}

func (c *Client) DismissInvite(room string) (reqID string) {
	defer c.recoverPanic("DismissInvite")
	return c.do("DismissInvite", func(ctx context.Context, core *bisat.Client) (any, error) {
		return nil, core.DismissInvite(room)
	})
}

func (c *Client) DirectInvite(room, to, password, reason string) (reqID string) {
	defer c.recoverPanic("DirectInvite")
	return c.do("DirectInvite", func(ctx context.Context, core *bisat.Client) (any, error) {
		return nil, core.DirectInvite(ctx, room, to, password, reason)
	})
}
