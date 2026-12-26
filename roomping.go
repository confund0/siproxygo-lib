// SPDX-License-Identifier: AGPL-3.0-only

package bisat

import (
	"context"
	"errors"
	"time"

	"github.com/confund0/siproxygo-lib/internal/xmpp"
	"github.com/confund0/siproxygo-lib/internal/xmpp/jid"
	"github.com/confund0/siproxygo-lib/internal/xmpp/ping"
	"github.com/confund0/siproxygo-lib/internal/xmpp/stanza"
)

const (
	defaultRoomPingIdle    = 15 * time.Minute
	defaultRoomPingTimeout = 30 * time.Second
)

func (c *Client) roomErrorPing(room jid.JID, condition string) {
	switch stanza.Condition(condition) {
	case stanza.NotAcceptable, stanza.RemoteServerTimeout, stanza.RemoteServerNotFound:
		c.pingRoom(room.Bare().String())
	}
}

func (c *Client) pingRoom(key string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.roomsMu.Lock()
	defer c.roomsMu.Unlock()
	if r := c.rooms[key]; r != nil && r.state == RoomStateJoined {
		c.pingRoomLocked(r)
	}
}

func (c *Client) pingRoomLocked(r *mucRoom) {
	r.pingDue = true
	c.kickRoomPing()
}

func (c *Client) kickRoomPing() {
	select {
	case c.roomPingKick <- struct{}{}:
	default:
	}
}

func (c *Client) roomPinger(ctx context.Context, kick <-chan struct{}) {
	c.mu.Lock()
	t := time.NewTicker(min(time.Minute, c.roomPingIdle))
	c.mu.Unlock()
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-kick:
		}
		c.roomPingRun()
	}
}

func (c *Client) roomPingRun() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.roomsMu.Lock()
	defer c.roomsMu.Unlock()
	sess := c.sess
	for key, r := range c.rooms {
		idle := now()-max(r.activity, r.lastPing) >= c.roomPingIdle

		if r.state != RoomStateJoined || r.pinging || r.renaming != nil || !r.pingDue && !idle {
			continue
		}
		r.pinging, r.pingDue, r.lastPing = true, false, now()
		occ := r.occupantJID()
		c.log.Debug("room ping", "event", "room_ping", "room", key, "idle", idle)
		c.goSess("room ping", func(ctx context.Context) { c.roomPing(ctx, sess, r, occ) })
	}
}

func (c *Client) roomPing(ctx context.Context, sess *xmpp.Session, r *mucRoom, occ jid.JID) {
	key := r.jid.String()
	c.mu.Lock()
	timeout := c.roomPingTimeout
	c.mu.Unlock()
	pctx, cancel := context.WithTimeout(ctx, timeout)
	err := ping.Send(pctx, sess, occ)
	cancel()
	result := "rejoin"
	var se stanza.Error
	switch {
	case err == nil:
		result = "joined"
	case !errors.As(err, &se):
		result = "no_decision"
	case se.Condition == stanza.ServiceUnavailable, se.Condition == stanza.FeatureNotImplemented, se.Condition == stanza.ItemNotFound:
		result = "joined"
	case se.Condition == stanza.RemoteServerNotFound, se.Condition == stanza.RemoteServerTimeout:
		result = "no_decision"
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.roomsMu.Lock()
	defer c.roomsMu.Unlock()
	r.pinging = false
	if result == "rejoin" && c.rooms[key] == r && r.state == RoomStateJoined {
		c.log.Debug("room not joined, rejoin", "event", "room_ping_rejoin", "room", key)
		c.startJoin(r, true)
	}
	if r.pingDue {
		c.kickRoomPing()
	}
	c.log.Debug("room ping result", "event", "room_ping_result", "room", key, "result", result, "err", err)
}
