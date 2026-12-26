// SPDX-License-Identifier: AGPL-3.0-only

package mobile

import (
	"context"

	"github.com/confund0/siproxygo-lib"
)

func init() {
	encoders = append(encoders, encodePresenceEvent)
}

type presenceEvent struct {
	From      string `json:"from"`
	Available bool   `json:"available"`
	Show      string `json:"show"`
	Status    string `json:"status"`
	Priority  int    `json:"priority"`
	Since     int64  `json:"since,omitempty"`
}

type subscriptionRequestEvent struct {
	From   string `json:"from"`
	Status string `json:"status"`
	Nick   string `json:"nick,omitempty"`
}

type presenceErrorEvent struct {
	From  string     `json:"from"`
	Error *errorJSON `json:"error,omitempty"`
	ID    string     `json:"id"`
}

func encodePresenceEvent(e bisat.Event) (kind string, payload any, ok bool) {
	switch ev := e.(type) {
	case bisat.PresenceChanged:
		return "presence", presenceEvent{
			From:      ev.From,
			Available: ev.Available,
			Show:      ev.Show,
			Status:    ev.Status,
			Priority:  ev.Priority,
			Since:     unixMillis(ev.IdleSince),
		}, true
	case bisat.SubscriptionRequest:
		return "subscriptionRequest", subscriptionRequestEvent{From: ev.From, Status: ev.Status, Nick: ev.Nick}, true
	case bisat.PresenceError:
		var ej *errorJSON
		if ev.Err != nil {
			ej = newError(ev.Err)
		}
		return "presenceError", presenceErrorEvent{From: ev.From, Error: ej, ID: ev.ID}, true
	}
	return "", nil, false
}

func (c *Client) SetPresence(show, status string) (reqID string) {
	defer c.recoverPanic("SetPresence")
	return c.do("SetPresence", func(ctx context.Context, core *bisat.Client) (any, error) {
		return nil, core.SetPresence(ctx, show, status)
	})
}

func (c *Client) SetIdleSince(sinceMs int64) (reqID string) {
	defer c.recoverPanic("SetIdleSince")
	return c.do("SetIdleSince", func(ctx context.Context, core *bisat.Client) (any, error) {
		return nil, core.SetIdleSince(ctx, millisToTime(sinceMs))
	})
}

func (c *Client) Subscribe(jid, nick string) (reqID string) {
	defer c.recoverPanic("Subscribe")
	return c.do("Subscribe", func(ctx context.Context, core *bisat.Client) (any, error) {
		return nil, core.Subscribe(ctx, jid, nick)
	})
}

func (c *Client) SubscribePreauth(jid, nick, token string) (reqID string) {
	defer c.recoverPanic("SubscribePreauth")
	return c.do("SubscribePreauth", func(ctx context.Context, core *bisat.Client) (any, error) {
		return nil, core.SubscribePreauth(ctx, jid, nick, token)
	})
}

func (c *Client) Unsubscribe(jid string) (reqID string) {
	defer c.recoverPanic("Unsubscribe")
	return c.do("Unsubscribe", func(ctx context.Context, core *bisat.Client) (any, error) {
		return nil, core.Unsubscribe(ctx, jid)
	})
}

func (c *Client) ApproveSubscription(jid string) (reqID string) {
	defer c.recoverPanic("ApproveSubscription")
	return c.do("ApproveSubscription", func(ctx context.Context, core *bisat.Client) (any, error) {
		return nil, core.ApproveSubscription(ctx, jid)
	})
}

func (c *Client) DenySubscription(jid string) (reqID string) {
	defer c.recoverPanic("DenySubscription")
	return c.do("DenySubscription", func(ctx context.Context, core *bisat.Client) (any, error) {
		return nil, core.DenySubscription(ctx, jid)
	})
}
