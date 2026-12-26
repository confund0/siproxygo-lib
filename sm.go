// SPDX-License-Identifier: AGPL-3.0-only

package bisat

import (
	"net"

	"github.com/confund0/siproxygo-lib/internal/xmpp"
)

func (c *Client) newSM() *xmpp.SM {
	sm := xmpp.NewSM(xmpp.SMState{})
	sm.SetLogger(c.log)
	sm.OnAcked = func(raw []byte) { c.r.outbox.push(func() { c.outboxAcked(raw) }) }
	sm.OnRequest = func(s *xmpp.Session) { c.r.out.push(func() { c.smAck(s) }) }
	return sm
}

func (c *Client) nextSMGen() {
	c.smGen++
}

func (c *Client) smAck(s *xmpp.Session) {
	c.mu.Lock()
	sess, ctx := c.sess, c.sessCtx
	c.mu.Unlock()
	if sess != s {
		c.log.Debug("sm ack skipped, old session", "event", "sm_ack_skipped")
		return
	}
	if err := s.SendAck(ctx); err != nil {
		c.log.Debug("sm ack send failed", "event", "sm_ack_send_failed", "err", err)
	}
}

func (c *Client) smLocation() string {
	loc := c.sm.State().Location
	if loc == "" {
		return ""
	}
	host, port, err := splitHost(loc)
	if err != nil {
		c.log.Debug("sm location not used", "event", "sm_location_skipped", "reason", "parse", "location", loc)
		return ""
	}
	return net.JoinHostPort(host, port)
}
