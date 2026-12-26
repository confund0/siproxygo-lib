// SPDX-License-Identifier: AGPL-3.0-only

package bisat

import (
	"context"
	"encoding/xml"

	"mellium.im/xmlstream"
)

const nsCSI = "urn:xmpp:csi:0"

func (c *Client) SetActive(active bool) {
	c.csiMu.Lock()
	defer c.csiMu.Unlock()
	c.mu.Lock()
	if c.inactive == !active {
		c.mu.Unlock()
		return
	}
	c.inactive = !active
	sess, csi := c.sess, c.csi
	c.mu.Unlock()
	state := "active"
	if !active {
		state = "inactive"
	}
	if sess == nil {
		c.log.Debug("csi stored", "event", "csi_stored", "state", state)
		return
	}
	if !csi {
		c.log.Debug("csi not supported", "event", "csi_unsupported", "state", state)
		return
	}

	err := sess.Send(context.Background(), xmlstream.Wrap(nil, xml.StartElement{Name: xml.Name{Space: nsCSI, Local: state}}))
	if err != nil {
		c.log.Debug("csi send failed", "event", "csi_sent", "state", state, "err", err)
		return
	}
	c.log.Debug("csi sent", "event", "csi_sent", "state", state)
	if state == "active" {

		c.watchSend(sess)
	}
}
