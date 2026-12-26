// SPDX-License-Identifier: AGPL-3.0-only

package bisat

import (
	"encoding/xml"
	"maps"
	"slices"

	"mellium.im/xmlstream"

	"github.com/confund0/siproxygo-lib/internal/xmpp/jid"
)

type pepEvent struct {
	From      string
	Node      string
	Items     []pepItem
	Retracted []string
	Purge     bool
	Delete    bool
}

type pepHandler func(pepEvent)

type eventXML struct {
	Items *struct {
		Node string `xml:"node,attr"`
		Item []struct {
			ID      string     `xml:"id,attr"`
			Payload pepPayload `xml:",any"`
		} `xml:"http://jabber.org/protocol/pubsub#event item"`
		Retract []struct {
			ID string `xml:"id,attr"`
		} `xml:"http://jabber.org/protocol/pubsub#event retract"`
	} `xml:"http://jabber.org/protocol/pubsub#event items"`
	Purge *struct {
		Node string `xml:"node,attr"`
	} `xml:"http://jabber.org/protocol/pubsub#event purge"`
	Delete *struct {
		Node string `xml:"node,attr"`
	} `xml:"http://jabber.org/protocol/pubsub#event delete"`
}

type pepPayload string

func (p *pepPayload) UnmarshalXML(d *xml.Decoder, start xml.StartElement) error {
	s, err := encodePayload(xmlstream.MultiReader(xmlstream.Token(start), xmlstream.InnerElement(d)))
	*p = pepPayload(s)
	return err
}

func (c *Client) onPEP(node string, h pepHandler) {
	if _, ok := c.pepHandlers[node]; ok {
		panic("bisat: second PEP handler for node " + node)
	}
	c.pepHandlers[node] = h
	c.setCapsVer()
}

func (c *Client) pepNotify() []string {
	return slices.Sorted(maps.Keys(c.pepHandlers))
}

func (c *Client) dispatchPEP(local jid.JID, from jid.JID, ev *eventXML) {
	if from.Resourcepart() != "" {
		c.log.Debug("pep event dropped", "event", "pep_event_dropped", "reason", "full_jid", "from", from)
		return
	}
	sender := from.String()
	if sender == "" {
		sender = local.Bare().String()
	}
	var evs []pepEvent
	if ev.Items != nil {
		e := pepEvent{From: sender, Node: ev.Items.Node}
		for _, it := range ev.Items.Item {
			e.Items = append(e.Items, pepItem{ID: it.ID, Payload: string(it.Payload)})
		}
		for _, r := range ev.Items.Retract {
			e.Retracted = append(e.Retracted, r.ID)
		}
		evs = append(evs, e)
	}
	if ev.Purge != nil {
		evs = append(evs, pepEvent{From: sender, Node: ev.Purge.Node, Purge: true})
	}
	if ev.Delete != nil {
		evs = append(evs, pepEvent{From: sender, Node: ev.Delete.Node, Delete: true})
	}
	if len(evs) == 0 {

		c.log.Debug("pep event dropped", "event", "pep_event_dropped", "reason", "no_action", "from", sender)
		return
	}
	for _, e := range evs {
		h := c.pepHandlers[e.Node]
		if h == nil {
			c.log.Debug("pep event dropped", "event", "pep_event_dropped", "reason", "no_handler", "from", sender, "node", e.Node)
			continue
		}
		c.log.Debug("pep event", "event", "pep_event", "from", sender, "node", e.Node,
			"items", len(e.Items), "retracted", len(e.Retracted), "purge", e.Purge, "delete", e.Delete)
		h(e)
	}
}
