// SPDX-License-Identifier: AGPL-3.0-only

package bisat

import (
	"context"
	"encoding/xml"
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"

	"mellium.im/xmlstream"
)

const nsNick = "http://jabber.org/protocol/nick"

type nickXML struct {
	XMLName xml.Name `xml:"http://jabber.org/protocol/nick nick"`
	Text    string   `xml:",chardata"`
}

type NickChanged struct{ JID, Nick, Source string }

func (c *Client) PublishNick(ctx context.Context, nick string) error {
	const op = "publish nick"
	nick, err := checkNick(nick)
	if err != nil {
		c.log.Debug("nick publish failed", "event", "nick_publish_failed", "reason", "bad_argument")
		return fmt.Errorf("bisat: %s: %w", op, ErrInvalidArgument)
	}
	if nick == "" {
		return c.deletePEPNode(ctx, nsNick)
	}
	payload, err := xml.Marshal(nickXML{Text: nick})
	if err != nil {
		return fmt.Errorf("bisat: %s: %w", op, err)
	}
	_, err = c.publishPEP(ctx, nsNick, "current", string(payload), map[string]string{
		"pubsub#access_model": "presence", "pubsub#persist_items": "true",
	})
	return err
}

func checkNick(nick string) (string, error) {
	nick = strings.TrimSpace(nick)
	switch {
	case !utf8.ValidString(nick):
		return "", fmt.Errorf("nick %q is not valid UTF-8", nick)
	case strings.ContainsFunc(nick, unicode.IsControl):
		return "", fmt.Errorf("nick %q has a control character", nick)
	}
	return nick, nil
}

func nickElem(nick string) xml.TokenReader {
	return xmlstream.Wrap(xmlstream.Token(xml.CharData(nick)), xml.StartElement{Name: xml.Name{Space: nsNick, Local: "nick"}})
}

func firstNick(ns []nickXML) string {
	if len(ns) == 0 {
		return ""
	}
	nick, err := checkNick(ns[0].Text)
	if err != nil {
		return ""
	}
	return nick
}

func (c *Client) nickFromItems(e pepEvent) (NickChanged, bool) {
	if len(e.Items) == 0 {
		return NickChanged{}, false
	}
	var last *pepItem
	for i := range e.Items {
		if e.Items[i].Payload != "" {
			last = &e.Items[i]
		}
	}
	if last == nil {
		c.log.Debug("nick dropped", "event", "nick_dropped", "reason", "no_payload", "from", e.From)
		return NickChanged{}, false
	}
	if err := oneElement(last.Payload); err != nil {
		c.log.Debug("nick dropped", "event", "nick_dropped", "reason", "bad_payload", "from", e.From, "err", err)
		return NickChanged{}, false
	}
	d := xml.NewDecoder(strings.NewReader(last.Payload))
	tok, err := d.Token()
	start, ok := tok.(xml.StartElement)
	if err != nil || !ok || start.Name.Space != nsNick || start.Name.Local != "nick" {
		c.log.Debug("nick dropped", "event", "nick_dropped", "reason", "bad_root", "from", e.From)
		return NickChanged{}, false
	}
	var nx nickXML
	if err := xml.Unmarshal([]byte(last.Payload), &nx); err != nil {
		c.log.Debug("nick dropped", "event", "nick_dropped", "reason", "bad_payload", "from", e.From, "err", err)
		return NickChanged{}, false
	}
	nick, err := checkNick(nx.Text)
	if err != nil {

		c.log.Debug("nick dropped", "event", "nick_dropped", "reason", "bad_nick", "from", e.From)
		return NickChanged{}, false
	}
	c.log.Debug("nick changed", "event", "nick_changed", "from", e.From, "source", "pep", "nick_len", len(nick))
	return NickChanged{JID: e.From, Nick: nick, Source: "pep"}, true
}

func (c *Client) nickHandler(e pepEvent) {
	var evs []NickChanged
	if ev, ok := c.nickFromItems(e); ok {
		evs = append(evs, ev)
	}
	if len(e.Retracted) > 0 {
		c.log.Debug("nick changed", "event", "nick_changed", "from", e.From, "source", "pep", "nick_len", 0, "reason", "retract")
		evs = append(evs, NickChanged{JID: e.From, Source: "pep"})
	}
	if e.Purge || e.Delete {
		c.log.Debug("nick changed", "event", "nick_changed", "from", e.From, "source", "pep", "nick_len", 0, "reason", "node_gone")
		evs = append(evs, NickChanged{JID: e.From, Source: "pep"})
	}
	c.mu.Lock()
	for _, ev := range evs {
		c.emit(ev)
	}
	c.mu.Unlock()
}
