// SPDX-License-Identifier: AGPL-3.0-only

package bisat

import (
	"context"
	"encoding/xml"
	"fmt"
	"net/url"
	"strings"
	"time"

	"mellium.im/xmlstream"

	"github.com/confund0/siproxygo-lib/internal/xmpp/commands"
	"github.com/confund0/siproxygo-lib/internal/xmpp/jid"
	"github.com/confund0/siproxygo-lib/internal/xmpp/stanza"
)

const nsInviteCreate = "urn:xmpp:invite#invite"

const maxInviteURILen = 2048

type Invite struct {
	URI        string
	LandingURL string
	Expires    time.Time
}

type commandReply struct {
	Status    string         `xml:"status,attr"`
	SessionID string         `xml:"sessionid,attr"`
	X         *registerXForm `xml:"jabber:x:data x"`
	Notes     []commandNote  `xml:"note"`
}

func (c *Client) CreateInvite(ctx context.Context) (Invite, error) {
	const op = "create invite"
	c.mu.Lock()
	sess := c.sess
	c.mu.Unlock()
	if sess == nil {
		return Invite{}, fmt.Errorf("bisat: %s: %w", op, ErrNotConnected)
	}
	domain := sess.LocalAddr().Domain().String()
	items, err := c.DiscoItems(ctx, domain, commands.NS)
	if err != nil {
		return Invite{}, wrapIQErr(op, err)
	}
	var cmdJID string
	for _, it := range items {
		if it.Node == nsInviteCreate {
			cmdJID = it.JID
			break
		}
	}
	if cmdJID == "" {
		c.log.Debug("invite unsupported", "event", "invite_unsupported")
		return Invite{}, fmt.Errorf("bisat: %s: %w", op, ErrNotSupported)
	}
	j, err := jid.Parse(cmdJID)
	if err != nil {
		c.log.Debug("invite bad command jid", "event", "invite_bad_reply", "reason", "bad_jid")
		return Invite{}, fmt.Errorf("bisat: %s: %w", op, ErrBadReply)
	}

	payload := xmlstream.Wrap(nil, xml.StartElement{Name: xml.Name{Space: commands.NS, Local: "command"},
		Attr: []xml.Attr{
			{Name: xml.Name{Local: "node"}, Value: nsInviteCreate},
			{Name: xml.Name{Local: "action"}, Value: "execute"},
		}})
	var reply commandReply
	if err := sess.UnmarshalIQElement(ctx, payload, stanza.IQ{Type: stanza.SetIQ, To: j}, &reply); err != nil {
		return Invite{}, wrapIQErr(op, err)
	}
	if reply.Status != "completed" || reply.X == nil {
		c.log.Debug("invite bad reply", "event", "invite_bad_reply", "reason", "not_completed", "status", knownCommandStatus(reply.Status))
		return Invite{}, fmt.Errorf("bisat: %s: %w", op, ErrBadReply)
	}

	uri, ok := inviteFormValue(reply.X, "uri")
	if !ok || uri == "" || len(uri) > maxInviteURILen {
		c.log.Debug("invite bad reply", "event", "invite_bad_reply", "reason", "no_uri")
		return Invite{}, fmt.Errorf("bisat: %s: %w", op, ErrBadReply)
	}

	if !strings.HasPrefix(strings.ToLower(uri), "xmpp:") {
		c.log.Debug("invite bad reply", "event", "invite_bad_reply", "reason", "not_xmpp_uri")
		return Invite{}, fmt.Errorf("bisat: %s: %w", op, ErrBadReply)
	}
	addr, err := parseAddress(uri, c.log)
	local := sess.LocalAddr().Bare()
	bare := local.String()
	if err != nil || addr.Action != ActionRoster || addr.JID != bare ||
		!validToken(addr.Preauth) || !tokenUnreserved(addr.Preauth) {
		c.log.Debug("invite bad reply", "event", "invite_bad_reply", "reason", "bad_uri")
		return Invite{}, fmt.Errorf("bisat: %s: %w", op, ErrBadReply)
	}

	built := "xmpp:" + escapeLocalpart(local.Localpart()) + "@" + local.Domainpart() + "?roster;preauth=" + addr.Preauth
	if addr.IBR {
		built += ";ibr=y"
	}
	inv := Invite{URI: built}
	if lv, ok := inviteFormValue(reply.X, "landing-url"); ok && lv != "" {
		if u, err := url.Parse(lv); err == nil && u.Scheme == "https" && u.Host != "" {
			inv.LandingURL = lv
		} else {
			c.log.Debug("invite landing url dropped", "event", "invite_landing_dropped")
		}
	}
	if ev, ok := inviteFormValue(reply.X, "expire"); ok && ev != "" {
		if t, err := time.Parse(time.RFC3339, ev); err == nil {
			inv.Expires = t.UTC()
		} else {
			c.log.Debug("invite expire ignored", "event", "invite_expire_bad")
		}
	}
	c.log.Debug("invite created", "event", "invite_created", "ibr", addr.IBR, "landing", inv.LandingURL != "", "expires", !inv.Expires.IsZero())
	return inv, nil
}

func isUnreservedByte(c byte) bool {
	return c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' ||
		c == '-' || c == '.' || c == '_' || c == '~'
}

func tokenUnreserved(s string) bool {
	for i := 0; i < len(s); i++ {
		if !isUnreservedByte(s[i]) {
			return false
		}
	}
	return s != ""
}

func escapeLocalpart(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if isUnreservedByte(c) {
			b.WriteByte(c)
		} else {
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}

func knownCommandStatus(s string) string {
	switch s {
	case "executing", "completed", "canceled":
		return s
	default:
		return "unknown"
	}
}

func inviteFormValue(x *registerXForm, name string) (string, bool) {
	for _, f := range x.Fields {
		if f.Var == name {
			if len(f.Values) > 0 {
				return f.Values[0], true
			}
			return "", true
		}
	}
	return "", false
}
