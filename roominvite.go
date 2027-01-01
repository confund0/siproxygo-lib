// SPDX-License-Identifier: AGPL-3.0-only

package bisat

import (
	"context"
	"encoding/xml"
	"fmt"
	"strconv"
	"time"

	"mellium.im/xmlstream"

	"github.com/confund0/siproxygo-lib/internal/xmpp/jid"
	"github.com/confund0/siproxygo-lib/internal/xmpp/muc"
	"github.com/confund0/siproxygo-lib/internal/xmpp/stanza"
)

const inviteMax = 50

type RoomInvite struct {
	Room, From, Reason, Password, Thread string
	Continue, Direct, Unchecked          bool
}

type RoomDeclined struct{ Room, From, Reason string }

type inviteCheck struct {
	inv  RoomInvite
	done bool
	at   time.Time
}

type directInviteXML struct {
	JID      string `xml:"jid,attr"`
	Password string `xml:"password,attr"`
	Reason   string `xml:"reason,attr"`
	Thread   string `xml:"thread,attr"`
	Continue string `xml:"continue,attr"`
}

func (c *Client) roomInvite(m *msgXML, e MessageReceived) bool {
	var inv RoomInvite

	x := m.MUCUser
	mediated := x != nil && e.Type == string(stanza.NormalMessage) && m.From.Resourcepart() == ""
	switch {
	case m.Type == stanza.GroupChatMessage:
		return false
	case mediated && x.Invite != nil && x.Invite.From != "":
		if _, err := roomJID(e.From); err != nil {

			c.log.Debug("room invite dropped", "event", "invite_dropped", "reason", "bad_jid", "id", m.ID)
			return true
		}
		inv = RoomInvite{Room: e.From, From: x.Invite.From, Reason: x.Invite.Reason, Password: x.Password}
		if x.Invite.Continue != nil {
			inv.Continue, inv.Thread = true, x.Invite.Continue.Thread
		}
	case mediated && x.Decline != nil && x.Decline.From != "":
		c.mu.Lock()
		defer c.mu.Unlock()
		c.roomsMu.Lock()
		joined := c.rooms[e.From] != nil
		c.roomsMu.Unlock()
		if !joined {

			c.log.Debug("room decline dropped", "event", "decline_dropped", "reason", "not_joined", "room", e.From)
			return true
		}
		c.log.Debug("room invite declined", "event", "room_declined", "room", e.From)
		c.emit(RoomDeclined{Room: e.From, From: x.Decline.From, Reason: x.Decline.Reason})
		return true
	case m.Direct != nil:
		rj, err := roomJID(m.Direct.JID)
		reason := ""
		switch {
		case err != nil:
			reason = "bad_jid"
		case c.roomKnown(roomOf(e.From)):

			reason = "from_room"
		}
		if reason != "" {
			c.log.Debug("room invite dropped", "event", "invite_dropped", "reason", reason, "id", m.ID)
			return true
		}

		cont, _ := strconv.ParseBool(m.Direct.Continue)
		inv = RoomInvite{Room: rj.String(), From: e.From, Reason: m.Direct.Reason, Password: m.Direct.Password,
			Thread: m.Direct.Thread, Continue: cont, Direct: true}
	default:
		return false
	}

	inv.Unchecked = !c.presenceAllowed(roomOf(e.From))
	c.mu.Lock()
	defer c.mu.Unlock()
	c.roomsMu.Lock()
	defer c.roomsMu.Unlock()
	reason := ""
	switch r := c.rooms[inv.Room]; {
	case c.sess == nil:

		reason = "no_session"
	case r != nil && r.state != RoomStateLeaving:

		reason = "joined"
		if r.state == RoomStateJoined {
			c.pingRoomLocked(r)
		}
	case c.invited[inv.Room] != nil:

		reason = "repeat"
	}
	if (reason == "" || reason == "no_session") && !c.inviteRoomLocked() {
		reason = "full"
	}
	if inv.Unchecked && (reason == "" || reason == "no_session") {

		p := &inviteCheck{inv: inv, done: true, at: time.Now()}
		c.invited[inv.Room] = p
		c.log.Debug("room invite", "event", "room_invite", "room", inv.Room, "direct", inv.Direct, "unchecked", true)
		c.emit(inv)
		return true
	}
	switch reason {
	case "no_session":
		p := &inviteCheck{inv: inv, at: time.Now()}
		c.invited[inv.Room] = p
		c.log.Debug("room invite check deferred", "event", "invite_check_deferred", "room", inv.Room)
		return true
	case "":
		p := &inviteCheck{inv: inv, at: time.Now()}
		c.invited[inv.Room] = p
		c.log.Debug("room invite check", "event", "invite_check", "room", inv.Room, "direct", inv.Direct)
		c.goSess("invite check", func(ctx context.Context) { c.checkInvite(ctx, p) })
		return true
	default:
		c.log.Debug("room invite dropped", "event", "invite_dropped", "reason", reason, "room", inv.Room, "id", m.ID)
		return true
	}
}

func (c *Client) inviteRoomLocked() bool {
	if len(c.invited) < inviteMax {
		return true
	}
	var oldestRoom string
	var oldest time.Time
	for room, p := range c.invited {
		if p.done && (oldestRoom == "" || p.at.Before(oldest)) {
			oldestRoom, oldest = room, p.at
		}
	}
	if oldestRoom == "" {
		return false
	}
	delete(c.invited, oldestRoom)
	c.log.Debug("room invite evicted", "event", "invite_evicted", "room", oldestRoom)
	return true
}

func (c *Client) checkInvite(ctx context.Context, p *inviteCheck) {
	c.mu.Lock()
	d := c.roomJoinTimeout
	c.mu.Unlock()
	parent := ctx
	ctx, cancel := context.WithTimeout(parent, d)
	defer cancel()
	room := p.inv.Room
	inf, err := c.discoInfo(ctx, "invite check", room, "")
	c.mu.Lock()
	defer c.mu.Unlock()
	c.roomsMu.Lock()
	defer c.roomsMu.Unlock()
	reason := ""
	switch {
	case c.invited[room] != p || p.done:

		reason = "stale"
	case err != nil && parent.Err() != nil:

		c.log.Debug("room invite check deferred", "event", "invite_check_deferred", "room", room)
		return
	case err != nil:
		reason = "disco_failed"
	case !isRoom(inf):
		reason = "not_room"
	}
	if reason != "" {
		if reason != "stale" {

			delete(c.invited, room)
		}
		c.log.Debug("room invite dropped", "event", "invite_dropped", "reason", reason, "room", room, "err", err)
		return
	}
	p.done = true
	c.log.Debug("room invite", "event", "room_invite", "room", room, "direct", p.inv.Direct)
	c.emit(p.inv)
}

func (c *Client) InviteToRoom(ctx context.Context, room, to, reason string) error {
	const op = "invite to room"
	rj, err := roomJID(room)
	if err != nil {
		return fmt.Errorf("bisat: %s: room: %w: %w", op, err, ErrInvalidArgument)
	}
	tj, err := jid.Parse(to)
	if err != nil {
		return fmt.Errorf("bisat: %s: address: %w: %w", op, err, ErrInvalidArgument)
	}
	c.roomsMu.Lock()
	r := c.rooms[rj.String()]
	joined := r != nil && r.state == RoomStateJoined
	c.roomsMu.Unlock()
	if !joined {
		return fmt.Errorf("bisat: %s: %w", op, ErrNotJoined)
	}
	payload := muc.Invitation{JID: tj.Bare(), Reason: reason}.MarshalMediated()
	return c.sendPlain(ctx, op, stanza.Message{To: rj, Type: stanza.NormalMessage}, payload)
}

func (c *Client) DirectInvite(ctx context.Context, room, to, password, reason string) error {
	const op = "direct invite"
	rj, err := roomJID(room)
	if err != nil {
		return fmt.Errorf("bisat: %s: room: %w: %w", op, err, ErrInvalidArgument)
	}
	tj, err := jid.Parse(to)
	if err != nil {
		return fmt.Errorf("bisat: %s: address: %w: %w", op, err, ErrInvalidArgument)
	}
	payload := muc.Invitation{XMLName: xml.Name{Space: muc.NSConf, Local: "x"}, JID: rj,
		Password: password, Reason: reason}.MarshalDirect()
	if tj.Resourcepart() != "" {
		noCopy := xmlstream.Wrap(nil, xml.StartElement{Name: xml.Name{Space: nsHints, Local: "no-copy"}})
		payload = xmlstream.MultiReader(payload, noStoreElem(), noCopy)
	}
	c.log.Debug("direct invite", "event", "direct_invite", "room", rj.String(), "full_jid", tj.Resourcepart() != "")
	return c.sendPlain(ctx, op, stanza.Message{To: tj, Type: stanza.NormalMessage}, payload)
}

func (c *Client) DeclineInvite(ctx context.Context, room, inviter, reason string) error {
	const op = "decline invite"
	rj, err := roomJID(room)
	if err != nil {
		return fmt.Errorf("bisat: %s: room: %w: %w", op, err, ErrInvalidArgument)
	}
	ij, err := jid.Parse(inviter)
	if err != nil {
		return fmt.Errorf("bisat: %s: address: %w: %w", op, err, ErrInvalidArgument)
	}
	c.roomsMu.Lock()
	delete(c.invited, rj.String())
	c.roomsMu.Unlock()
	var r xml.TokenReader
	if reason != "" {
		r = xmlstream.Wrap(xmlstream.Token(xml.CharData(reason)), xml.StartElement{Name: xml.Name{Local: "reason"}})
	}
	payload := xmlstream.Wrap(
		xmlstream.Wrap(r, xml.StartElement{Name: xml.Name{Local: "decline"},
			Attr: []xml.Attr{{Name: xml.Name{Local: "to"}, Value: ij.String()}}}),
		xml.StartElement{Name: xml.Name{Space: muc.NSUser, Local: "x"}})
	return c.sendPlain(ctx, op, stanza.Message{To: rj, Type: stanza.NormalMessage}, payload)
}

func (c *Client) DismissInvite(room string) error {
	const op = "dismiss invite"
	rj, err := roomJID(room)
	if err != nil {
		return fmt.Errorf("bisat: %s: room: %w: %w", op, err, ErrInvalidArgument)
	}
	key := rj.String()
	c.roomsMu.Lock()
	_, pending := c.invited[key]
	delete(c.invited, key)
	c.roomsMu.Unlock()
	c.log.Debug("room invite dismissed", "event", "invite_dismissed", "room", key, "pending", pending)
	return nil
}
