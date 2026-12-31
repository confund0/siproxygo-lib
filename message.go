// SPDX-License-Identifier: AGPL-3.0-only

package bisat

import (
	"cmp"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/xml"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"mellium.im/xmlstream"

	"github.com/confund0/siproxygo-lib/internal/xmpp"
	"github.com/confund0/siproxygo-lib/internal/xmpp/blocklist"
	"github.com/confund0/siproxygo-lib/internal/xmpp/carbons"
	"github.com/confund0/siproxygo-lib/internal/xmpp/file"
	"github.com/confund0/siproxygo-lib/internal/xmpp/jid"
	"github.com/confund0/siproxygo-lib/internal/xmpp/stanza"
)

const nsReceipts = "urn:xmpp:receipts"

const nsSID = "urn:xmpp:sid:0"

const nsMarkers = "urn:xmpp:chat-markers:0"

const nsChatStates = "http://jabber.org/protocol/chatstates"

const nsRetract = "urn:xmpp:message-retract:1"

const nsReactions = "urn:xmpp:reactions:0"

var chatStateNames = map[string]ChatState{
	"active": ChatActive, "composing": ChatComposing, "paused": ChatPaused,
	"inactive": ChatInactive, "gone": ChatGone,
}

const seenCap = 4096

type langBody struct {
	Lang string `xml:"http://www.w3.org/XML/1998/namespace lang,attr"`
	Text string `xml:",chardata"`
}

type delayXML struct {
	Stamp string `xml:"stamp,attr"`
	From  string `xml:"from,attr"`
}

type msgXML struct {
	ID       string             `xml:"id,attr"`
	To       jid.JID            `xml:"to,attr"`
	From     jid.JID            `xml:"from,attr"`
	Lang     string             `xml:"http://www.w3.org/XML/1998/namespace lang,attr"`
	Type     stanza.MessageType `xml:"type,attr"`
	Body     []langBody         `xml:"jabber:client body"`
	Subject  []langBody         `xml:"jabber:client subject"`
	Thread   *struct{}          `xml:"jabber:client thread"`
	Err      *stanza.Error      `xml:"jabber:client error"`
	OriginID struct {
		ID string `xml:"id,attr"`
	} `xml:"urn:xmpp:sid:0 origin-id"`
	StanzaIDs []struct {
		ID string `xml:"id,attr"`
		By string `xml:"by,attr"`
	} `xml:"urn:xmpp:sid:0 stanza-id"`
	Delay    *delayXML        `xml:"urn:xmpp:delay delay"`
	MUCUser  *mucUserXML      `xml:"http://jabber.org/protocol/muc#user x"`
	Direct   *directInviteXML `xml:"jabber:x:conference x"`
	Request  *struct{}        `xml:"urn:xmpp:receipts request"`
	Received *struct {
		ID string `xml:"id,attr"`
	} `xml:"urn:xmpp:receipts received"`
	Markable  *struct{} `xml:"urn:xmpp:chat-markers:0 markable"`
	Displayed *struct {
		ID string `xml:"id,attr"`
	} `xml:"urn:xmpp:chat-markers:0 displayed"`
	OOB         []oobXML         `xml:"jabber:x:oob x"`
	FileSharing []fileSharingXML `xml:"urn:xmpp:sfs:0 file-sharing"`
	Sources     *sourcesXML      `xml:"urn:xmpp:sfs:0 sources"`
	AttachTo    *struct {
		ID string `xml:"id,attr"`
	} `xml:"urn:xmpp:message-attaching:1 attach-to"`

	Fallback []fallbackXML `xml:"urn:xmpp:fallback:0 fallback"`
	Replace  *struct {
		ID string `xml:"id,attr"`
	} `xml:"urn:xmpp:message-correct:0 replace"`
	Reply *struct {
		To string `xml:"to,attr"`
		ID string `xml:"id,attr"`
	} `xml:"urn:xmpp:reply:0 reply"`
	OccupantID *struct {
		ID string `xml:"id,attr"`
	} `xml:"urn:xmpp:occupant-id:0 occupant-id"`

	Retract []retractXML `xml:"urn:xmpp:message-retract:1 retract"`

	Reactions []reactionsXML `xml:"urn:xmpp:reactions:0 reactions"`

	Nick []nickXML `xml:"http://jabber.org/protocol/nick nick"`
	encMsg
}

type retractXML struct {
	ID        string        `xml:"id,attr"`
	Reason    *string       `xml:"reason"`
	Moderated *moderatedXML `xml:"urn:xmpp:message-moderate:1 moderated"`
}

type moderatedXML struct {
	By         string `xml:"by,attr"`
	OccupantID *struct {
		ID string `xml:"id,attr"`
	} `xml:"urn:xmpp:occupant-id:0 occupant-id"`
}

type reactionsXML struct {
	ID       string   `xml:"id,attr"`
	Reaction []string `xml:"reaction"`
}

type fallbackXML struct {
	For  string         `xml:"for,attr"`
	Body []fallbackBody `xml:"urn:xmpp:fallback:0 body"`
}

type fallbackBody struct {
	Start string `xml:"start,attr"`
	End   string `xml:"end,attr"`
}

type oobXML struct {
	URL  string `xml:"url"`
	Desc string `xml:"desc"`
}

type fileSharingXML struct {
	Disposition string      `xml:"disposition,attr"`
	ID          string      `xml:"id,attr"`
	Meta        file.Meta   `xml:"urn:xmpp:file:metadata:0 file"`
	Sources     *sourcesXML `xml:"urn:xmpp:sfs:0 sources"`
}

type sourcesXML struct {
	ID      string `xml:"id,attr"`
	URLData []struct {
		Target string `xml:"target,attr"`
	} `xml:"http://jabber.org/protocol/url-data url-data"`
}

type topMsgXML struct {
	msgXML
	Event    *eventXML     `xml:"http://jabber.org/protocol/pubsub#event event"`
	Received *carbonXML    `xml:"urn:xmpp:carbons:2 received"`
	Sent     *carbonXML    `xml:"urn:xmpp:carbons:2 sent"`
	Result   *mamResultXML `xml:"urn:xmpp:mam:2 result"`
}

type carbonXML struct {
	Forwarded *forwardedXML `xml:"urn:xmpp:forward:0 forwarded"`
}

type forwardedXML struct {
	Delay   *delayXML `xml:"urn:xmpp:delay delay"`
	Message *msgXML   `xml:"jabber:client message"`
}

func originID(id string) xml.TokenReader {
	return xmlstream.Wrap(nil, xml.StartElement{
		Name: xml.Name{Space: nsSID, Local: "origin-id"},
		Attr: []xml.Attr{{Name: xml.Name{Local: "id"}, Value: id}},
	})
}

func (c *Client) sendPlain(ctx context.Context, op string, msg stanza.Message, payload xml.TokenReader) error {
	c.mu.Lock()
	sess := c.sess
	c.mu.Unlock()
	if sess == nil {
		return fmt.Errorf("bisat: %s: %w", op, ErrNotConnected)
	}
	err := sess.Send(ctx, msg.Wrap(payload))
	if err == nil {
		return nil
	}
	c.log.Debug("send failed", "event", "send_failed", "err", err)
	if errors.Is(err, xmpp.ErrOutputStreamClosed) {
		err = fmt.Errorf("%w: %w", ErrNotConnected, err)
	}
	return fmt.Errorf("bisat: %s: %w", op, err)
}

func (c *Client) wantsReceipt(toJID jid.JID) bool {
	if toJID.Bare().Equal(c.jid.Bare()) {
		return false
	}
	if toJID.Resourcepart() != "" && c.capsLacks(toJID.String(), nsReceipts) {
		return false
	}
	return true
}

func receiptRequest() xml.TokenReader {
	return xmlstream.Wrap(nil, xml.StartElement{Name: xml.Name{Space: nsReceipts, Local: "request"}})
}

func receiptPayload(id string) xml.TokenReader {
	return xmlstream.MultiReader(
		xmlstream.Wrap(nil, xml.StartElement{
			Name: xml.Name{Space: nsReceipts, Local: "received"},
			Attr: []xml.Attr{{Name: xml.Name{Local: "id"}, Value: id}},
		}),
		xmlstream.Wrap(nil, xml.StartElement{Name: xml.Name{Space: nsHints, Local: "store"}}),
	)
}

func receiptAck(to jid.JID, id string, typ stanza.MessageType) xml.TokenReader {
	msg := stanza.Message{ID: rand.Text(), To: to, Type: typ}
	return msg.Wrap(receiptPayload(id))
}

func markableElem() xml.TokenReader {
	return xmlstream.Wrap(nil, xml.StartElement{Name: xml.Name{Space: nsMarkers, Local: "markable"}})
}

func displayedElem(id string) xml.TokenReader {
	return xmlstream.MultiReader(
		xmlstream.Wrap(nil, xml.StartElement{
			Name: xml.Name{Space: nsMarkers, Local: "displayed"},
			Attr: []xml.Attr{{Name: xml.Name{Local: "id"}, Value: id}},
		}),
		xmlstream.Wrap(nil, xml.StartElement{Name: xml.Name{Space: nsHints, Local: "store"}}),
	)
}

func chatStateElem(s ChatState) xml.TokenReader {
	return xmlstream.Wrap(nil, xml.StartElement{Name: xml.Name{Space: nsChatStates, Local: string(s)}})
}

func noStoreElem() xml.TokenReader {
	return xmlstream.Wrap(nil, xml.StartElement{Name: xml.Name{Space: nsHints, Local: "no-store"}})
}

func chatStateIn(any []rawElem) (state ChatState, ok bool) {
	n := 0
	for _, a := range any {
		if a.Name.Space == nsChatStates {
			n++
			state, ok = chatStateNames[a.Name.Local]
		}
	}
	if n != 1 {
		return "", false
	}
	return state, ok
}

func chatStateEvent(state ChatState, ok, fromMAM bool, typ stanza.MessageType, gc bool) bool {
	return ok && !fromMAM && (typ == stanza.ChatMessage || typ == stanza.GroupChatMessage) && !(gc && state == ChatGone)
}

func (c *Client) chatImplicitUpdate(bare string, hasBody, hasState bool) {
	if (!hasBody && !hasState) || !c.presenceAllowed(bare) {
		return
	}
	c.mu.Lock()
	if hasState {
		c.chatImplicit[bare] = true
	} else {
		delete(c.chatImplicit, bare)
	}
	c.mu.Unlock()
}

func (c *Client) activeIfChatty(bare string) xml.TokenReader {
	c.mu.Lock()
	_, on := c.chatStates[bare]
	if on {
		c.chatStates[bare] = ChatActive
	}
	c.mu.Unlock()
	if !on {
		return nil
	}
	return chatStateElem(ChatActive)
}

func (c *Client) chatImplicitHas(bare string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.chatImplicit[bare]
}

func (c *Client) SendChatState(ctx context.Context, to string, s ChatState) error {
	const op = "send chat state"
	if err := c.offErr(op, FeatureChatStates); err != nil {
		return err
	}

	if _, ok := chatStateNames[string(s)]; !ok {
		return fmt.Errorf("bisat: %s: state %q: %w", op, s, ErrInvalidArgument)
	}
	toJID, err := jid.Parse(to)
	if err != nil {
		return fmt.Errorf("bisat: %s: address: %w: %w", op, err, ErrInvalidArgument)
	}
	bare := toJID.Bare().String()
	c.roomsMu.Lock()
	r := c.rooms[bare]
	joined := r != nil && r.state == RoomStateJoined
	c.roomsMu.Unlock()
	typ := stanza.ChatMessage
	switch {
	case toJID.Resourcepart() != "" && joined:

		return fmt.Errorf("bisat: %s: %w", op, ErrNotAllowed)
	case joined && s == ChatGone:

		return fmt.Errorf("bisat: %s: %w", op, ErrNotAllowed)
	case joined:
		typ = stanza.GroupChatMessage
	case !c.presenceAllowed(bare) || !(c.capsAny(bare, nsChatStates) || c.chatImplicitHas(bare)):

		return fmt.Errorf("bisat: %s: %w", op, ErrNotAllowed)
	}

	c.mu.Lock()
	last, had := c.chatStates[bare]
	if had && last == s {
		c.mu.Unlock()
		c.log.Debug("chat state skipped", "event", "chat_state_skipped", "reason", "repeat")
		return nil
	}
	c.chatStates[bare] = s
	c.mu.Unlock()
	msg := stanza.Message{To: toJID.Bare(), Type: typ}
	if err := c.sendPlain(ctx, op, msg, xmlstream.MultiReader(chatStateElem(s), noStoreElem())); err != nil {

		c.mu.Lock()
		if c.chatStates[bare] == s {
			if had {
				c.chatStates[bare] = last
			} else {
				delete(c.chatStates, bare)
			}
		}
		c.mu.Unlock()
		return err
	}
	c.log.Debug("chat state sent", "event", "chat_state_sent", "state", s)
	return nil
}

func (c *Client) SendDisplayed(ctx context.Context, m MessageReceived) error {
	const op = "send displayed"
	if err := c.offErr(op, FeatureReceipts); err != nil {
		return err
	}
	if m.Sent || m.ID == "" {
		return fmt.Errorf("bisat: %s: %w", op, ErrNotAllowed)
	}
	bare, _, hasRes := strings.Cut(m.From, "/")
	var typ stanza.MessageType
	id := m.ID
	switch m.Type {
	case "groupchat":
		c.roomsMu.Lock()
		r := c.rooms[bare]
		joined := r != nil && r.state == RoomStateJoined
		c.roomsMu.Unlock()
		if !joined || m.StanzaID == "" {
			return fmt.Errorf("bisat: %s: %w", op, ErrNotAllowed)
		}
		typ, id = stanza.GroupChatMessage, m.StanzaID
	default:
		if !m.Markable || (hasRes && c.roomKnown(bare)) || !c.presenceAllowed(bare) {
			return fmt.Errorf("bisat: %s: %w", op, ErrNotAllowed)
		}
		typ = stanza.ChatMessage
	}
	to, err := jid.Parse(bare)
	if err != nil {
		return fmt.Errorf("bisat: %s: address: %w: %w", op, err, ErrInvalidArgument)
	}
	if err := c.sendPlain(ctx, op, stanza.Message{To: to, Type: typ}, displayedElem(id)); err != nil {
		return err
	}
	c.log.Debug("marker sent", "event", "marker_sent", "id", id)
	return nil
}

func (c *Client) ackAllowed(sent bool, from jid.JID, typ, reqID string) bool {
	if sent || reqID == "" {
		return false
	}
	if c.off[FeatureReceipts] {
		c.log.Debug("receipt skipped", "event", "receipt_skipped", "reason", "off", "id", reqID)
		return false
	}
	switch typ {
	case "chat", "normal", "headline":
	default:
		return false
	}
	if !c.presenceAllowed(from.Bare().String()) {
		c.log.Debug("receipt skipped", "event", "receipt_skipped", "reason", "stranger", "id", reqID)
		return false
	}
	return true
}

func conversation(local jid.JID, m *topMsgXML) string {
	peer := m.From
	if w := m.Received; m.Type != stanza.ErrorMessage && (w != nil || m.Sent != nil) {
		sent := w == nil
		if sent {
			w = m.Sent
		}
		if w.Forwarded != nil && w.Forwarded.Message != nil {
			peer = w.Forwarded.Message.From
			if sent {
				peer = w.Forwarded.Message.To
			}
		}
	}
	if peer.String() == "" {
		return local.Bare().String()
	}
	return peer.Bare().String()
}

func (c *Client) receiveCarbon(local jid.JID, m *topMsgXML) {
	in, _, reason := c.carbonInner(local, m)
	if reason != "" {
		c.log.Debug("carbon dropped", "event", "carbon_dropped", "reason", reason, "id", m.ID)
		return
	}
	w := m.Received
	if w == nil {
		w = m.Sent
	}

	c.receiveChat(local, in, "carbon", c.delayTime(w.Forwarded.Delay, in.ID), "", nil)
}

func (c *Client) delayTime(d *delayXML, id string) time.Time {
	if d == nil {
		return time.Time{}
	}
	t, err := time.Parse(time.RFC3339, d.Stamp)
	if err != nil {
		c.log.Debug("delay stamp ignored", "event", "delay_bad", "id", id, "err", err)
	}
	return t
}

func (c *Client) receiveChat(local jid.JID, m *msgXML, src string, fwdDelay time.Time, archiveID string, ack func(to jid.JID, id string, typ stanza.MessageType)) {

	arch := src == "mam" || src == "history"

	fromJID := m.From
	if fromJID.String() == "" {
		fromJID = local.Bare()
	}
	to := m.To.String()
	if to == "" {
		to = local.String()
	}
	gc := m.Type == stanza.GroupChatMessage
	typ := m.Type
	if typ == "" {
		typ = stanza.NormalMessage
	}
	e := MessageReceived{ID: m.ID, From: fromJID.String(), To: to, Type: string(typ), OriginID: m.OriginID.ID,
		Sent: fromJID.Bare().Equal(local.Bare()), Delay: fwdDelay}
	peer := e.From
	if e.Sent {
		peer = e.To
	}
	e.RoomSource = c.roomSource(gc, e.From, peer)
	if e.RoomSource != RoomSourceNone && !gc {
		c.log.Debug("message from room", "event", "message_room", "id", m.ID, "source", e.RoomSource)
	}
	switch {
	case src == "mam":
		e.Source = SourceCatchUp
	case src == "history":
		e.Source = SourceHistory
	case src == "carbon":
		e.Source = SourceCarbon
	case m.Delay != nil && (m.Delay.From == local.Domain().String() || m.Delay.From == local.Bare().String()):

		e.Source = SourceHeld
		c.log.Debug("message held by server", "event", "message_held", "id", m.ID)
	}
	reqID := ""
	if m.Request != nil {
		reqID = m.ID
	}
	if t := c.delayTime(m.Delay, m.ID); !t.IsZero() {
		e.Delay = t
	}
	room := fromJID.Bare().String()
	roomSID := false
	occFeature := false
	var occJID string
	if gc {
		mam := arch
		real := ""
		if x := m.MUCUser; mam && x != nil && len(x.Items) > 0 {

			real = x.Items[0].JID
		}
		tag := ""
		if m.OccupantID != nil {
			tag = m.OccupantID.ID
		}
		sent, sid, occID, rjid, ok := c.roomMessage(local, fromJID, e.Delay, real, tag, mam)
		if !ok {
			c.log.Debug("message dropped", "event", "message_dropped", "reason", "not_joined", "id", m.ID)
			return
		}
		e.Sent, roomSID, occFeature, occJID = sent, sid, occID, rjid
		if occJID != "" {
			if b, err := bareOf(occJID); err == nil {
				e.JID = b
			}
		}

		e.History = m.Delay != nil && m.Delay.From == room
	} else if e.RoomSource == RoomSourcePrivate {

		occ := fromJID
		tag := ""
		if m.OccupantID != nil {
			tag = m.OccupantID.ID
		}
		if e.Sent {
			if tag != "" {
				c.log.Debug("occupant-id ignored", "event", "occupant_id_ignored", "reason", "sent", "id", m.ID)
			}
			occ, tag = m.To, ""
		}
		real, occID := c.roomPM(occ, tag, arch)
		e.OccupantID = occID
		if real != "" {
			if b, err := bareOf(real); err == nil {
				e.JID = b
			} else {
				c.log.Debug("room PM sender unknown", "event", "room_pm_sender", "reason", "bad_jid", "id", m.ID)
			}
		}
	}

	by := local.Bare().String()
	if gc {
		by = room
	}
	if archiveID != "" {
		e.StanzaID = archiveID
	} else if gc && roomSID || !gc && c.accountHas(nsSID) {
		for _, s := range m.StanzaIDs {
			if s.By == by {
				e.StanzaID = s.ID
			}
		}
	}
	body := msgText(m.Lang, m.Body)

	files, bodyIsFallback := sharedFiles(c.log, m)
	if bodyIsFallback {
		body = ""
	}

	if gc && len(m.Subject) > 0 && body == "" && len(files) == 0 && m.Thread == nil && encryptedXML(&m.encMsg) == "" {
		if arch {

			c.log.Debug("mam result dropped", "event", "mam_result_dropped", "reason", "subject", "id", archiveID)
			return
		}
		c.roomSubject(e, msgText(m.Lang, m.Subject))
		return
	}
	rid := cmp.Or(e.OriginID, e.ID)
	if gc && e.Sent && rid != "" && src != "history" && c.seen.has(newSeenKey("origin-id", local.Bare().String(), rid)) {

		c.log.Debug("room reflection", "event", "room_reflection", "id", m.ID, "stanza_id", e.StanzaID)
		c.mu.Lock()
		c.emit(RoomMessageStanzaID{Room: room, ID: rid, StanzaID: e.StanzaID})
		c.mu.Unlock()
		return
	}

	if gc && fromJID.Resourcepart() != "" {
		for _, r := range m.Retract {
			if r.Moderated != nil {
				c.log.Debug("message dropped", "event", "message_dropped", "reason", "moderation_spoofed", "id", m.ID)
				return
			}
		}
	}

	content := encryptedXML(&m.encMsg)
	if content == "" {
		content = body
	}
	if content == "" && len(files) > 0 {
		var parts []string
		for _, f := range files {
			parts = append(parts, f.URLs...)
			if f.Name != "" {
				parts = append(parts, f.Name)
			}
		}
		content = strings.Join(parts, "\x00")
	}

	key := e
	key.Sent = key.Sent && !gc
	if content != "" && c.duplicate(key, fromJID, by, content, src) {
		return
	}

	if len(m.Nick) > 0 {
		c.messageNick(m, fromJID, arch, gc, e)
	}

	if !gc && m.Received != nil && m.Received.ID != "" {
		if e.Sent {
			c.log.Debug("receipt in", "event", "receipt_in", "id", m.Received.ID, "reason", "own")
		} else {
			c.log.Debug("receipt in", "event", "receipt_in", "id", m.Received.ID)
			c.mu.Lock()
			c.emit(MessageDelivered{ID: m.Received.ID, From: fromJID.String()})
			c.mu.Unlock()
		}
	}

	if m.Displayed != nil && m.Displayed.ID != "" {
		c.log.Debug("marker in", "event", "marker_in", "id", m.Displayed.ID)
		c.mu.Lock()
		c.emit(MessageDisplayed{ID: m.Displayed.ID, From: fromJID.String(), To: to, Sent: e.Sent, JID: e.JID, Type: string(typ)})
		c.mu.Unlock()
	}

	if typ == stanza.ChatMessage || typ == stanza.GroupChatMessage {
		state, ok := chatStateIn(m.Any)
		if !gc && !e.Sent && !arch && typ == stanza.ChatMessage && encryptedXML(&m.encMsg) == "" {
			c.chatImplicitUpdate(fromJID.Bare().String(), body != "" || len(files) > 0, ok)
		}
		if chatStateEvent(state, ok, arch, typ, gc) {
			c.log.Debug("chat state in", "event", "chat_state_in", "state", state)
			c.mu.Lock()
			c.emit(ChatStateChanged{From: fromJID.String(), To: to, State: state, Sent: e.Sent, Type: string(typ)})
			c.mu.Unlock()
		}
	}

	if fromJID.Resourcepart() == "" && src != "mam" && m.MUCUser != nil {
		c.roomAffiliations(room, m.MUCUser)
	}

	if !e.Sent && c.roomInvite(m, e) {
		return
	}
	if gc && !arch && fromJID.Resourcepart() == "" && c.roomStatus(room, m.MUCUser, body) {
		return
	}

	if gc && occFeature && m.OccupantID != nil {
		e.OccupantID = m.OccupantID.ID
	} else if m.OccupantID != nil && e.OccupantID == "" {
		c.log.Debug("occupant-id ignored", "event", "occupant_id_ignored", "id", m.ID)
	}

	omemo2Only := omemo2Only(&m.encMsg)
	if len(m.Retract) > 0 && omemo2Only {
		c.log.Debug("outer ignored", "event", "outer_ignored", "reason", "omemo2", "element", "retract", "id", m.ID)
	} else if len(m.Retract) > 0 {
		if len(m.Retract) > 1 {

			c.log.Debug("message dropped", "event", "message_dropped", "reason", "retract_count", "id", m.ID)
			return
		}
		r := m.Retract[0]
		if r.ID == "" {
			c.log.Debug("message dropped", "event", "message_dropped", "reason", "retract_no_id", "id", m.ID)
			return
		}
		if gc && fromJID.Resourcepart() == "" {

			if content == "" && c.duplicate(key, fromJID, by, "moderate\x00"+r.ID, src) {
				return
			}
			c.moderated(e, r, occFeature)
			return
		}
		if content == "" && c.duplicate(key, fromJID, by, "retract\x00"+r.ID, src) {
			return
		}
		c.retracted(e, r, fromJID, reqID, ack)
		return
	}

	if len(m.Reactions) > 0 && omemo2Only {
		c.log.Debug("outer ignored", "event", "outer_ignored", "reason", "omemo2", "element", "reactions", "id", m.ID)
	} else if len(m.Reactions) > 1 || len(m.Reactions) == 1 && m.Reactions[0].ID == "" {
		reason := "reactions_count"
		if len(m.Reactions) == 1 {
			reason = "reactions_no_id"
		}
		c.log.Debug("reactions dropped", "event", "reactions_dropped", "reason", reason, "id", m.ID)
	} else if len(m.Reactions) == 1 {
		react := m.Reactions[0]
		reactions := dedupKeep(react.Reaction)
		if content == "" && c.duplicate(key, fromJID, by, "reactions\x00"+react.ID+"\x00"+strings.Join(reactions, "\x00"), src) {
			return
		}
		c.reacted(e, react, reactions, fromJID, reqID, ack)

		rest, _ := stripFallback(c.log, body, m.Fallback, nsReactions)
		if rest == "" && len(files) == 0 && encryptedXML(&m.encMsg) == "" {
			return
		}
		body = rest
		ack = nil
	}

	plainMarkable := m.Markable != nil && m.Displayed == nil
	if c.receiveEncrypted(e, m.Lang, m, arch, reqID, plainMarkable, ack, occJID) {
		return
	}
	if body == "" && len(files) == 0 {
		c.log.Debug("message dropped", "event", "message_dropped", "reason", "no_body", "id", m.ID, "type", m.Type)
		return
	}
	if m.Replace != nil {
		e.Replace = m.Replace.ID
	}
	if m.Reply != nil {
		e.ReplyTo, e.ReplyID = m.Reply.To, m.Reply.ID
	}
	body, e.ReplyFallback = stripFallback(c.log, body, m.Fallback, nsReply)
	e.Body = body
	e.Markable = plainMarkable
	e.Files = files
	if m.AttachTo != nil {
		e.AttachTo = m.AttachTo.ID
	}
	if ack != nil && c.ackAllowed(e.Sent, fromJID, e.Type, reqID) {
		ack(fromJID, reqID, typ)
		c.log.Debug("receipt sent", "event", "receipt_sent", "id", reqID)
	}
	c.mu.Lock()
	c.emit(e)
	c.mu.Unlock()
}

func (c *Client) messageNick(m *msgXML, fromJID jid.JID, arch, gc bool, e MessageReceived) {
	reason := ""
	switch {
	case arch:
		reason = "archive"
	case gc:
		reason = "groupchat"
	case e.Sent:
		reason = "sent"
	case e.RoomSource != RoomSourceNone:
		reason = "room"
	}
	nick := firstNick(m.Nick)
	if reason == "" && nick == "" {
		reason = "empty"
	}
	if reason != "" {
		c.log.Debug("nick skipped", "event", "nick_skipped", "reason", reason, "id", m.ID)
		return
	}
	c.mu.Lock()
	c.emit(NickChanged{JID: fromJID.Bare().String(), Nick: nick, Source: "message"})
	c.mu.Unlock()
	c.log.Debug("nick changed", "event", "nick_changed", "source", "message", "from", fromJID.Bare().String(), "nick_len", len(nick))
}

func (c *Client) retracted(e MessageReceived, r retractXML, from jid.JID, reqID string, ack func(to jid.JID, id string, typ stanza.MessageType)) {
	reason := ""
	if r.Reason != nil {
		reason = *r.Reason
	}
	mr := MessageRetracted{
		ID: e.ID, From: e.From, To: e.To, Type: e.Type,
		Target: r.ID, Reason: reason,
		OccupantID: e.OccupantID, StanzaID: e.StanzaID,
		Sent: e.Sent, Delay: e.Delay, Source: e.Source,
		Device: e.Device, Version: e.Version, Trust: e.Trust,
	}
	if ack != nil && c.ackAllowed(e.Sent, from, e.Type, reqID) {
		ack(from, reqID, stanza.MessageType(e.Type))
		c.log.Debug("receipt sent", "event", "receipt_sent", "id", reqID)
	}
	c.log.Debug("retract in", "event", "retract_in", "id", e.ID, "target", r.ID)
	c.mu.Lock()
	c.emit(mr)
	c.mu.Unlock()
}

func (c *Client) moderated(e MessageReceived, r retractXML, occFeature bool) {
	reason := ""
	if r.Reason != nil {
		reason = *r.Reason
	}
	mm := MessageModerated{
		ID: e.ID, Room: e.From, Target: r.ID, Reason: reason,
		StanzaID: e.StanzaID, Delay: e.Delay, Source: e.Source,
	}
	if r.Moderated != nil {
		mm.By = r.Moderated.By
		if occFeature && r.Moderated.OccupantID != nil {
			mm.ByOccupantID = r.Moderated.OccupantID.ID
		}
	}
	c.log.Debug("moderation in", "event", "moderation_in", "id", e.ID, "target", r.ID)
	c.mu.Lock()
	c.emit(mm)
	c.mu.Unlock()
}

func (c *Client) reacted(e MessageReceived, react reactionsXML, reactions []string, from jid.JID, reqID string, ack func(to jid.JID, id string, typ stanza.MessageType)) {
	rr := ReactionsReceived{
		ID: e.ID, From: e.From, To: e.To, Type: e.Type,
		Target: react.ID, Reactions: reactions,
		OccupantID: e.OccupantID, StanzaID: e.StanzaID,
		Sent: e.Sent, Delay: e.Delay, Source: e.Source,
		Device: e.Device, Version: e.Version, Trust: e.Trust,
	}
	if ack != nil && c.ackAllowed(e.Sent, from, e.Type, reqID) {
		ack(from, reqID, stanza.MessageType(e.Type))
		c.log.Debug("receipt sent", "event", "receipt_sent", "id", reqID)
	}
	c.log.Debug("reactions in", "event", "reactions_in", "id", e.ID, "target", react.ID)
	c.mu.Lock()
	c.emit(rr)
	c.mu.Unlock()
}

func dedupKeep(s []string) []string {
	if len(s) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(s))
	out := make([]string, 0, len(s))
	for _, v := range s {
		if _, ok := seen[v]; ok {
			continue
		}
		seen[v] = struct{}{}
		out = append(out, v)
	}
	return out
}

func msgText(lang string, els []langBody) string {
	texts := make(map[string]string, len(els))
	for _, b := range els {
		if b.Lang == lang {
			b.Lang = ""
		}
		texts[b.Lang] = b.Text
	}
	return langText(texts)
}

func (c *Client) duplicate(e MessageReceived, from jid.JID, by, content, src string) bool {
	kind, rid := "origin-id", e.OriginID
	if rid == "" {
		kind, rid = "id", e.ID
	}
	var keys []seenKey
	if e.StanzaID != "" {
		keys = append(keys, newSeenKey("stanza-id", by, e.StanzaID))
	}
	switch {
	case e.Sent && rid != "":
		keys = append(keys, newSeenKey(kind, from.Bare().String(), rid))
	case (e.StanzaID == "" || src == "mam" || src == "history") && rid != "":
		keys = append(keys, newSeenKey(kind, from.String(), rid+"\x00"+content))
	}
	kind, dup := c.seen.check(keys)
	if dup && src == "history" {

		return false
	}
	if dup {
		c.log.Warn("duplicate message dropped", "event", "message_duplicate", "id", e.ID, "key", kind, "source", src)
	}
	return dup
}

func (c *Client) sentKey(id string) {
	c.seen.check([]seenKey{newSeenKey("origin-id", c.jid.Bare().String(), id)})
}

type seenKey struct {
	kind string
	sum  [32]byte
}

func newSeenKey(kind, scope, id string) seenKey {
	return seenKey{kind, sha256.Sum256([]byte(kind + "\x00" + scope + "\x00" + id))}
}

type seenSet struct {
	mu   sync.Mutex
	set  map[[32]byte]struct{}
	ring [][32]byte
	next int
	size int
}

func newSeenSet(n int) *seenSet {
	return &seenSet{set: make(map[[32]byte]struct{}, n), size: n}
}

func (s *seenSet) has(k seenKey) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.set[k.sum]
	return ok
}

func (s *seenSet) check(keys []seenKey) (kind string, dup bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, k := range keys {
		if _, ok := s.set[k.sum]; ok {
			return k.kind, true
		}
	}
	for _, k := range keys {
		if len(s.ring) < s.size {
			s.ring = append(s.ring, k.sum)
		} else {
			delete(s.set, s.ring[s.next])
			s.ring[s.next] = k.sum
			s.next = (s.next + 1) % s.size
		}
		s.set[k.sum] = struct{}{}
	}
	return "", false
}

func (c *Client) accountHas(f string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.pepSess != nil && c.pepSess == c.sess && slices.Contains(c.pepInfo.Features, f)
}

func (c *Client) chatInit(ctx context.Context, sess *xmpp.Session) {
	c.mu.Lock()
	early := c.acctInfo
	c.mu.Unlock()
	ok, carbonsOn := true, false
	if early != nil {
		t := time.NewTimer(capsFetchTimeout)
		select {
		case <-early:
		case <-t.C:
			c.log.Debug("account info failed", "event", "chat_init_failed", "step", "account_info", "err", "timeout")
			ok = false
		case <-ctx.Done():
		}
		t.Stop()
	}

	if ok {
		if _, err := c.ownPEPInfo(ctx, "chat init", sess); err != nil {
			c.log.Debug("account info failed", "event", "chat_init_failed", "step", "account_info", "err", err)
			ok = false
		}
	}
	if ok {
		ok = c.pushInit(ctx, sess)
	}
	inf, err := c.discoInfo(ctx, "chat init", sess.LocalAddr().Domain().String(), "")
	sinfo, _ := sess.SASL2Info()
	switch {
	case err != nil:
		c.log.Debug("server info failed", "event", "chat_init_failed", "step", "server_info", "err", err)
		ok = false
	case sinfo.Carbons:

		carbonsOn = true
		c.log.Debug("carbons enabled", "event", "carbons_enabled", "inline", true)
	case !slices.Contains(inf.Features, carbons.NS):
		c.log.Debug("carbons not offered", "event", "carbons_unsupported")
	default:
		if err := carbons.Enable(ctx, sess); err != nil {
			c.log.Debug("carbons enable failed", "event", "chat_init_failed", "step", "carbons", "err", err)
			ok = false
		} else {
			carbonsOn = true
			c.log.Debug("carbons enabled", "event", "carbons_enabled")
		}
	}
	if err == nil {
		c.saveOutageAddrs(inf)
		if slices.Contains(inf.Features, blocklist.NS) {
			if err := c.blocklistGet(sess); err != nil {
				c.log.Debug("blocklist get failed", "event", "chat_init_failed", "step", "blocklist", "err", err)
				ok = false
			}
		} else {
			c.log.Debug("blocklist not supported", "event", "blocking_unsupported")
		}
	}
	c.mamCatchup(ctx, sess, carbonsOn)
	c.mu.Lock()
	c.chatInitOK = ok && c.sess == sess
	c.mu.Unlock()
}
