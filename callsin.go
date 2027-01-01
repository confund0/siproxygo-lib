// SPDX-License-Identifier: AGPL-3.0-only

package bisat

import (
	"context"
	"crypto/rand"
	"encoding/xml"
	"slices"
	"strings"
	"time"

	"mellium.im/xmlstream"

	"github.com/confund0/siproxygo-lib/internal/jingle"
	"github.com/confund0/siproxygo-lib/internal/xmpp"
	"github.com/confund0/siproxygo-lib/internal/xmpp/jid"
	"github.com/confund0/siproxygo-lib/internal/xmpp/ping"
	"github.com/confund0/siproxygo-lib/internal/xmpp/stanza"
)

type callEvent struct {
	cl *call
	e  Event
}

func hasJMI(m *topMsgXML) bool {
	in := &m.msgXML
	for _, w := range []*carbonXML{m.Received, m.Sent} {
		if w != nil && w.Forwarded != nil && w.Forwarded.Message != nil {
			in = w.Forwarded.Message
		}
	}
	_, ok := jmiOf(in)
	return ok
}

func jmiOf(m *msgXML) (rawElem, bool) {
	i := slices.IndexFunc(m.Any, func(r rawElem) bool { return r.Name.Space == jingle.NSJMI })
	if i < 0 {
		return rawElem{}, false
	}
	return m.Any[i], true
}

func (c *Client) decodeJMI(m *msgXML) (jingle.JMI, bool) {
	raw, _ := jmiOf(m)
	var el jingle.JMI
	if err := xml.Unmarshal([]byte(raw.XML), &el); err != nil || el.ID == "" {
		c.log.Debug("call message ignored", "event", "jmi_ignored", "reason", "bad", "err", err)
		return el, false
	}
	if len(el.ID) > maxSIDLen {
		c.log.Debug("call message ignored", "event", "jmi_ignored", "reason", "sid_long", "len", len(el.ID))
		return el, false
	}
	return el, true
}

func jmiEndReason(el jingle.JMI, def CallReason) (CallReason, string) {
	if el.Reason == nil {
		return def, ""
	}
	return CallReason(el.Reason.Condition), el.Reason.Text
}

type heldPropose struct {
	local jid.JID
	from  jid.JID
	el    jingle.JMI
	m     *topMsgXML
	gen   int
}

func (c *Client) handleJMI(local jid.JID, m *topMsgXML) {
	if m.Received != nil || m.Sent != nil {
		in, sent, reason := c.carbonInner(local, m)
		if reason != "" {
			c.log.Debug("carbon dropped", "event", "carbon_dropped", "reason", reason, "id", m.ID)
			return
		}
		c.handleJMICarbon(in, sent)
		return
	}
	el, ok := c.decodeJMI(&m.msgXML)
	if !ok {
		return
	}
	name, from := el.XMLName.Local, m.From

	ownRTP := name == "propose" && c.capsAny(local.Bare().String(), jingle.NSRTP)
	c.mu.Lock()
	defer c.mu.Unlock()
	if from.Equal(jid.JID{}) || from.Bare().Equal(local.Bare()) {
		if from.Resourcepart() != "" && !from.Equal(local) && slices.Contains([]string{"accept", "proceed", "reject", "finish"}, name) {

			c.jmiOwn(el, nil)
			return
		}
		c.log.Debug("call message ignored", "event", "jmi_ignored", "element", name, "reason", "own_account")
		return
	}
	if c.roomKnown(from.Bare().String()) {

		c.log.Debug("call message ignored", "event", "jmi_ignored", "element", name, "sid", el.ID, "reason", "room")
		return
	}
	if name == "propose" && c.off[FeatureCalls] {
		c.log.Debug("call message ignored", "event", "jmi_ignored", "reason", "calls_off", "sid", el.ID)
		return
	}
	if name == "propose" {
		if m.Delay != nil {

			c.holdPropose(local, from, el, m, ownRTP)
			return
		}
		c.jmiPropose(local, from, el, m, ownRTP)
		return
	}
	if i, ok := c.heldFind(el.ID); ok {
		switch name {
		case "retract":
			c.heldRetract(i, from, el)
			return
		case "finish":
			c.heldFinish(i, from, el)
			return
		}
	}
	cl := c.calls[el.ID]
	if cl == nil && name == "proceed" && (m.To.Equal(jid.JID{}) || m.To.Equal(local)) {

		c.log.Debug("call message unknown, error sent", "event", "jmi_unknown_proceed", "sid", el.ID)
		c.queueCall(callSend{sid: el.ID, to: from, id: m.ID, err: &stanza.Error{Type: stanza.Cancel, Condition: stanza.ItemNotFound}})
		return
	}
	if cl == nil || !cl.peer.Bare().Equal(from.Bare()) {
		c.log.Debug("call message ignored", "event", "jmi_ignored", "element", name, "sid", el.ID, "reason", "unknown_session")
		return
	}
	reason := func(def CallReason) (CallReason, string) { return jmiEndReason(el, def) }
	switch {
	case name == "ringing" && cl.outgoing && cl.state == callProposed && !cl.rang:
		cl.rang = true
		c.callEmit(cl, CallRinging{SID: cl.sid, From: from.String()})
	case name == "proceed" && cl.outgoing && cl.state == callProposed:
		cl.peer, cl.state = from, callProceeded
		c.log.Debug("call proceeded", "event", "call_proceeded", "sid", cl.sid)
		c.callEmit(cl, CallAccepted{SID: cl.sid, From: from.String()})
	case name == "retract" && !cl.outgoing && cl.state <= callProceeded:
		if !from.Equal(cl.peer) {

			c.log.Debug("call message ignored", "event", "jmi_ignored", "element", name, "sid", cl.sid, "reason", "other_resource")
			return
		}
		r, text := reason(ReasonCancel)
		c.callEmit(cl, c.dropCall(cl, CallEndedByPeer, r, text))
	case name == "reject" && cl.outgoing && cl.state <= callProceeded:
		r, text := reason(ReasonBusy)
		c.callEmit(cl, c.dropCall(cl, CallEndedByPeer, r, text))
	case name == "finish":
		r, text := reason("")
		c.callEmit(cl, c.dropCall(cl, CallEndedByPeer, r, text))
	default:

		c.log.Debug("call message ignored", "event", "jmi_ignored", "element", name, "sid", cl.sid, "reason", "state")
	}
}

func (c *Client) carbonInner(local jid.JID, m *topMsgXML) (in *msgXML, sent bool, reason string) {
	w, sent := m.Received, false
	if w == nil {
		w, sent = m.Sent, true
	}
	if w.Forwarded != nil {
		in = w.Forwarded.Message
	}
	switch {
	case m.From.String() != "" && !m.From.Equal(local.Bare()):

		reason = "from"
	case in == nil:
		reason = "empty"
	case in.Type == stanza.ErrorMessage:
		reason = "error"
	case sent && in.From.String() != "" && !in.From.Bare().Equal(local.Bare()):
		reason = "sent_from"
	case in.MUCUser != nil && !(sent && c.isPM(in.To)):
		reason = "muc"
	}
	return in, sent, reason
}

func (c *Client) handleJMICarbon(in *msgXML, sent bool) {
	el, ok := c.decodeJMI(in)
	if !ok {
		return
	}
	if name := el.XMLName.Local; name == "propose" || name == "ringing" {

		c.log.Debug("own call message ignored", "event", "jmi_own_ignored", "element", name, "sid", el.ID)
		return
	}
	var from *jid.JID
	if !sent {

		from = &in.From
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.jmiOwn(el, from)
}

func jmiOwnReason(name string, el jingle.JMI) (reason CallReason, text string, ok bool) {
	switch name {
	case "proceed", "accept":
		return ReasonSuccess, "", true
	case "reject":
		reason, text = jmiEndReason(el, ReasonBusy)
	case "retract":
		reason, text = jmiEndReason(el, ReasonCancel)
	case "finish":
		reason, text = jmiEndReason(el, "")
	default:
		return "", "", false
	}
	return reason, text, true
}

func (c *Client) jmiOwn(el jingle.JMI, from *jid.JID) {
	name := el.XMLName.Local
	reason, text, ok := jmiOwnReason(name, el)
	if !ok {
		c.log.Debug("own call message ignored", "event", "jmi_own_ignored", "element", name, "sid", el.ID)
		return
	}
	if i, held := c.heldFind(el.ID); held {
		h := c.callHeld[i]
		if from != nil && !from.Bare().Equal(h.from.Bare()) {
			c.log.Debug("own call message ignored", "event", "jmi_own_ignored", "element", name, "sid", el.ID)
			return
		}
		c.log.Debug("call taken elsewhere", "event", "call_elsewhere", "sid", el.ID, "element", name)
		c.callMiss(i, reason, text, true)
		return
	}
	cl := c.calls[el.ID]
	if cl == nil || cl.outgoing || !cl.jmi || cl.state != callProposed || from != nil && !from.Bare().Equal(cl.peer.Bare()) {
		c.log.Debug("own call message ignored", "event", "jmi_own_ignored", "element", name, "sid", el.ID)
		return
	}
	c.log.Debug("call taken elsewhere", "event", "call_elsewhere", "sid", cl.sid, "element", name)
	e := c.dropCall(cl, CallEndedByLocal, reason, text)
	e.Elsewhere = true
	c.callEmit(cl, e)
}

func isJMIError(m *topMsgXML) bool {
	return m.Type == stanza.ErrorMessage && (strings.HasPrefix(m.ID, "jm-propose-") || strings.HasPrefix(m.ID, "jm-proceed-"))
}

func (c *Client) handleJMIError(m *topMsgXML) {
	sid, propose := strings.CutPrefix(m.ID, "jm-propose-")
	if !propose {
		sid = strings.TrimPrefix(m.ID, "jm-proceed-")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	cl := c.calls[sid]
	switch {
	case cl == nil || !m.From.Bare().Equal(cl.peer.Bare()):
		c.log.Debug("call message error ignored", "event", "jmi_error_ignored", "id", m.ID, "reason", "unknown_session")
	case propose && cl.outgoing && cl.state == callProposed && !cl.rang,
		!propose && !cl.outgoing && cl.state == callProceeded:
		se := stanza.Error{Condition: stanza.UndefinedCondition}
		if m.Err != nil {
			se = *m.Err
		}
		reason, text := errReason(se)
		c.log.Debug("call message error", "event", "jmi_error", "sid", sid, "condition", se.Condition)
		c.callEmit(cl, c.dropCall(cl, CallEndedByLocal, reason, text))
	default:
		c.log.Debug("call message error ignored", "event", "jmi_error_ignored", "id", m.ID, "reason", "state")
	}
}

func (c *Client) callWith(bare jid.JID, f func(*call) bool) *call {
	for _, cl := range c.calls {
		if cl.peer.Bare().Equal(bare) && f(cl) {
			return cl
		}
	}
	return nil
}

func ringing(cl *call) bool {
	return !cl.outgoing && (cl.state == callProposed || !cl.jmi && cl.state == callInitiated)
}

func (c *Client) callCapped(bare jid.JID) string {
	total, n := 0, 0
	for _, cl := range c.calls {
		if ringing(cl) {
			total++
			if cl.peer.Bare().Equal(bare) {
				n++
			}
		}
	}
	for _, h := range c.callHeld {
		total++
		if h.from.Bare().Equal(bare) {
			n++
		}
	}
	switch {
	case total >= maxRinging:
		return "total"
	case n >= maxRingingPerJID:
		return "jid"
	default:
		return ""
	}
}

func (c *Client) proposeCapped(bare jid.JID) string {
	if c.callWith(bare, func(cl *call) bool { return cl.outgoing && cl.state == callProposed || cl.state >= callProceeded }) != nil {
		return ""
	}
	return c.callCapped(bare)
}

func (c *Client) proposeRated(from jid.JID, sid string) bool {
	now := time.Now()
	for k, w := range c.callRate {
		if now.Sub(w.start) >= proposeWindow {
			delete(c.callRate, k)
		}
	}
	if c.callRate == nil {
		c.callRate = map[string]callRateWin{}
	}
	bare := from.Bare().String()
	w := c.callRate[bare]
	if w.start.IsZero() {
		w.start = now
	}
	w.n++
	c.callRate[bare] = w
	if w.n <= proposeRate {
		return true
	}
	if w.n == proposeRate+1 {
		c.log.Debug("call propose dropped", "event", "call_rate", "from", bare, "sid", sid)
	}
	return false
}

func (c *Client) proposeBusy(from jid.JID, sid string, media []string, limit string, ownRTP bool) {
	c.log.Debug("call propose rejected", "event", "call_capped", "sid", sid, "cap", limit)
	if !ownRTP {
		rej := jmiReason("reject", sid, ReasonBusy)
		c.queueCall(callSend{sid: sid, to: from, m: rej, id: rand.Text()})
	}
	c.emit(CallMissed{SID: sid, From: from.String(), Media: media, Reason: ReasonBusy})
}

func proposeMedia(el jingle.JMI) []string {
	var media []string
	for _, d := range el.Descriptions {
		if d.XMLName.Space != jingle.NSRTP || d.Media != "audio" && d.Media != "video" || slices.Contains(media, d.Media) {
			return nil
		}
		media = append(media, d.Media)
	}
	return media
}

func (c *Client) jmiPropose(local, from jid.JID, el jingle.JMI, m *topMsgXML, ownRTP bool) {
	media := proposeMedia(el)

	tie := c.callWith(from.Bare(), func(cl *call) bool { return cl.outgoing && cl.state == callProposed })
	switch {
	case len(media) == 0:
		c.log.Debug("call message ignored", "event", "jmi_ignored", "element", "propose", "sid", el.ID, "reason", "media")
		return
	case c.calls[el.ID] != nil && c.calls[el.ID] != tie:
		c.log.Debug("call message ignored", "event", "jmi_ignored", "element", "propose", "sid", el.ID, "reason", "known_session")
		return
	case !c.callsEnded[el.ID].IsZero():

		c.log.Debug("call message ignored", "event", "jmi_ignored", "element", "propose", "sid", el.ID, "reason", "ended_session")
		return
	}

	if m.Delay == nil && !c.proposeRated(from, el.ID) {
		return
	}
	if limit := c.proposeCapped(from.Bare()); limit != "" {
		c.proposeBusy(from, el.ID, media, limit, ownRTP)
		return
	}
	replaces := ""
	if tie != nil {

		if el.ID > tie.sid || el.ID == tie.sid && from.String() > local.String() {
			c.log.Debug("call tie-break won", "event", "call_tie_break", "sid", el.ID, "ours", tie.sid, "won", true)
			rej := jmiReason("reject", el.ID, ReasonExpired)
			rej.TieBreak = &struct{}{}
			c.queueCall(callSend{sid: el.ID, to: from, m: rej, id: rand.Text()})
			return
		}
		c.log.Debug("call tie-break lost", "event", "call_tie_break", "sid", el.ID, "ours", tie.sid, "won", false)
		ret := jmiReason("retract", tie.sid, ReasonExpired)
		ret.TieBreak = &struct{}{}
		c.queueCall(callSend{sid: tie.sid, to: tie.peer, m: ret, id: rand.Text()})
		c.callEmit(tie, c.dropCall(tie, CallEndedByLocal, ReasonExpired, ""))
		replaces = tie.sid
	} else if old := c.callWith(from.Bare(), func(cl *call) bool { return cl.state >= callProceeded }); old != nil {

		c.log.Debug("call migrated", "event", "call_migrated", "sid", el.ID, "old", old.sid)
		if old.offer != nil {
			j := &jingle.Jingle{Action: jingle.ActionSessionTerminate, SID: old.sid, Reason: &jingle.Reason{Condition: string(ReasonExpired)}}
			c.queueCall(callSend{sid: old.sid, to: old.peer, j: j})
		}
		fin := jmiReason("finish", old.sid, ReasonExpired)
		fin.Migrated = &jingle.JMIMigrated{To: el.ID}
		c.queueCall(callSend{sid: old.sid, to: old.peer, m: fin, id: rand.Text()})
		c.callEmit(old, c.dropCall(old, CallEndedByLocal, ReasonExpired, ""))
		replaces = old.sid
	}
	cl := &call{sid: el.ID, peer: from, jmi: true, state: callProposed, media: media}
	c.addCall(cl)
	c.log.Debug("call proposed to us", "event", "call_incoming", "sid", cl.sid, "media", len(media), "replaces", replaces)
	c.callEmit(cl, CallIncoming{SID: cl.sid, From: from.String(), Media: slices.Clone(media), Delay: c.delayTime(m.Delay, m.ID), Replaces: replaces})
}

func (c *Client) heldFind(sid string) (int, bool) {
	i := slices.IndexFunc(c.callHeld, func(h heldPropose) bool { return h.el.ID == sid })
	return i, i >= 0
}

func (c *Client) holdPropose(local, from jid.JID, el jingle.JMI, m *topMsgXML, ownRTP bool) {
	media := proposeMedia(el)
	switch {
	case len(media) == 0:
		c.log.Debug("call message ignored", "event", "jmi_ignored", "element", "propose", "sid", el.ID, "reason", "media")
		return
	case c.calls[el.ID] != nil:
		c.log.Debug("call message ignored", "event", "jmi_ignored", "element", "propose", "sid", el.ID, "reason", "known_session")
		return
	case !c.callsEnded[el.ID].IsZero():
		c.log.Debug("call message ignored", "event", "jmi_ignored", "element", "propose", "sid", el.ID, "reason", "ended_session")
		return
	}
	if _, ok := c.heldFind(el.ID); ok {

		c.log.Debug("call message ignored", "event", "jmi_held_dup", "sid", el.ID)
		return
	}
	if !c.proposeRated(from, el.ID) {
		return
	}
	delay := c.delayTime(m.Delay, m.ID)
	if !delay.IsZero() && time.Since(delay) > callEndedKeep {
		c.markEnded(el.ID)
		c.log.Debug("call held propose expired", "event", "jmi_held_expired", "sid", el.ID)
		c.emit(CallMissed{SID: el.ID, From: from.String(), Media: media, Delay: delay, Reason: ReasonExpired})
		return
	}
	if limit := c.proposeCapped(from.Bare()); limit != "" {
		c.proposeBusy(from, el.ID, media, limit, ownRTP)
		return
	}
	c.callHeld = append(c.callHeld, heldPropose{local: local, from: from, el: el, m: m})
	c.log.Debug("call held", "event", "jmi_held", "sid", el.ID, "from", from.String())
	if !c.callHoldPing {
		c.startHoldPing()
	}
}

func (c *Client) heldRetract(i int, from jid.JID, el jingle.JMI) {
	if h := c.callHeld[i]; !from.Equal(h.from) {

		c.log.Debug("call message ignored", "event", "jmi_ignored", "element", "retract", "sid", el.ID, "reason", "other_resource")
		return
	}
	reason, text := jmiEndReason(el, ReasonCancel)
	c.callMiss(i, reason, text, false)
}

func (c *Client) heldFinish(i int, from jid.JID, el jingle.JMI) {
	if h := c.callHeld[i]; !from.Bare().Equal(h.from.Bare()) {
		c.log.Debug("call message ignored", "event", "jmi_ignored", "element", "finish", "sid", el.ID, "reason", "other_resource")
		return
	}
	reason, text := jmiEndReason(el, "")
	c.callMiss(i, reason, text, false)
}

func (c *Client) callMiss(i int, reason CallReason, text string, elsewhere bool) {
	h := c.callHeld[i]
	c.callHeld = slices.Delete(c.callHeld, i, i+1)
	c.markEnded(h.el.ID)
	c.log.Debug("call missed", "event", "call_missed", "sid", h.el.ID, "reason", reason, "elsewhere", elsewhere)
	c.emit(CallMissed{
		SID:       h.el.ID,
		From:      h.from.String(),
		Media:     proposeMedia(h.el),
		Delay:     c.delayTime(h.m.Delay, h.m.ID),
		Reason:    reason,
		Text:      text,
		Elsewhere: elsewhere,
	})
}

func (c *Client) resetHoldPing() {
	c.callHoldGen++
	c.callHoldPing = false
	for i := range c.callHeld {
		c.callHeld[i].gen = 0
	}
	if len(c.callHeld) > 0 {
		c.startHoldPing()
	}
}

func (c *Client) startHoldPing() {
	c.callHoldGen++
	gen := c.callHoldGen
	n := 0
	for i := range c.callHeld {
		if c.callHeld[i].gen == 0 {
			c.callHeld[i].gen = gen
			n++
		}
	}
	if n == 0 {
		return
	}
	c.callHoldPing = true
	sess := c.sess
	c.log.Debug("call hold ping", "event", "jmi_held_ping", "gen", gen, "n", n)
	c.goSess("call hold ping", func(ctx context.Context) { c.heldPing(ctx, sess, gen) })
}

func (c *Client) heldPing(ctx context.Context, sess *xmpp.Session, gen int) {
	c.mu.Lock()
	timeout := c.pingTimeout
	c.mu.Unlock()
	pctx, cancel := context.WithTimeout(ctx, timeout)
	err := ping.Send(pctx, sess, jid.JID{})
	cancel()
	if ctx.Err() != nil {
		return
	}
	c.r.call.push(func() { c.flushHeld(gen, err) })
}

func (c *Client) flushHeld(gen int, pingErr error) {
	var ownRTP bool
	if local := c.BoundJID(); local != "" {
		bare, _, _ := strings.Cut(local, "/")
		ownRTP = c.capsAny(bare, jingle.NSRTP)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if gen != c.callHoldGen {
		return
	}
	c.callHoldPing = false
	var due, rest []heldPropose
	for _, h := range c.callHeld {
		if h.gen == gen {
			due = append(due, h)
		} else {
			rest = append(rest, h)
		}
	}
	c.callHeld = rest
	c.log.Debug("call hold flush", "event", "jmi_held_flush", "gen", gen, "n", len(due), "err", pingErr)
	for _, h := range due {
		c.jmiPropose(h.local, h.from, h.el, h.m, ownRTP)
	}
	if slices.ContainsFunc(c.callHeld, func(h heldPropose) bool { return h.gen == 0 }) {
		c.startHoldPing()
	}
}

func (c *Client) handleJingle(iq stanza.IQ, t xmlstream.TokenReadEncoder, start *xml.StartElement) error {
	var j jingle.Jingle
	err := xml.NewTokenDecoder(xmlstream.MultiReader(xmlstream.Token(*start), t)).Decode(&j)
	var se *stanza.Error
	switch {
	case err != nil || j.SID == "" || !jingle.ValidAction(j.Action):
		c.log.Debug("jingle request bad", "event", "jingle_bad", "action", j.Action, "err", err)
		se = &stanza.Error{Type: stanza.Cancel, Condition: stanza.BadRequest}
	case len(j.SID) > maxSIDLen:
		c.log.Debug("jingle request bad", "event", "jingle_bad", "reason", "sid_long", "len", len(j.SID))
		se = &stanza.Error{Type: stanza.Cancel, Condition: stanza.BadRequest}
	default:
		c.mu.Lock()
		n := len(c.callOut)
		se = c.jingleSet(iq.From, &j)

		c.callIQSend = append(c.callIQSend, c.callOut[n:]...)
		c.callOut = c.callOut[:n]
		c.mu.Unlock()
	}
	if se != nil {
		_, err = xmlstream.Copy(t, iq.Error(*se))
	} else {
		_, err = xmlstream.Copy(t, iq.Result(nil))
	}
	return err
}

func (c *Client) jingleSet(from jid.JID, j *jingle.Jingle) *stanza.Error {
	if x := c.xfers[j.SID]; x != nil {
		return c.xferSet(from, x, j)
	}
	if j.Action == jingle.ActionSessionInitiate && isFileOffer(j) {
		return c.xferInitiate(from, j)
	}
	if c.off[FeatureCalls] && j.Action == jingle.ActionSessionInitiate {
		c.log.Debug("jingle initiate refused", "event", "jingle_initiate_refused", "reason", "calls_off", "sid", j.SID)
		c.queueCall(callSend{sid: j.SID, to: from, j: &jingle.Jingle{Action: jingle.ActionSessionTerminate, SID: j.SID, Reason: &jingle.Reason{Condition: string(ReasonUnsupportedApplications)}}, soft: true})
		return nil
	}
	cl := c.calls[j.SID]
	if j.Action == jingle.ActionSessionInitiate {
		return c.jingleInitiate(from, cl, j)
	}
	if cl == nil || !from.Equal(cl.peer) {
		c.log.Debug("jingle request unknown session", "event", "jingle_unknown_session", "action", j.Action, "sid", j.SID)
		return unknownSession()
	}
	if cl.offer == nil && j.Action != jingle.ActionSessionTerminate {

		return c.outOfOrder(j)
	}
	switch j.Action {
	case jingle.ActionSessionAccept:
		if !cl.outgoing || cl.state != callInitiated {
			return c.outOfOrder(j)
		}
		sdp, err := jingle.ToSDP(c.log, j, false)
		if err != nil {
			c.log.Debug("jingle answer bad", "event", "jingle_answer_bad", "sid", cl.sid, "err", err)
			c.queueTerminate(cl, ReasonFailedApplication)
			c.callLater(cl, c.dropCall(cl, CallEndedByLocal, ReasonFailedApplication, ""))
			return nil
		}
		cl.remote, cl.accept, cl.state = j, j, callActive
		c.callLater(cl, CallAnswer{SID: cl.sid, SDP: sdp})
		for _, h := range cl.held {
			c.callLater(cl, CallCandidate{SID: cl.sid, Candidate: h})
		}
		cl.held = nil
	case jingle.ActionSessionTerminate:
		reason, text := CallReason(""), ""
		if j.Reason != nil {
			reason, text = CallReason(j.Reason.Condition), j.Reason.Text
		}
		fin := reason
		if !jingle.ValidReason(string(fin)) {
			fin = ReasonSuccess
		}
		c.callLater(cl, c.dropCall(cl, CallEndedByPeer, reason, text))
		c.queueJMI(cl, "finish", fin)
	case jingle.ActionTransportInfo:
		return c.transportInfo(cl, j)
	case jingle.ActionSessionInfo:
		return c.sessionInfo(cl, j)
	case jingle.ActionDescriptionInfo:

	case jingle.ActionContentAdd:
		return c.contentAdd(cl, j)
	case jingle.ActionContentAccept, jingle.ActionContentReject:
		return c.contentAnswer(cl, j)
	case jingle.ActionContentRemove:
		return c.contentRemove(cl, j)
	case jingle.ActionTransportReplace:

		rej := &jingle.Jingle{Action: jingle.ActionTransportReject, SID: cl.sid}
		for _, ct := range j.Contents {
			rej.Contents = append(rej.Contents, jingle.Content{Creator: ct.Creator, Name: ct.Name, Transport: ct.Transport})
		}
		c.log.Debug("jingle transport rejected", "event", "jingle_transport_reject", "sid", cl.sid)
		c.queueCall(callSend{sid: cl.sid, to: cl.peer, j: rej, soft: true})
	case jingle.ActionTransportAccept, jingle.ActionTransportReject:

		return c.outOfOrder(j)
	case jingle.ActionContentModify:
		return c.contentModify(cl, j)
	default:

		c.log.Debug("jingle action not supported", "event", "jingle_action_unsupported", "sid", cl.sid, "action", j.Action)
		return &stanza.Error{Type: stanza.Cancel, Condition: stanza.FeatureNotImplemented}
	}
	return nil
}

func (c *Client) sessionInfo(cl *call, j *jingle.Jingle) *stanza.Error {
	if len(j.Info) == 0 {
		return nil
	}
	in := j.Info[0]
	k := CallInfoKind(in.XMLName.Local)
	switch {
	case in.XMLName.Space != jingle.NSRTPInfo:
	case k == "ringing":
		if !cl.outgoing || cl.rang || cl.state != callInitiated {
			c.log.Debug("call ringing ignored", "event", "call_info_ignored", "sid", cl.sid, "info", k)
			return nil
		}
		cl.rang = true
		c.callLater(cl, CallRinging{SID: cl.sid, From: cl.peer.String()})
		return nil
	case k == CallInfoActive || k == CallInfoHold || k == CallInfoUnhold:
		c.callLater(cl, CallInfo{SID: cl.sid, Info: k})
		return nil
	case k == CallInfoMute || k == CallInfoUnmute:
		e := CallInfo{SID: cl.sid, Info: k}
		if in.Name != "" {
			contents := cl.contents()
			i := slices.IndexFunc(contents, func(ct jingle.Content) bool { return ct.Name == in.Name })
			if i < 0 || contents[i].Description == nil {
				c.log.Debug("call info ignored", "event", "call_info_ignored", "sid", cl.sid, "info", k, "reason", "content")
				return nil
			}
			e.Media, e.Mid = contents[i].Description.Media, in.Name
		}
		c.callLater(cl, e)
		return nil
	}
	c.log.Debug("jingle session-info not supported", "event", "jingle_info_unsupported", "sid", cl.sid, "info", in.XMLName.Local)
	return &stanza.Error{Type: stanza.Modify, Condition: stanza.FeatureNotImplemented, App: jingle.CondUnsupportedInfo}
}

func (c *Client) jingleInitiate(from jid.JID, cl *call, j *jingle.Jingle) *stanza.Error {
	media := contentMedia(j)
	switch {
	case cl == nil && !c.callsEnded[j.SID].IsZero():

		c.log.Debug("jingle request of an ended call", "event", "jingle_unknown_session", "action", j.Action, "sid", j.SID)
		return unknownSession()
	case cl == nil:
		if !c.proposeRated(from, j.SID) {
			c.queueCall(callSend{sid: j.SID, to: from, j: &jingle.Jingle{Action: jingle.ActionSessionTerminate, SID: j.SID, Reason: &jingle.Reason{Condition: string(ReasonBusy)}}, soft: true})
			return nil
		}
		if limit := c.callCapped(from.Bare()); limit != "" {
			c.log.Debug("jingle initiate refused", "event", "jingle_initiate_refused", "reason", "busy", "cap", limit, "sid", j.SID)
			c.queueCall(callSend{sid: j.SID, to: from, j: &jingle.Jingle{Action: jingle.ActionSessionTerminate, SID: j.SID, Reason: &jingle.Reason{Condition: string(ReasonBusy)}}, soft: true})
			c.emit(CallMissed{SID: j.SID, From: from.String(), Media: media, Reason: ReasonBusy})
			return nil
		}

		cl = &call{sid: j.SID, peer: from, state: callInitiated, media: media}
	case !cl.outgoing && cl.jmi && cl.state == callProceeded && from.Equal(cl.peer):
		if !sameMedia(media, cl.media) {

			c.log.Debug("jingle offer media differ", "event", "jingle_offer_media", "sid", cl.sid)
			c.queueTerminate(cl, ReasonSecurityError)
			c.callLater(cl, c.dropCall(cl, CallEndedByLocal, ReasonSecurityError, ""))
			return nil
		}
	default:
		return c.outOfOrder(j)
	}
	sdp, err := jingle.ToSDP(c.log, j, true)
	if err != nil {

		c.log.Debug("jingle offer bad", "event", "jingle_offer_bad", "sid", cl.sid, "err", err)
		c.queueTerminate(cl, ReasonFailedApplication)
		if c.calls[cl.sid] == cl {
			c.callLater(cl, c.dropCall(cl, CallEndedByLocal, ReasonFailedApplication, ""))
		}
		return nil
	}
	if c.calls[cl.sid] == nil {
		c.addCall(cl)
		c.callLater(cl, CallIncoming{SID: cl.sid, From: from.String(), Media: slices.Clone(media)})
	}
	cl.offer, cl.remote, cl.state = j, j, callInitiated
	c.log.Debug("call offer received", "event", "call_offer", "sid", cl.sid)
	c.callLater(cl, CallOffer{SID: cl.sid, From: from.String(), SDP: sdp})
	return nil
}

func (c *Client) transportInfo(cl *call, j *jingle.Jingle) *stanza.Error {
	if cl.state == callActive && newUfrag(cl, j) {
		if se := c.restartIn(cl, j); se != nil {
			return se
		}
	}
	contents := cl.contents()
	for _, ct := range j.Contents {
		if k := pendingAdd(cl, ct); k >= 0 {

			tr := cl.peerAdd.Contents[k].Transport
			room := max(0, maxHeldCandidates-heldCandidates(cl))
			add := ct.Transport.Candidates[:min(len(ct.Transport.Candidates), room)]
			if len(add) < len(ct.Transport.Candidates) {
				c.capCandidates(cl)
			}
			tr.Candidates = append(tr.Candidates, add...)
			c.log.Debug("call candidates held", "event", "call_candidate_held", "sid", cl.sid, "mid", ct.Name)
			continue
		}
		if slices.Contains(cl.gone, ct.Name) {

			c.log.Debug("call candidates skipped", "event", "call_candidate_skipped", "sid", cl.sid, "reason", "removed")
			continue
		}
		i := slices.IndexFunc(contents, func(o jingle.Content) bool { return o.Name == ct.Name })
		if ct.Transport == nil || i < 0 {
			c.log.Debug("call candidates skipped", "event", "call_candidate_skipped", "sid", cl.sid, "reason", "content")
			continue
		}
		if known := remoteUfrag(cl, ct.Name); known != "" && ct.Transport.Ufrag != "" && ct.Transport.Ufrag != known {

			c.log.Debug("call candidates skipped", "event", "call_candidate_skipped", "sid", cl.sid, "reason", "ufrag")
			continue
		}
		for _, jc := range ct.Transport.Candidates {
			s, err := jc.SDP()
			if err != nil {
				c.log.Debug("call candidate skipped", "event", "call_candidate_skipped", "sid", cl.sid, "reason", "candidate", "err", err)
				continue
			}
			cand := ICECandidate{Candidate: s, Mid: ct.Name, MLineIndex: i, Ufrag: ct.Transport.Ufrag}
			if cl.state != callActive {
				if heldCandidates(cl) >= maxHeldCandidates {
					c.capCandidates(cl)
					continue
				}
				cl.held = append(cl.held, cand)
				continue
			}
			c.callLater(cl, CallCandidate{SID: cl.sid, Candidate: cand})
		}
	}
	return nil
}

func pendingAdd(cl *call, ct jingle.Content) int {
	if cl.peerAdd == nil || ct.Transport == nil {
		return -1
	}
	return slices.IndexFunc(cl.peerAdd.Contents, named(ct.Name))
}

func heldCandidates(cl *call) int {
	n := len(cl.held)
	if cl.peerAdd != nil {
		for _, ct := range cl.peerAdd.Contents {
			if ct.Transport != nil {
				n += len(ct.Transport.Candidates)
			}
		}
	}
	return n
}

func (c *Client) capCandidates(cl *call) {
	if cl.candCapped {
		return
	}
	cl.candCapped = true
	c.log.Debug("call candidates dropped", "event", "call_candidate_capped", "sid", cl.sid, "max", maxHeldCandidates)
}

func remoteUfrag(cl *call, name string) string {
	if cl.remote == nil {
		return ""
	}
	for _, ct := range cl.remote.Contents {
		if ct.Name == name && ct.Transport != nil {
			return ct.Transport.Ufrag
		}
	}
	return ""
}

func unknownSession() *stanza.Error {
	return &stanza.Error{Type: stanza.Cancel, Condition: stanza.ItemNotFound, App: jingle.CondUnknownSession}
}

func (c *Client) outOfOrder(j *jingle.Jingle) *stanza.Error {
	c.log.Debug("jingle request out of order", "event", "jingle_out_of_order", "action", j.Action, "sid", j.SID)
	return &stanza.Error{Type: stanza.Cancel, Condition: stanza.UnexpectedRequest, App: jingle.CondOutOfOrder}
}

func (c *Client) callLater(cl *call, e Event) {
	c.callIQEv = append(c.callIQEv, callEvent{cl, e})
}

func (c *Client) callAfterReply() {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, ce := range c.callIQEv {
		if ce.cl == nil {

			if fo, ok := ce.e.(FileOffer); ok && c.xfers[fo.SID] == nil {
				c.log.Debug("file offer dropped, offer ended", "event", "file_offer_dropped", "sid", fo.SID)
				continue
			}
			c.emit(ce.e)
			continue
		}
		c.callEmit(ce.cl, ce.e)
	}
	after, sends, gen := c.callIQAfter, c.callIQSend, c.smGen
	c.callIQAfter, c.callIQEv, c.callIQSend = nil, nil, nil
	if len(after) == 0 && len(sends) == 0 {
		return
	}

	c.r.out.push(func() {
		for _, fn := range after {
			fn()
		}
		if len(sends) == 0 {
			return
		}
		c.mu.Lock()
		defer c.mu.Unlock()
		if c.smGen != gen {

			c.log.Debug("call stanzas dropped", "event", "call_queue_dropped", "n", len(sends))
			return
		}
		for _, s := range sends {
			c.queueCall(s)
		}
	})
}
