// SPDX-License-Identifier: AGPL-3.0-only

package bisat

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"mellium.im/xmlstream"

	"github.com/confund0/siproxygo-lib/internal/jingle"
	"github.com/confund0/siproxygo-lib/internal/xmpp"
	"github.com/confund0/siproxygo-lib/internal/xmpp/jid"
	"github.com/confund0/siproxygo-lib/internal/xmpp/stanza"
)

const callEndedKeep = 24 * time.Hour

const (
	maxRinging       = 8
	maxRingingPerJID = 1
)

const (
	maxSIDLen         = 256
	maxHeldCandidates = 256
)

const maxCallsEnded = 1024

const (
	proposeRate   = 10
	proposeWindow = time.Minute
)

type callRateWin struct {
	start time.Time
	n     int
}

type callState int

const (
	callProposed callState = iota + 1
	callProceeded
	callInitiated
	callActive
)

type call struct {
	sid      string
	peer     jid.JID
	outgoing bool
	jmi      bool
	state    callState
	media    []string
	offer    *jingle.Jingle
	local    *jingle.Jingle
	remote   *jingle.Jingle
	accept   *jingle.Jingle
	rang     bool
	acked    bool
	pending  []ICECandidate
	held     []ICECandidate
	ended    bool

	reneg     *renegotiation
	peerOffer RenegotiateKind
	iceGen    uint8
	oldUfrags []string
	peerAdd   *jingle.Jingle
	owed      []string
	gone      []string
	lostAdd   []jingle.Content

	candCapped bool
}

type callSend struct {
	sid   string
	to    jid.JID
	j     *jingle.Jingle
	m     jingle.JMI
	id    string
	err   *stanza.Error
	soft  bool
	xfer  bool
	ibb   *ibbElem
	reply xml.TokenReader
}

func (s callSend) action() string {
	if s.j != nil {
		return s.j.Action
	}
	return "ibb-" + s.ibb.name
}

func newCallSID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	h := hex.EncodeToString(b[:])
	return h[:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:]
}

func (c *Client) Call(to string, media []string, sid string) (string, error) {
	if err := c.offErr("call", FeatureCalls); err != nil {
		return "", err
	}
	toJID, err := jid.Parse(to)
	if err != nil {
		return "", fmt.Errorf("bisat: call: address: %w: %w", err, ErrInvalidArgument)
	}
	if len(media) == 0 {
		return "", fmt.Errorf("bisat: call: no media: %w", ErrInvalidArgument)
	}
	for i, m := range media {
		if m != "audio" && m != "video" || slices.Contains(media[:i], m) {
			return "", fmt.Errorf("bisat: call: bad media %q: %w", m, ErrInvalidArgument)
		}
	}
	if sid == "" {
		sid = newCallSID()
	} else if len(sid) > maxSIDLen {
		return "", fmt.Errorf("bisat: call: sid too long: %w", ErrInvalidArgument)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, ok := c.callSelf(sid); !ok {
		return "", fmt.Errorf("bisat: call: %w", ErrNotConnected)
	}
	if _, ended := c.callsEnded[sid]; ended || c.calls[sid] != nil {
		c.log.Debug("call sid in use", "event", "call_sid_in_use", "sid", sid)
		return "", fmt.Errorf("bisat: call: sid in use: %w", ErrInvalidArgument)
	}

	if c.roomOrLeft(toJID.Bare().String()) {
		c.log.Debug("call to a room refused", "event", "call_room_refused", "sid", sid)
		return "", fmt.Errorf("bisat: call: room JID: %w", ErrInvalidArgument)
	}
	cl := &call{sid: sid, peer: toJID.Bare(), outgoing: true, jmi: true, state: callProposed, media: slices.Clone(media)}
	c.addCall(cl)
	c.queuePropose(cl)
	c.log.Debug("call proposed", "event", "call_propose", "sid", sid, "media", strings.Join(media, ","))
	return sid, nil
}

func (c *Client) queuePropose(cl *call) {
	m := jingle.NewJMI("propose", cl.sid)
	for _, md := range cl.media {
		m.Descriptions = append(m.Descriptions, jingle.JMIDescription{XMLName: xml.Name{Space: jingle.NSRTP, Local: "description"}, Media: md})
	}
	c.queueCall(callSend{sid: cl.sid, to: cl.peer, m: m, id: "jm-propose-" + cl.sid})
}

func (c *Client) proposeAcked(id string) bool {
	sid, ok := strings.CutPrefix(id, "jm-propose-")
	if !ok {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if cl := c.calls[sid]; cl != nil && cl.outgoing {
		cl.acked = true
	}
	c.log.Debug("call propose acked", "event", "call_propose_acked", "sid", sid)
	return true
}

func (c *Client) relayOnly() bool {
	return c.proxy != nil
}

func (c *Client) hideCandidates(sid string, cands []jingle.Candidate) []jingle.Candidate {
	if !c.relayOnly() {
		return cands
	}
	var out []jingle.Candidate
	for _, cand := range cands {
		if cand.Type != "relay" {
			c.log.Debug("call candidate skipped", "event", "call_candidate_skipped", "sid", sid, "reason", "relay_only")
			continue
		}
		cand.RelAddr, cand.RelPort = "", 0
		out = append(out, cand)
	}
	return out
}

func (c *Client) hideSessionCandidates(sid string, j *jingle.Jingle) {
	for i, ct := range j.Contents {
		if ct.Transport != nil {
			j.Contents[i].Transport.Candidates = c.hideCandidates(sid, ct.Transport.Candidates)
		}
	}
}

func (c *Client) OfferCall(sid, offer string) error {
	j, err := jingle.FromSDP(c.log, offer, nil)
	if err != nil {
		return fmt.Errorf("bisat: offer call: %w: %w", err, ErrInvalidArgument)
	}
	c.hideSessionCandidates(sid, j)
	c.mu.Lock()
	defer c.mu.Unlock()
	cl, err := c.callFor(sid)
	if err != nil {
		return fmt.Errorf("bisat: offer call: %w", err)
	}
	self, ok := c.callSelf(sid)
	if !ok {
		return fmt.Errorf("bisat: offer call: %w", ErrNotConnected)
	}
	if !cl.outgoing || cl.state != callProceeded {
		return fmt.Errorf("bisat: offer call: %w", ErrCallState)
	}
	if !sameMedia(contentMedia(j), cl.media) {
		return fmt.Errorf("bisat: offer call: offer media %v, call media %v: %w", contentMedia(j), cl.media, ErrInvalidArgument)
	}
	j.Action, j.SID, j.Initiator = jingle.ActionSessionInitiate, sid, self.String()
	c.addPending(cl, j)
	cl.offer, cl.local, cl.state = j, j, callInitiated
	c.queueCall(callSend{sid: sid, to: cl.peer, j: j})
	c.log.Debug("call offer queued", "event", "call_initiate", "sid", sid)
	return nil
}

func (c *Client) RingingCall(sid string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	cl, err := c.callFor(sid)
	if err != nil {
		return fmt.Errorf("bisat: ringing call: %w", err)
	}
	switch {
	case cl.outgoing:
		return fmt.Errorf("bisat: ringing call: %w", ErrCallState)
	case !cl.jmi && cl.state == callInitiated:
		c.queueInfo(cl, jingle.Info{XMLName: xml.Name{Space: jingle.NSRTPInfo, Local: "ringing"}})
		return nil
	case cl.state != callProposed:
		return fmt.Errorf("bisat: ringing call: %w", ErrCallState)
	}
	c.queueCall(callSend{sid: sid, to: cl.peer, m: jingle.NewJMI("ringing", sid), id: rand.Text()})
	return nil
}

func (c *Client) SendCallInfo(sid string, info CallInfoKind, media string) error {
	switch info {
	case CallInfoMute, CallInfoUnmute:
		if media != "" && media != "audio" && media != "video" {
			return fmt.Errorf("bisat: send call info: bad media %q: %w", media, ErrInvalidArgument)
		}
	case CallInfoActive, CallInfoHold, CallInfoUnhold:
		if media != "" {
			return fmt.Errorf("bisat: send call info: media %q with %s: %w", media, info, ErrInvalidArgument)
		}
	default:
		return fmt.Errorf("bisat: send call info: bad info %q: %w", info, ErrInvalidArgument)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	cl, err := c.callFor(sid)
	if err != nil {
		return fmt.Errorf("bisat: send call info: %w", err)
	}
	if _, ok := c.callSelf(sid); !ok {
		return fmt.Errorf("bisat: send call info: %w", ErrNotConnected)
	}
	if cl.offer == nil {
		return fmt.Errorf("bisat: send call info: %w", ErrCallState)
	}
	name := xml.Name{Space: jingle.NSRTPInfo, Local: string(info)}
	if media == "" {
		c.queueInfo(cl, jingle.Info{XMLName: name})
		return nil
	}
	var infos []jingle.Info
	for _, ct := range cl.contents() {
		if ct.Description != nil && ct.Description.Media == media {
			infos = append(infos, jingle.Info{XMLName: name, Name: ct.Name, Creator: ct.Creator})
		}
	}
	if len(infos) == 0 {
		return fmt.Errorf("bisat: send call info: no %s content: %w", media, ErrInvalidArgument)
	}
	for _, in := range infos {
		c.queueInfo(cl, in)
	}
	return nil
}

func (c *Client) queueInfo(cl *call, in jingle.Info) {
	initiator := cl.peer.String()
	if cl.outgoing {
		initiator = cl.offer.Initiator
	}
	j := &jingle.Jingle{Action: jingle.ActionSessionInfo, SID: cl.sid, Initiator: initiator, Info: []jingle.Info{in}}
	c.queueCall(callSend{sid: cl.sid, to: cl.peer, j: j, soft: true})
	c.log.Debug("call info queued", "event", "call_info_send", "sid", cl.sid, "info", in.XMLName.Local, "name", in.Name)
}

func (c *Client) AcceptCall(sid string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	cl, err := c.callFor(sid)
	if err != nil {
		return fmt.Errorf("bisat: accept call: %w", err)
	}
	switch {
	case !cl.outgoing && !cl.jmi && cl.state == callInitiated:
		return nil
	case cl.outgoing || cl.state != callProposed:
		return fmt.Errorf("bisat: accept call: %w", ErrCallState)
	}
	cl.state = callProceeded
	c.queueCall(callSend{sid: sid, to: cl.peer, m: jingle.NewJMI("proceed", sid), id: "jm-proceed-" + sid})
	c.log.Debug("call accepted", "event", "call_proceed", "sid", sid)
	return nil
}

func (c *Client) AnswerCall(sid, answer string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	cl, err := c.callFor(sid)
	if err != nil {
		return fmt.Errorf("bisat: answer call: %w", err)
	}
	if cl.outgoing || cl.state != callInitiated {
		return fmt.Errorf("bisat: answer call: %w", ErrCallState)
	}
	self, ok := c.callSelf(sid)
	if !ok {
		return fmt.Errorf("bisat: answer call: %w", ErrNotConnected)
	}
	j, err := jingle.FromSDP(c.log, answer, cl.offer)
	if err != nil {
		return fmt.Errorf("bisat: answer call: %w: %w", err, ErrInvalidArgument)
	}
	c.hideSessionCandidates(sid, j)
	j.Action, j.SID, j.Responder = jingle.ActionSessionAccept, sid, self.String()
	c.addPending(cl, j)
	cl.local, cl.accept, cl.state = j, j, callActive
	c.queueCall(callSend{sid: sid, to: cl.peer, j: j})
	c.emitHeld(cl)
	c.log.Debug("call answer queued", "event", "call_accept", "sid", sid)
	return nil
}

func (c *Client) AddCallCandidate(sid string, cand ICECandidate) error {
	if cand.Candidate == "" {
		return nil
	}
	jc, err := jingle.CandidateFromSDP(cand.Candidate)
	if errors.Is(err, jingle.ErrNotUDP) {
		c.log.Debug("call candidate skipped", "event", "call_candidate_skipped", "sid", sid, "reason", "not_udp")
		return nil
	}
	if err != nil {
		return fmt.Errorf("bisat: add call candidate: %w: %w", err, ErrInvalidArgument)
	}
	kept := c.hideCandidates(sid, []jingle.Candidate{jc})
	if len(kept) == 0 {
		return nil
	}
	jc = kept[0]
	c.mu.Lock()
	defer c.mu.Unlock()
	cl, err := c.callFor(sid)
	if err != nil {
		return fmt.Errorf("bisat: add call candidate: %w", err)
	}
	if cl.local == nil {
		cl.pending = append(cl.pending, cand)
		return nil
	}
	i := candidateContent(cl.local, cand)
	if i < 0 {
		return fmt.Errorf("bisat: add call candidate: no content for mid %q index %d: %w", cand.Mid, cand.MLineIndex, ErrInvalidArgument)
	}
	if !localUfrag(cl, i, cand, jc) {
		c.log.Debug("call candidate waits for its ufrag", "event", "call_candidate_wait", "sid", sid)
		cl.pending = append(cl.pending, cand)
		return nil
	}
	c.queueTrickle(cl, i, jc)
	return nil
}

func localUfrag(cl *call, i int, cand ICECandidate, jc jingle.Candidate) bool {
	u := cand.Ufrag
	if u == "" {
		u = jc.Ufrag
	}
	if u == "" {

		return cl.reneg == nil || cl.reneg.local == nil
	}
	tr := cl.local.Contents[i].Transport
	return tr != nil && tr.Ufrag == u
}

func (c *Client) queueTrickle(cl *call, i int, jc jingle.Candidate) {
	lc := cl.local.Contents[i]
	jc.Generation = max(jc.Generation, cl.iceGen)
	tr := &jingle.ICEUDPTransport{Candidates: []jingle.Candidate{jc}}
	if lc.Transport != nil {
		tr.Ufrag, tr.Pwd = lc.Transport.Ufrag, lc.Transport.Pwd
	}
	j := &jingle.Jingle{Action: jingle.ActionTransportInfo, SID: cl.sid,
		Contents: []jingle.Content{{Creator: lc.Creator, Name: lc.Name, Transport: tr}}}
	c.queueCall(callSend{sid: cl.sid, to: cl.peer, j: j})
}

func (c *Client) EndCall(sid string, reason CallReason) error {
	if reason != "" && !jingle.ValidReason(string(reason)) {
		return fmt.Errorf("bisat: end call: bad reason %q: %w", reason, ErrInvalidArgument)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	cl, err := c.callFor(sid)
	if err != nil {
		return fmt.Errorf("bisat: end call: %w", err)
	}
	def := func(r CallReason) CallReason {
		if reason != "" {
			return reason
		}
		return r
	}
	switch {
	case cl.outgoing && cl.state <= callProceeded:

		reason = def(ReasonCancel)
		c.queueJMI(cl, "retract", reason)
	case cl.state <= callProceeded:
		reason = def(ReasonBusy)
		c.queueJMI(cl, "reject", reason)
	default:
		switch {
		case cl.state == callActive:
			reason = def(ReasonSuccess)
		case cl.outgoing:
			reason = def(ReasonCancel)
		default:
			reason = def(ReasonDecline)
		}
		c.queueTerminate(cl, reason)
	}
	c.callEmit(cl, c.dropCall(cl, CallEndedByLocal, reason, ""))
	return nil
}

func (c *Client) callFor(sid string) (*call, error) {
	if cl := c.calls[sid]; cl != nil {
		return cl, nil
	}
	return nil, ErrNotFound
}

func (c *Client) callSelf(sid string) (jid.JID, bool) {
	if c.sess != nil {
		return c.sess.LocalAddr(), true
	}
	st := c.sm.State()
	if st.ID == "" {
		c.log.Debug("call send refused, no session", "event", "call_not_connected", "sid", sid)
		return jid.JID{}, false
	}
	c.log.Debug("call send waits for a resume", "event", "call_send_held", "sid", sid)
	return st.JID, true
}

func (c *Client) addCall(cl *call) {
	if c.calls == nil {
		c.calls = map[string]*call{}
	}
	c.calls[cl.sid] = cl
}

func (c *Client) markEnded(sid string) {
	now := time.Now()
	var oldestKey string
	var oldestAt time.Time
	for s, at := range c.callsEnded {
		if now.Sub(at) > callEndedKeep {
			delete(c.callsEnded, s)
			continue
		}
		if oldestKey == "" || at.Before(oldestAt) {
			oldestKey, oldestAt = s, at
		}
	}
	if _, ok := c.callsEnded[sid]; !ok && len(c.callsEnded) >= maxCallsEnded && oldestKey != "" {
		delete(c.callsEnded, oldestKey)
	}
	if c.callsEnded == nil {
		c.callsEnded = map[string]time.Time{}
	}
	c.callsEnded[sid] = now
}

func (c *Client) dropCall(cl *call, by CallEndedBy, reason CallReason, text string) CallEnded {
	delete(c.calls, cl.sid)
	cl.ended = true
	c.markEnded(cl.sid)
	c.log.Debug("call ended", "event", "call_end", "sid", cl.sid, "reason", reason, "by", by)
	return CallEnded{SID: cl.sid, Reason: reason, Text: text, By: by}
}

func (c *Client) endCalls(reason CallReason, keep bool) {
	var again []*call
	for _, cl := range c.calls {
		if keep && cl.outgoing && cl.state == callProposed {
			if !cl.rang && !cl.acked {
				again = append(again, cl)
			}
			continue
		}
		c.callEmit(cl, c.dropCall(cl, CallEndedByLocal, reason, ""))
	}
	if len(c.callOut) > 0 {
		c.log.Debug("call stanzas dropped", "event", "call_queue_dropped", "n", len(c.callOut))
	}
	c.callOut = nil
	c.callGen++
	if keep {
		c.resetHoldPing()
	} else {
		c.callHoldGen++
		c.callHoldPing = false
		c.callsEnded = nil
		c.callRate = nil
		c.callHeld = nil
	}
	for _, cl := range again {
		c.log.Debug("call proposed again", "event", "call_propose_again", "sid", cl.sid)
		c.queuePropose(cl)
	}
}

func (c *Client) callEmit(cl *call, evs ...Event) {
	for _, e := range evs {
		if _, end := e.(CallEnded); cl.ended && !end {
			c.log.Debug("call event dropped, call ended", "event", "call_event_dropped", "sid", cl.sid)
			continue
		}
		c.emit(e)
	}
}

func (c *Client) emitHeld(cl *call) {
	for _, h := range cl.held {
		c.callEmit(cl, CallCandidate{SID: cl.sid, Candidate: h})
	}
	cl.held = nil
}

func (c *Client) addPending(cl *call, j *jingle.Jingle) {
	for _, p := range cl.pending {
		i := candidateContent(j, p)
		jc, err := jingle.CandidateFromSDP(p.Candidate)
		if i < 0 || err != nil || j.Contents[i].Transport == nil {
			c.log.Debug("call candidate dropped", "event", "call_candidate_dropped", "sid", cl.sid, "mid", p.Mid)
			continue
		}
		kept := c.hideCandidates(cl.sid, []jingle.Candidate{jc})
		if len(kept) == 0 {
			continue
		}
		j.Contents[i].Transport.Candidates = append(j.Contents[i].Transport.Candidates, kept[0])
	}
	cl.pending = nil
}

func candidateContent(j *jingle.Jingle, cand ICECandidate) int {
	if cand.Mid != "" {
		return slices.IndexFunc(j.Contents, func(ct jingle.Content) bool { return ct.Name == cand.Mid })
	}
	if cand.MLineIndex >= 0 && cand.MLineIndex < len(j.Contents) {
		return cand.MLineIndex
	}
	return -1
}

func contentMedia(j *jingle.Jingle) []string {
	var media []string
	for _, ct := range j.Contents {
		m := ""
		if ct.Description != nil {
			m = ct.Description.Media
		}
		media = append(media, m)
	}
	return media
}

func activeMedia(cl *call) []string {
	if cl.remote == nil {
		return nil
	}
	var media []string
	for _, ct := range cl.remote.Contents {
		if ct.Description == nil || slices.Contains(cl.gone, ct.Name) {
			continue
		}
		media = append(media, ct.Description.Media)
	}
	return media
}

func sameMedia(a, b []string) bool {
	a, b = slices.Clone(a), slices.Clone(b)
	slices.Sort(a)
	slices.Sort(b)
	return slices.Equal(a, b)
}

func (c *Client) queueJMI(cl *call, name string, reason CallReason) {
	c.queueCall(callSend{sid: cl.sid, to: cl.peer, m: jmiReason(name, cl.sid, reason), id: rand.Text()})
}

func jmiReason(name, sid string, reason CallReason) jingle.JMI {
	m := jingle.NewJMI(name, sid)
	m.Reason = &jingle.Reason{Condition: string(reason)}
	return m
}

func (c *Client) queueTerminate(cl *call, reason CallReason) {
	j := &jingle.Jingle{Action: jingle.ActionSessionTerminate, SID: cl.sid, Reason: &jingle.Reason{Condition: string(reason)}}
	c.queueCall(callSend{sid: cl.sid, to: cl.peer, j: j})
	c.queueJMI(cl, "finish", reason)
}

func (c *Client) queueCall(s callSend) {
	c.callOut = append(c.callOut, s)
	c.kickCalls()
}

func (c *Client) kickCalls() {
	if len(c.callOut) == 0 {
		return
	}
	select {
	case c.callKick <- struct{}{}:
	default:
	}
}

func (c *Client) startCallSender(sess *xmpp.Session) {
	c.callKick = make(chan struct{}, 1)
	if len(c.callOut) > 0 {
		c.callKick <- struct{}{}
	}
	kick := c.callKick
	c.goSess("calls sender", func(ctx context.Context) { c.callSender(ctx, sess, kick) })
}

func (c *Client) callSender(ctx context.Context, sess *xmpp.Session, kick <-chan struct{}) {
	for {
		c.mu.Lock()
		if ctx.Err() != nil {
			c.mu.Unlock()
			return
		}
		s, ok := c.nextCallSend()
		gen := c.callGen
		c.mu.Unlock()
		if !ok {
			select {
			case <-ctx.Done():
				return
			case <-kick:
			}
			continue
		}
		written := c.sendCall(ctx, sess, s)
		c.mu.Lock()
		c.callBusy = false
		if written && gen == c.callGen {
			c.callOut[0] = callSend{}
			c.callOut = c.callOut[1:]
		}

		c.kickCalls()
		c.mu.Unlock()
		if !written {

			<-ctx.Done()
			return
		}
	}
}

func (c *Client) nextCallSend() (callSend, bool) {
	if c.callBusy || len(c.callOut) == 0 {
		return callSend{}, false
	}
	c.callBusy = true
	s := c.callOut[0]
	if !oneTransport(s.j) || len(s.j.Contents[0].Transport.Candidates) == 0 {
		return s, true
	}
	for len(c.callOut) > 1 {
		n := c.callOut[1]
		if !oneTransport(n.j) || n.sid != s.sid || n.j.Contents[0].Name != s.j.Contents[0].Name ||
			n.j.Contents[0].Transport.Ufrag != s.j.Contents[0].Transport.Ufrag {
			break
		}
		tr := s.j.Contents[0].Transport
		tr.Candidates = append(tr.Candidates, n.j.Contents[0].Transport.Candidates...)
		c.callOut = slices.Delete(c.callOut, 1, 2)
	}
	return s, true
}

func oneTransport(j *jingle.Jingle) bool {
	return j != nil && j.Action == jingle.ActionTransportInfo && len(j.Contents) == 1 && j.Contents[0].Transport != nil
}

func (c *Client) sendCall(ctx context.Context, sess *xmpp.Session, s callSend) bool {
	wrote := make(chan struct{})
	var once sync.Once
	mark := func() { once.Do(func() { close(wrote) }) }
	ctx = xmpp.WithSMQueued(ctx, mark)
	if s.err != nil {
		err := sess.Send(ctx, stanza.Message{ID: s.id, From: s.to}.Error(*s.err))
		written := err == nil || isClosed(wrote)
		c.log.Debug("call message error sent", "event", "call_send", "sid", s.sid, "element", "error", "written", written, "err", err)
		return written
	}
	if s.reply != nil {
		err := sess.Send(ctx, s.reply)
		written := err == nil || isClosed(wrote)
		c.log.Debug("call reply sent", "event", "call_send", "sid", s.sid, "element", "reply", "written", written, "err", err)
		return written
	}
	if s.j == nil && s.ibb == nil {
		msg := stanza.Message{ID: s.id, To: s.to, Type: stanza.ChatMessage}
		store := xmlstream.Wrap(nil, xml.StartElement{Name: xml.Name{Space: nsHints, Local: "store"}})
		err := sess.Send(ctx, msg.Wrap(xmlstream.MultiReader(s.m.TokenReader(), store)))
		written := err == nil || isClosed(wrote)
		c.log.Debug("call message sent", "event", "call_send", "sid", s.sid, "element", s.m.XMLName.Local, "written", written, "err", err)
		if err == nil {
			c.messageSent(ctx, sess)
		}
		return written
	}
	var payload xml.TokenReader = s.j.TokenReader()
	if s.ibb != nil {
		payload = s.ibb.TokenReader()
	}
	if (s.j != nil && s.j.Action == jingle.ActionSessionTerminate) || (s.ibb != nil && s.ibb.name == "close") {

		err := sess.Send(ctx, stanza.IQ{To: s.to, Type: stanza.SetIQ, ID: rand.Text()}.Wrap(payload))
		written := err == nil || isClosed(wrote)
		c.log.Debug("call iq sent", "event", "call_send", "sid", s.sid, "element", "iq", "action", s.action(), "written", written, "err", err)
		return written
	}
	if !sess.SMEnabled() {
		payload = &firstRead{r: payload, f: mark}
	}
	hook := func(err error) { c.r.call.push(func() { c.callIQDone(s, err) }) }
	err := sess.SendIQRouted(ctx, payload, stanza.IQ{To: s.to, Type: stanza.SetIQ}, hook)
	written := err == nil || isClosed(wrote)
	c.log.Debug("call iq sent", "event", "call_send", "sid", s.sid, "element", "iq", "action", s.action(), "written", written, "err", err)
	return written
}

func isClosed(ch chan struct{}) bool {
	select {
	case <-ch:
		return true
	default:
		return false
	}
}

func (c *Client) callIQDone(s callSend, err error) {
	if s.xfer {
		c.xferIQDone(s, err)
		return
	}
	c.log.Debug("call iq done", "event", "call_iq", "sid", s.sid, "action", s.action(), "err", err)
	if err == nil {
		c.restartAcked(s)
		return
	}
	var se stanza.Error
	if errors.As(err, &se) && se.App == jingle.CondTieBreak {
		c.tieBroken(s)
		return
	}
	if s.soft {
		c.log.Debug("call iq failed", "event", "call_iq_failed", "sid", s.sid, "action", s.j.Action, "fatal", false, "err", err)
		return
	}
	if !errors.As(err, &se) {

		return
	}
	reason, text := errReason(se)
	c.callFailed(s, reason, text)
}

func errReason(se stanza.Error) (CallReason, string) {
	switch se.Condition {
	case stanza.ServiceUnavailable, stanza.RecipientUnavailable, stanza.RemoteServerNotFound, stanza.RemoteServerTimeout:
		return ReasonConnectivityError, string(se.Condition)
	}
	return ReasonFailedApplication, string(se.Condition)
}

func (c *Client) callFailed(s callSend, reason CallReason, text string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	cl := c.calls[s.sid]
	if cl == nil {
		c.log.Debug("call send failed, call already ended", "event", "call_send_failed", "sid", s.sid)
		return
	}
	c.callEmit(cl, c.dropCall(cl, CallEndedByLocal, reason, text))
}

type firstRead struct {
	r xml.TokenReader
	f func()
}

func (f *firstRead) Token() (xml.Token, error) {
	f.f()
	return f.r.Token()
}
