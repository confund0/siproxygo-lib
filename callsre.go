// SPDX-License-Identifier: AGPL-3.0-only

package bisat

import (
	"errors"
	"fmt"
	"slices"

	"github.com/confund0/siproxygo-lib/internal/jingle"
	"github.com/confund0/siproxygo-lib/internal/xmpp/stanza"
)

type renegotiation struct {
	kind  RenegotiateKind
	j     *jingle.Jingle
	local *jingle.Jingle
	add   []jingle.Content
}

func (cl *call) contents() []jingle.Content {
	if cl.remote != nil {
		return cl.remote.Contents
	}
	if cl.local != nil {
		return cl.local.Contents
	}
	return nil
}

func ourRole(cl *call) jingle.Senders {
	if cl.outgoing {
		return jingle.SendersInitiator
	}
	return jingle.SendersResponder
}

func peerRole(cl *call) jingle.Senders {
	if cl.outgoing {
		return jingle.SendersResponder
	}
	return jingle.SendersInitiator
}

func sends(s, p jingle.Senders) bool {
	return s == "" || s == jingle.SendersBoth || s == p
}

func setupOf(j *jingle.Jingle) string {
	if j == nil {
		return ""
	}
	for _, ct := range j.Contents {
		if ct.Transport != nil && ct.Transport.Fingerprint != nil {
			return ct.Transport.Fingerprint.Setup
		}
	}
	return ""
}

func peerSetup(cl *call) string {
	if cl.outgoing {
		if s := setupOf(cl.accept); s == "passive" {
			return s
		}

		return "active"
	}
	if s := setupOf(cl.offer); s == "active" || s == "passive" {
		return s
	}
	if setupOf(cl.accept) == "passive" {
		return "active"
	}
	return "passive"
}

func cloneSession(j *jingle.Jingle) *jingle.Jingle {
	cp := *j
	cp.Contents = slices.Clone(j.Contents)
	return &cp
}

func (c *Client) sessionSDP(cl *call, j *jingle.Jingle, setup string) (string, error) {
	cp := cloneSession(j)
	for i, ct := range cp.Contents {
		if ct.Transport == nil {
			continue
		}
		tr := *ct.Transport
		tr.Candidates = nil
		if tr.Fingerprint != nil {
			fp := *tr.Fingerprint
			fp.Setup = setup
			tr.Fingerprint = &fp
		}
		cp.Contents[i].Transport = &tr
	}
	return jingle.ToSDPAs(c.log, cp, setup == "actpass", peerRole(cl))
}

func (c *Client) localFromSDP(cl *call, sdp string, offer *jingle.Jingle) (*jingle.Jingle, error) {
	j, err := jingle.FromSDPAs(c.log, sdp, offer, ourRole(cl))
	if err != nil {
		return nil, err
	}
	c.hideSessionCandidates(cl.sid, j)
	known := cl.contents()
	for i, ct := range j.Contents {
		j.Contents[i].Creator = string(ourRole(cl))
		if k := slices.IndexFunc(known, func(o jingle.Content) bool { return o.Name == ct.Name }); k >= 0 {
			j.Contents[i].Creator = known[k].Creator
		}
	}
	return j, nil
}

func (c *Client) RenegotiateCall(sid, offer string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	cl, err := c.callFor(sid)
	if err != nil {
		return fmt.Errorf("bisat: renegotiate call: %w", err)
	}
	if _, ok := c.callSelf(sid); !ok {
		return fmt.Errorf("bisat: renegotiate call: %w", ErrNotConnected)
	}
	if cl.state != callActive || cl.reneg != nil && cl.reneg.kind != RenegotiateContentAdd || cl.peerAdd != nil || len(cl.owed) > 0 {
		return fmt.Errorf("bisat: renegotiate call: %w", ErrCallState)
	}
	j, err := c.localFromSDP(cl, offer, nil)
	if err != nil {
		return fmt.Errorf("bisat: renegotiate call: %w: %w", err, ErrInvalidArgument)
	}

	j.Contents = slices.DeleteFunc(j.Contents, func(ct jingle.Content) bool {
		skip := ct.Senders == jingle.SendersNone && !slices.ContainsFunc(cl.local.Contents, named(ct.Name))
		if skip {
			c.log.Debug("call section skipped", "event", "call_section_skipped", "sid", sid, "mid", ct.Name)
		}
		return skip
	})
	kind, cts, err := renegDiff(cl, j)
	if err != nil {
		return fmt.Errorf("bisat: renegotiate call: %w: %w", err, ErrInvalidArgument)
	}
	if cl.reneg != nil && kind != RenegotiateContentRemove {

		return fmt.Errorf("bisat: renegotiate call: %w", ErrCallState)
	}
	c.log.Debug("call renegotiation sent", "event", "call_reneg_send", "sid", sid, "kind", kind)
	switch kind {
	case RenegotiateICERestart:

		r := &jingle.Jingle{Action: jingle.ActionTransportInfo, SID: sid}
		for _, ct := range j.Contents {
			r.Contents = append(r.Contents, jingle.Content{Creator: ct.Creator, Name: ct.Name,
				Transport: &jingle.ICEUDPTransport{Ufrag: ct.Transport.Ufrag, Pwd: ct.Transport.Pwd}})
		}

		cl.reneg, cl.lostAdd = &renegotiation{kind: kind, j: r, local: j}, nil
		c.queueCall(callSend{sid: sid, to: cl.peer, j: r})
		return nil
	case RenegotiateContentAdd:

		add := &jingle.Jingle{Action: jingle.ActionContentAdd, SID: sid, Contents: cts, Group: j.Group}
		cl.reneg, cl.lostAdd = &renegotiation{kind: kind, j: add, add: cts}, nil
		cl.local = j
		c.queueCall(callSend{sid: sid, to: cl.peer, j: add})
		return nil
	case RenegotiateContentRemove:

		remote, gone := goneInactive(cl.remote, cl.reneg.add, cts)
		sdp, err := c.sessionSDP(cl, remote, peerSetup(cl))
		if err != nil {
			return fmt.Errorf("bisat: renegotiate call: %w", err)
		}
		rm := &jingle.Jingle{Action: jingle.ActionContentRemove, SID: sid, Contents: cts}
		cl.reneg, cl.local, cl.remote = nil, without(j, gone), remote
		cl.gone = append(cl.gone, gone...)
		c.queueCall(callSend{sid: sid, to: cl.peer, j: rm})
		c.callEmit(cl, CallRenegotiate{SID: sid, SDP: sdp, Kind: kind, Media: activeMedia(cl)})
		return nil
	}

	remote := cloneSession(cl.remote)
	for _, m := range cts {
		k := slices.IndexFunc(remote.Contents, named(m.Name))
		if k >= 0 {
			remote.Contents[k].Senders = m.Senders
		}
	}
	sdp, err := c.sessionSDP(cl, remote, peerSetup(cl))
	if err != nil {
		return fmt.Errorf("bisat: renegotiate call: %w", err)
	}
	cl.local, cl.remote = j, remote
	if kind == RenegotiateContentModify {
		mod := &jingle.Jingle{Action: jingle.ActionContentModify, SID: sid, Contents: cts}
		c.queueCall(callSend{sid: sid, to: cl.peer, j: mod, soft: true})
	}
	c.callEmit(cl, CallRenegotiate{SID: sid, SDP: sdp, Kind: kind, Media: activeMedia(cl)})
	c.flushPending(cl)
	return nil
}

func renegDiff(cl *call, j *jingle.Jingle) (RenegotiateKind, []jingle.Content, error) {
	old := cl.local.Contents
	var pending []jingle.Content
	if cl.reneg != nil && cl.reneg.kind == RenegotiateContentAdd {
		pending = cl.reneg.add
	}
	restart := false
	var added, removed, mods []jingle.Content
	for _, ct := range j.Contents {
		k := slices.IndexFunc(old, named(ct.Name))
		if k < 0 {
			added = append(added, ct)
			continue
		}
		o := old[k]
		if slices.ContainsFunc(pending, named(ct.Name)) {
			switch {
			case ct.Senders == jingle.SendersNone:
				removed = append(removed, stub(o))
			case ct.Senders != o.Senders:
				return "", nil, fmt.Errorf("send direction of the pending media section %q changed", ct.Name)
			}
			continue
		}
		if o.Transport == nil || ct.Transport.Ufrag != o.Transport.Ufrag || ct.Transport.Pwd != o.Transport.Pwd {
			restart = true
		}
		if sends(ct.Senders, peerRole(cl)) != sends(o.Senders, peerRole(cl)) {

			return "", nil, fmt.Errorf("the peer's send direction of %q changed", ct.Name)
		}
		if sends(ct.Senders, ourRole(cl)) != sends(o.Senders, ourRole(cl)) {
			mods = append(mods, jingle.Content{Creator: ct.Creator, Name: ct.Name, Senders: ct.Senders})
		}
	}
	for _, o := range old {
		if slices.ContainsFunc(j.Contents, named(o.Name)) {
			continue
		}
		if !slices.ContainsFunc(pending, named(o.Name)) {

			return "", nil, fmt.Errorf("media section %q of the session removed", o.Name)
		}
		removed = append(removed, stub(o))
	}
	if len(removed) > 0 && len(removed) != len(pending) {
		return "", nil, errors.New("only a part of the pending content-add removed")
	}
	kinds := 0
	for _, n := range []bool{restart, len(added) > 0, len(removed) > 0, len(mods) > 0} {
		if n {
			kinds++
		}
	}
	switch {
	case kinds > 1:
		return "", nil, errors.New("two kinds of change at once")
	case restart:
		return RenegotiateICERestart, nil, nil
	case len(added) > 0:
		return RenegotiateContentAdd, added, nil
	case len(removed) > 0:
		return RenegotiateContentRemove, removed, nil
	case len(mods) > 0:
		return RenegotiateContentModify, mods, nil
	}
	return "", nil, nil
}

func (c *Client) AnswerRenegotiation(sid, answer string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	cl, err := c.callFor(sid)
	if err != nil {
		return fmt.Errorf("bisat: answer renegotiation: %w", err)
	}
	if _, ok := c.callSelf(sid); !ok {
		return fmt.Errorf("bisat: answer renegotiation: %w", ErrNotConnected)
	}
	if cl.peerOffer == "" {
		return fmt.Errorf("bisat: answer renegotiation: %w", ErrCallState)
	}
	j, err := c.localFromSDP(cl, answer, cl.remote)
	if err != nil {
		return fmt.Errorf("bisat: answer renegotiation: %w: %w", err, ErrInvalidArgument)
	}
	var sends []callSend
	if len(cl.owed) > 0 {
		if sends, err = c.answerAdd(cl, j); err != nil {
			return fmt.Errorf("bisat: answer renegotiation: %w: %w", err, ErrInvalidArgument)
		}
	}

	j = without(j, cl.gone)
	c.log.Debug("call renegotiation answered", "event", "call_reneg_answer", "sid", sid, "kind", cl.peerOffer)
	cl.local, cl.peerOffer, cl.owed = j, "", nil
	for _, s := range sends {
		c.queueCall(s)
	}
	c.queueSDPCandidates(cl, j)
	c.flushPending(cl)
	return nil
}

func (c *Client) queueSDPCandidates(cl *call, j *jingle.Jingle) {
	ti := &jingle.Jingle{Action: jingle.ActionTransportInfo, SID: cl.sid}
	for _, ct := range j.Contents {
		if ct.Transport == nil || len(ct.Transport.Candidates) == 0 {
			continue
		}
		tr := &jingle.ICEUDPTransport{Ufrag: ct.Transport.Ufrag, Pwd: ct.Transport.Pwd, Candidates: slices.Clone(ct.Transport.Candidates)}
		for i := range tr.Candidates {
			tr.Candidates[i].Generation = max(tr.Candidates[i].Generation, cl.iceGen)
		}
		ti.Contents = append(ti.Contents, jingle.Content{Creator: ct.Creator, Name: ct.Name, Transport: tr})
	}
	if len(ti.Contents) > 0 {
		c.queueCall(callSend{sid: cl.sid, to: cl.peer, j: ti})
	}
}

func (c *Client) flushPending(cl *call) {
	pending := cl.pending
	cl.pending = nil
	for _, p := range pending {
		jc, err := jingle.CandidateFromSDP(p.Candidate)
		i := -1
		if err == nil {
			i = candidateContent(cl.local, p)
		}
		if i < 0 || !localUfrag(cl, i, p, jc) {
			c.log.Debug("call candidate of an old ufrag dropped", "event", "call_candidate_stale", "sid", cl.sid, "mid", p.Mid)
			continue
		}
		kept := c.hideCandidates(cl.sid, []jingle.Candidate{jc})
		if len(kept) == 0 {
			continue
		}
		c.queueTrickle(cl, i, kept[0])
	}
}

func newUfrag(cl *call, j *jingle.Jingle) bool {
	return slices.ContainsFunc(j.Contents, func(ct jingle.Content) bool {
		known := remoteUfrag(cl, ct.Name)
		return ct.Transport != nil && ct.Transport.Ufrag != "" && known != "" && ct.Transport.Ufrag != known &&
			!slices.Contains(cl.oldUfrags, ct.Transport.Ufrag)
	})
}

func hasCandidates(j *jingle.Jingle) bool {
	return slices.ContainsFunc(j.Contents, func(ct jingle.Content) bool {
		return ct.Transport != nil && len(ct.Transport.Candidates) > 0
	})
}

func (c *Client) restartIn(cl *call, j *jingle.Jingle) *stanza.Error {
	answer := cl.reneg != nil && cl.reneg.kind == RenegotiateICERestart && hasCandidates(j)
	remote := cloneSession(cl.remote)
	var olds []string
	for _, ct := range j.Contents {
		k := slices.IndexFunc(remote.Contents, func(o jingle.Content) bool { return o.Name == ct.Name })
		if k < 0 || ct.Transport == nil || ct.Transport.Ufrag == "" {
			continue
		}
		tr := &jingle.ICEUDPTransport{Ufrag: ct.Transport.Ufrag, Pwd: ct.Transport.Pwd}
		if old := remote.Contents[k].Transport; old != nil {
			tr.Fingerprint = old.Fingerprint
			olds = append(olds, old.Ufrag)
		}
		remote.Contents[k].Transport = tr
	}
	setup := peerSetup(cl)
	if !answer {
		setup = "actpass"
	}
	sdp, err := c.sessionSDP(cl, remote, setup)
	if err != nil {
		c.log.Debug("jingle ICE restart bad", "event", "jingle_restart_bad", "sid", cl.sid, "err", err)
		return &stanza.Error{Type: stanza.Cancel, Condition: stanza.BadRequest}
	}
	if answer {
		if cl.reneg.local != nil {

			c.takeRestart(cl)
		}
		cl.reneg = nil
	} else {
		if se := c.glare(cl); se != nil {
			return se
		}
		cl.peerOffer = RenegotiateICERestart
		cl.iceGen++
	}
	cl.remote = remote
	for _, u := range olds {
		if !slices.Contains(cl.oldUfrags, u) {
			cl.oldUfrags = append(cl.oldUfrags, u)
		}
	}
	c.log.Debug("call renegotiation received", "event", "call_reneg_recv", "sid", cl.sid, "kind", RenegotiateICERestart, "offer", !answer)
	c.callLater(cl, CallRenegotiate{SID: cl.sid, SDP: sdp, Offer: !answer, Kind: RenegotiateICERestart, Media: activeMedia(cl)})
	return nil
}

func (c *Client) contentModify(cl *call, j *jingle.Jingle) *stanza.Error {
	if c.modifyPendingAdd(cl, j) {
		return nil
	}
	if cl.state != callActive || cl.reneg != nil {

		return c.outOfOrder(j)
	}
	if len(j.Contents) == 0 {
		return &stanza.Error{Type: stanza.Cancel, Condition: stanza.BadRequest}
	}
	remote := cloneSession(cl.remote)
	for _, ct := range j.Contents {
		k := slices.IndexFunc(remote.Contents, func(o jingle.Content) bool { return o.Name == ct.Name })
		if k < 0 {

			c.log.Debug("jingle content unknown", "event", "jingle_content_unknown", "sid", cl.sid, "action", j.Action, "name", ct.Name)
			return &stanza.Error{Type: stanza.Cancel, Condition: stanza.ItemNotFound}
		}
		remote.Contents[k].Senders = ct.Senders
	}
	sdp, err := c.sessionSDP(cl, remote, peerSetup(cl))
	if err != nil {
		c.log.Debug("jingle content-modify bad", "event", "jingle_modify_bad", "sid", cl.sid, "err", err)
		return &stanza.Error{Type: stanza.Cancel, Condition: stanza.BadRequest}
	}
	cl.remote, cl.peerOffer = remote, RenegotiateContentModify
	c.log.Debug("call renegotiation received", "event", "call_reneg_recv", "sid", cl.sid, "kind", RenegotiateContentModify, "offer", true)
	c.callLater(cl, CallRenegotiate{SID: cl.sid, SDP: sdp, Offer: true, Kind: RenegotiateContentModify, Media: activeMedia(cl)})
	return nil
}

func (c *Client) glare(cl *call) *stanza.Error {
	if cl.reneg == nil {
		return nil
	}
	acked := cl.reneg.kind == RenegotiateICERestart && cl.reneg.local == nil
	won := cl.outgoing || acked
	c.log.Debug("call renegotiation glare", "event", "call_tie_break", "sid", cl.sid, "ours", cl.reneg.kind, "won", won, "acked", acked)
	if won {
		return &stanza.Error{Type: stanza.Cancel, Condition: stanza.Conflict, App: jingle.CondTieBreak}
	}
	add := cl.reneg.add
	c.dropReneg(cl)
	if add != nil {
		cl.lostAdd = slices.Clone(add)
	}
	return nil
}

func (c *Client) dropReneg(cl *call) {
	if cl.reneg.local != nil && len(cl.pending) > 0 {
		c.log.Debug("call candidates of a dropped restart dropped", "event", "call_candidate_stale", "sid", cl.sid, "n", len(cl.pending))
		cl.pending = nil
	}
	if cl.reneg.kind == RenegotiateContentAdd {
		cl.local = without(cl.local, contentNames(cl.reneg.add))
	}
	cl.reneg = nil
}

func (c *Client) restartAcked(s callSend) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if cl := c.calls[s.sid]; cl != nil && cl.reneg != nil && cl.reneg.j == s.j && cl.reneg.local != nil {
		c.log.Debug("call ICE restart acked", "event", "call_restart_acked", "sid", s.sid)
		c.takeRestart(cl)
	}
}

func (c *Client) takeRestart(cl *call) {
	cl.local, cl.reneg.local = cl.reneg.local, nil
	cl.iceGen++
	c.flushPending(cl)
}

func (c *Client) tieBroken(s callSend) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if cl := c.calls[s.sid]; cl != nil && cl.reneg != nil && cl.reneg.j == s.j {
		c.dropReneg(cl)
	}
	c.log.Debug("call change lost a tie-break", "event", "call_tie_break", "sid", s.sid, "action", s.j.Action, "won", false)
}
