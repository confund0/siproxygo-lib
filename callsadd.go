// SPDX-License-Identifier: AGPL-3.0-only

package bisat

import (
	"fmt"
	"slices"

	"github.com/confund0/siproxygo-lib/internal/jingle"
	"github.com/confund0/siproxygo-lib/internal/xmpp/stanza"
)

func named(name string) func(jingle.Content) bool {
	return func(ct jingle.Content) bool { return ct.Name == name }
}

func contentNames(cs []jingle.Content) []string {
	ns := make([]string, len(cs))
	for i, ct := range cs {
		ns[i] = ct.Name
	}
	return ns
}

func without(j *jingle.Jingle, ns []string) *jingle.Jingle {
	cp := cloneSession(j)
	cp.Contents = slices.DeleteFunc(cp.Contents, func(ct jingle.Content) bool { return slices.Contains(ns, ct.Name) })
	return cp
}

func stub(ct jingle.Content) jingle.Content {
	s := jingle.Content{Creator: ct.Creator, Name: ct.Name, Senders: ct.Senders, Transport: &jingle.ICEUDPTransport{}}
	if ct.Description != nil {
		s.Description = &jingle.RTPDescription{Media: ct.Description.Media}
	}
	return s
}

func fakeAnswer(cs []jingle.Content) []jingle.Content {
	out := make([]jingle.Content, len(cs))
	for i, ct := range cs {
		out[i] = jingle.Content{Creator: ct.Creator, Name: ct.Name, Senders: jingle.SendersNone, Description: ct.Description}
	}
	return out
}

func mergeContents(base *jingle.Jingle, add []jingle.Content, g *jingle.Group) *jingle.Jingle {
	j := cloneSession(base)
	var first *jingle.ICEUDPTransport
	if k := slices.IndexFunc(base.Contents, func(ct jingle.Content) bool { return ct.Transport != nil }); k >= 0 {
		first = base.Contents[k].Transport
	}
	for _, ct := range add {
		var tr jingle.ICEUDPTransport
		if ct.Transport != nil {
			tr = *ct.Transport
		}
		tr.Candidates = nil
		if first != nil && (tr.Ufrag == "" || tr.Pwd == "") {
			tr.Ufrag, tr.Pwd = first.Ufrag, first.Pwd
		}
		if first != nil && tr.Fingerprint == nil {
			tr.Fingerprint = first.Fingerprint
		}
		ct.Transport = &tr
		if k := slices.IndexFunc(j.Contents, named(ct.Name)); k >= 0 {
			j.Contents[k] = ct
		} else {
			j.Contents = append(j.Contents, ct)
		}
		if g == nil {
			if base := j.Group; base != nil && !slices.ContainsFunc(base.Contents, func(gc jingle.GroupContent) bool { return gc.Name == ct.Name }) {
				cp := *base
				cp.Contents = append(slices.Clone(base.Contents), jingle.GroupContent{Name: ct.Name})
				j.Group = &cp
			}
		}
	}
	if g != nil {
		j.Group = g
	}
	return j
}

func goneInactive(remote *jingle.Jingle, fake, ns []jingle.Content) (*jingle.Jingle, []string) {
	return mergeContents(remote, fakeAnswer(fake), nil), contentNames(ns)
}

func sameAdd(a, b []jingle.Content) bool {
	if len(a) != len(b) {
		return false
	}
	media := func(ct jingle.Content) string {
		if ct.Description == nil {
			return ""
		}
		return ct.Description.Media
	}
	senders := func(ct jingle.Content) jingle.Senders {
		if ct.Senders == "" {
			return jingle.SendersBoth
		}
		return ct.Senders
	}
	for _, x := range a {
		i := slices.IndexFunc(b, named(x.Name))
		if i < 0 {
			return false
		}
		y := b[i]
		if media(x) != media(y) || senders(x) != senders(y) {
			return false
		}
	}
	return true
}

func matchesAdd(a, b []jingle.Content) bool {
	if len(a) != len(b) {
		return false
	}
	media := func(ct jingle.Content) string {
		if ct.Description == nil {
			return ""
		}
		return ct.Description.Media
	}
	for _, x := range a {
		i := slices.IndexFunc(b, named(x.Name))
		if i < 0 {
			return false
		}
		y := b[i]
		if media(x) != media(y) {
			return false
		}
		if x.Senders != "" && y.Senders != "" && x.Senders != y.Senders {
			return false
		}
	}
	return true
}

func inSession(cl *call, name string) bool {
	return cl.remote != nil && slices.ContainsFunc(cl.remote.Contents, named(name)) && !slices.Contains(cl.gone, name)
}

func (c *Client) candidateEvents(cl *call, j *jingle.Jingle, cs []jingle.Content) []Event {
	var evs []Event
	for _, ct := range cs {
		i := slices.IndexFunc(j.Contents, named(ct.Name))
		if i < 0 || ct.Transport == nil {
			continue
		}
		for _, jc := range ct.Transport.Candidates {
			s, err := jc.SDP()
			if err != nil {
				c.log.Debug("call candidate skipped", "event", "call_candidate_skipped", "sid", cl.sid, "reason", "candidate", "err", err)
				continue
			}
			evs = append(evs, CallCandidate{SID: cl.sid, Candidate: ICECandidate{Candidate: s, Mid: ct.Name, MLineIndex: i, Ufrag: ct.Transport.Ufrag}})
		}
	}
	return evs
}

func (c *Client) AcceptContentAdd(sid string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	cl, err := c.callFor(sid)
	if err != nil {
		return fmt.Errorf("bisat: accept content add: %w", err)
	}
	if cl.peerAdd == nil {
		return fmt.Errorf("bisat: accept content add: %w", ErrCallState)
	}
	evs, err := c.acceptAdd(cl)
	if err != nil {
		return fmt.Errorf("bisat: accept content add: %w", err)
	}
	c.callEmit(cl, evs...)
	return nil
}

func (c *Client) acceptAdd(cl *call) ([]Event, error) {
	add := cl.peerAdd
	remote := mergeContents(cl.remote, add.Contents, add.Group)
	sdp, err := c.sessionSDP(cl, remote, peerSetup(cl))
	if err != nil {
		return nil, err
	}
	ns := contentNames(add.Contents)
	cl.remote, cl.peerAdd, cl.peerOffer, cl.owed = remote, nil, RenegotiateContentAdd, ns
	cl.gone = slices.DeleteFunc(cl.gone, func(n string) bool { return slices.Contains(ns, n) })
	c.log.Debug("call renegotiation received", "event", "call_reneg_recv", "sid", cl.sid, "kind", RenegotiateContentAdd, "offer", true)
	evs := []Event{CallRenegotiate{SID: cl.sid, SDP: sdp, Offer: true, Kind: RenegotiateContentAdd, Media: activeMedia(cl)}}
	return append(evs, c.candidateEvents(cl, remote, add.Contents)...), nil
}

func (c *Client) RejectContentAdd(sid string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	cl, err := c.callFor(sid)
	if err != nil {
		return fmt.Errorf("bisat: reject content add: %w", err)
	}
	if _, ok := c.callSelf(sid); !ok {
		return fmt.Errorf("bisat: reject content add: %w", ErrNotConnected)
	}
	if cl.peerAdd == nil {
		return fmt.Errorf("bisat: reject content add: %w", ErrCallState)
	}

	rej := &jingle.Jingle{Action: jingle.ActionContentReject, SID: sid}
	for _, ct := range cl.peerAdd.Contents {
		rej.Contents = append(rej.Contents, stub(ct))
	}
	cl.peerAdd = nil
	c.log.Debug("jingle content rejected", "event", "jingle_content_reject", "sid", sid, "n", len(rej.Contents))
	c.queueCall(callSend{sid: sid, to: cl.peer, j: rej, soft: true})
	return nil
}

func (c *Client) answerAdd(cl *call, j *jingle.Jingle) ([]callSend, error) {
	var mods, acc, rej, failed []jingle.Content
	for _, name := range cl.owed {
		k := slices.IndexFunc(cl.remote.Contents, named(name))
		if k < 0 {
			continue
		}
		offered := cl.remote.Contents[k]
		i := slices.IndexFunc(j.Contents, named(name))
		if i < 0 {

			failed = append(failed, stub(offered))
			continue
		}
		ct := j.Contents[i]
		want := offered.Senders
		if want == "" {
			want = jingle.SendersBoth
		}
		switch ct.Senders {
		case jingle.SendersNone:
			rej = append(rej, stub(offered))
			continue
		case want:
		case peerRole(cl):

			mods = append(mods, jingle.Content{Creator: offered.Creator, Name: name, Senders: ct.Senders})
		default:
			return nil, fmt.Errorf("media section %q would only send", name)
		}
		tr := *ct.Transport
		tr.Candidates = nil
		acc = append(acc, jingle.Content{Creator: offered.Creator, Name: name, Senders: ct.Senders, Description: ct.Description, Transport: &tr})
	}
	remote := cloneSession(cl.remote)
	for _, m := range mods {
		remote.Contents[slices.IndexFunc(remote.Contents, named(m.Name))].Senders = m.Senders
	}
	for _, ct := range slices.Concat(rej, failed) {
		remote.Contents[slices.IndexFunc(remote.Contents, named(ct.Name))].Senders = jingle.SendersNone
		cl.gone = append(cl.gone, ct.Name)
	}
	cl.remote = remote
	c.log.Debug("call content-add answered", "event", "call_add_answer", "sid", cl.sid, "accept", len(acc), "modify", len(mods), "reject", len(rej), "failed", len(failed))
	var sends []callSend
	if len(mods) > 0 {
		sends = append(sends, callSend{sid: cl.sid, to: cl.peer, j: &jingle.Jingle{Action: jingle.ActionContentModify, SID: cl.sid, Contents: mods}, soft: true})
	}
	if len(acc) > 0 {
		sends = append(sends, callSend{sid: cl.sid, to: cl.peer, j: &jingle.Jingle{Action: jingle.ActionContentAccept, SID: cl.sid, Contents: acc, Group: j.Group}})
	}
	if len(rej) > 0 {
		sends = append(sends, callSend{sid: cl.sid, to: cl.peer, j: &jingle.Jingle{Action: jingle.ActionContentReject, SID: cl.sid, Contents: rej}, soft: true})
	}
	if len(failed) > 0 {
		sends = append(sends, callSend{sid: cl.sid, to: cl.peer, soft: true, j: &jingle.Jingle{Action: jingle.ActionContentReject, SID: cl.sid,
			Contents: failed, Reason: &jingle.Reason{Condition: string(ReasonFailedApplication)}}})
	}
	return sends, nil
}

func (c *Client) contentAdd(cl *call, j *jingle.Jingle) *stanza.Error {
	if cl.state != callActive || cl.peerAdd != nil || len(cl.owed) > 0 || cl.peerOffer != "" {
		return c.outOfOrder(j)
	}
	if len(j.Contents) == 0 || slices.ContainsFunc(j.Contents, func(ct jingle.Content) bool { return ct.Description == nil || ct.Transport == nil }) {
		c.log.Debug("jingle content-add bad", "event", "jingle_add_bad", "sid", cl.sid, "reason", "content")
		return &stanza.Error{Type: stanza.Cancel, Condition: stanza.BadRequest}
	}
	if slices.ContainsFunc(j.Contents, func(ct jingle.Content) bool { return inSession(cl, ct.Name) }) {

		c.log.Debug("jingle content-add of a known content", "event", "jingle_add_duplicate", "sid", cl.sid)
		c.queueTerminate(cl, ReasonFailedApplication)
		c.callLater(cl, c.dropCall(cl, CallEndedByLocal, ReasonFailedApplication, ""))
		return nil
	}

	if _, err := c.sessionSDP(cl, mergeContents(cl.remote, j.Contents, j.Group), peerSetup(cl)); err != nil {
		c.log.Debug("jingle content-add bad", "event", "jingle_add_bad", "sid", cl.sid, "err", err)
		return &stanza.Error{Type: stanza.Cancel, Condition: stanza.BadRequest}
	}
	ours := cl.reneg != nil && cl.reneg.kind == RenegotiateContentAdd
	same := ours && sameAdd(cl.reneg.add, j.Contents)
	if ours && !same {

		rej := &jingle.Jingle{Action: jingle.ActionContentReject, SID: cl.sid}
		for _, ct := range j.Contents {
			rej.Contents = append(rej.Contents, stub(ct))
		}
		c.log.Debug("jingle content-add rejected", "event", "jingle_add_reject", "sid", cl.sid, "reason", "add_pending")
		c.queueCall(callSend{sid: cl.sid, to: cl.peer, j: rej, soft: true})
		return nil
	}
	if se := c.glare(cl); se != nil {
		return se
	}
	cl.peerAdd = j
	if same {

		evs, err := c.acceptAdd(cl)
		if err != nil {
			return &stanza.Error{Type: stanza.Cancel, Condition: stanza.BadRequest}
		}
		for _, e := range evs {
			c.callLater(cl, e)
		}
		return nil
	}
	c.log.Debug("call content-add received", "event", "call_add_recv", "sid", cl.sid, "n", len(j.Contents))
	c.callLater(cl, CallContentAdd{SID: cl.sid, Media: contentMedia(j), Mids: contentNames(j.Contents)})
	return nil
}

func (c *Client) contentAnswer(cl *call, j *jingle.Jingle) *stanza.Error {
	if cl.reneg == nil || cl.reneg.kind != RenegotiateContentAdd || !matchesAdd(cl.reneg.add, j.Contents) {
		if len(cl.lostAdd) > 0 && matchesAdd(cl.lostAdd, j.Contents) {
			return c.lostAddAnswer(cl, j)
		}
		return c.outOfOrder(j)
	}
	add := cl.reneg.add
	var cts []jingle.Content
	if j.Action == jingle.ActionContentReject {
		cts = fakeAnswer(add)
	} else {
		cts = slices.Clone(j.Contents)
		for i, ct := range cts {
			if ct.Description == nil {
				c.log.Debug("jingle content answer bad", "event", "jingle_add_answer_bad", "sid", cl.sid, "action", j.Action, "reason", "description")
				return &stanza.Error{Type: stanza.Cancel, Condition: stanza.BadRequest}
			}
			if ct.Senders == "" {

				cts[i].Senders = add[slices.IndexFunc(add, named(ct.Name))].Senders
			}
		}
	}
	remote := mergeContents(cl.remote, cts, j.Group)
	sdp, err := c.sessionSDP(cl, remote, peerSetup(cl))
	if err != nil {
		c.log.Debug("jingle content answer bad", "event", "jingle_add_answer_bad", "sid", cl.sid, "action", j.Action, "err", err)
		return &stanza.Error{Type: stanza.Cancel, Condition: stanza.BadRequest}
	}
	if j.Action == jingle.ActionContentReject {
		ns := contentNames(add)
		cl.local = without(cl.local, ns)
		cl.gone = append(cl.gone, ns...)
	}
	cl.remote, cl.reneg = remote, nil
	c.log.Debug("call renegotiation received", "event", "call_reneg_recv", "sid", cl.sid, "kind", RenegotiateContentAdd, "offer", false, "action", j.Action)
	c.callLater(cl, CallRenegotiate{SID: cl.sid, SDP: sdp, Kind: RenegotiateContentAdd, Media: activeMedia(cl)})
	if j.Action == jingle.ActionContentAccept {
		for _, e := range c.candidateEvents(cl, remote, j.Contents) {
			c.callLater(cl, e)
		}
	}
	return nil
}

func (c *Client) lostAddAnswer(cl *call, j *jingle.Jingle) *stanza.Error {
	add := cl.lostAdd
	cl.lostAdd = nil
	c.log.Debug("call content answer of a lost add", "event", "call_add_lost_answer", "sid", cl.sid, "action", j.Action, "n", len(add))
	if j.Action == jingle.ActionContentReject {
		return nil
	}
	remote, gone := goneInactive(cl.remote, add, add)
	cl.remote = remote
	cl.gone = append(cl.gone, gone...)
	return nil
}

func (c *Client) contentRemove(cl *call, j *jingle.Jingle) *stanza.Error {
	if cl.state != callActive {
		return c.outOfOrder(j)
	}
	if len(j.Contents) == 0 {
		c.log.Debug("jingle content-remove bad", "event", "jingle_remove_bad", "sid", cl.sid, "reason", "no_content")
		return &stanza.Error{Type: stanza.Cancel, Condition: stanza.BadRequest}
	}
	ns := contentNames(j.Contents)
	if add := cl.peerAdd; add != nil && !slices.ContainsFunc(ns, func(n string) bool { return !slices.ContainsFunc(add.Contents, named(n)) }) {
		w := CallContentAdd{SID: cl.sid, Mids: ns, Withdrawn: true}
		for _, n := range ns {

			w.Media = append(w.Media, add.Contents[slices.IndexFunc(add.Contents, named(n))].Description.Media)
		}
		rest := without(add, ns)
		cl.peerAdd = rest
		if len(rest.Contents) == 0 {
			cl.peerAdd = nil
		}
		c.log.Debug("call content-add withdrawn", "event", "call_add_withdrawn", "sid", cl.sid, "n", len(ns))
		c.callLater(cl, w)
		return nil
	}
	if len(cl.owed) > 0 && !slices.ContainsFunc(ns, func(n string) bool { return !slices.Contains(cl.owed, n) }) {

		w := CallContentAdd{SID: cl.sid, Mids: ns, Withdrawn: true}
		remote := cloneSession(cl.remote)
		for _, n := range ns {
			k := slices.IndexFunc(remote.Contents, named(n))
			w.Media = append(w.Media, remote.Contents[k].Description.Media)
			remote.Contents[k].Senders = jingle.SendersNone
		}
		cl.remote = remote
		cl.gone = append(cl.gone, ns...)
		cl.owed = slices.DeleteFunc(cl.owed, func(n string) bool { return slices.Contains(ns, n) })
		c.log.Debug("call content-add withdrawn", "event", "call_add_withdrawn", "sid", cl.sid, "n", len(ns))
		c.callLater(cl, w)
		return nil
	}
	if cl.reneg != nil {

		return c.outOfOrder(j)
	}
	for _, n := range ns {
		if !inSession(cl, n) {
			c.log.Debug("jingle content unknown", "event", "jingle_content_unknown", "sid", cl.sid, "action", j.Action, "name", n)
			return &stanza.Error{Type: stanza.Cancel, Condition: stanza.ItemNotFound}
		}
	}
	if !slices.ContainsFunc(cl.remote.Contents, func(ct jingle.Content) bool { return inSession(cl, ct.Name) && !slices.Contains(ns, ct.Name) }) {
		c.log.Debug("jingle content-remove of the last content", "event", "jingle_remove_last", "sid", cl.sid)
		c.queueTerminate(cl, ReasonSuccess)
		c.callLater(cl, c.dropCall(cl, CallEndedByPeer, ReasonSuccess, ""))
		return nil
	}
	remote := cloneSession(cl.remote)
	for i, ct := range remote.Contents {
		if slices.Contains(ns, ct.Name) {
			remote.Contents[i].Senders = jingle.SendersNone
		}
	}
	sdp, err := c.sessionSDP(cl, remote, peerSetup(cl))
	if err != nil {
		c.log.Debug("jingle content-remove bad", "event", "jingle_remove_bad", "sid", cl.sid, "err", err)
		return &stanza.Error{Type: stanza.Cancel, Condition: stanza.BadRequest}
	}
	cl.remote, cl.peerOffer = remote, RenegotiateContentRemove
	cl.gone = append(cl.gone, ns...)
	cl.owed = slices.DeleteFunc(cl.owed, func(n string) bool { return slices.Contains(ns, n) })
	c.log.Debug("call renegotiation received", "event", "call_reneg_recv", "sid", cl.sid, "kind", RenegotiateContentRemove, "offer", true)
	c.callLater(cl, CallRenegotiate{SID: cl.sid, SDP: sdp, Offer: true, Kind: RenegotiateContentRemove, Media: activeMedia(cl)})
	return nil
}

func (c *Client) modifyPendingAdd(cl *call, j *jingle.Jingle) bool {
	if cl.reneg == nil || cl.reneg.kind != RenegotiateContentAdd || len(j.Contents) == 0 {
		return false
	}
	add := slices.Clone(cl.reneg.add)
	for _, ct := range j.Contents {
		k := slices.IndexFunc(add, named(ct.Name))
		if k < 0 {
			return false
		}
		add[k].Senders = ct.Senders
	}
	cl.reneg.add = add
	c.log.Debug("call content-add modified", "event", "call_add_modified", "sid", cl.sid, "n", len(j.Contents))
	return true
}
