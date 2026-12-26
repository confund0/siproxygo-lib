// SPDX-License-Identifier: AGPL-3.0-only

package bisat

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestCall_ResumeQueuesAnswerAndRestart(t *testing.T) {
	t.Parallel()
	srv := newSMServer(t)
	accepts := make(chan string, 4)
	tinfos := make(chan string, 4)
	srv.iq = func(inner string) (string, string) {
		switch {
		case strings.Contains(inner, "session-accept"):
			accepts <- inner
			return "result", ""
		case strings.Contains(inner, "transport-info"):
			tinfos <- inner
			return "result", ""
		}
		return "", ""
	}
	c, ch := smClient(t, testConfig(), srv)
	smConnect(t, c, srv)
	waitConnected(t, ch)
	self := c.BoundJID()

	sid := newCallSID()
	srv.toClient(t, jmiFrom(callPeerJID, proposeEl(sid, "audio")))
	eventOf(t, ch, func(e CallIncoming) bool { return e.SID == sid })
	if err := c.AcceptCall(sid); err != nil {
		t.Fatal(err)
	}
	srv.toClient(t, peerSet(t, "ini-"+sid, peerOffer(t, sid)))
	eventOf(t, ch, func(e CallOffer) bool { return e.SID == sid })

	c.NetworkChanged(false)
	srv.drop()
	eventOf(t, ch, func(e StateChanged) bool { return e.State == StateDisconnected })
	if err := c.AnswerCall(sid, fixture(t, "call-answer.sdp")); err != nil {
		t.Fatalf("AnswerCall in the window: %v", err)
	}
	c.NetworkChanged(true)
	if evs := waitConnected(t, ch); !evs[len(evs)-1].(StateChanged).Resumed {
		t.Fatal("want a resumed session")
	}
	select {
	case in := <-accepts:
		if !strings.Contains(in, `responder="`+self+`"`) {
			t.Fatalf("session-accept %.160s, want responder %s", in, self)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no session-accept on the resumed stream")
	}

	c.NetworkChanged(false)
	srv.drop()
	eventOf(t, ch, func(e StateChanged) bool { return e.State == StateDisconnected })
	if err := c.RenegotiateCall(sid, editSDP(fixture(t, "call-answer.sdp"), "newa", "")); err != nil {
		t.Fatalf("RenegotiateCall in the window: %v", err)
	}
	c.NetworkChanged(true)
	if evs := waitConnected(t, ch); !evs[len(evs)-1].(StateChanged).Resumed {
		t.Fatal("want a resumed session")
	}
	select {
	case in := <-tinfos:
		if !strings.Contains(in, `ufrag="newa"`) || strings.Contains(in, "candidate") {
			t.Fatalf("transport-info %.160s, want ufrag newa and no candidate", in)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no transport-info on the resumed stream")
	}
}

func TestCall_ResumeFailsEndsQueuedCall(t *testing.T) {
	t.Parallel()
	srv := newSMServer(t)
	tinfos := make(chan string, 4)
	srv.iq = func(inner string) (string, string) {
		if strings.Contains(inner, "transport-info") {
			tinfos <- inner
			return "result", ""
		}
		return "", ""
	}
	c, ch := smClient(t, testConfig(), srv)
	smConnect(t, c, srv)
	waitConnected(t, ch)

	sid := newCallSID()
	srv.toClient(t, jmiFrom(callPeerJID, proposeEl(sid, "audio")))
	eventOf(t, ch, func(e CallIncoming) bool { return e.SID == sid })
	if err := c.AcceptCall(sid); err != nil {
		t.Fatal(err)
	}
	srv.toClient(t, peerSet(t, "ini-"+sid, peerOffer(t, sid)))
	eventOf(t, ch, func(e CallOffer) bool { return e.SID == sid })
	if err := c.AnswerCall(sid, fixture(t, "call-answer.sdp")); err != nil {
		t.Fatal(err)
	}

	srv.mu.Lock()
	srv.failResume = true
	srv.mu.Unlock()
	c.NetworkChanged(false)
	srv.drop()
	eventOf(t, ch, func(e StateChanged) bool { return e.State == StateDisconnected })
	if err := c.RenegotiateCall(sid, editSDP(fixture(t, "call-answer.sdp"), "newa", "")); err != nil {
		t.Fatalf("RenegotiateCall in the window: %v", err)
	}
	c.NetworkChanged(true)
	evs := waitConnected(t, ch)
	if evs[len(evs)-1].(StateChanged).Resumed {
		t.Fatal("want a new session, not a resume")
	}

	isEnd := func(e CallEnded) bool { return e.SID == sid }
	var ce CallEnded
	if i := slices.IndexFunc(evs, func(e Event) bool { c, ok := e.(CallEnded); return ok && isEnd(c) }); i >= 0 {
		ce = evs[i].(CallEnded)
	} else {
		ce = eventOf(t, ch, isEnd)
	}
	if ce.Reason != ReasonConnectivityError || ce.By != CallEndedByLocal {
		t.Fatalf("got %+v, want CallEnded %s connectivity-error by local", ce, sid)
	}
	select {
	case in := <-tinfos:
		t.Fatalf("transport-info on the new session: %.160s", in)
	case <-time.After(300 * time.Millisecond):
	}
	if err := c.RenegotiateCall(sid, editSDP(fixture(t, "call-answer.sdp"), "newb", "")); !errors.Is(err, ErrNotFound) {
		t.Fatalf("RenegotiateCall after the dropped call: %v, want ErrNotFound", err)
	}
}

func TestCall_CloseWhileHeldNotConnected(t *testing.T) {
	t.Parallel()
	srv := newSMServer(t)
	c, ch := smClient(t, testConfig(), srv)
	smConnect(t, c, srv)
	waitConnected(t, ch)

	c.NetworkChanged(false)
	srv.drop()
	eventOf(t, ch, func(e StateChanged) bool { return e.State == StateDisconnected })

	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	if sid, err := c.Call("bob@example.net", []string{"audio"}, ""); !errors.Is(err, ErrNotConnected) {
		t.Fatalf("Call after Close: sid %q, err %v, want ErrNotConnected", sid, err)
	}

	els := smConnect(t, c, srv)
	if hasElement(els, "resume") || !hasElement(els, "enable") {
		t.Fatalf("Connect after Close: elements %v, want <enable/> and no <resume/>", names(els))
	}
}

func TestXEP0198_5_CallIQReplyAfterResume(t *testing.T) {
	t.Parallel()
	setup := func(t *testing.T) (c *Client, ch chan Event, srv *smServer, tinfos chan string, sid, id string) {
		srv = newSMServer(t)
		tinfos = make(chan string, 4)
		srv.iq = func(inner string) (string, string) {
			switch {
			case strings.Contains(inner, "session-accept"):
				return "result", ""
			case strings.Contains(inner, "transport-info") && strings.Contains(inner, "candidate"):
				tinfos <- inner
				return "result", ""
			case strings.Contains(inner, "transport-info"):

				return "-", ""
			}
			return "", ""
		}
		c, ch = smClient(t, testConfig(), srv)
		smConnect(t, c, srv)
		waitConnected(t, ch)

		sid = newCallSID()
		srv.toClient(t, jmiFrom(callPeerJID, proposeEl(sid, "audio")))
		eventOf(t, ch, func(e CallIncoming) bool { return e.SID == sid })
		if err := c.AcceptCall(sid); err != nil {
			t.Fatal(err)
		}
		srv.toClient(t, peerSet(t, "ini-"+sid, peerOffer(t, sid)))
		eventOf(t, ch, func(e CallOffer) bool { return e.SID == sid })
		if err := c.AnswerCall(sid, fixture(t, "call-answer.sdp")); err != nil {
			t.Fatal(err)
		}

		if err := c.RenegotiateCall(sid, editSDP(fixture(t, "call-answer.sdp"), "newa", "")); err != nil {
			t.Fatalf("RenegotiateCall: %v", err)
		}
		if err := c.AddCallCandidate(sid, ICECandidate{Candidate: candidateSDP("192.0.2.7"), Mid: "0", Ufrag: "newa"}); err != nil {
			t.Fatalf("AddCallCandidate: %v", err)
		}
		select {
		case id = <-srv.unanswered:
		case <-time.After(5 * time.Second):
			t.Fatal("no unanswered restart IQ")
		}

		c.NetworkChanged(false)
		srv.drop()
		eventOf(t, ch, func(e StateChanged) bool { return e.State == StateDisconnected })
		c.NetworkChanged(true)
		if evs := waitConnected(t, ch); !evs[len(evs)-1].(StateChanged).Resumed {
			t.Fatal("want a resumed session")
		}
		return c, ch, srv, tinfos, sid, id
	}

	t.Run("result", func(t *testing.T) {
		_, _, srv, tinfos, _, id := setup(t)
		srv.toClient(t, `<iq type='result' id='`+id+`' from='`+callPeerJID+`'/>`)
		select {
		case in := <-tinfos:
			if !strings.Contains(in, `ufrag="newa"`) || !strings.Contains(in, "candidate") {
				t.Fatalf("transport-info %.160s, want ufrag newa and a candidate", in)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("no candidate transport-info after the resume")
		}
	})
	t.Run("error", func(t *testing.T) {
		_, ch, srv, _, sid, id := setup(t)
		srv.toClient(t, `<iq type='error' id='`+id+`' from='`+callPeerJID+`'><error type='cancel'>`+
			`<item-not-found xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'/></error></iq>`)
		e := eventOf(t, ch, func(e CallEnded) bool { return e.SID == sid })
		if e.Reason != ReasonFailedApplication || e.By != CallEndedByLocal {
			t.Fatalf("got %+v, want CallEnded %s failed-application by local", e, sid)
		}
	})
}

func TestCall_NotConnectedNoResume(t *testing.T) {
	t.Parallel()
	p := newCallPeer(t)
	sid, _ := p.active()
	p.c.mu.Lock()
	sess := p.c.sess
	p.c.sess = nil
	p.c.mu.Unlock()
	t.Cleanup(func() {
		p.c.mu.Lock()
		p.c.sess = sess
		p.c.mu.Unlock()
	})
	if err := p.c.SendCallInfo(sid, CallInfoMute, "audio"); !errors.Is(err, ErrNotConnected) {
		t.Fatalf("SendCallInfo: %v, want ErrNotConnected", err)
	}
	if err := p.c.RenegotiateCall(sid, fixture(t, "call-answer.sdp")); !errors.Is(err, ErrNotConnected) {
		t.Fatalf("RenegotiateCall: %v, want ErrNotConnected", err)
	}
	if err := p.c.AnswerRenegotiation(sid, fixture(t, "call-offer.sdp")); !errors.Is(err, ErrNotConnected) {
		t.Fatalf("AnswerRenegotiation: %v, want ErrNotConnected", err)
	}
	if err := p.c.RejectContentAdd(sid); !errors.Is(err, ErrNotConnected) {
		t.Fatalf("RejectContentAdd: %v, want ErrNotConnected", err)
	}
	if _, err := p.c.Call("bob@example.net", []string{"audio"}, ""); !errors.Is(err, ErrNotConnected) {
		t.Fatalf("Call: %v, want ErrNotConnected", err)
	}
}
