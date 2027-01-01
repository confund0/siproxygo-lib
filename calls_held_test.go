// SPDX-License-Identifier: AGPL-3.0-only

package bisat

import (
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func delayEl(stamp string) string {
	return `<delay xmlns="urn:xmpp:delay" from="example.net" stamp="` + stamp + `"/>`
}

func waitPinged(t *testing.T, pinged <-chan struct{}) {
	t.Helper()
	select {
	case <-pinged:
	case <-time.After(5 * time.Second):
		t.Fatal("no ping within 5s")
	}
}

func (p *callPeer) readPing() callStanza {
	p.t.Helper()
	s := p.read()
	if s.XMLName.Local != "iq" || s.Type != "get" || s.To != "" {
		p.t.Fatalf("read %s type %q to %q, want the barrier ping", s.XMLName.Local, s.Type, s.To)
	}
	return s
}

func TestXEP0353_3_3_CatchupStillActive(t *testing.T) {
	t.Parallel()
	p := newCallPeer(t)
	sid := newCallSID()
	stamp := time.Now().Add(-time.Hour).Format(time.RFC3339)
	p.write(jmiFrom(callPeerJID, proposeEl(sid, "audio")+delayEl(stamp)))
	ping := p.readPing()
	noEvent(t, p.ch)
	p.ack(ping)
	in := nextEvent[CallIncoming](t, p.ch)
	if in.SID != sid || in.Delay.IsZero() {
		t.Fatalf("got %+v, want %s with Delay set", in, sid)
	}
	if err := p.c.AcceptCall(sid); err != nil {
		t.Fatal(err)
	}
	p.readJMI("proceed")
}

func TestXEP0353_5_CatchupRetracted(t *testing.T) {
	t.Parallel()
	p := newCallPeer(t)
	stamp := time.Now().Add(-time.Hour).Format(time.RFC3339)
	sid1 := newCallSID()
	p.write(jmiFrom(callPeerJID, proposeEl(sid1, "audio")+delayEl(stamp)))
	ping1 := p.readPing()
	p.write(jmiFrom(callPeerJID, jmiEl("retract", sid1, "")))
	sid2 := newCallSID()
	p.write(jmiFrom(callPeerJID, proposeEl(sid2, "audio")+delayEl(stamp)))
	p.write(jmiFrom("bob@example.net/other", jmiEl("retract", sid2, "")))
	p.ack(ping1)
	miss := nextEvent[CallMissed](t, p.ch)
	if miss.SID != sid1 || miss.Reason != ReasonCancel || miss.Delay.IsZero() || len(miss.Media) != 1 {
		t.Fatalf("got %+v, want %s missed cancel with Delay and Media", miss, sid1)
	}
	ping2 := p.readPing()
	p.ack(ping2)
	in := nextEvent[CallIncoming](t, p.ch)
	if in.SID != sid2 {
		t.Fatalf("got %+v, want %s still incoming", in, sid2)
	}
	p.write(jmiFrom(callPeerJID, proposeEl(sid1, "audio")))
	noEvent(t, p.ch)
}

func TestXEP0353_5_CatchupFinished(t *testing.T) {
	t.Parallel()
	p := newCallPeer(t)
	stamp := time.Now().Add(-time.Hour).Format(time.RFC3339)
	sid := newCallSID()
	p.write(jmiFrom(callPeerJID, proposeEl(sid, "audio")+delayEl(stamp)))
	ping := p.readPing()
	p.write(jmiFrom(callPeerJID, jmiEl("finish", sid, `<reason xmlns="urn:xmpp:jingle:1"><success/></reason>`)))
	p.ack(ping)
	miss := nextEvent[CallMissed](t, p.ch)
	if miss.SID != sid || miss.Reason != ReasonSuccess {
		t.Fatalf("got %+v, want %s missed success", miss, sid)
	}
}

func TestXEP0353_5_CatchupElsewhere(t *testing.T) {
	t.Parallel()
	const own = "alice@example.net/tablet"
	p := newCallPeer(t)
	stamp := time.Now().Add(-time.Hour).Format(time.RFC3339)
	sid1 := newCallSID()
	p.write(jmiFrom(callPeerJID, proposeEl(sid1, "audio")+delayEl(stamp)))
	ping1 := p.readPing()
	p.write(ownCarbon("sent", own, callPeerJID, jmiEl("proceed", sid1, "")))
	p.ack(ping1)
	miss1 := nextEvent[CallMissed](t, p.ch)
	if miss1.SID != sid1 || !miss1.Elsewhere || miss1.Reason != ReasonSuccess {
		t.Fatalf("got %+v, want %s elsewhere success", miss1, sid1)
	}
	sid2 := newCallSID()
	p.write(jmiFrom(callPeerJID, proposeEl(sid2, "audio")+delayEl(stamp)))
	ping2 := p.readPing()
	p.write(strings.Replace(jmiFrom(own, jmiEl("reject", sid2, `<reason xmlns="urn:xmpp:jingle:1"><busy/></reason>`)),
		`to="alice@example.net/phone"`, `to="alice@example.net"`, 1))
	p.ack(ping2)
	miss2 := nextEvent[CallMissed](t, p.ch)
	if miss2.SID != sid2 || !miss2.Elsewhere || miss2.Reason != ReasonBusy {
		t.Fatalf("got %+v, want %s elsewhere busy", miss2, sid2)
	}
}

func TestXEP0353_5_ExpiredAfterDay(t *testing.T) {
	t.Parallel()
	p := newCallPeer(t)
	sid := newCallSID()
	stamp := time.Now().Add(-25 * time.Hour).Format(time.RFC3339)
	p.write(jmiFrom(callPeerJID, proposeEl(sid, "audio")+delayEl(stamp)))
	miss := nextEvent[CallMissed](t, p.ch)
	if miss.SID != sid || miss.Reason != ReasonExpired {
		t.Fatalf("got %+v, want %s expired", miss, sid)
	}
	p.quiet()
}

func TestXEP0353_5_CatchupBadStamp(t *testing.T) {
	t.Parallel()
	p := newCallPeer(t)
	sid := newCallSID()
	p.write(jmiFrom(callPeerJID, proposeEl(sid, "audio")+delayEl("garbage")))
	ping := p.readPing()
	noEvent(t, p.ch)
	p.ack(ping)
	in := nextEvent[CallIncoming](t, p.ch)
	if in.SID != sid || !in.Delay.IsZero() {
		t.Fatalf("got %+v, want %s with zero Delay", in, sid)
	}
}

func TestXEP0353_5_CatchupDuplicate(t *testing.T) {
	t.Parallel()
	p := newCallPeer(t)
	sid := newCallSID()
	stamp := time.Now().Add(-time.Hour).Format(time.RFC3339)
	el := proposeEl(sid, "audio") + delayEl(stamp)
	p.write(jmiFrom(callPeerJID, el))
	ping := p.readPing()
	p.write(jmiFrom(callPeerJID, el))
	p.ack(ping)
	in := nextEvent[CallIncoming](t, p.ch)
	if in.SID != sid {
		t.Fatalf("got %+v, want %s incoming once", in, sid)
	}
	noEvent(t, p.ch)
}

func TestXEP0353_5_CatchupLateEntry(t *testing.T) {
	t.Parallel()
	p := newCallPeer(t)
	stamp := time.Now().Add(-time.Hour).Format(time.RFC3339)
	sid1, sid2 := newCallSID(), newCallSID()
	p.write(jmiFrom(callPeerJID, proposeEl(sid1, "audio")+delayEl(stamp)))
	ping1 := p.readPing()

	p.write(jmiFrom("carol@example.net/res", proposeEl(sid2, "audio")+delayEl(stamp)))
	p.ack(ping1)
	in1 := nextEvent[CallIncoming](t, p.ch)
	if in1.SID != sid1 {
		t.Fatalf("got %+v, want %s only", in1, sid1)
	}
	noEvent(t, p.ch)
	ping2 := p.readPing()
	p.ack(ping2)
	in2 := nextEvent[CallIncoming](t, p.ch)
	if in2.SID != sid2 {
		t.Fatalf("got %+v, want %s", in2, sid2)
	}
}

func TestXEP0353_5_CatchupPingError(t *testing.T) {
	t.Parallel()
	p := newCallPeer(t)
	sid := newCallSID()
	stamp := time.Now().Add(-time.Hour).Format(time.RFC3339)
	p.write(jmiFrom(callPeerJID, proposeEl(sid, "audio")+delayEl(stamp)))
	ping := p.readPing()
	p.write(`<iq xmlns="jabber:client" type="error" id="` + ping.ID + `" from="` + ping.To + `">` +
		`<error type="cancel"><service-unavailable xmlns="urn:ietf:params:xml:ns:xmpp-stanzas"/></error></iq>`)
	in := nextEvent[CallIncoming](t, p.ch)
	if in.SID != sid {
		t.Fatalf("got %+v, want %s incoming despite the ping error", in, sid)
	}
}

func TestXEP0353_5_CatchupNewSession(t *testing.T) {
	t.Parallel()
	srv := newSMServer(t)
	c, ch := smClient(t, testConfig(), srv)
	smConnect(t, c, srv)
	waitConnected(t, ch)
	var block atomic.Bool
	block.Store(true)
	pinged := make(chan struct{}, 4)
	srv.mu.Lock()
	srv.iq = func(inner string) (string, string) {
		if !strings.Contains(inner, "urn:xmpp:ping") {
			return "", ""
		}
		pinged <- struct{}{}
		if block.Load() {
			return "-", ""
		}
		return "", ""
	}
	srv.mu.Unlock()
	sid := newCallSID()
	stamp := time.Now().Add(-time.Hour).Format(time.RFC3339)
	srv.toClient(t, jmiFrom(callPeerJID, proposeEl(sid, "audio")+delayEl(stamp)))
	waitPinged(t, pinged)
	srv.mu.Lock()
	srv.failResume = true
	srv.mu.Unlock()
	block.Store(false)
	srv.drop()
	evs := waitConnected(t, ch)
	if evs[len(evs)-1].(StateChanged).Resumed {
		t.Fatal("want a new session")
	}
	waitPinged(t, pinged)
	isIn := func(e CallIncoming) bool { return e.SID == sid }
	if !slices.ContainsFunc(evs, func(e Event) bool { ce, ok := e.(CallIncoming); return ok && isIn(ce) }) {
		eventOf(t, ch, isIn)
	}
}

func TestXEP0353_5_CatchupResumed(t *testing.T) {
	t.Parallel()
	srv := newSMServer(t)
	c, ch := smClient(t, testConfig(), srv)
	smConnect(t, c, srv)
	waitConnected(t, ch)
	var block atomic.Bool
	block.Store(true)
	pinged := make(chan struct{}, 4)
	srv.mu.Lock()
	srv.iq = func(inner string) (string, string) {
		if !strings.Contains(inner, "urn:xmpp:ping") {
			return "", ""
		}
		pinged <- struct{}{}
		if block.Load() {
			return "-", ""
		}
		return "", ""
	}
	srv.mu.Unlock()
	sid := newCallSID()
	stamp := time.Now().Add(-time.Hour).Format(time.RFC3339)
	srv.toClient(t, jmiFrom(callPeerJID, proposeEl(sid, "audio")+delayEl(stamp)))
	waitPinged(t, pinged)
	block.Store(false)
	srv.drop()
	evs := waitConnected(t, ch)
	if !evs[len(evs)-1].(StateChanged).Resumed {
		t.Fatal("want a resumed session")
	}
	waitPinged(t, pinged)
	isIn := func(e CallIncoming) bool { return e.SID == sid }
	if !slices.ContainsFunc(evs, func(e Event) bool { ce, ok := e.(CallIncoming); return ok && isIn(ce) }) {
		eventOf(t, ch, isIn)
	}
}
