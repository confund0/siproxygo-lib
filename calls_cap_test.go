// SPDX-License-Identifier: AGPL-3.0-only

package bisat

import (
	"encoding/xml"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/confund0/siproxygo-lib/internal/jingle"
)

func TestSec_Calls_SecondProposeBusy(t *testing.T) {
	t.Parallel()
	p := newCallPeer(t)
	sid1 := p.incoming("audio")

	sid2 := newCallSID()
	p.write(jmiFrom("bob@example.net/res2", proposeEl(sid2, "audio")))
	s := p.readJMI("reject")
	if s.To != "bob@example.net/res2" || s.JMI.ID != sid2 || s.JMI.Reason == nil ||
		s.JMI.Reason.Condition != "busy" || s.JMI.TieBreak != nil {
		t.Fatalf("got %+v, want sid %s busy to bob@example.net/res2 with no tie-break", s.JMI, sid2)
	}
	miss2 := nextEvent[CallMissed](t, p.ch)
	if miss2.SID != sid2 || miss2.Reason != ReasonBusy {
		t.Fatalf("got %+v, want %s missed busy", miss2, sid2)
	}
	noEvent(t, p.ch)

	sid3 := newCallSID()
	p.write(peerSet(t, "ini3", peerOffer(t, sid3)))
	p.result("ini3")
	term := p.readJingle("session-terminate")
	if term.Jingle.SID != sid3 || term.Jingle.Reason == nil || term.Jingle.Reason.Condition != "busy" {
		t.Fatalf("got %+v, want session-terminate %s busy", term.Jingle, sid3)
	}
	miss3 := nextEvent[CallMissed](t, p.ch)
	if miss3.SID != sid3 || miss3.Reason != ReasonBusy {
		t.Fatalf("got %+v, want %s missed busy", miss3, sid3)
	}
	noEvent(t, p.ch)

	p.write(jmiFrom(callPeerJID, jmiEl("retract", sid1, "")))
	p.ended(sid1, ReasonCancel)
	p.incoming("audio")
}

func TestSec_Calls_NinthProposeBusy(t *testing.T) {
	t.Parallel()
	p := newCallPeer(t)
	for i := range 7 {
		sid := newCallSID()
		from := fmt.Sprintf("s%d@example.net/r", i)
		p.write(jmiFrom(from, proposeEl(sid, "audio")))
		if in := nextEvent[CallIncoming](t, p.ch); in.SID != sid || in.From != from {
			t.Fatalf("got %+v, want CallIncoming %s from %s", in, sid, from)
		}
	}
	sid7 := newCallSID()
	stamp := time.Now().Add(-time.Hour).Format(time.RFC3339)
	p.write(jmiFrom("s7@example.net/r", proposeEl(sid7, "audio")+delayEl(stamp)))
	ping := p.readPing()

	sid8 := newCallSID()
	p.write(jmiFrom("s8@example.net/r", proposeEl(sid8, "audio")))
	s := p.readJMI("reject")
	if s.To != "s8@example.net/r" || s.JMI.ID != sid8 || s.JMI.Reason == nil || s.JMI.Reason.Condition != "busy" {
		t.Fatalf("got %+v, want sid %s busy to s8@example.net/r", s.JMI, sid8)
	}
	miss := nextEvent[CallMissed](t, p.ch)
	if miss.SID != sid8 || miss.Reason != ReasonBusy {
		t.Fatalf("got %+v, want %s missed busy", miss, sid8)
	}
	noEvent(t, p.ch)

	p.ack(ping)
	in := nextEvent[CallIncoming](t, p.ch)
	if in.SID != sid7 {
		t.Fatalf("got %+v, want %s (7 ring + 1 flushed = 8, not capped)", in, sid7)
	}
}

func TestSec_Calls_ProposeBusySilentOwnDevice(t *testing.T) {
	t.Parallel()
	p := newCallPeer(t)
	const own = "alice@example.net/tablet"
	ownInfo := peerInfo + `<feature var="` + jingle.NSRTP + `"/>`
	capsPresence(t, p.peer, own, "sha-1", infoVer(t, ownInfo))
	if pc := nextEvent[PresenceChanged](t, p.ch); pc.From != own || !pc.Available {
		t.Fatalf("got %+v, want available presence from %s", pc, own)
	}
	q := readQuery(t, p.d)
	replyFrom(t, p.peer, own, q, ownInfo)
	waitFor(t, "caps key", func() bool { return capsKeys(t, p.c) == 1 })
	waitFor(t, "fetch end", func() bool {
		p.c.mu.Lock()
		defer p.c.mu.Unlock()
		return len(p.c.capsFetching) == 0
	})

	p.incoming("audio")

	sid := newCallSID()
	p.write(jmiFrom("bob@example.net/res2", proposeEl(sid, "audio")))
	noMsgOut(t, p.peer, p.d)
	miss := nextEvent[CallMissed](t, p.ch)
	if miss.SID != sid || miss.Reason != ReasonBusy {
		t.Fatalf("got %+v, want %s missed busy", miss, sid)
	}
}

func manyCandidatesEl(name, ufrag string, n int) string {
	s := `<content creator="initiator" name="` + name + `"><transport xmlns="urn:xmpp:jingle:transports:ice-udp:1" ufrag="` + ufrag + `" pwd="pwdpwdpwdpwdpwdpwdpwdpwd">`
	for i := range n {
		ip := fmt.Sprintf("10.%d.%d.%d", i/(256*256), (i/256)%256, i%256)
		s += fmt.Sprintf(`<candidate component="1" foundation="1" generation="0" id="c%d" ip="%s" port="6000" priority="2130706431" protocol="udp" type="host"/>`, i, ip)
	}
	return s + `</transport></content>`
}

func TestSec_Calls_LongSIDDropped(t *testing.T) {
	t.Parallel()
	p := newCallPeer(t)
	longSID := strings.Repeat("a", 257)

	p.write(jmiFrom(callPeerJID, proposeEl(longSID, "audio")))
	stamp := time.Now().Format(time.RFC3339)
	p.write(jmiFrom(callPeerJID, proposeEl(longSID, "audio")+delayEl(stamp)))
	p.quiet()

	if err := p.peer.SetReadDeadline(time.Time{}); err != nil {
		t.Fatal(err)
	}
	p.d = xml.NewDecoder(p.peer)
	noEvent(t, p.ch)

	p.write(jingleIQ("ini1", longSID, jingle.ActionSessionInitiate, ""))
	if _, cond := p.readReply("ini1"); cond != "bad-request" {
		t.Fatalf("got reply condition %q, want bad-request", cond)
	}

	if _, err := p.c.Call("bob@example.net", []string{"audio"}, longSID); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("got %v, want ErrInvalidArgument", err)
	}

	sid256 := strings.Repeat("a", 256)
	p.write(jmiFrom(callPeerJID, proposeEl(sid256, "audio")))
	if in := nextEvent[CallIncoming](t, p.ch); in.SID != sid256 {
		t.Fatalf("got %+v, want CallIncoming %s", in, sid256)
	}
}

func TestSec_Calls_CandidatesCapped(t *testing.T) {
	t.Parallel()
	p := newCallPeer(t)
	sid, _ := p.offered()
	p.write(jingleIQ("t1", sid, jingle.ActionTransportInfo, manyCandidatesEl("0", "abcd", 5000)))
	p.result("t1")
	p.write(jingleIQ("t2", sid, jingle.ActionTransportInfo, manyCandidatesEl("0", "abcd", 10)))
	p.result("t2")
	noEvent(t, p.ch)

	if err := p.c.AnswerCall(sid, fixture(t, "call-answer.sdp")); err != nil {
		t.Fatal(err)
	}
	for i := range maxHeldCandidates {
		ip := fmt.Sprintf("10.%d.%d.%d", i/(256*256), (i/256)%256, i%256)
		if got := nextEvent[CallCandidate](t, p.ch); got.Candidate.Candidate != candidateSDP(ip) {
			t.Fatalf("candidate %d: got %+v, want %s", i, got, ip)
		}
	}
	noEvent(t, p.ch)
}

func TestSec_Calls_AddCandidatesCapped(t *testing.T) {
	t.Parallel()
	p := newCallPeer(t)
	sid, _ := p.active()
	p.peerAdd(sid, "c1", videoEl("responder", "", "vvvv", false))
	p.write(jingleIQ("t1", sid, jingle.ActionTransportInfo, manyCandidatesEl("1", "vvvv", 5000)))
	p.result("t1")
	noEvent(t, p.ch)
	p.acceptAdd(sid, "a=ice-ufrag:vvvv")
	for i := range maxHeldCandidates {
		ip := fmt.Sprintf("10.%d.%d.%d", i/(256*256), (i/256)%256, i%256)
		got := nextEvent[CallCandidate](t, p.ch)
		if got.SID != sid || got.Candidate.Mid != "1" || got.Candidate.Candidate != candidateSDP(ip) {
			t.Fatalf("candidate %d: got %+v, want %s of mid 1", i, got, ip)
		}
	}
	noEvent(t, p.ch)
}
