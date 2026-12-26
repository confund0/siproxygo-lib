// SPDX-License-Identifier: AGPL-3.0-only

package bisat

import (
	"testing"

	"github.com/confund0/siproxygo-lib/internal/jingle"
)

func proxyCallPeer(t *testing.T) *callPeer {
	t.Helper()
	ch := make(chan Event, 64)
	cfg := testConfig()
	cfg.Proxy = "socks5://127.0.0.1:1"
	cfg.OnEvent = func(e Event) { ch <- e }
	return newCallPeerCfg(t, cfg, ch)
}

func TestXEP0176_10_1_ProxyRelayOnlyInitiate(t *testing.T) {
	t.Parallel()
	p := proxyCallPeer(t)
	sid, err := p.c.Call("bob@example.net", []string{"audio"}, "")
	if err != nil {
		t.Fatal(err)
	}
	p.write(jmiFrom(callPeerJID, jmiEl("proceed", sid, "")))
	nextEvent[CallAccepted](t, p.ch)
	host := ICECandidate{Candidate: "candidate:1 1 udp 2130706431 10.0.0.1 5000 typ host", Mid: "0"}
	srflx := ICECandidate{Candidate: "candidate:1 1 udp 1694498815 203.0.113.1 5000 typ srflx raddr 10.0.0.1 rport 5000", Mid: "0"}
	prflx := ICECandidate{Candidate: "candidate:1 1 udp 1694498815 203.0.113.2 5000 typ prflx raddr 10.0.0.1 rport 5000", Mid: "0"}
	relay := ICECandidate{Candidate: "candidate:1 1 udp 16777215 198.51.100.1 6000 typ relay raddr 10.0.0.9 rport 7000", Mid: "0"}
	for _, c := range []ICECandidate{host, srflx, prflx, relay} {
		if err := p.c.AddCallCandidate(sid, c); err != nil {
			t.Fatal(err)
		}
	}
	if err := p.c.OfferCall(sid, fixture(t, "call-offer.sdp")); err != nil {
		t.Fatal(err)
	}
	for _, c := range []ICECandidate{host, srflx, prflx} {
		if err := p.c.AddCallCandidate(sid, c); err != nil {
			t.Fatal(err)
		}
	}
	relay2 := ICECandidate{Candidate: "candidate:1 1 udp 16777214 198.51.100.2 6001 typ relay raddr 10.0.0.9 rport 7001", Mid: "0"}
	if err := p.c.AddCallCandidate(sid, relay2); err != nil {
		t.Fatal(err)
	}
	p.startSender()
	p.readJMI("propose")
	ini := p.readJingle(jingle.ActionSessionInitiate)
	cands := ini.Jingle.Contents[0].Transport.Candidates
	if len(cands) != 1 || cands[0].IP != "198.51.100.1" || cands[0].Type != "relay" || cands[0].RelAddr != "" || cands[0].RelPort != 0 {
		t.Fatalf("session-initiate candidates %+v, want only the relay one with no rel-addr/rel-port", cands)
	}
	p.ack(ini)
	ti := p.readJingle(jingle.ActionTransportInfo)
	tc := ti.Jingle.Contents[0].Transport.Candidates
	if len(tc) != 1 || tc[0].IP != "198.51.100.2" || tc[0].RelAddr != "" || tc[0].RelPort != 0 {
		t.Fatalf("transport-info candidates %+v, want only the second relay one with no rel-addr/rel-port", tc)
	}
}

func TestXEP0176_10_1_ProxyRelayOnlyAccept(t *testing.T) {
	t.Parallel()
	p := proxyCallPeer(t)
	p.startSender()
	sid, _ := p.offered()
	answer := fixture(t, "call-answer.sdp") +
		"a=candidate:1 1 udp 2130706431 10.0.1.1 5000 typ host generation 0\n" +
		"a=candidate:1 1 udp 16777215 198.51.100.5 6000 typ relay raddr 10.0.1.9 rport 7000 generation 0\n"
	if err := p.c.AnswerCall(sid, answer); err != nil {
		t.Fatal(err)
	}
	acc := p.readJingle(jingle.ActionSessionAccept)
	cands := acc.Jingle.Contents[0].Transport.Candidates
	if len(cands) != 1 || cands[0].IP != "198.51.100.5" || cands[0].Type != "relay" || cands[0].RelAddr != "" || cands[0].RelPort != 0 {
		t.Fatalf("session-accept candidates %+v, want only the relay one with no rel-addr/rel-port", cands)
	}
}

func TestXEP0176_10_1_ProxyRelayOnlyRenegotiate(t *testing.T) {
	t.Parallel()
	p := proxyCallPeer(t)
	p.startSender()
	sid, _ := p.active()
	if err := p.c.RenegotiateCall(sid, fixture(t, "call-offer-av.sdp")); err != nil {
		t.Fatal(err)
	}
	s := p.readJingle(jingle.ActionContentAdd)
	ct := oneContent(t, s, "initiator", "1")
	if ct.Transport == nil || len(ct.Transport.Candidates) != 0 {
		t.Fatalf("content-add transport %+v, want no candidate under proxy", ct.Transport)
	}
}

func TestXEP0176_10_1_ProxyRelayOnlyFlushPending(t *testing.T) {
	t.Parallel()
	p := proxyCallPeer(t)
	p.startSender()
	sid, _ := p.active()
	if err := p.c.RenegotiateCall(sid, editSDP(fixture(t, "call-offer.sdp"), "newu", "")); err != nil {
		t.Fatal(err)
	}
	s := p.transport("newu", 0)
	relay := ICECandidate{Candidate: "candidate:1 1 udp 16777215 198.51.100.7 6000 typ relay raddr 10.0.0.9 rport 7000 ufrag newu", Mid: "0"}
	if err := p.c.AddCallCandidate(sid, relay); err != nil {
		t.Fatal(err)
	}
	p.ack(s)
	ti := p.transport("newu", 1)
	cand := ti.Jingle.Contents[0].Transport.Candidates[0]
	if cand.IP != "198.51.100.7" || cand.Type != "relay" || cand.RelAddr != "" || cand.RelPort != 0 {
		t.Fatalf("flushed candidate %+v, want the relay one with no rel-addr/rel-port", cand)
	}
}

func TestXEP0176_10_1_NoProxyKeepsHost(t *testing.T) {
	t.Parallel()
	p := newCallPeer(t)
	sid := p.outgoing("audio")
	if err := p.c.OfferCall(sid, fixture(t, "call-offer.sdp")); err != nil {
		t.Fatal(err)
	}
	ini := p.readJingle(jingle.ActionSessionInitiate)
	cands := ini.Jingle.Contents[0].Transport.Candidates
	if len(cands) != 1 || cands[0].IP != "192.168.1.100" || cands[0].Type != "host" {
		t.Fatalf("session-initiate candidates %+v, want the fixture's host candidate", cands)
	}
}
