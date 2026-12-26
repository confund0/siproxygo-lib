// SPDX-License-Identifier: AGPL-3.0-only

package bisat

import (
	"context"
	"encoding/xml"
	"errors"
	"log/slog"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/confund0/siproxygo-lib/internal/jingle"
	"github.com/confund0/siproxygo-lib/internal/xmpp/stanza"
)

func (p *callPeer) answered() string {
	p.t.Helper()
	sid, _ := p.offered()
	if err := p.c.AnswerCall(sid, fixture(p.t, "call-answer.sdp")); err != nil {
		p.t.Fatal(err)
	}
	p.ack(p.readJingle(jingle.ActionSessionAccept))
	return sid
}

func editSDP(sdp, ufrag, dir string) string {
	var out strings.Builder
	for l := range strings.Lines(sdp) {
		switch {
		case strings.HasPrefix(l, "a=candidate:"):
			continue
		case ufrag != "" && strings.HasPrefix(l, "a=ice-ufrag:"):
			l = "a=ice-ufrag:" + ufrag + "\n"
		case ufrag != "" && strings.HasPrefix(l, "a=ice-pwd:"):
			l = "a=ice-pwd:" + ufrag + "pwdpwdpwdpwdpwdpwdpw\n"
		case dir != "" && l == "a=sendrecv\n":
			l = dir + "\n"
		}
		out.WriteString(l)
	}
	return out.String()
}

func restartEl(ufrag string) string {
	return `<content creator="initiator" name="0"><transport xmlns="urn:xmpp:jingle:transports:ice-udp:1" ufrag="` + ufrag +
		`" pwd="pwdpwdpwdpwdpwdpwdpwdpwd"/></content>`
}

func (p *callPeer) tieBreak(s callStanza) {
	p.t.Helper()
	p.write(`<iq xmlns="jabber:client" type="error" id="` + s.ID + `" from="` + s.To + `"><error type="cancel">` +
		`<conflict xmlns="urn:ietf:params:xml:ns:xmpp-stanzas"/><tie-break xmlns="urn:xmpp:jingle:errors:1"/></error></iq>`)
}

func (p *callPeer) renegotiate(sid string, offer bool, kind RenegotiateKind, lines ...string) CallRenegotiate {
	p.t.Helper()
	r := nextEvent[CallRenegotiate](p.t, p.ch)
	if r.SID != sid || r.Offer != offer || r.Kind != kind || strings.Contains(r.SDP, "a=candidate") {
		p.t.Fatalf("got %+v, want CallRenegotiate %s offer %v kind %q with no candidate", r, sid, offer, kind)
	}
	for _, l := range lines {
		if !strings.Contains(r.SDP, l+"\r\n") {
			p.t.Fatalf("SDP %q, want %s", r.SDP, l)
		}
	}
	return r
}

func (p *callPeer) transport(ufrag string, n int) callStanza {
	p.t.Helper()
	s := p.readJingle(jingle.ActionTransportInfo)
	ct := s.Jingle.Contents
	if len(ct) != 1 || ct[0].Transport == nil || ct[0].Transport.Ufrag != ufrag || len(ct[0].Transport.Candidates) != n {
		p.t.Fatalf("transport-info %+v, want one content with ufrag %s and %d candidates", s.Jingle, ufrag, n)
	}
	return s
}

func TestXEP0176_5_9_RestartOut(t *testing.T) {
	t.Parallel()
	p := newCallPeer(t)
	sid, _ := p.active()
	if err := p.c.RenegotiateCall(sid, editSDP(fixture(t, "call-offer.sdp"), "newu", "")); err != nil {
		t.Fatal(err)
	}
	s := p.transport("newu", 0)
	if ct := s.Jingle.Contents[0]; ct.Name != "0" || ct.Creator != "initiator" || ct.Transport.Pwd != "newupwdpwdpwdpwdpwdpwdpw" || ct.Transport.Fingerprint != nil {
		t.Fatalf("restart %+v, want content 0 with the new pwd and no fingerprint", ct)
	}
	p.ack(s)
	cand := ICECandidate{Candidate: "candidate:2 1 udp 2130706431 192.0.2.7 50000 typ host ufrag newu", Mid: "0"}
	if err := p.c.AddCallCandidate(sid, cand); err != nil {
		t.Fatal(err)
	}
	s = p.transport("newu", 1)
	if g := s.Jingle.Contents[0].Transport.Candidates[0].Generation; g != 1 {
		t.Fatalf("generation %d, want 1", g)
	}
	p.ack(s)

	p.write(jingleIQ("r1", sid, jingle.ActionTransportInfo, candidateEl("0", "bobu", "192.0.2.9")))
	p.result("r1")
	p.renegotiate(sid, false, RenegotiateICERestart, "a=ice-ufrag:bobu", "a=setup:active")
	want := ICECandidate{Candidate: candidateSDP("192.0.2.9"), Mid: "0", Ufrag: "bobu"}
	if c := nextEvent[CallCandidate](t, p.ch); c.SID != sid || c.Candidate != want {
		t.Fatalf("got %+v, want %+v", c, want)
	}

	if err := p.c.RenegotiateCall(sid, editSDP(fixture(t, "call-offer.sdp"), "new2", "")); err != nil {
		t.Fatal(err)
	}
	p.ack(p.transport("new2", 0))
}

func TestCall_IQReplyNoTimeout(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		ch := make(chan Event, 64)
		cfg := testConfig()
		cfg.OnEvent = func(e Event) { ch <- e }
		cfg.PingTimeout = time.Minute
		p := newCallPeerCfg(t, cfg, ch)
		p.startSender()
		sid, _ := p.active()
		if err := p.c.RenegotiateCall(sid, editSDP(fixture(t, "call-offer.sdp"), "newu", "")); err != nil {
			t.Fatal(err)
		}
		s := p.transport("newu", 0)
		time.Sleep(31 * time.Second)
		synctest.Wait()

		if err := p.peer.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
			t.Fatal(err)
		}
		select {
		case ev := <-p.ch:
			t.Fatalf("event while the reply is on the way: %#v", ev)
		default:
		}
		p.ack(s)
		cand := ICECandidate{Candidate: "candidate:2 1 udp 2130706431 192.0.2.7 50000 typ host ufrag newu", Mid: "0"}
		if err := p.c.AddCallCandidate(sid, cand); err != nil {
			t.Fatal(err)
		}

		p.transport("newu", 1)
	})
}

func TestCall_IQNoGoroutine(t *testing.T) {
	p := newCallPeer(t)
	sid, _ := p.active()

	time.Sleep(300 * time.Millisecond)
	g0 := runtime.NumGoroutine()
	if err := p.c.RenegotiateCall(sid, editSDP(fixture(t, "call-offer.sdp"), "newu", "")); err != nil {
		t.Fatal(err)
	}
	s := p.transport("newu", 0)
	goroutinesBack(t, g0)

	p.ack(s)
	cand := ICECandidate{Candidate: "candidate:2 1 udp 2130706431 192.0.2.7 50000 typ host ufrag newu", Mid: "0"}
	if err := p.c.AddCallCandidate(sid, cand); err != nil {
		t.Fatal(err)
	}
	p.transport("newu", 1)
}

func TestXEP0176_5_9_RestartIn(t *testing.T) {
	t.Parallel()
	p := newCallPeer(t)
	sid := p.answered()
	p.write(jingleIQ("r1", sid, jingle.ActionTransportInfo, restartEl("bobu")))
	p.result("r1")
	p.renegotiate(sid, true, RenegotiateICERestart, "a=ice-ufrag:bobu", "a=setup:actpass")
	if err := p.c.AnswerRenegotiation(sid, editSDP(fixture(t, "call-answer.sdp"), "newa", "")); err != nil {
		t.Fatal(err)
	}

	cand := ICECandidate{Candidate: "candidate:2 1 udp 2130706431 192.0.2.7 50000 typ host", Mid: "0", Ufrag: "newa"}
	if err := p.c.AddCallCandidate(sid, cand); err != nil {
		t.Fatal(err)
	}
	s := p.transport("newa", 1)
	if g := s.Jingle.Contents[0].Transport.Candidates[0].Generation; g != 1 {
		t.Fatalf("generation %d, want 1", g)
	}
	p.ack(s)

	p.write(jingleIQ("r2", sid, jingle.ActionTransportInfo, candidateEl("0", "abcd", "192.0.2.8")))
	p.result("r2")
	noEvent(t, p.ch)

	p.write(jingleIQ("r3", sid, jingle.ActionTransportInfo, candidateEl("0", "bob2", "192.0.2.9")))
	p.result("r3")
	p.renegotiate(sid, true, RenegotiateICERestart, "a=ice-ufrag:bob2", "a=setup:actpass")
	want := ICECandidate{Candidate: candidateSDP("192.0.2.9"), Mid: "0", Ufrag: "bob2"}
	if c := nextEvent[CallCandidate](t, p.ch); c.Candidate != want {
		t.Fatalf("got %+v, want %+v", c.Candidate, want)
	}
	if err := p.c.AnswerRenegotiation(sid, editSDP(fixture(t, "call-answer.sdp"), "newb", "")); err != nil {
		t.Fatal(err)
	}
	if err := p.c.AnswerRenegotiation(sid, editSDP(fixture(t, "call-answer.sdp"), "newc", "")); !errors.Is(err, ErrCallState) {
		t.Fatalf("AnswerRenegotiation with no offer: %v, want ErrCallState", err)
	}
	p.quiet()
}

func TestXEP0166_7_2_16_TieBreakRestart(t *testing.T) {
	t.Parallel()
	t.Run("initiator", func(t *testing.T) {
		p := newCallPeer(t)
		sid, _ := p.active()
		if err := p.c.RenegotiateCall(sid, editSDP(fixture(t, "call-offer.sdp"), "newu", "")); err != nil {
			t.Fatal(err)
		}
		s := p.transport("newu", 0)

		if err := p.c.AddCallCandidate(sid, ICECandidate{Candidate: candidateSDP("192.0.2.7"), Mid: "0", Ufrag: "newu"}); err != nil {
			t.Fatal(err)
		}
		p.write(jingleIQ("g1", sid, jingle.ActionTransportInfo, restartEl("bobu")))
		p.replyCond("g1", stanza.Conflict, jingle.CondTieBreak)
		noEvent(t, p.ch)

		p.write(jingleIQ("g1b", sid, "session-info", ""))
		p.result("g1b")
		p.ack(s)
		p.ack(p.transport("newu", 1))

		p.write(jingleIQ("g2", sid, jingle.ActionTransportInfo, candidateEl("0", "bobv", "192.0.2.9")))
		p.result("g2")
		p.renegotiate(sid, false, RenegotiateICERestart, "a=ice-ufrag:bobv")
	})
	t.Run("responder", func(t *testing.T) {
		p := newCallPeer(t)
		sid := p.answered()
		if err := p.c.RenegotiateCall(sid, editSDP(fixture(t, "call-answer.sdp"), "newa", "")); err != nil {
			t.Fatal(err)
		}
		s := p.transport("newa", 0)

		newa := ICECandidate{Candidate: candidateSDP("192.0.2.7"), Mid: "0", Ufrag: "newa"}
		if err := p.c.AddCallCandidate(sid, newa); err != nil {
			t.Fatal(err)
		}
		p.write(jingleIQ("g1", sid, jingle.ActionTransportInfo, restartEl("bobu")))
		p.result("g1")
		p.renegotiate(sid, true, RenegotiateICERestart, "a=ice-ufrag:bobu")

		p.tieBreak(s)
		noEvent(t, p.ch)
		if err := p.c.AnswerRenegotiation(sid, editSDP(fixture(t, "call-answer.sdp"), "newb", "")); err != nil {
			t.Fatal(err)
		}
		for _, u := range []string{"newa", "newb"} {
			if err := p.c.AddCallCandidate(sid, ICECandidate{Candidate: candidateSDP("192.0.2.8"), Mid: "0", Ufrag: u}); err != nil {
				t.Fatal(err)
			}
		}
		p.ack(p.transport("newb", 1))
		p.hangUp(sid, ReasonSuccess)
	})
}

func TestXEP0166_7_2_16_ModifyDuringRestart(t *testing.T) {
	t.Parallel()
	for _, initiator := range []bool{true, false} {
		t.Run(map[bool]string{true: "initiator", false: "responder"}[initiator], func(t *testing.T) {
			p := newCallPeer(t)
			var sid, sdp string
			if initiator {
				sid, _ = p.active()
				sdp = fixture(t, "call-offer.sdp")
			} else {
				sid = p.answered()
				sdp = fixture(t, "call-answer.sdp")
			}
			if err := p.c.RenegotiateCall(sid, editSDP(sdp, "newu", "")); err != nil {
				t.Fatal(err)
			}
			p.ack(p.transport("newu", 0))
			p.write(jingleIQ("m1", sid, jingle.ActionContentModify, `<content creator="initiator" name="0" senders="initiator"/>`))
			p.replyCond("m1", stanza.UnexpectedRequest, jingle.CondOutOfOrder)
			noEvent(t, p.ch)
			p.write(jingleIQ("a1", sid, jingle.ActionTransportInfo, candidateEl("0", "bobu", "192.0.2.9")))
			p.result("a1")
			p.renegotiate(sid, false, RenegotiateICERestart, "a=ice-ufrag:bobu", "a=sendrecv")
		})
	}
}

func TestXEP0166_7_2_16_RestartVsAdd(t *testing.T) {
	t.Parallel()
	t.Run("initiator", func(t *testing.T) {
		p := newCallPeer(t)
		sid, _ := p.active()
		if err := p.c.RenegotiateCall(sid, fixture(t, "call-offer-av.sdp")); err != nil {
			t.Fatal(err)
		}
		p.ack(p.readJingle(jingle.ActionContentAdd))
		p.write(jingleIQ("g1", sid, jingle.ActionTransportInfo, restartEl("bobu")))
		p.replyCond("g1", stanza.Conflict, jingle.CondTieBreak)
		noEvent(t, p.ch)

		p.write(jingleIQ("a1", sid, jingle.ActionContentAccept, videoEl("initiator", "", "wxyz", false)))
		p.result("a1")
		p.renegotiate(sid, false, RenegotiateContentAdd, "a=mid:1")
	})
	t.Run("responder", func(t *testing.T) {
		for _, accept := range []bool{false, true} {
			name := "reject"
			if accept {
				name = "accept"
			}
			t.Run(name, func(t *testing.T) {
				p := newCallPeer(t)
				sid := p.answered()
				if err := p.c.RenegotiateCall(sid, strings.ReplaceAll(fixture(t, "call-answer-av.sdp"), "a=setup:active", "a=setup:actpass")); err != nil {
					t.Fatal(err)
				}
				s := p.readJingle(jingle.ActionContentAdd)
				oneContent(t, s, "responder", "1")

				p.write(jingleIQ("g1", sid, jingle.ActionTransportInfo, restartEl("bobu")))
				p.result("g1")
				r := p.renegotiate(sid, true, RenegotiateICERestart, "a=ice-ufrag:bobu")
				if strings.Contains(r.SDP, "m=video") {
					t.Fatalf("SDP %q, want no m=video (our dropped add)", r.SDP)
				}

				p.ack(s)
				if accept {
					p.write(jingleIQ("a1", sid, jingle.ActionContentAccept, videoEl("initiator", "", "wxyz", false)))
				} else {
					p.write(jingleIQ("a1", sid, jingle.ActionContentReject, stubEl("initiator", "1", "video")))
				}
				p.result("a1")
				noEvent(t, p.ch)
				p.quiet()
			})
		}
	})
}

func TestXEP0166_7_2_16_AddVsRestart(t *testing.T) {
	t.Parallel()
	t.Run("initiator", func(t *testing.T) {
		p := newCallPeer(t)
		sid, _ := p.active()
		if err := p.c.RenegotiateCall(sid, editSDP(fixture(t, "call-offer.sdp"), "newu", "")); err != nil {
			t.Fatal(err)
		}
		s := p.transport("newu", 0)
		p.write(jingleIQ("g1", sid, jingle.ActionContentAdd, videoEl("responder", "", "bobv", false)))
		p.replyCond("g1", stanza.Conflict, jingle.CondTieBreak)
		noEvent(t, p.ch)

		p.ack(s)
		p.write(jingleIQ("r1", sid, jingle.ActionTransportInfo, candidateEl("0", "bobu", "192.0.2.9")))
		p.result("r1")
		p.renegotiate(sid, false, RenegotiateICERestart, "a=ice-ufrag:bobu")
	})
	t.Run("responder", func(t *testing.T) {
		p := newCallPeer(t)
		sid := p.answered()
		if err := p.c.RenegotiateCall(sid, editSDP(fixture(t, "call-answer.sdp"), "newa", "")); err != nil {
			t.Fatal(err)
		}
		s := p.transport("newa", 0)

		if err := p.c.AddCallCandidate(sid, ICECandidate{Candidate: candidateSDP("192.0.2.7"), Mid: "0", Ufrag: "newa"}); err != nil {
			t.Fatal(err)
		}

		p.peerAdd(sid, "g1", videoEl("initiator", "", "bobv", false))
		p.tieBreak(s)
		noEvent(t, p.ch)
		p.ack(s)
		p.quiet()
	})
}

func TestCall_AddAfterAckedRestart(t *testing.T) {
	t.Parallel()
	t.Run("content-add", func(t *testing.T) {
		p := newCallPeer(t)
		sid := p.answered()
		if err := p.c.RenegotiateCall(sid, editSDP(fixture(t, "call-answer.sdp"), "newa", "")); err != nil {
			t.Fatal(err)
		}
		s := p.transport("newa", 0)
		p.ack(s)
		p.write(jingleIQ("g1", sid, jingle.ActionContentAdd, videoEl("initiator", "", "bobv", false)))
		p.replyCond("g1", stanza.Conflict, jingle.CondTieBreak)
		noEvent(t, p.ch)
		p.write(jingleIQ("r1", sid, jingle.ActionTransportInfo, candidateEl("0", "bobu", "192.0.2.9")))
		p.result("r1")
		p.renegotiate(sid, false, RenegotiateICERestart, "a=ice-ufrag:bobu")
	})
	t.Run("restart", func(t *testing.T) {
		p := newCallPeer(t)
		sid := p.answered()
		if err := p.c.RenegotiateCall(sid, editSDP(fixture(t, "call-answer.sdp"), "newa", "")); err != nil {
			t.Fatal(err)
		}
		s := p.transport("newa", 0)
		p.ack(s)
		p.write(jingleIQ("g1", sid, jingle.ActionTransportInfo, restartEl("bobu")))
		p.replyCond("g1", stanza.Conflict, jingle.CondTieBreak)
		noEvent(t, p.ch)
		p.write(jingleIQ("r1", sid, jingle.ActionTransportInfo, candidateEl("0", "bobu", "192.0.2.9")))
		p.result("r1")
		p.renegotiate(sid, false, RenegotiateICERestart, "a=ice-ufrag:bobu")
	})
}

type gateLog struct {
	tie  chan struct{}
	once sync.Once
}

func (g *gateLog) Enabled(context.Context, slog.Level) bool { return true }
func (g *gateLog) WithAttrs([]slog.Attr) slog.Handler       { return g }
func (g *gateLog) WithGroup(string) slog.Handler            { return g }

func (g *gateLog) Handle(_ context.Context, r slog.Record) error {
	var event string
	r.Attrs(func(a slog.Attr) bool {
		if a.Key == "event" {
			event = a.Value.String()
		}
		return true
	})
	switch event {
	case "call_tie_break":
		g.once.Do(func() { close(g.tie) })
	case "call_iq":
		select {
		case <-g.tie:
		case <-time.After(500 * time.Millisecond):
		}
	}
	return nil
}

func TestXEP0166_7_2_16_AckedRestartInStreamOrder(t *testing.T) {
	gate := &gateLog{tie: make(chan struct{})}
	cfg := testConfig()
	cfg.Logger = slog.New(gate)
	ch := make(chan Event, 64)
	cfg.OnEvent = func(e Event) { ch <- e }
	p := newCallPeerCfg(t, cfg, ch)
	p.startSender()
	sid := p.answered()
	if err := p.c.RenegotiateCall(sid, editSDP(fixture(t, "call-answer.sdp"), "newa", "")); err != nil {
		t.Fatal(err)
	}
	s := p.transport("newa", 0)

	p.write(`<iq xmlns="jabber:client" type="result" id="` + s.ID + `" from="` + s.To + `" to="alice@example.net/phone"/>` +
		jingleIQ("g1", sid, jingle.ActionContentAdd, videoEl("initiator", "", "bobv", false)))
	p.replyCond("g1", stanza.Conflict, jingle.CondTieBreak)
	noEvent(t, p.ch)
	p.write(jingleIQ("r1", sid, jingle.ActionTransportInfo, candidateEl("0", "bobu", "192.0.2.9")))
	p.result("r1")
	p.renegotiate(sid, false, RenegotiateICERestart, "a=ice-ufrag:bobu")
}

func TestCall_RestartAnswerBeforeResult(t *testing.T) {
	t.Parallel()
	p := newCallPeer(t)
	sid, _ := p.active()
	if err := p.c.RenegotiateCall(sid, editSDP(fixture(t, "call-offer.sdp"), "newu", "")); err != nil {
		t.Fatal(err)
	}
	s := p.transport("newu", 0)
	p.write(jingleIQ("a1", sid, jingle.ActionTransportInfo, candidateEl("0", "bobu", "192.0.2.9")))
	p.result("a1")
	p.renegotiate(sid, false, RenegotiateICERestart, "a=ice-ufrag:bobu")
	if err := p.c.AddCallCandidate(sid, ICECandidate{Candidate: candidateSDP("192.0.2.7"), Mid: "0", Ufrag: "newu"}); err != nil {
		t.Fatal(err)
	}
	p.ack(p.transport("newu", 1))
	p.ack(s)
	p.quiet()
}

func TestCall_RestartNoMerge(t *testing.T) {
	t.Parallel()
	p := newCallPeer(t)
	sid, _ := p.active()
	p.blockOut()
	if err := p.c.AddCallCandidate(sid, ICECandidate{Candidate: "candidate:1 1 udp 2130706431 192.0.2.1 5000 typ host", Mid: "0"}); err != nil {
		t.Fatal(err)
	}
	if err := p.c.RenegotiateCall(sid, editSDP(fixture(t, "call-offer.sdp"), "newu", "")); err != nil {
		t.Fatal(err)
	}
	for _, ip := range []string{"192.0.2.2", "192.0.2.3"} {
		if err := p.c.AddCallCandidate(sid, ICECandidate{Candidate: "candidate:1 1 udp 2130706431 " + ip + " 5000 typ host", Mid: "0", Ufrag: "newu"}); err != nil {
			t.Fatal(err)
		}
	}
	p.result("blk")
	p.ack(p.transport("abcd", 1))
	p.ack(p.transport("newu", 0))
	p.ack(p.transport("newu", 2))
}

func TestCall_StaleCandidate(t *testing.T) {
	t.Parallel()
	p := newCallPeer(t)
	sid, _ := p.active()
	for _, c := range []ICECandidate{
		{Candidate: "candidate:1 1 udp 2130706431 192.0.2.2 5000 typ host", Mid: "0", Ufrag: "newu"},
		{Candidate: "candidate:1 1 udp 2130706431 192.0.2.3 5000 typ host ufrag gone", Mid: "0"},
	} {
		if err := p.c.AddCallCandidate(sid, c); err != nil {
			t.Fatal(err)
		}
	}
	if err := p.c.RenegotiateCall(sid, editSDP(fixture(t, "call-offer.sdp"), "newu", "")); err != nil {
		t.Fatal(err)
	}
	p.ack(p.transport("newu", 0))
	s := p.transport("newu", 1)
	if c := s.Jingle.Contents[0].Transport.Candidates[0]; c.IP != "192.0.2.2" || c.Generation != 1 {
		t.Fatalf("candidate %+v, want 192.0.2.2 with generation 1", c)
	}
	p.ack(s)
	p.quiet()
}

func TestXEP0166_7_2_3_ModifyToApp(t *testing.T) {
	t.Parallel()
	p := newCallPeer(t)
	sid, s := p.initiated()
	modify := `<content creator="initiator" name="0" senders="initiator"/>`
	p.write(jingleIQ("m0", sid, jingle.ActionContentModify, modify))
	p.replyCond("m0", stanza.UnexpectedRequest, jingle.CondOutOfOrder)
	j, err := jingle.FromSDP(nil, fixture(t, "call-answer.sdp"), s.Jingle)
	if err != nil {
		t.Fatal(err)
	}
	j.Action, j.SID, j.Responder = jingle.ActionSessionAccept, sid, callPeerJID
	p.write(peerSet(t, "acc", j))
	p.result("acc")
	nextEvent[CallAnswer](t, p.ch)
	p.write(jingleIQ("m1", sid, jingle.ActionContentModify, `<content creator="initiator" name="9" senders="initiator"/>`))
	p.replyCond("m1", stanza.ItemNotFound, xml.Name{})
	p.write(jingleIQ("m2", sid, jingle.ActionContentModify, modify))
	p.result("m2")

	p.renegotiate(sid, true, RenegotiateContentModify, "a=recvonly", "a=setup:active", "a=ice-ufrag:wxyz")

	if err := p.c.AnswerRenegotiation(sid, editSDP(fixture(t, "call-offer.sdp"), "", "")); err != nil {
		t.Fatal(err)
	}
	p.hangUp(sid, ReasonSuccess)
}

func TestCall_ModifyOut(t *testing.T) {
	t.Parallel()
	p := newCallPeer(t)
	sid, _ := p.active()
	if err := p.c.RenegotiateCall(sid, editSDP(fixture(t, "call-offer.sdp"), "", "a=recvonly")); err != nil {
		t.Fatal(err)
	}
	s := p.readJingle(jingle.ActionContentModify)
	if ct := s.Jingle.Contents; len(ct) != 1 || ct[0].Creator != "initiator" || ct[0].Name != "0" || ct[0].Senders != jingle.SendersResponder ||
		ct[0].Description != nil || ct[0].Transport != nil {
		t.Fatalf("content-modify %+v, want content 0 with senders responder only", s.Jingle)
	}
	p.renegotiate(sid, false, RenegotiateContentModify, "a=sendonly", "a=setup:active")

	p.iqError(s, "feature-not-implemented")
	noEvent(t, p.ch)

	if err := p.c.RenegotiateCall(sid, editSDP(fixture(t, "call-offer.sdp"), "", "a=inactive")); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("RenegotiateCall with the peer's direction changed: %v, want ErrInvalidArgument", err)
	}
	p.hangUp(sid, ReasonSuccess)
}

func TestCall_RenegotiateNoChange(t *testing.T) {
	t.Parallel()
	p := newCallPeer(t)
	sid, _ := p.active()
	if err := p.c.RenegotiateCall(sid, fixture(t, "call-offer.sdp")); err != nil {
		t.Fatal(err)
	}
	p.renegotiate(sid, false, "", "a=ice-ufrag:wxyz", "a=sendrecv")
	p.hangUp(sid, ReasonSuccess)
}

func TestCall_RenegotiateBlockedByAdd(t *testing.T) {
	t.Parallel()
	p := newCallPeer(t)
	sid, _ := p.active()
	p.peerAdd(sid, "c1", videoEl("responder", "", "wxyz", false))
	if err := p.c.RenegotiateCall(sid, fixture(t, "call-offer.sdp")); !errors.Is(err, ErrCallState) {
		t.Fatalf("RenegotiateCall with a peer add waiting: %v, want ErrCallState", err)
	}
	p.acceptAdd(sid)
	if err := p.c.RenegotiateCall(sid, fixture(t, "call-offer.sdp")); !errors.Is(err, ErrCallState) {
		t.Fatalf("RenegotiateCall with content owed: %v, want ErrCallState", err)
	}
	if err := p.c.AnswerRenegotiation(sid, avAnswer(t, "", false)); err != nil {
		t.Fatal(err)
	}
	p.ack(p.readJingle(jingle.ActionContentAccept))

	if err := p.c.RenegotiateCall(sid, avAnswer(t, "", false)); err != nil {
		t.Fatal(err)
	}
	p.renegotiate(sid, false, "")
	p.hangUp(sid, ReasonSuccess)
}

func TestCall_RenegotiateMixed(t *testing.T) {
	t.Parallel()
	p := newCallPeer(t)
	sid, _ := p.active()
	if err := p.c.RenegotiateCall(sid, editSDP(fixture(t, "call-offer.sdp"), "newu", "a=recvonly")); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("ICE restart and content-modify at once: %v, want ErrInvalidArgument", err)
	}
	if err := p.c.RenegotiateCall(sid, editSDP(fixture(t, "call-offer.sdp"), "newu", "")); err != nil {
		t.Fatal(err)
	}
	p.ack(p.transport("newu", 0))

	if err := p.c.RenegotiateCall(sid, editSDP(fixture(t, "call-offer.sdp"), "new2", "")); !errors.Is(err, ErrCallState) {
		t.Fatalf("second RenegotiateCall: %v, want ErrCallState", err)
	}
	p.quiet()
}

func TestXEP0166_7_2_3_ModifyToApp_Media(t *testing.T) {
	t.Parallel()
	p := newCallPeer(t)
	sid, s := p.initiated()
	j, err := jingle.FromSDP(nil, fixture(t, "call-answer.sdp"), s.Jingle)
	if err != nil {
		t.Fatal(err)
	}
	j.Action, j.SID, j.Responder = jingle.ActionSessionAccept, sid, callPeerJID
	p.write(peerSet(t, "acc", j))
	p.result("acc")
	nextEvent[CallAnswer](t, p.ch)
	p.write(jingleIQ("m2", sid, jingle.ActionContentModify, `<content creator="initiator" name="0" senders="initiator"/>`))
	p.result("m2")

	r := p.renegotiate(sid, true, RenegotiateContentModify, "a=recvonly", "a=setup:active", "a=ice-ufrag:wxyz")
	if !slices.Equal(r.Media, []string{"audio"}) {
		t.Fatalf("got Media %v, want [audio]", r.Media)
	}
	if err := p.c.AnswerRenegotiation(sid, editSDP(fixture(t, "call-offer.sdp"), "", "")); err != nil {
		t.Fatal(err)
	}
	p.hangUp(sid, ReasonSuccess)
}

func TestXEP0176_5_9_RestartIn_Media(t *testing.T) {
	t.Parallel()
	p := newCallPeer(t)
	sid := p.answered()
	p.write(jingleIQ("r1", sid, jingle.ActionTransportInfo, restartEl("bobu")))
	p.result("r1")
	r := p.renegotiate(sid, true, RenegotiateICERestart, "a=ice-ufrag:bobu", "a=setup:actpass")
	if !slices.Equal(r.Media, []string{"audio"}) {
		t.Fatalf("got Media %v, want [audio]", r.Media)
	}
	if err := p.c.AnswerRenegotiation(sid, editSDP(fixture(t, "call-answer.sdp"), "newa", "")); err != nil {
		t.Fatal(err)
	}
	p.hangUp(sid, ReasonSuccess)
}
