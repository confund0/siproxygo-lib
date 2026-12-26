// SPDX-License-Identifier: AGPL-3.0-only

package bisat

import (
	"encoding/xml"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/confund0/siproxygo-lib/internal/jingle"
	"github.com/confund0/siproxygo-lib/internal/xmpp/stanza"
)

const bobFP = "11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF"

func videoEl(creator, senders, u string, cand bool) string {
	s := ""
	if senders != "" {
		s = ` senders="` + senders + `"`
	}
	c := ""
	if cand {
		c = `<candidate component="1" foundation="1" generation="0" id="c1" ip="192.0.2.8" port="6000" priority="2130706431" protocol="udp" type="host"/>`
	}
	return `<content creator="` + creator + `" name="1"` + s + `><description xmlns="urn:xmpp:jingle:apps:rtp:1" media="video">` +
		`<payload-type id="96" name="VP8" clockrate="90000"/></description>` +
		`<transport xmlns="urn:xmpp:jingle:transports:ice-udp:1" ufrag="` + u + `" pwd="pwdpwdpwdpwdpwdpwdpwdpwd">` +
		`<fingerprint xmlns="urn:xmpp:jingle:apps:dtls:0" hash="sha-256" setup="active">` + bobFP + `</fingerprint>` + c + `</transport></content>`
}

func stubEl(creator, name, media string) string {
	return `<content creator="` + creator + `" name="` + name + `"><description xmlns="urn:xmpp:jingle:apps:rtp:1" media="` + media + `"/>` +
		`<transport xmlns="urn:xmpp:jingle:transports:ice-udp:1"/></content>`
}

func avSDP(t *testing.T, setup, dir string, port0 bool) string {
	t.Helper()
	s := editSDP(strings.ReplaceAll(fixture(t, "call-offer-av.sdp"), "a=setup:actpass", setup), "", "")
	i := strings.Index(s, "m=video")
	v := s[i:]
	if dir != "" {
		v = strings.Replace(v, "a=sendrecv", dir, 1)
	}
	if port0 {
		v = strings.Replace(v, "m=video 9", "m=video 0", 1)
	}
	return s[:i] + v
}

func avAnswer(t *testing.T, dir string, port0 bool) string {
	t.Helper()
	return avSDP(t, "a=setup:passive", dir, port0)
}

func (p *callPeer) peerAdd(sid, id, content string) {
	p.t.Helper()
	p.write(jingleIQ(id, sid, jingle.ActionContentAdd, content))
	p.result(id)
	if a := nextEvent[CallContentAdd](p.t, p.ch); a.SID != sid || !slices.Equal(a.Media, []string{"video"}) || !slices.Equal(a.Mids, []string{"1"}) || a.Withdrawn {
		p.t.Fatalf("got %+v, want CallContentAdd of %s with video mid 1", a, sid)
	}
}

func (p *callPeer) acceptAdd(sid string, lines ...string) {
	p.t.Helper()
	if err := p.c.AcceptContentAdd(sid); err != nil {
		p.t.Fatal(err)
	}
	p.renegotiate(sid, true, RenegotiateContentAdd, append([]string{"m=video 9 UDP/TLS/RTP/SAVPF 96", "a=mid:1"}, lines...)...)
}

func (p *callPeer) candidateOf(sid, mid string, index int) {
	p.t.Helper()
	if c := nextEvent[CallCandidate](p.t, p.ch); c.SID != sid || c.Candidate.Mid != mid || c.Candidate.MLineIndex != index {
		p.t.Fatalf("got %+v, want a candidate of %s mid %s index %d", c, sid, mid, index)
	}
}

func oneContent(t *testing.T, s callStanza, creator, name string) jingle.Content {
	t.Helper()
	ct := s.Jingle.Contents
	if len(ct) != 1 || ct[0].Creator != creator || ct[0].Name != name {
		t.Fatalf("%s %+v, want one content %s of %s", s.Jingle.Action, s.Jingle, name, creator)
	}
	return ct[0]
}

func isStub(t *testing.T, ct jingle.Content, media string) {
	t.Helper()
	if d, tr := ct.Description, ct.Transport; d == nil || d.Media != media || len(d.PayloadTypes) != 0 || tr == nil || tr.Ufrag != "" || len(tr.Candidates) != 0 {
		t.Fatalf("content %+v, want a stub with an empty %s description and an empty transport", ct, media)
	}
}

func groupEl(names ...string) string {
	s := `<group xmlns="urn:xmpp:jingle:apps:grouping:0" semantics="BUNDLE">`
	for _, n := range names {
		s += `<content name="` + n + `"/>`
	}
	return s + `</group>`
}

func TestXEP0166_7_2_2_OnlyAdded(t *testing.T) {
	t.Parallel()
	p := newCallPeer(t)
	sid, _ := p.active()
	if err := p.c.RenegotiateCall(sid, fixture(t, "call-offer-av.sdp")); err != nil {
		t.Fatal(err)
	}
	s := p.readJingle(jingle.ActionContentAdd)
	ct := oneContent(t, s, "initiator", "1")
	if d, tr := ct.Description, ct.Transport; d == nil || d.Media != "video" || len(d.PayloadTypes) != 1 || tr == nil || tr.Ufrag != "abcd" || tr.Fingerprint == nil {
		t.Fatalf("content-add content %+v, want video with its payload type, transport and fingerprint", ct)
	}
	if g := s.Jingle.Group; g == nil || len(g.Contents) != 2 {
		t.Fatalf("content-add group %+v, want BUNDLE 0 1", g)
	}
	p.ack(s)

	if err := p.c.RenegotiateCall(sid, editSDP(fixture(t, "call-offer-av.sdp"), "newu", "")); !errors.Is(err, ErrCallState) {
		t.Fatalf("RenegotiateCall with a content-add pending: %v, want ErrCallState", err)
	}
	p.write(jingleIQ("a1", sid, jingle.ActionContentAccept, videoEl("initiator", "", "wxyz", true)))
	p.result("a1")
	p.renegotiate(sid, false, RenegotiateContentAdd, "m=video 9 UDP/TLS/RTP/SAVPF 96", "a=mid:1", "a=setup:active", "a=sendrecv")
	p.candidateOf(sid, "1", 1)

	p.write(jingleIQ("a2", sid, jingle.ActionContentAccept, videoEl("initiator", "", "wxyz", false)))
	p.replyCond("a2", stanza.UnexpectedRequest, jingle.CondOutOfOrder)
	p.hangUp(sid, ReasonSuccess)
}

func TestCall_ContentAddRejected(t *testing.T) {
	t.Parallel()
	p := newCallPeer(t)
	sid, _ := p.active()
	if err := p.c.RenegotiateCall(sid, fixture(t, "call-offer-av.sdp")); err != nil {
		t.Fatal(err)
	}
	p.ack(p.readJingle(jingle.ActionContentAdd))

	p.write(jingleIQ("r0", sid, jingle.ActionContentReject, stubEl("initiator", "2", "video")))
	p.replyCond("r0", stanza.UnexpectedRequest, jingle.CondOutOfOrder)
	p.write(jingleIQ("r1", sid, jingle.ActionContentReject, stubEl("initiator", "1", "video")))
	p.result("r1")
	r := p.renegotiate(sid, false, RenegotiateContentAdd, "a=mid:1", "a=inactive", "a=ice-ufrag:wxyz")
	if !strings.Contains(r.SDP, "m=video 9 UDP/TLS/RTP/SAVPF 96\r\n") {
		t.Fatalf("SDP %q, want our video section", r.SDP)
	}

	if err := p.c.RenegotiateCall(sid, avSDP(t, "a=setup:actpass", "a=inactive", false)); err != nil {
		t.Fatal(err)
	}
	p.renegotiate(sid, false, "", "a=mid:1", "a=inactive")
	p.hangUp(sid, ReasonSuccess)
}

func TestXEP0166_7_2_2_ContentAddAccept(t *testing.T) {
	t.Parallel()
	p := newCallPeer(t)
	sid, _ := p.active()

	p.peerAdd(sid, "c1", videoContent)
	p.acceptAdd(sid, "a=ice-ufrag:vvvv", "a=setup:active", "a=fingerprint:sha-256 "+bobFP)
	p.candidateOf(sid, "1", 1)
	if err := p.c.AcceptContentAdd(sid); !errors.Is(err, ErrCallState) {
		t.Fatalf("second AcceptContentAdd: %v, want ErrCallState", err)
	}
	if err := p.c.AnswerRenegotiation(sid, avAnswer(t, "", false)); err != nil {
		t.Fatal(err)
	}
	s := p.readJingle(jingle.ActionContentAccept)
	ct := oneContent(t, s, "responder", "1")
	if d, tr := ct.Description, ct.Transport; d == nil || d.Media != "video" || len(d.PayloadTypes) != 1 || tr == nil || tr.Ufrag != "abcd" ||
		tr.Fingerprint == nil || tr.Fingerprint.Setup != "passive" || ct.Senders != jingle.SendersBoth {
		t.Fatalf("content-accept content %+v, want video with our transport and fingerprint", ct)
	}
	p.ack(s)
	p.quiet()
}

func TestXEP0338_ContentAcceptGroup(t *testing.T) {
	t.Parallel()
	p := newCallPeer(t)
	sid, _ := p.active()
	p.peerAdd(sid, "c1", videoContent)
	p.acceptAdd(sid)
	p.candidateOf(sid, "1", 1)
	if err := p.c.AnswerRenegotiation(sid, avAnswer(t, "", false)); err != nil {
		t.Fatal(err)
	}
	s := p.readJingle(jingle.ActionContentAccept)
	if g := s.Jingle.Group; g == nil || g.Semantics != "BUNDLE" || len(g.Contents) != 2 ||
		g.Contents[0].Name != "0" || g.Contents[1].Name != "1" {
		t.Fatalf("content-accept group %+v, want BUNDLE 0 1", g)
	}
	p.ack(s)
	p.quiet()
}

func TestXEP0338_PeerAddGroup(t *testing.T) {
	t.Parallel()
	p := newCallPeer(t)
	sid, _ := p.active()
	p.peerAdd(sid, "c1", videoContent+groupEl("1", "0"))
	p.acceptAdd(sid, "a=group:BUNDLE 1 0")
	p.candidateOf(sid, "1", 1)
	p.hangUp(sid, ReasonSuccess)
}

func TestXEP0338_PeerAcceptGroup(t *testing.T) {
	t.Parallel()
	p := newCallPeer(t)
	sid, _ := p.active()
	if err := p.c.RenegotiateCall(sid, fixture(t, "call-offer-av.sdp")); err != nil {
		t.Fatal(err)
	}
	p.ack(p.readJingle(jingle.ActionContentAdd))
	p.write(jingleIQ("a1", sid, jingle.ActionContentAccept, videoEl("initiator", "", "wxyz", false)+groupEl("1", "0")))
	p.result("a1")
	p.renegotiate(sid, false, RenegotiateContentAdd, "a=group:BUNDLE 1 0")
	p.hangUp(sid, ReasonSuccess)
}

func TestXEP0166_7_2_2_ContentAddReject(t *testing.T) {
	t.Parallel()
	p := newCallPeer(t)

	in := p.incoming("audio")
	p.write(jingleIQ("c0", in, jingle.ActionContentAdd, videoContent))
	p.replyCond("c0", stanza.UnexpectedRequest, jingle.CondOutOfOrder)
	sid, _ := p.active()
	p.peerAdd(sid, "c1", videoContent)

	p.write(jingleIQ("c2", sid, jingle.ActionContentAdd, videoContent))
	p.replyCond("c2", stanza.UnexpectedRequest, jingle.CondOutOfOrder)
	if err := p.c.RejectContentAdd(sid); err != nil {
		t.Fatal(err)
	}
	s := p.readJingle(jingle.ActionContentReject)
	ct := oneContent(t, s, "responder", "1")
	if ct.Senders != jingle.SendersBoth || s.Jingle.Reason != nil {
		t.Fatalf("content-reject %+v, want the stub of content 1 with no reason", s.Jingle)
	}
	isStub(t, ct, "video")

	p.iqError(s, "feature-not-implemented")
	noEvent(t, p.ch)
	if err := p.c.RejectContentAdd(sid); !errors.Is(err, ErrCallState) {
		t.Fatalf("second RejectContentAdd: %v, want ErrCallState", err)
	}

	p.write(jingleIQ("c3", sid, jingle.ActionContentAdd, `<content creator="responder" name="2"><description xmlns="urn:xmpp:jingle:apps:rtp:1" media="video"/></content>`))
	p.replyCond("c3", stanza.BadRequest, xml.Name{})

	p.write(jingleIQ("c4", sid, jingle.ActionContentAdd, strings.Replace(videoContent, `name="1"`, `name="0"`, 1)))
	p.result("c4")
	if s := p.readJingle(jingle.ActionSessionTerminate); s.Jingle.Reason == nil || s.Jingle.Reason.Condition != string(ReasonFailedApplication) {
		t.Fatalf("session-terminate %+v, want failed-application", s.Jingle)
	}
	if e := p.ended(sid, ReasonFailedApplication); e.By != CallEndedByLocal {
		t.Fatalf("got %+v, want By local", e)
	}
}

func TestXEP0167_11_4_RejectUnsupported(t *testing.T) {
	t.Parallel()
	p := newCallPeer(t)
	sid, _ := p.active()
	p.peerAdd(sid, "c1", videoEl("responder", "", "wxyz", false))
	p.acceptAdd(sid)

	if err := p.c.AnswerRenegotiation(sid, avAnswer(t, "", true)); err != nil {
		t.Fatal(err)
	}
	s := p.readJingle(jingle.ActionContentReject)
	isStub(t, oneContent(t, s, "responder", "1"), "video")
	if r := s.Jingle.Reason; r == nil || r.Condition != string(ReasonFailedApplication) {
		t.Fatalf("content-reject reason %+v, want failed-application", r)
	}
	p.ack(s)
	p.quiet()
}

func TestCall_ContentAcceptRecvOnly(t *testing.T) {
	t.Parallel()
	t.Run("recvonly", func(t *testing.T) {
		p := newCallPeer(t)
		sid, _ := p.active()
		p.peerAdd(sid, "c1", videoEl("responder", "", "wxyz", false))
		p.acceptAdd(sid)

		if err := p.c.AnswerRenegotiation(sid, "not sdp"); !errors.Is(err, ErrInvalidArgument) {
			t.Fatalf("AnswerRenegotiation with a bad SDP: %v, want ErrInvalidArgument", err)
		}

		if err := p.c.AnswerRenegotiation(sid, avAnswer(t, "a=sendonly", false)); !errors.Is(err, ErrInvalidArgument) {
			t.Fatalf("AnswerRenegotiation sendonly: %v, want ErrInvalidArgument", err)
		}
		if err := p.c.AnswerRenegotiation(sid, avAnswer(t, "a=recvonly", false)); err != nil {
			t.Fatal(err)
		}

		s := p.readJingle(jingle.ActionContentModify)
		if ct := oneContent(t, s, "responder", "1"); ct.Senders != jingle.SendersResponder {
			t.Fatalf("content-modify %+v, want senders responder", ct)
		}
		p.ack(s)
		s = p.readJingle(jingle.ActionContentAccept)
		if ct := oneContent(t, s, "responder", "1"); ct.Senders != jingle.SendersResponder {
			t.Fatalf("content-accept %+v, want senders responder", ct)
		}
		p.ack(s)
		p.quiet()
	})
	t.Run("inactive", func(t *testing.T) {
		p := newCallPeer(t)
		sid, _ := p.active()
		p.peerAdd(sid, "c1", videoEl("responder", "", "wxyz", false))
		p.acceptAdd(sid)
		if err := p.c.AnswerRenegotiation(sid, avAnswer(t, "a=inactive", false)); err != nil {
			t.Fatal(err)
		}
		s := p.readJingle(jingle.ActionContentReject)
		isStub(t, oneContent(t, s, "responder", "1"), "video")
		if s.Jingle.Reason != nil {
			t.Fatalf("content-reject reason %+v, want none", s.Jingle.Reason)
		}
		p.ack(s)
		p.quiet()
	})
}

func TestXEP0166_7_2_5_RetractOnlyAdded(t *testing.T) {
	t.Parallel()
	p := newCallPeer(t)
	sid, _ := p.active()
	if err := p.c.RenegotiateCall(sid, fixture(t, "call-offer-av.sdp")); err != nil {
		t.Fatal(err)
	}
	p.ack(p.readJingle(jingle.ActionContentAdd))

	if err := p.c.RenegotiateCall(sid, strings.Replace(fixture(t, "call-offer-av.sdp"), "m=audio 9", "m=audio 0", 1)); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("RenegotiateCall with the audio section rejected: %v, want ErrInvalidArgument", err)
	}
	if err := p.c.RenegotiateCall(sid, strings.Replace(fixture(t, "call-offer-av.sdp"), "m=video 9", "m=video 0", 1)); err != nil {
		t.Fatal(err)
	}
	s := p.readJingle(jingle.ActionContentRemove)
	isStub(t, oneContent(t, s, "initiator", "1"), "video")
	p.renegotiate(sid, false, RenegotiateContentRemove, "m=video 9 UDP/TLS/RTP/SAVPF 96", "a=mid:1", "a=inactive")
	p.ack(s)

	p.write(jingleIQ("a1", sid, jingle.ActionContentAccept, videoEl("initiator", "", "wxyz", false)))
	p.replyCond("a1", stanza.UnexpectedRequest, jingle.CondOutOfOrder)
	p.hangUp(sid, ReasonSuccess)
}

func TestXEP0166_7_2_5_RemoveInactive(t *testing.T) {
	t.Parallel()
	p := newCallPeer(t)
	sid, _ := p.active()

	p.peerAdd(sid, "c1", videoEl("responder", "", "wxyz", false))
	p.write(jingleIQ("x1", sid, jingle.ActionContentRemove, stubEl("responder", "1", "video")))
	p.result("x1")
	if w := nextEvent[CallContentAdd](t, p.ch); w.SID != sid || !w.Withdrawn || !slices.Equal(w.Mids, []string{"1"}) || !slices.Equal(w.Media, []string{"video"}) {
		t.Fatalf("got %+v, want CallContentAdd withdrawn for mid 1", w)
	}
	if err := p.c.AcceptContentAdd(sid); !errors.Is(err, ErrCallState) {
		t.Fatalf("AcceptContentAdd after the withdraw: %v, want ErrCallState", err)
	}

	p.peerAdd(sid, "c2", videoEl("responder", "", "wxyz", false))
	p.acceptAdd(sid)
	if err := p.c.AnswerRenegotiation(sid, avAnswer(t, "", false)); err != nil {
		t.Fatal(err)
	}
	p.ack(p.readJingle(jingle.ActionContentAccept))
	p.write(jingleIQ("x2", sid, jingle.ActionContentRemove, stubEl("responder", "1", "video")))
	p.result("x2")
	p.renegotiate(sid, true, RenegotiateContentRemove, "a=mid:1", "a=inactive")
	if err := p.c.AnswerRenegotiation(sid, avAnswer(t, "a=inactive", false)); err != nil {
		t.Fatal(err)
	}

	p.write(jingleIQ("t1", sid, jingle.ActionTransportInfo, candidateEl("1", "wxyz", "192.0.2.9")))
	p.result("t1")
	noEvent(t, p.ch)
	p.quiet()
}

func TestXEP0166_7_2_5_RemoveOwed(t *testing.T) {
	t.Parallel()
	p := newCallPeer(t)
	sid, _ := p.active()
	p.peerAdd(sid, "c1", videoEl("responder", "", "wxyz", false))
	p.acceptAdd(sid)
	p.write(jingleIQ("x1", sid, jingle.ActionContentRemove, stubEl("responder", "1", "video")))
	p.result("x1")
	if w := nextEvent[CallContentAdd](t, p.ch); w.SID != sid || !w.Withdrawn || !slices.Equal(w.Mids, []string{"1"}) || !slices.Equal(w.Media, []string{"video"}) {
		t.Fatalf("got %+v, want CallContentAdd withdrawn for mid 1", w)
	}
	noEvent(t, p.ch)

	if err := p.c.AnswerRenegotiation(sid, avAnswer(t, "", false)); err != nil {
		t.Fatal(err)
	}
	p.quiet()
}

func TestXEP0166_7_2_5_RestartExcludesRemoved(t *testing.T) {
	t.Parallel()
	p := newCallPeer(t)
	sid, _ := p.active()
	p.peerAdd(sid, "c1", videoEl("responder", "", "wxyz", false))
	p.acceptAdd(sid)
	if err := p.c.AnswerRenegotiation(sid, avAnswer(t, "", false)); err != nil {
		t.Fatal(err)
	}
	p.ack(p.readJingle(jingle.ActionContentAccept))
	p.write(jingleIQ("x1", sid, jingle.ActionContentRemove, stubEl("responder", "1", "video")))
	p.result("x1")
	p.renegotiate(sid, true, RenegotiateContentRemove, "a=mid:1", "a=inactive")
	if err := p.c.AnswerRenegotiation(sid, avAnswer(t, "a=inactive", false)); err != nil {
		t.Fatal(err)
	}
	if err := p.c.RenegotiateCall(sid, editSDP(avAnswer(t, "a=inactive", false), "newu", "")); err != nil {
		t.Fatal(err)
	}
	s := p.transport("newu", 0)
	if ct := s.Jingle.Contents[0]; ct.Name != "0" {
		t.Fatalf("transport-info %+v, want only content 0", s.Jingle)
	}
	p.ack(s)
	p.hangUp(sid, ReasonSuccess)
}

func TestXEP0166_7_2_5_RemoveLastTerminates(t *testing.T) {
	t.Parallel()
	p := newCallPeer(t)
	sid, _ := p.active()
	p.write(jingleIQ("x1", sid, jingle.ActionContentRemove, stubEl("initiator", "0", "audio")))
	p.result("x1")
	if s := p.readJingle(jingle.ActionSessionTerminate); s.Jingle.Reason == nil || s.Jingle.Reason.Condition != string(ReasonSuccess) {
		t.Fatalf("session-terminate %+v, want success", s.Jingle)
	}
	p.readJMI("finish")
	if e := p.ended(sid, ReasonSuccess); e.By != CallEndedByPeer {
		t.Fatalf("got %+v, want By peer", e)
	}
}

func TestXEP0166_7_2_16_TieBreakContentAdd(t *testing.T) {
	t.Parallel()
	t.Run("initiator", func(t *testing.T) {
		p := newCallPeer(t)
		sid, _ := p.active()
		if err := p.c.RenegotiateCall(sid, fixture(t, "call-offer-av.sdp")); err != nil {
			t.Fatal(err)
		}
		p.ack(p.readJingle(jingle.ActionContentAdd))
		p.write(jingleIQ("g1", sid, jingle.ActionContentAdd, videoEl("responder", "", "wxyz", false)))
		p.replyCond("g1", stanza.Conflict, jingle.CondTieBreak)
		noEvent(t, p.ch)

		p.write(jingleIQ("a1", sid, jingle.ActionContentAccept, videoEl("initiator", "", "wxyz", false)))
		p.result("a1")
		p.renegotiate(sid, false, RenegotiateContentAdd, "a=mid:1")
	})
	t.Run("responder", func(t *testing.T) {
		p := newCallPeer(t)
		sid := p.answered()
		if err := p.c.RenegotiateCall(sid, strings.ReplaceAll(fixture(t, "call-answer-av.sdp"), "a=setup:active", "a=setup:actpass")); err != nil {
			t.Fatal(err)
		}
		s := p.readJingle(jingle.ActionContentAdd)
		oneContent(t, s, "responder", "1")

		p.write(jingleIQ("g1", sid, jingle.ActionContentAdd, videoEl("initiator", "", "bobu", false)))
		p.result("g1")
		p.renegotiate(sid, true, RenegotiateContentAdd, "m=video 9 UDP/TLS/RTP/SAVPF 96", "a=mid:1", "a=ice-ufrag:bobu")
		if err := p.c.AcceptContentAdd(sid); !errors.Is(err, ErrCallState) {
			t.Fatalf("AcceptContentAdd after the automatic accept: %v, want ErrCallState", err)
		}
		p.tieBreak(s)
		noEvent(t, p.ch)
		if err := p.c.AnswerRenegotiation(sid, fixture(t, "call-answer-av.sdp")); err != nil {
			t.Fatal(err)
		}
		s = p.readJingle(jingle.ActionContentAccept)
		if ct := oneContent(t, s, "initiator", "1"); ct.Transport == nil || ct.Transport.Ufrag != "wxyz" {
			t.Fatalf("content-accept content %+v, want our transport", ct)
		}
		p.ack(s)
		p.quiet()
	})
}

func TestXEP0166_7_2_16_DifferentSendersKeepsOurs(t *testing.T) {
	t.Parallel()
	p := newCallPeer(t)
	sid, _ := p.active()
	if err := p.c.RenegotiateCall(sid, fixture(t, "call-offer-av.sdp")); err != nil {
		t.Fatal(err)
	}
	p.ack(p.readJingle(jingle.ActionContentAdd))
	p.write(jingleIQ("g1", sid, jingle.ActionContentAdd, videoEl("responder", "initiator", "wxyz", false)))
	p.result("g1")
	noEvent(t, p.ch)
	s := p.readJingle(jingle.ActionContentReject)
	isStub(t, oneContent(t, s, "responder", "1"), "video")
	p.ack(s)

	p.write(jingleIQ("a1", sid, jingle.ActionContentAccept, videoEl("initiator", "", "wxyz", false)))
	p.result("a1")
	p.renegotiate(sid, false, RenegotiateContentAdd, "a=mid:1")
	p.hangUp(sid, ReasonSuccess)
}

func TestXEP0166_7_2_16_OmittedSendersMeansBoth(t *testing.T) {
	t.Parallel()
	p := newCallPeer(t)
	sid := p.answered()
	sdp := strings.ReplaceAll(fixture(t, "call-answer-av.sdp"), "a=setup:active", "a=setup:actpass")
	sdp = strings.Replace(sdp, "a=mid:1\na=rtpmap:96", "a=mid:1\na=recvonly\na=rtpmap:96", 1)
	if err := p.c.RenegotiateCall(sid, sdp); err != nil {
		t.Fatal(err)
	}
	s := p.readJingle(jingle.ActionContentAdd)
	if ct := oneContent(t, s, "responder", "1"); ct.Senders != jingle.SendersInitiator {
		t.Fatalf("our content-add %+v, want senders initiator (recvonly)", ct)
	}
	p.ack(s)
	p.write(jingleIQ("g1", sid, jingle.ActionContentAdd, videoEl("initiator", "", "bobu", false)))
	p.result("g1")
	noEvent(t, p.ch)
	r := p.readJingle(jingle.ActionContentReject)
	isStub(t, oneContent(t, r, "initiator", "1"), "video")
	p.ack(r)

	p.write(jingleIQ("a1", sid, jingle.ActionContentAccept, videoEl("responder", "", "wxyz", false)))
	p.result("a1")
	p.renegotiate(sid, false, RenegotiateContentAdd, "a=mid:1")
	p.quiet()
}

func TestCall_ContentAddCandidatesHeld(t *testing.T) {
	t.Parallel()
	p := newCallPeer(t)
	sid, _ := p.active()
	p.peerAdd(sid, "c1", videoEl("responder", "", "vvvv", false))
	p.write(jingleIQ("t1", sid, jingle.ActionTransportInfo, candidateEl("1", "vvvv", "192.0.2.9")))
	p.result("t1")
	noEvent(t, p.ch)
	p.acceptAdd(sid, "a=ice-ufrag:vvvv")
	want := ICECandidate{Candidate: candidateSDP("192.0.2.9"), Mid: "1", MLineIndex: 1, Ufrag: "vvvv"}
	if c := nextEvent[CallCandidate](t, p.ch); c.SID != sid || c.Candidate != want {
		t.Fatalf("got %+v, want %+v", c, want)
	}
}

func TestCall_ContentModifyPendingAdd(t *testing.T) {
	t.Parallel()
	p := newCallPeer(t)
	sid, _ := p.active()
	if err := p.c.RenegotiateCall(sid, fixture(t, "call-offer-av.sdp")); err != nil {
		t.Fatal(err)
	}
	p.ack(p.readJingle(jingle.ActionContentAdd))
	p.write(jingleIQ("m1", sid, jingle.ActionContentModify, `<content creator="initiator" name="1" senders="initiator"/>`))
	p.result("m1")
	noEvent(t, p.ch)
	p.write(jingleIQ("a1", sid, jingle.ActionContentAccept, videoEl("initiator", "", "wxyz", false)))
	p.result("a1")

	p.renegotiate(sid, false, RenegotiateContentAdd, "a=mid:1", "a=recvonly")
	p.hangUp(sid, ReasonSuccess)
}

func TestCall_ContentAddWhileOfferOpen(t *testing.T) {
	t.Parallel()
	p := newCallPeer(t)
	sid, _ := p.active()
	p.write(jingleIQ("m0", sid, jingle.ActionContentModify, `<content creator="initiator" name="0" senders="initiator"/>`))
	p.result("m0")
	p.renegotiate(sid, true, RenegotiateContentModify, "a=recvonly", "a=setup:active", "a=ice-ufrag:wxyz")
	p.write(jingleIQ("c1", sid, jingle.ActionContentAdd, videoEl("responder", "", "wxyz", false)))
	p.replyCond("c1", stanza.UnexpectedRequest, jingle.CondOutOfOrder)
	noEvent(t, p.ch)
	if err := p.c.AnswerRenegotiation(sid, editSDP(fixture(t, "call-offer.sdp"), "", "")); err != nil {
		t.Fatal(err)
	}
	p.hangUp(sid, ReasonSuccess)
}

func TestXEP0338_PeerAddNoGroupKeeps(t *testing.T) {
	t.Parallel()
	p := newCallPeer(t)
	sid, s := p.initiated()
	answer := strings.Replace(fixture(t, "call-answer.sdp"), "m=audio", "a=group:BUNDLE 0\r\nm=audio", 1)
	j, err := jingle.FromSDP(nil, answer, s.Jingle)
	if err != nil {
		t.Fatal(err)
	}
	j.Action, j.SID, j.Responder = jingle.ActionSessionAccept, sid, callPeerJID
	p.write(peerSet(t, "acc-"+sid, j))
	p.result("acc-" + sid)
	nextEvent[CallAnswer](t, p.ch)
	p.peerAdd(sid, "c1", videoContent)
	p.acceptAdd(sid, "a=group:BUNDLE 0 1")
	p.candidateOf(sid, "1", 1)
	p.hangUp(sid, ReasonSuccess)
}

func TestXEP0166_7_2_2_ContentAddAccept_Media(t *testing.T) {
	t.Parallel()
	p := newCallPeer(t)
	sid, _ := p.active()
	if err := p.c.RenegotiateCall(sid, fixture(t, "call-offer-av.sdp")); err != nil {
		t.Fatal(err)
	}
	p.ack(p.readJingle(jingle.ActionContentAdd))
	p.write(jingleIQ("a1", sid, jingle.ActionContentAccept, videoEl("initiator", "", "wxyz", false)))
	p.result("a1")
	r := p.renegotiate(sid, false, RenegotiateContentAdd, "m=video 9 UDP/TLS/RTP/SAVPF 96", "a=mid:1")
	if !slices.Equal(r.Media, []string{"audio", "video"}) {
		t.Fatalf("got Media %v, want [audio video]", r.Media)
	}
	p.hangUp(sid, ReasonSuccess)
}

func TestXEP0166_7_2_2_ContentAddReject_Media(t *testing.T) {
	t.Parallel()
	p := newCallPeer(t)
	sid, _ := p.active()
	if err := p.c.RenegotiateCall(sid, fixture(t, "call-offer-av.sdp")); err != nil {
		t.Fatal(err)
	}
	p.ack(p.readJingle(jingle.ActionContentAdd))
	p.write(jingleIQ("r1", sid, jingle.ActionContentReject, stubEl("initiator", "1", "video")))
	p.result("r1")
	r := p.renegotiate(sid, false, RenegotiateContentAdd, "a=mid:1", "a=inactive", "a=ice-ufrag:wxyz")
	if !slices.Equal(r.Media, []string{"audio"}) {
		t.Fatalf("got Media %v, want [audio]", r.Media)
	}
	p.hangUp(sid, ReasonSuccess)
}

func TestXEP0166_7_2_16_GlareAdd_Media(t *testing.T) {
	t.Parallel()
	p := newCallPeer(t)
	sid := p.answered()
	if err := p.c.RenegotiateCall(sid, strings.ReplaceAll(fixture(t, "call-answer-av.sdp"), "a=setup:active", "a=setup:actpass")); err != nil {
		t.Fatal(err)
	}
	s := p.readJingle(jingle.ActionContentAdd)
	oneContent(t, s, "responder", "1")
	p.write(jingleIQ("g1", sid, jingle.ActionContentAdd, videoEl("initiator", "", "bobu", false)))
	p.result("g1")
	r := p.renegotiate(sid, true, RenegotiateContentAdd, "m=video 9 UDP/TLS/RTP/SAVPF 96", "a=mid:1", "a=ice-ufrag:bobu")
	if !slices.Equal(r.Media, []string{"audio", "video"}) {
		t.Fatalf("got Media %v, want [audio video]", r.Media)
	}
	p.tieBreak(s)
	if err := p.c.AnswerRenegotiation(sid, fixture(t, "call-answer-av.sdp")); err != nil {
		t.Fatal(err)
	}
	p.ack(p.readJingle(jingle.ActionContentAccept))
	p.quiet()
}

func TestXEP0166_7_2_5_ContentRemove_Media(t *testing.T) {
	t.Parallel()
	p := newCallPeer(t)
	sid, _ := p.active()
	p.peerAdd(sid, "c1", videoEl("responder", "", "wxyz", false))
	p.acceptAdd(sid)
	if err := p.c.AnswerRenegotiation(sid, avAnswer(t, "", false)); err != nil {
		t.Fatal(err)
	}
	p.ack(p.readJingle(jingle.ActionContentAccept))
	p.write(jingleIQ("x2", sid, jingle.ActionContentRemove, stubEl("responder", "1", "video")))
	p.result("x2")
	r := p.renegotiate(sid, true, RenegotiateContentRemove, "a=mid:1", "a=inactive")
	if !slices.Equal(r.Media, []string{"audio"}) {
		t.Fatalf("got Media %v, want [audio]", r.Media)
	}
	p.quiet()
}
