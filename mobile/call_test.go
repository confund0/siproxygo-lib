// SPDX-License-Identifier: AGPL-3.0-only

package mobile

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/confund0/siproxygo-lib"
)

func newCallTestClient(t *testing.T) (*Client, *fakeListener) {
	t.Helper()
	l := &fakeListener{}
	c, err := NewClient(`{"jid":"a@b","password":"p","storePath":"s","storeKey":"`+validKey()+`"}`, l)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	return c, l
}

func TestEncodeCallIncoming(t *testing.T) {
	when := time.UnixMilli(1700000000123)
	kind, payload, ok := encodeCallIncoming(bisat.CallIncoming{
		SID: "s1", From: "bob@localhost", Media: []string{"audio", "video"},
		Delay: when, Replaces: "s0",
	})
	if !ok || kind != "callIncoming" {
		t.Fatalf("kind = %q, ok = %v, want callIncoming, true", kind, ok)
	}
	b, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var got callIncomingEvent
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatalf("unmarshal %s: %v", b, err)
	}
	if got.SID != "s1" || got.From != "bob@localhost" || len(got.Media) != 2 ||
		got.DelayMillis != 1700000000123 || got.Replaces != "s0" {
		t.Fatalf("got %+v", got)
	}
}

func TestEncodeCallIncoming_Unhandled(t *testing.T) {
	if _, _, ok := encodeCallIncoming(bisat.PresenceChanged{From: "bob@localhost"}); ok {
		t.Fatalf("encodeCallIncoming handled a PresenceChanged event")
	}
}

func TestEncodeCallRinging(t *testing.T) {
	kind, payload, ok := encodeCallRinging(bisat.CallRinging{SID: "s1", From: "bob@localhost"})
	if !ok || kind != "callRinging" {
		t.Fatalf("kind = %q, ok = %v, want callRinging, true", kind, ok)
	}
	b, _ := json.Marshal(payload)
	var got callRingingEvent
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatalf("unmarshal %s: %v", b, err)
	}
	if got.SID != "s1" || got.From != "bob@localhost" {
		t.Fatalf("got %+v", got)
	}
}

func TestEncodeCallAccepted(t *testing.T) {
	kind, payload, ok := encodeCallAccepted(bisat.CallAccepted{SID: "s1", From: "bob@localhost/r"})
	if !ok || kind != "callAccepted" {
		t.Fatalf("kind = %q, ok = %v, want callAccepted, true", kind, ok)
	}
	b, _ := json.Marshal(payload)
	var got callAcceptedEvent
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatalf("unmarshal %s: %v", b, err)
	}
	if got.SID != "s1" || got.From != "bob@localhost/r" {
		t.Fatalf("got %+v", got)
	}
}

func TestEncodeCallOffer(t *testing.T) {
	kind, payload, ok := encodeCallOffer(bisat.CallOffer{SID: "s1", From: "bob@localhost/r", SDP: "v=0..."})
	if !ok || kind != "callOffer" {
		t.Fatalf("kind = %q, ok = %v, want callOffer, true", kind, ok)
	}
	b, _ := json.Marshal(payload)
	var got callOfferEvent
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatalf("unmarshal %s: %v", b, err)
	}
	if got.SID != "s1" || got.From != "bob@localhost/r" || got.SDP != "v=0..." {
		t.Fatalf("got %+v", got)
	}
}

func TestEncodeCallAnswer(t *testing.T) {
	kind, payload, ok := encodeCallAnswer(bisat.CallAnswer{SID: "s1", SDP: "v=0..."})
	if !ok || kind != "callAnswer" {
		t.Fatalf("kind = %q, ok = %v, want callAnswer, true", kind, ok)
	}
	b, _ := json.Marshal(payload)
	var got callAnswerEvent
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatalf("unmarshal %s: %v", b, err)
	}
	if got.SID != "s1" || got.SDP != "v=0..." {
		t.Fatalf("got %+v", got)
	}
}

func TestEncodeCallCandidate(t *testing.T) {
	kind, payload, ok := encodeCallCandidate(bisat.CallCandidate{
		SID: "s1",
		Candidate: bisat.ICECandidate{
			Candidate: "candidate:1 1 UDP 1 1.2.3.4 9 typ host", Mid: "0", MLineIndex: 0, Ufrag: "abcd",
		},
	})
	if !ok || kind != "callCandidate" {
		t.Fatalf("kind = %q, ok = %v, want callCandidate, true", kind, ok)
	}
	b, _ := json.Marshal(payload)
	var got callCandidateEvent
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatalf("unmarshal %s: %v", b, err)
	}
	if got.SID != "s1" || got.Candidate.Candidate != "candidate:1 1 UDP 1 1.2.3.4 9 typ host" ||
		got.Candidate.Mid != "0" || got.Candidate.Ufrag != "abcd" {
		t.Fatalf("got %+v", got)
	}
}

func TestEncodeCallEnded(t *testing.T) {
	kind, payload, ok := encodeCallEnded(bisat.CallEnded{
		SID: "s1", Reason: bisat.ReasonSuccess, Text: "bye", By: bisat.CallEndedByPeer, Elsewhere: true,
	})
	if !ok || kind != "callEnded" {
		t.Fatalf("kind = %q, ok = %v, want callEnded, true", kind, ok)
	}
	b, _ := json.Marshal(payload)
	var got callEndedEvent
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatalf("unmarshal %s: %v", b, err)
	}
	if got.SID != "s1" || got.Reason != "success" || got.Text != "bye" || got.By != "peer" || !got.Elsewhere {
		t.Fatalf("got %+v", got)
	}
}

func TestEncodeCallMissed(t *testing.T) {
	when := time.UnixMilli(1700000000123)
	kind, payload, ok := encodeCallMissed(bisat.CallMissed{
		SID: "s1", From: "bob@localhost", Media: []string{"audio"}, Delay: when,
		Reason: bisat.ReasonExpired, Text: "too old", Elsewhere: false,
	})
	if !ok || kind != "callMissed" {
		t.Fatalf("kind = %q, ok = %v, want callMissed, true", kind, ok)
	}
	b, _ := json.Marshal(payload)
	var got callMissedEvent
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatalf("unmarshal %s: %v", b, err)
	}
	if got.SID != "s1" || got.From != "bob@localhost" || len(got.Media) != 1 ||
		got.DelayMillis != 1700000000123 || got.Reason != "expired" || got.Text != "too old" {
		t.Fatalf("got %+v", got)
	}
}

func TestEncodeCallMissed_Unhandled(t *testing.T) {
	if _, _, ok := encodeCallMissed(bisat.PresenceChanged{From: "bob@localhost"}); ok {
		t.Fatalf("encodeCallMissed handled a PresenceChanged event")
	}
}

func TestEncodeCallInfo(t *testing.T) {
	kind, payload, ok := encodeCallInfo(bisat.CallInfo{
		SID: "s1", Info: bisat.CallInfoMute, Media: "audio", Mid: "m1",
	})
	if !ok || kind != "callInfo" {
		t.Fatalf("kind = %q, ok = %v, want callInfo, true", kind, ok)
	}
	b, _ := json.Marshal(payload)
	var got callInfoEvent
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatalf("unmarshal %s: %v", b, err)
	}
	if got.SID != "s1" || got.Info != "mute" || got.Media != "audio" || got.Mid != "m1" {
		t.Fatalf("got %+v", got)
	}
}

func TestEncodeCallInfo_Unhandled(t *testing.T) {
	if _, _, ok := encodeCallInfo(bisat.PresenceChanged{From: "bob@localhost"}); ok {
		t.Fatalf("encodeCallInfo handled a PresenceChanged event")
	}
}

func TestEncodeCallContentAdd(t *testing.T) {
	kind, payload, ok := encodeCallContentAdd(bisat.CallContentAdd{
		SID: "s1", Media: []string{"video"}, Mids: []string{"1"}, Withdrawn: true,
	})
	if !ok || kind != "callContentAdd" {
		t.Fatalf("kind = %q, ok = %v, want callContentAdd, true", kind, ok)
	}
	b, _ := json.Marshal(payload)
	var got callContentAddEvent
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatalf("unmarshal %s: %v", b, err)
	}
	if got.SID != "s1" || len(got.Media) != 1 || len(got.Mids) != 1 || !got.Withdrawn {
		t.Fatalf("got %+v", got)
	}
}

func TestEncodeCallContentAdd_Unhandled(t *testing.T) {
	if _, _, ok := encodeCallContentAdd(bisat.PresenceChanged{From: "bob@localhost"}); ok {
		t.Fatalf("encodeCallContentAdd handled a PresenceChanged event")
	}
}

func TestEncodeCallRenegotiate(t *testing.T) {
	kind, payload, ok := encodeCallRenegotiate(bisat.CallRenegotiate{
		SID: "s1", SDP: "v=0...", Offer: true, Kind: bisat.RenegotiateContentAdd,
	})
	if !ok || kind != "callRenegotiate" {
		t.Fatalf("kind = %q, ok = %v, want callRenegotiate, true", kind, ok)
	}
	b, _ := json.Marshal(payload)
	var got callRenegotiateEvent
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatalf("unmarshal %s: %v", b, err)
	}
	if got.SID != "s1" || got.SDP != "v=0..." || !got.Offer || got.Kind != "content-add" {
		t.Fatalf("got %+v", got)
	}
}

func TestEncodeCallRenegotiate_Media(t *testing.T) {
	_, payload, ok := encodeCallRenegotiate(bisat.CallRenegotiate{
		SID: "s1", SDP: "v=0...", Media: []string{"audio", "video"},
	})
	if !ok {
		t.Fatalf("encodeCallRenegotiate: ok = false")
	}
	b, _ := json.Marshal(payload)
	if !strings.Contains(string(b), `"media":["audio","video"]`) {
		t.Fatalf("got %s, want media audio,video", b)
	}
	_, payload, ok = encodeCallRenegotiate(bisat.CallRenegotiate{SID: "s1", SDP: "v=0..."})
	if !ok {
		t.Fatalf("encodeCallRenegotiate: ok = false")
	}
	b, _ = json.Marshal(payload)
	if !strings.Contains(string(b), `"media":[]`) {
		t.Fatalf("got %s, want media []", b)
	}
}

func TestEncodeCallRenegotiate_Unhandled(t *testing.T) {
	if _, _, ok := encodeCallRenegotiate(bisat.PresenceChanged{From: "bob@localhost"}); ok {
		t.Fatalf("encodeCallRenegotiate handled a PresenceChanged event")
	}
}

func TestCall_NotConnected(t *testing.T) {
	c, l := newCallTestClient(t)
	id := c.Call("bob@localhost", `["audio"]`, "")
	r := waitRosterResult(t, l, id, 2*time.Second)
	if r.Error == nil || r.Error.Code != "notConnected" {
		t.Fatalf("error = %v, want code notConnected", r.Error)
	}
}

func TestCall_BadMediaJSON(t *testing.T) {
	c, l := newCallTestClient(t)
	id := c.Call("bob@localhost", "{not json", "")
	r := waitRosterResult(t, l, id, 2*time.Second)
	if r.Error == nil || r.Error.Code != "invalidArgument" {
		t.Fatalf("error = %v, want code invalidArgument", r.Error)
	}
}

func TestOfferCall_NotConnected(t *testing.T) {
	c, l := newCallTestClient(t)
	id := c.OfferCall("s1", "v=0...")
	r := waitRosterResult(t, l, id, 2*time.Second)
	if r.Error == nil || r.Error.Code != "notConnected" {
		t.Fatalf("error = %v, want code notConnected", r.Error)
	}
}

func TestRingingCall_NotConnected(t *testing.T) {
	c, l := newCallTestClient(t)
	id := c.RingingCall("s1")
	r := waitRosterResult(t, l, id, 2*time.Second)
	if r.Error == nil || r.Error.Code != "notConnected" {
		t.Fatalf("error = %v, want code notConnected", r.Error)
	}
}

func TestAcceptCall_NotConnected(t *testing.T) {
	c, l := newCallTestClient(t)
	id := c.AcceptCall("s1")
	r := waitRosterResult(t, l, id, 2*time.Second)
	if r.Error == nil || r.Error.Code != "notConnected" {
		t.Fatalf("error = %v, want code notConnected", r.Error)
	}
}

func TestAnswerCall_NotConnected(t *testing.T) {
	c, l := newCallTestClient(t)
	id := c.AnswerCall("s1", "v=0...")
	r := waitRosterResult(t, l, id, 2*time.Second)
	if r.Error == nil || r.Error.Code != "notConnected" {
		t.Fatalf("error = %v, want code notConnected", r.Error)
	}
}

func TestEndCall_NotConnected(t *testing.T) {
	c, l := newCallTestClient(t)
	id := c.EndCall("s1", "")
	r := waitRosterResult(t, l, id, 2*time.Second)
	if r.Error == nil || r.Error.Code != "notConnected" {
		t.Fatalf("error = %v, want code notConnected", r.Error)
	}
}

func TestAddCallCandidate_NotConnected(t *testing.T) {
	c, l := newCallTestClient(t)
	id := c.AddCallCandidate("s1", `{"candidate":"candidate:1 1 UDP 1 1.2.3.4 9 typ host","mid":"0","mLineIndex":0,"ufrag":"abcd"}`)
	r := waitRosterResult(t, l, id, 2*time.Second)
	if r.Error == nil || r.Error.Code != "notConnected" {
		t.Fatalf("error = %v, want code notConnected", r.Error)
	}
}

func TestAddCallCandidate_BadJSON(t *testing.T) {
	c, l := newCallTestClient(t)
	id := c.AddCallCandidate("s1", "{not json")
	r := waitRosterResult(t, l, id, 2*time.Second)
	if r.Error == nil || r.Error.Code != "invalidArgument" {
		t.Fatalf("error = %v, want code invalidArgument", r.Error)
	}
}

func TestSendCallInfo_NotConnected(t *testing.T) {
	c, l := newCallTestClient(t)
	id := c.SendCallInfo("s1", "mute", "audio")
	r := waitRosterResult(t, l, id, 2*time.Second)
	if r.Error == nil || r.Error.Code != "notConnected" {
		t.Fatalf("error = %v, want code notConnected", r.Error)
	}
}

func TestAcceptContentAdd_NotConnected(t *testing.T) {
	c, l := newCallTestClient(t)
	id := c.AcceptContentAdd("s1")
	r := waitRosterResult(t, l, id, 2*time.Second)
	if r.Error == nil || r.Error.Code != "notConnected" {
		t.Fatalf("error = %v, want code notConnected", r.Error)
	}
}

func TestRejectContentAdd_NotConnected(t *testing.T) {
	c, l := newCallTestClient(t)
	id := c.RejectContentAdd("s1")
	r := waitRosterResult(t, l, id, 2*time.Second)
	if r.Error == nil || r.Error.Code != "notConnected" {
		t.Fatalf("error = %v, want code notConnected", r.Error)
	}
}

func TestRenegotiateCall_NotConnected(t *testing.T) {
	c, l := newCallTestClient(t)
	id := c.RenegotiateCall("s1", "v=0...")
	r := waitRosterResult(t, l, id, 2*time.Second)
	if r.Error == nil || r.Error.Code != "notConnected" {
		t.Fatalf("error = %v, want code notConnected", r.Error)
	}
}

func TestAnswerRenegotiation_NotConnected(t *testing.T) {
	c, l := newCallTestClient(t)
	id := c.AnswerRenegotiation("s1", "v=0...")
	r := waitRosterResult(t, l, id, 2*time.Second)
	if r.Error == nil || r.Error.Code != "notConnected" {
		t.Fatalf("error = %v, want code notConnected", r.Error)
	}
}
