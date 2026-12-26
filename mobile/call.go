// SPDX-License-Identifier: AGPL-3.0-only

package mobile

import (
	"context"
	"encoding/json"

	"github.com/confund0/siproxygo-lib"
)

func init() {
	encoders = append(encoders,
		encodeCallIncoming,
		encodeCallRinging,
		encodeCallAccepted,
		encodeCallOffer,
		encodeCallAnswer,
		encodeCallCandidate,
		encodeCallEnded,
		encodeCallMissed,
		encodeCallInfo,
		encodeCallContentAdd,
		encodeCallRenegotiate,
	)
}

type iceCandidateJSON struct {
	Candidate  string `json:"candidate"`
	Mid        string `json:"mid"`
	MLineIndex int    `json:"mLineIndex"`
	Ufrag      string `json:"ufrag"`
}

func iceCandidateToJSON(c bisat.ICECandidate) iceCandidateJSON {
	return iceCandidateJSON{
		Candidate: c.Candidate, Mid: c.Mid, MLineIndex: c.MLineIndex, Ufrag: c.Ufrag,
	}
}

func (c iceCandidateJSON) toBisat() bisat.ICECandidate {
	return bisat.ICECandidate{
		Candidate: c.Candidate, Mid: c.Mid, MLineIndex: c.MLineIndex, Ufrag: c.Ufrag,
	}
}

type callIncomingEvent struct {
	SID         string   `json:"sid"`
	From        string   `json:"from"`
	Media       []string `json:"media,omitempty"`
	DelayMillis int64    `json:"delay"`
	Replaces    string   `json:"replaces,omitempty"`
}

func encodeCallIncoming(e bisat.Event) (string, any, bool) {
	m, ok := e.(bisat.CallIncoming)
	if !ok {
		return "", nil, false
	}
	return "callIncoming", callIncomingEvent{
		SID: m.SID, From: m.From, Media: m.Media,
		DelayMillis: unixMillis(m.Delay), Replaces: m.Replaces,
	}, true
}

type callRingingEvent struct {
	SID  string `json:"sid"`
	From string `json:"from"`
}

func encodeCallRinging(e bisat.Event) (string, any, bool) {
	m, ok := e.(bisat.CallRinging)
	if !ok {
		return "", nil, false
	}
	return "callRinging", callRingingEvent{SID: m.SID, From: m.From}, true
}

type callAcceptedEvent struct {
	SID  string `json:"sid"`
	From string `json:"from"`
}

func encodeCallAccepted(e bisat.Event) (string, any, bool) {
	m, ok := e.(bisat.CallAccepted)
	if !ok {
		return "", nil, false
	}
	return "callAccepted", callAcceptedEvent{SID: m.SID, From: m.From}, true
}

type callOfferEvent struct {
	SID  string `json:"sid"`
	From string `json:"from"`
	SDP  string `json:"sdp"`
}

func encodeCallOffer(e bisat.Event) (string, any, bool) {
	m, ok := e.(bisat.CallOffer)
	if !ok {
		return "", nil, false
	}
	return "callOffer", callOfferEvent{SID: m.SID, From: m.From, SDP: m.SDP}, true
}

type callAnswerEvent struct {
	SID string `json:"sid"`
	SDP string `json:"sdp"`
}

func encodeCallAnswer(e bisat.Event) (string, any, bool) {
	m, ok := e.(bisat.CallAnswer)
	if !ok {
		return "", nil, false
	}
	return "callAnswer", callAnswerEvent{SID: m.SID, SDP: m.SDP}, true
}

type callCandidateEvent struct {
	SID       string           `json:"sid"`
	Candidate iceCandidateJSON `json:"candidate"`
}

func encodeCallCandidate(e bisat.Event) (string, any, bool) {
	m, ok := e.(bisat.CallCandidate)
	if !ok {
		return "", nil, false
	}
	return "callCandidate", callCandidateEvent{SID: m.SID, Candidate: iceCandidateToJSON(m.Candidate)}, true
}

type callEndedEvent struct {
	SID       string `json:"sid"`
	Reason    string `json:"reason"`
	Text      string `json:"text,omitempty"`
	By        string `json:"by"`
	Elsewhere bool   `json:"elsewhere"`
}

func encodeCallEnded(e bisat.Event) (string, any, bool) {
	m, ok := e.(bisat.CallEnded)
	if !ok {
		return "", nil, false
	}
	return "callEnded", callEndedEvent{
		SID: m.SID, Reason: string(m.Reason), Text: m.Text, By: string(m.By), Elsewhere: m.Elsewhere,
	}, true
}

type callMissedEvent struct {
	SID         string   `json:"sid"`
	From        string   `json:"from"`
	Media       []string `json:"media,omitempty"`
	DelayMillis int64    `json:"delay"`
	Reason      string   `json:"reason"`
	Text        string   `json:"text,omitempty"`
	Elsewhere   bool     `json:"elsewhere"`
}

func encodeCallMissed(e bisat.Event) (string, any, bool) {
	m, ok := e.(bisat.CallMissed)
	if !ok {
		return "", nil, false
	}
	return "callMissed", callMissedEvent{
		SID: m.SID, From: m.From, Media: m.Media, DelayMillis: unixMillis(m.Delay),
		Reason: string(m.Reason), Text: m.Text, Elsewhere: m.Elsewhere,
	}, true
}

type callInfoEvent struct {
	SID   string `json:"sid"`
	Info  string `json:"info"`
	Media string `json:"media,omitempty"`
	Mid   string `json:"mid,omitempty"`
}

func encodeCallInfo(e bisat.Event) (string, any, bool) {
	m, ok := e.(bisat.CallInfo)
	if !ok {
		return "", nil, false
	}
	return "callInfo", callInfoEvent{
		SID: m.SID, Info: string(m.Info), Media: m.Media, Mid: m.Mid,
	}, true
}

type callContentAddEvent struct {
	SID       string   `json:"sid"`
	Media     []string `json:"media,omitempty"`
	Mids      []string `json:"mids,omitempty"`
	Withdrawn bool     `json:"withdrawn"`
}

func encodeCallContentAdd(e bisat.Event) (string, any, bool) {
	m, ok := e.(bisat.CallContentAdd)
	if !ok {
		return "", nil, false
	}
	return "callContentAdd", callContentAddEvent{
		SID: m.SID, Media: m.Media, Mids: m.Mids, Withdrawn: m.Withdrawn,
	}, true
}

type callRenegotiateEvent struct {
	SID   string   `json:"sid"`
	SDP   string   `json:"sdp"`
	Offer bool     `json:"offer"`
	Kind  string   `json:"kind,omitempty"`
	Media []string `json:"media"`
}

func encodeCallRenegotiate(e bisat.Event) (string, any, bool) {
	m, ok := e.(bisat.CallRenegotiate)
	if !ok {
		return "", nil, false
	}
	media := m.Media
	if media == nil {
		media = []string{}
	}
	return "callRenegotiate", callRenegotiateEvent{
		SID: m.SID, SDP: m.SDP, Offer: m.Offer, Kind: string(m.Kind), Media: media,
	}, true
}

func parseCallMedia(mediaJSON string) ([]string, error) {
	var media []string
	if err := json.Unmarshal([]byte(mediaJSON), &media); err != nil {
		return nil, err
	}
	return media, nil
}

func (c *Client) Call(to, mediaJSON, sid string) (reqID string) {
	defer c.recoverPanic("Call")
	media, err := parseCallMedia(mediaJSON)
	if err != nil {
		return c.doFailed("Call", inputError("bad mediaJSON: "+err.Error()))
	}
	return c.do("Call", func(ctx context.Context, core *bisat.Client) (any, error) {
		return core.Call(to, media, sid)
	})
}

func (c *Client) OfferCall(sid, sdp string) (reqID string) {
	defer c.recoverPanic("OfferCall")
	return c.do("OfferCall", func(ctx context.Context, core *bisat.Client) (any, error) {
		return nil, core.OfferCall(sid, sdp)
	})
}

func (c *Client) RingingCall(sid string) (reqID string) {
	defer c.recoverPanic("RingingCall")
	return c.do("RingingCall", func(ctx context.Context, core *bisat.Client) (any, error) {
		return nil, core.RingingCall(sid)
	})
}

func (c *Client) AcceptCall(sid string) (reqID string) {
	defer c.recoverPanic("AcceptCall")
	return c.do("AcceptCall", func(ctx context.Context, core *bisat.Client) (any, error) {
		return nil, core.AcceptCall(sid)
	})
}

func (c *Client) AnswerCall(sid, sdp string) (reqID string) {
	defer c.recoverPanic("AnswerCall")
	return c.do("AnswerCall", func(ctx context.Context, core *bisat.Client) (any, error) {
		return nil, core.AnswerCall(sid, sdp)
	})
}

func (c *Client) EndCall(sid, reason string) (reqID string) {
	defer c.recoverPanic("EndCall")
	return c.do("EndCall", func(ctx context.Context, core *bisat.Client) (any, error) {
		return nil, core.EndCall(sid, bisat.CallReason(reason))
	})
}

func (c *Client) AddCallCandidate(sid, candidateJSON string) (reqID string) {
	defer c.recoverPanic("AddCallCandidate")
	var in iceCandidateJSON
	if err := json.Unmarshal([]byte(candidateJSON), &in); err != nil {
		return c.doFailed("AddCallCandidate", inputError("bad candidateJSON: "+err.Error()))
	}
	return c.do("AddCallCandidate", func(ctx context.Context, core *bisat.Client) (any, error) {
		return nil, core.AddCallCandidate(sid, in.toBisat())
	})
}

func (c *Client) SendCallInfo(sid, info, media string) (reqID string) {
	defer c.recoverPanic("SendCallInfo")
	return c.do("SendCallInfo", func(ctx context.Context, core *bisat.Client) (any, error) {
		return nil, core.SendCallInfo(sid, bisat.CallInfoKind(info), media)
	})
}

func (c *Client) AcceptContentAdd(sid string) (reqID string) {
	defer c.recoverPanic("AcceptContentAdd")
	return c.do("AcceptContentAdd", func(ctx context.Context, core *bisat.Client) (any, error) {
		return nil, core.AcceptContentAdd(sid)
	})
}

func (c *Client) RejectContentAdd(sid string) (reqID string) {
	defer c.recoverPanic("RejectContentAdd")
	return c.do("RejectContentAdd", func(ctx context.Context, core *bisat.Client) (any, error) {
		return nil, core.RejectContentAdd(sid)
	})
}

func (c *Client) RenegotiateCall(sid, sdp string) (reqID string) {
	defer c.recoverPanic("RenegotiateCall")
	return c.do("RenegotiateCall", func(ctx context.Context, core *bisat.Client) (any, error) {
		return nil, core.RenegotiateCall(sid, sdp)
	})
}

func (c *Client) AnswerRenegotiation(sid, sdp string) (reqID string) {
	defer c.recoverPanic("AnswerRenegotiation")
	return c.do("AnswerRenegotiation", func(ctx context.Context, core *bisat.Client) (any, error) {
		return nil, core.AnswerRenegotiation(sid, sdp)
	})
}
