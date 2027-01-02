// SPDX-License-Identifier: AGPL-3.0-only

package mobile

import (
	"testing"
	"time"

	"github.com/confund0/siproxygo-lib"
)

func init() {
	goldenSets = append(goldenSets, eventSamplesA)
}

var goldenTime = time.UnixMilli(1767225600000)

func eventGolden(t *testing.T, e bisat.Event, zeroOK ...string) golden {
	t.Helper()
	fl := &fakeListener{}
	emitEvent(fl, e)
	if len(fl.events) != 1 {
		t.Fatalf("emitEvent(%T): %d events, want 1", e, len(fl.events))
	}
	return golden{
		name:    "event-" + fl.events[0].kind + ".json",
		json:    []byte(fl.events[0].json),
		payload: eventPayload(t, e),
		zeroOK:  zeroOK,
		event:   e,
	}
}

func eventGoldenMin(t *testing.T, e bisat.Event, zeroOK ...string) golden {
	t.Helper()
	g := eventGolden(t, e, zeroOK...)
	g.name = g.name[:len(g.name)-len(".json")] + ".min.json"
	g.min = true
	return g
}

func eventPayload(t *testing.T, e bisat.Event) any {
	t.Helper()
	var payload any
	n := 0
	for _, enc := range encoders {
		_, p, ok := enc(e)
		if !ok {
			continue
		}
		n++
		payload = p
	}
	if n != 1 {
		t.Fatalf("eventPayload(%T): %d encoders matched, want 1", e, n)
	}
	return payload
}

func eventSamplesA(t *testing.T) []golden {
	t.Helper()
	var out []golden

	out = append(out, eventGolden(t, bisat.CallIncoming{
		SID: "sid1", From: "bob@localhost/phone", Media: []string{"audio", "video"},
		Delay: goldenTime, Replaces: "sid0",
	}))
	out = append(out, eventGoldenMin(t, bisat.CallIncoming{
		SID: "sid1", From: "bob@localhost/phone", Delay: goldenTime,
	}))

	out = append(out, eventGolden(t, bisat.CallRinging{SID: "sid1", From: "bob@localhost/phone"}))

	out = append(out, eventGolden(t, bisat.CallAccepted{SID: "sid1", From: "bob@localhost/phone"}))

	out = append(out, eventGolden(t, bisat.CallOffer{SID: "sid1", From: "bob@localhost/phone", SDP: "v=0 offer"}))

	out = append(out, eventGolden(t, bisat.CallAnswer{SID: "sid1", SDP: "v=0 answer"}))

	out = append(out, eventGolden(t, bisat.CallCandidate{
		SID: "sid1",
		Candidate: bisat.ICECandidate{
			Candidate: "candidate:1 1 UDP 1 192.0.2.1 3478 typ host", Mid: "0", MLineIndex: 2, Ufrag: "ufrag1",
		},
	}))

	out = append(out, eventGolden(t, bisat.CallEnded{
		SID: "sid1", Reason: bisat.ReasonBusy, Text: "busy now", By: bisat.CallEndedByPeer, Elsewhere: true,
	}))
	out = append(out, eventGoldenMin(t, bisat.CallEnded{
		SID: "sid1", Reason: bisat.ReasonBusy, By: bisat.CallEndedByPeer, Elsewhere: true,
	}))

	out = append(out, eventGolden(t, bisat.CallMissed{
		SID: "sid1", From: "bob@localhost/phone", Media: []string{"audio"}, Delay: goldenTime,
		Reason: bisat.ReasonExpired, Text: "too late", Elsewhere: true,
	}))
	out = append(out, eventGoldenMin(t, bisat.CallMissed{
		SID: "sid1", From: "bob@localhost/phone", Delay: goldenTime,
		Reason: bisat.ReasonExpired, Elsewhere: true,
	}))

	out = append(out, eventGolden(t, bisat.CallInfo{SID: "sid1", Info: bisat.CallInfoMute, Media: "audio", Mid: "mid1"}))
	out = append(out, eventGoldenMin(t, bisat.CallInfo{SID: "sid1", Info: bisat.CallInfoMute}))

	out = append(out, eventGolden(t, bisat.CallContentAdd{
		SID: "sid1", Media: []string{"video"}, Mids: []string{"mid1"}, Withdrawn: true,
	}))
	out = append(out, eventGoldenMin(t, bisat.CallContentAdd{SID: "sid1", Withdrawn: true}))

	out = append(out, eventGolden(t, bisat.CallRenegotiate{
		SID: "sid1", SDP: "v=0 renegotiate", Offer: true, Kind: bisat.RenegotiateContentAdd,
		Media: []string{"audio", "video"},
	}))
	out = append(out, eventGoldenMin(t, bisat.CallRenegotiate{
		SID: "sid1", SDP: "v=0 renegotiate", Offer: true, Media: []string{"audio", "video"},
	}))

	out = append(out, eventGolden(t, bisat.FileOffer{
		SID: "fsid1", From: "bob@localhost/phone", Name: "photo.jpg", Size: 2048,
		MediaType: "image/jpeg", Desc: "a photo", Date: goldenTime,
		Hashes: map[string][]byte{"sha-256": {0x01, 0x02}},
		Device: 7, Version: bisat.VersionOMEMO2, Trust: bisat.TrustVerified, Fingerprint: "ab12cd34",
	}))
	out = append(out, eventGoldenMin(t, bisat.FileOffer{
		SID: "fsid1", From: "bob@localhost/phone", Name: "photo.jpg", Size: 2048, Date: goldenTime,
		Device: 7, Version: bisat.VersionOMEMO2, Trust: bisat.TrustVerified,
	}))

	out = append(out, eventGolden(t, bisat.FileOfferEnded{
		SID: "fsid1", From: "bob@localhost/phone", Reason: bisat.ReasonDecline, Text: "no thanks",
	}))
	out = append(out, eventGoldenMin(t, bisat.FileOfferEnded{
		SID: "fsid1", From: "bob@localhost/phone", Reason: bisat.ReasonDecline,
	}))

	out = append(out, eventGolden(t, bisat.ChatDisplayed{Chat: "bob@localhost", StanzaID: "stanza3"}))

	out = append(out, eventGolden(t, bisat.MessageReceived{
		ID: "msg1", From: "bob@localhost/phone", To: "alice@localhost/alice", Type: "chat", Body: "hello",
		OriginID: "origin1", StanzaID: "stanza1", Sent: true, Delay: goldenTime,
		Source: bisat.SourceCatchUp, Device: 7, Version: bisat.VersionOMEMO2, Trust: bisat.TrustVerified,
		Fingerprint: "ab12cd34", Markable: true,
		Files: []bisat.SharedFile{{
			ID: "file1", Disposition: "attachment", Name: "photo.jpg", MediaType: "image/jpeg", Desc: "a photo",
			Size: 2048, Width: 800, Height: 600, Length: 5 * time.Second,
			Hashes: map[string][]byte{"sha-256": {0x01, 0x02}}, URLs: []string{"https://upload.localhost/file1"},
		}},
		AttachTo: "attach1", Replace: "replace1", ReplyTo: "bob@localhost", ReplyID: "reply1",
		ReplyFallback: "> quoted\n", OccupantID: "occ1", JID: "bob@localhost", RoomSource: bisat.RoomSourcePrivate,
	}))
	out = append(out, eventGoldenMin(t, bisat.MessageReceived{
		ID: "msg1", From: "bob@localhost/phone", To: "alice@localhost/alice", Type: "chat", Body: "hello",
		Sent: true, Delay: goldenTime, Source: bisat.SourceCatchUp, Device: 7, Version: bisat.VersionOMEMO2,
		Trust: bisat.TrustVerified, Markable: true, RoomSource: bisat.RoomSourcePrivate,
	}))

	out = append(out, eventGolden(t, bisat.MessageAcked{ID: "msg2"}))

	out = append(out, eventGolden(t, bisat.MessageDelivered{ID: "msg2", From: "bob@localhost/phone"}))

	out = append(out, eventGolden(t, bisat.MessageDisplayed{
		ID: "msg2", From: "bob@localhost/phone", To: "alice@localhost/alice", Type: "chat", Sent: true, JID: "bob@localhost",
	}))

	out = append(out, eventGolden(t,
		bisat.MessageError{
			ID: "msg3", From: "bob@localhost/phone", Type: "groupchat",
			Err: &bisat.StanzaError{Type: "cancel", Condition: "item-not-found", Text: "not found", App: "app-cond"},
		},
		"errorJSON.Status", "errorJSON.JIDs", "errorJSON.SPKI", "errorJSON.RetryAfterMs",
	))
	out = append(out, eventGoldenMin(t, bisat.MessageError{ID: "msg3", From: "bob@localhost/phone"}))

	out = append(out, eventGolden(t, bisat.ChatStateChanged{
		From: "bob@localhost/phone", To: "alice@localhost/alice", Type: "chat", State: bisat.ChatComposing, Sent: true,
	}))

	out = append(out, eventGolden(t, bisat.DecryptFailed{
		ID: "msg4", From: "bob@localhost/phone", To: "alice@localhost/alice", Type: "groupchat", Sent: true,
		StanzaID: "stanza2", Delay: goldenTime, Source: bisat.SourceCatchUp, Device: 7, Version: bisat.VersionOMEMO2,
		Namespace: "urn:xmpp:omemo:2", JID: "carol@localhost", RoomSource: bisat.RoomSourceGroupchat,
		OccupantID: "occ2", Err: goldenErrChain(),
	}))
	out = append(out, eventGoldenMin(t,
		bisat.DecryptFailed{
			ID: "msg4", From: "bob@localhost/phone", To: "alice@localhost/alice", Type: "groupchat", Sent: true,
			Delay: goldenTime, Source: bisat.SourceCatchUp, Device: 7, Version: bisat.VersionOMEMO2,
			Namespace: "urn:xmpp:omemo:2", RoomSource: bisat.RoomSourceGroupchat,
		},
		"decryptFailedEvent.Reason",
	))

	out = append(out, eventGolden(t, bisat.CatchUpEnded{Room: "room@conference.localhost", Count: 7, Complete: true, Err: goldenErrChain()}))
	out = append(out, eventGoldenMin(t, bisat.CatchUpEnded{Room: "room@conference.localhost", Count: 7, Complete: true}))

	out = append(out, eventGolden(t, bisat.HistoryEnded{
		ID: "hist1", With: "bob@localhost", Room: true, Count: 5, Oldest: "archive-id-1", Complete: true, Err: goldenErrChain(),
	}))
	out = append(out, eventGoldenMin(t, bisat.HistoryEnded{
		ID: "hist1", With: "bob@localhost", Room: true, Count: 5, Complete: true,
	}))

	return out
}
