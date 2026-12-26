// SPDX-License-Identifier: AGPL-3.0-only

package mobile

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/confund0/siproxygo-lib"
)

func TestEncodeRoomConfigChanged(t *testing.T) {
	kind, payload, ok := encodeRoomConfigChanged(bisat.RoomConfigChanged{
		Room: "room@conf.localhost", Codes: []int{104},
	})
	if !ok || kind != "roomConfigChanged" {
		t.Fatalf("kind = %q, ok = %v, want roomConfigChanged, true", kind, ok)
	}
	b, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var got roomConfigChangedEvent
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatalf("unmarshal %s: %v", b, err)
	}
	if got.Room != "room@conf.localhost" || len(got.Codes) != 1 || got.Codes[0] != 104 {
		t.Fatalf("got %+v", got)
	}
}

func TestEncodeRoomConfigChanged_Unhandled(t *testing.T) {
	if _, _, ok := encodeRoomConfigChanged(bisat.PresenceChanged{From: "bob@localhost"}); ok {
		t.Fatalf("encodeRoomConfigChanged handled a PresenceChanged event")
	}
}

func TestEncodeRoomInfoChanged(t *testing.T) {
	kind, payload, ok := encodeRoomInfoChanged(bisat.RoomInfoChanged{
		Room: "room@conf.localhost",
		Info: bisat.DiscoInfo{
			Identities: []bisat.DiscoIdentity{{Category: "conference", Type: "text", Name: "New"}},
			Forms: []bisat.DiscoForm{{Type: "http://jabber.org/protocol/muc#roominfo",
				Fields: map[string][]string{"muc#roominfo_changesubject": {"1"}}}},
		},
	})
	if !ok || kind != "roomInfoChanged" {
		t.Fatalf("kind = %q, ok = %v, want roomInfoChanged, true", kind, ok)
	}
	b, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var got roomInfoChangedEvent
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatalf("unmarshal %s: %v", b, err)
	}
	if got.Room != "room@conf.localhost" || got.Info == nil {
		t.Fatalf("got %+v", got)
	}
	if len(got.Info.Identities) != 1 || got.Info.Identities[0].Name != "New" {
		t.Fatalf("identities %+v, want name New", got.Info.Identities)
	}
	if len(got.Info.Forms) != 1 || got.Info.Forms[0].Fields["muc#roominfo_changesubject"][0] != "1" {
		t.Fatalf("forms %+v, want muc#roominfo_changesubject 1", got.Info.Forms)
	}
}

func TestEncodeRoomInfoChanged_Unhandled(t *testing.T) {
	if _, _, ok := encodeRoomInfoChanged(bisat.PresenceChanged{From: "bob@localhost"}); ok {
		t.Fatalf("encodeRoomInfoChanged handled a PresenceChanged event")
	}
}

func TestEncodeMessageRetracted(t *testing.T) {
	when := time.UnixMilli(1700000000123)
	kind, payload, ok := encodeMessageRetracted(bisat.MessageRetracted{
		ID: "r1", From: "bob@localhost", To: "a@b", Type: "chat",
		Target: "m1", Reason: "oops", OccupantID: "occ1", StanzaID: "sz1",
		Sent: true, Delay: when, Source: bisat.SourceCatchUp,
		Device: 7, Version: bisat.VersionOMEMO2, Trust: bisat.TrustVerified,
	})
	if !ok || kind != "messageRetracted" {
		t.Fatalf("kind = %q, ok = %v, want messageRetracted, true", kind, ok)
	}
	b, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var got messageRetractedEvent
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatalf("unmarshal %s: %v", b, err)
	}
	if got.ID != "r1" || got.From != "bob@localhost" || got.To != "a@b" ||
		got.Type != "chat" || got.Target != "m1" || got.Reason != "oops" ||
		got.OccupantID != "occ1" || got.StanzaID != "sz1" || !got.Sent ||
		got.DelayMillis != 1700000000123 || got.Source != "catchUp" || got.Device != 7 {
		t.Fatalf("got %+v", got)
	}
}

func TestEncodeMessageRetracted_Unhandled(t *testing.T) {
	if _, _, ok := encodeMessageRetracted(bisat.PresenceChanged{From: "bob@localhost"}); ok {
		t.Fatalf("encodeMessageRetracted handled a PresenceChanged event")
	}
}

func TestEncodeMessageModerated(t *testing.T) {
	when := time.UnixMilli(1700000000456)
	kind, payload, ok := encodeMessageModerated(bisat.MessageModerated{
		ID: "mo1", Room: "room@conf.localhost", Target: "sz2",
		By: "admin@localhost", ByOccupantID: "occ2", Reason: "spam",
		StanzaID: "sz3", Delay: when, Source: bisat.SourceLive,
	})
	if !ok || kind != "messageModerated" {
		t.Fatalf("kind = %q, ok = %v, want messageModerated, true", kind, ok)
	}
	b, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var got messageModeratedEvent
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatalf("unmarshal %s: %v", b, err)
	}
	if got.ID != "mo1" || got.Room != "room@conf.localhost" || got.Target != "sz2" ||
		got.By != "admin@localhost" || got.ByOccupantID != "occ2" || got.Reason != "spam" ||
		got.StanzaID != "sz3" || got.DelayMillis != 1700000000456 || got.Source != "live" {
		t.Fatalf("got %+v", got)
	}
}

func TestEncodeMessageModerated_Unhandled(t *testing.T) {
	if _, _, ok := encodeMessageModerated(bisat.PresenceChanged{From: "bob@localhost"}); ok {
		t.Fatalf("encodeMessageModerated handled a PresenceChanged event")
	}
}

func TestRoomConfig_NotConnected(t *testing.T) {
	c, l := newRoomTestClient(t)
	id := c.RoomConfig("room@conf.localhost")
	r := waitRosterResult(t, l, id, 2*time.Second)
	if r.Error == nil || r.Error.Code != "notConnected" {
		t.Fatalf("error = %v, want code notConnected", r.Error)
	}
}

func TestSetRoomConfig_NotConnected(t *testing.T) {
	c, l := newRoomTestClient(t)
	id := c.SetRoomConfig("room@conf.localhost", `{"fields":[]}`)
	r := waitRosterResult(t, l, id, 2*time.Second)
	if r.Error == nil || r.Error.Code != "notConnected" {
		t.Fatalf("error = %v, want code notConnected", r.Error)
	}
}

func TestSetRoomConfig_BadFormJSON(t *testing.T) {
	c, l := newRoomTestClient(t)
	id := c.SetRoomConfig("room@conf.localhost", "{not json")
	r := waitRosterResult(t, l, id, 2*time.Second)
	if r.Error == nil || r.Error.Code != "invalidArgument" {
		t.Fatalf("error = %v, want code invalidArgument", r.Error)
	}
}

func TestDestroyRoom_NotConnected(t *testing.T) {
	c, l := newRoomTestClient(t)
	id := c.DestroyRoom("room@conf.localhost", "bye")
	r := waitRosterResult(t, l, id, 2*time.Second)
	if r.Error == nil || r.Error.Code != "notConnected" {
		t.Fatalf("error = %v, want code notConnected", r.Error)
	}
}

func TestSetAffiliation_NotConnected(t *testing.T) {
	c, l := newRoomTestClient(t)
	id := c.SetAffiliation("room@conf.localhost", "bob@localhost", "member", "")
	r := waitRosterResult(t, l, id, 2*time.Second)
	if r.Error == nil || r.Error.Code != "notConnected" {
		t.Fatalf("error = %v, want code notConnected", r.Error)
	}
}

func TestSetRole_NotConnected(t *testing.T) {
	c, l := newRoomTestClient(t)
	id := c.SetRole("room@conf.localhost", "bob", "participant", "")
	r := waitRosterResult(t, l, id, 2*time.Second)
	if r.Error == nil || r.Error.Code != "notConnected" {
		t.Fatalf("error = %v, want code notConnected", r.Error)
	}
}

func TestMembers_NotConnected(t *testing.T) {
	c, l := newRoomTestClient(t)
	id := c.Members("room@conf.localhost", "member")
	r := waitRosterResult(t, l, id, 2*time.Second)
	if r.Error == nil || r.Error.Code != "notConnected" {
		t.Fatalf("error = %v, want code notConnected", r.Error)
	}
}

func TestRequestVoice_NotConnected(t *testing.T) {
	c, l := newRoomTestClient(t)
	id := c.RequestVoice("room@conf.localhost")
	r := waitRosterResult(t, l, id, 2*time.Second)
	if r.Error == nil || r.Error.Code != "notConnected" {
		t.Fatalf("error = %v, want code notConnected", r.Error)
	}
}

func TestRoomReservedNick_NotConnected(t *testing.T) {
	c, l := newRoomTestClient(t)
	id := c.RoomReservedNick("room@conf.localhost")
	r := waitRosterResult(t, l, id, 2*time.Second)
	if r.Error == nil || r.Error.Code != "notConnected" {
		t.Fatalf("error = %v, want code notConnected", r.Error)
	}
}

func TestRoomRegistration_NotConnected(t *testing.T) {
	c, l := newRoomTestClient(t)
	id := c.RoomRegistration("room@conf.localhost")
	r := waitRosterResult(t, l, id, 2*time.Second)
	if r.Error == nil || r.Error.Code != "notConnected" {
		t.Fatalf("error = %v, want code notConnected", r.Error)
	}
}

func TestRegisterWithRoom_NotConnected(t *testing.T) {
	c, l := newRoomTestClient(t)
	id := c.RegisterWithRoom("room@conf.localhost", `{"fields":[]}`)
	r := waitRosterResult(t, l, id, 2*time.Second)
	if r.Error == nil || r.Error.Code != "notConnected" {
		t.Fatalf("error = %v, want code notConnected", r.Error)
	}
}

func TestRegisterWithRoom_BadFormJSON(t *testing.T) {
	c, l := newRoomTestClient(t)
	id := c.RegisterWithRoom("room@conf.localhost", "{not json")
	r := waitRosterResult(t, l, id, 2*time.Second)
	if r.Error == nil || r.Error.Code != "invalidArgument" {
		t.Fatalf("error = %v, want code invalidArgument", r.Error)
	}
}

func TestModerateMessage_NotConnected(t *testing.T) {
	c, l := newRoomTestClient(t)
	id := c.ModerateMessage("room@conf.localhost", "sz1", "")
	r := waitRosterResult(t, l, id, 2*time.Second)
	if r.Error == nil || r.Error.Code != "notConnected" {
		t.Fatalf("error = %v, want code notConnected", r.Error)
	}
}

func TestRetractInRoom_NotConnected(t *testing.T) {
	c, l := newRoomTestClient(t)
	id := c.RetractInRoom("room@conf.localhost", "sz1")
	r := waitRosterResult(t, l, id, 2*time.Second)
	if r.Error == nil || r.Error.Code != "notConnected" {
		t.Fatalf("error = %v, want code notConnected", r.Error)
	}
}

func TestFormRoundTrip(t *testing.T) {
	f := bisat.Form{Fields: []bisat.FormField{
		{Var: "muc#roomconfig_membersonly", Type: "boolean", Label: "Members only", Values: []string{"1"}, Required: true},
		{Var: "muc#roomconfig_whois", Type: "list-single", Label: "Who", Values: []string{"moderators"},
			Options: []bisat.FormOption{{Label: "Moderators", Value: "moderators"}, {Label: "Anyone", Value: "anyone"}}},
	}}
	j := formToJSON(f)
	b, err := json.Marshal(j)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var j2 formJSON
	if err := json.Unmarshal(b, &j2); err != nil {
		t.Fatalf("unmarshal %s: %v", b, err)
	}
	f2 := formFromJSON(j2)
	if len(f2.Fields) != 2 || f2.Fields[0].Var != "muc#roomconfig_membersonly" ||
		!f2.Fields[0].Required || f2.Fields[1].Options[1].Value != "anyone" {
		t.Fatalf("got %+v", f2)
	}
}

func TestFormJSON_Media(t *testing.T) {
	f := bisat.Form{Fields: []bisat.FormField{
		{Var: "ocr", Type: "text-single", Media: []bisat.FormMedia{
			{Type: "image/png", URI: "cid:sha1+abcd@bob.xmpp.org", Data: []byte{0x89, 'P', 'N', 'G'}},
		}},
	}}
	j := formToJSON(f)
	b, err := json.Marshal(j)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if !strings.Contains(string(b), `"data":"`+base64.StdEncoding.EncodeToString([]byte{0x89, 'P', 'N', 'G'})+`"`) {
		t.Fatalf("media data not base64 in %s", b)
	}
	var j2 formJSON
	if err := json.Unmarshal(b, &j2); err != nil {
		t.Fatalf("unmarshal %s: %v", b, err)
	}
	f2 := formFromJSON(j2)
	media := f2.Fields[0].Media
	if len(media) != 1 || media[0].Type != "image/png" || media[0].URI != "cid:sha1+abcd@bob.xmpp.org" ||
		!bytes.Equal(media[0].Data, []byte{0x89, 'P', 'N', 'G'}) {
		t.Fatalf("got %+v", media)
	}
}
