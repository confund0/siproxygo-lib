// SPDX-License-Identifier: AGPL-3.0-only

package mobile

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/confund0/siproxygo-lib"
)

func newRoomTestClient(t *testing.T) (*Client, *fakeListener) {
	t.Helper()
	l := &fakeListener{}
	c, err := NewClient(`{"jid":"a@b","password":"p","storePath":"s","storeKey":"`+validKey()+`"}`, l)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	return c, l
}

func TestEncodeRoomJoined(t *testing.T) {
	kind, payload, ok := encodeRoomJoined(bisat.RoomJoined{
		Room: "room@conf.localhost", Nick: "alice", Codes: []int{110, 210}, Rejoin: true,
		Occupant: bisat.Occupant{Nick: "alice", Affiliation: "owner", Role: "moderator", Self: true},
		Occupants: []bisat.Occupant{
			{Nick: "alice", Affiliation: "owner", Role: "moderator", Self: true},
			{Nick: "bob", Affiliation: "member", Role: "participant"},
		},
		Info: bisat.DiscoInfo{
			Identities: []bisat.DiscoIdentity{{Category: "conference", Type: "text", Name: "Coven"}},
			Features:   []string{"http://jabber.org/protocol/muc"},
			Forms: []bisat.DiscoForm{{Type: "http://jabber.org/protocol/muc#roominfo",
				Fields: map[string][]string{"muc#roominfo_description": {"The place"}}}},
		},
	})
	if !ok || kind != "roomJoined" {
		t.Fatalf("kind = %q, ok = %v, want roomJoined, true", kind, ok)
	}
	b, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var got roomJoinedEvent
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatalf("unmarshal %s: %v", b, err)
	}
	if got.Room != "room@conf.localhost" || got.Nick != "alice" ||
		len(got.Codes) != 2 || !got.Rejoin {
		t.Fatalf("got %+v", got)
	}
	if !got.Occupant.Self || got.Occupant.Affiliation != "owner" || got.Occupant.Role != "moderator" {
		t.Fatalf("occupant %+v", got.Occupant)
	}
	if len(got.Occupants) != 2 || got.Occupants[0].Nick != "alice" || got.Occupants[1].Nick != "bob" {
		t.Fatalf("occupants %+v", got.Occupants)
	}
	if got.Info == nil || len(got.Info.Identities) != 1 || got.Info.Identities[0].Name != "Coven" {
		t.Fatalf("info %+v", got.Info)
	}
	if len(got.Info.Forms) != 1 || got.Info.Forms[0].Fields["muc#roominfo_description"][0] != "The place" {
		t.Fatalf("info forms %+v", got.Info)
	}
}

func TestDiscoInfoToJSON_Empty(t *testing.T) {
	if got := discoInfoToJSON(bisat.DiscoInfo{}); got != nil {
		t.Fatalf("discoInfoToJSON(zero) = %+v, want nil", got)
	}
	kind, payload, ok := encodeRoomJoined(bisat.RoomJoined{Room: "room@conf.localhost", Nick: "alice"})
	if !ok || kind != "roomJoined" {
		t.Fatalf("kind = %q, ok = %v, want roomJoined, true", kind, ok)
	}
	b, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if strings.Contains(string(b), `"info"`) {
		t.Fatalf("json %s has an info key, want none", b)
	}
	if !strings.Contains(string(b), `"occupants":[]`) {
		t.Fatalf("json %s, want an empty occupants array, not null", b)
	}
}

func TestEncodeRoomJoined_Unhandled(t *testing.T) {
	if _, _, ok := encodeRoomJoined(bisat.PresenceChanged{From: "bob@localhost"}); ok {
		t.Fatalf("encodeRoomJoined handled a PresenceChanged event")
	}
}

func TestEncodeRoomLeft(t *testing.T) {
	kind, payload, ok := encodeRoomLeft(bisat.RoomLeft{
		Room: "room@conf.localhost", Codes: []int{110}, Actor: "admin@localhost",
		Reason: "spam", Cause: bisat.LeaveDestroyed, Alternate: "other@conf.localhost",
		Err: &bisat.StanzaError{Condition: "not-allowed"},
	})
	if !ok || kind != "roomLeft" {
		t.Fatalf("kind = %q, ok = %v, want roomLeft, true", kind, ok)
	}
	b, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var got roomLeftEvent
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatalf("unmarshal %s: %v", b, err)
	}
	if got.Room != "room@conf.localhost" || got.Actor != "admin@localhost" ||
		got.Reason != "spam" || got.Cause != "destroyed" || got.Alternate != "other@conf.localhost" ||
		got.Error == nil || got.Error.Code != "stanza" || got.Error.Condition != "not-allowed" {
		t.Fatalf("got %+v", got)
	}
}

func TestEncodeRoomLeft_Unhandled(t *testing.T) {
	if _, _, ok := encodeRoomLeft(bisat.PresenceChanged{From: "bob@localhost"}); ok {
		t.Fatalf("encodeRoomLeft handled a PresenceChanged event")
	}
}

func TestEncodeOccupantChanged(t *testing.T) {
	kind, payload, ok := encodeOccupantChanged(bisat.OccupantChanged{
		Room: "room@conf.localhost",
		Occupant: bisat.Occupant{
			Nick: "bob", JID: "bob@localhost/x", Affiliation: "member",
			Role: "participant", Show: "away", Status: "brb", Self: false,
			OccupantID: "occ-1",
		},
		Available: true, NewNick: "bobby", Codes: []int{303},
	})
	if !ok || kind != "occupant" {
		t.Fatalf("kind = %q, ok = %v, want occupant, true", kind, ok)
	}
	b, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var got occupantChangedEvent
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatalf("unmarshal %s: %v", b, err)
	}
	if got.Room != "room@conf.localhost" || got.Occupant.Nick != "bob" ||
		got.Occupant.JID != "bob@localhost/x" || got.Occupant.Affiliation != "member" ||
		got.Occupant.Role != "participant" || got.Occupant.Show != "away" ||
		got.Occupant.Status != "brb" || got.Occupant.Self ||
		got.Occupant.OccupantID != "occ-1" ||
		!got.Available || got.NewNick != "bobby" || len(got.Codes) != 1 {
		t.Fatalf("got %+v", got)
	}
}

func TestOccupantToJSON_NoOccupantID(t *testing.T) {
	got := occupantToJSON(bisat.Occupant{Nick: "bob"})
	b, err := json.Marshal(got)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if strings.Contains(string(b), "occupantId") {
		t.Fatalf("got %s, want no occupantId", b)
	}
}

func TestEncodeOccupantChanged_Unhandled(t *testing.T) {
	if _, _, ok := encodeOccupantChanged(bisat.PresenceChanged{From: "bob@localhost"}); ok {
		t.Fatalf("encodeOccupantChanged handled a PresenceChanged event")
	}
}

func TestEncodeRoomSubject(t *testing.T) {
	when := time.UnixMilli(1700000000123)
	kind, payload, ok := encodeRoomSubject(bisat.RoomSubject{
		Room: "room@conf.localhost", Subject: "today's topic",
		From: "room@conf.localhost/alice", Delay: when,
	})
	if !ok || kind != "roomSubject" {
		t.Fatalf("kind = %q, ok = %v, want roomSubject, true", kind, ok)
	}
	b, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var got roomSubjectEvent
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatalf("unmarshal %s: %v", b, err)
	}
	if got.Room != "room@conf.localhost" || got.Subject != "today's topic" ||
		got.From != "room@conf.localhost/alice" || got.DelayMillis != 1700000000123 {
		t.Fatalf("got %+v", got)
	}
}

func TestEncodeRoomSubject_Unhandled(t *testing.T) {
	if _, _, ok := encodeRoomSubject(bisat.PresenceChanged{From: "bob@localhost"}); ok {
		t.Fatalf("encodeRoomSubject handled a PresenceChanged event")
	}
}

func TestEncodeRoomMessageStanzaID(t *testing.T) {
	kind, payload, ok := encodeRoomMessageStanzaID(bisat.RoomMessageStanzaID{
		Room: "room@conf.localhost", ID: "abc", StanzaID: "xyz",
	})
	if !ok || kind != "roomStanzaId" {
		t.Fatalf("kind = %q, ok = %v, want roomStanzaId, true", kind, ok)
	}
	b, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var got roomMessageStanzaIDEvent
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatalf("unmarshal %s: %v", b, err)
	}
	if got.Room != "room@conf.localhost" || got.ID != "abc" || got.StanzaID != "xyz" {
		t.Fatalf("got %+v", got)
	}
}

func TestEncodeRoomMessageStanzaID_Unhandled(t *testing.T) {
	if _, _, ok := encodeRoomMessageStanzaID(bisat.PresenceChanged{From: "bob@localhost"}); ok {
		t.Fatalf("encodeRoomMessageStanzaID handled a PresenceChanged event")
	}
}

func TestJoinRoom_NotConnected(t *testing.T) {
	c, l := newRoomTestClient(t)
	id := c.JoinRoom("room@conf.localhost", "alice", "")
	r := waitRosterResult(t, l, id, 2*time.Second)
	if r.Error == nil || r.Error.Code != "notConnected" {
		t.Fatalf("error = %v, want code notConnected", r.Error)
	}
}

func TestJoinRoom_BadOptionsJSON(t *testing.T) {
	c, l := newRoomTestClient(t)
	id := c.JoinRoom("room@conf.localhost", "alice", "{not json")
	r := waitRosterResult(t, l, id, 2*time.Second)
	if r.Error == nil || r.Error.Code != "invalidArgument" {
		t.Fatalf("error = %v, want code invalidArgument", r.Error)
	}
}

func TestParseJoinOptions_Config(t *testing.T) {
	opts, err := parseJoinOptions(`{"config":{"fields":[{"var":"muc#roomconfig_membersonly","type":"boolean","values":["1"]},{"var":"muc#roomconfig_whois","type":"list-single","values":["anyone"]}]}}`)
	if err != nil {
		t.Fatalf("parseJoinOptions: %v", err)
	}
	if opts.Config == nil {
		t.Fatal("Config = nil, want set")
	}
	if len(opts.Config.Fields) != 2 ||
		opts.Config.Fields[0].Var != "muc#roomconfig_membersonly" || opts.Config.Fields[0].Values[0] != "1" ||
		opts.Config.Fields[1].Var != "muc#roomconfig_whois" || opts.Config.Fields[1].Values[0] != "anyone" {
		t.Fatalf("Config.Fields = %+v", opts.Config.Fields)
	}
}

func TestParseJoinOptions_NoConfig(t *testing.T) {
	opts, err := parseJoinOptions(`{"password":"secret"}`)
	if err != nil {
		t.Fatalf("parseJoinOptions: %v", err)
	}
	if opts.Config != nil {
		t.Fatalf("Config = %+v, want nil", opts.Config)
	}
	opts, err = parseJoinOptions("")
	if err != nil {
		t.Fatalf("parseJoinOptions: %v", err)
	}
	if opts.Config != nil {
		t.Fatalf("Config = %+v, want nil", opts.Config)
	}
}

func TestJoinRoom_BadConfigJSON(t *testing.T) {
	c, l := newRoomTestClient(t)
	id := c.JoinRoom("room@conf.localhost", "alice", `{"config":"not an object"}`)
	r := waitRosterResult(t, l, id, 2*time.Second)
	if r.Error == nil || r.Error.Code != "invalidArgument" {
		t.Fatalf("error = %v, want code invalidArgument", r.Error)
	}
}

func TestLeaveRoom_NotConnected(t *testing.T) {
	c, l := newRoomTestClient(t)
	id := c.LeaveRoom("room@conf.localhost", "")
	r := waitRosterResult(t, l, id, 2*time.Second)
	if r.Error == nil || r.Error.Code != "notConnected" {
		t.Fatalf("error = %v, want code notConnected", r.Error)
	}
}

func TestSetRoomNick_NotConnected(t *testing.T) {
	c, l := newRoomTestClient(t)
	id := c.SetRoomNick("room@conf.localhost", "alice2")
	r := waitRosterResult(t, l, id, 2*time.Second)
	if r.Error == nil || r.Error.Code != "notConnected" {
		t.Fatalf("error = %v, want code notConnected", r.Error)
	}
}

func TestSetRoomSubject_NotConnected(t *testing.T) {
	c, l := newRoomTestClient(t)
	id := c.SetRoomSubject("room@conf.localhost", "hi")
	r := waitRosterResult(t, l, id, 2*time.Second)
	if r.Error == nil || r.Error.Code != "notConnected" {
		t.Fatalf("error = %v, want code notConnected", r.Error)
	}
}

func TestSendRoomMessage_NotConnected(t *testing.T) {
	c, l := newRoomTestClient(t)
	id := c.SendRoomMessage("room@conf.localhost", "hi", "")
	r := waitRosterResult(t, l, id, 2*time.Second)
	if r.Error == nil || r.Error.Code != "notConnected" {
		t.Fatalf("error = %v, want code notConnected", r.Error)
	}
}

func TestSendRoomMessage_BadOptionsJSON(t *testing.T) {
	c, l := newRoomTestClient(t)
	id := c.SendRoomMessage("room@conf.localhost", "hi", "{not json")
	r := waitRosterResult(t, l, id, 2*time.Second)
	if r.Error == nil || r.Error.Code != "invalidArgument" {
		t.Fatalf("error = %v, want code invalidArgument", r.Error)
	}
}

func TestSendRoomEncrypted_NotConnected(t *testing.T) {
	c, l := newRoomTestClient(t)
	id := c.SendRoomEncrypted("room@conf.localhost", "hi", "")
	r := waitRosterResult(t, l, id, 2*time.Second)
	if r.Error == nil || r.Error.Code != "notConnected" {
		t.Fatalf("error = %v, want code notConnected", r.Error)
	}
	id2 := c.SendRoomEncrypted("room2@conf.localhost", "hi2", "")
	if id2 == id {
		t.Fatalf("second call reused request id %q", id)
	}
	r2 := waitRosterResult(t, l, id2, 2*time.Second)
	if r2.Error == nil || r2.Error.Code != "notConnected" {
		t.Fatalf("error = %v, want code notConnected", r2.Error)
	}
}

func TestSendRoomEncrypted_BadOptionsJSON(t *testing.T) {
	c, l := newRoomTestClient(t)
	id := c.SendRoomEncrypted("room@conf.localhost", "hi", "{not json")
	r := waitRosterResult(t, l, id, 2*time.Second)
	if r.Error == nil || r.Error.Code != "invalidArgument" {
		t.Fatalf("error = %v, want code invalidArgument", r.Error)
	}
}

func TestOccupants_NotConnected(t *testing.T) {
	c, l := newRoomTestClient(t)
	id := c.Occupants("room@conf.localhost")
	r := waitRosterResult(t, l, id, 2*time.Second)
	if r.Error == nil || r.Error.Code != "notConnected" {
		t.Fatalf("error = %v, want code notConnected", r.Error)
	}
}

func TestRoomMembers_NotConnected(t *testing.T) {
	c, l := newRoomTestClient(t)
	id := c.RoomMembers("room@conf.localhost")
	r := waitRosterResult(t, l, id, 2*time.Second)
	if r.Error == nil || r.Error.Code != "notConnected" {
		t.Fatalf("error = %v, want code notConnected", r.Error)
	}
}

func TestRoomToJSON_Occupant(t *testing.T) {
	b, err := json.Marshal(roomToJSON(bisat.Room{JID: "room@conf.localhost", Nick: "alice",
		Occupant: bisat.Occupant{Nick: "alice", Affiliation: "owner", Role: "moderator", Self: true}}))
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var got roomJSON
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatalf("unmarshal %s: %v", b, err)
	}
	if !got.Occupant.Self || got.Occupant.Affiliation != "owner" || got.Occupant.Role != "moderator" {
		t.Fatalf("occupant %+v in %s", got.Occupant, b)
	}
}
