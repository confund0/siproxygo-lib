// SPDX-License-Identifier: AGPL-3.0-only

package mobile

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/confund0/siproxygo-lib"
)

func TestEncodeReactionsReceived(t *testing.T) {
	when := time.UnixMilli(1700000000123)
	kind, payload, ok := encodeReactionsReceived(bisat.ReactionsReceived{
		ID: "x1", From: "bob@localhost/b", To: "alice@localhost/a", Type: "chat",
		Target: "m1", Reactions: []string{"👍", "🐢"}, OccupantID: "occ1", StanzaID: "sz1",
		Sent: true, Delay: when, Source: bisat.SourceCatchUp,
		Device: 7, Version: bisat.VersionOMEMO2, Trust: bisat.TrustVerified,
	})
	if !ok || kind != "messageReactions" {
		t.Fatalf("kind = %q, ok = %v, want messageReactions, true", kind, ok)
	}
	b, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var got messageReactionsEvent
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatalf("unmarshal %s: %v", b, err)
	}
	if got.ID != "x1" || got.From != "bob@localhost/b" || got.To != "alice@localhost/a" ||
		got.Type != "chat" || got.Target != "m1" || len(got.Reactions) != 2 ||
		got.Reactions[0] != "👍" || got.Reactions[1] != "🐢" ||
		got.OccupantID != "occ1" || got.StanzaID != "sz1" || !got.Sent ||
		got.DelayMillis != 1700000000123 || got.Source != "catchUp" || got.Device != 7 ||
		got.Version != uint8(bisat.VersionOMEMO2) || got.Trust != int(bisat.TrustVerified) {
		t.Fatalf("got %+v", got)
	}
}

func TestEncodeReactionsReceived_Removed(t *testing.T) {
	_, payload, _ := encodeReactionsReceived(bisat.ReactionsReceived{Target: "m1"})
	b, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(b, &raw); err != nil {
		t.Fatalf("unmarshal %s: %v", b, err)
	}
	if string(raw["reactions"]) != "[]" {
		t.Fatalf("reactions = %s, want []", raw["reactions"])
	}
}

func TestEncodeReactionsReceived_Unhandled(t *testing.T) {
	if _, _, ok := encodeReactionsReceived(bisat.PresenceChanged{From: "bob@localhost"}); ok {
		t.Fatalf("encodeReactionsReceived handled a PresenceChanged event")
	}
}

func TestReact_BadJSON(t *testing.T) {
	c, l := newRoomTestClient(t)
	for _, in := range []string{"", "{not json", `"👍"`, `[1]`, "null"} {
		id := c.React("bob@localhost", "m1", in)
		r := waitRosterResult(t, l, id, 2*time.Second)
		if r.Error == nil || r.Error.Code != "invalidArgument" {
			t.Fatalf("React(%q): error = %v, want code invalidArgument", in, r.Error)
		}
		id = c.ReactInRoom("room@conf.localhost", "sz1", in)
		r = waitRosterResult(t, l, id, 2*time.Second)
		if r.Error == nil || r.Error.Code != "invalidArgument" {
			t.Fatalf("ReactInRoom(%q): error = %v, want code invalidArgument", in, r.Error)
		}
	}
}

func TestReactCalls_NotConnected(t *testing.T) {
	c, l := newRoomTestClient(t)
	for op, id := range map[string]string{
		"React":       c.React("bob@localhost", "m1", "[]"),
		"ReactInRoom": c.ReactInRoom("room@conf.localhost", "sz1", `["👍"]`),
		"Retract":     c.Retract("bob@localhost", "m1"),
	} {
		r := waitRosterResult(t, l, id, 2*time.Second)
		if r.Error == nil || r.Error.Code != "notConnected" {
			t.Fatalf("%s: error = %v, want code notConnected", op, r.Error)
		}
	}
}
