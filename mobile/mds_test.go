// SPDX-License-Identifier: AGPL-3.0-only

package mobile

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/confund0/siproxygo-lib"
)

func TestEncodeChatDisplayed(t *testing.T) {
	kind, payload, ok := encodeChatDisplayed(bisat.ChatDisplayed{Chat: "bob@localhost", StanzaID: "s1"})
	if !ok || kind != "chatDisplayed" {
		t.Fatalf("kind = %q, ok = %v, want chatDisplayed, true", kind, ok)
	}
	b, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var got chatDisplayedJSON
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatalf("unmarshal %s: %v", b, err)
	}
	if got.Chat != "bob@localhost" || got.StanzaID != "s1" {
		t.Fatalf("got %+v", got)
	}

	if _, _, ok := encodeChatDisplayed(bisat.PresenceChanged{From: "bob@localhost"}); ok {
		t.Fatalf("encodeChatDisplayed handled a PresenceChanged event")
	}
}

func TestDisplayedStates_NotConnected(t *testing.T) {
	c, l := newBookmarksTestClient(t)
	id := c.DisplayedStates()
	r := waitRosterResult(t, l, id, 2*time.Second)
	if r.Error == nil || r.Error.Code != "notConnected" {
		t.Fatalf("error = %v, want code notConnected", r.Error)
	}
}

func TestSetDisplayed_BadJSON(t *testing.T) {
	c, l := newBookmarksTestClient(t)
	id := c.SetDisplayed("{not json")
	r := waitRosterResult(t, l, id, 2*time.Second)
	if r.Error == nil || r.Error.Code != "invalidArgument" {
		t.Fatalf("error = %v, want code invalidArgument", r.Error)
	}
}
