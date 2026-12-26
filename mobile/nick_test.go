// SPDX-License-Identifier: AGPL-3.0-only

package mobile

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/confund0/siproxygo-lib"
)

func TestEncodeNickChanged(t *testing.T) {
	kind, payload, ok := encodeNickChanged(bisat.NickChanged{
		JID: "bob@localhost", Nick: "Bob", Source: "pep",
	})
	if !ok || kind != "nick" {
		t.Fatalf("kind = %q, ok = %v, want nick, true", kind, ok)
	}
	b, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	want := `{"jid":"bob@localhost","nick":"Bob","source":"pep"}`
	if string(b) != want {
		t.Fatalf("json = %s, want %s", b, want)
	}
}

func TestEncodeNickChanged_Cleared(t *testing.T) {
	_, payload, ok := encodeNickChanged(bisat.NickChanged{JID: "bob@localhost", Source: "pep"})
	if !ok {
		t.Fatal("not handled")
	}
	b, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	want := `{"jid":"bob@localhost","nick":"","source":"pep"}`
	if string(b) != want {
		t.Fatalf("json = %s, want %s", b, want)
	}
}

func TestEncodeNickChanged_Unhandled(t *testing.T) {
	if _, _, ok := encodeNickChanged(bisat.PresenceChanged{From: "bob@localhost"}); ok {
		t.Fatalf("encodeNickChanged handled a PresenceChanged event")
	}
}

func TestPublishNick_NotConnected(t *testing.T) {
	c, l := newRosterTestClient(t)
	id := c.PublishNick("Bob")
	r := waitRosterResult(t, l, id, 2*time.Second)
	if r.Error == nil || r.Error.Code != "notConnected" {
		t.Fatalf("error = %v, want code notConnected", r.Error)
	}
}
