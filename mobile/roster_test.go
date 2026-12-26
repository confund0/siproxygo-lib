// SPDX-License-Identifier: AGPL-3.0-only

package mobile

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/confund0/siproxygo-lib"
)

func TestEncodeRosterEvent_Roster(t *testing.T) {
	kind, payload, ok := encodeRosterEvent(bisat.RosterReceived{
		Items: []bisat.RosterItem{
			{JID: "bob@localhost", Name: "Bob", Subscription: "both", Groups: []string{"friends"}},
		},
	})
	if !ok || kind != "roster" {
		t.Fatalf("kind = %q, ok = %v, want roster, true", kind, ok)
	}
	b, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var got rosterEvent
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatalf("unmarshal %s: %v", b, err)
	}
	if len(got.Items) != 1 || got.Items[0].JID != "bob@localhost" || got.Items[0].Name != "Bob" ||
		got.Items[0].Subscription != "both" || len(got.Items[0].Groups) != 1 || got.Items[0].Groups[0] != "friends" {
		t.Fatalf("got %+v", got)
	}
	for _, key := range []string{`"jid"`, `"name"`, `"groups"`, `"subscription"`, `"ask"`} {
		if !strings.Contains(string(b), key) {
			t.Fatalf("json %s missing key %s", b, key)
		}
	}
}

func TestEncodeRosterEvent_RosterChanged(t *testing.T) {
	kind, payload, ok := encodeRosterEvent(bisat.RosterChanged{
		Item:    bisat.RosterItem{JID: "bob@localhost", Subscription: "none"},
		Removed: true,
	})
	if !ok || kind != "rosterChanged" {
		t.Fatalf("kind = %q, ok = %v, want rosterChanged, true", kind, ok)
	}
	b, _ := json.Marshal(payload)
	var got rosterChangedEvent
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatalf("unmarshal %s: %v", b, err)
	}
	if got.Item.JID != "bob@localhost" || !got.Removed {
		t.Fatalf("got %+v", got)
	}
}

func TestEncodeRosterEvent_Unhandled(t *testing.T) {
	_, _, ok := encodeRosterEvent(bisat.PresenceChanged{From: "bob@localhost"})
	if ok {
		t.Fatalf("encodeRosterEvent handled a PresenceChanged event")
	}
}

func waitRosterResult(t *testing.T, l *fakeListener, id string, timeout time.Duration) resultEvent {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		l.mu.Lock()
		for _, e := range l.events {
			if e.kind != "result" {
				continue
			}
			var r resultEvent
			if err := json.Unmarshal([]byte(e.json), &r); err == nil && r.ID == id {
				l.mu.Unlock()
				return r
			}
		}
		l.mu.Unlock()
		if time.Now().After(deadline) {
			t.Fatalf("no result event for id %q within %v", id, timeout)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func newRosterTestClient(t *testing.T) (*Client, *fakeListener) {
	t.Helper()
	l := &fakeListener{}
	c, err := NewClient(`{"jid":"a@b","password":"p","storePath":"s","storeKey":"`+validKey()+`"}`, l)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	return c, l
}

func TestSetRosterItem_NotConnected(t *testing.T) {
	c, l := newRosterTestClient(t)
	id := c.SetRosterItem("bob@localhost", "Bob", "")
	r := waitRosterResult(t, l, id, 2*time.Second)
	if r.Error == nil || r.Error.Code != "notConnected" {
		t.Fatalf("error = %v, want code notConnected", r.Error)
	}
}

func TestRemoveRosterItem_NotConnected(t *testing.T) {
	c, l := newRosterTestClient(t)
	id := c.RemoveRosterItem("bob@localhost")
	r := waitRosterResult(t, l, id, 2*time.Second)
	if r.Error == nil || r.Error.Code != "notConnected" {
		t.Fatalf("error = %v, want code notConnected", r.Error)
	}
}

func TestSetRosterItem_BadGroupsJSON(t *testing.T) {
	c, l := newRosterTestClient(t)
	id := c.SetRosterItem("bob@localhost", "Bob", "not json")
	r := waitRosterResult(t, l, id, 2*time.Second)
	if r.Error == nil || r.Error.Code != "invalidArgument" {
		t.Fatalf("error = %v, want code invalidArgument", r.Error)
	}
}
