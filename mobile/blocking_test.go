// SPDX-License-Identifier: AGPL-3.0-only

package mobile

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/confund0/siproxygo-lib"
)

func TestEncodeBlocklistEvent_Blocklist(t *testing.T) {
	kind, payload, ok := encodeBlocklistEvent(bisat.BlocklistReceived{JIDs: []string{"bob@localhost"}})
	if !ok || kind != "blocklist" {
		t.Fatalf("kind = %q, ok = %v, want blocklist, true", kind, ok)
	}
	b, _ := json.Marshal(payload)
	var got blocklistEvent
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatalf("unmarshal %s: %v", b, err)
	}
	if len(got.JIDs) != 1 || got.JIDs[0] != "bob@localhost" {
		t.Fatalf("got %+v", got)
	}
}

func TestEncodeBlocklistEvent_BlocklistEmpty(t *testing.T) {
	_, payload, _ := encodeBlocklistEvent(bisat.BlocklistReceived{})
	b, _ := json.Marshal(payload)
	if strings.Contains(string(b), "null") {
		t.Fatalf("json %s holds null, want []", b)
	}
}

func TestEncodeBlocklistEvent_BlocklistChanged(t *testing.T) {
	kind, payload, ok := encodeBlocklistEvent(bisat.BlocklistChanged{All: true})
	if !ok || kind != "blocklistChanged" {
		t.Fatalf("kind = %q, ok = %v, want blocklistChanged, true", kind, ok)
	}
	b, _ := json.Marshal(payload)
	var got blocklistChangedEvent
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatalf("unmarshal %s: %v", b, err)
	}
	if !got.All || got.Blocked || len(got.JIDs) != 0 {
		t.Fatalf("got %+v", got)
	}
}

func TestEncodeBlocklistEvent_Unhandled(t *testing.T) {
	_, _, ok := encodeBlocklistEvent(bisat.RosterReceived{})
	if ok {
		t.Fatalf("encodeBlocklistEvent handled a RosterReceived event")
	}
}

func TestBlockingCalls_NotConnected(t *testing.T) {
	c, l := newRosterTestClient(t)
	id := c.Block(`["bob@localhost"]`)
	r := waitRosterResult(t, l, id, 2*time.Second)
	if r.Error == nil || r.Error.Code != "notConnected" {
		t.Fatalf("Block error = %v, want code notConnected", r.Error)
	}

	id = c.Unblock(`["bob@localhost"]`)
	r = waitRosterResult(t, l, id, 2*time.Second)
	if r.Error == nil || r.Error.Code != "notConnected" {
		t.Fatalf("Unblock error = %v, want code notConnected", r.Error)
	}
}

func TestBlock_BadJIDsJSON(t *testing.T) {
	c, l := newRosterTestClient(t)
	id := c.Block("not json")
	r := waitRosterResult(t, l, id, 2*time.Second)
	if r.Error == nil || r.Error.Code != "invalidArgument" {
		t.Fatalf("error = %v, want code invalidArgument", r.Error)
	}
}
