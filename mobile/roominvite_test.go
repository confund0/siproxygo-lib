// SPDX-License-Identifier: AGPL-3.0-only

package mobile

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/confund0/siproxygo-lib"
)

func newRoomInviteTestClient(t *testing.T) (*Client, *fakeListener) {
	t.Helper()
	l := &fakeListener{}
	c, err := NewClient(`{"jid":"a@b","password":"p","storePath":"s","storeKey":"`+validKey()+`"}`, l)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	return c, l
}

func TestEncodeRoomInvite(t *testing.T) {
	kind, payload, ok := encodeRoomInvite(bisat.RoomInvite{
		Room: "room@conf.localhost", From: "bob@localhost", Reason: "join us",
		Password: "secret", Direct: true, Continue: true, Thread: "thread-1", Unchecked: true,
	})
	if !ok || kind != "roomInvite" {
		t.Fatalf("kind = %q, ok = %v, want roomInvite, true", kind, ok)
	}
	b, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var got roomInviteEvent
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatalf("unmarshal %s: %v", b, err)
	}
	if got.Room != "room@conf.localhost" || got.From != "bob@localhost" ||
		got.Reason != "join us" || got.Password != "secret" || !got.Direct ||
		!got.Continue || got.Thread != "thread-1" || !got.Unchecked {
		t.Fatalf("got %+v", got)
	}
}

func TestEncodeRoomInvite_Unhandled(t *testing.T) {
	if _, _, ok := encodeRoomInvite(bisat.PresenceChanged{From: "bob@localhost"}); ok {
		t.Fatalf("encodeRoomInvite handled a PresenceChanged event")
	}
}

func TestEncodeRoomDeclined(t *testing.T) {
	kind, payload, ok := encodeRoomDeclined(bisat.RoomDeclined{
		Room: "room@conf.localhost", From: "bob@localhost", Reason: "busy",
	})
	if !ok || kind != "roomDeclined" {
		t.Fatalf("kind = %q, ok = %v, want roomDeclined, true", kind, ok)
	}
	b, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var got roomDeclinedEvent
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatalf("unmarshal %s: %v", b, err)
	}
	if got.Room != "room@conf.localhost" || got.From != "bob@localhost" || got.Reason != "busy" {
		t.Fatalf("got %+v", got)
	}
}

func TestEncodeRoomDeclined_Unhandled(t *testing.T) {
	if _, _, ok := encodeRoomDeclined(bisat.PresenceChanged{From: "bob@localhost"}); ok {
		t.Fatalf("encodeRoomDeclined handled a PresenceChanged event")
	}
}

func TestInviteToRoom_NotConnected(t *testing.T) {
	c, l := newRoomInviteTestClient(t)
	id := c.InviteToRoom("room@conf.localhost", "bob@localhost", "")
	r := waitRosterResult(t, l, id, 2*time.Second)
	if r.Error == nil || r.Error.Code != "notConnected" {
		t.Fatalf("error = %v, want code notConnected", r.Error)
	}
}

func TestDeclineInvite_NotConnected(t *testing.T) {
	c, l := newRoomInviteTestClient(t)
	id := c.DeclineInvite("room@conf.localhost", "bob@localhost", "")
	r := waitRosterResult(t, l, id, 2*time.Second)
	if r.Error == nil || r.Error.Code != "notConnected" {
		t.Fatalf("error = %v, want code notConnected", r.Error)
	}
}

func TestDismissInvite_NotConnected(t *testing.T) {
	c, l := newRoomInviteTestClient(t)
	id := c.DismissInvite("room@conf.localhost")
	r := waitRosterResult(t, l, id, 2*time.Second)
	if r.Error == nil || r.Error.Code != "notConnected" {
		t.Fatalf("error = %v, want code notConnected", r.Error)
	}
}

func TestDirectInvite_NotConnected(t *testing.T) {
	c, l := newRoomInviteTestClient(t)
	id := c.DirectInvite("room@conf.localhost", "bob@localhost", "", "")
	r := waitRosterResult(t, l, id, 2*time.Second)
	if r.Error == nil || r.Error.Code != "notConnected" {
		t.Fatalf("error = %v, want code notConnected", r.Error)
	}
}
