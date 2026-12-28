// SPDX-License-Identifier: AGPL-3.0-only

package mobile

import (
	"testing"
	"time"
)

func newPushTestClient(t *testing.T) (*Client, *fakeListener) {
	t.Helper()
	l := &fakeListener{}
	c, err := NewClient(`{"jid":"a@b","password":"p","storePath":"s","storeKey":"`+validKey()+`"}`, l)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	return c, l
}

func TestParsePushServiceJSON(t *testing.T) {
	p, err := parsePushServiceJSON(`{"jid":"push.localhost","node":"n1","options":{"secret":"s"}}`)
	if err != nil {
		t.Fatalf("parsePushServiceJSON: %v", err)
	}
	if p.JID != "push.localhost" || p.Node != "n1" || p.Options["secret"] != "s" {
		t.Fatalf("got %+v", p)
	}
}

func TestParsePushServiceJSON_BadJSON(t *testing.T) {
	if _, err := parsePushServiceJSON("{not json"); err == nil {
		t.Fatal("parsePushServiceJSON: want an error")
	}
}

func TestEnablePush_NotConnected(t *testing.T) {
	c, l := newPushTestClient(t)
	id := c.EnablePush(`{"jid":"push.localhost","node":"n1"}`)
	r := waitRosterResult(t, l, id, 2*time.Second)
	if r.Error == nil || r.Error.Code != "notConnected" {
		t.Fatalf("error = %v, want code notConnected", r.Error)
	}
}

func TestEnablePush_BadJSON(t *testing.T) {
	c, l := newPushTestClient(t)
	id := c.EnablePush("{not json")
	r := waitRosterResult(t, l, id, 2*time.Second)
	if r.Error == nil || r.Error.Code != "invalidArgument" {
		t.Fatalf("error = %v, want code invalidArgument", r.Error)
	}
}

func TestDisablePush_NotConnected(t *testing.T) {
	c, l := newPushTestClient(t)
	id := c.DisablePush("push.localhost", "")
	r := waitRosterResult(t, l, id, 2*time.Second)
	if r.Error == nil || r.Error.Code != "notConnected" {
		t.Fatalf("error = %v, want code notConnected", r.Error)
	}
}
