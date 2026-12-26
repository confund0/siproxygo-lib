// SPDX-License-Identifier: AGPL-3.0-only

package mobile

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/confund0/siproxygo-lib"
)

func TestEncodePresenceEvent_Presence(t *testing.T) {
	kind, payload, ok := encodePresenceEvent(bisat.PresenceChanged{
		From: "bob@localhost", Available: true, Show: "away", Status: "brb", Priority: 5,
	})
	if !ok || kind != "presence" {
		t.Fatalf("kind = %q, ok = %v, want presence, true", kind, ok)
	}
	b, _ := json.Marshal(payload)
	var got presenceEvent
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatalf("unmarshal %s: %v", b, err)
	}
	want := presenceEvent{From: "bob@localhost", Available: true, Show: "away", Status: "brb", Priority: 5}
	if got != want {
		t.Fatalf("got %+v, want %+v", got, want)
	}
}

func TestEncodePresenceEvent_IdleSince(t *testing.T) {
	_, payload, ok := encodePresenceEvent(bisat.PresenceChanged{
		From: "bob@localhost", Available: true, IdleSince: time.UnixMilli(1700000000123),
	})
	if !ok {
		t.Fatalf("encodePresenceEvent: ok = false")
	}
	b, _ := json.Marshal(payload)
	var got presenceEvent
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatalf("unmarshal %s: %v", b, err)
	}
	if got.Since != 1700000000123 {
		t.Fatalf("Since = %d, want 1700000000123", got.Since)
	}

	_, payload, ok = encodePresenceEvent(bisat.PresenceChanged{From: "bob@localhost", Available: true})
	if !ok {
		t.Fatalf("encodePresenceEvent: ok = false")
	}
	b, _ = json.Marshal(payload)
	if strings.Contains(string(b), "since") {
		t.Fatalf("got %s, want no \"since\" key for zero IdleSince", b)
	}
}

func TestEncodePresenceEvent_SubscriptionRequest(t *testing.T) {
	kind, payload, ok := encodePresenceEvent(bisat.SubscriptionRequest{From: "bob@localhost", Status: "hi"})
	if !ok || kind != "subscriptionRequest" {
		t.Fatalf("kind = %q, ok = %v, want subscriptionRequest, true", kind, ok)
	}
	b, _ := json.Marshal(payload)
	var got subscriptionRequestEvent
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatalf("unmarshal %s: %v", b, err)
	}
	if got.From != "bob@localhost" || got.Status != "hi" {
		t.Fatalf("got %+v", got)
	}
	if strings.Contains(string(b), "nick") {
		t.Fatalf("got %s, want no \"nick\" key for empty Nick", b)
	}
}

func TestEncodePresenceEvent_SubscriptionRequestNick(t *testing.T) {
	kind, payload, ok := encodePresenceEvent(bisat.SubscriptionRequest{From: "bob@localhost", Status: "hi", Nick: "Bob"})
	if !ok || kind != "subscriptionRequest" {
		t.Fatalf("kind = %q, ok = %v, want subscriptionRequest, true", kind, ok)
	}
	b, _ := json.Marshal(payload)
	if !strings.Contains(string(b), `"nick":"Bob"`) {
		t.Fatalf("got %s, want \"nick\":\"Bob\"", b)
	}
}

func TestEncodePresenceEvent_PresenceError(t *testing.T) {
	kind, payload, ok := encodePresenceEvent(bisat.PresenceError{From: "bob@localhost", Err: nil})
	if !ok || kind != "presenceError" {
		t.Fatalf("kind = %q, ok = %v, want presenceError, true", kind, ok)
	}
	b, _ := json.Marshal(payload)
	var got presenceErrorEvent
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatalf("unmarshal %s: %v", b, err)
	}
	if got.From != "bob@localhost" || got.Error != nil {
		t.Fatalf("got %+v, want nil Error for nil Err", got)
	}
}

func TestEncodePresenceEvent_PresenceError_StanzaCode(t *testing.T) {
	kind, payload, ok := encodePresenceEvent(bisat.PresenceError{
		ID: "p1", From: "bob@localhost", Err: &bisat.StanzaError{Type: "cancel", Condition: "service-unavailable"},
	})
	if !ok || kind != "presenceError" {
		t.Fatalf("kind = %q, ok = %v, want presenceError, true", kind, ok)
	}
	b, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	want := `{"from":"bob@localhost","error":{"code":"stanza","condition":"service-unavailable","text":"service-unavailable"},"id":"p1"}`
	if string(b) != want {
		t.Fatalf("got %s, want %s", b, want)
	}
}

func TestEncodePresenceEvent_Unhandled(t *testing.T) {
	_, _, ok := encodePresenceEvent(bisat.RosterReceived{})
	if ok {
		t.Fatalf("encodePresenceEvent handled a RosterReceived event")
	}
}

func TestPresenceCalls_NotConnected(t *testing.T) {
	cases := []struct {
		name string
		call func(c *Client) string
	}{
		{"SetPresence", func(c *Client) string { return c.SetPresence("away", "brb") }},
		{"SetIdleSince", func(c *Client) string { return c.SetIdleSince(1) }},
		{"Subscribe", func(c *Client) string { return c.Subscribe("bob@localhost", "") }},
		{"SubscribePreauth", func(c *Client) string { return c.SubscribePreauth("bob@localhost", "", "tok") }},
		{"Unsubscribe", func(c *Client) string { return c.Unsubscribe("bob@localhost") }},
		{"ApproveSubscription", func(c *Client) string { return c.ApproveSubscription("bob@localhost") }},
		{"DenySubscription", func(c *Client) string { return c.DenySubscription("bob@localhost") }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c, l := newRosterTestClient(t)
			id := tc.call(c)
			r := waitRosterResult(t, l, id, 2*time.Second)
			if r.Error == nil || r.Error.Code != "notConnected" {
				t.Fatalf("error = %v, want code notConnected", r.Error)
			}
		})
	}
}
