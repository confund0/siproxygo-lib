// SPDX-License-Identifier: AGPL-3.0-only

package mobile

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/confund0/siproxygo-lib"
)

func TestInviteToJSON(t *testing.T) {
	got := inviteToJSON(bisat.Invite{
		URI: "xmpp:alice@localhost?roster;preauth=tok;ibr=y", LandingURL: "https://example.org/invite",
		Expires: time.UnixMilli(1700000000000),
	})
	b, err := json.Marshal(got)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var out map[string]any
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatalf("unmarshal %s: %v", b, err)
	}
	if out["uri"] != "xmpp:alice@localhost?roster;preauth=tok;ibr=y" ||
		out["landingUrl"] != "https://example.org/invite" || out["expires"] != float64(1700000000000) {
		t.Fatalf("got %+v", out)
	}

	noExpiry := inviteToJSON(bisat.Invite{URI: "xmpp:alice@localhost?roster;preauth=tok"})
	b2, err := json.Marshal(noExpiry)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var out2 map[string]any
	if err := json.Unmarshal(b2, &out2); err != nil {
		t.Fatalf("unmarshal %s: %v", b2, err)
	}
	if _, ok := out2["expires"]; ok {
		t.Fatalf("expires present with no expiry: %s", b2)
	}
	if out2["landingUrl"] != "" {
		t.Fatalf("landingUrl = %v, want \"\"", out2["landingUrl"])
	}
}

func TestCreateInvite_NotConnected(t *testing.T) {
	c, l := newRosterTestClient(t)
	id := c.CreateInvite()
	r := waitRosterResult(t, l, id, 2*time.Second)
	if r.Error == nil || r.Error.Code != "notConnected" {
		t.Fatalf("error = %v, want code notConnected", r.Error)
	}
}
