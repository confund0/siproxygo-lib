// SPDX-License-Identifier: AGPL-3.0-only

package mobile

import (
	"encoding/json"
	"testing"
	"time"
)

func TestSoftwareVersionToJSON(t *testing.T) {
	b, err := json.Marshal(softwareVersionJSON{Name: "Prosody", Version: "13.0"})
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if string(b) != `{"name":"Prosody","version":"13.0"}` {
		t.Fatalf("got %s, want os omitted", b)
	}
	b, err = json.Marshal(softwareVersionJSON{})
	if err != nil {
		t.Fatalf("marshal empty: %v", err)
	}
	if string(b) != `{"name":"","version":""}` {
		t.Fatalf("got %s, want name/version kept empty, os omitted", b)
	}
}

func TestSoftwareVersion_NotConnected(t *testing.T) {
	c, l := newRoomDiscoTestClient(t)
	id := c.SoftwareVersion("example.net")
	r := waitRosterResult(t, l, id, 2*time.Second)
	if r.Error == nil || r.Error.Code != "notConnected" {
		t.Fatalf("error = %v, want code notConnected", r.Error)
	}
}
