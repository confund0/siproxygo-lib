// SPDX-License-Identifier: AGPL-3.0-only

package mobile

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/confund0/siproxygo-lib"
)

func TestDiscoServicesToJSON(t *testing.T) {
	b, err := json.Marshal(discoServicesToJSON([]string{"conference.localhost", "upload.localhost"}))
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if string(b) != `["conference.localhost","upload.localhost"]` {
		t.Fatalf("got %s", b)
	}
	b, err = json.Marshal(discoServicesToJSON(nil))
	if err != nil {
		t.Fatalf("marshal nil: %v", err)
	}
	if string(b) != "[]" {
		t.Fatalf("got %s, want []", b)
	}
}

func TestDiscoItemsToJSON(t *testing.T) {
	items := discoItemsToJSON([]bisat.DiscoItem{
		{JID: "coven@conference.localhost", Name: "The Coven"},
		{JID: "conference.localhost", Node: "x-roomuser-item"},
	})
	b, err := json.Marshal(items)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var got []discoItemJSON
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatalf("unmarshal %s: %v", b, err)
	}
	if len(got) != 2 {
		t.Fatalf("len = %d, want 2", len(got))
	}
	if got[0].JID != "coven@conference.localhost" || got[0].Name != "The Coven" || got[0].Node != "" {
		t.Fatalf("got[0] = %+v", got[0])
	}
	if got[1].JID != "conference.localhost" || got[1].Node != "x-roomuser-item" {
		t.Fatalf("got[1] = %+v", got[1])
	}
	b, err = json.Marshal(discoItemsToJSON(nil))
	if err != nil {
		t.Fatalf("marshal nil: %v", err)
	}
	if string(b) != "[]" {
		t.Fatalf("got %s, want []", b)
	}
}

func TestDiscoInfo_EmptyShape(t *testing.T) {
	var j discoInfoJSON
	if p := discoInfoToJSON(bisat.DiscoInfo{}); p != nil {
		t.Fatalf("discoInfoToJSON(empty) = %+v, want nil", p)
	}
	b, err := json.Marshal(j)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if string(b) != "{}" {
		t.Fatalf("got %s, want {}", b)
	}
}

func newRoomDiscoTestClient(t *testing.T) (*Client, *fakeListener) {
	t.Helper()
	l := &fakeListener{}
	c, err := NewClient(`{"jid":"a@b","password":"p","storePath":"s","storeKey":"`+validKey()+`"}`, l)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	return c, l
}

func TestRoomServices_NotConnected(t *testing.T) {
	c, l := newRoomDiscoTestClient(t)
	id := c.RoomServices()
	r := waitRosterResult(t, l, id, 2*time.Second)
	if r.Error == nil || r.Error.Code != "notConnected" {
		t.Fatalf("error = %v, want code notConnected", r.Error)
	}
}

func TestDiscoItems_NotConnected(t *testing.T) {
	c, l := newRoomDiscoTestClient(t)
	id := c.DiscoItems("conference.localhost", "")
	r := waitRosterResult(t, l, id, 2*time.Second)
	if r.Error == nil || r.Error.Code != "notConnected" {
		t.Fatalf("error = %v, want code notConnected", r.Error)
	}
}

func TestDiscoInfo_NotConnected(t *testing.T) {
	c, l := newRoomDiscoTestClient(t)
	id := c.DiscoInfo("conference.localhost", "")
	r := waitRosterResult(t, l, id, 2*time.Second)
	if r.Error == nil || r.Error.Code != "notConnected" {
		t.Fatalf("error = %v, want code notConnected", r.Error)
	}
}
