// SPDX-License-Identifier: AGPL-3.0-only

package mobile

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/confund0/siproxygo-lib"
)

func TestOutageStatusToJSON(t *testing.T) {
	beginning := time.UnixMilli(1893456000000)
	st := outageStatusToJSON(bisat.OutageStatus{
		Outage: true, Planned: true, Beginning: beginning,
		Message: map[string]string{"default": "d", "en": "e"},
	})
	b, err := json.Marshal(st)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var got outageStatusJSON
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatalf("unmarshal %s: %v", b, err)
	}
	if !got.Outage || !got.Planned || got.Beginning != 1893456000000 || got.ExpectedEnd != 0 {
		t.Fatalf("got %+v", got)
	}
	if got.Message["default"] != "d" || got.Message["en"] != "e" {
		t.Fatalf("got Message = %+v", got.Message)
	}
}

func newOutageTestClient(t *testing.T) (*Client, *fakeListener) {
	t.Helper()
	l := &fakeListener{}
	c, err := NewClient(`{"jid":"a@b","password":"p","storePath":"s","storeKey":"`+validKey()+`"}`, l)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	return c, l
}

func TestOutageStatus_NotConnected(t *testing.T) {
	c, l := newOutageTestClient(t)
	id := c.OutageStatus()
	r := waitRosterResult(t, l, id, 2*time.Second)
	if r.Error == nil || r.Error.Code != "notConnected" {
		t.Fatalf("error = %v, want code notConnected", r.Error)
	}
}

func TestOutageStatus_NotSupported(t *testing.T) {
	c, l := newOutageTestClient(t)
	c.mu.Lock()
	c.core = fakeCoreHTTP(t, nil)
	c.mu.Unlock()
	id := c.OutageStatus()
	r := waitRosterResult(t, l, id, 2*time.Second)
	if r.Error == nil || r.Error.Code != "notSupported" {
		t.Fatalf("error = %v, want code notSupported", r.Error)
	}
}
