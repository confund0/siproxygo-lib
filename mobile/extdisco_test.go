// SPDX-License-Identifier: AGPL-3.0-only

package mobile

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/confund0/siproxygo-lib"
)

func TestExtServicesToJSON(t *testing.T) {
	expires := time.UnixMilli(1700000000000)
	svcs := extServicesToJSON([]bisat.ExternalService{
		{
			Type: "turn", Host: "turn.example.org", Port: 3478, Transport: "udp",
			Username: "u", Password: "p", Expires: expires, Restricted: true, Name: "coturn",
		},
		{Type: "stun", Host: "stun.example.org"},
	})
	b, err := json.Marshal(svcs)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var got []extServiceJSON
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatalf("unmarshal %s: %v", b, err)
	}
	if len(got) != 2 {
		t.Fatalf("len = %d, want 2", len(got))
	}
	s := got[0]
	if s.Type != "turn" || s.Host != "turn.example.org" || s.Port != 3478 ||
		s.Transport != "udp" || s.Username != "u" || s.Password != "p" ||
		s.Expires != 1700000000000 || !s.Restricted || s.Name != "coturn" {
		t.Fatalf("got %+v", s)
	}
	s2 := got[1]
	if s2.Type != "stun" || s2.Host != "stun.example.org" || s2.Expires != 0 || s2.Restricted {
		t.Fatalf("got %+v", s2)
	}
	for _, key := range []string{`"type"`, `"host"`, `"port"`, `"transport"`, `"username"`, `"password"`, `"expires"`, `"restricted"`, `"name"`} {
		if !strings.Contains(string(b), key) {
			t.Fatalf("json %s missing key %s", b, key)
		}
	}
}

func newExtDiscoTestClient(t *testing.T) (*Client, *fakeListener) {
	t.Helper()
	l := &fakeListener{}
	c, err := NewClient(`{"jid":"a@b","password":"p","storePath":"s","storeKey":"`+validKey()+`"}`, l)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	return c, l
}

func TestExternalServices_NotConnected(t *testing.T) {
	c, l := newExtDiscoTestClient(t)
	id := c.ExternalServices()
	r := waitRosterResult(t, l, id, 2*time.Second)
	if r.Error == nil || r.Error.Code != "notConnected" {
		t.Fatalf("error = %v, want code notConnected", r.Error)
	}
}

func TestIceServers_JSON(t *testing.T) {
	got := iceConfigToJSON(&bisat.ICEConfig{
		RelayOnly: true,
		Servers: []bisat.ICEServer{
			{URL: "turn:127.0.0.1:40123?transport=tcp", Username: "u", Password: "p"},
			{URL: "stun:stun.example.org:3478"},
		},
	})
	b, err := json.Marshal(got)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var out map[string]any
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatalf("unmarshal %s: %v", b, err)
	}
	if out["relayOnly"] != true {
		t.Fatalf("relayOnly: %+v", out)
	}
	servers, ok := out["servers"].([]any)
	if !ok || len(servers) != 2 {
		t.Fatalf("servers: %+v", out)
	}
	s0 := servers[0].(map[string]any)
	if s0["url"] != "turn:127.0.0.1:40123?transport=tcp" || s0["username"] != "u" || s0["password"] != "p" {
		t.Fatalf("server 0: %+v", s0)
	}
	s1 := servers[1].(map[string]any)
	if _, ok := s1["username"]; ok {
		t.Fatalf("server 1 username present, want omitted: %+v", s1)
	}
	if _, ok := s1["password"]; ok {
		t.Fatalf("server 1 password present, want omitted: %+v", s1)
	}
}

func TestCloseIceServers_Unknown(t *testing.T) {
	c, l := newExtDiscoTestClient(t)
	id := c.CloseIceServers("no-such-id")
	r := waitRosterResult(t, l, id, 2*time.Second)
	if r.Error != nil || r.Value != nil {
		t.Fatalf("got %+v, want a null result with no error", r)
	}
}

func TestCloseIceServers_AfterStop(t *testing.T) {
	c, l := newExtDiscoTestClient(t)
	c.mu.Lock()
	c.core, c.iceConfigs = nil, nil
	c.mu.Unlock()
	id := c.CloseIceServers("no-such-id")
	r := waitRosterResult(t, l, id, 2*time.Second)
	if r.Error != nil || r.Value != nil {
		t.Fatalf("got %+v, want a null result with no error after Stop", r)
	}
}

func TestIceServers_NoXEP0215EmptyServers(t *testing.T) {
	l := &fakeListener{}
	svcs, err := extServicesOrEmpty(l, []bisat.ExternalService{{Type: "stun", Host: "unused"}},
		&bisat.StanzaError{Condition: "service-unavailable"})
	if err != nil || len(svcs) != 0 {
		t.Fatalf("got %v, %v, want no error and an empty list", svcs, err)
	}
	b, err := json.Marshal(iceConfigToJSON(&bisat.ICEConfig{}))
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if !strings.Contains(string(b), `"servers":[]`) {
		t.Fatalf("json %s, want an empty servers array", b)
	}
}

func TestDo_IceStoreStaleAfterGenBump(t *testing.T) {
	c, l := newExtDiscoTestClient(t)
	c.core = fakeCore(t)
	started := make(chan struct{})
	release := make(chan struct{})
	id := c.do("Test", func(ctx context.Context, core *bisat.Client) (any, error) {
		close(started)
		<-release
		return iceStore{value: "x", cfg: &bisat.ICEConfig{}}, nil
	})
	<-started
	c.mu.Lock()
	c.gen++
	c.mu.Unlock()
	close(release)
	r := waitRosterResult(t, l, id, 2*time.Second)
	if r.Error == nil || r.Value != nil {
		t.Fatalf("result = value %v, error %v; want no value and an error (stale set)", r.Value, r.Error)
	}
	c.mu.Lock()
	_, stored := c.iceConfigs[id]
	c.mu.Unlock()
	if stored {
		t.Fatalf("iceConfigs[%q] present, want not stored after a gen bump", id)
	}
}
