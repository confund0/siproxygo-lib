// SPDX-License-Identifier: AGPL-3.0-only

package mobile

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"
)

func TestRegistrationForm_ConfigErrors(t *testing.T) {
	cases := []struct {
		name string
		cfg  string
	}{
		{"no domain", `{}`},
		{"domain with localpart", `{"domain":"alice@localhost"}`},
		{"port without host", `{"domain":"localhost","port":5222}`},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			res := RegistrationForm(c.cfg)
			var sr struct {
				Value any        `json:"value"`
				Error *errorJSON `json:"error"`
			}
			if err := json.Unmarshal([]byte(res), &sr); err != nil {
				t.Fatalf("unmarshal %s: %v", res, err)
			}
			if sr.Value != nil {
				t.Fatalf("value = %v, want null", sr.Value)
			}
			if sr.Error == nil || sr.Error.Code != "invalidArgument" {
				t.Fatalf("error = %+v, want code invalidArgument", sr.Error)
			}
		})
	}
}

func TestRegCoreConfig_Preauth(t *testing.T) {
	cfg, err := parseRegConfig(`{"domain":"localhost","preauth":"tok123"}`)
	if err != nil {
		t.Fatalf("parseRegConfig: %v", err)
	}
	rc, tw, err := regCoreConfig(cfg)
	if err != nil {
		t.Fatalf("regCoreConfig: %v", err)
	}
	if tw != nil {
		tw.Close()
	}
	if rc.Preauth != "tok123" {
		t.Fatalf("Preauth = %q, want %q", rc.Preauth, "tok123")
	}
}

func TestRegistrationForm_HostPort(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	accepted := make(chan struct{})
	go func() {
		if c, err := ln.Accept(); err == nil {
			close(accepted)
			c.Close()
		}
	}()
	port := ln.Addr().(*net.TCPAddr).Port
	RegistrationForm(fmt.Sprintf(`{"domain":"localhost","host":"127.0.0.1","port":%d}`, port))
	select {
	case <-accepted:
	case <-time.After(5 * time.Second):
		t.Fatal("no dial to the configured host and port")
	}
	res := RegistrationForm(`{"domain":"localhost","stanzaTracePath":"` + t.TempDir() + `/no/such/dir/trace"}`)
	if !strings.Contains(res, `"code":"invalidArgument"`) || !strings.Contains(res, "stanzaTracePath") {
		t.Fatalf("bad trace path: %s, want invalidArgument naming stanzaTracePath", res)
	}
}

func TestRegister_ResultShape(t *testing.T) {
	ok := syncResultJSON(nil, nil)
	var m map[string]json.RawMessage
	if err := json.Unmarshal([]byte(ok), &m); err != nil {
		t.Fatalf("unmarshal %s: %v", ok, err)
	}
	if _, has := m["value"]; !has {
		t.Fatalf("success result %s has no value key", ok)
	}
	if v, has := m["error"]; !has || string(v) != "null" {
		t.Fatalf("success result %s error = %s, want null", ok, v)
	}

	old := regTestDial
	regTestDial = func(ctx context.Context, _ string) (net.Conn, error) {
		return nil, errors.New("dial refused")
	}
	defer func() { regTestDial = old }()
	res := Register(`{"domain":"localhost"}`, `{"form":{"fields":[]}}`)
	if err := json.Unmarshal([]byte(res), &m); err != nil {
		t.Fatalf("unmarshal %s: %v", res, err)
	}
	if v, has := m["value"]; !has || string(v) != "null" {
		t.Fatalf("error result %s value = %s, want null", res, v)
	}
	if v, has := m["error"]; !has || string(v) == "null" {
		t.Fatalf("error result %s has no error, want one", res)
	}
}
