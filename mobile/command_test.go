// SPDX-License-Identifier: AGPL-3.0-only

package mobile

import (
	"encoding/json"
	"reflect"
	"testing"
	"time"

	"github.com/confund0/siproxygo-lib"
)

func newCommandTestClient(t *testing.T) (*Client, *fakeListener) {
	t.Helper()
	l := &fakeListener{}
	c, err := NewClient(`{"jid":"a@b","password":"p","storePath":"s","storeKey":"`+validKey()+`"}`, l)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	return c, l
}

func TestParseCommandFieldsJSON_NoForm(t *testing.T) {
	for _, s := range []string{"", "null"} {
		fields, err := parseCommandFieldsJSON(s)
		if err != nil || fields != nil {
			t.Fatalf("%q: fields = %v, err = %v, want nil, nil", s, fields, err)
		}
	}
}

func TestParseCommandFieldsJSON_Order(t *testing.T) {
	fields, err := parseCommandFieldsJSON(`{"b":["2"],"a":["1"],"FORM_TYPE":["urn:test"]}`)
	if err != nil {
		t.Fatalf("parseCommandFieldsJSON: %v", err)
	}
	want := []bisat.FormField{
		{Var: "FORM_TYPE", Values: []string{"urn:test"}},
		{Var: "a", Values: []string{"1"}},
		{Var: "b", Values: []string{"2"}},
	}
	if !reflect.DeepEqual(fields, want) {
		t.Fatalf("fields = %+v, want %+v", fields, want)
	}
}

func TestParseCommandFieldsJSON_BadJSON(t *testing.T) {
	if _, err := parseCommandFieldsJSON("{not json"); err == nil {
		t.Fatal("parseCommandFieldsJSON: want an error")
	}
}

func TestCommandResultToJSON(t *testing.T) {
	r := bisat.CommandResult{
		Status: "completed", SessionID: "s1",
		Fields: []bisat.FormField{{Var: "uri", Values: []string{"xmpp:a@b"}}},
		Notes:  []bisat.CommandNote{{Type: "warn", Text: "careful"}},
	}
	b, err := json.Marshal(commandResultToJSON(r))
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var got commandResultJSON
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatalf("unmarshal %s: %v", b, err)
	}
	if got.Status != "completed" || got.SessionID != "s1" ||
		!reflect.DeepEqual(got.Fields, map[string][]string{"uri": {"xmpp:a@b"}}) ||
		len(got.Notes) != 1 || got.Notes[0] != (commandNoteJSON{Type: "warn", Text: "careful"}) {
		t.Fatalf("got %+v", got)
	}
}

func TestExecuteCommand_NotConnected(t *testing.T) {
	c, l := newCommandTestClient(t)
	id := c.ExecuteCommand("example.net", "urn:test#cmd", "")
	r := waitRosterResult(t, l, id, 2*time.Second)
	if r.Error == nil || r.Error.Code != "notConnected" {
		t.Fatalf("error = %v, want code notConnected", r.Error)
	}
}

func TestExecuteCommand_BadJSON(t *testing.T) {
	c, l := newCommandTestClient(t)
	id := c.ExecuteCommand("example.net", "urn:test#cmd", "{not json")
	r := waitRosterResult(t, l, id, 2*time.Second)
	if r.Error == nil || r.Error.Code != "invalidArgument" {
		t.Fatalf("error = %v, want code invalidArgument", r.Error)
	}
}
