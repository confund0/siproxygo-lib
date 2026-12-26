// SPDX-License-Identifier: AGPL-3.0-only

package jingle

import (
	"encoding/xml"
	"reflect"
	"testing"
)

func decodeReader(t *testing.T, r xml.TokenReader, v any) {
	t.Helper()
	if err := xml.NewTokenDecoder(r).Decode(v); err != nil {
		t.Fatal(err)
	}
}

func TestXEP0166_7_4_Reason(t *testing.T) {

	in := `<jingle xmlns='urn:xmpp:jingle:1' action='session-terminate' sid='s1'>` +
		`<reason><busy/><text>in a call</text><x xmlns='urn:example'/></reason></jingle>`
	var j Jingle
	if err := xml.Unmarshal([]byte(in), &j); err != nil {
		t.Fatal(err)
	}
	xDetail := xml.Name{Space: "urn:example", Local: "x"}
	if want := (Reason{Condition: "busy", Text: "in a call", Detail: xDetail}); j.Reason == nil || *j.Reason != want {
		t.Fatalf("reason = %+v, want %+v", j.Reason, want)
	}

	in = `<reason xmlns='urn:xmpp:jingle:1'><x xmlns='urn:example'/><alternative-session><sid>b84tkkwlmb48kgfb</sid></alternative-session></reason>`
	var r Reason
	if err := xml.Unmarshal([]byte(in), &r); err != nil {
		t.Fatal(err)
	}
	if want := (Reason{Condition: "alternative-session", SID: "b84tkkwlmb48kgfb", Detail: xDetail}); r != want {
		t.Fatalf("reason = %+v, want %+v", r, want)
	}
	for _, r := range []Reason{
		{Condition: "success"},
		{Condition: "decline", Text: "not now"},
		{Condition: "alternative-session", SID: "s2"},
	} {
		b, err := xml.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		var got Reason
		if err := xml.Unmarshal(b, &got); err != nil {
			t.Fatal(err)
		}
		if got != r {
			t.Errorf("round trip %s = %+v, want %+v", b, got, r)
		}
	}
	b, _ := xml.Marshal(Reason{Condition: "success", Text: "bye"})
	if want := `<reason xmlns="urn:xmpp:jingle:1"><success></success><text>bye</text></reason>`; string(b) != want {
		t.Errorf("marshal = %s, want %s", b, want)
	}
}

func TestReason_MarshalUnknown(t *testing.T) {

	for _, c := range []string{"", "hang up", "Busy", "text", "x><y"} {
		if b, err := xml.Marshal(Reason{Condition: c}); err == nil {
			t.Errorf("marshal %q = %s, want an error", c, b)
		}
	}
	if _, err := xml.Marshal(Reason{Condition: "unsupported-transports"}); err != nil {
		t.Error(err)
	}
}

func TestJingle_TokenReaderReasonAndInfo(t *testing.T) {
	j := &Jingle{Action: ActionSessionTerminate, SID: "s1", Reason: &Reason{Condition: "cancel"}}
	var got Jingle
	decodeReader(t, j.TokenReader(), &got)
	if got.Action != j.Action || got.SID != "s1" || got.Reason == nil || *got.Reason != *j.Reason || got.Info != nil {
		t.Errorf("got %+v", got)
	}
	in := `<jingle xmlns='urn:xmpp:jingle:1' action='session-info' sid='s1'><mute xmlns='urn:xmpp:jingle:apps:rtp:info:1' creator='initiator' name='voice'/></jingle>`
	var d Jingle
	if err := xml.Unmarshal([]byte(in), &d); err != nil {
		t.Fatal(err)
	}
	wantInfo := []Info{{XMLName: xml.Name{Space: NSRTPInfo, Local: "mute"}, Name: "voice", Creator: "initiator"}}
	if !reflect.DeepEqual(d.Info, wantInfo) {
		t.Errorf("info = %+v, want %+v", d.Info, wantInfo)
	}
}

func TestValidAction(t *testing.T) {
	if len(actions) != 15 {
		t.Fatalf("%d actions, XEP-0166 7.2 has 15", len(actions))
	}
	for _, a := range actions {
		if !ValidAction(a) {
			t.Errorf("ValidAction(%q) = false", a)
		}
	}
	for _, a := range []string{"", "session-ping", "Session-Initiate", "transport-info "} {
		if ValidAction(a) {
			t.Errorf("ValidAction(%q) = true", a)
		}
	}
}
