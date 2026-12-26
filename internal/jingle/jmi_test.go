// SPDX-License-Identifier: AGPL-3.0-only

package jingle

import (
	"encoding/xml"
	"reflect"
	"testing"
)

func TestJMI_RoundTrip(t *testing.T) {
	m := NewJMI("propose", "a73sjjvkla37jfea")
	m.Descriptions = []JMIDescription{{XMLName: xml.Name{Space: NSRTP, Local: "description"}, Media: "audio"}}
	b, err := xml.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	want := `<propose xmlns="urn:xmpp:jingle-message:0" id="a73sjjvkla37jfea"><description xmlns="urn:xmpp:jingle:apps:rtp:1" media="audio"></description></propose>`
	if string(b) != want {
		t.Errorf("got  %s\nwant %s", b, want)
	}
	var got JMI
	decodeReader(t, m.TokenReader(), &got)
	if !reflect.DeepEqual(got, m) {
		t.Errorf("token reader gives %+v, want %+v", got, m)
	}
	in := `<reject xmlns='urn:xmpp:jingle-message:0' id='x'><reason xmlns='urn:xmpp:jingle:1'><busy/></reason><tie-break/></reject>`
	var r JMI
	if err := xml.Unmarshal([]byte(in), &r); err != nil {
		t.Fatal(err)
	}
	if r.XMLName.Local != "reject" || r.ID != "x" || r.Reason == nil || r.Reason.Condition != "busy" || r.TieBreak == nil {
		t.Errorf("decoded %+v", r)
	}
}

func TestJMI_Migrated(t *testing.T) {
	m := NewJMI("finish", "old")
	m.Reason = &Reason{Condition: "expired"}
	m.Migrated = &JMIMigrated{To: "new"}
	b, err := xml.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	var got JMI
	if err := xml.Unmarshal(b, &got); err != nil {
		t.Fatal(err)
	}
	if got.XMLName.Local != "finish" || got.Reason == nil || got.Reason.Condition != "expired" || got.Migrated == nil || got.Migrated.To != "new" {
		t.Fatalf("decoded %+v from %s", got, b)
	}
	in := `<finish xmlns='urn:xmpp:jingle-message:0' id='old'><reason xmlns='urn:xmpp:jingle:1'><expired/></reason><migrated to='new'/></finish>`
	var r JMI
	if err := xml.Unmarshal([]byte(in), &r); err != nil {
		t.Fatal(err)
	}
	if r.Migrated == nil || r.Migrated.To != "new" {
		t.Fatalf("decoded %+v, want migrated to new", r)
	}
}
