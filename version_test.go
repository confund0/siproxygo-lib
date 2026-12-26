// SPDX-License-Identifier: AGPL-3.0-only

package bisat

import (
	"context"
	"encoding/xml"
	"errors"
	"io"
	"testing"
)

type versionIQ struct {
	ID    string `xml:"id,attr"`
	To    string `xml:"to,attr"`
	Type  string `xml:"type,attr"`
	Query struct {
		XMLName xml.Name
	} `xml:"query"`
}

func readVersionIQ(t *testing.T, d *xml.Decoder) versionIQ {
	t.Helper()
	var q versionIQ
	if err := d.Decode(&q); err != nil {
		t.Fatal(err)
	}
	return q
}

func TestXEP0092_2_ResultFields(t *testing.T) {
	t.Parallel()
	c, peer, d := servedClient(t, testConfig())
	type res struct {
		v   SoftwareVersion
		err error
	}
	ch := make(chan res, 1)
	go func() {
		v, err := c.SoftwareVersion(context.Background(), "example.net")
		ch <- res{v, err}
	}()
	q := readVersionIQ(t, d)
	if q.Type != "get" {
		t.Fatalf("iq type %q, want get", q.Type)
	}
	if q.To != "example.net" {
		t.Fatalf("iq to %q, want example.net", q.To)
	}
	if q.Query.XMLName.Space != "jabber:iq:version" {
		t.Fatalf("query ns %q, want jabber:iq:version", q.Query.XMLName.Space)
	}
	if _, err := io.WriteString(peer, `<iq xmlns="jabber:client" type="result" from="example.net" id="`+q.ID+
		`"><query xmlns="jabber:iq:version"><name>N</name><version>V</version><os>O</os></query></iq>`); err != nil {
		t.Fatal(err)
	}
	r := <-ch
	if r.err != nil {
		t.Fatalf("SoftwareVersion: %v", r.err)
	}
	want := SoftwareVersion{Name: "N", Version: "V", OS: "O"}
	if r.v != want {
		t.Fatalf("got %+v, want %+v", r.v, want)
	}

	ch2 := make(chan res, 1)
	go func() {
		v, err := c.SoftwareVersion(context.Background(), "example.net")
		ch2 <- res{v, err}
	}()
	q2 := readVersionIQ(t, d)
	if _, err := io.WriteString(peer, `<iq xmlns="jabber:client" type="result" from="example.net" id="`+q2.ID+
		`"><query xmlns="jabber:iq:version"/></iq>`); err != nil {
		t.Fatal(err)
	}
	r2 := <-ch2
	if r2.err != nil {
		t.Fatalf("SoftwareVersion (empty query): %v", r2.err)
	}
	if r2.v != (SoftwareVersion{}) {
		t.Fatalf("got %+v, want zero value", r2.v)
	}
}

func TestXEP0092_2_NoOS(t *testing.T) {
	t.Parallel()
	c, peer, d := servedClient(t, testConfig())
	type res struct {
		v   SoftwareVersion
		err error
	}
	ch := make(chan res, 1)
	go func() {
		v, err := c.SoftwareVersion(context.Background(), "example.net")
		ch <- res{v, err}
	}()
	q := readVersionIQ(t, d)
	if _, err := io.WriteString(peer, `<iq xmlns="jabber:client" type="result" from="example.net" id="`+q.ID+
		`"><query xmlns="jabber:iq:version"><name>N</name><version>V</version></query></iq>`); err != nil {
		t.Fatal(err)
	}
	r := <-ch
	if r.err != nil {
		t.Fatalf("SoftwareVersion: %v", r.err)
	}
	if r.v.OS != "" {
		t.Fatalf("OS %q, want empty", r.v.OS)
	}
	if r.v.Name != "N" || r.v.Version != "V" {
		t.Fatalf("got %+v, want name N version V", r.v)
	}
}

func TestSoftwareVersion_Errors(t *testing.T) {
	t.Parallel()
	c, err := New(testConfig())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.SoftwareVersion(context.Background(), "example.net"); !errors.Is(err, ErrNotConnected) {
		t.Fatalf("not connected: %v, want ErrNotConnected", err)
	}
	if _, err := c.SoftwareVersion(context.Background(), "xmpp:bob@example.net"); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("bad jid: %v, want ErrInvalidArgument", err)
	}

	c, peer, d := servedClient(t, testConfig())
	errc := make(chan error, 1)
	go func() {
		_, err := c.SoftwareVersion(context.Background(), "example.net")
		errc <- err
	}()
	q := readVersionIQ(t, d)
	if _, err := io.WriteString(peer, `<iq xmlns="jabber:client" type="error" from="example.net" id="`+q.ID+`">`+
		`<error type="cancel"><service-unavailable xmlns="urn:ietf:params:xml:ns:xmpp-stanzas"/></error></iq>`); err != nil {
		t.Fatal(err)
	}
	var se *StanzaError
	if err := <-errc; !errors.As(err, &se) || se.Condition != "service-unavailable" {
		t.Fatalf("error reply: %v, want *StanzaError service-unavailable", err)
	}
}
