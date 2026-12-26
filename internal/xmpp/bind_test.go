// Copyright 2016 The Mellium Contributors.
// Use of this source code is governed by the BSD 2-clause
// license that can be found in the LICENSE file.

package xmpp_test

import (
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"testing"

	"github.com/confund0/siproxygo-lib/internal/xmpp"
	"github.com/confund0/siproxygo-lib/internal/xmpp/internal/ns"
	"github.com/confund0/siproxygo-lib/internal/xmpp/internal/xmpptest"
	"github.com/confund0/siproxygo-lib/internal/xmpp/jid"
	"github.com/confund0/siproxygo-lib/internal/xmpp/stanza"
	"github.com/confund0/siproxygo-lib/internal/xmpp/stream"
)

func TestBindList(t *testing.T) {
	buf := &bytes.Buffer{}
	bind := xmpp.BindResource()
	e := xml.NewEncoder(buf)
	start := xml.StartElement{Name: xml.Name{Space: ns.Bind, Local: "bind"}}
	req, err := bind.List(context.Background(), e, start)
	if err != nil {
		t.Fatal(err)
	}
	if err = e.Flush(); err != nil {
		t.Fatal(err)
	}
	if !req {
		t.Error("Bind must always be required")
	}
	if buf.String() != `<bind xmlns="urn:ietf:params:xml:ns:xmpp-bind"></bind>` {
		t.Errorf("Got unexpected value for bind listing: `%s`", buf.String())
	}
}

func TestBindParse(t *testing.T) {
	bind := xmpp.BindResource()
	for i, test := range []struct {
		XML string
		err bool
	}{
		0: {`<bind xmlns='urn:ietf:params:xml:ns:xmpp-bind'/>`, false},
		1: {`<bind xmlns='urn:ietf:params:xml:ns:xmpp-bind'></bind>`, false},
		2: {`<bind xmlns='urn:ietf:params:xml:ns:xmpp-bind'>STUFF</bind>`, false},
		3: {`<bind xmlns='urn:ietf:params:xml:ns:xmpp-bind'><test/></bind>`, false},
		4: {`<notbind xmlns='urn:ietf:params:xml:ns:xmpp-bind'></notbind>`, true},
		5: {`<bind xmlns='notbindns'></bind>`, true},
	} {
		t.Run(fmt.Sprintf("%d", i), func(t *testing.T) {

			d := xml.NewDecoder(strings.NewReader(test.XML))
			tok, err := d.Token()
			if err != nil {

				panic(err)
			}
			start := tok.(xml.StartElement)
			req, data, err := bind.Parse(context.Background(), d, &start)
			switch {
			case test.err && err == nil:
				t.Error("Expected error from parse")
				return
			case !test.err && err != nil:
				t.Error(err)
				return
			}
			if !req {
				t.Error("Expected parsed bind feature to be required")
			}
			if data != nil {
				t.Error("Expected bind data to be nil")
			}
		})
	}
}
func bindFunc(j jid.JID, s string) (jid.JID, error) {
	if s == "" {
		s = "empty"
	}
	return j.WithResource(s)
}

var bindTestCases = [...]xmpptest.FeatureTestCase{

	0: {
		State:      xmpp.Received,
		Feature:    xmpp.BindCustom(bindFunc),
		In:         `<iq type="set" id="123" to="example.net" from="test@example.net"><bind xmlns="urn:ietf:params:xml:ns:xmpp-bind"><resource>test</resource></bind></iq>`,
		Out:        `<iq xmlns="jabber:client" type="result" to="test@example.net" from="example.net" id="123"><bind xmlns="urn:ietf:params:xml:ns:xmpp-bind"><jid>test@example.net/test</jid></bind></iq>`,
		FinalState: xmpp.Ready,
	},
	1: {
		State:      xmpp.Received,
		Feature:    xmpp.BindCustom(bindFunc),
		In:         `<iq type="set" id="1" to="example.net"><bind xmlns="urn:ietf:params:xml:ns:xmpp-bind"><resource>test</resource></bind></iq>`,
		Out:        `<iq xmlns="jabber:client" type="result" from="example.net" id="1"><bind xmlns="urn:ietf:params:xml:ns:xmpp-bind"><jid>test@example.net/test</jid></bind></iq>`,
		FinalState: xmpp.Ready,
	},
	2: {
		State:      xmpp.Received,
		Feature:    xmpp.BindCustom(bindFunc),
		In:         `<iq type="set" id="2" from="me@example.net"><bind xmlns="urn:ietf:params:xml:ns:xmpp-bind"><resource>test</resource></bind></iq>`,
		Out:        `<iq xmlns="jabber:client" type="result" to="me@example.net" id="2"><bind xmlns="urn:ietf:params:xml:ns:xmpp-bind"><jid>test@example.net/test</jid></bind></iq>`,
		FinalState: xmpp.Ready,
	},
	3: {
		State:      xmpp.Received,
		Feature:    xmpp.BindCustom(bindFunc),
		In:         `<iq type="set" id="123"><bind xmlns="urn:ietf:params:xml:ns:xmpp-bind"><resource></resource></bind></iq>`,
		Out:        `<iq xmlns="jabber:client" type="result" id="123"><bind xmlns="urn:ietf:params:xml:ns:xmpp-bind"><jid>test@example.net/empty</jid></bind></iq>`,
		FinalState: xmpp.Ready,
	},
	4: {
		State:      xmpp.Received,
		Feature:    xmpp.BindCustom(bindFunc),
		In:         `<iq type="set" id="123"><bind xmlns="urn:ietf:params:xml:ns:xmpp-bind"/></iq>`,
		Out:        `<iq xmlns="jabber:client" type="result" id="123"><bind xmlns="urn:ietf:params:xml:ns:xmpp-bind"><jid>test@example.net/empty</jid></bind></iq>`,
		FinalState: xmpp.Ready,
	},
	5: {
		State:      xmpp.Received | xmpp.S2S,
		Feature:    xmpp.BindCustom(bindFunc),
		In:         `<iq xmlns="jabber:server" type="set" id="123"><bind xmlns="urn:ietf:params:xml:ns:xmpp-bind"/></iq>`,
		Out:        `<iq xmlns="jabber:server" type="result" id="123"><bind xmlns="urn:ietf:params:xml:ns:xmpp-bind"><jid>test@example.net/empty</jid></bind></iq>`,
		FinalState: xmpp.Ready,
	},
}

func TestBind(t *testing.T) {
	xmpptest.RunFeatureTests(t, bindTestCases[:])
}

func TestRFC6120_11_7_BindWhitespace(t *testing.T) {
	for name, tc := range map[string]struct {
		prefix  string
		wantErr bool
	}{
		"whitespace": {prefix: "\n "},
		"text":       {prefix: "\n x ", wantErr: true},
	} {
		t.Run(name, func(t *testing.T) {
			ours, peer := net.Pipe()
			t.Cleanup(func() {
				ours.Close()
				peer.Close()
			})
			s := xmpptest.NewClientSession(0, jid.MustParse(`test@example.net/res`), jid.MustParse(`example.net`), ours)

			peerErr := make(chan error, 1)
			go func() {
				d := xml.NewDecoder(peer)
				for {
					tok, err := d.Token()
					if err != nil {
						peerErr <- err
						return
					}
					start, ok := tok.(xml.StartElement)
					if !ok || start.Name.Local != "iq" {
						continue
					}
					var id string
					for _, a := range start.Attr {
						if a.Name.Local == "id" {
							id = a.Value
						}
					}
					if err := d.Skip(); err != nil {
						peerErr <- err
						return
					}
					_, err = io.WriteString(peer, tc.prefix+`<iq type='result' id='`+id+`'><bind xmlns='urn:ietf:params:xml:ns:xmpp-bind'><jid>test@example.net/bound</jid></bind></iq>`)
					peerErr <- err
					return
				}
			}()

			mask, _, err := xmpp.BindResource().Negotiate(context.Background(), s, nil)
			if tc.wantErr {

				ours.Close()
				<-peerErr
				if err == nil {
					t.Fatal("want an error for text before the IQ, got nil")
				}
				return
			}
			if e := <-peerErr; e != nil {
				t.Fatalf("peer error: %v", e)
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if mask != xmpp.Ready {
				t.Errorf("wrong state: want=%v, got=%v", xmpp.Ready, mask)
			}
		})
	}
}

func TestBind_ErrorIQWithoutErrorChild(t *testing.T) {
	ours, peer := net.Pipe()
	t.Cleanup(func() {
		ours.Close()
		peer.Close()
	})
	s := xmpptest.NewClientSession(0, jid.MustParse(`test@example.net/res`), jid.MustParse(`example.net`), ours)

	peerErr := make(chan error, 1)
	go func() {
		d := xml.NewDecoder(peer)
		for {
			tok, err := d.Token()
			if err != nil {
				peerErr <- err
				return
			}
			start, ok := tok.(xml.StartElement)
			if !ok || start.Name.Local != "iq" {
				continue
			}
			var id string
			for _, a := range start.Attr {
				if a.Name.Local == "id" {
					id = a.Value
				}
			}
			if err := d.Skip(); err != nil {
				peerErr <- err
				return
			}
			_, err = io.WriteString(peer, `<iq type='error' id='`+id+`'/>`)
			peerErr <- err
			return
		}
	}()

	_, _, err := xmpp.BindResource().Negotiate(context.Background(), s, nil)
	if e := <-peerErr; e != nil {
		t.Fatalf("peer error: %v", e)
	}
	if err == nil {
		t.Fatal("want an error from bind, got nil")
	}
	var se stanza.Error
	if !errors.As(err, &se) {
		t.Fatalf("want a stanza.Error, got %T: %v", err, err)
	}
	if se.Condition != stanza.UndefinedCondition {
		t.Errorf("wrong condition: want=%v, got=%v", stanza.UndefinedCondition, se.Condition)
	}
}

func TestRFC6120_7_6_1_BoundJIDChecked(t *testing.T) {
	const origin = `test@example.net/res`
	for _, tc := range []struct {
		name, payload string
		ok            bool
	}{
		{name: "no jid", payload: ``},
		{name: "bare", payload: `<jid>test@example.net</jid>`},
		{name: "other domain", payload: `<jid>test@evil.example/r</jid>`},
		{name: "other localpart", payload: `<jid>other@example.net/x</jid>`, ok: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ours, peer := net.Pipe()
			t.Cleanup(func() {
				ours.Close()
				peer.Close()
			})
			s := xmpptest.NewClientSession(0, jid.MustParse(origin), jid.MustParse(`example.net`), ours)

			peerErr := make(chan error, 1)
			go func() {
				d := xml.NewDecoder(peer)
				for {
					tok, err := d.Token()
					if err != nil {
						peerErr <- err
						return
					}
					start, ok := tok.(xml.StartElement)
					if !ok || start.Name.Local != "iq" {
						continue
					}
					var id string
					for _, a := range start.Attr {
						if a.Name.Local == "id" {
							id = a.Value
						}
					}
					if err := d.Skip(); err != nil {
						peerErr <- err
						return
					}
					_, err = io.WriteString(peer, `<iq type='result' id='`+id+`'><bind xmlns='`+ns.Bind+`'>`+tc.payload+`</bind></iq>`)
					peerErr <- err
					return
				}
			}()

			_, _, err := xmpp.BindResource().Negotiate(context.Background(), s, nil)
			if e := <-peerErr; e != nil {
				t.Fatalf("peer error: %v", e)
			}
			if !tc.ok {
				if !errors.Is(err, stream.UndefinedCondition) {
					t.Fatalf("want undefined-condition, got %v", err)
				}
				if got := s.LocalAddr().String(); got != origin {
					t.Errorf("LocalAddr changed on error: want=%s, got=%s", origin, got)
				}
				return
			}

			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
		})
	}
}
