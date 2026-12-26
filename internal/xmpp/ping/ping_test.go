// Copyright 2019 The Mellium Contributors.
// Use of this source code is governed by the BSD 2-clause
// license that can be found in the LICENSE file.

package ping_test

import (
	"context"
	"encoding/xml"
	"errors"
	"strings"
	"testing"

	"github.com/confund0/siproxygo-lib/internal/xmpp/disco/info"
	"github.com/confund0/siproxygo-lib/internal/xmpp/internal/xmpptest"
	"github.com/confund0/siproxygo-lib/internal/xmpp/jid"
	"github.com/confund0/siproxygo-lib/internal/xmpp/mux"
	"github.com/confund0/siproxygo-lib/internal/xmpp/ping"
	"github.com/confund0/siproxygo-lib/internal/xmpp/stanza"
	"mellium.im/xmlstream"
)

var (
	_ xml.Marshaler       = ping.IQ{}
	_ xmlstream.WriterTo  = ping.IQ{}
	_ xmlstream.Marshaler = ping.IQ{}
	_ mux.IQHandler       = ping.Handler{}
	_ info.FeatureIter    = ping.Handler{}
)

var marshalTestCases = []xmpptest.EncodingTestCase{
	0: {
		NoUnmarshal: true,
		Value: &ping.IQ{
			IQ: stanza.IQ{To: jid.MustParse("feste@example.net")},
		},
		XML: `<iq type="" to="feste@example.net"><ping xmlns="urn:xmpp:ping"></ping></iq>`,
	},
	1: {
		Value: &ping.IQ{
			IQ: stanza.IQ{
				Type: stanza.GetIQ,
				To:   jid.MustParse("feste@example.net"),
			},
		},
		XML: `<iq type="get" to="feste@example.net"><ping xmlns="urn:xmpp:ping"></ping></iq>`,
	},
}

func TestEncode(t *testing.T) {
	xmpptest.RunEncodingTests(t, marshalTestCases)
}

type tokenReadEncoder struct {
	xml.TokenReader
	xmlstream.Encoder
}

func TestRoundTrip(t *testing.T) {
	m := mux.New(stanza.NSClient, ping.Handle())
	cs := xmpptest.NewClientServer(
		xmpptest.ServerHandler(m),
	)
	defer cs.Close()

	err := ping.Send(context.Background(), cs.Client, cs.Server.LocalAddr())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
}

func errorServer(cond stanza.Condition) *xmpptest.ClientServer {
	return xmpptest.NewClientServer(xmpptest.ServerHandlerFunc(func(t xmlstream.TokenReadEncoder, start *xml.StartElement) error {
		iq, err := stanza.NewIQ(*start)
		if err != nil {
			return err
		}
		_, err = xmlstream.Copy(t, iq.Error(stanza.Error{Type: stanza.Cancel, Condition: cond}))
		return err
	}))
}

func TestXEP0199_4_4_ServiceUnavailableIsError(t *testing.T) {
	cs := errorServer(stanza.ServiceUnavailable)
	defer cs.Close()
	err := ping.Send(context.Background(), cs.Client, cs.Server.LocalAddr())
	var se stanza.Error
	if !errors.As(err, &se) || se.Condition != stanza.ServiceUnavailable {
		t.Fatalf("got %v, want stanza.Error service-unavailable", err)
	}
}

func TestSend_OtherErrorReturned(t *testing.T) {
	cs := errorServer(stanza.FeatureNotImplemented)
	defer cs.Close()
	err := ping.Send(context.Background(), cs.Client, cs.Server.LocalAddr())
	var se stanza.Error
	if !errors.As(err, &se) || se.Condition != stanza.FeatureNotImplemented {
		t.Fatalf("got %v, want stanza.Error feature-not-implemented", err)
	}
}

func TestXEP0199_4_2_SendNoTo(t *testing.T) {
	got := make(chan xml.StartElement, 1)
	cs := xmpptest.NewClientServer(xmpptest.ServerHandlerFunc(func(t xmlstream.TokenReadEncoder, start *xml.StartElement) error {
		got <- start.Copy()
		iq, err := stanza.NewIQ(*start)
		if err != nil {
			return err
		}
		_, err = xmlstream.Copy(t, iq.Result(nil))
		return err
	}))
	defer cs.Close()
	if err := ping.Send(context.Background(), cs.Client, jid.JID{}); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	start := <-got
	for _, a := range start.Attr {
		if a.Name.Local == "to" {
			t.Fatalf("ping has to=%q, want no to attribute", a.Value)
		}
	}
}

func TestWrongIQType(t *testing.T) {
	var b strings.Builder
	e := xml.NewEncoder(&b)
	d := xml.NewDecoder(strings.NewReader(`<iq type="set"><ping xmlns="urn:xmpp:ping"/></iq>`))
	tok, _ := d.Token()
	start := tok.(xml.StartElement)

	m := mux.New(stanza.NSClient, mux.IQ(stanza.SetIQ, xml.Name{Local: "ping", Space: ping.NS}, ping.Handler{}))
	err := m.HandleXMPP(tokenReadEncoder{
		TokenReader: d,
		Encoder:     e,
	}, &start)
	if err != nil {
		t.Errorf("unexpected error handling ping: %v", err)
	}
	err = e.Flush()
	if err != nil {
		t.Errorf("unexpected error flushing encoder: %v", err)
	}

	out := b.String()
	if out != "" {
		t.Errorf("unexpected output: %s", out)
	}
}

func TestBadPayloadLocalname(t *testing.T) {
	var b strings.Builder
	e := xml.NewEncoder(&b)
	d := xml.NewDecoder(strings.NewReader(`<iq type="get"><badlocal xmlns="urn:xmpp:ping"/></iq>`))
	tok, _ := d.Token()
	start := tok.(xml.StartElement)

	m := mux.New(stanza.NSClient, mux.IQ(stanza.GetIQ, xml.Name{Local: "badlocal", Space: ping.NS}, ping.Handler{}))
	err := m.HandleXMPP(tokenReadEncoder{
		TokenReader: d,
		Encoder:     e,
	}, &start)
	if err != nil {
		t.Errorf("unexpected error handling ping: %v", err)
	}
	err = e.Flush()
	if err != nil {
		t.Errorf("unexpected error flushing encoder: %v", err)
	}

	out := b.String()
	if out != "" {
		t.Errorf("unexpected output: %s", out)
	}
}

func TestBadPayloadNamespace(t *testing.T) {
	var b strings.Builder
	e := xml.NewEncoder(&b)
	d := xml.NewDecoder(strings.NewReader(`<iq type="get"><ping xmlns="badnamespace"/></iq>`))
	tok, _ := d.Token()
	start := tok.(xml.StartElement)

	m := mux.New(stanza.NSClient, mux.IQ(stanza.GetIQ, xml.Name{Local: "ping", Space: "badnamespace"}, ping.Handler{}))
	err := m.HandleXMPP(tokenReadEncoder{
		TokenReader: d,
		Encoder:     e,
	}, &start)
	if err != nil {
		t.Errorf("unexpected error handling ping: %v", err)
	}
	err = e.Flush()
	if err != nil {
		t.Errorf("unexpected error flushing encoder: %v", err)
	}

	out := b.String()
	if out != "" {
		t.Errorf("unexpected output: %s", out)
	}
}
