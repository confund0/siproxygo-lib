// Copyright 2019 The Mellium Contributors.
// Use of this source code is governed by the BSD 2-clause
// license that can be found in the LICENSE file.

package roster_test

import (
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"io"
	"log/slog"
	"net"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"github.com/confund0/siproxygo-lib/internal/xmpp"
	"github.com/confund0/siproxygo-lib/internal/xmpp/internal/xmpptest"
	"github.com/confund0/siproxygo-lib/internal/xmpp/jid"
	"github.com/confund0/siproxygo-lib/internal/xmpp/mux"
	"github.com/confund0/siproxygo-lib/internal/xmpp/roster"
	"github.com/confund0/siproxygo-lib/internal/xmpp/stanza"
	"mellium.im/xmlstream"
)

var (
	_ xml.Marshaler       = (*roster.Item)(nil)
	_ xmlstream.Marshaler = (*roster.Item)(nil)
	_ xmlstream.WriterTo  = (*roster.Item)(nil)
)

var testCases = [...]struct {
	items []roster.Item
	err   error
}{
	0: {},
	1: {
		items: []roster.Item{{
			JID:          jid.MustParse("juliet@example.com"),
			Name:         "Juliet",
			Subscription: "both",
			Group:        []string{"Friends", "Other"},
		}, {
			JID:          jid.MustParse("benvolio@example.org"),
			Name:         "Benvolio",
			Subscription: "to",
		}},
	},
}

func TestFetch(t *testing.T) {
	var IQ = stanza.IQ{ID: "123", Type: stanza.ResultIQ}
	for i, tc := range testCases {
		t.Run(strconv.Itoa(i), func(t *testing.T) {
			cs := xmpptest.NewClientServer(
				xmpptest.ServerHandlerFunc(func(e xmlstream.TokenReadEncoder, start *xml.StartElement) error {
					sendIQ := roster.IQ{
						IQ: IQ,
					}
					sendIQ.Query.Item = tc.items
					return e.Encode(sendIQ)
				}),
			)
			iter := roster.FetchIQ(context.Background(), roster.IQ{IQ: IQ}, cs.Client)
			items := make([]roster.Item, 0, len(tc.items))
			for iter.Next() {
				items = append(items, iter.Item())
			}
			if err := iter.Err(); err != tc.err {
				t.Errorf("wrong error after iter: want=%q, got=%q", tc.err, err)
			}
			iter.Close()

			if len(items) == 0 && len(tc.items) == 0 {
				return
			}

			if !reflect.DeepEqual(items, tc.items) {
				t.Errorf("wrong items:\nwant=\n%+v,\ngot=\n%+v", tc.items, items)
			}
		})
	}
}

func TestFetchNoStart(t *testing.T) {
	cs := xmpptest.NewClientServer(
		xmpptest.ServerHandlerFunc(func(e xmlstream.TokenReadEncoder, start *xml.StartElement) error {
			const resp = `<iq id="123" type="result"><query xmlns='jabber:iq:roster'></query></iq>`
			_, err := xmlstream.Copy(e, xml.NewDecoder(strings.NewReader(resp)))
			return err
		}),
	)
	iter := roster.FetchIQ(context.Background(), roster.IQ{IQ: stanza.IQ{ID: "123"}}, cs.Client)
	for iter.Next() {
		t.Fatalf("iterator should never have any items!")
	}
	if err := iter.Err(); err != nil {
		t.Errorf("Wrong error after iter: want=nil, got=%q", err)
	}
	iter.Close()
}

func TestEmptyIQ(t *testing.T) {
	cs := xmpptest.NewClientServer(
		xmpptest.ServerHandlerFunc(func(e xmlstream.TokenReadEncoder, start *xml.StartElement) error {
			const resp = `<iq id="123" type="result"></iq>`
			_, err := xmlstream.Copy(e, xml.NewDecoder(strings.NewReader(resp)))
			return err
		}),
	)
	iter := roster.FetchIQ(context.Background(), roster.IQ{IQ: stanza.IQ{ID: "123"}}, cs.Client)
	for iter.Next() {
		t.Fatalf("iterator should never have any items!")
	}
	if err := iter.Err(); err != nil {
		t.Errorf("Wrong error after iter: want=nil, got=%q", err)
	}
	iter.Close()
}

func TestReceivePush(t *testing.T) {
	const itemJID = "nurse@example.com"
	const x = `<iq xmlns='jabber:client' id='a78b4q6ha463' to='juliet@example.com/chamber' type='set'><query xmlns='jabber:iq:roster' ver='testver'><item jid='` + itemJID + `'/></query></iq>`

	d := xml.NewDecoder(strings.NewReader(x))
	var b strings.Builder
	e := xml.NewEncoder(&b)

	called := false
	h := roster.Handler{
		Push: func(ver string, item roster.Item) error {
			if ver != "testver" {
				t.Errorf("wrong version: want=%q, got=%q", "testver", ver)
			}
			if item.JID.String() != itemJID {
				t.Errorf("unexpected JID: want=%q, got=%q", itemJID, item.JID.String())
			}
			called = true
			return nil
		},
	}

	tok, err := d.Token()
	if err != nil {
		t.Errorf("unexpected error popping start token: %v", err)
	}
	start := tok.(xml.StartElement)
	m := mux.New(stanza.NSClient, roster.Handle(h))
	err = m.HandleXMPP(struct {
		xml.TokenReader
		xmlstream.Encoder
	}{
		TokenReader: d,
		Encoder:     e,
	}, &start)
	if err != nil {
		t.Errorf("unexpected error in handler: %v", err)
	}
	err = e.Flush()
	if err != nil {
		t.Errorf("unexpected error flushing encoder: %v", err)
	}

	if !called {
		t.Errorf("expected push handler to be called")
	}

	out := b.String()
	const expected = `<iq xmlns="jabber:client" type="result" from="juliet@example.com/chamber" id="a78b4q6ha463"></iq>`
	if out != expected {
		t.Errorf("wrong response: want=%q, got=%q", expected, out)
	}
}

func TestReceivePushError(t *testing.T) {
	const itemJID = "nurse@example.com"
	const x = `<iq xmlns='jabber:client' id='a78b4q6ha463' to='juliet@example.com/chamber' type='set'><query xmlns='jabber:iq:roster' ver='testver'><item jid='` + itemJID + `'/></query></iq>`

	d := xml.NewDecoder(strings.NewReader(x))
	var b strings.Builder
	e := xml.NewEncoder(&b)

	h := roster.Handler{
		Push: func(ver string, item roster.Item) error {
			return stanza.Error{Condition: stanza.Forbidden}
		},
	}

	tok, err := d.Token()
	if err != nil {
		t.Errorf("unexpected error popping start token: %v", err)
	}
	start := tok.(xml.StartElement)
	m := mux.New(stanza.NSClient, roster.Handle(h))
	err = m.HandleXMPP(struct {
		xml.TokenReader
		xmlstream.Encoder
	}{
		TokenReader: d,
		Encoder:     e,
	}, &start)
	if err != nil {
		t.Errorf("unexpected error in handler: %v", err)
	}
	err = e.Flush()
	if err != nil {
		t.Errorf("unexpected error flushing encoder: %v", err)
	}

	out := b.String()

	const expected = `<iq xmlns="jabber:client" type="error" from="juliet@example.com/chamber" id="a78b4q6ha463"><error><forbidden xmlns="urn:ietf:params:xml:ns:xmpp-stanzas"></forbidden></error></iq>`
	if out != expected {
		t.Errorf("wrong response: want=%q, got=%q", expected, out)
	}
}

func TestRFC6121_2_1_6_PushFromOtherIgnored(t *testing.T) {
	var called bool
	h := roster.Handler{
		Push: func(ver string, item roster.Item) error {
			called = true
			return nil
		},
	}

	m := mux.New(stanza.NSClient, roster.Handle(h))
	wait := make(chan struct{})
	s := xmpptest.NewClientServer(
		xmpptest.ClientHandler(xmpptest.NotifyingHandler{
			C:     wait,
			Inner: m,
		}),
		xmpptest.ClientJID(jid.MustParse(`romeo@montague.example`)),
	)
	defer s.Close()
	const msg = `<iq xmlns='jabber:client' id='a78b4q6ha463' from='tybalt@capulet.example/home' to='romeo@montague.example/garden' type='set'><query xmlns='jabber:iq:roster'><item jid='juliet@capulet.example' subscription='remove'/></query></iq>`
	d := xml.NewDecoder(strings.NewReader(msg))
	if err := s.Server.Send(context.Background(), d); err != nil {
		t.Fatalf("failed to send roster push: %v", err)
	}

	<-wait
	if called {
		t.Error("roster push handler invoked for a spoofed message")
	}
}

type errReadWriter struct{}

func (errReadWriter) Write([]byte) (int, error) {
	return 0, errors.New("called Write on errReadWriter")
}

func (errReadWriter) Read([]byte) (int, error) {
	return 0, errors.New("called Read on errReadWriter")
}

func TestErroredDoesNotPanic(t *testing.T) {
	s := xmpptest.NewClientSession(0, jid.MustParse(`test@example.net`), jid.MustParse(`example.net`), errReadWriter{})
	iter := roster.Fetch(context.Background(), s)
	if iter.Next() {
		t.Errorf("expected false from call to next")
	}
	if err := iter.Close(); err != nil {
		t.Errorf("got unexpected error closing iter: %v", err)
	}
}

var marshalTests = [...]struct {
	in  interface{}
	out string
}{
	0: {
		in:  roster.IQ{},
		out: `<iq type=""><query xmlns="jabber:iq:roster" ver=""></query></iq>`,
	},
	1: {
		in: roster.IQ{
			Query: struct {
				Ver  string        `xml:"ver,attr"`
				Item []roster.Item `xml:"item"`
			}{
				Ver: "123",
				Item: []roster.Item{
					{},
					{Name: "foo"},
				},
			},
		},
		out: `<iq type=""><query xmlns="jabber:iq:roster" ver="123"><item></item><item name="foo"></item></query></iq>`,
	},
	2: {
		in:  roster.Item{},
		out: `<item></item>`,
	},
	3: {
		in: roster.Item{
			JID:          jid.MustParse("example.net"),
			Name:         "foo",
			Subscription: "sub",
			Group:        []string{"one", "two"},
		},
		out: `<item jid="example.net" name="foo" subscription="sub"><group>one</group><group>two</group></item>`,
	},
}

func TestMarshal(t *testing.T) {
	for i, tc := range marshalTests {
		t.Run(strconv.Itoa(i), func(t *testing.T) {
			b, err := xml.Marshal(tc.in)
			if err != nil {
				t.Fatalf("error marshaling IQ: %v", err)
			}
			if string(b) != tc.out {
				t.Errorf("wrong output:\nwant=%s,\n got=%s", tc.out, b)
			}
		})
	}
}

func TestUnmarshalItem(t *testing.T) {
	const itemXML = `<item jid="example.net" name="foo" subscription="sub"><group>one</group><group>two</group></item>`
	item := roster.Item{}
	err := xml.Unmarshal([]byte(itemXML), &item)
	if err != nil {
		t.Fatalf("unexpected error unmarshaling: %v", err)
	}
	want := roster.Item{
		JID:          jid.MustParse("example.net"),
		Name:         "foo",
		Subscription: "sub",
		Group:        []string{"one", "two"},
	}
	if !reflect.DeepEqual(want, item) {
		t.Errorf("wrong output: want=%+v, got=%+v", want, item)
	}
}

func replyServer(resp string) (*xmpptest.ClientServer, <-chan string) {
	req := make(chan string, 4)
	cs := xmpptest.NewClientServer(
		xmpptest.ServerHandlerFunc(func(e xmlstream.TokenReadEncoder, start *xml.StartElement) error {
			var b strings.Builder
			enc := xml.NewEncoder(&b)
			if _, err := xmlstream.Copy(enc, xmlstream.Wrap(xmlstream.Inner(e), *start)); err != nil {
				return err
			}
			if err := enc.Flush(); err != nil {
				return err
			}
			req <- b.String()
			_, err := xmlstream.Copy(e, xml.NewDecoder(strings.NewReader(resp)))
			return err
		}),
	)
	return cs, req
}

func TestRFC6121_2_3_3_SetErrorReturned(t *testing.T) {
	cs, _ := replyServer(`<iq id="123" type="error"><error type="auth"><forbidden xmlns="urn:ietf:params:xml:ns:xmpp-stanzas"/></error></iq>`)
	defer cs.Close()
	iq := roster.IQ{IQ: stanza.IQ{ID: "123"}}
	iq.Query.Item = []roster.Item{{JID: jid.MustParse("nurse@example.com")}}
	err := roster.SetIQ(context.Background(), iq, cs.Client)
	var stanzaErr stanza.Error
	if !errors.As(err, &stanzaErr) || stanzaErr.Condition != stanza.Forbidden {
		t.Errorf("wrong error: want=forbidden, got=%v", err)
	}
}

func TestRFC6121_2_5_3_DeleteNotFound(t *testing.T) {
	cs, req := replyServer(`<iq id="123" type="error"><error type="cancel"><item-not-found xmlns="urn:ietf:params:xml:ns:xmpp-stanzas"/></error></iq>`)
	defer cs.Close()
	iq := roster.IQ{IQ: stanza.IQ{ID: "123"}}
	iq.Query.Item = []roster.Item{{JID: jid.MustParse("nurse@example.com")}}
	err := roster.DeleteIQ(context.Background(), iq, cs.Client)
	var stanzaErr stanza.Error
	if !errors.As(err, &stanzaErr) || stanzaErr.Condition != stanza.ItemNotFound {
		t.Errorf("wrong error: want=item-not-found, got=%v", err)
	}
	if r := <-req; !strings.Contains(r, `subscription="remove"`) {
		t.Errorf("delete without subscription remove: %s", r)
	}
}

func TestRFC6121_2_1_2_6_EmptyGroupSkipped(t *testing.T) {
	const itemXML = `<item jid="example.net"><group/><group></group><group>one</group></item>`
	item := roster.Item{}
	if err := xml.Unmarshal([]byte(itemXML), &item); err != nil {
		t.Fatalf("unexpected error unmarshaling: %v", err)
	}
	if want := []string{"one"}; !reflect.DeepEqual(item.Group, want) {
		t.Errorf("wrong groups: want=%q, got=%q", want, item.Group)
	}
}

func TestRFC6121_2_1_2_6_ManyGroups(t *testing.T) {
	const itemXML = `<item jid="example.net"><group>Friends</group><group>Fam<!-- split -->ily</group><group>Work</group></item>`
	item := roster.Item{}
	if err := xml.Unmarshal([]byte(itemXML), &item); err != nil {
		t.Fatalf("unexpected error unmarshaling: %v", err)
	}
	if want := []string{"Friends", "Family", "Work"}; !reflect.DeepEqual(item.Group, want) {
		t.Errorf("wrong groups: want=%q, got=%q", want, item.Group)
	}
}

var readyFeature = xmpp.StreamFeature{
	Name: xml.Name{Space: "urn:example", Local: "ready"},
	Parse: func(ctx context.Context, d *xml.Decoder, start *xml.StartElement) (bool, interface{}, error) {
		_, err := d.Token()
		return false, nil, err
	},
	Negotiate: func(ctx context.Context, session *xmpp.Session, data interface{}) (xmpp.SessionState, io.ReadWriter, error) {
		return xmpp.Ready, nil, nil
	},
}

func featureSession(t *testing.T, features string) (*xmpp.Session, <-chan string) {
	t.Helper()
	clientConn, serverConn := net.Pipe()
	req := make(chan string, 4)
	serverDone := make(chan struct{})
	go func() {
		defer close(serverDone)
		defer serverConn.Close()
		d := xml.NewDecoder(serverConn)
		for {
			tok, err := d.Token()
			if err != nil {
				return
			}
			start, ok := tok.(xml.StartElement)
			if !ok {
				continue
			}
			switch start.Name.Local {
			case "stream":
				_, err = io.WriteString(serverConn, `<stream:stream id='1' version='1.0' xml:lang='en' from='example.net' xmlns:stream='http://etherx.jabber.org/streams' xmlns='jabber:client'><stream:features>`+features+`<ready xmlns='urn:example'/></stream:features>`)
			case "iq":
				var b strings.Builder
				enc := xml.NewEncoder(&b)
				if _, err = xmlstream.Copy(enc, xmlstream.Wrap(xmlstream.Inner(d), start)); err != nil {
					return
				}
				if err = enc.Flush(); err != nil {
					return
				}
				req <- b.String()
				iq, _ := stanza.NewIQ(start)
				_, err = io.WriteString(serverConn, `<iq type='result' id='`+iq.ID+`'/>`)
			}
			if err != nil {
				return
			}
		}
	}()

	s, err := xmpp.NewSession(context.Background(), jid.MustParse("example.net"), jid.MustParse("juliet@example.net"), clientConn, 0, xmpp.NewNegotiator(func(*xmpp.Session, *xmpp.StreamConfig) xmpp.StreamConfig {
		return xmpp.StreamConfig{Features: []xmpp.StreamFeature{readyFeature}}
	}))
	if err != nil {
		clientConn.Close()
		<-serverDone
		t.Fatalf("error negotiating session: %v", err)
	}
	serveDone := make(chan struct{})
	go func() {
		defer close(serveDone)
		s.Serve(nil)
	}()
	t.Cleanup(func() {
		s.Close()
		clientConn.Close()
		<-serveDone
		<-serverDone
	})
	return s, req
}

func TestRFC6121_2_6_2_NoVerWithoutFeature(t *testing.T) {
	s, req := featureSession(t, "")
	iq := roster.IQ{}
	iq.Query.Ver = "v1"
	iter := roster.FetchIQ(context.Background(), iq, s)
	if err := iter.Close(); err != nil {
		t.Fatalf("error closing iter: %v", err)
	}
	if r := <-req; strings.Contains(r, "ver=") {
		t.Errorf("ver sent without the rosterver feature: %s", r)
	}
}

func TestRFC6121_2_6_2_BootstrapEmptyVer(t *testing.T) {
	s, req := featureSession(t, `<ver xmlns='urn:xmpp:features:rosterver'/>`)
	for _, ver := range []string{"", "v1"} {
		iq := roster.IQ{}
		iq.Query.Ver = ver
		iter := roster.FetchIQ(context.Background(), iq, s)
		if err := iter.Close(); err != nil {
			t.Fatalf("error closing iter: %v", err)
		}
		if r, want := <-req, `ver="`+ver+`"`; !strings.Contains(r, want) {
			t.Errorf("want %s in request: %s", want, r)
		}
	}
}

func TestRFC6121_2_6_3_EmptyResultNotModified(t *testing.T) {
	for i, tc := range []struct {
		resp        string
		notModified bool
		ver         string
	}{
		0: {resp: `<iq id="123" type="result"></iq>`, notModified: true, ver: "v1"},
		1: {resp: `<iq id="123" type="result"><query xmlns="jabber:iq:roster"/></iq>`},
		2: {resp: `<iq id="123" type="result"><query xmlns="jabber:iq:roster" ver="v2"/></iq>`, ver: "v2"},
	} {
		t.Run(strconv.Itoa(i), func(t *testing.T) {
			cs, _ := replyServer(tc.resp)
			defer cs.Close()
			iq := roster.IQ{IQ: stanza.IQ{ID: "123"}}
			iq.Query.Ver = "v1"
			iter := roster.FetchIQ(context.Background(), iq, cs.Client)
			defer iter.Close()
			for iter.Next() {
				t.Errorf("unexpected item %v", iter.Item())
			}
			if err := iter.Err(); err != nil {
				t.Errorf("unexpected error: %v", err)
			}
			if got := iter.NotModified(); got != tc.notModified {
				t.Errorf("wrong NotModified: want=%t, got=%t", tc.notModified, got)
			}
			if got := iter.Version(); got != tc.ver {
				t.Errorf("wrong version: want=%q, got=%q", tc.ver, got)
			}
		})
	}
}

func handlePush(t *testing.T, h roster.Handler, push string) string {
	t.Helper()
	d := xml.NewDecoder(strings.NewReader(push))
	var b strings.Builder
	e := xml.NewEncoder(&b)
	tok, err := d.Token()
	if err != nil {
		t.Fatalf("unexpected error popping start token: %v", err)
	}
	start := tok.(xml.StartElement)
	m := mux.New(stanza.NSClient, roster.Handle(h))
	err = m.HandleXMPP(struct {
		xml.TokenReader
		xmlstream.Encoder
	}{
		TokenReader: d,
		Encoder:     e,
	}, &start)
	if err != nil {
		t.Errorf("unexpected error in handler: %v", err)
	}
	if err = e.Flush(); err != nil {
		t.Errorf("unexpected error flushing encoder: %v", err)
	}
	return b.String()
}

const pushResult = `<iq xmlns="jabber:client" type="result" from="juliet@example.com/chamber" id="a78b4q6ha463"></iq>`

func pushIQ(items string) string {
	return `<iq xmlns='jabber:client' id='a78b4q6ha463' to='juliet@example.com/chamber' type='set'><query xmlns='jabber:iq:roster' ver='testver'>` + items + `</query></iq>`
}

func TestRFC6121_2_1_6_PushManyItems(t *testing.T) {
	var got []string
	h := roster.Handler{
		Push: func(ver string, item roster.Item) error {
			got = append(got, item.JID.String())
			return nil
		},
	}
	out := handlePush(t, h, pushIQ(`<item jid='nurse@example.com'/><item jid='romeo@example.net'/>`))
	if want := []string{"nurse@example.com", "romeo@example.net"}; !reflect.DeepEqual(got, want) {
		t.Errorf("wrong pushed items: want=%q, got=%q", want, got)
	}
	if out != pushResult {
		t.Errorf("wrong response: want=%q, got=%q", pushResult, out)
	}
}

func TestRFC6121_2_1_6_PushNoItem(t *testing.T) {
	h := roster.Handler{
		Push: func(ver string, item roster.Item) error {
			t.Errorf("unexpected push of %v", item)
			return nil
		},
	}
	if out := handlePush(t, h, pushIQ("")); out != pushResult {
		t.Errorf("wrong response: want=%q, got=%q", pushResult, out)
	}
}

func TestRFC6121_2_1_6_NilPush(t *testing.T) {
	if out := handlePush(t, roster.Handler{}, pushIQ(`<item jid='nurse@example.com'/>`)); out != pushResult {
		t.Errorf("wrong response: want=%q, got=%q", pushResult, out)
	}
}

const badItems = `<item name='nojid'/><item jid='@bad'/><item jid='nurse@example.com'/><item jid='romeo@example.net' approved='maybe'/>`

func TestRFC6121_2_1_2_3_BadItemSkipped(t *testing.T) {
	want := []string{"nurse@example.com"}

	var pushed []string
	h := roster.Handler{
		Push: func(ver string, item roster.Item) error {
			pushed = append(pushed, item.JID.String())
			return nil
		},
	}
	if out := handlePush(t, h, pushIQ(badItems)); out != pushResult {
		t.Errorf("wrong response: want=%q, got=%q", pushResult, out)
	}
	if !reflect.DeepEqual(pushed, want) {
		t.Errorf("wrong pushed items: want=%q, got=%q", want, pushed)
	}

	cs, _ := replyServer(`<iq id="123" type="result"><query xmlns="jabber:iq:roster">` + badItems + `</query></iq>`)
	defer cs.Close()
	iter := roster.FetchIQ(context.Background(), roster.IQ{IQ: stanza.IQ{ID: "123"}}, cs.Client)
	defer iter.Close()
	var fetched []string
	for iter.Next() {
		fetched = append(fetched, iter.Item().JID.String())
	}
	if err := iter.Err(); err != nil {
		t.Errorf("unexpected error: %v", err)
	}
	if !reflect.DeepEqual(fetched, want) {
		t.Errorf("wrong fetched items: want=%q, got=%q", want, fetched)
	}
}

func setRequest(t *testing.T, item roster.Item) string {
	t.Helper()
	cs, req := replyServer(`<iq id="123" type="result"/>`)
	defer cs.Close()
	iq := roster.IQ{IQ: stanza.IQ{ID: "123"}}
	iq.Query.Item = []roster.Item{item}
	if err := roster.SetIQ(context.Background(), iq, cs.Client); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	return <-req
}

func TestRFC6121_2_1_2_1_SetDropsApproved(t *testing.T) {
	r := setRequest(t, roster.Item{JID: jid.MustParse("nurse@example.com"), Approved: true, Subscription: "both"})
	if strings.Contains(r, "approved=") || strings.Contains(r, "subscription=") {
		t.Errorf("roster set with approved or subscription: %s", r)
	}
}

func TestRFC6121_2_1_2_2_SetDropsAsk(t *testing.T) {
	r := setRequest(t, roster.Item{JID: jid.MustParse("nurse@example.com"), Ask: true})
	if strings.Contains(r, "ask=") {
		t.Errorf("roster set with ask: %s", r)
	}
}

func TestRFC6121_2_1_3_GetHasNoItems(t *testing.T) {
	cs, req := replyServer(`<iq id="123" type="result"><query xmlns="jabber:iq:roster"/></iq>`)
	defer cs.Close()
	iq := roster.IQ{IQ: stanza.IQ{ID: "123"}}
	iq.Query.Item = []roster.Item{{JID: jid.MustParse("nurse@example.com")}}
	iter := roster.FetchIQ(context.Background(), iq, cs.Client)
	if err := iter.Close(); err != nil {
		t.Fatalf("error closing iter: %v", err)
	}
	r := <-req
	if !strings.Contains(r, `type="get"`) || strings.Contains(r, "<item") {
		t.Errorf("roster get with items or wrong type: %s", r)
	}
}

func TestRFC6121_2_1_5_SetOneItem(t *testing.T) {
	r := setRequest(t, roster.Item{JID: jid.MustParse("nurse@example.com")})
	if n := strings.Count(r, "<item"); n != 1 {
		t.Errorf("want one item in roster set, got %d: %s", n, r)
	}
}

func debugLog(buf *bytes.Buffer) *slog.Logger {
	return slog.New(slog.NewTextHandler(buf, &slog.HandlerOptions{Level: slog.LevelDebug}))
}

func fetchLog(t *testing.T, resp string) string {
	t.Helper()
	near, far := net.Pipe()
	defer far.Close()
	var buf bytes.Buffer
	s := xmpptest.NewClientSession(0, jid.MustParse("romeo@example.net"), jid.MustParse("example.net"), near)
	defer s.Close()
	s.SetLogger(debugLog(&buf))
	served := make(chan error, 1)
	go func() { served <- s.Serve(nil) }()
	go func() {

		if _, err := far.Read(make([]byte, 4096)); err != nil {
			return
		}
		_, _ = io.WriteString(far, resp)
		_, _ = io.Copy(io.Discard, far)
	}()
	iter := roster.FetchIQ(context.Background(), roster.IQ{IQ: stanza.IQ{ID: "123"}}, s)
	for iter.Next() {
	}
	if err := iter.Close(); err != nil {
		t.Errorf("error closing iter: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Errorf("error closing session: %v", err)
	}
	far.Close()
	<-served
	return buf.String()
}

func TestRosterLog_PushIgnored(t *testing.T) {
	var buf bytes.Buffer
	h := roster.Handler{
		Push:   func(string, roster.Item) error { return nil },
		Logger: debugLog(&buf),
	}
	m := mux.New(stanza.NSClient, roster.Handle(h))
	wait := make(chan struct{})
	s := xmpptest.NewClientServer(
		xmpptest.ClientHandler(xmpptest.NotifyingHandler{
			C:     wait,
			Inner: m,
		}),
		xmpptest.ClientJID(jid.MustParse(`romeo@montague.example`)),
	)
	defer s.Close()
	const msg = `<iq xmlns='jabber:client' id='a78b4q6ha463' from='tybalt@capulet.example/home' to='romeo@montague.example/garden' type='set'><query xmlns='jabber:iq:roster'><item jid='juliet@capulet.example' subscription='remove'/></query></iq>`
	if err := s.Server.Send(context.Background(), xml.NewDecoder(strings.NewReader(msg))); err != nil {
		t.Fatalf("failed to send roster push: %v", err)
	}
	<-wait
	if want := "event=roster_push_ignored from=tybalt@capulet.example/home"; !strings.Contains(buf.String(), want) {
		t.Errorf("want %q in log: %s", want, buf.String())
	}
}

func TestRosterLog_ItemSkipped(t *testing.T) {
	var buf bytes.Buffer
	handlePush(t, roster.Handler{Push: func(string, roster.Item) error { return nil }, Logger: debugLog(&buf)}, pushIQ(badItems))
	if n := strings.Count(buf.String(), "event=roster_item_skipped where=push"); n != 3 {
		t.Errorf("want 3 skipped push items, got %d: %s", n, buf.String())
	}

	log := fetchLog(t, `<iq id="123" type="result"><query xmlns="jabber:iq:roster">`+badItems+`</query></iq>`)
	if n := strings.Count(log, "event=roster_item_skipped where=result"); n != 3 {
		t.Errorf("want 3 skipped result items, got %d: %s", n, log)
	}
}

func TestRosterLog_PushError(t *testing.T) {
	var buf bytes.Buffer
	h := roster.Handler{
		Push:   func(string, roster.Item) error { return stanza.Error{Condition: stanza.Forbidden} },
		Logger: debugLog(&buf),
	}
	handlePush(t, h, pushIQ(`<item jid='nurse@example.com'/>`))
	if want := "event=roster_push_error condition=forbidden"; !strings.Contains(buf.String(), want) {
		t.Errorf("want %q in log: %s", want, buf.String())
	}
}

func TestRosterLog_SetFieldDropped(t *testing.T) {
	near, far := net.Pipe()
	defer far.Close()
	go func() { _, _ = io.Copy(io.Discard, far) }()
	var buf bytes.Buffer
	s := xmpptest.NewClientSession(0, jid.MustParse("romeo@example.net"), jid.MustParse("example.net"), near)
	defer s.Close()
	s.SetLogger(debugLog(&buf))

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_ = roster.Set(ctx, s, roster.Item{JID: jid.MustParse("nurse@example.com"), Subscription: "remove"})
	_ = roster.Set(ctx, s, roster.Item{JID: jid.MustParse("nurse@example.com"), Ask: true, Approved: true, Subscription: "both"})
	for _, f := range []string{"ask", "approved", "subscription"} {
		if n := strings.Count(buf.String(), "event=roster_set_field_dropped field="+f); n != 1 {
			t.Errorf("want 1 dropped %s, got %d: %s", f, n, buf.String())
		}
	}
}

func TestRosterLog_NotModified(t *testing.T) {
	if log := fetchLog(t, `<iq id="123" type="result"></iq>`); !strings.Contains(log, "event=roster_not_modified") {
		t.Errorf("want roster_not_modified in log: %s", log)
	}
}
