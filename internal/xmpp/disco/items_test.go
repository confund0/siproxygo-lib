// Copyright 2021 The Mellium Contributors.
// Use of this source code is governed by the BSD 2-clause
// license that can be found in the LICENSE file.

package disco_test

import (
	"context"
	"encoding/xml"
	"errors"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/confund0/siproxygo-lib/internal/xmpp/disco"
	"github.com/confund0/siproxygo-lib/internal/xmpp/disco/items"
	"github.com/confund0/siproxygo-lib/internal/xmpp/internal/xmpptest"
	"github.com/confund0/siproxygo-lib/internal/xmpp/jid"
	"github.com/confund0/siproxygo-lib/internal/xmpp/paging"
	"github.com/confund0/siproxygo-lib/internal/xmpp/stanza"
	"mellium.im/xmlstream"
)

var testFetchItems = [...]struct {
	node  string
	items map[string][]items.Item
	err   error
}{
	0: {},
	1: {
		items: map[string][]items.Item{
			"": {{
				XMLName: xml.Name{Space: disco.NSItems, Local: "item"},
				JID:     jid.MustParse("juliet@example.com"),
				Name:    "Juliet",
			}, {
				XMLName: xml.Name{Space: disco.NSItems, Local: "item"},
				JID:     jid.MustParse("benvolio@example.org"),
			}},
		},
	},
	2: {
		node: "test",
		items: map[string][]items.Item{
			"test": {{
				XMLName: xml.Name{Space: disco.NSItems, Local: "item"},
				JID:     jid.MustParse("benvolio@example.org"),
			}},
		},
	},
}

type queryItems struct {
	XMLName xml.Name     `xml:"http://jabber.org/protocol/disco#items query"`
	Items   []items.Item `xml:"item"`
}

func TestFetchItems(t *testing.T) {
	var IQ = stanza.IQ{
		ID:   "123",
		Type: stanza.ResultIQ,
	}
	for i, tc := range testFetchItems {
		t.Run(strconv.Itoa(i), func(t *testing.T) {
			cs := xmpptest.NewClientServer(
				xmpptest.ServerHandlerFunc(func(e xmlstream.TokenReadEncoder, start *xml.StartElement) error {
					query := disco.ItemsQuery{}
					err := xml.NewTokenDecoder(e).Decode(&query)
					if err != nil {
						return err
					}
					sendIQ := struct {
						stanza.IQ
						Query queryItems
					}{
						IQ: IQ,
						Query: queryItems{
							Items: tc.items[query.Node],
						},
					}
					return e.Encode(sendIQ)
				}),
			)
			defer cs.Close()
			iter := disco.FetchItemsIQ(context.Background(), tc.node, IQ, cs.Client)
			items := make([]items.Item, 0, len(tc.items))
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

			if !reflect.DeepEqual(items, tc.items[tc.node]) {
				t.Errorf("wrong items:\nwant=\n%+v,\ngot=\n%+v", tc.items[tc.node], items)
			}
		})
	}
}

func TestFetchItemsNoStart(t *testing.T) {
	cs := xmpptest.NewClientServer(
		xmpptest.ServerHandlerFunc(func(e xmlstream.TokenReadEncoder, start *xml.StartElement) error {
			query := disco.ItemsQuery{}
			err := xml.NewTokenDecoder(e).Decode(&query)
			if err != nil {
				return err
			}
			const resp = `<iq id="123" type="result"><query xmlns='http://jabber.org/protocol/disco#items'></query></iq>`
			_, err = xmlstream.Copy(e, xml.NewDecoder(strings.NewReader(resp)))
			return err
		}),
	)
	defer cs.Close()
	iter := disco.FetchItemsIQ(context.Background(), "", stanza.IQ{
		ID:   "123",
		Type: stanza.ResultIQ,
	}, cs.Client)
	for iter.Next() {

	}
	if err := iter.Err(); err != nil {
		t.Errorf("wrong error after iter: want=nil, got=%q", err)
	}
	iter.Close()
}

type discoReq struct {
	id, to, node string
	set          *paging.RequestNext
}

type discoServer struct {
	mu   sync.Mutex
	reqs []discoReq
}

func (s *discoServer) got() []discoReq {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]discoReq(nil), s.reqs...)
}

func (s *discoServer) keys() []string {
	var k []string
	for _, r := range s.got() {
		k = append(k, r.to+"|"+r.node)
	}
	return k
}

func newDiscoServer(reply func(n int, req discoReq) (typ, payload string)) (*xmpptest.ClientServer, *discoServer) {
	srv := &discoServer{}
	cs := xmpptest.NewClientServer(
		xmpptest.ServerHandlerFunc(func(e xmlstream.TokenReadEncoder, start *xml.StartElement) error {
			query := struct {
				XMLName xml.Name            `xml:"http://jabber.org/protocol/disco#items query"`
				Node    string              `xml:"node,attr"`
				Set     *paging.RequestNext `xml:"http://jabber.org/protocol/rsm set"`
			}{}
			err := xml.NewTokenDecoder(e).Decode(&query)
			if err != nil {
				return err
			}
			req := discoReq{node: query.Node, set: query.Set}
			for _, a := range start.Attr {
				switch a.Name.Local {
				case "id":
					req.id = a.Value
				case "to":
					req.to = a.Value
				}
			}
			srv.mu.Lock()
			n := len(srv.reqs)
			srv.reqs = append(srv.reqs, req)
			srv.mu.Unlock()
			typ, payload := reply(n, req)
			resp := `<iq id="` + req.id + `" from="` + req.to + `" type="` + typ + `">` + payload + `</iq>`
			_, err = xmlstream.Copy(e, xml.NewDecoder(strings.NewReader(resp)))
			return err
		}),
	)
	return cs, srv
}

func itemsPage(items, set string) string {
	return `<query xmlns='http://jabber.org/protocol/disco#items'>` + items + set + `</query>`
}

func rsmSet(inner string) string {
	return `<set xmlns='http://jabber.org/protocol/rsm'>` + inner + `</set>`
}

func fetchAll(cs *xmpptest.ClientServer, to, node string) ([]string, error) {
	iter := disco.FetchItemsIQ(context.Background(), node, stanza.IQ{To: jid.MustParse(to)}, cs.Client)
	var got []string
	for iter.Next() {
		got = append(got, iter.Item().JID.String())
	}
	err := iter.Err()
	if e := iter.Close(); err == nil {
		err = e
	}
	return got, err
}

func TestXEP0059_2_2_DiscoPageTurnError(t *testing.T) {
	const notFound = `<error type='cancel'><item-not-found xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'/></error>`
	cs, _ := newDiscoServer(func(n int, _ discoReq) (string, string) {
		if n > 0 {
			return "error", notFound
		}
		return "result", itemsPage(`<item jid='a@localhost'/>`, rsmSet(`<last>a@localhost</last>`))
	})
	defer cs.Close()
	got, err := fetchAll(cs, "localhost", "")
	if len(got) != 1 || got[0] != "a@localhost" {
		t.Errorf("wrong items: want=[a@localhost], got=%v", got)
	}
	var stanzaErr stanza.Error
	if !errors.As(err, &stanzaErr) {
		t.Errorf("wrong error after iter: want=stanza.Error, got=%v", err)
	}
}

func TestXEP0059_2_2_PageTurnSendsAfter(t *testing.T) {
	const to = "room@conference.localhost"
	cs, srv := newDiscoServer(func(n int, _ discoReq) (string, string) {
		if n > 0 {
			return "result", itemsPage(`<item jid='b@localhost'/>`, "")
		}
		return "result", itemsPage(`<item jid='a@localhost'/>`, rsmSet(`<first>uid 0</first><last>uid 1/x</last>`))
	})
	defer cs.Close()
	got, err := fetchAll(cs, to, "n")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !reflect.DeepEqual(got, []string{"a@localhost", "b@localhost"}) {
		t.Errorf("wrong items: got=%v", got)
	}
	reqs := srv.got()
	if len(reqs) != 2 {
		t.Fatalf("wrong number of requests: want=2, got=%d", len(reqs))
	}
	r := reqs[1]
	if r.to != to || r.node != "n" {
		t.Errorf("page turn went to wrong address: want=%s|n, got=%s|%s", to, r.to, r.node)
	}
	if r.id == "" || r.id == reqs[0].id {
		t.Errorf("page turn needs a new id: first=%q, second=%q", reqs[0].id, r.id)
	}
	if r.set == nil || r.set.Max != 100 || r.set.After != "uid 1/x" {
		t.Errorf("wrong rsm set in page turn: %+v", r.set)
	}
}

func TestXEP0059_2_2_StopAtCount(t *testing.T) {
	cs, srv := newDiscoServer(func(n int, _ discoReq) (string, string) {
		if n > 0 {
			return "result", itemsPage("", "")
		}
		return "result", itemsPage(`<item jid='a@localhost'/><item jid='b@localhost'/>`,
			rsmSet(`<first index='2'>c</first><last>d</last><count>4</count>`))
	})
	defer cs.Close()
	got, err := fetchAll(cs, "localhost", "")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !reflect.DeepEqual(got, []string{"a@localhost", "b@localhost"}) {
		t.Errorf("wrong items: got=%v", got)
	}
	if n := len(srv.got()); n != 1 {
		t.Errorf("wrong number of requests: want=1, got=%d", n)
	}
}

func TestXEP0059_2_2_NoCountPagesToEnd(t *testing.T) {
	cs, srv := newDiscoServer(func(n int, _ discoReq) (string, string) {
		switch n {
		case 0:
			return "result", itemsPage(`<item jid='a@localhost'/>`, rsmSet(`<first>a</first><last>a</last>`))
		case 1:
			return "result", itemsPage(`<item jid='b@localhost'/>`, rsmSet(`<first>b</first><last>b</last>`))
		}
		return "result", itemsPage(`<item jid='c@localhost'/>`, "")
	})
	defer cs.Close()
	got, err := fetchAll(cs, "localhost", "")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !reflect.DeepEqual(got, []string{"a@localhost", "b@localhost", "c@localhost"}) {
		t.Errorf("wrong items: got=%v", got)
	}
	reqs := srv.got()
	if len(reqs) != 3 {
		t.Fatalf("wrong number of requests: want=3, got=%d", len(reqs))
	}
	for i, after := range []string{"a", "b"} {
		if set := reqs[i+1].set; set == nil || set.After != after {
			t.Errorf("request %d: want after=%q, got set %+v", i+1, after, set)
		}
	}
}

func TestXEP0059_2_2_StopOnEmptyPage(t *testing.T) {
	for _, tc := range []struct {
		name string
		page string
	}{
		{name: "no set", page: itemsPage("", "")},
		{name: "bad set", page: itemsPage("", rsmSet(`<last>z</last>`))},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cs, srv := newDiscoServer(func(n int, _ discoReq) (string, string) {
				if n > 0 {
					return "result", itemsPage(`<item jid='x@localhost'/>`, "")
				}
				return "result", tc.page
			})
			defer cs.Close()
			got, err := fetchAll(cs, "localhost", "")
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if len(got) != 0 {
				t.Errorf("want no items, got=%v", got)
			}
			if n := len(srv.got()); n != 1 {
				t.Errorf("wrong number of requests: want=1, got=%d", n)
			}
		})
	}
}

func TestXEP0059_2_2_SameLastStops(t *testing.T) {
	cs, srv := newDiscoServer(func(n int, _ discoReq) (string, string) {
		switch n {
		case 0:
			return "result", itemsPage(`<item jid='a@localhost'/>`, rsmSet(`<last>x</last>`))
		case 1:
			return "result", itemsPage(`<item jid='b@localhost'/>`, rsmSet(`<last>x</last>`))
		}
		return "result", itemsPage(`<item jid='c@localhost'/>`, "")
	})
	defer cs.Close()
	got, err := fetchAll(cs, "localhost", "")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !reflect.DeepEqual(got, []string{"a@localhost", "b@localhost"}) {
		t.Errorf("wrong items: got=%v", got)
	}
	if n := len(srv.got()); n != 2 {
		t.Errorf("wrong number of requests: want=2, got=%d", n)
	}
}

func TestXEP0059_4_NoSetInFirstRequest(t *testing.T) {
	cs, srv := newDiscoServer(func(int, discoReq) (string, string) {
		return "result", itemsPage(`<item jid='a@localhost'/>`, "")
	})
	defer cs.Close()
	if _, err := fetchAll(cs, "localhost", "n"); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	reqs := srv.got()
	if len(reqs) != 1 || reqs[0].set != nil {
		t.Errorf("first request must have no rsm set: %+v", reqs)
	}
}

func TestXEP0059_2_1_FirstRequestMax(t *testing.T) {
	cs, srv := newDiscoServer(func(int, discoReq) (string, string) {
		return "result", itemsPage(`<item jid='a@localhost'/>`, "")
	})
	defer cs.Close()
	iter := disco.FetchItemsMaxIQ(context.Background(), "n", 100, stanza.IQ{To: jid.MustParse("localhost")}, cs.Client)
	for iter.Next() {
	}
	if err := iter.Err(); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if err := iter.Close(); err != nil {
		t.Fatalf("unexpected close error: %v", err)
	}
	reqs := srv.got()
	if len(reqs) != 1 {
		t.Fatalf("wrong number of requests: want=1, got=%d", len(reqs))
	}
	r := reqs[0]
	if r.node != "n" {
		t.Errorf("wrong node: want=n, got=%s", r.node)
	}
	if r.set == nil || r.set.Max != 100 || r.set.After != "" {
		t.Errorf("wrong rsm set in first request: %+v", r.set)
	}
}

func TestXEP0059_4_NoSetNoPageTurn(t *testing.T) {
	cs, srv := newDiscoServer(func(n int, _ discoReq) (string, string) {
		if n > 0 {
			return "result", itemsPage(`<item jid='b@localhost'/>`, "")
		}
		return "result", itemsPage(`<item jid='a@localhost'/>`, "")
	})
	defer cs.Close()
	got, err := fetchAll(cs, "localhost", "")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !reflect.DeepEqual(got, []string{"a@localhost"}) {
		t.Errorf("wrong items: got=%v", got)
	}
	if n := len(srv.got()); n != 1 {
		t.Errorf("wrong number of requests: want=1, got=%d", n)
	}
}

func TestFetchItems_BadJIDSkipped(t *testing.T) {
	const reply = `<iq xmlns="jabber:client" type="result" id="123"><query xmlns="http://jabber.org/protocol/disco#items">` +
		`<item jid="a@muc.example"/><item jid="` + "א" + `1a@muc.example"/><item jid="b@muc.example"/></query></iq>`
	cs := xmpptest.NewClientServer(
		xmpptest.ServerHandlerFunc(func(e xmlstream.TokenReadEncoder, start *xml.StartElement) error {
			if err := xml.NewTokenDecoder(e).Decode(&disco.ItemsQuery{}); err != nil {
				return err
			}
			_, err := xmlstream.Copy(e, xml.NewDecoder(strings.NewReader(reply)))
			return err
		}),
	)
	defer cs.Close()
	iter := disco.FetchItemsIQ(context.Background(), "", stanza.IQ{ID: "123", Type: stanza.GetIQ}, cs.Client)
	var got []string
	for iter.Next() {
		got = append(got, iter.Item().JID.String())
	}
	if err := iter.Err(); err != nil {
		t.Fatalf("iter error %v, want none", err)
	}
	iter.Close()
	if strings.Join(got, " ") != "a@muc.example b@muc.example" {
		t.Fatalf("items %q, want a and b", got)
	}
}
