// Copyright 2021 The Mellium Contributors.
// Use of this source code is governed by the BSD 2-clause
// license that can be found in the LICENSE file.

package disco_test

import (
	"bytes"
	"context"
	"crypto/sha1"
	"encoding/xml"
	"errors"
	"log/slog"
	"runtime"
	"strings"
	"testing"

	"github.com/confund0/siproxygo-lib/internal/xmpp/disco"
	"github.com/confund0/siproxygo-lib/internal/xmpp/disco/info"
	"github.com/confund0/siproxygo-lib/internal/xmpp/disco/items"
	"github.com/confund0/siproxygo-lib/internal/xmpp/form"
	"github.com/confund0/siproxygo-lib/internal/xmpp/internal/xmpptest"
	"github.com/confund0/siproxygo-lib/internal/xmpp/jid"
	"github.com/confund0/siproxygo-lib/internal/xmpp/mux"
	"github.com/confund0/siproxygo-lib/internal/xmpp/stanza"
	"mellium.im/xmlstream"
)

func TestFeaturesRoundTrip(t *testing.T) {
	m := mux.New(stanza.NSClient, disco.Handle())
	cs := xmpptest.NewClientServer(
		xmpptest.ServerHandler(m),
	)
	defer cs.Close()

	info, err := disco.GetInfoIQ(context.Background(), "", stanza.IQ{ID: "123"}, cs.Client)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(info.Features) != 1 || info.Features[0].Var != disco.NSInfo {
		t.Errorf("wrong features: want=%s, got=%v", disco.NSInfo, info.Features)
	}

	_, err = disco.GetInfoIQ(context.Background(), "node", stanza.IQ{ID: "123"}, cs.Client)
	if !errors.Is(err, stanza.Error{Condition: stanza.ItemNotFound}) {
		t.Errorf("unknown node: want item-not-found, got %v", err)
	}
}

type itemHandler struct{}

func (itemHandler) HandleXMPP(xmlstream.TokenReadEncoder, *xml.StartElement) error {
	panic("should not be called")
}

func (itemHandler) ForItems(node string, f func(items.Item) error) error {
	if node != "" {
		return nil
	}

	return f(items.Item{
		Name: disco.NSItems,
	})
}

func TestItemsRoundTrip(t *testing.T) {
	m := mux.New(
		stanza.NSClient,
		disco.Handle(),
		mux.Handle(xml.Name{}, itemHandler{}),
	)
	cs := xmpptest.NewClientServer(
		xmpptest.ServerHandler(m),
	)
	defer cs.Close()

	iter := disco.FetchItemsIQ(context.Background(), "", stanza.IQ{ID: "123"}, cs.Client)
	allItems := []items.Item{}
	for iter.Next() {
		allItems = append(allItems, iter.Item())
	}
	if err := iter.Err(); err != nil {
		t.Fatalf("error iterating over items: %v", err)
	}
	if len(allItems) != 1 || allItems[0].Name != disco.NSItems {
		t.Errorf("wrong items: want=%s, got=%v", disco.NSItems, allItems)
	}
	err := iter.Close()
	if err != nil {
		t.Fatalf("error closing iterator: %v", err)
	}

	iter = disco.FetchItemsIQ(context.Background(), "node", stanza.IQ{ID: "123"}, cs.Client)
	for iter.Next() {
		t.Fatalf("error, got item %v but did not expect any", iter.Item())
	}
	if err := iter.Err(); !errors.Is(err, stanza.Error{Condition: stanza.ItemNotFound}) {
		t.Fatalf("unknown node: want item-not-found, got %v", err)
	}
	err = iter.Close()
	if err != nil {
		t.Fatalf("error closing empty iter: %v", err)
	}
}

type testHandler struct {
	node  string
	feats []info.Feature
	ids   []info.Identity
	forms []*form.Data
	items []items.Item
}

func (testHandler) HandleXMPP(xmlstream.TokenReadEncoder, *xml.StartElement) error {
	panic("should not be called")
}

func (h testHandler) ForFeatures(node string, f func(info.Feature) error) error {
	if node != h.node {
		return nil
	}
	for _, v := range h.feats {
		if err := f(v); err != nil {
			return err
		}
	}
	return nil
}

func (h testHandler) ForIdentities(node string, f func(info.Identity) error) error {
	if node != h.node {
		return nil
	}
	for _, v := range h.ids {
		if err := f(v); err != nil {
			return err
		}
	}
	return nil
}

func (h testHandler) ForForms(node string, f func(*form.Data) error) error {
	if node != h.node {
		return nil
	}
	for _, v := range h.forms {
		if err := f(v); err != nil {
			return err
		}
	}
	return nil
}

func (h testHandler) ForItems(node string, f func(items.Item) error) error {
	if node != h.node {
		return nil
	}
	for _, v := range h.items {
		if err := f(v); err != nil {
			return err
		}
	}
	return nil
}

type testRW struct {
	xml.TokenReader
	xmlstream.Encoder
}

type failEncoder struct{}

var errWrite = errors.New("write failed")

func (failEncoder) EncodeToken(xml.Token) error                       { return errWrite }
func (failEncoder) Encode(interface{}) error                          { return errWrite }
func (failEncoder) EncodeElement(interface{}, xml.StartElement) error { return errWrite }

const infoReq = `<iq xmlns='jabber:client' type='get' id='1'><query xmlns='http://jabber.org/protocol/disco#info'/></iq>`

func serveReq(t *testing.T, m *mux.ServeMux, req string, enc xmlstream.Encoder) error {
	t.Helper()
	d := xml.NewDecoder(strings.NewReader(req))
	tok, err := d.Token()
	if err != nil {
		t.Fatalf("decoding request: %v", err)
	}
	start := tok.(xml.StartElement)
	return m.HandleXMPP(testRW{TokenReader: d, Encoder: enc}, &start)
}

func TestDiscoHandler_WriteFailNoLeak(t *testing.T) {
	m := mux.New(stanza.NSClient, disco.Handle())
	before := runtime.NumGoroutine()
	for i := 0; i < 50; i++ {

		_ = serveReq(t, m, infoReq, failEncoder{})
	}
	if after := runtime.NumGoroutine(); after > before+5 {
		t.Errorf("goroutines grew from %d to %d", before, after)
	}
}

func TestDiscoHandler_FormTypeResult(t *testing.T) {
	h := testHandler{forms: []*form.Data{form.New(
		form.Hidden("FORM_TYPE", form.Value("urn:example")),
	)}}
	m := mux.New(stanza.NSClient, disco.Handle(),
		mux.Handle(xml.Name{Space: "test", Local: "x"}, h))
	var buf bytes.Buffer
	e := xml.NewEncoder(&buf)
	if err := serveReq(t, m, infoReq, e); err != nil {
		t.Fatalf("handler error: %v", err)
	}
	if err := e.Flush(); err != nil {
		t.Fatal(err)
	}
	var gotX, gotField bool
	d := xml.NewDecoder(&buf)
	for {
		tok, err := d.Token()
		if err != nil {
			break
		}
		s, ok := tok.(xml.StartElement)
		if !ok {
			continue
		}
		switch s.Name.Local {
		case "x":
			gotX = true
			for _, a := range s.Attr {
				if a.Name.Local == "type" && a.Value != "result" {
					t.Errorf("form type: want=result, got=%s", a.Value)
				}
			}
		case "field":
			for _, a := range s.Attr {
				if a.Name.Local == "var" && a.Value == "FORM_TYPE" {
					gotField = true
				}
			}
		}
	}
	if !gotX || !gotField {
		t.Errorf("form missing in reply: %s", buf.String())
	}
}

func TestXEP0030_4_4_ItemsSameNodeOtherJID(t *testing.T) {
	h := testHandler{items: []items.Item{
		{JID: jid.MustParse("a@x"), Node: "n"},
		{JID: jid.MustParse("b@x"), Node: "n"},
		{JID: jid.MustParse("c@x")},
	}}
	m := mux.New(stanza.NSClient, disco.Handle(),
		mux.Handle(xml.Name{Space: "test", Local: "x"}, h))
	cs := xmpptest.NewClientServer(xmpptest.ServerHandler(m))
	defer cs.Close()

	iter := disco.FetchItemsIQ(context.Background(), "", stanza.IQ{ID: "123"}, cs.Client)
	defer iter.Close()
	var got []string
	for iter.Next() {
		i := iter.Item()
		got = append(got, i.JID.String()+"/"+i.Node)
	}
	if err := iter.Err(); err != nil {
		t.Fatalf("error iterating over items: %v", err)
	}
	if len(got) != 3 {
		t.Errorf("want 3 items, got %v", got)
	}
}

func TestXEP0030_3_1_IdentityDedupeLang(t *testing.T) {
	h := testHandler{ids: []info.Identity{
		{Category: "client", Type: "pc", Name: "A"},
		{Category: "client", Type: "pc", Name: "B"},
		{Category: "client", Type: "pc", Name: "C", Lang: "de"},
	}}
	m := mux.New(stanza.NSClient, disco.Handle(),
		mux.Handle(xml.Name{Space: "test", Local: "x"}, h))
	cs := xmpptest.NewClientServer(xmpptest.ServerHandler(m))
	defer cs.Close()

	inf, err := disco.GetInfoIQ(context.Background(), "", stanza.IQ{ID: "123"}, cs.Client)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(inf.Identity) != 2 || inf.Identity[0].Name != "A" || inf.Identity[1].Name != "C" {
		t.Errorf("wrong identities: want A and C, got %v", inf.Identity)
	}
}

func TestXEP0030_3_2_NodeMirrored(t *testing.T) {
	h := testHandler{node: "n", feats: []info.Feature{{Var: "urn:example"}}}
	m := mux.New(stanza.NSClient, disco.Handle(),
		mux.Handle(xml.Name{Space: "test", Local: "x"}, h))
	cs := xmpptest.NewClientServer(xmpptest.ServerHandler(m))
	defer cs.Close()

	inf, err := disco.GetInfoIQ(context.Background(), "n", stanza.IQ{ID: "123"}, cs.Client)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if inf.Node != "n" {
		t.Errorf("node not mirrored: want=n, got=%q", inf.Node)
	}
	if len(inf.Features) != 1 || inf.Features[0].Var != "urn:example" {
		t.Errorf("wrong features: %v", inf.Features)
	}
}

func TestXEP0030_7_UnknownNodeItemNotFound(t *testing.T) {
	m := mux.New(stanza.NSClient, disco.Handle())
	cs := xmpptest.NewClientServer(xmpptest.ServerHandler(m))
	defer cs.Close()

	notFound := stanza.Error{Condition: stanza.ItemNotFound}
	_, err := disco.GetInfoIQ(context.Background(), "nope", stanza.IQ{ID: "123"}, cs.Client)
	if !errors.Is(err, notFound) {
		t.Errorf("info: want item-not-found, got %v", err)
	}

	iter := disco.FetchItemsIQ(context.Background(), "nope", stanza.IQ{ID: "124"}, cs.Client)
	defer iter.Close()
	for iter.Next() {
		t.Errorf("unexpected item %v", iter.Item())
	}
	if err := iter.Err(); !errors.Is(err, notFound) {
		t.Errorf("items: want item-not-found, got %v", err)
	}
}

func TestXEP0030_7_NoItemsEmptyQuery(t *testing.T) {
	m := mux.New(stanza.NSClient, disco.Handle())
	cs := xmpptest.NewClientServer(xmpptest.ServerHandler(m))
	defer cs.Close()

	iter := disco.FetchItemsIQ(context.Background(), "", stanza.IQ{ID: "123"}, cs.Client)
	defer iter.Close()
	for iter.Next() {
		t.Errorf("unexpected item %v", iter.Item())
	}
	if err := iter.Err(); err != nil {
		t.Errorf("unexpected error: %v", err)
	}
}

func TestXEP0115_6_2_CapsNodeAnswered(t *testing.T) {
	m := mux.New(stanza.NSClient, disco.Handle(disco.URI("u")))
	cs := xmpptest.NewClientServer(xmpptest.ServerHandler(m))
	defer cs.Close()

	root, err := disco.CollectInfo(m, "")
	if err != nil {
		t.Fatal(err)
	}
	node := "u#" + root.Hash(sha1.New())
	inf, err := disco.GetInfoIQ(context.Background(), node, stanza.IQ{ID: "123"}, cs.Client)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if inf.Node != node {
		t.Errorf("node not mirrored: want=%s, got=%q", node, inf.Node)
	}
	if len(inf.Features) != 1 || inf.Features[0].Var != disco.NSInfo {
		t.Errorf("wrong features: want=%s, got=%v", disco.NSInfo, inf.Features)
	}
}

func TestXEP0115_6_2_WrongVerItemNotFound(t *testing.T) {
	m := mux.New(stanza.NSClient, disco.Handle(disco.URI("u")))
	cs := xmpptest.NewClientServer(xmpptest.ServerHandler(m))
	defer cs.Close()

	_, err := disco.GetInfoIQ(context.Background(), "u#bad", stanza.IQ{ID: "123"}, cs.Client)
	if !errors.Is(err, stanza.Error{Condition: stanza.ItemNotFound}) {
		t.Errorf("want item-not-found, got %v", err)
	}
}

func TestDisco_ItemNotFoundLogged(t *testing.T) {
	var buf bytes.Buffer
	l := slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	m := mux.New(stanza.NSClient, disco.Handle(disco.Logger(l)))
	var out bytes.Buffer
	enc := xml.NewEncoder(&out)
	req := `<iq xmlns='jabber:client' type='get' id='1'><query xmlns='http://jabber.org/protocol/disco#info' node='nope'/></iq>`
	if err := serveReq(t, m, req, enc); err != nil {
		t.Fatal(err)
	}
	if err := enc.Flush(); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "item-not-found") {
		t.Fatalf("reply %s, want item-not-found", out.String())
	}
	if n := strings.Count(buf.String(), "event=disco_item_not_found"); n != 1 || !strings.Contains(buf.String(), "node=nope") {
		t.Fatalf("log has %d disco_item_not_found lines, want 1 with node=nope:\n%s", n, buf.String())
	}
}
