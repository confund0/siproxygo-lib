// SPDX-License-Identifier: AGPL-3.0-only

package bisat

import (
	"context"
	"encoding/xml"
	"errors"
	"log/slog"
	"net"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/confund0/siproxygo-lib/internal/xmpp/bookmarks"
	"github.com/confund0/siproxygo-lib/internal/xmpp/disco/info"
)

func bmItems(items string) string {
	return `<pubsub xmlns="http://jabber.org/protocol/pubsub"><items node="` + bookmarks.NS + `">` + items + `</items></pubsub>`
}

type bmPublished struct {
	Item struct {
		ID    string `xml:"id,attr"`
		Inner string `xml:",innerxml"`
	} `xml:"publish>item"`
	Fields []struct {
		Var   string `xml:"var,attr"`
		Value string `xml:"value"`
	} `xml:"publish-options>x>field"`
}

func fetchBookmarks(t *testing.T, c *Client, peer net.Conn, d *xml.Decoder, typ, payload string) ([]Bookmark, error) {
	t.Helper()
	ch := async(func() ([]Bookmark, error) { return c.Bookmarks(context.Background()) })
	q := readIQ(t, d, `<items node="`+bookmarks.NS+`"></items>`)
	if q.To != "" {
		t.Errorf("items went to %q, want no to", q.To)
	}
	replyIQ(t, peer, q, typ, payload)
	return wait(t, ch)
}

func publishBookmark(t *testing.T, c *Client, peer net.Conn, d *xml.Decoder, b Bookmark) bmPublished {
	t.Helper()
	ch := async(func() (struct{}, error) { return struct{}{}, c.SetBookmark(context.Background(), b) })
	replyIQ(t, peer, readIQ(t, d, "disco#info"), "result", ownDisco(nsPublishOptions))
	q := readIQ(t, d, `<publish node="`+bookmarks.NS+`">`)
	replyIQ(t, peer, q, "result", "")
	if _, err := wait(t, ch); err != nil {
		t.Fatal(err)
	}
	var p bmPublished
	if err := xml.Unmarshal([]byte(q.Inner), &p); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestXEP0402_3_2_NoNodeEmpty(t *testing.T) {
	t.Parallel()
	c, peer, d := servedClient(t, testConfig())
	got, err := fetchBookmarks(t, c, peer, d, "error",
		`<error type="cancel"><item-not-found xmlns="urn:ietf:params:xml:ns:xmpp-stanzas"/></error>`)
	if err != nil || got != nil {
		t.Fatalf("got %v, %v; want nil, nil", got, err)
	}

	_, err = fetchBookmarks(t, c, peer, d, "error",
		`<error type="auth"><forbidden xmlns="urn:ietf:params:xml:ns:xmpp-stanzas"/></error>`)
	var se *StanzaError
	if !errors.As(err, &se) || se.Condition != "forbidden" {
		t.Fatalf("got %v, want a forbidden StanzaError", err)
	}
}

func TestXEP0402_2_BadItemsSkipped(t *testing.T) {
	t.Parallel()
	logs := &logBuf{}
	cfg := testConfig()
	cfg.Logger = slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	c, peer, d := servedClient(t, cfg)
	conf := func(inner string) string {
		return `<conference xmlns="` + bookmarks.NS + `" autojoin="1">` + inner + `</conference>`
	}
	got, err := fetchBookmarks(t, c, peer, d, "result", bmItems(
		`<item id="full@conf.example.net/nick">`+conf("<password>pw1</password>")+`</item>`+
			`<item id="conf.example.net">`+conf("")+`</item>`+
			`<item id="@bad">`+conf("")+`</item>`+
			`<item id="none@conf.example.net"/>`+
			`<item id="other@conf.example.net"><conference xmlns="urn:other"/></item>`+
			`<item id="two@conf.example.net">`+conf("<password>pw2</password>")+conf("")+`</item>`+
			`<item id="good@conf.example.net"><conference xmlns="`+bookmarks.NS+`" autojoin="true" name="G">`+
			`<nick>al</nick><password>pw3</password></conference></item>`))
	want := []Bookmark{{JID: "good@conf.example.net", Name: "G", Nick: "al", Password: "pw3", Autojoin: true}}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v, %v; want %+v", got, err, want)
	}
	l := logs.String()
	for _, s := range []string{
		"reason=bad_id id=full@conf.example.net/nick", "reason=bad_id id=conf.example.net", "reason=bad_id id=@bad",
		"reason=bad_payload id=none@conf.example.net", "reason=bad_payload id=other@conf.example.net",
		"reason=bad_payload id=two@conf.example.net",
	} {
		if !strings.Contains(l, "event=bookmark_dropped "+s) {
			t.Errorf("log wants %q:\n%s", s, l)
		}
	}
	for _, s := range []string{"pw1", "pw2", "pw3"} {
		if strings.Contains(l, s) {
			t.Errorf("log holds password %s:\n%s", s, l)
		}
	}
}

func TestXEP0402_3_4_ExtensionsRoundTrip(t *testing.T) {
	t.Parallel()
	c, peer, d := servedClient(t, testConfig())
	got, err := fetchBookmarks(t, c, peer, d, "result", bmItems(
		`<item id="room@conf.example.net"><conference xmlns="`+bookmarks.NS+`" autojoin="0">`+
			`<extensions><state xmlns="urn:x:state" a="1"><sub>v</sub></state>`+
			`<p:mark xmlns:p="urn:x:mark" p:k="w"><p:in/></p:mark></extensions></conference></item>`))
	if err != nil || len(got) != 1 {
		t.Fatalf("got %+v, %v; want one bookmark", got, err)
	}
	ext := got[0].Extensions
	for _, s := range []string{`<state xmlns="urn:x:state" a="1"><sub xmlns="urn:x:state">v</sub></state>`, `<mark xmlns="urn:x:mark"`, `<in xmlns="urn:x:mark">`} {
		if !strings.Contains(ext, s) {
			t.Fatalf("extensions %s, want %s", ext, s)
		}
	}

	p := publishBookmark(t, c, peer, d, got[0])
	if !strings.Contains(p.Item.Inner, "<extensions") || !strings.Contains(p.Item.Inner, ">"+ext+"</extensions>") {
		t.Fatalf("published %s, want extensions %s", p.Item.Inner, ext)
	}

	again, err := fetchBookmarks(t, c, peer, d, "result", bmItems(`<item id="room@conf.example.net">`+p.Item.Inner+`</item>`))
	if err != nil || !reflect.DeepEqual(again, got) {
		t.Fatalf("read back %+v, %v; want %+v", again, err, got)
	}
}

func TestXEP0402_3_4_GroupsRead(t *testing.T) {
	t.Parallel()
	c, peer, d := servedClient(t, testConfig())
	got, err := fetchBookmarks(t, c, peer, d, "result", bmItems(
		`<item id="room@conf.example.net"><conference xmlns="`+bookmarks.NS+`" autojoin="0">`+
			`<extensions><group xmlns="jabber:iq:roster">A</group>`+
			`<state xmlns="urn:x:state" a="1"/>`+
			`<group xmlns="jabber:iq:roster"></group>`+
			`<group xmlns="jabber:iq:roster">B &amp; C</group>`+
			`<group xmlns="jabber:iq:roster">A</group></extensions></conference></item>`+
			`<item id="noext@conf.example.net"><conference xmlns="`+bookmarks.NS+`" autojoin="0"/></item>`))
	if err != nil || len(got) != 2 {
		t.Fatalf("got %+v, %v; want two bookmarks", got, err)
	}
	if want := []string{"A", "B & C"}; !reflect.DeepEqual(got[0].Groups, want) {
		t.Fatalf("groups %v, want %v", got[0].Groups, want)
	}
	if want := `<state xmlns="urn:x:state" a="1"></state>`; got[0].Extensions != want {
		t.Fatalf("extensions %q, want %q", got[0].Extensions, want)
	}
	if got[1].Groups != nil {
		t.Fatalf("groups %v, want nil", got[1].Groups)
	}
}

func TestXEP0402_3_4_GroupsWrite(t *testing.T) {
	t.Parallel()
	c, peer, d := servedClient(t, testConfig())
	b := Bookmark{JID: "room@conf.example.net", Groups: []string{"A", "B & C"},
		Extensions: `<state xmlns="urn:x:state" a="1"></state>`}
	p := publishBookmark(t, c, peer, d, b)
	if !strings.Contains(p.Item.Inner, `<group xmlns="jabber:iq:roster">A</group>`) ||
		!strings.Contains(p.Item.Inner, `<group xmlns="jabber:iq:roster">B &amp; C</group>`) ||
		!strings.Contains(p.Item.Inner, `<state xmlns="urn:x:state" a="1">`) {
		t.Fatalf("published %s, want both groups and the state element", p.Item.Inner)
	}
	again, err := fetchBookmarks(t, c, peer, d, "result", bmItems(`<item id="room@conf.example.net">`+p.Item.Inner+`</item>`))
	if err != nil || len(again) != 1 || !reflect.DeepEqual(again[0], b) {
		t.Fatalf("read back %+v, %v; want %+v", again, err, b)
	}
}

func TestXEP0402_3_4_GroupsKeepOtherChildren(t *testing.T) {
	t.Parallel()
	c, peer, d := servedClient(t, testConfig())
	got, err := fetchBookmarks(t, c, peer, d, "result", bmItems(
		`<item id="room@conf.example.net"><conference xmlns="`+bookmarks.NS+`" autojoin="0">`+
			`<extensions><group xmlns="jabber:iq:roster">Old</group>`+
			`<state xmlns="http://myclient.example/bookmark/state" minimized="true"/></extensions></conference></item>`))
	if err != nil || len(got) != 1 {
		t.Fatalf("got %+v, %v; want one bookmark", got, err)
	}
	ext := got[0].Extensions
	b := got[0]
	b.Groups = []string{"New"}
	p := publishBookmark(t, c, peer, d, b)
	if !strings.Contains(p.Item.Inner, ext) {
		t.Fatalf("published %s, want the foreign element %s byte equal", p.Item.Inner, ext)
	}
	if !strings.Contains(p.Item.Inner, `<group xmlns="jabber:iq:roster">New</group>`) {
		t.Fatalf("published %s, want group New", p.Item.Inner)
	}
	if strings.Contains(p.Item.Inner, "Old") {
		t.Fatalf("published %s, want no Old", p.Item.Inner)
	}
}

func TestXEP0402_3_4_BadGroupsRefused(t *testing.T) {
	t.Parallel()
	c, _, _ := servedClient(t, testConfig())
	for _, groups := range [][]string{{""}, {"a", "a"}} {
		ch := async(func() (struct{}, error) {
			return struct{}{}, c.SetBookmark(context.Background(), Bookmark{JID: "room@conf.example.net", Groups: groups})
		})
		_, err := wait(t, ch)
		if err == nil || !strings.HasPrefix(err.Error(), "bisat: set bookmark: groups: ") {
			t.Errorf("groups %v: got %v, want a groups error", groups, err)
		}
		if !errors.Is(err, ErrInvalidArgument) {
			t.Errorf("groups %v: got %v, want ErrInvalidArgument", groups, err)
		}
	}
}

func TestXEP0402_3_4_BadExtensionsRefused(t *testing.T) {
	t.Parallel()
	c, _, _ := servedClient(t, testConfig())
	for _, ext := range []string{"<a>", "</b>", "<a></b>"} {

		ch := async(func() (struct{}, error) {
			return struct{}{}, c.SetBookmark(context.Background(), Bookmark{JID: "room@conf.example.net", Extensions: ext})
		})
		if _, err := wait(t, ch); err == nil || !strings.HasPrefix(err.Error(), "bisat: set bookmark: extensions: ") {
			t.Errorf("extensions %q: got %v, want an extensions error", ext, err)
		}
	}
	for _, j := range []string{"", "conf.example.net", "room@conf.example.net/nick", "@bad"} {
		ch := async(func() (struct{}, error) {
			return struct{}{}, c.SetBookmark(context.Background(), Bookmark{JID: j})
		})
		if _, err := wait(t, ch); err == nil {
			t.Errorf("JID %q: got nil, want an error", j)
		}
	}
}

func TestXEP0402_3_1_NotifyInCaps(t *testing.T) {
	t.Parallel()
	c, _ := handlerClient(t)
	_, inf := ownInfoReply(t, feedOut(t, c, `<iq xmlns="jabber:client" type="get" id="d1" from="bob@example.net/x"><query xmlns="http://jabber.org/protocol/disco#info"/></iq>`))
	if !slices.ContainsFunc(inf.Features, func(f info.Feature) bool { return f.Var == bookmarks.NS+"+notify" }) {
		t.Fatalf("features %v, want %s+notify", inf.Features, bookmarks.NS)
	}
}

func TestXEP0402_3_3_PublishOptions(t *testing.T) {
	t.Parallel()
	c, peer, d := servedClient(t, testConfig())
	p := publishBookmark(t, c, peer, d, Bookmark{JID: "Room@Conf.example.net", Name: "R", Nick: "al", Password: "pw", Autojoin: true})
	if p.Item.ID != "room@conf.example.net" {
		t.Errorf("item id %q, want room@conf.example.net", p.Item.ID)
	}
	if strings.Contains(p.Item.Inner, `xmlns=""`) {
		t.Errorf("payload %s has a child in no namespace", p.Item.Inner)
	}
	var ch bookmarks.Channel
	if err := xml.Unmarshal([]byte(p.Item.Inner), &ch); err != nil {
		t.Fatalf("payload %s: %v", p.Item.Inner, err)
	}
	if ch.Name != "R" || ch.Nick != "al" || ch.Password != "pw" || !ch.Autojoin {
		t.Errorf("payload %s, want name R, nick al, password pw, autojoin", p.Item.Inner)
	}
	opts := map[string]string{}
	for _, f := range p.Fields {
		opts[f.Var] = f.Value
	}
	want := map[string]string{
		"FORM_TYPE":                       "http://jabber.org/protocol/pubsub#publish-options",
		"pubsub#persist_items":            "true",
		"pubsub#max_items":                "max",
		"pubsub#send_last_published_item": "never",
		"pubsub#access_model":             "whitelist",
	}
	if !reflect.DeepEqual(opts, want) {
		t.Fatalf("options %v, want %v", opts, want)
	}
}

func TestXEP0402_3_5_RemoveRetractNotify(t *testing.T) {
	t.Parallel()
	c, peer, d := servedClient(t, testConfig())
	ch := async(func() (struct{}, error) {
		return struct{}{}, c.RemoveBookmark(context.Background(), "Room@conf.example.net")
	})
	q := readIQ(t, d, `<retract node="`+bookmarks.NS+`" notify="true"><item id="room@conf.example.net"></item></retract>`)
	replyIQ(t, peer, q, "result", "")
	if _, err := wait(t, ch); err != nil {
		t.Fatal(err)
	}
	if err := c.RemoveBookmark(context.Background(), "room@conf.example.net/x"); err == nil {
		t.Fatal("full JID: got nil, want an error")
	}
}

func TestXEP0402_4_Pushes(t *testing.T) {
	t.Parallel()
	c, ch := handlerClient(t)
	node := `node="` + bookmarks.NS + `"`
	feed(t, c, pepMsg("alice@example.net", `<items `+node+`><item id="r@conf.example.net">`+
		`<conference xmlns="`+bookmarks.NS+`" name="R" autojoin="false"><nick>n</nick>`+
		`<extensions><group xmlns="jabber:iq:roster">G</group></extensions></conference></item></items>`))
	if got, want := waitEvent(t, ch), (BookmarkChanged{Bookmark: Bookmark{JID: "r@conf.example.net", Name: "R", Nick: "n", Groups: []string{"G"}}}); !reflect.DeepEqual(got, want) {
		t.Fatalf("got %#v, want %#v", got, want)
	}
	feed(t, c, pepMsg("", `<items `+node+`><retract id="r@conf.example.net"/></items>`))
	if got, want := waitEvent(t, ch), (BookmarkChanged{Bookmark: Bookmark{JID: "r@conf.example.net"}, Removed: true}); !reflect.DeepEqual(got, want) {
		t.Fatalf("got %#v, want %#v", got, want)
	}
	for _, s := range []string{`<purge ` + node + `/>`, `<delete ` + node + `/>`} {
		feed(t, c, pepMsg("alice@example.net", s))
		if got, want := waitEvent(t, ch), (BookmarkChanged{All: true}); !reflect.DeepEqual(got, want) {
			t.Fatalf("%s: got %#v, want %#v", s, got, want)
		}
	}

	feed(t, c, pepMsg("bob@example.net", `<purge `+node+`/>`))
	feed(t, c, pepMsg("alice@example.net", `<items `+node+`><item id="r@conf.example.net"/></items>`))
	noEvent(t, ch)
}
