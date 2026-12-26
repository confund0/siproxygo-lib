// SPDX-License-Identifier: AGPL-3.0-only

package bisat

import (
	"context"
	"encoding/xml"
	"errors"
	"net"
	"os"
	"reflect"
	"testing"
	"time"
)

type dispPublished struct {
	Item struct {
		ID    string `xml:"id,attr"`
		Inner string `xml:",innerxml"`
	} `xml:"publish>item"`
	Fields []struct {
		Var   string `xml:"var,attr"`
		Value string `xml:"value"`
	} `xml:"publish-options>x>field"`
}

type dispPayload struct {
	StanzaID []struct {
		ID string `xml:"id,attr"`
		By string `xml:"by,attr"`
	} `xml:"urn:xmpp:sid:0 stanza-id"`
}

func publishDisplayed(t *testing.T, c *Client, peer net.Conn, d *xml.Decoder, m MessageReceived) dispPublished {
	t.Helper()
	ch := async(func() (struct{}, error) { return struct{}{}, c.SetDisplayed(context.Background(), m) })
	replyIQ(t, peer, readIQ(t, d, "disco#info"), "result", ownDisco(nsPublishOptions))
	q := readIQ(t, d, `<publish node="`+nsMDS+`">`)
	replyIQ(t, peer, q, "result", "")
	if _, err := wait(t, ch); err != nil {
		t.Fatal(err)
	}
	var p dispPublished
	if err := xml.Unmarshal([]byte(q.Inner), &p); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestXEP0490_4_2_PublishOptions(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name     string
		m        MessageReceived
		wantItem string
		wantBy   string
	}{
		{"chat", MessageReceived{From: "bob@example.net/x", StanzaID: "s1"}, "bob@example.net", "alice@example.net"},
		{"sent chat", MessageReceived{To: "bob@example.net/x", Sent: true, StanzaID: "s1"}, "bob@example.net", "alice@example.net"},
		{"groupchat", MessageReceived{From: "room@conf.example.net/n", Type: "groupchat", StanzaID: "s1"}, "room@conf.example.net", "room@conf.example.net"},
		{"room PM", MessageReceived{From: "room@conf.example.net/n", RoomSource: RoomSourcePrivate, StanzaID: "s1"}, "room@conf.example.net/n", "alice@example.net"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			c, peer, d := servedClient(t, testConfig())
			p := publishDisplayed(t, c, peer, d, tc.m)
			if p.Item.ID != tc.wantItem {
				t.Errorf("item id %q, want %q", p.Item.ID, tc.wantItem)
			}
			var disp dispPayload
			if err := xml.Unmarshal([]byte(p.Item.Inner), &disp); err != nil {
				t.Fatalf("payload %s: %v", p.Item.Inner, err)
			}
			if len(disp.StanzaID) != 1 || disp.StanzaID[0].ID != tc.m.StanzaID || disp.StanzaID[0].By != tc.wantBy {
				t.Errorf("stanza-ids %+v, want one with id %s by %s", disp.StanzaID, tc.m.StanzaID, tc.wantBy)
			}
			opts := map[string]string{}
			for _, f := range p.Fields {
				opts[f.Var] = f.Value
			}
			want := map[string]string{
				"FORM_TYPE":                       nsPublishOptions,
				"pubsub#persist_items":            "true",
				"pubsub#max_items":                "max",
				"pubsub#send_last_published_item": "never",
				"pubsub#access_model":             "whitelist",
			}
			if !reflect.DeepEqual(opts, want) {
				t.Fatalf("options %v, want %v", opts, want)
			}
		})
	}

	c, peer, _ := servedClient(t, testConfig())
	err := c.SetDisplayed(context.Background(), MessageReceived{From: "bob@example.net"})
	if !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("err %v, want ErrInvalidArgument", err)
	}
	if err := peer.SetReadDeadline(time.Now().Add(100 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if n, err := peer.Read(make([]byte, 1)); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("peer read %d bytes, err %v; want no IQ", n, err)
	}
}

func TestXEP0490_7_PublishOptionsRequired(t *testing.T) {
	t.Parallel()
	c, peer, d := servedClient(t, testConfig())
	ch := async(func() (struct{}, error) {
		return struct{}{}, c.SetDisplayed(context.Background(), MessageReceived{From: "bob@example.net/x", StanzaID: "s1"})
	})
	replyIQ(t, peer, readIQ(t, d, "disco#info"), "result", ownDisco())
	if _, err := wait(t, ch); !errors.Is(err, ErrNotSupported) {
		t.Fatalf("err %v, want ErrNotSupported", err)
	}
	if err := peer.SetReadDeadline(time.Now().Add(100 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if n, err := peer.Read(make([]byte, 1)); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("peer read %d bytes, err %v; want no publish IQ", n, err)
	}
}

func TestXEP0490_7_PushOwnOnly(t *testing.T) {
	t.Parallel()
	c, ch := handlerClient(t)
	node := `node="` + nsMDS + `"`
	item := func(id, sid string) string {
		return `<item id="` + id + `"><displayed xmlns="` + nsMDS + `"><stanza-id xmlns="urn:xmpp:sid:0" id="` + sid + `"/></displayed></item>`
	}

	feed(t, c, pepMsg("", `<items `+node+`>`+item("bob@example.net", "sid1")+`</items>`))
	want := ChatDisplayed{Chat: "bob@example.net", StanzaID: "sid1"}
	if got := waitEvent(t, ch); !reflect.DeepEqual(got, want) {
		t.Fatalf("got %#v, want %#v", got, want)
	}

	feed(t, c, pepMsg("alice@example.net", `<items `+node+`>`+item("bob@example.net", "sid2")+`</items>`))
	want = ChatDisplayed{Chat: "bob@example.net", StanzaID: "sid2"}
	if got := waitEvent(t, ch); !reflect.DeepEqual(got, want) {
		t.Fatalf("got %#v, want %#v", got, want)
	}

	feed(t, c, pepMsg("bob@example.net", `<items `+node+`>`+item("carol@example.net", "sid3")+`</items>`))
	feed(t, c, pepMsg("", `<items `+node+`><item id="x@example.net"/></items>`))
	feed(t, c, pepMsg("", `<items `+node+`><item id="y@example.net"><displayed xmlns="`+nsMDS+`">`+
		`<stanza-id xmlns="urn:xmpp:sid:0" id="s1"/><stanza-id xmlns="urn:xmpp:sid:0" id="s2"/></displayed></item></items>`))
	feed(t, c, pepMsg("", `<items `+node+`><item id="z@example.net"><displayed xmlns="`+nsMDS+`"/></item></items>`))
	feed(t, c, pepMsg("", `<items `+node+`><item id="w@example.net"><foo xmlns="urn:x">`+
		`<stanza-id xmlns="urn:xmpp:sid:0" id="s3"/></foo></item></items>`))
	feed(t, c, pepMsg("", `<items `+node+`><retract id="bob@example.net"/></items>`))
	feed(t, c, pepMsg("", `<purge `+node+`/>`))
	noEvent(t, ch)
}

func mdsItems(items string) string {
	return `<pubsub xmlns="http://jabber.org/protocol/pubsub"><items node="` + nsMDS + `">` + items + `</items></pubsub>`
}

func fetchDisplayed(t *testing.T, c *Client, peer net.Conn, d *xml.Decoder, typ, payload string) ([]ChatDisplayed, error) {
	t.Helper()
	ch := async(func() ([]ChatDisplayed, error) { return c.DisplayedStates(context.Background()) })
	q := readIQ(t, d, `<items node="`+nsMDS+`"></items>`)
	replyIQ(t, peer, q, typ, payload)
	return wait(t, ch)
}

func TestXEP0490_4_4_CatchUp(t *testing.T) {
	t.Parallel()
	c, peer, d := servedClient(t, testConfig())
	got, err := fetchDisplayed(t, c, peer, d, "error",
		`<error type="cancel"><item-not-found xmlns="urn:ietf:params:xml:ns:xmpp-stanzas"/></error>`)
	if err != nil || got != nil {
		t.Fatalf("got %v, %v, want nil, nil", got, err)
	}

	c, peer, d = servedClient(t, testConfig())
	good := `<item id="bob@example.net"><displayed xmlns="` + nsMDS + `"><stanza-id xmlns="urn:xmpp:sid:0" id="sid1"/></displayed></item>`
	badID := `<item id="not a jid"/>`
	badPayload := `<item id="carol@example.net"/>`
	got, err = fetchDisplayed(t, c, peer, d, "result", mdsItems(good+badID+badPayload))
	if err != nil {
		t.Fatal(err)
	}
	want := []ChatDisplayed{{Chat: "bob@example.net", StanzaID: "sid1"}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v, want %+v", got, want)
	}
}
