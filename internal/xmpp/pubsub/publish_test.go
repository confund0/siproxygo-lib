// SPDX-License-Identifier: AGPL-3.0-only

package pubsub_test

import (
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"reflect"
	"strings"
	"sync"
	"testing"

	"github.com/confund0/siproxygo-lib/internal/xmpp/form"
	"github.com/confund0/siproxygo-lib/internal/xmpp/internal/attr"
	"github.com/confund0/siproxygo-lib/internal/xmpp/internal/xmpptest"
	"github.com/confund0/siproxygo-lib/internal/xmpp/pubsub"
	"github.com/confund0/siproxygo-lib/internal/xmpp/stanza"
	"mellium.im/xmlstream"
)

type recorder struct {
	mu      sync.Mutex
	reqs    []string
	replies []string
}

func (r *recorder) option() xmpptest.Option {
	return xmpptest.ServerHandlerFunc(func(e xmlstream.TokenReadEncoder, start *xml.StartElement) error {
		req, err := canon(xmlstream.Inner(e))
		if err != nil {
			return err
		}
		r.mu.Lock()
		reply := `<iq type="result"></iq>`
		if n := len(r.reqs); n < len(r.replies) {
			reply = r.replies[n]
		}
		r.reqs = append(r.reqs, req)
		r.mu.Unlock()
		_, id := attr.Get(start.Attr, "id")
		reply = strings.Replace(reply, "<iq ", `<iq id="`+id+`" `, 1)
		_, err = xmlstream.Copy(e, xml.NewDecoder(strings.NewReader(reply)))
		return err
	})
}

func (r *recorder) requests() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.reqs...)
}

func canon(r xml.TokenReader) (string, error) {
	var b strings.Builder
	var stack []string
	for {
		tok, err := r.Token()
		if err == io.EOF {
			return b.String(), nil
		}
		if err != nil {
			return "", err
		}
		switch tok := tok.(type) {
		case xml.StartElement:
			parent := ""
			if len(stack) > 0 {
				parent = stack[len(stack)-1]
			}
			b.WriteString("<" + tok.Name.Local)
			if tok.Name.Space != parent {
				fmt.Fprintf(&b, " xmlns='%s'", tok.Name.Space)
			}
			for _, a := range tok.Attr {
				if a.Name.Local != "xmlns" && a.Name.Space != "xmlns" {
					fmt.Fprintf(&b, " %s='%s'", a.Name.Local, a.Value)
				}
			}
			b.WriteString(">")
			stack = append(stack, tok.Name.Space)
		case xml.EndElement:
			b.WriteString("</" + tok.Name.Local + ">")
			stack = stack[:len(stack)-1]
		case xml.CharData:
			b.WriteString(strings.TrimSpace(string(tok)))
		}
	}
}

func payload(s string) xml.TokenReader { return xml.NewDecoder(strings.NewReader(s)) }

func TestXEP0060_7_1_1_PublishRequest(t *testing.T) {
	rec := &recorder{}
	cs := xmpptest.NewClientServer(rec.option())
	defer cs.Close()
	ctx := context.Background()
	if _, err := pubsub.Publish(ctx, cs.Client, "n", "i1", payload(`<x xmlns='urn:x'><y>v</y></x>`)); err != nil {
		t.Fatal(err)
	}
	if _, err := pubsub.Publish(ctx, cs.Client, "n", "", payload(`<x xmlns='urn:x'/>`)); err != nil {
		t.Fatal(err)
	}
	want := []string{
		"<pubsub xmlns='http://jabber.org/protocol/pubsub'><publish node='n'><item id='i1'>" +
			"<x xmlns='urn:x'><y>v</y></x></item></publish></pubsub>",
		"<pubsub xmlns='http://jabber.org/protocol/pubsub'><publish node='n'><item>" +
			"<x xmlns='urn:x'></x></item></publish></pubsub>",
	}
	if got := rec.requests(); !reflect.DeepEqual(got, want) {
		t.Errorf("wrong requests:\nwant=%q\n got=%q", want, got)
	}
}

func TestXEP0060_7_1_2_PublishReturnsServerID(t *testing.T) {
	rec := &recorder{replies: []string{
		`<iq type="result"><pubsub xmlns='http://jabber.org/protocol/pubsub'><publish node='n'><item id='srv1'/></publish></pubsub></iq>`,
	}}
	cs := xmpptest.NewClientServer(rec.option())
	defer cs.Close()
	id, err := pubsub.Publish(context.Background(), cs.Client, "n", "", payload(`<x xmlns='urn:x'/>`))
	if err != nil || id != "srv1" {
		t.Errorf("got %q, %v; want srv1", id, err)
	}
}

func TestXEP0060_7_1_5_PublishOptionsForm(t *testing.T) {
	rec := &recorder{}
	cs := xmpptest.NewClientServer(rec.option())
	defer cs.Close()
	opts := map[string]string{"pubsub#persist_items": "true", "pubsub#access_model": "open"}
	if _, err := pubsub.PublishOptsIQ(context.Background(), cs.Client, stanza.IQ{}, "n", "i", opts, payload(`<x xmlns='urn:x'/>`)); err != nil {
		t.Fatal(err)
	}
	want := []string{"<pubsub xmlns='http://jabber.org/protocol/pubsub'><publish node='n'><item id='i'><x xmlns='urn:x'></x></item></publish>" +
		"<publish-options><x xmlns='jabber:x:data' type='submit'>" +
		"<field type='hidden' var='FORM_TYPE'><value>http://jabber.org/protocol/pubsub#publish-options</value></field>" +
		"<field type='text-single' var='pubsub#access_model'><value>open</value></field>" +
		"<field type='text-single' var='pubsub#persist_items'><value>true</value></field>" +
		"</x></publish-options></pubsub>"}
	if got := rec.requests(); !reflect.DeepEqual(got, want) {
		t.Errorf("wrong request:\nwant=%q\n got=%q", want, got)
	}
}

func TestXEP0060_7_1_1_PublishBadItem(t *testing.T) {
	rec := &recorder{}
	cs := xmpptest.NewClientServer(rec.option())
	defer cs.Close()
	ctx := context.Background()
	for _, item := range []xml.TokenReader{nil, payload(""), payload("text<x xmlns='urn:x'/>"), payload("</x>")} {
		if _, err := pubsub.PublishOptsIQ(ctx, cs.Client, stanza.IQ{}, "n", "", nil, item); err == nil {
			t.Errorf("item %v: want an error", item)
		}
	}

	if _, err := pubsub.Publish(ctx, cs.Client, "n", "", payload("\n <x xmlns='urn:x'/>")); err != nil {
		t.Fatal(err)
	}
	if got := rec.requests(); len(got) != 1 {
		t.Errorf("want only the good request sent, got %q", got)
	}
}

func TestXEP0060_6_5_8_FetchItemByID(t *testing.T) {
	rec := &recorder{replies: []string{
		`<iq type="result"><pubsub xmlns='http://jabber.org/protocol/pubsub'><items node='n'><item id='i1'><x xmlns='urn:x'/></item></items></pubsub></iq>`,
	}}
	cs := xmpptest.NewClientServer(rec.option())
	defer cs.Close()
	iter := pubsub.Fetch(context.Background(), cs.Client, pubsub.Query{Node: "n", Item: "i1"})
	var ids []string
	for iter.Next() {
		id, _ := iter.Item()
		ids = append(ids, id)
	}
	if err := iter.Err(); err != nil {
		t.Error(err)
	}
	if err := iter.Close(); err != nil {
		t.Error(err)
	}
	want := []string{"<pubsub xmlns='http://jabber.org/protocol/pubsub'><items node='n'><item id='i1'></item></items></pubsub>"}
	if got := rec.requests(); !reflect.DeepEqual(got, want) {
		t.Errorf("wrong request:\nwant=%q\n got=%q", want, got)
	}
	if len(ids) != 1 || ids[0] != "i1" {
		t.Errorf("got ids %q, want [i1]", ids)
	}
}

func TestXEP0060_6_5_FetchSkipsNonItem(t *testing.T) {
	cs := xmpptest.NewClientServer(replyWith(
		`<pubsub xmlns='http://jabber.org/protocol/pubsub'><items node='n'><foo/><item id='1'/><bar/><baz/><item id='2'/><qux/></items></pubsub>`,
	))
	defer cs.Close()
	iter := pubsub.Fetch(context.Background(), cs.Client, pubsub.Query{Node: "n"})
	var got []string
	for iter.Next() {
		id, _ := iter.Item()
		got = append(got, id)
	}
	if err := iter.Err(); err != nil {
		t.Errorf("unexpected error: %v", err)
	}
	if err := iter.Close(); err != nil {
		t.Errorf("unexpected error closing: %v", err)
	}
	if len(got) != 2 || got[0] != "1" || got[1] != "2" {
		t.Errorf("wrong ids: want=[1 2], got=%q", got)
	}
}

func TestXEP0060_7_2_1_RetractRequest(t *testing.T) {
	rec := &recorder{}
	cs := xmpptest.NewClientServer(rec.option())
	defer cs.Close()
	if err := pubsub.Retract(context.Background(), cs.Client, "n", "i1", true); err != nil {
		t.Fatal(err)
	}
	want := []string{"<pubsub xmlns='http://jabber.org/protocol/pubsub'><retract node='n' notify='true'><item id='i1'></item></retract></pubsub>"}
	if got := rec.requests(); !reflect.DeepEqual(got, want) {
		t.Errorf("wrong request:\nwant=%q\n got=%q", want, got)
	}
}

func TestXEP0060_8_4_1_DeleteRequest(t *testing.T) {
	rec := &recorder{}
	cs := xmpptest.NewClientServer(rec.option())
	defer cs.Close()
	ctx := context.Background()
	if err := pubsub.DeleteIQ(ctx, cs.Client, stanza.IQ{}, "n", ""); err != nil {
		t.Fatal(err)
	}
	if err := pubsub.Delete(ctx, cs.Client, "n", "xmpp:a@b?;node=c"); err != nil {
		t.Fatal(err)
	}
	want := []string{
		"<pubsub xmlns='http://jabber.org/protocol/pubsub#owner'><delete node='n'></delete></pubsub>",
		"<pubsub xmlns='http://jabber.org/protocol/pubsub#owner'><delete node='n'><redirect uri='xmpp:a@b?;node=c'></redirect></delete></pubsub>",
	}
	if got := rec.requests(); !reflect.DeepEqual(got, want) {
		t.Errorf("wrong requests:\nwant=%q\n got=%q", want, got)
	}
}

const configForm = `<iq type="result"><pubsub xmlns='http://jabber.org/protocol/pubsub#owner'><configure node='n'>` +
	`<x xmlns='jabber:x:data' type='form'>` +
	`<field var='FORM_TYPE' type='hidden'><value>http://jabber.org/protocol/pubsub#node_config</value></field>` +
	`<field var='pubsub#persist_items' type='boolean'><value>0</value></field>` +
	`<field var='pubsub#access_model' type='list-single'><value>presence</value></field>` +
	`<field var='pubsub#roster_groups_allowed' type='list-multi'/>` +
	`<field var='pubsub#publisher' type='jid-single'/>` +
	`%s</x></configure></pubsub></iq>`

func TestXEP0060_8_2_4_ReconfigureSubmitsForm(t *testing.T) {
	ctx := context.Background()
	getReq := "<pubsub xmlns='http://jabber.org/protocol/pubsub#owner'><configure node='n'></configure></pubsub>"

	t.Run("set", func(t *testing.T) {
		rec := &recorder{replies: []string{fmt.Sprintf(configForm, "")}}
		cs := xmpptest.NewClientServer(rec.option())
		defer cs.Close()
		opts := map[string]string{"pubsub#persist_items": "1", "pubsub#access_model": "open", "pubsub#publisher": "a@example.net"}
		if err := pubsub.ReconfigureIQ(ctx, cs.Client, stanza.IQ{}, "n", opts); err != nil {
			t.Fatal(err)
		}
		want := []string{getReq, "<pubsub xmlns='http://jabber.org/protocol/pubsub#owner'><configure node='n'>" +
			"<x xmlns='jabber:x:data' type='submit'>" +
			"<field type='hidden' var='FORM_TYPE'><value>http://jabber.org/protocol/pubsub#node_config</value></field>" +
			"<field type='boolean' var='pubsub#persist_items'><value>true</value></field>" +
			"<field type='list-single' var='pubsub#access_model'><value>open</value></field>" +
			"<field type='jid-single' var='pubsub#publisher'><value>a@example.net</value></field>" +
			"</x></configure></pubsub>"}
		if got := rec.requests(); !reflect.DeepEqual(got, want) {
			t.Errorf("wrong requests:\nwant=%q\n got=%q", want, got)
		}
	})

	for name, tc := range map[string]struct {
		opts  map[string]string
		extra string
	}{
		"missing field":    {opts: map[string]string{"pubsub#nope": "1"}},
		"bad boolean":      {opts: map[string]string{"pubsub#persist_items": "yes"}},
		"multi field":      {opts: map[string]string{"pubsub#roster_groups_allowed": "g"}},
		"bad jid":          {opts: map[string]string{"pubsub#publisher": "@example.net"}},
		"missing required": {opts: map[string]string{"pubsub#access_model": "open"}, extra: `<field var='r' type='text-single'><required/></field>`},
	} {
		t.Run(name, func(t *testing.T) {
			f := fmt.Sprintf(configForm, tc.extra)
			rec := &recorder{replies: []string{f, f}}
			cs := xmpptest.NewClientServer(rec.option())
			defer cs.Close()
			if err := pubsub.ReconfigureIQ(ctx, cs.Client, stanza.IQ{}, "n", tc.opts); err == nil {
				t.Error("want an error")
			}

			if _, err := pubsub.GetConfig(ctx, cs.Client, "n"); err != nil {
				t.Fatal(err)
			}
			if got, want := rec.requests(), []string{getReq, getReq}; !reflect.DeepEqual(got, want) {
				t.Errorf("wrong requests:\nwant=%q\n got=%q", want, got)
			}
		})
	}

	t.Run("create missing required", func(t *testing.T) {
		rec := &recorder{}
		cs := xmpptest.NewClientServer(rec.option())
		defer cs.Close()
		err := pubsub.CreateNode(ctx, cs.Client, "n", form.New(form.Text("r", form.Required)))
		if err == nil || errors.As(err, new(stanza.Error)) {
			t.Errorf("got %v, want a local error", err)
		}
		if err := pubsub.SetConfig(ctx, cs.Client, "n", form.New(form.Text("r", form.Required))); err == nil {
			t.Error("set config: want an error")
		}
		if got := rec.requests(); len(got) != 0 {
			t.Errorf("want nothing sent, got %q", got)
		}
	})
}
