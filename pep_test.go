// SPDX-License-Identifier: AGPL-3.0-only

package bisat

import (
	"context"
	"encoding/xml"
	"errors"
	"io"
	"net"
	"reflect"
	"strings"
	"testing"
	"time"
)

type peerIQ struct {
	ID    string `xml:"id,attr"`
	Type  string `xml:"type,attr"`
	To    string `xml:"to,attr"`
	Inner string `xml:",innerxml"`
}

func readIQ(t *testing.T, d *xml.Decoder, want string) peerIQ {
	t.Helper()
	var q peerIQ
	if err := d.Decode(&q); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(q.Inner, want) {
		t.Fatalf("got IQ %s, want one with %s", q.Inner, want)
	}
	return q
}

func replyIQ(t *testing.T, peer net.Conn, q peerIQ, typ, payload string) {
	t.Helper()
	from := ""
	if q.To != "" {
		from = ` from="` + q.To + `"`
	}
	if _, err := io.WriteString(peer, `<iq xmlns="jabber:client" type="`+typ+`" id="`+q.ID+`"`+from+`>`+payload+`</iq>`); err != nil {
		t.Fatal(err)
	}
}

type result[T any] struct {
	v   T
	err error
}

func async[T any](f func() (T, error)) <-chan result[T] {
	ch := make(chan result[T], 1)
	go func() {
		v, err := f()
		ch <- result[T]{v, err}
	}()
	return ch
}

func wait[T any](t *testing.T, ch <-chan result[T]) (T, error) {
	t.Helper()
	select {
	case r := <-ch:
		return r.v, r.err
	case <-time.After(2 * time.Second):
		t.Fatal("no result after 2s")
	}
	panic("unreachable")
}

func ownDisco(features ...string) string {
	s := `<query xmlns="http://jabber.org/protocol/disco#info"><identity category="account" type="registered"/><identity category="pubsub" type="pep"/>`
	for _, f := range features {
		s += `<feature var="` + f + `"/>`
	}
	return s + `</query>`
}

const nsPublishOptions = "http://jabber.org/protocol/pubsub#publish-options"

func TestXEP0163_6_1_PublishOptionsChecked(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	opts := map[string]string{"pubsub#access_model": "open"}
	c, peer, d := servedClient(t, testConfig())
	publish := func(opts map[string]string) <-chan result[string] {
		return async(func() (string, error) { return c.publishPEP(ctx, "n", "i", "<x xmlns='urn:x'/>", opts) })
	}

	ch := publish(opts)
	q := readIQ(t, d, "http://jabber.org/protocol/disco#info")
	if q.To != "alice@example.net" {
		t.Errorf("disco went to %q, want alice@example.net", q.To)
	}
	replyIQ(t, peer, q, "result", ownDisco())
	if _, err := wait(t, ch); !errors.Is(err, ErrNotSupported) {
		t.Fatalf("got %v, want ErrNotSupported", err)
	}

	if _, err := wait(t, publish(opts)); !errors.Is(err, ErrNotSupported) {
		t.Fatalf("second publish: got %v, want ErrNotSupported", err)
	}
	ch = publish(nil)
	q = readIQ(t, d, `<publish node="n">`)
	if strings.Contains(q.Inner, "publish-options") {
		t.Errorf("publish without opts sent publish-options: %s", q.Inner)
	}
	replyIQ(t, peer, q, "result", "")
	if id, err := wait(t, ch); err != nil || id != "i" {
		t.Fatalf("publish without opts: got %q, %v; want i", id, err)
	}

	c2, peer2, d2 := servedClient(t, testConfig())
	ch = async(func() (string, error) { return c2.publishPEP(ctx, "n", "", "<x xmlns='urn:x'/>", nil) })
	q = readIQ(t, d2, "http://jabber.org/protocol/disco#info")
	replyIQ(t, peer2, q, "result", `<query xmlns="http://jabber.org/protocol/disco#info"><identity category="account" type="registered"/></query>`)
	if _, err := wait(t, ch); !errors.Is(err, ErrNotSupported) {
		t.Fatalf("no pep: got %v, want ErrNotSupported", err)
	}
}

func TestXEP0060_7_1_5_PreconditionNotMetRetry(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	precondition := `<error type="cancel"><conflict xmlns="urn:ietf:params:xml:ns:xmpp-stanzas"/>` +
		`<precondition-not-met xmlns="http://jabber.org/protocol/pubsub#errors"/></error>`
	config := `<pubsub xmlns="http://jabber.org/protocol/pubsub#owner"><configure node="n"><x xmlns="jabber:x:data" type="form">` +
		`<field var="FORM_TYPE" type="hidden"><value>http://jabber.org/protocol/pubsub#node_config</value></field>` +
		`<field var="pubsub#access_model" type="list-single"><value>open</value></field></x></configure></pubsub>`
	for _, second := range []string{"result", "error"} {
		t.Run(second, func(t *testing.T) {
			c, peer, d := servedClient(t, testConfig())
			opts := map[string]string{"pubsub#access_model": "whitelist"}
			ch := async(func() (string, error) { return c.publishPEP(ctx, "n", "i", "<x xmlns='urn:x'/>", opts) })
			replyIQ(t, peer, readIQ(t, d, "disco#info"), "result", ownDisco(nsPublishOptions))
			replyIQ(t, peer, readIQ(t, d, nsPublishOptions), "error", precondition)
			replyIQ(t, peer, readIQ(t, d, `<configure node="n"></configure>`), "result", config)
			replyIQ(t, peer, readIQ(t, d, "<value>whitelist</value>"), "result", "")
			q := readIQ(t, d, nsPublishOptions)
			if second == "result" {
				replyIQ(t, peer, q, "result", "")
				if id, err := wait(t, ch); err != nil || id != "i" {
					t.Fatalf("got %q, %v; want i", id, err)
				}
				return
			}
			replyIQ(t, peer, q, "error", precondition)
			_, err := wait(t, ch)
			var se *StanzaError
			if !errors.As(err, &se) || se.Condition != "conflict" {
				t.Fatalf("got %v, want a conflict StanzaError", err)
			}

			ch2 := async(func() (struct{}, error) { return struct{}{}, c.retractPEP(ctx, "n", "i") })
			replyIQ(t, peer, readIQ(t, d, `<retract node="n" notify="true"><item id="i"></item></retract>`), "result", "")
			if _, err := wait(t, ch2); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestXEP0163_PublishPEPBadPayload(t *testing.T) {
	t.Parallel()
	c, _, _ := servedClient(t, testConfig())
	for _, p := range []string{"", " ", "text", "<a/><b/>", "<a>", "<a/>tail", "<!-- c --><a/>", "<a></b>"} {

		ch := async(func() (string, error) { return c.publishPEP(context.Background(), "n", "", p, nil) })
		if _, err := wait(t, ch); err == nil || errors.Is(err, ErrNotSupported) {
			t.Errorf("payload %q: got %v, want a payload error", p, err)
		}
	}
}

func TestXEP0060_6_5_PEPItemsPayload(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	c, peer, d := servedClient(t, testConfig())
	ch := async(func() ([]pepItem, error) { return c.pepItems(ctx, "bob@example.net", "n", "", 0) })
	q := readIQ(t, d, `<items node="n"></items>`)
	if q.To != "bob@example.net" {
		t.Errorf("items went to %q, want bob@example.net", q.To)
	}
	replyIQ(t, peer, q, "result", `<pubsub xmlns="http://jabber.org/protocol/pubsub"><items node="n">`+
		`<item id="1"> <x xmlns="urn:x" a="1"><y>v</y></x> </item><item id="2"/>`+
		`<item id="3"><x xmlns="urn:x"><y xmlns=""><z/></y></x></item></items></pubsub>`)
	got, err := wait(t, ch)
	want := []pepItem{{ID: "1", Payload: `<x xmlns="urn:x" a="1"><y xmlns="urn:x">v</y></x>`}, {ID: "2"},
		{ID: "3", Payload: `<x xmlns="urn:x"><y xmlns=""><z></z></y></x>`}}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("got %q, %v; want %q", got, err, want)
	}

	ch = async(func() ([]pepItem, error) { return c.pepItems(ctx, "", "n", "1", 0) })
	q = readIQ(t, d, `<items node="n"><item id="1"></item></items>`)
	if q.To != "" {
		t.Errorf("items went to %q, want no to", q.To)
	}
	replyIQ(t, peer, q, "result", `<pubsub xmlns="http://jabber.org/protocol/pubsub"><items node="n"/></pubsub>`)
	if got, err := wait(t, ch); err != nil || len(got) != 0 {
		t.Fatalf("got %q, %v; want no items", got, err)
	}
}

func TestXEP0060_6_5_4_PEPItemsPages(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	c, peer, d := servedClient(t, testConfig())
	ch := async(func() ([]pepItem, error) { return c.pepItems(ctx, "", "n", "", 0) })
	replyIQ(t, peer, readIQ(t, d, `<items node="n"></items></pubsub>`), "result",
		`<pubsub xmlns="http://jabber.org/protocol/pubsub"><items node="n">`+
			`<item id="1"><x xmlns="urn:x">1</x></item><item id="2"><x xmlns="urn:x">2</x></item></items>`+
			`<set xmlns="http://jabber.org/protocol/rsm"><first index="0">1</first><last>2</last><count>3</count></set></pubsub>`)
	replyIQ(t, peer, readIQ(t, d, `<after>2</after>`), "result",
		`<pubsub xmlns="http://jabber.org/protocol/pubsub"><items node="n">`+
			`<item id="3"><x xmlns="urn:x">3</x></item></items>`+
			`<set xmlns="http://jabber.org/protocol/rsm"><first index="2">3</first><last>3</last><count>3</count></set></pubsub>`)
	got, err := wait(t, ch)
	want := []pepItem{{ID: "1", Payload: `<x xmlns="urn:x">1</x>`}, {ID: "2", Payload: `<x xmlns="urn:x">2</x>`},
		{ID: "3", Payload: `<x xmlns="urn:x">3</x>`}}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("got %q, %v; want %q", got, err, want)
	}
}

func TestXEP0060_8_4_1_DeletePEPNode(t *testing.T) {
	t.Parallel()
	c, peer, d := servedClient(t, testConfig())
	ch := async(func() (struct{}, error) { return struct{}{}, c.deletePEPNode(context.Background(), "n") })
	q := readIQ(t, d, `<pubsub xmlns="http://jabber.org/protocol/pubsub#owner"><delete node="n">`)
	if q.Type != "set" || q.To != "" {
		t.Errorf("got IQ type %q to %q, want set with no to", q.Type, q.To)
	}
	replyIQ(t, peer, q, "result", "")
	if _, err := wait(t, ch); err != nil {
		t.Fatal(err)
	}
}

func TestXEP0060_8_4_3_2_DeletePEPNodeMissing(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	c, peer, d := servedClient(t, testConfig())
	errReply := func(cond string) string {
		return `<error type="cancel"><` + cond + ` xmlns="urn:ietf:params:xml:ns:xmpp-stanzas"/></error>`
	}
	ch := async(func() (struct{}, error) { return struct{}{}, c.deletePEPNode(ctx, "n") })
	replyIQ(t, peer, readIQ(t, d, `<delete node="n">`), "error", errReply("item-not-found"))
	if _, err := wait(t, ch); err != nil {
		t.Fatalf("item-not-found: got %v, want nil", err)
	}
	ch = async(func() (struct{}, error) { return struct{}{}, c.deletePEPNode(ctx, "n") })
	replyIQ(t, peer, readIQ(t, d, `<delete node="n">`), "error", errReply("forbidden"))
	_, err := wait(t, ch)
	var se *StanzaError
	if !errors.As(err, &se) || se.Condition != "forbidden" {
		t.Fatalf("got %v, want a forbidden StanzaError", err)
	}
}
