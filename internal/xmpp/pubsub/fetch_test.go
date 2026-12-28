// SPDX-License-Identifier: AGPL-3.0-only

package pubsub_test

import (
	"context"
	"errors"
	"reflect"
	"testing"

	"github.com/confund0/siproxygo-lib/internal/xmpp/internal/xmpptest"
	"github.com/confund0/siproxygo-lib/internal/xmpp/pubsub"
	"github.com/confund0/siproxygo-lib/internal/xmpp/stanza"
)

func TestXEP0060_6_5_FetchWhitespace(t *testing.T) {
	cs := xmpptest.NewClientServer(replyWith(
		"\n<pubsub xmlns='http://jabber.org/protocol/pubsub'>\n<items node='n'>\n<item id='1'/><item id='2'/></items></pubsub>",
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

func pageReply(items, set string) string {
	return `<iq type="result"><pubsub xmlns='http://jabber.org/protocol/pubsub'><items node='n'>` +
		items + "</items>\n  " + set + "\n</pubsub></iq>"
}

func rsmSet(index, last, count string) string {
	s := `<set xmlns='http://jabber.org/protocol/rsm'>`
	if index != "" {
		s += `<first index='` + index + `'>f</first>`
	}
	if last != "" {
		s += `<last>` + last + `</last>`
	}
	if count != "" {
		s += `<count>` + count + `</count>`
	}
	return s + `</set>`
}

func fetchAll(t *testing.T, q pubsub.Query, replies ...string) ([]string, []string, error) {
	t.Helper()
	rec := &recorder{replies: replies}
	cs := xmpptest.NewClientServer(rec.option())
	defer cs.Close()
	iter := pubsub.Fetch(context.Background(), cs.Client, q)
	var ids []string
	for iter.Next() {
		id, _ := iter.Item()
		ids = append(ids, id)
	}
	err := iter.Err()
	if cerr := iter.Close(); cerr != nil {
		t.Errorf("unexpected error closing: %v", cerr)
	}
	return ids, rec.requests(), err
}

func TestXEP0060_6_5_4_FetchFollowsPages(t *testing.T) {
	ids, reqs, err := fetchAll(t, pubsub.Query{Node: "n"},
		pageReply(`<item id='1'/><item id='2'/>`, rsmSet("0", "2", "4")),
		pageReply(`<item id='3'/><item id='4'/>`, rsmSet("2", "4", "4")),
	)
	if err != nil {
		t.Errorf("unexpected error: %v", err)
	}
	if want := []string{"1", "2", "3", "4"}; !reflect.DeepEqual(ids, want) {
		t.Errorf("wrong ids: want=%q, got=%q", want, ids)
	}
	want := []string{
		"<pubsub xmlns='http://jabber.org/protocol/pubsub'><items node='n'></items></pubsub>",
		"<pubsub xmlns='http://jabber.org/protocol/pubsub'><items node='n'></items>" +
			"<set xmlns='http://jabber.org/protocol/rsm'><after>2</after></set></pubsub>",
	}
	if !reflect.DeepEqual(reqs, want) {
		t.Errorf("wrong requests:\nwant=%q\n got=%q", want, reqs)
	}
}

func TestXEP0060_6_5_4_FetchPageStops(t *testing.T) {
	two := `<item id='1'/><item id='2'/>`
	for _, tc := range []struct {
		name    string
		replies []string
		reqs    int
	}{
		{"no_set", []string{pageReply(two, ""), pageReply(two, "")}, 1},
		{"no_last", []string{pageReply(two, rsmSet("0", "", "9")), pageReply(two, "")}, 1},
		{"empty_page", []string{
			pageReply(two, rsmSet("", "2", "")),
			pageReply("", rsmSet("", "9", "")),
			pageReply(two, ""),
		}, 2},
		{"count_reached", []string{pageReply(two, rsmSet("0", "2", "2")), pageReply(two, "")}, 1},
		{"repeat", []string{
			pageReply(two, rsmSet("", "2", "")),
			pageReply(two, rsmSet("", "2", "")),
			pageReply(two, ""),
		}, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, reqs, err := fetchAll(t, pubsub.Query{Node: "n"}, tc.replies...)
			if err != nil {
				t.Errorf("unexpected error: %v", err)
			}
			if len(reqs) != tc.reqs {
				t.Errorf("wrong number of requests: want=%d, got=%d", tc.reqs, len(reqs))
			}
		})
	}
}

func TestXEP0060_6_5_4_FetchPageError(t *testing.T) {
	ids, reqs, err := fetchAll(t, pubsub.Query{Node: "n"},
		pageReply(`<item id='1'/><item id='2'/>`, rsmSet("0", "2", "4")),
		`<iq type="error"><error type="cancel"><item-not-found xmlns="urn:ietf:params:xml:ns:xmpp-stanzas"/></error></iq>`,
	)
	var se stanza.Error
	if !errors.As(err, &se) || se.Condition != stanza.ItemNotFound {
		t.Errorf("want an item-not-found error, got %v", err)
	}
	if len(reqs) != 2 || len(ids) != 2 {
		t.Errorf("want 2 requests and 2 ids, got %d and %q", len(reqs), ids)
	}
}

func TestXEP0060_6_5_4_NoPagesForItemOrMax(t *testing.T) {
	for _, q := range []pubsub.Query{{Node: "n", Item: "1"}, {Node: "n", MaxItems: 2}} {
		_, reqs, err := fetchAll(t, q,
			pageReply(`<item id='1'/><item id='2'/>`, rsmSet("0", "2", "4")),
			pageReply(`<item id='3'/><item id='4'/>`, rsmSet("2", "4", "4")),
		)
		if err != nil {
			t.Errorf("%+v: unexpected error: %v", q, err)
		}
		if len(reqs) != 1 {
			t.Errorf("%+v: want 1 request, got %d", q, len(reqs))
		}
	}
}

func TestXEP0060_6_5_4_FetchBadSetKeepsItems(t *testing.T) {
	ids, reqs, err := fetchAll(t, pubsub.Query{Node: "n"},
		pageReply(`<item id='1'/><item id='2'/>`, rsmSet("0", "2", "4")),
		pageReply(`<item id='3'/><item id='4'/>`, rsmSet("2", "4", "x")),
		pageReply(`<item id='5'/>`, ""),
	)
	if err != nil {
		t.Errorf("unexpected error: %v", err)
	}
	if want := []string{"1", "2", "3", "4"}; !reflect.DeepEqual(ids, want) || len(reqs) != 2 {
		t.Errorf("want ids %q in 2 requests, got %q in %d", want, ids, len(reqs))
	}
}
