// Copyright 2021 The Mellium Contributors.
// Use of this source code is governed by the BSD 2-clause
// license that can be found in the LICENSE file.

package blocklist_test

import (
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"log/slog"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"github.com/confund0/siproxygo-lib/internal/xmpp/blocklist"
	"github.com/confund0/siproxygo-lib/internal/xmpp/internal/xmpptest"
	"github.com/confund0/siproxygo-lib/internal/xmpp/jid"
	"github.com/confund0/siproxygo-lib/internal/xmpp/mux"
	"github.com/confund0/siproxygo-lib/internal/xmpp/stanza"
	"mellium.im/xmlstream"
)

var matchTestCases = [...]struct {
	j1, j2 jid.JID
	result bool
}{

	0: {j1: jid.MustParse("user@domain/resource"), j2: jid.MustParse("user@domain/resource"), result: true},
	1: {j1: jid.MustParse("otheruser@domain/resource"), j2: jid.MustParse("user@domain/resource"), result: false},
	2: {j1: jid.MustParse("user@otherdomain/resource"), j2: jid.MustParse("user@domain/resource"), result: false},
	3: {j1: jid.MustParse("user@domain/otherresource"), j2: jid.MustParse("user@domain/resource"), result: false},
	4: {j1: jid.MustParse("otherdomain/resource"), j2: jid.MustParse("user@domain/resource"), result: false},
	5: {j1: jid.MustParse("user@domain"), j2: jid.MustParse("user@domain/resource"), result: false},
	6: {j1: jid.MustParse("domain"), j2: jid.MustParse("user@domain/resource"), result: false},

	7:  {j1: jid.MustParse("user@domain"), j2: jid.MustParse("user@domain"), result: true},
	8:  {j1: jid.MustParse("user@domain/res"), j2: jid.MustParse("user@domain"), result: true},
	9:  {j1: jid.MustParse("domain"), j2: jid.MustParse("user@domain"), result: false},
	10: {j1: jid.MustParse("domain/res"), j2: jid.MustParse("user@domain"), result: false},
	11: {j1: jid.MustParse("otheruser@domain"), j2: jid.MustParse("user@domain"), result: false},

	12: {j1: jid.MustParse("domain/resource"), j2: jid.MustParse("domain/resource"), result: true},
	13: {j1: jid.MustParse("user@domain/resource"), j2: jid.MustParse("domain/resource"), result: true},
	14: {j1: jid.MustParse("domain"), j2: jid.MustParse("domain/resource"), result: false},
	15: {j1: jid.MustParse("user@domain"), j2: jid.MustParse("domain/resource"), result: false},
	16: {j1: jid.MustParse("otherdomain/resource"), j2: jid.MustParse("domain/resource"), result: false},
	17: {j1: jid.MustParse("domain/otherresource"), j2: jid.MustParse("domain/resource"), result: false},

	18: {j1: jid.MustParse("domain"), j2: jid.MustParse("domain"), result: true},
	19: {j1: jid.MustParse("domain/resource"), j2: jid.MustParse("domain"), result: true},
	20: {j1: jid.MustParse("user@domain"), j2: jid.MustParse("domain"), result: true},
	21: {j1: jid.MustParse("user@domain/resource"), j2: jid.MustParse("domain"), result: true},
	22: {j1: jid.MustParse("otherdomain"), j2: jid.MustParse("domain"), result: false},
	23: {j1: jid.MustParse("user@otherdomain"), j2: jid.MustParse("domain"), result: false},
	24: {j1: jid.MustParse("user@otherdomain/res"), j2: jid.MustParse("domain"), result: false},
	25: {j1: jid.MustParse("otherdomain/res"), j2: jid.MustParse("domain"), result: false},
}

func TestMatch(t *testing.T) {
	for i, tc := range matchTestCases {
		t.Run(strconv.Itoa(i), func(t *testing.T) {
			result := blocklist.Match(tc.j1, tc.j2)
			if tc.result != result {
				t.Errorf("unexpected result: got=%t, want=%t", result, tc.result)
			}
		})
	}
}

var testCases = [...]struct {
	items []jid.JID
	err   error
}{
	0: {},
	1: {
		items: []jid.JID{
			jid.MustParse("juliet@example.com"),
			jid.MustParse("benvolio@example.org"),
		},
	},
}

func TestFetch(t *testing.T) {
	var IQ = stanza.IQ{ID: "123"}
	for i, tc := range testCases {
		t.Run(strconv.Itoa(i), func(t *testing.T) {
			var list []blocklist.Item
			h := blocklist.Handler{
				Block: func(i blocklist.Item) {
					list = append(list, i)
				},
				Unblock: func(j jid.JID) {
					b := list[:0]
					for _, x := range list {
						if !j.Equal(x.JID) {
							b = append(b, x)
						}
					}
					list = b
				},
				UnblockAll: func() {
					list = list[:0]
				},
				List: func(j chan<- jid.JID) {
					for _, b := range list {
						j <- b.JID
					}
				},
			}
			m := mux.New(stanza.NSClient, blocklist.Handle(h))
			cs := xmpptest.NewClientServer(xmpptest.ServerHandler(m))

			var err error
			if len(tc.items) > 0 {
				err = blocklist.AddIQ(context.Background(), IQ, cs.Client, tc.items...)
				if err != nil {
					t.Fatalf("error setting the blocklist: %v", err)
				}
			}

			iter := blocklist.FetchIQ(context.Background(), IQ, cs.Client)
			items := make([]jid.JID, 0, len(tc.items))
			for iter.Next() {
				items = append(items, iter.JID())
			}
			if err := iter.Err(); err != tc.err {
				t.Errorf("wrong error after iter: want=%v, got=%v", tc.err, err)
			}
			iter.Close()

			if len(tc.items) == 0 {
				tc.items = make([]jid.JID, 0)
			}

			if !reflect.DeepEqual(items, tc.items) {
				t.Errorf("wrong items:\nwant=\n%+v,\ngot=\n%+v", tc.items, items)
			}

			if len(tc.items) > 0 {
				err = blocklist.RemoveIQ(context.Background(), IQ, cs.Client, tc.items[0])
				if err != nil {
					t.Errorf("error removing first blocklist item: %v", err)
				}
				listJIDs := make([]jid.JID, 0, len(list))
				for _, b := range list {
					listJIDs = append(listJIDs, b.JID)
				}
				if !reflect.DeepEqual(listJIDs, tc.items[1:]) {
					t.Errorf("wrong items after removing %s:\nwant=\n%+v,\ngot=\n%+v", tc.items[0], tc.items[1:], list)
				}
			}

			err = blocklist.RemoveAll(context.Background(), cs.Client)
			if err != nil {
				t.Errorf("error removing remaining blocklist items: %v", err)
			}
			if len(list) > 0 {
				t.Errorf("failed to remove remaining items")
			}

			if len(tc.items) == 0 {
				return
			}
			var blockItems []blocklist.Item
			for _, item := range tc.items {
				blockItems = append(blockItems, blocklist.Item{
					JID:    item,
					Reason: blocklist.ReasonSpam,
					StanzaIDs: []stanza.ID{
						{
							XMLName: xml.Name{Space: stanza.NSSid, Local: "stanza-id"},
							ID:      "someomesome",
							By:      jid.MustParse("user@domain/resource"),
						},
					},
					Text:         "Never came trouble to my house like this.",
					Lang:         "en",
					ReportOrigin: true,
					ThirdParty:   true,
				})
			}
			err = blocklist.ReportIQ(context.Background(), IQ, cs.Client, blockItems...)
			if err != nil {
				t.Fatalf("error reporting jids: %v", err)
			}
			if !reflect.DeepEqual(blockItems, list) {
				t.Errorf("wrong list:\nwant=\n%v,\ngot=\n%v", blockItems, list)
			}
		})
	}
}

func TestFetchNoStart(t *testing.T) {
	cs := xmpptest.NewClientServer(
		xmpptest.ServerHandlerFunc(func(e xmlstream.TokenReadEncoder, start *xml.StartElement) error {
			const resp = `<iq id="123" type="result"><blocklist xmlns='urn:xmpp:blocklist'></blocklist></iq>`
			_, err := xmlstream.Copy(e, xml.NewDecoder(strings.NewReader(resp)))
			return err
		}),
	)
	iter := blocklist.FetchIQ(context.Background(), stanza.IQ{ID: "123"}, cs.Client)
	for iter.Next() {

	}
	if err := iter.Err(); err != nil {
		t.Errorf("Wrong error after iter: want=nil, got=%q", err)
	}
	iter.Close()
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
	iter := blocklist.Fetch(context.Background(), s)
	if iter.Next() {
		t.Errorf("expected false from call to next")
	}
	if err := iter.Close(); err != nil {
		t.Errorf("got unexpected error closing iter: %v", err)
	}
}

func TestXEP0191_3_3_PushFromOtherIgnored(t *testing.T) {
	var called bool
	h := blocklist.Handler{
		Block:      func(blocklist.Item) { called = true },
		Unblock:    func(jid.JID) { called = true },
		UnblockAll: func() { called = true },
		List:       func(chan<- jid.JID) { called = true },
	}
	m := mux.New(stanza.NSClient, blocklist.Handle(h))
	wait := make(chan struct{})
	cs := xmpptest.NewClientServer(
		xmpptest.ClientHandler(xmpptest.NotifyingHandler{
			C:     wait,
			Inner: m,
		}),
		xmpptest.ClientJID(jid.MustParse(`romeo@montague.example`)),
	)
	defer cs.Close()
	for _, push := range []string{
		`<iq xmlns='jabber:client' id='b1' from='tybalt@capulet.example/home' to='romeo@montague.example/garden' type='set'><block xmlns='urn:xmpp:blocking'><item jid='juliet@capulet.example'/></block></iq>`,
		`<iq xmlns='jabber:client' id='b2' from='tybalt@capulet.example/home' to='romeo@montague.example/garden' type='set'><unblock xmlns='urn:xmpp:blocking'/></iq>`,
		`<iq xmlns='jabber:client' id='b3' from='tybalt@capulet.example/home' to='romeo@montague.example/garden' type='get'><blocklist xmlns='urn:xmpp:blocking'/></iq>`,
	} {
		if err := cs.Server.Send(context.Background(), xml.NewDecoder(strings.NewReader(push))); err != nil {
			t.Fatalf("failed to send push: %v", err)
		}
		<-wait
	}
	if called {
		t.Error("blocklist handler called for a stanza from another entity")
	}
}

func checkErrorReturned(t *testing.T, call func(*xmpptest.ClientServer) error) {
	t.Helper()
	cs := xmpptest.NewClientServer(
		xmpptest.ServerHandlerFunc(func(e xmlstream.TokenReadEncoder, start *xml.StartElement) error {
			const resp = `<iq id="123" type="error"><error type="cancel"><not-allowed xmlns="urn:ietf:params:xml:ns:xmpp-stanzas"/></error></iq>`
			_, err := xmlstream.Copy(e, xml.NewDecoder(strings.NewReader(resp)))
			return err
		}),
	)
	defer cs.Close()
	err := call(cs)
	var stanzaErr stanza.Error
	if !errors.As(err, &stanzaErr) || stanzaErr.Condition != stanza.NotAllowed {
		t.Errorf("wrong error: want=not-allowed, got=%v", err)
	}
}

var errIQ = stanza.IQ{ID: "123"}

func TestXEP0191_3_3_AddErrorReturned(t *testing.T) {
	checkErrorReturned(t, func(cs *xmpptest.ClientServer) error {
		return blocklist.AddIQ(context.Background(), errIQ, cs.Client, jid.MustParse("romeo@example.net"))
	})
}

func TestXEP0191_3_4_RemoveErrorReturned(t *testing.T) {
	checkErrorReturned(t, func(cs *xmpptest.ClientServer) error {
		return blocklist.RemoveIQ(context.Background(), errIQ, cs.Client, jid.MustParse("romeo@example.net"))
	})
}

func TestXEP0191_3_3_ReportErrorReturned(t *testing.T) {
	checkErrorReturned(t, func(cs *xmpptest.ClientServer) error {
		return blocklist.ReportIQ(context.Background(), errIQ, cs.Client, blocklist.Item{JID: jid.MustParse("romeo@example.net")})
	})
}

func pushLog(t *testing.T, push string) string {
	t.Helper()
	var buf bytes.Buffer
	h := blocklist.Handler{
		UnblockAll: func() {},
		Logger:     slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug})),
	}
	m := mux.New(stanza.NSClient, blocklist.Handle(h))
	wait := make(chan struct{})
	cs := xmpptest.NewClientServer(
		xmpptest.ClientHandler(xmpptest.NotifyingHandler{
			C:     wait,
			Inner: m,
		}),
		xmpptest.ClientJID(jid.MustParse(`romeo@montague.example`)),
	)
	defer cs.Close()
	if err := cs.Server.Send(context.Background(), xml.NewDecoder(strings.NewReader(push))); err != nil {
		t.Fatalf("failed to send push: %v", err)
	}
	<-wait
	return buf.String()
}

func TestBlocklistLog_PushIgnored(t *testing.T) {
	log := pushLog(t, `<iq xmlns='jabber:client' id='b1' from='tybalt@capulet.example/home' to='romeo@montague.example/garden' type='set'><block xmlns='urn:xmpp:blocking'><item jid='juliet@capulet.example'/></block></iq>`)
	if want := "event=blocklist_push_ignored from=tybalt@capulet.example/home"; !strings.Contains(log, want) {
		t.Errorf("want %q in log: %s", want, log)
	}
}

func TestBlocklistLog_ItemSkipped(t *testing.T) {
	log := pushLog(t, `<iq xmlns='jabber:client' id='b2' from='romeo@montague.example' to='romeo@montague.example/garden' type='set'><block xmlns='urn:xmpp:blocking'><item jid='@capulet.example'/></block></iq>`)
	if !strings.Contains(log, "event=blocklist_item_skipped err=") {
		t.Errorf("want blocklist_item_skipped in log: %s", log)
	}
}

func TestBlocklistLog_UnblockAll(t *testing.T) {
	log := pushLog(t, `<iq xmlns='jabber:client' id='u1' from='romeo@montague.example' to='romeo@montague.example/garden' type='set'><unblock xmlns='urn:xmpp:blocking'/></iq>`)
	if !strings.Contains(log, "event=blocklist_unblock_all") {
		t.Errorf("want blocklist_unblock_all in log: %s", log)
	}
}

func TestXEP0191_3_4_RemoveNoJID(t *testing.T) {
	var called bool
	cs := xmpptest.NewClientServer(
		xmpptest.ServerHandlerFunc(func(xmlstream.TokenReadEncoder, *xml.StartElement) error {
			called = true
			return nil
		}),
	)
	defer cs.Close()
	if err := blocklist.RemoveIQ(context.Background(), stanza.IQ{ID: "123"}, cs.Client); err == nil {
		t.Error("want an error for RemoveIQ with no JID")
	}
	if called {
		t.Error("server got a stanza for RemoveIQ with no JID")
	}
}

func TestXEP0191_3_5_RemoveAll(t *testing.T) {
	var inner string
	cs := xmpptest.NewClientServer(
		xmpptest.ServerHandlerFunc(func(e xmlstream.TokenReadEncoder, start *xml.StartElement) error {
			var b strings.Builder
			enc := xml.NewEncoder(&b)
			if err := enc.EncodeToken(*start); err != nil {
				return err
			}
			if _, err := xmlstream.Copy(enc, e); err != nil {
				return err
			}
			if err := enc.Flush(); err != nil {
				return err
			}
			inner = b.String()
			var id string
			for _, a := range start.Attr {
				if a.Name.Local == "id" {
					id = a.Value
				}
			}
			resp := `<iq id="` + id + `" type="result"/>`
			_, err := xmlstream.Copy(e, xml.NewDecoder(strings.NewReader(resp)))
			return err
		}),
	)
	defer cs.Close()
	if err := blocklist.RemoveAll(context.Background(), cs.Client); err != nil {
		t.Fatalf("RemoveAll: %v", err)
	}
	if !strings.Contains(inner, `<unblock xmlns="urn:xmpp:blocking"`) || strings.Contains(inner, "<item") {
		t.Errorf("RemoveAll payload %q, want an empty unblock", inner)
	}
}

func TestXEP0191_3_2_IterSkipsBadItems(t *testing.T) {
	cs := xmpptest.NewClientServer(
		xmpptest.ServerHandlerFunc(func(e xmlstream.TokenReadEncoder, start *xml.StartElement) error {
			const resp = `<iq id="123" type="result"><blocklist xmlns='urn:xmpp:blocking'>` +
				`<item jid="good1@example.net"/><item/><item jid="@bad"/><item jid="good2@example.net"/>` +
				`</blocklist></iq>`
			_, err := xmlstream.Copy(e, xml.NewDecoder(strings.NewReader(resp)))
			return err
		}),
	)
	defer cs.Close()
	iter := blocklist.FetchIQ(context.Background(), stanza.IQ{ID: "123"}, cs.Client)
	var got []string
	for iter.Next() {
		got = append(got, iter.JID().String())
	}
	if err := iter.Err(); err != nil {
		t.Errorf("unexpected error after iter: %v", err)
	}
	iter.Close()
	want := []string{"good1@example.net", "good2@example.net"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("wrong items:\nwant=%v,\ngot=%v", want, got)
	}
}

func TestXEP0377_4_ReasonRequired(t *testing.T) {
	var called bool
	cs := xmpptest.NewClientServer(
		xmpptest.ServerHandlerFunc(func(xmlstream.TokenReadEncoder, *xml.StartElement) error {
			called = true
			return nil
		}),
	)
	defer cs.Close()
	err := blocklist.ReportIQ(context.Background(), stanza.IQ{ID: "123"}, cs.Client, blocklist.Item{
		JID:  jid.MustParse("mallory@example.net"),
		Text: "spam text",
	})
	if err == nil {
		t.Error("want an error for a report field without a reason")
	}
	if called {
		t.Error("server got a stanza for a report field without a reason")
	}

	cs2 := xmpptest.NewClientServer(
		xmpptest.ServerHandlerFunc(func(e xmlstream.TokenReadEncoder, start *xml.StartElement) error {
			var id string
			for _, a := range start.Attr {
				if a.Name.Local == "id" {
					id = a.Value
				}
			}
			resp := `<iq id="` + id + `" type="result"/>`
			_, err := xmlstream.Copy(e, xml.NewDecoder(strings.NewReader(resp)))
			return err
		}),
	)
	defer cs2.Close()
	if err := blocklist.ReportIQ(context.Background(), stanza.IQ{ID: "124"}, cs2.Client, blocklist.Item{
		JID: jid.MustParse("mallory@example.net"),
	}); err != nil {
		t.Errorf("ReportIQ with a plain item (no report field): %v", err)
	}
}
