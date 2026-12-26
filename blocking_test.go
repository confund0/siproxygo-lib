// SPDX-License-Identifier: AGPL-3.0-only

package bisat

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/confund0/siproxygo-lib/internal/xmpp/blocklist"
)

func TestXEP0191_3_1_NoFeatureNoFetch(t *testing.T) {
	t.Parallel()
	srv := newSMServer(t)
	c, ch := smClient(t, testConfig(), srv)
	smConnect(t, c, srv)
	waitConnected(t, ch)
	if err := c.Block(context.Background(), "mallory@example.net"); !errors.Is(err, ErrNotSupported) {
		t.Fatalf("Block: %v, want ErrNotSupported", err)
	}
	srv.until(t, "iq")
	noElement(t, srv, "with blocklist unsupported")
}

func TestXEP0191_3_2_FetchAtConnect(t *testing.T) {
	t.Parallel()
	srv := newSMServer(t)
	srv.iq = func(inner string) (string, string) {
		switch {
		case strings.Contains(inner, "disco#info"):
			return "result", ownDisco(blocklist.NS)
		case strings.Contains(inner, "<blocklist"):
			return "result", `<blocklist xmlns='urn:xmpp:blocking'>` +
				`<item jid="good1@example.net"/><item/><item jid="@bad"/><item jid="good2@example.net"/></blocklist>`
		}
		return "", ""
	}
	c, ch := smClient(t, testConfig(), srv)
	if err := c.Connect(context.Background()); err != nil {
		t.Fatal(err)
	}
	e := waitConnectedWith(t, ch, func(e Event) bool { _, ok := e.(BlocklistReceived); return ok })
	want := []string{"good1@example.net", "good2@example.net"}
	if got := e.(BlocklistReceived).JIDs; !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestXEP0191_3_2_FetchBeforeBlock(t *testing.T) {
	t.Parallel()
	srv := newSMServer(t)
	discoGate := make(chan struct{})
	var mu sync.Mutex
	var discoN, gets, blocks int
	srv.iq = func(inner string) (string, string) {
		switch {
		case strings.Contains(inner, "disco#info"):

			mu.Lock()
			discoN++
			first := discoN == 1
			mu.Unlock()
			if !first {
				<-discoGate
			}
			return "result", ownDisco(blocklist.NS)
		case strings.Contains(inner, "<blocklist"):
			mu.Lock()
			gets++
			order := blocks == 0
			mu.Unlock()
			if !order {
				t.Error("blocklist get sent after the block set")
			}
			return "result", `<blocklist xmlns='urn:xmpp:blocking'></blocklist>`
		case strings.Contains(inner, "<block"):
			mu.Lock()
			blocks++
			mu.Unlock()
			return "result", ""
		}
		return "", ""
	}
	c, ch := smClient(t, testConfig(), srv)
	if err := c.Connect(context.Background()); err != nil {
		t.Fatal(err)
	}

	bch := async(func() (struct{}, error) {
		return struct{}{}, c.Block(context.Background(), "mallory@example.net")
	})
	close(discoGate)
	waitConnected(t, ch)
	if _, err := wait(t, bch); err != nil {
		t.Fatal(err)
	}

	waitFor(t, "chat init ok", func() bool {
		c.mu.Lock()
		defer c.mu.Unlock()
		return c.chatInitOK
	})
	mu.Lock()
	defer mu.Unlock()
	if gets != 1 {
		t.Fatalf("got %d blocklist gets, want 1", gets)
	}
}

func TestXEP0191_3_2_NoFetchOnResume(t *testing.T) {
	t.Parallel()
	srv := newSMServer(t)
	gets := make(chan struct{}, 4)
	srv.iq = func(inner string) (string, string) {
		switch {
		case strings.Contains(inner, "disco#info"):
			return "result", ownDisco(blocklist.NS)
		case strings.Contains(inner, "<blocklist"):
			gets <- struct{}{}
			return "result", `<blocklist xmlns='urn:xmpp:blocking'></blocklist>`
		}
		return "", ""
	}
	c, ch := smClient(t, testConfig(), srv)
	if err := c.Connect(context.Background()); err != nil {
		t.Fatal(err)
	}
	<-gets
	waitConnectedWith(t, ch, func(e Event) bool { _, ok := e.(BlocklistReceived); return ok })

	for drained := false; !drained; {
		select {
		case <-srv.got:
		default:
			drained = true
		}
	}
	els, _ := resumeAfterDrop(t, c, ch, srv)
	if hasElement(els, "iq") {
		t.Fatalf("IQ sent on the resumed stream: %v", names(els))
	}
	select {
	case <-gets:
		t.Fatal("second blocklist get on resume")
	case <-time.After(200 * time.Millisecond):
	}
}

func TestXEP0191_3_2_ResultThenPushOrder(t *testing.T) {
	t.Parallel()
	srv := newSMServer(t)
	srv.iq = func(inner string) (string, string) {
		switch {
		case strings.Contains(inner, "disco#info"):
			return "result", ownDisco(blocklist.NS)
		case strings.Contains(inner, "<blocklist"):
			return "result", `<blocklist xmlns='urn:xmpp:blocking'></blocklist></iq>` +
				`<iq xmlns="jabber:client" type="set" id="push1">` +
				`<block xmlns="urn:xmpp:blocking"><item jid="mallory@example.net"/></block>`
		}
		return "", ""
	}
	c, ch := smClient(t, testConfig(), srv)
	if err := c.Connect(context.Background()); err != nil {
		t.Fatal(err)
	}
	waitConnected(t, ch)
	var order []string
	for len(order) < 2 {
		switch waitEvent(t, ch).(type) {
		case BlocklistReceived:
			order = append(order, "received")
		case BlocklistChanged:
			order = append(order, "changed")
		}
	}
	if order[0] != "received" || order[1] != "changed" {
		t.Fatalf("event order %v, want [received changed]", order)
	}
}

func TestXEP0191_3_3_PushEvent(t *testing.T) {
	t.Parallel()
	c, ch := handlerClient(t)
	out := feedOut(t, c, `<iq xmlns="jabber:client" type="set" id="b1"><block xmlns="urn:xmpp:blocking">`+
		`<item jid="juliet@capulet.example"/><item jid="romeo@capulet.example"/></block></iq>`)
	if !strings.Contains(out, `id="b1"`) || !strings.Contains(out, `type="result"`) {
		t.Fatalf("reply %q, want a result for id=b1", out)
	}
	want := BlocklistChanged{JIDs: []string{"juliet@capulet.example", "romeo@capulet.example"}, Blocked: true}
	got := waitEvent(t, ch).(BlocklistChanged)
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %#v, want %#v", got, want)
	}
}

func TestXEP0191_3_3_PushFromOtherIgnored(t *testing.T) {
	t.Parallel()
	c, ch := handlerClient(t)
	out := feedOut(t, c, `<iq xmlns="jabber:client" type="set" id="b2" from="mallory@example.net">`+
		`<block xmlns="urn:xmpp:blocking"><item jid="juliet@capulet.example"/></block></iq>`)
	if !strings.Contains(out, "service-unavailable") {
		t.Fatalf("reply %q, want service-unavailable", out)
	}
	noEvent(t, ch)
}

func TestXEP0191_3_3_PushFromDomain(t *testing.T) {
	t.Parallel()
	c, ch := handlerClient(t)
	feedOut(t, c, `<iq xmlns="jabber:client" type="set" id="b3" from="example.net">`+
		`<block xmlns="urn:xmpp:blocking"><item jid="juliet@capulet.example"/></block></iq>`)
	want := BlocklistChanged{JIDs: []string{"juliet@capulet.example"}, Blocked: true}
	got := waitEvent(t, ch).(BlocklistChanged)
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %#v, want %#v", got, want)
	}
}

func TestXEP0191_3_3_SeveralItems(t *testing.T) {
	t.Parallel()
	c, peer, d := servedClient(t, testConfig())
	ch := async(func() (struct{}, error) {
		return struct{}{}, c.Block(context.Background(), "a@example.net", "b@example.net")
	})
	q := readIQ(t, d, "disco#info")
	replyIQ(t, peer, q, "result", ownDisco(blocklist.NS))
	q = readIQ(t, d, "<blocklist")
	replyIQ(t, peer, q, "result", `<blocklist xmlns='urn:xmpp:blocking'></blocklist>`)
	q = readIQ(t, d, `<block xmlns="urn:xmpp:blocking">`)
	if !strings.Contains(q.Inner, `jid="a@example.net"`) || !strings.Contains(q.Inner, `jid="b@example.net"`) {
		t.Fatalf("block payload %q, want both JIDs", q.Inner)
	}
	replyIQ(t, peer, q, "result", "")
	if _, err := wait(t, ch); err != nil {
		t.Fatal(err)
	}
}

func TestXEP0191_3_3_NoJID(t *testing.T) {
	t.Parallel()
	srv := newSMServer(t)
	c, ch := smClient(t, testConfig(), srv)
	smConnect(t, c, srv)
	waitConnected(t, ch)
	if err := c.Block(context.Background()); err == nil {
		t.Fatal("Block with no JID: want an error")
	}
	if err := c.Unblock(context.Background()); err == nil {
		t.Fatal("Unblock with no JID: want an error")
	}
	if err := c.Block(context.Background(), "@@"); err == nil {
		t.Fatal("Block with a bad JID: want an error")
	}
	noElement(t, srv, "for Block/Unblock with no or a bad JID")
}

func TestXEP0191_3_3_ErrorReply(t *testing.T) {
	t.Parallel()
	c, peer, d := servedClient(t, testConfig())
	ch := async(func() (struct{}, error) {
		return struct{}{}, c.Block(context.Background(), "mallory@example.net")
	})
	q := readIQ(t, d, "disco#info")
	replyIQ(t, peer, q, "result", ownDisco(blocklist.NS))
	q = readIQ(t, d, "<blocklist")
	replyIQ(t, peer, q, "result", `<blocklist xmlns='urn:xmpp:blocking'></blocklist>`)
	q = readIQ(t, d, "<block")
	replyIQ(t, peer, q, "error", `<error type="cancel"><not-allowed xmlns="urn:ietf:params:xml:ns:xmpp-stanzas"/></error>`)
	_, err := wait(t, ch)
	var se *StanzaError
	if !errors.As(err, &se) {
		t.Fatalf("Block: %v, want *StanzaError", err)
	}
}

func TestXEP0191_3_3_BlockedError(t *testing.T) {
	t.Parallel()
	c, ch := handlerClient(t)
	feed(t, c, `<message xmlns="jabber:client" type="error" id="m1" from="mallory@example.net">`+
		`<error type="cancel"><not-acceptable xmlns="urn:ietf:params:xml:ns:xmpp-stanzas"/>`+
		`<blocked xmlns="urn:xmpp:blocking:errors"/></error></message>`)
	e := waitEvent(t, ch).(MessageError)
	if !errors.Is(e.Err, ErrBlocked) {
		t.Fatalf("want errors.Is(err, ErrBlocked): %v", e.Err)
	}

	feed(t, c, `<message xmlns="jabber:client" type="error" id="m2" from="mallory@example.net">`+
		`<error type="cancel"><not-acceptable xmlns="urn:ietf:params:xml:ns:xmpp-stanzas"/></error></message>`)
	e = waitEvent(t, ch).(MessageError)
	if errors.Is(e.Err, ErrBlocked) {
		t.Fatalf("not-acceptable alone matched ErrBlocked: %v", e.Err)
	}

	c2, peer, d := servedClient(t, testConfig())
	rch := async(func() (DiscoInfo, error) {
		return c2.DiscoInfo(context.Background(), "mallory@example.net", "")
	})
	q := readIQ(t, d, "disco#info")
	replyIQ(t, peer, q, "error", `<error type="cancel"><not-acceptable xmlns="urn:ietf:params:xml:ns:xmpp-stanzas"/>`+
		`<blocked xmlns="urn:xmpp:blocking:errors"/></error>`)
	if _, err := wait(t, rch); !errors.Is(err, ErrBlocked) {
		t.Fatalf("DiscoInfo: %v, want ErrBlocked", err)
	}
}

func TestXEP0191_3_4_UnblockPush(t *testing.T) {
	t.Parallel()
	c, ch := handlerClient(t)
	feedOut(t, c, `<iq xmlns="jabber:client" type="set" id="u1"><unblock xmlns="urn:xmpp:blocking">`+
		`<item jid="juliet@capulet.example"/></unblock></iq>`)
	want := BlocklistChanged{JIDs: []string{"juliet@capulet.example"}, Blocked: false}
	got := waitEvent(t, ch).(BlocklistChanged)
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %#v, want %#v", got, want)
	}
}

func TestXEP0191_3_5_UnblockAllPush(t *testing.T) {
	t.Parallel()
	c, ch := handlerClient(t)
	feedOut(t, c, `<iq xmlns="jabber:client" type="set" id="u2"><unblock xmlns="urn:xmpp:blocking"/></iq>`)
	want := BlocklistChanged{All: true}
	got := waitEvent(t, ch).(BlocklistChanged)
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %#v, want %#v", got, want)
	}
}

func TestXEP0191_3_5_UnblockAll(t *testing.T) {
	t.Parallel()
	c, peer, d := servedClient(t, testConfig())
	ch := async(func() (struct{}, error) {
		return struct{}{}, c.UnblockAll(context.Background())
	})
	q := readIQ(t, d, "disco#info")
	replyIQ(t, peer, q, "result", ownDisco(blocklist.NS))
	q = readIQ(t, d, "<blocklist")
	replyIQ(t, peer, q, "result", `<blocklist xmlns='urn:xmpp:blocking'></blocklist>`)
	q = readIQ(t, d, "<unblock")
	if strings.Contains(q.Inner, "<item") {
		t.Fatalf("unblock payload %q, want no item", q.Inner)
	}
	replyIQ(t, peer, q, "result", "")
	if _, err := wait(t, ch); err != nil {
		t.Fatal(err)
	}
}

func TestXEP0377_3_NoFeatureNotSent(t *testing.T) {
	t.Parallel()
	srv := newSMServer(t)
	srv.iq = func(inner string) (string, string) {
		if strings.Contains(inner, "disco#info") {
			return "result", ownDisco(blocklist.NS)
		}
		return "", ""
	}
	c, ch := smClient(t, testConfig(), srv)
	smConnect(t, c, srv)
	waitConnected(t, ch)
	err := c.ReportAndBlock(context.Background(), AbuseReport{JID: "mallory@example.net", Reason: ReasonSpam})
	if !errors.Is(err, ErrNotSupported) {
		t.Fatalf("ReportAndBlock: %v, want ErrNotSupported", err)
	}
	srv.until(t, "iq")
	noElement(t, srv, "with reporting unsupported")
}

func TestXEP0377_4_BadInput(t *testing.T) {
	t.Parallel()
	srv := newSMServer(t)
	c, ch := smClient(t, testConfig(), srv)
	smConnect(t, c, srv)
	waitConnected(t, ch)
	if err := c.ReportAndBlock(context.Background()); err == nil {
		t.Fatal("ReportAndBlock with no report: want an error")
	}
	if err := c.ReportAndBlock(context.Background(), AbuseReport{JID: "@@", Reason: ReasonSpam}); err == nil {
		t.Fatal("ReportAndBlock with a bad JID: want an error")
	}
	if err := c.ReportAndBlock(context.Background(), AbuseReport{JID: "mallory@example.net"}); err == nil {
		t.Fatal("ReportAndBlock with no reason: want an error")
	}
	if err := c.ReportAndBlock(context.Background(), AbuseReport{
		JID: "mallory@example.net", Reason: ReasonSpam, StanzaIDs: []string{""},
	}); err == nil {
		t.Fatal("ReportAndBlock with an empty stanza-id: want an error")
	}
	if err := c.ReportAndBlock(context.Background(), AbuseReport{
		JID: "mallory@example.net", Reason: ReasonSpam, By: "@@",
	}); err == nil {
		t.Fatal("ReportAndBlock with a bad by address: want an error")
	}
	noElement(t, srv, "for ReportAndBlock with bad input")
}

func TestXEP0377_6_ReportInBlockItem(t *testing.T) {
	t.Parallel()
	c, peer, d := servedClient(t, testConfig())
	ch := async(func() (struct{}, error) {
		return struct{}{}, c.ReportAndBlock(context.Background(), AbuseReport{
			JID:    "mallory@example.net",
			Reason: ReasonAbuse,
		})
	})
	q := readIQ(t, d, "disco#info")
	replyIQ(t, peer, q, "result", ownDisco(blocklist.NS, blocklist.NSReporting))
	q = readIQ(t, d, "<blocklist")
	replyIQ(t, peer, q, "result", `<blocklist xmlns='urn:xmpp:blocking'></blocklist>`)
	q = readIQ(t, d, `<block xmlns="urn:xmpp:blocking">`)
	if q.To != "" {
		t.Fatalf("block IQ has to=%q, want none", q.To)
	}
	if !strings.Contains(q.Inner, `jid="mallory@example.net"`) ||
		!strings.Contains(q.Inner, `xmlns="urn:xmpp:reporting:1"`) ||
		!strings.Contains(q.Inner, `reason="urn:xmpp:reporting:abuse"`) {
		t.Fatalf("block payload %q, want a report with reason=abuse", q.Inner)
	}
	replyIQ(t, peer, q, "result", "")
	if _, err := wait(t, ch); err != nil {
		t.Fatal(err)
	}
}

func TestXEP0377_8_TextWithLang(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		lang string
		want string
	}{
		{"WithLang", "en", `<text xml:lang="en">spam text</text>`},
		{"NoLang", "", `<text>spam text</text>`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, peer, d := servedClient(t, testConfig())
			ch := async(func() (struct{}, error) {
				return struct{}{}, c.ReportAndBlock(context.Background(), AbuseReport{
					JID:    "mallory@example.net",
					Reason: ReasonSpam,
					Text:   "spam text",
					Lang:   tc.lang,
				})
			})
			q := readIQ(t, d, "disco#info")
			replyIQ(t, peer, q, "result", ownDisco(blocklist.NS, blocklist.NSReporting))
			q = readIQ(t, d, "<blocklist")
			replyIQ(t, peer, q, "result", `<blocklist xmlns='urn:xmpp:blocking'></blocklist>`)
			q = readIQ(t, d, `<block xmlns="urn:xmpp:blocking">`)
			if !strings.Contains(q.Inner, tc.want) {
				t.Fatalf("block payload %q, want %q", q.Inner, tc.want)
			}
			if tc.lang == "" && strings.Contains(q.Inner, "xml:lang") {
				t.Fatalf("block payload %q, want no xml:lang", q.Inner)
			}
			replyIQ(t, peer, q, "result", "")
			if _, err := wait(t, ch); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestXEP0377_5_OptIns(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name         string
		reportOrigin bool
		thirdParty   bool
	}{
		{"Set", true, true},
		{"Unset", false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, peer, d := servedClient(t, testConfig())
			ch := async(func() (struct{}, error) {
				return struct{}{}, c.ReportAndBlock(context.Background(), AbuseReport{
					JID:          "mallory@example.net",
					Reason:       ReasonSpam,
					ReportOrigin: tc.reportOrigin,
					ThirdParty:   tc.thirdParty,
				})
			})
			q := readIQ(t, d, "disco#info")
			replyIQ(t, peer, q, "result", ownDisco(blocklist.NS, blocklist.NSReporting))
			q = readIQ(t, d, "<blocklist")
			replyIQ(t, peer, q, "result", `<blocklist xmlns='urn:xmpp:blocking'></blocklist>`)
			q = readIQ(t, d, `<block xmlns="urn:xmpp:blocking">`)
			gotOrigin := strings.Contains(q.Inner, "<report-origin")
			gotThird := strings.Contains(q.Inner, "<third-party")
			if gotOrigin != tc.reportOrigin || gotThird != tc.thirdParty {
				t.Fatalf("block payload %q, want report-origin=%t third-party=%t", q.Inner, tc.reportOrigin, tc.thirdParty)
			}
			replyIQ(t, peer, q, "result", "")
			if _, err := wait(t, ch); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestXEP0377_6_StanzaIDs(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		by   string
		want string
	}{
		{"DefaultBy", "", "alice@example.net"},
		{"ExplicitBy", "room@conference.example.net", "room@conference.example.net"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, peer, d := servedClient(t, testConfig())
			ch := async(func() (struct{}, error) {
				return struct{}{}, c.ReportAndBlock(context.Background(), AbuseReport{
					JID:       "mallory@example.net",
					Reason:    ReasonSpam,
					StanzaIDs: []string{"id1", "id2"},
					By:        tc.by,
				})
			})
			q := readIQ(t, d, "disco#info")
			replyIQ(t, peer, q, "result", ownDisco(blocklist.NS, blocklist.NSReporting))
			q = readIQ(t, d, "<blocklist")
			replyIQ(t, peer, q, "result", `<blocklist xmlns='urn:xmpp:blocking'></blocklist>`)
			q = readIQ(t, d, `<block xmlns="urn:xmpp:blocking">`)
			if n := strings.Count(q.Inner, "<stanza-id"); n != 2 {
				t.Fatalf("got %d stanza-id elements, want 2: %q", n, q.Inner)
			}
			if !strings.Contains(q.Inner, `id="id1"`) || !strings.Contains(q.Inner, `id="id2"`) {
				t.Fatalf("block payload %q, want ids id1 and id2", q.Inner)
			}
			if n := strings.Count(q.Inner, `by="`+tc.want+`"`); n != 2 {
				t.Fatalf("got %d stanza-id with by=%q, want 2: %q", n, tc.want, q.Inner)
			}
			replyIQ(t, peer, q, "result", "")
			if _, err := wait(t, ch); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestXEP0377_7_SeparateReasons(t *testing.T) {
	t.Parallel()
	c, peer, d := servedClient(t, testConfig())
	ch := async(func() (struct{}, error) {
		return struct{}{}, c.ReportAndBlock(context.Background(),
			AbuseReport{JID: "spammer@example.net", Reason: ReasonSpam, Text: "unwanted"},
			AbuseReport{JID: "abuser@example.net", Reason: ReasonAbuse},
		)
	})
	q := readIQ(t, d, "disco#info")
	replyIQ(t, peer, q, "result", ownDisco(blocklist.NS, blocklist.NSReporting))
	q = readIQ(t, d, "<blocklist")
	replyIQ(t, peer, q, "result", `<blocklist xmlns='urn:xmpp:blocking'></blocklist>`)
	q = readIQ(t, d, `<block xmlns="urn:xmpp:blocking">`)
	if !strings.Contains(q.Inner, `jid="spammer@example.net"`) ||
		!strings.Contains(q.Inner, `reason="urn:xmpp:reporting:spam"`) ||
		!strings.Contains(q.Inner, "unwanted") {
		t.Fatalf("block payload %q, want the spam report with text", q.Inner)
	}
	if !strings.Contains(q.Inner, `jid="abuser@example.net"`) ||
		!strings.Contains(q.Inner, `reason="urn:xmpp:reporting:abuse"`) {
		t.Fatalf("block payload %q, want the abuse report", q.Inner)
	}
	replyIQ(t, peer, q, "result", "")
	if _, err := wait(t, ch); err != nil {
		t.Fatal(err)
	}
}

func TestXEP0377_7_BlockWithoutReport(t *testing.T) {
	t.Parallel()
	c, peer, d := servedClient(t, testConfig())
	ch := async(func() (struct{}, error) {
		return struct{}{}, c.Block(context.Background(), "mallory@example.net")
	})
	q := readIQ(t, d, "disco#info")
	replyIQ(t, peer, q, "result", ownDisco(blocklist.NS, blocklist.NSReporting))
	q = readIQ(t, d, "<blocklist")
	replyIQ(t, peer, q, "result", `<blocklist xmlns='urn:xmpp:blocking'></blocklist>`)
	q = readIQ(t, d, `<block xmlns="urn:xmpp:blocking">`)
	if strings.Contains(q.Inner, "<report") {
		t.Fatalf("Block payload %q, want no report", q.Inner)
	}
	replyIQ(t, peer, q, "result", "")
	if _, err := wait(t, ch); err != nil {
		t.Fatal(err)
	}

	c2, peer2, d2 := servedClient(t, testConfig())
	ch2 := async(func() (struct{}, error) {
		return struct{}{}, c2.ReportAndBlock(context.Background(), AbuseReport{JID: "mallory@example.net", Reason: ReasonSpam})
	})
	q2 := readIQ(t, d2, "disco#info")
	replyIQ(t, peer2, q2, "result", ownDisco(blocklist.NS, blocklist.NSReporting))
	q2 = readIQ(t, d2, "<blocklist")
	replyIQ(t, peer2, q2, "result", `<blocklist xmlns='urn:xmpp:blocking'></blocklist>`)
	q2 = readIQ(t, d2, `<block xmlns="urn:xmpp:blocking">`)
	if !strings.Contains(q2.Inner, "<report") {
		t.Fatalf("ReportAndBlock payload %q, want a report", q2.Inner)
	}
	replyIQ(t, peer2, q2, "result", "")
	if _, err := wait(t, ch2); err != nil {
		t.Fatal(err)
	}
}

func TestXEP0377_6_ErrorReply(t *testing.T) {
	t.Parallel()
	c, peer, d := servedClient(t, testConfig())
	ch := async(func() (struct{}, error) {
		return struct{}{}, c.ReportAndBlock(context.Background(), AbuseReport{JID: "mallory@example.net", Reason: ReasonSpam})
	})
	q := readIQ(t, d, "disco#info")
	replyIQ(t, peer, q, "result", ownDisco(blocklist.NS, blocklist.NSReporting))
	q = readIQ(t, d, "<blocklist")
	replyIQ(t, peer, q, "result", `<blocklist xmlns='urn:xmpp:blocking'></blocklist>`)
	q = readIQ(t, d, "<block")
	replyIQ(t, peer, q, "error", `<error type="cancel"><not-allowed xmlns="urn:ietf:params:xml:ns:xmpp-stanzas"/></error>`)
	_, err := wait(t, ch)
	var se *StanzaError
	if !errors.As(err, &se) {
		t.Fatalf("ReportAndBlock: %v, want *StanzaError", err)
	}
}

func TestInvalidArgument_BlockingBookmarksPush(t *testing.T) {
	t.Parallel()
	c, peer, d := servedClient(t, testConfig())
	cases := []struct {
		name string
		call func() error
	}{
		{"Block no JID", func() error { return c.Block(context.Background()) }},
		{"Block bad JID", func() error { return c.Block(context.Background(), "@example.net") }},
		{"Unblock no JID", func() error { return c.Unblock(context.Background()) }},
		{"ReportAndBlock no report", func() error { return c.ReportAndBlock(context.Background()) }},
		{"ReportAndBlock bad JID", func() error {
			return c.ReportAndBlock(context.Background(), AbuseReport{JID: "@example.net", Reason: ReasonSpam})
		}},
		{"ReportAndBlock no reason", func() error {
			return c.ReportAndBlock(context.Background(), AbuseReport{JID: "mallory@example.net"})
		}},
		{"ReportAndBlock bad by", func() error {
			return c.ReportAndBlock(context.Background(), AbuseReport{
				JID: "mallory@example.net", Reason: ReasonSpam, By: "@example.net",
			})
		}},
		{"ReportAndBlock empty stanza-id", func() error {
			return c.ReportAndBlock(context.Background(), AbuseReport{
				JID: "mallory@example.net", Reason: ReasonSpam, StanzaIDs: []string{""},
			})
		}},
		{"SetBookmark bad JID", func() error {
			return c.SetBookmark(context.Background(), Bookmark{JID: "example.net"})
		}},
		{"SetBookmark full JID", func() error {
			return c.SetBookmark(context.Background(), Bookmark{JID: "room@conference.example.net/r"})
		}},
		{"SetBookmark bad extensions", func() error {
			return c.SetBookmark(context.Background(), Bookmark{JID: "room@conference.example.net", Extensions: "<a>"})
		}},
		{"RemoveBookmark bad JID", func() error { return c.RemoveBookmark(context.Background(), "example.net") }},
		{"EnablePush bad JID", func() error {
			return c.EnablePush(context.Background(), PushService{JID: "@example.net"})
		}},
		{"DisablePush bad JID", func() error {
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
			defer cancel()
			return c.DisablePush(ctx, "@example.net", "")
		}},
		{"DisablePush no JID", func() error {
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
			defer cancel()
			return c.DisablePush(ctx, "", "")
		}},
	}
	for _, tc := range cases {
		if err := tc.call(); !errors.Is(err, ErrInvalidArgument) {
			t.Errorf("%s: %v, want ErrInvalidArgument", tc.name, err)
		}
	}
	noStanza(t, peer, d)
}
