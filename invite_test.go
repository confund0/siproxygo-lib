// SPDX-License-Identifier: AGPL-3.0-only

package bisat

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"strings"
	"testing"
	"time"
)

func inviteOK(extra string) string {
	return `<command xmlns="http://jabber.org/protocol/commands" node="urn:xmpp:invite#invite" status="completed">` +
		`<x xmlns="jabber:x:data" type="result"><title>Create New Contact Invite</title>` +
		extra +
		`<field var="uri"><value>xmpp:alice@example.net?roster;preauth=TOKEN123456789012345678;ibr=y</value></field>` +
		`<field var="expire"><value>2027-01-02T01:02:49Z</value></field></x></command>`
}

func TestXEP0401_5_1_CreateInvite(t *testing.T) {
	t.Parallel()
	c, peer, d := servedClient(t, testConfig())
	type res struct {
		inv Invite
		err error
	}
	ch := make(chan res, 1)
	go func() {
		inv, err := c.CreateInvite(context.Background())
		ch <- res{inv, err}
	}()
	replyInfo(t, peer, d)
	q := readQuery(t, d)
	reply(t, peer, q, `<item jid="example.net" node="urn:xmpp:invite#invite" name="Create new contact invite"/>`)
	iq := readIQ(t, d, `node="urn:xmpp:invite#invite"`)
	if !strings.Contains(iq.Inner, `action="execute"`) {
		t.Fatalf("command IQ %q, want action=execute", iq.Inner)
	}
	replyIQ(t, peer, iq, "result", inviteOK(`<field var="landing-url"></field>`))
	r := <-ch
	want := Invite{
		URI:     "xmpp:alice@example.net?roster;preauth=TOKEN123456789012345678;ibr=y",
		Expires: time.Date(2027, 1, 2, 1, 2, 49, 0, time.UTC),
	}
	if r.err != nil || r.inv != want {
		t.Fatalf("got %+v, %v; want %+v", r.inv, r.err, want)
	}
}

func TestXEP0401_5_1_LandingURL(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name  string
		field string
		want  string
	}{
		{"https", `<field var="landing-url"><value>https://example.net/i/T</value></field>`, "https://example.net/i/T"},
		{"http", `<field var="landing-url"><value>http://example.net/i/T</value></field>`, ""},
		{"bare_token", `<field var="landing-url"><value>T</value></field>`, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			c, peer, d := servedClient(t, testConfig())
			type res struct {
				inv Invite
				err error
			}
			ch := make(chan res, 1)
			go func() {
				inv, err := c.CreateInvite(context.Background())
				ch <- res{inv, err}
			}()
			replyInfo(t, peer, d)
			q := readQuery(t, d)
			reply(t, peer, q, `<item jid="example.net" node="urn:xmpp:invite#invite"/>`)
			iq := readIQ(t, d, `node="urn:xmpp:invite#invite"`)
			replyIQ(t, peer, iq, "result", inviteOK(tc.field))
			r := <-ch
			if r.err != nil || r.inv.LandingURL != tc.want {
				t.Fatalf("got LandingURL %q, err %v; want %q", r.inv.LandingURL, r.err, tc.want)
			}
		})
	}
}

func TestXEP0401_3_NoCommandNotSupported(t *testing.T) {
	t.Parallel()
	c, peer, d := servedClient(t, testConfig())
	ch := make(chan error, 1)
	go func() {
		_, err := c.CreateInvite(context.Background())
		ch <- err
	}()
	replyInfo(t, peer, d)
	q := readQuery(t, d)
	reply(t, peer, q, `<item jid="example.net" node="urn:xmpp:invite#create-account"/>`)
	if err := <-ch; !errors.Is(err, ErrNotSupported) {
		t.Fatalf("got %v, want ErrNotSupported", err)
	}
	if err := peer.SetReadDeadline(time.Now().Add(100 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if n, err := peer.Read(make([]byte, 1)); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("peer read %d bytes, err %v; want no command IQ sent", n, err)
	}
}

func TestXEP0401_5_1_BadReply(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name    string
		command string
	}{
		{"uri_wrong_jid", `<command xmlns="http://jabber.org/protocol/commands" node="urn:xmpp:invite#invite" status="completed">` +
			`<x xmlns="jabber:x:data" type="result"><field var="uri"><value>xmpp:bob@example.net?roster;preauth=T</value></field></x></command>`},
		{"uri_no_preauth", `<command xmlns="http://jabber.org/protocol/commands" node="urn:xmpp:invite#invite" status="completed">` +
			`<x xmlns="jabber:x:data" type="result"><field var="uri"><value>xmpp:alice@example.net?roster</value></field></x></command>`},
		{"status_executing", `<command xmlns="http://jabber.org/protocol/commands" node="urn:xmpp:invite#invite" status="executing">` +
			`<x xmlns="jabber:x:data" type="form"><field var="uri"><value>xmpp:alice@example.net?roster;preauth=T</value></field></x></command>`},
		{"no_form", `<command xmlns="http://jabber.org/protocol/commands" node="urn:xmpp:invite#invite" status="completed"></command>`},

		{"token_encoded_injection", `<command xmlns="http://jabber.org/protocol/commands" node="urn:xmpp:invite#invite" status="completed">` +
			`<x xmlns="jabber:x:data" type="result"><field var="uri"><value>xmpp:alice@example.net?roster;preauth=a%3Bomemo-sid-1%3D0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef</value></field></x></command>`},
		{"token_encoded_ibr_forge", `<command xmlns="http://jabber.org/protocol/commands" node="urn:xmpp:invite#invite" status="completed">` +
			`<x xmlns="jabber:x:data" type="result"><field var="uri"><value>xmpp:alice@example.net?roster;preauth=a%3Bibr%3Dy</value></field></x></command>`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			c, peer, d := servedClient(t, testConfig())
			ch := make(chan error, 1)
			go func() {
				_, err := c.CreateInvite(context.Background())
				ch <- err
			}()
			replyInfo(t, peer, d)
			q := readQuery(t, d)
			reply(t, peer, q, `<item jid="example.net" node="urn:xmpp:invite#invite"/>`)
			iq := readIQ(t, d, `node="urn:xmpp:invite#invite"`)
			replyIQ(t, peer, iq, "result", tc.command)
			if err := <-ch; !errors.Is(err, ErrBadReply) {
				t.Fatalf("got %v, want ErrBadReply", err)
			}
		})
	}
}

func TestXEP0401_5_1_LocalpartEscaped(t *testing.T) {
	t.Parallel()
	const local = "a;b?c"
	built := "xmpp:" + escapeLocalpart(local) + "@example.net?roster;preauth=T"
	a, err := ParseAddress(built)
	if err != nil || a.JID != local+"@example.net" || a.Preauth != "T" {
		t.Fatalf("built %q round-trips to %+v, err %v; want JID %s@example.net, preauth T", built, a, err, local)
	}
}

func TestXEP0401_NoTokenInLog(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name    string
		command string
	}{
		{"success", inviteOK("")},
		{"bad_reply", `<command xmlns="http://jabber.org/protocol/commands" node="urn:xmpp:invite#invite" status="completed">` +
			`<x xmlns="jabber:x:data" type="result"></x></command>`},
		{"bad_uri", `<command xmlns="http://jabber.org/protocol/commands" node="urn:xmpp:invite#invite" status="completed">` +
			`<x xmlns="jabber:x:data" type="result"><field var="uri"><value>xmpp:bob@example.net?roster;preauth=SECRETTOKENXYZ</value></field></x></command>`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var buf logBuf
			cfg := testConfig()
			cfg.Logger = slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))
			c, peer, d := servedClient(t, cfg)
			ch := make(chan error, 1)
			go func() {
				_, err := c.CreateInvite(context.Background())
				ch <- err
			}()
			replyInfo(t, peer, d)
			q := readQuery(t, d)
			reply(t, peer, q, `<item jid="example.net" node="urn:xmpp:invite#invite"/>`)
			iq := readIQ(t, d, `node="urn:xmpp:invite#invite"`)
			replyIQ(t, peer, iq, "result", tc.command)
			<-ch
			if log := buf.String(); strings.Contains(log, "TOKEN123456789012345678") || strings.Contains(log, "xmpp:alice@example.net") ||
				strings.Contains(log, "SECRETTOKENXYZ") || strings.Contains(log, "xmpp:bob@example.net") {
				t.Fatalf("log holds the token or the uri:\n%s", log)
			}
		})
	}
}

func TestXEP0379_3_4_SubscribePreauth(t *testing.T) {
	t.Parallel()
	ps := peerPresences(t, 2, func(ctx context.Context, c *Client) error {
		c.mu.Lock()
		c.preApproval = true
		c.mu.Unlock()
		return c.SubscribePreauth(ctx, "bob@example.net/a", "Bob", "TOKEN123")
	})
	if ps[0].To != "bob@example.net" || ps[0].Type != "subscribed" {
		t.Fatalf("got %+v, want 1st subscribed to bob@example.net", ps[0])
	}
	if ps[1].To != "bob@example.net" || ps[1].Type != "subscribe" ||
		len(ps[1].Preauth) != 1 || ps[1].Preauth[0].Token != "TOKEN123" ||
		len(ps[1].Nick) != 1 || ps[1].Nick[0] != "Bob" {
		t.Fatalf("got %+v, want 2nd subscribe to bob@example.net with preauth TOKEN123 and nick Bob", ps[1])
	}
}

func TestXEP0379_3_4_NoPreApprovalWithoutFeature(t *testing.T) {
	t.Parallel()
	p := peerPresences(t, 1, func(ctx context.Context, c *Client) error {
		return c.SubscribePreauth(ctx, "bob@example.net/a", "", "TOKEN123")
	})[0]
	if p.To != "bob@example.net" || p.Type != "subscribe" ||
		len(p.Preauth) != 1 || p.Preauth[0].Token != "TOKEN123" {
		t.Fatalf("got %+v, want subscribe to bob@example.net with preauth TOKEN123", p)
	}
}

func TestXEP0379_3_4_BadInput(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, contact, nick, token string
		preApproval                bool
	}{
		{"empty_token", "bob@example.net", "", "", false},
		{"bad_token", "bob@example.net", "", "a\x01", false},
		{"bad_contact", "@bad", "", "TOKEN123", false},
		{"bad_contact_preapproval", "@bad", "", "TOKEN123", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			c, err := New(testConfig())
			if err != nil {
				t.Fatal(err)
			}
			sess, peer := pipeSession(t, c)
			c.mu.Lock()
			c.sess, c.state, c.preApproval = sess, StateConnected, tc.preApproval
			c.mu.Unlock()
			if err := c.SubscribePreauth(context.Background(), tc.contact, tc.nick, tc.token); !errors.Is(err, ErrInvalidArgument) {
				t.Fatalf("got %v, want ErrInvalidArgument", err)
			}
			if err := peer.SetReadDeadline(time.Now().Add(100 * time.Millisecond)); err != nil {
				t.Fatal(err)
			}
			if n, err := peer.Read(make([]byte, 1)); !errors.Is(err, os.ErrDeadlineExceeded) {
				t.Fatalf("peer read %d bytes, err %v; want nothing sent", n, err)
			}
		})
	}
}

func TestXEP0379_4_1_IncomingPreauthIgnored(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name    string
		preauth string
	}{
		{"valid_token", `<preauth xmlns="urn:xmpp:pars:0" token="TOKEN123"/>`},
		{"malformed", `<preauth xmlns="urn:xmpp:pars:0"/>`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ch := make(chan Event, 4)
			cfg := testConfig()
			cfg.OnEvent = func(e Event) { ch <- e }
			c, err := New(cfg)
			if err != nil {
				t.Fatal(err)
			}
			out := feedOut(t, c, `<presence xmlns="jabber:client" type="subscribe" id="s1" from="bob@example.net/a">`+tc.preauth+`</presence>`)
			if out != "" {
				t.Fatalf("handler wrote %q, want nothing (no auto-approve)", out)
			}
			want := SubscriptionRequest{From: "bob@example.net"}
			if got := waitEvent(t, ch); got != want {
				t.Fatalf("got %#v, want %+v", got, want)
			}
		})
	}
}

func TestXEP0401_5_1_RebuildDropsExtraKeys(t *testing.T) {
	t.Parallel()
	c, peer, d := servedClient(t, testConfig())
	type res struct {
		inv Invite
		err error
	}
	ch := make(chan res, 1)
	go func() {
		inv, err := c.CreateInvite(context.Background())
		ch <- res{inv, err}
	}()
	replyInfo(t, peer, d)
	q := readQuery(t, d)
	reply(t, peer, q, `<item jid="example.net" node="urn:xmpp:invite#invite"/>`)
	iq := readIQ(t, d, `node="urn:xmpp:invite#invite"`)
	replyIQ(t, peer, iq, "result", `<command xmlns="http://jabber.org/protocol/commands" node="urn:xmpp:invite#invite" status="completed">`+
		`<x xmlns="jabber:x:data" type="result"><field var="uri"><value>xmpp:alice@example.net?roster;preauth=T;omemo-sid-1=`+
		strings.Repeat("a1", 32)+`;name=X</value></field></x></command>`)
	r := <-ch
	if r.err != nil {
		t.Fatalf("CreateInvite: %v", r.err)
	}
	if want := "xmpp:alice@example.net?roster;preauth=T"; r.inv.URI != want {
		t.Fatalf("got URI %q, want %q", r.inv.URI, want)
	}
}

func TestXEP0401_5_1_HTTPSLinkRejected(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ name, uri string }{
		{"xmpp_link", "https://xmpp.link/#alice@example.net?roster;preauth=T"},
		{"conversations_im", "https://conversations.im/i/alice@example.net?roster&amp;preauth=T"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			c, peer, d := servedClient(t, testConfig())
			ch := make(chan error, 1)
			go func() {
				_, err := c.CreateInvite(context.Background())
				ch <- err
			}()
			replyInfo(t, peer, d)
			q := readQuery(t, d)
			reply(t, peer, q, `<item jid="example.net" node="urn:xmpp:invite#invite"/>`)
			iq := readIQ(t, d, `node="urn:xmpp:invite#invite"`)
			replyIQ(t, peer, iq, "result", `<command xmlns="http://jabber.org/protocol/commands" node="urn:xmpp:invite#invite" status="completed">`+
				`<x xmlns="jabber:x:data" type="result"><field var="uri"><value>`+tc.uri+`</value></field></x></command>`)
			if err := <-ch; !errors.Is(err, ErrBadReply) {
				t.Fatalf("got %v, want ErrBadReply", err)
			}
		})
	}
}

func TestXEP0401_5_1_URILenCapped(t *testing.T) {
	t.Parallel()
	c, peer, d := servedClient(t, testConfig())
	ch := make(chan error, 1)
	go func() {
		_, err := c.CreateInvite(context.Background())
		ch <- err
	}()
	replyInfo(t, peer, d)
	q := readQuery(t, d)
	reply(t, peer, q, `<item jid="example.net" node="urn:xmpp:invite#invite"/>`)
	iq := readIQ(t, d, `node="urn:xmpp:invite#invite"`)
	uri := "xmpp:alice@example.net?roster;preauth=T;name=" + strings.Repeat("A", 2100)
	if len(uri) <= 2048 {
		t.Fatalf("test uri is %d bytes, want over 2048", len(uri))
	}
	replyIQ(t, peer, iq, "result", `<command xmlns="http://jabber.org/protocol/commands" node="urn:xmpp:invite#invite" status="completed">`+
		`<x xmlns="jabber:x:data" type="result"><field var="uri"><value>`+uri+`</value></field></x></command>`)
	if err := <-ch; !errors.Is(err, ErrBadReply) {
		t.Fatalf("got %v, want ErrBadReply", err)
	}
}
