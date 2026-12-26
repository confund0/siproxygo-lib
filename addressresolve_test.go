// SPDX-License-Identifier: AGPL-3.0-only

package bisat

import (
	"context"
	"crypto/x509"
	"encoding/xml"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"
	"time"

	"github.com/confund0/siproxygo-lib/internal/proxytest"
	"github.com/confund0/siproxygo-lib/internal/xmpp/stanza"
)

type addrResult struct {
	a   Address
	err error
}

func resolveAsync(c *Client, ctx context.Context, s string) <-chan addrResult {
	ch := make(chan addrResult, 1)
	go func() {
		a, err := c.ResolveAddress(ctx, s)
		ch <- addrResult{a, err}
	}()
	return ch
}

func replyFromTo(t *testing.T, peer net.Conn, q peerQuery, payload string) {
	t.Helper()
	_, err := io.WriteString(peer, `<iq xmlns="jabber:client" type="result" from="`+q.To+
		`" id="`+q.ID+`"><query xmlns="`+q.Query.XMLName.Space+`">`+payload+`</query></iq>`)
	if err != nil {
		t.Fatal(err)
	}
}

func replyErrorFromTo(t *testing.T, peer net.Conn, q peerQuery, condition string) {
	t.Helper()
	_, err := io.WriteString(peer, `<iq xmlns="jabber:client" type="error" from="`+q.To+`" id="`+q.ID+`">`+
		`<error type="cancel"><`+condition+` xmlns="urn:ietf:params:xml:ns:xmpp-stanzas"/></error></iq>`)
	if err != nil {
		t.Fatal(err)
	}
}

func assertNoMoreQueries(t *testing.T, c *Client, peer net.Conn, d *xml.Decoder) {
	t.Helper()
	errc := make(chan error, 1)
	go func() {
		_, err := c.DiscoInfo(context.Background(), "zz-marker@example.net", "")
		errc <- err
	}()
	q := readQuery(t, d)
	if q.To != "zz-marker@example.net" {
		t.Fatalf("next query To = %q, want the marker query (an earlier query was sent)", q.To)
	}
	replyFromTo(t, peer, q, "")
	if err := <-errc; err != nil {
		t.Fatal(err)
	}
}

func TestAddress_ResolveDomainServer(t *testing.T) {
	t.Parallel()
	c, peer, d := servedClient(t, testConfig())
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ch := resolveAsync(c, ctx, "example.net")
	replyFromTo(t, peer, readQuery(t, d), `<identity category="server" type="im"/>`)
	r := <-ch
	if r.err != nil || r.a.Kind != AddressServer {
		t.Fatalf("ResolveAddress = %+v, %v, want kind server", r.a, r.err)
	}
}

func TestAddress_ResolveDomainRoomService(t *testing.T) {
	t.Parallel()
	c, peer, d := servedClient(t, testConfig())
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ch := resolveAsync(c, ctx, "conference.example.net")
	replyFromTo(t, peer, readQuery(t, d), `<identity category="conference" type="text"/>`)
	r := <-ch
	if r.err != nil || r.a.Kind != AddressRoomService {
		t.Fatalf("ResolveAddress = %+v, %v, want kind roomService", r.a, r.err)
	}
}

func TestAddress_ResolveDomainOther(t *testing.T) {
	t.Parallel()
	t.Run("pubsub reply", func(t *testing.T) {
		t.Parallel()
		c, peer, d := servedClient(t, testConfig())
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		ch := resolveAsync(c, ctx, "pubsub.example.net")
		replyFromTo(t, peer, readQuery(t, d), `<identity category="pubsub" type="service"/>`)
		r := <-ch
		if r.err != nil || r.a.Kind != AddressUnknown {
			t.Fatalf("ResolveAddress = %+v, %v, want kind unknown", r.a, r.err)
		}
	})
	t.Run("service-unavailable", func(t *testing.T) {
		t.Parallel()
		c, peer, d := servedClient(t, testConfig())
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		ch := resolveAsync(c, ctx, "gone.example.net")
		replyErrorFromTo(t, peer, readQuery(t, d), "service-unavailable")
		r := <-ch
		if r.err != nil || r.a.Kind != AddressUnknown {
			t.Fatalf("ResolveAddress = %+v, %v, want kind unknown", r.a, r.err)
		}
	})
}

func TestAddress_ResolveRosterContact(t *testing.T) {
	t.Parallel()
	c, peer, d := servedClient(t, testConfig())
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c.mu.Lock()
	c.contacts["bob@example.net"] = "both"
	c.mu.Unlock()
	a, err := c.ResolveAddress(ctx, "bob@example.net")
	if err != nil || a.Kind != AddressPerson {
		t.Fatalf("ResolveAddress = %+v, %v, want kind person", a, err)
	}

	ch := resolveAsync(c, ctx, "carol@example.net")
	q := readQuery(t, d)
	if q.To != "carol@example.net" {
		t.Fatalf("first query To = %q, want carol@example.net (bob sent a query)", q.To)
	}
	replyFromTo(t, peer, q, `<identity category="account" type="registered"/>`)
	r := <-ch
	if r.err != nil || r.a.Kind != AddressPerson {
		t.Fatalf("ResolveAddress carol = %+v, %v, want kind person", r.a, r.err)
	}
}

func TestAddress_ResolveRosterJoinStillQueries(t *testing.T) {
	t.Parallel()
	c, peer, d := servedClient(t, testConfig())
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c.mu.Lock()
	c.contacts["room@conf.example.net"] = "both"
	c.mu.Unlock()
	ch := resolveAsync(c, ctx, "xmpp:room@conf.example.net?join")
	q := readQuery(t, d)
	if q.To != "room@conf.example.net" {
		t.Fatalf("query To = %q, want room@conf.example.net (a roster contact with ?join must still query)", q.To)
	}
	replyFromTo(t, peer, q, `<identity category="conference" type="text"/>`)
	r := <-ch
	if r.err != nil || r.a.Kind != AddressRoom || r.a.Action != ActionJoin {
		t.Fatalf("ResolveAddress = %+v, %v, want kind room, join", r.a, r.err)
	}
}

func TestAddress_ResolveDomainServerWins(t *testing.T) {
	t.Parallel()
	c, peer, d := servedClient(t, testConfig())
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ch := resolveAsync(c, ctx, "example.net")
	replyFromTo(t, peer, readQuery(t, d), `<identity category="server" type="im"/><identity category="conference" type="text"/>`)
	r := <-ch
	if r.err != nil || r.a.Kind != AddressServer {
		t.Fatalf("ResolveAddress = %+v, %v, want kind server (wins over conference/text)", r.a, r.err)
	}
}

func TestAddress_ResolveJoinMissingRoomDomainServer(t *testing.T) {
	t.Parallel()
	c, peer, d := servedClient(t, testConfig())
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ch := resolveAsync(c, ctx, "xmpp:nosuch@conference.example.net?join")
	replyErrorFromTo(t, peer, readQuery(t, d), "item-not-found")
	q := readQuery(t, d)
	if q.To != "conference.example.net" {
		t.Fatalf("second query To = %q, want conference.example.net", q.To)
	}
	replyFromTo(t, peer, q, `<identity category="server" type="im"/>`)
	r := <-ch
	if r.err != nil || r.a.Kind != AddressRoom || r.a.Room != nil || r.a.Action != ActionJoin {
		t.Fatalf("ResolveAddress = %+v, %v, want kind room, join, no Room", r.a, r.err)
	}
}

func TestAddress_ResolveJoinMissingRoomDomainError(t *testing.T) {
	t.Parallel()
	c, peer, d := servedClient(t, testConfig())
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ch := resolveAsync(c, ctx, "xmpp:nosuch@conference.example.net?join")
	replyErrorFromTo(t, peer, readQuery(t, d), "item-not-found")
	replyErrorFromTo(t, peer, readQuery(t, d), "forbidden")
	r := <-ch
	if r.err != nil || r.a.Kind != AddressRoom || r.a.Room != nil || r.a.Action != ActionJoin {
		t.Fatalf("ResolveAddress = %+v, %v, want kind room, join, no Room", r.a, r.err)
	}
}

func TestAddress_ResolveActionNoDisco(t *testing.T) {
	t.Parallel()
	c, _, _ := servedClient(t, testConfig())
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	tests := []struct {
		name string
		in   string
		kind AddressKind
	}{
		{"message", "xmpp:bob@example.net?message;body=hi", AddressPerson},
		{"roster", "xmpp:bob@example.net?roster", AddressPerson},
		{"register", "xmpp:example.net?register", AddressServer},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a, err := c.ResolveAddress(ctx, tt.in)
			if err != nil || a.Kind != tt.kind {
				t.Fatalf("ResolveAddress(%q) = %+v, %v, want kind %s", tt.in, a, err, tt.kind)
			}
		})
	}
}

func TestAddress_ResolveNoAddress(t *testing.T) {
	t.Parallel()
	c, err := New(testConfig())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	a, err := c.ResolveAddress(ctx, "xmpp:?message;body=Hi")
	if err != nil {
		t.Fatalf("ResolveAddress = %v, want nil error", err)
	}
	if a.Kind != AddressUnknown || a.JID != "" || a.Action != ActionMessage || a.Body != "Hi" {
		t.Fatalf("ResolveAddress = %+v, want unknown, no JID, message, body Hi", a)
	}
}

func TestAddress_ResolveRoomFacts(t *testing.T) {
	t.Parallel()
	t.Run("all facts true", func(t *testing.T) {
		t.Parallel()
		c, peer, d := servedClient(t, testConfig())
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		ch := resolveAsync(c, ctx, "lobby@conference.example.net")
		replyFromTo(t, peer, readQuery(t, d), `<identity category="conference" type="text" name="Lobby"/>`+
			`<feature var="muc_public"/><feature var="muc_membersonly"/>`+
			`<feature var="muc_passwordprotected"/><feature var="muc_nonanonymous"/>`)
		r := <-ch
		if r.err != nil || r.a.Kind != AddressRoom || r.a.Room == nil {
			t.Fatalf("ResolveAddress = %+v, %v, want kind room with facts", r.a, r.err)
		}
		f := *r.a.Room
		want := RoomFacts{Exists: true, Name: "Lobby", Public: true, MembersOnly: true, PasswordProtected: true, NonAnonymous: true, Occupants: -1}
		if f != want {
			t.Fatalf("RoomFacts = %+v, want %+v", f, want)
		}
	})
	t.Run("all facts false", func(t *testing.T) {
		t.Parallel()
		c, peer, d := servedClient(t, testConfig())
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		ch := resolveAsync(c, ctx, "lobby@conference.example.net")
		replyFromTo(t, peer, readQuery(t, d), `<identity category="conference" type="text" name="Lobby"/>`)
		r := <-ch
		if r.err != nil || r.a.Kind != AddressRoom || r.a.Room == nil {
			t.Fatalf("ResolveAddress = %+v, %v, want kind room with facts", r.a, r.err)
		}
		f := *r.a.Room
		want := RoomFacts{Exists: true, Name: "Lobby", Occupants: -1}
		if f != want {
			t.Fatalf("RoomFacts = %+v, want %+v", f, want)
		}
	})
	t.Run("roominfo form", func(t *testing.T) {
		t.Parallel()
		c, peer, d := servedClient(t, testConfig())
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		ch := resolveAsync(c, ctx, "lobby@conference.example.net")

		replyFromTo(t, peer, readQuery(t, d), `<identity category="conference" type="text" name="Lobby"/>`+
			`<x xmlns="jabber:x:data" type="result">`+
			`<field var="FORM_TYPE" type="hidden"><value>urn:example:other</value></field>`+
			`<field var="muc#roominfo_description"><value>Wrong form</value></field>`+
			`<field var="muc#roominfo_occupants"><value>9</value></field>`+
			`</x>`+
			`<x xmlns="jabber:x:data" type="result">`+
			`<field var="FORM_TYPE" type="hidden"><value>http://jabber.org/protocol/muc#roominfo</value></field>`+
			`<field var="muc#roominfo_description"><value>Where we meet</value></field>`+
			`<field var="muc#roominfo_subject"><value>Today's topic</value></field>`+
			`<field var="muc#roominfo_occupants"><value>3</value></field>`+
			`</x>`)
		r := <-ch
		if r.err != nil || r.a.Kind != AddressRoom || r.a.Room == nil {
			t.Fatalf("ResolveAddress = %+v, %v, want kind room with facts", r.a, r.err)
		}
		f := *r.a.Room
		want := RoomFacts{Exists: true, Name: "Lobby", Description: "Where we meet", Subject: "Today's topic", Occupants: 3}
		if f != want {
			t.Fatalf("RoomFacts = %+v, want %+v", f, want)
		}
	})
	for _, tc := range []struct {
		value string
		want  int
	}{
		{"x", -1},
		{"-2", -1},
		{"0", 0},
	} {
		t.Run("occupants "+tc.value, func(t *testing.T) {
			t.Parallel()
			c, peer, d := servedClient(t, testConfig())
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			ch := resolveAsync(c, ctx, "lobby@conference.example.net")
			replyFromTo(t, peer, readQuery(t, d), `<identity category="conference" type="text" name="Lobby"/>`+
				`<x xmlns="jabber:x:data" type="result">`+
				`<field var="FORM_TYPE" type="hidden"><value>http://jabber.org/protocol/muc#roominfo</value></field>`+
				`<field var="muc#roominfo_occupants"><value>`+tc.value+`</value></field>`+
				`</x>`)
			r := <-ch
			if r.err != nil || r.a.Room == nil || r.a.Room.Occupants != tc.want {
				t.Fatalf("Occupants = %+v, want %d (err %v)", r.a.Room, tc.want, r.err)
			}
		})
	}
}

func TestXEP0486_2_RoomFactsAvatarHash(t *testing.T) {
	t.Parallel()
	t.Run("field", func(t *testing.T) {
		t.Parallel()
		c, peer, d := servedClient(t, testConfig())
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		ch := resolveAsync(c, ctx, "lobby@conference.example.net")
		replyFromTo(t, peer, readQuery(t, d), `<identity category="conference" type="text" name="Lobby"/>`+
			avatarForm("BAD", raH1, raH2))
		r := <-ch
		if r.err != nil || r.a.Room == nil || r.a.Room.AvatarHash != raH1 {
			t.Fatalf("AvatarHash = %+v, want %q (err %v)", r.a.Room, raH1, r.err)
		}
	})
	t.Run("no field", func(t *testing.T) {
		t.Parallel()
		c, peer, d := servedClient(t, testConfig())
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		ch := resolveAsync(c, ctx, "lobby@conference.example.net")
		replyFromTo(t, peer, readQuery(t, d), `<identity category="conference" type="text" name="Lobby"/>`)
		r := <-ch
		if r.err != nil || r.a.Room == nil || r.a.Room.AvatarHash != "" {
			t.Fatalf("AvatarHash = %+v, want \"\" (err %v)", r.a.Room, r.err)
		}
	})
}

func TestAddress_ResolveMissingRoom(t *testing.T) {
	t.Parallel()
	c, peer, d := servedClient(t, testConfig())
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ch := resolveAsync(c, ctx, "nosuch@conference.example.net")
	replyErrorFromTo(t, peer, readQuery(t, d), "item-not-found")
	q := readQuery(t, d)
	if q.To != "conference.example.net" {
		t.Fatalf("second query To = %q, want conference.example.net", q.To)
	}
	replyFromTo(t, peer, q, `<identity category="conference" type="text"/>`)
	r := <-ch
	if r.err != nil || r.a.Kind != AddressRoom || r.a.Room == nil || r.a.Room.Exists || r.a.Room.Occupants != -1 {
		t.Fatalf("ResolveAddress = %+v, %v, want kind room, Exists false, Occupants -1", r.a, r.err)
	}
}

func TestAddress_ResolveItemNotFoundOnServer(t *testing.T) {
	t.Parallel()
	c, peer, d := servedClient(t, testConfig())
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ch := resolveAsync(c, ctx, "nobody@example.net")
	replyErrorFromTo(t, peer, readQuery(t, d), "item-not-found")
	q := readQuery(t, d)
	if q.To != "example.net" {
		t.Fatalf("second query To = %q, want example.net", q.To)
	}
	replyFromTo(t, peer, q, `<identity category="server" type="im"/>`)
	r := <-ch
	if r.err != nil || r.a.Kind != AddressPerson {
		t.Fatalf("ResolveAddress = %+v, %v, want kind person", r.a, r.err)
	}
}

func TestAddress_ResolvePersonByError(t *testing.T) {
	t.Parallel()
	c, peer, d := servedClient(t, testConfig())
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ch := resolveAsync(c, ctx, "bob@example.net")
	replyErrorFromTo(t, peer, readQuery(t, d), "service-unavailable")
	r := <-ch
	if r.err != nil || r.a.Kind != AddressPerson {
		t.Fatalf("ResolveAddress = %+v, %v, want kind person", r.a, r.err)
	}
	assertNoMoreQueries(t, c, peer, d)
}

func TestAddress_ResolvePersonByIdentity(t *testing.T) {
	t.Parallel()
	c, peer, d := servedClient(t, testConfig())
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ch := resolveAsync(c, ctx, "bob@example.net")
	replyFromTo(t, peer, readQuery(t, d), `<identity category="account" type="registered"/>`)
	r := <-ch
	if r.err != nil || r.a.Kind != AddressPerson || r.a.Room != nil {
		t.Fatalf("ResolveAddress = %+v, %v, want kind person, no Room", r.a, r.err)
	}
}

func TestAddress_ResolveJoinError(t *testing.T) {
	t.Parallel()
	c, peer, d := servedClient(t, testConfig())
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ch := resolveAsync(c, ctx, "xmpp:room@conf.example.net?join")
	replyErrorFromTo(t, peer, readQuery(t, d), "forbidden")
	r := <-ch
	if r.err != nil || r.a.Kind != AddressRoom || r.a.Room != nil || r.a.Action != ActionJoin {
		t.Fatalf("ResolveAddress = %+v, %v, want kind room, join, no Room", r.a, r.err)
	}
	assertNoMoreQueries(t, c, peer, d)
}

func TestAddress_ResolveNotReachable(t *testing.T) {
	t.Parallel()
	t.Run("local@host first query", func(t *testing.T) {
		t.Parallel()
		c, peer, d := servedClient(t, testConfig())
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		ch := resolveAsync(c, ctx, "bob@far.example")
		replyErrorFromTo(t, peer, readQuery(t, d), string(stanza.RemoteServerNotFound))
		r := <-ch
		checkNotReachable(t, r.err, string(stanza.RemoteServerNotFound))
	})
	t.Run("local@host domain fallback", func(t *testing.T) {
		t.Parallel()
		c, peer, d := servedClient(t, testConfig())
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		ch := resolveAsync(c, ctx, "bob@far.example")
		replyErrorFromTo(t, peer, readQuery(t, d), "item-not-found")
		replyErrorFromTo(t, peer, readQuery(t, d), string(stanza.RemoteServerTimeout))
		r := <-ch
		checkNotReachable(t, r.err, string(stanza.RemoteServerTimeout))
	})
	t.Run("domain", func(t *testing.T) {
		t.Parallel()
		c, peer, d := servedClient(t, testConfig())
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		ch := resolveAsync(c, ctx, "far.example")
		replyErrorFromTo(t, peer, readQuery(t, d), string(stanza.RemoteServerNotFound))
		r := <-ch
		checkNotReachable(t, r.err, string(stanza.RemoteServerNotFound))
	})
}

func checkNotReachable(t *testing.T, err error, condition string) {
	t.Helper()
	if !errors.Is(err, ErrNotReachable) {
		t.Fatalf("err = %v, want errors.Is ErrNotReachable", err)
	}
	var se *StanzaError
	if !errors.As(err, &se) || se.Condition != condition {
		t.Fatalf("err = %v, want *StanzaError %s", err, condition)
	}
}

func TestAddress_ResolveCtxDeadline(t *testing.T) {
	t.Parallel()
	c, _, _ := servedClient(t, testConfig())
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	a, err := c.ResolveAddress(ctx, "bob@example.net")
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("ResolveAddress = %+v, %v, want context.DeadlineExceeded", a, err)
	}
}

func TestAddress_ResolveNotConnected(t *testing.T) {
	t.Parallel()
	c, err := New(testConfig())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	a, err := c.ResolveAddress(ctx, "bob@example.net")
	if !errors.Is(err, ErrNotConnected) {
		t.Fatalf("ResolveAddress = %+v, %v, want ErrNotConnected", a, err)
	}
}

func TestAddress_ResolveInvalid(t *testing.T) {
	t.Parallel()
	c, _, _ := servedClient(t, testConfig())
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	a, err := c.ResolveAddress(ctx, "xmpp:?")
	if !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("ResolveAddress = %+v, %v, want ErrInvalidArgument", a, err)
	}
}

func TestAddress_ResolveInvitePage(t *testing.T) {
	t.Parallel()
	c, err := New(testConfig())
	if err != nil {
		t.Fatal(err)
	}
	_, n := newInvitePageSrv(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Add("Link", `<xmpp:bob@example.net?roster;preauth=T>`)
	})
	c.invite = n
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	a, err := c.ResolveAddress(ctx, "https://invite.example.com/x")
	if err != nil || a.Kind != AddressPerson || a.Action != ActionRoster || a.Preauth != "T" {
		t.Fatalf("ResolveAddress = %+v, %v, want person/roster Preauth T", a, err)
	}
}

func TestAddress_ResolveInvitePageRoom(t *testing.T) {
	t.Parallel()
	c, peer, d := servedClient(t, testConfig())
	_, n := newInvitePageSrv(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Add("Link", `<xmpp:room@conference.example.net>`)
	})
	c.mu.Lock()
	c.invite = n
	c.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ch := resolveAsync(c, ctx, "https://invite.example.com/x")
	q := readQuery(t, d)
	if q.To != "room@conference.example.net" {
		t.Fatalf("disco#info To = %q, want room@conference.example.net", q.To)
	}
	replyFromTo(t, peer, q, `<identity category="conference" type="text"/>`)
	r := <-ch
	if r.err != nil || r.a.Kind != AddressRoom || r.a.Room == nil || !r.a.Room.Exists {
		t.Fatalf("ResolveAddress = %+v, %v, want kind room, Exists true", r.a, r.err)
	}
}

func TestAddress_ResolveInvitePageAppDial(t *testing.T) {
	t.Parallel()
	cfg := testConfig()
	cfg.Dial = func(context.Context, string) (net.Conn, error) {
		return nil, errors.New("app dial must not be used for an invite page fetch")
	}
	c, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	c.invite = inviteNet{dial: func(context.Context, string, string) (net.Conn, error) {
		return nil, errors.New("invite dial must not be called with Config.Dial set")
	}}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	a, err := c.ResolveAddress(ctx, "https://invite.example.com/x")
	if !errors.Is(err, ErrInvitePage) {
		t.Fatalf("ResolveAddress = %+v, %v, want ErrInvitePage", a, err)
	}
}

func TestAddress_ResolveInvitePageAccountProxy(t *testing.T) {
	t.Parallel()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Add("Link", `<xmpp:alice@example.com?roster>`)
	}))
	t.Cleanup(srv.Close)
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())

	proxy := proxytest.Start(t, "socks5", "", "", func(target string) (string, string) {
		if target != "invite.example.com:443" {
			return "", ""
		}
		return "tcp", srv.Listener.Addr().String()
	})
	cfg := testConfig()
	cfg.Proxy = proxy.URL
	c, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	c.invite.roots = pool

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	a, err := c.ResolveAddress(ctx, "https://invite.example.com/x")
	if err != nil || a.JID != "alice@example.com" {
		t.Fatalf("ResolveAddress = %+v, %v, want alice@example.com", a, err)
	}
	want := []proxytest.Request{{Target: "invite.example.com:443", Name: true}}
	if got := proxy.Requests(); !reflect.DeepEqual(got, want) {
		t.Fatalf("Requests() = %+v, want %+v", got, want)
	}
}
