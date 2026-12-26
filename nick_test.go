// SPDX-License-Identifier: AGPL-3.0-only

package bisat

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestXEP0172_3_NickElement(t *testing.T) {
	t.Parallel()
	c, peer, d := servedClient(t, testConfig())
	ch := async(func() (struct{}, error) { return struct{}{}, c.PublishNick(context.Background(), " Al & <Co> ") })
	replyIQ(t, peer, readIQ(t, d, "disco#info"), "result", ownDisco(nsPublishOptions))

	q := readIQ(t, d, `<publish node="`+nsNick+`">`)
	want := `<item id="current"><nick xmlns="http://jabber.org/protocol/nick">Al &amp; &lt;Co&gt;</nick></item>`
	if !strings.Contains(q.Inner, want) {
		t.Fatalf("got %s, want %s", q.Inner, want)
	}
	replyIQ(t, peer, q, "result", "")
	if _, err := wait(t, ch); err != nil {
		t.Fatal(err)
	}
}

func TestXEP0172_4_3_PublishNick(t *testing.T) {
	t.Parallel()
	c, peer, d := servedClient(t, testConfig())
	ch := async(func() (struct{}, error) { return struct{}{}, c.PublishNick(context.Background(), "Alice") })
	replyIQ(t, peer, readIQ(t, d, "disco#info"), "result", ownDisco(nsPublishOptions))

	q := readIQ(t, d, `<publish node="`+nsNick+`">`)
	if !strings.Contains(q.Inner, `<value>presence</value>`) {
		t.Fatalf("got %s, want access_model presence", q.Inner)
	}
	if !strings.Contains(q.Inner, `<value>true</value>`) {
		t.Fatalf("got %s, want persist_items true", q.Inner)
	}
	replyIQ(t, peer, q, "result", "")
	if _, err := wait(t, ch); err != nil {
		t.Fatal(err)
	}
}

func TestXEP0172_4_3_PublishEmptyDeletesNode(t *testing.T) {
	t.Parallel()
	c, peer, d := servedClient(t, testConfig())
	ch := async(func() (struct{}, error) { return struct{}{}, c.PublishNick(context.Background(), "") })
	q := readIQ(t, d, `<delete node="`+nsNick+`">`)
	replyIQ(t, peer, q, "error", itemNotFound)
	if _, err := wait(t, ch); err != nil {
		t.Fatal(err)
	}
}

func TestXEP0172_4_3_PublishBadNickRefused(t *testing.T) {
	t.Parallel()
	c, peer, _ := servedClient(t, testConfig())
	for _, nick := range []string{"a\x00b", "a\nb", "\xff"} {
		ch := async(func() (struct{}, error) { return struct{}{}, c.PublishNick(context.Background(), nick) })
		if _, err := wait(t, ch); !errors.Is(err, ErrInvalidArgument) {
			t.Errorf("%q: got %v, want ErrInvalidArgument", nick, err)
		}
	}

	if err := peer.SetReadDeadline(time.Now().Add(100 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if n, err := peer.Read(make([]byte, 1)); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("peer read %d bytes, err %v; want nothing written", n, err)
	}
}

func TestXEP0172_4_3_NickEvent(t *testing.T) {
	t.Parallel()
	c, ch := handlerClient(t)
	feed(t, c, pepMsg("bob@example.net", `<items node="`+nsNick+`"><item id="current"><nick xmlns="`+nsNick+`"> Bob </nick></item></items>`))
	want := NickChanged{JID: "bob@example.net", Nick: "Bob", Source: "pep"}
	got := waitEvent(t, ch)
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %#v, want %#v", got, want)
	}
	if k := eventKey(got); k != (Key{Kind: KeyJID, JID: "bob@example.net"}) {
		t.Fatalf("key %+v, want KeyJID bob@example.net", k)
	}
}

func TestXEP0172_4_3_OwnNickEvent(t *testing.T) {
	t.Parallel()
	c, ch := handlerClient(t)
	feed(t, c, pepMsg("", `<items node="`+nsNick+`"><item id="current"><nick xmlns="`+nsNick+`">Alice</nick></item></items>`))
	want := NickChanged{JID: "alice@example.net", Nick: "Alice", Source: "pep"}
	if got := waitEvent(t, ch); !reflect.DeepEqual(got, want) {
		t.Fatalf("got %#v, want %#v", got, want)
	}
}

func TestXEP0172_4_3_NickCleared(t *testing.T) {
	t.Parallel()
	c, ch := handlerClient(t)
	want := NickChanged{JID: "bob@example.net", Source: "pep"}
	feed(t, c, pepMsg("bob@example.net", `<items node="`+nsNick+`"><item id="current"><nick xmlns="`+nsNick+`"/></item></items>`))
	if got := waitEvent(t, ch); !reflect.DeepEqual(got, want) {
		t.Fatalf("empty nick: got %#v, want %#v", got, want)
	}
	feed(t, c, pepMsg("bob@example.net", `<items node="`+nsNick+`"><retract id="current"/></items>`))
	if got := waitEvent(t, ch); !reflect.DeepEqual(got, want) {
		t.Fatalf("retract: got %#v, want %#v", got, want)
	}
	for _, s := range []string{`<purge node="` + nsNick + `"/>`, `<delete node="` + nsNick + `"/>`} {
		feed(t, c, pepMsg("bob@example.net", s))
		if got := waitEvent(t, ch); !reflect.DeepEqual(got, want) {
			t.Fatalf("%s: got %#v, want %#v", s, got, want)
		}
	}
}

func TestXEP0172_4_3_HostilePushDropped(t *testing.T) {
	t.Parallel()
	c, ch := handlerClient(t)
	for _, s := range []string{
		`<items node="` + nsNick + `"><item id="current"/></items>`,
		`<items node="` + nsNick + `"><item id="current"><foo xmlns="x"/></item></items>`,
		`<items node="` + nsNick + `"><item id="current"><nick xmlns="urn:example:other">Bob</nick></item></items>`,
		`<items node="` + nsNick + `"><item id="current"><nick xmlns="` + nsNick + `">Bob&#10;Admin</nick></item></items>`,
	} {
		feed(t, c, pepMsg("bob@example.net", s))
	}
	noEvent(t, ch)
}

func TestXEP0172_4_3_NickNotLogged(t *testing.T) {
	t.Parallel()
	var buf logBuf
	ch := make(chan Event, 4)
	cfg := testConfig()
	cfg.OnEvent = func(e Event) { ch <- e }
	cfg.Logger = slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	c, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	feed(t, c, pepMsg("bob@example.net", `<items node="`+nsNick+`"><item id="current"><nick xmlns="`+nsNick+`">secret-nick</nick></item></items>`))
	waitEvent(t, ch)
	if log := buf.String(); !strings.Contains(log, "event=nick_changed") || strings.Contains(log, "secret-nick") {
		t.Fatalf("log wants a nick_changed line and no secret-nick:\n%s", log)
	}
}
