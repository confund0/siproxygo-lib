// SPDX-License-Identifier: AGPL-3.0-only

package bisat

import (
	"context"
	"encoding/xml"
	"errors"
	"log/slog"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestXEP0172_4_1_SubscribeNick(t *testing.T) {
	t.Parallel()
	p := peerPresences(t, 1, func(ctx context.Context, c *Client) error {
		return c.Subscribe(ctx, "bob@example.net/a", " Alice ")
	})[0]
	if p.To != "bob@example.net" || p.Type != "subscribe" || !slices.Equal(p.Nick, []string{"Alice"}) {
		t.Fatalf("got %+v, want type subscribe to bob@example.net with nick Alice", p)
	}

	p = peerPresences(t, 1, func(ctx context.Context, c *Client) error {
		return c.Subscribe(ctx, "bob@example.net/a", "")
	})[0]
	if p.Nick != nil {
		t.Fatalf("got %+v, want no nick", p)
	}
}

func TestXEP0172_4_1_SubscribeBadNick(t *testing.T) {
	t.Parallel()
	c, err := New(testConfig())
	if err != nil {
		t.Fatal(err)
	}
	for _, nick := range []string{"a\x00b", "\xff"} {
		err := c.Subscribe(context.Background(), "bob@example.net", nick)
		if !errors.Is(err, ErrInvalidArgument) {
			t.Errorf("nick %q: err = %v, want ErrInvalidArgument", nick, err)
		}
		if errors.Is(err, ErrNotConnected) {
			t.Errorf("nick %q: err = %v, want not ErrNotConnected", nick, err)
		}
	}
}

func TestXEP0172_4_1_SubscriptionRequestNick(t *testing.T) {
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
	feed(t, c, `<presence xmlns="jabber:client" type="subscribe" id="s1" from="bob@example.net/a">`+
		`<nick xmlns="http://jabber.org/protocol/nick"> Bob </nick>`+
		`<nick xmlns="http://jabber.org/protocol/nick">Other</nick></presence>`)
	want := SubscriptionRequest{From: "bob@example.net", Nick: "Bob"}
	if got := waitEvent(t, ch); got != want {
		t.Fatalf("got %#v, want %+v", got, want)
	}
	if log := buf.String(); !strings.Contains(log, "nick_len") || strings.Contains(log, "Bob") {
		t.Fatalf("log wants nick_len and no nick text:\n%s", log)
	}
}

func TestXEP0172_4_1_NoNickInBroadcast(t *testing.T) {
	t.Parallel()
	p := peerPresences(t, 1, func(ctx context.Context, c *Client) error {
		return c.SetPresence(ctx, "away", "")
	})[0]
	if p.Nick != nil {
		t.Fatalf("got %+v, want no nick in SetPresence", p)
	}

	c, err := New(testConfig())
	if err != nil {
		t.Fatal(err)
	}
	sess, peer := pipeSession(t, c)
	errc := make(chan error, 1)
	go func() { errc <- c.start(context.Background(), sess) }()
	if err := peer.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	d := xml.NewDecoder(peer)

	var iq struct{ XMLName xml.Name }
	for range 2 {
		if err := d.Decode(&iq); err != nil {
			t.Fatal(err)
		}
	}
	var initial sentPresence
	if err := d.Decode(&initial); err != nil {
		t.Fatal(err)
	}
	if err := <-errc; err != nil {
		t.Fatal(err)
	}
	if initial.Nick != nil {
		t.Fatalf("got %+v, want no nick in the initial presence", initial)
	}

	c2, ch := handlerClient(t)
	feed(t, c2, `<presence xmlns="jabber:client" from="bob@example.net/a">`+
		`<nick xmlns="http://jabber.org/protocol/nick">Bob</nick></presence>`)
	want := PresenceChanged{From: "bob@example.net/a", Available: true}
	if got := waitEvent(t, ch); got != want {
		t.Fatalf("got %#v, want %+v", got, want)
	}
	noEvent(t, ch)
}
