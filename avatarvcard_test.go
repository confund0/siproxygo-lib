// SPDX-License-Identifier: AGPL-3.0-only

package bisat

import (
	"context"
	"strings"
	"testing"
	"time"
)

func avatarPush(from, hash, mime string) string {
	meta := `<metadata xmlns="` + nsAvatarMetadata + `"/>`
	id := "x"
	if hash != "" {
		id = hash
		meta = `<metadata xmlns="` + nsAvatarMetadata + `"><info bytes="1" id="` + hash + `" type="` + mime + `"/></metadata>`
	}
	return pepMsg(from, `<items node="`+nsAvatarMetadata+`"><item id="`+id+`">`+meta+`</item></items>`)
}

func avatarPresenceXML(from, hash string) string {
	return `<presence xmlns="jabber:client" from="` + from + `"><x xmlns="` + nsVCardUpdate + `"><photo>` + hash + `</photo></x></presence>`
}

func feedPresenceAvatar(t *testing.T, c *Client, ch <-chan Event, raw string) (AvatarChanged, bool) {
	t.Helper()
	feed(t, c, raw)
	if _, ok := waitEvent(t, ch).(PresenceChanged); !ok {
		t.Fatal("want a PresenceChanged event first")
	}
	select {
	case e := <-ch:
		av, ok := e.(AvatarChanged)
		if !ok {
			t.Fatalf("got %#v, want AvatarChanged or none", e)
		}
		return av, true
	case <-time.After(50 * time.Millisecond):
		return AvatarChanged{}, false
	}
}

func TestXEP0153_4_1_EmptyUpdateInPresence(t *testing.T) {
	t.Parallel()
	ps := peerPresences(t, 2, func(ctx context.Context, c *Client) error {
		if err := c.SetPresence(ctx, "away", "lunch"); err != nil {
			return err
		}
		return c.SetIdleSince(ctx, time.Now())
	})
	for _, p := range ps {
		if len(p.Update) != 1 || p.Update[0].Photo != nil {
			t.Fatalf("got %+v, want exactly one empty update child", p)
		}
	}
}

func TestXEP0153_3_2_PresenceHash(t *testing.T) {
	t.Parallel()
	c, ch := handlerClient(t)
	c.mu.Lock()
	c.contacts["bob@example.net"] = "both"
	c.mu.Unlock()

	av, ok := feedPresenceAvatar(t, c, ch, avatarPresenceXML("bob@example.net/a", testAvatarHash))
	if want := (AvatarChanged{JID: "bob@example.net", Hash: testAvatarHash, Source: "vcard"}); !ok || av != want {
		t.Fatalf("got %#v, %v, want %#v, true", av, ok, want)
	}

	if av, ok := feedPresenceAvatar(t, c, ch, avatarPresenceXML("bob@example.net/a", testAvatarHash)); ok {
		t.Fatalf("got %#v, want none: same hash", av)
	}

	av, ok = feedPresenceAvatar(t, c, ch, `<presence xmlns="jabber:client" from="bob@example.net/a">`+
		`<x xmlns="`+nsVCardUpdate+`"><photo/></x></presence>`)
	if want := (AvatarChanged{JID: "bob@example.net", Source: "vcard"}); !ok || av != want {
		t.Fatalf("got %#v, %v, want %#v, true", av, ok, want)
	}

	if av, ok := feedPresenceAvatar(t, c, ch, `<presence xmlns="jabber:client" from="bob@example.net/a">`+
		`<x xmlns="`+nsVCardUpdate+`"/></presence>`); ok {
		t.Fatalf("got %#v, want none: no photo child", av)
	}

	for _, bad := range []string{strings.ToUpper(testAvatarHash), testAvatarHash[:39]} {
		if av, ok := feedPresenceAvatar(t, c, ch, avatarPresenceXML("bob@example.net/a", bad)); ok {
			t.Fatalf("got %#v, want none: bad hash %q", av, bad)
		}
	}

	if av, ok := feedPresenceAvatar(t, c, ch, avatarPresenceXML("carol@example.net/a", testAvatarHash)); ok {
		t.Fatalf("got %#v, want none: carol not in roster", av)
	}

	unavail := `<presence xmlns="jabber:client" type="unavailable" from="bob@example.net/a">` +
		`<x xmlns="` + nsVCardUpdate + `"><photo>` + testAvatarHash + `</photo></x></presence>`
	if av, ok := feedPresenceAvatar(t, c, ch, unavail); ok {
		t.Fatalf("got %#v, want none: unavailable", av)
	}

	av, ok = feedPresenceAvatar(t, c, ch, avatarPresenceXML("alice@example.net/tablet", testAvatarHash))
	if want := (AvatarChanged{JID: "alice@example.net", Hash: testAvatarHash, Source: "vcard"}); !ok || av != want {
		t.Fatalf("got %#v, %v, want %#v, true", av, ok, want)
	}
}

func TestXEP0153_3_2_PEPWins(t *testing.T) {
	t.Parallel()
	c, ch := handlerClient(t)
	c.mu.Lock()
	c.contacts["bob@example.net"] = "both"
	c.mu.Unlock()
	h1, h2 := testAvatarHash, "cafebabecafebabecafebabecafebabecafebabe"

	feed(t, c, avatarPush("bob@example.net", h1, "image/png"))
	want := AvatarChanged{JID: "bob@example.net", Hash: h1, Type: "image/png", Source: "pep"}
	if got := waitEvent(t, ch); got != want {
		t.Fatalf("got %#v, want %#v", got, want)
	}

	if av, ok := feedPresenceAvatar(t, c, ch, avatarPresenceXML("bob@example.net/a", h2)); ok {
		t.Fatalf("got %#v, want none: PEP wins over presence", av)
	}

	feed(t, c, avatarPush("bob@example.net", "", ""))
	want = AvatarChanged{JID: "bob@example.net", Source: "pep"}
	if got := waitEvent(t, ch); got != want {
		t.Fatalf("got %#v, want %#v", got, want)
	}
	av, ok := feedPresenceAvatar(t, c, ch, avatarPresenceXML("bob@example.net/a", h2))
	if want := (AvatarChanged{JID: "bob@example.net", Hash: h2, Source: "vcard"}); !ok || av != want {
		t.Fatalf("got %#v, %v, want %#v, true", av, ok, want)
	}

	feed(t, c, avatarPush("bob@example.net", h1, "image/png"))
	want = AvatarChanged{JID: "bob@example.net", Hash: h1, Type: "image/png", Source: "pep"}
	if got := waitEvent(t, ch); got != want {
		t.Fatalf("got %#v, want %#v", got, want)
	}
	if av, ok := feedPresenceAvatar(t, c, ch, avatarPresenceXML("bob@example.net/a", h1)); ok {
		t.Fatalf("got %#v, want none: PEP wins over presence", av)
	}
	feed(t, c, avatarPush("bob@example.net", "", ""))
	want = AvatarChanged{JID: "bob@example.net", Source: "pep"}
	if got := waitEvent(t, ch); got != want {
		t.Fatalf("got %#v, want %#v", got, want)
	}

	av, ok = feedPresenceAvatar(t, c, ch, avatarPresenceXML("bob@example.net/a", h1))
	if want := (AvatarChanged{JID: "bob@example.net", Hash: h1, Source: "vcard"}); !ok || av != want {
		t.Fatalf("got %#v, %v, want %#v, true", av, ok, want)
	}

	feed(t, c, avatarPush("bob@example.net", h2, "image/png"))
	waitEvent(t, ch)
	if av, ok := feedPresenceAvatar(t, c, ch, avatarPresenceXML("bob@example.net/a", h2)); ok {
		t.Fatalf("got %#v, want none: PEP wins over presence", av)
	}
	feed(t, c, avatarPush("bob@example.net", h1, "image/png"))
	waitEvent(t, ch)
	feed(t, c, avatarPush("bob@example.net", "", ""))
	want = AvatarChanged{JID: "bob@example.net", Source: "pep"}
	if got := waitEvent(t, ch); got != want {
		t.Fatalf("stale mirror: got %#v, want %#v", got, want)
	}
}

func TestXEP0153_3_2_StrangerNoState(t *testing.T) {
	t.Parallel()
	c, ch := handlerClient(t)
	feed(t, c, avatarPush("eve@evil.example", testAvatarHash, "image/png"))
	want := AvatarChanged{JID: "eve@evil.example", Hash: testAvatarHash, Type: "image/png", Source: "pep"}
	if got := waitEvent(t, ch); got != want {
		t.Fatalf("got %#v, want %#v", got, want)
	}
	c.mu.Lock()
	n := len(c.avatars)
	c.mu.Unlock()
	if n != 0 {
		t.Fatalf("c.avatars has %d entries, want 0", n)
	}
}

func TestXEP0153_3_2_NewSessionResetsState(t *testing.T) {
	t.Parallel()
	srv := newSMServer(t)
	c, ch := smClient(t, testConfig(), srv)
	smConnect(t, c, srv)
	waitConnected(t, ch)
	c.mu.Lock()
	c.avatars["bob@example.net"] = avatarState{pep: testAvatarHash, last: testAvatarHash}
	c.mu.Unlock()
	srv.mu.Lock()
	srv.failResume = true
	srv.mu.Unlock()
	srv.drop()
	evs := waitConnected(t, ch)
	if sc := evs[len(evs)-1].(StateChanged); sc.Resumed {
		t.Fatalf("got %+v, want a new session", sc)
	}
	c.mu.Lock()
	n := len(c.avatars)
	c.mu.Unlock()
	if n != 0 {
		t.Fatalf("c.avatars has %d entries after a new session, want 0", n)
	}
}
