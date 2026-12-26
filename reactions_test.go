// SPDX-License-Identifier: AGPL-3.0-only

package bisat

import (
	"context"
	"errors"
	"slices"
	"testing"
)

type reactionsMsg struct {
	ID        string `xml:"id,attr"`
	Type      string `xml:"type,attr"`
	Reactions []struct {
		ID       string   `xml:"id,attr"`
		Reaction []string `xml:"reaction"`
	} `xml:"urn:xmpp:reactions:0 reactions"`
	Store    *struct{} `xml:"urn:xmpp:hints store"`
	MUCUser  *struct{} `xml:"http://jabber.org/protocol/muc#user x"`
	OriginID struct {
		ID string `xml:"id,attr"`
	} `xml:"urn:xmpp:sid:0 origin-id"`
}

func wantReactionsMsg(t *testing.T, m reactionsMsg, id, target string, want []string) {
	t.Helper()
	switch {
	case m.ID != id:
		t.Errorf("id %q, want %q", m.ID, id)
	case len(m.Reactions) != 1:
		t.Errorf("%d reactions elements, want 1", len(m.Reactions))
	case m.Reactions[0].ID != target:
		t.Errorf("reactions id %q, want %q", m.Reactions[0].ID, target)
	case !slices.Equal(m.Reactions[0].Reaction, want):
		t.Errorf("reactions %v, want %v", m.Reactions[0].Reaction, want)
	case m.Store == nil:
		t.Error("no store hint")
	case m.OriginID.ID != id:
		t.Errorf("origin-id %q, want %q", m.OriginID.ID, id)
	}
}

func TestXEP0444_3_1_ReactStanza(t *testing.T) {
	t.Parallel()
	t.Run("chat", func(t *testing.T) {
		c, _, d := servedClient(t, testConfig())
		resCh := async(func() (string, error) {
			return c.React(context.Background(), "bob@example.net/a", "msg-1", []string{"👋", "🐢"})
		})
		var m reactionsMsg
		if err := d.Decode(&m); err != nil {
			t.Fatal(err)
		}
		id, err := wait(t, resCh)
		if err != nil {
			t.Fatal(err)
		}
		if m.Type != "chat" {
			t.Fatalf("type %q, want chat", m.Type)
		}
		wantReactionsMsg(t, m, id, "msg-1", []string{"👋", "🐢"})
	})
	t.Run("groupchat", func(t *testing.T) {
		c, peer, d, evCh, _ := roomClient(t)
		joinRoom(t, c, peer, d, evCh)
		resCh := async(func() (string, error) {
			return c.ReactInRoom(context.Background(), testRoom, "stanza-1", []string{"🐢"})
		})
		var m reactionsMsg
		if err := d.Decode(&m); err != nil {
			t.Fatal(err)
		}
		id, err := wait(t, resCh)
		if err != nil {
			t.Fatal(err)
		}
		if m.Type != "groupchat" {
			t.Fatalf("type %q, want groupchat", m.Type)
		}
		wantReactionsMsg(t, m, id, "stanza-1", []string{"🐢"})
	})
	t.Run("empty", func(t *testing.T) {
		c, _, d := servedClient(t, testConfig())
		resCh := async(func() (string, error) {
			return c.React(context.Background(), "bob@example.net/a", "msg-1", nil)
		})
		var m reactionsMsg
		if err := d.Decode(&m); err != nil {
			t.Fatal(err)
		}
		id, err := wait(t, resCh)
		if err != nil {
			t.Fatal(err)
		}
		wantReactionsMsg(t, m, id, "msg-1", nil)
	})
	t.Run("pm", func(t *testing.T) {
		c, peer, d, evCh, _ := roomClient(t)
		joinRoom(t, c, peer, d, evCh)
		resCh := async(func() (string, error) {
			return c.React(context.Background(), testRoom+"/bob", "msg-1", []string{"🐢"})
		})
		var m reactionsMsg
		if err := d.Decode(&m); err != nil {
			t.Fatal(err)
		}
		id, err := wait(t, resCh)
		if err != nil {
			t.Fatal(err)
		}
		if m.Type != "chat" || m.MUCUser == nil {
			t.Fatalf("type %q, muc#user x %v; want chat with the x element", m.Type, m.MUCUser != nil)
		}
		wantReactionsMsg(t, m, id, "msg-1", []string{"🐢"})
	})
}

func TestXEP0444_4_NoDuplicateSend(t *testing.T) {
	t.Parallel()
	c, _, d := servedClient(t, testConfig())
	resCh := async(func() (string, error) {
		return c.React(context.Background(), "bob@example.net/a", "msg-1", []string{"👍", "👍", "🎉"})
	})
	var m reactionsMsg
	if err := d.Decode(&m); err != nil {
		t.Fatal(err)
	}
	id, err := wait(t, resCh)
	if err != nil {
		t.Fatal(err)
	}
	wantReactionsMsg(t, m, id, "msg-1", []string{"👍", "🎉"})
}

func TestXEP0444_3_3_ErrorReported(t *testing.T) {
	t.Parallel()
	ch := make(chan Event, 4)
	cfg := testConfig()
	cfg.OnEvent = func(e Event) { ch <- e }
	c, peer, d := servedClient(t, cfg)
	resCh := async(func() (string, error) {
		return c.React(context.Background(), "bob@example.net/a", "msg-1", []string{"👍"})
	})
	readEl(t, d, "message")
	id, err := wait(t, resCh)
	if err != nil {
		t.Fatal(err)
	}
	writeRaw(t, peer, `<message xmlns="jabber:client" type="error" from="bob@example.net/a" id="`+id+`">`+
		`<error type="modify"><not-acceptable xmlns="urn:ietf:params:xml:ns:xmpp-stanzas"/></error></message>`)
	got := nextEvent[MessageError](t, ch)
	if got.ID != id || got.Err == nil || got.Err.Condition != "not-acceptable" {
		t.Fatalf("got %+v, want MessageError id %q, not-acceptable", got, id)
	}
}

func TestXEP0444_4_2_GroupchatStanzaID(t *testing.T) {
	t.Parallel()
	c, peer, d, ch, _ := roomClient(t)
	joinRoom(t, c, peer, d, ch, nsSID)
	writeRaw(t, peer, roomMsg("bob", "m1", `<body>hi</body>`+
		`<stanza-id xmlns="urn:xmpp:sid:0" id="sid1" by="`+testRoom+`"/>`))
	recv := nextEvent[MessageReceived](t, ch)
	if recv.RefID() != "sid1" {
		t.Fatalf("RefID() = %q, want sid1", recv.RefID())
	}
	resCh := async(func() (string, error) {
		return c.ReactInRoom(context.Background(), testRoom, recv.RefID(), []string{"👋"})
	})
	var m reactionsMsg
	if err := d.Decode(&m); err != nil {
		t.Fatal(err)
	}
	id, err := wait(t, resCh)
	if err != nil {
		t.Fatal(err)
	}
	wantReactionsMsg(t, m, id, "sid1", []string{"👋"})
}

func TestXEP0444_NoTargetRefused(t *testing.T) {
	t.Parallel()
	t.Run("React", func(t *testing.T) {
		c, _, _ := servedClient(t, testConfig())
		if _, err := c.React(context.Background(), "bob@example.net/a", "", []string{"👍"}); !errors.Is(err, ErrInvalidArgument) {
			t.Fatalf("err = %v, want ErrInvalidArgument", err)
		}
	})
	t.Run("ReactInRoom", func(t *testing.T) {
		c, peer, d, evCh, _ := roomClient(t)
		joinRoom(t, c, peer, d, evCh)
		if _, err := c.ReactInRoom(context.Background(), testRoom, "", []string{"👍"}); !errors.Is(err, ErrInvalidArgument) {
			t.Fatalf("err = %v, want ErrInvalidArgument", err)
		}
	})
}

func TestInvalidArgument_ReactRetract(t *testing.T) {
	c, peer, d := servedClient(t, testConfig())
	if _, err := c.React(context.Background(), "@example.net", "sid1", []string{"👍"}); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("React err = %v, want ErrInvalidArgument", err)
	}
	if _, err := c.Retract(context.Background(), "@example.net", "sid1"); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("Retract err = %v, want ErrInvalidArgument", err)
	}
	if err := c.ModerateMessage(context.Background(), "example.net", "sid1", ""); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("ModerateMessage err = %v, want ErrInvalidArgument", err)
	}
	noStanza(t, peer, d)
}
