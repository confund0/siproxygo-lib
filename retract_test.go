// SPDX-License-Identifier: AGPL-3.0-only

package bisat

import (
	"context"
	"encoding/xml"
	"errors"
	"testing"
)

type retractMsg struct {
	ID      string `xml:"id,attr"`
	Type    string `xml:"type,attr"`
	Retract struct {
		ID string `xml:"id,attr"`
	} `xml:"urn:xmpp:message-retract:1 retract"`
	Fallback struct {
		For string `xml:"for,attr"`
	} `xml:"urn:xmpp:fallback:0 fallback"`
	Body     string    `xml:"body"`
	Store    *struct{} `xml:"urn:xmpp:hints store"`
	OriginID struct {
		ID string `xml:"id,attr"`
	} `xml:"urn:xmpp:sid:0 origin-id"`
}

func wantRetractMsg(t *testing.T, m retractMsg, id, target string) {
	t.Helper()
	switch {
	case m.ID != id:
		t.Errorf("id %q, want %q", m.ID, id)
	case m.Retract.ID != target:
		t.Errorf("retract id %q, want %q", m.Retract.ID, target)
	case m.Fallback.For != nsRetract:
		t.Errorf("fallback for %q, want %q", m.Fallback.For, nsRetract)
	case m.Body != retractFallbackText:
		t.Errorf("body %q, want the fallback text", m.Body)
	case m.Store == nil:
		t.Error("no store hint")
	case m.OriginID.ID != id:
		t.Errorf("origin-id %q, want %q", m.OriginID.ID, id)
	}
}

func TestXEP0424_3_RetractStanza(t *testing.T) {
	t.Parallel()
	t.Run("chat", func(t *testing.T) {
		c, _, d := servedClient(t, testConfig())
		resCh := async(func() (string, error) { return c.Retract(context.Background(), "bob@example.net/a", "wrong-1") })
		var m retractMsg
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
		wantRetractMsg(t, m, id, "wrong-1")
	})
	t.Run("groupchat", func(t *testing.T) {
		c, peer, d, evCh, _ := roomClient(t)
		joinRoom(t, c, peer, d, evCh)
		resCh := async(func() (string, error) { return c.RetractInRoom(context.Background(), testRoom, "stanza-1") })
		var m retractMsg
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
		wantRetractMsg(t, m, id, "stanza-1")
	})
}

func TestXEP0424_NoTargetRefused(t *testing.T) {
	t.Parallel()
	t.Run("Retract", func(t *testing.T) {
		c, _, _ := servedClient(t, testConfig())
		if _, err := c.Retract(context.Background(), "bob@example.net/a", ""); !errors.Is(err, ErrInvalidArgument) {
			t.Fatalf("err = %v, want ErrInvalidArgument", err)
		}
	})
	t.Run("RetractInRoom", func(t *testing.T) {
		c, peer, d, evCh, _ := roomClient(t)
		joinRoom(t, c, peer, d, evCh)
		if _, err := c.RetractInRoom(context.Background(), testRoom, ""); !errors.Is(err, ErrInvalidArgument) {
			t.Fatalf("err = %v, want ErrInvalidArgument", err)
		}
	})
}

func TestXEP0425_3_ModerateRequest(t *testing.T) {
	t.Parallel()
	t.Run("with reason", func(t *testing.T) {
		c, peer, d, _, _ := roomClient(t)
		res := async(func() (struct{}, error) {
			return struct{}{}, c.ModerateMessage(context.Background(), testRoom, "stanza-1", "test reason")
		})
		q := readIQ(t, d, "urn:xmpp:message-moderate:1")
		if q.Type != "set" || q.To != testRoom {
			t.Fatalf("IQ %s to %q, want a set to the room", q.Type, q.To)
		}
		want := `<moderate xmlns="urn:xmpp:message-moderate:1" id="stanza-1">` +
			`<retract xmlns="urn:xmpp:message-retract:1"></retract><reason>test reason</reason></moderate>`
		if q.Inner != want {
			t.Fatalf("IQ %s, want %s", q.Inner, want)
		}
		replyIQ(t, peer, q, "result", "")
		if _, err := wait(t, res); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("no reason", func(t *testing.T) {
		c, peer, d, _, _ := roomClient(t)
		res := async(func() (struct{}, error) {
			return struct{}{}, c.ModerateMessage(context.Background(), testRoom, "stanza-1", "")
		})
		q := readIQ(t, d, "urn:xmpp:message-moderate:1")
		want := `<moderate xmlns="urn:xmpp:message-moderate:1" id="stanza-1">` +
			`<retract xmlns="urn:xmpp:message-retract:1"></retract></moderate>`
		if q.Inner != want {
			t.Fatalf("IQ %s, want %s", q.Inner, want)
		}
		replyIQ(t, peer, q, "result", "")
		if _, err := wait(t, res); err != nil {
			t.Fatal(err)
		}
	})
}

func TestXEP0425_3_2_Forbidden(t *testing.T) {
	t.Parallel()
	c, peer, d, _, _ := roomClient(t)
	res := async(func() (struct{}, error) {
		return struct{}{}, c.ModerateMessage(context.Background(), testRoom, "stanza-1", "")
	})
	q := readIQ(t, d, "urn:xmpp:message-moderate:1")
	replyIQ(t, peer, q, "error", `<error type="modify"><forbidden xmlns="urn:ietf:params:xml:ns:xmpp-stanzas"/>`+
		`<text xmlns="urn:ietf:params:xml:ns:xmpp-stanzas">Only moderators are allowed</text></error>`)
	var se *StanzaError
	if _, err := wait(t, res); !errors.As(err, &se) || se.Type != "modify" || se.Condition != "forbidden" || se.Text != "Only moderators are allowed" {
		t.Fatalf("got %v, want a modify forbidden StanzaError", err)
	}
}

func TestXEP0425_3_NoTarget(t *testing.T) {
	t.Parallel()
	hc, _ := handlerClient(t)
	if err := hc.ModerateMessage(context.Background(), testRoom, "", "reason"); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("err = %v, want ErrInvalidArgument", err)
	}
}

func sendIDs(t *testing.T, d *xml.Decoder, n int, send func() (string, error)) ([]string, []sentOrigin) {
	t.Helper()
	ids := make(chan string, n)
	go func() {
		for range n {
			id, err := send()
			if err != nil {
				t.Error(err)
				break
			}
			ids <- id
		}
		close(ids)
	}()
	var msgs []sentOrigin
	for range n {
		var m sentOrigin
		if err := d.Decode(&m); err != nil {
			t.Fatal(err)
		}
		msgs = append(msgs, m)
	}
	var got []string
	for id := range ids {
		got = append(got, id)
	}
	return got, msgs
}

func wantDistinctIDs(t *testing.T, ids []string, msgs []sentOrigin, n int) {
	t.Helper()
	if len(ids) != n || len(msgs) != n {
		t.Fatalf("got %d ids and %d messages, want %d", len(ids), len(msgs), n)
	}
	seen := map[string]bool{}
	for i, m := range msgs {
		if len(m.OriginID) != 1 || m.OriginID[0].ID != m.ID || m.ID != ids[i] {
			t.Fatalf("message %d: %+v, send gave %q", i, m, ids[i])
		}
		if seen[m.ID] {
			t.Fatalf("message %d: id %q seen before", i, m.ID)
		}
		seen[m.ID] = true
	}
}

func TestXEP0424_5_IDOnEverySend(t *testing.T) {
	t.Parallel()
	const sends = 100

	t.Run("SendMessage", func(t *testing.T) {
		c, _, d := servedClient(t, testConfig())
		ids, msgs := sendPlain(t, c, d, sends)
		wantDistinctIDs(t, ids, msgs, sends)
	})

	t.Run("SendRoomMessage", func(t *testing.T) {
		c, peer, d, evCh, _ := roomClient(t)
		joinRoom(t, c, peer, d, evCh)
		ids, msgs := sendIDs(t, d, sends, func() (string, error) {
			return c.SendRoomMessage(context.Background(), testRoom, "hi", nil)
		})
		wantDistinctIDs(t, ids, msgs, sends)
	})

	t.Run("Retract", func(t *testing.T) {
		c, _, d := servedClient(t, testConfig())
		ids, msgs := sendIDs(t, d, sends, func() (string, error) {
			return c.Retract(context.Background(), "bob@example.net/a", "target")
		})
		wantDistinctIDs(t, ids, msgs, sends)
	})

	t.Run("SendEncrypted", func(t *testing.T) {
		n := newOMEMONet()
		c, _, d := netClient(t, n, testConfig())
		bob, _ := n.add(t, omemoBob, nil, 0)
		meet(t, c.omemo, omemoV2, bob)
		freshList(c, omemoBob)
		ids, msgs := sendIDs(t, d, sends, func() (string, error) {
			return c.SendEncrypted(context.Background(), omemoBob, "hi", nil)
		})
		wantDistinctIDs(t, ids, msgs, sends)
	})
}
