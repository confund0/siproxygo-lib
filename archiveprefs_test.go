// SPDX-License-Identifier: AGPL-3.0-only

package bisat

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/confund0/siproxygo-lib/internal/xmpp/history"
)

func TestXEP0441_2_1_GetPrefs(t *testing.T) {
	t.Parallel()
	c, peer, d := servedClient(t, testConfig())
	ch := async(func() (ArchivePrefs, error) { return c.ArchivePrefs(context.Background()) })
	q := readIQ(t, d, "disco#info")
	replyIQ(t, peer, q, "result", ownDisco(history.NS))
	q = readIQ(t, d, "<prefs")
	if q.To != "" {
		t.Errorf("get IQ To = %q, want none", q.To)
	}
	if !strings.Contains(q.Inner, `<prefs xmlns="urn:xmpp:mam:2">`) {
		t.Fatalf("get IQ payload %s, want an empty <prefs/>", q.Inner)
	}
	replyIQ(t, peer, q, "result", `<prefs xmlns="urn:xmpp:mam:2" default="roster">`+
		`<always><jid>a@example.net</jid><jid>b@example.net</jid></always>`+
		`<never><jid>c@example.net</jid></never></prefs>`)
	got, err := wait(t, ch)
	if err != nil {
		t.Fatal(err)
	}
	want := ArchivePrefs{Default: ArchiveRoster, Always: []string{"a@example.net", "b@example.net"}, Never: []string{"c@example.net"}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v, want %+v", got, want)
	}

	c2, peer2, d2 := servedClient(t, testConfig())
	ch2 := async(func() (ArchivePrefs, error) { return c2.ArchivePrefs(context.Background()) })
	q2 := readIQ(t, d2, "disco#info")
	replyIQ(t, peer2, q2, "result", ownDisco(history.NS))
	q2 = readIQ(t, d2, "<prefs")
	replyIQ(t, peer2, q2, "result", `<prefs xmlns="urn:xmpp:mam:2" default="always"></prefs>`)
	got2, err := wait(t, ch2)
	if err != nil {
		t.Fatal(err)
	}
	want2 := ArchivePrefs{Default: ArchiveAlways}
	if !reflect.DeepEqual(got2, want2) {
		t.Fatalf("got %+v, want %+v (nil lists)", got2, want2)
	}
}

func TestXEP0441_2_1_SetPrefs(t *testing.T) {
	t.Parallel()
	c, peer, d := servedClient(t, testConfig())
	in := ArchivePrefs{Default: ArchiveAlways, Always: []string{"a@example.net"}}
	ch := async(func() (ArchivePrefs, error) { return c.SetArchivePrefs(context.Background(), in) })
	q := readIQ(t, d, "disco#info")
	replyIQ(t, peer, q, "result", ownDisco(history.NS))
	q = readIQ(t, d, "<prefs")
	always := strings.Index(q.Inner, "<always")
	never := strings.Index(q.Inner, "<never")
	if !strings.Contains(q.Inner, `default="always"`) {
		t.Errorf("set IQ payload %s, want default=\"always\"", q.Inner)
	}
	if always < 0 || never < 0 || never < always {
		t.Fatalf("set IQ payload %s, want an always and then a never element", q.Inner)
	}
	if !strings.Contains(q.Inner[always:never], "a@example.net") {
		t.Errorf("set IQ payload %s, want a@example.net in the always list", q.Inner)
	}
	if strings.Count(q.Inner, "<jid") != 1 {
		t.Errorf("set IQ payload %s, want one <jid> (always only; never stays empty, not missing)", q.Inner)
	}

	replyIQ(t, peer, q, "result", `<prefs xmlns="urn:xmpp:mam:2" default="roster">`+
		`<always><jid>a@example.net</jid></always><never></never></prefs>`)
	got, err := wait(t, ch)
	if err != nil {
		t.Fatal(err)
	}
	want := ArchivePrefs{Default: ArchiveRoster, Always: []string{"a@example.net"}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v, want the server-applied %+v", got, want)
	}

	t.Run("empty result", func(t *testing.T) {
		t.Parallel()
		c, peer, d := servedClient(t, testConfig())
		ch := async(func() (ArchivePrefs, error) {
			return c.SetArchivePrefs(context.Background(), ArchivePrefs{Default: ArchiveAlways})
		})
		q := readIQ(t, d, "disco#info")
		replyIQ(t, peer, q, "result", ownDisco(history.NS))
		q = readIQ(t, d, "<prefs")
		if !strings.Contains(q.Inner, "<always") || !strings.Contains(q.Inner, "<never") {
			t.Errorf("set IQ payload %s, want an empty always and never element", q.Inner)
		}
		replyIQ(t, peer, q, "result", "")
		q = readIQ(t, d, "<prefs")
		replyIQ(t, peer, q, "result", `<prefs xmlns="urn:xmpp:mam:2" default="always"></prefs>`)
		got, err := wait(t, ch)
		if err != nil {
			t.Fatal(err)
		}
		want := ArchivePrefs{Default: ArchiveAlways}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("got %+v, want %+v from the follow-up get", got, want)
		}
	})
}

func TestXEP0441_2_1_1_BadDefault(t *testing.T) {
	t.Parallel()
	c, _, _ := servedClient(t, testConfig())
	for _, p := range []ArchivePrefs{
		{Default: ""},
		{Default: "sometimes"},
		{Default: ArchiveAlways, Always: []string{"@@"}},
	} {
		ch := async(func() (ArchivePrefs, error) { return c.SetArchivePrefs(context.Background(), p) })
		_, err := wait(t, ch)
		if !errors.Is(err, ErrInvalidArgument) {
			t.Errorf("SetArchivePrefs(%+v) = %v, want ErrInvalidArgument", p, err)
		}
	}

	c2, peer2, d2 := servedClient(t, testConfig())
	ch2 := async(func() (ArchivePrefs, error) { return c2.ArchivePrefs(context.Background()) })
	q2 := readIQ(t, d2, "disco#info")
	replyIQ(t, peer2, q2, "result", ownDisco(history.NS))
	q2 = readIQ(t, d2, "<prefs")
	replyIQ(t, peer2, q2, "result", `<prefs xmlns="urn:xmpp:mam:2" default="bogus"></prefs>`)
	_, err := wait(t, ch2)
	if !errors.Is(err, ErrBadReply) {
		t.Errorf("get with default=bogus: %v, want ErrBadReply", err)
	}

	c3, peer3, d3 := servedClient(t, testConfig())
	ch3 := async(func() (ArchivePrefs, error) { return c3.ArchivePrefs(context.Background()) })
	q3 := readIQ(t, d3, "disco#info")
	replyIQ(t, peer3, q3, "result", ownDisco(history.NS))
	q3 = readIQ(t, d3, "<prefs")
	replyIQ(t, peer3, q3, "result", "")
	_, err = wait(t, ch3)
	if !errors.Is(err, ErrBadReply) {
		t.Errorf("get with an empty result: %v, want ErrBadReply", err)
	}

	c4, peer4, d4 := servedClient(t, testConfig())
	ch4 := async(func() (ArchivePrefs, error) { return c4.ArchivePrefs(context.Background()) })
	q4 := readIQ(t, d4, "disco#info")
	replyIQ(t, peer4, q4, "result", ownDisco(history.NS))
	q4 = readIQ(t, d4, "<prefs")
	replyIQ(t, peer4, q4, "result", `<prefs xmlns="urn:xmpp:mam:1" default="always"/>`)
	_, err = wait(t, ch4)
	if !errors.Is(err, ErrBadReply) {
		t.Errorf("get with a mam:1 prefs: %v, want ErrBadReply", err)
	}
}

func TestXEP0441_2_1_NotSupported(t *testing.T) {
	t.Parallel()
	c, peer, d := servedClient(t, testConfig())
	ch := async(func() (ArchivePrefs, error) { return c.ArchivePrefs(context.Background()) })
	q := readIQ(t, d, "disco#info")
	replyIQ(t, peer, q, "result", ownDisco())
	_, err := wait(t, ch)
	if !errors.Is(err, ErrNotSupported) {
		t.Fatalf("got %v, want ErrNotSupported", err)
	}

	c2, peer2, d2 := servedClient(t, testConfig())
	ch2 := async(func() (ArchivePrefs, error) { return c2.ArchivePrefs(context.Background()) })
	q2 := readIQ(t, d2, "disco#info")
	replyIQ(t, peer2, q2, "result", ownDisco(history.NS))
	q2 = readIQ(t, d2, "<prefs")
	replyIQ(t, peer2, q2, "error", `<error type="cancel"><feature-not-implemented xmlns="urn:ietf:params:xml:ns:xmpp-stanzas"/></error>`)
	_, err = wait(t, ch2)
	var se *StanzaError
	if !errors.Is(err, ErrNotSupported) || !errors.As(err, &se) || se.Condition != "feature-not-implemented" {
		t.Fatalf("got %v, want ErrNotSupported and *StanzaError feature-not-implemented", err)
	}
}
