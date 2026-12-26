// SPDX-License-Identifier: AGPL-3.0-only

package bisat

import (
	"crypto/sha1"
	"log/slog"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/confund0/siproxygo-lib/internal/xmpp/bookmarks"
	"github.com/confund0/siproxygo-lib/internal/xmpp/disco/info"
)

const testPEPNode = "urn:example:node"

type pepRec struct {
	c   *Client
	ch  <-chan Event
	evs []pepEvent
	log strings.Builder
}

func newPEPRec(t *testing.T) *pepRec {
	t.Helper()
	r := &pepRec{}
	ch := make(chan Event, 4)
	cfg := testConfig()
	cfg.OnEvent = func(e Event) { ch <- e }
	cfg.Logger = slog.New(slog.NewTextHandler(&r.log, &slog.HandlerOptions{Level: slog.LevelDebug}))
	c, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	c.onPEP(testPEPNode, func(ev pepEvent) { r.evs = append(r.evs, ev) })
	r.c, r.ch = c, ch
	return r
}

func pepMsg(from, children string) string {
	if from != "" {
		from = ` from="` + from + `"`
	}
	return `<message xmlns="jabber:client" type="headline"` + from + ` to="alice@example.net/phone" id="e1">` +
		`<event xmlns="http://jabber.org/protocol/pubsub#event">` + children + `</event></message>`
}

func (r *pepRec) check(t *testing.T, want ...pepEvent) {
	t.Helper()
	if !reflect.DeepEqual(r.evs, want) {
		t.Fatalf("got %+v, want %+v", r.evs, want)
	}
}

func (r *pepRec) logHas(t *testing.T, s string) {
	t.Helper()
	if !strings.Contains(r.log.String(), s) {
		t.Fatalf("log wants %q:\n%s", s, r.log.String())
	}
}

func TestXEP0060_9_2_NotifyInCaps(t *testing.T) {
	t.Parallel()
	plain, _ := handlerClient(t)
	_, inf := ownInfoReply(t, feedOut(t, plain, `<iq xmlns="jabber:client" type="get" id="d1" from="bob@example.net/x"><query xmlns="http://jabber.org/protocol/disco#info"/></iq>`))
	for _, f := range inf.Features {
		if strings.HasSuffix(f.Var, "+notify") && f.Var != nsDevices+"+notify" && f.Var != nsAxolotlDevices+"+notify" && f.Var != bookmarks.NS+"+notify" && f.Var != nsAvatarMetadata+"+notify" && f.Var != nsNick+"+notify" && f.Var != nsMDS+"+notify" {
			t.Fatalf("feature %s with no handler", f.Var)
		}
	}

	r := newPEPRec(t)
	node := defaultCapsNode + "#" + r.c.capsVer
	out := feedOut(t, r.c, `<iq xmlns="jabber:client" type="get" id="d1" from="bob@example.net/x"><query xmlns="http://jabber.org/protocol/disco#info" node="`+node+`"/></iq>`)
	typ, inf := ownInfoReply(t, out)
	if typ != "result" || inf.Node != node {
		t.Fatalf("got %s, want a result with node %s", out, node)
	}
	if !slices.ContainsFunc(inf.Features, func(f info.Feature) bool { return f.Var == testPEPNode+"+notify" }) {
		t.Fatalf("got %s, want feature %s+notify", out, testPEPNode)
	}
	if got := inf.Hash(sha1.New()); got != r.c.capsVer {
		t.Fatalf("reply hash %s, want capsVer %s", got, r.c.capsVer)
	}
	if r.c.capsVer == plain.capsVer {
		t.Fatal("capsVer did not change with a handler")
	}
}

func TestXEP0060_7_1_2_1_EventItems(t *testing.T) {
	t.Parallel()
	r := newPEPRec(t)
	feed(t, r.c, pepMsg("bob@example.net", `<items node="`+testPEPNode+`">`+
		`<item id="1"> <p:x xmlns:p="urn:x" a="1"><p:y>pepsecret</p:y></p:x> </item>`+
		`<item id="2"><x xmlns="urn:x"><y xmlns=""><z/></y></x></item></items>`))

	r.check(t, pepEvent{From: "bob@example.net", Node: testPEPNode, Items: []pepItem{
		{ID: "1", Payload: `<x xmlns="urn:x" a="1"><y xmlns="urn:x">pepsecret</y></x>`},
		{ID: "2", Payload: `<x xmlns="urn:x"><y xmlns=""><z></z></y></x>`},
	}})
	r.logHas(t, "event=pep_event")
	if strings.Contains(r.log.String(), "pepsecret") {
		t.Fatalf("log holds the payload:\n%s", r.log.String())
	}
}

func TestXEP0060_7_1_2_2_EventItemNoPayload(t *testing.T) {
	t.Parallel()
	r := newPEPRec(t)
	feed(t, r.c, pepMsg("bob@example.net", `<items node="`+testPEPNode+`"><item id="a"/></items>`))
	r.check(t, pepEvent{From: "bob@example.net", Node: testPEPNode, Items: []pepItem{{ID: "a"}}})
}

func TestXEP0060_7_2_2_1_EventRetract(t *testing.T) {
	t.Parallel()
	r := newPEPRec(t)
	feed(t, r.c, pepMsg("bob@example.net", `<items node="`+testPEPNode+`"><retract id="a"/></items>`))
	r.check(t, pepEvent{From: "bob@example.net", Node: testPEPNode, Retracted: []string{"a"}})
}

func TestXEP0060_8_5_2_EventPurge(t *testing.T) {
	t.Parallel()
	r := newPEPRec(t)
	feed(t, r.c, pepMsg("bob@example.net", `<purge node="`+testPEPNode+`"/>`))
	r.check(t, pepEvent{From: "bob@example.net", Node: testPEPNode, Purge: true})
}

func TestXEP0060_8_4_2_EventDelete(t *testing.T) {
	t.Parallel()
	r := newPEPRec(t)
	feed(t, r.c, pepMsg("bob@example.net", `<delete node="`+testPEPNode+`"><redirect uri="xmpp:bob@example.net?;node=new"/></delete>`))
	r.check(t, pepEvent{From: "bob@example.net", Node: testPEPNode, Delete: true})
}

func TestXEP0163_4_3_1_EventOwnAccount(t *testing.T) {
	t.Parallel()
	r := newPEPRec(t)

	feed(t, r.c, pepMsg("", `<purge node="`+testPEPNode+`"/>`))
	feed(t, r.c, pepMsg("alice@example.net", `<purge node="`+testPEPNode+`"/>`))
	ev := pepEvent{From: "alice@example.net", Node: testPEPNode, Purge: true}
	r.check(t, ev, ev)
}

func TestXEP0163_4_3_1_EventFullJIDDropped(t *testing.T) {
	t.Parallel()
	r := newPEPRec(t)
	feed(t, r.c, pepMsg("bob@example.net/res", `<purge node="`+testPEPNode+`"/>`))
	r.check(t)
	r.logHas(t, "reason=full_jid")
}

func TestXEP0060_EventUnknownNodeDropped(t *testing.T) {
	t.Parallel()
	r := newPEPRec(t)
	feed(t, r.c, pepMsg("bob@example.net", `<purge node="urn:example:other"/>`))
	r.check(t)
	r.logHas(t, "reason=no_handler")
}

func TestXEP0060_EventErrorTypeIgnored(t *testing.T) {
	t.Parallel()
	r := newPEPRec(t)
	feed(t, r.c, `<message xmlns="jabber:client" type="error" from="bob@example.net" id="e1">`+
		`<event xmlns="http://jabber.org/protocol/pubsub#event"><purge node="`+testPEPNode+`"/></event>`+
		`<error type="cancel"><service-unavailable xmlns="urn:ietf:params:xml:ns:xmpp-stanzas"/></error></message>`)
	if got, ok := waitEvent(t, r.ch).(MessageError); !ok || got.ID != "e1" {
		t.Fatalf("got %#v, want MessageError e1", got)
	}
	r.check(t)
}

func TestXEP0060_EventConfigurationDropped(t *testing.T) {
	t.Parallel()
	r := newPEPRec(t)
	feed(t, r.c, pepMsg("bob@example.net", `<configuration node="`+testPEPNode+`"/>`))
	r.check(t)
	r.logHas(t, "reason=no_action")
}

func TestPEP_OnPEPTwicePanics(t *testing.T) {
	t.Parallel()
	r := newPEPRec(t)
	defer func() {
		if recover() == nil {
			t.Fatal("no panic on a second handler for one node")
		}
	}()
	r.c.onPEP(testPEPNode, func(pepEvent) {})
}
