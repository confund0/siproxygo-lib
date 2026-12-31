// SPDX-License-Identifier: AGPL-3.0-only

package bisat

import (
	"context"
	"errors"
	"io"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/confund0/siproxygo-lib/internal/xmpp/disco"
	"github.com/confund0/siproxygo-lib/internal/xmpp/muc"
)

func TestXEP0045_6_1_RoomServicesFilter(t *testing.T) {
	t.Parallel()
	c, peer, d := servedClient(t, testConfig())
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	type res struct {
		list []string
		err  error
	}
	ch := make(chan res, 1)
	go func() {
		list, err := c.RoomServices(ctx)
		ch <- res{list, err}
	}()
	replyInfo(t, peer, d)
	reply(t, peer, readQuery(t, d), `<item jid="conference.example.net"/>`+
		`<item jid="irc.example.net"/>`+
		`<item jid="gw.example.net"/>`+
		`<item jid="pubsub.example.net"/>`+
		`<item jid="node.example.net" node="x"/>`+
		`<item jid="example.net"/>`+
		`<item jid="err.example.net"/>`)

	payloads := map[string]string{
		"example.net":            `<identity category="server" type="im"/>`,
		"conference.example.net": `<identity category="conference" type="text"/><feature var="` + muc.NS + `"/>`,
		"irc.example.net":        `<identity category="conference" type="text"/><identity category="conference" type="irc"/><feature var="` + muc.NS + `"/>`,
		"gw.example.net":         `<identity category="conference" type="text"/><feature var="` + muc.NS + `"/><feature var="jabber:iq:gateway"/>`,
		"pubsub.example.net":     `<identity category="pubsub" type="service"/>`,
	}
	want := map[string]bool{"err.example.net": true}
	for j := range payloads {
		want[j] = true
	}

	total := len(want)
	for i := 0; i < total; i++ {
		q := readQuery(t, d)
		if !want[q.To] || q.Query.XMLName.Space != disco.NSInfo {
			t.Fatalf("unwanted query to %s ns %s", q.To, q.Query.XMLName.Space)
		}
		delete(want, q.To)
		if q.To == "err.example.net" {
			if _, err := io.WriteString(peer, `<iq xmlns="jabber:client" type="error" from="`+q.To+`" id="`+q.ID+
				`"><error type="cancel"><item-not-found xmlns="urn:ietf:params:xml:ns:xmpp-stanzas"/></error></iq>`); err != nil {
				t.Fatal(err)
			}
			continue
		}
		replyFrom(t, peer, q.To, q, payloads[q.To])
	}
	r := <-ch
	if r.err != nil || !slices.Equal(r.list, []string{"conference.example.net"}) {
		t.Fatalf("RoomServices = %v, %v, want [conference.example.net], nil", r.list, r.err)
	}
}

func TestXEP0045_6_1_RoomServicesNone(t *testing.T) {
	t.Parallel()
	c, peer, d := servedClient(t, testConfig())
	type res struct {
		list []string
		err  error
	}
	ch := make(chan res, 1)
	go func() {
		list, err := c.RoomServices(context.Background())
		ch <- res{list, err}
	}()
	replyInfo(t, peer, d)
	reply(t, peer, readQuery(t, d), `<item jid="pubsub.example.net"/>`)
	for i := 0; i < 2; i++ {
		q := readQuery(t, d)
		replyFrom(t, peer, q.To, q, `<identity category="pubsub" type="service"/>`)
	}
	r := <-ch
	if r.err != nil || len(r.list) != 0 {
		t.Fatalf("RoomServices = %v, %v, want none, nil", r.list, r.err)
	}
}

func TestXEP0045_6_1_RoomServicesItemsError(t *testing.T) {
	t.Parallel()
	c, peer, d := servedClient(t, testConfig())
	errc := make(chan error, 1)
	go func() {
		_, err := c.RoomServices(context.Background())
		errc <- err
	}()
	replyInfo(t, peer, d)
	q := readQuery(t, d)
	if _, err := io.WriteString(peer, `<iq xmlns="jabber:client" type="error" from="example.net" id="`+q.ID+`">`+
		`<error type="cancel"><item-not-found xmlns="urn:ietf:params:xml:ns:xmpp-stanzas"/></error></iq>`); err != nil {
		t.Fatal(err)
	}
	var se *StanzaError
	if err := <-errc; !errors.As(err, &se) || se.Condition != "item-not-found" {
		t.Fatalf("RoomServices: %v, want *StanzaError item-not-found", err)
	}
}

func TestXEP0045_6_1_RoomServicesCtxDeadline(t *testing.T) {
	t.Parallel()
	c, peer, d := servedClient(t, testConfig())
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	errc := make(chan error, 1)
	go func() {
		_, err := c.RoomServices(ctx)
		errc <- err
	}()
	replyInfo(t, peer, d)
	reply(t, peer, readQuery(t, d), `<item jid="conference.example.net"/>`)

	readQuery(t, d)
	readQuery(t, d)
	if err := <-errc; !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("RoomServices: %v, want context.DeadlineExceeded", err)
	}
}

func TestXEP0030_6_2_ServiceItemsCap(t *testing.T) {
	t.Parallel()
	c, peer, d := servedClient(t, testConfig())
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	type res struct {
		list []string
		err  error
	}
	ch := make(chan res, 1)
	go func() {
		list, err := c.RoomServices(ctx)
		ch <- res{list, err}
	}()

	var items strings.Builder
	for i := 0; i < 25; i++ {
		items.WriteString(`<item jid="svc` + strconv.Itoa(i) + `.example.net"/>`)
	}
	replyInfo(t, peer, d)
	reply(t, peer, readQuery(t, d), items.String())

	want := map[string]bool{"example.net": true}
	for i := 0; i < maxServiceItems; i++ {
		want["svc"+strconv.Itoa(i)+".example.net"] = true
	}
	for i := 0; i < maxServiceItems+1; i++ {
		q := readQuery(t, d)
		if !want[q.To] {
			t.Fatalf("unwanted disco#info query to %s, want one of %v", q.To, want)
		}
		delete(want, q.To)
		replyFrom(t, peer, q.To, q, "")
	}
	if len(want) != 0 {
		t.Fatalf("missing queries to %v", want)
	}

	r := <-ch
	if r.err != nil || len(r.list) != 0 {
		t.Fatalf("RoomServices = %v, %v, want none, nil", r.list, r.err)
	}

	if err := peer.SetReadDeadline(time.Now().Add(200 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	var probe [1]byte
	if _, err := peer.Read(probe[:]); err == nil {
		t.Fatal("got a query past the cap")
	}
}
