// SPDX-License-Identifier: AGPL-3.0-only

package bisat

import (
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"net"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

const venue = "venue@service.localhost/bot"

func burstClient(t *testing.T, n int) (*Client, net.Conn, *xml.Decoder, chan Event) {
	t.Helper()
	ch := make(chan Event, n)
	cfg := testConfig()
	cfg.OnEvent = func(e Event) { ch <- e }
	c, peer, d := servedClient(t, cfg)
	if err := peer.SetDeadline(time.Now().Add(30 * time.Second)); err != nil {
		t.Fatal(err)
	}
	return c, peer, d, ch
}

func headlines(from, p string, n int) string {
	var b strings.Builder
	for i := range n {
		fmt.Fprintf(&b, `<message xmlns="jabber:client" type="headline" id="%s%d" from="%s" to="alice@example.net/phone"><body>%s%d</body></message>`,
			p, i, from, p, i)
	}
	return b.String()
}

func events(t *testing.T, ch <-chan Event, n int) []Event {
	t.Helper()
	timer := time.NewTimer(10 * time.Second)
	defer timer.Stop()
	evs := make([]Event, 0, n)
	for len(evs) < n {
		select {
		case e := <-ch:
			evs = append(evs, e)
		case <-timer.C:
			t.Fatalf("got %d events within 10s, want %d", len(evs), n)
		}
	}
	return evs
}

func headlinesInOrder(t *testing.T, evs []Event, k Key, p string, n int) {
	t.Helper()
	i := 0
	for _, e := range evs {
		if eventKey(e) != k {
			continue
		}
		m, ok := e.(MessageReceived)
		id := p + strconv.Itoa(i)
		if !ok || m.ID != id || m.Body != id || m.Type != "headline" {
			t.Fatalf("event %d on %+v: got %#v, want headline %s", i, k, e, id)
		}
		i++
	}
	if i != n {
		t.Fatalf("%d events on %+v, want %d", i, k, n)
	}
}

func goroutinesBack(t *testing.T, n int) int {
	t.Helper()
	var got int
	for range 500 {
		if got = runtime.NumGoroutine(); got <= n {
			return got
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("%d goroutines after 5s, want at most %d", got, n)
	return got
}

var (
	venueKey   = Key{Kind: KeyJID, JID: "venue@service.localhost"}
	serviceKey = Key{Kind: KeyJID, JID: "service.localhost"}
)

func TestRFC6121_5_2_2_HeadlineBurstInOrder(t *testing.T) {
	_, peer, _, ch := burstClient(t, 4096)
	g0 := runtime.NumGoroutine()
	start := time.Now()
	writeRaw(t, peer, headlines(venue, "v", 2000))
	writeRaw(t, peer, headlines("service.localhost", "s", 2000))
	read := time.Since(start)
	evs := events(t, ch, 4000)
	all := time.Since(start)
	headlinesInOrder(t, evs, venueKey, "v", 2000)
	headlinesInOrder(t, evs, serviceKey, "s", 2000)
	g1 := goroutinesBack(t, g0)
	t.Logf("4000 headlines: read %v, delivered %v, goroutines %d -> %d", read, all, g0, g1)
}

func TestRFC6121_5_2_2_HeadlineBurstNoIQ(t *testing.T) {
	_, peer, d, ch := burstClient(t, 4096)
	writeRaw(t, peer, headlines(venue, "v", 2000))
	writeRaw(t, peer, headlines("service.localhost", "s", 2000))
	events(t, ch, 4000)

	if err := peer.SetReadDeadline(time.Now().Add(200 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	var el peerEl
	if err := d.Decode(&el); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("peer read <%s to=%q>%s (%v), want nothing", el.XMLName.Local, el.To, el.Inner, err)
	}
}

func TestRFC6121_5_2_2_HeadlineBurstBlockedListener(t *testing.T) {
	c, peer, _, ch := burstClient(t, 4096)
	release := make(chan struct{})
	var once sync.Once
	free := func() { once.Do(func() { close(release) }) }
	defer free()
	got := make(chan Event, 4096)
	blocked := false
	cancel := c.Listen(Filter{}, func(e Event) {

		if eventKey(e) == venueKey && !blocked {
			blocked = true
			<-release
		}
		got <- e
	})
	defer cancel()
	start := time.Now()
	writeRaw(t, peer, headlines(venue, "v", 2000))
	writeRaw(t, peer, headlines("service.localhost", "s", 2000))
	read := time.Since(start)

	headlinesInOrder(t, events(t, got, 2000), serviceKey, "s", 2000)
	all := events(t, ch, 4000)
	headlinesInOrder(t, all, venueKey, "v", 2000)
	other := time.Since(start)
	free()
	headlinesInOrder(t, events(t, got, 2000), venueKey, "v", 2000)
	t.Logf("blocked listener: read %v, other key and listener done %v, venue after release %v", read, other, time.Since(start))
}

func TestXEP0359_DedupSameIDSameBody(t *testing.T) {
	c, ch := handlerClient(t)
	msg := `<message xmlns="jabber:client" type="headline" id="h1" from="` + venue + `" to="alice@example.net/phone"><body>open</body></message>`
	feed(t, c, msg)
	feed(t, c, msg)
	if m, ok := waitEvent(t, ch).(MessageReceived); !ok || m.ID != "h1" || m.Body != "open" {
		t.Fatalf("got %#v, want headline h1", m)
	}
	noEvent(t, ch)
}

func TestXEP0359_NoIDNoDedup(t *testing.T) {
	c, ch := handlerClient(t)
	msg := `<message xmlns="jabber:client" type="headline" from="` + venue + `" to="alice@example.net/phone"><body>open</body></message>`
	feed(t, c, msg)
	feed(t, c, msg)
	for range 2 {
		if m, ok := waitEvent(t, ch).(MessageReceived); !ok || m.ID != "" || m.Body != "open" {
			t.Fatalf("got %#v, want the headline with no id", m)
		}
	}
	noEvent(t, ch)
}

func TestXEP0045_7_4_RoomBurstInOrder(t *testing.T) {
	c, peer, d, ch, _ := roomClient(t)
	if err := peer.SetDeadline(time.Now().Add(30 * time.Second)); err != nil {
		t.Fatal(err)
	}
	joinRoom(t, c, peer, d, ch)

	var b strings.Builder
	var want []string
	pres := func(nick string) {
		b.WriteString(roomPres(nick, "", mucItem("member", "participant")))
		want = append(want, "p "+nick)
	}
	for i := range 5 {
		pres("o" + strconv.Itoa(i))
	}
	for i := range 500 {
		if i%50 == 0 {
			pres("o" + strconv.Itoa(i/50%5))
		}
		nick, id := "o"+strconv.Itoa(i%5), "g"+strconv.Itoa(i)
		b.WriteString(roomMsg(nick, id, "<body>"+id+"</body>"))
		want = append(want, "m "+nick+" "+id)
	}
	start := time.Now()

	writeRaw(t, peer, b.String())
	read := time.Since(start)
	evs := events(t, ch, len(want))
	for i, e := range evs {
		var got string
		switch e := e.(type) {
		case OccupantChanged:
			got = "p " + e.Occupant.Nick
		case MessageReceived:
			got = "m " + strings.TrimPrefix(e.From, testRoom+"/") + " " + e.ID
			if e.Body != e.ID || e.History {
				t.Fatalf("event %d: got %+v", i, e)
			}
		}
		if k := eventKey(e); got != want[i] || k != roomKey(testRoom) {
			t.Fatalf("event %d: got %#v on %+v, want %s on the room key", i, e, k, want[i])
		}
	}
	noEvent(t, ch)
	t.Logf("room burst: %d events, read %v, delivered %v", len(evs), read, time.Since(start))
}

func fakeMUC(t *testing.T, peer net.Conn, d *xml.Decoder) {
	for {
		var el peerEl
		if err := d.Decode(&el); err != nil {
			return
		}
		var reply string
		switch {
		case el.XMLName.Local == "iq" && strings.Contains(el.Inner, "disco#info"):
			reply = `<iq xmlns="jabber:client" type="result" id="` + el.ID + `" from="` + el.To +
				`" to="alice@example.net/phone">` + roomInfo() + `</iq>`
		case el.XMLName.Local == "presence":
			typ, role := "", "participant"
			if el.Type == "unavailable" {
				typ, role = ` type="unavailable"`, "none"
			}
			reply = `<presence xmlns="jabber:client" from="` + el.To + `" to="alice@example.net/phone"` + typ +
				`><x xmlns="http://jabber.org/protocol/muc#user">` + mucItem("member", role, 110) + `</x></presence>`
		default:
			t.Errorf("fake MUC got <%s to=%q>%s", el.XMLName.Local, el.To, el.Inner)
			return
		}
		if _, err := peer.Write([]byte(reply)); err != nil {
			return
		}
	}
}

func TestXEP0045_7_14_JoinLeaveLoopNoState(t *testing.T) {
	c, peer, d, ch := burstClient(t, 4096)
	go fakeMUC(t, peer, d)
	var ms runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&ms)
	heap0, g0 := ms.HeapAlloc, runtime.NumGoroutine()
	start := time.Now()
	for range 3 {
		var wg sync.WaitGroup
		for i := range 20 {
			room := "r" + strconv.Itoa(i) + "@conference.example.net"
			wg.Go(func() {
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				if _, err := c.JoinRoom(ctx, room, "alice", JoinOptions{}); err != nil {
					t.Errorf("JoinRoom %s: %v", room, err)
				}
			})
		}
		wg.Wait()
		if t.Failed() {
			t.FailNow()
		}
		for i := range 20 {
			if err := c.LeaveRoom(context.Background(), "r"+strconv.Itoa(i)+"@conference.example.net", ""); err != nil {
				t.Fatal(err)
			}
		}
		left := 0
		for _, e := range events(t, ch, 40) {
			if _, ok := e.(RoomLeft); ok {
				left++
			}
		}
		if left != 20 {
			t.Fatalf("%d RoomLeft, want 20", left)
		}
	}
	churn := time.Since(start)
	if rs := c.Rooms(); len(rs) != 0 {
		t.Fatalf("Rooms() = %+v, want none", rs)
	}
	c.roomsMu.Lock()
	rooms, invited := len(c.rooms), len(c.invited)
	c.roomsMu.Unlock()
	c.mamMu.Lock()
	recs := len(c.roomRecs)
	c.mamMu.Unlock()
	if rooms != 0 || invited != 0 || recs != 0 {
		t.Fatalf("rooms %d, invited %d, room MAM records %d; want 0", rooms, invited, recs)
	}
	waitFor(t, "no chat lane", func() bool {
		c.r.chatMu.Lock()
		defer c.r.chatMu.Unlock()
		return len(c.r.chat) == 0
	})
	waitFor(t, "no listener lane", func() bool {
		c.mu.Lock()
		ls := c.listeners
		c.mu.Unlock()
		for _, l := range ls {
			l.mu.Lock()
			n := len(l.lanes)
			l.mu.Unlock()
			if n != 0 {
				return false
			}
		}
		return true
	})
	g1 := goroutinesBack(t, g0)
	runtime.GC()
	runtime.ReadMemStats(&ms)
	t.Logf("60 joins and leaves: %v, goroutines %d -> %d, heap %d -> %d bytes", churn, g0, g1, heap0, ms.HeapAlloc)
}

func TestXEP0045_7_2_2_BigRosterOneEvent(t *testing.T) {
	c, peer, d, ch, _ := roomClient(t)
	res, _ := joinStart(t, c, peer, d, JoinOptions{})
	var b strings.Builder
	for i := range 300 {
		b.WriteString(roomPres("o"+strconv.Itoa(i), "", mucItem("none", "participant")))
	}
	b.WriteString(selfPres)
	start := time.Now()
	writeRaw(t, peer, b.String())
	if _, err := wait(t, res); err != nil {
		t.Fatal(err)
	}
	if j := nextEvent[RoomJoined](t, ch); j.Room != testRoom {
		t.Fatalf("got %+v", j)
	}
	noEvent(t, ch)
	occ, err := c.Occupants(testRoom)
	if err != nil || len(occ) != 301 {
		t.Fatalf("%d occupants (%v), want 301", len(occ), err)
	}
	t.Logf("300-occupant join: %v", time.Since(start))
}
