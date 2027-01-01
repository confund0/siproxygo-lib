// SPDX-License-Identifier: AGPL-3.0-only

package bisat

import (
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/confund0/siproxygo-lib/internal/omemo"
	"github.com/confund0/siproxygo-lib/internal/xmpp"
	"github.com/confund0/siproxygo-lib/internal/xmpp/jid"
	"github.com/confund0/siproxygo-lib/internal/xmpp/stream"
)

type hookStore struct {
	Store
	mu   sync.Mutex
	hook func(ops []Op)
}

func (s *hookStore) Batch(ops []Op) error {
	s.mu.Lock()
	h := s.hook
	s.mu.Unlock()
	if h != nil {
		h(ops)
	}
	return s.Store.Batch(ops)
}

func (s *hookStore) set(h func(ops []Op)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.hook = h
}

func gate(t *testing.T) (ch chan struct{}, open func()) {
	ch = make(chan struct{})
	var once sync.Once
	open = func() { once.Do(func() { close(ch) }) }
	t.Cleanup(open)
	return ch, open
}

func waitClosed(t *testing.T, ch <-chan struct{}, what string) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(5 * time.Second):
		t.Fatalf("no %s within 5s", what)
	}
}

func goid() string {
	b := make([]byte, 64)
	b = b[:runtime.Stack(b, false)]
	id, _, _ := strings.Cut(strings.TrimPrefix(string(b), "goroutine "), " ")
	return id
}

func pingOut(t *testing.T, c *Client, id string) string {
	t.Helper()
	return feedOut(t, c, `<iq xmlns="jabber:client" type="get" id="`+id+`" from="example.net"><ping xmlns="urn:xmpp:ping"/></iq>`)
}

func readID(t *testing.T, d *xml.Decoder) (id, typ string) {
	t.Helper()
	var st struct {
		ID   string `xml:"id,attr"`
		Type string `xml:"type,attr"`
	}
	if err := d.Decode(&st); err != nil {
		t.Fatal(err)
	}
	return st.ID, st.Type
}

func chatFrom(from, id, body string) string {
	return `<message xmlns="jabber:client" type="chat" from="` + from + `" to="alice@example.net/phone" id="` + id + `"><body>` + body + `</body></message>`
}

func TestAsync_TrustHookNotOnReceive(t *testing.T) {
	t.Parallel()
	var calls atomic.Int32
	block, _ := gate(t)
	r := newRecvTest(t, omemoV2, func(cfg *Config) {
		cfg.TrustNewKey = func(Device) Trust {
			calls.Add(1)
			<-block
			return TrustTrusted
		}
	})
	feed(t, r.c, r.stanza(t, "m1", []byte(omemoTestBody)))
	if m, ok := nextMsg(t, r.ch).(MessageReceived); !ok || m.Trust != TrustUndecided {
		t.Fatalf("got %+v, want MessageReceived with Trust undecided", m)
	}
	if n := calls.Load(); n != 0 {
		t.Fatalf("TrustNewKey ran %d times on receive, want 0", n)
	}
	if out := pingOut(t, r.c, "p1"); !strings.Contains(out, `id="p1"`) || !strings.Contains(out, `type="result"`) {
		t.Fatalf("ping reply %q, want a result", out)
	}
}

func TestAsync_TrustHookOnSend(t *testing.T) {
	t.Parallel()
	n := newOMEMONet()
	var mu sync.Mutex
	var asked []string
	cfg := testConfig()
	cfg.TrustNewKey = func(Device) Trust {
		mu.Lock()
		defer mu.Unlock()
		asked = append(asked, goid())
		return TrustTrusted
	}
	c, _, d := netClient(t, n, cfg)
	bob, _ := n.add(t, omemoBob, nil, 0)
	list(t, c.omemo, omemoV2, bob)
	freshList(c, omemoBob)
	caller := make(chan string, 1)
	res := async(func() (string, error) {
		caller <- goid()
		return c.SendEncrypted(context.Background(), omemoBob, "hi", nil)
	})
	var m peerMsg
	if err := d.Decode(&m); err != nil {
		t.Fatal(err)
	}
	if _, err := wait(t, res); err != nil {
		t.Fatal(err)
	}
	g := <-caller
	mu.Lock()
	defer mu.Unlock()
	if len(asked) != 1 || asked[0] != g {
		t.Fatalf("hook ran on goroutines %v, want once on the caller %s", asked, g)
	}
}

func TestAsync_BlockedStoreKeepsPing(t *testing.T) {
	t.Parallel()
	st := &hookStore{Store: NewMemStore()}
	ch := make(chan Event, 16)
	cfg := testConfig()
	cfg.Store, cfg.StoreKey = st, make([]byte, 32)
	cfg.OnEvent = func(e Event) { ch <- e }
	c, peer, d := servedClient(t, cfg)

	if _, err := io.WriteString(peer, rosterResultVer(c, "v1", "")); err != nil {
		t.Fatal(err)
	}
	serveSync(t, c, peer, d)
	release, open := gate(t)
	blocked, block := gate(t)
	st.set(func([]Op) {
		block()
		<-release
	})

	if _, err := io.WriteString(peer, rosterPush("v2", `<item jid="bob@example.net"/>`)); err != nil {
		t.Fatal(err)
	}
	waitClosed(t, blocked, "blocked Batch")
	if _, err := io.WriteString(peer, `<iq xmlns="jabber:client" type="get" id="ping1" from="example.net"><ping xmlns="urn:xmpp:ping"/></iq>`); err != nil {
		t.Fatal(err)
	}
	if id, typ := readID(t, d); id != "ping1" || typ != "result" {
		t.Fatalf("read %s %s while Batch blocks, want the ping result", id, typ)
	}
	open()
	if id, typ := readID(t, d); id != "p1" || typ != "result" {
		t.Fatalf("read %s %s, want the push result", id, typ)
	}
	for {
		if rc, ok := waitEvent(t, ch).(RosterChanged); ok {
			if rc.Item.JID != "bob@example.net" {
				t.Fatalf("got %+v, want bob", rc)
			}
			return
		}
	}
}

func TestAsync_BlockedOnEventKeepsReadLoop(t *testing.T) {
	t.Parallel()
	release, open := gate(t)
	ch := make(chan Event, 256)
	cfg := testConfig()
	cfg.OnEvent = func(e Event) {
		if _, ok := e.(StateChanged); !ok {
			<-release
		}
		ch <- e
	}
	c, peer, d := servedClient(t, cfg)
	var b strings.Builder
	for i := range 50 {
		fmt.Fprintf(&b, `<presence xmlns="jabber:client" from="c%d@example.net/r%d"/>`, i%5, i)
	}
	b.WriteString(`<iq xmlns="jabber:client" type="get" id="ping1" from="example.net"><ping xmlns="urn:xmpp:ping"/></iq>`)
	if _, err := io.WriteString(peer, b.String()); err != nil {
		t.Fatal(err)
	}
	if id, typ := readID(t, d); id != "ping1" || typ != "result" {
		t.Fatalf("read %s %s, want the ping result", id, typ)
	}

	closed := make(chan error, 1)
	go func() { closed <- c.Close() }()

	if id, _ := readID(t, d); id == "ping1" {
		t.Fatal("read the ping result again")
	}
	if tok, err := d.RawToken(); err != nil {
		t.Fatal(err)
	} else if end, ok := tok.(xml.EndElement); !ok || end.Name.Local != "stream" {
		t.Fatalf("got %#v, want </stream:stream>", tok)
	}
	peer.Close()
	if err := <-closed; err != nil {
		t.Logf("Close: %v", err)
	}
	if sc, ok := waitEvent(t, ch).(StateChanged); !ok || sc.State != StateDisconnected {
		t.Fatalf("got %+v while OnEvent blocks the other keys, want StateChanged{Disconnected}", sc)
	}
	open()
	for i := range 50 {
		if _, ok := waitEvent(t, ch).(PresenceChanged); !ok {
			t.Fatalf("event %d is not PresenceChanged", i)
		}
	}
}

func TestAsync_DialogInOnEventKeepsStream(t *testing.T) {
	srv := newSMServer(t)
	cfg := testConfig()
	cfg.PingInterval = 200 * time.Millisecond
	c, ch := smClient(t, cfg, srv)
	smConnect(t, c, srv)
	waitConnected(t, ch)

	release, open := gate(t)
	entered, enter := gate(t)
	got := make(chan string, 16)
	var first atomic.Bool
	cancel := c.Listen(Filter{Events: []Event{MessageReceived{}}}, func(e Event) {
		if first.CompareAndSwap(false, true) {
			enter()
			<-release
		}
		got <- e.(MessageReceived).ID
	})
	defer cancel()
	for i := range 3 {
		srv.toClient(t, chatFrom("bob@example.net/x", fmt.Sprintf("m%d", i), "b"))
	}
	waitClosed(t, entered, "blocked OnEvent")

	srv.toClient(t, `<iq type='get' id='sping' from='example.net'><ping xmlns='urn:xmpp:ping'/></iq><r xmlns='urn:xmpp:sm:3'/>`)

	pong, ack, pings := false, false, 0
	timeout := time.After(5 * time.Second)
	for !pong || !ack || pings < 2 {
		select {
		case el := <-srv.got:
			pong = pong || el.Name.Local == "iq" && attrOf(el, "id") == "sping" && attrOf(el, "type") == "result"
			ack = ack || el.Name.Local == "a"
			if el.Name.Local == "r" {
				pings++
			}
		case <-timeout:
			t.Fatalf("pong %v, <a/> %v, %d keepalive pings within 5s while OnEvent blocks", pong, ack, pings)
		}
	}
	for len(ch) > 0 {
		if sc, ok := (<-ch).(StateChanged); ok {
			t.Fatalf("got %+v while OnEvent blocks, want no state change", sc)
		}
	}
	open()
	for i := range 3 {
		select {
		case id := <-got:
			if id != fmt.Sprintf("m%d", i) {
				t.Fatalf("message %d has id %s, want stream order", i, id)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("no message %d after the release", i)
		}
	}
}

func TestAsync_CallbackFromOnEvent(t *testing.T) {
	calls := map[string]func(ctx context.Context, c *Client){
		"SendMessage":    func(ctx context.Context, c *Client) { c.SendMessage(ctx, "bob@example.net", "x", nil) },
		"SendEncrypted":  func(ctx context.Context, c *Client) { c.SendEncrypted(ctx, "bob@example.net", "x", nil) },
		"SetTrust":       func(ctx context.Context, c *Client) { c.SetTrust("bob@example.net", 1, TrustTrusted) },
		"SetPresence":    func(ctx context.Context, c *Client) { c.SetPresence(ctx, "away", "") },
		"Subscribe":      func(ctx context.Context, c *Client) { c.Subscribe(ctx, "bob@example.net", "") },
		"SetRosterItem":  func(ctx context.Context, c *Client) { c.SetRosterItem(ctx, RosterItem{JID: "bob@example.net"}) },
		"DiscoInfo":      func(ctx context.Context, c *Client) { c.DiscoInfo(ctx, "example.net", "") },
		"Devices":        func(ctx context.Context, c *Client) { c.Devices(ctx, "bob@example.net") },
		"OwnFingerprint": func(ctx context.Context, c *Client) { c.OwnFingerprint() },
	}
	for name, call := range calls {
		for _, on := range []string{"message", "state"} {
			t.Run(name+"/"+on, func(t *testing.T) {
				srv := newSMServer(t)
				c, ch := smClient(t, testConfig(), srv)
				type result struct {
					took  time.Duration
					close error
				}
				res := make(chan result, 1)
				var once sync.Once
				h := func(e Event) {
					if sc, ok := e.(StateChanged); ok && sc.State != StateConnected {
						return
					}
					once.Do(func() {
						ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
						defer cancel()
						start := time.Now()
						call(ctx, c)
						took := time.Since(start)
						res <- result{took, c.Close()}
					})
				}
				f := Filter{Events: []Event{StateChanged{}}}
				if on == "message" {
					f = Filter{Events: []Event{MessageReceived{}}}
				}
				defer c.Listen(f, h)()
				if on == "message" {
					smConnect(t, c, srv)
					srv.toClient(t, chatFrom("bob@example.net/x", "m1", "b"))
				} else if err := c.Connect(context.Background()); err != nil {
					t.Fatal(err)
				}
				select {
				case r := <-res:
					if r.took > 2*time.Second {
						t.Fatalf("%s took %v in OnEvent, want under 2s", name, r.took)
					}
				case <-time.After(10 * time.Second):
					t.Fatalf("%s or Close in OnEvent did not return within 10s", name)
				}
				for {
					if sc, ok := waitEvent(t, ch).(StateChanged); ok && sc.State == StateDisconnected {
						return
					}
				}
			})
		}
	}
}

func TestAsync_RosterThenPresenceCaps(t *testing.T) {
	t.Parallel()
	c, peer, d := servedClient(t, testConfig())
	if _, err := io.WriteString(peer, rosterResult(c, `<item jid="bob@example.net"/>`)); err != nil {
		t.Fatal(err)
	}
	capsPresence(t, peer, "bob@example.net/x", "sha-1", infoVer(t, peerInfo))
	if q := readQuery(t, d); q.To != "bob@example.net/x" || q.Query.XMLName.Space != "http://jabber.org/protocol/disco#info" {
		t.Fatalf("got query %+v, want the caps disco#info to bob", q)
	}
}

func TestAsync_SMAckOnOutLane(t *testing.T) {
	t.Parallel()
	srv := newSMServer(t)
	c, ch := smClient(t, testConfig(), srv)
	smConnect(t, c, srv)
	waitConnected(t, ch)

	waitFor(t, "chat init ok", func() bool {
		c.mu.Lock()
		defer c.mu.Unlock()
		return c.chatInitOK
	})
	ackH := func() int {
		t.Helper()
		srv.toClient(t, `<r xmlns='urn:xmpp:sm:3'/>`)
		els := srv.until(t, "a")
		var h int
		if _, err := fmt.Sscan(attrOf(els[len(els)-1], "h"), &h); err != nil {
			t.Fatal(err)
		}
		return h
	}
	h0 := ackH()
	for i := range 3 {
		srv.toClient(t, chatFrom("bob@example.net/x", fmt.Sprintf("m%d", i), "b"))
	}
	if h := ackH(); h != h0+3 {
		t.Fatalf("h = %d after 3 stanzas, want %d", h, h0+3)
	}
}

func TestAsync_OutboxFlushBeforeResend(t *testing.T) {
	t.Parallel()
	st := &hookStore{Store: NewMemStore()}
	cfg := testConfig()
	cfg.Store, cfg.StoreKey = st, make([]byte, 32)
	srv := newSMServer(t)
	c, ch := smClient(t, cfg, srv)
	smConnect(t, c, srv)
	waitConnected(t, ch)
	release, open := gate(t)
	blocked, block := gate(t)
	st.set(func(ops []Op) {
		if ops[0].Delete && string(ops[0].NS) == outboxNS {
			block()
			<-release
		}
	})

	id, err := c.SendMessage(context.Background(), "bob@example.net", "x", nil)
	if err != nil {
		t.Fatal(err)
	}
	srv.until(t, "message")

	waitClosed(t, blocked, "blocked outbox delete")
	srv.mu.Lock()
	srv.failResume = true
	srv.mu.Unlock()
	srv.drop()

	srv.until(t, "presence")
	open()
	for _, el := range srv.until(t, "iq") {
		if el.Name.Local == "message" && attrOf(el, "id") == id {
			t.Fatalf("acked message %s sent again", id)
		}
	}
}

func TestAsync_StalledPeerSendReturns(t *testing.T) {
	logs := &logBuf{}
	cfg := testConfig()
	cfg.Logger = slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	srv := newSMServer(t)
	c, ch := smClient(t, cfg, srv)
	c.stall = time.Second
	smConnect(t, c, srv)
	waitConnected(t, ch)

	waitFor(t, "chat init ok", func() bool {
		c.mu.Lock()
		defer c.mu.Unlock()
		return c.chatInitOK
	})

	srv.pause(t)
	for _, body := range []string{"one", "two"} {
		ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
		start := time.Now()
		_, err := c.SendMessage(ctx, "bob@example.net", body, nil)
		cancel()
		if err != nil || time.Since(start) > 200*time.Millisecond {
			t.Fatalf("SendMessage %s: %v after %v, want nil at once", body, err, time.Since(start))
		}
	}
	srv.toClient(t, chatFrom("bob@example.net/x", "in1", "b"))
	for {
		if m, ok := waitEvent(t, ch).(MessageReceived); ok && m.ID == "in1" {
			break
		}
	}
	if strings.Contains(logs.String(), "event=write_stall") {
		t.Fatal("the stall bound passed before the read loop got the message")
	}

	if sc := waitConnected(t, ch); !sc[len(sc)-1].(StateChanged).Resumed {
		t.Fatalf("got %+v, want a resumed session", sc)
	}
	want := map[string]bool{"one": true, "two": true}
	for len(want) > 0 {
		select {
		case inner := <-srv.msgs:
			for b := range want {
				if strings.Contains(inner, ">"+b+"</body>") {
					delete(want, b)
				}
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("messages %v not resent after the resume", want)
		}
	}
	if !strings.Contains(logs.String(), "event=write_stall") {
		t.Fatal("no write_stall log line")
	}
}

type halfStanzaReader struct {
	start xml.StartElement
	err   error
	done  bool
}

func (r *halfStanzaReader) Token() (xml.Token, error) {
	if !r.done {
		r.done = true
		return r.start, nil
	}
	return nil, r.err
}

func TestAsync_HalfStanzaResumes(t *testing.T) {
	srv := newSMServer(t)
	c, ch := smClient(t, testConfig(), srv)
	smConnect(t, c, srv)
	waitConnected(t, ch)
	waitFor(t, "chat init ok", func() bool {
		c.mu.Lock()
		defer c.mu.Unlock()
		return c.chatInitOK
	})

	c.mu.Lock()
	sess := c.sess
	c.mu.Unlock()
	readErr := errors.New("payload broke")
	r := &halfStanzaReader{start: xml.StartElement{Name: xml.Name{Local: "message"}}, err: readErr}
	if err := sess.Send(context.Background(), r); !errors.Is(err, readErr) {
		t.Fatalf("half Send: want=%v, got=%v", readErr, err)
	}

	if _, err := c.SendMessage(context.Background(), "bob@example.net", "after", nil); err != nil {
		t.Fatalf("SendMessage: %v", err)
	}

	if sc := waitConnected(t, ch); !sc[len(sc)-1].(StateChanged).Resumed {
		t.Fatalf("got %+v, want a resumed session", sc)
	}

	select {
	case inner := <-srv.msgs:
		if !strings.Contains(inner, ">after</body>") {
			t.Fatalf("server got %q, want a whole message with body \"after\"", inner)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("message \"after\" not seen by the server")
	}
}

func TestAsync_StalledPeerIQReturns(t *testing.T) {
	srv := newSMServer(t)
	c, ch := smClient(t, testConfig(), srv)
	smConnect(t, c, srv)
	waitConnected(t, ch)
	waitFor(t, "chat init ok", func() bool {
		c.mu.Lock()
		defer c.mu.Unlock()
		return c.chatInitOK
	})

	srv.pause(t)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	start := time.Now()
	err := c.ReportAndBlock(ctx, AbuseReport{JID: "mallory@example.net", Reason: ReasonSpam})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("ReportAndBlock: want=%v, got=%v", context.DeadlineExceeded, err)
	}
	if d := time.Since(start); d > 3*time.Second {
		t.Fatalf("ReportAndBlock took %v, want under 3s", d)
	}
}

func TestAsync_BlockedKeyOtherKeysGo(t *testing.T) {
	t.Parallel()
	release, open := gate(t)
	ch := make(chan Event, 16)
	cfg := testConfig()
	cfg.OnEvent = func(e Event) {
		if m, ok := e.(MessageReceived); ok && m.ID == "a0" {
			<-release
		}
		ch <- e
	}
	c, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	for i := range 3 {
		feed(t, c, chatFrom("a@example.net/x", fmt.Sprintf("a%d", i), "b"))
	}
	feed(t, c, chatFrom("b@example.net/x", "b0", "b"))
	c.mu.Lock()
	c.emit(StateChanged{State: StateConnecting})
	c.mu.Unlock()
	gotB, gotState := false, false
	for !gotB || !gotState {
		switch e := waitEvent(t, ch).(type) {
		case MessageReceived:
			if e.ID != "b0" {
				t.Fatalf("got %s while a0 blocks", e.ID)
			}
			gotB = true
		case StateChanged:
			gotState = true
		}
	}
	open()
	for i := range 3 {
		if m, ok := waitEvent(t, ch).(MessageReceived); !ok || m.ID != fmt.Sprintf("a%d", i) {
			t.Fatalf("event %d: %+v, want a%d", i, m, i)
		}
	}
}

func TestListen_BlockedListenerOthersGo(t *testing.T) {
	t.Parallel()
	c, err := New(testConfig())
	if err != nil {
		t.Fatal(err)
	}
	release, open := gate(t)
	defer c.Listen(Filter{}, func(Event) { <-release })()
	all := make(chan Event, 16)
	defer c.Listen(Filter{}, func(e Event) { all <- e })()
	onlyB := make(chan Event, 16)
	defer c.Listen(Filter{Events: []Event{MessageReceived{}}, Keys: []Key{{Kind: KeyJID, JID: "b@example.net"}}}, func(e Event) { onlyB <- e })()

	feed(t, c, chatFrom("a@example.net/x", "a0", "b"))
	feed(t, c, chatFrom("b@example.net/x", "b0", "b"))
	c.mu.Lock()
	c.emit(StateChanged{State: StateConnecting})
	c.mu.Unlock()
	ids := map[string]bool{}
	for range 3 {
		switch e := waitEvent(t, all).(type) {
		case MessageReceived:
			ids[e.ID] = true
		case StateChanged:
			ids["state"] = true
		}
	}
	if !ids["a0"] || !ids["b0"] || !ids["state"] {
		t.Fatalf("got %v, want a0, b0 and state while another listener blocks", ids)
	}
	if m, ok := waitEvent(t, onlyB).(MessageReceived); !ok || m.ID != "b0" {
		t.Fatalf("filtered listener got %+v, want b0", m)
	}
	noEvent(t, onlyB)
	open()
}

func TestListen_CancelStopsDelivery(t *testing.T) {
	t.Parallel()
	c, err := New(testConfig())
	if err != nil {
		t.Fatal(err)
	}
	release, open := gate(t)
	entered, enter := gate(t)
	ch := make(chan Event, 16)
	cancel := c.Listen(Filter{}, func(e Event) {
		if m, ok := e.(MessageReceived); ok && m.ID == "m0" {
			enter()
			<-release
		}
		ch <- e
	})
	feed(t, c, chatFrom("bob@example.net/x", "m0", "b"))
	waitClosed(t, entered, "m0 in the listener")
	feed(t, c, chatFrom("bob@example.net/x", "m1", "b"))
	cancel()
	open()
	if m, ok := waitEvent(t, ch).(MessageReceived); !ok || m.ID != "m0" {
		t.Fatalf("got %+v, want m0 (running when cancelled)", m)
	}
	feed(t, c, chatFrom("bob@example.net/x", "m2", "b"))
	noEvent(t, ch)
}

func TestAsync_ReplyAfterResume(t *testing.T) {
	t.Parallel()
	for _, down := range []bool{false, true} {
		t.Run(fmt.Sprintf("down=%v", down), func(t *testing.T) {
			srv := newSMServer(t)
			c, ch := smClient(t, testConfig(), srv)
			smConnect(t, c, srv)
			waitConnected(t, ch)
			waitFor(t, "chat init ok", func() bool {
				c.mu.Lock()
				defer c.mu.Unlock()
				return c.chatInitOK
			})
			opens, allow := gate(t)
			if !down {
				allow()
			}
			open := c.openFn
			c.openFn = func(ctx context.Context, tg target) (*xmpp.Session, error) {
				<-opens
				return open(ctx, tg)
			}
			release, run := gate(t)
			c.r.iq.push(func() { <-release })

			srv.toClient(t, `<iq type='get' id='sping' from='example.net'><ping xmlns='urn:xmpp:ping'/></iq><r xmlns='urn:xmpp:sm:3'/>`)
			srv.until(t, "a")
			srv.drop()
			if down {
				waitFor(t, "lost session", func() bool {
					c.mu.Lock()
					defer c.mu.Unlock()
					return c.sess == nil
				})
				run()
				laneDrained(t, c.r.iq)
				laneDrained(t, c.r.out)
				allow()
			}
			if evs := waitConnected(t, ch); !evs[len(evs)-1].(StateChanged).Resumed {
				t.Fatalf("got %+v, want a resumed session", evs)
			}
			run()
			timeout := time.After(5 * time.Second)
			for {
				select {
				case el := <-srv.got:
					if el.Name.Local == "iq" && attrOf(el, "id") == "sping" {
						if attrOf(el, "type") != "result" {
							t.Fatalf("reply %v, want a result", el.Attr)
						}
						return
					}
				case <-timeout:
					t.Fatal("no ping reply on the resumed stream within 5s")
				}
			}
		})
	}
}

func TestAsync_OutLanePanicEndsStream(t *testing.T) {
	srv := newSMServer(t)
	c, ch := smClient(t, testConfig(), srv)
	smConnect(t, c, srv)
	waitConnected(t, ch)
	start := time.Now()
	c.r.out.push(func() { panic("boom") })
	srv.until(t, "/stream")
	if d := time.Since(start); d >= closeWait/2 {
		t.Fatalf("stream end after %v, want well under closeWait", d)
	}
	for {
		if sc, ok := waitEvent(t, ch).(StateChanged); ok && sc.State == StateFailed {
			return
		}
	}
}

func TestLiveConn_CloseDrainsQueue(t *testing.T) {
	t.Parallel()
	c, _ := logClient(t)
	c.stall = 100 * time.Millisecond
	ours, theirs := net.Pipe()
	defer theirs.Close()
	lc := c.newLiveConn(ours)
	release, run := gate(t)
	c.r.out.push(func() { <-release })
	for _, s := range []string{"a", "b"} {
		if _, err := lc.Write([]byte(s)); err != nil {
			t.Fatal(err)
		}
	}
	if err := lc.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := lc.Write([]byte("c")); err == nil {
		t.Fatal("Write after Close: no error")
	}
	run()
	if err := theirs.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(theirs)
	if err != nil || string(got) != "ab" {
		t.Fatalf("peer read %q, %v; want ab, then the close", got, err)
	}

	ours, theirs = net.Pipe()
	defer theirs.Close()
	lc = c.newLiveConn(ours)
	if _, err := lc.Write([]byte("x")); err != nil {
		t.Fatal(err)
	}
	lc.Close()
	if err := theirs.SetWriteDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := theirs.Write([]byte("y")); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("peer write: %v, want the conn closed after the stall bound", err)
	}
}

type readGateConn struct {
	net.Conn
	gate <-chan struct{}
}

func (c *readGateConn) Read(b []byte) (int, error) {
	<-c.gate
	return c.Conn.Read(b)
}

func TestAsync_WriteFailKeepsStreamError(t *testing.T) {
	t.Parallel()
	fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	var conns [2]net.Conn
	for i, fd := range fds {
		f := os.NewFile(uintptr(fd), "socketpair")
		conn, err := net.FileConn(f)
		f.Close()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { conn.Close() })
		conns[i] = conn
	}
	ours, peer := conns[0], conns[1]
	ch := make(chan Event, 16)
	cfg := testConfig()
	cfg.OnEvent = func(e Event) { ch <- e }
	c, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	reads, allowReads := gate(t)
	lc := c.newLiveConn(&readGateConn{ours, reads})
	ready := func(context.Context, *stream.Info, *stream.Info, *xmpp.Session, any) (xmpp.SessionState, io.ReadWriter, any, error) {
		return xmpp.Ready, nil, nil, nil
	}
	sess, err := xmpp.NewSession(context.Background(), jid.MustParse("example.net"), jid.MustParse("alice@example.net/phone"), lc, 0, ready)
	if err != nil {
		t.Fatal(err)
	}
	serveOn(c, sess)
	writePeer(t, peer, `<error xmlns='http://etherx.jabber.org/streams'>`+
		`<conflict xmlns='urn:ietf:params:xml:ns:xmpp-streams'/></error>`)
	peer.Close()
	if _, err := lc.Write([]byte("<presence/>")); err != nil {
		t.Fatal(err)
	}
	laneDrained(t, c.r.out)
	lc.mu.Lock()
	werr := lc.err
	lc.mu.Unlock()
	if werr == nil {
		t.Fatal("the queued write did not fail")
	}
	allowReads()
	for {
		if sc, ok := waitEvent(t, ch).(StateChanged); ok && sc.State == StateDisconnected {
			if got := serverStreamError(t, sc); got.Condition != "conflict" {
				t.Fatalf("got %+v, want conflict", got)
			}
			return
		}
	}
}

type gatedConn struct {
	net.Conn
	gate <-chan struct{}
}

func (c *gatedConn) Close() error {
	<-c.gate
	return c.Conn.Close()
}

func TestAsync_ReplyAfterKeepaliveDrop(t *testing.T) {
	srv := newSMServer(t)
	cfg := testConfig()
	cfg.PingInterval, cfg.PingTimeout = 200*time.Millisecond, 300*time.Millisecond
	c, ch := smClient(t, cfg, srv)
	closes, allowClose := gate(t)
	allowClose()
	srv.wrap = func(conn net.Conn) net.Conn { return &gatedConn{conn, closes} }
	smConnect(t, c, srv)
	waitConnected(t, ch)
	waitFor(t, "chat init ok", func() bool {
		c.mu.Lock()
		defer c.mu.Unlock()
		return c.chatInitOK
	})
	closes, allowClose = gate(t)

	release, run := gate(t)
	c.r.iq.push(func() { <-release })
	srv.toClient(t, `<iq type='get' id='sping' from='example.net'><ping xmlns='urn:xmpp:ping'/></iq><r xmlns='urn:xmpp:sm:3'/>`)
	srv.until(t, "a")
	srv.mu.Lock()
	srv.noAck = true
	srv.mu.Unlock()
	waitFor(t, "keepalive drop", func() bool {
		c.mu.Lock()
		defer c.mu.Unlock()
		return c.drop.sess != nil && c.sess == c.drop.sess
	})

	run()
	laneDrained(t, c.r.iq)
	laneDrained(t, c.r.out)
	srv.mu.Lock()
	srv.noAck = false
	srv.mu.Unlock()
	allowClose()
	if evs := waitConnected(t, ch); !evs[len(evs)-1].(StateChanged).Resumed {
		t.Fatalf("got %+v, want a resumed session", evs)
	}
	timeout := time.After(5 * time.Second)
	for {
		select {
		case el := <-srv.got:
			if el.Name.Local == "iq" && attrOf(el, "id") == "sping" && attrOf(el, "type") == "result" {
				return
			}
		case <-timeout:
			t.Fatal("no ping reply on the resumed stream within 5s")
		}
	}
}

func stalledClient(t *testing.T, cfg Config) (*Client, chan Event) {
	t.Helper()
	srv := newSMServer(t)
	c, ch := smClient(t, cfg, srv)
	smConnect(t, c, srv)
	waitConnected(t, ch)
	srv.pause(t)
	for range 2 {
		if _, err := c.SendMessage(context.Background(), "bob@example.net", "x", nil); err != nil {
			t.Fatal(err)
		}
	}
	return c, ch
}

func TestAsync_CloseWithBlockedWrite(t *testing.T) {
	c, _ := stalledClient(t, testConfig())
	done := make(chan struct{})
	start := time.Now()
	go func() {
		c.Close()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(closeWait + time.Second):
		t.Fatalf("Close did not return within %v", closeWait+time.Second)
	}
	t.Logf("Close took %v", time.Since(start))
}

func TestAsync_PingTimeoutWithBlockedWrite(t *testing.T) {
	cfg := testConfig()
	cfg.PingInterval, cfg.PingTimeout = 200*time.Millisecond, 300*time.Millisecond
	c, ch := stalledClient(t, cfg)
	_ = c
	timeout := time.After(cfg.PingInterval + cfg.PingTimeout + 2*time.Second)
	for {
		select {
		case e := <-ch:
			if sc, ok := e.(StateChanged); ok && errors.Is(sc.Err, ErrPingTimeout) {
				return
			}
		case <-timeout:
			t.Fatal("no drop for the ping timeout in time")
		}
	}
}

func writePeer(t *testing.T, peer net.Conn, raws ...string) {
	t.Helper()
	for _, raw := range raws {
		if _, err := io.WriteString(peer, raw); err != nil {
			t.Fatal(err)
		}
	}
}

func msgOrder(t *testing.T, got []MessageReceived, bare string, want ...string) {
	t.Helper()
	var ids []string
	for _, m := range got {
		if k := eventKey(m); k.JID == bare {
			ids = append(ids, m.ID)
		}
	}
	if strings.Join(ids, " ") != strings.Join(want, " ") {
		t.Fatalf("%s: ids %v, want %v", bare, ids, want)
	}
}

func nextMsgs(t *testing.T, ch <-chan Event, n int) []MessageReceived {
	t.Helper()
	var got []MessageReceived
	for len(got) < n {
		m, ok := nextMsg(t, ch).(MessageReceived)
		if !ok {
			t.Fatalf("got a DecryptFailed after %d messages", len(got))
		}
		got = append(got, m)
	}
	return got
}

func TestAsync_DecryptBurstKeepsPing(t *testing.T) {
	const senders, per = 20, 10
	st := &hookStore{Store: NewMemStore()}
	n := newOMEMONet()
	ch := make(chan Event, 2*senders*per)
	var count atomic.Int32
	cfg := testConfig()
	cfg.Store, cfg.StoreKey = st, make([]byte, 32)
	cfg.OnEvent = func(e Event) {
		if _, ok := e.(MessageReceived); ok {
			count.Add(1)
		}
		ch <- e
	}
	c, peer, d := netClient(t, n, cfg)
	var ms []*omemoManager
	for i := range senders {
		m, _ := n.add(t, fmt.Sprintf("s%02d@example.net", i), nil, 0)
		meet(t, m, omemoV2, c.omemo)
		list(t, c.omemo, omemoV2, m)
		ms = append(ms, m)
	}
	var raws []string
	for j := range per {
		for i, m := range ms {
			raws = append(raws, peerStanza(t, m, c.omemo.bare, c, fmt.Sprintf("s%02d-%02d", i, j), []byte(omemoTestBody), m.bare+"/x"))
		}
	}
	st.set(func([]Op) { time.Sleep(5 * time.Millisecond) })

	pong := make(chan time.Time, 1)
	go func() {
		for {
			var s sentStanza
			if err := d.Decode(&s); err != nil {
				return
			}
			if s.ID == "burst-ping" && s.Type == "result" {
				pong <- time.Now()
			}
		}
	}()
	if err := peer.SetDeadline(time.Now().Add(30 * time.Second)); err != nil {
		t.Fatal(err)
	}
	writePeer(t, peer, raws...)
	writePeer(t, peer, `<iq xmlns="jabber:client" type="get" id="burst-ping" from="example.net"><ping xmlns="urn:xmpp:ping"/></iq>`)
	pinged := time.Now()
	select {
	case at := <-pong:
		if dt := at.Sub(pinged); dt > 100*time.Millisecond {
			t.Errorf("pong after %v, want < 100ms", dt)
		}
		if got := count.Load(); got >= senders*per {
			t.Errorf("all %d messages came before the pong, want the burst still running", got)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no pong within 5s")
	}
	got := make([]MessageReceived, 0, senders*per)
	for len(got) < senders*per {
		select {
		case e := <-ch:
			switch e := e.(type) {
			case MessageReceived:
				got = append(got, e)
			case DecryptFailed:
				t.Fatalf("got %+v", e)
			}
		case <-time.After(30 * time.Second):
			t.Fatalf("%d of %d messages within 30s", len(got), senders*per)
		}
	}
	for i, m := range ms {
		var want []string
		for j := range per {
			want = append(want, fmt.Sprintf("s%02d-%02d", i, j))
		}
		msgOrder(t, got, m.bare, want...)
	}
}

func TestAsync_ConversationOrder(t *testing.T) {
	t.Parallel()
	st := &hookStore{Store: NewMemStore()}
	r := newRecvTest(t, omemoV2, func(cfg *Config) { cfg.Store, cfg.StoreKey = st, make([]byte, 32) })
	e1 := r.stanza(t, "e1", []byte(omemoTestBody))
	e3 := r.stanza(t, "e3", []byte(omemoTestBody))
	st.set(func([]Op) { time.Sleep(5 * time.Millisecond) })
	go func() {
		for {
			var s sentStanza
			if r.d.Decode(&s) != nil {
				return
			}
		}
	}()
	writePeer(t, r.peer, e1, chatFrom(omemoBob+"/x", "p2", "two"), chatFrom("carol@example.net/x", "c1", "carol"),
		e3, chatFrom(omemoBob+"/x", "p4", "four"))
	got := nextMsgs(t, r.ch, 5)
	msgOrder(t, got, omemoBob, "e1", "p2", "e3", "p4")
	msgOrder(t, got, "carol@example.net", "c1")
}

func TestAsync_OtherConversationNotBlocked(t *testing.T) {
	t.Parallel()
	st := &hookStore{Store: NewMemStore()}
	r := newRecvTest(t, omemoV2, func(cfg *Config) { cfg.Store, cfg.StoreKey = st, make([]byte, 32) })
	raw := r.stanza(t, "b1", []byte(omemoTestBody))
	release, open := gate(t)
	blocked, block := gate(t)
	st.set(func([]Op) {
		block()
		<-release
	})
	writePeer(t, r.peer, raw)
	waitClosed(t, blocked, "blocked Batch")
	writePeer(t, r.peer, chatFrom("carol@example.net/x", "c1", "carol"))
	if m, ok := nextMsg(t, r.ch).(MessageReceived); !ok || m.ID != "c1" {
		t.Fatalf("got %+v while bob's decrypt waits, want carol's c1", m)
	}
	open()
	if m, ok := nextMsg(t, r.ch).(MessageReceived); !ok || m.ID != "b1" {
		t.Fatalf("got %+v after the release, want bob's b1", m)
	}
}

func TestAsync_PEPNotBehindChat(t *testing.T) {
	t.Parallel()
	st := &hookStore{Store: NewMemStore()}
	r := newRecvTest(t, omemoV2, func(cfg *Config) { cfg.Store, cfg.StoreKey = st, make([]byte, 32) })
	raw := r.stanza(t, "b1", []byte(omemoTestBody))
	release, open := gate(t)
	blocked, block := gate(t)
	st.set(func(ops []Op) {
		if isSessionBatch(ops) {
			block()
			<-release
		}
	})
	writePeer(t, r.peer, raw)
	waitClosed(t, blocked, "blocked decrypt")
	r.c.mu.Lock()
	r.c.contacts["carol@example.net"] = "none"
	r.c.mu.Unlock()
	writePeer(t, r.peer, listEvent(t, omemo2{}, "carol@example.net", omemo.ListedDevice{ID: 7}))
	for {
		e := waitEvent(t, r.ch)
		if _, ok := e.(MessageReceived); ok {
			t.Fatalf("got %+v before the release", e)
		}
		if dc, ok := e.(DevicesChanged); ok && dc.JID == "carol@example.net" {
			break
		}
	}
	open()
	if m, ok := nextMsg(t, r.ch).(MessageReceived); !ok || m.ID != "b1" {
		t.Fatalf("got %+v after the release, want bob's b1", m)
	}
}

func TestAsync_CarbonSameLane(t *testing.T) {
	t.Parallel()
	ch := make(chan Event, 16)
	cfg := testConfig()
	cfg.OnEvent = func(e Event) { ch <- e }
	c, peer, _ := servedClient(t, cfg)
	release, open := gate(t)
	blocked, block := gate(t)
	c.r.pushChat("bob@example.net", func() {
		block()
		<-release
	})
	waitClosed(t, blocked, "blocked chat lane")
	carbon := func(dir, from, to, id string) string {
		return `<message xmlns="jabber:client" from="alice@example.net" to="alice@example.net/phone" id="o-` + id + `">` +
			`<` + dir + ` xmlns="urn:xmpp:carbons:2"><forwarded xmlns="urn:xmpp:forward:0">` +
			`<message xmlns="jabber:client" type="chat" from="` + from + `" to="` + to + `" id="` + id + `"><body>` + id + `</body></message>` +
			`</forwarded></` + dir + `></message>`
	}
	writePeer(t, peer, chatFrom("bob@example.net/x", "m1", "one"),
		carbon("sent", "alice@example.net/laptop", "bob@example.net", "c2"),
		carbon("received", "bob@example.net/y", "alice@example.net/laptop", "c3"))
	noMsg(t, ch)
	open()
	msgOrder(t, nextMsgs(t, ch, 3), "bob@example.net", "m1", "c2", "c3")
}
