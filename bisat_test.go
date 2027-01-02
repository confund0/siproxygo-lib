// SPDX-License-Identifier: AGPL-3.0-only

package bisat

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"os"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"mellium.im/xmlstream"

	"github.com/confund0/siproxygo-lib/internal/xmpp"
	"github.com/confund0/siproxygo-lib/internal/xmpp/jid"
	"github.com/confund0/siproxygo-lib/internal/xmpp/stanza"
	"github.com/confund0/siproxygo-lib/internal/xmpp/stream"
)

func testConfig() Config {
	return Config{JID: "alice@example.net/phone", Password: "secret"}
}

func feed(t *testing.T, c *Client, raw string) {
	t.Helper()
	feedOut(t, c, raw)
}

func feedOut(t *testing.T, c *Client, raw string) string {
	t.Helper()
	var mu sync.Mutex
	var out strings.Builder
	enc := xml.NewEncoder(&out)
	send := func(r xml.TokenReader) {
		mu.Lock()
		defer mu.Unlock()
		if _, err := xmlstream.Copy(enc, r); err != nil {
			t.Error(err)
		}
		if err := enc.Flush(); err != nil {
			t.Error(err)
		}
	}
	d := xml.NewDecoder(strings.NewReader(raw))
	tok, err := d.Token()
	if err != nil {
		t.Fatal(err)
	}
	start := tok.(xml.StartElement)
	rw := struct {
		xml.TokenReader
		xmlstream.Encoder
	}{xmlstream.InnerElement(d), xml.NewEncoder(io.Discard)}
	if err := c.handler(c.jid, send).HandleXMPP(rw, &start); err != nil && !errors.Is(err, xmpp.ErrReplyLater) {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := c.r.wait(ctx); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	return out.String()
}

func waitEvent(t *testing.T, ch <-chan Event) Event {
	t.Helper()
	select {
	case e := <-ch:
		return e
	case <-time.After(5 * time.Second):
		t.Fatal("no event within 5s")
		return nil
	}
}

func TestNew_MissingJIDOrPassword(t *testing.T) {
	t.Parallel()
	for _, cfg := range []Config{
		{Password: "secret"},
		{JID: "alice@example.net/phone"},
		{JID: "@@", Password: "secret"},
	} {
		if _, err := New(cfg); err == nil {
			t.Errorf("New(JID=%q) gave no error", cfg.JID)
		}
	}
}

func TestXEP0384_5_3_1_DeviceLabelChecked(t *testing.T) {
	t.Parallel()
	for _, label := range []string{"a\x07b", "a\xffb", strings.Repeat("é", 53)} {
		cfg := testConfig()
		cfg.DeviceLabel = label
		if _, err := New(cfg); !errors.Is(err, ErrInvalidArgument) {
			t.Errorf("DeviceLabel %q: err = %v, want ErrInvalidArgument", label, err)
		}
	}
	for _, label := range []string{"", strings.Repeat("é", 52)} {
		cfg := testConfig()
		cfg.DeviceLabel = label
		if _, err := New(cfg); err != nil {
			t.Errorf("DeviceLabel %q: err = %v, want nil", label, err)
		}
	}
}

func TestNew_Defaults(t *testing.T) {
	t.Parallel()
	c, err := New(testConfig())
	if err != nil {
		t.Fatal(err)
	}
	if c.tls.ServerName != "example.net" || c.tls.MinVersion != tls.VersionTLS12 {
		t.Errorf("TLS: ServerName %q, MinVersion %x", c.tls.ServerName, c.tls.MinVersion)
	}
	if c.log.Handler() != slog.DiscardHandler {
		t.Errorf("logger is not the discard logger")
	}

	cfg := testConfig()
	cfg.TLS = &tls.Config{MinVersion: tls.VersionTLS10}
	c, err = New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if c.tls.ServerName != "example.net" || c.tls.MinVersion != tls.VersionTLS12 {
		t.Errorf("TLS: ServerName %q, MinVersion %x", c.tls.ServerName, c.tls.MinVersion)
	}
	if cfg.TLS.ServerName != "" || cfg.TLS.MinVersion != tls.VersionTLS10 {
		t.Errorf("New changed Config.TLS")
	}
}

func TestDefaultDialer_Timeout(t *testing.T) {
	t.Parallel()
	d := defaultDialer()
	if d.Timeout != dialTimeout || !d.NoTLS {
		t.Errorf("defaultDialer: Timeout %v, NoTLS %v; want %v, true", d.Timeout, d.NoTLS, dialTimeout)
	}
}

func TestSendMessage_NotConnected(t *testing.T) {
	t.Parallel()
	c, err := New(testConfig())
	if err != nil {
		t.Fatal(err)
	}
	_, err = c.SendMessage(context.Background(), "bob@example.net", "hi", nil)
	if !errors.Is(err, ErrNotConnected) {
		t.Fatalf("err = %v, want ErrNotConnected", err)
	}
}

func TestSendMessage_ClosedStreamNotConnected(t *testing.T) {
	t.Parallel()
	c, err := New(testConfig())
	if err != nil {
		t.Fatal(err)
	}
	sess, peer := pipeSession(t, c)
	go io.Copy(io.Discard, peer)
	c.mu.Lock()
	c.sess, c.state = sess, StateConnected
	c.mu.Unlock()
	if err := sess.Close(); err != nil {
		t.Fatal(err)
	}
	_, err = c.SendMessage(context.Background(), "bob@example.net", "hi", nil)
	if !errors.Is(err, ErrNotConnected) {
		t.Fatalf("err = %v, want ErrNotConnected", err)
	}
}

func TestEvents_InOrderNoLock(t *testing.T) {
	t.Parallel()
	const n = 50
	ch := make(chan Event, n)
	var c *Client
	cfg := testConfig()
	cfg.OnEvent = func(e Event) {

		if _, err := c.SendMessage(context.Background(), "bob@example.net", "x", nil); !errors.Is(err, ErrNotConnected) {
			t.Errorf("SendMessage in OnEvent: %v", err)
		}
		ch <- e
	}
	c, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	for i := range n {
		feed(t, c, fmt.Sprintf(`<message xmlns="jabber:client" id="m%d" type="chat"><body>b</body></message>`, i))
	}
	for i := range n {
		m, ok := waitEvent(t, ch).(MessageReceived)
		if !ok || m.ID != fmt.Sprintf("m%d", i) {
			t.Fatalf("event %d: %+v", i, m)
		}
	}
}

func TestEvents_PanicRecovered(t *testing.T) {
	t.Parallel()
	ch := make(chan Event, 4)
	cfg := testConfig()
	cfg.OnEvent = func(e Event) {
		if _, ok := e.(MessageReceived); ok {
			panic("boom")
		}
		ch <- e
	}
	c, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	feed(t, c, `<message xmlns="jabber:client" id="m1" type="chat"><body>b</body></message>`)
	sc, ok := waitEvent(t, ch).(StateChanged)
	if !ok || sc.State != StateFailed || sc.Err == nil || !strings.Contains(sc.Err.Error(), "boom") {
		t.Fatalf("got %+v, want StateChanged{StateFailed, panic}", sc)
	}
}

func TestHandler_MessageReceived(t *testing.T) {
	t.Parallel()
	ch := make(chan Event, 4)
	cfg := testConfig()
	cfg.OnEvent = func(e Event) { ch <- e }
	c, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}

	feed(t, c, `<presence xmlns="jabber:client" type="probe" from="bob@example.net/a"/>`)
	feed(t, c, `<message xmlns="jabber:client" id="x1" type="chat"><active/></message>`)
	feed(t, c, `<message xmlns="jabber:client" id="m1" type="chat" from="bob@example.net/a" to="alice@example.net/phone"><body>hello &amp; bye</body></message>`)
	want := MessageReceived{ID: "m1", From: "bob@example.net/a", To: "alice@example.net/phone", Type: "chat", Body: "hello & bye"}
	if got := waitEvent(t, ch); !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v, want %+v", got, want)
	}
}

func handlerClient(t *testing.T) (*Client, <-chan Event) {
	t.Helper()
	ch := make(chan Event, 4)
	cfg := testConfig()
	cfg.OnEvent = func(e Event) { ch <- e }
	c, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return c, ch
}

func TestRFC6120_8_1_2_1_MissingFromIsAccount(t *testing.T) {
	t.Parallel()
	c, ch := handlerClient(t)
	feed(t, c, `<message xmlns="jabber:client" id="m1" type="chat" to="alice@example.net/phone"><body>hi</body></message>`)
	want := MessageReceived{ID: "m1", From: "alice@example.net", To: "alice@example.net/phone", Type: "chat", Body: "hi", Sent: true}
	if got := waitEvent(t, ch); !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v, want %+v", got, want)
	}
}

func TestRFC6120_8_1_1_1_MissingToIsFullJID(t *testing.T) {
	t.Parallel()
	c, ch := handlerClient(t)
	feed(t, c, `<message xmlns="jabber:client" id="m1" type="chat" from="bob@example.net/a"><body>hi</body></message>`)
	want := MessageReceived{ID: "m1", From: "bob@example.net/a", To: "alice@example.net/phone", Type: "chat", Body: "hi"}
	if got := waitEvent(t, ch); !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v, want %+v", got, want)
	}
}

func TestRFC6120_8_4_UnknownChildIgnored(t *testing.T) {
	t.Parallel()
	c, ch := handlerClient(t)
	feed(t, c, `<message xmlns="jabber:client" id="m1" type="chat" from="bob@example.net/a" to="alice@example.net/phone">`+
		`<x xmlns="urn:example:unknown"><body>fake</body></x><body>real</body><y xmlns="urn:example:other" a="b"/></message>`)
	want := MessageReceived{ID: "m1", From: "bob@example.net/a", To: "alice@example.net/phone", Type: "chat", Body: "real"}
	if got := waitEvent(t, ch); !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v, want %+v", got, want)
	}
}

func TestRFC6120_8_3_ForeignErrorChildIgnored(t *testing.T) {
	t.Parallel()
	c, ch := handlerClient(t)
	feed(t, c, `<message xmlns="jabber:client" id="m1" type="error" from="bob@example.net/a">`+
		`<error type="cancel"><service-unavailable xmlns="urn:ietf:params:xml:ns:xmpp-stanzas"/></error>`+
		`<error xmlns="urn:example"/></message>`)
	got, ok := waitEvent(t, ch).(MessageError)
	if !ok || got.Err == nil || got.Err.Type != "cancel" || got.Err.Condition != "service-unavailable" {
		t.Fatalf("got %#v, want cancel/service-unavailable", got)
	}
}

func TestRFC6120_8_1_2_1_ServeFromOwnAccount(t *testing.T) {
	t.Parallel()
	ch := make(chan Event, 8)
	cfg := testConfig()
	cfg.JID = "alice@example.net/config"
	cfg.OnEvent = func(e Event) { ch <- e }
	c, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	sess, peer := pipeSession(t, c)
	serveOn(c, sess)
	defer c.Close()
	go func() {
		_, _ = io.WriteString(peer, `<message xmlns="jabber:client" id="m1" type="chat" from="alice@example.net"><body>hi</body></message>`)
	}()
	got, ok := waitEvent(t, ch).(MessageReceived)
	want := MessageReceived{ID: "m1", From: "alice@example.net", To: "alice@example.net/phone", Type: "chat", Body: "hi", Sent: true}
	if !ok || !reflect.DeepEqual(got, want) {
		t.Fatalf("got %#v, want %+v", got, want)
	}
}

func TestRFC6120_8_3_MessageErrorEvent(t *testing.T) {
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
	feed(t, c, `<message xmlns="jabber:client" id="m1" type="error" from="bob@example.net/a"><body>secret-body</body>`+
		`<error type="cancel"><service-unavailable xmlns="urn:ietf:params:xml:ns:xmpp-stanzas"/>`+
		`<text xmlns="urn:ietf:params:xml:ns:xmpp-stanzas">gone away</text></error></message>`)
	feed(t, c, `<message xmlns="jabber:client" id="m2" type="error" from="bob@example.net/a"/>`)
	for _, want := range []MessageError{
		{ID: "m1", From: "bob@example.net/a", Err: &StanzaError{Type: "cancel", Condition: "service-unavailable", Text: "gone away"}},
		{ID: "m2", From: "bob@example.net/a", Err: &StanzaError{Condition: "undefined-condition"}},
	} {
		got, ok := waitEvent(t, ch).(MessageError)
		if !ok || got.ID != want.ID || got.From != want.From || got.Err == nil || *got.Err != *want.Err {
			t.Fatalf("got %#v, want %+v with %+v", got, want, *want.Err)
		}
		if got.Type != "" || eventKey(got) != (Key{Kind: KeyJID, JID: "bob@example.net"}) {
			t.Fatalf("got Type %q key %+v, want \"\" and the JID key (a 1:1 error)", got.Type, eventKey(got))
		}
	}
	if s := (&StanzaError{Condition: "item-not-found", Text: "no"}).Error(); s != "item-not-found: no" {
		t.Errorf("Error() = %q, want item-not-found: no", s)
	}
	if s := (&StanzaError{Condition: "item-not-found"}).Error(); s != "item-not-found" {
		t.Errorf("Error() = %q, want item-not-found", s)
	}
	if out := buf.String(); !strings.Contains(out, "event=message_error") || strings.Contains(out, "secret-body") {
		t.Fatalf("log wants a message_error line and no body:\n%s", out)
	}
}

func TestXEP0045_MessageErrorRoomType(t *testing.T) {
	t.Parallel()
	ch := make(chan Event, 4)
	cfg := testConfig()
	cfg.OnEvent = func(e Event) { ch <- e }
	c, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	c.roomsMu.Lock()
	c.rooms[testRoom] = &mucRoom{jid: jid.MustParse(testRoom), nick: "alice", state: RoomStateJoined}
	c.roomsMu.Unlock()

	feed(t, c, `<message xmlns="jabber:client" id="m1" type="error" from="`+testRoom+`">`+
		`<error type="cancel"><not-acceptable xmlns="urn:ietf:params:xml:ns:xmpp-stanzas"/></error></message>`)
	got, ok := waitEvent(t, ch).(MessageError)
	if !ok || got.Type != "groupchat" {
		t.Fatalf("got %#v, want Type groupchat", got)
	}
	if k := eventKey(got); k != roomKey(testRoom) {
		t.Fatalf("key %+v, want the room key", k)
	}

	feed(t, c, `<message xmlns="jabber:client" id="m2" type="error" from="`+testRoom+`/bob">`+
		`<error type="cancel"><not-acceptable xmlns="urn:ietf:params:xml:ns:xmpp-stanzas"/></error></message>`)
	got, ok = waitEvent(t, ch).(MessageError)
	if !ok || got.Type != "" {
		t.Fatalf("got %#v, want Type \"\" for a room PM error", got)
	}
	if k := eventKey(got); k != (Key{Kind: KeyJID, JID: testRoom}) {
		t.Fatalf("key %+v, want the JID key", k)
	}
}

func sentMessage(t *testing.T, body string) (string, stanza.Message, string) {
	t.Helper()
	c, err := New(testConfig())
	if err != nil {
		t.Fatal(err)
	}
	sess, peer := pipeSession(t, c)
	c.mu.Lock()
	c.sess, c.state = sess, StateConnected
	c.mu.Unlock()
	ids := make(chan string, 1)
	go func() {
		id, err := c.SendMessage(context.Background(), "bob@example.net/a", body, nil)
		if err != nil {
			t.Error(err)
		}
		ids <- id
	}()
	if err := peer.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	var m struct {
		stanza.Message
		Body struct {
			Inner string `xml:",innerxml"`
		} `xml:"body"`
	}
	if err := xml.NewDecoder(peer).Decode(&m); err != nil {
		t.Fatal(err)
	}
	return <-ids, m.Message, m.Body.Inner
}

func TestRFC6120_8_1_1_1_MessageHasTo(t *testing.T) {
	t.Parallel()
	_, m, _ := sentMessage(t, "hi")
	if m.To.String() != "bob@example.net/a" {
		t.Fatalf("to=%q, want bob@example.net/a", m.To)
	}
}

func TestRFC6120_8_1_3_MessageHasID(t *testing.T) {
	t.Parallel()
	id, m, _ := sentMessage(t, "hi")
	if id == "" || m.ID != id {
		t.Fatalf("sent id=%q, SendMessage returned %q", m.ID, id)
	}
}

func pipeSession(t *testing.T, c *Client) (*xmpp.Session, net.Conn) {
	t.Helper()
	p1, p2 := net.Pipe()
	t.Cleanup(func() { p1.Close(); p2.Close() })
	ready := func(context.Context, *stream.Info, *stream.Info, *xmpp.Session, any) (xmpp.SessionState, io.ReadWriter, any, error) {
		return xmpp.Ready, nil, nil, nil
	}
	sess, err := xmpp.NewSession(context.Background(), jid.MustParse("example.net"), jid.MustParse("alice@example.net/phone"), c.newLiveConn(p1), 0, ready)
	if err != nil {
		t.Fatal(err)
	}
	return sess, p2
}

func livePipe(t *testing.T, c *Client) (*xmpp.Session, net.Conn) {
	t.Helper()
	p1, p2 := net.Pipe()
	t.Cleanup(func() { p1.Close(); p2.Close() })
	ready := func(context.Context, *stream.Info, *stream.Info, *xmpp.Session, any) (xmpp.SessionState, io.ReadWriter, any, error) {
		return xmpp.Ready, nil, nil, nil
	}
	sess, err := xmpp.NewSession(context.Background(), jid.MustParse("example.net"), jid.MustParse("alice@example.net/phone"), c.newLiveConn(newBufConn(p1)), 0, ready)
	if err != nil {
		t.Fatal(err)
	}
	return sess, p2
}

func TestHarness_PipeSessionOnLiveConn(t *testing.T) {
	c, err := New(testConfig())
	if err != nil {
		t.Fatal(err)
	}
	sess, _ := pipeSession(t, c)
	lc := liveConnOf(sess)
	if lc == nil {
		t.Fatal("pipeSession session has no liveConn")
	}
	if lc.out != c.r.out {
		t.Fatal("liveConn.out is not c.r.out")
	}
}

func states(ch <-chan Event) []State {
	var got []State
	for {
		select {
		case e := <-ch:
			if sc, ok := e.(StateChanged); ok {
				got = append(got, sc.State)
			}
		case <-time.After(200 * time.Millisecond):
			return got
		}
	}
}

type raceCtx struct {
	context.Context
	n    atomic.Int32
	live int32
}

func (r *raceCtx) Err() error {
	if r.n.Add(1) <= r.live {
		return nil
	}
	return context.Canceled
}

func TestSendReply_CtxEndedBetweenUnlockAndSendHoldsReply(t *testing.T) {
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

	race := &raceCtx{Context: context.Background(), live: 1}
	c.mu.Lock()
	c.sessCtx = race
	c.mu.Unlock()

	srv.toClient(t, `<iq type='get' id='heldtest' from='bob@example.net'><probe xmlns='urn:test:held-probe'/></iq>`)
	waitFor(t, "the reply held", func() bool {
		c.mu.Lock()
		defer c.mu.Unlock()
		return len(c.held) == 1
	})

	srv.drop()
	evs := waitConnected(t, ch)
	if sc := evs[len(evs)-1].(StateChanged); !sc.Resumed {
		t.Fatalf("got %+v, want Resumed", sc)
	}
	els := srv.until(t, "iq")
	last := els[len(els)-1]
	if attrOf(last, "id") != "heldtest" || attrOf(last, "type") != "error" {
		t.Fatalf("resumed stream's iq = %v, want id=heldtest type=error", last)
	}
}

func TestSendReply_SMQueuedThenFlushFailResendsOnce(t *testing.T) {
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

	c.mu.Lock()
	sess, gen := c.sess, c.smGen

	c.sessCtx = &raceCtx{Context: context.Background(), live: 2}
	c.mu.Unlock()

	liveConnOf(sess).fail(errors.New("write fail for test"))

	reply := xmlstream.Wrap(xmlstream.Token(xml.CharData("queued-body")),
		xml.StartElement{Name: xml.Name{Local: "message"}, Attr: []xml.Attr{
			{Name: xml.Name{Local: "id"}, Value: "queuedtest"},
		}})
	c.sendReply(gen, reply)

	c.mu.Lock()
	n := len(c.held)
	c.mu.Unlock()
	if n != 0 {
		t.Fatalf("after a Send failed on a stanza already SM-queued, len(c.held) = %d, want 0", n)
	}

	srv.drop()
	evs := waitConnected(t, ch)
	if sc := evs[len(evs)-1].(StateChanged); !sc.Resumed {
		t.Fatalf("got %+v, want Resumed", sc)
	}
	els := srv.until(t, "message")
	last := els[len(els)-1]
	if attrOf(last, "id") != "queuedtest" {
		t.Fatalf("resumed stream's message = %v, want id=queuedtest", last)
	}
	select {
	case el := <-srv.got:
		if el.Name.Local == "message" && attrOf(el, "id") == "queuedtest" {
			t.Fatalf("queued reply sent twice on the resumed stream")
		}
	case <-time.After(300 * time.Millisecond):
	}
}

func TestNew_DialConfig(t *testing.T) {
	t.Parallel()
	cfg := testConfig()
	cfg.DirectTLS = true
	if _, err := New(cfg); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("DirectTLS alone: err = %v, want ErrInvalidArgument", err)
	}
	cfg.Addr = "h.example:5222"
	if _, err := New(cfg); err != nil {
		t.Fatalf("DirectTLS with Addr: %v", err)
	}
	for _, addr := range []string{"h", "h:0", ":5222", "h:x"} {
		cfg := testConfig()
		cfg.Addr = addr
		if _, err := New(cfg); !errors.Is(err, ErrInvalidArgument) {
			t.Errorf("Addr %q: err = %v, want ErrInvalidArgument", addr, err)
		}
	}

	rcfg := RegisterConfig{Domain: "example.net", DirectTLS: true}
	if _, err := RegistrationForm(context.Background(), rcfg); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("RegisterConfig DirectTLS alone: err = %v, want ErrInvalidArgument", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	rcfg.Addr = "127.0.0.1:1"
	if _, err := RegistrationForm(ctx, rcfg); errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("RegisterConfig DirectTLS with Addr: unexpected ErrInvalidArgument: %v", err)
	}
	for _, addr := range []string{"h", "h:0", ":5222", "h:x"} {
		rcfg := RegisterConfig{Domain: "example.net", Addr: addr}
		if _, err := RegistrationForm(context.Background(), rcfg); !errors.Is(err, ErrInvalidArgument) {
			t.Errorf("RegisterConfig Addr %q: err = %v, want ErrInvalidArgument", addr, err)
		}
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	accepted := make(chan struct{}, 1)
	go func() {
		conn, err := ln.Accept()
		if err == nil {
			accepted <- struct{}{}
			conn.Close()
		}
	}()
	addrCfg := testConfig()
	addrCfg.Addr = ln.Addr().String()
	c, err := New(addrCfg)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	addrCtx, addrCancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer addrCancel()
	c.Connect(addrCtx)
	select {
	case <-accepted:
	case <-time.After(2 * time.Second):
		t.Fatal("listener got no connection: Addr was not dialed")
	}
}

func TestInvalidArgument_New(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		edit func(*Config)
	}{
		{"empty JID", func(c *Config) { c.JID = "" }},
		{"empty Password", func(c *Config) { c.Password = "" }},
		{"bad JID", func(c *Config) { c.JID = "@example.net" }},
		{"DirectTLS no Dial", func(c *Config) { c.DirectTLS = true }},
		{"StoreKey wrong length", func(c *Config) { c.StoreKey = make([]byte, 5) }},
		{"Store no StoreKey", func(c *Config) { c.Store = NewMemStore() }},
		{"negative PingInterval", func(c *Config) { c.PingInterval = -1 }},
		{"negative FirstCatchUp", func(c *Config) { c.FirstCatchUp = -1 }},
	} {
		cfg := testConfig()
		tc.edit(&cfg)
		if _, err := New(cfg); !errors.Is(err, ErrInvalidArgument) {
			t.Errorf("%s: New gave %v, want ErrInvalidArgument", tc.name, err)
		}
	}
}

func TestInvalidArgument_Client(t *testing.T) {
	c, peer, d := servedClient(t, testConfig())
	for _, tc := range []struct {
		name string
		call func() error
	}{
		{"SendMessage", func() error {
			_, err := c.SendMessage(context.Background(), "@example.net", "hi", nil)
			return err
		}},
		{"SetRosterItem", func() error {
			return c.SetRosterItem(context.Background(), RosterItem{JID: "@example.net"})
		}},
		{"RemoveRosterItem", func() error {
			return c.RemoveRosterItem(context.Background(), "@example.net")
		}},
		{"Subscribe", func() error {
			return c.Subscribe(context.Background(), "@example.net", "")
		}},
		{"SetPresence", func() error {
			return c.SetPresence(context.Background(), "busy", "")
		}},
		{"DiscoInfo", func() error {
			_, err := c.DiscoInfo(context.Background(), "@example.net", "")
			return err
		}},
		{"HasFeature", func() error {
			_, err := c.HasFeature(context.Background(), "@example.net", "feature")
			return err
		}},
		{"DiscoItems", func() error {
			_, err := c.DiscoItems(context.Background(), "@example.net", "")
			return err
		}},
		{"Devices", func() error {
			_, err := c.Devices(context.Background(), "@example.net")
			return err
		}},
		{"SetTrust bad address", func() error {
			return c.SetTrust("@example.net", 1, TrustVerified)
		}},
		{"SetTrust bad trust", func() error {
			return c.SetTrust("bob@example.net", 1, Trust(99))
		}},
		{"ResetSession", func() error {
			return c.ResetSession(context.Background(), "@example.net", 1)
		}},
		{"SendRoomEncrypted", func() error {
			_, err := c.SendRoomEncrypted(context.Background(), "@example.net", "hi", nil)
			return err
		}},
	} {
		if err := tc.call(); !errors.Is(err, ErrInvalidArgument) {
			t.Errorf("%s gave %v, want ErrInvalidArgument", tc.name, err)
		}
	}
	noStanza(t, peer, d)
}

func TestClose_BoundedAfterSendTimeout(t *testing.T) {
	c, err := New(testConfig())
	if err != nil {
		t.Fatal(err)
	}
	sess, _ := pipeSession(t, c)
	serveOn(c, sess)

	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
		defer cancel()
		c.SendMessage(ctx, "bob@example.net", "x", nil)
	}()
	time.Sleep(100 * time.Millisecond)
	closed := make(chan error, 1)
	start := time.Now()
	go func() { closed <- c.Close() }()
	select {
	case <-closed:
		if d := time.Since(start); d > closeWait+time.Second {
			t.Fatalf("Close took %v, closeWait is %v", d, closeWait)
		}
	case <-time.After(3 * closeWait):
		t.Fatalf("Close still blocked after %v", 3*closeWait)
	}
}

func TestClose_StreamCloseAfterBackgroundSend(t *testing.T) {
	t.Parallel()
	cert := selfSigned(t, "example.net")
	pool := x509.NewCertPool()
	pool.AddCert(cert.Leaf)
	p1, p2 := net.Pipe()
	t.Cleanup(func() { p1.Close(); p2.Close() })
	c, err := New(testConfig())
	if err != nil {
		t.Fatal(err)
	}
	cli := tls.Client(c.newLiveConn(p1), &tls.Config{ServerName: "example.net", RootCAs: pool})
	srv := tls.Server(p2, &tls.Config{Certificates: []tls.Certificate{cert}, SessionTicketsDisabled: true})
	hs := make(chan error, 1)
	go func() { hs <- srv.Handshake() }()
	if err := cli.Handshake(); err != nil {
		t.Fatalf("client handshake: %v", err)
	}
	if err := <-hs; err != nil {
		t.Fatalf("server handshake: %v", err)
	}
	ready := func(context.Context, *stream.Info, *stream.Info, *xmpp.Session, any) (xmpp.SessionState, io.ReadWriter, any, error) {
		return xmpp.Ready, nil, nil, nil
	}
	sess, err := xmpp.NewSession(context.Background(), jid.MustParse("example.net"), jid.MustParse("alice@example.net/phone"), cli, 0, ready)
	if err != nil {
		t.Fatal(err)
	}
	serveOn(c, sess)
	c.mu.Lock()
	sessCtx := c.sessCtx
	c.mu.Unlock()

	go sess.Send(sessCtx, stanza.Message{ID: "bg"}.Wrap(nil))
	time.Sleep(50 * time.Millisecond)
	closed := make(chan error, 1)
	go func() { closed <- c.Close() }()
	time.Sleep(50 * time.Millisecond)

	if err := srv.SetReadDeadline(time.Now().Add(2 * closeWait)); err != nil {
		t.Fatal(err)
	}
	var got []byte
	buf := make([]byte, 4096)
	for !strings.Contains(string(got), "</stream:stream>") {
		n, err := srv.Read(buf)
		got = append(got, buf[:n]...)
		if err != nil {
			t.Fatalf("peer read: %v; got %q", err, got)
		}
	}
	srv.Close()
	select {
	case <-closed:
	case <-time.After(3 * closeWait):
		t.Fatalf("Close still blocked after %v", 3*closeWait)
	}
}

func serveEnd(t *testing.T, raw string, hangUp bool) StateChanged {
	t.Helper()
	ch := make(chan Event, 16)
	cfg := testConfig()
	cfg.OnEvent = func(e Event) { ch <- e }
	c, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	sess, peer := pipeSession(t, c)
	if !hangUp {
		go io.Copy(io.Discard, peer)
	}
	serveOn(c, sess)
	t.Cleanup(func() { c.Close() })
	go func() {
		peer.Write([]byte(raw))
		if hangUp {
			peer.Close()
		}
	}()
	sc, ok := waitEvent(t, ch).(StateChanged)
	if !ok || sc.State != StateDisconnected {
		t.Fatalf("event %#v, want StateChanged disconnected", sc)
	}
	return sc
}

func serverStreamError(t *testing.T, sc StateChanged) StreamError {
	t.Helper()
	var se *StreamError
	if !errors.As(sc.Err, &se) {
		t.Fatalf("Err %v (%T), want *StreamError", sc.Err, sc.Err)
	}
	return *se
}

func TestRFC6120_4_9_3_3_ConflictInStateChanged(t *testing.T) {
	t.Parallel()
	sc := serveEnd(t, `<error xmlns='http://etherx.jabber.org/streams'>`+
		`<conflict xmlns='urn:ietf:params:xml:ns:xmpp-streams'/>`+
		`<text xmlns='urn:ietf:params:xml:ns:xmpp-streams'>Replaced by new connection</text></error>`, true)
	if got, want := serverStreamError(t, sc), (StreamError{Condition: "conflict", Text: "Replaced by new connection"}); got != want {
		t.Fatalf("got %+v, want %+v", got, want)
	}
}

func TestRFC6120_4_9_3_19_SeeOtherHostHost(t *testing.T) {
	t.Parallel()
	sc := serveEnd(t, `<error xmlns='http://etherx.jabber.org/streams'>`+
		`<see-other-host xmlns="urn:ietf:params:xml:ns:xmpp-streams">other.example:5222</see-other-host></error>`, false)
	if got, want := serverStreamError(t, sc), (StreamError{Condition: "see-other-host", Host: "other.example:5222"}); got != want {
		t.Fatalf("got %+v, want %+v", got, want)
	}
}

func TestRFC6120_4_9_OwnErrorNotStreamError(t *testing.T) {
	t.Parallel()
	sc := serveEnd(t, `<!-- x -->`, false)
	var se *StreamError
	if sc.Err == nil || errors.As(sc.Err, &se) {
		t.Fatalf("Err %v (%T), want an error that is no *StreamError", sc.Err, sc.Err)
	}
}

func TestConnect_StaleConnectAfterClose(t *testing.T) {
	var n atomic.Int32
	in1, in2, release1 := make(chan struct{}), make(chan struct{}), make(chan struct{})
	ch := make(chan Event, 16)
	cfg := testConfig()
	cfg.OnEvent = func(e Event) { ch <- e }
	cfg.Dial = func(ctx context.Context, _ string) (net.Conn, error) {
		if n.Add(1) == 1 {
			close(in1)
			<-ctx.Done()
			<-release1
			return nil, ctx.Err()
		}
		close(in2)
		<-ctx.Done()
		return nil, ctx.Err()
	}
	c, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	res1, res2 := make(chan error, 1), make(chan error, 1)
	go func() { res1 <- c.Connect(context.Background()) }()
	<-in1
	c.Close()
	go func() { res2 <- c.Connect(context.Background()) }()
	<-in2
	close(release1)
	if err := <-res1; !errors.Is(err, ErrNotConnected) {
		t.Errorf("connect1: %v, want ErrNotConnected", err)
	}
	c.mu.Lock()
	st, run := c.state, c.run
	c.mu.Unlock()
	if st != StateConnecting || run == nil {
		t.Errorf("after connect1: state %s, run %v; want connecting with a run", st, run)
	}
	c.Close()
	select {
	case <-res2:
	case <-time.After(2 * time.Second):
		t.Fatal("connect2 still runs 2s after Close")
	}
	want := []State{StateConnecting, StateDisconnected, StateConnecting, StateDisconnected}
	if got := states(ch); !slices.Equal(got, want) {
		t.Errorf("states %v, want %v", got, want)
	}
}

func TestConnect_StaleOpenSuccessAfterClose(t *testing.T) {
	ch := make(chan Event, 16)
	cfg := testConfig()
	cfg.OnEvent = func(e Event) { ch <- e }
	c, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	sess1, peer1 := pipeSession(t, c)
	var n atomic.Int32
	in1, in2, release1 := make(chan struct{}), make(chan struct{}), make(chan struct{})
	c.openFn = func(ctx context.Context, _ target) (*xmpp.Session, error) {
		if n.Add(1) == 1 {
			close(in1)
			<-release1
			return sess1, nil
		}
		close(in2)
		<-ctx.Done()
		return nil, ctx.Err()
	}
	res1, res2 := make(chan error, 1), make(chan error, 1)
	go func() { res1 <- c.Connect(context.Background()) }()
	<-in1
	c.Close()
	go func() { res2 <- c.Connect(context.Background()) }()
	<-in2
	close(release1)
	if err := <-res1; !errors.Is(err, ErrNotConnected) {
		t.Errorf("connect1: %v, want ErrNotConnected", err)
	}
	c.mu.Lock()
	st, sess := c.state, c.sess
	c.mu.Unlock()
	if st != StateConnecting || sess != nil {
		t.Errorf("after connect1: state %s, sess %v; want connecting, no session", st, sess)
	}
	peer1.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := peer1.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Errorf("session of connect1 not closed: read %v", err)
	}
	c.Close()
	select {
	case <-res2:
	case <-time.After(2 * time.Second):
		t.Fatal("connect2 still runs 2s after Close")
	}
	want := []State{StateConnecting, StateDisconnected, StateConnecting, StateDisconnected}
	if got := states(ch); !slices.Equal(got, want) {
		t.Errorf("states %v, want %v", got, want)
	}
}

func TestConnect_AbortLogsError(t *testing.T) {
	t.Parallel()
	var buf logBuf
	in := make(chan struct{})
	cfg := testConfig()
	cfg.Logger = slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	cfg.Dial = func(ctx context.Context, _ string) (net.Conn, error) {
		close(in)
		<-ctx.Done()
		return nil, errors.New("dial-x failed")
	}
	c, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	res := make(chan error, 1)
	go func() { res <- c.Connect(context.Background()) }()
	<-in
	c.Close()
	<-res
	if out := buf.String(); !strings.Contains(out, "event=connect_aborted") || !strings.Contains(out, "dial-x failed") {
		t.Fatalf("log has no connect_aborted line with the error:\n%s", out)
	}
}

func TestXEP0368_3_SNIAndALPN(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name       string
		protos     []string
		wantProtos []string
	}{
		{"default", nil, []string{"xmpp-client"}},
		{"none", []string{}, nil},
		{"caller", []string{"x-app"}, []string{"x-app"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			p1, p2 := net.Pipe()
			defer p2.Close()
			hellos := make(chan *tls.ClientHelloInfo, 1)
			go func() {
				tls.Server(p2, &tls.Config{GetConfigForClient: func(h *tls.ClientHelloInfo) (*tls.Config, error) {
					hellos <- h
					return nil, errors.New("stop")
				}}).Handshake()
				p2.Close()
			}()
			cfg := testConfig()
			cfg.DirectTLS = true
			cfg.TLS = &tls.Config{NextProtos: tc.protos}
			cfg.Dial = func(context.Context, string) (net.Conn, error) { return p1, nil }
			c, err := New(cfg)
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if err := c.Connect(ctx); err == nil {
				t.Fatal("Connect gave no error")
			}
			select {
			case h := <-hellos:
				if !slices.Equal(h.SupportedProtos, tc.wantProtos) {
					t.Errorf("ALPN %v, want %v", h.SupportedProtos, tc.wantProtos)
				}
				if h.ServerName != "example.net" {
					t.Errorf("SNI %q, want example.net", h.ServerName)
				}
			default:
				t.Fatal("no ClientHello")
			}
			if (c.tls.NextProtos == nil) != (tc.protos == nil) || !slices.Equal(c.tls.NextProtos, tc.protos) {
				t.Errorf("Connect changed the stored TLS config")
			}
		})
	}
}

func selfSigned(t *testing.T, name string) tls.Certificate {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: name},
		DNSNames:     []string{name},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(nil, tmpl, tmpl, pub, priv)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv, Leaf: leaf}
}

func TestXEP0368_3_CertValidated(t *testing.T) {
	t.Parallel()
	cert := selfSigned(t, "example.net")
	roots := x509.NewCertPool()
	roots.AddCert(cert.Leaf)
	connect := func(tlsCfg *tls.Config) error {
		p1, p2 := net.Pipe()
		defer p2.Close()
		go func() {
			tls.Server(p2, &tls.Config{Certificates: []tls.Certificate{cert}, SessionTicketsDisabled: true}).Handshake()
			p2.Close()
		}()
		cfg := testConfig()
		cfg.DirectTLS = true
		cfg.TLS = tlsCfg
		cfg.Dial = func(context.Context, string) (net.Conn, error) { return p1, nil }
		c, err := New(cfg)
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		return c.Connect(ctx)
	}
	var verr *tls.CertificateVerificationError
	if err := connect(nil); !errors.As(err, &verr) {
		t.Errorf("untrusted cert: err = %v, want a CertificateVerificationError", err)
	}
	if err := connect(&tls.Config{RootCAs: roots}); err == nil || errors.As(err, &verr) {
		t.Errorf("trusted cert: err = %v, want an error after the handshake", err)
	}
}

func TestRFC6120_6_5_AuthErrorText(t *testing.T) {
	t.Parallel()
	cert := selfSigned(t, "example.net")
	roots := x509.NewCertPool()
	roots.AddCert(cert.Leaf)
	p1, p2 := net.Pipe()
	defer p2.Close()
	go func() {
		srv := tls.Server(p2, &tls.Config{Certificates: []tls.Certificate{cert}, SessionTicketsDisabled: true})
		go io.Copy(io.Discard, srv)
		srv.Write([]byte(`<?xml version='1.0'?><stream:stream xmlns='jabber:client' ` +
			`xmlns:stream='http://etherx.jabber.org/streams' id='s1' from='example.net' version='1.0'>` +
			`<stream:features><mechanisms xmlns='urn:ietf:params:xml:ns:xmpp-sasl'>` +
			`<mechanism>SCRAM-SHA-256</mechanism></mechanisms></stream:features>` +
			`<failure xmlns='urn:ietf:params:xml:ns:xmpp-sasl'><not-authorized/>` +
			`<text xml:lang='en'>Bad password</text></failure>`))
	}()
	cfg := testConfig()
	cfg.DirectTLS = true
	cfg.TLS = &tls.Config{RootCAs: roots}
	cfg.Dial = func(context.Context, string) (net.Conn, error) { return p1, nil }
	c, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	err = c.Connect(ctx)
	var ae *AuthError
	if !errors.As(err, &ae) || !errors.Is(err, ErrAuth) {
		t.Fatalf("Connect: %v (%T), want *AuthError and ErrAuth", err, err)
	}
	if want := (AuthError{Condition: "not-authorized", Text: "Bad password"}); *ae != want {
		t.Fatalf("got %+v, want %+v", *ae, want)
	}
	if got, want := err.Error(), "bisat: authentication failed: not-authorized: Bad password"; got != want {
		t.Fatalf("Error() %q, want %q", got, want)
	}
}

func TestSASL_NoMechanismsNamesOffered(t *testing.T) {
	t.Parallel()
	cert := selfSigned(t, "example.net")
	roots := x509.NewCertPool()
	roots.AddCert(cert.Leaf)
	p1, p2 := net.Pipe()
	defer p2.Close()
	go func() {
		srv := tls.Server(p2, &tls.Config{Certificates: []tls.Certificate{cert}, SessionTicketsDisabled: true})
		go io.Copy(io.Discard, srv)
		srv.Write([]byte(`<?xml version='1.0'?><stream:stream xmlns='jabber:client' ` +
			`xmlns:stream='http://etherx.jabber.org/streams' id='s1' from='example.net' version='1.0'>` +
			`<stream:features><mechanisms xmlns='urn:ietf:params:xml:ns:xmpp-sasl'>` +
			`<mechanism>SCRAM-SHA-1</mechanism></mechanisms></stream:features>`))
	}()
	cfg := testConfig()
	cfg.DirectTLS = true
	cfg.TLS = &tls.Config{RootCAs: roots}
	cfg.Dial = func(context.Context, string) (net.Conn, error) { return p1, nil }
	c, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	err = c.Connect(ctx)
	if err == nil || !strings.Contains(err.Error(), "SCRAM-SHA-1") {
		t.Fatalf("Connect: %v, want an error naming SCRAM-SHA-1", err)
	}
	if !errors.Is(err, ErrNoMechanism) {
		t.Fatalf("Connect: %v, want errors.Is ErrNoMechanism", err)
	}
	if !errors.Is(err, ErrAuth) {
		t.Fatalf("Connect: %v, want errors.Is ErrAuth", err)
	}
}

func TestConfig_AllowSHA1(t *testing.T) {
	t.Parallel()
	connect := func(allowSHA1 bool) (sent string, err error) {
		cert := selfSigned(t, "example.net")
		roots := x509.NewCertPool()
		roots.AddCert(cert.Leaf)
		p1, p2 := net.Pipe()
		defer p2.Close()
		var buf bytes.Buffer
		done := make(chan struct{})
		go func() {
			srv := tls.Server(p2, &tls.Config{Certificates: []tls.Certificate{cert}, SessionTicketsDisabled: true})
			go func() {
				io.Copy(&buf, srv)
				close(done)
			}()
			srv.Write([]byte(`<?xml version='1.0'?><stream:stream xmlns='jabber:client' ` +
				`xmlns:stream='http://etherx.jabber.org/streams' id='s1' from='example.net' version='1.0'>` +
				`<stream:features><mechanisms xmlns='urn:ietf:params:xml:ns:xmpp-sasl'>` +
				`<mechanism>SCRAM-SHA-1</mechanism></mechanisms></stream:features>` +
				`<failure xmlns='urn:ietf:params:xml:ns:xmpp-sasl'><not-authorized/></failure>`))
		}()
		cfg := testConfig()
		cfg.DirectTLS = true
		cfg.TLS = &tls.Config{RootCAs: roots}
		cfg.AllowSHA1 = allowSHA1
		cfg.Dial = func(context.Context, string) (net.Conn, error) { return p1, nil }
		c, cerr := New(cfg)
		if cerr != nil {
			t.Fatal(cerr)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		err = c.Connect(ctx)
		<-done
		return buf.String(), err
	}

	if _, err := connect(false); err == nil || !strings.Contains(err.Error(), "SCRAM-SHA-1") {
		t.Fatalf("AllowSHA1=false: Connect = %v, want an error naming SCRAM-SHA-1", err)
	}

	sent, err := connect(true)
	var ae *AuthError
	if !errors.As(err, &ae) {
		t.Fatalf("AllowSHA1=true: Connect = %v (%T), want *AuthError", err, err)
	}
	if !strings.Contains(sent, `mechanism="SCRAM-SHA-1"`) {
		t.Fatalf("AllowSHA1=true: client did not send SCRAM-SHA-1: %s", sent)
	}
}

func rosterResult(c *Client, items string) string {
	return `<iq xmlns="jabber:client" type="result" id="` + c.rosterID + `"><query xmlns="jabber:iq:roster">` + items + `</query></iq>`
}

func rosterPush(ver, item string) string {
	return `<iq xmlns="jabber:client" type="set" id="p1"><query xmlns="jabber:iq:roster" ver="` + ver + `">` + item + `</query></iq>`
}

func TestRFC6121_2_2_RosterBeforePresence(t *testing.T) {
	t.Parallel()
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
	var iq struct {
		XMLName xml.Name
		ID      string    `xml:"id,attr"`
		Type    string    `xml:"type,attr"`
		Query   *struct{} `xml:"jabber:iq:roster query"`
	}
	if err := d.Decode(&iq); err != nil {
		t.Fatal(err)
	}
	if iq.XMLName.Local != "iq" || iq.Type != "get" || iq.Query == nil || iq.ID != c.rosterID {
		t.Fatalf("first stanza %+v, want the roster get with id %q", iq, c.rosterID)
	}

	var info peerIQ
	if err := d.Decode(&info); err != nil {
		t.Fatal(err)
	}
	if info.Type != "get" || info.To != "alice@example.net" || !strings.Contains(info.Inner, "disco#info") {
		t.Fatalf("second stanza %+v, want the disco#info of our account", info)
	}
	var p struct{ XMLName xml.Name }
	if err := d.Decode(&p); err != nil {
		t.Fatal(err)
	}
	if p.XMLName.Local != "presence" {
		t.Fatalf("second stanza %s, want presence", p.XMLName.Local)
	}
	if err := <-errc; err != nil {
		t.Fatal(err)
	}
}

func TestRFC6121_2_1_6_PushEvent(t *testing.T) {
	t.Parallel()
	c, ch := handlerClient(t)
	feed(t, c, rosterPush("", `<item jid="bob@example.net" name="Bob" subscription="both" ask="subscribe"><group>Friends</group></item>`))
	feed(t, c, rosterPush("", `<item jid="bob@example.net" subscription="remove"/>`))
	want := []Event{
		RosterChanged{Item: RosterItem{JID: "bob@example.net", Name: "Bob", Subscription: "both", Ask: true, Groups: []string{"Friends"}}},
		RosterChanged{Item: RosterItem{JID: "bob@example.net", Subscription: "none"}, Removed: true},
	}
	for _, w := range want {
		if got := waitEvent(t, ch); !reflect.DeepEqual(got, w) {
			t.Fatalf("got %#v, want %#v", got, w)
		}
	}
}

func TestRFC6121_2_1_2_5_BadSubscriptionDropped(t *testing.T) {
	t.Parallel()
	c, ch := handlerClient(t)
	feed(t, c, rosterResult(c, `<item jid="a@example.net" subscription="both"/><item jid="b@example.net" subscription="remove"/>`+
		`<item jid="c@example.net" subscription="foo"/><item jid="d@example.net"/>`))
	feed(t, c, rosterPush("", `<item jid="e@example.net" subscription="foo"/>`))
	feed(t, c, rosterPush("", `<item jid="f@example.net" subscription="to"/>`))
	want := []Event{
		RosterReceived{Items: []RosterItem{{JID: "a@example.net", Subscription: "both"}, {JID: "d@example.net", Subscription: "none"}}},
		RosterChanged{Item: RosterItem{JID: "f@example.net", Subscription: "to"}},
	}
	for _, w := range want {
		if got := waitEvent(t, ch); !reflect.DeepEqual(got, w) {
			t.Fatalf("got %#v, want %#v", got, w)
		}
	}
}

func TestRFC6121_2_6_3_InterimPushIsPush(t *testing.T) {
	t.Parallel()
	c, ch := handlerClient(t)
	feed(t, c, rosterPush("v2", `<item jid="bob@example.net" subscription="from"/>`))
	feed(t, c, rosterResult(c, ""))
	want := []Event{
		RosterChanged{Item: RosterItem{JID: "bob@example.net", Subscription: "from"}},
		RosterReceived{Items: []RosterItem{}},
	}
	for _, w := range want {
		if got := waitEvent(t, ch); !reflect.DeepEqual(got, w) {
			t.Fatalf("got %#v, want %#v", got, w)
		}
	}
}

func TestEventKey_RosterChangedIsAccount(t *testing.T) {
	t.Parallel()
	push := RosterChanged{Item: RosterItem{JID: "bob@example.net"}}
	if got, want := eventKey(push), eventKey(RosterReceived{}); got != want {
		t.Fatalf("eventKey(RosterChanged) = %+v, want %+v", got, want)
	}
}

const rosterVerFeature = `<ver xmlns="urn:xmpp:features:rosterver"/>`

func rosterResultVer(c *Client, ver, items string) string {
	return `<iq xmlns="jabber:client" type="result" id="` + c.rosterID + `"><query xmlns="jabber:iq:roster" ver="` + ver + `">` + items + `</query></iq>`
}

func rosterGetVer(t *testing.T, c *Client, features string) (ver string, ok bool) {
	t.Helper()
	p1, peer := net.Pipe()
	defer p1.Close()
	defer peer.Close()
	if err := peer.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	errc := make(chan error, 1)
	go func() {

		ver := xmpp.StreamFeature{
			Name: xml.Name{Space: "urn:xmpp:features:rosterver", Local: "ver"},
			Parse: func(_ context.Context, d *xml.Decoder, _ *xml.StartElement) (bool, any, error) {
				return false, nil, d.Skip()
			},
		}
		neg := xmpp.NewNegotiator(func(*xmpp.Session, *xmpp.StreamConfig) xmpp.StreamConfig {
			return xmpp.StreamConfig{Features: []xmpp.StreamFeature{ver}}
		})
		sess, err := xmpp.NewSession(context.Background(), jid.MustParse("example.net"), c.jid, c.newLiveConn(p1), 0, neg)
		if err == nil {
			err = c.start(context.Background(), sess)
		}
		errc <- err
	}()
	d := xml.NewDecoder(peer)
	for {
		tok, err := d.Token()
		if err != nil {
			t.Fatal(err)
		}
		if s, ok := tok.(xml.StartElement); ok && s.Name.Local == "stream" {
			break
		}
	}
	_, err := io.WriteString(peer, `<stream:stream xmlns="jabber:client" xmlns:stream="http://etherx.jabber.org/streams"`+
		` from="example.net" to="alice@example.net" id="s1" version="1.0"><stream:features>`+features+`</stream:features>`)
	if err != nil {
		t.Fatal(err)
	}
	var iq struct {
		Query struct {
			Ver *string `xml:"ver,attr"`
		} `xml:"jabber:iq:roster query"`
	}
	if err := d.Decode(&iq); err != nil {
		t.Fatal(err)
	}
	var info struct{}
	if err := d.Decode(&info); err != nil {
		t.Fatal(err)
	}
	var presence struct{}
	if err := d.Decode(&presence); err != nil {
		t.Fatal(err)
	}
	if err := <-errc; err != nil {
		t.Fatal(err)
	}
	if iq.Query.Ver == nil {
		return "", false
	}
	return *iq.Query.Ver, true
}

func TestRFC6121_2_6_2_VerFromStore(t *testing.T) {
	t.Parallel()
	c, ch := handlerClient(t)
	if ver, ok := rosterGetVer(t, c, rosterVerFeature); !ok || ver != "" {
		t.Fatalf("no record: ver %q (sent %v), want ver=\"\"", ver, ok)
	}
	feed(t, c, rosterResultVer(c, "v1", `<item jid="bob@example.net" subscription="both"/>`))
	waitEvent(t, ch)
	if ver, ok := rosterGetVer(t, c, rosterVerFeature); !ok || ver != "v1" {
		t.Fatalf("ver %q (sent %v), want v1", ver, ok)
	}

	feed(t, c, rosterResult(c, `<item jid="bob@example.net" subscription="both"/>`))
	waitEvent(t, ch)
	if ver, ok := rosterGetVer(t, c, rosterVerFeature); !ok || ver != "" {
		t.Fatalf("result without ver: ver %q (sent %v), want ver=\"\"", ver, ok)
	}
}

func TestRFC6121_2_6_2_NoVerWithoutFeatureClient(t *testing.T) {
	t.Parallel()
	c, ch := handlerClient(t)
	feed(t, c, rosterResultVer(c, "v1", `<item jid="bob@example.net" subscription="both"/>`))
	waitEvent(t, ch)
	if ver, ok := rosterGetVer(t, c, ""); ok {
		t.Fatalf("get carries ver %q without the feature", ver)
	}
}

func TestRFC6121_2_6_3_LastPushVersion(t *testing.T) {
	t.Parallel()
	c, ch := handlerClient(t)
	feed(t, c, rosterResultVer(c, "1", `<item jid="bob@example.net" subscription="both"/>`))
	waitEvent(t, ch)
	feed(t, c, rosterPush("2", `<item jid="carol@example.net" subscription="to"/>`))
	waitEvent(t, ch)
	if ver, ok := rosterGetVer(t, c, rosterVerFeature); !ok || ver != "2" {
		t.Fatalf("ver %q (sent %v), want 2", ver, ok)
	}
}

func TestRFC6121_2_6_3_NotModifiedFromStore(t *testing.T) {
	t.Parallel()
	cfg := testConfig()
	cfg.Store, cfg.StoreKey = NewMemStore(), make([]byte, 32)
	client := func() (*Client, <-chan Event) {
		ch := make(chan Event, 4)
		cfg.OnEvent = func(e Event) { ch <- e }
		c, err := New(cfg)
		if err != nil {
			t.Fatal(err)
		}
		return c, ch
	}
	empty := func(c *Client) string {
		return `<iq xmlns="jabber:client" type="result" id="` + c.rosterID + `"/>`
	}

	c, ch := client()
	feed(t, c, empty(c))
	if got, want := waitEvent(t, ch), (RosterReceived{Items: []RosterItem{}}); !reflect.DeepEqual(got, want) {
		t.Fatalf("no record: got %#v, want %#v", got, want)
	}

	feed(t, c, rosterResultVer(c, "v1", `<item jid="bob@example.net" name="Bob" subscription="both"><group>Friends</group></item>`+
		`<item jid="carol@example.net" subscription="to" ask="subscribe"/>`))
	want, _ := waitEvent(t, ch).(RosterReceived)
	feed(t, c, rosterPush("v2", `<item jid="dave@example.net" subscription="from"/>`))
	waitEvent(t, ch)
	want.Items = append(want.Items, RosterItem{JID: "dave@example.net", Subscription: "from"})

	c2, ch2 := client()
	feed(t, c2, empty(c2))
	if got := waitEvent(t, ch2); !reflect.DeepEqual(got, want) {
		t.Fatalf("got %#v, want %#v", got, want)
	}
	c2.mu.Lock()
	contacts := len(c2.contacts)
	c2.mu.Unlock()
	if contacts != 3 {
		t.Fatalf("%d contacts, want 3", contacts)
	}
}

func TestRFC6121_2_6_2_BadCacheBootstraps(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		put  func(c *Client, st Store) error
	}{
		{"bad XML", func(c *Client, _ Store) error {
			return c.store.batch([]Op{{NS: []byte(rosterNS), Key: []byte(rosterKey), Value: []byte("<query")}})
		}},
		{"wrong key", func(_ *Client, st Store) error {
			return st.Batch([]Op{{NS: []byte(rosterNS), Key: []byte(rosterKey), Value: []byte("not sealed")}})
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := testConfig()
			cfg.Store, cfg.StoreKey = NewMemStore(), make([]byte, 32)
			c, err := New(cfg)
			if err != nil {
				t.Fatal(err)
			}
			if err := tc.put(c, cfg.Store); err != nil {
				t.Fatal(err)
			}
			if ver, ok := rosterGetVer(t, c, rosterVerFeature); !ok || ver != "" {
				t.Fatalf("ver %q (sent %v), want ver=\"\"", ver, ok)
			}
			if _, err := cfg.Store.Get([]byte(rosterNS), []byte(rosterKey)); !errors.Is(err, ErrNotFound) {
				t.Fatalf("record after load: err %v, want ErrNotFound", err)
			}
		})
	}
}

type failStore struct {
	Store
	fail atomic.Int32
}

func (s *failStore) Batch(ops []Op) error {
	if s.fail.Add(-1) >= 0 {
		return errors.New("batch failed")
	}
	return s.Store.Batch(ops)
}

func TestRFC6121_2_6_3_FailedWriteBootstraps(t *testing.T) {
	t.Parallel()
	st := &failStore{Store: NewMemStore()}
	ch := make(chan Event, 4)
	cfg := testConfig()
	cfg.Store, cfg.StoreKey = st, make([]byte, 32)
	cfg.OnEvent = func(e Event) { ch <- e }
	c, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	feed(t, c, rosterResultVer(c, "1", `<item jid="bob@example.net" subscription="both"/>`))
	waitEvent(t, ch)
	st.fail.Store(1)
	feed(t, c, rosterPush("2", `<item jid="carol@example.net" subscription="to"/>`))
	waitEvent(t, ch)
	feed(t, c, rosterPush("3", `<item jid="dave@example.net" subscription="to"/>`))
	waitEvent(t, ch)
	if ver, ok := rosterGetVer(t, c, rosterVerFeature); !ok || ver != "" {
		t.Fatalf("ver %q (sent %v), want ver=\"\"", ver, ok)
	}
}

func TestRFC6121_2_1_5_SetOneItem(t *testing.T) {
	t.Parallel()
	c, err := New(testConfig())
	if err != nil {
		t.Fatal(err)
	}
	sess, peer := pipeSession(t, c)
	c.mu.Lock()
	c.sess, c.state = sess, StateConnected
	c.mu.Unlock()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	errc := make(chan error, 1)
	go func() {
		errc <- c.SetRosterItem(ctx, RosterItem{JID: "bob@example.net", Name: "Bob", Subscription: "both", Ask: true, Groups: []string{"Friends"}})
	}()
	if err := peer.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	var iq struct {
		Type  string `xml:"type,attr"`
		Items []struct {
			Attrs  []xml.Attr `xml:",any,attr"`
			Groups []string   `xml:"group"`
		} `xml:"jabber:iq:roster query>item"`
	}
	if err := xml.NewDecoder(peer).Decode(&iq); err != nil {
		t.Fatal(err)
	}
	cancel()
	<-errc
	if iq.Type != "set" || len(iq.Items) != 1 {
		t.Fatalf("got type %q with %d items, want a set with one item", iq.Type, len(iq.Items))
	}
	it := iq.Items[0]
	wantAttrs := []xml.Attr{{Name: xml.Name{Local: "jid"}, Value: "bob@example.net"}, {Name: xml.Name{Local: "name"}, Value: "Bob"}}
	if !reflect.DeepEqual(it.Attrs, wantAttrs) || !reflect.DeepEqual(it.Groups, []string{"Friends"}) {
		t.Fatalf("got item %+v, want jid, name and the group only", it)
	}
}

func TestHandler_IQReplyRulesOfServe(t *testing.T) {
	t.Parallel()
	c, _ := handlerClient(t)
	for _, raw := range []string{
		`<iq xmlns="jabber:client" type="get" from="eve@example.net/x"><ping xmlns="urn:example:unknown"/></iq>`,
		`<iq xmlns="jabber:client" type="foo" id="b1"><ping xmlns="urn:example:unknown"/></iq>`,
		`<iq xmlns="jabber:client" id="b2"/>`,
	} {
		if out := feedOut(t, c, raw); out != "" {
			t.Errorf("%s: handler wrote %s, want nothing", raw, out)
		}
	}
	out := feedOut(t, c, `<iq xmlns="jabber:client" type="get" id="g1" from="eve@example.net/x"><ping xmlns="urn:example:unknown"/></iq>`)
	if !strings.Contains(out, "service-unavailable") {
		t.Fatalf("handler wrote %q, want service-unavailable", out)
	}
}

func TestRFC6121_2_2_RosterGetErrorLogged(t *testing.T) {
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
	feed(t, c, `<iq xmlns="jabber:client" type="error" id="`+c.rosterID+`"><query xmlns="jabber:iq:roster"/>`+
		`<error type="cancel"><service-unavailable xmlns="urn:ietf:params:xml:ns:xmpp-stanzas"/></error></iq>`)
	if out := buf.String(); !strings.Contains(out, "event=roster_get_failed") || !strings.Contains(out, "condition=service-unavailable") {
		t.Fatalf("log wants roster_get_failed with the condition:\n%s", out)
	}
	select {
	case e := <-ch:
		t.Fatalf("got event %#v, want none", e)
	case <-time.After(50 * time.Millisecond):
	}
}

func TestRFC6120_8_1_2_1_RosterResultFrom(t *testing.T) {
	t.Parallel()
	c, ch := handlerClient(t)
	for i, from := range []string{"eve@example.net", "example.net", "alice@example.net/phone"} {
		feed(t, c, fmt.Sprintf(`<iq xmlns="jabber:client" type="result" id="%s" from="%s">`+
			`<query xmlns="jabber:iq:roster"><item jid="c%d@example.net"/></query></iq>`, c.rosterID, from, i))
	}
	for _, j := range []string{"c1@example.net", "c2@example.net"} {
		got, ok := waitEvent(t, ch).(RosterReceived)
		if !ok || len(got.Items) != 1 || got.Items[0].JID != j {
			t.Fatalf("got %#v, want the roster with %s", got, j)
		}
	}
}

func noEvent(t *testing.T, ch <-chan Event) {
	t.Helper()
	select {
	case e := <-ch:
		t.Fatalf("got event %#v, want none", e)
	case <-time.After(50 * time.Millisecond):
	}
}

type sentPresence struct {
	ID       string            `xml:"id,attr"`
	To       string            `xml:"to,attr"`
	Type     string            `xml:"type,attr"`
	Show     []string          `xml:"show"`
	Status   []string          `xml:"status"`
	Priority []string          `xml:"priority"`
	Idle     []sentIdle        `xml:"urn:xmpp:idle:1 idle"`
	Caps     []sentCaps        `xml:"http://jabber.org/protocol/caps c"`
	Update   []sentVCardUpdate `xml:"vcard-temp:x:update x"`
	Nick     []string          `xml:"http://jabber.org/protocol/nick nick"`
	Preauth  []struct {
		Token string `xml:"token,attr"`
	} `xml:"urn:xmpp:pars:0 preauth"`
}

type sentVCardUpdate struct {
	Photo *string `xml:"photo"`
}

type sentIdle struct {
	Since string `xml:"since,attr"`
}

type sentCaps struct {
	Hash string `xml:"hash,attr"`
	Node string `xml:"node,attr"`
	Ver  string `xml:"ver,attr"`
}

func peerPresences(t *testing.T, n int, send func(context.Context, *Client) error) []sentPresence {
	t.Helper()
	c, err := New(testConfig())
	if err != nil {
		t.Fatal(err)
	}
	sess, peer := pipeSession(t, c)
	c.mu.Lock()
	c.sess, c.state = sess, StateConnected
	c.mu.Unlock()
	errc := make(chan error, 1)
	go func() { errc <- send(context.Background(), c) }()
	if err := peer.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	d := xml.NewDecoder(peer)
	var out []sentPresence
	for range n {
		var p sentPresence
		if err := d.Decode(&p); err != nil {
			t.Fatal(err)
		}
		out = append(out, p)
	}
	if err := <-errc; err != nil {
		t.Fatal(err)
	}
	return out
}

func TestRFC6121_4_7_2_3_PriorityElement(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		priority int8
		want     []string
	}{
		{-1, []string{"-1"}},
		{0, nil},
		{127, []string{"127"}},
		{-128, []string{"-128"}},
	} {
		cfg := testConfig()
		cfg.Priority = tc.priority
		c, err := New(cfg)
		if err != nil {
			t.Fatal(err)
		}
		sess, peer := pipeSession(t, c)
		c.mu.Lock()
		c.sess, c.state = sess, StateConnected
		c.mu.Unlock()
		errc := make(chan error, 1)
		go func() { errc <- c.SetPresence(context.Background(), "", "") }()
		if err := peer.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
			t.Fatal(err)
		}
		var p sentPresence
		if err := xml.NewDecoder(peer).Decode(&p); err != nil {
			t.Fatal(err)
		}
		if err := <-errc; err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(p.Priority, tc.want) {
			t.Fatalf("priority %d: got %v, want %v", tc.priority, p.Priority, tc.want)
		}
	}
}

func TestRFC6121_3_1_1_SubscribeToBareJID(t *testing.T) {
	t.Parallel()
	p := peerPresences(t, 1, func(ctx context.Context, c *Client) error {
		return c.Subscribe(ctx, "bob@example.net/a", "")
	})[0]
	if p.To != "bob@example.net" || p.Type != "subscribe" || p.ID == "" {
		t.Fatalf("got %+v, want type subscribe to bob@example.net with an id", p)
	}
}

func TestRFC6121_3_1_4_SubscribeRequestEvent(t *testing.T) {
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
	out := feedOut(t, c, `<presence xmlns="jabber:client" type="subscribe" id="s1" from="bob@example.net/a"><status>secret-status</status></presence>`)
	if out != "" {
		t.Fatalf("handler wrote %q, want nothing (no auto-approve)", out)
	}
	want := SubscriptionRequest{From: "bob@example.net", Status: "secret-status"}
	if got := waitEvent(t, ch); got != want {
		t.Fatalf("got %#v, want %+v", got, want)
	}
	if log := buf.String(); !strings.Contains(log, "event=subscription_request") || strings.Contains(log, "secret-status") {
		t.Fatalf("log wants a subscription_request line and no status:\n%s", log)
	}
}

func TestRFC6121_3_1_4_ApprovalHasOwnID(t *testing.T) {
	t.Parallel()
	ps := peerPresences(t, 2, func(ctx context.Context, c *Client) error {
		if err := c.ApproveSubscription(ctx, "bob@example.net/a"); err != nil {
			return err
		}
		return c.DenySubscription(ctx, "bob@example.net")
	})
	if ps[0].Type != "subscribed" || ps[1].Type != "unsubscribed" {
		t.Fatalf("types %q, %q; want subscribed, unsubscribed", ps[0].Type, ps[1].Type)
	}
	for _, p := range ps {
		if p.To != "bob@example.net" || p.ID == "" || p.ID == "s1" {
			t.Fatalf("got %+v, want to bob@example.net with a fresh id", p)
		}
	}
	if ps[0].ID == ps[1].ID {
		t.Fatalf("both ids are %q", ps[0].ID)
	}
}

func TestRFC6121_3_4_1_PreApproveWithFeature(t *testing.T) {
	t.Parallel()
	p := peerPresences(t, 1, func(ctx context.Context, c *Client) error {
		c.mu.Lock()
		c.preApproval = true
		c.mu.Unlock()
		return c.PreApproveSubscription(ctx, "bob@example.net/a")
	})[0]
	if p.To != "bob@example.net" || p.Type != "subscribed" {
		t.Fatalf("got %+v, want type subscribed to bob@example.net", p)
	}
}

func TestRFC6121_3_4_1_NoPreApproveWithoutFeature(t *testing.T) {
	t.Parallel()
	c, err := New(testConfig())
	if err != nil {
		t.Fatal(err)
	}
	sess, peer := pipeSession(t, c)
	c.mu.Lock()
	c.sess, c.state = sess, StateConnected
	c.mu.Unlock()
	if err := c.PreApproveSubscription(t.Context(), "bob@example.net"); !errors.Is(err, ErrNotSupported) {
		t.Fatalf("got %v, want ErrNotSupported", err)
	}
	if err := peer.SetReadDeadline(time.Now().Add(100 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if n, err := peer.Read(make([]byte, 1)); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("peer read %d bytes, err %v; want nothing sent", n, err)
	}
}

func TestRFC6121_4_5_1_CloseSendsUnavailable(t *testing.T) {
	t.Parallel()
	c, err := New(testConfig())
	if err != nil {
		t.Fatal(err)
	}
	sess, peer := pipeSession(t, c)
	c.show = "away"
	serveOn(c, sess)
	closed := make(chan error, 1)
	go func() { closed <- c.Close() }()

	if err := peer.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	d := xml.NewDecoder(peer)
	var p sentPresence
	if err := d.Decode(&p); err != nil {
		t.Fatal(err)
	}
	if p.Type != "unavailable" || p.To != "" || len(p.Show) != 0 || len(p.Priority) != 0 {
		t.Fatalf("got %+v, want unavailable with no to, show or priority", p)
	}
	tok, err := d.RawToken()
	if end, ok := tok.(xml.EndElement); err != nil || !ok || end.Name.Local != "stream" {
		t.Fatalf("got %#v, %v after the presence; want </stream:stream>", tok, err)
	}
	peer.Close()
	<-closed
}

func TestRFC6121_4_2_1_InitialPresenceNoToNoType(t *testing.T) {
	t.Parallel()
	c, err := New(testConfig())
	if err != nil {
		t.Fatal(err)
	}
	sess, peer := pipeSession(t, c)
	if err := c.SetPresence(context.Background(), "dnd", "in a meeting"); err != nil {
		t.Fatalf("SetPresence while disconnected: %v", err)
	}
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
	var p sentPresence
	if err := d.Decode(&p); err != nil {
		t.Fatal(err)
	}
	if err := <-errc; err != nil {
		t.Fatal(err)
	}
	if p.To != "" || p.Type != "" || !slices.Equal(p.Show, []string{"dnd"}) ||
		!slices.Equal(p.Status, []string{"in a meeting"}) || p.Priority != nil {
		t.Fatalf("got %+v, want no to, no type, show dnd, the status, no priority", p)
	}
}

func TestRFC6121_4_4_1_SetPresenceShowStatus(t *testing.T) {
	t.Parallel()
	ps := peerPresences(t, 2, func(ctx context.Context, c *Client) error {
		if err := c.SetPresence(ctx, "away", "lunch"); err != nil {
			return err
		}
		return c.SetPresence(ctx, "", "")
	})
	p := ps[0]
	if p.To != "" || p.Type != "" || !slices.Equal(p.Show, []string{"away"}) ||
		!slices.Equal(p.Status, []string{"lunch"}) || p.Priority != nil {
		t.Fatalf("got %+v, want one show away, one status lunch, no priority", p)
	}
	p = ps[1]
	if p.Type != "" || p.Show != nil || p.Status != nil || p.Priority != nil {
		t.Fatalf("got %+v, want a bare available presence", p)
	}
}

func TestXEP0319_2_1_IdleInPresence(t *testing.T) {
	t.Parallel()
	since := time.Date(1969, 7, 21, 2, 56, 15, 700000000, time.UTC)
	ps := peerPresences(t, 3, func(ctx context.Context, c *Client) error {
		if err := c.SetPresence(ctx, "away", "lunch"); err != nil {
			return err
		}
		if err := c.SetIdleSince(ctx, since); err != nil {
			return err
		}
		return c.SetIdleSince(ctx, time.Now().Add(time.Hour))
	})
	p := ps[0]
	if p.Idle != nil {
		t.Fatalf("got %+v, want no idle", p)
	}
	p = ps[1]
	if len(p.Idle) != 1 || p.Idle[0].Since != "1969-07-21T02:56:15Z" ||
		!slices.Equal(p.Show, []string{"away"}) || !slices.Equal(p.Status, []string{"lunch"}) {
		t.Fatalf("got %+v, want one idle since 1969-07-21T02:56:15Z, show away, status lunch", p)
	}
	p = ps[2]
	if len(p.Idle) != 1 {
		t.Fatalf("got %+v, want one idle", p)
	}
	got, err := time.Parse(time.RFC3339, p.Idle[0].Since)
	if err != nil {
		t.Fatalf("parse since %q: %v", p.Idle[0].Since, err)
	}
	if got.After(time.Now()) {
		t.Fatalf("since %v is after now, want not after (future dates are capped)", got)
	}
}

func TestXEP0319_2_2_BackFromIdle(t *testing.T) {
	t.Parallel()
	since := time.Date(2020, 1, 2, 3, 4, 5, 0, time.UTC)
	ps := peerPresences(t, 3, func(ctx context.Context, c *Client) error {
		if err := c.SetIdleSince(ctx, since); err != nil {
			return err
		}
		if err := c.SetIdleSince(ctx, time.Time{}); err != nil {
			return err
		}
		return c.SetPresence(ctx, "dnd", "")
	})
	if p := ps[0]; len(p.Idle) != 1 || p.Idle[0].Since != "2020-01-02T03:04:05Z" {
		t.Fatalf("got %+v, want one idle since 2020-01-02T03:04:05Z", p)
	}
	if p := ps[1]; p.Idle != nil {
		t.Fatalf("got %+v, want no idle", p)
	}
	if p := ps[2]; p.Idle != nil || !slices.Equal(p.Show, []string{"dnd"}) {
		t.Fatalf("got %+v, want no idle, show dnd", p)
	}
}

func TestXEP0319_2_1_IdleInInitialPresence(t *testing.T) {
	t.Parallel()
	c, err := New(testConfig())
	if err != nil {
		t.Fatal(err)
	}
	sess, peer := pipeSession(t, c)
	since := time.Date(2021, 5, 6, 7, 8, 9, 0, time.UTC)
	if err := c.SetIdleSince(context.Background(), since); err != nil {
		t.Fatalf("SetIdleSince while disconnected: %v", err)
	}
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
	var p sentPresence
	if err := d.Decode(&p); err != nil {
		t.Fatal(err)
	}
	if err := <-errc; err != nil {
		t.Fatal(err)
	}
	if len(p.Idle) != 1 || p.Idle[0].Since != "2021-05-06T07:08:09Z" {
		t.Fatalf("got %+v, want the initial presence to carry the stored idle", p)
	}
}

func TestRFC6121_4_7_2_1_BadShowRejected(t *testing.T) {
	t.Parallel()
	c, ch := handlerClient(t)
	err := c.SetPresence(context.Background(), "busy", "")
	if err == nil || !strings.HasPrefix(err.Error(), "bisat: set presence:") {
		t.Fatalf("err = %v, want bisat: set presence: ...", err)
	}
	c.mu.Lock()
	show := c.show
	c.mu.Unlock()
	if show != "" {
		t.Fatalf("stored show %q, want the old value", show)
	}
	feed(t, c, `<presence xmlns="jabber:client" from="bob@example.net/a"><show>busy</show></presence>`)
	want := PresenceChanged{From: "bob@example.net/a", Available: true}
	if got := waitEvent(t, ch); got != want {
		t.Fatalf("got %#v, want %+v", got, want)
	}
}

func TestRFC6121_4_5_4_BareUnavailableAllResources(t *testing.T) {
	t.Parallel()
	c, ch := handlerClient(t)
	feed(t, c, `<presence xmlns="jabber:client" type="unavailable" from="bob@example.net"><show>away</show></presence>`)
	want := PresenceChanged{From: "bob@example.net"}
	if got := waitEvent(t, ch); got != want {
		t.Fatalf("got %#v, want %+v", got, want)
	}
}

func TestRFC6121_4_7_2_2_StatusLangPick(t *testing.T) {
	t.Parallel()
	c, ch := handlerClient(t)
	feed(t, c, `<presence xmlns="jabber:client" from="bob@example.net/a"><status xml:lang="de">Hallo</status><status>Hello</status></presence>`)
	feed(t, c, `<presence xmlns="jabber:client" from="bob@example.net/a"><status xml:lang="fr">Bonjour</status><status xml:lang="de">Hallo</status></presence>`)
	for _, s := range []string{"Hello", "Hallo"} {
		want := PresenceChanged{From: "bob@example.net/a", Available: true, Status: s}
		if got := waitEvent(t, ch); got != want {
			t.Fatalf("got %#v, want %+v", got, want)
		}
	}
}

func TestRFC6121_4_7_2_2_UnavailableStatus(t *testing.T) {
	t.Parallel()
	c, ch := handlerClient(t)
	feed(t, c, `<presence xmlns="jabber:client" type="unavailable" from="bob@example.net/a"><status>gone home</status></presence>`)
	want := PresenceChanged{From: "bob@example.net/a", Status: "gone home"}
	if got := waitEvent(t, ch); got != want {
		t.Fatalf("got %#v, want %+v", got, want)
	}
}

func TestRFC6121_4_7_2_3_PriorityDefaultAndRange(t *testing.T) {
	t.Parallel()
	c, ch := handlerClient(t)
	for _, tc := range []struct {
		child string
		want  int
	}{
		{"", 0},
		{"<priority>5</priority>", 5},
		{"<priority>-128</priority>", -128},
		{"<priority>200</priority>", 0},
		{"<priority>x</priority>", 0},
	} {
		feed(t, c, `<presence xmlns="jabber:client" from="bob@example.net/a">`+tc.child+`</presence>`)
		got, ok := waitEvent(t, ch).(PresenceChanged)
		if !ok || got.Priority != tc.want {
			t.Fatalf("%q: got %#v, want priority %d", tc.child, got, tc.want)
		}
	}
}

func TestXEP0319_3_ReceiveIdleSince(t *testing.T) {
	t.Parallel()
	c, ch := handlerClient(t)
	for _, tc := range []struct {
		presence string
		want     time.Time
	}{
		{`<presence xmlns="jabber:client" from="bob@example.net/a"><idle xmlns="urn:xmpp:idle:1" since="1969-07-21T02:56:15Z"/></presence>`,
			time.Date(1969, 7, 21, 2, 56, 15, 0, time.UTC)},
		{`<presence xmlns="jabber:client" from="bob@example.net/a"><idle xmlns="urn:xmpp:idle:1" since="2026-12-17T10:00:00.123Z"/></presence>`,
			time.Date(2026, 12, 17, 10, 0, 0, 123000000, time.UTC)},
		{`<presence xmlns="jabber:client" from="bob@example.net/a"><idle xmlns="urn:xmpp:idle:1" since="2026-12-17T12:00:00+02:00"/></presence>`,
			time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)},
		{`<presence xmlns="jabber:client" from="bob@example.net/a"><idle xmlns="urn:xmpp:idle:1" since="yesterday"/></presence>`,
			time.Time{}},
		{`<presence xmlns="jabber:client" from="bob@example.net/a"></presence>`,
			time.Time{}},
		{`<presence xmlns="jabber:client" type="unavailable" from="bob@example.net/a"><idle xmlns="urn:xmpp:idle:1" since="1969-07-21T02:56:15Z"/></presence>`,
			time.Time{}},
	} {
		feed(t, c, tc.presence)
		got, ok := waitEvent(t, ch).(PresenceChanged)
		if !ok || !got.IdleSince.Equal(tc.want) {
			t.Fatalf("%q: got %#v, want IdleSince %v", tc.presence, got, tc.want)
		}
	}
}

func TestRFC6121_4_7_1_PresenceErrorEvent(t *testing.T) {
	t.Parallel()
	c, ch := handlerClient(t)
	feed(t, c, `<presence xmlns="jabber:client" type="error" id="p1" from="bob@example.org">`+
		`<error type="cancel"><remote-server-not-found xmlns="urn:ietf:params:xml:ns:xmpp-stanzas"/></error></presence>`)
	feed(t, c, `<presence xmlns="jabber:client" type="error" id="p2" from="bob@example.org"/>`)

	rc := `<error type="wait"><resource-constraint xmlns="urn:ietf:params:xml:ns:xmpp-stanzas"/></error></presence>`
	feed(t, c, `<presence xmlns="jabber:client" type="error" id="p3">`+rc)
	feed(t, c, `<presence xmlns="jabber:client" type="error" id="p4" from="example.net">`+rc)

	byKey := map[string][]PresenceError{}
	for range 4 {
		e := waitEvent(t, ch)
		got, ok := e.(PresenceError)
		if !ok {
			t.Fatalf("got %#v, want a PresenceError", e)
		}
		byKey[got.From] = append(byKey[got.From], got)
	}
	for _, want := range []PresenceError{
		{ID: "p1", From: "bob@example.org", Err: &StanzaError{Type: "cancel", Condition: "remote-server-not-found"}},
		{ID: "p2", From: "bob@example.org", Err: &StanzaError{Condition: "undefined-condition"}},
		{ID: "p3", From: "alice@example.net", Err: &StanzaError{Type: "wait", Condition: "resource-constraint"}},
		{ID: "p4", From: "example.net", Err: &StanzaError{Type: "wait", Condition: "resource-constraint"}},
	} {
		var got PresenceError
		if q := byKey[want.From]; len(q) > 0 {
			got, byKey[want.From] = q[0], q[1:]
		}
		if got.ID != want.ID || got.From != want.From || got.Err == nil || *got.Err != *want.Err {
			t.Fatalf("got %#v, want %+v with %+v", got, want, *want.Err)
		}
	}
}

func TestRFC6121_4_7_1_UnknownTypeDropped(t *testing.T) {
	t.Parallel()
	c, ch := handlerClient(t)
	for _, raw := range []string{
		`<presence xmlns="jabber:client" type="foo" id="u1" from="bob@example.net/a"/>`,
		`<presence xmlns="jabber:client" type="probe" from="bob@example.net"/>`,
		`<presence xmlns="jabber:client" type="subscribed" from="bob@example.net"/>`,
		`<presence xmlns="jabber:client" type="unsubscribed" from="bob@example.net"/>`,
		`<presence xmlns="jabber:client" type="unsubscribe" from="bob@example.net"/>`,
		`<presence xmlns="jabber:client" from="@@"/>`,
	} {
		if out := feedOut(t, c, raw); out != "" {
			t.Errorf("%s: handler wrote %s, want nothing", raw, out)
		}
	}
	noEvent(t, ch)
}

func TestRFC6121_4_7_3_ExtendedContentIgnored(t *testing.T) {
	t.Parallel()
	c, ch := handlerClient(t)
	feed(t, c, `<presence xmlns="jabber:client" from="bob@example.net/a">`+
		`<c xmlns="http://jabber.org/protocol/caps" hash="sha-1" node="https://example.org" ver="abc="/>`+
		`<x xmlns="vcard-temp:x:update"><photo>01ab</photo></x><show>xa</show>`+
		`<status xmlns="urn:example:other">fake</status></presence>`)
	want := PresenceChanged{From: "bob@example.net/a", Available: true, Show: "xa"}
	if got := waitEvent(t, ch); got != want {
		t.Fatalf("got %#v, want %+v", got, want)
	}
	noEvent(t, ch)
}

func TestRFC6121_4_2_2_OwnEchoDropped(t *testing.T) {
	t.Parallel()
	c, ch := handlerClient(t)
	feed(t, c, `<presence xmlns="jabber:client" from="alice@example.net/phone"/>`)
	feed(t, c, `<presence xmlns="jabber:client"/>`)
	feed(t, c, `<presence xmlns="jabber:client" type="unavailable" from="example.net"/>`)
	feed(t, c, `<presence xmlns="jabber:client" from="alice@example.net/tablet"/>`)
	want := PresenceChanged{From: "alice@example.net/tablet", Available: true}
	if got := waitEvent(t, ch); got != want {
		t.Fatalf("got %#v, want %+v", got, want)
	}
	noEvent(t, ch)
}

func TestPresence_NotConnected(t *testing.T) {
	t.Parallel()
	c, err := New(testConfig())
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	for name, f := range map[string]func(context.Context, string) error{
		"Subscribe":              func(ctx context.Context, contact string) error { return c.Subscribe(ctx, contact, "") },
		"Unsubscribe":            c.Unsubscribe,
		"ApproveSubscription":    c.ApproveSubscription,
		"DenySubscription":       c.DenySubscription,
		"PreApproveSubscription": c.PreApproveSubscription,
	} {
		if err := f(ctx, "bob@example.net"); !errors.Is(err, ErrNotConnected) {
			t.Errorf("%s: err = %v, want ErrNotConnected", name, err)
		}
	}
	if err := c.SetPresence(ctx, "away", ""); err != nil {
		t.Errorf("SetPresence: err = %v, want nil (stored)", err)
	}
}

func TestRFC6121_4_4_1_SetPresenceDuringConnect(t *testing.T) {
	t.Parallel()
	c, err := New(testConfig())
	if err != nil {
		t.Fatal(err)
	}
	sess, peer := pipeSession(t, c)
	c.openFn = func(ctx context.Context, _ target) (*xmpp.Session, error) {
		if err := c.start(ctx, sess); err != nil {
			return nil, err
		}
		if err := c.SetPresence(ctx, "dnd", "new"); err != nil {
			return nil, err
		}
		return sess, nil
	}
	errc := make(chan error, 1)
	go func() { errc <- c.Connect(context.Background()) }()
	defer c.Close()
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
	var p1, p2 sentPresence
	if err := d.Decode(&p1); err != nil {
		t.Fatal(err)
	}
	if err := d.Decode(&p2); err != nil {
		t.Fatalf("no second presence: %v", err)
	}
	peer.Close()
	if err := <-errc; err != nil {
		t.Fatal(err)
	}
	if p1.Show != nil || !slices.Equal(p2.Show, []string{"dnd"}) || !slices.Equal(p2.Status, []string{"new"}) {
		t.Fatalf("got %+v then %+v, want the old presence, then show dnd, status new", p1, p2)
	}
}

func TestXEP0319_2_1_IdleDuringConnect(t *testing.T) {
	t.Parallel()
	since := time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)
	c, err := New(testConfig())
	if err != nil {
		t.Fatal(err)
	}
	sess, peer := pipeSession(t, c)
	c.openFn = func(ctx context.Context, _ target) (*xmpp.Session, error) {
		if err := c.start(ctx, sess); err != nil {
			return nil, err
		}
		if err := c.SetIdleSince(ctx, since); err != nil {
			return nil, err
		}
		return sess, nil
	}
	errc := make(chan error, 1)
	go func() { errc <- c.Connect(context.Background()) }()
	defer c.Close()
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
	var p1, p2 sentPresence
	if err := d.Decode(&p1); err != nil {
		t.Fatal(err)
	}
	if err := d.Decode(&p2); err != nil {
		t.Fatalf("no second presence: %v", err)
	}
	peer.Close()
	if err := <-errc; err != nil {
		t.Fatal(err)
	}
	if len(p1.Idle) != 0 || len(p2.Idle) != 1 || p2.Idle[0].Since != "2026-12-17T10:00:00Z" {
		t.Fatalf("got %+v then %+v, want no idle, then idle since 2026-12-17T10:00:00Z", p1, p2)
	}
}

func TestRFC6121_5_2_2_SendsTypeChat(t *testing.T) {
	t.Parallel()
	_, m, _ := sentMessage(t, "hi")
	if m.Type != stanza.ChatMessage {
		t.Fatalf("type=%q, want chat", m.Type)
	}
}

func TestRFC6121_5_2_2_InboundTypes(t *testing.T) {
	t.Parallel()
	c, ch := handlerClient(t)
	for _, typ := range []string{"chat", "normal", "headline"} {
		feed(t, c, `<message xmlns="jabber:client" id="m-`+typ+`" type="`+typ+`" from="bob@example.net/a"><body>hi</body></message>`)
		want := MessageReceived{ID: "m-" + typ, From: "bob@example.net/a", To: "alice@example.net/phone", Type: typ, Body: "hi"}
		if got := waitEvent(t, ch); !reflect.DeepEqual(got, want) {
			t.Fatalf("got %+v, want %+v", got, want)
		}
	}

	feed(t, c, `<message xmlns="jabber:client" id="g1" type="groupchat" from="room@conference.example.net/bob"><body>hi</body></message>`)
	feed(t, c, `<message xmlns="jabber:client" id="m2" type="chat" from="bob@example.net/a"><body>hi</body></message>`)
	if got, ok := waitEvent(t, ch).(MessageReceived); !ok || got.ID != "m2" {
		t.Fatalf("got %+v, want MessageReceived m2", got)
	}
}

func TestRFC6121_5_2_2_TypeDefaultNormal(t *testing.T) {
	t.Parallel()
	c, ch := handlerClient(t)
	for i, attr := range []string{``, ` type="bogus"`} {
		feed(t, c, `<message xmlns="jabber:client" id="m`+strconv.Itoa(i)+`"`+attr+` from="bob@example.net/a"><body>hi</body></message>`)
		if got, ok := waitEvent(t, ch).(MessageReceived); !ok || got.Type != "normal" {
			t.Fatalf("attr %q: got %+v, want Type normal", attr, got)
		}
	}
}

func TestRFC6121_5_2_2_RoomSourceRoomNormal(t *testing.T) {
	t.Parallel()
	c, ch := handlerClient(t)
	joinedRoom(t, c)
	for i, attr := range []string{``, ` type="bogus"`} {
		feed(t, c, `<message xmlns="jabber:client" id="m`+strconv.Itoa(i)+`"`+attr+` from="`+testRoom+`"><body>hi</body></message>`)
		got, ok := waitEvent(t, ch).(MessageReceived)
		if !ok || got.Type != "normal" || got.RoomSource != RoomSourceRoom {
			t.Fatalf("attr %q: got %+v, want Type normal, RoomSource room", attr, got)
		}
		if key := eventKey(got); key != (Key{Kind: KeyJID, JID: testRoom}) {
			t.Fatalf("attr %q: got key %+v, want KeyJID of testRoom", attr, key)
		}
	}
}

func TestRFC6121_5_2_3_BodyLangPick(t *testing.T) {
	t.Parallel()
	c, ch := handlerClient(t)
	for _, tc := range []struct{ msg, want string }{
		{`<message xmlns="jabber:client" id="m1" type="chat"><body>Hello</body><body xml:lang="de">Hallo</body></message>`, "Hello"},
		{`<message xmlns="jabber:client" id="m2" type="chat" xml:lang="de"><body xml:lang="de">Hallo</body><body xml:lang="en">Hello</body></message>`, "Hallo"},
		{`<message xmlns="jabber:client" id="m3" type="chat"><body xml:lang="de">Hallo</body><body xml:lang="fr">Bonjour</body></message>`, "Hallo"},
	} {
		feed(t, c, tc.msg)
		if got, ok := waitEvent(t, ch).(MessageReceived); !ok || got.Body != tc.want {
			t.Fatalf("%s: got %+v, want Body %q", tc.msg, got, tc.want)
		}
	}
}

func TestRFC6121_5_2_3_ForeignBodyIgnored(t *testing.T) {
	t.Parallel()
	c, ch := handlerClient(t)

	feed(t, c, `<message xmlns="jabber:client" id="f1" type="chat"><body xmlns="urn:other">bad</body></message>`)
	feed(t, c, `<message xmlns="jabber:client" id="m1" type="chat"><body>good</body><body xmlns="urn:other">bad</body></message>`)
	if got, ok := waitEvent(t, ch).(MessageReceived); !ok || got.ID != "m1" || got.Body != "good" {
		t.Fatalf("got %+v, want MessageReceived m1 with Body good", got)
	}
}

func TestRFC6121_5_2_3_EmptyBodySkipped(t *testing.T) {
	t.Parallel()
	c, ch := handlerClient(t)
	feed(t, c, `<message xmlns="jabber:client" id="m1" type="chat"><body/><body xml:lang="de">x</body><body xml:lang="fr">y</body></message>`)
	if got, ok := waitEvent(t, ch).(MessageReceived); !ok || got.Body != "x" {
		t.Fatalf("got %+v, want Body x", got)
	}
}

func TestRFC6121_5_2_3_BodyTextOnly(t *testing.T) {
	t.Parallel()
	_, _, inner := sentMessage(t, "<b>x</b>")
	if strings.Contains(inner, "<") || !strings.Contains(inner, "&lt;b&gt;x") {
		t.Fatalf("body inner XML %q, want escaped text and no child element", inner)
	}
}

func TestRFC6121_9_URISchemeRejected(t *testing.T) {
	t.Parallel()
	c, err := New(testConfig())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.SendMessage(context.Background(), "xmpp:bob@example.net", "hi", nil); err == nil || errors.Is(err, ErrNotConnected) {
		t.Fatalf("SendMessage: %v, want an address error", err)
	}
}
