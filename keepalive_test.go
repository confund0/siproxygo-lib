// SPDX-License-Identifier: AGPL-3.0-only

package bisat

import (
	"context"
	"encoding/xml"
	"errors"
	"io"
	"log/slog"
	"net"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/confund0/siproxygo-lib/internal/xmpp"
	"github.com/confund0/siproxygo-lib/internal/xmpp/disco"
	"github.com/confund0/siproxygo-lib/internal/xmpp/disco/info"
	"github.com/confund0/siproxygo-lib/internal/xmpp/jid"
	"github.com/confund0/siproxygo-lib/internal/xmpp/ping"
	"github.com/confund0/siproxygo-lib/internal/xmpp/stream"
)

func pingClient(t *testing.T, interval, timeout time.Duration, logTo io.Writer) (*Client, <-chan Event) {
	t.Helper()
	ch := make(chan Event, 16)
	cfg := testConfig()
	cfg.OnEvent = func(e Event) { ch <- e }
	cfg.PingInterval, cfg.PingTimeout = interval, timeout
	if logTo != nil {
		cfg.Logger = slog.New(slog.NewTextHandler(logTo, &slog.HandlerOptions{Level: slog.LevelDebug}))
	}
	c, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return c, ch
}

func keepaliveOn(c *Client, sess *xmpp.Session) <-chan struct{} {
	serveOn(c, sess)
	c.mu.Lock()
	done := c.serveDone
	c.mu.Unlock()
	ended := make(chan struct{})
	go func() {
		defer close(ended)
		c.keepalive(sess, done)
	}()
	return ended
}

type sentPing struct {
	ID   string     `xml:"id,attr"`
	Type string     `xml:"type,attr"`
	Attr []xml.Attr `xml:",any,attr"`
	Ping *struct{}  `xml:"urn:xmpp:ping ping"`
}

func answerPings(peer net.Conn, reply func(id string) string) {
	d := xml.NewDecoder(peer)
	for {
		tok, err := d.Token()
		if err != nil {
			peer.Close()
			return
		}
		start, ok := tok.(xml.StartElement)
		if !ok || start.Name.Local != "iq" {
			continue
		}
		var p sentPing
		if err := d.DecodeElement(&p, &start); err != nil {
			peer.Close()
			return
		}
		if reply != nil {
			io.WriteString(peer, reply(p.ID))
		}
	}
}

func noState(t *testing.T, ch <-chan Event, d time.Duration) {
	t.Helper()
	timer := time.NewTimer(d)
	defer timer.Stop()
	for {
		select {
		case e := <-ch:
			if sc, ok := e.(StateChanged); ok {
				t.Fatalf("got %+v, want no state change", sc)
			}
		case <-timer.C:
			return
		}
	}
}

func pingTimeoutState(t *testing.T, ch <-chan Event) {
	t.Helper()
	sc, ok := waitEvent(t, ch).(StateChanged)
	if !ok || sc.State != StateDisconnected || !errors.Is(sc.Err, ErrPingTimeout) {
		t.Fatalf("event %#v, want StateChanged disconnected with ErrPingTimeout", sc)
	}
}

func TestXEP0199_4_1_AnswersPing(t *testing.T) {
	c, _ := handlerClient(t)
	out := feedOut(t, c, `<iq xmlns="jabber:client" type="get" id="p1" from="bob@example.net/x"><ping xmlns="urn:xmpp:ping"/></iq>`)
	var iq struct {
		ID   string `xml:"id,attr"`
		Type string `xml:"type,attr"`
		To   string `xml:"to,attr"`
	}
	if err := xml.Unmarshal([]byte(out), &iq); err != nil {
		t.Fatalf("decode %q: %v", out, err)
	}
	if iq.Type != "result" || iq.ID != "p1" || iq.To != "bob@example.net/x" {
		t.Fatalf("got %s, want a result to bob@example.net/x with id p1", out)
	}
}

func TestXEP0199_4_2_KeepalivePingNoTo(t *testing.T) {
	c, _ := pingClient(t, 50*time.Millisecond, time.Second, nil)
	sess, peer := pipeSession(t, c)
	keepaliveOn(c, sess)
	defer c.Close()

	if err := peer.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	var p sentPing
	if err := xml.NewDecoder(peer).Decode(&p); err != nil {
		t.Fatal(err)
	}
	if p.Type != "get" || p.Ping == nil {
		t.Fatalf("got %+v, want an IQ get with a ping child", p)
	}
	for _, a := range p.Attr {
		if a.Name.Local == "to" {
			t.Fatalf("ping has to=%q, want no to attribute", a.Value)
		}
	}
	peer.Close()
}

func TestXEP0199_5_FeatureAdvertised(t *testing.T) {
	c, _ := handlerClient(t)
	inf, err := disco.CollectInfo(c.mux(c.jid), "")
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(inf.Features, func(f info.Feature) bool { return f.Var == ping.NS }) {
		t.Fatalf("features %v, want %s", inf.Features, ping.NS)
	}
}

func TestRFC6120_4_6_4_NoPingWhileTraffic(t *testing.T) {
	c, ch := pingClient(t, 300*time.Millisecond, time.Second, nil)
	sess, peer := pipeSession(t, c)
	keepaliveOn(c, sess)
	defer c.Close()

	pinged := make(chan struct{}, 1)
	go answerPings(peer, func(string) string {
		pinged <- struct{}{}
		return ""
	})
	for range 10 {

		if _, err := io.WriteString(peer, " "); err != nil {
			t.Fatal(err)
		}
		time.Sleep(100 * time.Millisecond)
	}
	select {
	case <-pinged:
		t.Fatal("ping sent while the server sent data")
	default:
	}
	noState(t, ch, 0)
	peer.Close()
}

func TestRFC6120_4_6_4_DefaultInterval(t *testing.T) {
	c, err := New(testConfig())
	if err != nil {
		t.Fatal(err)
	}
	if c.pingInterval != 5*time.Minute || c.pingTimeout != 15*time.Second {
		t.Fatalf("interval %v, timeout %v, want 5m0s and 15s", c.pingInterval, c.pingTimeout)
	}
}

func TestKeepalive_TimeoutDisconnects(t *testing.T) {
	var log syncWriter
	c, ch := pingClient(t, 100*time.Millisecond, 200*time.Millisecond, &log)
	sess, peer := pipeSession(t, c)
	go io.Copy(io.Discard, peer)
	ended := keepaliveOn(c, sess)
	pingTimeoutState(t, ch)
	<-ended
	if !strings.Contains(log.String(), "event=ping_timeout") {
		t.Fatalf("log wants event=ping_timeout:\n%s", log.String())
	}
}

func TestKeepalive_PingAfterUnansweredSend(t *testing.T) {
	t.Run("answered", func(t *testing.T) {
		c, ch := pingClient(t, time.Hour, 200*time.Millisecond, nil)
		sess, peer := pipeSession(t, c)
		keepaliveOn(c, sess)
		defer c.Close()
		pinged := make(chan struct{}, 1)
		go answerPings(peer, func(string) string {
			pinged <- struct{}{}
			return ""
		})
		c.watchSend(sess)
		if _, err := io.WriteString(peer, " "); err != nil {
			t.Fatal(err)
		}
		noState(t, ch, 500*time.Millisecond)
		select {
		case <-pinged:
			t.Fatal("ping sent after an answered send")
		default:
		}
	})
	t.Run("slow link burst", func(t *testing.T) {
		c, ch := pingClient(t, time.Hour, 200*time.Millisecond, nil)
		sess, peer := pipeSession(t, c)
		keepaliveOn(c, sess)
		defer c.Close()
		var pings atomic.Int32
		go answerPings(peer, func(id string) string {
			pings.Add(1)
			time.Sleep(100 * time.Millisecond)
			return `<iq xmlns="jabber:client" type="result" id="` + id + `"/>`
		})
		for range 5 {
			c.watchSend(sess)
			time.Sleep(20 * time.Millisecond)
		}
		noState(t, ch, 600*time.Millisecond)
		if n := pings.Load(); n != 1 {
			t.Fatalf("%d pings, want 1 for the burst", n)
		}
	})
	t.Run("unanswered burst", func(t *testing.T) {
		var log syncWriter
		c, ch := pingClient(t, time.Hour, 200*time.Millisecond, &log)
		sess, peer := pipeSession(t, c)
		var pings atomic.Int32
		go answerPings(peer, func(string) string {
			pings.Add(1)
			return ""
		})
		ended := keepaliveOn(c, sess)
		for range 5 {
			c.watchSend(sess)
			time.Sleep(20 * time.Millisecond)
		}
		pingTimeoutState(t, ch)
		<-ended
		if n := pings.Load(); n != 1 {
			t.Fatalf("%d pings, want 1 for the burst", n)
		}
		if !strings.Contains(log.String(), "event=ping_after_send") {
			t.Fatalf("log wants event=ping_after_send:\n%s", log.String())
		}
	})
}

func TestKeepalive_PingAfterSendKinds(t *testing.T) {
	for _, tc := range []struct {
		name string
		send func(t *testing.T, c *Client, srv *smServer)
	}{
		{"message", func(t *testing.T, c *Client, srv *smServer) {
			if _, err := c.SendMessage(context.Background(), "bob@example.net", "hi", nil); err != nil {
				t.Fatal(err)
			}
		}},
		{"call", func(t *testing.T, c *Client, srv *smServer) {
			sid, err := c.Call("bob@example.net", []string{"audio"}, "")
			if err != nil {
				t.Fatal(err)
			}
			untilMsg(t, srv, "jm-propose-"+sid)
			select {
			case el := <-srv.got:
				if el.Name.Local != "r" {
					t.Fatalf("got <%s/> after the propose, want <r/>", el.Name.Local)
				}
			case <-time.After(100 * time.Millisecond):
				t.Fatal("no <r/> after the propose")
			}
		}},
		{"csi active", func(t *testing.T, c *Client, srv *smServer) {
			c.SetActive(false)
			c.SetActive(true)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := newSMServer(t)
			srv.noAck, srv.features = true, `<csi xmlns='urn:xmpp:csi:0'/>`
			cfg := testConfig()
			cfg.PingTimeout = 200 * time.Millisecond
			c, ch := smClient(t, cfg, srv)
			smConnect(t, c, srv)
			waitConnected(t, ch)
			eventOf(t, ch, func(CatchUpEnded) bool { return true })
			tc.send(t, c, srv)
			sc := eventOf(t, ch, func(e StateChanged) bool { return e.State == StateDisconnected })
			if !errors.Is(sc.Err, ErrPingTimeout) {
				t.Fatalf("disconnected with %v, want ErrPingTimeout", sc.Err)
			}
		})
	}
}

func TestKeepalive_HungWriteEnds(t *testing.T) {
	interval, timeout := 100*time.Millisecond, 300*time.Millisecond
	c, ch := pingClient(t, interval, timeout, nil)
	sess, _ := pipeSession(t, c)
	start := time.Now()
	keepaliveOn(c, sess)
	pingTimeoutState(t, ch)
	if d := time.Since(start); d > interval+timeout+time.Second {
		t.Fatalf("ended after %v, want at most %v", d, interval+timeout+time.Second)
	}
}

func TestKeepalive_ErrorReplyIsAlive(t *testing.T) {
	lw := &syncWriter{}
	c, ch := pingClient(t, 100*time.Millisecond, 300*time.Millisecond, lw)
	sess, peer := pipeSession(t, c)
	ended := keepaliveOn(c, sess)
	go answerPings(peer, func(id string) string {
		return `<iq xmlns="jabber:client" type="error" from="example.net" id="` + id + `">` +
			`<error type="cancel"><service-unavailable xmlns="urn:ietf:params:xml:ns:xmpp-stanzas"/></error></iq>`
	})
	noState(t, ch, time.Second)
	if n := strings.Count(lw.String(), "event=ping_failed"); n < 2 {
		t.Fatalf("%d ping_failed lines, want at least 2:\n%s", n, lw.String())
	}
	if strings.Contains(lw.String(), "event=ping_timeout") {
		t.Fatalf("log has ping_timeout:\n%s", lw.String())
	}
	c.Close()
	<-ended
}

func TestKeepalive_EndsWithSession(t *testing.T) {
	c, _ := pingClient(t, time.Hour, time.Second, nil)
	sess, peer := pipeSession(t, c)
	ended := keepaliveOn(c, sess)
	go answerPings(peer, nil)
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-ended:
	case <-time.After(time.Second):
		t.Fatal("keepalive still runs after Close")
	}
}

func TestKeepalive_NoLiveConnReturns(t *testing.T) {
	var log syncWriter
	c, _ := pingClient(t, time.Hour, time.Second, &log)
	p1, p2 := net.Pipe()
	t.Cleanup(func() { p1.Close(); p2.Close() })
	ready := func(context.Context, *stream.Info, *stream.Info, *xmpp.Session, any) (xmpp.SessionState, io.ReadWriter, any, error) {
		return xmpp.Ready, nil, nil, nil
	}
	sess, err := xmpp.NewSession(context.Background(), jid.MustParse("example.net"), jid.MustParse("alice@example.net/phone"), p1, 0, ready)
	if err != nil {
		t.Fatal(err)
	}
	ended := keepaliveOn(c, sess)
	select {
	case <-ended:
	case <-time.After(time.Second):
		t.Fatal("keepalive did not return with no liveConn")
	}
	if !strings.Contains(log.String(), "event=keepalive_no_liveconn") {
		t.Fatalf("log wants event=keepalive_no_liveconn:\n%s", log.String())
	}
}

func TestNew_NegativePingInterval(t *testing.T) {
	for _, edit := range []func(*Config){
		func(c *Config) { c.PingInterval = -time.Second },
		func(c *Config) { c.PingTimeout = -time.Second },
	} {
		cfg := testConfig()
		edit(&cfg)
		if _, err := New(cfg); err == nil {
			t.Errorf("New(PingInterval %v, PingTimeout %v) gave no error", cfg.PingInterval, cfg.PingTimeout)
		}
	}
}

type syncWriter struct {
	mu sync.Mutex
	w  strings.Builder
}

func (s *syncWriter) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.w.Write(p)
}

func (s *syncWriter) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.w.String()
}

func TestKeepalive_CloseDuringPing(t *testing.T) {
	lw := &syncWriter{}
	timeout := 500 * time.Millisecond
	c, _ := pingClient(t, 50*time.Millisecond, timeout, lw)
	sess, peer := pipeSession(t, c)
	ended := keepaliveOn(c, sess)
	pinged := make(chan struct{}, 1)
	go answerPings(peer, func(string) string {
		select {
		case pinged <- struct{}{}:
		default:
		}
		return ""
	})
	<-pinged
	start := time.Now()
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-ended:
	case <-time.After(time.Second):
		t.Fatal("keepalive still runs 1s after Close")
	}
	time.Sleep(timeout - time.Since(start) + 200*time.Millisecond)
	if strings.Contains(lw.String(), "event=ping_timeout") {
		t.Fatalf("log has ping_timeout after Close:\n%s", lw.String())
	}
}
