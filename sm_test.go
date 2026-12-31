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
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/confund0/siproxygo-lib/internal/xmpp"
)

var fakeAuth = xmpp.StreamFeature{
	Name:       xml.Name{Space: "urn:test:auth", Local: "auth"},
	Prohibited: xmpp.Authn,
	Parse: func(_ context.Context, d *xml.Decoder, _ *xml.StartElement) (bool, any, error) {
		return true, nil, d.Skip()
	},
	Negotiate: func(context.Context, *xmpp.Session, any) (xmpp.SessionState, io.ReadWriter, error) {
		return xmpp.Authn, nil, nil
	},
}

type smServer struct {
	location string
	noSM     bool
	features string
	locErr   error
	hold     chan struct{}
	wrap     func(net.Conn) net.Conn
	got      chan xml.StartElement
	msgs     chan string
	targets  chan target

	unanswered chan string

	mu         sync.Mutex
	h          uint32
	noAck      bool
	lost       bool
	failResume bool
	iq         func(inner string) (typ, payload string)
	conns      []net.Conn
	closed     bool
	paused     net.Conn
	release    chan struct{}
}

func newSMServer(t *testing.T) *smServer {
	s := &smServer{got: make(chan xml.StartElement, 256), msgs: make(chan string, 256), targets: make(chan target, 16), unanswered: make(chan string, 16)}
	t.Cleanup(func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.closed = true
		for _, c := range s.conns {
			c.Close()
		}
	})
	return s
}

func (s *smServer) conn() net.Conn {
	ours, theirs := net.Pipe()
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		ours.Close()
		theirs.Close()
		return ours
	}
	s.conns = append(s.conns, ours, theirs)
	go s.serve(theirs)
	if s.wrap != nil {
		return s.wrap(ours)
	}
	return ours
}

func (s *smServer) pause(t *testing.T) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.paused, s.release = s.conns[len(s.conns)-1], make(chan struct{})
	t.Cleanup(func() { close(s.release) })
}

func (s *smServer) toClient(t *testing.T, raw string) {
	t.Helper()
	s.mu.Lock()
	conn := s.conns[len(s.conns)-1]
	s.mu.Unlock()
	if _, err := io.WriteString(conn, raw); err != nil {
		t.Fatal(err)
	}
}

type serverReader struct {
	s    *smServer
	conn net.Conn
}

func (r serverReader) Read(b []byte) (int, error) {
	n, err := r.conn.Read(b)
	r.s.mu.Lock()
	p, release := r.s.paused, r.s.release
	r.s.mu.Unlock()
	if p == r.conn {
		<-release
	}
	return n, err
}

func (s *smServer) drop() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.conns[len(s.conns)-1].Close()
}

func (s *smServer) serve(conn net.Conn) {
	w := make(chan string, 64)
	defer close(w)
	go func() {
		defer conn.Close()
		var err error
		for out := range w {
			if err == nil {
				_, err = io.WriteString(conn, out)
			}
		}
	}()
	d := xml.NewDecoder(serverReader{s, conn})
	counting := false
	for {
		tok, err := d.Token()
		if err != nil {
			return
		}
		var out string
		switch tok := tok.(type) {
		case xml.EndElement:
			s.got <- xml.StartElement{Name: xml.Name{Local: "/stream"}}
			if s.hold != nil {
				<-s.hold
			}
			w <- "</stream:stream>"
			return
		case xml.StartElement:
			if tok.Name.Local == "stream" {
				sm := `<sm xmlns='urn:xmpp:sm:3'/>`
				s.mu.Lock()
				noSM := s.noSM
				s.mu.Unlock()
				if noSM {
					sm = ""
				}
				out = serverHeader + `<stream:features><auth xmlns='urn:test:auth'/></stream:features>` +
					`<stream:features>` + sm + `<bind xmlns='urn:ietf:params:xml:ns:xmpp-bind'/>` + s.features + `</stream:features>`
				break
			}
			var el struct {
				Inner string `xml:",innerxml"`
			}
			if d.DecodeElement(&el, &tok) != nil {
				return
			}

			out = s.reply(tok, el.Inner, &counting)
			s.got <- tok.Copy()
			if tok.Name.Local == "message" {
				s.msgs <- el.Inner
			}
		}
		if out != "" {
			w <- out
		}
	}
}

func (s *smServer) reply(start xml.StartElement, inner string, counting *bool) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	switch start.Name.Local {
	case "enable":
		*counting, s.h = true, 0
		loc := ""
		if s.location != "" {
			loc = ` location='` + s.location + `'`
		}
		return `<enabled xmlns='urn:xmpp:sm:3' id='sm1' resume='true'` + loc + `/>`
	case "resume":
		if s.failResume || attrOf(start, "previd") != "sm1" {
			return `<failed xmlns='urn:xmpp:sm:3'><item-not-found xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'/></failed>`
		}
		*counting = true
		return fmt.Sprintf(`<resumed xmlns='urn:xmpp:sm:3' previd='sm1' h='%d'/>`, s.h)
	case "r":
		if s.noAck {
			return ""
		}
		return fmt.Sprintf(`<a xmlns='urn:xmpp:sm:3' h='%d'/>`, s.h)
	case "message", "presence", "iq":
		if *counting && !(s.lost && start.Name.Local == "message") {
			s.h++
		}
	}
	typ := attrOf(start, "type")
	if start.Name.Local != "iq" || typ != "get" && typ != "set" {
		return ""
	}
	id := attrOf(start, "id")
	if s.iq != nil {
		if typ, payload := s.iq(inner); typ == "-" {
			s.unanswered <- id
			return ""
		} else if typ != "" {

			from := ""
			if to := attrOf(start, "to"); to != "" {
				from = ` from='` + to + `'`
			}
			return `<iq type='` + typ + `' id='` + id + `'` + from + `>` + payload + `</iq>`
		}
	}
	switch {
	case strings.Contains(inner, "xmpp-bind"):
		return `<iq type='result' id='` + id + `'><bind xmlns='urn:ietf:params:xml:ns:xmpp-bind'><jid>alice@example.net/phone</jid></bind></iq>`
	case strings.Contains(inner, "jabber:iq:roster"):
		return `<iq type='result' id='` + id + `'><query xmlns='jabber:iq:roster'/></iq>`
	}
	return `<iq type='result' id='` + id + `'/>`
}

func attrOf(start xml.StartElement, local string) string {
	for _, a := range start.Attr {
		if a.Name.Local == local {
			return a.Value
		}
	}
	return ""
}

func (s *smServer) until(t *testing.T, local string) []xml.StartElement {
	t.Helper()
	var els []xml.StartElement
	for {
		select {
		case el := <-s.got:
			els = append(els, el)
			if el.Name.Local == local {
				return els
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("no <%s/> from the client within 5s; got %v", local, names(els))
		}
	}
}

func names(els []xml.StartElement) []string {
	var n []string
	for _, el := range els {
		n = append(n, el.Name.Local)
	}
	return n
}

func smClient(t *testing.T, cfg Config, srv *smServer) (*Client, chan Event) {
	t.Helper()
	ch := make(chan Event, 256)
	cfg.OnEvent = func(e Event) { ch <- e }
	c, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	c.retryDelay = func(int) time.Duration { return 0 }

	if c.omemo != nil {
		c.omemo.backends = nil
	}
	c.openFn = func(ctx context.Context, tg target) (*xmpp.Session, error) {
		srv.targets <- tg
		if tg.addr != "" {
			if srv.locErr != nil {
				return nil, srv.locErr
			}
			return nil, errors.New("bisat: dial: refused")
		}
		conn := srv.conn()
		if _, ok := conn.(*liveConn); !ok {
			conn = c.newLiveConn(conn)
		}
		c.mu.Lock()
		sm := c.sm
		c.mu.Unlock()
		sess, err := xmpp.NewClientSession(ctx, tg.local, conn, fakeAuth, xmpp.StreamManagement(sm), xmpp.BindResource())
		if err == nil {
			sess.SetLogger(c.log)
			err = c.setup(ctx, sess)
		}
		if err != nil {
			conn.Close()
			return nil, err
		}
		return sess, nil
	}
	t.Cleanup(func() { c.Close() })
	return c, ch
}

func smConnect(t *testing.T, c *Client, srv *smServer) []xml.StartElement {
	t.Helper()
	if err := c.Connect(context.Background()); err != nil {
		t.Fatal(err)
	}
	els := srv.until(t, "presence")

	srv.until(t, "iq")
	srv.until(t, "iq")
	return els
}

func TestHarness_SMClientOnLiveConn(t *testing.T) {
	srv := newSMServer(t)
	c, ch := smClient(t, testConfig(), srv)
	smConnect(t, c, srv)
	waitConnected(t, ch)
	c.mu.Lock()
	sess := c.sess
	c.mu.Unlock()
	lc := liveConnOf(sess)
	if lc == nil {
		t.Fatal("smClient session has no liveConn")
	}
	if lc.out != c.r.out {
		t.Fatal("liveConn.out is not c.r.out")
	}
}

func waitConnected(t *testing.T, ch <-chan Event) []Event {
	t.Helper()
	var evs []Event
	for {
		e := waitEvent(t, ch)
		evs = append(evs, e)
		if sc, ok := e.(StateChanged); ok && sc.State == StateConnected {
			return evs
		}
	}
}

func waitConnectedWith(t *testing.T, ch <-chan Event, pick func(Event) bool) Event {
	t.Helper()
	var connected bool
	var picked Event
	timeout := time.After(5 * time.Second)
	for !connected || picked == nil {
		var e Event
		select {
		case e = <-ch:
		case <-timeout:
			t.Fatalf("within 5s: connected %v, picked event %v", connected, picked != nil)
		}
		if sc, ok := e.(StateChanged); ok && sc.State == StateConnected {
			connected = true
		}
		if picked == nil && pick(e) {
			picked = e
		}
	}
	return picked
}

func resumeAfterDrop(t *testing.T, c *Client, ch chan Event, srv *smServer) ([]xml.StartElement, []Event) {
	t.Helper()

	waitFor(t, "chat init ok", func() bool {
		c.mu.Lock()
		defer c.mu.Unlock()
		return c.chatInitOK
	})
	srv.drop()
	evs := waitConnected(t, ch)
	if sc := evs[len(evs)-1].(StateChanged); !sc.Resumed {
		t.Fatalf("got %+v, want Resumed", sc)
	}
	if _, err := c.SendMessage(context.Background(), "bob@example.net", "x", nil); err != nil {
		t.Fatal(err)
	}
	els := srv.until(t, "message")
	if els[0].Name.Local != "resume" || attrOf(els[0], "previd") != "sm1" {
		t.Fatalf("first element <%s/> %v, want <resume previd='sm1'/>", els[0].Name.Local, els[0].Attr)
	}
	for {
		select {
		case e := <-ch:
			evs = append(evs, e)
		default:
			return els, evs
		}
	}
}

func hasElement(els []xml.StartElement, local string) bool {
	return slices.ContainsFunc(els, func(el xml.StartElement) bool { return el.Name.Local == local })
}

func TestXEP0198_5_NoRosterOnResume(t *testing.T) {
	t.Parallel()
	srv := newSMServer(t)
	c, ch := smClient(t, testConfig(), srv)
	smConnect(t, c, srv)
	waitConnectedWith(t, ch, func(e Event) bool { _, ok := e.(RosterReceived); return ok })
	els, evs := resumeAfterDrop(t, c, ch, srv)
	if hasElement(els, "iq") {
		t.Fatalf("IQ sent on the resumed stream: %v", names(els))
	}
	for _, e := range evs {
		if _, ok := e.(RosterReceived); ok {
			t.Fatal("RosterReceived after a resume")
		}
	}
}

func TestXEP0198_5_NoPresenceOnResume(t *testing.T) {
	t.Parallel()
	srv := newSMServer(t)
	c, ch := smClient(t, testConfig(), srv)
	smConnect(t, c, srv)
	waitConnected(t, ch)
	els, _ := resumeAfterDrop(t, c, ch, srv)
	if hasElement(els, "presence") {
		t.Fatalf("presence sent on the resumed stream: %v", names(els))
	}
}

func TestXEP0198_5_NoPresenceOnResumeAfterSet(t *testing.T) {
	t.Parallel()
	srv := newSMServer(t)
	c, ch := smClient(t, testConfig(), srv)
	smConnect(t, c, srv)
	waitConnected(t, ch)
	if err := c.SetIdleSince(context.Background(), time.Now().Add(-time.Minute)); err != nil {
		t.Fatal(err)
	}
	srv.until(t, "presence")
	if err := c.SetPresence(context.Background(), "away", "x"); err != nil {
		t.Fatal(err)
	}
	srv.until(t, "presence")
	els, _ := resumeAfterDrop(t, c, ch, srv)
	if hasElement(els, "presence") {
		t.Fatalf("presence sent on the resumed stream: %v", names(els))
	}
}

func TestXEP0198_5_NoDiscoOnResume(t *testing.T) {
	t.Parallel()
	srv := newSMServer(t)
	c, ch := smClient(t, testConfig(), srv)
	smConnect(t, c, srv)
	waitConnected(t, ch)
	const bob = "bob@example.net/x"
	c.mu.Lock()
	c.peerCaps[bob] = capsRef{node: peerCapsNode, ver: "v1"}
	c.jidInfo[bob] = jidCaps{ver: "v1"}
	c.mu.Unlock()
	els, _ := resumeAfterDrop(t, c, ch, srv)
	if hasElement(els, "iq") {
		t.Fatalf("IQ sent on the resumed stream: %v", names(els))
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.peerCaps[bob].ver != "v1" || c.jidInfo[bob].ver != "v1" {
		t.Fatal("peer caps not kept over a resume")
	}
}

func TestXEP0198_7_CloseEndsSM(t *testing.T) {
	t.Parallel()
	srv := newSMServer(t)
	c, ch := smClient(t, testConfig(), srv)
	if els := smConnect(t, c, srv); !hasElement(els, "enable") {
		t.Fatalf("no <enable/>: %v", names(els))
	}
	waitConnected(t, ch)
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	srv.until(t, "/stream")
	els := smConnect(t, c, srv)
	if hasElement(els, "resume") || !hasElement(els, "enable") {
		t.Fatalf("elements %v, want <enable/> and no <resume/>", names(els))
	}
}

func TestXEP0198_4_AckBeforeClose(t *testing.T) {
	t.Parallel()
	srv := newSMServer(t)
	c, ch := smClient(t, testConfig(), srv)
	smConnect(t, c, srv)
	waitConnected(t, ch)
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	els := srv.until(t, "/stream")
	if len(els) < 2 || els[len(els)-2].Name.Local != "a" || attrOf(els[len(els)-2], "h") == "" {
		t.Fatalf("elements %v, want <a h=/> right before the stream end", names(els))
	}
}

func TestXEP0198_1_ProbeIsAckRequest(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		noSM bool
		want string
	}{
		{"sm", false, "r"},
		{"no sm", true, "iq"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := newSMServer(t)
			srv.noSM = tc.noSM
			c, ch := smClient(t, testConfig(), srv)
			smConnect(t, c, srv)
			waitConnected(t, ch)
			c.mu.Lock()
			sess := c.sess
			c.mu.Unlock()
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if err := c.probe(ctx, sess); err != nil {
				t.Fatalf("probe: %v", err)
			}
			if els := srv.until(t, tc.want); len(els) != 1 {
				t.Fatalf("elements %v, want only <%s/>", names(els), tc.want)
			}
		})
	}
}

func TestXEP0198_3_LocationDialed(t *testing.T) {
	t.Parallel()
	t.Run("first attempt, then fallback", func(t *testing.T) {
		srv := newSMServer(t)
		srv.location = "[::1]:5223"
		c, ch := smClient(t, testConfig(), srv)
		smConnect(t, c, srv)
		waitConnected(t, ch)
		<-srv.targets
		srv.drop()
		if sc := waitConnected(t, ch); !sc[len(sc)-1].(StateChanged).Resumed {
			t.Fatal("no resume after the fallback")
		}
		for i, want := range []string{"[::1]:5223", ""} {
			if tg := <-srv.targets; tg.addr != want {
				t.Fatalf("target %d: %q, want %q", i, tg.addr, want)
			}
		}
	})
	t.Run("Config.Dial", func(t *testing.T) {
		srv := newSMServer(t)
		srv.location = "[::1]:5223"
		var log syncWriter
		cfg := testConfig()
		cfg.Logger = slog.New(slog.NewTextHandler(&log, &slog.HandlerOptions{Level: slog.LevelDebug}))
		c, ch := smClient(t, cfg, srv)
		c.dial = func(context.Context, string) (net.Conn, error) { return nil, errors.New("not used") }
		smConnect(t, c, srv)
		waitConnected(t, ch)
		<-srv.targets
		srv.drop()
		waitConnected(t, ch)
		if tg := <-srv.targets; tg.addr != "[::1]:5223" {
			t.Fatalf("target %q, want the SM location", tg.addr)
		}
		if strings.Contains(log.String(), "event=sm_location_skipped") {
			t.Fatalf("log should not skip the sm location with Config.Dial:\n%s", log.String())
		}
	})
}

func TestXEP0198_7_ConnectDuringClose(t *testing.T) {
	t.Parallel()
	srv := newSMServer(t)
	srv.hold = make(chan struct{})
	c, ch := smClient(t, testConfig(), srv)
	smConnect(t, c, srv)
	waitConnected(t, ch)
	closed := make(chan error, 1)
	go func() { closed <- c.Close() }()
	srv.until(t, "/stream")
	els := smConnect(t, c, srv)
	close(srv.hold)
	if err := <-closed; err != nil {
		t.Fatal(err)
	}
	if hasElement(els, "resume") || !hasElement(els, "enable") {
		t.Fatalf("Connect during Close: elements %v, want <enable/> and no <resume/>", names(els))
	}
	for {
		if sc, ok := waitEvent(t, ch).(StateChanged); ok && sc.State == StateConnected {
			break
		}
	}
	srv.drop()
	evs := waitConnected(t, ch)
	if sc := evs[len(evs)-1].(StateChanged); !sc.Resumed {
		t.Fatalf("got %+v after a drop, want Resumed", sc)
	}
}

func TestXEP0198_3_LocationAuthNoFallback(t *testing.T) {
	t.Parallel()
	srv := newSMServer(t)
	srv.location = "[::1]:5223"
	srv.locErr = &AuthError{Condition: "not-authorized"}
	c, ch := smClient(t, testConfig(), srv)
	smConnect(t, c, srv)
	waitConnected(t, ch)
	<-srv.targets
	srv.drop()
	for {
		sc, ok := waitEvent(t, ch).(StateChanged)
		if !ok || sc.State == StateConnecting || sc.State == StateDisconnected {
			continue
		}
		if sc.State != StateFailed {
			t.Fatalf("got %+v, want StateFailed", sc)
		}
		break
	}
	if tg := <-srv.targets; tg.addr != srv.location {
		t.Fatalf("target %q, want the location", tg.addr)
	}
	if len(srv.targets) != 0 {
		t.Fatal("open after an auth error at the location")
	}
}

func TestClose_IQWaiterNotConnected(t *testing.T) {
	t.Parallel()
	srv := newSMServer(t)
	c, ch := smClient(t, testConfig(), srv)
	smConnect(t, c, srv)
	waitConnected(t, ch)

	srv.mu.Lock()
	srv.iq = func(inner string) (string, string) {
		if strings.Contains(inner, "disco#info") {
			return "-", ""
		}
		return "", ""
	}
	srv.mu.Unlock()

	errc := make(chan error, 1)
	go func() {
		_, err := c.DiscoInfo(context.Background(), "bob@example.net", "x")
		errc <- err
	}()
	select {
	case <-srv.unanswered:
	case <-time.After(5 * time.Second):
		t.Fatal("no unanswered disco#info IQ")
	}
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-errc:
		if !errors.Is(err, ErrNotConnected) {
			t.Fatalf("DiscoInfo after Close: %v, want ErrNotConnected", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("DiscoInfo did not return after Close")
	}
}

func TestXEP0198_5_IQWaiterNoResumeTried(t *testing.T) {
	t.Parallel()
	srv := newSMServer(t)
	c, ch := smClient(t, testConfig(), srv)
	smConnect(t, c, srv)
	waitConnected(t, ch)
	srv.mu.Lock()
	srv.iq = func(inner string) (string, string) {
		if strings.Contains(inner, "disco#info") && strings.Contains(inner, "node=") {
			return "-", ""
		}
		return "", ""
	}
	srv.mu.Unlock()

	errc := make(chan error, 1)
	go func() {
		_, err := c.DiscoInfo(context.Background(), "bob@example.net", "x")
		errc <- err
	}()
	select {
	case <-srv.unanswered:
	case <-time.After(5 * time.Second):
		t.Fatal("no unanswered disco#info IQ")
	}
	srv.mu.Lock()
	srv.noSM = true
	srv.mu.Unlock()
	srv.drop()
	if sc := waitConnected(t, ch); sc[len(sc)-1].(StateChanged).Resumed {
		t.Fatal("resumed, want a new session")
	}
	select {
	case err := <-errc:
		if !errors.Is(err, ErrNotConnected) {
			t.Fatalf("DiscoInfo after a new session: %v, want ErrNotConnected", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("DiscoInfo did not return after a new session")
	}
}
