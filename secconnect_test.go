// SPDX-License-Identifier: AGPL-3.0-only

package bisat

import (
	"context"
	"encoding/xml"
	"errors"
	"io"
	"log/slog"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/confund0/siproxygo-lib/internal/xmpp"
)

func TestSec_Connect_StalledServerTimesOut(t *testing.T) {
	p1, p2 := net.Pipe()
	go io.Copy(io.Discard, p2)
	cfg := testConfig()
	cfg.Dial = func(ctx context.Context, _ string) (net.Conn, error) { return p1, nil }
	c, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	c.handshakeWait = 200 * time.Millisecond
	t.Cleanup(func() {
		p2.Close()
		c.Close()
	})

	res := make(chan error, 1)
	start := time.Now()
	go func() { res <- c.Connect(context.Background()) }()

	select {
	case err := <-res:
		if time.Since(start) > 3*time.Second {
			t.Fatalf("Connect took %s, want under 3s", time.Since(start))
		}
		if !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("Connect error = %v, want os.ErrDeadlineExceeded", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Connect did not return within the 5s fail-safe")
	}
}

func TestSec_Connect_LateSMEnabledFails(t *testing.T) {
	ours, theirs := net.Pipe()
	t.Cleanup(func() { ours.Close(); theirs.Close() })
	w := make(chan func(), 64)
	go func() {
		for f := range w {
			f()
		}
	}()
	send := func(s string) { w <- func() { io.WriteString(theirs, s) } }
	got := make(chan string, 64)
	go func() {
		d := xml.NewDecoder(theirs)
		for {
			tok, err := d.Token()
			if err != nil {
				return
			}
			st, ok := tok.(xml.StartElement)
			if !ok {
				continue
			}
			if st.Name.Local == "stream" {
				send(serverHeader + `<stream:features><auth xmlns='urn:test:auth'/></stream:features>` +
					`<stream:features><sm xmlns='urn:xmpp:sm:3'/><bind xmlns='urn:ietf:params:xml:ns:xmpp-bind'/></stream:features>`)
				continue
			}
			var el struct {
				Inner string `xml:",innerxml"`
			}
			d.DecodeElement(&el, &st)
			got <- st.Name.Local
			id := attrOf(st, "id")
			switch {
			case st.Name.Local == "enable":
				w <- func() {
					time.Sleep(600 * time.Millisecond)
					io.WriteString(theirs, `<enabled xmlns='urn:xmpp:sm:3' id='sm1' resume='true'/>`)
				}
			case st.Name.Local == "iq" && strings.Contains(el.Inner, "xmpp-bind"):
				send(`<iq type='result' id='` + id + `'><bind xmlns='urn:ietf:params:xml:ns:xmpp-bind'><jid>alice@example.net/phone</jid></bind></iq>`)
			case st.Name.Local == "iq":
				send(`<iq type='result' id='` + id + `'/>`)
			}
		}
	}()
	ch := make(chan Event, 256)
	cfg := testConfig()
	cfg.OnEvent = func(e Event) { ch <- e }
	c, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	c.retryDelay = func(int) time.Duration { return time.Hour }
	if c.omemo != nil {
		c.omemo.backends = nil
	}
	used := false
	c.openFn = func(ctx context.Context, tg target) (*xmpp.Session, error) {
		if used {
			return nil, io.EOF
		}
		used = true
		ours.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
		conn := c.newLiveConn(ours)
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
		conn.SetReadDeadline(time.Time{})
		return sess, nil
	}
	err = c.Connect(context.Background())
	if !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("Connect err=%v, want a deadline error", err)
	}
}

func TestSec_Connect_SMEarlyFloodFails(t *testing.T) {
	ours, theirs := net.Pipe()
	t.Cleanup(func() { ours.Close(); theirs.Close() })
	w := make(chan func(), 64)
	go func() {
		for f := range w {
			f()
		}
	}()
	send := func(s string) { w <- func() { io.WriteString(theirs, s) } }
	got := make(chan string, 64)
	go func() {
		d := xml.NewDecoder(theirs)
		for {
			tok, err := d.Token()
			if err != nil {
				return
			}
			st, ok := tok.(xml.StartElement)
			if !ok {
				continue
			}
			if st.Name.Local == "stream" {
				send(serverHeader + `<stream:features><auth xmlns='urn:test:auth'/></stream:features>` +
					`<stream:features><sm xmlns='urn:xmpp:sm:3'/><bind xmlns='urn:ietf:params:xml:ns:xmpp-bind'/></stream:features>`)
				continue
			}
			var el struct {
				Inner string `xml:",innerxml"`
			}
			d.DecodeElement(&el, &st)
			got <- st.Name.Local
			id := attrOf(st, "id")
			switch {
			case st.Name.Local == "enable":
				w <- func() {
					io.WriteString(theirs, strings.Repeat(`<presence xmlns='jabber:client' from='b@example.net/r'/>`, 501)+
						`<enabled xmlns='urn:xmpp:sm:3' id='sm1' resume='true'/>`)
				}
			case st.Name.Local == "iq" && strings.Contains(el.Inner, "xmpp-bind"):
				send(`<iq type='result' id='` + id + `'><bind xmlns='urn:ietf:params:xml:ns:xmpp-bind'><jid>alice@example.net/phone</jid></bind></iq>`)
			case st.Name.Local == "iq":
				send(`<iq type='result' id='` + id + `'/>`)
			}
		}
	}()
	var logs logBuf
	cfg := testConfig()
	cfg.Logger = slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	c, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	c.retryDelay = func(int) time.Duration { return time.Hour }
	if c.omemo != nil {
		c.omemo.backends = nil
	}
	used := false
	c.openFn = func(ctx context.Context, tg target) (*xmpp.Session, error) {
		if used {
			return nil, io.EOF
		}
		used = true
		conn := c.newLiveConn(ours)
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
	err = c.Connect(context.Background())
	if !errors.Is(err, xmpp.ErrSMEarlyLimit) {
		t.Fatalf("Connect err=%v, want xmpp.ErrSMEarlyLimit", err)
	}
	if strings.Contains(logs.String(), "sm_not_enabled") {
		t.Errorf("log has sm_not_enabled, want the connect to fail without it: %s", logs.String())
	}
}
