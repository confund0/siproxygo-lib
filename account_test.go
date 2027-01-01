// SPDX-License-Identifier: AGPL-3.0-only

package bisat

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"strings"
	"testing"
	"time"
)

func TestXEP0077_3_3_ChangePassword(t *testing.T) {
	t.Parallel()
	var buf logBuf
	cfg := testConfig()
	cfg.Logger = slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	c, peer, d := servedClient(t, cfg)
	c.storeFASTToken(fastToken{Mechanism: "HT-SHA-256-NONE", Token: "oldtoken", Expiry: time.Now().Add(time.Hour)})
	ch := async(func() (struct{}, error) { return struct{}{}, c.ChangePassword(context.Background(), "hunter2") })
	q := readIQ(t, d, "jabber:iq:register")
	if q.To != "example.net" {
		t.Fatalf("IQ To = %q, want the domain", q.To)
	}
	want := `<query xmlns="jabber:iq:register"><username>alice</username><password>hunter2</password></query>`
	if q.Inner != want {
		t.Fatalf("IQ query = %s, want %s", q.Inner, want)
	}
	replyIQ(t, peer, q, "result", "")
	if _, err := wait(t, ch); err != nil {
		t.Fatalf("ChangePassword: %v", err)
	}
	c.mu.Lock()
	pw := c.password
	c.mu.Unlock()
	if pw != "hunter2" {
		t.Fatalf("c.password = %q, want hunter2", pw)
	}
	if _, ok := c.loadFASTToken(); ok {
		t.Fatal("FAST token still stored after ChangePassword")
	}
	log := buf.String()
	if strings.Contains(log, "hunter2") || strings.Contains(log, "secret") || strings.Contains(log, "oldtoken") {
		t.Fatalf("log has a password or token: %s", log)
	}
	if !strings.Contains(log, "event=fast_token_deleted reason=password_changed") {
		t.Fatalf("log has no token delete line: %s", log)
	}
}

func TestXEP0077_3_3_ErrorKeepsPassword(t *testing.T) {
	t.Parallel()
	c, peer, d := servedClient(t, testConfig())
	c.storeFASTToken(fastToken{Mechanism: "HT-SHA-256-NONE", Token: "oldtoken", Expiry: time.Now().Add(time.Hour)})
	ch := async(func() (struct{}, error) { return struct{}{}, c.ChangePassword(context.Background(), "hunter2") })
	q := readIQ(t, d, "jabber:iq:register")
	replyIQ(t, peer, q, "error", `<error type="auth"><not-authorized xmlns="urn:ietf:params:xml:ns:xmpp-stanzas"/></error>`)
	_, err := wait(t, ch)
	var se *StanzaError
	if !errors.As(err, &se) || se.Condition != "not-authorized" {
		t.Fatalf("ChangePassword = %v, want a *StanzaError not-authorized", err)
	}
	c.mu.Lock()
	pw := c.password
	c.mu.Unlock()
	if pw != "secret" {
		t.Fatalf("c.password = %q, want unchanged", pw)
	}
	if _, ok := c.loadFASTToken(); !ok {
		t.Fatal("FAST token deleted after a failed ChangePassword")
	}
}

func TestXEP0077_3_3_ChangePasswordNotAllowed(t *testing.T) {
	t.Parallel()
	c, peer, d := servedClient(t, testConfig())
	ch := async(func() (struct{}, error) { return struct{}{}, c.ChangePassword(context.Background(), "hunter2") })
	q := readIQ(t, d, "jabber:iq:register")
	replyIQ(t, peer, q, "error", `<error type="cancel"><not-allowed xmlns="urn:ietf:params:xml:ns:xmpp-stanzas"/></error>`)
	_, err := wait(t, ch)
	var se *StanzaError
	if !errors.As(err, &se) || se.Condition != "not-allowed" {
		t.Fatalf("ChangePassword = %v, want a *StanzaError not-allowed", err)
	}
	if errors.Is(err, ErrCaptchaFailed) {
		t.Fatalf("ChangePassword = %v, want not ErrCaptchaFailed", err)
	}
}

func TestXEP0077_3_3_EmptyRefused(t *testing.T) {
	t.Parallel()
	c, peer, _ := servedClient(t, testConfig())
	if err := c.ChangePassword(context.Background(), ""); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("ChangePassword(\"\") = %v, want ErrInvalidArgument", err)
	}
	if err := peer.SetReadDeadline(time.Now().Add(100 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if n, err := peer.Read(make([]byte, 1)); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("peer read %d bytes, err %v; want nothing sent", n, err)
	}
}

func TestXEP0077_3_2_RemoveNoTo(t *testing.T) {
	t.Parallel()
	c, peer, d := servedClient(t, testConfig())
	ch := async(func() (struct{}, error) { return struct{}{}, c.RemoveAccount(context.Background()) })
	var q struct {
		ID    string `xml:"id,attr"`
		To    string `xml:"to,attr"`
		From  string `xml:"from,attr"`
		Inner string `xml:",innerxml"`
	}
	if err := d.Decode(&q); err != nil {
		t.Fatal(err)
	}
	if q.To != "" || q.From != "" {
		t.Fatalf("IQ to=%q from=%q, want neither", q.To, q.From)
	}
	want := `<query xmlns="jabber:iq:register"><remove></remove></query>`
	if q.Inner != want {
		t.Fatalf("IQ query = %s, want %s", q.Inner, want)
	}
	if _, err := io.WriteString(peer, `<iq xmlns="jabber:client" type="result" id="`+q.ID+`"></iq>`); err != nil {
		t.Fatal(err)
	}

	go func() {
		buf, seen := make([]byte, 512), ""
		for !strings.Contains(seen, "</stream:stream>") {
			n, err := peer.Read(buf)
			if err != nil {
				return
			}
			seen += string(buf[:n])
		}
		_, _ = io.WriteString(peer, "</stream:stream>")
	}()
	if _, err := wait(t, ch); err != nil {
		t.Fatalf("RemoveAccount: %v", err)
	}
}

func TestXEP0077_3_2_RemoveResultThenEnd(t *testing.T) {
	t.Parallel()
	ch := make(chan Event, 16)
	cfg := testConfig()
	cfg.OnEvent = func(e Event) { ch <- e }
	c, peer, d := servedClient(t, cfg)
	rch := async(func() (struct{}, error) { return struct{}{}, c.RemoveAccount(context.Background()) })
	q := readIQ(t, d, "jabber:iq:register")
	raw := `<iq xmlns="jabber:client" type="result" id="` + q.ID + `"></iq>` +
		`<error xmlns='http://etherx.jabber.org/streams'>` +
		`<not-authorized xmlns='urn:ietf:params:xml:ns:xmpp-streams'/></error>`
	if _, err := io.WriteString(peer, raw); err != nil {
		t.Fatal(err)
	}
	if _, err := wait(t, rch); err != nil {
		t.Fatalf("RemoveAccount: %v", err)
	}
	sc, ok := waitEvent(t, ch).(StateChanged)
	if !ok || sc.State != StateDisconnected || sc.Err != nil {
		t.Fatalf("event %#v, want StateChanged disconnected with nil Err", sc)
	}
	select {
	case e := <-ch:
		t.Fatalf("second event %#v, want none", e)
	case <-time.After(200 * time.Millisecond):
	}
	c.mu.Lock()
	retry := c.retry
	c.mu.Unlock()
	if retry != nil {
		t.Fatalf("c.retry = %v, want nil", retry)
	}
}

func TestXEP0077_3_2_RemoveEndFirst(t *testing.T) {
	t.Parallel()
	c, peer, d := servedClient(t, testConfig())
	ch := async(func() (struct{}, error) { return struct{}{}, c.RemoveAccount(context.Background()) })
	readIQ(t, d, "jabber:iq:register")
	raw := `<error xmlns='http://etherx.jabber.org/streams'>` +
		`<conflict xmlns='urn:ietf:params:xml:ns:xmpp-streams'/>` +
		`<text xmlns='urn:ietf:params:xml:ns:xmpp-streams'>User removed</text></error>`
	if _, err := io.WriteString(peer, raw); err != nil {
		t.Fatal(err)
	}
	if _, err := wait(t, ch); err != nil {
		t.Fatalf("RemoveAccount: %v", err)
	}
	c.mu.Lock()
	retry := c.retry
	c.mu.Unlock()
	if retry != nil {
		t.Fatalf("c.retry = %v, want nil", retry)
	}
}

func TestXEP0077_3_2_RemoveConflictOtherReason(t *testing.T) {
	t.Parallel()
	c, peer, d := servedClient(t, testConfig())
	ch := async(func() (struct{}, error) { return struct{}{}, c.RemoveAccount(context.Background()) })
	readIQ(t, d, "jabber:iq:register")
	raw := `<error xmlns='http://etherx.jabber.org/streams'>` +
		`<conflict xmlns='urn:ietf:params:xml:ns:xmpp-streams'/>` +
		`<text xmlns='urn:ietf:params:xml:ns:xmpp-streams'>Replaced by new connection</text></error>`
	if _, err := io.WriteString(peer, raw); err != nil {
		t.Fatal(err)
	}
	if _, err := wait(t, ch); err == nil {
		t.Fatal("RemoveAccount = nil, want an error (not account-gone)")
	}
}

func TestXEP0077_3_2_RemoveWaiterBeforeGone(t *testing.T) {
	t.Parallel()
	c, peer, d := servedClient(t, testConfig())
	ch := async(func() (struct{}, error) { return struct{}{}, c.RemoveAccount(context.Background()) })
	readIQ(t, d, "jabber:iq:register")
	raw := `<error xmlns='http://etherx.jabber.org/streams'>` +
		`<conflict xmlns='urn:ietf:params:xml:ns:xmpp-streams'/>` +
		`<text xmlns='urn:ietf:params:xml:ns:xmpp-streams'>User removed</text></error>`

	c.mu.Lock()
	wrote := async(func() (int, error) { return io.WriteString(peer, raw) })
	time.Sleep(100 * time.Millisecond)
	c.mu.Unlock()
	if _, err := wait(t, wrote); err != nil {
		t.Fatal(err)
	}
	if _, err := wait(t, ch); err != nil {
		t.Fatalf("RemoveAccount: %v", err)
	}
}

func TestXEP0077_3_2_RemoveError(t *testing.T) {
	t.Parallel()
	c, peer, d := servedClient(t, testConfig())
	ch := async(func() (struct{}, error) { return struct{}{}, c.RemoveAccount(context.Background()) })
	q := readIQ(t, d, "jabber:iq:register")
	replyIQ(t, peer, q, "error", `<error type="cancel"><not-allowed xmlns="urn:ietf:params:xml:ns:xmpp-stanzas"/></error>`)
	_, err := wait(t, ch)
	var se *StanzaError
	if !errors.As(err, &se) || se.Condition != "not-allowed" {
		t.Fatalf("RemoveAccount = %v, want a *StanzaError not-allowed", err)
	}
	if errors.Is(err, ErrCaptchaFailed) {
		t.Fatalf("RemoveAccount = %v, want not ErrCaptchaFailed", err)
	}
	c.mu.Lock()
	st, removing := c.state, c.removing
	c.mu.Unlock()
	if st != StateConnected {
		t.Fatalf("c.state = %v, want StateConnected", st)
	}
	if removing != nil {
		t.Fatalf("c.removing = %v, want nil", removing)
	}
}

func TestXEP0077_3_2_RemoveOtherEnd(t *testing.T) {
	t.Parallel()
	s := newRetryStub(t)
	peer := s.connect(t)
	ch := async(func() (struct{}, error) { return struct{}{}, s.c.RemoveAccount(context.Background()) })
	raw := `<error xmlns='http://etherx.jabber.org/streams'>` +
		`<system-shutdown xmlns='urn:ietf:params:xml:ns:xmpp-streams'/></error>`
	if _, err := peer.Write([]byte(raw)); err != nil {
		t.Fatal(err)
	}
	peer.Close()
	if _, err := wait(t, ch); err == nil {
		t.Fatal("RemoveAccount = nil, want an error")
	}
	s.wantStates(t, StateDisconnected)
	s.wantN(t, 0)
	s.c.mu.Lock()
	retry := s.c.retry
	s.c.mu.Unlock()
	if retry == nil {
		t.Fatal("c.retry nil, want the retry loop running")
	}
}
