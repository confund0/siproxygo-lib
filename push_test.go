// SPDX-License-Identifier: AGPL-3.0-only

package bisat

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

func pushConnect(t *testing.T, c *Client, srv *smServer) {
	t.Helper()
	if err := c.Connect(context.Background()); err != nil {
		t.Fatal(err)
	}
	srv.until(t, "presence")
	srv.until(t, "iq")
}

func TestXEP0357_4_1_NotSupported(t *testing.T) {
	t.Parallel()
	srv := newSMServer(t)
	srv.iq = func(inner string) (string, string) {
		if strings.Contains(inner, "disco#info") {
			return "result", ownDisco()
		}
		return "", ""
	}
	c, ch := smClient(t, testConfig(), srv)
	pushConnect(t, c, srv)
	waitConnected(t, ch)
	if err := c.EnablePush(context.Background(), PushService{JID: "push.example.net"}); !errors.Is(err, ErrNotSupported) {
		t.Fatalf("EnablePush: %v, want ErrNotSupported", err)
	}
	if err := c.DisablePush(context.Background(), "push.example.net", ""); !errors.Is(err, ErrNotSupported) {
		t.Fatalf("DisablePush: %v, want ErrNotSupported", err)
	}
	noElement(t, srv, "with push unsupported")
}

func TestXEP0357_5_Enable(t *testing.T) {
	t.Parallel()
	srv := newSMServer(t)
	enables := make(chan string, 4)
	srv.iq = func(inner string) (string, string) {
		switch {
		case strings.Contains(inner, "disco#info"):
			return "result", ownDisco(nsPush)
		case strings.Contains(inner, "<enable"):
			enables <- inner
			return "result", ""
		}
		return "", ""
	}
	c, ch := smClient(t, testConfig(), srv)
	pushConnect(t, c, srv)
	waitConnected(t, ch)
	if err := c.EnablePush(context.Background(), PushService{JID: "push.example.net", Node: "n1"}); err != nil {
		t.Fatal(err)
	}
	els := srv.until(t, "iq")
	last := els[len(els)-1]
	if attrOf(last, "type") != "set" || attrOf(last, "to") != "alice@example.net" {
		t.Fatalf("iq %v, want type=set to the bare JID", last.Attr)
	}
	inner := <-enables
	if !strings.Contains(inner, `<enable xmlns="urn:xmpp:push:0"`) || !strings.Contains(inner, `jid="push.example.net"`) ||
		!strings.Contains(inner, `node="n1"`) {
		t.Fatalf("enable payload %q, want jid and node", inner)
	}
	if strings.Contains(inner, "jabber:x:data") {
		t.Fatalf("enable payload %q, want no form with nil Options", inner)
	}
}

func TestXEP0357_5_EnableOptions(t *testing.T) {
	t.Parallel()
	srv := newSMServer(t)
	enables := make(chan string, 4)
	srv.iq = func(inner string) (string, string) {
		switch {
		case strings.Contains(inner, "disco#info"):
			return "result", ownDisco(nsPush)
		case strings.Contains(inner, "<enable"):
			enables <- inner
			return "result", ""
		}
		return "", ""
	}
	c, ch := smClient(t, testConfig(), srv)
	pushConnect(t, c, srv)
	waitConnected(t, ch)
	p := PushService{JID: "push.example.net", Options: map[string]string{"secret": "s3cr3t"}}
	if err := c.EnablePush(context.Background(), p); err != nil {
		t.Fatal(err)
	}
	inner := <-enables
	if !strings.Contains(inner, `type="submit"`) || !strings.Contains(inner, `var="FORM_TYPE"`) ||
		!strings.Contains(inner, nsPublishOptions) || !strings.Contains(inner, `var="secret"`) || !strings.Contains(inner, "s3cr3t") {
		t.Fatalf("enable payload %q, want a publish-options submit form", inner)
	}
}

func TestXEP0357_5_EnableError(t *testing.T) {
	t.Parallel()
	srv := newSMServer(t)
	fail := false
	srv.iq = func(inner string) (string, string) {
		switch {
		case strings.Contains(inner, "disco#info"):
			return "result", ownDisco(nsPush)
		case strings.Contains(inner, "<enable"):
			if fail {
				return "error", itemNotFound
			}
			return "result", ""
		}
		return "", ""
	}
	c, ch := smClient(t, testConfig(), srv)
	pushConnect(t, c, srv)
	waitConnected(t, ch)
	first := PushService{JID: "push.example.net", Node: "n1"}
	if err := c.EnablePush(context.Background(), first); err != nil {
		t.Fatal(err)
	}
	srv.mu.Lock()
	fail = true
	srv.mu.Unlock()
	err := c.EnablePush(context.Background(), PushService{JID: "push.example.net", Node: "n2"})
	var se *StanzaError
	if !errors.As(err, &se) {
		t.Fatalf("EnablePush: %v, want *StanzaError", err)
	}
	c.mu.Lock()
	got := c.push
	c.mu.Unlock()
	if got == nil || got.JID != first.JID || got.Node != first.Node {
		t.Fatalf("stored push %+v, want unchanged %+v", got, first)
	}

	c2, err := New(testConfig())
	if err != nil {
		t.Fatal(err)
	}
	if err := c2.EnablePush(context.Background(), first); !errors.Is(err, ErrNotConnected) {
		t.Fatalf("EnablePush not connected: %v, want ErrNotConnected", err)
	}
	if err := c2.EnablePush(context.Background(), PushService{JID: "@@"}); err == nil {
		t.Fatal("EnablePush: want an error for a bad JID")
	}
}

func TestXEP0357_5_ReenableNewSession(t *testing.T) {
	t.Parallel()
	srv := newSMServer(t)
	enables := make(chan string, 4)
	srv.iq = func(inner string) (string, string) {
		switch {
		case strings.Contains(inner, "disco#info"):
			return "result", ownDisco(nsPush)
		case strings.Contains(inner, "<enable"):
			enables <- inner
			return "result", ""
		}
		return "", ""
	}
	c, ch := smClient(t, testConfig(), srv)
	pushConnect(t, c, srv)
	waitConnected(t, ch)
	p := PushService{JID: "push.example.net", Node: "n1"}
	if err := c.EnablePush(context.Background(), p); err != nil {
		t.Fatal(err)
	}
	srv.until(t, "iq")
	<-enables

	els, _ := resumeAfterDrop(t, c, ch, srv)
	if hasElement(els, "iq") {
		t.Fatalf("an IQ sent on a resumed stream: %v", names(els))
	}
	select {
	case inner := <-enables:
		t.Fatalf("push re-enabled on a resume: %q", inner)
	case <-time.After(200 * time.Millisecond):
	}

	srv.mu.Lock()
	srv.failResume = true
	srv.mu.Unlock()
	srv.drop()
	evs := waitConnected(t, ch)
	if sc := evs[len(evs)-1].(StateChanged); sc.Resumed {
		t.Fatalf("got %+v, want a new session", sc)
	}
	select {
	case inner := <-enables:
		if !strings.Contains(inner, `jid="push.example.net"`) || !strings.Contains(inner, `node="n1"`) {
			t.Fatalf("re-enable payload %q", inner)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no re-enable on a new session")
	}
}

func TestXEP0357_6_Disable(t *testing.T) {
	t.Parallel()
	srv := newSMServer(t)
	enables := make(chan string, 4)
	disables := make(chan string, 4)
	srv.iq = func(inner string) (string, string) {
		switch {
		case strings.Contains(inner, "disco#info"):
			return "result", ownDisco(nsPush)
		case strings.Contains(inner, "<disable"):
			disables <- inner
			return "result", ""
		case strings.Contains(inner, "<enable"):
			enables <- inner
			return "result", ""
		}
		return "", ""
	}
	c, ch := smClient(t, testConfig(), srv)
	pushConnect(t, c, srv)
	waitConnected(t, ch)
	p := PushService{JID: "push.example.net", Node: "n1"}
	if err := c.EnablePush(context.Background(), p); err != nil {
		t.Fatal(err)
	}
	<-enables

	if err := c.DisablePush(context.Background(), "push.example.net", ""); err != nil {
		t.Fatal(err)
	}
	inner := <-disables
	if !strings.Contains(inner, `<disable xmlns="urn:xmpp:push:0"`) || !strings.Contains(inner, `jid="push.example.net"`) ||
		strings.Contains(inner, "node=") {
		t.Fatalf("disable payload %q, want the jid only, no node", inner)
	}

	srv.mu.Lock()
	srv.failResume = true
	srv.mu.Unlock()
	srv.drop()
	waitConnected(t, ch)
	select {
	case inner := <-enables:
		t.Fatalf("enable sent after disable: %q", inner)
	case <-time.After(500 * time.Millisecond):
	}
}

func TestXEP0357_6_DisableNode(t *testing.T) {
	t.Parallel()
	srv := newSMServer(t)
	enables := make(chan string, 4)
	disables := make(chan string, 4)
	srv.iq = func(inner string) (string, string) {
		switch {
		case strings.Contains(inner, "disco#info"):
			return "result", ownDisco(nsPush)
		case strings.Contains(inner, "<disable"):
			disables <- inner
			return "result", ""
		case strings.Contains(inner, "<enable"):
			enables <- inner
			return "result", ""
		}
		return "", ""
	}
	c, ch := smClient(t, testConfig(), srv)
	pushConnect(t, c, srv)
	waitConnected(t, ch)
	p := PushService{JID: "push.example.net", Node: "n1"}
	if err := c.EnablePush(context.Background(), p); err != nil {
		t.Fatal(err)
	}
	<-enables

	if err := c.DisablePush(context.Background(), "push.example.net", "other"); err != nil {
		t.Fatal(err)
	}
	inner := <-disables
	if !strings.Contains(inner, `node="other"`) {
		t.Fatalf("disable payload %q, want node=other", inner)
	}
	c.mu.Lock()
	got := c.push
	c.mu.Unlock()
	if got == nil || got.JID != p.JID || got.Node != p.Node {
		t.Fatalf("stored push %+v, want unchanged %+v", got, p)
	}
}
