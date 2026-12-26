// SPDX-License-Identifier: AGPL-3.0-only

package bisat

import (
	"context"
	"encoding/xml"
	"testing"
	"time"
)

const csiFeature = `<csi xmlns='urn:xmpp:csi:0'/>`

func noElement(t *testing.T, srv *smServer, why string) {
	t.Helper()
	select {
	case el := <-srv.got:
		t.Fatalf("unexpected <%s/> %s", el.Name.Local, why)
	case <-time.After(200 * time.Millisecond):
	}
}

func TestXEP0352_5_OnlyIndication(t *testing.T) {
	t.Parallel()
	srv := newSMServer(t)
	srv.features = csiFeature
	c, ch := smClient(t, testConfig(), srv)
	smConnect(t, c, srv)
	waitConnected(t, ch)
	srv.mu.Lock()
	h := srv.h
	srv.mu.Unlock()
	c.SetActive(false)
	els := srv.until(t, "inactive")
	if len(els) != 1 || els[0].Name != (xml.Name{Space: nsCSI, Local: "inactive"}) {
		t.Fatalf("got %v, want one <inactive xmlns='urn:xmpp:csi:0'/>", names(els))
	}
	srv.mu.Lock()
	defer srv.mu.Unlock()
	if srv.h != h {
		t.Fatalf("h %d -> %d, csi must not be an SM stanza", h, srv.h)
	}
}

func TestXEP0352_4_2_InactiveActive(t *testing.T) {
	t.Parallel()
	srv := newSMServer(t)
	srv.features = csiFeature
	c, ch := smClient(t, testConfig(), srv)
	smConnect(t, c, srv)
	waitConnected(t, ch)
	c.SetActive(false)
	srv.until(t, "inactive")
	c.SetActive(true)
	els := srv.until(t, "active")
	if els[len(els)-1].Name != (xml.Name{Space: nsCSI, Local: "active"}) {
		t.Fatalf("got %v, want <active xmlns='urn:xmpp:csi:0'/>", names(els))
	}
	c.SetActive(true)
	noElement(t, srv, "after a repeated SetActive(true)")
}

func TestXEP0352_4_1_NoFeatureNoSend(t *testing.T) {
	t.Parallel()
	srv := newSMServer(t)
	c, ch := smClient(t, testConfig(), srv)
	smConnect(t, c, srv)
	waitConnected(t, ch)
	c.SetActive(false)
	noElement(t, srv, "with no csi feature")
}

func TestXEP0352_4_2_BeforeConnect(t *testing.T) {
	t.Parallel()
	srv := newSMServer(t)
	srv.features = csiFeature
	c, ch := smClient(t, testConfig(), srv)
	c.SetActive(false)
	if err := c.Connect(context.Background()); err != nil {
		t.Fatal(err)
	}
	els := srv.until(t, "inactive")
	last := len(els) - 1
	if els[last].Name.Local != "inactive" || !hasElement(els[:last], "presence") {
		t.Fatalf("got %v, want the initial presence, then inactive", names(els))
	}
	srv.until(t, "iq")
	srv.until(t, "iq")
	waitConnected(t, ch)
}

func TestXEP0352_5_2_InactiveAfterResume(t *testing.T) {
	t.Parallel()
	srv := newSMServer(t)
	srv.features = csiFeature
	c, ch := smClient(t, testConfig(), srv)
	smConnect(t, c, srv)
	waitConnected(t, ch)
	c.SetActive(false)
	srv.until(t, "inactive")
	waitFor(t, "chat init ok", func() bool {
		c.mu.Lock()
		defer c.mu.Unlock()
		return c.chatInitOK
	})
	srv.drop()
	els := srv.until(t, "inactive")
	if els[0].Name.Local != "resume" || els[len(els)-1].Name.Local != "inactive" {
		t.Fatalf("got %v, want resume then inactive", names(els))
	}
	evs := waitConnected(t, ch)
	if sc := evs[len(evs)-1].(StateChanged); !sc.Resumed {
		t.Fatalf("got %+v, want Resumed", sc)
	}
}

func TestXEP0352_5_2_InactiveNewSession(t *testing.T) {
	t.Parallel()
	srv := newSMServer(t)
	srv.features = csiFeature
	c, ch := smClient(t, testConfig(), srv)
	smConnect(t, c, srv)
	waitConnected(t, ch)
	c.SetActive(false)
	srv.until(t, "inactive")
	waitFor(t, "chat init ok", func() bool {
		c.mu.Lock()
		defer c.mu.Unlock()
		return c.chatInitOK
	})
	srv.mu.Lock()
	srv.failResume = true
	srv.mu.Unlock()
	srv.drop()
	evs := waitConnected(t, ch)
	if sc := evs[len(evs)-1].(StateChanged); sc.Resumed {
		t.Fatalf("got %+v, want a new session", sc)
	}
	els := srv.until(t, "inactive")
	if els[0].Name.Local != "resume" || !hasElement(els, "presence") {
		t.Fatalf("got %v, want resume, a new session with presence, then inactive", names(els))
	}
}
