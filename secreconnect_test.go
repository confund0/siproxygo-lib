// SPDX-License-Identifier: AGPL-3.0-only

package bisat

import (
	"context"
	"strings"
	"testing"
	"time"
)

func TestSec_Reconnect_DropAfterBindBacksOff(t *testing.T) {
	t.Parallel()
	s := newRetryStub(t)
	s.c.shortSession = time.Hour
	s.delay = 0
	peer := s.connect(t)
	for want := 1; want <= 3; want++ {
		sess, p := s.session(t)
		s.res <- openResult{sess: sess}
		peer.Close()
		s.wantStates(t, StateDisconnected, StateConnecting, StateConnected)
		s.wantN(t, want)
		s.waitOpen(t)
		peer = p
	}
	if !strings.Contains(s.log.String(), "event=retry_carry") {
		t.Fatal("log has no retry_carry event")
	}
}

func TestSec_Reconnect_LongSessionResets(t *testing.T) {
	t.Parallel()
	s := newRetryStub(t)
	s.c.shortSession = time.Hour
	s.delay = 0
	peer := s.connect(t)
	sess, p := s.session(t)
	s.res <- openResult{sess: sess}
	peer.Close()
	s.wantStates(t, StateDisconnected, StateConnecting, StateConnected)
	s.wantN(t, 1)
	s.waitOpen(t)
	peer = p

	s.c.mu.Lock()
	s.c.upAt = time.Now().Add(-2 * time.Hour)
	s.c.mu.Unlock()

	sess2, _ := s.session(t)
	s.res <- openResult{sess: sess2}
	peer.Close()
	s.wantN(t, 0)
	if !strings.Contains(s.log.String(), "event=retry_reset") {
		t.Fatal("log has no retry_reset event")
	}
}

func TestSec_Reconnect_RedirectWaits(t *testing.T) {
	t.Parallel()
	s := newRetryStub(t)
	s.c.shortSession = time.Hour
	s.delay = time.Hour
	peer := s.connect(t)
	go func() {
		peer.Write([]byte(`<error xmlns='http://etherx.jabber.org/streams'>` +
			`<see-other-host xmlns="urn:ietf:params:xml:ns:xmpp-streams">[::1]:5223</see-other-host></error>`))
		peer.Close()
	}()
	s.wantStates(t, StateDisconnected)
	s.wantN(t, 1)
	s.quiet(t, 300*time.Millisecond)
	s.c.NetworkChanged(true)
	if tg := s.waitOpen(t); tg.addr != "[::1]:5223" {
		t.Fatalf("target %q, want [::1]:5223", tg.addr)
	}
	if !strings.Contains(s.log.String(), "event=redirect_wait") {
		t.Fatal("log has no redirect_wait event")
	}
}

func TestSec_Reconnect_ConnectAtOnce(t *testing.T) {
	t.Parallel()
	s := newRetryStub(t)
	s.c.shortSession = time.Hour
	s.delay = time.Hour
	peer1 := s.connect(t)
	peer1.Close()
	s.wantStates(t, StateDisconnected)
	s.wantN(t, 1)
	sess2, _ := s.session(t)
	s.res <- openResult{sess: sess2}
	if err := s.c.Connect(context.Background()); err != nil {
		t.Fatalf("Connect during the wait: %v", err)
	}
	s.waitOpen(t)
	s.wantStates(t, StateConnecting, StateConnected)
}
