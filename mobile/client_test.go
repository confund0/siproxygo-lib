// SPDX-License-Identifier: AGPL-3.0-only

package mobile

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/confund0/siproxygo-lib"
	"github.com/confund0/siproxygo-lib/boltstore"
)

func waitTerminalState(t *testing.T, l *fakeListener, timeout time.Duration) stateEvent {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		l.mu.Lock()
		for _, e := range l.events {
			if e.kind != "state" {
				continue
			}
			var se stateEvent
			if err := json.Unmarshal([]byte(e.json), &se); err != nil {
				l.mu.Unlock()
				t.Fatalf("unmarshal state event %q: %v", e.json, err)
			}
			if se.State != "connecting" {
				l.mu.Unlock()
				return se
			}
		}
		l.mu.Unlock()
		if time.Now().After(deadline) {
			t.Fatalf("no terminal %q event within %v", "state", timeout)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestStartAfterStop_WaitsForStoreClose(t *testing.T) {
	storePath := filepath.Join(t.TempDir(), "restart.bolt")
	cfgJSON := fmt.Sprintf(
		`{"jid":"alice@localhost/test","password":"p","storePath":%q,"storeKey":%q}`,
		storePath, validKey(),
	)
	noDial := func(ctx context.Context, _ string) (net.Conn, error) {
		return nil, errors.New("test: no dial")
	}

	l1 := &fakeListener{}
	c1, err := NewClient(cfgJSON, l1)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}

	c1.testDial = noDial
	c1.Start()
	st := waitTerminalState(t, l1, 2*time.Second)
	if st.State != "failed" {
		t.Fatalf("first Start: state = %q, want failed", st.State)
	}
	c1.Stop()

	l2 := &fakeListener{}
	c2, err := NewClient(cfgJSON, l2)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	c2.testDial = noDial
	c2.Start()
	defer c2.Stop()
	st2 := waitTerminalState(t, l2, 2*time.Second)

	if st2.Error != nil && st2.Error.Code == "store" {
		t.Fatalf("second Start: got a store lock error: %v", st2.Error)
	}
}

func TestBTBVTrust(t *testing.T) {
	cases := []struct {
		name string
		devs []bisat.Device
		want bisat.Trust
	}{
		{"no devices", nil, bisat.TrustTrusted},
		{"trusted only", []bisat.Device{{Trust: bisat.TrustTrusted}}, bisat.TrustTrusted},
		{"undecided and untrusted", []bisat.Device{{Trust: bisat.TrustUndecided}, {Trust: bisat.TrustUntrusted}}, bisat.TrustTrusted},
		{"verified", []bisat.Device{{Trust: bisat.TrustVerified}}, bisat.TrustUndecided},
		{"trusted and verified inactive", []bisat.Device{{Trust: bisat.TrustTrusted}, {Trust: bisat.TrustVerified, Active: false}}, bisat.TrustUndecided},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := btbvTrust(c.devs); got != c.want {
				t.Fatalf("btbvTrust(%+v) = %v, want %v", c.devs, got, c.want)
			}
		})
	}
}

func TestTrustHook_BTBVOff(t *testing.T) {
	var core *bisat.Client
	off := (&Client{cfg: parsedConfig{btbv: false}}).trustHook(&core)
	if off != nil {
		t.Fatalf("btbv off: trustHook is not nil, want nil")
	}
	on := (&Client{cfg: parsedConfig{btbv: true}}).trustHook(&core)
	if on == nil {
		t.Fatalf("btbv on: trustHook = nil, want a hook")
	}
}

func TestForwardCoreEvent_DeliversTrailingEventsOfItsOwnStop(t *testing.T) {
	l := &fakeListener{}
	c := &Client{l: l}
	c.startGen = 1

	var core *bisat.Client
	c.forwardCoreEvent(1, &core, bisat.StateChanged{State: bisat.StateDisconnected})
	if n := len(l.events); n != 1 {
		t.Fatalf("got %d events, want 1 (the trailing event of this Stop)", n)
	}
}

func TestForwardCoreEvent_DropsOnceANewStartSupersedesIt(t *testing.T) {
	l := &fakeListener{}
	c := &Client{l: l}
	c.startGen = 1

	var core *bisat.Client
	c.forwardCoreEvent(1, &core, bisat.StateChanged{State: bisat.StateConnected})
	if n := len(l.events); n != 1 {
		t.Fatalf("current startGen: got %d events, want 1", n)
	}

	c.mu.Lock()
	c.startGen = 2
	c.mu.Unlock()

	c.forwardCoreEvent(1, &core, bisat.StateChanged{State: bisat.StateDisconnected})
	if n := len(l.events); n != 1 {
		t.Fatalf("stale startGen: got %d events, want still 1 (the event must be dropped)", n)
	}
}

func TestStartWork_StaleGenDispose_ReleasesStoreAndClosesTrace(t *testing.T) {
	storePath := filepath.Join(t.TempDir(), "stale.bolt")
	tracePath := filepath.Join(t.TempDir(), "trace.log")
	cfgJSON := fmt.Sprintf(
		`{"jid":"alice@localhost/test","password":"p","storePath":%q,"storeKey":%q,"stanzaTracePath":%q}`,
		storePath, validKey(), tracePath,
	)
	l := &fakeListener{}
	c, err := NewClient(cfgJSON, l)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}

	c.gen = 1
	c.startGen = 1
	var tw *traceWriter
	c.testTraceOpened = func(w *traceWriter) {
		tw = w
		c.mu.Lock()
		c.gen++
		c.mu.Unlock()
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		c.startWork(1, 1, nil)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("startWork did not return: the stale-gen branch hung")
	}

	store, err := boltstore.Open(storePath)
	if err != nil {
		t.Fatalf("store still locked after the stale-gen dispose: %v", err)
	}
	store.Close()

	if tw == nil {
		t.Fatal("testTraceOpened was never called: no traceWriter to probe")
	}
	if _, err := tw.Write([]byte("probe\n")); err != errTraceClosed {
		t.Fatalf("probe Write after the stale-gen dispose: err = %v, want errTraceClosed (the trace file was not closed)", err)
	}
}

func TestStartWork_StopDuringCloseWait_NoStoreOpen(t *testing.T) {
	storePath := filepath.Join(t.TempDir(), "deleted.bolt")
	cfgJSON := fmt.Sprintf(
		`{"jid":"alice@localhost/test","password":"p","storePath":%q,"storeKey":%q}`,
		storePath, validKey(),
	)
	c, err := NewClient(cfgJSON, &fakeListener{})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	c.testDial = func(ctx context.Context, _ string) (net.Conn, error) { return nil, errors.New("test: no dial") }
	c.running, c.gen, c.startGen = true, 1, 1
	waitClosing := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		c.startWork(1, 1, waitClosing)
	}()
	c.Stop()
	close(waitClosing)
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("startWork did not return")
	}
	if _, err := os.Stat(storePath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("store file after Stop: stat err = %v, want not exist", err)
	}
}

func TestStartWork_NewFailure_ClosesTrace(t *testing.T) {
	storePath := filepath.Join(t.TempDir(), "newfail.bolt")
	tracePath := filepath.Join(t.TempDir(), "trace.log")
	cfgJSON := fmt.Sprintf(
		`{"jid":"alice@localhost/test","password":"p","storePath":%q,"storeKey":%q,"stanzaTracePath":%q}`,
		storePath, validKey(), tracePath,
	)
	l := &fakeListener{}
	c, err := NewClient(cfgJSON, l)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}

	c.cfg.password = ""
	var tw *traceWriter
	c.testTraceOpened = func(w *traceWriter) { tw = w }

	done := make(chan struct{})
	go func() {
		defer close(done)
		c.startWork(c.gen, c.startGen, nil)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("startWork did not return")
	}

	if tw == nil {
		t.Fatal("testTraceOpened was never called: no traceWriter to probe")
	}
	if _, err := tw.Write([]byte("probe\n")); err != errTraceClosed {
		t.Fatalf("probe Write after a bisat.New failure: err = %v, want errTraceClosed (the trace file was not closed)", err)
	}
}

func TestStartWork_BadDeviceLabel_Fails(t *testing.T) {
	storePath := filepath.Join(t.TempDir(), "badlabel.bolt")
	cfgJSON := fmt.Sprintf(
		`{"jid":"alice@localhost/test","password":"p","storePath":%q,"storeKey":%q,"deviceLabel":%q}`,
		storePath, validKey(), strings.Repeat("a", 53),
	)
	l := &fakeListener{}
	c, err := NewClient(cfgJSON, l)
	if err != nil {
		t.Fatalf("NewClient: %v, want it to pass through and fail later", err)
	}
	c.Start()
	st := waitTerminalState(t, l, 2*time.Second)
	if st.State != "failed" {
		t.Fatalf("state = %q, want failed", st.State)
	}
	if st.Error == nil || st.Error.Code != "invalidArgument" {
		t.Fatalf("error = %+v, want code invalidArgument", st.Error)
	}
}

func TestStop_ClosesTraceWriter(t *testing.T) {
	noDial := func(ctx context.Context, _ string) (net.Conn, error) {
		return nil, errors.New("test: no dial")
	}
	storePath := filepath.Join(t.TempDir(), "stop.bolt")
	tracePath := filepath.Join(t.TempDir(), "trace.log")
	cfgJSON := fmt.Sprintf(
		`{"jid":"alice@localhost/test","password":"p","storePath":%q,"storeKey":%q,"stanzaTracePath":%q}`,
		storePath, validKey(), tracePath,
	)
	l := &fakeListener{}
	c, err := NewClient(cfgJSON, l)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	c.testDial = noDial
	c.Start()
	waitTerminalState(t, l, 2*time.Second)

	c.mu.Lock()
	tw := c.trace
	c.mu.Unlock()
	if tw == nil {
		t.Fatal("c.trace is nil, want a traceWriter open (stanzaTracePath is set)")
	}

	c.Stop()

	deadline := time.Now().Add(2 * time.Second)
	var lastErr error
	for {
		_, lastErr = tw.Write([]byte("probe\n"))
		if lastErr == errTraceClosed {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("tw not closed within 2s after Stop; last probe err = %v", lastErr)
		}
		time.Sleep(5 * time.Millisecond)
	}
}
