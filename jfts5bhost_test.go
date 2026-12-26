// SPDX-License-Identifier: AGPL-3.0-only

package bisat

import (
	"context"
	"io"
	"net"
	"net/netip"
	"runtime"
	"strconv"
	"testing"
	"time"

	"github.com/confund0/siproxygo-lib/internal/jingle"
	"github.com/confund0/siproxygo-lib/internal/s5b"
)

func newTestS5BHost(t *testing.T, dst string, skip []jingle.S5BCandidate) (*Client, *s5bHost, *xfer) {
	t.Helper()
	c, err := New(testConfig())
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	c.s5bAddrs = func() ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
	}
	x := &xfer{sid: "sid-" + t.Name()}

	c.mu.Lock()
	h := c.s5bListen(x, dst, skip)
	c.mu.Unlock()
	if h == nil {
		t.Fatal("s5bListen() = nil")
	}
	t.Cleanup(func() {
		c.mu.Lock()
		h.close(nil)
		c.mu.Unlock()
	})
	return c, h, x
}

func dialCandidate(t *testing.T, cand jingle.S5BCandidate) net.Conn {
	t.Helper()
	conn, err := net.Dial("tcp", net.JoinHostPort(cand.Host, cand.Port))
	if err != nil {
		t.Fatalf("dial %s:%s: %v", cand.Host, cand.Port, err)
	}
	return conn
}

func waitHostConn(t *testing.T, c *Client, h *s5bHost, cid string) net.Conn {
	t.Helper()
	deadline := time.Now().Add(1 * time.Second)
	for time.Now().Before(deadline) {
		c.mu.Lock()
		conn := h.conns[cid]
		c.mu.Unlock()
		if conn != nil {
			return conn
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("h.conns[cid] not set within 1s")
	return nil
}

func waitShaking(t *testing.T, c *Client, h *s5bHost, want int) {
	t.Helper()
	deadline := time.Now().Add(1 * time.Second)
	for time.Now().Before(deadline) {
		c.mu.Lock()
		n := h.shaking
		c.mu.Unlock()
		if n >= want {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("h.shaking did not reach %d within 1s", want)
}

func waitShakingDone(t *testing.T, c *Client, h *s5bHost) {
	t.Helper()
	deadline := time.Now().Add(1 * time.Second)
	for time.Now().Before(deadline) {
		c.mu.Lock()
		n := h.shaking
		c.mu.Unlock()
		if n == 0 {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("h.shaking did not return to 0 within 1s")
}

func TestXEP0260_2_1_HostHandshake(t *testing.T) {
	t.Parallel()
	dst := "deadbeef"
	c, h, _ := newTestS5BHost(t, dst, nil)

	cands := h.candidates(c.jid)
	if len(cands) != 1 {
		t.Fatalf("candidates() = %d entries, want 1", len(cands))
	}
	cand := cands[0]
	wantPriority := strconv.FormatUint(uint64(126<<16+65535), 10)
	if cand.Type != "direct" || cand.JID != c.jid.String() || cand.Priority != wantPriority {
		t.Errorf("candidates()[0] = %+v, want type direct, jid %s, priority %s", cand, c.jid, wantPriority)
	}

	conn := dialCandidate(t, cand)
	defer conn.Close()
	if err := s5b.Connect(context.Background(), conn, dst); err != nil {
		t.Fatalf("Connect: %v", err)
	}
	waitHostConn(t, c, h, cand.CID)
}

func TestXEP0065_5_3_2_HostWrongDst(t *testing.T) {
	t.Parallel()
	c, h, _ := newTestS5BHost(t, "deadbeef", nil)
	cand := h.candidates(c.jid)[0]

	conn := dialCandidate(t, cand)
	defer conn.Close()
	if err := s5b.Connect(context.Background(), conn, "wrongdst"); err == nil {
		t.Fatal("Connect() = nil, want an error (REP 4)")
	}

	waitShakingDone(t, c, h)
	c.mu.Lock()
	_, ok := h.conns[cand.CID]
	c.mu.Unlock()
	if ok {
		t.Error("h.conns has an entry for the wrong-dst socket")
	}
}

func TestXEP0065_10_1_HostOneTarget(t *testing.T) {
	t.Parallel()
	dst := "deadbeef"
	c, h, _ := newTestS5BHost(t, dst, nil)
	cand := h.candidates(c.jid)[0]

	conn1 := dialCandidate(t, cand)
	defer conn1.Close()
	if err := s5b.Connect(context.Background(), conn1, dst); err != nil {
		t.Fatalf("first Connect: %v", err)
	}
	waitHostConn(t, c, h, cand.CID)

	conn2 := dialCandidate(t, cand)
	defer conn2.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := s5b.Connect(ctx, conn2, dst); err == nil {
		t.Fatal("second Connect() = nil, want an error (refused)")
	}

	c.mu.Lock()
	_, ok := h.conns[cand.CID]
	c.mu.Unlock()
	if !ok {
		t.Error("h.conns lost the first socket after a refused second connect")
	}
}

func TestXEP0065_10_1_HostHandshakeTimeout(t *testing.T) {

	old := s5bDialTimeout
	s5bDialTimeout = 20 * time.Millisecond
	t.Cleanup(func() { s5bDialTimeout = old })

	dst := "deadbeef"
	c, h, _ := newTestS5BHost(t, dst, nil)
	cand := h.candidates(c.jid)[0]

	conn := dialCandidate(t, cand)
	defer conn.Close()
	waitShaking(t, c, h, 1)
	waitShakingDone(t, c, h)

	conn.SetReadDeadline(time.Now().Add(1 * time.Second))
	if _, err := conn.Read(make([]byte, 1)); err != io.EOF {
		t.Errorf("socket read after the handshake timeout = %v, want io.EOF", err)
	}

	conn2 := dialCandidate(t, cand)
	defer conn2.Close()
	if err := s5b.Connect(context.Background(), conn2, dst); err != nil {
		t.Fatalf("Connect after the timeout freed the slot: %v", err)
	}
}

func TestXEP0065_10_1_HostBusyCap(t *testing.T) {

	old := s5bDialTimeout
	s5bDialTimeout = 5 * time.Second
	t.Cleanup(func() { s5bDialTimeout = old })

	dst := "deadbeef"
	c, h, _ := newTestS5BHost(t, dst, nil)
	cand := h.candidates(c.jid)[0]

	for i := 0; i < s5bMaxHandshakes; i++ {
		conn := dialCandidate(t, cand)
		defer conn.Close()
	}
	waitShaking(t, c, h, s5bMaxHandshakes)

	fifth := dialCandidate(t, cand)
	defer fifth.Close()
	fifth.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
	if _, err := fifth.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("5th socket read = %v, want io.EOF (closed at once, busy)", err)
	}
}

func TestXEP0260_2_2_HostSkipsOffered(t *testing.T) {
	t.Parallel()
	skip := []jingle.S5BCandidate{{Host: "127.0.0.1", Port: "5555"}}
	if !s5bSkipped(skip, "127.0.0.1", "5555") {
		t.Error("s5bSkipped() = false, want true for a matching host:port")
	}
	if s5bSkipped(skip, "127.0.0.1", "5556") {
		t.Error("s5bSkipped() = true, want false for a different port")
	}
	if s5bSkipped(nil, "127.0.0.1", "5555") {
		t.Error("s5bSkipped(nil, ...) = true, want false")
	}

	v6skip := []jingle.S5BCandidate{{Host: "2001:db8::1", Port: "5555"}}
	if !s5bSkipped(v6skip, "2001:0db8:0000:0000:0000:0000:0000:0001", "5555") {
		t.Error("s5bSkipped() = false, want true for the same IPv6 address in another text form")
	}
}

func TestXEP0260_2_6_HostCloseInflight(t *testing.T) {
	t.Parallel()
	c, h, _ := newTestS5BHost(t, "deadbeef", nil)
	cand := h.candidates(c.jid)[0]

	conn := dialCandidate(t, cand)
	defer conn.Close()
	waitShaking(t, c, h, 1)

	c.mu.Lock()
	h.close(nil)
	c.mu.Unlock()

	conn.SetReadDeadline(time.Now().Add(1 * time.Second))
	if _, err := conn.Read(make([]byte, 1)); err != io.EOF {
		t.Errorf("peer read after close(nil) on an in-flight socket = %v, want io.EOF", err)
	}
}

func TestXEP0260_2_6_HostClose(t *testing.T) {
	t.Parallel()
	dst := "deadbeef"
	c, h, _ := newTestS5BHost(t, dst, nil)
	cand := h.candidates(c.jid)[0]

	conn := dialCandidate(t, cand)
	defer conn.Close()
	if err := s5b.Connect(context.Background(), conn, dst); err != nil {
		t.Fatalf("Connect: %v", err)
	}
	kept := waitHostConn(t, c, h, cand.CID)

	c.mu.Lock()
	h.close(kept)
	closedFlag := h.closed
	_, stillThere := h.conns[cand.CID]
	c.mu.Unlock()
	if !closedFlag {
		t.Error("close() did not set h.closed")
	}
	if !stillThere {
		t.Error("close(keep) removed the kept socket from h.conns")
	}

	if _, err := net.DialTimeout("tcp", net.JoinHostPort(cand.Host, cand.Port), 200*time.Millisecond); err == nil {
		t.Error("dial after close() succeeded, want the listener closed")
	}

	c.mu.Lock()
	h.close(nil)
	_, stillThere2 := h.conns[cand.CID]
	c.mu.Unlock()
	if stillThere2 {
		t.Error("close(nil) left a socket in h.conns")
	}
	conn.SetReadDeadline(time.Now().Add(1 * time.Second))
	_, err := conn.Read(make([]byte, 1))

	runtime.KeepAlive(kept)
	if err != io.EOF {
		t.Errorf("peer read after close(nil) = %v, want io.EOF", err)
	}
}
