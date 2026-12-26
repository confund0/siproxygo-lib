// SPDX-License-Identifier: AGPL-3.0-only

package s5btest

import (
	"io"
	"net"
	"sync"
	"testing"
	"time"
)

type Host struct {
	Addr string

	rep   int
	reqCh chan request

	mu        sync.Mutex
	conn      net.Conn
	connReady chan struct{}
	readyOnce sync.Once
}

type request struct {
	dst  string
	port int
}

func Start(t testing.TB, rep int) *Host {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("s5btest: listen: %v", err)
	}
	h := &Host{
		Addr:      ln.Addr().String(),
		rep:       rep,
		reqCh:     make(chan request, 1),
		connReady: make(chan struct{}),
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go h.serve(conn)
		}
	}()
	t.Cleanup(func() {
		ln.Close()
		h.mu.Lock()
		conn := h.conn
		h.mu.Unlock()
		if conn != nil {
			conn.Close()
		}
		<-done
	})
	return h
}

func (h *Host) serve(conn net.Conn) {
	h.mu.Lock()
	h.conn = conn
	h.mu.Unlock()
	h.readyOnce.Do(func() { close(h.connReady) })

	greeting := make([]byte, 2)
	if _, err := io.ReadFull(conn, greeting); err != nil {
		return
	}
	methods := make([]byte, int(greeting[1]))
	if _, err := io.ReadFull(conn, methods); err != nil {
		return
	}
	if _, err := conn.Write([]byte{5, 0}); err != nil {
		return
	}

	hdr := make([]byte, 4)
	if _, err := io.ReadFull(conn, hdr); err != nil {
		return
	}
	lb := make([]byte, 1)
	if _, err := io.ReadFull(conn, lb); err != nil {
		return
	}
	nb := make([]byte, int(lb[0]))
	if _, err := io.ReadFull(conn, nb); err != nil {
		return
	}
	portB := make([]byte, 2)
	if _, err := io.ReadFull(conn, portB); err != nil {
		return
	}
	port := int(portB[0])<<8 | int(portB[1])
	h.reqCh <- request{dst: string(nb), port: port}

	if h.rep < 0 {
		return
	}
	reply := []byte{5, byte(h.rep), 0, 3, lb[0]}
	reply = append(reply, nb...)
	reply = append(reply, 0, 0)
	conn.Write(reply)
}

func (h *Host) Request(t testing.TB) (dst string, port int) {
	t.Helper()
	select {
	case r := <-h.reqCh:
		return r.dst, r.port
	case <-time.After(5 * time.Second):
		t.Fatal("s5btest: no CONNECT request within 5s")
		return "", 0
	}
}

func (h *Host) getConn(t testing.TB) net.Conn {
	t.Helper()
	select {
	case <-h.connReady:
	case <-time.After(5 * time.Second):
		t.Fatal("s5btest: no connection within 5s")
		return nil
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.conn
}

func (h *Host) Write(t testing.TB, b []byte) {
	t.Helper()
	if _, err := h.getConn(t).Write(b); err != nil {
		t.Fatalf("s5btest: write: %v", err)
	}
}

func (h *Host) Read(t testing.TB, n int) []byte {
	t.Helper()
	c := h.getConn(t)
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, n)
	if _, err := io.ReadFull(c, buf); err != nil {
		t.Fatalf("s5btest: read: %v", err)
	}
	c.SetReadDeadline(time.Time{})
	return buf
}

func (h *Host) CloseConn(t testing.TB) {
	t.Helper()
	h.getConn(t).Close()
}

func (h *Host) WaitClosed(t testing.TB) {
	t.Helper()
	c := h.getConn(t)
	done := make(chan struct{})
	go func() {
		defer close(done)
		io.Copy(io.Discard, c)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("s5btest: client did not close within 5s")
	}
}
