// SPDX-License-Identifier: AGPL-3.0-only

package bisat

import (
	"io"
	"net"
	"sync"
	"testing"
	"time"
)

type bufConn struct {
	net.Conn
	mu     sync.Mutex
	q      [][]byte
	closed bool
	err    error
	wake   chan struct{}
	done   chan struct{}
	once   sync.Once
}

func newBufConn(c net.Conn) *bufConn {
	b := &bufConn{Conn: c, wake: make(chan struct{}, 1), done: make(chan struct{})}
	go b.pump()
	return b
}

func (b *bufConn) Write(p []byte) (int, error) {
	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		return 0, net.ErrClosed
	}
	if b.err != nil {
		err := b.err
		b.mu.Unlock()
		return 0, err
	}
	cp := make([]byte, len(p))
	copy(cp, p)
	b.q = append(b.q, cp)
	b.mu.Unlock()
	select {
	case b.wake <- struct{}{}:
	default:
	}
	return len(p), nil
}

func (b *bufConn) pump() {
	for {
		select {
		case <-b.wake:
		case <-b.done:
			return
		}
		b.mu.Lock()
		q := b.q
		b.q = nil
		b.mu.Unlock()
		for _, p := range q {
			if _, err := b.Conn.Write(p); err != nil {
				b.mu.Lock()
				b.err = err
				b.mu.Unlock()
				return
			}
		}
	}
}

func (b *bufConn) Close() error {
	var err error
	b.once.Do(func() {
		b.mu.Lock()
		b.closed = true
		b.mu.Unlock()
		close(b.done)
		err = b.Conn.Close()
	})
	return err
}

func TestBufConn_WriteNoWait(t *testing.T) {
	p1, p2 := net.Pipe()
	defer p1.Close()
	defer p2.Close()
	b := newBufConn(p1)
	defer b.Close()

	done := make(chan struct{})
	go func() {
		defer close(done)
		for _, s := range []string{"a", "b", "c"} {
			if _, err := b.Write([]byte(s)); err != nil {
				t.Errorf("write %q: %v", s, err)
			}
		}
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("writes blocked with nobody reading")
	}

	if err := p2.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 3)
	if _, err := io.ReadFull(p2, buf); err != nil {
		t.Fatal(err)
	}
	if got := string(buf); got != "abc" {
		t.Fatalf("peer read %q, want abc", got)
	}
}

func TestBufConn_CloseNoWait(t *testing.T) {
	p1, p2 := net.Pipe()
	defer p2.Close()
	b := newBufConn(p1)

	if _, err := b.Write([]byte("x")); err != nil {
		t.Fatal(err)
	}

	time.Sleep(10 * time.Millisecond)

	closeDone := make(chan struct{})
	go func() {
		defer close(closeDone)
		if err := b.Close(); err != nil {
			t.Errorf("Close: %v", err)
		}
	}()
	select {
	case <-closeDone:
	case <-time.After(time.Second):
		t.Fatal("Close blocked with a write queued and nobody reading")
	}

	readErr := make(chan error, 1)
	go func() {
		_, err := b.Read(make([]byte, 1))
		readErr <- err
	}()
	select {
	case err := <-readErr:
		if err == nil {
			t.Fatal("Read after Close: want error, got nil")
		}
	case <-time.After(time.Second):
		t.Fatal("Read after Close did not return within 1s")
	}
}

func TestBufConn_WriteErrorAfterPeerClose(t *testing.T) {
	p1, p2 := net.Pipe()
	b := newBufConn(p1)
	defer b.Close()

	if err := p2.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Write([]byte("x")); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "pump write error", func() bool {
		b.mu.Lock()
		defer b.mu.Unlock()
		return b.err != nil
	})
	if _, err := b.Write([]byte("y")); err == nil {
		t.Fatal("Write after the peer closed: want an error, got nil")
	}
}
