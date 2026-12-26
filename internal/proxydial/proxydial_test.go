// SPDX-License-Identifier: AGPL-3.0-only

package proxydial_test

import (
	"context"
	"errors"
	"io"
	"net"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/confund0/siproxygo-lib/internal/proxydial"
	"github.com/confund0/siproxygo-lib/internal/proxytest"
)

func echoListener(t *testing.T) (network, addr string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("echoListener: listen: %v", err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				io.Copy(conn, conn)
			}()
		}
	}()
	return "tcp", ln.Addr().String()
}

func socksReplier(t *testing.T, rep byte) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				buf := make([]byte, 3)
				if _, err := io.ReadFull(conn, buf); err != nil {
					return
				}
				conn.Write([]byte{5, 0})
				req := make([]byte, 5)
				if _, err := io.ReadFull(conn, req); err != nil {
					return
				}
				if _, err := io.ReadFull(conn, make([]byte, int(req[4])+2)); err != nil {
					return
				}
				conn.Write([]byte{5, rep, 0, 1, 0, 0, 0, 0, 0, 0})
			}()
		}
	}()
	return "socks5://" + ln.Addr().String()
}

func TestProxyDial_SOCKS5TargetReplies(t *testing.T) {
	for rep := byte(1); rep <= 8; rep++ {
		d, err := proxydial.New(socksReplier(t, rep))
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		_, err = d.DialContext(ctx, "tcp", "example.invalid:5222")
		cancel()
		if err == nil {
			t.Fatalf("reply %d: DialContext succeeded", rep)
		}
		if want := rep >= 3 && rep <= 6; errors.Is(err, proxydial.ErrTarget) != want {
			t.Errorf("reply %d: errors.Is(%v, ErrTarget) = %v, want %v", rep, err, !want, want)
		}
	}
}

func TestProxyDial_SOCKS5Name(t *testing.T) {
	network, addr := echoListener(t)
	srv := proxytest.Start(t, "socks5", "", "", func(target string) (string, string) {
		return network, addr
	})

	d, err := proxydial.New(srv.URL)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := d.DialContext(ctx, "tcp", "example.invalid:5222")
	if err != nil {
		t.Fatalf("DialContext: %v", err)
	}
	defer conn.Close()

	want := []byte("hello through socks5")
	if _, err := conn.Write(want); err != nil {
		t.Fatalf("write: %v", err)
	}
	got := make([]byte, len(want))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatalf("read: %v", err)
	}
	if string(got) != string(want) {
		t.Fatalf("echo = %q, want %q", got, want)
	}

	reqs := srv.Requests()
	if len(reqs) != 1 {
		t.Fatalf("Requests() = %v, want 1 entry", reqs)
	}
	if reqs[0].Target != "example.invalid:5222" || !reqs[0].Name {
		t.Fatalf("Requests()[0] = %+v, want {example.invalid:5222, Name: true}", reqs[0])
	}
}

func TestProxyDial_Auth(t *testing.T) {
	for _, scheme := range []string{"socks5", "http"} {
		t.Run(scheme, func(t *testing.T) {
			network, addr := echoListener(t)
			srv := proxytest.Start(t, scheme, "alice", "secret", func(target string) (string, string) {
				return network, addr
			})

			d, err := proxydial.New(srv.URL)
			if err != nil {
				t.Fatalf("New: %v", err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			conn, err := d.DialContext(ctx, "tcp", "example.invalid:5224")
			if err != nil {
				t.Fatalf("DialContext with right pair: %v", err)
			}
			conn.Close()

			reqs := srv.Requests()
			if len(reqs) != 1 || reqs[0].User != "alice" {
				t.Fatalf("Requests() = %+v, want one entry with User alice", reqs)
			}

			u, err := url.Parse(srv.URL)
			if err != nil {
				t.Fatalf("url.Parse(%q): %v", srv.URL, err)
			}
			badRaw := scheme + "://alice:wrong@" + u.Host
			bd, err := proxydial.New(badRaw)
			if err != nil {
				t.Fatalf("New (bad): %v", err)
			}
			ctx2, cancel2 := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel2()
			if _, err := bd.DialContext(ctx2, "tcp", "example.invalid:5224"); err == nil {
				t.Fatal("DialContext with wrong pair: want an error")
			} else if strings.Contains(err.Error(), "wrong") || strings.Contains(err.Error(), "secret") {
				t.Fatalf("error holds a password: %v", err)
			}
		})
	}
}

func TestProxyDial_HTTPConnect(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				conn.Write([]byte("server-bytes"))
			}()
		}
	}()

	srv := proxytest.Start(t, "http", "", "", func(target string) (string, string) {
		if target == "example.invalid:5223" {
			return "tcp", ln.Addr().String()
		}
		return "", ""
	})

	d, err := proxydial.New(srv.URL)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	conn, err := d.DialContext(ctx, "tcp", "example.invalid:5223")
	if err != nil {
		t.Fatalf("DialContext: %v", err)
	}
	defer conn.Close()
	got := make([]byte, len("server-bytes"))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatalf("read buffered bytes: %v", err)
	}
	if string(got) != "server-bytes" {
		t.Fatalf("read = %q, want %q", got, "server-bytes")
	}

	ctx2, cancel2 := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel2()
	_, err = d.DialContext(ctx2, "tcp", "refused.invalid:5225")
	if err == nil {
		t.Fatal("DialContext to a refused target: want an error")
	}
	if !strings.Contains(err.Error(), "502") {
		t.Fatalf("error = %v, want it to name the status code 502", err)
	}
}

func TestProxyDial_New(t *testing.T) {
	cases := []struct {
		raw     string
		wantErr bool
	}{
		{"ftp://proxy.invalid:21", true},
		{"socks5://proxy.invalid", true},
		{"http://proxy.invalid:8080/path", true},
		{"", true},
		{"socks5h://proxy.invalid:1080", false},
		{"http://proxy.invalid:8080", false},
	}
	for _, c := range cases {
		_, err := proxydial.New(c.raw)
		if (err != nil) != c.wantErr {
			t.Errorf("New(%q) err = %v, wantErr %v", c.raw, err, c.wantErr)
		}
	}

	d, err := proxydial.New("socks5://alice:secret@proxy.invalid:1080")
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if got := d.String(); got != "socks5://proxy.invalid:1080" {
		t.Fatalf("String() = %q, want no user info", got)
	}
	if strings.Contains(d.String(), "alice") || strings.Contains(d.String(), "secret") {
		t.Fatalf("String() holds user info: %q", d.String())
	}
}

func TestProxyDial_HTTPConnect_CancelNoDeadline(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			defer c.Close()
		}
	}()

	d, err := proxydial.New("http://" + ln.Addr().String())
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(100*time.Millisecond, cancel)
	done := make(chan error, 1)
	go func() {
		_, err := d.DialContext(ctx, "tcp", "example.invalid:5222")
		done <- err
	}()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("DialContext err = %v, want context.Canceled", err)
		}
	case <-time.After(1 * time.Second):
		t.Fatal("DialContext still blocked 1s after ctx cancel")
	}
}

func TestProxyDial_HTTPConnect_ReplyTooLarge(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		buf := make([]byte, 4096)
		c.Read(buf)
		c.Write([]byte("HTTP/1.1 200 OK\r\n"))
		line := []byte("X-A: " + strings.Repeat("a", 1<<20) + "\r\n")
		for i := 0; i < 64; i++ {
			if _, err := c.Write(line); err != nil {
				return
			}
		}
		c.Write([]byte("\r\n"))
	}()

	d, err := proxydial.New("http://" + ln.Addr().String())
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := d.DialContext(ctx, "tcp", "example.invalid:5222")
	if err == nil {
		conn.Close()
		t.Fatal("DialContext: want an error for an oversized CONNECT reply")
	}
}

func TestProxyDial_HTTPConnect_ErrorNoProxyBytes(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		buf := make([]byte, 4096)
		c.Read(buf)
		c.Write([]byte("PAYLOAD-MARKER garbage, not a status line\r\n\r\n"))
	}()

	d, err := proxydial.New("http://" + ln.Addr().String())
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, err = d.DialContext(ctx, "tcp", "example.invalid:5222")
	if err == nil {
		t.Fatal("DialContext: want an error for a malformed CONNECT reply")
	}
	if strings.Contains(err.Error(), "PAYLOAD-MARKER") {
		t.Fatalf("error holds proxy bytes: %v", err)
	}
	if err.Error() != "proxydial: malformed CONNECT reply" {
		t.Fatalf("error = %q, want the fixed text", err.Error())
	}
}

func TestProxyDial_New_ErrorNoPassword(t *testing.T) {
	for _, raw := range []string{
		"socks5://alice:secret@host:bad",
		"http://alice:secret@host:1%zz",
		"http://alice:secret@ho st:1",
		"socks5://alice:sec/ret@127.0.0.1:1",
		"socks5://alice:se%Zcret@127.0.0.1:1",
		"alice:secret@127.0.0.1:1080",
	} {
		_, err := proxydial.New(raw)
		if err == nil {
			t.Errorf("New(%q): want an error", raw)
			continue
		}
		if s := err.Error(); strings.Contains(s, "sec") || strings.Contains(s, "alice") {
			t.Errorf("New(%q) err holds password: %v", raw, err)
		}
	}
}

func TestProxyDial_HTTPConnect_RefusesBadNetwork(t *testing.T) {
	network, addr := echoListener(t)
	srv := proxytest.Start(t, "http", "", "", func(target string) (string, string) {
		return network, addr
	})

	d, err := proxydial.New(srv.URL)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := d.DialContext(ctx, "udp", "example.invalid:5222"); err == nil {
		t.Fatal(`DialContext with network "udp": want an error`)
	}
}

func TestProxyDial_HTTPConnect_BufferedInOneWrite(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		buf := make([]byte, 4096)
		c.Read(buf)
		c.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\nserver-bytes"))
		io.Copy(io.Discard, c)
	}()

	d, err := proxydial.New("http://" + ln.Addr().String())
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := d.DialContext(ctx, "tcp", "example.invalid:5222")
	if err != nil {
		t.Fatalf("DialContext: %v", err)
	}
	defer conn.Close()

	conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	got := make([]byte, len("server-bytes"))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatalf("read buffered bytes: %v", err)
	}
	if string(got) != "server-bytes" {
		t.Fatalf("read = %q, want %q", got, "server-bytes")
	}
}

func TestProxyDial_HTTPConnect_CancelAfterReply(t *testing.T) {
	for i := 0; i < 100; i++ {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		go func() {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			defer c.Close()
			c.Read(make([]byte, 4096))
			c.Write([]byte("HTTP/1.1 200 OK\r\n\r\n"))
			cancel()
			time.Sleep(10 * time.Millisecond)
			c.Write([]byte("x"))
			time.Sleep(50 * time.Millisecond)
		}()
		d, err := proxydial.New("http://" + ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		c, err := d.DialContext(ctx, "tcp", "example.invalid:5222")
		if err == nil {
			_, err = c.Read(make([]byte, 1))
			c.Close()
			if err != nil {
				t.Fatalf("dial %d: nil error, then read: %v", i, err)
			}
		} else if !errors.Is(err, context.Canceled) {
			t.Fatalf("dial %d: %v, want context.Canceled", i, err)
		}
		cancel()
		ln.Close()
	}
}
