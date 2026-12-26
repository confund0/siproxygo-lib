// SPDX-License-Identifier: AGPL-3.0-only

package proxytest_test

import (
	"bufio"
	"io"
	"net"
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/confund0/siproxygo-lib/internal/proxytest"
)

func TestStart_CleanupClosesConns(t *testing.T) {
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
			go io.Copy(io.Discard, c)
		}
	}()

	var client net.Conn
	t.Run("sub", func(t *testing.T) {
		srv := proxytest.Start(t, "http", "", "", func(target string) (string, string) {
			return "tcp", ln.Addr().String()
		})
		u, err := url.Parse(srv.URL)
		if err != nil {
			t.Fatalf("url.Parse(%q): %v", srv.URL, err)
		}
		c, err := net.Dial("tcp", u.Host)
		if err != nil {
			t.Fatalf("dial proxy: %v", err)
		}
		if _, err := c.Write([]byte("CONNECT example.invalid:1 HTTP/1.1\r\nHost: example.invalid:1\r\n\r\n")); err != nil {
			t.Fatalf("write CONNECT: %v", err)
		}
		resp, err := http.ReadResponse(bufio.NewReader(c), nil)
		if err != nil || resp.StatusCode != 200 {
			t.Fatalf("CONNECT reply: resp=%v err=%v", resp, err)
		}
		client = c

	})

	client.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 1)
	if _, err := client.Read(buf); err != io.EOF {
		t.Fatalf("read after Cleanup = %v, want io.EOF (proxy conn left open)", err)
	}
}
