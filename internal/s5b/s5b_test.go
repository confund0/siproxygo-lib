// SPDX-License-Identifier: AGPL-3.0-only

package s5b

import (
	"context"
	"io"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/confund0/siproxygo-lib/internal/s5b/s5btest"
	"github.com/confund0/siproxygo-lib/internal/xmpp/jid"
)

func TestXEP0065_5_3_2_DstAddr(t *testing.T) {
	t.Parallel()
	romeo := jid.MustParse("romeo@montague.lit/orchard")
	juliet := jid.MustParse("juliet@capulet.lit/balcony")
	if got := DstAddr("vj3hs98y", romeo, juliet); got != "972b7bf47291ca609517f67f86b5081086052dad" {
		t.Errorf("DstAddr(romeo, juliet) = %q", got)
	}
	if got := DstAddr("vj3hs98y", juliet, romeo); got != "1a12fb7bc625e55f3ed5b29a53dbe0e4aa7d80ba" {
		t.Errorf("DstAddr(juliet, romeo) = %q", got)
	}

	mixedRomeo := jid.MustParse("Romeo@Montague.LIT/orchard")
	mixedJuliet := jid.MustParse("JULIET@capulet.lit/balcony")
	if got := DstAddr("vj3hs98y", mixedRomeo, mixedJuliet); got != "972b7bf47291ca609517f67f86b5081086052dad" {
		t.Errorf("DstAddr(mixed-case romeo, juliet) = %q", got)
	}
}

func TestXEP0065_10_2_ConnectRequest(t *testing.T) {
	t.Parallel()
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()

	done := make(chan error, 1)
	go func() { done <- Connect(context.Background(), client, "deadbeef") }()

	greeting := make([]byte, 3)
	if _, err := io.ReadFull(server, greeting); err != nil {
		t.Fatalf("read greeting: %v", err)
	}
	if want := []byte{5, 1, 0}; string(greeting) != string(want) {
		t.Fatalf("greeting = % x, want % x", greeting, want)
	}
	if _, err := server.Write([]byte{5, 0}); err != nil {
		t.Fatalf("write greeting reply: %v", err)
	}

	hdr := make([]byte, 5)
	if _, err := io.ReadFull(server, hdr); err != nil {
		t.Fatalf("read connect header: %v", err)
	}
	if want := []byte{5, 1, 0, 3, 8}; string(hdr) != string(want) {
		t.Fatalf("connect header = % x, want % x", hdr, want)
	}
	name := make([]byte, 8)
	if _, err := io.ReadFull(server, name); err != nil {
		t.Fatalf("read dst: %v", err)
	}
	if string(name) != "deadbeef" {
		t.Fatalf("dst = %q, want deadbeef", name)
	}
	port := make([]byte, 2)
	if _, err := io.ReadFull(server, port); err != nil {
		t.Fatalf("read port: %v", err)
	}
	if string(port) != "\x00\x00" {
		t.Fatalf("port = % x, want 00 00", port)
	}

	reply := append([]byte{5, 0, 0, 3, 8}, append([]byte("deadbeef"), 0, 0)...)
	if _, err := server.Write(reply); err != nil {
		t.Fatalf("write reply: %v", err)
	}
	if err := <-done; err != nil {
		t.Errorf("Connect: %v", err)
	}
}

func TestXEP0065_5_3_2_ConnectReply(t *testing.T) {
	t.Parallel()
	const dst = "deadbeef"
	cases := []struct {
		name          string
		greetingReply []byte
		reply         []byte
		wantErr       bool
	}{
		{name: "bad_ver", reply: []byte{4, 0, 0, 1}, wantErr: true},
		{name: "method_0xff", greetingReply: []byte{5, 0xff}, wantErr: true},
		{name: "rep_error", reply: []byte{5, 5, 0, 1}, wantErr: true},
		{name: "atyp3_mismatch", reply: s5bReply(3, "other", 0, 0), wantErr: true},
		{name: "atyp3_case_ok", reply: s5bReply(3, strings.ToUpper(dst), 0, 0), wantErr: false},
		{name: "atyp1_ok", reply: append([]byte{5, 0, 0, 1}, append(make([]byte, 4), 0, 0)...), wantErr: false},
		{name: "atyp4_ok", reply: append([]byte{5, 0, 0, 4}, append(make([]byte, 16), 0, 0)...), wantErr: false},
		{name: "atyp9", reply: []byte{5, 0, 0, 9}, wantErr: true},
		{name: "short_read", reply: []byte{5, 0, 0}, wantErr: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			client, server := net.Pipe()
			defer client.Close()

			done := make(chan error, 1)
			go func() { done <- Connect(context.Background(), client, dst) }()

			greeting := make([]byte, 3)
			if _, err := io.ReadFull(server, greeting); err != nil {
				t.Fatalf("read greeting: %v", err)
			}
			greetReply := tc.greetingReply
			if greetReply == nil {
				greetReply = []byte{5, 0}
			}
			server.Write(greetReply)
			if tc.greetingReply != nil {

				server.Close()
				checkConnectDone(t, done, tc.wantErr)
				return
			}

			hdr := make([]byte, 5)
			if _, err := io.ReadFull(server, hdr); err != nil {
				t.Fatalf("read connect header: %v", err)
			}
			name := make([]byte, hdr[4])
			io.ReadFull(server, name)
			port := make([]byte, 2)
			io.ReadFull(server, port)

			server.Write(tc.reply)
			server.Close()
			checkConnectDone(t, done, tc.wantErr)
		})
	}
}

func s5bReply(atyp byte, name string, portHi, portLo byte) []byte {
	b := []byte{5, 0, 0, atyp, byte(len(name))}
	b = append(b, name...)
	return append(b, portHi, portLo)
}

func checkConnectDone(t *testing.T, done chan error, wantErr bool) {
	t.Helper()
	select {
	case err := <-done:
		if (err != nil) != wantErr {
			t.Errorf("err = %v, wantErr %v", err, wantErr)
		}
	case <-time.After(1 * time.Second):
		t.Fatal("Connect did not end within 1s")
	}
}

func TestXEP0065_5_3_2_ConnectCtx(t *testing.T) {
	t.Parallel()
	t.Run("cancel", func(t *testing.T) {
		t.Parallel()
		client, server := net.Pipe()
		defer client.Close()
		defer server.Close()
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() { done <- Connect(ctx, client, "deadbeef") }()
		cancel()
		checkConnectDone(t, done, true)
	})
	t.Run("deadline", func(t *testing.T) {
		t.Parallel()
		client, server := net.Pipe()
		defer client.Close()
		defer server.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
		defer cancel()
		done := make(chan error, 1)
		go func() { done <- Connect(ctx, client, "deadbeef") }()
		checkConnectDone(t, done, true)
	})
}

func TestS5BTest_Host(t *testing.T) {
	t.Parallel()
	h := s5btest.Start(t, 0)
	conn, err := net.Dial("tcp", h.Addr)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()

	done := make(chan error, 1)
	go func() { done <- Connect(context.Background(), conn, "deadbeef") }()

	dst, port := h.Request(t)
	if dst != "deadbeef" || port != 0 {
		t.Errorf("Request() = %q, %d, want deadbeef, 0", dst, port)
	}
	if err := <-done; err != nil {
		t.Errorf("Connect: %v", err)
	}
}

func newS5BConnPair(t *testing.T) (client, server net.Conn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	acceptCh := make(chan net.Conn, 1)
	go func() {
		c, err := ln.Accept()
		if err == nil {
			acceptCh <- c
		}
	}()
	client, err = net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	server = <-acceptCh
	t.Cleanup(func() {
		client.Close()
		server.Close()
	})
	return client, server
}

func TestXEP0065_5_3_2_StreamhostReply(t *testing.T) {
	t.Parallel()
	client, server := newS5BConnPair(t)

	done := make(chan error, 1)
	go func() { done <- Connect(context.Background(), client, "deadbeef") }()

	dst, port, err := Request(context.Background(), server)
	if err != nil {
		t.Fatalf("Request: %v", err)
	}
	if dst != "deadbeef" || port != 0 {
		t.Errorf("Request() = %q, %d, want deadbeef, 0", dst, port)
	}
	if err := Reply(server, 0, dst, port); err != nil {
		t.Fatalf("Reply: %v", err)
	}
	if err := <-done; err != nil {
		t.Errorf("Connect: %v", err)
	}
}

func TestXEP0065_10_1_RequestChecks(t *testing.T) {
	t.Parallel()
	validGreeting := []byte{5, 1, 0}
	dst := []byte("deadbeef")
	concat := func(parts ...[]byte) []byte {
		var b []byte
		for _, p := range parts {
			b = append(b, p...)
		}
		return b
	}

	tests := []struct {
		name       string
		input      []byte
		closeAfter bool
	}{
		{"no method 0", []byte{5, 1, 1}, false},
		{"greeting VER 4", []byte{4, 1, 0}, false},
		{"request VER 4", concat(validGreeting, []byte{4, 1, 0, 3, byte(len(dst))}, dst, []byte{0, 0}), false},
		{"CMD 2", concat(validGreeting, []byte{5, 2, 0, 3, byte(len(dst))}, dst, []byte{0, 0}), false},
		{"ATYP 1", concat(validGreeting, []byte{5, 1, 0, 1, byte(len(dst))}, dst, []byte{0, 0}), false},
		{"NMETHODS 0", []byte{5, 0}, false},
		{"dst length 0", concat(validGreeting, []byte{5, 1, 0, 3, 0, 0, 0}), false},
		{"short read", concat(validGreeting, []byte{5, 1, 0}), true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			client, server := newS5BConnPair(t)
			go func() {
				client.Write(tc.input)
				if tc.closeAfter {
					client.Close()
				}
			}()

			_, _, err := Request(context.Background(), server)
			if err == nil {
				t.Fatal("Request() = nil, want an error")
			}
			if tc.name == "no method 0" {
				reply := make([]byte, 2)
				if _, err := io.ReadFull(client, reply); err != nil {
					t.Fatalf("read FF reply: %v", err)
				}
				if reply[0] != 5 || reply[1] != 0xFF {
					t.Errorf("reply = %v, want 05 FF", reply)
				}
			}
		})
	}

	t.Run("ctx deadline", func(t *testing.T) {
		t.Parallel()
		_, server := newS5BConnPair(t)
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
		defer cancel()
		if _, _, err := Request(ctx, server); err == nil {
			t.Fatal("Request() = nil, want an error")
		}
	})
}

func TestXEP0065_10_1_RequestNoReadPast(t *testing.T) {
	t.Parallel()
	client, server := newS5BConnPair(t)
	input := []byte{5, 1, 0, 5, 1, 0, 3, 8, 'd', 'e', 'a', 'd', 'b', 'e', 'e', 'f', 0, 0}
	extra := []byte("EXTRA")
	go func() {
		client.Write(input)
		client.Write(extra)
	}()

	dst, port, err := Request(context.Background(), server)
	if err != nil {
		t.Fatalf("Request: %v", err)
	}
	if dst != "deadbeef" || port != 0 {
		t.Errorf("Request() = %q, %d, want deadbeef, 0", dst, port)
	}

	reply := make([]byte, 2)
	if _, err := io.ReadFull(client, reply); err != nil {
		t.Fatalf("read greeting reply: %v", err)
	}

	got := make([]byte, len(extra))
	if _, err := io.ReadFull(server, got); err != nil {
		t.Fatalf("read extra: %v", err)
	}
	if string(got) != string(extra) {
		t.Errorf("extra = %q, want %q", got, extra)
	}
}

func TestXEP0260_2_1_LocalAddrFilter(t *testing.T) {
	t.Parallel()
	tests := []struct {
		addr string
		want bool
	}{
		{"127.0.0.1", false},
		{"::1", false},
		{"169.254.1.1", false},
		{"fe80::1", false},
		{"224.0.0.1", false},
		{"ff02::1", false},
		{"0.0.0.0", false},
		{"::", false},
		{"192.168.1.5", true},
		{"10.0.0.1", true},
		{"2001:db8::1", true},
		{"::ffff:192.168.1.5", true},
	}
	for _, tc := range tests {
		t.Run(tc.addr, func(t *testing.T) {
			t.Parallel()
			addr := netip.MustParseAddr(tc.addr)
			if got := usableAddr(addr); got != tc.want {
				t.Errorf("usableAddr(%s) = %v, want %v", tc.addr, got, tc.want)
			}
		})
	}
}
