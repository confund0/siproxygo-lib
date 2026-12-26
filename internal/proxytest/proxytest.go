// SPDX-License-Identifier: AGPL-3.0-only

package proxytest

import (
	"bufio"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"testing"
)

type Request struct {
	Target string
	Name   bool
	User   string
}

type Server struct {
	URL string

	mu     sync.Mutex
	reqs   []Request
	conns  []net.Conn
	closed bool
}

func (s *Server) Requests() []Request {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Request, len(s.reqs))
	copy(out, s.reqs)
	return out
}

func (s *Server) record(r Request) {
	s.mu.Lock()
	s.reqs = append(s.reqs, r)
	s.mu.Unlock()
}

func (s *Server) track(c net.Conn) {
	s.mu.Lock()
	closed := s.closed
	if !closed {
		s.conns = append(s.conns, c)
	}
	s.mu.Unlock()
	if closed {
		c.Close()
	}
}

func (s *Server) closeConns() {
	s.mu.Lock()
	conns := s.conns
	s.conns = nil
	s.closed = true
	s.mu.Unlock()
	for _, c := range conns {
		c.Close()
	}
}

func Start(t testing.TB, scheme, user, pass string, route func(target string) (network, addr string)) *Server {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("proxytest: listen: %v", err)
	}
	s := &Server{}
	host := ln.Addr().String()
	if user != "" {
		s.URL = fmt.Sprintf("%s://%s:%s@%s", scheme, user, pass, host)
	} else {
		s.URL = fmt.Sprintf("%s://%s", scheme, host)
	}

	var wg sync.WaitGroup
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			s.track(conn)
			wg.Add(1)
			go func() {
				defer wg.Done()
				defer conn.Close()
				switch scheme {
				case "socks5":
					s.serveSOCKS5(conn, user, pass, route)
				case "http":
					s.serveHTTP(conn, user, pass, route)
				}
			}()
		}
	}()
	t.Cleanup(func() {
		ln.Close()
		s.closeConns()
		<-done
		wg.Wait()
	})
	return s
}

func (s *Server) serveSOCKS5(conn net.Conn, user, pass string, route func(string) (string, string)) {
	br := bufio.NewReader(conn)

	hdr := make([]byte, 2)
	if _, err := io.ReadFull(br, hdr); err != nil || hdr[0] != 5 {
		return
	}
	methods := make([]byte, int(hdr[1]))
	if _, err := io.ReadFull(br, methods); err != nil {
		return
	}
	needAuth := user != ""
	var chosen byte = 0xFF
	for _, m := range methods {
		if needAuth && m == 0x02 {
			chosen = 0x02
		} else if !needAuth && m == 0x00 {
			chosen = 0x00
		}
	}
	if _, err := conn.Write([]byte{5, chosen}); err != nil || chosen == 0xFF {
		return
	}

	authedUser := ""
	if chosen == 0x02 {
		gotUser, gotPass, err := readUserPass(br)
		if err != nil {
			return
		}
		if gotUser != user || gotPass != pass {
			conn.Write([]byte{1, 1})
			return
		}
		conn.Write([]byte{1, 0})
		authedUser = gotUser
	}

	target, isName, err := readSOCKS5Connect(br)
	if err != nil {
		return
	}

	network, addr := route(target)
	s.record(Request{Target: target, Name: isName, User: authedUser})
	if network == "" {
		conn.Write([]byte{5, 0x04, 0, 1, 0, 0, 0, 0, 0, 0})
		return
	}
	if _, err := conn.Write([]byte{5, 0x00, 0, 1, 0, 0, 0, 0, 0, 0}); err != nil {
		return
	}

	backend, err := net.Dial(network, addr)
	if err != nil {
		return
	}
	s.track(backend)
	defer backend.Close()
	pipe(conn, br, backend)
}

func readUserPass(br *bufio.Reader) (user, pass string, err error) {
	ver := make([]byte, 1)
	if _, err = io.ReadFull(br, ver); err != nil {
		return "", "", err
	}
	ulen := make([]byte, 1)
	if _, err = io.ReadFull(br, ulen); err != nil {
		return "", "", err
	}
	u := make([]byte, int(ulen[0]))
	if _, err = io.ReadFull(br, u); err != nil {
		return "", "", err
	}
	plen := make([]byte, 1)
	if _, err = io.ReadFull(br, plen); err != nil {
		return "", "", err
	}
	p := make([]byte, int(plen[0]))
	if _, err = io.ReadFull(br, p); err != nil {
		return "", "", err
	}
	return string(u), string(p), nil
}

func readSOCKS5Connect(br *bufio.Reader) (target string, isName bool, err error) {
	hdr := make([]byte, 4)
	if _, err = io.ReadFull(br, hdr); err != nil {
		return "", false, err
	}
	var host string
	switch hdr[3] {
	case 1:
		b := make([]byte, 4)
		if _, err = io.ReadFull(br, b); err != nil {
			return "", false, err
		}
		host = net.IP(b).String()
	case 3:
		lb := make([]byte, 1)
		if _, err = io.ReadFull(br, lb); err != nil {
			return "", false, err
		}
		nb := make([]byte, int(lb[0]))
		if _, err = io.ReadFull(br, nb); err != nil {
			return "", false, err
		}
		host = string(nb)
		isName = true
	case 4:
		b := make([]byte, 16)
		if _, err = io.ReadFull(br, b); err != nil {
			return "", false, err
		}
		host = net.IP(b).String()
	default:
		return "", false, fmt.Errorf("proxytest: unknown ATYP %d", hdr[3])
	}
	portB := make([]byte, 2)
	if _, err = io.ReadFull(br, portB); err != nil {
		return "", false, err
	}
	port := int(portB[0])<<8 | int(portB[1])
	return net.JoinHostPort(host, strconv.Itoa(port)), isName, nil
}

func (s *Server) serveHTTP(conn net.Conn, user, pass string, route func(string) (string, string)) {
	br := bufio.NewReader(conn)
	req, err := http.ReadRequest(br)
	if err != nil || req.Method != "CONNECT" {
		conn.Write([]byte("HTTP/1.1 405 Method Not Allowed\r\n\r\n"))
		return
	}

	recordedUser := ""
	if user != "" {
		gotUser, gotPass, ok := proxyAuth(req)
		if !ok || gotUser != user || gotPass != pass {
			conn.Write([]byte("HTTP/1.1 407 Proxy Authentication Required\r\n\r\n"))
			return
		}
		recordedUser = gotUser
	}

	target := req.Host
	network, addr := route(target)
	s.record(Request{Target: target, Name: !isIPLiteral(target), User: recordedUser})
	if network == "" {
		conn.Write([]byte("HTTP/1.1 502 Bad Gateway\r\n\r\n"))
		return
	}
	if _, err := conn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n")); err != nil {
		return
	}

	backend, err := net.Dial(network, addr)
	if err != nil {
		return
	}
	s.track(backend)
	defer backend.Close()
	pipe(conn, br, backend)
}

func proxyAuth(req *http.Request) (user, pass string, ok bool) {
	h := req.Header.Get("Proxy-Authorization")
	const prefix = "Basic "
	if !strings.HasPrefix(h, prefix) {
		return "", "", false
	}
	dec, err := base64.StdEncoding.DecodeString(h[len(prefix):])
	if err != nil {
		return "", "", false
	}
	user, pass, ok = strings.Cut(string(dec), ":")
	return user, pass, ok
}

func isIPLiteral(hostport string) bool {
	host, _, err := net.SplitHostPort(hostport)
	if err != nil {
		host = hostport
	}
	return net.ParseIP(host) != nil
}

func pipe(a net.Conn, ar io.Reader, b net.Conn) {
	go func() {
		io.Copy(b, ar)
		b.Close()
	}()
	io.Copy(a, b)
	a.Close()
}
