// SPDX-License-Identifier: AGPL-3.0-only

package bisat

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"sync"
	"time"
)

const turnDialTimeout = 30 * time.Second

type ICEServer struct {
	URL      string
	Username string
	Password string
}

type ICEConfig struct {
	Servers   []ICEServer
	RelayOnly bool

	c      *Client
	mu     sync.Mutex
	fws    []*turnForward
	closed bool
}

func (s *ICEConfig) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	fws := s.fws
	s.fws = nil
	s.mu.Unlock()
	for _, f := range fws {
		f.Close()
	}
	if s.c != nil {
		s.c.mu.Lock()
		delete(s.c.iceSets, s)
		s.c.mu.Unlock()
	}
	return nil
}

type iceCand struct {
	typ       string
	host      string
	port      int
	transport string
	username  string
	password  string
}

func (c *Client) iceMap(svcs []ExternalService) []iceCand {
	var out []iceCand
	for _, svc := range svcs {
		host, port, transport := svc.Host, svc.Port, svc.Transport
		reason := ""
		switch svc.Type {
		case "stun", "stuns", "turn", "turns":
		default:
			reason = "type"
		}
		if reason == "" && port == 0 {
			switch svc.Type {
			case "stun", "turn":
				port = 3478
			case "stuns", "turns":
				port = 5349
			}
		}
		if reason == "" && transport == "" {
			switch svc.Type {
			case "turn":
				transport = "udp"
			case "turns":
				transport = "tcp"
			}
		}
		if reason == "" && (svc.Type == "turns" || svc.Type == "stuns") && transport == "udp" {
			reason = "udp_tls"
		}
		if reason == "" && (svc.Type == "turn" || svc.Type == "turns") && (svc.Username == "" || svc.Password == "") {
			reason = "no_creds"
		}
		if reason != "" {
			c.log.Debug("ice service skipped", "event", "ice_service_skip", "type", svc.Type, "host", host, "port", port, "transport", transport, "reason", reason)
			continue
		}
		c.log.Debug("ice service kept", "event", "ice_service_kept", "type", svc.Type, "host", host, "port", port, "transport", transport)
		out = append(out, iceCand{typ: svc.Type, host: host, port: port, transport: transport, username: svc.Username, password: svc.Password})
	}
	return out
}

func iceURL(cand iceCand) string {
	hp := net.JoinHostPort(cand.host, strconv.Itoa(cand.port))
	if cand.typ == "stun" || cand.typ == "stuns" {
		return cand.typ + ":" + hp
	}
	return cand.typ + ":" + hp + "?transport=" + cand.transport
}

func (c *Client) ICEConfig(svcs []ExternalService) (*ICEConfig, error) {
	cands := c.iceMap(svcs)

	c.mu.Lock()
	gen := c.iceGen
	c.mu.Unlock()

	s := &ICEConfig{c: c}
	if c.proxy == nil {

		for _, cand := range cands {
			s.Servers = append(s.Servers, ICEServer{URL: iceURL(cand), Username: cand.username, Password: cand.password})
		}
		return c.iceRegister(s, gen)
	}

	s.RelayOnly = true
	for _, cand := range cands {
		switch {
		case cand.typ == "turn" && cand.transport == "tcp", cand.typ == "turns":
		case cand.typ == "turn":
			c.log.Debug("ice service skipped", "event", "ice_service_skip", "type", cand.typ, "host", cand.host, "port", cand.port, "transport", cand.transport, "reason", "proxy_udp")
			continue
		default:
			c.log.Debug("ice service skipped", "event", "ice_service_skip", "type", cand.typ, "host", cand.host, "port", cand.port, "transport", cand.transport, "reason", "proxy_stun")
			continue
		}
		f, err := c.newTurnForward(cand.typ, cand.host, cand.port)
		if err != nil {
			for _, open := range s.fws {
				open.Close()
			}
			return nil, fmt.Errorf("bisat: ice config: %w", err)
		}
		s.fws = append(s.fws, f)
		s.Servers = append(s.Servers, ICEServer{
			URL:      fmt.Sprintf("turn:127.0.0.1:%d?transport=tcp", f.port()),
			Username: cand.username,
			Password: cand.password,
		})
	}

	if len(s.Servers) == 0 {
		c.log.Debug("ice servers none", "event", "ice_servers_none")
	}
	return c.iceRegister(s, gen)
}

func (c *Client) iceRegister(s *ICEConfig, gen int) (*ICEConfig, error) {
	c.mu.Lock()
	if c.iceGen != gen {
		c.mu.Unlock()
		s.Close()
		return nil, fmt.Errorf("bisat: ice config: %w", ErrNotConnected)
	}
	if c.iceSets == nil {
		c.iceSets = map[*ICEConfig]struct{}{}
	}
	c.iceSets[s] = struct{}{}
	c.mu.Unlock()
	return s, nil
}

type turnForward struct {
	ln     net.Listener
	ctx    context.Context
	cancel context.CancelFunc

	mu    sync.Mutex
	conns map[net.Conn]struct{}
}

func (c *Client) newTurnForward(typ, host string, port int) (*turnForward, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	f := &turnForward{ln: ln, ctx: ctx, cancel: cancel, conns: map[net.Conn]struct{}{}}
	c.log.Debug("turn forward open", "event", "turn_forward_open", "local_port", f.port(), "type", typ, "host", host, "port", port)
	go f.acceptLoop(c, typ, host, port)
	return f, nil
}

func (f *turnForward) port() int {
	return f.ln.Addr().(*net.TCPAddr).Port
}

func (f *turnForward) track(conn net.Conn) {
	f.mu.Lock()
	f.conns[conn] = struct{}{}
	f.mu.Unlock()
}

func (f *turnForward) untrack(conn net.Conn) {
	f.mu.Lock()
	delete(f.conns, conn)
	f.mu.Unlock()
}

func (f *turnForward) acceptLoop(c *Client, typ, host string, port int) {
	for {
		conn, err := f.ln.Accept()
		if err != nil {
			return
		}
		f.track(conn)
		go f.handle(c, conn, typ, host, port)
	}
}

func (f *turnForward) handle(c *Client, conn net.Conn, typ, host string, port int) {

	ctx, cancel := context.WithTimeout(f.ctx, turnDialTimeout)
	defer cancel()
	addr := net.JoinHostPort(host, strconv.Itoa(port))
	raw, err := c.proxy.DialContext(ctx, "tcp", addr)
	if err != nil {
		c.log.Debug("turn forward failed", "event", "turn_forward_failed", "host", host, "port", port, "err", err)
		f.untrack(conn)
		conn.Close()
		return
	}

	f.track(raw)
	var remote net.Conn = raw
	if typ == "turns" {
		tconn := tls.Client(raw, &tls.Config{RootCAs: c.tls.RootCAs, ServerName: host, MinVersion: tls.VersionTLS12})
		if err := tconn.HandshakeContext(ctx); err != nil {
			c.log.Debug("turn forward failed", "event", "turn_forward_failed", "host", host, "port", port, "err", err)
			f.untrack(raw)
			raw.Close()
			f.untrack(conn)
			conn.Close()
			return
		}
		f.untrack(raw)
		remote = tconn
	}
	f.track(remote)
	c.log.Debug("turn forward conn", "event", "turn_forward_conn", "host", host, "port", port)

	done := make(chan struct{})
	go func() {
		io.Copy(remote, conn)
		conn.Close()
		remote.Close()
		close(done)
	}()
	err = copyTURNFrames(conn, remote)
	if errors.Is(err, errTURNAltServer) {
		c.log.Debug("turn forward alt server", "event", "turn_forward_alt_server", "host", host, "port", port)
	}
	conn.Close()
	remote.Close()
	<-done

	f.untrack(conn)
	f.untrack(remote)
	c.log.Debug("turn forward closed", "event", "turn_forward_closed", "host", host, "port", port, "err", err)
}

func (f *turnForward) Close() {
	f.cancel()
	f.ln.Close()
	f.mu.Lock()
	conns := make([]net.Conn, 0, len(f.conns))
	for conn := range f.conns {
		conns = append(conns, conn)
	}
	f.conns = map[net.Conn]struct{}{}
	f.mu.Unlock()
	for _, conn := range conns {
		conn.Close()
	}
}
