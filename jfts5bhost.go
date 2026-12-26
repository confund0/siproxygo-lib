// SPDX-License-Identifier: AGPL-3.0-only

package bisat

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"

	"github.com/confund0/siproxygo-lib/internal/jingle"
	"github.com/confund0/siproxygo-lib/internal/s5b"
	"github.com/confund0/siproxygo-lib/internal/xmpp/jid"
)

type s5bOwn struct {
	cid      string
	addr     netip.AddrPort
	priority uint32
	ln       net.Listener
}

type s5bHost struct {
	dst     string
	own     []s5bOwn
	conns   map[string]net.Conn
	shaking int
	shakers map[net.Conn]bool
	closed  bool
}

func (c *Client) s5bListen(x *xfer, dst string, skip []jingle.S5BCandidate) *s5bHost {
	addrs, err := c.s5bAddrs()
	source := "interfaces"
	if err != nil {
		c.log.Debug("s5b addrs failed", "event", "s5b_addrs_failed", "err", err)
	}
	if err != nil || len(addrs) == 0 {

		if a := s5bConnLocalAddr(c.sess); a.IsValid() {
			addrs, err, source = []netip.Addr{a}, nil, "conn"
		}
	}
	if err != nil {
		return nil
	}
	if len(addrs) == 0 {
		c.log.Debug("s5b listen", "event", "s5b_listen", "sid", x.sid, "count", 0)
		return nil
	}
	c.log.Debug("s5b addrs", "event", "s5b_addrs", "source", source, "count", len(addrs))
	if len(addrs) > maxS5BCandidates {
		addrs = addrs[:maxS5BCandidates]
	}

	h := &s5bHost{
		dst:     dst,
		conns:   make(map[string]net.Conn),
		shakers: make(map[net.Conn]bool),
	}
	for i, addr := range addrs {
		ln, err := net.Listen("tcp", net.JoinHostPort(addr.String(), "0"))
		if err != nil {
			c.log.Debug("s5b listen failed", "event", "s5b_listen_failed", "addr", addr.String(), "err", err)
			continue
		}
		port := ln.Addr().(*net.TCPAddr).Port
		if s5bSkipped(skip, addr.String(), strconv.Itoa(port)) {
			ln.Close()
			c.log.Debug("s5b host skipped", "event", "s5b_host_skipped", "sid", x.sid, "addr", addr.String(), "port", port)
			continue
		}
		own := s5bOwn{
			cid:      newCallSID(),
			addr:     netip.AddrPortFrom(addr, uint16(port)),
			priority: 126<<16 + 65535 - uint32(i),
			ln:       ln,
		}
		h.own = append(h.own, own)
		go c.s5bHostAccept(h, own, x)
	}
	c.log.Debug("s5b listen", "event", "s5b_listen", "sid", x.sid, "count", len(h.own))
	return h
}

func s5bSkipped(skip []jingle.S5BCandidate, host, port string) bool {
	want, err := netip.ParseAddrPort(net.JoinHostPort(host, port))
	if err != nil {
		return false
	}
	for _, s := range skip {
		got, err := netip.ParseAddrPort(net.JoinHostPort(s.Host, s.Port))
		if err != nil {
			continue
		}
		if got == want {
			return true
		}
	}
	return false
}

func (h *s5bHost) candidates(self jid.JID) []jingle.S5BCandidate {
	cands := make([]jingle.S5BCandidate, 0, len(h.own))
	for _, o := range h.own {
		cands = append(cands, jingle.S5BCandidate{
			CID:      o.cid,
			Host:     o.addr.Addr().String(),
			JID:      self.String(),
			Port:     strconv.Itoa(int(o.addr.Port())),
			Priority: strconv.FormatUint(uint64(o.priority), 10),
			Type:     "direct",
		})
	}
	return cands
}

func (h *s5bHost) stopListen() {
	for _, o := range h.own {
		o.ln.Close()
	}
}

func (h *s5bHost) close(keep net.Conn) {
	h.stopListen()
	for conn := range h.shakers {
		if conn == keep {
			continue
		}
		conn.Close()
	}
	for cid, conn := range h.conns {
		if conn == keep {
			continue
		}
		conn.Close()
		delete(h.conns, cid)
	}
	h.closed = true
}

func (c *Client) s5bHostAccept(h *s5bHost, own s5bOwn, x *xfer) {
	defer func() {
		if r := recover(); r != nil {
			c.log.Debug("panic recovered", "event", "panic", "err", fmt.Errorf("bisat: panic in s5b host accept: %v", r))
		}
	}()
	for {
		conn, err := own.ln.Accept()
		if err != nil {
			c.log.Debug("s5b host accept done", "event", "s5b_host_accept_done", "sid", x.sid, "cid", own.cid, "err", err)
			return
		}

		c.mu.Lock()
		reason := ""
		switch {
		case h.closed:
			reason = "closed"
		case h.conns[own.cid] != nil:
			reason = "dup"
		case h.shaking >= s5bMaxHandshakes:
			reason = "busy"
		default:
			h.shaking++
			h.shakers[conn] = true
		}
		c.mu.Unlock()
		if reason != "" {
			conn.Close()
			c.log.Debug("s5b host refused", "event", "s5b_host_refused", "sid", x.sid, "cid", own.cid, "reason", reason)
			continue
		}
		go c.s5bHostHandshake(h, own, x, conn)
	}
}

func (c *Client) s5bHostHandshake(h *s5bHost, own s5bOwn, x *xfer, conn net.Conn) {
	defer func() {
		if r := recover(); r != nil {
			c.log.Debug("panic recovered", "event", "panic", "err", fmt.Errorf("bisat: panic in s5b host handshake: %v", r))
		}
		c.mu.Lock()
		delete(h.shakers, conn)
		h.shaking--
		c.mu.Unlock()
	}()

	ctx, cancel := context.WithTimeout(context.Background(), s5bDialTimeout)
	dst, port, err := s5b.Request(ctx, conn)
	cancel()
	if err != nil {
		conn.Close()
		c.log.Debug("s5b host request failed", "event", "s5b_host_request_failed", "sid", x.sid, "cid", own.cid, "err", err)
		return
	}
	if !strings.EqualFold(dst, h.dst) {
		if err := s5b.Reply(conn, 4, dst, port); err != nil {
			c.log.Debug("s5b host reply failed", "event", "s5b_host_reply_failed", "sid", x.sid, "cid", own.cid, "err", err)
		}
		conn.Close()
		c.log.Debug("s5b host refused", "event", "s5b_host_refused", "sid", x.sid, "cid", own.cid, "reason", "dst")
		return
	}

	c.mu.Lock()
	if h.closed || h.conns[own.cid] != nil {
		c.mu.Unlock()
		conn.Close()
		c.log.Debug("s5b host refused", "event", "s5b_host_refused", "sid", x.sid, "cid", own.cid, "reason", "dup")
		return
	}
	h.conns[own.cid] = conn
	c.mu.Unlock()

	if err := s5b.Reply(conn, 0, dst, port); err != nil {
		c.mu.Lock()
		if h.conns[own.cid] == conn {
			delete(h.conns, own.cid)
		}
		c.mu.Unlock()
		conn.Close()
		c.log.Debug("s5b host reply failed", "event", "s5b_host_reply_failed", "sid", x.sid, "cid", own.cid, "err", err)
		return
	}
	c.log.Debug("s5b host conn", "event", "s5b_host_conn", "sid", x.sid, "cid", own.cid)
}
