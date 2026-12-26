// SPDX-License-Identifier: AGPL-3.0-only

package bisat

import (
	"context"
	"encoding/xml"
	"fmt"
	"net"

	"github.com/confund0/siproxygo-lib/internal/jingle"
	"github.com/confund0/siproxygo-lib/internal/s5b"
	"github.com/confund0/siproxygo-lib/internal/xmpp/stanza"
)

type s5bXfer struct {
	sid       string
	dst       string
	peers     []jingle.S5BPeer
	initiator bool
	ctx       context.Context
	cancel    context.CancelFunc
	conn      net.Conn
	ready     chan struct{}
	used      *jingle.S5BPeer
	proxyWait bool
	ourDone   bool

	host     *s5bHost
	peerUsed *s5bOwn

	peerDone  bool
	activated bool
	pumping   bool
}

func (sx *s5bXfer) stop() {
	sx.cancel()
	if sx.conn != nil {
		sx.conn.Close()
	}
	if sx.host != nil {
		sx.host.close(nil)
	}
}

func (c *Client) s5bHasLocalAddr() bool {
	c.mu.Lock()
	addrsFn, sess := c.s5bAddrs, c.sess
	c.mu.Unlock()
	if addrs, err := addrsFn(); err == nil && len(addrs) > 0 {
		return true
	}
	return s5bConnLocalAddr(sess).IsValid()
}

func (c *Client) s5bDial(ctx context.Context, addr string) (net.Conn, error) {
	if c.proxy != nil {
		return c.proxy.DialContext(ctx, "tcp", addr)
	}
	var d net.Dialer
	return d.DialContext(ctx, "tcp", addr)
}

func (c *Client) s5bConnect(ctx context.Context, x *xfer, sx *s5bXfer) {
	defer func() {
		if r := recover(); r != nil {
			err := fmt.Errorf("bisat: panic in s5b connect: %v", r)
			c.log.Debug("panic recovered", "event", "panic", "err", err)
			c.xferFailLater(x, "s5b_panic", ReasonFailedTransport, "internal error", xml.Name{}, false)
		}
	}()
	if c.dial != nil && c.proxy == nil {

		c.log.Debug("s5b candidate failed", "event", "s5b_candidate_failed", "sid", x.sid, "reason", "custom_dial")
		c.s5bReport(x, sx, nil, nil)
		return
	}
	timeout := s5bDialTimeout
	if c.proxy != nil {
		timeout = s5bProxyDialTimeout
	}
	var used *jingle.S5BPeer
	var conn net.Conn
	for i := range sx.peers {
		p := sx.peers[i]
		select {
		case <-ctx.Done():
			return
		default:
		}
		c.mu.Lock()
		stop := sx.peerUsed != nil && sx.peerUsed.priority > p.Priority
		c.mu.Unlock()
		if stop {

			c.log.Debug("s5b connect stop", "event", "s5b_connect_stop", "sid", x.sid, "cid", p.CID)
			break
		}
		actx, cancel := context.WithTimeout(ctx, timeout)
		dconn, err := c.s5bDial(actx, p.Addr)
		if err == nil {
			err = s5b.Connect(actx, dconn, sx.dst)
		}
		cancel()
		if err != nil {
			if dconn != nil {
				dconn.Close()
			}
			c.log.Debug("s5b candidate failed", "event", "s5b_candidate_failed", "sid", x.sid, "cid", p.CID, "err", err)
			c.xferKick(x)
			continue
		}
		used, conn = &p, dconn
		break
	}
	select {
	case <-ctx.Done():
		if conn != nil {
			conn.Close()
		}
		return
	default:
	}
	c.s5bReport(x, sx, used, conn)
}

func (c *Client) xferKick(x *xfer) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.xfers[x.sid] != x {
		return
	}
	select {
	case x.kick <- struct{}{}:
	default:
	}
}

func (c *Client) s5bReport(x *xfer, sx *s5bXfer, used *jingle.S5BPeer, conn net.Conn) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.xfers[x.sid] != x || x.s5b != sx {
		c.log.Debug("s5b report dropped", "event", "s5b_report_dropped", "sid", x.sid)
		if conn != nil {
			conn.Close()
		}
		return
	}
	sx.conn, sx.used, sx.ourDone = conn, used, true
	t := &jingle.S5BTransport{SID: sx.sid}
	if used != nil {
		t.CandidateUsed = &jingle.S5BCID{CID: used.CID}
	} else {
		t.CandidateError = &struct{}{}
	}
	j := &jingle.Jingle{Action: jingle.ActionTransportInfo, SID: x.sid, Contents: []jingle.Content{{
		Creator: x.creator, Name: x.content, S5B: t,
	}}}
	c.queueCall(callSend{sid: x.sid, to: x.peer, xfer: true, j: j})
	c.log.Debug("s5b candidate result", "event", "s5b_candidate_result", "sid", x.sid, "used", used != nil)
	c.s5bNominate(x, false)
}

func (c *Client) s5bInfo(x *xfer, j *jingle.Jingle) *stanza.Error {
	if x.s5b == nil || (!x.running && !x.acceptSeen) {
		return c.outOfOrder(j)
	}
	sx := x.s5b
	if len(j.Contents) != 1 || j.Contents[0].S5B == nil || j.Contents[0].S5B.SID != sx.sid {
		c.log.Debug("s5b bad transport-info", "event", "s5b_bad_request", "sid", x.sid, "reason", "transport")
		return &stanza.Error{Type: stanza.Modify, Condition: stanza.BadRequest}
	}
	t := j.Contents[0].S5B
	switch {
	case t.CandidateError != nil:
		if sx.peerDone {
			c.log.Debug("s5b peer report ignored", "event", "s5b_peer_report_dup", "sid", x.sid)
			return nil
		}
		sx.peerDone = true
		if sx.host != nil {
			sx.host.close(nil)
		}
		c.s5bNominate(x, true)
	case t.CandidateUsed != nil:
		if sx.peerDone {
			c.log.Debug("s5b peer report ignored", "event", "s5b_peer_report_dup", "sid", x.sid)
			return nil
		}
		cid := t.CandidateUsed.CID
		var own *s5bOwn
		if sx.host != nil {
			for i := range sx.host.own {
				if sx.host.own[i].cid == cid {
					own = &sx.host.own[i]
					break
				}
			}
		}
		if sx.host == nil || own == nil || sx.host.conns[cid] == nil {

			c.xferFail(x, "s5b_unknown_cid", ReasonFailedTransport, "unknown candidate", xml.Name{}, false)
			return nil
		}
		sx.peerUsed = own
		sx.peerDone = true
		c.log.Debug("s5b peer used our candidate", "event", "s5b_peer_used", "sid", x.sid, "cid", cid)
		sx.host.close(sx.host.conns[cid])
		c.s5bNominate(x, true)
	case t.Activated != nil:
		if sx.used == nil || !sx.used.Proxy || !sx.peerDone || s5bOwnWins(sx) || t.Activated.CID != sx.used.CID {
			c.log.Debug("s5b bad transport-info", "event", "s5b_bad_request", "sid", x.sid, "reason", "activated")
			return &stanza.Error{Type: stanza.Modify, Condition: stanza.BadRequest}
		}
		sx.activated = true
		c.log.Debug("s5b proxy activated", "event", "s5b_activated", "sid", x.sid, "cid", t.Activated.CID)
		c.s5bNominate(x, true)
	case t.ProxyError != nil:
		c.log.Debug("s5b proxy failed", "event", "s5b_proxy_error", "sid", x.sid)
		if x.outgoing && sx.proxyWait {
			c.xferReplace(x, "proxy_error")
		}
	default:
		c.log.Debug("s5b bad transport-info", "event", "s5b_bad_request", "sid", x.sid, "reason", "none")
		return &stanza.Error{Type: stanza.Modify, Condition: stanza.BadRequest}
	}
	return nil
}

func s5bOwnWins(sx *s5bXfer) bool {
	switch {
	case sx.used == nil:
		return true
	case sx.peerUsed == nil:
		return false
	case sx.peerUsed.priority == sx.used.Priority:
		return !sx.initiator
	default:
		return sx.peerUsed.priority > sx.used.Priority
	}
}

func (c *Client) s5bNominate(x *xfer, viaIQ bool) {
	sx := x.s5b
	if !sx.ourDone || sx.pumping || !sx.peerDone {
		return
	}
	if sx.used == nil && sx.peerUsed == nil {
		c.log.Debug("s5b no connection", "event", "s5b_failed", "sid", x.sid)
		if sx.initiator {
			c.xferReplace(x, "both_error")
		}
		return
	}
	ownWins := s5bOwnWins(sx)
	if !ownWins && sx.used.Proxy && !sx.activated {
		c.log.Debug("s5b waiting for proxy activation", "event", "s5b_proxy_wait", "sid", x.sid, "cid", sx.used.CID)
		sx.proxyWait = true
		return
	}

	sx.proxyWait = false
	var conn net.Conn
	var cid string
	if ownWins {
		cid = sx.peerUsed.cid
		conn = sx.host.conns[cid]
		if sx.conn != nil {
			sx.conn.Close()
		}
	} else {
		cid = sx.used.CID
		conn = sx.conn
		if sx.host != nil {
			sx.host.close(nil)
		}
	}
	sx.pumping = true
	c.log.Debug("s5b nominated", "event", "s5b_nominated", "sid", x.sid, "cid", cid, "ours", ownWins)
	if sx.initiator {
		sx.conn = conn
		if viaIQ {
			ready := sx.ready
			c.callIQAfter = append(c.callIQAfter, func() { close(ready) })
		} else {
			close(sx.ready)
		}
		return
	}
	if viaIQ {
		c.callIQAfter = append(c.callIQAfter, func() { go c.s5bPump(x, conn) })
		return
	}
	go c.s5bPump(x, conn)
}

func (c *Client) s5bPump(x *xfer, conn net.Conn) {
	defer func() {
		if r := recover(); r != nil {
			err := fmt.Errorf("bisat: panic in s5b pump: %v", r)
			c.log.Debug("panic recovered", "event", "panic", "err", err)
			c.xferFailLater(x, "s5b_panic", ReasonFailedTransport, "internal error", xml.Name{}, false)
		}
	}()
	slots := make(chan struct{}, maxIBBQueue)
	var read int64
	for read < x.wire {
		select {
		case slots <- struct{}{}:
		case <-x.done:
			return
		}
		buf := make([]byte, min(int64(s5bChunk), x.wire-read))
		n, err := conn.Read(buf)
		if n > 0 {
			read += int64(n)
			c.mu.Lock()
			if c.xfers[x.sid] != x {
				c.mu.Unlock()
				return
			}
			x.queue = append(x.queue, ibbBlock{data: buf[:n], reply: func(*stanza.Error) { <-slots }})
			x.queued += int64(n)
			select {
			case x.kick <- struct{}{}:
			default:
			}
			c.mu.Unlock()
		}
		if err != nil {
			c.log.Debug("s5b pump read failed", "event", "s5b_read_failed", "sid", x.sid, "err", err, "read", read, "wire", x.wire)
			if read < x.wire {
				c.xferFailLater(x, "s5b_closed_early", ReasonFailedTransport, "closed early", xml.Name{}, false)
			}
			return
		}
	}
}
