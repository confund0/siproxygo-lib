// SPDX-License-Identifier: AGPL-3.0-only

package bisat

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/xml"
	"errors"
	"fmt"
	"hash"
	"io"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/confund0/siproxygo-lib/internal/aesgcm"
	"github.com/confund0/siproxygo-lib/internal/jingle"
	"github.com/confund0/siproxygo-lib/internal/s5b"
	"github.com/confund0/siproxygo-lib/internal/xmpp/crypto"
	"github.com/confund0/siproxygo-lib/internal/xmpp/stanza"
)

type ibbOpen struct {
	XMLName   xml.Name `xml:"http://jabber.org/protocol/ibb open"`
	BlockSize string   `xml:"block-size,attr"`
	SID       string   `xml:"sid,attr"`
	Stanza    string   `xml:"stanza,attr"`
}

type ibbData struct {
	XMLName xml.Name `xml:"http://jabber.org/protocol/ibb data"`
	Seq     string   `xml:"seq,attr"`
	SID     string   `xml:"sid,attr"`
	Data    string   `xml:",chardata"`
}

type ibbClose struct {
	XMLName xml.Name `xml:"http://jabber.org/protocol/ibb close"`
	SID     string   `xml:"sid,attr"`
}

type ibbElem struct {
	name      string
	sid       string
	blockSize int
	seq       uint16
	data      []byte
}

func (e *ibbElem) TokenReader() xml.TokenReader {
	switch e.name {
	case "open":
		return ibbMarshal(&ibbOpen{BlockSize: strconv.Itoa(e.blockSize), SID: e.sid})
	case "data":
		return ibbMarshal(&ibbData{Seq: strconv.FormatUint(uint64(e.seq), 10), SID: e.sid, Data: base64.StdEncoding.EncodeToString(e.data)})
	default:
		return ibbMarshal(&ibbClose{SID: e.sid})
	}
}

func ibbMarshal(v any) xml.TokenReader {
	b, err := xml.Marshal(v)
	if err != nil {
		return ibbErrReader{err}
	}
	return xml.NewDecoder(bytes.NewReader(b))
}

type ibbErrReader struct{ err error }

func (r ibbErrReader) Token() (xml.Token, error) { return nil, r.err }

func (c *Client) handleIBB(iq stanza.IQ, toks []xml.Token, send func(xml.TokenReader)) {
	reply := func(se *stanza.Error) {
		if se != nil {
			send(iq.Error(*se))
			return
		}
		send(iq.Result(nil))
	}
	el, err := decodeIBB(toks)
	if err != nil {
		c.log.Debug("ibb decode failed", "event", "file_ibb_bad", "rule", "decode", "err", err)
		reply(&stanza.Error{Type: stanza.Cancel, Condition: stanza.BadRequest})
		return
	}
	c.mu.Lock()
	n := len(c.callOut)
	se, later := c.ibbSet(iq, el)
	c.callIQSend = append(c.callIQSend, c.callOut[n:]...)
	c.callOut = c.callOut[:n]
	c.mu.Unlock()
	if !later {
		reply(se)
	}
}

func decodeIBB(toks []xml.Token) (any, error) {
	var local string
	for _, t := range toks {
		if se, ok := t.(xml.StartElement); ok {
			local = se.Name.Local
			break
		}
	}
	dec := xml.NewTokenDecoder(tokenReader(toks))
	switch local {
	case "open":
		var e ibbOpen
		if err := dec.Decode(&e); err != nil {
			return nil, err
		}
		return &e, nil
	case "data":
		var e ibbData
		if err := dec.Decode(&e); err != nil {
			return nil, err
		}
		return &e, nil
	case "close":
		var e ibbClose
		if err := dec.Decode(&e); err != nil {
			return nil, err
		}
		return &e, nil
	default:
		return nil, fmt.Errorf("bisat: unknown ibb element %q", local)
	}
}

func ibbSIDOf(el any) string {
	switch e := el.(type) {
	case *ibbOpen:
		return e.SID
	case *ibbData:
		return e.SID
	case *ibbClose:
		return e.SID
	}
	return ""
}

func (c *Client) ibbSet(iq stanza.IQ, el any) (se *stanza.Error, later bool) {
	sid := ibbSIDOf(el)
	var x *xfer
	for _, xf := range c.xfers {
		if (xf.running || xf.outgoing) && xf.s5b == nil && xf.ibbSID == sid && xf.peer.Equal(iq.From) {
			x = xf
			break
		}
	}
	if x == nil {
		return &stanza.Error{Type: stanza.Cancel, Condition: stanza.ItemNotFound}, false
	}
	if x.outgoing {
		if _, ok := el.(*ibbClose); !ok {

			return &stanza.Error{Type: stanza.Cancel, Condition: stanza.NotAcceptable}, false
		}

		c.xferFail(x, "closed_by_peer", ReasonFailedTransport, "closed by peer", xml.Name{}, false)
		return nil, false
	}
	switch e := el.(type) {
	case *ibbOpen:
		return c.ibbOpenSet(x, e), false
	case *ibbData:
		return c.ibbDataSet(x, e, iq)
	case *ibbClose:
		return c.ibbCloseSet(x), false
	}
	return &stanza.Error{Type: stanza.Cancel, Condition: stanza.BadRequest}, false
}

func (c *Client) ibbOpenSet(x *xfer, e *ibbOpen) *stanza.Error {
	if x.opened {

		return &stanza.Error{Type: stanza.Cancel, Condition: stanza.BadRequest}
	}
	if e.Stanza != "" && e.Stanza != "iq" {
		c.xferFail(x, "stanza", ReasonFailedTransport, "", xml.Name{}, false)
		return &stanza.Error{Type: stanza.Cancel, Condition: stanza.NotAcceptable}
	}
	if e.BlockSize != strconv.Itoa(x.blockSize) {

		c.xferFail(x, "block_size", ReasonFailedTransport, "", xml.Name{}, false)
		return &stanza.Error{Type: stanza.Modify, Condition: stanza.ResourceConstraint}
	}
	x.opened = true
	select {
	case x.kick <- struct{}{}:
	default:
	}
	return nil
}

func (c *Client) ibbDataSet(x *xfer, e *ibbData, iq stanza.IQ) (*stanza.Error, bool) {
	if x.ibbClosed {
		return &stanza.Error{Type: stanza.Cancel, Condition: stanza.ItemNotFound}, false
	}
	if !x.opened {
		c.xferFail(x, "not_opened", ReasonFailedTransport, "", xml.Name{}, false)
		return &stanza.Error{Type: stanza.Cancel, Condition: stanza.UnexpectedRequest}, false
	}
	v, err := strconv.ParseUint(e.Seq, 10, 32)
	if err != nil {
		c.xferFail(x, "seq_parse", ReasonFailedTransport, "", xml.Name{}, false)
		return &stanza.Error{Type: stanza.Cancel, Condition: stanza.BadRequest}, false
	}
	if uint16(v) != x.nextSeq {

		c.xferFail(x, "seq_mismatch", ReasonFailedTransport, "", xml.Name{}, true)
		return &stanza.Error{Type: stanza.Cancel, Condition: stanza.UnexpectedRequest}, false
	}
	if strings.ContainsAny(e.Data, "\r\n") || len(e.Data) > base64.StdEncoding.EncodedLen(x.blockSize) {

		c.xferFail(x, "base64_bad", ReasonFailedTransport, "", xml.Name{}, true)
		return &stanza.Error{Type: stanza.Cancel, Condition: stanza.BadRequest}, false
	}
	data, err := base64.StdEncoding.Strict().DecodeString(e.Data)
	if err != nil || len(data) > x.blockSize {
		c.xferFail(x, "base64_bad", ReasonFailedTransport, "", xml.Name{}, true)
		return &stanza.Error{Type: stanza.Cancel, Condition: stanza.BadRequest}, false
	}
	if x.queued+int64(len(data)) > x.wire {
		detail := xml.Name{Space: jingle.NSFileErrors, Local: "file-too-large"}
		c.xferFail(x, "file_too_large", ReasonMediaError, "file-too-large", detail, true)
		return &stanza.Error{Type: stanza.Cancel, Condition: stanza.NotAcceptable}, false
	}
	if len(x.queue) >= maxIBBQueue {

		c.xferFail(x, "flood", ReasonFailedTransport, "flood", xml.Name{}, true)
		return &stanza.Error{Type: stanza.Wait, Condition: stanza.ResourceConstraint}, false
	}
	x.queue = append(x.queue, ibbBlock{data: data, reply: c.ibbBlockReply(x, iq)})
	x.nextSeq++
	x.queued += int64(len(data))
	select {
	case x.kick <- struct{}{}:
	default:
	}
	return nil, true
}

func (c *Client) ibbBlockReply(x *xfer, iq stanza.IQ) func(*stanza.Error) {
	gen := c.smGen
	return func(se *stanza.Error) {
		if c.smGen != gen {
			c.log.Debug("ibb block reply dropped", "event", "file_ibb_reply_dropped", "sid", x.sid)
			return
		}
		var r xml.TokenReader
		if se != nil {
			r = iq.Error(*se)
		} else {
			r = iq.Result(nil)
		}
		c.queueCall(callSend{sid: x.sid, to: x.peer, xfer: true, reply: r})
	}
}

func (c *Client) ibbCloseSet(x *xfer) *stanza.Error {
	x.ibbClosed = true
	if x.queued < x.wire {

		c.xferFail(x, "closed_early", ReasonFailedTransport, "closed early", xml.Name{}, false)
	}
	return nil
}

func xferDrain(x *xfer) {
	for _, b := range x.queue {
		b.reply(&stanza.Error{Type: stanza.Cancel, Condition: stanza.ItemNotFound})
	}
	x.queue = nil
}

func (c *Client) xferFail(x *xfer, rule string, reason CallReason, text string, detail xml.Name, closeIBB bool) {
	c.log.Debug("file ibb failed", "event", "file_ibb_bad", "sid", x.sid, "rule", rule)
	c.xferEnd(x, &TransferEndedError{SID: x.sid, Reason: reason, Text: text, By: CallEndedByLocal})
	if x.held != nil {
		x.held.reply(&stanza.Error{Type: stanza.Cancel, Condition: stanza.ItemNotFound})
		x.held = nil
	}
	xferDrain(x)
	if closeIBB && x.s5b == nil && !x.replacing {
		c.queueCall(callSend{sid: x.sid, to: x.peer, xfer: true, ibb: &ibbElem{name: "close", sid: x.ibbSID}})
	}
	j := &jingle.Jingle{Action: jingle.ActionSessionTerminate, SID: x.sid, Reason: &jingle.Reason{Condition: string(reason), Text: text, Detail: detail}}
	c.queueCall(callSend{sid: x.sid, to: x.peer, xfer: true, j: j})
}

func (c *Client) xferFailLater(x *xfer, rule string, reason CallReason, text string, detail xml.Name, closeIBB bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.xfers[x.sid] != x {
		return
	}
	c.xferFail(x, rule, reason, text, detail, closeIBB)
}

func (c *Client) PendingFileOffer(sid string) (FileOffer, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	x := c.xfers[sid]
	if x == nil || x.outgoing || x.running || x.keyPending {
		return FileOffer{}, false
	}
	ev := x.ev
	ev.Hashes = maps.Clone(ev.Hashes)
	return ev, true
}

func (c *Client) ReceiveFile(ctx context.Context, sid string, w io.Writer, max int64) (verified bool, err error) {
	c.mu.Lock()
	x := c.xfers[sid]
	if x == nil || x.outgoing || x.running || x.keyPending {
		c.mu.Unlock()
		return false, fmt.Errorf("bisat: receive file: %w", ErrNotFound)
	}
	self, ok := c.callSelf(sid)
	if !ok {
		c.mu.Unlock()
		return false, fmt.Errorf("bisat: receive file: %w", ErrNotConnected)
	}
	if max > 0 && x.ev.Size > max {
		c.log.Debug("file too large", "event", "file_too_large", "sid", sid, "size", x.ev.Size, "max", max)
		delete(c.xfers, sid)
		c.markEnded(sid)
		detail := xml.Name{Space: jingle.NSFileErrors, Local: "file-too-large"}
		j := &jingle.Jingle{Action: jingle.ActionSessionTerminate, SID: sid, Reason: &jingle.Reason{Condition: string(ReasonMediaError), Detail: detail}}
		c.queueCall(callSend{sid: sid, to: x.peer, xfer: true, j: j})
		c.mu.Unlock()
		return false, fmt.Errorf("bisat: receive file: %w", ErrFileTooLarge)
	}
	ct := x.offer.Contents[0]
	x.running = true
	var bs int
	content := jingle.Content{Creator: ct.Creator, Name: ct.Name, Senders: ct.Senders}
	var s5bCtx context.Context
	if ct.S5B != nil {
		dst := ct.S5B.DstAddr
		if dst == "" {
			dst = s5b.DstAddr(ct.S5B.SID, x.peer, self)
		}
		var cancel context.CancelFunc
		s5bCtx, cancel = context.WithCancel(context.Background())
		x.s5b = &s5bXfer{sid: ct.S5B.SID, dst: dst, peers: ct.S5B.Peers(maxS5BCandidates), cancel: cancel}
		content.S5B = &jingle.S5BTransport{SID: ct.S5B.SID}
		if c.s5bDirect {
			if h := c.s5bListen(x, s5b.DstAddr(ct.S5B.SID, self, x.peer), ct.S5B.Candidates); h != nil {
				x.s5b.host = h
				content.S5B.Candidates = h.candidates(self)
			}
		}
	} else {
		bs = min(ct.IBB.BlockSize, ibbBlockSize)
		x.ibbSID, x.blockSize = ct.IBB.SID, bs
		content.IBB = &jingle.IBBTransport{BlockSize: bs, SID: ct.IBB.SID}
	}
	x.wire = x.ev.Size
	if x.jet != nil {
		x.wire += 16
	}
	x.kick = make(chan struct{}, 1)
	x.done = make(chan struct{})

	if x.digests == nil {
		x.digests = map[string][]byte{}
	}
	for algo, b := range x.ev.Hashes {
		if _, ok := x.digests[algo]; !ok {
			x.digests[algo] = b
		}
	}

	fd := *ct.FileDesc
	fd.File.Range = nil
	content.FileDesc = &fd
	accept := &jingle.Jingle{
		Action: jingle.ActionSessionAccept, SID: sid, Responder: self.String(),
		Contents: []jingle.Content{content},
	}
	c.queueCall(callSend{sid: sid, to: x.peer, xfer: true, j: accept})
	if x.s5b != nil {
		c.log.Debug("file accept", "event", "file_accept", "sid", sid, "transport", "s5b")
		go c.s5bConnect(s5bCtx, x, x.s5b)
	} else {
		c.log.Debug("file accept", "event", "file_accept", "sid", sid, "transport", "ibb", "block_size", bs)
	}
	c.mu.Unlock()

	var hs map[string]hash.Hash
	var dst io.Writer = w
	var dw io.WriteCloser
	if x.jet != nil {
		var derr error
		dw, derr = aesgcm.DecryptWriter(w, x.jet.key, x.jet.iv)
		if derr != nil {

			return false, fmt.Errorf("bisat: receive file: %w", derr)
		}
		dst = dw
	} else {
		hs = receiveHashes(x)
	}
	timer := time.NewTimer(xferIdle)
	defer timer.Stop()
	var n int64
	for {

		select {
		case <-ctx.Done():
			c.xferFailLater(x, "ctx_cancel", ReasonCancel, "", xml.Name{}, false)
			return false, fmt.Errorf("bisat: receive file: %w", ctx.Err())
		default:
		}

		c.mu.Lock()
		if c.xfers[sid] != x {
			xerr := x.err
			c.mu.Unlock()
			return false, xerr
		}
		if len(x.queue) == 0 {
			c.mu.Unlock()
			select {
			case <-ctx.Done():
				c.xferFailLater(x, "ctx_cancel", ReasonCancel, "", xml.Name{}, false)
				return false, fmt.Errorf("bisat: receive file: %w", ctx.Err())
			case <-x.done:
				return false, x.err
			case <-x.kick:
				resetTimer(timer, xferIdle)
			case <-timer.C:
				c.mu.Lock()
				if c.xfers[sid] != x {
					xerr := x.err
					c.mu.Unlock()
					return false, xerr
				}
				c.mu.Unlock()
				c.xferFailLater(x, "timeout", ReasonConnectivityError, "timeout", xml.Name{}, true)
				return false, &TransferEndedError{SID: sid, Reason: ReasonConnectivityError, Text: "timeout", By: CallEndedByLocal}
			}
			continue
		}
		b := x.queue[0]
		x.queue = x.queue[1:]
		x.held = &b
		c.mu.Unlock()
		if _, werr := dst.Write(b.data); werr != nil {
			c.mu.Lock()
			if x.held == &b {
				x.held = nil
				b.reply(&stanza.Error{Type: stanza.Cancel, Condition: stanza.ResourceConstraint})
			}
			if c.xfers[sid] != x {

				xerr := x.err
				c.mu.Unlock()
				return false, xerr
			}
			c.mu.Unlock()
			c.xferFailLater(x, "write", ReasonFailedApplication, "write", xml.Name{}, false)
			return false, fmt.Errorf("bisat: receive file: %w", werr)
		}
		for _, h := range hs {
			h.Write(b.data)
		}
		n += int64(len(b.data))
		c.mu.Lock()

		if x.held == &b {
			x.held = nil
			b.reply(nil)
		}
		c.mu.Unlock()
		resetTimer(timer, xferIdle)
		if n == x.wire {
			if dw != nil {
				if cerr := dw.Close(); cerr != nil {
					if errors.Is(cerr, aesgcm.ErrAuth) {
						c.xferFailLater(x, "tag_mismatch", ReasonMediaError, "tag mismatch", xml.Name{}, false)
						return false, fmt.Errorf("bisat: receive file: %w", ErrFileMismatch)
					}
					c.xferFailLater(x, "write", ReasonFailedApplication, "write", xml.Name{}, false)
					return false, fmt.Errorf("bisat: receive file: %w", cerr)
				}
			}
			return c.xferFinish(ctx, x, hs, n)
		}
	}
}

func resetTimer(t *time.Timer, d time.Duration) {
	if !t.Stop() {
		select {
		case <-t.C:
		default:
		}
	}
	t.Reset(d)
}

func receiveHashes(x *xfer) map[string]hash.Hash {
	named := map[string]bool{"sha-256": true}
	for algo := range x.ev.Hashes {
		named[algo] = true
	}
	if fd := x.offer.Contents[0].FileDesc; fd != nil {
		for _, h := range fd.File.HashUsed {
			named[h.Algo] = true
		}
	}
	out := map[string]hash.Hash{}
	for algo := range named {
		ch, err := crypto.Parse(algo)
		if err != nil || !ch.Available() || !slices.Contains(fileHashAlgos, ch) {
			continue
		}
		out[algo] = ch.New()
	}
	return out
}

func digestsMatch(hs map[string]hash.Hash, digests map[string][]byte) (verified, mismatch bool) {
	any := false
	for algo, h := range hs {
		d, ok := digests[algo]
		if !ok {
			continue
		}
		any = true
		if !bytes.Equal(h.Sum(nil), d) {
			return false, true
		}
	}
	return any, false
}

func (c *Client) xferFinish(ctx context.Context, x *xfer, hs map[string]hash.Hash, n int64) (bool, error) {
	var verified, mismatch bool
	if x.jet != nil {

		verified = true
	} else {
		c.mu.Lock()

		select {
		case <-x.kick:
		default:
		}
		digests := maps.Clone(x.digests)
		c.mu.Unlock()
		verified, mismatch = digestsMatch(hs, digests)
		if !mismatch && !verified {
			timer := time.NewTimer(xferChecksumWait)

		wait:
			for {
				select {
				case <-timer.C:
					break wait
				case <-x.kick:
					c.mu.Lock()
					digests = maps.Clone(x.digests)
					c.mu.Unlock()
					verified, mismatch = digestsMatch(hs, digests)
					if verified || mismatch {
						timer.Stop()
						break wait
					}
				case <-x.done:
					timer.Stop()
					return false, x.err
				case <-ctx.Done():
					timer.Stop()
					c.xferFailLater(x, "ctx_cancel", ReasonCancel, "", xml.Name{}, false)
					return false, fmt.Errorf("bisat: receive file: %w", ctx.Err())
				}
			}
		}
	}
	if mismatch {
		c.mu.Lock()
		if c.xfers[x.sid] != x {

			xerr := x.err
			c.mu.Unlock()
			return false, xerr
		}
		c.mu.Unlock()
		c.xferFailLater(x, "hash_mismatch", ReasonMediaError, "hash mismatch", xml.Name{}, false)
		return false, fmt.Errorf("bisat: receive file: %w", ErrFileMismatch)
	}
	c.mu.Lock()
	if c.xfers[x.sid] != x {

		xerr := x.err
		c.mu.Unlock()
		return false, xerr
	}

	xferDrain(x)
	c.xferEnd(x, nil)
	c.queueCall(callSend{sid: x.sid, to: x.peer, xfer: true, j: &jingle.Jingle{
		Action: jingle.ActionSessionInfo, SID: x.sid,
		Received: &jingle.Received{Creator: x.creator, Name: x.content},
	}})
	c.queueCall(callSend{sid: x.sid, to: x.peer, xfer: true, j: &jingle.Jingle{
		Action: jingle.ActionSessionTerminate, SID: x.sid,
		Reason: &jingle.Reason{Condition: string(ReasonSuccess)},
	}})
	c.mu.Unlock()
	c.log.Debug("file received", "event", "file_received", "sid", x.sid, "size", n, "verified", verified, "encrypted", x.jet != nil)
	return verified, nil
}
