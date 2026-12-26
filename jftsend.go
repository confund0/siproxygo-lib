// SPDX-License-Identifier: AGPL-3.0-only

package bisat

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/confund0/siproxygo-lib/internal/jingle"
	"github.com/confund0/siproxygo-lib/internal/xmpp/stanza"
)

func (c *Client) xferSendData(ctx context.Context, x *xfer, r io.Reader) error {
	c.mu.Lock()
	if c.xfers[x.sid] != x {
		err := xferErr(x.err)
		c.mu.Unlock()
		return err
	}
	c.queueCall(callSend{sid: x.sid, to: x.peer, xfer: true,
		ibb: &ibbElem{name: "open", sid: x.ibbSID, blockSize: x.blockSize}})
	c.log.Debug("file ibb open sent", "event", "file_ibb_open", "sid", x.sid, "block_size", x.blockSize)
	c.mu.Unlock()

	t := time.NewTimer(xferIdle)
	defer t.Stop()

	live, ack := c.xferWait(ctx, x, t)
	if !live {
		return ack
	}
	if ack != nil {
		return c.xferOpenFailed(x, ack)
	}
	resetTimer(t, xferIdle)

	h := sha256.New()
	var sent int64
	inFlight := 0
	for sent < x.ev.Size {
		buf := make([]byte, min(int64(x.blockSize), x.ev.Size-sent))
		if _, err := io.ReadFull(r, buf); err != nil {
			c.xferFailLater(x, "read", ReasonFailedApplication, "read", xml.Name{}, true)
			return fmt.Errorf("bisat: send file: read: %w", err)
		}
		h.Write(buf)
		if inFlight == 3 {
			live, ack := c.xferWait(ctx, x, t)
			if !live {
				return ack
			}
			if ack != nil {
				return c.xferDataFailed(x, ack)
			}
			resetTimer(t, xferIdle)
			inFlight--
		}
		c.mu.Lock()
		if c.xfers[x.sid] != x {
			err := xferErr(x.err)
			c.mu.Unlock()
			return err
		}
		seq := x.seq
		x.seq++
		c.queueCall(callSend{sid: x.sid, to: x.peer, xfer: true, ibb: &ibbElem{name: "data", sid: x.ibbSID, seq: seq, data: buf}})
		c.mu.Unlock()
		inFlight++
		sent += int64(len(buf))
	}
	for ; inFlight > 0; inFlight-- {
		live, ack := c.xferWait(ctx, x, t)
		if !live {
			return ack
		}
		if ack != nil {
			return c.xferDataFailed(x, ack)
		}
		resetTimer(t, xferIdle)
	}
	c.log.Debug("file sent", "event", "file_sent", "sid", x.sid, "size", x.ev.Size)

	c.mu.Lock()
	if c.xfers[x.sid] != x {
		err := xferErr(x.err)
		c.mu.Unlock()
		return err
	}
	checksum := &jingle.Jingle{Action: jingle.ActionSessionInfo, SID: x.sid, Checksum: &jingle.Checksum{
		Creator: "initiator", Name: x.content,
		File: jingle.File{Hashes: []jingle.Hash{{Algo: "sha-256", Value: base64.StdEncoding.EncodeToString(h.Sum(nil))}}},
	}}
	c.queueCall(callSend{sid: x.sid, to: x.peer, xfer: true, soft: true, j: checksum})
	c.queueCall(callSend{sid: x.sid, to: x.peer, xfer: true, soft: true, ibb: &ibbElem{name: "close", sid: x.ibbSID}})
	x.checksumSent = true
	c.mu.Unlock()

	return c.xferWaitTerminate(ctx, x)
}

func (c *Client) xferSendS5B(ctx context.Context, x *xfer, r io.Reader) error {

	c.mu.Lock()
	sx := x.s5b
	c.mu.Unlock()
	var ready chan struct{}
	if sx != nil {
		ready = sx.ready
	}
	t := time.NewTimer(xferIdle)
	defer t.Stop()
wait:
	for {
		select {
		case <-ready:
			break wait
		case <-x.replaced:
			return c.xferSendData(ctx, x, r)
		case <-ctx.Done():
			c.mu.Lock()
			if c.xfers[x.sid] == x {
				c.xferCancelSend(x)
			}
			c.mu.Unlock()
			return ctx.Err()
		case <-x.done:
			return xferErr(x.err)
		case <-x.kick:
			resetTimer(t, xferIdle)
		case <-t.C:
			c.mu.Lock()
			if c.xfers[x.sid] == x {
				c.xferFail(x, "s5b_idle", ReasonConnectivityError, "timeout", xml.Name{}, false)
			}
			err := xferErr(x.err)
			c.mu.Unlock()
			return err
		}
	}

	conn := sx.conn

	stop := context.AfterFunc(ctx, func() { conn.SetWriteDeadline(time.Unix(1, 0)) })
	defer stop()
	h := sha256.New()
	var sent int64
	for sent < x.ev.Size {
		select {
		case <-ctx.Done():
			c.mu.Lock()
			if c.xfers[x.sid] == x {
				c.xferCancelSend(x)
			}
			c.mu.Unlock()
			return ctx.Err()
		default:
		}
		buf := make([]byte, min(int64(s5bChunk), x.ev.Size-sent))
		if _, err := io.ReadFull(r, buf); err != nil {
			c.xferFailLater(x, "read", ReasonFailedApplication, "read", xml.Name{}, true)
			return fmt.Errorf("bisat: send file: read: %w", err)
		}
		h.Write(buf)
		werr := conn.SetWriteDeadline(time.Now().Add(xferIdle))
		if werr == nil {
			_, werr = conn.Write(buf)
		}
		if werr != nil {
			if ctx.Err() != nil {

				c.mu.Lock()
				if c.xfers[x.sid] == x {
					c.xferCancelSend(x)
				}
				c.mu.Unlock()
				return ctx.Err()
			}
			c.mu.Lock()
			if c.xfers[x.sid] != x {

				err := xferErr(x.err)
				c.mu.Unlock()
				return err
			}
			c.xferFail(x, "s5b_write", ReasonFailedTransport, "", xml.Name{}, false)
			c.mu.Unlock()
			return &TransferEndedError{SID: x.sid, Reason: ReasonFailedTransport, By: CallEndedByLocal}
		}
		sent += int64(len(buf))
	}
	c.log.Debug("file sent", "event", "file_sent", "sid", x.sid, "size", x.ev.Size)

	c.mu.Lock()
	if c.xfers[x.sid] != x {
		err := xferErr(x.err)
		c.mu.Unlock()
		return err
	}
	checksum := &jingle.Jingle{Action: jingle.ActionSessionInfo, SID: x.sid, Checksum: &jingle.Checksum{
		Creator: "initiator", Name: x.content,
		File: jingle.File{Hashes: []jingle.Hash{{Algo: "sha-256", Value: base64.StdEncoding.EncodeToString(h.Sum(nil))}}},
	}}
	c.queueCall(callSend{sid: x.sid, to: x.peer, xfer: true, soft: true, j: checksum})
	x.checksumSent = true
	c.mu.Unlock()

	return c.xferWaitTerminate(ctx, x)
}

func (c *Client) xferWait(ctx context.Context, x *xfer, t *time.Timer) (live bool, err error) {
	select {
	case <-ctx.Done():
		c.mu.Lock()
		if c.xfers[x.sid] == x {
			c.xferCancelSend(x)
		}
		c.mu.Unlock()
		return false, ctx.Err()
	case <-x.done:
		return false, xferErr(x.err)
	case err = <-x.acks:
		c.mu.Lock()
		defer c.mu.Unlock()
		if c.xfers[x.sid] != x {
			return false, xferErr(x.err)
		}
		return true, err
	case <-t.C:
		c.mu.Lock()
		if c.xfers[x.sid] == x {
			c.xferFail(x, "idle", ReasonConnectivityError, "timeout", xml.Name{}, true)
		}
		err = xferErr(x.err)
		c.mu.Unlock()
		return false, err
	}
}

func xferErr(e *TransferEndedError) error {
	if e == nil {
		return nil
	}
	return e
}

func (c *Client) xferCancelSend(x *xfer) {
	if x.s5b == nil && !x.replacing {
		c.queueCall(callSend{sid: x.sid, to: x.peer, xfer: true, ibb: &ibbElem{name: "close", sid: x.ibbSID}})
	}
	term := &jingle.Jingle{Action: jingle.ActionSessionTerminate, SID: x.sid, Reason: &jingle.Reason{Condition: string(ReasonCancel)}}
	c.queueCall(callSend{sid: x.sid, to: x.peer, xfer: true, j: term})
	c.xferEnd(x, &TransferEndedError{SID: x.sid, Reason: ReasonCancel, By: CallEndedByLocal})
}

func (c *Client) xferOpenFailed(x *xfer, ack error) error {
	var se stanza.Error
	cond := ""
	if errors.As(ack, &se) {
		cond = string(se.Condition)
	}
	c.xferFailLater(x, "open_ack", ReasonFailedTransport, cond, xml.Name{}, false)
	return &TransferEndedError{SID: x.sid, Reason: ReasonFailedTransport, Text: cond, By: CallEndedByLocal}
}

func (c *Client) xferDataFailed(x *xfer, ack error) error {
	var se stanza.Error
	errors.As(ack, &se)
	reason, cond := errReason(se)
	closeIBB := reason != ReasonConnectivityError
	if !closeIBB {
		c.xferFailLater(x, "data_ack", ReasonConnectivityError, cond, xml.Name{}, false)
		return &TransferEndedError{SID: x.sid, Reason: ReasonConnectivityError, Text: cond, By: CallEndedByLocal}
	}
	c.xferFailLater(x, "data_ack", ReasonFailedTransport, cond, xml.Name{}, true)
	return &TransferEndedError{SID: x.sid, Reason: ReasonFailedTransport, Text: cond, By: CallEndedByLocal}
}

func (c *Client) xferWaitTerminate(ctx context.Context, x *xfer) error {
	t := time.NewTimer(xferIdle)
	defer t.Stop()
	select {
	case <-ctx.Done():
		c.mu.Lock()
		if c.xfers[x.sid] == x {
			c.xferCancelSend(x)
		}
		c.mu.Unlock()
		return ctx.Err()
	case <-x.done:
		return xferErr(x.err)
	case <-t.C:
		c.mu.Lock()
		if c.xfers[x.sid] != x {
			err := xferErr(x.err)
			c.mu.Unlock()
			return err
		}
		if x.s5b != nil {
			term := &jingle.Jingle{Action: jingle.ActionSessionTerminate, SID: x.sid, Reason: &jingle.Reason{Condition: string(ReasonTimeout)}}
			c.queueCall(callSend{sid: x.sid, to: x.peer, xfer: true, j: term})
			err := &TransferEndedError{SID: x.sid, Reason: ReasonTimeout, By: CallEndedByLocal}
			c.xferEnd(x, err)
			c.mu.Unlock()
			c.log.Debug("file send unconfirmed", "event", "file_send_unconfirmed", "sid", x.sid, "transport", "s5b")
			return err
		}
		term := &jingle.Jingle{Action: jingle.ActionSessionTerminate, SID: x.sid, Reason: &jingle.Reason{Condition: string(ReasonSuccess)}}
		c.queueCall(callSend{sid: x.sid, to: x.peer, xfer: true, j: term})
		c.xferEnd(x, nil)
		c.mu.Unlock()
		c.log.Debug("file send unconfirmed", "event", "file_send_unconfirmed", "sid", x.sid)
		return nil
	}
}
