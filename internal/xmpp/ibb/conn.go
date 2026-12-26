// Copyright 2020 The Mellium Contributors.
// Use of this source code is governed by the BSD 2-clause
// license that can be found in the LICENSE file.

package ibb

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"io"
	"net"
	"sync"
	"time"

	"github.com/confund0/siproxygo-lib/internal/xmpp"
	"github.com/confund0/siproxygo-lib/internal/xmpp/jid"
	"github.com/confund0/siproxygo-lib/internal/xmpp/stanza"
	"mellium.im/xmlstream"
)

type nopContextEncoder struct {
	t xmlstream.Encoder
}

func (n nopContextEncoder) Encode(_ context.Context, v interface{}) error {
	return n.t.Encode(v)
}

type stanzaWriter struct {
	s             *xmpp.Session
	t             xmlstream.Encoder
	sid           string
	acked         bool
	seq           uint16
	to            jid.JID
	writeDeadline time.Time
}

func (w *stanzaWriter) Write(p []byte) (int, error) {
	data := dataPayload{
		Seq:  w.seq,
		SID:  w.sid,
		Data: p,
	}

	ctx := context.Background()
	if !w.writeDeadline.IsZero() {
		var cancel context.CancelFunc
		ctx, cancel = context.WithDeadline(ctx, w.writeDeadline)
		defer cancel()
	}

	var e interface {
		Encode(context.Context, interface{}) error
	} = w.s
	if w.t != nil {
		e = nopContextEncoder{w.t}
	}

	var err error
	if w.acked {
		if w.t == nil {
			err = w.s.UnmarshalIQ(ctx, dataIQ{
				IQ: stanza.IQ{
					Type: stanza.SetIQ,
					To:   w.to,
				},
				Data: data,
			}.TokenReader(), nil)
		} else {
			err = e.Encode(ctx, dataIQ{
				IQ: stanza.IQ{
					Type: stanza.SetIQ,
					To:   w.to,
				},
				Data: data,
			})
		}
	} else {
		err = e.Encode(ctx, dataMessage{
			Message: stanza.Message{
				To: w.to,
			},
			Data: data,
		})
	}
	if err != nil {
		return 0, err
	}
	w.seq++
	return len(p), nil
}

type Conn struct {
	closeFlushFunc func() error
	handler        *Handler
	readBuf        *bytes.Buffer
	readLock       sync.Mutex
	readReady      chan struct{}
	writeLock      sync.Mutex
	readDeadline   time.Time
	s              *xmpp.Session
	writeBuf       *bufio.Writer
	seq            uint16
	closed         bool
	stanzaWriter   *stanzaWriter
	maxBufSize     int
}

func newConn(h *Handler, s *xmpp.Session, iq openIQ, recv bool, maxBufSize int) *Conn {
	if maxBufSize < int(iq.Open.BlockSize) && maxBufSize > 0 {
		maxBufSize = 2 * int(iq.Open.BlockSize)
	}
	var to jid.JID
	if recv {
		to = iq.IQ.From
	} else {
		to = iq.IQ.To
	}

	stanzaWrite := &stanzaWriter{
		sid:   iq.Open.SID,
		acked: iq.Open.Stanza == "iq" || iq.Open.Stanza == "",
		to:    to,
		s:     s,
	}
	b64Writer := base64.NewEncoder(base64.StdEncoding, stanzaWrite)
	blockSize := iq.Open.BlockSize
	if blockSize == 0 {
		blockSize = BlockSize
	}

	return &Conn{
		readBuf:        bytes.NewBuffer(make([]byte, 0, blockSize)),
		readReady:      make(chan struct{}),
		s:              s,
		writeBuf:       bufio.NewWriterSize(b64Writer, int(blockSize)),
		closeFlushFunc: b64Writer.Close,
		handler:        h,
		stanzaWriter:   stanzaWrite,
		maxBufSize:     maxBufSize,
	}
}

func (c *Conn) SID() string {
	return c.stanzaWriter.sid
}

func (c *Conn) Stanza() string {
	if c.stanzaWriter.acked {
		return "iq"
	}
	return "message"
}

func (c *Conn) Read(b []byte) (n int, err error) {
	c.readLock.Lock()
	defer c.readLock.Unlock()

	if c.readBuf.Len() == 0 {
		c.readLock.Unlock()
		<-c.readReady
		c.readLock.Lock()
	}

	return c.readBuf.Read(b)
}

func (c *Conn) Write(b []byte) (n int, err error) {
	if c.closed {
		return 0, io.EOF
	}
	c.writeLock.Lock()
	defer c.writeLock.Unlock()

	return c.writeBuf.Write(b)
}

func (c *Conn) LocalAddr() net.Addr {
	return c.s.LocalAddr()
}

func (c *Conn) RemoteAddr() net.Addr {
	return c.stanzaWriter.to
}

func (c *Conn) Size() int {
	return c.writeBuf.Size()
}

func (c *Conn) Flush() error {
	return c.flush(nil)
}

func (c *Conn) flush(t xmlstream.Encoder) error {
	if t == nil {
		c.writeLock.Lock()
		defer c.writeLock.Unlock()
		return c.writeBuf.Flush()
	}

	c.stanzaWriter.t = t
	return c.writeBuf.Flush()
}

func (c *Conn) Close() error {
	if c.closed {
		return nil
	}
	c.closed = true

	err := c.Flush()
	if err != nil {
		return err
	}
	err = c.closeFlushFunc()
	if err != nil {
		return err
	}

	ctx := context.Background()
	if !c.stanzaWriter.writeDeadline.IsZero() {
		var cancel context.CancelFunc
		ctx, cancel = context.WithDeadline(ctx, c.stanzaWriter.writeDeadline)
		defer cancel()
	}
	respReadCloser, err := c.s.SendIQElement(ctx, closePayload(c.stanzaWriter.sid), stanza.IQ{
		To:   c.stanzaWriter.to,
		Type: stanza.SetIQ,
	})
	if err != nil {
		return err
	}
	close(c.readReady)
	return respReadCloser.Close()
}

func (c *Conn) closeNoNotify(t xmlstream.Encoder) error {
	if c.closed {
		return nil
	}
	c.closed = true

	c.handler.rmStream(c.stanzaWriter.sid)

	err := c.flush(t)
	if err != nil {
		return err
	}

	close(c.readReady)
	return c.closeFlushFunc()
}

func (c *Conn) SetReadBuffer(max int) {

	if max < c.writeBuf.Size() && max > 0 {
		max = c.writeBuf.Size()
	}
	c.maxBufSize = max
}

func (c *Conn) SetDeadline(t time.Time) error {
	c.readDeadline = t
	c.stanzaWriter.writeDeadline = t
	return nil
}

func (c *Conn) SetReadDeadline(t time.Time) error {
	c.readDeadline = t
	return nil
}

func (c *Conn) SetWriteDeadline(t time.Time) error {
	c.stanzaWriter.writeDeadline = t
	return nil
}
