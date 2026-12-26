// Copyright 2020 The Mellium Contributors.
// Use of this source code is governed by the BSD 2-clause
// license that can be found in the LICENSE file.

package ibb

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/xml"
	"errors"
	"sync"

	"github.com/confund0/siproxygo-lib/internal/xmpp"
	"github.com/confund0/siproxygo-lib/internal/xmpp/internal/attr"
	"github.com/confund0/siproxygo-lib/internal/xmpp/jid"
	"github.com/confund0/siproxygo-lib/internal/xmpp/mux"
	"github.com/confund0/siproxygo-lib/internal/xmpp/stanza"
	"mellium.im/xmlstream"
)

const NS = `http://jabber.org/protocol/ibb`

const (
	BlockSize = 1 << 11

	MaxBufferSize = 1 << 18
)

func Handle(h *Handler) mux.Option {
	data := xml.Name{Space: NS, Local: "data"}
	return func(m *mux.ServeMux) {
		mux.Message(stanza.NormalMessage, data, h)(m)
		mux.IQ(stanza.SetIQ, data, h)(m)
		mux.IQ(stanza.SetIQ, xml.Name{Space: NS, Local: "open"}, h)(m)
		mux.IQ(stanza.SetIQ, xml.Name{Space: NS, Local: "close"}, h)(m)
	}
}

type Handler struct {
	mu      sync.Mutex
	streams map[string]*Conn
	l       map[string]*Listener
	lM      sync.Mutex
}

func (h *Handler) Listen(s *xmpp.Session) *Listener {
	addrStr := s.LocalAddr().String()

	if h.l == nil {
		h.l = make(map[string]*Listener)
	}
	h.lM.Lock()
	defer h.lM.Unlock()
	l, ok := h.l[addrStr]
	if ok {
		return l
	}
	l = &Listener{
		s: s,
		h: h,
		c: make(chan *Conn),
	}
	h.l[addrStr] = l
	return l
}

func (h *Handler) HandleMessage(msg stanza.Message, t xmlstream.TokenReadEncoder) error {
	d := xml.NewTokenDecoder(t)
	p := dataMessage{}
	err := d.Decode(&p)
	if err != nil {
		return err
	}
	return handlePayload(h, msg, p.Data, t)
}

func (h *Handler) HandleIQ(iq stanza.IQ, t xmlstream.TokenReadEncoder, start *xml.StartElement) error {
	switch start.Name.Local {
	case "open":
		d := xml.NewTokenDecoder(xmlstream.MultiReader(xmlstream.Token(*start), t))
		p := openPayload{}
		err := d.Decode(&p)
		if err != nil {
			return err
		}
		return handleOpen(h, openIQ{
			IQ:   iq,
			Open: p,
		}, t)
	case "close":
		_, sid := attr.Get(start.Attr, "sid")

		conn, ok := h.streams[sid]
		if !ok {
			_, err := xmlstream.Copy(t, iq.Error(stanza.Error{
				Type:      stanza.Cancel,
				Condition: stanza.ItemNotFound,
			}))
			return err
		}

		_, err := xmlstream.Copy(xmlstream.Discard(), t)
		if err != nil {
			return err
		}
		err = conn.closeNoNotify(t)
		if err != nil {
			return err
		}
		_, err = xmlstream.Copy(t, iq.Result(nil))
		return err
	case "data":
		d := xml.NewTokenDecoder(xmlstream.MultiReader(xmlstream.Token(*start), t))
		p := dataPayload{}
		err := d.Decode(&p)
		if err != nil {
			return err
		}
		return handlePayload(h, iq, p, t)
	}

	_, err := xmlstream.Copy(t, iq.Error(stanza.Error{
		Type:      stanza.Modify,
		Condition: stanza.FeatureNotImplemented,
	}))
	return err
}

func handleOpen(h *Handler, iq openIQ, e xmlstream.Encoder) error {
	to := iq.To.String()
	h.lM.Lock()
	l, ok := h.l[to]
	if !ok {
		l, ok = h.l[""]
	}
	h.lM.Unlock()
	if !ok {
		_, err := xmlstream.Copy(e, iq.Error(stanza.Error{
			Type:      stanza.Cancel,
			Condition: stanza.NotAcceptable,
		}))
		return err
	}

	_, err := xmlstream.Copy(e, iq.Result(nil))
	if err != nil {
		return err
	}
	conn := newConn(h, l.s, iq, true, MaxBufferSize)
	h.addStream(iq.Open.SID, conn)

	l.eLock.Lock()
	defer l.eLock.Unlock()
	key := iq.From.String() + ":" + iq.Open.SID
	expect, ok := l.expected[key]
	if ok {
		delete(l.expected, key)
		expect.c <- conn
		return nil
	}
	l.c <- conn
	return nil
}

type errorResponder interface {
	Error(stanza.Error) xml.TokenReader
}

func handlePayload(h *Handler, errResp errorResponder, p dataPayload, e xmlstream.Encoder) error {
	conn, ok := h.streams[p.SID]
	if !ok {
		_, err := xmlstream.Copy(e, errResp.Error(stanza.Error{
			Type:      stanza.Cancel,
			Condition: stanza.ItemNotFound,
		}))
		return err
	}

	if p.Seq != conn.seq {
		_, err := xmlstream.Copy(e, errResp.Error(stanza.Error{
			Type:      stanza.Cancel,
			Condition: stanza.UnexpectedRequest,
		}))
		return err
	}
	conn.seq++

	conn.readLock.Lock()
	defer conn.readLock.Unlock()
	var inputErr base64.CorruptInputError
	dataLen := base64.StdEncoding.DecodedLen(len(p.Data))

	if conn.maxBufSize > 0 && conn.readBuf.Len()+dataLen > conn.maxBufSize {
		_, err := xmlstream.Copy(e, errResp.Error(stanza.Error{
			Type:      stanza.Wait,
			Condition: stanza.ResourceConstraint,
		}))
		return err
	}
	b64Reader := base64.NewDecoder(base64.StdEncoding, bytes.NewReader(p.Data))
	_, err := conn.readBuf.ReadFrom(b64Reader)
	if errors.As(err, &inputErr) {
		_, err := xmlstream.Copy(e, errResp.Error(stanza.Error{
			Type:      stanza.Cancel,
			Condition: stanza.BadRequest,
		}))
		return err
	}
	if err != nil {
		return err
	}

	iq, ok := errResp.(stanza.IQ)
	if e != nil && ok {
		_, err := xmlstream.Copy(e, iq.Result(nil))
		if err != nil {
			return err
		}
	}

	select {
	case conn.readReady <- struct{}{}:
	default:
	}
	return nil
}

func (h *Handler) Open(ctx context.Context, s *xmpp.Session, to jid.JID) (*Conn, error) {
	sid := attr.RandomID()
	return open(ctx, h, true, s, stanza.IQ{To: to}, 0, sid)
}

func (h *Handler) OpenIQ(ctx context.Context, iq stanza.IQ, s *xmpp.Session, ack bool, blockSize uint16, sid string) (*Conn, error) {
	return open(ctx, h, ack, s, iq, blockSize, sid)
}

func open(ctx context.Context, h *Handler, acked bool, s *xmpp.Session, start stanza.IQ, blockSize uint16, sid string) (*Conn, error) {
	iq := openIQ{
		IQ: start,
	}
	iq.Type = stanza.SetIQ
	iq.Open.SID = sid
	if acked {
		iq.Open.Stanza = "iq"
	} else {
		iq.Open.Stanza = "message"
	}
	if blockSize == 0 {
		iq.Open.BlockSize = BlockSize
	} else {
		iq.Open.BlockSize = blockSize
	}

	resp, err := s.SendIQ(ctx, iq.TokenReader())
	if err != nil {
		return nil, err
	}

	defer resp.Close()

	conn, err := newConn(h, s, iq, false, MaxBufferSize), nil
	if err != nil {
		return nil, err
	}
	h.addStream(sid, conn)
	return conn, nil
}

func (h *Handler) addStream(sid string, conn *Conn) {
	h.mu.Lock()
	defer h.mu.Unlock()

	if h.streams == nil {
		h.streams = make(map[string]*Conn)
	}
	h.streams[sid] = conn
}

func (h *Handler) rmStream(sid string) {
	h.mu.Lock()
	defer h.mu.Unlock()

	delete(h.streams, sid)
}
