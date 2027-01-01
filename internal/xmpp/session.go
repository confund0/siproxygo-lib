// Copyright 2016 The Mellium Contributors.
// Use of this source code is governed by the BSD 2-clause
// license that can be found in the LICENSE file.

//go:generate go run -tags=tools golang.org/x/tools/cmd/stringer -type=SessionState

package xmpp

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"sync"
	"time"

	"github.com/confund0/siproxygo-lib/internal/xmpp/dial"
	"github.com/confund0/siproxygo-lib/internal/xmpp/internal/attr"
	"github.com/confund0/siproxygo-lib/internal/xmpp/internal/marshal"
	"github.com/confund0/siproxygo-lib/internal/xmpp/internal/ns"
	intstream "github.com/confund0/siproxygo-lib/internal/xmpp/internal/stream"
	"github.com/confund0/siproxygo-lib/internal/xmpp/internal/wskey"
	"github.com/confund0/siproxygo-lib/internal/xmpp/jid"
	"github.com/confund0/siproxygo-lib/internal/xmpp/stanza"
	"github.com/confund0/siproxygo-lib/internal/xmpp/stream"
	"mellium.im/xmlstream"
)

var (
	ErrInputStreamClosed  = errors.New("xmpp: attempted to read token from closed stream")
	ErrOutputStreamClosed = errors.New("xmpp: attempted to write token to closed stream")

	ErrPeerStream = intstream.ErrPeer

	ErrReplyLater = errors.New("xmpp: IQ reply comes later")
)

var errNotStart = errors.New("xmpp: SendElement did not begin with a StartElement")

type earlyCloser struct {
	r xml.TokenReader
	c io.Closer
}

func (ec earlyCloser) Token() (xml.Token, error) {
	tok, err := ec.r.Token()
	if err == io.EOF {
		e := ec.c.Close()
		if e != nil {
			err = e
		}
	}
	return tok, err
}

type deferWriter struct {
	s *Session
	w xmlstream.TokenWriteFlushCloser
}

func (dw *deferWriter) EncodeToken(t xml.Token) error {
	if dw.w == nil {
		dw.w = dw.s.TokenWriter()
	}
	return dw.w.EncodeToken(t)
}

func (dw *deferWriter) Close() error {
	if dw.w == nil {
		return nil
	}
	return dw.w.Close()
}

func (dw *deferWriter) Flush() error {
	if dw.w == nil {
		return nil
	}
	return dw.w.Flush()
}

var aLongTimeAgo = time.Unix(1, 0)

type ctxMutex chan struct{}

func (m ctxMutex) Lock() { m <- struct{}{} }

func (m ctxMutex) Unlock() {
	select {
	case <-m:
	default:
		panic("xmpp: unlock of unlocked ctxMutex")
	}
}

func (m ctxMutex) LockCtx(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	select {
	case m <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

type SessionState uint8

const (
	Secure SessionState = 1 << iota

	Authn

	Ready

	Received

	OutputStreamClosed

	InputStreamClosed

	S2S
)

type tokenReadChan struct {
	stanzaName xml.Name
	to         string
	c          chan xmlstream.TokenReadCloser

	routed func(error)
}

type iqWaiters struct {
	mu   sync.Mutex
	m    map[string]tokenReadChan
	done chan struct{}
	err  error
}

func (w *iqWaiters) fail(err error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	select {
	case <-w.done:
		return
	default:
	}
	w.err = err
	close(w.done)
}

type Session struct {
	conn      net.Conn
	connState func() tls.ConnectionState

	state      SessionState
	stateMutex sync.RWMutex

	features map[string]interface{}

	negotiated map[string]struct{}

	log *slog.Logger

	waiters *iqWaiters

	in struct {
		stream.Info
		d      xml.TokenReader
		ctx    context.Context
		cancel context.CancelFunc
		sync.Locker
	}
	out struct {
		stream.Info
		e interface {
			xmlstream.TokenWriter
			xmlstream.Flusher
		}
		ctxMutex
	}

	ws bool

	sm        *SM
	smResumed bool
	smTried   bool

	smQueued func()

	smEarly int

	sasl2 *SASL2Info

	outBroken error
}

var _ tlsConn = (*Session)(nil)

func (s *Session) ConnectionState() tls.ConnectionState {
	if s.connState == nil {
		return tls.ConnectionState{}
	}
	return s.connState()
}

func NewSession(ctx context.Context, location, origin jid.JID, rw io.ReadWriter, state SessionState, negotiate Negotiator) (*Session, error) {
	return negotiateSession(ctx, location, origin, rw, state, negotiate)
}

func ReceiveSession(ctx context.Context, rw io.ReadWriter, state SessionState, negotiate Negotiator) (*Session, error) {
	return negotiateSession(ctx, jid.JID{}, jid.JID{}, rw, Received|state, negotiate)
}

func ctxDeadline(ctx context.Context, set func(time.Time) error) func() {
	done := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {

		set(aLongTimeAgo)
		close(done)
	})
	return func() {
		if !stop() {
			<-done

			set(time.Time{})
		}
	}
}

type loggerKey struct{}

func WithLogger(ctx context.Context, l *slog.Logger) context.Context {
	return context.WithValue(ctx, loggerKey{}, l)
}

type teeKey struct{}

type teeWriters struct{ in, out io.Writer }

func WithTee(ctx context.Context, in, out io.Writer) context.Context {
	return context.WithValue(ctx, teeKey{}, teeWriters{in: in, out: out})
}

func negotiateSession(ctx context.Context, location, origin jid.JID, rw io.ReadWriter, state SessionState, negotiate Negotiator) (*Session, error) {
	if negotiate == nil {
		panic("xmpp: attempted to negotiate session with nil negotiator")
	}

	if conn, ok := rw.(net.Conn); ok {
		defer ctxDeadline(ctx, conn.SetDeadline)()
	}

	wsCtx := ctx.Value(wskey.Key{})
	log := slog.New(slog.DiscardHandler)
	if l, ok := ctx.Value(loggerKey{}).(*slog.Logger); ok && l != nil {
		log = l
	}
	s := &Session{
		conn:       newConn(rw, nil),
		features:   make(map[string]interface{}),
		negotiated: make(map[string]struct{}),
		waiters:    &iqWaiters{m: make(map[string]tokenReadChan), done: make(chan struct{})},
		log:        log,
		state:      state,
		ws:         wsCtx != nil,
	}

	if s.state&Received == Received {
		s.in.Info.To = location
		s.in.Info.From = origin
		s.out.Info.To = origin
		s.out.Info.From = location
	} else {
		s.in.Info.To = origin
		s.in.Info.From = location
		s.out.Info.To = location
		s.out.Info.From = origin
	}

	if tc, ok := s.conn.(tlsConn); ok {
		s.connState = tc.ConnectionState
	}
	s.out.ctxMutex = make(ctxMutex, 1)
	s.in.Locker = &sync.Mutex{}
	s.in.d = intstream.NewDecoder(s.conn)
	s.out.e = xml.NewEncoder(s.conn)
	s.in.ctx, s.in.cancel = context.WithCancel(context.Background())

	if _, ok := s.conn.(*tls.Conn); ok {
		s.state |= Secure
	}

	var data interface{}
	for s.state&Ready == 0 {
		var mask SessionState
		var err error

		if rw != nil {
			s.in.Info = stream.Info{
				To:   s.in.Info.To,
				From: s.in.Info.From,
			}
			s.out.Info = stream.Info{
				To:   s.out.Info.To,
				From: s.out.Info.From,
			}
		}
		mask, rw, data, err = negotiate(ctx, &s.in.Info, &s.out.Info, s, data)
		if err != nil {
			return s, err
		}
		if rw != nil {
			for k := range s.features {
				delete(s.features, k)
			}
			for k := range s.negotiated {
				delete(s.negotiated, k)
			}
			s.conn = newConn(rw, s.conn)
			if tc, ok := s.conn.(tlsConn); ok {
				s.connState = tc.ConnectionState
			}
			s.in.d = intstream.NewDecoder(s.conn)
			s.out.e = xml.NewEncoder(s.conn)
		}
		s.state |= mask
	}

	s.in.d = intstream.Reader(s.in.d, s.ws)
	se := &stanzaEncoder{TokenWriteFlusher: s.out.e, ns: s.out.Info.XMLNS, s: s}
	if s.out.Info.XMLNS == stanza.NSServer {
		se.from = s.LocalAddr()
	}
	s.out.e = se

	return s, nil
}

func newSessionOrClose(ctx context.Context, location, origin jid.JID, conn net.Conn, state SessionState, negotiate Negotiator) (*Session, error) {
	s, err := NewSession(ctx, location, origin, conn, state, negotiate)
	if err != nil {

		conn.Close()
	}
	return s, err
}

func DialSession(ctx context.Context, location, origin jid.JID, state SessionState, negotiate Negotiator) (*Session, error) {
	var conn net.Conn
	var err error
	if state&S2S == S2S {
		conn, err = dial.Server(ctx, "tcp", location)
	} else {
		conn, err = dial.Client(ctx, "tcp", origin)
	}
	if err != nil {
		return nil, err
	}
	return newSessionOrClose(ctx, location, origin, conn, state, negotiate)
}

func DialClientSession(ctx context.Context, origin jid.JID, features ...StreamFeature) (*Session, error) {
	conn, err := dial.Client(ctx, "tcp", origin)
	if err != nil {
		return nil, err
	}
	return newSessionOrClose(ctx, origin.Domain(), origin, conn, 0, NewNegotiator(func(*Session, *StreamConfig) StreamConfig {
		return StreamConfig{
			Features: features,
		}
	}))
}

func DialServerSession(ctx context.Context, location, origin jid.JID, features ...StreamFeature) (*Session, error) {
	conn, err := dial.Server(ctx, "tcp", location)
	if err != nil {
		return nil, err
	}
	return newSessionOrClose(ctx, location, origin, conn, S2S, NewNegotiator(func(*Session, *StreamConfig) StreamConfig {
		return StreamConfig{
			Features: features,
		}
	}))
}

func NewClientSession(ctx context.Context, origin jid.JID, rw io.ReadWriter, features ...StreamFeature) (*Session, error) {

	var teeIn, teeOut io.Writer
	if tw, ok := ctx.Value(teeKey{}).(teeWriters); ok {
		teeIn, teeOut = tw.in, tw.out
	}
	s, err := NewSession(ctx, origin.Domain(), origin, rw, 0, NewNegotiator(func(*Session, *StreamConfig) StreamConfig {
		return StreamConfig{
			Lang:     "en",
			Features: features,
			TeeIn:    teeIn,
			TeeOut:   teeOut,
		}
	}))
	if err != nil {
		return s, err
	}

	_, bound := s.negotiated[ns.Bind]
	bound = bound || s.SMResumed()
	if info, ok := s.SASL2Info(); ok && info.Bound {
		bound = true
	}
	for _, f := range features {
		switch {
		case f.Name.Space == ns.SASL && s.State()&Authn == 0:
			err = errors.New("xmpp: stream ready without SASL")
		case f.Name.Space == ns.Bind && !bound:
			err = errors.New("xmpp: stream ready without resource binding")
		}
		if err != nil {
			s.Conn().Close()
			return nil, err
		}
	}
	if s.SMResumed() {
		if err := s.smResend(ctx); err != nil {
			s.Conn().Close()
			return nil, err
		}
	}
	return s, nil
}

func ReceiveClientSession(ctx context.Context, origin jid.JID, rw io.ReadWriter, features ...StreamFeature) (*Session, error) {
	return ReceiveSession(ctx, rw, 0, NewNegotiator(func(*Session, *StreamConfig) StreamConfig {
		return StreamConfig{
			Features: features,
		}
	}))
}

func NewServerSession(ctx context.Context, location, origin jid.JID, rw io.ReadWriter, features ...StreamFeature) (*Session, error) {
	return NewSession(ctx, location, origin, rw, S2S, NewNegotiator(func(*Session, *StreamConfig) StreamConfig {
		return StreamConfig{
			Features: features,
		}
	}))
}

func ReceiveServerSession(ctx context.Context, location, origin jid.JID, rw io.ReadWriter, features ...StreamFeature) (*Session, error) {
	return ReceiveSession(ctx, rw, S2S, NewNegotiator(func(*Session, *StreamConfig) StreamConfig {
		return StreamConfig{
			Features: features,
		}
	}))
}

func (s *Session) Serve(h Handler) (err error) {
	if h == nil {
		h = nopHandler{}
	}

	defer func() {
		s.closeInputStream()
		e := s.Close()
		if err == nil {
			err = e
		}
	}()

	for {
		select {
		case <-s.in.ctx.Done():
			return s.in.ctx.Err()
		default:
		}
		err := handleInputStream(s, h)
		switch err {
		case nil:

		case io.EOF:
			return nil
		default:

			if errors.Is(err, net.ErrClosed) && s.State()&OutputStreamClosed != 0 {
				s.stateMutex.RLock()
				broken := s.outBroken
				s.stateMutex.RUnlock()
				if broken != nil {
					return broken
				}
				return nil
			}

			var opErr *net.OpError
			if errors.As(err, &opErr) && opErr.Op == "write" {
				if pe := s.peerStreamError(); pe != nil {
					s.log.Debug("write failed, peer sent a stream error", "event", "write_failed_peer_error", "err", err)
					err = pe
				}
			}
			return s.sendError(err)
		}
	}
}

func (s *Session) peerStreamError() error {
	if err := s.conn.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		s.log.Debug("read deadline not set", "event", "read_deadline_failed", "err", err)
	}
	r := s.TokenReader()

	defer r.Close()
	for {
		if _, err := r.Token(); err != nil {
			if errors.Is(err, intstream.ErrPeer) {
				return err
			}
			return nil
		}
	}
}

func (s *Session) SetLogger(l *slog.Logger) {
	if l == nil {
		l = slog.New(slog.DiscardHandler)
	}
	s.log = l
}

func (s *Session) Logger() *slog.Logger {
	return s.log
}

func (s *Session) sendError(err error) (e error) {
	s.out.Lock()
	defer s.out.Unlock()
	s.stateMutex.Lock()
	defer s.stateMutex.Unlock()

	if s.state&OutputStreamClosed == OutputStreamClosed {
		return err
	}

	if errors.Is(err, errOpenElement) {
		s.state |= OutputStreamClosed
		s.failWaitersIfNoResume()
		s.log.Debug("handler error with open element, no stream end", "event", "handler_error_open", "err", err)
		return err
	}

	peerErr := errors.Is(err, intstream.ErrPeer)
	var netErr net.Error
	if peerErr || errors.As(err, &netErr) {
		if !peerErr {
			s.log.Debug("transport error, no stream error", "event", "transport_error", "err", err)
		}
		if e = s.closeSession(); e != nil {
			s.log.Debug("stream close after error failed", "event", "error_close_failed", "err", e)
		}
		return err
	}

	se := stream.InternalServerError
	var syntaxErr *xml.SyntaxError
	if !errors.As(err, &se) && errors.As(err, &syntaxErr) {
		se = stream.NotWellFormed
	}

	if e = s.writeStreamError(se); e != nil {
		s.log.Debug("stream error write failed", "event", "stream_error_write_failed", "err", e)
	}
	return err
}

func (s *Session) writeStreamError(se stream.Error) error {
	if err := s.out.e.Flush(); err != nil {
		return err
	}

	var b bytes.Buffer
	enc := xml.NewEncoder(&b)
	if _, err := se.WriteXML(enc); err != nil {
		return err
	}
	if err := enc.Flush(); err != nil {
		return err
	}
	if err := intstream.Close(&b, &s.out.Info); err != nil {
		return err
	}
	s.state |= OutputStreamClosed
	s.failWaitersIfNoResume()
	_, err := s.Conn().Write(b.Bytes())
	return err
}

var errOpenElement = errors.New("xmpp: handler error with an element left open")

type nopHandler struct{}

func (nopHandler) HandleXMPP(xmlstream.TokenReadEncoder, *xml.StartElement) error {
	return nil
}

func handleInputStream(s *Session, handler Handler) (err error) {
	discard := xmlstream.Discard()
	rc := s.TokenReader()

	defer rc.Close()
	r := intstream.Reader(rc, s.ws)

	tok, err := r.Token()
	if err != nil {
		return err
	}

	var start xml.StartElement
	switch t := tok.(type) {
	case xml.StartElement:
		start = t
	case xml.CharData:
		return nil
	default:

		return fmt.Errorf("xmpp: stream in a bad state, expected start element or whitespace but got %T", tok)
	}

	if start.Name.Space == NSSM {
		return s.handleSM(r, start)
	}

	if start.Name.Space == stream.NS && start.Name.Local == featuresLocal {
		s.log.Debug("features after session up", "event", "features_skipped")
		for depth := 1; depth > 0; {
			tok, err := r.Token()
			if err != nil {
				return err
			}
			switch tok.(type) {
			case xml.StartElement:
				depth++
			case xml.EndElement:
				depth--
			}
		}
		return nil
	}

	isStanza := stanza.Is(start.Name, s.in.XMLNS)
	if isStanza {
		for i, attr := range start.Attr {
			if attr.Name.Local == "from" {
				local := s.LocalAddr().Bare().String()

				if attr.Value == local {
					start.Attr[i].Value = ""
				}
				break
			}
		}
	}

	iqOk := isIQ(start.Name)
	_, _, id, typ := getIDTyp(start.Attr)

	if typ == string(stanza.ResultIQ) || typ == "error" {
		s.waiters.mu.Lock()
		readerChan, ok := s.waiters.m[id]
		s.waiters.mu.Unlock()
		emptySpace := xml.Name{Local: start.Name.Local}
		if ok && (readerChan.stanzaName == start.Name || readerChan.stanzaName == emptySpace) {
			_, from := attr.Get(start.Attr, "from")
			if !s.respFromOK(readerChan.to, from) {
				s.log.Debug("response from wrong sender", "event", "resp_bad_from", "id", id, "from", from, "to", readerChan.to)
				goto handle
			}

			toks, err := xmlstream.ReadAll(xmlstream.Inner(r))
			if err != nil {
				return err
			}

			if readerChan.routed != nil {
				rr := tokensResp(start, toks)
				tok, rerr := rr.Token()
				if rerr == nil {
					if rstart, ok := tok.(xml.StartElement); ok {
						_, rerr = stanza.UnmarshalIQError(rr, rstart)
					}
				}

				rr.Close()
				readerChan.routed(rerr)
			}

			select {
			case readerChan.c <- tokensResp(start, toks):
			default:
			}
			s.smHandled()
			return nil
		}
	}

handle:
	w := &deferWriter{s: s}
	defer w.Close()
	rw := &responseChecker{
		TokenReader: earlyCloser{
			r: xmlstream.InnerElement(r),
			c: rc,
		},
		TokenWriter: w,
		id:          id,
	}
	err = handler.HandleXMPP(rw, &start)
	replyLater := errors.Is(err, ErrReplyLater)
	if err != nil && !replyLater {

		if rw.level != 0 {
			return fmt.Errorf("%w: %w", errOpenElement, err)
		}
		se := stream.Error{}
		if errors.As(err, &se) {
			return err
		}
		s.log.Debug("handler error", "event", "handler_error", "name", start.Name.Local, "id", id, "err", err)
	}

	if err := w.Close(); errors.Is(err, ErrOutputStreamClosed) {
		goto out
	} else if err != nil {
		return err
	}

	if iqNeedsResp := typ == string(stanza.GetIQ) || typ == string(stanza.SetIQ); iqOk && iqNeedsResp && !rw.wroteResp && !replyLater {

		if id == "" {
			s.log.Debug("IQ without id, no reply", "event", "iq_no_id", "type", typ)
			goto out
		}

		s.out.Lock()
		defer s.out.Unlock()
		s.stateMutex.RLock()
		defer s.stateMutex.RUnlock()
		if s.state&OutputStreamClosed == OutputStreamClosed {
			goto out
		}
		_, fromAttr := attr.Get(start.Attr, "from")
		var to jid.JID
		if fromAttr != "" {
			to, err = jid.Parse(fromAttr)
			if err != nil {
				s.log.Debug("bad from, no default reply", "event", "bad_from", "id", id, "err", err)
				goto out
			}
		}
		_, err := xmlstream.Copy(s.out.e, stanza.IQ{
			ID:   id,
			Type: stanza.ErrorIQ,
			To:   to,
		}.Wrap(stanza.Error{
			Type:      stanza.Cancel,
			Condition: stanza.ServiceUnavailable,
		}.TokenReader()))
		if err != nil {
			return err
		}
		if err := s.out.e.Flush(); err != nil {
			return err
		}
	}

out:

	_, err = xmlstream.Copy(discard, rw)

	if err == nil && isStanza {
		s.smHandled()
	}
	return err
}

func tokensResp(start xml.StartElement, toks []xml.Token) xmlstream.TokenReadCloser {
	own := append([]xml.Token(nil), toks...)
	return xmlstream.NopCloser(xmlstream.Wrap(xmlstream.ReaderFunc(func() (xml.Token, error) {
		if len(own) == 0 {
			return nil, io.EOF
		}
		tok := own[0]
		own = own[1:]
		return tok, nil
	}), start.Copy()))
}

func getIDTyp(attrs []xml.Attr) (int, int, string, string) {
	var id, typ string
	idIdx := -1
	typIdx := -1
	for idx, attr := range attrs {
		switch attr.Name.Local {
		case "id":
			id = attr.Value
			idIdx = idx
		case "type":
			typ = attr.Value
			typIdx = idx
		}
		if idIdx > -1 && typIdx > -1 {
			break
		}
	}
	return idIdx, typIdx, id, typ
}

type responseChecker struct {
	xml.TokenReader
	xmlstream.TokenWriter
	id        string
	wroteResp bool
	level     int
}

func (rw *responseChecker) EncodeToken(t xml.Token) error {
	switch tok := t.(type) {
	case xml.StartElement:
		_, _, id, typ := getIDTyp(tok.Attr)
		if rw.level < 1 && isIQEmptySpace(tok.Name) && id == rw.id && (typ != string(stanza.GetIQ) && typ != string(stanza.SetIQ)) {
			rw.wroteResp = true
		}
		rw.level++
	case xml.EndElement:
		rw.level--
	}

	return rw.TokenWriter.EncodeToken(t)
}

func (rw *responseChecker) Encode(v interface{}) error {
	return marshal.EncodeXML(rw, v)
}

func (rw *responseChecker) EncodeElement(v interface{}, start xml.StartElement) error {
	return marshal.EncodeXMLElement(rw, v, start)
}

func (s *Session) Feature(namespace string) (data interface{}, ok bool) {
	data, ok = s.features[namespace]
	return data, ok
}

func (s *Session) Conn() net.Conn {
	return s.conn
}

type lockWriteCloser struct {
	w   *Session
	err error
	m   sync.Locker
}

func (lwc *lockWriteCloser) EncodeToken(t xml.Token) error {
	if lwc.err != nil {
		return lwc.err
	}

	lwc.w.stateMutex.RLock()
	if lwc.w.state&OutputStreamClosed == OutputStreamClosed {
		lwc.w.stateMutex.RUnlock()
		return ErrOutputStreamClosed
	}
	lwc.w.stateMutex.RUnlock()

	return lwc.w.out.e.EncodeToken(t)
}

func (lwc *lockWriteCloser) Flush() error {
	if lwc.err != nil {
		return nil
	}
	lwc.w.stateMutex.RLock()
	if lwc.w.state&OutputStreamClosed == OutputStreamClosed {
		lwc.w.stateMutex.RUnlock()
		return ErrOutputStreamClosed
	}
	lwc.w.stateMutex.RUnlock()
	return lwc.w.out.e.Flush()
}

func (lwc *lockWriteCloser) Close() error {
	if lwc.err != nil {
		return nil
	}
	defer lwc.m.Unlock()
	if err := lwc.Flush(); err != nil {
		lwc.err = err
		return err
	}
	lwc.err = io.EOF
	return nil
}

type lockReadCloser struct {
	s   *Session
	err error
	m   sync.Locker
}

func (lrc *lockReadCloser) Token() (xml.Token, error) {
	if lrc.err != nil {
		return nil, lrc.err
	}

	lrc.s.stateMutex.RLock()
	if lrc.s.state&InputStreamClosed == InputStreamClosed {
		lrc.s.stateMutex.RUnlock()
		return nil, ErrInputStreamClosed
	}
	lrc.s.stateMutex.RUnlock()

	return lrc.s.in.d.Token()
}

func (lrc *lockReadCloser) Close() error {
	if lrc.err != nil {
		return nil
	}
	lrc.err = io.EOF
	lrc.m.Unlock()
	return nil
}

func (s *Session) TokenWriter() xmlstream.TokenWriteFlushCloser {
	s.out.Lock()

	return &lockWriteCloser{
		m: s.out.ctxMutex,
		w: s,
	}
}

func (s *Session) TokenReader() xmlstream.TokenReadCloser {
	s.in.Lock()

	return &lockReadCloser{
		m: s.in.Locker,
		s: s,
	}
}

func (s *Session) Close() error {
	s.out.Lock()
	defer s.out.Unlock()
	s.stateMutex.Lock()
	if s.state&OutputStreamClosed == OutputStreamClosed {
		s.stateMutex.Unlock()
		return nil
	}
	s.state |= OutputStreamClosed
	s.stateMutex.Unlock()

	s.failWaitersIfNoResume()

	return intstream.Close(s.Conn(), &s.out.Info)
}

func (s *Session) failWaitersIfNoResume() {
	if sm := s.sm; sm == nil || sm.State().ID == "" {
		s.waiters.fail(ErrOutputStreamClosed)
	}
}

func (s *Session) closeSession() error {
	if s.state&OutputStreamClosed == OutputStreamClosed {
		return nil
	}

	s.state |= OutputStreamClosed
	s.failWaitersIfNoResume()

	return intstream.Close(s.Conn(), &s.out.Info)
}

func (s *Session) State() SessionState {
	s.stateMutex.RLock()
	defer s.stateMutex.RUnlock()
	return s.state
}

func (s *Session) In() stream.Info {
	return s.in.Info
}

func (s *Session) Out() stream.Info {
	return s.out.Info
}

func (s *Session) LocalAddr() jid.JID {
	return s.in.Info.To
}

func (s *Session) RemoteAddr() jid.JID {
	return s.in.Info.From
}

func (s *Session) closeIfOpen(err error) error {
	if err == nil {
		return nil
	}
	se, ok := s.out.e.(*stanzaEncoder)
	if !ok || se.depth == 0 {
		return err
	}

	s.stateMutex.Lock()
	s.state |= OutputStreamClosed
	if s.outBroken == nil {
		s.outBroken = err
	}
	s.stateMutex.Unlock()
	s.failWaitersIfNoResume()
	s.log.Debug("write stopped with an element open, closing the conn", "event", "write_open_element", "err", err)

	if cerr := s.conn.Close(); cerr != nil {
		s.log.Debug("conn close after open element failed", "event", "write_open_element_close_failed", "err", cerr)
	}
	return err
}

func (s *Session) Encode(ctx context.Context, v interface{}) error {
	if err := s.out.LockCtx(ctx); err != nil {
		return err
	}
	defer s.out.Unlock()
	if s.State()&OutputStreamClosed != 0 {
		return ErrOutputStreamClosed
	}

	return s.closeIfOpen(marshal.EncodeXML(s.out.e, v))
}

func (s *Session) EncodeElement(ctx context.Context, v interface{}, start xml.StartElement) error {
	if err := s.out.LockCtx(ctx); err != nil {
		return err
	}
	defer s.out.Unlock()
	if s.State()&OutputStreamClosed != 0 {
		return ErrOutputStreamClosed
	}

	return s.closeIfOpen(marshal.EncodeXMLElement(s.out.e, v, start))
}

func (s *Session) Send(ctx context.Context, r xml.TokenReader) error {
	return send(ctx, s, r, nil)
}

func (s *Session) SendElement(ctx context.Context, r xml.TokenReader, start xml.StartElement) error {
	return send(ctx, s, r, &start)
}

func send(ctx context.Context, s *Session, r xml.TokenReader, start *xml.StartElement) error {
	if err := s.out.LockCtx(ctx); err != nil {
		return err
	}
	defer s.out.Unlock()
	if f, _ := ctx.Value(smQueuedKey{}).(func()); f != nil {
		s.smQueued = f
		defer func() { s.smQueued = nil }()
	}
	if s.State()&OutputStreamClosed != 0 {
		return ErrOutputStreamClosed
	}

	if start == nil {
		tok, err := r.Token()
		if err != nil {
			return err
		}

		el, ok := tok.(xml.StartElement)
		if !ok {
			return errNotStart
		}
		start = &el
		r = xmlstream.Inner(r)
	}

	err := s.out.e.EncodeToken(*start)
	if err != nil {
		return s.closeIfOpen(err)
	}
	_, err = xmlstream.Copy(s.out.e, r)
	if err != nil {
		return s.closeIfOpen(err)
	}
	err = s.out.e.EncodeToken(start.End())
	if err != nil {
		return s.closeIfOpen(err)
	}
	return s.closeIfOpen(s.out.e.Flush())
}

func isIQ(name xml.Name) bool {
	return name.Local == "iq" && (name.Space == stanza.NSClient || name.Space == stanza.NSServer)
}

func isIQEmptySpace(name xml.Name) bool {
	return name.Local == "iq" && (name.Space == "" || name.Space == stanza.NSClient || name.Space == stanza.NSServer)
}

func isStanzaEmptySpace(name xml.Name) bool {
	return (name.Local == "iq" || name.Local == "message" || name.Local == "presence") &&
		(name.Space == stanza.NSClient || name.Space == stanza.NSServer || name.Space == "")
}

func (s *Session) respFromOK(to, from string) bool {
	local := s.LocalAddr()
	own := func(v string) (bool, error) {
		if v == "" {
			return true, nil
		}
		j, err := jid.Parse(v)
		if err != nil {
			return false, err
		}
		return j.Equal(local) || j.Equal(local.Bare()) || j.Equal(local.Domain()), nil
	}
	if toOwn, _ := own(to); toOwn {
		fromOwn, err := own(from)
		return err == nil && fromOwn
	}
	toJID, err := jid.Parse(to)
	if err != nil {
		return false
	}
	fromJID, err := jid.Parse(from)
	return err == nil && fromJID.Equal(toJID)
}

func (s *Session) sendResp(ctx context.Context, id string, payload xml.TokenReader, start xml.StartElement) (xmlstream.TokenReadCloser, error) {
	c := make(chan xmlstream.TokenReadCloser, 1)

	s.waiters.mu.Lock()
	_, to := attr.Get(start.Attr, "to")
	s.waiters.m[id] = tokenReadChan{
		stanzaName: start.Name,
		to:         to,
		c:          c,
	}
	s.waiters.mu.Unlock()
	defer func() {
		s.waiters.mu.Lock()
		delete(s.waiters.m, id)
		s.waiters.mu.Unlock()
	}()

	prev, _ := ctx.Value(smQueuedKey{}).(func())
	queued := false
	ctx2 := WithSMQueued(ctx, func() {
		queued = true
		if prev != nil {
			prev()
		}
	})
	if err := s.SendElement(ctx2, payload, start); err != nil {
		if !queued {
			return nil, err
		}
		s.log.Debug("iq write failed, sm already queued it", "event", "iq_write_queued", "id", id, "err", err)
	}

	select {
	case rr := <-c:
		return rr, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-s.waiters.done:
		select {
		case rr := <-c:
			s.log.Debug("iq reply kept over a later close", "event", "iq_reply_over_close", "id", id, "err", s.waiters.err)
			return rr, nil
		default:
			return nil, s.waiters.err
		}
	}
}

func (s *Session) closeInputStream() {
	s.in.Lock()
	defer s.in.Unlock()
	s.stateMutex.Lock()
	defer s.stateMutex.Unlock()
	s.state |= InputStreamClosed
	s.in.cancel()
}

type stanzaEncoder struct {
	xmlstream.TokenWriteFlusher
	depth int
	from  jid.JID
	ns    string

	s    *Session
	raw  bytes.Buffer
	rawE *xml.Encoder
}

func (se *stanzaEncoder) EncodeToken(t xml.Token) error {
	var stanzaStart, stanzaEnd bool

	var step int
	switch tok := t.(type) {
	case xml.StartElement:
		step = 1

		if se.depth == 0 && isStanzaEmptySpace(tok.Name) {
			stanzaStart = true
			if tok.Name.Space == "" {
				tok.Name.Space = se.ns
			}
			var foundID, foundFrom bool
			attrs := tok.Attr[:0]
			for _, attr := range tok.Attr {
				switch attr.Name.Local {
				case "id":

					if attr.Value == "" {
						continue
					}
					foundID = true
				case "from":

					if attr.Value == "" {
						continue
					}
					foundFrom = true
				}
				attrs = append(attrs, attr)
			}
			tok.Attr = attrs
			if f := se.from.String(); f != "" && !foundFrom {
				tok.Attr = append(tok.Attr, xml.Attr{
					Name:  xml.Name{Local: "from"},
					Value: se.from.String(),
				})
			}
			if !foundID {
				tok.Attr = append(tok.Attr, xml.Attr{
					Name:  xml.Name{Local: "id"},
					Value: attr.RandomID(),
				})
			}
		}

		attrs := tok.Attr[:0]
		for _, attr := range tok.Attr {
			if attr.Name.Local == "xmlns" && tok.Name.Space != "" {
				continue
			}
			attrs = append(attrs, attr)
		}
		tok.Attr = attrs
		t = tok
	case xml.EndElement:
		if se.depth == 1 && tok.Name.Space == "" && isStanzaEmptySpace(tok.Name) {
			tok.Name.Space = se.ns
			t = tok
		}
		stanzaEnd = se.depth == 1
		step = -1
	}

	if err := se.TokenWriteFlusher.EncodeToken(t); err != nil {
		return err
	}
	se.depth += step
	return se.smCopy(t, stanzaStart, stanzaEnd)
}

func (se *stanzaEncoder) smCopy(t xml.Token, stanzaStart, stanzaEnd bool) error {
	if stanzaStart && se.s.sm != nil {
		se.raw.Reset()
		se.rawE = xml.NewEncoder(&se.raw)
	}
	if se.rawE == nil {
		return nil
	}
	if err := se.rawE.EncodeToken(t); err != nil {
		return err
	}
	if !stanzaEnd {
		return nil
	}
	if err := se.rawE.Flush(); err != nil {
		return err
	}
	se.rawE = nil
	sm := se.s.sm
	sm.mu.Lock()
	sm.queue = append(sm.queue, bytes.Clone(se.raw.Bytes()))
	sm.mu.Unlock()
	if se.s.smQueued != nil {
		se.s.smQueued()
	}
	return nil
}

func (s *Session) UpdateAddr(j jid.JID) (ok bool) {
	s.stateMutex.RLock()
	defer s.stateMutex.RUnlock()
	if s.state&Ready == Ready {
		return false
	}
	s.in.Info.To = j
	s.out.Info.From = j
	return true
}
