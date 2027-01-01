// SPDX-License-Identifier: AGPL-3.0-only

package xmpp

import (
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"slices"
	"strconv"
	"sync"

	"github.com/confund0/siproxygo-lib/internal/xmpp/internal/attr"
	"github.com/confund0/siproxygo-lib/internal/xmpp/internal/decl"
	intstream "github.com/confund0/siproxygo-lib/internal/xmpp/internal/stream"
	"github.com/confund0/siproxygo-lib/internal/xmpp/jid"
	"github.com/confund0/siproxygo-lib/internal/xmpp/stanza"
	"mellium.im/xmlstream"
)

const NSSM = "urn:xmpp:sm:3"

var errSMOff = errors.New("xmpp: sm: not enabled on this stream")

var ErrSMEarlyLimit = errors.New("xmpp: sm: too many stanzas before the enable answer")

const smEarlyMax = 500

const smEarlyBytes = intstream.MaxElementBytes

type smQueuedKey struct{}

func WithSMQueued(ctx context.Context, f func()) context.Context {
	return context.WithValue(ctx, smQueuedKey{}, f)
}

type SMState struct {
	ID       string
	JID      jid.JID
	Location string
	In       uint32
}

type SM struct {
	OnAcked func(raw []byte)

	OnRequest func(s *Session)

	log *slog.Logger

	mu      sync.Mutex
	st      SMState
	acked   uint32
	queue   [][]byte
	waiters []*smWaiter

	iqs *iqWaiters
}

type smWaiter struct {
	h uint32
	c chan struct{}
}

func NewSM(st SMState) *SM {
	return &SM{st: st, log: slog.New(slog.DiscardHandler)}
}

func (sm *SM) SetLogger(l *slog.Logger) {
	if l == nil {
		l = slog.New(slog.DiscardHandler)
	}
	sm.log = l
}

func (sm *SM) State() SMState {
	sm.mu.Lock()
	defer sm.mu.Unlock()
	return sm.st
}

func (sm *SM) FailWaiters(err error) {
	sm.mu.Lock()
	iqs := sm.iqs
	sm.mu.Unlock()
	if iqs != nil {
		iqs.fail(err)
	}
}

func (sm *SM) Unacked() [][]byte {
	sm.mu.Lock()
	defer sm.mu.Unlock()
	return slices.Clone(sm.queue)
}

func (sm *SM) ack(h uint32) {
	sm.mu.Lock()
	n := h - sm.acked
	if int32(n) < 0 {

		acked := sm.acked
		sm.mu.Unlock()
		sm.log.Debug("sm ack too low", "event", "sm_ack_too_low", "h", h, "acked", acked)
		return
	}
	if n > uint32(len(sm.queue)) {

		sm.log.Debug("sm ack too high", "event", "sm_ack_too_high", "h", h, "sent", sm.acked+uint32(len(sm.queue)))
		n = uint32(len(sm.queue))
	}
	popped := sm.queue[:n:n]
	sm.queue = sm.queue[n:]
	sm.acked = h
	var waiters []*smWaiter
	sm.waiters = slices.DeleteFunc(sm.waiters, func(w *smWaiter) bool {
		if int32(h-w.h) >= 0 {
			waiters = append(waiters, w)
			return true
		}
		return false
	})
	sm.mu.Unlock()

	sm.log.Debug("sm ack", "event", "sm_ack", "h", h, "popped", n)
	if sm.OnAcked != nil {
		for _, raw := range popped {
			sm.OnAcked(raw)
		}
	}
	for _, w := range waiters {
		close(w.c)
	}
}

func (sm *SM) dropWaiter(w *smWaiter) {
	sm.mu.Lock()
	defer sm.mu.Unlock()
	sm.waiters = slices.DeleteFunc(sm.waiters, func(x *smWaiter) bool { return x == w })
}

func (sm *SM) writeAck(w xmlstream.TokenWriteFlusher) error {
	return smWrite(w, "a", smHAttr(sm.State().In))
}

func smWrite(w xmlstream.TokenWriteFlusher, local string, attrs ...xml.Attr) error {
	start := xml.StartElement{Name: xml.Name{Space: NSSM, Local: local}, Attr: attrs}
	if err := w.EncodeToken(start); err != nil {
		return err
	}
	if err := w.EncodeToken(start.End()); err != nil {
		return err
	}
	return w.Flush()
}

func smHAttr(h uint32) xml.Attr {
	return xml.Attr{Name: xml.Name{Local: "h"}, Value: strconv.FormatUint(uint64(h), 10)}
}

func smH(start xml.StartElement) (h uint32, ok bool) {
	i, v := attr.Get(start.Attr, "h")
	if i < 0 {
		return 0, false
	}
	n, err := strconv.ParseUint(v, 10, 32)
	return uint32(n), err == nil
}

func smNext(d *xml.Decoder) (xml.StartElement, error) {
	tok, err := decl.TrimLeftSpace(d).Token()
	if err != nil {
		return xml.StartElement{}, err
	}
	start, ok := tok.(xml.StartElement)
	if !ok {
		return start, fmt.Errorf("xmpp: sm: want an element, got %T", tok)
	}
	return start, nil
}

func StreamManagement(sm *SM) StreamFeature {
	return StreamFeature{
		Name:       xml.Name{Space: NSSM, Local: "sm"},
		Necessary:  Authn,
		Prohibited: Ready,
		Parse: func(_ context.Context, d *xml.Decoder, _ *xml.StartElement) (bool, interface{}, error) {
			return false, nil, d.Skip()
		},
		Negotiate: func(_ context.Context, s *Session, _ interface{}) (SessionState, io.ReadWriter, error) {
			return s.resumeSM(sm)
		},
	}
}

func (s *Session) resumeSM(sm *SM) (SessionState, io.ReadWriter, error) {
	st := sm.State()
	if st.ID == "" {
		return 0, nil, nil
	}
	r := s.TokenReader()
	defer r.Close()
	w := s.TokenWriter()
	defer w.Close()
	err := smWrite(w, "resume", xml.Attr{Name: xml.Name{Local: "previd"}, Value: st.ID}, smHAttr(st.In))
	if err != nil {
		return 0, nil, err
	}
	d := xml.NewTokenDecoder(r)
	start, err := smNext(d)
	if err != nil {
		return 0, nil, err
	}
	switch start.Name {
	case xml.Name{Space: NSSM, Local: "resumed"}:
		if err := smHandleResumed(sm, s, st, d, start); err != nil {
			return 0, nil, err
		}
		return Ready, nil, nil
	case xml.Name{Space: NSSM, Local: "failed"}:
		if err := smHandleFailed(sm, d, start); err != nil {
			return 0, nil, err
		}
		return 0, nil, nil
	}
	return 0, nil, fmt.Errorf("xmpp: sm: unexpected answer to resume: %s", start.Name.Local)
}

func smHandleResumed(sm *SM, s *Session, st SMState, d *xml.Decoder, start xml.StartElement) error {
	if err := d.Skip(); err != nil {
		return err
	}
	return smApplyResumed(sm, s, st, start)
}

func smApplyResumed(sm *SM, s *Session, st SMState, start xml.StartElement) error {
	h, hOK := smH(start)

	if _, previd := attr.Get(start.Attr, "previd"); previd != st.ID {
		return errors.New("xmpp: sm: resumed with another previd")
	}
	if !hOK {
		return errors.New("xmpp: sm: resumed without a valid h")
	}
	sm.mu.Lock()
	if len(sm.queue) == 0 {

		sm.acked = h
	}
	if sm.iqs != nil {
		s.waiters = sm.iqs
	} else {

		sm.iqs = s.waiters
	}
	sm.mu.Unlock()
	sm.ack(h)
	s.stateMutex.Lock()
	s.sm, s.smResumed = sm, true
	s.stateMutex.Unlock()

	s.UpdateAddr(st.JID)
	return nil
}

func smHandleFailed(sm *SM, d *xml.Decoder, start xml.StartElement) error {
	se, err := decodeFailedCondition(d, start)
	if err != nil {
		return err
	}
	smApplyFailed(sm, start, se)
	return nil
}

func smApplyFailed(sm *SM, start xml.StartElement, se stanza.Error) {
	h, hOK := smH(start)
	if hOK {
		sm.ack(h)
	}
	sm.mu.Lock()

	if sm.iqs != nil {
		sm.iqs.fail(ErrOutputStreamClosed)
	}
	sm.st, sm.acked, sm.queue, sm.iqs = SMState{}, 0, nil, nil
	sm.mu.Unlock()
	_, hv := attr.Get(start.Attr, "h")
	sm.log.Debug("sm resume failed", "event", "sm_resume_failed", "condition", se.Condition, "h", hv)
}

func smApplyEnabled(sm *SM, s *Session, start xml.StartElement, jid jid.JID) {
	st := SMState{JID: jid}
	_, resume := attr.Get(start.Attr, "resume")
	resumable := resume == "true" || resume == "1"
	if resumable {
		_, st.ID = attr.Get(start.Attr, "id")
		_, st.Location = attr.Get(start.Attr, "location")
	}
	sm.mu.Lock()
	sm.st = st

	sm.acked, sm.queue = 0, nil

	if sm.iqs != nil {
		sm.iqs.fail(ErrOutputStreamClosed)
	}
	sm.iqs = s.waiters
	sm.mu.Unlock()
	s.stateMutex.Lock()
	s.sm = sm
	s.stateMutex.Unlock()
	sm.log.Debug("sm enabled", "event", "sm_enabled", "resumable", resumable)
}

func decodeFailedCondition(d *xml.Decoder, start xml.StartElement) (stanza.Error, error) {
	type anyChild struct {
		XMLName xml.Name
		Inner   []byte `xml:",innerxml"`
		Data    string `xml:",chardata"`
	}
	decoded := struct {
		Any []anyChild `xml:",any"`
	}{}
	if err := d.DecodeElement(&decoded, &start); err != nil {
		return stanza.Error{}, err
	}
	children := decoded.Any
	if len(children) == 1 && children[0].XMLName.Local == "error" {

		inner := struct {
			Any []anyChild `xml:",any"`
		}{}
		wrapped := append(append([]byte("<e>"), children[0].Inner...), []byte("</e>")...)
		if err := xml.Unmarshal(wrapped, &inner); err != nil {
			return stanza.Error{}, err
		}
		children = inner.Any
	}
	se := stanza.Error{Condition: stanza.UndefinedCondition}
	for _, c := range children {
		if c.XMLName.Local == "text" {
			if se.Text == nil {
				se.Text = map[string]string{}
			}
			se.Text[""] = c.Data
			continue
		}
		se.Condition = stanza.Condition(c.XMLName.Local)
	}
	return se, nil
}

func (s *Session) smResend(ctx context.Context) error {
	sm := s.sm
	sm.mu.Lock()
	q, h := sm.queue, sm.acked
	sm.queue = nil
	sm.mu.Unlock()
	for i, raw := range q {
		if err := s.Send(ctx, xml.NewDecoder(bytes.NewReader(raw))); err != nil {

			sm.mu.Lock()
			sm.queue = append(sm.queue, q[i:]...)
			sm.mu.Unlock()
			return err
		}
	}
	sm.log.Debug("sm resumed", "event", "sm_resumed", "h", h, "resent", len(q))
	return s.SendAckRequest(ctx)
}

func tokenBytes(toks []xml.Token) int {
	n := 0
	for _, t := range toks {
		n += 64
		switch v := t.(type) {
		case xml.StartElement:
			n += len(v.Name.Local) + len(v.Name.Space)
			for _, a := range v.Attr {
				n += len(a.Name.Local) + len(a.Name.Space) + len(a.Value)
			}
		case xml.EndElement:
			n += len(v.Name.Local) + len(v.Name.Space)
		case xml.CharData:
			n += len(v)
		case xml.Comment:
			n += len(v)
		case xml.ProcInst:
			n += len(v.Target) + len(v.Inst)
		case xml.Directive:
			n += len(v)
		}
	}
	return n
}

func (s *Session) EnableSM(ctx context.Context, sm *SM) error {
	r := s.TokenReader()
	defer r.Close()
	if err := s.out.LockCtx(ctx); err != nil {
		return err
	}
	defer s.out.Unlock()
	s.stateMutex.Lock()
	tried := s.smTried || s.sm != nil
	s.smTried = true
	closed := s.state&OutputStreamClosed != 0
	s.stateMutex.Unlock()
	if tried {
		return errors.New("xmpp: sm: one enable attempt per stream")
	}
	if closed {
		return ErrOutputStreamClosed
	}

	defer ctxDeadline(ctx, s.conn.SetReadDeadline)()

	sm.mu.Lock()
	sm.acked, sm.queue = 0, nil
	sm.mu.Unlock()

	err := smWrite(s.out.e, "enable", xml.Attr{Name: xml.Name{Local: "resume"}, Value: "true"})
	if err != nil {
		return err
	}
	d := xml.NewTokenDecoder(r)
	start, err := smNext(d)

	var early []xml.TokenReader
	var earlyStanzas, earlyBytes int
	for err == nil && stanza.Is(start.Name, s.in.XMLNS) {
		var toks []xml.Token
		if toks, err = xmlstream.ReadAll(xmlstream.Wrap(xmlstream.Inner(d), start)); err != nil {
			return err
		}
		earlyStanzas++
		earlyBytes += tokenBytes(toks)
		if earlyStanzas > smEarlyMax || earlyBytes > smEarlyBytes {
			sm.log.Debug("too many stanzas before sm answer", "event", "sm_early_limit", "stanzas", earlyStanzas, "bytes", earlyBytes)
			return ErrSMEarlyLimit
		}
		for _, t := range toks {
			early = append(early, xmlstream.Token(t))
		}
		s.smEarly++
		sm.log.Debug("stanza before sm answer", "event", "sm_early_stanza", "name", start.Name.Local)
		start, err = smNext(d)
	}
	if early != nil {

		defer func() { s.in.d = xmlstream.MultiReader(append(early, s.in.d)...) }()
	}
	if err != nil {
		return err
	}
	switch start.Name {
	case xml.Name{Space: NSSM, Local: "enabled"}:
		if err := d.Skip(); err != nil {
			return err
		}
		smApplyEnabled(sm, s, start, s.LocalAddr())
		return smWrite(s.out.e, "r")
	case xml.Name{Space: NSSM, Local: "failed"}:
		var se stanza.Error
		if err := d.DecodeElement(&se, &start); err != nil {
			return err
		}
		sm.log.Debug("sm enable failed", "event", "sm_enable_failed", "condition", se.Condition)
		return fmt.Errorf("xmpp: sm: enable failed: %w", se)
	}
	return fmt.Errorf("xmpp: sm: unexpected answer to enable: %s", start.Name.Local)
}

func (s *Session) SMEnabled() bool {
	s.stateMutex.RLock()
	defer s.stateMutex.RUnlock()
	return s.sm != nil
}

func (s *Session) SMResumed() bool {
	s.stateMutex.RLock()
	defer s.stateMutex.RUnlock()
	return s.smResumed
}

func (s *Session) SendAckRequest(ctx context.Context) error {
	return s.smSend(ctx, func(*SM) error { return smWrite(s.out.e, "r") })
}

func (s *Session) SendAck(ctx context.Context) error {
	return s.smSend(ctx, func(sm *SM) error { return sm.writeAck(s.out.e) })
}

func (s *Session) AwaitAck(ctx context.Context) error {
	s.stateMutex.RLock()
	sm := s.sm
	s.stateMutex.RUnlock()
	if sm == nil {
		return errSMOff
	}
	w := &smWaiter{c: make(chan struct{})}
	sm.mu.Lock()
	w.h = sm.acked + uint32(len(sm.queue))
	sm.waiters = append(sm.waiters, w)
	sm.mu.Unlock()
	if err := s.SendAckRequest(ctx); err != nil {
		sm.dropWaiter(w)
		return err
	}
	select {
	case <-w.c:
		return nil
	case <-ctx.Done():
		sm.dropWaiter(w)
		return ctx.Err()
	}
}

func (s *Session) smSend(ctx context.Context, write func(*SM) error) error {
	if err := s.out.LockCtx(ctx); err != nil {
		return err
	}
	defer s.out.Unlock()
	if s.State()&OutputStreamClosed != 0 {
		return ErrOutputStreamClosed
	}

	if s.sm == nil {
		return errSMOff
	}
	return write(s.sm)
}

func (s *Session) handleSM(r xml.TokenReader, start xml.StartElement) error {
	if _, err := xmlstream.Copy(xmlstream.Discard(), xmlstream.Inner(r)); err != nil {
		return err
	}
	sm := s.sm
	if sm == nil {
		s.log.Debug("sm element while sm is off", "event", "sm_off_skip", "name", start.Name.Local)
		return nil
	}
	switch start.Name.Local {
	case "r":
		if sm.OnRequest != nil {
			sm.OnRequest(s)
			return nil
		}
		w := s.TokenWriter()
		defer w.Close()

		err := sm.writeAck(w)
		if err != nil {
			sm.log.Debug("sm ack write failed", "event", "sm_ack_write_failed", "err", err)
		}
		if !errors.Is(err, ErrOutputStreamClosed) {
			return err
		}
	case "a":
		h, ok := smH(start)
		if !ok {

			sm.log.Debug("sm ack without h", "event", "sm_ack_no_h")
			return nil
		}
		sm.ack(h)
	default:
		sm.log.Debug("sm element skipped", "event", "sm_skip", "name", start.Name.Local)
	}
	return nil
}

func (s *Session) smHandled() {
	if s.smEarly > 0 {
		s.smEarly--
		return
	}
	if sm := s.sm; sm != nil {
		sm.mu.Lock()
		sm.st.In++
		sm.mu.Unlock()
	}
}
