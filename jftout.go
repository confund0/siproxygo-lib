// SPDX-License-Identifier: AGPL-3.0-only

package bisat

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/confund0/siproxygo-lib/internal/aesgcm"
	"github.com/confund0/siproxygo-lib/internal/jingle"
	"github.com/confund0/siproxygo-lib/internal/s5b"
	"github.com/confund0/siproxygo-lib/internal/xmpp/jid"
	"github.com/confund0/siproxygo-lib/internal/xmpp/stanza"
	"mellium.im/xmlstream"
)

const maxJETSize = 1<<36 - 32

type FileSend struct {
	Name      string
	Size      int64
	MediaType string
	Desc      string
	Date      time.Time
	Encrypt   bool
}

func (f FileSend) valid() error {
	switch {
	case f.Name == "" || f.Name == "." || f.Name == "..":
		return fmt.Errorf("bad name %q", f.Name)
	case strings.ContainsAny(f.Name, "/\\"):
		return fmt.Errorf("name %q has a path separator", f.Name)
	case len(f.Name) > 255:
		return fmt.Errorf("name %q is over 255 bytes", f.Name)
	case !utf8.ValidString(f.Name):
		return fmt.Errorf("name %q is not valid UTF-8", f.Name)
	case strings.ContainsFunc(f.Name, unicode.IsControl):
		return fmt.Errorf("name %q has a control character", f.Name)
	case f.Size <= 0:
		return fmt.Errorf("size %d is not positive", f.Size)
	case f.Encrypt && f.Size > maxJETSize:
		return fmt.Errorf("size %d is over the AES-GCM limit for an encrypted file", f.Size)
	}
	return nil
}

func (c *Client) SendFile(ctx context.Context, to string, f FileSend, r io.Reader) (sid string, err error) {
	toJID, err := jid.Parse(to)
	if err != nil {
		return "", fmt.Errorf("bisat: send file: address: %w: %w", err, ErrInvalidArgument)
	}
	if err := f.valid(); err != nil {
		return "", fmt.Errorf("bisat: send file: %w: %w", err, ErrInvalidArgument)
	}
	if f.Encrypt {
		if err := c.offErr("send file", FeatureOMEMO); err != nil {
			return "", err
		}
	}
	if r == nil {
		return "", fmt.Errorf("bisat: send file: no reader: %w", ErrInvalidArgument)
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}

	c.mu.Lock()
	room := c.roomOrLeft(toJID.Bare().String())
	c.mu.Unlock()
	if room {
		return "", fmt.Errorf("bisat: send file: room JID: %w", ErrInvalidArgument)
	}

	full := toJID
	if toJID.Resourcepart() == "" {
		features := []string{jingle.NSFileTransfer, jingle.NSIBB}
		if f.Encrypt {
			features = append(features, jingle.NSJET, jingle.NSJETOMEMO)
		}
		res := c.capsResources(toJID.Bare().String(), features...)
		switch len(res) {
		case 0:
			return "", fmt.Errorf("bisat: send file: %w", ErrNotFound)
		case 1:
			if full, err = jid.Parse(res[0]); err != nil {
				return "", fmt.Errorf("bisat: send file: %w", err)
			}
		default:
			slices.Sort(res)
			return "", &ResourcesError{JIDs: res}
		}
	}

	s5bWanted := false
	if c.s5bDirect && c.s5bHasLocalAddr() {
		ctx10s, cancel := context.WithTimeout(ctx, 10*time.Second)
		has, err := c.HasFeature(ctx10s, full.String(), jingle.NSS5B)
		cancel()
		switch {
		case err != nil:
			c.log.Debug("file send transport", "event", "file_send_transport", "transport", "ibb", "reason", "disco_error")
		case !has:
			c.log.Debug("file send transport", "event", "file_send_transport", "transport", "ibb", "reason", "no_feature")
		default:
			s5bWanted = true
		}
	}

	size := f.Size
	var sec *jingle.Security
	if f.Encrypt {
		if err := c.freshDevices(ctx, []string{full.Bare().String(), c.omemo.bare}); err != nil {
			c.log.Debug("file send device fetch failed", "event", "file_send_failed", "reason", "devices", "err", err)
			return "", fmt.Errorf("bisat: send file: devices: %w", err)
		}
		key, iv := make([]byte, 16), make([]byte, 12)
		if _, err := rand.Read(key); err != nil {
			return "", fmt.Errorf("bisat: send file: %w", err)
		}
		if _, err := rand.Read(iv); err != nil {
			return "", fmt.Errorf("bisat: send file: %w", err)
		}
		envelope, _, err := c.omemo.jetEnvelope(ctx, full.Bare().String(), jetKey{key: key, iv: iv})
		if err != nil {
			c.log.Debug("file send jet envelope failed", "event", "file_send_failed", "reason", "jet", "err", err)
			return "", fmt.Errorf("bisat: send file: %w", err)
		}
		envXML, err := marshalEnvelope(envelope)
		if err != nil {
			c.log.Debug("file send envelope encode failed", "event", "file_send_failed", "reason", "envelope", "err", err)
			return "", fmt.Errorf("bisat: send file: %w", err)
		}
		sec = &jingle.Security{Name: "file", Cipher: jingle.CipherAES128GCM, Type: "eu.siacs.conversations.axolotl", Envelope: envXML}
		if r, err = aesgcm.EncryptReader(io.LimitReader(r, f.Size), key, iv); err != nil {
			return "", fmt.Errorf("bisat: send file: %w", err)
		}
		size += 16
	}

	sid = newCallSID()
	c.mu.Lock()
	self, ok := c.callSelf(sid)
	if !ok {
		c.mu.Unlock()
		return "", fmt.Errorf("bisat: send file: %w", ErrNotConnected)
	}
	x := &xfer{
		sid: sid, peer: full, outgoing: true, content: "file", creator: "initiator",
		ev:       FileOffer{Size: size},
		accepted: make(chan struct{}), done: make(chan struct{}), acks: make(chan error, 4),
		replaced: make(chan struct{}),
	}
	var ibbT *jingle.IBBTransport
	var s5bT *jingle.S5BTransport
	if s5bWanted {
		s5bSID := newCallSID()
		h := c.s5bListen(x, s5b.DstAddr(s5bSID, self, full), nil)
		if h != nil && len(h.own) == 0 {

			h.close(nil)
			h = nil
		}
		if h != nil {
			ctx0, cancel0 := context.WithCancel(context.Background())
			x.s5b = &s5bXfer{sid: s5bSID, host: h, initiator: true, ready: make(chan struct{}), ctx: ctx0, cancel: cancel0}
			x.kick = make(chan struct{}, 1)
			s5bT = &jingle.S5BTransport{SID: s5bSID, Candidates: h.candidates(self)}
		} else {

			c.log.Debug("file send transport", "event", "file_send_transport", "sid", sid, "transport", "ibb", "reason", "no_candidates")
		}
	}
	if x.s5b == nil {
		x.ibbSID, x.blockSize = newCallSID(), ibbBlockSize
		ibbT = &jingle.IBBTransport{BlockSize: ibbBlockSize, SID: x.ibbSID}
	}

	offeredS5B := x.s5b != nil
	c.addXfer(x)
	c.queueCall(callSend{sid: sid, to: full, xfer: true, j: fileOfferJI(sid, self.String(), f, sec, ibbT, s5bT)})
	c.log.Debug("file send", "event", "file_send", "sid", sid, "to", full.String(), "size", f.Size, "encrypted", f.Encrypt)
	c.mu.Unlock()

	select {
	case <-ctx.Done():
		c.mu.Lock()
		if c.xfers[sid] == x {
			term := &jingle.Jingle{Action: jingle.ActionSessionTerminate, SID: sid, Reason: &jingle.Reason{Condition: string(ReasonCancel)}}
			c.queueCall(callSend{sid: sid, to: full, xfer: true, j: term})
			c.xferEnd(x, &TransferEndedError{SID: sid, Reason: ReasonCancel, By: CallEndedByLocal})
		}
		c.mu.Unlock()
		return sid, fmt.Errorf("bisat: send file: %w", ctx.Err())
	case <-x.done:
		if x.err == nil {
			return sid, nil
		}
		return sid, x.err
	case <-x.accepted:
		if offeredS5B {
			return sid, c.xferSendS5B(ctx, x, r)
		}
		return sid, c.xferSendData(ctx, x, r)
	}
}

func marshalEnvelope(r xml.TokenReader) ([]byte, error) {
	var buf bytes.Buffer
	enc := xml.NewEncoder(&buf)
	if _, err := xmlstream.Copy(enc, r); err != nil {
		return nil, err
	}
	if err := enc.Flush(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func fileOfferJI(sid, initiator string, f FileSend, sec *jingle.Security, ibbT *jingle.IBBTransport, s5bT *jingle.S5BTransport) *jingle.Jingle {
	file := jingle.File{
		Name: f.Name, Size: strconv.FormatInt(f.Size, 10),
		MediaType: f.MediaType, MediaTypeAlt: f.MediaType, Desc: f.Desc,
		HashUsed: []jingle.Hash{{Algo: "sha-256"}},
	}
	if !f.Date.IsZero() {
		file.Date = f.Date.UTC().Format(time.RFC3339)
	}
	return &jingle.Jingle{
		Action: jingle.ActionSessionInitiate, Initiator: initiator, SID: sid,
		Contents: []jingle.Content{{
			Creator: "initiator", Name: "file", Senders: jingle.SendersInitiator,
			FileDesc: &jingle.FileDescription{File: file},
			IBB:      ibbT,
			S5B:      s5bT,
			Security: sec,
		}},
	}
}

func (c *Client) xferOutSet(from jid.JID, x *xfer, j *jingle.Jingle) *stanza.Error {
	if !from.Equal(x.peer) {
		c.log.Debug("jingle request unknown session", "event", "jingle_unknown_session", "action", j.Action, "sid", j.SID)
		return unknownSession()
	}
	switch j.Action {
	case jingle.ActionSessionAccept:

		if x.acceptSeen {
			return c.outOfOrder(j)
		}
		if x.s5b != nil {
			if self, ok := c.callSelf(x.sid); ok && s5bAcceptBlock(x, j) {
				ct := j.Contents[0]
				sx := x.s5b
				sx.peers = ct.S5B.Peers(maxS5BCandidates)
				sx.dst = ct.S5B.DstAddr
				if sx.dst == "" {

					sx.dst = s5b.DstAddr(sx.sid, x.peer, self)
				}
				x.acceptSeen = true
				ctx := sx.ctx

				c.callIQAfter = append(c.callIQAfter, func() {
					go c.s5bConnect(ctx, x, sx)
					close(x.accepted)
				})
				return nil
			}
		} else if bs, ok := xferAcceptBlock(x, j); ok {
			x.acceptSeen, x.blockSize = true, bs

			c.callIQAfter = append(c.callIQAfter, func() { close(x.accepted) })
			return nil
		}
		term := &jingle.Jingle{Action: jingle.ActionSessionTerminate, SID: x.sid,
			Reason: &jingle.Reason{Condition: string(ReasonFailedApplication)}}
		c.queueCall(callSend{sid: x.sid, to: x.peer, xfer: true, j: term})
		c.xferEnd(x, &TransferEndedError{SID: x.sid, Reason: ReasonFailedApplication, Text: "bad session-accept", By: CallEndedByLocal})
		return nil
	case jingle.ActionTransportInfo:
		return c.s5bInfo(x, j)
	case jingle.ActionTransportAccept, jingle.ActionTransportReject:
		return c.xferTransportAnswer(x, j)
	case jingle.ActionSessionTerminate:
		reason, text := CallReason(""), ""
		if j.Reason != nil {
			reason, text = CallReason(j.Reason.Condition), j.Reason.Text
		}
		if reason == ReasonSuccess && x.checksumSent {

			c.xferEnd(x, nil)
			return nil
		}
		c.xferEnd(x, &TransferEndedError{SID: x.sid, Reason: reason, Text: text, By: CallEndedByPeer})
		return nil
	case jingle.ActionSessionInfo:
		if len(j.Info) != 0 && j.Checksum == nil && j.Received == nil {
			c.log.Debug("jingle session-info not supported", "event", "jingle_info_unsupported", "sid", x.sid, "info", j.Info[0].XMLName.Local)
			return &stanza.Error{Type: stanza.Modify, Condition: stanza.FeatureNotImplemented, App: jingle.CondUnsupportedInfo}
		}
		return nil
	default:
		return c.outOfOrder(j)
	}
}

func xferAcceptBlock(x *xfer, j *jingle.Jingle) (bs int, ok bool) {
	if len(j.Contents) != 1 {
		return 0, false
	}
	ct := j.Contents[0]
	if ct.Name != x.content || ct.IBB == nil || ct.IBB.SID != x.ibbSID {
		return 0, false
	}
	if ct.FileDesc != nil && rangedFile(ct.FileDesc) {

		return 0, false
	}
	if ct.IBB.BlockSize == 0 {
		return x.blockSize, true
	}
	if ct.IBB.BlockSize < ibbMinBlock || ct.IBB.BlockSize > x.blockSize {
		return 0, false
	}
	return ct.IBB.BlockSize, true
}

func s5bAcceptBlock(x *xfer, j *jingle.Jingle) bool {
	if len(j.Contents) != 1 {
		return false
	}
	ct := j.Contents[0]
	if ct.Name != x.content || ct.S5B == nil || ct.S5B.SID != x.s5b.sid {
		return false
	}
	if ct.S5B.Mode != "" && ct.S5B.Mode != "tcp" {
		return false
	}
	if len(ct.S5B.DstAddr) > 255 {
		return false
	}
	if ct.FileDesc != nil && rangedFile(ct.FileDesc) {

		return false
	}
	return true
}

func (c *Client) xferIQDone(s callSend, err error) {
	if s.ibb != nil && (s.ibb.name == "open" || s.ibb.name == "data") {
		var se stanza.Error
		if err != nil && !errors.As(err, &se) {

			c.log.Debug("file send ack not a stanza error", "event", "file_send_ack_other_error", "sid", s.sid, "err", err)
			return
		}
		c.mu.Lock()
		if x := c.xfers[s.sid]; x != nil {
			select {
			case x.acks <- err:
			default:
			}
		}
		c.mu.Unlock()
		return
	}
	if err == nil {
		return
	}
	var se stanza.Error
	if !errors.As(err, &se) {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	x := c.xfers[s.sid]
	if x == nil {
		c.log.Debug("file send failed, already ended", "event", "file_send_failed", "sid", s.sid)
		return
	}
	if s.soft {
		c.log.Debug("file send soft failed", "event", "file_send_soft_failed", "sid", s.sid, "err", err)
		return
	}
	reason, text := errReason(se)
	c.xferEnd(x, &TransferEndedError{SID: s.sid, Reason: reason, Text: text, By: CallEndedByPeer})

	xferDrain(x)
}
