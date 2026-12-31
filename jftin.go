// SPDX-License-Identifier: AGPL-3.0-only

package bisat

import (
	"encoding/base64"
	"encoding/xml"
	"fmt"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/confund0/siproxygo-lib/internal/jingle"
	"github.com/confund0/siproxygo-lib/internal/omemo"
	"github.com/confund0/siproxygo-lib/internal/xmpp/crypto"
	"github.com/confund0/siproxygo-lib/internal/xmpp/jid"
	"github.com/confund0/siproxygo-lib/internal/xmpp/stanza"
)

type refusal struct {
	rule   string
	reason CallReason
	detail xml.Name
}

func isFileOffer(j *jingle.Jingle) bool {
	for _, ct := range j.Contents {
		if ct.FileDesc != nil {
			return true
		}
	}
	return false
}

func (c *Client) xferInitiate(from jid.JID, j *jingle.Jingle) *stanza.Error {
	if c.calls[j.SID] != nil || !c.callsEnded[j.SID].IsZero() {
		c.log.Debug("jingle request of a known session", "event", "jingle_unknown_session", "action", j.Action, "sid", j.SID)
		return unknownSession()
	}
	if c.roomOrLeft(from.Bare().String()) {
		c.refuseFile(from, j.SID, "room", ReasonDecline, xml.Name{})
		return nil
	}
	ev, ref := c.fileOfferOf(j)
	if ref.rule != "" {
		c.refuseFile(from, j.SID, ref.rule, ref.reason, ref.detail)
		return nil
	}
	ct := j.Contents[0]
	if ct.IBB != nil && c.ibbSIDTaken(from, ct.IBB.SID) {
		c.refuseFile(from, j.SID, "ibb_sid_taken", ReasonFailedApplication, xml.Name{})
		return nil
	}
	if c.xferCapped(from.Bare()) {
		c.refuseFile(from, j.SID, "busy", ReasonBusy, xml.Name{})
		return nil
	}
	ev.SID, ev.From = j.SID, from.String()
	x := &xfer{sid: j.SID, peer: from, content: ct.Name, creator: ct.Creator, offer: j, ev: ev}
	if ct.Security != nil {

		x.keyPending = true
		c.addXfer(x)
		c.log.Debug("file offer", "event", "file_offer_jet", "sid", j.SID, "from", from.String(), "size", ev.Size)
		bare := from.Bare().String()
		c.callIQAfter = append(c.callIQAfter, func() {
			c.r.pushChat(bare, func() { c.jetOpen(x, from) })
		})
		return nil
	}
	c.addXfer(x)
	c.log.Debug("file offer", "event", "file_offer", "sid", j.SID, "from", from.String(), "size", ev.Size)
	c.xferLater(ev)
	return nil
}

func (c *Client) jetOpen(x *xfer, from jid.JID) {
	bare := from.Bare().String()
	env := x.offer.Contents[0].Security.Envelope
	var res omemoResult
	err := c.offErr("receive file", FeatureOMEMO)
	if err == nil {
		res, err = c.decrypt(omemoIn{Sender: bare, From: from.String(), To: c.jid.String(), Sent: time.Now(),
			Elements: map[string][][]byte{omemo.AxolotlNS: {env}}})
		if err == nil && res.UsedPreKey != 0 {
			c.kickOMEMO()
		}
		c.afterReceive(bare, res, err)
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	if c.xfers[x.sid] != x {
		c.log.Debug("file offer dropped", "event", "file_offer_dropped", "sid", x.sid, "reason", "ended")
		return
	}
	if err == nil && res.Empty && len(res.KeyMaterial) != 16 {
		err = fmt.Errorf("bisat: jet envelope: bad key length %d", len(res.KeyMaterial))
	}
	if err == nil && res.Empty && len(res.IV) != 12 && len(res.IV) != 16 {
		err = fmt.Errorf("bisat: jet envelope: bad iv length %d", len(res.IV))
	}
	if err != nil || !res.Empty {
		delete(c.xfers, x.sid)
		c.markEnded(x.sid)
		j := &jingle.Jingle{Action: jingle.ActionSessionTerminate, SID: x.sid, Reason: &jingle.Reason{Condition: string(ReasonSecurityError)}}
		c.queueCall(callSend{sid: x.sid, to: x.peer, j: j, xfer: true})
		c.log.Debug("file offer refused", "event", "file_offer_refused", "from", x.peer.String(), "sid", x.sid, "reason", "jet_decrypt", "err", err)
		c.emit(FileOfferEnded{SID: x.sid, From: x.ev.From, Reason: ReasonSecurityError, Err: err})
		return
	}
	x.jet, x.keyPending = &jetKey{key: res.KeyMaterial, iv: res.IV}, false
	x.ev.Device, x.ev.Version, x.ev.Trust, x.ev.Fingerprint = res.Device, res.Version, res.Trust.public(), c.fingerprint(res.IK)
	c.emit(x.ev)
}

func (c *Client) refuseFile(from jid.JID, sid, rule string, reason CallReason, detail xml.Name) {
	c.log.Debug("file offer refused", "event", "file_offer_refused", "from", from.String(), "sid", sid, "reason", rule)
	j := &jingle.Jingle{Action: jingle.ActionSessionTerminate, SID: sid, Reason: &jingle.Reason{Condition: string(reason), Detail: detail}}
	c.queueCall(callSend{sid: sid, to: from, j: j, xfer: true})
}

func (c *Client) xferCapped(bare jid.JID) bool {
	total, n := 0, 0
	for _, x := range c.xfers {
		if x.outgoing {
			continue
		}
		total++
		if x.peer.Bare().Equal(bare) {
			n++
		}
	}
	if total >= maxOffers {
		return true
	}
	return n >= maxOffersPerJID
}

func (c *Client) addXfer(x *xfer) {
	if c.xfers == nil {
		c.xfers = map[string]*xfer{}
	}
	c.xfers[x.sid] = x
}

func (c *Client) ibbSIDTaken(peer jid.JID, sid string) bool {
	for _, x := range c.xfers {
		if !x.peer.Equal(peer) {
			continue
		}
		s := x.ibbSID
		if x.offer != nil && x.offer.Contents[0].IBB != nil {
			s = x.offer.Contents[0].IBB.SID
		}
		if s == sid {
			return true
		}
	}
	return false
}

func (c *Client) xferLater(e Event) {
	c.callIQEv = append(c.callIQEv, callEvent{nil, e})
}

func (c *Client) endXfers(reason CallReason) {
	for sid, x := range c.xfers {
		if x.outgoing || x.done != nil {
			c.xferEnd(x, &TransferEndedError{SID: sid, Reason: ReasonConnectivityError, By: CallEndedByLocal})
			continue
		}
		delete(c.xfers, sid)
		c.markEnded(sid)
		if x.keyPending {

			continue
		}
		c.emit(FileOfferEnded{SID: sid, From: x.ev.From, Reason: reason})
	}
}

func (c *Client) xferSet(from jid.JID, x *xfer, j *jingle.Jingle) *stanza.Error {
	if x.outgoing {
		return c.xferOutSet(from, x, j)
	}
	if !from.Equal(x.peer) {
		c.log.Debug("jingle request unknown session", "event", "jingle_unknown_session", "action", j.Action, "sid", j.SID)
		return unknownSession()
	}
	switch j.Action {
	case jingle.ActionSessionTerminate:
		reason, text := CallReason(""), ""
		if j.Reason != nil {
			reason, text = CallReason(j.Reason.Condition), j.Reason.Text
		}
		if x.running {

			xferDrain(x)
			c.xferEnd(x, &TransferEndedError{SID: x.sid, Reason: reason, Text: text, By: CallEndedByPeer})
			return nil
		}
		delete(c.xfers, x.sid)
		c.markEnded(x.sid)
		if x.keyPending {

			return nil
		}
		c.xferLater(FileOfferEnded{SID: x.sid, From: x.ev.From, Reason: reason, Text: text})
	case jingle.ActionSessionInfo:
		switch {
		case j.Checksum != nil:

			hashes := c.fileHashes(j.Checksum.File.Hashes)
			c.callIQAfter = append(c.callIQAfter, func() {
				c.mu.Lock()
				for algo, b := range hashes {
					if x.digests == nil {
						x.digests = map[string][]byte{}
					}
					x.digests[algo] = b
				}
				kick := x.kick
				c.mu.Unlock()
				select {
				case kick <- struct{}{}:
				default:
				}
			})
		case j.Received != nil, len(j.Info) == 0:

		default:
			c.log.Debug("jingle session-info not supported", "event", "jingle_info_unsupported", "sid", x.sid, "info", j.Info[0].XMLName.Local)
			return &stanza.Error{Type: stanza.Modify, Condition: stanza.FeatureNotImplemented, App: jingle.CondUnsupportedInfo}
		}
	case jingle.ActionTransportInfo:
		return c.s5bInfo(x, j)
	case jingle.ActionTransportReplace:
		return c.xferReplaceIn(x, j)
	default:

		return c.outOfOrder(j)
	}
	return nil
}

func (c *Client) fileOfferOf(j *jingle.Jingle) (FileOffer, refusal) {
	if len(j.Contents) != 1 || j.Contents[0].FileDesc == nil {
		return FileOffer{}, refusal{rule: "bad_content", reason: ReasonFailedApplication}
	}
	ct := j.Contents[0]
	switch ct.Senders {
	case "", jingle.SendersInitiator:

	case jingle.SendersResponder:

		return FileOffer{}, refusal{rule: "file_request", reason: ReasonFailedApplication,
			detail: xml.Name{Space: jingle.NSFileErrors, Local: "file-not-available"}}
	default:

		return FileOffer{}, refusal{rule: "bad_content", reason: ReasonFailedApplication}
	}
	if sec := ct.Security; sec != nil {

		if sec.Type != omemo.AxolotlNS {
			return FileOffer{}, refusal{rule: "jet_type", reason: ReasonSecurityError}
		}
		if sec.Cipher != jingle.CipherAES128GCM && sec.Cipher != jingle.CipherAES128GCM+":0" {
			return FileOffer{}, refusal{rule: "jet_cipher", reason: ReasonSecurityError}
		}
		if sec.Envelope == nil {
			return FileOffer{}, refusal{rule: "jet_envelope", reason: ReasonSecurityError}
		}
		env, err := omemo.ParseAxolotlElement(sec.Envelope)
		if err != nil {
			return FileOffer{}, refusal{rule: "jet_envelope", reason: ReasonSecurityError}
		}
		if env.Payload != nil {
			return FileOffer{}, refusal{rule: "jet_payload", reason: ReasonSecurityError}
		}
	}
	switch {
	case ct.IBB != nil:
		if ct.IBB.SID == "" || ct.IBB.BlockSize < ibbMinBlock || ct.IBB.BlockSize > 65535 {
			return FileOffer{}, refusal{rule: "bad_ibb", reason: ReasonFailedApplication}
		}
	case ct.S5B != nil:

		if ct.S5B.SID == "" {
			return FileOffer{}, refusal{rule: "bad_s5b", reason: ReasonFailedApplication}
		}
		if ct.S5B.Mode != "" && ct.S5B.Mode != "tcp" {

			return FileOffer{}, refusal{rule: "s5b_mode", reason: ReasonUnsupportedTransports}
		}
		if len(ct.S5B.DstAddr) > 255 {

			return FileOffer{}, refusal{rule: "bad_s5b", reason: ReasonFailedApplication}
		}
	default:
		return FileOffer{}, refusal{rule: "no_transport", reason: ReasonUnsupportedTransports}
	}
	if rangedFile(ct.FileDesc) {
		return FileOffer{}, refusal{rule: "range", reason: ReasonFailedApplication}
	}
	f := ct.FileDesc.File
	size, err := f.Bytes()
	if f.Name == "" || err != nil {
		return FileOffer{}, refusal{rule: "bad_file", reason: ReasonFailedApplication}
	}
	ev := FileOffer{Name: fileBaseName(f.Name), Size: size, MediaType: f.MediaType, Desc: f.Desc}
	if ev.MediaType == "" {
		ev.MediaType = f.MediaTypeAlt
	}
	if t, err := time.Parse(time.RFC3339Nano, f.Date); err == nil {
		ev.Date = t
	}
	ev.Hashes = c.fileHashes(f.Hashes)
	return ev, refusal{}
}

func rangedFile(fd *jingle.FileDescription) bool {
	r := fd.File.Range
	if r == nil {
		return false
	}
	if r.Length != "" {
		return true
	}
	return r.Offset != "" && r.Offset != "0"
}

func (c *Client) fileHashes(hs []jingle.Hash) map[string][]byte {
	var out map[string][]byte
	for _, h := range hs {
		if _, err := crypto.Parse(h.Algo); err != nil {
			c.log.Debug("file hash dropped", "event", "file_hash_dropped", "algo", h.Algo)
			continue
		}
		if strings.ContainsFunc(h.Value, unicode.IsSpace) {

			c.log.Debug("file hash dropped", "event", "file_hash_dropped", "algo", h.Algo)
			continue
		}
		b, err := base64.StdEncoding.Strict().DecodeString(h.Value)
		if err != nil {
			c.log.Debug("file hash dropped", "event", "file_hash_dropped", "algo", h.Algo)
			continue
		}
		if out == nil {
			out = map[string][]byte{}
		}
		out[h.Algo] = b
	}
	return out
}

func fileBaseName(raw string) string {
	if i := strings.LastIndexAny(raw, "/\\"); i >= 0 {
		raw = raw[i+1:]
	}
	raw = strings.Map(func(r rune) rune {
		if unicode.In(r, unicode.Cc, unicode.Cf, unicode.Zl, unicode.Zp) {
			return -1
		}
		return r
	}, raw)
	if len(raw) > 255 {
		raw = raw[:255]
		for len(raw) > 0 {
			if r, size := utf8.DecodeLastRuneInString(raw); r != utf8.RuneError || size > 1 {
				break
			}
			raw = raw[:len(raw)-1]
		}
	}
	switch raw {
	case "", ".", "..":
		return "file"
	}
	return raw
}
