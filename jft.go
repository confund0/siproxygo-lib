// SPDX-License-Identifier: AGPL-3.0-only

package bisat

import (
	"fmt"
	"time"

	"github.com/confund0/siproxygo-lib/internal/jingle"
	"github.com/confund0/siproxygo-lib/internal/xmpp/crypto"
	"github.com/confund0/siproxygo-lib/internal/xmpp/jid"
	"github.com/confund0/siproxygo-lib/internal/xmpp/stanza"
)

const (
	maxOffers        = 16
	maxOffersPerJID  = 4
	ibbBlockSize     = 4096
	ibbMinBlock      = 512
	maxIBBQueue      = 16
	maxS5BCandidates = 16
	s5bChunk         = 16 << 10
	s5bMaxHandshakes = 4
)

var (
	xferIdle         = 60 * time.Second
	xferChecksumWait = 10 * time.Second

	s5bDialTimeout      = 6 * time.Second
	s5bProxyDialTimeout = 30 * time.Second
)

var fileHashAlgos = []crypto.Hash{crypto.SHA256, crypto.SHA512, crypto.SHA3_256, crypto.SHA3_512}

type xfer struct {
	sid     string
	peer    jid.JID
	content string
	creator string
	offer   *jingle.Jingle
	ev      FileOffer

	outgoing     bool
	ibbSID       string
	blockSize    int
	accepted     chan struct{}
	acceptSeen   bool
	replacing    bool
	replaced     chan struct{}
	done         chan struct{}
	err          *TransferEndedError
	seq          uint16
	acks         chan error
	checksumSent bool

	running   bool
	opened    bool
	ibbClosed bool
	nextSeq   uint16
	queued    int64
	queue     []ibbBlock
	kick      chan struct{}
	digests   map[string][]byte
	held      *ibbBlock

	keyPending bool
	jet        *jetKey
	wire       int64

	s5b *s5bXfer
}

type ibbBlock struct {
	data  []byte
	reply func(*stanza.Error)
}

func (c *Client) RejectFile(sid string, reason CallReason) error {
	if reason != "" && !jingle.ValidReason(string(reason)) {
		return fmt.Errorf("bisat: reject file: bad reason %q: %w", reason, ErrInvalidArgument)
	}
	if reason == "" {
		reason = ReasonDecline
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	x := c.xfers[sid]
	if x == nil || x.running || x.keyPending {
		return fmt.Errorf("bisat: reject file: %w", ErrNotFound)
	}
	if _, ok := c.callSelf(sid); !ok {
		return fmt.Errorf("bisat: reject file: %w", ErrNotConnected)
	}
	delete(c.xfers, sid)
	c.markEnded(sid)
	j := &jingle.Jingle{Action: jingle.ActionSessionTerminate, SID: sid, Reason: &jingle.Reason{Condition: string(reason)}}
	c.queueCall(callSend{sid: sid, to: x.peer, j: j, xfer: true})
	c.log.Debug("file offer rejected", "event", "file_offer_rejected", "sid", sid, "reason", reason)
	return nil
}

func (c *Client) xferEnd(x *xfer, e *TransferEndedError) {
	delete(c.xfers, x.sid)
	c.markEnded(x.sid)
	x.err = e
	if x.s5b != nil {
		x.s5b.stop()
	}
	reason, by := CallReason("success"), CallEndedBy("")
	if e != nil {
		reason, by = e.Reason, e.By
	}
	if !isClosed(x.done) {
		close(x.done)
	}
	c.log.Debug("file transfer ended", "event", "file_transfer_end", "sid", x.sid, "reason", reason, "by", by)
}
