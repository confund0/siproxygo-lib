// SPDX-License-Identifier: AGPL-3.0-only

package bisat

import (
	"bytes"
	"cmp"
	"context"
	"encoding/binary"
	"encoding/xml"
	"errors"
	"slices"
	"time"

	"github.com/confund0/siproxygo-lib/internal/xmpp"
	"github.com/confund0/siproxygo-lib/internal/xmpp/delay"
)

const outboxNS = "outbox"

func (c *Client) outboxPut(id string, raw []byte) (queued bool, err error) {
	c.outboxMu.Lock()
	defer c.outboxMu.Unlock()
	if _, err := c.store.get([]byte(outboxNS), []byte(id)); err == nil {
		c.log.Debug("outbox already queued", "event", "outbox_already_queued", "id", id)
		return true, nil
	} else if !errors.Is(err, ErrNotFound) {
		return false, err
	}

	c.mu.Lock()
	c.outboxLast = max(time.Now().UnixMilli(), c.outboxLast+1)
	v := binary.BigEndian.AppendUint64(nil, uint64(c.outboxLast))
	c.mu.Unlock()
	if err := c.store.batch([]Op{{NS: []byte(outboxNS), Key: []byte(id), Value: append(v, raw...)}}); err != nil {
		c.log.Debug("outbox put failed", "event", "outbox_put_failed", "id", id, "err", err)
		return false, err
	}
	c.log.Debug("outbox put", "event", "outbox_put", "id", id)
	return false, nil
}

func (c *Client) outboxAcked(raw []byte) {
	id := messageID(raw)
	if id == "" {
		c.log.Debug("stanza acked", "event", "sm_acked")
		return
	}
	if c.proposeAcked(id) {
		return
	}
	if _, err := c.store.get([]byte(outboxNS), []byte(id)); err != nil {
		c.log.Debug("message acked, not in the outbox", "event", "sm_acked", "id", id, "err", err)
		return
	}

	if err := c.store.batch([]Op{{NS: []byte(outboxNS), Key: []byte(id), Delete: true}}); err != nil {
		c.log.Debug("outbox delete failed", "event", "outbox_delete_failed", "id", id, "err", err)
	}
	c.log.Debug("outbox acked", "event", "outbox_acked", "id", id)
	c.mu.Lock()
	c.emit(MessageAcked{ID: id})
	c.mu.Unlock()
}

func messageID(raw []byte) string {
	tok, err := xml.NewDecoder(bytes.NewReader(raw)).Token()
	start, ok := tok.(xml.StartElement)
	if err != nil || !ok || start.Name.Local != "message" {
		return ""
	}
	for _, a := range start.Attr {
		if a.Name.Local == "id" {
			return a.Value
		}
	}
	return ""
}

func messageTo(raw []byte) string {
	tok, err := xml.NewDecoder(bytes.NewReader(raw)).Token()
	start, ok := tok.(xml.StartElement)
	if err != nil || !ok || start.Name.Local != "message" {
		return ""
	}
	for _, a := range start.Attr {
		if a.Name.Local == "to" {
			return a.Value
		}
	}
	return ""
}

type outboxEntry struct {
	key  []byte
	sent int64
	raw  []byte
}

func (c *Client) outboxResend(ctx context.Context, sess *xmpp.Session) error {

	c.mu.Lock()
	c.outboxDue = false
	c.mu.Unlock()

	queued := c.smQueued()
	newStream := !sess.SMResumed()
	out, err := c.outboxScan(func(id string, raw []byte) bool {
		switch {
		case queued[id]:
			c.log.Debug("outbox entry in the sm queue", "event", "outbox_skip_queued", "id", id)
			return false
		case c.roomWaits(messageTo(raw), newStream):
			c.log.Debug("outbox entry waits for the rejoin", "event", "outbox_skip_room", "id", id)
			return false
		}
		return true
	})
	if err != nil {

		c.log.Debug("outbox read failed", "event", "outbox_read_failed", "err", err)
		c.mu.Lock()
		c.outboxDue = true
		c.mu.Unlock()
		return nil
	}
	return c.outboxSend(ctx, sess, out)
}

func (c *Client) smQueued() map[string]bool {
	c.mu.Lock()
	sm := c.sm
	c.mu.Unlock()
	queued := map[string]bool{}
	for _, raw := range sm.Unacked() {
		queued[messageID(raw)] = true
	}
	return queued
}

func (c *Client) outboxScan(keep func(id string, raw []byte) bool) ([]outboxEntry, error) {
	var out []outboxEntry
	for kv, err := range c.store.scan([]byte(outboxNS)) {
		if err != nil {
			return nil, err
		}
		if len(kv.Value) < 8 {
			c.log.Debug("outbox entry bad", "event", "outbox_bad", "id", string(kv.Key))
			continue
		}
		if keep(string(kv.Key), kv.Value[8:]) {
			out = append(out, outboxEntry{kv.Key, int64(binary.BigEndian.Uint64(kv.Value)), kv.Value[8:]})
		}
	}
	slices.SortStableFunc(out, func(a, b outboxEntry) int { return cmp.Compare(a.sent, b.sent) })
	return out, nil
}

func (c *Client) outboxSend(ctx context.Context, sess *xmpp.Session, out []outboxEntry) error {
	if len(out) == 0 {
		return nil
	}
	for _, e := range out {
		d := delay.Delay{Time: time.UnixMilli(e.sent).UTC()}
		if err := sess.Send(ctx, delay.Stanza(d, "")(xml.NewDecoder(bytes.NewReader(e.raw)))); err != nil {
			c.log.Debug("outbox resend failed", "event", "outbox_resend_failed", "id", string(e.key), "err", err)

			c.mu.Lock()
			c.outboxDue = true
			c.mu.Unlock()
			return err
		}
	}
	if !sess.SMEnabled() {
		ops := make([]Op, len(out))
		for i, e := range out {
			ops[i] = Op{NS: []byte(outboxNS), Key: e.key, Delete: true}
		}
		if err := c.store.batch(ops); err != nil {
			c.log.Debug("outbox delete failed", "event", "outbox_delete_failed", "err", err)
		}
		c.log.Debug("outbox sent without sm", "event", "outbox_sent_no_sm", "n", len(out))
		return nil
	}
	c.log.Debug("outbox resent", "event", "outbox_resent", "n", len(out), "resumed", sess.SMResumed())
	return sess.SendAckRequest(ctx)
}
