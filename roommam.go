// SPDX-License-Identifier: AGPL-3.0-only

package bisat

import (
	"context"
	"slices"
	"time"

	"github.com/confund0/siproxygo-lib/internal/xmpp"
	"github.com/confund0/siproxygo-lib/internal/xmpp/history"
	"github.com/confund0/siproxygo-lib/internal/xmpp/stanza"
)

const (
	roomRecPrefix   = "room/"
	mamPageMax      = 100
	mamRoomParallel = 3
	mamRoomMaxAge   = 5 * 24 * time.Hour
	mamRoomMaxCount = 750
)

func (c *Client) roomMAMStart(r *mucRoom) {
	if !slices.Contains(r.info.Features, history.NS) {
		return
	}
	sess, gen := c.sess, r.gen
	c.goSess("room mam", func(ctx context.Context) { c.roomCatchup(ctx, sess, r, gen) })
}

func (c *Client) roomCatchup(ctx context.Context, sess *xmpp.Session, r *mucRoom, gen int) {
	c.roomsMu.Lock()
	opts := r.opts
	c.roomsMu.Unlock()
	run := &mamRun{c: c, sess: sess, local: sess.LocalAddr(), room: r, gen: gen, opts: opts, left: mamRoomMaxCount, start: time.Now()}
	done := run.run(ctx)
	complete := done && run.err == nil && !run.cut
	c.mu.Lock()
	c.roomsMu.Lock()
	ok := c.sess == sess && c.rooms[r.jid.String()] == r && r.gen == gen
	if ok && done {
		r.mamDone = true
	}
	c.roomsMu.Unlock()
	if ok {
		c.log.Debug("catch-up ended", "event", "catchup_ended", "room", r.jid.String(), "count", run.count, "complete", complete, "err", run.err)
		c.emit(CatchUpEnded{Room: r.jid.String(), Count: run.count, Complete: complete, Err: run.err})
	}
	c.mu.Unlock()
	if ok && complete && c.omemo != nil {
		c.omemo.sweepPending(r.jid.String(), false, run.start)
	}
	if ok && done {
		c.log.Debug("room mam catch-up done", "event", "room_mam_done", "room", r.jid.String(), "probe", run.probe, "pages", run.asked, "count", run.count)
	}
}

func (c *Client) roomCurrent(r *mucRoom, gen int) bool {
	c.roomsMu.Lock()
	defer c.roomsMu.Unlock()
	return c.rooms[r.jid.String()] == r && r.gen == gen && r.state == RoomStateJoined
}

func (c *Client) roomLiveMark(conv string, m *topMsgXML) {

	if m.Type != stanza.GroupChatMessage || m.Received != nil || m.Sent != nil {
		return
	}
	id := ""
	for _, s := range m.StanzaIDs {
		if s.By == conv {
			id = s.ID
		}
	}
	if id == "" {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.roomsMu.Lock()
	r := c.rooms[conv]

	ok := r != nil && r.mamDone && slices.Contains(r.info.Features, history.NS) && slices.Contains(r.info.Features, nsSID)
	if ok && r.live == nil {
		r.live = &liveMarks{}
	}
	var lv *liveMarks
	if ok {
		lv = r.live
	}
	c.roomsMu.Unlock()
	if !ok {
		return
	}
	start := lv.mark(id, conv)
	lv.keys[roomKey(conv)] = true
	if !start {
		return
	}
	sess := c.sess
	c.goSess("room live cursor", func(ctx context.Context) {
		c.liveCursor(ctx, lv, func(id string) {

			if c.saveRec(sess, r, func() bool { return r.live == lv }, func(n *mamRec) { n.Top = id }) {
				c.log.Debug("room mam record moved", "event", "mam_cursor_live", "room", conv)
			}
		})
	})
}

func (c *Client) roomRecDrop(key string, del bool) {
	c.r.pushChat(key, func() {
		c.mamMu.Lock()
		defer c.mamMu.Unlock()
		if c.roomKnown(key) {
			c.log.Debug("room mam record kept", "event", "room_mam_record_kept", "room", key)
			return
		}
		delete(c.roomRecs, key)
		if !del {
			return
		}
		if err := c.store.batch([]Op{{NS: []byte(mamNS), Key: c.recKey(key), Delete: true}}); err != nil {
			c.log.Debug("room mam record delete failed", "event", "room_mam_record_failed", "room", key, "err", err)
			return
		}
		c.log.Debug("room mam record deleted", "event", "room_mam_record_deleted", "room", key)
	})
}
