// SPDX-License-Identifier: AGPL-3.0-only

package bisat

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"time"

	"github.com/confund0/siproxygo-lib/internal/xmpp"
	"github.com/confund0/siproxygo-lib/internal/xmpp/history"
	"github.com/confund0/siproxygo-lib/internal/xmpp/jid"
	"github.com/confund0/siproxygo-lib/internal/xmpp/stanza"
)

const (
	mamPageSize       = 20
	mamPageTimeout    = 30 * time.Second
	mamStartSlack     = 5 * time.Minute
	receiptAckTimeout = 30 * time.Second
)

type mamRec struct {
	Top     string    `json:"top"`
	TopTime time.Time `json:"top_time"`
	GapHigh string    `json:"gap_high"`
	GapLow  string    `json:"gap_low"`
	GapTime time.Time `json:"gap_time"`
}

type mamItem struct {
	id       string
	fwdDelay time.Time
	inner    *msgXML
}

type mamOpen struct {
	from  jid.JID
	items []mamItem
	max   int
	over  int
}

type mamResultXML struct {
	QueryID   string        `xml:"queryid,attr"`
	ID        string        `xml:"id,attr"`
	Forwarded *forwardedXML `xml:"urn:xmpp:forward:0 forwarded"`
}

var errMAMStop = errors.New("bisat: mam catch-up stopped")

func (c *Client) recKey(room string) []byte {
	if room == "" {
		return []byte(cursorKey)
	}
	return append([]byte(roomRecPrefix), c.store.jidKey(room)...)
}

func (c *Client) loadRec(room string) (r mamRec, ok bool, err error) {
	v, err := c.store.get([]byte(mamNS), c.recKey(room))
	if errors.Is(err, ErrNotFound) {
		return mamRec{}, false, nil
	}
	if err != nil {
		return mamRec{}, false, err
	}
	if err := json.Unmarshal(v, &r); err != nil {
		return mamRec{}, false, err
	}
	return r, true, nil
}

func (c *Client) saveRec(sess *xmpp.Session, room *mucRoom, cur func() bool, f func(*mamRec)) bool {
	c.mamMu.Lock()
	defer c.mamMu.Unlock()
	key := ""
	var args []any
	if room != nil {
		key = room.jid.String()
		args = []any{"room", key}
	}
	c.mu.Lock()
	same := c.sess == sess
	if same && room != nil {
		c.roomsMu.Lock()
		same = c.rooms[key] == room && cur()
		c.roomsMu.Unlock()
	}
	c.mu.Unlock()
	if !same {
		c.log.Debug("mam record not written, session or room ended", append([]any{"event", "mam_cursor_skipped"}, args...)...)
		return false
	}
	r := c.mamRec
	if room != nil {
		r = c.roomRecs[key]
	}
	f(&r)
	v, err := json.Marshal(r)
	if err == nil {
		err = c.store.batch([]Op{{NS: []byte(mamNS), Key: c.recKey(key), Value: v}})
	}
	if err != nil {
		c.log.Debug("mam record write failed", append([]any{"event", "mam_cursor_failed", "err", err}, args...)...)
		return false
	}
	if room != nil {
		c.roomRecs[key] = r
	} else {
		c.mamRec = r
	}
	return true
}

func (c *Client) mamResult(local jid.JID, m *topMsgXML) {
	r := m.Result
	it := mamItem{id: r.ID}
	if f := r.Forwarded; f != nil {
		it.inner, it.fwdDelay = f.Message, c.delayTime(f.Delay, r.ID)
	}
	reason := ""
	c.mu.Lock()
	q := c.mamOpen[r.QueryID]
	switch {
	case r.QueryID == "" || q == nil:
		reason = "query"
	case q.from.String() == "" && m.From.String() != "" && !m.From.Equal(local.Bare()),
		q.from.String() != "" && !m.From.Equal(q.from):

		reason = "from"
	case r.ID == "":
		reason = "id"
	case len(q.items) >= q.max:
		q.over++
	default:
		q.items = append(q.items, it)
	}
	c.mu.Unlock()
	if reason != "" {
		c.log.Debug("mam result dropped", "event", "mam_result_dropped", "reason", reason, "id", r.ID)
	}
}

type mamRun struct {
	c            *Client
	sess         *xmpp.Session
	local        jid.JID
	room         *mucRoom
	gen          int
	opts         JoinOptions
	left         int
	probe        bool
	asked, count int
	err          error
	cut          bool
	hist         bool
	start        time.Time

	pending  map[pendingKey]pendingAck
	answered map[pendingKey]bool
}

type pendingKey struct {
	bare, id string
}

type pendingAck struct {
	to  jid.JID
	typ stanza.MessageType
}

func (r *mamRun) debug(msg string, args ...any) {
	if r.room != nil {
		args = append(args, "room", r.room.jid.String())
	}
	r.c.log.Debug(msg, args...)
}

func (r *mamRun) key() string {
	if r.room == nil {
		return ""
	}
	return r.room.jid.String()
}

func (r *mamRun) save(f func(*mamRec)) {
	r.c.saveRec(r.sess, r.room, func() bool { return r.room.gen == r.gen }, f)
}

func (r *mamRun) cached() mamRec {
	c := r.c
	c.mamMu.Lock()
	defer c.mamMu.Unlock()
	if r.room != nil {
		return c.roomRecs[r.key()]
	}
	return c.mamRec
}

func (c *Client) mamCatchup(ctx context.Context, sess *xmpp.Session, carbons bool) {
	r := &mamRun{c: c, sess: sess, local: sess.LocalAddr(), start: time.Now()}
	done := r.run(ctx)
	c.endCatchup(sess, done, carbons, r)
}

func (c *Client) endCatchup(sess *xmpp.Session, done, carbons bool, r *mamRun) {
	complete := done && r.err == nil
	c.mu.Lock()
	same := c.sess == sess
	if same {
		c.mamDone = sess
		c.log.Debug("catch-up ended", "event", "catchup_ended", "room", "", "count", r.count, "complete", complete, "err", r.err)
		c.emit(CatchUpEnded{Count: r.count, Complete: complete, Err: r.err})
		if done {
			c.mamLive = carbons
			c.log.Debug("mam catch-up done", "event", "mam_catchup_done", "probe", r.probe, "pages", r.asked, "count", r.count, "live", carbons)
		}
	}
	c.mu.Unlock()
	if len(r.pending) > 0 {
		ackCtx, cancel := context.WithTimeout(context.Background(), receiptAckTimeout)
		defer cancel()
		for k, p := range r.pending {
			if r.answered[k] {
				continue
			}
			if err := c.sendPlain(ackCtx, "mam catch-up receipt", stanza.Message{To: p.to, Type: p.typ}, receiptPayload(k.id)); err != nil {
				c.log.Debug("receipt send failed", "event", "receipt_send_failed", "id", k.id, "err", err)
			} else {
				c.log.Debug("receipt sent", "event", "receipt_sent", "id", k.id, "source", "mam")
			}
		}
	}
	if !same {
		return
	}

	if c.omemo != nil {
		if err := c.omemo.endCatchUp(); err != nil {
			c.log.Debug("omemo prekeys not flushed", "event", "omemo_prekeys_flush_failed", "err", err)
		}
		switch {
		case complete:
			c.omemo.sweepPending("", false, r.start)
		case errors.Is(r.err, ErrNotSupported):
			c.omemo.sweepPending("", false, time.Now().Add(-omemoPendMaxAge))
		}
		c.omemo.sweepPending("", true, time.Now().Add(-omemoPendMaxAge))
	}
}

func (r *mamRun) run(ctx context.Context) bool {
	c := r.c
	if r.room == nil && !c.accountHas(history.NS) {
		r.err = ErrNotSupported
		c.log.Debug("mam catch-up skipped", "event", "mam_skipped", "reason", "feature")
		return false
	}
	key := r.key()
	c.mamMu.Lock()
	rec, ok, err := c.loadRec(key)
	switch {
	case err != nil:
	case r.room != nil:
		c.roomRecs[key] = rec
	default:
		c.mamRec = rec
	}
	c.mamMu.Unlock()
	switch {
	case err != nil:
		r.err = err
		r.debug("mam catch-up skipped", "event", "mam_skipped", "reason", "store", "err", err)
		return false
	case !ok:
		r.probe = true
		return r.first(ctx)
	}
	if r.room == nil {
		return r.forward(ctx, rec)
	}
	start := time.Time{}
	if rec.Top != "" && !rec.TopTime.IsZero() {
		start = rec.TopTime.Add(-mamStartSlack)
	}
	return r.roomPages(ctx, rec, start, mamPageSize)
}

func (r *mamRun) first(ctx context.Context) bool {
	o := r.opts
	n := mamPageSize
	if o.MaxStanzas > 0 {
		n = min(o.MaxStanzas, mamPageMax)
	}
	switch {
	case r.room == nil:
		return r.probeTop(ctx, max(r.c.firstCatchUp, 1), r.c.firstCatchUp > 0)
	case o.NoHistory:
		return r.probeTop(ctx, 1, false)
	case !o.Since.IsZero():
		return r.roomPages(ctx, mamRec{}, o.Since, n)
	}
	return r.probeTop(ctx, n, true)
}

func (r *mamRun) probeTop(ctx context.Context, limit int, deliver bool) bool {
	items, fin, err := r.fetch(ctx, history.Query{Last: true, Limit: uint64(limit)})
	if err != nil {
		r.failed(err)
		return false
	}
	if fin.Unstable {

		r.err = errMAMStop
		r.debug("mam catch-up stopped", "event", "mam_catchup_stopped", "reason", "unstable")
		return false
	}
	if deliver {
		if err := r.deliver(ctx, items); err != nil {
			r.failed(err)
			return false
		}
	}
	top := mamRec{Top: fin.Set.Last, TopTime: stampOf(items, fin.Set.Last)}
	r.save(func(rec *mamRec) { *rec = top })
	return true
}

func (r *mamRun) failed(err error) {
	if r.err == nil {
		r.err = wrapIQErr("mam catch-up", err)
	}
	if !errors.Is(err, errMAMStop) {
		r.debug("mam catch-up failed", "event", "mam_catchup_failed", "err", err)
	}
}

func (r *mamRun) forward(ctx context.Context, rec mamRec) bool {
	after, at := rec.Top, rec.TopTime
	if rec.GapHigh != "" {

		after, at = rec.GapLow, rec.GapTime
		r.debug("mam old gap", "event", "mam_old_gap")
	}
	q := history.Query{PageID: after, Limit: mamPageSize}
	if after != "" && !at.IsZero() {
		q.Start = at.Add(-mamStartSlack)
	}

	topTime := at
	retried := false
	for {
		items, fin, err := r.fetch(ctx, q)
		if err != nil {
			var se stanza.Error
			if errors.As(err, &se) && se.Condition == stanza.ItemNotFound && q.PageID != "" && !retried {

				retried = true
				r.debug("mam top gone", "event", "mam_top_gone")
				q.PageID = ""
				continue
			}
			r.failed(err)
			return false
		}
		if len(items) == 0 && !fin.Complete {

			r.debug("mam catch-up stopped", "event", "mam_catchup_stopped", "reason", "empty")
			if r.err == nil {
				r.err = errMAMStop
			}
			return false
		}
		if err := r.deliver(ctx, items); err != nil {
			r.failed(err)
			return false
		}
		if fin.Unstable {

			r.debug("mam catch-up stopped", "event", "mam_catchup_stopped", "reason", "unstable")
			if r.err == nil {
				r.err = errMAMStop
			}
			return false
		}
		if fin.Set.Last != "" {
			last := fin.Set.Last
			if t := stampOf(items, last); !t.IsZero() {
				topTime = t
			}
			r.save(func(n *mamRec) {
				n.Top, n.TopTime = last, topTime
				n.GapHigh, n.GapLow, n.GapTime = "", "", time.Time{}
			})
		}
		if fin.Complete {
			if r.cached().GapHigh != "" {
				r.save(func(n *mamRec) { n.GapHigh, n.GapLow, n.GapTime = "", "", time.Time{} })
			}
			return true
		}
		next := fin.Set.Last
		if next == "" || next == q.PageID {
			r.debug("mam catch-up stopped", "event", "mam_catchup_stopped", "reason", "stuck")
			if r.err == nil {
				r.err = errMAMStop
			}
			return false
		}
		q.PageID = next
	}
}

func (r *mamRun) roomPages(ctx context.Context, rec mamRec, start time.Time, limit int) bool {
	stop := rec.Top
	if rec.GapHigh != "" {

		stop = rec.GapLow
		start = time.Time{}
		if rec.GapLow != "" && !rec.GapTime.IsZero() {
			start = rec.GapTime.Add(-mamStartSlack)
		}
		r.debug("mam old gap", "event", "mam_old_gap")
	}
	q := history.Query{Last: true, Limit: uint64(limit), Start: start}
	var held [][]mamItem
	first := true
	var top string
	var topTime time.Time
	for {

		q.Limit = min(q.Limit, uint64(max(r.left, 0))+1)
		items, fin, err := r.fetch(ctx, q)
		if err != nil {
			r.failed(err)
			return false
		}
		if len(items) == 0 && !fin.Complete {

			r.debug("mam catch-up stopped", "event", "mam_catchup_stopped", "reason", "empty")
			if r.err == nil {
				r.err = errMAMStop
			}
			return false
		}
		end := fin.Complete
		from := 0
		if i := slices.IndexFunc(items, func(it mamItem) bool { return it.id == stop }); stop != "" && i >= 0 {
			from, end = i+1, true
		}

		low := time.Now().Add(-mamRoomMaxAge)
		for k := len(items) - 1; k >= from; k-- {
			if t := items[k].fwdDelay; !t.IsZero() && t.Before(low) {
				from, end = k+1, true
				r.cut = true
				r.debug("mam room catch-up cut", "event", "mam_room_depth", "reason", "age")
				break
			}
		}
		if len(items)-from > r.left {

			from, end = len(items)-r.left, true
			r.cut = true
			r.debug("mam room catch-up cut", "event", "mam_room_depth", "reason", "count")
		}

		held = append(held, items[from:])
		if fin.Unstable {

			r.debug("mam catch-up stopped", "event", "mam_catchup_stopped", "reason", "unstable")
			if r.err == nil {
				r.err = errMAMStop
			}
			return false
		}
		r.left -= len(items[from:])

		next := fin.Set.First.ID
		if !end && (next == "" || next == q.PageID) {
			r.debug("mam catch-up stopped", "event", "mam_catchup_stopped", "reason", "stuck")
			if r.err == nil {
				r.err = errMAMStop
			}
			return false
		}
		if first {
			first = false
			top, topTime = fin.Set.Last, stampOf(items, fin.Set.Last)
		}
		if end {
			break
		}
		q.PageID, q.Limit = next, mamPageSize
	}
	slices.Reverse(held)
	if err := r.deliver(ctx, slices.Concat(held...)); err != nil {
		r.failed(err)
		return false
	}
	r.save(func(n *mamRec) {
		if top != "" {
			n.Top, n.TopTime = top, topTime
		}
		n.GapHigh, n.GapLow, n.GapTime = "", "", time.Time{}
	})
	return true
}

func (r *mamRun) fetch(ctx context.Context, q history.Query) ([]mamItem, history.Result, error) {
	c := r.c
	var iq stanza.IQ
	open := &mamOpen{max: int(q.Limit)}
	if r.room != nil {
		select {
		case c.mamSlots <- struct{}{}:
		case <-ctx.Done():
			return nil, history.Result{}, ctx.Err()
		}
		defer func() { <-c.mamSlots }()
		if !c.roomCurrent(r.room, r.gen) {
			r.debug("mam catch-up stopped", "event", "mam_catchup_stopped", "reason", "room_gone")
			return nil, history.Result{}, fmt.Errorf("%w: %w", errMAMStop, ErrNotJoined)
		}
		iq.To, open.from = r.room.jid, r.room.jid
	}
	q.ID = rand.Text()
	c.mu.Lock()
	c.mamOpen[q.ID] = open
	c.mu.Unlock()
	r.asked++
	pctx, cancel := context.WithTimeout(ctx, mamPageTimeout)
	fin, err := history.FetchIQ(pctx, q, iq, r.sess)
	cancel()
	c.mu.Lock()

	items := open.items
	delete(c.mamOpen, q.ID)
	over := open.over
	c.mu.Unlock()
	if over > 0 {
		r.debug("mam results past the page limit dropped", "event", "mam_results_dropped",
			"reason", "limit", "n", over, "limit", q.Limit)
	}
	return items, fin, err
}

func (r *mamRun) deliver(ctx context.Context, items []mamItem) error {
	c := r.c
	keys := map[Key]bool{}
	src := "mam"
	if r.hist {
		src = "history"
	}
	for _, it := range items {
		in, reason := it.inner, ""
		switch {
		case in == nil:
			reason = "empty"
		case in.Type == stanza.ErrorMessage:
			reason = "error"
		case r.room == nil && in.MUCUser != nil && !c.isPM(mucPMPeer(r.local, in)):

			reason = "muc"
		case r.room == nil && in.Type == stanza.GroupChatMessage:

			reason = "groupchat"
		case r.room != nil && in.Type != stanza.GroupChatMessage:
			reason = "type"
		case r.room != nil && !in.From.Bare().Equal(r.room.jid):

			reason = "foreign_inner"
		}
		if reason != "" {
			r.debug("mam result dropped", "event", "mam_result_dropped", "reason", reason, "id", it.id)
			continue
		}
		r.count++
		eventKeys(keys, r.local, in)
		var ack func(to jid.JID, id string, typ stanza.MessageType)
		if r.room == nil && !r.hist && !r.probe {
			if in.Received != nil && in.Received.ID != "" && in.From.Bare().Equal(r.local.Bare()) {

				if r.answered == nil {
					r.answered = map[pendingKey]bool{}
				}
				r.answered[pendingKey{bare: in.To.Bare().String(), id: in.Received.ID}] = true
			}

			ack = func(to jid.JID, id string, typ stanza.MessageType) {
				if r.pending == nil {
					r.pending = map[pendingKey]pendingAck{}
				}
				r.pending[pendingKey{bare: to.Bare().String(), id: id}] = pendingAck{to: to, typ: typ}
			}
		}
		c.receiveChat(r.local, in, src, it.fwdDelay, it.id, ack)
	}
	if r.hist {

		return nil
	}
	return c.flushEvents(ctx, keys)
}

func mucPMPeer(local jid.JID, in *msgXML) jid.JID {
	if in.From.String() == "" || in.From.Bare().Equal(local.Bare()) {
		return in.To
	}
	return in.From
}

func eventKeys(keys map[Key]bool, local jid.JID, m *msgXML) {
	if m.Type == stanza.GroupChatMessage {
		keys[roomKey(m.From.String())] = true
		return
	}
	for _, j := range []jid.JID{m.From, m.To} {
		if j.String() == "" {
			j = local
		}
		keys[Key{Kind: KeyJID, JID: j.Bare().String()}] = true
	}
}

func stampOf(items []mamItem, id string) time.Time {
	if i := slices.IndexFunc(items, func(it mamItem) bool { return it.id == id }); i >= 0 {
		return items[i].fwdDelay
	}
	return time.Time{}
}

func liveID(local jid.JID, m *topMsgXML) (string, *msgXML) {
	if m.Type == stanza.ErrorMessage {
		return "", nil
	}
	in := &m.msgXML
	if w := m.Received; w != nil || m.Sent != nil {
		if w == nil {
			w = m.Sent
		}
		if m.From.String() != "" && !m.From.Equal(local.Bare()) || w.Forwarded == nil || w.Forwarded.Message == nil {
			return "", nil
		}
		in = w.Forwarded.Message
	}
	id := ""
	for _, s := range in.StanzaIDs {
		if s.By == local.Bare().String() {
			id = s.ID
		}
	}
	return id, in
}

type liveMarks struct {
	next     string
	chat     map[string]bool
	keys     map[Key]bool
	heldChat map[string]bool
	heldKeys map[Key]bool
	run      bool
}

func (lv *liveMarks) carry() *liveMarks {
	n := &liveMarks{chat: map[string]bool{}, keys: map[Key]bool{}}
	if lv != nil {
		maps.Copy(n.chat, lv.chat)
		maps.Copy(n.chat, lv.heldChat)
		maps.Copy(n.keys, lv.keys)
		maps.Copy(n.keys, lv.heldKeys)
	}
	return n
}

func (c *Client) liveMark(local jid.JID, id, chat string, in *msgXML) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.mamLive {
		return
	}
	if c.live == nil {
		c.live = &liveMarks{}
	}
	lv := c.live
	start := lv.mark(id, chat)
	eventKeys(lv.keys, local, in)
	if start {
		sess := c.sess
		c.goSess("mam live cursor", func(ctx context.Context) {
			c.liveCursor(ctx, lv, func(id string) {
				c.saveRec(sess, nil, nil, func(r *mamRec) { r.Top = id })
			})
		})
	}
}

func (lv *liveMarks) mark(id, chat string) bool {
	if lv.chat == nil {
		lv.chat, lv.keys = map[string]bool{}, map[Key]bool{}
	}
	lv.next, lv.chat[chat] = id, true
	if lv.run {
		return false
	}
	lv.run = true
	return true
}

func (c *Client) liveCursor(ctx context.Context, lv *liveMarks, save func(id string)) {
	for {
		c.mu.Lock()
		id := lv.next
		if id == "" || ctx.Err() != nil {

			lv.run = false
			c.mu.Unlock()
			return
		}
		chat, keys := lv.chat, lv.keys
		lv.next, lv.chat, lv.keys = "", nil, nil
		lv.heldChat, lv.heldKeys = chat, keys
		c.mu.Unlock()
		if c.r.flushChat(ctx, chat) != nil || c.flushEvents(ctx, keys) != nil {
			continue
		}
		save(id)
		c.mu.Lock()
		lv.heldChat, lv.heldKeys = nil, nil
		c.mu.Unlock()
	}
}
