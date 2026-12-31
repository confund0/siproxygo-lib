// SPDX-License-Identifier: AGPL-3.0-only

package bisat

import (
	"context"
	"crypto/rand"
	"fmt"
	"slices"
	"time"

	"github.com/confund0/siproxygo-lib/internal/xmpp"
	"github.com/confund0/siproxygo-lib/internal/xmpp/history"
	"github.com/confund0/siproxygo-lib/internal/xmpp/jid"
)

const historyPageSize = 50

type HistoryQuery struct {
	With   string
	Room   bool
	Before string
	End    time.Time
	Max    int
}

func (c *Client) FetchHistory(q HistoryQuery) (string, error) {
	const op = "fetch history"
	with, err := roomJID(q.With)
	if err != nil {
		return "", fmt.Errorf("bisat: %s: with: %w: %w", op, err, ErrInvalidArgument)
	}
	if q.Max < 0 {
		return "", fmt.Errorf("bisat: %s: max < 0: %w", op, ErrInvalidArgument)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	sess := c.sess
	if sess == nil {
		return "", fmt.Errorf("bisat: %s: %w", op, ErrNotConnected)
	}
	var room *mucRoom
	gen := 0
	if q.Room {
		c.roomsMu.Lock()
		r := c.rooms[with.String()]
		joined := r != nil && r.state == RoomStateJoined
		if !joined {
			c.roomsMu.Unlock()
			return "", fmt.Errorf("bisat: %s: %w", op, ErrNotJoined)
		}
		if !slices.Contains(r.info.Features, history.NS) {
			c.roomsMu.Unlock()
			return "", fmt.Errorf("bisat: %s: %w", op, ErrNotSupported)
		}
		room, gen = r, r.gen
		c.roomsMu.Unlock()
	}
	id := rand.Text()
	c.goSess("mam history", func(ctx context.Context) {
		c.runHistory(ctx, id, q, sess, room, gen, with)
	})
	return id, nil
}

func (c *Client) runHistory(ctx context.Context, id string, q HistoryQuery, sess *xmpp.Session, room *mucRoom, gen int, with jid.JID) {
	r := &mamRun{c: c, sess: sess, local: sess.LocalAddr(), room: room, gen: gen, hist: true}
	max := q.Max
	if max == 0 {
		max = historyPageSize
	}
	r.debug("history started", "event", "history_started", "id", id, "max", max)
	end := HistoryEnded{ID: id, With: with.String(), Room: q.Room}
	if room == nil {

		inf, err := c.ownPEPInfo(ctx, "fetch history", sess)
		switch {
		case err != nil && ctx.Err() != nil:
			end.Err = fmt.Errorf("%w: %w", ErrNotConnected, err)
		case err != nil:

			end.Err = err
		case !slices.Contains(inf.Features, history.NS):
			end.Err = fmt.Errorf("bisat: fetch history: %w", ErrNotSupported)
		}
	}
	if end.Err == nil {
		left := max
		var pages [][]mamItem
		hq := history.Query{Last: true, PageID: q.Before, End: roundUp(q.End), Limit: uint64(min(left, mamPageMax))}
		if room == nil {
			hq.With = with
		}
		for {
			items, fin, err := r.fetch(ctx, hq)
			if err != nil {
				if ctx.Err() != nil {
					end.Err = fmt.Errorf("%w: %w", ErrNotConnected, err)
				} else {
					end.Err = wrapIQErr("fetch history", err)
				}
				break
			}
			if fin.Unstable {

				r.debug("history stopped", "event", "mam_catchup_stopped", "reason", "unstable")
				end.Err = fmt.Errorf("%w: unstable", errMAMStop)
				break
			}

			pages = append(pages, items)
			left -= len(items)
			if fin.Set.First.ID != "" {
				end.Oldest = fin.Set.First.ID
			}
			if fin.Complete {
				end.Complete = true
				break
			}
			if left <= 0 {
				break
			}
			next := fin.Set.First.ID
			if next == "" || next == hq.PageID {
				r.debug("history stopped", "event", "mam_catchup_stopped", "reason", "stuck")
				end.Err = errMAMStop
				break
			}
			hq.PageID, hq.Limit = next, uint64(min(left, mamPageMax))
		}
		slices.Reverse(pages)
		r.deliver(ctx, slices.Concat(pages...))
	}
	if room == nil {

		c.mu.Lock()
		same := c.sess == sess
		done := c.mamDone == sess
		c.mu.Unlock()
		if same && done && c.omemo != nil {
			if err := c.omemo.endCatchUp(); err != nil {
				r.debug("omemo prekeys not flushed", "event", "omemo_prekeys_flush_failed", "err", err)
			}
		}
	}
	end.Count = r.count
	r.debug("history ended", "event", "history_ended", "id", id, "pages", r.asked, "count", end.Count, "complete", end.Complete, "err", end.Err)
	c.mu.Lock()
	c.emit(end)
	c.mu.Unlock()
}

func roundUp(t time.Time) time.Time {
	t2 := t.Truncate(time.Second)
	if t2.Before(t) {
		t2 = t2.Add(time.Second)
	}
	return t2
}
