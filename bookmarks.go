// SPDX-License-Identifier: AGPL-3.0-only

package bisat

import (
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/confund0/siproxygo-lib/internal/xmpp/bookmarks"
	"github.com/confund0/siproxygo-lib/internal/xmpp/jid"
)

type Bookmark struct {
	JID, Name, Nick, Password string
	Autojoin                  bool

	Groups []string

	Extensions string
}

type BookmarkChanged struct {
	Bookmark     Bookmark
	Removed, All bool
}

var privateNodeOpts = map[string]string{
	"pubsub#persist_items":            "true",
	"pubsub#max_items":                "max",
	"pubsub#send_last_published_item": "never",
	"pubsub#access_model":             "whitelist",
}

func bookmarkJID(s string) (jid.JID, error) {
	j, err := jid.Parse(s)
	if err != nil {
		return jid.JID{}, err
	}
	if j.Localpart() == "" || j.Resourcepart() != "" {
		return jid.JID{}, errors.New("not a bare JID with a localpart")
	}
	return j, nil
}

func (c *Client) Bookmarks(ctx context.Context) ([]Bookmark, error) {
	items, err := c.pepItems(ctx, "", bookmarks.NS, "", 0)
	var se *StanzaError
	if errors.As(err, &se) && se.Condition == "item-not-found" {
		c.log.Debug("bookmarks node missing", "event", "bookmarks_none")
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var list []Bookmark
	for _, it := range items {
		if b, ok := c.toBookmark(it); ok {
			list = append(list, b)
		}
	}
	return list, nil
}

func (c *Client) toBookmark(it pepItem) (Bookmark, bool) {
	j, err := bookmarkJID(it.ID)
	if err != nil {
		c.log.Debug("bookmark dropped", "event", "bookmark_dropped", "reason", "bad_id", "id", it.ID, "err", err)
		return Bookmark{}, false
	}
	var ch bookmarks.Channel
	if err = oneElement(it.Payload); err == nil {
		err = xml.Unmarshal([]byte(it.Payload), &ch)
	}
	var groups []string
	var rest string
	if err == nil {
		groups, rest, err = c.splitExtensions(it.ID, ch.Extensions)
	}
	if err != nil {
		c.log.Debug("bookmark dropped", "event", "bookmark_dropped", "reason", "bad_payload", "id", it.ID)
		return Bookmark{}, false
	}
	return Bookmark{JID: j.String(), Name: ch.Name, Nick: ch.Nick, Password: ch.Password,
		Autojoin: ch.Autojoin, Groups: groups, Extensions: rest}, true
}

func (c *Client) splitExtensions(id string, inner []byte) (groups []string, rest string, err error) {
	d := xml.NewDecoder(bytes.NewReader(inner))
	var b strings.Builder
	for {
		start := d.InputOffset()
		tok, tErr := d.Token()
		if tErr == io.EOF {
			break
		}
		if tErr != nil {
			return nil, "", tErr
		}
		se, ok := tok.(xml.StartElement)
		if !ok {
			continue
		}
		if se.Name.Space == "jabber:iq:roster" && se.Name.Local == "group" {
			var s string
			if err = d.DecodeElement(&s, &se); err != nil {
				return nil, "", err
			}
			if s == "" || slices.Contains(groups, s) {
				reason := "empty"
				if s != "" {
					reason = "duplicate"
				}
				c.log.Debug("bookmark group dropped", "event", "bookmark_group_dropped", "reason", reason, "id", id)
				continue
			}
			groups = append(groups, s)
			continue
		}
		if err = d.Skip(); err != nil {
			return nil, "", err
		}
		b.Write(inner[start:d.InputOffset()])
	}
	return groups, b.String(), nil
}

func joinExtensions(groups []string, rest string) (string, error) {
	var b strings.Builder
	seen := make(map[string]bool, len(groups))
	for _, g := range groups {
		if g == "" {
			return "", errors.New("empty group")
		}
		if seen[g] {
			return "", fmt.Errorf("duplicate group %q", g)
		}
		seen[g] = true
		b.WriteString(`<group xmlns="jabber:iq:roster">`)
		xml.EscapeText(&b, []byte(g))
		b.WriteString(`</group>`)
	}
	b.WriteString(rest)
	return b.String(), nil
}

func (c *Client) SetBookmark(ctx context.Context, b Bookmark) error {
	const op = "set bookmark"
	j, err := bookmarkJID(b.JID)
	if err != nil {
		return fmt.Errorf("bisat: %s: address: %w: %w", op, err, ErrInvalidArgument)
	}
	ext, err := joinExtensions(b.Groups, b.Extensions)
	if err != nil {
		return fmt.Errorf("bisat: %s: groups: %w: %w", op, err, ErrInvalidArgument)
	}
	payload, err := encodePayload(bookmarks.Channel{JID: j, Autojoin: b.Autojoin, Name: b.Name, Nick: b.Nick,
		Password: b.Password, Extensions: []byte(ext)}.TokenReader())
	if err != nil {
		return fmt.Errorf("bisat: %s: extensions: %w: %w", op, err, ErrInvalidArgument)
	}
	_, err = c.publishPEP(ctx, bookmarks.NS, j.String(), payload, privateNodeOpts)
	return err
}

func (c *Client) RemoveBookmark(ctx context.Context, room string) error {
	j, err := bookmarkJID(room)
	if err != nil {
		return fmt.Errorf("bisat: remove bookmark: address: %w: %w", err, ErrInvalidArgument)
	}
	return c.retractPEP(ctx, bookmarks.NS, j.String())
}

func (c *Client) bookmarkHandler(e pepEvent) {
	if e.From != c.jid.Bare().String() {
		c.log.Debug("bookmark event dropped", "event", "bookmark_event_dropped", "reason", "not_ours", "from", e.From)
		return
	}
	var evs []BookmarkChanged
	for _, it := range e.Items {
		if it.Payload == "" {
			c.log.Debug("bookmark dropped", "event", "bookmark_dropped", "reason", "no_payload", "id", it.ID)
			continue
		}
		if b, ok := c.toBookmark(it); ok {
			evs = append(evs, BookmarkChanged{Bookmark: b})
		}
	}
	for _, id := range e.Retracted {
		j, err := bookmarkJID(id)
		if err != nil {
			c.log.Debug("bookmark dropped", "event", "bookmark_dropped", "reason", "bad_id", "id", id, "err", err)
			continue
		}
		evs = append(evs, BookmarkChanged{Bookmark: Bookmark{JID: j.String()}, Removed: true})
	}
	if e.Purge || e.Delete {
		evs = append(evs, BookmarkChanged{All: true})
	}
	c.mu.Lock()
	for _, ev := range evs {
		c.emit(ev)
	}
	c.mu.Unlock()
}
