// SPDX-License-Identifier: AGPL-3.0-only

package mobile

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/confund0/siproxygo-lib"
)

func init() {
	encoders = append(encoders, encodeBookmarkChanged)
}

type bookmarkJSON struct {
	Room       string   `json:"room"`
	Name       string   `json:"name,omitempty"`
	Nick       string   `json:"nick,omitempty"`
	Password   string   `json:"password,omitempty"`
	Autojoin   bool     `json:"autojoin"`
	Groups     []string `json:"groups,omitempty"`
	Extensions string   `json:"extensions,omitempty"`
}

func bookmarkToJSON(b bisat.Bookmark) bookmarkJSON {
	return bookmarkJSON{
		Room: b.JID, Name: b.Name, Nick: b.Nick, Password: b.Password,
		Autojoin: b.Autojoin, Groups: b.Groups, Extensions: b.Extensions,
	}
}

func bookmarkFromJSON(b bookmarkJSON) bisat.Bookmark {
	return bisat.Bookmark{
		JID: b.Room, Name: b.Name, Nick: b.Nick, Password: b.Password,
		Autojoin: b.Autojoin, Groups: b.Groups, Extensions: b.Extensions,
	}
}

func bookmarksToJSON(list []bisat.Bookmark) []bookmarkJSON {
	out := make([]bookmarkJSON, len(list))
	for i, b := range list {
		out[i] = bookmarkToJSON(b)
	}
	return out
}

func parseBookmarkJSON(s string) (bisat.Bookmark, error) {
	var b bookmarkJSON
	if err := json.Unmarshal([]byte(s), &b); err != nil {
		return bisat.Bookmark{}, fmt.Errorf("bad bookmarkJSON: %w", err)
	}
	return bookmarkFromJSON(b), nil
}

type bookmarkChangedEvent struct {
	Bookmark bookmarkJSON `json:"bookmark"`
	Removed  bool         `json:"removed"`
	All      bool         `json:"all"`
}

func encodeBookmarkChanged(e bisat.Event) (string, any, bool) {
	m, ok := e.(bisat.BookmarkChanged)
	if !ok {
		return "", nil, false
	}
	return "bookmark", bookmarkChangedEvent{
		Bookmark: bookmarkToJSON(m.Bookmark), Removed: m.Removed, All: m.All,
	}, true
}

func (c *Client) Bookmarks() (reqID string) {
	defer c.recoverPanic("Bookmarks")
	return c.do("Bookmarks", func(ctx context.Context, core *bisat.Client) (any, error) {
		list, err := core.Bookmarks(ctx)
		if err != nil {
			return nil, err
		}
		return bookmarksToJSON(list), nil
	})
}

func (c *Client) SetBookmark(bookmarkJSON string) (reqID string) {
	defer c.recoverPanic("SetBookmark")
	b, err := parseBookmarkJSON(bookmarkJSON)
	if err != nil {
		return c.doFailed("SetBookmark", inputError(err.Error()))
	}
	return c.do("SetBookmark", func(ctx context.Context, core *bisat.Client) (any, error) {
		return nil, core.SetBookmark(ctx, b)
	})
}

func (c *Client) RemoveBookmark(room string) (reqID string) {
	defer c.recoverPanic("RemoveBookmark")
	return c.do("RemoveBookmark", func(ctx context.Context, core *bisat.Client) (any, error) {
		return nil, core.RemoveBookmark(ctx, room)
	})
}
