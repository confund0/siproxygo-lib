// SPDX-License-Identifier: AGPL-3.0-only

package mobile

import (
	"encoding/json"
	"reflect"
	"testing"
	"time"

	"github.com/confund0/siproxygo-lib"
)

func newBookmarksTestClient(t *testing.T) (*Client, *fakeListener) {
	t.Helper()
	l := &fakeListener{}
	c, err := NewClient(`{"jid":"a@b","password":"p","storePath":"s","storeKey":"`+validKey()+`"}`, l)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	return c, l
}

func TestEncodeBookmarkChanged(t *testing.T) {
	kind, payload, ok := encodeBookmarkChanged(bisat.BookmarkChanged{
		Bookmark: bisat.Bookmark{
			JID: "room@conf.localhost", Name: "Room", Nick: "alice",
			Password: "secret", Autojoin: true, Extensions: "<x/>",
		},
		Removed: true, All: true,
	})
	if !ok || kind != "bookmark" {
		t.Fatalf("kind = %q, ok = %v, want bookmark, true", kind, ok)
	}
	b, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var got bookmarkChangedEvent
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatalf("unmarshal %s: %v", b, err)
	}
	if got.Bookmark.Room != "room@conf.localhost" || got.Bookmark.Name != "Room" ||
		got.Bookmark.Nick != "alice" || got.Bookmark.Password != "secret" ||
		!got.Bookmark.Autojoin || got.Bookmark.Extensions != "<x/>" ||
		!got.Removed || !got.All {
		t.Fatalf("got %+v", got)
	}
}

func TestEncodeBookmarkChanged_Unhandled(t *testing.T) {
	if _, _, ok := encodeBookmarkChanged(bisat.PresenceChanged{From: "bob@localhost"}); ok {
		t.Fatalf("encodeBookmarkChanged handled a PresenceChanged event")
	}
}

func TestBookmarks_NotConnected(t *testing.T) {
	c, l := newBookmarksTestClient(t)
	id := c.Bookmarks()
	r := waitRosterResult(t, l, id, 2*time.Second)
	if r.Error == nil || r.Error.Code != "notConnected" {
		t.Fatalf("error = %v, want code notConnected", r.Error)
	}
}

func TestSetBookmark_NotConnected(t *testing.T) {
	c, l := newBookmarksTestClient(t)
	id := c.SetBookmark(`{"room":"room@conf.localhost","autojoin":true}`)
	r := waitRosterResult(t, l, id, 2*time.Second)
	if r.Error == nil || r.Error.Code != "notConnected" {
		t.Fatalf("error = %v, want code notConnected", r.Error)
	}
}

func TestSetBookmark_BadJSON(t *testing.T) {
	c, l := newBookmarksTestClient(t)
	id := c.SetBookmark("{not json")
	r := waitRosterResult(t, l, id, 2*time.Second)
	if r.Error == nil || r.Error.Code != "invalidArgument" {
		t.Fatalf("error = %v, want code invalidArgument", r.Error)
	}
}

func TestBookmarkJSON_GroupsRoundTrip(t *testing.T) {
	want := []string{"A", "B & C"}
	b, err := parseBookmarkJSON(`{"room":"r@c","groups":["A","B & C"]}`)
	if err != nil {
		t.Fatalf("parseBookmarkJSON: %v", err)
	}
	if !reflect.DeepEqual(b.Groups, want) {
		t.Fatalf("groups %v, want %v", b.Groups, want)
	}
	out, err := json.Marshal(bookmarkToJSON(b))
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var got bookmarkJSON
	if err := json.Unmarshal(out, &got); err != nil {
		t.Fatalf("unmarshal %s: %v", out, err)
	}
	if !reflect.DeepEqual(got.Groups, want) {
		t.Fatalf("round trip groups %v, want %v", got.Groups, want)
	}
}

func TestRemoveBookmark_NotConnected(t *testing.T) {
	c, l := newBookmarksTestClient(t)
	id := c.RemoveBookmark("room@conf.localhost")
	r := waitRosterResult(t, l, id, 2*time.Second)
	if r.Error == nil || r.Error.Code != "notConnected" {
		t.Fatalf("error = %v, want code notConnected", r.Error)
	}
}
