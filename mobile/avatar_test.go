// SPDX-License-Identifier: AGPL-3.0-only

package mobile

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/confund0/siproxygo-lib"
)

func newAvatarTestClient(t *testing.T) (*Client, *fakeListener) {
	t.Helper()
	l := &fakeListener{}
	c, err := NewClient(`{"jid":"a@b","password":"p","storePath":"s","storeKey":"`+validKey()+`"}`, l)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	return c, l
}

func TestEncodeAvatarChanged(t *testing.T) {
	kind, payload, ok := encodeAvatarChanged(bisat.AvatarChanged{
		JID: "b@x", Hash: "ab", Type: "image/png", Source: "vcard",
	})
	if !ok || kind != "avatar" {
		t.Fatalf("kind = %q, ok = %v, want avatar, true", kind, ok)
	}
	b, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	want := `{"jid":"b@x","hash":"ab","type":"image/png","source":"vcard","room":false}`
	if string(b) != want {
		t.Fatalf("json = %s, want %s", b, want)
	}
}

func TestEncodeAvatarChanged_NoAvatar(t *testing.T) {
	kind, payload, ok := encodeAvatarChanged(bisat.AvatarChanged{JID: "b@x", Source: "pep"})
	if !ok || kind != "avatar" {
		t.Fatalf("kind = %q, ok = %v, want avatar, true", kind, ok)
	}
	b, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	want := `{"jid":"b@x","hash":"","source":"pep","room":false}`
	if string(b) != want {
		t.Fatalf("json = %s, want %s", b, want)
	}
}

func TestEncodeAvatarChanged_Occupant(t *testing.T) {
	_, payload, ok := encodeAvatarChanged(bisat.AvatarChanged{JID: "r@c/n", Hash: "ab", Source: "vcard", Room: true})
	if !ok {
		t.Fatal("not handled")
	}
	b, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	want := `{"jid":"r@c/n","hash":"ab","source":"vcard","room":true}`
	if string(b) != want {
		t.Fatalf("json = %s, want %s", b, want)
	}
}

func TestEncodeAvatarChanged_Room(t *testing.T) {
	kind, payload, ok := encodeAvatarChanged(bisat.AvatarChanged{
		JID: "r@conference.localhost", Hash: "ab", Source: "vcard", Room: true,
	})
	if !ok || kind != "avatar" {
		t.Fatalf("kind = %q, ok = %v, want avatar, true", kind, ok)
	}
	b, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	want := `{"jid":"r@conference.localhost","hash":"ab","source":"vcard","room":true}`
	if string(b) != want {
		t.Fatalf("json = %s, want %s", b, want)
	}
}

func TestEncodeAvatarChanged_Unhandled(t *testing.T) {
	if _, _, ok := encodeAvatarChanged(bisat.PresenceChanged{From: "bob@localhost"}); ok {
		t.Fatalf("encodeAvatarChanged handled a PresenceChanged event")
	}
}

func TestReadAvatarFile(t *testing.T) {
	dir := t.TempDir()
	big := filepath.Join(dir, "big.png")
	f, err := os.Create(big)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(bisat.MaxAvatarBytes + 1); err != nil {
		t.Fatal(err)
	}
	f.Close()
	fifo := filepath.Join(dir, "fifo.png")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{filepath.Join(dir, "nosuch.png"), dir, "/dev/zero", fifo, big} {
		if _, err := readAvatarFile("publishavatar", path); !errors.Is(err, bisat.ErrInvalidArgument) {
			t.Errorf("readAvatarFile(%q) = %v, want ErrInvalidArgument", path, err)
		}
	}
	ok := filepath.Join(dir, "ok.png")
	if err := os.WriteFile(ok, []byte("png"), 0o600); err != nil {
		t.Fatal(err)
	}
	if data, err := readAvatarFile("publishavatar", ok); err != nil || string(data) != "png" {
		t.Fatalf("readAvatarFile(ok) = %q, %v", data, err)
	}
}

func TestPublishAvatar_NotConnected(t *testing.T) {
	c, l := newAvatarTestClient(t)
	path := filepath.Join(t.TempDir(), "a.png")
	if err := os.WriteFile(path, []byte("x"), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	id := c.PublishAvatar(path, "image/png", 0, 0, false)
	r := waitRosterResult(t, l, id, 2*time.Second)
	if r.Error == nil || r.Error.Code != "notConnected" {
		t.Fatalf("error = %v, want code notConnected", r.Error)
	}
}

func TestSetRoomAvatar_NotConnected(t *testing.T) {
	c, l := newAvatarTestClient(t)
	path := filepath.Join(t.TempDir(), "a.png")
	if err := os.WriteFile(path, []byte("x"), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	id := c.SetRoomAvatar("r@conference.localhost", path, "image/png")
	r := waitRosterResult(t, l, id, 2*time.Second)
	if r.Error == nil || r.Error.Code != "notConnected" {
		t.Fatalf("error = %v, want code notConnected", r.Error)
	}
}

func TestSetRoomAvatar_BadFile(t *testing.T) {
	c, l := newAvatarTestClient(t)
	c.mu.Lock()
	c.core = fakeCore(t)
	c.mu.Unlock()
	id := c.SetRoomAvatar("r@conference.localhost", t.TempDir(), "image/png")
	r := waitRosterResult(t, l, id, 2*time.Second)
	if r.Error == nil || r.Error.Code != "invalidArgument" || !strings.Contains(r.Error.Text, "setroomavatar") {
		t.Fatalf("error = %+v, want code invalidArgument naming setroomavatar", r.Error)
	}
}

func TestDeleteRoomAvatar_NotConnected(t *testing.T) {
	c, l := newAvatarTestClient(t)
	id := c.DeleteRoomAvatar("r@conference.localhost")
	r := waitRosterResult(t, l, id, 2*time.Second)
	if r.Error == nil || r.Error.Code != "notConnected" {
		t.Fatalf("error = %v, want code notConnected", r.Error)
	}
}

func TestFetchAvatar_NotConnected(t *testing.T) {
	c, l := newAvatarTestClient(t)
	dest := filepath.Join(t.TempDir(), "avatar.png")
	id := c.FetchAvatar("b@x", "ab", dest)
	r := waitRosterResult(t, l, id, 2*time.Second)
	if r.Error == nil || r.Error.Code != "notConnected" {
		t.Fatalf("error = %v, want code notConnected", r.Error)
	}
	if _, err := os.Stat(dest); !os.IsNotExist(err) {
		t.Fatalf("destPath exists: %v", err)
	}
	if _, err := os.Stat(dest + ".part"); !os.IsNotExist(err) {
		t.Fatalf(".part exists: %v", err)
	}
}

func TestDeleteAvatar_NotConnected(t *testing.T) {
	c, l := newAvatarTestClient(t)
	id := c.DeleteAvatar()
	r := waitRosterResult(t, l, id, 2*time.Second)
	if r.Error == nil || r.Error.Code != "notConnected" {
		t.Fatalf("error = %v, want code notConnected", r.Error)
	}
}

func TestAvatarMetadata_NotConnected(t *testing.T) {
	c, l := newAvatarTestClient(t)
	id := c.AvatarMetadata("b@x")
	r := waitRosterResult(t, l, id, 2*time.Second)
	if r.Error == nil || r.Error.Code != "notConnected" {
		t.Fatalf("error = %v, want code notConnected", r.Error)
	}
}

func TestAvatarMetadata_Result(t *testing.T) {
	ev := bisat.AvatarChanged{JID: "b@x", Hash: "ab", Type: "image/png", Source: "pep"}
	b, err := json.Marshal(avatarEvent{JID: ev.JID, Hash: ev.Hash, Type: ev.Type, Source: ev.Source, Room: ev.Room})
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	want := `{"jid":"b@x","hash":"ab","type":"image/png","source":"pep","room":false}`
	if string(b) != want {
		t.Fatalf("json = %s, want %s", b, want)
	}
}
