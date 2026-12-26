// SPDX-License-Identifier: AGPL-3.0-only

package bisat

import (
	"bytes"
	"context"
	"crypto/sha1"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"os"
	"testing"
	"time"
)

func TestXEP0153_3_2_OccupantHash(t *testing.T) {
	t.Parallel()
	c, peer, d, ch, _ := roomClient(t)
	joinRoom(t, c, peer, d, ch)

	h := testAvatarHash
	writeRaw(t, peer, avPres("bob", "", mucItem("member", "participant"), h))
	nextEvent[OccupantChanged](t, ch)
	av := nextEvent[AvatarChanged](t, ch)
	if want := (AvatarChanged{testRoom + "/bob", h, "", "vcard", true}); av != want {
		t.Fatalf("got %+v, want %+v", av, want)
	}
	if got := eventKey(av); got != roomKey(testRoom) {
		t.Fatalf("eventKey(%+v) = %+v, want %+v", av, got, roomKey(testRoom))
	}

	writeRaw(t, peer, avPres("bob", "", mucItem("member", "moderator"), h))
	nextEvent[OccupantChanged](t, ch)

	h2 := "cafebabecafebabecafebabecafebabecafebabe"
	writeRaw(t, peer, avPres("carol", "", mucItem("member", "participant"), h2))
	nextEvent[OccupantChanged](t, ch)
	av = nextEvent[AvatarChanged](t, ch)
	if want := (AvatarChanged{testRoom + "/carol", h2, "", "vcard", true}); av != want {
		t.Fatalf("got %+v, want %+v (carol's, not a repeat of bob's)", av, want)
	}

	writeRaw(t, peer, avPres("bob", "", mucItem("member", "participant"), ""))
	nextEvent[OccupantChanged](t, ch)
	av = nextEvent[AvatarChanged](t, ch)
	if want := (AvatarChanged{JID: testRoom + "/bob", Source: "vcard", Room: true}); av != want {
		t.Fatalf("got %+v, want %+v", av, want)
	}

	writeRaw(t, peer, avPres("bob", "", mucItem("member", "participant"), "-"))
	nextEvent[OccupantChanged](t, ch)
	writeRaw(t, peer, avPres("bob", "", mucItem("member", "participant"), h[:39]))
	nextEvent[OccupantChanged](t, ch)

	h3 := "f000000000000000000000000000000000000000"
	writeRaw(t, peer, avPres("carol", "", mucItem("member", "participant"), h3))
	nextEvent[OccupantChanged](t, ch)
	av = nextEvent[AvatarChanged](t, ch)
	if want := (AvatarChanged{testRoom + "/carol", h3, "", "vcard", true}); av != want {
		t.Fatalf("got %+v, want %+v", av, want)
	}
}

func TestXEP0153_3_2_OccupantJoinFlush(t *testing.T) {
	t.Parallel()
	c, peer, d, ch, _ := roomClient(t)
	res, _ := joinStart(t, c, peer, d, JoinOptions{})

	h := testAvatarHash
	writeRaw(t, peer, avPres("bob", "", mucItem("member", "participant"), h))
	noEvent(t, ch)

	h2 := "cafebabecafebabecafebabecafebabecafebabe"
	writeRaw(t, peer, avPres("alice", "", mucItem("member", "participant", 110), h2))
	if _, err := wait(t, res); err != nil {
		t.Fatal(err)
	}
	nextEvent[RoomJoined](t, ch)

	av := nextEvent[AvatarChanged](t, ch)
	if want := (AvatarChanged{testRoom + "/alice", h2, "", "vcard", true}); av != want {
		t.Fatalf("got %+v, want %+v (alice first, sorted nicks)", av, want)
	}
	av = nextEvent[AvatarChanged](t, ch)
	if want := (AvatarChanged{testRoom + "/bob", h, "", "vcard", true}); av != want {
		t.Fatalf("got %+v, want %+v", av, want)
	}
}

func TestXEP0153_3_2_OccupantStateCleared(t *testing.T) {
	t.Parallel()
	c, peer, d, ch, _ := roomClient(t)
	joinRoom(t, c, peer, d, ch)

	h := testAvatarHash
	writeRaw(t, peer, avPres("bob", "", mucItem("member", "participant"), h))
	nextEvent[OccupantChanged](t, ch)
	nextEvent[AvatarChanged](t, ch)

	writeRaw(t, peer, roomPres("bob", "unavailable", mucItem("member", "participant")))
	nextEvent[OccupantChanged](t, ch)

	writeRaw(t, peer, avPres("bob", "", mucItem("member", "participant"), h))
	nextEvent[OccupantChanged](t, ch)
	av := nextEvent[AvatarChanged](t, ch)
	if want := (AvatarChanged{testRoom + "/bob", h, "", "vcard", true}); av != want {
		t.Fatalf("got %+v, want %+v (the hash is reported again after a leave)", av, want)
	}

	writeRaw(t, peer, roomPres("bob", "unavailable", `<item affiliation="member" role="participant" nick="robert"/><status code="303"/>`))
	nextEvent[OccupantChanged](t, ch)

	writeRaw(t, peer, avPres("robert", "", mucItem("member", "participant"), h))
	nextEvent[OccupantChanged](t, ch)
	av = nextEvent[AvatarChanged](t, ch)
	if want := (AvatarChanged{testRoom + "/robert", h, "", "vcard", true}); av != want {
		t.Fatalf("got %+v, want %+v (the new nick, not room/bob)", av, want)
	}

	c.roomsMu.Lock()
	n := len(c.rooms[testRoom].avatars)
	c.roomsMu.Unlock()
	if n != 1 {
		t.Fatalf("len(r.avatars) = %d, want 1 (robert only)", n)
	}
}

func TestXEP0153_3_2_FetchOccupant(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	c, peer, d, ch, _ := roomClient(t)
	joinRoom(t, c, peer, d, ch)

	img := testImage("occupant-avatar")
	sum := sha1.Sum(img)
	hash := hex.EncodeToString(sum[:])
	b64 := base64.StdEncoding.EncodeToString(img)

	resCh := async(func() ([]byte, error) { return c.FetchAvatar(ctx, testRoom+"/bob", hash) })
	q := readIQ(t, d, `<vCard`)
	if q.To != testRoom+"/bob" {
		t.Fatalf("IQ to %q, want %q", q.To, testRoom+"/bob")
	}
	replyIQ(t, peer, q, "result", `<vCard xmlns="vcard-temp"><PHOTO><BINVAL>`+b64+`</BINVAL></PHOTO></vCard>`)
	got, err := wait(t, resCh)
	if err != nil || !bytes.Equal(got, img) {
		t.Fatalf("got %d bytes, err %v; want %d bytes", len(got), err, len(img))
	}

	short, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	if _, err := c.FetchAvatar(short, "bob@example.net/phone", hash); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("FetchAvatar of a non-room full JID: %v, want ErrInvalidArgument", err)
	}
	noEvent(t, ch)
	if err := peer.SetReadDeadline(time.Now().Add(100 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if n, err := peer.Read(make([]byte, 1)); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("peer read %d bytes, err %v; want no IQ", n, err)
	}
}

func TestXEP0153_3_2_OccupantRejoinCleared(t *testing.T) {
	t.Parallel()
	c, peer, d, ch, _ := roomClient(t)
	joinRoom(t, c, peer, d, ch)
	h := testAvatarHash
	writeRaw(t, peer, avPres("bob", "", mucItem("member", "participant"), h))
	eventOf(t, ch, func(AvatarChanged) bool { return true })

	rejoinNow(c)
	replyIQ(t, peer, readIQ(t, d, "http://jabber.org/protocol/disco#info"), "result", roomInfo())
	readEl(t, d, "presence")
	writeRaw(t, peer, avPres("carol", "", mucItem("member", "participant"), h))
	writeRaw(t, peer, roomPres("alice", "", mucItem("member", "participant", 110)))
	eventOf(t, ch, func(e RoomJoined) bool { return e.Rejoin })
	av := nextEvent[AvatarChanged](t, ch)
	if want := (AvatarChanged{testRoom + "/carol", h, "", "vcard", true}); av != want {
		t.Fatalf("got %+v, want %+v (carol only; bob left while we were away)", av, want)
	}
	noEvent(t, ch)
}

func TestXEP0153_3_2_OccupantNewRoomFlush(t *testing.T) {
	t.Parallel()
	c, peer, d, ch, _ := roomClient(t)
	res := async(func() (Room, error) { return c.JoinRoom(context.Background(), testRoom, "alice", JoinOptions{}) })
	replyIQ(t, peer, readIQ(t, d, "http://jabber.org/protocol/disco#info"), "error", stanzaErr("cancel", "item-not-found"))
	readEl(t, d, "presence")
	h := testAvatarHash
	writeRaw(t, peer, avPres("bob", "", mucItem("member", "participant"), h))
	writeRaw(t, peer, roomPres("alice", "", mucItem("owner", "moderator", 110, 201)))
	replyIQ(t, peer, readIQ(t, d, `http://jabber.org/protocol/muc#owner`), "result", "")
	replyIQ(t, peer, readIQ(t, d, "http://jabber.org/protocol/disco#info"), "result", roomInfo())
	if _, err := wait(t, res); err != nil {
		t.Fatal(err)
	}
	nextEvent[RoomJoined](t, ch)
	av := nextEvent[AvatarChanged](t, ch)
	if want := (AvatarChanged{testRoom + "/bob", h, "", "vcard", true}); av != want {
		t.Fatalf("got %+v, want %+v", av, want)
	}
}
