// SPDX-License-Identifier: AGPL-3.0-only

package bisat

import (
	"bytes"
	"context"
	"crypto/sha1"
	"encoding/base64"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"net"
	"os"
	"slices"
	"testing"
	"time"
)

const (
	raH1 = testAvatarHash
	raH2 = "cafebabecafebabecafebabecafebabecafebabe"
)

func avatarForm(values ...string) string {
	s := `<x xmlns="jabber:x:data" type="result">` +
		`<field var="FORM_TYPE" type="hidden"><value>` + nsRoomInfo + `</value></field>`
	if len(values) > 0 {
		s += `<field var="muc#roominfo_avatarhash" type="text-multi">`
		for _, v := range values {
			s += `<value>` + v + `</value>`
		}
		s += `</field>`
	}
	return s + `</x>`
}

func joinStartForm(t *testing.T, c *Client, peer net.Conn, d *xml.Decoder, form string) (<-chan result[Room], peerEl) {
	t.Helper()
	res := async(func() (Room, error) { return c.JoinRoom(context.Background(), testRoom, "alice", JoinOptions{}) })
	q := readIQ(t, d, "http://jabber.org/protocol/disco#info")
	replyIQ(t, peer, q, "result", roomInfoXML("Room", form))
	return res, readEl(t, d, "presence")
}

func joinRoomForm(t *testing.T, c *Client, peer net.Conn, d *xml.Decoder, ch <-chan Event, form string) Room {
	t.Helper()
	res, _ := joinStartForm(t, c, peer, d, form)
	writeRaw(t, peer, selfPres)
	r, err := wait(t, res)
	if err != nil {
		t.Fatal(err)
	}
	nextEvent[RoomJoined](t, ch)
	return r
}

var cfgMsg104 = roomMsg("", "s1", `<x xmlns="http://jabber.org/protocol/muc#user"><status code="104"/></x>`)

func TestXEP0486_3_3_JoinHash(t *testing.T) {
	t.Parallel()
	c, peer, d, ch, _ := roomClient(t)
	joinRoomForm(t, c, peer, d, ch, avatarForm(raH1, raH2))

	av := nextEvent[AvatarChanged](t, ch)
	want := AvatarChanged{testRoom, raH1, "", "vcard", true}
	if av != want {
		t.Fatalf("got %+v, want %+v", av, want)
	}
	if got := eventKey(av); got != roomKey(testRoom) {
		t.Fatalf("eventKey(%+v) = %+v, want %+v", av, got, roomKey(testRoom))
	}
	noEvent(t, ch)
}

func TestXEP0486_3_3_NoValidHash(t *testing.T) {
	t.Parallel()
	otherForm := `<x xmlns="jabber:x:data" type="result">` +
		`<field var="FORM_TYPE" type="hidden"><value>urn:xmpp:other</value></field>` +
		`<field var="muc#roominfo_avatarhash" type="text-multi"><value>` + raH1 + `</value></field>` +
		`</x>`
	cases := []struct {
		name string
		form string
	}{
		{"upper case", avatarForm("DEADBEEFDEADBEEFDEADBEEFDEADBEEFDEADBEEF")},
		{"39 chars", avatarForm(raH1[:39])},
		{"other FORM_TYPE", otherForm},
		{"no form", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			c, peer, d, ch, _ := roomClient(t)
			if tc.form == "" {
				joinRoom(t, c, peer, d, ch)
			} else {
				joinRoomForm(t, c, peer, d, ch, tc.form)
			}
			noEvent(t, ch)
		})
	}

	t.Run("invalid first value, valid second", func(t *testing.T) {
		t.Parallel()
		c, peer, d, ch, _ := roomClient(t)
		joinRoomForm(t, c, peer, d, ch, avatarForm(raH1[:39], raH2))
		av := nextEvent[AvatarChanged](t, ch)
		want := AvatarChanged{testRoom, raH2, "", "vcard", true}
		if av != want {
			t.Fatalf("got %+v, want %+v", av, want)
		}
		noEvent(t, ch)
	})
}

func TestXEP0486_3_2_ConfigChangeHash(t *testing.T) {
	t.Parallel()
	c, peer, d, ch, log := roomClient(t)
	joinRoom(t, c, peer, d, ch)

	writeRaw(t, peer, cfgMsg104)
	nextEvent[RoomConfigChanged](t, ch)
	q := readIQ(t, d, "http://jabber.org/protocol/disco#info")
	replyIQ(t, peer, q, "result", roomInfoXML("Room", avatarForm(raH1)))
	nextEvent[RoomInfoChanged](t, ch)
	av := nextEvent[AvatarChanged](t, ch)
	want := AvatarChanged{testRoom, raH1, "", "vcard", true}
	if av != want {
		t.Fatalf("got %+v, want %+v", av, want)
	}

	writeRaw(t, peer, cfgMsg104)
	nextEvent[RoomConfigChanged](t, ch)
	q = readIQ(t, d, "http://jabber.org/protocol/disco#info")
	replyIQ(t, peer, q, "error", stanzaErr("cancel", "item-not-found"))
	waitLog(t, log, "event=room_info_failed", 1)
	noEvent(t, ch)

	writeRaw(t, peer, cfgMsg104)
	nextEvent[RoomConfigChanged](t, ch)
	q = readIQ(t, d, "http://jabber.org/protocol/disco#info")
	replyIQ(t, peer, q, "result", roomInfoXML("Room", avatarForm(raH1)))
	nextEvent[RoomInfoChanged](t, ch)
	noEvent(t, ch)

	writeRaw(t, peer, cfgMsg104)
	nextEvent[RoomConfigChanged](t, ch)
	q = readIQ(t, d, "http://jabber.org/protocol/disco#info")
	replyIQ(t, peer, q, "result", roomInfoXML("Room", avatarForm()))
	nextEvent[RoomInfoChanged](t, ch)
	av = nextEvent[AvatarChanged](t, ch)
	want = AvatarChanged{JID: testRoom, Source: "vcard", Room: true}
	if av != want {
		t.Fatalf("got %+v, want %+v", av, want)
	}
}

func TestXEP0486_5_2_RoomPresenceHint(t *testing.T) {
	t.Parallel()
	c, peer, d, ch, _ := roomClient(t)
	joinRoomForm(t, c, peer, d, ch, avatarForm(raH1))
	nextEvent[AvatarChanged](t, ch)

	writeRaw(t, peer, avPres("", "", "", raH1))
	if err := peer.SetReadDeadline(time.Now().Add(150 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if n, err := peer.Read(make([]byte, 1)); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("peer read %d bytes, err %v; want no IQ for a same-hash hint", n, err)
	}
	if err := peer.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}

	writeRaw(t, peer, cfgMsg104)
	nextEvent[RoomConfigChanged](t, ch)
	q := readIQ(t, d, "http://jabber.org/protocol/disco#info")
	replyIQ(t, peer, q, "result", roomInfoXML("Room", avatarForm(raH1)))
	nextEvent[RoomInfoChanged](t, ch)
	noEvent(t, ch)

	writeRaw(t, peer, avPres("", "", "", raH2))
	q = readIQ(t, d, "http://jabber.org/protocol/disco#info")
	replyIQ(t, peer, q, "result", roomInfoXML("Room", avatarForm(raH2)))
	nextEvent[RoomInfoChanged](t, ch)
	av := nextEvent[AvatarChanged](t, ch)
	want := AvatarChanged{testRoom, raH2, "", "vcard", true}
	if av != want {
		t.Fatalf("got %+v, want %+v", av, want)
	}

	writeRaw(t, peer, avPres("", "", "", ""))
	q = readIQ(t, d, "http://jabber.org/protocol/disco#info")
	replyIQ(t, peer, q, "result", roomInfoXML("Room", avatarForm()))
	nextEvent[RoomInfoChanged](t, ch)
	av = nextEvent[AvatarChanged](t, ch)
	want = AvatarChanged{JID: testRoom, Source: "vcard", Room: true}
	if av != want {
		t.Fatalf("got %+v, want %+v", av, want)
	}

	writeRaw(t, peer, avPres("", "", `<status code="104"/>`, "-"))
	q = readIQ(t, d, "http://jabber.org/protocol/disco#info")
	replyIQ(t, peer, q, "result", roomInfoXML("Room", avatarForm()))
	nextEvent[RoomInfoChanged](t, ch)
	noEvent(t, ch)
}

func TestXEP0486_3_3_RejoinReemits(t *testing.T) {
	t.Parallel()
	c, peer, d, ch, _ := roomClient(t)
	joinRoomForm(t, c, peer, d, ch, avatarForm(raH1))
	nextEvent[AvatarChanged](t, ch)

	rejoinNow(c)
	replyIQ(t, peer, readIQ(t, d, "http://jabber.org/protocol/disco#info"), "result", roomInfoXML("Room", avatarForm(raH1)))
	readEl(t, d, "presence")
	writeRaw(t, peer, selfPres)
	rj := nextEvent[RoomJoined](t, ch)
	if !rj.Rejoin {
		t.Fatalf("Rejoin = false, want true")
	}
	av := nextEvent[AvatarChanged](t, ch)
	want := AvatarChanged{testRoom, raH1, "", "vcard", true}
	if av != want {
		t.Fatalf("got %+v, want %+v", av, want)
	}

	rejoinNow(c)
	replyIQ(t, peer, readIQ(t, d, "http://jabber.org/protocol/disco#info"), "result", roomInfoXML("Room", avatarForm()))
	readEl(t, d, "presence")
	writeRaw(t, peer, selfPres)
	rj = nextEvent[RoomJoined](t, ch)
	if !rj.Rejoin {
		t.Fatalf("Rejoin = false, want true")
	}
	av = nextEvent[AvatarChanged](t, ch)
	want = AvatarChanged{JID: testRoom, Source: "vcard", Room: true}
	if av != want {
		t.Fatalf("got %+v, want %+v", av, want)
	}

	rejoinNow(c)
	replyIQ(t, peer, readIQ(t, d, "http://jabber.org/protocol/disco#info"), "result", roomInfoXML("Room", avatarForm()))
	readEl(t, d, "presence")
	writeRaw(t, peer, selfPres)
	rj = nextEvent[RoomJoined](t, ch)
	if !rj.Rejoin {
		t.Fatalf("Rejoin = false, want true")
	}
	noEvent(t, ch)
}

func TestXEP0486_3_3_RejoinNewRoomHash(t *testing.T) {
	t.Parallel()
	c, peer, d, ch, _ := roomClient(t)
	joinRoomForm(t, c, peer, d, ch, avatarForm(raH1))
	nextEvent[AvatarChanged](t, ch)

	rejoinNow(c)
	replyIQ(t, peer, readIQ(t, d, "http://jabber.org/protocol/disco#info"), "error", stanzaErr("cancel", "item-not-found"))
	readEl(t, d, "presence")
	writeRaw(t, peer, roomPres("alice", "", mucItem("owner", "moderator", 110, 201)))
	replyIQ(t, peer, readIQ(t, d, "http://jabber.org/protocol/muc#owner"), "result", "")
	replyIQ(t, peer, readIQ(t, d, "http://jabber.org/protocol/disco#info"), "result", roomInfo())
	rj := nextEvent[RoomJoined](t, ch)
	if !rj.Rejoin {
		t.Fatalf("Rejoin = false, want true")
	}
	av := nextEvent[AvatarChanged](t, ch)
	want := AvatarChanged{JID: testRoom, Source: "vcard", Room: true}
	if av != want {
		t.Fatalf("got %+v, want %+v", av, want)
	}
	noEvent(t, ch)
}

func TestXEP0486_3_4_FetchRoomAvatar(t *testing.T) {
	t.Parallel()
	c, peer, d, ch, _ := roomClient(t)
	img := testImage("room-avatar")
	sum := sha1.Sum(img)
	h := hex.EncodeToString(sum[:])
	joinRoomForm(t, c, peer, d, ch, avatarForm(h))

	fch := async(func() ([]byte, error) { return c.FetchAvatar(context.Background(), testRoom, h) })
	q := readIQ(t, d, "<vCard")
	if q.To != testRoom {
		t.Fatalf("IQ to = %q, want %q", q.To, testRoom)
	}
	replyIQ(t, peer, q, "result", `<vCard xmlns="vcard-temp"><PHOTO><BINVAL>`+
		base64.StdEncoding.EncodeToString(img)+`</BINVAL></PHOTO></vCard>`)
	got, err := wait(t, fch)
	if err != nil || !bytes.Equal(got, img) {
		t.Fatalf("FetchAvatar = %d bytes, %v; want %d bytes", len(got), err, len(img))
	}
}

func TestXEP0486_5_1_FetchSecondPhoto(t *testing.T) {
	t.Parallel()
	svg := []byte(`<svg xmlns="http://www.w3.org/2000/svg"></svg>`)
	svgSum := sha1.Sum(svg)
	hSVG := hex.EncodeToString(svgSum[:])
	png := testImage("room-second-photo")
	pngSum := sha1.Sum(png)
	hPNG := hex.EncodeToString(pngSum[:])

	t.Run("second photo wins", func(t *testing.T) {
		t.Parallel()
		c, peer, d, ch, _ := roomClient(t)
		joinRoomForm(t, c, peer, d, ch, avatarForm(hSVG, hPNG))
		fch := async(func() ([]byte, error) { return c.FetchAvatar(context.Background(), testRoom, hSVG) })
		q := readIQ(t, d, "<vCard")
		replyIQ(t, peer, q, "result", `<vCard xmlns="vcard-temp">`+
			`<PHOTO><BINVAL>`+base64.StdEncoding.EncodeToString(svg)+`</BINVAL></PHOTO>`+
			`<PHOTO><BINVAL>`+base64.StdEncoding.EncodeToString(png)+`</BINVAL></PHOTO>`+
			`</vCard>`)
		got, err := wait(t, fch)
		if err != nil || !bytes.Equal(got, png) {
			t.Fatalf("FetchAvatar = %d bytes, %v; want %d PNG bytes", len(got), err, len(png))
		}
	})
	t.Run("no advertised hash matches", func(t *testing.T) {
		t.Parallel()
		c, peer, d, ch, _ := roomClient(t)
		joinRoomForm(t, c, peer, d, ch, avatarForm(hPNG))
		fch := async(func() ([]byte, error) { return c.FetchAvatar(context.Background(), testRoom, hPNG) })
		q := readIQ(t, d, "<vCard")
		replyIQ(t, peer, q, "result", `<vCard xmlns="vcard-temp"><PHOTO><BINVAL>`+
			base64.StdEncoding.EncodeToString(svg)+`</BINVAL></PHOTO></vCard>`)
		if _, err := wait(t, fch); !errors.Is(err, ErrBadReply) {
			t.Fatalf("FetchAvatar = %v, want ErrBadReply", err)
		}
	})
}

func TestXEP0486_3_4_FetchRoomHashMismatch(t *testing.T) {
	t.Parallel()
	t.Run("stale hash", func(t *testing.T) {
		t.Parallel()
		c, peer, d, ch, _ := roomClient(t)
		img := testImage("room-advertised")
		sum := sha1.Sum(img)
		hAdvertised := hex.EncodeToString(sum[:])
		joinRoomForm(t, c, peer, d, ch, avatarForm(hAdvertised))

		fch := async(func() ([]byte, error) { return c.FetchAvatar(context.Background(), testRoom, raH2) })
		q := readIQ(t, d, "<vCard")
		replyIQ(t, peer, q, "result", `<vCard xmlns="vcard-temp"><PHOTO><BINVAL>`+
			base64.StdEncoding.EncodeToString(img)+`</BINVAL></PHOTO></vCard>`)
		if _, err := wait(t, fch); !errors.Is(err, ErrBadReply) {
			t.Fatalf("FetchAvatar = %v, want ErrBadReply", err)
		}
	})
	t.Run("two advertised hashes, photo of a third", func(t *testing.T) {
		t.Parallel()
		c, peer, d, ch, _ := roomClient(t)
		other := testImage("room-third-hash")
		sum := sha1.Sum(other)
		hThird := hex.EncodeToString(sum[:])
		joinRoomForm(t, c, peer, d, ch, avatarForm(raH1, raH2))

		fch := async(func() ([]byte, error) { return c.FetchAvatar(context.Background(), testRoom, raH1) })
		q := readIQ(t, d, "<vCard")
		replyIQ(t, peer, q, "result", `<vCard xmlns="vcard-temp"><PHOTO><BINVAL>`+
			base64.StdEncoding.EncodeToString(other)+`</BINVAL></PHOTO></vCard>`)
		if _, err := wait(t, fch); !errors.Is(err, ErrBadReply) {
			t.Fatalf("FetchAvatar = %v, want ErrBadReply (photo hash %s matches neither advertised hash)", err, hThird)
		}
	})
}

func TestXEP0486_3_2_SetRoomAvatar(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	c, peer, d := servedClient(t, testConfig())
	img := testImage("room-avatar-bytes")
	sum := sha1.Sum(img)
	wantHash := hex.EncodeToString(sum[:])
	wantB64 := base64.StdEncoding.EncodeToString(img)

	ch := async(func() (string, error) {
		return c.SetRoomAvatar(ctx, testRoom, AvatarImage{Data: img, Type: "image/png"})
	})
	q := readIQ(t, d, "<vCard")
	if q.Type != "get" || q.To != testRoom {
		t.Fatalf("get IQ type %q to %q, want get to %s", q.Type, q.To, testRoom)
	}
	replyIQ(t, peer, q, "result", `<vCard xmlns="vcard-temp"><DESC>x</DESC><PHOTO><BINVAL>b2xk</BINVAL></PHOTO></vCard>`)

	q = readIQ(t, d, "<vCard")
	if q.Type != "set" || q.To != testRoom {
		t.Fatalf("set IQ type %q to %q, want set to %s", q.Type, q.To, testRoom)
	}
	want := `<vCard xmlns="vcard-temp"><DESC>x</DESC><PHOTO><TYPE>image/png</TYPE><BINVAL>` + wantB64 + `</BINVAL></PHOTO></vCard>`
	if !slices.Equal(vcardTokens(t, want, false), vcardTokens(t, q.Inner, false)) {
		t.Fatalf("set %s, want %s (DESC kept, old PHOTO dropped, new TYPE/BINVAL)", q.Inner, want)
	}
	replyIQ(t, peer, q, "result", "")
	hash, err := wait(t, ch)
	if err != nil || hash != wantHash {
		t.Fatalf("SetRoomAvatar = %q, %v; want %q, nil", hash, err, wantHash)
	}
}

func TestXEP0486_3_2_SetRoomAvatarNoVCard(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ name, typ, payload string }{
		{"item-not-found", "error", itemNotFound},
		{"empty result", "result", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ctx := context.Background()
			c, peer, d := servedClient(t, testConfig())
			img := testImage("room-avatar-no-vcard-" + tc.name)
			wantB64 := base64.StdEncoding.EncodeToString(img)

			ch := async(func() (string, error) {
				return c.SetRoomAvatar(ctx, testRoom, AvatarImage{Data: img, Type: "image/png"})
			})
			replyIQ(t, peer, readIQ(t, d, "<vCard"), tc.typ, tc.payload)

			q := readIQ(t, d, "<vCard")
			if q.Type != "set" || q.To != testRoom {
				t.Fatalf("set IQ type %q to %q, want set to %s", q.Type, q.To, testRoom)
			}
			want := `<vCard xmlns="vcard-temp"><PHOTO><TYPE>image/png</TYPE><BINVAL>` + wantB64 + `</BINVAL></PHOTO></vCard>`
			if !slices.Equal(vcardTokens(t, want, false), vcardTokens(t, q.Inner, false)) {
				t.Fatalf("set %s, want %s", q.Inner, want)
			}
			replyIQ(t, peer, q, "result", "")
			if _, err := wait(t, ch); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestXEP0486_3_2_SetRoomAvatarLeadingSpace(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	c, peer, d := servedClient(t, testConfig())
	img := testImage("room-avatar-leading-space")
	wantB64 := base64.StdEncoding.EncodeToString(img)

	ch := async(func() (string, error) {
		return c.SetRoomAvatar(ctx, testRoom, AvatarImage{Data: img, Type: "image/png"})
	})
	replyIQ(t, peer, readIQ(t, d, "<vCard"), "result",
		"\n  <vCard xmlns=\"vcard-temp\"><FN>Bob</FN><PHOTO><BINVAL>Zm9v</BINVAL></PHOTO></vCard>\n")

	q := readIQ(t, d, "<vCard")
	if q.Type != "set" || q.To != testRoom {
		t.Fatalf("set IQ type %q to %q, want set to %s", q.Type, q.To, testRoom)
	}
	want := `<vCard xmlns="vcard-temp"><FN>Bob</FN><PHOTO><TYPE>image/png</TYPE><BINVAL>` + wantB64 + `</BINVAL></PHOTO></vCard>`
	if !slices.Equal(vcardTokens(t, want, false), vcardTokens(t, q.Inner, false)) {
		t.Fatalf("set %s, want %s (FN kept, old PHOTO dropped, one new PHOTO)", q.Inner, want)
	}
	replyIQ(t, peer, q, "result", "")
	if _, err := wait(t, ch); err != nil {
		t.Fatal(err)
	}
}

func TestXEP0486_3_2_SetRoomAvatarForeignRoot(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	c, peer, d := servedClient(t, testConfig())
	ch := async(func() (string, error) {
		return c.SetRoomAvatar(ctx, testRoom, AvatarImage{Data: testImage("room-avatar-foreign-root"), Type: "image/png"})
	})
	replyIQ(t, peer, readIQ(t, d, "<vCard"), "result", `<foo xmlns="urn:x"><bar/></foo>`)
	if _, err := wait(t, ch); !errors.Is(err, ErrBadReply) {
		t.Fatalf("got %v, want ErrBadReply", err)
	}
	if err := peer.SetReadDeadline(time.Now().Add(100 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if n, err := peer.Read(make([]byte, 1)); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("peer read %d bytes, err %v; want no set", n, err)
	}
}

func TestXEP0486_3_2_SetRoomAvatarForbidden(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	c, peer, d := servedClient(t, testConfig())
	img := testImage("room-avatar-forbidden")
	ch := async(func() (string, error) {
		return c.SetRoomAvatar(ctx, testRoom, AvatarImage{Data: img, Type: "image/png"})
	})
	replyIQ(t, peer, readIQ(t, d, "<vCard"), "result", `<vCard xmlns="vcard-temp"/>`)
	replyIQ(t, peer, readIQ(t, d, "<vCard"), "error",
		`<error type="auth"><forbidden xmlns="urn:ietf:params:xml:ns:xmpp-stanzas"/></error>`)
	_, err := wait(t, ch)
	var se *StanzaError
	if !errors.As(err, &se) || se.Type != "auth" || se.Condition != "forbidden" {
		t.Fatalf("got %v, want *StanzaError{Type: auth, Condition: forbidden}", err)
	}
}

func TestXEP0486_3_2_SetRoomAvatarGetError(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	c, peer, d := servedClient(t, testConfig())
	img := testImage("room-avatar-get-error")
	ch := async(func() (string, error) {
		return c.SetRoomAvatar(ctx, testRoom, AvatarImage{Data: img, Type: "image/png"})
	})
	replyIQ(t, peer, readIQ(t, d, "<vCard"), "error",
		`<error type="cancel"><service-unavailable xmlns="urn:ietf:params:xml:ns:xmpp-stanzas"/></error>`)
	if _, err := wait(t, ch); err == nil {
		t.Fatal("want an error")
	}
	if err := peer.SetReadDeadline(time.Now().Add(100 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if n, err := peer.Read(make([]byte, 1)); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("peer read %d bytes, err %v; want no further request", n, err)
	}
}

func TestXEP0486_3_2_SetRoomAvatarBadArgument(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	img := testImage("room-avatar-bad-argument")
	for _, tc := range []struct {
		name, room, typ string
		data            []byte
	}{
		{"room with a resource", testRoom + "/nick", "image/png", img},
		{"room with no localpart", "conference.example.net", "image/png", img},
		{"svg type", testRoom, "image/svg+xml", img},
		{"empty data", testRoom, "image/png", nil},
		{"over the cap", testRoom, "image/png", make([]byte, MaxAvatarBytes+1)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			c, peer, _ := servedClient(t, testConfig())
			_, err := c.SetRoomAvatar(ctx, tc.room, AvatarImage{Data: tc.data, Type: tc.typ})
			if !errors.Is(err, ErrInvalidArgument) {
				t.Fatalf("got %v, want ErrInvalidArgument", err)
			}
			if err := peer.SetReadDeadline(time.Now().Add(100 * time.Millisecond)); err != nil {
				t.Fatal(err)
			}
			if n, err := peer.Read(make([]byte, 1)); !errors.Is(err, os.ErrDeadlineExceeded) {
				t.Fatalf("peer read %d bytes, err %v; want no IQ", n, err)
			}
		})
	}
}

func TestXEP0486_3_2_DeleteRoomAvatar(t *testing.T) {
	t.Parallel()
	t.Run("photo dropped", func(t *testing.T) {
		t.Parallel()
		ctx := context.Background()
		c, peer, d := servedClient(t, testConfig())
		ch := async(func() (struct{}, error) { return struct{}{}, c.DeleteRoomAvatar(ctx, testRoom) })
		q := readIQ(t, d, "<vCard")
		if q.Type != "get" || q.To != testRoom {
			t.Fatalf("get IQ type %q to %q, want get to %s", q.Type, q.To, testRoom)
		}
		replyIQ(t, peer, q, "result", `<vCard xmlns="vcard-temp"><DESC>x</DESC><PHOTO><BINVAL>b2xk</BINVAL></PHOTO></vCard>`)

		q = readIQ(t, d, "<vCard")
		if q.Type != "set" || q.To != testRoom {
			t.Fatalf("set IQ type %q to %q, want set to %s", q.Type, q.To, testRoom)
		}
		want := `<vCard xmlns="vcard-temp"><DESC>x</DESC></vCard>`
		if !slices.Equal(vcardTokens(t, want, false), vcardTokens(t, q.Inner, false)) {
			t.Fatalf("set %s, want %s (DESC kept, PHOTO dropped)", q.Inner, want)
		}
		replyIQ(t, peer, q, "result", "")
		if _, err := wait(t, ch); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("no photo", func(t *testing.T) {
		t.Parallel()
		ctx := context.Background()
		c, peer, d := servedClient(t, testConfig())
		ch := async(func() (struct{}, error) { return struct{}{}, c.DeleteRoomAvatar(ctx, testRoom) })
		replyIQ(t, peer, readIQ(t, d, "<vCard"), "result", `<vCard xmlns="vcard-temp"><DESC>x</DESC></vCard>`)
		if _, err := wait(t, ch); err != nil {
			t.Fatal(err)
		}
		if err := peer.SetReadDeadline(time.Now().Add(100 * time.Millisecond)); err != nil {
			t.Fatal(err)
		}
		if n, err := peer.Read(make([]byte, 1)); !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("peer read %d bytes, err %v; want no further request", n, err)
		}
	})
}
