// SPDX-License-Identifier: AGPL-3.0-only

package bisat

import (
	"context"
	"encoding/xml"
	"errors"
	"net"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func memberItem(jidStr, aff string) string {
	return `<item affiliation="` + aff + `" jid="` + jidStr + `"/>`
}

func replyMembers(t *testing.T, peer net.Conn, q peerIQ, items ...string) {
	t.Helper()
	replyIQ(t, peer, q, "result", `<query xmlns="http://jabber.org/protocol/muc#admin">`+strings.Join(items, "")+`</query>`)
}

func answerOwner(t *testing.T, peer net.Conn, d *xml.Decoder, items ...string) {
	t.Helper()
	replyMembers(t, peer, readIQ(t, d, `affiliation="owner"`), items...)
}

func answerAdmin(t *testing.T, peer net.Conn, d *xml.Decoder, items ...string) {
	t.Helper()
	replyMembers(t, peer, readIQ(t, d, `affiliation="admin"`), items...)
}

func answerMember(t *testing.T, peer net.Conn, d *xml.Decoder, items ...string) {
	t.Helper()
	replyMembers(t, peer, readIQ(t, d, `affiliation="member"`), items...)
}

func occItem(jidStr, aff, role string) string {
	return `<item affiliation="` + aff + `" role="` + role + `" jid="` + jidStr + `"/>`
}

func bareRoomMsg(id, typ string, items ...string) string {
	ta := ""
	if typ != "" {
		ta = ` type="` + typ + `"`
	}
	return `<message xmlns="jabber:client" id="` + id + `" from="` + testRoom + `" to="alice@example.net/phone"` + ta +
		`><x xmlns="http://jabber.org/protocol/muc#user">` + strings.Join(items, "") + `</x></message>`
}

func TestXEP0384_5_8_1_MemberListsOnJoin(t *testing.T) {
	t.Parallel()
	c, peer, d, ch, _ := roomClient(t)
	joinRoom(t, c, peer, d, ch, "muc_nonanonymous", "muc_membersonly")
	answerOwner(t, peer, d, memberItem("dave@example.net", "owner"))
	answerAdmin(t, peer, d)

	answerMember(t, peer, d, memberItem("alice@example.net", "member"), memberItem("carol@example.net", "member"))
	writeRaw(t, peer, roomPres("bob", "", occItem("bob@example.net", "member", "participant")))
	want := []string{"bob@example.net", "carol@example.net", "dave@example.net"}
	var got []string
	var err error
	waitFor(t, "bob's presence applied", func() bool {
		got, err = c.roomRecipients(context.Background(), testRoom)
		return err == nil && slices.Equal(got, want)
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestXEP0384_5_8_1_NoListsInOtherRooms(t *testing.T) {
	t.Parallel()
	c, peer, d, ch, _ := roomClient(t)
	joinRoom(t, c, peer, d, ch, "muc_membersonly")
	if _, err := c.roomRecipients(context.Background(), testRoom); !errors.Is(err, ErrNotAllowed) {
		t.Fatalf("roomRecipients: %v, want ErrNotAllowed", err)
	}
	noIQ(t, peer, d)
}

func TestXEP0384_5_8_1_AffiliationChanges(t *testing.T) {
	t.Parallel()
	c, peer, d, ch, _ := roomClient(t)
	joinRoom(t, c, peer, d, ch, "muc_nonanonymous", "muc_membersonly")
	answerOwner(t, peer, d)
	answerAdmin(t, peer, d)
	answerMember(t, peer, d, memberItem("bob@example.net", "member"))
	if _, err := c.roomRecipients(context.Background(), testRoom); err != nil {
		t.Fatal(err)
	}

	writeRaw(t, peer, roomPres("bob", "", occItem("bob@example.net", "none", "participant")))

	writeRaw(t, peer, roomPres("eve", "", occItem("eve@example.net", "member", "participant")))

	writeRaw(t, peer, roomPres("eve", "unavailable", occItem("eve@example.net", "member", "none")))

	writeRaw(t, peer, bareRoomMsg("s1", "", occItem("eve@example.net", "none", "none")))

	writeRaw(t, peer, bareRoomMsg("s2", "groupchat", occItem("frank@example.net", "member", "none")))
	want := []string{"frank@example.net"}
	var got []string
	waitFor(t, "affiliation changes applied", func() bool {
		var err error
		got, err = c.roomRecipients(context.Background(), testRoom)
		return err == nil && slices.Equal(got, want)
	})
}

func TestXEP0384_5_8_1_IgnoresOccupantAffiliation(t *testing.T) {
	t.Parallel()
	c, peer, d, ch, _ := roomClient(t)
	joinRoom(t, c, peer, d, ch, "muc_nonanonymous", "muc_membersonly")
	answerOwner(t, peer, d)
	answerAdmin(t, peer, d)
	answerMember(t, peer, d)
	if _, err := c.roomRecipients(context.Background(), testRoom); err != nil {
		t.Fatal(err)
	}
	raw := roomMsg("bob", "m1", `<x xmlns="http://jabber.org/protocol/muc#user">`+occItem("bob@example.net", "member", "participant")+`</x>`)
	var mm msgXML
	if err := xml.Unmarshal([]byte(raw), &mm); err != nil {
		t.Fatal(err)
	}
	c.receiveChat(c.jid, &mm, "live", time.Time{}, "", nil)
	got, err := c.roomRecipients(context.Background(), testRoom)
	if err != nil {
		t.Fatal(err)
	}
	if slices.Contains(got, "bob@example.net") {
		t.Fatalf("recipients %v, want no bob (an occupant's own claim must not change members)", got)
	}
}

func TestXEP0384_5_8_1_IgnoresMAMAffiliation(t *testing.T) {
	t.Parallel()
	c, peer, d, ch, _ := roomClient(t)
	joinRoom(t, c, peer, d, ch, "muc_nonanonymous", "muc_membersonly")
	answerOwner(t, peer, d)
	answerAdmin(t, peer, d)
	answerMember(t, peer, d)
	if _, err := c.roomRecipients(context.Background(), testRoom); err != nil {
		t.Fatal(err)
	}
	raw := bareRoomMsg("m1", "", occItem("eve@example.net", "member", "none"))
	var mm msgXML
	if err := xml.Unmarshal([]byte(raw), &mm); err != nil {
		t.Fatal(err)
	}
	c.receiveChat(c.jid, &mm, "mam", time.Time{}, "arch1", nil)
	got, err := c.roomRecipients(context.Background(), testRoom)
	if err != nil {
		t.Fatal(err)
	}
	if slices.Contains(got, "eve@example.net") {
		t.Fatalf("recipients %v, want no eve (a MAM result must not change members)", got)
	}
}

func TestXEP0384_5_8_1_ChangeDuringFetch(t *testing.T) {
	t.Parallel()
	c, peer, d, ch, _ := roomClient(t)
	joinRoom(t, c, peer, d, ch, "muc_nonanonymous", "muc_membersonly")
	answerOwner(t, peer, d)
	answerAdmin(t, peer, d)

	memberQ := readIQ(t, d, `affiliation="member"`)
	writeRaw(t, peer, roomPres("carol", "", occItem("carol@example.net", "member", "participant")))
	writeRaw(t, peer, roomPres("carol", "", occItem("carol@example.net", "none", "participant")))

	waitFor(t, "carol's presence applied", func() bool {
		c.roomsMu.Lock()
		defer c.roomsMu.Unlock()
		r := c.rooms[testRoom]
		_, inMembers := r.members["carol@example.net"]
		return r.touched["carol@example.net"] && !inMembers
	})
	replyMembers(t, peer, memberQ, memberItem("carol@example.net", "member"))
	got, err := c.roomRecipients(context.Background(), testRoom)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 0 {
		t.Fatalf("recipients %v, want none (carol removed during the fetch)", got)
	}
}

func TestXEP0384_5_8_1_FetchFailedRefetch(t *testing.T) {
	t.Parallel()
	c, peer, d, ch, _ := roomClient(t)
	joinRoom(t, c, peer, d, ch, "muc_nonanonymous", "muc_membersonly")

	ownerQ := readIQ(t, d, `affiliation="owner"`)
	replyIQ(t, peer, ownerQ, "error", stanzaErr("cancel", "forbidden"))
	waitFor(t, "the failed fetch to end", func() bool {
		c.roomsMu.Lock()
		defer c.roomsMu.Unlock()
		return c.rooms[testRoom].membersFetch == nil
	})

	res := async(func() ([]string, error) { return c.roomRecipients(context.Background(), testRoom) })
	answerOwner(t, peer, d, memberItem("dave@example.net", "owner"))
	answerAdmin(t, peer, d)
	answerMember(t, peer, d)
	got, err := wait(t, res)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"dave@example.net"}
	if !slices.Equal(got, want) {
		t.Fatalf("recipients %v, want %v", got, want)
	}
}

func TestXEP0384_5_8_1_LeaveDuringFetch(t *testing.T) {
	t.Parallel()
	c, peer, d, ch, _ := roomClient(t)
	joinRoom(t, c, peer, d, ch, "muc_nonanonymous", "muc_membersonly")
	answerOwner(t, peer, d, memberItem("dave@example.net", "owner"))
	answerAdmin(t, peer, d)
	memberQ := readIQ(t, d, `affiliation="member"`)
	res := async(func() ([]string, error) { return c.roomRecipients(context.Background(), testRoom) })
	leave := async(func() (struct{}, error) { return struct{}{}, c.LeaveRoom(context.Background(), testRoom, "") })
	readEl(t, d, "presence")
	if _, err := wait(t, leave); err != nil {
		t.Fatal(err)
	}
	replyMembers(t, peer, memberQ)
	if _, err := wait(t, res); !errors.Is(err, ErrNotJoined) {
		t.Fatalf("roomRecipients during leave: %v, want ErrNotJoined", err)
	}
}

func TestXEP0384_5_8_1_RecipientsWhileHeld(t *testing.T) {
	t.Parallel()
	srv := newSMServer(t)

	c, ch := smClient(t, testConfig(), srv)
	smConnect(t, c, srv)
	waitConnected(t, ch)
	var holdWindow, sawAdminDuringHold atomic.Bool
	srv.mu.Lock()
	srv.iq = func(inner string) (string, string) {
		if strings.Contains(inner, "muc#admin") && holdWindow.Load() {
			sawAdminDuringHold.Store(true)
		}
		switch {
		case strings.Contains(inner, "disco#info"):
			return "result", roomInfo("muc_nonanonymous", "muc_membersonly")
		case strings.Contains(inner, `affiliation="owner"`):
			return "result", `<query xmlns="http://jabber.org/protocol/muc#admin"><item affiliation="owner" jid="dave@example.net"/></query>`
		case strings.Contains(inner, "muc#admin"):
			return "result", `<query xmlns="http://jabber.org/protocol/muc#admin"></query>`
		}
		return "", ""
	}
	srv.mu.Unlock()
	joinRes := async(func() (Room, error) { return c.JoinRoom(context.Background(), testRoom, "alice", JoinOptions{}) })
	srv.until(t, "presence")
	srv.toClient(t, selfPres)
	if _, err := wait(t, joinRes); err != nil {
		t.Fatal(err)
	}
	want := []string{"dave@example.net"}
	got, err := c.roomRecipients(context.Background(), testRoom)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(got, want) {
		t.Fatalf("recipients %v, want %v", got, want)
	}
	newRoomSession(t, srv, ch)
	srv.until(t, "presence")
	holdWindow.Store(true)
	got, err = c.roomRecipients(context.Background(), testRoom)
	holdWindow.Store(false)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(got, want) {
		t.Fatalf("held recipients %v, want the last run's %v", got, want)
	}
	if sawAdminDuringHold.Load() {
		t.Fatal("roomRecipients sent a member list IQ while held")
	}
}
