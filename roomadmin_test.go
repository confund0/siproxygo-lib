// SPDX-License-Identifier: AGPL-3.0-only

package bisat

import (
	"context"
	"encoding/xml"
	"errors"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

const configForm = `<query xmlns="http://jabber.org/protocol/muc#owner"><x xmlns="jabber:x:data" type="form">` +
	`<title>Config</title>` +
	`<field var="FORM_TYPE" type="hidden"><value>http://jabber.org/protocol/muc#roomconfig</value></field>` +
	`<field var="muc#roomconfig_roomname" type="text-single" label="Name"><value>Old</value></field>` +
	`<field var="muc#roomconfig_roomdesc" type="text-single"><value>old desc</value></field>` +
	`<field var="muc#roomconfig_persistentroom" type="boolean"><value>1</value></field>` +
	`<field var="muc#roomconfig_membersonly" type="boolean"><value>0</value></field>` +
	`<field var="muc#roomconfig_whois" type="list-single" label="Who"><required/><value>moderators</value>` +
	`<option label="Moderators"><value>moderators</value></option><option label="Anyone"><value>anyone</value></option></field>` +
	`<field var="muc#roomconfig_presencebroadcast" type="list-multi"><value>moderator</value></field>` +
	`<field var="muc#roomconfig_roomadmins" type="jid-multi"/>` +
	`</x></query>`

func submitted(t *testing.T, inner string) map[string][]string {
	t.Helper()
	var q struct {
		X struct {
			Type   string `xml:"type,attr"`
			Fields []struct {
				Var    string   `xml:"var,attr"`
				Values []string `xml:"value"`
			} `xml:"field"`
		} `xml:"jabber:x:data x"`
	}
	if err := xml.Unmarshal([]byte(inner), &q); err != nil {
		t.Fatal(err)
	}
	if q.X.Type != "submit" {
		t.Fatalf("form type %q, want submit", q.X.Type)
	}
	out := map[string][]string{}
	for _, f := range q.X.Fields {
		out[f.Var] = f.Values
	}
	return out
}

func field(f Form, v string) []string {
	for _, ff := range f.Fields {
		if ff.Var == v {
			return ff.Values
		}
	}
	return nil
}

func TestXEP0045_10_1_3_ReservedRoomConfig(t *testing.T) {
	t.Parallel()
	c, peer, d, ch, log := roomClient(t)
	cfg := &Form{Fields: []FormField{
		{Var: "muc#roomconfig_roomname", Values: []string{"Name"}},
		{Var: "muc#roomconfig_membersonly", Values: []string{"1"}},
		{Var: "x-unknown", Values: []string{"v"}},
	}}
	res := async(func() (Room, error) {
		return c.JoinRoom(context.Background(), testRoom, "alice", JoinOptions{Config: cfg})
	})
	replyIQ(t, peer, readIQ(t, d, "http://jabber.org/protocol/disco#info"), "error", stanzaErr("cancel", "item-not-found"))
	readEl(t, d, "presence")
	writeRaw(t, peer, roomPres("alice", "", mucItem("owner", "moderator", 110, 201)))
	get := readIQ(t, d, "http://jabber.org/protocol/muc#owner")
	if get.Type != "get" || get.To != testRoom {
		t.Fatalf("IQ %s to %q, want a config form get to the room", get.Type, get.To)
	}
	replyIQ(t, peer, get, "result", configForm)
	set := readIQ(t, d, "http://jabber.org/protocol/muc#owner")
	if set.Type != "set" {
		t.Fatalf("IQ %s, want the form submit", set.Type)
	}
	got := submitted(t, set.Inner)
	if !slices.Equal(got["muc#roomconfig_roomname"], []string{"Name"}) || !slices.Equal(got["muc#roomconfig_membersonly"], []string{"true"}) {
		t.Errorf("submit %v, want the set fields", got)
	}
	if _, ok := got["x-unknown"]; ok {
		t.Errorf("submit %v, want no x-unknown", got)
	}
	if !strings.Contains(log.String(), "event=room_config_skipped var=x-unknown") {
		t.Errorf("no room_config_skipped line:\n%s", log)
	}
	select {
	case <-res:
		t.Fatal("JoinRoom returned before the config reply")
	case <-time.After(50 * time.Millisecond):
	}
	replyIQ(t, peer, set, "result", "")
	replyIQ(t, peer, readIQ(t, d, "http://jabber.org/protocol/disco#info"), "result", roomInfo("muc_membersonly"))
	if _, err := wait(t, res); err != nil {
		t.Fatal(err)
	}
	nextEvent[RoomJoined](t, ch)
}

func TestXEP0045_10_1_3_ConfigErrorCancels(t *testing.T) {
	t.Parallel()
	c, peer, d, ch, _ := roomClient(t)
	cfg := &Form{Fields: []FormField{{Var: "muc#roomconfig_roomname", Values: []string{"Name"}}}}
	res := async(func() (Room, error) {
		return c.JoinRoom(context.Background(), testRoom, "alice", JoinOptions{Config: cfg})
	})
	replyIQ(t, peer, readIQ(t, d, "http://jabber.org/protocol/disco#info"), "error", stanzaErr("cancel", "item-not-found"))
	readEl(t, d, "presence")
	writeRaw(t, peer, roomPres("alice", "", mucItem("owner", "moderator", 110, 201)))
	replyIQ(t, peer, readIQ(t, d, "http://jabber.org/protocol/muc#owner"), "error", stanzaErr("auth", "forbidden"))
	cancel := readIQ(t, d, "http://jabber.org/protocol/muc#owner")
	if cancel.Type != "set" || !strings.Contains(cancel.Inner, `<x xmlns="jabber:x:data" type="cancel">`) {
		t.Fatalf("IQ %s %s, want the cancel form", cancel.Type, cancel.Inner)
	}
	replyIQ(t, peer, cancel, "result", "")
	var se *StanzaError
	if _, err := wait(t, res); !errors.As(err, &se) || se.Condition != "forbidden" {
		t.Fatalf("got %v, want the forbidden error", err)
	}
	if rs := c.Rooms(); len(rs) != 0 {
		t.Fatalf("rooms %+v, want none", rs)
	}
	noEvent(t, ch)
}

func TestXEP0045_10_1_3_ConfigCancelErrorLeaves(t *testing.T) {
	t.Parallel()
	c, peer, d, ch, _ := roomClient(t)
	cfg := &Form{Fields: []FormField{{Var: "muc#roomconfig_roomname", Values: []string{"Name"}}}}
	res := async(func() (Room, error) {
		return c.JoinRoom(context.Background(), testRoom, "alice", JoinOptions{Config: cfg})
	})
	replyIQ(t, peer, readIQ(t, d, "http://jabber.org/protocol/disco#info"), "error", stanzaErr("cancel", "item-not-found"))
	readEl(t, d, "presence")
	writeRaw(t, peer, roomPres("alice", "", mucItem("owner", "moderator", 110, 201)))
	replyIQ(t, peer, readIQ(t, d, "http://jabber.org/protocol/muc#owner"), "error", stanzaErr("auth", "forbidden"))
	replyIQ(t, peer, readIQ(t, d, "http://jabber.org/protocol/muc#owner"), "error", stanzaErr("cancel", "not-allowed"))

	if p := readEl(t, d, "presence"); p.To != testRoom+"/alice" || p.Type != "unavailable" {
		t.Fatalf("presence %q to %q, want unavailable to our occupant JID", p.Type, p.To)
	}
	var se *StanzaError
	if _, err := wait(t, res); !errors.As(err, &se) || se.Condition != "forbidden" {
		t.Fatalf("got %v, want the forbidden error", err)
	}
	left := nextEvent[RoomLeft](t, ch)
	if !errors.As(left.Err, &se) || se.Condition != "forbidden" {
		t.Fatalf("got %+v, want RoomLeft with the forbidden error", left)
	}
}

func TestXEP0045_10_1_3_RejoinConfigTimeoutCancels(t *testing.T) {
	t.Parallel()
	c, peer, d, ch, _ := roomClient(t)
	cfg := &Form{Fields: []FormField{{Var: "muc#roomconfig_roomname", Values: []string{"Name"}}}}
	res, _ := joinStart(t, c, peer, d, JoinOptions{Config: cfg})
	writeRaw(t, peer, selfPres)
	if _, err := wait(t, res); err != nil {
		t.Fatal(err)
	}
	nextEvent[RoomJoined](t, ch)
	c.mu.Lock()
	c.roomJoinTimeout = 50 * time.Millisecond
	c.mu.Unlock()
	rejoinNow(c)
	replyIQ(t, peer, readIQ(t, d, "http://jabber.org/protocol/disco#info"), "result", roomInfo())
	readEl(t, d, "presence")
	writeRaw(t, peer, roomPres("alice", "", mucItem("owner", "moderator", 110, 201)))
	readIQ(t, d, "http://jabber.org/protocol/muc#owner")

	if q := readIQ(t, d, "http://jabber.org/protocol/muc#owner"); q.Type != "set" || !strings.Contains(q.Inner, `type="cancel"`) {
		t.Fatalf("IQ %s %s, want the cancel form", q.Type, q.Inner)
	}
	if p := readEl(t, d, "presence"); p.To != testRoom+"/alice" || p.Type != "unavailable" {
		t.Fatalf("presence %q to %q, want unavailable to our occupant JID", p.Type, p.To)
	}
	if left := nextEvent[RoomLeft](t, ch); !errors.Is(left.Err, context.DeadlineExceeded) {
		t.Fatalf("got %+v, want RoomLeft with context.DeadlineExceeded", left)
	}
}

func TestXEP0045_10_1_3_ConfigCopied(t *testing.T) {
	t.Parallel()
	c, peer, d, ch, _ := roomClient(t)
	cfg := &Form{Fields: []FormField{{Var: "muc#roomconfig_roomname", Values: []string{"Name"}}}}
	res, _ := joinStart(t, c, peer, d, JoinOptions{Config: cfg})
	writeRaw(t, peer, selfPres)
	if _, err := wait(t, res); err != nil {
		t.Fatal(err)
	}
	nextEvent[RoomJoined](t, ch)

	cfg.Fields[0].Values[0] = "Changed"
	cfg.Fields = append(cfg.Fields, FormField{Var: "muc#roomconfig_roomdesc", Values: []string{"x"}})
	rejoinNow(c)
	replyIQ(t, peer, readIQ(t, d, "http://jabber.org/protocol/disco#info"), "result", roomInfo())
	readEl(t, d, "presence")
	writeRaw(t, peer, roomPres("alice", "", mucItem("owner", "moderator", 110, 201)))
	replyIQ(t, peer, readIQ(t, d, "http://jabber.org/protocol/muc#owner"), "result", configForm)
	got := submitted(t, readIQ(t, d, "http://jabber.org/protocol/muc#owner").Inner)
	if !slices.Equal(got["muc#roomconfig_roomname"], []string{"Name"}) || !slices.Equal(got["muc#roomconfig_roomdesc"], []string{"old desc"}) {
		t.Fatalf("submit %v, want the form given to JoinRoom", got)
	}
}

func TestXEP0045_10_2_SetRoomConfig(t *testing.T) {
	t.Parallel()
	c, peer, d, _, _ := roomClient(t)
	cres := async(func() (Form, error) { return c.RoomConfig(context.Background(), testRoom) })
	q := readIQ(t, d, "http://jabber.org/protocol/muc#owner")
	if q.Type != "get" || q.To != testRoom {
		t.Fatalf("IQ %s to %q, want a get to the room", q.Type, q.To)
	}
	replyIQ(t, peer, q, "result", configForm)
	f, err := wait(t, cres)
	if err != nil {
		t.Fatal(err)
	}
	var whois FormField
	for _, ff := range f.Fields {
		if ff.Var == "muc#roomconfig_whois" {
			whois = ff
		}
	}
	want := FormField{Var: "muc#roomconfig_whois", Type: "list-single", Label: "Who", Values: []string{"moderators"}, Required: true,
		Options: []FormOption{{Label: "Moderators", Value: "moderators"}, {Label: "Anyone", Value: "anyone"}}}
	if !reflect.DeepEqual(whois, want) {
		t.Fatalf("whois %+v, want %+v", whois, want)
	}
	if v := field(f, "muc#roomconfig_roomname"); !slices.Equal(v, []string{"Old"}) {
		t.Fatalf("roomname %v, want Old", v)
	}

	set := Form{Fields: []FormField{
		{Var: "muc#roomconfig_roomname", Values: []string{"New"}},
		{Var: "muc#roomconfig_persistentroom", Values: []string{"false"}},
		{Var: "muc#roomconfig_presencebroadcast", Values: []string{"moderator", "participant"}},
		{Var: "muc#roomconfig_roomadmins", Values: []string{"a@example.net", "b@example.net"}},
	}}
	sres := async(func() (struct{}, error) { return struct{}{}, c.SetRoomConfig(context.Background(), testRoom, set) })
	replyIQ(t, peer, readIQ(t, d, "http://jabber.org/protocol/muc#owner"), "result", configForm)
	sq := readIQ(t, d, "http://jabber.org/protocol/muc#owner")
	if sq.Type != "set" || sq.To != testRoom {
		t.Fatalf("IQ %s to %q, want a set to the room", sq.Type, sq.To)
	}
	got := submitted(t, sq.Inner)
	for v, want := range map[string][]string{
		"FORM_TYPE":                        {"http://jabber.org/protocol/muc#roomconfig"},
		"muc#roomconfig_roomname":          {"New"},
		"muc#roomconfig_roomdesc":          {"old desc"},
		"muc#roomconfig_persistentroom":    {"false"},
		"muc#roomconfig_membersonly":       {"false"},
		"muc#roomconfig_whois":             {"moderators"},
		"muc#roomconfig_presencebroadcast": {"moderator", "participant"},
		"muc#roomconfig_roomadmins":        {"a@example.net", "b@example.net"},
	} {
		if !slices.Equal(got[v], want) {
			t.Errorf("%s = %v, want %v", v, got[v], want)
		}
	}
	replyIQ(t, peer, sq, "result", "")
	if _, err := wait(t, sres); err != nil {
		t.Fatal(err)
	}

	bad := Form{Fields: []FormField{{Var: "muc#roomconfig_persistentroom", Values: []string{"yes"}}}}
	bres := async(func() (struct{}, error) { return struct{}{}, c.SetRoomConfig(context.Background(), testRoom, bad) })
	replyIQ(t, peer, readIQ(t, d, "http://jabber.org/protocol/muc#owner"), "result", configForm)
	if _, err := wait(t, bres); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("bad boolean: err %v, want ErrInvalidArgument", err)
	} else if strings.Contains(err.Error(), "yes") {

		t.Fatalf("bad boolean: err %q quotes the value", err)
	}
}

func TestXEP0045_10_2_RoomConfigForbidden(t *testing.T) {
	t.Parallel()
	c, peer, d, _, _ := roomClient(t)
	res := async(func() (Form, error) { return c.RoomConfig(context.Background(), testRoom) })
	replyIQ(t, peer, readIQ(t, d, "http://jabber.org/protocol/muc#owner"), "error", stanzaErr("auth", "forbidden"))
	var se *StanzaError
	if _, err := wait(t, res); !errors.As(err, &se) || se.Condition != "forbidden" {
		t.Fatalf("got %v, want forbidden", err)
	}
}

func TestXEP0045_10_2_1_ConfigChangeCodes(t *testing.T) {
	t.Parallel()
	c, peer, d, ch, log := roomClient(t)
	joinRoom(t, c, peer, d, ch)
	writeRaw(t, peer, roomMsg("", "s1", `<x xmlns="http://jabber.org/protocol/muc#user"><status code="104"/><status code="172"/></x>`))
	want := RoomConfigChanged{Room: testRoom, Codes: []int{104, 172}}
	if got := nextEvent[RoomConfigChanged](t, ch); !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v, want %+v", got, want)
	}
	q := readIQ(t, d, "http://jabber.org/protocol/disco#info")
	if q.To != testRoom {
		t.Fatalf("disco#info to %q, want the room", q.To)
	}
	replyIQ(t, peer, q, "result", roomInfo("muc_membersonly", nsSID))
	waitFor(t, "room features", func() bool { return slices.Contains(c.Rooms()[0].Info.Features, "muc_membersonly") })
	nextEvent[RoomInfoChanged](t, ch)
	writeRaw(t, peer, roomMsg("", "s2", `<x xmlns="http://jabber.org/protocol/muc#user"><status code="999"/></x>`))
	waitLog(t, log, "event=room_status_dropped", 1)
	noEvent(t, ch)
}

func TestXEP0421_4_ConfigChangeResendsPresence(t *testing.T) {
	t.Parallel()
	c, peer, d, ch, log := roomClient(t)

	if err := peer.SetDeadline(time.Now().Add(20 * time.Second)); err != nil {
		t.Fatal(err)
	}
	joinRoom(t, c, peer, d, ch)
	writeRaw(t, peer, roomMsg("", "s1", `<x xmlns="http://jabber.org/protocol/muc#user"><status code="104"/></x>`))
	nextEvent[RoomConfigChanged](t, ch)
	replyIQ(t, peer, readIQ(t, d, "http://jabber.org/protocol/disco#info"), "result", roomInfo(nsOccupantID))
	p := readEl(t, d, "presence")
	if p.To != testRoom+"/alice" || p.Type != "" {
		t.Fatalf("resend presence to %q type %q, want to the occupant JID and no type", p.To, p.Type)
	}
	if strings.Contains(p.Inner, `<x xmlns="http://jabber.org/protocol/muc">`) {
		t.Fatalf("resend presence %s, want no muc x", p.Inner)
	}
	nextEvent[RoomInfoChanged](t, ch)
	writeRaw(t, peer, occPres("alice", "", mucItem("member", "participant", 110), "occ-alice"))
	oc := nextEvent[OccupantChanged](t, ch)
	if !oc.Occupant.Self || oc.Occupant.OccupantID != "occ-alice" {
		t.Fatalf("got %+v, want our own self occupant with occ-alice", oc)
	}
	waitLog(t, log, "event=room_occupant_id_resend", 1)

	writeRaw(t, peer, roomMsg("", "s2", `<x xmlns="http://jabber.org/protocol/muc#user"><status code="104"/></x>`))
	nextEvent[RoomConfigChanged](t, ch)
	replyIQ(t, peer, readIQ(t, d, "http://jabber.org/protocol/disco#info"), "result", roomInfo("x-mark", nsOccupantID))
	waitFor(t, "room features", func() bool { return slices.Contains(c.Rooms()[0].Info.Features, "x-mark") })
	waitLog(t, log, "event=room_occupant_id_resend", 1)
}

func TestXEP0045_10_9_DestroyRoom(t *testing.T) {
	t.Parallel()
	c, peer, d, _, _ := roomClient(t)
	res := async(func() (struct{}, error) { return struct{}{}, c.DestroyRoom(context.Background(), testRoom, "bye") })
	q := readIQ(t, d, "http://jabber.org/protocol/muc#owner")
	if q.Type != "set" || q.To != testRoom {
		t.Fatalf("IQ %s to %q, want a set to the room", q.Type, q.To)
	}
	if want := `<query xmlns="http://jabber.org/protocol/muc#owner"><destroy><reason>bye</reason></destroy></query>`; q.Inner != want {
		t.Fatalf("IQ %s, want %s", q.Inner, want)
	}
	replyIQ(t, peer, q, "result", "")
	if _, err := wait(t, res); err != nil {
		t.Fatal(err)
	}
}

func TestXEP0045_7_11_Members(t *testing.T) {
	t.Parallel()
	hc, _ := handlerClient(t)
	if _, err := hc.Members(context.Background(), testRoom, "friend"); err == nil || errors.Is(err, ErrNotConnected) {
		t.Fatalf("bad affiliation: %v, want an error before the send", err)
	}
	c, peer, d, _, _ := roomClient(t)
	res := async(func() ([]Occupant, error) { return c.Members(context.Background(), testRoom, "member") })
	q := readIQ(t, d, "http://jabber.org/protocol/muc#admin")
	if q.Type != "get" || q.To != testRoom {
		t.Fatalf("IQ %s to %q, want a get to the room", q.Type, q.To)
	}
	if want := `<query xmlns="http://jabber.org/protocol/muc#admin"><item affiliation="member"></item></query>`; q.Inner != want {
		t.Fatalf("IQ %s, want %s", q.Inner, want)
	}
	replyIQ(t, peer, q, "result", `<query xmlns="http://jabber.org/protocol/muc#admin">`+
		`<item affiliation="member" jid="bob@example.net" nick="bob" role="participant"/>`+
		`<item affiliation="member" jid="carol@example.net"/></query>`)
	got, err := wait(t, res)
	if err != nil {
		t.Fatal(err)
	}
	want := []Occupant{{Nick: "bob", JID: "bob@example.net", Affiliation: "member", Role: "participant"}, {JID: "carol@example.net", Affiliation: "member"}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v, want %+v", got, want)
	}
}

func TestXEP0045_9_3_GrantMember(t *testing.T) {
	t.Parallel()
	c, peer, d, _, _ := roomClient(t)
	res := async(func() (struct{}, error) {
		return struct{}{}, c.SetAffiliation(context.Background(), testRoom, "carol@example.net", "member", "welcome")
	})
	q := readIQ(t, d, "http://jabber.org/protocol/muc#admin")
	if q.Type != "set" || q.To != testRoom {
		t.Fatalf("IQ %s to %q, want a set to the room", q.Type, q.To)
	}
	if want := `<query xmlns="http://jabber.org/protocol/muc#admin"><item affiliation="member" jid="carol@example.net"><reason>welcome</reason></item></query>`; q.Inner != want {
		t.Fatalf("IQ %s, want %s", q.Inner, want)
	}
	replyIQ(t, peer, q, "result", "")
	if _, err := wait(t, res); err != nil {
		t.Fatal(err)
	}
	hc, _ := handlerClient(t)
	if err := hc.SetAffiliation(context.Background(), testRoom, "carol@example.net", "moderator", ""); err == nil || errors.Is(err, ErrNotConnected) {
		t.Fatalf("bad affiliation: %v, want an error before the send", err)
	}
}

func TestXEP0045_17_4_AffiliationSetJIDOnly(t *testing.T) {
	t.Parallel()
	c, peer, d, _, _ := roomClient(t)
	res := async(func() (struct{}, error) {
		return struct{}{}, c.SetAffiliation(context.Background(), testRoom, "carol@example.net/pc", "outcast", "")
	})
	q := readIQ(t, d, "http://jabber.org/protocol/muc#admin")
	if want := `<query xmlns="http://jabber.org/protocol/muc#admin"><item affiliation="outcast" jid="carol@example.net"></item></query>`; q.Inner != want {
		t.Fatalf("IQ %s, want %s (bare JID, no nick, no role)", q.Inner, want)
	}
	replyIQ(t, peer, q, "result", "")
	if _, err := wait(t, res); err != nil {
		t.Fatal(err)
	}
}

func TestXEP0045_7_6_SetRoomNick(t *testing.T) {
	t.Parallel()
	c, peer, d, ch, log := roomClient(t)
	startRoomPinger(c, time.Hour, 5*time.Second)
	joinRoom(t, c, peer, d, ch)
	if err := c.SetRoomNick(context.Background(), testRoom, "alice"); err != nil {
		t.Fatalf("same nick: %v", err)
	}
	res := async(func() (struct{}, error) { return struct{}{}, c.SetRoomNick(context.Background(), testRoom, "alicia") })
	p := readEl(t, d, "presence")
	if p.To != testRoom+"/alicia" || p.Type != "" || strings.Contains(p.Inner, `xmlns="http://jabber.org/protocol/muc"`) {
		t.Fatalf("presence to %q type %q %s, want an available presence to the new nick, no muc x", p.To, p.Type, p.Inner)
	}

	c.pingRoom(testRoom)
	time.Sleep(50 * time.Millisecond)
	if strings.Contains(log.String(), "event=room_ping ") {
		t.Fatalf("self-ping while the nick change is pending:\n%s", log)
	}
	writeRaw(t, peer, roomPres("alice", "unavailable", `<item affiliation="member" role="participant" nick="alicia"/><status code="303"/><status code="110"/>`))
	select {
	case <-res:
		t.Fatal("SetRoomNick returned before the new self-presence")
	case <-time.After(50 * time.Millisecond):
	}
	writeRaw(t, peer, roomPres("alicia", "", mucItem("member", "participant", 110)))
	if _, err := wait(t, res); err != nil {
		t.Fatal(err)
	}
	if r := c.Rooms()[0]; r.Nick != "alicia" {
		t.Fatalf("nick %q, want alicia", r.Nick)
	}

	c.pingRoom(testRoom)
	if q := readIQ(t, d, "urn:xmpp:ping"); q.To != testRoom+"/alicia" {
		t.Fatalf("ping to %q", q.To)
	}
}

func TestXEP0045_7_6_SetRoomNick210(t *testing.T) {
	t.Parallel()
	c, peer, d, ch, _ := roomClient(t)
	joinRoom(t, c, peer, d, ch)
	res := async(func() (struct{}, error) { return struct{}{}, c.SetRoomNick(context.Background(), testRoom, "alicia") })
	readEl(t, d, "presence")
	writeRaw(t, peer, roomPres("alice", "unavailable", `<item affiliation="member" role="participant" nick="alicia2"/><status code="303"/><status code="110"/>`))
	writeRaw(t, peer, roomPres("alicia2", "", mucItem("member", "participant", 110, 210)))
	if _, err := wait(t, res); err != nil {
		t.Fatal(err)
	}
	if r := c.Rooms()[0]; r.Nick != "alicia2" {
		t.Fatalf("nick %q, want the room's alicia2", r.Nick)
	}
}

func TestXEP0045_7_6_SetRoomNickConflict(t *testing.T) {
	t.Parallel()
	c, peer, d, ch, log := roomClient(t)
	startRoomPinger(c, time.Hour, 5*time.Second)
	joinRoom(t, c, peer, d, ch)
	res := async(func() (struct{}, error) { return struct{}{}, c.SetRoomNick(context.Background(), testRoom, "bob") })
	readEl(t, d, "presence")
	writeRaw(t, peer, `<presence xmlns="jabber:client" from="`+testRoom+`/bob" to="alice@example.net/phone" type="error">`+stanzaErr("cancel", "conflict")+`</presence>`)
	var se *StanzaError
	if _, err := wait(t, res); !errors.As(err, &se) || se.Condition != "conflict" {
		t.Fatalf("got %v, want a conflict StanzaError", err)
	}
	if r := c.Rooms()[0]; r.Nick != "alice" || r.State != RoomStateJoined {
		t.Fatalf("room %+v, want joined as alice", r)
	}
	time.Sleep(50 * time.Millisecond)
	if strings.Contains(log.String(), "event=room_ping ") {
		t.Fatalf("self-ping after the conflict:\n%s", log)
	}
	if err := c.SetRoomNick(context.Background(), "other@conference.example.net", "x"); !errors.Is(err, ErrNotJoined) {
		t.Fatalf("not joined: %v, want ErrNotJoined", err)
	}
}

func TestXEP0045_7_6_SetRoomNickOtherErrorWaits(t *testing.T) {
	t.Parallel()
	c, peer, d, ch, _ := roomClient(t)
	joinRoom(t, c, peer, d, ch)
	res := async(func() (struct{}, error) { return struct{}{}, c.SetRoomNick(context.Background(), testRoom, "bob") })
	readEl(t, d, "presence")

	writeRaw(t, peer, `<presence xmlns="jabber:client" from="`+testRoom+`/alice" to="alice@example.net/phone" type="error">`+stanzaErr("modify", "bad-request")+`</presence>`)
	writeRaw(t, peer, `<presence xmlns="jabber:client" from="`+testRoom+`" to="alice@example.net/phone" type="error">`+stanzaErr("modify", "bad-request")+`</presence>`)
	select {
	case r := <-res:
		t.Fatalf("SetRoomNick returned %v before the answer from the new nick", r.err)
	case <-time.After(50 * time.Millisecond):
	}
	writeRaw(t, peer, `<presence xmlns="jabber:client" from="`+testRoom+`/bob" to="alice@example.net/phone" type="error">`+stanzaErr("cancel", "conflict")+`</presence>`)
	var se *StanzaError
	if _, err := wait(t, res); !errors.As(err, &se) || se.Condition != "conflict" {
		t.Fatalf("got %v, want a conflict StanzaError", err)
	}
}

type regResult struct {
	f    Form
	nick string
}

const registerForm = `<query xmlns="jabber:iq:register"><x xmlns="jabber:x:data" type="form">` +
	`<title>Register</title>` +
	`<field var="FORM_TYPE" type="hidden"><value>http://jabber.org/protocol/muc#register</value></field>` +
	`<field var="muc#register_roomnick" type="text-single" label="Nickname"><required/></field>` +
	`</x></query>`

func TestXEP0045_8_3_SetRole(t *testing.T) {
	t.Parallel()
	c, peer, d, _, _ := roomClient(t)
	cases := []struct {
		role, reason, want string
	}{

		{"participant", "quiet down", `<item nick="bob" role="participant"><reason>quiet down</reason></item>`},

		{"visitor", "", `<item nick="bob" role="visitor"></item>`},

		{"moderator", "trusted", `<item nick="bob" role="moderator"><reason>trusted</reason></item>`},

		{"participant", "", `<item nick="bob" role="participant"></item>`},
	}
	for _, tc := range cases {
		res := async(func() (struct{}, error) {
			return struct{}{}, c.SetRole(context.Background(), testRoom, "bob", tc.role, tc.reason)
		})
		q := readIQ(t, d, "http://jabber.org/protocol/muc#admin")
		if q.Type != "set" || q.To != testRoom {
			t.Fatalf("IQ %s to %q, want a set to the room", q.Type, q.To)
		}
		want := `<query xmlns="http://jabber.org/protocol/muc#admin">` + tc.want + `</query>`
		if q.Inner != want {
			t.Fatalf("role %s: IQ %s, want %s", tc.role, q.Inner, want)
		}
		replyIQ(t, peer, q, "result", "")
		if _, err := wait(t, res); err != nil {
			t.Fatal(err)
		}
	}
}

func TestXEP0045_8_5_RoleItemNickOnly(t *testing.T) {
	t.Parallel()
	c, peer, d, _, _ := roomClient(t)
	res := async(func() (struct{}, error) {
		return struct{}{}, c.SetRole(context.Background(), testRoom, "bob", "visitor", "")
	})
	q := readIQ(t, d, "http://jabber.org/protocol/muc#admin")
	if strings.Contains(q.Inner, "jid=") || strings.Contains(q.Inner, "affiliation=") {
		t.Fatalf("IQ %s, want no jid and no affiliation", q.Inner)
	}
	replyIQ(t, peer, q, "result", "")
	if _, err := wait(t, res); err != nil {
		t.Fatal(err)
	}
	hc, _ := handlerClient(t)
	if err := hc.SetRole(context.Background(), testRoom, "bob", "owner", ""); err == nil || errors.Is(err, ErrNotConnected) {
		t.Fatalf("bad role: %v, want an error before the send", err)
	}
	if err := hc.SetRole(context.Background(), testRoom, "", "visitor", ""); err == nil || errors.Is(err, ErrNotConnected) {
		t.Fatalf("empty nick: %v, want an error before the send", err)
	}
}

func TestXEP0045_8_2_KickByNick(t *testing.T) {
	t.Parallel()
	c, peer, d, _, _ := roomClient(t)
	res := async(func() (struct{}, error) {
		return struct{}{}, c.SetRole(context.Background(), testRoom, "bob", "none", "spam")
	})
	q := readIQ(t, d, "http://jabber.org/protocol/muc#admin")
	want := `<query xmlns="http://jabber.org/protocol/muc#admin"><item nick="bob" role="none"><reason>spam</reason></item></query>`
	if q.Inner != want {
		t.Fatalf("IQ %s, want %s", q.Inner, want)
	}
	replyIQ(t, peer, q, "result", "")
	if _, err := wait(t, res); err != nil {
		t.Fatal(err)
	}
}

func TestXEP0045_8_4_RevokeVoiceNotAllowed(t *testing.T) {
	t.Parallel()
	c, peer, d, _, _ := roomClient(t)
	res := async(func() (struct{}, error) {
		return struct{}{}, c.SetRole(context.Background(), testRoom, "bob", "visitor", "")
	})
	q := readIQ(t, d, "http://jabber.org/protocol/muc#admin")
	replyIQ(t, peer, q, "error", stanzaErr("cancel", "not-allowed"))
	var se *StanzaError
	if _, err := wait(t, res); !errors.As(err, &se) || se.Condition != "not-allowed" {
		t.Fatalf("got %v, want a not-allowed StanzaError", err)
	}
}

func TestXEP0045_7_12_ReservedNick(t *testing.T) {
	t.Parallel()
	c, peer, d, _, _ := roomClient(t)
	res := async(func() (string, error) { return c.RoomReservedNick(context.Background(), testRoom) })
	q := readIQ(t, d, `node="x-roomuser-item"`)
	if q.Type != "get" || q.To != testRoom {
		t.Fatalf("IQ %s to %q, want a disco#info get to the room", q.Type, q.To)
	}
	replyIQ(t, peer, q, "result", `<query xmlns="http://jabber.org/protocol/disco#info" node="x-roomuser-item">`+
		`<identity category="conference" type="text" name="thirdwitch"/></query>`)
	nick, err := wait(t, res)
	if err != nil {
		t.Fatal(err)
	}
	if nick != "thirdwitch" {
		t.Fatalf("got %q, want thirdwitch", nick)
	}
}

func TestXEP0045_7_12_NoReservedNick(t *testing.T) {
	t.Parallel()
	c, peer, d, _, _ := roomClient(t)
	res := async(func() (string, error) { return c.RoomReservedNick(context.Background(), testRoom) })
	q := readIQ(t, d, `node="x-roomuser-item"`)
	replyIQ(t, peer, q, "result", `<query xmlns="http://jabber.org/protocol/disco#info" node="x-roomuser-item"></query>`)
	nick, err := wait(t, res)
	if err != nil {
		t.Fatal(err)
	}
	if nick != "" {
		t.Fatalf("got %q, want \"\"", nick)
	}
}

func TestXEP0045_7_12_NotImplemented(t *testing.T) {
	t.Parallel()
	c, peer, d, _, _ := roomClient(t)
	res := async(func() (string, error) { return c.RoomReservedNick(context.Background(), testRoom) })
	q := readIQ(t, d, `node="x-roomuser-item"`)
	replyIQ(t, peer, q, "error", stanzaErr("cancel", "feature-not-implemented"))
	var se *StanzaError
	if _, err := wait(t, res); !errors.As(err, &se) || se.Condition != "feature-not-implemented" {
		t.Fatalf("got %v, want a feature-not-implemented StanzaError", err)
	}
}

func TestXEP0045_7_10_RegistrationForm(t *testing.T) {
	t.Parallel()
	c, peer, d, _, _ := roomClient(t)
	res := async(func() (regResult, error) {
		f, nick, err := c.RoomRegistration(context.Background(), testRoom)
		return regResult{f, nick}, err
	})
	q := readIQ(t, d, nsRegister)
	if q.Type != "get" || q.To != testRoom {
		t.Fatalf("IQ %s to %q, want a get to the room", q.Type, q.To)
	}
	if want := `<query xmlns="jabber:iq:register"></query>`; q.Inner != want {
		t.Fatalf("IQ %s, want %s", q.Inner, want)
	}
	replyIQ(t, peer, q, "result", registerForm)
	got, err := wait(t, res)
	if err != nil {
		t.Fatal(err)
	}
	if got.nick != "" {
		t.Fatalf("got nick %q, want \"\"", got.nick)
	}
	if v := field(got.f, "FORM_TYPE"); !slices.Equal(v, []string{"http://jabber.org/protocol/muc#register"}) {
		t.Fatalf("FORM_TYPE %v", v)
	}
	if !slices.ContainsFunc(got.f.Fields, func(ff FormField) bool { return ff.Var == "muc#register_roomnick" }) {
		t.Fatalf("no muc#register_roomnick field in %+v", got.f)
	}
}

func TestXEP0045_7_10_AlreadyRegistered(t *testing.T) {
	t.Parallel()
	c, peer, d, _, _ := roomClient(t)
	res := async(func() (regResult, error) {
		f, nick, err := c.RoomRegistration(context.Background(), testRoom)
		return regResult{f, nick}, err
	})
	q := readIQ(t, d, nsRegister)
	replyIQ(t, peer, q, "result", `<query xmlns="jabber:iq:register"><registered/><username>thirdwitch</username></query>`)
	got, err := wait(t, res)
	if err != nil {
		t.Fatal(err)
	}
	if got.nick != "thirdwitch" {
		t.Fatalf("got nick %q, want thirdwitch", got.nick)
	}
}

func TestXEP0045_7_10_RegisterSubmitAlreadyRegistered(t *testing.T) {
	t.Parallel()
	c, peer, d, _, _ := roomClient(t)
	res := async(func() (struct{}, error) {
		f := Form{Fields: []FormField{{Var: "muc#register_roomnick", Values: []string{"bob-m9e"}}}}
		return struct{}{}, c.RegisterWithRoom(context.Background(), testRoom, f)
	})
	q := readIQ(t, d, nsRegister)
	replyIQ(t, peer, q, "result", `<query xmlns="jabber:iq:register"><registered/><username>bob-m9e</username></query>`)
	if _, err := wait(t, res); err == nil || strings.Contains(err.Error(), "no registration form") {
		t.Fatalf("got %v, want a clear already-registered error", err)
	}
}

func TestXEP0045_7_10_RegisterSubmit(t *testing.T) {
	t.Parallel()
	c, peer, d, _, _ := roomClient(t)
	res := async(func() (struct{}, error) {
		f := Form{Fields: []FormField{{Var: "muc#register_roomnick", Values: []string{"bob-m9e"}}}}
		return struct{}{}, c.RegisterWithRoom(context.Background(), testRoom, f)
	})
	get := readIQ(t, d, nsRegister)
	if get.Type != "get" {
		t.Fatalf("IQ %s, want a get", get.Type)
	}
	replyIQ(t, peer, get, "result", registerForm)
	set := readIQ(t, d, nsRegister)
	if set.Type != "set" || set.To != testRoom {
		t.Fatalf("IQ %s to %q, want a set to the room", set.Type, set.To)
	}
	got := submitted(t, set.Inner)
	if !slices.Equal(got["FORM_TYPE"], []string{"http://jabber.org/protocol/muc#register"}) {
		t.Fatalf("FORM_TYPE %v", got["FORM_TYPE"])
	}
	if !slices.Equal(got["muc#register_roomnick"], []string{"bob-m9e"}) {
		t.Fatalf("muc#register_roomnick %v", got["muc#register_roomnick"])
	}
	replyIQ(t, peer, set, "result", "")
	if _, err := wait(t, res); err != nil {
		t.Fatal(err)
	}
}

func TestXEP0045_7_10_RegisterConflict(t *testing.T) {
	t.Parallel()
	c, peer, d, _, _ := roomClient(t)
	res := async(func() (struct{}, error) {
		f := Form{Fields: []FormField{{Var: "muc#register_roomnick", Values: []string{"bob-m9e"}}}}
		return struct{}{}, c.RegisterWithRoom(context.Background(), testRoom, f)
	})
	replyIQ(t, peer, readIQ(t, d, nsRegister), "result", registerForm)
	set := readIQ(t, d, nsRegister)
	replyIQ(t, peer, set, "error", stanzaErr("cancel", "conflict"))
	var se *StanzaError
	if _, err := wait(t, res); !errors.As(err, &se) || se.Condition != "conflict" {
		t.Fatalf("got %v, want a conflict StanzaError", err)
	}
}

func TestXEP0045_7_10_RegisterRequiredUnset(t *testing.T) {
	t.Parallel()
	c, peer, d, _, _ := roomClient(t)
	res := async(func() (struct{}, error) {
		return struct{}{}, c.RegisterWithRoom(context.Background(), testRoom, Form{})
	})
	replyIQ(t, peer, readIQ(t, d, nsRegister), "result", registerForm)
	if _, err := wait(t, res); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("required field unset: err %v, want ErrInvalidArgument", err)
	}
	if err := peer.SetReadDeadline(time.Now().Add(100 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if n, err := peer.Read(make([]byte, 1)); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("peer read %d bytes, err %v; want no set sent", n, err)
	}
}

func TestXEP0045_7_13_RequestVoice(t *testing.T) {
	t.Parallel()
	c, peer, d, ch, _ := roomClient(t)
	joinRoom(t, c, peer, d, ch)
	res := async(func() (struct{}, error) { return struct{}{}, c.RequestVoice(context.Background(), testRoom) })
	m := readEl(t, d, "message")
	if m.To != testRoom || (m.Type != "normal" && m.Type != "") {
		t.Fatalf("message to %q type %q, want the bare room, type normal or none", m.To, m.Type)
	}
	var x struct {
		Type   string `xml:"type,attr"`
		Fields []struct {
			Var    string   `xml:"var,attr"`
			Values []string `xml:"value"`
		} `xml:"field"`
	}
	if err := xml.Unmarshal([]byte(m.Inner), &x); err != nil {
		t.Fatal(err)
	}
	if x.Type != "submit" || len(x.Fields) != 2 {
		t.Fatalf("form %+v, want a 2-field submit", x)
	}
	for _, f := range x.Fields {
		switch f.Var {
		case "FORM_TYPE":
			if !slices.Equal(f.Values, []string{"http://jabber.org/protocol/muc#request"}) {
				t.Fatalf("FORM_TYPE %v", f.Values)
			}
		case "muc#role":
			if !slices.Equal(f.Values, []string{"participant"}) {
				t.Fatalf("muc#role %v", f.Values)
			}
		default:
			t.Fatalf("unexpected field %s", f.Var)
		}
	}
	if _, err := wait(t, res); err != nil {
		t.Fatal(err)
	}
}

func TestXEP0045_7_13_NotJoined(t *testing.T) {
	t.Parallel()
	hc, _ := handlerClient(t)
	if err := hc.RequestVoice(context.Background(), testRoom); !errors.Is(err, ErrNotJoined) {
		t.Fatalf("got %v, want ErrNotJoined", err)
	}
}

func TestInvalidArgument_RoomAdmin(t *testing.T) {
	t.Parallel()
	c, peer, d := servedClient(t, testConfig())
	const badRoom = "example.net"
	const badUser = "@example.net"
	longNick := strings.Repeat("n", 1024)
	cases := []struct {
		name string
		call func() error
	}{
		{"RoomConfig bad room", func() error {
			_, err := c.RoomConfig(context.Background(), badRoom)
			return err
		}},
		{"SetRoomConfig bad room", func() error {
			return c.SetRoomConfig(context.Background(), badRoom, Form{})
		}},
		{"DestroyRoom bad room", func() error {
			return c.DestroyRoom(context.Background(), badRoom, "")
		}},
		{"RoomReservedNick bad room", func() error {
			_, err := c.RoomReservedNick(context.Background(), badRoom)
			return err
		}},
		{"RoomRegistration bad room", func() error {
			_, _, err := c.RoomRegistration(context.Background(), badRoom)
			return err
		}},
		{"RegisterWithRoom bad room", func() error {
			return c.RegisterWithRoom(context.Background(), badRoom, Form{})
		}},
		{"RequestVoice bad room", func() error {
			return c.RequestVoice(context.Background(), badRoom)
		}},
		{"SetAffiliation bad room", func() error {
			return c.SetAffiliation(context.Background(), badRoom, "a@example.net", "member", "")
		}},
		{"SetAffiliation bad affiliation", func() error {
			return c.SetAffiliation(context.Background(), testRoom, "a@example.net", "bad", "")
		}},
		{"SetAffiliation bad user", func() error {
			return c.SetAffiliation(context.Background(), testRoom, badUser, "member", "")
		}},
		{"SetRole bad room", func() error {
			return c.SetRole(context.Background(), badRoom, "nick", "moderator", "")
		}},
		{"SetRole bad role", func() error {
			return c.SetRole(context.Background(), testRoom, "nick", "bad", "")
		}},
		{"SetRole empty nick", func() error {
			return c.SetRole(context.Background(), testRoom, "", "moderator", "")
		}},
		{"Members bad room", func() error {
			_, err := c.Members(context.Background(), badRoom, "member")
			return err
		}},
		{"Members bad affiliation", func() error {
			_, err := c.Members(context.Background(), testRoom, "bad")
			return err
		}},
		{"SetRoomNick bad room", func() error {
			return c.SetRoomNick(context.Background(), badRoom, "nick")
		}},
		{"SetRoomNick empty nick", func() error {
			return c.SetRoomNick(context.Background(), testRoom, "")
		}},
		{"SetRoomNick long nick", func() error {
			return c.SetRoomNick(context.Background(), testRoom, longNick)
		}},
	}
	for _, tc := range cases {
		if err := tc.call(); !errors.Is(err, ErrInvalidArgument) {
			t.Errorf("%s: err %v, want ErrInvalidArgument", tc.name, err)
		}
	}
	noStanza(t, peer, d)
}

func TestXEP0045_10_2_1_RoomInfoChanged(t *testing.T) {
	t.Parallel()
	c, peer, d, ch, _ := roomClient(t)
	joinRoom(t, c, peer, d, ch)
	writeRaw(t, peer, roomMsg("", "s1", `<x xmlns="http://jabber.org/protocol/muc#user"><status code="104"/></x>`))
	nextEvent[RoomConfigChanged](t, ch)
	q := readIQ(t, d, "http://jabber.org/protocol/disco#info")
	form := `<x xmlns="jabber:x:data" type="result">` +
		`<field var="FORM_TYPE" type="hidden"><value>http://jabber.org/protocol/muc#roominfo</value></field>` +
		`<field var="muc#roominfo_changesubject"><value>1</value></field>` +
		`</x>`
	replyIQ(t, peer, q, "result", roomInfoXML("New", form))
	e := nextEvent[RoomInfoChanged](t, ch)
	if e.Room != testRoom {
		t.Fatalf("room %q, want %q", e.Room, testRoom)
	}
	if len(e.Info.Identities) != 1 || e.Info.Identities[0].Name != "New" {
		t.Fatalf("identities %+v, want name New", e.Info.Identities)
	}
	want := DiscoForm{Type: "http://jabber.org/protocol/muc#roominfo", Fields: map[string][]string{"muc#roominfo_changesubject": {"1"}}}
	if len(e.Info.Forms) != 1 || !reflect.DeepEqual(e.Info.Forms[0], want) {
		t.Fatalf("forms %+v, want %+v", e.Info.Forms, want)
	}
	if rs := c.Rooms(); !reflect.DeepEqual(rs[0].Info, e.Info) {
		t.Fatalf("Rooms Info %+v, want %+v", rs[0].Info, e.Info)
	}

	e.Info.Forms[0].Fields["muc#roominfo_changesubject"][0] = "0"
	if rs := c.Rooms(); rs[0].Info.Forms[0].Fields["muc#roominfo_changesubject"][0] != "1" {
		t.Fatalf("rooms %+v, want unchanged", rs[0].Info)
	}
}

func TestXEP0045_10_2_1_RoomInfoFailed(t *testing.T) {
	t.Parallel()
	c, peer, d, ch, log := roomClient(t)
	joinRoom(t, c, peer, d, ch)
	before := c.Rooms()[0].Info
	writeRaw(t, peer, roomMsg("", "s1", `<x xmlns="http://jabber.org/protocol/muc#user"><status code="104"/></x>`))
	nextEvent[RoomConfigChanged](t, ch)
	q := readIQ(t, d, "http://jabber.org/protocol/disco#info")
	replyIQ(t, peer, q, "error", stanzaErr("cancel", "item-not-found"))
	waitLog(t, log, "event=room_info_failed", 1)
	noEvent(t, ch)
	if rs := c.Rooms(); !reflect.DeepEqual(rs[0].Info, before) {
		t.Fatalf("Info %+v, want unchanged %+v", rs[0].Info, before)
	}
}

func TestXEP0045_10_2_1_RoomInfoAfterLeave(t *testing.T) {
	t.Parallel()
	c, peer, d, ch, log := roomClient(t)
	joinRoom(t, c, peer, d, ch)
	writeRaw(t, peer, roomMsg("", "s1", `<x xmlns="http://jabber.org/protocol/muc#user"><status code="104"/></x>`))
	nextEvent[RoomConfigChanged](t, ch)
	q := readIQ(t, d, "http://jabber.org/protocol/disco#info")
	writeRaw(t, peer, roomPres("alice", "unavailable",
		`<item affiliation="none" role="none"></item><status code="110"/><status code="307"/>`))
	nextEvent[RoomLeft](t, ch)
	replyIQ(t, peer, q, "result", roomInfoXML("New", ""))
	waitLog(t, log, "event=room_info_stale", 1)
	noEvent(t, ch)
}

func TestXEP0045_10_2_1_RoomInfoOrder(t *testing.T) {
	t.Parallel()
	c, peer, d, ch, log := roomClient(t)
	joinRoom(t, c, peer, d, ch)
	writeRaw(t, peer, roomMsg("", "s1", `<x xmlns="http://jabber.org/protocol/muc#user"><status code="104"/></x>`))
	nextEvent[RoomConfigChanged](t, ch)
	qa := readIQ(t, d, "http://jabber.org/protocol/disco#info")
	writeRaw(t, peer, roomMsg("", "s2", `<x xmlns="http://jabber.org/protocol/muc#user"><status code="104"/></x>`))
	nextEvent[RoomConfigChanged](t, ch)
	qb := readIQ(t, d, "http://jabber.org/protocol/disco#info")

	replyIQ(t, peer, qb, "result", roomInfoXML("B", ""))
	e := nextEvent[RoomInfoChanged](t, ch)
	if len(e.Info.Identities) != 1 || e.Info.Identities[0].Name != "B" {
		t.Fatalf("got %+v, want identity B", e)
	}

	replyIQ(t, peer, qa, "result", roomInfoXML("A", ""))
	waitLog(t, log, "event=room_info_stale", 1)
	noEvent(t, ch)
	if rs := c.Rooms(); len(rs[0].Info.Identities) != 1 || rs[0].Info.Identities[0].Name != "B" {
		t.Fatalf("rooms %+v, want identity B", rs)
	}
}
