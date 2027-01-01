// SPDX-License-Identifier: AGPL-3.0-only

package bisat

import (
	"context"
	"encoding/xml"
	"errors"
	"io"
	"log/slog"
	"net"
	"os"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

const testRoom = "room@conference.example.net"

func roomClient(t *testing.T) (*Client, net.Conn, *xml.Decoder, chan Event, *lockedBuf) {
	t.Helper()
	log := &lockedBuf{}
	ch := make(chan Event, 64)
	cfg := testConfig()
	cfg.OnEvent = func(e Event) { ch <- e }
	cfg.Logger = slog.New(slog.NewTextHandler(log, &slog.HandlerOptions{Level: slog.LevelDebug}))
	c, peer, d := servedClient(t, cfg)
	return c, peer, d, ch, log
}

type peerEl struct {
	XMLName xml.Name
	ID      string `xml:"id,attr"`
	To      string `xml:"to,attr"`
	Type    string `xml:"type,attr"`
	Inner   string `xml:",innerxml"`
}

func readEl(t *testing.T, d *xml.Decoder, name string) peerEl {
	t.Helper()
	var el peerEl
	if err := d.Decode(&el); err != nil {
		t.Fatal(err)
	}
	if el.XMLName.Local != name {
		t.Fatalf("got <%s to=%q>%s, want a <%s/>", el.XMLName.Local, el.To, el.Inner, name)
	}
	return el
}

func writeRaw(t *testing.T, peer net.Conn, raw string) {
	t.Helper()
	if _, err := io.WriteString(peer, raw); err != nil {
		t.Fatal(err)
	}
}

func roomPres(nick, typ, x string) string {
	from := testRoom
	if nick != "" {
		from += "/" + nick
	}
	if typ != "" {
		typ = ` type="` + typ + `"`
	}
	return `<presence xmlns="jabber:client" from="` + from + `" to="alice@example.net/phone"` + typ +
		`><x xmlns="http://jabber.org/protocol/muc#user">` + x + `</x></presence>`
}

func occPres(nick, typ, x, id string) string {
	from := testRoom
	if nick != "" {
		from += "/" + nick
	}
	if typ != "" {
		typ = ` type="` + typ + `"`
	}
	return `<presence xmlns="jabber:client" from="` + from + `" to="alice@example.net/phone"` + typ +
		`><x xmlns="http://jabber.org/protocol/muc#user">` + x + `</x>` +
		`<occupant-id xmlns="urn:xmpp:occupant-id:0" id="` + id + `"/></presence>`
}

func avPres(nick, typ, x, photo string) string {
	from := testRoom
	if nick != "" {
		from += "/" + nick
	}
	if typ != "" {
		typ = ` type="` + typ + `"`
	}
	update := ""
	if photo != "-" {
		update = `<x xmlns="vcard-temp:x:update"><photo>` + photo + `</photo></x>`
	}
	return `<presence xmlns="jabber:client" from="` + from + `" to="alice@example.net/phone"` + typ +
		`><x xmlns="http://jabber.org/protocol/muc#user">` + x + `</x>` + update + `</presence>`
}

func mucItem(aff, role string, codes ...int) string {
	s := `<item affiliation="` + aff + `" role="` + role + `"/>`
	for _, c := range codes {
		s += `<status code="` + strconv.Itoa(c) + `"/>`
	}
	return s
}

var selfPres = roomPres("alice", "", mucItem("member", "participant", 110))

func roomMsg(nick, id, inner string) string {
	from := testRoom
	if nick != "" {
		from += "/" + nick
	}
	return `<message xmlns="jabber:client" type="groupchat" id="` + id + `" from="` + from +
		`" to="alice@example.net/phone">` + inner + `</message>`
}

func roomInfo(features ...string) string {
	s := `<query xmlns="http://jabber.org/protocol/disco#info"><identity category="conference" type="text"/>`
	for _, f := range features {
		s += `<feature var="` + f + `"/>`
	}
	return s + `</query>`
}

func roomInfoXML(name string, form string, features ...string) string {
	s := `<query xmlns="http://jabber.org/protocol/disco#info"><identity category="conference" type="text" name="` + name + `"/>`
	for _, f := range features {
		s += `<feature var="` + f + `"/>`
	}
	return s + form + `</query>`
}

func stanzaErr(typ, cond string) string {
	return `<error type="` + typ + `"><` + cond + ` xmlns="urn:ietf:params:xml:ns:xmpp-stanzas"/></error>`
}

func joinStart(t *testing.T, c *Client, peer net.Conn, d *xml.Decoder, o JoinOptions, features ...string) (<-chan result[Room], peerEl) {
	t.Helper()
	res := async(func() (Room, error) { return c.JoinRoom(context.Background(), testRoom, "alice", o) })
	q := readIQ(t, d, "http://jabber.org/protocol/disco#info")
	replyIQ(t, peer, q, "result", roomInfo(features...))
	return res, readEl(t, d, "presence")
}

func joinRoom(t *testing.T, c *Client, peer net.Conn, d *xml.Decoder, ch <-chan Event, features ...string) Room {
	t.Helper()
	res, _ := joinStart(t, c, peer, d, JoinOptions{}, features...)
	writeRaw(t, peer, selfPres)
	r, err := wait(t, res)
	if err != nil {
		t.Fatal(err)
	}
	nextEvent[RoomJoined](t, ch)
	return r
}

func nextEvent[E Event](t *testing.T, ch <-chan Event) E {
	t.Helper()
	e := waitEvent(t, ch)
	v, ok := e.(E)
	if !ok {
		t.Fatalf("got %#v, want a %T", e, v)
	}
	return v
}

func eventOf[E Event](t *testing.T, ch <-chan Event, match func(E) bool) E {
	t.Helper()
	timer := time.NewTimer(5 * time.Second)
	defer timer.Stop()
	for {
		select {
		case e := <-ch:
			if v, ok := e.(E); ok && (match == nil || match(v)) {
				return v
			}
		case <-timer.C:
			var zero E
			t.Fatalf("no %T within 5s", zero)
			return zero
		}
	}
}

func startRoomPinger(c *Client, idle, timeout time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.roomPingIdle, c.roomPingTimeout = idle, timeout
	c.roomPingKick = make(chan struct{}, 1)
	kick := c.roomPingKick
	c.goSess("room ping", func(ctx context.Context) { c.roomPinger(ctx, kick) })
}

func waitLog(t *testing.T, log *lockedBuf, s string, n int) {
	t.Helper()
	waitFor(t, strconv.Itoa(n)+" log lines with "+s, func() bool { return strings.Count(log.String(), s) == n })
}

func roomIQ(inner string) (string, string) {
	if strings.Contains(inner, "disco#info") {
		return "result", roomInfo()
	}
	return "", ""
}

func smRoomClient(t *testing.T, srv *smServer) (*Client, chan Event) {
	t.Helper()
	c, ch := smClient(t, testConfig(), srv)
	smConnect(t, c, srv)
	waitConnected(t, ch)
	srv.mu.Lock()
	srv.iq = roomIQ
	srv.mu.Unlock()
	res := async(func() (Room, error) { return c.JoinRoom(context.Background(), testRoom, "alice", JoinOptions{}) })
	els := srv.until(t, "presence")
	if to := attrOf(els[len(els)-1], "to"); to != testRoom+"/alice" {
		t.Fatalf("join presence to %q", to)
	}
	srv.toClient(t, selfPres)
	if _, err := wait(t, res); err != nil {
		t.Fatal(err)
	}
	return c, ch
}

func newRoomSession(t *testing.T, srv *smServer, ch chan Event) []Event {
	t.Helper()
	srv.mu.Lock()
	srv.failResume = true
	srv.mu.Unlock()
	srv.drop()
	evs := waitConnected(t, ch)
	if sc := evs[len(evs)-1].(StateChanged); sc.Resumed {
		t.Fatalf("got %+v, want a new session", sc)
	}
	return evs
}

type teeConn struct {
	net.Conn
	mu  *sync.Mutex
	buf *strings.Builder
}

func (c teeConn) Write(b []byte) (int, error) {
	c.mu.Lock()
	c.buf.Write(b)
	c.mu.Unlock()
	return c.Conn.Write(b)
}

func TestXEP0045_6_4_DiscoBeforeJoin(t *testing.T) {
	t.Parallel()
	c, peer, d, _, _ := roomClient(t)
	res := async(func() (Room, error) { return c.JoinRoom(context.Background(), testRoom, "alice", JoinOptions{}) })
	q := readIQ(t, d, "http://jabber.org/protocol/disco#info")
	if q.Type != "get" || q.To != testRoom {
		t.Fatalf("first stanza: IQ %s to %q, want a disco#info get to the room", q.Type, q.To)
	}
	replyIQ(t, peer, q, "result", roomInfo("muc_open", nsSID))
	readEl(t, d, "presence")
	writeRaw(t, peer, selfPres)
	r, err := wait(t, res)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(r.Info.Features, []string{"muc_open", nsSID}) {
		t.Fatalf("features %v, want the room's", r.Info.Features)
	}
}

func TestXEP0045_6_4_RoomInfoForm(t *testing.T) {
	t.Parallel()
	c, peer, d, ch, _ := roomClient(t)
	res := async(func() (Room, error) { return c.JoinRoom(context.Background(), testRoom, "alice", JoinOptions{}) })
	q := readIQ(t, d, "http://jabber.org/protocol/disco#info")
	form := `<x xmlns="jabber:x:data" type="result">` +
		`<field var="FORM_TYPE" type="hidden"><value>http://jabber.org/protocol/muc#roominfo</value></field>` +
		`<field var="muc#roominfo_description"><value>The place</value></field>` +
		`<field var="muc#roominfo_contactjid"><value>a@example.net</value><value>b@example.net</value></field>` +
		`</x>`
	replyIQ(t, peer, q, "result", roomInfoXML("Coven", form))
	readEl(t, d, "presence")
	writeRaw(t, peer, selfPres)
	r, err := wait(t, res)
	if err != nil {
		t.Fatal(err)
	}
	j := nextEvent[RoomJoined](t, ch)
	want := DiscoForm{Type: "http://jabber.org/protocol/muc#roominfo", Fields: map[string][]string{
		"muc#roominfo_description": {"The place"}, "muc#roominfo_contactjid": {"a@example.net", "b@example.net"}}}
	for name, inf := range map[string]DiscoInfo{"RoomJoined": j.Info, "JoinRoom result": r.Info, "Rooms": c.Rooms()[0].Info} {
		if len(inf.Identities) != 1 || inf.Identities[0].Name != "Coven" {
			t.Fatalf("%s identities %+v, want name Coven", name, inf.Identities)
		}
		if len(inf.Forms) != 1 || !reflect.DeepEqual(inf.Forms[0], want) {
			t.Fatalf("%s forms %+v, want %+v", name, inf.Forms, want)
		}
	}

	j.Info.Forms[0].Fields["muc#roominfo_description"][0] = "x"
	j.Info.Identities[0].Name = "x"
	rs := c.Rooms()
	if rs[0].Info.Identities[0].Name != "Coven" || rs[0].Info.Forms[0].Fields["muc#roominfo_description"][0] != "The place" {
		t.Fatalf("rooms %+v, want the room's own info unchanged", rs[0].Info)
	}
}

func TestXEP0045_6_4_RoomsInfoNotShared(t *testing.T) {
	t.Parallel()
	c, peer, d, ch, _ := roomClient(t)
	res := async(func() (Room, error) { return c.JoinRoom(context.Background(), testRoom, "alice", JoinOptions{}) })
	q := readIQ(t, d, "http://jabber.org/protocol/disco#info")
	form := `<x xmlns="jabber:x:data" type="result">` +
		`<field var="FORM_TYPE" type="hidden"><value>http://jabber.org/protocol/muc#roominfo</value></field>` +
		`<field var="muc#roominfo_description"><value>The place</value></field>` +
		`</x>`
	replyIQ(t, peer, q, "result", roomInfoXML("Coven", form, "muc_open"))
	readEl(t, d, "presence")
	writeRaw(t, peer, selfPres)
	if _, err := wait(t, res); err != nil {
		t.Fatal(err)
	}
	nextEvent[RoomJoined](t, ch)

	rs1 := c.Rooms()
	rs1[0].Info.Features[0] = "x-mark"
	rs1[0].Info.Forms[0].Fields["muc#roominfo_description"][0] = "x"

	rs2 := c.Rooms()
	if rs2[0].Info.Features[0] != "muc_open" {
		t.Fatalf("features %v, want muc_open unchanged", rs2[0].Info.Features)
	}
	if rs2[0].Info.Forms[0].Fields["muc#roominfo_description"][0] != "The place" {
		t.Fatalf("forms %+v, want The place unchanged", rs2[0].Info.Forms)
	}
}

func TestXEP0045_7_2_1_JoinPresence(t *testing.T) {
	t.Parallel()
	c, peer, d, _, _ := roomClient(t)
	res, p := joinStart(t, c, peer, d, JoinOptions{Password: "pw"})
	if p.To != testRoom+"/alice" || p.Type != "" {
		t.Fatalf("join presence to %q type %q, want to the occupant JID and no type", p.To, p.Type)
	}
	for _, want := range []string{`<x xmlns="http://jabber.org/protocol/muc">`, `<password>pw</password>`, `http://jabber.org/protocol/caps`} {
		if !strings.Contains(p.Inner, want) {
			t.Errorf("join presence %s: no %s", p.Inner, want)
		}
	}
	writeRaw(t, peer, selfPres)
	if _, err := wait(t, res); err != nil {
		t.Fatal(err)
	}
}

func TestXEP0045_7_2_2_SelfPresenceEndsRoster(t *testing.T) {
	t.Parallel()
	c, peer, d, ch, _ := roomClient(t)
	res, _ := joinStart(t, c, peer, d, JoinOptions{})
	writeRaw(t, peer, roomPres("bob", "", `<item affiliation="owner" role="moderator" jid="bob@example.net/a"/>`))
	writeRaw(t, peer, roomPres("carol", "", mucItem("none", "visitor")))
	writeRaw(t, peer, selfPres)
	if _, err := wait(t, res); err != nil {
		t.Fatal(err)
	}
	j := nextEvent[RoomJoined](t, ch)
	if j.Room != testRoom || j.Nick != "alice" || j.Rejoin {
		t.Fatalf("got %+v", j)
	}
	if k := eventKey(j); k != (Key{Kind: KeyRoom, JID: testRoom}) {
		t.Fatalf("key %+v, want KeyRoom of the room", k)
	}
	occ, err := c.Occupants(testRoom)
	if err != nil {
		t.Fatal(err)
	}
	want := []Occupant{
		{Nick: "alice", Affiliation: "member", Role: "participant", Self: true},
		{Nick: "bob", JID: "bob@example.net/a", Affiliation: "owner", Role: "moderator"},
		{Nick: "carol", Affiliation: "none", Role: "visitor"},
	}
	if !reflect.DeepEqual(occ, want) {
		t.Fatalf("occupants %+v, want %+v", occ, want)
	}
	noEvent(t, ch)
}

func TestXEP0045_7_2_3_JoinedListsOccupants(t *testing.T) {
	t.Parallel()
	c, peer, d, ch, _ := roomClient(t)
	res, _ := joinStart(t, c, peer, d, JoinOptions{})
	writeRaw(t, peer, roomPres("bob", "", `<item affiliation="owner" role="moderator" jid="bob@example.net/a"/>`))
	writeRaw(t, peer, roomPres("carol", "", mucItem("none", "visitor")))
	writeRaw(t, peer, selfPres)
	if _, err := wait(t, res); err != nil {
		t.Fatal(err)
	}
	j := nextEvent[RoomJoined](t, ch)
	want := []Occupant{
		{Nick: "alice", Affiliation: "member", Role: "participant", Self: true},
		{Nick: "bob", JID: "bob@example.net/a", Affiliation: "owner", Role: "moderator"},
		{Nick: "carol", Affiliation: "none", Role: "visitor"},
	}
	if !reflect.DeepEqual(j.Occupants, want) {
		t.Fatalf("occupants %+v, want %+v", j.Occupants, want)
	}
	noEvent(t, ch)
}

func TestXEP0045_7_2_2_NickRewrite210(t *testing.T) {
	t.Parallel()
	c, peer, d, ch, _ := roomClient(t)
	res, _ := joinStart(t, c, peer, d, JoinOptions{})
	writeRaw(t, peer, roomPres("alice2", "", mucItem("member", "participant", 110, 210)))
	r, err := wait(t, res)
	if err != nil {
		t.Fatal(err)
	}
	if r.Nick != "alice2" {
		t.Fatalf("JoinRoom nick %q, want alice2", r.Nick)
	}
	if j := nextEvent[RoomJoined](t, ch); j.Nick != "alice2" {
		t.Fatalf("got %+v, want nick alice2", j)
	}
	if rs := c.Rooms(); len(rs) != 1 || rs[0].Nick != "alice2" || rs[0].State != RoomStateJoined {
		t.Fatalf("rooms %+v", rs)
	}
}

func TestXEP0045_7_2_2_RoomJoinedSelfOccupant(t *testing.T) {
	t.Parallel()
	c, peer, d, ch, _ := roomClient(t)
	res, _ := joinStart(t, c, peer, d, JoinOptions{}, nsOccupantID)
	writeRaw(t, peer, occPres("alice", "", `<item affiliation="admin" role="moderator" jid="alice@example.net/phone"/><status code="110"/>`, "occ-a"))
	if _, err := wait(t, res); err != nil {
		t.Fatal(err)
	}
	j := nextEvent[RoomJoined](t, ch)
	want := Occupant{Nick: "alice", JID: "alice@example.net/phone", Affiliation: "admin", Role: "moderator", Self: true, OccupantID: "occ-a"}
	if j.Occupant != want {
		t.Fatalf("occupant %+v, want %+v", j.Occupant, want)
	}
	if !slices.Equal(j.Info.Features, []string{nsOccupantID}) {
		t.Fatalf("features %+v, want [%s]", j.Info.Features, nsOccupantID)
	}

	j.Info.Features[0], j.Codes[0] = "x", 0
	if rs := c.Rooms(); len(rs) != 1 || rs[0].Info.Features[0] != nsOccupantID || rs[0].Codes[0] != 110 {
		t.Fatalf("rooms %+v, want the room's own features and codes", rs)
	}

	if rs := c.Rooms(); rs[0].Occupant != want {
		t.Fatalf("Rooms occupant %+v, want %+v", rs[0].Occupant, want)
	}
}

func TestXEP0045_7_2_2_JoinAgainRoomJoined(t *testing.T) {
	t.Parallel()
	c, peer, d, ch, _ := roomClient(t)
	r := joinRoom(t, c, peer, d, ch)
	r2, err := c.JoinRoom(context.Background(), testRoom, "alice", JoinOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(r2, r) {
		t.Fatalf("got %+v, want %+v", r2, r)
	}
	if err := peer.SetReadDeadline(time.Now().Add(150 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if n, err := peer.Read(make([]byte, 1)); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("peer read %d bytes, err %v; want no wire traffic", n, err)
	}
	if err := peer.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	j := nextEvent[RoomJoined](t, ch)
	want := RoomJoined{Room: testRoom, Nick: "alice", Rejoin: false, Occupant: r.Occupant,
		Occupants: []Occupant{r.Occupant}, Info: r.Info}
	if !reflect.DeepEqual(j, want) {
		t.Fatalf("got %+v, want %+v", j, want)
	}
	noEvent(t, ch)
}

func TestXEP0045_7_2_2_JoinAgainThenKickOrder(t *testing.T) {
	t.Parallel()
	c, peer, d, ch, _ := roomClient(t)
	joinRoom(t, c, peer, d, ch)
	if _, err := c.JoinRoom(context.Background(), testRoom, "alice", JoinOptions{}); err != nil {
		t.Fatal(err)
	}
	writeRaw(t, peer, roomPres("alice", "unavailable",
		`<item affiliation="none" role="none"><actor nick="bob"/><reason>spam</reason></item><status code="110"/><status code="307"/>`))
	if j := nextEvent[RoomJoined](t, ch); j.Rejoin {
		t.Fatalf("got %+v, want Rejoin false", j)
	}
	if l := nextEvent[RoomLeft](t, ch); l.Cause != LeaveKicked {
		t.Fatalf("got %+v, want Cause LeaveKicked", l)
	}
	if rs := c.Rooms(); len(rs) != 0 {
		t.Fatalf("rooms %+v, want none", rs)
	}
}

func TestXEP0045_7_2_BareRoomPresenceNoOccupant(t *testing.T) {
	t.Parallel()
	c, peer, d, ch, _ := roomClient(t)
	joinRoom(t, c, peer, d, ch)
	writeRaw(t, peer, roomPres("", "", ""))
	writeRaw(t, peer, roomPres("bob", "", mucItem("member", "participant")))
	e := nextEvent[OccupantChanged](t, ch)
	if e.Occupant.Nick != "bob" {
		t.Fatalf("got occupant %+v, want bob (no event for the bare room presence)", e.Occupant)
	}
	occ, err := c.Occupants(testRoom)
	if err != nil {
		t.Fatal(err)
	}
	for _, o := range occ {
		if o.Nick == "" {
			t.Fatalf("occupants %+v has an empty-nick entry", occ)
		}
	}
}

func TestXEP0045_7_2_BareRoomPresenceUnavailableNoLeave(t *testing.T) {
	t.Parallel()
	c, peer, d, ch, _ := roomClient(t)
	joinRoom(t, c, peer, d, ch)
	c.roomsMu.Lock()
	c.rooms[testRoom].held = true
	c.roomsMu.Unlock()
	writeRaw(t, peer, roomPres("", "unavailable", mucItem("member", "none", 110)))
	noEvent(t, ch)
	c.roomsMu.Lock()
	state, held := c.rooms[testRoom].state, c.rooms[testRoom].held
	c.roomsMu.Unlock()
	if state != RoomStateJoined {
		t.Fatalf("room state %v, want Joined", state)
	}
	if !held {
		t.Fatalf("held cleared, want it kept: a bare-room presence must not fail held messages")
	}
}

func TestXEP0045_7_2_BareRoomPresenceErrorFailsJoin(t *testing.T) {
	t.Parallel()
	c, peer, d, _, _ := roomClient(t)
	res, _ := joinStart(t, c, peer, d, JoinOptions{})
	writeRaw(t, peer, `<presence xmlns="jabber:client" from="`+testRoom+`" to="alice@example.net/phone" type="error">`+
		`<x xmlns="http://jabber.org/protocol/muc"/>`+stanzaErr("cancel", "item-not-found")+`</presence>`)
	var se *StanzaError
	if _, err := wait(t, res); !errors.As(err, &se) || se.Condition != "item-not-found" {
		t.Fatalf("got %v, want a StanzaError item-not-found", err)
	}
}

func TestXEP0045_7_2_3_NonAnonymousCode100(t *testing.T) {
	t.Parallel()
	c, peer, d, ch, _ := roomClient(t)
	res, _ := joinStart(t, c, peer, d, JoinOptions{})
	writeRaw(t, peer, roomPres("alice", "", `<item affiliation="member" role="participant" jid="alice@example.net/phone"/>`+
		`<status code="100"/><status code="110"/><status code="170"/>`))
	r, err := wait(t, res)
	if err != nil {
		t.Fatal(err)
	}
	want := []int{100, 110, 170}
	if j := nextEvent[RoomJoined](t, ch); !slices.Equal(j.Codes, want) {
		t.Fatalf("RoomJoined codes %v, want %v", j.Codes, want)
	}
	if !slices.Equal(r.Codes, want) {
		t.Fatalf("Room codes %v, want %v", r.Codes, want)
	}
}

func TestXEP0045_7_2_5_JoinErrors(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ typ, cond string }{
		{"auth", "not-authorized"},
		{"auth", "registration-required"},
		{"auth", "forbidden"},
		{"cancel", "conflict"},
		{"wait", "service-unavailable"},
	} {
		t.Run(tc.cond, func(t *testing.T) {
			c, peer, d, _, _ := roomClient(t)
			res, _ := joinStart(t, c, peer, d, JoinOptions{})
			writeRaw(t, peer, `<presence xmlns="jabber:client" from="`+testRoom+`/alice" type="error">`+
				`<x xmlns="http://jabber.org/protocol/muc"/>`+stanzaErr(tc.typ, tc.cond)+`</presence>`)
			_, err := wait(t, res)
			var se *StanzaError
			if !errors.As(err, &se) || se.Condition != tc.cond || se.Type != tc.typ {
				t.Fatalf("got %v, want a StanzaError %s", err, tc.cond)
			}
			if rs := c.Rooms(); len(rs) != 0 {
				t.Fatalf("rooms %+v, want none", rs)
			}
		})
	}
}

func TestXEP0045_7_2_14_NoHistoryMaxchars0(t *testing.T) {
	t.Parallel()
	c, peer, d, _, _ := roomClient(t)
	res, p := joinStart(t, c, peer, d, JoinOptions{NoHistory: true})
	if !strings.Contains(p.Inner, `<history maxchars="0">`) {
		t.Fatalf("join presence %s, want history maxchars=0", p.Inner)
	}
	writeRaw(t, peer, selfPres)
	if _, err := wait(t, res); err != nil {
		t.Fatal(err)
	}
}

func TestXEP0045_7_2_15_Subject(t *testing.T) {
	t.Parallel()
	c, peer, d, ch, _ := roomClient(t)
	joinRoom(t, c, peer, d, ch)
	writeRaw(t, peer, roomMsg("bob", "s1", `<subject>Topic</subject>`))
	want := RoomSubject{Room: testRoom, Subject: "Topic", From: testRoom + "/bob"}
	if got := nextEvent[RoomSubject](t, ch); got != want {
		t.Fatalf("got %+v, want %+v", got, want)
	}
	if rs := c.Rooms(); rs[0].Subject != "Topic" {
		t.Fatalf("room subject %q", rs[0].Subject)
	}
	writeRaw(t, peer, roomMsg("", "s2", `<subject/>`))
	want = RoomSubject{Room: testRoom, From: testRoom}
	if got := nextEvent[RoomSubject](t, ch); got != want {
		t.Fatalf("got %+v, want %+v", got, want)
	}

	writeRaw(t, peer, roomMsg("bob", "s3", `<subject>New</subject><body>hi</body>`))
	if m := nextEvent[MessageReceived](t, ch); m.Body != "hi" || m.Type != "groupchat" {
		t.Fatalf("got %+v", m)
	}

	writeRaw(t, peer, roomMsg("bob", "s4", `<subject>New</subject>`+
		`<file-sharing xmlns="urn:xmpp:sfs:0" id="fs1"><file xmlns="urn:xmpp:file:metadata:0"><name>a.jpg</name></file></file-sharing>`))
	if m := nextEvent[MessageReceived](t, ch); len(m.Files) != 1 || m.Files[0].ID != "fs1" {
		t.Fatalf("got %+v, want a message with Files [fs1]", m)
	}
}

func TestXEP0045_7_2_13_HistoryFlag(t *testing.T) {
	t.Parallel()
	c, peer, d, ch, _ := roomClient(t)
	joinRoom(t, c, peer, d, ch)
	stamp := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	writeRaw(t, peer, roomMsg("bob", "h1", `<body>old</body><delay xmlns="urn:xmpp:delay" from="`+testRoom+`" stamp="2026-01-02T03:04:05Z"/>`))
	m := nextEvent[MessageReceived](t, ch)
	if !m.History || !m.Delay.Equal(stamp) || m.From != testRoom+"/bob" {
		t.Fatalf("got %+v, want history from bob with the stamp", m)
	}
	if k := eventKey(m); k != (Key{Kind: KeyRoom, JID: testRoom}) {
		t.Fatalf("key %+v, want KeyRoom of the room", k)
	}
	writeRaw(t, peer, roomMsg("bob", "h2", `<body>resent</body><delay xmlns="urn:xmpp:delay" from="bob@example.net/a" stamp="2026-01-02T03:04:06Z"/>`))
	if m := nextEvent[MessageReceived](t, ch); m.History || m.Body != "resent" {
		t.Fatalf("got %+v, want no history", m)
	}
}

func TestXEP0045_7_4_SendGroupchat(t *testing.T) {
	t.Parallel()
	srv := newSMServer(t)
	c, ch := smRoomClient(t, srv)
	ctx := context.Background()
	if _, err := c.SendRoomMessage(ctx, "other@conference.example.net", "x", nil); !errors.Is(err, ErrNotJoined) {
		t.Fatalf("send to a room not joined: %v, want ErrNotJoined", err)
	}
	id, err := c.SendRoomMessage(ctx, testRoom, "hi all", nil)
	if err != nil {
		t.Fatal(err)
	}
	els := srv.until(t, "message")
	m := els[len(els)-1]
	if attrOf(m, "to") != testRoom || attrOf(m, "type") != "groupchat" || attrOf(m, "id") != id {
		t.Fatalf("message %v, want groupchat to the room with id %s", m.Attr, id)
	}
	inner := <-srv.msgs
	if !strings.Contains(inner, `<body>hi all</body>`) || !strings.Contains(inner, `<origin-id xmlns="urn:xmpp:sid:0" id="`+id+`">`) {
		t.Fatalf("message %s, want body and origin-id", inner)
	}

	eventOf(t, ch, func(e MessageAcked) bool { return e.ID == id })
}

func TestXEP0045_7_4_OwnReflection(t *testing.T) {
	t.Parallel()
	c, peer, d, ch, log := roomClient(t)
	joinRoom(t, c, peer, d, ch)
	res := async(func() (string, error) { return c.SendRoomMessage(context.Background(), testRoom, "hi", nil) })
	m := readEl(t, d, "message")
	id, err := wait(t, res)
	if err != nil || m.ID != id {
		t.Fatalf("send: %v, id %q, sent %q", err, id, m.ID)
	}
	writeRaw(t, peer, roomMsg("alice", id, `<body>hi</body><origin-id xmlns="urn:xmpp:sid:0" id="`+id+`"/>`))
	waitLog(t, log, "event=room_reflection", 1)
	got := nextEvent[RoomMessageStanzaID](t, ch)
	if got != (RoomMessageStanzaID{Room: testRoom, ID: id, StanzaID: ""}) {
		t.Fatalf("got %+v, want room %s id %s no stanza-id", got, testRoom, id)
	}
	noEvent(t, ch)
	if strings.Contains(log.String(), "message_duplicate") {
		t.Fatalf("warn line for our reflection:\n%s", log)
	}
}

func TestXEP0424_3_RoomStanzaIDEvent(t *testing.T) {
	t.Parallel()
	c, peer, d, ch, _ := roomClient(t)
	joinRoom(t, c, peer, d, ch, nsSID)
	res := async(func() (string, error) { return c.SendRoomMessage(context.Background(), testRoom, "hi", nil) })
	m := readEl(t, d, "message")
	id, err := wait(t, res)
	if err != nil || m.ID != id {
		t.Fatalf("send: %v, id %q, sent %q", err, id, m.ID)
	}
	writeRaw(t, peer, roomMsg("alice", id, `<body>hi</body><origin-id xmlns="urn:xmpp:sid:0" id="`+id+`"/>`+
		`<stanza-id xmlns="urn:xmpp:sid:0" id="sid1" by="`+testRoom+`"/>`))
	got := nextEvent[RoomMessageStanzaID](t, ch)
	if got.Room != testRoom || got.ID != id || got.StanzaID != "sid1" {
		t.Fatalf("got %+v, want room %s id %s stanza-id sid1", got, testRoom, id)
	}
	noEvent(t, ch)

	c2, peer2, d2, ch2, _ := roomClient(t)
	joinRoom(t, c2, peer2, d2, ch2)
	res2 := async(func() (string, error) { return c2.SendRoomMessage(context.Background(), testRoom, "hi", nil) })
	m2 := readEl(t, d2, "message")
	id2, err := wait(t, res2)
	if err != nil || m2.ID != id2 {
		t.Fatalf("send: %v, id %q, sent %q", err, id2, m2.ID)
	}
	writeRaw(t, peer2, roomMsg("alice", id2, `<body>hi</body><origin-id xmlns="urn:xmpp:sid:0" id="`+id2+`"/>`+
		`<stanza-id xmlns="urn:xmpp:sid:0" id="sid2" by="`+testRoom+`"/>`))
	got2 := nextEvent[RoomMessageStanzaID](t, ch2)
	if got2 != (RoomMessageStanzaID{Room: testRoom, ID: id2, StanzaID: ""}) {
		t.Fatalf("got %+v, want room %s id %s no stanza-id", got2, testRoom, id2)
	}
	noEvent(t, ch2)
}

func TestXEP0359_2_2_CallerIDRoomEcho(t *testing.T) {
	t.Parallel()
	c, peer, d, ch, _ := roomClient(t)
	joinRoom(t, c, peer, d, ch, nsSID)
	const wantID = "caller-id-room-1"
	res := async(func() (string, error) {
		return c.SendRoomMessage(context.Background(), testRoom, "hi", &SendOptions{ID: wantID})
	})
	m := readEl(t, d, "message")
	id, err := wait(t, res)
	if err != nil || id != wantID || m.ID != wantID {
		t.Fatalf("send: %v, id %q, sent %q, want %q", err, id, m.ID, wantID)
	}
	writeRaw(t, peer, roomMsg("alice", wantID, `<body>hi</body><origin-id xmlns="urn:xmpp:sid:0" id="`+wantID+`"/>`+
		`<stanza-id xmlns="urn:xmpp:sid:0" id="sid1" by="`+testRoom+`"/>`))
	got := nextEvent[RoomMessageStanzaID](t, ch)
	if got.Room != testRoom || got.ID != wantID || got.StanzaID != "sid1" {
		t.Fatalf("got %+v, want room %s id %s stanza-id sid1", got, testRoom, wantID)
	}
	noEvent(t, ch)
}

func TestXEP0045_7_4_OtherDeviceSent(t *testing.T) {
	t.Parallel()
	c, peer, d, ch, _ := roomClient(t)
	joinRoom(t, c, peer, d, ch)
	writeRaw(t, peer, roomPres("alice-pc", "", `<item affiliation="member" role="participant" jid="alice@example.net/pc"/>`))
	nextEvent[OccupantChanged](t, ch)
	for _, tc := range []struct {
		nick string
		sent bool
	}{{"alice", true}, {"alice-pc", true}, {"bob", false}} {
		writeRaw(t, peer, roomMsg(tc.nick, "o-"+tc.nick, `<body>hi</body><origin-id xmlns="urn:xmpp:sid:0" id="o-`+tc.nick+`"/>`))
		m := nextEvent[MessageReceived](t, ch)
		if m.Sent != tc.sent || m.From != testRoom+"/"+tc.nick {
			t.Fatalf("got %+v, want Sent %v", m, tc.sent)
		}
	}
}

func TestXEP0045_7_4_RoomStanzaID(t *testing.T) {
	t.Parallel()
	ids := `<stanza-id xmlns="urn:xmpp:sid:0" by="alice@example.net" id="acct"/><stanza-id xmlns="urn:xmpp:sid:0" by="` + testRoom + `" id="room-1"/>`
	for _, tc := range []struct {
		features []string
		want     string
	}{{[]string{nsSID}, "room-1"}, {nil, ""}} {
		c, peer, d, ch, _ := roomClient(t)
		joinRoom(t, c, peer, d, ch, tc.features...)
		writeRaw(t, peer, roomMsg("bob", "m1", `<body>hi</body>`+ids))
		if m := nextEvent[MessageReceived](t, ch); m.StanzaID != tc.want {
			t.Fatalf("features %v: stanza-id %q, want %q", tc.features, m.StanzaID, tc.want)
		}
	}
}

func TestXEP0308_5_OccupantID(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		features []string
		want     string
	}{{[]string{nsOccupantID}, "occ1"}, {nil, ""}} {
		c, peer, d, ch, _ := roomClient(t)
		joinRoom(t, c, peer, d, ch, tc.features...)
		writeRaw(t, peer, roomMsg("bob", "m1", `<body>hi</body><occupant-id xmlns="urn:xmpp:occupant-id:0" id="occ1"/>`))

		if m := nextEvent[MessageReceived](t, ch); m.OccupantID != tc.want {
			t.Fatalf("features %v: occupant-id %q, want %q", tc.features, m.OccupantID, tc.want)
		}

		writeRaw(t, peer, `<message xmlns="jabber:client" type="chat" id="p1" from="`+testRoom+
			`/bob" to="alice@example.net/phone"><body>psst</body><occupant-id xmlns="urn:xmpp:occupant-id:0" id="occ1"/></message>`)
		if m := nextEvent[MessageReceived](t, ch); m.OccupantID != tc.want {
			t.Fatalf("PM features %v: occupant-id %q, want %q", tc.features, m.OccupantID, tc.want)
		}
	}
}

func TestXEP0424_5_OccupantID(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		features []string
		want     string
	}{{[]string{nsOccupantID}, "occ1"}, {nil, ""}} {
		c, peer, d, ch, _ := roomClient(t)
		joinRoom(t, c, peer, d, ch, tc.features...)
		writeRaw(t, peer, roomMsg("bob", "m1", `<retract xmlns="urn:xmpp:message-retract:1" id="t1"/>`+
			`<occupant-id xmlns="urn:xmpp:occupant-id:0" id="occ1"/>`))
		if m := nextEvent[MessageRetracted](t, ch); m.OccupantID != tc.want {
			t.Fatalf("features %v: occupant-id %q, want %q", tc.features, m.OccupantID, tc.want)
		}
	}
}

func TestXEP0425_3_1_ModeratedFromRoom(t *testing.T) {
	t.Parallel()
	c, peer, d, ch, _ := roomClient(t)
	joinRoom(t, c, peer, d, ch, nsSID, nsOccupantID)
	retract := `<retract id="stanza-id-1" xmlns="urn:xmpp:message-retract:1">` +
		`<moderated by="` + testRoom + `/macbeth" xmlns="urn:xmpp:message-moderate:1">` +
		`<occupant-id xmlns="urn:xmpp:occupant-id:0" id="dd72603deec90a38ba552f7c68cbcc61bca202cd"/>` +
		`</moderated><reason>This message contains inappropriate content for this forum</reason></retract>`
	writeRaw(t, peer, roomMsg("", "retraction-id-1", retract+roomSID("sid-1")))
	m := nextEvent[MessageModerated](t, ch)
	want := MessageModerated{
		ID: "retraction-id-1", Room: testRoom, Target: "stanza-id-1",
		By: testRoom + "/macbeth", ByOccupantID: "dd72603deec90a38ba552f7c68cbcc61bca202cd",
		Reason:   "This message contains inappropriate content for this forum",
		StanzaID: "sid-1",
	}
	if m != want {
		t.Fatalf("got %+v, want %+v", m, want)
	}
	noEvent(t, ch)
}

func TestXEP0425_3_1_NoModeratedElement(t *testing.T) {
	t.Parallel()
	c, peer, d, ch, _ := roomClient(t)
	joinRoom(t, c, peer, d, ch)
	writeRaw(t, peer, roomMsg("", "m1", `<retract xmlns="urn:xmpp:message-retract:1" id="t1"/>`))
	m := nextEvent[MessageModerated](t, ch)
	if m.Target != "t1" || m.By != "" {
		t.Fatalf("got %+v, want target t1, By %q", m, "")
	}
}

func TestXEP0425_3_1_OccupantIDNeedsFeature(t *testing.T) {
	t.Parallel()
	c, peer, d, ch, _ := roomClient(t)
	joinRoom(t, c, peer, d, ch)
	writeRaw(t, peer, roomMsg("", "m1", `<retract id="t1" xmlns="urn:xmpp:message-retract:1">`+
		`<moderated by="mod@example.net" xmlns="urn:xmpp:message-moderate:1">`+
		`<occupant-id xmlns="urn:xmpp:occupant-id:0" id="occ1"/></moderated></retract>`))
	m := nextEvent[MessageModerated](t, ch)
	if m.By != "mod@example.net" || m.ByOccupantID != "" {
		t.Fatalf("got %+v, want By set, ByOccupantID %q", m, "")
	}
}

func TestXEP0425_3_1_FallbackBodyNoMessage(t *testing.T) {
	t.Parallel()
	c, peer, d, ch, _ := roomClient(t)
	joinRoom(t, c, peer, d, ch)
	writeRaw(t, peer, roomMsg("", "m1", `<body>This message was moderated.</body>`+
		`<apply-to id="t1" xmlns="urn:xmpp:fasten:0"><moderated xmlns="urn:xmpp:message-moderate:0" by="mod@example.net"/></apply-to>`+
		`<retract id="t1" xmlns="urn:xmpp:message-retract:1"><moderated by="mod@example.net" xmlns="urn:xmpp:message-moderate:1"/></retract>`))
	nextEvent[MessageModerated](t, ch)
	noEvent(t, ch)
}

func TestXEP0425_5_SpoofedModerationDropped(t *testing.T) {
	t.Parallel()
	c, peer, d, ch, log := roomClient(t)
	joinRoom(t, c, peer, d, ch)
	writeRaw(t, peer, roomMsg("bob", "m1", `<body>spoof</body>`+
		`<displayed xmlns="urn:xmpp:chat-markers:0" id="m0"/>`+
		`<retract id="t1" xmlns="urn:xmpp:message-retract:1"><moderated by="bob" xmlns="urn:xmpp:message-moderate:1"/></retract>`))
	noEvent(t, ch)
	if !strings.Contains(log.String(), "event=message_dropped reason=moderation_spoofed") {
		t.Fatalf("no spoof drop line:\n%s", log)
	}
	writeRaw(t, peer, roomMsg("bob", "m2", `<retract id="t2" xmlns="urn:xmpp:message-retract:1"/>`))
	if m := nextEvent[MessageRetracted](t, ch); m.Target != "t2" {
		t.Fatalf("got %+v, want target t2", m)
	}
}

func TestXEP0444_4_1_OccupantID(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		features []string
		want     string
	}{{[]string{nsOccupantID}, "occ1"}, {nil, ""}} {
		c, peer, d, ch, _ := roomClient(t)
		joinRoom(t, c, peer, d, ch, tc.features...)
		writeRaw(t, peer, roomMsg("bob", "m1", `<reactions xmlns="urn:xmpp:reactions:0" id="t1"><reaction>👍</reaction></reactions>`+
			`<occupant-id xmlns="urn:xmpp:occupant-id:0" id="occ1"/>`))
		r := nextEvent[ReactionsReceived](t, ch)
		if r.OccupantID != tc.want {
			t.Fatalf("features %v: occupant-id %q, want %q", tc.features, r.OccupantID, tc.want)
		}

		if k := eventKey(r); k != roomKey(testRoom) {
			t.Fatalf("features %v: key %+v, want %+v", tc.features, k, roomKey(testRoom))
		}
	}
}

func TestXEP0444_4_RoomReflection(t *testing.T) {
	t.Parallel()
	c, peer, d, ch, log := roomClient(t)
	joinRoom(t, c, peer, d, ch)
	res := async(func() (string, error) { return c.ReactInRoom(context.Background(), testRoom, "t1", []string{"👍"}) })
	m := readEl(t, d, "message")
	id, err := wait(t, res)
	if err != nil || m.ID != id {
		t.Fatalf("send: %v, id %q, sent %q", err, id, m.ID)
	}
	writeRaw(t, peer, roomMsg("alice", id, `<reactions xmlns="urn:xmpp:reactions:0" id="t1"><reaction>👍</reaction></reactions>`+
		`<origin-id xmlns="urn:xmpp:sid:0" id="`+id+`"/>`))
	waitLog(t, log, "event=room_reflection", 1)
	gotSID := nextEvent[RoomMessageStanzaID](t, ch)
	if gotSID != (RoomMessageStanzaID{Room: testRoom, ID: id, StanzaID: ""}) {
		t.Fatalf("got %+v, want room %s id %s no stanza-id", gotSID, testRoom, id)
	}
	noEvent(t, ch)

	c2, peer2, d2, ch2, _ := roomClient(t)
	joinRoom(t, c2, peer2, d2, ch2, nsOccupantID)
	var mm msgXML
	raw := roomMsg("alice", "h1", `<reactions xmlns="urn:xmpp:reactions:0" id="t1"><reaction>👍</reaction></reactions>`+
		`<origin-id xmlns="urn:xmpp:sid:0" id="h1"/><occupant-id xmlns="urn:xmpp:occupant-id:0" id="occ1"/>`)
	if err := xml.Unmarshal([]byte(raw), &mm); err != nil {
		t.Fatal(err)
	}
	c2.receiveChat(c2.jid, &mm, "mam", time.Time{}, "arch1", nil)
	got := nextEvent[ReactionsReceived](t, ch2)
	if !got.Sent || got.OccupantID != "occ1" {
		t.Fatalf("mam own reaction: got %+v, want Sent and occupant-id occ1", got)
	}
}

func TestXEP0045_7_4_NotJoinedDropped(t *testing.T) {
	t.Parallel()
	c, ch, log := msgClient(t)
	feed(t, c, roomMsg("bob", "m1", `<body>hi</body>`))
	noEvent(t, ch)
	if !strings.Contains(log.String(), "event=message_dropped reason=not_joined") {
		t.Fatalf("no not_joined line:\n%s", log)
	}
}

func TestXEP0045_7_4_RoomSourceGroupchat(t *testing.T) {
	t.Parallel()
	c, peer, d, ch, _ := roomClient(t)
	joinRoom(t, c, peer, d, ch)
	writeRaw(t, peer, roomMsg("bob", "g1", `<body>hi</body>`))
	if m := nextEvent[MessageReceived](t, ch); m.RoomSource != RoomSourceGroupchat {
		t.Fatalf("got %+v, want RoomSource groupchat", m)
	}
}

func TestXEP0045_7_4_RoomSourceBareRoomGroupchat(t *testing.T) {
	t.Parallel()
	c, peer, d, ch, _ := roomClient(t)
	joinRoom(t, c, peer, d, ch)
	writeRaw(t, peer, roomMsg("", "g2", `<body>notice</body>`))
	m := nextEvent[MessageReceived](t, ch)
	if m.Type != "groupchat" || m.RoomSource != RoomSourceRoom {
		t.Fatalf("got %+v, want Type groupchat, RoomSource room", m)
	}
}

func TestXEP0045_7_5_PrivateMessageX(t *testing.T) {
	t.Parallel()
	c, peer, d, ch, _ := roomClient(t)
	joinRoom(t, c, peer, d, ch)
	for _, tc := range []struct {
		to string
		x  bool
	}{{testRoom + "/bob", true}, {"bob@example.net/a", false}} {
		res := async(func() (string, error) { return c.SendMessage(context.Background(), tc.to, "psst", nil) })
		m := readEl(t, d, "message")
		if _, err := wait(t, res); err != nil {
			t.Fatal(err)
		}
		if m.To != tc.to || m.Type != "chat" || strings.Contains(m.Inner, "muc#user") != tc.x {
			t.Fatalf("message to %q type %q %s, want muc#user x: %v", m.To, m.Type, m.Inner, tc.x)
		}
	}
}

func TestXEP0045_7_5_PrivateWithoutX(t *testing.T) {
	t.Parallel()
	c, ch, _ := msgClient(t)
	feed(t, c, `<message xmlns="jabber:client" type="chat" id="p1" from="`+testRoom+`/bob" to="alice@example.net/phone"><body>psst</body></message>`)
	m := nextEvent[MessageReceived](t, ch)
	if m.From != testRoom+"/bob" || m.Type != "chat" || m.Body != "psst" {
		t.Fatalf("got %+v", m)
	}
	if k := eventKey(m); k != (Key{Kind: KeyJID, JID: testRoom}) {
		t.Fatalf("key %+v, want KeyJID of the room", k)
	}
}

func TestXEP0045_7_5_RoomSourcePrivate(t *testing.T) {
	t.Parallel()
	c, ch, _ := msgClient(t)
	joinedRoom(t, c)
	feed(t, c, `<message xmlns="jabber:client" type="chat" id="p1" from="`+testRoom+`/bob" to="alice@example.net/phone"><body>psst</body></message>`)
	if m := nextEvent[MessageReceived](t, ch); m.Type != "chat" || m.RoomSource != RoomSourcePrivate {
		t.Fatalf("got %+v, want Type chat, RoomSource private", m)
	}
	own := `<message xmlns="jabber:client" id="p2" type="chat" from="alice@example.net/alice2" to="` + testRoom + `/bob"><body>psst back</body></message>`
	feed(t, c, carbon("sent", "", "", own))
	if m := nextEvent[MessageReceived](t, ch); !m.Sent || m.RoomSource != RoomSourcePrivate {
		t.Fatalf("got %+v, want Sent true, RoomSource private", m)
	}
}

func TestXEP0045_7_5_RoomSourceNone(t *testing.T) {
	t.Parallel()
	c, ch, _ := msgClient(t)
	feed(t, c, `<message xmlns="jabber:client" type="chat" id="p1" from="`+testRoom+`/bob" to="alice@example.net/phone"><body>psst</body></message>`)
	if m := nextEvent[MessageReceived](t, ch); m.RoomSource != RoomSourceNone {
		t.Fatalf("got %+v, want RoomSource none", m)
	}
	feed(t, c, `<message xmlns="jabber:client" id="p2" from="`+testRoom+`" to="alice@example.net/phone"><body>hi</body></message>`)
	if m := nextEvent[MessageReceived](t, ch); m.RoomSource != RoomSourceNone {
		t.Fatalf("got %+v, want RoomSource none", m)
	}
	feed(t, c, `<message xmlns="jabber:client" type="chat" id="p3" from="bob@example.net/a" to="alice@example.net/phone"><body>hi</body></message>`)
	if m := nextEvent[MessageReceived](t, ch); m.RoomSource != RoomSourceNone {
		t.Fatalf("got %+v, want RoomSource none", m)
	}
}

func pmRoomRoster(t *testing.T, c *Client, peer net.Conn, d *xml.Decoder, ch chan Event) {
	t.Helper()
	res, _ := joinStart(t, c, peer, d, JoinOptions{}, nsOccupantID)
	writeRaw(t, peer, occPres("bob", "", `<item affiliation="member" role="participant" jid="bob@example.net/a"/>`, "occ-bob"))
	writeRaw(t, peer, occPres("carol", "", mucItem("member", "participant"), "occ-carol"))
	writeRaw(t, peer, selfPres)
	if _, err := wait(t, res); err != nil {
		t.Fatal(err)
	}
	nextEvent[RoomJoined](t, ch)
}

func TestXEP0045_7_5_PMRealJID(t *testing.T) {
	t.Parallel()
	c, peer, d, ch, _ := roomClient(t)
	pmRoomRoster(t, c, peer, d, ch)

	writeRaw(t, peer, `<message xmlns="jabber:client" type="chat" id="pm1" from="`+testRoom+`/bob" to="alice@example.net/phone"><body>hi</body></message>`)
	if m := nextEvent[MessageReceived](t, ch); m.JID != "bob@example.net" || m.OccupantID != "occ-bob" {
		t.Fatalf("got JID %q OccupantID %q, want bob@example.net occ-bob", m.JID, m.OccupantID)
	}

	writeRaw(t, peer, `<message xmlns="jabber:client" type="chat" id="pm2" from="`+testRoom+`/carol" to="alice@example.net/phone"><body>hi2</body></message>`)
	if m := nextEvent[MessageReceived](t, ch); m.JID != "" {
		t.Fatalf("got JID %q, want \"\" (the room hides carol's real JID)", m.JID)
	}

	writeRaw(t, peer, `<message xmlns="jabber:client" type="chat" id="pm3" from="`+testRoom+`/carol" to="alice@example.net/phone"><body>hi3</body>`+
		`<x xmlns="http://jabber.org/protocol/muc#user"><item jid="mallory@example.net/x"/></x></message>`)
	if m := nextEvent[MessageReceived](t, ch); m.JID != "" {
		t.Fatalf("got JID %q, want \"\" (the forged muc#user item is not trusted)", m.JID)
	}
}

func TestXEP0421_4_PMOccupantIDLookup(t *testing.T) {
	t.Parallel()
	c, peer, d, ch, _ := roomClient(t)
	pmRoomRoster(t, c, peer, d, ch)

	writeRaw(t, peer, `<message xmlns="jabber:client" type="chat" id="pm1" from="`+testRoom+`/carol" to="alice@example.net/phone"><body>hi</body>`+
		`<occupant-id xmlns="urn:xmpp:occupant-id:0" id="occ-bob"/></message>`)
	if m := nextEvent[MessageReceived](t, ch); m.JID != "bob@example.net" || m.OccupantID != "occ-bob" {
		t.Fatalf("got JID %q OccupantID %q, want bob@example.net occ-bob (tag wins over nick)", m.JID, m.OccupantID)
	}

	writeRaw(t, peer, `<message xmlns="jabber:client" type="chat" id="pm2" from="`+testRoom+`/carol" to="alice@example.net/phone"><body>hi2</body>`+
		`<occupant-id xmlns="urn:xmpp:occupant-id:0" id="occ-gone"/></message>`)
	if m := nextEvent[MessageReceived](t, ch); m.JID != "" || m.OccupantID != "occ-gone" {
		t.Fatalf("got JID %q OccupantID %q, want \"\" occ-gone", m.JID, m.OccupantID)
	}

	c2, peer2, d2, ch2, _ := roomClient(t)
	joinRoom(t, c2, peer2, d2, ch2)
	writeRaw(t, peer2, roomPres("bob", "", `<item affiliation="member" role="participant" jid="bob@example.net/a"/>`))
	nextEvent[OccupantChanged](t, ch2)
	writeRaw(t, peer2, `<message xmlns="jabber:client" type="chat" id="pm3" from="`+testRoom+`/bob" to="alice@example.net/phone"><body>hi3</body>`+
		`<occupant-id xmlns="urn:xmpp:occupant-id:0" id="occ-x"/></message>`)
	if m := nextEvent[MessageReceived](t, ch2); m.JID != "bob@example.net" || m.OccupantID != "" {
		t.Fatalf("got JID %q OccupantID %q, want bob@example.net \"\" (tag ignored, no feature)", m.JID, m.OccupantID)
	}
}

func TestXEP0045_7_5_PMSentRealJID(t *testing.T) {
	t.Parallel()
	c, peer, d, ch, _ := roomClient(t)
	pmRoomRoster(t, c, peer, d, ch)

	inner := `<message xmlns="jabber:client" id="pm4" type="chat" from="alice@example.net/alice2" to="` + testRoom + `/bob">` +
		`<body>hey</body><occupant-id xmlns="urn:xmpp:occupant-id:0" id="occ-carol"/></message>`
	writeRaw(t, peer, carbon("sent", "", "", inner))
	m := nextEvent[MessageReceived](t, ch)
	if !m.Sent || m.JID != "bob@example.net" || m.OccupantID != "occ-bob" {
		t.Fatalf("got Sent %v JID %q OccupantID %q, want Sent true, bob@example.net, occ-bob", m.Sent, m.JID, m.OccupantID)
	}
}

func TestXEP0045_7_5_PMArchive(t *testing.T) {
	t.Parallel()
	c, peer, d, ch, _ := roomClient(t)
	pmRoomRoster(t, c, peer, d, ch)

	var m1 msgXML
	if err := xml.Unmarshal([]byte(`<message xmlns="jabber:client" type="chat" id="pm5" from="`+testRoom+`/bob" to="alice@example.net/phone"><body>old</body></message>`), &m1); err != nil {
		t.Fatal(err)
	}
	c.receiveChat(c.jid, &m1, "mam", time.Time{}, "arch1", nil)
	if m := nextEvent[MessageReceived](t, ch); m.JID != "" || m.OccupantID != "" {
		t.Fatalf("got JID %q OccupantID %q, want \"\" \"\" (no nick fallback for MAM)", m.JID, m.OccupantID)
	}

	var m2 msgXML
	if err := xml.Unmarshal([]byte(`<message xmlns="jabber:client" type="chat" id="pm6" from="`+testRoom+`/bob" to="alice@example.net/phone"><body>old2</body>`+
		`<occupant-id xmlns="urn:xmpp:occupant-id:0" id="occ-bob"/></message>`), &m2); err != nil {
		t.Fatal(err)
	}
	c.receiveChat(c.jid, &m2, "mam", time.Time{}, "arch2", nil)
	if m := nextEvent[MessageReceived](t, ch); m.JID != "bob@example.net" || m.OccupantID != "occ-bob" {
		t.Fatalf("got JID %q OccupantID %q, want bob@example.net occ-bob", m.JID, m.OccupantID)
	}
}

func TestXEP0280_6_1_MUCPMSentCarbonKept(t *testing.T) {
	t.Parallel()
	c, peer, d, ch, log := roomClient(t)
	pmRoomRoster(t, c, peer, d, ch)

	inner := `<message xmlns="jabber:client" id="pm7" type="chat" from="alice@example.net/alice2" to="` + testRoom + `/bob">` +
		`<body>psst</body><x xmlns="http://jabber.org/protocol/muc#user"/></message>`
	writeRaw(t, peer, carbon("sent", "", "", inner))
	m := nextEvent[MessageReceived](t, ch)
	if !m.Sent || m.Source != SourceCarbon || m.RoomSource != RoomSourcePrivate || m.JID != "bob@example.net" || m.OccupantID != "occ-bob" {
		t.Fatalf("got %+v, want Sent SourceCarbon RoomSourcePrivate bob@example.net occ-bob", m)
	}

	inner2 := `<message xmlns="jabber:client" id="pm8" type="chat" from="alice@example.net/alice2" to="other@conference.example.net/bob">` +
		`<body>psst</body><x xmlns="http://jabber.org/protocol/muc#user"/></message>`
	writeRaw(t, peer, carbon("sent", "", "", inner2))
	noEvent(t, ch)
	if !strings.Contains(log.String(), "event=carbon_dropped reason=muc") {
		t.Fatalf("no carbon_dropped line with reason muc:\n%s", log)
	}
}

func TestXEP0045_7_6_OccupantNickChange303(t *testing.T) {
	t.Parallel()
	c, peer, d, ch, _ := roomClient(t)
	joinRoom(t, c, peer, d, ch)
	writeRaw(t, peer, roomPres("bob", "", mucItem("member", "participant")))
	if e := nextEvent[OccupantChanged](t, ch); !e.Available || e.Occupant.Nick != "bob" {
		t.Fatalf("got %+v", e)
	}
	writeRaw(t, peer, roomPres("bob", "unavailable", `<item affiliation="member" role="participant" nick="robert"/><status code="303"/>`))
	e := nextEvent[OccupantChanged](t, ch)
	if e.Available || e.Occupant.Nick != "bob" || e.NewNick != "robert" || !slices.Equal(e.Codes, []int{303}) {
		t.Fatalf("got %+v, want bob unavailable with NewNick robert", e)
	}
	writeRaw(t, peer, roomPres("robert", "", mucItem("member", "participant")))
	if e := nextEvent[OccupantChanged](t, ch); !e.Available || e.Occupant.Nick != "robert" {
		t.Fatalf("got %+v", e)
	}
	occ, _ := c.Occupants(testRoom)
	if len(occ) != 2 || occ[0].Nick != "alice" || occ[1].Nick != "robert" {
		t.Fatalf("occupants %+v, want alice and robert", occ)
	}
}

func TestXEP0421_4_PresenceNeedsFeature(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		features []string
		want     string
	}{{[]string{nsOccupantID}, "occ1"}, {nil, ""}} {
		c, peer, d, ch, log := roomClient(t)
		joinRoom(t, c, peer, d, ch, tc.features...)

		writeRaw(t, peer, occPres("bob", "", mucItem("member", "participant"), "occ1"))
		e := nextEvent[OccupantChanged](t, ch)
		if !e.Available || e.Occupant.OccupantID != tc.want {
			t.Fatalf("features %v: available occupant-id %q, want %q", tc.features, e.Occupant.OccupantID, tc.want)
		}
		occ, err := c.Occupants(testRoom)
		if err != nil {
			t.Fatal(err)
		}
		if len(occ) != 2 || occ[1].Nick != "bob" || occ[1].OccupantID != tc.want {
			t.Fatalf("features %v: occupants %+v, want bob occupant-id %q", tc.features, occ, tc.want)
		}
		if tc.want == "" && !strings.Contains(log.String(), "event=occupant_id_ignored") {
			t.Fatalf("no occupant_id_ignored line:\n%s", log)
		}

		writeRaw(t, peer, occPres("bob", "unavailable", `<item affiliation="member" role="participant" nick="bob2"/><status code="303"/>`, "occ1"))
		e = nextEvent[OccupantChanged](t, ch)
		if e.Available || e.NewNick != "bob2" || e.Occupant.OccupantID != tc.want {
			t.Fatalf("features %v: unavailable occupant-id %q, want %q", tc.features, e.Occupant.OccupantID, tc.want)
		}
	}
}

func TestXEP0421_4_JoinRosterOccupantID(t *testing.T) {
	t.Parallel()
	c, peer, d, ch, _ := roomClient(t)
	res, _ := joinStart(t, c, peer, d, JoinOptions{}, nsOccupantID)
	writeRaw(t, peer, occPres("bob", "", mucItem("member", "participant"), "occ-bob"))
	writeRaw(t, peer, occPres("alice", "", mucItem("member", "participant", 110), "occ-alice"))
	if _, err := wait(t, res); err != nil {
		t.Fatal(err)
	}
	nextEvent[RoomJoined](t, ch)
	occ, err := c.Occupants(testRoom)
	if err != nil {
		t.Fatal(err)
	}
	if len(occ) != 2 || occ[0].Nick != "alice" || occ[0].OccupantID != "occ-alice" || !occ[0].Self ||
		occ[1].Nick != "bob" || occ[1].OccupantID != "occ-bob" {
		t.Fatalf("occupants %+v, want alice occ-alice (self) and bob occ-bob", occ)
	}
}

func TestXEP0045_7_14_LeaveRoom(t *testing.T) {
	t.Parallel()
	c, peer, d, ch, _ := roomClient(t)
	joinRoom(t, c, peer, d, ch)
	res := async(func() (struct{}, error) { return struct{}{}, c.LeaveRoom(context.Background(), testRoom, "bye") })
	p := readEl(t, d, "presence")
	if _, err := wait(t, res); err != nil {
		t.Fatal(err)
	}
	if p.To != testRoom+"/alice" || p.Type != "unavailable" || !strings.Contains(p.Inner, "<status>bye</status>") {
		t.Fatalf("presence to %q type %q %s, want unavailable with the status", p.To, p.Type, p.Inner)
	}
	if rs := c.Rooms(); len(rs) != 1 || rs[0].State != RoomStateLeaving || rs[0].Occupant != (Occupant{}) {
		t.Fatalf("rooms %+v, want one leaving", rs)
	}
	writeRaw(t, peer, roomPres("alice", "unavailable", mucItem("member", "none", 110)))
	want := RoomLeft{Room: testRoom, Codes: []int{110}, Cause: LeaveRequested}
	if got := nextEvent[RoomLeft](t, ch); !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v, want %+v", got, want)
	}
	if rs := c.Rooms(); len(rs) != 0 {
		t.Fatalf("rooms %+v, want none", rs)
	}
	if err := c.LeaveRoom(context.Background(), testRoom, ""); !errors.Is(err, ErrNotJoined) {
		t.Fatalf("leave again: %v, want ErrNotJoined", err)
	}
}

func selfLeft(t *testing.T, x string, want RoomLeft) {
	t.Helper()
	c, peer, d, ch, log := roomClient(t)
	startRoomPinger(c, time.Hour, 5*time.Second)
	joinRoom(t, c, peer, d, ch)
	writeRaw(t, peer, roomPres("alice", "unavailable", x))
	if got := nextEvent[RoomLeft](t, ch); !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v, want %+v", got, want)
	}
	if rs := c.Rooms(); len(rs) != 0 {
		t.Fatalf("rooms %+v, want none", rs)
	}
	if n := strings.Count(log.String(), "event=room_join "); n != 1 {
		t.Fatalf("%d joins, want 1:\n%s", n, log)
	}
}

func TestXEP0045_8_2_KickedNoRejoin(t *testing.T) {
	t.Parallel()
	selfLeft(t, `<item affiliation="none" role="none"><actor nick="bob"/><reason>spam</reason></item><status code="110"/><status code="307"/>`,
		RoomLeft{Room: testRoom, Codes: []int{110, 307}, Actor: "bob", Reason: "spam", Cause: LeaveKicked})
}

func TestXEP0045_9_1_BannedNoRejoin(t *testing.T) {
	t.Parallel()
	selfLeft(t, `<item affiliation="outcast" role="none"><actor nick="bob"/></item><status code="110"/><status code="301"/>`,
		RoomLeft{Room: testRoom, Codes: []int{110, 301}, Actor: "bob", Cause: LeaveBanned})
}

func TestXEP0045_10_9_DestroyedAlternate(t *testing.T) {
	t.Parallel()
	selfLeft(t, `<item affiliation="none" role="none"/><destroy jid="new@conference.example.net"><reason>moved</reason></destroy>`,
		RoomLeft{Room: testRoom, Cause: LeaveDestroyed, Alternate: "new@conference.example.net", Reason: "moved"})
}

func TestXEP0045_11_2_Shutdown332(t *testing.T) {
	t.Parallel()
	selfLeft(t, mucItem("member", "none", 110, 332), RoomLeft{Room: testRoom, Codes: []int{110, 332}, Cause: LeaveShutdown})
}

func TestXEP0045_9_4_RemovedAffiliation321(t *testing.T) {
	t.Parallel()
	selfLeft(t, mucItem("none", "none", 110, 321), RoomLeft{Room: testRoom, Codes: []int{110, 321}, Cause: LeaveAffiliation})
}

func TestXEP0045_10_2_RemovedMembersOnly322(t *testing.T) {
	t.Parallel()
	selfLeft(t, mucItem("none", "none", 110, 322), RoomLeft{Room: testRoom, Codes: []int{110, 322}, Cause: LeaveMembersOnly})
}

func TestXEP0045_RemovedOnly110(t *testing.T) {
	t.Parallel()
	selfLeft(t, mucItem("member", "none", 110), RoomLeft{Room: testRoom, Codes: []int{110}, Cause: LeaveRemoved})
}

func TestXEP0045_LeaveCauseOrder(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name      string
		codes     []int
		destroyed bool
		want      LeaveCause
	}{
		{"destroy with 307", []int{307}, true, LeaveDestroyed},
		{"332 with 307", []int{307, 332}, false, LeaveShutdown},
		{"307", []int{307}, false, LeaveKicked},
		{"307 with 301", []int{301, 307}, false, LeaveKicked},
		{"301", []int{301}, false, LeaveBanned},
		{"301 with 322", []int{322, 301}, false, LeaveBanned},
		{"322 with 321", []int{321, 322}, false, LeaveMembersOnly},
		{"321", []int{321}, false, LeaveAffiliation},
		{"none", nil, false, LeaveRemoved},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := leaveCause(tt.codes, tt.destroyed); got != tt.want {
				t.Fatalf("leaveCause(%v, %v) = %q, want %q", tt.codes, tt.destroyed, got, tt.want)
			}
		})
	}
}

func TestXEP0045_LeavingDroppedOnNewSession(t *testing.T) {
	t.Parallel()
	srv := newSMServer(t)
	c, ch := smRoomClient(t, srv)
	leave := async(func() (struct{}, error) { return struct{}{}, c.LeaveRoom(context.Background(), testRoom, "") })
	srv.until(t, "presence")
	evs := newRoomSession(t, srv, ch)
	if _, err := wait(t, leave); err != nil {
		t.Fatal(err)
	}

	var got *RoomLeft
	for _, e := range evs {
		if rl, ok := e.(RoomLeft); ok {
			got = &rl
		}
	}
	if got == nil {
		rl := eventOf[RoomLeft](t, ch, nil)
		got = &rl
	}
	want := RoomLeft{Room: testRoom, Cause: LeaveRequested}
	if !reflect.DeepEqual(*got, want) {
		t.Fatalf("got %+v, want %+v", *got, want)
	}
	if rs := c.Rooms(); len(rs) != 0 {
		t.Fatalf("rooms %+v, want none (no rejoin)", rs)
	}
}

func TestXEP0045_10_1_2_InstantRoomOn201(t *testing.T) {
	t.Parallel()
	c, peer, d, _, _ := roomClient(t)
	res := async(func() (Room, error) { return c.JoinRoom(context.Background(), testRoom, "alice", JoinOptions{}) })
	q := readIQ(t, d, "http://jabber.org/protocol/disco#info")
	replyIQ(t, peer, q, "error", stanzaErr("cancel", "item-not-found"))
	readEl(t, d, "presence")
	writeRaw(t, peer, roomPres("alice", "", mucItem("owner", "moderator", 110, 201)))
	iq := readIQ(t, d, `http://jabber.org/protocol/muc#owner`)
	if iq.Type != "set" || iq.To != testRoom || !strings.Contains(iq.Inner, `jabber:x:data`) || !strings.Contains(iq.Inner, `type="submit"`) {
		t.Fatalf("IQ %s to %q %s, want the instant room set", iq.Type, iq.To, iq.Inner)
	}
	select {
	case <-res:
		t.Fatal("JoinRoom returned before the instant room reply")
	case <-time.After(50 * time.Millisecond):
	}
	replyIQ(t, peer, iq, "result", "")

	replyIQ(t, peer, readIQ(t, d, "http://jabber.org/protocol/disco#info"), "result", roomInfo(nsSID))
	r, err := wait(t, res)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(r.Info.Features, []string{nsSID}) || !slices.Contains(r.Codes, 201) {
		t.Fatalf("got %+v, want the features after the instant room IQ and code 201", r)
	}
}

func TestXEP0045_10_1_2_RoomJoinedNewRoom(t *testing.T) {
	t.Parallel()
	c, peer, d, ch, _ := roomClient(t)
	res := async(func() (Room, error) { return c.JoinRoom(context.Background(), testRoom, "alice", JoinOptions{}) })
	q := readIQ(t, d, "http://jabber.org/protocol/disco#info")
	replyIQ(t, peer, q, "error", stanzaErr("cancel", "item-not-found"))
	readEl(t, d, "presence")
	writeRaw(t, peer, roomPres("alice", "", mucItem("owner", "moderator", 110, 201)))
	iq := readIQ(t, d, `http://jabber.org/protocol/muc#owner`)
	replyIQ(t, peer, iq, "result", "")
	replyIQ(t, peer, readIQ(t, d, "http://jabber.org/protocol/disco#info"), "result", roomInfo(nsSID))
	if _, err := wait(t, res); err != nil {
		t.Fatal(err)
	}
	j := nextEvent[RoomJoined](t, ch)
	if j.Occupant.Affiliation != "owner" || !j.Occupant.Self {
		t.Fatalf("occupant %+v, want owner self", j.Occupant)
	}
	if !slices.Equal(j.Info.Features, []string{nsSID}) {
		t.Fatalf("features %+v, want [%s]", j.Info.Features, nsSID)
	}
}

func TestXEP0421_4_NewRoomResendsPresence(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name    string
		feature string
		resend  bool
	}{
		{"OccupantID", nsOccupantID, true},
		{"OtherFeature", nsSID, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			c, peer, d, ch, log := roomClient(t)

			if err := peer.SetDeadline(time.Now().Add(20 * time.Second)); err != nil {
				t.Fatal(err)
			}
			res := async(func() (Room, error) { return c.JoinRoom(context.Background(), testRoom, "alice", JoinOptions{}) })
			q := readIQ(t, d, "http://jabber.org/protocol/disco#info")
			replyIQ(t, peer, q, "error", stanzaErr("cancel", "item-not-found"))
			readEl(t, d, "presence")
			writeRaw(t, peer, roomPres("alice", "", mucItem("owner", "moderator", 110, 201)))
			iq := readIQ(t, d, `http://jabber.org/protocol/muc#owner`)
			replyIQ(t, peer, iq, "result", "")
			replyIQ(t, peer, readIQ(t, d, "http://jabber.org/protocol/disco#info"), "result", roomInfo(tc.feature))
			if !tc.resend {
				if _, err := wait(t, res); err != nil {
					t.Fatal(err)
				}
				if strings.Contains(log.String(), "event=room_occupant_id_resend") {
					t.Fatalf("log %s, want no resend event", log.String())
				}
				return
			}
			p := readEl(t, d, "presence")
			if p.To != testRoom+"/alice" || p.Type != "" {
				t.Fatalf("resend presence to %q type %q, want to the occupant JID and no type", p.To, p.Type)
			}
			if strings.Contains(p.Inner, `<x xmlns="http://jabber.org/protocol/muc">`) {
				t.Fatalf("resend presence %s, want no muc x", p.Inner)
			}
			if !strings.Contains(p.Inner, `http://jabber.org/protocol/caps`) {
				t.Fatalf("resend presence %s, want caps", p.Inner)
			}
			writeRaw(t, peer, occPres("alice", "", mucItem("owner", "moderator", 110), "occ-alice"))
			if _, err := wait(t, res); err != nil {
				t.Fatal(err)
			}
			joined := nextEvent[RoomJoined](t, ch)
			if joined.Room != testRoom {
				t.Fatalf("got %+v, want RoomJoined for the room", joined)
			}
			oc := nextEvent[OccupantChanged](t, ch)
			if !oc.Occupant.Self || oc.Occupant.OccupantID != "occ-alice" || !oc.Available {
				t.Fatalf("got %+v, want our own self occupant with occ-alice", oc)
			}
			occs, err := c.Occupants(testRoom)
			if err != nil {
				t.Fatal(err)
			}
			var self Occupant
			for _, o := range occs {
				if o.Self {
					self = o
				}
			}
			if self.OccupantID != "occ-alice" {
				t.Fatalf("occupants %+v, want self with occ-alice", occs)
			}
			noEvent(t, ch)
		})
	}
}

func TestXEP0421_4_StaleStatusRaceResendsPresence(t *testing.T) {
	t.Parallel()
	c, peer, d, ch, log := roomClient(t)
	cfg := &Form{Fields: []FormField{{Var: "muc#roomconfig_roomname", Values: []string{"Name"}}}}
	res := async(func() (Room, error) {
		return c.JoinRoom(context.Background(), testRoom, "alice", JoinOptions{Config: cfg})
	})

	replyIQ(t, peer, readIQ(t, d, "http://jabber.org/protocol/disco#info"), "result", roomInfo())
	readEl(t, d, "presence")
	writeRaw(t, peer, selfPres)
	if _, err := wait(t, res); err != nil {
		t.Fatal(err)
	}
	nextEvent[RoomJoined](t, ch)

	writeRaw(t, peer, roomMsg("", "s1", `<x xmlns="http://jabber.org/protocol/muc#user"><status code="104"/></x>`))
	nextEvent[RoomConfigChanged](t, ch)
	stale := readIQ(t, d, "http://jabber.org/protocol/disco#info")

	rejoinNow(c)
	replyIQ(t, peer, readIQ(t, d, "http://jabber.org/protocol/disco#info"), "result", roomInfo())
	readEl(t, d, "presence")
	writeRaw(t, peer, roomPres("alice", "", mucItem("owner", "moderator", 110, 201)))
	replyIQ(t, peer, readIQ(t, d, "http://jabber.org/protocol/muc#owner"), "result", configForm)
	replyIQ(t, peer, readIQ(t, d, "http://jabber.org/protocol/muc#owner"), "result", "")
	join := readIQ(t, d, "http://jabber.org/protocol/disco#info")

	replyIQ(t, peer, stale, "result", roomInfo(nsOccupantID))
	waitLog(t, log, "event=room_info_stale", 1)

	replyIQ(t, peer, join, "result", roomInfo(nsOccupantID))
	nextEvent[RoomJoined](t, ch)

	p := readEl(t, d, "presence")
	if p.To != testRoom+"/alice" || p.Type != "" {
		t.Fatalf("resend presence to %q type %q, want to the occupant JID and no type", p.To, p.Type)
	}
	writeRaw(t, peer, occPres("alice", "", mucItem("owner", "moderator", 110), "occ-alice"))
	oc := nextEvent[OccupantChanged](t, ch)
	if !oc.Occupant.Self || oc.Occupant.OccupantID != "occ-alice" {
		t.Fatalf("got %+v, want our own self occupant with occ-alice", oc)
	}
	noEvent(t, ch)
}

func TestXEP0045_10_1_2_InstantRoomFails(t *testing.T) {
	t.Parallel()
	c, peer, d, ch, _ := roomClient(t)
	res := async(func() (Room, error) { return c.JoinRoom(context.Background(), testRoom, "alice", JoinOptions{}) })
	replyIQ(t, peer, readIQ(t, d, "http://jabber.org/protocol/disco#info"), "error", stanzaErr("cancel", "item-not-found"))
	readEl(t, d, "presence")
	writeRaw(t, peer, roomPres("alice", "", mucItem("owner", "moderator", 110, 201)))
	iq := readIQ(t, d, `http://jabber.org/protocol/muc#owner`)

	if rs := c.Rooms(); len(rs) != 1 || rs[0].State != RoomStateJoining {
		t.Fatalf("rooms %+v, want one joining", rs)
	}
	if _, err := c.SendRoomMessage(context.Background(), testRoom, "early", nil); !errors.Is(err, ErrNotJoined) {
		t.Fatalf("send to the locked room: %v, want ErrNotJoined", err)
	}
	replyIQ(t, peer, iq, "error", stanzaErr("cancel", "not-allowed"))
	if p := readEl(t, d, "presence"); p.Type != "unavailable" || p.To != testRoom+"/alice" {
		t.Fatalf("presence %q to %q, want unavailable to the occupant JID", p.Type, p.To)
	}
	var se *StanzaError
	if _, err := wait(t, res); !errors.As(err, &se) || se.Condition != "not-allowed" {
		t.Fatalf("got %v, want the IQ error", err)
	}
	left := nextEvent[RoomLeft](t, ch)
	if left.Room != testRoom || left.Cause != LeaveJoinFailed || !errors.As(left.Err, &se) || se.Condition != "not-allowed" {
		t.Fatalf("got %+v, want RoomLeft with the IQ error", left)
	}
	if rs := c.Rooms(); len(rs) != 0 {
		t.Fatalf("rooms %+v, want none", rs)
	}
}

func rejoinNow(c *Client) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.roomsMu.Lock()
	defer c.roomsMu.Unlock()
	c.startJoin(c.rooms[testRoom], true)
}

func TestXEP0045_RejoinNotJoinedErr(t *testing.T) {
	t.Parallel()
	c, peer, d, ch, _ := roomClient(t)
	joinRoom(t, c, peer, d, ch)
	rejoinNow(c)
	const info = "http://jabber.org/protocol/disco#info"
	replyIQ(t, peer, readIQ(t, d, info), "result", roomInfo())
	readEl(t, d, "presence")
	writeRaw(t, peer, roomPres("alice", "unavailable", mucItem("member", "none", 110)))
	left := nextEvent[RoomLeft](t, ch)
	if left.Cause != LeaveJoinFailed || !errors.Is(left.Err, ErrNotJoined) {
		t.Fatalf("got %+v, want RoomLeft with ErrNotJoined", left)
	}
}

func TestXEP0045_RejoinRoomJoinedOccupant(t *testing.T) {
	t.Parallel()
	c, peer, d, ch, _ := roomClient(t)
	joinRoom(t, c, peer, d, ch)
	rejoinNow(c)
	const info = "http://jabber.org/protocol/disco#info"
	replyIQ(t, peer, readIQ(t, d, info), "result", roomInfo(nsSID))
	readEl(t, d, "presence")
	writeRaw(t, peer, roomPres("alice", "", mucItem("owner", "moderator", 110)))
	j := eventOf(t, ch, func(e RoomJoined) bool { return e.Rejoin })
	if j.Occupant.Role != "moderator" || j.Occupant.Affiliation != "owner" || !j.Occupant.Self {
		t.Fatalf("occupant %+v, want owner/moderator self", j.Occupant)
	}
	if !slices.Equal(j.Info.Features, []string{nsSID}) {
		t.Fatalf("features %+v, want [%s]", j.Info.Features, nsSID)
	}
}

func TestXEP0045_RejoinRetriesTemporary(t *testing.T) {
	t.Parallel()
	c, peer, d, ch, _ := roomClient(t)
	c.mu.Lock()

	c.roomJoinTimeout = 500 * time.Millisecond
	c.retryDelay = func(int) time.Duration { return 10 * time.Millisecond }
	c.mu.Unlock()
	joinRoom(t, c, peer, d, ch)
	rejoinNow(c)
	const info = "http://jabber.org/protocol/disco#info"
	readIQ(t, d, info)
	replyIQ(t, peer, readIQ(t, d, info), "result", roomInfo())
	readEl(t, d, "presence")
	replyIQ(t, peer, readIQ(t, d, info), "result", roomInfo())
	readEl(t, d, "presence")
	writeRaw(t, peer, `<presence xmlns="jabber:client" from="`+testRoom+`/alice" type="error">`+stanzaErr("wait", "remote-server-timeout")+`</presence>`)
	replyIQ(t, peer, readIQ(t, d, info), "result", roomInfo())
	if rs := c.Rooms(); len(rs) != 1 || rs[0].State != RoomStateJoining {
		t.Fatalf("rooms %+v, want one joining", rs)
	}
	readEl(t, d, "presence")
	writeRaw(t, peer, selfPres)
	if j := nextEvent[RoomJoined](t, ch); !j.Rejoin {
		t.Fatalf("got %+v, want Rejoin", j)
	}
}

func TestXEP0045_LeaveBeforeJoinPresence(t *testing.T) {
	t.Parallel()
	c, peer, d, ch, log := roomClient(t)
	res := async(func() (Room, error) { return c.JoinRoom(context.Background(), testRoom, "alice", JoinOptions{}) })
	q := readIQ(t, d, "http://jabber.org/protocol/disco#info")
	leave := async(func() (struct{}, error) { return struct{}{}, c.LeaveRoom(context.Background(), testRoom, "") })
	if got := nextEvent[RoomLeft](t, ch); !reflect.DeepEqual(got, RoomLeft{Room: testRoom, Cause: LeaveRequested}) {
		t.Fatalf("got %+v, want RoomLeft", got)
	}
	if _, err := wait(t, leave); err != nil {
		t.Fatal(err)
	}
	if _, err := wait(t, res); !errors.Is(err, ErrNotJoined) {
		t.Fatalf("got %v, want ErrNotJoined", err)
	}
	if rs := c.Rooms(); len(rs) != 0 {
		t.Fatalf("rooms %+v, want none", rs)
	}
	replyIQ(t, peer, q, "result", roomInfo())
	waitLog(t, log, "event=room_join_stale", 1)

	set := async(func() (struct{}, error) { return struct{}{}, c.SetPresence(context.Background(), "away", "") })
	if p := readEl(t, d, "presence"); p.To != "" {
		t.Fatalf("presence %q to %q, want the broadcast", p.Type, p.To)
	}
	if _, err := wait(t, set); err != nil {
		t.Fatal(err)
	}
}

func TestXEP0045_11_1_Code333PingsAndRejoins(t *testing.T) {
	t.Parallel()
	c, peer, d, ch, _ := roomClient(t)
	startRoomPinger(c, time.Hour, 5*time.Second)
	joinRoom(t, c, peer, d, ch)
	writeRaw(t, peer, roomPres("alice", "unavailable", mucItem("member", "none", 110, 333)))
	q := readIQ(t, d, "urn:xmpp:ping")
	if q.To != testRoom+"/alice" {
		t.Fatalf("ping to %q, want our occupant JID", q.To)
	}
	replyIQ(t, peer, q, "error", stanzaErr("cancel", "not-acceptable"))
	q = readIQ(t, d, "http://jabber.org/protocol/disco#info")
	replyIQ(t, peer, q, "result", roomInfo())
	if p := readEl(t, d, "presence"); p.To != testRoom+"/alice" {
		t.Fatalf("join presence to %q", p.To)
	}
	writeRaw(t, peer, selfPres)
	if j := nextEvent[RoomJoined](t, ch); !j.Rejoin {
		t.Fatalf("got %+v, want Rejoin", j)
	}
}

func TestXEP0045_17_1_BadRoomOrNick(t *testing.T) {
	t.Parallel()
	c, _ := handlerClient(t)
	for _, tc := range []struct{ room, nick string }{
		{"conference.example.net", "alice"},
		{testRoom + "/x", "alice"},
		{"@@", "alice"},
		{testRoom, ""},
		{testRoom, "a\u0007b"},
	} {
		_, err := c.JoinRoom(context.Background(), tc.room, tc.nick, JoinOptions{})
		if err == nil || errors.Is(err, ErrNotConnected) {
			t.Errorf("JoinRoom(%q, %q): %v, want an address error", tc.room, tc.nick, err)
		}
	}
}

func TestXEP0045_JoinCancelMidJoin(t *testing.T) {
	t.Parallel()
	c, peer, d, _, log := roomClient(t)
	ctx, cancel := context.WithCancel(context.Background())
	res := async(func() (Room, error) { return c.JoinRoom(ctx, testRoom, "alice", JoinOptions{}) })
	q := readIQ(t, d, "http://jabber.org/protocol/disco#info")
	replyIQ(t, peer, q, "result", roomInfo())
	readEl(t, d, "presence")
	cancel()
	if p := readEl(t, d, "presence"); p.Type != "unavailable" || p.To != testRoom+"/alice" {
		t.Fatalf("presence %q to %q, want unavailable to the occupant JID", p.Type, p.To)
	}
	if _, err := wait(t, res); !errors.Is(err, context.Canceled) {
		t.Fatalf("got %v, want context.Canceled", err)
	}
	if rs := c.Rooms(); len(rs) != 0 {
		t.Fatalf("rooms %+v, want none", rs)
	}
	if !strings.Contains(log.String(), "event=room_join_cancelled") {
		t.Fatalf("no room_join_cancelled line:\n%s", log)
	}
}

func TestXEP0045_JoinCancelSilentDisco(t *testing.T) {
	t.Parallel()
	c, peer, d, ch, log := roomClient(t)
	ctx, cancel := context.WithCancel(context.Background())
	res := async(func() (Room, error) { return c.JoinRoom(ctx, testRoom, "alice", JoinOptions{}) })
	q := readIQ(t, d, "http://jabber.org/protocol/disco#info")
	cancel()
	if p := readEl(t, d, "presence"); p.Type != "unavailable" || p.To != testRoom+"/alice" {
		t.Fatalf("presence %q to %q, want unavailable to the occupant JID", p.Type, p.To)
	}
	if _, err := wait(t, res); !errors.Is(err, context.Canceled) {
		t.Fatalf("got %v, want context.Canceled", err)
	}
	if rs := c.Rooms(); len(rs) != 0 {
		t.Fatalf("rooms %+v, want none (a): a cancelled join keeps it stuck", rs)
	}

	replyIQ(t, peer, q, "result", roomInfo())
	waitLog(t, log, "event=room_join_stale", 1)
	if rs := c.Rooms(); len(rs) != 0 {
		t.Fatalf("rooms %+v, want none (b): a stale disco#info answer joins nothing", rs)
	}
	if err := peer.SetReadDeadline(time.Now().Add(150 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if n, err := peer.Read(make([]byte, 1)); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("peer read %d bytes, err %v; want no presence sent", n, err)
	}
	if err := peer.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}

	r := joinRoom(t, c, peer, d, ch)
	if r.State != RoomStateJoined {
		t.Fatalf("room state %v, want joined", r.State)
	}
}

func TestXEP0045_SetPresenceToRooms(t *testing.T) {
	t.Parallel()
	c, peer, d, ch, _ := roomClient(t)
	joinRoom(t, c, peer, d, ch)
	res := async(func() (struct{}, error) { return struct{}{}, c.SetPresence(context.Background(), "away", "lunch") })
	if p := readEl(t, d, "presence"); p.To != "" {
		t.Fatalf("first presence to %q, want the broadcast", p.To)
	}
	p := readEl(t, d, "presence")
	if p.To != testRoom+"/alice" || !strings.Contains(p.Inner, "<show>away</show>") || !strings.Contains(p.Inner, "<status>lunch</status>") {
		t.Fatalf("presence to %q %s, want show and status to the occupant JID", p.To, p.Inner)
	}
	if _, err := wait(t, res); err != nil {
		t.Fatal(err)
	}
}

func TestXEP0319_2_1_NoIdleToRooms(t *testing.T) {
	t.Parallel()
	c, peer, d, ch, _ := roomClient(t)
	joinRoom(t, c, peer, d, ch)
	since := time.Date(2022, 3, 4, 5, 6, 7, 0, time.UTC)
	res1 := async(func() (struct{}, error) { return struct{}{}, c.SetIdleSince(context.Background(), since) })
	if p := readEl(t, d, "presence"); p.To != "" || !strings.Contains(p.Inner, "urn:xmpp:idle:1") {
		t.Fatalf("idle presence to %q %s, want the broadcast with idle", p.To, p.Inner)
	}
	if _, err := wait(t, res1); err != nil {
		t.Fatal(err)
	}
	res2 := async(func() (struct{}, error) { return struct{}{}, c.SetPresence(context.Background(), "away", "lunch") })
	if p := readEl(t, d, "presence"); p.To != "" || !strings.Contains(p.Inner, "urn:xmpp:idle:1") {
		t.Fatalf("broadcast to %q %s, want idle kept", p.To, p.Inner)
	}
	p := readEl(t, d, "presence")
	if p.To != testRoom+"/alice" || strings.Contains(p.Inner, "urn:xmpp:idle:1") {
		t.Fatalf("room presence to %q %s, want no idle", p.To, p.Inner)
	}
	if _, err := wait(t, res2); err != nil {
		t.Fatal(err)
	}
}

func TestXEP0045_RoomPresenceOffPresenceLane(t *testing.T) {
	t.Parallel()
	c, peer, d, ch, _ := roomClient(t)
	block := make(chan struct{})
	defer close(block)
	c.r.presence.push(func() { <-block })
	joinRoom(t, c, peer, d, ch)
}

func TestXEP0045_RejoinNewSession(t *testing.T) {
	t.Parallel()
	srv := newSMServer(t)
	var mu sync.Mutex
	var sent strings.Builder
	srv.wrap = func(c net.Conn) net.Conn { return teeConn{c, &mu, &sent} }
	c, ch := smRoomClient(t, srv)
	srv.toClient(t, roomMsg("bob", "m1", `<body>hi</body><delay xmlns="urn:xmpp:delay" from="`+testRoom+`" stamp="2026-03-04T05:06:07Z"/>`))
	eventOf[MessageReceived](t, ch, nil)
	newRoomSession(t, srv, ch)
	srv.until(t, "presence")
	els := srv.until(t, "presence")
	if to := attrOf(els[len(els)-1], "to"); to != testRoom+"/alice" {
		t.Fatalf("presence to %q, want the join", to)
	}
	mu.Lock()
	out := sent.String()
	mu.Unlock()
	if !strings.Contains(out, `since="2026-03-04T05:06:07Z"`) {
		t.Fatalf("no since of the last message in the join:\n%s", out)
	}
	srv.toClient(t, selfPres)
	eventOf(t, ch, func(e RoomJoined) bool { return e.Rejoin })
	if rs := c.Rooms(); len(rs) != 1 || rs[0].State != RoomStateJoined {
		t.Fatalf("rooms %+v", rs)
	}
}

func heldSetup(t *testing.T, srv *smServer) (*Client, chan Event, string, string) {
	t.Helper()
	c, ch := smRoomClient(t, srv)
	srv.mu.Lock()
	srv.noAck = true
	srv.mu.Unlock()
	ctx := context.Background()
	id1, err := c.SendRoomMessage(ctx, testRoom, "before the drop", nil)
	if err != nil {
		t.Fatal(err)
	}
	srv.until(t, "message")
	<-srv.msgs
	newRoomSession(t, srv, ch)
	if els := srv.until(t, "presence"); hasElement(els, "message") {
		t.Fatalf("room message resent before the rejoin: %v", names(els))
	}
	id2, err := c.SendRoomMessage(ctx, testRoom, "during the rejoin", nil)
	if err != nil {
		t.Fatal(err)
	}
	if els := srv.until(t, "presence"); hasElement(els, "message") {
		t.Fatalf("room message sent before the join: %v", names(els))
	}
	return c, ch, id1, id2
}

func TestXEP0198_4_CallerIDHeldRoom(t *testing.T) {
	t.Parallel()
	srv := newSMServer(t)
	c, ch := smRoomClient(t, srv)
	srv.mu.Lock()
	srv.noAck = true
	srv.mu.Unlock()
	ctx := context.Background()
	const wantID = "caller-id-held-room-1"
	id1, err := c.SendRoomMessage(ctx, testRoom, "before the drop", &SendOptions{ID: wantID})
	if err != nil || id1 != wantID {
		t.Fatalf("first send: %v, id %q, want %q", err, id1, wantID)
	}
	srv.until(t, "message")
	<-srv.msgs
	newRoomSession(t, srv, ch)
	if els := srv.until(t, "presence"); hasElement(els, "message") {
		t.Fatalf("room message resent before the rejoin: %v", names(els))
	}

	id2, err := c.SendRoomMessage(ctx, testRoom, "during the rejoin", &SendOptions{ID: wantID})
	if err != nil || id2 != wantID {
		t.Fatalf("second send: %v, id %q, want %q", err, id2, wantID)
	}
	if ids := outboxIDs(t, c); !slices.Equal(ids, []string{wantID}) {
		t.Fatalf("outbox %v, want [%s]", ids, wantID)
	}

	srv.toClient(t, selfPres)
	els := srv.until(t, "message")
	if got := attrOf(els[len(els)-1], "id"); got != wantID {
		t.Fatalf("resent message id %q, want %q", got, wantID)
	}

	if inner := <-srv.msgs; !strings.Contains(inner, "before the drop") || strings.Contains(inner, "during the rejoin") {
		t.Fatalf("resent body %q, want the first body kept, not the second", inner)
	}
	srv.until(t, "r")
	noElement(t, srv, "a second held room message with the same id")
}

func TestXEP0045_RoomsSurviveClose(t *testing.T) {
	t.Parallel()
	c, peer, d, ch, _ := roomClient(t)
	joinRoom(t, c, peer, d, ch)
	peer.Close()
	c.Close()

	feed(t, c, roomPres("alice", "unavailable", mucItem("member", "none", 110)))
	if rs := c.Rooms(); len(rs) != 1 || rs[0].State != RoomStateJoined {
		t.Fatalf("rooms %+v, want the room kept for the next session", rs)
	}
}

func TestXEP0045_HeldMessagesAfterRejoin(t *testing.T) {
	t.Parallel()
	srv := newSMServer(t)
	_, _, id1, id2 := heldSetup(t, srv)
	srv.toClient(t, selfPres)
	for _, id := range []string{id1, id2} {
		els := srv.until(t, "message")
		inner := <-srv.msgs
		if got := attrOf(els[len(els)-1], "id"); got != id || !strings.Contains(inner, "urn:xmpp:delay") {
			t.Fatalf("message %s %s, want %s with a delay", got, inner, id)
		}
	}
}

func TestXEP0045_HeldMessagesRejoinFails(t *testing.T) {
	t.Parallel()
	srv := newSMServer(t)
	c, ch, id1, id2 := heldSetup(t, srv)
	srv.toClient(t, `<presence xmlns="jabber:client" from="`+testRoom+`/alice" type="error">`+stanzaErr("auth", "registration-required")+`</presence>`)

	left, errs := false, map[string]bool{}
	var se *StanzaError
	for !left || len(errs) < 2 {
		switch e := waitEvent(t, ch).(type) {
		case RoomLeft:
			if e.Room != testRoom || !errors.As(e.Err, &se) || se.Condition != "registration-required" {
				t.Fatalf("got %+v, want the join error", e)
			}
			left = true
		case MessageError:
			if e.From != testRoom || e.Err.Condition != "not-acceptable" || e.Err.Type != "cancel" || e.ID != id1 && e.ID != id2 {
				t.Fatalf("got %+v, want cancel/not-acceptable from the room", e)
			}
			if e.Type != "groupchat" || eventKey(e) != roomKey(testRoom) {
				t.Fatalf("got Type %q key %+v, want groupchat and the room key", e.Type, eventKey(e))
			}
			errs[e.ID] = true
		}
	}
	if ids := outboxIDs(t, c); len(ids) != 0 {
		t.Fatalf("outbox %v, want empty", ids)
	}
}

func TestXEP0045_HeldNotResentOnResume(t *testing.T) {
	t.Parallel()
	srv := newSMServer(t)
	c, ch := smRoomClient(t, srv)
	waitFor(t, "chat init ok", func() bool {
		c.mu.Lock()
		defer c.mu.Unlock()
		return c.chatInitOK
	})
	rejoinNow(c)
	srv.until(t, "presence")
	if _, err := c.SendRoomMessage(context.Background(), testRoom, "held", nil); err != nil {
		t.Fatal(err)
	}
	c.mu.Lock()
	c.outboxDue = true
	c.mu.Unlock()
	srv.drop()
	evs := waitConnected(t, ch)
	if sc := evs[len(evs)-1].(StateChanged); !sc.Resumed {
		t.Fatalf("got %+v, want Resumed", sc)
	}

	for {
		els := srv.until(t, "iq")
		if hasElement(els, "message") {
			t.Fatalf("held room message sent on the resume: %v", names(els))
		}
		if attrOf(els[len(els)-1], "to") == testRoom {
			break
		}
	}
}

func TestXEP0045_HeldSendSkipsSMQueue(t *testing.T) {
	t.Parallel()
	srv := newSMServer(t)
	c, ch := smRoomClient(t, srv)
	srv.mu.Lock()
	srv.noAck = true
	srv.mu.Unlock()
	ctx := context.Background()
	id1, err := c.SendRoomMessage(ctx, testRoom, "unacked", nil)
	if err != nil {
		t.Fatal(err)
	}
	srv.until(t, "message")
	rejoinNow(c)
	srv.until(t, "presence")
	srv.toClient(t, selfPres)
	eventOf(t, ch, func(e RoomJoined) bool { return e.Rejoin })
	waitFor(t, "held messages sent", func() bool {
		c.roomsMu.Lock()
		defer c.roomsMu.Unlock()
		return !c.rooms[testRoom].held
	})
	id2, err := c.SendRoomMessage(ctx, testRoom, "after the rejoin", nil)
	if err != nil {
		t.Fatal(err)
	}
	els := srv.until(t, "message")
	if got := attrOf(els[len(els)-1], "id"); got != id2 {
		t.Fatalf("message %s, want %s: %s is in the SM queue", got, id2, id1)
	}
}

func TestXEP0045_MessageErrorPings(t *testing.T) {
	t.Parallel()
	c, peer, d, ch, _ := roomClient(t)
	startRoomPinger(c, time.Hour, 5*time.Second)
	joinRoom(t, c, peer, d, ch)
	writeRaw(t, peer, `<message xmlns="jabber:client" type="error" id="x1" from="`+testRoom+`">`+stanzaErr("cancel", "not-acceptable")+`</message>`)
	nextEvent[MessageError](t, ch)
	if q := readIQ(t, d, "urn:xmpp:ping"); q.To != testRoom+"/alice" {
		t.Fatalf("ping to %q", q.To)
	}
}

func TestXEP0045_6_7_OwnFeatures(t *testing.T) {
	t.Parallel()
	c, _ := handlerClient(t)
	out := feedOut(t, c, `<iq xmlns="jabber:client" type="get" id="d1" from="`+testRoom+`/bob" to="alice@example.net/phone"><query xmlns="http://jabber.org/protocol/disco#info"/></iq>`)
	if !strings.Contains(out, `var="http://jabber.org/protocol/muc"`) {
		t.Fatalf("disco#info reply %s, want the muc feature", out)
	}
}

func TestXEP0410_3_2_PingAfterIdle(t *testing.T) {
	t.Parallel()
	c, peer, d, ch, log := roomClient(t)
	startRoomPinger(c, 100*time.Millisecond, 5*time.Second)
	joinRoom(t, c, peer, d, ch)
	q := readIQ(t, d, "urn:xmpp:ping")
	if q.Type != "get" || q.To != testRoom+"/alice" {
		t.Fatalf("IQ %s to %q, want a ping to our occupant JID", q.Type, q.To)
	}
	replyIQ(t, peer, q, "result", "")
	waitLog(t, log, "result=joined", 1)
}

func TestXEP0410_3_2_JoinedConditions(t *testing.T) {
	t.Parallel()
	c, peer, d, ch, log := roomClient(t)
	startRoomPinger(c, time.Hour, 5*time.Second)
	joinRoom(t, c, peer, d, ch)
	for i, cond := range []string{"", "service-unavailable", "feature-not-implemented", "item-not-found"} {
		c.pingRoom(testRoom)
		q := readIQ(t, d, "urn:xmpp:ping")
		if cond == "" {
			replyIQ(t, peer, q, "result", "")
		} else {
			replyIQ(t, peer, q, "error", stanzaErr("cancel", cond))
		}
		waitLog(t, log, "result=joined", i+1)
	}
	if rs := c.Rooms(); rs[0].State != RoomStateJoined || strings.Contains(log.String(), "room_ping_rejoin") {
		t.Fatalf("rooms %+v, want joined and no rejoin", rs)
	}
}

func TestXEP0410_3_2_NotJoinedRejoins(t *testing.T) {
	t.Parallel()
	for _, cond := range []string{"not-acceptable", "bad-request"} {
		t.Run(cond, func(t *testing.T) {
			c, peer, d, ch, log := roomClient(t)
			startRoomPinger(c, time.Hour, 5*time.Second)
			joinRoom(t, c, peer, d, ch)
			c.pingRoom(testRoom)
			replyIQ(t, peer, readIQ(t, d, "urn:xmpp:ping"), "error", stanzaErr("cancel", cond))
			q := readIQ(t, d, "http://jabber.org/protocol/disco#info")
			if !strings.Contains(log.String(), "event=room_ping_rejoin") {
				t.Fatalf("no room_ping_rejoin line:\n%s", log)
			}
			replyIQ(t, peer, q, "result", roomInfo())
			readEl(t, d, "presence")
			writeRaw(t, peer, selfPres)
			if j := nextEvent[RoomJoined](t, ch); !j.Rejoin {
				t.Fatalf("got %+v, want Rejoin", j)
			}
		})
	}
}

func TestXEP0410_3_2_TimeoutNoDecision(t *testing.T) {
	t.Parallel()
	c, peer, d, ch, log := roomClient(t)
	startRoomPinger(c, time.Hour, 50*time.Millisecond)
	joinRoom(t, c, peer, d, ch)
	c.pingRoom(testRoom)
	readIQ(t, d, "urn:xmpp:ping")
	waitLog(t, log, "result=no_decision", 1)
	for i, cond := range []string{"remote-server-not-found", "remote-server-timeout"} {
		c.pingRoom(testRoom)
		replyIQ(t, peer, readIQ(t, d, "urn:xmpp:ping"), "error", stanzaErr("cancel", cond))
		waitLog(t, log, "result=no_decision", i+2)
	}
	if rs := c.Rooms(); rs[0].State != RoomStateJoined || strings.Contains(log.String(), "room_ping_rejoin") {
		t.Fatalf("rooms %+v, want joined and no rejoin", rs)
	}
}

func TestXEP0410_3_2_ReflectedPingAnswered(t *testing.T) {
	t.Parallel()
	c, _ := handlerClient(t)
	out := feedOut(t, c, `<iq xmlns="jabber:client" type="get" id="p1" from="`+testRoom+`/alice" to="alice@example.net/phone"><ping xmlns="urn:xmpp:ping"/></iq>`)
	if !strings.Contains(out, `type="result"`) || !strings.Contains(out, `id="p1"`) {
		t.Fatalf("reply %s, want a result", out)
	}
}

func TestXEP0410_4_PingAfterResume(t *testing.T) {
	t.Parallel()
	srv := newSMServer(t)
	c, ch := smRoomClient(t, srv)
	waitFor(t, "chat init ok", func() bool {
		c.mu.Lock()
		defer c.mu.Unlock()
		return c.chatInitOK
	})
	srv.drop()
	evs := waitConnected(t, ch)
	if sc := evs[len(evs)-1].(StateChanged); !sc.Resumed {
		t.Fatalf("got %+v, want Resumed", sc)
	}
	for {
		els := srv.until(t, "iq")
		iq := els[len(els)-1]
		if attrOf(iq, "to") == testRoom+"/alice" {
			break
		}
	}
}

func TestXEP0410_4_NoPingWhileJoining(t *testing.T) {
	t.Parallel()
	c, peer, d, _, log := roomClient(t)
	startRoomPinger(c, 10*time.Millisecond, 5*time.Second)
	res, _ := joinStart(t, c, peer, d, JoinOptions{})
	c.pingRoom(testRoom)
	time.Sleep(100 * time.Millisecond)
	if strings.Contains(log.String(), "event=room_ping ") {
		t.Fatalf("ping while joining:\n%s", log)
	}
	writeRaw(t, peer, selfPres)
	if _, err := wait(t, res); err != nil {
		t.Fatal(err)
	}
	readIQ(t, d, "urn:xmpp:ping")
}

func TestInvalidArgument_Room(t *testing.T) {
	t.Parallel()
	c, peer, d := servedClient(t, testConfig())
	ctx := context.Background()
	badRoom := "example.net"
	badTo := "@example.net"
	longNick := strings.Repeat("n", 1024)
	cases := []struct {
		name string
		call func() error
	}{
		{"JoinRoom bad room", func() error {
			_, err := c.JoinRoom(ctx, badRoom, "alice", JoinOptions{})
			return err
		}},
		{"JoinRoom empty nick", func() error {
			_, err := c.JoinRoom(ctx, testRoom, "", JoinOptions{})
			return err
		}},
		{"JoinRoom long nick", func() error {
			_, err := c.JoinRoom(ctx, testRoom, longNick, JoinOptions{})
			return err
		}},
		{"SendRoomMessage bad room", func() error {
			_, err := c.SendRoomMessage(ctx, badRoom, "hi", nil)
			return err
		}},
		{"SetRoomSubject bad room", func() error {
			return c.SetRoomSubject(ctx, badRoom, "topic")
		}},
		{"LeaveRoom bad room", func() error {
			return c.LeaveRoom(ctx, badRoom, "")
		}},
		{"Occupants bad room", func() error {
			_, err := c.Occupants(badRoom)
			return err
		}},
		{"InviteToRoom bad room", func() error {
			return c.InviteToRoom(ctx, badRoom, "bob@example.net", "")
		}},
		{"InviteToRoom bad to", func() error {
			return c.InviteToRoom(ctx, testRoom, badTo, "")
		}},
		{"DeclineInvite bad room", func() error {
			return c.DeclineInvite(ctx, badRoom, "bob@example.net", "")
		}},
		{"DeclineInvite bad inviter", func() error {
			return c.DeclineInvite(ctx, testRoom, badTo, "")
		}},
		{"DismissInvite bad room", func() error { return c.DismissInvite(badRoom) }},
		{"RoomMembers bad room", func() error {
			_, err := c.RoomMembers(badRoom)
			return err
		}},
		{"FetchHistory bad With", func() error {
			_, err := c.FetchHistory(HistoryQuery{With: badRoom})
			return err
		}},
		{"FetchHistory Max -1", func() error {
			_, err := c.FetchHistory(HistoryQuery{With: testRoom, Max: -1})
			return err
		}},
	}
	for _, tc := range cases {
		if err := tc.call(); !errors.Is(err, ErrInvalidArgument) {
			t.Errorf("%s: err = %v, want ErrInvalidArgument", tc.name, err)
		}
	}
	noStanza(t, peer, d)
}

func TestXEP0421_4_1_SentByOwnOccupantID(t *testing.T) {
	t.Parallel()
	occTag := func(id string) string {
		if id == "" {
			return ""
		}
		return `<occupant-id xmlns="urn:xmpp:occupant-id:0" id="` + id + `"/>`
	}

	join := func(t *testing.T, self string, features ...string) (*Client, net.Conn, *xml.Decoder, <-chan Event) {
		c, peer, d, ch, _ := roomClient(t)
		res, _ := joinStart(t, c, peer, d, JoinOptions{}, features...)
		pres := selfPres
		if self != "" {
			pres = occPres("alice", "", mucItem("member", "participant", 110), self)
		}
		writeRaw(t, peer, pres)
		if _, err := wait(t, res); err != nil {
			t.Fatal(err)
		}
		nextEvent[RoomJoined](t, ch)
		return c, peer, d, ch
	}
	for _, tc := range []struct {
		features  []string
		self, tag string
		want      bool
	}{
		{[]string{nsOccupantID}, "me1", "me1", true},
		{[]string{nsOccupantID}, "me1", "occ-bob", false},
		{[]string{nsOccupantID}, "", "", false},
		{nil, "me1", "me1", false},
	} {
		_, peer, _, ch := join(t, tc.self, tc.features...)
		writeRaw(t, peer, roomMsg("alice-tablet", "m1", `<body>hi</body>`+occTag(tc.tag)))
		if m := eventOf[MessageReceived](t, ch, nil); m.Sent != tc.want {
			t.Fatalf("features %v, self %q, tag %q: Sent %v, want %v", tc.features, tc.self, tc.tag, m.Sent, tc.want)
		}
	}

	_, peer, d, ch := join(t, "me1", nsOccupantID)
	writeRaw(t, peer, roomMsg("", "s1", `<x xmlns="http://jabber.org/protocol/muc#user"><status code="104"/></x>`))
	nextEvent[RoomConfigChanged](t, ch)
	replyIQ(t, peer, readIQ(t, d, "http://jabber.org/protocol/disco#info"), "result", roomInfo())
	eventOf[RoomInfoChanged](t, ch, nil)
	writeRaw(t, peer, roomMsg("mallory", "m2", `<body>hi</body>`+occTag("me1")))
	if m := eventOf[MessageReceived](t, ch, nil); m.Sent {
		t.Fatalf("feature dropped: got Sent for a copy of our id")
	}
}

func TestXEP0045_7_2_2_InHoldAfterJoined(t *testing.T) {
	t.Parallel()
	c, peer, d, ch, _ := roomClient(t)
	res, _ := joinStart(t, c, peer, d, JoinOptions{})
	writeRaw(t, peer, roomMsg("bob", "m1", `<body>one</body>`))
	writeRaw(t, peer, roomMsg("bob", "m2", `<body>two</body>`))
	writeRaw(t, peer, selfPres)
	if _, err := wait(t, res); err != nil {
		t.Fatal(err)
	}
	nextEvent[RoomJoined](t, ch)
	writeRaw(t, peer, roomMsg("bob", "m3", `<body>three</body>`))
	for _, want := range []string{"m1", "m2", "m3"} {
		if m := nextEvent[MessageReceived](t, ch); m.ID != want {
			t.Fatalf("got %+v, want id %s", m, want)
		}
	}
}

func TestXEP0425_3_1_InHoldModeration(t *testing.T) {
	t.Parallel()
	c, peer, d, ch, _ := roomClient(t)
	res, _ := joinStart(t, c, peer, d, JoinOptions{}, nsSID, nsOccupantID)
	retract := `<retract id="stanza-id-1" xmlns="urn:xmpp:message-retract:1">` +
		`<moderated by="` + testRoom + `/macbeth" xmlns="urn:xmpp:message-moderate:1">` +
		`<occupant-id xmlns="urn:xmpp:occupant-id:0" id="dd72603deec90a38ba552f7c68cbcc61bca202cd"/>` +
		`</moderated><reason>This message contains inappropriate content for this forum</reason></retract>`
	writeRaw(t, peer, roomMsg("", "retraction-id-1", retract+roomSID("sid-1")))
	writeRaw(t, peer, selfPres)
	if _, err := wait(t, res); err != nil {
		t.Fatal(err)
	}
	nextEvent[RoomJoined](t, ch)
	m := nextEvent[MessageModerated](t, ch)
	want := MessageModerated{
		ID: "retraction-id-1", Room: testRoom, Target: "stanza-id-1",
		By: testRoom + "/macbeth", ByOccupantID: "dd72603deec90a38ba552f7c68cbcc61bca202cd",
		Reason:   "This message contains inappropriate content for this forum",
		StanzaID: "sid-1",
	}
	if m != want {
		t.Fatalf("got %+v, want %+v", m, want)
	}
	noEvent(t, ch)
}

func TestXEP0045_7_2_2_InHoldCapOldest(t *testing.T) {
	t.Parallel()
	c, peer, d, ch, log := roomClient(t)
	res, _ := joinStart(t, c, peer, d, JoinOptions{})
	for i := 0; i <= 500; i++ {
		id := "m" + strconv.Itoa(i)
		writeRaw(t, peer, roomMsg("bob", id, `<body>`+id+`</body>`))
	}
	writeRaw(t, peer, selfPres)
	if _, err := wait(t, res); err != nil {
		t.Fatal(err)
	}
	nextEvent[RoomJoined](t, ch)
	for i := 1; i <= 500; i++ {
		want := "m" + strconv.Itoa(i)
		if m := nextEvent[MessageReceived](t, ch); m.ID != want {
			t.Fatalf("got id %s, want %s", m.ID, want)
		}
	}
	waitLog(t, log, "event=room_in_hold_replayed room="+testRoom+" n=500 cut=1", 1)
}

func TestXEP0045_7_2_5_InHoldJoinFailDrops(t *testing.T) {
	t.Parallel()
	c, peer, d, ch, log := roomClient(t)
	res, _ := joinStart(t, c, peer, d, JoinOptions{})
	writeRaw(t, peer, roomMsg("bob", "m1", `<body>hi</body>`))
	writeRaw(t, peer, `<presence xmlns="jabber:client" from="`+testRoom+`/alice" type="error">`+
		`<x xmlns="http://jabber.org/protocol/muc"/>`+stanzaErr("cancel", "conflict")+`</presence>`)
	var se *StanzaError
	if _, err := wait(t, res); !errors.As(err, &se) || se.Condition != "conflict" {
		t.Fatalf("got %v, want a StanzaError conflict", err)
	}
	waitLog(t, log, "event=room_in_hold_dropped room="+testRoom+" n=1 cut=0 reason=join_failed", 1)
	noEvent(t, ch)
}

func TestXEP0045_10_1_2_InHoldNewRoom(t *testing.T) {
	t.Parallel()
	c, peer, d, ch, _ := roomClient(t)
	res := async(func() (Room, error) { return c.JoinRoom(context.Background(), testRoom, "alice", JoinOptions{}) })
	q := readIQ(t, d, "http://jabber.org/protocol/disco#info")
	replyIQ(t, peer, q, "error", stanzaErr("cancel", "item-not-found"))
	readEl(t, d, "presence")
	writeRaw(t, peer, roomMsg("bob", "m1", `<body>one</body>`))
	writeRaw(t, peer, roomPres("alice", "", mucItem("owner", "moderator", 110, 201)))
	iq := readIQ(t, d, `http://jabber.org/protocol/muc#owner`)
	replyIQ(t, peer, iq, "result", "")
	replyIQ(t, peer, readIQ(t, d, "http://jabber.org/protocol/disco#info"), "result", roomInfo(nsSID))
	if _, err := wait(t, res); err != nil {
		t.Fatal(err)
	}
	nextEvent[RoomJoined](t, ch)
	writeRaw(t, peer, roomMsg("bob", "m2", `<body>two</body>`))
	for _, want := range []string{"m1", "m2"} {
		if m := nextEvent[MessageReceived](t, ch); m.ID != want {
			t.Fatalf("got %+v, want id %s", m, want)
		}
	}
}
