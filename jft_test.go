// SPDX-License-Identifier: AGPL-3.0-only

package bisat

import (
	"context"
	"encoding/base64"
	"encoding/xml"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/confund0/siproxygo-lib/internal/jingle"
	"github.com/confund0/siproxygo-lib/internal/xmpp/jid"
	"github.com/confund0/siproxygo-lib/internal/xmpp/stanza"
)

var fileHashBytes = []byte("0123456789abcdef0123456789abcdef")

func fileOfferJingle(sid, ibbSID string, block int) *jingle.Jingle {
	return &jingle.Jingle{
		Action:    jingle.ActionSessionInitiate,
		Initiator: callPeerJID,
		SID:       sid,
		Contents: []jingle.Content{{
			Creator: "initiator",
			Name:    "a-file-offer",
			Senders: jingle.SendersInitiator,
			FileDesc: &jingle.FileDescription{File: jingle.File{
				Name:         "vacation.jpg",
				Size:         "204800",
				MediaTypeAlt: "image/jpeg",
				Date:         "2026-01-02T15:04:05Z",
				Hashes:       []jingle.Hash{{Algo: "sha-256", Value: base64.StdEncoding.EncodeToString(fileHashBytes)}},
			}},
			IBB: &jingle.IBBTransport{SID: ibbSID, BlockSize: block},
		}},
	}
}

func peerSetFrom(t *testing.T, id, from string, j *jingle.Jingle) string {
	t.Helper()
	b, err := xml.Marshal(j)
	if err != nil {
		t.Fatal(err)
	}
	return `<iq xmlns="jabber:client" type="set" id="` + id + `" from="` + from + `" to="alice@example.net/phone">` + string(b) + `</iq>`
}

func TestXEP0234_5_FileBaseName(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		raw  string
		want string
	}{
		{"long_valid_utf8_cut", strings.Repeat("a", 253) + "€", strings.Repeat("a", 253)},
		{"backslash_path", "a\\b", "b"},
		{"nul", "a\x00b", "ab"},
		{"control_chars", "\x01\x02name\x03", "name"},
		{"dotdot", "..", "file"},
		{"dot", ".", "file"},
		{"rlo", "evil\u202egnp.exe", "evilgnp.exe"},
		{"line_separator", "a\u2028b", "ab"},
		{"slash_path", "../../x/evil.txt", "evil.txt"},
		{"invalid_utf8", "a\xffb", "a�b"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			if got := fileBaseName(c.raw); got != c.want {
				t.Errorf("fileBaseName(%q) = %q, want %q", c.raw, got, c.want)
			}
			if !utf8.ValidString(fileBaseName(c.raw)) {
				t.Errorf("fileBaseName(%q) is not valid UTF-8", c.raw)
			}
			if len(fileBaseName(c.raw)) > 255 {
				t.Errorf("fileBaseName(%q) is %d bytes, want <= 255", c.raw, len(fileBaseName(c.raw)))
			}
		})
	}
}

func TestXEP0234_6_1_OfferIn(t *testing.T) {
	t.Parallel()
	p := newCallPeer(t)

	sid1 := "offer-1"
	p.write(peerSet(t, "fi1", fileOfferJingle(sid1, "ibb-1", 8192)))
	p.result("fi1")
	ev := nextEvent[FileOffer](t, p.ch)
	wantDate, err := time.Parse(time.RFC3339Nano, "2026-01-02T15:04:05Z")
	if err != nil {
		t.Fatal(err)
	}
	want := FileOffer{
		SID: sid1, From: callPeerJID, Name: "vacation.jpg", Size: 204800,
		MediaType: "image/jpeg", Date: wantDate,
		Hashes: map[string][]byte{"sha-256": fileHashBytes},
	}
	if ev.SID != want.SID || ev.From != want.From || ev.Name != want.Name || ev.Size != want.Size ||
		ev.MediaType != want.MediaType || !ev.Date.Equal(want.Date) || ev.Desc != "" ||
		len(ev.Hashes) != 1 || string(ev.Hashes["sha-256"]) != string(fileHashBytes) {
		t.Fatalf("got %+v, want %+v", ev, want)
	}
	if k := eventKey(ev); k != (Key{Kind: KeyJID, JID: "bob@example.net"}) {
		t.Fatalf("got key %+v, want KeyJID bob@example.net", k)
	}

	sid2 := "offer-2"
	j2 := fileOfferJingle(sid2, "ibb-2", 8192)
	j2.Contents[0].FileDesc.File.Name = "../../x/evil.txt"
	j2.Contents[0].FileDesc.File.Date = "2026-03-04T10:00:00Z"
	j2.Contents[0].FileDesc.File.Hashes = []jingle.Hash{
		{Algo: "sha-256", Value: base64.StdEncoding.EncodeToString(fileHashBytes)},
		{Algo: "sha-9000", Value: "zz"},
		{Algo: "sha-512", Value: "not base64!!"},
	}
	p.write(peerSet(t, "fi2", j2))
	p.result("fi2")
	ev2 := nextEvent[FileOffer](t, p.ch)
	if ev2.Name != "evil.txt" {
		t.Fatalf("got name %q, want evil.txt", ev2.Name)
	}
	if len(ev2.Hashes) != 1 || string(ev2.Hashes["sha-256"]) != string(fileHashBytes) {
		t.Fatalf("got hashes %v, want only sha-256", ev2.Hashes)
	}
	if ev2.Date.IsZero() {
		t.Fatal("want a parsed date")
	}
}

func TestXEP0234_6_1_OfferRefused(t *testing.T) {
	t.Parallel()
	p := newCallPeer(t)

	base := func(mutate func(j *jingle.Jingle)) func(id, sid string) string {
		return func(id, sid string) string {
			j := fileOfferJingle(sid, "ibb-x", 8192)
			mutate(j)
			return peerSet(t, id, j)
		}
	}
	type tc struct {
		name   string
		raw    func(id, sid string) string
		reason CallReason
		detail xml.Name
	}
	cases := []tc{
		{"jet", base(func(j *jingle.Jingle) { j.Contents[0].Security = &jingle.Security{} }), ReasonSecurityError, xml.Name{}},
		{"senders_responder", base(func(j *jingle.Jingle) { j.Contents[0].Senders = jingle.SendersResponder }),
			ReasonFailedApplication, xml.Name{Space: jingle.NSFileErrors, Local: "file-not-available"}},
		{"senders_both", base(func(j *jingle.Jingle) { j.Contents[0].Senders = jingle.SendersBoth }), ReasonFailedApplication, xml.Name{}},
		{"two_contents", base(func(j *jingle.Jingle) { j.Contents = append(j.Contents, j.Contents[0]) }), ReasonFailedApplication, xml.Name{}},
		{"s5b_only", func(id, sid string) string {
			inner := `<content creator="initiator" name="a-file-offer">` +
				`<description xmlns="urn:xmpp:jingle:apps:file-transfer:5"><file><name>x.txt</name><size>10</size></file></description>` +
				`<transport xmlns="http://jabber.org/protocol/bytestreams" sid="s5b1" mode="tcp"/></content>`
			return jingleIQ(id, sid, jingle.ActionSessionInitiate, inner)
		}, ReasonUnsupportedTransports, xml.Name{}},
		{"size_zero", base(func(j *jingle.Jingle) { j.Contents[0].FileDesc.File.Size = "0" }), ReasonFailedApplication, xml.Name{}},
		{"size_negative", base(func(j *jingle.Jingle) { j.Contents[0].FileDesc.File.Size = "-5" }), ReasonFailedApplication, xml.Name{}},
		{"size_not_number", base(func(j *jingle.Jingle) { j.Contents[0].FileDesc.File.Size = "12a" }), ReasonFailedApplication, xml.Name{}},
		{"size_overflow", base(func(j *jingle.Jingle) { j.Contents[0].FileDesc.File.Size = "99999999999999999999" }), ReasonFailedApplication, xml.Name{}},
		{"range_offset", base(func(j *jingle.Jingle) { j.Contents[0].FileDesc.File.Range = &jingle.Range{Offset: "10"} }), ReasonFailedApplication, xml.Name{}},
		{"range_length", base(func(j *jingle.Jingle) { j.Contents[0].FileDesc.File.Range = &jingle.Range{Length: "10"} }), ReasonFailedApplication, xml.Name{}},
		{"no_name", base(func(j *jingle.Jingle) { j.Contents[0].FileDesc.File.Name = "" }), ReasonFailedApplication, xml.Name{}},
		{"block_too_small", base(func(j *jingle.Jingle) { j.Contents[0].IBB.BlockSize = 256 }), ReasonFailedApplication, xml.Name{}},
		{"ibb_no_sid", base(func(j *jingle.Jingle) { j.Contents[0].IBB.SID = "" }), ReasonFailedApplication, xml.Name{}},
	}
	for i, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			sid := fmt.Sprintf("refuse-%d", i)
			id := fmt.Sprintf("rf%d", i)
			p.write(c.raw(id, sid))
			p.result(id)
			term := p.readJingle(jingle.ActionSessionTerminate)
			if term.To != callPeerJID || term.Jingle.SID != sid || term.Jingle.Reason == nil || term.Jingle.Reason.Condition != string(c.reason) {
				t.Fatalf("terminate %+v, want sid %s reason %s", term.Jingle, sid, c.reason)
			}
			if term.Jingle.Reason.Detail != c.detail {
				t.Fatalf("got detail %+v, want %+v", term.Jingle.Reason.Detail, c.detail)
			}
			noEvent(t, p.ch)
		})
	}

	room := "room@conference.example.net"
	p.c.roomsMu.Lock()
	p.c.rooms[room] = &mucRoom{jid: jid.MustParse(room), nick: "alice", state: RoomStateJoined,
		occupants: map[string]Occupant{}, done: make(chan struct{})}
	p.c.roomsMu.Unlock()
	roomOccupant := room + "/bob"
	p.write(peerSetFrom(t, "rfroom", roomOccupant, fileOfferJingle("refuse-room", "ibb-r", 8192)))
	p.result("rfroom")
	term := p.readJingle(jingle.ActionSessionTerminate)
	if term.To != roomOccupant || term.Jingle.Reason == nil || term.Jingle.Reason.Condition != string(ReasonDecline) {
		t.Fatalf("terminate %+v, want decline to %s", term.Jingle, roomOccupant)
	}
	noEvent(t, p.ch)

	t.Run("ibb_sid_taken", func(t *testing.T) {
		p.write(peerSet(t, "taken-i1", fileOfferJingle("taken-1", "ibb-taken", 8192)))
		p.result("taken-i1")
		nextEvent[FileOffer](t, p.ch)
		p.write(peerSet(t, "taken-i2", fileOfferJingle("taken-2", "ibb-taken", 8192)))
		p.result("taken-i2")
		term := p.readJingle(jingle.ActionSessionTerminate)
		if term.Jingle.SID != "taken-2" || term.Jingle.Reason == nil || term.Jingle.Reason.Condition != string(ReasonFailedApplication) {
			t.Fatalf("got %+v, want failed-application for taken-2", term.Jingle)
		}
		noEvent(t, p.ch)
		if err := p.c.RejectFile("taken-1", ""); err != nil {
			t.Fatal(err)
		}
		p.readJingle(jingle.ActionSessionTerminate)
	})

	t.Run("cap", func(t *testing.T) {
		var sids []string
		for i := range maxOffersPerJID {
			sid := fmt.Sprintf("cap-%d", i)
			sids = append(sids, sid)
			id := "cap-i" + sid
			p.write(peerSet(t, id, fileOfferJingle(sid, "ibb-"+sid, 8192)))
			p.result(id)
			nextEvent[FileOffer](t, p.ch)
		}
		over := "cap-over"
		p.write(peerSet(t, "cap-iover", fileOfferJingle(over, "ibb-over", 8192)))
		p.result("cap-iover")
		term := p.readJingle(jingle.ActionSessionTerminate)
		if term.Jingle.SID != over || term.Jingle.Reason == nil || term.Jingle.Reason.Condition != string(ReasonBusy) {
			t.Fatalf("got %+v, want busy for %s", term.Jingle, over)
		}
		noEvent(t, p.ch)
		for _, sid := range sids {
			if err := p.c.RejectFile(sid, ""); err != nil {
				t.Fatal(err)
			}
			p.readJingle(jingle.ActionSessionTerminate)
		}
	})

	t.Run("cap_total", func(t *testing.T) {
		n := 0
		for j := 0; n < maxOffers; j++ {
			from := fmt.Sprintf("stranger%d@example.net/res", j)
			for i := 0; i < maxOffersPerJID && n < maxOffers; i++ {
				sid := fmt.Sprintf("tot-%d-%d", j, i)
				id := "tot-i-" + sid
				p.write(peerSetFrom(t, id, from, fileOfferJingle(sid, "ibb-"+sid, 8192)))
				p.result(id)
				nextEvent[FileOffer](t, p.ch)
				n++
			}
		}
		over, fromOver := "tot-over", "stranger-over@example.net/res"
		p.write(peerSetFrom(t, "tot-iover", fromOver, fileOfferJingle(over, "ibb-over", 8192)))
		p.result("tot-iover")
		term := p.readJingle(jingle.ActionSessionTerminate)
		if term.Jingle.SID != over || term.Jingle.Reason == nil || term.Jingle.Reason.Condition != string(ReasonBusy) {
			t.Fatalf("got %+v, want busy for %s", term.Jingle, over)
		}
		noEvent(t, p.ch)
	})
}

func TestXEP0234_6_5_PeerWithdraws(t *testing.T) {
	t.Parallel()
	p := newCallPeer(t)

	sid := "withdraw-1"
	p.write(peerSet(t, "w1", fileOfferJingle(sid, "ibb-w1", 8192)))
	p.result("w1")
	nextEvent[FileOffer](t, p.ch)

	term := &jingle.Jingle{Action: jingle.ActionSessionTerminate, SID: sid,
		Reason: &jingle.Reason{Condition: "cancel", Text: "no longer needed"}}
	p.write(peerSet(t, "w2", term))
	p.result("w2")
	ev := nextEvent[FileOfferEnded](t, p.ch)
	if ev.SID != sid || ev.From != callPeerJID || ev.Reason != ReasonCancel || ev.Text != "no longer needed" {
		t.Fatalf("got %+v, want FileOfferEnded %s cancel with text", ev, sid)
	}

	if err := p.c.RejectFile(sid, ""); !errors.Is(err, ErrNotFound) {
		t.Fatalf("RejectFile after withdraw: %v, want ErrNotFound", err)
	}

	p.write(peerSet(t, "w3", fileOfferJingle(sid, "ibb-w3", 8192)))
	_, cond := p.readReply("w3")
	if cond != string(stanza.ItemNotFound) {
		t.Fatalf("got %q, want %s (unknown-session)", cond, stanza.ItemNotFound)
	}
	noEvent(t, p.ch)

	sid2 := "withdraw-2"
	p.write(peerSet(t, "w4", fileOfferJingle(sid2, "ibb-w4", 8192)))
	p.result("w4")
	nextEvent[FileOffer](t, p.ch)
	p.write(peerSet(t, "w5", &jingle.Jingle{Action: jingle.ActionTransportInfo, SID: sid2}))
	_, cond2 := p.readReply("w5")
	if cond2 != string(stanza.UnexpectedRequest) {
		t.Fatalf("got %q, want %s (out-of-order)", cond2, stanza.UnexpectedRequest)
	}
	noEvent(t, p.ch)
}

func TestXEP0234_6_6_RejectFile(t *testing.T) {
	t.Parallel()
	p := newCallPeer(t)

	sid := "reject-1"
	p.write(peerSet(t, "rj1", fileOfferJingle(sid, "ibb-rj", 8192)))
	p.result("rj1")
	nextEvent[FileOffer](t, p.ch)

	if err := p.c.RejectFile(sid, "bad-reason"); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("RejectFile bad reason: %v, want ErrInvalidArgument", err)
	}
	if err := p.c.RejectFile(sid, ""); err != nil {
		t.Fatal(err)
	}
	term := p.readJingle(jingle.ActionSessionTerminate)
	if term.To != callPeerJID || term.Jingle.SID != sid || term.Jingle.Reason == nil || term.Jingle.Reason.Condition != string(ReasonDecline) {
		t.Fatalf("got %+v, want decline to %s", term.Jingle, callPeerJID)
	}
	noEvent(t, p.ch)

	p.write(peerSet(t, "rj2", fileOfferJingle(sid, "ibb-rj2", 8192)))
	_, cond := p.readReply("rj2")
	if cond != string(stanza.ItemNotFound) {
		t.Fatalf("got %q, want %s (unknown-session)", cond, stanza.ItemNotFound)
	}
	noEvent(t, p.ch)
}

func TestXEP0234_6_6_RejectFile_NotConnected(t *testing.T) {
	t.Parallel()
	c, err := New(testConfig())
	if err != nil {
		t.Fatal(err)
	}
	sid := "reject-not-connected"
	c.mu.Lock()
	c.xfers = map[string]*xfer{sid: {sid: sid, peer: jid.MustParse(callPeerJID)}}
	c.mu.Unlock()
	if err := c.RejectFile(sid, ""); !errors.Is(err, ErrNotConnected) {
		t.Fatalf("RejectFile with no session: %v, want ErrNotConnected", err)
	}
}

func TestXEP0234_6_1_PendingFileOffer(t *testing.T) {
	t.Parallel()
	p := newCallPeer(t)

	sid, ibbSID := "pending-1", "ibb-pending1"
	p.write(peerSet(t, "pf1", fileOfferJingle(sid, ibbSID, 8192)))
	p.result("pf1")
	nextEvent[FileOffer](t, p.ch)

	ev, ok := p.c.PendingFileOffer(sid)
	if !ok || ev.SID != sid || ev.Size != 204800 || len(ev.Hashes["sha-256"]) == 0 {
		t.Fatalf("got %+v, %v, want the pending offer", ev, ok)
	}
	delete(ev.Hashes, "sha-256")
	if ev, _ := p.c.PendingFileOffer(sid); len(ev.Hashes["sha-256"]) == 0 {
		t.Fatalf("got %+v, want the hash still there", ev)
	}

	go func() { p.c.ReceiveFile(context.Background(), sid, &syncBuf{}, 0) }()
	p.readJingle(jingle.ActionSessionAccept)

	if _, ok := p.c.PendingFileOffer(sid); ok {
		t.Fatal("want false once ReceiveFile took the offer")
	}
	if _, ok := p.c.PendingFileOffer("no-such-sid"); ok {
		t.Fatal("want false for an unknown sid")
	}
	sendFileAsync(p.c, t.Context(), callPeerJID, FileSend{Name: "a.txt", Size: 1}, "x")
	out := p.readJingle(jingle.ActionSessionInitiate).Jingle.SID
	if _, ok := p.c.PendingFileOffer(out); ok {
		t.Fatal("want false for our own offer")
	}
}

func TestXEP0234_6_1_SidCollisionWithCall(t *testing.T) {
	t.Parallel()
	p := newCallPeer(t)

	sid := p.incoming("audio")
	p.write(peerSet(t, "coll1", fileOfferJingle(sid, "ibb-coll", 8192)))
	_, cond := p.readReply("coll1")
	if cond != string(stanza.ItemNotFound) {
		t.Fatalf("got %q, want %s (unknown-session)", cond, stanza.ItemNotFound)
	}
	noEvent(t, p.ch)

	if err := p.c.AcceptCall(sid); err != nil {
		t.Fatalf("AcceptCall after the collision: %v", err)
	}
	p.readJMI("proceed")
}

func TestXEP0234_6_1_OfferDroppedBeforeEmit(t *testing.T) {
	t.Parallel()
	p := newCallPeer(t)

	sid := "offer-race"
	p.c.mu.Lock()
	if se := p.c.jingleSet(jid.MustParse(callPeerJID), fileOfferJingle(sid, "ibb-race", 8192)); se != nil {
		p.c.mu.Unlock()
		t.Fatalf("jingleSet: %+v", se)
	}
	delete(p.c.xfers, sid)
	p.c.mu.Unlock()
	p.c.callAfterReply()
	noEvent(t, p.ch)
}

func TestXEP0234_6_1_EndXfersResendUnknown(t *testing.T) {
	t.Parallel()
	p := newCallPeer(t)

	sid := "end-mark"
	p.write(peerSet(t, "em1", fileOfferJingle(sid, "ibb-em", 8192)))
	p.result("em1")
	nextEvent[FileOffer](t, p.ch)

	p.c.mu.Lock()
	p.c.endXfers(ReasonConnectivityError)
	p.c.mu.Unlock()
	nextEvent[FileOfferEnded](t, p.ch)

	p.write(peerSet(t, "em2", fileOfferJingle(sid, "ibb-em2", 8192)))
	_, cond := p.readReply("em2")
	if cond != string(stanza.ItemNotFound) {
		t.Fatalf("got %q, want %s (unknown-session)", cond, stanza.ItemNotFound)
	}
	noEvent(t, p.ch)
}

func TestXEP0234_6_1_NewSessionEndsOffers(t *testing.T) {
	srv := newSMServer(t)
	c, ch := smClient(t, testConfig(), srv)
	smConnect(t, c, srv)
	waitConnected(t, ch)

	sid1 := "offer-resume"
	srv.toClient(t, peerSet(t, "ini-1", fileOfferJingle(sid1, "ibb-1", 8192)))
	eventOf[FileOffer](t, ch, func(e FileOffer) bool { return e.SID == sid1 })

	srv.drop()
	if evs := waitConnected(t, ch); !evs[len(evs)-1].(StateChanged).Resumed {
		t.Fatal("want a resumed session")
	}
	if err := c.RejectFile(sid1, ""); err != nil {
		t.Fatalf("RejectFile after a resume: %v", err)
	}

	sid2 := "offer-new-session"
	srv.toClient(t, peerSet(t, "ini-2", fileOfferJingle(sid2, "ibb-2", 8192)))
	eventOf[FileOffer](t, ch, func(e FileOffer) bool { return e.SID == sid2 })

	srv.mu.Lock()
	srv.failResume = true
	srv.mu.Unlock()
	srv.drop()
	evs := waitConnected(t, ch)
	if evs[len(evs)-1].(StateChanged).Resumed {
		t.Fatal("want a new session")
	}
	isEnd := func(e FileOfferEnded) bool { return e.SID == sid2 }
	var fe FileOfferEnded
	if i := slices.IndexFunc(evs, func(e Event) bool { fo, ok := e.(FileOfferEnded); return ok && isEnd(fo) }); i >= 0 {
		fe = evs[i].(FileOfferEnded)
	} else {
		fe = eventOf(t, ch, isEnd)
	}
	if fe.Reason != ReasonConnectivityError {
		t.Fatalf("got %+v, want FileOfferEnded connectivity-error", fe)
	}
	if err := c.RejectFile(sid2, ""); !errors.Is(err, ErrNotFound) {
		t.Fatalf("RejectFile after a new session: %v, want ErrNotFound", err)
	}
}
