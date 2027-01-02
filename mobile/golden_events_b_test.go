// SPDX-License-Identifier: AGPL-3.0-only

package mobile

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"

	"github.com/confund0/siproxygo-lib"
)

func init() {
	goldenSets = append(goldenSets, eventSamplesB)
}

var goldenDiscoInfo = bisat.DiscoInfo{
	Identities: []bisat.DiscoIdentity{{Category: "conference", Type: "text", Name: "Room", Lang: "en"}},
	Features:   []string{"http://jabber.org/protocol/muc"},
	Forms: []bisat.DiscoForm{{
		Type:   "http://jabber.org/protocol/muc#roominfo",
		Fields: map[string][]string{"muc#roominfo_occupants": {"5"}},
	}},
}

var goldenOccupant = bisat.Occupant{
	Nick: "bob", JID: "bob@localhost/phone", Affiliation: "member", Role: "participant",
	Show: "chat", Status: "here", Self: true, OccupantID: "occ1",
}
var goldenOccupantMin = bisat.Occupant{
	Nick: "bob", Affiliation: "member", Role: "participant", Show: "chat", Status: "here", Self: true,
}

func eventSamplesB(t *testing.T) []golden {
	t.Helper()
	var out []golden

	out = append(out, eventGolden(t, bisat.AvatarChanged{
		JID: "room@conference.localhost/bob", Hash: "abcdef0123456789", Type: "image/png", Source: "vcard", Room: true,
	}))
	out = append(out, eventGoldenMin(t, bisat.AvatarChanged{
		JID: "room@conference.localhost/bob", Hash: "abcdef0123456789", Source: "vcard", Room: true,
	}))

	out = append(out, eventGolden(t, bisat.BlocklistReceived{JIDs: []string{"carol@localhost"}}))

	out = append(out, eventGolden(t, bisat.BlocklistChanged{
		JIDs: []string{"carol@localhost"}, Blocked: true, All: true,
	}))

	out = append(out, eventGolden(t, bisat.BookmarkChanged{
		Bookmark: bisat.Bookmark{
			JID: "room@conference.localhost", Name: "Team Room", Nick: "alice", Password: "secret",
			Autojoin: true, Groups: []string{"friends"}, Extensions: "<x/>",
		},
		Removed: true, All: true,
	}))
	out = append(out, eventGoldenMin(t, bisat.BookmarkChanged{
		Bookmark: bisat.Bookmark{JID: "room@conference.localhost", Autojoin: true},
		Removed:  true, All: true,
	}))

	out = append(out, eventGolden(t, bisat.NickChanged{JID: "bob@localhost", Nick: "bob", Source: "pep"}))

	out = append(out, eventGolden(t, bisat.DevicesChanged{
		JID: "bob@localhost",
		Devices: []bisat.Device{{
			ID: 7, Fingerprint: "ab12cd34", Trust: bisat.TrustVerified, Active: true,
			Label: "phone", LastSeen: goldenTime,
		}},
	}))
	out = append(out, eventGoldenMin(t, bisat.DevicesChanged{
		JID:     "bob@localhost",
		Devices: []bisat.Device{{ID: 7, Fingerprint: "ab12cd34", Trust: bisat.TrustVerified, Active: true}},
	}))

	out = append(out, eventGolden(t, bisat.KeyMismatch{JID: "bob@localhost", Device: 7}))

	out = append(out, eventGolden(t, bisat.PresenceChanged{
		From: "bob@localhost/phone", Available: true, Show: "away", Status: "brb", Priority: 5, IdleSince: goldenTime,
	}))
	out = append(out, eventGoldenMin(t, bisat.PresenceChanged{
		From: "bob@localhost/phone", Available: true, Show: "away", Status: "brb", Priority: 5,
	}))

	out = append(out, eventGolden(t, bisat.SubscriptionRequest{From: "bob@localhost", Status: "subscribe", Nick: "bob"}))
	out = append(out, eventGoldenMin(t, bisat.SubscriptionRequest{From: "bob@localhost", Status: "subscribe"}))

	out = append(out, eventGolden(t,
		bisat.PresenceError{
			ID: "id1", From: "bob@localhost",
			Err: &bisat.StanzaError{Type: "cancel", Condition: "not-authorized", Text: "denied", App: "app-cond"},
		},
		"errorJSON.Status", "errorJSON.JIDs", "errorJSON.SPKI", "errorJSON.RetryAfterMs",
	))
	out = append(out, eventGoldenMin(t, bisat.PresenceError{ID: "id1", From: "bob@localhost"}))

	out = append(out, eventGolden(t, bisat.ReactionsReceived{
		ID: "msg5", From: "bob@localhost/phone", To: "alice@localhost/alice", Type: "chat", Target: "target1",
		Reactions: []string{"\U0001F44D"}, OccupantID: "occ1", StanzaID: "stanza1", Sent: true, Delay: goldenTime,
		Source: bisat.SourceCatchUp, Device: 7, Version: bisat.VersionOMEMO2, Trust: bisat.TrustVerified,
	}))
	out = append(out, eventGoldenMin(t, bisat.ReactionsReceived{
		ID: "msg5", From: "bob@localhost/phone", To: "alice@localhost/alice", Type: "chat", Target: "target1",
		Reactions: []string{"\U0001F44D"}, Sent: true, Delay: goldenTime, Source: bisat.SourceCatchUp,
	}))

	out = append(out, eventGolden(t, bisat.RoomJoined{
		Room: "room@conference.localhost", Nick: "alice", Codes: []int{201}, Rejoin: true,
		Occupant: goldenOccupant, Occupants: []bisat.Occupant{goldenOccupant}, Info: goldenDiscoInfo,
	}))
	out = append(out, eventGoldenMin(t, bisat.RoomJoined{
		Room: "room@conference.localhost", Nick: "alice", Rejoin: true,
		Occupant: goldenOccupantMin, Occupants: []bisat.Occupant{goldenOccupantMin},
	}))

	out = append(out, eventGolden(t, bisat.RoomLeft{
		Room: "room@conference.localhost", Codes: []int{301}, Actor: "admin@localhost", Reason: "spam",
		Cause: bisat.LeaveBanned, Alternate: "other@conference.localhost", Err: goldenErrChain(),
	}))
	out = append(out, eventGoldenMin(t, bisat.RoomLeft{Room: "room@conference.localhost", Cause: bisat.LeaveBanned}))

	out = append(out, eventGolden(t, bisat.OccupantChanged{
		Room: "room@conference.localhost", Occupant: goldenOccupant, Available: true, NewNick: "newbob", Codes: []int{303},
	}))
	out = append(out, eventGoldenMin(t, bisat.OccupantChanged{
		Room: "room@conference.localhost", Occupant: goldenOccupantMin, Available: true,
	}))

	out = append(out, eventGolden(t, bisat.RoomSubject{
		Room: "room@conference.localhost", Subject: "Welcome", From: "bob@localhost/phone", Delay: goldenTime,
	}))

	out = append(out, eventGolden(t, bisat.RoomMessageStanzaID{
		Room: "room@conference.localhost", ID: "msg7", StanzaID: "stanza5",
	}))

	out = append(out, eventGolden(t, bisat.RoomConfigChanged{Room: "room@conference.localhost", Codes: []int{104}}))
	out = append(out, eventGoldenMin(t, bisat.RoomConfigChanged{Room: "room@conference.localhost"}))

	out = append(out, eventGolden(t, bisat.RoomInfoChanged{Room: "room@conference.localhost", Info: goldenDiscoInfo}))
	out = append(out, eventGoldenMin(t, bisat.RoomInfoChanged{Room: "room@conference.localhost"}))

	out = append(out, eventGolden(t, bisat.MessageRetracted{
		ID: "msg6", From: "bob@localhost/phone", To: "alice@localhost/alice", Type: "groupchat", Target: "target2",
		Reason: "oops", OccupantID: "occ2", StanzaID: "stanza3", Sent: true, Delay: goldenTime,
		Source: bisat.SourceCatchUp, Device: 7, Version: bisat.VersionOMEMO2, Trust: bisat.TrustVerified,
	}))
	out = append(out, eventGoldenMin(t, bisat.MessageRetracted{
		ID: "msg6", From: "bob@localhost/phone", To: "alice@localhost/alice", Type: "groupchat", Target: "target2",
		Sent: true, Delay: goldenTime, Source: bisat.SourceCatchUp,
	}))

	out = append(out, eventGolden(t, bisat.MessageModerated{
		ID: "mod1", Room: "room@conference.localhost", Target: "target3", By: "admin", ByOccupantID: "occ3",
		Reason: "spam", StanzaID: "stanza4", Delay: goldenTime, Source: bisat.SourceCatchUp,
	}))
	out = append(out, eventGoldenMin(t, bisat.MessageModerated{
		ID: "mod1", Room: "room@conference.localhost", Target: "target3", Delay: goldenTime, Source: bisat.SourceCatchUp,
	}))

	out = append(out, eventGolden(t, bisat.RoomInvite{
		Room: "room@conference.localhost", From: "bob@localhost/phone", Reason: "join us", Password: "secret",
		Direct: true, Continue: true, Thread: "thread1", Unchecked: true,
	}))
	out = append(out, eventGoldenMin(t, bisat.RoomInvite{
		Room: "room@conference.localhost", From: "bob@localhost/phone", Direct: true, Continue: true, Unchecked: true,
	}))

	out = append(out, eventGolden(t, bisat.RoomDeclined{
		Room: "room@conference.localhost", From: "bob@localhost/phone", Reason: "not interested",
	}))
	out = append(out, eventGoldenMin(t, bisat.RoomDeclined{Room: "room@conference.localhost", From: "bob@localhost/phone"}))

	out = append(out, eventGolden(t, bisat.RosterReceived{
		Items: []bisat.RosterItem{{JID: "bob@localhost", Name: "Bob", Subscription: "both", Ask: true, Groups: []string{"friends"}}},
	}))

	out = append(out, eventGolden(t, bisat.RosterChanged{
		Item:    bisat.RosterItem{JID: "bob@localhost", Name: "Bob", Subscription: "both", Ask: true, Groups: []string{"friends"}},
		Removed: true,
	}))

	return out
}

func goldenFullEvents(t *testing.T) []bisat.Event {
	t.Helper()
	var events []bisat.Event
	for _, set := range goldenSets {
		for _, g := range set(t) {
			if g.min || g.event == nil {
				continue
			}
			events = append(events, g.event)
		}
	}
	return events
}

func TestGoldenEncoderCoverage(t *testing.T) {
	events := goldenFullEvents(t)

	for _, enc := range encoders {
		hit := false
		for _, e := range events {
			if _, _, ok := enc(e); ok {
				hit = true
				break
			}
		}
		if !hit {
			name := runtime.FuncForPC(reflect.ValueOf(enc).Pointer()).Name()
			t.Errorf("encoder %s: no full sample event matched", name)
		}
	}

	checkGoldenEventKinds(t, events)
}

func checkGoldenEventKinds(t *testing.T, events []bisat.Event) {
	t.Helper()
	kindTypes := map[string]map[string]string{}
	for _, set := range goldenSets {
		for _, g := range set(t) {
			if g.event == nil {
				continue
			}
			fl := &fakeListener{}
			emitEvent(fl, g.event)
			if len(fl.events) != 1 {
				t.Fatalf("emitEvent(%T): %d events, want 1", g.event, len(fl.events))
			}
			kind := fl.events[0].kind
			stem := strings.TrimSuffix(strings.TrimSuffix(g.name, ".json"), ".min")
			want := "event-" + kind
			if stem != want && !strings.HasPrefix(stem, want+"-") {
				t.Errorf("%s: OnEvent kind %q does not match the file name", g.name, kind)
				continue
			}
			variant := strings.TrimPrefix(stem, want)
			if g.min {
				continue
			}
			typ := reflect.TypeOf(g.event).Name()
			if kindTypes[kind] == nil {
				kindTypes[kind] = map[string]string{}
			}
			kindTypes[kind][typ] = variant
		}
	}
	for kind, types := range kindTypes {
		if len(types) < 2 {
			continue
		}
		for typ, variant := range types {
			if variant == "" {
				t.Errorf("kind %q: type %s shares it with %d others but has no -<variant> file name", kind, typ, len(types)-1)
			}
		}
	}
}

func TestGoldenEventTypeCoverage(t *testing.T) {
	entries, err := os.ReadDir("..")
	if err != nil {
		t.Fatalf("read ..: %v", err)
	}

	fset := token.NewFileSet()
	types := map[string]bool{}
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, filepath.Join("..", name), nil, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}
		for _, decl := range file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Recv == nil || len(fn.Recv.List) != 1 || fn.Name.Name != "isEvent" {
				continue
			}
			switch recv := fn.Recv.List[0].Type.(type) {
			case *ast.Ident:
				types[recv.Name] = true
			case *ast.StarExpr:
				if id, ok := recv.X.(*ast.Ident); ok {
					types[id.Name] = true
				}
			}
		}
	}
	if len(types) == 0 {
		t.Fatal("found no isEvent() receiver in the bisat root package")
	}

	covered := map[string]bool{"StateChanged": true}
	for _, e := range goldenFullEvents(t) {
		covered[reflect.TypeOf(e).Name()] = true
	}

	for typ := range types {
		if !covered[typ] {
			t.Errorf("event type %s has no full golden sample", typ)
		}
	}
}
