// SPDX-License-Identifier: AGPL-3.0-only

package mobile

import (
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/confund0/siproxygo-lib"
)

func init() {
	goldenSets = append(goldenSets, resultSamples, syncSamples)
}

func filledAddress() bisat.Address {
	return bisat.Address{
		Kind: bisat.AddressRoom, JID: "room@conference.localhost", Action: bisat.ActionJoin,
		Body: "hi", Password: "secret", Preauth: "tok1", Name: "Alice",
		IBR: true,
		OMEMO: []bisat.AddressKey{{
			Device:      1,
			Fingerprint: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcd",
		}},
		Room: &bisat.RoomFacts{
			Exists: true, Name: "Room Name", Public: true, MembersOnly: true,
			PasswordProtected: true, NonAnonymous: true, Description: "room desc",
			Subject: "room subject", Occupants: 3, AvatarHash: "roomhash1",
		},
	}
}

func minAddress() bisat.Address {
	return bisat.Address{
		Kind: bisat.AddressRoom, JID: "room@conference.localhost", Action: bisat.ActionJoin,
		IBR: true,
		OMEMO: []bisat.AddressKey{{
			Device:      1,
			Fingerprint: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcd",
		}},
	}
}

func filledOccupant() bisat.Occupant {
	return bisat.Occupant{
		Nick: "alice", JID: "alice@localhost/alice", Affiliation: "owner",
		Role: "moderator", Show: "chat", Status: "here", Self: true, OccupantID: "occ1",
	}
}

func minOccupant() bisat.Occupant {
	return bisat.Occupant{
		Nick: "alice", Affiliation: "owner", Role: "moderator",
		Show: "chat", Status: "here", Self: true,
	}
}

func filledForm() bisat.Form {
	return bisat.Form{Fields: []bisat.FormField{{
		Var: "field1", Type: "text-single", Label: "Label 1", Values: []string{"v1"},
		Options:  []bisat.FormOption{{Label: "Opt Label", Value: "optval"}},
		Required: true,
		Media:    []bisat.FormMedia{{Type: "image/png", URI: "cid:1", Data: []byte{1, 2, 3}}},
	}}}
}

func minForm() bisat.Form {
	return bisat.Form{Fields: []bisat.FormField{{Var: "field1", Type: "text-single"}}}
}

func resultSamples(t *testing.T) []golden {
	t.Helper()
	var out []golden

	add := func(name string, v any) {
		out = append(out, golden{
			name:    "result-" + name + ".json",
			json:    mustMarshal(t, resultEvent{ID: "0123456789abcdef", Op: name, Value: v}),
			payload: v,
		})
	}
	addMin := func(name string, v any) {
		out = append(out, golden{
			name:    "result-" + name + ".min.json",
			json:    mustMarshal(t, resultEvent{ID: "0123456789abcdef", Op: name, Value: v}),
			payload: v,
			min:     true,
		})
	}

	add("ResolveAddress", addressToJSON(filledAddress()))
	addMin("ResolveAddress", addressToJSON(minAddress()))

	prefs := bisat.ArchivePrefs{
		Default: bisat.ArchiveRoster,
		Always:  []string{"bob@localhost/phone"},
		Never:   []string{"alice@localhost/alice"},
	}
	add("ArchivePrefs", archivePrefsToJSON(prefs))
	add("SetArchivePrefs", archivePrefsToJSON(prefs))

	add("PublishAvatar", publishAvatarResult{Hash: "deadbeef"})
	add("SetRoomAvatar", publishAvatarResult{Hash: "deadbeef"})

	add("FetchAvatar", downloadResult{Bytes: 2048})

	add("AvatarMetadata", avatarEvent{JID: "bob@localhost/phone", Hash: "deadbeef", Type: "image/png", Source: "pep", Room: true})
	addMin("AvatarMetadata", avatarEvent{JID: "bob@localhost/phone", Hash: "deadbeef", Source: "pep", Room: true})

	bm := []bisat.Bookmark{{
		JID: "room@conference.localhost", Name: "Room Name", Nick: "alice",
		Password: "secret", Autojoin: true, Groups: []string{"g1"}, Extensions: "<x/>",
	}}
	add("Bookmarks", bookmarksToJSON(bm))
	addMin("Bookmarks", bookmarksToJSON([]bisat.Bookmark{{JID: "room@conference.localhost", Autojoin: true}}))

	add("Call", "callsid1")

	page := bisat.ChannelPage{
		Channels: []bisat.Channel{{
			Address: "room@conference.localhost", Name: "Room Name", Description: "desc",
			Language: "en", Users: 5, ServiceType: "xep-0045", Open: true, Anonymity: "none",
		}},
		First: "f1", Last: "l1", Total: 10,
	}
	add("SearchChannels", channelPageToJSON(page))

	cr := bisat.CommandResult{
		Status: "completed", SessionID: "sess1",
		Fields: []bisat.FormField{{Var: "var1", Values: []string{"v1"}}},
		Notes:  []bisat.CommandNote{{Type: "info", Text: "note text"}},
	}
	add("ExecuteCommand", commandResultToJSON(cr))
	addMin("ExecuteCommand", commandResultToJSON(bisat.CommandResult{Status: "completed", SessionID: "sess1"}))

	svcs := []bisat.ExternalService{{
		Type: "turn", Host: "turn.localhost", Port: 3478, Transport: "udp",
		Username: "u1", Password: "p1", Expires: goldenTime, Restricted: true, Name: "TURN1",
	}}
	add("ExternalServices", extServicesToJSON(svcs))
	addMin("ExternalServices", extServicesToJSON([]bisat.ExternalService{{Type: "turn", Host: "turn.localhost", Restricted: true}}))

	cfg := &bisat.ICEConfig{RelayOnly: true, Servers: []bisat.ICEServer{{
		URL: "turn:127.0.0.1:40123?transport=tcp", Username: "u1", Password: "p1",
	}}}
	add("IceServers", iceConfigToJSON(cfg))
	cfgMin := &bisat.ICEConfig{RelayOnly: true, Servers: []bisat.ICEServer{{URL: "turn:127.0.0.1:40123?transport=tcp"}}}
	addMin("IceServers", iceConfigToJSON(cfgMin))

	add("UploadService", uploadServiceResult{JID: "upload.localhost", MaxSize: 1048576})

	sf := bisat.SharedFile{
		ID: "f1", Disposition: "attachment", Name: "file.png", MediaType: "image/png",
		Desc: "desc", Size: 2048, Width: 100, Height: 200, Length: 5 * time.Second,
		Hashes: map[string][]byte{"sha-256": {1, 2, 3, 4}},
		URLs:   []string{"https://upload.localhost/f1"},
	}
	add("UploadFile", sharedFileToJSON(sf))
	addMin("UploadFile", sharedFileToJSON(bisat.SharedFile{
		ID: "f1", Disposition: "attachment", Name: "file.png", MediaType: "image/png",
		Desc: "desc", Size: 2048, Width: 100, Height: 200, Length: 5 * time.Second,
	}))

	add("Download", downloadResult{Bytes: 2048})

	add("CreateInvite", inviteToJSON(bisat.Invite{
		URI: "xmpp:alice@localhost?roster;preauth=tok1", LandingURL: "https://localhost/land", Expires: goldenTime,
	}))
	addMin("CreateInvite", inviteToJSON(bisat.Invite{
		URI: "xmpp:alice@localhost?roster;preauth=tok1", LandingURL: "https://localhost/land",
	}))

	sfr := sendFileResult{SID: "sid1", Bytes: 2048}
	add("SendFile", sfr)
	sendFileErr := newError(goldenErrChain())
	out = append(out, golden{
		name: "result-SendFile-error.json",
		json: mustMarshal(t, resultEvent{ID: "0123456789abcdef", Op: "SendFile", Value: sfr, Error: sendFileErr}),
		payload: struct {
			Value sendFileResult
			Error *errorJSON
		}{sfr, sendFileErr},
	})
	sendFileErrMin := newError(errors.New("plain error"))
	out = append(out, golden{
		name: "result-SendFile-error.min.json",
		json: mustMarshal(t, resultEvent{ID: "0123456789abcdef", Op: "SendFile", Value: sfr, Error: sendFileErrMin}),
		payload: struct {
			Value sendFileResult
			Error *errorJSON
		}{sfr, sendFileErrMin},
		min: true,
	})

	add("AcceptFile", acceptFileResult{Bytes: 2048, Verified: true})

	add("DisplayedStates", []chatDisplayedJSON{{Chat: "bob@localhost/phone", StanzaID: "sid1"}})

	add("FetchHistory", "runid1")

	add("SendMessage", "msgid1")

	devs := []bisat.Device{{
		ID: 1, Fingerprint: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcd",
		Trust: bisat.TrustVerified, Active: true, Label: "label1", LastSeen: goldenTime,
	}}
	add("Devices", devicesToJSON(devs))
	addMin("Devices", devicesToJSON([]bisat.Device{{
		ID: 1, Fingerprint: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcd",
		Trust: bisat.TrustVerified, Active: true,
	}}))

	add("VerifyFingerprint", "verified")

	add("SendEncrypted", "msgid2")

	st := bisat.OutageStatus{
		Outage: true, Planned: true, Beginning: goldenTime,
		ExpectedEnd: goldenTime.Add(time.Hour), Message: map[string]string{"en": "Down for maintenance"},
	}
	add("OutageStatus", outageStatusToJSON(st))
	addMin("OutageStatus", outageStatusToJSON(bisat.OutageStatus{
		Outage: true, Planned: true, Beginning: goldenTime, ExpectedEnd: goldenTime.Add(time.Hour),
	}))

	add("React", "stanzaid1")
	add("ReactInRoom", "stanzaid2")
	add("Retract", "stanzaid3")

	room := bisat.Room{
		JID: "room@conference.localhost", Nick: "alice", State: bisat.RoomStateJoined,
		Subject: "room subject",
		Info: bisat.DiscoInfo{
			Identities: []bisat.DiscoIdentity{{Category: "conference", Type: "text", Name: "Name1", Lang: "en"}},
			Features:   []string{"muc_persistent"},
			Forms:      []bisat.DiscoForm{{Type: "muc#roominfo", Fields: map[string][]string{"muc#roominfo_desc": {"d"}}}},
		},
		Codes: []int{110, 210}, Occupant: filledOccupant(),
	}
	add("JoinRoom", roomToJSON(room))
	roomMin := bisat.Room{
		JID: "room@conference.localhost", Nick: "alice", State: bisat.RoomStateJoined,
		Subject: "room subject", Occupant: minOccupant(),
	}
	addMin("JoinRoom", roomToJSON(roomMin))

	add("SendRoomMessage", "msgid3")
	add("SendRoomEncrypted", "msgid4")

	add("Occupants", occupantsToJSON([]bisat.Occupant{filledOccupant()}))
	addMin("Occupants", occupantsToJSON([]bisat.Occupant{minOccupant()}))

	add("RoomMembers", []string{"bob@localhost/phone"})

	add("RoomConfig", formToJSON(filledForm()))
	addMin("RoomConfig", formToJSON(minForm()))

	add("Members", occupantsToJSON([]bisat.Occupant{filledOccupant()}))
	addMin("Members", occupantsToJSON([]bisat.Occupant{minOccupant()}))

	add("RoomReservedNick", "nick1")

	add("RoomRegistration", roomRegistrationResult{Form: formToJSON(filledForm()), Nick: "nick1"})
	addMin("RoomRegistration", roomRegistrationResult{Form: formToJSON(minForm()), Nick: "nick1"})

	add("RetractInRoom", "msgid5")

	add("RoomServices", discoServicesToJSON([]string{"conference.localhost"}))

	add("DiscoItems", discoItemsToJSON([]bisat.DiscoItem{{JID: "conference.localhost", Node: "node1", Name: "Name1"}}))
	addMin("DiscoItems", discoItemsToJSON([]bisat.DiscoItem{{JID: "conference.localhost"}}))

	info := bisat.DiscoInfo{
		Identities: []bisat.DiscoIdentity{{Category: "conference", Type: "text", Name: "Name1", Lang: "en"}},
		Features:   []string{"muc_persistent"},
		Forms:      []bisat.DiscoForm{{Type: "muc#roominfo", Fields: map[string][]string{"muc#roominfo_desc": {"d"}}}},
	}
	add("DiscoInfo", *discoInfoToJSON(info))
	addMin("DiscoInfo", discoInfoJSON{})

	add("SoftwareVersion", softwareVersionJSON{Name: "Bisat", Version: "1.0", OS: "Linux"})
	addMin("SoftwareVersion", softwareVersionJSON{Name: "Bisat", Version: "1.0"})

	out = append(out, golden{
		name: "result-null.json",
		json: mustMarshal(t, resultEvent{ID: "0123456789abcdef", Op: "Block"}),
	})
	nullErr := newError(goldenErrChain())
	out = append(out, golden{
		name:    "result-error.json",
		json:    mustMarshal(t, resultEvent{ID: "0123456789abcdef", Op: "Block", Error: nullErr}),
		payload: nullErr,
	})
	nullErrMin := newError(errors.New("plain error"))
	out = append(out, golden{
		name:    "result-error.min.json",
		json:    mustMarshal(t, resultEvent{ID: "0123456789abcdef", Op: "Block", Error: nullErrMin}),
		payload: nullErrMin,
		min:     true,
	})

	return out
}

func syncSamples(t *testing.T) []golden {
	t.Helper()
	var out []golden

	addrFull := addressToJSON(filledAddress())
	addrMin := addressToJSON(minAddress())
	for _, name := range []string{"ParseAddress", "FetchInvitePage"} {
		out = append(out, golden{
			name:    "sync-" + name + ".json",
			json:    []byte(syncResultJSON(addrFull, nil)),
			payload: addrFull,
		})
		out = append(out, golden{
			name:    "sync-" + name + ".min.json",
			json:    []byte(syncResultJSON(addrMin, nil)),
			payload: addrMin,
			min:     true,
		})
	}

	reg := regFormResult{Form: formToJSON(filledForm()), Legacy: true, Instructions: "Some instructions", URL: "https://localhost/register"}
	out = append(out, golden{
		name:    "sync-RegistrationForm.json",
		json:    []byte(syncResultJSON(reg, nil)),
		payload: reg,
	})
	regMin := regFormResult{Form: formToJSON(minForm()), Legacy: true, Instructions: "Some instructions", URL: "https://localhost/register"}
	out = append(out, golden{
		name:    "sync-RegistrationForm.min.json",
		json:    []byte(syncResultJSON(regMin, nil)),
		payload: regMin,
		min:     true,
	})

	out = append(out, golden{
		name: "sync-Register.json",
		json: []byte(syncResultJSON(nil, nil)),
	})

	syncErr := newError(goldenErrChain())
	out = append(out, golden{
		name:    "sync-error.json",
		json:    []byte(syncResultJSON(nil, syncErr)),
		payload: syncErr,
	})
	syncErrMin := newError(errors.New("plain error"))
	out = append(out, golden{
		name:    "sync-error.min.json",
		json:    []byte(syncResultJSON(nil, syncErrMin)),
		payload: syncErrMin,
		min:     true,
	})

	return out
}

var nullOps = map[string]bool{
	"ChangePassword": true, "RemoveAccount": true, "DeleteAvatar": true,
	"DeleteRoomAvatar": true, "Block": true, "Unblock": true, "SetBookmark": true,
	"RemoveBookmark": true, "OfferCall": true, "RingingCall": true, "AcceptCall": true,
	"AnswerCall": true, "EndCall": true, "AddCallCandidate": true, "SendCallInfo": true,
	"AcceptContentAdd": true, "RejectContentAdd": true, "RenegotiateCall": true,
	"AnswerRenegotiation": true, "RejectFile": true, "SetDisplayed": true,
	"SendDisplayed": true, "SendChatState": true, "PublishNick": true, "SetTrust": true,
	"ClearOtherDevices": true, "RemoveOwnDevice": true, "SetPresence": true,
	"SetIdleSince": true, "Subscribe": true, "SubscribePreauth": true, "Unsubscribe": true,
	"ApproveSubscription": true, "DenySubscription": true, "EnablePush": true,
	"DisablePush": true, "LeaveRoom": true, "SetRoomNick": true, "SetRoomSubject": true,
	"SetRoomConfig": true, "DestroyRoom": true, "SetAffiliation": true, "SetRole": true,
	"RequestVoice": true, "RegisterWithRoom": true, "ModerateMessage": true,
	"InviteToRoom": true, "DeclineInvite": true, "DismissInvite": true, "DirectInvite": true,
	"SetRosterItem": true, "RemoveRosterItem": true, "CloseIceServers": true,
}

type opScan struct {
	found    bool
	hasValue bool
}

func scanMobileOps(t *testing.T) map[string]opScan {
	t.Helper()
	ops := map[string]opScan{}
	mark := func(op string, value bool) {
		s := ops[op]
		s.found = true
		if value {
			s.hasValue = true
		}
		ops[op] = s
	}

	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, filepath.Join(".", name), nil, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}
		ast.Inspect(f, func(n ast.Node) bool {
			if fd, ok := n.(*ast.FuncDecl); ok {
				scanResultEventLiterals(fd, mark)
			}
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			sel, ok := call.Fun.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			switch sel.Sel.Name {
			case "do":
				if len(call.Args) != 2 {
					return true
				}
				op, ok := stringLit(call.Args[0])
				if !ok {
					return true
				}
				fn, _ := call.Args[1].(*ast.FuncLit)
				mark(op, fn != nil && funcLitReturnsValue(fn))
			case "startCancelable":
				if len(call.Args) != 6 {
					return true
				}
				op, ok := stringLit(call.Args[1])
				if !ok {
					return true
				}
				fn, _ := call.Args[5].(*ast.FuncLit)
				mark(op, fn != nil && funcLitReturnsValue(fn))
			case "doFailed":
				if len(call.Args) != 2 {
					return true
				}
				op, ok := stringLit(call.Args[0])
				if !ok {
					return true
				}
				mark(op, false)
			}
			return true
		})
	}
	return ops
}

func scanResultEventLiterals(fd *ast.FuncDecl, mark func(op string, value bool)) {
	if fd.Body == nil {
		return
	}
	type state struct {
		op       string
		hasValue bool
	}
	vars := map[string]*state{}
	ast.Inspect(fd.Body, func(n ast.Node) bool {
		assign, ok := n.(*ast.AssignStmt)
		if !ok || len(assign.Lhs) != len(assign.Rhs) {
			return true
		}
		for i, lhs := range assign.Lhs {
			rhs := assign.Rhs[i]
			if lit, ok := rhs.(*ast.CompositeLit); ok {
				id, ok := lit.Type.(*ast.Ident)
				name, okName := lhs.(*ast.Ident)
				if !ok || id.Name != "resultEvent" || !okName {
					continue
				}
				op, hasValue := resultEventLiteralOpValue(lit)
				if op != "" {
					vars[name.Name] = &state{op: op, hasValue: hasValue}
				}
				continue
			}
			sel, ok := lhs.(*ast.SelectorExpr)
			if !ok || sel.Sel.Name != "Value" {
				continue
			}
			recv, ok := sel.X.(*ast.Ident)
			if !ok {
				continue
			}
			v, ok := vars[recv.Name]
			if !ok {
				continue
			}
			if id, ok := rhs.(*ast.Ident); !ok || id.Name != "nil" {
				v.hasValue = true
			}
		}
		return true
	})
	for _, v := range vars {
		mark(v.op, v.hasValue)
	}
}

func resultEventLiteralOpValue(lit *ast.CompositeLit) (op string, hasValue bool) {
	for _, elt := range lit.Elts {
		kv, ok := elt.(*ast.KeyValueExpr)
		if !ok {
			continue
		}
		key, ok := kv.Key.(*ast.Ident)
		if !ok {
			continue
		}
		switch key.Name {
		case "Op":
			if s, ok := stringLit(kv.Value); ok {
				op = s
			}
		case "Value":
			if id, ok := kv.Value.(*ast.Ident); !ok || id.Name != "nil" {
				hasValue = true
			}
		}
	}
	return op, hasValue
}

func stringLit(e ast.Expr) (string, bool) {
	lit, ok := e.(*ast.BasicLit)
	if !ok || lit.Kind != token.STRING {
		return "", false
	}
	s, err := strconv.Unquote(lit.Value)
	if err != nil {
		return "", false
	}
	return s, true
}

func funcLitReturnsValue(fn *ast.FuncLit) bool {
	hasValue := false
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		if lit, ok := n.(*ast.FuncLit); ok && lit != fn {
			return false
		}
		ret, ok := n.(*ast.ReturnStmt)
		if !ok || len(ret.Results) == 0 {
			return true
		}
		if id, ok := ret.Results[0].(*ast.Ident); !ok || id.Name != "nil" {
			hasValue = true
		}
		return true
	})
	return hasValue
}

func sampleOp(name string) string {
	if !strings.HasPrefix(name, "result-") {
		return ""
	}
	base := strings.TrimSuffix(strings.TrimSuffix(strings.TrimPrefix(name, "result-"), ".min.json"), ".json")
	op := strings.SplitN(base, "-", 2)[0]
	if op == "null" || op == "error" {
		return ""
	}
	return op
}

func TestGoldenOpCoverage(t *testing.T) {
	scanned := scanMobileOps(t)

	sampled := map[string]bool{}
	for _, g := range resultSamples(t) {
		if op := sampleOp(g.name); op != "" {
			sampled[op] = true
		}
	}

	for op, s := range scanned {
		switch {
		case s.hasValue && !sampled[op]:
			t.Errorf("op %q has a value but no result-%s.json sample", op, op)
		case !s.hasValue && !nullOps[op]:
			t.Errorf("op %q has no value but is not in nullOps", op)
		case s.hasValue && nullOps[op]:
			t.Errorf("op %q is in nullOps but the scan found a value", op)
		}
	}
	for op := range sampled {
		if !scanned[op].found {
			t.Errorf("result-%s.json sample names an op the scan did not find", op)
		}
		if nullOps[op] {
			t.Errorf("result-%s.json sample exists but %q is in nullOps", op, op)
		}
	}
	for op := range nullOps {
		if !scanned[op].found {
			t.Errorf("nullOps entry %q names an op the scan did not find", op)
		}
	}
}
