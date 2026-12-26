// SPDX-License-Identifier: AGPL-3.0-only

package mobile

import (
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/confund0/siproxygo-lib"
)

func TestEncodeMessageReceived_JSONShape(t *testing.T) {
	delay := time.UnixMilli(1700000000000)
	m := bisat.MessageReceived{
		ID: "id1", From: "bob@localhost", To: "alice@localhost", Type: "chat",
		Body: "hi", OriginID: "o1", Delay: delay, Device: 7, Markable: true,
		Files: []bisat.SharedFile{{ID: "f1", Name: "a.png", Size: 10, Length: 2500 * time.Millisecond}},
	}
	kind, payload, ok := encodeMessageReceived(m)
	if !ok || kind != "message" {
		t.Fatalf("encodeMessageReceived: kind=%q ok=%v", kind, ok)
	}
	b, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var got messageEvent
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if got.ID != "id1" || got.Body != "hi" || got.DelayMillis != 1700000000000 {
		t.Fatalf("got %+v", got)
	}
	if len(got.Files) != 1 || got.Files[0].Name != "a.png" || got.Files[0].LengthMillis != 2500 {
		t.Fatalf("files = %+v", got.Files)
	}
	if got.RefID != "o1" {
		t.Fatalf("RefID = %q, want o1", got.RefID)
	}
	if _, _, ok := encodeMessageReceived(bisat.MessageAcked{}); ok {
		t.Fatalf("encodeMessageReceived: ok for a different event type")
	}
}

func TestEncodeMessageReceived_ExactJSON(t *testing.T) {
	m := bisat.MessageReceived{
		ID: "msg1", From: "bob@localhost", To: "alice@localhost", Type: "chat",
		Body: "hello", OriginID: "origin1", StanzaID: "stanza1", Sent: true,
		RoomSource: bisat.RoomSourcePrivate,
		Delay:      time.UnixMilli(1700000000000), Device: 42, Version: bisat.Version(2),
		Trust: bisat.TrustVerified, Fingerprint: "0011aabb 0011aabb 0011aabb 0011aabb 0011aabb 0011aabb 0011aabb 0011aabb",
		Markable: true,
		Files: []bisat.SharedFile{{
			ID: "f1", Disposition: "attachment", Name: "pic.png", MediaType: "image/png",
			Desc: "a pic", Size: 12345, Width: 100, Height: 200,
			Length: 2500 * time.Millisecond,
			Hashes: map[string][]byte{"sha-256": {1, 2, 3}},
			URLs:   []string{"https://example/x"},
		}},
		AttachTo: "attach1", Replace: "replace1", ReplyTo: "reply-to@localhost",
		ReplyID: "reply-id1", ReplyFallback: "fallback text", OccupantID: "occupant1",
		JID: "bob@localhost", Source: bisat.SourceCatchUp,
	}
	kind, payload, ok := encodeMessageReceived(m)
	if !ok || kind != "message" {
		t.Fatalf("encodeMessageReceived: kind=%q ok=%v", kind, ok)
	}
	b, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	want := `{"id":"msg1","from":"bob@localhost","to":"alice@localhost","type":"chat",` +
		`"body":"hello","originId":"origin1","stanzaId":"stanza1","sent":true,` +
		`"roomSource":"private",` +
		`"delay":1700000000000,"device":42,"version":2,"trust":3,` +
		`"fingerprint":"0011aabb 0011aabb 0011aabb 0011aabb 0011aabb 0011aabb 0011aabb 0011aabb",` +
		`"markable":true,"files":[{"id":"f1","disposition":"attachment","name":"pic.png",` +
		`"mediaType":"image/png","desc":"a pic","size":12345,"width":100,"height":200,` +
		`"length":2500,"hashes":{"sha-256":"AQID"},"urls":["https://example/x"]}],` +
		`"attachTo":"attach1","replace":"replace1","replyTo":"reply-to@localhost",` +
		`"replyId":"reply-id1","replyFallback":"fallback text","occupantId":"occupant1",` +
		`"jid":"bob@localhost","refId":"origin1","source":"catchUp"}`
	if string(b) != want {
		t.Fatalf("JSON =\n%s\nwant\n%s", b, want)
	}
}

func TestEncodeMessageReceived_NoDelay(t *testing.T) {
	_, payload, _ := encodeMessageReceived(bisat.MessageReceived{ID: "x"})
	b, _ := json.Marshal(payload)
	var got messageEvent
	json.Unmarshal(b, &got)
	if got.DelayMillis != 0 {
		t.Fatalf("DelayMillis = %d, want 0 for a zero Delay", got.DelayMillis)
	}
}

func TestEncodeMessageAcked(t *testing.T) {
	kind, payload, ok := encodeMessageAcked(bisat.MessageAcked{ID: "a1"})
	if !ok || kind != "acked" {
		t.Fatalf("kind=%q ok=%v", kind, ok)
	}
	if payload.(messageAckedEvent).ID != "a1" {
		t.Fatalf("payload = %+v", payload)
	}
}

func TestEncodeMessageDelivered(t *testing.T) {
	kind, payload, ok := encodeMessageDelivered(bisat.MessageDelivered{ID: "a1", From: "bob@localhost"})
	if !ok || kind != "delivered" {
		t.Fatalf("kind=%q ok=%v", kind, ok)
	}
	got := payload.(messageDeliveredEvent)
	if got.ID != "a1" || got.From != "bob@localhost" {
		t.Fatalf("payload = %+v", got)
	}
}

func TestEncodeMessageDisplayed(t *testing.T) {
	kind, payload, ok := encodeMessageDisplayed(bisat.MessageDisplayed{
		ID: "a1", From: "bob@localhost", To: "alice@localhost", Type: "chat", Sent: true, JID: "room@x/nick",
	})
	if !ok || kind != "displayed" {
		t.Fatalf("kind=%q ok=%v", kind, ok)
	}
	got := payload.(messageDisplayedEvent)
	if got.ID != "a1" || got.From != "bob@localhost" || got.Sent != true || got.JID != "room@x/nick" {
		t.Fatalf("payload = %+v", got)
	}
}

func TestEncodeMessageError(t *testing.T) {
	kind, payload, ok := encodeMessageError(bisat.MessageError{
		ID: "a1", From: "bob@localhost", Err: &bisat.StanzaError{Type: "cancel", Condition: "item-not-found"},
	})
	if !ok || kind != "messageError" {
		t.Fatalf("kind=%q ok=%v", kind, ok)
	}
	got := payload.(messageErrorEvent)
	if got.ID != "a1" || got.From != "bob@localhost" || got.Error == nil {
		t.Fatalf("payload = %+v", got)
	}
}

func TestEncodeMessageError_StanzaCode(t *testing.T) {
	kind, payload, ok := encodeMessageError(bisat.MessageError{
		ID: "a1", From: "bob@localhost",
		Err: &bisat.StanzaError{Type: "cancel", Condition: "item-not-found", Text: "no such item"},
	})
	if !ok || kind != "messageError" {
		t.Fatalf("kind=%q ok=%v", kind, ok)
	}
	b, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	want := `{"id":"a1","from":"bob@localhost","error":{"code":"stanza","condition":"item-not-found","text":"item-not-found: no such item","serverText":"no such item"}}`
	if string(b) != want {
		t.Fatalf("got %s, want %s", b, want)
	}
}

func TestEncodeChatStateChanged(t *testing.T) {
	kind, payload, ok := encodeChatStateChanged(bisat.ChatStateChanged{
		From: "bob@localhost", To: "alice@localhost", State: bisat.ChatComposing, Sent: true,
	})
	if !ok || kind != "chatState" {
		t.Fatalf("kind=%q ok=%v", kind, ok)
	}
	got := payload.(chatStateEvent)
	if got.From != "bob@localhost" || got.To != "alice@localhost" || got.State != "composing" || !got.Sent {
		t.Fatalf("payload = %+v", got)
	}
}

func TestEncodeDecryptFailed(t *testing.T) {
	kind, payload, ok := encodeDecryptFailed(bisat.DecryptFailed{
		From: "bob@localhost", To: "alice@localhost", ID: "a1", Sent: true, Err: bisat.ErrNoSession,
	})
	if !ok || kind != "decryptFailed" {
		t.Fatalf("kind=%q ok=%v", kind, ok)
	}
	got := payload.(decryptFailedEvent)
	if got.From != "bob@localhost" || got.To != "alice@localhost" || got.ID != "a1" || !got.Sent || got.Error == nil {
		t.Fatalf("payload = %+v", got)
	}
}

func TestEncodeDecryptFailed_Reason(t *testing.T) {
	cases := []struct {
		name string
		in   bisat.DecryptFailed
		want string
	}{
		{
			"notForDevice",
			bisat.DecryptFailed{From: "bob@localhost", To: "alice@localhost", ID: "a1", Sent: true,
				Device: 7, Version: 1, Err: bisat.ErrNotForDevice},
			`{"from":"bob@localhost","to":"alice@localhost","id":"a1","type":"","sent":true,"roomSource":"","delay":0,"error":{"code":"notForDevice","text":"bisat: omemo message is not encrypted for this device"},"reason":"notForDevice","device":7,"version":1,"namespace":"","source":"live"}`,
		},
		{
			"noSession",
			bisat.DecryptFailed{From: "bob@localhost", To: "alice@localhost", ID: "a1", Sent: true,
				Device: 7, Version: 1, Err: bisat.ErrNoSession},
			`{"from":"bob@localhost","to":"alice@localhost","id":"a1","type":"","sent":true,"roomSource":"","delay":0,"error":{"code":"noSession","text":"bisat: omemo has no session with the sending device"},"reason":"noSession","device":7,"version":1,"namespace":"","source":"live"}`,
		},
		{
			"unsupported",
			bisat.DecryptFailed{From: "bob@localhost", To: "alice@localhost", ID: "a1", Sent: true,
				Namespace: "urn:xmpp:something", Err: bisat.ErrEncryptionUnsupported},
			`{"from":"bob@localhost","to":"alice@localhost","id":"a1","type":"","sent":true,"roomSource":"","delay":0,"error":{"code":"encryptionUnsupported","text":"bisat: message encryption not supported"},"reason":"unsupported","device":0,"version":0,"namespace":"urn:xmpp:something","source":"live"}`,
		},
		{
			"unknownSender",
			bisat.DecryptFailed{From: "nick@room/x", To: "alice@localhost", ID: "a1", Type: "groupchat", Sent: true,
				JID: "bob@localhost", RoomSource: bisat.RoomSourceGroupchat, Err: bisat.ErrUnknownSender},
			`{"from":"nick@room/x","to":"alice@localhost","id":"a1","type":"groupchat","sent":true,"roomSource":"groupchat","delay":0,"error":{"code":"unknownSender","text":"bisat: room occupant has no known real jid"},"reason":"unknownSender","device":0,"version":0,"namespace":"","jid":"bob@localhost","source":"live"}`,
		},
		{
			"occupantId",
			bisat.DecryptFailed{From: "nick@room/x", To: "alice@localhost", ID: "a1", Type: "groupchat", Sent: true,
				RoomSource: bisat.RoomSourceGroupchat, OccupantID: "occ1", Err: bisat.ErrUnknownSender},
			`{"from":"nick@room/x","to":"alice@localhost","id":"a1","type":"groupchat","sent":true,"roomSource":"groupchat","delay":0,"error":{"code":"unknownSender","text":"bisat: room occupant has no known real jid"},"reason":"unknownSender","device":0,"version":0,"namespace":"","occupantId":"occ1","source":"live"}`,
		},
		{
			"failed",
			bisat.DecryptFailed{From: "bob@localhost", To: "alice@localhost", ID: "a1", Sent: true,
				Err: errors.New("bisat: decrypt failed")},
			`{"from":"bob@localhost","to":"alice@localhost","id":"a1","type":"","sent":true,"roomSource":"","delay":0,"error":{"code":"net","text":"bisat: decrypt failed"},"reason":"failed","device":0,"version":0,"namespace":"","source":"live"}`,
		},
		{
			"stanzaIdAndDelay",
			bisat.DecryptFailed{From: "bob@localhost", To: "alice@localhost", ID: "a1", Sent: true,
				StanzaID: "s1", Delay: time.UnixMilli(1700000000000),
				Err: errors.New("bisat: decrypt failed")},
			`{"from":"bob@localhost","to":"alice@localhost","id":"a1","type":"","sent":true,"roomSource":"","stanzaId":"s1","delay":1700000000000,"error":{"code":"net","text":"bisat: decrypt failed"},"reason":"failed","device":0,"version":0,"namespace":"","source":"live"}`,
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			kind, payload, ok := encodeDecryptFailed(c.in)
			if !ok || kind != "decryptFailed" {
				t.Fatalf("kind=%q ok=%v", kind, ok)
			}
			b, err := json.Marshal(payload)
			if err != nil {
				t.Fatalf("marshal: %v", err)
			}
			if string(b) != c.want {
				t.Fatalf("got %s, want %s", b, c.want)
			}
		})
	}
}

func TestSourceString(t *testing.T) {
	cases := []struct {
		in   bisat.Source
		want string
	}{
		{bisat.SourceLive, "live"},
		{bisat.SourceCarbon, "carbon"},
		{bisat.SourceCatchUp, "catchUp"},
		{bisat.SourceHeld, "held"},
		{bisat.Source(99), "live"},
	}
	for _, c := range cases {
		if got := sourceString(c.in); got != c.want {
			t.Errorf("sourceString(%d) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestEncodeMessageReceived_Source(t *testing.T) {
	_, payload, _ := encodeMessageReceived(bisat.MessageReceived{ID: "x", Source: bisat.SourceHeld})
	if got := payload.(messageEvent).Source; got != "held" {
		t.Fatalf("Source = %q, want held", got)
	}
}

func TestEncodeMessageReceived_SourceHistory(t *testing.T) {
	_, payload, _ := encodeMessageReceived(bisat.MessageReceived{ID: "x", Source: bisat.SourceHistory})
	if got := payload.(messageEvent).Source; got != "history" {
		t.Fatalf("Source = %q, want history", got)
	}
}

func TestEncodeDecryptFailed_Source(t *testing.T) {
	_, payload, _ := encodeDecryptFailed(bisat.DecryptFailed{ID: "x", Source: bisat.SourceCarbon})
	if got := payload.(decryptFailedEvent).Source; got != "carbon" {
		t.Fatalf("Source = %q, want carbon", got)
	}
}

func TestSendMessage_NotConnected(t *testing.T) {
	l := &fakeListener{}
	raw := `{"jid":"a@b","password":"p","storePath":"s","storeKey":"` + validKey() + `"}`
	c, err := NewClient(raw, l)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	c.SendMessage("bob@localhost", "hi", "")
	waitResult(t, l)
	e := lastResult(t, l)
	if e.Error == nil || e.Error.Code != "notConnected" {
		t.Fatalf("Error = %v, want code notConnected", e.Error)
	}
}

func TestSendMessage_BadOptionsJSON(t *testing.T) {
	l := &fakeListener{}
	raw := `{"jid":"a@b","password":"p","storePath":"s","storeKey":"` + validKey() + `"}`
	c, _ := NewClient(raw, l)
	c.SendMessage("bob@localhost", "hi", "{bad")
	waitResult(t, l)
	e := lastResult(t, l)
	if e.Error == nil || e.Error.Code != "invalidArgument" {
		t.Fatalf("Error = %v, want code invalidArgument", e.Error)
	}
}

func TestParseSendOptions_ID(t *testing.T) {
	opts, err := parseSendOptions(`{"id":"u-1"}`)
	if err != nil {
		t.Fatalf("parseSendOptions: %v", err)
	}
	if opts.ID != "u-1" {
		t.Fatalf("opts.ID = %q, want u-1", opts.ID)
	}
}

func TestSendDisplayed_BadJSON(t *testing.T) {
	l := &fakeListener{}
	raw := `{"jid":"a@b","password":"p","storePath":"s","storeKey":"` + validKey() + `"}`
	c, _ := NewClient(raw, l)
	c.SendDisplayed("{bad")
	waitResult(t, l)
	e := lastResult(t, l)
	if e.Error == nil || e.Error.Code != "invalidArgument" {
		t.Fatalf("Error = %v, want code invalidArgument", e.Error)
	}
}

func TestSendChatState_NotConnected(t *testing.T) {
	l := &fakeListener{}
	raw := `{"jid":"a@b","password":"p","storePath":"s","storeKey":"` + validKey() + `"}`
	c, _ := NewClient(raw, l)
	c.SendChatState("bob@localhost", "composing")
	waitResult(t, l)
	e := lastResult(t, l)
	if e.Error == nil || e.Error.Code != "notConnected" {
		t.Fatalf("Error = %v, want code notConnected", e.Error)
	}
}

func waitResult(t *testing.T, l *fakeListener) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for {
		l.mu.Lock()
		for _, e := range l.events {
			if e.kind == "result" {
				l.mu.Unlock()
				return
			}
		}
		l.mu.Unlock()
		if time.Now().After(deadline) {
			t.Fatalf("no result event within 2s")
		}
		time.Sleep(time.Millisecond)
	}
}

func TestEncodeCatchUpEnded_Account(t *testing.T) {
	kind, payload, ok := encodeCatchUpEnded(bisat.CatchUpEnded{Room: "", Count: 5, Complete: true})
	if !ok || kind != "catchUpEnded" {
		t.Fatalf("kind=%q ok=%v", kind, ok)
	}
	got := payload.(catchUpEndedEvent)
	if got.Room != "" || got.Count != 5 || !got.Complete || got.Error != nil {
		t.Fatalf("payload = %+v", got)
	}
}

func TestEncodeCatchUpEnded_Room(t *testing.T) {
	kind, payload, ok := encodeCatchUpEnded(bisat.CatchUpEnded{
		Room: "room@conference.localhost", Count: 3, Complete: false,
		Err: &bisat.StanzaError{Type: "cancel", Condition: "item-not-found"},
	})
	if !ok || kind != "catchUpEnded" {
		t.Fatalf("kind=%q ok=%v", kind, ok)
	}
	got := payload.(catchUpEndedEvent)
	if got.Room != "room@conference.localhost" || got.Count != 3 || got.Complete {
		t.Fatalf("payload = %+v", got)
	}
	if got.Error == nil || got.Error.Code != "stanza" || got.Error.Condition != "item-not-found" {
		t.Fatalf("error = %+v", got.Error)
	}
}

func TestEncodeCatchUpEnded_StanzaError(t *testing.T) {
	_, payload, _ := encodeCatchUpEnded(bisat.CatchUpEnded{
		Err: &bisat.StanzaError{Type: "wait", Condition: "resource-constraint"},
	})
	got := payload.(catchUpEndedEvent)
	if got.Error == nil || got.Error.Code != "stanza" || got.Error.Condition != "resource-constraint" {
		t.Fatalf("error = %+v, want stanza code", got.Error)
	}
}

func TestEncodeCatchUpEnded_NotSupported(t *testing.T) {
	_, payload, _ := encodeCatchUpEnded(bisat.CatchUpEnded{Err: bisat.ErrNotSupported})
	got := payload.(catchUpEndedEvent)
	if got.Error == nil || got.Error.Code != "notSupported" {
		t.Fatalf("error = %+v, want code notSupported", got.Error)
	}
}

func TestEncodeHistoryEnded(t *testing.T) {
	kind, payload, ok := encodeHistoryEnded(bisat.HistoryEnded{
		ID: "r1", With: "room@conference.localhost", Room: true,
		Count: 4, Oldest: "arch-1", Complete: true,
	})
	if !ok || kind != "historyEnded" {
		t.Fatalf("kind=%q ok=%v", kind, ok)
	}
	got := payload.(historyEndedEvent)
	if got.ID != "r1" || got.With != "room@conference.localhost" || !got.Room ||
		got.Count != 4 || got.Oldest != "arch-1" || !got.Complete || got.Error != nil {
		t.Fatalf("payload = %+v", got)
	}
}

func TestEncodeHistoryEnded_StanzaError(t *testing.T) {
	_, payload, _ := encodeHistoryEnded(bisat.HistoryEnded{
		ID: "r2", Err: &bisat.StanzaError{Type: "cancel", Condition: "item-not-found"},
	})
	got := payload.(historyEndedEvent)
	if got.Error == nil || got.Error.Code != "stanza" || got.Error.Condition != "item-not-found" {
		t.Fatalf("error = %+v", got.Error)
	}
}

func TestFetchHistory_BadJSON(t *testing.T) {
	l := &fakeListener{}
	raw := `{"jid":"a@b","password":"p","storePath":"s","storeKey":"` + validKey() + `"}`
	c, _ := NewClient(raw, l)
	c.FetchHistory("{bad")
	waitResult(t, l)
	e := lastResult(t, l)
	if e.Error == nil || e.Error.Code != "invalidArgument" {
		t.Fatalf("Error = %v, want code invalidArgument", e.Error)
	}
}

func TestFetchHistory_NotConnected(t *testing.T) {
	l := &fakeListener{}
	raw := `{"jid":"a@b","password":"p","storePath":"s","storeKey":"` + validKey() + `"}`
	c, _ := NewClient(raw, l)
	c.FetchHistory(`{"with":"bob@localhost"}`)
	waitResult(t, l)
	e := lastResult(t, l)
	if e.Error == nil || e.Error.Code != "notConnected" {
		t.Fatalf("Error = %v, want code notConnected", e.Error)
	}
}

func lastResult(t *testing.T, l *fakeListener) resultEvent {
	t.Helper()
	l.mu.Lock()
	defer l.mu.Unlock()
	last := l.events[len(l.events)-1]
	if last.kind != "result" {
		t.Fatalf("kind = %q, want result", last.kind)
	}
	var e resultEvent
	if err := json.Unmarshal([]byte(last.json), &e); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	return e
}
