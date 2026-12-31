// SPDX-License-Identifier: AGPL-3.0-only

package bisat

import (
	"context"
	"crypto/sha1"
	"errors"
	"log/slog"
	"slices"
	"strings"
	"testing"

	"github.com/confund0/siproxygo-lib/internal/jingle"
	"github.com/confund0/siproxygo-lib/internal/omemo"
	"github.com/confund0/siproxygo-lib/internal/sce"
	"github.com/confund0/siproxygo-lib/internal/xmpp/jid"
)

const (
	offOMEMO2 = `<encrypted xmlns="urn:xmpp:omemo:2"><header sid="7"><keys jid="alice@example.net">` +
		`<key rid="1">AAAA</key></keys></header><payload>AAAA</payload></encrypted>`
	offAxolotl = `<encrypted xmlns="eu.siacs.conversations.axolotl"><header sid="7"><key rid="1">AAAA</key>` +
		`<iv>AAAAAAAAAAAAAAAA</iv></header><payload>AAAA</payload></encrypted>`

	offAxolotlKeyTransport = `<encrypted xmlns="eu.siacs.conversations.axolotl"><header sid="7"><key rid="1">AAAA</key>` +
		`<iv>AAAAAAAAAAAAAAAA</iv></header></encrypted>`

	offOMEMO2KeyTransport = `<encrypted xmlns="urn:xmpp:omemo:2"><header sid="7"><keys jid="alice@example.net">` +
		`<key rid="1">AAAA</key></keys></header></encrypted>`
)

func TestFeaturesOff_OMEMONoDevice(t *testing.T) {
	t.Parallel()
	c, _ := offClient(t, FeatureOMEMO)
	if c.omemo != nil {
		t.Fatalf("c.omemo = %v, want nil", c.omemo)
	}
	if id := c.OMEMODeviceID(); id != 0 {
		t.Fatalf("OMEMODeviceID() = %d, want 0", id)
	}
	if fp := c.OwnFingerprint(); fp != "" {
		t.Fatalf("OwnFingerprint() = %q, want empty", fp)
	}
	n := 0
	for range c.store.scanRange([]byte(omemoNS), nil, nil) {
		n++
	}
	if n != 0 {
		t.Fatalf("store has %d omemo keys, want none", n)
	}
}

func TestFeaturesOff_OMEMODisco(t *testing.T) {
	t.Parallel()
	c, _ := offClient(t, FeatureOMEMO)
	out := feedOut(t, c, `<iq xmlns="jabber:client" type="get" id="d1" from="bob@example.net/x"><query xmlns="http://jabber.org/protocol/disco#info"/></iq>`)
	_, inf := ownInfoReply(t, out)
	var features []string
	for _, f := range inf.Features {
		features = append(features, f.Var)
	}
	for _, v := range []string{
		"urn:xmpp:omemo:2:devices+notify", "eu.siacs.conversations.axolotl.devicelist+notify",
		sce.NS, jingle.NSJET, jingle.NSJETOMEMO,
	} {
		if slices.Contains(features, v) {
			t.Fatalf("feature %s present, want dropped", v)
		}
	}
	for _, v := range []string{"urn:xmpp:eme:0", "urn:xmpp:bookmarks:1+notify"} {
		if !slices.Contains(features, v) {
			t.Fatalf("feature %s missing, want kept", v)
		}
	}
	if got := inf.Hash(sha1.New()); got != c.capsVer {
		t.Fatalf("reply hash %s, want capsVer %s", got, c.capsVer)
	}
}

func TestFeaturesOff_OMEMOCalls(t *testing.T) {
	t.Parallel()
	c, _ := offClient(t, FeatureOMEMO)
	ctx := context.Background()
	fp := strings.Repeat("ab", 32)
	cases := []struct {
		name string
		fn   func() error
	}{
		{"Devices", func() error { _, err := c.Devices(ctx, "bob@example.net"); return err }},
		{"KnownDevices", func() error { _, err := c.KnownDevices("bob@example.net"); return err }},
		{"SetTrust", func() error { return c.SetTrust("bob@example.net", 1, TrustTrusted) }},
		{"VerifyFingerprint", func() error { _, err := c.VerifyFingerprint("bob@example.net", 1, fp); return err }},
		{"ResetSession", func() error { return c.ResetSession(ctx, "bob@example.net", 1) }},
		{"ClearOtherDevices", func() error { return c.ClearOtherDevices(ctx) }},
		{"SendEncrypted", func() error { _, err := c.SendEncrypted(ctx, "bob@example.net", "hi", nil); return err }},
		{"SendRoomEncrypted", func() error { _, err := c.SendRoomEncrypted(ctx, testRoom, "hi", nil); return err }},
		{"RoomMembers", func() error { _, err := c.RoomMembers(testRoom); return err }},
		{"SendFile", func() error {
			_, err := c.SendFile(ctx, "bob@example.net/x", FileSend{Name: "a.bin", Size: 1, Encrypt: true}, strings.NewReader("x"))
			return err
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.fn(); !errors.Is(err, ErrNotAllowed) {
				t.Fatalf("%s: err = %v, want ErrNotAllowed", tc.name, err)
			}
		})
	}

	if _, err := c.SendFile(ctx, "bob@example.net/x", FileSend{Name: "a.bin", Size: 1}, strings.NewReader("x")); errors.Is(err, ErrNotAllowed) {
		t.Fatalf("plain SendFile: err = %v, want not ErrNotAllowed", err)
	}
}

func TestFeaturesOff_OMEMOReceive(t *testing.T) {
	t.Parallel()
	t.Run("chat_v2", func(t *testing.T) {
		t.Parallel()
		c, ch := offClient(t, FeatureOMEMO)
		feed(t, c, `<message xmlns="jabber:client" from="bob@example.net/a" to="alice@example.net/phone" type="chat" id="m1">`+
			offOMEMO2+`<body>fallback</body></message>`)
		wantFailed(t, nextMsg(t, ch), ErrEncryptionUnsupported, DecryptFailed{ID: "m1", From: "bob@example.net/a",
			To: c.jid.String(), Type: "chat", Device: 7, Version: VersionOMEMO2, Namespace: omemo.NS})
		noEvent(t, ch)
	})
	t.Run("chat_axolotl", func(t *testing.T) {
		t.Parallel()
		c, ch := offClient(t, FeatureOMEMO)
		feed(t, c, `<message xmlns="jabber:client" from="bob@example.net/a" to="alice@example.net/phone" type="chat" id="m1">`+
			offAxolotl+`<body>fallback</body></message>`)
		wantFailed(t, nextMsg(t, ch), ErrEncryptionUnsupported, DecryptFailed{ID: "m1", From: "bob@example.net/a",
			To: c.jid.String(), Type: "chat", Device: 7, Version: VersionAxolotl, Namespace: omemo.AxolotlNS})
		noEvent(t, ch)
	})
	t.Run("both", func(t *testing.T) {
		t.Parallel()
		c, ch := offClient(t, FeatureOMEMO)
		feed(t, c, `<message xmlns="jabber:client" from="bob@example.net/a" to="alice@example.net/phone" type="chat" id="m1">`+
			offOMEMO2+offAxolotl+`<body>fallback</body></message>`)
		wantFailed(t, nextMsg(t, ch), ErrEncryptionUnsupported, DecryptFailed{ID: "m1", From: "bob@example.net/a",
			To: c.jid.String(), Type: "chat", Device: 7, Version: VersionOMEMO2, Namespace: omemo.NS})
		noEvent(t, ch)
	})
	t.Run("groupchat", func(t *testing.T) {
		t.Parallel()
		c, ch := offClient(t, FeatureOMEMO)

		c.roomsMu.Lock()
		c.rooms[testRoom] = &mucRoom{jid: jid.MustParse(testRoom), nick: "alice", state: RoomStateJoined}
		c.roomsMu.Unlock()
		feed(t, c, `<message xmlns="jabber:client" from="`+testRoom+`/bob" to="alice@example.net/phone" type="groupchat" id="m1">`+
			offOMEMO2+`</message>`)
		df, ok := nextMsg(t, ch).(DecryptFailed)
		if !ok || !errors.Is(df.Err, ErrEncryptionUnsupported) || df.Namespace != omemo.NS || df.Device != 7 {
			t.Fatalf("got %#v, want DecryptFailed wrapping ErrEncryptionUnsupported, namespace %s, device 7", df, omemo.NS)
		}
	})
	t.Run("carbon", func(t *testing.T) {
		t.Parallel()
		c, ch := offClient(t, FeatureOMEMO)
		inner := `<message xmlns="jabber:client" from="` + c.jid.Bare().String() + `/other" to="bob@example.net" type="chat" id="m1">` +
			offOMEMO2 + `</message>`
		feed(t, c, carbon("sent", "", "", inner))
		df, ok := nextMsg(t, ch).(DecryptFailed)
		if !ok || !errors.Is(df.Err, ErrEncryptionUnsupported) || !df.Sent || df.Source != SourceCarbon {
			t.Fatalf("got %#v, want DecryptFailed wrapping ErrEncryptionUnsupported, Sent true, Source SourceCarbon", df)
		}
	})
}

func TestFeaturesOff_OMEMOReceiveEmpty(t *testing.T) {
	t.Parallel()
	t.Run("axolotl", func(t *testing.T) {
		t.Parallel()
		c, ch := offClient(t, FeatureOMEMO)
		feed(t, c, `<message xmlns="jabber:client" from="bob@example.net/a" to="alice@example.net/phone" type="chat" id="m1">`+
			offAxolotlKeyTransport+`</message>`)
		noEvent(t, ch)
	})
	t.Run("omemo2", func(t *testing.T) {
		t.Parallel()
		c, ch := offClient(t, FeatureOMEMO)
		feed(t, c, `<message xmlns="jabber:client" from="bob@example.net/a" to="alice@example.net/phone" type="chat" id="m1">`+
			offOMEMO2KeyTransport+`</message>`)
		noEvent(t, ch)
	})
}

func TestFeaturesOff_OMEMOMAM(t *testing.T) {
	t.Parallel()
	m := newMAMTest(t, func(cfg *Config) { cfg.Off = []Feature{FeatureOMEMO} })
	setRec(t, m.c, mamRec{Top: "r0"})
	done := runCatchup(m.c, false)
	q := readMAM(t, m.d)
	inner := `<message xmlns="jabber:client" id="m1" type="chat" from="bob@example.net/a">` + offOMEMO2 + `</message>`
	answer(t, m.peer, q, []mamRes{{"r1", stamp(1), inner}}, true)
	var df DecryptFailed
	for ok := false; !ok; df, ok = waitEvent(t, m.ch).(DecryptFailed) {
	}
	if df.StanzaID != "r1" || !errors.Is(df.Err, ErrEncryptionUnsupported) {
		t.Fatalf("got %+v, want StanzaID r1 wrapping ErrEncryptionUnsupported", df)
	}
	waitDone(t, done)
}

func TestFeaturesOff_OMEMORoomCatchUp(t *testing.T) {
	t.Parallel()
	m := newMAMTest(t, func(cfg *Config) { cfg.Off = []Feature{FeatureOMEMO} })
	archiveJoin(t, m, JoinOptions{})
	q := readMAM(t, m.d)
	answer(t, m.peer, q, []mamRes{roomRes("r1", "bob", 1)}, true)
	nextEvent[MessageReceived](t, m.ch)
	e := nextEvent[CatchUpEnded](t, m.ch)
	if e.Room != testRoom || e.Count != 1 || !e.Complete || e.Err != nil {
		t.Fatalf("got %+v", e)
	}
	if got := states(m.ch); slices.Contains(got, StateFailed) {
		t.Fatalf("states %v after the catch-up, want no failed", got)
	}
}

func TestFeaturesOff_OMEMOHistory(t *testing.T) {
	t.Parallel()
	m := newMAMTest(t, func(cfg *Config) { cfg.Off = []Feature{FeatureOMEMO} })
	done := runCatchup(m.c, false)
	answer(t, m.peer, readMAM(t, m.d), nil, true)
	waitDone(t, done)
	nextEvent[CatchUpEnded](t, m.ch)
	if _, err := m.c.FetchHistory(HistoryQuery{With: "bob@example.net"}); err != nil {
		t.Fatal(err)
	}
	answer(t, m.peer, readMAM(t, m.d), []mamRes{res("r1", 1)}, true)
	nextEvent[MessageReceived](t, m.ch)
	e := nextEvent[HistoryEnded](t, m.ch)
	if !e.Complete || e.Err != nil {
		t.Fatalf("got %+v, want Complete true, no err", e)
	}
	if got := states(m.ch); slices.Contains(got, StateFailed) {
		t.Fatalf("states %v after FetchHistory, want no failed", got)
	}
}

func TestFeaturesOff_OMEMORoomJoin(t *testing.T) {
	t.Parallel()
	ch := make(chan Event, 64)
	cfg := testConfig()
	cfg.Off = []Feature{FeatureOMEMO}
	cfg.OnEvent = func(e Event) { ch <- e }
	c, peer, d := servedClient(t, cfg)
	joinRoom(t, c, peer, d, ch, "muc_nonanonymous", "muc_membersonly")
	noIQ(t, peer, d)
}

func TestFeaturesOff_OMEMOJETOfferRefused(t *testing.T) {
	t.Parallel()
	cfg := testConfig()
	cfg.Off = []Feature{FeatureOMEMO}
	ch := make(chan Event, 64)
	cfg.OnEvent = func(e Event) { ch <- e }
	p := newCallPeerCfg(t, cfg, ch)
	p.startSender()

	j := &jingle.Jingle{Action: jingle.ActionSessionInitiate, Initiator: callPeerJID, SID: "sid",
		Contents: []jingle.Content{{Creator: "initiator", Name: "file", Senders: jingle.SendersInitiator,
			FileDesc: &jingle.FileDescription{File: jingle.File{Name: "x.bin", Size: "4"}},
			IBB:      &jingle.IBBTransport{SID: "ibb-sid", BlockSize: 4096},
			Security: &jingle.Security{Name: "file", Cipher: jingle.CipherAES128GCM, Type: omemo.AxolotlNS, Envelope: []byte(offAxolotlKeyTransport)},
		}},
	}
	p.write(peerSet(t, "fi1", j))
	p.result("fi1")
	term := p.readJingle(jingle.ActionSessionTerminate)
	if term.Jingle.SID != j.SID || term.Jingle.Reason == nil || term.Jingle.Reason.Condition != string(ReasonSecurityError) {
		t.Fatalf("got terminate %+v, want sid %s reason %s", term.Jingle, j.SID, ReasonSecurityError)
	}
	var ended FileOfferEnded
	for ok := false; !ok; ended, ok = waitEvent(t, ch).(FileOfferEnded) {
	}
	if ended.Reason != ReasonSecurityError || !errors.Is(ended.Err, ErrNotAllowed) {
		t.Fatalf("got %+v, want Reason %s wrapping ErrNotAllowed", ended, ReasonSecurityError)
	}
	wantNoFileOffer(t, ch)
}

func TestFeaturesOff_OMEMONoSync(t *testing.T) {
	t.Parallel()
	srv := newSMServer(t)
	cfg := testConfig()
	cfg.Off = []Feature{FeatureOMEMO}
	log := &lockedBuf{}
	cfg.Logger = slog.New(slog.NewTextHandler(log, &slog.HandlerOptions{Level: slog.LevelDebug}))
	recorded := make(chan string, 16)
	srv.iq = func(inner string) (string, string) {
		if strings.Contains(inner, "omemo") || strings.Contains(inner, "axolotl") {
			recorded <- inner
		}
		if strings.Contains(inner, "disco#info") {
			return "result", ownDisco(nsPublishOptions)
		}
		return "", ""
	}
	c, ch := smClient(t, cfg, srv)
	t.Cleanup(func() { t.Log(log.String()) })
	if err := c.Connect(context.Background()); err != nil {
		t.Fatal(err)
	}

	srv.until(t, "presence")
	srv.until(t, "iq")
	waitConnected(t, ch)
	if _, err := c.DiscoInfo(context.Background(), "example.net", ""); err != nil {
		t.Fatal(err)
	}
	if len(recorded) != 0 {
		t.Fatalf("IQ seen %s, want none mentioning omemo/axolotl", <-recorded)
	}
}
