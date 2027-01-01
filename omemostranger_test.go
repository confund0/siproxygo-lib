// SPDX-License-Identifier: AGPL-3.0-only

package bisat

import (
	"encoding/base64"
	"encoding/xml"
	"fmt"
	"log/slog"
	"net"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/confund0/siproxygo-lib/internal/omemo"
	"github.com/confund0/siproxygo-lib/internal/xmpp/jid"
)

func strangerMsg(from, sid string) string {
	b64 := base64.StdEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef"))
	return `<message xmlns="jabber:client" from="` + from + `" to="alice@example.net/phone" type="chat" id="m` + sid + `">` +
		`<encrypted xmlns="urn:xmpp:omemo:2"><header sid="` + sid + `"><keys jid="nobody@example.org"><key rid="1">` + b64 + `</key></keys></header>` +
		`<payload>` + b64 + `</payload></encrypted></message>`
}

func TestSec_OMEMO_StrangerNotForDeviceNoFetch(t *testing.T) {
	s := newSyncClient(t, omemo2{})
	for _, sid := range []string{"11", "12", "13"} {
		if _, err := s.peer.Write([]byte(strangerMsg("mallory@evil.example/x", sid))); err != nil {
			t.Fatal(err)
		}
	}
	noIQ(t, s.peer, s.d)
	s.c.mu.Lock()
	n := len(s.c.omemoUnlisted)
	s.c.mu.Unlock()
	if n != 0 {
		t.Fatalf("omemoUnlisted has %d entries, want 0", n)
	}
	s.logHas(t, "reason=stranger")
}

func TestSec_OMEMO_UnlistedFetchOncePerBare(t *testing.T) {
	s := newSyncClient(t, omemo2{})
	s.c.mu.Lock()
	s.c.contacts[omemoBob] = "both"
	s.c.mu.Unlock()
	if _, err := s.peer.Write([]byte(strangerMsg(omemoBob+"/x", "11"))); err != nil {
		t.Fatal(err)
	}
	q := readIQ(t, s.d, `<items node="`+nsDevices+`">`)
	replyIQ(t, s.peer, q, "error", itemNotFound)

	if _, err := s.peer.Write([]byte(strangerMsg(omemoBob+"/x", "12"))); err != nil {
		t.Fatal(err)
	}
	noIQ(t, s.peer, s.d)
	s.logHas(t, "reason=done")
}

func TestSec_OMEMO_RoomPeerAndOwnFetch(t *testing.T) {
	t.Run("room_occupant", func(t *testing.T) {
		s := newSyncClient(t, omemo2{})
		s.c.roomsMu.Lock()
		s.c.rooms[testRoom] = &mucRoom{jid: jid.MustParse(testRoom), nick: "alice", state: RoomStateJoined,
			info:      DiscoInfo{Features: []string{"muc_nonanonymous", "muc_membersonly"}},
			occupants: map[string]Occupant{"bob": {Nick: "bob", JID: omemoBob + "/x"}}}
		s.c.roomsMu.Unlock()
		if _, err := s.peer.Write([]byte(strangerMsg(omemoBob+"/x", "21"))); err != nil {
			t.Fatal(err)
		}
		q := readIQ(t, s.d, `<items node="`+nsDevices+`">`)
		replyIQ(t, s.peer, q, "error", itemNotFound)
	})
	t.Run("semi_anonymous_room_occupant", func(t *testing.T) {

		s := newSyncClient(t, omemo2{})
		s.c.roomsMu.Lock()
		s.c.rooms[testRoom] = &mucRoom{jid: jid.MustParse(testRoom), nick: "alice", state: RoomStateJoined,
			occupants: map[string]Occupant{"bob": {Nick: "bob", JID: omemoBob + "/x"}}}
		s.c.roomsMu.Unlock()
		if _, err := s.peer.Write([]byte(strangerMsg(omemoBob+"/x", "23"))); err != nil {
			t.Fatal(err)
		}
		noIQ(t, s.peer, s.d)
	})
	t.Run("own_account", func(t *testing.T) {
		s := newSyncClient(t, omemo2{})
		if _, err := s.peer.Write([]byte(strangerMsg("alice@example.net/other", "22"))); err != nil {
			t.Fatal(err)
		}
		q := readIQ(t, s.d, `<items node="`+nsDevices+`">`)
		replyIQ(t, s.peer, q, "error", itemNotFound)
	})
}

func TestSec_OMEMO_UnlistedBaresCapped(t *testing.T) {
	s := newSyncClient(t, omemo2{})
	s.c.mu.Lock()
	s.c.contacts[omemoBob] = "both"
	for i := range omemoMaxUnlistedBares {
		s.c.omemoUnlisted[fmt.Sprintf("other%d@example.net", i)] = true
	}
	s.c.mu.Unlock()
	if _, err := s.peer.Write([]byte(strangerMsg(omemoBob+"/x", "31"))); err != nil {
		t.Fatal(err)
	}
	noIQ(t, s.peer, s.d)
	s.logHas(t, "reason=cap")
}

func TestSec_OMEMO_StrangerKeyExchangeNoReply(t *testing.T) {
	const mallory = "mallory@evil.example"
	t.Run("stranger", func(t *testing.T) {
		n := newOMEMONet()
		cfg := testConfig()
		cfg.TrustNewKey = func(Device) Trust { return TrustTrusted }
		var logs lockedBuf
		cfg.Logger = slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
		c, peer, d := netClient(t, n, cfg)
		m, _ := n.add(t, mallory, nil, 0)
		meet(t, m, omemoV2, c.omemo)
		feed(t, c, peerStanza(t, m, c.omemo.bare, c, "m1", []byte(omemoTestBody), mallory+"/x"))
		noStanzaOut(t, peer, d)
		if !strings.Contains(logs.String(), "event=omemo_empty_skipped") {
			t.Fatalf("log wants event=omemo_empty_skipped:\n%s", logs.String())
		}
	})
	t.Run("roster_both", func(t *testing.T) {
		n := newOMEMONet()
		cfg := testConfig()
		cfg.TrustNewKey = func(Device) Trust { return TrustTrusted }
		c, peer, d := netClient(t, n, cfg)
		c.mu.Lock()
		c.contacts[mallory] = "both"
		c.mu.Unlock()
		m, _ := n.add(t, mallory, nil, 0)
		meet(t, m, omemoV2, c.omemo)
		feed(t, c, peerStanza(t, m, c.omemo.bare, c, "m1", []byte(omemoTestBody), mallory+"/x"))
		var msg sentStanza
		for msg.XMLName.Local == "" {
			var s sentStanza
			if err := d.Decode(&s); err != nil {
				t.Fatal(err)
			}
			switch s.XMLName.Local {
			case "iq":
				replyIQ(t, peer, peerIQ{ID: s.ID, Type: s.Type, To: s.To, Inner: s.Inner}, "error", itemNotFound)
			case "message":
				msg = s
			}
		}
		if strings.Contains(msg.Inner, "<body") {
			t.Fatalf("got reply with a body %s, want an empty OMEMO message", msg.Inner)
		}
	})
}

func noStanzaOut(t *testing.T, peer net.Conn, d *xml.Decoder) {
	t.Helper()
	if err := peer.SetReadDeadline(time.Now().Add(300 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	for {
		var s sentStanza
		if err := d.Decode(&s); err != nil {
			return
		}
		if s.XMLName.Local == "iq" || s.XMLName.Local == "message" {
			t.Fatalf("client wrote %s %s, want nothing to a stranger", s.XMLName.Local, s.Inner)
		}
	}
}

func TestSec_OMEMO_StrangerNoHeartbeat(t *testing.T) {
	r := newRecvTest(t, omemoV2, nil)
	r.c.mu.Lock()
	r.c.contacts[omemoBob] = "both"
	r.c.mu.Unlock()
	feed(t, r.c, r.stanza(t, "kex", []byte(omemoTestBody)))
	if _, err := r.bob.decrypt(r.readEmpty(t)); err != nil {
		t.Fatal(err)
	}
	r.c.mu.Lock()
	delete(r.c.contacts, omemoBob)
	r.c.mu.Unlock()
	for i := range 55 {
		feed(t, r.c, r.stanza(t, fmt.Sprint("m", i), []byte(omemoTestBody)))
	}
	r.quiet(t)
}

func TestSec_OMEMO_StrangerDevicePushNoFetch(t *testing.T) {
	const mallory = "mallory@evil.example"
	s := newSyncClient(t, omemo2{})
	if _, err := s.peer.Write([]byte(pepMsg(mallory, `<items node="`+nsDevices+`"><item id="current"/></items>`))); err != nil {
		t.Fatal(err)
	}
	noIQ(t, s.peer, s.d)
	s.logHas(t, "event=omemo_push_dropped")
}

func TestSec_OMEMO_StrangerDevicePushNotStored(t *testing.T) {
	const mallory = "mallory@evil.example"
	s := newSyncClient(t, omemo2{})
	if _, err := s.peer.Write([]byte(listEvent(t, omemo2{}, mallory, omemo.ListedDevice{ID: 1}, omemo.ListedDevice{ID: 2}))); err != nil {
		t.Fatal(err)
	}
	noIQ(t, s.peer, s.d)
	devs, err := s.c.omemo.st.devices(mallory)
	if err != nil {
		t.Fatal(err)
	}
	if len(devs) != 0 {
		t.Fatalf("devices %+v, want none stored for a stranger push", devs)
	}
}

func TestSec_OMEMO_DevicePushAllowedSenders(t *testing.T) {
	const trent = "trent@example.net"
	cases := []struct {
		name  string
		from  string
		setup func(s *syncClient)
	}{
		{"roster_none", trent, func(s *syncClient) {
			s.c.mu.Lock()
			s.c.contacts[trent] = "none"
			s.c.mu.Unlock()
		}},
		{"watched", trent, func(s *syncClient) {
			s.c.mu.Lock()
			s.c.omemoWatched[trent] = true
			s.c.mu.Unlock()
		}},
		{"room_occupant", trent, func(s *syncClient) {
			s.c.roomsMu.Lock()
			s.c.rooms[testRoom] = &mucRoom{jid: jid.MustParse(testRoom), nick: "alice", state: RoomStateJoined,
				info:      DiscoInfo{Features: []string{"muc_nonanonymous"}},
				occupants: map[string]Occupant{"trent": {Nick: "trent", JID: trent + "/x"}}}
			s.c.roomsMu.Unlock()
		}},
		{"own_account", "", func(*syncClient) {}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := newSyncClient(t, omemo2{})
			tc.setup(s)
			bare := tc.from
			if bare == "" {
				bare = s.c.omemo.bare
			}
			if _, err := s.peer.Write([]byte(listEvent(t, omemo2{}, tc.from, omemo.ListedDevice{ID: 7}))); err != nil {
				t.Fatal(err)
			}
			waitEvent(t, s.ch)
			devs, err := s.c.omemo.st.devices(bare)
			if err != nil {
				t.Fatal(err)
			}
			if !slices.ContainsFunc(devs, func(d omemoDevice) bool { return d.ID == 7 }) {
				t.Fatalf("devices %+v, want id 7 stored", devs)
			}
		})
	}
}
