// SPDX-License-Identifier: AGPL-3.0-only

package bisat

import (
	"context"
	"crypto/rand"
	"crypto/sha1"
	"encoding/xml"
	"fmt"
	"io"
	"log/slog"
	"net"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/confund0/siproxygo-lib/internal/sce"
	"github.com/confund0/siproxygo-lib/internal/xmpp"
	"github.com/confund0/siproxygo-lib/internal/xmpp/crypto"
	"github.com/confund0/siproxygo-lib/internal/xmpp/disco"
	"github.com/confund0/siproxygo-lib/internal/xmpp/disco/info"
	"github.com/confund0/siproxygo-lib/internal/xmpp/jid"
)

const peerCapsNode = "urn:example:node"

const peerInfo = `<identity category="client" type="pc" name="Bob"/><feature var="urn:example:a"/>` +
	`<x xmlns="jabber:x:data" type="result"><field var="FORM_TYPE" type="hidden"><value>urn:example:f</value></field>` +
	`<field var="k"><value>v</value></field></x>`

func infoVer(t *testing.T, payload string) string {
	t.Helper()
	var inf disco.Info
	if err := xml.Unmarshal([]byte(`<query xmlns="`+disco.NSInfo+`">`+payload+`</query>`), &inf); err != nil {
		t.Fatal(err)
	}
	return inf.Hash(sha1.New())
}

func capsPresence(t *testing.T, peer net.Conn, from, hash, ver string) {
	t.Helper()
	c := ""
	if ver != "" {
		if hash != "" {
			hash = ` hash="` + hash + `"`
		}
		c = `<c xmlns="` + disco.NSCaps + `"` + hash + ` node="` + peerCapsNode + `" ver="` + ver + `"/>`
	}
	if _, err := io.WriteString(peer, `<presence xmlns="jabber:client" from="`+from+`">`+c+`</presence>`); err != nil {
		t.Fatal(err)
	}
}

func replyFrom(t *testing.T, peer net.Conn, from string, q peerQuery, payload string) {
	t.Helper()
	_, err := io.WriteString(peer, `<iq xmlns="jabber:client" type="result" from="`+from+`" id="`+q.ID+
		`"><query xmlns="`+q.Query.XMLName.Space+`">`+payload+`</query></iq>`)
	if err != nil {
		t.Fatal(err)
	}
}

func queryNode(q peerQuery) (node string, ok bool) {
	i := slices.IndexFunc(q.Query.Attrs, func(a xml.Attr) bool { return a.Name.Local == "node" })
	if i < 0 {
		return "", false
	}
	return q.Query.Attrs[i].Value, true
}

func serveSync(t *testing.T, c *Client, peer net.Conn, d *xml.Decoder) {
	t.Helper()
	if _, err := io.WriteString(peer, `<iq xmlns="jabber:client" type="get" id="sync" from="example.net"><ping xmlns="urn:xmpp:ping"/></iq>`); err != nil {
		t.Fatal(err)
	}
	var iq struct {
		ID string `xml:"id,attr"`
	}
	if err := d.Decode(&iq); err != nil {
		t.Fatal(err)
	}
	if iq.ID != "sync" {
		t.Fatalf("read stanza id %q, want the sync reply", iq.ID)
	}
	laneDrained(t, c.r.presence)
}

func capsKeys(t *testing.T, c *Client) int {
	t.Helper()
	n := 0
	for _, err := range c.store.s.Scan([]byte(capsNS), nil, nil, false, 0) {
		if err != nil {
			t.Fatal(err)
		}
		n++
	}
	return n
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	for range 500 {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("no %s within 5s", what)
}

func noFetch(t *testing.T, c *Client) {
	t.Helper()
	c.mu.Lock()
	n := len(c.capsFetching)
	c.mu.Unlock()
	if n != 0 {
		t.Fatalf("%d caps fetches run, want none", n)
	}
}

func cachedInfo(t *testing.T, c *Client, to string) DiscoInfo {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	inf, err := c.DiscoInfo(ctx, to, "")
	if err != nil {
		t.Fatalf("DiscoInfo %s: %v, want an answer with no IQ", to, err)
	}
	return inf
}

func queriedInfo(t *testing.T, c *Client, peer net.Conn, d *xml.Decoder, to string) peerQuery {
	t.Helper()
	errc := make(chan error, 1)
	go func() {
		_, err := c.DiscoInfo(context.Background(), to, "")
		errc <- err
	}()
	q := readQuery(t, d)
	replyFrom(t, peer, to, q, peerInfo)
	if err := <-errc; err != nil {
		t.Fatal(err)
	}
	return q
}

func wantBob(t *testing.T, inf DiscoInfo) {
	t.Helper()
	if len(inf.Identities) != 1 || inf.Identities[0].Name != "Bob" || !slices.Equal(inf.Features, []string{"urn:example:a"}) {
		t.Fatalf("info %+v, want the identity Bob and feature urn:example:a", inf)
	}
}

func capsClient(t *testing.T, cfg Config) (*Client, net.Conn, *xml.Decoder) {
	t.Helper()
	c, peer, d := servedClient(t, cfg)
	if _, err := io.WriteString(peer, rosterResult(c, `<item jid="bob@example.net"/><item jid="carol@example.net"/>`)); err != nil {
		t.Fatal(err)
	}
	serveSync(t, c, peer, d)
	return c, peer, d
}

func cachedBob(t *testing.T, cfg Config) (*Client, net.Conn, *xml.Decoder, peerQuery) {
	t.Helper()
	c, peer, d := capsClient(t, cfg)
	capsPresence(t, peer, "bob@example.net/x", "sha-1", infoVer(t, peerInfo))
	q := readQuery(t, d)
	replyFrom(t, peer, "bob@example.net/x", q, peerInfo)
	waitFor(t, "caps key", func() bool { return capsKeys(t, c) == 1 })
	waitFor(t, "fetch end", func() bool {
		c.mu.Lock()
		defer c.mu.Unlock()
		return len(c.capsFetching) == 0
	})
	return c, peer, d, q
}

func TestXEP0115_5_4_VerifiedCached(t *testing.T) {
	t.Parallel()
	c, _, _, _ := cachedBob(t, testConfig())
	wantBob(t, cachedInfo(t, c, "bob@example.net/x"))
}

func TestXEP0115_6_2_QueryToFullJIDWithNode(t *testing.T) {
	t.Parallel()
	_, _, _, q := cachedBob(t, testConfig())
	if q.To != "bob@example.net/x" {
		t.Errorf("query to %q, want the full JID", q.To)
	}
	if node, ok := queryNode(q); node != peerCapsNode+"#"+infoVer(t, peerInfo) {
		t.Errorf("query node %q (%v), want node#ver", node, ok)
	}
}

func TestXEP0115_5_4_MismatchNotCached(t *testing.T) {
	t.Parallel()
	c, peer, d := capsClient(t, testConfig())
	capsPresence(t, peer, "bob@example.net/x", "sha-1", "bogus")
	replyFrom(t, peer, "bob@example.net/x", readQuery(t, d), peerInfo)
	waitFor(t, "JID info", func() bool {
		c.mu.Lock()
		defer c.mu.Unlock()
		_, ok := c.jidInfo["bob@example.net/x"]
		return ok && len(c.capsFetching) == 0
	})
	if n := capsKeys(t, c); n != 0 {
		t.Fatalf("%d caps keys, want none", n)
	}
	wantBob(t, cachedInfo(t, c, "bob@example.net/x"))
	capsPresence(t, peer, "bob@example.net/x", "sha-1", "bogus")
	serveSync(t, c, peer, d)
	noFetch(t, c)
}

func TestXEP0115_5_4_IllFormed(t *testing.T) {
	t.Parallel()
	c, peer, d := capsClient(t, testConfig())
	bad := peerInfo + `<feature var="urn:example:a"/>`
	capsPresence(t, peer, "bob@example.net/x", "sha-1", infoVer(t, bad))
	replyFrom(t, peer, "bob@example.net/x", readQuery(t, d), bad)
	waitFor(t, "JID info", func() bool {
		c.mu.Lock()
		defer c.mu.Unlock()
		_, ok := c.jidInfo["bob@example.net/x"]
		return ok && len(c.capsFetching) == 0
	})
	if n := capsKeys(t, c); n != 0 {
		t.Fatalf("%d caps keys, want none for an ill-formed reply", n)
	}
}

func TestXEP0115_5_4_UnknownHashIgnored(t *testing.T) {
	t.Parallel()
	c, peer, d := capsClient(t, testConfig())
	capsPresence(t, peer, "bob@example.net/x", "foo", infoVer(t, peerInfo))
	serveSync(t, c, peer, d)
	noFetch(t, c)
	q := queriedInfo(t, c, peer, d, "bob@example.net/x")
	if node, ok := queryNode(q); ok {
		t.Errorf("query node %q, want none", node)
	}
	if n := capsKeys(t, c); n != 0 {
		t.Errorf("%d caps keys, want none", n)
	}
}

func TestXEP0115_13_NoHashIgnored(t *testing.T) {
	t.Parallel()
	c, peer, d := capsClient(t, testConfig())
	capsPresence(t, peer, "bob@example.net/x", "", infoVer(t, peerInfo))
	serveSync(t, c, peer, d)
	noFetch(t, c)
	if n := capsKeys(t, c); n != 0 {
		t.Errorf("%d caps keys, want none", n)
	}
}

func featureClient(t *testing.T, cfg Config, feature string) (*Client, net.Conn, *xml.Decoder) {
	t.Helper()
	p1, peer := net.Pipe()
	c, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { peer.Close(); p1.Close(); c.Close() })
	if err := peer.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	c.openFn = func(ctx context.Context, _ target) (*xmpp.Session, error) {
		features := xmpp.NewNegotiator(func(*xmpp.Session, *xmpp.StreamConfig) xmpp.StreamConfig {
			return xmpp.StreamConfig{Features: []xmpp.StreamFeature{serverCapsFeature()}}
		})
		return xmpp.NewSession(ctx, jid.MustParse("example.net"), c.jid, c.newLiveConn(p1), 0, features)
	}
	errc := make(chan error, 1)
	go func() { errc <- c.Connect(context.Background()) }()

	d := xml.NewDecoder(peer)
	for {
		tok, err := d.Token()
		if err != nil {
			t.Fatal(err)
		}
		if s, ok := tok.(xml.StartElement); ok && s.Name.Local == "stream" {
			break
		}
	}
	_, err = io.WriteString(peer, `<stream:stream xmlns="jabber:client" xmlns:stream="http://etherx.jabber.org/streams"`+
		` from="example.net" to="alice@example.net" id="s1" version="1.0"><stream:features>`+
		feature+`</stream:features>`)
	if err != nil {
		t.Fatal(err)
	}
	if err := <-errc; err != nil {
		t.Fatal(err)
	}

	for range 2 {
		var q peerIQ
		if err := d.Decode(&q); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(q.Inner, nsDevices) && !(q.To == "alice@example.net" && strings.Contains(q.Inner, disco.NSInfo)) {
			t.Fatalf("got IQ to %q %s, want the device list or the account disco#info", q.To, q.Inner)
		}
	}
	return c, peer, d
}

func TestXEP0115_6_3_ServerCapsToStreamFrom(t *testing.T) {
	t.Parallel()
	ver := infoVer(t, peerInfo)
	c, peer, d := featureClient(t, testConfig(), `<c xmlns="`+disco.NSCaps+`" hash="sha-1" node="`+peerCapsNode+`" ver="`+ver+`"/>`)
	q := queriedInfo(t, c, peer, d, "example.net")
	if node, _ := queryNode(q); q.To != "example.net" || node != peerCapsNode+"#"+ver {
		t.Fatalf("query to %q node %q, want example.net and node#ver", q.To, node)
	}
	if n := capsKeys(t, c); n != 1 {
		t.Errorf("%d caps keys, want 1", n)
	}
}

func TestXEP0115_8_2_CacheAcrossSessions(t *testing.T) {
	t.Parallel()
	cfg := testConfig()
	cfg.Store, cfg.StoreKey = NewMemStore(), make([]byte, 32)
	cachedBob(t, cfg)

	c, peer, d := capsClient(t, cfg)
	capsPresence(t, peer, "bob@example.net/x", "sha-1", infoVer(t, peerInfo))
	serveSync(t, c, peer, d)

	waitFor(t, "fetch end", func() bool {
		c.mu.Lock()
		defer c.mu.Unlock()
		return len(c.capsFetching) == 0
	})
	wantBob(t, cachedInfo(t, c, "bob@example.net/x"))
}

func TestXEP0030_6_1_CachedCapsNoQuery(t *testing.T) {
	t.Parallel()
	c, _, _, _ := cachedBob(t, testConfig())
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if ok, err := c.HasFeature(ctx, "bob@example.net/x", "urn:example:a"); !ok || err != nil {
		t.Fatalf("HasFeature: %v, %v; want true with no IQ", ok, err)
	}
}

func TestXEP0115_8_3_NoCapsQueries(t *testing.T) {
	t.Parallel()
	c, peer, d := capsClient(t, testConfig())
	q := queriedInfo(t, c, peer, d, "bob@example.net/x")
	if node, ok := queryNode(q); q.To != "bob@example.net/x" || ok {
		t.Fatalf("query to %q node %q, want bob@example.net/x and no node", q.To, node)
	}
}

func TestXEP0115_8_4_PresenceWithoutCapsKeepsCaps(t *testing.T) {
	t.Parallel()
	c, peer, d, _ := cachedBob(t, testConfig())
	capsPresence(t, peer, "bob@example.net/x", "", "")
	serveSync(t, c, peer, d)
	wantBob(t, cachedInfo(t, c, "bob@example.net/x"))
}

func TestSec_Caps_SameBareOneFetch(t *testing.T) {
	t.Parallel()
	c, peer, d := capsClient(t, testConfig())
	ver := infoVer(t, peerInfo)
	capsPresence(t, peer, "bob@example.net/x", "sha-1", ver)
	capsPresence(t, peer, "bob@example.net/y", "sha-1", ver)
	q := readQuery(t, d)
	serveSync(t, c, peer, d)
	c.mu.Lock()
	n := len(c.capsFetching)
	c.mu.Unlock()
	if n != 1 {
		t.Fatalf("%d caps fetches, want 1", n)
	}
	replyFrom(t, peer, q.To, q, peerInfo)
	waitFor(t, "caps key", func() bool { return capsKeys(t, c) == 1 })
	wantBob(t, cachedInfo(t, c, "bob@example.net/y"))
}

func TestCaps_UnavailableDropsCaps(t *testing.T) {
	t.Parallel()
	c, peer, d, _ := cachedBob(t, testConfig())
	unavailable := func(from string) {
		t.Helper()
		if _, err := io.WriteString(peer, `<presence xmlns="jabber:client" type="unavailable" from="`+from+`"/>`); err != nil {
			t.Fatal(err)
		}
		serveSync(t, c, peer, d)
	}
	unavailable("bob@example.net/x")
	queriedInfo(t, c, peer, d, "bob@example.net/x")

	capsPresence(t, peer, "bob@example.net/x", "sha-1", infoVer(t, peerInfo))
	unavailable("bob@example.net")
	q := queriedInfo(t, c, peer, d, "bob@example.net/x")
	if node, ok := queryNode(q); ok {
		t.Fatalf("query node %q, want none", node)
	}
}

func TestXEP0115_6_3_ServerNoHashLogged(t *testing.T) {
	t.Parallel()
	var buf logBuf
	cfg := testConfig()
	cfg.Logger = slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	featureClient(t, cfg, `<c xmlns="`+disco.NSCaps+`" node="`+peerCapsNode+`" ver="x"/>`)
	if !strings.Contains(buf.String(), "event=caps_ignored reason=no_hash") {
		t.Fatalf("log %q, want caps_ignored with reason no_hash", buf.String())
	}
}

func TestXEP0115_5_4_MismatchOtherJIDQueried(t *testing.T) {
	t.Parallel()
	c, peer, d := capsClient(t, testConfig())
	capsPresence(t, peer, "bob@example.net/x", "sha-1", "bogus")
	replyFrom(t, peer, "bob@example.net/x", readQuery(t, d), peerInfo)
	waitFor(t, "JID info", func() bool {
		c.mu.Lock()
		defer c.mu.Unlock()
		_, ok := c.jidInfo["bob@example.net/x"]
		return ok && len(c.capsFetching) == 0
	})
	capsPresence(t, peer, "carol@example.net/y", "sha-1", "bogus")
	q := readQuery(t, d)
	if node, _ := queryNode(q); q.To != "carol@example.net/y" || node != peerCapsNode+"#bogus" {
		t.Fatalf("query to %q node %q, want carol@example.net/y and node#bogus", q.To, node)
	}
	replyFrom(t, peer, q.To, q, peerInfo)
	waitFor(t, "JID info", func() bool {
		c.mu.Lock()
		defer c.mu.Unlock()
		_, ok := c.jidInfo["carol@example.net/y"]
		return ok
	})
}

func TestSec_Caps_LtCollisionNotCached(t *testing.T) {
	t.Parallel()
	var buf logBuf
	cfg := testConfig()
	cfg.Logger = slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	c, peer, d := capsClient(t, cfg)
	bad := `<identity category="client" type="pc" name="Bob"/><feature var="urn:example:a&lt;urn:example:f&lt;k&lt;v"/>`
	ver := infoVer(t, peerInfo)
	if got := infoVer(t, bad); got != ver {
		t.Fatalf("no collision: bad=%s, peerInfo=%s", got, ver)
	}

	capsPresence(t, peer, "carol@example.net/y", "sha-1", ver)
	replyFrom(t, peer, "carol@example.net/y", readQuery(t, d), bad)
	waitFor(t, "JID info", func() bool {
		c.mu.Lock()
		defer c.mu.Unlock()
		_, ok := c.jidInfo["carol@example.net/y"]
		return ok && len(c.capsFetching) == 0
	})
	if n := capsKeys(t, c); n != 0 {
		t.Fatalf("%d caps keys, want none for the spoofed reply", n)
	}
	if s := buf.String(); !strings.Contains(s, "event=caps_ill_formed") || strings.Contains(s, "urn:example:f") {
		t.Fatalf("log %q, want caps_ill_formed and not the shifted factor", s)
	}

	capsPresence(t, peer, "bob@example.net/x", "sha-1", ver)
	q := readQuery(t, d)
	replyFrom(t, peer, "bob@example.net/x", q, peerInfo)
	waitFor(t, "caps key", func() bool { return capsKeys(t, c) == 1 })
	wantBob(t, cachedInfo(t, c, "bob@example.net/x"))
}

const victimInfo = `<identity category="client" type="phone" name="bisat"/>` +
	`<feature var="http://jabber.org/protocol/caps"/><feature var="http://jabber.org/protocol/chatstates"/>` +
	`<feature var="urn:xmpp:jingle:apps:file-transfer:5"/><feature var="urn:xmpp:receipts"/>` +
	`<feature var="urn:xmpp:sce:1"/><feature var="urn:xmpp:sid:0"/><feature var="urn:xmpp:time"/>`

const spoofInfo = `<identity category="client" type="phone" name="bisat"/>` +
	`<feature var="http://jabber.org/protocol/caps"/><feature var="http://jabber.org/protocol/chatstates"/>` +
	`<x xmlns="jabber:x:data" type="result">` +
	`<field var="FORM_TYPE" type="hidden"><value>urn:xmpp:jingle:apps:file-transfer:5</value></field>` +
	`<field var="urn:xmpp:receipts"/><field var="urn:xmpp:sce:1"/><field var="urn:xmpp:sid:0"/><field var="urn:xmpp:time"/>` +
	`</x>`

func TestSec_Caps_SuffixSpoofOwnFetch(t *testing.T) {
	t.Parallel()
	ver := infoVer(t, victimInfo)
	if got := infoVer(t, spoofInfo); got != ver {
		t.Fatalf("no collision: spoof=%s, victim=%s", got, ver)
	}
	c, peer, d := capsClient(t, testConfig())

	capsPresence(t, peer, "carol@example.net/y", "sha-1", ver)
	replyFrom(t, peer, "carol@example.net/y", readQuery(t, d), spoofInfo)
	waitFor(t, "caps key", func() bool { return capsKeys(t, c) == 1 })

	capsPresence(t, peer, "bob@example.net/x", "sha-1", ver)
	q := readQuery(t, d)
	if q.To != "bob@example.net/x" {
		t.Fatalf("query to %q, want bob@example.net/x", q.To)
	}
	replyFrom(t, peer, "bob@example.net/x", q, victimInfo)
	waitFor(t, "caps key", func() bool { return capsKeys(t, c) == 2 })

	bob := cachedInfo(t, c, "bob@example.net/x")
	if len(bob.Features) != 7 {
		t.Fatalf("bob features %d, want 7", len(bob.Features))
	}
	carol := cachedInfo(t, c, "carol@example.net/y")
	if len(carol.Features) != 2 {
		t.Fatalf("carol features %d, want 2", len(carol.Features))
	}
}

func TestCaps_NotInRosterIgnored(t *testing.T) {
	t.Parallel()
	var buf logBuf
	cfg := testConfig()
	cfg.Logger = slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	c, peer, d := capsClient(t, cfg)
	capsPresence(t, peer, "dave@example.net/z", "sha-1", infoVer(t, peerInfo))
	serveSync(t, c, peer, d)
	noFetch(t, c)
	if !strings.Contains(buf.String(), "event=caps_ignored reason=not_in_roster") {
		t.Fatalf("log %q, want caps_ignored with reason not_in_roster", buf.String())
	}
	c.mu.Lock()
	n := len(c.peerCaps)
	c.mu.Unlock()
	if n != 0 {
		t.Fatalf("%d peer caps, want none", n)
	}
	if node, ok := queryNode(queriedInfo(t, c, peer, d, "dave@example.net/z")); ok {
		t.Fatalf("query node %q, want none", node)
	}

	capsPresence(t, peer, "example.net", "sha-1", infoVer(t, peerInfo))
	if q := readQuery(t, d); q.To != "example.net" {
		t.Fatalf("query to %q, want example.net", q.To)
	}
}

func TestCaps_OwnResourceCounts(t *testing.T) {
	t.Parallel()
	_, peer, d := capsClient(t, testConfig())
	capsPresence(t, peer, "alice@example.net/desktop", "sha-1", infoVer(t, peerInfo))
	if q := readQuery(t, d); q.To != "alice@example.net/desktop" {
		t.Fatalf("query to %q, want alice@example.net/desktop", q.To)
	}
}

func TestCaps_FetchEndsWithSession(t *testing.T) {
	t.Parallel()
	c, peer, d := capsClient(t, testConfig())
	capsPresence(t, peer, "bob@example.net/x", "sha-1", infoVer(t, peerInfo))
	readQuery(t, d)
	peer.Close()
	waitFor(t, "fetch end", func() bool {
		c.mu.Lock()
		defer c.mu.Unlock()
		return len(c.capsFetching) == 0
	})
}

type panicStore struct {
	Store
	entered, release chan struct{}
}

func (s panicStore) Get(ns, key []byte) ([]byte, error) {
	if string(ns) == capsNS {
		close(s.entered)
		<-s.release
		panic("store failed")
	}
	return s.Store.Get(ns, key)
}

func TestCaps_PanicAfterSessionEndKeepsNewSession(t *testing.T) {
	ch := make(chan Event, 16)
	cfg := testConfig()
	cfg.OnEvent = func(e Event) { ch <- e }
	st := panicStore{NewMemStore(), make(chan struct{}), make(chan struct{})}
	cfg.Store, cfg.StoreKey = st, make([]byte, 32)
	c, peer, _ := capsClient(t, cfg)
	capsPresence(t, peer, "bob@example.net/x", "sha-1", infoVer(t, peerInfo))
	<-st.entered
	peer.Close()
	waitFor(t, "session end", func() bool {
		c.mu.Lock()
		defer c.mu.Unlock()
		return c.sess == nil
	})
	sess, _ := pipeSession(t, c)
	serveOn(c, sess)
	states(ch)
	close(st.release)
	waitFor(t, "fetch end", func() bool {
		c.mu.Lock()
		defer c.mu.Unlock()
		return len(c.capsFetching) == 0
	})
	if got := states(ch); slices.Contains(got, StateFailed) {
		t.Fatalf("states %v after the old fetch panicked, want no failed", got)
	}
	c.mu.Lock()
	same := c.sess == sess
	c.mu.Unlock()
	if !same {
		t.Fatal("the new session ended, want it kept")
	}
}

func TestOMEMO_CapsHintAllResources(t *testing.T) {
	t.Parallel()
	const bare = "bob@example.net"
	feature := func(v string) disco.Info { return disco.Info{Features: []info.Feature{{Var: v}}} }

	tests := []struct {
		name string
		res  map[string]string
		want bool
	}{
		{"none online", nil, false},
		{"one with sce", map[string]string{"a": "sce"}, true},
		{"one with sce for this JID only", map[string]string{"a": "jid"}, true},
		{"two, one without", map[string]string{"a": "sce", "b": "other"}, false},
		{"caps not fetched yet", map[string]string{"a": "unfetched"}, false},
		{"one with sce, one fetching", map[string]string{"a": "sce", "b": "unfetched"}, false},
		{"one without caps, one with sce", map[string]string{"a": "none", "b": "sce"}, true},
		{"only without caps", map[string]string{"a": "none"}, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			c, _ := handlerClient(t)
			c.mu.Lock()
			for r, kind := range tc.res {
				full := bare + "/" + r
				ref := capsRef{hash: crypto.SHA1, node: peerCapsNode, ver: "ver-" + r}
				switch kind {
				case "sce", "other":
					v := sce.NS
					if kind == "other" {
						v = "urn:example:a"
					}
					c.mu.Unlock()
					if err := c.capsSave(bare, ref, feature(v), time.Now()); err != nil {
						t.Fatal(err)
					}
					c.mu.Lock()
				case "jid":
					c.jidInfo[full] = jidCaps{ver: ref.ver, info: feature(sce.NS)}
				case "none":
					continue
				}
				c.peerCaps[full] = ref
			}

			c.peerCaps["bobby@example.net/a"] = capsRef{hash: crypto.SHA1, node: peerCapsNode, ver: "ver-bobby"}
			c.jidInfo["bobby@example.net/a"] = jidCaps{ver: "ver-bobby", info: feature(sce.NS)}
			c.mu.Unlock()
			if got := c.capsAll(bare, sce.NS); got != tc.want {
				t.Fatalf("capsAll = %v, want %v", got, tc.want)
			}
		})
	}

	t.Run("unavailable drops it", func(t *testing.T) {
		c, _ := handlerClient(t)
		c.mu.Lock()
		c.peerCaps[bare+"/a"] = capsRef{hash: crypto.SHA1, node: peerCapsNode, ver: "v"}
		c.jidInfo[bare+"/a"] = jidCaps{ver: "v", info: feature(sce.NS)}
		c.mu.Unlock()
		if !c.capsAll(bare, sce.NS) {
			t.Fatal("capsAll = false before the unavailable presence")
		}
		feed(t, c, `<presence xmlns="jabber:client" from="`+bare+`/a" type="unavailable"/>`)
		if c.capsAll(bare, sce.NS) {
			t.Fatal("capsAll = true after the unavailable presence")
		}
	})
}

func capsStoreKeys(t *testing.T, c *Client, bare string) int {
	t.Helper()
	jk := c.store.jidKey(bare)
	n := 0
	for _, err := range c.store.s.Scan([]byte(capsNS), jk, prefixEnd(jk), false, 0) {
		if err != nil {
			t.Fatal(err)
		}
		n++
	}
	return n
}

func TestSec_Caps_PerJIDCapEvictsOldest(t *testing.T) {
	t.Parallel()
	c, _ := handlerClient(t)
	t0 := time.Now()

	refCarol := capsRef{hash: crypto.SHA1, node: peerCapsNode, ver: "vc"}
	if err := c.capsSave("carol@example.net", refCarol, disco.Info{}, t0); err != nil {
		t.Fatal(err)
	}

	ref0 := capsRef{hash: crypto.SHA1, node: peerCapsNode, ver: "v0"}
	for i := range 9 {
		ref := capsRef{hash: crypto.SHA1, node: peerCapsNode, ver: fmt.Sprintf("v%d", i)}
		if i == 8 {
			c.mu.Lock()
			c.capsKnown[ref0.key("bob@example.net")] = true
			c.mu.Unlock()
		}
		if err := c.capsSave("bob@example.net", ref, disco.Info{}, t0.Add(time.Duration(i)*time.Second)); err != nil {
			t.Fatal(err)
		}
	}

	if n := capsStoreKeys(t, c, "bob@example.net"); n != capsPerJID {
		t.Fatalf("%d caps keys for bob, want %d", n, capsPerJID)
	}
	if _, ok := c.capsLoad("bob@example.net", ref0); ok {
		t.Fatal("v0 still in the store, want it evicted")
	}
	for i := 1; i <= 8; i++ {
		ref := capsRef{hash: crypto.SHA1, node: peerCapsNode, ver: fmt.Sprintf("v%d", i)}
		if _, ok := c.capsLoad("bob@example.net", ref); !ok {
			t.Fatalf("%s missing, want it kept", ref.ver)
		}
	}
	c.mu.Lock()
	_, known := c.capsKnown[ref0.key("bob@example.net")]
	c.mu.Unlock()
	if known {
		t.Fatal("capsKnown still has the evicted v0 key")
	}
	if _, ok := c.capsLoad("carol@example.net", refCarol); !ok {
		t.Fatal("carol's entry is gone, want it kept")
	}
}

func TestSec_Caps_OldKeyNotRead(t *testing.T) {
	t.Parallel()
	st := NewMemStore()
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	sl, err := newSealer(st, key)
	if err != nil {
		t.Fatal(err)
	}
	ver := infoVer(t, peerInfo)
	oldKey := []byte(crypto.SHA1.String() + "\x00" + ver)
	xv := `<query xmlns="` + disco.NSInfo + `">` + peerInfo + `</query>`
	if err := sl.batch([]Op{{NS: []byte(oldCapsNS), Key: oldKey, Value: []byte(xv)}}); err != nil {
		t.Fatal(err)
	}

	cfg := testConfig()
	cfg.Store, cfg.StoreKey = st, key
	c, peer, d := capsClient(t, cfg)

	n := 0
	for _, err := range c.store.s.Scan([]byte(oldCapsNS), nil, nil, false, 0) {
		if err != nil {
			t.Fatal(err)
		}
		n++
	}
	if n != 0 {
		t.Fatalf("%d old caps keys after New, want none: the old ns must be deleted", n)
	}

	capsPresence(t, peer, "bob@example.net/x", "sha-1", ver)
	q := readQuery(t, d)
	if q.To != "bob@example.net/x" {
		t.Fatalf("query to %q, want bob/x: a store hit would send none", q.To)
	}
}
