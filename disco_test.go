// SPDX-License-Identifier: AGPL-3.0-only

package bisat

import (
	"context"
	"crypto/sha1"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/confund0/siproxygo-lib/internal/jingle"
	"github.com/confund0/siproxygo-lib/internal/sce"
	"github.com/confund0/siproxygo-lib/internal/xmpp"
	"github.com/confund0/siproxygo-lib/internal/xmpp/disco"
	"github.com/confund0/siproxygo-lib/internal/xmpp/disco/info"
	"github.com/confund0/siproxygo-lib/internal/xmpp/muc"
	"github.com/confund0/siproxygo-lib/internal/xmpp/oob"
	"github.com/confund0/siproxygo-lib/internal/xmpp/paging"
	"github.com/confund0/siproxygo-lib/internal/xmpp/ping"
)

func servedClient(t *testing.T, cfg Config) (*Client, net.Conn, *xml.Decoder) {
	t.Helper()
	c, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}

	c.mu.Lock()
	c.s5bAddrs = func() ([]netip.Addr, error) { return nil, nil }
	c.mu.Unlock()
	sess, peer := livePipe(t, c)

	c.subscribeDevices = func(context.Context, string, string) error { return nil }
	serveOn(c, sess)
	t.Cleanup(func() { peer.Close(); c.Close() })
	if err := peer.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	return c, peer, xml.NewDecoder(peer)
}

func serveOn(c *Client, sess *xmpp.Session) {
	sess.SetLogger(c.log)
	done := make(chan struct{})
	c.mu.Lock()
	c.sess, c.serveDone, c.state = sess, done, StateConnected
	c.sessCtx, c.sessStop = context.WithCancel(context.Background())
	c.sessWake = make(chan struct{}, 1)
	c.omemoReplied, c.omemoRefreshed, c.omemoFetches = map[string][]omemoAddr{}, map[string]bool{}, map[string]*devFetch{}
	c.omemoUnlisted = map[string]bool{}
	c.omemoWatched = map[string]bool{}

	c.retryDelay = func(int) time.Duration { return time.Hour }
	c.mu.Unlock()
	go c.serve(sess, done)
}

func TestHarness_ServedClientOnLiveConn(t *testing.T) {
	c, peer, _ := servedClient(t, testConfig())
	defer peer.Close()
	c.mu.Lock()
	sess := c.sess
	c.mu.Unlock()
	lc := liveConnOf(sess)
	if lc == nil {
		t.Fatal("servedClient session has no liveConn")
	}
	if lc.out != c.r.out {
		t.Fatal("liveConn.out is not c.r.out")
	}
}

type peerQuery struct {
	ID    string `xml:"id,attr"`
	To    string `xml:"to,attr"`
	Query struct {
		XMLName xml.Name
		Attrs   []xml.Attr `xml:",any,attr"`
		After   string     `xml:"http://jabber.org/protocol/rsm set>after"`
		Max     string     `xml:"http://jabber.org/protocol/rsm set>max"`
	} `xml:"query"`
}

func readQuery(t *testing.T, d *xml.Decoder) peerQuery {
	t.Helper()
	var q peerQuery
	if err := d.Decode(&q); err != nil {
		t.Fatal(err)
	}
	return q
}

func reply(t *testing.T, peer net.Conn, q peerQuery, payload string) {
	t.Helper()
	_, err := io.WriteString(peer, `<iq xmlns="jabber:client" type="result" from="example.net" id="`+q.ID+
		`"><query xmlns="`+q.Query.XMLName.Space+`">`+payload+`</query></iq>`)
	if err != nil {
		t.Fatal(err)
	}
}

func replyInfo(t *testing.T, peer net.Conn, d *xml.Decoder, features ...string) {
	t.Helper()
	q := readQuery(t, d)
	var payload strings.Builder
	for _, f := range features {
		fmt.Fprintf(&payload, `<feature var="%s"/>`, f)
	}
	reply(t, peer, q, payload.String())
}

func ownInfoReply(t *testing.T, out string) (typ string, inf disco.Info) {
	t.Helper()
	var iq struct {
		Type  string     `xml:"type,attr"`
		Query disco.Info `xml:"http://jabber.org/protocol/disco#info query"`
	}
	if err := xml.Unmarshal([]byte(out), &iq); err != nil {
		t.Fatalf("decode %s: %v", out, err)
	}
	return iq.Type, iq.Query
}

func TestXEP0030_3_1_OwnInfo(t *testing.T) {
	t.Parallel()
	c, _ := handlerClient(t)
	out := feedOut(t, c, `<iq xmlns="jabber:client" type="get" id="d1" from="bob@example.net/x"><query xmlns="http://jabber.org/protocol/disco#info"/></iq>`)
	typ, inf := ownInfoReply(t, out)
	if typ != "result" || len(inf.Identity) != 1 {
		t.Fatalf("got %s, want a result with one identity", out)
	}
	if id := inf.Identity[0]; id.Category != "client" || id.Type != "phone" || id.Name != "" {
		t.Fatalf("identity %+v, want client/phone/no name", id)
	}
	var features []string
	for _, f := range inf.Features {
		features = append(features, f.Var)
	}
	slices.Sort(features)
	want := []string{nsAxolotlDevices + "+notify", disco.NSCaps, disco.NSInfo, muc.NS, muc.NSConf, "urn:xmpp:bookmarks:1+notify", "urn:xmpp:eme:0", "urn:xmpp:omemo:2:devices+notify", "urn:xmpp:receipts", ping.NS, sce.NS, oob.NS,
		nsMarkers, nsChatStates, jingle.NS, jingle.NSRTP, jingle.NSAudio, jingle.NSVideo, jingle.NSICEUDP, jingle.NSDTLS, jingle.NSRTCPFB, jingle.NSHdrExt, jingle.NSRFC5576, jingle.NSJMI,
		jingle.NSFileTransfer, jingle.NSIBB, jingle.NSS5B, jingle.NSHashes, jingle.NSJET, jingle.NSJETOMEMO,
		"urn:xmpp:hash-function-text-names:sha-256", "urn:xmpp:hash-function-text-names:sha-512",
		"urn:xmpp:hash-function-text-names:sha3-256", "urn:xmpp:hash-function-text-names:sha3-512",
		nsCorrect, nsReply, nsFallback, nsRetract, nsReactions, nsIdle, "urn:xmpp:avatar:metadata+notify", "urn:xmpp:mds:displayed:0+notify", nsNick + "+notify"}
	slices.Sort(want)
	if !slices.Equal(features, want) {
		t.Fatalf("features %v, want %v (no jabber:x:data)", features, want)
	}
}

func TestXEP0030_3_1_OwnInfoClientName(t *testing.T) {
	t.Parallel()
	cfg := testConfig()
	cfg.ClientName = "bisat"
	c, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	out := feedOut(t, c, `<iq xmlns="jabber:client" type="get" id="d1" from="bob@example.net/x"><query xmlns="http://jabber.org/protocol/disco#info"/></iq>`)
	_, inf := ownInfoReply(t, out)
	if len(inf.Identity) != 1 || inf.Identity[0].Name != "bisat" {
		t.Fatalf("identity %+v, want name bisat", inf.Identity)
	}
}

func TestXEP0115_6_1_CapsInPresence(t *testing.T) {
	t.Parallel()
	want := []sentCaps{{Hash: "sha-1", Node: defaultCapsNode}}

	c, caps := startCaps(t, testConfig())
	want[0].Ver = c.capsVer
	if c.capsVer == "" || !reflect.DeepEqual(caps, want) {
		t.Fatalf("start presence caps %+v, want %+v", caps, want)
	}

	ps := peerPresences(t, 2, func(ctx context.Context, c *Client) error {
		if err := c.SetPresence(ctx, "away", ""); err != nil {
			return err
		}
		return c.Subscribe(ctx, "bob@example.net", "")
	})
	if !reflect.DeepEqual(ps[0].Caps, want) {
		t.Fatalf("SetPresence caps %+v, want %+v", ps[0].Caps, want)
	}
	if ps[1].Caps != nil {
		t.Fatalf("Subscribe caps %+v, want none", ps[1].Caps)
	}
}

func startCaps(t *testing.T, cfg Config) (*Client, []sentCaps) {
	t.Helper()
	c, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	sess, peer := pipeSession(t, c)
	errc := make(chan error, 1)
	go func() { errc <- c.start(context.Background(), sess) }()
	if err := peer.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	d := xml.NewDecoder(peer)

	var iq struct{ XMLName xml.Name }
	for range 2 {
		if err := d.Decode(&iq); err != nil {
			t.Fatal(err)
		}
	}
	var p sentPresence
	if err := d.Decode(&p); err != nil {
		t.Fatal(err)
	}
	if err := <-errc; err != nil {
		t.Fatal(err)
	}
	return c, p.Caps
}

func TestXEP0115_6_1_CapsNodeDefaultAndOverride(t *testing.T) {
	t.Parallel()
	if _, caps := startCaps(t, testConfig()); len(caps) != 1 || caps[0].Node != "urn:xmpp:caps" {
		t.Fatalf("caps %+v, want node urn:xmpp:caps", caps)
	}
	cfg := testConfig()
	cfg.CapsNode = "urn:example:my-node"
	if _, caps := startCaps(t, cfg); len(caps) != 1 || caps[0].Node != "urn:example:my-node" {
		t.Fatalf("caps %+v, want node urn:example:my-node", caps)
	}
}

func TestXEP0115_5_1_OwnVerMatchesReply(t *testing.T) {
	t.Parallel()
	c, _ := handlerClient(t)
	node := defaultCapsNode + "#" + c.capsVer
	out := feedOut(t, c, `<iq xmlns="jabber:client" type="get" id="d1" from="bob@example.net/x"><query xmlns="http://jabber.org/protocol/disco#info" node="`+node+`"/></iq>`)
	typ, inf := ownInfoReply(t, out)
	if typ != "result" || inf.Node != node {
		t.Fatalf("got %s, want a result with node %s", out, node)
	}
	if got := inf.Hash(sha1.New()); got != c.capsVer {
		t.Fatalf("reply hash %s, want capsVer %s", got, c.capsVer)
	}
}

func TestXEP0030_3_1_InferDiscoInfo(t *testing.T) {
	t.Parallel()
	c, peer, d := servedClient(t, testConfig())
	type res struct {
		ok  bool
		err error
	}
	ch := make(chan res, 1)
	go func() {
		ok, err := c.HasFeature(context.Background(), "example.net", disco.NSInfo)
		ch <- res{ok, err}
	}()
	reply(t, peer, readQuery(t, d), `<identity category="server" type="im"/>`)
	if r := <-ch; !r.ok || r.err != nil {
		t.Fatalf("HasFeature disco#info: %v, %v; want true", r.ok, r.err)
	}
}

func TestXEP0030_4_1_ItemChildIgnored(t *testing.T) {
	t.Parallel()
	c, peer, d := servedClient(t, testConfig())
	type res struct {
		items []DiscoItem
		err   error
	}
	ch := make(chan res, 1)
	go func() {
		items, err := c.DiscoItems(context.Background(), "example.net", "")
		ch <- res{items, err}
	}()
	replyInfo(t, peer, d)
	reply(t, peer, readQuery(t, d), `<item jid="a.example.net" name="A"><x xmlns="urn:example:foo">junk</x></item>`)
	r := <-ch
	if want := []DiscoItem{{JID: "a.example.net", Name: "A"}}; r.err != nil || !slices.Equal(r.items, want) {
		t.Fatalf("got %+v, %v; want %+v", r.items, r.err, want)
	}
}

func TestXEP0030_4_2_NoEmptyNode(t *testing.T) {
	t.Parallel()
	c, peer, d := servedClient(t, testConfig())
	errc := make(chan error, 1)
	go func() {
		if _, err := c.DiscoInfo(context.Background(), "example.net", ""); err != nil {
			errc <- err
			return
		}
		_, err := c.DiscoItems(context.Background(), "example.net", "")
		errc <- err
	}()
	q := readQuery(t, d)
	hasNode := slices.ContainsFunc(q.Query.Attrs, func(a xml.Attr) bool { return a.Name.Local == "node" })
	if q.Query.XMLName.Space != disco.NSInfo || hasNode {
		t.Fatalf("query %+v, want %s with no node", q.Query, disco.NSInfo)
	}
	reply(t, peer, q, "")

	replyInfo(t, peer, d)
	q = readQuery(t, d)
	hasNode = slices.ContainsFunc(q.Query.Attrs, func(a xml.Attr) bool { return a.Name.Local == "node" })
	if q.Query.XMLName.Space != disco.NSItems || hasNode {
		t.Fatalf("query %+v, want %s with no node", q.Query, disco.NSItems)
	}
	reply(t, peer, q, "")
	if err := <-errc; err != nil {
		t.Fatal(err)
	}
}

func TestDiscoItems_PagesFollowed(t *testing.T) {
	t.Parallel()
	var buf logBuf
	cfg := testConfig()
	cfg.Logger = slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	c, peer, d := servedClient(t, cfg)
	type res struct {
		items []DiscoItem
		err   error
	}
	ch := make(chan res, 1)
	go func() {
		items, err := c.DiscoItems(context.Background(), "example.net", "")
		ch <- res{items, err}
	}()
	replyInfo(t, peer, d, paging.NS)
	q := readQuery(t, d)
	if q.Query.Max != "100" || q.Query.After != "" {
		t.Fatalf("first query set max=%q after=%q, want max=100 after=\"\"", q.Query.Max, q.Query.After)
	}
	reply(t, peer, q, `<item jid="a.example.net"/><item jid="b.example.net"/>`+
		`<set xmlns="http://jabber.org/protocol/rsm"><first index="0">a</first><last>b</last><count>3</count></set>`)
	q = readQuery(t, d)
	if q.Query.After != "b" {
		t.Fatalf("second query after %q, want b", q.Query.After)
	}
	reply(t, peer, q, `<item jid="c.example.net"/>`+
		`<set xmlns="http://jabber.org/protocol/rsm"><first index="2">c</first><last>c</last><count>3</count></set>`)
	r := <-ch
	want := []DiscoItem{{JID: "a.example.net"}, {JID: "b.example.net"}, {JID: "c.example.net"}}
	if r.err != nil || !slices.Equal(r.items, want) {
		t.Fatalf("got %+v, %v; want %+v", r.items, r.err, want)
	}
	peer.Close()
	c.Close()
	if !strings.Contains(buf.String(), "event=rsm_page_stop reason=count_reached") {
		t.Fatalf("log wants rsm_page_stop:\n%s", buf.String())
	}
}

func TestXEP0059_4_NoRSMFeatureNoSet(t *testing.T) {
	t.Parallel()
	c, peer, d := servedClient(t, testConfig())
	type res struct {
		items []DiscoItem
		err   error
	}
	ch := make(chan res, 1)
	go func() {
		items, err := c.DiscoItems(context.Background(), "example.net", "")
		ch <- res{items, err}
	}()
	replyInfo(t, peer, d)
	q := readQuery(t, d)
	if q.Query.Max != "" || q.Query.After != "" {
		t.Fatalf("query set max=%q after=%q, want no set", q.Query.Max, q.Query.After)
	}
	reply(t, peer, q, `<item jid="a.example.net"/>`)
	r := <-ch
	want := []DiscoItem{{JID: "a.example.net"}}
	if r.err != nil || !slices.Equal(r.items, want) {
		t.Fatalf("got %+v, %v; want %+v", r.items, r.err, want)
	}
}

func TestDiscoItems_StopsAtLimit(t *testing.T) {
	t.Parallel()
	c, peer, d := servedClient(t, testConfig())
	errc := make(chan error, 1)
	go func() {
		_, err := c.DiscoItems(context.Background(), "example.net", "")
		errc <- err
	}()
	var items strings.Builder
	for i := range maxDiscoItems + 1 {
		fmt.Fprintf(&items, `<item jid="%d.example.net"/>`, i)
	}
	replyInfo(t, peer, d)
	reply(t, peer, readQuery(t, d), items.String())
	if err := <-errc; err == nil || !strings.Contains(err.Error(), "more than") {
		t.Fatalf("DiscoItems: %v, want the limit error", err)
	}
}

func TestDiscoInfo_Errors(t *testing.T) {
	t.Parallel()
	c, err := New(testConfig())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.DiscoInfo(context.Background(), "example.net", ""); !errors.Is(err, ErrNotConnected) {
		t.Fatalf("DiscoInfo not connected: %v, want ErrNotConnected", err)
	}
	if _, err := c.DiscoItems(context.Background(), "example.net", ""); !errors.Is(err, ErrNotConnected) {
		t.Fatalf("DiscoItems not connected: %v, want ErrNotConnected", err)
	}
	if _, err := c.DiscoInfo(context.Background(), "xmpp:bob@example.net", ""); err == nil || errors.Is(err, ErrNotConnected) {
		t.Fatalf("DiscoInfo bad JID: %v, want an address error", err)
	}

	c, peer, d := servedClient(t, testConfig())
	errc := make(chan error, 1)
	go func() {
		_, err := c.DiscoInfo(context.Background(), "example.net", "x")
		errc <- err
	}()
	q := readQuery(t, d)
	_, err = io.WriteString(peer, `<iq xmlns="jabber:client" type="error" from="example.net" id="`+q.ID+`">`+
		`<error type="cancel"><item-not-found xmlns="urn:ietf:params:xml:ns:xmpp-stanzas"/></error></iq>`)
	if err != nil {
		t.Fatal(err)
	}
	var se *StanzaError
	if err := <-errc; !errors.As(err, &se) || se.Condition != "item-not-found" {
		t.Fatalf("DiscoInfo error reply: %v, want *StanzaError item-not-found", err)
	}
}

func TestDiscoInfo_FormTypeAnyType(t *testing.T) {
	t.Parallel()
	c, peer, d := servedClient(t, testConfig())
	type res struct {
		inf DiscoInfo
		err error
	}
	ch := make(chan res, 1)
	go func() {
		inf, err := c.DiscoInfo(context.Background(), "example.net", "")
		ch <- res{inf, err}
	}()
	reply(t, peer, readQuery(t, d), `<identity category="server" type="im"/>`+
		`<x xmlns="jabber:x:data" type="result"><field var="FORM_TYPE"><value>urn:example:a</value></field>`+
		`<field var="k"><value>v1</value><value>v2</value></field></x>`+
		`<x xmlns="jabber:x:data" type="result"><field var="k"><value>none</value></field></x>`)
	r := <-ch
	want := []DiscoForm{{Type: "urn:example:a", Fields: map[string][]string{"k": {"v1", "v2"}}}}
	if r.err != nil || !reflect.DeepEqual(r.inf.Forms, want) {
		t.Fatalf("forms %+v, %v; want %+v", r.inf.Forms, r.err, want)
	}
}

func ownFeature(t *testing.T, c *Client, ns string) bool {
	t.Helper()
	inf, err := disco.CollectInfo(c.mux(c.jid), "")
	if err != nil {
		t.Fatal(err)
	}
	return slices.ContainsFunc(inf.Features, func(f info.Feature) bool { return f.Var == ns })
}

func TestXEP0428_2_1_Feature(t *testing.T) {
	t.Parallel()
	c, _ := handlerClient(t)
	if !ownFeature(t, c, nsFallback) {
		t.Fatalf("features, want %s", nsFallback)
	}
}

func TestXEP0308_2_Feature(t *testing.T) {
	t.Parallel()
	c, _ := handlerClient(t)
	if !ownFeature(t, c, nsCorrect) {
		t.Fatalf("features, want %s", nsCorrect)
	}
}

func TestXEP0461_2_Feature(t *testing.T) {
	t.Parallel()
	c, _ := handlerClient(t)
	if !ownFeature(t, c, nsReply) {
		t.Fatalf("features, want %s", nsReply)
	}
}

func TestXEP0424_2_Feature(t *testing.T) {
	t.Parallel()
	c, _ := handlerClient(t)
	if !ownFeature(t, c, nsRetract) {
		t.Fatalf("features, want %s", nsRetract)
	}
}
