// SPDX-License-Identifier: AGPL-3.0-only

package bisat

import (
	"context"
	"encoding/base64"
	"encoding/xml"
	"errors"
	"io"
	"log/slog"
	"net"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/confund0/siproxygo-lib/internal/omemo"
	"github.com/confund0/siproxygo-lib/internal/xmpp/disco/info"
)

const (
	nsDevices = "urn:xmpp:omemo:2:devices"
	nsBundles = "urn:xmpp:omemo:2:bundles"

	nsAxolotlDevices = "eu.siacs.conversations.axolotl.devicelist"
)

type lockedBuf struct {
	mu sync.Mutex
	b  strings.Builder
}

func (l *lockedBuf) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuf) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

type syncClient struct {
	c    *Client
	peer net.Conn
	d    *xml.Decoder
	ch   <-chan Event
	log  *lockedBuf
	pub  map[Version]omemo.Bundle
}

func newSyncClient(t *testing.T, bes ...omemoBackend) *syncClient {
	t.Helper()
	s := &syncClient{log: &lockedBuf{}, pub: map[Version]omemo.Bundle{}}
	ch := make(chan Event, 16)
	cfg := testConfig()
	cfg.OnEvent = func(e Event) { ch <- e }
	cfg.Logger = slog.New(slog.NewTextHandler(s.log, &slog.HandlerOptions{Level: slog.LevelDebug}))
	s.c, s.peer, s.d = servedClient(t, cfg)
	s.c.omemo.backends = bes
	s.c.mu.Lock()
	s.c.contacts[omemoBob] = "none"
	s.c.mu.Unlock()
	s.ch = ch
	return s
}

func (s *syncClient) run() <-chan result[struct{}] {
	return async(func() (struct{}, error) {
		s.c.omemoSync(context.Background(), s.pub, false, nil)
		return struct{}{}, nil
	})
}

func (s *syncClient) startWorker() {
	kick := make(chan struct{}, 1)
	wipe := make(chan omemoWipeReq)
	s.c.mu.Lock()
	ctx := s.c.sessCtx
	s.c.omemoKick, s.c.omemoWipe = kick, wipe
	s.c.mu.Unlock()
	go s.c.omemoWorker(ctx, kick, wipe)
}

func (s *syncClient) ownID() uint32 {
	s.c.omemo.mu.Lock()
	defer s.c.omemo.mu.Unlock()
	return s.c.omemo.own.DeviceID
}

func (s *syncClient) bundle(t *testing.T, v Version) omemo.Bundle {
	t.Helper()
	b, err := s.c.omemo.bundle(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func (s *syncClient) reply(t *testing.T, want, typ, payload string) peerIQ {
	t.Helper()
	q := readIQ(t, s.d, want)
	replyIQ(t, s.peer, q, typ, payload)
	return q
}

func (s *syncClient) logHas(t *testing.T, want string) {
	t.Helper()
	if !strings.Contains(s.log.String(), want) {
		t.Fatalf("log wants %q:\n%s", want, s.log.String())
	}
}

func (s *syncClient) waitLogHas(t *testing.T, want string) {
	t.Helper()
	for end := time.Now().Add(2 * time.Second); !strings.Contains(s.log.String(), want); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("log wants %q after 2s:\n%s", want, s.log.String())
		}
	}
}

const itemNotFound = `<error type="cancel"><item-not-found xmlns="urn:ietf:params:xml:ns:xmpp-stanzas"/></error>`

func itemsReply(node string, items ...string) string {
	return `<pubsub xmlns="http://jabber.org/protocol/pubsub"><items node="` + node + `">` +
		strings.Join(items, "") + `</items></pubsub>`
}

func mustXML(t *testing.T, v any) string {
	t.Helper()
	b, err := xml.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func listItem(t *testing.T, be omemoBackend, devs ...omemo.ListedDevice) string {
	t.Helper()
	p, err := be.devicesPayload(devs)
	if err != nil {
		t.Fatal(err)
	}
	return `<item id="current">` + p + `</item>`
}

func bundleItem(t *testing.T, be omemoBackend, id uint32, b omemo.Bundle) string {
	t.Helper()
	p, err := be.bundlePayload(b)
	if err != nil {
		t.Fatal(err)
	}
	_, item := be.bundleItem(id)
	return `<item id="` + item + `">` + p + `</item>`
}

type peerPublish struct {
	Node   string
	ItemID string
	Item   string
	Opts   map[string]string
}

func readPublish(t *testing.T, q peerIQ) peerPublish {
	t.Helper()
	var p struct {
		Publish struct {
			Node string `xml:"node,attr"`
			Item struct {
				ID    string `xml:"id,attr"`
				Inner string `xml:",innerxml"`
			} `xml:"item"`
		} `xml:"pubsub>publish"`
		Fields []struct {
			Var   string `xml:"var,attr"`
			Value string `xml:"value"`
		} `xml:"pubsub>publish-options>x>field"`
	}
	if err := xml.Unmarshal([]byte("<iq>"+q.Inner+"</iq>"), &p); err != nil {
		t.Fatal(err)
	}
	out := peerPublish{Node: p.Publish.Node, ItemID: p.Publish.Item.ID, Item: p.Publish.Item.Inner, Opts: map[string]string{}}
	for _, f := range p.Fields {
		if f.Var != "FORM_TYPE" {
			out.Opts[f.Var] = f.Value
		}
	}
	return out
}

func parseList(t *testing.T, be omemoBackend, p peerPublish) []omemo.ListedDevice {
	t.Helper()
	l, err := be.parseDevices(p.Item)
	if err != nil {
		t.Fatalf("device list %s: %v", p.Item, err)
	}
	return l
}

func bundleQuery(be omemoBackend, id uint32) string {
	node, _ := be.bundleItem(id)
	q := `<items node="` + node + `">`
	if item := be.bundleFetchID(id); item != "" {
		q += `<item id="` + item + `">`
	}
	return q
}

func freshSync(t *testing.T, be omemoBackend) (s *syncClient, bundle, list peerPublish) {
	t.Helper()
	s = newSyncClient(t, be)
	ch := s.run()
	node, _ := be.bundleItem(s.ownID())
	s.reply(t, `<items node="`+be.devicesNode()+`">`, "error", itemNotFound)
	s.reply(t, bundleQuery(be, s.ownID()), "error", itemNotFound)
	s.reply(t, "disco#info", "result", ownDisco(nsPublishOptions))
	bundle = readPublish(t, s.reply(t, `<publish node="`+node+`">`, "result", ""))
	list = readPublish(t, s.reply(t, `<publish node="`+be.devicesNode()+`">`, "result", ""))
	wait(t, ch)
	s.logHas(t, "event=omemo_bundle_published")
	s.logHas(t, "event=omemo_device_list_published")
	return s, bundle, list
}

func TestXEP0384_5_2_DevicesNotifyInCaps(t *testing.T) {
	t.Parallel()
	c, _ := handlerClient(t)
	node := defaultCapsNode + "#" + c.capsVer
	out := feedOut(t, c, `<iq xmlns="jabber:client" type="get" id="d1" from="bob@example.net/x"><query xmlns="http://jabber.org/protocol/disco#info" node="`+node+`"/></iq>`)
	_, inf := ownInfoReply(t, out)
	if !slices.ContainsFunc(inf.Features, func(f info.Feature) bool { return f.Var == nsDevices+"+notify" }) {
		t.Fatalf("got %s, want feature %s+notify", out, nsDevices)
	}
}

func TestXEP0384_5_3_1_DeviceListOpen(t *testing.T) {
	t.Parallel()
	_, _, list := freshSync(t, omemo2{})
	if list.Node != nsDevices || !reflect.DeepEqual(list.Opts, map[string]string{"pubsub#access_model": "open"}) {
		t.Fatalf("got node %s, options %v; want %s with access_model open", list.Node, list.Opts, nsDevices)
	}
}

func TestXEP0384_5_3_1_DeviceListItemCurrent(t *testing.T) {
	t.Parallel()
	s, _, list := freshSync(t, omemo2{})
	if list.ItemID != "current" {
		t.Fatalf("item id %q, want current", list.ItemID)
	}
	if got, want := parseList(t, omemo2{}, list), []omemo.ListedDevice{{ID: s.ownID()}}; !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v, want %+v", got, want)
	}
}

func TestXEP0384_5_3_2_BundlePublished(t *testing.T) {
	t.Parallel()
	s, bundle, _ := freshSync(t, omemo2{})
	var got omemo.Bundle
	if err := xml.Unmarshal([]byte(bundle.Item), &got); err != nil {
		t.Fatal(err)
	}
	if err := got.Verify(); err != nil {
		t.Fatal(err)
	}
	if want := s.bundle(t, omemoV2); !reflect.DeepEqual(got, want) || len(got.PreKeys) != omemoNewPreKeys {
		t.Fatalf("got %d prekeys, want our bundle with %d", len(got.PreKeys), omemoNewPreKeys)
	}
}

func TestXEP0384_5_3_2_BundleRepublishedWhenMissing(t *testing.T) {
	t.Parallel()
	be := omemo2{}
	s := newSyncClient(t, be)
	ch := s.run()
	s.reply(t, `<items node="`+nsDevices+`">`, "result", itemsReply(nsDevices, listItem(t, be, omemo.ListedDevice{ID: s.ownID()})))
	s.reply(t, bundleQuery(be, s.ownID()), "error", itemNotFound)
	s.reply(t, "disco#info", "result", ownDisco(nsPublishOptions))
	bundle := readPublish(t, s.reply(t, `<publish node="`+nsBundles+`">`, "result", ""))
	wait(t, ch)
	s.logHas(t, "event=omemo_bundle_published")

	var got omemo.Bundle
	if err := xml.Unmarshal([]byte(bundle.Item), &got); err != nil {
		t.Fatal(err)
	}
	if want := s.bundle(t, omemoV2); !reflect.DeepEqual(got.IK, want.IK) {
		t.Fatalf("got IK %x, want our device's %x", got.IK, want.IK)
	}
}

func TestXEP0384_5_3_2_BundleItemID(t *testing.T) {
	t.Parallel()
	s, bundle, _ := freshSync(t, omemo2{})
	if want := strconv.FormatUint(uint64(s.ownID()), 10); bundle.Node != nsBundles || bundle.ItemID != want {
		t.Fatalf("got %s item %q, want %s item %s", bundle.Node, bundle.ItemID, nsBundles, want)
	}
}

func TestXEP0384_5_3_2_BundleMaxItems(t *testing.T) {
	t.Parallel()
	_, bundle, _ := freshSync(t, omemo2{})
	if bundle.Opts["pubsub#max_items"] != "max" {
		t.Fatalf("options %v, want max_items max", bundle.Opts)
	}
}

func TestXEP0384_5_3_2_BundleOpen(t *testing.T) {
	t.Parallel()
	_, bundle, _ := freshSync(t, omemo2{})
	if bundle.Opts["pubsub#access_model"] != "open" {
		t.Fatalf("options %v, want access_model open", bundle.Opts)
	}
}

func TestXEP0384_5_3_2_BundleReconfigure(t *testing.T) {
	t.Parallel()
	precondition := `<error type="cancel"><conflict xmlns="urn:ietf:params:xml:ns:xmpp-stanzas"/>` +
		`<precondition-not-met xmlns="http://jabber.org/protocol/pubsub#errors"/></error>`
	config := `<pubsub xmlns="http://jabber.org/protocol/pubsub#owner"><configure node="` + nsBundles + `"><x xmlns="jabber:x:data" type="form">` +
		`<field var="FORM_TYPE" type="hidden"><value>http://jabber.org/protocol/pubsub#node_config</value></field>` +
		`<field var="pubsub#max_items" type="text-single"><value>1</value></field>` +
		`<field var="pubsub#access_model" type="list-single"><value>presence</value></field></x></configure></pubsub>`
	s := newSyncClient(t, omemo2{})
	ch := s.run()
	s.reply(t, `<items node="`+nsDevices+`">`, "result", itemsReply(nsDevices, listItem(t, omemo2{}, omemo.ListedDevice{ID: s.ownID()})))
	s.reply(t, `<items node="`+nsBundles+`">`, "error", itemNotFound)
	s.reply(t, "disco#info", "result", ownDisco(nsPublishOptions))
	s.reply(t, `<publish node="`+nsBundles+`">`, "error", precondition)
	s.reply(t, `<configure node="`+nsBundles+`"></configure>`, "result", config)
	q := s.reply(t, `<value>max</value>`, "result", "")
	if !strings.Contains(q.Inner, "pubsub#node_config") {
		t.Fatalf("got %s, want the node config", q.Inner)
	}
	if p := readPublish(t, s.reply(t, `<publish node="`+nsBundles+`">`, "result", "")); p.Opts["pubsub#max_items"] != "max" {
		t.Fatalf("second publish options %v, want max_items max", p.Opts)
	}
	wait(t, ch)
	s.logHas(t, "event=omemo_bundle_published")
}

func kickClient(t *testing.T) (*Client, <-chan Event, chan struct{}) {
	t.Helper()
	c, ch := handlerClient(t)
	kick := make(chan struct{}, 1)
	c.mu.Lock()
	c.omemoKick = kick
	c.contacts[omemoBob] = "none"
	c.mu.Unlock()
	return c, ch, kick
}

func listEvent(t *testing.T, be omemoBackend, from string, devs ...omemo.ListedDevice) string {
	return pepMsg(from, `<items node="`+be.devicesNode()+`">`+listItem(t, be, devs...)+`</items>`)
}

func TestXEP0384_5_3_1_OwnIDChecked(t *testing.T) {
	t.Parallel()
	c, _, kick := kickClient(t)
	own := c.omemo.own.DeviceID
	feed(t, c, listEvent(t, omemo2{}, "alice@example.net", omemo.ListedDevice{ID: own}, omemo.ListedDevice{ID: 5}))
	feed(t, c, listEvent(t, omemo2{}, "bob@example.net", omemo.ListedDevice{ID: 6}))
	if len(kick) != 0 {
		t.Fatal("kick after an own list with our id or a peer list")
	}
	feed(t, c, listEvent(t, omemo2{}, "", omemo.ListedDevice{ID: 5}))
	if len(kick) != 1 {
		t.Fatal("no kick after an own list without our id")
	}
}

func TestXEP0384_5_3_1_OwnLabelStaleKick(t *testing.T) {
	t.Parallel()
	c, _, kick := kickClient(t)
	c.omemo.label = "Bisat phone"
	own := c.omemo.own.DeviceID

	feed(t, c, listEvent(t, omemo2{}, "", omemo.ListedDevice{ID: own}))
	if len(kick) != 1 {
		t.Fatal("no kick after an own list with our id and a stale label")
	}
	<-kick

	cur := omemo.ListedDevice{ID: own, Label: "Bisat phone", LabelSig: omemo.SignLabel(c.omemo.own.IK, "Bisat phone")}
	feed(t, c, listEvent(t, omemo2{}, "", cur))
	if len(kick) != 0 {
		t.Fatal("kick after an own list with our current entry")
	}
}

func TestXEP0384_5_3_1_OwnLabelSharedIDNoKick(t *testing.T) {
	t.Parallel()
	c, _, kick := kickClient(t)
	c.omemo.label = "A"
	own := c.omemo.own.DeviceID

	other := omemo.ListedDevice{ID: own, Label: "B", LabelSig: omemo.SignLabel(c.omemo.own.IK, "B")}
	feed(t, c, listEvent(t, omemo2{}, "", other))
	if len(kick) != 0 {
		t.Fatal("kick on a valid entry of another holder of our id and key: ping-pong")
	}
}

func TestXEP0384_5_3_1_OwnLabelNot03NoKick(t *testing.T) {
	t.Parallel()
	c, _, kick := kickClient(t)
	c.omemo.label = "Bisat phone"
	own := c.omemo.own.DeviceID

	feed(t, c, listEvent(t, axolotl{}, "", omemo.ListedDevice{ID: own}))
	if len(kick) != 0 {
		t.Fatal("kick after a 0.3 own list with our id: 0.3 carries no label")
	}
}

func TestXEP0384_5_3_1_OwnLabelNot03NoRepublish(t *testing.T) {
	t.Parallel()
	s := newSyncClient(t, axolotl{})
	s.c.omemo.label = "Bisat phone"
	ownID := s.ownID()
	bundleNode, _ := axolotl{}.bundleItem(ownID)

	ch := s.run()
	s.reply(t, `<items node="`+nsAxolotlDevices+`">`, "result", itemsReply(nsAxolotlDevices, listItem(t, axolotl{}, omemo.ListedDevice{ID: ownID})))
	s.reply(t, `<items node="`+bundleNode+`">`, "result", itemsReply(bundleNode, bundleItem(t, axolotl{}, ownID, s.bundle(t, omemoAxolotl))))

	wait(t, ch)
}

func TestXEP0384_5_3_1_Reannounce(t *testing.T) {
	t.Parallel()
	s := newSyncClient(t, omemo2{})
	kick := make(chan struct{}, 1)
	s.c.mu.Lock()
	s.c.omemoKick = kick
	s.c.mu.Unlock()
	others := []omemo.ListedDevice{{ID: 5, Label: "phone", LabelSig: "c2ln"}, {ID: 6}}
	s.peer.Write([]byte(listEvent(t, omemo2{}, "alice@example.net", others...)))
	select {
	case <-kick:
	case <-time.After(2 * time.Second):
		t.Fatal("no kick after an own list without our id")
	}

	ch := s.run()
	s.reply(t, `<items node="`+nsDevices+`">`, "result", itemsReply(nsDevices, listItem(t, omemo2{}, others...)))
	s.reply(t, `<items node="`+nsBundles+`">`, "result", itemsReply(nsBundles, bundleItem(t, omemo2{}, s.ownID(), s.bundle(t, omemoV2))))
	s.reply(t, "disco#info", "result", ownDisco(nsPublishOptions))
	list := readPublish(t, s.reply(t, `<publish node="`+nsDevices+`">`, "result", ""))
	wait(t, ch)
	want := append(slices.Clone(others), omemo.ListedDevice{ID: s.ownID()})
	if got := parseList(t, omemo2{}, list); list.ItemID != "current" || !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v item %q, want %+v item current", got, list.ItemID, want)
	}
}

func TestXEP0384_5_3_1_OwnLabelPublished(t *testing.T) {
	t.Parallel()
	s := newSyncClient(t, omemo2{})
	s.c.omemo.label = "Bisat phone"
	kick := make(chan struct{}, 1)
	s.c.mu.Lock()
	s.c.omemoKick = kick
	s.c.mu.Unlock()
	others := []omemo.ListedDevice{{ID: 5, Label: "phone", LabelSig: "c2ln"}, {ID: 6}}
	s.peer.Write([]byte(listEvent(t, omemo2{}, "alice@example.net", others...)))
	select {
	case <-kick:
	case <-time.After(2 * time.Second):
		t.Fatal("no kick after an own list without our id")
	}

	ch := s.run()
	s.reply(t, `<items node="`+nsDevices+`">`, "result", itemsReply(nsDevices, listItem(t, omemo2{}, others...)))
	s.reply(t, `<items node="`+nsBundles+`">`, "result", itemsReply(nsBundles, bundleItem(t, omemo2{}, s.ownID(), s.bundle(t, omemoV2))))
	s.reply(t, "disco#info", "result", ownDisco(nsPublishOptions))
	list := readPublish(t, s.reply(t, `<publish node="`+nsDevices+`">`, "result", ""))
	wait(t, ch)

	ownEntry := omemo.ListedDevice{ID: s.ownID(), Label: "Bisat phone", LabelSig: omemo.SignLabel(s.c.omemo.own.IK, "Bisat phone")}
	want := append(slices.Clone(others), ownEntry)
	if got := parseList(t, omemo2{}, list); !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v, want %+v", got, want)
	}
	curve, err := omemo.CurveIdentity(s.c.omemo.own.IK.Public())
	if err != nil {
		t.Fatal(err)
	}
	if !omemo.VerifyLabel(curve, "Bisat phone", omemo.LabelSig(ownEntry.LabelSig)) {
		t.Fatal("published labelsig does not verify with our identity key")
	}
}

func TestXEP0384_5_3_1_OwnLabelKept(t *testing.T) {
	t.Parallel()
	s := newSyncClient(t, omemo2{})
	s.c.omemo.label = "Bisat phone"
	ownID := s.ownID()
	ownEntry := omemo.ListedDevice{ID: ownID, Label: "Bisat phone", LabelSig: omemo.SignLabel(s.c.omemo.own.IK, "Bisat phone")}

	ch := s.run()
	s.reply(t, `<items node="`+nsDevices+`">`, "result", itemsReply(nsDevices, listItem(t, omemo2{}, ownEntry)))
	s.reply(t, `<items node="`+nsBundles+`">`, "result", itemsReply(nsBundles, bundleItem(t, omemo2{}, ownID, s.bundle(t, omemoV2))))

	wait(t, ch)
}

func TestXEP0384_5_3_1_OwnLabelRepublished(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name  string
		label string
		old   func(id uint32, ik omemo.IdentityKey) omemo.ListedDevice
	}{
		{"another label", "Bisat phone", func(id uint32, ik omemo.IdentityKey) omemo.ListedDevice {
			return omemo.ListedDevice{ID: id, Label: "old label", LabelSig: omemo.SignLabel(ik, "old label")}
		}},
		{"no labelsig", "Bisat phone", func(id uint32, _ omemo.IdentityKey) omemo.ListedDevice {
			return omemo.ListedDevice{ID: id, Label: "Bisat phone"}
		}},
		{"bad sig", "Bisat phone", func(id uint32, _ omemo.IdentityKey) omemo.ListedDevice {
			return omemo.ListedDevice{ID: id, Label: "Bisat phone", LabelSig: "bad"}
		}},
		{"label cleared", "", func(id uint32, ik omemo.IdentityKey) omemo.ListedDevice {
			return omemo.ListedDevice{ID: id, Label: "old label", LabelSig: omemo.SignLabel(ik, "old label")}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			s := newSyncClient(t, omemo2{})
			s.c.omemo.label = tc.label
			ownID := s.ownID()
			old := tc.old(ownID, s.c.omemo.own.IK)

			ch := s.run()
			s.reply(t, `<items node="`+nsDevices+`">`, "result", itemsReply(nsDevices, listItem(t, omemo2{}, old)))
			s.reply(t, `<items node="`+nsBundles+`">`, "result", itemsReply(nsBundles, bundleItem(t, omemo2{}, ownID, s.bundle(t, omemoV2))))
			s.reply(t, "disco#info", "result", ownDisco(nsPublishOptions))
			list := readPublish(t, s.reply(t, `<publish node="`+nsDevices+`">`, "result", ""))
			wait(t, ch)

			want := omemo.ListedDevice{ID: ownID}
			if tc.label != "" {
				want.Label = tc.label
				want.LabelSig = omemo.SignLabel(s.c.omemo.own.IK, tc.label)
			}
			if got := parseList(t, omemo2{}, list); !reflect.DeepEqual(got, []omemo.ListedDevice{want}) {
				t.Fatalf("got %+v, want %+v", got, []omemo.ListedDevice{want})
			}
		})
	}
}

func TestXEP0384_5_3_1_OwnLabelNot03(t *testing.T) {
	t.Parallel()
	s := newSyncClient(t, omemo2{}, axolotl{})
	s.c.omemo.label = "Bisat phone"
	ownID := s.ownID()

	ch := s.run()
	v2node, _ := omemo2{}.bundleItem(ownID)
	s.reply(t, `<items node="`+nsDevices+`">`, "error", itemNotFound)
	s.reply(t, bundleQuery(omemo2{}, ownID), "error", itemNotFound)
	s.reply(t, "disco#info", "result", ownDisco(nsPublishOptions))
	s.reply(t, `<publish node="`+v2node+`">`, "result", "")
	v2list := readPublish(t, s.reply(t, `<publish node="`+nsDevices+`">`, "result", ""))

	axNode, _ := axolotl{}.bundleItem(ownID)
	s.reply(t, `<items node="`+nsAxolotlDevices+`">`, "error", itemNotFound)
	s.reply(t, bundleQuery(axolotl{}, ownID), "error", itemNotFound)
	s.reply(t, `<publish node="`+axNode+`">`, "result", "")
	v03list := readPublish(t, s.reply(t, `<publish node="`+nsAxolotlDevices+`">`, "result", ""))
	wait(t, ch)

	if !strings.Contains(v2list.Item, `label="Bisat phone"`) {
		t.Fatalf("omemo:2 list %s, want a label attribute", v2list.Item)
	}
	if strings.Contains(v03list.Item, "label") {
		t.Fatalf("0.3 list %s, want no label", v03list.Item)
	}
}

func TestXEP0384_6_DeviceIDClash(t *testing.T) {
	t.Parallel()
	s := newSyncClient(t, omemo2{})
	old := s.ownID()
	other, err := omemo.NewIdentityKey()
	if err != nil {
		t.Fatal(err)
	}
	theirs := s.bundle(t, omemoV2)
	theirs.IK = other.Public()

	ch := s.run()
	s.reply(t, `<items node="`+nsDevices+`">`, "error", itemNotFound)
	s.reply(t, `<items node="`+nsBundles+`">`, "result", itemsReply(nsBundles, bundleItem(t, omemo2{}, old, theirs)))

	s.reply(t, `<items node="`+nsDevices+`">`, "error", itemNotFound)
	id := s.ownID()
	if id == old {
		t.Fatal("device id did not change")
	}
	sid := strconv.FormatUint(uint64(id), 10)
	s.reply(t, `<items node="`+nsBundles+`"><item id="`+sid+`">`, "error", itemNotFound)
	s.reply(t, "disco#info", "result", ownDisco(nsPublishOptions))
	bundle := readPublish(t, s.reply(t, `<publish node="`+nsBundles+`">`, "result", ""))
	list := readPublish(t, s.reply(t, `<publish node="`+nsDevices+`">`, "result", ""))
	wait(t, ch)
	s.logHas(t, "event=omemo_device_id_clash")

	if bundle.ItemID != sid || !reflect.DeepEqual(parseList(t, omemo2{}, list), []omemo.ListedDevice{{ID: id}}) {
		t.Fatalf("bundle item %s, list %s; want both with id %d", bundle.ItemID, list.Item, id)
	}

	own, err := s.c.omemo.st.identity(s.c.omemo.backends, time.Now())
	if err != nil || own.DeviceID != id || !reflect.DeepEqual(own.IK.Public(), s.bundle(t, omemoV2).IK) {
		t.Fatalf("own record %d, %v; want id %d and the old IK", own.DeviceID, err, id)
	}
}

func TestOMEMO_SyncSameBundleNoPublish(t *testing.T) {
	t.Parallel()
	s := newSyncClient(t, omemo2{})
	ch := s.run()
	s.reply(t, `<items node="`+nsDevices+`">`, "result", itemsReply(nsDevices, listItem(t, omemo2{}, omemo.ListedDevice{ID: s.ownID()})))
	s.reply(t, `<items node="`+nsBundles+`">`, "result", itemsReply(nsBundles, bundleItem(t, omemo2{}, s.ownID(), s.bundle(t, omemoV2))))

	wait(t, ch)
	s.logHas(t, "event=omemo_bundle_same")

	ch = s.run()
	s.reply(t, `<items node="`+nsDevices+`">`, "result", itemsReply(nsDevices, listItem(t, omemo2{}, omemo.ListedDevice{ID: s.ownID()})))
	wait(t, ch)
}

func TestOMEMO_DeviceListEventPeer(t *testing.T) {
	t.Parallel()
	c, ch := handlerClient(t)
	c.mu.Lock()
	c.contacts[omemoBob] = "none"
	c.mu.Unlock()
	feed(t, c, listEvent(t, omemo2{}, "bob@example.net", omemo.ListedDevice{ID: 6}, omemo.ListedDevice{ID: 5, Label: "l"}))
	want := DevicesChanged{JID: "bob@example.net", Devices: []Device{{JID: "bob@example.net", ID: 5, Active: true}, {JID: "bob@example.net", ID: 6, Active: true}}}
	if got := waitEvent(t, ch); !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v, want %+v", got, want)
	}

	feed(t, c, listEvent(t, omemo2{}, "bob@example.net", omemo.ListedDevice{ID: 6}, omemo.ListedDevice{ID: 5}))
	feed(t, c, listEvent(t, omemo2{}, "bob@example.net", omemo.ListedDevice{ID: 6}))
	want.Devices[0].Active = false
	if got := waitEvent(t, ch); !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v, want %+v", got, want)
	}

	feed(t, c, pepMsg("bob@example.net", `<items node="`+nsDevices+`"><item id="current"><devices xmlns="urn:x"/></item></items>`))
	feed(t, c, listEvent(t, omemo2{}, "bob@example.net"))
	want.Devices[1].Active = false
	if got := waitEvent(t, ch); !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v, want %+v", got, want)
	}
}

func TestOMEMO_DeviceListRetractIsEmpty(t *testing.T) {
	t.Parallel()
	for name, ev := range map[string]string{
		"retract": `<items node="` + nsDevices + `"><retract id="current"/></items>`,
		"purge":   `<purge node="` + nsDevices + `"/>`,
		"delete":  `<delete node="` + nsDevices + `"/>`,
	} {
		t.Run(name, func(t *testing.T) {
			c, ch := handlerClient(t)
			c.mu.Lock()
			c.contacts[omemoBob] = "none"
			c.mu.Unlock()
			feed(t, c, listEvent(t, omemo2{}, "bob@example.net", omemo.ListedDevice{ID: 5}))
			waitEvent(t, ch)
			feed(t, c, pepMsg("bob@example.net", ev))
			want := DevicesChanged{JID: "bob@example.net", Devices: []Device{{JID: "bob@example.net", ID: 5}}}
			if got := waitEvent(t, ch); !reflect.DeepEqual(got, want) {
				t.Fatalf("got %+v, want %+v", got, want)
			}
		})
	}
}

func TestOMEMO_DevicesFetchesUnknownJID(t *testing.T) {
	t.Parallel()
	s := newSyncClient(t, omemo2{})
	ctx := context.Background()
	ch := async(func() ([]Device, error) { return s.c.Devices(ctx, "bob@example.net/res") })
	q := s.reply(t, `<items node="`+nsDevices+`">`, "result", itemsReply(nsDevices, listItem(t, omemo2{}, omemo.ListedDevice{ID: 9})))
	if q.To != "bob@example.net" {
		t.Errorf("items went to %q, want bob@example.net", q.To)
	}

	s.reply(t, bundleQuery(omemo2{}, 9), "error", itemNotFound)
	want := []Device{{JID: "bob@example.net", ID: 9, Active: true}}
	if got, err := wait(t, ch); err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v, %v; want %+v", got, err, want)
	}
	if e := waitEvent(t, s.ch); !reflect.DeepEqual(e, DevicesChanged{JID: "bob@example.net", Devices: want}) {
		t.Fatalf("got %+v, want DevicesChanged", e)
	}

	if got, err := wait(t, async(func() ([]Device, error) { return s.c.Devices(ctx, "bob@example.net") })); err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("cached: got %+v, %v; want %+v", got, err, want)
	}
}

func TestOMEMO_DevicesOwnFingerprint(t *testing.T) {
	t.Parallel()
	c, _, _ := kickClient(t)
	own := c.omemo.own.DeviceID
	feed(t, c, listEvent(t, omemo2{}, "", omemo.ListedDevice{ID: own}, omemo.ListedDevice{ID: 5}))
	got, err := c.Devices(context.Background(), "alice@example.net")
	want := []Device{
		{JID: "alice@example.net", ID: 5, Active: true},
		{JID: "alice@example.net", ID: own, Fingerprint: c.OwnFingerprint(), Active: true},
	}
	if own < 5 {
		want[0], want[1] = want[1], want[0]
	}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v, %v; want %+v", got, err, want)
	}
}

func TestOMEMO_OwnDeviceLabel(t *testing.T) {
	t.Parallel()
	c, _, _ := kickClient(t)
	c.omemo.label = "Bisat phone"
	own := c.omemo.own.DeviceID
	feed(t, c, listEvent(t, omemo2{}, "", omemo.ListedDevice{ID: own}))
	got, err := c.KnownDevices("alice@example.net")
	if err != nil {
		t.Fatal(err)
	}
	i := slices.IndexFunc(got, func(d Device) bool { return d.ID == own })
	if i < 0 || got[i].Label != "Bisat phone" {
		t.Fatalf("got %+v, want our device with Label %q", got, "Bisat phone")
	}
}

func TestOMEMO_DevicesNotConnected(t *testing.T) {
	t.Parallel()
	c, _ := handlerClient(t)
	if _, err := c.Devices(context.Background(), "bob@example.net"); !errors.Is(err, ErrNotConnected) {
		t.Fatalf("got %v, want ErrNotConnected", err)
	}
	fp := c.OwnFingerprint()
	if len(fp) != 8*8+7 || strings.Count(fp, " ") != 7 {
		t.Fatalf("OwnFingerprint %q, want 8 groups of 8", fp)
	}
}

func TestXEP0384_5_3_1_OwnIDCheckedNoPayload(t *testing.T) {
	t.Parallel()
	s := newSyncClient(t, omemo2{})
	kick := make(chan struct{}, 1)
	s.c.mu.Lock()
	s.c.omemoKick = kick
	s.c.mu.Unlock()

	if _, err := s.peer.Write([]byte(pepMsg("", `<items node="`+nsDevices+`"><item id="current"/></items>`))); err != nil {
		t.Fatal(err)
	}
	s.reply(t, `<items node="`+nsDevices+`">`, "result", itemsReply(nsDevices, listItem(t, omemo2{}, omemo.ListedDevice{ID: 5})))
	select {
	case <-kick:
	case <-time.After(2 * time.Second):
		t.Fatal("no kick after a fetched own list without our id")
	}
}

func TestOMEMO_SyncClashCap(t *testing.T) {
	t.Parallel()
	s := newSyncClient(t, omemo2{})
	other, err := omemo.NewIdentityKey()
	if err != nil {
		t.Fatal(err)
	}
	ch := s.run()
	for range omemoMaxSyncRuns {
		theirs := s.bundle(t, omemoV2)
		theirs.IK = other.Public()
		s.reply(t, `<items node="`+nsDevices+`">`, "error", itemNotFound)
		s.reply(t, `<items node="`+nsBundles+`">`, "result", itemsReply(nsBundles, bundleItem(t, omemo2{}, s.ownID(), theirs)))
	}

	wait(t, ch)
	s.logHas(t, "event=omemo_sync_failed reason=device_id_clash")
}

func TestOMEMO_ClearOtherDevices(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		be   omemoBackend
	}{{"omemo2", omemo2{}}, {"axolotl", axolotl{}}} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			be := tc.be
			s := newSyncClient(t, be)
			s.startWorker()
			own := s.ownID()
			others := []omemo.ListedDevice{{ID: 5}, {ID: 6}}
			const bare = "alice@example.net"
			devNode := be.devicesNode()
			bundleNode, _ := be.bundleItem(own)

			ch := async(func() (struct{}, error) { return struct{}{}, s.c.ClearOtherDevices(context.Background()) })
			s.reply(t, `<items node="`+devNode+`">`, "result",
				itemsReply(devNode, listItem(t, be, append([]omemo.ListedDevice{{ID: own}}, others...)...)))
			s.reply(t, `<items node="`+bundleNode+`">`, "result", itemsReply(bundleNode, bundleItem(t, be, own, s.bundle(t, be.version()))))
			s.reply(t, "disco#info", "result", ownDisco(nsPublishOptions))
			list := readPublish(t, s.reply(t, `<publish node="`+devNode+`">`, "result", ""))
			if _, err := wait(t, ch); err != nil {
				t.Fatal(err)
			}
			if got := parseList(t, be, list); !reflect.DeepEqual(got, []omemo.ListedDevice{{ID: own}}) {
				t.Fatalf("published list %+v, want just the own id", got)
			}

			var ev DevicesChanged
			for {
				e := waitEvent(t, s.ch)
				d, ok := e.(DevicesChanged)
				if !ok || d.JID != bare {
					t.Fatalf("got event %+v, want a DevicesChanged of %s", e, bare)
				}
				ev = d
				if i := slices.IndexFunc(d.Devices, func(x Device) bool { return x.ID == 5 }); i >= 0 && !d.Devices[i].Active {
					break
				}
			}
			if i := slices.IndexFunc(ev.Devices, func(d Device) bool { return d.ID == own }); i < 0 || !ev.Devices[i].Active {
				t.Fatalf("event devices %+v, want %d active", ev.Devices, own)
			}
			for _, id := range []uint32{5, 6} {
				i := slices.IndexFunc(ev.Devices, func(d Device) bool { return d.ID == id })
				if i < 0 || ev.Devices[i].Active {
					t.Fatalf("event device %d: got %+v, want inactive", id, ev.Devices)
				}
			}
			devs, err := s.c.Devices(context.Background(), bare)
			if err != nil {
				t.Fatal(err)
			}
			for _, id := range []uint32{5, 6} {
				i := slices.IndexFunc(devs, func(d Device) bool { return d.ID == id })
				if i < 0 || devs[i].Active {
					t.Fatalf("device %d: got %+v, want cached and inactive", id, devs)
				}
			}
		})
	}
}

func TestOMEMO_ClearOtherDevicesKeepsLabel(t *testing.T) {
	t.Parallel()
	s := newSyncClient(t, omemo2{})
	s.c.omemo.label = "Bisat phone"
	s.startWorker()
	own := s.ownID()
	others := []omemo.ListedDevice{{ID: 5}, {ID: 6}}

	ch := async(func() (struct{}, error) { return struct{}{}, s.c.ClearOtherDevices(context.Background()) })
	s.reply(t, `<items node="`+nsDevices+`">`, "result",
		itemsReply(nsDevices, listItem(t, omemo2{}, append([]omemo.ListedDevice{{ID: own}}, others...)...)))
	s.reply(t, `<items node="`+nsBundles+`">`, "result", itemsReply(nsBundles, bundleItem(t, omemo2{}, own, s.bundle(t, omemoV2))))
	s.reply(t, "disco#info", "result", ownDisco(nsPublishOptions))
	list := readPublish(t, s.reply(t, `<publish node="`+nsDevices+`">`, "result", ""))
	if _, err := wait(t, ch); err != nil {
		t.Fatal(err)
	}
	want := []omemo.ListedDevice{{ID: own, Label: "Bisat phone", LabelSig: omemo.SignLabel(s.c.omemo.own.IK, "Bisat phone")}}
	if got := parseList(t, omemo2{}, list); !reflect.DeepEqual(got, want) {
		t.Fatalf("published list %+v, want %+v", got, want)
	}
}

func TestOMEMO_ClearOtherDevicesBundleFirst(t *testing.T) {
	t.Parallel()
	s := newSyncClient(t, omemo2{})
	s.startWorker()
	own := s.ownID()
	others := []omemo.ListedDevice{{ID: 5}, {ID: 6}}

	ch := async(func() (struct{}, error) { return struct{}{}, s.c.ClearOtherDevices(context.Background()) })
	s.reply(t, `<items node="`+nsDevices+`">`, "result",
		itemsReply(nsDevices, listItem(t, omemo2{}, append([]omemo.ListedDevice{{ID: own}}, others...)...)))
	s.reply(t, `<items node="`+nsBundles+`">`, "error", itemNotFound)
	s.reply(t, "disco#info", "result", ownDisco(nsPublishOptions))
	node, _ := omemo2{}.bundleItem(own)
	bundle := readPublish(t, s.reply(t, `<publish node="`+node+`">`, "result", ""))
	list := readPublish(t, s.reply(t, `<publish node="`+nsDevices+`">`, "result", ""))
	if _, err := wait(t, ch); err != nil {
		t.Fatal(err)
	}
	if bundle.Node != node {
		t.Fatalf("got publish %s first, want the bundle first", bundle.Node)
	}
	if got := parseList(t, omemo2{}, list); !reflect.DeepEqual(got, []omemo.ListedDevice{{ID: own}}) {
		t.Fatalf("published list %+v, want just the own id", got)
	}
}

func TestOMEMO_ClearOtherDevicesAfterSync(t *testing.T) {
	t.Parallel()
	s := newSyncClient(t, omemo2{})
	s.startWorker()
	own := s.ownID()

	kick := func() {
		s.c.mu.Lock()
		kick := s.c.omemoKick
		s.c.mu.Unlock()
		kick <- struct{}{}
	}
	kick()

	q := readIQ(t, s.d, `<items node="`+nsDevices+`">`)
	wipeCh := async(func() (struct{}, error) { return struct{}{}, s.c.ClearOtherDevices(context.Background()) })
	replyIQ(t, s.peer, q, "result", itemsReply(nsDevices, listItem(t, omemo2{}, omemo.ListedDevice{ID: 5}, omemo.ListedDevice{ID: 6})))
	s.reply(t, `<items node="`+nsBundles+`">`, "result", itemsReply(nsBundles, bundleItem(t, omemo2{}, own, s.bundle(t, omemoV2))))
	s.reply(t, "disco#info", "result", ownDisco(nsPublishOptions))
	syncList := readPublish(t, s.reply(t, `<publish node="`+nsDevices+`">`, "result", ""))
	want := []omemo.ListedDevice{{ID: 5}, {ID: 6}, {ID: own}}
	if got := parseList(t, omemo2{}, syncList); !reflect.DeepEqual(got, want) {
		t.Fatalf("sync published %+v, want %+v", got, want)
	}

	s.reply(t, `<items node="`+nsDevices+`">`, "result", itemsReply(nsDevices, listItem(t, omemo2{}, want...)))
	wipeList := readPublish(t, s.reply(t, `<publish node="`+nsDevices+`">`, "result", ""))
	if _, err := wait(t, wipeCh); err != nil {
		t.Fatal(err)
	}
	if got := parseList(t, omemo2{}, wipeList); !reflect.DeepEqual(got, []omemo.ListedDevice{{ID: own}}) {
		t.Fatalf("wipe published %+v, want just the own id", got)
	}
}

func TestOMEMO_ClearOtherDevicesNotConnected(t *testing.T) {
	t.Parallel()
	c, _ := handlerClient(t)
	if err := c.ClearOtherDevices(context.Background()); !errors.Is(err, ErrNotConnected) {
		t.Fatalf("got %v, want ErrNotConnected", err)
	}
}

func TestOMEMO_ClearOtherDevicesCanceledNoPublish(t *testing.T) {
	t.Parallel()
	s := newSyncClient(t, omemo2{})
	s.startWorker()
	own := s.ownID()
	var sawPublish atomic.Bool
	reply := func(q peerIQ, typ, payload string) {
		from := ""
		if q.To != "" {
			from = ` from="` + q.To + `"`
		}
		io.WriteString(s.peer, `<iq xmlns="jabber:client" type="`+typ+`" id="`+q.ID+`"`+from+`>`+payload+`</iq>`)
	}

	devFetch := make(chan peerIQ)
	go func() {
		for {
			var q peerIQ
			if s.d.Decode(&q) != nil {
				return
			}
			switch {
			case strings.Contains(q.Inner, `<items node="`+nsDevices+`"`):
				devFetch <- q
			case strings.Contains(q.Inner, `<items node="`+nsBundles+`"`):
				reply(q, "error", itemNotFound)
			case strings.Contains(q.Inner, "disco#info"):
				reply(q, "result", ownDisco(nsPublishOptions))
			case strings.Contains(q.Inner, "<publish"):
				if strings.Contains(q.Inner, `node="`+nsDevices+`"`) {
					sawPublish.Store(true)
				}
				reply(q, "result", "")
			}
		}
	}()

	ctx, cancel := context.WithCancel(context.Background())
	ch := async(func() (struct{}, error) { return struct{}{}, s.c.ClearOtherDevices(ctx) })
	q := <-devFetch
	cancel()

	reply(q, "result", itemsReply(nsDevices, listItem(t, omemo2{}, omemo.ListedDevice{ID: own}, omemo.ListedDevice{ID: 5}, omemo.ListedDevice{ID: 6})))
	if _, err := wait(t, ch); err == nil {
		t.Fatal("got nil error for a cancelled ctx")
	}

	s.c.mu.Lock()
	kick := s.c.omemoKick
	s.c.mu.Unlock()
	kick <- struct{}{}
	q2 := <-devFetch
	reply(q2, "result", itemsReply(nsDevices, listItem(t, omemo2{}, omemo.ListedDevice{ID: own})))
	if sawPublish.Load() {
		t.Fatal("a wipe with a cancelled ctx published a device list")
	}
}

func TestOMEMO_ClearOtherDevicesSessionEnds(t *testing.T) {
	t.Parallel()
	s := newSyncClient(t, omemo2{})
	s.startWorker()
	kick := func() {
		s.c.mu.Lock()
		kick := s.c.omemoKick
		s.c.mu.Unlock()
		kick <- struct{}{}
	}
	kick()

	readIQ(t, s.d, `<items node="`+nsDevices+`">`)
	ch := async(func() (struct{}, error) { return struct{}{}, s.c.ClearOtherDevices(context.Background()) })

	s.c.Close()
	if _, err := wait(t, ch); !errors.Is(err, ErrNotConnected) {
		t.Fatalf("got %v, want ErrNotConnected", err)
	}
}

func TestOMEMO_RemoveDevices(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		be   omemoBackend
	}{{"omemo2", omemo2{}}, {"axolotl", axolotl{}}} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			be := tc.be
			s := newSyncClient(t, be)
			s.startWorker()
			own := s.ownID()
			const bare = "alice@example.net"
			devNode := be.devicesNode()
			bundleNode, _ := be.bundleItem(own)

			ch := async(func() (struct{}, error) { return struct{}{}, s.c.RemoveDevices(context.Background(), []uint32{5, 99}) })
			s.reply(t, `<items node="`+devNode+`">`, "result",
				itemsReply(devNode, listItem(t, be, omemo.ListedDevice{ID: own}, omemo.ListedDevice{ID: 5}, omemo.ListedDevice{ID: 6})))
			s.reply(t, `<items node="`+bundleNode+`">`, "result", itemsReply(bundleNode, bundleItem(t, be, own, s.bundle(t, be.version()))))
			s.reply(t, "disco#info", "result", ownDisco(nsPublishOptions))
			list := readPublish(t, s.reply(t, `<publish node="`+devNode+`">`, "result", ""))
			if _, err := wait(t, ch); err != nil {
				t.Fatal(err)
			}
			want := []omemo.ListedDevice{{ID: own}, {ID: 6}}
			if got := parseList(t, be, list); !reflect.DeepEqual(got, want) {
				t.Fatalf("published list %+v, want %+v", got, want)
			}

			devCh := async(func() ([]Device, error) { return s.c.Devices(context.Background(), bare) })
			s.reply(t, bundleQuery(be, 6), "error", itemNotFound)
			devs, err := wait(t, devCh)
			if err != nil {
				t.Fatal(err)
			}
			if i := slices.IndexFunc(devs, func(d Device) bool { return d.ID == 5 }); i < 0 || devs[i].Active {
				t.Fatalf("device 5: got %+v, want cached and inactive", devs)
			}
			if i := slices.IndexFunc(devs, func(d Device) bool { return d.ID == 6 }); i < 0 || !devs[i].Active {
				t.Fatalf("device 6: got %+v, want active", devs)
			}
		})
	}
}

func TestOMEMO_RemoveDevicesNotListed(t *testing.T) {
	t.Parallel()
	be := omemo2{}
	s := newSyncClient(t, be)
	s.startWorker()
	own := s.ownID()
	devNode := be.devicesNode()
	bundleNode, _ := be.bundleItem(own)

	ch := async(func() (struct{}, error) { return struct{}{}, s.c.RemoveDevices(context.Background(), []uint32{5}) })
	s.reply(t, `<items node="`+devNode+`">`, "result",
		itemsReply(devNode, listItem(t, be, omemo.ListedDevice{ID: own}, omemo.ListedDevice{ID: 6})))
	s.reply(t, `<items node="`+bundleNode+`">`, "result", itemsReply(bundleNode, bundleItem(t, be, own, s.bundle(t, be.version()))))
	if _, err := wait(t, ch); err != nil {
		t.Fatal(err)
	}
	s.logHas(t, "event=omemo_remove_devices_decision")
	s.logHas(t, "removed=0")
}

func TestOMEMO_RemoveDevicesRefused(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		want error
		run  func(t *testing.T) error
	}{
		{"empty ids", ErrInvalidArgument, func(t *testing.T) error {
			s := newSyncClient(t, omemo2{})
			s.startWorker()
			return s.c.RemoveDevices(context.Background(), nil)
		}},
		{"own id", ErrInvalidArgument, func(t *testing.T) error {
			s := newSyncClient(t, omemo2{})
			s.startWorker()
			return s.c.RemoveDevices(context.Background(), []uint32{s.ownID()})
		}},
		{"no session", ErrNotConnected, func(t *testing.T) error {
			c, _ := handlerClient(t)
			return c.RemoveDevices(context.Background(), []uint32{5})
		}},
		{"removed", ErrNotAllowed, func(t *testing.T) error {
			s := newSyncClient(t, omemo2{})
			s.startWorker()
			s.c.omemoRemoved.Store(true)
			return s.c.RemoveDevices(context.Background(), []uint32{5})
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if err := tc.run(t); !errors.Is(err, tc.want) {
				t.Fatalf("got %v, want %v", err, tc.want)
			}
		})
	}
}

func TestOMEMO_DropGoneOwnDevice(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		be   omemoBackend
	}{{"omemo2", omemo2{}}, {"axolotl", axolotl{}}} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			be := tc.be
			v := be.version()
			s := newSyncClient(t, be)
			s.c.omemo.dropGone = true
			s.startWorker()
			own := s.ownID()
			const bare = "alice@example.net"
			devNode := be.devicesNode()
			bundleNode, _ := be.bundleItem(own)

			if _, err := s.c.applyDevices(v, bare,
				[]omemo.ListedDevice{{ID: own}, {ID: 5}, {ID: 6}, {ID: 7}}); err != nil {
				t.Fatal(err)
			}
			other, err := omemo.NewIdentityKey()
			if err != nil {
				t.Fatal(err)
			}
			foreign := s.bundle(t, v)
			foreign.IK = other.Public()

			ch := async(func() ([]Device, error) { return s.c.Devices(context.Background(), bare) })
			pending := map[uint32]bool{5: true, 6: true, 7: true}
			for len(pending) > 0 {
				var q peerIQ
				if err := s.d.Decode(&q); err != nil {
					t.Fatal(err)
				}
				switch {
				case strings.Contains(q.Inner, bundleQuery(be, 5)):
					replyIQ(t, s.peer, q, "error", itemNotFound)
					delete(pending, 5)
				case strings.Contains(q.Inner, bundleQuery(be, 7)):
					node, _ := be.bundleItem(7)
					replyIQ(t, s.peer, q, "result", itemsReply(node))
					delete(pending, 7)
				case strings.Contains(q.Inner, bundleQuery(be, 6)):
					node, _ := be.bundleItem(6)
					replyIQ(t, s.peer, q, "result", itemsReply(node, bundleItem(t, be, 6, foreign)))
					delete(pending, 6)
				default:
					t.Fatalf("unexpected IQ %s", q.Inner)
				}
			}
			if _, err := wait(t, ch); err != nil {
				t.Fatal(err)
			}

			s.reply(t, `<items node="`+devNode+`">`, "result",
				itemsReply(devNode, listItem(t, be, omemo.ListedDevice{ID: own}, omemo.ListedDevice{ID: 5}, omemo.ListedDevice{ID: 6}, omemo.ListedDevice{ID: 7})))
			s.reply(t, `<items node="`+bundleNode+`">`, "result", itemsReply(bundleNode, bundleItem(t, be, own, s.bundle(t, v))))
			s.reply(t, "disco#info", "result", ownDisco(nsPublishOptions))
			list := readPublish(t, s.reply(t, `<publish node="`+devNode+`">`, "result", ""))
			want := []omemo.ListedDevice{{ID: own}, {ID: 6}}
			if got := parseList(t, be, list); !reflect.DeepEqual(got, want) {
				t.Fatalf("published list %+v, want %+v", got, want)
			}

			var ev DevicesChanged
			for {
				e := waitEvent(t, s.ch)
				d, ok := e.(DevicesChanged)
				if !ok || d.JID != bare {
					t.Fatalf("got event %+v, want a DevicesChanged of %s", e, bare)
				}
				ev = d
				if i := slices.IndexFunc(d.Devices, func(x Device) bool { return x.ID == 5 }); i >= 0 && !d.Devices[i].Active {
					break
				}
			}
			for _, id := range []uint32{5, 7} {
				i := slices.IndexFunc(ev.Devices, func(d Device) bool { return d.ID == id })
				if i < 0 || ev.Devices[i].Active {
					t.Fatalf("event device %d: got %+v, want inactive", id, ev.Devices)
				}
			}
			for _, id := range []uint32{5, 7} {
				s.logHas(t, "event=omemo_own_device_dropped version="+strconv.Itoa(int(v))+" device_id="+strconv.Itoa(int(id)))
			}
		})
	}
}

func TestOMEMO_DropGoneOwnDeviceOnSend(t *testing.T) {
	t.Parallel()
	c, _, kick := kickClient(t)
	c.omemo.dropGone = true
	n := newOMEMONet()
	addToNet(t, n, c)
	own := c.omemo.own.DeviceID
	if _, err := c.applyDevices(omemoV2, c.omemo.bare, []omemo.ListedDevice{{ID: own}, {ID: 5}}); err != nil {
		t.Fatal(err)
	}
	if _, err := encryptTo(t, c.omemo, omemoTestBare); !errors.Is(err, ErrNoDevice) {
		t.Fatalf("got %v, want ErrNoDevice", err)
	}
	if len(kick) != 1 {
		t.Fatalf("kick = %d, want 1", len(kick))
	}
	if ids := c.omemo.goneIDs(omemoV2); !slices.Equal(ids, []uint32{5}) {
		t.Fatalf("goneIDs = %v, want [5]", ids)
	}
}

func TestXEP0384_5_3_1_OwnIDKeptOverCap(t *testing.T) {
	t.Parallel()
	c, _, _ := kickClient(t)
	own := c.omemo.own.DeviceID
	var others []omemo.ListedDevice
	id := uint32(1)
	for len(others) < 250 {
		if id != own {
			others = append(others, omemo.ListedDevice{ID: id})
		}
		id++
	}
	l := slices.Insert(others, 240, omemo.ListedDevice{ID: own})
	hasOwn, err := c.applyDevices(omemoV2, c.omemo.bare, l)
	if err != nil {
		t.Fatal(err)
	}
	if !hasOwn {
		t.Fatal("hasOwn = false, want true")
	}
	devs, err := c.omemo.st.devices(c.omemo.bare)
	if err != nil {
		t.Fatal(err)
	}
	active := func(d omemoDevice) bool {
		return slices.ContainsFunc(d.Versions, func(e omemoEntry) bool { return e.V == omemoV2 && e.Active })
	}
	ownActive, nOthers := false, 0
	for _, d := range devs {
		if d.ID == own {
			ownActive = active(d)
			continue
		}
		if active(d) {
			nOthers++
		}
	}
	if !ownActive {
		t.Error("own device not active")
	}
	if nOthers != 200 {
		t.Errorf("active other devices = %d, want 200", nOthers)
	}
}

func TestOMEMO_DropGoneOwnDeviceOff(t *testing.T) {
	t.Parallel()
	n := newOMEMONet()
	m, logs := n.add(t, omemoAlice, nil, 0)
	m.dropGone = false
	var kicks int
	m.kick = func() { kicks++ }
	m.noteFailed(omemoAddr{v: omemoV2, bare: m.bare, id: 5}, &StanzaError{Type: "cancel", Condition: "item-not-found"})
	if kicks != 0 {
		t.Fatalf("kick called %d times, want 0", kicks)
	}
	if ids := m.goneIDs(omemoV2); len(ids) != 0 {
		t.Fatalf("goneIDs = %v, want none", ids)
	}
	if !strings.Contains(logs.String(), "reason=off") {
		t.Fatalf("log wants reason=off:\n%s", logs.String())
	}
}

func TestOMEMO_DropGoneOwnDeviceOnlyGone(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name  string
		bare  string
		ownID bool
		err   error
	}{
		{"Forbidden", "", false, &StanzaError{Type: "cancel", Condition: "forbidden"}},
		{"ResourceConstraint", "", false, &StanzaError{Type: "wait", Condition: "resource-constraint"}},
		{"LocalError", "", false, errOmemoLocal},
		{"DeadlineExceeded", "", false, context.DeadlineExceeded},
		{"NotConnected", "", false, ErrNotConnected},
		{"PeerBare", omemoTestBare, false, &StanzaError{Type: "cancel", Condition: "item-not-found"}},
		{"OwnCurrentID", "", true, &StanzaError{Type: "cancel", Condition: "item-not-found"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			n := newOMEMONet()
			m, _ := n.add(t, omemoAlice, nil, 0)
			m.dropGone = true
			var kicks int
			m.kick = func() { kicks++ }
			bare := tc.bare
			if bare == "" {
				bare = m.bare
			}
			id := uint32(5)
			if tc.ownID {
				id = m.own.DeviceID
			}
			m.noteFailed(omemoAddr{v: omemoV2, bare: bare, id: id}, tc.err)
			if kicks != 0 {
				t.Fatalf("kick called %d times, want 0", kicks)
			}
			if ids := m.goneIDs(omemoV2); len(ids) != 0 {
				t.Fatalf("goneIDs = %v, want none", ids)
			}
		})
	}
}

func TestOMEMO_DropGoneOwnDeviceOnce(t *testing.T) {
	t.Parallel()
	n := newOMEMONet()
	m, logs := n.add(t, omemoAlice, nil, 0)
	m.dropGone = true
	var kicks int
	m.kick = func() { kicks++ }
	addr := omemoAddr{v: omemoV2, bare: m.bare, id: 5}
	err := &StanzaError{Type: "cancel", Condition: "item-not-found"}
	m.noteFailed(addr, err)
	if kicks != 1 {
		t.Fatalf("kick called %d times, want 1", kicks)
	}
	m.goneDone(omemoV2, []uint32{5})
	m.noteFailed(addr, err)
	if kicks != 1 {
		t.Fatalf("kick called %d times after the repeat, want still 1", kicks)
	}
	if !strings.Contains(logs.String(), "reason=done_before") {
		t.Fatalf("log wants reason=done_before:\n%s", logs.String())
	}

	m.noteFailed(omemoAddr{v: omemoAxolotl, bare: m.bare, id: 5}, err)
	if kicks != 2 {
		t.Fatalf("kick called %d times for the other version, want 2", kicks)
	}
	if ids := m.goneIDs(omemoAxolotl); !slices.Equal(ids, []uint32{5}) {
		t.Fatalf("goneIDs(axolotl) = %v, want [5]", ids)
	}
}

func TestOMEMO_DropGoneOwnDevicePublishFails(t *testing.T) {
	t.Parallel()
	s := newSyncClient(t, omemo2{})
	s.c.omemo.dropGone = true
	own := s.ownID()
	s.c.omemo.noteFailed(omemoAddr{v: omemoV2, bare: s.c.omemo.bare, id: 5}, &StanzaError{Type: "cancel", Condition: "item-not-found"})

	ch := s.run()
	s.reply(t, `<items node="`+nsDevices+`">`, "result",
		itemsReply(nsDevices, listItem(t, omemo2{}, omemo.ListedDevice{ID: own}, omemo.ListedDevice{ID: 5})))
	s.reply(t, `<items node="`+nsBundles+`">`, "result", itemsReply(nsBundles, bundleItem(t, omemo2{}, own, s.bundle(t, omemoV2))))
	s.reply(t, "disco#info", "result", ownDisco(nsPublishOptions))
	s.reply(t, `<publish node="`+nsDevices+`">`, "error", itemNotFound)
	wait(t, ch)
	if ids := s.c.omemo.goneIDs(omemoV2); !slices.Equal(ids, []uint32{5}) {
		t.Fatalf("goneIDs after a failed publish = %v, want [5]", ids)
	}

	ch2 := s.run()
	s.reply(t, `<items node="`+nsDevices+`">`, "result",
		itemsReply(nsDevices, listItem(t, omemo2{}, omemo.ListedDevice{ID: own}, omemo.ListedDevice{ID: 5})))
	list := readPublish(t, s.reply(t, `<publish node="`+nsDevices+`">`, "result", ""))
	if _, err := wait(t, ch2); err != nil {
		t.Fatal(err)
	}
	if got := parseList(t, omemo2{}, list); !reflect.DeepEqual(got, []omemo.ListedDevice{{ID: own}}) {
		t.Fatalf("published list %+v, want just the own id", got)
	}
}

func TestOMEMO_DropGoneOwnDeviceNotListed(t *testing.T) {
	t.Parallel()
	s := newSyncClient(t, omemo2{})
	s.c.omemo.dropGone = true
	own := s.ownID()
	s.c.omemo.noteFailed(omemoAddr{v: omemoV2, bare: s.c.omemo.bare, id: 5}, &StanzaError{Type: "cancel", Condition: "item-not-found"})

	ch := s.run()
	s.reply(t, `<items node="`+nsDevices+`">`, "result",
		itemsReply(nsDevices, listItem(t, omemo2{}, omemo.ListedDevice{ID: own})))
	s.reply(t, `<items node="`+nsBundles+`">`, "result", itemsReply(nsBundles, bundleItem(t, omemo2{}, own, s.bundle(t, omemoV2))))
	if _, err := wait(t, ch); err != nil {
		t.Fatal(err)
	}
	if ids := s.c.omemo.goneIDs(omemoV2); len(ids) != 0 {
		t.Fatalf("goneIDs after the run = %v, want none", ids)
	}
}

func TestOMEMO_DropGoneOwnDeviceWipe(t *testing.T) {
	t.Parallel()
	s := newSyncClient(t, omemo2{})
	own := s.ownID()
	s.c.omemo.dropGone = true
	s.c.omemo.noteFailed(omemoAddr{v: omemoV2, bare: s.c.omemo.bare, id: 5}, &StanzaError{Type: "cancel", Condition: "item-not-found"})
	s.startWorker()

	ch := async(func() (struct{}, error) { return struct{}{}, s.c.ClearOtherDevices(context.Background()) })
	s.reply(t, `<items node="`+nsDevices+`">`, "result",
		itemsReply(nsDevices, listItem(t, omemo2{}, omemo.ListedDevice{ID: own}, omemo.ListedDevice{ID: 5}, omemo.ListedDevice{ID: 6})))
	s.reply(t, `<items node="`+nsBundles+`">`, "result", itemsReply(nsBundles, bundleItem(t, omemo2{}, own, s.bundle(t, omemoV2))))
	s.reply(t, "disco#info", "result", ownDisco(nsPublishOptions))
	readPublish(t, s.reply(t, `<publish node="`+nsDevices+`">`, "result", ""))
	if _, err := wait(t, ch); err != nil {
		t.Fatal(err)
	}
	if ids := s.c.omemo.goneIDs(omemoV2); len(ids) != 0 {
		t.Fatalf("goneIDs after the wipe = %v, want none", ids)
	}
}

func TestOMEMO_WorkerLifetime(t *testing.T) {
	t.Parallel()
	srv := newSMServer(t)
	log := &lockedBuf{}
	cfg := testConfig()
	cfg.Logger = slog.New(slog.NewTextHandler(log, &slog.HandlerOptions{Level: slog.LevelDebug}))
	var fail atomic.Bool
	fail.Store(true)
	devIQs := make(chan struct{}, 16)
	srv.iq = func(inner string) (string, string) {
		switch {
		case strings.Contains(inner, `<items node="`+nsDevices+`"`):
			devIQs <- struct{}{}
			if fail.Load() {
				return "error", `<error type="wait"><internal-server-error xmlns="urn:ietf:params:xml:ns:xmpp-stanzas"/></error>`
			}
			return "error", itemNotFound
		case strings.Contains(inner, `<items node="`+nsBundles+`"`):
			return "error", itemNotFound
		case strings.Contains(inner, "disco#info"):
			return "result", ownDisco(nsPublishOptions)
		}
		return "", ""
	}
	c, ch := smClient(t, cfg, srv)
	c.omemo.backends = []omemoBackend{omemo2{}}
	smConnect(t, c, srv)
	waitConnected(t, ch)
	devIQ := func(step string) {
		t.Helper()
		select {
		case <-devIQs:
		case <-time.After(5 * time.Second):
			t.Fatalf("%s: no device list fetch", step)
		}
	}
	logged := func(event string) {
		t.Helper()
		for end := time.Now().Add(5 * time.Second); !strings.Contains(log.String(), "event="+event); {
			if time.Now().After(end) {
				t.Fatalf("log wants %s:\n%s", event, log.String())
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
	ownDeviceCount := func() int { return strings.Count(log.String(), "event=omemo_own_device") }
	waitOwnDeviceCount := func(want int) {
		t.Helper()
		for end := time.Now().Add(5 * time.Second); ownDeviceCount() != want; {
			if time.Now().After(end) {
				t.Fatalf("omemo_own_device count: got %d, want %d:\n%s", ownDeviceCount(), want, log.String())
			}
			time.Sleep(10 * time.Millisecond)
		}
	}

	drain := func() {
		for len(srv.got) > 0 {
			<-srv.got
		}
	}

	devIQ("new session")
	logged("omemo_sync_failed")
	waitOwnDeviceCount(1)
	if want := "device_id=" + strconv.Itoa(int(c.omemo.ownDev().DeviceID)) + " versions=" + strconv.Itoa(int(VersionOMEMO2)); !strings.Contains(log.String(), want) {
		t.Fatalf("log wants %q:\n%s", want, log.String())
	}

	fail.Store(false)
	drain()
	resumeAfterDrop(t, c, ch, srv)
	devIQ("resume after a failed run")
	logged("omemo_sync_ok")
	time.Sleep(200 * time.Millisecond)
	if n := ownDeviceCount(); n != 1 {
		t.Fatalf("omemo_own_device logged again on the ok sync: %d", n)
	}

	drain()
	resumeAfterDrop(t, c, ch, srv)
	time.Sleep(200 * time.Millisecond)
	if len(devIQs) != 0 {
		t.Fatal("device list fetch after a resume")
	}
	if n := ownDeviceCount(); n != 1 {
		t.Fatalf("omemo_own_device logged again after a resume of a good session: %d", n)
	}

	c.mu.Lock()
	old := c.sessCtx
	c.mu.Unlock()
	srv.mu.Lock()
	srv.failResume = true
	srv.mu.Unlock()
	srv.drop()
	if sc := waitConnected(t, ch); sc[len(sc)-1].(StateChanged).Resumed {
		t.Fatal("session resumed, want a new one")
	}
	devIQ("new session after a drop")
	waitOwnDeviceCount(2)
	if old.Err() == nil {
		t.Fatal("worker context of the dropped session not ended")
	}

	c.mu.Lock()
	cur := c.sessCtx
	c.mu.Unlock()
	c.Close()
	if cur.Err() == nil {
		t.Fatal("worker context not ended by Close")
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	wait(t, async(func() (struct{}, error) {
		c.omemoWorker(ctx, make(chan struct{}), make(chan omemoWipeReq))
		return struct{}{}, nil
	}))
}

func TestXEP0384v03_4_2_DevicesNotifyInCaps(t *testing.T) {
	t.Parallel()
	c, _ := handlerClient(t)
	node := defaultCapsNode + "#" + c.capsVer
	out := feedOut(t, c, `<iq xmlns="jabber:client" type="get" id="d1" from="bob@example.net/x"><query xmlns="http://jabber.org/protocol/disco#info" node="`+node+`"/></iq>`)
	_, inf := ownInfoReply(t, out)
	if !slices.ContainsFunc(inf.Features, func(f info.Feature) bool { return f.Var == nsAxolotlDevices+"+notify" }) {
		t.Fatalf("got %s, want feature %s+notify", out, nsAxolotlDevices)
	}
}

func TestXEP0384v03_4_2_DeviceListCached(t *testing.T) {
	t.Parallel()
	c, ch := handlerClient(t)
	const bob = "bob@example.net"
	c.mu.Lock()
	c.contacts[bob] = "none"
	c.mu.Unlock()
	feed(t, c, listEvent(t, axolotl{}, bob, omemo.ListedDevice{ID: 5}, omemo.ListedDevice{ID: 6}))
	want := DevicesChanged{JID: bob, Devices: []Device{{JID: bob, ID: 5, Active: true}, {JID: bob, ID: 6, Active: true}}}
	if got := waitEvent(t, ch); !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v, want %+v", got, want)
	}

	feed(t, c, listEvent(t, axolotl{}, bob, omemo.ListedDevice{ID: 6}))
	want.Devices[0].Active = false
	if got := waitEvent(t, ch); !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v, want %+v", got, want)
	}
	c.omemo.mu.Lock()
	devs, err := c.omemo.st.devices(bob)
	c.omemo.mu.Unlock()
	wantDevs := []omemoDevice{
		{ID: 5, Versions: []omemoEntry{{V: omemoAxolotl}}},
		{ID: 6, Versions: []omemoEntry{{V: omemoAxolotl, Active: true}}},
	}
	if err != nil || !reflect.DeepEqual(devs, wantDevs) {
		t.Fatalf("cache %+v, %v; want %+v", devs, err, wantDevs)
	}
}

func TestXEP0384v03_4_3_DeviceListItemCurrent(t *testing.T) {
	t.Parallel()
	s, _, list := freshSync(t, axolotl{})
	if list.Node != nsAxolotlDevices || list.ItemID != "current" || !reflect.DeepEqual(list.Opts, map[string]string{"pubsub#access_model": "open"}) {
		t.Fatalf("got node %s item %q, options %v; want %s item current with access_model open", list.Node, list.ItemID, list.Opts, nsAxolotlDevices)
	}
	if got, want := parseList(t, axolotl{}, list), []omemo.ListedDevice{{ID: s.ownID()}}; !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v, want %+v", got, want)
	}
}

func TestXEP0384v03_4_3_OwnIDChecked(t *testing.T) {
	t.Parallel()
	c, _, kick := kickClient(t)
	own := c.omemo.own.DeviceID
	feed(t, c, listEvent(t, axolotl{}, "alice@example.net", omemo.ListedDevice{ID: own}, omemo.ListedDevice{ID: 5}))
	feed(t, c, listEvent(t, axolotl{}, "bob@example.net", omemo.ListedDevice{ID: 6}))
	if len(kick) != 0 {
		t.Fatal("kick after an own list with our id or a peer list")
	}
	feed(t, c, listEvent(t, axolotl{}, "", omemo.ListedDevice{ID: 5}))
	if len(kick) != 1 {
		t.Fatal("no kick after an own list without our id")
	}
}

func TestXEP0384v03_4_3_Reannounce(t *testing.T) {
	t.Parallel()
	ax := axolotl{}
	s := newSyncClient(t, ax)
	kick := make(chan struct{}, 1)
	s.c.mu.Lock()
	s.c.omemoKick = kick
	s.c.mu.Unlock()
	others := []omemo.ListedDevice{{ID: 5}, {ID: 6}}
	s.peer.Write([]byte(listEvent(t, ax, "alice@example.net", others...)))
	select {
	case <-kick:
	case <-time.After(2 * time.Second):
		t.Fatal("no kick after an own list without our id")
	}

	ch := s.run()
	node, _ := ax.bundleItem(s.ownID())
	s.reply(t, `<items node="`+nsAxolotlDevices+`">`, "result", itemsReply(nsAxolotlDevices, listItem(t, ax, others...)))
	s.reply(t, bundleQuery(ax, s.ownID()), "result", itemsReply(node, bundleItem(t, ax, s.ownID(), s.bundle(t, omemoAxolotl))))
	s.reply(t, "disco#info", "result", ownDisco(nsPublishOptions))
	list := readPublish(t, s.reply(t, `<publish node="`+nsAxolotlDevices+`">`, "result", ""))
	wait(t, ch)
	want := append(slices.Clone(others), omemo.ListedDevice{ID: s.ownID()})
	if got := parseList(t, ax, list); list.ItemID != "current" || !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v item %q, want %+v item current", got, list.ItemID, want)
	}
}

func TestXEP0384v03_4_3_BundleNodePerDevice(t *testing.T) {
	t.Parallel()
	s, bundle, _ := freshSync(t, axolotl{})
	if want := "eu.siacs.conversations.axolotl.bundles:" + strconv.FormatUint(uint64(s.ownID()), 10); bundle.Node != want || bundle.ItemID != "current" {
		t.Fatalf("got %s item %q, want %s item current", bundle.Node, bundle.ItemID, want)
	}
	if !reflect.DeepEqual(bundle.Opts, map[string]string{"pubsub#access_model": "open"}) {
		t.Fatalf("options %v, want access_model open", bundle.Opts)
	}
	curve, err := omemo.CurveIdentity(s.c.omemo.own.IK.Public())
	if err != nil {
		t.Fatal(err)
	}
	if ik := ">" + base64.StdEncoding.EncodeToString(append([]byte{5}, curve...)) + "</identityKey>"; !strings.Contains(bundle.Item, ik) {
		t.Fatalf("bundle without identityKey 0x05||Curve IK %s", ik)
	}
	var got omemo.AxolotlBundle
	if err := xml.Unmarshal([]byte(bundle.Item), &got); err != nil {
		t.Fatal(err)
	}
	if err := omemo.Bundle(got).VerifyAxolotl(); err != nil {
		t.Fatal(err)
	}
}

func TestXEP0384v03_4_3_HundredPreKeys(t *testing.T) {
	t.Parallel()
	s, bundle, _ := freshSync(t, axolotl{})
	got, err := axolotl{}.parseBundle(bundle.Item)
	if err != nil {
		t.Fatal(err)
	}
	if want := s.bundle(t, omemoAxolotl); !reflect.DeepEqual(got, want) || len(got.PreKeys) != 100 {
		t.Fatalf("got %d prekeys, want our bundle with 100", len(got.PreKeys))
	}
}

func TestXEP0384v03_5_DeviceIDClash(t *testing.T) {
	t.Parallel()
	v2, ax := omemo2{}, axolotl{}
	s := newSyncClient(t, v2, ax)
	old := s.ownID()
	other, err := omemo.NewIdentityKey()
	if err != nil {
		t.Fatal(err)
	}
	theirs := s.bundle(t, omemoAxolotl)
	if theirs.IK, err = omemo.CurveIdentity(other.Public()); err != nil {
		t.Fatal(err)
	}

	ch := s.run()
	s.reply(t, `<items node="`+nsDevices+`">`, "error", itemNotFound)
	s.reply(t, bundleQuery(v2, old), "error", itemNotFound)
	s.reply(t, "disco#info", "result", ownDisco(nsPublishOptions))
	s.reply(t, `<publish node="`+nsBundles+`">`, "result", "")
	s.reply(t, `<publish node="`+nsDevices+`">`, "result", "")
	oldNode, _ := ax.bundleItem(old)
	s.reply(t, `<items node="`+nsAxolotlDevices+`">`, "error", itemNotFound)
	s.reply(t, bundleQuery(ax, old), "result", itemsReply(oldNode, bundleItem(t, ax, old, theirs)))

	s.reply(t, `<items node="`+nsDevices+`">`, "error", itemNotFound)
	id := s.ownID()
	if id == old {
		t.Fatal("device id did not change")
	}
	s.reply(t, bundleQuery(v2, id), "error", itemNotFound)
	v2Bundle := readPublish(t, s.reply(t, `<publish node="`+nsBundles+`">`, "result", ""))
	v2List := readPublish(t, s.reply(t, `<publish node="`+nsDevices+`">`, "result", ""))
	node, _ := ax.bundleItem(id)
	s.reply(t, `<items node="`+nsAxolotlDevices+`">`, "error", itemNotFound)
	s.reply(t, bundleQuery(ax, id), "error", itemNotFound)
	axBundle := readPublish(t, s.reply(t, `<publish node="`+node+`">`, "result", ""))
	axList := readPublish(t, s.reply(t, `<publish node="`+nsAxolotlDevices+`">`, "result", ""))
	wait(t, ch)
	s.logHas(t, "event=omemo_device_id_clash")

	ids := []omemo.ListedDevice{{ID: id}}
	if v2Bundle.ItemID != strconv.FormatUint(uint64(id), 10) || !reflect.DeepEqual(parseList(t, v2, v2List), ids) {
		t.Fatalf("omemo:2 bundle item %s, list %s; want both with id %d", v2Bundle.ItemID, v2List.Item, id)
	}
	if axBundle.ItemID != "current" || !reflect.DeepEqual(parseList(t, ax, axList), ids) {
		t.Fatalf("0.3 bundle item %s, list %s; want item current and a list with id %d", axBundle.ItemID, axList.Item, id)
	}
}

func TestOMEMO_FetchBundleFirstItem(t *testing.T) {
	t.Parallel()
	ax := axolotl{}
	s := newSyncClient(t, ax)
	const bob = "bob@example.net"
	node, _ := ax.bundleItem(7)
	ours := s.bundle(t, omemoAxolotl)
	other := ours
	other.SPKID = 2
	item := func(id string, b omemo.Bundle) string {
		p, err := ax.bundlePayload(b)
		if err != nil {
			t.Fatal(err)
		}
		return `<item id="` + id + `">` + p + `</item>`
	}
	for _, c := range []struct {
		name  string
		items []string
		want  uint32
		more  bool
	}{
		{"x alone", []string{item("x", ours)}, 1, false},
		{"current wins", []string{item("a", other), item("current", ours)}, 1, false},
		{"first of more", []string{item("a", other), item("b", ours)}, 2, true},
	} {
		ch := async(func() (omemo.Bundle, error) { return s.c.fetchBundle(context.Background(), omemoAxolotl, bob, 7) })
		q := s.reply(t, `<items node="`+node+`"`, "result", itemsReply(node, c.items...))
		if strings.Contains(q.Inner, "<item ") {
			t.Fatalf("%s: query %s, want no item id", c.name, q.Inner)
		}
		b, err := wait(t, ch)
		if err != nil || b.SPKID != c.want {
			t.Fatalf("%s: got SPK %d, %v; want %d", c.name, b.SPKID, err, c.want)
		}
		if got := strings.Contains(s.log.String(), "event=omemo_bundle_items"); got != c.more {
			t.Fatalf("%s: omemo_bundle_items line %v, want %v", c.name, got, c.more)
		}
	}
}

func TestOMEMO_FetchBundleBadPayloadIsLocal(t *testing.T) {
	t.Parallel()
	ax := axolotl{}
	s := newSyncClient(t, ax)
	const bob = "bob@example.net"
	node, _ := ax.bundleItem(7)
	ch := async(func() (omemo.Bundle, error) { return s.c.fetchBundle(context.Background(), omemoAxolotl, bob, 7) })
	s.reply(t, `<items node="`+node+`"`, "result", itemsReply(node, `<item id="current"><bundle xmlns="`+omemo.AxolotlNS+`"/></item>`))
	_, err := wait(t, ch)
	if !errors.Is(err, errOmemoLocal) {
		t.Fatalf("err = %v, want errOmemoLocal", err)
	}
}

func TestXEP0060_6_1_1_SubscribeNodeAndJID(t *testing.T) {
	t.Parallel()
	s := newSyncClient(t)
	const bob = "bob@example.net"
	ch := async(func() (struct{}, error) { return struct{}{}, s.c.subscribePEP(context.Background(), bob, nsDevices) })
	q := s.reply(t, `<subscribe node="`+nsDevices+`" jid="`+s.c.omemo.bare+`"`, "result", "")
	if q.Type != "set" || q.To != bob {
		t.Fatalf("IQ type %q to %q, want set to %s", q.Type, q.To, bob)
	}
	if _, err := wait(t, ch); err != nil {
		t.Fatal(err)
	}

	ch = async(func() (struct{}, error) { return struct{}{}, s.c.subscribePEP(context.Background(), bob, nsDevices) })
	s.reply(t, `<subscribe node="`+nsDevices+`"`, "error", itemNotFound)
	_, err := wait(t, ch)
	var se *StanzaError
	if !errors.As(err, &se) {
		t.Fatalf("err = %v, want *StanzaError", err)
	}
}

func TestOMEMO_WatchNoPresenceSubscription(t *testing.T) {
	t.Parallel()
	const bob = "bob@example.net"
	for _, c := range []struct {
		name string
		sub  string
		want bool
	}{
		{"absent", "", true},
		{"none", "none", true},
		{"from", "from", true},
		{"to", "to", false},
		{"both", "both", false},
		{"own bare", "", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			s := newSyncClient(t, omemo2{}, axolotl{})
			bare := bob
			if c.name == "own bare" {
				bare = s.c.omemo.bare
			}
			calls := make(chan string, 8)
			s.c.mu.Lock()
			s.c.subscribeDevices = func(_ context.Context, to, node string) error {
				calls <- to + " " + node
				return nil
			}
			if c.sub != "" {
				s.c.contacts = map[string]string{bare: c.sub}
			}
			s.c.contactsReady = true
			s.c.mu.Unlock()

			s.c.watchDevices(bare)

			if !c.want {
				select {
				case got := <-calls:
					t.Fatalf("got a subscribe %q, want none", got)
				case <-time.After(200 * time.Millisecond):
				}
				if c.sub == "to" || c.sub == "both" {
					s.logHas(t, "event=omemo_device_list_watch")
					s.logHas(t, "result=skipped")
					s.logHas(t, "reason=presence")
				}
				return
			}
			want := map[string]bool{bob + " " + nsDevices: true, bob + " " + nsAxolotlDevices: true}
			for range want {
				select {
				case got := <-calls:
					if !want[got] {
						t.Fatalf("unexpected subscribe %q", got)
					}
					delete(want, got)
				case <-time.After(2 * time.Second):
					t.Fatal("no subscribe after 2s")
				}
			}
			s.waitLogHas(t, "event=omemo_device_list_watch")
			s.logHas(t, "result=ok")
		})
	}
}

func TestOMEMO_WatchOncePerSession(t *testing.T) {
	t.Parallel()
	n := newOMEMONet()
	bob, _ := n.add(t, omemoBob, nil, 0)
	item := listItem(t, omemo2{}, omemo.ListedDevice{ID: bob.own.DeviceID})
	var subs atomic.Int32
	srv := newSMServer(t)
	srv.iq = func(inner string) (string, string) {
		switch {
		case strings.Contains(inner, `<items node="`+nsDevices+`"`):
			return "result", itemsReply(nsDevices, item)
		case strings.Contains(inner, `<items node="`+nsAxolotlDevices+`"`):
			return "error", itemNotFound
		case strings.Contains(inner, "<subscribe "):
			subs.Add(1)
			return "result", ""
		}
		return "", ""
	}
	cfg := testConfig()
	cfg.TrustNewKey = func(Device) Trust { return TrustTrusted }
	c, ch := smClient(t, cfg, srv)
	smConnect(t, c, srv)
	waitConnected(t, ch)
	omemoReady(t, c, n)
	waitFor(t, "roster", func() bool { c.mu.Lock(); defer c.mu.Unlock(); return c.contactsReady })

	for range 2 {
		if _, err := c.SendEncrypted(context.Background(), omemoBob, "hi", nil); err != nil {
			t.Fatal(err)
		}
	}
	waitFor(t, "two subscribes", func() bool { return subs.Load() == 2 })

	srv.drop()
	if evs := waitConnected(t, ch); !evs[len(evs)-1].(StateChanged).Resumed {
		t.Fatal("session not resumed")
	}
	if _, err := c.SendEncrypted(context.Background(), omemoBob, "hi2", nil); err != nil {
		t.Fatal(err)
	}

	deadline := time.Now().Add(300 * time.Millisecond)
	for time.Now().Before(deadline) {
		if got := subs.Load(); got != 2 {
			t.Fatalf("after resume: %d subscribes, want 2 (no new)", got)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestOMEMO_WatchResumeFailedResubscribes(t *testing.T) {
	t.Parallel()
	n := newOMEMONet()
	bob, _ := n.add(t, omemoBob, nil, 0)
	item := listItem(t, omemo2{}, omemo.ListedDevice{ID: bob.own.DeviceID})
	var subs atomic.Int32
	srv := newSMServer(t)
	srv.iq = func(inner string) (string, string) {
		switch {
		case strings.Contains(inner, `<items node="`+nsDevices+`"`):
			return "result", itemsReply(nsDevices, item)
		case strings.Contains(inner, `<items node="`+nsAxolotlDevices+`"`):
			return "error", itemNotFound
		case strings.Contains(inner, "<subscribe "):
			subs.Add(1)
			return "result", ""
		}
		return "", ""
	}
	cfg := testConfig()
	cfg.TrustNewKey = func(Device) Trust { return TrustTrusted }
	c, ch := smClient(t, cfg, srv)
	smConnect(t, c, srv)
	waitConnected(t, ch)
	omemoReady(t, c, n)
	waitFor(t, "roster", func() bool { c.mu.Lock(); defer c.mu.Unlock(); return c.contactsReady })

	c.watchDevices(omemoBob)
	waitFor(t, "two subscribes", func() bool { return subs.Load() == 2 })

	srv.mu.Lock()
	srv.failResume = true
	srv.mu.Unlock()
	srv.drop()
	if sc := waitConnected(t, ch); sc[len(sc)-1].(StateChanged).Resumed {
		t.Fatal("session resumed, want a new one")
	}

	c.watchDevices(omemoBob)
	waitFor(t, "four subscribes", func() bool { return subs.Load() == 4 })
}

func TestOMEMO_WatchContactDropped(t *testing.T) {
	t.Parallel()
	const bob = "bob@example.net"
	c, _, _ := servedClient(t, testConfig())
	calls := make(chan string, 8)
	c.mu.Lock()
	c.subscribeDevices = func(_ context.Context, to, node string) error {
		calls <- to + " " + node
		return nil
	}
	c.contacts = map[string]string{bob: "both"}
	c.contactsReady = true
	c.omemo.backends = []omemoBackend{omemo2{}, axolotl{}}
	c.mu.Unlock()

	c.watchDevices(bob)
	select {
	case got := <-calls:
		t.Fatalf("got a subscribe %q, want none (both)", got)
	case <-time.After(200 * time.Millisecond):
	}

	feed(t, c, rosterPush("2", `<item jid="`+bob+`" subscription="none"/>`))

	c.watchDevices(bob)
	for range 2 {
		select {
		case <-calls:
		case <-time.After(2 * time.Second):
			t.Fatal("no subscribe after the roster push to none")
		}
	}
}

func TestOMEMO_WatchBeforeRosterReply(t *testing.T) {
	t.Parallel()
	const bob = "bob@example.net"
	c, _, _ := servedClient(t, testConfig())
	calls := make(chan string, 8)
	c.mu.Lock()
	c.subscribeDevices = func(_ context.Context, to, node string) error {
		calls <- to + " " + node
		return nil
	}
	c.omemo.backends = []omemoBackend{omemo2{}, axolotl{}}
	c.mu.Unlock()

	c.watchDevices(bob)
	select {
	case got := <-calls:
		t.Fatalf("got a subscribe %q before the roster reply, want none", got)
	case <-time.After(200 * time.Millisecond):
	}

	feed(t, c, rosterResult(c, `<item jid="`+bob+`" subscription="both"/>`))

	c.watchDevices(bob)
	select {
	case got := <-calls:
		t.Fatalf("got a subscribe %q, want none (both)", got)
	case <-time.After(200 * time.Millisecond):
	}

	feed(t, c, rosterPush("2", `<item jid="`+bob+`" subscription="none"/>`))

	c.watchDevices(bob)
	for range 2 {
		select {
		case <-calls:
		case <-time.After(2 * time.Second):
			t.Fatal("no subscribe after the roster reply made the contact none")
		}
	}
}

func TestOMEMO_WatchFailedNoRetry(t *testing.T) {
	t.Parallel()
	n := newOMEMONet()
	bob, _ := n.add(t, omemoBob, nil, 0)
	item := listItem(t, omemo2{}, omemo.ListedDevice{ID: bob.own.DeviceID})
	var subs atomic.Int32
	var logs lockedBuf
	srv := newSMServer(t)
	srv.iq = func(inner string) (string, string) {
		switch {
		case strings.Contains(inner, `<items node="`+nsDevices+`"`):
			return "result", itemsReply(nsDevices, item)
		case strings.Contains(inner, `<items node="`+nsAxolotlDevices+`"`):
			return "error", itemNotFound
		case strings.Contains(inner, "<subscribe "):
			subs.Add(1)
			return "error", itemNotFound
		}
		return "", ""
	}
	cfg := testConfig()
	cfg.TrustNewKey = func(Device) Trust { return TrustTrusted }
	cfg.Logger = slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	c, ch := smClient(t, cfg, srv)
	smConnect(t, c, srv)
	waitConnected(t, ch)
	omemoReady(t, c, n)

	if _, err := c.SendEncrypted(context.Background(), omemoBob, "hi", nil); err != nil {
		t.Fatal(err)
	}
	for deadline := time.Now().Add(5 * time.Second); !strings.Contains(logs.String(), "result=failed"); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("no result=failed within 5s")
		}
	}
	if got := subs.Load(); got != 2 {
		t.Fatalf("first send: %d subscribe attempts, want 2", got)
	}

	if _, err := c.SendEncrypted(context.Background(), omemoBob, "hi2", nil); err != nil {
		t.Fatal(err)
	}
	if got := subs.Load(); got != 2 {
		t.Fatalf("second send: %d subscribe attempts, want 2 (no retry)", got)
	}
}

func TestOMEMO_UnlistedSenderNoWatch(t *testing.T) {
	t.Parallel()
	c, peer, d, _, bobB := unlistedB(t)
	calls := make(chan string, 8)
	c.mu.Lock()
	c.subscribeDevices = func(_ context.Context, to, node string) error {
		calls <- to + " " + node
		return nil
	}
	c.mu.Unlock()

	feed(t, c, peerStanza(t, bobB, c.omemo.bare, c, "m1", []byte(omemoTestBody), omemoBob+"/x"))

	var nodes []string
	for len(nodes) < 2 {
		var s sentStanza
		if err := d.Decode(&s); err != nil {
			t.Fatal(err)
		}
		if s.XMLName.Local != "iq" {
			continue
		}
		q := peerIQ{ID: s.ID, Type: s.Type, To: s.To, Inner: s.Inner}
		switch {
		case strings.Contains(q.Inner, `node="`+nsDevices+`"`):
			nodes = append(nodes, nsDevices)
			replyIQ(t, peer, q, "result", itemsReply(nsDevices, listItem(t, omemo2{}, omemo.ListedDevice{ID: bobB.own.DeviceID})))
		case strings.Contains(q.Inner, `node="`+nsAxolotlDevices+`"`):
			nodes = append(nodes, nsAxolotlDevices)
			replyIQ(t, peer, q, "error", itemNotFound)
		default:
			t.Fatalf("got iq %s, want a device list fetch", q.Inner)
		}
	}

	select {
	case got := <-calls:
		t.Fatalf("got a subscribe %q, want none", got)
	case <-time.After(200 * time.Millisecond):
	}
}

func mustFingerprint(t *testing.T, curveIK []byte) string {
	t.Helper()
	fp, err := omemo.Fingerprint(curveIK)
	if err != nil {
		t.Fatal(err)
	}
	return fp
}

func knownPeer(t *testing.T, c *Client, ch <-chan Event, bare string, id uint32) (ik omemo.IdentityKey, curve []byte) {
	t.Helper()
	ik, err := omemo.NewIdentityKey()
	if err != nil {
		t.Fatal(err)
	}
	curve, err = omemo.CurveIdentity(ik.Public())
	if err != nil {
		t.Fatal(err)
	}
	unlock := c.omemo.lockBares(bare)
	if _, err := c.omemo.setIK(bare, id, curve); err != nil {
		t.Fatal(err)
	}
	unlock()
	c.flushDevices()
	waitEvent(t, ch)
	return ik, curve
}

func TestXEP0384_5_3_1_LabelShown(t *testing.T) {
	t.Parallel()
	c, ch := handlerClient(t)
	bare := "bob@example.net"
	c.mu.Lock()
	c.contacts[bare] = "none"
	c.mu.Unlock()
	ik, curve := knownPeer(t, c, ch, bare, 5)

	label := "Kaidan on Phone"
	sig := omemo.SignLabel(ik, label)
	feed(t, c, listEvent(t, omemo2{}, bare, omemo.ListedDevice{ID: 5, Label: label, LabelSig: sig}))
	want := DevicesChanged{JID: bare, Devices: []Device{{JID: bare, ID: 5, Fingerprint: mustFingerprint(t, curve), Active: true, Label: label}}}
	if got := waitEvent(t, ch); !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v, want %+v", got, want)
	}
	devs, err := c.KnownDevices(bare)
	if err != nil || !reflect.DeepEqual(devs, want.Devices) {
		t.Fatalf("KnownDevices = %+v, %v; want %+v", devs, err, want.Devices)
	}

	feed(t, c, listEvent(t, omemo2{}, bare, omemo.ListedDevice{ID: 5, Label: label, LabelSig: sig}))
	noEvent(t, ch)
}

func TestXEP0384_5_3_1_LabelNoSig(t *testing.T) {
	t.Parallel()
	c, ch := handlerClient(t)
	bare := "bob@example.net"
	c.mu.Lock()
	c.contacts[bare] = "none"
	c.mu.Unlock()
	_, curve := knownPeer(t, c, ch, bare, 5)

	feed(t, c, listEvent(t, omemo2{}, bare, omemo.ListedDevice{ID: 5, Label: "Kaidan on Phone"}))
	want := DevicesChanged{JID: bare, Devices: []Device{{JID: bare, ID: 5, Fingerprint: mustFingerprint(t, curve), Active: true}}}
	if got := waitEvent(t, ch); !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v, want %+v", got, want)
	}

	feed(t, c, listEvent(t, omemo2{}, bare, omemo.ListedDevice{ID: 5, Label: "another name"}))
	noEvent(t, ch)
}

func TestXEP0384_5_3_1_LabelBadSig(t *testing.T) {
	t.Parallel()
	ik, err := omemo.NewIdentityKey()
	if err != nil {
		t.Fatal(err)
	}
	other, err := omemo.NewIdentityKey()
	if err != nil {
		t.Fatal(err)
	}
	const label = "Kaidan on Phone"
	for name, sig := range map[string]string{
		"sig of another label": omemo.SignLabel(ik, "another label"),
		"sig by another key":   omemo.SignLabel(other, label),
		"labelsig too short":   "c2ln",
		"labelsig not base64":  "not base64 at all!",
		"no labelsig":          "",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			c, ch := handlerClient(t)
			bare := "bob@example.net"
			c.mu.Lock()
			c.contacts[bare] = "none"
			c.mu.Unlock()
			unlock := c.omemo.lockBares(bare)
			curve, err := omemo.CurveIdentity(ik.Public())
			if err != nil {
				t.Fatal(err)
			}
			if _, err := c.omemo.setIK(bare, 5, curve); err != nil {
				t.Fatal(err)
			}
			unlock()
			c.flushDevices()
			waitEvent(t, ch)

			feed(t, c, listEvent(t, omemo2{}, bare, omemo.ListedDevice{ID: 5, Label: label, LabelSig: sig}))
			want := DevicesChanged{JID: bare, Devices: []Device{{JID: bare, ID: 5, Fingerprint: mustFingerprint(t, curve), Active: true}}}
			if got := waitEvent(t, ch); !reflect.DeepEqual(got, want) {
				t.Fatalf("got %+v, want %+v", got, want)
			}
		})
	}
}

func TestXEP0384_5_3_1_LabelKeyLater(t *testing.T) {
	t.Parallel()
	c, ch := handlerClient(t)
	bare := "bob@example.net"
	c.mu.Lock()
	c.contacts[bare] = "none"
	c.mu.Unlock()
	ik, err := omemo.NewIdentityKey()
	if err != nil {
		t.Fatal(err)
	}
	label := "Kaidan on Phone"
	sig := omemo.SignLabel(ik, label)

	feed(t, c, listEvent(t, omemo2{}, bare, omemo.ListedDevice{ID: 5, Label: label, LabelSig: sig}))
	want := DevicesChanged{JID: bare, Devices: []Device{{JID: bare, ID: 5, Active: true}}}
	if got := waitEvent(t, ch); !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v, want %+v (no IK yet)", got, want)
	}

	curve, err := omemo.CurveIdentity(ik.Public())
	if err != nil {
		t.Fatal(err)
	}
	unlock := c.omemo.lockBares(bare)
	if _, err := c.omemo.setIK(bare, 5, curve); err != nil {
		t.Fatal(err)
	}
	unlock()
	c.flushDevices()
	want.Devices[0].Fingerprint = mustFingerprint(t, curve)
	want.Devices[0].Label = label
	if got := waitEvent(t, ch); !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v, want %+v (IK arrived)", got, want)
	}
}

func TestXEP0384_5_3_1_LabelChanged(t *testing.T) {
	t.Parallel()
	c, ch := handlerClient(t)
	bare := "bob@example.net"
	c.mu.Lock()
	c.contacts[bare] = "none"
	c.mu.Unlock()
	ik, curve := knownPeer(t, c, ch, bare, 5)
	fp := mustFingerprint(t, curve)

	feed(t, c, listEvent(t, omemo2{}, bare, omemo.ListedDevice{ID: 5, Label: "A", LabelSig: omemo.SignLabel(ik, "A")}))
	want := DevicesChanged{JID: bare, Devices: []Device{{JID: bare, ID: 5, Fingerprint: fp, Active: true, Label: "A"}}}
	if got := waitEvent(t, ch); !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v, want %+v", got, want)
	}

	feed(t, c, listEvent(t, omemo2{}, bare, omemo.ListedDevice{ID: 5, Label: "B", LabelSig: omemo.SignLabel(ik, "B")}))
	want.Devices[0].Label = "B"
	if got := waitEvent(t, ch); !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v, want %+v", got, want)
	}

	feed(t, c, listEvent(t, omemo2{}, bare, omemo.ListedDevice{ID: 5}))
	want.Devices[0].Label = ""
	if got := waitEvent(t, ch); !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v, want %+v", got, want)
	}
}

func TestXEP0384_5_3_1_LabelNoReverify(t *testing.T) {
	c, ch := handlerClient(t)
	bare := "bob@example.net"
	c.mu.Lock()
	c.contacts[bare] = "none"
	c.mu.Unlock()
	ik, _ := knownPeer(t, c, ch, bare, 5)
	label := "Kaidan on Phone"
	sig := omemo.SignLabel(ik, label)

	feed(t, c, listEvent(t, omemo2{}, bare, omemo.ListedDevice{ID: 5, Label: label, LabelSig: sig}))
	waitEvent(t, ch)

	orig := verifyLabel
	var calls int
	verifyLabel = func(ik []byte, label string, sig []byte) bool {
		calls++
		return orig(ik, label, sig)
	}
	defer func() { verifyLabel = orig }()

	feed(t, c, listEvent(t, omemo2{}, bare, omemo.ListedDevice{ID: 5, Label: label, LabelSig: sig}, omemo.ListedDevice{ID: 6}))
	waitEvent(t, ch)
	if calls != 0 {
		t.Fatalf("got %d VerifyLabel calls for an unrelated list change, want 0", calls)
	}
}

func TestXEP0384_5_3_1_LabelWriteNoEvent(t *testing.T) {
	t.Parallel()
	c, ch := handlerClient(t)
	bare := "bob@example.net"
	c.mu.Lock()
	c.contacts[bare] = "none"
	c.mu.Unlock()
	ik, err := omemo.NewIdentityKey()
	if err != nil {
		t.Fatal(err)
	}
	label := "Kaidan on Phone"
	sig := omemo.SignLabel(ik, label)

	feed(t, c, listEvent(t, omemo2{}, bare, omemo.ListedDevice{ID: 5}))
	want := DevicesChanged{JID: bare, Devices: []Device{{JID: bare, ID: 5, Active: true}}}
	if got := waitEvent(t, ch); !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v, want %+v (new device)", got, want)
	}

	feed(t, c, listEvent(t, omemo2{}, bare, omemo.ListedDevice{ID: 5, Label: label, LabelSig: sig}))
	noEvent(t, ch)

	curve, err := omemo.CurveIdentity(ik.Public())
	if err != nil {
		t.Fatal(err)
	}
	unlock := c.omemo.lockBares(bare)
	if _, err := c.omemo.setIK(bare, 5, curve); err != nil {
		t.Fatal(err)
	}
	unlock()
	c.flushDevices()
	want.Devices[0].Fingerprint = mustFingerprint(t, curve)
	want.Devices[0].Label = label
	if got := waitEvent(t, ch); !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v, want %+v (the stored label now verifies)", got, want)
	}

	feed(t, c, listEvent(t, omemo2{}, bare, omemo.ListedDevice{ID: 5, Label: label, LabelSig: sig}))
	noEvent(t, ch)
}

func TestXEP0384_5_3_1_LabelBadSigNoEvent(t *testing.T) {
	t.Parallel()
	c, ch := handlerClient(t)
	bare := "bob@example.net"
	c.mu.Lock()
	c.contacts[bare] = "none"
	c.mu.Unlock()
	knownPeer(t, c, ch, bare, 5)

	feed(t, c, listEvent(t, omemo2{}, bare, omemo.ListedDevice{ID: 5}))
	waitEvent(t, ch)

	other, err := omemo.NewIdentityKey()
	if err != nil {
		t.Fatal(err)
	}
	label := "Kaidan on Phone"
	feed(t, c, listEvent(t, omemo2{}, bare, omemo.ListedDevice{ID: 5, Label: label, LabelSig: omemo.SignLabel(other, label)}))
	noEvent(t, ch)
	feed(t, c, listEvent(t, omemo2{}, bare, omemo.ListedDevice{ID: 5, Label: label, LabelSig: omemo.SignLabel(other, "different")}))
	noEvent(t, ch)
}

func TestXEP0384_6_RemoveOwnDevice(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		be   omemoBackend
	}{{"omemo2", omemo2{}}, {"axolotl", axolotl{}}} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			be := tc.be
			s := newSyncClient(t, be)
			s.startWorker()
			own := s.ownID()
			devNode := be.devicesNode()
			bundleNode, bundleID := be.bundleItem(own)

			ch := async(func() (struct{}, error) { return struct{}{}, s.c.RemoveOwnDevice(context.Background()) })
			s.reply(t, `<items node="`+devNode+`">`, "result",
				itemsReply(devNode, listItem(t, be, omemo.ListedDevice{ID: own}, omemo.ListedDevice{ID: 5})))
			s.reply(t, "disco#info", "result", ownDisco(nsPublishOptions))
			list := readPublish(t, s.reply(t, `<publish node="`+devNode+`">`, "result", ""))
			if tc.name == "omemo2" {
				s.reply(t, `<retract node="`+bundleNode+`" notify="true"><item id="`+bundleID+`">`, "result", "")
			} else {
				s.reply(t, `<delete node="`+bundleNode+`">`, "result", "")
			}
			if _, err := wait(t, ch); err != nil {
				t.Fatal(err)
			}
			if got := parseList(t, be, list); !reflect.DeepEqual(got, []omemo.ListedDevice{{ID: 5}}) {
				t.Fatalf("published list %+v, want just the other device", got)
			}
			if !s.c.omemoRemoved.Load() {
				t.Fatal("omemoRemoved not set after RemoveOwnDevice")
			}
			if err := s.c.ClearOtherDevices(context.Background()); !errors.Is(err, ErrNotAllowed) {
				t.Fatalf("ClearOtherDevices after remove: got %v, want ErrNotAllowed", err)
			}
			noIQ(t, s.peer, s.d)
		})
	}
}

func TestXEP0384_6_RemoveOwnDeviceNotListed(t *testing.T) {
	t.Parallel()
	be := omemo2{}
	s := newSyncClient(t, be)
	s.startWorker()
	own := s.ownID()
	devNode := be.devicesNode()
	bundleNode, bundleID := be.bundleItem(own)

	ch := async(func() (struct{}, error) { return struct{}{}, s.c.RemoveOwnDevice(context.Background()) })
	s.reply(t, `<items node="`+devNode+`">`, "result", itemsReply(devNode, listItem(t, be, omemo.ListedDevice{ID: 5})))
	s.reply(t, `<retract node="`+bundleNode+`" notify="true"><item id="`+bundleID+`">`, "error", itemNotFound)
	if _, err := wait(t, ch); err != nil {
		t.Fatal(err)
	}
	if !s.c.omemoRemoved.Load() {
		t.Fatal("omemoRemoved not set after RemoveOwnDevice")
	}
}

func TestXEP0384_6_RemovedNoKick(t *testing.T) {
	t.Parallel()
	c, _, kick := kickClient(t)
	c.omemoRemoved.Store(true)
	own := c.omemo.own.DeviceID
	feed(t, c, listEvent(t, omemo2{}, "", omemo.ListedDevice{ID: own}, omemo.ListedDevice{ID: 5}))
	feed(t, c, listEvent(t, omemo2{}, "", omemo.ListedDevice{ID: 5}))
	if len(kick) != 0 {
		t.Fatal("kick after an own list push while removed")
	}
}

func TestXEP0384_6_RemovedWorkerSkips(t *testing.T) {
	t.Parallel()
	s := newSyncClient(t, omemo2{})
	s.c.omemo.keyCheck = 20 * time.Millisecond
	s.c.omemoRemoved.Store(true)
	s.startWorker()
	s.c.kickOMEMO()
	noIQ(t, s.peer, s.d)
}

func TestOMEMO_RemoveOwnDeviceNotConnected(t *testing.T) {
	t.Parallel()
	c, _ := handlerClient(t)
	if err := c.RemoveOwnDevice(context.Background()); !errors.Is(err, ErrNotConnected) {
		t.Fatalf("got %v, want ErrNotConnected", err)
	}
	if c.omemoRemoved.Load() {
		t.Fatal("omemoRemoved set without a session")
	}

	off, _ := offClient(t, FeatureOMEMO)
	if err := off.RemoveOwnDevice(context.Background()); !errors.Is(err, ErrNotAllowed) {
		t.Fatalf("got %v, want ErrNotAllowed", err)
	}
}

func TestXEP0384_6_RemovedCallsOff(t *testing.T) {
	t.Parallel()
	c, _ := handlerClient(t)
	c.omemoRemoved.Store(true)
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
}

func TestXEP0384_6_RemovedReceiveFails(t *testing.T) {
	t.Parallel()
	c, ch := handlerClient(t)
	c.omemoRemoved.Store(true)
	feed(t, c, `<message xmlns="jabber:client" from="bob@example.net/a" to="alice@example.net/phone" type="chat" id="m1">`+
		offOMEMO2+`<body>fallback</body></message>`)
	wantFailed(t, nextMsg(t, ch), ErrEncryptionUnsupported, DecryptFailed{ID: "m1", From: "bob@example.net/a",
		To: c.jid.String(), Type: "chat", Device: 7, Version: VersionOMEMO2, Namespace: omemo.NS})
	noEvent(t, ch)
}

func TestXEP0384_6_RemovedRoomJoin(t *testing.T) {
	t.Parallel()
	ch := make(chan Event, 64)
	cfg := testConfig()
	cfg.OnEvent = func(e Event) { ch <- e }
	c, peer, d := servedClient(t, cfg)
	c.omemoRemoved.Store(true)
	joinRoom(t, c, peer, d, ch, "muc_nonanonymous", "muc_membersonly")
	noIQ(t, peer, d)
}

func TestXEP0384_6_RemovedNoAfterReceive(t *testing.T) {
	t.Parallel()
	c, peer, d := servedClient(t, testConfig())
	c.omemoRemoved.Store(true)
	c.afterReceive("bob@example.net", omemoResult{Device: 7, Version: VersionOMEMO2}, nil)
	noIQ(t, peer, d)
}

func TestXEP0384_6_RemovedPushNoFetch(t *testing.T) {
	t.Parallel()
	c, peer, d := servedClient(t, testConfig())
	c.omemoRemoved.Store(true)
	if _, err := peer.Write([]byte(pepMsg("bob@example.net", `<items node="`+nsDevices+`"><item id="current"/></items>`))); err != nil {
		t.Fatal(err)
	}
	noIQ(t, peer, d)
}
