// SPDX-License-Identifier: AGPL-3.0-only

package bisat

import (
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/confund0/siproxygo-lib/internal/omemo"
	"github.com/confund0/siproxygo-lib/internal/sce"
	"github.com/confund0/siproxygo-lib/internal/xmpp/crypto"
	"github.com/confund0/siproxygo-lib/internal/xmpp/disco"
	"github.com/confund0/siproxygo-lib/internal/xmpp/disco/info"
)

const omemoBob = "bob@example.net"

func addToNet(t *testing.T, n *omemoNet, c *Client) {
	t.Helper()
	m := c.omemo
	m.fetch = n.fetch
	n.devs[fmt.Sprintf("%s/%d", m.bare, m.own.DeviceID)] = m
	if _, _, err := m.st.applyDeviceList(m.bare, omemoV2, listed(m.own.DeviceID), 0); err != nil {
		t.Fatal(err)
	}
}

func netClient(t *testing.T, n *omemoNet, cfg Config) (*Client, net.Conn, *xml.Decoder) {
	t.Helper()
	c, peer, d := servedClient(t, cfg)
	addToNet(t, n, c)
	return c, peer, d
}

func omemoReady(t *testing.T, c *Client, n *omemoNet) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(time.Millisecond) {
		c.mu.Lock()
		ok := c.omemoSynced
		c.mu.Unlock()
		if ok {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("no omemo sync within 5s")
		}
	}
	c.omemo.backends = omemoBackends()
	addToNet(t, n, c)
}

func freshList(c *Client, bare string) {
	c.mu.Lock()
	c.omemoRefreshed[bare] = true
	c.mu.Unlock()
}

func fingerprint(t *testing.T, m *omemoManager) string {
	t.Helper()
	ik, err := omemo.CurveIdentity(m.own.IK.Public())
	if err != nil {
		t.Fatal(err)
	}
	fp, err := omemo.Fingerprint(ik)
	if err != nil {
		t.Fatal(err)
	}
	return fp
}

type peerMsg struct {
	ID    string `xml:"id,attr"`
	To    string `xml:"to,attr"`
	Type  string `xml:"type,attr"`
	Inner string `xml:",innerxml"`
}

func sendServed(t *testing.T, c *Client, d *xml.Decoder, to, body string) (string, peerMsg) {
	t.Helper()
	ch := async(func() (string, error) { return c.SendEncrypted(context.Background(), to, body, nil) })
	var m peerMsg
	if err := d.Decode(&m); err != nil {
		t.Fatal(err)
	}
	id, err := wait(t, ch)
	if err != nil {
		t.Fatal(err)
	}
	return id, m
}

type msgChild struct {
	name xml.Name
	attr []xml.Attr
	text string
	raw  []byte
}

func (k msgChild) attrValue(local string) (string, bool) {
	for _, a := range k.attr {
		if a.Name.Local == local {
			return a.Value, true
		}
	}
	return "", false
}

func msgChildren(t *testing.T, inner string) []msgChild {
	t.Helper()
	d := xml.NewDecoder(strings.NewReader(inner))
	var out []msgChild
	for {
		off := d.InputOffset()
		tok, err := d.Token()
		if err == io.EOF {
			return out
		}
		if err != nil {
			t.Fatal(err)
		}
		start, ok := tok.(xml.StartElement)
		if !ok {
			continue
		}
		var text struct {
			S string `xml:",chardata"`
		}
		if err := d.DecodeElement(&text, &start); err != nil {
			t.Fatal(err)
		}
		out = append(out, msgChild{start.Name, start.Attr, text.S, []byte(inner[off:d.InputOffset()])})
	}
}

func childNames(kids []msgChild) []string {
	var out []string
	for _, k := range kids {
		space := k.name.Space
		if space == "jabber:client" {
			space = ""
		}
		out = append(out, space+" "+k.name.Local)
	}
	return out
}

func TestXEP0384_8_TrustHookFingerprint(t *testing.T) {
	t.Parallel()
	eachVersion(t, func(t *testing.T, v Version) {
		n := newOMEMONet()
		alice, _ := n.add(t, omemoAlice, nil, 0)
		bob, _ := n.add(t, omemoTestBare, nil, 0)
		list(t, alice, v, bob)
		var asked []Device
		answer := TrustUndecided
		alice.trustHook = func(d Device) Trust {
			if !alice.mu.TryLock() {
				t.Error("the hook runs under m.mu")
			} else {
				alice.mu.Unlock()
			}
			asked = append(asked, d)
			return answer
		}
		want := Device{JID: omemoTestBare, ID: bob.own.DeviceID, Fingerprint: fingerprint(t, bob), Active: true}

		for i := range 2 {
			if _, err := encryptTo(t, alice, omemoTestBare); !errors.Is(err, ErrNoDevice) {
				t.Fatalf("send %d: err = %v, want ErrNoDevice", i, err)
			}
			if len(asked) != i+1 || asked[i] != want {
				t.Fatalf("send %d: hook got %+v, want %+v", i, asked, want)
			}
		}

		answer = TrustTrusted
		if o := mustEncrypt(t, alice, omemoTestBare); !o.hasKey(nsOf(v), omemoTestBare, bob.own.DeviceID) {
			t.Fatal("no key for the device the hook trusted")
		}
		ik, err := omemo.CurveIdentity(bob.own.IK.Public())
		if err != nil {
			t.Fatal(err)
		}
		if tr, err := alice.st.trust(omemoTestBare, ik); err != nil || tr != trustTrusted {
			t.Fatalf("stored trust %d, %v; want trusted", tr, err)
		}
		mustEncrypt(t, alice, omemoTestBare)
		if len(asked) != 3 {
			t.Fatalf("hook asked %d times, want 3: a stored answer is not asked again", len(asked))
		}
	})
}

func TestOMEMO_SetTrust(t *testing.T) {
	t.Parallel()
	c, ch := handlerClient(t)
	n := newOMEMONet()
	bob, _ := n.add(t, omemoBob, nil, 0)
	id := bob.own.DeviceID
	if err := c.SetTrust(omemoBob, id, TrustTrusted); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unknown device: err = %v, want ErrNotFound", err)
	}
	list(t, c.omemo, omemoV2, bob)
	if err := c.SetTrust(omemoBob, id, TrustTrusted); !errors.Is(err, ErrNotFound) {
		t.Fatalf("device with no key: err = %v, want ErrNotFound", err)
	}
	ik, err := omemo.CurveIdentity(bob.own.IK.Public())
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := c.omemo.st.setIK(omemoBob, id, ik); err != nil {
		t.Fatal(err)
	}
	if err := c.SetTrust(omemoBob+"/res", id, TrustVerified); err != nil {
		t.Fatal(err)
	}
	want := DevicesChanged{JID: omemoBob, Devices: []Device{{JID: omemoBob, ID: id, Fingerprint: fingerprint(t, bob), Trust: TrustVerified, Active: true}}}
	if e := waitEvent(t, ch); !reflect.DeepEqual(e, want) {
		t.Fatalf("got %+v, want %+v", e, want)
	}
	if err := c.SetTrust(omemoBob, id, TrustVerified+1); err == nil {
		t.Fatal("trust out of range: no error")
	}
	if err := c.SetTrust("@bad", id, TrustTrusted); err == nil {
		t.Fatal("bad JID: no error")
	}
}

func TestOMEMO_DevicesFetchesKey(t *testing.T) {
	t.Parallel()
	eachVersion(t, func(t *testing.T, v Version) {
		c, ch := handlerClient(t)
		n := newOMEMONet()
		addToNet(t, n, c)
		bob, _ := n.add(t, omemoBob, nil, 0)
		bad, _ := n.add(t, omemoBob, nil, 0)
		list(t, c.omemo, v, bob, bad)
		c.omemo.fetch = func(ctx context.Context, v Version, bare string, rid uint32) (omemo.Bundle, error) {
			b, err := n.fetch(ctx, v, bare, rid)
			if err == nil && rid == bad.own.DeviceID {
				b.SPKSig = slices.Clone(b.SPKSig)
				b.SPKSig[0] ^= 1
			}
			return b, err
		}
		c.omemo.trustHook = func(Device) Trust {
			t.Error("Devices asked the trust hook")
			return TrustUndecided
		}
		got, err := c.Devices(context.Background(), omemoBob)
		if err != nil {
			t.Fatal(err)
		}
		want := []Device{
			{JID: omemoBob, ID: bob.own.DeviceID, Fingerprint: fingerprint(t, bob), Active: true},
			{JID: omemoBob, ID: bad.own.DeviceID, Active: true},
		}
		if want[0].ID > want[1].ID {
			want[0], want[1] = want[1], want[0]
		}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("got %+v, want %+v", got, want)
		}
		if e := waitEvent(t, ch); !reflect.DeepEqual(e, DevicesChanged{JID: omemoBob, Devices: want}) {
			t.Fatalf("got %+v, want DevicesChanged", e)
		}
		if n.fetches != 2 {
			t.Fatalf("fetches = %d, want 2", n.fetches)
		}
		if _, err := c.omemo.st.session(v, omemoBob, bob.own.DeviceID); !errors.Is(err, ErrNotFound) {
			t.Fatalf("session: err = %v, want none (XEP-0384 6)", err)
		}
	})
}

func TestOMEMO_KnownDevicesNoFetch(t *testing.T) {
	t.Parallel()
	c, ch := handlerClient(t)
	n := newOMEMONet()
	addToNet(t, n, c)
	bob, _ := n.add(t, omemoBob, nil, 0)
	list(t, c.omemo, omemoV2, bob)

	got, err := c.KnownDevices(omemoBob)
	if err != nil {
		t.Fatal(err)
	}
	want := []Device{{JID: omemoBob, ID: bob.own.DeviceID, Active: true}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v, want %+v (no fetch: Fingerprint stays \"\")", got, want)
	}
	if n.fetches != 0 {
		t.Fatalf("fetches = %d, want 0", n.fetches)
	}
	noEvent(t, ch)

	if got, err := c.KnownDevices("carol@example.net"); err != nil || len(got) != 0 {
		t.Fatalf("unknown JID: got %+v, err %v, want an empty list and no error", got, err)
	}
	if _, err := c.KnownDevices("xmpp:x"); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("bad JID: err = %v, want ErrInvalidArgument", err)
	}
}

func TestOMEMO_KnownDevicesInTrustHook(t *testing.T) {
	t.Parallel()
	c, _ := handlerClient(t)
	n := newOMEMONet()
	addToNet(t, n, c)
	bob, _ := n.add(t, omemoBob, nil, 0)
	list(t, c.omemo, omemoV2, bob)
	var seen []Device
	c.omemo.trustHook = func(d Device) Trust {
		devs, err := c.KnownDevices(d.JID)
		if err != nil {
			t.Error(err)
		}
		seen = devs
		return TrustTrusted
	}

	done := make(chan error, 1)
	go func() {

		_, _, err := c.omemo.encrypt(t.Context(), []string{omemoBob}, []byte(omemoTestBody), c.omemo.bare+"/x", omemoTestBare, false, nil)
		done <- err
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("encryptTo deadlocked: the trust hook called KnownDevices")
	}
	if !slices.ContainsFunc(seen, func(d Device) bool { return d.JID == omemoBob && d.ID == bob.own.DeviceID }) {
		t.Fatalf("hook's KnownDevices(%s) = %+v, want bob's device %d", omemoBob, seen, bob.own.DeviceID)
	}
}

func TestOMEMO_DevicesFetchesKeysParallel(t *testing.T) {
	t.Parallel()
	c, _ := handlerClient(t)
	n := newOMEMONet()
	addToNet(t, n, c)
	bobs := make([]*omemoManager, omemoFetchLimit+5)
	for i := range bobs {
		bobs[i], _ = n.add(t, omemoBob, nil, 0)
	}
	list(t, c.omemo, omemoV2, bobs...)

	onFetch, peak := fetchBarrier()
	n.onFetch = onFetch
	if _, err := c.Devices(context.Background(), omemoBob); err != nil {
		t.Fatal(err)
	}
	if got := peak(); got != omemoFetchLimit {
		t.Fatalf("max fetches in flight = %d, want %d", got, omemoFetchLimit)
	}
}

func TestOMEMO_DevicesRetriesTransientBundle(t *testing.T) {
	t.Parallel()
	c, _ := handlerClient(t)
	n := newOMEMONet()
	addToNet(t, n, c)
	bob, _ := n.add(t, omemoBob, nil, 0)
	list(t, c.omemo, omemoV2, bob)

	var calls int
	base := c.omemo.fetch
	c.omemo.fetch = func(ctx context.Context, v Version, bare string, rid uint32) (omemo.Bundle, error) {
		calls++
		if calls == 1 {
			return omemo.Bundle{}, io.EOF
		}
		return base(ctx, v, bare, rid)
	}

	got, err := c.Devices(context.Background(), omemoBob)
	if err != nil {
		t.Fatal(err)
	}
	if got[0].Fingerprint != "" {
		t.Fatalf("fingerprint after a transient fetch error = %q, want empty", got[0].Fingerprint)
	}
	if calls != 1 {
		t.Fatalf("fetch calls = %d, want 1", calls)
	}

	got, err = c.Devices(context.Background(), omemoBob)
	if err != nil {
		t.Fatal(err)
	}
	if want := fingerprint(t, bob); got[0].Fingerprint != want {
		t.Fatalf("fingerprint after the retry = %q, want %q", got[0].Fingerprint, want)
	}
	if calls != 2 {
		t.Fatalf("fetch calls = %d, want 2 (the transient error did not mark it failed)", calls)
	}
}

func TestOMEMO_DevicesSkipsBadBundle(t *testing.T) {
	t.Parallel()
	c, _ := handlerClient(t)
	n := newOMEMONet()
	addToNet(t, n, c)
	bad, _ := n.add(t, omemoBob, nil, 0)
	list(t, c.omemo, omemoV2, bad)
	c.omemo.fetch = func(ctx context.Context, v Version, bare string, rid uint32) (omemo.Bundle, error) {
		b, err := n.fetch(ctx, v, bare, rid)
		if err == nil {
			b.SPKSig = slices.Clone(b.SPKSig)
			b.SPKSig[0] ^= 1
		}
		return b, err
	}

	for range 2 {
		got, err := c.Devices(context.Background(), omemoBob)
		if err != nil {
			t.Fatal(err)
		}
		if got[0].Fingerprint != "" {
			t.Fatalf("fingerprint of a bad bundle = %q, want empty", got[0].Fingerprint)
		}
	}
	if n.fetches != 1 {
		t.Fatalf("fetches = %d, want 1 (a bad bundle is remembered as failed)", n.fetches)
	}
}

func TestOMEMO_NewKeyDevicesChanged(t *testing.T) {
	t.Parallel()
	n := newOMEMONet()
	ch := make(chan Event, 16)
	cfg := testConfig()
	cfg.OnEvent = func(e Event) { ch <- e }
	cfg.TrustNewKey = func(Device) Trust { return TrustTrusted }
	c, _, d := netClient(t, n, cfg)
	bob, _ := n.add(t, omemoBob, nil, 0)
	list(t, c.omemo, omemoV2, bob)
	freshList(c, omemoBob)
	sendServed(t, c, d, omemoBob, "hi")
	want := DevicesChanged{JID: omemoBob, Devices: []Device{{JID: omemoBob, ID: bob.own.DeviceID, Fingerprint: fingerprint(t, bob), Trust: TrustTrusted, Active: true}}}
	if e := waitEvent(t, ch); !reflect.DeepEqual(e, want) {
		t.Fatalf("got %+v, want %+v", e, want)
	}
	noEvent(t, ch)
}

func TestOMEMO_SendEncryptedStanza(t *testing.T) {
	t.Parallel()
	n := newOMEMONet()
	srv := newSMServer(t)
	srv.noAck = true
	c, ch := smClient(t, testConfig(), srv)
	smConnect(t, c, srv)
	waitConnected(t, ch)
	omemoReady(t, c, n)
	bob2, _ := n.add(t, omemoBob, nil, 0)
	bob3, _ := n.add(t, omemoBob, nil, 0)
	meet(t, c.omemo, omemoV2, bob2)
	meet(t, c.omemo, omemoAxolotl, bob3)
	freshList(c, omemoBob)

	id, err := c.SendEncrypted(context.Background(), omemoBob, "hi <b> & you", nil)
	if err != nil {
		t.Fatal(err)
	}
	els := srv.until(t, "message")
	msg := els[len(els)-1]
	if attrOf(msg, "id") != id || attrOf(msg, "to") != omemoBob || attrOf(msg, "type") != "chat" {
		t.Fatalf("message %+v, want id %s, to %s, type chat", msg.Attr, id, omemoBob)
	}
	kids := msgChildren(t, <-srv.msgs)
	wantNames := []string{" body", omemo.NS + " encrypted", omemo.AxolotlNS + " encrypted",
		nsEME + " encryption", nsEME + " encryption", nsHints + " store", nsSID + " origin-id", nsReceipts + " request", nsMarkers + " markable"}
	if got := childNames(kids); !slices.Equal(got, wantNames) {
		t.Fatalf("children %q, want %q", got, wantNames)
	}
	for i, ns := range []string{omemo.NS, omemo.AxolotlNS} {
		eme := kids[3+i]
		if got, _ := eme.attrValue("namespace"); got != ns {
			t.Errorf("encryption %d: namespace %q, want %q", i, got, ns)
		}
		if _, ok := eme.attrValue("name"); ok {
			t.Errorf("encryption %d has a name attribute (XEP-0380 3.2)", i)
		}
	}
	if ids := outboxIDs(t, c); !slices.Equal(ids, []string{id}) {
		t.Fatalf("outbox %v, want [%s]", ids, id)
	}

	in := omemoIn{Sender: "alice@example.net", From: "alice@example.net/phone", To: omemoBob, Sent: time.Now(),
		Elements: map[string][][]byte{omemo.NS: {kids[1].raw}, omemo.AxolotlNS: {kids[2].raw}}}
	for _, m := range []*omemoManager{bob2, bob3} {
		r, err := m.decrypt(in)
		if err != nil {
			t.Fatal(err)
		}
		if want := `<body xmlns="jabber:client">hi &lt;b&gt; &amp; you</body>`; string(r.Children) != want {
			t.Fatalf("children %q, want %q", r.Children, want)
		}
	}
}

func TestOMEMO_SendEncryptedNoDevice(t *testing.T) {
	t.Parallel()
	n := newOMEMONet()
	srv := newSMServer(t)
	srv.noAck = true
	c, ch := smClient(t, testConfig(), srv)
	smConnect(t, c, srv)
	waitConnected(t, ch)
	omemoReady(t, c, n)
	bob, _ := n.add(t, omemoBob, nil, 0)
	meet(t, c.omemo, omemoV2, bob)
	if err := c.omemo.st.setTrust(omemoBob, bob.own.DeviceID, trustUntrusted); err != nil {
		t.Fatal(err)
	}
	freshList(c, omemoBob)
	if _, err := c.SendEncrypted(context.Background(), omemoBob, "secret", nil); !errors.Is(err, ErrNoDevice) {
		t.Fatalf("err = %v, want ErrNoDevice", err)
	}

	id, err := c.SendMessage(context.Background(), omemoBob, "plain", nil)
	if err != nil {
		t.Fatal(err)
	}
	els := srv.until(t, "message")
	if attrOf(els[len(els)-1], "id") != id {
		t.Fatalf("first message %+v, want the plain one %s", els[len(els)-1].Attr, id)
	}
	if inner := <-srv.msgs; strings.Contains(inner, "secret") || strings.Contains(inner, "encrypted") {
		t.Fatalf("message %s, want the plain one", inner)
	}
	if ids := outboxIDs(t, c); !slices.Equal(ids, []string{id}) {
		t.Fatalf("outbox %v, want only the plain message", ids)
	}
}

func TestOMEMO_SendEncryptedFetchesList(t *testing.T) {
	t.Parallel()
	n := newOMEMONet()
	cfg := testConfig()
	cfg.TrustNewKey = func(Device) Trust { return TrustTrusted }
	c, peer, d := netClient(t, n, cfg)
	bob, _ := n.add(t, omemoBob, nil, 0)
	ch := async(func() (string, error) { return c.SendEncrypted(context.Background(), omemoBob+"/res", "hi", nil) })
	q := readIQ(t, d, `<items node="`+nsDevices+`">`)
	if q.To != omemoBob {
		t.Errorf("items went to %q, want %s", q.To, omemoBob)
	}
	replyIQ(t, peer, q, "result", itemsReply(nsDevices, listItem(t, omemo2{}, omemo.ListedDevice{ID: bob.own.DeviceID})))
	replyIQ(t, peer, readIQ(t, d, `<items node="`+nsAxolotlDevices+`">`), "error", itemNotFound)
	var m peerMsg
	if err := d.Decode(&m); err != nil {
		t.Fatal(err)
	}
	id, err := wait(t, ch)
	if err != nil || m.ID != id || m.To != omemoBob+"/res" {
		t.Fatalf("message %+v, %v; want id %s to %s/res", m, err, id, omemoBob)
	}
	kids := msgChildren(t, m.Inner)
	if len(kids) < 2 || kids[1].name.Space != omemo.NS {
		t.Fatalf("children %q, want an omemo:2 element", childNames(kids))
	}
}

func TestOMEMO_SendEncryptedUnlistedSender(t *testing.T) {
	t.Parallel()
	n := newOMEMONet()
	cfg := testConfig()
	cfg.TrustNewKey = func(Device) Trust { return TrustTrusted }
	c, peer, d := netClient(t, n, cfg)
	bob, _ := n.add(t, omemoBob, nil, 0)
	meet(t, bob, omemoV2, c.omemo)
	o := mustEncrypt(t, bob, c.omemo.bare)
	in := o.in()
	in.To = c.omemo.bare
	mustDecrypt(t, c.omemo, in)

	ch := async(func() (string, error) { return c.SendEncrypted(context.Background(), omemoBob, "hi", nil) })
	q := readIQ(t, d, `<items node="`+nsDevices+`">`)
	replyIQ(t, peer, q, "result", itemsReply(nsDevices, listItem(t, omemo2{}, omemo.ListedDevice{ID: bob.own.DeviceID})))
	replyIQ(t, peer, readIQ(t, d, `<items node="`+nsAxolotlDevices+`">`), "error", itemNotFound)
	var m peerMsg
	if err := d.Decode(&m); err != nil {
		t.Fatal(err)
	}
	if _, err := wait(t, ch); err != nil {
		t.Fatal(err)
	}
	if kids := msgChildren(t, m.Inner); len(kids) < 2 || kids[1].name.Space != omemo.NS {
		t.Fatalf("children %q, want an omemo:2 element", childNames(kids))
	}
}

func TestOMEMO_SendEncryptedStaleCacheRefresh(t *testing.T) {
	t.Parallel()
	n := newOMEMONet()
	cfg := testConfig()
	cfg.TrustNewKey = func(Device) Trust { return TrustTrusted }
	c, peer, d := netClient(t, n, cfg)
	bobA, _ := n.add(t, omemoBob, nil, 0)
	bobB, _ := n.add(t, omemoBob, nil, 0)
	meet(t, c.omemo, omemoV2, bobA)
	listed := []omemo.ListedDevice{{ID: bobA.own.DeviceID}, {ID: bobB.own.DeviceID}}

	ch := async(func() (string, error) { return c.SendEncrypted(context.Background(), omemoBob, "hi", nil) })
	replyIQ(t, peer, readIQ(t, d, `<items node="`+nsDevices+`">`), "result", itemsReply(nsDevices, listItem(t, omemo2{}, listed...)))
	replyIQ(t, peer, readIQ(t, d, `<items node="`+nsAxolotlDevices+`">`), "error", itemNotFound)
	var m peerMsg
	if err := d.Decode(&m); err != nil {
		t.Fatal(err)
	}
	if _, err := wait(t, ch); err != nil {
		t.Fatal(err)
	}
	kids := msgChildren(t, m.Inner)
	if len(kids) < 2 || kids[1].name.Space != omemo.NS {
		t.Fatalf("children %q, want an omemo:2 element", childNames(kids))
	}
	in := omemoIn{Sender: c.omemo.bare, From: c.jid.String(), To: omemoBob, Sent: time.Now(),
		Elements: map[string][][]byte{omemo.NS: {kids[1].raw}}}
	for i, bm := range []*omemoManager{bobA, bobB} {
		if _, err := bm.decrypt(in); err != nil {
			t.Fatalf("device %d: %v", i, err)
		}
	}

	ch = async(func() (string, error) { return c.SendEncrypted(context.Background(), omemoBob, "again", nil) })
	var s sentStanza
	if err := d.Decode(&s); err != nil {
		t.Fatal(err)
	}
	if s.XMLName.Local != "message" {
		t.Fatalf("client wrote %s %s, want the message and no fetch", s.XMLName.Local, s.Inner)
	}
	if _, err := wait(t, ch); err != nil {
		t.Fatal(err)
	}
}

func TestOMEMO_NotifiedListOtherVersionStale(t *testing.T) {
	t.Parallel()
	n := newOMEMONet()
	c, peer, d := netClient(t, n, testConfig())
	bob, _ := n.add(t, omemoBob, nil, 0)
	meet(t, c.omemo, omemoV2, bob)
	feed(t, c, pepMsg(omemoBob, `<items node="`+nsDevices+`">`+listItem(t, omemo2{}, omemo.ListedDevice{ID: bob.own.DeviceID})+`</items>`))
	ch := async(func() (string, error) { return c.SendEncrypted(context.Background(), omemoBob, "hi", nil) })
	replyIQ(t, peer, readIQ(t, d, `<items node="`+nsDevices+`">`), "result", itemsReply(nsDevices, listItem(t, omemo2{}, omemo.ListedDevice{ID: bob.own.DeviceID})))
	replyIQ(t, peer, readIQ(t, d, `<items node="`+nsAxolotlDevices+`">`), "error", itemNotFound)
	var m peerMsg
	if err := d.Decode(&m); err != nil {
		t.Fatal(err)
	}
	if _, err := wait(t, ch); err != nil {
		t.Fatal(err)
	}
}

func TestOMEMO_SendEncryptedCapsHint(t *testing.T) {
	t.Parallel()
	n := newOMEMONet()
	c, _, d := netClient(t, n, testConfig())
	bob, _ := n.add(t, omemoBob, nil, 0)
	list(t, c.omemo, omemoV2, bob)
	meet(t, c.omemo, omemoAxolotl, bob)
	c.mu.Lock()
	c.peerCaps[omemoBob+"/x"] = capsRef{hash: crypto.SHA1, node: peerCapsNode, ver: "v"}
	c.jidInfo[omemoBob+"/x"] = jidCaps{ver: "v", info: disco.Info{Features: []info.Feature{{Var: sce.NS}}}}
	c.mu.Unlock()
	freshList(c, omemoBob)
	_, m := sendServed(t, c, d, omemoBob, "hi")
	if kids := msgChildren(t, m.Inner); len(kids) < 2 || kids[1].name.Space != omemo.NS {
		t.Fatalf("children %q, want an omemo:2 element", childNames(kids))
	}
}

func TestOMEMO_OutboxResendSameBytes(t *testing.T) {
	t.Parallel()
	n := newOMEMONet()
	cfg := testConfig()
	cfg.Store, cfg.StoreKey = NewMemStore(), make([]byte, 32)
	srv := newSMServer(t)
	srv.noAck = true
	c1, ch1 := smClient(t, cfg, srv)
	c1.retryDelay = func(int) time.Duration { return time.Hour }
	smConnect(t, c1, srv)
	waitConnected(t, ch1)
	omemoReady(t, c1, n)
	bob, _ := n.add(t, omemoBob, nil, 0)
	meet(t, c1.omemo, omemoV2, bob)
	freshList(c1, omemoBob)
	id, err := c1.SendEncrypted(context.Background(), omemoBob, "hi", nil)
	if err != nil {
		t.Fatal(err)
	}
	srv.until(t, "message")
	first := <-srv.msgs
	srv.drop()
	for {
		if sc, ok := waitEvent(t, ch1).(StateChanged); ok && sc.State == StateDisconnected {
			break
		}
	}
	c1.Close()

	c2, ch2 := smClient(t, cfg, srv)
	defer c2.Close()
	if err := c2.Connect(context.Background()); err != nil {
		t.Fatal(err)
	}
	waitConnected(t, ch2)
	if els := srv.until(t, "message"); attrOf(els[len(els)-1], "id") != id {
		t.Fatalf("resent %+v, want message %s", els[len(els)-1].Attr, id)
	}
	if second := <-srv.msgs; !strings.Contains(second, first) {
		t.Fatalf("resend %s\ndoes not hold the first send %s", second, first)
	}
}

func TestXEP0380_3_3_FeatureAdvertised(t *testing.T) {
	t.Parallel()
	c, _ := handlerClient(t)
	out := feedOut(t, c, `<iq xmlns="jabber:client" type="get" id="d1" from="bob@example.net/x"><query xmlns="http://jabber.org/protocol/disco#info"/></iq>`)
	_, inf := ownInfoReply(t, out)
	if !slices.ContainsFunc(inf.Features, func(f info.Feature) bool { return f.Var == nsEME }) {
		t.Fatalf("got %s, want feature %s", out, nsEME)
	}
}

func TestOMEMO_SCEFeatureAdvertised(t *testing.T) {
	t.Parallel()
	c, _ := handlerClient(t)
	out := feedOut(t, c, `<iq xmlns="jabber:client" type="get" id="d1" from="bob@example.net/x"><query xmlns="http://jabber.org/protocol/disco#info"/></iq>`)
	_, inf := ownInfoReply(t, out)
	if !slices.ContainsFunc(inf.Features, func(f info.Feature) bool { return f.Var == sce.NS }) {
		t.Fatalf("got %s, want feature %s", out, sce.NS)
	}
}

func TestXEP0380_4_FallbackBody(t *testing.T) {
	t.Parallel()
	n := newOMEMONet()
	c, _, d := netClient(t, n, testConfig())
	bob, _ := n.add(t, omemoBob, nil, 0)
	meet(t, c.omemo, omemoV2, bob)
	freshList(c, omemoBob)
	_, m := sendServed(t, c, d, omemoBob, "secret")
	kids := msgChildren(t, m.Inner)
	if len(kids) == 0 || kids[0].name.Local != "body" || kids[0].text != omemoFallbackBody {
		t.Fatalf("children %q, want a plain fallback body first", childNames(kids))
	}
	if strings.Contains(m.Inner, "secret") {
		t.Fatal("the body text is in the stanza")
	}
}

func TestXEP0384v03_5_StoreHint(t *testing.T) {
	t.Parallel()
	n := newOMEMONet()
	cfg := testConfig()
	cfg.ChooseVersion = func(_ Device, vs []Version) Version {
		if slices.Contains(vs, VersionAxolotl) {
			return VersionAxolotl
		}
		return VersionNone
	}
	c, _, d := netClient(t, n, cfg)
	bob, _ := n.add(t, omemoBob, nil, 0)
	list(t, c.omemo, omemoV2, bob)
	meet(t, c.omemo, omemoAxolotl, bob)
	freshList(c, omemoBob)
	_, m := sendServed(t, c, d, omemoBob, "hi")
	want := []string{" body", omemo.AxolotlNS + " encrypted", nsEME + " encryption", nsHints + " store", nsSID + " origin-id", nsReceipts + " request", nsMarkers + " markable"}
	if got := childNames(msgChildren(t, m.Inner)); !slices.Equal(got, want) {
		t.Fatalf("children %q, want %q", got, want)
	}
}

func TestOMEMO_DevicesSkipsFailedKey(t *testing.T) {
	t.Parallel()
	c, _ := handlerClient(t)
	n := newOMEMONet()
	addToNet(t, n, c)
	n.fail[omemoV2] = true
	bob, _ := n.add(t, omemoBob, nil, 0)
	list(t, c.omemo, omemoV2, bob)
	for range 2 {
		if _, err := c.Devices(context.Background(), omemoBob); err != nil {
			t.Fatal(err)
		}
	}
	if n.fetches != 1 {
		t.Fatalf("fetches = %d, want 1: a failed fetch is not tried again", n.fetches)
	}

	if _, err := c.applyDevices(omemoV2, omemoBob, []omemo.ListedDevice{{ID: bob.own.DeviceID}, {ID: 7}}); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Devices(context.Background(), omemoBob); err != nil {
		t.Fatal(err)
	}
	if n.fetches != 3 {
		t.Fatalf("fetches after a list change = %d, want 3", n.fetches)
	}
}

func TestOMEMO_DevicesChangedInOrder(t *testing.T) {

	defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(1))
	ch := make(chan Event, 16)
	cfg := testConfig()
	cfg.OnEvent = func(e Event) { ch <- e }
	c, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	n := newOMEMONet()
	bob, _ := n.add(t, omemoBob, nil, 0)
	id := bob.own.DeviceID
	list(t, c.omemo, omemoV2, bob)
	ik, err := omemo.CurveIdentity(bob.own.IK.Public())
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := c.omemo.st.setIK(omemoBob, id, ik); err != nil {
		t.Fatal(err)
	}

	c.mu.Lock()
	first := async(func() (struct{}, error) { return struct{}{}, c.SetTrust(omemoBob, id, TrustTrusted) })
	for deadline := time.Now().Add(2 * time.Second); ; time.Sleep(time.Millisecond) {
		c.omemo.mu.Lock()
		tr, err := c.omemo.st.trust(omemoBob, ik)
		built := err == nil && tr == trustTrusted && len(c.omemo.dirty) == 0
		c.omemo.mu.Unlock()
		if built {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("first SetTrust did not build its event")
		}
	}
	time.Sleep(10 * time.Millisecond)

	c.mu.Unlock()
	if err := c.SetTrust(omemoBob, id, TrustVerified); err != nil {
		t.Fatal(err)
	}
	if _, err := wait(t, first); err != nil {
		t.Fatal(err)
	}

	c.mu.Lock()
	c.emit(DevicesChanged{JID: omemoBob})
	c.mu.Unlock()
	var last []Trust
	for {
		dc := waitEvent(t, ch).(DevicesChanged)
		if dc.Devices == nil {
			break
		}
		last = append(last, dc.Devices[0].Trust)
	}
	if len(last) == 0 || last[len(last)-1] != TrustVerified {
		t.Fatalf("DevicesChanged trusts %v, want the last one verified (stored)", last)
	}
}

type recvTest struct {
	c    *Client
	peer net.Conn
	d    *xml.Decoder
	ch   chan Event
	n    *omemoNet
	bob  *omemoManager
}

func newRecvTest(t *testing.T, v Version, edit func(*Config)) *recvTest {
	t.Helper()
	n := newOMEMONet()
	ch := make(chan Event, 256)
	cfg := testConfig()
	cfg.OnEvent = func(e Event) { ch <- e }
	if edit != nil {
		edit(&cfg)
	}
	c, peer, d := netClient(t, n, cfg)
	bob, _ := n.add(t, omemoBob, nil, 0)
	meet(t, bob, v, c.omemo)
	list(t, c.omemo, v, bob)
	return &recvTest{c, peer, d, ch, n, bob}
}

func (r *recvTest) stanza(t *testing.T, id string, children []byte) string {
	t.Helper()
	return peerStanza(t, r.bob, r.c.omemo.bare, r.c, id, children, omemoBob+"/x")
}

func peerStanza(t *testing.T, m *omemoManager, to string, c *Client, id string, children []byte, envFrom string) string {
	t.Helper()
	stanzaTo := c.jid.String()
	elems, skips, err := m.encrypt(t.Context(), []string{to}, children, envFrom, stanzaTo, false, nil)
	if err != nil {
		t.Fatalf("encrypt: %v, skips %+v", err, skips)
	}
	out := parseOut(t, m, elems, nil)
	var b strings.Builder
	b.WriteString(`<message xmlns="jabber:client" type="chat" id="` + id + `" from="` + m.bare + `/x" to="` + stanzaTo + `"><body>` + omemoFallbackBody + `</body>`)
	for _, ns := range out.ns {
		b.Write(out.raw[ns][0])
	}
	for _, ns := range out.ns {
		b.WriteString(`<encryption xmlns="` + nsEME + `" namespace="` + ns + `"/>`)
	}
	b.WriteString(`</message>`)
	return b.String()
}

func (r *recvTest) noSessionStanza(t *testing.T, v Version, id string) string {
	t.Helper()
	twin, _ := r.n.add(t, r.c.omemo.bare, nil, r.c.omemo.own.DeviceID)
	trustPeer(t, r.bob, twin, trustTrusted)
	meet(t, twin, v, r.bob)
	mustDecrypt(t, twin, mustEncrypt(t, r.bob, r.c.omemo.bare).in())
	mustDecrypt(t, r.bob, mustEncrypt(t, twin, omemoBob).in())
	return r.stanza(t, id, []byte(omemoTestBody))
}

type sentStanza struct {
	XMLName xml.Name
	ID      string `xml:"id,attr"`
	To      string `xml:"to,attr"`
	Type    string `xml:"type,attr"`
	Inner   string `xml:",innerxml"`
}

func (r *recvTest) readEmpty(t *testing.T) omemoIn {
	t.Helper()
	var m sentStanza
	if err := r.d.Decode(&m); err != nil {
		t.Fatal(err)
	}
	if m.XMLName.Local != "message" || m.To != omemoBob || m.Type != "chat" || m.ID == "" {
		t.Fatalf("got %s %+v, want a chat message with an id to %s", m.XMLName.Local, m, omemoBob)
	}
	kids := msgChildren(t, m.Inner)
	if len(kids) != 2 || kids[0].name.Local != "encrypted" || kids[1].name != (xml.Name{Space: nsHints, Local: "store"}) {
		t.Fatalf("children %q, want encrypted and the store hint", childNames(kids))
	}
	return omemoIn{Sender: r.c.omemo.bare, From: r.c.jid.String(), To: omemoBob, Sent: time.Now(),
		Elements: map[string][][]byte{kids[0].name.Space: {kids[0].raw}}}
}

func (r *recvTest) quiet(t *testing.T) {
	t.Helper()
	if err := r.peer.SetReadDeadline(time.Now().Add(300 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	var s sentStanza
	if err := r.d.Decode(&s); err == nil {
		t.Fatalf("client wrote %s %+v, want nothing", s.XMLName.Local, s)
	}
}

func nextMsg(t *testing.T, ch <-chan Event) Event {
	t.Helper()
	for {
		switch e := waitEvent(t, ch).(type) {
		case MessageReceived, DecryptFailed:
			return e
		}
	}
}

func noMsg(t *testing.T, ch <-chan Event) {
	t.Helper()
	timeout := time.After(100 * time.Millisecond)
	for {
		select {
		case e := <-ch:
			switch e.(type) {
			case MessageReceived, DecryptFailed:
				t.Fatalf("got %#v, want no message event", e)
			}
		case <-timeout:
			return
		}
	}
}

func retractEvent(t *testing.T, ch <-chan Event) MessageRetracted {
	t.Helper()
	for {
		switch e := waitEvent(t, ch).(type) {
		case MessageRetracted:
			return e
		case MessageReceived, DecryptFailed:
			t.Fatalf("got %#v, want MessageRetracted", e)
		}
	}
}

func noRetract(t *testing.T, ch <-chan Event) {
	t.Helper()
	timeout := time.After(100 * time.Millisecond)
	for {
		select {
		case e := <-ch:
			switch e.(type) {
			case MessageRetracted, MessageReceived, DecryptFailed:
				t.Fatalf("got %#v, want none", e)
			}
		case <-timeout:
			return
		}
	}
}

func reactEvent(t *testing.T, ch <-chan Event) ReactionsReceived {
	t.Helper()
	for {
		switch e := waitEvent(t, ch).(type) {
		case ReactionsReceived:
			return e
		case MessageReceived, DecryptFailed:
			t.Fatalf("got %#v, want ReactionsReceived", e)
		}
	}
}

func msgNoReaction(t *testing.T, ch <-chan Event) Event {
	t.Helper()
	for {
		switch e := waitEvent(t, ch).(type) {
		case MessageReceived, DecryptFailed:
			return e
		case ReactionsReceived:
			t.Fatalf("got %#v, want no ReactionsReceived", e)
		}
	}
}

func TestXEP0444_ReactionsInOmemo2(t *testing.T) {
	t.Parallel()
	react := func(body string) string {
		b := ""
		if body != "" {
			b = `<body xmlns="jabber:client">` + body + `</body>`
		}
		return `<reactions xmlns="urn:xmpp:reactions:0" id="t1"><reaction>👍</reaction></reactions>` + b
	}
	for _, tc := range []struct {
		name  string
		inner string
		msg   bool
		body  string
	}{
		{"no_body", react(""), false, ""},
		{"marked", react("legacy fallback body") + `<fallback xmlns="urn:xmpp:fallback:0" for="urn:xmpp:reactions:0"/>`, false, ""},
		{"unmarked", react("legacy text"), true, "legacy text"},
	} {
		r := newRecvTest(t, VersionOMEMO2, nil)
		r.c.mu.Lock()
		r.c.contacts[omemoBob] = "both"
		r.c.mu.Unlock()

		out := feedOut(t, r.c, r.stanza(t, "o1", []byte(tc.inner+`<request xmlns="urn:xmpp:receipts"/>`)))
		if n := strings.Count(out, "<received"); n != 1 || !strings.Contains(out, `id="o1"`) {
			t.Fatalf("%s: got %d <received> (%q), want exactly one for o1", tc.name, n, out)
		}
		got := reactEvent(t, r.ch)
		want := ReactionsReceived{ID: "o1", From: omemoBob + "/x", To: r.c.jid.String(), Type: "chat", Target: "t1",
			Reactions: []string{"👍"}, Device: r.bob.own.DeviceID, Version: VersionOMEMO2, Trust: TrustUndecided}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("%s omemo:2 inner: got %+v, want %+v", tc.name, got, want)
		}
		if tc.msg {
			e := msgNoReaction(t, r.ch)
			m, ok := e.(MessageReceived)
			if !ok || m.ID != "o1" || m.Body != tc.body {
				t.Fatalf("%s omemo:2 inner: message %+v, want body %q", tc.name, e, tc.body)
			}
		} else {
			noMsg(t, r.ch)
		}
	}

	log2 := &lockedBuf{}
	r2 := newRecvTest(t, VersionOMEMO2, func(c *Config) {
		c.Logger = slog.New(slog.NewTextHandler(log2, &slog.HandlerOptions{Level: slog.LevelDebug}))
	})
	feed(t, r2.c, r2.stanza(t, "o2", []byte(
		`<reactions xmlns="urn:xmpp:reactions:0" id="t1"><reaction>👍</reaction></reactions>`+
			`<reactions xmlns="urn:xmpp:reactions:0" id="t2"><reaction>👎</reaction></reactions>`+
			`<body xmlns="jabber:client">still here</body>`)))
	e := msgNoReaction(t, r2.ch)
	if m, ok := e.(MessageReceived); !ok || m.ID != "o2" || m.Body != "still here" {
		t.Fatalf("two reactions: got %+v, want MessageReceived body %q", e, "still here")
	}
	if out := log2.String(); !strings.Contains(out, "event=reactions_dropped") || !strings.Contains(out, "reason=reactions_count") {
		t.Fatalf("no reactions_dropped reactions_count line:\n%s", out)
	}
	log3 := &lockedBuf{}
	r3 := newRecvTest(t, VersionOMEMO2, func(c *Config) {
		c.Logger = slog.New(slog.NewTextHandler(log3, &slog.HandlerOptions{Level: slog.LevelDebug}))
	})
	feed(t, r3.c, r3.stanza(t, "o3", []byte(
		`<reactions xmlns="urn:xmpp:reactions:0"><reaction>👍</reaction></reactions><body xmlns="jabber:client">still here</body>`)))
	e = msgNoReaction(t, r3.ch)
	if m, ok := e.(MessageReceived); !ok || m.ID != "o3" || m.Body != "still here" {
		t.Fatalf("no id: got %+v, want MessageReceived body %q", e, "still here")
	}
	if out := log3.String(); !strings.Contains(out, "event=reactions_dropped") || !strings.Contains(out, "reason=reactions_no_id") {
		t.Fatalf("no reactions_dropped reactions_no_id line:\n%s", out)
	}
}

func TestXEP0444_ReactionsInOmemo2_File(t *testing.T) {
	t.Parallel()
	aesURL := "aesgcm://example.org/f.jpg#" + strings.Repeat("ab", 44)
	r := newRecvTest(t, VersionOMEMO2, nil)
	inner := `<reactions xmlns="urn:xmpp:reactions:0" id="t1"><reaction>👍</reaction></reactions>` +
		`<body xmlns="jabber:client">` + aesURL + `</body>`
	feed(t, r.c, r.stanza(t, "o1", []byte(inner)))
	got := reactEvent(t, r.ch)
	if got.Target != "t1" {
		t.Fatalf("got %+v, want target t1", got)
	}
	e := msgNoReaction(t, r.ch)
	m, ok := e.(MessageReceived)
	if !ok || m.Body != "" || len(m.Files) != 1 || m.Files[0].URLs[0] != aesURL {
		t.Fatalf("got %+v, want a file %q with empty body", e, aesURL)
	}
}

func wantFailed(t *testing.T, e Event, err error, want DecryptFailed) {
	t.Helper()
	df, ok := e.(DecryptFailed)
	if !ok || df.Err == nil || err != nil && !errors.Is(df.Err, err) {
		t.Fatalf("got %#v, want DecryptFailed with %v", e, err)
	}
	df.Err = nil
	if df != want {
		t.Fatalf("got %+v, want %+v", df, want)
	}
}

func TestXEP0384_5_6_NotForDeviceWarns(t *testing.T) {
	t.Parallel()
	eachVersion(t, func(t *testing.T, v Version) {
		r := newRecvTest(t, v, nil)

		other, _ := r.n.add(t, r.c.omemo.bare, nil, 0)
		bob2, _ := r.n.add(t, omemoBob, nil, 0)
		meet(t, bob2, v, other)
		list(t, r.c.omemo, v, bob2)
		feed(t, r.c, peerStanza(t, bob2, r.c.omemo.bare, r.c, "m1", []byte(omemoTestBody), omemoBob+"/x"))
		wantFailed(t, nextMsg(t, r.ch), ErrNotForDevice, DecryptFailed{ID: "m1", From: omemoBob + "/x", To: r.c.jid.String(), Type: "chat", Device: bob2.own.DeviceID, Version: v})

		feed(t, r.c, peerStanza(t, bob2, r.c.omemo.bare, r.c, "m2", nil, omemoBob+"/x"))
		noMsg(t, r.ch)
	})
}

func TestXEP0384_5_6_NoSessionWarns(t *testing.T) {
	t.Parallel()
	eachVersion(t, func(t *testing.T, v Version) {
		r := newRecvTest(t, v, nil)
		feed(t, r.c, r.noSessionStanza(t, v, "m1"))
		wantFailed(t, nextMsg(t, r.ch), ErrNoSession, DecryptFailed{ID: "m1", From: omemoBob + "/x", To: r.c.jid.String(), Type: "chat", Device: r.bob.own.DeviceID, Version: v})
	})
}

func TestXEP0384_8_NoSessionOnDecryptError(t *testing.T) {
	t.Parallel()
	r := newRecvTest(t, omemoV2, nil)
	raw := r.noSessionStanza(t, omemoV2, "m1")
	fetches := r.n.fetches
	feed(t, r.c, raw)
	wantFailed(t, nextMsg(t, r.ch), ErrNoSession, DecryptFailed{ID: "m1", From: omemoBob + "/x", To: r.c.jid.String(), Type: "chat", Device: r.bob.own.DeviceID, Version: omemoV2})

	r.quiet(t)
	if r.n.fetches != fetches {
		t.Fatalf("bundle fetches %d, want %d", r.n.fetches, fetches)
	}
}

func TestXEP0384_6_EmptyAfterKeyExchange(t *testing.T) {
	t.Parallel()
	eachVersion(t, func(t *testing.T, v Version) {
		r := newRecvTest(t, v, nil)
		r.c.mu.Lock()
		r.c.contacts[omemoBob] = "both"
		r.c.mu.Unlock()
		m1 := r.stanza(t, "m1", []byte(omemoTestBody))
		m2 := r.stanza(t, "m2", []byte(omemoTestBody))
		feed(t, r.c, m1)
		res, err := r.bob.decrypt(r.readEmpty(t))
		if err != nil || !res.Empty {
			t.Fatalf("reply: %+v, %v; want an empty message", res, err)
		}
		o := mustEncrypt(t, r.bob, r.c.omemo.bare)
		if k, ok := o.enc[nsOf(v)].KeyFor(r.c.omemo.bare, r.c.omemo.own.DeviceID); !ok || k.KEX {
			t.Fatalf("key after the reply: %v, kex %v; want no key exchange", ok, k.KEX)
		}

		feed(t, r.c, m2)
		r.quiet(t)
		for _, id := range []string{"m1", "m2"} {
			if e, ok := nextMsg(t, r.ch).(MessageReceived); !ok || e.ID != id {
				t.Fatalf("got %#v, want MessageReceived %s", e, id)
			}
		}
	})
}

func TestXEP0384_6_ResetSession(t *testing.T) {
	t.Parallel()
	eachVersion(t, func(t *testing.T, v Version) {
		r := newRecvTest(t, v, nil)
		r.c.mu.Lock()
		r.c.contacts[omemoBob] = "both"
		r.c.mu.Unlock()
		feed(t, r.c, r.stanza(t, "m1", []byte(omemoTestBody)))
		if _, err := r.bob.decrypt(r.readEmpty(t)); err != nil {
			t.Fatal(err)
		}

		m2 := r.stanza(t, "m2", []byte(omemoTestBody))

		ch := async(func() (struct{}, error) {
			return struct{}{}, r.c.ResetSession(t.Context(), omemoBob, r.bob.own.DeviceID)
		})
		res, err := r.bob.decrypt(r.readEmpty(t))
		if err != nil || !res.NewSession {
			t.Fatalf("reset kex: %+v, %v; want a new session", res, err)
		}
		if _, err := wait(t, ch); err != nil {
			t.Fatalf("ResetSession: %v", err)
		}

		feed(t, r.c, m2)
		for _, id := range []string{"m1", "m2"} {
			if e, ok := nextMsg(t, r.ch).(MessageReceived); !ok || e.ID != id {
				t.Fatalf("got %#v, want MessageReceived %s", e, id)
			}
		}

		meet(t, r.c.omemo, v, r.bob)
		freshList(r.c, omemoBob)
		_, m := sendServed(t, r.c, r.d, omemoBob, "hi")
		kids := msgChildren(t, m.Inner)
		i := slices.IndexFunc(kids, func(k msgChild) bool { return k.name.Local == "encrypted" })
		if i < 0 {
			t.Fatalf("no encrypted child in %q", m.Inner)
		}
		in := omemoIn{Sender: r.c.omemo.bare, From: r.c.jid.String(), To: omemoBob, Sent: time.Now(),
			Elements: map[string][][]byte{kids[i].name.Space: {kids[i].raw}}}
		dres, err := r.bob.decrypt(in)
		if err != nil || string(dres.Children) != `<body xmlns="jabber:client">hi</body>` {
			t.Fatalf("bob decrypt after reset: %+v, %v", dres, err)
		}
	})
}

func TestOMEMO_ResetSessionNoSession(t *testing.T) {
	t.Parallel()
	eachVersion(t, func(t *testing.T, v Version) {
		r := newRecvTest(t, v, nil)
		if err := r.c.ResetSession(t.Context(), omemoBob, r.bob.own.DeviceID); !errors.Is(err, ErrNoSession) {
			t.Fatalf("err = %v, want ErrNoSession", err)
		}
		r.quiet(t)
	})
}

func TestOMEMO_ResetSessionFetchFails(t *testing.T) {
	t.Parallel()
	eachVersion(t, func(t *testing.T, v Version) {
		r := newRecvTest(t, v, nil)
		r.c.mu.Lock()
		r.c.contacts[omemoBob] = "both"
		r.c.mu.Unlock()
		feed(t, r.c, r.stanza(t, "m1", []byte(omemoTestBody)))
		if _, err := r.bob.decrypt(r.readEmpty(t)); err != nil {
			t.Fatal(err)
		}
		before, err := r.c.omemo.st.session(v, omemoBob, r.bob.own.DeviceID)
		if err != nil {
			t.Fatal(err)
		}
		beforePrev, err := r.c.omemo.st.prevSessions(v, omemoBob, r.bob.own.DeviceID)
		if err != nil {
			t.Fatal(err)
		}

		r.n.fail[v] = true
		if err := r.c.ResetSession(t.Context(), omemoBob, r.bob.own.DeviceID); err == nil {
			t.Fatal("ResetSession with a failed fetch: no error")
		}
		r.quiet(t)

		after, err := r.c.omemo.st.session(v, omemoBob, r.bob.own.DeviceID)
		if err != nil || !bytes.Equal(before, after) {
			t.Fatalf("session changed: %v, %v; want %v unchanged", after, err, before)
		}
		afterPrev, err := r.c.omemo.st.prevSessions(v, omemoBob, r.bob.own.DeviceID)
		if err != nil || !reflect.DeepEqual(beforePrev, afterPrev) {
			t.Fatalf("prevSessions changed: %v, %v; want %v unchanged", afterPrev, err, beforePrev)
		}
	})
}

func TestOMEMO_ResetSessionSendFails(t *testing.T) {
	t.Parallel()
	eachVersion(t, func(t *testing.T, v Version) {
		r := newRecvTest(t, v, nil)
		r.c.mu.Lock()
		r.c.contacts[omemoBob] = "both"
		r.c.mu.Unlock()
		feed(t, r.c, r.stanza(t, "m1", []byte(omemoTestBody)))
		if _, err := r.bob.decrypt(r.readEmpty(t)); err != nil {
			t.Fatal(err)
		}
		before, err := r.c.omemo.st.session(v, omemoBob, r.bob.own.DeviceID)
		if err != nil {
			t.Fatal(err)
		}

		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		if err := r.c.ResetSession(ctx, omemoBob, r.bob.own.DeviceID); err == nil {
			t.Fatal("ResetSession with a canceled ctx: no error")
		}
		r.quiet(t)

		after, err := r.c.omemo.st.session(v, omemoBob, r.bob.own.DeviceID)
		if err != nil || bytes.Equal(before, after) {
			t.Fatalf("session after a failed send: %v, %v; want it changed", after, err)
		}
	})
}

func TestXEP0384_6_DecryptErrorNotifies(t *testing.T) {
	t.Parallel()
	r := newRecvTest(t, omemoV2, nil)

	feed(t, r.c, peerStanza(t, r.bob, r.c.omemo.bare, r.c, "m1", []byte(omemoTestBody), "mallory@example.net/x"))
	wantFailed(t, nextMsg(t, r.ch), nil, DecryptFailed{ID: "m1", From: omemoBob + "/x", To: r.c.jid.String(), Type: "chat", Device: r.bob.own.DeviceID, Version: omemoV2})
}

func TestXEP0384_6_HeartbeatAt53(t *testing.T) {
	t.Parallel()
	eachVersion(t, func(t *testing.T, v Version) {
		r := newRecvTest(t, v, nil)
		r.c.mu.Lock()
		r.c.contacts[omemoBob] = "both"
		r.c.mu.Unlock()
		feed(t, r.c, r.stanza(t, "kex", []byte(omemoTestBody)))
		if _, err := r.bob.decrypt(r.readEmpty(t)); err != nil {
			t.Fatal(err)
		}

		for i := range 55 {
			feed(t, r.c, r.stanza(t, fmt.Sprint("m", i), []byte(omemoTestBody)))
		}
		res, err := r.bob.decrypt(r.readEmpty(t))
		if err != nil || !res.Empty {
			t.Fatalf("heartbeat: %+v, %v; want an empty message", res, err)
		}
		r.quiet(t)
		for range 56 {
			if e, ok := nextMsg(t, r.ch).(MessageReceived); !ok {
				t.Fatalf("got %#v, want MessageReceived", e)
			}
		}
	})
}

func TestXEP0384_6_UnknownDeviceRefresh(t *testing.T) {
	t.Parallel()
	r := newRecvTest(t, omemoV2, nil)
	r.c.mu.Lock()
	r.c.contacts[omemoBob] = "both"
	r.c.mu.Unlock()
	if _, _, err := r.c.omemo.st.applyDeviceList(omemoBob, omemoV2, nil, 0); err != nil {
		t.Fatal(err)
	}
	feed(t, r.c, r.stanza(t, "m1", []byte(omemoTestBody)))
	feed(t, r.c, r.stanza(t, "m2", []byte(omemoTestBody)))

	var nodes []string
	msgs := 0
	for len(nodes)+msgs < 3 {
		var s sentStanza
		if err := r.d.Decode(&s); err != nil {
			t.Fatal(err)
		}
		if s.XMLName.Local == "message" {
			msgs++
			continue
		}
		q := peerIQ{ID: s.ID, Type: s.Type, To: s.To, Inner: s.Inner}
		if q.To != omemoBob {
			t.Fatalf("IQ to %q, want %s", q.To, omemoBob)
		}
		switch {
		case strings.Contains(q.Inner, `node="`+nsDevices+`"`):
			nodes = append(nodes, nsDevices)
			replyIQ(t, r.peer, q, "result", itemsReply(nsDevices, listItem(t, omemo2{}, omemo.ListedDevice{ID: r.bob.own.DeviceID})))
		case strings.Contains(q.Inner, `node="`+nsAxolotlDevices+`"`):
			nodes = append(nodes, nsAxolotlDevices)
			replyIQ(t, r.peer, q, "error", itemNotFound)
		default:
			t.Fatalf("got IQ %s, want a device list fetch", q.Inner)
		}
	}
	if want := []string{nsDevices, nsAxolotlDevices}; !slices.Equal(nodes, want) || msgs != 1 {
		t.Fatalf("fetched %v and %d messages, want %v and 1", nodes, msgs, want)
	}
	r.quiet(t)
}

func TestOMEMO_LearnedAfterListRefresh(t *testing.T) {
	t.Parallel()
	n := newOMEMONet()
	cfg := testConfig()
	cfg.TrustNewKey = func(Device) Trust { return TrustTrusted }
	c, peer, d := netClient(t, n, cfg)
	c.mu.Lock()
	c.contacts[omemoBob] = "both"
	c.mu.Unlock()
	bob, _ := n.add(t, omemoBob, nil, 0)
	meet(t, bob, omemoV2, c.omemo)
	feed(t, c, peerStanza(t, bob, c.omemo.bare, c, "m1", []byte(omemoTestBody), omemoBob+"/x"))

	listed := omemo.ListedDevice{ID: bob.own.DeviceID}
	for range 3 {
		var st sentStanza
		if err := d.Decode(&st); err != nil {
			t.Fatal(err)
		}
		q := peerIQ{ID: st.ID, Type: st.Type, To: st.To, Inner: st.Inner}
		switch {
		case st.XMLName.Local == "message":
		case strings.Contains(q.Inner, `node="`+nsDevices+`"`):
			replyIQ(t, peer, q, "result", itemsReply(nsDevices, listItem(t, omemo2{}, listed)))
		case strings.Contains(q.Inner, `node="`+nsAxolotlDevices+`"`):
			replyIQ(t, peer, q, "result", itemsReply(nsAxolotlDevices, listItem(t, axolotl{}, listed)))
		default:
			t.Fatalf("got %s %s, want a device list fetch", st.XMLName.Local, q.Inner)
		}
	}
	waitFor(t, "omemo:2 learned", func() bool {
		c.omemo.mu.Lock()
		defer c.omemo.mu.Unlock()
		devs, err := c.omemo.st.devices(omemoBob)
		return err == nil && len(devs) == 1 && slices.Contains(devs[0].Versions, omemoEntry{V: omemoV2, Active: true, Learned: true})
	})
	_, m := sendServed(t, c, d, omemoBob, "hi")
	if kids := msgChildren(t, m.Inner); len(kids) < 2 || kids[1].name.Space != omemo.NS {
		t.Fatalf("children %q, want an omemo:2 element", childNames(kids))
	}
}

func TestXEP0384_8_ReceivedTrustShown(t *testing.T) {
	t.Parallel()
	eachVersion(t, func(t *testing.T, v Version) {
		r := newRecvTest(t, v, nil)
		id := r.bob.own.DeviceID
		feed(t, r.c, r.stanza(t, "m1", []byte(omemoTestBody)))
		want := MessageReceived{ID: "m1", From: omemoBob + "/x", To: r.c.jid.String(), Type: "chat", Body: "hello", Device: id, Version: v, Trust: TrustUndecided, Fingerprint: fingerprint(t, r.bob)}
		if e := nextMsg(t, r.ch); !reflect.DeepEqual(e, want) {
			t.Fatalf("got %+v, want %+v", e, want)
		}
		if err := r.c.SetTrust(omemoBob, id, TrustTrusted); err != nil {
			t.Fatal(err)
		}
		feed(t, r.c, r.stanza(t, "m2", []byte(omemoTestBody)))
		want.ID, want.Trust = "m2", TrustTrusted
		if e := nextMsg(t, r.ch); !reflect.DeepEqual(e, want) {
			t.Fatalf("got %+v, want %+v", e, want)
		}

	})
}

func TestXEP0384_8_MessageFingerprint(t *testing.T) {
	t.Parallel()
	eachVersion(t, func(t *testing.T, v Version) {
		r := newRecvTest(t, v, nil)
		fp := fingerprint(t, r.bob)
		feed(t, r.c, r.stanza(t, "m1", []byte(omemoTestBody)))
		got, ok := nextMsg(t, r.ch).(MessageReceived)
		if !ok {
			t.Fatalf("got %#v, want MessageReceived", got)
		}
		if got.Fingerprint != fp {
			t.Fatalf("got %q, want %q", got.Fingerprint, fp)
		}
		devs, err := wait(t, async(func() ([]Device, error) { return r.c.Devices(context.Background(), omemoBob) }))
		if err != nil {
			t.Fatal(err)
		}
		i := slices.IndexFunc(devs, func(d Device) bool { return d.ID == r.bob.own.DeviceID })
		if i < 0 {
			t.Fatalf("devices %+v, want one with id %d", devs, r.bob.own.DeviceID)
		}
		if devs[i].Fingerprint != fp {
			t.Fatalf("Devices() fingerprint %q, want %q", devs[i].Fingerprint, fp)
		}
	})
}

func TestOMEMO_ReflectionDropped(t *testing.T) {
	t.Parallel()
	r := newRecvTest(t, omemoV2, nil)
	meet(t, r.c.omemo, omemoV2, r.bob)

	feed(t, r.c, peerStanza(t, r.c.omemo, omemoBob, r.c, "m1", []byte(omemoTestBody), r.c.omemo.bare+"/x"))
	noMsg(t, r.ch)
	r.quiet(t)
}

func TestOMEMO_EncryptedDuplicateSilent(t *testing.T) {
	t.Parallel()
	r := newRecvTest(t, omemoV2, nil)
	raw := r.stanza(t, "m1", []byte(omemoTestBody))
	feed(t, r.c, raw)
	if e, ok := nextMsg(t, r.ch).(MessageReceived); !ok {
		t.Fatalf("got %#v, want MessageReceived", e)
	}
	feed(t, r.c, raw)
	noMsg(t, r.ch)
}

func TestOMEMO_ReceiveBodyFromEnvelope(t *testing.T) {
	t.Parallel()
	eachVersion(t, func(t *testing.T, v Version) {
		r := newRecvTest(t, v, nil)
		feed(t, r.c, r.stanza(t, "m1", []byte(`<body xmlns="jabber:client">inner</body>`)))
		if e, ok := nextMsg(t, r.ch).(MessageReceived); !ok || e.Body != "inner" {
			t.Fatalf("got %#v, want the body of the envelope", e)
		}
		if v != omemoV2 {
			return
		}

		feed(t, r.c, r.stanza(t, "m2", []byte(`<x xmlns="urn:example:x"/>`)))
		noMsg(t, r.ch)
	})
}

func TestXEP0380_3_2_NoNameAttr(t *testing.T) {
	t.Parallel()
	r := newRecvTest(t, omemoV2, nil)
	r.c.mu.Lock()
	r.c.contacts[omemoBob] = "both"
	r.c.mu.Unlock()
	meet(t, r.c.omemo, omemoV2, r.bob)

	raw := strings.Replace(r.stanza(t, "m1", []byte(omemoTestBody)), `namespace=`, `name="X" namespace=`, 1)
	feed(t, r.c, raw)
	if e, ok := nextMsg(t, r.ch).(MessageReceived); !ok || e.Body != "hello" {
		t.Fatalf("got %#v, want MessageReceived", e)
	}
	r.readEmpty(t)

	freshList(r.c, omemoBob)
	_, m := sendServed(t, r.c, r.d, omemoBob, "hi")
	for _, k := range msgChildren(t, m.Inner) {
		if _, ok := k.attrValue("name"); k.name.Space == nsEME && ok {
			t.Fatalf("sent encryption %s has a name", k.raw)
		}
	}
}

func TestXEP0380_4_UnsupportedReported(t *testing.T) {
	t.Parallel()
	c, ch := handlerClient(t)
	feed(t, c, `<message xmlns="jabber:client" id="m1" type="chat" from="bob@example.net/a"><body>?OTR:AAMD</body><encryption xmlns="urn:xmpp:eme:0" namespace="urn:xmpp:otr:0" name="OTR"/></message>`)
	wantFailed(t, waitEvent(t, ch), ErrEncryptionUnsupported, DecryptFailed{ID: "m1", From: "bob@example.net/a", To: c.jid.String(), Type: "chat", Namespace: "urn:xmpp:otr:0"})
	noEvent(t, ch)
}

func TestXEP0045_7_5_DecryptFailedRoomSource(t *testing.T) {
	t.Parallel()
	c, ch := handlerClient(t)
	joinedRoom(t, c)
	feed(t, c, `<message xmlns="jabber:client" id="m1" type="chat" from="`+testRoom+`/bob"><body>?OTR:AAMD</body><encryption xmlns="urn:xmpp:eme:0" namespace="urn:xmpp:otr:0" name="OTR"/></message>`)
	wantFailed(t, waitEvent(t, ch), ErrEncryptionUnsupported, DecryptFailed{ID: "m1", From: testRoom + "/bob", To: c.jid.String(), Type: "chat", RoomSource: RoomSourcePrivate, Namespace: "urn:xmpp:otr:0"})
	noEvent(t, ch)
}

func joinedOccupantRoom(t *testing.T, c *Client) {
	t.Helper()
	rj, err := roomJID(testRoom)
	if err != nil {
		t.Fatal(err)
	}
	c.roomsMu.Lock()
	c.rooms[rj.String()] = &mucRoom{state: RoomStateJoined, info: DiscoInfo{Features: []string{nsOccupantID}}}
	c.roomsMu.Unlock()
}

func TestXEP0421_4_DecryptFailedUnsupportedOccupantID(t *testing.T) {
	t.Parallel()
	c, ch := handlerClient(t)
	joinedOccupantRoom(t, c)
	feed(t, c, `<message xmlns="jabber:client" id="m1" type="chat" from="`+testRoom+`/bob"><body>?OTR:AAMD</body><encryption xmlns="urn:xmpp:eme:0" namespace="urn:xmpp:otr:0" name="OTR"/><occupant-id xmlns="urn:xmpp:occupant-id:0" id="occ1"/></message>`)
	wantFailed(t, waitEvent(t, ch), ErrEncryptionUnsupported, DecryptFailed{ID: "m1", From: testRoom + "/bob", To: c.jid.String(), Type: "chat", RoomSource: RoomSourcePrivate, Namespace: "urn:xmpp:otr:0", OccupantID: "occ1"})
	noEvent(t, ch)
}

func TestOMEMO_ResumeKeepsReplied(t *testing.T) {
	t.Parallel()
	n := newOMEMONet()
	srv := newSMServer(t)
	c, ch := smClient(t, testConfig(), srv)
	smConnect(t, c, srv)
	waitConnected(t, ch)
	omemoReady(t, c, n)
	c.mu.Lock()
	c.contacts[omemoBob] = "from"
	c.mu.Unlock()
	bob, _ := n.add(t, omemoBob, nil, 0)
	meet(t, bob, omemoV2, c.omemo)
	list(t, c.omemo, omemoV2, bob)
	m1 := peerStanza(t, bob, c.omemo.bare, c, "m1", []byte(omemoTestBody), omemoBob+"/x")
	m2 := peerStanza(t, bob, c.omemo.bare, c, "m2", []byte(omemoTestBody), omemoBob+"/x")

	encrypted := func(d time.Duration) int {
		got := 0
		for timeout := time.After(d); ; {
			select {
			case inner := <-srv.msgs:
				if strings.Contains(inner, "<encrypted") {
					got++
				}
			case <-timeout:
				return got
			}
		}
	}
	feed(t, c, m1)
	if got := encrypted(300 * time.Millisecond); got != 1 {
		t.Fatalf("%d empty replies to the key exchange, want 1", got)
	}
	srv.drop()
	if evs := waitConnected(t, ch); !evs[len(evs)-1].(StateChanged).Resumed {
		t.Fatal("session not resumed")
	}
	encrypted(200 * time.Millisecond)

	feed(t, c, m2)
	if got := encrypted(300 * time.Millisecond); got != 0 {
		t.Fatalf("%d empty replies after the resume, want 0", got)
	}
}

func TestOMEMO_ResumeKeepsFresh(t *testing.T) {
	t.Parallel()
	n := newOMEMONet()
	bob, _ := n.add(t, omemoBob, nil, 0)
	item := listItem(t, omemo2{}, omemo.ListedDevice{ID: bob.own.DeviceID})
	var fetches atomic.Int32
	srv := newSMServer(t)
	srv.iq = func(inner string) (string, string) {
		switch {
		case strings.Contains(inner, `<items node="`+nsDevices+`"`):
			fetches.Add(1)
			return "result", itemsReply(nsDevices, item)
		case strings.Contains(inner, `<items node="`+nsAxolotlDevices+`"`):
			return "error", itemNotFound
		}
		return "", ""
	}
	cfg := testConfig()
	cfg.TrustNewKey = func(Device) Trust { return TrustTrusted }
	c, ch := smClient(t, cfg, srv)
	smConnect(t, c, srv)
	waitConnected(t, ch)
	omemoReady(t, c, n)
	for i := range 2 {
		if _, err := c.SendEncrypted(context.Background(), omemoBob, "hi", nil); err != nil {
			t.Fatal(err)
		}
		if got := fetches.Load(); got != 1 {
			t.Fatalf("send %d: %d device list fetches, want 1", i, got)
		}
		if i > 0 {
			break
		}
		srv.drop()
		if evs := waitConnected(t, ch); !evs[len(evs)-1].(StateChanged).Resumed {
			t.Fatal("session not resumed")
		}
	}
}

func unlistedB(t *testing.T) (c *Client, peer net.Conn, d *xml.Decoder, bobA, bobB *omemoManager) {
	t.Helper()
	n := newOMEMONet()
	cfg := testConfig()
	cfg.TrustNewKey = func(Device) Trust { return TrustTrusted }
	c, peer, d = netClient(t, n, cfg)
	c.mu.Lock()
	c.contacts[omemoBob] = "both"
	c.mu.Unlock()
	bobA, _ = n.add(t, omemoBob, nil, 0)
	bobB, _ = n.add(t, omemoBob, nil, 0)
	meet(t, c.omemo, omemoV2, bobA)
	meet(t, bobB, omemoV2, c.omemo)
	return c, peer, d, bobA, bobB
}

func noIQ(t *testing.T, peer net.Conn, d *xml.Decoder) {
	t.Helper()
	if err := peer.SetReadDeadline(time.Now().Add(300 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	for {
		var s sentStanza
		if err := d.Decode(&s); err != nil {
			return
		}
		if s.XMLName.Local == "iq" {
			t.Fatalf("client wrote IQ %s, want none", s.Inner)
		}
	}
}

func TestOMEMO_SendWaitsForReceiveFetch(t *testing.T) {
	t.Parallel()
	c, peer, d, bobA, bobB := unlistedB(t)
	feed(t, c, peerStanza(t, bobB, c.omemo.bare, c, "m1", []byte(omemoTestBody), omemoBob+"/x"))
	listed := listItem(t, omemo2{}, omemo.ListedDevice{ID: bobA.own.DeviceID}, omemo.ListedDevice{ID: bobB.own.DeviceID})
	var ch <-chan result[string]
	var nodes []string
	var sent sentStanza
	for sent.ID == "" {
		var s sentStanza
		if err := d.Decode(&s); err != nil {
			t.Fatal(err)
		}
		q := peerIQ{ID: s.ID, Type: s.Type, To: s.To, Inner: s.Inner}
		switch {
		case s.XMLName.Local == "message":

			if strings.Contains(s.Inner, "<body") {
				sent = s
			}
		case strings.Contains(q.Inner, `node="`+nsDevices+`"`):
			nodes = append(nodes, nsDevices)
			if ch == nil {
				ch = async(func() (string, error) { return c.SendEncrypted(context.Background(), omemoBob, "hi", nil) })
				time.Sleep(100 * time.Millisecond)
			}
			replyIQ(t, peer, q, "result", itemsReply(nsDevices, listed))
		case strings.Contains(q.Inner, `node="`+nsAxolotlDevices+`"`):
			nodes = append(nodes, nsAxolotlDevices)
			replyIQ(t, peer, q, "error", itemNotFound)
		default:
			t.Fatalf("got %s %s, want a device list fetch or a message", s.XMLName.Local, q.Inner)
		}
	}
	if _, err := wait(t, ch); err != nil {
		t.Fatal(err)
	}
	if want := []string{nsDevices, nsAxolotlDevices}; !slices.Equal(nodes, want) {
		t.Fatalf("fetched %v, want %v", nodes, want)
	}
	kids := msgChildren(t, sent.Inner)
	if len(kids) < 2 || kids[1].name.Space != omemo.NS {
		t.Fatalf("children %q, want an omemo:2 element", childNames(kids))
	}
	if rid := fmt.Sprintf(`rid="%d"`, bobB.own.DeviceID); !strings.Contains(string(kids[1].raw), rid) {
		t.Fatalf("element %s has no key for device B (%s)", kids[1].raw, rid)
	}
	noIQ(t, peer, d)
}

func TestOMEMO_FailedFetchNotFresh(t *testing.T) {
	t.Parallel()
	c, peer, d, bobA, bobB := unlistedB(t)
	feed(t, c, peerStanza(t, bobB, c.omemo.bare, c, "m1", []byte(omemoTestBody), omemoBob+"/x"))
	for failed := false; !failed; {
		var s sentStanza
		if err := d.Decode(&s); err != nil {
			t.Fatal(err)
		}
		if s.XMLName.Local == "message" {
			continue
		}
		q := peerIQ{ID: s.ID, Type: s.Type, To: s.To, Inner: s.Inner}
		if !strings.Contains(q.Inner, `node="`+nsDevices+`"`) {
			t.Fatalf("got IQ %s, want a device list fetch", q.Inner)
		}
		replyIQ(t, peer, q, "error", `<error type="cancel"><service-unavailable xmlns="urn:ietf:params:xml:ns:xmpp-stanzas"/></error>`)
		failed = true
	}
	waitFor(t, "the fetch to end", func() bool {
		c.mu.Lock()
		defer c.mu.Unlock()
		return len(c.omemoFetches) == 0
	})

	listed := listItem(t, omemo2{}, omemo.ListedDevice{ID: bobA.own.DeviceID}, omemo.ListedDevice{ID: bobB.own.DeviceID})
	ch := async(func() (string, error) { return c.SendEncrypted(context.Background(), omemoBob, "hi", nil) })
	fetches := 0
	for sent := false; !sent; {
		var s sentStanza
		if err := d.Decode(&s); err != nil {
			t.Fatal(err)
		}
		q := peerIQ{ID: s.ID, Type: s.Type, To: s.To, Inner: s.Inner}
		switch {
		case s.XMLName.Local == "message":
			sent = strings.Contains(s.Inner, "<body")
		case strings.Contains(q.Inner, `node="`+nsDevices+`"`):
			fetches++
			replyIQ(t, peer, q, "result", itemsReply(nsDevices, listed))
		case strings.Contains(q.Inner, `node="`+nsAxolotlDevices+`"`):
			replyIQ(t, peer, q, "error", itemNotFound)
		default:
			t.Fatalf("got IQ %s, want a device list fetch", q.Inner)
		}
	}
	if _, err := wait(t, ch); err != nil {
		t.Fatal(err)
	}
	if fetches != 1 {
		t.Fatalf("%d device list fetches by the send, want 1", fetches)
	}
}

func TestOMEMO_ConcurrentSendsOneFetch(t *testing.T) {
	t.Parallel()
	n := newOMEMONet()
	cfg := testConfig()
	cfg.TrustNewKey = func(Device) Trust { return TrustTrusted }
	c, peer, d := netClient(t, n, cfg)
	bob, _ := n.add(t, omemoBob, nil, 0)
	item := listItem(t, omemo2{}, omemo.ListedDevice{ID: bob.own.DeviceID})
	ch1 := async(func() (string, error) { return c.SendEncrypted(context.Background(), omemoBob, "one", nil) })
	ch2 := async(func() (string, error) { return c.SendEncrypted(context.Background(), omemoBob, "two", nil) })
	fetches := 0
	for msgs := 0; msgs < 2; {
		var s sentStanza
		if err := d.Decode(&s); err != nil {
			t.Fatal(err)
		}
		q := peerIQ{ID: s.ID, Type: s.Type, To: s.To, Inner: s.Inner}
		switch {
		case s.XMLName.Local == "message":
			msgs++
		case strings.Contains(q.Inner, `node="`+nsDevices+`"`):
			fetches++
			time.Sleep(100 * time.Millisecond)
			replyIQ(t, peer, q, "result", itemsReply(nsDevices, item))
		case strings.Contains(q.Inner, `node="`+nsAxolotlDevices+`"`):
			replyIQ(t, peer, q, "error", itemNotFound)
		default:
			t.Fatalf("got IQ %s, want a device list fetch", q.Inner)
		}
	}
	for _, ch := range []<-chan result[string]{ch1, ch2} {
		if _, err := wait(t, ch); err != nil {
			t.Fatal(err)
		}
	}
	if fetches != 1 {
		t.Fatalf("%d device list fetches, want 1", fetches)
	}
}

func TestOMEMO_SendEncryptedVersionChangesDuringFetch(t *testing.T) {
	t.Parallel()
	n := newOMEMONet()
	cfg := testConfig()
	cfg.TrustNewKey = func(Device) Trust { return TrustTrusted }
	c, _, d := netClient(t, n, cfg)
	bob, _ := n.add(t, omemoBob, nil, 0)
	list(t, c.omemo, omemoV2, bob)
	freshList(c, omemoBob)
	var switched atomic.Bool
	orig := c.omemo.fetch
	c.omemo.fetch = func(ctx context.Context, v Version, bare string, rid uint32) (omemo.Bundle, error) {
		if v == omemoV2 && switched.CompareAndSwap(false, true) {
			c.applyDeviceEvent(axolotl{}, omemoBob, []omemo.ListedDevice{{ID: rid}})
		}
		return orig(ctx, v, bare, rid)
	}
	_, m := sendServed(t, c, d, omemoBob, "hi")
	if len(m.Inner) == 0 {
		t.Fatal("no message content")
	}
	if n.fetches != 2 {
		t.Fatalf("bundle fetches = %d, want 2 (v2 then axolotl)", n.fetches)
	}
}

func TestOMEMO_UnlistedDeviceRefreshesFreshList(t *testing.T) {
	t.Parallel()
	c, peer, d, bobA, bobB := unlistedB(t)
	freshList(c, omemoBob)
	listed := listItem(t, omemo2{}, omemo.ListedDevice{ID: bobA.own.DeviceID}, omemo.ListedDevice{ID: bobB.own.DeviceID})

	answer := func() (sentStanza, int) {
		t.Helper()
		fetches := 0
		for {
			var s sentStanza
			if err := d.Decode(&s); err != nil {
				t.Fatal(err)
			}
			q := peerIQ{ID: s.ID, Type: s.Type, To: s.To, Inner: s.Inner}
			switch {
			case s.XMLName.Local == "message":
				if strings.Contains(s.Inner, "<body") {
					return s, fetches
				}
			case strings.Contains(q.Inner, `node="`+nsDevices+`"`):
				fetches++
				replyIQ(t, peer, q, "result", itemsReply(nsDevices, listed))
			case strings.Contains(q.Inner, `node="`+nsAxolotlDevices+`"`):
				replyIQ(t, peer, q, "error", itemNotFound)
			default:
				t.Fatalf("got IQ %s, want a device list fetch", q.Inner)
			}
		}
	}
	feed(t, c, peerStanza(t, bobB, c.omemo.bare, c, "m1", []byte(omemoTestBody), omemoBob+"/x"))

	ch := async(func() (string, error) { return c.SendEncrypted(context.Background(), omemoBob, "hi", nil) })
	sent, fetches := answer()
	if _, err := wait(t, ch); err != nil {
		t.Fatal(err)
	}
	if fetches != 1 {
		t.Fatalf("%d device list fetches, want 1", fetches)
	}
	kids := msgChildren(t, sent.Inner)
	if rid := fmt.Sprintf(`rid="%d"`, bobB.own.DeviceID); len(kids) < 2 || !strings.Contains(string(kids[1].raw), rid) {
		t.Fatalf("children %q have no key for device B (%s)", childNames(kids), rid)
	}

	m2 := peerStanza(t, bobB, c.omemo.bare, c, "m2", []byte(omemoTestBody), omemoBob+"/x")
	feed(t, c, m2)
	noIQ(t, peer, d)
}

func TestOMEMO_UnlistedAfterFetchNoRefetch(t *testing.T) {
	t.Parallel()
	c, peer, d, bobA, bobB := unlistedB(t)
	feed(t, c, peerStanza(t, bobB, c.omemo.bare, c, "m1", []byte(omemoTestBody), omemoBob+"/x"))
	for done := false; !done; {
		var s sentStanza
		if err := d.Decode(&s); err != nil {
			t.Fatal(err)
		}
		q := peerIQ{ID: s.ID, Type: s.Type, To: s.To, Inner: s.Inner}
		switch {
		case s.XMLName.Local == "message":
		case strings.Contains(q.Inner, `node="`+nsDevices+`"`):
			replyIQ(t, peer, q, "result", itemsReply(nsDevices, listItem(t, omemo2{}, omemo.ListedDevice{ID: bobA.own.DeviceID})))
		case strings.Contains(q.Inner, `node="`+nsAxolotlDevices+`"`):
			replyIQ(t, peer, q, "error", itemNotFound)
			done = true
		default:
			t.Fatalf("got IQ %s, want a device list fetch", q.Inner)
		}
	}
	waitFor(t, "the fetch to end", func() bool {
		c.mu.Lock()
		defer c.mu.Unlock()
		return len(c.omemoFetches) == 0
	})
	feed(t, c, peerStanza(t, bobB, c.omemo.bare, c, "m2", []byte(omemoTestBody), omemoBob+"/x"))
	noIQ(t, peer, d)
}

type stallPanic struct {
	omemoBackend
	armed   atomic.Bool
	release chan struct{}
}

func (b *stallPanic) devicesNode() string {
	if b.armed.CompareAndSwap(true, false) {
		<-b.release
		panic("test: device list fetch")
	}
	return b.omemoBackend.devicesNode()
}

func TestOMEMO_PanickedFetchNotJoined(t *testing.T) {
	t.Parallel()
	n := newOMEMONet()
	bob, _ := n.add(t, omemoBob, nil, 0)
	item := listItem(t, omemo2{}, omemo.ListedDevice{ID: bob.own.DeviceID})
	srv := newSMServer(t)
	srv.iq = func(inner string) (string, string) {
		switch {
		case strings.Contains(inner, `node="`+nsDevices+`"`):
			return "result", itemsReply(nsDevices, item)
		case strings.Contains(inner, `node="`+nsAxolotlDevices+`"`):
			return "error", itemNotFound
		}
		return "", ""
	}
	cfg := testConfig()
	cfg.TrustNewKey = func(Device) Trust { return TrustTrusted }
	c, ch := smClient(t, cfg, srv)
	smConnect(t, c, srv)
	waitConnected(t, ch)
	omemoReady(t, c, n)

	c.mu.Lock()
	c.contacts = map[string]string{omemoBob: "both"}
	c.mu.Unlock()
	sp := &stallPanic{omemoBackend: c.omemo.backends[0], release: make(chan struct{})}
	sp.armed.Store(true)
	c.omemo.backends[0] = sp

	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if _, err := c.SendEncrypted(ctx, omemoBob, "one", nil); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("first send: err = %v, want the deadline (the fetch stalls)", err)
	}
	srv.drop()
	if evs := waitConnected(t, ch); !evs[len(evs)-1].(StateChanged).Resumed {
		t.Fatal("session not resumed")
	}
	close(sp.release)
	waitFor(t, "the panicked fetch to end", func() bool {
		c.mu.Lock()
		defer c.mu.Unlock()
		return len(c.omemoFetches) == 0
	})
	ctx2, cancel2 := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel2()
	if _, err := c.SendEncrypted(ctx2, omemoBob, "two", nil); err != nil {
		t.Fatalf("send after the panic: %v", err)
	}
}

func TestXEP0359_2_2_OriginIDEncrypted(t *testing.T) {
	t.Parallel()
	r := newRecvTest(t, omemoV2, nil)
	meet(t, r.c.omemo, omemoV2, r.bob)
	freshList(r.c, omemoBob)
	id, m := sendServed(t, r.c, r.d, omemoBob, "hi")
	var ids []string
	for _, k := range msgChildren(t, m.Inner) {
		if k.name == (xml.Name{Space: nsSID, Local: "origin-id"}) {
			v, _ := k.attrValue("id")
			ids = append(ids, v)
		}
	}
	if m.ID != id || !slices.Equal(ids, []string{id}) {
		t.Fatalf("message id %q, origin-ids %q; SendEncrypted gave %q, want one origin-id with it", m.ID, ids, id)
	}
}

func TestXEP0359_2_2_CallerIDEncrypted(t *testing.T) {
	t.Parallel()
	r := newRecvTest(t, omemoV2, nil)
	meet(t, r.c.omemo, omemoV2, r.bob)
	freshList(r.c, omemoBob)
	const wantID = "caller-id-enc-1"
	ch := async(func() (string, error) {
		return r.c.SendEncrypted(context.Background(), omemoBob, "hi", &SendOptions{ID: wantID})
	})
	var m peerMsg
	if err := r.d.Decode(&m); err != nil {
		t.Fatal(err)
	}
	id, err := wait(t, ch)
	if err != nil {
		t.Fatal(err)
	}
	if id != wantID || m.ID != wantID {
		t.Fatalf("id %q, message id %q, want %q", id, m.ID, wantID)
	}
	var origin string
	for _, k := range msgChildren(t, m.Inner) {
		if k.name == (xml.Name{Space: nsSID, Local: "origin-id"}) {
			origin, _ = k.attrValue("id")
		}
	}
	if origin != wantID {
		t.Fatalf("origin-id %q, want %q", origin, wantID)
	}
}

func TestDedup_OMEMOBeforeDecrypt(t *testing.T) {
	t.Parallel()
	log := &lockedBuf{}
	r := newRecvTest(t, omemoV2, func(c *Config) {
		c.Logger = slog.New(slog.NewTextHandler(log, &slog.HandlerOptions{Level: slog.LevelDebug}))
	})
	raw := r.stanza(t, "m1", []byte(omemoTestBody))
	feed(t, r.c, raw)
	if e, ok := nextMsg(t, r.ch).(MessageReceived); !ok {
		t.Fatalf("got %#v, want MessageReceived", e)
	}
	feed(t, r.c, raw)
	noMsg(t, r.ch)
	out := log.String()

	if strings.Count(out, "event=omemo_message_in") != 1 || strings.Contains(out, "event=omemo_message_dropped") ||
		strings.Count(out, "event=message_duplicate") != 1 {
		t.Fatalf("want one omemo_message_in, no omemo_message_dropped and one message_duplicate:\n%s", out)
	}
}

func TestXEP0280_7_OMEMOCarbonDecrypts(t *testing.T) {
	t.Parallel()
	eachVersion(t, func(t *testing.T, v Version) {
		r := newRecvTest(t, v, nil)
		own := r.c.omemo

		twin, _ := r.n.add(t, own.bare, nil, 0)
		meet(t, twin, v, r.bob)
		meet(t, twin, v, own)
		if _, _, err := own.st.applyDeviceList(own.bare, v, listed(own.own.DeviceID, twin.own.DeviceID), 0); err != nil {
			t.Fatal(err)
		}
		trustPeer(t, own, twin, trustTrusted)
		elems, skips, err := twin.encrypt(t.Context(), []string{omemoBob}, []byte(omemoTestBody), own.bare+"/other", omemoBob, false, nil)
		if err != nil {
			t.Fatalf("encrypt: %v, skips %+v", err, skips)
		}
		out := parseOut(t, twin, elems, nil)
		inner := `<message xmlns="jabber:client" id="c1" type="chat" from="` + own.bare + `/other" to="` + omemoBob + `"><body>` + omemoFallbackBody + `</body>` +
			string(out.raw[out.ns[0]][0]) + `<encryption xmlns="` + nsEME + `" namespace="` + out.ns[0] + `"/></message>`
		feed(t, r.c, carbon("sent", "", "", inner))
		want := MessageReceived{ID: "c1", From: own.bare + "/other", To: omemoBob, Type: "chat", Body: "hello",
			Sent: true, Source: SourceCarbon, Device: twin.own.DeviceID, Version: v, Trust: TrustTrusted, Fingerprint: fingerprint(t, twin)}
		if e := nextMsg(t, r.ch); !reflect.DeepEqual(e, want) {
			t.Fatalf("got %+v, want %+v", e, want)
		}
	})
}

func TestXEP0454_5_ReceiveURL(t *testing.T) {
	t.Parallel()
	aesURL := "aesgcm://example.net/u/secret%20file.bin#" + strings.Repeat("ab", 44)
	cases := []struct {
		name      string
		body      string
		wantFiles bool
	}{
		{"alone", aesURL, true},
		{"data uri", aesURL + "\ndata:image/jpeg;base64,AAAA", true},
		{"other text", aesURL + "\nlook at this", false},
		{"data uri and text", aesURL + "\ndata:image/jpeg;base64,AAAA\nhello", false},
		{"trailing newline", aesURL + "\n", true},
	}
	for i, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := newRecvTest(t, omemoV2, nil)
			feed(t, r.c, r.stanza(t, fmt.Sprintf("m%d", i), []byte(`<body xmlns="jabber:client">`+tc.body+`</body>`)))
			e, ok := nextMsg(t, r.ch).(MessageReceived)
			if !ok {
				t.Fatalf("got %#v, want MessageReceived", e)
			}
			if !tc.wantFiles {
				if e.Body != tc.body || len(e.Files) != 0 {
					t.Fatalf("got Body %q Files %+v, want Body %q no Files", e.Body, e.Files, tc.body)
				}
				return
			}
			if e.Body != "" || len(e.Files) != 1 || e.Files[0].URLs[0] != aesURL {
				t.Fatalf("got %+v, want Body \"\" and Files[0].URLs[0] %q", e, aesURL)
			}
			if e.Files[0].Name != "secret file.bin" {
				t.Fatalf("Files[0].Name %q, want %q", e.Files[0].Name, "secret file.bin")
			}
		})
	}
}

func TestOMEMO_SendEncryptedFilesRule(t *testing.T) {
	t.Parallel()
	n := newOMEMONet()
	srv := newSMServer(t)
	srv.noAck = true
	c, ch := smClient(t, testConfig(), srv)
	smConnect(t, c, srv)
	waitConnected(t, ch)
	omemoReady(t, c, n)
	bob, _ := n.add(t, omemoBob, nil, 0)
	meet(t, c.omemo, omemoV2, bob)
	freshList(c, omemoBob)

	aesURL := "aesgcm://example.net/u/a.bin#" + strings.Repeat("00", 44)
	httpsURL := "https://example.net/u/a.bin"
	cases := []struct {
		name  string
		body  string
		files []SharedFile
	}{
		{"two files", "", []SharedFile{{URLs: []string{aesURL}}, {URLs: []string{aesURL}}}},
		{"https file", "", []SharedFile{{URLs: []string{httpsURL}}}},
		{"body and file", "caption", []SharedFile{{URLs: []string{aesURL}}}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := c.SendEncrypted(context.Background(), omemoBob, tc.body, &SendOptions{Files: tc.files}); !errors.Is(err, ErrInvalidArgument) {
				t.Fatalf("err = %v, want ErrInvalidArgument", err)
			}
		})
	}

	id, err := c.SendEncrypted(context.Background(), omemoBob, "", &SendOptions{Files: []SharedFile{{URLs: []string{aesURL}}}})
	if err != nil {
		t.Fatal(err)
	}
	els := srv.until(t, "message")
	if attrOf(els[len(els)-1], "id") != id {
		t.Fatalf("message id, want %s", id)
	}
	kids := msgChildren(t, <-srv.msgs)
	in := omemoIn{Sender: "alice@example.net", From: "alice@example.net/phone", To: omemoBob, Sent: time.Now(),
		Elements: map[string][][]byte{omemo.NS: {kids[1].raw}}}
	r, err := bob.decrypt(in)
	if err != nil {
		t.Fatal(err)
	}
	if want := `<body xmlns="jabber:client">` + aesURL + `</body>`; string(r.Children) != want {
		t.Fatalf("children %q, want %q", r.Children, want)
	}
}
