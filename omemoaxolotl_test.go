// SPDX-License-Identifier: AGPL-3.0-only

package bisat

import (
	"bytes"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/confund0/siproxygo-lib/internal/omemo"
)

func TestOMEMOAxolotl_Backend(t *testing.T) {
	t.Parallel()
	ax := axolotl{}
	if ax.version() != omemoAxolotl || ax.ns() != omemo.AxolotlNS || ax.devicesNode() != "eu.siacs.conversations.axolotl.devicelist" {
		t.Fatalf("version %d, ns %s, devices node %s", ax.version(), ax.ns(), ax.devicesNode())
	}
	if node, item := ax.bundleItem(42); node != "eu.siacs.conversations.axolotl.bundles:42" || item != "current" {
		t.Fatalf("bundle item %s %s", node, item)
	}
	open := map[string]string{"pubsub#access_model": "open"}
	if !reflect.DeepEqual(ax.devicesOpts(), open) || !reflect.DeepEqual(ax.bundleOpts(), open) {
		t.Fatalf("options %v %v, want access_model open only", ax.devicesOpts(), ax.bundleOpts())
	}
	if id := ax.bundleFetchID(42); id != "" {
		t.Fatalf("bundleFetchID = %q, want all items", id)
	}

	ik, err := omemo.NewIdentityKey()
	if err != nil {
		t.Fatal(err)
	}
	curve, err := omemo.CurveIdentity(ik.Public())
	if err != nil {
		t.Fatal(err)
	}
	if got, err := ax.bundleIK(ik); err != nil || !bytes.Equal(got, curve) {
		t.Fatalf("bundleIK = %x, %v; want the Curve25519 form", got, err)
	}
	spk, err := ax.newSignedPreKey(ik, 1, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	pks, err := omemo.NewPreKeys(1, 1)
	if err != nil {
		t.Fatal(err)
	}
	b := omemo.Bundle{IK: curve, SPKID: 1, SPK: spk.Priv.PublicKey().Bytes(), SPKSig: spk.Sig,
		PreKeys: []omemo.BundlePreKey{{ID: pks[0].ID, Pub: pks[0].Priv.PublicKey().Bytes()}}}
	if err := b.VerifyAxolotl(); err != nil {
		t.Fatalf("signed PreKey: %v", err)
	}
	p, err := ax.bundlePayload(b)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := ax.parseBundle(p); err != nil || !reflect.DeepEqual(got, b) {
		t.Fatalf("bundle round trip: %+v, %v", got, err)
	}

	own, err := omemo.NewIdentityKey()
	if err != nil {
		t.Fatal(err)
	}
	bad := b
	bad.SPKSig = bytes.Clone(b.SPKSig)
	bad.SPKSig[0] ^= 1
	if _, err := ax.newSession(own, bad); !errors.Is(err, omemo.ErrBadSignature) {
		t.Fatalf("bad signature: err = %v, want ErrBadSignature", err)
	}
	s, err := ax.newSession(own, b)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(s.PeerIdentity(), curve) {
		t.Fatal("PeerIdentity is not the Curve25519 IK")
	}
	state, err := s.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	if l, err := ax.loadSession(state); err != nil || !bytes.Equal(l.PeerIdentity(), curve) {
		t.Fatalf("loadSession: %v", err)
	}

	payload, km, err := ax.seal([]byte(omemoTestBody), "", "", false)
	if err != nil {
		t.Fatal(err)
	}
	if got, skew, dropped, err := ax.open(payload, km, "", "", time.Now(), false); err != nil || string(got) != omemoTestBody || skew || dropped != 0 {
		t.Fatalf("open = %q %v %d, %v", got, skew, dropped, err)
	}
}

func TestOMEMOAxolotl_BodyEscaped(t *testing.T) {
	t.Parallel()
	ax := axolotl{}
	children := `<x xmlns="urn:test"><body xmlns="jabber:client">nested</body></x><body xmlns="urn:test">other</body>` +
		`<body xmlns="jabber:client">a &lt;&amp;&gt; b</body><body>second</body>`
	payload, km, err := ax.seal([]byte(children), "", "", false)
	if err != nil {
		t.Fatal(err)
	}
	const want = `<body xmlns="jabber:client">a &lt;&amp;&gt; b</body>`
	if got, _, _, err := ax.open(payload, km, "", "", time.Now(), false); err != nil || string(got) != want {
		t.Fatalf("open = %q, %v; want %q", got, err, want)
	}

	if payload, km, err = ax.seal([]byte(`<body>plain</body>`), "", "", false); err != nil {
		t.Fatal(err)
	}
	if got, _, _, err := ax.open(payload, km, "", "", time.Now(), false); err != nil || string(got) != `<body xmlns="jabber:client">plain</body>` {
		t.Fatalf("open = %q, %v", got, err)
	}

	if payload, km, err = omemo.EncryptAxolotlPayload([]byte{0xff, 0xfe}); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := ax.open(payload, km, "", "", time.Now(), false); !errors.Is(err, errOMEMOMalformed) {
		t.Fatalf("invalid UTF-8: err = %v, want errOMEMOMalformed", err)
	}
}

func TestOMEMOAxolotl_NoBodySkips(t *testing.T) {
	t.Parallel()
	n := newOMEMONet()
	alice, _ := n.add(t, omemoAlice, nil, 0)
	bob1, _ := n.add(t, omemoTestBare, nil, 0)
	bob2, _ := n.add(t, omemoTestBare, nil, 0)
	meet(t, alice, omemoV2, bob1)
	meet(t, alice, omemoAxolotl, bob2)

	children := []byte(`<x xmlns="urn:test"/>`)
	elems, skips, err := alice.encrypt(t.Context(), []string{omemoTestBare}, children, omemoAlice+"/x", omemoTestBare, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	o := parseOut(t, alice, elems, skips)
	if len(o.ns) != 1 || o.ns[0] != omemo.NS || !o.hasKey(omemo.NS, omemoTestBare, bob1.own.DeviceID) {
		t.Fatalf("elements %v, want omemo:2 with dev1", o.ns)
	}
	wantSkips(t, o.skips, omemoSkip{omemoTestBare, bob2.own.DeviceID, "content"})

	carol, _ := n.add(t, "carol@localhost", nil, 0)
	meet(t, alice, omemoAxolotl, carol)
	if _, _, err := alice.encrypt(t.Context(), []string{carol.bare}, children, omemoAlice+"/x", carol.bare, false, nil); !errors.Is(err, ErrNoDevice) {
		t.Fatalf("0.3-only recipient: err = %v, want ErrNoDevice", err)
	}
}

func TestOMEMOAxolotl_NoBodyNoFetch(t *testing.T) {
	t.Parallel()
	n := newOMEMONet()
	alice, _ := n.add(t, omemoAlice, nil, 0)
	bob, _ := n.add(t, omemoTestBare, nil, 0)
	meet(t, alice, omemoAxolotl, bob)

	children := []byte(`<x xmlns="urn:test"/>`)
	_, skips, err := alice.encrypt(t.Context(), []string{bob.bare}, children, omemoAlice+"/x", bob.bare, false, nil)
	if !errors.Is(err, ErrNoDevice) {
		t.Fatalf("err = %v, want ErrNoDevice", err)
	}
	if n.fetches != 0 {
		t.Fatalf("fetches = %d, want 0", n.fetches)
	}
	wantSkips(t, skips, omemoSkip{bob.bare, bob.own.DeviceID, "content"})
}

func TestXEP0384v03_4_6_KeyTransportSent(t *testing.T) {
	t.Parallel()
	n := newOMEMONet()
	alice, _ := n.add(t, omemoAlice, nil, 0)
	alice2, _ := n.add(t, omemoAlice, nil, 0)
	bob, _ := n.add(t, omemoTestBare, nil, 0)
	meet(t, alice, omemoAxolotl, bob)
	list(t, alice, omemoAxolotl, alice, alice2)
	trustPeer(t, alice, alice2, trustTrusted)

	elems, skips, err := alice.encrypt(t.Context(), []string{bob.bare}, nil, omemoAlice+"/x", bob.bare, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	o := parseOut(t, alice, elems, skips)
	e := o.enc[omemo.AxolotlNS]
	if len(o.ns) != 1 || e.Payload != nil || !bytes.Contains(o.raw[omemo.AxolotlNS][0], []byte("<iv>")) {
		t.Fatalf("elements %v, payload %x; want one 0.3 element with an <iv> and no <payload>", o.ns, e.Payload)
	}
	if !o.hasKey(omemo.AxolotlNS, bob.bare, bob.own.DeviceID) || !o.hasKey(omemo.AxolotlNS, omemoAlice, alice2.own.DeviceID) {
		t.Fatal("want keys for bob and alice2")
	}
	r, err := bob.decrypt(o.in())
	if err != nil || !r.Empty || r.Children != nil || !r.NewSession {
		t.Fatalf("bob got %+v, %v; want an empty message on a new session", r, err)
	}

	k1, err := axolotl{}.emptyKeyMaterial()
	if err != nil {
		t.Fatal(err)
	}
	k2, err := axolotl{}.emptyKeyMaterial()
	if err != nil {
		t.Fatal(err)
	}
	if len(k1) != 16 || len(k2) != 16 || bytes.Equal(k1, k2) {
		t.Fatalf("key material %x %x, want two different 16-byte keys", k1, k2)
	}
}

func TestXEP0384v03_4_7_OnlyOwnRID(t *testing.T) {
	t.Parallel()
	n := newOMEMONet()
	alice, _ := n.add(t, omemoAlice, nil, 0)
	bob1, _ := n.add(t, omemoTestBare, nil, 0)
	bob2, _ := n.add(t, omemoTestBare, nil, 0)
	meet(t, alice, omemoAxolotl, bob1)
	o := mustEncrypt(t, alice, omemoTestBare)
	if _, err := bob2.decrypt(o.in()); !errors.Is(err, ErrNotForDevice) {
		t.Fatalf("err = %v, want ErrNotForDevice", err)
	}
	if _, err := bob2.st.session(omemoAxolotl, omemoAlice, alice.own.DeviceID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("session: err = %v, want ErrNotFound", err)
	}
}
