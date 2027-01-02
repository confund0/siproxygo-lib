// SPDX-License-Identifier: AGPL-3.0-only

package bisat

import (
	"bytes"
	"context"
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/confund0/siproxygo-lib/internal/omemo"
)

func noKeyMismatch(t *testing.T, ch <-chan Event) {
	t.Helper()
	timeout := time.After(50 * time.Millisecond)
	for {
		select {
		case e := <-ch:
			if _, ok := e.(KeyMismatch); ok {
				t.Fatalf("got KeyMismatch %#v, want none", e)
			}
		case <-timeout:
			return
		}
	}
}

func TestOMEMO_VerifyFingerprint_BadInput(t *testing.T) {
	t.Parallel()
	c, _ := handlerClient(t)
	goodFP := strings.Repeat("ab", 32)
	tests := []struct {
		name string
		jid  string
		id   uint32
		fp   string
	}{
		{"bad jid", "xmpp:x", 1, goodFP},
		{"id zero", omemoBob, 0, goodFP},
		{"id too big", omemoBob, 1 << 31, goodFP},
		{"63 hex", omemoBob, 1, goodFP[:63]},
		{"non hex", omemoBob, 1, strings.Repeat("zz", 32)},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := c.VerifyFingerprint(tc.jid, tc.id, tc.fp); !errors.Is(err, ErrInvalidArgument) {
				t.Fatalf("err = %v, want ErrInvalidArgument", err)
			}
		})
	}
}

func TestOMEMO_VerifyFingerprint_KnownKeyMatch(t *testing.T) {
	t.Parallel()
	n := newOMEMONet()
	c, ch := handlerClient(t)
	addToNet(t, n, c)
	bob, _ := n.add(t, omemoBob, nil, 0)
	trustPeer(t, c.omemo, bob, trustUndecided)

	verifiedNow, err := c.VerifyFingerprint(omemoBob, bob.own.DeviceID, fingerprint(t, bob))
	if err != nil || !verifiedNow {
		t.Fatalf("VerifyFingerprint = %v, %v, want true, nil", verifiedNow, err)
	}
	want := DevicesChanged{JID: omemoBob, Devices: []Device{{JID: omemoBob, ID: bob.own.DeviceID, Fingerprint: fingerprint(t, bob), Trust: TrustVerified}}}
	if e := waitEvent(t, ch); !reflect.DeepEqual(e, want) {
		t.Fatalf("got %+v, want %+v", e, want)
	}
	noEvent(t, ch)

	spaced := strings.ToUpper(fingerprint(t, bob)[:32]) + " " + strings.ToUpper(fingerprint(t, bob)[32:])
	if verifiedNow, err := c.VerifyFingerprint(omemoBob, bob.own.DeviceID, spaced); err != nil || !verifiedNow {
		t.Fatalf("VerifyFingerprint (spaced) = %v, %v, want true, nil", verifiedNow, err)
	}
	noEvent(t, ch)
}

func TestOMEMO_VerifyFingerprint_KnownKeyMismatch(t *testing.T) {
	t.Parallel()
	n := newOMEMONet()
	c, ch := handlerClient(t)
	addToNet(t, n, c)
	bob, _ := n.add(t, omemoBob, nil, 0)
	carol, _ := n.add(t, "carol@example.net", nil, 0)
	trustPeer(t, c.omemo, bob, trustUndecided)

	if _, err := c.VerifyFingerprint(omemoBob, bob.own.DeviceID, fingerprint(t, carol)); !errors.Is(err, ErrFingerprintMismatch) {
		t.Fatalf("err = %v, want ErrFingerprintMismatch", err)
	}
	ik, err := omemo.CurveIdentity(bob.own.IK.Public())
	if err != nil {
		t.Fatal(err)
	}
	tr, err := c.omemo.st.trust(omemoBob, ik)
	if err != nil {
		t.Fatal(err)
	}
	if tr != trustUndecided {
		t.Fatalf("trust = %v, want unchanged (undecided)", tr)
	}
	noEvent(t, ch)
}

func TestOMEMO_VerifyFingerprint_OwnDevice(t *testing.T) {
	t.Parallel()
	n := newOMEMONet()
	c, _ := handlerClient(t)
	addToNet(t, n, c)

	verifiedNow, err := c.VerifyFingerprint(c.omemo.bare, c.omemo.own.DeviceID, c.OwnFingerprint())
	if err != nil || !verifiedNow {
		t.Fatalf("VerifyFingerprint = %v, %v, want true, nil", verifiedNow, err)
	}
	devs, err := c.Devices(t.Context(), c.omemo.bare)
	if err != nil {
		t.Fatal(err)
	}
	want := []Device{{JID: c.omemo.bare, ID: c.omemo.own.DeviceID, Fingerprint: c.OwnFingerprint(), Trust: TrustVerified, Active: true}}
	if !reflect.DeepEqual(devs, want) {
		t.Fatalf("devices = %+v, want %+v", devs, want)
	}

	bob, _ := n.add(t, omemoBob, nil, 0)
	if _, err := c.VerifyFingerprint(c.omemo.bare, c.omemo.own.DeviceID, fingerprint(t, bob)); !errors.Is(err, ErrFingerprintMismatch) {
		t.Fatalf("err = %v, want ErrFingerprintMismatch", err)
	}
}

func TestOMEMO_VerifyFingerprint_PinUnknownDevice(t *testing.T) {
	t.Parallel()
	n := newOMEMONet()
	c, ch := handlerClient(t)
	addToNet(t, n, c)
	bob, _ := n.add(t, omemoBob, nil, 0)
	fpA := fingerprint(t, bob)

	verifiedNow, err := c.VerifyFingerprint(omemoBob, 42, fpA)
	if err != nil || verifiedNow {
		t.Fatalf("VerifyFingerprint = %v, %v, want false, nil", verifiedNow, err)
	}
	want := DevicesChanged{JID: omemoBob, Devices: []Device{{JID: omemoBob, ID: 42, Fingerprint: fpA, Trust: TrustVerified}}}
	if e := waitEvent(t, ch); !reflect.DeepEqual(e, want) {
		t.Fatalf("got %+v, want %+v", e, want)
	}
	known, err := c.KnownDevices(omemoBob)
	if err != nil || !reflect.DeepEqual(known, want.Devices) {
		t.Fatalf("known devices = %+v, %v, want %+v", known, err, want.Devices)
	}

	if verifiedNow, err := c.VerifyFingerprint(omemoBob, 42, fpA); err != nil || verifiedNow {
		t.Fatalf("VerifyFingerprint (same) = %v, %v, want false, nil", verifiedNow, err)
	}
	noEvent(t, ch)

	carol, _ := n.add(t, "carol@example.net", nil, 0)
	fpB := fingerprint(t, carol)
	if verifiedNow, err := c.VerifyFingerprint(omemoBob, 42, fpB); err != nil || verifiedNow {
		t.Fatalf("VerifyFingerprint (replace) = %v, %v, want false, nil", verifiedNow, err)
	}
	want2 := DevicesChanged{JID: omemoBob, Devices: []Device{{JID: omemoBob, ID: 42, Fingerprint: fpB, Trust: TrustVerified}}}
	if e := waitEvent(t, ch); !reflect.DeepEqual(e, want2) {
		t.Fatalf("got %+v, want %+v", e, want2)
	}
}

func TestOMEMO_VerifyFingerprint_DevicesFetchesListAfterPin(t *testing.T) {
	t.Parallel()
	n := newOMEMONet()
	c, peer, d := netClient(t, n, testConfig())
	bob, _ := n.add(t, omemoBob, nil, 0)

	if _, err := c.VerifyFingerprint(omemoBob, bob.own.DeviceID, fingerprint(t, bob)); err != nil {
		t.Fatal(err)
	}
	ch := async(func() ([]Device, error) { return c.Devices(context.Background(), omemoBob) })
	q := readIQ(t, d, `<items node="`+nsDevices+`">`)
	if q.To != omemoBob {
		t.Errorf("items went to %q, want %s", q.To, omemoBob)
	}
	replyIQ(t, peer, q, "result", itemsReply(nsDevices, listItem(t, omemo2{}, omemo.ListedDevice{ID: bob.own.DeviceID})))
	replyIQ(t, peer, readIQ(t, d, `<items node="`+nsAxolotlDevices+`">`), "error", itemNotFound)

	devs, err := wait(t, ch)
	if err != nil {
		t.Fatal(err)
	}
	i := slices.IndexFunc(devs, func(dv Device) bool { return dv.ID == bob.own.DeviceID })
	if i < 0 || !devs[i].Active || devs[i].Trust != TrustVerified {
		t.Fatalf("devices %+v, want bob's device active and verified", devs)
	}
}

func TestOMEMO_VerifyFingerprint_PinnedNotListedNoTarget(t *testing.T) {
	t.Parallel()
	n := newOMEMONet()
	c, _ := handlerClient(t)
	addToNet(t, n, c)
	bob, _ := n.add(t, omemoBob, nil, 0)

	if _, err := c.VerifyFingerprint(omemoBob, 99, fingerprint(t, bob)); err != nil {
		t.Fatal(err)
	}
	before := n.fetches
	out, err := encryptTo(t, c.omemo, omemoBob)
	if !errors.Is(err, ErrNoDevice) {
		t.Fatalf("encrypt err = %v, want ErrNoDevice", err)
	}
	if out.hasKey(omemo.NS, omemoBob, 99) || out.hasKey(omemo.AxolotlNS, omemoBob, 99) {
		t.Fatal("pinned, unlisted device got a key")
	}
	if n.fetches != before {
		t.Fatalf("fetches = %d, want %d (no bundle fetch for an inactive device)", n.fetches, before)
	}
}

func TestOMEMO_VerifyFingerprint_PinMatchOnBundle(t *testing.T) {
	eachVersion(t, func(t *testing.T, v Version) {
		n := newOMEMONet()
		c, _ := handlerClient(t)
		addToNet(t, n, c)
		bob, _ := n.add(t, omemoBob, nil, 0)
		c.omemo.trustHook = func(d Device) Trust { t.Fatalf("trust hook asked for device %d", d.ID); return TrustUndecided }

		if verifiedNow, err := c.VerifyFingerprint(omemoBob, bob.own.DeviceID, fingerprint(t, bob)); err != nil || verifiedNow {
			t.Fatalf("VerifyFingerprint = %v, %v, want false, nil", verifiedNow, err)
		}
		list(t, c.omemo, v, bob)

		out, err := encryptTo(t, c.omemo, omemoBob)
		if err != nil {
			t.Fatalf("encrypt: %v", err)
		}
		if !out.hasKey(nsOf(v), omemoBob, bob.own.DeviceID) {
			t.Fatalf("no key for bob's device in %s", nsOf(v))
		}
		ik, err := omemo.CurveIdentity(bob.own.IK.Public())
		if err != nil {
			t.Fatal(err)
		}
		tr, err := c.omemo.st.trust(omemoBob, ik)
		if err != nil {
			t.Fatal(err)
		}
		if tr != trustVerified {
			t.Fatalf("trust = %v, want verified", tr)
		}
	})
}

func TestOMEMO_VerifyFingerprint_PinMismatchOnBundle(t *testing.T) {
	eachVersion(t, func(t *testing.T, v Version) {
		n := newOMEMONet()
		c, ch := handlerClient(t)
		addToNet(t, n, c)
		bob, _ := n.add(t, omemoBob, nil, 0)
		carol, _ := n.add(t, "carol@example.net", nil, 0)
		var asked bool
		c.omemo.trustHook = func(Device) Trust { asked = true; return TrustTrusted }

		if verifiedNow, err := c.VerifyFingerprint(omemoBob, bob.own.DeviceID, fingerprint(t, carol)); err != nil || verifiedNow {
			t.Fatalf("VerifyFingerprint = %v, %v, want false, nil", verifiedNow, err)
		}
		waitEvent(t, ch)
		list(t, c.omemo, v, bob)

		if _, err := encryptTo(t, c.omemo, omemoBob); !errors.Is(err, ErrNoDevice) {
			t.Fatalf("encrypt err = %v, want ErrNoDevice", err)
		}
		if asked {
			t.Fatal("trust hook was asked for a device that failed a pin")
		}
		c.flushDevices()
		if e, ok := waitEvent(t, ch).(DevicesChanged); !ok {
			t.Fatalf("got %#v, want DevicesChanged", e)
		}
		want := KeyMismatch{JID: omemoBob, Device: bob.own.DeviceID}
		if e := waitEvent(t, ch); !reflect.DeepEqual(e, want) {
			t.Fatalf("got %+v, want %+v", e, want)
		}
		pd, err := c.KnownDevices(omemoBob)
		if err != nil || len(pd) != 1 || pd[0].Trust != TrustUndecided {
			t.Fatalf("known devices = %+v, %v, want trust undecided", pd, err)
		}

		if _, err := encryptTo(t, c.omemo, omemoBob); !errors.Is(err, ErrNoDevice) {
			t.Fatalf("second encrypt err = %v, want ErrNoDevice", err)
		}
		if asked {
			t.Fatal("trust hook was asked on a second send")
		}

		if err := c.SetTrust(omemoBob, bob.own.DeviceID, TrustTrusted); err != nil {
			t.Fatal(err)
		}
		noKeyMismatch(t, ch)
		out, err := encryptTo(t, c.omemo, omemoBob)
		if err != nil {
			t.Fatalf("encrypt after SetTrust: %v", err)
		}
		if !out.hasKey(nsOf(v), omemoBob, bob.own.DeviceID) {
			t.Fatal("no key for bob's device after SetTrust")
		}
	})
}

func TestOMEMO_VerifyFingerprint_PinMatchOnKeyExchange(t *testing.T) {
	eachVersion(t, func(t *testing.T, v Version) {
		r := newRecvTest(t, v, nil)
		if _, err := r.c.VerifyFingerprint(omemoBob, r.bob.own.DeviceID, fingerprint(t, r.bob)); err != nil {
			t.Fatal(err)
		}
		feed(t, r.c, r.stanza(t, "m1", []byte(omemoTestBody)))
		got, ok := nextMsg(t, r.ch).(MessageReceived)
		if !ok || got.Trust != TrustVerified {
			t.Fatalf("got %#v, want MessageReceived with Trust verified", got)
		}
		noKeyMismatch(t, r.ch)
	})
}

func TestOMEMO_VerifyFingerprint_PinMismatchOnKeyExchange(t *testing.T) {
	eachVersion(t, func(t *testing.T, v Version) {
		r := newRecvTest(t, v, nil)
		wrong := fingerprint(t, r.c.omemo)
		if _, err := r.c.VerifyFingerprint(omemoBob, r.bob.own.DeviceID, wrong); err != nil {
			t.Fatal(err)
		}
		feed(t, r.c, r.stanza(t, "m1", []byte(omemoTestBody)))
		got, ok := nextMsg(t, r.ch).(MessageReceived)
		if !ok || got.Trust != TrustUndecided {
			t.Fatalf("got %#v, want MessageReceived with Trust undecided", got)
		}
		if e, ok := waitEvent(t, r.ch).(DevicesChanged); !ok {
			t.Fatalf("got %#v, want DevicesChanged", e)
		}
		want := KeyMismatch{JID: omemoBob, Device: r.bob.own.DeviceID}
		if e := waitEvent(t, r.ch); !reflect.DeepEqual(e, want) {
			t.Fatalf("got %+v, want %+v", e, want)
		}
	})
}

func TestOMEMO_SetTrust_PinOnlyUntrusted(t *testing.T) {
	eachVersion(t, func(t *testing.T, v Version) {
		n := newOMEMONet()
		c, _ := handlerClient(t)
		addToNet(t, n, c)
		bob, _ := n.add(t, omemoBob, nil, 0)
		c.omemo.trustHook = func(d Device) Trust { t.Fatalf("trust hook asked for device %d", d.ID); return TrustUndecided }

		if _, err := c.VerifyFingerprint(omemoBob, bob.own.DeviceID, fingerprint(t, bob)); err != nil {
			t.Fatal(err)
		}
		if err := c.SetTrust(omemoBob, bob.own.DeviceID, TrustUntrusted); err != nil {
			t.Fatal(err)
		}
		list(t, c.omemo, v, bob)

		if _, err := encryptTo(t, c.omemo, omemoBob); !errors.Is(err, ErrNoDevice) {
			t.Fatalf("encrypt err = %v, want ErrNoDevice", err)
		}
		ik, err := omemo.CurveIdentity(bob.own.IK.Public())
		if err != nil {
			t.Fatal(err)
		}
		tr, err := c.omemo.st.trust(omemoBob, ik)
		if err != nil {
			t.Fatal(err)
		}
		if tr != trustUntrusted {
			t.Fatalf("trust = %v, want untrusted", tr)
		}
	})
}

func TestOMEMO_SetTrust_PinOnlyUndecided(t *testing.T) {
	eachVersion(t, func(t *testing.T, v Version) {
		n := newOMEMONet()
		c, _ := handlerClient(t)
		addToNet(t, n, c)
		bob, _ := n.add(t, omemoBob, nil, 0)
		asked := false
		c.omemo.trustHook = func(Device) Trust { asked = true; return TrustUndecided }

		if _, err := c.VerifyFingerprint(omemoBob, bob.own.DeviceID, fingerprint(t, bob)); err != nil {
			t.Fatal(err)
		}
		if err := c.SetTrust(omemoBob, bob.own.DeviceID, TrustUndecided); err != nil {
			t.Fatal(err)
		}
		list(t, c.omemo, v, bob)

		if _, err := encryptTo(t, c.omemo, omemoBob); !errors.Is(err, ErrNoDevice) {
			t.Fatalf("encrypt err = %v, want ErrNoDevice", err)
		}
		if !asked {
			t.Fatal("trust hook not asked for the fresh key")
		}
	})
}

func TestOMEMO_SetTrust_PinOnlyUntrustedThenMismatch(t *testing.T) {
	eachVersion(t, func(t *testing.T, v Version) {
		n := newOMEMONet()
		c, ch := handlerClient(t)
		addToNet(t, n, c)
		bob, _ := n.add(t, omemoBob, nil, 0)
		carol, _ := n.add(t, "carol@example.net", nil, 0)
		var asked bool
		c.omemo.trustHook = func(Device) Trust { asked = true; return TrustTrusted }

		if _, err := c.VerifyFingerprint(omemoBob, bob.own.DeviceID, fingerprint(t, carol)); err != nil {
			t.Fatal(err)
		}
		waitEvent(t, ch)
		if err := c.SetTrust(omemoBob, bob.own.DeviceID, TrustUntrusted); err != nil {
			t.Fatal(err)
		}
		waitEvent(t, ch)
		list(t, c.omemo, v, bob)

		if _, err := encryptTo(t, c.omemo, omemoBob); !errors.Is(err, ErrNoDevice) {
			t.Fatalf("encrypt err = %v, want ErrNoDevice", err)
		}
		if asked {
			t.Fatal("trust hook was asked for a device that failed a pin")
		}
		c.flushDevices()
		if e, ok := waitEvent(t, ch).(DevicesChanged); !ok {
			t.Fatalf("got %#v, want DevicesChanged", e)
		}
		want := KeyMismatch{JID: omemoBob, Device: bob.own.DeviceID}
		if e := waitEvent(t, ch); !reflect.DeepEqual(e, want) {
			t.Fatalf("got %+v, want %+v", e, want)
		}
		ik, err := omemo.CurveIdentity(bob.own.IK.Public())
		if err != nil {
			t.Fatal(err)
		}
		tr, err := c.omemo.st.trust(omemoBob, ik)
		if err != nil {
			t.Fatal(err)
		}
		if tr != trustHeld {
			t.Fatalf("trust = %v, want held", tr)
		}
	})
}

func TestOMEMO_SetTrust_PinOnlyUntrustedKnownDevices(t *testing.T) {
	t.Parallel()
	c, _ := handlerClient(t)
	fpIn := strings.Repeat("ab", 32)
	key, ok := parseFingerprint(fpIn)
	if !ok {
		t.Fatal("bad test fingerprint")
	}
	fp, err := omemo.Fingerprint(key)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.VerifyFingerprint(omemoBob, 1, fpIn); err != nil {
		t.Fatal(err)
	}
	if err := c.SetTrust(omemoBob, 1, TrustUntrusted); err != nil {
		t.Fatal(err)
	}
	known, err := c.KnownDevices(omemoBob)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, d := range known {
		if d.ID == 1 {
			found = true
			if d.Trust != TrustUntrusted || d.Fingerprint != fp {
				t.Fatalf("device 1 = %+v, want untrusted with fingerprint %q", d, fp)
			}
		}
	}
	if !found {
		t.Fatalf("KnownDevices = %+v, want device 1", known)
	}
	if err := c.SetTrust(omemoBob, 1, TrustTrusted); err != nil {
		t.Fatalf("second SetTrust: %v", err)
	}
}

func TestOMEMO_SetTrust_PinOnlyUndecidedKeepsHeld(t *testing.T) {
	t.Parallel()
	c, _ := handlerClient(t)
	st := c.omemo.st
	k := bytes.Repeat([]byte{7}, 32)
	x := bytes.Repeat([]byte{9}, 32)
	if _, err := st.pin(omemoBob, 2, x); err != nil {
		t.Fatal(err)
	}
	if _, mismatch, err := st.setIK(omemoBob, 2, k); err != nil || !mismatch {
		t.Fatalf("setIK(2) = %v, %v, want a mismatch", mismatch, err)
	}
	if tr, err := st.trust(omemoBob, k); err != nil || tr != trustHeld {
		t.Fatalf("setup: trust of k = %v, %v, want held", tr, err)
	}
	fp, err := omemo.Fingerprint(k)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.VerifyFingerprint(omemoBob, 1, fp); err != nil {
		t.Fatal(err)
	}
	if err := c.SetTrust(omemoBob, 1, TrustUndecided); err != nil {
		t.Fatal(err)
	}
	if tr, err := st.trust(omemoBob, k); err != nil || tr != trustHeld {
		t.Fatalf("trust of k after SetTrust(undecided) on device 1 = %v, %v, want held", tr, err)
	}
}

func TestOMEMO_SetTrust_PinMatchOnHeldKey(t *testing.T) {
	t.Parallel()
	c, _ := handlerClient(t)
	st := c.omemo.st
	k := bytes.Repeat([]byte{7}, 32)
	x := bytes.Repeat([]byte{9}, 32)
	if _, err := st.pin(omemoBob, 2, x); err != nil {
		t.Fatal(err)
	}
	if _, _, err := st.setIK(omemoBob, 2, k); err != nil {
		t.Fatal(err)
	}
	fp, err := omemo.Fingerprint(k)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.VerifyFingerprint(omemoBob, 1, fp); err != nil {
		t.Fatal(err)
	}
	if _, mismatch, err := st.setIK(omemoBob, 1, k); err != nil || mismatch {
		t.Fatalf("setIK(1) = %v, %v, want a match", mismatch, err)
	}
	if tr, err := st.trust(omemoBob, k); err != nil || tr != trustVerified {
		t.Fatalf("trust of k after a pin match = %v, %v, want verified", tr, err)
	}
}

func TestOMEMO_SetTrust_PinMatchOnTrustedKey(t *testing.T) {
	t.Parallel()
	c, _ := handlerClient(t)
	st := c.omemo.st
	k := bytes.Repeat([]byte{7}, 32)
	if _, _, err := st.setIK(omemoBob, 2, k); err != nil {
		t.Fatal(err)
	}
	if err := st.setTrust(omemoBob, 2, trustTrusted); err != nil {
		t.Fatal(err)
	}
	fp, err := omemo.Fingerprint(k)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.VerifyFingerprint(omemoBob, 1, fp); err != nil {
		t.Fatal(err)
	}
	if _, _, err := st.setIK(omemoBob, 1, k); err != nil {
		t.Fatal(err)
	}
	if tr, err := st.trust(omemoBob, k); err != nil || tr != trustVerified {
		t.Fatalf("trust of k after a pin match = %v, %v, want verified", tr, err)
	}
}
