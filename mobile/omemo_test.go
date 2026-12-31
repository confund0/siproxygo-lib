// SPDX-License-Identifier: AGPL-3.0-only

package mobile

import (
	"encoding/json"
	"math"
	"strings"
	"testing"
	"time"

	"github.com/confund0/siproxygo-lib"
)

func TestEncodeOMEMOEvent_Devices(t *testing.T) {
	kind, payload, ok := encodeOMEMOEvent(bisat.DevicesChanged{
		JID: "bob@localhost",
		Devices: []bisat.Device{
			{JID: "bob@localhost", ID: 7, Fingerprint: "abcd1234", Trust: bisat.TrustTrusted, Active: true},
			{JID: "bob@localhost", ID: 8, Fingerprint: "ef567890", Trust: bisat.TrustTrusted, Active: true, Label: "Phone"},
		},
	})
	if !ok || kind != "devices" {
		t.Fatalf("kind = %q, ok = %v, want devices, true", kind, ok)
	}
	b, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var got devicesEvent
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatalf("unmarshal %s: %v", b, err)
	}
	if got.JID != "bob@localhost" || len(got.Devices) != 2 ||
		got.Devices[0].ID != 7 || got.Devices[0].Fingerprint != "abcd1234" ||
		got.Devices[0].Trust != "trusted" || !got.Devices[0].Active {
		t.Fatalf("got %+v", got)
	}
	for _, key := range []string{`"jid"`, `"devices"`, `"id"`, `"fingerprint"`, `"trust"`, `"active"`} {
		if !strings.Contains(string(b), key) {
			t.Fatalf("json %s missing key %s", b, key)
		}
	}

	parts := strings.SplitN(string(b), `"id":8`, 2)
	if len(parts) != 2 || !strings.Contains(parts[1], `"label":"Phone"`) {
		t.Fatalf("json %s missing label for device 8", b)
	}
	if strings.Contains(parts[0], `"label"`) {
		t.Fatalf("json %s has a label key for device 7", b)
	}
}

func TestEncodeOMEMOEvent_DevicesLastSeen(t *testing.T) {
	_, payload, ok := encodeOMEMOEvent(bisat.DevicesChanged{
		JID: "bob@localhost",
		Devices: []bisat.Device{
			{JID: "bob@localhost", ID: 7, LastSeen: time.UnixMilli(1767225600123)},
			{JID: "bob@localhost", ID: 8},
		},
	})
	if !ok {
		t.Fatal("ok = false")
	}
	b, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	parts := strings.SplitN(string(b), `"id":8`, 2)
	if len(parts) != 2 {
		t.Fatalf("json %s missing device 8", b)
	}
	if !strings.Contains(parts[0], `"lastSeen":1767225600123`) {
		t.Fatalf("json %s missing lastSeen for device 7", b)
	}
	if strings.Contains(parts[1], `"lastSeen"`) {
		t.Fatalf("json %s has a lastSeen key for device 8 (never seen)", b)
	}
}

func TestEncodeOMEMOEvent_KeyMismatch(t *testing.T) {
	kind, payload, ok := encodeOMEMOEvent(bisat.KeyMismatch{JID: "bob@localhost", Device: 7})
	if !ok || kind != "keyMismatch" {
		t.Fatalf("kind = %q, ok = %v, want keyMismatch, true", kind, ok)
	}
	b, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var got keyMismatchEvent
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatalf("unmarshal %s: %v", b, err)
	}
	if got.JID != "bob@localhost" || got.Device != 7 {
		t.Fatalf("got %+v", got)
	}
}

func TestEncodeOMEMOEvent_Unhandled(t *testing.T) {
	_, _, ok := encodeOMEMOEvent(bisat.PresenceChanged{From: "bob@localhost"})
	if ok {
		t.Fatalf("encodeOMEMOEvent handled a PresenceChanged event")
	}
}

func newOMEMOTestClient(t *testing.T) (*Client, *fakeListener) {
	t.Helper()
	l := &fakeListener{}
	c, err := NewClient(`{"jid":"a@b","password":"p","storePath":"s","storeKey":"`+validKey()+`"}`, l)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	return c, l
}

func TestOwnFingerprint_NotConnected(t *testing.T) {
	c, _ := newOMEMOTestClient(t)
	if fp := c.OwnFingerprint(); fp != "" {
		t.Fatalf("OwnFingerprint = %q, want \"\"", fp)
	}
}

func TestOwnDeviceID_NotConnected(t *testing.T) {
	c, _ := newOMEMOTestClient(t)
	if id := c.OwnDeviceID(); id != 0 {
		t.Fatalf("OwnDeviceID = %d, want 0", id)
	}
}

func TestDevices_NotConnected(t *testing.T) {
	c, l := newOMEMOTestClient(t)
	id := c.Devices("bob@localhost")
	r := waitRosterResult(t, l, id, 2*time.Second)
	if r.Error == nil || r.Error.Code != "notConnected" {
		t.Fatalf("error = %v, want code notConnected", r.Error)
	}
}

func TestSetTrust_NotConnected(t *testing.T) {
	c, l := newOMEMOTestClient(t)
	id := c.SetTrust("bob@localhost", 7, "trusted")
	r := waitRosterResult(t, l, id, 2*time.Second)
	if r.Error == nil || r.Error.Code != "notConnected" {
		t.Fatalf("error = %v, want code notConnected", r.Error)
	}
}

func TestSetTrust_BadTrust(t *testing.T) {
	c, l := newOMEMOTestClient(t)
	id := c.SetTrust("bob@localhost", 7, "maybe")
	r := waitRosterResult(t, l, id, 2*time.Second)
	if r.Error == nil || r.Error.Code != "invalidArgument" {
		t.Fatalf("error = %v, want code invalidArgument", r.Error)
	}
}

func TestVerifyFingerprint_NotConnected(t *testing.T) {
	c, l := newOMEMOTestClient(t)
	id := c.VerifyFingerprint("bob@localhost", 7, strings.Repeat("ab", 32))
	r := waitRosterResult(t, l, id, 2*time.Second)
	if r.Error == nil || r.Error.Code != "notConnected" {
		t.Fatalf("error = %v, want code notConnected", r.Error)
	}
}

func TestVerifyFingerprint_BadDeviceID(t *testing.T) {
	c, l := newOMEMOTestClient(t)
	ids := []int{-1, 0}
	if big := int64(math.MaxInt32) + 1; math.MaxInt > math.MaxInt32 {
		ids = append(ids, int(big))
	}
	for _, d := range ids {
		id := c.VerifyFingerprint("bob@localhost", d, strings.Repeat("ab", 32))
		r := waitRosterResult(t, l, id, 2*time.Second)
		if r.Error == nil || r.Error.Code != "invalidArgument" {
			t.Fatalf("deviceID %d: error = %v, want code invalidArgument", d, r.Error)
		}
	}
}

func TestBTBV_PinCountsVerified(t *testing.T) {
	devs := []bisat.Device{{Trust: bisat.TrustVerified, Active: false}}
	if got := btbvTrust(devs); got != bisat.TrustUndecided {
		t.Fatalf("btbvTrust(%+v) = %v, want TrustUndecided", devs, got)
	}
}

func TestClearOtherDevices_NotConnected(t *testing.T) {
	c, l := newOMEMOTestClient(t)
	id := c.ClearOtherDevices()
	r := waitRosterResult(t, l, id, 2*time.Second)
	if r.Error == nil || r.Error.Code != "notConnected" {
		t.Fatalf("error = %v, want code notConnected", r.Error)
	}
}

func TestRemoveOwnDevice_NotConnected(t *testing.T) {
	c, l := newOMEMOTestClient(t)
	id := c.RemoveOwnDevice()
	r := waitRosterResult(t, l, id, 2*time.Second)
	if r.Error == nil || r.Error.Code != "notConnected" {
		t.Fatalf("error = %v, want code notConnected", r.Error)
	}
}

func TestSendEncrypted_NotConnected(t *testing.T) {
	c, l := newOMEMOTestClient(t)
	id := c.SendEncrypted("bob@localhost", "hi", "")
	r := waitRosterResult(t, l, id, 2*time.Second)
	if r.Error == nil || r.Error.Code != "notConnected" {
		t.Fatalf("error = %v, want code notConnected", r.Error)
	}
}

func TestSendEncrypted_BadOptionsJSON(t *testing.T) {
	c, l := newOMEMOTestClient(t)
	id := c.SendEncrypted("bob@localhost", "hi", "{not json")
	r := waitRosterResult(t, l, id, 2*time.Second)
	if r.Error == nil || r.Error.Code != "invalidArgument" {
		t.Fatalf("error = %v, want code invalidArgument", r.Error)
	}
}
