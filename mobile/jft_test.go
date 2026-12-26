// SPDX-License-Identifier: AGPL-3.0-only

package mobile

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/confund0/siproxygo-lib"
)

func TestEncodeFileOffer(t *testing.T) {
	date, err := time.Parse(time.RFC3339, "2026-01-02T15:04:05Z")
	if err != nil {
		t.Fatal(err)
	}
	fo := bisat.FileOffer{
		SID: "sid1", From: "bob@localhost/phone", Name: "a.bin", Size: 1024,
		MediaType: "application/octet-stream", Desc: "a file", Date: date,
		Hashes: map[string][]byte{"sha-256": {1, 2, 3}},
	}
	kind, payload, ok := encodeFileOffer(fo)
	if !ok || kind != "fileOffer" {
		t.Fatalf("kind = %q, ok = %v, want fileOffer, true", kind, ok)
	}
	b, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var got fileOfferEvent
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatalf("unmarshal %s: %v", b, err)
	}
	if got.SID != fo.SID || got.From != fo.From || got.Name != fo.Name || got.Size != fo.Size ||
		got.MediaType != fo.MediaType || got.Desc != fo.Desc || got.DateMillis != date.UnixMilli() {
		t.Fatalf("got %+v", got)
	}
	wantB64 := base64.StdEncoding.EncodeToString([]byte{1, 2, 3})
	if !strings.Contains(string(b), `"hashes":{"sha-256":"`+wantB64+`"}`) {
		t.Fatalf("json %s missing base64 hashes", b)
	}

	_, payload2, ok := encodeFileOffer(bisat.FileOffer{SID: "sid2", Size: 1})
	if !ok {
		t.Fatal("ok = false")
	}
	if got2 := payload2.(fileOfferEvent); got2.DateMillis != 0 {
		t.Fatalf("DateMillis = %d, want 0 for a zero Date", got2.DateMillis)
	}
}

func TestEncodeFileOfferEnded(t *testing.T) {
	kind, payload, ok := encodeFileOfferEnded(bisat.FileOfferEnded{
		SID: "sid1", From: "bob@localhost/phone", Reason: bisat.ReasonCancel, Text: "gone",
	})
	if !ok || kind != "fileOfferEnded" {
		t.Fatalf("kind = %q, ok = %v, want fileOfferEnded, true", kind, ok)
	}
	got := payload.(fileOfferEndedEvent)
	if got.SID != "sid1" || got.From != "bob@localhost/phone" || got.Reason != "cancel" || got.Text != "gone" {
		t.Fatalf("got %+v", got)
	}
}

func TestMobile_FileOfferEncryptedJSON(t *testing.T) {
	fo := bisat.FileOffer{
		SID: "sid1", From: "bob@localhost/phone", Name: "a.bin", Size: 1024,
		Device: 7, Version: bisat.VersionAxolotl, Trust: bisat.TrustTrusted, Fingerprint: "ab",
	}
	_, payload, ok := encodeFileOffer(fo)
	if !ok {
		t.Fatal("ok = false")
	}
	b, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var got fileOfferEvent
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatalf("unmarshal %s: %v", b, err)
	}
	if got.Device != 7 || got.Version != uint8(bisat.VersionAxolotl) || got.Trust != int(bisat.TrustTrusted) || got.Fingerprint != "ab" {
		t.Fatalf("got %+v", got)
	}
	for _, want := range []string{`"device":7`, `"version":1`, fmt.Sprintf(`"trust":%d`, bisat.TrustTrusted), `"fingerprint":"ab"`} {
		if !strings.Contains(string(b), want) {
			t.Fatalf("json %s missing %s", b, want)
		}
	}

	_, plainPayload, ok := encodeFileOffer(bisat.FileOffer{SID: "sid2", Name: "b.bin", Size: 1})
	if !ok {
		t.Fatal("ok = false")
	}
	plainB, err := json.Marshal(plainPayload)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var plain fileOfferEvent
	if err := json.Unmarshal(plainB, &plain); err != nil {
		t.Fatalf("unmarshal %s: %v", plainB, err)
	}
	if plain.Device != 0 || plain.Version != 0 {
		t.Fatalf("got %+v, want device 0, version 0", plain)
	}
	if !strings.Contains(string(plainB), `"device":0`) || !strings.Contains(string(plainB), `"version":0`) {
		t.Fatalf("json %s, want device 0 and version 0 keys", plainB)
	}
	if strings.Contains(string(plainB), `"fingerprint"`) {
		t.Fatalf("json %s has a fingerprint key for a plain offer", plainB)
	}
}

func TestMobile_FileOfferEndedDecryptReason(t *testing.T) {
	_, payload, ok := encodeFileOfferEnded(bisat.FileOfferEnded{
		SID: "sid1", From: "bob@localhost/phone", Err: bisat.ErrNotForDevice,
	})
	if !ok {
		t.Fatal("ok = false")
	}
	got := payload.(fileOfferEndedEvent)
	if got.Reason != "notForDevice" {
		t.Fatalf("Reason = %q, want notForDevice", got.Reason)
	}

	_, payload2, ok := encodeFileOfferEnded(bisat.FileOfferEnded{
		SID: "sid2", From: "bob@localhost/phone", Err: errors.New("boom"),
	})
	if !ok {
		t.Fatal("ok = false")
	}
	got2 := payload2.(fileOfferEndedEvent)
	if got2.Reason != "failed" {
		t.Fatalf("Reason = %q, want failed", got2.Reason)
	}
}

func TestNewError_SeveralResources(t *testing.T) {
	ej := newError(&bisat.ResourcesError{JIDs: []string{"bob@localhost/a", "bob@localhost/b"}})
	if ej.Code != "severalResources" {
		t.Fatalf("Code = %q, want severalResources", ej.Code)
	}
	b, err := json.Marshal(ej)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if !strings.Contains(string(b), `"jids":["bob@localhost/a","bob@localhost/b"]`) {
		t.Fatalf("json %s missing jids", b)
	}

	b2, err := json.Marshal(newError(bisat.ErrNotFound))
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if strings.Contains(string(b2), `"jids"`) {
		t.Fatalf("json %s has a jids key, want none", b2)
	}
}

func TestNewError_TransferEnded(t *testing.T) {
	ej := newError(&bisat.TransferEndedError{Reason: bisat.ReasonDecline, Text: "no thanks", By: bisat.CallEndedByPeer})
	if ej.Code != "transferEnded" || ej.Condition != "decline" || ej.Text != "no thanks" || ej.By != "peer" {
		t.Fatalf("got %+v", ej)
	}
}

func TestSendFile_BadPath(t *testing.T) {
	c, l := newFilesTestClient(t)
	c.SendFile("bob@localhost", filepath.Join(t.TempDir(), "does-not-exist"), "a.bin", "", false)
	waitResult(t, l)
	e := lastResult(t, l)
	if e.Error == nil || e.Error.Code != "invalidArgument" {
		t.Fatalf("Error = %v, want code invalidArgument", e.Error)
	}
}

func TestSendFile_Directory(t *testing.T) {
	c, l := newFilesTestClient(t)
	c.SendFile("bob@localhost", t.TempDir(), "a.bin", "", false)
	waitResult(t, l)
	e := lastResult(t, l)
	if e.Error == nil || e.Error.Code != "invalidArgument" {
		t.Fatalf("Error = %v, want code invalidArgument", e.Error)
	}
}

func TestSendFile_NotConnected(t *testing.T) {
	c, l := newFilesTestClient(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "a.bin")
	if err := os.WriteFile(path, []byte("hi"), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	c.SendFile("bob@localhost", path, "a.bin", "", false)
	waitResult(t, l)
	e := lastResult(t, l)
	if e.Error == nil || e.Error.Code != "notConnected" {
		t.Fatalf("Error = %v, want code notConnected", e.Error)
	}
}

func TestAcceptFile_NotConnected_NoPartFile(t *testing.T) {
	c, l := newFilesTestClient(t)
	dest := filepath.Join(t.TempDir(), "out.bin")
	c.AcceptFile("sid1", dest, 0)
	waitResult(t, l)
	e := lastResult(t, l)
	if e.Error == nil || e.Error.Code != "notConnected" {
		t.Fatalf("Error = %v, want code notConnected", e.Error)
	}
	if _, err := os.Stat(dest + ".part"); !os.IsNotExist(err) {
		t.Fatalf(".part file stat = %v, want not exist", err)
	}
}

func TestAcceptFile_UnknownSID_NoPartFile(t *testing.T) {
	c, l := newFilesTestClient(t)
	c.mu.Lock()
	c.core = fakeCore(t)
	c.mu.Unlock()
	dest := filepath.Join(t.TempDir(), "out.bin")
	if err := os.WriteFile(dest+".part", []byte("first"), 0o600); err != nil {
		t.Fatal(err)
	}
	c.AcceptFile("no-such-sid", dest, 0)
	waitResult(t, l)
	e := lastResult(t, l)
	if e.Error == nil || e.Error.Code != "notFound" {
		t.Fatalf("Error = %v, want code notFound", e.Error)
	}
	if b, err := os.ReadFile(dest + ".part"); err != nil || string(b) != "first" {
		t.Fatalf(".part file = %q, %v, want the earlier \"first\"", b, err)
	}
}

func TestRejectFile_UnknownSID(t *testing.T) {
	c, l := newFilesTestClient(t)
	c.mu.Lock()
	c.core = fakeCore(t)
	c.mu.Unlock()
	c.RejectFile("no-such-sid", "")
	waitResult(t, l)
	e := lastResult(t, l)
	if e.Error == nil || e.Error.Code != "notFound" {
		t.Fatalf("Error = %v, want code notFound", e.Error)
	}
}

func TestRejectFile_BadReason(t *testing.T) {
	c, l := newFilesTestClient(t)
	c.mu.Lock()
	c.core = fakeCore(t)
	c.mu.Unlock()
	c.RejectFile("no-such-sid", "nope")
	waitResult(t, l)
	e := lastResult(t, l)
	if e.Error == nil || e.Error.Code != "invalidArgument" {
		t.Fatalf("Error = %v, want code invalidArgument", e.Error)
	}
}

func TestIdleStallWatch_ArmedByProgress(t *testing.T) {
	withTransferStallTimeout(t, 20*time.Millisecond)
	ctx, watch := newIdleStallWatch()
	defer watch.stop()
	select {
	case <-ctx.Done():
		t.Fatal("ctx done before any progress, want idle")
	case <-time.After(3 * 20 * time.Millisecond):
	}

	tracker := newProgressTracker(&fakeListener{}, "req1", 10, watch)
	tracker.add(1)
	select {
	case <-ctx.Done():
	case <-time.After(500 * time.Millisecond):
		t.Fatal("ctx not done after a progress step armed the watch")
	}
	if !watch.stalled.Load() {
		t.Fatal("stalled = false, want true")
	}
}

func TestStartCancelable_CancelKeepsValue(t *testing.T) {
	c, l := newFilesTestClient(t)
	c.mu.Lock()
	c.core = fakeCore(t)
	c.mu.Unlock()
	id := "req-cancel-value"
	ctx, watch := newStallWatch()
	c.startCancelable(id, "SendFile", ctx, watch.stop, func() {}, func(ctx context.Context, core *bisat.Client) (any, error) {
		<-ctx.Done()
		return sendFileResult{SID: "sid1", Bytes: 5}, ctx.Err()
	})
	c.Cancel(id)
	waitResult(t, l)
	e := lastResult(t, l)
	if e.Error == nil || e.Error.Code != "canceled" {
		t.Fatalf("Error = %v, want code canceled", e.Error)
	}
	val, ok := e.Value.(map[string]any)
	if !ok || val["sid"] != "sid1" {
		t.Fatalf("Value = %+v, want sid sid1", e.Value)
	}
}

func TestPartFile_NoWrite_NoFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "out.bin.part")
	p := &partFile{path: path}
	p.discard()
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf(".part file stat = %v, want not exist", err)
	}
	if err := p.commit(filepath.Join(dir, "out.bin")); err != nil {
		t.Fatalf("commit with no Write: %v", err)
	}
}

func TestPartFile_CreateError(t *testing.T) {
	p := &partFile{path: filepath.Join(t.TempDir(), "no-such-dir", "out.bin.part")}
	if _, err := p.Write([]byte("x")); !errors.Is(err, bisat.ErrInvalidArgument) {
		t.Fatalf("Write error = %v, want ErrInvalidArgument", err)
	}
}
