// SPDX-License-Identifier: AGPL-3.0-only

package mobile

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/confund0/siproxygo-lib"
)

func newFilesTestClient(t *testing.T) (*Client, *fakeListener) {
	t.Helper()
	l := &fakeListener{}
	raw := `{"jid":"a@b","password":"p","storePath":"s","storeKey":"` + validKey() + `"}`
	c, err := NewClient(raw, l)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	return c, l
}

func TestUploadService_NotConnected(t *testing.T) {
	c, l := newFilesTestClient(t)
	c.UploadService()
	waitResult(t, l)
	e := lastResult(t, l)
	if e.Error == nil || e.Error.Code != "notConnected" {
		t.Fatalf("Error = %v, want code notConnected", e.Error)
	}
}

func TestUploadFile_BadPath(t *testing.T) {
	c, l := newFilesTestClient(t)
	c.UploadFile(filepath.Join(t.TempDir(), "does-not-exist"), "a.bin", "", false)
	waitResult(t, l)
	e := lastResult(t, l)
	if e.Error == nil || e.Error.Code != "invalidArgument" {
		t.Fatalf("Error = %v, want code invalidArgument", e.Error)
	}
}

func TestUploadFile_NotConnected(t *testing.T) {
	c, l := newFilesTestClient(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "a.bin")
	if err := os.WriteFile(path, []byte("hi"), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	c.UploadFile(path, "a.bin", "", false)
	waitResult(t, l)
	e := lastResult(t, l)
	if e.Error == nil || e.Error.Code != "notConnected" {
		t.Fatalf("Error = %v, want code notConnected", e.Error)
	}
}

func TestDownload_BadJSON(t *testing.T) {
	c, l := newFilesTestClient(t)
	c.Download("{bad", filepath.Join(t.TempDir(), "out.bin"), 0)
	waitResult(t, l)
	e := lastResult(t, l)
	if e.Error == nil || e.Error.Code != "invalidArgument" {
		t.Fatalf("Error = %v, want code invalidArgument", e.Error)
	}
}

func TestDownload_NotConnected_NoPartFile(t *testing.T) {
	c, l := newFilesTestClient(t)
	dest := filepath.Join(t.TempDir(), "out.bin")
	c.Download(`{"name":"a.bin","urls":["https://example.net/a.bin"]}`, dest, 0)
	waitResult(t, l)
	e := lastResult(t, l)
	if e.Error == nil || e.Error.Code != "notConnected" {
		t.Fatalf("Error = %v, want code notConnected", e.Error)
	}
	if _, err := os.Stat(dest + ".part"); !os.IsNotExist(err) {
		t.Fatalf(".part file stat = %v, want not exist", err)
	}
}

func TestCancel_UnknownReqID(t *testing.T) {
	c, _ := newFilesTestClient(t)
	c.Cancel("does-not-exist")
}

func TestSharedFileJSON_RoundTrip(t *testing.T) {
	in := sharedFileEvent{
		ID: "fs1", Disposition: "inline", Name: "a.jpg", MediaType: "image/jpeg",
		Size: 42, Width: 10, Height: 20, LengthMillis: 1500,
		Hashes: map[string][]byte{"sha-256": {1, 2, 3}},
		URLs:   []string{"https://example.net/a.jpg"},
	}
	sf := sharedFileFromJSON(in)
	out := sharedFileToJSON(sf)
	b, err := json.Marshal(out)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var got sharedFileEvent
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatalf("unmarshal %s: %v", b, err)
	}
	if !reflect.DeepEqual(got, in) {
		t.Fatalf("got %+v, want %+v", got, in)
	}
	if sf.Length != 1500*time.Millisecond {
		t.Fatalf("Length = %v, want 1500ms", sf.Length)
	}
}

func TestProgressTracker_Throttle(t *testing.T) {
	l := &fakeListener{}
	_, watch := newStallWatch()
	defer watch.stop()
	p := newProgressTracker(l, "req1", 100, watch)
	p.add(10)
	p.add(10)
	p.add(10)
	l.mu.Lock()
	n := len(l.events)
	l.mu.Unlock()
	if n != 1 {
		t.Fatalf("progress events after 3 quick adds = %d, want 1", n)
	}
	time.Sleep(progressThrottle + 10*time.Millisecond)
	p.add(10)
	l.mu.Lock()
	n = len(l.events)
	l.mu.Unlock()
	if n != 2 {
		t.Fatalf("progress events after throttle elapsed = %d, want 2", n)
	}
	p.final()
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.events) != 3 {
		t.Fatalf("progress events after final = %d, want 3", len(l.events))
	}
	last := l.events[len(l.events)-1]
	if last.kind != "progress" {
		t.Fatalf("kind = %q, want progress", last.kind)
	}
	var e progressEvent
	if err := json.Unmarshal([]byte(last.json), &e); err != nil {
		t.Fatalf("unmarshal %s: %v", last.json, err)
	}
	if e.ReqID != "req1" || e.Done != 40 || e.Total != 100 {
		t.Fatalf("got %+v", e)
	}
}

func fakeCore(t *testing.T) *bisat.Client {
	t.Helper()
	return fakeCoreHTTP(t, nil)
}

func fakeCoreHTTP(t *testing.T, httpClient *http.Client) *bisat.Client {
	t.Helper()
	core, err := bisat.New(bisat.Config{
		JID: "a@b", Password: "p", Store: bisat.NewMemStore(), StoreKey: make([]byte, 32),
		HTTPClient: httpClient,
	})
	if err != nil {
		t.Fatalf("bisat.New: %v", err)
	}
	return core
}

func withTransferStallTimeout(t *testing.T, d time.Duration) {
	t.Helper()
	old := transferStallTimeout
	transferStallTimeout = d
	t.Cleanup(func() { transferStallTimeout = old })
}

func TestStallWatch_ProgressKeepsAlive(t *testing.T) {
	withTransferStallTimeout(t, 30*time.Millisecond)
	ctx, watch := newStallWatch()
	defer watch.stop()
	deadline := time.Now().Add(200 * time.Millisecond)
	for time.Now().Before(deadline) {
		watch.reset()
		time.Sleep(10 * time.Millisecond)
	}
	if err := ctx.Err(); err != nil {
		t.Fatalf("ctx.Err() = %v, want nil (progress kept it alive)", err)
	}
}

func TestStallWatch_NoProgressCancels(t *testing.T) {
	withTransferStallTimeout(t, 20*time.Millisecond)
	ctx, watch := newStallWatch()
	defer watch.stop()
	select {
	case <-ctx.Done():
	case <-time.After(500 * time.Millisecond):
		t.Fatal("ctx not canceled after stall timeout")
	}
	if !watch.stalled.Load() {
		t.Fatal("stalled = false, want true")
	}
	if !errors.Is(ctx.Err(), context.Canceled) {
		t.Fatalf("ctx.Err() = %v, want context.Canceled", ctx.Err())
	}
}

func TestStartCancelable_Cancel(t *testing.T) {
	c, l := newFilesTestClient(t)
	c.mu.Lock()
	c.core = fakeCore(t)
	c.mu.Unlock()
	id := "req-cancel"
	ctx, watch := newStallWatch()
	go c.startCancelable(id, "UploadFile", ctx, watch.stop, func() {}, func(ctx context.Context, core *bisat.Client) (any, error) {
		<-ctx.Done()
		if watch.stalled.Load() {
			return nil, errTransferStalled
		}
		return nil, ctx.Err()
	})
	time.Sleep(20 * time.Millisecond)
	c.Cancel(id)
	waitResult(t, l)
	e := lastResult(t, l)
	if e.Error == nil || e.Error.Code != "canceled" {
		t.Fatalf("Error = %v, want code canceled", e.Error)
	}
}

func TestStartCancelable_NotConnected_RunsCleanup(t *testing.T) {
	c, l := newFilesTestClient(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "a.bin")
	f, err := os.Create(path)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	partPath := path + ".part"
	if err := os.WriteFile(partPath, []byte("x"), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	ctx, watch := newStallWatch()
	cleanup := func() {
		f.Close()
		os.Remove(partPath)
	}
	c.startCancelable("req-leak", "UploadFile", ctx, watch.stop, cleanup, func(ctx context.Context, core *bisat.Client) (any, error) {
		t.Fatal("fn ran though core == nil")
		return nil, nil
	})
	waitResult(t, l)
	e := lastResult(t, l)
	if e.Error == nil || e.Error.Code != "notConnected" {
		t.Fatalf("Error = %v, want code notConnected", e.Error)
	}
	if err := f.Close(); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("f.Close() = %v, want already closed (cleanup did not close it)", err)
	}
	if _, err := os.Stat(partPath); !os.IsNotExist(err) {
		t.Fatalf(".part file stat = %v, want not exist (cleanup did not remove it)", err)
	}
}

func TestStartCancelable_Stall(t *testing.T) {
	withTransferStallTimeout(t, 20*time.Millisecond)
	c, l := newFilesTestClient(t)
	c.mu.Lock()
	c.core = fakeCore(t)
	c.mu.Unlock()
	id := "req-stall"
	ctx, watch := newStallWatch()
	go c.startCancelable(id, "UploadFile", ctx, watch.stop, func() {}, func(ctx context.Context, core *bisat.Client) (any, error) {
		<-ctx.Done()
		if watch.stalled.Load() {
			return nil, errTransferStalled
		}
		return nil, ctx.Err()
	})
	waitResult(t, l)
	e := lastResult(t, l)
	if e.Error == nil || e.Error.Code != "net" {
		t.Fatalf("Error = %v, want code net", e.Error)
	}
}

func TestStop_OnlyOwnTransfers(t *testing.T) {
	c1, l1 := newFilesTestClient(t)
	c1.mu.Lock()
	c1.running = true
	c1.core = fakeCore(t)
	c1.mu.Unlock()
	c2, l2 := newFilesTestClient(t)
	c2.mu.Lock()
	c2.running = true
	c2.core = fakeCore(t)
	c2.mu.Unlock()

	run := func(c *Client, id string) (ctx context.Context, watch *stallWatch) {
		ctx, watch = newStallWatch()
		go c.startCancelable(id, "UploadFile", ctx, watch.stop, func() {}, func(ctx context.Context, core *bisat.Client) (any, error) {
			<-ctx.Done()
			return nil, ctx.Err()
		})
		return ctx, watch
	}
	ctx1, watch1 := run(c1, "req1")
	defer watch1.stop()
	ctx2, watch2 := run(c2, "req2")
	defer watch2.stop()
	time.Sleep(20 * time.Millisecond)

	c1.Stop()
	waitResult(t, l1)
	e1 := lastResult(t, l1)
	if e1.Error == nil || e1.Error.Code != "canceled" {
		t.Fatalf("c1 Error = %v, want code canceled", e1.Error)
	}
	if ctx1.Err() == nil {
		t.Fatal("c1's transfer ctx not canceled by its own Stop")
	}

	time.Sleep(50 * time.Millisecond)
	if ctx2.Err() != nil {
		t.Fatal("c2's transfer was canceled by c1.Stop")
	}
	l2.mu.Lock()
	n := len(l2.events)
	l2.mu.Unlock()
	if n != 0 {
		t.Fatalf("c2 got %d events, want 0 (its transfer still running)", n)
	}
	c2.Cancel("req2")
	waitResult(t, l2)
}

func TestDownload_UnderCapOK(t *testing.T) {
	data := []byte("hello download")
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write(data)
	}))
	defer srv.Close()
	c, l := newFilesTestClient(t)
	c.mu.Lock()
	c.core = fakeCoreHTTP(t, srv.Client())
	c.mu.Unlock()
	dest := filepath.Join(t.TempDir(), "out.bin")
	fileJSON, err := json.Marshal(sharedFileEvent{URLs: []string{srv.URL + "/f.bin"}, Size: int64(len(data))})
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	c.Download(string(fileJSON), dest, int64(len(data)+10))
	waitResult(t, l)
	e := lastResult(t, l)
	if e.Error != nil {
		t.Fatalf("Error = %v, want none", e.Error)
	}
	got, err := os.ReadFile(dest)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	if !reflect.DeepEqual(got, data) {
		t.Fatalf("got %q, want %q", got, data)
	}
}

func TestDownload_OverCap(t *testing.T) {
	data := []byte("hello download, this is more than the cap")
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write(data)
	}))
	defer srv.Close()
	c, l := newFilesTestClient(t)
	c.mu.Lock()
	c.core = fakeCoreHTTP(t, srv.Client())
	c.mu.Unlock()
	dest := filepath.Join(t.TempDir(), "out.bin")

	fileJSON, err := json.Marshal(sharedFileEvent{URLs: []string{srv.URL + "/f.bin"}})
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	c.Download(string(fileJSON), dest, 5)
	waitResult(t, l)
	e := lastResult(t, l)
	if e.Error == nil || e.Error.Code != "sizeOverMax" {
		t.Fatalf("Error = %v, want code sizeOverMax", e.Error)
	}
	if _, err := os.Stat(dest + ".part"); !os.IsNotExist(err) {
		t.Fatalf(".part file stat = %v, want not exist", err)
	}
	if _, err := os.Stat(dest); !os.IsNotExist(err) {
		t.Fatalf("dest file stat = %v, want not exist", err)
	}
}

func TestDownload_NoCap(t *testing.T) {
	data := []byte("hello download, well over any small cap")
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write(data)
	}))
	defer srv.Close()
	c, l := newFilesTestClient(t)
	c.mu.Lock()
	c.core = fakeCoreHTTP(t, srv.Client())
	c.mu.Unlock()
	dest := filepath.Join(t.TempDir(), "out.bin")
	fileJSON, err := json.Marshal(sharedFileEvent{URLs: []string{srv.URL + "/f.bin"}})
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	c.Download(string(fileJSON), dest, 0)
	waitResult(t, l)
	e := lastResult(t, l)
	if e.Error != nil {
		t.Fatalf("Error = %v, want none", e.Error)
	}
	got, err := os.ReadFile(dest)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	if !reflect.DeepEqual(got, data) {
		t.Fatalf("got %q, want %q", got, data)
	}
}

func TestDownload_KnownSizeOverCap_NoRequest(t *testing.T) {
	requested := false
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requested = true
		w.Write([]byte("hello"))
	}))
	defer srv.Close()
	c, l := newFilesTestClient(t)
	c.mu.Lock()
	c.core = fakeCoreHTTP(t, srv.Client())
	c.mu.Unlock()
	dest := filepath.Join(t.TempDir(), "out.bin")
	fileJSON, err := json.Marshal(sharedFileEvent{URLs: []string{srv.URL + "/f.bin"}, Size: 100})
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	c.Download(string(fileJSON), dest, 10)
	waitResult(t, l)
	e := lastResult(t, l)
	if e.Error == nil || e.Error.Code != "sizeOverMax" {
		t.Fatalf("Error = %v, want code sizeOverMax", e.Error)
	}
	if requested {
		t.Fatal("HTTP request made for a known size already over maxBytes")
	}
	if _, err := os.Stat(dest + ".part"); !os.IsNotExist(err) {
		t.Fatalf(".part file stat = %v, want not exist", err)
	}
}
