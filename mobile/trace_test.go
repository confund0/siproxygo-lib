// SPDX-License-Identifier: AGPL-3.0-only

package mobile

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/confund0/siproxygo-lib"
)

func TestTraceWriter_WritesLines(t *testing.T) {
	path := filepath.Join(t.TempDir(), "trace.log")
	w, err := openTraceWriter(path, traceMaxSize, &fakeListener{})
	if err != nil {
		t.Fatalf("openTraceWriter: %v", err)
	}
	lines := []string{"{\"t\":1,\"dir\":\"out\",\"xml\":\"<a/>\"}\n", "{\"t\":2,\"dir\":\"in\",\"xml\":\"<b/>\"}\n"}
	for _, l := range lines {
		if _, err := w.Write([]byte(l)); err != nil {
			t.Fatalf("Write: %v", err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	if string(got) != strings.Join(lines, "") {
		t.Fatalf("file content = %q, want %q", got, strings.Join(lines, ""))
	}
}

func TestTraceWriter_AppendsAcrossOpens(t *testing.T) {
	path := filepath.Join(t.TempDir(), "trace.log")
	w1, err := openTraceWriter(path, traceMaxSize, &fakeListener{})
	if err != nil {
		t.Fatalf("openTraceWriter: %v", err)
	}
	w1.Write([]byte("one\n"))
	w1.Close()

	w2, err := openTraceWriter(path, traceMaxSize, &fakeListener{})
	if err != nil {
		t.Fatalf("openTraceWriter (2nd): %v", err)
	}
	w2.Write([]byte("two\n"))
	w2.Close()

	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	if string(got) != "one\ntwo\n" {
		t.Fatalf("file content = %q, want %q", got, "one\ntwo\n")
	}
}

func TestTraceWriter_RotatesAtMaxSize(t *testing.T) {
	path := filepath.Join(t.TempDir(), "trace.log")
	w, err := openTraceWriter(path, 10, &fakeListener{})
	if err != nil {
		t.Fatalf("openTraceWriter: %v", err)
	}
	w.Write([]byte("0123456789\n"))
	w.Write([]byte("second\n"))

	rotated, err := os.ReadFile(path + ".1")
	if err != nil {
		t.Fatalf("ReadFile .1: %v", err)
	}
	if string(rotated) != "0123456789\n" {
		t.Fatalf(".1 content = %q, want %q", rotated, "0123456789\n")
	}
	cur, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile current: %v", err)
	}
	if string(cur) != "second\n" {
		t.Fatalf("current content = %q, want %q", cur, "second\n")
	}

	w.Write([]byte("0123456789\n"))
	w.Write([]byte("third\n"))
	rotated2, err := os.ReadFile(path + ".1")
	if err != nil {
		t.Fatalf("ReadFile .1 (2nd): %v", err)
	}
	if string(rotated2) != "second\n0123456789\n" {
		t.Fatalf(".1 content (2nd) = %q, want %q", rotated2, "second\n0123456789\n")
	}
	w.Close()
}

func TestTraceWriter_GroupReadable(t *testing.T) {
	path := filepath.Join(t.TempDir(), "trace.log")
	w, err := openTraceWriter(path, 10, &fakeListener{})
	if err != nil {
		t.Fatalf("openTraceWriter: %v", err)
	}
	defer w.Close()
	wantGroupRead := func(when string) {
		t.Helper()
		fi, err := os.Stat(path)
		if err != nil {
			t.Fatalf("Stat %s: %v", when, err)
		}
		if fi.Mode().Perm()&0o040 == 0 {
			t.Fatalf("mode %s = %v, want group read", when, fi.Mode().Perm())
		}
	}
	wantGroupRead("after open")
	w.Write([]byte("0123456789\n"))
	wantGroupRead("after rotate")
}

func TestStart_StanzaTracePath_OpensFile(t *testing.T) {
	noDial := func(ctx context.Context, _ string) (net.Conn, error) {
		return nil, errors.New("test: no dial")
	}

	t.Run("on", func(t *testing.T) {
		tracePath := filepath.Join(t.TempDir(), "trace.log")
		cfgJSON := fmt.Sprintf(
			`{"jid":"alice@localhost/test","password":"p","storePath":%q,"storeKey":%q,"stanzaTracePath":%q}`,
			filepath.Join(t.TempDir(), "store.bolt"), validKey(), tracePath,
		)
		l := &fakeListener{}
		c, err := NewClient(cfgJSON, l)
		if err != nil {
			t.Fatalf("NewClient: %v", err)
		}
		c.testDial = noDial
		c.Start()
		waitTerminalState(t, l, 2*time.Second)

		c.mu.Lock()
		gotTrace := c.trace != nil
		c.mu.Unlock()
		if !gotTrace {
			t.Fatalf("c.trace is nil, want a traceWriter open")
		}
		if _, err := os.Stat(tracePath); err != nil {
			t.Fatalf("stat trace file: %v", err)
		}
		c.Stop()
	})

	t.Run("off", func(t *testing.T) {
		cfgJSON := fmt.Sprintf(
			`{"jid":"alice@localhost/test","password":"p","storePath":%q,"storeKey":%q}`,
			filepath.Join(t.TempDir(), "store.bolt"), validKey(),
		)
		l := &fakeListener{}
		c, err := NewClient(cfgJSON, l)
		if err != nil {
			t.Fatalf("NewClient: %v", err)
		}
		c.testDial = noDial
		c.Start()
		waitTerminalState(t, l, 2*time.Second)

		c.mu.Lock()
		gotTrace := c.trace != nil
		c.mu.Unlock()
		if gotTrace {
			t.Fatalf("c.trace is set, want nil with no stanzaTracePath")
		}
		c.Stop()
	})
}

func TestStart_StanzaTraceOpenFailure_RunsWithTraceOff(t *testing.T) {
	noDial := func(ctx context.Context, _ string) (net.Conn, error) {
		return nil, errors.New("test: no dial")
	}
	badPath := filepath.Join(t.TempDir(), "no-such-dir", "trace.log")
	cfgJSON := fmt.Sprintf(
		`{"jid":"alice@localhost/test","password":"p","storePath":%q,"storeKey":%q,"stanzaTracePath":%q}`,
		filepath.Join(t.TempDir(), "store.bolt"), validKey(), badPath,
	)
	l := &fakeListener{}
	c, err := NewClient(cfgJSON, l)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	c.testDial = noDial
	c.Start()
	waitTerminalState(t, l, 2*time.Second)

	c.mu.Lock()
	gotTrace := c.trace != nil
	c.mu.Unlock()
	if gotTrace {
		t.Fatalf("c.trace is set, want nil: the open failed")
	}

	l.mu.Lock()
	found := false
	for _, line := range l.logs {
		if strings.HasPrefix(line, "event=stanza_trace_open_failed") {
			found = true
			break
		}
	}
	l.mu.Unlock()
	if !found {
		t.Fatalf("no event=stanza_trace_open_failed log line, got %v", l.logs)
	}
	c.Stop()
}

func TestTraceWriter_CloseDuringConcurrentWrites_NoRace(t *testing.T) {
	path := filepath.Join(t.TempDir(), "trace.log")

	w, err := openTraceWriter(path, 64, &fakeListener{})
	if err != nil {
		t.Fatalf("openTraceWriter: %v", err)
	}

	start := make(chan struct{})
	writerDone := make(chan struct{})
	go func() {
		defer close(writerDone)
		<-start
		for i := 0; i < 2000; i++ {
			_, err := w.Write([]byte("0123456789abcdef\n"))
			if err != nil && err != errTraceClosed {
				t.Errorf("Write: unexpected error %v", err)
				return
			}
		}
	}()

	close(start)
	if err := w.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	<-writerDone
}

type gatingWriter struct {
	real    *traceWriter
	started chan struct{}
	release chan struct{}
	once    sync.Once
}

func (g *gatingWriter) Write(p []byte) (int, error) {
	g.once.Do(func() { close(g.started) })
	<-g.release
	return g.real.Write(p)
}

func TestCloseTrace_FlushesBeforeClosing(t *testing.T) {
	clientConn, serverConn := net.Pipe()
	go io.Copy(io.Discard, serverConn)

	path := filepath.Join(t.TempDir(), "trace.log")
	tw, err := openTraceWriter(path, traceMaxSize, &fakeListener{})
	if err != nil {
		t.Fatalf("openTraceWriter: %v", err)
	}
	gw := &gatingWriter{real: tw, started: make(chan struct{}), release: make(chan struct{})}

	core, err := bisat.New(bisat.Config{
		JID:         "alice@localhost/test",
		Password:    "p",
		Dial:        func(ctx context.Context, _ string) (net.Conn, error) { return clientConn, nil },
		StanzaTrace: gw,
	})
	if err != nil {
		t.Fatalf("bisat.New: %v", err)
	}
	defer core.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	go core.Connect(ctx)

	select {
	case <-gw.started:
	case <-time.After(2 * time.Second):
		t.Fatal("no trace write started: Connect never reached the stream-open write")
	}

	time.AfterFunc(50*time.Millisecond, func() { close(gw.release) })

	closeTrace(core, tw)

	data, rerr := os.ReadFile(path)
	if rerr != nil {
		t.Fatalf("ReadFile: %v", rerr)
	}
	if len(data) == 0 {
		t.Fatalf("trace file is empty: the queued line was lost (Close ran before FlushTrace)")
	}
}

func TestTraceWriter_RotateRenameFails_LogsAndCuts(t *testing.T) {
	path := filepath.Join(t.TempDir(), "trace.log")
	if err := os.Mkdir(path+".1", 0700); err != nil {
		t.Fatalf("Mkdir %s.1: %v", path, err)
	}
	if err := os.WriteFile(filepath.Join(path+".1", "x"), []byte("x"), 0600); err != nil {
		t.Fatalf("make %s.1 non-empty: %v", path, err)
	}

	l := &fakeListener{}
	w, err := openTraceWriter(path, 10, l)
	if err != nil {
		t.Fatalf("openTraceWriter: %v", err)
	}
	for i := 0; i < 5; i++ {
		if _, err := w.Write([]byte("0123456789\n")); err != nil {
			t.Fatalf("Write %d: %v", i, err)
		}
	}
	w.Close()

	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}

	if len(got) != 0 {
		t.Fatalf("file content = %q, want empty (cut at each failed rotate, never past maxSize)", got)
	}

	l.mu.Lock()
	n := 0
	for _, line := range l.logs {
		if strings.HasPrefix(line, "event=stanza_trace_rotate_failed") {
			n++
		}
	}
	l.mu.Unlock()
	if n != 5 {
		t.Fatalf("got %d event=stanza_trace_rotate_failed log lines, want 5 (one per failed rename): %v", n, l.logs)
	}
}

func TestTraceWriter_WriteWithNoFile_ReturnsError(t *testing.T) {
	w := &traceWriter{l: &fakeListener{}}
	n, err := w.Write([]byte("line\n"))
	if n != 0 || err == nil {
		t.Fatalf("Write with no file open: n=%d, err=%v, want n=0, a non-nil error", n, err)
	}
}
