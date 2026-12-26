// SPDX-License-Identifier: AGPL-3.0-only

package bisat

import (
	"bytes"
	"context"
	"log/slog"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type logBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *logBuf) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *logBuf) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

func logClient(t *testing.T) (*Client, *logBuf) {
	t.Helper()
	buf := &logBuf{}
	cfg := testConfig()
	cfg.Logger = slog.New(slog.NewTextHandler(buf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	c, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return c, buf
}

func waitCtx(t *testing.T) context.Context {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	t.Cleanup(cancel)
	return ctx
}

func laneDrained(t *testing.T, l *lane) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := l.flush(ctx); err != nil {
		t.Fatalf("lane %s not drained within 5s", l.name)
	}
}

func TestRouter_PushNeverBlocks(t *testing.T) {
	c, _ := logClient(t)
	l := &lane{name: "test", c: c, r: c.r}
	release := make(chan struct{})
	l.push(func() { <-release })
	start := time.Now()
	for range 10000 {
		l.push(func() {})
	}
	if d := time.Since(start); d > 100*time.Millisecond {
		t.Errorf("10000 pushes took %v, want < 100ms", d)
	}
	close(release)
	if err := c.r.wait(waitCtx(t)); err != nil {
		t.Fatal(err)
	}
}

func TestRouter_OrderPerLane(t *testing.T) {
	t.Parallel()
	c, _ := logClient(t)
	var got []int
	for i := range 1000 {
		c.r.iq.push(func() { got = append(got, i) })
	}
	if err := c.r.wait(waitCtx(t)); err != nil {
		t.Fatal(err)
	}
	for i, v := range got {
		if v != i {
			t.Fatalf("job %d ran at %d", v, i)
		}
	}
	if len(got) != 1000 {
		t.Fatalf("%d jobs ran, want 1000", len(got))
	}
}

func TestRouter_SlowLaneDoesNotDelayOther(t *testing.T) {
	t.Parallel()
	c, buf := logClient(t)
	chat := &lane{name: "chat", c: c, r: c.r}
	call := &lane{name: "call", c: c, r: c.r, slowWait: laneSlowCall}
	chat.push(func() { time.Sleep(500 * time.Millisecond) })
	ran := make(chan time.Time, 1)
	pushed := time.Now()
	call.push(func() { ran <- time.Now() })
	select {
	case at := <-ran:
		if d := at.Sub(pushed); d > 50*time.Millisecond {
			t.Errorf("call job ran after %v, want < 50ms", d)
		}
	case <-time.After(time.Second):
		t.Fatal("call job did not run")
	}
	if err := c.r.wait(waitCtx(t)); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(buf.String(), "event=lane_slow lane=call") {
		t.Errorf("lane_slow for the call lane:\n%s", buf.String())
	}
}

func TestRouter_SlowItemWarns(t *testing.T) {
	t.Parallel()
	c, buf := logClient(t)
	l := &lane{name: "call", c: c, r: c.r, slowWait: 20 * time.Millisecond}
	l.push(func() { time.Sleep(50 * time.Millisecond) })
	l.push(func() {})
	if err := c.r.wait(waitCtx(t)); err != nil {
		t.Fatal(err)
	}
	log := buf.String()
	if n := strings.Count(log, "event=lane_slow lane=call"); n != 1 {
		t.Errorf("%d lane_slow lines, want 1:\n%s", n, log)
	}
	if n := strings.Count(log, "event=lane_item lane=call wait_ms="); n != 2 {
		t.Errorf("%d lane_item lines, want 2:\n%s", n, log)
	}
	if !strings.Contains(log, "run_ms=") {
		t.Errorf("no run_ms:\n%s", log)
	}
}

func TestRouter_BacklogWarnOnce(t *testing.T) {
	t.Parallel()
	c, buf := logClient(t)
	release := make(chan struct{})
	c.r.iq.push(func() { <-release })
	for range 1500 {
		c.r.iq.push(func() {})
	}
	close(release)
	if err := c.r.wait(waitCtx(t)); err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(buf.String(), "event=lane_backlog lane=iq n=1000"); n != 1 {
		t.Errorf("%d lane_backlog lines, want 1", n)
	}
	if n := strings.Count(buf.String(), "event=lane_backlog"); n != 1 {
		t.Errorf("%d lane_backlog lines, want 1", n)
	}
}

func TestRouter_PanicEndsClient(t *testing.T) {
	t.Parallel()
	c, ch := handlerClient(t)
	c.r.iq.push(func() { panic("boom") })
	if e := waitEvent(t, ch); e.(StateChanged).State != StateFailed {
		t.Fatalf("got %+v, want StateFailed", e)
	}
	ran := make(chan struct{})
	c.r.iq.push(func() { close(ran) })
	select {
	case <-ran:
	case <-time.After(5 * time.Second):
		t.Fatal("the job after the panic did not run")
	}
}

func TestRouter_FlushWaitsEarlierJobs(t *testing.T) {
	t.Parallel()
	c, _ := logClient(t)
	release := make(chan struct{})
	var done bool
	c.r.outbox.push(func() { <-release; done = true })
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if err := c.r.outbox.flush(ctx); err == nil {
		t.Fatal("flush returned before the earlier job ended")
	}
	close(release)
	if err := c.r.outbox.flush(waitCtx(t)); err != nil {
		t.Fatal(err)
	}
	if !done {
		t.Fatal("flush returned before the earlier job ran")
	}
}

func TestRouter_FlushAllNoLeak(t *testing.T) {
	t.Parallel()
	c, _ := logClient(t)
	release := make(chan struct{})
	defer close(release)
	c.r.outbox.push(func() { <-release })
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := flushAll(ctx, []*lane{c.r.outbox}); err == nil {
		t.Fatal("flushAll returned nil while the lane is blocked")
	}
	buf := make([]byte, 1<<20)
	if s := string(buf[:runtime.Stack(buf, true)]); strings.Contains(s, "flushAll.func") {
		t.Fatalf("a flushAll goroutine is left:\n%s", s)
	}
}

func TestRouter_WaitIdle(t *testing.T) {
	t.Parallel()
	c, _ := logClient(t)
	if err := c.r.wait(waitCtx(t)); err != nil {
		t.Fatalf("idle router: %v", err)
	}
	release := make(chan struct{})
	c.r.presence.push(func() { <-release })
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if err := c.r.wait(ctx); err == nil {
		t.Fatal("wait returned while a job runs")
	}
	close(release)
	if err := c.r.wait(waitCtx(t)); err != nil {
		t.Fatal(err)
	}
}

func chatGone(t *testing.T, r *router, key string) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(time.Millisecond) {
		r.chatMu.Lock()
		_, ok := r.chat[key]
		r.chatMu.Unlock()
		if !ok {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("chat lane %s still in the map after 5s", key)
		}
	}
}

func TestRouter_ChatLaneRemovedWhenEmpty(t *testing.T) {
	t.Parallel()
	c, _ := logClient(t)
	const key = "bob@example.net"
	ran := make(chan struct{})
	c.r.pushChat(key, func() { close(ran) })
	waitClosed(t, ran, "chat job")
	chatGone(t, c.r, key)

	const goroutines, per = 4, 250
	var got [goroutines][]int
	var running atomic.Int32
	var wg sync.WaitGroup
	for g := range goroutines {
		wg.Go(func() {
			for i := range per {
				c.r.pushChat(key, func() {
					if running.Add(1) != 1 {
						t.Error("two chat jobs of one key run at once")
					}
					got[g] = append(got[g], i)
					running.Add(-1)
				})
			}
		})
	}
	wg.Wait()
	if err := c.r.wait(waitCtx(t)); err != nil {
		t.Fatal(err)
	}
	for g := range goroutines {
		if len(got[g]) != per {
			t.Fatalf("goroutine %d: %d jobs ran, want %d", g, len(got[g]), per)
		}
		for i, v := range got[g] {
			if v != i {
				t.Fatalf("goroutine %d: job %d ran at %d", g, v, i)
			}
		}
	}
	chatGone(t, c.r, key)
}
