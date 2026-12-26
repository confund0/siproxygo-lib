// SPDX-License-Identifier: AGPL-3.0-only

package bisat

import (
	"context"
	"fmt"
	"sync"
	"time"
)

const (
	laneBacklog  = 1000
	laneSlow     = time.Second
	laneSlowCall = 50 * time.Millisecond
)

type lane struct {
	name     string
	c        *Client
	r        *router
	slowWait time.Duration
	idle     func()

	mu      sync.Mutex
	jobs    []laneJob
	running bool
	warned  bool
}

type laneJob struct {
	f  func()
	at time.Time
}

func (l *lane) push(f func()) {
	if l.r != nil {
		l.r.add()
	}
	l.mu.Lock()
	l.jobs = append(l.jobs, laneJob{f, time.Now()})
	n := len(l.jobs)
	warn := n >= laneBacklog && !l.warned
	l.warned = l.warned || warn
	start := !l.running
	l.running = true
	l.mu.Unlock()
	if warn {
		l.c.log.Warn("lane backlog", "event", "lane_backlog", "lane", l.name, "n", n)
	}
	if start {
		go l.run()
	}
}

func (l *lane) run() {
	for {
		l.mu.Lock()
		if len(l.jobs) == 0 {
			l.running, l.warned = false, false
			l.mu.Unlock()
			if l.idle != nil {
				l.idle()
			}
			return
		}
		j := l.jobs[0]
		l.jobs[0] = laneJob{}
		l.jobs = l.jobs[1:]
		l.mu.Unlock()
		l.do(j)
	}
}

func (l *lane) do(j laneJob) {
	start := time.Now()
	wait := start.Sub(j.at)
	defer func() {
		r := recover()
		run := time.Since(start)
		l.c.log.Debug("lane item", "event", "lane_item", "lane", l.name, "wait_ms", wait.Milliseconds(), "run_ms", run.Milliseconds())
		if l.slowWait > 0 && wait > l.slowWait || wait+run > laneSlow {
			l.c.log.Warn("lane item slow", "event", "lane_slow", "lane", l.name, "wait_ms", wait.Milliseconds(), "run_ms", run.Milliseconds())
		}
		if r != nil {
			err := fmt.Errorf("bisat: panic in lane %s: %v", l.name, r)
			l.c.log.Debug("panic recovered", "event", "panic", "lane", l.name, "err", err)
			go l.c.end(StateFailed, err)
		}
		if l.r != nil {
			l.r.done()
		}
	}()
	j.f()
}

func (l *lane) empty() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.jobs) == 0 && !l.running
}

func (l *lane) flush(ctx context.Context) error {
	done := make(chan struct{})
	l.push(func() { close(done) })
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func flushAll(ctx context.Context, lanes []*lane) error {

	done := make(chan struct{}, len(lanes))
	for _, l := range lanes {
		l.push(func() { done <- struct{}{} })
	}
	for range lanes {
		select {
		case <-done:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return nil
}

type router struct {
	c       *Client
	mu      sync.Mutex
	pending int
	idle    chan struct{}

	out      *lane
	iq       *lane
	presence *lane
	outbox   *lane
	pep      *lane
	call     *lane

	chatMu sync.Mutex
	chat   map[string]*lane
}

func newRouter(c *Client) *router {
	r := &router{c: c, idle: make(chan struct{})}
	close(r.idle)
	r.out = &lane{name: "out", c: c, r: r}
	r.iq = &lane{name: "iq", c: c, r: r}
	r.presence = &lane{name: "presence", c: c, r: r}
	r.outbox = &lane{name: "outbox", c: c, r: r}
	r.pep = &lane{name: "pep", c: c, r: r}
	r.call = &lane{name: "call", c: c, r: r, slowWait: laneSlowCall}
	r.chat = map[string]*lane{}
	return r
}

func (r *router) pushChat(key string, f func()) {
	r.chatMu.Lock()
	defer r.chatMu.Unlock()
	l := r.chat[key]
	if l == nil {
		l = &lane{name: "chat", c: r.c, r: r}
		l.idle = func() {
			r.chatMu.Lock()
			defer r.chatMu.Unlock()
			if r.chat[key] == l && l.empty() {
				delete(r.chat, key)
			}
		}
		r.chat[key] = l
	}
	l.push(f)
}

func (r *router) flushChat(ctx context.Context, keys map[string]bool) error {
	r.chatMu.Lock()
	var lanes []*lane
	for k := range keys {
		if l := r.chat[k]; l != nil {
			lanes = append(lanes, l)
		}
	}
	r.chatMu.Unlock()
	return flushAll(ctx, lanes)
}

func (r *router) add() {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.pending == 0 {
		r.idle = make(chan struct{})
	}
	r.pending++
}

func (r *router) done() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.pending--
	if r.pending == 0 {
		close(r.idle)
	}
}

func (r *router) wait(ctx context.Context) error {
	r.mu.Lock()
	idle := r.idle
	r.mu.Unlock()
	select {
	case <-idle:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
