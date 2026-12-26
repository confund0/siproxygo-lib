// SPDX-License-Identifier: AGPL-3.0-only

package bisat

import (
	"context"
	"sync"
	"time"

	"github.com/confund0/siproxygo-lib/internal/stanzatrace"
	"github.com/confund0/siproxygo-lib/internal/xmpp"
)

type traceDir struct {
	c   *Client
	dir string
	mu  sync.Mutex
	f   stanzatrace.Framer
}

func (d *traceDir) Write(p []byte) (int, error) {
	t := time.Now()
	d.mu.Lock()
	defer d.mu.Unlock()
	d.f.Feed(p, func(k stanzatrace.Kind, raw []byte) {
		d.c.trace.push(func() { d.c.writeTrace(t, d.dir, k, raw) })
	})
	return len(p), nil
}

func (c *Client) traceCtx(ctx context.Context) context.Context {
	if c.trace == nil {
		return ctx
	}
	c.log.Debug("trace start", "event", "trace_start")
	return xmpp.WithTee(ctx, &traceDir{c: c, dir: "in"}, &traceDir{c: c, dir: "out"})
}

func (c *Client) FlushTrace(ctx context.Context) error {
	if c.trace == nil {
		return nil
	}
	return c.trace.flush(ctx)
}

func (c *Client) writeTrace(t time.Time, dir string, k stanzatrace.Kind, raw []byte) {
	if k == stanzatrace.Element {
		raw = stanzatrace.Redact(raw)
	}
	if _, err := c.traceW.Write(stanzatrace.Line(t, dir, raw)); err != nil {
		c.log.Debug("trace write failed", "event", "trace_write_failed", "dir", dir, "err", err)
	}
}
