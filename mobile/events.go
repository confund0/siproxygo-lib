// SPDX-License-Identifier: AGPL-3.0-only

package mobile

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"time"

	"github.com/confund0/siproxygo-lib"
)

type encoder func(e bisat.Event) (kind string, payload any, ok bool)

var encoders []encoder

func emitEvent(l Listener, e bisat.Event) {
	for _, enc := range encoders {
		kind, payload, ok := enc(e)
		if !ok {
			continue
		}
		b, err := json.Marshal(payload)
		if err != nil {
			safeLog(l, fmt.Sprintf("level=ERROR event=encode_failed kind=%s err=%q", kind, err.Error()))
			return
		}
		safeEvent(l, kind, string(b))
		return
	}
	safeLog(l, fmt.Sprintf("level=DEBUG event=unhandled type=%T", e))
}

type resultEvent struct {
	ID    string     `json:"id"`
	Op    string     `json:"op"`
	Error *errorJSON `json:"error,omitempty"`
	Value any        `json:"value,omitempty"`
}

const callTimeout = 60 * time.Second

func (c *Client) do(op string, fn func(ctx context.Context, core *bisat.Client) (any, error)) string {
	id := newRequestID()
	c.mu.Lock()
	core := c.core
	gen := c.gen
	c.mu.Unlock()
	go func() {
		res := resultEvent{ID: id, Op: op}
		defer func() {
			if r := recover(); r != nil {
				res.Error = panicError(r)
				res.Value = nil
			}
			b, _ := json.Marshal(res)
			safeEvent(c.l, "result", string(b))
		}()
		if core == nil {
			res.Error = notConnectedError()
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), callTimeout)
		defer cancel()
		v, err := fn(ctx, core)
		if is, ok := v.(iceStore); ok {
			v = is.value
			if err == nil {
				c.mu.Lock()
				stale := c.gen != gen
				if !stale {
					if c.iceConfigs == nil {
						c.iceConfigs = map[string]*bisat.ICEConfig{}
					}
					c.iceConfigs[id] = is.cfg
				}
				c.mu.Unlock()
				if stale {

					is.cfg.Close()
					v, err = nil, bisat.ErrNotConnected
				}
			}
		}
		res.Value, res.Error = v, newError(err)
	}()
	return id
}

func newRequestID() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}
