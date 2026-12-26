// SPDX-License-Identifier: AGPL-3.0-only

package mobile

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/confund0/siproxygo-lib"
)

func (c *Client) cancelAllTransfers() {
	c.cancelMu.Lock()
	fns := make([]context.CancelFunc, 0, len(c.cancelFns))
	for _, fn := range c.cancelFns {
		fns = append(fns, fn)
	}
	c.cancelMu.Unlock()
	for _, fn := range fns {
		fn()
	}
}

var transferStallTimeout = 60 * time.Second

type stallWatch struct {
	cancel  context.CancelFunc
	timer   *time.Timer
	stalled atomic.Bool
}

func newStallWatch() (context.Context, *stallWatch) {
	ctx, cancel := context.WithCancel(context.Background())
	w := &stallWatch{cancel: cancel}
	w.timer = time.AfterFunc(transferStallTimeout, func() {
		w.stalled.Store(true)
		cancel()
	})
	return ctx, w
}

func newIdleStallWatch() (context.Context, *stallWatch) {
	ctx, w := newStallWatch()
	w.timer.Stop()
	return ctx, w
}

func (w *stallWatch) reset() {
	w.timer.Reset(transferStallTimeout)
}

func (w *stallWatch) stop() {
	w.timer.Stop()
	w.cancel()
}

var errTransferStalled = errors.New("bisat: transfer stalled, no progress")

var errSizeCap = errors.New("bisat: download: over max size")

type capWriter struct {
	w       io.Writer
	max     int64
	written int64
}

func (cw *capWriter) Write(b []byte) (int, error) {
	if cw.max > 0 && cw.written+int64(len(b)) > cw.max {
		return 0, errSizeCap
	}
	n, err := cw.w.Write(b)
	cw.written += int64(n)
	return n, err
}

func (c *Client) startCancelable(id, op string, ctx context.Context, stop, cleanup func(), fn func(ctx context.Context, core *bisat.Client) (any, error)) {
	c.mu.Lock()
	core := c.core
	c.mu.Unlock()
	res := resultEvent{ID: id, Op: op}
	if core == nil {
		cleanup()
		stop()
		res.Error = notConnectedError()
		b, _ := json.Marshal(res)
		safeEvent(c.l, "result", string(b))
		return
	}
	c.cancelMu.Lock()
	c.cancelFns[id] = stop
	c.cancelMu.Unlock()
	go func() {
		defer func() {
			c.cancelMu.Lock()
			delete(c.cancelFns, id)
			c.cancelMu.Unlock()
			stop()
			if r := recover(); r != nil {
				res.Error = panicError(r)
				res.Value = nil
			}
			b, _ := json.Marshal(res)
			safeEvent(c.l, "result", string(b))
		}()
		v, err := fn(ctx, core)
		switch {
		case err == nil:
			res.Value = v
		case errors.Is(err, context.Canceled):
			res.Value, res.Error = v, canceledError()
		case errors.Is(err, errSizeCap):
			res.Error = sizeOverMaxError()
		default:
			res.Value, res.Error = v, newError(err)
		}
	}()
}

func (c *Client) hasCore() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.core != nil
}

func (c *Client) Cancel(reqID string) {
	defer c.recoverPanic("Cancel")
	c.cancelMu.Lock()
	cancel := c.cancelFns[reqID]
	c.cancelMu.Unlock()
	if cancel != nil {
		cancel()
	}
}

type progressEvent struct {
	ReqID string `json:"reqId"`
	Done  int64  `json:"done"`
	Total int64  `json:"total"`
}

const progressThrottle = 250 * time.Millisecond

type progressTracker struct {
	l     Listener
	reqID string
	total int64
	stall *stallWatch

	mu   sync.Mutex
	done int64
	last time.Time
}

func newProgressTracker(l Listener, reqID string, total int64, stall *stallWatch) *progressTracker {
	return &progressTracker{l: l, reqID: reqID, total: total, stall: stall}
}

func (p *progressTracker) add(n int64) {
	if n > 0 {
		p.stall.reset()
	}
	p.mu.Lock()
	p.done += n
	now := time.Now()
	emit := now.Sub(p.last) >= progressThrottle
	if emit {
		p.last = now
	}
	done := p.done
	p.mu.Unlock()
	if emit {
		p.emit(done)
	}
}

func (p *progressTracker) bytes() int64 {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.done
}

func (p *progressTracker) final() {
	p.mu.Lock()
	done := p.done
	p.mu.Unlock()
	p.emit(done)
}

func (p *progressTracker) emit(done int64) {
	b, err := json.Marshal(progressEvent{ReqID: p.reqID, Done: done, Total: p.total})
	if err != nil {
		return
	}
	safeEvent(p.l, "progress", string(b))
}

type progressReader struct {
	r io.Reader
	p *progressTracker
}

func (pr progressReader) Read(b []byte) (int, error) {
	n, err := pr.r.Read(b)
	if n > 0 {
		pr.p.add(int64(n))
	}
	return n, err
}

type progressWriter struct {
	w io.Writer
	p *progressTracker
}

func (pw progressWriter) Write(b []byte) (int, error) {
	n, err := pw.w.Write(b)
	if n > 0 {
		pw.p.add(int64(n))
	}
	return n, err
}

func sharedFileToJSON(f bisat.SharedFile) sharedFileEvent {
	return sharedFileEvent{
		ID:           f.ID,
		Disposition:  f.Disposition,
		Name:         f.Name,
		MediaType:    f.MediaType,
		Desc:         f.Desc,
		Size:         f.Size,
		Width:        f.Width,
		Height:       f.Height,
		LengthMillis: f.Length.Milliseconds(),
		Hashes:       f.Hashes,
		URLs:         f.URLs,
	}
}

func sharedFileFromJSON(in sharedFileEvent) bisat.SharedFile {
	return bisat.SharedFile{
		ID:          in.ID,
		Disposition: in.Disposition,
		Name:        in.Name,
		MediaType:   in.MediaType,
		Desc:        in.Desc,
		Size:        in.Size,
		Width:       in.Width,
		Height:      in.Height,
		Length:      time.Duration(in.LengthMillis) * time.Millisecond,
		Hashes:      in.Hashes,
		URLs:        in.URLs,
	}
}

type uploadServiceResult struct {
	JID     string `json:"jid"`
	MaxSize int64  `json:"maxSize"`
}

func (c *Client) UploadService() (reqID string) {
	defer c.recoverPanic("UploadService")
	return c.do("UploadService", func(ctx context.Context, core *bisat.Client) (any, error) {
		jidStr, maxSize, err := core.UploadService(ctx)
		if err != nil {
			return nil, err
		}
		return uploadServiceResult{JID: jidStr, MaxSize: maxSize}, nil
	})
}

func (c *Client) UploadFile(path, name, mediaType string, encrypt bool) (reqID string) {
	defer c.recoverPanic("UploadFile")
	f, err := os.Open(path)
	if err != nil {
		return c.doFailed("UploadFile", inputError("open: "+err.Error()))
	}
	info, err := f.Stat()
	if err != nil {
		f.Close()
		return c.doFailed("UploadFile", inputError("stat: "+err.Error()))
	}
	if !c.hasCore() {
		f.Close()
		return c.doFailed("UploadFile", notConnectedError())
	}
	size := info.Size()
	id := newRequestID()
	ctx, watch := newStallWatch()
	tracker := newProgressTracker(c.l, id, size, watch)
	body := progressReader{r: f, p: tracker}
	c.startCancelable(id, "UploadFile", ctx, watch.stop, func() { f.Close() }, func(ctx context.Context, core *bisat.Client) (any, error) {
		defer f.Close()
		defer tracker.final()
		sf, err := core.UploadFile(ctx, bisat.FileUpload{
			Name: name, MediaType: mediaType, Size: size, Body: body, Encrypt: encrypt,
		})
		if err != nil {
			if watch.stalled.Load() {
				return nil, errTransferStalled
			}
			return nil, err
		}
		return sharedFileToJSON(sf), nil
	})
	return id
}

type downloadResult struct {
	Bytes int64 `json:"bytes"`
}

func (c *Client) Download(fileJSON, destPath string, maxBytes int64) (reqID string) {
	defer c.recoverPanic("Download")
	var in sharedFileEvent
	if err := json.Unmarshal([]byte(fileJSON), &in); err != nil {
		return c.doFailed("Download", inputError(fmt.Sprintf("bad fileJSON: %v", err)))
	}
	if !c.hasCore() {
		return c.doFailed("Download", notConnectedError())
	}
	sf := sharedFileFromJSON(in)
	if maxBytes > 0 && sf.Size > 0 && sf.Size > maxBytes {
		return c.doFailed("Download", sizeOverMaxError())
	}
	partPath := destPath + ".part"
	f, err := os.Create(partPath)
	if err != nil {
		return c.doFailed("Download", inputError("create: "+err.Error()))
	}
	id := newRequestID()
	ctx, watch := newStallWatch()
	tracker := newProgressTracker(c.l, id, sf.Size, watch)
	w := progressWriter{w: &capWriter{w: f, max: maxBytes}, p: tracker}
	c.startCancelable(id, "Download", ctx, watch.stop, func() { f.Close(); os.Remove(partPath) }, func(ctx context.Context, core *bisat.Client) (any, error) {
		defer tracker.final()
		n, err := core.Download(ctx, sf, w)
		if err != nil {
			f.Close()
			os.Remove(partPath)
			if watch.stalled.Load() {
				return nil, errTransferStalled
			}
			return nil, err
		}
		if err := f.Close(); err != nil {
			os.Remove(partPath)
			return nil, fmt.Errorf("bisat: download: %w", err)
		}
		if err := os.Rename(partPath, destPath); err != nil {
			os.Remove(partPath)
			return nil, fmt.Errorf("bisat: download: %w", err)
		}
		return downloadResult{Bytes: n}, nil
	})
	return id
}
