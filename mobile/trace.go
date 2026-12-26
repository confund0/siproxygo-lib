// SPDX-License-Identifier: AGPL-3.0-only

package mobile

import (
	"errors"
	"fmt"
	"os"
	"sync"
)

const traceMaxSize = 5 * 1024 * 1024

const traceFileMode = 0660

var errTraceClosed = errors.New("mobile: trace file closed")

type traceWriter struct {
	path    string
	maxSize int64
	l       Listener

	mu     sync.Mutex
	f      *os.File
	size   int64
	closed bool
}

func openTraceWriter(path string, maxSize int64, l Listener) (*traceWriter, error) {
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, traceFileMode)
	if err != nil {
		return nil, err
	}
	fi, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, err
	}
	return &traceWriter{path: path, maxSize: maxSize, l: l, f: f, size: fi.Size()}, nil
}

func (w *traceWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed || w.f == nil {
		return 0, errTraceClosed
	}
	n, err := w.f.Write(p)
	w.size += int64(n)
	if err != nil {
		return n, err
	}
	if w.size > w.maxSize {
		w.rotate()
	}
	return n, nil
}

func (w *traceWriter) rotate() {
	w.f.Close()
	if err := os.Rename(w.path, w.path+".1"); err != nil {
		safeLog(w.l, fmt.Sprintf("event=stanza_trace_rotate_failed reason=rename err=%q", err.Error()))
	}
	f, err := os.OpenFile(w.path, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, traceFileMode)
	if err != nil {
		safeLog(w.l, fmt.Sprintf("event=stanza_trace_rotate_failed reason=reopen err=%q", err.Error()))
		w.f = nil
		return
	}
	w.f, w.size = f, 0
}

func (w *traceWriter) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed {
		return nil
	}
	w.closed = true
	if w.f == nil {
		return nil
	}
	return w.f.Close()
}
