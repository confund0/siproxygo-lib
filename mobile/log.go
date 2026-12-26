// SPDX-License-Identifier: AGPL-3.0-only

package mobile

import (
	"context"
	"log/slog"
	"strings"
)

type listenerHandler struct {
	l     Listener
	level slog.Leveler
	text  *slog.TextHandler
}

func newListenerHandler(l Listener, level slog.Leveler) *listenerHandler {
	h := &listenerHandler{l: l, level: level}
	h.text = slog.NewTextHandler(listenerWriter{l}, &slog.HandlerOptions{Level: level})
	return h
}

type listenerWriter struct{ l Listener }

func (w listenerWriter) Write(p []byte) (int, error) {
	safeLog(w.l, strings.TrimRight(string(p), "\n"))
	return len(p), nil
}

func (h *listenerHandler) Enabled(ctx context.Context, level slog.Level) bool {
	return h.text.Enabled(ctx, level)
}

func (h *listenerHandler) Handle(ctx context.Context, r slog.Record) error {
	return h.text.Handle(ctx, r)
}

func (h *listenerHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	return &listenerHandler{l: h.l, level: h.level, text: h.text.WithAttrs(attrs).(*slog.TextHandler)}
}

func (h *listenerHandler) WithGroup(name string) slog.Handler {
	return &listenerHandler{l: h.l, level: h.level, text: h.text.WithGroup(name).(*slog.TextHandler)}
}
