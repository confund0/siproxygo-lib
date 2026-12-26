// Copyright 2022 The Mellium Contributors.
// Use of this source code is governed by the BSD 2-clause
// license that can be found in the LICENSE file.

package ibb

import (
	"context"
	"errors"
	"net"
	"sync"

	"github.com/confund0/siproxygo-lib/internal/xmpp"
	"github.com/confund0/siproxygo-lib/internal/xmpp/jid"
)

type expected struct {
	c      chan *Conn
	cancel context.CancelFunc
}

type Listener struct {
	s        *xmpp.Session
	h        *Handler
	c        chan *Conn
	expected map[string]expected
	eLock    sync.Mutex
}

func (l *Listener) Accept() (net.Conn, error) {
	conn, ok := <-l.c
	if !ok {
		return nil, errors.New("ibb: accept on closed listener")
	}
	return conn, nil
}

func (l *Listener) Expect(ctx context.Context, from jid.JID, sid string) (net.Conn, error) {
	l.eLock.Lock()
	if l.expected == nil {
		l.expected = make(map[string]expected)
	}
	key := from.String() + ":" + sid
	e, ok := l.expected[key]
	if ok {
		e.cancel()
	}
	e.c = make(chan *Conn)
	ctx, cancel := context.WithCancel(ctx)
	e.cancel = cancel
	l.expected[key] = e
	l.eLock.Unlock()

	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case conn, ok := <-e.c:
		if !ok {
			return nil, errors.New("ibb: accept on closed listener")
		}
		return conn, nil
	}
}

func (l *Listener) Close() error {
	l.h.lM.Lock()
	defer l.h.lM.Unlock()
	delete(l.h.l, l.s.LocalAddr().String())
	close(l.c)
	return nil
}

func (l *Listener) Addr() net.Addr {
	return l.s.LocalAddr()
}
