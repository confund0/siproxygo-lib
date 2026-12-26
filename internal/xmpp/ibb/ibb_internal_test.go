// Copyright 2024 The Mellium Contributors.
// Use of this source code is governed by the BSD 2-clause
// license that can be found in the LICENSE file.

package ibb

import (
	"context"

	"github.com/confund0/siproxygo-lib/internal/xmpp/jid"
)

func (l *Listener) WaitExpect(ctx context.Context, from jid.JID, sid string) error {
	key := from.String() + ":" + sid
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
			l.eLock.Lock()
			_, ok := l.expected[key]
			l.eLock.Unlock()
			if ok {
				return nil
			}
		}
	}
}
