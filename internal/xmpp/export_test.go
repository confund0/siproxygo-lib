// Copyright 2019 The Mellium Contributors.
// Use of this source code is governed by the BSD 2-clause
// license that can be found in the LICENSE file.

package xmpp

var (
	ErrNotStart = errNotStart
)

var NewSessionOrClose = newSessionOrClose

func SMWaiters(sm *SM) int {
	sm.mu.Lock()
	defer sm.mu.Unlock()
	return len(sm.waiters)
}

func IQWaiters(s *Session) int {
	s.waiters.mu.Lock()
	defer s.waiters.mu.Unlock()
	return len(s.waiters.m)
}

func FailIQWaiters(s *Session, err error) { s.waiters.fail(err) }
