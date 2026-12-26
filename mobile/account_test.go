// SPDX-License-Identifier: AGPL-3.0-only

package mobile

import (
	"testing"
	"time"
)

func TestChangePassword_UpdatesConfig(t *testing.T) {
	t.Run("CoreErrorKeepsPassword", func(t *testing.T) {
		c, l := newRoomTestClient(t)
		c.core = fakeCore(t)
		id := c.ChangePassword("newpass")
		r := waitRosterResult(t, l, id, 2*time.Second)
		if r.Error == nil {
			t.Fatalf("error = nil, want an error (core has no session)")
		}
		c.mu.Lock()
		pw := c.cfg.password
		c.mu.Unlock()
		if pw != "p" {
			t.Fatalf("cfg.password = %q, want unchanged %q", pw, "p")
		}
	})
}

func TestRemoveAccount_NotConnected(t *testing.T) {
	c, l := newRoomTestClient(t)
	id := c.RemoveAccount()
	r := waitRosterResult(t, l, id, 2*time.Second)
	if r.Error == nil || r.Error.Code != "notConnected" {
		t.Fatalf("error = %v, want code notConnected", r.Error)
	}
}
