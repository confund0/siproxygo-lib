// SPDX-License-Identifier: AGPL-3.0-only

package mobile

import (
	"context"

	"github.com/confund0/siproxygo-lib"
)

func (c *Client) ChangePassword(newPassword string) (reqID string) {
	defer c.recoverPanic("ChangePassword")
	return c.do("ChangePassword", func(ctx context.Context, core *bisat.Client) (any, error) {
		err := core.ChangePassword(ctx, newPassword)
		if err == nil {
			c.mu.Lock()
			c.cfg.password = newPassword
			c.mu.Unlock()
		}
		return nil, err
	})
}

func (c *Client) RemoveAccount() (reqID string) {
	defer c.recoverPanic("RemoveAccount")
	return c.do("RemoveAccount", func(ctx context.Context, core *bisat.Client) (any, error) {
		return nil, core.RemoveAccount(ctx)
	})
}
