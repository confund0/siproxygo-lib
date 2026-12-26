// SPDX-License-Identifier: AGPL-3.0-only

package bisat

import (
	"context"
	"fmt"

	"github.com/confund0/siproxygo-lib/internal/xmpp/jid"
	"github.com/confund0/siproxygo-lib/internal/xmpp/version"
)

type SoftwareVersion struct{ Name, Version, OS string }

func (c *Client) SoftwareVersion(ctx context.Context, to string) (SoftwareVersion, error) {
	j, err := jid.Parse(to)
	if err != nil {
		return SoftwareVersion{}, fmt.Errorf("bisat: software version: address: %w: %w", err, ErrInvalidArgument)
	}
	c.mu.Lock()
	sess := c.sess
	c.mu.Unlock()
	if sess == nil {
		return SoftwareVersion{}, fmt.Errorf("bisat: software version: %w", ErrNotConnected)
	}
	q, err := version.Get(ctx, sess, j)
	if err != nil {
		c.log.Debug("software version failed", "event", "software_version_failed", "jid", j, "err", err)
		return SoftwareVersion{}, wrapIQErr("software version", err)
	}
	return SoftwareVersion{q.Name, q.Version, q.OS}, nil
}
