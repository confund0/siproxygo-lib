// SPDX-License-Identifier: AGPL-3.0-only

package mobile

import (
	"context"

	"github.com/confund0/siproxygo-lib"
)

type inviteJSON struct {
	URI        string `json:"uri"`
	LandingURL string `json:"landingUrl"`
	Expires    int64  `json:"expires,omitempty"`
}

func inviteToJSON(inv bisat.Invite) inviteJSON {
	return inviteJSON{URI: inv.URI, LandingURL: inv.LandingURL, Expires: unixMillis(inv.Expires)}
}

func (c *Client) CreateInvite() (reqID string) {
	defer c.recoverPanic("CreateInvite")
	return c.do("CreateInvite", func(ctx context.Context, core *bisat.Client) (any, error) {
		inv, err := core.CreateInvite(ctx)
		if err != nil {
			return nil, err
		}
		return inviteToJSON(inv), nil
	})
}
