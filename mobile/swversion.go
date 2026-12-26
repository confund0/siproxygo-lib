// SPDX-License-Identifier: AGPL-3.0-only

package mobile

import (
	"context"

	"github.com/confund0/siproxygo-lib"
)

func (c *Client) SoftwareVersion(jid string) (reqID string) {
	defer c.recoverPanic("SoftwareVersion")
	return c.do("SoftwareVersion", func(ctx context.Context, core *bisat.Client) (any, error) {
		v, err := core.SoftwareVersion(ctx, jid)
		if err != nil {
			return nil, err
		}
		return softwareVersionJSON{v.Name, v.Version, v.OS}, nil
	})
}

type softwareVersionJSON struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	OS      string `json:"os,omitempty"`
}
