// SPDX-License-Identifier: AGPL-3.0-only

package mobile

import (
	"context"

	"github.com/confund0/siproxygo-lib"
)

type outageStatusJSON struct {
	Outage      bool              `json:"outage"`
	Planned     bool              `json:"planned"`
	Beginning   int64             `json:"beginning"`
	ExpectedEnd int64             `json:"expectedEnd"`
	Message     map[string]string `json:"message,omitempty"`
}

func outageStatusToJSON(st bisat.OutageStatus) outageStatusJSON {
	return outageStatusJSON{
		Outage: st.Outage, Planned: st.Planned,
		Beginning: unixMillis(st.Beginning), ExpectedEnd: unixMillis(st.ExpectedEnd),
		Message: st.Message,
	}
}

func (c *Client) OutageStatus() (reqID string) {
	defer c.recoverPanic("OutageStatus")
	return c.do("OutageStatus", func(ctx context.Context, core *bisat.Client) (any, error) {
		st, err := core.OutageStatus(ctx)
		if err != nil {
			return nil, err
		}
		return outageStatusToJSON(st), nil
	})
}
