// SPDX-License-Identifier: AGPL-3.0-only

package mobile

import (
	"context"
	"encoding/json"

	"github.com/confund0/siproxygo-lib"
)

type archivePrefsJSON struct {
	Default string   `json:"default"`
	Always  []string `json:"always"`
	Never   []string `json:"never"`
}

func archivePrefsToJSON(p bisat.ArchivePrefs) archivePrefsJSON {
	return archivePrefsJSON{
		Default: string(p.Default),
		Always:  jidsOrEmpty(p.Always),
		Never:   jidsOrEmpty(p.Never),
	}
}

func (c *Client) ArchivePrefs() (reqID string) {
	defer c.recoverPanic("ArchivePrefs")
	return c.do("ArchivePrefs", func(ctx context.Context, core *bisat.Client) (any, error) {
		p, err := core.ArchivePrefs(ctx)
		if err != nil {
			return nil, err
		}
		return archivePrefsToJSON(p), nil
	})
}

func (c *Client) SetArchivePrefs(prefsJSON string) (reqID string) {
	defer c.recoverPanic("SetArchivePrefs")
	var pj archivePrefsJSON
	if err := json.Unmarshal([]byte(prefsJSON), &pj); err != nil {
		return c.doFailed("SetArchivePrefs", inputError("prefsJSON: "+err.Error()))
	}
	p := bisat.ArchivePrefs{
		Default: bisat.ArchiveDefault(pj.Default),
		Always:  pj.Always,
		Never:   pj.Never,
	}
	return c.do("SetArchivePrefs", func(ctx context.Context, core *bisat.Client) (any, error) {
		out, err := core.SetArchivePrefs(ctx, p)
		if err != nil {
			return nil, err
		}
		return archivePrefsToJSON(out), nil
	})
}
