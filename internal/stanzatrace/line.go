// SPDX-License-Identifier: AGPL-3.0-only

package stanzatrace

import (
	"bytes"
	"encoding/json"
	"time"
)

type line struct {
	T   int64  `json:"t"`
	Dir string `json:"dir"`
	XML string `json:"xml"`
}

func Line(t time.Time, dir string, xml []byte) []byte {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)

	_ = enc.Encode(line{T: t.UnixMilli(), Dir: dir, XML: string(xml)})
	return buf.Bytes()
}
