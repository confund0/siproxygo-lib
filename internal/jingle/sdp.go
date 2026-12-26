// SPDX-License-Identifier: AGPL-3.0-only

package jingle

import (
	"errors"
	"fmt"
	"strings"
)

type sdpDoc struct {
	attrs []string
	media []*sdpMedia
}

type sdpMedia struct {
	media     string
	port      string
	fmts      []string
	bandwidth string
	attrs     []string
}

func parseSDP(sdp string) (*sdpDoc, error) {
	if strings.TrimSpace(sdp) == "" {
		return nil, errors.New("jingle: empty SDP")
	}
	doc := &sdpDoc{}
	var cur *sdpMedia
	for line := range strings.Lines(sdp) {
		line = strings.TrimRight(line, "\r\n")
		if line == "" {
			continue
		}
		key, val, ok := strings.Cut(line, "=")
		if !ok || len(key) != 1 {
			return nil, fmt.Errorf("jingle: bad SDP line %q", line)
		}
		switch {
		case key == "m":
			f := strings.Fields(val)
			if len(f) < 3 {
				return nil, fmt.Errorf("jingle: bad SDP line %q", line)
			}
			cur = &sdpMedia{media: f[0], port: f[1], fmts: f[3:]}
			doc.media = append(doc.media, cur)
		case key == "a" && cur == nil:
			doc.attrs = append(doc.attrs, val)
		case key == "a":
			cur.attrs = append(cur.attrs, val)
		case key == "b" && cur != nil && cur.bandwidth == "":
			cur.bandwidth = val
		}
	}
	return doc, nil
}

func attr(attrs []string, name string) (string, bool) {
	for _, a := range attrs {
		n, v, _ := strings.Cut(a, ":")
		if n == name {
			return v, true
		}
	}
	return "", false
}

func attrAll(attrs []string, name string) []string {
	var out []string
	for _, a := range attrs {
		if n, v, _ := strings.Cut(a, ":"); n == name {
			out = append(out, v)
		}
	}
	return out
}

func (d *sdpDoc) attr(m *sdpMedia, name string) (string, bool) {
	if v, ok := attr(m.attrs, name); ok {
		return v, true
	}
	return attr(d.attrs, name)
}
