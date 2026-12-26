// SPDX-License-Identifier: AGPL-3.0-only

package stanzatrace

import (
	"bytes"
	"encoding/xml"
	"io"
)

const Marker = "[redacted]"

const ibbDataNS = "http://jabber.org/protocol/ibb"

type byteRange struct {
	start, end int
}

type elem struct {
	name xml.Name

	v string
}

func Redact(raw []byte) []byte {
	d := xml.NewDecoder(bytes.NewReader(raw))
	var ranges []byteRange
	var stack []elem
	for {
		start := d.InputOffset()
		tok, err := d.Token()
		end := d.InputOffset()
		if err != nil {
			if err == io.EOF {
				break
			}
			return []byte(Marker)
		}
		switch t := tok.(type) {
		case xml.StartElement:
			ranges = append(ranges, attrRanges(t, raw, start, end)...)
			stack = append(stack, elem{name: t.Name, v: fieldVar(t)})
		case xml.EndElement:
			if len(stack) > 0 {
				stack = stack[:len(stack)-1]
			}
		case xml.CharData:
			if shouldRedactText(stack) {
				ranges = append(ranges, byteRange{int(start), int(end)})
			}
		}
	}
	if len(ranges) == 0 {
		return raw
	}
	return applyRanges(raw, mergeRanges(ranges))
}

func shouldRedactText(stack []elem) bool {
	if len(stack) == 0 {
		return false
	}
	top := stack[len(stack)-1]
	switch {
	case len(stack) == 1 && isSASLElement(top.name.Local):
		return true
	case top.name.Local == "initial-response" || top.name.Local == "additional-data":
		return true
	case top.name.Local == "password":
		return true
	case top.name == (xml.Name{Space: ibbDataNS, Local: "data"}):
		return true
	case top.name.Local == "data" && top.name.Space != "":

		return true
	}
	if len(stack) < 2 {
		return false
	}
	parent := stack[len(stack)-2]
	switch {
	case top.name.Local == "value" && parent.name.Local == "field" &&
		(parent.v == "password" || parent.v == "secret" || parent.v == "muc#roomconfig_roomsecret" ||
			parent.v == "uri" || parent.v == "landing-url"):
		return true
	case top.name.Local == "header" && parent.name.Local == "put":
		return true
	}
	return false
}

func isSASLElement(local string) bool {
	switch local {
	case "auth", "challenge", "response", "success":
		return true
	}
	return false
}

func fieldVar(t xml.StartElement) string {
	for _, a := range t.Attr {
		if a.Name.Space == "" && a.Name.Local == "var" {
			return a.Value
		}
	}
	return ""
}

func attrRanges(t xml.StartElement, raw []byte, start, end int64) []byteRange {
	names := map[string]bool{}
	for _, a := range t.Attr {
		if a.Name.Space != "" {
			continue
		}
		switch a.Name.Local {
		case "password", "token":
			names[a.Name.Local] = true
		case "pwd":
			if t.Name.Local == "transport" {
				names["pwd"] = true
			}
		case "key-params":
			if t.Name.Local == "crypto" {
				names["key-params"] = true
			}
		}
	}
	if len(names) == 0 {
		return nil
	}
	return scanAttrValues(raw[start:end], int(start), names)
}

func scanAttrValues(tag []byte, base int, names map[string]bool) []byteRange {
	var ranges []byteRange
	i := 1
	for i < len(tag) && !isSpace(tag[i]) && tag[i] != '>' && tag[i] != '/' {
		i++
	}
	for i < len(tag) {
		for i < len(tag) && isSpace(tag[i]) {
			i++
		}
		if i >= len(tag) || tag[i] == '>' || tag[i] == '/' {
			break
		}
		nameStart := i
		for i < len(tag) && tag[i] != '=' && !isSpace(tag[i]) {
			i++
		}
		match := names[string(tag[nameStart:i])]
		for i < len(tag) && isSpace(tag[i]) {
			i++
		}
		if i >= len(tag) || tag[i] != '=' {
			break
		}
		i++
		for i < len(tag) && isSpace(tag[i]) {
			i++
		}
		if i >= len(tag) || (tag[i] != '\'' && tag[i] != '"') {
			break
		}
		quote := tag[i]
		i++
		valStart := i
		for i < len(tag) && tag[i] != quote {
			i++
		}
		valEnd := i
		if match {
			ranges = append(ranges, byteRange{base + valStart, base + valEnd})
		}
		if i < len(tag) {
			i++
		}
	}
	return ranges
}

func mergeRanges(ranges []byteRange) []byteRange {
	merged := []byteRange{ranges[0]}
	for _, r := range ranges[1:] {
		last := &merged[len(merged)-1]
		if r.start <= last.end {
			if r.end > last.end {
				last.end = r.end
			}
			continue
		}
		merged = append(merged, r)
	}
	return merged
}

func applyRanges(raw []byte, ranges []byteRange) []byte {
	var out []byte
	pos := 0
	for _, r := range ranges {
		out = append(out, raw[pos:r.start]...)
		out = append(out, Marker...)
		pos = r.end
	}
	out = append(out, raw[pos:]...)
	return out
}
