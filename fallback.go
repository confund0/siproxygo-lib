// SPDX-License-Identifier: AGPL-3.0-only

package bisat

import (
	"log/slog"
	"sort"
	"strconv"
)

func stripFallback(log *slog.Logger, body string, fbs []fallbackXML, ns string) (rest, removed string) {
	runes := []rune(body)
	whole := false
	var ranges [][2]int
	for _, fb := range fbs {
		if fb.For != ns {
			continue
		}
		if len(fb.Body) == 0 {
			whole = true
			continue
		}
		for _, b := range fb.Body {
			if b.Start == "" && b.End == "" {
				whole = true
				continue
			}
			start, err1 := strconv.Atoi(b.Start)
			end, err2 := strconv.Atoi(b.End)
			if err1 != nil || err2 != nil || start < 0 || start > end || end > len(runes) {
				log.Debug("fallback range skipped", "event", "fallback_range_skipped", "for", ns, "start", b.Start, "end", b.End)
				continue
			}
			ranges = append(ranges, [2]int{start, end})
		}
	}
	if whole {
		return "", body
	}
	if len(ranges) == 0 {
		return body, ""
	}
	sort.Slice(ranges, func(i, j int) bool { return ranges[i][0] < ranges[j][0] })
	merged := ranges[:1]
	for _, r := range ranges[1:] {
		last := &merged[len(merged)-1]
		if r[0] <= last[1] {
			if r[1] > last[1] {
				last[1] = r[1]
			}
			continue
		}
		merged = append(merged, r)
	}
	var restRunes, removedRunes []rune
	pos := 0
	for _, r := range merged {
		restRunes = append(restRunes, runes[pos:r[0]]...)
		removedRunes = append(removedRunes, runes[r[0]:r[1]]...)
		pos = r[1]
	}
	restRunes = append(restRunes, runes[pos:]...)
	return string(restRunes), string(removedRunes)
}
