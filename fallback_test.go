// SPDX-License-Identifier: AGPL-3.0-only

package bisat

import (
	"log/slog"
	"testing"
)

func TestXEP0428_2_2_Ranges(t *testing.T) {
	t.Parallel()
	const ns = "urn:xmpp:reply:0"
	body := func(start, end string) fallbackXML {
		return fallbackXML{For: ns, Body: []fallbackBody{{Start: start, End: end}}}
	}
	tests := []struct {
		name       string
		body       string
		fbs        []fallbackXML
		rest, want string
	}{
		{"no range", "> quote\ntext", []fallbackXML{body("", "")}, "", "> quote\ntext"},
		{"empty fallback", "> quote\ntext", []fallbackXML{{For: ns}}, "", "> quote\ntext"},
		{"multi range", "AAbbCC", []fallbackXML{{For: ns, Body: []fallbackBody{{Start: "0", End: "2"}, {Start: "4", End: "6"}}}}, "bb", "AACC"},
		{"emoji code points", "😀x", []fallbackXML{body("0", "1")}, "x", "😀"},
		{"bad ranges skipped", "text", []fallbackXML{
			{For: ns, Body: []fallbackBody{{Start: "3", End: "1"}, {Start: "0", End: "9"}}},
		}, "text", ""},
		{"bad numbers skipped", "text", []fallbackXML{
			{For: ns, Body: []fallbackBody{{Start: "x", End: "2"}, {Start: "-1", End: "2"}, {Start: "0", End: ""}}},
		}, "text", ""},
		{"overlap", "abcdefg", []fallbackXML{{For: ns, Body: []fallbackBody{{Start: "0", End: "3"}, {Start: "2", End: "5"}}}}, "fg", "abcde"},
		{"contained", "abcdefg", []fallbackXML{{For: ns, Body: []fallbackBody{{Start: "0", End: "5"}, {Start: "1", End: "2"}}}}, "fg", "abcde"},
		{"adjacent", "abcdefg", []fallbackXML{{For: ns, Body: []fallbackBody{{Start: "2", End: "4"}, {Start: "0", End: "2"}}}}, "efg", "abcd"},
		{"end == rune count", "abcdef", []fallbackXML{body("0", "6")}, "", "abcdef"},
		{"other for untouched", "text", []fallbackXML{{For: "urn:xmpp:other:0"}}, "text", ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			rest, removed := stripFallback(slog.New(slog.DiscardHandler), tc.body, tc.fbs, ns)
			if rest != tc.rest || removed != tc.want {
				t.Fatalf("stripFallback(%q) = %q, %q; want %q, %q", tc.body, rest, removed, tc.rest, tc.want)
			}
		})
	}
}
