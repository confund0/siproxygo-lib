// SPDX-License-Identifier: AGPL-3.0-only

package stanzatrace

import (
	"testing"
	"time"
)

func TestLine_Format(t *testing.T) {
	ts := time.UnixMilli(1734264000123)
	got := Line(ts, "out", []byte(`<a xmlns='urn:xmpp:sm:3' h='1'/>`))
	want := `{"t":1734264000123,"dir":"out","xml":"<a xmlns='urn:xmpp:sm:3' h='1'/>"}` + "\n"
	if string(got) != want {
		t.Fatalf("Line() = %q, want %q", got, want)
	}

	xml := "<a b=\"v\">x\\y\tz\n<end>&amp;</a>"
	got = Line(ts, "in", []byte(xml))
	want = `{"t":1734264000123,"dir":"in","xml":"<a b=\"v\">x\\y\tz\n<end>&amp;</a>"}` + "\n"
	if string(got) != want {
		t.Fatalf("Line() = %q, want %q", got, want)
	}
}
