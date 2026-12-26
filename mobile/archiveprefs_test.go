// SPDX-License-Identifier: AGPL-3.0-only

package mobile

import (
	"encoding/json"
	"slices"
	"testing"
	"time"

	"github.com/confund0/siproxygo-lib"
)

func TestArchivePrefsToJSON(t *testing.T) {
	got := archivePrefsToJSON(bisat.ArchivePrefs{Default: bisat.ArchiveRoster})
	b, err := json.Marshal(got)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var round archivePrefsJSON
	if err := json.Unmarshal(b, &round); err != nil {
		t.Fatalf("unmarshal %s: %v", b, err)
	}
	if round.Default != "roster" || round.Always == nil || len(round.Always) != 0 ||
		round.Never == nil || len(round.Never) != 0 {
		t.Fatalf("got %+v from %s, want empty lists", round, b)
	}

	ordered := archivePrefsToJSON(bisat.ArchivePrefs{
		Default: bisat.ArchiveAlways,
		Always:  []string{"b@x", "a@x"},
		Never:   []string{"d@x", "c@x"},
	})
	if !slices.Equal(ordered.Always, []string{"b@x", "a@x"}) || !slices.Equal(ordered.Never, []string{"d@x", "c@x"}) {
		t.Fatalf("got %+v, want both lists in the order given", ordered)
	}
}

func TestSetArchivePrefs_BadJSON(t *testing.T) {
	c, l := newOutageTestClient(t)
	id := c.SetArchivePrefs("{")
	r := waitRosterResult(t, l, id, 2*time.Second)
	if r.Error == nil || r.Error.Code != "invalidArgument" {
		t.Fatalf("error = %v, want code invalidArgument", r.Error)
	}
}

func TestArchivePrefs_NotConnected(t *testing.T) {
	c, l := newOutageTestClient(t)
	id := c.ArchivePrefs()
	r := waitRosterResult(t, l, id, 2*time.Second)
	if r.Error == nil || r.Error.Code != "notConnected" {
		t.Fatalf("error = %v, want code notConnected", r.Error)
	}
}
