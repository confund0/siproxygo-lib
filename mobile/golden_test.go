// SPDX-License-Identifier: AGPL-3.0-only

package mobile

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/confund0/siproxygo-lib"
)

var update = flag.Bool("update", false, "rewrite testdata/golden")

type golden struct {
	name    string
	json    []byte
	payload any
	min     bool
	zeroOK  []string
	event   bisat.Event
}

var goldenSets []func(t *testing.T) []golden

var goldenNamePart = regexp.MustCompile(`^[A-Za-z]+$`)

func checkGoldenName(t *testing.T, name string) {
	t.Helper()
	base := strings.TrimSuffix(name, ".json")
	if base == name {
		t.Errorf("golden name %q: no .json suffix", name)
		return
	}
	for _, part := range strings.FieldsFunc(base, func(r rune) bool { return r == '-' || r == '.' }) {
		if !goldenNamePart.MatchString(part) {
			t.Errorf("golden name %q: part %q is not letters only", name, part)
		}
	}
}

func TestGolden(t *testing.T) {
	dir := "testdata/golden"
	var all []golden
	seen := map[string]bool{}
	for _, set := range goldenSets {
		for _, g := range set(t) {
			checkGoldenName(t, g.name)
			if seen[g.name] {
				t.Fatalf("duplicate golden name %q", g.name)
			}
			seen[g.name] = true
			all = append(all, g)
		}
	}

	for _, g := range all {
		g := g
		t.Run(g.name, func(t *testing.T) {
			if g.payload != nil {
				zeroOK := map[string]bool{}
				for _, z := range g.zeroOK {
					zeroOK[z] = true
				}
				var breaks []string
				if g.min {
					breaks = walkMin("", reflect.ValueOf(g.payload), zeroOK)
				} else {
					breaks = walkFull("", reflect.ValueOf(g.payload), zeroOK)
				}
				for _, b := range breaks {
					t.Errorf("walk: %s", b)
				}
			}
			got := indentGolden(g.json)
			path := filepath.Join(dir, g.name)
			if *update {
				if err := os.WriteFile(path, got, 0o644); err != nil {
					t.Fatal(err)
				}
				return
			}
			want, err := os.ReadFile(path)
			if err != nil {
				t.Fatalf("read %s: %v", path, err)
			}
			if diff := firstDiffLine(want, got); diff != "" {
				t.Errorf("%s: %s", path, diff)
			}
		})
	}

	checkGoldenTwins(t, all)
	checkGoldenStale(t, dir, seen)
}

func indentGolden(b []byte) []byte {
	var buf bytes.Buffer
	if err := json.Indent(&buf, b, "", "  "); err != nil {
		return b
	}
	buf.WriteByte('\n')
	return buf.Bytes()
}

func firstDiffLine(want, got []byte) string {
	if bytes.Equal(want, got) {
		return ""
	}
	wl := strings.Split(string(want), "\n")
	gl := strings.Split(string(got), "\n")
	for i := 0; i < len(wl) || i < len(gl); i++ {
		var w, g string
		if i < len(wl) {
			w = wl[i]
		}
		if i < len(gl) {
			g = gl[i]
		}
		if w != g {
			return fmt.Sprintf("line %d: want %q, got %q", i+1, w, g)
		}
	}
	return ""
}

func checkGoldenTwins(t *testing.T, all []golden) {
	byName := map[string]golden{}
	for _, g := range all {
		byName[g.name] = g
	}
	for _, g := range all {
		if g.min || g.payload == nil {
			continue
		}
		minName := strings.TrimSuffix(g.name, ".json") + ".min.json"
		twin, has := byName[minName]
		needsTwin := hasOmitempty(reflect.TypeOf(g.payload))
		switch {
		case needsTwin && !has:
			t.Errorf("%s: payload has an omitempty field, missing %s", g.name, minName)
		case needsTwin && !twin.min:
			t.Errorf("%s: twin %s is not marked min", g.name, minName)
		case !needsTwin && has:
			t.Errorf("%s: payload has no omitempty field, %s should not exist", g.name, minName)
		}
	}
}

func checkGoldenStale(t *testing.T, dir string, seen map[string]bool) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read %s: %v", dir, err)
	}
	var stale []string
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		if !seen[e.Name()] {
			stale = append(stale, e.Name())
		}
	}
	if len(stale) == 0 {
		return
	}
	if *update {
		for _, s := range stale {
			if err := os.Remove(filepath.Join(dir, s)); err != nil {
				t.Error(err)
			}
		}
		return
	}
	t.Errorf("stale golden files: %v", stale)
}

func walkFull(path string, v reflect.Value, zeroOK map[string]bool) []string {
	return walkValue(path, v, zeroOK, false)
}

func walkMin(path string, v reflect.Value, zeroOK map[string]bool) []string {
	return walkValue(path, v, zeroOK, true)
}

func walkValue(path string, v reflect.Value, zeroOK map[string]bool, min bool) []string {
	switch v.Kind() {
	case reflect.Ptr, reflect.Interface:
		if v.IsNil() {
			return []string{path + ": nil"}
		}
		return walkValue(path, v.Elem(), zeroOK, min)
	case reflect.Struct:
		return walkStruct(v, zeroOK, min)
	case reflect.Slice, reflect.Map:
		if v.Len() == 0 {
			return []string{path + ": empty"}
		}
		var out []string
		if v.Kind() == reflect.Slice {
			for i := 0; i < v.Len(); i++ {
				out = append(out, walkValue(fmt.Sprintf("%s[%d]", path, i), v.Index(i), zeroOK, min)...)
			}
		} else {
			for _, k := range v.MapKeys() {
				out = append(out, walkValue(fmt.Sprintf("%s[%v]", path, k.Interface()), v.MapIndex(k), zeroOK, min)...)
			}
		}
		return out
	default:

		if isZeroValue(v) && !zeroOK[path] {
			return []string{path + ": is zero"}
		}
		return nil
	}
}

func walkStruct(v reflect.Value, zeroOK map[string]bool, min bool) []string {
	t := v.Type()
	var out []string
	for i := 0; i < t.NumField(); i++ {
		f := t.Field(i)
		if f.PkgPath != "" {
			continue
		}
		tag := f.Tag.Get("json")
		if tag == "-" {
			continue
		}
		omit := strings.Contains(tag, ",omitempty")
		fv := v.Field(i)
		fp := t.Name() + "." + f.Name

		if !min && t.Name() == "errorJSON" && (f.Name == "By" || f.Name == "ServerText") {
			other := "ServerText"
			if f.Name == "ServerText" {
				other = "By"
			}
			if !isZeroValue(v.FieldByName(other)) {
				continue
			}
		}
		if min && omit {
			if !isZeroValue(fv) {
				out = append(out, fp+": should be zero (omitempty)")
			}
			continue
		}
		if isZeroValue(fv) {
			if !zeroOK[fp] {
				out = append(out, fp+": is zero")
			}
			continue
		}
		out = append(out, walkValue(fp, fv, zeroOK, min)...)
	}
	return out
}

func isZeroValue(v reflect.Value) bool {
	if !v.IsValid() {
		return true
	}
	switch v.Kind() {
	case reflect.Ptr, reflect.Interface:
		return v.IsNil()
	case reflect.Slice, reflect.Map:
		return v.Len() == 0
	default:
		return v.IsZero()
	}
}

func hasOmitempty(t reflect.Type) bool {
	return hasOmitemptyVisit(t, map[reflect.Type]bool{})
}

func hasOmitemptyVisit(t reflect.Type, seen map[reflect.Type]bool) bool {
	switch t.Kind() {
	case reflect.Ptr, reflect.Slice, reflect.Array, reflect.Map:
		return hasOmitemptyVisit(t.Elem(), seen)
	case reflect.Struct:
		if seen[t] {
			return false
		}
		seen[t] = true
		for i := 0; i < t.NumField(); i++ {
			f := t.Field(i)
			if f.PkgPath != "" {
				continue
			}
			tag := f.Tag.Get("json")
			if tag == "-" {
				continue
			}
			if strings.Contains(tag, ",omitempty") {
				return true
			}
			if hasOmitemptyVisit(f.Type, seen) {
				return true
			}
		}
		return false
	default:
		return false
	}
}

func init() {
	goldenSets = append(goldenSets, stateProgressErrorSamples)
}

func goldenErrChain(extra ...error) error {
	errs := []error{
		&bisat.StanzaError{Type: "cancel", Condition: "undefined-condition", Text: "chain text", App: "chain-app"},
		&bisat.HTTPStatusError{Code: 404},
		&bisat.ResourcesError{JIDs: []string{"bob@localhost/phone"}},
		&bisat.CertError{SPKI: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcd", Err: errors.New("cert check failed")},
		&bisat.RateLimitError{RetryAfter: 1500 * time.Millisecond},
	}
	errs = append(errs, extra...)
	return errors.Join(errs...)
}

func stateProgressErrorSamples(t *testing.T) []golden {
	t.Helper()
	var out []golden

	ej := newError(goldenErrChain())
	fl := &fakeListener{}
	emitState(fl, "connected", ej, "alice@localhost/alice", true)
	if len(fl.events) != 1 {
		t.Fatalf("emitState: %d events, want 1", len(fl.events))
	}
	out = append(out, golden{
		name:    "event-" + fl.events[0].kind + ".json",
		json:    []byte(fl.events[0].json),
		payload: stateEvent{State: "connected", Error: ej, Resumed: true, JID: "alice@localhost/alice"},
	})
	flMin := &fakeListener{}
	emitState(flMin, "connected", nil, "alice@localhost/alice", true)
	if len(flMin.events) != 1 {
		t.Fatalf("emitState: %d events, want 1", len(flMin.events))
	}
	out = append(out, golden{
		name:    "event-" + flMin.events[0].kind + ".min.json",
		json:    []byte(flMin.events[0].json),
		payload: stateEvent{State: "connected", Error: nil, Resumed: true, JID: "alice@localhost/alice"},
		min:     true,
	})

	flProgress := &fakeListener{}
	newProgressTracker(flProgress, "0123456789abcdef", 1024, nil).emit(512)
	if len(flProgress.events) != 1 {
		t.Fatalf("progressTracker.emit: %d events, want 1", len(flProgress.events))
	}
	out = append(out, golden{
		name:    "event-" + flProgress.events[0].kind + ".json",
		json:    []byte(flProgress.events[0].json),
		payload: progressEvent{ReqID: "0123456789abcdef", Done: 512, Total: 1024},
	})

	full := newError(goldenErrChain())
	out = append(out, golden{name: "error.json", json: mustMarshal(t, full), payload: full})
	plain := newError(errors.New("plain error"))
	out = append(out, golden{name: "error.min.json", json: mustMarshal(t, plain), payload: plain, min: true})

	te := newError(goldenErrChain(&bisat.TransferEndedError{
		SID: "sid1", Reason: bisat.ReasonCancel, Text: "peer text", By: bisat.CallEndedByPeer,
	}))
	out = append(out, golden{name: "error-transferEnded.json", json: mustMarshal(t, te), payload: te})

	teMin := &errorJSON{Code: "transferEnded", Text: "transfer ended"}
	out = append(out, golden{name: "error-transferEnded.min.json", json: mustMarshal(t, teMin), payload: teMin, min: true})

	return out
}

func mustMarshal(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
