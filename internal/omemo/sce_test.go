// SPDX-License-Identifier: AGPL-3.0-only

package omemo_test

import (
	"errors"
	"testing"
	"time"

	"github.com/confund0/siproxygo-lib/internal/omemo"
	"github.com/confund0/siproxygo-lib/internal/sce"
)

const body = `<body xmlns="jabber:client">hi</body>`

func roundTrip(t *testing.T, e sce.Envelope) sce.Envelope {
	t.Helper()
	b, err := e.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	got, _, err := sce.Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	return got
}

func TestXEP0384_5_5_1_EnvelopeRPad(t *testing.T) {
	for range 50 {
		e, err := omemo.Envelope([]byte(body), "romeo@montague.lit/orchard", "juliet@capulet.lit", false)
		if err != nil {
			t.Fatal(err)
		}
		if got := roundTrip(t, e); got.RPad == "" {
			t.Fatal("no <rpad/>")
		}
	}

	if _, err := omemo.CheckEnvelope(sce.Envelope{}, "a@b", "c@d", time.Now(), false); err != nil {
		t.Errorf("no rpad: %v", err)
	}
}

func TestXEP0384_5_5_1_EnvelopeFrom(t *testing.T) {
	e, err := omemo.Envelope([]byte(body), "romeo@montague.lit/orchard", "juliet@capulet.lit/balcony", false)
	if err != nil {
		t.Fatal(err)
	}
	got := roundTrip(t, e)
	if got.From != "romeo@montague.lit" || got.To != "" || !got.Time.IsZero() {
		t.Errorf("from %q, to %q, time %v", got.From, got.To, got.Time)
	}
	if _, err := omemo.CheckEnvelope(got, "romeo@montague.lit/phone", "juliet@capulet.lit", time.Now(), false); err != nil {
		t.Errorf("own from: %v", err)
	}
	if _, err := omemo.CheckEnvelope(got, "tybalt@capulet.lit", "juliet@capulet.lit", time.Now(), false); !errors.Is(err, sce.ErrFromMismatch) {
		t.Errorf("spoofed from: err %v, want ErrFromMismatch", err)
	}
	if _, err := omemo.Envelope(nil, "@bad", "", false); err == nil {
		t.Error("bad from jid accepted")
	}
}

func TestXEP0384_5_5_1_EnvelopeToInGroupChat(t *testing.T) {
	const room = "secret-room@conference.capulet.lit"
	e, err := omemo.Envelope([]byte(body), "romeo@montague.lit/orchard", room+"/romeo", true)
	if err != nil {
		t.Fatal(err)
	}
	got := roundTrip(t, e)
	if got.To != room {
		t.Errorf("to %q, want %q", got.To, room)
	}
	if _, err := omemo.CheckEnvelope(got, "romeo@montague.lit", room, time.Now(), true); err != nil {
		t.Errorf("group chat: %v", err)
	}
	if _, err := omemo.CheckEnvelope(got, "romeo@montague.lit", "other@conference.capulet.lit", time.Now(), true); !errors.Is(err, sce.ErrToMismatch) {
		t.Errorf("other room: err %v, want ErrToMismatch", err)
	}
	got.To = ""
	if _, err := omemo.CheckEnvelope(got, "romeo@montague.lit", room, time.Now(), true); !errors.Is(err, sce.ErrToMismatch) {
		t.Errorf("group chat without <to/>: err %v, want ErrToMismatch", err)
	}
}

func TestXEP0384_5_5_1_TimeSkewReported(t *testing.T) {
	now := time.Now()
	for _, tc := range []struct {
		stamp time.Time
		skew  bool
	}{
		{time.Time{}, false},
		{now.Add(-23 * time.Hour), false},
		{now.Add(-25 * time.Hour), true},
		{now.Add(25 * time.Hour), true},
	} {
		skew, err := omemo.CheckEnvelope(sce.Envelope{Time: tc.stamp}, "a@b", "c@d", now, false)
		if err != nil || skew != tc.skew {
			t.Errorf("stamp %v: skew %v, err %v; want skew %v", tc.stamp, skew, err, tc.skew)
		}
	}
}
