// SPDX-License-Identifier: AGPL-3.0-only

package bisat

import (
	"bytes"
	"log/slog"
	"regexp"
	"strings"
	"testing"
	"time"
)

func TestXEP0388_2_3_UserAgentIDUUIDv4(t *testing.T) {
	t.Parallel()
	c, err := New(testConfig())
	if err != nil {
		t.Fatal(err)
	}
	id, err := c.userAgentID()
	if err != nil {
		t.Fatal(err)
	}
	re := regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
	if !re.MatchString(id) {
		t.Errorf("id = %q, not a UUID v4", id)
	}
}

func TestXEP0388_2_3_UserAgentIDStable(t *testing.T) {
	t.Parallel()
	st := NewMemStore()
	key := bytes.Repeat([]byte{7}, 32)
	cfg := testConfig()
	cfg.Store, cfg.StoreKey = st, key

	c1, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	id1, err := c1.userAgentID()
	if err != nil {
		t.Fatal(err)
	}

	c2, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	id2, err := c2.userAgentID()
	if err != nil {
		t.Fatal(err)
	}

	if id1 != id2 {
		t.Errorf("id1 = %q, id2 = %q, want the same id", id1, id2)
	}
}

func TestFASTToken_StoreLoadDeleteRoundTrip(t *testing.T) {
	t.Parallel()
	c, err := New(testConfig())
	if err != nil {
		t.Fatal(err)
	}
	want := fastToken{
		Mechanism: "HT-SHA-256-EXPR",
		Token:     "s3cr3t",
		Expiry:    time.Now().Add(time.Hour).Round(time.Millisecond),
	}
	c.storeFASTToken(want)
	got, ok := c.loadFASTToken()
	if !ok {
		t.Fatal("loadFASTToken: ok = false, want true")
	}
	if got.Mechanism != want.Mechanism || got.Token != want.Token || !got.Expiry.Equal(want.Expiry) {
		t.Errorf("loadFASTToken = %+v, want %+v", got, want)
	}

	c.deleteFASTToken("test")
	if _, ok := c.loadFASTToken(); ok {
		t.Error("loadFASTToken after deleteFASTToken: ok = true, want false")
	}

	c.storeFASTToken(fastToken{Mechanism: "HT-SHA-256-NONE", Token: "old", Expiry: time.Now().Add(-time.Hour)})
	if _, ok := c.loadFASTToken(); ok {
		t.Error("loadFASTToken for an expired token: ok = true, want false")
	}
}

func TestFASTToken_LoadUnreadable(t *testing.T) {
	t.Parallel()
	var buf bytes.Buffer
	cfg := testConfig()
	cfg.Logger = slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	c, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}

	if err := c.store.batch([]Op{{NS: []byte(sasl2NS), Key: []byte("other"), Value: []byte("x")}}); err != nil {
		t.Fatal(err)
	}
	raw, err := c.store.s.Get([]byte(sasl2NS), []byte("other"))
	if err != nil {
		t.Fatal(err)
	}
	if err := c.store.s.Batch([]Op{{NS: []byte(sasl2NS), Key: []byte(fastKey), Value: raw}}); err != nil {
		t.Fatal(err)
	}

	if _, ok := c.loadFASTToken(); ok {
		t.Error("loadFASTToken for an undecryptable record: ok = true, want false")
	}
	if !strings.Contains(buf.String(), "fast_token_skipped") || !strings.Contains(buf.String(), "reason=unreadable") {
		t.Errorf("log does not hold fast_token_skipped reason=unreadable:\n%s", buf.String())
	}
}

func TestXEP0484_4_1_TokenNotLogged(t *testing.T) {
	t.Parallel()
	var buf bytes.Buffer
	cfg := testConfig()
	cfg.Logger = slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	c, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	const token = "sh0uldNeverAppearInLogs"
	c.storeFASTToken(fastToken{Mechanism: "HT-SHA-256-EXPR", Token: token, Expiry: time.Now().Add(time.Hour)})
	c.loadFASTToken()
	c.deleteFASTToken("test")
	if strings.Contains(buf.String(), token) {
		t.Errorf("log holds the token:\n%s", buf.String())
	}

	if !strings.Contains(buf.String(), "fast_token_stored") {
		t.Errorf("log does not hold fast_token_stored:\n%s", buf.String())
	}
}
