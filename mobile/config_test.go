// SPDX-License-Identifier: AGPL-3.0-only

package mobile

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/confund0/siproxygo-lib"
)

func TestParseConfig_ShowStatus(t *testing.T) {
	raw := fmt.Sprintf(
		`{"jid":"alice@localhost","password":"p","storePath":"x","storeKey":%q,"show":"away","status":"brb"}`,
		validKey(),
	)
	cfg, err := parseConfig(raw)
	if err != nil {
		t.Fatalf("parseConfig: %v", err)
	}
	if cfg.show != "away" || cfg.status != "brb" {
		t.Fatalf("show = %q, status = %q, want away, brb", cfg.show, cfg.status)
	}

	raw = fmt.Sprintf(
		`{"jid":"alice@localhost","password":"p","storePath":"x","storeKey":%q}`,
		validKey(),
	)
	cfg, err = parseConfig(raw)
	if err != nil {
		t.Fatalf("parseConfig: %v", err)
	}
	if cfg.show != "" || cfg.status != "" {
		t.Fatalf("show = %q, status = %q, want empty defaults", cfg.show, cfg.status)
	}
}

func TestParseConfig_BadShow(t *testing.T) {
	raw := fmt.Sprintf(
		`{"jid":"alice@localhost","password":"p","storePath":"x","storeKey":%q,"show":"busy"}`,
		validKey(),
	)
	_, err := parseConfig(raw)
	if err == nil || !strings.HasPrefix(err.Error(), "show:") {
		t.Fatalf("err = %v, want show: prefix", err)
	}
}

func TestParseConfig_Proxy(t *testing.T) {
	good := []string{"socks5://127.0.0.1:1080", "http://u:secret@127.0.0.1:8080"}
	for _, p := range good {
		raw := fmt.Sprintf(
			`{"jid":"alice@localhost","password":"p","storePath":"x","storeKey":%q,"proxy":%q}`,
			validKey(), p,
		)
		cfg, err := parseConfig(raw)
		if err != nil {
			t.Fatalf("parseConfig(%q): %v", p, err)
		}
		if cfg.proxy != p {
			t.Fatalf("proxy = %q, want %q", cfg.proxy, p)
		}

		rc, err := parseRegConfig(fmt.Sprintf(`{"domain":"localhost","proxy":%q}`, p))
		if err != nil {
			t.Fatalf("parseRegConfig(%q): %v", p, err)
		}
		if rc.proxy != p {
			t.Fatalf("reg proxy = %q, want %q", rc.proxy, p)
		}
	}

	bad := []string{"ftp://x", "socks5://u:secret@127.0.0.1", "socks5://u:se%zzcret@h:1"}
	for _, p := range bad {
		_, err := parseConfig(fmt.Sprintf(
			`{"jid":"alice@localhost","password":"p","storePath":"x","storeKey":%q,"proxy":%q}`,
			validKey(), p,
		))
		if err == nil || !strings.HasPrefix(err.Error(), "proxy:") {
			t.Fatalf("parseConfig(%q) err = %v, want proxy: prefix", p, err)
		}
		if strings.Contains(err.Error(), "secret") || strings.Contains(err.Error(), p) {
			t.Fatalf("parseConfig(%q) err = %v, leaks the URL", p, err)
		}

		_, err = parseRegConfig(fmt.Sprintf(`{"domain":"localhost","proxy":%q}`, p))
		if err == nil || !strings.HasPrefix(err.Error(), "proxy:") {
			t.Fatalf("parseRegConfig(%q) err = %v, want proxy: prefix", p, err)
		}
		if strings.Contains(err.Error(), "secret") || strings.Contains(err.Error(), p) {
			t.Fatalf("parseRegConfig(%q) err = %v, leaks the URL", p, err)
		}
	}
}

func TestParseConfig_TLSPin(t *testing.T) {
	good := []string{"", strings.Repeat("ab", 32), strings.Repeat("AB", 32)}
	for _, p := range good {
		raw := fmt.Sprintf(
			`{"jid":"alice@localhost","password":"p","storePath":"x","storeKey":%q,"tlsPin":%q}`,
			validKey(), p,
		)
		cfg, err := parseConfig(raw)
		if err != nil {
			t.Fatalf("parseConfig(%q): %v", p, err)
		}
		if cfg.tlsPin != p {
			t.Fatalf("tlsPin = %q, want %q", cfg.tlsPin, p)
		}

		rc, err := parseRegConfig(fmt.Sprintf(`{"domain":"localhost","tlsPin":%q}`, p))
		if err != nil {
			t.Fatalf("parseRegConfig(%q): %v", p, err)
		}
		if rc.tlsPin != p {
			t.Fatalf("reg tlsPin = %q, want %q", rc.tlsPin, p)
		}
	}

	bad := []string{strings.Repeat("ab", 31), strings.Repeat("ab", 33), strings.Repeat("zz", 32)}
	for _, p := range bad {
		_, err := parseConfig(fmt.Sprintf(
			`{"jid":"alice@localhost","password":"p","storePath":"x","storeKey":%q,"tlsPin":%q}`,
			validKey(), p,
		))
		if err == nil || !strings.HasPrefix(err.Error(), "tlsPin:") {
			t.Fatalf("parseConfig(%q) err = %v, want tlsPin: prefix", p, err)
		}

		_, err = parseRegConfig(fmt.Sprintf(`{"domain":"localhost","tlsPin":%q}`, p))
		if err == nil || !strings.HasPrefix(err.Error(), "tlsPin:") {
			t.Fatalf("parseRegConfig(%q) err = %v, want tlsPin: prefix", p, err)
		}
	}
}

func TestParseConfig_Features(t *testing.T) {
	base := `{"jid":"alice@localhost","password":"p","storePath":"x","storeKey":%q%s}`

	raw := fmt.Sprintf(base, validKey(), "")
	cfg, err := parseConfig(raw)
	if err != nil {
		t.Fatalf("parseConfig: %v", err)
	}
	if cfg.off != nil {
		t.Fatalf("off = %v, want nil", cfg.off)
	}

	raw = fmt.Sprintf(base, validKey(), `,"features":{"calls":false,"idle":true}`)
	cfg, err = parseConfig(raw)
	if err != nil {
		t.Fatalf("parseConfig: %v", err)
	}
	if !slices.Equal(cfg.off, []bisat.Feature{bisat.FeatureCalls}) {
		t.Fatalf("off = %v, want [calls]", cfg.off)
	}

	raw = fmt.Sprintf(base, validKey(),
		`,"features":{"calls":false,"chatStates":false,"correction":false,"idle":false,"receipts":false}`)
	cfg, err = parseConfig(raw)
	if err != nil {
		t.Fatalf("parseConfig: %v", err)
	}
	want := []bisat.Feature{bisat.FeatureCalls, bisat.FeatureChatStates, bisat.FeatureCorrection, bisat.FeatureIdle, bisat.FeatureReceipts}
	if !slices.Equal(cfg.off, want) {
		t.Fatalf("off = %v, want %v", cfg.off, want)
	}

	raw = fmt.Sprintf(base, validKey(), `,"features":{"bogus":false}`)
	if _, err := parseConfig(raw); err == nil || !strings.Contains(err.Error(), "unknown key") {
		t.Fatalf("err = %v, want unknown key error", err)
	}

	raw = fmt.Sprintf(base, validKey(), `,"features":{"calls":"no"}`)
	if _, err := parseConfig(raw); err == nil {
		t.Fatalf("err = nil, want a json error")
	}
}

func TestParseConfig_BTBV(t *testing.T) {
	base := `{"jid":"alice@localhost","password":"p","storePath":"x","storeKey":%q%s}`

	raw := fmt.Sprintf(base, validKey(), "")
	cfg, err := parseConfig(raw)
	if err != nil {
		t.Fatalf("parseConfig: %v", err)
	}
	if !cfg.btbv {
		t.Fatalf("btbv absent: got false, want true")
	}

	raw = fmt.Sprintf(base, validKey(), `,"btbv":true`)
	if cfg, err = parseConfig(raw); err != nil {
		t.Fatalf("parseConfig: %v", err)
	}
	if !cfg.btbv {
		t.Fatalf("btbv true: got false, want true")
	}

	raw = fmt.Sprintf(base, validKey(), `,"btbv":false`)
	if cfg, err = parseConfig(raw); err != nil {
		t.Fatalf("parseConfig: %v", err)
	}
	if cfg.btbv {
		t.Fatalf("btbv false: got true, want false")
	}

	raw = fmt.Sprintf(base, validKey(), `,"btbv":"x"`)
	if _, err := parseConfig(raw); err == nil {
		t.Fatalf("err = nil, want a json error")
	}
}

func TestParseConfig_DeviceLabel(t *testing.T) {
	base := `{"jid":"alice@localhost","password":"p","storePath":"x","storeKey":%q%s}`

	raw := fmt.Sprintf(base, validKey(), `,"deviceLabel":"Bisat phone"`)
	cfg, err := parseConfig(raw)
	if err != nil {
		t.Fatalf("parseConfig: %v", err)
	}
	if cfg.deviceLabel != "Bisat phone" {
		t.Fatalf("deviceLabel = %q, want %q", cfg.deviceLabel, "Bisat phone")
	}

	raw = fmt.Sprintf(base, validKey(), "")
	if cfg, err = parseConfig(raw); err != nil {
		t.Fatalf("parseConfig: %v", err)
	}
	if cfg.deviceLabel != "" {
		t.Fatalf("deviceLabel absent: got %q, want empty", cfg.deviceLabel)
	}
}

func TestParseConfig_FirstCatchUp(t *testing.T) {
	base := `{"jid":"alice@localhost","password":"p","storePath":"x","storeKey":%q%s}`

	raw := fmt.Sprintf(base, validKey(), `,"firstCatchUp":100`)
	cfg, err := parseConfig(raw)
	if err != nil {
		t.Fatalf("parseConfig: %v", err)
	}
	if cfg.firstCatchUp != 100 {
		t.Fatalf("firstCatchUp = %d, want 100", cfg.firstCatchUp)
	}

	raw = fmt.Sprintf(base, validKey(), "")
	if cfg, err = parseConfig(raw); err != nil {
		t.Fatalf("parseConfig: %v", err)
	}
	if cfg.firstCatchUp != 0 {
		t.Fatalf("firstCatchUp absent: got %d, want 0", cfg.firstCatchUp)
	}
}
