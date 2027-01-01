// SPDX-License-Identifier: AGPL-3.0-only

package mobile

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"slices"

	"github.com/confund0/siproxygo-lib"
	"github.com/confund0/siproxygo-lib/internal/proxydial"
	"github.com/confund0/siproxygo-lib/internal/xmpp/jid"
)

type configJSON struct {
	JID        string `json:"jid"`
	Password   string `json:"password"`
	Host       string `json:"host"`
	Port       int    `json:"port"`
	StorePath  string `json:"storePath"`
	StoreKey   string `json:"storeKey"`
	ClientName string `json:"clientName"`
	Debug      bool   `json:"debug"`
	AllowSHA1  bool   `json:"allowSHA1"`
	Show       string `json:"show"`
	Status     string `json:"status"`

	Proxy string `json:"proxy"`

	TLSPin string `json:"tlsPin"`

	StanzaTracePath string `json:"stanzaTracePath"`

	Features map[string]bool `json:"features"`

	BTBV *bool `json:"btbv"`

	DeviceLabel string `json:"deviceLabel"`

	FirstCatchUp int `json:"firstCatchUp"`
}

type parsedConfig struct {
	jid          string
	password     string
	host         string
	port         int
	storePath    string
	storeKey     []byte
	clientName   string
	debug        bool
	allowSHA1    bool
	show         string
	status       string
	proxy        string
	tlsPin       string
	tracePath    string
	off          []bisat.Feature
	btbv         bool
	deviceLabel  string
	firstCatchUp int
}

func parseConfig(raw string) (parsedConfig, error) {
	var cj configJSON
	if err := json.Unmarshal([]byte(raw), &cj); err != nil {
		return parsedConfig{}, fmt.Errorf("invalid json: %w", err)
	}
	if cj.JID == "" {
		return parsedConfig{}, fmt.Errorf("jid is required")
	}
	if _, err := jid.Parse(cj.JID); err != nil {
		return parsedConfig{}, fmt.Errorf("jid: %w", err)
	}
	if cj.StorePath == "" {
		return parsedConfig{}, fmt.Errorf("storePath is required")
	}
	if cj.StoreKey == "" {
		return parsedConfig{}, fmt.Errorf("storeKey is required")
	}
	key, err := base64.StdEncoding.DecodeString(cj.StoreKey)
	if err != nil {
		return parsedConfig{}, fmt.Errorf("storeKey: not base64: %w", err)
	}
	if len(key) != 32 {
		return parsedConfig{}, fmt.Errorf("storeKey: must decode to 32 bytes, got %d", len(key))
	}
	if !validShow(cj.Show) {
		return parsedConfig{}, fmt.Errorf("show: bad value %q", cj.Show)
	}
	port, err := checkHostPort(cj.Host, cj.Port)
	if err != nil {
		return parsedConfig{}, err
	}
	if cj.Proxy != "" {
		if _, err := proxydial.New(cj.Proxy); err != nil {
			return parsedConfig{}, fmt.Errorf("proxy: %w", err)
		}
	}
	if err := checkPin(cj.TLSPin); err != nil {
		return parsedConfig{}, err
	}
	off, err := parseFeatures(cj.Features)
	if err != nil {
		return parsedConfig{}, err
	}
	return parsedConfig{
		jid:          cj.JID,
		password:     cj.Password,
		host:         cj.Host,
		port:         port,
		storePath:    cj.StorePath,
		storeKey:     key,
		clientName:   cj.ClientName,
		debug:        cj.Debug,
		allowSHA1:    cj.AllowSHA1,
		show:         cj.Show,
		status:       cj.Status,
		proxy:        cj.Proxy,
		tlsPin:       cj.TLSPin,
		tracePath:    cj.StanzaTracePath,
		off:          off,
		btbv:         cj.BTBV == nil || *cj.BTBV,
		deviceLabel:  cj.DeviceLabel,
		firstCatchUp: cj.FirstCatchUp,
	}, nil
}

func parseFeatures(features map[string]bool) ([]bisat.Feature, error) {
	var off []bisat.Feature
	for _, key := range slices.Sorted(maps.Keys(features)) {
		var f bisat.Feature
		switch key {
		case string(bisat.FeatureCalls):
			f = bisat.FeatureCalls
		case string(bisat.FeatureReceipts):
			f = bisat.FeatureReceipts
		case string(bisat.FeatureCorrection):
			f = bisat.FeatureCorrection
		case string(bisat.FeatureIdle):
			f = bisat.FeatureIdle
		case string(bisat.FeatureChatStates):
			f = bisat.FeatureChatStates
		default:
			return nil, fmt.Errorf("features: unknown key %q", key)
		}
		if !features[key] {
			off = append(off, f)
		}
	}
	return off, nil
}

func validShow(show string) bool {
	switch show {
	case "", "away", "chat", "dnd", "xa":
		return true
	}
	return false
}

func checkHostPort(host string, port int) (int, error) {
	if port < 0 || port > 65535 {
		return 0, fmt.Errorf("port: out of range")
	}
	if host == "" && port != 0 {
		return 0, fmt.Errorf("port needs a host")
	}
	if host != "" && port == 0 {
		port = 5222
	}
	return port, nil
}

func checkPin(p string) error {
	if p == "" {
		return nil
	}
	b, err := hex.DecodeString(p)
	if err != nil || len(b) != 32 {
		return fmt.Errorf("tlsPin: must be 64 hex chars")
	}
	return nil
}

type regConfigJSON struct {
	Domain          string `json:"domain"`
	Host            string `json:"host"`
	Port            int    `json:"port"`
	Proxy           string `json:"proxy"`
	TLSPin          string `json:"tlsPin"`
	StanzaTracePath string `json:"stanzaTracePath"`
	Preauth         string `json:"preauth"`
}

type regConfig struct {
	domain    string
	host      string
	port      int
	proxy     string
	tlsPin    string
	tracePath string
	preauth   string
}

func parseRegConfig(raw string) (regConfig, error) {
	var cj regConfigJSON
	if err := json.Unmarshal([]byte(raw), &cj); err != nil {
		return regConfig{}, fmt.Errorf("invalid json: %w", err)
	}

	port, err := checkHostPort(cj.Host, cj.Port)
	if err != nil {
		return regConfig{}, err
	}
	if cj.Proxy != "" {
		if _, err := proxydial.New(cj.Proxy); err != nil {
			return regConfig{}, fmt.Errorf("proxy: %w", err)
		}
	}
	if err := checkPin(cj.TLSPin); err != nil {
		return regConfig{}, err
	}
	return regConfig{domain: cj.Domain, host: cj.Host, port: port, proxy: cj.Proxy, tlsPin: cj.TLSPin, tracePath: cj.StanzaTracePath, preauth: cj.Preauth}, nil
}
