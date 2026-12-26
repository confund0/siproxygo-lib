// SPDX-License-Identifier: AGPL-3.0-only

package mobile

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net"
	"strconv"

	"github.com/confund0/siproxygo-lib"
)

var (
	regTestDial func(ctx context.Context, _ string) (net.Conn, error)
	regTestTLS  *tls.Config
)

type syncResult struct {
	Value any        `json:"value"`
	Error *errorJSON `json:"error"`
}

func syncResultJSON(value any, ej *errorJSON) string {
	b, err := json.Marshal(syncResult{Value: value, Error: ej})
	if err != nil {
		return `{"value":null,"error":{"code":"panic","text":"result marshal failed"}}`
	}
	return string(b)
}

type regFormResult struct {
	Form         formJSON `json:"form"`
	Legacy       bool     `json:"legacy"`
	Instructions string   `json:"instructions"`
	URL          string   `json:"url"`
}

func RegistrationForm(configJSON string) (res string) {
	defer func() {
		if r := recover(); r != nil {
			res = syncResultJSON(nil, panicError(r))
		}
	}()
	cfg, err := parseRegConfig(configJSON)
	if err != nil {
		return syncResultJSON(nil, inputError(err.Error()))
	}
	rc, tw, err := regCoreConfig(cfg)
	if err != nil {
		return syncResultJSON(nil, inputError(err.Error()))
	}
	if tw != nil {
		defer tw.Close()
	}
	ctx, cancel := context.WithTimeout(context.Background(), callTimeout)
	defer cancel()
	reg, err := bisat.RegistrationForm(ctx, rc)
	if err != nil {
		return syncResultJSON(nil, newError(err))
	}
	return syncResultJSON(regFormResult{
		Form: formToJSON(reg.Form), Legacy: reg.Legacy, Instructions: reg.Instructions, URL: reg.URL,
	}, nil)
}

func Register(configJSON, registrationJSON string) (res string) {
	defer func() {
		if r := recover(); r != nil {
			res = syncResultJSON(nil, panicError(r))
		}
	}()
	cfg, err := parseRegConfig(configJSON)
	if err != nil {
		return syncResultJSON(nil, inputError(err.Error()))
	}
	reg, err := registrationFromJSON(registrationJSON)
	if err != nil {
		return syncResultJSON(nil, inputError(err.Error()))
	}
	rc, tw, err := regCoreConfig(cfg)
	if err != nil {
		return syncResultJSON(nil, inputError(err.Error()))
	}
	if tw != nil {
		defer tw.Close()
	}
	ctx, cancel := context.WithTimeout(context.Background(), callTimeout)
	defer cancel()
	if err := bisat.Register(ctx, rc, reg); err != nil {
		return syncResultJSON(nil, newError(err))
	}
	return syncResultJSON(nil, nil)
}

func registrationFromJSON(raw string) (bisat.Registration, error) {
	var rj regFormResult
	if err := json.Unmarshal([]byte(raw), &rj); err != nil {
		return bisat.Registration{}, fmt.Errorf("invalid json: %w", err)
	}
	return bisat.Registration{
		Form: formFromJSON(rj.Form), Legacy: rj.Legacy, Instructions: rj.Instructions, URL: rj.URL,
	}, nil
}

func regCoreConfig(cfg regConfig) (bisat.RegisterConfig, *traceWriter, error) {
	rc := bisat.RegisterConfig{Domain: cfg.domain}
	switch {
	case regTestDial != nil:
		rc.Dial = regTestDial
	case cfg.host != "":
		rc.Addr = net.JoinHostPort(cfg.host, strconv.Itoa(cfg.port))
	}
	rc.Proxy = cfg.proxy
	rc.TLSPin = cfg.tlsPin
	rc.Preauth = cfg.preauth
	if regTestTLS != nil {
		rc.TLS = regTestTLS
	}
	var tw *traceWriter
	if cfg.tracePath != "" {
		w, err := openTraceWriter(cfg.tracePath, traceMaxSize, nopListener{})
		if err != nil {
			return rc, nil, fmt.Errorf("stanzaTracePath: %w", err)
		}
		tw, rc.StanzaTrace = w, w
	}
	return rc, tw, nil
}
