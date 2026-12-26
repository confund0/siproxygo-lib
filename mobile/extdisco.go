// SPDX-License-Identifier: AGPL-3.0-only

package mobile

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/confund0/siproxygo-lib"
)

type extServiceJSON struct {
	Type       string `json:"type"`
	Host       string `json:"host"`
	Port       int    `json:"port,omitempty"`
	Transport  string `json:"transport,omitempty"`
	Username   string `json:"username,omitempty"`
	Password   string `json:"password,omitempty"`
	Expires    int64  `json:"expires,omitempty"`
	Restricted bool   `json:"restricted"`
	Name       string `json:"name,omitempty"`
}

func extServicesToJSON(svcs []bisat.ExternalService) []extServiceJSON {
	out := make([]extServiceJSON, len(svcs))
	for i, s := range svcs {
		out[i] = extServiceJSON{
			Type: s.Type, Host: s.Host, Port: s.Port, Transport: s.Transport,
			Username: s.Username, Password: s.Password,
			Expires: unixMillis(s.Expires), Restricted: s.Restricted, Name: s.Name,
		}
	}
	return out
}

func (c *Client) ExternalServices() (reqID string) {
	defer c.recoverPanic("ExternalServices")
	return c.do("ExternalServices", func(ctx context.Context, core *bisat.Client) (any, error) {
		svcs, err := core.ExternalServices(ctx)
		if err != nil {
			return nil, err
		}
		return extServicesToJSON(svcs), nil
	})
}

type iceServerJSON struct {
	URL      string `json:"url"`
	Username string `json:"username,omitempty"`
	Password string `json:"password,omitempty"`
}

type iceConfigJSON struct {
	RelayOnly bool            `json:"relayOnly"`
	Servers   []iceServerJSON `json:"servers"`
}

func iceConfigToJSON(cfg *bisat.ICEConfig) iceConfigJSON {
	out := iceConfigJSON{RelayOnly: cfg.RelayOnly, Servers: make([]iceServerJSON, len(cfg.Servers))}
	for i, s := range cfg.Servers {
		out.Servers[i] = iceServerJSON{URL: s.URL, Username: s.Username, Password: s.Password}
	}
	return out
}

type iceStore struct {
	value any
	cfg   *bisat.ICEConfig
}

func extServicesOrEmpty(l Listener, svcs []bisat.ExternalService, err error) ([]bisat.ExternalService, error) {
	var se *bisat.StanzaError
	if errors.As(err, &se) {
		safeLog(l, fmt.Sprintf("level=DEBUG event=ext_services_unavailable err=%q", err.Error()))
		return nil, nil
	}
	return svcs, err
}

func (c *Client) IceServers() (reqID string) {
	defer c.recoverPanic("IceServers")
	return c.do("IceServers", func(ctx context.Context, core *bisat.Client) (any, error) {
		svcs, err := core.ExternalServices(ctx)
		svcs, err = extServicesOrEmpty(c.l, svcs, err)
		if err != nil {
			return nil, err
		}
		cfg, err := core.ICEConfig(svcs)
		if err != nil {
			return nil, err
		}
		return iceStore{value: iceConfigToJSON(cfg), cfg: cfg}, nil
	})
}

func (c *Client) CloseIceServers(reqID string) (reqID2 string) {
	defer c.recoverPanic("CloseIceServers")
	id := newRequestID()
	go func() {
		res := resultEvent{ID: id, Op: "CloseIceServers"}
		defer func() {
			if r := recover(); r != nil {
				res.Error = panicError(r)
			}
			b, _ := json.Marshal(res)
			safeEvent(c.l, "result", string(b))
		}()
		c.mu.Lock()
		cfg := c.iceConfigs[reqID]
		delete(c.iceConfigs, reqID)
		c.mu.Unlock()
		if cfg != nil {
			cfg.Close()
		}
	}()
	return id
}
