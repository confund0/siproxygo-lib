// SPDX-License-Identifier: AGPL-3.0-only

package bisat

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"time"
)

const nsSOS = "urn:xmpp:sos:0"

const maxOutageStatusSize = 64 << 10

type OutageStatus struct {
	Outage      bool
	Planned     bool
	Beginning   time.Time
	ExpectedEnd time.Time
	Message     map[string]string
}

func (c *Client) OutageStatus(ctx context.Context) (OutageStatus, error) {
	const op = "outage status"
	addrs, err := c.loadOutageAddrs()
	if err != nil {
		return OutageStatus{}, fmt.Errorf("bisat: %s: %w", op, err)
	}
	if len(addrs) == 0 {
		return OutageStatus{}, fmt.Errorf("bisat: %s: %w", op, ErrNotSupported)
	}
	var lastErr error
	for _, addr := range addrs {
		st, err := c.fetchOutageStatus(ctx, addr)
		if err == nil {
			return st, nil
		}
		lastErr = err
	}
	return OutageStatus{}, fmt.Errorf("bisat: %s: %w", op, lastErr)
}

func (c *Client) fetchOutageStatus(ctx context.Context, addr string) (OutageStatus, error) {
	host := outageHost(addr)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, addr, nil)
	if err != nil {
		c.log.Debug("outage fetch failed", "event", "outage_fetch_failed", "host", host, "err", err)
		return OutageStatus{}, err
	}
	hc := c.httpClient()
	hc.CheckRedirect = outageRedirect
	resp, err := hc.Do(req)
	if err != nil {
		err = httpErr(err)
		c.log.Debug("outage fetch failed", "event", "outage_fetch_failed", "host", host, "err", err)
		return OutageStatus{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
		err := &HTTPStatusError{Code: resp.StatusCode}
		c.log.Debug("outage fetch failed", "event", "outage_fetch_failed", "host", host, "err", err)
		return OutageStatus{}, err
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxOutageStatusSize+1))
	if err != nil {
		c.log.Debug("outage fetch failed", "event", "outage_fetch_failed", "host", host, "err", err)
		return OutageStatus{}, err
	}
	if len(b) > maxOutageStatusSize {
		c.log.Debug("outage fetch failed", "event", "outage_fetch_failed", "host", host, "err", ErrBadOutageStatus)
		return OutageStatus{}, ErrBadOutageStatus
	}
	st, err := parseOutageStatus(b)
	if err != nil {
		c.log.Debug("outage fetch failed", "event", "outage_fetch_failed", "host", host, "err", err)
		return OutageStatus{}, err
	}
	c.log.Debug("outage status", "event", "outage_status", "host", host, "outage", st.Outage, "planned", st.Planned)
	return st, nil
}

func outageHost(addr string) string {
	u, err := url.Parse(addr)
	if err != nil {
		return ""
	}
	return u.Host
}

func outageRedirect(req *http.Request, via []*http.Request) error {
	if via[0].URL.Scheme != "http" {
		return checkHTTPSRedirect(req, via)
	}
	if req.URL.Scheme != "http" && req.URL.Scheme != "https" {
		return errNonHTTPSRedirect
	}
	if len(via) >= 10 {
		return errors.New("bisat: too many redirects")
	}
	return nil
}

func outageAddrs(inf DiscoInfo) []string {
	var out []string
	for _, f := range inf.Forms {
		if f.Type != nsSOS {
			continue
		}
		for _, v := range f.Fields["external-status-addresses"] {
			u, err := url.Parse(v)
			if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
				continue
			}
			out = append(out, v)
		}
	}
	return out
}

func (c *Client) saveOutageAddrs(inf DiscoInfo) {
	addrs := outageAddrs(inf)
	old, err := c.loadOutageAddrs()
	if err != nil {
		c.log.Debug("outage store read failed", "event", "outage_store_failed", "err", err)
	} else if slices.Equal(old, addrs) {
		return
	}
	op := Op{NS: []byte(sosNS), Key: []byte(sosAddrKey), Delete: len(addrs) == 0}
	if !op.Delete {
		v, err := json.Marshal(addrs)
		if err != nil {
			c.log.Debug("outage store failed", "event", "outage_store_failed", "err", err)
			return
		}
		op.Value = v
	}
	if err := c.store.batch([]Op{op}); err != nil {
		c.log.Debug("outage store failed", "event", "outage_store_failed", "err", err)
		return
	}
	if op.Delete {
		c.log.Debug("outage addresses cleared", "event", "outage_addrs_cleared")
	} else {
		c.log.Debug("outage addresses saved", "event", "outage_addrs_saved", "count", len(addrs))
	}
}

func (c *Client) loadOutageAddrs() ([]string, error) {
	v, err := c.store.get([]byte(sosNS), []byte(sosAddrKey))
	if errors.Is(err, ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var addrs []string
	if err := json.Unmarshal(v, &addrs); err != nil {
		return nil, err
	}
	return addrs, nil
}

var outageKnownFields = []string{"beginning", "planned", "expected_end", "message"}

func parseOutageStatus(b []byte) (OutageStatus, error) {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(b, &raw); err != nil {
		return OutageStatus{}, fmt.Errorf("bisat: %w: %w", ErrBadOutageStatus, err)
	}
	if raw == nil {

		return OutageStatus{}, ErrBadOutageStatus
	}
	known := false
	for _, k := range outageKnownFields {
		if _, ok := raw[k]; ok {
			known = true
			break
		}
	}
	if !known {
		return OutageStatus{}, nil
	}
	var st OutageStatus
	st.Outage = true
	if v, ok := raw["beginning"]; ok {
		var s string
		if err := json.Unmarshal(v, &s); err == nil {
			if t, err := time.Parse(time.RFC3339, s); err == nil {
				st.Beginning = t
			}
		}
	}
	if st.Beginning.IsZero() {

		return OutageStatus{}, ErrBadOutageStatus
	}
	if v, ok := raw["expected_end"]; ok {
		var s string
		if err := json.Unmarshal(v, &s); err == nil {
			if t, err := time.Parse(time.RFC3339, s); err == nil {
				st.ExpectedEnd = t
			}
		}
	}
	if v, ok := raw["planned"]; ok {
		var p bool
		if err := json.Unmarshal(v, &p); err == nil {
			st.Planned = p
		}
	}
	if v, ok := raw["message"]; ok {
		var m map[string]json.RawMessage
		if err := json.Unmarshal(v, &m); err == nil && m != nil {
			msgs := make(map[string]string, len(m))
			for k, mv := range m {
				var s string
				if err := json.Unmarshal(mv, &s); err == nil {
					msgs[k] = s
				}
			}
			st.Message = msgs
		}
	}
	return st, nil
}
