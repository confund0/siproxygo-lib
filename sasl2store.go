// SPDX-License-Identifier: AGPL-3.0-only

package bisat

import (
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"time"
)

const (
	sasl2NS = "sasl2"
	uaKey   = "ua"
	fastKey = "fast"
)

type fastToken struct {
	Mechanism string
	Token     string
	Expiry    time.Time
}

func (c *Client) userAgentID() (string, error) {
	v, err := c.store.get([]byte(sasl2NS), []byte(uaKey))
	if err == nil {
		return formatUUID(v), nil
	}
	if !errors.Is(err, ErrNotFound) {
		return "", err
	}
	return c.resetUserAgentID()
}

func (c *Client) resetUserAgentID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	if err := c.store.batch([]Op{{NS: []byte(sasl2NS), Key: []byte(uaKey), Value: b[:]}}); err != nil {
		return "", err
	}
	return formatUUID(b[:]), nil
}

func formatUUID(b []byte) string {
	h := hex.EncodeToString(b)
	return h[:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:]
}

func (c *Client) loadFASTToken() (fastToken, bool) {
	v, err := c.store.get([]byte(sasl2NS), []byte(fastKey))
	if err != nil {
		if !errors.Is(err, ErrNotFound) {
			c.log.Debug("fast token read failed", "event", "fast_token_skipped", "reason", "unreadable", "err", err)
		}
		return fastToken{}, false
	}
	t, ok := decodeFASTToken(v)
	if !ok {
		c.log.Debug("fast token record does not decode", "event", "fast_token_skipped", "reason", "unreadable")
		return fastToken{}, false
	}
	if !time.Now().Before(t.Expiry) {
		c.log.Debug("fast token expired", "event", "fast_token_skipped", "reason", "expired")
		return fastToken{}, false
	}
	return t, true
}

func (c *Client) storeFASTToken(t fastToken) {
	if err := c.store.batch([]Op{{NS: []byte(sasl2NS), Key: []byte(fastKey), Value: encodeFASTToken(t)}}); err != nil {
		c.log.Debug("fast token store failed", "event", "fast_token_store_failed", "err", err)
		return
	}
	c.log.Debug("fast token stored", "event", "fast_token_stored", "mech", t.Mechanism, "expiry", t.Expiry)
}

func (c *Client) deleteFASTToken(reason string) {
	if err := c.store.batch([]Op{{NS: []byte(sasl2NS), Key: []byte(fastKey), Delete: true}}); err != nil {
		c.log.Debug("fast token delete failed", "event", "fast_token_delete_failed", "err", err)
		return
	}
	c.log.Debug("fast token deleted", "event", "fast_token_deleted", "reason", reason)
}

func encodeFASTToken(t fastToken) []byte {
	b := binary.AppendUvarint(nil, uint64(len(t.Mechanism)))
	b = append(b, t.Mechanism...)
	b = binary.BigEndian.AppendUint64(b, uint64(t.Expiry.UnixMilli()))
	return append(b, t.Token...)
}

func decodeFASTToken(v []byte) (fastToken, bool) {
	n, k := binary.Uvarint(v)
	if k <= 0 {
		return fastToken{}, false
	}
	rest := v[k:]
	if n > uint64(len(rest)) {
		return fastToken{}, false
	}
	mech, rest := string(rest[:n]), rest[n:]
	if len(rest) < 8 {
		return fastToken{}, false
	}
	expiry := time.UnixMilli(int64(binary.BigEndian.Uint64(rest[:8])))
	return fastToken{Mechanism: mech, Token: string(rest[8:]), Expiry: expiry}, true
}
