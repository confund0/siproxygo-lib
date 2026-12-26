// SPDX-License-Identifier: AGPL-3.0-only

package bisat

import (
	"context"
	"fmt"
	"slices"

	"github.com/confund0/siproxygo-lib/internal/xmpp"
	"github.com/confund0/siproxygo-lib/internal/xmpp/blocklist"
	"github.com/confund0/siproxygo-lib/internal/xmpp/jid"
	"github.com/confund0/siproxygo-lib/internal/xmpp/stanza"
)

func (c *Client) Block(ctx context.Context, jids ...string) error {
	return c.blocklistSet(ctx, "block", jids, func(ctx context.Context, sess *xmpp.Session, j ...jid.JID) error {
		return blocklist.AddIQ(ctx, stanza.IQ{}, sess, j...)
	})
}

func (c *Client) Unblock(ctx context.Context, jids ...string) error {
	return c.blocklistSet(ctx, "unblock", jids, func(ctx context.Context, sess *xmpp.Session, j ...jid.JID) error {
		return blocklist.RemoveIQ(ctx, stanza.IQ{}, sess, j...)
	})
}

func (c *Client) UnblockAll(ctx context.Context) error {
	const op = "unblock all"
	sess, err := c.blocklistSess(ctx, op)
	if err != nil {
		return err
	}
	if err := c.blocklistGet(sess); err != nil {
		return wrapIQErr(op, err)
	}
	if err := blocklist.RemoveAll(ctx, sess); err != nil {
		return wrapIQErr(op, err)
	}
	return nil
}

func (c *Client) blocklistSet(ctx context.Context, op string, jids []string, doIQ func(context.Context, *xmpp.Session, ...jid.JID) error) error {
	if len(jids) == 0 {
		return fmt.Errorf("bisat: %s: no JID: %w", op, ErrInvalidArgument)
	}
	js := make([]jid.JID, len(jids))
	for i, s := range jids {
		j, err := jid.Parse(s)
		if err != nil {
			return fmt.Errorf("bisat: %s: address: %w: %w", op, err, ErrInvalidArgument)
		}
		js[i] = j
	}
	sess, err := c.blocklistSess(ctx, op)
	if err != nil {
		return err
	}
	if err := c.blocklistGet(sess); err != nil {
		return wrapIQErr(op, err)
	}
	if err := doIQ(ctx, sess, js...); err != nil {
		return wrapIQErr(op, err)
	}
	return nil
}

func (c *Client) blocklistSess(ctx context.Context, op string, features ...string) (*xmpp.Session, error) {
	c.mu.Lock()
	sess := c.sess
	c.mu.Unlock()
	if sess == nil {
		return nil, fmt.Errorf("bisat: %s: %w", op, ErrNotConnected)
	}
	inf, err := c.discoInfo(ctx, op, sess.LocalAddr().Domain().String(), "")
	if err != nil {
		return nil, err
	}
	if !slices.Contains(inf.Features, blocklist.NS) {
		c.log.Debug("blocklist not supported", "event", "blocking_unsupported")
		return nil, fmt.Errorf("bisat: %s: %w", op, ErrNotSupported)
	}
	for _, f := range features {
		if !slices.Contains(inf.Features, f) {
			c.log.Debug("reporting not supported", "event", "reporting_unsupported")
			return nil, fmt.Errorf("bisat: %s: %w", op, ErrNotSupported)
		}
	}
	return sess, nil
}

type ReportReason string

const (
	ReasonSpam  ReportReason = "urn:xmpp:reporting:spam"
	ReasonAbuse ReportReason = "urn:xmpp:reporting:abuse"
)

type AbuseReport struct {
	JID          string
	Reason       ReportReason
	Text         string
	Lang         string
	StanzaIDs    []string
	By           string
	ReportOrigin bool
	ThirdParty   bool
}

func (c *Client) ReportAndBlock(ctx context.Context, reports ...AbuseReport) error {
	const op = "report and block"
	if len(reports) == 0 {
		return fmt.Errorf("bisat: %s: no report: %w", op, ErrInvalidArgument)
	}
	items := make([]blocklist.Item, len(reports))
	for i, r := range reports {
		j, err := jid.Parse(r.JID)
		if err != nil {
			return fmt.Errorf("bisat: %s: address: %w: %w", op, err, ErrInvalidArgument)
		}
		if r.Reason == "" {
			return fmt.Errorf("bisat: %s: no reason: %w", op, ErrInvalidArgument)
		}
		by := c.jid.Bare()
		if r.By != "" {
			if by, err = jid.Parse(r.By); err != nil {
				return fmt.Errorf("bisat: %s: by address: %w: %w", op, err, ErrInvalidArgument)
			}
		}
		ids := make([]stanza.ID, len(r.StanzaIDs))
		for k, id := range r.StanzaIDs {
			if id == "" {
				return fmt.Errorf("bisat: %s: empty stanza-id: %w", op, ErrInvalidArgument)
			}
			ids[k] = stanza.ID{ID: id, By: by}
		}
		items[i] = blocklist.Item{
			JID:          j,
			Reason:       blocklist.ReportReason(r.Reason),
			Text:         r.Text,
			Lang:         r.Lang,
			StanzaIDs:    ids,
			ReportOrigin: r.ReportOrigin,
			ThirdParty:   r.ThirdParty,
		}
	}
	sess, err := c.blocklistSess(ctx, op, blocklist.NSReporting)
	if err != nil {
		return err
	}
	if err := c.blocklistGet(sess); err != nil {
		return wrapIQErr(op, err)
	}
	if err := blocklist.ReportIQ(ctx, stanza.IQ{}, sess, items...); err != nil {
		return wrapIQErr(op, err)
	}
	c.log.Debug("abuse report sent", "event", "abuse_report_sent", "count", len(items))
	return nil
}
