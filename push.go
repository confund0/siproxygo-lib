// SPDX-License-Identifier: AGPL-3.0-only

package bisat

import (
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"maps"
	"slices"
	"sort"

	"mellium.im/xmlstream"

	"github.com/confund0/siproxygo-lib/internal/xmpp"
	"github.com/confund0/siproxygo-lib/internal/xmpp/form"
	"github.com/confund0/siproxygo-lib/internal/xmpp/jid"
	"github.com/confund0/siproxygo-lib/internal/xmpp/pubsub"
	"github.com/confund0/siproxygo-lib/internal/xmpp/stanza"
)

const nsPush = "urn:xmpp:push:0"

type PushService struct {
	JID     string
	Node    string
	Options map[string]string
}

func (c *Client) EnablePush(ctx context.Context, p PushService) error {
	const op = "enable push"
	if _, err := jid.Parse(p.JID); err != nil {
		return fmt.Errorf("bisat: %s: address: %w: %w", op, err, ErrInvalidArgument)
	}
	c.pushMu.Lock()
	defer c.pushMu.Unlock()
	c.mu.Lock()
	sess := c.sess
	c.mu.Unlock()
	if sess == nil {
		return fmt.Errorf("bisat: %s: %w", op, ErrNotConnected)
	}
	inf, err := c.ownPEPInfo(ctx, op, sess)
	if err != nil {
		return err
	}
	if !slices.Contains(inf.Features, nsPush) {
		c.log.Debug("push not supported", "event", "push_unsupported", "jid", p.JID)
		return fmt.Errorf("bisat: %s: %w", op, ErrNotSupported)
	}
	if err := c.pushIQ(ctx, sess, "enable", p.JID, p.Node, p.Options); err != nil {
		return wrapIQErr(op, err)
	}
	stored := p
	stored.Options = maps.Clone(p.Options)
	c.mu.Lock()
	c.push = &stored
	c.mu.Unlock()
	c.log.Debug("push enabled", "event", "push_enabled", "jid", p.JID)
	return nil
}

func (c *Client) DisablePush(ctx context.Context, service, node string) error {
	const op = "disable push"
	if _, err := jid.Parse(service); err != nil {
		return fmt.Errorf("bisat: %s: address: %w: %w", op, err, ErrInvalidArgument)
	}
	c.pushMu.Lock()
	defer c.pushMu.Unlock()
	c.mu.Lock()
	sess := c.sess
	c.mu.Unlock()
	if sess == nil {
		return fmt.Errorf("bisat: %s: %w", op, ErrNotConnected)
	}
	inf, err := c.ownPEPInfo(ctx, op, sess)
	if err != nil {
		return err
	}
	if !slices.Contains(inf.Features, nsPush) {
		c.log.Debug("push not supported", "event", "push_unsupported", "jid", service)
		return fmt.Errorf("bisat: %s: %w", op, ErrNotSupported)
	}

	c.mu.Lock()
	if c.push != nil && c.push.JID == service && (node == "" || c.push.Node == node) {
		c.push = nil
	}
	c.mu.Unlock()
	if err := c.pushIQ(ctx, sess, "disable", service, node, nil); err != nil {
		return wrapIQErr(op, err)
	}
	c.log.Debug("push disabled", "event", "push_disabled", "jid", service)
	return nil
}

func (c *Client) pushInit(ctx context.Context, sess *xmpp.Session) bool {
	c.pushMu.Lock()
	defer c.pushMu.Unlock()
	c.mu.Lock()
	p := c.push
	c.mu.Unlock()
	if p == nil {
		return true
	}
	if !c.accountHas(nsPush) {
		c.log.Debug("push not supported", "event", "push_unsupported", "jid", p.JID)
		return true
	}
	err := c.pushIQ(ctx, sess, "enable", p.JID, p.Node, p.Options)
	if err == nil {
		c.log.Debug("push re-enabled", "event", "push_reenable", "jid", p.JID)
		return true
	}
	var se stanza.Error
	if errors.As(err, &se) {
		c.log.Debug("push re-enable failed", "event", "push_enable_failed", "jid", p.JID, "err", err)
		return true
	}
	return false
}

func (c *Client) pushIQ(ctx context.Context, sess *xmpp.Session, el, jid, node string, opts map[string]string) error {
	attrs := []xml.Attr{{Name: xml.Name{Local: "jid"}, Value: jid}}
	if node != "" {
		attrs = append(attrs, xml.Attr{Name: xml.Name{Local: "node"}, Value: node})
	}
	var data xml.TokenReader
	if opts != nil {
		keys := make([]string, 0, len(opts))
		for k := range opts {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		fields := []form.Field{form.Hidden("FORM_TYPE", form.Value(pubsub.NSPublishOptions))}
		for _, k := range keys {
			fields = append(fields, form.Text(k, form.Value(opts[k])))
		}
		data, _ = form.New(fields...).Submit()
	}
	payload := xmlstream.Wrap(data, xml.StartElement{Name: xml.Name{Space: nsPush, Local: el}, Attr: attrs})
	bare := sess.LocalAddr().Bare()
	return sess.UnmarshalIQElement(ctx, payload, stanza.IQ{Type: stanza.SetIQ, To: bare}, nil)
}
