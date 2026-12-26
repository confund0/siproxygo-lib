// SPDX-License-Identifier: AGPL-3.0-only

package bisat

import (
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"slices"
	"sort"
	"strings"

	"mellium.im/xmlstream"

	"github.com/confund0/siproxygo-lib/internal/xmpp"
	"github.com/confund0/siproxygo-lib/internal/xmpp/jid"
	"github.com/confund0/siproxygo-lib/internal/xmpp/pubsub"
	"github.com/confund0/siproxygo-lib/internal/xmpp/stanza"
)

const maxPEPItems = 10000

var preconditionNotMet = xml.Name{Space: pubsub.NSErrors, Local: "precondition-not-met"}

type pepItem struct{ ID, Payload string }

func (c *Client) publishPEP(ctx context.Context, node, id, payload string, opts map[string]string) (string, error) {
	const op = "publish pep"
	if err := oneElement(payload); err != nil {
		return "", fmt.Errorf("bisat: %s: payload: %w", op, err)
	}
	c.mu.Lock()
	sess := c.sess
	c.mu.Unlock()
	if sess == nil {
		return "", fmt.Errorf("bisat: %s: %w", op, ErrNotConnected)
	}
	inf, err := c.ownPEPInfo(ctx, op, sess)
	if err != nil {
		return "", err
	}

	if !slices.ContainsFunc(inf.Identities, func(i DiscoIdentity) bool { return i.Category == "pubsub" && i.Type == "pep" }) {
		c.log.Debug("pep not supported", "event", "pep_not_supported", "reason", "no pep identity")
		return "", fmt.Errorf("bisat: %s: %w", op, ErrNotSupported)
	}
	if opts != nil && !slices.Contains(inf.Features, pubsub.NSPublishOptions) {
		c.log.Debug("pep not supported", "event", "pep_not_supported", "reason", "no publish-options")
		return "", fmt.Errorf("bisat: %s: publish-options: %w", op, ErrNotSupported)
	}

	keys := make([]string, 0, len(opts))
	for k := range opts {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	c.log.Debug("pep publish", "event", "pep_publish", "node", node, "id", id, "opts", keys)

	dropDecls := xmlstream.RemoveAttr(func(_ xml.StartElement, a xml.Attr) bool { return a.Name.Space == "xmlns" })
	publish := func() (string, error) {
		return pubsub.PublishOptsIQ(ctx, sess, stanza.IQ{}, node, id, opts, dropDecls(xml.NewDecoder(strings.NewReader(payload))))
	}
	got, err := publish()
	var se stanza.Error
	if opts != nil && errors.As(err, &se) && se.Condition == stanza.Conflict && se.App == preconditionNotMet {
		c.log.Debug("pep precondition not met", "event", "pep_precondition", "node", node)
		if err := pubsub.ReconfigureIQ(ctx, sess, stanza.IQ{}, node, opts); err != nil {
			c.log.Debug("pep reconfigure failed", "event", "pep_reconfigure_failed", "node", node, "err", err)
			return "", wrapIQErr(op, err)
		}
		got, err = publish()
	}
	if err != nil {
		c.log.Debug("pep publish failed", "event", "pep_publish_failed", "node", node, "err", err)
		return "", wrapIQErr(op, err)
	}
	return got, nil
}

func (c *Client) ownPEPInfo(ctx context.Context, op string, sess *xmpp.Session) (DiscoInfo, error) {
	c.mu.Lock()
	inf, ok := c.pepInfo, c.pepSess == sess
	c.mu.Unlock()
	if ok {
		return inf, nil
	}
	inf, err := c.discoInfo(ctx, op, sess.LocalAddr().Bare().String(), "")
	if err != nil {
		return DiscoInfo{}, err
	}
	c.mu.Lock()
	c.pepSess, c.pepInfo = sess, inf
	c.mu.Unlock()
	return inf, nil
}

func oneElement(s string) error {
	d := xml.NewDecoder(strings.NewReader(s))
	depth, n := 0, 0
	for {
		tok, err := d.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		switch tok := tok.(type) {
		case xml.StartElement:
			if depth == 0 {
				n++
			}
			depth++
		case xml.EndElement:
			depth--
		case xml.CharData:
			if depth == 0 && len(bytes.TrimSpace(tok)) > 0 {
				return errors.New("text outside the element")
			}
		default:
			if depth == 0 {
				return fmt.Errorf("%T outside the element", tok)
			}
		}
	}
	if n != 1 {
		return fmt.Errorf("%d elements, want 1", n)
	}
	return nil
}

func (c *Client) pepItems(ctx context.Context, to, node, id string, maxItems uint64) ([]pepItem, error) {
	const op = "pep items"
	var j jid.JID
	if to != "" {
		var err error
		if j, err = jid.Parse(to); err != nil {
			return nil, fmt.Errorf("bisat: %s: address: %w", op, err)
		}
	}
	c.mu.Lock()
	sess := c.sess
	c.mu.Unlock()
	if sess == nil {
		return nil, fmt.Errorf("bisat: %s: %w", op, ErrNotConnected)
	}
	q := pubsub.Query{Node: node, Item: id, MaxItems: maxItems}

	iter := pubsub.FetchIQ(ctx, sess, stanza.IQ{To: j}, q)
	var list []pepItem
	var err error
	for err == nil && iter.Next() {
		if len(list) == maxPEPItems {
			err = fmt.Errorf("more than %d items", maxPEPItems)
			break
		}
		itemID, r := iter.Item()
		var p string
		p, err = encodePayload(r)
		list = append(list, pepItem{ID: itemID, Payload: p})
	}
	if err == nil {
		err = iter.Err()
	}
	if cerr := iter.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		c.log.Debug("pep items failed", "event", "pep_items_failed", "jid", j, "node", node, "err", err)
		return nil, wrapIQErr(op, err)
	}
	return list, nil
}

func (c *Client) subscribePEP(ctx context.Context, to, node string) error {
	const op = "subscribe pep"
	j, err := jid.Parse(to)
	if err != nil {
		return fmt.Errorf("bisat: %s: address: %w", op, err)
	}
	c.mu.Lock()
	sess := c.sess
	c.mu.Unlock()
	if sess == nil {
		return fmt.Errorf("bisat: %s: %w", op, ErrNotConnected)
	}
	bare := sess.LocalAddr().Bare().String()
	payload := xmlstream.Wrap(
		xmlstream.Wrap(nil, xml.StartElement{
			Name: xml.Name{Local: "subscribe"},
			Attr: []xml.Attr{
				{Name: xml.Name{Local: "node"}, Value: node},
				{Name: xml.Name{Local: "jid"}, Value: bare},
			},
		}),
		xml.StartElement{Name: xml.Name{Space: pubsub.NS, Local: "pubsub"}},
	)
	if err := sess.UnmarshalIQElement(ctx, payload, stanza.IQ{Type: stanza.SetIQ, To: j}, nil); err != nil {
		return wrapIQErr(op, err)
	}
	return nil
}

func encodePayload(r xml.TokenReader) (string, error) {
	if r == nil {
		return "", nil
	}
	var b strings.Builder
	e := xml.NewEncoder(&b)
	var spaces []string
	for {

		tok, err := r.Token()
		if err != nil && err != io.EOF {
			return "", err
		}
		if tok == nil {
			if err == io.EOF {
				break
			}
			continue
		}
		switch t := tok.(type) {
		case xml.StartElement:
			t.Attr = slices.DeleteFunc(slices.Clone(t.Attr), func(a xml.Attr) bool {
				return a.Name.Space == "xmlns" || a.Name.Space == "" && a.Name.Local == "xmlns"
			})
			if t.Name.Space == "" && len(spaces) > 0 && spaces[len(spaces)-1] != "" {
				t.Attr = append(t.Attr, xml.Attr{Name: xml.Name{Local: "xmlns"}})
			}
			spaces = append(spaces, t.Name.Space)
			tok = t
		case xml.EndElement:
			if len(spaces) > 0 {
				spaces = spaces[:len(spaces)-1]
			}
		}
		if err := e.EncodeToken(tok); err != nil {
			return "", err
		}
		if err == io.EOF {
			break
		}
	}
	if err := e.Flush(); err != nil {
		return "", err
	}
	return strings.TrimSpace(b.String()), nil
}

func (c *Client) retractPEP(ctx context.Context, node, id string) error {
	const op = "retract pep"
	c.mu.Lock()
	sess := c.sess
	c.mu.Unlock()
	if sess == nil {
		return fmt.Errorf("bisat: %s: %w", op, ErrNotConnected)
	}
	if err := pubsub.RetractIQ(ctx, sess, stanza.IQ{}, node, id, true); err != nil {
		c.log.Debug("pep retract failed", "event", "pep_retract_failed", "node", node, "err", err)
		return wrapIQErr(op, err)
	}
	return nil
}

func (c *Client) deletePEPNode(ctx context.Context, node string) error {
	const op = "delete pep node"
	c.mu.Lock()
	sess := c.sess
	c.mu.Unlock()
	if sess == nil {
		return fmt.Errorf("bisat: %s: %w", op, ErrNotConnected)
	}
	err := pubsub.DeleteIQ(ctx, sess, stanza.IQ{}, node, "")
	if err == nil {
		return nil
	}

	var se stanza.Error
	if errors.As(err, &se) && se.Condition == stanza.ItemNotFound {
		c.log.Debug("pep node missing", "event", "pep_node_missing", "node", node)
		return nil
	}
	c.log.Debug("pep delete failed", "event", "pep_delete_failed", "node", node, "err", err)
	return wrapIQErr(op, err)
}
