// SPDX-License-Identifier: AGPL-3.0-only

package bisat

import (
	"context"
	"encoding/xml"
	"errors"
	"fmt"

	"mellium.im/xmlstream"

	"github.com/confund0/siproxygo-lib/internal/xmpp"
	"github.com/confund0/siproxygo-lib/internal/xmpp/stanza"
)

type removeRun struct {
	sess *xmpp.Session
	gone chan struct{}
	cond string
}

func (c *Client) ChangePassword(ctx context.Context, newPassword string) error {
	const op = "change password"
	if newPassword == "" {
		return fmt.Errorf("bisat: %s: %w", op, ErrInvalidArgument)
	}
	c.mu.Lock()
	sess := c.sess
	c.mu.Unlock()
	if sess == nil {
		return fmt.Errorf("bisat: %s: %w", op, ErrNotConnected)
	}
	fields := xmlstream.MultiReader(
		xmlstream.Wrap(xmlstream.Token(xml.CharData(c.jid.Localpart())), xml.StartElement{Name: xml.Name{Local: "username"}}),
		xmlstream.Wrap(xmlstream.Token(xml.CharData(newPassword)), xml.StartElement{Name: xml.Name{Local: "password"}}),
	)
	payload := xmlstream.Wrap(fields, xml.StartElement{Name: xml.Name{Space: nsRegister, Local: "query"}})
	if err := sess.UnmarshalIQElement(ctx, payload, stanza.IQ{Type: stanza.SetIQ, To: c.jid.Domain()}, nil); err != nil {
		rerr := changePasswordErr(op, err)
		c.log.Debug("password change failed", "event", "password_change_failed", "err", rerr)
		return rerr
	}
	c.mu.Lock()
	c.password = newPassword
	c.mu.Unlock()
	c.log.Debug("password changed", "event", "password_changed")

	c.deleteFASTToken("password_changed")
	return nil
}

func (c *Client) RemoveAccount(ctx context.Context) error {
	const op = "remove account"
	c.mu.Lock()
	sess, done := c.sess, c.serveDone
	if sess == nil {
		c.mu.Unlock()
		return fmt.Errorf("bisat: %s: %w", op, ErrNotConnected)
	}
	if c.removing != nil {
		c.mu.Unlock()
		return fmt.Errorf("bisat: %s: %w", op, ErrNotAllowed)
	}
	rm := &removeRun{sess: sess, gone: make(chan struct{})}
	c.removing = rm
	c.mu.Unlock()
	defer func() {
		c.mu.Lock()
		if c.removing == rm {
			c.removing = nil
		}
		c.mu.Unlock()
	}()

	payload := xmlstream.Wrap(
		xmlstream.Wrap(nil, xml.StartElement{Name: xml.Name{Local: "remove"}}),
		xml.StartElement{Name: xml.Name{Space: nsRegister, Local: "query"}})
	resCh := make(chan error, 1)
	go func() { resCh <- sess.UnmarshalIQElement(ctx, payload, stanza.IQ{Type: stanza.SetIQ}, nil) }()

	how, cond := "result", ""
	var err error
	select {
	case err = <-resCh:
		var se stanza.Error
		switch {
		case err == nil:
		case errors.As(err, &se):
			err = wrapIQErr(op, err)
		default:

			orig := err
			select {
			case <-done:
			case <-ctx.Done():
			}
			select {
			case <-rm.gone:
				how, cond, err = "stream_end", rm.cond, nil
			default:
				err = wrapIQErr(op, orig)
			}
		}
	case <-rm.gone:
		how, cond = "stream_end", rm.cond
	case <-ctx.Done():
		err = fmt.Errorf("bisat: %s: %w", op, ctx.Err())
	}
	if err != nil {
		c.log.Debug("account remove failed", "event", "account_remove_failed", "err", err)
		return err
	}
	c.log.Debug("account removed", "event", "account_removed", "how", how, "condition", cond)
	c.end(StateDisconnected, nil)
	return nil
}
