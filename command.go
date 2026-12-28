// SPDX-License-Identifier: AGPL-3.0-only

package bisat

import (
	"context"
	"encoding/xml"
	"fmt"

	"mellium.im/xmlstream"

	"github.com/confund0/siproxygo-lib/internal/xmpp/commands"
	"github.com/confund0/siproxygo-lib/internal/xmpp/form"
	"github.com/confund0/siproxygo-lib/internal/xmpp/jid"
	"github.com/confund0/siproxygo-lib/internal/xmpp/stanza"
)

const (
	maxCommandFields       = 100
	maxCommandFieldValues  = 100
	maxCommandValueLen     = 16 * 1024
	maxCommandNotes        = 20
	maxCommandVarLen       = 256
	maxCommandSessionIDLen = 1024
	maxCommandNoteTextLen  = 16 * 1024
	maxCommandOptions      = 100
	maxCommandLabelLen     = 512
)

type CommandNote struct {
	Type string
	Text string
}

type CommandResult struct {
	Status    string
	SessionID string
	Fields    []FormField
	Notes     []CommandNote
}

type commandNote struct {
	Type string `xml:"type,attr"`
	Text string `xml:",chardata"`
}

func (c *Client) ExecuteCommand(ctx context.Context, to, node string, fields []FormField) (CommandResult, error) {
	const op = "execute command"
	j, err := jid.Parse(to)
	if err != nil {
		return CommandResult{}, fmt.Errorf("bisat: %s: address: %w: %w", op, err, ErrInvalidArgument)
	}
	if node == "" {
		return CommandResult{}, fmt.Errorf("bisat: %s: empty node: %w", op, ErrInvalidArgument)
	}
	c.mu.Lock()
	sess := c.sess
	c.mu.Unlock()
	if sess == nil {
		return CommandResult{}, fmt.Errorf("bisat: %s: %w", op, ErrNotConnected)
	}

	var dataForm xml.TokenReader
	if fields != nil {
		children, _ := submitFields(fields)
		dataForm = xmlstream.Wrap(children, xml.StartElement{
			Name: xml.Name{Space: form.NS, Local: "x"},
			Attr: []xml.Attr{{Name: xml.Name{Local: "type"}, Value: "submit"}},
		})
	}
	payload := xmlstream.Wrap(dataForm, xml.StartElement{
		Name: xml.Name{Space: commands.NS, Local: "command"},
		Attr: []xml.Attr{
			{Name: xml.Name{Local: "node"}, Value: node},
			{Name: xml.Name{Local: "action"}, Value: "execute"},
		},
	})
	var reply commandReply
	if err := sess.UnmarshalIQElement(ctx, payload, stanza.IQ{Type: stanza.SetIQ, To: j}, &reply); err != nil {
		return CommandResult{}, wrapIQErr(op, err)
	}
	if reply.Status == "" {
		c.log.Debug("command bad reply", "event", "command_bad_reply", "node", node, "reason", "no_command")
		return CommandResult{}, fmt.Errorf("bisat: %s: %w", op, ErrBadReply)
	}
	res, err := commandResultOf(reply)
	if err != nil {
		c.log.Debug("command bad reply", "event", "command_bad_reply", "node", node, "reason", "bounds")
		return CommandResult{}, fmt.Errorf("bisat: %s: %w", op, err)
	}
	c.log.Debug("command executed", "event", "command_executed", "node", node, "status", knownCommandStatus(res.Status),
		"fields", len(res.Fields), "notes", len(res.Notes))
	return res, nil
}

func commandResultOf(reply commandReply) (CommandResult, error) {
	if len(reply.SessionID) > maxCommandSessionIDLen {
		return CommandResult{}, ErrBadReply
	}
	res := CommandResult{Status: reply.Status, SessionID: reply.SessionID}
	if reply.X != nil {
		if len(reply.X.Fields) > maxCommandFields {
			return CommandResult{}, ErrBadReply
		}
		res.Fields = make([]FormField, 0, len(reply.X.Fields))
		for _, f := range reply.X.Fields {
			ff, err := commandFieldOf(f)
			if err != nil {
				return CommandResult{}, err
			}
			res.Fields = append(res.Fields, ff)
		}
	}
	if len(reply.Notes) > maxCommandNotes {
		return CommandResult{}, ErrBadReply
	}
	res.Notes = make([]CommandNote, 0, len(reply.Notes))
	for _, n := range reply.Notes {
		typ := n.Type
		if typ == "" {
			typ = "info"
		}
		if typ != "info" && typ != "warn" && typ != "error" {
			return CommandResult{}, ErrBadReply
		}
		if len(n.Text) > maxCommandNoteTextLen {
			return CommandResult{}, ErrBadReply
		}
		res.Notes = append(res.Notes, CommandNote{Type: typ, Text: n.Text})
	}
	return res, nil
}

func commandFieldOf(f registerXField) (FormField, error) {
	if len(f.Var) > maxCommandVarLen || len(f.Label) > maxCommandLabelLen {
		return FormField{}, ErrBadReply
	}
	if len(f.Values) > maxCommandFieldValues {
		return FormField{}, ErrBadReply
	}
	for _, v := range f.Values {
		if len(v) > maxCommandValueLen {
			return FormField{}, ErrBadReply
		}
	}
	if len(f.Options) > maxCommandOptions {
		return FormField{}, ErrBadReply
	}
	ff := FormField{Var: f.Var, Type: f.Type, Label: f.Label, Values: f.Values, Required: f.Required != nil}
	for _, o := range f.Options {
		if len(o.Label) > maxCommandLabelLen || len(o.Value) > maxCommandValueLen {
			return FormField{}, ErrBadReply
		}
		ff.Options = append(ff.Options, FormOption(o))
	}
	return ff, nil
}
