// Copyright 2021 The Mellium Contributors.
// Use of this source code is governed by the BSD 2-clause
// license that can be found in the LICENSE file.

package commands_test

import (
	"context"
	"encoding/xml"
	"strings"
	"testing"

	"github.com/confund0/siproxygo-lib/internal/xmpp/commands"
	"github.com/confund0/siproxygo-lib/internal/xmpp/internal/attr"
	"github.com/confund0/siproxygo-lib/internal/xmpp/internal/xmpptest"
	"github.com/confund0/siproxygo-lib/internal/xmpp/jid"
	"mellium.im/xmlstream"
)

func replyWith(inner string) *xmpptest.ClientServer {
	return xmpptest.NewClientServer(
		xmpptest.ServerHandlerFunc(func(e xmlstream.TokenReadEncoder, start *xml.StartElement) error {
			_, id := attr.Get(start.Attr, "id")
			resp := `<iq xmlns="jabber:client" type="result" id="` + id + `">` + inner + `</iq>`
			_, err := xmlstream.Copy(e, xml.NewDecoder(strings.NewReader(resp)))
			return err
		}),
	)
}

func TestExecuteEmptyResult(t *testing.T) {
	for name, inner := range map[string]string{"empty": "", "space": " "} {
		t.Run(name, func(t *testing.T) {
			cs := replyWith(inner)
			defer cs.Close()
			cmd := commands.Command{JID: jid.MustParse("example.net"), Node: "n"}
			_, payload, err := cmd.Execute(context.Background(), nil, cs.Client)
			if err == nil {
				t.Fatal("want an error for an empty result, got nil")
			}
			if payload != nil {
				t.Errorf("want nil payload, got %v", payload)
			}
		})
	}
}

func TestExecuteLeadingSpace(t *testing.T) {
	cs := replyWith(` <command xmlns="http://jabber.org/protocol/commands" status="completed" node="n"/>`)
	defer cs.Close()
	cmd := commands.Command{JID: jid.MustParse("example.net"), Node: "n"}
	resp, payload, err := cmd.Execute(context.Background(), nil, cs.Client)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	defer payload.Close()
	if resp.Status != "completed" {
		t.Errorf("wrong status: want=completed, got=%q", resp.Status)
	}
}
