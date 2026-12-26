// Copyright 2021 The Mellium Contributors.
// Use of this source code is governed by the BSD 2-clause
// license that can be found in the LICENSE file.

package commands_test

import (
	"encoding/xml"
	"testing"

	"github.com/confund0/siproxygo-lib/internal/xmpp/commands"
	"github.com/confund0/siproxygo-lib/internal/xmpp/internal/xmpptest"
)

func TestActions(t *testing.T) {
	xmpptest.RunEncodingTests(t, []xmpptest.EncodingTestCase{
		{
			Value: func() *commands.Actions {
				action := commands.Prev | commands.Next | commands.Complete
				return &action
			}(),
			XML: `<actions><prev></prev><next></next><complete></complete></actions>`,
		},
		{
			Value: func() *commands.Actions {
				action := commands.Next | commands.Complete | (commands.Next << 3)
				return &action
			}(),
			XML: `<actions execute="next"><next></next><complete></complete></actions>`,
		},
		{
			Value: func() *commands.Actions {
				action := commands.Next | commands.Complete | (commands.Prev << 3)
				return &action
			}(),
			XML: `<actions execute="prev"><next></next><complete></complete></actions>`,
		},
	})
}

func TestActionsWhitespace(t *testing.T) {
	const in = "<actions execute=\"next\">\n <next/>\n <complete/>\n</actions>"
	var got commands.Actions
	if err := xml.Unmarshal([]byte(in), &got); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	want := commands.Next | commands.Complete | commands.Next<<3
	if got != want {
		t.Errorf("wrong actions: want=%v, got=%v", want, got)
	}
}
