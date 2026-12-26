// Copyright 2021 The Mellium Contributors.
// Use of this source code is governed by the BSD 2-clause
// license that can be found in the LICENSE file.

package carbons

import (
	"encoding/xml"

	"github.com/confund0/siproxygo-lib/internal/xmpp/internal/decl"
	"github.com/confund0/siproxygo-lib/internal/xmpp/jid"
	"github.com/confund0/siproxygo-lib/internal/xmpp/mux"
	"github.com/confund0/siproxygo-lib/internal/xmpp/stanza"
	"mellium.im/xmlstream"
)

func Handle(h Handler) mux.Option {
	return func(m *mux.ServeMux) {
		recv := xml.Name{Space: NS, Local: "received"}
		mux.Message(stanza.NormalMessage, recv, h)(m)
		mux.Message(stanza.ChatMessage, recv, h)(m)

		sent := xml.Name{Space: NS, Local: "sent"}
		mux.Message(stanza.NormalMessage, sent, h)(m)
		mux.Message(stanza.ChatMessage, sent, h)(m)
	}
}

type Handler struct {
	F func(m stanza.Message, sent bool, inner xml.TokenReader) error
}

func (h Handler) HandleMessage(p stanza.Message, r xmlstream.TokenReadEncoder) error {
	if !p.From.Equal(jid.JID{}) {

		return nil
	}

	_, err := r.Token()
	if err != nil {
		return err
	}
	iter := xmlstream.NewIter(r)
	for iter.Next() {
		start, child := iter.Current()
		if start == nil {
			continue
		}
		if start.Name.Space == NS && (start.Name.Local == "received" || start.Name.Local == "sent") {

			_, err := decl.TrimLeftSpace(child).Token()
			if err != nil {
				return err
			}
			return h.F(p, start.Name.Local == "sent", decl.TrimLeftSpace(xmlstream.Inner(child)))
		}
	}
	return iter.Err()
}
