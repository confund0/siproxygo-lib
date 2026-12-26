// Copyright 2021 The Mellium Contributors.
// Use of this source code is governed by the BSD 2-clause
// license that can be found in the LICENSE file.

package history

import (
	"context"
	"encoding/xml"
	"fmt"
	"sync"

	"github.com/confund0/siproxygo-lib/internal/xmpp"
	"github.com/confund0/siproxygo-lib/internal/xmpp/internal/attr"
	"github.com/confund0/siproxygo-lib/internal/xmpp/internal/decl"
	"github.com/confund0/siproxygo-lib/internal/xmpp/jid"
	"github.com/confund0/siproxygo-lib/internal/xmpp/mux"
	"github.com/confund0/siproxygo-lib/internal/xmpp/stanza"
	"mellium.im/xmlstream"
)

func Handle(h *Handler) mux.Option {
	return func(m *mux.ServeMux) {
		mux.Message(stanza.NormalMessage, xml.Name{Space: NS, Local: "result"}, h)(m)
	}
}

func NewHandler(inner mux.MessageHandler) *Handler {
	return &Handler{
		inner:   inner,
		tracked: make(map[string]*Iter),
	}
}

type Handler struct {
	inner    mux.MessageHandler
	tracked  map[string]*Iter
	trackedM sync.Mutex
}

func (h *Handler) remove(id string) {
	h.trackedM.Lock()
	defer h.trackedM.Unlock()
	if iter, ok := h.tracked[id]; ok {
		close(iter.msgC)
		delete(h.tracked, id)
	}
}

func (h *Handler) HandleMessage(msg stanza.Message, r xmlstream.TokenReadEncoder) error {

	msgTok, err := r.Token()
	if err != nil {
		return err
	}
	tok, err := decl.TrimLeftSpace(r).Token()
	if err != nil {
		return err
	}
	start, ok := tok.(xml.StartElement)
	if !ok {
		return nil
	}
	var queryID string
	for _, attr := range start.Attr {
		if attr.Name.Local == "queryid" {
			queryID = attr.Value
			break
		}
	}
	h.trackedM.Lock()
	defer h.trackedM.Unlock()
	iter, ok := h.tracked[queryID]
	if !ok {
		if h.inner != nil {
			return h.inner.HandleMessage(msg, struct {
				xml.TokenReader
				xmlstream.Encoder
			}{
				TokenReader: xmlstream.MultiReader(xmlstream.Token(tok), xmlstream.InnerElement(r)),
				Encoder:     r,
			})
		}
		return nil
	}

	iter.msgC <- xmlstream.MultiReader(xmlstream.Token(msgTok), xmlstream.Token(tok), r)
	return nil
}

func (h *Handler) Fetch(ctx context.Context, filter Query, to jid.JID, s *xmpp.Session) *Iter {
	return h.FetchIQ(ctx, filter, stanza.IQ{
		To: to,
	}, s)
}

func (h *Handler) FetchIQ(ctx context.Context, filter Query, iq stanza.IQ, s *xmpp.Session) *Iter {
	h.trackedM.Lock()
	defer h.trackedM.Unlock()
	if filter.ID == "" {
		filter.ID = attr.RandomID()
	}
	if _, ok := h.tracked[filter.ID]; ok {
		return &Iter{
			err: fmt.Errorf("history query %s is already being tracked", filter.ID),
		}
	}
	iq.Type = stanza.SetIQ
	msgC := make(chan xml.TokenReader)
	iter := &Iter{
		msgC: msgC,
		h:    h,
		id:   filter.ID,
	}

	go func() {
		var result Result
		err := s.UnmarshalIQ(
			ctx,
			iq.Wrap(filter.TokenReader()),
			&result,
		)
		if err != nil && iter.err != nil {

			iter.err = err
		}
		iter.res = result
		h.remove(filter.ID)
	}()

	h.tracked[filter.ID] = iter
	return iter
}

func Fetch(ctx context.Context, filter Query, to jid.JID, s *xmpp.Session) (Result, error) {
	return FetchIQ(ctx, filter, stanza.IQ{
		To: to,
	}, s)
}

func FetchIQ(ctx context.Context, filter Query, iq stanza.IQ, s *xmpp.Session) (Result, error) {
	if filter.ID == "" {
		filter.ID = attr.RandomID()
	}
	iq.Type = stanza.SetIQ
	var result Result
	err := s.UnmarshalIQ(
		ctx,
		iq.Wrap(filter.TokenReader()),
		&result,
	)
	return result, err
}
