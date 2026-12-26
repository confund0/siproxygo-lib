// Copyright 2021 The Mellium Contributors.
// Use of this source code is governed by the BSD 2-clause
// license that can be found in the LICENSE file.

package pubsub

import (
	"context"
	"encoding/xml"
	"fmt"
	"strconv"

	"github.com/confund0/siproxygo-lib/internal/xmpp"
	"github.com/confund0/siproxygo-lib/internal/xmpp/internal/attr"
	"github.com/confund0/siproxygo-lib/internal/xmpp/internal/decl"
	"github.com/confund0/siproxygo-lib/internal/xmpp/paging"
	"github.com/confund0/siproxygo-lib/internal/xmpp/stanza"
	"mellium.im/xmlstream"
)

type Query struct {
	Node string

	Item string

	MaxItems uint64
}

func Fetch(ctx context.Context, s *xmpp.Session, q Query) *Iter {
	return FetchIQ(ctx, s, stanza.IQ{}, q)
}

func FetchIQ(ctx context.Context, s *xmpp.Session, iq stanza.IQ, q Query) *Iter {
	iq.Type = stanza.GetIQ
	return fetchPage(ctx, s, iq, q, "")
}

func fetchPage(ctx context.Context, s *xmpp.Session, iq stanza.IQ, q Query, after string) *Iter {
	queryAttrs := []xml.Attr{{
		Name:  xml.Name{Local: "node"},
		Value: q.Node,
	}}
	if q.MaxItems > 0 {
		queryAttrs = append(queryAttrs, xml.Attr{
			Name:  xml.Name{Local: "max_items"},
			Value: strconv.FormatUint(q.MaxItems, 10),
		})
	}

	var item xml.TokenReader
	if q.Item != "" {
		item = xmlstream.Wrap(nil, xml.StartElement{
			Name: xml.Name{Local: "item"},
			Attr: []xml.Attr{{Name: xml.Name{Local: "id"}, Value: q.Item}},
		})
	}
	children := []xml.TokenReader{xmlstream.Wrap(
		item,
		xml.StartElement{Name: xml.Name{Local: "items"}, Attr: queryAttrs},
	)}
	if after != "" {
		children = append(children, (&paging.RequestNext{After: after}).TokenReader())
	}

	resp, err := s.SendIQElement(ctx, xmlstream.Wrap(
		xmlstream.MultiReader(children...),
		xml.StartElement{Name: xml.Name{Space: NS, Local: "pubsub"}},
	), iq)
	if err != nil {
		return &Iter{err: err}
	}

	tok, err := resp.Token()
	if err != nil {

		resp.Close()
		return &Iter{err: err}
	}
	start, ok := tok.(xml.StartElement)
	if ok {
		_, err := stanza.UnmarshalIQError(resp, start)
		if err != nil {

			resp.Close()
			return &Iter{err: err}
		}
	}

	for _, want := range []string{"pubsub", "items"} {
		tok, err = decl.TrimLeftSpace(resp).Token()
		if err != nil {

			resp.Close()
			return &Iter{err: err}
		}
		if start, ok := tok.(xml.StartElement); !ok || start.Name.Local != want {

			resp.Close()
			return &Iter{err: fmt.Errorf("pubsub: expected <%s>, got %T", want, tok)}
		}
	}

	return &Iter{
		iter:  paging.NewIter(resp, 0),
		ctx:   ctx,
		s:     s,
		iq:    iq,
		q:     q,
		resp:  resp,
		after: after,
	}
}

type Iter struct {
	iter    *paging.Iter
	current xml.TokenReader
	currID  string
	err     error
	done    bool

	ctx   context.Context
	s     *xmpp.Session
	iq    stanza.IQ
	q     Query
	resp  xml.TokenReader
	after string
	n     uint64
}

func (i *Iter) Next() bool {
	if i.err != nil || i.done {
		return false
	}
	for {
		for i.iter.Next() {
			start, r := i.iter.Current()
			if start == nil || start.Name.Local != "item" {
				continue
			}
			i.n++
			i.current = xmlstream.Inner(r)
			_, i.currID = attr.Get(start.Attr, "id")
			return true
		}
		if i.iter.Err() != nil || !i.nextPage() {
			i.done = true
			return false
		}
	}
}

func (i *Iter) nextPage() bool {
	if i.q.Item != "" || i.q.MaxItems != 0 {
		return false
	}

	rest := paging.NewIter(i.resp, 0)
	for rest.Next() {
	}
	log := i.s.Logger()

	if err := rest.Err(); err != nil {
		log.Debug("pubsub page stop", "event", "pubsub_page_stop", "reason", "bad_set", "node", i.q.Node, "err", err)
		return false
	}
	set := rest.CurrentPage()
	reason := ""
	switch {
	case set == nil:
		reason = "no_set"
	case set.Last == "":
		reason = "no_last"
	case i.n == 0:
		reason = "empty_page"
	case set.Count != nil && set.First.Index != nil && *set.First.Index+i.n >= *set.Count:
		reason = "count_reached"
	case set.Last == i.after:

		reason = "repeat"
	}
	if reason != "" {
		log.Debug("pubsub page stop", "event", "pubsub_page_stop", "reason", reason, "node", i.q.Node)
		return false
	}
	if i.err = i.iter.Close(); i.err != nil {
		return false
	}
	log.Debug("pubsub page next", "event", "pubsub_page_next", "node", i.q.Node, "after", set.Last)

	iq := i.iq
	iq.ID = ""
	next := fetchPage(i.ctx, i.s, iq, i.q, set.Last)
	if next.err != nil {
		i.err = next.err
		return false
	}
	*i = *next
	return true
}

func (i *Iter) Err() error {
	if i.err != nil {
		return i.err
	}

	return i.iter.Err()
}

func (i *Iter) Item() (id string, r xml.TokenReader) {
	return i.currID, i.current
}

func (i *Iter) Close() error {
	if i.iter == nil {
		return nil
	}
	return i.iter.Close()
}
