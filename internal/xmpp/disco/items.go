// Copyright 2021 The Mellium Contributors.
// Use of this source code is governed by the BSD 2-clause
// license that can be found in the LICENSE file.

package disco

import (
	"context"
	"encoding/xml"
	"errors"

	"github.com/confund0/siproxygo-lib/internal/xmpp"
	"github.com/confund0/siproxygo-lib/internal/xmpp/disco/items"
	"github.com/confund0/siproxygo-lib/internal/xmpp/paging"
	"github.com/confund0/siproxygo-lib/internal/xmpp/stanza"
	"mellium.im/xmlstream"
)

const (
	defPageSize = 100
)

type ItemsQuery struct {
	XMLName xml.Name `xml:"http://jabber.org/protocol/disco#items query"`
	Node    string   `xml:"node,attr,omitempty"`
}

func (q ItemsQuery) TokenReader() xml.TokenReader {
	return q.wrap(nil)
}

func (q ItemsQuery) wrap(payload xml.TokenReader) xml.TokenReader {
	start := xml.StartElement{Name: xml.Name{Space: NSItems, Local: "query"}}
	if q.Node != "" {
		start.Attr = append(start.Attr, xml.Attr{Name: xml.Name{Local: "node"}, Value: q.Node})
	}
	return xmlstream.Wrap(payload, start)
}

func (q ItemsQuery) WriteXML(w xmlstream.TokenWriter) (int, error) {
	return xmlstream.Copy(w, q.TokenReader())
}

type ItemIter struct {
	iter    *paging.Iter
	current items.Item
	err     error
	ctx     context.Context
	session *xmpp.Session
	node    string
	iq      stanza.IQ
	after   string
}

func (i *ItemIter) Next() bool {
	if i.err != nil {
		return false
	}

	if i.iter.Next() {
		start, r := i.iter.Current()

		if start == nil {
			return i.Next()
		}
		d := xml.NewTokenDecoder(xmlstream.MultiReader(xmlstream.Token(*start), r))
		item := items.Item{}
		if err := d.Decode(&item); err != nil {

			var raw string
			for _, a := range start.Attr {
				if a.Name.Local == "jid" {
					raw = a.Value
				}
			}
			i.session.Logger().Debug("disco item dropped", "event", "disco_item_dropped", "jid", raw, "err", err)
			return i.Next()
		}
		i.current = item
		return true
	}

	nextPage := i.iter.NextPage()
	if nextPage == nil {
		return false
	}

	i.err = i.iter.Close()
	if i.err != nil {
		return false
	}

	if nextPage.After == i.after {
		i.session.Logger().Debug("disco page stop", "event", "disco_page_stop", "reason", "repeat", "after", nextPage.After)
		return false
	}

	iq := i.iq
	iq.ID = ""
	nextIter := fetchItemsPage(i.ctx, i.node, iq, i.session, nextPage)
	if nextIter.err != nil {
		i.err = nextIter.err
		return false
	}
	i.iter = nextIter.iter
	i.after = nextPage.After
	return i.Next()
}

func (i *ItemIter) Err() error {
	if i.err != nil {
		return i.err
	}

	return i.iter.Err()
}

func (i *ItemIter) Item() items.Item {
	return i.current
}

func (i *ItemIter) Close() error {
	if i.iter == nil {
		return nil
	}
	return i.iter.Close()
}

func FetchItems(ctx context.Context, item items.Item, s *xmpp.Session) *ItemIter {
	return FetchItemsIQ(ctx, item.Node, stanza.IQ{To: item.JID}, s)
}

func FetchItemsIQ(ctx context.Context, node string, iq stanza.IQ, s *xmpp.Session) *ItemIter {
	if iq.Type != stanza.GetIQ {
		iq.Type = stanza.GetIQ
	}
	return fetchItemsPage(ctx, node, iq, s, nil)
}

func FetchItemsMaxIQ(ctx context.Context, node string, max uint64, iq stanza.IQ, s *xmpp.Session) *ItemIter {
	if iq.Type != stanza.GetIQ {
		iq.Type = stanza.GetIQ
	}
	return fetchItemsPage(ctx, node, iq, s, &paging.RequestNext{Max: max})
}

func fetchItemsPage(ctx context.Context, node string, iq stanza.IQ, s *xmpp.Session, set *paging.RequestNext) *ItemIter {
	var payload xml.TokenReader
	if set != nil {
		payload = set.TokenReader()
	}
	query := ItemsQuery{
		Node: node,
	}
	iter, _, err := s.IterIQ(ctx, iq.Wrap(query.wrap(payload)))
	if err != nil {
		return &ItemIter{err: err}
	}
	it := paging.WrapIter(iter, defPageSize)
	it.SetLogger(s.Logger())
	return &ItemIter{iter: it, ctx: ctx, session: s, node: node, iq: iq}
}

var ErrSkipItem = errors.New("skip this item")

type WalkItemFunc func(level int, item items.Item, err error) error

func WalkItem(ctx context.Context, item items.Item, s *xmpp.Session, fn WalkItemFunc) error {
	return walkItem(ctx, 0, 0, []items.Item{item}, s, fn)
}

func ignoredErr(err error) bool {
	return errors.Is(err, stanza.Error{Condition: stanza.FeatureNotImplemented}) || errors.Is(err, stanza.Error{Condition: stanza.ServiceUnavailable})
}

func walkItem(ctx context.Context, level, itemIdx int, items []items.Item, s *xmpp.Session, fn WalkItemFunc) error {
	last := len(items) - 1
	item := items[itemIdx]
	err := fn(level, item, nil)
	if err != nil {
		if errors.Is(err, ErrSkipItem) {
			err = nil
		}
		return err
	}

	for _, oldItem := range items[:itemIdx] {
		if oldItem.Node == item.Node && oldItem.JID.Equal(item.JID) {
			return nil
		}
	}

	items, err = appendItems(ctx, s, itemIdx, items)
	if ignoredErr(err) {
		err = nil
	}
	if err != nil {

		err = fn(level, item, err)
		if err != nil {
			return err
		}
	}

	for n := range items[last+1:] {
		err = walkItem(ctx, level+1, n+last+1, items, s, fn)
		if err != nil {
			if errors.Is(err, ErrSkipItem) {
				continue
			}
			return err
		}
	}
	return nil
}

func appendItems(ctx context.Context, s *xmpp.Session, itemIdx int, items []items.Item) (i []items.Item, err error) {
	iter := FetchItems(ctx, items[itemIdx], s)
	defer func() {
		e := iter.Close()
		if err == nil {
			err = e
		}
	}()
	for iter.Next() {
		items = append(items, iter.Item())
	}
	return items, iter.Err()
}
