// Copyright 2021 The Mellium Contributors.
// Use of this source code is governed by the BSD 2-clause
// license that can be found in the LICENSE file.

//go:generate go run ../internal/genfeature

package paging

import (
	"encoding/xml"
	"log/slog"

	"mellium.im/xmlstream"
)

const (
	NS = "http://jabber.org/protocol/rsm"
)

type Iter struct {
	iter        *xmlstream.Iter
	nextPageSet *RequestNext
	prevPageSet *RequestPrev
	curSet      *Set
	err         error
	max         uint64
	n           uint64
	log         *slog.Logger
}

func NewIter(r xml.TokenReader, max uint64) *Iter {
	return WrapIter(xmlstream.NewIter(r), max)
}

func WrapIter(iter *xmlstream.Iter, max uint64) *Iter {
	return &Iter{
		iter: iter,
		max:  max,
		log:  slog.New(slog.DiscardHandler),
	}
}

func (i *Iter) SetLogger(l *slog.Logger) {
	if l == nil {
		l = slog.New(slog.DiscardHandler)
	}
	i.log = l
}

func (i *Iter) Close() error {
	return i.iter.Close()
}

func (i *Iter) Current() (*xml.StartElement, xml.TokenReader) {
	return i.iter.Current()
}

func (i *Iter) Err() error {
	if i.err != nil {
		return i.err
	}
	return i.iter.Err()
}

func (i *Iter) Next() bool {
	if i.err != nil {
		return false
	}
	hasNext := i.iter.Next()
	if hasNext {
		start, r := i.iter.Current()
		if start != nil && start.Name.Local == "set" && start.Name.Space == NS {
			i.nextPageSet = nil
			i.prevPageSet = nil
			i.curSet = &Set{}
			i.err = xml.NewTokenDecoder(xmlstream.MultiReader(xmlstream.Token(*start), r)).Decode(i.curSet)
			if i.err != nil {
				return false
			}
			if i.curSet.First.ID != "" {
				i.prevPageSet = &RequestPrev{
					Before: i.curSet.First.ID,
					Max:    i.max,
				}
			}
			if i.curSet.Last != "" {
				i.nextPageSet = &RequestNext{
					After: i.curSet.Last,
					Max:   i.max,
				}
			}
			return i.Next()
		}
		if start != nil {
			i.n++
		}
	}
	return hasNext
}

func (i *Iter) NextPage() *RequestNext {
	if i.n == 0 {
		i.log.Debug("rsm page stop", "event", "rsm_page_stop", "reason", "empty_page")
		return nil
	}
	if s := i.curSet; s != nil && s.Count != nil && s.First.Index != nil && *s.First.Index+i.n >= *s.Count {
		i.log.Debug("rsm page stop", "event", "rsm_page_stop", "reason", "count_reached", "count", *s.Count, "first_index", *s.First.Index)
		return nil
	}
	return i.nextPageSet
}

func (i *Iter) PreviousPage() *RequestPrev {
	return i.prevPageSet
}

func (i *Iter) CurrentPage() *Set {
	return i.curSet
}
