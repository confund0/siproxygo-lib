// Copyright 2021 The Mellium Contributors.
// Use of this source code is governed by the BSD 2-clause
// license that can be found in the LICENSE file.

package bookmarks

import (
	"context"
	"encoding/xml"
	"errors"

	"github.com/confund0/siproxygo-lib/internal/xmpp"
	"github.com/confund0/siproxygo-lib/internal/xmpp/jid"
	"github.com/confund0/siproxygo-lib/internal/xmpp/pubsub"
	"github.com/confund0/siproxygo-lib/internal/xmpp/stanza"
)

func Fetch(ctx context.Context, s *xmpp.Session) *Iter {
	return FetchIQ(ctx, stanza.IQ{}, s)
}

func FetchIQ(ctx context.Context, iq stanza.IQ, s *xmpp.Session) *Iter {
	iq.Type = stanza.GetIQ
	iter := pubsub.FetchIQ(ctx, s, iq, pubsub.Query{
		Node: NS,
	})
	return &Iter{
		iter: iter,
	}
}

type Iter struct {
	iter    *pubsub.Iter
	current Channel
	err     error
}

func (i *Iter) Next() bool {
	if i.err != nil || !i.iter.Next() {
		return false
	}
	id, r := i.iter.Item()
	var bookmark Channel
	i.err = xml.NewTokenDecoder(r).Decode(&bookmark)
	if i.err != nil {
		return false
	}
	j, err := jid.Parse(id)
	if err != nil {
		i.err = err
		return false
	}
	i.current = bookmark
	i.current.JID = j
	return true
}

func (i *Iter) Err() error {
	if i.err != nil {
		return i.err
	}

	if err := i.iter.Err(); !errors.Is(err, stanza.Error{Condition: stanza.ItemNotFound}) {
		return err
	}
	return nil
}

func (i *Iter) Bookmark() Channel {
	return i.current
}

func (i *Iter) Close() error {
	if i.iter == nil {
		return nil
	}
	return i.iter.Close()
}
