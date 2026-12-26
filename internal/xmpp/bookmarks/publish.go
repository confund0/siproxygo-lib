// Copyright 2021 The Mellium Contributors.
// Use of this source code is governed by the BSD 2-clause
// license that can be found in the LICENSE file.

package bookmarks

import (
	"context"

	"github.com/confund0/siproxygo-lib/internal/xmpp"
	"github.com/confund0/siproxygo-lib/internal/xmpp/jid"
	"github.com/confund0/siproxygo-lib/internal/xmpp/pubsub"
	"github.com/confund0/siproxygo-lib/internal/xmpp/stanza"
)

func Publish(ctx context.Context, s *xmpp.Session, b Channel) error {
	return PublishIQ(ctx, s, stanza.IQ{}, b)
}

func PublishIQ(ctx context.Context, s *xmpp.Session, iq stanza.IQ, b Channel) error {
	iq.Type = stanza.SetIQ
	_, err := pubsub.PublishIQ(ctx, s, iq, NS, b.JID.String(), b.TokenReader())
	return err
}

func Delete(ctx context.Context, s *xmpp.Session, b jid.JID) error {
	return DeleteIQ(ctx, s, stanza.IQ{}, b)
}

func DeleteIQ(ctx context.Context, s *xmpp.Session, iq stanza.IQ, b jid.JID) error {
	return pubsub.RetractIQ(ctx, s, iq, NS, b.String(), true)
}
