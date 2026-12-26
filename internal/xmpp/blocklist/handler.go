// Copyright 2021 The Mellium Contributors.
// Use of this source code is governed by the BSD 2-clause
// license that can be found in the LICENSE file.

package blocklist

import (
	"encoding/xml"
	"log/slog"

	"github.com/confund0/siproxygo-lib/internal/xmpp/internal/attr"
	"github.com/confund0/siproxygo-lib/internal/xmpp/jid"
	"github.com/confund0/siproxygo-lib/internal/xmpp/mux"
	"github.com/confund0/siproxygo-lib/internal/xmpp/stanza"
	"mellium.im/xmlstream"
)

func Handle(h Handler) mux.Option {
	return func(m *mux.ServeMux) {
		mux.IQ(stanza.GetIQ, xml.Name{Space: NS, Local: "blocklist"}, h)(m)
		mux.IQ(stanza.SetIQ, xml.Name{Space: NS, Local: "block"}, h)(m)
		mux.IQ(stanza.SetIQ, xml.Name{Space: NS, Local: "unblock"}, h)(m)
	}
}

type Handler struct {
	Block      func(Item)
	Unblock    func(jid.JID)
	UnblockAll func()
	List       func(chan<- jid.JID)
	Logger     *slog.Logger
}

func (h Handler) HandleIQ(iq stanza.IQ, r xmlstream.TokenReadEncoder, start *xml.StartElement) error {
	log := h.Logger
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}

	if !iq.From.Equal(jid.JID{}) {
		log.Debug("blocklist push not from own account", "event", "blocklist_push_ignored", "from", iq.From.String())
		return nil
	}
	if start.Name.Local == "blocklist" {
		res := iq.Result(xmlstream.Wrap(nil, *start))

		_, err := xmlstream.Copy(r, xmlstream.LimitReader(res, 2))
		if err != nil {
			return err
		}
		if h.List != nil {
			c := make(chan jid.JID)
			go func() {
				h.List(c)
				close(c)
			}()
			for j := range c {
				_, err = xmlstream.Copy(r, xmlstream.Wrap(nil, xml.StartElement{
					Name: xml.Name{Space: NS, Local: "item"},
					Attr: []xml.Attr{{
						Name:  xml.Name{Local: "jid"},
						Value: j.String(),
					}},
				}))
				if err != nil {

					for range c {
					}
					return err
				}
			}
		}

		_, err = xmlstream.Copy(r, xmlstream.LimitReader(res, 2))
		return err
	}

	iter := xmlstream.NewIter(r)
	var found bool
	for iter.Next() {
		itemStart, r := iter.Current()

		if itemStart == nil {
			continue
		}
		found = true
		_, jstr := attr.Get(itemStart.Attr, "jid")
		j, err := jid.Parse(jstr)
		if err != nil {
			log.Debug("blocklist item skipped", "event", "blocklist_item_skipped", "err", err)
			continue
		}
		switch start.Name.Local {
		case "block":
			item := Item{}
			d := xml.NewTokenDecoder(xmlstream.MultiReader(xmlstream.Token(*itemStart), r))
			if err := d.Decode(&item); err != nil {
				return err
			}
			if h.Block != nil {
				h.Block(item)
			}
		case "unblock":
			if h.Unblock != nil {
				h.Unblock(j)
			}
		}
	}
	err := iter.Err()
	if err != nil {
		return err
	}
	if !found && start.Name.Local == "unblock" && h.UnblockAll != nil {
		log.Debug("blocklist unblock all", "event", "blocklist_unblock_all")
		h.UnblockAll()
	}

	_, err = xmlstream.Copy(r, iq.Result(nil))
	return err
}
