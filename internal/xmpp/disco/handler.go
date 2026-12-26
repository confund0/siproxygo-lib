// Copyright 2021 The Mellium Contributors.
// Use of this source code is governed by the BSD 2-clause
// license that can be found in the LICENSE file.

package disco

import (
	_ "crypto/sha1"
	"encoding/xml"
	"log/slog"
	"strings"

	"github.com/confund0/siproxygo-lib/internal/xmpp/crypto"
	"github.com/confund0/siproxygo-lib/internal/xmpp/disco/items"
	"github.com/confund0/siproxygo-lib/internal/xmpp/form"
	"github.com/confund0/siproxygo-lib/internal/xmpp/mux"
	"github.com/confund0/siproxygo-lib/internal/xmpp/stanza"
	"mellium.im/xmlstream"
)

func Handle(opts ...Option) mux.Option {
	return func(m *mux.ServeMux) {
		h := &discoHandler{
			ServeMux: m,
			hash:     crypto.SHA1,
			log:      slog.New(slog.DiscardHandler),
		}
		for _, opt := range opts {
			opt.configure(h)
		}
		mux.IQ(stanza.GetIQ, xml.Name{Space: NSInfo, Local: "query"}, h)(m)
		mux.IQ(stanza.GetIQ, xml.Name{Space: NSItems, Local: "query"}, h)(m)
	}
}

type discoHandler struct {
	ServeMux *mux.ServeMux
	uri      string
	hash     crypto.Hash
	log      *slog.Logger
}

func (h *discoHandler) HandleXMPP(t xmlstream.TokenReadEncoder, start *xml.StartElement) error {
	return h.ServeMux.HandleXMPP(t, start)
}

func (h *discoHandler) HandleIQ(iq stanza.IQ, r xmlstream.TokenReadEncoder, start *xml.StartElement) error {
	var reqNode string
	for _, attr := range start.Attr {
		if attr.Name.Local == "node" {
			reqNode = attr.Value
			break
		}
	}
	node := reqNode

	if start.Name.Space == NSItems {
		var list []xml.TokenReader
		seen := make(map[string]struct{})
		err := h.ServeMux.ForItems(node, func(i items.Item) error {
			key := i.JID.String() + "\x00" + i.Node
			if _, ok := seen[key]; ok {
				return nil
			}
			seen[key] = struct{}{}
			list = append(list, i.TokenReader())
			return nil
		})
		if err != nil {
			return err
		}
		if node != "" && len(list) == 0 {
			inf, err := CollectInfo(h.ServeMux, node)
			if err != nil {
				return err
			}
			if infoEmpty(inf) {
				h.log.Debug("disco node not found", "event", "disco_item_not_found", "query", "items", "node", node)
				return itemNotFound(iq, r)
			}
		}
		_, err = xmlstream.Copy(r, iq.Result(xmlstream.Wrap(
			xmlstream.MultiReader(list...),
			*start,
		)))
		return err
	}

	var inf *Info
	if h.uri != "" && strings.HasPrefix(node, h.uri+"#") {
		root, err := CollectInfo(h.ServeMux, "")
		if err != nil {
			return err
		}
		if node == h.uri+"#"+root.Hash(h.hash.New()) {
			h.log.Debug("caps node answered as root", "event", "disco_caps_node", "node", node)
			node = ""
			inf = root
		}
	}
	if inf == nil {
		var err error
		inf, err = CollectInfo(h.ServeMux, node)
		if err != nil {
			return err
		}
	}
	if node != "" && infoEmpty(inf) {
		var n int
		err := h.ServeMux.ForItems(node, func(items.Item) error {
			n++
			return nil
		})
		if err != nil {
			return err
		}
		if n == 0 {
			h.log.Debug("disco node not found", "event", "disco_item_not_found", "query", "info", "node", node)
			return itemNotFound(iq, r)
		}
	}

	for k := range inf.Form {
		form.Result(&inf.Form[k])
	}
	inf.Node = reqNode
	_, err := xmlstream.Copy(r, iq.Result(inf.TokenReader()))
	return err
}

func infoEmpty(inf *Info) bool {
	return len(inf.Features) == 0 && len(inf.Identity) == 0 && len(inf.Form) == 0
}

func itemNotFound(iq stanza.IQ, w xmlstream.TokenWriter) error {
	_, err := xmlstream.Copy(w, iq.Error(stanza.Error{
		Type:      stanza.Cancel,
		Condition: stanza.ItemNotFound,
	}))
	return err
}

type Option struct {
	configure func(*discoHandler)
}

func URI(uri string) Option {
	return Option{
		configure: func(h *discoHandler) {
			h.uri = uri
		},
	}
}

func Hash(hash crypto.Hash) Option {
	return Option{
		configure: func(h *discoHandler) {
			h.hash = hash
		},
	}
}

func Logger(l *slog.Logger) Option {
	return Option{
		configure: func(h *discoHandler) {
			if l == nil {
				l = slog.New(slog.DiscardHandler)
			}
			h.log = l
		},
	}
}
