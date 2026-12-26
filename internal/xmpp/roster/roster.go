// Copyright 2018 The Mellium Contributors.
// Use of this source code is governed by the BSD 2-clause
// license that can be found in the LICENSE file.

package roster

import (
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strconv"

	"github.com/confund0/siproxygo-lib/internal/xmpp"
	"github.com/confund0/siproxygo-lib/internal/xmpp/jid"
	"github.com/confund0/siproxygo-lib/internal/xmpp/mux"
	"github.com/confund0/siproxygo-lib/internal/xmpp/stanza"
	"mellium.im/xmlstream"
)

const (
	NS         = "jabber:iq:roster"
	NSFeatures = "urn:xmpp:features:rosterver"
)

func Handle(h Handler) mux.Option {
	return mux.IQ(stanza.SetIQ, xml.Name{Local: "query", Space: NS}, h)
}

type Handler struct {
	Push   func(ver string, item Item) error
	Logger *slog.Logger
}

func (h Handler) HandleIQ(iq stanza.IQ, t xmlstream.TokenReadEncoder, start *xml.StartElement) error {
	log := h.Logger
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	if !iq.From.Equal(jid.JID{}) {

		log.Debug("roster push not from own account", "event", "roster_push_ignored", "from", iq.From.String())
		return nil
	}
	if h.Push == nil {
		_, err := xmlstream.Copy(t, iq.Result(nil))
		return err
	}
	var ver string
	for _, attr := range start.Attr {
		if attr.Name.Local == "ver" {
			ver = attr.Value
			break
		}
	}

	iter := xmlstream.NewIter(t)
	for iter.Next() {
		itemStart, r := iter.Current()
		if itemStart == nil {
			continue
		}
		item := Item{}
		d := xml.NewTokenDecoder(xmlstream.MultiReader(xmlstream.Token(*itemStart), r))

		if err := d.Decode(&item); err != nil {
			log.Debug("roster item skipped", "event", "roster_item_skipped", "where", "push", "err", err)
			continue
		}
		err := h.Push(ver, item)
		var stanzaErr stanza.Error
		if errors.As(err, &stanzaErr) {
			log.Debug("roster push answered with error", "event", "roster_push_error", "condition", stanzaErr.Condition)
			_, err = xmlstream.Copy(t, iq.Error(stanzaErr))
			return err
		}
		if err != nil {
			return err
		}
	}
	if err := iter.Err(); err != nil {
		return err
	}
	_, err := xmlstream.Copy(t, iq.Result(nil))
	return err
}

type Iter struct {
	iter    *xmlstream.Iter
	current Item
	err     error
	ver     string
	log     *slog.Logger

	notModified bool
}

func (i *Iter) Next() bool {
	for i.err == nil && i.iter.Next() {
		start, r := i.iter.Current()

		if start == nil {
			continue
		}
		d := xml.NewTokenDecoder(xmlstream.MultiReader(xmlstream.Token(*start), r))
		item := Item{}

		if err := d.Decode(&item); err != nil {
			i.log.Debug("roster item skipped", "event", "roster_item_skipped", "where", "result", "err", err)
			continue
		}
		i.current = item
		return true
	}
	return false
}

func (i *Iter) Version() string {
	return i.ver
}

func (i *Iter) NotModified() bool {
	return i.notModified
}

func (i *Iter) Err() error {
	if i.err != nil {
		return i.err
	}

	return i.iter.Err()
}

func (i *Iter) Item() Item {
	return i.current
}

func (i *Iter) Close() error {
	if i.iter == nil {
		return nil
	}
	return i.iter.Close()
}

func NewIter(r xml.TokenReader) *Iter {
	return &Iter{iter: xmlstream.NewIter(r), log: slog.New(slog.DiscardHandler)}
}

func (i *Iter) SetLogger(l *slog.Logger) {
	if l == nil {
		l = slog.New(slog.DiscardHandler)
	}
	i.log = l
}

func Fetch(ctx context.Context, s *xmpp.Session) *Iter {
	return FetchIQ(ctx, IQ{}, s)
}

func FetchIQ(ctx context.Context, iq IQ, s *xmpp.Session) *Iter {
	iq.Query.Item = nil
	iq.Type = stanza.GetIQ

	_, withVer := s.Feature(NSFeatures)
	iter, start, err := s.IterIQ(ctx, iq.IQ.Wrap(iq.payload(withVer)))
	if err != nil {
		return &Iter{err: err, log: s.Logger()}
	}
	var ver string
	for _, attr := range start.Attr {
		if attr.Name.Local == "ver" {
			ver = attr.Value
			break
		}
	}

	notModified := start.Name.Local == ""
	if notModified {
		s.Logger().Debug("roster not modified", "event", "roster_not_modified")
		ver = iq.Query.Ver
	}

	return &Iter{
		iter:        iter,
		ver:         ver,
		log:         s.Logger(),
		notModified: notModified,
	}
}

type IQ struct {
	stanza.IQ

	Query struct {
		Ver  string `xml:"ver,attr"`
		Item []Item `xml:"item"`
	} `xml:"jabber:iq:roster query"`
}

type itemMarshaler struct {
	items []Item
	cur   xml.TokenReader
}

func (m *itemMarshaler) Token() (xml.Token, error) {
	if len(m.items) == 0 && m.cur == nil {
		return nil, io.EOF
	}

	if m.cur == nil {
		var item Item
		item, m.items = m.items[0], m.items[1:]
		m.cur = item.TokenReader()
	}

	tok, err := m.cur.Token()
	if err != nil && err != io.EOF {
		return tok, err
	}

	if tok == nil {
		m.cur = nil
		return m.Token()
	}

	return tok, nil
}

func (iq IQ) TokenReader() xml.TokenReader {
	return iq.IQ.Wrap(iq.payload(true))
}

func (iq IQ) payload(withVer bool) xml.TokenReader {
	var attrs []xml.Attr
	if withVer {
		attrs = []xml.Attr{{Name: xml.Name{Local: "ver"}, Value: iq.Query.Ver}}
	}

	return xmlstream.Wrap(
		&itemMarshaler{items: iq.Query.Item[:]},
		xml.StartElement{Name: xml.Name{Local: "query", Space: NS}, Attr: attrs},
	)
}

func (iq IQ) WriteXML(w xmlstream.TokenWriter) (n int, err error) {
	return xmlstream.Copy(w, iq.TokenReader())
}

func (iq IQ) MarshalXML(e *xml.Encoder, _ xml.StartElement) error {
	_, err := iq.WriteXML(e)
	if err != nil {
		return err
	}
	return e.Flush()
}

type Item struct {
	JID          jid.JID  `xml:"jid,attr,omitempty"`
	Name         string   `xml:"name,attr,omitempty"`
	Subscription string   `xml:"subscription,attr,omitempty"`
	Ask          bool     `xml:"-"`
	Approved     bool     `xml:"approved,attr,omitempty"`
	Group        []string `xml:"group,omitempty"`
}

func (item *Item) UnmarshalXML(d *xml.Decoder, start xml.StartElement) error {
	for _, attr := range start.Attr {
		switch attr.Name.Local {
		case "jid":
			j, err := jid.Parse(attr.Value)
			if err != nil {
				return fmt.Errorf("failed to parse the jid attribute: %w", err)
			}
			item.JID = j
		case "name":
			item.Name = attr.Value
		case "subscription":
			item.Subscription = attr.Value
		case "ask":
			item.Ask = attr.Value == "subscribe"
		case "approved":
			approved, err := strconv.ParseBool(attr.Value)
			if err != nil {
				return fmt.Errorf("failed to parse the approved attribute: %w", err)
			}
			item.Approved = approved
		}
	}
	iter := xmlstream.NewIter(d)
	for iter.Next() {
		start, payload := iter.Current()
		if start == nil || start.Name.Local != "group" {
			continue
		}

		var group []byte
		for {
			token, err := payload.Token()
			if text, ok := token.(xml.CharData); ok {
				group = append(group, text...)
			}
			if err == io.EOF {
				break
			}
			if err != nil {
				iter.Close()
				return err
			}
		}

		if len(group) > 0 {
			item.Group = append(item.Group, string(group))
		}
	}
	if err := iter.Close(); err != nil {
		return fmt.Errorf("failed to close the iterator: %w", err)
	}
	if err := iter.Err(); err != nil {
		return fmt.Errorf("error occurred while iterating payload: %w", err)
	}

	if item.JID.Equal(jid.JID{}) {
		return errors.New("roster: item without jid")
	}
	return nil
}

func (item Item) TokenReader() xml.TokenReader {
	var group []xml.TokenReader
	for _, g := range item.Group {
		group = append(group, xmlstream.Wrap(
			xmlstream.Token(xml.CharData(g)),
			xml.StartElement{
				Name: xml.Name{Local: "group"},
			},
		))
	}

	attrs := []xml.Attr{}
	if j := item.JID.String(); j != "" {
		attrs = append(attrs, xml.Attr{Name: xml.Name{Local: "jid"}, Value: j})
	}
	if item.Name != "" {
		attrs = append(attrs, xml.Attr{Name: xml.Name{Local: "name"}, Value: item.Name})
	}
	if item.Subscription != "" {
		attrs = append(attrs, xml.Attr{Name: xml.Name{Local: "subscription"}, Value: item.Subscription})
	}
	if item.Ask {
		attrs = append(attrs, xml.Attr{Name: xml.Name{Local: "ask"}, Value: "subscribe"})
	}
	if item.Approved {
		attrs = append(attrs, xml.Attr{Name: xml.Name{Local: "approved"}, Value: "true"})
	}

	return xmlstream.Wrap(
		xmlstream.MultiReader(group...),
		xml.StartElement{
			Name: xml.Name{Local: "item"},
			Attr: attrs,
		},
	)
}

func (item Item) WriteXML(w xmlstream.TokenWriter) (n int, err error) {
	return xmlstream.Copy(w, item.TokenReader())
}

func (item Item) MarshalXML(e *xml.Encoder, _ xml.StartElement) error {
	_, err := item.WriteXML(e)
	if err != nil {
		return err
	}
	return e.Flush()
}

func Set(ctx context.Context, s *xmpp.Session, item Item) error {
	iq := IQ{}
	iq.Query.Item = []Item{item}
	return SetIQ(ctx, iq, s)
}

func SetIQ(ctx context.Context, iq IQ, s *xmpp.Session) error {
	iq.Type = stanza.SetIQ

	items := make([]Item, len(iq.Query.Item))
	for i, item := range iq.Query.Item {
		if item.Ask {
			s.Logger().Debug("roster set field dropped", "event", "roster_set_field_dropped", "field", "ask")
		}
		if item.Approved {
			s.Logger().Debug("roster set field dropped", "event", "roster_set_field_dropped", "field", "approved")
		}
		if item.Subscription != "" && item.Subscription != "remove" {
			s.Logger().Debug("roster set field dropped", "event", "roster_set_field_dropped", "field", "subscription")
		}
		item.Ask = false
		item.Approved = false
		if item.Subscription != "remove" {
			item.Subscription = ""
		}
		items[i] = item
	}
	iq.Query.Item = items
	return s.UnmarshalIQ(ctx, iq.IQ.Wrap(iq.payload(false)), nil)
}

func Delete(ctx context.Context, s *xmpp.Session, j jid.JID) error {
	item := Item{
		JID:          j,
		Subscription: "remove",
	}
	return Set(ctx, s, item)
}

func DeleteIQ(ctx context.Context, iq IQ, s *xmpp.Session) error {
	for i, item := range iq.Query.Item {
		item.Subscription = "remove"
		iq.Query.Item[i] = item
	}
	return SetIQ(ctx, iq, s)
}
