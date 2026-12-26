// Copyright 2021 The Mellium Contributors.
// Use of this source code is governed by the BSD 2-clause
// license that can be found in the LICENSE file.

package blocklist

import (
	"context"
	"encoding/xml"
	"errors"

	"github.com/confund0/siproxygo-lib/internal/xmpp"
	"github.com/confund0/siproxygo-lib/internal/xmpp/internal/ns"
	"github.com/confund0/siproxygo-lib/internal/xmpp/jid"
	"github.com/confund0/siproxygo-lib/internal/xmpp/stanza"
	"mellium.im/xmlstream"
)

const (
	NS          = `urn:xmpp:blocking`
	NSReporting = `urn:xmpp:reporting:1`
)

var errEmpty = errors.New("blocklist: no JID or item given")

var errNoReason = errors.New("blocklist: report without reason")

func Match(j1, j2 jid.JID) bool {
	return j1.Equal(j2) ||
		j1.Bare().Equal(j2) ||
		jid.NewUnsafe("", j1.Domainpart(), j1.Resourcepart()).JID.Equal(j2) ||
		j1.Domain().Equal(j2)
}

type Iter struct {
	iter    *xmlstream.Iter
	current jid.JID
	err     error
}

func (i *Iter) Next() bool {
	if i.err != nil {
		return false
	}
	for i.iter.Next() {
		start, _ := i.iter.Current()

		if start == nil {
			continue
		}
		i.current = jid.JID{}
		var jstr string
		for _, attr := range start.Attr {
			if attr.Name.Local == "jid" {
				jstr = attr.Value
				break
			}
		}
		j, err := jid.Parse(jstr)
		if err != nil {
			continue
		}
		i.current = j
		return true
	}
	return false
}

func (i *Iter) Err() error {
	if i.err != nil {
		return i.err
	}

	return i.iter.Err()
}

func (i *Iter) JID() jid.JID {
	return i.current
}

func (i *Iter) Close() error {
	if i.iter == nil {
		return nil
	}
	return i.iter.Close()
}

func Fetch(ctx context.Context, s *xmpp.Session) *Iter {
	return FetchIQ(ctx, stanza.IQ{}, s)
}

func FetchIQ(ctx context.Context, iq stanza.IQ, s *xmpp.Session) *Iter {
	if iq.Type != stanza.GetIQ {
		iq.Type = stanza.GetIQ
	}
	iter, _, err := s.IterIQ(ctx, iq.Wrap(xmlstream.Wrap(nil, xml.StartElement{
		Name: xml.Name{Space: NS, Local: "blocklist"},
	})))
	if err != nil {
		return &Iter{err: err}
	}
	return &Iter{
		iter: iter,
	}
}

type ReportReason string

const (
	ReasonSpam ReportReason = "urn:xmpp:reporting:spam"

	ReasonAbuse ReportReason = "urn:xmpp:reporting:abuse"
)

type Item struct {
	JID          jid.JID
	Reason       ReportReason
	StanzaIDs    []stanza.ID
	Text         string
	Lang         string
	ReportOrigin bool
	ThirdParty   bool
}

func (i *Item) MarshalXML(e *xml.Encoder, start xml.StartElement) error {
	_, err := i.WriteXML(e)
	return err
}

func (i *Item) UnmarshalXML(d *xml.Decoder, start xml.StartElement) error {
	data := struct {
		JID    jid.JID `xml:"jid,attr"`
		Report struct {
			XMLName   xml.Name     `xml:"urn:xmpp:reporting:1 report"`
			Reason    ReportReason `xml:"reason,attr"`
			StanzaIDs []stanza.ID  `xml:"stanza-id"`
			Text      struct {
				Lang string `xml:"http://www.w3.org/XML/1998/namespace lang,attr"`
				Data string `xml:",chardata"`
			} `xml:"text"`
			ReportOrigin *struct{} `xml:"report-origin"`
			ThirdParty   *struct{} `xml:"third-party"`
		}
	}{}
	err := d.DecodeElement(&data, &start)
	if err != nil {
		return err
	}
	i.JID = data.JID
	i.Reason = data.Report.Reason
	i.StanzaIDs = data.Report.StanzaIDs
	i.Text = data.Report.Text.Data
	i.Lang = data.Report.Text.Lang
	i.ReportOrigin = data.Report.ReportOrigin != nil
	i.ThirdParty = data.Report.ThirdParty != nil
	return nil
}

func (i *Item) TokenReader() xml.TokenReader {
	var report xml.TokenReader
	if i.Reason != "" {
		var child []xml.TokenReader
		for _, stanzaID := range i.StanzaIDs {
			child = append(child, stanzaID.TokenReader())
		}
		if i.Text != "" {
			var attrs []xml.Attr
			if i.Lang != "" {
				attrs = []xml.Attr{{Name: xml.Name{Space: ns.XML, Local: "lang"}, Value: i.Lang}}
			}
			child = append(child, xmlstream.Wrap(
				xmlstream.Token(xml.CharData(i.Text)),
				xml.StartElement{
					Name: xml.Name{Local: "text"},
					Attr: attrs,
				},
			))
		}
		if i.ReportOrigin {
			child = append(child, xmlstream.Wrap(nil, xml.StartElement{
				Name: xml.Name{Local: "report-origin"},
			}))
		}
		if i.ThirdParty {
			child = append(child, xmlstream.Wrap(nil, xml.StartElement{
				Name: xml.Name{Local: "third-party"},
			}))
		}
		report = xmlstream.Wrap(
			xmlstream.MultiReader(child...),
			xml.StartElement{
				Name: xml.Name{Space: NSReporting, Local: "report"},
				Attr: []xml.Attr{{Name: xml.Name{Local: "reason"}, Value: string(i.Reason)}},
			},
		)
	}
	return xmlstream.Wrap(report, xml.StartElement{
		Name: xml.Name{Local: "item"},
		Attr: []xml.Attr{{Name: xml.Name{Local: "jid"}, Value: i.JID.String()}},
	})
}

func (i *Item) WriteXML(w xmlstream.TokenWriter) (int, error) {
	return xmlstream.Copy(w, i.TokenReader())
}

func Report(ctx context.Context, s *xmpp.Session, i ...Item) error {
	return ReportIQ(ctx, stanza.IQ{}, s, i...)
}

func ReportIQ(ctx context.Context, iq stanza.IQ, s *xmpp.Session, i ...Item) error {
	if len(i) == 0 {
		return errEmpty
	}
	for _, item := range i {
		hasReport := item.Text != "" || item.Lang != "" || len(item.StanzaIDs) > 0 ||
			item.ReportOrigin || item.ThirdParty
		if hasReport && item.Reason == "" {
			return errNoReason
		}
	}
	if iq.Type != stanza.SetIQ {
		iq.Type = stanza.SetIQ
	}
	var items []xml.TokenReader
	for _, item := range i {
		items = append(items, item.TokenReader())
	}
	return s.UnmarshalIQ(ctx, iq.Wrap(xmlstream.Wrap(
		xmlstream.MultiReader(items...),
		xml.StartElement{
			Name: xml.Name{Space: NS, Local: "block"},
		},
	)), nil)
}

func Add(ctx context.Context, s *xmpp.Session, j ...jid.JID) error {
	return AddIQ(ctx, stanza.IQ{}, s, j...)
}

func AddIQ(ctx context.Context, iq stanza.IQ, s *xmpp.Session, j ...jid.JID) error {
	if len(j) == 0 {
		return errEmpty
	}
	return doIQ(ctx, "block", iq, s, j...)
}

func Remove(ctx context.Context, s *xmpp.Session, j ...jid.JID) error {
	return RemoveIQ(ctx, stanza.IQ{}, s, j...)
}

func RemoveIQ(ctx context.Context, iq stanza.IQ, s *xmpp.Session, j ...jid.JID) error {
	if len(j) == 0 {
		return errEmpty
	}
	return doIQ(ctx, "unblock", iq, s, j...)
}

func RemoveAll(ctx context.Context, s *xmpp.Session) error {
	return doIQ(ctx, "unblock", stanza.IQ{}, s)
}

func doIQ(ctx context.Context, local string, iq stanza.IQ, s *xmpp.Session, j ...jid.JID) error {
	if iq.Type != stanza.SetIQ {
		iq.Type = stanza.SetIQ
	}
	var jids []xml.TokenReader
	for _, jj := range j {
		jids = append(jids, xmlstream.Wrap(nil, xml.StartElement{
			Name: xml.Name{Local: "item"},
			Attr: []xml.Attr{{Name: xml.Name{Local: "jid"}, Value: jj.String()}},
		}))
	}
	return s.UnmarshalIQ(ctx, iq.Wrap(xmlstream.Wrap(
		xmlstream.MultiReader(jids...),
		xml.StartElement{
			Name: xml.Name{Space: NS, Local: local},
		},
	)), nil)
}
