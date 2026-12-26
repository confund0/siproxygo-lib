// Copyright 2020 The Mellium Contributors.
// Use of this source code is governed by the BSD 2-clause
// license that can be found in the LICENSE file.

//go:generate go run ../internal/genfeature -receiver "h Handler"

package xtime

import (
	"context"
	"encoding/xml"
	"time"

	"github.com/confund0/siproxygo-lib/internal/xmpp"
	"github.com/confund0/siproxygo-lib/internal/xmpp/jid"
	"github.com/confund0/siproxygo-lib/internal/xmpp/mux"
	"github.com/confund0/siproxygo-lib/internal/xmpp/stanza"
	"mellium.im/xmlstream"
)

const (
	NS = "urn:xmpp:time"

	LegacyDateTime = "20060102T15:04:05"
)

const tzd = "Z07:00"

type Time struct {
	XMLName xml.Name `xml:"urn:xmpp:time time"`
	time.Time
}

func (t Time) TokenReader() xml.TokenReader {
	tt := time.Time(t.Time)
	tzo := tt.Format(tzd)
	utcTime := tt.UTC().Format(time.RFC3339Nano)

	return xmlstream.Wrap(
		xmlstream.MultiReader(
			xmlstream.Wrap(xmlstream.Token(xml.CharData(tzo)), xml.StartElement{Name: xml.Name{Local: "tzo"}}),
			xmlstream.Wrap(xmlstream.Token(xml.CharData(utcTime)), xml.StartElement{Name: xml.Name{Local: "utc"}}),
		),
		xml.StartElement{Name: xml.Name{Local: "time", Space: NS}},
	)
}

func (t Time) WriteXML(w xmlstream.TokenWriter) (n int, err error) {
	return xmlstream.Copy(w, t.TokenReader())
}

func (t Time) MarshalXML(e *xml.Encoder, _ xml.StartElement) error {
	_, err := t.WriteXML(e)
	return err
}

func (t *Time) UnmarshalXML(d *xml.Decoder, start xml.StartElement) error {
	data := struct {
		XMLName xml.Name `xml:"urn:xmpp:time time"`

		Timezone string `xml:"tzo"`
		UTC      string `xml:"utc"`
	}{}
	err := d.DecodeElement(&data, &start)
	if err != nil {
		return err
	}

	zone, err := time.Parse(tzd, data.Timezone)
	if err != nil {
		return err
	}
	utcTime, err := time.Parse(time.RFC3339, data.UTC)
	if err != nil {
		return err
	}
	t.Time = utcTime.In(zone.Location())
	return nil
}

func (t Time) MarshalXMLAttr(name xml.Name) (xml.Attr, error) {
	return xml.Attr{
		Name:  name,
		Value: time.Time(t.Time).UTC().Format(time.RFC3339Nano),
	}, nil
}

func (t *Time) UnmarshalXMLAttr(attr xml.Attr) error {
	var err error
	t.Time, err = time.Parse(time.RFC3339, attr.Value)
	return err
}

func Get(ctx context.Context, s *xmpp.Session, to jid.JID) (time.Time, error) {
	data := Time{}
	err := s.UnmarshalIQ(
		ctx,
		stanza.IQ{
			Type: stanza.GetIQ,
			To:   to,
		}.Wrap(xmlstream.Wrap(nil, xml.StartElement{Name: xml.Name{Local: "time", Space: NS}})),
		&data,
	)
	return data.Time, err
}

func Handle(h Handler) mux.Option {
	return mux.IQ(stanza.GetIQ, xml.Name{Local: "time", Space: NS}, h)
}

type Handler struct {
	TimeFunc func() time.Time
}

func (h Handler) HandleIQ(iq stanza.IQ, t xmlstream.TokenReadEncoder, start *xml.StartElement) error {
	if iq.Type != stanza.GetIQ || start.Name.Local != "time" || start.Name.Space != NS {
		return nil
	}

	var tt Time
	if h.TimeFunc == nil {
		tt = Time{Time: time.Now()}
	} else {
		tt = Time{Time: h.TimeFunc()}
	}

	_, err := xmlstream.Copy(t, iq.Result(tt.TokenReader()))
	return err
}
