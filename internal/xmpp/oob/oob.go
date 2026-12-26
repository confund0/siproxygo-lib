// Copyright 2017 The Mellium Contributors.
// Use of this source code is governed by the BSD 2-clause
// license that can be found in the LICENSE file.

//go:generate go run ../internal/genfeature -vars=Feature:NS,FeatureIQ:NSQuery

package oob

import (
	"encoding/xml"

	"github.com/confund0/siproxygo-lib/internal/xmpp/stanza"
	"mellium.im/xmlstream"
)

const (
	NS      = `jabber:x:oob`
	NSQuery = `jabber:iq:oob`
)

type IQ struct {
	stanza.IQ
	Query Query
}

func (iq IQ) WriteXML(w xmlstream.TokenWriter) (int, error) {
	return xmlstream.Copy(w, iq.TokenReader())
}

func (iq IQ) TokenReader() xml.TokenReader {
	return iq.IQ.Wrap(iq.Query.TokenReader())
}

type Query struct {
	XMLName xml.Name `xml:"jabber:iq:oob query"`
	URL     string   `xml:"url"`
	Desc    string   `xml:"desc,omitempty"`
}

func (q Query) WriteXML(w xmlstream.TokenWriter) (int, error) {
	return xmlstream.Copy(w, q.TokenReader())
}

func (q Query) TokenReader() xml.TokenReader {
	start := xml.StartElement{Name: xml.Name{Local: "query", Space: NSQuery}}
	return xmlstream.Wrap(getPayload(q.URL, q.Desc), start)
}

type Data struct {
	XMLName xml.Name `xml:"jabber:x:oob x"`
	URL     string   `xml:"url"`
	Desc    string   `xml:"desc,omitempty"`
}

func (d Data) WriteXML(w xmlstream.TokenWriter) (int, error) {
	return xmlstream.Copy(w, d.TokenReader())
}

func (d Data) TokenReader() xml.TokenReader {
	start := xml.StartElement{Name: xml.Name{Local: "x", Space: NS}}
	return xmlstream.Wrap(getPayload(d.URL, d.Desc), start)
}

func getPayload(url, desc string) xml.TokenReader {

	payload := xmlstream.Wrap(xmlstream.Token(xml.CharData(url)), xml.StartElement{
		Name: xml.Name{Local: "url"},
	})

	if desc != "" {
		payload = xmlstream.MultiReader(payload, xmlstream.Wrap(xmlstream.Token(xml.CharData(desc)), xml.StartElement{
			Name: xml.Name{Local: "desc"},
		}))
	}

	return payload
}
