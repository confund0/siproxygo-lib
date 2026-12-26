// SPDX-License-Identifier: AGPL-3.0-only

package jingle

import "encoding/xml"

type JMI struct {
	XMLName      xml.Name
	ID           string           `xml:"id,attr"`
	Descriptions []JMIDescription `xml:"description"`
	Reason       *Reason          `xml:"urn:xmpp:jingle:1 reason"`
	TieBreak     *struct{}        `xml:"urn:xmpp:jingle-message:0 tie-break"`
	Migrated     *JMIMigrated     `xml:"urn:xmpp:jingle-message:0 migrated"`
}

type JMIMigrated struct {
	To string `xml:"to,attr"`
}

type JMIDescription struct {
	XMLName xml.Name
	Media   string `xml:"media,attr"`
}

func NewJMI(name, id string) JMI {
	return JMI{XMLName: xml.Name{Space: NSJMI, Local: name}, ID: id}
}

func (m JMI) TokenReader() xml.TokenReader {
	return marshalReader(m)
}
