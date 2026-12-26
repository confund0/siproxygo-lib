// Copyright 2016 The Mellium Contributors.
// Use of this source code is governed by the BSD 2-clause
// license that can be found in the LICENSE file.

package stanza

import (
	"encoding/xml"

	"github.com/confund0/siproxygo-lib/internal/xmpp/internal/ns"
	"github.com/confund0/siproxygo-lib/internal/xmpp/jid"
	"mellium.im/xmlstream"
)

type Message struct {
	XMLName xml.Name    `xml:"message"`
	ID      string      `xml:"id,attr,omitempty"`
	To      jid.JID     `xml:"to,attr,omitempty"`
	From    jid.JID     `xml:"from,attr,omitempty"`
	Lang    string      `xml:"http://www.w3.org/XML/1998/namespace lang,attr,omitempty"`
	Type    MessageType `xml:"type,attr,omitempty"`
}

func (t *MessageType) UnmarshalXMLAttr(attr xml.Attr) error {
	switch attr.Value {
	case "normal":
		*t = NormalMessage
	case "chat":
		*t = ChatMessage
	case "error":
		*t = ErrorMessage
	case "groupchat":
		*t = GroupChatMessage
	case "headline":
		*t = HeadlineMessage
	default:
		*t = NormalMessage
	}
	return nil
}

func NewMessage(start xml.StartElement) (Message, error) {
	v := Message{
		XMLName: start.Name,
		Type:    "normal",
	}
	for _, attr := range start.Attr {
		if attr.Name.Local == "lang" && attr.Name.Space == ns.XML {
			v.Lang = attr.Value
			continue
		}
		if attr.Name.Space != "" && attr.Name.Space != start.Name.Space {
			continue
		}

		var err error
		switch attr.Name.Local {
		case "id":
			v.ID = attr.Value
		case "to":
			if attr.Value != "" {
				v.To, err = jid.Parse(attr.Value)
				if err != nil {
					return v, err
				}
			}
		case "from":
			if attr.Value != "" {
				v.From, err = jid.Parse(attr.Value)
				if err != nil {
					return v, err
				}
			}
		case "type":
			err = (&v.Type).UnmarshalXMLAttr(attr)
			if err != nil {
				return v, err
			}
		}
	}
	return v, nil
}

func (msg Message) StartElement() xml.StartElement {

	name := msg.XMLName
	name.Local = "message"

	attr := make([]xml.Attr, 0, 5)
	attr = append(attr, xml.Attr{Name: xml.Name{Local: "type"}, Value: string(msg.Type)})
	if !msg.To.Equal(jid.JID{}) {
		attr = append(attr, xml.Attr{Name: xml.Name{Local: "to"}, Value: msg.To.String()})
	}
	if !msg.From.Equal(jid.JID{}) {
		attr = append(attr, xml.Attr{Name: xml.Name{Local: "from"}, Value: msg.From.String()})
	}
	if msg.ID != "" {
		attr = append(attr, xml.Attr{Name: xml.Name{Local: "id"}, Value: msg.ID})
	}
	if msg.Lang != "" {
		attr = append(attr, xml.Attr{Name: xml.Name{Space: ns.XML, Local: "lang"}, Value: msg.Lang})
	}

	return xml.StartElement{
		Name: name,
		Attr: attr,
	}
}

func (msg Message) Wrap(payload xml.TokenReader) xml.TokenReader {
	return xmlstream.Wrap(payload, msg.StartElement())
}

func (msg Message) Error(err Error) xml.TokenReader {
	msg.Type = ErrorMessage
	msg.From, msg.To = msg.To, msg.From
	return msg.Wrap(err.TokenReader())
}

type MessageType string

const (
	NormalMessage MessageType = "normal"

	ChatMessage MessageType = "chat"

	ErrorMessage MessageType = "error"

	GroupChatMessage MessageType = "groupchat"

	HeadlineMessage MessageType = "headline"
)

func (t MessageType) MarshalText() ([]byte, error) {
	if t != NormalMessage &&
		t != ChatMessage &&
		t != ErrorMessage &&
		t != GroupChatMessage &&
		t != HeadlineMessage {
		t = NormalMessage
	}
	return []byte(t), nil
}
