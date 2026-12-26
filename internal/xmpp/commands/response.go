// Copyright 2021 The Mellium Contributors.
// Use of this source code is governed by the BSD 2-clause
// license that can be found in the LICENSE file.

package commands

import (
	"encoding/xml"

	"github.com/confund0/siproxygo-lib/internal/xmpp/stanza"
	"mellium.im/xmlstream"
)

type Response struct {
	stanza.IQ

	Node   string `xml:"node,attr"`
	SID    string `xml:"sessionid,attr"`
	Status string `xml:"status,attr"`
}

func (r Response) Cancel() Command {
	return Command{
		JID:    r.IQ.From,
		SID:    r.SID,
		Node:   r.Node,
		Action: "cancel",
	}
}

func (r Response) Complete() Command {
	return Command{
		JID:    r.IQ.From,
		SID:    r.SID,
		Node:   r.Node,
		Action: "complete",
	}
}

func (r Response) Next() Command {
	return Command{
		JID:    r.IQ.From,
		SID:    r.SID,
		Node:   r.Node,
		Action: "next",
	}
}

func (r Response) Prev() Command {
	return Command{
		JID:    r.IQ.From,
		SID:    r.SID,
		Node:   r.Node,
		Action: "prev",
	}
}

func (r Response) TokenReader() xml.TokenReader {
	return r.IQ.Wrap(xmlstream.Wrap(
		nil,
		xml.StartElement{
			Name: xml.Name{Space: NS, Local: "command"},
			Attr: []xml.Attr{
				{Name: xml.Name{Local: "node"}, Value: r.Node},
				{Name: xml.Name{Local: "sessionid"}, Value: r.SID},
				{Name: xml.Name{Local: "status"}, Value: r.Status},
			},
		},
	))
}

func (r Response) WriteXML(w xmlstream.TokenWriter) (n int, err error) {
	return xmlstream.Copy(w, r.TokenReader())
}

func (r Response) MarshalXML(e *xml.Encoder, _ xml.StartElement) error {
	_, err := r.WriteXML(e)
	return err
}
