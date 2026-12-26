// Copyright 2023 The Mellium Contributors.
// Use of this source code is governed by the BSD 2-clause
// license that can be found in the LICENSE file.

package crypto

import (
	"encoding/base64"
	"encoding/xml"
	"errors"

	"github.com/confund0/siproxygo-lib/internal/xmpp/jid"
	"mellium.im/xmlstream"
)

type Key struct {
	Trusted bool
	KeyID   []byte
}

func (k Key) TokenReader() xml.TokenReader {
	var local string
	if k.Trusted {
		local = "trust"
	} else {
		local = "distrust"
	}
	data := make([]byte, base64.StdEncoding.EncodedLen(len(k.KeyID)))
	base64.StdEncoding.Encode(data, k.KeyID)
	return xmlstream.Wrap(
		xmlstream.Token(xml.CharData(data)),
		xml.StartElement{
			Name: xml.Name{Local: local},
		},
	)
}

func (k Key) WriteXML(w xmlstream.TokenWriter) (n int, err error) {
	return xmlstream.Copy(w, k.TokenReader())
}

func (k Key) MarshalXML(e *xml.Encoder, _ xml.StartElement) error {
	_, err := k.WriteXML(e)
	return err
}

var errTrustElement = errors.New("expected trust or distrust element only")

func (k *Key) UnmarshalXML(d *xml.Decoder, start xml.StartElement) error {
	k.Trusted = start.Name.Local == "trust"
	if !k.Trusted && start.Name.Local != "distrust" {
		return errTrustElement
	}

	trust := struct {
		Inner []byte `xml:",innerxml"`
	}{}
	err := d.DecodeElement(&trust, &start)
	if err != nil {
		return err
	}
	expectedLen := base64.StdEncoding.DecodedLen(len(trust.Inner))
	if len(k.KeyID) < expectedLen {
		k.KeyID = make([]byte, expectedLen)
	}
	decoded, err := base64.StdEncoding.Decode(k.KeyID, trust.Inner)
	if err != nil {

		k.KeyID = nil
		return err
	}
	if decoded < len(k.KeyID) {
		k.KeyID = k.KeyID[:decoded]
	}
	return nil
}

type OwnedKeys struct {
	Owner jid.JID
	Keys  []Key
}

func (ok OwnedKeys) TokenReader() xml.TokenReader {
	var keys []xml.TokenReader
	for _, reader := range ok.Keys {
		keys = append(keys, reader.TokenReader())
	}

	return xmlstream.Wrap(
		xmlstream.MultiReader(keys...),
		xml.StartElement{
			Name: xml.Name{Local: "key-owner"},
			Attr: []xml.Attr{{Name: xml.Name{Local: "jid"}, Value: ok.Owner.String()}},
		},
	)
}

func (ok OwnedKeys) WriteXML(w xmlstream.TokenWriter) (n int, err error) {
	return xmlstream.Copy(w, ok.TokenReader())
}

func (ok OwnedKeys) MarshalXML(e *xml.Encoder, _ xml.StartElement) error {
	_, err := ok.WriteXML(e)
	return err
}

func (ok *OwnedKeys) UnmarshalXML(d *xml.Decoder, start xml.StartElement) error {
	decoded := struct {
		XMLName xml.Name `xml:"key-owner"`
		Addr    jid.JID  `xml:"jid,attr"`

		Keys []Key `xml:",any"`
	}{}
	err := d.DecodeElement(&decoded, &start)
	if err != nil {
		return err
	}
	ok.Owner = decoded.Addr

	ok.Keys = decoded.Keys

	return nil
}

type TrustMessage struct {
	Usage      string
	Encryption string
	Keys       []OwnedKeys
}

func (tm TrustMessage) TokenReader() xml.TokenReader {
	keys := make([]xml.TokenReader, 0, len(tm.Keys))
	for _, v := range tm.Keys {
		keys = append(keys, v.TokenReader())
	}

	return xmlstream.Wrap(
		xmlstream.MultiReader(keys...),
		xml.StartElement{
			Name: xml.Name{Space: NSTrust, Local: "trust-message"},
			Attr: []xml.Attr{
				{Name: xml.Name{Local: "usage"}, Value: tm.Usage},
				{Name: xml.Name{Local: "encryption"}, Value: tm.Encryption},
			},
		},
	)
}

func (tm TrustMessage) WriteXML(w xmlstream.TokenWriter) (n int, err error) {
	return xmlstream.Copy(w, tm.TokenReader())
}

func (tm TrustMessage) MarshalXML(e *xml.Encoder, _ xml.StartElement) error {
	_, err := tm.WriteXML(e)
	return err
}

func (tm *TrustMessage) UnmarshalXML(d *xml.Decoder, start xml.StartElement) error {
	decoded := struct {
		Usage      string      `xml:"usage,attr"`
		Encryption string      `xml:"encryption,attr"`
		Keys       []OwnedKeys `xml:"key-owner"`
	}{}
	err := d.DecodeElement(&decoded, &start)
	if err != nil {
		return err
	}
	tm.Usage = decoded.Usage
	tm.Encryption = decoded.Encryption
	tm.Keys = decoded.Keys

	return nil
}
