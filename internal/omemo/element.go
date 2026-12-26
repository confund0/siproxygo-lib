// SPDX-License-Identifier: AGPL-3.0-only

package omemo

import (
	"encoding/base64"
	"encoding/xml"
	"strconv"
	"strings"

	"mellium.im/xmlstream"
)

const NS = "urn:xmpp:omemo:2"

type Encrypted struct {
	SID     uint32
	Keys    []Keys
	Payload []byte
	IV      []byte
}

type Keys struct {
	JID string
	Key []Key
}

type Key struct {
	RID  uint32
	KEX  bool
	Data []byte
}

func textElement(local string, attrs []xml.Attr, data []byte) xml.TokenReader {
	return xmlstream.Wrap(
		xmlstream.Token(xml.CharData(base64.StdEncoding.EncodeToString(data))),
		xml.StartElement{Name: xml.Name{Local: local}, Attr: attrs},
	)
}

func (e Encrypted) TokenReader() xml.TokenReader {
	var keys []xml.TokenReader
	for _, k := range e.Keys {
		var inner []xml.TokenReader
		for _, key := range k.Key {
			attrs := []xml.Attr{{Name: xml.Name{Local: "rid"}, Value: strconv.FormatUint(uint64(key.RID), 10)}}
			if key.KEX {
				attrs = append(attrs, xml.Attr{Name: xml.Name{Local: "kex"}, Value: "true"})
			}
			inner = append(inner, textElement("key", attrs, key.Data))
		}
		keys = append(keys, xmlstream.Wrap(xmlstream.MultiReader(inner...), xml.StartElement{
			Name: xml.Name{Local: "keys"},
			Attr: []xml.Attr{{Name: xml.Name{Local: "jid"}, Value: k.JID}},
		}))
	}
	children := []xml.TokenReader{xmlstream.Wrap(xmlstream.MultiReader(keys...), xml.StartElement{
		Name: xml.Name{Local: "header"},
		Attr: []xml.Attr{{Name: xml.Name{Local: "sid"}, Value: strconv.FormatUint(uint64(e.SID), 10)}},
	})}
	if e.Payload != nil {
		children = append(children, textElement("payload", nil, e.Payload))
	}
	return xmlstream.Wrap(
		xmlstream.MultiReader(children...),
		xml.StartElement{Name: xml.Name{Space: NS, Local: "encrypted"}},
	)
}

func (e Encrypted) WriteXML(w xmlstream.TokenWriter) (int, error) {
	return xmlstream.Copy(w, e.TokenReader())
}

func (e Encrypted) MarshalXML(enc *xml.Encoder, _ xml.StartElement) error {
	_, err := e.WriteXML(enc)
	if err != nil {
		return err
	}
	return enc.Flush()
}

func (e *Encrypted) UnmarshalXML(d *xml.Decoder, start xml.StartElement) error {
	var raw struct {
		Header *struct {
			SID  string `xml:"sid,attr"`
			Keys []struct {
				JID string `xml:"jid,attr"`
				Key []struct {
					RID  string `xml:"rid,attr"`
					KEX  string `xml:"kex,attr"`
					Data string `xml:",chardata"`
				} `xml:"urn:xmpp:omemo:2 key"`
			} `xml:"urn:xmpp:omemo:2 keys"`
		} `xml:"urn:xmpp:omemo:2 header"`
		Payload *string `xml:"urn:xmpp:omemo:2 payload"`
	}
	if err := d.DecodeElement(&raw, &start); err != nil {
		return err
	}
	if raw.Header == nil || len(raw.Header.Keys) == 0 {
		return ErrMalformed
	}
	var out Encrypted
	var err error
	if out.SID, err = deviceID(raw.Header.SID); err != nil {
		return err
	}
	for _, rk := range raw.Header.Keys {
		if rk.JID == "" || len(rk.Key) == 0 {
			return ErrMalformed
		}
		k := Keys{JID: rk.JID}
		for _, r := range rk.Key {
			var key Key
			if key.RID, err = deviceID(r.RID); err != nil {
				return err
			}

			key.KEX = r.KEX == "true" || r.KEX == "1"
			if key.Data, err = decode64(r.Data); err != nil {
				return err
			}
			k.Key = append(k.Key, key)
		}
		out.Keys = append(out.Keys, k)
	}
	if raw.Payload != nil {
		if out.Payload, err = decode64(*raw.Payload); err != nil {
			return err
		}
	}
	*e = out
	return nil
}

func deviceID(s string) (uint32, error) {
	id, err := strconv.ParseUint(s, 10, 31)
	if err != nil || id == 0 {
		return 0, ErrMalformed
	}
	return uint32(id), nil
}

func decode64(s string) ([]byte, error) {
	b, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(s), ""))
	if err != nil {
		return nil, ErrMalformed
	}
	return b, nil
}

func (e Encrypted) KeyFor(bare string, rid uint32) (Key, bool) {
	for _, k := range e.Keys {
		if k.JID != bare && k.JID != "" {
			continue
		}
		for _, key := range k.Key {
			if key.RID == rid {
				return key, true
			}
		}
	}
	return Key{}, false
}
