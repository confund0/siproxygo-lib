// SPDX-License-Identifier: AGPL-3.0-only

package omemo

import (
	"encoding/xml"
	"strconv"

	"mellium.im/xmlstream"
)

type ListedDevice struct {
	ID              uint32
	Label, LabelSig string
}

type DeviceList struct{ Devices []ListedDevice }

func marshalTokens(enc *xml.Encoder, r xml.TokenReader) error {
	if _, err := xmlstream.Copy(enc, r); err != nil {
		return err
	}
	return enc.Flush()
}

func idAttr(id uint32) xml.Attr {
	return xml.Attr{Name: xml.Name{Local: "id"}, Value: strconv.FormatUint(uint64(id), 10)}
}

func (l DeviceList) MarshalXML(enc *xml.Encoder, _ xml.StartElement) error {
	var devs []xml.TokenReader
	for _, d := range l.Devices {
		attrs := []xml.Attr{idAttr(d.ID)}
		if d.Label != "" {
			attrs = append(attrs, xml.Attr{Name: xml.Name{Local: "label"}, Value: d.Label})
		}
		if d.LabelSig != "" {
			attrs = append(attrs, xml.Attr{Name: xml.Name{Local: "labelsig"}, Value: d.LabelSig})
		}
		devs = append(devs, xmlstream.Wrap(nil, xml.StartElement{Name: xml.Name{Local: "device"}, Attr: attrs}))
	}
	return marshalTokens(enc, xmlstream.Wrap(xmlstream.MultiReader(devs...), xml.StartElement{Name: xml.Name{Space: NS, Local: "devices"}}))
}

func (l *DeviceList) UnmarshalXML(d *xml.Decoder, start xml.StartElement) error {
	if start.Name != (xml.Name{Space: NS, Local: "devices"}) {
		return ErrMalformed
	}
	var raw struct {
		Device []struct {
			ID       string `xml:"id,attr"`
			Label    string `xml:"label,attr"`
			LabelSig string `xml:"labelsig,attr"`
		} `xml:"urn:xmpp:omemo:2 device"`
	}
	if err := d.DecodeElement(&raw, &start); err != nil {
		return err
	}
	var out DeviceList
	for _, r := range raw.Device {
		id, err := strconv.ParseUint(r.ID, 10, 32)
		if err != nil {
			continue
		}
		out.Devices = append(out.Devices, ListedDevice{ID: uint32(id), Label: r.Label, LabelSig: r.LabelSig})
	}
	*l = out
	return nil
}

func (b Bundle) MarshalXML(enc *xml.Encoder, _ xml.StartElement) error {
	var pks []xml.TokenReader
	for _, pk := range b.PreKeys {
		pks = append(pks, textElement("pk", []xml.Attr{idAttr(pk.ID)}, pk.Pub))
	}
	return marshalTokens(enc, xmlstream.Wrap(xmlstream.MultiReader(
		textElement("spk", []xml.Attr{idAttr(b.SPKID)}, b.SPK),
		textElement("spks", nil, b.SPKSig),
		textElement("ik", nil, b.IK),
		xmlstream.Wrap(xmlstream.MultiReader(pks...), xml.StartElement{Name: xml.Name{Local: "prekeys"}}),
	), xml.StartElement{Name: xml.Name{Space: NS, Local: "bundle"}}))
}

func (b *Bundle) UnmarshalXML(d *xml.Decoder, start xml.StartElement) error {
	if start.Name != (xml.Name{Space: NS, Local: "bundle"}) {
		return ErrMalformed
	}
	type keyXML struct {
		ID   string `xml:"id,attr"`
		Data string `xml:",chardata"`
	}
	var raw struct {
		SPK     *keyXML `xml:"urn:xmpp:omemo:2 spk"`
		SPKS    *string `xml:"urn:xmpp:omemo:2 spks"`
		IK      *string `xml:"urn:xmpp:omemo:2 ik"`
		PreKeys struct {
			PK []keyXML `xml:"urn:xmpp:omemo:2 pk"`
		} `xml:"urn:xmpp:omemo:2 prekeys"`
	}
	if err := d.DecodeElement(&raw, &start); err != nil {
		return err
	}
	if raw.SPK == nil || raw.SPKS == nil || raw.IK == nil {
		return ErrMalformed
	}
	var out Bundle
	var err error
	if out.SPKID, err = deviceID(raw.SPK.ID); err != nil {
		return err
	}
	if out.SPK, err = decode64(raw.SPK.Data); err != nil {
		return err
	}
	if out.SPKSig, err = decode64(*raw.SPKS); err != nil {
		return err
	}
	if out.IK, err = decode64(*raw.IK); err != nil {
		return err
	}
	for _, r := range raw.PreKeys.PK {
		var pk BundlePreKey
		if pk.ID, err = deviceID(r.ID); err != nil {
			return err
		}
		if pk.Pub, err = decode64(r.Data); err != nil {
			return err
		}
		out.PreKeys = append(out.PreKeys, pk)
	}
	*b = out
	return nil
}
