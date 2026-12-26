// SPDX-License-Identifier: AGPL-3.0-only

package omemo

import (
	"encoding/xml"
	"strconv"

	"mellium.im/xmlstream"
)

type AxolotlDeviceList DeviceList

func (l AxolotlDeviceList) MarshalXML(enc *xml.Encoder, _ xml.StartElement) error {
	var devs []xml.TokenReader
	for _, d := range l.Devices {
		devs = append(devs, xmlstream.Wrap(nil, xml.StartElement{Name: xml.Name{Local: "device"}, Attr: []xml.Attr{idAttr(d.ID)}}))
	}
	return marshalTokens(enc, xmlstream.Wrap(xmlstream.MultiReader(devs...), xml.StartElement{Name: xml.Name{Space: AxolotlNS, Local: "list"}}))
}

func (l *AxolotlDeviceList) UnmarshalXML(d *xml.Decoder, start xml.StartElement) error {
	if start.Name != (xml.Name{Space: AxolotlNS, Local: "list"}) {
		return ErrMalformed
	}
	var raw struct {
		Device []struct {
			ID string `xml:"id,attr"`
		} `xml:"eu.siacs.conversations.axolotl device"`
	}
	if err := d.DecodeElement(&raw, &start); err != nil {
		return err
	}
	var out AxolotlDeviceList
	for _, r := range raw.Device {
		id, err := strconv.ParseUint(r.ID, 10, 32)
		if err != nil {
			continue
		}
		out.Devices = append(out.Devices, ListedDevice{ID: uint32(id)})
	}
	*l = out
	return nil
}

type AxolotlBundle Bundle

func (b AxolotlBundle) MarshalXML(enc *xml.Encoder, _ xml.StartElement) error {
	id := func(name string, id uint32) []xml.Attr {
		return []xml.Attr{{Name: xml.Name{Local: name}, Value: strconv.FormatUint(uint64(id), 10)}}
	}
	var pks []xml.TokenReader
	for _, pk := range b.PreKeys {
		pks = append(pks, textElement("preKeyPublic", id("preKeyId", pk.ID), axolotlKey(pk.Pub)))
	}
	return marshalTokens(enc, xmlstream.Wrap(xmlstream.MultiReader(
		textElement("signedPreKeyPublic", id("signedPreKeyId", b.SPKID), axolotlKey(b.SPK)),
		textElement("signedPreKeySignature", nil, b.SPKSig),
		textElement("identityKey", nil, axolotlKey(b.IK)),
		xmlstream.Wrap(xmlstream.MultiReader(pks...), xml.StartElement{Name: xml.Name{Local: "prekeys"}}),
	), xml.StartElement{Name: xml.Name{Space: AxolotlNS, Local: "bundle"}}))
}

func (b *AxolotlBundle) UnmarshalXML(d *xml.Decoder, start xml.StartElement) error {
	if start.Name != (xml.Name{Space: AxolotlNS, Local: "bundle"}) {
		return ErrMalformed
	}
	var raw struct {
		SPK *struct {
			ID   string `xml:"signedPreKeyId,attr"`
			Data string `xml:",chardata"`
		} `xml:"eu.siacs.conversations.axolotl signedPreKeyPublic"`
		SPKS    *string `xml:"eu.siacs.conversations.axolotl signedPreKeySignature"`
		IK      *string `xml:"eu.siacs.conversations.axolotl identityKey"`
		PreKeys struct {
			PK []struct {
				ID   string `xml:"preKeyId,attr"`
				Data string `xml:",chardata"`
			} `xml:"eu.siacs.conversations.axolotl preKeyPublic"`
		} `xml:"eu.siacs.conversations.axolotl prekeys"`
	}
	if err := d.DecodeElement(&raw, &start); err != nil {
		return err
	}
	if raw.SPK == nil || raw.SPKS == nil || raw.IK == nil {
		return ErrMalformed
	}
	var out AxolotlBundle
	var err error
	if out.SPKID, err = deviceID(raw.SPK.ID); err != nil {
		return err
	}
	if out.SPK, err = decodeAxolotlKey(raw.SPK.Data); err != nil {
		return err
	}
	if out.SPKSig, err = decode64(*raw.SPKS); err != nil {
		return err
	}
	if out.IK, err = decodeAxolotlKey(*raw.IK); err != nil {
		return err
	}
	for _, r := range raw.PreKeys.PK {
		id, err := deviceID(r.ID)
		if err != nil {
			continue
		}
		pub, err := decodeAxolotlKey(r.Data)
		if err != nil {
			continue
		}
		out.PreKeys = append(out.PreKeys, BundlePreKey{ID: id, Pub: pub})
	}
	*b = out
	return nil
}

func decodeAxolotlKey(s string) ([]byte, error) {
	b, err := decode64(s)
	if err != nil {
		return nil, err
	}
	return parseAxolotlKey(b)
}
