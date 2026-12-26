// SPDX-License-Identifier: AGPL-3.0-only

package jingle

import (
	"encoding/xml"
	"fmt"
	"strconv"
	"strings"
)

const (
	NSFileTransfer = "urn:xmpp:jingle:apps:file-transfer:5"
	NSFileErrors   = "urn:xmpp:jingle:apps:file-transfer:errors:0"
	NSIBB          = "urn:xmpp:jingle:transports:ibb:1"
	NSJET          = "urn:xmpp:jingle:jet:0"
	NSJETOMEMO     = "urn:xmpp:jingle:jet-omemo:0"
	NSHashes       = "urn:xmpp:hashes:2"

	CipherAES128GCM = "urn:xmpp:ciphers:aes-128-gcm-nopadding"
)

type FileDescription struct {
	XMLName xml.Name `xml:"urn:xmpp:jingle:apps:file-transfer:5 description"`
	File    File     `xml:"urn:xmpp:jingle:apps:file-transfer:5 file"`
}

type File struct {
	Date         string `xml:"date,omitempty"`
	MediaType    string `xml:"media-type,omitempty"`
	MediaTypeAlt string `xml:"mediaType,omitempty"`
	Name         string `xml:"name,omitempty"`
	Desc         string `xml:"desc,omitempty"`
	Size         string `xml:"size,omitempty"`
	Range        *Range `xml:"range"`
	Hashes       []Hash `xml:"urn:xmpp:hashes:2 hash"`
	HashUsed     []Hash `xml:"urn:xmpp:hashes:2 hash-used"`
}

type Range struct {
	Offset string `xml:"offset,attr,omitempty"`
	Length string `xml:"length,attr,omitempty"`
}

type Hash struct {
	Algo  string `xml:"algo,attr"`
	Value string `xml:",chardata"`
}

func (f File) Bytes() (int64, error) {
	s := strings.TrimSpace(f.Size)
	if s == "" {
		return 0, fmt.Errorf("jingle: empty file size")
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return 0, fmt.Errorf("jingle: file size %q is not a decimal number", s)
		}
	}
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("jingle: file size %q: %w", s, err)
	}
	if n <= 0 {
		return 0, fmt.Errorf("jingle: file size %q is not positive", s)
	}
	return n, nil
}

type Checksum struct {
	XMLName xml.Name `xml:"urn:xmpp:jingle:apps:file-transfer:5 checksum"`
	Creator string   `xml:"creator,attr,omitempty"`
	Name    string   `xml:"name,attr"`
	File    File     `xml:"urn:xmpp:jingle:apps:file-transfer:5 file"`
}

type Received struct {
	XMLName xml.Name `xml:"urn:xmpp:jingle:apps:file-transfer:5 received"`
	Creator string   `xml:"creator,attr,omitempty"`
	Name    string   `xml:"name,attr"`
}

type IBBTransport struct {
	XMLName   xml.Name `xml:"urn:xmpp:jingle:transports:ibb:1 transport"`
	BlockSize int      `xml:"block-size,attr"`
	SID       string   `xml:"sid,attr"`
	Stanza    string   `xml:"stanza,attr,omitempty"`
}
