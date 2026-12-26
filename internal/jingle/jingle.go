// SPDX-License-Identifier: AGPL-3.0-only

package jingle

import (
	"bytes"
	"encoding/xml"
	"errors"
	"log/slog"
	"slices"
	"strings"
)

const (
	NS         = "urn:xmpp:jingle:1"
	NSRTP      = "urn:xmpp:jingle:apps:rtp:1"
	NSICEUDP   = "urn:xmpp:jingle:transports:ice-udp:1"
	NSDTLS     = "urn:xmpp:jingle:apps:dtls:0"
	NSRTCPFB   = "urn:xmpp:jingle:apps:rtp:rtcp-fb:0"
	NSHdrExt   = "urn:xmpp:jingle:apps:rtp:rtp-hdrext:0"
	NSSSMA     = "urn:xmpp:jingle:apps:rtp:ssma:0"
	NSGrouping = "urn:xmpp:jingle:apps:grouping:0"
)

type Senders string

const (
	SendersBoth      Senders = "both"
	SendersInitiator Senders = "initiator"
	SendersResponder Senders = "responder"
	SendersNone      Senders = "none"
)

type Jingle struct {
	XMLName   xml.Name  `xml:"urn:xmpp:jingle:1 jingle"`
	Action    string    `xml:"action,attr"`
	Initiator string    `xml:"initiator,attr,omitempty"`
	Responder string    `xml:"responder,attr,omitempty"`
	SID       string    `xml:"sid,attr"`
	Contents  []Content `xml:"urn:xmpp:jingle:1 content"`
	Group     *Group    `xml:"urn:xmpp:jingle:apps:grouping:0 group"`
	Reason    *Reason   `xml:"urn:xmpp:jingle:1 reason"`
	Checksum  *Checksum `xml:"urn:xmpp:jingle:apps:file-transfer:5 checksum"`
	Received  *Received `xml:"urn:xmpp:jingle:apps:file-transfer:5 received"`
	Info      []Info    `xml:",any"`
}

type Info struct {
	XMLName xml.Name
	Name    string `xml:"name,attr,omitempty"`
	Creator string `xml:"creator,attr,omitempty"`
}

type Content struct {
	Creator     string           `xml:"creator,attr"`
	Name        string           `xml:"name,attr"`
	Senders     Senders          `xml:"senders,attr,omitempty"`
	Description *RTPDescription  `xml:"urn:xmpp:jingle:apps:rtp:1 description"`
	Transport   *ICEUDPTransport `xml:"urn:xmpp:jingle:transports:ice-udp:1 transport"`
	FileDesc    *FileDescription `xml:"urn:xmpp:jingle:apps:file-transfer:5 description"`
	IBB         *IBBTransport    `xml:"urn:xmpp:jingle:transports:ibb:1 transport"`
	S5B         *S5BTransport    `xml:"urn:xmpp:jingle:transports:s5b:1 transport"`
	Security    *Security        `xml:"urn:xmpp:jingle:jet:0 security"`
}

type Security struct {
	Name, Cipher, Type string
	Envelope           []byte
}

func (s *Security) UnmarshalXML(d *xml.Decoder, start xml.StartElement) error {
	for _, a := range start.Attr {
		switch a.Name.Local {
		case "name":
			s.Name = a.Value
		case "cipher":
			s.Cipher = a.Value
		case "type":
			s.Type = a.Value
		}
	}
	s.Envelope = nil
	have := false
	for {
		tok, err := d.Token()
		if err != nil {
			return err
		}
		if _, ok := tok.(xml.EndElement); ok {
			return nil
		}
		child, ok := tok.(xml.StartElement)
		if !ok {
			continue
		}
		if have {
			if err := d.Skip(); err != nil {
				return err
			}
			continue
		}
		have = true
		var buf bytes.Buffer
		enc := xml.NewEncoder(&buf)
		if err := copyElement(enc, d, child); err != nil {
			return err
		}
		if err := enc.Flush(); err != nil {
			return err
		}
		s.Envelope = buf.Bytes()
	}
}

func (s Security) MarshalXML(e *xml.Encoder, start xml.StartElement) error {
	start.Attr = []xml.Attr{
		{Name: xml.Name{Local: "name"}, Value: s.Name},
		{Name: xml.Name{Local: "cipher"}, Value: s.Cipher},
		{Name: xml.Name{Local: "type"}, Value: s.Type},
	}
	if err := e.EncodeToken(start); err != nil {
		return err
	}
	if s.Envelope != nil {
		d := xml.NewDecoder(bytes.NewReader(s.Envelope))
		tok, err := d.Token()
		if err != nil {
			return err
		}
		child, ok := tok.(xml.StartElement)
		if !ok {
			return errors.New("jingle: security envelope is not an element")
		}
		if err := copyElement(e, d, child); err != nil {
			return err
		}
	}
	return e.EncodeToken(start.End())
}

func copyElement(enc *xml.Encoder, d *xml.Decoder, start xml.StartElement) error {
	var spaces []string
	tok := xml.Token(start)
	for {
		switch t := tok.(type) {
		case xml.StartElement:
			t.Attr = slices.DeleteFunc(slices.Clone(t.Attr), func(a xml.Attr) bool {
				return a.Name.Space == "xmlns" || a.Name.Space == "" && a.Name.Local == "xmlns"
			})
			if t.Name.Space == "" && len(spaces) > 0 && spaces[len(spaces)-1] != "" {
				t.Attr = append(t.Attr, xml.Attr{Name: xml.Name{Local: "xmlns"}})
			}
			spaces = append(spaces, t.Name.Space)
			tok = t
		case xml.EndElement:
			spaces = spaces[:len(spaces)-1]
		}
		if err := enc.EncodeToken(tok); err != nil {
			return err
		}
		if len(spaces) == 0 {
			return nil
		}
		var err error
		if tok, err = d.Token(); err != nil {
			return err
		}
	}
}

type RTPDescription struct {
	Media            string         `xml:"media,attr"`
	PayloadTypes     []PayloadType  `xml:"urn:xmpp:jingle:apps:rtp:1 payload-type"`
	Bandwidth        *Bandwidth     `xml:"urn:xmpp:jingle:apps:rtp:1 bandwidth"`
	Feedback         []RTCPFeedback `xml:"urn:xmpp:jingle:apps:rtp:rtcp-fb:0 rtcp-fb"`
	TrrInt           *TrrInt        `xml:"urn:xmpp:jingle:apps:rtp:rtcp-fb:0 rtcp-fb-trr-int"`
	HdrExts          []HdrExt       `xml:"urn:xmpp:jingle:apps:rtp:rtp-hdrext:0 rtp-hdrext"`
	ExtmapAllowMixed *struct{}      `xml:"urn:xmpp:jingle:apps:rtp:rtp-hdrext:0 extmap-allow-mixed"`
	SourceGroups     []SourceGroup  `xml:"urn:xmpp:jingle:apps:rtp:ssma:0 ssrc-group"`
	Sources          []Source       `xml:"urn:xmpp:jingle:apps:rtp:ssma:0 source"`
	RTCPMux          *struct{}      `xml:"urn:xmpp:jingle:apps:rtp:1 rtcp-mux"`
}

type PayloadType struct {
	ID         uint8          `xml:"id,attr"`
	Name       string         `xml:"name,attr,omitempty"`
	Clockrate  uint32         `xml:"clockrate,attr,omitempty"`
	Channels   uint8          `xml:"channels,attr,omitempty"`
	Parameters []Parameter    `xml:"urn:xmpp:jingle:apps:rtp:1 parameter"`
	Feedback   []RTCPFeedback `xml:"urn:xmpp:jingle:apps:rtp:rtcp-fb:0 rtcp-fb"`
	TrrInt     *TrrInt        `xml:"urn:xmpp:jingle:apps:rtp:rtcp-fb:0 rtcp-fb-trr-int"`
}

type Parameter struct {
	Name  string `xml:"name,attr"`
	Value string `xml:"value,attr"`
}

type Bandwidth struct {
	Type  string `xml:"type,attr"`
	Value string `xml:",chardata"`
}

type RTCPFeedback struct {
	Type    string `xml:"type,attr"`
	Subtype string `xml:"subtype,attr,omitempty"`
}

type TrrInt struct {
	Value uint32 `xml:"value,attr"`
}

type HdrExt struct {
	ID      uint16  `xml:"id,attr"`
	URI     string  `xml:"uri,attr"`
	Senders Senders `xml:"senders,attr,omitempty"`
}

type Source struct {
	SSRC       uint32            `xml:"ssrc,attr"`
	Parameters []SourceParameter `xml:"urn:xmpp:jingle:apps:rtp:ssma:0 parameter"`
}

type SourceParameter struct {
	Name  string `xml:"name,attr"`
	Value string `xml:"value,attr,omitempty"`
}

type SourceGroup struct {
	Semantics string      `xml:"semantics,attr"`
	Sources   []SourceRef `xml:"urn:xmpp:jingle:apps:rtp:ssma:0 source"`
}

type SourceRef struct {
	SSRC uint32 `xml:"ssrc,attr"`
}

type ICEUDPTransport struct {
	Ufrag       string       `xml:"ufrag,attr,omitempty"`
	Pwd         string       `xml:"pwd,attr,omitempty"`
	Candidates  []Candidate  `xml:"urn:xmpp:jingle:transports:ice-udp:1 candidate"`
	Fingerprint *Fingerprint `xml:"urn:xmpp:jingle:apps:dtls:0 fingerprint"`
}

type Candidate struct {
	Component  uint8  `xml:"component,attr"`
	Foundation string `xml:"foundation,attr"`
	Generation uint8  `xml:"generation,attr"`
	ID         string `xml:"id,attr"`
	IP         string `xml:"ip,attr"`
	Port       uint16 `xml:"port,attr"`
	Priority   uint32 `xml:"priority,attr"`
	Protocol   string `xml:"protocol,attr"`
	RelAddr    string `xml:"rel-addr,attr,omitempty"`
	RelPort    uint16 `xml:"rel-port,attr,omitempty"`
	Type       string `xml:"type,attr"`
	Ufrag      string `xml:"-"`
}

type Fingerprint struct {
	Hash  string `xml:"hash,attr"`
	Setup string `xml:"setup,attr,omitempty"`
	Value string `xml:",chardata"`
}

func (f *Fingerprint) UnmarshalXML(d *xml.Decoder, start xml.StartElement) error {
	type plain Fingerprint
	if err := d.DecodeElement((*plain)(f), &start); err != nil {
		return err
	}
	f.Value = strings.TrimSpace(f.Value)
	return nil
}

type Group struct {
	Semantics string         `xml:"semantics,attr"`
	Contents  []GroupContent `xml:"urn:xmpp:jingle:apps:grouping:0 content"`
}

type GroupContent struct {
	Name string `xml:"name,attr"`
}

func discard(log *slog.Logger) *slog.Logger {
	if log == nil {
		return slog.New(slog.DiscardHandler)
	}
	return log
}
