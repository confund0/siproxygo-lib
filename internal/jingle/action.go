// SPDX-License-Identifier: AGPL-3.0-only

package jingle

import (
	"bytes"
	"encoding/xml"
	"fmt"
	"slices"
)

const (
	NSJMI     = "urn:xmpp:jingle-message:0"
	NSErrors  = "urn:xmpp:jingle:errors:1"
	NSRTPInfo = "urn:xmpp:jingle:apps:rtp:info:1"
	NSAudio   = "urn:xmpp:jingle:apps:rtp:audio"
	NSVideo   = "urn:xmpp:jingle:apps:rtp:video"
	NSRFC5576 = "urn:ietf:rfc:5576"
)

const (
	ActionContentAccept    = "content-accept"
	ActionContentAdd       = "content-add"
	ActionContentModify    = "content-modify"
	ActionContentReject    = "content-reject"
	ActionContentRemove    = "content-remove"
	ActionDescriptionInfo  = "description-info"
	ActionSecurityInfo     = "security-info"
	ActionSessionAccept    = "session-accept"
	ActionSessionInfo      = "session-info"
	ActionSessionInitiate  = "session-initiate"
	ActionSessionTerminate = "session-terminate"
	ActionTransportAccept  = "transport-accept"
	ActionTransportInfo    = "transport-info"
	ActionTransportReject  = "transport-reject"
	ActionTransportReplace = "transport-replace"
)

var actions = []string{
	ActionContentAccept, ActionContentAdd, ActionContentModify, ActionContentReject,
	ActionContentRemove, ActionDescriptionInfo, ActionSecurityInfo, ActionSessionAccept,
	ActionSessionInfo, ActionSessionInitiate, ActionSessionTerminate, ActionTransportAccept,
	ActionTransportInfo, ActionTransportReject, ActionTransportReplace,
}

func ValidAction(a string) bool {
	return slices.Contains(actions, a)
}

var (
	CondOutOfOrder      = xml.Name{Space: NSErrors, Local: "out-of-order"}
	CondTieBreak        = xml.Name{Space: NSErrors, Local: "tie-break"}
	CondUnknownSession  = xml.Name{Space: NSErrors, Local: "unknown-session"}
	CondUnsupportedInfo = xml.Name{Space: NSErrors, Local: "unsupported-info"}
)

type Reason struct {
	Condition string
	Text      string
	SID       string
	Detail    xml.Name
}

var reasons = []string{
	"alternative-session", "busy", "cancel", "connectivity-error", "decline", "expired",
	"failed-application", "failed-transport", "general-error", "gone", "incompatible-parameters",
	"media-error", "security-error", "success", "timeout", "unsupported-applications",
	"unsupported-transports",
}

func ValidReason(c string) bool {
	return slices.Contains(reasons, c)
}

func (r Reason) MarshalXML(e *xml.Encoder, _ xml.StartElement) error {
	if !ValidReason(r.Condition) {
		return fmt.Errorf("jingle: bad reason condition %q", r.Condition)
	}
	start := xml.StartElement{Name: xml.Name{Space: NS, Local: "reason"}}
	toks := []xml.Token{start}
	cond := xml.StartElement{Name: xml.Name{Local: r.Condition}}
	toks = append(toks, cond)
	if r.SID != "" {
		sid := xml.StartElement{Name: xml.Name{Local: "sid"}}
		toks = append(toks, sid, xml.CharData(r.SID), sid.End())
	}
	toks = append(toks, cond.End())
	if r.Text != "" {
		text := xml.StartElement{Name: xml.Name{Local: "text"}}
		toks = append(toks, text, xml.CharData(r.Text), text.End())
	}
	if r.Detail.Local != "" {
		detail := xml.StartElement{Name: r.Detail}
		toks = append(toks, detail, detail.End())
	}
	toks = append(toks, start.End())
	for _, t := range toks {
		if err := e.EncodeToken(t); err != nil {
			return err
		}
	}
	return nil
}

func (r *Reason) UnmarshalXML(d *xml.Decoder, start xml.StartElement) error {
	var raw struct {
		Children []struct {
			XMLName xml.Name
			Text    string `xml:",chardata"`
			SID     string `xml:"urn:xmpp:jingle:1 sid"`
		} `xml:",any"`
	}
	if err := d.DecodeElement(&raw, &start); err != nil {
		return err
	}
	*r = Reason{}
	for _, ch := range raw.Children {
		switch {
		case ch.XMLName.Space != NS:

			if r.Detail.Local == "" {
				r.Detail = ch.XMLName
			}
		case ch.XMLName.Local == "text":
			r.Text = ch.Text
		case r.Condition == "":
			r.Condition = ch.XMLName.Local
			r.SID = ch.SID
		}
	}
	return nil
}

func (j *Jingle) TokenReader() xml.TokenReader {
	return marshalReader(j)
}

func marshalReader(v any) xml.TokenReader {
	b, err := xml.Marshal(v)
	if err != nil {
		return errReader{err}
	}
	return xml.NewDecoder(bytes.NewReader(b))
}

type errReader struct{ err error }

func (r errReader) Token() (xml.Token, error) { return nil, r.err }
