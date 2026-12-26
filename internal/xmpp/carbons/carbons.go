// Copyright 2021 The Mellium Contributors.
// Use of this source code is governed by the BSD 2-clause
// license that can be found in the LICENSE file.

//go:generate go run ../internal/genfeature -receiver "h Handler"

package carbons

import (
	"context"
	"encoding/xml"
	"fmt"

	"github.com/confund0/siproxygo-lib/internal/xmpp"
	"github.com/confund0/siproxygo-lib/internal/xmpp/delay"
	"github.com/confund0/siproxygo-lib/internal/xmpp/forward"
	"github.com/confund0/siproxygo-lib/internal/xmpp/stanza"
	"mellium.im/xmlstream"
)

const (
	NS      = `urn:xmpp:carbons:2`
	NSRules = `urn:xmpp:carbons:rules:0`
)

func Enable(ctx context.Context, s *xmpp.Session) error {
	return EnableIQ(ctx, s, stanza.IQ{})
}

func EnableIQ(ctx context.Context, s *xmpp.Session, iq stanza.IQ) error {
	iq.Type = stanza.SetIQ
	v := struct {
		XMLName xml.Name
	}{}
	err := s.UnmarshalIQ(ctx, iq.Wrap(xmlstream.Wrap(
		nil,
		xml.StartElement{Name: xml.Name{Space: NS, Local: "enable"}},
	)), &v)
	return err
}

func Disable(ctx context.Context, s *xmpp.Session) error {
	return DisableIQ(ctx, s, stanza.IQ{})
}

func DisableIQ(ctx context.Context, s *xmpp.Session, iq stanza.IQ) error {
	iq.Type = stanza.SetIQ
	v := struct {
		XMLName xml.Name
	}{}
	err := s.UnmarshalIQ(ctx, iq.Wrap(xmlstream.Wrap(
		nil,
		xml.StartElement{Name: xml.Name{Space: NS, Local: "disable"}},
	)), &v)
	return err
}

func WrapReceived(delay delay.Delay, r xml.TokenReader) xml.TokenReader {
	return xmlstream.Wrap(
		forward.Forwarded{
			Delay: delay,
		}.Wrap(r),
		xml.StartElement{Name: xml.Name{Space: NS, Local: "received"}},
	)
}

func WrapSent(delay delay.Delay, r xml.TokenReader) xml.TokenReader {
	return xmlstream.Wrap(
		forward.Forwarded{
			Delay: delay,
		}.Wrap(r),
		xml.StartElement{Name: xml.Name{Space: NS, Local: "sent"}},
	)
}

func Unwrap(del *delay.Delay, r xml.TokenReader) (xml.TokenReader, xml.StartElement, error) {
	token, err := r.Token()
	if err != nil {
		return nil, xml.StartElement{}, err
	}

	se, ok := token.(xml.StartElement)
	if !ok {
		return nil, se, fmt.Errorf("expected a startElement, found %T", token)
	}
	if se.Name.Local != "sent" && se.Name.Local != "received" || se.Name.Space != NS {
		return nil, se, fmt.Errorf("unexpected name for the sent/received element: %+v", se.Name)
	}

	out, err := forward.Unwrap(del, xmlstream.Inner(r))
	return out, se, err
}

func Private(r xml.TokenReader) xml.TokenReader {
	return xmlstream.InsertFunc(
		func(start xml.StartElement, level uint64, w xmlstream.TokenWriter) error {
			if level == 1 &&
				start.Name.Local == "message" &&
				(start.Name.Space == stanza.NSClient || start.Name.Space == stanza.NSServer) {
				_, err := xmlstream.Copy(w, xmlstream.MultiReader(
					xmlstream.Wrap(nil, xml.StartElement{
						Name: xml.Name{Space: NS, Local: "private"},
					}),
					xmlstream.Wrap(nil, xml.StartElement{
						Name: xml.Name{Space: "urn:xmpp:hints", Local: "no-copy"},
					}),
				))
				return err
			}
			return nil
		},
	)(r)
}
