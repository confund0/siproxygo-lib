// Copyright 2020 The Mellium Contributors.
// Use of this source code is governed by the BSD 2-clause
// license that can be found in the LICENSE file.

package s2s

import (
	"context"
	"encoding/xml"
	"io"

	"github.com/confund0/siproxygo-lib/internal/xmpp"
	"mellium.im/xmlstream"
)

const (
	NSBidi = "urn:xmpp:bidi"

	NSBidiFeature = "urn:xmpp:features:bidi"
)

func Bidi() xmpp.StreamFeature {
	return xmpp.StreamFeature{
		Name:       xml.Name{Space: NSBidiFeature, Local: "bidi"},
		Necessary:  xmpp.Secure,
		Prohibited: xmpp.Authn,
		List: func(ctx context.Context, e xmlstream.TokenWriter, start xml.StartElement) (bool, error) {
			if err := e.EncodeToken(start); err != nil {
				return false, err
			}
			return false, e.EncodeToken(start.End())
		},
		Parse: func(ctx context.Context, d *xml.Decoder, start *xml.StartElement) (bool, interface{}, error) {
			parsed := struct {
				XMLName xml.Name `xml:"urn:xmpp:features:bidi bidi"`
			}{}
			return false, nil, d.DecodeElement(&parsed, start)
		},
		Negotiate: func(ctx context.Context, session *xmpp.Session, data interface{}) (xmpp.SessionState, io.ReadWriter, error) {
			if (session.State() & xmpp.Received) == xmpp.Received {

				return 0, nil, nil
			}

			w := session.TokenWriter()
			defer w.Close()

			start := xml.StartElement{
				Name: xml.Name{Space: NSBidi, Local: "bidi"},
			}
			err := w.EncodeToken(start)
			if err != nil {
				return 0, nil, err
			}
			return 0, nil, w.EncodeToken(start.End())
		},
	}
}
