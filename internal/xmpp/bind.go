// Copyright 2016 The Mellium Contributors.
// Use of this source code is governed by the BSD 2-clause
// license that can be found in the LICENSE file.

package xmpp

import (
	"context"
	"encoding/xml"
	"fmt"
	"io"

	"github.com/confund0/siproxygo-lib/internal/xmpp/internal/attr"
	"github.com/confund0/siproxygo-lib/internal/xmpp/internal/decl"
	"github.com/confund0/siproxygo-lib/internal/xmpp/internal/ns"
	"github.com/confund0/siproxygo-lib/internal/xmpp/jid"
	"github.com/confund0/siproxygo-lib/internal/xmpp/stanza"
	"github.com/confund0/siproxygo-lib/internal/xmpp/stream"
	"mellium.im/xmlstream"
)

func BindResource() StreamFeature {
	return bind(nil)
}

func BindCustom(server func(jid.JID, string) (jid.JID, error)) StreamFeature {
	return bind(server)
}

type bindIQ struct {
	stanza.IQ

	Bind bindPayload   `xml:"urn:ietf:params:xml:ns:xmpp-bind bind,omitempty"`
	Err  *stanza.Error `xml:"error,omitempty"`
}

func (biq *bindIQ) TokenReader() xml.TokenReader {
	if biq.Err != nil {
		return biq.Wrap(xmlstream.Wrap(biq.Err.TokenReader(),
			xml.StartElement{Name: xml.Name{Local: "bind", Space: ns.Bind}},
		))
	}

	return biq.Wrap(xmlstream.Wrap(biq.Bind.TokenReader(),
		xml.StartElement{Name: xml.Name{Local: "bind", Space: ns.Bind}},
	))
}

func (biq *bindIQ) WriteXML(w xmlstream.TokenWriter) (n int, err error) {
	return xmlstream.Copy(w, biq.TokenReader())
}

type bindPayload struct {
	Resource string  `xml:"resource,omitempty"`
	JID      jid.JID `xml:"jid,omitempty"`
}

func (bp bindPayload) TokenReader() xml.TokenReader {
	if bp.Resource != "" {
		return xmlstream.Wrap(
			xmlstream.Token(xml.CharData(bp.Resource)),
			xml.StartElement{Name: xml.Name{Local: "resource"}},
		)
	}

	if bp.JID.String() != "" {
		return xmlstream.Wrap(
			xmlstream.ReaderFunc(func() (xml.Token, error) {
				return xml.CharData(bp.JID.String()), io.EOF
			}),
			xml.StartElement{Name: xml.Name{Local: "jid"}},
		)
	}

	return nil
}

func bind(server func(jid.JID, string) (jid.JID, error)) StreamFeature {
	return StreamFeature{
		Name:       xml.Name{Space: ns.Bind, Local: "bind"},
		Necessary:  Authn,
		Prohibited: Ready,
		List: func(ctx context.Context, e xmlstream.TokenWriter, start xml.StartElement) (bool, error) {
			err := e.EncodeToken(start)
			if err != nil {
				return true, err
			}
			err = e.EncodeToken(start.End())
			return true, err
		},
		Parse: func(ctx context.Context, d *xml.Decoder, start *xml.StartElement) (bool, interface{}, error) {
			parsed := struct {
				XMLName xml.Name `xml:"urn:ietf:params:xml:ns:xmpp-bind bind"`
			}{}
			return true, nil, d.DecodeElement(&parsed, start)
		},
		Negotiate: func(ctx context.Context, session *Session, data interface{}) (SessionState, io.ReadWriter, error) {
			var mask SessionState
			r := session.TokenReader()
			defer r.Close()
			d := xml.NewTokenDecoder(r)
			w := session.TokenWriter()
			defer w.Close()

			state := session.State()

			if (state & Received) == Received {
				tok, err := d.Token()
				if err != nil {
					return mask, nil, err
				}
				start, ok := tok.(xml.StartElement)
				if !ok {
					return mask, nil, fmt.Errorf("xmpp: bind expected IQ start but got %T", tok)
				}

				iqNamespace := stanza.NSClient
				if state&S2S == S2S {
					iqNamespace = stanza.NSServer
				}

				resReq := bindIQ{}
				switch start.Name {
				case xml.Name{Space: iqNamespace, Local: "iq"}:
					if err = d.DecodeElement(&resReq, &start); err != nil {
						return mask, nil, err
					}
				default:
					return mask, nil, fmt.Errorf("xmpp: bind expected IQ start but got %v", start.Name)
				}

				_, iqid := attr.Get(start.Attr, "id")

				var j jid.JID
				if server != nil {
					j, err = server(session.RemoteAddr(), resReq.Bind.Resource)
				} else {
					j, err = session.RemoteAddr().WithResource(attr.RandomID())
				}
				stanzaErr, ok := err.(stanza.Error)
				if err != nil && !ok {
					return mask, nil, err
				}

				resp := bindIQ{
					IQ: stanza.IQ{
						XMLName: xml.Name{Space: iqNamespace, Local: "iq"},
						ID:      iqid,
						From:    resReq.IQ.To,
						To:      resReq.IQ.From,
						Type:    stanza.ResultIQ,
					},
				}

				if ok {

					resp.Err = &stanzaErr
				} else {
					resp.Bind = bindPayload{JID: j}
				}

				_, err = resp.WriteXML(w)
				if err != nil {
					return mask, nil, err
				}
				return Ready, nil, w.Flush()
			}

			reqID := attr.RandomID()
			req := &bindIQ{
				IQ: stanza.IQ{
					XMLName: xml.Name{Space: stanza.NSClient, Local: "iq"},
					ID:      reqID,
					Type:    stanza.SetIQ,
				},
				Bind: bindPayload{
					Resource: session.LocalAddr().Resourcepart(),
				},
			}
			_, err := req.WriteXML(w)
			if err != nil {
				return mask, nil, err
			}
			if err = w.Flush(); err != nil {
				return mask, nil, err
			}

			tok, err := decl.TrimLeftSpace(d).Token()
			if err != nil {
				return mask, nil, err
			}
			start, ok := tok.(xml.StartElement)
			if !ok {
				return mask, nil, fmt.Errorf("xmpp: bind: response is not a start element: %w", stream.BadFormat)
			}
			resp := bindIQ{}
			switch start.Name {
			case xml.Name{Space: stanza.NSClient, Local: "iq"}:
				if err = d.DecodeElement(&resp, &start); err != nil {
					return mask, nil, err
				}
			default:
				return mask, nil, fmt.Errorf("xmpp: bind: response is not an IQ: %w", stream.BadFormat)
			}

			switch {
			case resp.ID != reqID:
				return mask, nil, fmt.Errorf("xmpp: bind: response id does not match: %w", stream.UndefinedCondition)
			case resp.Type == stanza.ResultIQ:

				j := resp.Bind.JID
				if j.Resourcepart() == "" || !j.Domain().Equal(session.LocalAddr().Domain()) {
					return mask, nil, fmt.Errorf("xmpp: bind: bad jid %q: %w", j, stream.UndefinedCondition)
				}
				session.UpdateAddr(j)
			case resp.Type == stanza.ErrorIQ:

				if resp.Err == nil {
					return mask, nil, fmt.Errorf("xmpp: bind: error IQ: %w", stanza.Error{Condition: stanza.UndefinedCondition})
				}
				return mask, nil, fmt.Errorf("xmpp: bind: error IQ: %w", *resp.Err)
			default:
				return mask, nil, fmt.Errorf("xmpp: bind: wrong IQ type %q: %w", resp.Type, stanza.Error{Condition: stanza.BadRequest})
			}
			return Ready, nil, nil
		},
	}
}
