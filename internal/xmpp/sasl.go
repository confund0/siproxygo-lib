// Copyright 2016 The Mellium Contributors.
// Use of this source code is governed by the BSD 2-clause
// license that can be found in the LICENSE file.

package xmpp

import (
	"context"
	"encoding/base64"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/confund0/siproxygo-lib/internal/xmpp/internal/decl"
	"github.com/confund0/siproxygo-lib/internal/xmpp/internal/ns"
	"github.com/confund0/siproxygo-lib/internal/xmpp/internal/saslerr"
	"mellium.im/sasl"
	"mellium.im/xmlstream"
)

var ErrNoMechanisms = errors.New(`xmpp: no matching SASL mechanisms found`)

var (
	errUnexpectedPayload = errors.New(`xmpp: unexpected payload encountered during auth`)
	errTerminated        = errors.New(`xmpp: the remote entity terminated authentication`)
)

type SASLError = saslerr.Error

const NSSASL = ns.SASL

func SASL(identity, password string, mechanisms ...sasl.Mechanism) StreamFeature {
	return newSASL(identity, password, nil, mechanisms...)
}

func SASLServer(permissions func(*sasl.Negotiator) bool, mechanisms ...sasl.Mechanism) StreamFeature {
	return newSASL("", "", permissions, mechanisms...)
}

func newSASL(identity, password string, permissions func(*sasl.Negotiator) bool, mechanisms ...sasl.Mechanism) StreamFeature {
	if len(mechanisms) == 0 {
		panic("xmpp: must specify at least one SASL mechanism")
	}
	return StreamFeature{
		Name:       xml.Name{Space: ns.SASL, Local: "mechanisms"},
		Necessary:  Secure,
		Prohibited: Authn,
		List: func(ctx context.Context, e xmlstream.TokenWriter, start xml.StartElement) (bool, error) {
			err := e.EncodeToken(start)
			if err != nil {
				return true, err
			}

			startMechanism := xml.StartElement{Name: xml.Name{Space: "", Local: "mechanism"}}
			for _, m := range mechanisms {
				select {
				case <-ctx.Done():
					return true, ctx.Err()
				default:
				}

				if err = e.EncodeToken(startMechanism); err != nil {
					return true, err
				}
				if err = e.EncodeToken(xml.CharData(m.Name)); err != nil {
					return true, err
				}
				if err = e.EncodeToken(startMechanism.End()); err != nil {
					return true, err
				}
			}
			return true, e.EncodeToken(start.End())
		},
		Parse: func(ctx context.Context, d *xml.Decoder, start *xml.StartElement) (bool, interface{}, error) {
			parsed := struct {
				XMLName xml.Name `xml:"urn:ietf:params:xml:ns:xmpp-sasl mechanisms"`
				List    []string `xml:"urn:ietf:params:xml:ns:xmpp-sasl mechanism"`
			}{}
			err := d.DecodeElement(&parsed, start)
			return true, parsed.List, err
		},
		Negotiate: func(ctx context.Context, session *Session, data interface{}) (SessionState, io.ReadWriter, error) {
			if (session.State() & Received) == Received {
				return negotiateServer(ctx, identity, password, permissions, session, data, mechanisms...)
			}

			return negotiateClient(ctx, identity, password, session, data, mechanisms...)
		},
	}
}

func negotiateServer(ctx context.Context, identity, password string, permissions func(*sasl.Negotiator) bool, session *Session, data interface{}, mechanisms ...sasl.Mechanism) (SessionState, io.ReadWriter, error) {
	w := session.TokenWriter()

	defer w.Close()
	r := session.TokenReader()

	defer r.Close()
	d := xml.NewTokenDecoder(r)

	var (
		selected sasl.Mechanism
		server   *sasl.Negotiator
		resp     []byte
	)
	for more := true; more; {
		tok, err := d.Token()
		if err != nil {
			return 0, nil, err
		}
		start, ok := tok.(xml.StartElement)
		if !ok {
			return 0, nil, errUnexpectedPayload
		}
		fail, ok, err := decodeIfSASLErr(d, start)
		switch {
		case err != nil:
			return 0, nil, err
		case ok:
			return 0, nil, fail
		}
		selection := struct {
			XMLName xml.Name
			Name    string `xml:"mechanism,attr"`
			Payload []byte `xml:",chardata"`
		}{}
		err = d.DecodeElement(&selection, &start)
		if err != nil {
			return 0, nil, err
		}

		switch selection.XMLName {
		case xml.Name{Space: ns.SASL, Local: "auth"}:
			selected = sasl.Mechanism{}
			for _, m := range mechanisms {
				if selection.Name == m.Name {
					selected = m
					break
				}
			}

			if selected.Name == "" {
				err = sendSASLError(w, saslerr.Error{
					Condition: saslerr.ConditionInvalidMechanism,
				})
				if err != nil {
					return 0, nil, err
				}
				return 0, nil, ErrNoMechanisms
			}

			opts := []sasl.Option{
				sasl.Credentials(func() ([]byte, []byte, []byte) {
					return []byte(session.LocalAddr().Localpart()), []byte(password), []byte(identity)
				}),
			}

			if connState := session.ConnectionState(); connState.Version != 0 {
				opts = append(opts, sasl.TLSState(connState))
			}

			server = sasl.NewServer(selected, permissions, opts...)
		case xml.Name{Space: ns.SASL, Local: "abort"}:
			err = sendSASLError(w, saslerr.Error{
				Condition: saslerr.ConditionAborted,
			})
			if err != nil {
				return 0, nil, err
			}
			return 0, nil, errTerminated
		case xml.Name{Space: ns.SASL, Local: "response"}:

			if server == nil || selected.Name == "" {
				err = sendSASLError(w, saslerr.Error{
					Condition: saslerr.ConditionMalformedRequest,
				})
				if err != nil {
					return 0, nil, err
				}
				return 0, nil, errUnexpectedPayload
			}
		default:
			err = sendSASLError(w, saslerr.Error{
				Condition: saslerr.ConditionMalformedRequest,
			})
			if err != nil {
				return 0, nil, err
			}
			return 0, nil, errUnexpectedPayload
		}

		l := base64.StdEncoding.DecodedLen(len(selection.Payload))
		var decodedData []byte
		if l > 1 {
			decodedData = make([]byte, l)
			n, err := base64.StdEncoding.Decode(decodedData, selection.Payload)
			if err != nil {
				return 0, nil, err
			}
			decodedData = decodedData[:n]
		}
		more, resp, err = server.Step(decodedData)
		switch err {
		case nil:
		case sasl.ErrAuthn:
			e := sendSASLError(w, saslerr.Error{
				Condition: saslerr.ConditionNotAuthorized,
			})
			if e != nil {
				err = e
			}
			return 0, nil, err
		default:
			return 0, nil, err
		}

		if more {
			var encodedResp []byte
			if len(resp) == 0 {
				encodedResp = []byte{'='}
			} else {
				encodedResp = make([]byte, base64.StdEncoding.EncodedLen(len(resp)))
				base64.StdEncoding.Encode(encodedResp, resp)
			}

			_, err = xmlstream.Copy(w, xmlstream.Wrap(
				xmlstream.Token(xml.CharData(encodedResp)),
				xml.StartElement{
					Name: xml.Name{Space: ns.SASL, Local: "challenge"},
				},
			))
			if err != nil {
				return 0, nil, err
			}
			err = w.Flush()
			if err != nil {
				return 0, nil, err
			}
		}
	}

	var encodedResp []byte
	if len(resp) >= 0 {
		encodedResp = make([]byte, base64.StdEncoding.EncodedLen(len(resp)))
		base64.StdEncoding.Encode(encodedResp, resp)
		_, err := xmlstream.Copy(w, xmlstream.Wrap(
			xmlstream.Token(xml.CharData(encodedResp)),
			xml.StartElement{
				Name: xml.Name{Space: ns.SASL, Local: "success"},
			},
		))
		if err != nil {
			return 0, nil, err
		}
		return Authn, session.Conn(), nil
	}

	_, err := xmlstream.Copy(w, xmlstream.Wrap(
		nil,
		xml.StartElement{
			Name: xml.Name{Space: ns.SASL, Local: "success"},
		},
	))
	if err != nil {
		return 0, nil, err
	}
	return Authn, session.Conn(), nil
}

func negotiateClient(ctx context.Context, identity, password string, session *Session, data interface{}, mechanisms ...sasl.Mechanism) (SessionState, io.ReadWriter, error) {
	var mask SessionState
	w := session.TokenWriter()

	defer w.Close()

	var selected sasl.Mechanism

selectmechanism:
	for _, m := range mechanisms {
		for _, name := range data.([]string) {
			if name == m.Name {
				selected = m
				break selectmechanism
			}
		}
	}

	if selected.Name == "" {
		return mask, nil, fmt.Errorf("%w (offered: %s)", ErrNoMechanisms, strings.Join(data.([]string), " "))
	}

	opts := []sasl.Option{
		sasl.Credentials(func() ([]byte, []byte, []byte) {
			return []byte(session.LocalAddr().Localpart()), []byte(password), []byte(identity)
		}),
		sasl.RemoteMechanisms(data.([]string)...),
	}

	if connState := session.ConnectionState(); connState.Version != 0 {
		opts = append(opts, sasl.TLSState(connState))
	}

	client := sasl.NewClient(selected, opts...)
	more, resp, err := client.Step(nil)
	if err != nil {
		return mask, nil, err
	}

	var encodedResp []byte
	if len(resp) == 0 {
		encodedResp = []byte{'='}
	} else {
		encodedResp = make([]byte, base64.StdEncoding.EncodedLen(len(resp)))
		base64.StdEncoding.Encode(encodedResp, resp)
	}

	_, err = xmlstream.Copy(w, xmlstream.Wrap(
		xmlstream.Token(xml.CharData(encodedResp)),
		xml.StartElement{
			Name: xml.Name{Space: ns.SASL, Local: "auth"},
			Attr: []xml.Attr{{
				Name:  xml.Name{Local: "mechanism"},
				Value: selected.Name,
			}},
		},
	))
	if err != nil {
		return mask, nil, err
	}
	err = w.Flush()
	if err != nil {
		return mask, nil, err
	}

	r := session.TokenReader()
	defer r.Close()
	d := xml.NewTokenDecoder(r)

	success := false
	for more {
		select {
		case <-ctx.Done():
			return mask, nil, ctx.Err()
		default:
		}
		tok, err := decl.TrimLeftSpace(d).Token()
		if err != nil {
			return mask, nil, err
		}
		var challenge []byte
		if t, ok := tok.(xml.StartElement); ok {
			challenge, success, err = decodeSASLChallenge(d, t, true)
			if err != nil {
				return mask, nil, err
			}
		} else {
			return mask, nil, errUnexpectedPayload
		}
		if more, resp, err = client.Step(challenge); err != nil {
			return mask, nil, err
		}
		if success {
			if more {

				return mask, nil, errUnexpectedPayload
			}

			break
		}

		var encodedResp []byte
		if len(resp) == 0 {
			encodedResp = []byte{'='}
		} else {
			encodedResp = make([]byte, base64.StdEncoding.EncodedLen(len(resp)))
			base64.StdEncoding.Encode(encodedResp, resp)
		}

		_, err = xmlstream.Copy(w, xmlstream.Wrap(
			xmlstream.Token(xml.CharData(encodedResp)),
			xml.StartElement{
				Name: xml.Name{Space: ns.SASL, Local: "response"},
			},
		))
		if err != nil {
			return mask, nil, err
		}
		err = w.Flush()
		if err != nil {
			return mask, nil, err
		}
	}

	if !success {
		tok, err := decl.TrimLeftSpace(d).Token()
		if err != nil {
			return mask, nil, err
		}
		t, ok := tok.(xml.StartElement)
		if !ok {
			return mask, nil, errUnexpectedPayload
		}
		_, _, err = decodeSASLChallenge(d, t, false)
		if err != nil {
			return mask, nil, err
		}
	}
	return Authn, session.Conn(), nil
}

func decodeSASLChallenge(d *xml.Decoder, start xml.StartElement, allowChallenge bool) (challenge []byte, success bool, err error) {
	switch start.Name {
	case xml.Name{Space: ns.SASL, Local: "challenge"}, xml.Name{Space: ns.SASL, Local: "success"}:
		if !allowChallenge && start.Name.Local == "challenge" {
			return nil, false, errUnexpectedPayload
		}
		challenge := struct {
			Data []byte `xml:",chardata"`
		}{}
		if err = d.DecodeElement(&challenge, &start); err != nil {
			return nil, false, err
		}

		decodedChallenge := make([]byte, base64.StdEncoding.DecodedLen(len(challenge.Data)))
		n, err := base64.StdEncoding.Decode(decodedChallenge, challenge.Data)
		if err != nil {
			return nil, false, err
		}
		decodedChallenge = decodedChallenge[:n]

		return decodedChallenge, start.Name.Local == "success", nil
	case xml.Name{Space: ns.SASL, Local: "failure"}:
		fail := saslerr.Error{}
		if err = d.DecodeElement(&fail, &start); err != nil {
			return nil, false, err
		}
		return nil, false, fail
	default:
		return nil, false, errUnexpectedPayload
	}
}

func sendSASLError(w xmlstream.TokenWriteFlusher, fail saslerr.Error) error {
	_, err := xmlstream.Copy(w, fail.TokenReader())
	if err != nil {
		return err
	}
	return w.Flush()
}

func decodeIfSASLErr(d *xml.Decoder, start xml.StartElement) (saslerr.Error, bool, error) {
	if start.Name.Local != "failure" || start.Name.Space != ns.SASL {
		return saslerr.Error{}, false, nil
	}

	fail := saslerr.Error{}
	return fail, true, d.DecodeElement(&fail, &start)
}
