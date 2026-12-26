// Copyright 2019 The Mellium Contributors.
// Use of this source code is governed by the BSD 2-clause
// license that can be found in the LICENSE file.

package stream

import (
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"io"

	"mellium.im/xmlstream"

	"github.com/confund0/siproxygo-lib/internal/xmpp/stream"
)

var (
	ErrUnknownStreamElement = fmt.Errorf("xmpp: unknown stream level element: %w", stream.UnsupportedStanzaType)
	ErrUnexpectedRestart    = fmt.Errorf("xmpp: unexpected stream restart: %w", stream.BadFormat)

	ErrPeer = errors.New("xmpp: stream error from peer")
)

func isWhitespace(b xml.CharData) bool {
	return len(bytes.TrimLeft(b, " \t\r\n")) == 0
}

type reader struct {
	r           xml.TokenReader
	depth       uint64
	negotiating bool
	ws          bool
}

func (r *reader) Token() (xml.Token, error) {
	tok, err := r.r.Token()
	if err != nil {
		return nil, err
	}

	switch t := tok.(type) {
	case xml.CharData:
		if r.depth == 0 {
			if !isWhitespace(t) {

				return t, fmt.Errorf("xmpp: unexpected stream-level chardata: %w", stream.BadFormat)
			}
		}
	case xml.StartElement:
		r.depth++
		if r.ws && t.Name.Space == wsNamespace && !r.negotiating {
			return nil, ErrUnexpectedRestart
		}

		if t.Name.Space != stream.NS || r.depth > 1 {
			return tok, err
		}

		switch t.Name.Local {
		case "error":
			e := stream.Error{}

			err = xml.NewTokenDecoder(xmlstream.MultiReader(xmlstream.Token(t), r.r)).Decode(&e)
			if err != nil {
				return nil, err
			}
			return nil, fmt.Errorf("%w: %w", ErrPeer, e)
		case "stream":

			if r.negotiating {
				return t, err
			}
			return nil, ErrUnexpectedRestart
		case "features":

			return tok, err
		default:
			return nil, ErrUnknownStreamElement
		}
	case xml.EndElement:
		nested := r.depth > 1
		r.depth--
		if t.Name.Space != stream.NS || nested {
			return tok, err
		}

		if t.Name.Local == "stream" {
			return nil, io.EOF
		}

		if t.Name.Local == "features" {
			return tok, err
		}

		return nil, stream.BadFormat
	case xml.ProcInst:
		return nil, fmt.Errorf("disallowed XML proc inst encountered: %w", stream.RestrictedXML)
	case xml.Comment:
		return nil, fmt.Errorf("disallowed XML comment encountered: %w", stream.RestrictedXML)
	case xml.Directive:
		return nil, fmt.Errorf("disallowed XML directive encountered: %w", stream.RestrictedXML)
	}
	return tok, err
}

func Reader(r xml.TokenReader, ws bool) xml.TokenReader {
	return &reader{r: r, ws: ws}
}

func negotiateReader(r xml.TokenReader, ws bool) xml.TokenReader {
	return &reader{r: r, negotiating: true, ws: ws}
}
