// Copyright 2019 The Mellium Contributors.
// Use of this source code is governed by the BSD 2-clause
// license that can be found in the LICENSE file.

package marshal

import (
	"bytes"
	"encoding/xml"

	"mellium.im/xmlstream"
)

func TokenReader(v interface{}) (xml.TokenReader, error) {

	if m, ok := v.(xmlstream.Marshaler); ok {
		return m.TokenReader(), nil
	}

	if r, ok := v.(xml.TokenReader); ok {
		return r, nil
	}

	return tokenDecoder(v)
}

func tokenDecoder(v interface{}) (*xml.Decoder, error) {

	if m, ok := v.(xmlstream.Marshaler); ok {
		return xml.NewTokenDecoder(m.TokenReader()), nil
	}

	if r, ok := v.(xml.TokenReader); ok {
		return xml.NewTokenDecoder(r), nil
	}

	var b bytes.Buffer
	err := xml.NewEncoder(&b).Encode(v)
	if err != nil {
		return nil, err
	}
	return xml.NewDecoder(&b), nil
}

type rawTokenReader struct {
	*xml.Decoder
}

func (r rawTokenReader) Token() (xml.Token, error) {
	return r.RawToken()
}

func EncodeXML(w xmlstream.TokenWriter, v interface{}) error {
	if wt, ok := v.(xmlstream.WriterTo); ok {
		if _, err := wt.WriteXML(w); err != nil {
			return err
		}
	} else {
		d, err := tokenDecoder(v)
		if err != nil {
			return err
		}
		_, err = xmlstream.Copy(w, rawTokenReader{Decoder: d})
		if err != nil {
			return err
		}
	}

	if wf, ok := w.(xmlstream.Flusher); ok {
		return wf.Flush()
	}
	return nil
}

func EncodeXMLElement(w xmlstream.TokenWriter, v interface{}, start xml.StartElement) error {
	return EncodeXML(w, v)
}
