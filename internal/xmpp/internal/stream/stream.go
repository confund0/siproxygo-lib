// Copyright 2016 The Mellium Contributors.
// Use of this source code is governed by the BSD 2-clause
// license that can be found in the LICENSE file.

package stream

import (
	"bufio"
	"context"
	"encoding/xml"
	"fmt"
	"io"

	"github.com/confund0/siproxygo-lib/internal/xmpp/internal/decl"
	"github.com/confund0/siproxygo-lib/internal/xmpp/stanza"
	"github.com/confund0/siproxygo-lib/internal/xmpp/stream"
	"mellium.im/xmlstream"
)

const XMLHeader = `<?xml version="1.0" encoding="UTF-8"?>`

const wsNamespace = "urn:ietf:params:xml:ns:xmpp-framing"

func Send(rw io.ReadWriter, streamData *stream.Info, ws bool, version stream.Version, lang, to, from, id string) error {
	streamData.ID = id
	b := bufio.NewWriter(rw)
	var err error
	if ws {
		_, err = fmt.Fprintf(b,
			`<open xmlns="urn:ietf:params:xml:ns:xmpp-framing" version='%s'`,
			version,
		)
	} else {
		_, err = fmt.Fprintf(b,
			XMLHeader+`<stream:stream xmlns='%s' xmlns:stream='http://etherx.jabber.org/streams' version='%s'`,
			streamData.XMLNS,
			version,
		)
	}
	if err != nil {
		return err
	}

	for _, attr := range [...]struct{ name, value string }{{"id", id}, {"to", to}, {"from", from}} {
		if attr.value == "" {
			continue
		}
		_, err = fmt.Fprintf(b, " %s='", attr.name)
		if err != nil {
			return err
		}
		err = xml.EscapeText(b, []byte(attr.value))
		if err != nil {
			return err
		}
		_, err = b.Write([]byte("'"))
		if err != nil {
			return err
		}
	}

	if len(lang) > 0 {
		_, err = b.Write([]byte(" xml:lang='"))
		if err != nil {
			return err
		}
		err = xml.EscapeText(b, []byte(lang))
		if err != nil {
			return err
		}
		_, err = b.Write([]byte("'"))
		if err != nil {
			return err
		}
	}

	if ws {
		_, err = fmt.Fprint(b, `/>`)
	} else {
		_, err = fmt.Fprint(b, `>`)
	}
	if err != nil {
		return err
	}

	return b.Flush()
}

func Expect(ctx context.Context, in *stream.Info, d xml.TokenReader, recv, ws bool) error {

	d = negotiateReader(decl.Skip(d), ws)

	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}
		t, err := d.Token()
		if err != nil {
			return err
		}
		switch tok := t.(type) {
		case xml.CharData:

			continue
		case xml.StartElement:

			switch {
			case !ws && (tok.Name.Local != "stream" || tok.Name.Space != stream.NS):
				return fmt.Errorf("expected stream open element %v, got %v: %w", xml.Name{Space: stream.NS, Local: "stream"}, tok.Name, stream.InvalidNamespace)
			case ws && (tok.Name.Local != "open" || tok.Name.Space != wsNamespace):
				return fmt.Errorf("expected WebSocket stream open element %v, got %v: %w", xml.Name{Space: wsNamespace, Local: "open"}, tok.Name, stream.InvalidNamespace)
			case ws && tok.Name.Local == "open" && tok.Name.Space == wsNamespace:

				err = xmlstream.Skip(d)
				if err != nil {
					return err
				}
			}

			err = in.FromStartElement(tok)
			switch {
			case err != nil:
				return err
			case in.Version.Major != stream.DefaultVersion.Major:

				return stream.UnsupportedVersion
			}

			if !ws && in.XMLNS != stanza.NSClient && in.XMLNS != stanza.NSServer {
				return fmt.Errorf("expected jabber:client or jabber:server for default namespace, got %q: %w", in.XMLNS, stream.InvalidNamespace)
			}

			if !recv && in.ID == "" {

				return fmt.Errorf("initiating entity must set stream ID: %w", stream.BadFormat)
			}
			return nil
		}
	}
}

const (
	closeStreamTag   = `</stream:stream>`
	closeStreamWSTag = `<close xmlns="urn:ietf:params:xml:ns:xmpp-framing"/>`
)

func Close(w io.Writer, streamData *stream.Info) error {
	var err error
	switch xmlns := streamData.Name.Space; xmlns {
	case wsNamespace:
		_, err = w.Write([]byte(closeStreamWSTag))
	default:

		_, err = w.Write([]byte(closeStreamTag))
	}
	return err
}
