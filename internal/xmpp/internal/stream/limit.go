// SPDX-License-Identifier: AGPL-3.0-only

package stream

import (
	"encoding/xml"
	"fmt"
	"io"

	"github.com/confund0/siproxygo-lib/internal/xmpp/stream"
)

const MaxElementBytes = 10<<20 + 64<<10

const MaxDepth = 128

const MaxElementTokens = 250000

var (
	ErrElementSize   = fmt.Errorf("xmpp: element over %d bytes: %w", MaxElementBytes, stream.PolicyViolation)
	ErrElementDepth  = fmt.Errorf("xmpp: element nested over %d levels: %w", MaxDepth, stream.PolicyViolation)
	ErrElementTokens = fmt.Errorf("xmpp: element over %d tokens: %w", MaxElementTokens, stream.PolicyViolation)
)

type capReader struct {
	r           io.Reader
	total, base int64
}

func (c *capReader) Read(p []byte) (int, error) {
	room := c.base + MaxElementBytes - c.total
	if room <= 0 {
		return 0, ErrElementSize
	}
	if int64(len(p)) > room {
		p = p[:room]
	}
	n, err := c.r.Read(p)
	c.total += int64(n)
	return n, err
}

type limitDecoder struct {
	d      *xml.Decoder
	c      *capReader
	depth  int
	tokens int
	err    error
}

func (l *limitDecoder) Token() (xml.Token, error) {
	if l.err != nil {
		return nil, l.err
	}
	if l.depth == 0 {

		l.c.base = l.d.InputOffset()
		l.tokens = 0
	}
	tok, err := l.d.Token()
	if err != nil {
		l.err = err
		return tok, err
	}
	l.tokens++
	switch t := tok.(type) {
	case xml.StartElement:
		l.tokens += len(t.Attr)
		if l.depth == 0 && t.Name.Space == stream.NS && t.Name.Local == "stream" {

			break
		}
		l.depth++
		if l.depth > MaxDepth {
			l.err = ErrElementDepth
			return tok, l.err
		}
	case xml.EndElement:
		if l.depth > 0 {
			l.depth--
		}
	}
	if l.tokens > MaxElementTokens {
		l.err = ErrElementTokens
		return tok, l.err
	}
	return tok, err
}

func NewDecoder(r io.Reader) xml.TokenReader {
	c := &capReader{r: r}
	return &limitDecoder{d: xml.NewDecoder(c), c: c}
}
