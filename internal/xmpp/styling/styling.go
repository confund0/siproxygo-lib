// Copyright 2020 The Mellium Contributors.
// Use of this source code is governed by the BSD 2-clause
// license that can be found in the LICENSE file.

//go:generate go run ../internal/genfeature
//go:generate go run -tags=tools golang.org/x/tools/cmd/stringer -type=Style

package styling

import (
	"bufio"
	"bytes"
	"io"
	"unicode"
	"unicode/utf8"
)

const maxToken = 1 << 20

type Style uint32

const (
	BlockPre Style = 1 << iota

	BlockQuote

	SpanEmph

	SpanStrong

	SpanStrike

	SpanPre

	BlockPreStart
	BlockPreEnd
	BlockQuoteStart
	BlockQuoteEnd
	SpanEmphStart
	SpanEmphEnd
	SpanStrongStart
	SpanStrongEnd
	SpanStrikeStart
	SpanStrikeEnd
	SpanPreStart
	SpanPreEnd

	Block               = BlockPre | BlockQuote
	Span                = SpanEmph | SpanStrong | SpanStrike | SpanPre
	SpanEmphDirective   = SpanEmphStart | SpanEmphEnd
	SpanStrongDirective = SpanStrongStart | SpanStrongEnd
	SpanStrikeDirective = SpanStrikeStart | SpanStrikeEnd
	SpanPreDirective    = SpanPreStart | SpanPreEnd
	SpanDirective       = SpanEmphDirective | SpanStrongDirective | SpanStrikeDirective | SpanPreDirective
	SpanStartDirective  = SpanEmphStart | SpanStrongStart | SpanStrikeStart | SpanPreStart
	SpanEndDirective    = SpanEmphEnd | SpanStrongEnd | SpanStrikeEnd | SpanPreEnd
	BlockPreDirective   = BlockPreStart | BlockPreEnd
	BlockQuoteDirective = BlockQuoteStart | BlockQuoteEnd
	BlockDirective      = BlockPreDirective | BlockQuoteDirective
	BlockStartDirective = BlockPreStart | BlockQuoteStart
	BlockEndDirective   = BlockPreEnd | BlockQuoteEnd
	Directive           = SpanDirective | BlockDirective
	StartDirective      = SpanStartDirective | BlockStartDirective
	EndDirective        = SpanEndDirective | BlockEndDirective
)

type Token struct {
	Data []byte
	Info []byte
}

func (t Token) Copy() Token {
	data := make([]byte, len(t.Data))
	copy(data, t.Data)
	t.Data = data
	if t.Info != nil {
		info := make([]byte, len(t.Info))
		copy(info, t.Info)
		t.Info = info
	}
	return t
}

var fence = []byte{'`', '`', '`'}

func isSpace(r rune) bool {
	return unicode.IsSpace(r) || unicode.Is(unicode.Space, r)
}

func Scan() bufio.SplitFunc {
	return (&Decoder{}).scan
}

type Decoder struct {
	s                *bufio.Scanner
	clearMask        Style
	mask             Style
	quoteSplit       *Decoder
	quoteStarted     bool
	lastNewline      bool
	hasRun           bool
	spanStack        []byte
	insertBlockClose bool
	bufferedToken    *Token
	lastError        error
}

func NewDecoder(r io.Reader) *Decoder {
	d := &Decoder{
		s: bufio.NewScanner(r),
	}
	d.s.Buffer(nil, maxToken)
	d.s.Split(d.scan)
	return d
}

func (d *Decoder) Token() Token {
	ret := d.bufferedToken
	d.bufferedToken = nil
	return *ret
}

func (d *Decoder) Next() bool {
	if d.insertBlockClose {
		d.insertBlockClose = false
		d.bufferedToken = &Token{
			Data: d.s.Bytes(),
		}
		return true
	}

	prevLevel := d.Quote()
	if s := d.s.Scan(); !s {
		if err := d.s.Err(); err != nil {
			d.lastError = err
			return false
		}
		d.lastError = io.EOF
		return false
	}

	t := &Token{
		Data: d.s.Bytes(),
	}

	var newlineLen int
	if len(t.Data) > 0 && t.Data[len(t.Data)-1] == '\n' {
		newlineLen = 1
	}
	if d.Style()&BlockPreStart == BlockPreStart && len(t.Data) > len(fence)+newlineLen {
		t.Info = t.Data[len(fence) : len(t.Data)-newlineLen]
	}

	currLevel := d.Quote()
	if currLevel < prevLevel {
		d.insertBlockClose = true
		d.bufferedToken = &Token{}
		return true
	}

	d.bufferedToken = t
	return true
}

func (d *Decoder) Err() error {
	return d.lastError
}

func (d *Decoder) SkipSpan() bool {
	for prevLevel := d.Quote(); d.Next(); prevLevel = d.Quote() {
		d.Token()
		style := d.Style()

		switch {
		case style&StartDirective&^BlockQuoteStart > 0 || (style&BlockQuoteStart == BlockQuoteStart && d.Quote() > prevLevel):
			if !d.SkipSpan() {
				return false
			}
		case style&EndDirective > 0 || (style == 0 && d.lastNewline):
			return true
		}
	}
	if err := d.Err(); err != nil {
		return false
	}
	return true
}

func (d *Decoder) SkipBlock() bool {
	for prevLevel := d.Quote(); d.Next(); prevLevel = d.Quote() {
		d.Token()
		style := d.Style()

		switch {
		case style&BlockStartDirective&^BlockQuoteStart > 0 || (style&BlockQuoteStart == BlockQuoteStart && d.Quote() > prevLevel):

			if !d.SkipBlock() {
				return false
			}
		case style&BlockEndDirective > 0 || (style == 0 && d.lastNewline):

			return true
		}
	}
	if err := d.Err(); err != nil {
		return false
	}
	return true
}

func (d *Decoder) scan(data []byte, atEOF bool) (advance int, token []byte, err error) {
	if atEOF && len(data) == 0 {
		return 0, nil, nil
	}
	defer func() {
		if len(token) > 0 && token[len(token)-1] == '\n' {
			d.lastNewline = true
		}
	}()
	if d.lastNewline {
		tmpSplit := d
		for {
			tmpSplit.quoteStarted = false
			tmpSplit.hasRun = false
			if tmpSplit.quoteSplit == nil {
				break
			}
			tmpSplit = tmpSplit.quoteSplit
		}
		d.mask &^= BlockQuote
		d.lastNewline = false
	}
	d.mask &^= d.clearMask
	d.clearMask = 0

	switch {
	case len(d.spanStack) > 0:

		return d.scanSpan(data, atEOF)
	case d.mask&BlockPre == BlockPre:

		d.hasRun = true
		return d.scanPre(data, atEOF)
	}

	switch l := startsBlockQuote(data); {
	case l > 0 && !d.quoteStarted:

		d.mask |= BlockQuote | BlockQuoteStart
		d.clearMask |= BlockQuoteStart

		if d.quoteSplit == nil {
			d.quoteSplit = &Decoder{}
		}
		d.quoteStarted = true
		d.hasRun = true
		return l, data[:l], nil
	case l > 0 && d.quoteStarted:

		return d.quoteSplit.scan(data, atEOF)
	case l == 0 && d.quoteSplit != nil:

		if d.quoteStarted {
			return d.quoteSplit.scan(data, atEOF)
		}

		d.quoteSplit = nil
	}
	d.hasRun = true

	newLineIDX := bytes.IndexByte(data, '\n')
	if bytes.HasPrefix(data, fence) {
		switch {
		case newLineIDX > 0:

			d.mask |= BlockPre | BlockPreStart
			d.clearMask |= BlockPreStart
			return newLineIDX + 1, data[:newLineIDX+1], nil
		case atEOF:

			d.mask |= BlockPre | BlockPreStart
			d.clearMask |= BlockPreStart
			return len(data), data, nil
		case newLineIDX == -1:
			return 0, nil, nil
		}
	}

	return d.scanSpan(data, atEOF)
}

func (d *Decoder) Quote() uint {
	var level uint
	if d.quoteStarted {
		level = 1 + d.quoteSplit.Quote()
	}

	if d.insertBlockClose {
		level++
	}
	return level
}

func (d *Decoder) Style() Style {
	if d.insertBlockClose {
		return BlockQuoteEnd | BlockQuote
	}
	if d.hasRun {
		if d.quoteSplit != nil {
			return d.mask | d.quoteSplit.Style()
		}
		return d.mask
	}
	return 0
}

func (d *Decoder) scanPre(data []byte, atEOF bool) (advance int, token []byte, err error) {
	switch idx := bytes.Index(data, fence); {
	case idx == 0 && !atEOF && len(data) == len(fence):

		return 0, nil, nil
	case idx == 0 && (atEOF || (len(data) > len(fence) && data[len(fence)] == '\n')):
		d.mask |= BlockPreEnd
		d.clearMask |= BlockPre | BlockPreEnd
		l := len(fence)
		if !atEOF {
			l++
		}
		return l, data[:l], nil
	}
	if atEOF {
		return len(data), data, nil
	}
	newLineIDX := bytes.IndexByte(data, '\n')
	if newLineIDX >= 0 {
		return newLineIDX + 1, data[:newLineIDX+1], nil
	}
	return 0, nil, nil
}

func (d *Decoder) scanSpan(data []byte, atEOF bool) (advance int, token []byte, err error) {

	startIDX := -1
	var startDirective byte

	for i, b := range data {

		if b == '\n' {
			return i + 1, data[:i+1], nil
		}

		if b != '*' && b != '_' && b != '`' && b != '~' {

			continue
		}

		nextRune, _ := utf8.DecodeRune(data[i+1:])
		nextSpace := isSpace(nextRune)
		prevRune, _ := utf8.DecodeLastRune(data[:i])
		prevSpace := isSpace(prevRune)

		switch {
		case len(d.spanStack) > 0 && b == d.spanStack[len(d.spanStack)-1]:

			if i == 0 {
				switch b {
				case '*':
					d.mask |= SpanStrongEnd
					d.clearMask |= SpanStrong | SpanStrongEnd
				case '_':
					d.mask |= SpanEmphEnd
					d.clearMask |= SpanEmph | SpanEmphEnd
				case '~':
					d.mask |= SpanStrikeEnd
					d.clearMask |= SpanStrike | SpanStrikeEnd
				case '`':
					d.mask |= SpanPreEnd
					d.clearMask |= SpanPre | SpanPreEnd
				}
				d.spanStack = d.spanStack[:len(d.spanStack)-1]
				return 1, data[0:1], nil
			}

			return i, data[:i], nil
		case startIDX == -1 && (d.mask&SpanPre == 0):

			if (i == 0 || prevSpace) && !nextSpace {

				if len(data) > i+1 && data[i+1] == b {
					continue
				}
				startIDX = i
				startDirective = b
				continue
			}
		case b == startDirective && !prevSpace && i > startIDX+1:

			if startIDX > 0 {
				return startIDX, data[:startIDX], nil
			}

			d.spanStack = append(d.spanStack, b)

			switch b {
			case '*':
				d.mask |= SpanStrong | SpanStrongStart
				d.clearMask |= SpanStrongStart
			case '_':
				d.mask |= SpanEmph | SpanEmphStart
				d.clearMask |= SpanEmphStart
			case '~':
				d.mask |= SpanStrike | SpanStrikeStart
				d.clearMask |= SpanStrikeStart
			case '`':
				d.mask |= SpanPre | SpanPreStart
				d.clearMask |= SpanPreStart
			}
			return 1, data[0:1], nil
		}
	}

	if atEOF {
		return len(data), data, nil
	}
	return 0, nil, nil
}

func startsBlockQuote(data []byte) int {
	if len(data) == 0 || data[0] != '>' {
		return 0
	}

	data = data[1:]
	l := 1
	for len(data) > 0 {
		r, size := utf8.DecodeRune(data)
		if !isSpace(r) {
			return l
		}
		l += size
		data = data[size:]
	}
	return l
}
