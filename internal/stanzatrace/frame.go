// SPDX-License-Identifier: AGPL-3.0-only

package stanzatrace

import "strings"

type Kind uint8

const (
	Element Kind = iota
	Open
	Close
)

type frState uint8

const (
	sText frState = iota
	sMarkup
	sPI
	sComment
	sCDATA
	sDecl
	sEndTag
	sStartTag
)

type Framer struct {
	buf   []byte
	depth int
	state frState
	prev  byte

	tagStart int

	qnameStart int
	qnameEnd   int
	inQuote    byte

	dashCount       int
	bracketCount    int
	lastWasQuestion bool
}

func (f *Framer) Feed(p []byte, emit func(k Kind, raw []byte)) {
	for _, b := range p {
		switch f.state {
		case sText:
			switch {
			case b == '<':
				f.buf = append(f.buf, b)
				f.tagStart = len(f.buf) - 1
				f.state = sMarkup
			case f.depth <= 1 && isSpace(b):

			default:
				f.buf = append(f.buf, b)
			}
		case sMarkup:
			f.buf = append(f.buf, b)
			if kind, certain := classify(f.buf[f.tagStart:]); certain {
				f.enterMarkup(kind)
			}
		case sPI:
			f.buf = append(f.buf, b)
			if b == '>' && f.lastWasQuestion {
				f.state = sText
			}
			f.lastWasQuestion = b == '?'
		case sComment:
			f.buf = append(f.buf, b)
			switch {
			case b == '>' && f.dashCount >= 2:
				f.state = sText
				f.dashCount = 0
			case b == '-':
				if f.dashCount < 2 {
					f.dashCount++
				}
			default:
				f.dashCount = 0
			}
		case sCDATA:
			f.buf = append(f.buf, b)
			switch {
			case b == '>' && f.bracketCount >= 2:
				f.state = sText
				f.bracketCount = 0
			case b == ']':
				if f.bracketCount < 2 {
					f.bracketCount++
				}
			default:
				f.bracketCount = 0
			}
		case sDecl:
			f.buf = append(f.buf, b)
			if b == '>' {
				f.state = sText
			}
		case sEndTag:
			f.buf = append(f.buf, b)
			if b == '>' {
				f.endEndTag(emit)
			}
		case sStartTag:
			f.feedStartTag(b, emit)
		}
		f.prev = b
	}
}

func (f *Framer) feedStartTag(b byte, emit func(Kind, []byte)) {
	f.buf = append(f.buf, b)
	if f.qnameEnd < 0 && (isSpace(b) || b == '/' || b == '>') {
		f.qnameEnd = len(f.buf) - 1
	}
	switch {
	case f.inQuote != 0:
		if b == f.inQuote {
			f.inQuote = 0
		}
	case b == '\'' || b == '"':
		f.inQuote = b
	case b == '>':
		selfClosing := f.prev == '/'
		qname := string(f.buf[f.qnameStart:f.qnameEnd])
		f.endStartTag(selfClosing, qname, emit)
	}
}

func (f *Framer) enterMarkup(kind frState) {
	f.state = kind
	switch kind {
	case sPI:
		f.lastWasQuestion = false
	case sComment:
		f.dashCount = 0
	case sCDATA:
		f.bracketCount = 0
	case sStartTag:
		f.qnameStart = f.tagStart + 1
		f.qnameEnd = -1
		f.inQuote = 0
	}
}

func (f *Framer) endStartTag(selfClosing bool, qname string, emit func(Kind, []byte)) {
	switch {
	case f.depth == 0:
		if selfClosing {
			f.emitUnit(Element, emit)
		} else {
			f.depth = 1
			f.emitUnit(Open, emit)
		}
	case f.depth == 1:
		switch {
		case selfClosing:
			f.emitUnit(Element, emit)
		case qname == "stream" || strings.HasSuffix(qname, ":stream"):

			f.emitUnit(Open, emit)
		default:
			f.depth = 2
		}
	default:
		if !selfClosing {
			f.depth++
		}
	}
	f.state = sText
}

func (f *Framer) endEndTag(emit func(Kind, []byte)) {
	if f.depth > 0 {
		f.depth--
	}
	switch f.depth {
	case 0:
		f.emitUnit(Close, emit)
	case 1:
		f.emitUnit(Element, emit)
	}
	f.state = sText
}

func (f *Framer) emitUnit(k Kind, emit func(Kind, []byte)) {
	raw := make([]byte, len(f.buf))
	copy(raw, f.buf)
	emit(k, raw)
	f.buf = f.buf[:0]
}

func classify(s []byte) (kind frState, certain bool) {
	if len(s) < 2 {
		return sMarkup, false
	}
	switch s[1] {
	case '?':
		return sPI, true
	case '/':
		return sEndTag, true
	case '!':
		return classifyBang(s)
	default:
		return sStartTag, true
	}
}

func classifyBang(s []byte) (frState, bool) {
	n := len(s)
	if n < 3 {
		return sMarkup, false
	}
	switch s[2] {
	case '-':
		if n < 4 {
			return sMarkup, false
		}
		if s[3] == '-' {
			return sComment, true
		}
		return sDecl, true
	case '[':
		const cdataOpen = "<![CDATA["
		if !strings.HasPrefix(cdataOpen, string(s)) {
			return sDecl, true
		}
		if n == len(cdataOpen) {
			return sCDATA, true
		}
		return sMarkup, false
	default:
		return sDecl, true
	}
}

func isSpace(b byte) bool {
	return b == ' ' || b == '\t' || b == '\r' || b == '\n'
}
