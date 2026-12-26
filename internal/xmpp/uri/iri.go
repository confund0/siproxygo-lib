// Copyright 2019 The Mellium Contributors.
// Use of this source code is governed by the BSD 2-clause
// license that can be found in the LICENSE file.

package uri

import (
	"errors"
	"fmt"
	"net/url"
	"strings"
	"unicode/utf8"

	"github.com/confund0/siproxygo-lib/internal/xmpp/jid"
)

var (
	errBadScheme = errors.New("uri: expected scheme xmpp")
)

type URI struct {
	*url.URL

	ToAddr jid.JID

	AuthAddr jid.JID

	Action string
}

func Parse(rawuri string) (*URI, error) {
	u, err := url.Parse(rawuri)
	if err != nil {
		return nil, err
	}

	if u.Scheme != "xmpp" {
		return nil, errBadScheme
	}

	uri := &URI{
		URL: u,
	}

	if u.Host != "" {

		uri.AuthAddr, err = jid.New(u.User.Username(), u.Hostname(), "")
		if err != nil {
			return nil, err
		}
		if u.Path != "" {

			iri, err := toIRI(u.Path[1:], false)
			if err != nil {
				return nil, err
			}
			uri.ToAddr, err = jid.Parse(iri)
			if err != nil {
				return nil, err
			}
		}
	} else {

		iri, err := toIRI(u.Opaque, true)
		if err != nil {
			return nil, err
		}
		uri.ToAddr, err = jid.Parse(iri)
		if err != nil {
			return nil, err
		}
	}

	action := u.RawQuery
	if i := strings.IndexAny(action, ";&"); i >= 0 {
		action = action[:i]
	}
	if action != "" && !strings.Contains(action, "=") {
		uri.Action = action
	}

	return uri, err
}

func (u *URI) String() string {
	iri, _ := toIRI(u.URL.String(), true)
	return iri
}

func toIRI(u string, needsUnescape bool) (string, error) {

	var err error
	if needsUnescape {
		u, err = url.PathUnescape(u)
		if err != nil {
			return "", err
		}
	}

	u = escapeInvalidUTF8(u)

	return u, nil
}

func escapeInvalidUTF8(s string) string {

	var b strings.Builder

	for i, c := range s {
		if !runeDisallowed(c, 1) {
			continue
		}

		r, wid := utf8.DecodeRuneInString(s[i:])
		if runeDisallowed(r, wid) {

			b.Grow(len(s) + 3*wid)
			_, err := b.WriteString(s[:i])
			if err != nil {
				panic(fmt.Errorf("error writing string to buffer: %w", err))
			}
			s = s[i:]
			break
		}
	}

	if b.Cap() == 0 {
		return s
	}

	for i := 0; i < len(s); {
		c := s[i]
		if c < utf8.RuneSelf {
			i++
			err := b.WriteByte(c)
			if err != nil {
				panic(fmt.Errorf("error writing byte to buffer: %w", err))
			}
			continue
		}
		r, wid := utf8.DecodeRuneInString(s[i:])
		if runeDisallowed(r, wid) {
			for j := 0; j < wid; j++ {
				fmt.Fprintf(&b, "%%%0X", s[i+j:i+j+1])
			}
			i += wid
			continue
		}
		_, err := b.WriteString(s[i : i+wid])
		if err != nil {
			panic(fmt.Errorf("error writing remaining string to buffer: %w", err))
		}
		i += wid
	}

	return b.String()
}

func runeDisallowed(r rune, wid int) bool {
	switch r {
	case utf8.RuneError:

		return wid == 1
	case '\u200e', '\u200f', '\u202a', '\u202b', '\u202d', '\u202e', '\u202c':

		return true
	}
	return false
}
