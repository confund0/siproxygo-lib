// Copyright 2014 The Mellium Contributors.
// Use of this source code is governed by the BSD 2-clause
// license that can be found in the LICENSE file.

package jid

import (
	"bytes"
	"encoding/xml"
	"errors"
	"net"
	"strconv"
	"strings"
	"unicode/utf8"

	"golang.org/x/net/idna"
	"golang.org/x/text/secure/bidirule"
	"golang.org/x/text/secure/precis"
	"golang.org/x/text/unicode/bidi"
	"golang.org/x/text/unicode/norm"
)

var (
	errForbiddenLocalpart = errors.New("localpart contains forbidden characters")
	errInvalidDomainLen   = errors.New("the domainpart must be between 1 and 1023 bytes")
	errInvalidUTF8        = errors.New("jID contains invalid UTF-8")
	errLongLocalpart      = errors.New("the localpart must be smaller than 1024 bytes")
	errLongResourcepart   = errors.New("the resourcepart must be smaller than 1024 bytes")
	errNoLocalpart        = errors.New("the localpart must be larger than 0 bytes")
	errNoResourcepart     = errors.New("the resourcepart must be larger than 0 bytes")
)

var localpartProfile = precis.NewIdentifier(precis.FoldWidth, precis.LowerCase(), precis.Norm(norm.NFC))

func appendLocalpart(dst, localpart []byte) ([]byte, error) {
	start := len(dst)
	dst, err := localpartProfile.Append(dst, localpart)
	if err != nil {
		return dst, err
	}
	mapped := dst[start:]
	if bidirule.Direction(mapped) == bidi.RightToLeft && !bidirule.Valid(mapped) {
		return dst, bidirule.ErrInvalid
	}
	return dst, nil
}

type JID struct {
	locallen  int
	domainlen int
	data      []byte
}

func Parse(s string) (JID, error) {
	localpart, domainpart, resourcepart, err := SplitString(s)
	if err != nil {
		return JID{}, err
	}
	return New(localpart, domainpart, resourcepart)
}

func MustParse(s string) JID {
	j, err := Parse(s)
	if err != nil {
		if strconv.CanBackquote(s) {
			s = "`" + s + "`"
		} else {
			s = strconv.Quote(s)
		}
		panic(`jid: Parse(` + s + `): ` + err.Error())
	}
	return j
}

func New(localpart, domainpart, resourcepart string) (JID, error) {

	if !utf8.ValidString(localpart) || !utf8.ValidString(resourcepart) {
		return JID{}, errInvalidUTF8
	}

	var err error
	domainpart, err = normalizeDomainpart(domainpart)
	if err != nil {
		return JID{}, err
	}

	var lenlocal int
	data := make([]byte, 0, len(localpart)+len(domainpart)+len(resourcepart))

	if localpart != "" {
		data, err = appendLocalpart(data, []byte(localpart))
		if err != nil {
			return JID{}, err
		}
		lenlocal = len(data)
	}

	data = append(data, []byte(domainpart)...)

	if resourcepart != "" {
		data, err = precis.OpaqueString.Append(data, []byte(resourcepart))
		if err != nil {
			return JID{}, err
		}
	}

	err = localChecks(data[:lenlocal])
	if err != nil {
		return JID{}, err
	}

	err = resourceChecks(data[lenlocal+len(domainpart):])
	if err != nil {
		return JID{}, err
	}

	return JID{
		locallen:  lenlocal,
		domainlen: len(domainpart),
		data:      data,
	}, nil
}

func (j JID) WithLocal(localpart string) (JID, error) {
	var err error
	data := make([]byte, 0, len(localpart)+len(j.data[j.locallen:]))
	if localpart != "" {
		if !utf8.ValidString(localpart) {
			return j, errInvalidUTF8
		}
		data, err = appendLocalpart(data, []byte(localpart))
		if err != nil {
			return j, err
		}
	}
	ll := len(data)
	data = append(data, j.data[j.locallen:]...)
	if err != nil {
		return j, err
	}

	j.locallen = ll
	j.data = data
	return j, localChecks(data[:ll])
}

func (j JID) WithDomain(domainpart string) (JID, error) {
	var err error
	domainpart, err = normalizeDomainpart(domainpart)
	if err != nil {
		return j, err
	}

	dl := len(domainpart)
	data := make([]byte, 0, len(j.data)-j.domainlen+dl)
	data = append(data, j.data[:j.locallen]...)
	data = append(data, domainpart...)
	data = append(data, j.data[j.locallen+j.domainlen:]...)

	j.domainlen = dl
	j.data = data
	return j, nil
}

func (j JID) WithResource(resourcepart string) (JID, error) {
	var err error
	new := j.Bare()
	data := make([]byte, len(new.data), len(new.data)+len(resourcepart))
	copy(data, new.data)
	if resourcepart != "" {
		if !utf8.ValidString(resourcepart) {
			return JID{}, errInvalidUTF8
		}
		data, err = precis.OpaqueString.Append(data, []byte(resourcepart))
		if err != nil {
			return JID{}, err
		}
		new.data = data
	}
	return new, resourceChecks(data[j.locallen+j.domainlen:])
}

func (j JID) Bare() JID {
	return JID{
		locallen:  j.locallen,
		domainlen: j.domainlen,
		data:      j.data[:j.domainlen+j.locallen],
	}
}

func (j JID) Domain() JID {
	return JID{
		domainlen: j.domainlen,
		data:      j.data[j.locallen : j.domainlen+j.locallen],
	}
}

func (j JID) Localpart() string {
	return string(j.data[:j.locallen])
}

func (j JID) Domainpart() string {
	return string(j.data[j.locallen : j.locallen+j.domainlen])
}

func (j JID) Resourcepart() string {
	return string(j.data[j.locallen+j.domainlen:])
}

func (j JID) Copy() JID {
	return j
}

func (JID) Network() string {
	return "xmpp"
}

func (j JID) String() string {
	s := string(j.data[j.locallen : j.locallen+j.domainlen])
	var addsep int
	if j.locallen > 0 {
		s = string(j.data[:j.locallen]) + "@" + s
		addsep = 1
	}
	if len(s) != len(j.data)+addsep {
		s = s + "/" + string(j.data[j.locallen+j.domainlen:])
	}
	return s
}

func (j JID) Equal(j2 JID) bool {
	if len(j.data) != len(j2.data) {
		return false
	}
	for i := 0; i < len(j.data); i++ {
		if j.data[i] != j2.data[i] {
			return false
		}
	}
	return j.locallen == j2.locallen && j.domainlen == j2.domainlen
}

func (j JID) MarshalXML(e *xml.Encoder, start xml.StartElement) (err error) {
	if err = e.EncodeToken(start); err != nil {
		return
	}
	if err = e.EncodeToken(xml.CharData(j.String())); err != nil {
		return
	}
	if err = e.EncodeToken(start.End()); err != nil {
		return
	}
	err = e.Flush()
	return
}

func (j *JID) UnmarshalXML(d *xml.Decoder, start xml.StartElement) (err error) {
	data := struct {
		CharData string `xml:",chardata"`
	}{}
	if err = d.DecodeElement(&data, &start); err != nil {
		return
	}
	j2, err := Parse(data.CharData)

	if err == nil {
		j.locallen = j2.locallen
		j.domainlen = j2.domainlen
		j.data = j2.data
	}

	return
}

func (j JID) MarshalXMLAttr(name xml.Name) (xml.Attr, error) {
	return xml.Attr{Name: name, Value: j.String()}, nil
}

func (j *JID) UnmarshalXMLAttr(attr xml.Attr) error {
	if attr.Value == "" {
		return nil
	}
	jid, err := Parse(attr.Value)
	j.locallen = jid.locallen
	j.domainlen = jid.domainlen
	j.data = jid.data
	return err
}

func SplitString(s string) (localpart, domainpart, resourcepart string, err error) {
	return splitString(s, true)
}

func splitString(s string, safe bool) (localpart, domainpart, resourcepart string, err error) {

	sep := strings.Index(s, "/")

	if sep == -1 {
		resourcepart = ""
	} else {

		if safe && sep == len(s)-1 {
			err = errNoResourcepart
			return
		}
		resourcepart = s[sep+1:]
		s = s[:sep]
	}

	sep = strings.Index(s, "@")

	switch {
	case sep == -1:

		localpart = ""
		domainpart = s
	case safe && sep == 0:

		err = errNoLocalpart
		return
	default:
		domainpart = s[sep+1:]
		localpart = s[:sep]
	}

	return
}

func localChecks(localpart []byte) error {
	if len(localpart) > 1023 {
		return errLongLocalpart
	}

	if bytes.ContainsAny(localpart, `"&'/:<>@`) {
		return errForbiddenLocalpart
	}

	return nil
}

func resourceChecks(resourcepart []byte) error {
	if len(resourcepart) > 1023 {
		return errLongResourcepart
	}
	return nil
}

func normalizeDomainpart(domainpart string) (string, error) {
	if !utf8.ValidString(domainpart) {
		return domainpart, errInvalidUTF8
	}

	if l := len(domainpart) - 1; l > 1 && domainpart[0] == '[' && domainpart[l] == ']' {
		if ip := net.ParseIP(domainpart[1:l]); ip != nil && ip.To4() == nil {
			return domainpart, nil
		}
	}

	if ip := net.ParseIP(domainpart); ip != nil && ip.To4() != nil {
		return domainpart, nil
	}

	domainpart = strings.TrimSuffix(domainpart, ".")

	var err error
	domainpart, err = idna.Display.ToUnicode(domainpart)
	if err != nil {
		return domainpart, err
	}

	if l := len(domainpart); l < 1 || l > 1023 {
		return domainpart, errInvalidDomainLen
	}

	return domainpart, nil
}
