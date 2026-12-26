// Copyright 2022 The Mellium Contributors.
// Use of this source code is governed by the BSD 2-clause
// license that can be found in the LICENSE file.

package upload

import (
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/confund0/siproxygo-lib/internal/xmpp"
	"github.com/confund0/siproxygo-lib/internal/xmpp/jid"
	"github.com/confund0/siproxygo-lib/internal/xmpp/stanza"
	"mellium.im/xmlstream"
)

const NS = "urn:xmpp:http:upload:0"

type File struct {
	Name string
	Size int64
	Type string
}

func (f File) TokenReader() xml.TokenReader {
	attr := []xml.Attr{
		{Name: xml.Name{Local: "filename"}, Value: f.Name},
		{Name: xml.Name{Local: "size"}, Value: strconv.FormatInt(f.Size, 10)},
	}
	if f.Type != "" {
		attr = append(attr, xml.Attr{Name: xml.Name{Local: "content-type"}, Value: f.Type})
	}
	return xmlstream.Wrap(
		nil,
		xml.StartElement{
			Name: xml.Name{Space: NS, Local: "request"},
			Attr: attr,
		},
	)
}

func (f File) WriteXML(w xmlstream.TokenWriter) (n int, err error) {
	return xmlstream.Copy(w, f.TokenReader())
}

func (f File) MarshalXML(e *xml.Encoder, _ xml.StartElement) error {
	_, err := f.WriteXML(e)
	return err
}

func (f *File) UnmarshalXML(d *xml.Decoder, start xml.StartElement) error {
	s := struct {
		XMLName xml.Name `xml:"urn:xmpp:http:upload:0 request"`
		Name    string   `xml:"filename,attr"`
		Size    int64    `xml:"size,attr"`
		Type    string   `xml:"content-type,attr"`
	}{}
	err := d.DecodeElement(&s, &start)
	if err != nil {
		return err
	}
	f.Name = s.Name
	f.Size = s.Size
	f.Type = s.Type
	return nil
}

type Slot struct {
	PutURL *url.URL
	GetURL *url.URL

	Header http.Header
}

func allowedHeader(name string) bool {
	return name == "Authorization" || name == "Cookie" || name == "Expires"
}

func (s Slot) Put(ctx context.Context, body io.Reader, size int64, contentType string) (*http.Request, error) {
	if s.PutURL == nil {
		return nil, errors.New("upload: slot has no put url")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, s.PutURL.String(), body)
	if err != nil {
		return nil, err
	}
	req.ContentLength = size
	if size == 0 {

		req.Body = http.NoBody
	}
	if contentType == "" {
		contentType = "application/octet-stream"
	}
	req.Header.Set("Content-Type", contentType)
	for name, vals := range s.Header {
		name = http.CanonicalHeaderKey(name)
		if !allowedHeader(name) {
			continue
		}
		for _, v := range vals {
			req.Header.Add(name, v)
		}
	}
	return req, nil
}

func marshalHeaders(h http.Header) xml.TokenReader {
	var headers []xml.TokenReader
	for name, vals := range h {
		name = http.CanonicalHeaderKey(name)
		if allowedHeader(name) {
			for _, val := range vals {
				headers = append(headers, xmlstream.Wrap(
					xmlstream.Token(xml.CharData(val)),
					xml.StartElement{
						Name: xml.Name{Local: "header"},
						Attr: []xml.Attr{{
							Name:  xml.Name{Local: "name"},
							Value: name,
						}},
					},
				))
			}
		}
	}
	return xmlstream.MultiReader(headers...)
}

func (s Slot) TokenReader() xml.TokenReader {
	var (
		putURL string
		getURL string
	)
	if s.PutURL != nil {
		putURL = s.PutURL.String()
	}
	if s.GetURL != nil {
		getURL = s.GetURL.String()
	}
	return xmlstream.Wrap(
		xmlstream.MultiReader(
			xmlstream.Wrap(
				marshalHeaders(s.Header),
				xml.StartElement{
					Name: xml.Name{Local: "put"},
					Attr: []xml.Attr{{
						Name:  xml.Name{Local: "url"},
						Value: putURL,
					}},
				},
			),
			xmlstream.Wrap(
				nil,
				xml.StartElement{
					Name: xml.Name{Local: "get"},
					Attr: []xml.Attr{{
						Name:  xml.Name{Local: "url"},
						Value: getURL,
					}},
				},
			),
		),
		xml.StartElement{Name: xml.Name{Space: NS, Local: "slot"}},
	)
}

func (s Slot) WriteXML(w xmlstream.TokenWriter) (n int, err error) {
	return xmlstream.Copy(w, s.TokenReader())
}

func (s Slot) MarshalXML(e *xml.Encoder, _ xml.StartElement) error {
	_, err := s.WriteXML(e)
	return err
}

func (s *Slot) UnmarshalXML(d *xml.Decoder, start xml.StartElement) error {
	v := struct {
		XMLName xml.Name `xml:"urn:xmpp:http:upload:0 slot"`
		Put     struct {
			URL    string `xml:"url,attr"`
			Header []struct {
				Name  string `xml:"name,attr"`
				Value string `xml:",cdata"`
			} `xml:"header"`
		} `xml:"put"`
		Get struct {
			URL string `xml:"url,attr"`
		} `xml:"get"`
	}{}
	err := d.DecodeElement(&v, &start)
	if err != nil {
		return err
	}
	if v.Put.URL == "" || v.Get.URL == "" {
		return errors.New("upload: slot without put or get url")
	}
	s.GetURL, err = url.Parse(v.Get.URL)
	if err != nil {
		return err
	}
	if err := checkHTTPS(s.GetURL); err != nil {
		return err
	}
	s.PutURL, err = url.Parse(v.Put.URL)
	if err != nil {
		return err
	}
	if err := checkHTTPS(s.PutURL); err != nil {
		return err
	}
	for _, h := range v.Put.Header {
		name := stripCRLF(h.Name)
		if allowedHeader(http.CanonicalHeaderKey(name)) {
			if s.Header == nil {
				s.Header = make(http.Header)
			}
			s.Header.Add(name, stripCRLF(h.Value))
		}
	}
	return nil
}

func checkHTTPS(u *url.URL) error {
	if u.Scheme != "https" || u.Host == "" {
		return errors.New("upload: slot url is not https")
	}
	return nil
}

func stripCRLF(s string) string {
	return strings.Map(func(r rune) rune {
		if r == '\r' || r == '\n' {
			return -1
		}
		return r
	}, s)
}

type FileTooLargeError struct {
	Max int64
	Err stanza.Error
}

func (e FileTooLargeError) Error() string {
	return e.Err.Error()
}

func (e FileTooLargeError) Unwrap() error {
	return e.Err
}

func GetSlot(ctx context.Context, f File, to jid.JID, s *xmpp.Session) (Slot, error) {
	return GetSlotIQ(ctx, f, stanza.IQ{
		To: to,
	}, s)
}

func GetSlotIQ(ctx context.Context, f File, iq stanza.IQ, s *xmpp.Session) (slot Slot, e error) {
	iq.Type = stanza.GetIQ
	resp, err := s.SendIQElement(ctx, f.TokenReader(), iq)
	if err != nil {
		return Slot{}, err
	}
	defer func() {
		ce := resp.Close()
		if e == nil {
			e = ce
		}
	}()

	var buf bytes.Buffer
	enc := xml.NewEncoder(&buf)
	if _, err := xmlstream.Copy(enc, resp); err != nil {
		return Slot{}, err
	}
	if err := enc.Flush(); err != nil {
		return Slot{}, err
	}

	var errResp struct {
		Type  string       `xml:"type,attr"`
		Error stanza.Error `xml:"error"`
	}
	if err := xml.Unmarshal(buf.Bytes(), &errResp); err != nil {
		return Slot{}, err
	}
	if errResp.Type == string(stanza.ErrorIQ) {
		var tooLarge struct {
			Error struct {
				FileTooLarge *struct {
					Max int64 `xml:"max-file-size"`
				} `xml:"urn:xmpp:http:upload:0 file-too-large"`
			} `xml:"error"`
		}
		if err := xml.Unmarshal(buf.Bytes(), &tooLarge); err != nil {
			return Slot{}, err
		}

		if tooLarge.Error.FileTooLarge == nil {
			return Slot{}, errResp.Error
		}
		return Slot{}, FileTooLargeError{Max: tooLarge.Error.FileTooLarge.Max, Err: errResp.Error}
	}

	var body struct {
		Slot Slot `xml:"urn:xmpp:http:upload:0 slot"`
	}
	if err := xml.Unmarshal(buf.Bytes(), &body); err != nil {
		return Slot{}, err
	}
	return body.Slot, nil
}
