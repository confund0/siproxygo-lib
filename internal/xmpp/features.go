// Copyright 2016 The Mellium Contributors.
// Use of this source code is governed by the BSD 2-clause
// license that can be found in the LICENSE file.

package xmpp

import (
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"

	"github.com/confund0/siproxygo-lib/internal/xmpp/internal/decl"
	"github.com/confund0/siproxygo-lib/internal/xmpp/internal/ns"
	intstream "github.com/confund0/siproxygo-lib/internal/xmpp/internal/stream"
	"github.com/confund0/siproxygo-lib/internal/xmpp/stream"
	"mellium.im/xmlstream"
)

const (
	featuresLocal = "features"
)

type StreamFeature struct {
	Name xml.Name

	Necessary SessionState

	Prohibited SessionState

	List func(ctx context.Context, e xmlstream.TokenWriter, start xml.StartElement) (req bool, err error)

	Parse func(ctx context.Context, d *xml.Decoder, start *xml.StartElement) (req bool, data interface{}, err error)

	Negotiate func(ctx context.Context, session *Session, data interface{}) (mask SessionState, rw io.ReadWriter, err error)
}

func containsStartTLS(features []StreamFeature) (startTLS StreamFeature, ok bool) {
	for _, feature := range features {
		if feature.Name.Space == ns.StartTLS {
			startTLS, ok = feature, true
			break
		}
	}
	return startTLS, ok
}

func decodeStreamErr(start xml.StartElement, r xml.TokenReader) error {
	if start.Name.Local != "error" || start.Name.Space != stream.NS {
		return nil
	}
	e := stream.Error{}

	err := xml.NewTokenDecoder(xmlstream.MultiReader(xmlstream.Token(start), r)).Decode(&e)
	if err != nil {
		return err
	}

	return fmt.Errorf("%w: %w", intstream.ErrPeer, e)
}

func negotiateFeatures(ctx context.Context, s *Session, first, ws bool, features []StreamFeature) (mask SessionState, rw io.ReadWriter, err error) {
	server := (s.state & Received) == Received

	var list *streamFeaturesList
	if server {
		list, err = writeStreamFeatures(ctx, s, ws, features)
		if err != nil {
			return mask, nil, err
		}
	}

	var t xml.Token
	var start xml.StartElement
	var ok bool

	var startTLS StreamFeature
	var doStartTLS bool
	if !server {

		t, err = decl.TrimLeftSpace(s.in.d).Token()
		if err != nil {
			return mask, nil, err
		}
		start, ok = t.(xml.StartElement)
		if !ok {
			return mask, nil, fmt.Errorf("xmpp: received invalid feature list of type %T", t)
		}

		err = decodeStreamErr(start, s.in.d)
		if err != nil {
			return mask, nil, err
		}

		list, err = readStreamFeatures(ctx, s, start, features)
		if err != nil {
			return mask, nil, err
		}

		if info, ok := s.SASL2Info(); ok && info.Bound {
			return Ready, nil, nil
		}

		startTLS, doStartTLS = containsStartTLS(features)
		_, advertisedStartTLS := list.cache[ns.StartTLS]

		doStartTLS = first && !advertisedStartTLS && s.State()&Secure != Secure && doStartTLS

		switch {
		case doStartTLS:

		case list.total == 0:

			return Ready, nil, nil

		case s.State()&Secure == Secure && len(features) == 1 && features[0].Name.Space == ns.StartTLS:
			return Ready, nil, nil
		case len(list.cache) == 0:

			return mask, nil, errors.New("xmpp: features advertised out of order")
		}
	}

	var sent bool

	for {
		var data sfData

		oldDecoder := s.in.d
		if server {

			t, err = decl.TrimLeftSpace(s.in.d).Token()
			if err != nil {
				return mask, nil, err
			}
			start, ok = t.(xml.StartElement)
			if !ok {
				return mask, nil, fmt.Errorf("xmpp: received invalid start to feature of type %T", t)
			}

			var iqStart xml.StartElement
			if isIQ(start.Name) {
				iqStart = start
				t, err = decl.TrimLeftSpace(s.in.d).Token()
				if err != nil {
					return mask, nil, err
				}
				start, ok = t.(xml.StartElement)
				if !ok {
					return mask, nil, fmt.Errorf("xmpp: received IQ with invalid payload of type %T", t)
				}
			}

			_, negotiated := s.negotiated[start.Name.Space]
			data, sent = list.cache[start.Name.Space]
			if !sent || negotiated || data.feature.Negotiate == nil {

				return mask, rw, stream.PolicyViolation
			}

			if iqStart.Name.Local == "" {
				s.in.d = xmlstream.MultiReader(
					xmlstream.Token(start),
					intstream.Reader(oldDecoder, ws),
				)
			} else {
				s.in.d = xmlstream.MultiReader(
					xmlstream.Token(iqStart),
					xmlstream.Token(start),
					intstream.Reader(oldDecoder, ws),
				)
			}
		} else {

			if doStartTLS && startTLS.Name.Space == ns.StartTLS {
				data = sfData{
					req:     true,
					feature: startTLS,
				}
			} else {

				_, hasSASL2 := list.cache[NSSASL2]
				for _, v := range list.cache {
					if _, ok := s.negotiated[v.feature.Name.Space]; ok || v.feature.Negotiate == nil {

						continue
					}
					if hasSASL2 && v.feature.Name.Space == ns.SASL {

						continue
					}

					if !v.req {
						data = v
						break
					}

					data = v
				}
			}

			if data.feature.Name.Local == "" {
				return Ready, nil, nil
			}
			s.in.d = intstream.Reader(oldDecoder, ws)
		}

		mask, rw, err = data.feature.Negotiate(ctx, s, s.features[data.feature.Name.Space])
		s.in.d = oldDecoder
		if err == nil {
			s.state |= mask
		}
		s.negotiated[data.feature.Name.Space] = struct{}{}

		if err != nil || rw != nil || data.req || s.state&Ready != 0 {
			break
		}
	}

	if !list.req && rw == nil {
		mask |= Ready
	}

	return mask, rw, err
}

type sfData struct {
	req     bool
	feature StreamFeature
}

type streamFeaturesList struct {
	total int
	req   bool

	cache map[string]sfData
}

func getFeature(name xml.Name, features []StreamFeature) (feature StreamFeature, ok bool) {
	for _, f := range features {
		if f.Name == name {
			return f, true
		}
	}
	return feature, false
}

func writeStreamFeatures(ctx context.Context, s *Session, ws bool, features []StreamFeature) (list *streamFeaturesList, err error) {
	var start xml.StartElement
	if ws {

		start.Name = xml.Name{Space: stream.NS, Local: "features"}
	} else {
		start.Name = xml.Name{Local: "stream:features"}
	}
	w := s.TokenWriter()
	defer w.Close()
	if err = w.EncodeToken(start); err != nil {
		return
	}

	list = &streamFeaturesList{
		cache: make(map[string]sfData),
	}

	for _, feature := range features {

		if (s.state&feature.Necessary) == feature.Necessary &&
			(s.state&feature.Prohibited) == 0 {
			var r bool
			r, err = feature.List(ctx, s.out.e, xml.StartElement{
				Name: feature.Name,
			})
			if err != nil {
				return list, err
			}
			list.cache[feature.Name.Space] = sfData{
				req:     r,
				feature: feature,
			}
			if r {
				list.req = true
			}
			list.total++
		}
	}
	if err = w.EncodeToken(start.End()); err != nil {
		return list, err
	}
	if err = w.Flush(); err != nil {
		return list, err
	}
	return list, err
}

func nextElementDecoder(r xml.TokenReader, start xml.StartElement) *xml.Decoder {
	d := xml.NewTokenDecoder(xmlstream.MultiReader(
		xmlstream.Token(start),
		xmlstream.InnerElement(r),
	))

	d.Token()
	return d
}

func readStreamFeatures(ctx context.Context, s *Session, start xml.StartElement, features []StreamFeature) (*streamFeaturesList, error) {
	switch {
	case start.Name.Local != featuresLocal:
		return nil, stream.InvalidXML
	case start.Name.Space != stream.NS:
		return nil, stream.BadNamespacePrefix
	}

	sf := &streamFeaturesList{
		cache: make(map[string]sfData),
	}

parsefeatures:
	for {
		t, err := decl.TrimLeftSpace(s.in.d).Token()
		if err != nil {
			return nil, err
		}
		switch tok := t.(type) {
		case xml.StartElement:
			limitDecoder := nextElementDecoder(s.in.d, tok)

			sf.total++

			s.features[tok.Name.Space] = nil

			feature, ok := getFeature(tok.Name, features)
			if ok {
				req, data, err := feature.Parse(ctx, limitDecoder, &tok)
				if err != nil {
					return nil, err
				}
				sf.req = sf.req || req

				if s.state&feature.Necessary == feature.Necessary &&
					s.state&feature.Prohibited == 0 {

					sf.cache[tok.Name.Space] = sfData{
						req:     req,
						feature: feature,
					}

					s.features[tok.Name.Space] = data
					continue parsefeatures
				}
			}

			_, err := xmlstream.Copy(xmlstream.Discard(), limitDecoder)
			if err != nil {
				return nil, err
			}
		case xml.EndElement:
			if tok.Name.Local == featuresLocal && tok.Name.Space == stream.NS {

				return sf, nil
			}

			return nil, stream.InvalidXML
		default:
			return nil, stream.RestrictedXML
		}
	}
}
