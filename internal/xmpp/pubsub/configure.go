// Copyright 2021 The Mellium Contributors.
// Use of this source code is governed by the BSD 2-clause
// license that can be found in the LICENSE file.

package pubsub

import (
	"context"
	"encoding/xml"
	"errors"
	"fmt"

	"github.com/confund0/siproxygo-lib/internal/xmpp"
	"github.com/confund0/siproxygo-lib/internal/xmpp/form"
	"github.com/confund0/siproxygo-lib/internal/xmpp/jid"
	"github.com/confund0/siproxygo-lib/internal/xmpp/stanza"
	"mellium.im/xmlstream"
)

func GetConfig(ctx context.Context, s *xmpp.Session, node string) (*form.Data, error) {
	return GetConfigIQ(ctx, s, stanza.IQ{}, node)
}

func GetConfigIQ(ctx context.Context, s *xmpp.Session, iq stanza.IQ, node string) (*form.Data, error) {
	return getConfig(ctx, s, iq, node, false)
}

func GetDefaultConfig(ctx context.Context, s *xmpp.Session) (*form.Data, error) {
	return GetDefaultConfigIQ(ctx, s, stanza.IQ{})
}

func GetDefaultConfigIQ(ctx context.Context, s *xmpp.Session, iq stanza.IQ) (*form.Data, error) {
	return getConfig(ctx, s, iq, "", true)
}

func getConfig(ctx context.Context, s *xmpp.Session, iq stanza.IQ, node string, def bool) (*form.Data, error) {
	iq.Type = stanza.GetIQ
	var resp struct {
		XMLName   xml.Name `xml:"http://jabber.org/protocol/pubsub#owner pubsub"`
		Configure struct {
			XMLName xml.Name   `xml:"configure"`
			Data    *form.Data `xml:"jabber:x:data x"`
		} `xml:"configure"`
		Default struct {
			XMLName xml.Name   `xml:"default"`
			Data    *form.Data `xml:"jabber:x:data x"`
		} `xml:"default"`
	}

	start := xml.StartElement{Name: xml.Name{Local: "default"}}
	if !def {
		start = xml.StartElement{Name: xml.Name{Local: "configure"}, Attr: []xml.Attr{{Name: xml.Name{Local: "node"}, Value: node}}}
	}

	err := s.UnmarshalIQElement(ctx, xmlstream.Wrap(
		xmlstream.Wrap(
			nil,
			start,
		),
		xml.StartElement{Name: xml.Name{Space: NSOwner, Local: "pubsub"}},
	), iq, &resp)

	data := resp.Configure.Data
	if def {
		data = resp.Default.Data
	}
	if data == nil && err == nil {
		return nil, errors.New("pubsub: no data form in config reply")
	}
	return data, err
}

func SetConfig(ctx context.Context, s *xmpp.Session, node string, cfg *form.Data) error {
	return SetConfigIQ(ctx, s, stanza.IQ{}, node, cfg)
}

func SetConfigIQ(ctx context.Context, s *xmpp.Session, iq stanza.IQ, node string, cfg *form.Data) error {
	iq.Type = stanza.SetIQ
	data, ok := cfg.Submit()
	if !ok {
		return errors.New("pubsub: set config: a required field has no value")
	}
	return s.UnmarshalIQElement(ctx, xmlstream.Wrap(
		xmlstream.Wrap(
			data,
			xml.StartElement{Name: xml.Name{Local: "configure"}, Attr: []xml.Attr{{Name: xml.Name{Local: "node"}, Value: node}}},
		),
		xml.StartElement{Name: xml.Name{Space: NSOwner, Local: "pubsub"}},
	), iq, nil)
}

func ReconfigureIQ(ctx context.Context, s *xmpp.Session, iq stanza.IQ, node string, opts map[string]string) error {
	cfg, err := GetConfigIQ(ctx, s, iq, node)
	if err != nil {
		return err
	}
	types := make(map[string]form.FieldType)
	cfg.ForFields(func(f form.FieldData) {
		types[f.Var] = f.Type
	})
	for k, v := range opts {
		typ, ok := types[k]
		var val interface{} = v
		switch {
		case !ok:
			return fmt.Errorf("pubsub: reconfigure: node config has no field %q", k)
		case typ == form.TypeBoolean:
			switch v {
			case "1", "true":
				val = true
			case "0", "false":
				val = false
			default:
				return fmt.Errorf("pubsub: reconfigure: field %q: bad boolean %q", k, v)
			}
		case typ == form.TypeJID:
			j, err := jid.Parse(v)
			if err != nil {
				return fmt.Errorf("pubsub: reconfigure: field %q: %w", k, err)
			}
			val = j
		case typ == form.TypeJIDMulti || typ == form.TypeListMulti || typ == form.TypeTextMulti:
			return fmt.Errorf("pubsub: reconfigure: field %q has the multi type %s", k, typ)
		}
		if _, err := cfg.Set(k, val); err != nil {
			return fmt.Errorf("pubsub: reconfigure: field %q: %w", k, err)
		}
	}
	return SetConfigIQ(ctx, s, iq, node, cfg)
}
