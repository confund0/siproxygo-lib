// Copyright 2016 The Mellium Contributors.
// Use of this source code is governed by the BSD 2-clause
// license that can be found in the LICENSE file.

package xmpp

import (
	"context"
	"fmt"
	"io"

	"github.com/confund0/siproxygo-lib/internal/xmpp/internal/attr"
	intstream "github.com/confund0/siproxygo-lib/internal/xmpp/internal/stream"
	"github.com/confund0/siproxygo-lib/internal/xmpp/internal/wskey"
	"github.com/confund0/siproxygo-lib/internal/xmpp/jid"
	"github.com/confund0/siproxygo-lib/internal/xmpp/stanza"
	"github.com/confund0/siproxygo-lib/internal/xmpp/stream"
)

type Negotiator func(ctx context.Context, in, out *stream.Info, session *Session, data interface{}) (mask SessionState, rw io.ReadWriter, cache interface{}, err error)

type StreamConfig struct {
	Lang string

	Features []StreamFeature

	TeeIn, TeeOut io.Writer
}

func NewNegotiator(cfg func(*Session, *StreamConfig) StreamConfig) Negotiator {
	return negotiator(cfg)
}

type negotiatorState struct {
	doRestart bool
	cancelTee context.CancelFunc

	listed bool
}

func negotiator(f func(*Session, *StreamConfig) StreamConfig) Negotiator {
	cfg := f(nil, nil)
	return func(ctx context.Context, in, out *stream.Info, s *Session, data interface{}) (mask SessionState, rw io.ReadWriter, restartNext interface{}, err error) {
		nState, ok := data.(negotiatorState)

		if !ok {
			nState = negotiatorState{
				doRestart: true,
				cancelTee: nil,
			}
		}

		wsCtx := ctx.Value(wskey.Key{})
		websocket := wsCtx != nil

		c := s.Conn()

		if _, ok := c.(teeConn); !ok && (cfg.TeeIn != nil || cfg.TeeOut != nil) {

			if nState.cancelTee != nil {
				nState.cancelTee()
			}

			ctx, cancel := context.WithCancel(context.Background())
			c = newTeeConn(ctx, c, cfg.TeeIn, cfg.TeeOut)
			nState.cancelTee = cancel
			return mask, c, nState, err
		}

		if nState.doRestart {
			if (s.state & Received) == Received {

				location := s.LocalAddr()
				origin := s.RemoteAddr()
				err = intstream.Expect(ctx, in, s.in.d, s.State()&Received == Received, websocket)
				if err != nil {
					nState.doRestart = false
					return mask, nil, nState, err
				}

				switch {
				case s.state&S2S == 0 && origin.Equal(jid.JID{}):

				case !origin.Equal(s.in.Info.From):
					return mask, nil, nState, fmt.Errorf("xmpp: stream origin %s does not match previously set origin %s", s.in.Info.From, origin)
				}
				switch {
				case location.Equal(jid.JID{}):

				case !location.Equal(s.in.Info.To):
					return mask, nil, nState, fmt.Errorf("xmpp: stream location %s does not match previously set location %s", s.in.Info.To, location)
				}

				location = in.To
				origin = in.From

				if s.State()&S2S == S2S {
					out.XMLNS = stanza.NSServer
				} else {
					out.XMLNS = stanza.NSClient
				}
				err = intstream.Send(s.Conn(), out, websocket, stream.DefaultVersion, cfg.Lang, origin.String(), location.String(), attr.RandomID())
				if err != nil {
					nState.doRestart = false
					return mask, nil, nState, err
				}
			} else {

				local := s.LocalAddr()
				origin := local.Bare()
				location := s.RemoteAddr()
				if s.State()&S2S == S2S {
					out.XMLNS = stanza.NSServer
				} else {
					out.XMLNS = stanza.NSClient
				}

				from := ""
				if s.State()&Secure != 0 && origin.Localpart() != "" {
					from = origin.String()
				}
				err = intstream.Send(s.Conn(), out, websocket, stream.DefaultVersion, cfg.Lang, location.String(), from, "")
				if err != nil {
					nState.doRestart = false
					return mask, nil, nState, err
				}

				s.in.Info.To = jid.JID{}
				err = intstream.Expect(ctx, in, s.in.d, s.State()&Received == Received, websocket)
				if err != nil {
					nState.doRestart = false
					return mask, nil, nState, err
				}

				if !location.Equal(s.in.Info.From) {

					s.log.Debug("stream from differs", "want", location.String(), "got", s.in.Info.From.String())
				}
				if !s.in.Info.To.Equal(jid.JID{}) && !origin.Equal(s.in.Info.To) {

					return mask, nil, nState, fmt.Errorf("xmpp: stream origin %s does not match previously set origin %s", s.in.Info.To, origin)
				}

				s.in.Info.To = local
				s.in.Info.From = location
			}
		}

		cfg = f(s, &cfg)

		first := !nState.listed
		nState.listed = true
		mask, rw, err = negotiateFeatures(ctx, s, first, websocket, cfg.Features)
		nState.doRestart = rw != nil
		return mask, rw, nState, err
	}
}
