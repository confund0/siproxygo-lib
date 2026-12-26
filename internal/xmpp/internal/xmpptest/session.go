// Copyright 2017 The Mellium Contributors.
// Use of this source code is governed by the BSD 2-clause
// license that can be found in the LICENSE file.

package xmpptest

import (
	"context"
	"errors"
	"io"
	"net"
	"strings"

	"github.com/confund0/siproxygo-lib/internal/xmpp"
	intstream "github.com/confund0/siproxygo-lib/internal/xmpp/internal/stream"
	"github.com/confund0/siproxygo-lib/internal/xmpp/jid"
	"github.com/confund0/siproxygo-lib/internal/xmpp/stanza"
	"github.com/confund0/siproxygo-lib/internal/xmpp/stream"
)

func NopNegotiator(state xmpp.SessionState, origin, location jid.JID, streamNS string) xmpp.Negotiator {
	return func(ctx context.Context, in, out *stream.Info, s *xmpp.Session, data interface{}) (xmpp.SessionState, io.ReadWriter, interface{}, error) {

		rc := s.TokenReader()
		defer rc.Close()

		err := intstream.Expect(ctx, in, rc, s.State()&xmpp.Received == xmpp.Received, false)
		if err != nil {
			return state | xmpp.Ready, nil, nil, err
		}
		out.XMLNS = streamNS
		err = intstream.Send(struct {
			io.Reader
			io.Writer
		}{
			Writer: io.Discard,
		}, out, false, stream.DefaultVersion, "", location.String(), origin.String(), "123")

		return state | xmpp.Ready, nil, nil, err
	}
}

func NewClientSession(finalState xmpp.SessionState, origin, location jid.JID, rw io.ReadWriter) *xmpp.Session {
	return newSession(finalState, origin, location, rw, stanza.NSClient)
}

func NewServerSession(finalState xmpp.SessionState, origin, location jid.JID, rw io.ReadWriter) *xmpp.Session {
	return newSession(finalState, origin, location, rw, stanza.NSServer)
}

func newSession(finalState xmpp.SessionState, origin, location jid.JID, rw io.ReadWriter, streamNS string) *xmpp.Session {
	to, from := origin, location
	if finalState&xmpp.Received == xmpp.Received {
		to, from = from, to
	}

	s, err := xmpp.NewSession(
		context.Background(), location, origin,
		struct {
			io.Reader
			io.Writer
		}{
			Reader: io.MultiReader(
				strings.NewReader(`<stream:stream from="`+from.String()+`" to="`+to.String()+`" id="123" version="1.0" xmlns="`+streamNS+`" xmlns:stream="`+stream.NS+`">`),
				rw,
				strings.NewReader(`</stream:stream>`),
			),
			Writer: rw,
		},
		0,
		NopNegotiator(finalState, origin, location, streamNS),
	)
	if err != nil {
		panic(err)
	}
	return s
}

type Option func(*ClientServer)

func ClientState(state xmpp.SessionState) Option {
	return func(c *ClientServer) {
		c.clientState |= state
	}
}

func ServerState(state xmpp.SessionState) Option {
	return func(c *ClientServer) {
		c.serverState |= state
	}
}

func ClientHandler(handler xmpp.Handler) Option {
	return func(c *ClientServer) {
		c.clientHandler = handler
	}
}

func ClientHandlerFunc(handler xmpp.HandlerFunc) Option {
	return ClientHandler(handler)
}

func ServerHandler(handler xmpp.Handler) Option {
	return func(c *ClientServer) {
		c.serverHandler = handler
	}
}

func ServerHandlerFunc(handler xmpp.HandlerFunc) Option {
	return ServerHandler(handler)
}

func ClientJID(j jid.JID) Option {
	return func(c *ClientServer) {
		c.clientJid = j
	}
}

func ServerJID(j jid.JID) Option {
	return func(c *ClientServer) {
		c.serverJid = j
	}
}

type ClientServer struct {
	Client *xmpp.Session
	Server *xmpp.Session

	clientHandler xmpp.Handler
	serverHandler xmpp.Handler
	clientState   xmpp.SessionState
	serverState   xmpp.SessionState

	clientJid jid.JID
	serverJid jid.JID

	clientConn, serverConn net.Conn
	done                   chan error
}

func NewClientServer(opts ...Option) *ClientServer {
	cs := &ClientServer{
		serverState: xmpp.Received,
		clientJid:   jid.MustParse("test@example.net"),
		serverJid:   jid.MustParse("example.net"),
	}
	for _, opt := range opts {
		opt(cs)
	}

	cs.clientConn, cs.serverConn = net.Pipe()
	cs.done = make(chan error, 2)
	cs.Client = NewClientSession(cs.clientState, cs.clientJid, cs.serverJid, cs.clientConn)
	cs.Server = NewServerSession(cs.serverState, cs.clientJid, cs.serverJid, cs.serverConn)

	go func() {
		err := cs.Client.Serve(cs.clientHandler)
		cs.clientConn.Close()
		cs.done <- err
	}()
	go func() {
		err := cs.Server.Serve(cs.serverHandler)
		cs.serverConn.Close()
		cs.done <- err
	}()
	return cs
}

func (cs *ClientServer) Close() error {
	errs := []error{
		cs.Client.Close(),
		cs.Server.Close(),
		cs.clientConn.Close(),
		cs.serverConn.Close(),
	}
	errs = append(errs, <-cs.done, <-cs.done)
	return errors.Join(errs...)
}
