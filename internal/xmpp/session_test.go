// Copyright 2017 The Mellium Contributors.
// Use of this source code is governed by the BSD 2-clause
// license that can be found in the LICENSE file.

package xmpp_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/confund0/siproxygo-lib/internal/xmpp"
	intstream "github.com/confund0/siproxygo-lib/internal/xmpp/internal/stream"
	"github.com/confund0/siproxygo-lib/internal/xmpp/internal/xmpptest"
	"github.com/confund0/siproxygo-lib/internal/xmpp/jid"
	"github.com/confund0/siproxygo-lib/internal/xmpp/stanza"
	"github.com/confund0/siproxygo-lib/internal/xmpp/stream"
	"mellium.im/xmlstream"
)

var _ fmt.Stringer = xmpp.SessionState(0)

func TestClosedInputStream(t *testing.T) {
	for i := 0; i <= math.MaxUint8; i++ {
		t.Run(fmt.Sprintf("%d", i), func(t *testing.T) {
			mask := xmpp.SessionState(i)
			buf := new(bytes.Buffer)
			s := xmpptest.NewClientSession(mask, jid.MustParse(`test@example.net`), jid.MustParse(`example.net`), buf)
			r := s.TokenReader()
			defer r.Close()

			_, err := r.Token()
			switch {
			case mask&xmpp.InputStreamClosed == xmpp.InputStreamClosed && err != xmpp.ErrInputStreamClosed:
				t.Errorf("Unexpected error: want=`%v', got=`%v'", xmpp.ErrInputStreamClosed, err)
			case mask&xmpp.InputStreamClosed == 0 && err != io.EOF:
				t.Errorf("Unexpected error: `%v'", err)
			}
		})
	}
}

func TestClosedOutputStream(t *testing.T) {
	for i := 0; i <= math.MaxUint8; i++ {
		t.Run(fmt.Sprintf("%d", i), func(t *testing.T) {
			mask := xmpp.SessionState(i)
			buf := new(bytes.Buffer)
			s := xmpptest.NewClientSession(mask, jid.MustParse(`test@example.net`), jid.MustParse(`example.net`), buf)
			w := s.TokenWriter()
			defer w.Close()

			switch err := w.EncodeToken(xml.CharData("chartoken")); {
			case mask&xmpp.OutputStreamClosed == xmpp.OutputStreamClosed && err != xmpp.ErrOutputStreamClosed:
				t.Errorf("Unexpected error: want=`%v', got=`%v'", xmpp.ErrOutputStreamClosed, err)
			case mask&xmpp.OutputStreamClosed == 0 && err != nil:
				t.Errorf("Unexpected error: `%v'", err)
			}
			switch err := w.Flush(); {
			case mask&xmpp.OutputStreamClosed == xmpp.OutputStreamClosed && err != xmpp.ErrOutputStreamClosed:
				t.Errorf("Unexpected error flushing: want=`%v', got=`%v'", xmpp.ErrOutputStreamClosed, err)
			case mask&xmpp.OutputStreamClosed == 0 && err != nil:
				t.Errorf("Unexpected error: `%v'", err)
			}
		})
	}
}

func TestNilNegotiatorPanics(t *testing.T) {
	defer func() {
		if r := recover(); r == nil {
			t.Error("Expected panic, did not get one")
		}
	}()
	xmpp.NewSession(context.Background(), jid.JID{}, jid.JID{}, nil, 0, nil)
}

var errTestNegotiate = errors.New("a test error")

func errNegotiator(ctx context.Context, _, _ *stream.Info, session *xmpp.Session, data interface{}) (mask xmpp.SessionState, rw io.ReadWriter, cache interface{}, err error) {
	err = errTestNegotiate
	return mask, rw, cache, err
}

type negotiateTestCase struct {
	negotiator   xmpp.Negotiator
	in           string
	out          string
	location     jid.JID
	origin       jid.JID
	err          error
	initialState xmpp.SessionState
	finalState   xmpp.SessionState
}

var readyFeature = xmpp.StreamFeature{
	Name: xml.Name{Space: "urn:example", Local: "ready"},
	Parse: func(ctx context.Context, d *xml.Decoder, start *xml.StartElement) (bool, interface{}, error) {
		_, err := d.Token()
		return false, nil, err
	},
	Negotiate: func(ctx context.Context, session *xmpp.Session, data interface{}) (xmpp.SessionState, io.ReadWriter, error) {
		return xmpp.Ready, nil, nil
	},
}

var negotiateTests = [...]negotiateTestCase{
	0: {negotiator: errNegotiator, err: errTestNegotiate},
	1: {
		negotiator: xmpp.NewNegotiator(func(*xmpp.Session, *xmpp.StreamConfig) xmpp.StreamConfig {
			return xmpp.StreamConfig{
				Features: []xmpp.StreamFeature{xmpp.StartTLS(nil)},
			}
		}),
		in:  `<stream:stream id='316732270768047465' version='1.0' xml:lang='en' xmlns:stream='http://etherx.jabber.org/streams' xmlns='jabber:client'><stream:features><other/></stream:features>`,
		out: `<?xml version="1.0" encoding="UTF-8"?><stream:stream xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams' version='1.0'><starttls xmlns='urn:ietf:params:xml:ns:xmpp-tls'/>`,
		err: errors.New("XML syntax error on line 1: unexpected EOF"),
	},
	2: {
		negotiator: xmpp.NewNegotiator(func(*xmpp.Session, *xmpp.StreamConfig) xmpp.StreamConfig {
			return xmpp.StreamConfig{}
		}),
		in:  `<stream:stream id='316732270768047465' version='1.0' xml:lang='en' xmlns:stream='http://etherx.jabber.org/streams' xmlns='jabber:client'><stream:features><other/></stream:features>`,
		out: `<?xml version="1.0" encoding="UTF-8"?><stream:stream xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams' version='1.0'>`,
		err: errors.New("xmpp: features advertised out of order"),
	},
	3: {
		negotiator: xmpp.NewNegotiator(func(*xmpp.Session, *xmpp.StreamConfig) xmpp.StreamConfig {
			return xmpp.StreamConfig{
				Features: []xmpp.StreamFeature{readyFeature},
			}
		}),
		in:           `<stream:stream id='316732270768047465' version='1.0' xml:lang='en' xmlns:stream='http://etherx.jabber.org/streams' xmlns='jabber:server'><stream:features><ready xmlns='urn:example'/></stream:features>`,
		out:          `<?xml version="1.0" encoding="UTF-8"?><stream:stream xmlns='jabber:server' xmlns:stream='http://etherx.jabber.org/streams' version='1.0'>`,
		initialState: xmpp.S2S,
		finalState:   xmpp.Ready | xmpp.S2S,
	},
}

func TestNegotiator(t *testing.T) {
	for i, tc := range negotiateTests {
		t.Run(strconv.Itoa(i), func(t *testing.T) {
			buf := &bytes.Buffer{}
			rw := struct {
				io.Reader
				io.Writer
			}{
				Reader: strings.NewReader(tc.in),
				Writer: buf,
			}
			session, err := xmpp.NewSession(context.Background(), tc.location, tc.origin, rw, tc.initialState, tc.negotiator)
			if ((err == nil || tc.err == nil) && (err != nil || tc.err != nil)) && err.Error() != tc.err.Error() {
				t.Errorf("unexpected error: want=%q, got=%q", tc.err, err)
			}
			if out := buf.String(); out != tc.out {
				t.Errorf("unexpected output:\nwant=%q,\n got=%q", tc.out, out)
			}
			if s := session.State(); s != tc.finalState {
				t.Errorf("unexpected state: want=%v, got=%v", tc.finalState, s)
			}
		})
	}
}

func restartFeature(notify chan<- struct{}) xmpp.StreamFeature {
	return xmpp.StreamFeature{
		Name: xml.Name{Space: "urn:example", Local: "restart"},
		Parse: func(ctx context.Context, d *xml.Decoder, start *xml.StartElement) (bool, any, error) {
			_, err := d.Token()
			return false, nil, err
		},
		Negotiate: func(ctx context.Context, s *xmpp.Session, data any) (xmpp.SessionState, io.ReadWriter, error) {
			if notify != nil {
				notify <- struct{}{}
			}
			return 0, s.Conn(), nil
		},
	}
}

type gatedReader struct {
	r1   io.Reader
	r2   io.Reader
	gate chan struct{}
	open bool
}

func (gr *gatedReader) Read(p []byte) (int, error) {
	n, err := gr.r1.Read(p)
	switch {
	case errors.Is(err, io.EOF) && n == 0:
		if !gr.open {
			<-gr.gate
			gr.open = true
		}
		return gr.r2.Read(p)
	case errors.Is(err, io.EOF):
		return n, nil
	}
	return n, err
}

func TestSession_OptionalRestartNotReady(t *testing.T) {
	const hdr = `<stream:stream id='316732270768047465' version='1.0' xml:lang='en' xmlns:stream='http://etherx.jabber.org/streams' xmlns='jabber:server'>`
	for name, tc := range map[string]struct {
		in2   string
		err   error
		state xmpp.SessionState
	}{
		"restart":       {in2: hdr + `<stream:features/>`, state: xmpp.Ready},
		"no new stream": {err: io.EOF},
	} {
		t.Run(name, func(t *testing.T) {
			buf := &bytes.Buffer{}
			gate := make(chan struct{}, 1)
			rw := struct {
				io.Reader
				io.Writer
			}{
				Reader: &gatedReader{
					r1:   strings.NewReader(hdr + `<stream:features><restart xmlns='urn:example'/></stream:features>`),
					r2:   strings.NewReader(tc.in2),
					gate: gate,
				},
				Writer: buf,
			}
			session, err := xmpp.NewClientSession(context.Background(), jid.JID{}, rw, restartFeature(gate))
			if !errors.Is(err, tc.err) {
				t.Errorf("unexpected error: %v (want %v)", err, tc.err)
			}
			if n := strings.Count(buf.String(), "<stream:stream"); n != 2 {
				t.Errorf("got %d stream headers, want 2 (a restart): %q", n, buf.String())
			}
			if s := session.State(); s != tc.state {
				t.Errorf("unexpected state: %v (want %v)", s, tc.state)
			}
		})
	}
}

func TestRFC6120_11_7_FeaturesWhitespace(t *testing.T) {
	const header = `<stream:stream id='316732270768047465' version='1.0' xml:lang='en' xmlns:stream='http://etherx.jabber.org/streams' xmlns='jabber:server'>`
	for name, tc := range map[string]struct {
		in      string
		wantErr bool
	}{
		"before features":      {in: header + "\n  " + `<stream:features><ready xmlns='urn:example'/></stream:features>`},
		"inside features":      {in: header + `<stream:features>` + "\n  " + `<ready xmlns='urn:example'/>` + "\n  " + `</stream:features>`},
		"text before features": {in: header + "\n x " + `<stream:features><ready xmlns='urn:example'/></stream:features>`, wantErr: true},
		"text inside features": {in: header + `<stream:features>` + "\n x " + `<ready xmlns='urn:example'/></stream:features>`, wantErr: true},
	} {
		t.Run(name, func(t *testing.T) {
			rw := struct {
				io.Reader
				io.Writer
			}{
				Reader: strings.NewReader(tc.in),
				Writer: &bytes.Buffer{},
			}
			negotiator := xmpp.NewNegotiator(func(*xmpp.Session, *xmpp.StreamConfig) xmpp.StreamConfig {
				return xmpp.StreamConfig{
					Features: []xmpp.StreamFeature{readyFeature},
				}
			})
			session, err := xmpp.NewSession(context.Background(), jid.JID{}, jid.JID{}, rw, xmpp.S2S, negotiator)
			if tc.wantErr {
				if err == nil {
					t.Fatal("want an error for text, got nil")
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if s := session.State(); s != xmpp.Ready|xmpp.S2S {
				t.Errorf("unexpected state: want=%v, got=%v", xmpp.Ready|xmpp.S2S, s)
			}
		})
	}
}

const invalidIQ = `<iq xmlns="jabber:client" type="error" id="1234"><error type="cancel"><service-unavailable xmlns="urn:ietf:params:xml:ns:xmpp-stanzas"></service-unavailable></error></iq>`

var failHandler xmpp.HandlerFunc = func(r xmlstream.TokenReadEncoder, t *xml.StartElement) error {
	return errors.New("session_test: FAILED")
}

var serveTests = [...]struct {
	handler  xmpp.Handler
	out      string
	in       string
	err      error
	state    xmpp.SessionState
	serverNS bool
}{
	0: {
		in:  `<test></test>`,
		out: `</stream:stream>`,
	},
	1: {
		in:  `a`,
		out: badFormatOut,
		err: stream.BadFormat,
	},
	2: {
		in:  `<iq type="get" id="1234"><unknownpayload xmlns="unknown"/></iq>`,
		out: invalidIQ + `</stream:stream>`,
	},
	3: {
		handler: xmpp.HandlerFunc(func(rw xmlstream.TokenReadEncoder, start *xml.StartElement) error {
			_, err := xmlstream.Copy(rw, stanza.IQ{
				ID:   "1234",
				Type: stanza.ResultIQ,
			}.Wrap(nil))
			return err
		}),
		in:  `<iq type="get" id="1234"><unknownpayload xmlns="unknown"/></iq>`,
		out: `<iq xmlns="jabber:client" type="result" id="1234"></iq></stream:stream>`,
	},
	4: {
		handler: xmpp.HandlerFunc(func(rw xmlstream.TokenReadEncoder, start *xml.StartElement) error {
			_, err := xmlstream.Copy(rw, stanza.IQ{
				ID:   "wrongid",
				Type: stanza.ResultIQ,
			}.Wrap(nil))
			return err
		}),
		in:  `<iq type="get" id="1234"><unknownpayload xmlns="unknown"/></iq>`,
		out: `<iq xmlns="jabber:client" type="result" id="wrongid"></iq>` + invalidIQ + `</stream:stream>`,
	},
	5: {
		handler: xmpp.HandlerFunc(func(rw xmlstream.TokenReadEncoder, start *xml.StartElement) error {
			_, err := xmlstream.Copy(rw, stanza.IQ{
				ID:   "1234",
				Type: stanza.ErrorIQ,
			}.Wrap(nil))
			return err
		}),
		in:  `<iq type="get" id="1234"><unknownpayload xmlns="unknown"/></iq>`,
		out: `<iq xmlns="jabber:client" type="error" id="1234"></iq></stream:stream>`,
	},
	6: {
		handler: xmpp.HandlerFunc(func(rw xmlstream.TokenReadEncoder, start *xml.StartElement) error {
			_, err := xmlstream.Copy(rw, stanza.IQ{
				ID:   "1234",
				Type: stanza.GetIQ,
			}.Wrap(nil))
			return err
		}),
		in:  `<iq type="get" id="1234"><unknownpayload xmlns="unknown"/></iq>`,
		out: `<iq xmlns="jabber:client" type="get" id="1234"></iq>` + invalidIQ + `</stream:stream>`,
	},
	7: {
		handler: xmpp.HandlerFunc(func(rw xmlstream.TokenReadEncoder, start *xml.StartElement) error {
			for _, attr := range start.Attr {
				if attr.Name.Local == "from" && attr.Value != "" {
					panic("expected attr to be normalized")
				}
			}
			return nil
		}),
		in:  `<iq from="test@example.net"></iq>`,
		out: `</stream:stream>`,
	},
	8: {
		handler: xmpp.HandlerFunc(func(rw xmlstream.TokenReadEncoder, start *xml.StartElement) error {
			for _, attr := range start.Attr {
				if attr.Name.Local == "from" && attr.Value == "" {
					panic("expected attr not to be normalized")
				}
			}
			return nil
		}),
		in:  `<iq from="test@example.net/test"></iq>`,
		out: `</stream:stream>`,
	},
	9: {
		handler: xmpp.HandlerFunc(func(rw xmlstream.TokenReadEncoder, start *xml.StartElement) error {
			for _, attr := range start.Attr {
				if attr.Name.Local == "from" && attr.Value == "" {
					panic("expected attr not to be normalized")
				}
			}
			return nil
		}),
		in:  `<iq from="test2@example.net"></iq>`,
		out: `</stream:stream>`,
	},
	10: {
		handler: xmpp.HandlerFunc(func(rw xmlstream.TokenReadEncoder, start *xml.StartElement) error {
			for _, attr := range start.Attr {
				if attr.Name.Local == "from" && attr.Value == "" {
					panic("expected attr not to be normalized")
				}
			}
			return nil
		}),
		in:  `<iq from="test@example.com"></iq>`,
		out: `</stream:stream>`,
	},
	11: {
		handler: failHandler,
		in:      "\n\t \r\n \t  ",
		out:     `</stream:stream>`,
	},
	12: {
		handler: xmpp.HandlerFunc(func(rw xmlstream.TokenReadEncoder, start *xml.StartElement) error {
			if start.Name.Space == stream.NS || start.Name.Space == "stream" {
				return fmt.Errorf("handler should never receive stream namespaced elements but got %v", start)
			}
			return nil
		}),
		in:  `<stream:error xmlns:stream="` + stream.NS + `"><not-well-formed xmlns='urn:ietf:params:xml:ns:xmpp-streams'/></stream:error>`,
		out: `</stream:stream>`,
		err: stream.NotWellFormed,
	},
	13: {
		handler: xmpp.HandlerFunc(func(rw xmlstream.TokenReadEncoder, start *xml.StartElement) error {
			if start.Name.Space == stream.NS || start.Name.Space == "stream" {
				return fmt.Errorf("handler should never receive stream namespaced elements but got %v", start)
			}
			return nil
		}),
		in:  `<stream:unknown xmlns:stream="` + stream.NS + `"/>`,
		out: `<error xmlns="http://etherx.jabber.org/streams"><unsupported-stanza-type xmlns="urn:ietf:params:xml:ns:xmpp-streams"></unsupported-stanza-type></error></stream:stream>`,
		err: intstream.ErrUnknownStreamElement,
	},
	14: {

		handler: xmpp.HandlerFunc(func(rw xmlstream.TokenReadEncoder, start *xml.StartElement) error {
			if start.Name.Local == "b" {
				return nil
			}

			err := rw.EncodeToken(*start)
			if err != nil {
				return err
			}
			_, err = xmlstream.Copy(rw, rw)
			return err
		}),
		in:  `<a>test</a><b></b>`,
		out: `<a xmlns="jabber:client">test</a></stream:stream>`,
	},
	15: {

		handler: xmpp.HandlerFunc(func(rw xmlstream.TokenReadEncoder, start *xml.StartElement) error {
			_, err := xmlstream.Copy(rw, stanza.IQ{
				ID:   "1234",
				Type: stanza.ResultIQ,
			}.Wrap(nil))
			return err
		}),
		in:       `<iq type="get" id="1234"><unknownpayload xmlns="unknown"/></iq>`,
		out:      `<iq xmlns="jabber:server" type="result" id="1234" from="test@example.net"></iq></stream:stream>`,
		state:    xmpp.S2S,
		serverNS: true,
	},
	16: {

		handler: xmpp.HandlerFunc(func(rw xmlstream.TokenReadEncoder, start *xml.StartElement) error {
			_, err := xmlstream.Copy(rw, stanza.IQ{
				ID:   "1234",
				From: jid.MustParse("from@example.net"),
				Type: stanza.ResultIQ,
			}.Wrap(nil))
			return err
		}),
		in:       `<iq type="get" id="1234"><unknownpayload xmlns="unknown"/></iq>`,
		out:      `<iq xmlns="jabber:server" type="result" from="from@example.net" id="1234"></iq></stream:stream>`,
		state:    xmpp.S2S,
		serverNS: true,
	},
}

func TestServe(t *testing.T) {
	for i, tc := range serveTests {
		t.Run(strconv.Itoa(i), func(t *testing.T) {
			out := &bytes.Buffer{}
			in := strings.NewReader(tc.in)
			var s *xmpp.Session
			if tc.serverNS {
				s = xmpptest.NewServerSession(tc.state, jid.MustParse(`test@example.net`), jid.MustParse(`example.net`), struct {
					io.Reader
					io.Writer
				}{
					Reader: in,
					Writer: out,
				})
			} else {
				s = xmpptest.NewClientSession(tc.state, jid.MustParse(`test@example.net`), jid.MustParse(`example.net`), struct {
					io.Reader
					io.Writer
				}{
					Reader: in,
					Writer: out,
				})
			}

			err := s.Serve(tc.handler)
			if !errors.Is(err, tc.err) {
				t.Errorf("unexpected error: want=%v, got=%v", tc.err, err)
			}
			if s := out.String(); s != tc.out {
				t.Errorf("unexpected output:\nwant=%s,\n got=%s", tc.out, s)
			}
			if l := in.Len(); l != 0 {
				t.Errorf("did not finish read, %d bytes left", l)
			}
		})
	}
}

func errorStartTLS(err error) xmpp.StreamFeature {
	startTLS := xmpp.StartTLS(nil)
	startTLS.Negotiate = func(ctx context.Context, session *xmpp.Session, data interface{}) (xmpp.SessionState, io.ReadWriter, error) {
		session.Encode(ctx, err)
		return 0, nil, nil
	}
	return startTLS
}

func TestNegotiateStreamError(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	clientConn, serverConn := net.Pipe()
	clientJID := jid.MustParse("me@example.net")
	semaphore := make(chan struct{})
	go func() {
		defer close(semaphore)

		_, err := xmpp.ReceiveSession(ctx, serverConn, 0, xmpp.NewNegotiator(func(*xmpp.Session, *xmpp.StreamConfig) xmpp.StreamConfig {
			return xmpp.StreamConfig{
				Features: []xmpp.StreamFeature{errorStartTLS(stream.Conflict)},
			}
		}))
		if err != nil {
			t.Logf("error receiving session: %v", err)
		}
	}()
	_, err := xmpp.NewSession(ctx, clientJID, clientJID.Bare(), clientConn, 0, xmpp.NewNegotiator(func(*xmpp.Session, *xmpp.StreamConfig) xmpp.StreamConfig {
		return xmpp.StreamConfig{
			Features: []xmpp.StreamFeature{xmpp.StartTLS(nil)},
		}
	}))
	if !errors.Is(err, stream.Conflict) {
		t.Errorf("unexpected client err: want=%v, got=%v", stream.Conflict, err)
	}

	clientConn.Close()
	<-semaphore
}

type writeSignalConn struct {
	net.Conn
	writing chan struct{}
}

func (c writeSignalConn) Write(p []byte) (int, error) {
	select {
	case c.writing <- struct{}{}:
	default:
	}
	return c.Conn.Write(p)
}

func waitOrFatal(t *testing.T, ch <-chan struct{}, what string) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(2 * time.Second):
		t.Fatalf("timeout waiting for %s", what)
	}
}

func TestSession_CloseWhileReaderWaitsOnState(t *testing.T) {
	ours, peer := net.Pipe()
	t.Cleanup(func() {
		ours.Close()
		peer.Close()
	})
	rw := writeSignalConn{Conn: ours, writing: make(chan struct{}, 1)}
	s := xmpptest.NewClientSession(xmpp.Ready, jid.MustParse(`test@example.net`), jid.MustParse(`example.net`), rw)

	gotA := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	go func() {
		_ = s.Serve(xmpp.HandlerFunc(func(xmlstream.TokenReadEncoder, *xml.StartElement) error {
			once.Do(func() {
				close(gotA)
				<-release
			})
			return nil
		}))
	}()

	if _, err := io.WriteString(peer, `<message id="a"/>`); err != nil {
		t.Fatalf("error writing stanza A: %v", err)
	}
	waitOrFatal(t, gotA, "handler of stanza A")

	closed := make(chan error, 1)
	go func() {
		closed <- s.Close()
	}()
	waitOrFatal(t, rw.writing, "Close to start writing")

	go func() {
		if _, err := io.WriteString(peer, `<message id="b"/>`); err != nil {
			return
		}
		_, _ = io.Copy(io.Discard, peer)
	}()
	close(release)

	select {
	case err := <-closed:
		if err != nil {
			t.Fatalf("unexpected error from Close: %v", err)
		}
	case <-time.After(2 * time.Second):
		ours.Close()
		peer.Close()
		t.Fatal("Close did not return: deadlock with the reader")
	}
}

func TestSession_ServeNilAfterCloseAndConnClose(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("error listening: %v", err)
	}
	defer ln.Close()
	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("error dialing: %v", err)
	}
	defer conn.Close()
	peer, err := ln.Accept()
	if err != nil {
		t.Fatalf("error accepting: %v", err)
	}
	defer peer.Close()
	go func() {
		_, _ = io.Copy(io.Discard, peer)
	}()

	s := xmpptest.NewClientSession(xmpp.Ready, jid.MustParse(`test@example.net`), jid.MustParse(`example.net`), conn)
	served := make(chan error, 1)
	go func() {
		served <- s.Serve(nil)
	}()

	if err := s.Close(); err != nil {
		t.Fatalf("unexpected error from Close: %v", err)
	}
	if err := conn.Close(); err != nil {
		t.Fatalf("unexpected error closing conn: %v", err)
	}
	select {
	case err := <-served:
		if err != nil {
			t.Fatalf("want nil from Serve, got: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Serve did not return")
	}
}

type startThenErr struct {
	start xml.StartElement
	err   error
	done  bool
}

func (r *startThenErr) Token() (xml.Token, error) {
	if !r.done {
		r.done = true
		return r.start, nil
	}
	return nil, r.err
}

type halfWriter struct {
	start xml.StartElement
	err   error
}

func (h halfWriter) WriteXML(w xmlstream.TokenWriter) (int, error) {
	if err := w.EncodeToken(h.start); err != nil {
		return 0, err
	}
	return 1, h.err
}

func dialedSession(t *testing.T) (*xmpp.Session, net.Conn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("error listening: %v", err)
	}
	t.Cleanup(func() { ln.Close() })
	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("error dialing: %v", err)
	}
	t.Cleanup(func() { conn.Close() })
	peer, err := ln.Accept()
	if err != nil {
		t.Fatalf("error accepting: %v", err)
	}
	t.Cleanup(func() { peer.Close() })

	ready := func(context.Context, *stream.Info, *stream.Info, *xmpp.Session, interface{}) (xmpp.SessionState, io.ReadWriter, interface{}, error) {
		return xmpp.Ready, nil, nil, nil
	}
	s, err := xmpp.NewSession(context.Background(), jid.MustParse("example.net"), jid.MustParse("test@example.net/res"), conn, 0, ready)
	if err != nil {
		t.Fatalf("error creating session: %v", err)
	}
	return s, peer
}

func TestSession_HalfStanzaClosesOutput(t *testing.T) {
	t.Run("Send", func(t *testing.T) {
		s, peer := dialedSession(t)
		got := make(chan []byte, 1)
		go func() {
			b, _ := io.ReadAll(peer)
			got <- b
		}()

		readErr := errors.New("payload broke")
		r := &startThenErr{start: xml.StartElement{Name: xml.Name{Local: "message"}}, err: readErr}
		if err := s.Send(context.Background(), r); !errors.Is(err, readErr) {
			t.Fatalf("first Send: want=%v, got=%v", readErr, err)
		}

		if err := s.Send(context.Background(), stanza.Message{ID: "ok"}.Wrap(nil)); !errors.Is(err, xmpp.ErrOutputStreamClosed) {
			t.Fatalf("second Send: want=%v, got=%v", xmpp.ErrOutputStreamClosed, err)
		}

		select {
		case b := <-got:
			if bytes.Contains(b, []byte(`id="ok"`)) {
				t.Fatalf("peer saw a second stanza inside the open one: %q", b)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("peer read did not end")
		}
	})

	t.Run("Encode", func(t *testing.T) {
		s, peer := dialedSession(t)
		go func() { _, _ = io.Copy(io.Discard, peer) }()

		readErr := errors.New("payload broke")
		h := halfWriter{start: xml.StartElement{Name: xml.Name{Local: "foo"}}, err: readErr}
		if err := s.Encode(context.Background(), h); !errors.Is(err, readErr) {
			t.Fatalf("Encode: want=%v, got=%v", readErr, err)
		}
		if err := s.Send(context.Background(), stanza.Message{ID: "ok"}.Wrap(nil)); !errors.Is(err, xmpp.ErrOutputStreamClosed) {
			t.Fatalf("Send after broken Encode: want=%v, got=%v", xmpp.ErrOutputStreamClosed, err)
		}
	})

	t.Run("MismatchedEnd", func(t *testing.T) {
		s, peer := dialedSession(t)
		got := make(chan []byte, 1)
		go func() {
			b, _ := io.ReadAll(peer)
			got <- b
		}()

		start := xml.StartElement{Name: xml.Name{Local: "message"}}
		r := xmlstream.Token(xml.EndElement{Name: xml.Name{Local: "x"}})
		if err := s.SendElement(context.Background(), r, start); err == nil {
			t.Fatal("SendElement with a mismatched end tag: want an error, got nil")
		}
		if err := s.Send(context.Background(), stanza.Message{ID: "ok"}.Wrap(nil)); !errors.Is(err, xmpp.ErrOutputStreamClosed) {
			t.Fatalf("second Send: want=%v, got=%v", xmpp.ErrOutputStreamClosed, err)
		}

		select {
		case b := <-got:
			if bytes.Contains(b, []byte(`id="ok"`)) {
				t.Fatalf("peer saw a second stanza inside the open one: %q", b)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("peer read did not end")
		}
	})
}

func TestSession_HalfStanzaServeError(t *testing.T) {
	s, peer := dialedSession(t)
	go func() { _, _ = io.Copy(io.Discard, peer) }()

	served := make(chan error, 1)
	go func() { served <- s.Serve(nil) }()

	readErr := errors.New("payload broke")
	r := &startThenErr{start: xml.StartElement{Name: xml.Name{Local: "message"}}, err: readErr}
	if err := s.Send(context.Background(), r); !errors.Is(err, readErr) {
		t.Fatalf("Send: want=%v, got=%v", readErr, err)
	}

	select {
	case err := <-served:
		if !errors.Is(err, readErr) {
			t.Fatalf("Serve: want=%v, got=%v", readErr, err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Serve did not return")
	}
}

func TestSession_NoWriteAfterClose(t *testing.T) {
	var buf bytes.Buffer
	s := xmpptest.NewClientSession(xmpp.Ready, jid.MustParse(`test@example.net`), jid.MustParse(`example.net`), struct {
		io.Reader
		io.Writer
	}{
		Reader: strings.NewReader(""),
		Writer: &buf,
	})
	if err := s.Close(); err != nil {
		t.Fatalf("unexpected error from Close: %v", err)
	}
	closed := buf.Len()

	ctx := context.Background()
	msg := stanza.Message{Type: stanza.ChatMessage}
	if err := s.Encode(ctx, msg); !errors.Is(err, xmpp.ErrOutputStreamClosed) {
		t.Errorf("Encode: want=%v, got=%v", xmpp.ErrOutputStreamClosed, err)
	}
	if err := s.EncodeElement(ctx, msg, xml.StartElement{Name: xml.Name{Local: "message"}}); !errors.Is(err, xmpp.ErrOutputStreamClosed) {
		t.Errorf("EncodeElement: want=%v, got=%v", xmpp.ErrOutputStreamClosed, err)
	}
	if err := s.Send(ctx, msg.Wrap(nil)); !errors.Is(err, xmpp.ErrOutputStreamClosed) {
		t.Errorf("Send: want=%v, got=%v", xmpp.ErrOutputStreamClosed, err)
	}
	if n := buf.Len() - closed; n != 0 {
		t.Errorf("wrote %d bytes after Close: %q", n, buf.String()[closed:])
	}
}

func iqString(t *testing.T, r xml.TokenReader) string {
	t.Helper()
	var b strings.Builder
	e := xml.NewEncoder(&b)
	if _, err := xmlstream.Copy(e, r); err != nil {
		t.Fatalf("error reading response: %v", err)
	}
	if err := e.Flush(); err != nil {
		t.Fatalf("error flushing response: %v", err)
	}
	return b.String()
}

func getIQ(id string) xml.TokenReader {
	return stanza.IQ{ID: id, Type: stanza.GetIQ}.Wrap(nil)
}

func servePipe(t *testing.T, h xmpp.Handler) (*xmpp.Session, net.Conn, <-chan error) {
	t.Helper()
	ours, peer := net.Pipe()
	t.Cleanup(func() {
		ours.Close()
		peer.Close()
	})
	s := xmpptest.NewClientSession(xmpp.Ready, jid.MustParse(`test@example.net`), jid.MustParse(`example.net`), ours)
	served := make(chan error, 1)
	go func() {
		served <- s.Serve(h)
	}()
	return s, peer, served
}

func waitIQ(t *testing.T, peer net.Conn, id string, skip ...string) string {
	t.Helper()
	if err := peer.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatalf("error setting deadline: %v", err)
	}
	d := xml.NewDecoder(peer)
	for {
		tok, err := d.Token()
		if err != nil {
			t.Fatalf("no reply to IQ %q: %v", id, err)
		}
		start, ok := tok.(xml.StartElement)
		if !ok {
			continue
		}
		var iq stanza.IQ
		if err := d.DecodeElement(&iq, &start); err != nil {
			t.Fatalf("error decoding %v: %v", start.Name, err)
		}
		for _, bad := range skip {
			if iq.ID == bad {
				t.Fatalf("unexpected reply to IQ %q", bad)
			}
		}
		if iq.ID == id {
			return string(iq.Type)
		}
	}
}

func TestSession_UnclosedIQResponseDoesNotBlockServe(t *testing.T) {
	cs := xmpptest.NewClientServer()
	t.Cleanup(func() { cs.Close() })
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	if _, err := cs.Client.SendIQ(ctx, getIQ("1")); err != nil {
		t.Fatalf("first SendIQ: %v", err)
	}
	resp, err := cs.Client.SendIQ(ctx, getIQ("2"))
	if err != nil {
		t.Fatalf("second SendIQ: %v", err)
	}
	defer resp.Close()
	if s := iqString(t, resp); !strings.Contains(s, `id="2"`) {
		t.Fatalf("unexpected response: %s", s)
	}
}

func TestSession_IQResponseDoubleClose(t *testing.T) {
	cs := xmpptest.NewClientServer()
	t.Cleanup(func() { cs.Close() })
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	resp, err := cs.Client.SendIQ(ctx, getIQ("1"))
	if err != nil {
		t.Fatalf("SendIQ: %v", err)
	}
	if err := resp.Close(); err != nil {
		t.Fatalf("first Close: %v", err)
	}
	if err := resp.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
}

func TestSession_LateIQResponseGoesToHandler(t *testing.T) {
	release := make(chan struct{})
	cs := xmpptest.NewClientServer(
		xmpptest.ServerHandlerFunc(func(rw xmlstream.TokenReadEncoder, start *xml.StartElement) error {
			iq, err := stanza.NewIQ(*start)
			if err != nil {
				return err
			}
			if iq.ID == "late" {
				<-release
			}
			_, err = xmlstream.Copy(rw, iq.Result(nil))
			return err
		}),
	)
	t.Cleanup(func() { cs.Close() })

	short, cancelShort := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancelShort()
	if _, err := cs.Client.SendIQ(short, getIQ("late")); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("SendIQ: want=%v, got=%v", context.DeadlineExceeded, err)
	}
	close(release)

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	resp, err := cs.Client.SendIQ(ctx, getIQ("next"))
	if err != nil {
		t.Fatalf("second SendIQ: %v", err)
	}
	defer resp.Close()
	if s := iqString(t, resp); !strings.Contains(s, `id="next"`) {
		t.Fatalf("unexpected response: %s", s)
	}
}

func TestRFC6120_8_3_HandlerErrorKeepsSession(t *testing.T) {
	cs := xmpptest.NewClientServer(
		xmpptest.ServerHandlerFunc(func(xmlstream.TokenReadEncoder, *xml.StartElement) error {
			return errors.New("session_test: handler failed")
		}),
	)
	t.Cleanup(func() { cs.Close() })
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	for _, id := range []string{"1", "2"} {
		resp, err := cs.Client.SendIQ(ctx, getIQ(id))
		if err != nil {
			t.Fatalf("SendIQ %s: %v", id, err)
		}
		s := iqString(t, resp)
		resp.Close()
		if !strings.Contains(s, `type="error"`) || !strings.Contains(s, "service-unavailable") {
			t.Fatalf("IQ %s: want service-unavailable, got: %s", id, s)
		}
	}
}

func TestSession_HandlerStreamErrorEndsSession(t *testing.T) {
	_, peer, served := servePipe(t, xmpp.HandlerFunc(func(xmlstream.TokenReadEncoder, *xml.StartElement) error {
		return stream.Conflict
	}))
	go func() {
		_, _ = io.Copy(io.Discard, peer)
	}()
	if _, err := io.WriteString(peer, `<message id="a"/>`); err != nil {
		t.Fatalf("error writing stanza: %v", err)
	}
	select {
	case err := <-served:
		if !errors.Is(err, stream.Conflict) {
			t.Fatalf("Serve: want=%v, got=%v", stream.Conflict, err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Serve did not end")
	}
}

func TestRFC6120_8_1_2_BadFromIQKeepsSession(t *testing.T) {
	_, peer, served := servePipe(t, nil)
	go func() {
		_, _ = io.WriteString(peer, `<iq type="get" id="1" from="@@bad"/><iq type="get" id="2"/>`)
	}()
	if typ := waitIQ(t, peer, "2", "1"); typ != string(stanza.ErrorIQ) {
		t.Fatalf("IQ 2: want type error, got %q", typ)
	}
	select {
	case err := <-served:
		t.Fatalf("Serve ended: %v", err)
	default:
	}
}

func TestSession_NestedStreamErrorKeepsSession(t *testing.T) {
	_, peer, served := servePipe(t, nil)
	go func() {
		_, _ = io.WriteString(peer, `<message><x xmlns="urn:example"><error xmlns="http://etherx.jabber.org/streams"><conflict xmlns="urn:ietf:params:xml:ns:xmpp-streams"/></error></x></message><iq type="get" id="1"/>`)
	}()
	if typ := waitIQ(t, peer, "1"); typ != string(stanza.ErrorIQ) {
		t.Fatalf("IQ 1: want type error, got %q", typ)
	}
	select {
	case err := <-served:
		t.Fatalf("Serve ended: %v", err)
	default:
	}
}

func TestRFC6120_8_2_3_DefaultReplyKeepsIDAndTo(t *testing.T) {
	_, peer, _ := servePipe(t, nil)
	go func() {
		_, _ = io.WriteString(peer, `<iq type="get" id="q1" from="bob@example.net/x"><query xmlns="urn:example"/></iq>`)
	}()
	if err := peer.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatalf("error setting deadline: %v", err)
	}
	var iq struct {
		stanza.IQ
		Err *stanza.Error `xml:"error"`
	}
	if err := xml.NewDecoder(peer).Decode(&iq); err != nil {
		t.Fatalf("no reply: %v", err)
	}
	if iq.ID != "q1" || iq.Type != stanza.ErrorIQ || iq.To.String() != "bob@example.net/x" {
		t.Fatalf("got id=%q type=%q to=%q, want q1/error/bob@example.net/x", iq.ID, iq.Type, iq.To)
	}
	if iq.Err == nil || iq.Err.Condition != stanza.ServiceUnavailable || iq.Err.Type != stanza.Cancel {
		t.Fatalf("got error %+v, want cancel/service-unavailable", iq.Err)
	}
}

func TestRFC6120_8_2_3_NoReplyToResultOrError(t *testing.T) {
	_, peer, _ := servePipe(t, nil)
	go func() {
		_, _ = io.WriteString(peer, `<iq type="result" id="r1" from="bob@example.net/x"/>`+
			`<iq type="error" id="e1" from="bob@example.net/x"><error type="cancel"><service-unavailable xmlns="urn:ietf:params:xml:ns:xmpp-stanzas"/></error></iq>`+
			`<iq type="get" id="probe"/>`)
	}()
	waitIQ(t, peer, "probe", "r1", "e1")
}

func TestRFC6120_8_2_3_NoIDNoReply(t *testing.T) {
	_, peer, _ := servePipe(t, nil)
	go func() {
		_, _ = io.WriteString(peer, `<iq type="get" from="bob@example.net/x"><ping xmlns="urn:xmpp:ping"/></iq>`+
			`<iq type="set"><query xmlns="urn:example"/></iq><iq type="get" id="probe"/>`)
	}()

	if err := peer.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatalf("error setting deadline: %v", err)
	}
	var iq stanza.IQ
	if err := xml.NewDecoder(peer).Decode(&iq); err != nil {
		t.Fatalf("no reply: %v", err)
	}
	if iq.ID != "probe" {
		t.Fatalf("first reply has id %q, want probe", iq.ID)
	}
}

func TestRFC6120_8_2_3_BadTypeNoReply(t *testing.T) {
	_, peer, _ := servePipe(t, nil)
	go func() {
		_, _ = io.WriteString(peer, `<iq type="foo" id="b1"><ping xmlns="urn:xmpp:ping"/></iq><iq id="b2"/><iq type="get" id="probe"/>`)
	}()
	waitIQ(t, peer, "probe", "b1", "b2")
}

func TestRFC6120_8_2_3_EmptyGetGetsError(t *testing.T) {
	_, peer, _ := servePipe(t, nil)
	go func() {
		_, _ = io.WriteString(peer, `<iq type="get" id="g1"/>`)
	}()
	if typ := waitIQ(t, peer, "g1"); typ != string(stanza.ErrorIQ) {
		t.Fatalf("IQ g1: want type error, got %q", typ)
	}
}

func TestRFC6120_8_2_3_SendIQAddsID(t *testing.T) {
	ids := make(chan string, 1)
	cs := xmpptest.NewClientServer(
		xmpptest.ServerHandlerFunc(func(rw xmlstream.TokenReadEncoder, start *xml.StartElement) error {
			iq, err := stanza.NewIQ(*start)
			if err != nil {
				return err
			}
			ids <- iq.ID
			_, err = xmlstream.Copy(rw, iq.Result(nil))
			return err
		}),
	)
	defer cs.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	resp, err := cs.Client.SendIQ(ctx, stanza.IQ{Type: stanza.GetIQ}.Wrap(nil))
	if err != nil {
		t.Fatalf("SendIQ: %v", err)
	}
	defer resp.Close()
	id := <-ids
	if id == "" {
		t.Fatal("SendIQ sent an IQ without id")
	}
	if s := iqString(t, resp); !strings.Contains(s, `id="`+id+`"`) {
		t.Fatalf("response does not match id %q: %s", id, s)
	}
}

func TestRFC6120_8_2_3_ErrorIQWithoutErrorChild(t *testing.T) {
	cs := xmpptest.NewClientServer(
		xmpptest.ServerHandlerFunc(func(rw xmlstream.TokenReadEncoder, start *xml.StartElement) error {
			iq, err := stanza.NewIQ(*start)
			if err != nil {
				return err
			}
			_, err = xmlstream.Copy(rw, stanza.IQ{ID: iq.ID, Type: stanza.ErrorIQ}.Wrap(nil))
			return err
		}),
	)
	defer cs.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	err := cs.Client.UnmarshalIQ(ctx, getIQ("1"), nil)
	var se stanza.Error
	if !errors.As(err, &se) || se.Condition != stanza.UndefinedCondition {
		t.Fatalf("UnmarshalIQ: want %v, got %v", stanza.UndefinedCondition, err)
	}
}

func TestSession_NegotiationFailureClosesConn(t *testing.T) {
	ours, peer := net.Pipe()
	t.Cleanup(func() {
		ours.Close()
		peer.Close()
	})

	if err := peer.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatalf("error setting deadline: %v", err)
	}
	origin := jid.MustParse("me@example.net")
	_, err := xmpp.NewSessionOrClose(context.Background(), origin.Domain(), origin, ours, 0, errNegotiator)
	if !errors.Is(err, errTestNegotiate) {
		t.Fatalf("want=%v, got=%v", errTestNegotiate, err)
	}
	if _, err := peer.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("peer read: want=%v, got=%v", io.EOF, err)
	}
}

func TestSession_SetLoggerHandlerError(t *testing.T) {
	ours, peer := net.Pipe()
	t.Cleanup(func() {
		ours.Close()
		peer.Close()
	})
	s := xmpptest.NewClientSession(xmpp.Ready, jid.MustParse(`test@example.net`), jid.MustParse(`example.net`), ours)
	var buf bytes.Buffer
	s.SetLogger(slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug})))
	done := make(chan struct{})
	go func() {
		_ = s.Serve(xmpp.HandlerFunc(func(_ xmlstream.TokenReadEncoder, start *xml.StartElement) error {
			msg, err := stanza.NewMessage(*start)
			if err != nil {
				return err
			}
			if msg.ID == "b" {
				close(done)
				return nil
			}
			return errors.New("session_test: handler failed")
		}))
	}()
	go func() {
		_, _ = io.WriteString(peer, `<message id="a"/><message id="b"/>`)
		_, _ = io.Copy(io.Discard, peer)
	}()
	waitOrFatal(t, done, "handler of stanza b")
	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	if len(lines) != 1 || !strings.Contains(lines[0], "level=DEBUG") {
		t.Fatalf("want one debug line, got: %q", buf.String())
	}
}

func TestSession_HandlerErrorWithOpenElementEndsSession(t *testing.T) {
	errOpen := errors.New("session_test: handler failed")
	_, peer, served := servePipe(t, xmpp.HandlerFunc(func(rw xmlstream.TokenReadEncoder, start *xml.StartElement) error {
		iq, err := stanza.NewIQ(*start)
		if err != nil {
			return err
		}
		if iq.ID != "1" {
			return nil
		}

		for _, tok := range []xml.Token{
			xml.StartElement{Name: xml.Name{Local: "iq"}, Attr: []xml.Attr{{Name: xml.Name{Local: "type"}, Value: "result"}, {Name: xml.Name{Local: "id"}, Value: "1"}}},
			xml.StartElement{Name: xml.Name{Space: "x", Local: "query"}},
		} {
			if err := rw.EncodeToken(tok); err != nil {
				return err
			}
		}
		return errOpen
	}))
	go func() {
		_, _ = io.WriteString(peer, `<iq type="get" id="1"/><iq type="get" id="2"/>`)
		_, _ = io.Copy(io.Discard, peer)
	}()
	select {
	case err := <-served:
		if !errors.Is(err, errOpen) {
			t.Fatalf("Serve: want=%v, got=%v", errOpen, err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Serve did not end")
	}
}

type startWriter struct {
	w       io.Writer
	once    sync.Once
	started chan struct{}
}

func (sw *startWriter) Write(p []byte) (int, error) {
	sw.once.Do(func() { close(sw.started) })
	return sw.w.Write(p)
}

func TestSession_SendHonoursCtxWhileOutLockHeld(t *testing.T) {
	near, far := net.Pipe()
	t.Cleanup(func() {
		near.Close()
		far.Close()
	})
	sw := &startWriter{w: near, started: make(chan struct{})}
	s := xmpptest.NewClientSession(0, jid.MustParse("alice@localhost/alice"), jid.MustParse("localhost"), struct {
		io.Reader
		io.Writer
	}{Reader: near, Writer: sw})
	msg := func() xml.TokenReader {
		return xmlstream.Wrap(nil, xml.StartElement{Name: xml.Name{Local: "message"}})
	}

	go s.Send(context.Background(), msg())
	select {
	case <-sw.started:
	case <-time.After(time.Second):
		t.Fatal("first Send did not write")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	errc := make(chan error, 1)
	go func() { errc <- s.Send(ctx, msg()) }()
	select {
	case err := <-errc:
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("Send: want=%v, got=%v", context.DeadlineExceeded, err)
		}
	case <-time.After(time.Second):
		t.Fatal("Send did not return after its ctx ended")
	}
}

type parkConn struct {
	mu       sync.Mutex
	deadline time.Time
	wake     chan struct{}
	closed   chan struct{}
}

func (c *parkConn) Read([]byte) (int, error) {
	for {
		c.mu.Lock()
		dl, wake := c.deadline, c.wake
		c.mu.Unlock()
		if !dl.IsZero() && !dl.After(time.Now()) {
			return 0, os.ErrDeadlineExceeded
		}
		select {
		case <-wake:
		case <-c.closed:
			return 0, net.ErrClosed
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func (c *parkConn) SetDeadline(t time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.deadline = t
	close(c.wake)
	c.wake = make(chan struct{})
	return nil
}

func (c *parkConn) Write(p []byte) (int, error)        { return len(p), nil }
func (c *parkConn) Close() error                       { close(c.closed); return nil }
func (c *parkConn) LocalAddr() net.Addr                { return nil }
func (c *parkConn) RemoteAddr() net.Addr               { return nil }
func (c *parkConn) SetReadDeadline(t time.Time) error  { return c.SetDeadline(t) }
func (c *parkConn) SetWriteDeadline(t time.Time) error { return nil }

func TestSession_NegotiateCancelSurvivesDeadlineReset(t *testing.T) {
	c := &parkConn{wake: make(chan struct{}), closed: make(chan struct{})}
	t.Cleanup(func() { c.Close() })
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()

	errc := make(chan error, 1)
	go func() {
		_, err := xmpp.NewClientSession(ctx, jid.MustParse("alice@localhost/alice"), c)
		errc <- err
	}()
	select {
	case err := <-errc:
		if !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("NewClientSession: want %v, got %v", os.ErrDeadlineExceeded, err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("NewClientSession did not return after its ctx ended")
	}
}

func tlsSession(t *testing.T) (*xmpp.Session, *tls.Conn, *tls.Conn) {
	t.Helper()
	cert, pool := testCert(t, "example.net")
	p1, p2 := net.Pipe()
	t.Cleanup(func() { p1.Close(); p2.Close() })
	cli := tls.Client(p1, &tls.Config{ServerName: "example.net", RootCAs: pool, MinVersion: tls.VersionTLS12})
	srv := tls.Server(p2, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12, SessionTicketsDisabled: true})
	hs := make(chan error, 1)
	go func() { hs <- srv.Handshake() }()
	if err := cli.Handshake(); err != nil {
		t.Fatalf("client handshake: %v", err)
	}
	if err := <-hs; err != nil {
		t.Fatalf("server handshake: %v", err)
	}

	ready := func(context.Context, *stream.Info, *stream.Info, *xmpp.Session, any) (xmpp.SessionState, io.ReadWriter, any, error) {
		return xmpp.Ready, nil, nil, nil
	}
	s, err := xmpp.NewSession(context.Background(), jid.MustParse("example.net"), jid.MustParse("alice@example.net/alice"), cli, 0, ready)
	if err != nil {
		t.Fatal(err)
	}
	return s, cli, srv
}

func cancelMidWrite(t *testing.T, op func(context.Context, *xmpp.Session) error) (string, error) {
	t.Helper()
	s, cli, srv := tlsSession(t)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- op(ctx, s) }()

	time.Sleep(50 * time.Millisecond)
	cancel()
	time.Sleep(50 * time.Millisecond)

	type result struct {
		data []byte
		err  error
	}
	read := make(chan result, 1)
	go func() {
		b, err := io.ReadAll(srv)
		read <- result{b, err}
	}()
	opErr := <-done
	if err := s.Close(); err != nil {
		t.Errorf("Close: %v", err)
	}
	cli.Close()
	select {
	case r := <-read:
		if r.err != nil {
			t.Fatalf("peer read: %v", r.err)
		}
		if !strings.Contains(string(r.data), "</stream:stream>") {
			t.Fatalf("peer got no stream close: %q", r.data)
		}
		return string(r.data), opErr
	case <-time.After(2 * time.Second):
		t.Fatal("peer read did not end")
	}
	return "", opErr
}

func TestSession_SendCancelKeepsTLS(t *testing.T) {
	_, err := cancelMidWrite(t, func(ctx context.Context, s *xmpp.Session) error {
		return s.Send(ctx, stanza.Message{ID: "a"}.Wrap(nil))
	})
	if err != nil {
		t.Errorf("Send: %v", err)
	}
}

func TestSession_EnableSMCancelKeepsTLS(t *testing.T) {
	var s *xmpp.Session
	got, err := cancelMidWrite(t, func(ctx context.Context, sess *xmpp.Session) error {
		s = sess
		return sess.EnableSM(ctx, xmpp.NewSM(xmpp.SMState{}))
	})
	if err == nil {
		t.Error("EnableSM: want an error after the ctx ended")
	}
	if s.SMEnabled() {
		t.Error("SM is on after a cancelled enable")
	}
	if !strings.Contains(got, "<enable") {
		t.Errorf("peer got no enable: %q", got)
	}
}

func serveOut(h xmpp.Handler, in string) (string, error) {
	out := &bytes.Buffer{}
	s := xmpptest.NewClientSession(0, jid.MustParse(`test@example.net`), jid.MustParse(`example.net`), struct {
		io.Reader
		io.Writer
	}{
		Reader: strings.NewReader(in),
		Writer: out,
	})
	err := s.Serve(h)
	return out.String(), err
}

func TestRFC6120_4_9_1_1_OwnStreamErrorSent(t *testing.T) {
	const want = `<error xmlns="http://etherx.jabber.org/streams"><policy-violation xmlns="urn:ietf:params:xml:ns:xmpp-streams"></policy-violation></error></stream:stream>`
	out, err := serveOut(xmpp.HandlerFunc(func(xmlstream.TokenReadEncoder, *xml.StartElement) error {
		return stream.PolicyViolation
	}), `<a/>`)
	if !errors.Is(err, stream.PolicyViolation) {
		t.Errorf("wrong error: want=%v, got=%v", stream.PolicyViolation, err)
	}
	if out != want {
		t.Errorf("wrong output:\nwant=%s,\n got=%s", want, out)
	}
}

func TestRFC6120_4_9_1_1_PeerStreamErrorNotEchoed(t *testing.T) {
	out, err := serveOut(nil, `<stream:error xmlns:stream="`+stream.NS+`"><conflict xmlns='urn:ietf:params:xml:ns:xmpp-streams'/></stream:error>`)
	if !errors.Is(err, stream.Conflict) || !errors.Is(err, intstream.ErrPeer) {
		t.Errorf("wrong error: want=%v from the peer, got=%v", stream.Conflict, err)
	}
	if want := `</stream:stream>`; out != want {
		t.Errorf("wrong output:\nwant=%s,\n got=%s", want, out)
	}
}

type brokenPipe struct{}

func (brokenPipe) Write([]byte) (int, error) {
	return 0, &net.OpError{Op: "write", Net: "unix", Err: syscall.EPIPE}
}

func TestRFC6120_4_9_1_1_PeerStreamErrorAfterWriteFailure(t *testing.T) {
	in := `<iq type='get' id='q1'><query xmlns='urn:example'/></iq>` +
		`<stream:error xmlns:stream="` + stream.NS + `"><conflict xmlns='urn:ietf:params:xml:ns:xmpp-streams'/></stream:error>`
	s := xmpptest.NewClientSession(0, jid.MustParse(`test@example.net`), jid.MustParse(`example.net`), struct {
		io.Reader
		io.Writer
	}{
		Reader: strings.NewReader(in),
		Writer: brokenPipe{},
	})
	err := s.Serve(nil)
	if !errors.Is(err, stream.Conflict) || !errors.Is(err, intstream.ErrPeer) {
		t.Fatalf("Serve: %v (%T), want %v from the peer", err, err, stream.Conflict)
	}
}

func TestRFC6120_4_9_3_13_BadXMLNotWellFormed(t *testing.T) {
	const want = `<error xmlns="http://etherx.jabber.org/streams"><not-well-formed xmlns="urn:ietf:params:xml:ns:xmpp-streams"></not-well-formed></error></stream:stream>`
	out, err := serveOut(nil, `<a></b>`)
	if se := (*xml.SyntaxError)(nil); !errors.As(err, &se) {
		t.Errorf("wrong error: want *xml.SyntaxError, got=%v", err)
	}
	if out != want {
		t.Errorf("wrong output:\nwant=%s,\n got=%s", want, out)
	}
}

const badFormatOut = `<error xmlns="http://etherx.jabber.org/streams"><bad-format xmlns="urn:ietf:params:xml:ns:xmpp-streams"></bad-format></error></stream:stream>`

func TestRFC6120_4_9_3_1_TextAtStreamLevel(t *testing.T) {
	out, err := serveOut(nil, `hello`)
	if !errors.Is(err, stream.BadFormat) {
		t.Errorf("wrong error: want=%v, got=%v", stream.BadFormat, err)
	}
	if out != badFormatOut {
		t.Errorf("wrong output:\nwant=%s,\n got=%s", badFormatOut, out)
	}
}

func TestRFC6120_4_9_3_1_RestartMidStream(t *testing.T) {
	out, err := serveOut(nil, `<stream:stream xmlns:stream="`+stream.NS+`">`)
	if !errors.Is(err, stream.BadFormat) || !errors.Is(err, intstream.ErrUnexpectedRestart) {
		t.Errorf("wrong error: want=%v, got=%v", stream.BadFormat, err)
	}
	if out != badFormatOut {
		t.Errorf("wrong output:\nwant=%s,\n got=%s", badFormatOut, out)
	}
}

func TestRFC6120_4_9_3_24_UnknownStreamElement(t *testing.T) {
	const want = `<error xmlns="http://etherx.jabber.org/streams"><unsupported-stanza-type xmlns="urn:ietf:params:xml:ns:xmpp-streams"></unsupported-stanza-type></error></stream:stream>`
	out, err := serveOut(nil, `<stream:unknown xmlns:stream="`+stream.NS+`"/>`)
	if !errors.Is(err, stream.UnsupportedStanzaType) || !errors.Is(err, intstream.ErrUnknownStreamElement) {
		t.Errorf("wrong error: want=%v, got=%v", stream.UnsupportedStanzaType, err)
	}
	if out != want {
		t.Errorf("wrong output:\nwant=%s,\n got=%s", want, out)
	}
}

type errByteReader struct{ err error }

func (r errByteReader) Read([]byte) (int, error) { return 0, r.err }

type errWriter struct{}

func (errWriter) Write([]byte) (int, error) { return 0, errors.New("session_test: write failed") }

func serveRW(r io.Reader, w io.Writer) error {
	return xmpptest.NewClientSession(0, jid.MustParse(`test@example.net`), jid.MustParse(`example.net`), struct {
		io.Reader
		io.Writer
	}{Reader: r, Writer: w}).Serve(nil)
}

func TestRFC6120_4_9_1_1_TransportErrorNoStreamError(t *testing.T) {
	var out bytes.Buffer
	err := serveRW(errByteReader{err: &net.OpError{Op: "read", Net: "tcp", Err: syscall.ECONNRESET}}, &out)
	if oe := (*net.OpError)(nil); !errors.As(err, &oe) {
		t.Errorf("wrong error: want *net.OpError, got=%v", err)
	}
	if strings.Contains(out.String(), "<error") {
		t.Errorf("stream error sent on a transport error: %s", out.String())
	}
}

func TestRFC6120_4_9_1_1_OpenElementNoStreamError(t *testing.T) {
	errOpen := errors.New("session_test: handler failed")
	out, err := serveOut(xmpp.HandlerFunc(func(rw xmlstream.TokenReadEncoder, start *xml.StartElement) error {

		for _, tok := range []xml.Token{
			xml.StartElement{Name: xml.Name{Local: "iq"}, Attr: []xml.Attr{{Name: xml.Name{Local: "type"}, Value: "result"}, {Name: xml.Name{Local: "id"}, Value: "1"}}},
			xml.StartElement{Name: xml.Name{Space: "x", Local: "query"}},
		} {
			if err := rw.EncodeToken(tok); err != nil {
				return err
			}
		}
		return errOpen
	}), `<iq type="get" id="1"/>`)
	if !errors.Is(err, errOpen) {
		t.Errorf("wrong error: want=%v, got=%v", errOpen, err)
	}
	if strings.Contains(out, "<error") || strings.Contains(out, "</stream:stream>") {
		t.Errorf("output after a handler error with an open element: %s", out)
	}
}

func TestSession_StreamErrorWriteFailKeepsCause(t *testing.T) {
	err := serveRW(strings.NewReader(`hello`), errWriter{})
	if !errors.Is(err, stream.BadFormat) {
		t.Errorf("wrong error: want=%v, got=%v", stream.BadFormat, err)
	}
}

func TestRFC6120_4_9_3_21_NoBareUndefinedCondition(t *testing.T) {
	const want = `<error xmlns="http://etherx.jabber.org/streams"><internal-server-error xmlns="urn:ietf:params:xml:ns:xmpp-streams"></internal-server-error></error></stream:stream>`
	errX := errors.New("x")
	var out bytes.Buffer
	err := serveRW(errByteReader{err: errX}, &out)
	if !errors.Is(err, errX) {
		t.Errorf("wrong error: want=%v, got=%v", errX, err)
	}
	if out.String() != want {
		t.Errorf("wrong output:\nwant=%s,\n got=%s", want, out.String())
	}
}

func TestServe_ErrReplyLaterNoDefaultReply(t *testing.T) {
	ours, peer := net.Pipe()
	defer peer.Close()
	defer ours.Close()
	var buf smLockedBuf
	s := xmpptest.NewClientSession(xmpp.Ready, jid.MustParse(`test@example.net`), jid.MustParse(`example.net`), ours)
	s.SetLogger(slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug})))
	served := make(chan error, 1)
	go func() {
		served <- s.Serve(xmpp.HandlerFunc(func(_ xmlstream.TokenReadEncoder, start *xml.StartElement) error {
			for _, a := range start.Attr {
				if a.Name.Local == "id" && a.Value == "later" {
					return xmpp.ErrReplyLater
				}
			}
			return nil
		}))
	}()
	go func() {
		_, _ = io.WriteString(peer, `<iq type="get" id="later"><query xmlns="urn:example"/></iq><iq type="get" id="probe"/>`)
	}()

	if typ := waitIQ(t, peer, "probe", "later"); typ != string(stanza.ErrorIQ) {
		t.Fatalf("probe: want type error, got %q", typ)
	}
	if strings.Contains(buf.String(), "handler_error") {
		t.Fatalf("log has a handler_error line:\n%s", buf.String())
	}
	select {
	case err := <-served:
		t.Fatalf("Serve ended: %v", err)
	default:
	}
}
