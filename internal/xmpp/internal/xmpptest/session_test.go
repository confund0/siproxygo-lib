// Copyright 2017 The Mellium Contributors.
// Use of this source code is governed by the BSD 2-clause
// license that can be found in the LICENSE file.

package xmpptest_test

import (
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"testing"
	"time"

	"github.com/confund0/siproxygo-lib/internal/xmpp"
	"github.com/confund0/siproxygo-lib/internal/xmpp/internal/xmpptest"
	"github.com/confund0/siproxygo-lib/internal/xmpp/jid"
	"github.com/confund0/siproxygo-lib/internal/xmpp/stanza"
	"github.com/confund0/siproxygo-lib/internal/xmpp/stream"
	"mellium.im/xmlstream"
)

func TestNewSession(t *testing.T) {
	state := xmpp.Secure | xmpp.InputStreamClosed
	buf := new(bytes.Buffer)
	s := xmpptest.NewClientSession(state, jid.MustParse(`test@example.net`), jid.MustParse(`example.net`), buf)

	if mask := s.State(); mask != state|xmpp.Ready {
		t.Errorf("Got invalid state value: want=%d, got=%d", state, mask)
	}

	if out := buf.String(); out != "" {
		t.Errorf("Buffer wrote unexpected tokens: `%s'", out)
	}
}

func TestNewClient(t *testing.T) {
	clientState := xmpp.Secure
	serverState := xmpp.Secure | xmpp.Authn
	s := xmpptest.NewClientServer(
		xmpptest.ClientState(clientState),
		xmpptest.ServerState(serverState),
		xmpptest.ServerHandlerFunc(func(t xmlstream.TokenReadEncoder, start *xml.StartElement) error {
			iq, err := stanza.NewIQ(*start)
			if err != nil {
				panic(err)
			}
			r := iq.Result(nil)
			_, err = xmlstream.Copy(t, r)
			return err
		}))
	if st := s.Client.State(); st&clientState != clientState {
		t.Errorf("client state was not added to the session: want %b to include %b", st, clientState)
	}
	if st := s.Server.State(); st&serverState != serverState {
		t.Errorf("server state was not added to the session: want %b to include %b", st, serverState)
	}
	if st := s.Server.State(); st&xmpp.Received != xmpp.Received {
		t.Errorf("expected server state to always include Received")
	}
	origIQ := struct {
		stanza.IQ
	}{
		IQ: stanza.IQ{
			ID: "123",
		},
	}
	resp, err := s.Client.EncodeIQ(context.Background(), origIQ)
	if err != nil {
		t.Errorf("error encoding IQ: %v", err)
	}
	iq := stanza.IQ{}
	err = xml.NewTokenDecoder(resp).Decode(&iq)
	if err != nil {
		t.Errorf("error decoding response: %v", err)
	}
	err = resp.Close()
	if err != nil {
		t.Errorf("error closing response: %v", err)
	}
	if iq.ID != origIQ.ID {
		t.Errorf("Response IQ had wrong ID: want=%s, got=%s", origIQ.ID, iq.ID)
	}
	err = s.Close()
	if err != nil {
		t.Errorf("error closing: %v", err)
	}
}

func TestClientServer_CloseJoinsServe(t *testing.T) {
	called := make(chan struct{})
	cs := xmpptest.NewClientServer(
		xmpptest.ServerHandlerFunc(func(xmlstream.TokenReadEncoder, *xml.StartElement) error {
			close(called)
			return stream.Conflict
		}))
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := cs.Client.Send(ctx, stanza.Message{ID: "a"}.Wrap(nil)); err != nil {
		t.Fatalf("error sending message: %v", err)
	}
	select {
	case <-called:
	case <-ctx.Done():
		t.Fatal("server handler was not called")
	}
	if err := cs.Close(); !errors.Is(err, stream.Conflict) {
		t.Errorf("wrong error from Close: want=%v, got=%v", stream.Conflict, err)
	}
}
