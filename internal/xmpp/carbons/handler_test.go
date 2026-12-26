// Copyright 2021 The Mellium Contributors.
// Use of this source code is governed by the BSD 2-clause
// license that can be found in the LICENSE file.

package carbons_test

import (
	"context"
	"encoding/xml"
	"strings"
	"testing"
	"time"

	"github.com/confund0/siproxygo-lib/internal/xmpp/carbons"
	"github.com/confund0/siproxygo-lib/internal/xmpp/internal/xmpptest"
	"github.com/confund0/siproxygo-lib/internal/xmpp/jid"
	"github.com/confund0/siproxygo-lib/internal/xmpp/mux"
	"github.com/confund0/siproxygo-lib/internal/xmpp/stanza"
)

func TestHandler(t *testing.T) {
	wait := make(chan struct{})
	h := carbons.Handler{
		F: func(m stanza.Message, sent bool, inner xml.TokenReader) error {
			defer close(wait)
			if sent {
				t.Error("expected received not to set sent")
			}
			tok, err := inner.Token()
			if err != nil {
				return err
			}
			if start, ok := tok.(xml.StartElement); !ok || start.Name.Local != "message" {
				t.Errorf("inner payload not handled correctly, got %T token: %[1]v", tok)
			}
			return nil
		},
	}
	m := mux.New(stanza.NSClient, carbons.Handle(h))
	s := xmpptest.NewClientServer(
		xmpptest.ClientHandler(m),
		xmpptest.ClientJID(jid.MustParse(`romeo@montague.example`)),
	)
	defer s.Close()
	const recv = `<message xmlns='jabber:client'
         from='romeo@montague.example'
         to='romeo@montague.example/home'
         type='chat'><received xmlns='urn:xmpp:carbons:2'><forwarded xmlns='urn:xmpp:forward:0'><message xmlns='jabber:client' from='juliet@capulet.example/balcony' to='romeo@montague.example/garden' type='chat'><body>What man art thou that, thus bescreen'd in night, so stumblest on my counsel?</body><thread>0e3141cd80894871a68e6fe6b1ec56fa</thread></message></forwarded></received></message>`
	d := xml.NewDecoder(strings.NewReader(recv))
	err := s.Server.Send(context.Background(), d)
	if err != nil {
		t.Fatalf("error sending carbon: %v", err)
	}
	<-wait
}

func TestXEP0280_7_ReceivedWhitespace(t *testing.T) {
	wait := make(chan struct{})
	var calls int
	h := carbons.Handler{
		F: func(m stanza.Message, sent bool, inner xml.TokenReader) error {
			calls++
			if calls > 1 {
				t.Error("F called more than once")
				return nil
			}
			defer close(wait)
			if sent {
				t.Error("expected received not to set sent")
			}
			tok, err := inner.Token()
			if err != nil {
				return err
			}
			if start, ok := tok.(xml.StartElement); !ok || start.Name.Local != "message" {
				t.Errorf("inner payload not handled correctly, got %T token: %[1]v", tok)
			}
			return nil
		},
	}
	m := mux.New(stanza.NSClient, carbons.Handle(h))
	s := xmpptest.NewClientServer(
		xmpptest.ClientHandler(m),
		xmpptest.ClientJID(jid.MustParse(`romeo@montague.example`)),
	)
	defer s.Close()
	const recv = `<message xmlns='jabber:client'
         from='romeo@montague.example'
         to='romeo@montague.example/home'
         type='chat'>
  <received xmlns='urn:xmpp:carbons:2'>
  <forwarded xmlns='urn:xmpp:forward:0'>
  <message xmlns='jabber:client' from='juliet@capulet.example/balcony' to='romeo@montague.example/garden' type='chat'><body>What man art thou that, thus bescreen'd in night, so stumblest on my counsel?</body></message></forwarded></received></message>`
	d := xml.NewDecoder(strings.NewReader(recv))
	err := s.Server.Send(context.Background(), d)
	if err != nil {
		t.Fatalf("error sending carbon: %v", err)
	}
	select {
	case <-wait:
	case <-time.After(5 * time.Second):
		t.Fatal("handler not called")
	}
}

func TestSpoofedMessage(t *testing.T) {
	var called bool
	h := carbons.Handler{
		F: func(m stanza.Message, sent bool, inner xml.TokenReader) error {
			called = true
			return nil
		},
	}
	m := mux.New(stanza.NSClient, carbons.Handle(h))
	wait := make(chan struct{})
	s := xmpptest.NewClientServer(
		xmpptest.ClientHandler(xmpptest.NotifyingHandler{
			C:     wait,
			Inner: m,
		}),
		xmpptest.ClientJID(jid.MustParse(`romeo@montague.example`)),
	)
	defer s.Close()
	const msg = `<message xmlns='jabber:client'
			 from='tybalt@capulet.example/home'
			 to='romeo@montague.example'
			 type='chat'><received xmlns='urn:xmpp:carbons:2'><forwarded xmlns='urn:xmpp:forward:0'><message xmlns='jabber:client'
			       from='juliet@capulet.example/balcony'
			       to='romeo@montague.example/garden'
			       type='chat'><body>Thou shall meet me tonite, at our house's hall!</body></message></forwarded></received></message>`
	d := xml.NewDecoder(strings.NewReader(msg))
	if err := s.Server.Send(context.Background(), d); err != nil {
		t.Fatalf("failed to send carbons message: %v", err)
	}

	<-wait
	if called {
		t.Error("carbons handler invoked for a spoofed message")
	}
}
