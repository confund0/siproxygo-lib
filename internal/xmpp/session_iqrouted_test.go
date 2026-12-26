// Copyright 2026 The Mellium Contributors.
// Use of this source code is governed by the BSD 2-clause
// license that can be found in the LICENSE file.

package xmpp_test

import (
	"encoding/xml"
	"errors"
	"testing"
	"time"

	"github.com/confund0/siproxygo-lib/internal/xmpp"
	"github.com/confund0/siproxygo-lib/internal/xmpp/stanza"
	"mellium.im/xmlstream"
)

func sendIQRoutedPayload() xml.TokenReader {
	return xmlstream.Wrap(nil, xml.StartElement{Name: xml.Name{Local: "query"}})
}

func TestSession_SendIQRouted(t *testing.T) {
	t.Run("result", func(t *testing.T) {
		sm := xmpp.NewSM(xmpp.SMState{})
		s, p, ours := smEnabled(t, sm, `<enabled xmlns='urn:xmpp:sm:3' id='old' resume='true'/>`, nil)
		smServe(t, s, ours)
		routed := make(chan error, 1)
		err := s.SendIQRouted(smCtx(t), sendIQRoutedPayload(), stanza.IQ{ID: "r1", Type: stanza.SetIQ}, func(err error) {
			routed <- err
		})
		if err != nil {
			t.Fatalf("SendIQRouted: %v", err)
		}
		p.expect(t, "iq")

		if n := xmpp.IQWaiters(s); n != 1 {
			t.Fatalf("waiters before the reply: %d, want 1", n)
		}
		p.write(t, `<iq type='result' id='r1'/>`)
		select {
		case err := <-routed:
			if err != nil {
				t.Fatalf("routed: %v, want nil", err)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("routed did not run")
		}
		if n := xmpp.IQWaiters(s); n != 0 {
			t.Fatalf("waiters after the reply: %d, want 0", n)
		}
	})
	t.Run("error", func(t *testing.T) {
		sm := xmpp.NewSM(xmpp.SMState{})
		s, p, ours := smEnabled(t, sm, `<enabled xmlns='urn:xmpp:sm:3' id='old' resume='true'/>`, nil)
		smServe(t, s, ours)
		routed := make(chan error, 1)
		err := s.SendIQRouted(smCtx(t), sendIQRoutedPayload(), stanza.IQ{ID: "r2", Type: stanza.SetIQ}, func(err error) {
			routed <- err
		})
		if err != nil {
			t.Fatalf("SendIQRouted: %v", err)
		}
		p.expect(t, "iq")
		p.write(t, `<iq type='error' id='r2'><error type='cancel'><item-not-found xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'/></error></iq>`)
		select {
		case err := <-routed:
			var se stanza.Error
			if !errors.As(err, &se) {
				t.Fatalf("routed: %v, want a stanza.Error", err)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("routed did not run")
		}
		if n := xmpp.IQWaiters(s); n != 0 {
			t.Fatalf("waiters after the reply: %d, want 0", n)
		}
	})
	t.Run("reply after resume", func(t *testing.T) {
		sm := xmpp.NewSM(xmpp.SMState{})
		s, p, ours := smEnabled(t, sm, `<enabled xmlns='urn:xmpp:sm:3' id='old' resume='true'/>`, nil)
		smServe(t, s, ours)
		routed := make(chan error, 1)
		err := s.SendIQRouted(smCtx(t), sendIQRoutedPayload(), stanza.IQ{ID: "r3", Type: stanza.SetIQ}, func(err error) {
			routed <- err
		})
		if err != nil {
			t.Fatalf("SendIQRouted: %v", err)
		}
		p.expect(t, "iq")
		ours.Close()

		ours2, p2 := newSMPeer(t, smAuth+smAfterAuth, func(start xml.StartElement) string {
			if start.Name.Local == "resume" {
				return `<resumed xmlns='urn:xmpp:sm:3' previd='old' h='1'/>`
			}
			return ""
		})
		s2, err := smNewClient(t, ours2, sm)
		if err != nil {
			t.Fatal(err)
		}
		p2.expect(t, "resume")
		p2.expect(t, "r")
		smServe(t, s2, ours2)
		p2.write(t, `<iq type='result' id='r3'/>`)
		select {
		case err := <-routed:
			if err != nil {
				t.Fatalf("routed: %v, want nil", err)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("routed did not run after the resume")
		}
		if n := xmpp.IQWaiters(s2); n != 0 {
			t.Fatalf("waiters after the reply: %d, want 0", n)
		}
	})
}
