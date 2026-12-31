// Copyright 2024 The Mellium Contributors.
// Use of this source code is governed by the BSD 2-clause
// license that can be found in the LICENSE file.

package xmpp_test

import (
	"context"
	"encoding/xml"
	"fmt"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/confund0/siproxygo-lib/internal/xmpp"
	"github.com/confund0/siproxygo-lib/internal/xmpp/internal/xmpptest"
	"github.com/confund0/siproxygo-lib/internal/xmpp/jid"
	"github.com/confund0/siproxygo-lib/internal/xmpp/ping"
	"github.com/confund0/siproxygo-lib/internal/xmpp/stanza"
	"mellium.im/xmlstream"
)

func TestResponseToTimedOutIQ(t *testing.T) {

	ctx, cancel := context.WithCancel(context.Background())
	cs := xmpptest.NewClientServer(
		xmpptest.ServerHandlerFunc(func(toks xmlstream.TokenReadEncoder, start *xml.StartElement) error {

			cancel()
			iq, err := stanza.NewIQ(*start)
			if err != nil {
				return err
			}
			return ping.Handler{}.HandleIQ(iq, toks, start)
		}),
		xmpptest.ClientHandlerFunc(func(toks xmlstream.TokenReadEncoder, start *xml.StartElement) error {
			_, err := xmlstream.Copy(xmlstream.Discard(), toks)
			return err
		}),
	)

	defer func() {
		err := cs.Close()
		if err != nil {
			t.Fatalf("error closing client/server: %v", err)
		}
	}()

	_, err := cs.Client.EncodeIQ(ctx, ping.IQ{
		IQ: stanza.IQ{
			Type: stanza.GetIQ,
		},
	})
	if err != context.Canceled {
		t.Fatalf("error encoding IQ: %v", err)
	}
}

func TestInvalidStanzaErrorResponse(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping deadline terminated test in short mode")
	}

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	cs := xmpptest.NewClientServer(
		xmpptest.ServerHandlerFunc(func(tr xmlstream.TokenReadEncoder, start *xml.StartElement) error {

			start.Name.Local = "presence"
			p, err := stanza.NewPresence(*start)
			if err != nil {
				return err
			}
			p.Type = stanza.ErrorPresence
			p.To, p.From = p.From, p.To
			_, err = xmlstream.Copy(tr, p.Wrap(nil))
			if err != nil {
				return err
			}

			start.Name.Local = "iq"
			iq, err := stanza.NewIQ(*start)
			if err != nil {
				return err
			}
			_, err = xmlstream.Copy(tr, iq.Result(nil))
			return err
		}),
		xmpptest.ClientHandlerFunc(func(tr xmlstream.TokenReadEncoder, start *xml.StartElement) error {
			if start.Name.Local == "iq" {

				defer cancel()
				t.Fatal("IQ should not have been handled by general handler")
			}
			_, err := xmlstream.Copy(xmlstream.Discard(), tr)
			return err
		}),
	)

	resp, err := cs.Client.EncodeIQ(ctx, ping.IQ{
		IQ: stanza.IQ{
			ID:   "123",
			Type: stanza.GetIQ,
		},
	})
	if err != nil {
		t.Fatalf("unexpected error encoding IQ: %v", err)
	}
	tok, err := resp.Token()
	if err != nil {
		t.Fatalf("error reading response token: %v", err)
	}
	start, ok := tok.(xml.StartElement)
	if !ok {
		t.Fatalf("unexpected token in response: %v", tok)
	}
	iqName := xml.Name{Space: stanza.NSClient, Local: "iq"}
	if start.Name != iqName {
		t.Fatalf("wrong stanza in response: want=%v, got=%v", iqName, start.Name)
	}
}

func TestUnmarshalIQ_WhitespaceBeforePayload(t *testing.T) {
	payload := func() xml.TokenReader {
		return xmlstream.Wrap(
			xmlstream.Wrap(xmlstream.Token(xml.CharData("v")), xml.StartElement{Name: xml.Name{Local: "item"}}),
			xml.StartElement{Name: xml.Name{Space: "urn:example", Local: "query"}},
		)
	}
	cs := xmpptest.NewClientServer(
		xmpptest.ServerHandlerFunc(func(tr xmlstream.TokenReadEncoder, start *xml.StartElement) error {
			iq, err := stanza.NewIQ(*start)
			if err != nil {
				return err
			}
			prefix := "\n  "
			if iq.ID == "text" {
				prefix = "\n x "
			}
			_, err = xmlstream.Copy(tr, iq.Result(xmlstream.MultiReader(xmlstream.Token(xml.CharData(prefix)), payload())))
			return err
		}),
	)
	t.Cleanup(func() {
		if err := cs.Close(); err != nil {
			t.Errorf("error closing client/server: %v", err)
		}
	})
	req := stanza.IQ{Type: stanza.GetIQ}

	t.Run("UnmarshalIQ", func(t *testing.T) {
		var v struct {
			XMLName xml.Name `xml:"urn:example query"`
			Item    string   `xml:"item"`
		}
		req.ID = "unmarshal"
		if err := cs.Client.UnmarshalIQ(context.Background(), req.Wrap(nil), &v); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if v.Item != "v" {
			t.Errorf("wrong item: want=v, got=%q", v.Item)
		}
	})
	t.Run("UnmarshalIQ text", func(t *testing.T) {
		var v struct {
			XMLName xml.Name `xml:"urn:example query"`
		}
		req.ID = "text"
		if err := cs.Client.UnmarshalIQ(context.Background(), req.Wrap(nil), &v); err == nil {
			t.Fatal("want an error for text before the payload, got nil")
		}
	})
	t.Run("IterIQ", func(t *testing.T) {
		req.ID = "iter"
		iter, start, err := cs.Client.IterIQ(context.Background(), req.Wrap(nil))
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		defer iter.Close()
		if start.Name.Local != "query" {
			t.Errorf("wrong payload start: want=query, got=%q", start.Name.Local)
		}
		var items int
		for iter.Next() {
			s, _ := iter.Current()
			if s.Name.Local != "item" {
				t.Errorf("wrong child: want=item, got=%q", s.Name.Local)
			}
			items++
		}
		if err := iter.Err(); err != nil {
			t.Fatalf("iter error: %v", err)
		}
		if items != 1 {
			t.Errorf("wrong child count: want=1, got=%d", items)
		}
	})
}

func TestIterIQ_TextBeforePayload(t *testing.T) {
	cs := xmpptest.NewClientServer(
		xmpptest.ServerHandlerFunc(func(tr xmlstream.TokenReadEncoder, start *xml.StartElement) error {
			iq, err := stanza.NewIQ(*start)
			if err != nil {
				return err
			}
			var payload xml.TokenReader
			if iq.ID == "text" {
				payload = xmlstream.MultiReader(
					xmlstream.Token(xml.CharData("abc")),
					xmlstream.Wrap(nil, xml.StartElement{Name: xml.Name{Space: "urn:example", Local: "query"}}),
				)
			}
			_, err = xmlstream.Copy(tr, iq.Result(payload))
			return err
		}),
	)
	t.Cleanup(func() {
		if err := cs.Close(); err != nil {
			t.Errorf("error closing client/server: %v", err)
		}
	})

	t.Run("text", func(t *testing.T) {
		iter, _, err := cs.Client.IterIQ(context.Background(), stanza.IQ{ID: "text", Type: stanza.GetIQ}.Wrap(nil))
		if err == nil {
			iter.Close()
			t.Fatal("want an error for text before the payload, got nil")
		}
	})
	t.Run("empty", func(t *testing.T) {
		iter, _, err := cs.Client.IterIQ(context.Background(), stanza.IQ{ID: "empty", Type: stanza.GetIQ}.Wrap(nil))
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		iter.Close()
	})
}

func TestRFC6120_8_1_2_ResponseFrom(t *testing.T) {
	ours, peer := net.Pipe()
	t.Cleanup(func() {
		ours.Close()
		peer.Close()
	})
	s := xmpptest.NewClientSession(0, jid.MustParse(`alice@example.net/res`), jid.MustParse(`example.net`), ours)

	handled := make(chan string, 8)
	go func() {
		_ = s.Serve(xmpp.HandlerFunc(func(_ xmlstream.TokenReadEncoder, start *xml.StartElement) error {
			for _, a := range start.Attr {
				if a.Name.Local == "id" {
					handled <- a.Value
				}
			}
			return nil
		}))
	}()

	reqs := make(chan struct{})
	go func() {
		d := xml.NewDecoder(peer)
		for {
			tok, err := d.Token()
			if err != nil {
				return
			}
			if start, ok := tok.(xml.StartElement); ok && start.Name.Local == "iq" {
				if d.Skip() != nil {
					return
				}
				reqs <- struct{}{}
			}
		}
	}()

	reply := func(id, from string) string {
		if from == "" {
			return fmt.Sprintf(`<iq type='result' id='%s'/>`, id)
		}
		return fmt.Sprintf(`<iq type='result' id='%s' from='%s'/>`, id, from)
	}
	type result struct {
		from string
		err  error
	}

	ask := func(ctx context.Context, t *testing.T, id, to string, replies ...string) <-chan result {
		t.Helper()
		res := make(chan result, 1)
		go func() {
			iq := stanza.IQ{ID: id, Type: stanza.GetIQ}
			if to != "" {
				iq.To = jid.MustParse(to)
			}
			resp, err := s.SendIQ(ctx, iq.Wrap(nil))
			if err != nil {
				res <- result{err: err}
				return
			}
			defer resp.Close()
			tok, err := resp.Token()
			if err != nil {
				res <- result{err: err}
				return
			}
			var r result
			if start, ok := tok.(xml.StartElement); ok {
				for _, a := range start.Attr {
					if a.Name.Local == "from" {
						r.from = a.Value
					}
				}
			}
			res <- r
		}()
		select {
		case <-reqs:
		case <-time.After(2 * time.Second):
			t.Fatal("timeout waiting for the request")
		}
		for _, r := range replies {
			if _, err := io.WriteString(peer, r); err != nil {
				t.Fatalf("error writing reply: %v", err)
			}
		}
		return res
	}
	wait := func(t *testing.T, res <-chan result) result {
		t.Helper()
		select {
		case r := <-res:
			return r
		case <-time.After(2 * time.Second):
			t.Fatal("timeout waiting for the response")
		}
		return result{}
	}

	for i, tc := range []struct{ to, from string }{
		{to: "bob@example.net/r", from: "bob@example.net/r"},
		{to: "", from: ""},
		{to: "", from: "example.net"},
		{to: "", from: "alice@example.net"},
		{to: "", from: "alice@example.net/res"},
		{to: "example.net", from: ""},
		{to: "bob@example.net", from: "BOB@example.net"},
	} {
		t.Run(fmt.Sprintf("delivered/%d", i), func(t *testing.T) {
			id := fmt.Sprintf("d%d", i)
			res := ask(context.Background(), t, id, tc.to, reply(id, tc.from))
			if r := wait(t, res); r.err != nil {
				t.Fatalf("to %q from %q: want the response, got %v", tc.to, tc.from, r.err)
			}
		})
	}

	for i, tc := range []struct{ to, from string }{
		{to: "bob@example.net/r", from: "carol@example.net/r"},
		{to: "bob@example.net/r", from: ""},
		{to: "bob@example.net/r", from: "alice@example.net"},
		{to: "", from: "evil.example"},
	} {
		t.Run(fmt.Sprintf("rejected/%d", i), func(t *testing.T) {
			id := fmt.Sprintf("n%d", i)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			res := ask(ctx, t, id, tc.to, reply(id, tc.from))
			select {
			case got := <-handled:
				if got != id {
					t.Fatalf("wrong id at the handler: want=%s, got=%s", id, got)
				}
			case r := <-res:
				t.Fatalf("to %q from %q: response delivered (err %v)", tc.to, tc.from, r.err)
			case <-time.After(2 * time.Second):
				t.Fatal("timeout waiting for the handler")
			}
			cancel()
			if r := wait(t, res); r.err == nil {
				t.Fatalf("to %q from %q: want a context error, got a response", tc.to, tc.from)
			}
		})
	}

	t.Run("spoof then real", func(t *testing.T) {
		res := ask(context.Background(), t, "s", "bob@example.net/r",
			reply("s", "carol@example.net/r"), reply("s", "bob@example.net/r"))
		r := wait(t, res)
		if r.err != nil {
			t.Fatalf("want the real reply, got %v", r.err)
		}
		if r.from != "bob@example.net/r" {
			t.Errorf("wrong from: want=bob@example.net/r, got=%q", r.from)
		}
		select {
		case got := <-handled:
			if got != "s" {
				t.Errorf("wrong id at the handler: want=s, got=%s", got)
			}
		default:
			t.Error("the spoofed reply did not reach the handler")
		}
	})
}

type hookHold struct{ f func() }

func (h *hookHold) Token() (xml.Token, error) {
	if h.f != nil {
		h.f()
		h.f = nil
	}
	return nil, io.EOF
}

func TestSession_ReplyBeatsClose(t *testing.T) {
	seen := make(chan struct{}, 1)
	cs := xmpptest.NewClientServer(
		xmpptest.ClientHandlerFunc(func(toks xmlstream.TokenReadEncoder, start *xml.StartElement) error {
			if start.Name.Local == "message" {
				seen <- struct{}{}
			}
			_, err := xmlstream.Copy(xmlstream.Discard(), toks)
			return err
		}),
		xmpptest.ServerHandlerFunc(func(toks xmlstream.TokenReadEncoder, start *xml.StartElement) error {
			_, err := xmlstream.Copy(xmlstream.Discard(), toks)
			return err
		}),
	)
	t.Cleanup(func() {
		if err := cs.Close(); err != nil {
			t.Errorf("error closing client/server: %v", err)
		}
	})

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	hold := &hookHold{f: func() {
		r := xml.NewDecoder(strings.NewReader(
			`<iq xmlns="jabber:client" type="result" id="probe1"></iq>` +
				`<message xmlns="jabber:client" id="m1"></message>`))
		if err := cs.Server.Send(ctx, r); err != nil {
			t.Errorf("send reply: %v", err)
		}
		if err := cs.Server.Send(ctx, r); err != nil {
			t.Errorf("send message: %v", err)
		}
		<-seen
		xmpp.FailIQWaiters(cs.Client, xmpp.ErrOutputStreamClosed)
	}}
	resp, err := cs.Client.SendIQElement(ctx, hold, stanza.IQ{ID: "probe1", Type: stanza.GetIQ})
	if err != nil {
		t.Fatalf("SendIQElement = %v, want the reply", err)
	}
	resp.Close()
}
