// Copyright 2021 The Mellium Contributors.
// Use of this source code is governed by the BSD 2-clause
// license that can be found in the LICENSE file.

package blocklist_test

import (
	"encoding/xml"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/confund0/siproxygo-lib/internal/xmpp/blocklist"
	"github.com/confund0/siproxygo-lib/internal/xmpp/jid"
	"github.com/confund0/siproxygo-lib/internal/xmpp/mux"
	"github.com/confund0/siproxygo-lib/internal/xmpp/stanza"
	"mellium.im/xmlstream"
)

func TestHandlerPushBadItems(t *testing.T) {
	const want = "bob@example.net"
	items := map[string]string{
		"noattr":     `<item/><item jid="bob@example.net"/>`,
		"badjid":     `<item jid="@example.net"/><item jid="bob@example.net"/>`,
		"whitespace": ` <item jid="bob@example.net"/> `,
	}
	for _, op := range []string{"block", "unblock"} {
		for name, inner := range items {
			t.Run(op+"/"+name, func(t *testing.T) {
				var got []string
				h := blocklist.Handler{
					Block:   func(i blocklist.Item) { got = append(got, i.JID.String()) },
					Unblock: func(j jid.JID) { got = append(got, j.String()) },
				}
				in := `<iq xmlns="jabber:client" type="set" id="1"><` + op + ` xmlns="urn:xmpp:blocking">` +
					inner + `</` + op + `></iq>`
				d := xml.NewDecoder(strings.NewReader(in))
				tok, _ := d.Token()
				start := tok.(xml.StartElement)
				var b strings.Builder
				m := mux.New(stanza.NSClient, blocklist.Handle(h))
				err := m.HandleXMPP(struct {
					xml.TokenReader
					xmlstream.Encoder
				}{
					TokenReader: d,
					Encoder:     xml.NewEncoder(&b),
				}, &start)
				if err != nil {
					t.Fatalf("unexpected error in handler: %v", err)
				}
				if len(got) != 1 || got[0] != want {
					t.Errorf("wrong calls: want=[%s], got=%v", want, got)
				}
			})
		}
	}
}

func TestXEP0191_3_5_UnblockAllWhitespace(t *testing.T) {
	var called bool
	h := blocklist.Handler{UnblockAll: func() { called = true }}
	in := `<iq xmlns="jabber:client" type="set" id="1"><unblock xmlns="urn:xmpp:blocking">` +
		"\n  \n" + `</unblock></iq>`
	d := xml.NewDecoder(strings.NewReader(in))
	tok, _ := d.Token()
	start := tok.(xml.StartElement)
	var b strings.Builder
	m := mux.New(stanza.NSClient, blocklist.Handle(h))
	err := m.HandleXMPP(struct {
		xml.TokenReader
		xmlstream.Encoder
	}{
		TokenReader: d,
		Encoder:     xml.NewEncoder(&b),
	}, &start)
	if err != nil {
		t.Fatalf("unexpected error in handler: %v", err)
	}
	if !called {
		t.Error("UnblockAll not called for a whitespace-only unblock push")
	}
}

type limitedWriter struct{ ok, n int }

func (w *limitedWriter) EncodeToken(xml.Token) error {
	w.n++
	if w.n > w.ok {
		return errors.New("write failed")
	}
	return nil
}

func (w *limitedWriter) Flush() error { return nil }

func (w *limitedWriter) Encode(interface{}) error { return nil }

func (w *limitedWriter) EncodeElement(interface{}, xml.StartElement) error { return nil }

func TestHandlerListCopyError(t *testing.T) {
	done := make(chan struct{})
	h := blocklist.Handler{
		List: func(c chan<- jid.JID) {
			defer close(done)
			for i := 0; i < 5; i++ {
				c <- jid.MustParse(fmt.Sprintf("j%d@example.net", i))
			}
		},
	}
	start := &xml.StartElement{Name: xml.Name{Space: blocklist.NS, Local: "blocklist"}}

	rw := struct {
		xml.TokenReader
		xmlstream.Encoder
	}{Encoder: &limitedWriter{ok: 2}}
	if err := h.HandleIQ(stanza.IQ{ID: "list1", Type: stanza.GetIQ}, rw, start); err == nil {
		t.Fatal("want a write error")
	}
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("List goroutine leaked after a write error")
	}
}
