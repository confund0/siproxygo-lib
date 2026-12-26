// Copyright 2021 The Mellium Contributors.
// Use of this source code is governed by the BSD 2-clause
// license that can be found in the LICENSE file.

package history_test

import (
	"bytes"
	"context"
	"encoding/xml"
	"io"
	"strings"
	"testing"

	"github.com/confund0/siproxygo-lib/internal/xmpp/history"
	"github.com/confund0/siproxygo-lib/internal/xmpp/internal/xmpptest"
	"github.com/confund0/siproxygo-lib/internal/xmpp/jid"
	"github.com/confund0/siproxygo-lib/internal/xmpp/mux"
	"github.com/confund0/siproxygo-lib/internal/xmpp/paging"
	"github.com/confund0/siproxygo-lib/internal/xmpp/stanza"
	"mellium.im/xmlstream"
)

func TestRoundTrip(t *testing.T) {
	count := uint64(10)
	out := paging.Set{Count: &count}
	var foundMessages int
	h := history.NewHandler(mux.MessageHandlerFunc(func(stanza.Message, xmlstream.TokenReadEncoder) error {
		foundMessages++
		return nil
	}))
	m := mux.New(
		"",
		mux.IQFunc(stanza.SetIQ, xml.Name{Space: history.NS, Local: "query"}, func(iq stanza.IQ, e xmlstream.TokenReadEncoder, start *xml.StartElement) error {
			xmlstream.Copy(e, stanza.Message{}.Wrap(xmlstream.Wrap(
				nil,
				xml.StartElement{Name: xml.Name{Space: history.NS, Local: "result"}, Attr: []xml.Attr{{
					Name:  xml.Name{Local: "queryid"},
					Value: "123",
				}}},
			)))
			xmlstream.Copy(e, stanza.Message{}.Wrap(xmlstream.Wrap(
				nil,
				xml.StartElement{Name: xml.Name{Space: history.NS, Local: "result"}, Attr: []xml.Attr{{
					Name:  xml.Name{Local: "queryid"},
					Value: "123",
				}}},
			)))
			_, err := xmlstream.Copy(e, iq.Result(xmlstream.Wrap(
				out.TokenReader(),
				xml.StartElement{Name: xml.Name{Space: history.NS, Local: "fin"}},
			)))
			return err
		}),
		history.Handle(h),
	)
	cs := xmpptest.NewClientServer(
		xmpptest.ServerHandler(m),
		xmpptest.ClientHandler(m),
	)

	to := jid.MustParse("example.net")
	res, err := history.Fetch(context.Background(), history.Query{AfterID: "123"}, to, cs.Client)
	if err != nil {
		t.Fatalf("error fetching history: %v", err)
	}

	if res.Set.Count == nil || out.Count == nil {
		t.Fatal("did not expect nil count")
	}
	if *res.Set.Count != *out.Count {
		t.Errorf("wrong output: want=%d, got=%d", *out.Count, *res.Set.Count)
	}
	if foundMessages != 2 {
		t.Errorf("expected %d messages, got=%d", 2, foundMessages)
	}

	foundMessages = 0
	iter := h.Fetch(context.Background(), history.Query{ID: "123", AfterID: "123"}, to, cs.Client)
	for iter.Next() {
		if cur := iter.Current(); cur == nil {
			t.Errorf("found nil current message")
		}
		foundMessages++
	}
	if err := iter.Err(); err != nil {
		t.Errorf("error iterating: %v", err)
	}
	if foundMessages != 2 {
		t.Errorf("expected %d messages, got=%d", 2, foundMessages)
	}
	res = iter.Result()
	if res.Set.Count == nil {
		t.Errorf("got nil count")
	} else {
		if *res.Set.Count != 10 {
			t.Errorf("wrong count: want=10, got=%d", *res.Set.Count)
		}
	}

	err = iter.Close()
	if err != nil {
		t.Fatalf("noop close returned error somehow: %v", err)
	}
}

func TestXEP0313_4_SpaceBeforeResult(t *testing.T) {
	rw := struct {
		io.Reader
		io.Writer
	}{
		Reader: strings.NewReader(`<message from="t@b"> <result xmlns="urn:xmpp:mam:2" queryid="x"/></message>`),
		Writer: &bytes.Buffer{},
	}
	s := xmpptest.NewClientSession(0, jid.MustParse("t@b/r"), jid.MustParse("b"), rw)
	err := s.Serve(mux.New("", history.Handle(history.NewHandler(nil))))
	if err != nil {
		t.Errorf("serve: %v", err)
	}
}
