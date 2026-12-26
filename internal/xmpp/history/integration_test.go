// Copyright 2022 The Mellium Contributors.
// Use of this source code is governed by the BSD 2-clause
// license that can be found in the LICENSE file.

//go:build integration

package history_test

import (
	"context"
	"crypto/tls"
	"testing"

	"github.com/confund0/siproxygo-lib/internal/xmpp"
	"github.com/confund0/siproxygo-lib/internal/xmpp/history"
	"github.com/confund0/siproxygo-lib/internal/xmpp/internal/integration"
	"github.com/confund0/siproxygo-lib/internal/xmpp/internal/integration/prosody"
	"github.com/confund0/siproxygo-lib/internal/xmpp/mux"
	"github.com/confund0/siproxygo-lib/internal/xmpp/stanza"
	"mellium.im/sasl"
	"mellium.im/xmlstream"
)

func TestIntegrationFetch(t *testing.T) {
	prosodyRun := prosody.Test(context.TODO(), t,
		integration.Log(),
		prosody.ListenC2S(),
		prosody.Modules("mam"),
	)
	prosodyRun(integrationFetch)
}

func integrationFetch(ctx context.Context, t *testing.T, cmd *integration.Cmd) {
	j, pass := cmd.User()
	session, err := cmd.DialClient(ctx, j, t,
		xmpp.StartTLS(&tls.Config{
			InsecureSkipVerify: true,
		}),
		xmpp.SASL("", pass, sasl.Plain),
		xmpp.BindResource(),
	)
	if err != nil {
		t.Fatalf("error connecting: %v", err)
	}
	var messages int
	messageHandler := history.NewHandler(mux.MessageHandlerFunc(func(msg stanza.Message, t xmlstream.TokenReadEncoder) error {
		messages++
		return nil
	}))
	closed := make(chan struct{})
	t.Cleanup(func() {
		err = session.Close()
		if err != nil {
			t.Fatalf("error closing session: %v", err)
		}
		<-closed
	})
	go func() {
		m := mux.New(stanza.NSClient, history.Handle(messageHandler))
		err := session.Serve(m)
		if err != nil {
			t.Errorf("error from serve: %v", err)
		}
		close(closed)
	}()

	res, err := history.Fetch(ctx, history.Query{}, j, session)
	if err != nil {
		t.Fatalf("error fetching history: %v", err)
	}
	if messages > 0 {
		t.Fatalf("%d messages returned but there should be nothing in history", messages)
	}
	if !res.Complete {
		t.Fatalf("expected empty result set to be complete")
	}

	err = session.Encode(ctx, struct {
		stanza.Message
		Body string `xml:"body"`
	}{
		Message: stanza.Message{
			Type: stanza.ChatMessage,
			To:   j,
		},
		Body: "test",
	})
	if err != nil {
		t.Fatalf("error sending message: %v", err)
	}
	res, err = history.Fetch(ctx, history.Query{}, j, session)
	if err != nil {
		t.Fatalf("error fetching history again: %v", err)
	}

	if messages != 2 {
		t.Fatalf("wrong number of messages returned: want=2, got=%d", messages)
	}
	if !res.Complete {
		t.Fatalf("expected result set to be complete")
	}
}
