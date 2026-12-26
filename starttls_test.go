// SPDX-License-Identifier: AGPL-3.0-only

package bisat

import (
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"testing"
	"time"
)

func TestRFC6120_5_2_StartTLSBeforeAuthWithTrace(t *testing.T) {
	for _, op := range []string{"Connect", "RegistrationForm"} {
		for _, trace := range []bool{false, true} {
			op, trace := op, trace
			t.Run(fmt.Sprintf("%s/trace=%v", op, trace), func(t *testing.T) {
				t.Parallel()
				client, server := loopbackPair(t)

				var mu sync.Mutex
				var elems []string
				done := make(chan struct{})
				go func() {
					defer close(done)
					defer server.Close()
					d := xml.NewDecoder(server)
					if _, ok := nextStart(d); !ok {
						return
					}
					io.WriteString(server, `<?xml version='1.0'?><stream:stream xmlns='jabber:client' `+
						`xmlns:stream='http://etherx.jabber.org/streams' id='s1' from='example.net' version='1.0'>`+
						`<stream:features></stream:features>`)
					for {
						start, ok := nextStart(d)
						if !ok {
							return
						}
						mu.Lock()
						elems = append(elems, start.Name.Local)
						first := len(elems) == 1
						mu.Unlock()
						if first {
							io.WriteString(server, `<failure xmlns='urn:ietf:params:xml:ns:xmpp-tls'/>`)
							return
						}
					}
				}()

				w := &traceCounter{}
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				var err error
				switch op {
				case "Connect":
					cfg := testConfig()
					cfg.Dial = func(context.Context, string) (net.Conn, error) { return client, nil }
					if trace {
						cfg.StanzaTrace = w
					}
					c, errN := New(cfg)
					if errN != nil {
						t.Fatal(errN)
					}
					t.Cleanup(func() { c.Close() })
					err = c.Connect(ctx)
				case "RegistrationForm":
					rcfg := RegisterConfig{
						Domain: "example.net",
						Dial:   func(context.Context, string) (net.Conn, error) { return client, nil },
					}
					if trace {
						rcfg.StanzaTrace = w
					}
					_, err = RegistrationForm(ctx, rcfg)
				}

				<-done
				if err == nil {
					t.Fatal("got nil error, want an error")
				}
				if errors.Is(err, context.DeadlineExceeded) {
					t.Fatalf("got a deadline error: %v", err)
				}
				mu.Lock()
				defer mu.Unlock()
				if len(elems) == 0 || elems[0] != "starttls" {
					t.Fatalf("first client element = %v, want [starttls ...]", elems)
				}
				for _, e := range elems {
					if e == "iq" {
						t.Fatalf("client sent an iq in clear text: %v", elems)
					}
				}
			})
		}
	}
}
