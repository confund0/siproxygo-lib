// SPDX-License-Identifier: AGPL-3.0-only

package bisat

import (
	"context"
	"crypto/tls"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

func TestTLSPin_NoLeakToAppH2(t *testing.T) {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	srv.EnableHTTP2 = true
	srv.StartTLS()
	defer srv.Close()
	var got atomic.Bool
	appTr := &http.Transport{
		TLSClientConfig: &tls.Config{NextProtos: []string{"h2"}},
		TLSNextProto: map[string]func(string, *tls.Conn) http.RoundTripper{
			"h2": func(authority string, c *tls.Conn) http.RoundTripper {
				got.Store(true)
				return failRT{}
			},
		},
	}
	cfg := testConfig()
	cfg.HTTPClient = &http.Client{Transport: appTr}
	cfg.TLSPin = spkiHex(srv.Certificate())
	c, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	req, _ := http.NewRequestWithContext(context.Background(), "GET", srv.URL, nil)
	resp, err := c.httpClient().Do(req)
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	resp.Body.Close()
	if resp.ProtoMajor != 2 {
		t.Errorf("proto %s, want HTTP/2 from the clone's own pool", resp.Proto)
	}
	if got.Load() {
		t.Errorf("LEAK: the app's own TLSNextProto h2 func got a pin-accepted conn")
	}
}

type failRT struct{}

func (failRT) RoundTrip(*http.Request) (*http.Response, error) { return nil, errors.New("probe") }
