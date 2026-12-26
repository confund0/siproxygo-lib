// SPDX-License-Identifier: AGPL-3.0-only

package bisat

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"
	"time"

	"github.com/confund0/siproxygo-lib/internal/proxytest"
)

func TestProxy_DownloadThroughProxy(t *testing.T) {
	t.Parallel()
	data := []byte("hello through the proxy")
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write(data)
	}))
	t.Cleanup(srv.Close)

	for _, scheme := range []string{"socks5", "http"} {
		t.Run(scheme, func(t *testing.T) {
			t.Parallel()
			proxy := proxytest.Start(t, scheme, "", "", func(target string) (string, string) {
				if target != "example.com:443" {
					return "", ""
				}
				return "tcp", srv.Listener.Addr().String()
			})
			cfg := testConfig()
			cfg.HTTPClient = srv.Client()
			cfg.Proxy = proxy.URL
			c, err := New(cfg)
			if err != nil {
				t.Fatal(err)
			}
			var buf bytes.Buffer
			n, err := c.Download(context.Background(), SharedFile{URLs: []string{"https://example.com/f.bin"}, Size: int64(len(data))}, &buf)
			if err != nil {
				t.Fatal(err)
			}
			if n != int64(len(data)) || !bytes.Equal(buf.Bytes(), data) {
				t.Fatalf("Download: n=%d body=%q, want %d matching bytes", n, buf.Bytes(), len(data))
			}
			want := []proxytest.Request{{Target: "example.com:443", Name: true}}
			if got := proxy.Requests(); !reflect.DeepEqual(got, want) {
				t.Fatalf("Requests() = %+v, want %+v", got, want)
			}
		})
	}
}

type stubRoundTripper struct{}

func (stubRoundTripper) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, errors.New("bisat: stubRoundTripper: not used")
}

func TestProxy_AppHTTPClientUnchanged(t *testing.T) {
	t.Parallel()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer srv.Close()
	hc := srv.Client()

	proxy := proxytest.Start(t, "socks5", "", "", func(target string) (string, string) {
		return "tcp", srv.Listener.Addr().String()
	})
	cfg := testConfig()
	cfg.HTTPClient = hc
	cfg.Proxy = proxy.URL
	if _, err := New(cfg); err != nil {
		t.Fatal(err)
	}
	tr, ok := hc.Transport.(*http.Transport)
	if !ok || tr.Proxy != nil {
		t.Fatalf("app's http.Client.Transport.Proxy changed: ok=%v tr=%+v", ok, tr)
	}

	cfg2 := testConfig()
	cfg2.HTTPClient = &http.Client{Transport: stubRoundTripper{}}
	cfg2.Proxy = proxy.URL
	if _, err := New(cfg2); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("Proxy with a non-*http.Transport RoundTripper: err = %v, want ErrInvalidArgument", err)
	}
}

func TestProxy_IgnoresEnvironmentProxy(t *testing.T) {
	recording := proxytest.Start(t, "http", "", "", func(target string) (string, string) {
		return "", ""
	})
	t.Setenv("HTTPS_PROXY", recording.URL)

	c, err := New(testConfig())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://proxy-env-test.invalid/f.bin", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, _ := c.httpClient().Do(req)
	if resp != nil {
		resp.Body.Close()
	}
	if got := recording.Requests(); len(got) != 0 {
		t.Fatalf("Requests() = %+v, want none: HTTPS_PROXY from the environment reached the proxy", got)
	}
}

type wrappedRT struct{}

func (wrappedRT) RoundTrip(*http.Request) (*http.Response, error) { return nil, http.ErrNotSupported }

func TestProxy_WrappedDefaultTransport(t *testing.T) {
	old := http.DefaultTransport
	http.DefaultTransport = wrappedRT{}
	t.Cleanup(func() { http.DefaultTransport = old })
	if _, err := New(testConfig()); err != nil {
		t.Fatal(err)
	}
}
