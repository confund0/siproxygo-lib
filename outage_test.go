// SPDX-License-Identifier: AGPL-3.0-only

package bisat

import (
	"context"
	"encoding/xml"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func outageInitPeer(t *testing.T, cfg Config, serverFields string) (*Client, net.Conn, *xml.Decoder, *lockedBuf, <-chan struct{}) {
	t.Helper()
	log := &lockedBuf{}
	cfg.Logger = slog.New(slog.NewTextHandler(log, &slog.HandlerOptions{Level: slog.LevelDebug}))
	c, peer, d := servedClient(t, cfg)
	c.mu.Lock()
	sess := c.sess
	c.mu.Unlock()
	done := make(chan struct{})
	go func() {
		defer close(done)
		c.chatInit(context.Background(), sess)
	}()
	q := readIQ(t, d, "disco#info")
	if q.To != "alice@example.net" {
		t.Fatalf("first disco#info to %q, want our bare JID", q.To)
	}
	replyIQ(t, peer, q, "result", ownDisco())
	q = readIQ(t, d, "disco#info")
	if q.To != "example.net" {
		t.Fatalf("second disco#info to %q, want the server", q.To)
	}
	replyIQ(t, peer, q, "result", `<query xmlns="http://jabber.org/protocol/disco#info"><identity category="server" type="im"/>`+serverFields+`</query>`)
	return c, peer, d, log, done
}

func sosForm(addrs ...string) string {
	s := `<x xmlns="jabber:x:data" type="result"><field var="FORM_TYPE" type="hidden"><value>` +
		nsSOS + `</value></field><field var="external-status-addresses">`
	for _, a := range addrs {
		s += `<value>` + a + `</value>`
	}
	return s + `</field></x>`
}

func outageClient(t *testing.T, httpClient *http.Client, addrs ...string) *Client {
	t.Helper()
	cfg := testConfig()
	cfg.HTTPClient = httpClient
	c, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	c.saveOutageAddrs(DiscoInfo{Forms: []DiscoForm{{Type: nsSOS, Fields: map[string][]string{"external-status-addresses": addrs}}}})
	return c
}

func TestXEP0455_2_1_AddressesFromServerInfo(t *testing.T) {
	t.Parallel()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, `{}`)
	}))
	defer srv.Close()

	st := NewMemStore()
	key := make([]byte, 32)
	cfg := testConfig()
	cfg.Store, cfg.StoreKey, cfg.HTTPClient = st, key, srv.Client()

	c1, peer1, _, _, done1 := outageInitPeer(t, cfg, sosForm(srv.URL+"/s.json"))
	waitDone(t, done1)
	peer1.Close()
	c1.Close()

	c2, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer c2.Close()
	outage, err := c2.OutageStatus(context.Background())
	if err != nil || outage.Outage {
		t.Fatalf("OutageStatus = %+v, %v, want no outage, nil err", outage, err)
	}
}

func TestXEP0455_2_1_FormTypeScoped(t *testing.T) {
	t.Parallel()
	other := `<x xmlns="jabber:x:data" type="result"><field var="FORM_TYPE" type="hidden"><value>urn:example:other</value></field>` +
		`<field var="external-status-addresses"><value>https://ok/s.json</value></field></x>`
	c, peer, _, _, done := outageInitPeer(t, testConfig(), other)
	waitDone(t, done)
	defer peer.Close()
	defer c.Close()
	addrs, err := c.loadOutageAddrs()
	if err != nil || len(addrs) != 0 {
		t.Fatalf("addrs = %v, err = %v, want none", addrs, err)
	}
}

func TestXEP0455_2_1_InvalidAddressSkipped(t *testing.T) {
	t.Parallel()
	c, peer, _, _, done := outageInitPeer(t, testConfig(),
		sosForm("::bad", "ftp://h/s.json", "https:///x", "https://ok/s.json"))
	waitDone(t, done)
	defer peer.Close()
	defer c.Close()
	addrs, err := c.loadOutageAddrs()
	if err != nil || !reflect.DeepEqual(addrs, []string{"https://ok/s.json"}) {
		t.Fatalf("addrs = %v, err = %v, want [https://ok/s.json]", addrs, err)
	}
}

func TestXEP0455_2_1_FormGoneClearsRecord(t *testing.T) {
	t.Parallel()
	cfg := testConfig()
	cfg.Store, cfg.StoreKey = NewMemStore(), make([]byte, 32)

	c1, peer1, _, _, done1 := outageInitPeer(t, cfg, sosForm("https://ok/s.json"))
	waitDone(t, done1)
	peer1.Close()
	c1.Close()

	c2, peer2, _, _, done2 := outageInitPeer(t, cfg, "")
	waitDone(t, done2)
	if addrs, err := c2.loadOutageAddrs(); err != nil || len(addrs) != 0 {
		t.Fatalf("addrs after no form = %v, err = %v, want none", addrs, err)
	}
	peer2.Close()
	c2.Close()

	c3, peer3, _, _, done3 := outageInitPeer(t, cfg, sosForm("https://ok2/s.json"))
	waitDone(t, done3)
	peer3.Close()
	c3.Close()

	c4, peer4, d4 := servedClient(t, cfg)
	c4.mu.Lock()
	sess4 := c4.sess
	c4.mu.Unlock()
	done4 := make(chan struct{})
	go func() {
		defer close(done4)
		c4.chatInit(context.Background(), sess4)
	}()
	q := readIQ(t, d4, "disco#info")
	replyIQ(t, peer4, q, "result", ownDisco())
	q = readIQ(t, d4, "disco#info")
	replyIQ(t, peer4, q, "error", `<error type="cancel"><service-unavailable xmlns="urn:ietf:params:xml:ns:xmpp-stanzas"/></error>`)
	waitDone(t, done4)
	defer peer4.Close()
	defer c4.Close()
	if addrs, err := c4.loadOutageAddrs(); err != nil || !reflect.DeepEqual(addrs, []string{"https://ok2/s.json"}) {
		t.Fatalf("addrs after disco error = %v, err = %v, want [https://ok2/s.json]", addrs, err)
	}
}

func TestXEP0455_2_2_UnknownFieldsIgnored(t *testing.T) {
	t.Parallel()
	b := []byte(`{"beginning":"2021-01-12T01:01:01Z","planned":"yes","expected_end":"not-a-time","extra":{"x":1}}`)
	got, err := parseOutageStatus(b)
	if err != nil {
		t.Fatalf("parseOutageStatus: %v", err)
	}
	if !got.Outage || got.Planned || !got.ExpectedEnd.IsZero() {
		t.Fatalf("got %+v, want Outage true, Planned false, ExpectedEnd zero", got)
	}
	want, _ := time.Parse(time.RFC3339, "2021-01-12T01:01:01Z")
	if !got.Beginning.Equal(want) {
		t.Fatalf("Beginning = %v, want %v", got.Beginning, want)
	}
}

func TestXEP0455_2_2_Message(t *testing.T) {
	t.Parallel()
	got, err := parseOutageStatus([]byte(`{"beginning":"2021-01-12T01:01:01Z","message":{"default":"d","en":"e","fr":1}}`))
	if err != nil {
		t.Fatalf("parseOutageStatus: %v", err)
	}
	if want := map[string]string{"default": "d", "en": "e"}; !reflect.DeepEqual(got.Message, want) {
		t.Fatalf("Message = %v, want %v", got.Message, want)
	}
	for _, m := range []string{`"text"`, `null`, `["a"]`} {
		got, err := parseOutageStatus([]byte(`{"beginning":"2021-01-12T01:01:01Z","message":` + m + `}`))
		if err != nil || got.Message != nil {
			t.Fatalf("message %s: Message = %v, err %v, want nil", m, got.Message, err)
		}
	}
}

func TestXEP0455_2_2_EmptyIsNoOutage(t *testing.T) {
	t.Parallel()
	var calls int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&calls, 1)
		if r.URL.Path != "/empty" {
			t.Error("second address must not be tried")
			return
		}
		io.WriteString(w, `{}`)
	}))
	defer srv.Close()
	c := outageClient(t, srv.Client(), srv.URL+"/empty", srv.URL+"/other")
	defer c.Close()
	got, err := c.OutageStatus(context.Background())
	if err != nil || got.Outage {
		t.Fatalf("OutageStatus = %+v, %v, want no outage, nil err", got, err)
	}
	if calls != 1 {
		t.Fatalf("calls = %d, want 1 (second address not tried)", calls)
	}
}

func TestXEP0455_2_2_BadStatus(t *testing.T) {
	t.Parallel()
	cases := []struct{ name, body string }{
		{"not json", "not json"},
		{"json array", `["a","b"]`},
		{"json null", `null`},
		{"missing beginning", `{"planned":true}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if _, err := parseOutageStatus([]byte(tc.body)); !errors.Is(err, ErrBadOutageStatus) {
				t.Fatalf("err = %v, want ErrBadOutageStatus", err)
			}
		})
	}

	big := `{"beginning":"2021-01-12T01:01:01Z"}` + strings.Repeat(" ", maxOutageStatusSize)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, big)
	}))
	defer srv.Close()
	c := outageClient(t, srv.Client(), srv.URL+"/big")
	defer c.Close()
	if _, err := c.OutageStatus(context.Background()); !errors.Is(err, ErrBadOutageStatus) {
		t.Fatalf("err = %v, want ErrBadOutageStatus", err)
	}
}

func TestXEP0455_4_NextAddressOnFailure(t *testing.T) {
	t.Parallel()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/503":
			w.WriteHeader(http.StatusServiceUnavailable)
		case "/bad":
			io.WriteString(w, "not json")
		case "/ok":
			io.WriteString(w, `{"beginning":"2021-01-12T01:01:01Z"}`)
		}
	}))
	defer srv.Close()

	c := outageClient(t, srv.Client(), srv.URL+"/503", srv.URL+"/bad", srv.URL+"/ok")
	defer c.Close()
	got, err := c.OutageStatus(context.Background())
	if err != nil || !got.Outage {
		t.Fatalf("OutageStatus = %+v, %v, want the third address's outage status", got, err)
	}

	c2 := outageClient(t, srv.Client(), srv.URL+"/503", srv.URL+"/bad")
	defer c2.Close()
	_, err = c2.OutageStatus(context.Background())
	if !errors.Is(err, ErrBadOutageStatus) {
		t.Fatalf("err = %v, want ErrBadOutageStatus (the last address's error)", err)
	}
}

func TestXEP0455_4_NoAddresses(t *testing.T) {
	t.Parallel()
	c, err := New(testConfig())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err := c.OutageStatus(context.Background()); !errors.Is(err, ErrNotSupported) {
		t.Fatalf("err = %v, want ErrNotSupported", err)
	}
}

func TestXEP0455_4_HTTPRedirects(t *testing.T) {
	t.Parallel()

	var end string
	hsrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/start" {
			http.Redirect(w, r, end, http.StatusFound)
			return
		}
		io.WriteString(w, `{}`)
	}))
	defer hsrv.Close()
	end = hsrv.URL + "/end"
	c := outageClient(t, hsrv.Client(), hsrv.URL+"/start")
	defer c.Close()
	got, err := c.OutageStatus(context.Background())
	if err != nil || got.Outage {
		t.Fatalf("http redirect: OutageStatus = %+v, %v, want it followed to no outage", got, err)
	}

	tsrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://example.invalid/end", http.StatusFound)
	}))
	defer tsrv.Close()
	c2 := outageClient(t, tsrv.Client(), tsrv.URL+"/start")
	defer c2.Close()
	_, err = c2.OutageStatus(context.Background())
	if !errors.Is(err, errNonHTTPSRedirect) {
		t.Fatalf("err = %v, want errNonHTTPSRedirect", err)
	}
}

func TestXEP0455_NoTextInLog(t *testing.T) {
	t.Parallel()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, `{"beginning":"2021-01-12T01:01:01Z","message":{"default":"do not log this secret text"}}`)
	}))
	defer srv.Close()
	log := &lockedBuf{}
	cfg := testConfig()
	cfg.Logger = slog.New(slog.NewTextHandler(log, &slog.HandlerOptions{Level: slog.LevelDebug}))
	cfg.HTTPClient = srv.Client()
	c, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	addr := srv.URL + "/very/secret/path?token=xyz"
	c.saveOutageAddrs(DiscoInfo{Forms: []DiscoForm{{Type: nsSOS, Fields: map[string][]string{"external-status-addresses": {addr}}}}})
	got, err := c.OutageStatus(context.Background())
	if err != nil || !got.Outage {
		t.Fatalf("OutageStatus = %+v, %v", got, err)
	}
	out := log.String()
	if strings.Contains(out, "secret") || strings.Contains(out, "token=xyz") {
		t.Fatalf("log holds the path, query or message text:\n%s", out)
	}
	host := strings.TrimPrefix(strings.TrimPrefix(srv.URL, "https://"), "http://")
	if !strings.Contains(out, host) {
		t.Fatalf("log missing host %q:\n%s", host, out)
	}
}
