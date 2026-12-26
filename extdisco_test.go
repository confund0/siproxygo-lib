// SPDX-License-Identifier: AGPL-3.0-only

package bisat

import (
	"context"
	"errors"
	"log/slog"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestXEP0215_2_ErrorReply(t *testing.T) {
	t.Parallel()
	c, peer, d := servedClient(t, testConfig())
	ch := async(func() ([]ExternalService, error) { return c.ExternalServices(context.Background()) })
	q := readIQ(t, d, "urn:xmpp:extdisco:2")
	if q.To != "example.net" {
		t.Errorf("services IQ went to %q, want example.net", q.To)
	}
	replyIQ(t, peer, q, "error", `<error type="cancel"><service-unavailable xmlns="urn:ietf:params:xml:ns:xmpp-stanzas"/></error>`)
	_, err := wait(t, ch)
	var se *StanzaError
	if !errors.As(err, &se) || se.Condition != "service-unavailable" {
		t.Fatalf("got %v, want *StanzaError service-unavailable", err)
	}
}

func TestXEP0215_2_ExtendedInfoIgnored(t *testing.T) {
	t.Parallel()
	c, peer, d := servedClient(t, testConfig())
	ch := async(func() ([]ExternalService, error) { return c.ExternalServices(context.Background()) })
	q := readIQ(t, d, "urn:xmpp:extdisco:2")
	replyIQ(t, peer, q, "result", `<services xmlns="urn:xmpp:extdisco:2">`+
		`<service host="stun.example.net" type="stun"><x xmlns="jabber:x:data" type="result">`+
		`<field var="a"><value>b</value></field></x></service><service/></services>`)
	got, err := wait(t, ch)
	if err != nil {
		t.Fatal(err)
	}
	want := []ExternalService{{Type: "stun", Host: "stun.example.net"}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v, want %+v", got, want)
	}
}

func TestXEP0215_2_Attributes(t *testing.T) {
	t.Parallel()
	c, err := New(testConfig())
	if err != nil {
		t.Fatal(err)
	}
	future := time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC)
	cases := []struct {
		name string
		in   extServiceXML
		want ExternalService
		ok   bool
	}{
		{"expires parsed UTC", extServiceXML{Type: "turn", Host: "h", Expires: future.Format(time.RFC3339)},
			ExternalService{Type: "turn", Host: "h", Expires: future}, true},
		{"malformed expires zero", extServiceXML{Type: "turn", Host: "h", Expires: "not-a-time"},
			ExternalService{Type: "turn", Host: "h"}, true},
		{"expires offset parsed UTC", extServiceXML{Type: "turn", Host: "h", Expires: "2030-01-02T05:04:05+02:00"},
			ExternalService{Type: "turn", Host: "h", Expires: future}, true},
		{"bad port letters dropped", extServiceXML{Type: "turn", Host: "h", Port: "abc"},
			ExternalService{}, false},
		{"bad port out of range dropped", extServiceXML{Type: "turn", Host: "h", Port: "70000"},
			ExternalService{}, false},
		{"no port is 0", extServiceXML{Type: "turn", Host: "h"},
			ExternalService{Type: "turn", Host: "h"}, true},
		{"restricted 1", extServiceXML{Type: "turn", Host: "h", Restricted: "1"},
			ExternalService{Type: "turn", Host: "h", Restricted: true}, true},
		{"restricted true", extServiceXML{Type: "turn", Host: "h", Restricted: "true"},
			ExternalService{Type: "turn", Host: "h", Restricted: true}, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := decodeExtService(c, tc.in)
			if ok != tc.ok {
				t.Fatalf("ok = %v, want %v", ok, tc.ok)
			}
			if ok && !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("got %+v, want %+v", got, tc.want)
			}
		})
	}
}

func TestXEP0215_3_1_RequestAll(t *testing.T) {
	t.Parallel()
	c, peer, d := servedClient(t, testConfig())
	ch := async(func() ([]ExternalService, error) { return c.ExternalServices(context.Background()) })
	q := readIQ(t, d, "urn:xmpp:extdisco:2")
	if q.To != "example.net" {
		t.Errorf("got To %q, want example.net", q.To)
	}
	if strings.Contains(q.Inner, "type=") {
		t.Errorf("services request %s, want no type attribute (3.1: a request for all services)", q.Inner)
	}
	replyIQ(t, peer, q, "result", `<services xmlns="urn:xmpp:extdisco:2">`+
		`<service host="stun.shakespeare.lit" port="9998" transport="udp" type="stun"/>`+
		`<service host="relay.shakespeare.lit" password="jj929jkj5sadjfj93v3n" port="9999" transport="udp" type="turn" username="nb78932lkjlskjfdb7g8"/>`+
		`<service host="192.0.2.1" port="8888" transport="udp" type="stun"/>`+
		`<service host="192.0.2.1" port="8889" password="93jn3bakj9s832lrjbbz" transport="udp" type="turn" username="auu98sjl2wk3e9fjdsl7"/>`+
		`<service host="ftp.shakespeare.lit" name="Shakespearean File Server" password="guest" port="20" transport="tcp" type="ftp" username="guest"/>`+
		`</services>`)
	got, err := wait(t, ch)
	if err != nil {
		t.Fatal(err)
	}
	want := []ExternalService{
		{Type: "stun", Host: "stun.shakespeare.lit", Port: 9998, Transport: "udp"},
		{Type: "turn", Host: "relay.shakespeare.lit", Port: 9999, Transport: "udp", Username: "nb78932lkjlskjfdb7g8", Password: "jj929jkj5sadjfj93v3n"},
		{Type: "stun", Host: "192.0.2.1", Port: 8888, Transport: "udp"},
		{Type: "turn", Host: "192.0.2.1", Port: 8889, Transport: "udp", Username: "auu98sjl2wk3e9fjdsl7", Password: "93jn3bakj9s832lrjbbz"},
		{Type: "ftp", Host: "ftp.shakespeare.lit", Port: 20, Transport: "tcp", Username: "guest", Password: "guest", Name: "Shakespearean File Server"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v, want %+v", got, want)
	}
}

func TestXEP0215_3_3_RequestCredentials(t *testing.T) {
	t.Parallel()
	c, peer, d := servedClient(t, testConfig())
	ch := async(func() ([]ExternalService, error) { return c.ExternalServices(context.Background()) })
	q := readIQ(t, d, "urn:xmpp:extdisco:2")
	replyIQ(t, peer, q, "result", `<services xmlns="urn:xmpp:extdisco:2">`+
		`<service host="turn.example.net" port="3478" type="turn" restricted="true"/></services>`)
	q = readIQ(t, d, "credentials")
	if !strings.Contains(q.Inner, `host="turn.example.net"`) || !strings.Contains(q.Inner, `type="turn"`) ||
		!strings.Contains(q.Inner, `port="3478"`) {
		t.Fatalf("credentials request %s, want host, type and port", q.Inner)
	}
	replyIQ(t, peer, q, "result", `<credentials xmlns="urn:xmpp:extdisco:2">`+
		`<service host="turn.example.net" port="3478" type="turn" username="u" password="p" expires="2030-01-02T03:04:05Z"/></credentials>`)
	got, err := wait(t, ch)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Username != "u" || got[0].Password != "p" || !got[0].Restricted {
		t.Fatalf("got %+v, want filled credentials", got)
	}
	if !got[0].Expires.Equal(time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC)) {
		t.Fatalf("got expires %v, want 2030-01-02T03:04:05Z", got[0].Expires)
	}
}

func TestXEP0215_3_3_CredentialsPickPort(t *testing.T) {
	t.Parallel()
	t.Run("pick matching port", func(t *testing.T) {
		t.Parallel()
		c, peer, d := servedClient(t, testConfig())
		ch := async(func() ([]ExternalService, error) { return c.ExternalServices(context.Background()) })
		q := readIQ(t, d, "urn:xmpp:extdisco:2")
		replyIQ(t, peer, q, "result", `<services xmlns="urn:xmpp:extdisco:2">`+
			`<service host="turn.example.net" port="3478" type="turn" restricted="true"/></services>`)
		q = readIQ(t, d, "credentials")
		replyIQ(t, peer, q, "result", `<credentials xmlns="urn:xmpp:extdisco:2">`+
			`<service host="turn.example.net" port="3479" type="turn" username="wrong" password="wrong"/>`+
			`<service host="turn.example.net" port="3478" type="turn" username="right" password="right"/></credentials>`)
		got, err := wait(t, ch)
		if err != nil {
			t.Fatal(err)
		}
		if len(got) != 1 || got[0].Username != "right" || got[0].Password != "right" {
			t.Fatalf("got %+v, want the service with our port", got)
		}
	})
	t.Run("item not found keeps service", func(t *testing.T) {
		t.Parallel()
		c, peer, d := servedClient(t, testConfig())
		ch := async(func() ([]ExternalService, error) { return c.ExternalServices(context.Background()) })
		q := readIQ(t, d, "urn:xmpp:extdisco:2")
		replyIQ(t, peer, q, "result", `<services xmlns="urn:xmpp:extdisco:2">`+
			`<service host="turn.example.net" port="3478" type="turn" restricted="true"/></services>`)
		q = readIQ(t, d, "credentials")
		replyIQ(t, peer, q, "error", `<error type="cancel"><item-not-found xmlns="urn:ietf:params:xml:ns:xmpp-stanzas"/></error>`)
		got, err := wait(t, ch)
		if err != nil {
			t.Fatal(err)
		}
		if len(got) != 1 || got[0].Username != "" || got[0].Password != "" || !got[0].Restricted {
			t.Fatalf("got %+v, want the service kept without credentials", got)
		}
	})
}

func TestXEP0215_3_3_RequestCredentialsPartial(t *testing.T) {
	t.Parallel()
	c, peer, d := servedClient(t, testConfig())
	ch := async(func() ([]ExternalService, error) { return c.ExternalServices(context.Background()) })
	q := readIQ(t, d, "urn:xmpp:extdisco:2")
	replyIQ(t, peer, q, "result", `<services xmlns="urn:xmpp:extdisco:2">`+
		`<service host="turn.example.net" port="3478" type="turn" restricted="true" username="partial"/></services>`)
	q = readIQ(t, d, "credentials")
	replyIQ(t, peer, q, "result", `<credentials xmlns="urn:xmpp:extdisco:2">`+
		`<service host="turn.example.net" port="3478" type="turn" username="u" password="p"/></credentials>`)
	got, err := wait(t, ch)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Username != "u" || got[0].Password != "p" {
		t.Fatalf("got %+v, want a credentials request for a service missing only the password", got)
	}
}

func TestXEP0215_3_3_CredentialsCtxCanceled(t *testing.T) {
	t.Parallel()
	c, peer, d := servedClient(t, testConfig())
	ctx, cancel := context.WithCancel(context.Background())
	ch := async(func() ([]ExternalService, error) { return c.ExternalServices(ctx) })
	q := readIQ(t, d, "urn:xmpp:extdisco:2")
	replyIQ(t, peer, q, "result", `<services xmlns="urn:xmpp:extdisco:2">`+
		`<service host="turn.example.net" port="3478" type="turn" restricted="true"/></services>`)
	readIQ(t, d, "credentials")
	cancel()
	got, err := wait(t, ch)
	if err == nil {
		t.Fatal("got nil error, want the canceled context error")
	}
	var se *StanzaError
	if errors.As(err, &se) {
		t.Fatalf("got a StanzaError %v, want a context error", se)
	}
	if got != nil {
		t.Fatalf("got %+v, want nil services on error", got)
	}
}

func TestXEP0215_3_3_CredentialsLogLines(t *testing.T) {
	t.Parallel()
	t.Run("malformed expires", func(t *testing.T) {
		t.Parallel()
		var buf logBuf
		cfg := testConfig()
		cfg.Logger = slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))
		c, peer, d := servedClient(t, cfg)
		ch := async(func() ([]ExternalService, error) { return c.ExternalServices(context.Background()) })
		q := readIQ(t, d, "urn:xmpp:extdisco:2")
		replyIQ(t, peer, q, "result", `<services xmlns="urn:xmpp:extdisco:2">`+
			`<service host="turn.example.net" port="3478" type="turn" restricted="true"/></services>`)
		q = readIQ(t, d, "credentials")
		replyIQ(t, peer, q, "result", `<credentials xmlns="urn:xmpp:extdisco:2">`+
			`<service host="turn.example.net" port="3478" type="turn" username="u" password="p" expires="not-a-time"/></credentials>`)
		got, err := wait(t, ch)
		if err != nil {
			t.Fatal(err)
		}
		if !got[0].Expires.IsZero() {
			t.Fatalf("got expires %v, want zero for a malformed value", got[0].Expires)
		}
		peer.Close()
		c.Close()
		if !strings.Contains(buf.String(), "event=ext_expires_bad") {
			t.Fatalf("log wants ext_expires_bad:\n%s", buf.String())
		}
	})
	t.Run("filled", func(t *testing.T) {
		t.Parallel()
		var buf logBuf
		cfg := testConfig()
		cfg.Logger = slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))
		c, peer, d := servedClient(t, cfg)
		ch := async(func() ([]ExternalService, error) { return c.ExternalServices(context.Background()) })
		q := readIQ(t, d, "urn:xmpp:extdisco:2")
		replyIQ(t, peer, q, "result", `<services xmlns="urn:xmpp:extdisco:2">`+
			`<service host="turn.example.net" port="3478" type="turn" restricted="true"/></services>`)
		q = readIQ(t, d, "credentials")
		replyIQ(t, peer, q, "result", `<credentials xmlns="urn:xmpp:extdisco:2">`+
			`<service host="turn.example.net" port="3478" type="turn" username="u" password="p"/></credentials>`)
		if _, err := wait(t, ch); err != nil {
			t.Fatal(err)
		}
		peer.Close()
		c.Close()
		if !strings.Contains(buf.String(), "event=ext_credentials_filled") {
			t.Fatalf("log wants ext_credentials_filled:\n%s", buf.String())
		}
	})
	t.Run("empty match", func(t *testing.T) {
		t.Parallel()
		var buf logBuf
		cfg := testConfig()
		cfg.Logger = slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))
		c, peer, d := servedClient(t, cfg)
		ch := async(func() ([]ExternalService, error) { return c.ExternalServices(context.Background()) })
		q := readIQ(t, d, "urn:xmpp:extdisco:2")
		replyIQ(t, peer, q, "result", `<services xmlns="urn:xmpp:extdisco:2">`+
			`<service host="turn.example.net" port="3478" type="turn" restricted="true"/></services>`)
		q = readIQ(t, d, "credentials")
		replyIQ(t, peer, q, "result", `<credentials xmlns="urn:xmpp:extdisco:2">`+
			`<service host="turn.example.net" port="3478" type="turn"/></credentials>`)
		if _, err := wait(t, ch); err != nil {
			t.Fatal(err)
		}
		peer.Close()
		c.Close()
		if !strings.Contains(buf.String(), "event=ext_credentials_empty") {
			t.Fatalf("log wants ext_credentials_empty:\n%s", buf.String())
		}
	})
}

func TestXEP0215_NoSecretsInLog(t *testing.T) {
	t.Parallel()
	var buf logBuf
	cfg := testConfig()
	cfg.Logger = slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	c, peer, d := servedClient(t, cfg)
	ch := async(func() ([]ExternalService, error) { return c.ExternalServices(context.Background()) })
	q := readIQ(t, d, "urn:xmpp:extdisco:2")
	replyIQ(t, peer, q, "result", `<services xmlns="urn:xmpp:extdisco:2">`+
		`<service host="turn.example.net" port="3478" type="turn" restricted="true"/></services>`)
	q = readIQ(t, d, "credentials")
	replyIQ(t, peer, q, "result", `<credentials xmlns="urn:xmpp:extdisco:2">`+
		`<service host="turn.example.net" port="3478" type="turn" username="secretuser" password="secretpass"/></credentials>`)
	if _, err := wait(t, ch); err != nil {
		t.Fatal(err)
	}
	peer.Close()
	c.Close()
	if strings.Contains(buf.String(), "secretuser") || strings.Contains(buf.String(), "secretpass") {
		t.Fatalf("log holds credentials:\n%s", buf.String())
	}
	if !strings.Contains(buf.String(), "event=ext_services ") {
		t.Fatalf("log wants ext_services:\n%s", buf.String())
	}
}
