// SPDX-License-Identifier: AGPL-3.0-only

package bisat

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/xml"
	"net"
	"regexp"
	"strings"
	"testing"
	"time"
)

var traceLineRE = regexp.MustCompile(`^\{"t":\d+,"dir":"(in|out)","xml":".*"\}$`)

type traceLine struct {
	T   int64  `json:"t"`
	Dir string `json:"dir"`
	XML string `json:"xml"`
}

func traceLines(s string) []string {
	s = strings.TrimRight(s, "\n")
	if s == "" {
		return nil
	}
	return strings.Split(s, "\n")
}

func checkTraceLines(t *testing.T, lines []string) []traceLine {
	t.Helper()
	decoded := make([]traceLine, 0, len(lines))
	lastT := map[string]int64{}
	for _, l := range lines {
		if !traceLineRE.MatchString(l) {
			t.Fatalf("line does not match the trace format: %q", l)
		}
		var tl traceLine
		if err := json.Unmarshal([]byte(l), &tl); err != nil {
			t.Fatalf("decode %q: %v", l, err)
		}
		if !strings.HasPrefix(tl.XML, "<") {
			t.Fatalf("line xml does not start with '<': %q", l)
		}
		if tl.T < lastT[tl.Dir] {
			t.Fatalf("t went backward on dir %q: %q", tl.Dir, l)
		}
		lastT[tl.Dir] = tl.T
		decoded = append(decoded, tl)
	}
	return decoded
}

func TestTrace_SASL2Lines(t *testing.T) {
	t.Parallel()
	success := `<success xmlns='urn:xmpp:sasl:2'><bound xmlns='urn:xmpp:bind:0'/>` +
		`<authorization-identifier>alice@example.net/bisat~1</authorization-identifier></success><stream:features/>`
	conn, _ := newSASL2Peer(t, "", success, nil)
	cfg := bareConfig()
	buf := &lockedBuf{}
	cfg.StanzaTrace = buf
	c, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	sasl2TestOpen(c, conn)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := c.Connect(ctx); err != nil {
		t.Fatal(err)
	}

	var raw []string
	waitFor(t, "sasl2 trace lines", func() bool {
		raw = traceLines(buf.String())
		hasSuccess, hasAuth := false, false
		for _, l := range raw {
			if strings.Contains(l, `"dir":"in"`) && strings.Contains(l, "<success") {
				hasSuccess = true
			}
			if strings.Contains(l, `"dir":"out"`) && strings.Contains(l, "<authenticate") {
				hasAuth = true
			}
		}
		return hasSuccess && hasAuth
	})
	lines := checkTraceLines(t, raw)

	firstOut, authLine := "", ""
	for _, l := range lines {
		if l.Dir != "out" {
			continue
		}
		if firstOut == "" {
			firstOut = l.XML
		}
		if strings.Contains(l.XML, "<authenticate") {
			authLine = l.XML
		}
	}
	if !strings.Contains(firstOut, "<stream:stream") {
		t.Errorf("first out line %q, want a stream open", firstOut)
	}
	if !strings.Contains(authLine, "<initial-response") || !strings.Contains(authLine, ">[redacted]</initial-response>") {
		t.Errorf("authenticate line %q, want a redacted initial-response", authLine)
	}

	if err := c.Close(); err != nil {
		t.Fatal(err)
	}

	if err := c.FlushTrace(ctx); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), `"dir":"out","xml":"</stream:stream>"}`) {
		t.Fatalf("no stream end line after FlushTrace:\n%s", buf.String())
	}
}

func TestTrace_StartTLSNoTLSBytes(t *testing.T) {
	t.Parallel()
	cert := selfSigned(t, "example.net")
	roots := x509.NewCertPool()
	roots.AddCert(cert.Leaf)
	p1, p2 := net.Pipe()
	defer p2.Close()
	go func() {
		d := xml.NewDecoder(p2)
		if _, ok := nextStart(d); !ok {
			return
		}
		if _, err := p2.Write([]byte(serverHeader +
			`<stream:features><starttls xmlns='urn:ietf:params:xml:ns:xmpp-tls'><required/></starttls></stream:features>`)); err != nil {
			return
		}
		if _, ok := nextStart(d); !ok {
			return
		}
		if _, err := p2.Write([]byte(`<proceed xmlns='urn:ietf:params:xml:ns:xmpp-tls'/>`)); err != nil {
			return
		}
		srv := tls.Server(p2, &tls.Config{Certificates: []tls.Certificate{cert}})
		if err := srv.Handshake(); err != nil {
			return
		}
		d2 := xml.NewDecoder(srv)
		if _, ok := nextStart(d2); !ok {
			return
		}
		if _, err := srv.Write([]byte(serverHeader +
			`<stream:features><mechanisms xmlns='urn:ietf:params:xml:ns:xmpp-sasl'>` +
			`<mechanism>SCRAM-SHA-256</mechanism></mechanisms></stream:features>`)); err != nil {
			return
		}
		nextStart(d2)
	}()

	cfg := testConfig()
	cfg.TLS = &tls.Config{RootCAs: roots}
	cfg.Dial = func(context.Context, string) (net.Conn, error) { return p1, nil }
	buf := &lockedBuf{}
	cfg.StanzaTrace = buf
	c, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	c.Connect(ctx)

	var raw []string
	waitFor(t, "starttls trace lines", func() bool {
		raw = traceLines(buf.String())
		for _, l := range raw {
			if strings.Contains(l, `"dir":"out"`) && strings.Contains(l, "<auth ") {
				return true
			}
		}
		return false
	})
	lines := checkTraceLines(t, raw)

	opens, hasStartTLS, authLine := 0, false, ""
	for _, l := range lines {
		if l.Dir != "out" {
			continue
		}
		if strings.Contains(l.XML, "<stream:stream") {
			opens++
		}
		if strings.Contains(l.XML, "<starttls") {
			hasStartTLS = true
		}
		if strings.Contains(l.XML, "<auth ") {
			authLine = l.XML
		}
	}
	if opens != 2 {
		t.Errorf("%d out Open lines, want 2", opens)
	}
	if !hasStartTLS {
		t.Error("no out <starttls line")
	}
	if !strings.Contains(authLine, `mechanism="SCRAM-SHA-256"`) || !strings.Contains(authLine, ">[redacted]</auth>") {
		t.Errorf("auth line %q, want mechanism='SCRAM-SHA-256' and a redacted body", authLine)
	}
	if strings.Contains(buf.String(), "biwsbj1hbGljZSxy") {
		t.Error("the SCRAM client-first message leaked unredacted")
	}
}

func TestTrace_SlowWriterNoStall(t *testing.T) {
	t.Parallel()
	success := `<success xmlns='urn:xmpp:sasl:2'><bound xmlns='urn:xmpp:bind:0'/>` +
		`<authorization-identifier>alice@example.net/bisat~1</authorization-identifier></success><stream:features/>`
	conn, peer := newSASL2Peer(t, "", success, nil)
	cfg := bareConfig()
	unblock := make(chan struct{})
	cfg.StanzaTrace = blockingWriterFunc(func() { <-unblock })
	c, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	t.Cleanup(func() { close(unblock) })
	sasl2TestOpen(c, conn)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := c.Connect(ctx); err != nil {
		t.Fatal(err)
	}
	sendCtx, sendCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer sendCancel()
	if _, err := c.SendMessage(sendCtx, "bob@example.net/res", "hi", nil); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "peer sees the message", func() bool {
		peer.mu.Lock()
		defer peer.mu.Unlock()
		for _, inner := range peer.got {
			if strings.Contains(inner, "hi") {
				return true
			}
		}
		return false
	})
}

type blockingWriterFunc func()

func (f blockingWriterFunc) Write(p []byte) (int, error) {
	f()
	return len(p), nil
}

func TestTrace_LiveConnUnderTee(t *testing.T) {
	t.Parallel()
	success := `<success xmlns='urn:xmpp:sasl:2'><bound xmlns='urn:xmpp:bind:0'/>` +
		`<authorization-identifier>alice@example.net/bisat~1</authorization-identifier></success><stream:features/>`
	conn, _ := newSASL2Peer(t, "", success, nil)
	cfg := bareConfig()
	cfg.StanzaTrace = &lockedBuf{}
	c, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	lc := c.newLiveConn(conn)
	sasl2TestOpen(c, lc)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := c.Connect(ctx); err != nil {
		t.Fatal(err)
	}
	c.mu.Lock()
	sess := c.sess
	c.mu.Unlock()
	if got := liveConnOf(sess); got != lc {
		t.Fatalf("liveConnOf = %v, want %v", got, lc)
	}
}
