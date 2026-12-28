// SPDX-License-Identifier: AGPL-3.0-only

package mobile

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/confund0/siproxygo-lib"
)

type fakeListener struct {
	mu        sync.Mutex
	events    []fakeEvent
	logs      []string
	panicNext bool
}

type fakeEvent struct{ kind, json string }

func (f *fakeListener) OnEvent(kind, json string) {
	if f.takePanic() {
		panic("boom: OnEvent")
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.events = append(f.events, fakeEvent{kind, json})
}

func (f *fakeListener) Log(line string) {
	if f.takePanic() {
		panic("boom: Log")
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.logs = append(f.logs, line)
}

func (f *fakeListener) takePanic() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	p := f.panicNext
	f.panicNext = false
	return p
}

func validKey() string {
	return base64.StdEncoding.EncodeToString(make([]byte, 32))
}

func TestParseConfig_Errors(t *testing.T) {
	cases := map[string]string{
		"bad json":            `{"jid":`,
		"missing jid":         `{"password":"p","storePath":"s","storeKey":"` + validKey() + `"}`,
		"invalid jid":         `{"jid":"not a jid","password":"p","storePath":"s","storeKey":"` + validKey() + `"}`,
		"missing storePath":   `{"jid":"a@b","password":"p","storeKey":"` + validKey() + `"}`,
		"missing storeKey":    `{"jid":"a@b","password":"p","storePath":"s"}`,
		"storeKey not base64": `{"jid":"a@b","password":"p","storePath":"s","storeKey":"!!!"}`,
		"storeKey wrong length": `{"jid":"a@b","password":"p","storePath":"s","storeKey":"` +
			base64.StdEncoding.EncodeToString(make([]byte, 16)) + `"}`,
		"port without host": `{"jid":"a@b","password":"p","storePath":"s","storeKey":"` + validKey() + `","port":5222}`,
		"port out of range": `{"jid":"a@b","password":"p","storePath":"s","storeKey":"` + validKey() +
			`","host":"h","port":99999}`,
	}
	for name, raw := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := parseConfig(raw)
			if err == nil {
				t.Fatalf("parseConfig(%q): want error, got nil", raw)
			}
			if strings.HasPrefix(err.Error(), "input:") {
				t.Fatalf("parseConfig(%q): error %q still has the input: prefix", raw, err.Error())
			}
		})
	}
}

func TestParseConfig_OK(t *testing.T) {
	raw := `{"jid":"alice@localhost","password":"pw","storePath":"/tmp/x.db","storeKey":"` +
		validKey() + `","host":"localhost","clientName":"siproxygo","debug":true}`
	cfg, err := parseConfig(raw)
	if err != nil {
		t.Fatalf("parseConfig: %v", err)
	}
	if cfg.jid != "alice@localhost" || cfg.password != "pw" || cfg.storePath != "/tmp/x.db" {
		t.Fatalf("parseConfig: wrong fields: %+v", cfg)
	}
	if len(cfg.storeKey) != 32 {
		t.Fatalf("parseConfig: storeKey length = %d, want 32", len(cfg.storeKey))
	}
	if cfg.host != "localhost" || cfg.port != 5222 {
		t.Fatalf("parseConfig: host/port = %q/%d, want localhost/5222 (default)", cfg.host, cfg.port)
	}
	if cfg.clientName != "siproxygo" || !cfg.debug {
		t.Fatalf("parseConfig: clientName/debug = %q/%v", cfg.clientName, cfg.debug)
	}
}

func TestParseConfig_AllowSHA1(t *testing.T) {
	base := `{"jid":"alice@localhost","password":"pw","storePath":"/tmp/x.db","storeKey":"` + validKey() + `"`
	for raw, want := range map[string]bool{
		base + `}`:                   false,
		base + `,"allowSHA1":true}`:  true,
		base + `,"allowSHA1":false}`: false,
	} {
		cfg, err := parseConfig(raw)
		if err != nil {
			t.Fatalf("parseConfig(%s): %v", raw, err)
		}
		if cfg.allowSHA1 != want {
			t.Fatalf("parseConfig(%s): allowSHA1 = %v, want %v", raw, cfg.allowSHA1, want)
		}
	}
}

func TestParseConfig_ExplicitPortKept(t *testing.T) {
	raw := `{"jid":"a@b","password":"p","storePath":"s","storeKey":"` + validKey() + `","host":"h","port":5223}`
	cfg, err := parseConfig(raw)
	if err != nil {
		t.Fatalf("parseConfig: %v", err)
	}
	if cfg.port != 5223 {
		t.Fatalf("parseConfig: port = %d, want 5223", cfg.port)
	}
}

func TestNewClient_BadConfig(t *testing.T) {
	l := &fakeListener{}
	c, err := NewClient(`{}`, l)
	if err == nil || errorJSONCode(t, err) != "invalidArgument" {
		t.Fatalf("NewClient: err = %v, want code invalidArgument", err)
	}
	if c != nil {
		t.Fatalf("NewClient: client = %v, want nil on error", c)
	}

	raw := `{"jid":"a@b","password":"p","storePath":"s","storeKey":"` + validKey() + `","tlsPin":"zz"}`
	c, err = NewClient(raw, l)
	if err == nil || errorJSONCode(t, err) != "invalidArgument" {
		t.Fatalf("NewClient(bad tlsPin): err = %v, want code invalidArgument", err)
	}
	if c != nil {
		t.Fatalf("NewClient(bad tlsPin): client = %v, want nil on error", c)
	}
}

func TestNewClient_NilListener(t *testing.T) {
	raw := `{"jid":"a@b","password":"p","storePath":"s","storeKey":"` + validKey() + `"}`
	_, err := NewClient(raw, nil)
	if err == nil || errorJSONCode(t, err) != "invalidArgument" {
		t.Fatalf("NewClient: err = %v, want code invalidArgument", err)
	}
}

func errorJSONCode(t *testing.T, err error) string {
	t.Helper()
	var ej errorJSON
	if jsonErr := json.Unmarshal([]byte(err.Error()), &ej); jsonErr != nil {
		t.Fatalf("err.Error() = %q is not errorJSON: %v", err.Error(), jsonErr)
	}
	return ej.Code
}

func TestNewClient_InvalidArgumentJSON(t *testing.T) {
	l := &fakeListener{}
	validCfg := `{"jid":"a@b","password":"p","storePath":"s","storeKey":"` + validKey() + `"}`
	cases := map[string]struct {
		raw string
		l   Listener
	}{
		"empty config":        {`{}`, l},
		"nil listener":        {validCfg, nil},
		"unknown feature key": {`{"jid":"a@b","password":"p","storePath":"s","storeKey":"` + validKey() + `","features":{"bogus":false}}`, l},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := NewClient(c.raw, c.l)
			if err == nil {
				t.Fatalf("NewClient(%v): want error, got nil", c)
			}
			var ej errorJSON
			if jsonErr := json.Unmarshal([]byte(err.Error()), &ej); jsonErr != nil {
				t.Fatalf("err.Error() = %q is not errorJSON: %v", err.Error(), jsonErr)
			}
			if ej.Code != "invalidArgument" {
				t.Fatalf("code = %q, want invalidArgument", ej.Code)
			}
			if strings.HasPrefix(ej.Text, "input:") {
				t.Fatalf("text = %q, still has the input: prefix", ej.Text)
			}
		})
	}
}

func TestNewClient_OK(t *testing.T) {
	l := &fakeListener{}
	raw := `{"jid":"a@b","password":"p","storePath":"s","storeKey":"` + validKey() + `"}`
	c, err := NewClient(raw, l)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	if c == nil {
		t.Fatalf("NewClient: client is nil")
	}
}

func TestEmitState_JSONShape(t *testing.T) {
	l := &fakeListener{}
	emitState(l, "connected", nil, "alice@localhost/phone", true)

	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.events) != 1 {
		t.Fatalf("events = %d, want 1", len(l.events))
	}
	e := l.events[0]
	if e.kind != "state" {
		t.Fatalf("kind = %q, want state", e.kind)
	}
	var got stateEvent
	if err := json.Unmarshal([]byte(e.json), &got); err != nil {
		t.Fatalf("unmarshal %q: %v", e.json, err)
	}
	want := stateEvent{State: "connected", Error: nil, Resumed: true, JID: "alice@localhost/phone"}
	if got != want {
		t.Fatalf("got %+v, want %+v", got, want)
	}

	for _, key := range []string{`"state"`, `"resumed"`, `"jid"`} {
		if !strings.Contains(e.json, key) {
			t.Fatalf("json %q is missing key %s", e.json, key)
		}
	}
	if strings.Contains(e.json, `"error"`) {
		t.Fatalf("json %q has an \"error\" key on success", e.json)
	}
}

func TestEmitState_FailedWithError(t *testing.T) {
	l := &fakeListener{}
	emitState(l, "failed", newError(bisat.ErrAuth), "", false)

	l.mu.Lock()
	defer l.mu.Unlock()
	var got stateEvent
	if err := json.Unmarshal([]byte(l.events[0].json), &got); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if got.State != "failed" || got.Error == nil || got.Error.Code != "auth" {
		t.Fatalf("got %+v", got)
	}
}

func TestErrorCode(t *testing.T) {
	cases := []struct {
		name string
		err  error
		code string
	}{
		{"not connected", bisat.ErrNotConnected, "notConnected"},
		{"not connected and canceled", fmt.Errorf("bisat: fetch history: %w: %w", bisat.ErrNotConnected, context.Canceled), "notConnected"},
		{"canceled", context.Canceled, "canceled"},
		{"proxy", fmt.Errorf("bisat: dial: %w", bisat.ErrProxy), "proxy"},
		{"proxy and deadline exceeded", fmt.Errorf("%w: %w", bisat.ErrProxy, context.DeadlineExceeded), "proxy"},
		{"deadline exceeded", context.DeadlineExceeded, "timeout"},
		{"no mechanism", bisat.ErrNoMechanism, "noMechanism"},
		{"auth", bisat.ErrAuth, "auth"},
		{"auth error type", &bisat.AuthError{Condition: "not-authorized"}, "auth"},
		{"file not https", bisat.ErrFileNotHTTPS, "fileNotHTTPS"},
		{"file not https and invalid argument", fmt.Errorf("%w: %w", bisat.ErrFileNotHTTPS, bisat.ErrInvalidArgument), "fileNotHTTPS"},
		{"invalid argument", bisat.ErrInvalidArgument, "invalidArgument"},
		{"store key", bisat.ErrStoreKey, "storeKey"},
		{"store version", bisat.ErrStoreVersion, "storeVersion"},
		{"ping timeout", bisat.ErrPingTimeout, "pingTimeout"},
		{"not allowed", bisat.ErrNotAllowed, "notAllowed"},
		{"not joined", bisat.ErrNotJoined, "notJoined"},
		{"no device", bisat.ErrNoDevice, "noDevice"},
		{"no session", bisat.ErrNoSession, "noSession"},
		{"not for device", bisat.ErrNotForDevice, "notForDevice"},
		{"encryption unsupported", bisat.ErrEncryptionUnsupported, "encryptionUnsupported"},
		{"unknown sender", bisat.ErrUnknownSender, "unknownSender"},
		{"file mismatch", bisat.ErrFileMismatch, "fileMismatch"},
		{"fingerprint mismatch", bisat.ErrFingerprintMismatch, "fingerprintMismatch"},
		{"plain stanza (not blocked)", &bisat.StanzaError{Condition: "not-acceptable"}, "stanza"},
		{"blocked", bisat.ErrBlocked, "blocked"},
		{"blocked and stanza", fmt.Errorf("bisat: send message: %w: %w", bisat.ErrBlocked, &bisat.StanzaError{Condition: "not-acceptable"}), "blocked"},
		{"file too large", bisat.ErrFileTooLarge, "fileTooLarge"},
		{"file too large and stanza", fmt.Errorf("bisat: upload: %w: %w", bisat.ErrFileTooLarge, &bisat.StanzaError{Condition: "not-acceptable"}), "fileTooLarge"},
		{"no source", bisat.ErrNoSource, "noSource"},
		{"bad outage status", bisat.ErrBadOutageStatus, "badOutageStatus"},
		{"bad reply", bisat.ErrBadReply, "badReply"},
		{"call state", bisat.ErrCallState, "callState"},
		{"not found", bisat.ErrNotFound, "notFound"},
		{"not supported", bisat.ErrNotSupported, "notSupported"},
		{"invite page", bisat.ErrInvitePage, "invitePage"},
		{"wrapped no invite link", fmt.Errorf("bisat: fetch invite page: %w", bisat.ErrNoInviteLink), "noInviteLink"},
		{"http status", &bisat.HTTPStatusError{Code: 404}, "http"},
		{"stanza", &bisat.StanzaError{Condition: "item-not-found"}, "stanza"},
		{"stream", &bisat.StreamError{Condition: "system-shutdown"}, "stream"},
		{"several resources", &bisat.ResourcesError{JIDs: []string{"bob@localhost/a"}}, "severalResources"},
		{"transfer ended, wrapped", fmt.Errorf("bisat: send file: %w", &bisat.TransferEndedError{Reason: bisat.ReasonDecline}), "transferEnded"},
		{"tlsCert", fmt.Errorf("x: %w", &bisat.CertError{SPKI: "ab", Err: &tls.CertificateVerificationError{Err: x509.UnknownAuthorityError{}}}), "tlsCert"},
		{"clientCert", fmt.Errorf("bisat: connect: %w: %w", bisat.ErrClientCert, tls.AlertError(48)), "clientCert"},
		{"tls", x509.HostnameError{Certificate: &x509.Certificate{}, Host: "localhost"}, "tls"},
		{"other", errors.New("boom"), "net"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := errorCode(c.err); got != c.code {
				t.Fatalf("errorCode(%v) = %q, want %q", c.err, got, c.code)
			}
		})
	}
}

func TestNewError(t *testing.T) {
	if got := newError(nil); got != nil {
		t.Fatalf("newError(nil) = %+v, want nil", got)
	}
	se := &bisat.StanzaError{Condition: "conflict"}
	err := fmt.Errorf("bisat: join room: %w", se)
	got := newError(err)
	if got == nil || got.Code != "stanza" || got.Condition != "conflict" {
		t.Fatalf("newError(%v) = %+v", err, got)
	}

	wrapped := fmt.Errorf("bisat: upload: %w: %w", bisat.ErrFileTooLarge, &bisat.StanzaError{Condition: "not-acceptable"})
	got = newError(wrapped)
	if got == nil || got.Code != "fileTooLarge" || got.Condition != "not-acceptable" {
		t.Fatalf("newError(%v) = %+v", wrapped, got)
	}

	for _, e := range []error{
		fmt.Errorf("bisat: register: %w: %w", bisat.ErrRateLimited, &bisat.StanzaError{Condition: "policy-violation", Text: "Too many registrations"}),
		&bisat.AuthError{Condition: "account-disabled", Text: "Too many registrations"},
		&bisat.StreamError{Condition: "policy-violation", Text: "Too many registrations"},
	} {
		got = newError(e)
		if got == nil || got.ServerText != "Too many registrations" {
			t.Fatalf("newError(%v) = %+v, want serverText", e, got)
		}
	}
	if got = newError(se); got.ServerText != "" {
		t.Fatalf("newError(%v) serverText = %q, want empty", se, got.ServerText)
	}
	he := &bisat.HTTPStatusError{Code: 404}
	got = newError(he)
	if got == nil || got.Code != "http" || got.Status != 404 {
		t.Fatalf("newError(%v) = %+v", he, got)
	}
	ae := &bisat.AuthError{Condition: "not-authorized"}
	got = newError(ae)
	if got == nil || got.Code != "auth" || got.Condition != "not-authorized" {
		t.Fatalf("newError(%v) = %+v", ae, got)
	}
	ste := &bisat.StreamError{Condition: "system-shutdown"}
	got = newError(ste)
	if got == nil || got.Code != "stream" || got.Condition != "system-shutdown" {
		t.Fatalf("newError(%v) = %+v", ste, got)
	}

	rle := fmt.Errorf("bisat: search channels: %w: %w",
		&bisat.RateLimitError{RetryAfter: 30 * time.Second}, &bisat.StanzaError{App: "rate-limit"})
	got = newError(rle)
	if got == nil || got.Code != "rateLimited" || got.RetryAfterMs != 30000 || got.AppCondition != "rate-limit" {
		t.Fatalf("newError(%v) = %+v", rle, got)
	}

	if got = newError(&bisat.RateLimitError{RetryAfter: 500 * time.Microsecond}); got.RetryAfterMs != 1 {
		t.Fatalf("sub-ms RetryAfterMs = %d, want 1", got.RetryAfterMs)
	}
}

func TestNewError_CertError(t *testing.T) {
	ce := &bisat.CertError{SPKI: "ab", Err: &tls.CertificateVerificationError{Err: x509.UnknownAuthorityError{}}}
	err := fmt.Errorf("x: %w", ce)
	got := newError(err)
	if got == nil || got.Code != "tlsCert" || got.SPKI != "ab" {
		t.Fatalf("newError(%v) = %+v", err, got)
	}
	b, jerr := json.Marshal(got)
	if jerr != nil {
		t.Fatalf("Marshal: %v", jerr)
	}
	if !strings.Contains(string(b), `"spki":"ab"`) {
		t.Fatalf("json = %s, want spki key", b)
	}

	other := newError(bisat.ErrAuth)
	b, jerr = json.Marshal(other)
	if jerr != nil {
		t.Fatalf("Marshal: %v", jerr)
	}
	if strings.Contains(string(b), "spki") {
		t.Fatalf("json = %s, must not hold an spki key", b)
	}
}

func TestErrorCode_NotConnectedExact(t *testing.T) {
	cases := []struct {
		name string
		err  error
	}{
		{"bare", bisat.ErrNotConnected},
		{"send message wrap", fmt.Errorf("bisat: send message: %w", bisat.ErrNotConnected)},
		{"output stream closed wrap", fmt.Errorf("bisat: send message: %w: %w",
			bisat.ErrNotConnected, errors.New("xmpp: output stream closed"))},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := errorCode(c.err); got != "notConnected" {
				t.Fatalf("errorCode(%v) = %q, want %q", c.err, got, "notConnected")
			}
		})
	}
}

func TestErrorCode_Registration(t *testing.T) {
	cases := []struct {
		name      string
		sentinel  error
		condition string
		code      string
	}{
		{"name taken", bisat.ErrNameTaken, "conflict", "nameTaken"},
		{"rate limited", bisat.ErrRateLimited, "resource-constraint", "rateLimited"},
		{"weak password", bisat.ErrWeakPassword, "not-acceptable", "weakPassword"},
		{"captcha failed", bisat.ErrCaptchaFailed, "not-allowed", "captchaFailed"},
		{"no in-band registration", bisat.ErrNoInBandRegistration, "service-unavailable", "noInBandRegistration"},
		{"invite invalid", bisat.ErrInviteInvalid, "forbidden", "inviteInvalid"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			se := &bisat.StanzaError{Condition: c.condition}
			err := fmt.Errorf("bisat: register: %w: %w", c.sentinel, se)
			if got := errorCode(err); got != c.code {
				t.Fatalf("errorCode(%v) = %q, want %q", err, got, c.code)
			}
			got := newError(err)
			if got == nil || got.Code != c.code || got.Condition != c.condition {
				t.Fatalf("newError(%v) = %+v, want code %q condition %q", err, got, c.code, c.condition)
			}
		})
	}
}

func TestErrorCode_NotReachable(t *testing.T) {
	se := &bisat.StanzaError{Condition: "remote-server-not-found"}
	err := fmt.Errorf("bisat: resolve address: %w: %w", bisat.ErrNotReachable, se)
	if got := errorCode(err); got != "notReachable" {
		t.Fatalf("errorCode(%v) = %q, want %q", err, got, "notReachable")
	}
	got := newError(err)
	if got == nil || got.Code != "notReachable" || got.Condition != "remote-server-not-found" {
		t.Fatalf("newError(%v) = %+v, want code notReachable condition remote-server-not-found", err, got)
	}
}

func TestSafeEvent_PanicRecovered(t *testing.T) {
	l := &fakeListener{}
	l.panicNext = true
	safeEvent(l, "state", `{"state":"connected"}`)

	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.events) != 0 {
		t.Fatalf("events = %d, want 0 (OnEvent panicked)", len(l.events))
	}
	if len(l.logs) != 1 || !strings.Contains(l.logs[0], "panic_recovered") || !strings.Contains(l.logs[0], "OnEvent") {
		t.Fatalf("logs = %v, want one panic_recovered OnEvent line", l.logs)
	}
}

func TestSafeLog_PanicRecovered(t *testing.T) {
	l := &fakeListener{}
	l.panicNext = true
	safeLog(l, "event=whatever")

	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.logs) != 0 {
		t.Fatalf("logs = %v, want none (Log panicked)", l.logs)
	}
}

func TestSafeEvent_DoublePanic(t *testing.T) {
	l := &alwaysPanicListener{}
	safeEvent(l, "state", `{}`)
}

type alwaysPanicListener struct{}

func (alwaysPanicListener) OnEvent(string, string) { panic("boom: OnEvent") }
func (alwaysPanicListener) Log(string)             { panic("boom: Log") }
