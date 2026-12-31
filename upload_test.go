// SPDX-License-Identifier: AGPL-3.0-only

package bisat

import (
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"
)

func uploadFeature(max string) string {
	out := `<feature var="urn:xmpp:http:upload:0"/>`
	if max != "" {
		out += `<x xmlns="jabber:x:data" type="result">` +
			`<field var="FORM_TYPE" type="hidden"><value>urn:xmpp:http:upload:0</value></field>` +
			`<field var="max-file-size"><value>` + max + `</value></field></x>`
	}
	return out
}

func replySlot(t *testing.T, peer net.Conn, id string, putURL, getURL string, headers map[string]string) {
	t.Helper()
	var hdrs strings.Builder
	for name, val := range headers {
		hdrs.WriteString(`<header name="` + name + `">` + val + `</header>`)
	}
	payload := `<slot xmlns="urn:xmpp:http:upload:0"><put url="` + putURL + `">` + hdrs.String() + `</put>` +
		`<get url="` + getURL + `"/></slot>`
	if _, err := io.WriteString(peer, `<iq xmlns="jabber:client" type="result" id="`+id+`">`+payload+`</iq>`); err != nil {
		t.Fatal(err)
	}
}

func replyFileTooLarge(t *testing.T, peer net.Conn, id, max string) {
	t.Helper()
	_, err := io.WriteString(peer, `<iq xmlns="jabber:client" type="error" id="`+id+`"><error type="modify">`+
		`<not-acceptable xmlns="urn:ietf:params:xml:ns:xmpp-stanzas"/>`+
		`<file-too-large xmlns="urn:xmpp:http:upload:0"><max-file-size>`+max+`</max-file-size></file-too-large>`+
		`</error></iq>`)
	if err != nil {
		t.Fatal(err)
	}
}

func TestXEP0363_7_PutHeaders(t *testing.T) {
	t.Parallel()
	var got *http.Request
	httpSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r
		w.WriteHeader(http.StatusCreated)
	}))
	defer httpSrv.Close()
	cfg := testConfig()
	cfg.HTTPClient = httpSrv.Client()
	c, peer, d := servedClient(t, cfg)

	data := []byte("hello world")
	resultc := make(chan error, 1)
	go func() {
		_, err := c.UploadFile(context.Background(),
			FileUpload{Name: "a.bin", MediaType: "image/png", Size: int64(len(data)), Body: bytes.NewReader(data)})
		resultc <- err
	}()
	reply(t, peer, readQuery(t, d), uploadFeature("10000"))
	q := readQuery(t, d)
	replySlot(t, peer, q.ID, httpSrv.URL+"/put/a.bin", httpSrv.URL+"/get/a.bin",
		map[string]string{"Authorization": "Bearer tok", "X-Foo": "drop-me"})
	if err := <-resultc; err != nil {
		t.Fatal(err)
	}
	if got == nil {
		t.Fatal("no PUT request reached the HTTP server")
	}
	if got.Method != http.MethodPut {
		t.Fatalf("method %s, want PUT", got.Method)
	}
	if got.ContentLength != int64(len(data)) {
		t.Fatalf("Content-Length %d, want %d", got.ContentLength, len(data))
	}
	if ct := got.Header.Get("Content-Type"); ct != "image/png" {
		t.Fatalf("Content-Type %q, want image/png", ct)
	}
	if auth := got.Header.Get("Authorization"); auth != "Bearer tok" {
		t.Fatalf("Authorization %q, want Bearer tok", auth)
	}
	if got.Header.Get("X-Foo") != "" {
		t.Fatalf("X-Foo %q, want dropped (not an allowed header)", got.Header.Get("X-Foo"))
	}
}

func TestXEP0363_3_MaxBeforeSlot(t *testing.T) {
	t.Parallel()
	c, peer, d := servedClient(t, testConfig())
	resultc := make(chan error, 1)
	go func() {
		_, err := c.UploadFile(context.Background(), FileUpload{Name: "a.bin", Size: 1000, Body: bytes.NewReader(make([]byte, 1000))})
		resultc <- err
	}()
	reply(t, peer, readQuery(t, d), uploadFeature("500"))
	err := <-resultc
	if !errors.Is(err, ErrFileTooLarge) {
		t.Fatalf("UploadFile: %v, want ErrFileTooLarge", err)
	}
	if err := peer.SetReadDeadline(time.Now().Add(100 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	var extra struct{ XMLName xml.Name }
	if err := d.Decode(&extra); err == nil {
		t.Fatalf("unexpected %s after the max check, want no slot request", extra.XMLName.Local)
	}
}

func TestXEP0454_6_MaxWithTag(t *testing.T) {
	t.Parallel()
	c, peer, d := servedClient(t, testConfig())
	resultc := make(chan error, 1)
	go func() {
		_, err := c.UploadFile(context.Background(), FileUpload{Name: "a.bin", Size: 11, Encrypt: true, Body: bytes.NewReader(make([]byte, 11))})
		resultc <- err
	}()
	reply(t, peer, readQuery(t, d), uploadFeature("26"))
	err := <-resultc
	if !errors.Is(err, ErrFileTooLarge) {
		t.Fatalf("UploadFile: %v, want ErrFileTooLarge", err)
	}
	if err := peer.SetReadDeadline(time.Now().Add(100 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	var extra struct{ XMLName xml.Name }
	if err := d.Decode(&extra); err == nil {
		t.Fatalf("unexpected %s after the max check, want no slot request", extra.XMLName.Local)
	}
}

func TestXEP0363_6_FileTooLarge(t *testing.T) {
	t.Parallel()
	c, peer, d := servedClient(t, testConfig())
	resultc := make(chan error, 1)
	go func() {
		_, err := c.UploadFile(context.Background(), FileUpload{Name: "a.bin", Size: 1000, Body: bytes.NewReader(make([]byte, 1000))})
		resultc <- err
	}()

	reply(t, peer, readQuery(t, d), uploadFeature(""))
	q := readQuery(t, d)
	replyFileTooLarge(t, peer, q.ID, "900")
	err := <-resultc
	if !errors.Is(err, ErrFileTooLarge) {
		t.Fatalf("UploadFile: %v, want ErrFileTooLarge", err)
	}
	var se *StanzaError
	if !errors.As(err, &se) || se.Condition != "not-acceptable" {
		t.Fatalf("UploadFile: %v, want a wrapped *StanzaError not-acceptable", err)
	}
}

func TestXEP0363_UploadServiceItems(t *testing.T) {
	t.Parallel()
	c, peer, d := servedClient(t, testConfig())
	type res struct {
		jid string
		max int64
		err error
	}
	ch := make(chan res, 1)
	go func() {
		jid, max, err := c.UploadService(context.Background())
		ch <- res{jid, max, err}
	}()
	reply(t, peer, readQuery(t, d), `<identity category="server" type="im"/>`)
	replyInfo(t, peer, d)
	reply(t, peer, readQuery(t, d), `<item jid="a.example.net"/><item jid="upload.example.net"/>`)
	q := readQuery(t, d)
	if _, err := io.WriteString(peer, `<iq xmlns="jabber:client" type="error" from="`+q.To+`" id="`+q.ID+`"><error type="cancel">`+
		`<feature-not-implemented xmlns="urn:ietf:params:xml:ns:xmpp-stanzas"/></error></iq>`); err != nil {
		t.Fatal(err)
	}
	q = readQuery(t, d)
	if _, err := io.WriteString(peer, `<iq xmlns="jabber:client" type="result" from="`+q.To+`" id="`+q.ID+`">`+
		`<query xmlns="`+q.Query.XMLName.Space+`">`+uploadFeature("500")+`</query></iq>`); err != nil {
		t.Fatal(err)
	}
	r := <-ch
	if r.err != nil || r.jid != "upload.example.net" || r.max != 500 {
		t.Fatalf("UploadService: jid=%q max=%d err=%v, want upload.example.net 500 nil", r.jid, r.max, r.err)
	}
}

func TestXEP0030_6_2_UploadItemsCap(t *testing.T) {
	t.Parallel()
	c, peer, d := servedClient(t, testConfig())
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	errc := make(chan error, 1)
	go func() {
		_, _, err := c.UploadService(ctx)
		errc <- err
	}()
	reply(t, peer, readQuery(t, d), `<identity category="server" type="im"/>`)
	replyInfo(t, peer, d)
	var items strings.Builder
	for i := 0; i < 25; i++ {
		items.WriteString(`<item jid="a` + strconv.Itoa(i) + `.example.net"/>`)
	}
	reply(t, peer, readQuery(t, d), items.String())
	for i := 0; i < maxServiceItems; i++ {
		q := readQuery(t, d)
		replyFrom(t, peer, q.To, q, ``)
	}
	if err := <-errc; !errors.Is(err, ErrNotSupported) {
		t.Fatalf("UploadService: %v, want ErrNotSupported", err)
	}
}

func TestXEP0363_UploadServiceNotCached(t *testing.T) {
	t.Parallel()
	c, peer, d := servedClient(t, testConfig())
	errc := make(chan error, 1)
	go func() {
		_, _, err := c.UploadService(context.Background())
		errc <- err
	}()
	reply(t, peer, readQuery(t, d), `<identity category="server" type="im"/>`)
	replyInfo(t, peer, d)
	reply(t, peer, readQuery(t, d), ``)
	if err := <-errc; !errors.Is(err, ErrNotSupported) {
		t.Fatalf("first UploadService: %v, want ErrNotSupported", err)
	}

	go func() {
		_, _, err := c.UploadService(context.Background())
		errc <- err
	}()
	reply(t, peer, readQuery(t, d), uploadFeature("500"))
	if err := <-errc; err != nil {
		t.Fatalf("second UploadService: %v, want nil (service found, not a stale cache)", err)
	}
}

func TestXEP0363_UploadRedirectNotHTTPS(t *testing.T) {
	t.Parallel()
	httpSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", "http://evil.example/x")
		w.WriteHeader(http.StatusFound)
	}))
	defer httpSrv.Close()
	cfg := testConfig()
	cfg.HTTPClient = httpSrv.Client()
	c, peer, d := servedClient(t, cfg)
	resultc := make(chan error, 1)
	go func() {
		_, err := c.UploadFile(context.Background(), FileUpload{Name: "a.bin", Size: 3, Body: strings.NewReader("abc")})
		resultc <- err
	}()
	reply(t, peer, readQuery(t, d), uploadFeature(""))
	q := readQuery(t, d)
	replySlot(t, peer, q.ID, httpSrv.URL+"/put/secret-slot-path", httpSrv.URL+"/get/secret-slot-path", nil)
	err := <-resultc
	if !errors.Is(err, errNonHTTPSRedirect) {
		t.Fatalf("UploadFile: %v, want errNonHTTPSRedirect", err)
	}
	if strings.Contains(err.Error(), "secret-slot-path") {
		t.Fatalf("UploadFile error %q names the slot path (the GET capability)", err)
	}
}

func TestXEP0363_UploadPutErrorNoURL(t *testing.T) {
	t.Parallel()
	httpSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		w.WriteHeader(http.StatusCreated)
	}))
	defer httpSrv.Close()
	var buf logBuf
	cfg := testConfig()
	cfg.HTTPClient = httpSrv.Client()
	cfg.Logger = slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	c, peer, d := servedClient(t, cfg)
	resultc := make(chan error, 1)
	go func() {

		_, err := c.UploadFile(context.Background(), FileUpload{Name: "a.bin", Size: 10, Body: strings.NewReader("abc")})
		resultc <- err
	}()
	reply(t, peer, readQuery(t, d), uploadFeature(""))
	q := readQuery(t, d)
	replySlot(t, peer, q.ID, httpSrv.URL+"/put/secret-slot-path", httpSrv.URL+"/get/secret-slot-path", nil)
	err := <-resultc
	if err == nil {
		t.Fatal("UploadFile: nil, want a short-body error")
	}
	if strings.Contains(err.Error(), "secret-slot-path") {
		t.Fatalf("UploadFile error %q names the slot path (the GET capability)", err)
	}
	if strings.Contains(buf.String(), "secret-slot-path") {
		t.Fatalf("log names the slot path (the GET capability):\n%s", buf.String())
	}
}

func TestXEP0363_UploadPutStatusError(t *testing.T) {
	t.Parallel()
	httpSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer httpSrv.Close()
	cfg := testConfig()
	cfg.HTTPClient = httpSrv.Client()
	c, peer, d := servedClient(t, cfg)
	resultc := make(chan error, 1)
	go func() {
		_, err := c.UploadFile(context.Background(), FileUpload{Name: "a.bin", Size: 3, Body: strings.NewReader("abc")})
		resultc <- err
	}()
	reply(t, peer, readQuery(t, d), uploadFeature(""))
	q := readQuery(t, d)
	replySlot(t, peer, q.ID, httpSrv.URL+"/put/a.bin", httpSrv.URL+"/get/a.bin", nil)
	err := <-resultc
	if err == nil {
		t.Fatal("UploadFile: nil, want a status error")
	}
	var se *HTTPStatusError
	if !errors.As(err, &se) || se.Code != http.StatusInternalServerError {
		t.Fatalf("UploadFile error: %v, want errors.As *HTTPStatusError{Code: 500}", err)
	}
	if want := "bisat: upload file: put: status 500 Internal Server Error"; err.Error() != want {
		t.Fatalf("UploadFile error text: %q, want %q", err.Error(), want)
	}
}

func TestXEP0363_UploadDialErrorKept(t *testing.T) {
	t.Parallel()
	c, peer, d := servedClient(t, testConfig())
	resultc := make(chan error, 1)
	go func() {
		_, err := c.UploadFile(context.Background(), FileUpload{Name: "a.bin", Size: 3, Body: strings.NewReader("abc")})
		resultc <- err
	}()
	reply(t, peer, readQuery(t, d), uploadFeature(""))
	q := readQuery(t, d)

	replySlot(t, peer, q.ID, "https://127.0.0.1:1/put/secret-slot-path", "https://127.0.0.1:1/get/secret-slot-path", nil)
	err := <-resultc
	var ne net.Error
	if !errors.As(err, &ne) || strings.Contains(err.Error(), "secret-slot-path") {
		t.Fatalf("UploadFile: %v, want a net.Error without the slot path", err)
	}
}

func TestXEP0363_UploadFileFailedLogged(t *testing.T) {
	t.Parallel()
	var buf logBuf
	cfg := testConfig()
	cfg.Logger = slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	c, peer, d := servedClient(t, cfg)
	resultc := make(chan error, 1)
	go func() {
		_, _, err := c.UploadService(context.Background())
		resultc <- err
	}()
	reply(t, peer, readQuery(t, d), uploadFeature("500"))
	if err := <-resultc; err != nil {
		t.Fatal(err)
	}

	c.mu.Lock()
	c.uploadJID = "xmpp:bob@example.net"
	c.mu.Unlock()
	if _, err := c.UploadFile(context.Background(), FileUpload{Name: "a", Size: 1, Body: strings.NewReader("a")}); err == nil {
		t.Fatal("UploadFile: nil, want an address error")
	}
	if n := strings.Count(buf.String(), "event=upload_failed"); n == 0 {
		t.Fatalf("log wants event=upload_failed:\n%s", buf.String())
	}
}

func TestXEP0363_UploadPutDrainLimit(t *testing.T) {
	t.Parallel()
	httpSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		w.WriteHeader(http.StatusCreated)
		flusher, _ := w.(http.Flusher)
		buf := make([]byte, 4096)
		for {
			select {
			case <-r.Context().Done():
				return
			default:
			}
			if _, err := w.Write(buf); err != nil {
				return
			}
			if flusher != nil {
				flusher.Flush()
			}
		}
	}))
	defer httpSrv.Close()
	cfg := testConfig()
	cfg.HTTPClient = httpSrv.Client()
	c, peer, d := servedClient(t, cfg)
	resultc := make(chan error, 1)
	go func() {
		_, err := c.UploadFile(context.Background(), FileUpload{Name: "a.bin", Size: 3, Body: strings.NewReader("abc")})
		resultc <- err
	}()
	reply(t, peer, readQuery(t, d), uploadFeature(""))
	q := readQuery(t, d)
	replySlot(t, peer, q.ID, httpSrv.URL+"/put", httpSrv.URL+"/get", nil)
	select {
	case err := <-resultc:
		if err != nil {
			t.Fatalf("UploadFile: %v, want nil", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("UploadFile did not return within 2s: the response drain has no limit")
	}
}

func TestXEP0454_3_NotHTTPS(t *testing.T) {
	t.Parallel()
	c, peer, d := servedClient(t, testConfig())
	resultc := make(chan error, 1)
	go func() {
		_, err := c.UploadFile(context.Background(),
			FileUpload{Name: "a.bin", Size: 3, Body: strings.NewReader("abc"), Encrypt: true})
		resultc <- err
	}()
	reply(t, peer, readQuery(t, d), uploadFeature(""))
	q := readQuery(t, d)
	replySlot(t, peer, q.ID, "https://example.net/put/a.bin", "http://example.net/get/a.bin", nil)
	err := <-resultc
	if err == nil {
		t.Fatal("UploadFile: nil, want an error for a non-https get url")
	}
	if strings.Contains(err.Error(), "aesgcm") {
		t.Fatalf("UploadFile error %q names an aesgcm url", err)
	}
}

func TestXEP0454_6_SlotSize(t *testing.T) {
	t.Parallel()
	var got *http.Request
	httpSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r
		io.Copy(io.Discard, r.Body)
		w.WriteHeader(http.StatusCreated)
	}))
	defer httpSrv.Close()
	cfg := testConfig()
	cfg.HTTPClient = httpSrv.Client()
	c, peer, d := servedClient(t, cfg)

	data := []byte("hello world")
	resultc := make(chan error, 1)
	go func() {
		_, err := c.UploadFile(context.Background(),
			FileUpload{Name: "a.bin", Size: int64(len(data)), Body: bytes.NewReader(data), Encrypt: true})
		resultc <- err
	}()
	reply(t, peer, readQuery(t, d), uploadFeature(""))
	var iq struct {
		ID  string `xml:"id,attr"`
		Req struct {
			Size int64 `xml:"size,attr"`
		} `xml:"urn:xmpp:http:upload:0 request"`
	}
	if err := d.Decode(&iq); err != nil {
		t.Fatal(err)
	}
	want := int64(len(data)) + 16
	if iq.Req.Size != want {
		t.Fatalf("slot request size %d, want %d", iq.Req.Size, want)
	}
	replySlot(t, peer, iq.ID, httpSrv.URL+"/put/a.bin", httpSrv.URL+"/get/a.bin", nil)
	if err := <-resultc; err != nil {
		t.Fatal(err)
	}
	if got.ContentLength != want {
		t.Fatalf("PUT Content-Length %d, want %d", got.ContentLength, want)
	}
}
