// Copyright 2022 The Mellium Contributors.
// Use of this source code is governed by the BSD 2-clause
// license that can be found in the LICENSE file.

package upload_test

import (
	"context"
	"encoding/xml"
	"errors"
	"io"
	"net/http"
	"net/url"
	"reflect"
	"strings"
	"testing"

	"github.com/confund0/siproxygo-lib/internal/xmpp/internal/xmpptest"
	"github.com/confund0/siproxygo-lib/internal/xmpp/stanza"
	"github.com/confund0/siproxygo-lib/internal/xmpp/upload"
	"mellium.im/xmlstream"
)

var (
	_ xml.Marshaler       = upload.File{}
	_ xml.Unmarshaler     = (*upload.File)(nil)
	_ xmlstream.Marshaler = upload.File{}
	_ xmlstream.WriterTo  = upload.File{}
	_ xml.Marshaler       = upload.Slot{}
	_ xml.Unmarshaler     = (*upload.Slot)(nil)
	_ xmlstream.Marshaler = upload.Slot{}
	_ xmlstream.WriterTo  = upload.Slot{}
)

func mustParseURL(u string) *url.URL {
	uu, err := url.Parse(u)
	if err != nil {
		panic(err)
	}
	return uu
}

var marshalTestCases = []xmpptest.EncodingTestCase{
	0: {
		Value: &upload.File{},
		XML:   `<request xmlns="urn:xmpp:http:upload:0" filename="" size="0"></request>`,
	},
	1: {
		Value: &upload.File{Name: "file.opus", Size: 2048, Type: "audio/opus"},
		XML:   `<request xmlns="urn:xmpp:http:upload:0" filename="file.opus" size="2048" content-type="audio/opus"></request>`,
	},
	2: {
		NoUnmarshal: true,
		Value:       &upload.Slot{},
		XML:         `<slot xmlns="urn:xmpp:http:upload:0"><put url=""></put><get url=""></get></slot>`,
	},
	3: {
		Value: &upload.Slot{
			PutURL: mustParseURL("https://upload.example.net/file.ogg"),
			GetURL: mustParseURL("https://example.net/me/file.ogg"),
		},
		XML: `<slot xmlns="urn:xmpp:http:upload:0"><put url="https://upload.example.net/file.ogg"></put><get url="https://example.net/me/file.ogg"></get></slot>`,
	},
	4: {
		NoUnmarshal: true,
		Value: &upload.Slot{
			Header: http.Header{
				"nonNormalized": []string{"a", "b"},
				"Normalized":    []string{"c"},
				"authorization": []string{"Bearer foo"},
			},
		},
		XML: `<slot xmlns="urn:xmpp:http:upload:0"><put url=""><header name="Authorization">Bearer foo</header></put><get url=""></get></slot>`,
	},
	5: {
		NoUnmarshal: true,
		Value: &upload.Slot{
			Header: http.Header{
				"Cookie": []string{"bar", "baz"},
			},
		},
		XML: `<slot xmlns="urn:xmpp:http:upload:0"><put url=""><header name="Cookie">bar</header><header name="Cookie">baz</header></put><get url=""></get></slot>`,
	},
	6: {
		NoUnmarshal: true,
		Value: &upload.Slot{
			Header: http.Header{
				"Expires": []string{"300"},
			},
		},
		XML: `<slot xmlns="urn:xmpp:http:upload:0"><put url=""><header name="Expires">300</header></put><get url=""></get></slot>`,
	},
	7: {
		NoMarshal: true,
		Value: &upload.Slot{
			PutURL: mustParseURL("https://b/p"),
			GetURL: mustParseURL("https://b/g"),
			Header: http.Header{
				"Cookie": []string{"a", "b"},
			},
		},
		XML: `<slot xmlns="urn:xmpp:http:upload:0"><put url="https://b/p"><header name="Cookie">a</header><header name="Foo">bar</header><header name="Cookie">b</header></put><get url="https://b/g"></get></slot>`,
	},
}

func TestEncode(t *testing.T) {
	xmpptest.RunEncodingTests(t, marshalTestCases)
}

func TestXEP0363_4_SlotMissingURL(t *testing.T) {
	for _, tc := range []struct {
		name string
		in   string
	}{
		{"no put", `<slot xmlns="urn:xmpp:http:upload:0"><get url="https://b/g"/></slot>`},
		{"no get", `<slot xmlns="urn:xmpp:http:upload:0"><put url="https://b/p"/></slot>`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var s upload.Slot
			if err := xml.Unmarshal([]byte(tc.in), &s); err == nil {
				t.Errorf("want decode error, got nil")
			}
		})
	}
}

func TestXEP0363_4_SlotNotHTTPS(t *testing.T) {
	for _, tc := range []struct {
		name string
		in   string
	}{
		{"put not https", `<slot xmlns="urn:xmpp:http:upload:0"><put url="http://b/p"/><get url="https://b/g"/></slot>`},
		{"get not https", `<slot xmlns="urn:xmpp:http:upload:0"><put url="https://b/p"/><get url="http://b/g"/></slot>`},
		{"put no host", `<slot xmlns="urn:xmpp:http:upload:0"><put url="https:///p"/><get url="https://b/g"/></slot>`},
		{"get no host", `<slot xmlns="urn:xmpp:http:upload:0"><put url="https://b/p"/><get url="https:///g"/></slot>`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var s upload.Slot
			if err := xml.Unmarshal([]byte(tc.in), &s); err == nil {
				t.Errorf("want decode error, got nil")
			}
		})
	}
}

func TestXEP0363_4_PutHeaders(t *testing.T) {
	s := upload.Slot{
		PutURL: mustParseURL("https://b/p"),
		Header: http.Header{
			"Authorization": []string{"Bearer tok"},
			"Cookie":        []string{"a", "b"},
			"Expires":       []string{"300"},
		},
	}
	req, err := s.Put(context.Background(), strings.NewReader("x"), 1, "")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	for name, want := range map[string][]string{
		"Authorization": {"Bearer tok"},
		"Cookie":        {"a", "b"},
		"Expires":       {"300"},
	} {
		if got := req.Header.Values(name); !reflect.DeepEqual(got, want) {
			t.Errorf("header %s: want=%v, got=%v", name, want, got)
		}
	}
}

func testHeaderNewlines(t *testing.T) {
	t.Helper()
	const in = `<slot xmlns="urn:xmpp:http:upload:0"><put url="https://b/p">` +
		"<header name=\"Cookie\">a\r\nbad</header><header name=\"Cookie\">b</header>" +
		`</put><get url="https://b/g"></get></slot>`
	var s upload.Slot
	if err := xml.Unmarshal([]byte(in), &s); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	want := []string{"abad", "b"}
	if got := s.Header.Values("Cookie"); !reflect.DeepEqual(got, want) {
		t.Errorf("want=%v, got=%v", want, got)
	}
}

func TestXEP0363_4_HeaderNewlines(t *testing.T) {
	testHeaderNewlines(t)
}

func TestXEP0363_9_2_HeaderNewlines(t *testing.T) {
	testHeaderNewlines(t)
}

func TestXEP0363_9_2_PutAllowedOnly(t *testing.T) {
	s := upload.Slot{
		PutURL: mustParseURL("https://b/p"),
		Header: http.Header{
			"X-Foo":  []string{"bar"},
			"Cookie": []string{"a"},
		},
	}
	req, err := s.Put(context.Background(), strings.NewReader("x"), 1, "")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got := req.Header.Get("X-Foo"); got != "" {
		t.Errorf("want no X-Foo header, got %q", got)
	}
	if got := req.Header.Get("Cookie"); got != "a" {
		t.Errorf("want Cookie=a, got %q", got)
	}
}

func TestXEP0363_SlotNilPutNoPanic(t *testing.T) {
	var s upload.Slot
	if _, err := s.Put(context.Background(), strings.NewReader("x"), 1, ""); err == nil {
		t.Errorf("want error for a slot with no put url, got nil")
	}
}

func TestXEP0363_6_FileTooLarge(t *testing.T) {
	cs := xmpptest.NewClientServer(
		xmpptest.ServerHandlerFunc(func(e xmlstream.TokenReadEncoder, start *xml.StartElement) error {
			iq, err := stanza.NewIQ(*start)
			if err != nil {
				return err
			}
			resp := `<iq id="` + iq.ID + `" type="error"><error type="modify">` +
				`<not-acceptable xmlns="urn:ietf:params:xml:ns:xmpp-stanzas"/>` +
				`<file-too-large xmlns="urn:xmpp:http:upload:0"><max-file-size>1048576</max-file-size></file-too-large>` +
				`</error></iq>`
			_, err = xmlstream.Copy(e, xml.NewDecoder(strings.NewReader(resp)))
			return err
		}),
	)
	defer cs.Close()

	_, err := upload.GetSlot(context.Background(), upload.File{Name: "big.bin", Size: 10 << 20}, cs.Server.LocalAddr(), cs.Client)
	var tooLarge upload.FileTooLargeError
	if !errors.As(err, &tooLarge) {
		t.Fatalf("want a FileTooLargeError, got %v (%T)", err, err)
	}
	if tooLarge.Max != 1048576 {
		t.Errorf("want max=1048576, got %d", tooLarge.Max)
	}
}

func TestXEP0363_GetSlotErrorNoFileTooLarge(t *testing.T) {
	cs := xmpptest.NewClientServer(
		xmpptest.ServerHandlerFunc(func(e xmlstream.TokenReadEncoder, start *xml.StartElement) error {
			iq, err := stanza.NewIQ(*start)
			if err != nil {
				return err
			}
			resp := `<iq id="` + iq.ID + `" type="error"><error type="cancel">` +
				`<service-unavailable xmlns="urn:ietf:params:xml:ns:xmpp-stanzas"/>` +
				`</error></iq>`
			_, err = xmlstream.Copy(e, xml.NewDecoder(strings.NewReader(resp)))
			return err
		}),
	)
	defer cs.Close()

	_, err := upload.GetSlot(context.Background(), upload.File{Name: "f.bin", Size: 1}, cs.Server.LocalAddr(), cs.Client)
	var tooLarge upload.FileTooLargeError
	if errors.As(err, &tooLarge) {
		t.Fatalf("want no FileTooLargeError for a plain error reply, got %+v", tooLarge)
	}
	var stanzaErr stanza.Error
	if !errors.As(err, &stanzaErr) {
		t.Fatalf("want a stanza.Error, got %v (%T)", err, err)
	}
	if stanzaErr.Condition != stanza.ServiceUnavailable {
		t.Errorf("want condition=%s, got %s", stanza.ServiceUnavailable, stanzaErr.Condition)
	}
}

func TestXEP0363_PutZeroSizeNoChunked(t *testing.T) {
	s := upload.Slot{PutURL: mustParseURL("https://b/p")}
	req, err := s.Put(context.Background(), io.MultiReader(), 0, "")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if req.Body != http.NoBody {
		t.Errorf("want req.Body == http.NoBody, got %T", req.Body)
	}
}

func TestGetSlotPut(t *testing.T) {
	cs := xmpptest.NewClientServer(
		xmpptest.ServerHandlerFunc(func(e xmlstream.TokenReadEncoder, start *xml.StartElement) error {
			iq, err := stanza.NewIQ(*start)
			if err != nil {
				return err
			}
			resp := `<iq id="` + iq.ID + `" type="result"><slot xmlns="urn:xmpp:http:upload:0">` +
				`<put url="https://upload.example.net/abc/file.bin"><header name="Authorization">Bearer tok</header></put>` +
				`<get url="https://example.net/abc/file.bin"/></slot></iq>`
			_, err = xmlstream.Copy(e, xml.NewDecoder(strings.NewReader(resp)))
			return err
		}),
	)
	defer cs.Close()

	slot, err := upload.GetSlot(context.Background(), upload.File{Name: "file.bin", Size: 3}, cs.Server.LocalAddr(), cs.Client)
	if err != nil {
		t.Fatalf("unexpected error from GetSlot: %v", err)
	}
	req, err := slot.Put(context.Background(), strings.NewReader("abc"), 3, "")
	if err != nil {
		t.Fatalf("unexpected error from Put: %v", err)
	}
	if req.URL.String() != "https://upload.example.net/abc/file.bin" {
		t.Errorf("wrong put url: %s", req.URL)
	}
	if got := req.Header.Get("Authorization"); got != "Bearer tok" {
		t.Errorf("want Authorization header, got %q", got)
	}
	if req.ContentLength != 3 {
		t.Errorf("want content length 3, got %d", req.ContentLength)
	}
	if got := req.Header.Get("Content-Type"); got != "application/octet-stream" {
		t.Errorf("want default Content-Type application/octet-stream, got %q", got)
	}

	req, err = slot.Put(context.Background(), strings.NewReader("abc"), 3, "image/png")
	if err != nil {
		t.Fatalf("unexpected error from Put: %v", err)
	}
	if got := req.Header.Get("Content-Type"); got != "image/png" {
		t.Errorf("want Content-Type image/png, got %q", got)
	}
}
