// Copyright 2024 The Mellium Contributors.
// Use of this source code is governed by the BSD 2-clause
// license that can be found in the LICENSE file.

package file_test

import (
	"encoding/xml"
	"strings"
	"testing"
	"time"

	"github.com/confund0/siproxygo-lib/internal/xmpp/crypto"
	"github.com/confund0/siproxygo-lib/internal/xmpp/file"
	"github.com/confund0/siproxygo-lib/internal/xmpp/internal/xmpptest"
	"mellium.im/xmlstream"
)

var marshalTestCases = []xmpptest.EncodingTestCase{
	0: {
		Value: &file.Meta{
			MediaType: "text/plain",
			Date:      time.Date(2024, 01, 01, 01, 01, 01, 00, time.UTC),
			Hashes: []crypto.HashOutput{{
				Hash: crypto.SHA256,
				Out:  []byte{1, 2, 3},
			}},
		},
		XML: `<file xmlns="urn:xmpp:file:metadata:0"><media-type>text/plain</media-type><date>2024-01-01T01:01:01Z</date><hash xmlns="urn:xmpp:hashes:2" algo="sha-256">AQID</hash></file>`,
	},
}

func TestEncode(t *testing.T) {
	xmpptest.RunEncodingTests(t, marshalTestCases)
}

func TestXEP0446_2_NoHash(t *testing.T) {
	var m file.Meta
	err := xml.Unmarshal([]byte(`<file xmlns="urn:xmpp:file:metadata:0"><name>a</name></file>`), &m)
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	var buf strings.Builder
	e := xml.NewEncoder(&buf)
	if _, err := xmlstream.Copy(e, m.TokenReader()); err != nil {
		t.Fatalf("encode: %v", err)
	}
	if err := e.Flush(); err != nil {
		t.Fatalf("flush: %v", err)
	}
	if out := buf.String(); strings.Contains(out, "<hash") {
		t.Errorf("unexpected hash in output: %s", out)
	}
}

func encodeMeta(t *testing.T, m *file.Meta) string {
	t.Helper()
	var buf strings.Builder
	e := xml.NewEncoder(&buf)
	if _, err := xmlstream.Copy(e, m.TokenReader()); err != nil {
		t.Fatalf("encode: %v", err)
	}
	if err := e.Flush(); err != nil {
		t.Fatalf("flush: %v", err)
	}
	return buf.String()
}

func TestXEP0446_2_EncodeOmitsZero(t *testing.T) {
	var m file.Meta
	const want = `<file xmlns="urn:xmpp:file:metadata:0"></file>`
	if out := encodeMeta(t, &m); out != want {
		t.Errorf("wrong encoding:\nwant=%s,\n got=%s", want, out)
	}
}

func TestXEP0446_2_Desc(t *testing.T) {
	var m file.Meta
	const in = `<file xmlns="urn:xmpp:file:metadata:0"><desc>first</desc><desc>second</desc></file>`
	if err := xml.Unmarshal([]byte(in), &m); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if m.Desc != "first" {
		t.Errorf("wrong desc: want=first, got=%s", m.Desc)
	}
}

func TestXEP0446_2_NumberSpace(t *testing.T) {
	var m file.Meta
	const in = `<file xmlns="urn:xmpp:file:metadata:0"><size>
 6144 </size><date> 2024-01-01T01:01:01Z </date></file>`
	if err := xml.Unmarshal([]byte(in), &m); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if m.Size != 6144 || m.Date.IsZero() {
		t.Errorf("padded values lost: size=%d date=%v", m.Size, m.Date)
	}
}

func TestXEP0446_2_MultipleHashes(t *testing.T) {
	var m file.Meta
	const in = `<file xmlns="urn:xmpp:file:metadata:0">` +
		`<size>abc</size>` +
		`<hash xmlns="urn:xmpp:hashes:2" algo="unknown-algo">AQID</hash>` +
		`<hash xmlns="urn:xmpp:hashes:2" algo="sha-256">not-base64!</hash>` +
		`<hash xmlns="urn:xmpp:hashes:2" algo="sha-256">AQID</hash>` +
		`<hash xmlns="urn:xmpp:hashes:2" algo="sha-1">BAUG</hash>` +
		`</file>`
	if err := xml.Unmarshal([]byte(in), &m); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if m.Size != 0 {
		t.Errorf("wrong size: want=0, got=%d", m.Size)
	}
	if len(m.Hashes) != 2 {
		t.Fatalf("wrong number of hashes: want=2, got=%d (%+v)", len(m.Hashes), m.Hashes)
	}
	if m.Hashes[0].Hash != crypto.SHA256 || string(m.Hashes[0].Out) != "\x01\x02\x03" {
		t.Errorf("wrong first hash: %+v", m.Hashes[0])
	}
	if m.Hashes[1].Hash != crypto.SHA1 || string(m.Hashes[1].Out) != "\x04\x05\x06" {
		t.Errorf("wrong second hash: %+v", m.Hashes[1])
	}
}
