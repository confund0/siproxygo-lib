// SPDX-License-Identifier: AGPL-3.0-only

package mobile

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/confund0/siproxygo-lib"
	"github.com/confund0/siproxygo-lib/internal/omemo"
)

func testFP(t *testing.T, hex64 string) string {
	t.Helper()
	b, err := hex.DecodeString(hex64)
	if err != nil {
		t.Fatalf("hex.DecodeString(%q): %v", hex64, err)
	}
	fp, err := omemo.Fingerprint(b)
	if err != nil {
		t.Fatalf("omemo.Fingerprint: %v", err)
	}
	return fp
}

func TestParseAddress_ResultShape(t *testing.T) {
	fp1 := testFP(t, strings.Repeat("a1", 32))
	fp2 := testFP(t, strings.Repeat("b2", 32))
	in := "xmpp:room@conf.example.com?join;password=secret;preauth=T;name=X;ibr=y;omemo-sid-1=" +
		strings.Repeat("a1", 32) + ";omemo=" + strings.Repeat("b2", 32)

	got := ParseAddress(in)
	want := `{"value":{"kind":"room","address":"room@conf.example.com","action":"join",` +
		`"password":"secret","preauth":"T","name":"X","ibr":true,` +
		`"omemo":[{"device":1,"fingerprint":"` + fp1 + `"},{"device":0,"fingerprint":"` + fp2 + `"}]},"error":null}`
	if got != want {
		t.Fatalf("ParseAddress(%q) = %s, want %s", in, got, want)
	}
}

func TestParseAddress_OmittedKeys(t *testing.T) {
	got := ParseAddress("alice@example.com")
	want := `{"value":{"kind":"unknown","address":"alice@example.com","action":"","ibr":false,"omemo":[]},"error":null}`
	if got != want {
		t.Fatalf("ParseAddress(alice@example.com) = %s, want %s", got, want)
	}
	got = ParseAddress("xmpp:alice@example.com?message;body=hi")
	want = `{"value":{"kind":"person","address":"alice@example.com","action":"message","body":"hi","ibr":false,"omemo":[]},"error":null}`
	if got != want {
		t.Fatalf("ParseAddress(message with body) = %s, want %s", got, want)
	}
}

func TestParseAddress_Invalid(t *testing.T) {
	var r syncResult
	if err := json.Unmarshal([]byte(ParseAddress("xmpp:?")), &r); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if r.Value != nil {
		t.Fatalf("value = %v, want nil", r.Value)
	}
	if r.Error == nil || r.Error.Code != "invalidArgument" {
		t.Fatalf("error = %v, want code invalidArgument", r.Error)
	}
}

func TestParseAddress_InvitePage(t *testing.T) {
	var r syncResult
	if err := json.Unmarshal([]byte(ParseAddress("https://invite.example.com/x")), &r); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if r.Value != nil {
		t.Fatalf("value = %v, want nil", r.Value)
	}
	if r.Error == nil || r.Error.Code != "invitePage" {
		t.Fatalf("error = %v, want code invitePage", r.Error)
	}
}

func TestFetchInvitePage_Invalid(t *testing.T) {
	var r syncResult
	if err := json.Unmarshal([]byte(FetchInvitePage("xmpp:alice@example.com", "")), &r); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if r.Value != nil {
		t.Fatalf("value = %v, want nil", r.Value)
	}
	if r.Error == nil || r.Error.Code != "invalidArgument" {
		t.Fatalf("error = %v, want code invalidArgument", r.Error)
	}

	if err := json.Unmarshal([]byte(FetchInvitePage("https://invite.example.com/x", "ftp://x")), &r); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if r.Error == nil || r.Error.Code != "invalidArgument" {
		t.Fatalf("error = %v, want code invalidArgument", r.Error)
	}
}

func TestFetchInvitePage_ProxyDown(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()

	var r syncResult
	res := FetchInvitePage("https://invite.example.com/x", fmt.Sprintf("socks5://127.0.0.1:%d", port))
	if err := json.Unmarshal([]byte(res), &r); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if r.Error == nil || r.Error.Code != "proxy" {
		t.Fatalf("error = %v, want code proxy", r.Error)
	}
}

func TestAddressToJSON_Room(t *testing.T) {
	a := bisat.Address{
		Kind: bisat.AddressRoom, JID: "room@conf.example.com",
		Room: &bisat.RoomFacts{Exists: false, Occupants: -1},
	}
	b, err := json.Marshal(addressToJSON(a))
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	want := `"room":{"exists":false,"name":"","public":false,"membersOnly":false,"passwordProtected":false,"nonAnonymous":false,"description":"","subject":"","occupants":-1,"avatarHash":""}`
	if !strings.Contains(string(b), want) {
		t.Fatalf("got %s, want it to contain %s", b, want)
	}
}

func TestAddressToJSON_RoomAvatarHash(t *testing.T) {
	a := bisat.Address{
		Kind: bisat.AddressRoom, JID: "room@conf.example.com",
		Room: &bisat.RoomFacts{Exists: true, AvatarHash: strings.Repeat("a", 40)},
	}
	b, err := json.Marshal(addressToJSON(a))
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	want := `"avatarHash":"` + strings.Repeat("a", 40) + `"`
	if !strings.Contains(string(b), want) {
		t.Fatalf("got %s, want it to contain %s", b, want)
	}
}

func TestResolveAddress_NotConnected(t *testing.T) {
	c, l := newRoomDiscoTestClient(t)
	id := c.ResolveAddress("alice@example.com")
	r := waitRosterResult(t, l, id, 2*time.Second)
	if r.Error == nil || r.Error.Code != "notConnected" {
		t.Fatalf("error = %v, want code notConnected", r.Error)
	}
}
