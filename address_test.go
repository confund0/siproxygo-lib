// SPDX-License-Identifier: AGPL-3.0-only

package bisat

import (
	"encoding/hex"
	"errors"
	"net/url"
	"strings"
	"testing"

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

func TestXEP0147_3_1_MessageAction(t *testing.T) {
	t.Parallel()
	a, err := ParseAddress("xmpp:romeo@montague.net?message")
	if err != nil {
		t.Fatalf("ParseAddress: %v", err)
	}
	if a.Kind != AddressPerson || a.Action != ActionMessage || a.Body != "" || a.JID != "romeo@montague.net" {
		t.Fatalf("got %+v", a)
	}
}

func TestXEP0147_3_1_MessageBody(t *testing.T) {
	t.Parallel()
	tests := []struct {
		in   string
		body string
	}{
		{"xmpp:romeo@montague.net?message;subject=Test;body=Here%27s%20a%20test%20message", "Here's a test message"},
		{"xmpp:romeo@montague.net?message;body=a+b", "a b"},
		{"xmpp:romeo@montague.net?message;body=1%2B1", "1+1"},
	}
	for _, tt := range tests {
		a, err := ParseAddress(tt.in)
		if err != nil {
			t.Fatalf("ParseAddress(%q): %v", tt.in, err)
		}
		if a.Body != tt.body {
			t.Fatalf("ParseAddress(%q).Body = %q, want %q", tt.in, a.Body, tt.body)
		}
	}
}

func TestXEP0147_3_1_NoAddress(t *testing.T) {
	t.Parallel()
	a, err := ParseAddress("xmpp:?message;body=Hi")
	if err != nil {
		t.Fatalf("ParseAddress: %v", err)
	}
	if a.Kind != AddressUnknown || a.JID != "" || a.Action != ActionMessage || a.Body != "Hi" {
		t.Fatalf("got %+v", a)
	}
}

func TestXEP0147_3_2_1_RosterName(t *testing.T) {
	t.Parallel()
	for _, in := range []string{
		"xmpp:romeo@montague.net?roster;name=Romeo%20Montague",
		"xmpp:romeo@montague.net?roster;name=Romeo+Montague",
	} {
		a, err := ParseAddress(in)
		if err != nil {
			t.Fatalf("ParseAddress(%q): %v", in, err)
		}
		if a.Kind != AddressPerson || a.Action != ActionRoster || a.Name != "Romeo Montague" {
			t.Fatalf("ParseAddress(%q) = %+v", in, a)
		}
	}
}

func TestAddress_ParseSubscribeAsRoster(t *testing.T) {
	t.Parallel()
	a, err := ParseAddress("xmpp:romeo@montague.net?subscribe")
	if err != nil {
		t.Fatalf("ParseAddress: %v", err)
	}
	if a.Action != ActionRoster || a.Kind != AddressPerson {
		t.Fatalf("got %+v", a)
	}
}

func TestAddress_ParseUnknownAction(t *testing.T) {
	t.Parallel()
	for _, in := range []string{
		"xmpp:romeo@montague.net?remove",
		"xmpp:romeo@montague.net?unsubscribe",
		"xmpp:romeo@montague.net?command;node=x",
	} {
		a, err := ParseAddress(in)
		if err != nil {
			t.Fatalf("ParseAddress(%q): %v", in, err)
		}
		if a.Action != "" || a.Kind != AddressUnknown {
			t.Fatalf("ParseAddress(%q) = %+v", in, a)
		}
	}
}

func TestAddress_ParseBareJID(t *testing.T) {
	t.Parallel()
	tests := []struct{ in, jid string }{
		{" Alice@LocalHost/phone ", "alice@localhost"},
		{"localhost", "localhost"},
		{"+12345550167@quicksy.im", "+12345550167@quicksy.im"},
	}
	for _, tt := range tests {
		a, err := ParseAddress(tt.in)
		if err != nil {
			t.Fatalf("ParseAddress(%q): %v", tt.in, err)
		}
		if a.JID != tt.jid || a.Kind != AddressUnknown || a.Action != "" {
			t.Fatalf("ParseAddress(%q) = %+v, want jid %q", tt.in, a, tt.jid)
		}
	}
}

func TestAddress_ParseImto(t *testing.T) {
	t.Parallel()
	tests := []struct{ in, jid string }{
		{"imto://jabber/alice@example.com", "alice@example.com"},
		{"IMTO://XMPP/alice%40example.com", "alice@example.com"},
		{"imto://xmpp/+12345550167@quicksy.im", "+12345550167@quicksy.im"},
		{"imto://jabber/alice@example.com?x=y", "alice@example.com"},
	}
	for _, tt := range tests {
		a, err := ParseAddress(tt.in)
		if err != nil {
			t.Fatalf("ParseAddress(%q): %v", tt.in, err)
		}
		if a.JID != tt.jid || a.Kind != AddressUnknown || a.Action != "" {
			t.Fatalf("ParseAddress(%q) = %+v, want jid %q", tt.in, a, tt.jid)
		}
	}
	for _, in := range []string{"imto://skype/alice@example.com", "imto://jabber/", "imto://jabber/a/b", "imto://jabber"} {
		if _, err := ParseAddress(in); !errors.Is(err, ErrInvalidArgument) {
			t.Fatalf("ParseAddress(%q): err = %v, want ErrInvalidArgument", in, err)
		}
	}
}

func TestAddress_ParseInvalid(t *testing.T) {
	t.Parallel()
	ins := []string{
		"",
		"   ",
		"xmpp:",
		"xmpp:?",
		"xmpp:foo'bar@example.com",
		"xmpp:a%zz@example.com",
		"http://xmpp.link/#test@example.com",
		"https://xmpp.link/",
		"https://xmpp.link/#%3Fmessage",
		"https://conversations.im/x/test@example.com",
		"alice@",
	}
	for _, in := range ins {
		_, err := ParseAddress(in)
		if !errors.Is(err, ErrInvalidArgument) {
			t.Fatalf("ParseAddress(%q): err = %v, want ErrInvalidArgument", in, err)
		}
	}
}

func TestAddress_ParseInvalidNoSecretInError(t *testing.T) {
	t.Parallel()
	_, err := ParseAddress("https://xmpp.link/#room@x.org?join;preauth=TOKEN123;password=secret%zz")
	if !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("err = %v, want ErrInvalidArgument", err)
	}
	if s := err.Error(); strings.Contains(s, "TOKEN123") || strings.Contains(s, "secret") {
		t.Fatalf("error text holds the input: %s", s)
	}
}

func TestAddress_ParseJoin(t *testing.T) {
	t.Parallel()
	a, err := ParseAddress("xmpp:room@chat.example.com?join")
	if err != nil || a.Kind != AddressRoom || a.Action != ActionJoin {
		t.Fatalf("got %+v, err %v", a, err)
	}

	a, err = ParseAddress("xmpp:room@chat.example.com?join;password=secret")
	if err != nil || a.Kind != AddressRoom || a.Password != "secret" {
		t.Fatalf("got %+v, err %v", a, err)
	}

	a, err = ParseAddress("xmpp:room@chat.example.com?Join")
	if err != nil || a.Kind != AddressRoom || a.Action != ActionJoin {
		t.Fatalf("got %+v, err %v", a, err)
	}

	a, err = ParseAddress("xmpp:room@chat.example.com?invite;jid=x@y")
	if err != nil || a.Kind != AddressRoom || a.Action != ActionInvite {
		t.Fatalf("got %+v, err %v", a, err)
	}
}

func TestAddress_ParseRegister(t *testing.T) {
	t.Parallel()
	a, err := ParseAddress("xmpp:example.com?register;preauth=abc")
	if err != nil || a.Kind != AddressServer || a.JID != "example.com" || a.Preauth != "abc" {
		t.Fatalf("got %+v, err %v", a, err)
	}

	a, err = ParseAddress("xmpp:alice@example.com?register")
	if err != nil || a.Kind != AddressServer || a.JID != "alice@example.com" {
		t.Fatalf("got %+v, err %v", a, err)
	}
}

func TestAddress_ParseEasyInvite(t *testing.T) {
	t.Parallel()
	a, err := ParseAddress("xmpp:alice@example.com?roster;preauth=T;ibr=y")
	if err != nil || a.Kind != AddressPerson || a.Action != ActionRoster || a.Preauth != "T" || !a.IBR {
		t.Fatalf("got %+v, err %v", a, err)
	}

	a, err = ParseAddress("xmpp:alice@example.com?roster;preauth=T;ibr=Y")
	if err != nil || !a.IBR {
		t.Fatalf("got %+v, err %v", a, err)
	}

	a, err = ParseAddress("xmpp:alice@example.com?roster;preauth=T;ibr=yes")
	if err != nil || a.IBR {
		t.Fatalf("got %+v, err %v", a, err)
	}
}

func TestAddress_ParseFirstValueWins(t *testing.T) {
	t.Parallel()
	a, err := ParseAddress("xmpp:romeo@montague.net?message;body=a;body=b")
	if err != nil || a.Body != "a" {
		t.Fatalf("got %+v, err %v", a, err)
	}
}

func TestAddress_ParseSchemeCase(t *testing.T) {
	t.Parallel()
	a, err := ParseAddress("XMPP:alice@example.com")
	if err != nil || a.JID != "alice@example.com" {
		t.Fatalf("got %+v, err %v", a, err)
	}
}

func TestAddress_ParseAuthorityForm(t *testing.T) {
	t.Parallel()
	a, err := ParseAddress("xmpp://guest@example.com/support@example.com?message")
	if err != nil || a.JID != "support@example.com" || a.Action != ActionMessage {
		t.Fatalf("got %+v, err %v", a, err)
	}

	_, err = ParseAddress("xmpp://guest@example.com")
	if !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("err = %v, want ErrInvalidArgument", err)
	}
}

func TestAddress_ParseConversationsLinks(t *testing.T) {
	t.Parallel()

	a, err := ParseAddress("https://conversations.im/i/test@example.com")
	if err != nil || a.JID != "test@example.com" || a.Kind != AddressUnknown {
		t.Fatalf("got %+v, err %v", a, err)
	}

	a, err = ParseAddress("https://conversations.im/i/+12345550167@quicksy.im")
	if err != nil || a.JID != "+12345550167@quicksy.im" {
		t.Fatalf("got %+v, err %v", a, err)
	}

	a, err = ParseAddress("https://conversations.im/j/test@conference.example.com")
	if err != nil || a.Kind != AddressRoom || a.Action != ActionJoin {
		t.Fatalf("got %+v, err %v", a, err)
	}

	fp1 := testFP(t, strings.Repeat("a1", 32))
	fp2 := testFP(t, strings.Repeat("b2", 32))
	fp3 := testFP(t, strings.Repeat("c3", 32))
	in := "https://conversations.im/i/test@example.com?omemo-sid-123=" + strings.Repeat("a1", 32) +
		"&omemo-sid-456=" + strings.Repeat("b2", 32) + "&omemo=" + strings.Repeat("c3", 32)
	a, err = ParseAddress(in)
	if err != nil {
		t.Fatalf("ParseAddress: %v", err)
	}
	want := []AddressKey{{Device: 123, Fingerprint: fp1}, {Device: 456, Fingerprint: fp2}, {Device: 0, Fingerprint: fp3}}
	if len(a.OMEMO) != len(want) {
		t.Fatalf("OMEMO = %+v, want %+v", a.OMEMO, want)
	}
	for i := range want {
		if a.OMEMO[i] != want[i] {
			t.Fatalf("OMEMO[%d] = %+v, want %+v", i, a.OMEMO[i], want[i])
		}
	}
}

func TestAddress_ParseInviteLinks(t *testing.T) {
	t.Parallel()

	a, err := ParseAddress("https://invite.joinjabber.org/#test@example.com")
	if err != nil || a.JID != "test@example.com" {
		t.Fatalf("got %+v, err %v", a, err)
	}

	a, err = ParseAddress("https://invite.joinjabber.org/#test@conference.example.com%3Fjoin")
	if err != nil || a.Kind != AddressRoom || a.Action != ActionJoin {
		t.Fatalf("got %+v, err %v", a, err)
	}

	a, err = ParseAddress("https://xmpp.link/#%2B12345550166%40quicksy.im")
	if err != nil || a.JID != "+12345550166@quicksy.im" {
		t.Fatalf("got %+v, err %v", a, err)
	}

	a, err = ParseAddress("HTTPS://XMPP.LINK/#test@example.com")
	if err != nil || a.JID != "test@example.com" {
		t.Fatalf("got %+v, err %v", a, err)
	}
}

func TestAddress_ParsePortedKnownHosts(t *testing.T) {
	t.Parallel()

	a, err := ParseAddress("https://xmpp.link:443/#test@example.com")
	if err != nil || a.JID != "test@example.com" {
		t.Fatalf("got %+v, err %v", a, err)
	}

	a, err = ParseAddress("https://invite.joinjabber.org:443/#test@example.com")
	if err != nil || a.JID != "test@example.com" {
		t.Fatalf("got %+v, err %v", a, err)
	}

	a, err = ParseAddress("https://conversations.im:443/i/test@example.com")
	if err != nil || a.JID != "test@example.com" {
		t.Fatalf("got %+v, err %v", a, err)
	}
}

func TestAddress_ParseEscapedLocalpart(t *testing.T) {
	t.Parallel()
	const want = "#fdroid%irc.oftc.net@irc.domain.tld"

	a, err := ParseAddress("xmpp:%23fdroid%25irc.oftc.net@irc.domain.tld")
	if err != nil || a.JID != want {
		t.Fatalf("got %+v, err %v", a, err)
	}

	a, err = ParseAddress("https://xmpp.link/#%2523fdroid%2525irc.oftc.net%40irc.domain.tld")
	if err != nil || a.JID != want {
		t.Fatalf("got %+v, err %v", a, err)
	}
}

func TestAddress_ParseOMEMOKeys(t *testing.T) {
	t.Parallel()
	fpHex := strings.Repeat("a1", 32)
	fp := testFP(t, fpHex)

	t.Run("normalized", func(t *testing.T) {
		t.Parallel()
		spaced := strings.ToUpper(fpHex[:16]) + " " + strings.ToUpper(fpHex[16:32]) +
			"\t" + strings.ToUpper(fpHex[32:48]) + " " + strings.ToUpper(fpHex[48:])
		in := "xmpp:a@example.com?message;omemo-sid-7=" + url.QueryEscape(spaced)
		a, err := ParseAddress(in)
		if err != nil {
			t.Fatalf("ParseAddress: %v", err)
		}
		want := []AddressKey{{Device: 7, Fingerprint: fp}}
		if len(a.OMEMO) != 1 || a.OMEMO[0] != want[0] {
			t.Fatalf("OMEMO = %+v, want %+v", a.OMEMO, want)
		}
	})

	t.Run("63 chars dropped", func(t *testing.T) {
		t.Parallel()
		in := "xmpp:a@example.com?message;omemo-sid-1=" + fpHex[:63]
		a, err := ParseAddress(in)
		if err != nil || a.OMEMO != nil {
			t.Fatalf("got %+v, err %v", a, err)
		}
	})

	t.Run("non-hex dropped", func(t *testing.T) {
		t.Parallel()
		in := "xmpp:a@example.com?message;omemo-sid-1=" + strings.Repeat("g", 64)
		a, err := ParseAddress(in)
		if err != nil || a.OMEMO != nil {
			t.Fatalf("got %+v, err %v", a, err)
		}
	})

	t.Run("omemo-sid-0 dropped", func(t *testing.T) {
		t.Parallel()
		in := "xmpp:a@example.com?message;omemo-sid-0=" + fpHex
		a, err := ParseAddress(in)
		if err != nil || a.OMEMO != nil {
			t.Fatalf("got %+v, err %v", a, err)
		}
	})

	t.Run("omemo-sid-x dropped", func(t *testing.T) {
		t.Parallel()
		in := "xmpp:a@example.com?message;omemo-sid-x=" + fpHex
		a, err := ParseAddress(in)
		if err != nil || a.OMEMO != nil {
			t.Fatalf("got %+v, err %v", a, err)
		}
	})

	t.Run("omemo-sid overflow dropped", func(t *testing.T) {
		t.Parallel()
		in := "xmpp:a@example.com?message;omemo-sid-99999999999=" + fpHex
		a, err := ParseAddress(in)
		if err != nil || a.OMEMO != nil {
			t.Fatalf("got %+v, err %v", a, err)
		}
	})

	t.Run("repeated pair once", func(t *testing.T) {
		t.Parallel()
		in := "xmpp:a@example.com?message;omemo-sid-5=" + fpHex + ";omemo-sid-5=" + fpHex
		a, err := ParseAddress(in)
		if err != nil {
			t.Fatalf("ParseAddress: %v", err)
		}
		if len(a.OMEMO) != 1 || a.OMEMO[0] != (AddressKey{Device: 5, Fingerprint: fp}) {
			t.Fatalf("OMEMO = %+v", a.OMEMO)
		}
	})

	t.Run("no keys", func(t *testing.T) {
		t.Parallel()
		a, err := ParseAddress("xmpp:a@example.com?message")
		if err != nil || a.OMEMO != nil {
			t.Fatalf("got %+v, err %v", a, err)
		}
	})

	t.Run("repeated pair, different key spelling", func(t *testing.T) {
		t.Parallel()
		in := "xmpp:a@example.com?message;omemo-sid-5=" + fpHex + ";omemo-sid-05=" + fpHex
		a, err := ParseAddress(in)
		if err != nil {
			t.Fatalf("ParseAddress: %v", err)
		}
		if len(a.OMEMO) != 1 || a.OMEMO[0] != (AddressKey{Device: 5, Fingerprint: fp}) {
			t.Fatalf("OMEMO = %+v", a.OMEMO)
		}
	})
}

func TestAddress_ParseRawPlusInFragment(t *testing.T) {
	t.Parallel()
	a, err := ParseAddress("https://xmpp.link/#+12345550166@quicksy.im")
	if err != nil || a.JID != "+12345550166@quicksy.im" {
		t.Fatalf("got %+v, err %v", a, err)
	}
}

func TestAddress_ParseFirstActionWins(t *testing.T) {
	t.Parallel()
	a, err := ParseAddress("xmpp:room@chat.example.com?message;join")
	if err != nil || a.Action != ActionMessage {
		t.Fatalf("got %+v, err %v", a, err)
	}
}

func TestAddress_ParseBodyInvalidUTF8(t *testing.T) {
	t.Parallel()
	a, err := ParseAddress("xmpp:romeo@montague.net?message;body=%ff%fe")
	if err != nil || a.Body != "�" {
		t.Fatalf("got %+v, err %v", a, err)
	}
}

func TestAddress_ParseEmptyValueAction(t *testing.T) {
	t.Parallel()
	a, err := ParseAddress("xmpp:romeo@montague.net?message=")
	if err != nil || a.Action != ActionMessage {
		t.Fatalf("got %+v, err %v", a, err)
	}
}

func TestAddress_ParseVCard(t *testing.T) {
	t.Parallel()
	const stock = "BEGIN:VCARD\nVERSION:4.0\nFN:Jane Doe\nN:Doe;Jane;;;\nIMPP;PREF=1:xmpp:jane.doe@example.com\nEND:VCARD"

	t.Run("stock card", func(t *testing.T) {
		t.Parallel()
		a, err := ParseAddress(stock)
		if err != nil || a.JID != "jane.doe@example.com" || a.Kind != AddressUnknown {
			t.Fatalf("got %+v, err %v", a, err)
		}
	})

	t.Run("CRLF", func(t *testing.T) {
		t.Parallel()
		a, err := ParseAddress(strings.ReplaceAll(stock, "\n", "\r\n"))
		if err != nil || a.JID != "jane.doe@example.com" || a.Kind != AddressUnknown {
			t.Fatalf("got %+v, err %v", a, err)
		}
	})

	t.Run("folded IMPP line", func(t *testing.T) {
		t.Parallel()
		in := "BEGIN:VCARD\r\nVERSION:4.0\r\nIMPP;PREF=1:xmpp:jane.doe@exa\r\n mple.com\r\nEND:VCARD"
		a, err := ParseAddress(in)
		if err != nil || a.JID != "jane.doe@example.com" {
			t.Fatalf("got %+v, err %v", a, err)
		}
	})

	t.Run("LF-only fold", func(t *testing.T) {
		t.Parallel()
		in := "BEGIN:VCARD\nIMPP:xmpp:jane@exa\n mple.com\nEND:VCARD"
		a, err := ParseAddress(in)
		if err != nil || a.JID != "jane@example.com" {
			t.Fatalf("got %+v, err %v", a, err)
		}
	})

	t.Run("tab fold", func(t *testing.T) {
		t.Parallel()
		in := "BEGIN:VCARD\nIMPP:xmpp:jane@exa\n\tmple.com\nEND:VCARD"
		a, err := ParseAddress(in)
		if err != nil || a.JID != "jane@example.com" {
			t.Fatalf("got %+v, err %v", a, err)
		}
	})

	t.Run("lowercase names", func(t *testing.T) {
		t.Parallel()
		in := "begin:vcard\nVERSION:4.0\nimpp:xmpp:jane.doe@example.com\nend:vcard"
		a, err := ParseAddress(in)
		if err != nil || a.JID != "jane.doe@example.com" {
			t.Fatalf("got %+v, err %v", a, err)
		}
	})

	t.Run("property group", func(t *testing.T) {
		t.Parallel()
		in := "BEGIN:VCARD\nVERSION:4.0\nitem1.IMPP;X-SERVICE-TYPE=Jabber:xmpp:jane@example.com\nEND:VCARD"
		a, err := ParseAddress(in)
		if err != nil || a.JID != "jane@example.com" {
			t.Fatalf("got %+v, err %v", a, err)
		}
	})

	t.Run("non-xmpp IMPP before the xmpp one", func(t *testing.T) {
		t.Parallel()
		in := "BEGIN:VCARD\nVERSION:4.0\nIMPP:sip:jane@example.com\nIMPP:xmpp:jane@example.com\nEND:VCARD"
		a, err := ParseAddress(in)
		if err != nil || a.JID != "jane@example.com" {
			t.Fatalf("got %+v, err %v", a, err)
		}
	})

	t.Run("join with password", func(t *testing.T) {
		t.Parallel()
		in := "BEGIN:VCARD\nVERSION:4.0\nIMPP:xmpp:room@conference.example.com?join;password=x\nEND:VCARD"
		a, err := ParseAddress(in)
		if err != nil || a.JID != "room@conference.example.com" || a.Action != ActionJoin || a.Password != "x" {
			t.Fatalf("got %+v, err %v", a, err)
		}
	})

	t.Run("omemo key", func(t *testing.T) {
		t.Parallel()
		fpHex := strings.Repeat("a1", 32)
		fp := testFP(t, fpHex)
		in := "BEGIN:VCARD\nVERSION:4.0\nIMPP:xmpp:jane@example.com?omemo-sid-7=" + fpHex + "\nEND:VCARD"
		a, err := ParseAddress(in)
		want := []AddressKey{{Device: 7, Fingerprint: fp}}
		if err != nil || a.JID != "jane@example.com" || len(a.OMEMO) != 1 || a.OMEMO[0] != want[0] {
			t.Fatalf("got %+v, err %v", a, err)
		}
	})
}

func TestAddress_ParseVCardInvalid(t *testing.T) {
	t.Parallel()
	ins := []string{

		"BEGIN:VCARD\nVERSION:4.0\nFN:Jane Doe\nN:Doe;Jane;;;\nEND:VCARD",

		"BEGIN:VCARD\nVERSION:4.0\nIMPP:xmpp:?message;body=Hi\nEND:VCARD",

		"BEGIN:VCARD\nVERSION:4.0\nIMPP:xmpp:te'st@example.com\nIMPP:xmpp:jane@example.com\nEND:VCARD",

		"BEGIN:VCARD\nVERSION:4.0\nIMPP:xmpp:jane@example.com\n",
		"hello\nworld",
		"BEGIN:VCARD\nEND:VCARD",
	}
	for _, in := range ins {
		if _, err := ParseAddress(in); !errors.Is(err, ErrInvalidArgument) {
			t.Fatalf("ParseAddress(%q): err = %v, want ErrInvalidArgument", in, err)
		}
	}
}

func TestAddress_ParseScanText(t *testing.T) {
	t.Parallel()
	ins := []string{
		"Just some words",
		"xmpp:test@example.com what's up?",
		"Hello xmpp:test@example.com",
	}
	for _, in := range ins {
		if _, err := ParseAddress(in); !errors.Is(err, ErrInvalidArgument) {
			t.Fatalf("ParseAddress(%q): err = %v, want ErrInvalidArgument", in, err)
		}
	}
}

func TestAddress_ParseInvitePage(t *testing.T) {
	t.Parallel()
	valid := []string{
		"https://invite.example.com/abc?x=1",
		"https://example.com/i/test@example.com",
		"https://chat.example.co.uk/i/TOKEN123",
		"https://bücher.de/x",
		"https://x.onion/i/t",
		"https://example.com:8443/x",
		" HTTPS://Invite.Example.COM/x ",
	}
	for _, in := range valid {
		_, err := ParseAddress(in)
		if !errors.Is(err, ErrInvitePage) {
			t.Fatalf("ParseAddress(%q): err = %v, want ErrInvitePage", in, err)
		}
		if errors.Is(err, ErrInvalidArgument) {
			t.Fatalf("ParseAddress(%q): err = %v, also wraps ErrInvalidArgument", in, err)
		}
	}
	if s := mustErr(t, "https://chat.example.co.uk/i/TOKEN123").Error(); strings.Contains(s, "TOKEN123") {
		t.Fatalf("error text holds the token: %s", s)
	}

	invalid := []string{
		"https://example.com/#frag",
		"https://example.com/x#",
		"https://127.0.0.1/x",
		"https://[::1]/x",
		"https://localhost/x",
		"https://foo.localhost/x",
		"https://box.lan/x",
		"https://com/x",
		"https://co.uk/x",
		"https://user@example.com/x",
		"https://example.com./x",

		"https://home.arpa/x",
		"https://router.home.arpa/x",
		"https://in-addr.arpa/x",
		"https://1.168.192.in-addr.arpa/x",
		"https://ip6.arpa/x",
	}
	for _, in := range invalid {
		_, err := ParseAddress(in)
		if !errors.Is(err, ErrInvalidArgument) {
			t.Fatalf("ParseAddress(%q): err = %v, want ErrInvalidArgument", in, err)
		}
	}
}

func mustErr(t *testing.T, in string) error {
	t.Helper()
	_, err := ParseAddress(in)
	if err == nil {
		t.Fatalf("ParseAddress(%q): no error", in)
	}
	return err
}
