// SPDX-License-Identifier: AGPL-3.0-only

package bisat

import (
	"bytes"
	"context"
	"crypto/sha1"
	"encoding/base64"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/confund0/siproxygo-lib/internal/xmpp/jid"
)

func TestXEP0153_4_5_FetchVCardPhoto(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	j, err := jid.Parse("bob@example.net")
	if err != nil {
		t.Fatal(err)
	}

	img := testImage(string(bytes.Repeat([]byte{0, 1, 2, 3, 4}, 4096)))
	imgSum := sha1.Sum(img)
	imgHash := hex.EncodeToString(imgSum[:])
	imgB64 := base64.StdEncoding.EncodeToString(img)
	split := imgB64[:len(imgB64)/2] + "\r\n" + imgB64[len(imgB64)/2:]

	mismatch := base64.StdEncoding.EncodeToString(testImage("other-bytes"))
	overCap := base64.StdEncoding.EncodeToString(make([]byte, MaxAvatarBytes+1))

	svg := []byte(`<svg xmlns="http://www.w3.org/2000/svg"></svg>`)
	svgSum := sha1.Sum(svg)
	svgHash := hex.EncodeToString(svgSum[:])
	svgB64 := base64.StdEncoding.EncodeToString(svg)

	for _, tc := range []struct {
		name, photo, hash string
		want              []byte
	}{
		{"BINVAL with line feeds, TYPE ignored", `<PHOTO><TYPE>image/gif</TYPE><BINVAL>` + split + `</BINVAL></PHOTO>`, imgHash, img},
		{"EXTVAL only", `<PHOTO><EXTVAL>https://example.net/avatar.png</EXTVAL></PHOTO>`, testAvatarHash, nil},
		{"lower case photo binval", `<photo><binval>` + imgB64 + `</binval></photo>`, imgHash, nil},
		{"hash mismatch", `<PHOTO><BINVAL>` + mismatch + `</BINVAL></PHOTO>`, testAvatarHash, nil},
		{"binval over the cap", `<PHOTO><BINVAL>` + overCap + `</BINVAL></PHOTO>`, testAvatarHash, nil},
		{"svg bytes, hash matches", `<PHOTO><BINVAL>` + svgB64 + `</BINVAL></PHOTO>`, svgHash, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			c, peer, d := servedClient(t, testConfig())
			ch := async(func() ([]byte, error) { return c.fetchVCardAvatar(ctx, j, tc.hash) })
			q := readIQ(t, d, `<vCard`)
			replyIQ(t, peer, q, "result", `<vCard xmlns="vcard-temp">`+tc.photo+`</vCard>`)
			got, err := wait(t, ch)
			if tc.want == nil {
				if !errors.Is(err, ErrBadReply) {
					t.Fatalf("got %v, want ErrBadReply", err)
				}
				return
			}
			if err != nil || !bytes.Equal(got, tc.want) {
				t.Fatalf("got %d bytes, %v; want %d bytes", len(got), err, len(tc.want))
			}
		})
	}

	t.Run("EXTVAL causes no further request", func(t *testing.T) {
		t.Parallel()
		c, peer, d := servedClient(t, testConfig())
		ch := async(func() ([]byte, error) { return c.fetchVCardAvatar(ctx, j, testAvatarHash) })
		q := readIQ(t, d, `<vCard`)
		replyIQ(t, peer, q, "result", `<vCard xmlns="vcard-temp"><PHOTO><EXTVAL>https://example.net/a.png</EXTVAL></PHOTO></vCard>`)
		if _, err := wait(t, ch); !errors.Is(err, ErrBadReply) {
			t.Fatalf("got %v, want ErrBadReply", err)
		}
		if err := peer.SetReadDeadline(time.Now().Add(100 * time.Millisecond)); err != nil {
			t.Fatal(err)
		}
		if n, err := peer.Read(make([]byte, 1)); !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("peer read %d bytes, err %v; want no further request", n, err)
		}
	})
}

func TestXEP0054_3_3_BothErrors(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	j, err := jid.Parse("bob@example.net")
	if err != nil {
		t.Fatal(err)
	}
	for _, cond := range []string{"item-not-found", "service-unavailable"} {
		t.Run(cond, func(t *testing.T) {
			t.Parallel()
			c, peer, d := servedClient(t, testConfig())
			ch := async(func() ([]byte, error) { return c.fetchVCardAvatar(ctx, j, testAvatarHash) })
			q := readIQ(t, d, `<vCard`)
			replyIQ(t, peer, q, "error", `<error type="cancel"><`+cond+` xmlns="urn:ietf:params:xml:ns:xmpp-stanzas"/></error>`)
			_, err := wait(t, ch)
			var se *StanzaError
			if !errors.As(err, &se) || se.Condition != cond {
				t.Fatalf("got %v, want *StanzaError with condition %s", err, cond)
			}
		})
	}
}

func TestXEP0153_3_2_FetchSourcePick(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	data := testImage("vcard-avatar-bytes")
	sum := sha1.Sum(data)
	hash := hex.EncodeToString(sum[:])
	b64 := base64.StdEncoding.EncodeToString(data)
	vcardPayload := `<vCard xmlns="vcard-temp"><PHOTO><BINVAL>` + b64 + `</BINVAL></PHOTO></vCard>`

	t.Run("known vcard hash", func(t *testing.T) {
		t.Parallel()
		c, peer, d := servedClient(t, testConfig())
		c.mu.Lock()
		c.avatars["bob@example.net"] = avatarState{vcard: hash}
		c.mu.Unlock()
		ch := async(func() ([]byte, error) { return c.FetchAvatar(ctx, "bob@example.net", hash) })
		q := readIQ(t, d, `<vCard`)
		replyIQ(t, peer, q, "result", vcardPayload)
		got, err := wait(t, ch)
		if err != nil || !bytes.Equal(got, data) {
			t.Fatalf("got %d bytes, %v; want %d bytes", len(got), err, len(data))
		}
	})

	t.Run("unknown hash falls back", func(t *testing.T) {
		t.Parallel()
		c, peer, d := servedClient(t, testConfig())
		ch := async(func() ([]byte, error) { return c.FetchAvatar(ctx, "bob@example.net", hash) })
		q := readIQ(t, d, `<items node="`+nsAvatarData+`">`)
		replyIQ(t, peer, q, "error", `<error type="cancel"><item-not-found xmlns="urn:ietf:params:xml:ns:xmpp-stanzas"/></error>`)
		q2 := readIQ(t, d, `<vCard`)
		replyIQ(t, peer, q2, "result", vcardPayload)
		got, err := wait(t, ch)
		if err != nil || !bytes.Equal(got, data) {
			t.Fatalf("got %d bytes, %v; want %d bytes", len(got), err, len(data))
		}
	})
}

func vcardTokens(t *testing.T, s string, skipPhoto bool) []string {
	t.Helper()
	d := xml.NewDecoder(strings.NewReader(s))
	var out []string
	depth := 0
	skipAt := -1
	for {
		tok, err := d.Token()
		if err != nil {
			break
		}
		switch tk := tok.(type) {
		case xml.StartElement:
			depth++
			if skipPhoto && skipAt < 0 && depth == 2 && tk.Name.Space == nsVCard && tk.Name.Local == "PHOTO" {
				skipAt = depth
			}
			if skipAt >= 0 {
				continue
			}
			var attrs []string
			for _, a := range tk.Attr {
				if a.Name.Space == "xmlns" || a.Name.Local == "xmlns" {
					continue
				}
				attrs = append(attrs, a.Name.Space+"|"+a.Name.Local+"="+a.Value)
			}
			out = append(out, "S"+tk.Name.Space+"|"+tk.Name.Local+" "+strings.Join(attrs, ","))
		case xml.EndElement:
			if skipAt >= 0 {
				if depth == skipAt {
					skipAt = -1
				}
				depth--
				continue
			}
			depth--
			out = append(out, "E")
		case xml.CharData:
			if skipAt >= 0 {
				continue
			}
			out = append(out, "C"+string(tk))
		}
	}
	return out
}

func TestXEP0153_4_5_DeletePhoto(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	c, peer, d := servedClient(t, testConfig())
	ch := async(func() (struct{}, error) { return struct{}{}, c.editVCardPhoto(ctx, "delete avatar", jid.JID{}, nil) })

	q := readIQ(t, d, "<vCard")
	if q.Type != "get" {
		t.Fatalf("got type %q, want get", q.Type)
	}
	reply := `<vCard xmlns="vcard-temp"><FN>Bob</FN>` +
		`<PHOTO><TYPE>image/png</TYPE><BINVAL>Zm9v</BINVAL></PHOTO>` +
		`<NICKNAME>bobby</NICKNAME><a:foo xmlns:a="urn:example:a"><a:bar>1</a:bar></a:foo></vCard>`
	replyIQ(t, peer, q, "result", reply)

	q = readIQ(t, d, "<vCard")
	if q.Type != "set" {
		t.Fatalf("got type %q, want set", q.Type)
	}
	want, got := vcardTokens(t, reply, true), vcardTokens(t, q.Inner, false)
	if !slices.Equal(want, got) {
		t.Fatalf("set tokens %v, want %v (reply %s minus PHOTO)", got, want, reply)
	}
	replyIQ(t, peer, q, "result", "")
	if _, err := wait(t, ch); err != nil {
		t.Fatal(err)
	}
}

func TestXEP0153_4_5_DeletePhotoForeignOnly(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	c, peer, d := servedClient(t, testConfig())
	ch := async(func() (struct{}, error) { return struct{}{}, c.editVCardPhoto(ctx, "delete avatar", jid.JID{}, nil) })
	replyIQ(t, peer, readIQ(t, d, "<vCard"), "result",
		`<vCard xmlns="vcard-temp"><FN>Bob</FN><f:PHOTO xmlns:f="urn:foreign">x</f:PHOTO></vCard>`)
	if _, err := wait(t, ch); err != nil {
		t.Fatal(err)
	}
	if err := peer.SetReadDeadline(time.Now().Add(100 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if n, err := peer.Read(make([]byte, 1)); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("peer read %d bytes, err %v; want no further request", n, err)
	}
}

func TestXEP0153_4_5_DeletePhotoNestedKept(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	c, peer, d := servedClient(t, testConfig())
	ch := async(func() (struct{}, error) { return struct{}{}, c.editVCardPhoto(ctx, "delete avatar", jid.JID{}, nil) })
	q := readIQ(t, d, "<vCard")
	reply := `<vCard xmlns="vcard-temp"><FN>Bob</FN><PHOTO><BINVAL>Zm9v</BINVAL></PHOTO>` +
		`<a:foo xmlns:a="urn:example:a"><PHOTO>keepme</PHOTO></a:foo></vCard>`
	replyIQ(t, peer, q, "result", reply)

	q = readIQ(t, d, "<vCard")
	if q.Type != "set" {
		t.Fatalf("got type %q, want set", q.Type)
	}
	want, got := vcardTokens(t, reply, true), vcardTokens(t, q.Inner, false)
	if !slices.Equal(want, got) {
		t.Fatalf("set tokens %v, want %v (reply %s minus the direct-child PHOTO)", got, want, reply)
	}
	replyIQ(t, peer, q, "result", "")
	if _, err := wait(t, ch); err != nil {
		t.Fatal(err)
	}
}

func TestXEP0153_4_5_DeletePhotoNoVCard(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	c, peer, d := servedClient(t, testConfig())
	ch := async(func() (struct{}, error) { return struct{}{}, c.editVCardPhoto(ctx, "delete avatar", jid.JID{}, nil) })
	replyIQ(t, peer, readIQ(t, d, "<vCard"), "error", itemNotFound)
	if _, err := wait(t, ch); err != nil {
		t.Fatal(err)
	}
	if err := peer.SetReadDeadline(time.Now().Add(100 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if n, err := peer.Read(make([]byte, 1)); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("peer read %d bytes, err %v; want no further request", n, err)
	}
}

func TestXEP0153_4_5_DeletePhotoNoPhoto(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	c, peer, d := servedClient(t, testConfig())
	ch := async(func() (struct{}, error) { return struct{}{}, c.editVCardPhoto(ctx, "delete avatar", jid.JID{}, nil) })
	replyIQ(t, peer, readIQ(t, d, "<vCard"), "result", `<vCard xmlns="vcard-temp"><FN>Bob</FN></vCard>`)
	if _, err := wait(t, ch); err != nil {
		t.Fatal(err)
	}
	if err := peer.SetReadDeadline(time.Now().Add(100 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if n, err := peer.Read(make([]byte, 1)); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("peer read %d bytes, err %v; want no further request", n, err)
	}
}

func TestXEP0153_4_5_DeletePhotoLeadingSpace(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	c, peer, d := servedClient(t, testConfig())
	ch := async(func() (struct{}, error) { return struct{}{}, c.editVCardPhoto(ctx, "delete avatar", jid.JID{}, nil) })
	replyIQ(t, peer, readIQ(t, d, "<vCard"), "result",
		"\n  <vCard xmlns=\"vcard-temp\"><FN>Bob</FN><PHOTO><BINVAL>Zm9v</BINVAL></PHOTO></vCard>\n")

	q := readIQ(t, d, "<vCard")
	if q.Type != "set" {
		t.Fatalf("got type %q, want set", q.Type)
	}
	want := `<vCard xmlns="vcard-temp"><FN>Bob</FN></vCard>`
	if !slices.Equal(vcardTokens(t, want, false), vcardTokens(t, q.Inner, false)) {
		t.Fatalf("set %s, want %s (FN kept, PHOTO dropped)", q.Inner, want)
	}
	replyIQ(t, peer, q, "result", "")
	if _, err := wait(t, ch); err != nil {
		t.Fatal(err)
	}
}

func TestXEP0153_4_5_DeletePhotoEmptyResult(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	c, peer, d := servedClient(t, testConfig())
	ch := async(func() (struct{}, error) { return struct{}{}, c.editVCardPhoto(ctx, "delete avatar", jid.JID{}, nil) })
	replyIQ(t, peer, readIQ(t, d, "<vCard"), "result", "")
	if _, err := wait(t, ch); err != nil {
		t.Fatal(err)
	}
	if err := peer.SetReadDeadline(time.Now().Add(100 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if n, err := peer.Read(make([]byte, 1)); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("peer read %d bytes, err %v; want no further request", n, err)
	}
}

func TestXEP0153_4_5_DeletePhotoSetErrorReturned(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	c, peer, d := servedClient(t, testConfig())
	ch := async(func() (struct{}, error) { return struct{}{}, c.DeleteAvatar(ctx) })
	replyIQ(t, peer, readIQ(t, d, "disco#info"), "result", ownDisco())
	replyIQ(t, peer, readIQ(t, d, `<publish node="`+nsAvatarMetadata+`">`), "result", "")
	replyIQ(t, peer, readIQ(t, d, `<delete node="`+nsAvatarMetadata+`">`), "result", "")
	replyIQ(t, peer, readIQ(t, d, `<delete node="`+nsAvatarData+`">`), "result", "")
	replyIQ(t, peer, readIQ(t, d, "<vCard"), "result", `<vCard xmlns="vcard-temp"><PHOTO><BINVAL>Zm9v</BINVAL></PHOTO></vCard>`)
	replyIQ(t, peer, readIQ(t, d, "<vCard"), "error", `<error type="cancel"><not-allowed xmlns="urn:ietf:params:xml:ns:xmpp-stanzas"/></error>`)
	_, err := wait(t, ch)
	var se *StanzaError
	if !errors.As(err, &se) || se.Condition != "not-allowed" {
		t.Fatalf("got %v, want *StanzaError not-allowed", err)
	}
}

func TestXEP0486_5_1_PhotoCountCapped(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	j, err := jid.Parse("bob@example.net")
	if err != nil {
		t.Fatal(err)
	}
	img := testImage("sixth-photo")
	sum := sha1.Sum(img)
	hash := hex.EncodeToString(sum[:])

	var photos strings.Builder
	for i := 0; i < 10; i++ {
		tag := img
		if i != 5 {
			tag = testImage("photo-" + strconv.Itoa(i))
		}
		photos.WriteString(`<PHOTO><BINVAL>` + base64.StdEncoding.EncodeToString(tag) + `</BINVAL></PHOTO>`)
	}

	c, peer, d := servedClient(t, testConfig())
	ch := async(func() ([]byte, error) { return c.fetchVCardAvatar(ctx, j, hash) })
	q := readIQ(t, d, `<vCard`)
	replyIQ(t, peer, q, "result", `<vCard xmlns="vcard-temp">`+photos.String()+`</vCard>`)
	if _, err := wait(t, ch); !errors.Is(err, ErrBadReply) {
		t.Fatalf("got %v, want ErrBadReply", err)
	}
}
