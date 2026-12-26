// SPDX-License-Identifier: AGPL-3.0-only

package bisat

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha1"
	"encoding/base64"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"io"
	"log/slog"
	"os"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

const testAvatarHash = "deadbeefdeadbeefdeadbeefdeadbeefdeadbeef"

func TestXEP0084_3_PublishNeedsPEP(t *testing.T) {
	t.Parallel()
	c, peer, d := servedClient(t, testConfig())
	ch := async(func() (string, error) {
		return c.PublishAvatar(context.Background(), AvatarImage{Data: []byte("x"), Type: "image/png"}, false)
	})
	q := readIQ(t, d, "disco#info")
	replyIQ(t, peer, q, "result", `<query xmlns="http://jabber.org/protocol/disco#info"><identity category="account" type="registered"/></query>`)
	if _, err := wait(t, ch); !errors.Is(err, ErrNotSupported) {
		t.Fatalf("got %v, want ErrNotSupported", err)
	}
}

func TestXEP0084_3_1_DataBeforeMetadata(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		open bool
		am   string
	}{{false, "presence"}, {true, "open"}} {
		data := []byte("fake-image-bytes-" + tc.am)
		sum := sha1.Sum(data)
		hash := hex.EncodeToString(sum[:])
		c, peer, d := servedClient(t, testConfig())
		ch := async(func() (string, error) {
			return c.PublishAvatar(context.Background(), AvatarImage{Data: data, Type: "image/png", Height: 64}, tc.open)
		})
		replyIQ(t, peer, readIQ(t, d, "disco#info"), "result", ownDisco(nsPublishOptions))

		q := readIQ(t, d, `<publish node="`+nsAvatarData+`">`)
		wantData := `<item id="` + hash + `"><data xmlns="` + nsAvatarData + `">` + base64.StdEncoding.EncodeToString(data) + `</data></item>`
		if !strings.Contains(q.Inner, wantData) {
			t.Fatalf("data publish %s, want %s", q.Inner, wantData)
		}
		if !strings.Contains(q.Inner, `<value>`+tc.am+`</value>`) {
			t.Fatalf("data publish %s, want access_model %s", q.Inner, tc.am)
		}
		replyIQ(t, peer, q, "result", "")

		q2 := readIQ(t, d, `<publish node="`+nsAvatarMetadata+`">`)
		if !strings.Contains(q2.Inner, `<item id="`+hash+`">`) {
			t.Fatalf("metadata item id missing: %s", q2.Inner)
		}
		wantInfo := `bytes="` + strconv.Itoa(len(data)) + `" id="` + hash + `" type="image/png" height="64"`
		if !strings.Contains(q2.Inner, wantInfo) {
			t.Fatalf("metadata info %s, want %s", q2.Inner, wantInfo)
		}
		if strings.Contains(q2.Inner, `width=`) {
			t.Fatalf("metadata info %s, want no width attr", q2.Inner)
		}
		if !strings.Contains(q2.Inner, `<value>`+tc.am+`</value>`) {
			t.Fatalf("metadata publish %s, want access_model %s", q2.Inner, tc.am)
		}
		replyIQ(t, peer, q2, "result", "")

		got, err := wait(t, ch)
		if err != nil || got != hash {
			t.Fatalf("got %q, %v; want %q", got, err, hash)
		}
	}
}

func TestXEP0084_3_1_DataErrorNoMetadata(t *testing.T) {
	t.Parallel()
	c, peer, d := servedClient(t, testConfig())
	ch := async(func() (string, error) {
		return c.PublishAvatar(context.Background(), AvatarImage{Data: []byte("x"), Type: "image/png"}, false)
	})
	replyIQ(t, peer, readIQ(t, d, "disco#info"), "result", ownDisco(nsPublishOptions))
	q := readIQ(t, d, `<publish node="`+nsAvatarData+`">`)
	replyIQ(t, peer, q, "error", `<error type="cancel"><forbidden xmlns="urn:ietf:params:xml:ns:xmpp-stanzas"/></error>`)

	if _, err := wait(t, ch); err == nil {
		t.Fatal("got nil, want an error")
	}
}

func TestXEP0084_4_2_1_BadTypeRefused(t *testing.T) {
	t.Parallel()
	c, _, _ := servedClient(t, testConfig())
	for _, img := range []AvatarImage{
		{Data: []byte("x"), Type: "text/plain"},
		{Data: []byte("x"), Type: ""},
		{Data: nil, Type: "image/png"},
	} {

		ch := async(func() (string, error) { return c.PublishAvatar(context.Background(), img, false) })
		if _, err := wait(t, ch); !errors.Is(err, ErrInvalidArgument) {
			t.Errorf("%+v: got %v, want ErrInvalidArgument", img, err)
		}
	}
}

func TestXEP0084_4_2_1_PublishInvalidRefused(t *testing.T) {
	t.Parallel()
	c, _, _ := servedClient(t, testConfig())
	for name, img := range map[string]AvatarImage{
		"negative width":  {Data: []byte("x"), Type: "image/png", Width: -1},
		"negative height": {Data: []byte("x"), Type: "image/png", Height: -1},
		"over cap":        {Data: make([]byte, MaxAvatarBytes+1), Type: "image/png"},
		"svg":             {Data: []byte("x"), Type: "image/svg+xml"},
	} {

		ch := async(func() (string, error) { return c.PublishAvatar(context.Background(), img, false) })
		if _, err := wait(t, ch); !errors.Is(err, ErrInvalidArgument) {
			t.Errorf("%s: got %v, want ErrInvalidArgument", name, err)
		}
	}
}

func TestXEP0084_3_4_EventNoFetch(t *testing.T) {
	t.Parallel()
	ch := make(chan Event, 4)
	cfg := testConfig()
	cfg.OnEvent = func(e Event) { ch <- e }
	_, peer, _ := servedClient(t, cfg)
	meta := `<metadata xmlns="` + nsAvatarMetadata + `"><info bytes="1" id="` + testAvatarHash + `" type="image/png"/></metadata>`
	if _, err := io.WriteString(peer, pepMsg("bob@example.net", `<items node="`+nsAvatarMetadata+`"><item id="`+testAvatarHash+`">`+meta+`</item></items>`)); err != nil {
		t.Fatal(err)
	}
	want := AvatarChanged{JID: "bob@example.net", Hash: testAvatarHash, Type: "image/png", Source: "pep"}
	if got := waitEvent(t, ch); !reflect.DeepEqual(got, want) {
		t.Fatalf("got %#v, want %#v", got, want)
	}

	if err := peer.SetReadDeadline(time.Now().Add(100 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if n, err := peer.Read(make([]byte, 1)); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("peer read %d bytes, err %v; want no fetch IQ", n, err)
	}
}

func TestXEP0084_3_4_FetchAvatar(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	data := testImage("avatar-bytes")
	sum := sha1.Sum(data)
	hash := hex.EncodeToString(sum[:])
	c, peer, d := servedClient(t, testConfig())
	ch := async(func() ([]byte, error) { return c.FetchAvatar(ctx, "bob@example.net", hash) })
	q := readIQ(t, d, `<items node="`+nsAvatarData+`"><item id="`+hash+`">`)
	if q.To != "bob@example.net" {
		t.Errorf("fetch went to %q, want bob@example.net", q.To)
	}
	replyIQ(t, peer, q, "result", `<pubsub xmlns="http://jabber.org/protocol/pubsub"><items node="`+nsAvatarData+`">`+
		`<item id="`+hash+`"><data xmlns="`+nsAvatarData+`">`+base64.StdEncoding.EncodeToString(data)+`</data></item></items></pubsub>`)
	got, err := wait(t, ch)
	if err != nil || !bytes.Equal(got, data) {
		t.Fatalf("got %q, %v; want %q", got, err, data)
	}
}

func TestXEP0084_3_4_FetchHashMismatch(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	sum := sha1.Sum([]byte("want"))
	hash := hex.EncodeToString(sum[:])
	c, peer, d := servedClient(t, testConfig())

	c.mu.Lock()
	c.avatars["bob@example.net"] = avatarState{pep: hash}
	c.mu.Unlock()

	ch := async(func() ([]byte, error) { return c.FetchAvatar(ctx, "bob@example.net", hash) })
	q := readIQ(t, d, `<items node="`+nsAvatarData+`">`)
	replyIQ(t, peer, q, "result", `<pubsub xmlns="http://jabber.org/protocol/pubsub"><items node="`+nsAvatarData+`">`+
		`<item id="`+hash+`"><data xmlns="`+nsAvatarData+`">`+base64.StdEncoding.EncodeToString(testImage("other"))+`</data></item></items></pubsub>`)
	if _, err := wait(t, ch); !errors.Is(err, ErrBadReply) {
		t.Fatalf("mismatch: got %v, want ErrBadReply", err)
	}

	ch = async(func() ([]byte, error) { return c.FetchAvatar(ctx, "bob@example.net", hash) })
	q = readIQ(t, d, `<items node="`+nsAvatarData+`">`)
	replyIQ(t, peer, q, "result", `<pubsub xmlns="http://jabber.org/protocol/pubsub"><items node="`+nsAvatarData+`"></items></pubsub>`)
	if _, err := wait(t, ch); !errors.Is(err, ErrBadReply) {
		t.Fatalf("no item: got %v, want ErrBadReply", err)
	}

	if _, err := c.FetchAvatar(ctx, "bob@example.net/phone", hash); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("full jid: got %v, want ErrInvalidArgument", err)
	}
	if _, err := c.FetchAvatar(ctx, "bob@example.net", ""); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("no hash: got %v, want ErrInvalidArgument", err)
	}
}

func TestXEP0084_4_1_LineFeedsAccepted(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	data := testImage("line-feed-bytes")
	sum := sha1.Sum(data)
	hash := hex.EncodeToString(sum[:])
	b64 := base64.StdEncoding.EncodeToString(data)
	for _, sep := range []string{"\n", "\r\n", "\n\t"} {
		split := b64[:len(b64)/2] + sep + b64[len(b64)/2:]
		c, peer, d := servedClient(t, testConfig())
		ch := async(func() ([]byte, error) { return c.FetchAvatar(ctx, "bob@example.net", hash) })
		q := readIQ(t, d, `<items node="`+nsAvatarData+`">`)
		replyIQ(t, peer, q, "result", `<pubsub xmlns="http://jabber.org/protocol/pubsub"><items node="`+nsAvatarData+`">`+
			`<item id="`+hash+`"><data xmlns="`+nsAvatarData+`">`+split+`</data></item></items></pubsub>`)
		got, err := wait(t, ch)
		if err != nil || !bytes.Equal(got, data) {
			t.Fatalf("sep %q: got %q, %v; want %q", sep, got, err, data)
		}
	}
}

func TestXEP0084_4_1_HostileFetchRefused(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	for _, tc := range []struct{ name, payload, reason string }{
		{"not a data element", `<foo xmlns="` + nsAvatarData + `"/>`, "bad_data_xml"},
		{"bad base64", `<data xmlns="` + nsAvatarData + `">!!!not-base64!!!</data>`, "bad_base64"},
		{"oversized text", `<data xmlns="` + nsAvatarData + `">` +
			strings.Repeat("A", base64.StdEncoding.EncodedLen(MaxAvatarBytes)*2+1) + `</data>`, "text_too_large"},
		{"decoded over cap", `<data xmlns="` + nsAvatarData + `">` +
			base64.StdEncoding.EncodeToString(make([]byte, MaxAvatarBytes+1)) + `</data>`, "data_too_large"},
		{"hash mismatch", `<data xmlns="` + nsAvatarData + `">` +
			base64.StdEncoding.EncodeToString(testImage("other")) + `</data>`, "hash_mismatch"},
	} {
		var buf logBuf
		cfg := testConfig()
		cfg.Logger = slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))
		c, peer, d := servedClient(t, cfg)

		c.mu.Lock()
		c.avatars["bob@example.net"] = avatarState{pep: testAvatarHash}
		c.mu.Unlock()
		ch := async(func() ([]byte, error) { return c.FetchAvatar(ctx, "bob@example.net", testAvatarHash) })
		q := readIQ(t, d, `<items node="`+nsAvatarData+`">`)
		replyIQ(t, peer, q, "result", `<pubsub xmlns="http://jabber.org/protocol/pubsub"><items node="`+nsAvatarData+`">`+
			`<item id="`+testAvatarHash+`">`+tc.payload+`</item></items></pubsub>`)
		if _, err := wait(t, ch); !errors.Is(err, ErrBadReply) {
			t.Errorf("%s: got %v, want ErrBadReply", tc.name, err)
		}
		if !strings.Contains(buf.String(), "reason="+tc.reason) {
			t.Errorf("%s: log %q, want reason=%s", tc.name, buf.String(), tc.reason)
		}
	}

	c, peer, _ := servedClient(t, testConfig())
	ch := async(func() ([]byte, error) { return c.FetchAvatar(ctx, "bob@example.net", "not-a-hash") })
	if _, err := wait(t, ch); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("bad hash argument: got %v, want ErrInvalidArgument", err)
	}
	if err := peer.SetReadDeadline(time.Now().Add(100 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if n, err := peer.Read(make([]byte, 1)); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("peer read %d bytes, err %v; want no IQ", n, err)
	}
}

func TestXEP0084_4_2_EmptyMetadataNoAvatar(t *testing.T) {
	t.Parallel()
	c, ch := handlerClient(t)
	feed(t, c, pepMsg("bob@example.net", `<items node="`+nsAvatarMetadata+`"><item id="x"><metadata xmlns="`+nsAvatarMetadata+`"/></item></items>`))
	want := AvatarChanged{JID: "bob@example.net", Source: "pep"}
	if got := waitEvent(t, ch); !reflect.DeepEqual(got, want) {
		t.Fatalf("got %#v, want %#v", got, want)
	}
}

func TestXEP0084_4_2_1_InfoPicked(t *testing.T) {
	t.Parallel()
	c, ch := handlerClient(t)
	meta := `<metadata xmlns="` + nsAvatarMetadata + `">` +
		`<info bytes="1" id="other" type="image/jpeg"/>` +
		`<info bytes="1" id="` + testAvatarHash + `" type="image/png"/>` +
		`<info bytes="1" id="` + testAvatarHash + `" type="image/gif" url="https://example.net/a.gif"/>` +
		`</metadata>`
	feed(t, c, pepMsg("bob@example.net", `<items node="`+nsAvatarMetadata+`"><item id="`+testAvatarHash+`">`+meta+`</item></items>`))
	want := AvatarChanged{JID: "bob@example.net", Hash: testAvatarHash, Type: "image/png", Source: "pep"}
	if got := waitEvent(t, ch); !reflect.DeepEqual(got, want) {
		t.Fatalf("got %#v, want %#v", got, want)
	}

	var buf logBuf
	cfg := testConfig()
	cfg.Logger = slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	ch2 := make(chan Event, 4)
	cfg.OnEvent = func(e Event) { ch2 <- e }
	c2, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	meta2 := `<metadata xmlns="` + nsAvatarMetadata + `"><info bytes="1" id="` + testAvatarHash + `" type="image/png" url="https://example.net/a.png"/></metadata>`
	feed(t, c2, pepMsg("bob@example.net", `<items node="`+nsAvatarMetadata+`"><item id="`+testAvatarHash+`">`+meta2+`</item></items>`))
	noEvent(t, ch2)
	if !strings.Contains(buf.String(), "reason=no_inband_info") {
		t.Fatalf("log %q, want reason=no_inband_info", buf.String())
	}
}

func TestXEP0084_4_2_1_HostilePushDropped(t *testing.T) {
	t.Parallel()
	c, _ := handlerClient(t)
	longType := "image/" + strings.Repeat("a", 94)
	for _, tc := range []struct{ name, id, meta string }{
		{"path item id", "../../x",
			`<metadata xmlns="` + nsAvatarMetadata + `"><info bytes="1" id="../../x" type="image/png"/></metadata>`},
		{"39 hex", strings.Repeat("a", 39),
			`<metadata xmlns="` + nsAvatarMetadata + `"><info bytes="1" id="` + strings.Repeat("a", 39) + `" type="image/png"/></metadata>`},
		{"uppercase hex", strings.ToUpper(testAvatarHash),
			`<metadata xmlns="` + nsAvatarMetadata + `"><info bytes="1" id="` + strings.ToUpper(testAvatarHash) + `" type="image/png"/></metadata>`},
		{"empty id", "",
			`<metadata xmlns="` + nsAvatarMetadata + `"><info bytes="1" id="" type="image/png"/></metadata>`},
		{"info id mismatch", testAvatarHash,
			`<metadata xmlns="` + nsAvatarMetadata + `"><info bytes="1" id="0000000000000000000000000000000000000f" type="image/png"/></metadata>`},
		{"svg type", testAvatarHash,
			`<metadata xmlns="` + nsAvatarMetadata + `"><info bytes="1" id="` + testAvatarHash + `" type="image/svg+xml"/></metadata>`},
		{"compressed svg type", testAvatarHash,
			`<metadata xmlns="` + nsAvatarMetadata + `"><info bytes="1" id="` + testAvatarHash + `" type="image/svg+xml-compressed"/></metadata>`},
		{"html type", testAvatarHash,
			`<metadata xmlns="` + nsAvatarMetadata + `"><info bytes="1" id="` + testAvatarHash + `" type="text/html"/></metadata>`},
		{"newline in type", testAvatarHash,
			`<metadata xmlns="` + nsAvatarMetadata + `"><info bytes="1" id="` + testAvatarHash + `" type="image/png&#10;"/></metadata>`},
		{"100-char type", testAvatarHash,
			`<metadata xmlns="` + nsAvatarMetadata + `"><info bytes="1" id="` + testAvatarHash + `" type="` + longType + `"/></metadata>`},
		{"video type", testAvatarHash,
			`<metadata xmlns="` + nsAvatarMetadata + `"><info bytes="1" id="` + testAvatarHash + `" type="video/mp4"/></metadata>`},
		{"broken xml", testAvatarHash, `<metadata xmlns="` + nsAvatarMetadata + `"><info id="x"`},
		{"wrong root", testAvatarHash, `<foo xmlns="` + nsAvatarMetadata + `"/>`},
		{"wrong namespace", testAvatarHash,
			`<metadata xmlns="urn:example:other"><info bytes="1" id="` + testAvatarHash + `" type="image/png"/></metadata>`},
	} {
		if _, ok := c.avatarFromItems(pepEvent{From: "bob@example.net", Items: []pepItem{{ID: tc.id, Payload: tc.meta}}}); ok {
			t.Errorf("%s: got an event, want none", tc.name)
		}
	}
}

func TestXEP0084_3_5_NoAvatarEvents(t *testing.T) {
	t.Parallel()
	c, ch := handlerClient(t)
	want := AvatarChanged{JID: "bob@example.net", Source: "pep"}
	feed(t, c, pepMsg("bob@example.net", `<items node="`+nsAvatarMetadata+`"><retract id="h"/></items>`))
	if got := waitEvent(t, ch); !reflect.DeepEqual(got, want) {
		t.Fatalf("retract: got %#v, want %#v", got, want)
	}
	for _, s := range []string{`<purge node="` + nsAvatarMetadata + `"/>`, `<delete node="` + nsAvatarMetadata + `"/>`} {
		feed(t, c, pepMsg("bob@example.net", s))
		if got := waitEvent(t, ch); !reflect.DeepEqual(got, want) {
			t.Fatalf("%s: got %#v, want %#v", s, got, want)
		}
	}
}

func TestXEP0084_3_5_DeleteAvatar(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	c, peer, d := servedClient(t, testConfig())
	ch := async(func() (struct{}, error) { return struct{}{}, c.DeleteAvatar(ctx) })
	replyIQ(t, peer, readIQ(t, d, "disco#info"), "result", ownDisco())

	q := readIQ(t, d, `<publish node="`+nsAvatarMetadata+`">`)
	var p struct {
		Item struct {
			ID    string `xml:"id,attr"`
			Inner string `xml:",innerxml"`
		} `xml:"publish>item"`
	}
	if err := xml.Unmarshal([]byte(q.Inner), &p); err != nil {
		t.Fatal(err)
	}
	if p.Item.ID != "" || strings.Contains(p.Item.Inner, "<info") {
		t.Fatalf("got item %+v, want an empty metadata with no id", p.Item)
	}
	replyIQ(t, peer, q, "result", "")

	q = readIQ(t, d, `<delete node="`+nsAvatarMetadata+`">`)
	replyIQ(t, peer, q, "error", `<error type="cancel"><item-not-found xmlns="urn:ietf:params:xml:ns:xmpp-stanzas"/></error>`)
	q = readIQ(t, d, `<delete node="`+nsAvatarData+`">`)
	replyIQ(t, peer, q, "result", "")

	q = readIQ(t, d, "<vCard")
	if q.Type != "get" {
		t.Fatalf("got type %q, want get", q.Type)
	}
	replyIQ(t, peer, q, "error", itemNotFound)
	if _, err := wait(t, ch); err != nil {
		t.Fatal(err)
	}
}

func TestXEP0084_7_2_Metadata(t *testing.T) {
	t.Parallel()
	meta := func(info string) string {
		return `<pubsub xmlns="http://jabber.org/protocol/pubsub"><items node="` + nsAvatarMetadata + `">` + info + `</items></pubsub>`
	}
	for _, tc := range []struct {
		name, jid, replyType, payload string
		want                          AvatarChanged
	}{
		{"hash", "bob@example.net", "result", meta(`<item id="` + testAvatarHash + `"><metadata xmlns="` + nsAvatarMetadata + `">` +
			`<info bytes="1" id="` + testAvatarHash + `" type="image/png"/></metadata></item>`),
			AvatarChanged{JID: "bob@example.net", Hash: testAvatarHash, Type: "image/png", Source: "pep"}},
		{"empty metadata", "alice@example.net", "result", meta(`<item id=""><metadata xmlns="` + nsAvatarMetadata + `"/></item>`),
			AvatarChanged{JID: "alice@example.net", Source: "pep"}},
		{"no node", "carol@example.net", "error", itemNotFound,
			AvatarChanged{JID: "carol@example.net", Source: "pep"}},
		{"bad hash", "dave@example.net", "result", meta(`<item id="not-a-hash"><metadata xmlns="` + nsAvatarMetadata + `">` +
			`<info bytes="1" id="not-a-hash" type="image/png"/></metadata></item>`),
			AvatarChanged{JID: "dave@example.net", Source: "pep"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			c, peer, d := servedClient(t, testConfig())
			ch := async(func() (AvatarChanged, error) { return c.AvatarMetadata(context.Background(), tc.jid) })
			q := readIQ(t, d, `<items node="`+nsAvatarMetadata+`" max_items="1">`)
			replyIQ(t, peer, q, tc.replyType, tc.payload)
			got, err := wait(t, ch)
			if err != nil || !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("got %#v, %v; want %#v", got, err, tc.want)
			}
		})
	}
}

func TestXEP0084_7_2_MetadataMaxItems(t *testing.T) {
	t.Parallel()
	c, peer, d := servedClient(t, testConfig())
	ch := async(func() (AvatarChanged, error) { return c.AvatarMetadata(context.Background(), "bob@example.net") })
	q := readIQ(t, d, `max_items="1"`)
	replyIQ(t, peer, q, "error", itemNotFound)
	if _, err := wait(t, ch); err != nil {
		t.Fatal(err)
	}
}

func TestXEP0084_6_1_NotifyMetadataOnly(t *testing.T) {
	t.Parallel()
	c, err := New(testConfig())
	if err != nil {
		t.Fatal(err)
	}
	notify := c.pepNotify()
	if !slices.Contains(notify, nsAvatarMetadata) {
		t.Errorf("pepNotify %v, want %s", notify, nsAvatarMetadata)
	}
	if slices.Contains(notify, nsAvatarData) {
		t.Errorf("pepNotify %v, want no %s", notify, nsAvatarData)
	}
}

func TestXEP0084_7_2_OwnAvatarEvent(t *testing.T) {
	t.Parallel()
	c, ch := handlerClient(t)
	meta := `<metadata xmlns="` + nsAvatarMetadata + `"><info bytes="1" id="` + testAvatarHash + `" type="image/png"/></metadata>`
	feed(t, c, pepMsg("", `<items node="`+nsAvatarMetadata+`"><item id="`+testAvatarHash+`">`+meta+`</item></items>`))
	want := AvatarChanged{JID: "alice@example.net", Hash: testAvatarHash, Type: "image/png", Source: "pep"}
	if got := waitEvent(t, ch); !reflect.DeepEqual(got, want) {
		t.Fatalf("got %#v, want %#v", got, want)
	}
}

func testImage(tag string) []byte {
	return append([]byte("\x89PNG\r\n\x1a\n"), tag...)
}

func TestXEP0084_4_2_1_ImageBytesOnly(t *testing.T) {
	t.Parallel()
	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	zw.Write([]byte(`<svg xmlns="http://www.w3.org/2000/svg"/>`))
	zw.Close()
	var utf16 []byte
	for _, r := range `<svg xmlns="http://www.w3.org/2000/svg"/>` {
		utf16 = append(utf16, byte(r), 0)
	}
	for _, tc := range []struct {
		name string
		bs   []byte
		want bool
	}{
		{"png", testImage("x"), true},
		{"jpeg", []byte("\xff\xd8\xff\xe0\x00\x10JFIF\x00"), true},
		{"gif", []byte("GIF89a\x01\x00\x01\x00"), true},
		{"webp", []byte("RIFF\x10\x00\x00\x00WEBPVP8 "), true},
		{"avif", []byte("\x00\x00\x00\x1cftypavif\x00\x00\x00\x00"), true},
		{"svg", []byte(`<svg xmlns="http://www.w3.org/2000/svg"/>`), false},
		{"svg utf-16le", utf16, false},
		{"svgz", gz.Bytes(), false},
		{"nul then html", []byte("\x00<html><script></script></html>"), false},
		{"binary", []byte{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11}, false},
		{"mp4 ftyp", []byte("\x00\x00\x00\x1cftypisom\x00\x00\x00\x00"), false},
	} {
		if got := isImageBytes(tc.bs); got != tc.want {
			t.Errorf("%s: isImageBytes = %v, want %v", tc.name, got, tc.want)
		}
	}
}
