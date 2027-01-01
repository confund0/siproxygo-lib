// SPDX-License-Identifier: AGPL-3.0-only

package bisat

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/xml"
	"errors"
	"log/slog"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/confund0/siproxygo-lib/internal/xmpp/crypto"
	"github.com/confund0/siproxygo-lib/internal/xmpp/file"
)

func TestXEP0066_4_DiscoFeature(t *testing.T) {
	t.Parallel()
	c, _ := handlerClient(t)
	out := feedOut(t, c, `<iq xmlns="jabber:client" type="get" id="d1" from="bob@example.net/x"><query xmlns="http://jabber.org/protocol/disco#info"/></iq>`)
	_, inf := ownInfoReply(t, out)
	for _, f := range inf.Features {
		if f.Var == "jabber:x:oob" {
			return
		}
	}
	t.Fatalf("features %+v, missing jabber:x:oob", inf.Features)
}

func TestXEP0066_3_ReceiveOOB(t *testing.T) {
	t.Parallel()
	c, ch, _ := msgClient(t)

	feed(t, c, `<message xmlns="jabber:client" id="m1" type="chat" from="bob@example.net/a">`+
		`<x xmlns="jabber:x:oob"><url>https://example.net/f.jpg</url><desc>pic</desc></x>`+
		`<body>https://example.net/f.jpg</body></message>`)
	wantMsg(t, waitEvent(t, ch), MessageReceived{ID: "m1", From: "bob@example.net/a", To: "alice@example.net/phone", Type: "chat",
		Files: []SharedFile{{URLs: []string{"https://example.net/f.jpg"}, Desc: "pic"}}})

	feed(t, c, `<message xmlns="jabber:client" id="m2" type="chat" from="bob@example.net/a">`+
		`<x xmlns="jabber:x:oob"><url>https://example.net/g.jpg</url></x>`+
		`<body>look at this</body></message>`)
	wantMsg(t, waitEvent(t, ch), MessageReceived{ID: "m2", From: "bob@example.net/a", To: "alice@example.net/phone", Type: "chat", Body: "look at this",
		Files: []SharedFile{{URLs: []string{"https://example.net/g.jpg"}}}})
}

func TestXEP0447_3_2_ReceiveNoSources(t *testing.T) {
	t.Parallel()
	c, ch, _ := msgClient(t)
	feed(t, c, `<message xmlns="jabber:client" id="m1" type="chat" from="bob@example.net/a">`+
		`<file-sharing xmlns="urn:xmpp:sfs:0" disposition="inline" id="fs1">`+
		`<file xmlns="urn:xmpp:file:metadata:0"><media-type>image/jpeg</media-type><name>summit.jpg</name><size>3032449</size></file>`+
		`</file-sharing></message>`)
	wantMsg(t, waitEvent(t, ch), MessageReceived{ID: "m1", From: "bob@example.net/a", To: "alice@example.net/phone", Type: "chat",
		Files: []SharedFile{{ID: "fs1", Disposition: "inline", Name: "summit.jpg", MediaType: "image/jpeg", Size: 3032449}}})
}

func TestXEP0447_3_2_ReceiveConversations(t *testing.T) {
	t.Parallel()
	c, ch, _ := msgClient(t)
	const url = "https://download.montague.lit/summit.jpg"
	feed(t, c, `<message xmlns="jabber:client" id="m1" type="chat" from="bob@example.net/a">`+
		`<file-sharing xmlns="urn:xmpp:sfs:0" disposition="inline">`+
		`<file xmlns="urn:xmpp:file:metadata:0"><media-type>image/jpeg</media-type><name>summit.jpg</name><size>3032449</size></file>`+
		`<sources><url-data xmlns="http://jabber.org/protocol/url-data" target="`+url+`"/>`+
		`<jinglepub xmlns="urn:xmpp:jinglepub:1" from="bob@example.net/a" id="jp1"><description xmlns="urn:xmpp:jingle:apps:file-transfer:5"/></jinglepub>`+
		`</sources></file-sharing>`+
		`<fallback xmlns="urn:xmpp:fallback:0" for="urn:xmpp:sfs:0"><body/></fallback>`+
		`<body>`+url+`</body>`+
		`<x xmlns="jabber:x:oob"><url>`+url+`</url></x></message>`)
	wantMsg(t, waitEvent(t, ch), MessageReceived{ID: "m1", From: "bob@example.net/a", To: "alice@example.net/phone", Type: "chat",
		Files: []SharedFile{{Disposition: "inline", Name: "summit.jpg", MediaType: "image/jpeg", Size: 3032449, URLs: []string{url}}}})
}

func TestXEP0447_4_2_ReceiveMultiple(t *testing.T) {
	t.Parallel()
	c, ch, _ := msgClient(t)
	feed(t, c, `<message xmlns="jabber:client" id="m1" type="chat" from="bob@example.net/a">`+
		`<file-sharing xmlns="urn:xmpp:sfs:0" disposition="inline" id="photo1.jpg"><file xmlns="urn:xmpp:file:metadata:0"><name>photo1.jpg</name></file></file-sharing>`+
		`<file-sharing xmlns="urn:xmpp:sfs:0" disposition="inline" id="photo2.jpg"><file xmlns="urn:xmpp:file:metadata:0"><name>photo2.jpg</name></file></file-sharing>`+
		`<file-sharing xmlns="urn:xmpp:sfs:0" disposition="inline" id="photo3.jpg"><file xmlns="urn:xmpp:file:metadata:0"><name>photo3.jpg</name></file></file-sharing>`+
		`</message>`)
	wantMsg(t, waitEvent(t, ch), MessageReceived{ID: "m1", From: "bob@example.net/a", To: "alice@example.net/phone", Type: "chat",
		Files: []SharedFile{
			{ID: "photo1.jpg", Disposition: "inline", Name: "photo1.jpg"},
			{ID: "photo2.jpg", Disposition: "inline", Name: "photo2.jpg"},
			{ID: "photo3.jpg", Disposition: "inline", Name: "photo3.jpg"},
		}})
}

func TestXEP0447_3_3_ReceiveAttach(t *testing.T) {
	t.Parallel()
	c, ch, _ := msgClient(t)
	const url = "https://download.montague.lit/summit.jpg"
	feed(t, c, `<message xmlns="jabber:client" id="m2" type="chat" from="bob@example.net/a">`+
		`<attach-to xmlns="urn:xmpp:message-attaching:1" id="sharing-a-file"/>`+
		`<sources xmlns="urn:xmpp:sfs:0" id="file-sharing-id"><url-data xmlns="http://jabber.org/protocol/url-data" target="`+url+`"/></sources>`+
		`<fallback xmlns="urn:xmpp:fallback:0" for="urn:xmpp:sfs:0"><body/></fallback>`+
		`<body>`+url+`</body>`+
		`<x xmlns="jabber:x:oob"><url>`+url+`</url></x></message>`)
	wantMsg(t, waitEvent(t, ch), MessageReceived{ID: "m2", From: "bob@example.net/a", To: "alice@example.net/phone", Type: "chat",
		AttachTo: "sharing-a-file", Files: []SharedFile{{ID: "file-sharing-id", URLs: []string{url}}}})
}

func TestXEP0447_MAMFile(t *testing.T) {
	t.Parallel()
	m := newMAMTest(t, nil)
	setRec(t, m.c, mamRec{Top: "r0"})
	done := runCatchup(m.c, false)
	q := readMAM(t, m.d)
	inner := `<message xmlns="jabber:client" id="m1" type="chat" from="bob@example.net/a">` +
		`<file-sharing xmlns="urn:xmpp:sfs:0" id="fs1"><file xmlns="urn:xmpp:file:metadata:0"><name>summit.jpg</name></file></file-sharing></message>`
	answer(t, m.peer, q, []mamRes{{"r1", stamp(1), inner}}, true)
	e := nextMsgs(t, m.ch, 1)[0]
	if len(e.Files) != 1 || e.Files[0].ID != "fs1" || e.Files[0].Name != "summit.jpg" {
		t.Fatalf("Files %+v, want one fs1/summit.jpg", e.Files)
	}
	waitDone(t, done)
}

func TestXEP0447_3_1_FallbackSeparateElements(t *testing.T) {
	t.Parallel()
	c, ch, _ := msgClient(t)
	feed(t, c, `<message xmlns="jabber:client" id="m1" type="chat" from="bob@example.net/a">`+
		`<file-sharing xmlns="urn:xmpp:sfs:0" id="fs1"><file xmlns="urn:xmpp:file:metadata:0"><name>a.jpg</name></file></file-sharing>`+
		`<fallback xmlns="urn:xmpp:fallback:0" for="urn:xmpp:sfs:0"><body/></fallback>`+
		`<fallback xmlns="urn:xmpp:fallback:0" for="urn:xmpp:reply:0"><body start="0" end="5"/></fallback>`+
		`<body>placeholder</body></message>`)
	wantMsg(t, waitEvent(t, ch), MessageReceived{ID: "m1", From: "bob@example.net/a", To: "alice@example.net/phone", Type: "chat",
		Files: []SharedFile{{ID: "fs1", Name: "a.jpg"}}})
}

func TestXEP0447_3_1_FallbackEmptyCoversBody(t *testing.T) {
	t.Parallel()
	c, ch, _ := msgClient(t)
	feed(t, c, `<message xmlns="jabber:client" id="m1" type="chat" from="bob@example.net/a">`+
		`<file-sharing xmlns="urn:xmpp:sfs:0" id="fs1"><file xmlns="urn:xmpp:file:metadata:0"><name>a.jpg</name></file></file-sharing>`+
		`<fallback xmlns="urn:xmpp:fallback:0" for="urn:xmpp:sfs:0"/>`+
		`<body>placeholder</body></message>`)
	wantMsg(t, waitEvent(t, ch), MessageReceived{ID: "m1", From: "bob@example.net/a", To: "alice@example.net/phone", Type: "chat",
		Files: []SharedFile{{ID: "fs1", Name: "a.jpg"}}})
}

func TestSharedFiles_SizeLengthOverflow(t *testing.T) {
	t.Parallel()
	c, ch, _ := msgClient(t)
	feed(t, c, `<message xmlns="jabber:client" id="m1" type="chat" from="bob@example.net/a">`+
		`<file-sharing xmlns="urn:xmpp:sfs:0" id="fs1"><file xmlns="urn:xmpp:file:metadata:0">`+
		`<name>a.jpg</name><size>18446744073709551615</size><length>9223372036854776000</length><width>4294967296</width><height>4294967296</height></file></file-sharing></message>`)
	wantMsg(t, waitEvent(t, ch), MessageReceived{ID: "m1", From: "bob@example.net/a", To: "alice@example.net/phone", Type: "chat",
		Files: []SharedFile{{ID: "fs1", Name: "a.jpg"}}})
}

func TestSharedFiles_Table(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		msg  string
		want MessageReceived
	}{
		{
			name: "HashesAndLength",
			msg: `<message xmlns="jabber:client" id="m1" type="chat" from="bob@example.net/a">` +
				`<file-sharing xmlns="urn:xmpp:sfs:0" id="fs1"><file xmlns="urn:xmpp:file:metadata:0">` +
				`<name>clip.mp4</name><hash xmlns="urn:xmpp:hashes:2" algo="sha-256">YWJj</hash><hash xmlns="urn:xmpp:hashes:2" algo="blake2b-256">ZGVm</hash><length>5000</length>` +
				`</file></file-sharing></message>`,
			want: MessageReceived{ID: "m1", From: "bob@example.net/a", To: "alice@example.net/phone", Type: "chat",
				Files: []SharedFile{{ID: "fs1", Name: "clip.mp4", Length: 5000 * time.Millisecond,
					Hashes: map[string][]byte{"sha-256": []byte("abc"), "blake2b-256": []byte("def")}}}},
		},
		{
			name: "OOBBesidesFileSharing",
			msg: `<message xmlns="jabber:client" id="m1" type="chat" from="bob@example.net/a">` +
				`<file-sharing xmlns="urn:xmpp:sfs:0" id="fs1"><file xmlns="urn:xmpp:file:metadata:0"><name>a.jpg</name></file>` +
				`<sources><url-data xmlns="http://jabber.org/protocol/url-data" target="https://example.net/a.jpg"/></sources></file-sharing>` +
				`<x xmlns="jabber:x:oob"><url>https://example.net/other.jpg</url></x></message>`,
			want: MessageReceived{ID: "m1", From: "bob@example.net/a", To: "alice@example.net/phone", Type: "chat",
				Files: []SharedFile{
					{ID: "fs1", Name: "a.jpg", URLs: []string{"https://example.net/a.jpg"}},
					{URLs: []string{"https://example.net/other.jpg"}},
				}},
		},
		{
			name: "RangedFallbackKeepsBody",
			msg: `<message xmlns="jabber:client" id="m1" type="chat" from="bob@example.net/a">` +
				`<file-sharing xmlns="urn:xmpp:sfs:0" id="fs1"><file xmlns="urn:xmpp:file:metadata:0"><name>a.jpg</name></file></file-sharing>` +
				`<fallback xmlns="urn:xmpp:fallback:0" for="urn:xmpp:sfs:0"><body start="0" end="5"/></fallback>` +
				`<body>check a.jpg</body></message>`,
			want: MessageReceived{ID: "m1", From: "bob@example.net/a", To: "alice@example.net/phone", Type: "chat", Body: "check a.jpg",
				Files: []SharedFile{{ID: "fs1", Name: "a.jpg"}}},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			c, ch, _ := msgClient(t)
			feed(t, c, tc.msg)
			wantMsg(t, waitEvent(t, ch), tc.want)
		})
	}
}

func TestXEP0447_MAMFileDedup(t *testing.T) {
	t.Parallel()
	m := newMAMTest(t, nil)
	inner := `<message xmlns="jabber:client" id="m1" type="chat" from="bob@example.net/a">` +
		`<file-sharing xmlns="urn:xmpp:sfs:0" id="fs1"><file xmlns="urn:xmpp:file:metadata:0"><name>summit.jpg</name></file>` +
		`<sources><url-data xmlns="http://jabber.org/protocol/url-data" target="https://example.net/summit.jpg"/></sources></file-sharing></message>`
	feed(t, m.c, inner)
	nextMsgs(t, m.ch, 1)
	setRec(t, m.c, mamRec{Top: "r0"})
	done := runCatchup(m.c, false)
	q := readMAM(t, m.d)
	answer(t, m.peer, q, []mamRes{{"r1", stamp(1), inner}}, true)
	waitDone(t, done)
	e := nextEvent[CatchUpEnded](t, m.ch)
	if e.Count != 1 || !e.Complete {
		t.Fatalf("got %+v", e)
	}
	noEvent(t, m.ch)
}

func TestXEP0447_CarbonFile(t *testing.T) {
	t.Parallel()
	c, ch, _ := msgClient(t)
	inner := `<message xmlns="jabber:client" id="c1" type="chat" from="bob@example.net/a" to="alice@example.net/other">` +
		`<file-sharing xmlns="urn:xmpp:sfs:0" id="fs1"><file xmlns="urn:xmpp:file:metadata:0"><name>a.jpg</name></file></file-sharing></message>`
	feed(t, c, carbon("received", "", "", inner))
	wantMsg(t, waitEvent(t, ch), MessageReceived{ID: "c1", From: "bob@example.net/a", To: "alice@example.net/other", Type: "chat",
		Source: SourceCarbon, Files: []SharedFile{{ID: "fs1", Name: "a.jpg"}}})
}

func TestXEP0447_RoomFile(t *testing.T) {
	t.Parallel()
	c, peer, d, ch, _ := roomClient(t)
	joinRoom(t, c, peer, d, ch)
	writeRaw(t, peer, roomMsg("bob", "m1", `<file-sharing xmlns="urn:xmpp:sfs:0" id="fs1">`+
		`<file xmlns="urn:xmpp:file:metadata:0"><name>a.jpg</name></file></file-sharing>`))
	got := nextEvent[MessageReceived](t, ch)
	if len(got.Files) != 1 || got.Files[0].ID != "fs1" || got.Files[0].Name != "a.jpg" {
		t.Fatalf("got %+v, want Files [fs1/a.jpg]", got)
	}
}

type fileShareMsgXML struct {
	ID          string           `xml:"id,attr"`
	Body        string           `xml:"body"`
	OOB         *oobXML          `xml:"jabber:x:oob x"`
	FileSharing []fileSharingXML `xml:"urn:xmpp:sfs:0 file-sharing"`
	Fallback    []struct {
		For string `xml:"for,attr"`
	} `xml:"urn:xmpp:fallback:0 fallback"`
}

func sendFilesAndRead(t *testing.T, c *Client, d *xml.Decoder, to, body string, o *SendOptions) (string, fileShareMsgXML) {
	t.Helper()
	idc, errc := make(chan string, 1), make(chan error, 1)
	go func() {
		id, err := c.SendMessage(context.Background(), to, body, o)
		idc <- id
		errc <- err
	}()
	var m fileShareMsgXML
	if err := d.Decode(&m); err != nil {
		t.Fatal(err)
	}
	id := <-idc
	if err := <-errc; err != nil {
		t.Fatal(err)
	}
	return id, m
}

func TestXEP0447_3_1_SendFile(t *testing.T) {
	t.Parallel()
	c, _, d := servedClient(t, testConfig())
	const u = "https://upload.example.net/summit.jpg"
	f := SharedFile{ID: "fs1", Disposition: "inline", Name: "summit.jpg", MediaType: "image/jpeg",
		Size: 3032449, Desc: "a pic", URLs: []string{u}}
	id, m := sendFilesAndRead(t, c, d, "bob@example.net/a", "", &SendOptions{Files: []SharedFile{f}})
	if m.ID != id {
		t.Fatalf("id %q, want %q", m.ID, id)
	}
	if m.Body != u {
		t.Fatalf("body %q, want the url %q", m.Body, u)
	}
	if m.OOB == nil || m.OOB.URL != u || m.OOB.Desc != "a pic" {
		t.Fatalf("oob %+v, want url %q desc %q", m.OOB, u, "a pic")
	}
	if len(m.FileSharing) != 1 {
		t.Fatalf("file-sharing %d, want 1", len(m.FileSharing))
	}
	fs := m.FileSharing[0]
	if fs.Disposition != "inline" || fs.ID != "fs1" || fs.Meta.Name != "summit.jpg" ||
		fs.Meta.MediaType != "image/jpeg" || fs.Meta.Size != 3032449 {
		t.Fatalf("file-sharing %+v, want disposition/id/name/media-type/size of f", fs)
	}
	if fs.Sources == nil || len(fs.Sources.URLData) != 1 || fs.Sources.URLData[0].Target != u {
		t.Fatalf("sources %+v, want one url-data %q", fs.Sources, u)
	}
	if len(m.Fallback) != 1 || m.Fallback[0].For != nsSFS {
		t.Fatalf("fallback %+v, want one for %q", m.Fallback, nsSFS)
	}
}

func TestXEP0447_3_1_UploadMeta(t *testing.T) {
	t.Parallel()
	c, _, d := servedClient(t, testConfig())
	const u = "https://upload.example.net/vacation.jpg"
	digest := sha256.Sum256([]byte("file bytes"))
	f := SharedFile{Name: "vacation.jpg", MediaType: "image/jpeg", Size: 42,
		Hashes: map[string][]byte{"sha-256": digest[:]}, URLs: []string{u}}
	_, m := sendFilesAndRead(t, c, d, "bob@example.net/a", "", &SendOptions{Files: []SharedFile{f}})
	if len(m.FileSharing) != 1 {
		t.Fatalf("file-sharing %d, want 1", len(m.FileSharing))
	}
	meta := m.FileSharing[0].Meta
	if meta.Name != f.Name || meta.MediaType != f.MediaType || meta.Size != uint64(f.Size) {
		t.Fatalf("meta %+v, want the UploadFile fields", meta)
	}
	if len(meta.Hashes) != 1 || meta.Hashes[0].Hash != crypto.SHA256 || !bytes.Equal(meta.Hashes[0].Out, digest[:]) {
		t.Fatalf("hashes %+v, want one sha-256 %x", meta.Hashes, digest)
	}
}

func TestXEP0447_3_1_Fallback(t *testing.T) {
	t.Parallel()
	const u = "https://upload.example.net/a.jpg"
	f := SharedFile{Name: "a.jpg", URLs: []string{u}}
	t.Run("EmptyBodyGetsFallback", func(t *testing.T) {
		t.Parallel()
		c, _, d := servedClient(t, testConfig())
		_, m := sendFilesAndRead(t, c, d, "bob@example.net/a", "", &SendOptions{Files: []SharedFile{f}})
		if m.Body != u {
			t.Fatalf("body %q, want the url", m.Body)
		}
		if len(m.Fallback) != 1 || m.Fallback[0].For != nsSFS {
			t.Fatalf("fallback %+v, want one for %q", m.Fallback, nsSFS)
		}
	})
	t.Run("CallerBodyKeepsNoFallback", func(t *testing.T) {
		t.Parallel()
		c, _, d := servedClient(t, testConfig())
		_, m := sendFilesAndRead(t, c, d, "bob@example.net/a", "look at this", &SendOptions{Files: []SharedFile{f}})
		if m.Body != "look at this" {
			t.Fatalf("body %q, want the caller's text", m.Body)
		}
		if len(m.Fallback) != 0 {
			t.Fatalf("fallback %+v, want none for a caller body", m.Fallback)
		}
	})
}

func TestXEP0447_4_2_SendMultiple(t *testing.T) {
	t.Parallel()
	t.Run("DistinctGeneratedIDs", func(t *testing.T) {
		t.Parallel()
		c, _, d := servedClient(t, testConfig())
		f1 := SharedFile{Name: "photo1.jpg", URLs: []string{"https://upload.example.net/photo1.jpg"}}
		f2 := SharedFile{Name: "photo2.jpg", URLs: []string{"https://upload.example.net/photo2.jpg"}}
		_, m := sendFilesAndRead(t, c, d, "bob@example.net/a", "", &SendOptions{Files: []SharedFile{f1, f2}})
		if len(m.FileSharing) != 2 {
			t.Fatalf("file-sharing %d, want 2", len(m.FileSharing))
		}
		id1, id2 := m.FileSharing[0].ID, m.FileSharing[1].ID
		if id1 == "" || id2 == "" || id1 == id2 {
			t.Fatalf("ids %q and %q, want two distinct generated ids", id1, id2)
		}
		if m.OOB != nil {
			t.Fatalf("oob %+v, want none with several files", m.OOB)
		}
		want := f1.URLs[0] + "\n" + f2.URLs[0]
		if m.Body != want {
			t.Fatalf("body %q, want %q", m.Body, want)
		}
	})
	t.Run("RepeatedCallerIDRefused", func(t *testing.T) {
		t.Parallel()
		c, _, _ := servedClient(t, testConfig())
		f1 := SharedFile{ID: "a", Name: "photo1.jpg", URLs: []string{"https://upload.example.net/photo1.jpg"}}
		f2 := SharedFile{ID: "a", Name: "photo2.jpg", URLs: []string{"https://upload.example.net/photo2.jpg"}}
		_, err := c.SendMessage(context.Background(), "bob@example.net/a", "", &SendOptions{Files: []SharedFile{f1, f2}})
		if !errors.Is(err, ErrInvalidArgument) || !strings.Contains(err.Error(), `"a"`) {
			t.Fatalf("err %v, want ErrInvalidArgument naming the repeated id %q", err, "a")
		}
	})
}

func TestXEP0447_SendFileRefusesAESGCM(t *testing.T) {
	t.Parallel()
	c, _, _ := servedClient(t, testConfig())
	f := SharedFile{Name: "a.jpg", URLs: []string{"aesgcm://upload.example.net/a.jpg#abc"}}
	_, err := c.SendMessage(context.Background(), "bob@example.net/a", "", &SendOptions{Files: []SharedFile{f}})
	if !errors.Is(err, ErrFileNotHTTPS) {
		t.Fatalf("err %v, want ErrFileNotHTTPS", err)
	}
	if strings.Contains(err.Error(), "abc") {
		t.Fatalf("err %v, must not hold the url fragment (the key)", err)
	}
}

func TestXEP0447_SendFileRefusesNoHost(t *testing.T) {
	t.Parallel()

	for _, u := range []string{"https:foo", "https:///x", "aesgcm://h/%zz#secretkey"} {
		c, _, _ := servedClient(t, testConfig())
		f := SharedFile{Name: "a.jpg", URLs: []string{u}}
		_, err := c.SendMessage(context.Background(), "bob@example.net/a", "", &SendOptions{Files: []SharedFile{f}})
		if !errors.Is(err, ErrFileNotHTTPS) || strings.Contains(err.Error(), "secretkey") {
			t.Fatalf("url %q: err %v, want ErrFileNotHTTPS without the fragment", u, err)
		}
	}
}

func TestXEP0447_SendFileRefusesNoURL(t *testing.T) {
	t.Parallel()
	c, _, _ := servedClient(t, testConfig())
	f := SharedFile{Name: "a.jpg"}
	_, err := c.SendMessage(context.Background(), "bob@example.net/a", "", &SendOptions{Files: []SharedFile{f}})
	if !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("err %v, want ErrInvalidArgument", err)
	}
}

func TestSendEncrypted_FilesHTTPSRefused(t *testing.T) {
	t.Parallel()
	c, _, _ := servedClient(t, testConfig())
	f := SharedFile{Name: "a.jpg", URLs: []string{"https://upload.example.net/a.jpg"}}
	_, err := c.SendEncrypted(context.Background(), "bob@example.net", "hi", &SendOptions{Files: []SharedFile{f}})
	if !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("err %v, want ErrInvalidArgument", err)
	}
}

func TestXEP0447_SendRoomMessage(t *testing.T) {
	t.Parallel()
	srv := newSMServer(t)
	c, _ := smRoomClient(t, srv)
	f := SharedFile{ID: "fs1", Name: "a.jpg", URLs: []string{"https://upload.example.net/a.jpg"}}
	if _, err := c.SendRoomMessage(context.Background(), testRoom, "", &SendOptions{Files: []SharedFile{f}}); err != nil {
		t.Fatal(err)
	}
	names := childNames(msgChildren(t, <-srv.msgs))
	if !slices.Contains(names, nsSFS+" file-sharing") {
		t.Fatalf("children %q, want a file-sharing", names)
	}
}

func TestSec_Files_PeerNameCleaned(t *testing.T) {
	m := &msgXML{FileSharing: []fileSharingXML{{Meta: file.Meta{Name: "../../etc/evil\u202etxt.exe\n"}}}}
	files, _ := sharedFiles(slog.New(slog.DiscardHandler), m)
	if len(files) != 1 || files[0].Name != "eviltxt.exe" {
		t.Fatalf("sfs name %+v, want eviltxt.exe", files)
	}
	if got := aesgcmFileName("https://upload.example/a/%2E%2E%2Fevil%0A.txt"); got != "evil.txt" {
		t.Fatalf("aesgcm name %q, want evil.txt", got)
	}
	if got := aesgcmFileName("https://upload.example/"); got != "" {
		t.Fatalf("aesgcm name %q, want none", got)
	}
}
