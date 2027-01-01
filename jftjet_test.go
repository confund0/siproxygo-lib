// SPDX-License-Identifier: AGPL-3.0-only

package bisat

import (
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"io"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/confund0/siproxygo-lib/internal/aesgcm"
	"github.com/confund0/siproxygo-lib/internal/jingle"
	"github.com/confund0/siproxygo-lib/internal/omemo"
	"github.com/confund0/siproxygo-lib/internal/xmpp/crypto"
	"github.com/confund0/siproxygo-lib/internal/xmpp/disco"
	"github.com/confund0/siproxygo-lib/internal/xmpp/disco/info"
	"github.com/confund0/siproxygo-lib/internal/xmpp/stanza"
)

func jetDecryptKey(t *testing.T, m *omemoManager, raw []byte) []byte {
	t.Helper()
	be := m.backend(omemoAxolotl)
	e, err := be.parseElement(raw)
	if err != nil {
		t.Fatal(err)
	}
	own := m.ownDev()
	key, ok := e.KeyFor(m.bare, own.DeviceID)
	if !ok {
		t.Fatalf("no key for %s/%d in %+v", m.bare, own.DeviceID, e)
	}
	_, d, err := be.decryptKeyExchange(own.IK, m.st.ownKeys(omemoAxolotl), nil, key.Data)
	if err != nil {
		t.Fatal(err)
	}
	return d.KeyMaterial
}

func TestXEP0396_4_SecurityElement(t *testing.T) {
	t.Parallel()
	p := newCallPeer(t)
	n := newOMEMONet()
	addToNet(t, n, p.c)
	bobM, _ := n.add(t, omemoBob, nil, 0)
	meet(t, p.c.omemo, omemoAxolotl, bobM)
	freshList(p.c, omemoBob)
	freshList(p.c, p.c.omemo.bare)

	data := strings.Repeat("y", 1000)
	f := FileSend{Name: "secret.bin", Size: int64(len(data)), Encrypt: true}
	sidCh, errCh := sendFileAsync(p.c, context.Background(), callPeerJID, f, data)

	s := p.readJingle(jingle.ActionSessionInitiate)
	sid := s.Jingle.SID
	ct := s.Jingle.Contents[0]
	sec := ct.Security
	if sec == nil || sec.Name != ct.Name || sec.Cipher != jingle.CipherAES128GCM || sec.Type != omemo.AxolotlNS {
		t.Fatalf("security = %+v", sec)
	}
	env, err := omemo.ParseAxolotlElement(sec.Envelope)
	if err != nil {
		t.Fatal(err)
	}
	if env.Payload != nil || len(env.IV) != 12 {
		t.Fatalf("envelope = %+v, want no payload and a 12-byte iv", env)
	}
	key := jetDecryptKey(t, bobM, sec.Envelope)
	if len(key) != 16 {
		t.Fatalf("key length %d, want 16", len(key))
	}
	p.ack(s)

	ibbSID := ct.IBB.SID
	accept := &jingle.Jingle{Action: jingle.ActionSessionAccept, SID: sid, Responder: callPeerJID,
		Contents: []jingle.Content{{Creator: "initiator", Name: "file", Senders: jingle.SendersInitiator,
			IBB: &jingle.IBBTransport{SID: ibbSID, BlockSize: 2048}}}}
	p.write(peerSet(t, "acc-"+sid, accept))
	p.result("acc-" + sid)
	open := p.readIBB()
	p.ack(open)

	wireSize := f.Size + 16
	received, _ := p.sendBlocks(t, ibbSID, make([]byte, wireSize), 2048, 0, false)
	p.wantChecksumClose(t, ibbSID, received)

	term := &jingle.Jingle{Action: jingle.ActionSessionTerminate, SID: sid, Reason: &jingle.Reason{Condition: string(ReasonSuccess)}}
	p.write(peerSet(t, "term-ok", term))
	p.result("term-ok")
	gotSid, sendErr := <-sidCh, <-errCh
	if gotSid != sid || sendErr != nil {
		t.Fatalf("got sid %q err %v, want %s nil", gotSid, sendErr, sid)
	}

	var out bytes.Buffer
	dw, err := aesgcm.DecryptWriter(&out, key, env.IV)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := dw.Write(received); err != nil {
		t.Fatal(err)
	}
	if err := dw.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if out.String() != data {
		t.Fatalf("decrypted %d bytes, want %d matching the input", out.Len(), len(data))
	}
}

func TestXEP0391_7_FreshKeyAndIV(t *testing.T) {
	t.Parallel()
	oneSend := func(t *testing.T) (key, iv []byte) {
		p := newCallPeer(t)
		n := newOMEMONet()
		addToNet(t, n, p.c)
		bobM, _ := n.add(t, omemoBob, nil, 0)
		meet(t, p.c.omemo, omemoAxolotl, bobM)
		freshList(p.c, omemoBob)
		freshList(p.c, p.c.omemo.bare)

		f := FileSend{Name: "a.bin", Size: 10, Encrypt: true}
		sendFileAsync(p.c, context.Background(), callPeerJID, f, "0123456789")
		s := p.readJingle(jingle.ActionSessionInitiate)
		sec := s.Jingle.Contents[0].Security
		env, err := omemo.ParseAxolotlElement(sec.Envelope)
		if err != nil {
			t.Fatal(err)
		}
		return jetDecryptKey(t, bobM, sec.Envelope), env.IV
	}
	key1, iv1 := oneSend(t)
	key2, iv2 := oneSend(t)
	if len(iv1) != 12 || len(iv2) != 12 {
		t.Fatalf("iv lengths %d, %d, want 12", len(iv1), len(iv2))
	}
	if bytes.Equal(key1, key2) {
		t.Fatal("two sends got the same key")
	}
	if bytes.Equal(iv1, iv2) {
		t.Fatal("two sends got the same iv")
	}
	if bytes.Equal(key1, iv1) || bytes.Equal(key2, iv2) {
		t.Fatal("a send's key equals its own iv")
	}
}

func TestXEP0396_3_KeyForEveryDevice(t *testing.T) {
	t.Parallel()
	p := newCallPeer(t)
	n := newOMEMONet()
	addToNet(t, n, p.c)

	bob1, _ := n.add(t, omemoBob, nil, 0)
	bob2, _ := n.add(t, omemoBob, nil, 0)
	bob3, _ := n.add(t, omemoBob, nil, 0)
	meet(t, p.c.omemo, omemoAxolotl, bob1, bob2)
	meet(t, p.c.omemo, omemoV2, bob3)

	alice2, _ := n.add(t, p.c.omemo.bare, nil, 0)
	meet(t, p.c.omemo, omemoAxolotl, alice2)

	r, skips, err := p.c.omemo.jetEnvelope(context.Background(), omemoBob, jetKey{
		key: bytes.Repeat([]byte{1}, 16), iv: bytes.Repeat([]byte{2}, 12),
	})
	if err != nil {
		t.Fatal(err)
	}
	envXML, err := marshalEnvelope(r)
	if err != nil {
		t.Fatal(err)
	}
	e, err := omemo.ParseAxolotlElement(envXML)
	if err != nil {
		t.Fatal(err)
	}
	if len(e.Keys) != 1 {
		t.Fatalf("keys groups = %d, want 1 (0.3 has no jid)", len(e.Keys))
	}
	var rids []uint32
	for _, k := range e.Keys[0].Key {
		rids = append(rids, k.RID)
	}
	want := []uint32{bob1.own.DeviceID, bob2.own.DeviceID, alice2.own.DeviceID}
	slices.Sort(rids)
	slices.Sort(want)
	if !slices.Equal(rids, want) {
		t.Fatalf("rids %v, want %v", rids, want)
	}
	found := false
	for _, s := range skips {
		if s.ID == bob3.own.DeviceID && s.Reason == "jet" {
			found = true
		}
	}
	if !found {
		t.Fatalf("skips %+v, want bob3 (%d) skipped with reason jet", skips, bob3.own.DeviceID)
	}
}

func TestXEP0391_3_SendBuildsSession(t *testing.T) {
	t.Parallel()
	t.Run("builds_session", func(t *testing.T) {
		p := newCallPeer(t)
		n := newOMEMONet()
		addToNet(t, n, p.c)
		bobM, _ := n.add(t, omemoBob, nil, 0)
		meet(t, p.c.omemo, omemoAxolotl, bobM)
		freshList(p.c, omemoBob)
		freshList(p.c, p.c.omemo.bare)

		fetches := n.fetches
		r, _, err := p.c.omemo.jetEnvelope(context.Background(), omemoBob, jetKey{
			key: bytes.Repeat([]byte{1}, 16), iv: bytes.Repeat([]byte{2}, 12),
		})
		if err != nil {
			t.Fatal(err)
		}
		if n.fetches <= fetches {
			t.Fatal("no bundle fetch for a fresh session")
		}
		envXML, err := marshalEnvelope(r)
		if err != nil {
			t.Fatal(err)
		}
		e, err := omemo.ParseAxolotlElement(envXML)
		if err != nil {
			t.Fatal(err)
		}
		key, ok := e.KeyFor(omemoBob, bobM.own.DeviceID)
		if !ok || !key.KEX {
			t.Fatalf("key %+v, want a key exchange (prekey=true)", key)
		}
	})

	t.Run("no_device", func(t *testing.T) {
		p := newCallPeer(t)
		jingleSent := make(chan struct{}, 1)
		go func() {

			for {
				var s callStanza
				if p.d.Decode(&s) != nil {
					return
				}
				if s.Jingle != nil {
					jingleSent <- struct{}{}
					return
				}
				io.WriteString(p.peer, `<iq xmlns="jabber:client" type="error" id="`+s.ID+`" from="`+s.To+`" to="alice@example.net/phone"><error type="cancel"><item-not-found xmlns="urn:ietf:params:xml:ns:xmpp-stanzas"/></error></iq>`)
			}
		}()
		f := FileSend{Name: "a.bin", Size: 10, Encrypt: true}
		sid, err := p.c.SendFile(context.Background(), callPeerJID, f, strings.NewReader("0123456789"))
		if sid != "" || !errors.Is(err, ErrNoDevice) {
			t.Fatalf("got sid %q err %v, want ErrNoDevice", sid, err)
		}
		select {
		case <-jingleSent:
			t.Fatal("a Jingle stanza went out with no device")
		case <-time.After(100 * time.Millisecond):
		}
	})
}

func TestXEP0396_5_DiscoFeatures(t *testing.T) {
	t.Parallel()
	c, _ := handlerClient(t)
	out := feedOut(t, c, `<iq xmlns="jabber:client" type="get" id="d1" from="bob@example.net/x"><query xmlns="http://jabber.org/protocol/disco#info"/></iq>`)
	_, inf := ownInfoReply(t, out)
	var got []string
	for _, f := range inf.Features {
		got = append(got, f.Var)
	}
	for _, w := range []string{jingle.NSJET, jingle.NSJETOMEMO} {
		if !slices.Contains(got, w) {
			t.Fatalf("features %v, want %s", got, w)
		}
	}
}

func TestXEP0396_5_SendFilePicksJETResource(t *testing.T) {
	t.Parallel()
	bare := "carol@example.net"
	feature := func(vs ...string) disco.Info {
		var fs []info.Feature
		for _, v := range vs {
			fs = append(fs, info.Feature{Var: v})
		}
		return disco.Info{Features: fs}
	}

	t.Run("picks_jet", func(t *testing.T) {
		p := newCallPeer(t)
		n := newOMEMONet()
		addToNet(t, n, p.c)
		bobM, _ := n.add(t, bare, nil, 0)
		meet(t, p.c.omemo, omemoAxolotl, bobM)
		freshList(p.c, bare)
		freshList(p.c, p.c.omemo.bare)

		full1, full2 := bare+"/a", bare+"/b"
		ref1 := capsRef{hash: crypto.SHA1, node: peerCapsNode, ver: "ver-jet-1"}
		ref2 := capsRef{hash: crypto.SHA1, node: peerCapsNode, ver: "ver-jet-2"}
		p.c.mu.Lock()
		p.c.peerCaps[full1], p.c.peerCaps[full2] = ref1, ref2
		p.c.jidInfo[full1] = jidCaps{ver: ref1.ver, info: feature(jingle.NSFileTransfer, jingle.NSIBB)}
		p.c.jidInfo[full2] = jidCaps{ver: ref2.ver, info: feature(jingle.NSFileTransfer, jingle.NSIBB, jingle.NSJET, jingle.NSJETOMEMO)}
		p.c.mu.Unlock()

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		done := make(chan struct{})
		go func() {
			p.c.SendFile(ctx, bare, FileSend{Name: "a.txt", Size: 1, Encrypt: true}, strings.NewReader("x"))
			close(done)
		}()
		s := p.readJingle(jingle.ActionSessionInitiate)
		if s.To != full2 {
			t.Fatalf("got to %q, want %q", s.To, full2)
		}
		p.ack(s)
		cancel()
		p.readJingle(jingle.ActionSessionTerminate)
		<-done
	})

	t.Run("none", func(t *testing.T) {
		p := newCallPeer(t)
		full := bare + "/a"
		ref := capsRef{hash: crypto.SHA1, node: peerCapsNode, ver: "ver-jet-none"}
		p.c.mu.Lock()
		p.c.peerCaps[full] = ref
		p.c.jidInfo[full] = jidCaps{ver: ref.ver, info: feature(jingle.NSFileTransfer, jingle.NSIBB)}
		p.c.mu.Unlock()
		sid, err := p.c.SendFile(context.Background(), bare, FileSend{Name: "a.txt", Size: 1, Encrypt: true}, strings.NewReader("x"))
		if sid != "" || !errors.Is(err, ErrNotFound) {
			t.Fatalf("got sid %q err %v, want ErrNotFound", sid, err)
		}
	})
}

func jetTestOffer(t *testing.T, p *callPeer, sid, ibbSID string, size int64, cipher string) (j *jingle.Jingle, key, iv []byte, m *omemoManager) {
	t.Helper()
	n := newOMEMONet()
	addToNet(t, n, p.c)

	m, _ = n.add(t, omemoBob, nil, 0)
	meet(t, m, omemoAxolotl, p.c.omemo)
	meet(t, p.c.omemo, omemoAxolotl, m)
	seedOMEMOSession(t, p, m)

	key, iv = bytes.Repeat([]byte{7}, 16), bytes.Repeat([]byte{8}, 12)
	r, _, err := m.jetEnvelope(context.Background(), p.c.omemo.bare, jetKey{key: key, iv: iv})
	if err != nil {
		t.Fatal(err)
	}
	env, err := marshalEnvelope(r)
	if err != nil {
		t.Fatal(err)
	}
	if cipher == "" {
		cipher = jingle.CipherAES128GCM
	}
	j = &jingle.Jingle{Action: jingle.ActionSessionInitiate, Initiator: callPeerJID, SID: sid,
		Contents: []jingle.Content{{Creator: "initiator", Name: "file", Senders: jingle.SendersInitiator,
			FileDesc: &jingle.FileDescription{File: jingle.File{Name: "secret.bin", Size: strconv.FormatInt(size, 10)}},
			IBB:      &jingle.IBBTransport{SID: ibbSID, BlockSize: 4096},
			Security: &jingle.Security{Name: "file", Cipher: cipher, Type: omemo.AxolotlNS, Envelope: env},
		}},
	}
	return
}

func jetWire(t *testing.T, key, iv, plain []byte) []byte {
	t.Helper()
	r, err := aesgcm.EncryptReader(bytes.NewReader(plain), key, iv)
	if err != nil {
		t.Fatal(err)
	}
	out, err := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func seedOMEMOSession(t *testing.T, p *callPeer, m *omemoManager) {
	t.Helper()
	ctx := context.Background()
	toPeer, _, err := p.c.omemo.encrypt(ctx, []string{m.bare}, nil, p.c.jid.String(), m.bare, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.decrypt(omemoIn{Sender: p.c.omemo.bare, From: p.c.jid.String(), To: m.bare,
		Sent: time.Now(), Elements: parseOut(t, p.c.omemo, toPeer, nil).raw}); err != nil {
		t.Fatal(err)
	}
	toClient, _, err := m.encrypt(ctx, []string{p.c.omemo.bare}, nil, m.bare+"/x", p.c.omemo.bare, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.c.decrypt(omemoIn{Sender: m.bare, From: callPeerJID, To: p.c.jid.String(),
		Sent: time.Now(), Elements: parseOut(t, m, toClient, nil).raw}); err != nil {
		t.Fatal(err)
	}
}

func wantNoFileOffer(t *testing.T, ch <-chan Event) {
	t.Helper()
	for {
		select {
		case e := <-ch:
			if _, ok := e.(FileOffer); ok {
				t.Fatalf("got FileOffer %#v, want none", e)
			}
		case <-time.After(50 * time.Millisecond):
			return
		}
	}
}

func TestXEP0396_4_ReceiveEncrypted(t *testing.T) {
	t.Parallel()
	for _, cipher := range []string{jingle.CipherAES128GCM, jingle.CipherAES128GCM + ":0"} {
		t.Run(cipher, func(t *testing.T) {
			t.Parallel()
			p := newCallPeer(t)
			data := []byte("the secret file contents, exactly as JET-OMEMO sends them")
			sid, ibbSID := "jet-recv-"+cipher, "ibb-"+cipher
			j, key, iv, m := jetTestOffer(t, p, sid, ibbSID, int64(len(data)), cipher)

			p.write(peerSet(t, "fi1", j))
			p.result("fi1")
			ev := nextEvent[FileOffer](t, p.ch)
			wantFP := fingerprint(t, m)
			if ev.SID != sid || ev.From != callPeerJID || ev.Size != int64(len(data)) ||
				ev.Device != m.own.DeviceID || ev.Version != VersionAxolotl || ev.Trust != TrustTrusted || ev.Fingerprint != wantFP {
				t.Fatalf("got %+v, want device %d version axolotl trust trusted fingerprint %s", ev, m.own.DeviceID, wantFP)
			}

			var w syncBuf
			verCh, errCh := make(chan bool, 1), make(chan error, 1)
			go func() {
				v, err := p.c.ReceiveFile(context.Background(), sid, &w, 0)
				verCh <- v
				errCh <- err
			}()
			p.ack(p.readJingle(jingle.ActionSessionAccept))
			p.write(ibbIQ("op1", ibbOpenXML(ibbSID, 4096)))
			p.result("op1")

			wire := jetWire(t, key, iv, data)

			p.write(jingleIQ("cs1", sid, jingle.ActionSessionInfo, checksumXML("file", []byte("not the ciphertext"))))
			p.result("cs1")

			p.write(ibbIQ("d0", ibbDataXML(ibbSID, "0", wire)))
			p.result("d0")

			p.readJingle(jingle.ActionSessionInfo)
			term := p.readJingle(jingle.ActionSessionTerminate)
			if term.Jingle.Reason == nil || term.Jingle.Reason.Condition != string(ReasonSuccess) {
				t.Fatalf("got terminate %+v, want success", term.Jingle)
			}

			verified, recvErr := <-verCh, <-errCh
			if !verified || recvErr != nil {
				t.Fatalf("got verified %v err %v, want true, nil", verified, recvErr)
			}
			if !bytes.Equal(w.Bytes(), data) {
				t.Fatal("received bytes do not match the plaintext")
			}
		})
	}

	t.Run("plain_offer_device_zero", func(t *testing.T) {
		t.Parallel()
		p := newCallPeer(t)
		sid := "plain-recv-1"
		offer := fileOfferJingle(sid, "ibb-plain-1", 8192)
		offer.Contents[0].FileDesc.File.Hashes = nil
		p.write(peerSet(t, "fi1", offer))
		p.result("fi1")
		ev := nextEvent[FileOffer](t, p.ch)
		if ev.Device != 0 || ev.Version != VersionNone {
			t.Fatalf("got device %d version %d, want 0, 0 for a plain offer", ev.Device, ev.Version)
		}
	})
}

func TestXEP0391_7_AbortNotPlain(t *testing.T) {
	t.Parallel()
	mangle := func(f func(env []byte) []byte) func(*testing.T, *callPeer) *jingle.Jingle {
		return func(t *testing.T, p *callPeer) *jingle.Jingle {
			j, _, _, _ := jetTestOffer(t, p, "sid", "ibb-sid", 4, "")
			j.Contents[0].Security.Envelope = f(j.Contents[0].Security.Envelope)
			return j
		}
	}
	cases := []struct {
		name  string
		build func(t *testing.T, p *callPeer) *jingle.Jingle
	}{
		{"wrong_type", func(t *testing.T, p *callPeer) *jingle.Jingle {
			j, _, _, _ := jetTestOffer(t, p, "sid", "ibb-sid", 4, "")
			j.Contents[0].Security.Type = "urn:xmpp:omemo:2"
			return j
		}},
		{"unknown_cipher", func(t *testing.T, p *callPeer) *jingle.Jingle {
			j, _, _, _ := jetTestOffer(t, p, "sid", "ibb-sid", 4, "")
			j.Contents[0].Security.Cipher = "urn:xmpp:ciphers:aes-256-gcm-nopadding"
			return j
		}},
		{"no_envelope", func(t *testing.T, p *callPeer) *jingle.Jingle {
			j, _, _, _ := jetTestOffer(t, p, "sid", "ibb-sid", 4, "")
			j.Contents[0].Security.Envelope = nil
			return j
		}},
		{"bad_base64", mangle(func(env []byte) []byte {
			s := string(env)
			i, j := strings.Index(s, "<iv>"), strings.Index(s, "</iv>")
			if i < 0 || j < 0 {
				return env
			}
			i += len("<iv>")
			return []byte(s[:i] + "not-base64!!" + s[j:])
		})},
		{"envelope_with_payload", func(t *testing.T, p *callPeer) *jingle.Jingle {

			n := newOMEMONet()
			addToNet(t, n, p.c)
			m, _ := n.add(t, omemoBob, nil, 0)
			meet(t, m, omemoAxolotl, p.c.omemo)
			meet(t, p.c.omemo, omemoAxolotl, m)
			elems, _, err := m.encrypt(context.Background(), []string{p.c.omemo.bare}, []byte("<body>x</body>"), m.bare+"/x", p.c.omemo.bare, false, nil)
			if err != nil {
				t.Fatal(err)
			}
			env, err := marshalEnvelope(elems[0].r)
			if err != nil {
				t.Fatal(err)
			}
			return &jingle.Jingle{Action: jingle.ActionSessionInitiate, Initiator: callPeerJID, SID: "sid",
				Contents: []jingle.Content{{Creator: "initiator", Name: "file", Senders: jingle.SendersInitiator,
					FileDesc: &jingle.FileDescription{File: jingle.File{Name: "x.bin", Size: "4"}},
					IBB:      &jingle.IBBTransport{SID: "ibb-sid", BlockSize: 4096},
					Security: &jingle.Security{Name: "file", Cipher: jingle.CipherAES128GCM, Type: omemo.AxolotlNS, Envelope: env},
				}},
			}
		}},
		{"no_session_and_no_prekey", func(t *testing.T, p *callPeer) *jingle.Jingle {

			n := newOMEMONet()
			addToNet(t, n, p.c)
			m, _ := n.add(t, omemoBob, nil, 0)
			meet(t, m, omemoAxolotl, p.c.omemo)
			meet(t, p.c.omemo, omemoAxolotl, m)
			twin, _ := n.add(t, p.c.omemo.bare, nil, p.c.omemo.own.DeviceID)
			trustPeer(t, m, twin, trustTrusted)
			meet(t, twin, omemoAxolotl, m)
			mustDecrypt(t, twin, mustEncrypt(t, m, p.c.omemo.bare).in())
			mustDecrypt(t, m, mustEncrypt(t, twin, omemoBob).in())

			r, _, err := m.jetEnvelope(context.Background(), p.c.omemo.bare, jetKey{key: bytes.Repeat([]byte{7}, 16), iv: bytes.Repeat([]byte{8}, 12)})
			if err != nil {
				t.Fatal(err)
			}
			env, err := marshalEnvelope(r)
			if err != nil {
				t.Fatal(err)
			}
			return &jingle.Jingle{Action: jingle.ActionSessionInitiate, Initiator: callPeerJID, SID: "sid",
				Contents: []jingle.Content{{Creator: "initiator", Name: "file", Senders: jingle.SendersInitiator,
					FileDesc: &jingle.FileDescription{File: jingle.File{Name: "x.bin", Size: "4"}},
					IBB:      &jingle.IBBTransport{SID: "ibb-sid", BlockSize: 4096},
					Security: &jingle.Security{Name: "file", Cipher: jingle.CipherAES128GCM, Type: omemo.AxolotlNS, Envelope: env},
				}},
			}
		}},
		{"no_key_for_device", func(t *testing.T, p *callPeer) *jingle.Jingle {

			n := newOMEMONet()
			addToNet(t, n, p.c)
			m, _ := n.add(t, omemoBob, nil, 0)
			meet(t, p.c.omemo, omemoAxolotl, m)
			dave, _ := n.add(t, "dave@example.net", nil, 0)
			meet(t, m, omemoAxolotl, dave)
			r, _, err := m.jetEnvelope(context.Background(), dave.bare, jetKey{key: bytes.Repeat([]byte{7}, 16), iv: bytes.Repeat([]byte{8}, 12)})
			if err != nil {
				t.Fatal(err)
			}
			env, err := marshalEnvelope(r)
			if err != nil {
				t.Fatal(err)
			}
			return &jingle.Jingle{Action: jingle.ActionSessionInitiate, Initiator: callPeerJID, SID: "sid",
				Contents: []jingle.Content{{Creator: "initiator", Name: "file", Senders: jingle.SendersInitiator,
					FileDesc: &jingle.FileDescription{File: jingle.File{Name: "x.bin", Size: "4"}},
					IBB:      &jingle.IBBTransport{SID: "ibb-sid", BlockSize: 4096},
					Security: &jingle.Security{Name: "file", Cipher: jingle.CipherAES128GCM, Type: omemo.AxolotlNS, Envelope: env},
				}},
			}
		}},
		{"32_byte_key_material", func(t *testing.T, p *callPeer) *jingle.Jingle {

			n := newOMEMONet()
			addToNet(t, n, p.c)
			m, _ := n.add(t, omemoBob, nil, 0)
			meet(t, m, omemoAxolotl, p.c.omemo)
			meet(t, p.c.omemo, omemoAxolotl, m)

			seedOMEMOSession(t, p, m)
			elems, _, err := m.encrypt(context.Background(), []string{p.c.omemo.bare}, []byte("<body>x</body>"), m.bare+"/x", p.c.omemo.bare, false, nil)
			if err != nil {
				t.Fatal(err)
			}
			env, err := marshalEnvelope(elems[0].r)
			if err != nil {
				t.Fatal(err)
			}
			s := string(env)
			i, j := strings.Index(s, "<payload"), strings.Index(s, "</payload>")
			if i < 0 || j < 0 {
				t.Fatal("no <payload> to strip")
			}
			env = []byte(s[:i] + s[j+len("</payload>"):])
			return &jingle.Jingle{Action: jingle.ActionSessionInitiate, Initiator: callPeerJID, SID: "sid",
				Contents: []jingle.Content{{Creator: "initiator", Name: "file", Senders: jingle.SendersInitiator,
					FileDesc: &jingle.FileDescription{File: jingle.File{Name: "x.bin", Size: "4"}},
					IBB:      &jingle.IBBTransport{SID: "ibb-sid", BlockSize: 4096},
					Security: &jingle.Security{Name: "file", Cipher: jingle.CipherAES128GCM, Type: omemo.AxolotlNS, Envelope: env},
				}},
			}
		}},
	}
	for i, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			p := newCallPeer(t)
			j := c.build(t, p)
			id := "fi" + strconv.Itoa(i)
			p.write(peerSet(t, id, j))
			p.result(id)
			term := p.readJingle(jingle.ActionSessionTerminate)
			if term.Jingle.SID != j.SID || term.Jingle.Reason == nil || term.Jingle.Reason.Condition != string(ReasonSecurityError) {
				t.Fatalf("got terminate %+v, want sid %s reason %s", term.Jingle, j.SID, ReasonSecurityError)
			}
			wantNoFileOffer(t, p.ch)
		})
	}
}

func TestXEP0391_7_EnvelopeOfInitiator(t *testing.T) {
	t.Parallel()

	t.Run("self_reflected", func(t *testing.T) {

		t.Parallel()
		p := newCallPeer(t)
		n := newOMEMONet()
		addToNet(t, n, p.c)
		carolM, _ := n.add(t, "carol@example.net", nil, p.c.omemo.own.DeviceID)
		meet(t, carolM, omemoAxolotl, p.c.omemo)
		meet(t, p.c.omemo, omemoAxolotl, carolM)

		r, _, err := carolM.jetEnvelope(context.Background(), p.c.omemo.bare, jetKey{key: bytes.Repeat([]byte{7}, 16), iv: bytes.Repeat([]byte{8}, 12)})
		if err != nil {
			t.Fatal(err)
		}
		env, err := marshalEnvelope(r)
		if err != nil {
			t.Fatal(err)
		}
		sid := "jet-initiator"
		j := &jingle.Jingle{Action: jingle.ActionSessionInitiate, Initiator: p.c.jid.String(), SID: sid,
			Contents: []jingle.Content{{Creator: "initiator", Name: "file", Senders: jingle.SendersInitiator,
				FileDesc: &jingle.FileDescription{File: jingle.File{Name: "x.bin", Size: "4"}},
				IBB:      &jingle.IBBTransport{SID: "ibb-jet-initiator", BlockSize: 4096},
				Security: &jingle.Security{Name: "file", Cipher: jingle.CipherAES128GCM, Type: omemo.AxolotlNS, Envelope: env},
			}},
		}
		p.write(peerSetFrom(t, "fi1", p.c.jid.String(), j))
		p.result("fi1")
		term := p.readJingle(jingle.ActionSessionTerminate)
		if term.Jingle.SID != sid || term.Jingle.Reason == nil || term.Jingle.Reason.Condition != string(ReasonSecurityError) {
			t.Fatalf("got terminate %+v, want sid %s reason %s", term.Jingle, sid, ReasonSecurityError)
		}
		wantNoFileOffer(t, p.ch)
	})

	t.Run("initiator_mismatch", func(t *testing.T) {

		t.Parallel()
		p := newCallPeer(t)
		n := newOMEMONet()
		addToNet(t, n, p.c)
		carolM, _ := n.add(t, "carol@example.net", nil, 0)
		meet(t, carolM, omemoAxolotl, p.c.omemo)
		meet(t, p.c.omemo, omemoAxolotl, carolM)
		seedOMEMOSession(t, p, carolM)

		bobM, _ := n.add(t, omemoBob, nil, carolM.own.DeviceID)
		meet(t, p.c.omemo, omemoAxolotl, bobM)

		r, _, err := carolM.jetEnvelope(context.Background(), p.c.omemo.bare, jetKey{key: bytes.Repeat([]byte{7}, 16), iv: bytes.Repeat([]byte{8}, 12)})
		if err != nil {
			t.Fatal(err)
		}
		env, err := marshalEnvelope(r)
		if err != nil {
			t.Fatal(err)
		}
		sid := "jet-initiator-mismatch"
		j := &jingle.Jingle{Action: jingle.ActionSessionInitiate, Initiator: carolM.bare, SID: sid,
			Contents: []jingle.Content{{Creator: "initiator", Name: "file", Senders: jingle.SendersInitiator,
				FileDesc: &jingle.FileDescription{File: jingle.File{Name: "x.bin", Size: "4"}},
				IBB:      &jingle.IBBTransport{SID: "ibb-jet-initiator-mismatch", BlockSize: 4096},
				Security: &jingle.Security{Name: "file", Cipher: jingle.CipherAES128GCM, Type: omemo.AxolotlNS, Envelope: env},
			}},
		}
		p.write(peerSet(t, "fi1", j))
		p.result("fi1")
		term := p.readJingle(jingle.ActionSessionTerminate)
		if term.Jingle.SID != sid || term.Jingle.Reason == nil || term.Jingle.Reason.Condition != string(ReasonSecurityError) {
			t.Fatalf("got terminate %+v, want sid %s reason %s", term.Jingle, sid, ReasonSecurityError)
		}
		wantNoFileOffer(t, p.ch)
	})
}

func TestXEP0391_7_TagMismatch(t *testing.T) {
	t.Parallel()
	runCase := func(t *testing.T, flipIdx func(wire []byte) int) {
		p := newCallPeer(t)
		data := []byte("mismatch me if you can, twelve bytes more")
		sid, ibbSID := "jet-mismatch", "ibb-jet-mismatch"
		j, key, iv, _ := jetTestOffer(t, p, sid, ibbSID, int64(len(data)), "")
		p.write(peerSet(t, "fi1", j))
		p.result("fi1")
		nextEvent[FileOffer](t, p.ch)

		var w syncBuf
		verCh, errCh := make(chan bool, 1), make(chan error, 1)
		go func() {
			v, err := p.c.ReceiveFile(context.Background(), sid, &w, 0)
			verCh <- v
			errCh <- err
		}()
		p.ack(p.readJingle(jingle.ActionSessionAccept))
		p.write(ibbIQ("op1", ibbOpenXML(ibbSID, 4096)))
		p.result("op1")

		wire := jetWire(t, key, iv, data)
		wire[flipIdx(wire)] ^= 1
		p.write(ibbIQ("d0", ibbDataXML(ibbSID, "0", wire)))
		p.result("d0")

		term := p.readJingle(jingle.ActionSessionTerminate)
		if term.Jingle.Reason == nil || term.Jingle.Reason.Condition != string(ReasonMediaError) {
			t.Fatalf("got terminate %+v, want media-error", term.Jingle)
		}
		verified, err := <-verCh, <-errCh
		if verified || !errors.Is(err, ErrFileMismatch) {
			t.Fatalf("got verified %v err %v, want false, ErrFileMismatch", verified, err)
		}
	}
	t.Run("ciphertext_byte", func(t *testing.T) {
		t.Parallel()
		runCase(t, func(wire []byte) int { return 0 })
	})
	t.Run("tag_byte", func(t *testing.T) {
		t.Parallel()
		runCase(t, func(wire []byte) int { return len(wire) - 1 })
	})

	t.Run("too_many_bytes", func(t *testing.T) {
		t.Parallel()
		p := newCallPeer(t)
		data := []byte("short")
		sid, ibbSID := "jet-toolarge", "ibb-jet-toolarge"
		j, key, iv, _ := jetTestOffer(t, p, sid, ibbSID, int64(len(data)), "")
		p.write(peerSet(t, "fi1", j))
		p.result("fi1")
		nextEvent[FileOffer](t, p.ch)

		var w syncBuf
		verCh, errCh := make(chan bool, 1), make(chan error, 1)
		go func() {
			v, err := p.c.ReceiveFile(context.Background(), sid, &w, 0)
			verCh <- v
			errCh <- err
		}()
		p.ack(p.readJingle(jingle.ActionSessionAccept))
		p.write(ibbIQ("op1", ibbOpenXML(ibbSID, 4096)))
		p.result("op1")

		wire := jetWire(t, key, iv, data)
		wire = append(wire, 0)
		p.write(ibbIQ("d0", ibbDataXML(ibbSID, "0", wire)))
		if _, cond := p.readReply("d0"); cond != string(stanza.NotAcceptable) {
			t.Fatalf("got %q, want not-acceptable", cond)
		}
		c := p.read()
		if c.XMLName.Local != "iq" || c.IBBClose == nil {
			t.Fatalf("got %s %+v, want an ibb close", c.XMLName.Local, c)
		}
		term := p.readJingle(jingle.ActionSessionTerminate)
		detail := xml.Name{Space: jingle.NSFileErrors, Local: "file-too-large"}
		if term.Jingle.Reason == nil || term.Jingle.Reason.Condition != string(ReasonMediaError) || term.Jingle.Reason.Detail != detail {
			t.Fatalf("got terminate %+v, want media-error, detail %+v", term.Jingle, detail)
		}
		verified, err := <-verCh, <-errCh
		var te *TransferEndedError
		if verified || !errors.As(err, &te) || te.Reason != ReasonMediaError {
			t.Fatalf("got verified %v err %v, want false, *TransferEndedError media-error", verified, err)
		}
	})
}

func TestXEP0391_3_EndedWhileDecrypting(t *testing.T) {
	t.Parallel()
	for _, which := range []string{"peer_terminate", "new_session"} {
		t.Run(which, func(t *testing.T) {
			t.Parallel()
			p := newCallPeer(t)
			data := []byte("held")
			sid, ibbSID := "jet-hold-"+which, "ibb-jet-hold-"+which
			j, _, _, _ := jetTestOffer(t, p, sid, ibbSID, int64(len(data)), "")

			n := cap(p.c.decryptSlots)
			for range n {
				p.c.decryptSlots <- struct{}{}
			}
			defer func() {
				for range n {
					<-p.c.decryptSlots
				}
			}()

			p.write(peerSet(t, "fi1", j))
			p.result("fi1")

			switch which {
			case "peer_terminate":
				term := &jingle.Jingle{Action: jingle.ActionSessionTerminate, SID: sid, Reason: &jingle.Reason{Condition: string(ReasonCancel)}}
				p.write(peerSet(t, "term1", term))
				p.result("term1")
			case "new_session":
				p.c.mu.Lock()
				p.c.endXfers(ReasonConnectivityError)
				p.c.mu.Unlock()
			}
			noEvent(t, p.ch)
			p.quiet()
		})
	}
}

func TestXEP0391_3_PendingKeyNotAnswerable(t *testing.T) {
	t.Parallel()
	p := newCallPeer(t)
	data := []byte("pending")
	sid, ibbSID := "jet-pending", "ibb-jet-pending"
	j, _, _, _ := jetTestOffer(t, p, sid, ibbSID, int64(len(data)), "")

	n := cap(p.c.decryptSlots)
	for range n {
		p.c.decryptSlots <- struct{}{}
	}
	defer func() {
		for range n {
			<-p.c.decryptSlots
		}
	}()

	p.write(peerSet(t, "fi1", j))
	p.result("fi1")

	if err := p.c.RejectFile(sid, ""); !errors.Is(err, ErrNotFound) {
		t.Fatalf("RejectFile = %v, want ErrNotFound", err)
	}
	if _, ok := p.c.PendingFileOffer(sid); ok {
		t.Fatal("PendingFileOffer ok = true, want false while keyPending")
	}
	var w syncBuf
	if _, err := p.c.ReceiveFile(context.Background(), sid, &w, 0); !errors.Is(err, ErrNotFound) {
		t.Fatalf("ReceiveFile = %v, want ErrNotFound", err)
	}
}

func TestXEP0391_3_FileOfferEndedErr(t *testing.T) {
	t.Parallel()
	p := newCallPeer(t)
	n := newOMEMONet()
	addToNet(t, n, p.c)
	m, _ := n.add(t, omemoBob, nil, 0)
	meet(t, p.c.omemo, omemoAxolotl, m)
	dave, _ := n.add(t, "dave@example.net", nil, 0)
	meet(t, m, omemoAxolotl, dave)
	r, _, err := m.jetEnvelope(context.Background(), dave.bare, jetKey{key: bytes.Repeat([]byte{7}, 16), iv: bytes.Repeat([]byte{8}, 12)})
	if err != nil {
		t.Fatal(err)
	}
	env, err := marshalEnvelope(r)
	if err != nil {
		t.Fatal(err)
	}
	sid := "jet-no-key"
	j := &jingle.Jingle{Action: jingle.ActionSessionInitiate, Initiator: callPeerJID, SID: sid,
		Contents: []jingle.Content{{Creator: "initiator", Name: "file", Senders: jingle.SendersInitiator,
			FileDesc: &jingle.FileDescription{File: jingle.File{Name: "x.bin", Size: "4"}},
			IBB:      &jingle.IBBTransport{SID: "ibb-jet-no-key", BlockSize: 4096},
			Security: &jingle.Security{Name: "file", Cipher: jingle.CipherAES128GCM, Type: omemo.AxolotlNS, Envelope: env},
		}},
	}
	p.write(peerSet(t, "fi1", j))
	p.result("fi1")
	term := p.readJingle(jingle.ActionSessionTerminate)
	if term.Jingle.SID != sid || term.Jingle.Reason == nil || term.Jingle.Reason.Condition != string(ReasonSecurityError) {
		t.Fatalf("got terminate %+v, want sid %s reason %s", term.Jingle, sid, ReasonSecurityError)
	}
	ev := nextEvent[FileOfferEnded](t, p.ch)
	if ev.SID != sid || ev.Reason != ReasonSecurityError || !errors.Is(ev.Err, ErrNotForDevice) {
		t.Fatalf("got %+v, want sid %s reason security-error err ErrNotForDevice", ev, sid)
	}
}

func TestXEP0391_3_KeyExchangeReply(t *testing.T) {
	t.Parallel()
	p := newCallPeer(t)
	p.c.mu.Lock()
	p.c.contacts[omemoBob] = "both"
	p.c.mu.Unlock()
	n := newOMEMONet()
	addToNet(t, n, p.c)
	m, _ := n.add(t, omemoBob, nil, 0)
	meet(t, m, omemoAxolotl, p.c.omemo)
	meet(t, p.c.omemo, omemoAxolotl, m)

	key, iv := bytes.Repeat([]byte{7}, 16), bytes.Repeat([]byte{8}, 12)
	r, _, err := m.jetEnvelope(context.Background(), p.c.omemo.bare, jetKey{key: key, iv: iv})
	if err != nil {
		t.Fatal(err)
	}
	env, err := marshalEnvelope(r)
	if err != nil {
		t.Fatal(err)
	}
	sid, ibbSID := "jet-kex", "ibb-jet-kex"
	j := &jingle.Jingle{Action: jingle.ActionSessionInitiate, Initiator: callPeerJID, SID: sid,
		Contents: []jingle.Content{{Creator: "initiator", Name: "file", Senders: jingle.SendersInitiator,
			FileDesc: &jingle.FileDescription{File: jingle.File{Name: "x.bin", Size: "4"}},
			IBB:      &jingle.IBBTransport{SID: ibbSID, BlockSize: 4096},
			Security: &jingle.Security{Name: "file", Cipher: jingle.CipherAES128GCM, Type: omemo.AxolotlNS, Envelope: env},
		}},
	}
	p.write(peerSet(t, "fi1", j))

	var sawResult, sawEmpty bool
	for i := 0; i < 2; i++ {
		s := p.read()
		switch {
		case s.XMLName.Local == "iq" && s.ID == "fi1" && s.Type == "result":
			sawResult = true
		case s.XMLName.Local == "message" && s.Type == "chat" && s.To == m.bare &&
			s.Store != nil && s.JMI != nil && s.JMI.XMLName.Local == "encrypted":
			sawEmpty = true
		default:
			t.Fatalf("read %s id %q type %q, want the fi1 result or the empty OMEMO reply", s.XMLName.Local, s.ID, s.Type)
		}
	}
	if !sawResult || !sawEmpty {
		t.Fatalf("got result %v, empty reply %v, want both", sawResult, sawEmpty)
	}

	ev := nextEvent[FileOffer](t, p.ch)
	if ev.SID != sid {
		t.Fatalf("got FileOffer sid %q, want %q", ev.SID, sid)
	}
}

func TestXEP0391_7_ClosedEarly(t *testing.T) {
	t.Parallel()
	p := newCallPeer(t)
	data := []byte("sixteen bytes!!!")
	sid, ibbSID := "jet-closed-early", "ibb-jet-closed-early"
	j, key, iv, _ := jetTestOffer(t, p, sid, ibbSID, int64(len(data)), "")
	p.write(peerSet(t, "fi1", j))
	p.result("fi1")
	nextEvent[FileOffer](t, p.ch)

	var w syncBuf
	verCh, errCh := make(chan bool, 1), make(chan error, 1)
	go func() {
		v, err := p.c.ReceiveFile(context.Background(), sid, &w, 0)
		verCh <- v
		errCh <- err
	}()
	p.ack(p.readJingle(jingle.ActionSessionAccept))
	p.write(ibbIQ("op1", ibbOpenXML(ibbSID, 4096)))
	p.result("op1")

	wire := jetWire(t, key, iv, data)

	p.write(ibbIQ("d0", ibbDataXML(ibbSID, "0", wire[:len(data)])))
	p.result("d0")
	p.write(ibbIQ("cl1", `<close xmlns="http://jabber.org/protocol/ibb" sid="`+ibbSID+`"/>`))
	p.result("cl1")

	term := p.readJingle(jingle.ActionSessionTerminate)
	if term.Jingle.Reason == nil || term.Jingle.Reason.Condition != string(ReasonFailedTransport) {
		t.Fatalf("got terminate %+v, want failed-transport (closed early)", term.Jingle)
	}
	verified, err := <-verCh, <-errCh
	var te *TransferEndedError
	if verified || !errors.As(err, &te) || te.Reason != ReasonFailedTransport {
		t.Fatalf("got verified %v err %v, want false, *TransferEndedError failed-transport", verified, err)
	}
}
