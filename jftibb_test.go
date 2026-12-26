// SPDX-License-Identifier: AGPL-3.0-only

package bisat

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/xml"
	"errors"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/confund0/siproxygo-lib/internal/jingle"
	"github.com/confund0/siproxygo-lib/internal/xmpp/stanza"
)

type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuf) Bytes() []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Bytes()
}

func ibbOpenXML(sid string, block int) string {
	return `<open xmlns="http://jabber.org/protocol/ibb" block-size="` + strconv.Itoa(block) + `" sid="` + sid + `"/>`
}

func ibbDataXML(sid, seq string, data []byte) string {
	return `<data xmlns="http://jabber.org/protocol/ibb" seq="` + seq + `" sid="` + sid + `">` + base64.StdEncoding.EncodeToString(data) + `</data>`
}

func ibbIQFrom(id, from, inner string) string {
	return `<iq xmlns="jabber:client" type="set" id="` + id + `" from="` + from + `" to="alice@example.net/phone">` + inner + `</iq>`
}

func checksumXML(content string, data []byte) string {
	sum := sha256.Sum256(data)
	return `<checksum xmlns="urn:xmpp:jingle:apps:file-transfer:5" name="` + content + `"><file>` +
		`<hash xmlns="urn:xmpp:hashes:2" algo="sha-1">` + base64.StdEncoding.EncodeToString(make([]byte, 20)) + `</hash>` +
		`<hash xmlns="urn:xmpp:hashes:2" algo="sha-256">` + base64.StdEncoding.EncodeToString(sum[:]) + `</hash></file></checksum>`
}

func TestXEP0234_6_1_ReceiveFile(t *testing.T) {
	t.Parallel()
	p := newCallPeer(t)

	sid, ibbSID := "recv-1", "ibb-recv1"
	offer := fileOfferJingle(sid, ibbSID, 8192)
	offer.Contents[0].FileDesc.File.Size = "10192"
	offer.Contents[0].FileDesc.File.Hashes = nil
	p.write(peerSet(t, "fi1", offer))
	p.result("fi1")
	nextEvent[FileOffer](t, p.ch)

	data := make([]byte, 10192)
	if _, err := rand.Read(data); err != nil {
		t.Fatal(err)
	}
	var w syncBuf
	verCh, errCh := make(chan bool, 1), make(chan error, 1)
	go func() {
		v, err := p.c.ReceiveFile(context.Background(), sid, &w, 0)
		verCh <- v
		errCh <- err
	}()

	accept := p.readJingle(jingle.ActionSessionAccept)
	if accept.Jingle.Responder != "alice@example.net/phone" || len(accept.Jingle.Contents) != 1 {
		t.Fatalf("got accept %+v, want one content with our responder", accept.Jingle)
	}
	ct := accept.Jingle.Contents[0]
	wantCt := offer.Contents[0]
	if ct.Creator != wantCt.Creator || ct.Name != wantCt.Name || ct.Senders != wantCt.Senders || ct.FileDesc == nil {
		t.Fatalf("got content %+v, want creator/name/senders %s/%s/%s and a description", ct, wantCt.Creator, wantCt.Name, wantCt.Senders)
	}
	if ct.IBB == nil || ct.IBB.SID != ibbSID || ct.IBB.BlockSize != 4096 {
		t.Fatalf("got ibb %+v, want sid %s block-size 4096", ct.IBB, ibbSID)
	}
	p.ack(accept)

	p.write(ibbIQ("op1", ibbOpenXML(ibbSID, 4096)))
	p.result("op1")

	blocks := [][]byte{data[:4096], data[4096:8192], data[8192:]}
	for i, b := range blocks {
		id := "d" + strconv.Itoa(i)
		p.write(ibbIQ(id, ibbDataXML(ibbSID, strconv.Itoa(i), b)))
		p.result(id)
	}

	p.write(jingleIQ("cs1", sid, jingle.ActionSessionInfo, checksumXML(wantCt.Name, data)))
	p.result("cs1")

	recv := p.readJingle(jingle.ActionSessionInfo)
	if recv.Jingle.Received == nil || recv.Jingle.Received.Creator != wantCt.Creator || recv.Jingle.Received.Name != wantCt.Name {
		t.Fatalf("got %+v, want received %s/%s", recv.Jingle.Received, wantCt.Creator, wantCt.Name)
	}
	term := p.readJingle(jingle.ActionSessionTerminate)
	if term.Jingle.Reason == nil || term.Jingle.Reason.Condition != string(ReasonSuccess) {
		t.Fatalf("got terminate %+v, want success", term.Jingle)
	}

	verified, err := <-verCh, <-errCh
	if !verified || err != nil {
		t.Fatalf("got verified %v err %v, want true, nil", verified, err)
	}
	if !bytes.Equal(w.Bytes(), data) {
		t.Fatal("received bytes do not match what was sent")
	}

	t.Run("hash_in_offer_no_checksum", func(t *testing.T) {
		p := newCallPeer(t)
		sid, ibbSID := "recv-2", "ibb-recv2"
		small := make([]byte, 50)
		if _, err := rand.Read(small); err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(small)
		offer := fileOfferJingle(sid, ibbSID, 8192)
		offer.Contents[0].FileDesc.File.Size = "50"
		offer.Contents[0].FileDesc.File.Hashes = []jingle.Hash{{Algo: "sha-256", Value: base64.StdEncoding.EncodeToString(sum[:])}}
		p.write(peerSet(t, "fi2", offer))
		p.result("fi2")
		nextEvent[FileOffer](t, p.ch)

		var w syncBuf
		verCh, errCh := make(chan bool, 1), make(chan error, 1)
		go func() {
			v, err := p.c.ReceiveFile(context.Background(), sid, &w, 0)
			verCh <- v
			errCh <- err
		}()
		p.ack(p.readJingle(jingle.ActionSessionAccept))
		p.write(ibbIQ("op2", ibbOpenXML(ibbSID, 4096)))
		p.result("op2")
		p.write(ibbIQ("rd0", ibbDataXML(ibbSID, "0", small)))
		p.result("rd0")
		p.readJingle(jingle.ActionSessionInfo)
		p.readJingle(jingle.ActionSessionTerminate)

		verified, err := <-verCh, <-errCh
		if !verified || err != nil {
			t.Fatalf("got verified %v err %v, want true, nil", verified, err)
		}
	})
}

func badXfer(t *testing.T, skipOpen bool) (p *callPeer, sid, ibbSID string, verCh chan bool, errCh chan error, cancel context.CancelFunc) {
	t.Helper()
	p = newCallPeer(t)
	sid, ibbSID = "bad-sid", "bad-ibb"
	p.write(peerSet(t, "of", fileOfferJingle(sid, ibbSID, 8192)))
	p.result("of")
	nextEvent[FileOffer](t, p.ch)

	var ctx context.Context
	ctx, cancel = context.WithCancel(context.Background())
	verCh, errCh = make(chan bool, 1), make(chan error, 1)
	go func() {
		v, err := p.c.ReceiveFile(ctx, sid, &syncBuf{}, 0)
		verCh <- v
		errCh <- err
	}()
	p.readJingle(jingle.ActionSessionAccept)
	if !skipOpen {
		p.write(ibbIQ("op", ibbOpenXML(ibbSID, 4096)))
		p.result("op")
	}
	return
}

func wantEnds(t *testing.T, p *callPeer, id, cond string, closeWant bool, errCh chan error) {
	t.Helper()
	if _, gotCond := p.readReply(id); gotCond != cond {
		t.Fatalf("got %q, want %s", gotCond, cond)
	}
	if closeWant {
		c := p.read()
		if c.XMLName.Local != "iq" || c.IBBClose == nil {
			t.Fatalf("got %s %+v, want an ibb close", c.XMLName.Local, c)
		}
	}
	term := p.readJingle(jingle.ActionSessionTerminate)
	if term.Jingle.Reason == nil || term.Jingle.Reason.Condition != string(ReasonFailedTransport) {
		t.Fatalf("got terminate %+v, want failed-transport", term.Jingle)
	}
	err := <-errCh
	var te *TransferEndedError
	if !errors.As(err, &te) || te.Reason != ReasonFailedTransport || te.By != CallEndedByLocal {
		t.Fatalf("got err %v, want *TransferEndedError failed-transport by local", err)
	}
}

func wantGoesOn(t *testing.T, p *callPeer, id, cond string) {
	t.Helper()
	if _, gotCond := p.readReply(id); gotCond != cond {
		t.Fatalf("got %q, want %s", gotCond, cond)
	}
}

func goodBlockThenCancel(t *testing.T, p *callPeer, ibbSID string, errCh chan error, cancel context.CancelFunc) {
	t.Helper()
	p.write(ibbIQ("good", ibbDataXML(ibbSID, "0", []byte("ok"))))
	p.result("good")
	cancel()
	term := p.readJingle(jingle.ActionSessionTerminate)
	if term.Jingle.Reason == nil || term.Jingle.Reason.Condition != string(ReasonCancel) {
		t.Fatalf("got terminate %+v, want cancel", term.Jingle)
	}
	if err := <-errCh; !errors.Is(err, context.Canceled) {
		t.Fatalf("got err %v, want context.Canceled", err)
	}
}

func TestXEP0047_2_2_BadPackets(t *testing.T) {
	t.Parallel()

	t.Run("data_wrong_jid", func(t *testing.T) {
		t.Parallel()
		p, _, ibbSID, _, errCh, cancel := badXfer(t, false)
		defer cancel()
		p.write(ibbIQFrom("wj1", "bob@example.net/other", ibbDataXML(ibbSID, "0", []byte("x"))))
		wantGoesOn(t, p, "wj1", string(stanza.ItemNotFound))
		goodBlockThenCancel(t, p, ibbSID, errCh, cancel)
	})

	t.Run("unknown_ibb_sid", func(t *testing.T) {
		t.Parallel()
		p, _, ibbSID, _, errCh, cancel := badXfer(t, false)
		defer cancel()
		p.write(ibbIQ("us1", ibbDataXML("no-such-sid", "0", []byte("x"))))
		wantGoesOn(t, p, "us1", string(stanza.ItemNotFound))
		goodBlockThenCancel(t, p, ibbSID, errCh, cancel)
	})

	t.Run("seq_1_first", func(t *testing.T) {
		t.Parallel()
		p, _, ibbSID, _, errCh, cancel := badXfer(t, false)
		defer cancel()
		p.write(ibbIQ("s1", ibbDataXML(ibbSID, "1", []byte("x"))))
		wantEnds(t, p, "s1", string(stanza.UnexpectedRequest), true, errCh)
	})

	t.Run("seq_0_twice", func(t *testing.T) {
		t.Parallel()
		p, _, ibbSID, _, errCh, cancel := badXfer(t, false)
		defer cancel()
		p.write(ibbIQ("sd1", ibbDataXML(ibbSID, "0", []byte("x"))))
		p.result("sd1")
		p.write(ibbIQ("sd2", ibbDataXML(ibbSID, "0", []byte("y"))))
		wantEnds(t, p, "sd2", string(stanza.UnexpectedRequest), true, errCh)
	})

	base64Cases := []struct{ name, data string }{
		{"newline_inside", "AAAA\nAAAA"},
		{"bad_padding_eq", "=A=="},
		{"bad_padding_bits", "eB=="},
		{"non_alphabet", "AA!A"},
	}
	for _, c := range base64Cases {
		t.Run("base64_"+c.name, func(t *testing.T) {
			t.Parallel()
			p, _, ibbSID, _, errCh, cancel := badXfer(t, false)
			defer cancel()
			inner := `<data xmlns="http://jabber.org/protocol/ibb" seq="0" sid="` + ibbSID + `">` + c.data + `</data>`
			p.write(ibbIQ("b1", inner))
			wantEnds(t, p, "b1", string(stanza.BadRequest), true, errCh)
		})
	}

	t.Run("4097_bytes", func(t *testing.T) {
		t.Parallel()
		p, _, ibbSID, _, errCh, cancel := badXfer(t, false)
		defer cancel()
		big := make([]byte, 4097)
		p.write(ibbIQ("big1", ibbDataXML(ibbSID, "0", big)))
		wantEnds(t, p, "big1", string(stanza.BadRequest), true, errCh)
	})

	t.Run("data_before_open", func(t *testing.T) {
		t.Parallel()
		p, _, ibbSID, _, errCh, cancel := badXfer(t, true)
		defer cancel()
		p.write(ibbIQ("do1", ibbDataXML(ibbSID, "0", []byte("x"))))
		wantEnds(t, p, "do1", string(stanza.UnexpectedRequest), false, errCh)
	})

	t.Run("open_block_size", func(t *testing.T) {
		t.Parallel()
		p, _, ibbSID, _, errCh, cancel := badXfer(t, true)
		defer cancel()
		p.write(ibbIQ("ob1", ibbOpenXML(ibbSID, 8192)))
		wantEnds(t, p, "ob1", string(stanza.ResourceConstraint), false, errCh)
	})

	t.Run("open_stanza_message", func(t *testing.T) {
		t.Parallel()
		p, _, ibbSID, _, errCh, cancel := badXfer(t, true)
		defer cancel()
		inner := `<open xmlns="http://jabber.org/protocol/ibb" block-size="4096" sid="` + ibbSID + `" stanza="message"/>`
		p.write(ibbIQ("om1", inner))
		wantEnds(t, p, "om1", string(stanza.NotAcceptable), false, errCh)
	})

	t.Run("second_open", func(t *testing.T) {
		t.Parallel()
		p, _, ibbSID, _, errCh, cancel := badXfer(t, false)
		defer cancel()
		p.write(ibbIQ("so1", ibbOpenXML(ibbSID, 4096)))
		wantGoesOn(t, p, "so1", string(stanza.BadRequest))
		goodBlockThenCancel(t, p, ibbSID, errCh, cancel)
	})

	t.Run("offer_block_size_over_65535", func(t *testing.T) {
		t.Parallel()
		p := newCallPeer(t)
		sid := "big-block"
		p.write(peerSet(t, "bb1", fileOfferJingle(sid, "ibb-big", 70000)))
		p.result("bb1")
		term := p.readJingle(jingle.ActionSessionTerminate)
		if term.Jingle.Reason == nil || term.Jingle.Reason.Condition != string(ReasonFailedApplication) {
			t.Fatalf("got terminate %+v, want failed-application", term.Jingle)
		}
		noEvent(t, p.ch)
	})

	t.Run("close_early", func(t *testing.T) {
		t.Parallel()
		p, _, ibbSID, _, errCh, cancel := badXfer(t, false)
		defer cancel()
		p.write(ibbIQ("ce1", `<close xmlns="http://jabber.org/protocol/ibb" sid="`+ibbSID+`"/>`))
		p.result("ce1")
		term := p.readJingle(jingle.ActionSessionTerminate)
		if term.Jingle.Reason == nil || term.Jingle.Reason.Condition != string(ReasonFailedTransport) || term.Jingle.Reason.Text != "closed early" {
			t.Fatalf("got terminate %+v, want failed-transport, text closed early", term.Jingle)
		}
		err := <-errCh
		var te *TransferEndedError
		if !errors.As(err, &te) || te.Reason != ReasonFailedTransport || te.By != CallEndedByLocal {
			t.Fatalf("got err %v, want *TransferEndedError failed-transport by local", err)
		}
	})

	t.Run("data_after_close", func(t *testing.T) {
		t.Parallel()
		p := newCallPeer(t)
		sid, ibbSID := "close-then-data", "ibb-close-then-data"
		data := []byte("exactly the declared size")
		offer := fileOfferJingle(sid, ibbSID, 8192)
		offer.Contents[0].FileDesc.File.Size = strconv.Itoa(len(data))
		offer.Contents[0].FileDesc.File.Hashes = nil
		p.write(peerSet(t, "of", offer))
		p.result("of")
		nextEvent[FileOffer](t, p.ch)

		w := &blockWriter{release: make(chan struct{})}
		t.Cleanup(func() { close(w.release) })
		go func() { p.c.ReceiveFile(context.Background(), sid, w, 0) }()
		p.ack(p.readJingle(jingle.ActionSessionAccept))
		p.write(ibbIQ("op", ibbOpenXML(ibbSID, 4096)))
		p.result("op")

		p.write(ibbIQ("d0", ibbDataXML(ibbSID, "0", data)))
		p.write(ibbIQ("cl", `<close xmlns="http://jabber.org/protocol/ibb" sid="`+ibbSID+`"/>`))
		p.result("cl")
		p.write(ibbIQ("d1", ibbDataXML(ibbSID, "1", []byte("more"))))
		if _, cond := p.readReply("d1"); cond != string(stanza.ItemNotFound) {
			t.Fatalf("got cond %q, want item-not-found", cond)
		}
	})

	t.Run("seq_wrap", func(t *testing.T) {
		t.Parallel()
		for _, second := range []string{"0", "65536"} {
			t.Run(second, func(t *testing.T) {
				t.Parallel()
				p, sid, ibbSID, verCh, errCh, cancel := badXfer(t, false)
				defer cancel()
				p.c.mu.Lock()
				p.c.xfers[sid].nextSeq = 65535
				p.c.mu.Unlock()

				p.write(ibbIQ("sw1", ibbDataXML(ibbSID, "65535", []byte("a"))))
				p.result("sw1")
				p.write(ibbIQ("sw2", ibbDataXML(ibbSID, second, []byte("b"))))
				p.result("sw2")

				cancel()
				term := p.readJingle(jingle.ActionSessionTerminate)
				if term.Jingle.Reason == nil || term.Jingle.Reason.Condition != string(ReasonCancel) {
					t.Fatalf("got terminate %+v, want cancel", term.Jingle)
				}
				<-verCh
				if err := <-errCh; !errors.Is(err, context.Canceled) {
					t.Fatalf("got err %v, want context.Canceled", err)
				}
			})
		}
	})
}

func hashChecksumXML(content, algo string, digest []byte) string {
	return `<checksum xmlns="urn:xmpp:jingle:apps:file-transfer:5" name="` + content + `"><file>` +
		`<hash xmlns="urn:xmpp:hashes:2" algo="` + algo + `">` + base64.StdEncoding.EncodeToString(digest) + `</hash></file></checksum>`
}

func checksumXfer(t *testing.T, sid, ibbSID string, data []byte, noHash bool, hashUsed string) (p *callPeer, verCh chan bool, errCh chan error) {
	t.Helper()
	p = newCallPeer(t)
	offer := fileOfferJingle(sid, ibbSID, 8192)
	offer.Contents[0].FileDesc.File.Size = strconv.Itoa(len(data))
	if noHash {
		offer.Contents[0].FileDesc.File.Hashes = nil
	}
	if hashUsed != "" {
		offer.Contents[0].FileDesc.File.HashUsed = []jingle.Hash{{Algo: hashUsed}}
	}
	p.write(peerSet(t, "of", offer))
	p.result("of")
	nextEvent[FileOffer](t, p.ch)

	verCh, errCh = make(chan bool, 1), make(chan error, 1)
	var w syncBuf
	go func() {
		v, err := p.c.ReceiveFile(context.Background(), sid, &w, 0)
		verCh <- v
		errCh <- err
	}()
	p.ack(p.readJingle(jingle.ActionSessionAccept))
	p.write(ibbIQ("op", ibbOpenXML(ibbSID, 4096)))
	p.result("op")
	return
}

func TestXEP0234_8_2_ChecksumCheck(t *testing.T) {
	old := xferChecksumWait
	xferChecksumWait = 50 * time.Millisecond
	t.Cleanup(func() { xferChecksumWait = old })

	t.Run("wrong_hash_after_data", func(t *testing.T) {
		data := []byte("the real content of the file, in full")
		p, verCh, errCh := checksumXfer(t, "cksum-a", "ibb-cksum-a", data, true, "")
		p.write(ibbIQ("d0", ibbDataXML("ibb-cksum-a", "0", data)))
		p.result("d0")
		p.write(jingleIQ("cs", "cksum-a", jingle.ActionSessionInfo, checksumXML("a-file-offer", []byte("not the real content"))))
		p.result("cs")

		term := p.readJingle(jingle.ActionSessionTerminate)
		if term.Jingle.Reason == nil || term.Jingle.Reason.Condition != string(ReasonMediaError) || term.Jingle.Reason.Text != "hash mismatch" {
			t.Fatalf("got terminate %+v, want media-error, text hash mismatch", term.Jingle)
		}
		verified, err := <-verCh, <-errCh
		if verified || !errors.Is(err, ErrFileMismatch) {
			t.Fatalf("got verified %v err %v, want false, ErrFileMismatch", verified, err)
		}
	})

	t.Run("no_hash_no_checksum", func(t *testing.T) {
		data := []byte("no hash anywhere, not in the offer, not in a checksum")
		p, verCh, errCh := checksumXfer(t, "cksum-b", "ibb-cksum-b", data, true, "")
		p.write(ibbIQ("d0", ibbDataXML("ibb-cksum-b", "0", data)))
		p.result("d0")

		recv := p.readJingle(jingle.ActionSessionInfo)
		if recv.Jingle.Received == nil {
			t.Fatalf("got %+v, want a received", recv.Jingle)
		}
		term := p.readJingle(jingle.ActionSessionTerminate)
		if term.Jingle.Reason == nil || term.Jingle.Reason.Condition != string(ReasonSuccess) {
			t.Fatalf("got terminate %+v, want success", term.Jingle)
		}
		verified, err := <-verCh, <-errCh
		if verified || err != nil {
			t.Fatalf("got verified %v err %v, want false, nil", verified, err)
		}
	})

	t.Run("checksum_before_last_block", func(t *testing.T) {
		data := make([]byte, 5000)
		if _, err := rand.Read(data); err != nil {
			t.Fatal(err)
		}
		p, verCh, errCh := checksumXfer(t, "cksum-c", "ibb-cksum-c", data, true, "")
		p.write(ibbIQ("d0", ibbDataXML("ibb-cksum-c", "0", data[:4096])))
		p.result("d0")
		p.write(jingleIQ("cs", "cksum-c", jingle.ActionSessionInfo, checksumXML("a-file-offer", data)))
		p.result("cs")
		p.write(ibbIQ("d1", ibbDataXML("ibb-cksum-c", "1", data[4096:])))
		p.result("d1")

		recv := p.readJingle(jingle.ActionSessionInfo)
		if recv.Jingle.Received == nil {
			t.Fatalf("got %+v, want a received", recv.Jingle)
		}
		term := p.readJingle(jingle.ActionSessionTerminate)
		if term.Jingle.Reason == nil || term.Jingle.Reason.Condition != string(ReasonSuccess) {
			t.Fatalf("got terminate %+v, want success", term.Jingle)
		}
		verified, err := <-verCh, <-errCh
		if !verified || err != nil {
			t.Fatalf("got verified %v err %v, want true, nil", verified, err)
		}
	})

	t.Run("sha1_and_unknown_dropped", func(t *testing.T) {
		data := []byte("sha-1 and an unknown algo never verify anything")
		p, verCh, errCh := checksumXfer(t, "cksum-d", "ibb-cksum-d", data, true, "")
		p.write(ibbIQ("d0", ibbDataXML("ibb-cksum-d", "0", data)))
		p.result("d0")
		csum := `<checksum xmlns="urn:xmpp:jingle:apps:file-transfer:5" name="a-file-offer"><file>` +
			`<hash xmlns="urn:xmpp:hashes:2" algo="sha-1">` + base64.StdEncoding.EncodeToString(make([]byte, 20)) + `</hash>` +
			`<hash xmlns="urn:xmpp:hashes:2" algo="unknown-algo">` + base64.StdEncoding.EncodeToString([]byte("whatever")) + `</hash>` +
			`</file></checksum>`
		p.write(jingleIQ("cs", "cksum-d", jingle.ActionSessionInfo, csum))
		p.result("cs")

		recv := p.readJingle(jingle.ActionSessionInfo)
		if recv.Jingle.Received == nil {
			t.Fatalf("got %+v, want a received", recv.Jingle)
		}
		term := p.readJingle(jingle.ActionSessionTerminate)
		if term.Jingle.Reason == nil || term.Jingle.Reason.Condition != string(ReasonSuccess) {
			t.Fatalf("got terminate %+v, want success", term.Jingle)
		}
		verified, err := <-verCh, <-errCh
		if verified || err != nil {
			t.Fatalf("got verified %v err %v, want false, nil", verified, err)
		}
	})

	t.Run("hash_used_sha512", func(t *testing.T) {
		data := make([]byte, 200)
		if _, err := rand.Read(data); err != nil {
			t.Fatal(err)
		}
		sum := sha512.Sum512(data)
		p, verCh, errCh := checksumXfer(t, "cksum-e", "ibb-cksum-e", data, true, "sha-512")
		p.write(ibbIQ("d0", ibbDataXML("ibb-cksum-e", "0", data[:100])))
		p.result("d0")
		p.write(jingleIQ("cs", "cksum-e", jingle.ActionSessionInfo, hashChecksumXML("a-file-offer", "sha-512", sum[:])))
		p.result("cs")
		p.write(ibbIQ("d1", ibbDataXML("ibb-cksum-e", "1", data[100:])))
		p.result("d1")

		recv := p.readJingle(jingle.ActionSessionInfo)
		if recv.Jingle.Received == nil {
			t.Fatalf("got %+v, want a received", recv.Jingle)
		}
		term := p.readJingle(jingle.ActionSessionTerminate)
		if term.Jingle.Reason == nil || term.Jingle.Reason.Condition != string(ReasonSuccess) {
			t.Fatalf("got terminate %+v, want success", term.Jingle)
		}
		verified, err := <-verCh, <-errCh
		if !verified || err != nil {
			t.Fatalf("got verified %v err %v, want true, nil", verified, err)
		}
	})

	t.Run("whitespace_in_hash_dropped", func(t *testing.T) {
		data := []byte("a value for the whitespace-in-hash dropped test")
		p, verCh, errCh := checksumXfer(t, "cksum-f", "ibb-cksum-f", data, true, "")
		p.write(ibbIQ("d0", ibbDataXML("ibb-cksum-f", "0", data)))
		p.result("d0")
		sum := sha256.Sum256(data)
		b64 := base64.StdEncoding.EncodeToString(sum[:])
		withBreak := b64[:4] + "\r\n" + b64[4:]
		csum := `<checksum xmlns="urn:xmpp:jingle:apps:file-transfer:5" name="a-file-offer"><file>` +
			`<hash xmlns="urn:xmpp:hashes:2" algo="sha-256">` + withBreak + `</hash></file></checksum>`
		p.write(jingleIQ("cs", "cksum-f", jingle.ActionSessionInfo, csum))
		p.result("cs")

		recv := p.readJingle(jingle.ActionSessionInfo)
		if recv.Jingle.Received == nil {
			t.Fatalf("got %+v, want a received", recv.Jingle)
		}
		term := p.readJingle(jingle.ActionSessionTerminate)
		if term.Jingle.Reason == nil || term.Jingle.Reason.Condition != string(ReasonSuccess) {
			t.Fatalf("got terminate %+v, want success", term.Jingle)
		}
		verified, err := <-verCh, <-errCh
		if verified || err != nil {
			t.Fatalf("got verified %v err %v, want false, nil (the whitespace hash is dropped, not matched)", verified, err)
		}
	})

	t.Run("nonzero_padding_bits_dropped", func(t *testing.T) {
		data := []byte("a value for the nonzero-padding-bits dropped test")
		p, verCh, errCh := checksumXfer(t, "cksum-h", "ibb-cksum-h", data, true, "")
		p.write(ibbIQ("d0", ibbDataXML("ibb-cksum-h", "0", data)))
		p.result("d0")
		csum := `<checksum xmlns="urn:xmpp:jingle:apps:file-transfer:5" name="a-file-offer"><file>` +
			`<hash xmlns="urn:xmpp:hashes:2" algo="sha-256">AB==</hash></file></checksum>`
		p.write(jingleIQ("cs", "cksum-h", jingle.ActionSessionInfo, csum))
		p.result("cs")

		recv := p.readJingle(jingle.ActionSessionInfo)
		if recv.Jingle.Received == nil {
			t.Fatalf("got %+v, want a received", recv.Jingle)
		}
		term := p.readJingle(jingle.ActionSessionTerminate)
		if term.Jingle.Reason == nil || term.Jingle.Reason.Condition != string(ReasonSuccess) {
			t.Fatalf("got terminate %+v, want success", term.Jingle)
		}
		verified, err := <-verCh, <-errCh
		if verified || err != nil {
			t.Fatalf("got verified %v err %v, want false, nil (the nonzero-padding-bits hash is dropped, not matched)", verified, err)
		}
	})

	t.Run("invalid_base64_hash_dropped", func(t *testing.T) {
		data := []byte("a value for the invalid-base64-hash dropped test")
		p, verCh, errCh := checksumXfer(t, "cksum-g", "ibb-cksum-g", data, true, "")
		p.write(ibbIQ("d0", ibbDataXML("ibb-cksum-g", "0", data)))
		p.result("d0")
		csum := `<checksum xmlns="urn:xmpp:jingle:apps:file-transfer:5" name="a-file-offer"><file>` +
			`<hash xmlns="urn:xmpp:hashes:2" algo="sha-256">not valid base64!!</hash></file></checksum>`
		p.write(jingleIQ("cs", "cksum-g", jingle.ActionSessionInfo, csum))
		p.result("cs")

		recv := p.readJingle(jingle.ActionSessionInfo)
		if recv.Jingle.Received == nil {
			t.Fatalf("got %+v, want a received", recv.Jingle)
		}
		term := p.readJingle(jingle.ActionSessionTerminate)
		if term.Jingle.Reason == nil || term.Jingle.Reason.Condition != string(ReasonSuccess) {
			t.Fatalf("got terminate %+v, want success", term.Jingle)
		}
		verified, err := <-verCh, <-errCh
		if verified || err != nil {
			t.Fatalf("got verified %v err %v, want false, nil (the bad base64 hash is dropped, not matched)", verified, err)
		}
	})
}

func TestXEP0234_8_2_StaleKickBeforeWait(t *testing.T) {
	old := xferChecksumWait
	xferChecksumWait = 2 * time.Second
	t.Cleanup(func() { xferChecksumWait = old })

	p := newCallPeer(t)
	sid, ibbSID := "cksum-stale", "ibb-cksum-stale"
	data := []byte("the real content of the stale kick test file")
	offer := fileOfferJingle(sid, ibbSID, 8192)
	offer.Contents[0].FileDesc.File.Size = strconv.Itoa(len(data))
	offer.Contents[0].FileDesc.File.Hashes = nil
	p.write(peerSet(t, "of", offer))
	p.result("of")
	nextEvent[FileOffer](t, p.ch)

	w := &blockWriter{release: make(chan struct{})}
	verCh, errCh := make(chan bool, 1), make(chan error, 1)
	go func() {
		v, err := p.c.ReceiveFile(context.Background(), sid, w, 0)
		verCh <- v
		errCh <- err
	}()
	p.ack(p.readJingle(jingle.ActionSessionAccept))
	p.write(ibbIQ("op", ibbOpenXML(ibbSID, 4096)))
	p.result("op")
	p.write(ibbIQ("d0", ibbDataXML(ibbSID, "0", data)))

	rd := p.readAsync()
	select {
	case s := <-rd:
		t.Fatalf("got %+v while the writer blocks, want nothing", s)
	case <-time.After(100 * time.Millisecond):
	}

	p.c.mu.Lock()
	x := p.c.xfers[sid]
	select {
	case x.kick <- struct{}{}:
	default:
	}
	p.c.mu.Unlock()

	close(w.release)
	if s := <-rd; s.ID != "d0" || s.Type != "result" {
		t.Fatalf("got %+v, want a result for d0", s)
	}

	time.Sleep(100 * time.Millisecond)
	p.write(jingleIQ("cs", sid, jingle.ActionSessionInfo, checksumXML("a-file-offer", []byte("not the real content"))))
	p.result("cs")

	term := p.readJingle(jingle.ActionSessionTerminate)
	if term.Jingle.Reason == nil || term.Jingle.Reason.Condition != string(ReasonMediaError) || term.Jingle.Reason.Text != "hash mismatch" {
		t.Fatalf("got terminate %+v, want media-error, text hash mismatch", term.Jingle)
	}
	verified, err := <-verCh, <-errCh
	if verified || !errors.Is(err, ErrFileMismatch) {
		t.Fatalf("got verified %v err %v, want false, ErrFileMismatch", verified, err)
	}
}

func TestXEP0234_8_2_EmptyBlockThenChecksum(t *testing.T) {
	old := xferChecksumWait
	xferChecksumWait = 2 * time.Second
	t.Cleanup(func() { xferChecksumWait = old })
	data := []byte("the real content of the file, in full")
	p, verCh, errCh := checksumXfer(t, "empty-then-cksum", "ibb-empty-then-cksum", data, true, "")
	p.write(ibbIQ("d0", ibbDataXML("ibb-empty-then-cksum", "0", data)))
	p.result("d0")
	time.Sleep(50 * time.Millisecond)
	p.write(ibbIQ("d1", ibbDataXML("ibb-empty-then-cksum", "1", nil)))
	time.Sleep(50 * time.Millisecond)
	p.write(jingleIQ("cs", "empty-then-cksum", jingle.ActionSessionInfo, checksumXML("a-file-offer", data)))
	p.result("cs")
	verified, err := <-verCh, <-errCh
	if !verified || err != nil {
		t.Fatalf("got verified %v err %v, want true, nil", verified, err)
	}
}

func TestXEP0234_8_2_OfferHashMismatchOrder(t *testing.T) {
	t.Parallel()
	p := newCallPeer(t)
	sid, ibbSID := "mismatch-order", "ibb-mismatch-order"
	data := []byte("hello world content")
	offer := fileOfferJingle(sid, ibbSID, 8192)
	offer.Contents[0].FileDesc.File.Size = strconv.Itoa(len(data))
	p.write(peerSet(t, "of", offer))
	p.result("of")
	nextEvent[FileOffer](t, p.ch)

	errCh := make(chan error, 1)
	go func() {
		_, err := p.c.ReceiveFile(context.Background(), sid, &syncBuf{}, 0)
		errCh <- err
	}()
	p.ack(p.readJingle(jingle.ActionSessionAccept))
	p.write(ibbIQ("op", ibbOpenXML(ibbSID, 4096)))
	p.result("op")
	p.write(ibbIQ("d0", ibbDataXML(ibbSID, "0", data)))

	if _, cond := p.readReply("d0"); cond != "" {
		t.Fatalf("got cond %q, want a plain result for d0", cond)
	}
	term := p.readJingle(jingle.ActionSessionTerminate)
	if term.Jingle.Reason == nil || term.Jingle.Reason.Condition != string(ReasonMediaError) || term.Jingle.Reason.Text != "hash mismatch" {
		t.Fatalf("got terminate %+v, want media-error, text hash mismatch", term.Jingle)
	}
	if err := <-errCh; !errors.Is(err, ErrFileMismatch) {
		t.Fatalf("err %v, want ErrFileMismatch", err)
	}
}

func TestXEP0047_2_2_WriteErrOrder(t *testing.T) {
	t.Parallel()
	p := newCallPeer(t)
	sid, ibbSID := "writeerr-order", "ibb-writeerr-order"
	p.write(peerSet(t, "of", fileOfferJingle(sid, ibbSID, 8192)))
	p.result("of")
	nextEvent[FileOffer](t, p.ch)

	go func() { p.c.ReceiveFile(context.Background(), sid, errWriter{errors.New("x")}, 0) }()
	p.ack(p.readJingle(jingle.ActionSessionAccept))
	p.write(ibbIQ("op", ibbOpenXML(ibbSID, 4096)))
	p.result("op")
	p.write(ibbIQ("d0", ibbDataXML(ibbSID, "0", []byte("x"))))

	if _, cond := p.readReply("d0"); cond != string(stanza.ResourceConstraint) {
		t.Fatalf("got cond %q, want resource-constraint", cond)
	}
	term := p.readJingle(jingle.ActionSessionTerminate)
	if term.Jingle.Reason == nil || term.Jingle.Reason.Condition != string(ReasonFailedApplication) || term.Jingle.Reason.Text != "write" {
		t.Fatalf("got terminate %+v, want failed-application, text write", term.Jingle)
	}
}

func TestXEP0047_2_2_HeldBlockReplyOrder(t *testing.T) {
	t.Parallel()
	p := newCallPeer(t)
	sid, ibbSID := "held-order", "ibb-held-order"
	p.write(peerSet(t, "of", fileOfferJingle(sid, ibbSID, 8192)))
	p.result("of")
	nextEvent[FileOffer](t, p.ch)

	w := &blockWriter{release: make(chan struct{})}
	t.Cleanup(func() { close(w.release) })
	go func() { p.c.ReceiveFile(context.Background(), sid, w, 0) }()
	p.ack(p.readJingle(jingle.ActionSessionAccept))
	p.write(ibbIQ("op", ibbOpenXML(ibbSID, 4096)))
	p.result("op")
	p.write(ibbIQ("d0", ibbDataXML(ibbSID, "0", []byte("x"))))

	rd := p.readAsync()
	select {
	case s := <-rd:
		t.Fatalf("got %+v while the writer blocks, want nothing", s)
	case <-time.After(100 * time.Millisecond):
	}

	p.write(ibbIQ("d1", ibbDataXML(ibbSID, "5", []byte("y"))))

	s := <-rd
	if s.XMLName.Local != "iq" || s.ID != "d1" || s.Type != "error" || s.Err == nil || string(s.Err.Condition) != string(stanza.UnexpectedRequest) {
		t.Fatalf("got %s id %q type %q err %+v, want an unexpected-request error for d1", s.XMLName.Local, s.ID, s.Type, s.Err)
	}
	if _, cond := p.readReply("d0"); cond != string(stanza.ItemNotFound) {
		t.Fatalf("got cond %q, want item-not-found for d0 (the block held in Write)", cond)
	}
	c := p.read()
	if c.XMLName.Local != "iq" || c.IBBClose == nil {
		t.Fatalf("got %s %+v, want an ibb close", c.XMLName.Local, c)
	}
	term := p.readJingle(jingle.ActionSessionTerminate)
	if term.Jingle.Reason == nil || term.Jingle.Reason.Condition != string(ReasonFailedTransport) {
		t.Fatalf("got terminate %+v, want failed-transport", term.Jingle)
	}
}

func probeSeq(p *callPeer, n int) []string {
	var out []string
	for i := 0; i < n; i++ {
		s := p.read()
		switch {
		case s.Jingle != nil:
			out = append(out, "jingle:"+s.Jingle.Action)
		case s.IBBClose != nil:
			out = append(out, "ibb-close")
		default:
			out = append(out, s.ID+":"+s.Type)
		}
	}
	return out
}

func TestXEP0047_2_2_NoSecondReply(t *testing.T) {
	p := newCallPeer(t)
	sid, ibbSID := "no-second-reply", "ibb-no-second-reply"
	p.write(peerSet(t, "of", fileOfferJingle(sid, ibbSID, 8192)))
	p.result("of")
	nextEvent[FileOffer](t, p.ch)
	w := &blockWriter{release: make(chan struct{})}
	go func() { p.c.ReceiveFile(context.Background(), sid, w, 0) }()
	p.ack(p.readJingle(jingle.ActionSessionAccept))
	p.write(ibbIQ("op", ibbOpenXML(ibbSID, 4096)))
	p.result("op")
	p.write(ibbIQ("d0", ibbDataXML(ibbSID, "0", []byte("x"))))
	time.Sleep(100 * time.Millisecond)
	p.write(ibbIQ("d1", ibbDataXML(ibbSID, "5", []byte("y"))))
	t.Logf("wire order: %v", probeSeq(p, 4))
	close(w.release)
	p.quiet()
}

func TestXEP0047_2_2_StrayReplyNewSession(t *testing.T) {

	p := newCallPeer(t)
	sid, ibbSID := "stray-reply", "ibb-stray-reply"
	data := []byte("x")
	offer := fileOfferJingle(sid, ibbSID, 8192)
	offer.Contents[0].FileDesc.File.Size = strconv.Itoa(len(data))
	offer.Contents[0].FileDesc.File.Hashes = nil
	p.write(peerSet(t, "of", offer))
	p.result("of")
	nextEvent[FileOffer](t, p.ch)

	old := xferChecksumWait
	xferChecksumWait = 50 * time.Millisecond
	t.Cleanup(func() { xferChecksumWait = old })

	w := &blockWriter{release: make(chan struct{})}
	verCh, errCh := make(chan bool, 1), make(chan error, 1)
	go func() {
		v, err := p.c.ReceiveFile(context.Background(), sid, w, 0)
		verCh <- v
		errCh <- err
	}()
	p.ack(p.readJingle(jingle.ActionSessionAccept))
	p.write(ibbIQ("op", ibbOpenXML(ibbSID, 4096)))
	p.result("op")
	p.write(ibbIQ("d0", ibbDataXML(ibbSID, "0", data)))

	rd := p.readAsync()
	select {
	case s := <-rd:
		t.Fatalf("got %+v while the writer blocks, want nothing", s)
	case <-time.After(100 * time.Millisecond):
	}

	p.c.mu.Lock()
	p.c.smGen++
	p.c.mu.Unlock()

	close(w.release)

	recv := <-rd
	if recv.XMLName.Local != "iq" || recv.Type != "set" || recv.Jingle == nil || recv.Jingle.Action != jingle.ActionSessionInfo || recv.Jingle.Received == nil {
		t.Fatalf("got %+v, want a received session-info, not a reply to d0", recv)
	}
	term := p.readJingle(jingle.ActionSessionTerminate)
	if term.Jingle.Reason == nil || term.Jingle.Reason.Condition != string(ReasonSuccess) {
		t.Fatalf("got terminate %+v, want success", term.Jingle)
	}
	verified, err := <-verCh, <-errCh
	if verified || err != nil {
		t.Fatalf("got verified %v err %v, want false, nil (no hash offered)", verified, err)
	}
}

func TestXEP0234_9_2_TooLarge(t *testing.T) {
	t.Parallel()

	t.Run("second_block_over_size", func(t *testing.T) {
		t.Parallel()
		p := newCallPeer(t)
		sid, ibbSID := "big-a", "ibb-big-a"
		offer := fileOfferJingle(sid, ibbSID, 4096)
		offer.Contents[0].FileDesc.File.Size = "5000"
		p.write(peerSet(t, "of", offer))
		p.result("of")
		nextEvent[FileOffer](t, p.ch)

		var w syncBuf
		verCh, errCh := make(chan bool, 1), make(chan error, 1)
		go func() {
			v, err := p.c.ReceiveFile(context.Background(), sid, &w, 0)
			verCh <- v
			errCh <- err
		}()
		p.ack(p.readJingle(jingle.ActionSessionAccept))
		p.write(ibbIQ("op", ibbOpenXML(ibbSID, 4096)))
		p.result("op")

		p.write(ibbIQ("d0", ibbDataXML(ibbSID, "0", make([]byte, 4096))))
		p.result("d0")
		p.write(ibbIQ("d1", ibbDataXML(ibbSID, "1", make([]byte, 1000))))
		if _, cond := p.readReply("d1"); cond != string(stanza.NotAcceptable) {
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
		if verified || !errors.As(err, &te) || te.Reason != ReasonMediaError || te.By != CallEndedByLocal {
			t.Fatalf("got verified %v err %v, want false, *TransferEndedError media-error by local", verified, err)
		}
		if got := w.Bytes(); len(got) != 4096 {
			t.Fatalf("writer got %d bytes, want only the first 4096", len(got))
		}
	})

	t.Run("peer_closes_early", func(t *testing.T) {
		t.Parallel()
		p := newCallPeer(t)
		sid, ibbSID := "big-b", "ibb-big-b"
		offer := fileOfferJingle(sid, ibbSID, 4096)
		offer.Contents[0].FileDesc.File.Size = "5000"
		p.write(peerSet(t, "of", offer))
		p.result("of")
		nextEvent[FileOffer](t, p.ch)

		errCh := make(chan error, 1)
		go func() {
			_, err := p.c.ReceiveFile(context.Background(), sid, &syncBuf{}, 0)
			errCh <- err
		}()
		p.ack(p.readJingle(jingle.ActionSessionAccept))
		p.write(ibbIQ("op", ibbOpenXML(ibbSID, 4096)))
		p.result("op")
		p.write(ibbIQ("d0", ibbDataXML(ibbSID, "0", make([]byte, 4096))))
		p.result("d0")
		p.write(ibbIQ("cl", `<close xmlns="http://jabber.org/protocol/ibb" sid="`+ibbSID+`"/>`))
		p.result("cl")

		term := p.readJingle(jingle.ActionSessionTerminate)
		if term.Jingle.Reason == nil || term.Jingle.Reason.Condition != string(ReasonFailedTransport) || term.Jingle.Reason.Text != "closed early" {
			t.Fatalf("got terminate %+v, want failed-transport, text closed early", term.Jingle)
		}
		err := <-errCh
		var te *TransferEndedError
		if !errors.As(err, &te) || te.Reason != ReasonFailedTransport || te.By != CallEndedByLocal {
			t.Fatalf("got err %v, want *TransferEndedError failed-transport by local", err)
		}
	})

	t.Run("receivefile_max", func(t *testing.T) {
		t.Parallel()
		p := newCallPeer(t)
		sid, ibbSID := "big-c", "ibb-big-c"
		offer := fileOfferJingle(sid, ibbSID, 4096)
		offer.Contents[0].FileDesc.File.Size = "5000"
		p.write(peerSet(t, "of", offer))
		p.result("of")
		nextEvent[FileOffer](t, p.ch)

		var w syncBuf
		verified, err := p.c.ReceiveFile(context.Background(), sid, &w, 4000)
		if verified || !errors.Is(err, ErrFileTooLarge) {
			t.Fatalf("got verified %v err %v, want false, ErrFileTooLarge", verified, err)
		}
		if len(w.Bytes()) != 0 {
			t.Fatalf("writer got %d bytes, want none", len(w.Bytes()))
		}
		term := p.readJingle(jingle.ActionSessionTerminate)
		detail := xml.Name{Space: jingle.NSFileErrors, Local: "file-too-large"}
		if term.Jingle.Reason == nil || term.Jingle.Reason.Condition != string(ReasonMediaError) || term.Jingle.Reason.Detail != detail {
			t.Fatalf("got terminate %+v, want media-error, detail %+v", term.Jingle, detail)
		}
	})
}

func (p *callPeer) readAsync() <-chan callStanza {
	ch := make(chan callStanza, 1)
	go func() { ch <- p.read() }()
	return ch
}

type blockWriter struct {
	release chan struct{}
	mu      sync.Mutex
	buf     bytes.Buffer
}

func (w *blockWriter) Write(p []byte) (int, error) {
	<-w.release
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.buf.Write(p)
}

type errWriter struct{ err error }

func (w errWriter) Write([]byte) (int, error) { return 0, w.err }

type blockErrWriter struct {
	release chan struct{}
	err     error
}

func (w *blockErrWriter) Write([]byte) (int, error) {
	<-w.release
	return 0, w.err
}

type gateWriter struct{ gate chan struct{} }

func (w *gateWriter) Write(p []byte) (int, error) { <-w.gate; return len(p), nil }

func TestXEP0047_2_2_CancelWhileQueued(t *testing.T) {
	p := newCallPeer(t)
	sid, ibbSID := "cancel-while-queued", "ibb-cancel-while-queued"
	offer := fileOfferJingle(sid, ibbSID, 8192)
	offer.Contents[0].FileDesc.File.Size = "40"
	p.write(peerSet(t, "of", offer))
	p.result("of")
	nextEvent[FileOffer](t, p.ch)
	ctx, cancel := context.WithCancel(context.Background())
	gate := make(chan struct{}, 100)
	w := &gateWriter{gate: gate}
	errCh := make(chan error, 1)
	go func() { _, err := p.c.ReceiveFile(ctx, sid, w, 0); errCh <- err }()
	p.ack(p.readJingle(jingle.ActionSessionAccept))
	p.write(ibbIQ("op", ibbOpenXML(ibbSID, 4096)))
	p.result("op")
	p.write(ibbIQ("d0", ibbDataXML(ibbSID, "0", []byte("x"))))
	time.Sleep(50 * time.Millisecond)
	cancel()
	for i := 1; i < 40; i++ {
		p.write(ibbIQ("d"+strconv.Itoa(i), ibbDataXML(ibbSID, strconv.Itoa(i), []byte("x"))))
		time.Sleep(20 * time.Millisecond)
		gate <- struct{}{}
		s := p.read()
		if s.Jingle != nil {
			break
		}
	}
	select {
	case err := <-errCh:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("got err %v, want context.Canceled (cancel ignored while blocks keep coming)", err)
		}
	case <-time.After(time.Second):
		t.Fatal("ReceiveFile still runs after cancel")
	}
}

func TestXEP0047_2_2_Backpressure(t *testing.T) {
	t.Parallel()

	t.Run("writer_blocks", func(t *testing.T) {
		t.Parallel()
		p := newCallPeer(t)
		sid, ibbSID := "bp-a", "ibb-bp-a"
		offer := fileOfferJingle(sid, ibbSID, 8192)
		offer.Contents[0].FileDesc.File.Size = "100"
		p.write(peerSet(t, "of", offer))
		p.result("of")
		nextEvent[FileOffer](t, p.ch)

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		w := &blockWriter{release: make(chan struct{})}
		errCh := make(chan error, 1)
		go func() {
			_, err := p.c.ReceiveFile(ctx, sid, w, 0)
			errCh <- err
		}()
		p.ack(p.readJingle(jingle.ActionSessionAccept))
		p.write(ibbIQ("op", ibbOpenXML(ibbSID, 4096)))
		p.result("op")

		p.write(ibbIQ("d0", ibbDataXML(ibbSID, "0", []byte("x"))))
		rd := p.readAsync()
		select {
		case s := <-rd:
			t.Fatalf("got %+v while the writer blocks, want nothing", s)
		case <-time.After(100 * time.Millisecond):
		}
		close(w.release)
		select {
		case s := <-rd:
			if s.XMLName.Local != "iq" || s.ID != "d0" || s.Type != "result" {
				t.Fatalf("got %+v, want a result for d0", s)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("no reply for d0 after the writer unblocked")
		}

		cancel()
		term := p.readJingle(jingle.ActionSessionTerminate)
		if term.Jingle.Reason == nil || term.Jingle.Reason.Condition != string(ReasonCancel) {
			t.Fatalf("got terminate %+v, want cancel", term.Jingle)
		}
		if err := <-errCh; !errors.Is(err, context.Canceled) {
			t.Fatalf("got err %v, want context.Canceled", err)
		}
	})

	t.Run("flood", func(t *testing.T) {
		t.Parallel()
		p := newCallPeer(t)
		sid, ibbSID := "bp-b", "ibb-bp-b"
		offer := fileOfferJingle(sid, ibbSID, 8192)
		offer.Contents[0].FileDesc.File.Size = "1000000"
		p.write(peerSet(t, "of", offer))
		p.result("of")
		nextEvent[FileOffer](t, p.ch)

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		w := &blockWriter{release: make(chan struct{})}
		t.Cleanup(func() { close(w.release) })
		errCh := make(chan error, 1)
		go func() {
			_, err := p.c.ReceiveFile(ctx, sid, w, 0)
			errCh <- err
		}()
		p.ack(p.readJingle(jingle.ActionSessionAccept))
		p.write(ibbIQ("op", ibbOpenXML(ibbSID, 4096)))
		p.result("op")

		p.write(ibbIQ("d0", ibbDataXML(ibbSID, "0", []byte("x"))))

		p.write(jingleIQ("si", sid, jingle.ActionSessionInfo, ""))
		p.result("si")

		for i := 1; i <= maxIBBQueue; i++ {
			id := "f" + strconv.Itoa(i)
			p.write(ibbIQ(id, ibbDataXML(ibbSID, strconv.Itoa(i), []byte("y"))))
		}
		over := strconv.Itoa(maxIBBQueue + 1)
		p.write(ibbIQ("over", ibbDataXML(ibbSID, over, []byte("z"))))

		if _, cond := p.readReply("over"); cond != string(stanza.ResourceConstraint) {
			t.Fatalf("got %q, want resource-constraint", cond)
		}
		if _, cond := p.readReply("d0"); cond != string(stanza.ItemNotFound) {
			t.Fatalf("got %q, want item-not-found for d0 (the block held in Write)", cond)
		}
		for i := 1; i <= maxIBBQueue; i++ {
			id := "f" + strconv.Itoa(i)
			if _, cond := p.readReply(id); cond != string(stanza.ItemNotFound) {
				t.Fatalf("got %q, want item-not-found for %s", cond, id)
			}
		}
		c := p.read()
		if c.XMLName.Local != "iq" || c.IBBClose == nil {
			t.Fatalf("got %s %+v, want an ibb close", c.XMLName.Local, c)
		}
		term := p.readJingle(jingle.ActionSessionTerminate)
		if term.Jingle.Reason == nil || term.Jingle.Reason.Condition != string(ReasonFailedTransport) || term.Jingle.Reason.Text != "flood" {
			t.Fatalf("got terminate %+v, want failed-transport, text flood", term.Jingle)
		}

	})

	t.Run("writer_error", func(t *testing.T) {
		t.Parallel()
		p := newCallPeer(t)
		sid, ibbSID := "bp-c", "ibb-bp-c"
		p.write(peerSet(t, "of", fileOfferJingle(sid, ibbSID, 8192)))
		p.result("of")
		nextEvent[FileOffer](t, p.ch)

		wantErr := errors.New("disk full")
		errCh := make(chan error, 1)
		go func() {
			_, err := p.c.ReceiveFile(context.Background(), sid, errWriter{wantErr}, 0)
			errCh <- err
		}()
		p.ack(p.readJingle(jingle.ActionSessionAccept))
		p.write(ibbIQ("op", ibbOpenXML(ibbSID, 4096)))
		p.result("op")

		p.write(ibbIQ("d0", ibbDataXML(ibbSID, "0", []byte("x"))))
		if _, cond := p.readReply("d0"); cond != string(stanza.ResourceConstraint) {
			t.Fatalf("got %q, want resource-constraint", cond)
		}
		term := p.readJingle(jingle.ActionSessionTerminate)
		if term.Jingle.Reason == nil || term.Jingle.Reason.Condition != string(ReasonFailedApplication) {
			t.Fatalf("got terminate %+v, want failed-application", term.Jingle)
		}
		if err := <-errCh; !errors.Is(err, wantErr) {
			t.Fatalf("got err %v, want %v", err, wantErr)
		}
	})
}

func TestXEP0234_6_5_ReceiveEnds(t *testing.T) {
	t.Run("ctx_cancel", func(t *testing.T) {
		p, _, ibbSID, _, errCh, cancel := badXfer(t, false)
		defer cancel()
		goodBlockThenCancel(t, p, ibbSID, errCh, cancel)
	})

	t.Run("peer_terminate", func(t *testing.T) {
		p, sid, _, _, errCh, cancel := badXfer(t, false)
		defer cancel()
		p.write(jingleIQ("pt1", sid, jingle.ActionSessionTerminate, `<reason><cancel/></reason>`))
		p.result("pt1")
		err := <-errCh
		var te *TransferEndedError
		if !errors.As(err, &te) || te.Reason != ReasonCancel || te.By != CallEndedByPeer {
			t.Fatalf("got err %v, want *TransferEndedError cancel by peer", err)
		}
	})

	t.Run("idle_timeout", func(t *testing.T) {
		old := xferIdle
		xferIdle = 50 * time.Millisecond
		t.Cleanup(func() { xferIdle = old })

		p, _, _, _, errCh, cancel := badXfer(t, true)
		defer cancel()
		c := p.read()
		if c.XMLName.Local != "iq" || c.IBBClose == nil {
			t.Fatalf("got %s %+v, want an ibb close", c.XMLName.Local, c)
		}
		term := p.readJingle(jingle.ActionSessionTerminate)
		if term.Jingle.Reason == nil || term.Jingle.Reason.Condition != string(ReasonConnectivityError) || term.Jingle.Reason.Text != "timeout" {
			t.Fatalf("got terminate %+v, want connectivity-error, text timeout", term.Jingle)
		}
		err := <-errCh
		var te *TransferEndedError
		if !errors.As(err, &te) || te.Reason != ReasonConnectivityError || te.Text != "timeout" || te.By != CallEndedByLocal {
			t.Fatalf("got err %v, want *TransferEndedError connectivity-error timeout by local", err)
		}
	})

	t.Run("new_session", func(t *testing.T) {
		srv := newSMServer(t)
		c, ch := smClient(t, testConfig(), srv)
		smConnect(t, c, srv)
		waitConnected(t, ch)

		sid, ibbSID := "resume-recv", "ibb-resume-recv"
		srv.toClient(t, peerSet(t, "ini", fileOfferJingle(sid, ibbSID, 8192)))
		eventOf[FileOffer](t, ch, func(e FileOffer) bool { return e.SID == sid })

		errCh := make(chan error, 1)
		go func() {
			_, err := c.ReceiveFile(context.Background(), sid, &syncBuf{}, 0)
			errCh <- err
		}()
		srv.until(t, "iq")
		srv.until(t, "iq")

		srv.toClient(t, ibbIQ("op", ibbOpenXML(ibbSID, 4096)))
		srv.until(t, "iq")

		srv.drop()
		if evs := waitConnected(t, ch); !evs[len(evs)-1].(StateChanged).Resumed {
			t.Fatal("want a resumed session")
		}
		srv.toClient(t, ibbIQ("blk", ibbDataXML(ibbSID, "0", []byte("x"))))
		els := srv.until(t, "iq")
		last := els[len(els)-1]
		if attrOf(last, "id") != "blk" || attrOf(last, "type") != "result" {
			t.Fatalf("got %+v, want a result for blk", last)
		}

		srv.mu.Lock()
		srv.failResume = true
		srv.mu.Unlock()
		srv.drop()
		evs := waitConnected(t, ch)
		if evs[len(evs)-1].(StateChanged).Resumed {
			t.Fatal("want a new session")
		}
		err := <-errCh
		var te *TransferEndedError
		if !errors.As(err, &te) || te.Reason != ReasonConnectivityError || te.By != CallEndedByLocal {
			t.Fatalf("got err %v, want *TransferEndedError connectivity-error by local", err)
		}
	})

	t.Run("already_running", func(t *testing.T) {
		p, sid, _, _, _, cancel := badXfer(t, false)
		defer cancel()
		if err := p.c.RejectFile(sid, ""); !errors.Is(err, ErrNotFound) {
			t.Fatalf("RejectFile on a running transfer: %v, want ErrNotFound", err)
		}
		if _, err := p.c.ReceiveFile(context.Background(), sid, &syncBuf{}, 0); !errors.Is(err, ErrNotFound) {
			t.Fatalf("ReceiveFile twice: %v, want ErrNotFound", err)
		}
	})
}

func waitQueued(t *testing.T, p *callPeer, sid string, n int) {
	t.Helper()
	for i := 0; ; i++ {
		p.c.mu.Lock()
		x := p.c.xfers[sid]
		got := 0
		if x != nil {
			got = len(x.queue)
		}
		p.c.mu.Unlock()
		if got == n {
			return
		}
		if i > 200 {
			t.Fatalf("x.queue of %s holds %d blocks, want %d", sid, got, n)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func waitSeq(t *testing.T, p *callPeer, sid string, want uint16) {
	t.Helper()
	for i := 0; ; i++ {
		p.c.mu.Lock()
		x := p.c.xfers[sid]
		var got uint16
		if x != nil {
			got = x.nextSeq
		}
		p.c.mu.Unlock()
		if got == want {
			return
		}
		if i > 200 {
			t.Fatalf("x.nextSeq of %s is %d, want %d", sid, got, want)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestXEP0047_2_2_InnerDrainOrder(t *testing.T) {
	t.Parallel()
	p := newCallPeer(t)
	sid, ibbSID := "inner-drain", "ibb-inner-drain"
	p.write(peerSet(t, "of", fileOfferJingle(sid, ibbSID, 8192)))
	p.result("of")
	nextEvent[FileOffer](t, p.ch)

	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() {
		_, err := p.c.ReceiveFile(ctx, sid, &syncBuf{}, 0)
		errCh <- err
	}()
	p.ack(p.readJingle(jingle.ActionSessionAccept))
	p.write(ibbIQ("op", ibbOpenXML(ibbSID, 4096)))
	p.result("op")
	p.write(ibbIQ("d0", ibbDataXML(ibbSID, "0", []byte("x"))))
	waitSeq(t, p, sid, 1)
	cancel()

	s := p.read()
	if s.XMLName.Local != "iq" || s.ID != "d0" || s.Type != "result" && s.Type != "error" {
		t.Fatalf("read %s id %q type %q, want the reply to d0", s.XMLName.Local, s.ID, s.Type)
	}
	p.readJingle(jingle.ActionSessionTerminate)
	if err := <-errCh; !errors.Is(err, context.Canceled) {
		t.Fatalf("got err %v, want context.Canceled", err)
	}
}

func TestXEP0047_2_2_IQDoneDrain(t *testing.T) {
	t.Parallel()
	p := newCallPeer(t)
	sid, ibbSID := "iq-done-drain", "ibb-iq-done-drain"
	p.write(peerSet(t, "of", fileOfferJingle(sid, ibbSID, 8192)))
	p.result("of")
	nextEvent[FileOffer](t, p.ch)

	w := &blockWriter{release: make(chan struct{})}
	errCh := make(chan error, 1)
	go func() {
		_, err := p.c.ReceiveFile(context.Background(), sid, w, 0)
		errCh <- err
	}()
	acc := p.readJingle(jingle.ActionSessionAccept)
	p.write(ibbIQ("op", ibbOpenXML(ibbSID, 4096)))
	p.result("op")
	p.write(ibbIQ("d0", ibbDataXML(ibbSID, "0", []byte("x"))))
	p.write(ibbIQ("d1", ibbDataXML(ibbSID, "1", []byte("y"))))
	p.write(ibbIQ("d2", ibbDataXML(ibbSID, "2", []byte("z"))))
	waitQueued(t, p, sid, 2)

	p.write(`<iq xmlns="jabber:client" type="error" id="` + acc.ID + `" from="` + acc.To + `" to="alice@example.net/phone">` +
		`<error type="cancel"><item-not-found xmlns="urn:ietf:params:xml:ns:xmpp-stanzas"/></error></iq>`)
	if _, cond := p.readReply("d1"); cond != string(stanza.ItemNotFound) {
		t.Fatalf("got %q, want item-not-found for d1", cond)
	}
	if _, cond := p.readReply("d2"); cond != string(stanza.ItemNotFound) {
		t.Fatalf("got %q, want item-not-found for d2", cond)
	}
	close(w.release)
	err := <-errCh
	var te *TransferEndedError
	if !errors.As(err, &te) || te.By != CallEndedByPeer {
		t.Fatalf("got err %v, want *TransferEndedError by peer", err)
	}
}

func TestXEP0047_2_2_PeerTerminateDrain(t *testing.T) {
	t.Parallel()
	p := newCallPeer(t)
	sid, ibbSID := "peer-term-drain", "ibb-peer-term-drain"
	p.write(peerSet(t, "of", fileOfferJingle(sid, ibbSID, 8192)))
	p.result("of")
	nextEvent[FileOffer](t, p.ch)

	w := &blockWriter{release: make(chan struct{})}
	errCh := make(chan error, 1)
	go func() {
		_, err := p.c.ReceiveFile(context.Background(), sid, w, 0)
		errCh <- err
	}()
	p.ack(p.readJingle(jingle.ActionSessionAccept))
	p.write(ibbIQ("op", ibbOpenXML(ibbSID, 4096)))
	p.result("op")
	p.write(ibbIQ("d0", ibbDataXML(ibbSID, "0", []byte("x"))))
	p.write(ibbIQ("d1", ibbDataXML(ibbSID, "1", []byte("y"))))
	waitQueued(t, p, sid, 1)

	p.write(jingleIQ("tm", sid, jingle.ActionSessionTerminate, `<reason><cancel/></reason>`))
	p.result("tm")
	if _, cond := p.readReply("d1"); cond != string(stanza.ItemNotFound) {
		t.Fatalf("got %q, want item-not-found for d1", cond)
	}
	close(w.release)
	err := <-errCh
	var te *TransferEndedError
	if !errors.As(err, &te) || te.Reason != ReasonCancel || te.By != CallEndedByPeer {
		t.Fatalf("got err %v, want *TransferEndedError cancel by peer", err)
	}
}

func TestXEP0047_2_2_EmptyBlockAfterLast(t *testing.T) {

	old := xferChecksumWait
	xferChecksumWait = 50 * time.Millisecond
	t.Cleanup(func() { xferChecksumWait = old })

	p := newCallPeer(t)
	sid, ibbSID := "empty-after-last", "ibb-empty-after-last"
	data := []byte("x")
	offer := fileOfferJingle(sid, ibbSID, 8192)
	offer.Contents[0].FileDesc.File.Size = strconv.Itoa(len(data))
	offer.Contents[0].FileDesc.File.Hashes = nil
	p.write(peerSet(t, "of", offer))
	p.result("of")
	nextEvent[FileOffer](t, p.ch)

	w := &blockWriter{release: make(chan struct{})}
	verCh, errCh := make(chan bool, 1), make(chan error, 1)
	go func() {
		v, err := p.c.ReceiveFile(context.Background(), sid, w, 0)
		verCh <- v
		errCh <- err
	}()
	p.ack(p.readJingle(jingle.ActionSessionAccept))
	p.write(ibbIQ("op", ibbOpenXML(ibbSID, 4096)))
	p.result("op")
	p.write(ibbIQ("d0", ibbDataXML(ibbSID, "0", data)))
	p.write(ibbIQ("d1", ibbDataXML(ibbSID, "1", nil)))
	waitQueued(t, p, sid, 1)

	close(w.release)
	if _, cond := p.readReply("d0"); cond != "" {
		t.Fatalf("got %q, want a result for d0", cond)
	}
	if _, cond := p.readReply("d1"); cond != string(stanza.ItemNotFound) {
		t.Fatalf("got %q, want item-not-found for d1", cond)
	}
	recv := p.readJingle(jingle.ActionSessionInfo)
	if recv.Jingle.Received == nil {
		t.Fatalf("got %+v, want a received", recv.Jingle)
	}
	term := p.readJingle(jingle.ActionSessionTerminate)
	if term.Jingle.Reason == nil || term.Jingle.Reason.Condition != string(ReasonSuccess) {
		t.Fatalf("got terminate %+v, want success", term.Jingle)
	}
	verified, err := <-verCh, <-errCh
	if verified || err != nil {
		t.Fatalf("got verified %v err %v, want false, nil (no hash offered)", verified, err)
	}
}

func TestXEP0047_2_2_WriteAfterPeerTerminate(t *testing.T) {
	t.Parallel()
	p := newCallPeer(t)
	sid, ibbSID := "write-after-peer-term", "ibb-write-after-peer-term"
	p.write(peerSet(t, "of", fileOfferJingle(sid, ibbSID, 8192)))
	p.result("of")
	nextEvent[FileOffer](t, p.ch)

	w := &blockErrWriter{release: make(chan struct{}), err: errors.New("x")}
	errCh := make(chan error, 1)
	go func() {
		_, err := p.c.ReceiveFile(context.Background(), sid, w, 0)
		errCh <- err
	}()
	p.ack(p.readJingle(jingle.ActionSessionAccept))
	p.write(ibbIQ("op", ibbOpenXML(ibbSID, 4096)))
	p.result("op")
	p.write(ibbIQ("d0", ibbDataXML(ibbSID, "0", []byte("x"))))
	time.Sleep(100 * time.Millisecond)

	p.write(jingleIQ("tm", sid, jingle.ActionSessionTerminate, `<reason><cancel/></reason>`))
	p.result("tm")
	time.Sleep(100 * time.Millisecond)
	close(w.release)

	err := <-errCh
	var te *TransferEndedError
	if !errors.As(err, &te) || te.Reason != ReasonCancel || te.By != CallEndedByPeer {
		t.Fatalf("got err %v, want the peer's *TransferEndedError cancel, not a local write error", err)
	}

	if _, cond := p.readReply("d0"); cond != string(stanza.ResourceConstraint) {
		t.Fatalf("got %q, want resource-constraint for d0", cond)
	}
	p.quiet()
}

func TestXEP0234_8_2_PendingChecksum(t *testing.T) {
	t.Parallel()
	p := newCallPeer(t)
	sid, ibbSID := "pending-cksum", "ibb-pending-cksum"
	data := []byte("the data a pending checksum must still verify")
	offer := fileOfferJingle(sid, ibbSID, 8192)
	offer.Contents[0].FileDesc.File.Size = strconv.Itoa(len(data))
	offer.Contents[0].FileDesc.File.Hashes = nil
	p.write(peerSet(t, "of", offer))
	p.result("of")
	nextEvent[FileOffer](t, p.ch)

	p.write(jingleIQ("cs", sid, jingle.ActionSessionInfo, checksumXML("a-file-offer", data)))
	p.result("cs")

	verCh, errCh := make(chan bool, 1), make(chan error, 1)
	var w syncBuf
	go func() {
		v, err := p.c.ReceiveFile(context.Background(), sid, &w, 0)
		verCh <- v
		errCh <- err
	}()
	p.ack(p.readJingle(jingle.ActionSessionAccept))
	p.write(ibbIQ("op", ibbOpenXML(ibbSID, 4096)))
	p.result("op")
	p.write(ibbIQ("d0", ibbDataXML(ibbSID, "0", data)))
	p.result("d0")

	recv := p.readJingle(jingle.ActionSessionInfo)
	if recv.Jingle.Received == nil {
		t.Fatalf("got %+v, want a received", recv.Jingle)
	}
	term := p.readJingle(jingle.ActionSessionTerminate)
	if term.Jingle.Reason == nil || term.Jingle.Reason.Condition != string(ReasonSuccess) {
		t.Fatalf("got terminate %+v, want success", term.Jingle)
	}
	verified, err := <-verCh, <-errCh
	if !verified || err != nil {
		t.Fatalf("got verified %v err %v, want true, nil (the pending checksum must still verify)", verified, err)
	}
}

func TestXEP0234_8_2_SuccessAfterPeerEnd(t *testing.T) {
	t.Parallel()
	p := newCallPeer(t)
	sid, ibbSID := "success-after-peer-end", "ibb-success-after-peer-end"
	data := []byte("x")
	sum := sha256.Sum256(data)
	offer := fileOfferJingle(sid, ibbSID, 8192)
	offer.Contents[0].FileDesc.File.Size = strconv.Itoa(len(data))
	offer.Contents[0].FileDesc.File.Hashes = []jingle.Hash{{Algo: "sha-256", Value: base64.StdEncoding.EncodeToString(sum[:])}}
	p.write(peerSet(t, "of", offer))
	p.result("of")
	nextEvent[FileOffer](t, p.ch)

	w := &blockWriter{release: make(chan struct{})}
	verCh, errCh := make(chan bool, 1), make(chan error, 1)
	go func() {
		v, err := p.c.ReceiveFile(context.Background(), sid, w, 0)
		verCh <- v
		errCh <- err
	}()
	p.ack(p.readJingle(jingle.ActionSessionAccept))
	p.write(ibbIQ("op", ibbOpenXML(ibbSID, 4096)))
	p.result("op")
	p.write(ibbIQ("d0", ibbDataXML(ibbSID, "0", data)))
	time.Sleep(50 * time.Millisecond)

	p.write(jingleIQ("tm", sid, jingle.ActionSessionTerminate, `<reason><cancel/></reason>`))
	p.result("tm")
	time.Sleep(50 * time.Millisecond)
	close(w.release)
	p.result("d0")

	verified, err := <-verCh, <-errCh
	var te *TransferEndedError
	if verified || !errors.As(err, &te) || te.Reason != ReasonCancel || te.By != CallEndedByPeer {
		t.Fatalf("got verified %v err %v, want false, the peer's *TransferEndedError cancel", verified, err)
	}
	p.quiet()
}

func TestXEP0234_8_2_SuccessAfterNewSession(t *testing.T) {
	srv := newSMServer(t)
	c, ch := smClient(t, testConfig(), srv)
	smConnect(t, c, srv)
	waitConnected(t, ch)

	sid, ibbSID := "success-after-new-session", "ibb-success-after-new-session"
	data := []byte("x")
	sum := sha256.Sum256(data)
	offer := fileOfferJingle(sid, ibbSID, 8192)
	offer.Contents[0].FileDesc.File.Size = strconv.Itoa(len(data))
	offer.Contents[0].FileDesc.File.Hashes = []jingle.Hash{{Algo: "sha-256", Value: base64.StdEncoding.EncodeToString(sum[:])}}
	srv.toClient(t, peerSet(t, "ini", offer))
	eventOf[FileOffer](t, ch, func(e FileOffer) bool { return e.SID == sid })

	w := &blockWriter{release: make(chan struct{})}
	verCh, errCh := make(chan bool, 1), make(chan error, 1)
	go func() {
		v, err := c.ReceiveFile(context.Background(), sid, w, 0)
		verCh <- v
		errCh <- err
	}()
	srv.until(t, "iq")
	srv.until(t, "iq")

	srv.toClient(t, ibbIQ("op", ibbOpenXML(ibbSID, 4096)))
	srv.until(t, "iq")
	srv.toClient(t, ibbIQ("d0", ibbDataXML(ibbSID, "0", data)))
	time.Sleep(100 * time.Millisecond)

	srv.mu.Lock()
	srv.failResume = true
	srv.mu.Unlock()
	srv.drop()
	evs := waitConnected(t, ch)
	if evs[len(evs)-1].(StateChanged).Resumed {
		t.Fatal("want a new session")
	}
	close(w.release)

	verified, err := <-verCh, <-errCh
	var te *TransferEndedError
	if verified || !errors.As(err, &te) || te.Reason != ReasonConnectivityError || te.By != CallEndedByLocal {
		t.Fatalf("got verified %v err %v, want false, a connectivity-error *TransferEndedError by local", verified, err)
	}
}
