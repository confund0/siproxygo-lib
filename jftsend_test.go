// SPDX-License-Identifier: AGPL-3.0-only

package bisat

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/xml"
	"errors"
	"io"
	"log/slog"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/confund0/siproxygo-lib/internal/jingle"
	"github.com/confund0/siproxygo-lib/internal/xmpp/stanza"
)

func (p *callPeer) sendOffered(t *testing.T, ctx context.Context, f FileSend, data string, accBlock int) (sid, ibbSID string, open callStanza, sidCh chan string, errCh chan error) {
	t.Helper()
	sidCh, errCh = sendFileAsync(p.c, ctx, callPeerJID, f, data)
	s := p.readJingle(jingle.ActionSessionInitiate)
	sid, ibbSID = s.Jingle.SID, s.Jingle.Contents[0].IBB.SID
	p.ack(s)
	accept := &jingle.Jingle{Action: jingle.ActionSessionAccept, SID: sid, Responder: callPeerJID,
		Contents: []jingle.Content{{Creator: "initiator", Name: "file", Senders: jingle.SendersInitiator,
			IBB: &jingle.IBBTransport{SID: ibbSID, BlockSize: accBlock}}}}
	p.write(peerSet(t, "acc-"+sid, accept))
	p.result("acc-" + sid)
	open = p.readIBB()
	return sid, ibbSID, open, sidCh, errCh
}

func (p *callPeer) sendAccepted(t *testing.T, f FileSend, data string, blockSize int) (sid, ibbSID string, sidCh chan string, errCh chan error) {
	t.Helper()
	sid, ibbSID, open, sidCh, errCh := p.sendOffered(t, context.Background(), f, data, blockSize)
	p.ack(open)
	return sid, ibbSID, sidCh, errCh
}

func (p *callPeer) sendBlocks(t *testing.T, ibbSID string, data []byte, blockSize int, start uint16, checkWindow bool) (received []byte, blocks []callStanza) {
	t.Helper()
	n := (len(data) + blockSize - 1) / blockSize
	for i := 0; i < n; i++ {
		if i >= 3 {
			p.ack(blocks[i-3])
		}
		b := p.readIBB()
		if b.IBBData == nil || b.IBBData.SID != ibbSID {
			t.Fatalf("got ibb %+v, want data sid %s", b.IBBData, ibbSID)
		}
		wantSeq := start + uint16(i)
		if b.IBBData.Seq != strconv.FormatUint(uint64(wantSeq), 10) {
			t.Fatalf("got seq %q at block %d, want %d", b.IBBData.Seq, i, wantSeq)
		}
		if strings.ContainsAny(b.IBBData.Data, " \t\r\n") {
			t.Fatalf("data has whitespace: %q", b.IBBData.Data)
		}
		raw, err := base64.StdEncoding.DecodeString(b.IBBData.Data)
		if err != nil || len(raw) > blockSize {
			t.Fatalf("bad base64 block %d: %v len %d", i, err, len(raw))
		}
		received = append(received, raw...)
		blocks = append(blocks, b)
		if checkWindow && i == 2 && n > 3 {
			p.quiet()

			if err := p.peer.SetReadDeadline(time.Time{}); err != nil {
				t.Fatal(err)
			}
			p.d = xml.NewDecoder(p.peer)
		}
	}
	rest := blocks
	if len(rest) > 3 {
		rest = rest[len(rest)-3:]
	}
	for _, b := range rest {
		p.ack(b)
	}
	return received, blocks
}

func (p *callPeer) wantChecksumClose(t *testing.T, ibbSID string, data []byte) {
	t.Helper()
	checksum := p.readJingle(jingle.ActionSessionInfo)
	sum := sha256.Sum256(data)
	want := base64.StdEncoding.EncodeToString(sum[:])
	cs := checksum.Jingle.Checksum
	if cs == nil || cs.Creator != "initiator" || cs.Name != "file" || len(cs.File.Hashes) != 1 ||
		cs.File.Hashes[0].Algo != "sha-256" || cs.File.Hashes[0].Value != want {
		t.Fatalf("got checksum %+v, want initiator/file/sha-256 %s", cs, want)
	}
	p.ack(checksum)
	closeS := p.readIBB()
	if closeS.IBBClose == nil || closeS.IBBClose.SID != ibbSID {
		t.Fatalf("got ibb %+v, want close sid %s", closeS.IBBClose, ibbSID)
	}
	p.ack(closeS)
}

func TestXEP0047_2_2_SendBlocks(t *testing.T) {
	t.Parallel()
	p := newCallPeer(t)
	data := []byte(strings.Repeat("q", 10000))
	sid, ibbSID, sidCh, errCh := p.sendAccepted(t, FileSend{Name: "big.bin", Size: 10000}, string(data), 2048)

	received, _ := p.sendBlocks(t, ibbSID, data, 2048, 0, true)
	if !bytes.Equal(received, data) {
		t.Fatalf("got %d bytes, want %d matching the input", len(received), len(data))
	}
	p.wantChecksumClose(t, ibbSID, data)

	term := &jingle.Jingle{Action: jingle.ActionSessionTerminate, SID: sid, Reason: &jingle.Reason{Condition: string(ReasonSuccess)}}
	p.write(peerSet(t, "term-ok", term))
	p.result("term-ok")
	gotSid, err := <-sidCh, <-errCh
	if gotSid != sid || err != nil {
		t.Fatalf("got sid %q err %v, want %s nil", gotSid, err, sid)
	}

	t.Run("seq_wrap", func(t *testing.T) {
		wrapData := []byte(strings.Repeat("w", 2500))
		wrapSid, wrapIBB, open, sidCh2, errCh2 := p.sendOffered(t, context.Background(), FileSend{Name: "wrap.bin", Size: 2500}, string(wrapData), 512)
		p.c.mu.Lock()
		p.c.xfers[wrapSid].seq = 65534
		p.c.mu.Unlock()
		p.ack(open)

		received, _ := p.sendBlocks(t, wrapIBB, wrapData, 512, 65534, false)
		if !bytes.Equal(received, wrapData) {
			t.Fatalf("got %d bytes, want %d matching the input", len(received), len(wrapData))
		}
		p.wantChecksumClose(t, wrapIBB, wrapData)

		term := &jingle.Jingle{Action: jingle.ActionSessionTerminate, SID: wrapSid, Reason: &jingle.Reason{Condition: string(ReasonSuccess)}}
		p.write(peerSet(t, "wrap-term", term))
		p.result("wrap-term")
		if err := <-errCh2; err != nil {
			t.Fatalf("got err %v, want nil", err)
		}
		<-sidCh2
	})
}

func TestXEP0047_2_2_SendErrors(t *testing.T) {

	bigData := strings.Repeat("q", 6000)

	t.Run("data_item_not_found", func(t *testing.T) {
		p := newCallPeer(t)
		sid, ibbSID, sidCh, errCh := p.sendAccepted(t, FileSend{Name: "f.bin", Size: 6000}, bigData, 2048)

		var blocks []callStanza
		for i := 0; i < 3; i++ {
			b := p.readIBB()
			if b.IBBData == nil || b.IBBData.SID != ibbSID {
				t.Fatalf("got ibb %+v, want data sid %s", b.IBBData, ibbSID)
			}
			blocks = append(blocks, b)
		}
		p.iqError(blocks[0], string(stanza.ItemNotFound))
		closeS := p.readIBB()
		if closeS.IBBClose == nil || closeS.IBBClose.SID != ibbSID {
			t.Fatalf("got ibb %+v, want close sid %s", closeS.IBBClose, ibbSID)
		}
		p.ack(closeS)
		term := p.readJingle(jingle.ActionSessionTerminate)
		if term.Jingle.SID != sid || term.Jingle.Reason == nil || term.Jingle.Reason.Condition != string(ReasonFailedTransport) {
			t.Fatalf("got terminate %+v, want failed-transport for %s", term.Jingle, sid)
		}
		p.ack(term)
		err := <-errCh
		var te *TransferEndedError
		if !errors.As(err, &te) || te.Reason != ReasonFailedTransport || te.By != CallEndedByLocal {
			t.Fatalf("got %v, want *TransferEndedError failed-transport by local", err)
		}
		<-sidCh
	})

	t.Run("data_recipient_unavailable", func(t *testing.T) {
		p := newCallPeer(t)
		sid, ibbSID, sidCh, errCh := p.sendAccepted(t, FileSend{Name: "f.bin", Size: 6000}, bigData, 2048)
		var blocks []callStanza
		for i := 0; i < 3; i++ {
			b := p.readIBB()
			if b.IBBData == nil || b.IBBData.SID != ibbSID {
				t.Fatalf("got ibb %+v, want data sid %s", b.IBBData, ibbSID)
			}
			blocks = append(blocks, b)
		}
		p.iqError(blocks[0], string(stanza.RecipientUnavailable))
		term := p.readJingle(jingle.ActionSessionTerminate)
		if term.Jingle.SID != sid || term.Jingle.Reason == nil || term.Jingle.Reason.Condition != string(ReasonConnectivityError) {
			t.Fatalf("got terminate %+v, want connectivity-error for %s", term.Jingle, sid)
		}
		p.ack(term)
		err := <-errCh
		var te *TransferEndedError
		if !errors.As(err, &te) || te.Reason != ReasonConnectivityError || te.By != CallEndedByLocal {
			t.Fatalf("got %v, want *TransferEndedError connectivity-error by local", err)
		}
		<-sidCh
	})

	t.Run("open_not_acceptable", func(t *testing.T) {
		p := newCallPeer(t)
		sid, _, open, sidCh, errCh := p.sendOffered(t, context.Background(), FileSend{Name: "f.bin", Size: 1}, "x", 2048)
		p.iqError(open, string(stanza.NotAcceptable))
		term := p.readJingle(jingle.ActionSessionTerminate)
		if term.Jingle.SID != sid || term.Jingle.Reason == nil || term.Jingle.Reason.Condition != string(ReasonFailedTransport) {
			t.Fatalf("got terminate %+v, want failed-transport for %s", term.Jingle, sid)
		}
		p.ack(term)
		err := <-errCh
		var te *TransferEndedError
		if !errors.As(err, &te) || te.Reason != ReasonFailedTransport || te.By != CallEndedByLocal {
			t.Fatalf("got %v, want *TransferEndedError failed-transport by local", err)
		}
		<-sidCh
	})

	t.Run("ctx_cancel", func(t *testing.T) {
		p := newCallPeer(t)
		ctx, cancel := context.WithCancel(context.Background())
		sid, ibbSID, sidCh, errCh := func() (string, string, chan string, chan error) {
			sid, ibbSID, open, sidCh, errCh := p.sendOffered(t, ctx, FileSend{Name: "f.bin", Size: 6000}, bigData, 2048)
			p.ack(open)
			return sid, ibbSID, sidCh, errCh
		}()
		for i := 0; i < 3; i++ {
			b := p.readIBB()
			if b.IBBData == nil || b.IBBData.SID != ibbSID {
				t.Fatalf("got ibb %+v, want data sid %s", b.IBBData, ibbSID)
			}
		}
		cancel()
		closeS := p.readIBB()
		if closeS.IBBClose == nil || closeS.IBBClose.SID != ibbSID {
			t.Fatalf("got ibb %+v, want close sid %s", closeS.IBBClose, ibbSID)
		}
		p.ack(closeS)
		term := p.readJingle(jingle.ActionSessionTerminate)
		if term.Jingle.SID != sid || term.Jingle.Reason == nil || term.Jingle.Reason.Condition != string(ReasonCancel) {
			t.Fatalf("got terminate %+v, want cancel for %s", term.Jingle, sid)
		}
		p.ack(term)
		if sidr, err := <-sidCh, <-errCh; sidr != sid || !errors.Is(err, context.Canceled) {
			t.Fatalf("got sid %q err %v, want %s context.Canceled", sidr, err, sid)
		}
	})

	t.Run("peer_terminate_cancel", func(t *testing.T) {
		p := newCallPeer(t)
		sid, ibbSID, sidCh, errCh := p.sendAccepted(t, FileSend{Name: "f.bin", Size: 6000}, bigData, 2048)
		for i := 0; i < 3; i++ {
			b := p.readIBB()
			if b.IBBData == nil || b.IBBData.SID != ibbSID {
				t.Fatalf("got ibb %+v, want data sid %s", b.IBBData, ibbSID)
			}
		}
		term := &jingle.Jingle{Action: jingle.ActionSessionTerminate, SID: sid, Reason: &jingle.Reason{Condition: string(ReasonCancel)}}
		p.write(peerSet(t, "peer-term", term))
		p.result("peer-term")
		p.quiet()
		err := <-errCh
		var te *TransferEndedError
		if !errors.As(err, &te) || te.Reason != ReasonCancel || te.By != CallEndedByPeer {
			t.Fatalf("got %v, want *TransferEndedError cancel by peer", err)
		}
		<-sidCh
	})

	t.Run("read_eof", func(t *testing.T) {
		p := newCallPeer(t)
		sid, ibbSID, sidCh, errCh := p.sendAccepted(t, FileSend{Name: "f.bin", Size: 10000}, strings.Repeat("q", 3000), 2048)
		block := p.readIBB()
		if block.IBBData == nil || block.IBBData.Seq != "0" {
			t.Fatalf("got ibb %+v, want data seq 0", block.IBBData)
		}
		closeS := p.readIBB()
		if closeS.IBBClose == nil || closeS.IBBClose.SID != ibbSID {
			t.Fatalf("got ibb %+v, want close sid %s", closeS.IBBClose, ibbSID)
		}
		p.ack(closeS)
		term := p.readJingle(jingle.ActionSessionTerminate)
		if term.Jingle.SID != sid || term.Jingle.Reason == nil || term.Jingle.Reason.Condition != string(ReasonFailedApplication) {
			t.Fatalf("got terminate %+v, want failed-application for %s", term.Jingle, sid)
		}
		p.ack(term)
		<-sidCh
		err := <-errCh
		if !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Fatalf("got err %v, want it to wrap io.ErrUnexpectedEOF", err)
		}
	})

	t.Run("idle_timeout", func(t *testing.T) {
		old := xferIdle
		xferIdle = 50 * time.Millisecond
		t.Cleanup(func() { xferIdle = old })
		p := newCallPeer(t)
		sid, ibbSID, sidCh, errCh := p.sendAccepted(t, FileSend{Name: "f.bin", Size: 1}, "x", 4096)
		block := p.readIBB()
		if block.IBBData == nil || block.IBBData.SID != ibbSID {
			t.Fatalf("got ibb %+v, want data sid %s", block.IBBData, ibbSID)
		}

		closeS := p.readIBB()
		if closeS.IBBClose == nil || closeS.IBBClose.SID != ibbSID {
			t.Fatalf("got ibb %+v, want close sid %s", closeS.IBBClose, ibbSID)
		}
		p.ack(closeS)
		term := p.readJingle(jingle.ActionSessionTerminate)
		if term.Jingle.SID != sid || term.Jingle.Reason == nil || term.Jingle.Reason.Condition != string(ReasonConnectivityError) || term.Jingle.Reason.Text != "timeout" {
			t.Fatalf("got terminate %+v, want connectivity-error timeout for %s", term.Jingle, sid)
		}
		p.ack(term)
		err := <-errCh
		var te *TransferEndedError
		if !errors.As(err, &te) || te.Reason != ReasonConnectivityError || te.Text != "timeout" || te.By != CallEndedByLocal {
			t.Fatalf("got %v, want *TransferEndedError connectivity-error timeout by local", err)
		}
		<-sidCh
	})

	t.Run("peer_closes_ibb", func(t *testing.T) {
		p := newCallPeer(t)
		sid, ibbSID, sidCh, errCh := p.sendAccepted(t, FileSend{Name: "f.bin", Size: 6000}, bigData, 2048)
		for i := 0; i < 3; i++ {
			b := p.readIBB()
			if b.IBBData == nil || b.IBBData.SID != ibbSID {
				t.Fatalf("got ibb %+v, want data sid %s", b.IBBData, ibbSID)
			}
		}
		p.write(ibbIQ("peer-close", `<close xmlns="http://jabber.org/protocol/ibb" sid="`+ibbSID+`"/>`))
		p.result("peer-close")
		term := p.readJingle(jingle.ActionSessionTerminate)
		if term.Jingle.SID != sid || term.Jingle.Reason == nil || term.Jingle.Reason.Condition != string(ReasonFailedTransport) {
			t.Fatalf("got terminate %+v, want failed-transport for %s", term.Jingle, sid)
		}
		p.ack(term)
		err := <-errCh
		var te *TransferEndedError
		if !errors.As(err, &te) || te.Reason != ReasonFailedTransport || te.By != CallEndedByLocal {
			t.Fatalf("got %v, want *TransferEndedError failed-transport by local", err)
		}
		<-sidCh
	})
}

func TestXEP0047_2_3_CloseReplyIgnored(t *testing.T) {
	t.Parallel()
	var logs lockedBuf
	ch := make(chan Event, 64)
	cfg := testConfig()
	cfg.OnEvent = func(e Event) { ch <- e }
	cfg.Logger = slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	p := newCallPeerCfg(t, cfg, ch)
	p.startSender()
	data := strings.Repeat("q", 100)
	sid, ibbSID, sidCh, errCh := p.sendAccepted(t, FileSend{Name: "f", Size: 100}, data, 2048)
	p.sendBlocks(t, ibbSID, []byte(data), 2048, 0, false)
	checksum := p.readJingle(jingle.ActionSessionInfo)
	p.ack(checksum)
	closeS := p.readIBB()
	if closeS.IBBClose == nil || closeS.IBBClose.SID != ibbSID {
		t.Fatalf("got ibb %+v, want close sid %s", closeS.IBBClose, ibbSID)
	}
	p.iqError(closeS, string(stanza.ItemNotFound))
	term := &jingle.Jingle{Action: jingle.ActionSessionTerminate, SID: sid, Reason: &jingle.Reason{Condition: string(ReasonSuccess)}}
	p.write(peerSet(t, "term-ok", term))
	p.result("term-ok")
	gotSid, err := <-sidCh, <-errCh
	if gotSid != sid || err != nil {
		t.Fatalf("got sid %q err %v, want %s nil", gotSid, err, sid)
	}
	if strings.Contains(logs.String(), "event=file_send_soft_failed") {
		t.Fatalf("got a file_send_soft_failed event, want none (the close keeps no waiter): %s", logs.String())
	}
}

func TestXEP0234_6_6_SendFileEnd(t *testing.T) {

	sendToChecksum := func(t *testing.T, p *callPeer) (sid, ibbSID string, sidCh chan string, errCh chan error) {
		t.Helper()
		sid, ibbSID, sidCh, errCh = p.sendAccepted(t, FileSend{Name: "a.txt", Size: 1}, "x", 4096)
		block := p.readIBB()
		p.ack(block)
		p.wantChecksumClose(t, ibbSID, []byte("x"))
		return sid, ibbSID, sidCh, errCh
	}

	t.Run("session_info_received", func(t *testing.T) {
		p := newCallPeer(t)
		sid, _, sidCh, errCh := sendToChecksum(t, p)
		recv := &jingle.Jingle{Action: jingle.ActionSessionInfo, SID: sid, Received: &jingle.Received{Creator: "initiator", Name: "file"}}
		p.write(peerSet(t, "recv", recv))
		p.result("recv")
		term := &jingle.Jingle{Action: jingle.ActionSessionTerminate, SID: sid, Reason: &jingle.Reason{Condition: string(ReasonSuccess)}}
		p.write(peerSet(t, "term", term))
		p.result("term")
		if err := <-errCh; err != nil {
			t.Fatalf("got err %v, want nil", err)
		}
		<-sidCh
	})

	t.Run("terminate_media_error", func(t *testing.T) {
		p := newCallPeer(t)
		sid, _, sidCh, errCh := sendToChecksum(t, p)
		term := &jingle.Jingle{Action: jingle.ActionSessionTerminate, SID: sid, Reason: &jingle.Reason{Condition: string(ReasonMediaError)}}
		p.write(peerSet(t, "term", term))
		p.result("term")
		err := <-errCh
		var te *TransferEndedError
		if !errors.As(err, &te) || te.Reason != ReasonMediaError || te.By != CallEndedByPeer {
			t.Fatalf("got %v, want *TransferEndedError media-error by peer", err)
		}
		<-sidCh
	})

	t.Run("no_terminate_timeout", func(t *testing.T) {
		old := xferIdle
		xferIdle = 50 * time.Millisecond
		t.Cleanup(func() { xferIdle = old })
		p := newCallPeer(t)
		sid, _, sidCh, errCh := sendToChecksum(t, p)
		term := p.readJingle(jingle.ActionSessionTerminate)
		if term.Jingle.SID != sid || term.Jingle.Reason == nil || term.Jingle.Reason.Condition != string(ReasonSuccess) {
			t.Fatalf("got terminate %+v, want success for %s", term.Jingle, sid)
		}
		p.ack(term)
		if err := <-errCh; err != nil {
			t.Fatalf("got err %v, want nil", err)
		}
		<-sidCh
	})
}

func TestXEP0047_2_2_SendAckThenTerminate(t *testing.T) {
	nils := 0
	for i := 0; i < 20; i++ {
		p := newCallPeer(t)
		pr, pw := io.Pipe()
		errCh := make(chan error, 1)
		go func() {
			_, err := p.c.SendFile(context.Background(), callPeerJID, FileSend{Name: "f", Size: 8192}, pr)
			errCh <- err
		}()
		go pw.Write([]byte(strings.Repeat("q", 6144)))
		s := p.readJingle(jingle.ActionSessionInitiate)
		sid, ibbSID := s.Jingle.SID, s.Jingle.Contents[0].IBB.SID
		p.ack(s)
		acc := &jingle.Jingle{Action: jingle.ActionSessionAccept, SID: sid, Responder: callPeerJID,
			Contents: []jingle.Content{{Creator: "initiator", Name: "file", Senders: jingle.SendersInitiator,
				IBB: &jingle.IBBTransport{SID: ibbSID, BlockSize: 2048}}}}
		p.write(peerSet(t, "acc", acc))
		p.result("acc")
		p.ack(p.readIBB())
		b1 := p.readIBB()
		p.readIBB()
		p.readIBB()
		p.ack(b1)
		term := &jingle.Jingle{Action: jingle.ActionSessionTerminate, SID: sid, Reason: &jingle.Reason{Condition: string(ReasonCancel)}}
		p.write(peerSet(t, "term", term))
		p.result("term")
		pw.Write([]byte(strings.Repeat("q", 2048)))
		if err := <-errCh; err == nil {
			nils++
		}
	}
	if nils > 0 {
		t.Fatalf("SendFile returned nil %d of 20 times after the peer's terminate cancel", nils)
	}
}

func TestXEP0047_2_2_SendAckNonStanzaError(t *testing.T) {
	t.Parallel()
	p := newCallPeer(t)
	x := &xfer{sid: "ack-err", acks: make(chan error, 4), done: make(chan struct{})}
	p.c.mu.Lock()
	if p.c.xfers == nil {
		p.c.xfers = map[string]*xfer{}
	}
	p.c.xfers[x.sid] = x
	p.c.mu.Unlock()

	p.c.xferIQDone(callSend{sid: x.sid, ibb: &ibbElem{name: "data"}}, errors.New("sm session ended"))

	select {
	case got := <-x.acks:
		t.Fatalf("got ack %v on x.acks, want none for a non-stanza error", got)
	default:
	}
	p.c.mu.Lock()
	live := p.c.xfers[x.sid] == x
	delete(p.c.xfers, x.sid)
	p.c.mu.Unlock()
	if !live {
		t.Fatal("transfer ended on a non-stanza ack error")
	}
}

func TestXEP0234_11_Features(t *testing.T) {
	t.Parallel()
	c, _ := handlerClient(t)
	out := feedOut(t, c, `<iq xmlns="jabber:client" type="get" id="d1" from="bob@example.net/x"><query xmlns="http://jabber.org/protocol/disco#info"/></iq>`)
	_, inf := ownInfoReply(t, out)
	var got []string
	for _, f := range inf.Features {
		got = append(got, f.Var)
	}
	want := []string{jingle.NSFileTransfer, jingle.NSIBB, jingle.NSS5B, jingle.NSHashes}
	for _, h := range fileHashAlgos {
		want = append(want, "urn:xmpp:hash-function-text-names:"+h.String())
	}
	for _, w := range want {
		if !slices.Contains(got, w) {
			t.Errorf("features %v, want %s", got, w)
		}
	}
	if slices.Contains(got, "http://jabber.org/protocol/ibb") {
		t.Errorf("features %v, want no plain IBB: bisat takes IBB only inside Jingle", got)
	}
}
