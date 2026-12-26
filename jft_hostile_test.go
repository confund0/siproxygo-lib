// SPDX-License-Identifier: AGPL-3.0-only

package bisat

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/confund0/siproxygo-lib/internal/jingle"
	"github.com/confund0/siproxygo-lib/internal/xmpp/stanza"
)

func TestXEP0047_2_2_SameIBBSIDTwoPeers(t *testing.T) {
	t.Parallel()
	p := newCallPeer(t)

	const carolJID = "carol@example.net/res"
	const ibbSID = "dup"

	mkOffer := func(sid string) (*jingle.Jingle, []byte) {
		data := make([]byte, 100)
		if _, err := rand.Read(data); err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(data)
		j := fileOfferJingle(sid, ibbSID, 4096)
		j.Contents[0].FileDesc.File.Size = "100"
		j.Contents[0].FileDesc.File.Hashes = []jingle.Hash{{Algo: "sha-256", Value: base64.StdEncoding.EncodeToString(sum[:])}}
		return j, data
	}

	bobJ, bobData := mkOffer("dup-bob")
	carolJ, carolData := mkOffer("dup-carol")

	p.write(peerSet(t, "bo1", bobJ))
	p.result("bo1")
	nextEvent[FileOffer](t, p.ch)

	p.write(peerSetFrom(t, "co1", carolJID, carolJ))
	p.result("co1")
	nextEvent[FileOffer](t, p.ch)

	var bobBuf, carolBuf syncBuf
	bobVerCh, bobErrCh := make(chan bool, 1), make(chan error, 1)
	go func() {
		v, err := p.c.ReceiveFile(context.Background(), "dup-bob", &bobBuf, 0)
		bobVerCh <- v
		bobErrCh <- err
	}()
	p.ack(p.readJingle(jingle.ActionSessionAccept))

	carolVerCh, carolErrCh := make(chan bool, 1), make(chan error, 1)
	go func() {
		v, err := p.c.ReceiveFile(context.Background(), "dup-carol", &carolBuf, 0)
		carolVerCh <- v
		carolErrCh <- err
	}()
	p.ack(p.readJingle(jingle.ActionSessionAccept))

	p.write(ibbIQ("bop", ibbOpenXML(ibbSID, 4096)))
	p.result("bop")
	p.write(ibbIQFrom("cop", carolJID, ibbOpenXML(ibbSID, 4096)))
	p.result("cop")

	for i := range 9 {
		seq := strconv.Itoa(i)
		bid := "bd" + seq
		p.write(ibbIQ(bid, ibbDataXML(ibbSID, seq, bobData[i*10:(i+1)*10])))
		p.result(bid)
		cid := "cd" + seq
		p.write(ibbIQFrom(cid, carolJID, ibbDataXML(ibbSID, seq, carolData[i*10:(i+1)*10])))
		p.result(cid)
	}

	p.write(ibbIQ("bd9", ibbDataXML(ibbSID, "9", bobData[90:100])))
	p.result("bd9")
	bobRecv := p.readJingle(jingle.ActionSessionInfo)
	if bobRecv.Jingle.Received == nil {
		t.Fatalf("got %+v, want received", bobRecv.Jingle)
	}
	bobTerm := p.readJingle(jingle.ActionSessionTerminate)
	if bobTerm.To != callPeerJID || bobTerm.Jingle.Reason == nil || bobTerm.Jingle.Reason.Condition != string(ReasonSuccess) {
		t.Fatalf("got %+v, want success to %s", bobTerm.Jingle, callPeerJID)
	}

	p.write(ibbIQFrom("cd9", carolJID, ibbDataXML(ibbSID, "9", carolData[90:100])))
	p.result("cd9")
	carolRecv := p.readJingle(jingle.ActionSessionInfo)
	if carolRecv.Jingle.Received == nil {
		t.Fatalf("got %+v, want received", carolRecv.Jingle)
	}
	carolTerm := p.readJingle(jingle.ActionSessionTerminate)
	if carolTerm.To != carolJID || carolTerm.Jingle.Reason == nil || carolTerm.Jingle.Reason.Condition != string(ReasonSuccess) {
		t.Fatalf("got %+v, want success to %s", carolTerm.Jingle, carolJID)
	}

	bobVer, bobErr := <-bobVerCh, <-bobErrCh
	if !bobVer || bobErr != nil {
		t.Fatalf("bob: got verified %v err %v, want true, nil", bobVer, bobErr)
	}
	if !bytes.Equal(bobBuf.Bytes(), bobData) {
		t.Fatal("bob: received bytes do not match what was sent")
	}
	carolVer, carolErr := <-carolVerCh, <-carolErrCh
	if !carolVer || carolErr != nil {
		t.Fatalf("carol: got verified %v err %v, want true, nil", carolVer, carolErr)
	}
	if !bytes.Equal(carolBuf.Bytes(), carolData) {
		t.Fatal("carol: received bytes do not match what was sent")
	}
}

func TestXEP0234_6_1_AcceptDropsRange(t *testing.T) {
	t.Parallel()
	p := newCallPeer(t)

	sid, ibbSID := "range-accept", "ibb-range-accept"
	offer := fileOfferJingle(sid, ibbSID, 8192)
	offer.Contents[0].FileDesc.File.Size = "10"
	offer.Contents[0].FileDesc.File.Range = &jingle.Range{}
	p.write(peerSet(t, "ra1", offer))
	p.result("ra1")
	nextEvent[FileOffer](t, p.ch)

	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() {
		_, err := p.c.ReceiveFile(ctx, sid, &syncBuf{}, 0)
		errCh <- err
	}()

	accept := p.readJingle(jingle.ActionSessionAccept)
	if accept.Jingle.Contents[0].FileDesc == nil || accept.Jingle.Contents[0].FileDesc.File.Range != nil {
		t.Fatalf("got accept range %+v, want nil", accept.Jingle.Contents[0].FileDesc)
	}

	cancel()
	term := p.readJingle(jingle.ActionSessionTerminate)
	if term.Jingle.Reason == nil || term.Jingle.Reason.Condition != string(ReasonCancel) {
		t.Fatalf("got terminate %+v, want cancel", term.Jingle)
	}
	if err := <-errCh; !errors.Is(err, context.Canceled) {
		t.Fatalf("got err %v, want context.Canceled", err)
	}
}

func TestXEP0047_2_2_DataBeforeAccept(t *testing.T) {
	t.Parallel()
	p := newCallPeer(t)

	sid, ibbSID := "pending-ibb", "pending-ibb-sid"
	p.write(peerSet(t, "of1", fileOfferJingle(sid, ibbSID, 4096)))
	p.result("of1")
	nextEvent[FileOffer](t, p.ch)

	p.write(ibbIQ("op1", ibbOpenXML(ibbSID, 4096)))
	if _, cond := p.readReply("op1"); cond != string(stanza.ItemNotFound) {
		t.Fatalf("open: got %q, want item-not-found", cond)
	}
	p.write(ibbIQ("dt1", ibbDataXML(ibbSID, "0", []byte("x"))))
	if _, cond := p.readReply("dt1"); cond != string(stanza.ItemNotFound) {
		t.Fatalf("data: got %q, want item-not-found", cond)
	}
	p.write(ibbIQ("cl1", `<close xmlns="http://jabber.org/protocol/ibb" sid="`+ibbSID+`"/>`))
	if _, cond := p.readReply("cl1"); cond != string(stanza.ItemNotFound) {
		t.Fatalf("close: got %q, want item-not-found", cond)
	}
	noEvent(t, p.ch)

	if err := p.c.RejectFile(sid, ""); err != nil {
		t.Fatal(err)
	}
	term := p.readJingle(jingle.ActionSessionTerminate)
	if term.Jingle.Reason == nil || term.Jingle.Reason.Condition != string(ReasonDecline) {
		t.Fatalf("got terminate %+v, want decline", term.Jingle)
	}
}

func TestXEP0234_6_1_ForeignJingleDuringReceive(t *testing.T) {
	t.Parallel()
	data := make([]byte, 100)
	if _, err := rand.Read(data); err != nil {
		t.Fatal(err)
	}
	sid, ibbSID := "foreign-jingle", "foreign-jingle-ibb"
	p, verCh, errCh := checksumXfer(t, sid, ibbSID, data, true, "")

	const other = "bob@example.net/other"
	term := &jingle.Jingle{Action: jingle.ActionSessionTerminate, SID: sid}
	p.write(peerSetFrom(t, "ft1", other, term))
	if _, cond := p.readReply("ft1"); cond != string(stanza.ItemNotFound) {
		t.Fatalf("terminate from other: got %q, want item-not-found", cond)
	}

	wrongSum := sha256.Sum256([]byte("not the real content"))
	badChecksum := `<iq xmlns="jabber:client" type="set" id="fc1" from="` + other + `" to="alice@example.net/phone">` +
		`<jingle xmlns="urn:xmpp:jingle:1" action="session-info" sid="` + sid + `">` +
		hashChecksumXML("a-file-offer", "sha-256", wrongSum[:]) + `</jingle></iq>`
	p.write(badChecksum)
	if _, cond := p.readReply("fc1"); cond != string(stanza.ItemNotFound) {
		t.Fatalf("checksum from other: got %q, want item-not-found", cond)
	}

	realSum := sha256.Sum256(data)
	p.write(jingleIQ("rc1", sid, jingle.ActionSessionInfo, hashChecksumXML("a-file-offer", "sha-256", realSum[:])))
	p.result("rc1")

	p.write(ibbIQ("d0", ibbDataXML(ibbSID, "0", data)))
	p.result("d0")

	recv := p.readJingle(jingle.ActionSessionInfo)
	if recv.Jingle.Received == nil {
		t.Fatalf("got %+v, want a received", recv.Jingle)
	}
	success := p.readJingle(jingle.ActionSessionTerminate)
	if success.Jingle.Reason == nil || success.Jingle.Reason.Condition != string(ReasonSuccess) {
		t.Fatalf("got terminate %+v, want success", success.Jingle)
	}

	verified, err := <-verCh, <-errCh
	if !verified || err != nil {
		t.Fatalf("got verified %v err %v, want true, nil", verified, err)
	}
}

func TestXEP0047_2_2_ForeignPacketsDuringSend(t *testing.T) {
	t.Parallel()
	p := newCallPeer(t)

	data := strings.Repeat("s", 100)
	sid, ibbSID, open, sidCh, errCh := p.sendOffered(t, context.Background(), FileSend{Name: "s.bin", Size: 100}, data, 4096)

	p.write(ibbIQ("fo1", ibbOpenXML(ibbSID, 4096)))
	if _, cond := p.readReply("fo1"); cond != string(stanza.NotAcceptable) {
		t.Fatalf("open from bob: got %q, want not-acceptable", cond)
	}
	p.write(ibbIQ("fd1", ibbDataXML(ibbSID, "0", []byte("x"))))
	if _, cond := p.readReply("fd1"); cond != string(stanza.NotAcceptable) {
		t.Fatalf("data from bob: got %q, want not-acceptable", cond)
	}

	const other = "bob@example.net/other"
	p.write(ibbIQFrom("fc1", other, `<close xmlns="http://jabber.org/protocol/ibb" sid="`+ibbSID+`"/>`))
	if _, cond := p.readReply("fc1"); cond != string(stanza.ItemNotFound) {
		t.Fatalf("close from other: got %q, want item-not-found", cond)
	}
	otherTerm := &jingle.Jingle{Action: jingle.ActionSessionTerminate, SID: sid}
	p.write(peerSetFrom(t, "ft1", other, otherTerm))
	if _, cond := p.readReply("ft1"); cond != string(stanza.ItemNotFound) {
		t.Fatalf("terminate from other: got %q, want item-not-found", cond)
	}

	p.ack(open)
	received, _ := p.sendBlocks(t, ibbSID, []byte(data), 4096, 0, false)
	if string(received) != data {
		t.Fatalf("got %d bytes, want the input", len(received))
	}
	p.wantChecksumClose(t, ibbSID, []byte(data))

	termOK := &jingle.Jingle{Action: jingle.ActionSessionTerminate, SID: sid, Reason: &jingle.Reason{Condition: string(ReasonSuccess)}}
	p.write(peerSet(t, "term-ok", termOK))
	p.result("term-ok")

	gotSID, err := <-sidCh, <-errCh
	if gotSID != sid || err != nil {
		t.Fatalf("got sid %q err %v, want %s, nil", gotSID, err, sid)
	}
}

func TestXEP0234_5_HostileOffer(t *testing.T) {
	t.Parallel()
	p := newCallPeer(t)

	var hashes strings.Builder
	for i := range 2000 {
		hashes.WriteString(`<hash xmlns="urn:xmpp:hashes:2" algo="x-unknown-` + strconv.Itoa(i) + `">AAAA</hash>`)
	}
	goodDigest := []byte("0123456789abcdef0123456789abcdef")
	hashes.WriteString(`<hash xmlns="urn:xmpp:hashes:2" algo="sha-256">` + base64.StdEncoding.EncodeToString(goodDigest) + `</hash>`)
	for range 50 {
		hashes.WriteString(`<hash xmlns="urn:xmpp:hashes:2" algo="sha-256">!!</hash>`)
	}
	nest := strings.Repeat(`<x xmlns="urn:example:deep">`, 20000) + strings.Repeat(`</x>`, 20000)
	desc := strings.Repeat("d", 100000)
	file := `<name>../../x/evil.txt</name><size>10</size><desc>` + desc + `</desc>` + hashes.String() + nest
	content := `<content creator="initiator" name="file" senders="initiator">` +
		`<description xmlns="urn:xmpp:jingle:apps:file-transfer:5"><file>` + file + `</file></description>` +
		`<transport xmlns="urn:xmpp:jingle:transports:ibb:1" sid="hostile-offer-ibb" block-size="4096"/></content>`

	sid := "hostile-offer"
	p.write(jingleIQ("ho1", sid, jingle.ActionSessionInitiate, content))
	p.result("ho1")

	offer := nextEvent[FileOffer](t, p.ch)
	if offer.Name != "evil.txt" || offer.Size != 10 || len(offer.Desc) != 100000 {
		t.Fatalf("got name %q size %d desc len %d, want evil.txt 10 100000", offer.Name, offer.Size, len(offer.Desc))
	}
	if len(offer.Hashes) != 1 || !bytes.Equal(offer.Hashes["sha-256"], goodDigest) {
		t.Fatalf("got hashes %v, want only sha-256: %x", offer.Hashes, goodDigest)
	}

	if err := p.c.RejectFile(sid, ""); err != nil {
		t.Fatal(err)
	}
	term := p.readJingle(jingle.ActionSessionTerminate)
	if term.Jingle.SID != sid || term.Jingle.Reason == nil || term.Jingle.Reason.Condition != string(ReasonDecline) {
		t.Fatalf("got terminate %+v, want decline", term.Jingle)
	}
}

func (p *callPeer) wantLeakEnd(t *testing.T, sid string, verCh chan bool, errCh chan error) {
	t.Helper()
	for {
		s := p.read()
		if s.Type == "set" {
			p.ack(s)
		}
		if s.Jingle != nil && s.Jingle.Action == jingle.ActionSessionTerminate && s.Jingle.SID == sid {
			break
		}
	}
	<-verCh
	if err := <-errCh; err == nil {
		t.Fatalf("sid %s: got nil error, want non-nil", sid)
	}
}

func TestXEP0047_6_HostileInputNoLeak(t *testing.T) {
	p := newCallPeer(t)
	g0 := runtime.NumGoroutine()

	for n := 1; n <= 7; n++ {
		sid := "leak-" + strconv.Itoa(n)
		ibbSID := "leak-ibb-" + strconv.Itoa(n)
		size := 100
		if n == 3 {
			size = 10
		}
		data := make([]byte, size)
		if _, err := rand.Read(data); err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(data)
		offer := fileOfferJingle(sid, ibbSID, 8192)
		offer.Contents[0].FileDesc.File.Size = strconv.Itoa(size)
		offer.Contents[0].FileDesc.File.Hashes = []jingle.Hash{{Algo: "sha-256", Value: base64.StdEncoding.EncodeToString(sum[:])}}
		p.write(peerSet(t, "of-"+sid, offer))
		p.result("of-" + sid)
		nextEvent[FileOffer](t, p.ch)

		ctx, cancel := context.WithCancel(context.Background())
		verCh, errCh := make(chan bool, 1), make(chan error, 1)
		go func() {
			v, err := p.c.ReceiveFile(ctx, sid, &syncBuf{}, 0)
			verCh <- v
			errCh <- err
		}()
		p.ack(p.readJingle(jingle.ActionSessionAccept))

		if n == 6 {

			p.write(ibbIQ("op-"+sid, ibbOpenXML(ibbSID, 2048)))
		} else {
			p.write(ibbIQ("op-"+sid, ibbOpenXML(ibbSID, 4096)))
			p.result("op-" + sid)
		}

		switch n {
		case 1:
			p.write(ibbIQ("d1-"+sid, ibbDataXML(ibbSID, "0", data[:10])))
			p.result("d1-" + sid)
			p.write(ibbIQ("d2-"+sid, ibbDataXML(ibbSID, "0", data[:10])))
			p.wantLeakEnd(t, sid, verCh, errCh)
		case 2:
			p.write(ibbIQ("d1-"+sid, `<data xmlns="http://jabber.org/protocol/ibb" seq="0" sid="`+ibbSID+`">AA!A</data>`))
			p.wantLeakEnd(t, sid, verCh, errCh)
		case 3:
			p.write(ibbIQ("d1-"+sid, ibbDataXML(ibbSID, "0", make([]byte, 20))))
			p.wantLeakEnd(t, sid, verCh, errCh)
		case 4:
			p.write(ibbIQ("d1-"+sid, ibbDataXML(ibbSID, "0", data[:10])))
			p.result("d1-" + sid)
			p.write(ibbIQ("c1-"+sid, `<close xmlns="http://jabber.org/protocol/ibb" sid="`+ibbSID+`"/>`))
			p.wantLeakEnd(t, sid, verCh, errCh)
		case 5:
			p.write(ibbIQ("d1-"+sid, ibbDataXML(ibbSID, "0", data[:10])))
			p.result("d1-" + sid)
			term := &jingle.Jingle{Action: jingle.ActionSessionTerminate, SID: sid, Reason: &jingle.Reason{Condition: string(ReasonCancel)}}
			p.write(peerSet(t, "t1-"+sid, term))
			p.result("t1-" + sid)
			<-verCh
			if err := <-errCh; err == nil {
				t.Fatalf("sid %s: got nil error, want non-nil", sid)
			}
		case 6:
			p.wantLeakEnd(t, sid, verCh, errCh)
		case 7:
			p.write(ibbIQ("d1-"+sid, ibbDataXML(ibbSID, "0", data[:10])))
			p.result("d1-" + sid)
			cancel()
			p.wantLeakEnd(t, sid, verCh, errCh)
		}
		cancel()
	}

	goroutinesBack(t, g0)
	deadline := time.Now().Add(2 * time.Second)
	for {
		p.c.mu.Lock()
		empty := len(p.c.xfers) == 0 && len(p.c.callOut) == 0 && len(p.c.callIQAfter) == 0 && len(p.c.callIQSend) == 0
		xfers, out, after, send := len(p.c.xfers), len(p.c.callOut), len(p.c.callIQAfter), len(p.c.callIQSend)
		p.c.mu.Unlock()
		if empty {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("got xfers=%d callOut=%d callIQAfter=%d callIQSend=%d after 2s, want all 0", xfers, out, after, send)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestXEP0166_6_7_RefusedOffersNoWaiter(t *testing.T) {
	p := newCallPeer(t)
	g0 := runtime.NumGoroutine()

	for n := range 20 {
		sid := "refuse-nowait-" + strconv.Itoa(n)
		id := "rn" + strconv.Itoa(n)
		offer := fileOfferJingle(sid, "ibb-"+sid, 8192)
		offer.Contents[0].Security = &jingle.Security{}
		p.write(peerSet(t, id, offer))
		p.result(id)
		term := p.readJingle(jingle.ActionSessionTerminate)
		if term.Jingle.SID != sid || term.Jingle.Reason == nil || term.Jingle.Reason.Condition != string(ReasonSecurityError) {
			t.Fatalf("terminate %+v, want sid %s reason %s", term.Jingle, sid, ReasonSecurityError)
		}
	}

	goroutinesBack(t, g0)
}
