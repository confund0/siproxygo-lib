// SPDX-License-Identifier: AGPL-3.0-only

package bisat

import (
	"bytes"
	"context"
	"crypto/rand"
	"net"
	"strconv"
	"testing"
	"time"

	"github.com/confund0/siproxygo-lib/internal/jingle"
	"github.com/confund0/siproxygo-lib/internal/s5b/s5btest"
	"github.com/confund0/siproxygo-lib/internal/xmpp/stanza"
)

func replaceContent(sid string, ct jingle.Content) *jingle.Jingle {
	return &jingle.Jingle{Action: jingle.ActionTransportReplace, SID: sid, Contents: []jingle.Content{ct}}
}

func replaceIBB(sid, ibbSID string, block int) *jingle.Jingle {
	return replaceContent(sid, jingle.Content{Creator: "initiator", Name: "a-file-offer",
		IBB: &jingle.IBBTransport{SID: ibbSID, BlockSize: block}})
}

func TestXEP0166_7_2_15_FileReplaceAccept(t *testing.T) {
	t.Parallel()
	p := newCallPeer(t)
	host, port := closedPort(t)

	sid, s5bSID := "ft-replace-accept", "s5b-sid-replace-accept"
	cands := []jingle.S5BCandidate{{CID: "c1", Host: host, Port: port, Priority: "100", JID: callPeerJID}}
	data := make([]byte, 5000)
	if _, err := rand.Read(data); err != nil {
		t.Fatal(err)
	}
	p.write(peerSet(t, "o1", s5bDataOffer(sid, s5bSID, cands, len(data))))
	p.result("o1")
	nextEvent[FileOffer](t, p.ch)

	var w syncBuf
	verCh, errCh := make(chan bool, 1), make(chan error, 1)
	go func() {
		v, err := p.c.ReceiveFile(context.Background(), sid, &w, 0)
		verCh <- v
		errCh <- err
	}()
	p.readJingle(jingle.ActionSessionAccept)
	p.readJingle(jingle.ActionTransportInfo)

	p.write(peerSet(t, "ce1", s5bTI(sid, s5bSID, &jingle.S5BTransport{CandidateError: &struct{}{}})))
	p.result("ce1")

	ibbSID := "rib"
	p.write(peerSet(t, "r1", replaceIBB(sid, ibbSID, 8192)))
	p.result("r1")
	accept := p.readJingle(jingle.ActionTransportAccept)
	ct := accept.Jingle.Contents[0]
	if ct.Creator != "initiator" || ct.Name != "a-file-offer" || ct.IBB == nil || ct.IBB.SID != ibbSID || ct.IBB.BlockSize != 4096 {
		t.Fatalf("got accept %+v, want ibb sid %s block 4096", ct, ibbSID)
	}

	p.write(ibbIQ("op1", ibbOpenXML(ibbSID, 4096)))
	p.result("op1")
	blocks := [][]byte{data[:4096], data[4096:]}
	for i, b := range blocks {
		id := "d" + strconv.Itoa(i)
		p.write(ibbIQ(id, ibbDataXML(ibbSID, strconv.Itoa(i), b)))
		p.result(id)
	}
	p.write(ibbIQ("cl1", `<close xmlns="http://jabber.org/protocol/ibb" sid="`+ibbSID+`"/>`))
	p.result("cl1")
	p.write(jingleIQ("cs1", sid, jingle.ActionSessionInfo, checksumXML("a-file-offer", data)))
	p.result("cs1")

	p.readJingle(jingle.ActionSessionInfo)
	term := p.readJingle(jingle.ActionSessionTerminate)
	if term.Jingle.Reason == nil || term.Jingle.Reason.Condition != string(ReasonSuccess) {
		t.Fatalf("got terminate %+v, want success", term.Jingle)
	}

	verified, rerr := <-verCh, <-errCh
	if !verified || rerr != nil {
		t.Fatalf("got verified %v err %v, want true, nil", verified, rerr)
	}
	if !bytes.Equal(w.Bytes(), data) {
		t.Fatal("received bytes do not match what was sent")
	}
}

func TestXEP0166_7_2_15_FileReplaceReject(t *testing.T) {
	t.Parallel()

	bothError := func(t *testing.T, sid, s5bSID string) (p *callPeer, cancel context.CancelFunc) {
		t.Helper()
		p = newCallPeer(t)
		host, port := closedPort(t)
		cands := []jingle.S5BCandidate{{CID: "c1", Host: host, Port: port, Priority: "100", JID: callPeerJID}}
		p.write(peerSet(t, "o1", fileOfferJingleS5B(sid, s5bSID, cands)))
		p.result("o1")
		nextEvent[FileOffer](t, p.ch)

		var ctx context.Context
		ctx, cancel = context.WithCancel(context.Background())
		go func() { p.c.ReceiveFile(ctx, sid, &syncBuf{}, 0) }()
		p.readJingle(jingle.ActionSessionAccept)
		p.readJingle(jingle.ActionTransportInfo)

		p.write(peerSet(t, "ce1", s5bTI(sid, s5bSID, &jingle.S5BTransport{CandidateError: &struct{}{}})))
		p.result("ce1")
		return p, cancel
	}

	end := func(t *testing.T, p *callPeer, sid string, cancel context.CancelFunc) {
		t.Helper()
		cancel()
		term := p.readJingle(jingle.ActionSessionTerminate)
		if term.Jingle.SID != sid || term.Jingle.Reason == nil || term.Jingle.Reason.Condition != string(ReasonCancel) {
			t.Fatalf("got %+v, want a cancel terminate", term.Jingle)
		}
	}

	t.Run("s5b_transport", func(t *testing.T) {
		t.Parallel()
		sid, s5bSID := "ft-reject-s5b", "s5b-sid-reject-s5b"
		p, cancel := bothError(t, sid, s5bSID)
		rep := replaceContent(sid, jingle.Content{Creator: "initiator", Name: "a-file-offer", S5B: &jingle.S5BTransport{SID: "r-sid"}})
		p.write(peerSet(t, "r1", rep))
		p.result("r1")
		rej := p.readJingle(jingle.ActionTransportReject)
		ct := rej.Jingle.Contents[0]
		if ct.Creator != "initiator" || ct.Name != "a-file-offer" || ct.S5B == nil || ct.S5B.SID != "r-sid" {
			t.Fatalf("got reject %+v, want the S5B transport echoed", ct)
		}
		end(t, p, sid, cancel)
	})

	t.Run("bad_ibb_block", func(t *testing.T) {
		t.Parallel()
		sid, s5bSID := "ft-reject-badibb", "s5b-sid-reject-badibb"
		p, cancel := bothError(t, sid, s5bSID)
		p.write(peerSet(t, "r1", replaceIBB(sid, "r-sid", 100)))
		p.result("r1")
		rej := p.readJingle(jingle.ActionTransportReject)
		ct := rej.Jingle.Contents[0]
		if ct.Creator != "initiator" || ct.Name != "a-file-offer" || ct.IBB == nil || ct.IBB.SID != "r-sid" || ct.IBB.BlockSize != 100 {
			t.Fatalf("got reject %+v, want the IBB transport echoed", ct)
		}
		end(t, p, sid, cancel)
	})

	t.Run("sid_taken", func(t *testing.T) {
		t.Parallel()
		sid, s5bSID := "ft-reject-sidtaken", "s5b-sid-reject-sidtaken"
		p, cancel := bothError(t, sid, s5bSID)

		p.write(peerSet(t, "o2", fileOfferJingle("ft-reject-sidtaken-2", "taken-sid", 4096)))
		p.result("o2")
		nextEvent[FileOffer](t, p.ch)

		p.write(peerSet(t, "r1", replaceIBB(sid, "taken-sid", 4096)))
		p.result("r1")
		rej := p.readJingle(jingle.ActionTransportReject)
		ct := rej.Jingle.Contents[0]
		if ct.IBB == nil || ct.IBB.SID != "taken-sid" {
			t.Fatalf("got reject %+v, want the IBB transport echoed", ct)
		}
		end(t, p, sid, cancel)
	})

	t.Run("pumping", func(t *testing.T) {
		t.Parallel()
		p := newCallPeer(t)
		host := s5btest.Start(t, 0)
		hostHost, hostPort, err := net.SplitHostPort(host.Addr)
		if err != nil {
			t.Fatal(err)
		}

		sid, s5bSID := "ft-reject-pumping", "s5b-sid-reject-pumping"
		cands := []jingle.S5BCandidate{{CID: "c1", Host: hostHost, Port: hostPort, Priority: "100", JID: callPeerJID}}
		data := make([]byte, 5000)
		if _, err := rand.Read(data); err != nil {
			t.Fatal(err)
		}
		offer := s5bDataOffer(sid, s5bSID, cands, len(data))
		p.write(peerSet(t, "o1", offer))
		p.result("o1")
		nextEvent[FileOffer](t, p.ch)

		var w syncBuf
		verCh, errCh := make(chan bool, 1), make(chan error, 1)
		go func() {
			v, err := p.c.ReceiveFile(context.Background(), sid, &w, 0)
			verCh <- v
			errCh <- err
		}()
		p.readJingle(jingle.ActionSessionAccept)
		host.Request(t)
		p.readJingle(jingle.ActionTransportInfo)

		p.write(peerSet(t, "ce1", s5bTI(sid, s5bSID, &jingle.S5BTransport{CandidateError: &struct{}{}})))
		p.result("ce1")

		p.write(peerSet(t, "r1", replaceIBB(sid, "r-sid", 4096)))
		p.result("r1")
		rej := p.readJingle(jingle.ActionTransportReject)
		ct := rej.Jingle.Contents[0]
		if ct.IBB == nil || ct.IBB.SID != "r-sid" {
			t.Fatalf("got reject %+v, want the IBB transport echoed", ct)
		}

		host.Write(t, data)
		p.write(jingleIQ("cs1", sid, jingle.ActionSessionInfo, checksumXML("a-file-offer", data)))
		p.result("cs1")

		p.readJingle(jingle.ActionSessionInfo)
		term := p.readJingle(jingle.ActionSessionTerminate)
		if term.Jingle.Reason == nil || term.Jingle.Reason.Condition != string(ReasonSuccess) {
			t.Fatalf("got terminate %+v, want success", term.Jingle)
		}

		verified, rerr := <-verCh, <-errCh
		if !verified || rerr != nil {
			t.Fatalf("got verified %v err %v, want true, nil", verified, rerr)
		}
		if !bytes.Equal(w.Bytes(), data) {
			t.Fatal("received bytes do not match what was sent")
		}
	})
}

func TestXEP0166_7_2_15_FileReplaceOutOfOrder(t *testing.T) {
	t.Parallel()

	t.Run("pending_offer", func(t *testing.T) {
		t.Parallel()
		p := newCallPeer(t)
		sid, s5bSID := "ft-oo-pending", "s5b-sid-oo-pending"
		p.write(peerSet(t, "o1", fileOfferJingleS5B(sid, s5bSID, nil)))
		p.result("o1")
		nextEvent[FileOffer](t, p.ch)

		p.write(peerSet(t, "r1", replaceIBB(sid, "r-sid", 4096)))
		_, cond := p.readReply("r1")
		if cond != string(stanza.UnexpectedRequest) {
			t.Fatalf("got %q, want %s (out-of-order)", cond, stanza.UnexpectedRequest)
		}
		noEvent(t, p.ch)
	})

	running := func(t *testing.T) (p *callPeer, sid, ibbSID string, data []byte, verCh chan bool, errCh chan error) {
		t.Helper()
		p = newCallPeer(t)
		sid, ibbSID = "ft-oo-running", "ibb-oo-running"
		offer := fileOfferJingle(sid, ibbSID, 4096)
		offer.Contents[0].FileDesc.File.Size = "100"
		offer.Contents[0].FileDesc.File.Hashes = nil
		p.write(peerSet(t, "o1", offer))
		p.result("o1")
		nextEvent[FileOffer](t, p.ch)

		data = make([]byte, 100)
		if _, err := rand.Read(data); err != nil {
			t.Fatal(err)
		}
		verCh, errCh = make(chan bool, 1), make(chan error, 1)
		go func() {
			v, err := p.c.ReceiveFile(context.Background(), sid, &bytes.Buffer{}, 0)
			verCh <- v
			errCh <- err
		}()
		p.readJingle(jingle.ActionSessionAccept)
		return p, sid, ibbSID, data, verCh, errCh
	}
	finish := func(t *testing.T, p *callPeer, sid, ibbSID string, data []byte, verCh chan bool, errCh chan error) {
		t.Helper()
		p.write(ibbIQ("op1", ibbOpenXML(ibbSID, 4096)))
		p.result("op1")
		p.write(ibbIQ("d0", ibbDataXML(ibbSID, "0", data)))
		p.result("d0")
		p.write(jingleIQ("cs1", sid, jingle.ActionSessionInfo, checksumXML("a-file-offer", data)))
		p.result("cs1")
		p.readJingle(jingle.ActionSessionInfo)
		term := p.readJingle(jingle.ActionSessionTerminate)
		if term.Jingle.Reason == nil || term.Jingle.Reason.Condition != string(ReasonSuccess) {
			t.Fatalf("got terminate %+v, want success", term.Jingle)
		}
		verified, rerr := <-verCh, <-errCh
		if !verified || rerr != nil {
			t.Fatalf("got verified %v err %v, want true, nil", verified, rerr)
		}
	}

	t.Run("accept_from_peer", func(t *testing.T) {
		t.Parallel()
		p, sid, ibbSID, data, verCh, errCh := running(t)
		p.write(peerSet(t, "a1", &jingle.Jingle{Action: jingle.ActionTransportAccept, SID: sid}))
		_, cond := p.readReply("a1")
		if cond != string(stanza.UnexpectedRequest) {
			t.Fatalf("got %q, want %s (out-of-order)", cond, stanza.UnexpectedRequest)
		}
		finish(t, p, sid, ibbSID, data, verCh, errCh)
	})

	t.Run("reject_from_peer", func(t *testing.T) {
		t.Parallel()
		p, sid, ibbSID, data, verCh, errCh := running(t)
		p.write(peerSet(t, "j1", &jingle.Jingle{Action: jingle.ActionTransportReject, SID: sid}))
		_, cond := p.readReply("j1")
		if cond != string(stanza.UnexpectedRequest) {
			t.Fatalf("got %q, want %s (out-of-order)", cond, stanza.UnexpectedRequest)
		}
		finish(t, p, sid, ibbSID, data, verCh, errCh)
	})

	t.Run("two_contents", func(t *testing.T) {
		t.Parallel()
		p, sid, ibbSID, data, verCh, errCh := running(t)
		rep := &jingle.Jingle{Action: jingle.ActionTransportReplace, SID: sid, Contents: []jingle.Content{
			{Creator: "initiator", Name: "a-file-offer", IBB: &jingle.IBBTransport{SID: "x", BlockSize: 4096}},
			{Creator: "initiator", Name: "a-file-offer", IBB: &jingle.IBBTransport{SID: "y", BlockSize: 4096}},
		}}
		p.write(peerSet(t, "r1", rep))
		_, cond := p.readReply("r1")
		if cond != string(stanza.BadRequest) {
			t.Fatalf("got %q, want %s (bad-request)", cond, stanza.BadRequest)
		}
		finish(t, p, sid, ibbSID, data, verCh, errCh)
	})

	t.Run("wrong_name", func(t *testing.T) {
		t.Parallel()
		p, sid, ibbSID, data, verCh, errCh := running(t)
		p.write(peerSet(t, "r1", replaceContent(sid, jingle.Content{Creator: "initiator", Name: "other",
			IBB: &jingle.IBBTransport{SID: "x", BlockSize: 4096}})))
		_, cond := p.readReply("r1")
		if cond != string(stanza.BadRequest) {
			t.Fatalf("got %q, want %s (bad-request)", cond, stanza.BadRequest)
		}
		finish(t, p, sid, ibbSID, data, verCh, errCh)
	})

	t.Run("valid_replace_already_ibb", func(t *testing.T) {
		t.Parallel()
		p, sid, ibbSID, data, verCh, errCh := running(t)
		p.write(peerSet(t, "r1", replaceIBB(sid, "repl-sid", 2048)))
		p.result("r1")
		rej := p.readJingle(jingle.ActionTransportReject)
		ct := rej.Jingle.Contents[0]
		if ct.Creator != "initiator" || ct.Name != "a-file-offer" || ct.IBB == nil || ct.IBB.SID != "repl-sid" || ct.IBB.BlockSize != 2048 {
			t.Fatalf("got reject %+v, want the IBB transport echoed", ct)
		}
		finish(t, p, sid, ibbSID, data, verCh, errCh)
	})
}

func TestXEP0260_3_ReplaceDuringConnect(t *testing.T) {
	p := newCallPeer(t)
	hang := s5btest.Start(t, -1)
	host, port, err := net.SplitHostPort(hang.Addr)
	if err != nil {
		t.Fatal(err)
	}

	sid, s5bSID := "ft-replace-connecting", "s5b-sid-replace-connecting"
	cands := []jingle.S5BCandidate{{CID: "c1", Host: host, Port: port, Priority: "100", JID: callPeerJID}}
	data := make([]byte, 3000)
	if _, err := rand.Read(data); err != nil {
		t.Fatal(err)
	}
	p.write(peerSet(t, "o1", s5bDataOffer(sid, s5bSID, cands, len(data))))
	p.result("o1")
	nextEvent[FileOffer](t, p.ch)

	var w syncBuf
	verCh, errCh := make(chan bool, 1), make(chan error, 1)
	go func() {
		v, err := p.c.ReceiveFile(context.Background(), sid, &w, 0)
		verCh <- v
		errCh <- err
	}()
	p.readJingle(jingle.ActionSessionAccept)
	hang.Request(t)

	ibbSID := "rib-connecting"
	p.write(peerSet(t, "r1", replaceIBB(sid, ibbSID, 8192)))
	p.result("r1")
	accept := p.readJingle(jingle.ActionTransportAccept)
	ct := accept.Jingle.Contents[0]
	if ct.IBB == nil || ct.IBB.SID != ibbSID || ct.IBB.BlockSize != 4096 {
		t.Fatalf("got accept %+v, want ibb sid %s block 4096", ct, ibbSID)
	}
	hang.WaitClosed(t)

	p.write(ibbIQ("op1", ibbOpenXML(ibbSID, 4096)))
	p.result("op1")
	p.write(ibbIQ("d0", ibbDataXML(ibbSID, "0", data)))
	p.result("d0")
	p.write(jingleIQ("cs1", sid, jingle.ActionSessionInfo, checksumXML("a-file-offer", data)))
	p.result("cs1")

	p.readJingle(jingle.ActionSessionInfo)
	term := p.readJingle(jingle.ActionSessionTerminate)
	if term.Jingle.Reason == nil || term.Jingle.Reason.Condition != string(ReasonSuccess) {
		t.Fatalf("got terminate %+v, want success", term.Jingle)
	}

	verified, rerr := <-verCh, <-errCh
	if !verified || rerr != nil {
		t.Fatalf("got verified %v err %v, want true, nil", verified, rerr)
	}
	if !bytes.Equal(w.Bytes(), data) {
		t.Fatal("received bytes do not match what was sent")
	}
}

func TestXEP0260_2_4_ProxyErrorThenReplace(t *testing.T) {
	p := newCallPeer(t)
	host := s5btest.Start(t, 0)
	hostHost, hostPort, err := net.SplitHostPort(host.Addr)
	if err != nil {
		t.Fatal(err)
	}

	sid, s5bSID := "ft-proxyerror-replace", "s5b-sid-proxyerror-replace"
	cands := []jingle.S5BCandidate{{CID: "c1", Host: hostHost, Port: hostPort, Priority: "100", Type: "proxy", JID: callPeerJID}}
	data := make([]byte, 2000)
	if _, err := rand.Read(data); err != nil {
		t.Fatal(err)
	}
	offer := s5bDataOffer(sid, s5bSID, cands, len(data))
	p.write(peerSet(t, "o1", offer))
	p.result("o1")
	nextEvent[FileOffer](t, p.ch)

	var w syncBuf
	verCh, errCh := make(chan bool, 1), make(chan error, 1)
	go func() {
		v, err := p.c.ReceiveFile(context.Background(), sid, &w, 0)
		verCh <- v
		errCh <- err
	}()
	p.readJingle(jingle.ActionSessionAccept)
	host.Request(t)
	s := p.readJingle(jingle.ActionTransportInfo)
	ct := s.Jingle.Contents[0]
	if ct.S5B == nil || ct.S5B.CandidateUsed == nil || ct.S5B.CandidateUsed.CID != "c1" {
		t.Fatalf("got %+v, want candidate-used c1", ct.S5B)
	}

	p.write(peerSet(t, "ce1", s5bTI(sid, s5bSID, &jingle.S5BTransport{CandidateError: &struct{}{}})))
	p.result("ce1")

	p.write(peerSet(t, "pe1", s5bTI(sid, s5bSID, &jingle.S5BTransport{ProxyError: &struct{}{}})))
	p.result("pe1")

	type decoded struct {
		s   callStanza
		err error
	}
	readCh := make(chan decoded, 1)
	go func() {
		var s callStanza
		err := p.d.Decode(&s)
		readCh <- decoded{s, err}
	}()
	select {
	case r := <-readCh:
		t.Fatalf("read %s %+v err %v, want nothing within 300 ms", r.s.XMLName.Local, r.s.Jingle, r.err)
	case <-time.After(300 * time.Millisecond):
	}

	ibbSID := "rib-proxyerror"
	p.write(peerSet(t, "r1", replaceIBB(sid, ibbSID, 8192)))
	r := <-readCh
	if r.err != nil {
		t.Fatal(r.err)
	}
	if r.s.XMLName.Local != "iq" || r.s.ID != "r1" || r.s.Type != "result" {
		t.Fatalf("got %s id %q type %q, want the reply to r1", r.s.XMLName.Local, r.s.ID, r.s.Type)
	}
	accept := p.readJingle(jingle.ActionTransportAccept)
	ct2 := accept.Jingle.Contents[0]
	if ct2.IBB == nil || ct2.IBB.SID != ibbSID || ct2.IBB.BlockSize != 4096 {
		t.Fatalf("got accept %+v, want ibb sid %s block 4096", ct2, ibbSID)
	}
	host.WaitClosed(t)

	p.write(ibbIQ("op1", ibbOpenXML(ibbSID, 4096)))
	p.result("op1")
	p.write(ibbIQ("d0", ibbDataXML(ibbSID, "0", data)))
	p.result("d0")
	p.write(jingleIQ("cs1", sid, jingle.ActionSessionInfo, checksumXML("a-file-offer", data)))
	p.result("cs1")

	p.readJingle(jingle.ActionSessionInfo)
	term := p.readJingle(jingle.ActionSessionTerminate)
	if term.Jingle.Reason == nil || term.Jingle.Reason.Condition != string(ReasonSuccess) {
		t.Fatalf("got terminate %+v, want success", term.Jingle)
	}

	verified, rerr := <-verCh, <-errCh
	if !verified || rerr != nil {
		t.Fatalf("got verified %v err %v, want true, nil", verified, rerr)
	}
	if !bytes.Equal(w.Bytes(), data) {
		t.Fatal("received bytes do not match what was sent")
	}
}

func TestXEP0260_3_FallbackSIDTaken(t *testing.T) {
	t.Parallel()
	p := newCallPeer(t)
	host, port := closedPort(t)

	sid, s5bSID := "ft-sidtaken-fallback", "s5b-sid-sidtaken-fallback"
	cands := []jingle.S5BCandidate{{CID: "c1", Host: host, Port: port, Priority: "100", JID: callPeerJID}}
	p.write(peerSet(t, "o1", fileOfferJingleS5B(sid, s5bSID, cands)))
	p.result("o1")
	nextEvent[FileOffer](t, p.ch)

	ctx, cancel := context.WithCancel(context.Background())
	go func() { p.c.ReceiveFile(ctx, sid, &syncBuf{}, 0) }()
	p.readJingle(jingle.ActionSessionAccept)
	p.readJingle(jingle.ActionTransportInfo)

	p.write(peerSet(t, "ce1", s5bTI(sid, s5bSID, &jingle.S5BTransport{CandidateError: &struct{}{}})))
	p.result("ce1")

	p.write(peerSet(t, "r1", replaceIBB(sid, "rib", 4096)))
	p.result("r1")
	p.readJingle(jingle.ActionTransportAccept)

	sid2 := "ft-sidtaken-fallback-2"
	p.write(peerSet(t, "o2", fileOfferJingle(sid2, "rib", 4096)))
	p.result("o2")
	term2 := p.readJingle(jingle.ActionSessionTerminate)
	if term2.Jingle.SID != sid2 || term2.Jingle.Reason == nil || term2.Jingle.Reason.Condition != string(ReasonFailedApplication) {
		t.Fatalf("got %+v, want failed-application for the taken sid", term2.Jingle)
	}
	noEvent(t, p.ch)

	cancel()
	term := p.readJingle(jingle.ActionSessionTerminate)
	if term.Jingle.SID != sid || term.Jingle.Reason == nil || term.Jingle.Reason.Condition != string(ReasonCancel) {
		t.Fatalf("got %+v, want a cancel terminate for %s", term.Jingle, sid)
	}
}
