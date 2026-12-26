// SPDX-License-Identifier: AGPL-3.0-only

package bisat

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/xml"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/confund0/siproxygo-lib/internal/jingle"
	"github.com/confund0/siproxygo-lib/internal/proxytest"
	"github.com/confund0/siproxygo-lib/internal/s5b"
	"github.com/confund0/siproxygo-lib/internal/s5b/s5btest"
	"github.com/confund0/siproxygo-lib/internal/xmpp"
	"github.com/confund0/siproxygo-lib/internal/xmpp/jid"
	"github.com/confund0/siproxygo-lib/internal/xmpp/stream"
)

func setS5BOwn(p *callPeer) {
	p.c.mu.Lock()
	p.c.s5bAddrs = func() ([]netip.Addr, error) { return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil }
	p.c.mu.Unlock()
}

func TestXEP0260_2_1_AcceptOwnCandidates(t *testing.T) {
	t.Parallel()
	p := newCallPeer(t)
	setS5BOwn(p)

	sid, s5bSID := "s5b-own", "s5b-sid-own"
	p.write(peerSet(t, "o1", fileOfferJingleS5B(sid, s5bSID, nil)))
	p.result("o1")
	nextEvent[FileOffer](t, p.ch)

	go func() { p.c.ReceiveFile(context.Background(), sid, &syncBuf{}, 0) }()
	s := p.readJingle(jingle.ActionSessionAccept)
	ct := s.Jingle.Contents[0]
	if ct.S5B == nil || len(ct.S5B.Candidates) != 1 {
		t.Fatalf("got %+v, want one own candidate", ct.S5B)
	}
	c := ct.S5B.Candidates[0]
	if c.JID != "alice@example.net/phone" || c.Host != "127.0.0.1" || c.Type != "direct" {
		t.Fatalf("got candidate %+v, want jid alice@example.net/phone host 127.0.0.1 type direct", c)
	}
	if want := strconv.FormatUint(126<<16+65535, 10); c.Priority != want {
		t.Fatalf("got priority %s, want %s", c.Priority, want)
	}
	if port, err := strconv.Atoi(c.Port); err != nil || port <= 0 {
		t.Fatalf("got port %q, want a listening port", c.Port)
	}
	if ct.S5B.DstAddr != "" || ct.S5B.Mode != "" {
		t.Fatalf("got dstaddr %q mode %q, want neither", ct.S5B.DstAddr, ct.S5B.Mode)
	}
}

func TestXEP0260_6_1_NoCandidatesWhenOff(t *testing.T) {
	t.Parallel()

	check := func(t *testing.T, p *callPeer, sid, s5bSID string) {
		t.Helper()
		setS5BOwn(p)
		p.write(peerSet(t, "o1", fileOfferJingleS5B(sid, s5bSID, nil)))
		p.result("o1")
		nextEvent[FileOffer](t, p.ch)
		go func() { p.c.ReceiveFile(context.Background(), sid, &syncBuf{}, 0) }()
		s := p.readJingle(jingle.ActionSessionAccept)
		if cands := s.Jingle.Contents[0].S5B.Candidates; len(cands) != 0 {
			t.Fatalf("got candidates %+v, want none", cands)
		}
	}

	t.Run("no_s5b_direct", func(t *testing.T) {
		t.Parallel()
		cfg := testConfig()
		ch := make(chan Event, 64)
		cfg.OnEvent = func(e Event) { ch <- e }
		cfg.NoS5BDirect = true
		p := newCallPeerCfg(t, cfg, ch)
		p.startSender()
		check(t, p, "s5b-off-flag", "s5b-sid-off-flag")
	})

	t.Run("proxy", func(t *testing.T) {
		t.Parallel()
		px := proxytest.Start(t, "socks5", "", "", func(string) (string, string) { return "", "" })
		cfg := testConfig()
		ch := make(chan Event, 64)
		cfg.OnEvent = func(e Event) { ch <- e }
		cfg.Proxy = px.URL
		p := newCallPeerCfg(t, cfg, ch)
		p.startSender()
		check(t, p, "s5b-off-proxy", "s5b-sid-off-proxy")
	})

	t.Run("dial", func(t *testing.T) {
		t.Parallel()
		cfg := testConfig()
		ch := make(chan Event, 64)
		cfg.OnEvent = func(e Event) { ch <- e }
		cfg.Dial = func(context.Context, string) (net.Conn, error) { return nil, errors.New("not used by this test") }
		p := newCallPeerCfg(t, cfg, ch)
		p.startSender()
		check(t, p, "s5b-off-dial", "s5b-sid-off-dial")
	})
}

func TestXEP0260_2_2_NoOfferedHostPort(t *testing.T) {
	t.Parallel()
	skip := []jingle.S5BCandidate{{CID: "p1", Host: "192.0.2.1", Port: "1080"}}
	if !s5bSkipped(skip, "192.0.2.1", "1080") {
		t.Fatal("got false, want true: same host:port as the peer's offer")
	}
	if s5bSkipped(skip, "192.0.2.1", "1081") {
		t.Fatal("got true, want false: a different port")
	}
	if s5bSkipped(skip, "192.0.2.2", "1080") {
		t.Fatal("got true, want false: a different host")
	}
}

func TestXEP0260_2_4_PeerUsesOurCandidate(t *testing.T) {
	t.Parallel()
	p := newCallPeer(t)
	setS5BOwn(p)

	closedHost, closedPort := closedPort(t)
	sid, s5bSID := "s5b-peeruses", "s5b-sid-peeruses"
	cands := []jingle.S5BCandidate{{CID: "c-bad", Host: closedHost, Port: closedPort, Priority: "100", JID: callPeerJID}}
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
	accept := p.readJingle(jingle.ActionSessionAccept)
	ourCand := accept.Jingle.Contents[0].S5B.Candidates[0]

	s := p.readJingle(jingle.ActionTransportInfo)
	if s.Jingle.Contents[0].S5B == nil || s.Jingle.Contents[0].S5B.CandidateError == nil {
		t.Fatalf("got %+v, want candidate-error", s.Jingle.Contents[0].S5B)
	}

	conn, err := net.Dial("tcp", net.JoinHostPort(ourCand.Host, ourCand.Port))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	dst := s5b.DstAddr(s5bSID, jid.MustParse("alice@example.net/phone"), jid.MustParse(callPeerJID))
	if err := s5b.Connect(context.Background(), conn, dst); err != nil {
		t.Fatal(err)
	}

	p.write(peerSet(t, "cu1", s5bTI(sid, s5bSID, &jingle.S5BTransport{CandidateUsed: &jingle.S5BCID{CID: ourCand.CID}})))
	p.result("cu1")

	if _, err := conn.Write(data); err != nil {
		t.Fatal(err)
	}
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

func s5bBothUsed(t *testing.T, sid, s5bSID, theirPriority string, w io.Writer, size int) (p *callPeer, host *s5btest.Host, ours jingle.S5BCandidate, oursConn net.Conn, verCh chan bool, errCh chan error) {
	t.Helper()
	p = newCallPeer(t)
	setS5BOwn(p)

	host = s5btest.Start(t, 0)
	hostHost, hostPort, err := net.SplitHostPort(host.Addr)
	if err != nil {
		t.Fatal(err)
	}
	cands := []jingle.S5BCandidate{{CID: "c-theirs", Host: hostHost, Port: hostPort, Priority: theirPriority, JID: callPeerJID}}
	offer := s5bDataOffer(sid, s5bSID, cands, size)
	p.write(peerSet(t, "o1", offer))
	p.result("o1")
	nextEvent[FileOffer](t, p.ch)

	verCh, errCh = make(chan bool, 1), make(chan error, 1)
	go func() {
		v, err := p.c.ReceiveFile(context.Background(), sid, w, 0)
		verCh <- v
		errCh <- err
	}()
	accept := p.readJingle(jingle.ActionSessionAccept)
	ours = accept.Jingle.Contents[0].S5B.Candidates[0]
	host.Request(t)

	s := p.readJingle(jingle.ActionTransportInfo)
	if s.Jingle.Contents[0].S5B == nil || s.Jingle.Contents[0].S5B.CandidateUsed == nil {
		t.Fatalf("got %+v, want candidate-used", s.Jingle.Contents[0].S5B)
	}

	oursConn, err = net.Dial("tcp", net.JoinHostPort(ours.Host, ours.Port))
	if err != nil {
		t.Fatal(err)
	}
	dst := s5b.DstAddr(s5bSID, jid.MustParse("alice@example.net/phone"), jid.MustParse(callPeerJID))
	if err := s5b.Connect(context.Background(), oursConn, dst); err != nil {
		t.Fatal(err)
	}
	p.write(peerSet(t, "cu1", s5bTI(sid, s5bSID, &jingle.S5BTransport{CandidateUsed: &jingle.S5BCID{CID: ours.CID}})))
	p.result("cu1")

	return p, host, ours, oursConn, verCh, errCh
}

func TestXEP0260_2_4_HigherPriorityWins(t *testing.T) {
	t.Parallel()

	t.Run("theirs_wins", func(t *testing.T) {
		t.Parallel()

		data := make([]byte, 2000)
		if _, err := rand.Read(data); err != nil {
			t.Fatal(err)
		}
		var w syncBuf
		p, host, _, oursConn, verCh, errCh := s5bBothUsed(t, "s5b-higher-theirs", "s5b-sid-higher-theirs", "9000000", &w, len(data))
		defer oursConn.Close()

		if err := oursConn.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
			t.Fatal(err)
		}
		if _, err := oursConn.Read(make([]byte, 1)); err == nil {
			t.Fatal("got no error reading our hosted socket, want it closed (theirs won)")
		}

		host.Write(t, data)
		p.write(jingleIQ("cs1", "s5b-higher-theirs", jingle.ActionSessionInfo, checksumXML("a-file-offer", data)))
		p.result("cs1")
		p.readJingle(jingle.ActionSessionInfo)
		term := p.readJingle(jingle.ActionSessionTerminate)
		if term.Jingle.Reason == nil || term.Jingle.Reason.Condition != string(ReasonSuccess) {
			t.Fatalf("got terminate %+v, want success", term.Jingle)
		}
		verified, rerr := <-verCh, <-errCh
		if !verified || rerr != nil || !bytes.Equal(w.Bytes(), data) {
			t.Fatalf("got verified %v err %v bytes match %v, want true, nil, true", verified, rerr, bytes.Equal(w.Bytes(), data))
		}
	})

	t.Run("ours_wins", func(t *testing.T) {
		t.Parallel()
		data := make([]byte, 2000)
		if _, err := rand.Read(data); err != nil {
			t.Fatal(err)
		}
		var w syncBuf
		p, host, _, oursConn, verCh, errCh := s5bBothUsed(t, "s5b-higher-ours", "s5b-sid-higher-ours", "100", &w, len(data))
		defer oursConn.Close()

		if _, err := oursConn.Write(data); err != nil {
			t.Fatal(err)
		}
		p.write(jingleIQ("cs1", "s5b-higher-ours", jingle.ActionSessionInfo, checksumXML("a-file-offer", data)))
		p.result("cs1")
		p.readJingle(jingle.ActionSessionInfo)
		term := p.readJingle(jingle.ActionSessionTerminate)
		if term.Jingle.Reason == nil || term.Jingle.Reason.Condition != string(ReasonSuccess) {
			t.Fatalf("got terminate %+v, want success", term.Jingle)
		}
		host.WaitClosed(t)
		verified, rerr := <-verCh, <-errCh
		if !verified || rerr != nil || !bytes.Equal(w.Bytes(), data) {
			t.Fatalf("got verified %v err %v bytes match %v, want true, nil, true", verified, rerr, bytes.Equal(w.Bytes(), data))
		}
	})
}

func TestXEP0260_2_4_TieInitiatorWins(t *testing.T) {
	t.Parallel()
	want := strconv.FormatUint(126<<16+65535, 10)
	data := make([]byte, 1000)
	if _, err := rand.Read(data); err != nil {
		t.Fatal(err)
	}
	var w syncBuf
	p, host, _, oursConn, verCh, errCh := s5bBothUsed(t, "s5b-tie", "s5b-sid-tie", want, &w, len(data))
	defer oursConn.Close()

	if _, err := oursConn.Write(data); err != nil {
		t.Fatal(err)
	}
	p.write(jingleIQ("cs1", "s5b-tie", jingle.ActionSessionInfo, checksumXML("a-file-offer", data)))
	p.result("cs1")
	p.readJingle(jingle.ActionSessionInfo)
	term := p.readJingle(jingle.ActionSessionTerminate)
	if term.Jingle.Reason == nil || term.Jingle.Reason.Condition != string(ReasonSuccess) {
		t.Fatalf("got terminate %+v, want success", term.Jingle)
	}
	verified, rerr := <-verCh, <-errCh
	if !verified || rerr != nil || !bytes.Equal(w.Bytes(), data) {
		t.Fatalf("got verified %v err %v bytes match %v, want true, nil, true", verified, rerr, bytes.Equal(w.Bytes(), data))
	}
	host.WaitClosed(t)
}

func TestXEP0260_2_3_StopOnHigherPeerUsed(t *testing.T) {
	t.Parallel()
	p := newCallPeer(t)
	setS5BOwn(p)

	hostA := s5btest.Start(t, -1)
	hostAHost, hostAPort, err := net.SplitHostPort(hostA.Addr)
	if err != nil {
		t.Fatal(err)
	}
	hostB := s5btest.Start(t, -1)
	hostBHost, hostBPort, err := net.SplitHostPort(hostB.Addr)
	if err != nil {
		t.Fatal(err)
	}
	sid, s5bSID := "s5b-stophigher", "s5b-sid-stophigher"
	cands := []jingle.S5BCandidate{
		{CID: "c-a", Host: hostAHost, Port: hostAPort, Priority: "100", JID: callPeerJID},
		{CID: "c-b", Host: hostBHost, Port: hostBPort, Priority: "1", JID: callPeerJID},
	}
	p.write(peerSet(t, "o1", fileOfferJingleS5B(sid, s5bSID, cands)))
	p.result("o1")
	nextEvent[FileOffer](t, p.ch)

	go func() { p.c.ReceiveFile(context.Background(), sid, &syncBuf{}, 0) }()

	accept := p.readJingle(jingle.ActionSessionAccept)
	ourCand := accept.Jingle.Contents[0].S5B.Candidates[0]

	hostA.Request(t)

	conn, err := net.Dial("tcp", net.JoinHostPort(ourCand.Host, ourCand.Port))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	dst := s5b.DstAddr(s5bSID, jid.MustParse("alice@example.net/phone"), jid.MustParse(callPeerJID))
	if err := s5b.Connect(context.Background(), conn, dst); err != nil {
		t.Fatal(err)
	}
	p.write(peerSet(t, "cu1", s5bTI(sid, s5bSID, &jingle.S5BTransport{CandidateUsed: &jingle.S5BCID{CID: ourCand.CID}})))
	p.result("cu1")

	hostA.CloseConn(t)

	if err := p.peer.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	s := p.readJingle(jingle.ActionTransportInfo)
	ct := s.Jingle.Contents[0]
	if ct.S5B == nil || ct.S5B.CandidateError == nil {
		t.Fatalf("got %+v, want candidate-error", ct.S5B)
	}
}

func TestXEP0260_2_3_UsedWithoutSocket(t *testing.T) {
	t.Parallel()
	p := newCallPeer(t)
	setS5BOwn(p)

	sid, s5bSID := "s5b-usedwithoutsock", "s5b-sid-usedwithoutsock"
	p.write(peerSet(t, "o1", fileOfferJingleS5B(sid, s5bSID, nil)))
	p.result("o1")
	nextEvent[FileOffer](t, p.ch)

	verCh, errCh := make(chan bool, 1), make(chan error, 1)
	go func() {
		v, err := p.c.ReceiveFile(context.Background(), sid, &syncBuf{}, 0)
		verCh <- v
		errCh <- err
	}()
	accept := p.readJingle(jingle.ActionSessionAccept)
	ct := accept.Jingle.Contents[0]
	if ct.S5B == nil || len(ct.S5B.Candidates) != 1 {
		t.Fatalf("got %+v, want one own candidate", ct.S5B)
	}
	ourCID := ct.S5B.Candidates[0].CID
	p.readJingle(jingle.ActionTransportInfo)

	p.write(peerSet(t, "cu1", s5bTI(sid, s5bSID, &jingle.S5BTransport{CandidateUsed: &jingle.S5BCID{CID: ourCID}})))
	p.result("cu1")

	term := p.readJingle(jingle.ActionSessionTerminate)
	if term.Jingle.Reason == nil || term.Jingle.Reason.Condition != string(ReasonFailedTransport) {
		t.Fatalf("got terminate %+v, want failed-transport", term.Jingle)
	}

	var te *TransferEndedError
	rerr := <-errCh
	<-verCh
	if !errors.As(rerr, &te) || te.Reason != ReasonFailedTransport {
		t.Fatalf("got err %v, want *TransferEndedError failed-transport", rerr)
	}
}

func TestXEP0260_2_6_ListenerClosedAtEnd(t *testing.T) {
	t.Parallel()

	t.Run("success", func(t *testing.T) {
		t.Parallel()
		p := newCallPeer(t)
		setS5BOwn(p)

		closedHost, closedPort := closedPort(t)
		sid, s5bSID := "s5b-closeend-ok", "s5b-sid-closeend-ok"
		cands := []jingle.S5BCandidate{{CID: "c-bad", Host: closedHost, Port: closedPort, Priority: "100", JID: callPeerJID}}
		data := make([]byte, 1000)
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
		accept := p.readJingle(jingle.ActionSessionAccept)
		ourCand := accept.Jingle.Contents[0].S5B.Candidates[0]
		p.readJingle(jingle.ActionTransportInfo)

		conn, err := net.Dial("tcp", net.JoinHostPort(ourCand.Host, ourCand.Port))
		if err != nil {
			t.Fatal(err)
		}
		dst := s5b.DstAddr(s5bSID, jid.MustParse("alice@example.net/phone"), jid.MustParse(callPeerJID))
		if err := s5b.Connect(context.Background(), conn, dst); err != nil {
			t.Fatal(err)
		}
		p.write(peerSet(t, "cu1", s5bTI(sid, s5bSID, &jingle.S5BTransport{CandidateUsed: &jingle.S5BCID{CID: ourCand.CID}})))
		p.result("cu1")
		if _, err := conn.Write(data); err != nil {
			t.Fatal(err)
		}
		conn.Close()
		p.write(jingleIQ("cs1", sid, jingle.ActionSessionInfo, checksumXML("a-file-offer", data)))
		p.result("cs1")
		p.readJingle(jingle.ActionSessionInfo)
		p.readJingle(jingle.ActionSessionTerminate)
		<-verCh
		<-errCh

		if c, err := net.Dial("tcp", net.JoinHostPort(ourCand.Host, ourCand.Port)); err == nil {
			c.Close()
			t.Fatal("got a connect to the candidate after the transfer ended, want the listener closed")
		}
	})

	t.Run("peer_cancel", func(t *testing.T) {
		t.Parallel()
		p := newCallPeer(t)
		setS5BOwn(p)

		sid, s5bSID := "s5b-closeend-cancel", "s5b-sid-closeend-cancel"
		p.write(peerSet(t, "o1", fileOfferJingleS5B(sid, s5bSID, nil)))
		p.result("o1")
		nextEvent[FileOffer](t, p.ch)

		errCh := make(chan error, 1)
		go func() {
			_, err := p.c.ReceiveFile(context.Background(), sid, &syncBuf{}, 0)
			errCh <- err
		}()
		accept := p.readJingle(jingle.ActionSessionAccept)
		ourCand := accept.Jingle.Contents[0].S5B.Candidates[0]
		p.readJingle(jingle.ActionTransportInfo)

		term := &jingle.Jingle{Action: jingle.ActionSessionTerminate, SID: sid,
			Reason: &jingle.Reason{Condition: "cancel"}}
		p.write(peerSet(t, "t1", term))
		p.result("t1")

		var te *TransferEndedError
		if rerr := <-errCh; !errors.As(rerr, &te) || te.Reason != ReasonCancel {
			t.Fatalf("got err %v, want *TransferEndedError cancel", rerr)
		}

		if c, err := net.Dial("tcp", net.JoinHostPort(ourCand.Host, ourCand.Port)); err == nil {
			c.Close()
			t.Fatal("got a connect to the candidate after a peer cancel, want the listener closed")
		}
	})
}

func TestXEP0260_Hostile_WrongDstAddr(t *testing.T) {
	t.Parallel()
	p := newCallPeer(t)
	setS5BOwn(p)

	sid, s5bSID := "s5b-hostile-dst", "s5b-sid-hostile-dst"
	p.write(peerSet(t, "o1", fileOfferJingleS5B(sid, s5bSID, nil)))
	p.result("o1")
	nextEvent[FileOffer](t, p.ch)

	go func() { p.c.ReceiveFile(context.Background(), sid, &syncBuf{}, 0) }()
	accept := p.readJingle(jingle.ActionSessionAccept)
	ourCand := accept.Jingle.Contents[0].S5B.Candidates[0]
	p.readJingle(jingle.ActionTransportInfo)

	conn, err := net.Dial("tcp", net.JoinHostPort(ourCand.Host, ourCand.Port))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if err := s5b.Connect(context.Background(), conn, "0000000000000000000000000000000000000000"); err == nil {
		t.Fatal("got no error connecting with a wrong DST.ADDR, want REP 4")
	}

	p.write(peerSet(t, "cu1", s5bTI(sid, s5bSID, &jingle.S5BTransport{CandidateUsed: &jingle.S5BCID{CID: ourCand.CID}})))
	p.result("cu1")
	term := p.readJingle(jingle.ActionSessionTerminate)
	if term.Jingle.Reason == nil || term.Jingle.Reason.Condition != string(ReasonFailedTransport) {
		t.Fatalf("got terminate %+v, want failed-transport", term.Jingle)
	}
}

type fakeLocalAddr string

func (a fakeLocalAddr) Network() string { return "tcp" }
func (a fakeLocalAddr) String() string  { return string(a) }

type fakeAddrConn struct {
	net.Conn
	addr net.Addr
}

func (c *fakeAddrConn) LocalAddr() net.Addr { return c.addr }

func servedClientLocalAddr(t *testing.T, cfg Config, addr net.Addr) (*Client, net.Conn) {
	t.Helper()
	c, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	p1, p2 := net.Pipe()
	t.Cleanup(func() { p1.Close(); p2.Close() })
	ready := func(context.Context, *stream.Info, *stream.Info, *xmpp.Session, any) (xmpp.SessionState, io.ReadWriter, any, error) {
		return xmpp.Ready, nil, nil, nil
	}
	sess, err := xmpp.NewSession(context.Background(), jid.MustParse("example.net"), jid.MustParse("alice@example.net/phone"),
		c.newLiveConn(newBufConn(&fakeAddrConn{Conn: p1, addr: addr})), 0, ready)
	if err != nil {
		t.Fatal(err)
	}
	c.subscribeDevices = func(context.Context, string, string) error { return nil }
	serveOn(c, sess)
	t.Cleanup(func() { c.Close() })
	return c, p2
}

func TestXEP0260_2_1_ConnLocalFallback(t *testing.T) {
	t.Parallel()
	var buf logBuf
	ch := make(chan Event, 64)
	cfg := testConfig()
	cfg.OnEvent = func(e Event) { ch <- e }
	cfg.Logger = slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	c, peer := servedClientLocalAddr(t, cfg, fakeLocalAddr("203.0.113.5:5222"))
	p := &callPeer{t: t, c: c, peer: peer, d: xml.NewDecoder(peer), ch: ch}
	p.startSender()

	c.mu.Lock()
	c.s5bAddrs = func() ([]netip.Addr, error) { return nil, errors.New("s5b addrs failed") }
	c.mu.Unlock()

	sid, s5bSID := "s5b-fallback", "s5b-sid-fallback"
	p.write(peerSet(t, "o1", fileOfferJingleS5B(sid, s5bSID, nil)))
	p.result("o1")
	nextEvent[FileOffer](t, p.ch)

	go func() { p.c.ReceiveFile(context.Background(), sid, &syncBuf{}, 0) }()
	p.readJingle(jingle.ActionSessionAccept)
	p.readJingle(jingle.ActionTransportInfo)

	if log := buf.String(); !strings.Contains(log, "source=conn") || !strings.Contains(log, "203.0.113.5") {
		t.Fatalf("got log %q, want the c2s conn fallback tried with 203.0.113.5", log)
	}
}

func fakeLocalAddrSession(t *testing.T, addr string) *xmpp.Session {
	t.Helper()
	ready := func(context.Context, *stream.Info, *stream.Info, *xmpp.Session, any) (xmpp.SessionState, io.ReadWriter, any, error) {
		return xmpp.Ready, nil, nil, nil
	}
	sess, err := xmpp.NewSession(context.Background(), jid.MustParse("example.net"), jid.MustParse("alice@example.net/phone"),
		&fakeAddrConn{addr: fakeLocalAddr(addr)}, 0, ready)
	if err != nil {
		t.Fatal(err)
	}
	return sess
}

func TestXEP0260_2_1_ConnLocalAddrFilter(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		addr string
		want netip.Addr
	}{
		{"loopback4", "127.0.0.1:1234", netip.Addr{}},
		{"loopback6", "[::1]:1234", netip.Addr{}},
		{"linkLocalZone", "[fe80::1%eth0]:1234", netip.Addr{}},
		{"unspecified4", "0.0.0.0:1234", netip.Addr{}},
		{"routable4", "203.0.113.5:1234", netip.MustParseAddr("203.0.113.5")},
		{"v4Mapped", "[::ffff:203.0.113.5]:1234", netip.MustParseAddr("203.0.113.5")},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got := s5bConnLocalAddr(fakeLocalAddrSession(t, tt.addr))
			if got != tt.want {
				t.Fatalf("got %v, want %v", got, tt.want)
			}
		})
	}
}

func TestXEP0260_2_4_ProxyWinsActivated(t *testing.T) {
	t.Parallel()
	p := newCallPeer(t)
	setS5BOwn(p)
	host := s5btest.Start(t, 0)
	hh, hp, _ := net.SplitHostPort(host.Addr)
	sid, s5bSID := "s5b-px-activated", "s5b-sid-px-activated"
	cands := []jingle.S5BCandidate{{CID: "c-px", Host: hh, Port: hp, Priority: "9000000", JID: callPeerJID, Type: "proxy"}}
	p.write(peerSet(t, "o1", s5bDataOffer(sid, s5bSID, cands, 10)))
	p.result("o1")
	nextEvent[FileOffer](t, p.ch)
	go func() { p.c.ReceiveFile(context.Background(), sid, &syncBuf{}, 0) }()
	ours := p.readJingle(jingle.ActionSessionAccept).Jingle.Contents[0].S5B.Candidates[0]
	host.Request(t)
	if s := p.readJingle(jingle.ActionTransportInfo); s.Jingle.Contents[0].S5B.CandidateUsed == nil {
		t.Fatal("want candidate-used")
	}
	conn, err := net.Dial("tcp", net.JoinHostPort(ours.Host, ours.Port))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	dst := s5b.DstAddr(s5bSID, jid.MustParse("alice@example.net/phone"), jid.MustParse(callPeerJID))
	if err := s5b.Connect(context.Background(), conn, dst); err != nil {
		t.Fatal(err)
	}
	p.write(peerSet(t, "cu1", s5bTI(sid, s5bSID, &jingle.S5BTransport{CandidateUsed: &jingle.S5BCID{CID: ours.CID}})))
	p.result("cu1")
	p.write(peerSet(t, "a1", s5bTI(sid, s5bSID, &jingle.S5BTransport{Activated: &jingle.S5BCID{CID: "c-px"}})))
	if _, cond := p.readReply("a1"); cond != "" {
		t.Fatalf("activated for the winning proxy candidate: got %s, want a result", cond)
	}
}

func TestXEP0166_6_3_1_PumpAfterInfoReply(t *testing.T) {
	var w bytes.Buffer
	p := newCallPeer(t)
	setS5BOwn(p)
	host := s5btest.Start(t, 0)
	hh, hp, _ := net.SplitHostPort(host.Addr)
	cands := []jingle.S5BCandidate{{CID: "c-theirs", Host: hh, Port: hp, Priority: "100", JID: callPeerJID}}
	p.write(peerSet(t, "o1", s5bDataOffer("s5b-po", "s5b-sid-po", cands, 1000)))
	p.result("o1")
	nextEvent[FileOffer](t, p.ch)
	go p.c.ReceiveFile(context.Background(), "s5b-po", &w, 0)
	accept := p.readJingle(jingle.ActionSessionAccept)
	ours := accept.Jingle.Contents[0].S5B.Candidates[0]
	host.Request(t)
	p.readJingle(jingle.ActionTransportInfo)
	conn, err := net.Dial("tcp", net.JoinHostPort(ours.Host, ours.Port))
	if err != nil {
		t.Fatal(err)
	}
	dst := s5b.DstAddr("s5b-sid-po", jid.MustParse("alice@example.net/phone"), jid.MustParse(callPeerJID))
	if err := s5b.Connect(context.Background(), conn, dst); err != nil {
		t.Fatal(err)
	}
	conn.Close()
	time.Sleep(50 * time.Millisecond)
	p.write(peerSet(t, "cu1", s5bTI("s5b-po", "s5b-sid-po", &jingle.S5BTransport{CandidateUsed: &jingle.S5BCID{CID: ours.CID}})))
	p.result("cu1")
	p.readJingle(jingle.ActionSessionTerminate)
}
