// SPDX-License-Identifier: AGPL-3.0-only

package bisat

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"net"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/confund0/siproxygo-lib/internal/jingle"
	"github.com/confund0/siproxygo-lib/internal/proxytest"
	"github.com/confund0/siproxygo-lib/internal/s5b"
	"github.com/confund0/siproxygo-lib/internal/s5b/s5btest"
	"github.com/confund0/siproxygo-lib/internal/xmpp/jid"
	"github.com/confund0/siproxygo-lib/internal/xmpp/stanza"
)

func fileOfferJingleS5B(sid, s5bSID string, cands []jingle.S5BCandidate) *jingle.Jingle {
	return &jingle.Jingle{
		Action:    jingle.ActionSessionInitiate,
		Initiator: callPeerJID,
		SID:       sid,
		Contents: []jingle.Content{{
			Creator: "initiator",
			Name:    "a-file-offer",
			Senders: jingle.SendersInitiator,
			FileDesc: &jingle.FileDescription{File: jingle.File{
				Name:         "vacation.jpg",
				Size:         "204800",
				MediaTypeAlt: "image/jpeg",
				Date:         "2026-01-02T15:04:05Z",
				Hashes:       []jingle.Hash{{Algo: "sha-256", Value: base64.StdEncoding.EncodeToString(fileHashBytes)}},
			}},
			S5B: &jingle.S5BTransport{SID: s5bSID, Candidates: cands},
		}},
	}
}

func closedPort(t *testing.T) (host, port string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	host, port, err = net.SplitHostPort(ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	ln.Close()
	return host, port
}

func TestXEP0260_5_DiscoFeature(t *testing.T) {
	t.Parallel()
	c, _ := handlerClient(t)
	out := feedOut(t, c, `<iq xmlns="jabber:client" type="get" id="d1" from="bob@example.net/x"><query xmlns="http://jabber.org/protocol/disco#info"/></iq>`)
	_, inf := ownInfoReply(t, out)
	var got []string
	for _, f := range inf.Features {
		got = append(got, f.Var)
	}
	if !slices.Contains(got, jingle.NSS5B) {
		t.Fatalf("features %v, want %s", got, jingle.NSS5B)
	}
}

func TestXEP0260_2_2_AcceptEmptyTransport(t *testing.T) {
	t.Parallel()
	p := newCallPeer(t)

	sid, s5bSID := "s5b-accept", "s5b-sid-accept"
	p.write(peerSet(t, "o1", fileOfferJingleS5B(sid, s5bSID, nil)))
	p.result("o1")
	nextEvent[FileOffer](t, p.ch)

	go func() { p.c.ReceiveFile(context.Background(), sid, &syncBuf{}, 0) }()
	s := p.readJingle(jingle.ActionSessionAccept)
	ct := s.Jingle.Contents[0]
	if ct.IBB != nil || ct.S5B == nil || ct.S5B.SID != s5bSID || ct.S5B.Mode != "" ||
		ct.S5B.DstAddr != "" || len(ct.S5B.Candidates) != 0 {
		t.Fatalf("got content %+v, want an empty S5B transport with sid %s", ct, s5bSID)
	}
}

func TestXEP0260_2_2_PriorityOrder(t *testing.T) {
	t.Parallel()
	p := newCallPeer(t)

	highHost, highPort := closedPort(t)
	mid := s5btest.Start(t, 5)
	good := s5btest.Start(t, 0)
	midHost, midPort, err := net.SplitHostPort(mid.Addr)
	if err != nil {
		t.Fatal(err)
	}
	goodHost, goodPort, err := net.SplitHostPort(good.Addr)
	if err != nil {
		t.Fatal(err)
	}

	sid, s5bSID := "s5b-prio", "s5b-sid-prio"
	cands := []jingle.S5BCandidate{
		{CID: "c-high", Host: highHost, Port: highPort, Priority: "300", JID: callPeerJID},
		{CID: "c-mid", Host: midHost, Port: midPort, Priority: "200", JID: callPeerJID},
		{CID: "c-low", Host: goodHost, Port: goodPort, Priority: "100", JID: callPeerJID},
	}
	p.write(peerSet(t, "o1", fileOfferJingleS5B(sid, s5bSID, cands)))
	p.result("o1")
	nextEvent[FileOffer](t, p.ch)

	go func() { p.c.ReceiveFile(context.Background(), sid, &syncBuf{}, 0) }()
	p.readJingle(jingle.ActionSessionAccept)

	mid.Request(t)
	dst, port := good.Request(t)

	want := s5b.DstAddr(s5bSID, jid.MustParse(callPeerJID), jid.MustParse("alice@example.net/phone"))
	if dst != want || port != 0 {
		t.Fatalf("got DST.ADDR %q port %d, want %q port 0", dst, port, want)
	}

	s := p.readJingle(jingle.ActionTransportInfo)
	ct := s.Jingle.Contents[0]
	if ct.S5B == nil || ct.S5B.CandidateUsed == nil || ct.S5B.CandidateUsed.CID != "c-low" {
		t.Fatalf("got %+v, want candidate-used c-low", ct.S5B)
	}
}

func TestXEP0260_2_3_CandidateError(t *testing.T) {
	t.Parallel()
	p := newCallPeer(t)

	t.Run("candidate_fails", func(t *testing.T) {
		host, port := closedPort(t)
		sid, s5bSID := "s5b-err1", "s5b-sid-err1"
		cands := []jingle.S5BCandidate{{CID: "c1", Host: host, Port: port, Priority: "100", JID: callPeerJID}}
		p.write(peerSet(t, "e1", fileOfferJingleS5B(sid, s5bSID, cands)))
		p.result("e1")
		nextEvent[FileOffer](t, p.ch)

		go func() { p.c.ReceiveFile(context.Background(), sid, &syncBuf{}, 0) }()
		p.readJingle(jingle.ActionSessionAccept)
		s := p.readJingle(jingle.ActionTransportInfo)
		ct := s.Jingle.Contents[0]
		if ct.S5B == nil || ct.S5B.CandidateError == nil {
			t.Fatalf("got %+v, want candidate-error", ct.S5B)
		}
	})

	t.Run("no_candidates", func(t *testing.T) {
		sid, s5bSID := "s5b-err2", "s5b-sid-err2"
		p.write(peerSet(t, "e2", fileOfferJingleS5B(sid, s5bSID, nil)))
		p.result("e2")
		nextEvent[FileOffer](t, p.ch)

		go func() { p.c.ReceiveFile(context.Background(), sid, &syncBuf{}, 0) }()
		p.readJingle(jingle.ActionSessionAccept)
		s := p.readJingle(jingle.ActionTransportInfo)
		ct := s.Jingle.Contents[0]
		if ct.S5B == nil || ct.S5B.CandidateError == nil {
			t.Fatalf("got %+v, want candidate-error", ct.S5B)
		}
	})
}

func TestXEP0260_2_3_DialThroughProxy(t *testing.T) {
	t.Parallel()
	good := s5btest.Start(t, 0)
	px := proxytest.Start(t, "socks5", "", "", func(target string) (network, addr string) {
		if target == "peer.example:7777" {
			return "tcp", good.Addr
		}
		return "", ""
	})

	ch := make(chan Event, 64)
	cfg := testConfig()
	cfg.OnEvent = func(e Event) { ch <- e }
	cfg.Proxy = px.URL
	p := newCallPeerCfg(t, cfg, ch)
	p.startSender()

	sid, s5bSID := "s5b-proxy", "s5b-sid-proxy"
	cands := []jingle.S5BCandidate{{CID: "c1", Host: "peer.example", Port: "7777", Priority: "100", JID: callPeerJID}}
	p.write(peerSet(t, "o1", fileOfferJingleS5B(sid, s5bSID, cands)))
	p.result("o1")
	nextEvent[FileOffer](t, p.ch)

	go func() { p.c.ReceiveFile(context.Background(), sid, &syncBuf{}, 0) }()
	p.readJingle(jingle.ActionSessionAccept)
	good.Request(t)

	s := p.readJingle(jingle.ActionTransportInfo)
	ct := s.Jingle.Contents[0]
	if ct.S5B == nil || ct.S5B.CandidateUsed == nil || ct.S5B.CandidateUsed.CID != "c1" {
		t.Fatalf("got %+v, want candidate-used c1", ct.S5B)
	}

	found := false
	for _, r := range px.Requests() {
		if r.Target == "peer.example:7777" && r.Name {
			found = true
		}
	}
	if !found {
		t.Fatalf("got requests %+v, want peer.example:7777 with Name true", px.Requests())
	}
}

func TestXEP0260_2_2_OfferChecks(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name    string
		sid     string
		mode    string
		dstaddr string
		reason  CallReason
	}{
		{"mode_udp", "s5b-mode-ok", "udp", "", ReasonUnsupportedTransports},
		{"empty_sid", "", "", "", ReasonFailedApplication},
		{"long_dstaddr", "s5b-dst-ok", "", strings.Repeat("a", 256), ReasonFailedApplication},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			p := newCallPeer(t)
			sid := "oc-" + c.name
			j := fileOfferJingleS5B(sid, c.sid, nil)
			j.Contents[0].S5B.Mode = c.mode
			j.Contents[0].S5B.DstAddr = c.dstaddr
			p.write(peerSet(t, "o1", j))
			p.result("o1")
			term := p.readJingle(jingle.ActionSessionTerminate)
			if term.Jingle.SID != sid || term.Jingle.Reason == nil || term.Jingle.Reason.Condition != string(c.reason) {
				t.Fatalf("got terminate %+v, want sid %s reason %s", term.Jingle, sid, c.reason)
			}
			noEvent(t, p.ch)
		})
	}

	t.Run("ibb_after_pending_s5b", func(t *testing.T) {
		t.Parallel()
		p := newCallPeer(t)
		p.write(peerSet(t, "p1", fileOfferJingleS5B("oc-s5b-pending", "s5b-sid-pending", nil)))
		p.result("p1")
		nextEvent[FileOffer](t, p.ch)

		p.write(peerSet(t, "p2", fileOfferJingle("oc-ibb-after", "ibb-sid-after", 8192)))
		p.result("p2")
		nextEvent[FileOffer](t, p.ch)
	})
}

func TestXEP0260_2_5_IBBNotMatched(t *testing.T) {
	t.Parallel()
	p := newCallPeer(t)

	sid, s5bSID := "s5b-ibbmatch", "s5b-sid-ibbmatch"
	p.write(peerSet(t, "o1", fileOfferJingleS5B(sid, s5bSID, nil)))
	p.result("o1")
	nextEvent[FileOffer](t, p.ch)

	go func() { p.c.ReceiveFile(context.Background(), sid, &syncBuf{}, 0) }()
	p.readJingle(jingle.ActionSessionAccept)
	p.readJingle(jingle.ActionTransportInfo)

	p.write(ibbIQ("i1", ibbOpenXML("", 4096)))
	if _, cond := p.readReply("i1"); cond != string(stanza.ItemNotFound) {
		t.Fatalf("got cond %q, want item-not-found", cond)
	}
}

func TestXEP0260_2_6_CancelStopsConnect(t *testing.T) {
	t.Parallel()
	p := newCallPeer(t)
	hang := s5btest.Start(t, -1)
	host, port, err := net.SplitHostPort(hang.Addr)
	if err != nil {
		t.Fatal(err)
	}

	sid, s5bSID := "s5b-cancel", "s5b-sid-cancel"
	cands := []jingle.S5BCandidate{{CID: "c1", Host: host, Port: port, Priority: "100", JID: callPeerJID}}
	p.write(peerSet(t, "o1", fileOfferJingleS5B(sid, s5bSID, cands)))
	p.result("o1")
	nextEvent[FileOffer](t, p.ch)

	ctx, cancel := context.WithCancel(context.Background())
	go func() { p.c.ReceiveFile(ctx, sid, &syncBuf{}, 0) }()
	p.readJingle(jingle.ActionSessionAccept)
	hang.Request(t)

	cancel()
	term := p.readJingle(jingle.ActionSessionTerminate)
	if term.Jingle.SID != sid || term.Jingle.Reason == nil || term.Jingle.Reason.Condition != string(ReasonCancel) {
		t.Fatalf("got %+v, want a cancel terminate", term.Jingle)
	}
	hang.WaitClosed(t)
}

func TestXEP0260_2_6_IdleNoIBBClose(t *testing.T) {
	old := xferIdle
	xferIdle = 200 * time.Millisecond
	t.Cleanup(func() { xferIdle = old })

	p := newCallPeer(t)
	sid, s5bSID := "s5b-idle", "s5b-sid-idle"
	p.write(peerSet(t, "o1", fileOfferJingleS5B(sid, s5bSID, nil)))
	p.result("o1")
	nextEvent[FileOffer](t, p.ch)

	go func() { p.c.ReceiveFile(context.Background(), sid, &syncBuf{}, 0) }()
	p.readJingle(jingle.ActionSessionAccept)
	p.readJingle(jingle.ActionTransportInfo)

	s := p.readJingle(jingle.ActionSessionTerminate)
	if s.Jingle.SID != sid || s.Jingle.Reason == nil || s.Jingle.Reason.Condition != string(ReasonConnectivityError) {
		t.Fatalf("got %+v, want a timeout terminate", s.Jingle)
	}
}

func TestXEP0260_2_3_CustomDialNoProxy(t *testing.T) {
	t.Parallel()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	accepted := make(chan net.Conn, 1)
	go func() {
		if c, err := ln.Accept(); err == nil {
			accepted <- c
		}
	}()
	host, port, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}

	ch := make(chan Event, 64)
	cfg := testConfig()
	cfg.OnEvent = func(e Event) { ch <- e }
	cfg.Dial = func(context.Context, string) (net.Conn, error) { return nil, errors.New("not used by this test") }
	p := newCallPeerCfg(t, cfg, ch)
	p.startSender()

	sid, s5bSID := "s5b-customdial", "s5b-sid-customdial"
	cands := []jingle.S5BCandidate{{CID: "c1", Host: host, Port: port, Priority: "100", JID: callPeerJID}}
	p.write(peerSet(t, "o1", fileOfferJingleS5B(sid, s5bSID, cands)))
	p.result("o1")
	nextEvent[FileOffer](t, p.ch)

	go func() { p.c.ReceiveFile(context.Background(), sid, &syncBuf{}, 0) }()
	p.readJingle(jingle.ActionSessionAccept)

	s := p.readJingle(jingle.ActionTransportInfo)
	ct := s.Jingle.Contents[0]
	if ct.S5B == nil || ct.S5B.CandidateError == nil {
		t.Fatalf("got %+v, want candidate-error", ct.S5B)
	}

	select {
	case c := <-accepted:
		c.Close()
		t.Fatal("the candidate host saw a connect; want none with Dial set and no Proxy")
	case <-time.After(200 * time.Millisecond):
	}
}

func s5bTI(sid, s5bSID string, report *jingle.S5BTransport) *jingle.Jingle {
	report.SID = s5bSID
	return &jingle.Jingle{Action: jingle.ActionTransportInfo, SID: sid, Contents: []jingle.Content{{
		Creator: "initiator", Name: "a-file-offer", S5B: report,
	}}}
}

func s5bDataOffer(sid, s5bSID string, cands []jingle.S5BCandidate, size int) *jingle.Jingle {
	j := fileOfferJingleS5B(sid, s5bSID, cands)
	j.Contents[0].FileDesc.File.Size = strconv.Itoa(size)
	j.Contents[0].FileDesc.File.Hashes = nil
	return j
}

func TestXEP0260_2_4_DirectTransfer(t *testing.T) {
	t.Parallel()
	p := newCallPeer(t)
	host := s5btest.Start(t, 0)
	hostHost, hostPort, err := net.SplitHostPort(host.Addr)
	if err != nil {
		t.Fatal(err)
	}

	sid, s5bSID := "s5b-direct", "s5b-sid-direct"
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
	s := p.readJingle(jingle.ActionTransportInfo)
	ct := s.Jingle.Contents[0]
	if ct.S5B == nil || ct.S5B.CandidateUsed == nil || ct.S5B.CandidateUsed.CID != "c1" {
		t.Fatalf("got %+v, want candidate-used c1", ct.S5B)
	}

	p.write(peerSet(t, "ce1", s5bTI(sid, s5bSID, &jingle.S5BTransport{CandidateError: &struct{}{}})))
	p.result("ce1")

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
	host.WaitClosed(t)
}

func TestXEP0260_2_4_ProxyWaitsActivated(t *testing.T) {
	t.Parallel()
	p := newCallPeer(t)
	host := s5btest.Start(t, 0)
	hostHost, hostPort, err := net.SplitHostPort(host.Addr)
	if err != nil {
		t.Fatal(err)
	}

	sid, s5bSID := "s5b-proxywait", "s5b-sid-proxywait"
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

	host.Write(t, data)
	time.Sleep(200 * time.Millisecond)
	if n := len(w.Bytes()); n != 0 {
		t.Fatalf("got %d bytes before activated, want 0", n)
	}

	p.write(peerSet(t, "ac1", s5bTI(sid, s5bSID, &jingle.S5BTransport{Activated: &jingle.S5BCID{CID: "wrong"}})))
	if _, cond := p.readReply("ac1"); cond != string(stanza.BadRequest) {
		t.Fatalf("got cond %q, want bad-request", cond)
	}
	if n := len(w.Bytes()); n != 0 {
		t.Fatalf("got %d bytes after a wrong-cid activated, want 0", n)
	}

	p.write(peerSet(t, "ac2", s5bTI(sid, s5bSID, &jingle.S5BTransport{Activated: &jingle.S5BCID{CID: "c1"}})))
	p.result("ac2")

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

func TestXEP0260_2_3_UnknownCandidateUsed(t *testing.T) {
	t.Parallel()
	p := newCallPeer(t)

	sid, s5bSID := "s5b-unknowncid", "s5b-sid-unknowncid"
	p.write(peerSet(t, "o1", fileOfferJingleS5B(sid, s5bSID, nil)))
	p.result("o1")
	nextEvent[FileOffer](t, p.ch)

	verCh, errCh := make(chan bool, 1), make(chan error, 1)
	go func() {
		v, err := p.c.ReceiveFile(context.Background(), sid, &syncBuf{}, 0)
		verCh <- v
		errCh <- err
	}()
	p.readJingle(jingle.ActionSessionAccept)
	p.readJingle(jingle.ActionTransportInfo)

	p.write(peerSet(t, "cu1", s5bTI(sid, s5bSID, &jingle.S5BTransport{CandidateUsed: &jingle.S5BCID{CID: "x"}})))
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

func TestXEP0260_2_3_TransportInfoChecks(t *testing.T) {
	t.Parallel()

	t.Run("before_receive", func(t *testing.T) {
		t.Parallel()
		p := newCallPeer(t)
		sid, s5bSID := "tic-before", "tic-before-sid"
		p.write(peerSet(t, "o1", fileOfferJingleS5B(sid, s5bSID, nil)))
		p.result("o1")
		nextEvent[FileOffer](t, p.ch)

		p.write(peerSet(t, "ti1", s5bTI(sid, s5bSID, &jingle.S5BTransport{CandidateError: &struct{}{}})))
		if _, cond := p.readReply("ti1"); cond != string(stanza.UnexpectedRequest) {
			t.Fatalf("got cond %q, want unexpected-request", cond)
		}
	})

	run := func(t *testing.T, build func(sid, s5bSID string) *jingle.Jingle) string {
		t.Helper()
		p := newCallPeer(t)
		sid, s5bSID := "tic", "tic-sid"
		p.write(peerSet(t, "o1", fileOfferJingleS5B(sid, s5bSID, nil)))
		p.result("o1")
		nextEvent[FileOffer](t, p.ch)
		go func() { p.c.ReceiveFile(context.Background(), sid, &syncBuf{}, 0) }()
		p.readJingle(jingle.ActionSessionAccept)
		p.readJingle(jingle.ActionTransportInfo)

		p.write(peerSet(t, "ti2", build(sid, s5bSID)))
		_, cond := p.readReply("ti2")
		p.quiet()
		return cond
	}

	t.Run("other_sid", func(t *testing.T) {
		t.Parallel()
		cond := run(t, func(sid, s5bSID string) *jingle.Jingle {
			return s5bTI(sid, "not-the-sid", &jingle.S5BTransport{CandidateError: &struct{}{}})
		})
		if cond != string(stanza.BadRequest) {
			t.Fatalf("got cond %q, want bad-request", cond)
		}
	})

	t.Run("empty_transport", func(t *testing.T) {
		t.Parallel()
		cond := run(t, func(sid, s5bSID string) *jingle.Jingle {
			return s5bTI(sid, s5bSID, &jingle.S5BTransport{})
		})
		if cond != string(stanza.BadRequest) {
			t.Fatalf("got cond %q, want bad-request", cond)
		}
	})

	t.Run("no_s5b_content", func(t *testing.T) {
		t.Parallel()
		cond := run(t, func(sid, s5bSID string) *jingle.Jingle {
			j := s5bTI(sid, s5bSID, &jingle.S5BTransport{CandidateError: &struct{}{}})
			j.Contents[0].S5B = nil
			return j
		})
		if cond != string(stanza.BadRequest) {
			t.Fatalf("got cond %q, want bad-request", cond)
		}
	})

	t.Run("second_candidate_error", func(t *testing.T) {
		t.Parallel()
		p := newCallPeer(t)
		sid, s5bSID := "tic-dup", "tic-dup-sid"
		p.write(peerSet(t, "o1", fileOfferJingleS5B(sid, s5bSID, nil)))
		p.result("o1")
		nextEvent[FileOffer](t, p.ch)
		go func() { p.c.ReceiveFile(context.Background(), sid, &syncBuf{}, 0) }()
		p.readJingle(jingle.ActionSessionAccept)
		p.readJingle(jingle.ActionTransportInfo)

		p.write(peerSet(t, "ti2", s5bTI(sid, s5bSID, &jingle.S5BTransport{CandidateError: &struct{}{}})))
		if _, cond := p.readReply("ti2"); cond != "" {
			t.Fatalf("got cond %q for the first candidate-error, want a result", cond)
		}
		p.write(peerSet(t, "ti3", s5bTI(sid, s5bSID, &jingle.S5BTransport{CandidateError: &struct{}{}})))
		if _, cond := p.readReply("ti3"); cond != "" {
			t.Fatalf("got cond %q for the second candidate-error, want a result", cond)
		}
		p.quiet()
	})
}

func TestXEP0260_2_4_BothError(t *testing.T) {
	t.Parallel()
	p := newCallPeer(t)
	host, port := closedPort(t)

	sid, s5bSID := "s5b-botherr", "s5b-sid-botherr"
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

	cancel()
	r := <-readCh
	if r.err != nil {
		t.Fatal(r.err)
	}
	term := r.s
	if term.XMLName.Local != "iq" || term.Type != "set" || term.Jingle == nil || term.Jingle.Action != jingle.ActionSessionTerminate {
		t.Fatalf("got %s type %q %+v, want a session-terminate set", term.XMLName.Local, term.Type, term.Jingle)
	}
	if term.Jingle.SID != sid || term.Jingle.Reason == nil || term.Jingle.Reason.Condition != string(ReasonCancel) {
		t.Fatalf("got %+v, want a cancel terminate", term.Jingle)
	}
}

func TestXEP0260_2_5_ClosedEarly(t *testing.T) {
	t.Parallel()
	p := newCallPeer(t)
	host := s5btest.Start(t, 0)
	hostHost, hostPort, err := net.SplitHostPort(host.Addr)
	if err != nil {
		t.Fatal(err)
	}

	sid, s5bSID := "s5b-closedearly", "s5b-sid-closedearly"
	cands := []jingle.S5BCandidate{{CID: "c1", Host: hostHost, Port: hostPort, Priority: "100", JID: callPeerJID}}
	data := make([]byte, 1000)
	if _, err := rand.Read(data); err != nil {
		t.Fatal(err)
	}
	offer := s5bDataOffer(sid, s5bSID, cands, len(data))
	p.write(peerSet(t, "o1", offer))
	p.result("o1")
	nextEvent[FileOffer](t, p.ch)

	verCh, errCh := make(chan bool, 1), make(chan error, 1)
	go func() {
		v, err := p.c.ReceiveFile(context.Background(), sid, &syncBuf{}, 0)
		verCh <- v
		errCh <- err
	}()
	p.readJingle(jingle.ActionSessionAccept)
	host.Request(t)
	p.readJingle(jingle.ActionTransportInfo)

	p.write(peerSet(t, "ce1", s5bTI(sid, s5bSID, &jingle.S5BTransport{CandidateError: &struct{}{}})))
	p.result("ce1")

	host.Write(t, data[:500])
	host.CloseConn(t)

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

func TestXEP0260_2_5_NoReadPastSize(t *testing.T) {
	t.Parallel()
	p := newCallPeer(t)
	host := s5btest.Start(t, 0)
	hostHost, hostPort, err := net.SplitHostPort(host.Addr)
	if err != nil {
		t.Fatal(err)
	}

	sid, s5bSID := "s5b-nopast", "s5b-sid-nopast"
	cands := []jingle.S5BCandidate{{CID: "c1", Host: hostHost, Port: hostPort, Priority: "100", JID: callPeerJID}}
	size := 1000
	data := make([]byte, size+100)
	if _, err := rand.Read(data); err != nil {
		t.Fatal(err)
	}
	offer := s5bDataOffer(sid, s5bSID, cands, size)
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

	host.Write(t, data)
	p.write(jingleIQ("cs1", sid, jingle.ActionSessionInfo, checksumXML("a-file-offer", data[:size])))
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
	if n := len(w.Bytes()); n != size {
		t.Fatalf("got %d bytes, want exactly %d", n, size)
	}
	if !bytes.Equal(w.Bytes(), data[:size]) {
		t.Fatal("received bytes do not match the first size bytes sent")
	}
}
