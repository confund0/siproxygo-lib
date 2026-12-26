// SPDX-License-Identifier: AGPL-3.0-only

package bisat

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/confund0/siproxygo-lib/internal/jingle"
	"github.com/confund0/siproxygo-lib/internal/s5b"
	"github.com/confund0/siproxygo-lib/internal/s5b/s5btest"
	"github.com/confund0/siproxygo-lib/internal/xmpp/crypto"
	"github.com/confund0/siproxygo-lib/internal/xmpp/disco"
	"github.com/confund0/siproxygo-lib/internal/xmpp/disco/info"
	"github.com/confund0/siproxygo-lib/internal/xmpp/jid"
	"github.com/confund0/siproxygo-lib/internal/xmpp/stanza"
)

const aliceSelf = "alice@example.net/phone"

func (p *callPeer) readDisco() string {
	p.t.Helper()
	s := p.read()
	if s.XMLName.Local != "iq" || s.Type != "get" {
		p.t.Fatalf("read %s type %q, want a disco#info get", s.XMLName.Local, s.Type)
	}
	return s.ID
}

func (p *callPeer) discoResult(id string, features ...string) {
	p.t.Helper()
	var fs string
	for _, f := range features {
		fs += `<feature var="` + f + `"/>`
	}
	p.write(`<iq xmlns="jabber:client" type="result" id="` + id + `" from="` + callPeerJID + `" to="` + aliceSelf + `">` +
		`<query xmlns="http://jabber.org/protocol/disco#info">` + fs + `</query></iq>`)
}

func TestXEP0260_2_2_OfferSIDAndCandidates(t *testing.T) {
	t.Parallel()
	p := newCallPeer(t)
	setS5BOwn(p)

	sidCh, errCh := sendFileAsync(p.c, context.Background(), callPeerJID, FileSend{Name: "a.txt", Size: 1}, "x")
	p.discoResult(p.readDisco(), jingle.NSS5B)

	s := p.readJingle(jingle.ActionSessionInitiate)
	ct := s.Jingle.Contents[0]
	if ct.IBB != nil || ct.S5B == nil || ct.S5B.SID == "" || ct.S5B.SID == s.Jingle.SID {
		t.Fatalf("got %+v, want only an S5B transport with its own sid", ct)
	}
	if len(ct.S5B.Candidates) != 1 || ct.S5B.Candidates[0].Host != "127.0.0.1" {
		t.Fatalf("got candidates %+v, want one on 127.0.0.1", ct.S5B.Candidates)
	}
	if ct.S5B.DstAddr != "" || ct.S5B.Mode != "" {
		t.Fatalf("got dstaddr %q mode %q, want neither", ct.S5B.DstAddr, ct.S5B.Mode)
	}
	p.ack(s)

	term := &jingle.Jingle{Action: jingle.ActionSessionTerminate, SID: s.Jingle.SID, Reason: &jingle.Reason{Condition: string(ReasonDecline)}}
	p.write(peerSet(t, "decl1", term))
	p.result("decl1")

	sid, err := <-sidCh, <-errCh
	var te *TransferEndedError
	if sid != s.Jingle.SID || !errors.As(err, &te) || te.Reason != ReasonDecline {
		t.Fatalf("got sid %q err %v, want decline for %s", sid, err, s.Jingle.SID)
	}
}

func TestXEP0260_5_NoFeatureIBB(t *testing.T) {
	declineAndWait := func(t *testing.T, p *callPeer, s callStanza, sidCh chan string, errCh chan error) {
		t.Helper()
		ct := s.Jingle.Contents[0]
		if ct.S5B != nil || ct.IBB == nil {
			t.Fatalf("got %+v, want IBB only", ct)
		}
		p.ack(s)
		term := &jingle.Jingle{Action: jingle.ActionSessionTerminate, SID: s.Jingle.SID, Reason: &jingle.Reason{Condition: string(ReasonDecline)}}
		p.write(peerSet(t, "decl1", term))
		p.result("decl1")
		<-sidCh
		<-errCh
	}

	t.Run("no_feature", func(t *testing.T) {
		t.Parallel()
		p := newCallPeer(t)
		setS5BOwn(p)
		sidCh, errCh := sendFileAsync(p.c, context.Background(), callPeerJID, FileSend{Name: "a.txt", Size: 1}, "x")
		p.discoResult(p.readDisco())
		s := p.readJingle(jingle.ActionSessionInitiate)
		declineAndWait(t, p, s, sidCh, errCh)
	})

	t.Run("no_s5b_direct", func(t *testing.T) {
		t.Parallel()
		cfg := testConfig()
		ch := make(chan Event, 64)
		cfg.OnEvent = func(e Event) { ch <- e }
		cfg.NoS5BDirect = true
		p := newCallPeerCfg(t, cfg, ch)
		p.startSender()
		setS5BOwn(p)
		sidCh, errCh := sendFileAsync(p.c, context.Background(), callPeerJID, FileSend{Name: "a.txt", Size: 1}, "x")
		s := p.readJingle(jingle.ActionSessionInitiate)
		declineAndWait(t, p, s, sidCh, errCh)
	})
}

func TestXEP0260_2_4_SendOverPeerCandidate(t *testing.T) {
	t.Parallel()
	p := newCallPeer(t)
	setS5BOwn(p)
	host := s5btest.Start(t, 0)
	hostHost, hostPort, err := net.SplitHostPort(host.Addr)
	if err != nil {
		t.Fatal(err)
	}

	data := []byte("hello over the peer's candidate")
	sidCh, errCh := sendFileAsync(p.c, context.Background(), callPeerJID, FileSend{Name: "a.txt", Size: int64(len(data))}, string(data))
	p.discoResult(p.readDisco(), jingle.NSS5B)
	s := p.readJingle(jingle.ActionSessionInitiate)
	s5bSID := s.Jingle.Contents[0].S5B.SID
	p.ack(s)

	accept := &jingle.Jingle{Action: jingle.ActionSessionAccept, SID: s.Jingle.SID, Responder: callPeerJID,
		Contents: []jingle.Content{{Creator: "initiator", Name: "file", S5B: &jingle.S5BTransport{SID: s5bSID, Candidates: []jingle.S5BCandidate{
			{CID: "pc1", Host: hostHost, Port: hostPort, Priority: "100", JID: callPeerJID},
		}}}}}
	p.write(peerSet(t, "acc1", accept))
	p.result("acc1")

	host.Request(t)
	ti := p.readJingle(jingle.ActionTransportInfo)
	if ct := ti.Jingle.Contents[0]; ct.S5B == nil || ct.S5B.CandidateUsed == nil || ct.S5B.CandidateUsed.CID != "pc1" {
		t.Fatalf("got %+v, want candidate-used pc1", ct.S5B)
	}

	p.write(peerSet(t, "ce1", s5bTI(s.Jingle.SID, s5bSID, &jingle.S5BTransport{CandidateError: &struct{}{}})))
	p.result("ce1")

	if got := host.Read(t, len(data)); !bytes.Equal(got, data) {
		t.Fatalf("got %q, want %q", got, data)
	}

	cs := p.readJingle(jingle.ActionSessionInfo)
	sum := sha256.Sum256(data)
	want := base64.StdEncoding.EncodeToString(sum[:])
	csEl := cs.Jingle.Checksum
	if csEl == nil || csEl.Creator != "initiator" || csEl.Name != "file" || len(csEl.File.Hashes) != 1 ||
		csEl.File.Hashes[0].Algo != "sha-256" || csEl.File.Hashes[0].Value != want {
		t.Fatalf("got checksum %+v, want sha-256 %s", csEl, want)
	}
	p.ack(cs)

	term := &jingle.Jingle{Action: jingle.ActionSessionTerminate, SID: s.Jingle.SID, Reason: &jingle.Reason{Condition: string(ReasonSuccess)}}
	p.write(peerSet(t, "term1", term))
	p.result("term1")

	sid, err2 := <-sidCh, <-errCh
	if sid != s.Jingle.SID || err2 != nil {
		t.Fatalf("got sid %q err %v, want nil for %s", sid, err2, s.Jingle.SID)
	}
}

func TestXEP0260_2_4_SendOverOurCandidate(t *testing.T) {
	t.Parallel()
	p := newCallPeer(t)
	setS5BOwn(p)

	data := []byte("hello over our own candidate")
	sidCh, errCh := sendFileAsync(p.c, context.Background(), callPeerJID, FileSend{Name: "a.txt", Size: int64(len(data))}, string(data))
	p.discoResult(p.readDisco(), jingle.NSS5B)
	s := p.readJingle(jingle.ActionSessionInitiate)
	s5bSID := s.Jingle.Contents[0].S5B.SID
	cand := s.Jingle.Contents[0].S5B.Candidates[0]
	p.ack(s)

	accept := &jingle.Jingle{Action: jingle.ActionSessionAccept, SID: s.Jingle.SID, Responder: callPeerJID,
		Contents: []jingle.Content{{Creator: "initiator", Name: "file", S5B: &jingle.S5BTransport{SID: s5bSID}}}}
	p.write(peerSet(t, "acc1", accept))
	p.result("acc1")

	ti := p.readJingle(jingle.ActionTransportInfo)
	if ct := ti.Jingle.Contents[0]; ct.S5B == nil || ct.S5B.CandidateError == nil {
		t.Fatalf("got %+v, want candidate-error (no candidates to dial)", ct.S5B)
	}

	conn, err := net.Dial("tcp", net.JoinHostPort(cand.Host, cand.Port))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	dst := s5b.DstAddr(s5bSID, jid.MustParse(aliceSelf), jid.MustParse(callPeerJID))
	if err := s5b.Connect(context.Background(), conn, dst); err != nil {
		t.Fatal(err)
	}
	p.write(peerSet(t, "cu1", s5bTI(s.Jingle.SID, s5bSID, &jingle.S5BTransport{CandidateUsed: &jingle.S5BCID{CID: cand.CID}})))
	p.result("cu1")

	conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	got := make([]byte, len(data))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, data) {
		t.Fatalf("got %q, want %q", got, data)
	}

	cs := p.readJingle(jingle.ActionSessionInfo)
	p.ack(cs)
	term := &jingle.Jingle{Action: jingle.ActionSessionTerminate, SID: s.Jingle.SID, Reason: &jingle.Reason{Condition: string(ReasonSuccess)}}
	p.write(peerSet(t, "term1", term))
	p.result("term1")

	sid, err2 := <-sidCh, <-errCh
	if sid != s.Jingle.SID || err2 != nil {
		t.Fatalf("got sid %q err %v, want nil", sid, err2)
	}
}

func TestXEP0260_2_4_TieInitiatorChoice(t *testing.T) {
	t.Parallel()
	p := newCallPeer(t)
	setS5BOwn(p)
	host := s5btest.Start(t, 0)
	hostHost, hostPort, err := net.SplitHostPort(host.Addr)
	if err != nil {
		t.Fatal(err)
	}

	data := []byte("tie: our own dial wins")
	sidCh, errCh := sendFileAsync(p.c, context.Background(), callPeerJID, FileSend{Name: "a.txt", Size: int64(len(data))}, string(data))
	p.discoResult(p.readDisco(), jingle.NSS5B)
	s := p.readJingle(jingle.ActionSessionInitiate)
	s5bSID := s.Jingle.Contents[0].S5B.SID
	cand := s.Jingle.Contents[0].S5B.Candidates[0]
	p.ack(s)

	accept := &jingle.Jingle{Action: jingle.ActionSessionAccept, SID: s.Jingle.SID, Responder: callPeerJID,
		Contents: []jingle.Content{{Creator: "initiator", Name: "file", S5B: &jingle.S5BTransport{SID: s5bSID, Candidates: []jingle.S5BCandidate{
			{CID: "pc1", Host: hostHost, Port: hostPort, Priority: cand.Priority, JID: callPeerJID},
		}}}}}
	p.write(peerSet(t, "acc1", accept))
	p.result("acc1")

	host.Request(t)
	ti := p.readJingle(jingle.ActionTransportInfo)
	if ct := ti.Jingle.Contents[0]; ct.S5B == nil || ct.S5B.CandidateUsed == nil || ct.S5B.CandidateUsed.CID != "pc1" {
		t.Fatalf("got %+v, want candidate-used pc1", ct.S5B)
	}

	conn, err := net.Dial("tcp", net.JoinHostPort(cand.Host, cand.Port))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	dst := s5b.DstAddr(s5bSID, jid.MustParse(aliceSelf), jid.MustParse(callPeerJID))
	if err := s5b.Connect(context.Background(), conn, dst); err != nil {
		t.Fatal(err)
	}
	p.write(peerSet(t, "cu1", s5bTI(s.Jingle.SID, s5bSID, &jingle.S5BTransport{CandidateUsed: &jingle.S5BCID{CID: cand.CID}})))
	p.result("cu1")

	if got := host.Read(t, len(data)); !bytes.Equal(got, data) {
		t.Fatalf("got %q, want %q", got, data)
	}
	conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := conn.Read(make([]byte, 1)); err == nil {
		t.Fatal("the hosted candidate's connection stayed open, want it closed")
	}

	cs := p.readJingle(jingle.ActionSessionInfo)
	p.ack(cs)
	term := &jingle.Jingle{Action: jingle.ActionSessionTerminate, SID: s.Jingle.SID, Reason: &jingle.Reason{Condition: string(ReasonSuccess)}}
	p.write(peerSet(t, "term1", term))
	p.result("term1")
	sid, err2 := <-sidCh, <-errCh
	if sid != s.Jingle.SID || err2 != nil {
		t.Fatalf("got sid %q err %v, want nil", sid, err2)
	}
}

func TestXEP0260_3_SendReplaceToIBB(t *testing.T) {
	t.Parallel()
	p := newCallPeer(t)
	setS5BOwn(p)
	host, port := closedPort(t)

	data := []byte("hello over ibb after both s5b candidates failed")
	sidCh, errCh := sendFileAsync(p.c, context.Background(), callPeerJID, FileSend{Name: "a.txt", Size: int64(len(data))}, string(data))
	p.discoResult(p.readDisco(), jingle.NSS5B)
	s := p.readJingle(jingle.ActionSessionInitiate)
	s5bSID := s.Jingle.Contents[0].S5B.SID
	p.ack(s)

	accept := &jingle.Jingle{Action: jingle.ActionSessionAccept, SID: s.Jingle.SID, Responder: callPeerJID,
		Contents: []jingle.Content{{Creator: "initiator", Name: "file", S5B: &jingle.S5BTransport{SID: s5bSID, Candidates: []jingle.S5BCandidate{
			{CID: "c1", Host: host, Port: port, Priority: "100", JID: callPeerJID},
		}}}}}
	p.write(peerSet(t, "acc1", accept))
	p.result("acc1")

	ti := p.readJingle(jingle.ActionTransportInfo)
	if ct := ti.Jingle.Contents[0]; ct.S5B == nil || ct.S5B.CandidateError == nil {
		t.Fatalf("got %+v, want candidate-error", ct.S5B)
	}

	p.write(peerSet(t, "ce1", s5bTI(s.Jingle.SID, s5bSID, &jingle.S5BTransport{CandidateError: &struct{}{}})))
	p.result("ce1")

	rep := p.readJingle(jingle.ActionTransportReplace)
	ct := rep.Jingle.Contents[0]
	if ct.Creator != "initiator" || ct.Name != "file" || ct.S5B != nil ||
		ct.IBB == nil || ct.IBB.SID == "" || ct.IBB.SID == s5bSID || ct.IBB.BlockSize != ibbBlockSize {
		t.Fatalf("got %+v, want a fresh IBB transport, block %d", ct, ibbBlockSize)
	}
	ibbSID := ct.IBB.SID
	p.ack(rep)

	answer := &jingle.Jingle{Action: jingle.ActionTransportAccept, SID: s.Jingle.SID,
		Contents: []jingle.Content{{Creator: "initiator", Name: "file", IBB: &jingle.IBBTransport{SID: ibbSID, BlockSize: 2048}}}}
	p.write(peerSet(t, "ta1", answer))
	p.result("ta1")

	open := p.readIBB()
	if open.IBBOpen == nil || open.IBBOpen.SID != ibbSID || open.IBBOpen.BlockSize != "2048" {
		t.Fatalf("got ibb %+v, want open sid %s block-size 2048", open.IBBOpen, ibbSID)
	}
	p.ack(open)

	received, _ := p.sendBlocks(t, ibbSID, data, 2048, 0, false)
	if !bytes.Equal(received, data) {
		t.Fatalf("got %d bytes, want %d matching the input", len(received), len(data))
	}
	p.wantChecksumClose(t, ibbSID, data)

	term := &jingle.Jingle{Action: jingle.ActionSessionTerminate, SID: s.Jingle.SID, Reason: &jingle.Reason{Condition: string(ReasonSuccess)}}
	p.write(peerSet(t, "term1", term))
	p.result("term1")

	sid, err := <-sidCh, <-errCh
	if sid != s.Jingle.SID || err != nil {
		t.Fatalf("got sid %q err %v, want nil", sid, err)
	}
}

func TestXEP0260_2_6_SendCancel(t *testing.T) {
	t.Parallel()
	p := newCallPeer(t)
	setS5BOwn(p)

	ctx, cancel := context.WithCancel(context.Background())
	sidCh, errCh := sendFileAsync(p.c, ctx, callPeerJID, FileSend{Name: "a.txt", Size: 1}, "x")
	p.discoResult(p.readDisco(), jingle.NSS5B)
	s := p.readJingle(jingle.ActionSessionInitiate)
	s5bSID := s.Jingle.Contents[0].S5B.SID
	cand := s.Jingle.Contents[0].S5B.Candidates[0]
	p.ack(s)

	accept := &jingle.Jingle{Action: jingle.ActionSessionAccept, SID: s.Jingle.SID, Responder: callPeerJID,
		Contents: []jingle.Content{{Creator: "initiator", Name: "file", S5B: &jingle.S5BTransport{SID: s5bSID}}}}
	p.write(peerSet(t, "acc1", accept))
	p.result("acc1")
	p.readJingle(jingle.ActionTransportInfo)

	cancel()
	term := p.readJingle(jingle.ActionSessionTerminate)
	if term.Jingle.SID != s.Jingle.SID || term.Jingle.Reason == nil || term.Jingle.Reason.Condition != string(ReasonCancel) {
		t.Fatalf("got %+v, want a cancel terminate", term.Jingle)
	}

	sid, err := <-sidCh, <-errCh
	if sid != s.Jingle.SID || !errors.Is(err, context.Canceled) {
		t.Fatalf("got sid %q err %v, want context.Canceled", sid, err)
	}

	p.quiet()
	if conn, err := net.Dial("tcp", net.JoinHostPort(cand.Host, cand.Port)); err == nil {
		conn.Close()
		t.Fatal("the listener stayed open, want it closed")
	}
}

func TestXEP0260_2_5_SendUnconfirmed(t *testing.T) {
	old := xferIdle
	xferIdle = 200 * time.Millisecond

	p := newCallPeer(t)
	setS5BOwn(p)
	host := s5btest.Start(t, 0)
	hostHost, hostPort, err := net.SplitHostPort(host.Addr)
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	data := []byte("x")
	sidCh, errCh := sendFileAsync(p.c, ctx, callPeerJID, FileSend{Name: "a.txt", Size: int64(len(data))}, string(data))
	var sid string
	var err2 error
	done := make(chan struct{})
	go func() {
		sid = <-sidCh
		err2 = <-errCh
		close(done)
	}()

	t.Cleanup(func() {
		cancel()
		<-done
		xferIdle = old
	})

	p.discoResult(p.readDisco(), jingle.NSS5B)
	s := p.readJingle(jingle.ActionSessionInitiate)
	s5bSID := s.Jingle.Contents[0].S5B.SID
	p.ack(s)

	accept := &jingle.Jingle{Action: jingle.ActionSessionAccept, SID: s.Jingle.SID, Responder: callPeerJID,
		Contents: []jingle.Content{{Creator: "initiator", Name: "file", S5B: &jingle.S5BTransport{SID: s5bSID, Candidates: []jingle.S5BCandidate{
			{CID: "pc1", Host: hostHost, Port: hostPort, Priority: "100", JID: callPeerJID},
		}}}}}
	p.write(peerSet(t, "acc1", accept))
	p.result("acc1")

	host.Request(t)
	p.readJingle(jingle.ActionTransportInfo)
	p.write(peerSet(t, "ce1", s5bTI(s.Jingle.SID, s5bSID, &jingle.S5BTransport{CandidateError: &struct{}{}})))
	p.result("ce1")

	host.Read(t, len(data))
	p.readJingle(jingle.ActionSessionInfo)

	term := p.readJingle(jingle.ActionSessionTerminate)
	if term.Jingle.SID != s.Jingle.SID || term.Jingle.Reason == nil || term.Jingle.Reason.Condition != string(ReasonTimeout) {
		t.Fatalf("got %+v, want a timeout terminate", term.Jingle)
	}

	<-done
	var te *TransferEndedError
	if sid != s.Jingle.SID || !errors.As(err2, &te) || te.Reason != ReasonTimeout || te.By != CallEndedByLocal {
		t.Fatalf("got sid %q err %v, want *TransferEndedError timeout by local", sid, err2)
	}
}

func TestXEP0260_2_2_HostileAccept(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name    string
		content func(s5bSID string) jingle.Content
	}{
		{"wrong_sid", func(string) jingle.Content {
			return jingle.Content{Creator: "initiator", Name: "file", S5B: &jingle.S5BTransport{SID: "wrong-sid"}}
		}},
		{"mode_udp", func(s5bSID string) jingle.Content {
			return jingle.Content{Creator: "initiator", Name: "file", S5B: &jingle.S5BTransport{SID: s5bSID, Mode: "udp"}}
		}},
		{"ibb_instead", func(string) jingle.Content {
			return jingle.Content{Creator: "initiator", Name: "file", IBB: &jingle.IBBTransport{SID: "ibb1", BlockSize: 4096}}
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			p := newCallPeer(t)
			setS5BOwn(p)
			sidCh, errCh := sendFileAsync(p.c, context.Background(), callPeerJID, FileSend{Name: "a.txt", Size: 1}, "x")
			p.discoResult(p.readDisco(), jingle.NSS5B)
			s := p.readJingle(jingle.ActionSessionInitiate)
			s5bSID := s.Jingle.Contents[0].S5B.SID
			p.ack(s)

			accept := &jingle.Jingle{Action: jingle.ActionSessionAccept, SID: s.Jingle.SID, Responder: callPeerJID,
				Contents: []jingle.Content{c.content(s5bSID)}}
			p.write(peerSet(t, "acc1", accept))
			p.result("acc1")

			term := p.readJingle(jingle.ActionSessionTerminate)
			if term.Jingle.Reason == nil || term.Jingle.Reason.Condition != string(ReasonFailedApplication) {
				t.Fatalf("got %+v, want failed-application", term.Jingle)
			}
			sid, err := <-sidCh, <-errCh
			var te *TransferEndedError
			if sid != s.Jingle.SID || !errors.As(err, &te) || te.Reason != ReasonFailedApplication {
				t.Fatalf("got sid %q err %v, want failed-application", sid, err)
			}
		})
	}
}

func sendBlockedWrite(t *testing.T, ctx context.Context) (*callPeer, string, chan string, chan error) {
	t.Helper()
	p := newCallPeer(t)
	setS5BOwn(p)
	host := s5btest.Start(t, 0)
	hh, hp, err := net.SplitHostPort(host.Addr)
	if err != nil {
		t.Fatal(err)
	}
	data := strings.Repeat("x", 64<<20)
	sidCh, errCh := sendFileAsync(p.c, ctx, callPeerJID, FileSend{Name: "a.bin", Size: int64(len(data))}, data)
	p.discoResult(p.readDisco(), jingle.NSS5B)
	s := p.readJingle(jingle.ActionSessionInitiate)
	s5bSID := s.Jingle.Contents[0].S5B.SID
	p.ack(s)
	accept := &jingle.Jingle{Action: jingle.ActionSessionAccept, SID: s.Jingle.SID, Responder: callPeerJID,
		Contents: []jingle.Content{{Creator: "initiator", Name: "file", S5B: &jingle.S5BTransport{SID: s5bSID, Candidates: []jingle.S5BCandidate{
			{CID: "pc1", Host: hh, Port: hp, Priority: "100", JID: callPeerJID},
		}}}}}
	p.write(peerSet(t, "acc1", accept))
	p.result("acc1")
	host.Request(t)
	p.readJingle(jingle.ActionTransportInfo)
	p.write(peerSet(t, "ce1", s5bTI(s.Jingle.SID, s5bSID, &jingle.S5BTransport{CandidateError: &struct{}{}})))
	p.result("ce1")
	time.Sleep(300 * time.Millisecond)
	return p, s.Jingle.SID, sidCh, errCh
}

func TestXEP0260_2_4_PeerTerminateDuringWrite(t *testing.T) {
	p, sid, sidCh, errCh := sendBlockedWrite(t, context.Background())
	term := &jingle.Jingle{Action: jingle.ActionSessionTerminate, SID: sid, Reason: &jingle.Reason{Condition: string(ReasonCancel)}}
	p.write(peerSet(t, "term1", term))
	p.result("term1")
	got, err := <-sidCh, <-errCh
	var te *TransferEndedError
	if got != sid || !errors.As(err, &te) || te.Reason != ReasonCancel || te.By != CallEndedByPeer {
		t.Fatalf("got %v (%+v), want cancel by peer", err, te)
	}
}

func TestXEP0260_2_6_CancelDuringWrite(t *testing.T) {
	old := xferIdle
	xferIdle = 5 * time.Second
	t.Cleanup(func() { xferIdle = old })
	ctx, cancel := context.WithCancel(context.Background())
	_, _, sidCh, errCh := sendBlockedWrite(t, ctx)
	start := time.Now()
	cancel()
	<-sidCh
	err := <-errCh
	if d := time.Since(start); d > time.Second {
		t.Fatalf("SendFile returned after %v (err %v), want < 1s after ctx cancel", d, err)
	}
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("got err %v, want context.Canceled", err)
	}
}

func TestXEP0260_2_2_AllListenFailedIBB(t *testing.T) {
	t.Parallel()
	p := newCallPeer(t)
	p.c.mu.Lock()

	p.c.s5bAddrs = func() ([]netip.Addr, error) { return []netip.Addr{netip.MustParseAddr("203.0.113.1")}, nil }
	p.c.mu.Unlock()

	sidCh, errCh := sendFileAsync(p.c, context.Background(), callPeerJID, FileSend{Name: "a.txt", Size: 1}, "x")
	p.discoResult(p.readDisco(), jingle.NSS5B)
	s := p.readJingle(jingle.ActionSessionInitiate)
	ct := s.Jingle.Contents[0]
	if ct.S5B != nil || ct.IBB == nil {
		t.Fatalf("got %+v, want IBB only", ct)
	}
	p.ack(s)

	term := &jingle.Jingle{Action: jingle.ActionSessionTerminate, SID: s.Jingle.SID, Reason: &jingle.Reason{Condition: string(ReasonDecline)}}
	p.write(peerSet(t, "decl1", term))
	p.result("decl1")
	<-sidCh
	<-errCh
}

func TestXEP0260_5_CapsNoDisco(t *testing.T) {
	t.Parallel()
	p := newCallPeer(t)
	setS5BOwn(p)
	ref := capsRef{hash: crypto.SHA1, node: peerCapsNode, ver: "ver-s5b"}
	p.c.mu.Lock()
	p.c.peerCaps[callPeerJID] = ref
	p.c.jidInfo[callPeerJID] = jidCaps{ver: ref.ver, info: disco.Info{Features: []info.Feature{{Var: jingle.NSS5B}}}}
	p.c.mu.Unlock()

	sidCh, errCh := sendFileAsync(p.c, context.Background(), callPeerJID, FileSend{Name: "a.txt", Size: 1}, "x")
	s := p.readJingle(jingle.ActionSessionInitiate)
	ct := s.Jingle.Contents[0]
	if ct.S5B == nil || ct.IBB != nil {
		t.Fatalf("got %+v, want S5B only", ct)
	}
	p.ack(s)

	term := &jingle.Jingle{Action: jingle.ActionSessionTerminate, SID: s.Jingle.SID, Reason: &jingle.Reason{Condition: string(ReasonDecline)}}
	p.write(peerSet(t, "decl1", term))
	p.result("decl1")
	<-sidCh
	<-errCh
}

func TestXEP0260_2_4_SendProxyErrorReplace(t *testing.T) {
	t.Parallel()
	p := newCallPeer(t)
	setS5BOwn(p)
	host := s5btest.Start(t, 0)
	hostHost, hostPort, err := net.SplitHostPort(host.Addr)
	if err != nil {
		t.Fatal(err)
	}

	data := []byte("over ibb after the proxy failed to activate")
	sidCh, errCh := sendFileAsync(p.c, context.Background(), callPeerJID, FileSend{Name: "a.txt", Size: int64(len(data))}, string(data))
	p.discoResult(p.readDisco(), jingle.NSS5B)
	s := p.readJingle(jingle.ActionSessionInitiate)
	s5bSID := s.Jingle.Contents[0].S5B.SID
	p.ack(s)

	accept := &jingle.Jingle{Action: jingle.ActionSessionAccept, SID: s.Jingle.SID, Responder: callPeerJID,
		Contents: []jingle.Content{{Creator: "initiator", Name: "file", S5B: &jingle.S5BTransport{SID: s5bSID, Candidates: []jingle.S5BCandidate{
			{CID: "pc1", Host: hostHost, Port: hostPort, Priority: "100", Type: "proxy", JID: callPeerJID},
		}}}}}
	p.write(peerSet(t, "acc1", accept))
	p.result("acc1")

	host.Request(t)
	ti := p.readJingle(jingle.ActionTransportInfo)
	if ct := ti.Jingle.Contents[0]; ct.S5B == nil || ct.S5B.CandidateUsed == nil || ct.S5B.CandidateUsed.CID != "pc1" {
		t.Fatalf("got %+v, want candidate-used pc1", ct.S5B)
	}

	p.write(peerSet(t, "ce1", s5bTI(s.Jingle.SID, s5bSID, &jingle.S5BTransport{CandidateError: &struct{}{}})))
	p.result("ce1")

	p.write(peerSet(t, "pe1", s5bTI(s.Jingle.SID, s5bSID, &jingle.S5BTransport{ProxyError: &struct{}{}})))
	p.result("pe1")
	host.WaitClosed(t)

	rep := p.readJingle(jingle.ActionTransportReplace)
	ct := rep.Jingle.Contents[0]
	if ct.IBB == nil || ct.IBB.SID == "" || ct.IBB.SID == s5bSID {
		t.Fatalf("got %+v, want a fresh IBB transport", ct)
	}
	ibbSID := ct.IBB.SID
	p.ack(rep)

	answer := &jingle.Jingle{Action: jingle.ActionTransportAccept, SID: s.Jingle.SID,
		Contents: []jingle.Content{{Creator: "initiator", Name: "file", IBB: &jingle.IBBTransport{SID: ibbSID, BlockSize: 0}}}}
	p.write(peerSet(t, "ta1", answer))
	p.result("ta1")

	open := p.readIBB()
	if open.IBBOpen == nil || open.IBBOpen.SID != ibbSID {
		t.Fatalf("got ibb %+v, want open sid %s", open.IBBOpen, ibbSID)
	}
	p.ack(open)

	received, _ := p.sendBlocks(t, ibbSID, data, ibbBlockSize, 0, false)
	if !bytes.Equal(received, data) {
		t.Fatalf("got %d bytes, want %d matching the input", len(received), len(data))
	}
	p.wantChecksumClose(t, ibbSID, data)

	term2 := &jingle.Jingle{Action: jingle.ActionSessionTerminate, SID: s.Jingle.SID, Reason: &jingle.Reason{Condition: string(ReasonSuccess)}}
	p.write(peerSet(t, "term1", term2))
	p.result("term1")

	sid, err2 := <-sidCh, <-errCh
	if sid != s.Jingle.SID || err2 != nil {
		t.Fatalf("got sid %q err %v, want nil", sid, err2)
	}
}

func startS5BReplaced(t *testing.T) (p *callPeer, sid, ibbSID, s5bSID string, sidCh chan string, errCh chan error) {
	t.Helper()
	p = newCallPeer(t)
	setS5BOwn(p)
	host, port := closedPort(t)
	sidCh, errCh = sendFileAsync(p.c, context.Background(), callPeerJID, FileSend{Name: "a.txt", Size: 1}, "x")
	p.discoResult(p.readDisco(), jingle.NSS5B)
	s := p.readJingle(jingle.ActionSessionInitiate)
	sid, s5bSID = s.Jingle.SID, s.Jingle.Contents[0].S5B.SID
	p.ack(s)
	accept := &jingle.Jingle{Action: jingle.ActionSessionAccept, SID: sid, Responder: callPeerJID,
		Contents: []jingle.Content{{Creator: "initiator", Name: "file", S5B: &jingle.S5BTransport{SID: s5bSID, Candidates: []jingle.S5BCandidate{
			{CID: "c1", Host: host, Port: port, Priority: "100", JID: callPeerJID},
		}}}}}
	p.write(peerSet(t, "acc-"+sid, accept))
	p.result("acc-" + sid)
	p.readJingle(jingle.ActionTransportInfo)
	p.write(peerSet(t, "ce-"+sid, s5bTI(sid, s5bSID, &jingle.S5BTransport{CandidateError: &struct{}{}})))
	p.result("ce-" + sid)
	rep := p.readJingle(jingle.ActionTransportReplace)
	ibbSID = rep.Jingle.Contents[0].IBB.SID
	p.ack(rep)
	return p, sid, ibbSID, s5bSID, sidCh, errCh
}

func TestXEP0166_7_2_15_SendReplaceRejected(t *testing.T) {
	t.Parallel()
	p, sid, ibbSID, _, sidCh, errCh := startS5BReplaced(t)

	reject := &jingle.Jingle{Action: jingle.ActionTransportReject, SID: sid,
		Contents: []jingle.Content{{Creator: "initiator", Name: "file", IBB: &jingle.IBBTransport{SID: ibbSID}}}}
	p.write(peerSet(t, "tr1", reject))
	p.result("tr1")

	term := p.readJingle(jingle.ActionSessionTerminate)
	if term.Jingle.SID != sid || term.Jingle.Reason == nil || term.Jingle.Reason.Condition != string(ReasonConnectivityError) {
		t.Fatalf("got terminate %+v, want connectivity-error", term.Jingle)
	}
	p.ack(term)

	gotSid, err := <-sidCh, <-errCh
	var te *TransferEndedError
	if gotSid != sid || !errors.As(err, &te) || te.Reason != ReasonConnectivityError || te.By != CallEndedByLocal {
		t.Fatalf("got sid %q err %v, want connectivity-error by local", gotSid, err)
	}
}

func TestXEP0166_7_2_15_SendTransportAnswerChecks(t *testing.T) {
	t.Parallel()

	finishBad := func(t *testing.T, p *callPeer, sid string, sidCh chan string, errCh chan error) {
		t.Helper()
		term := p.readJingle(jingle.ActionSessionTerminate)
		if term.Jingle.Reason == nil || term.Jingle.Reason.Condition != string(ReasonFailedApplication) {
			t.Fatalf("got terminate %+v, want failed-application", term.Jingle)
		}
		p.ack(term)
		<-sidCh
		err := <-errCh
		var te *TransferEndedError
		if !errors.As(err, &te) || te.Reason != ReasonFailedApplication || te.By != CallEndedByLocal || te.Text != "bad transport-accept" {
			t.Fatalf("got %v, want *TransferEndedError failed-application %q", err, "bad transport-accept")
		}
	}

	t.Run("wrong_ibb_sid", func(t *testing.T) {
		t.Parallel()
		p, sid, _, _, sidCh, errCh := startS5BReplaced(t)
		answer := &jingle.Jingle{Action: jingle.ActionTransportAccept, SID: sid,
			Contents: []jingle.Content{{Creator: "initiator", Name: "file", IBB: &jingle.IBBTransport{SID: "not-the-real-sid", BlockSize: 2048}}}}
		p.write(peerSet(t, "a1", answer))
		p.result("a1")
		finishBad(t, p, sid, sidCh, errCh)
	})

	for _, block := range []int{100, 8192} {
		t.Run(fmt.Sprintf("block_%d", block), func(t *testing.T) {
			t.Parallel()
			p, sid, ibbSID, _, sidCh, errCh := startS5BReplaced(t)
			answer := &jingle.Jingle{Action: jingle.ActionTransportAccept, SID: sid,
				Contents: []jingle.Content{{Creator: "initiator", Name: "file", IBB: &jingle.IBBTransport{SID: ibbSID, BlockSize: block}}}}
			p.write(peerSet(t, "a1", answer))
			p.result("a1")
			finishBad(t, p, sid, sidCh, errCh)
		})
	}

	t.Run("s5b_transport", func(t *testing.T) {
		t.Parallel()
		p, sid, _, _, sidCh, errCh := startS5BReplaced(t)
		answer := &jingle.Jingle{Action: jingle.ActionTransportAccept, SID: sid,
			Contents: []jingle.Content{{Creator: "initiator", Name: "file", S5B: &jingle.S5BTransport{SID: "s5b-again"}}}}
		p.write(peerSet(t, "a1", answer))
		p.result("a1")
		finishBad(t, p, sid, sidCh, errCh)
	})

	t.Run("late_s5b_info", func(t *testing.T) {
		t.Parallel()
		p, sid, ibbSID, s5bSID, sidCh, errCh := startS5BReplaced(t)
		p.write(peerSet(t, "si1", s5bTI(sid, s5bSID, &jingle.S5BTransport{CandidateUsed: &jingle.S5BCID{CID: "c1"}})))
		_, cond := p.readReply("si1")
		if cond != string(stanza.UnexpectedRequest) {
			t.Fatalf("got %q, want %s (out-of-order)", cond, stanza.UnexpectedRequest)
		}

		answer := &jingle.Jingle{Action: jingle.ActionTransportAccept, SID: sid,
			Contents: []jingle.Content{{Creator: "initiator", Name: "file", IBB: &jingle.IBBTransport{SID: ibbSID, BlockSize: 0}}}}
		p.write(peerSet(t, "a1", answer))
		p.result("a1")
		open := p.readIBB()
		p.ack(open)
		received, _ := p.sendBlocks(t, ibbSID, []byte("x"), ibbBlockSize, 0, false)
		if string(received) != "x" {
			t.Fatalf("got %q, want x", received)
		}
		p.wantChecksumClose(t, ibbSID, []byte("x"))
		term := &jingle.Jingle{Action: jingle.ActionSessionTerminate, SID: sid, Reason: &jingle.Reason{Condition: string(ReasonSuccess)}}
		p.write(peerSet(t, "term1", term))
		p.result("term1")
		gotSid, err := <-sidCh, <-errCh
		if gotSid != sid || err != nil {
			t.Fatalf("got sid %q err %v, want nil", gotSid, err)
		}
	})

	finishPlain := func(t *testing.T, p *callPeer, s callStanza, sidCh chan string, errCh chan error) {
		t.Helper()
		ibbSID := s.Jingle.Contents[0].IBB.SID
		accept := &jingle.Jingle{Action: jingle.ActionSessionAccept, SID: s.Jingle.SID, Responder: callPeerJID,
			Contents: []jingle.Content{{Creator: "initiator", Name: "file", Senders: jingle.SendersInitiator,
				IBB: &jingle.IBBTransport{SID: ibbSID, BlockSize: 4096}}}}
		p.write(peerSet(t, "acc1", accept))
		p.result("acc1")
		open := p.readIBB()
		p.ack(open)
		p.sendBlocks(t, ibbSID, []byte("x"), 4096, 0, false)
		p.wantChecksumClose(t, ibbSID, []byte("x"))
		term := &jingle.Jingle{Action: jingle.ActionSessionTerminate, SID: s.Jingle.SID, Reason: &jingle.Reason{Condition: string(ReasonSuccess)}}
		p.write(peerSet(t, "term1", term))
		p.result("term1")
		<-sidCh
		if err := <-errCh; err != nil {
			t.Fatalf("got err %v, want nil", err)
		}
	}

	t.Run("before_replace", func(t *testing.T) {
		t.Parallel()
		p := newCallPeer(t)
		sidCh, errCh := sendFileAsync(p.c, context.Background(), callPeerJID, FileSend{Name: "a.txt", Size: 1}, "x")
		s := p.readJingle(jingle.ActionSessionInitiate)
		p.ack(s)

		p.write(peerSet(t, "a1", &jingle.Jingle{Action: jingle.ActionTransportAccept, SID: s.Jingle.SID}))
		if _, cond := p.readReply("a1"); cond != string(stanza.UnexpectedRequest) {
			t.Fatalf("got %q, want %s (out-of-order)", cond, stanza.UnexpectedRequest)
		}
		p.write(peerSet(t, "r1", &jingle.Jingle{Action: jingle.ActionTransportReject, SID: s.Jingle.SID}))
		if _, cond := p.readReply("r1"); cond != string(stanza.UnexpectedRequest) {
			t.Fatalf("got %q, want %s (out-of-order)", cond, stanza.UnexpectedRequest)
		}
		finishPlain(t, p, s, sidCh, errCh)
	})

	t.Run("peer_replace", func(t *testing.T) {
		t.Parallel()
		p := newCallPeer(t)
		sidCh, errCh := sendFileAsync(p.c, context.Background(), callPeerJID, FileSend{Name: "a.txt", Size: 1}, "x")
		s := p.readJingle(jingle.ActionSessionInitiate)
		p.ack(s)

		rep := &jingle.Jingle{Action: jingle.ActionTransportReplace, SID: s.Jingle.SID,
			Contents: []jingle.Content{{Creator: "initiator", Name: "file", IBB: &jingle.IBBTransport{SID: "x", BlockSize: 4096}}}}
		p.write(peerSet(t, "pr1", rep))
		if _, cond := p.readReply("pr1"); cond != string(stanza.UnexpectedRequest) {
			t.Fatalf("got %q, want %s (out-of-order)", cond, stanza.UnexpectedRequest)
		}
		finishPlain(t, p, s, sidCh, errCh)
	})
}

func TestXEP0260_3_SendReplaceCancel(t *testing.T) {
	t.Parallel()
	p := newCallPeer(t)
	setS5BOwn(p)
	host, port := closedPort(t)
	ctx, cancel := context.WithCancel(context.Background())

	sidCh, errCh := sendFileAsync(p.c, ctx, callPeerJID, FileSend{Name: "a.txt", Size: 1}, "x")
	p.discoResult(p.readDisco(), jingle.NSS5B)
	s := p.readJingle(jingle.ActionSessionInitiate)
	s5bSID := s.Jingle.Contents[0].S5B.SID
	p.ack(s)

	accept := &jingle.Jingle{Action: jingle.ActionSessionAccept, SID: s.Jingle.SID, Responder: callPeerJID,
		Contents: []jingle.Content{{Creator: "initiator", Name: "file", S5B: &jingle.S5BTransport{SID: s5bSID, Candidates: []jingle.S5BCandidate{
			{CID: "c1", Host: host, Port: port, Priority: "100", JID: callPeerJID},
		}}}}}
	p.write(peerSet(t, "acc1", accept))
	p.result("acc1")

	p.readJingle(jingle.ActionTransportInfo)
	p.write(peerSet(t, "ce1", s5bTI(s.Jingle.SID, s5bSID, &jingle.S5BTransport{CandidateError: &struct{}{}})))
	p.result("ce1")

	rep := p.readJingle(jingle.ActionTransportReplace)
	p.ack(rep)

	cancel()

	term := p.readJingle(jingle.ActionSessionTerminate)
	if term.Jingle.Reason == nil || term.Jingle.Reason.Condition != string(ReasonCancel) {
		t.Fatalf("got terminate %+v, want cancel", term.Jingle)
	}
	p.ack(term)

	sid, err := <-sidCh, <-errCh
	if sid != s.Jingle.SID || !errors.Is(err, context.Canceled) {
		t.Fatalf("got sid %q err %v, want context.Canceled for %s", sid, err, s.Jingle.SID)
	}
}

func TestXEP0260_3_SendReplaceTimeout(t *testing.T) {
	old := xferIdle
	xferIdle = 50 * time.Millisecond
	t.Cleanup(func() { xferIdle = old })
	p := newCallPeer(t)
	setS5BOwn(p)
	host, port := closedPort(t)

	sidCh, errCh := sendFileAsync(p.c, context.Background(), callPeerJID, FileSend{Name: "a.txt", Size: 1}, "x")
	p.discoResult(p.readDisco(), jingle.NSS5B)
	s := p.readJingle(jingle.ActionSessionInitiate)
	s5bSID := s.Jingle.Contents[0].S5B.SID
	p.ack(s)

	accept := &jingle.Jingle{Action: jingle.ActionSessionAccept, SID: s.Jingle.SID, Responder: callPeerJID,
		Contents: []jingle.Content{{Creator: "initiator", Name: "file", S5B: &jingle.S5BTransport{SID: s5bSID, Candidates: []jingle.S5BCandidate{
			{CID: "c1", Host: host, Port: port, Priority: "100", JID: callPeerJID},
		}}}}}
	p.write(peerSet(t, "acc1", accept))
	p.result("acc1")

	p.readJingle(jingle.ActionTransportInfo)
	p.write(peerSet(t, "ce1", s5bTI(s.Jingle.SID, s5bSID, &jingle.S5BTransport{CandidateError: &struct{}{}})))
	p.result("ce1")

	rep := p.readJingle(jingle.ActionTransportReplace)
	p.ack(rep)

	term := p.readJingle(jingle.ActionSessionTerminate)
	if term.Jingle.Reason == nil || term.Jingle.Reason.Condition != string(ReasonConnectivityError) || term.Jingle.Reason.Text != "timeout" {
		t.Fatalf("got terminate %+v, want connectivity-error timeout", term.Jingle)
	}
	p.ack(term)

	sid, err := <-sidCh, <-errCh
	var te *TransferEndedError
	if sid != s.Jingle.SID || !errors.As(err, &te) || te.Reason != ReasonConnectivityError || te.Text != "timeout" || te.By != CallEndedByLocal {
		t.Fatalf("got sid %q err %v, want connectivity-error timeout by local", sid, err)
	}
}

func TestXEP0260_2_4_ProxyErrorAfterActivated(t *testing.T) {
	t.Parallel()
	p := newCallPeer(t)
	setS5BOwn(p)
	h := s5btest.Start(t, 0)
	hh, hp, err := net.SplitHostPort(h.Addr)
	if err != nil {
		t.Fatal(err)
	}
	data := []byte("over the activated proxy")
	sidCh, errCh := sendFileAsync(p.c, context.Background(), callPeerJID, FileSend{Name: "a.txt", Size: int64(len(data))}, string(data))
	p.discoResult(p.readDisco(), jingle.NSS5B)
	s := p.readJingle(jingle.ActionSessionInitiate)
	s5bSID := s.Jingle.Contents[0].S5B.SID
	p.ack(s)
	accept := &jingle.Jingle{Action: jingle.ActionSessionAccept, SID: s.Jingle.SID, Responder: callPeerJID,
		Contents: []jingle.Content{{Creator: "initiator", Name: "file", S5B: &jingle.S5BTransport{SID: s5bSID, Candidates: []jingle.S5BCandidate{
			{CID: "pc1", Host: hh, Port: hp, Priority: "100", Type: "proxy", JID: callPeerJID}}}}}}
	p.write(peerSet(t, "acc1", accept))
	p.result("acc1")
	h.Request(t)
	p.readJingle(jingle.ActionTransportInfo)
	p.write(peerSet(t, "ce1", s5bTI(s.Jingle.SID, s5bSID, &jingle.S5BTransport{CandidateError: &struct{}{}})))
	p.result("ce1")
	p.write(peerSet(t, "ac1", s5bTI(s.Jingle.SID, s5bSID, &jingle.S5BTransport{Activated: &jingle.S5BCID{CID: "pc1"}})))
	p.result("ac1")
	h.Read(t, len(data))
	cs := p.readJingle(jingle.ActionSessionInfo)
	p.ack(cs)
	p.write(peerSet(t, "pe1", s5bTI(s.Jingle.SID, s5bSID, &jingle.S5BTransport{ProxyError: &struct{}{}})))
	p.result("pe1")
	p.quiet()

	if err := p.peer.SetReadDeadline(time.Time{}); err != nil {
		t.Fatal(err)
	}
	p.d = xml.NewDecoder(p.peer)

	term := &jingle.Jingle{Action: jingle.ActionSessionTerminate, SID: s.Jingle.SID, Reason: &jingle.Reason{Condition: string(ReasonSuccess)}}
	p.write(peerSet(t, "term1", term))
	p.result("term1")
	sid, err2 := <-sidCh, <-errCh
	if sid != s.Jingle.SID || err2 != nil {
		t.Fatalf("got sid %q err %v, want nil", sid, err2)
	}
}

func TestXEP0260_2_4_SendProxyErrorIgnored(t *testing.T) {
	t.Parallel()
	p := newCallPeer(t)
	setS5BOwn(p)
	host, port := closedPort(t)

	data := []byte("not waiting yet, so an early proxy-error changes nothing")
	sidCh, errCh := sendFileAsync(p.c, context.Background(), callPeerJID, FileSend{Name: "a.txt", Size: int64(len(data))}, string(data))
	p.discoResult(p.readDisco(), jingle.NSS5B)
	s := p.readJingle(jingle.ActionSessionInitiate)
	s5bSID := s.Jingle.Contents[0].S5B.SID
	p.ack(s)

	accept := &jingle.Jingle{Action: jingle.ActionSessionAccept, SID: s.Jingle.SID, Responder: callPeerJID,
		Contents: []jingle.Content{{Creator: "initiator", Name: "file", S5B: &jingle.S5BTransport{SID: s5bSID, Candidates: []jingle.S5BCandidate{
			{CID: "c1", Host: host, Port: port, Priority: "100", JID: callPeerJID},
		}}}}}
	p.write(peerSet(t, "acc1", accept))
	p.result("acc1")

	ti := p.readJingle(jingle.ActionTransportInfo)
	if ct := ti.Jingle.Contents[0]; ct.S5B == nil || ct.S5B.CandidateError == nil {
		t.Fatalf("got %+v, want candidate-error", ct.S5B)
	}

	p.write(peerSet(t, "pe1", s5bTI(s.Jingle.SID, s5bSID, &jingle.S5BTransport{ProxyError: &struct{}{}})))
	p.result("pe1")
	p.quiet()

	if err := p.peer.SetReadDeadline(time.Time{}); err != nil {
		t.Fatal(err)
	}
	p.d = xml.NewDecoder(p.peer)

	p.write(peerSet(t, "ce1", s5bTI(s.Jingle.SID, s5bSID, &jingle.S5BTransport{CandidateError: &struct{}{}})))
	p.result("ce1")

	rep := p.readJingle(jingle.ActionTransportReplace)
	ibbSID := rep.Jingle.Contents[0].IBB.SID
	p.ack(rep)

	answer := &jingle.Jingle{Action: jingle.ActionTransportAccept, SID: s.Jingle.SID,
		Contents: []jingle.Content{{Creator: "initiator", Name: "file", IBB: &jingle.IBBTransport{SID: ibbSID, BlockSize: 0}}}}
	p.write(peerSet(t, "ta1", answer))
	p.result("ta1")

	open := p.readIBB()
	p.ack(open)
	received, _ := p.sendBlocks(t, ibbSID, data, ibbBlockSize, 0, false)
	if !bytes.Equal(received, data) {
		t.Fatalf("got %d bytes, want %d matching the input", len(received), len(data))
	}
	p.wantChecksumClose(t, ibbSID, data)

	term := &jingle.Jingle{Action: jingle.ActionSessionTerminate, SID: s.Jingle.SID, Reason: &jingle.Reason{Condition: string(ReasonSuccess)}}
	p.write(peerSet(t, "term1", term))
	p.result("term1")

	sid, err := <-sidCh, <-errCh
	if sid != s.Jingle.SID || err != nil {
		t.Fatalf("got sid %q err %v, want nil", sid, err)
	}
}
