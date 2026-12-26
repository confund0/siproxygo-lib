// SPDX-License-Identifier: AGPL-3.0-only

package bisat

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/confund0/siproxygo-lib/internal/jingle"
	"github.com/confund0/siproxygo-lib/internal/xmpp/crypto"
	"github.com/confund0/siproxygo-lib/internal/xmpp/disco"
	"github.com/confund0/siproxygo-lib/internal/xmpp/disco/info"
	"github.com/confund0/siproxygo-lib/internal/xmpp/jid"
	"github.com/confund0/siproxygo-lib/internal/xmpp/stanza"
)

var nmtoken = regexp.MustCompile(`^[A-Za-z0-9._:-]+$`)

func sendFileAsync(c *Client, ctx context.Context, to string, f FileSend, data string) (sidCh chan string, errCh chan error) {
	sidCh, errCh = make(chan string, 1), make(chan error, 1)
	go func() {
		sid, err := c.SendFile(ctx, to, f, strings.NewReader(data))
		sidCh <- sid
		errCh <- err
	}()
	return sidCh, errCh
}

func (p *callPeer) readIBB() callStanza {
	p.t.Helper()
	s := p.read()
	if s.XMLName.Local != "iq" || s.Type != "set" || (s.IBBOpen == nil && s.IBBData == nil && s.IBBClose == nil) {
		p.t.Fatalf("read %s type %q, want an ibb open/data/close set", s.XMLName.Local, s.Type)
	}
	return s
}

func TestXEP0234_6_1_SendFileOffer(t *testing.T) {
	t.Parallel()
	p := newCallPeer(t)

	f := FileSend{Name: "vacation.jpg", Size: 204800, MediaType: "image/jpeg", Desc: "a desc",
		Date: time.Date(2026, 1, 2, 15, 4, 5, 0, time.UTC)}
	sidCh, errCh := sendFileAsync(p.c, context.Background(), callPeerJID, f, strings.Repeat("x", int(f.Size)))

	s := p.readJingle(jingle.ActionSessionInitiate)
	j := s.Jingle
	if j.Initiator == "" || len(j.Contents) != 1 {
		t.Fatalf("got %+v, want an initiator and one content", j)
	}
	ct := j.Contents[0]
	if ct.Creator != "initiator" || ct.Name != "file" || ct.Senders != jingle.SendersInitiator {
		t.Fatalf("got content %+v, want creator/name/senders initiator/file/initiator", ct)
	}
	if ct.FileDesc == nil {
		t.Fatal("want a file description")
	}
	fd := ct.FileDesc.File
	if fd.Name != f.Name || fd.Size != "204800" || fd.MediaType != f.MediaType || fd.MediaTypeAlt != f.MediaType ||
		fd.Desc != f.Desc || fd.Date != "2026-01-02T15:04:05Z" {
		t.Fatalf("got file %+v, want %+v", fd, f)
	}
	if len(fd.HashUsed) != 1 || fd.HashUsed[0].Algo != "sha-256" {
		t.Fatalf("got hash-used %+v, want one sha-256", fd.HashUsed)
	}
	if ct.IBB == nil || ct.IBB.BlockSize != ibbBlockSize || !nmtoken.MatchString(ct.IBB.SID) || ct.IBB.SID == j.SID {
		t.Fatalf("got ibb %+v, want block-size %d and a sid != the Jingle sid %s", ct.IBB, ibbBlockSize, j.SID)
	}
	p.ack(s)

	term := &jingle.Jingle{Action: jingle.ActionSessionTerminate, SID: j.SID, Reason: &jingle.Reason{Condition: string(ReasonDecline)}}
	p.write(peerSet(t, "decl1", term))
	p.result("decl1")

	sid, err := <-sidCh, <-errCh
	var te *TransferEndedError
	if sid != j.SID || !errors.As(err, &te) || te.Reason != ReasonDecline || te.By != CallEndedByPeer {
		t.Fatalf("got sid %q err %v, want *TransferEndedError decline by peer for %s", sid, err, j.SID)
	}

	badCases := []struct {
		name string
		f    FileSend
	}{
		{"slash", FileSend{Name: "a/b", Size: 1}},
		{"backslash", FileSend{Name: "a\\b", Size: 1}},
		{"dotdot", FileSend{Name: "..", Size: 1}},
		{"empty", FileSend{Name: "", Size: 1}},
		{"control", FileSend{Name: "x\x00", Size: 1}},
		{"too_long", FileSend{Name: strings.Repeat("a", 256), Size: 1}},
		{"size_zero", FileSend{Name: "ok.txt", Size: 0}},
		{"jet_over_gcm_limit", FileSend{Name: "ok.txt", Size: maxJETSize + 1, Encrypt: true}},
	}
	for _, c := range badCases {
		t.Run(c.name, func(t *testing.T) {
			sid, err := p.c.SendFile(context.Background(), callPeerJID, c.f, strings.NewReader("x"))
			if sid != "" || !errors.Is(err, ErrInvalidArgument) {
				t.Fatalf("got sid %q err %v, want ErrInvalidArgument", sid, err)
			}
			p.quiet()
		})
	}

	t.Run("room_occupant", func(t *testing.T) {
		room := "sendroom@conference.example.net"
		p.c.roomsMu.Lock()
		p.c.rooms[room] = &mucRoom{jid: jid.MustParse(room), nick: "alice", state: RoomStateJoined,
			occupants: map[string]Occupant{}, done: make(chan struct{})}
		p.c.roomsMu.Unlock()
		for _, encrypt := range []bool{false, true} {

			sid, err := p.c.SendFile(context.Background(), room+"/bob", FileSend{Name: "ok.txt", Size: 1, Encrypt: encrypt}, strings.NewReader("x"))
			if sid != "" || !errors.Is(err, ErrInvalidArgument) {
				t.Fatalf("encrypt %v: got sid %q err %v, want ErrInvalidArgument", encrypt, sid, err)
			}
			p.quiet()
		}
	})

	t.Run("resource_pick", func(t *testing.T) {
		bare := "carol@example.net"
		feature := func(vs ...string) disco.Info {
			var fs []info.Feature
			for _, v := range vs {
				fs = append(fs, info.Feature{Var: v})
			}
			return disco.Info{Features: fs}
		}

		t.Run("one", func(t *testing.T) {
			p2 := newCallPeer(t)
			full := bare + "/phone"
			ref := capsRef{hash: crypto.SHA1, node: peerCapsNode, ver: "ver-one"}
			p2.c.mu.Lock()
			p2.c.peerCaps[full] = ref
			p2.c.jidInfo[full] = jidCaps{ver: ref.ver, info: feature(jingle.NSFileTransfer, jingle.NSIBB)}
			p2.c.mu.Unlock()
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			done := make(chan struct{})
			go func() {
				p2.c.SendFile(ctx, bare, FileSend{Name: "a.txt", Size: 1}, strings.NewReader("x"))
				close(done)
			}()
			s := p2.readJingle(jingle.ActionSessionInitiate)
			if s.To != full {
				t.Fatalf("got to %q, want %q", s.To, full)
			}
			p2.ack(s)
			cancel()
			p2.readJingle(jingle.ActionSessionTerminate)
			<-done
		})

		t.Run("none", func(t *testing.T) {
			p2 := newCallPeer(t)
			sid, err := p2.c.SendFile(context.Background(), bare, FileSend{Name: "a.txt", Size: 1}, strings.NewReader("x"))
			if sid != "" || !errors.Is(err, ErrNotFound) {
				t.Fatalf("got sid %q err %v, want ErrNotFound", sid, err)
			}
		})

		t.Run("several", func(t *testing.T) {
			p2 := newCallPeer(t)
			full1, full2 := bare+"/a", bare+"/b"
			ref := capsRef{hash: crypto.SHA1, node: peerCapsNode, ver: "ver-sev"}
			p2.c.mu.Lock()
			p2.c.peerCaps[full1], p2.c.peerCaps[full2] = ref, ref
			p2.c.jidInfo[full1] = jidCaps{ver: ref.ver, info: feature(jingle.NSFileTransfer, jingle.NSIBB)}
			p2.c.jidInfo[full2] = jidCaps{ver: ref.ver, info: feature(jingle.NSFileTransfer, jingle.NSIBB)}
			p2.c.mu.Unlock()
			sid, err := p2.c.SendFile(context.Background(), bare, FileSend{Name: "a.txt", Size: 1}, strings.NewReader("x"))
			var re *ResourcesError
			want := []string{full1, full2}
			slices.Sort(want)
			if sid != "" || !errors.As(err, &re) || !slices.Equal(re.JIDs, want) {
				t.Fatalf("got sid %q err %v, want *ResourcesError{%v}", sid, err, want)
			}
		})
	})
}

func TestXEP0234_6_5_SendFileEnds(t *testing.T) {
	t.Run("error_reply", func(t *testing.T) {
		t.Parallel()
		p := newCallPeer(t)
		sidCh, errCh := sendFileAsync(p.c, context.Background(), callPeerJID, FileSend{Name: "a.txt", Size: 1}, "x")
		s := p.readJingle(jingle.ActionSessionInitiate)
		p.write(`<iq xmlns="jabber:client" type="error" id="` + s.ID + `" from="` + s.To + `"><error type="cancel">` +
			`<service-unavailable xmlns="urn:ietf:params:xml:ns:xmpp-stanzas"/></error></iq>`)
		sid, err := <-sidCh, <-errCh
		var te *TransferEndedError
		if sid != s.Jingle.SID || !errors.As(err, &te) || te.Reason != ReasonConnectivityError ||
			te.Text != string(stanza.ServiceUnavailable) || te.By != CallEndedByPeer {
			t.Fatalf("got sid %q err %v, want *TransferEndedError connectivity-error service-unavailable by peer", sid, err)
		}
	})

	t.Run("ctx_cancel", func(t *testing.T) {
		t.Parallel()
		p := newCallPeer(t)
		ctx, cancel := context.WithCancel(context.Background())
		sidCh, errCh := sendFileAsync(p.c, ctx, callPeerJID, FileSend{Name: "a.txt", Size: 1}, "x")
		s := p.readJingle(jingle.ActionSessionInitiate)
		cancel()
		term := p.readJingle(jingle.ActionSessionTerminate)
		if term.Jingle.SID != s.Jingle.SID || term.Jingle.Reason == nil || term.Jingle.Reason.Condition != string(ReasonCancel) {
			t.Fatalf("got terminate %+v, want cancel for %s", term.Jingle, s.Jingle.SID)
		}
		sid, err := <-sidCh, <-errCh
		if sid != s.Jingle.SID || !errors.Is(err, context.Canceled) {
			t.Fatalf("got sid %q err %v, want context.Canceled", sid, err)
		}

		accept := &jingle.Jingle{Action: jingle.ActionSessionAccept, SID: s.Jingle.SID, Responder: callPeerJID,
			Contents: []jingle.Content{{Creator: "initiator", Name: "file", IBB: &jingle.IBBTransport{SID: "late-ibb", BlockSize: 4096}}}}
		p.write(peerSet(t, "late-accept", accept))
		_, cond := p.readReply("late-accept")
		if cond != string(stanza.ItemNotFound) {
			t.Fatalf("got %q, want %s (unknown-session)", cond, stanza.ItemNotFound)
		}
	})

	t.Run("new_session", func(t *testing.T) {
		srv := newSMServer(t)
		sidRe := regexp.MustCompile(`sid="([^"]+)"`)
		fromWire := make(chan string, 2)
		srv.iq = func(inner string) (string, string) {
			if strings.Contains(inner, "session-initiate") {
				if m := sidRe.FindStringSubmatch(inner); m != nil {
					fromWire <- m[1]
				}
				return "result", ""
			}
			return "", ""
		}
		c, ch := smClient(t, testConfig(), srv)
		smConnect(t, c, srv)
		waitConnected(t, ch)

		sidCh1, errCh1 := sendFileAsync(c, context.Background(), callPeerJID, FileSend{Name: "a.txt", Size: 1}, "x")
		sid1 := <-fromWire
		srv.drop()
		if evs := waitConnected(t, ch); !evs[len(evs)-1].(StateChanged).Resumed {
			t.Fatal("want a resumed session")
		}
		srv.toClient(t, peerSet(t, "decl-"+sid1, &jingle.Jingle{Action: jingle.ActionSessionTerminate, SID: sid1,
			Reason: &jingle.Reason{Condition: string(ReasonDecline)}}))
		sid, err := <-sidCh1, <-errCh1
		var te *TransferEndedError
		if sid != sid1 || !errors.As(err, &te) || te.Reason != ReasonDecline || te.By != CallEndedByPeer {
			t.Fatalf("got sid %q err %v, want *TransferEndedError decline by peer for %s", sid, err, sid1)
		}

		sidCh2, errCh2 := sendFileAsync(c, context.Background(), callPeerJID, FileSend{Name: "b.txt", Size: 1}, "x")
		<-fromWire
		srv.mu.Lock()
		srv.failResume = true
		srv.mu.Unlock()
		srv.drop()
		if evs := waitConnected(t, ch); evs[len(evs)-1].(StateChanged).Resumed {
			t.Fatal("want a new session")
		}
		sid2, err2 := <-sidCh2, <-errCh2
		var te2 *TransferEndedError
		if sid2 == "" || !errors.As(err2, &te2) || te2.Reason != ReasonConnectivityError || te2.By != CallEndedByLocal {
			t.Fatalf("got sid %q err %v, want *TransferEndedError connectivity-error by local", sid2, err2)
		}
	})
}

func TestXEP0261_2_2_SendFileAccept(t *testing.T) {
	t.Parallel()
	p := newCallPeer(t)

	start := func(t *testing.T) (sid, ibbSID string, sidCh chan string, errCh chan error) {
		t.Helper()
		sidCh, errCh = sendFileAsync(p.c, context.Background(), callPeerJID, FileSend{Name: "a.txt", Size: 1}, "x")
		s := p.readJingle(jingle.ActionSessionInitiate)
		p.ack(s)
		return s.Jingle.SID, s.Jingle.Contents[0].IBB.SID, sidCh, errCh
	}
	acceptJ := func(sid, ibbSID string, block int) *jingle.Jingle {
		return &jingle.Jingle{Action: jingle.ActionSessionAccept, SID: sid, Responder: callPeerJID,
			Contents: []jingle.Content{{Creator: "initiator", Name: "file", Senders: jingle.SendersInitiator,
				IBB: &jingle.IBBTransport{SID: ibbSID, BlockSize: block}}}}
	}

	wantFailedLocal := func(t *testing.T, errCh chan error, text string) {
		t.Helper()
		err := <-errCh
		var te *TransferEndedError
		if !errors.As(err, &te) || te.Reason != ReasonFailedApplication || te.By != CallEndedByLocal || te.Text != text {
			t.Fatalf("got %v, want *TransferEndedError failed-application by local, text %q", err, text)
		}
	}

	t.Run("wrong_resource", func(t *testing.T) {
		sid, ibbSID, sidCh, errCh := start(t)
		p.write(peerSetFrom(t, "wr1", "bob@example.net/other", acceptJ(sid, "ibb-other", 2048)))
		_, cond := p.readReply("wr1")
		if cond != string(stanza.ItemNotFound) {
			t.Fatalf("got %q, want %s (unknown-session)", cond, stanza.ItemNotFound)
		}

		p.write(peerSet(t, "wr2", acceptJ(sid, ibbSID, 2048)))
		p.result("wr2")
		open := p.readIBB()
		if open.IBBOpen == nil || open.IBBOpen.SID != ibbSID || open.IBBOpen.BlockSize != "2048" {
			t.Fatalf("got ibb %+v, want open sid %s block-size 2048", open.IBBOpen, ibbSID)
		}
		p.iqError(open, string(stanza.NotAcceptable))
		term := p.readJingle(jingle.ActionSessionTerminate)
		if term.Jingle.Reason == nil || term.Jingle.Reason.Condition != string(ReasonFailedTransport) {
			t.Fatalf("got terminate %+v, want failed-transport", term.Jingle)
		}
		<-sidCh
		err := <-errCh
		var te *TransferEndedError
		if !errors.As(err, &te) || te.Reason != ReasonFailedTransport || te.By != CallEndedByLocal {
			t.Fatalf("got %v, want *TransferEndedError failed-transport by local", err)
		}
	})

	t.Run("wrong_ibb_sid", func(t *testing.T) {
		sid, _, sidCh, errCh := start(t)
		p.write(peerSet(t, "wi1", acceptJ(sid, "not-the-real-sid", 2048)))
		p.result("wi1")
		term := p.readJingle(jingle.ActionSessionTerminate)
		if term.Jingle.Reason == nil || term.Jingle.Reason.Condition != string(ReasonFailedApplication) {
			t.Fatalf("got terminate %+v, want failed-application", term.Jingle)
		}
		<-sidCh
		wantFailedLocal(t, errCh, "bad session-accept")
	})

	for _, block := range []int{256, 8192} {
		t.Run(fmt.Sprintf("block_%d", block), func(t *testing.T) {
			sid, ibbSID, sidCh, errCh := start(t)
			id := fmt.Sprintf("bk%d", block)
			p.write(peerSet(t, id, acceptJ(sid, ibbSID, block)))
			p.result(id)
			term := p.readJingle(jingle.ActionSessionTerminate)
			if term.Jingle.Reason == nil || term.Jingle.Reason.Condition != string(ReasonFailedApplication) {
				t.Fatalf("got terminate %+v, want failed-application", term.Jingle)
			}
			<-sidCh
			wantFailedLocal(t, errCh, "bad session-accept")
		})
	}

	t.Run("double_accept", func(t *testing.T) {
		sid, ibbSID, sidCh, errCh := start(t)
		var b strings.Builder
		b.WriteString(peerSet(t, "da1", acceptJ(sid, ibbSID, 2048)))
		b.WriteString(peerSet(t, "da2", acceptJ(sid, ibbSID, 2048)))
		p.write(b.String())
		p.result("da1")

		var gotErr bool
		var open *callStanza
		for range 2 {
			r := p.read()
			switch {

			case r.ID == "da2" && r.Type == "error" && r.Err != nil &&
				(r.Err.Condition == stanza.UnexpectedRequest || r.Err.Condition == stanza.ItemNotFound):
				gotErr = true
			case r.Type == "set" && r.IBBOpen != nil:
				rc := r
				open = &rc
			default:
				t.Fatalf("read %s id %q type %q err %+v, want the da2 error or the ibb open", r.XMLName.Local, r.ID, r.Type, r.Err)
			}
		}
		if !gotErr || open == nil {
			t.Fatalf("got error %v open %v, want both", gotErr, open)
		}
		p.iqError(*open, string(stanza.NotAcceptable))
		term := p.readJingle(jingle.ActionSessionTerminate)
		if term.Jingle.Reason == nil || term.Jingle.Reason.Condition != string(ReasonFailedTransport) {
			t.Fatalf("got terminate %+v, want failed-transport", term.Jingle)
		}
		<-sidCh
		err := <-errCh
		var te *TransferEndedError
		if !errors.As(err, &te) || te.Reason != ReasonFailedTransport || te.By != CallEndedByLocal {
			t.Fatalf("got %v, want *TransferEndedError failed-transport by local", err)
		}
	})

	t.Run("block_ok", func(t *testing.T) {
		sid, ibbSID, sidCh, errCh := start(t)
		p.write(peerSet(t, "bkok", acceptJ(sid, ibbSID, 2048)))
		p.result("bkok")

		open := p.readIBB()
		if open.IBBOpen == nil || open.IBBOpen.SID != ibbSID || open.IBBOpen.BlockSize != "2048" {
			t.Fatalf("got ibb %+v, want open sid %s block-size 2048", open.IBBOpen, ibbSID)
		}
		p.iqError(open, string(stanza.NotAcceptable))
		term := p.readJingle(jingle.ActionSessionTerminate)
		if term.Jingle.Reason == nil || term.Jingle.Reason.Condition != string(ReasonFailedTransport) {
			t.Fatalf("got terminate %+v, want failed-transport", term.Jingle)
		}
		<-sidCh
		err := <-errCh
		var te *TransferEndedError
		if !errors.As(err, &te) || te.Reason != ReasonFailedTransport || te.By != CallEndedByLocal {
			t.Fatalf("got %v, want *TransferEndedError failed-transport by local", err)
		}
	})

	t.Run("range_offset", func(t *testing.T) {
		sid, ibbSID, sidCh, errCh := start(t)
		j := acceptJ(sid, ibbSID, 2048)
		j.Contents[0].FileDesc = &jingle.FileDescription{File: jingle.File{Range: &jingle.Range{Offset: "5"}}}
		p.write(peerSet(t, "ro1", j))
		p.result("ro1")
		term := p.readJingle(jingle.ActionSessionTerminate)
		if term.Jingle.Reason == nil || term.Jingle.Reason.Condition != string(ReasonFailedApplication) {
			t.Fatalf("got terminate %+v, want failed-application", term.Jingle)
		}
		<-sidCh
		wantFailedLocal(t, errCh, "bad session-accept")
	})
}
