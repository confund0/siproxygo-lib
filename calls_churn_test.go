// SPDX-License-Identifier: AGPL-3.0-only

package bisat

import (
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/confund0/siproxygo-lib/internal/jingle"
)

func TestSec_Calls_ExpiredProposeChurn(t *testing.T) {
	t.Parallel()
	var logs lockedBuf
	ch := make(chan Event, 64)
	cfg := testConfig()
	cfg.OnEvent = func(e Event) { ch <- e }
	cfg.Logger = slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	p := newCallPeerCfg(t, cfg, ch)

	const n = 3000
	stamp := time.Now().Add(-25 * time.Hour).Format(time.RFC3339)
	go func() {
		for i := range n {
			sid := fmt.Sprintf("echurn-%04d", i)
			p.write(jmiFrom(callPeerJID, proposeEl(sid, "audio")+delayEl(stamp)))
		}
		p.write(jmiFrom("carol@example.net/res", proposeEl(newCallSID(), "audio")))
	}()

	for range proposeRate {
		miss := nextEvent[CallMissed](t, p.ch)
		if miss.Reason != ReasonExpired {
			t.Fatalf("got %+v, want expired", miss)
		}
	}
	in := nextEvent[CallIncoming](t, p.ch)
	if in.From != "carol@example.net/res" {
		t.Fatalf("got %+v, want carol incoming", in)
	}
	noEvent(t, p.ch)

	p.c.mu.Lock()
	ended, out := len(p.c.callsEnded), len(p.c.callOut)
	p.c.mu.Unlock()
	if ended != proposeRate {
		t.Fatalf("callsEnded = %d, want %d", ended, proposeRate)
	}
	if out != 0 {
		t.Fatalf("callOut = %d, want 0", out)
	}
	if got := strings.Count(logs.String(), "event=call_rate"); got != 1 {
		t.Fatalf("call_rate log lines = %d, want 1", got)
	}
}

func TestSec_Calls_EndedSIDsCapped(t *testing.T) {
	t.Parallel()
	p := newCallPeerIdle(t)

	const n = maxCallsEnded + 5
	sids := make([]string, n)
	for i := range n {
		sids[i] = fmt.Sprintf("cap-%04d", i)
	}
	stamp := time.Now().Add(-25 * time.Hour).Format(time.RFC3339)
	go func() {
		for i := range n {
			from := fmt.Sprintf("j%d@example.net/r", i)
			p.write(jmiFrom(from, proposeEl(sids[i], "audio")+delayEl(stamp)))
		}
	}()
	for range n {
		miss := nextEvent[CallMissed](t, p.ch)
		if miss.Reason != ReasonExpired {
			t.Fatalf("got %+v, want expired", miss)
		}
	}

	p.c.mu.Lock()
	ended := len(p.c.callsEnded)
	_, firstGone := p.c.callsEnded[sids[0]]
	_, lastKept := p.c.callsEnded[sids[n-1]]
	p.c.mu.Unlock()
	if ended != maxCallsEnded {
		t.Fatalf("callsEnded = %d, want %d", ended, maxCallsEnded)
	}
	if firstGone {
		t.Fatalf("sid %s still in callsEnded, want it evicted", sids[0])
	}
	if !lastKept {
		t.Fatalf("sid %s not in callsEnded, want it kept", sids[n-1])
	}

	p.write(jmiFrom(fmt.Sprintf("j%d@example.net/r", n-1), proposeEl(sids[n-1], "audio")))
	noEvent(t, p.ch)

	p.write(jmiFrom("j0@example.net/r", proposeEl(sids[0], "audio")))
	if in := nextEvent[CallIncoming](t, p.ch); in.SID != sids[0] {
		t.Fatalf("got %+v, want CallIncoming %s", in, sids[0])
	}
}

func TestSec_Calls_RetractChurn(t *testing.T) {
	t.Parallel()
	p := newCallPeerIdle(t)

	const n = 50
	go func() {
		for i := range n {
			sid := fmt.Sprintf("rchurn-%04d", i)
			p.write(jmiFrom(callPeerJID, proposeEl(sid, "audio")))
			p.write(jmiFrom(callPeerJID, jmiEl("retract", sid, "")))
		}
		p.write(jmiFrom("carol@example.net/res", proposeEl(newCallSID(), "audio")))
	}()

	incoming := map[string]bool{}
	ended := map[string]CallEnded{}
	carolSID := ""
	for len(incoming) < proposeRate || len(ended) < proposeRate || carolSID == "" {
		select {
		case e := <-p.ch:
			switch v := e.(type) {
			case CallIncoming:
				if v.From == "carol@example.net/res" {
					carolSID = v.SID
				} else {
					incoming[v.SID] = true
				}
			case CallEnded:
				if v.Reason != ReasonCancel || v.By != CallEndedByPeer {
					t.Fatalf("got %+v, want cancel by peer", v)
				}
				ended[v.SID] = v
			default:
				t.Fatalf("got unexpected event %#v", v)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("timeout: incoming=%d ended=%d carol=%q", len(incoming), len(ended), carolSID)
		}
	}
	if len(incoming) != proposeRate || len(ended) != proposeRate {
		t.Fatalf("incoming=%d ended=%d, want %d each", len(incoming), len(ended), proposeRate)
	}
	for sid := range incoming {
		if _, ok := ended[sid]; !ok {
			t.Fatalf("sid %s incoming but not ended", sid)
		}
	}
	noEvent(t, p.ch)

	p.c.mu.Lock()
	nEnded, out := len(p.c.callsEnded), len(p.c.callOut)
	p.c.mu.Unlock()
	if nEnded != proposeRate {
		t.Fatalf("callsEnded = %d, want %d", nEnded, proposeRate)
	}
	if out != 0 {
		t.Fatalf("callOut = %d, want 0", out)
	}

	p.c.mu.Lock()
	w := p.c.callRate["bob@example.net"]
	w.start = time.Now().Add(-proposeWindow - time.Second)
	p.c.callRate["bob@example.net"] = w
	p.c.mu.Unlock()
	p.incoming("audio")
}

func TestSec_Calls_InitiateChurn(t *testing.T) {
	t.Parallel()
	p := newCallPeer(t)

	for i := range proposeRate {
		id := fmt.Sprintf("ini-%d", i)
		sid := fmt.Sprintf("ichurn-%04d", i)
		p.write(peerSet(t, id, peerOffer(t, sid)))
		p.result(id)
		in := nextEvent[CallIncoming](t, p.ch)
		if in.SID != sid || in.From != callPeerJID {
			t.Fatalf("got %+v, want CallIncoming %s from %s", in, sid, callPeerJID)
		}
		o := nextEvent[CallOffer](t, p.ch)
		if o.SID != sid {
			t.Fatalf("got %+v, want CallOffer %s", o, sid)
		}
		p.write(jingleIQ("t-"+id, sid, jingle.ActionSessionTerminate, `<reason><success/></reason>`))
		p.result("t-" + id)
		p.readJMI("finish")
		if e := p.ended(sid, ReasonSuccess); e.By != CallEndedByPeer {
			t.Fatalf("got %+v, want By peer", e)
		}
	}

	sidOver := "ichurn-over"
	p.write(peerSet(t, "ini-over", peerOffer(t, sidOver)))
	p.result("ini-over")
	term := p.readJingle("session-terminate")
	if term.Jingle.SID != sidOver || term.Jingle.Reason == nil || term.Jingle.Reason.Condition != "busy" {
		t.Fatalf("got %+v, want session-terminate %s busy", term.Jingle, sidOver)
	}
	noEvent(t, p.ch)

	sidCarol := newCallSID()
	p.write(jmiFrom("carol@example.net/res", proposeEl(sidCarol, "audio")))
	if in := nextEvent[CallIncoming](t, p.ch); in.SID != sidCarol || in.From != "carol@example.net/res" {
		t.Fatalf("got %+v, want carol incoming", in)
	}
}
