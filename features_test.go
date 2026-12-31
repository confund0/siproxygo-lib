// SPDX-License-Identifier: AGPL-3.0-only

package bisat

import (
	"context"
	"crypto/sha1"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/confund0/siproxygo-lib/internal/jingle"
	"github.com/confund0/siproxygo-lib/internal/xmpp/jid"
)

func offClient(t *testing.T, off ...Feature) (*Client, <-chan Event) {
	t.Helper()
	ch := make(chan Event, 16)
	cfg := testConfig()
	cfg.Off = off
	cfg.OnEvent = func(e Event) { ch <- e }
	c, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return c, ch
}

func TestFeaturesOff_NewUnknownName(t *testing.T) {
	t.Parallel()
	cfg := testConfig()
	cfg.Off = []Feature{"bogus"}
	if _, err := New(cfg); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("got %v, want ErrInvalidArgument", err)
	}
	cfg.Off = nil
	if _, err := New(cfg); err != nil {
		t.Fatalf("nil Off: %v, want no error", err)
	}
	cfg.Off = []Feature{}
	if _, err := New(cfg); err != nil {
		t.Fatalf("empty Off: %v, want no error", err)
	}
}

func TestFeaturesOff_Disco(t *testing.T) {
	t.Parallel()
	off := []Feature{FeatureCalls, FeatureReceipts, FeatureCorrection, FeatureIdle, FeatureChatStates, FeatureOMEMO}
	c, _ := offClient(t, off...)
	out := feedOut(t, c, `<iq xmlns="jabber:client" type="get" id="d1" from="bob@example.net/x"><query xmlns="http://jabber.org/protocol/disco#info"/></iq>`)
	_, inf := ownInfoReply(t, out)
	var features []string
	for _, f := range inf.Features {
		features = append(features, f.Var)
	}
	for v := range featureOf {
		if slices.Contains(features, v) {
			t.Fatalf("feature %s present, want every featureOf key dropped", v)
		}
	}
	for _, v := range []string{jingle.NS, jingle.NSFileTransfer, nsReactions} {
		if !slices.Contains(features, v) {
			t.Fatalf("feature %s missing, want kept", v)
		}
	}
	if got := inf.Hash(sha1.New()); got != c.capsVer {
		t.Fatalf("reply hash %s, want capsVer %s", got, c.capsVer)
	}
	def, _ := handlerClient(t)
	if c.capsVer == def.capsVer {
		t.Fatalf("capsVer %s, want different from a default client's %s", c.capsVer, def.capsVer)
	}
}

func TestFeaturesOff_ReceiptsNoLiveAck(t *testing.T) {
	t.Parallel()
	c, ch := offClient(t, FeatureReceipts)
	c.mu.Lock()
	c.contacts["bob@example.net"] = "both"
	c.mu.Unlock()
	got := liveAck(t, c, "bob@example.net/a", "chat")
	if got.Received != nil {
		t.Fatalf("got ack %+v, want none: receipts off", got)
	}
	if _, ok := waitEvent(t, ch).(MessageReceived); !ok {
		t.Fatal("want a MessageReceived")
	}
}

func TestFeaturesOff_ReceiptsAckAllowed(t *testing.T) {
	t.Parallel()
	c, _ := offClient(t, FeatureReceipts)
	c.mu.Lock()
	c.contacts["bob@example.net"] = "both"
	c.mu.Unlock()
	if c.ackAllowed(false, jid.MustParse("bob@example.net"), "chat", "m1") {
		t.Fatal("got true, want false: receipts off")
	}
}

func TestFeaturesOff_ReceiptReceivedReported(t *testing.T) {
	t.Parallel()
	c, ch := offClient(t, FeatureReceipts)
	feed(t, c, `<message xmlns="jabber:client" from="bob@example.net/a" to="alice@example.net/phone" type="normal" id="m1"><received xmlns="urn:xmpp:receipts" id="r1"/></message>`)
	d, ok := waitEvent(t, ch).(MessageDelivered)
	if !ok || d.ID != "r1" || d.From != "bob@example.net/a" {
		t.Fatalf("got %#v, want MessageDelivered{ID: r1, From: bob@example.net/a}", d)
	}
}

func TestFeaturesOff_SendDisplayed(t *testing.T) {
	t.Parallel()
	c, _ := offClient(t, FeatureReceipts)
	c.mu.Lock()
	c.contacts["bob@example.net"] = "both"
	c.mu.Unlock()
	err := c.SendDisplayed(context.Background(), MessageReceived{ID: "m1", From: "bob@example.net/a", Markable: true})
	if !errors.Is(err, ErrNotAllowed) || !strings.Contains(err.Error(), "receipts off") {
		t.Fatalf("got %v, want ErrNotAllowed with \"receipts off\"", err)
	}
}

func TestFeaturesOff_Correction(t *testing.T) {
	t.Parallel()
	c, _ := offClient(t, FeatureCorrection)
	ctx := context.Background()
	opts := &SendOptions{Replace: "m0"}
	if _, err := c.SendMessage(ctx, "bob@example.net", "hi", opts); !errors.Is(err, ErrNotAllowed) {
		t.Fatalf("SendMessage: got %v, want ErrNotAllowed", err)
	}
	if _, err := c.SendRoomMessage(ctx, "room@conference.example.net", "hi", opts); !errors.Is(err, ErrNotAllowed) {
		t.Fatalf("SendRoomMessage: got %v, want ErrNotAllowed", err)
	}
	if _, err := c.SendEncrypted(ctx, "bob@example.net", "hi", opts); !errors.Is(err, ErrNotAllowed) {
		t.Fatalf("SendEncrypted: got %v, want ErrNotAllowed", err)
	}
	if _, err := c.SendRoomEncrypted(ctx, "room@conference.example.net", "hi", opts); !errors.Is(err, ErrNotAllowed) {
		t.Fatalf("SendRoomEncrypted: got %v, want ErrNotAllowed", err)
	}
	if _, err := c.SendMessage(ctx, "bob@example.net", "hi", nil); !errors.Is(err, ErrNotConnected) {
		t.Fatalf("SendMessage without Replace: got %v, want ErrNotConnected", err)
	}
}

func TestFeaturesOff_Idle(t *testing.T) {
	t.Parallel()
	c, _ := offClient(t, FeatureIdle)
	if err := c.SetIdleSince(context.Background(), time.Now()); !errors.Is(err, ErrNotAllowed) {
		t.Fatalf("got %v, want ErrNotAllowed", err)
	}
	c.mu.Lock()
	idle := c.idle
	c.mu.Unlock()
	if !idle.IsZero() {
		t.Fatalf("c.idle = %v, want zero", idle)
	}
}

func TestFeaturesOff_ChatState(t *testing.T) {
	t.Parallel()
	c, _ := offClient(t, FeatureChatStates)
	c.mu.Lock()
	c.contacts["bob@example.net"] = "both"
	c.mu.Unlock()
	c.chatImplicitUpdate("bob@example.net", true, true)
	err := c.SendChatState(context.Background(), "bob@example.net", ChatComposing)
	if !errors.Is(err, ErrNotAllowed) || !strings.Contains(err.Error(), "chatStates off") {
		t.Fatalf("got %v, want ErrNotAllowed with \"chatStates off\"", err)
	}
}

func TestFeaturesOff_CallRefused(t *testing.T) {
	t.Parallel()
	c, _ := offClient(t, FeatureCalls)
	if _, err := c.Call("bob@example.net", []string{"audio"}, ""); !errors.Is(err, ErrNotAllowed) {
		t.Fatalf("got %v, want ErrNotAllowed", err)
	}
}

func TestFeaturesOff_ProposeIgnored(t *testing.T) {
	t.Parallel()
	ch := make(chan Event, 64)
	cfg := testConfig()
	cfg.Off = []Feature{FeatureCalls}
	cfg.OnEvent = func(e Event) { ch <- e }
	p := newCallPeerCfg(t, cfg, ch)
	p.startSender()

	sid1 := newCallSID()
	p.write(jmiFrom(callPeerJID, proposeEl(sid1, "audio")))
	noEvent(t, p.ch)

	sid2 := newCallSID()
	stamp := time.Now().Add(-time.Hour).Format(time.RFC3339)
	p.write(jmiFrom(callPeerJID, proposeEl(sid2, "audio")+delayEl(stamp)))
	p.quiet()
	noEvent(t, p.ch)
}

func TestFeaturesOff_InitiateTerminated(t *testing.T) {
	t.Parallel()
	ch := make(chan Event, 64)
	cfg := testConfig()
	cfg.Off = []Feature{FeatureCalls}
	cfg.OnEvent = func(e Event) { ch <- e }
	p := newCallPeerCfg(t, cfg, ch)
	p.startSender()

	sid := newCallSID()
	p.write(peerSet(t, "i1", peerOffer(t, sid)))
	p.result("i1")
	s := p.readJingle(jingle.ActionSessionTerminate)
	if s.Jingle.Reason == nil || s.Jingle.Reason.Condition != string(ReasonUnsupportedApplications) {
		t.Fatalf("got reason %+v, want unsupported-applications", s.Jingle.Reason)
	}
	noEvent(t, p.ch)
}

func TestFeaturesOff_InboundReported(t *testing.T) {
	t.Parallel()
	off := []Feature{FeatureCalls, FeatureReceipts, FeatureCorrection, FeatureIdle, FeatureChatStates}
	c, ch := offClient(t, off...)
	feed(t, c, `<message xmlns="jabber:client" from="bob@example.net/a" to="alice@example.net/phone" type="chat" id="m1"><body>fixed</body>`+
		`<replace xmlns="urn:xmpp:message-correct:0" id="m0"/><composing xmlns="http://jabber.org/protocol/chatstates"/></message>`)
	var gotMsg, gotState bool
	for range 2 {
		switch e := waitEvent(t, ch).(type) {
		case MessageReceived:
			gotMsg = true
			if e.Replace != "m0" {
				t.Fatalf("MessageReceived.Replace = %q, want m0", e.Replace)
			}
		case ChatStateChanged:
			gotState = true
			if e.State != ChatComposing {
				t.Fatalf("ChatStateChanged.State = %q, want composing", e.State)
			}
		default:
			t.Fatalf("got %#v, want MessageReceived or ChatStateChanged", e)
		}
	}
	if !gotMsg || !gotState {
		t.Fatalf("gotMsg=%v gotState=%v, want both", gotMsg, gotState)
	}
}
