// SPDX-License-Identifier: AGPL-3.0-only

package bisat

import (
	"context"
	"encoding/binary"
	"encoding/xml"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

func outboxIDs(t *testing.T, c *Client) []string {
	t.Helper()
	var ids []string
	for kv, err := range c.store.scan([]byte(outboxNS)) {
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, string(kv.Key))
	}
	return ids
}

func sendUnacked(t *testing.T, c *Client, ch chan Event, srv *smServer) string {
	t.Helper()
	srv.mu.Lock()
	srv.noAck = true
	srv.mu.Unlock()
	smConnect(t, c, srv)
	waitConnected(t, ch)
	id, err := c.SendMessage(context.Background(), "bob@example.net", "hi", nil)
	if err != nil {
		t.Fatal(err)
	}
	srv.until(t, "r")
	<-srv.msgs
	return id
}

func resentOnNewSession(t *testing.T) (id string, before, after time.Time, els []xml.StartElement, inner string) {
	t.Helper()
	srv := newSMServer(t)
	c, ch := smClient(t, testConfig(), srv)
	before = time.Now()
	id = sendUnacked(t, c, ch, srv)
	after = time.Now()
	srv.mu.Lock()
	srv.failResume = true
	srv.mu.Unlock()
	srv.drop()
	evs := waitConnected(t, ch)
	if sc := evs[len(evs)-1].(StateChanged); sc.Resumed {
		t.Fatalf("got %+v, want a new session", sc)
	}
	els = srv.until(t, "message")
	return id, before, after, els, <-srv.msgs
}

func TestXEP0198_4_ResendOnNewSession(t *testing.T) {
	t.Parallel()
	id, _, _, els, _ := resentOnNewSession(t)
	last := len(els) - 1
	if els[0].Name.Local != "resume" || !hasElement(els[:last], "enable") || !hasElement(els[:last], "presence") {
		t.Fatalf("elements %v, want <resume/>, then enable and start, then the message", names(els))
	}
	if got := attrOf(els[last], "id"); got != id {
		t.Fatalf("message id %q, want %q", got, id)
	}
}

func TestXEP0198_4_ResendHasDelay(t *testing.T) {
	t.Parallel()
	_, before, after, _, inner := resentOnNewSession(t)
	var m struct {
		Delays []struct {
			Stamp string `xml:"stamp,attr"`
		} `xml:"urn:xmpp:delay delay"`
	}
	if err := xml.Unmarshal([]byte("<m>"+inner+"</m>"), &m); err != nil {
		t.Fatal(err)
	}
	if len(m.Delays) != 1 {
		t.Fatalf("message %s: %d delays, want 1", inner, len(m.Delays))
	}
	stamp, err := time.Parse(time.RFC3339Nano, m.Delays[0].Stamp)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(m.Delays[0].Stamp, "Z") || stamp.Before(before.Truncate(time.Millisecond)) || stamp.After(after) {
		t.Fatalf("stamp %s, want the first send in UTC, between %s and %s", m.Delays[0].Stamp, before, after)
	}
}

func TestXEP0198_4_AckDeletesOutbox(t *testing.T) {
	t.Parallel()
	srv := newSMServer(t)
	c, ch := smClient(t, testConfig(), srv)
	id1 := sendUnacked(t, c, ch, srv)
	if ids := outboxIDs(t, c); !slices.Equal(ids, []string{id1}) {
		t.Fatalf("outbox %v, want [%s]", ids, id1)
	}
	srv.mu.Lock()
	srv.noAck = false
	srv.mu.Unlock()
	id2, err := c.SendMessage(context.Background(), "bob@example.net", "hi", nil)
	if err != nil {
		t.Fatal(err)
	}
	var acked []string
	for len(acked) < 2 {
		if a, ok := waitEvent(t, ch).(MessageAcked); ok {
			acked = append(acked, a.ID)
		}
	}
	if !slices.Equal(acked, []string{id1, id2}) {
		t.Fatalf("MessageAcked %v, want [%s %s]", acked, id1, id2)
	}
	if ids := outboxIDs(t, c); len(ids) != 0 {
		t.Fatalf("outbox %v after the ack, want empty", ids)
	}
}

func TestXEP0198_4_OutboxOnlyWithSM(t *testing.T) {
	t.Parallel()
	srv := newSMServer(t)
	srv.noSM = true
	c, ch := smClient(t, testConfig(), srv)
	smConnect(t, c, srv)
	waitConnected(t, ch)
	if _, err := c.SendMessage(context.Background(), "bob@example.net", "hi", nil); err != nil {
		t.Fatal(err)
	}
	srv.until(t, "message")
	if ids := outboxIDs(t, c); len(ids) != 0 {
		t.Fatalf("outbox %v without SM, want empty", ids)
	}
}

func TestXEP0198_4_ResendAfterRestart(t *testing.T) {
	t.Parallel()
	cfg := testConfig()
	cfg.Store, cfg.StoreKey = NewMemStore(), make([]byte, 32)
	srv := newSMServer(t)
	c1, ch1 := smClient(t, cfg, srv)
	c1.retryDelay = func(int) time.Duration { return time.Hour }
	id := sendUnacked(t, c1, ch1, srv)
	srv.drop()
	for {
		if sc, ok := waitEvent(t, ch1).(StateChanged); ok && sc.State == StateDisconnected {
			break
		}
	}

	c1.Close()

	c2, ch2 := smClient(t, cfg, srv)
	defer c2.Close()
	if err := c2.Connect(context.Background()); err != nil {
		t.Fatal(err)
	}
	evs := waitConnected(t, ch2)
	if sc := evs[len(evs)-1].(StateChanged); sc.Resumed {
		t.Fatalf("got %+v, want a new session", sc)
	}
	els := srv.until(t, "message")
	if !hasElement(els, "enable") || hasElement(els, "resume") || attrOf(els[len(els)-1], "id") != id {
		t.Fatalf("elements %v, want <enable/>, no <resume/>, then the message %s", names(els), id)
	}
	srv.until(t, "r")
}

func TestXEP0198_5_FailedSendResumeSendsOnce(t *testing.T) {
	t.Parallel()
	srv := newSMServer(t)
	srv.lost = true
	c, ch := smClient(t, testConfig(), srv)
	smConnect(t, c, srv)
	waitConnected(t, ch)
	c.mu.Lock()
	sess := c.sess
	c.mu.Unlock()

	liveConnOf(sess).fail(errors.New("write fail for test"))
	id, err := c.SendMessage(context.Background(), "bob@example.net", "hi", nil)
	if err != nil || id == "" {
		t.Fatalf("SendMessage with a failed write: %q, %v; want the id and nil", id, err)
	}
	srv.drop()
	evs := waitConnected(t, ch)
	if sc := evs[len(evs)-1].(StateChanged); !sc.Resumed {
		t.Fatalf("got %+v, want Resumed", sc)
	}
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	n := 0
	els := srv.until(t, "/stream")
	for _, el := range els {
		if el.Name.Local == "message" && attrOf(el, "id") == id {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("elements %v: %d messages %s, want 1", names(els), n, id)
	}
}

func TestXEP0198_5_NoSMStreamDropsOldState(t *testing.T) {
	t.Parallel()
	srv := newSMServer(t)
	srv.lost = true
	c, ch := smClient(t, testConfig(), srv)
	id := sendUnacked(t, c, ch, srv)
	srv.mu.Lock()
	srv.noSM = true
	srv.mu.Unlock()
	srv.drop()
	waitConnected(t, ch)
	srv.until(t, "message")
	srv.mu.Lock()
	srv.noSM = false
	srv.mu.Unlock()
	srv.drop()
	waitConnected(t, ch)
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	els := srv.until(t, "/stream")
	if !hasElement(els, "enable") || hasElement(els, "resume") || hasElement(els, "message") {
		t.Fatalf("elements %v, want <enable/>, no <resume/> and no message %s", names(els), id)
	}
}

func TestXEP0198_4_SendErrorKeepsOutbox(t *testing.T) {
	t.Parallel()
	srv := newSMServer(t)
	c, ch := smClient(t, testConfig(), srv)
	smConnect(t, c, srv)
	waitConnected(t, ch)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	id, err := c.SendMessage(ctx, "bob@example.net", "hi", nil)
	if err != nil || id == "" {
		t.Fatalf("SendMessage with an ended ctx: %q, %v; want the id and nil", id, err)
	}
	srv.drop()
	evs := waitConnected(t, ch)
	if sc := evs[len(evs)-1].(StateChanged); !sc.Resumed {
		t.Fatalf("got %+v, want Resumed", sc)
	}
	els := srv.until(t, "message")
	if els[0].Name.Local != "resume" || attrOf(els[len(els)-1], "id") != id {
		t.Fatalf("elements %v, want <resume/>, then the message %s", names(els), id)
	}
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	if rest := srv.until(t, "/stream"); hasElement(rest, "message") {
		t.Fatalf("elements %v after the message, want no second message", names(rest))
	}
}

func TestXEP0198_4_ResendErrorKeepsDue(t *testing.T) {
	t.Parallel()
	srv := newSMServer(t)
	c, ch := smClient(t, testConfig(), srv)
	smConnect(t, c, srv)
	waitConnected(t, ch)
	c.mu.Lock()
	sess, due := c.sess, c.outboxDue
	c.mu.Unlock()
	if due {
		t.Fatal("outbox due after a session that sent it")
	}

	if _, err := c.outboxPut("m1", []byte("<message id='m1'/>")); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := c.outboxResend(ctx, sess); err == nil {
		t.Fatal("resend with an ended ctx: no error")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.outboxDue {
		t.Fatal("outbox not due after a failed resend")
	}
}

func TestXEP0198_4_OutboxStampsInSendOrder(t *testing.T) {
	t.Parallel()
	c, err := New(testConfig())
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	for i := range 20 {
		id := string(rune('z' - i))
		ids = append(ids, id)
		if _, err := c.outboxPut(id, []byte("<message/>")); err != nil {
			t.Fatal(err)
		}
	}
	var last uint64
	for i, id := range ids {
		v, err := c.store.get([]byte(outboxNS), []byte(id))
		if err != nil {
			t.Fatal(err)
		}
		stamp := binary.BigEndian.Uint64(v)
		if i > 0 && stamp <= last {
			t.Fatalf("put %d: stamp %d, want above %d", i, stamp, last)
		}
		last = stamp
	}
}

func TestXEP0198_4_ResendWithoutSM(t *testing.T) {
	t.Parallel()
	srv := newSMServer(t)
	c, ch := smClient(t, testConfig(), srv)
	id := sendUnacked(t, c, ch, srv)
	srv.mu.Lock()
	srv.noSM = true
	srv.mu.Unlock()
	srv.drop()
	waitConnected(t, ch)
	els := srv.until(t, "message")
	if last := els[len(els)-1]; attrOf(last, "id") != id || hasElement(els, "enable") {
		t.Fatalf("elements %v, want the message %s and no <enable/>", names(els), id)
	}
	if ids := outboxIDs(t, c); len(ids) != 0 {
		t.Fatalf("outbox %v after a send without SM, want empty", ids)
	}
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	if rest := srv.until(t, "/stream"); hasElement(rest, "r") || hasElement(rest, "message") {
		t.Fatalf("elements %v after the message, want no <r/> and no message", names(rest))
	}
}

func TestXEP0198_4_ResumeSendsOnce(t *testing.T) {
	t.Parallel()
	srv := newSMServer(t)
	srv.lost = true
	c, ch := smClient(t, testConfig(), srv)
	id := sendUnacked(t, c, ch, srv)
	srv.drop()
	evs := waitConnected(t, ch)
	if sc := evs[len(evs)-1].(StateChanged); !sc.Resumed {
		t.Fatalf("got %+v, want Resumed", sc)
	}
	els := srv.until(t, "message")
	if els[0].Name.Local != "resume" || attrOf(els[len(els)-1], "id") != id {
		t.Fatalf("elements %v, want <resume/>, then the message %s", names(els), id)
	}
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	if rest := srv.until(t, "/stream"); hasElement(rest, "message") {
		t.Fatalf("elements %v after the message, want no second message", names(rest))
	}
}

func TestXEP0198_4_CallerIDQueuedNotResent(t *testing.T) {
	t.Parallel()
	srv := newSMServer(t)
	srv.mu.Lock()
	srv.noAck = true
	srv.mu.Unlock()
	c, ch := smClient(t, testConfig(), srv)
	smConnect(t, c, srv)
	waitConnected(t, ch)
	const wantID = "caller-id-queued-1"
	id, err := c.SendMessage(context.Background(), "bob@example.net", "hi", &SendOptions{ID: wantID})
	if err != nil || id != wantID {
		t.Fatalf("first send: %v, id %q, want %q", err, id, wantID)
	}
	srv.until(t, "r")
	<-srv.msgs

	id2, err := c.SendMessage(context.Background(), "bob@example.net", "hi again", &SendOptions{ID: wantID})
	if err != nil || id2 != wantID {
		t.Fatalf("second chat send: %v, id %q, want %q", err, id2, wantID)
	}
	noElement(t, srv, "a second chat <message> of a queued id")

	id3, err := c.SendEncrypted(context.Background(), "bob@example.net", "hi enc", &SendOptions{ID: wantID})
	if err != nil || id3 != wantID {
		t.Fatalf("encrypted send: %v, id %q, want %q", err, id3, wantID)
	}
	noElement(t, srv, "a device fetch or <message> for an encrypted send of a queued id")

	if ids := outboxIDs(t, c); !slices.Equal(ids, []string{wantID}) {
		t.Fatalf("outbox %v, want [%s]", ids, wantID)
	}
}

func TestXEP0198_4_CallerIDConcurrentOnce(t *testing.T) {
	t.Parallel()
	srv := newSMServer(t)
	srv.mu.Lock()
	srv.noAck = true
	srv.mu.Unlock()
	c, ch := smClient(t, testConfig(), srv)
	smConnect(t, c, srv)
	waitConnected(t, ch)
	const rounds = 50
	var want []string
	for n := range rounds {
		id := fmt.Sprintf("caller-id-race-%02d", n)
		want = append(want, id)
		ids := make([]string, 2)
		errs := make([]error, 2)
		var wg sync.WaitGroup
		for i := range 2 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				ids[i], errs[i] = c.SendMessage(context.Background(), "bob@example.net", "hi", &SendOptions{ID: id})
			}()
		}
		wg.Wait()
		for i, err := range errs {
			if err != nil || ids[i] != id {
				t.Fatalf("round %d send %d: %v, id %q, want %q", n, i, err, ids[i], id)
			}
		}
		srv.until(t, "r")
		<-srv.msgs
		noElement(t, srv, "a second <message> of the same racing id")
	}
	if got := outboxIDs(t, c); !slices.Equal(got, want) {
		t.Fatalf("outbox %v, want %v", got, want)
	}
}
