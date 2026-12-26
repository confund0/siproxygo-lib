// Copyright 2021 The Mellium Contributors.
// Use of this source code is governed by the BSD 2-clause
// license that can be found in the LICENSE file.

package disco_test

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"testing"

	"github.com/confund0/siproxygo-lib/internal/xmpp/disco"
	"github.com/confund0/siproxygo-lib/internal/xmpp/disco/items"
	"github.com/confund0/siproxygo-lib/internal/xmpp/internal/xmpptest"
	"github.com/confund0/siproxygo-lib/internal/xmpp/jid"
	"github.com/confund0/siproxygo-lib/internal/xmpp/stanza"
)

type walkCall struct {
	level int
	key   string
	err   error
}

func treeServer(tree, errs map[string]string) (*xmpptest.ClientServer, *discoServer) {
	return newDiscoServer(func(_ int, req discoReq) (string, string) {
		key := req.to + "|" + req.node
		if e, ok := errs[key]; ok {
			return "error", `<error type='cancel'><` + e + ` xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'/></error>`
		}
		return "result", itemsPage(tree[key], "")
	})
}

func walk(cs *xmpptest.ClientServer, fn func(items.Item) error) ([]walkCall, error) {
	var calls []walkCall
	err := disco.WalkItem(context.Background(), items.Item{JID: jid.MustParse("localhost")}, cs.Client,
		func(level int, item items.Item, err error) error {
			calls = append(calls, walkCall{level: level, key: item.JID.String() + "|" + item.Node, err: err})
			if fn != nil && err == nil {
				return fn(item)
			}
			return nil
		})
	return calls, err
}

func TestXEP0030_4_4_WalkItemMixed(t *testing.T) {
	cs, srv := treeServer(map[string]string{
		"localhost|":       `<item jid='a@localhost'/><item jid='svc@localhost' node='n1'/>`,
		"svc@localhost|n1": `<item jid='svc@localhost' node='n2'/>`,
	}, nil)
	defer cs.Close()
	calls, err := walk(cs, nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	want := []walkCall{
		{0, "localhost|", nil},
		{1, "a@localhost|", nil},
		{1, "svc@localhost|n1", nil},
		{2, "svc@localhost|n2", nil},
	}
	if !reflect.DeepEqual(calls, want) {
		t.Errorf("wrong calls:\nwant=%v\ngot= %v", want, calls)
	}
	wantReqs := []string{"localhost|", "a@localhost|", "svc@localhost|n1", "svc@localhost|n2"}
	if got := srv.keys(); !reflect.DeepEqual(got, wantReqs) {
		t.Errorf("wrong requests:\nwant=%v\ngot= %v", wantReqs, got)
	}
}

func TestWalkItemWrappedSkip(t *testing.T) {
	cs, srv := treeServer(map[string]string{
		"localhost|": `<item jid='a@localhost'/><item jid='b@localhost'/>`,
	}, nil)
	defer cs.Close()
	_, err := walk(cs, func(item items.Item) error {
		if item.JID.String() == "a@localhost" {
			return fmt.Errorf("x: %w", disco.ErrSkipItem)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("want nil error, got: %v", err)
	}
	want := []string{"localhost|", "b@localhost|"}
	if got := srv.keys(); !reflect.DeepEqual(got, want) {
		t.Errorf("wrong requests:\nwant=%v\ngot= %v", want, got)
	}
}

func TestWalkItemDuplicateSibling(t *testing.T) {
	cs, srv := treeServer(map[string]string{
		"localhost|":   `<item jid='a@localhost'/><item jid='a@localhost'/>`,
		"a@localhost|": `<item jid='b@localhost'/>`,
	}, nil)
	defer cs.Close()
	calls, err := walk(cs, nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	want := []string{"localhost|", "a@localhost|", "b@localhost|"}
	if got := srv.keys(); !reflect.DeepEqual(got, want) {
		t.Errorf("wrong requests:\nwant=%v\ngot= %v", want, got)
	}
	if !reflect.DeepEqual(calls[2], walkCall{2, "b@localhost|", nil}) {
		t.Errorf("b@localhost not visited: %v", calls)
	}
}

func TestWalkItemLoop(t *testing.T) {
	cs, srv := treeServer(map[string]string{
		"localhost|":   `<item jid='a@localhost'/>`,
		"a@localhost|": `<item jid='localhost'/>`,
	}, nil)
	defer cs.Close()
	if _, err := walk(cs, nil); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	want := []string{"localhost|", "a@localhost|"}
	if got := srv.keys(); !reflect.DeepEqual(got, want) {
		t.Errorf("wrong requests:\nwant=%v\ngot= %v", want, got)
	}
}

func TestWalkItemFetchError(t *testing.T) {
	cs, _ := treeServer(map[string]string{
		"localhost|": `<item jid='x@localhost'/><item jid='y@localhost'/>`,
	}, map[string]string{
		"x@localhost|": "feature-not-implemented",
		"y@localhost|": "item-not-found",
	})
	defer cs.Close()
	calls, err := walk(cs, nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(calls) != 4 {
		t.Fatalf("wrong calls: want 4, got %v", calls)
	}
	want := []string{"localhost|", "x@localhost|", "y@localhost|", "y@localhost|"}
	for i, c := range calls {
		if c.key != want[i] || c.level != min(i, 1) {
			t.Errorf("call %d: want %d %s, got %d %s", i, min(i, 1), want[i], c.level, c.key)
		}
		if i < 3 && c.err != nil {
			t.Errorf("call %d: want no error, got %v", i, c.err)
		}
	}
	if !errors.Is(calls[3].err, stanza.Error{Condition: stanza.ItemNotFound}) {
		t.Errorf("want item-not-found in last call, got %v", calls[3].err)
	}
}
