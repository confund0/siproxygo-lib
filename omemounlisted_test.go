// SPDX-License-Identifier: AGPL-3.0-only

package bisat

import (
	"errors"
	"testing"
)

func TestSec_OMEMO_UnlistedDevicesCapped(t *testing.T) {
	t.Parallel()
	n := newOMEMONet()
	cfg := testConfig()
	cfg.TrustNewKey = func(Device) Trust { return TrustTrusted }
	c, _, _ := netClient(t, n, cfg)
	const N = omemoMaxUnlisted + 4
	for i := 0; i < N; i++ {
		bob, _ := n.add(t, omemoBob, nil, uint32(1000+i))
		meet(t, bob, omemoV2, c.omemo)
		o := mustEncrypt(t, bob, c.omemo.bare)
		in := o.in()
		in.To = c.omemo.bare
		if _, err := c.omemo.decrypt(in); err != nil {
			t.Fatalf("decrypt %d: %v", i, err)
		}
	}
	devs, err := c.omemo.st.devices(omemoBob)
	if err != nil {
		t.Fatal(err)
	}
	noEntry := 0
	for _, d := range devs {
		if len(d.Versions) == 0 {
			noEntry++
		}
	}
	if noEntry != omemoMaxUnlisted {
		t.Fatalf("unlisted records = %d, want %d", noEntry, omemoMaxUnlisted)
	}
	seen, err := c.omemo.st.seen(omemoBob)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 4; i++ {
		id := uint32(1000 + i)
		if _, found := findDevice(devs, id); found {
			t.Fatalf("device %d still recorded", id)
		}
		if _, err := c.omemo.st.session(omemoV2, omemoBob, id); !errors.Is(err, ErrNotFound) {
			t.Fatalf("session(%d) = %v, want ErrNotFound", id, err)
		}
		if _, ok := seen[id]; ok {
			t.Fatalf("seen still holds evicted device %d", id)
		}
	}
	last := uint32(1000 + N - 1)
	if _, found := findDevice(devs, last); !found {
		t.Fatalf("device %d not recorded", last)
	}
	if _, err := c.omemo.st.session(omemoV2, omemoBob, last); err != nil {
		t.Fatalf("session(%d): %v", last, err)
	}
}

func TestSec_OMEMO_UnlistedCapKeepsListedAndPinned(t *testing.T) {
	t.Parallel()
	s, _ := testOMEMOStore(t, NewMemStore(), 1)
	mustApply(t, s, omemoV2, []uint32{1, 2}, []uint32{1, 2})
	if _, err := s.pin(omemoTestBare, 3, testCurveIK(t)); err != nil {
		t.Fatal(err)
	}
	for id := uint32(10); id <= 10+omemoMaxUnlisted; id++ {
		if _, _, err := s.setIK(omemoTestBare, id, testCurveIK(t)); err != nil {
			t.Fatal(err)
		}
	}
	devs, err := s.devices(omemoTestBare)
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []uint32{1, 2, 3} {
		if _, found := findDevice(devs, id); !found {
			t.Fatalf("device %d gone", id)
		}
	}
	if _, found := findDevice(devs, 10); found {
		t.Fatal("device 10 (oldest, no seen) still recorded")
	}
	unlisted := 0
	for _, d := range devs {
		if len(d.Versions) == 0 && d.Pin == nil {
			unlisted++
		}
	}
	if unlisted != omemoMaxUnlisted {
		t.Fatalf("unlisted records = %d, want %d", unlisted, omemoMaxUnlisted)
	}
}

func TestSec_OMEMO_RepliedCappedPerBare(t *testing.T) {
	t.Parallel()
	c, _ := handlerClient(t)
	c.mu.Lock()
	defer c.mu.Unlock()
	c.omemoReplied = map[string][]omemoAddr{}
	const bob = "bob@example.net"
	const carol = "carol@example.net"
	carolAddr := omemoAddr{omemoV2, carol, 1}
	c.noteReplied(carolAddr)

	var addrs []omemoAddr
	for i := uint32(0); i < omemoMaxReplied+1; i++ {
		a := omemoAddr{omemoV2, bob, 100 + i}
		addrs = append(addrs, a)
		c.noteReplied(a)
	}
	if c.replied(addrs[0]) {
		t.Fatalf("device %d still replied", addrs[0].id)
	}
	last := addrs[len(addrs)-1]
	if !c.replied(last) {
		t.Fatalf("device %d not replied", last.id)
	}
	if n := len(c.omemoReplied[bob]); n != omemoMaxReplied {
		t.Fatalf("bob holds %d replied marks, want %d", n, omemoMaxReplied)
	}
	if !c.replied(carolAddr) {
		t.Fatal("carol's device mark evicted")
	}
}
