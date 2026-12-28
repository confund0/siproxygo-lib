// SPDX-License-Identifier: AGPL-3.0-only

package dial_test

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/confund0/siproxygo-lib/internal/xmpp/dial"
	"github.com/confund0/siproxygo-lib/internal/xmpp/internal/dnstest"
	"github.com/confund0/siproxygo-lib/internal/xmpp/jid"
)

const srvName = "_xmpp-client._tcp.example.test."

var testJID = jid.MustParse("alice@example.test")

func loopback(names ...string) map[string]netip.Addr {
	m := make(map[string]netip.Addr)
	for _, n := range names {
		m[n] = netip.MustParseAddr("127.0.0.1")
	}
	return m
}

type recorder struct {
	mu    sync.Mutex
	addrs []string
	fn    func(ctx context.Context, address string) error
}

func (r *recorder) control(ctx context.Context, network, address string, c syscall.RawConn) error {
	r.mu.Lock()
	r.addrs = append(r.addrs, address)
	r.mu.Unlock()
	return r.fn(ctx, address)
}

func (r *recorder) seen() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.addrs)
}

func TestDial_SRVPriorityOrder(t *testing.T) {
	z := dnstest.Zone{
		SRV: map[string][]net.SRV{srvName: {
			{Target: "b.example.test.", Port: 5002, Priority: 20},
			{Target: "a.example.test.", Port: 5001, Priority: 10},
		}},
		A: loopback("a.example.test.", "b.example.test."),
	}
	errDead := errors.New("dead")
	rec := &recorder{fn: func(context.Context, string) error { return errDead }}
	d := dial.Dialer{NoTLS: true}
	d.Resolver = z.Resolver()
	d.ControlContext = rec.control

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := d.Dial(ctx, "tcp", testJID); err == nil {
		t.Fatal("Dial: want an error")
	}
	want := []string{"127.0.0.1:5001", "127.0.0.1:5002"}
	if got := rec.seen(); !slices.Equal(got, want) {
		t.Fatalf("dial order = %v, want %v", got, want)
	}
}

func TestDial_TimeoutPerCandidate(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	livePort := uint16(ln.Addr().(*net.TCPAddr).Port)

	z := dnstest.Zone{
		SRV: map[string][]net.SRV{srvName: {
			{Target: "dead.example.test.", Port: 5001, Priority: 10},
			{Target: "live.example.test.", Port: livePort, Priority: 20},
		}},
		A: loopback("dead.example.test.", "live.example.test."),
	}
	rec := &recorder{fn: func(ctx context.Context, address string) error {
		if address == "127.0.0.1:5001" {
			<-ctx.Done()
			return ctx.Err()
		}
		return nil
	}}
	d := dial.Dialer{NoTLS: true}
	d.Timeout = 200 * time.Millisecond
	d.Resolver = z.Resolver()
	d.ControlContext = rec.control

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, err := d.Dial(ctx, "tcp", testJID)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer c.Close()
	if got := c.RemoteAddr().String(); got != ln.Addr().String() {
		t.Fatalf("connected to %s, want %s", got, ln.Addr())
	}
}

func TestDial_JoinErrors(t *testing.T) {
	z := dnstest.Zone{
		SRV: map[string][]net.SRV{srvName: {
			{Target: "a.example.test.", Port: 5001, Priority: 10},
			{Target: "b.example.test.", Port: 5002, Priority: 20},
		}},
		A: loopback("a.example.test.", "b.example.test."),
	}
	errA := errors.New("candidate a failed")
	errB := errors.New("candidate b failed")
	rec := &recorder{fn: func(_ context.Context, address string) error {
		if address == "127.0.0.1:5001" {
			return errA
		}
		return errB
	}}
	d := dial.Dialer{NoTLS: true}
	d.Resolver = z.Resolver()
	d.ControlContext = rec.control

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, err := d.Dial(ctx, "tcp", testJID)
	if !errors.Is(err, errA) || !errors.Is(err, errB) {
		t.Fatalf("Dial error = %v, want both candidate errors", err)
	}
}

func TestRFC6120_3_2_1_RootTargetNoFallback(t *testing.T) {
	z := dnstest.Zone{
		SRV: map[string][]net.SRV{srvName: {{Target: "."}}},
		A:   loopback("example.test."),
	}
	rec := &recorder{fn: func(context.Context, string) error { return nil }}
	d := dial.Dialer{NoTLS: true}
	d.Resolver = z.Resolver()
	d.ControlContext = rec.control

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if c, err := d.Dial(ctx, "tcp", testJID); err == nil {
		c.Close()
		t.Fatal("Dial: want an error")
	}
	if got := rec.seen(); len(got) != 0 {
		t.Fatalf("dialed %v, want no dial", got)
	}
}
