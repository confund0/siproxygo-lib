// SPDX-License-Identifier: AGPL-3.0-only

package discover_test

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/confund0/siproxygo-lib/internal/xmpp/internal/discover"
	"github.com/confund0/siproxygo-lib/internal/xmpp/internal/dnstest"
	"github.com/confund0/siproxygo-lib/internal/xmpp/jid"
)

const srvName = "_xmpp-client._tcp.example.test."

var testJID = jid.MustParse("alice@example.test")

func lookup(t *testing.T, z dnstest.Zone) ([]*net.SRV, bool, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return discover.LookupService(ctx, z.Resolver(), "xmpp-client", testJID)
}

func TestLookupService_SRV(t *testing.T) {
	z := dnstest.Zone{SRV: map[string][]net.SRV{srvName: {
		{Target: "b.example.test.", Port: 5223, Priority: 20},
		{Target: "a.example.test.", Port: 5222, Priority: 10},
	}}}
	addrs, notPresent, err := lookup(t, z)
	if err != nil || notPresent {
		t.Fatalf("LookupService: notPresent=%v err=%v", notPresent, err)
	}
	if len(addrs) != 2 {
		t.Fatalf("got %d records, want 2", len(addrs))
	}
	if addrs[0].Target != "a.example.test." || addrs[0].Port != 5222 ||
		addrs[1].Target != "b.example.test." || addrs[1].Port != 5223 {
		t.Fatalf("records = %+v, %+v; want a.example.test.:5222 then b.example.test.:5223", *addrs[0], *addrs[1])
	}
}

func TestLookupService_NotFound(t *testing.T) {
	addrs, notPresent, err := lookup(t, dnstest.Zone{})
	if err != nil || notPresent || len(addrs) != 0 {
		t.Fatalf("LookupService = %v, %v, %v; want no records, false, nil", addrs, notPresent, err)
	}
}

func TestRFC6120_3_2_1_RootTarget(t *testing.T) {
	z := dnstest.Zone{SRV: map[string][]net.SRV{srvName: {{Target: "."}}}}
	addrs, notPresent, err := lookup(t, z)
	if err != nil || !notPresent || len(addrs) != 0 {
		t.Fatalf("LookupService = %v, %v, %v; want no records, true, nil", addrs, notPresent, err)
	}
}
