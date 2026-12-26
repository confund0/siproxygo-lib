// SPDX-License-Identifier: AGPL-3.0-only

package jingle

import (
	"encoding/xml"
	"reflect"
	"strings"
	"testing"
)

const s5bInitiate260 = `<jingle xmlns='urn:xmpp:jingle:1'
        action='session-initiate'
        initiator='romeo@montague.lit/orchard'
        sid='a73sjjvkla37jfea'>
  <content creator='initiator' name='ex'>
    <description xmlns='urn:xmpp:example'/>
    <transport xmlns='urn:xmpp:jingle:transports:s5b:1'
               dstaddr='972b7bf47291ca609517f67f86b5081086052dad'
               mode='tcp'
               sid='vj3hs98y'>
      <candidate cid='hft54dqy'
                 host='192.168.4.1'
                 jid='romeo@montague.lit/orchard'
                 port='5086'
                 priority='8257636'
                 type='direct'/>
      <candidate cid='hutr46fe'
                 host='24.24.24.1'
                 jid='romeo@montague.lit/orchard'
                 port='5087'
                 priority='8258636'
                 type='direct'/>
      <candidate cid='xmdh4b7i'
                 host='123.456.7.8'
                 jid='streamer.shakespeare.lit'
                 port='7625'
                 priority='7878787'
                 type='proxy'/>
    </transport>
  </content>
</jingle>`

const s5bAccept260 = `<jingle xmlns='urn:xmpp:jingle:1'
        action='session-accept'
        responder='juliet@capulet.lit/balcony'
        sid='a73sjjvkla37jfea'>
  <content creator='initiator' name='ex'>
    <description xmlns='urn:xmpp:example'/>
    <transport xmlns='urn:xmpp:jingle:transports:s5b:1'
               dstaddr='1a12fb7bc625e55f3ed5b29a53dbe0e4aa7d80ba'
               sid='vj3hs98y'>
      <candidate cid='ht567dq'
                 host='192.169.1.10'
                 jid='juliet@capulet.lit/balcony'
                 port='6539'
                 priority='8257636'
                 type='direct'/>
      <candidate cid='grt654q2'
                 host='2001:638:708:30c9:219:d1ff:fea4:a17d'
                 jid='juliet@capulet.lit/balcony'
                 port='6539'
                 priority='8257606'
                 type='direct'/>
      <candidate cid='hr65dqyd'
                 host='134.102.201.180'
                 jid='juliet@capulet.lit/balcony'
                 port='16453'
                 priority='7929856'
                 type='assisted'/>
      <candidate cid='pzv14s74'
                 host='234.567.8.9'
                 jid='proxy.marlowe.lit'
                 port='7676'
                 priority='7788877'
                 type='proxy'/>
    </transport>
  </content>
</jingle>`

const s5bCandidateUsed260 = `<jingle xmlns='urn:xmpp:jingle:1'
        action='transport-info'
        initiator='romeo@montague.lit/orchard'
        sid='a73sjjvkla37jfea'>
  <content creator='initiator' name='ex'>
    <transport xmlns='urn:xmpp:jingle:transports:s5b:1'
               sid='vj3hs98y'>
      <candidate-used cid='hr65dqyd'/>
    </transport>
  </content>
</jingle>`

const s5bCandidateError260 = `<jingle xmlns='urn:xmpp:jingle:1'
        action='transport-info'
        initiator='romeo@montague.lit/orchard'
        sid='a73sjjvkla37jfea'>
  <content creator='initiator' name='ex'>
    <transport xmlns='urn:xmpp:jingle:transports:s5b:1'
               sid='vj3hs98y'>
      <candidate-error/>
    </transport>
  </content>
</jingle>`

const s5bActivated260 = `<jingle xmlns='urn:xmpp:jingle:1'
        action='transport-info'
        initiator='romeo@montague.lit/orchard'
        sid='a73sjjvkla37jfea'>
  <content creator='initiator' name='ex'>
    <transport xmlns='urn:xmpp:jingle:transports:s5b:1'
               sid='vj3hs98y'>
      <activated cid='xmdh4b7i'/>
    </transport>
  </content>
</jingle>`

const s5bProxyError260 = `<jingle xmlns='urn:xmpp:jingle:1'
        action='transport-info'
        initiator='romeo@montague.lit/orchard'
        sid='a73sjjvkla37jfea'>
  <content creator='initiator' name='ex'>
    <transport xmlns='urn:xmpp:jingle:transports:s5b:1'
               sid='vj3hs98y'>
      <proxy-error/>
    </transport>
  </content>
</jingle>`

func TestXEP0260_2_2_TransportExamples(t *testing.T) {
	t.Parallel()
	t.Run("session-initiate", func(t *testing.T) {
		t.Parallel()
		j := parseJingle(t, s5bInitiate260)
		tr := j.Contents[0].S5B
		if tr == nil {
			t.Fatal("S5B is nil")
		}
		if tr.SID != "vj3hs98y" || tr.DstAddr != "972b7bf47291ca609517f67f86b5081086052dad" || tr.Mode != "tcp" {
			t.Errorf("transport = %+v", tr)
		}
		if len(tr.Candidates) != 3 {
			t.Fatalf("%d candidates", len(tr.Candidates))
		}
		want := S5BCandidate{CID: "xmdh4b7i", Host: "123.456.7.8", JID: "streamer.shakespeare.lit",
			Port: "7625", Priority: "7878787", Type: "proxy"}
		if tr.Candidates[2] != want {
			t.Errorf("candidate[2] = %+v, want %+v", tr.Candidates[2], want)
		}
	})
	t.Run("session-accept", func(t *testing.T) {
		t.Parallel()
		j := parseJingle(t, s5bAccept260)
		tr := j.Contents[0].S5B
		if tr == nil {
			t.Fatal("S5B is nil")
		}
		if tr.Mode != "" {
			t.Errorf("mode = %q, want empty (not sent by the responder)", tr.Mode)
		}
		if tr.DstAddr != "1a12fb7bc625e55f3ed5b29a53dbe0e4aa7d80ba" {
			t.Errorf("dstaddr = %q", tr.DstAddr)
		}
		if len(tr.Candidates) != 4 {
			t.Fatalf("%d candidates", len(tr.Candidates))
		}
	})
	t.Run("candidate-used", func(t *testing.T) {
		t.Parallel()
		j := parseJingle(t, s5bCandidateUsed260)
		tr := j.Contents[0].S5B
		if tr == nil || tr.CandidateUsed == nil || tr.CandidateUsed.CID != "hr65dqyd" {
			t.Fatalf("transport = %+v", tr)
		}
	})
	t.Run("candidate-error", func(t *testing.T) {
		t.Parallel()
		j := parseJingle(t, s5bCandidateError260)
		tr := j.Contents[0].S5B
		if tr == nil || tr.CandidateError == nil {
			t.Fatalf("transport = %+v", tr)
		}
	})
	t.Run("activated", func(t *testing.T) {
		t.Parallel()
		j := parseJingle(t, s5bActivated260)
		tr := j.Contents[0].S5B
		if tr == nil || tr.Activated == nil || tr.Activated.CID != "xmdh4b7i" {
			t.Fatalf("transport = %+v", tr)
		}
	})
	t.Run("proxy-error", func(t *testing.T) {
		t.Parallel()
		j := parseJingle(t, s5bProxyError260)
		tr := j.Contents[0].S5B
		if tr == nil || tr.ProxyError == nil {
			t.Fatalf("transport = %+v", tr)
		}
	})
	t.Run("marshal_candidates", func(t *testing.T) {
		t.Parallel()
		out, err := xml.Marshal(&S5BTransport{SID: "vj3hs98y"})
		if err != nil {
			t.Fatal(err)
		}
		s := string(out)
		if strings.Contains(s, "mode=") || strings.Contains(s, "dstaddr=") {
			t.Errorf("marshal = %s, want no mode or dstaddr attribute", s)
		}
		var back S5BTransport
		if err := xml.Unmarshal(out, &back); err != nil {
			t.Fatal(err)
		}
		back.XMLName = xml.Name{}
		want := S5BTransport{SID: "vj3hs98y"}
		if !reflect.DeepEqual(back, want) {
			t.Errorf("round trip = %+v, want %+v", back, want)
		}
	})
	t.Run("marshal_candidate_used", func(t *testing.T) {
		t.Parallel()
		out, err := xml.Marshal(&S5BTransport{SID: "vj3hs98y", CandidateUsed: &S5BCID{CID: "hr65dqyd"}})
		if err != nil {
			t.Fatal(err)
		}
		s := string(out)
		if strings.Contains(s, "mode=") || strings.Contains(s, "dstaddr=") {
			t.Errorf("marshal = %s, want no mode or dstaddr attribute", s)
		}
		if !strings.Contains(s, "candidate-used") {
			t.Errorf("marshal = %s, want a candidate-used element", s)
		}
	})
	t.Run("marshal_candidate_error", func(t *testing.T) {
		t.Parallel()
		out, err := xml.Marshal(&S5BTransport{SID: "vj3hs98y", CandidateError: &struct{}{}})
		if err != nil {
			t.Fatal(err)
		}
		s := string(out)
		if strings.Contains(s, "mode=") || strings.Contains(s, "dstaddr=") {
			t.Errorf("marshal = %s, want no mode or dstaddr attribute", s)
		}
		if !strings.Contains(s, "candidate-error") {
			t.Errorf("marshal = %s, want a candidate-error element", s)
		}
	})
}

func TestXEP0260_2_2_Peers(t *testing.T) {
	t.Parallel()
	base := S5BCandidate{CID: "c1", Host: "192.168.1.1", JID: "romeo@montague.lit/orchard", Port: "5086", Priority: "100"}
	cases := []struct {
		name string
		cand []S5BCandidate
		max  int
		want []S5BPeer
	}{
		{"direct", []S5BCandidate{base}, 10,
			[]S5BPeer{{CID: "c1", Addr: "192.168.1.1:5086", Priority: 100}}},
		{"empty_cid", []S5BCandidate{withField(base, func(c *S5BCandidate) { c.CID = "" })}, 10, nil},
		{"duplicate_cid", []S5BCandidate{base, withField(base, func(c *S5BCandidate) { c.Host = "192.168.1.2" })}, 10,
			[]S5BPeer{{CID: "c1", Addr: "192.168.1.1:5086", Priority: 100}}},
		{"empty_host", []S5BCandidate{withField(base, func(c *S5BCandidate) { c.Host = "" })}, 10, nil},
		{"host_too_long", []S5BCandidate{withField(base, func(c *S5BCandidate) { c.Host = strings.Repeat("a", 256) })}, 10, nil},
		{"bad_jid", []S5BCandidate{withField(base, func(c *S5BCandidate) { c.JID = "not a jid" })}, 10, nil},
		{"port_absent_default_1080", []S5BCandidate{withField(base, func(c *S5BCandidate) { c.Port = "" })}, 10,
			[]S5BPeer{{CID: "c1", Addr: "192.168.1.1:1080", Priority: 100}}},
		{"port_zero", []S5BCandidate{withField(base, func(c *S5BCandidate) { c.Port = "0" })}, 10, nil},
		{"port_too_big", []S5BCandidate{withField(base, func(c *S5BCandidate) { c.Port = "65536" })}, 10, nil},
		{"port_not_decimal", []S5BCandidate{withField(base, func(c *S5BCandidate) { c.Port = "abc" })}, 10, nil},
		{"ipv6_host_bracketed", []S5BCandidate{withField(base, func(c *S5BCandidate) { c.Host = "2001:638:708:30c9::1" })}, 10,
			[]S5BPeer{{CID: "c1", Addr: "[2001:638:708:30c9::1]:5086", Priority: 100}}},
		{"priority_zero", []S5BCandidate{withField(base, func(c *S5BCandidate) { c.Priority = "0" })}, 10, nil},
		{"priority_not_decimal", []S5BCandidate{withField(base, func(c *S5BCandidate) { c.Priority = "x" })}, 10, nil},
		{"priority_too_big", []S5BCandidate{withField(base, func(c *S5BCandidate) { c.Priority = "4294967296" })}, 10, nil},
		{"type_assisted", []S5BCandidate{withField(base, func(c *S5BCandidate) { c.Type = "assisted" })}, 10,
			[]S5BPeer{{CID: "c1", Addr: "192.168.1.1:5086", Priority: 100}}},
		{"type_tunnel", []S5BCandidate{withField(base, func(c *S5BCandidate) { c.Type = "tunnel" })}, 10,
			[]S5BPeer{{CID: "c1", Addr: "192.168.1.1:5086", Priority: 100}}},
		{"type_proxy", []S5BCandidate{withField(base, func(c *S5BCandidate) { c.Type = "proxy" })}, 10,
			[]S5BPeer{{CID: "c1", Addr: "192.168.1.1:5086", Priority: 100, Proxy: true}}},
		{"type_unknown", []S5BCandidate{withField(base, func(c *S5BCandidate) { c.Type = "other" })}, 10, nil},
		{"priority_order", []S5BCandidate{
			withField(base, func(c *S5BCandidate) { c.CID = "low"; c.Priority = "1" }),
			withField(base, func(c *S5BCandidate) { c.CID = "high"; c.Priority = "9999" }),
		}, 10, []S5BPeer{
			{CID: "high", Addr: "192.168.1.1:5086", Priority: 9999},
			{CID: "low", Addr: "192.168.1.1:5086", Priority: 1},
		}},
		{"offer_order_on_tie", []S5BCandidate{
			withField(base, func(c *S5BCandidate) { c.CID = "first" }),
			withField(base, func(c *S5BCandidate) { c.CID = "second" }),
		}, 10, []S5BPeer{
			{CID: "first", Addr: "192.168.1.1:5086", Priority: 100},
			{CID: "second", Addr: "192.168.1.1:5086", Priority: 100},
		}},
		{"max_cut", []S5BCandidate{
			withField(base, func(c *S5BCandidate) { c.CID = "a" }),
			withField(base, func(c *S5BCandidate) { c.CID = "b" }),
			withField(base, func(c *S5BCandidate) { c.CID = "c" }),
		}, 2, []S5BPeer{
			{CID: "a", Addr: "192.168.1.1:5086", Priority: 100},
			{CID: "b", Addr: "192.168.1.1:5086", Priority: 100},
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			tr := &S5BTransport{Candidates: tc.cand}
			got := tr.Peers(tc.max)
			if len(got) == 0 && len(tc.want) == 0 {
				return
			}
			if !reflect.DeepEqual(got, tc.want) {
				t.Errorf("Peers() = %+v, want %+v", got, tc.want)
			}
		})
	}
}

func withField(c S5BCandidate, f func(*S5BCandidate)) S5BCandidate {
	f(&c)
	return c
}
