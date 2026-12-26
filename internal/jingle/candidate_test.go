// SPDX-License-Identifier: AGPL-3.0-only

package jingle

import (
	"encoding/xml"
	"errors"
	"regexp"
	"strings"
	"testing"
)

func TestXEP0176_5_5_Candidate(t *testing.T) {
	for _, tc := range []struct {
		name string
		line string
		want Candidate
		err  bool
	}{
		{"host", "candidate:1 1 UDP 2130706431 192.168.1.100 54321 typ host generation 0",
			Candidate{Component: 1, Foundation: "1", IP: "192.168.1.100", Port: 54321, Priority: 2130706431, Protocol: "udp", Type: "host"}, false},
		{"srflx", "a=candidate:842163049 1 udp 1677729535 203.0.113.5 46154 typ srflx raddr 10.0.0.1 rport 46155 generation 2",
			Candidate{Component: 1, Foundation: "842163049", Generation: 2, IP: "203.0.113.5", Port: 46154, Priority: 1677729535,
				Protocol: "udp", RelAddr: "10.0.0.1", RelPort: 46155, Type: "srflx"}, false},
		{"no_generation", "candidate:2 2 udp 5 ::1 9 typ relay",
			Candidate{Component: 2, Foundation: "2", IP: "::1", Port: 9, Priority: 5, Protocol: "udp", Type: "relay"}, false},
		{"no_typ", "candidate:1 1 udp 5 1.2.3.4 9 generation 0", Candidate{}, true},
		{"short", "candidate:1 1 udp 5 1.2.3.4", Candidate{}, true},
		{"bad_port", "candidate:1 1 udp 5 1.2.3.4 70000 typ host", Candidate{}, true},
		{"bad_component", "candidate:1 x udp 5 1.2.3.4 9 typ host", Candidate{}, true},
		{"no_prefix", "1 1 udp 5 1.2.3.4 9 typ host", Candidate{}, true},
		{"odd_pairs", "candidate:1 1 udp 5 1.2.3.4 9 typ", Candidate{}, true},
	} {
		got, err := CandidateFromSDP(tc.line)
		if tc.err {
			if err == nil {
				t.Errorf("%s: no error", tc.name)
			}
			continue
		}
		if err != nil {
			t.Errorf("%s: %v", tc.name, err)
			continue
		}
		got.ID = ""
		if got != tc.want {
			t.Errorf("%s:\n got %+v\nwant %+v", tc.name, got, tc.want)
		}
	}

	sdp := simpleOffer + "a=candidate:2 1 udp 1677729535 203.0.113.5 46154 typ srflx raddr 10.0.0.1 rport 46155\n" +
		"a=candidate:3 1 udp 33562623 198.51.100.1 3478 typ relay raddr 203.0.113.5 rport 46154\n"
	if n := len(fromSDP(t, sdp, nil).Contents[0].Transport.Candidates); n != 3 {
		t.Errorf("%d candidates, want 3", n)
	}

	a, _ := CandidateFromSDP("candidate:1 1 udp 5 1.2.3.4 9 typ host")
	b, _ := CandidateFromSDP("candidate:1 1 udp 5 1.2.3.4 9 typ host")
	if re := regexp.MustCompile(`^c[0-9a-f]{16}$`); !re.MatchString(a.ID) || a.ID == b.ID {
		t.Errorf("IDs %q %q", a.ID, b.ID)
	}
}

func TestXEP0176_5_8_TrickleCandidate(t *testing.T) {

	line := "candidate:842163049 1 udp 1677729535 203.0.113.5 46154 typ srflx raddr 10.0.0.1 rport 46155 generation 0 ufrag EsAw network-cost 999"
	c, err := CandidateFromSDP(line)
	if err != nil {
		t.Fatal(err)
	}
	sdp, err := c.SDP()
	if err != nil {
		t.Fatal(err)
	}
	want := "candidate:842163049 1 udp 1677729535 203.0.113.5 46154 typ srflx raddr 10.0.0.1 rport 46155 generation 0"
	if sdp != want {
		t.Errorf("SDP()\n got %s\nwant %s", sdp, want)
	}
	back, err := CandidateFromSDP(sdp)
	if err != nil {
		t.Fatal(err)
	}

	back.ID, back.Ufrag = c.ID, c.Ufrag
	if back != c {
		t.Errorf("round trip %+v, want %+v", back, c)
	}

	if _, err := CandidateFromSDP("candidate:3 1 tcp 1518280447 192.168.1.100 9 typ host tcptype active"); !errors.Is(err, ErrNotUDP) {
		t.Errorf("TCP from SDP: %v, want ErrNotUDP", err)
	}
	c.Protocol = "tcp"
	if _, err := c.SDP(); !errors.Is(err, ErrNotUDP) {
		t.Errorf("TCP SDP(): %v, want ErrNotUDP", err)
	}
	c.Protocol, c.IP = "udp", "1.2.3.4\r\na=x"
	if _, err := c.SDP(); err == nil {
		t.Error("CR/LF in IP: no error")
	}
}

func TestCandidateFromSDP_Ufrag(t *testing.T) {
	c, err := CandidateFromSDP("candidate:1 1 udp 2130706431 192.0.2.1 5000 typ host generation 0 ufrag newu network-cost 10")
	if err != nil {
		t.Fatal(err)
	}
	if c.Ufrag != "newu" {
		t.Errorf("ufrag %q, want newu", c.Ufrag)
	}
	if out, err := xml.Marshal(c); err != nil || strings.Contains(string(out), "newu") {
		t.Errorf("XML %s %v, want no ufrag", out, err)
	}
}
