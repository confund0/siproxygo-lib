// SPDX-License-Identifier: AGPL-3.0-only

package jingle

import (
	"strings"
	"testing"
)

func TestXEP0167_6_SDPRoundTrip(t *testing.T) {
	t.Run("sdp_to_jingle_offer_basic", func(t *testing.T) {
		j := fromSDP(t, simpleOffer, nil)
		if len(j.Contents) != 1 || j.Contents[0].Name != "0" {
			t.Fatalf("contents %+v", j.Contents)
		}
		d := desc0(t, j)
		if d.Media != "audio" || len(d.PayloadTypes) != 1 {
			t.Fatalf("description %+v", d)
		}
		if pt := d.PayloadTypes[0]; pt.ID != 111 || pt.Name != "opus" || pt.Clockrate != 48000 || pt.Channels != 2 {
			t.Errorf("payload type %+v", pt)
		}
		tr := j.Contents[0].Transport
		if tr == nil || tr.Ufrag != "abcd" || tr.Pwd != "1234567890abcdefghij" {
			t.Fatalf("transport %+v", tr)
		}
		if fp := tr.Fingerprint; fp == nil || fp.Hash != "sha-256" || fp.Setup != "actpass" || fp.Value != fingerprintA {
			t.Errorf("fingerprint %+v", fp)
		}
		if len(tr.Candidates) != 1 {
			t.Fatalf("%d candidates, want 1", len(tr.Candidates))
		}
		c := tr.Candidates[0]
		if c.Component != 1 || c.Foundation != "1" || c.Generation != 0 || c.IP != "192.168.1.100" ||
			c.Port != 54321 || c.Priority != 2130706431 || c.Protocol != "udp" || c.Type != "host" {
			t.Errorf("candidate %+v", c)
		}
	})
	t.Run("sdp_to_jingle_has_bundle", func(t *testing.T) {
		g := fromSDP(t, simpleOffer, nil).Group
		if g == nil || g.Semantics != "BUNDLE" || len(g.Contents) != 1 || g.Contents[0].Name != "0" {
			t.Errorf("group %+v", g)
		}
	})
	t.Run("jingle_to_sdp_offer_basic", func(t *testing.T) {
		j := peerAudio("actpass", true)
		j.Contents[0].Transport.Pwd = "test-password-1234567890"
		j.Contents[0].Transport.Candidates = []Candidate{{Component: 1, Foundation: "1", ID: "candidate-1",
			IP: "192.168.1.100", Port: 54321, Priority: 2130706431, Protocol: "udp", Type: "host"}}
		sdp := toSDP(t, j, true)
		if !strings.HasPrefix(sdp, "v=0\r\no=- 0 0 IN IP4 0.0.0.0\r\ns=-\r\nt=0 0\r\n") || !strings.HasSuffix(sdp, "\r\n") {
			t.Errorf("header or end:\n%s", sdp)
		}
		wantLines(t, sdp, "a=msid-semantic: WMS *", "m=audio 9 UDP/TLS/RTP/SAVPF 111", "c=IN IP4 0.0.0.0",
			"a=rtcp:9 IN IP4 0.0.0.0", "a=rtpmap:111 opus/48000/2", "a=ice-ufrag:test-ufrag",
			"a=ice-pwd:test-password-1234567890", "a=ice-options:trickle",
			"a=candidate:1 1 udp 2130706431 192.168.1.100 54321 typ host generation 0",
			"a=fingerprint:sha-256 "+fingerprintA, "a=setup:actpass", "a=mid:0", "a=sendrecv", "a=rtcp-mux")
	})
	t.Run("sdp_to_jingle_to_sdp_round_trip", func(t *testing.T) {
		sdp := toSDP(t, fromSDP(t, simpleOffer, nil), true)
		wantLines(t, sdp, "a=group:BUNDLE 0", "a=ice-ufrag:abcd", "a=ice-pwd:1234567890abcdefghij",
			"a=rtpmap:111 opus/48000/2", "a=fmtp:111 minptime=10;useinbandfec=1", "a=rtcp-mux",
			"a=candidate:1 1 udp 2130706431 192.168.1.100 54321 typ host generation 0")
	})
	t.Run("sdp_to_jingle_empty_sdp", func(t *testing.T) {
		for _, s := range []string{"", " \r\n\n"} {
			if _, err := FromSDP(nil, s, nil); err == nil {
				t.Errorf("FromSDP(%q): no error", s)
			}
		}
	})
	t.Run("jingle_to_sdp_no_content", func(t *testing.T) {
		if _, err := ToSDP(nil, &Jingle{Action: "session-initiate"}, true); err == nil {
			t.Error("no error")
		}
	})
}

func TestXEP0167_6_NoLineInjection(t *testing.T) {
	for name, edit := range map[string]func(*Jingle){
		"content_name": func(j *Jingle) { j.Contents[0].Name = "0\r\na=x" },
		"media":        func(j *Jingle) { j.Contents[0].Description.Media = "audio x" },
		"ufrag":        func(j *Jingle) { j.Contents[0].Transport.Ufrag = "a b" },
		"pwd":          func(j *Jingle) { j.Contents[0].Transport.Pwd = "a\nb" },
		"hash":         func(j *Jingle) { j.Contents[0].Transport.Fingerprint.Hash = "sha 256" },
		"fingerprint":  func(j *Jingle) { j.Contents[0].Transport.Fingerprint.Value = "AA BB" },
		"setup":        func(j *Jingle) { j.Contents[0].Transport.Fingerprint.Setup = "act\tpass" },
		"pt_name":      func(j *Jingle) { j.Contents[0].Description.PayloadTypes[0].Name = "op us" },
		"param_name":   func(j *Jingle) { j.Contents[0].Description.PayloadTypes[0].Parameters = []Parameter{{"a b", "1"}} },
		"param_value":  func(j *Jingle) { j.Contents[0].Description.PayloadTypes[0].Parameters = []Parameter{{"a", "1\n"}} },
		"bandwidth":    func(j *Jingle) { j.Contents[0].Description.Bandwidth = &Bandwidth{Type: "AS", Value: "1 2"} },
		"feedback": func(j *Jingle) {
			j.Contents[0].Description.Feedback = []RTCPFeedback{{Type: "nack", Subtype: "p li"}}
		},
		"hdrext_uri":      func(j *Jingle) { j.Contents[0].Description.HdrExts = []HdrExt{{ID: 1, URI: "urn:x y"}} },
		"group_semantics": func(j *Jingle) { j.Group = &Group{Semantics: "BUN DLE", Contents: []GroupContent{{Name: "0"}}} },
		"group_name":      func(j *Jingle) { j.Group = &Group{Semantics: "BUNDLE", Contents: []GroupContent{{Name: "0 1"}}} },
		"ssrc_group":      func(j *Jingle) { j.Contents[0].Description.SourceGroups = []SourceGroup{{Semantics: "F ID"}} },
		"source_name": func(j *Jingle) {
			j.Contents[0].Description.Sources = []Source{{SSRC: 1, Parameters: []SourceParameter{{Name: "c name", Value: "x"}}}}
		},
		"source_value": func(j *Jingle) {
			j.Contents[0].Description.Sources = []Source{{SSRC: 1, Parameters: []SourceParameter{{Name: "cname", Value: "x\r\na=y"}}}}
		},
		"candidate_ip": func(j *Jingle) {
			j.Contents[0].Transport.Candidates = []Candidate{{Component: 1, Foundation: "1", IP: "1.2.3.4 x", Port: 1, Protocol: "udp", Type: "host"}}
		},
		"candidate_type": func(j *Jingle) {
			j.Contents[0].Transport.Candidates = []Candidate{{Component: 1, Foundation: "1", IP: "1.2.3.4", Port: 1, Protocol: "udp", Type: "host\n"}}
		},
	} {
		j := peerAudio("actpass", true)
		edit(j)
		if sdp, err := ToSDP(nil, j, true); err == nil {
			t.Errorf("%s: no error, SDP:\n%s", name, sdp)
		}
	}

	j := withSources(peerAudio("actpass", true), Source{SSRC: 1, Parameters: []SourceParameter{{Name: "msid", Value: "- track"}}})
	wantLines(t, toSDP(t, j, true), "a=ssrc:1 msid:- track")
}

func TestXEP0167_3_Components(t *testing.T) {
	sdp := simpleOffer + "a=candidate:1 2 UDP 2130706430 192.168.1.100 54322 typ host\n" +
		"a=candidate:3 1 TCP 1518280447 192.168.1.100 9 typ host tcptype active\n"
	tr := fromSDP(t, sdp, nil).Contents[0].Transport
	if len(tr.Candidates) != 2 || tr.Candidates[0].Component != 1 || tr.Candidates[1].Component != 2 {
		t.Fatalf("candidates %+v, want components 1 and 2, no TCP", tr.Candidates)
	}
	for _, c := range tr.Candidates {
		if c.Protocol != "udp" {
			t.Errorf("candidate protocol %q, want udp", c.Protocol)
		}
	}
	tr.Candidates = append(tr.Candidates, Candidate{Component: 1, Foundation: "3", IP: "192.168.1.100", Port: 9,
		Priority: 1518280447, Protocol: "tcp", Type: "host"})
	j := peerAudio("actpass", true)
	j.Contents[0].Transport = tr
	out := toSDP(t, j, true)
	wantLines(t, out, "a=candidate:1 1 udp 2130706431 192.168.1.100 54321 typ host generation 0",
		"a=candidate:1 2 udp 2130706430 192.168.1.100 54322 typ host generation 0")
	if strings.Contains(out, " tcp ") {
		t.Errorf("TCP candidate in SDP:\n%s", out)
	}
}

func TestToSDPAs_ResponderOffer(t *testing.T) {
	for _, tc := range []struct {
		senders Senders
		want    string
	}{
		{SendersResponder, "a=sendonly"},
		{SendersInitiator, "a=recvonly"},
		{SendersNone, "a=inactive"},
		{SendersBoth, "a=sendrecv"},
	} {
		j := &Jingle{Contents: []Content{{Creator: "initiator", Name: "0", Senders: tc.senders,
			Description: &RTPDescription{Media: "audio", PayloadTypes: []PayloadType{{ID: 111, Name: "opus", Clockrate: 48000}}},
			Transport:   &ICEUDPTransport{Ufrag: "abcd", Pwd: "1234567890abcdefghij"}}}}
		sdp, err := ToSDPAs(nil, j, true, SendersResponder)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(sdp, tc.want+"\r\n") {
			t.Errorf("senders %s: %q, want %s", tc.senders, sdp, tc.want)
		}
	}
}
