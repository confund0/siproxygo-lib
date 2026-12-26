// SPDX-License-Identifier: AGPL-3.0-only

package jingle

import (
	"encoding/xml"
	"reflect"
	"strings"
	"testing"
)

func section(media, fmts string, extra ...string) string {
	s := "v=0\no=- 1 0 IN IP4 0.0.0.0\ns=-\nt=0 0\nm=" + media + " 9 UDP/TLS/RTP/SAVPF " + fmts +
		"\nc=IN IP4 0.0.0.0\na=ice-ufrag:abcd\na=ice-pwd:1234567890abcdefghij\na=mid:0\n"
	for _, l := range extra {
		s += l + "\n"
	}
	return s
}

func desc0(t *testing.T, j *Jingle) *RTPDescription {
	t.Helper()
	if len(j.Contents) == 0 || j.Contents[0].Description == nil {
		t.Fatalf("no description in %+v", j)
	}
	return j.Contents[0].Description
}

func marshal(t *testing.T, v any) string {
	t.Helper()
	out, err := xml.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(out)
}

func withSources(j *Jingle, src ...Source) *Jingle {
	j.Contents[0].Description.Sources = src
	return j
}

func TestXEP0167_4_RTCPMux(t *testing.T) {
	t.Run("sdp_to_jingle_has_rtcp_mux", func(t *testing.T) {
		if desc0(t, fromSDP(t, simpleOffer, nil)).RTCPMux == nil {
			t.Error("no rtcp-mux")
		}
	})
	for _, tc := range []struct {
		name             string
		offerMux, sdpMux bool
		wantMux          bool
	}{
		{"rtcp_mux_answer_both_have_it", true, true, true},
		{"rtcp_mux_answer_offer_has_answer_doesnt", true, false, false},
		{"rtcp_mux_answer_offer_doesnt_answer_has", false, true, false},
		{"rtcp_mux_answer_neither_has_it", false, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sdp := answerHead + answerTail
			if tc.sdpMux {
				sdp = answerHead + "a=rtcp-mux\n" + answerTail
			}
			got := desc0(t, fromSDP(t, sdp, peerAudio("actpass", tc.offerMux))).RTCPMux != nil
			if got != tc.wantMux {
				t.Errorf("rtcp-mux %v, want %v", got, tc.wantMux)
			}
		})
	}
	for _, tc := range []struct {
		name       string
		offer, mux bool
	}{
		{"jingle_answer_to_sdp_with_rtcp_mux", false, true},
		{"jingle_answer_to_sdp_without_rtcp_mux", false, false},
		{"jingle_offer_to_sdp_with_rtcp_mux", true, true},
		{"jingle_offer_to_sdp_without_rtcp_mux", true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sdp := toSDP(t, peerAudio("actpass", tc.mux), tc.offer)
			if hasLine(sdp, "a=rtcp-mux") != tc.mux {
				t.Errorf("a=rtcp-mux present %v, want %v:\n%s", !tc.mux, tc.mux, sdp)
			}
		})
	}
	t.Run("bundle_implies_rtcp_mux", func(t *testing.T) {
		j := peerAudio("actpass", false)
		j.Group = &Group{Semantics: "BUNDLE", Contents: []GroupContent{{Name: "0"}}}
		wantLines(t, toSDP(t, j, true), "a=group:BUNDLE 0", "a=rtcp-mux")
	})
}

func TestXEP0339_2_Sources(t *testing.T) {
	cname := func(ssrc uint32, v string) Source {
		return Source{SSRC: ssrc, Parameters: []SourceParameter{{Name: "cname", Value: v}}}
	}
	check := func(t *testing.T, got []Source, want ...Source) {
		t.Helper()
		if !reflect.DeepEqual(got, want) {
			t.Errorf("sources %+v, want %+v", got, want)
		}
	}
	t.Run("sdp_to_jingle_with_ssrc_offer", func(t *testing.T) {
		check(t, desc0(t, fromSDP(t, ssrcOffer, nil)).Sources, cname(2485877649, "pion-audio"))
	})
	t.Run("sdp_to_jingle_with_ssrc_answer_filtered", func(t *testing.T) {
		offer := withSources(peerAudio("actpass", false), Source{SSRC: 1, Parameters: []SourceParameter{
			{Name: "cname", Value: "x"}, {Name: "msid", Value: "s t"}}})
		check(t, desc0(t, fromSDP(t, ssrcAnswer, offer)).Sources, cname(3876543210, "pion-audio-resp"))
	})
	t.Run("sdp_to_jingle_with_ssrc_answer_no_offer_ssrc", func(t *testing.T) {
		check(t, desc0(t, fromSDP(t, ssrcAnswer, peerAudio("actpass", false))).Sources)
	})
	bymedia := func(t *testing.T, j *Jingle) {
		t.Helper()
		for _, c := range j.Contents {
			want := cname(1111111111, sourcesCNAME)
			if c.Description.Media == "video" {
				want = cname(2222222222, sourcesCNAME)
			}
			check(t, c.Description.Sources, want)
		}
	}
	t.Run("offer_has_sources_with_cname_only", func(t *testing.T) {
		bymedia(t, fromSDP(t, sourcesOffer, nil))
	})
	t.Run("answer_to_conversations_has_sources_with_cname_only", func(t *testing.T) {
		bymedia(t, fromSDP(t, sourcesAnswer, parseJingle(t, conversationsOffer)))
	})
	t.Run("value_less_param", func(t *testing.T) {
		offer := withSources(peerAudio("actpass", false), Source{SSRC: 1, Parameters: []SourceParameter{
			{Name: "cname", Value: "x"}, {Name: "foo"}}})
		sdp := answerHead + answerTail + "a=ssrc:7 cname:c\na=ssrc:7 foo\n"
		got := desc0(t, fromSDP(t, sdp, offer)).Sources
		check(t, got, Source{SSRC: 7, Parameters: []SourceParameter{{Name: "cname", Value: "c"}, {Name: "foo"}}})
		out := marshal(t, got[0])
		if !strings.Contains(out, `name="foo"></parameter>`) {
			t.Errorf("value attribute written: %s", out)
		}
	})
	t.Run("ssrc_group", func(t *testing.T) {
		sdp := section("video", "96", "a=rtpmap:96 VP8/90000", "a=ssrc-group:FID 1 2", "a=ssrc-group:FID 1 3",
			"a=ssrc:1 cname:c", "a=ssrc:2 cname:c")
		d := desc0(t, fromSDP(t, sdp, nil))
		want := []SourceGroup{{Semantics: "FID", Sources: []SourceRef{{SSRC: 1}, {SSRC: 2}}}}
		if !reflect.DeepEqual(d.SourceGroups, want) {
			t.Errorf("groups %+v, want %+v", d.SourceGroups, want)
		}
	})
	t.Run("to_sdp_ssrc_lines", func(t *testing.T) {
		j := withSources(peerAudio("actpass", true), Source{SSRC: 1, Parameters: []SourceParameter{
			{Name: "cname", Value: "c"}, {Name: "msid", Value: "- audio-track"}, {Name: "foo"}}})
		j.Contents[0].Description.SourceGroups = []SourceGroup{{Semantics: "FID", Sources: []SourceRef{{SSRC: 1}, {SSRC: 2}}}}
		wantLines(t, toSDP(t, j, true), "a=ssrc:1 cname:c", "a=ssrc:1 msid:- audio-track", "a=ssrc:1 foo",
			"a=ssrc-group:FID 1 2")
	})
}

func TestXEP0166_7_2_8_AcceptContents(t *testing.T) {
	j := fromSDP(t, sourcesAnswer, parseJingle(t, conversationsOffer))
	if len(j.Contents) != 2 {
		t.Fatalf("%d contents, want 2", len(j.Contents))
	}
	for _, c := range j.Contents {
		if c.Description == nil || c.Transport == nil {
			t.Errorf("content %q: description %v, transport %v", c.Name, c.Description, c.Transport)
		}
	}
	for name, drop := range map[string]func(*Content){
		"no_description": func(c *Content) { c.Description = nil },
		"no_transport":   func(c *Content) { c.Transport = nil },
	} {
		p := peerAudio("active", true)
		drop(&p.Contents[0])
		if _, err := ToSDP(nil, p, false); err == nil {
			t.Errorf("%s: ToSDP gave no error", name)
		}
	}
}

func TestXEP0166_7_2_10_DispositionDefault(t *testing.T) {

	if out := marshal(t, fromSDP(t, sourcesOffer, nil)); strings.Contains(out, "disposition") {
		t.Errorf("disposition written: %s", out)
	}
}

func TestXEP0166_7_3_Creator(t *testing.T) {
	for name, j := range map[string]*Jingle{
		"offer":  fromSDP(t, sourcesOffer, nil),
		"answer": fromSDP(t, sourcesAnswer, parseJingle(t, conversationsOffer)),
	} {
		for _, c := range j.Contents {
			if c.Creator != "initiator" {
				t.Errorf("%s content %q: creator %q, want initiator", name, c.Name, c.Creator)
			}
		}
	}
}

func TestXEP0166_7_3_ContentName(t *testing.T) {
	j := fromSDP(t, sourcesOffer, nil)
	if j.Contents[0].Name != "audio0" || j.Contents[1].Name != "video1" {
		t.Errorf("names %q %q, want audio0 video1", j.Contents[0].Name, j.Contents[1].Name)
	}
	for name, sdp := range map[string]string{
		"missing_mid":   strings.Replace(simpleOffer, "a=mid:0\n", "", 1),
		"empty_mid":     strings.Replace(simpleOffer, "a=mid:0\n", "a=mid:\n", 1),
		"duplicate_mid": strings.Replace(sourcesOffer, "a=mid:video1", "a=mid:audio0", 1),
	} {
		if _, err := FromSDP(nil, sdp, nil); err == nil {
			t.Errorf("%s: no error", name)
		}
	}

	p := peerAudio("actpass", true)
	p.Contents = append(p.Contents, p.Contents[0])
	if sdp, err := ToSDP(nil, p, true); err == nil {
		t.Errorf("ToSDP duplicate name: no error, SDP:\n%s", sdp)
	}
}

func TestXEP0166_7_3_SendersDirection(t *testing.T) {
	for _, tc := range []struct {
		dir   string
		offer bool
		want  Senders
	}{
		{"", true, SendersBoth},
		{"a=sendrecv", true, SendersBoth},
		{"a=inactive", true, SendersNone},
		{"a=sendonly", true, SendersInitiator},
		{"a=recvonly", true, SendersResponder},
		{"a=sendrecv", false, SendersBoth},
		{"a=inactive", false, SendersNone},
		{"a=sendonly", false, SendersResponder},
		{"a=recvonly", false, SendersInitiator},
	} {
		extra := []string{"a=rtpmap:111 opus/48000/2"}
		if tc.dir != "" {
			extra = append(extra, tc.dir)
		}
		var offer *Jingle
		if !tc.offer {
			offer = peerAudio("actpass", true)
		}
		if got := fromSDP(t, section("audio", "111", extra...), offer).Contents[0].Senders; got != tc.want {
			t.Errorf("FromSDP %q offer=%v: senders %q, want %q", tc.dir, tc.offer, got, tc.want)
		}
	}
	for _, tc := range []struct {
		senders Senders
		offer   bool
		want    string
	}{
		{"", true, "a=sendrecv"},
		{SendersBoth, true, "a=sendrecv"},
		{SendersNone, true, "a=inactive"},
		{SendersInitiator, true, "a=sendonly"},
		{SendersResponder, true, "a=recvonly"},
		{SendersInitiator, false, "a=recvonly"},
		{SendersResponder, false, "a=sendonly"},
	} {
		j := peerAudio("actpass", true)
		j.Contents[0].Senders = tc.senders
		sdp := toSDP(t, j, tc.offer)
		if !hasLine(sdp, tc.want) {
			t.Errorf("ToSDP %q offer=%v: lacks %s:\n%s", tc.senders, tc.offer, tc.want, sdp)
		}
	}
	j := peerAudio("actpass", true)
	j.Contents[0].Senders = "foo"
	if _, err := ToSDP(nil, j, true); err == nil {
		t.Error("senders foo: no error")
	}
}

func TestXEP0167_4_AudioVideo(t *testing.T) {
	j := fromSDP(t, sourcesOffer, nil)
	if len(j.Contents) != 2 || desc0(t, j).Media != "audio" || j.Contents[1].Description.Media != "video" {
		t.Fatalf("contents %+v", j.Contents)
	}
	want := &Group{Semantics: "BUNDLE", Contents: []GroupContent{{Name: "audio0"}, {Name: "video1"}}}
	if !reflect.DeepEqual(j.Group, want) {
		t.Errorf("group %+v, want %+v", j.Group, want)
	}
	sdp := toSDP(t, j, true)
	a := strings.Index(sdp, "m=audio 9 UDP/TLS/RTP/SAVPF 111\r\n")
	v := strings.Index(sdp, "m=video 9 UDP/TLS/RTP/SAVPF 96\r\n")
	if a < 0 || v < a {
		t.Errorf("want m=audio then m=video:\n%s", sdp)
	}
	wantLines(t, sdp, "a=group:BUNDLE audio0 video1", "a=mid:audio0", "a=mid:video1")
}

func TestXEP0167_4_PayloadTypes(t *testing.T) {
	sdp := section("audio", "111 0 8 126", "a=rtpmap:0 PCMU/8000", "a=rtpmap:126 telephone-event/8000",
		"a=rtpmap:111 OPUS/48000", "a=rtpmap:8 PCMA/8000/1")
	d := desc0(t, fromSDP(t, sdp, nil))
	want := []PayloadType{
		{ID: 111, Name: "OPUS", Clockrate: 48000},
		{ID: 0, Name: "PCMU", Clockrate: 8000},
		{ID: 8, Name: "PCMA", Clockrate: 8000},
		{ID: 126, Name: "telephone-event", Clockrate: 8000},
	}
	if d.Media != "audio" || !reflect.DeepEqual(d.PayloadTypes, want) {
		t.Errorf("media %q payload types %+v, want %+v", d.Media, d.PayloadTypes, want)
	}
	if out := marshal(t, d); !strings.Contains(out, `id="0" name="PCMU" clockrate="8000">`) {
		t.Errorf("PCMU: %s", out)
	}

	ans := desc0(t, fromSDP(t, answerHead+"a=rtpmap:111 opus/48000/2\n", peerAudio("actpass", false)))
	if ans.PayloadTypes[0].ID != 111 || ans.PayloadTypes[0].Channels != 2 {
		t.Errorf("answer payload type %+v", ans.PayloadTypes[0])
	}

	j := peerAudio("actpass", true)
	j.Contents[0].Description.PayloadTypes = []PayloadType{
		{ID: 111, Name: "opus", Clockrate: 48000, Channels: 2}, {ID: 0, Name: "PCMU", Clockrate: 8000}, {ID: 97, Name: "speex"}}
	out := toSDP(t, j, true)
	wantLines(t, out, "m=audio 9 UDP/TLS/RTP/SAVPF 111 0 97", "a=rtpmap:111 opus/48000/2", "a=rtpmap:0 PCMU/8000",
		"a=rtpmap:97 speex/48000")
	v := peerAudio("actpass", true)
	v.Contents[0].Description = &RTPDescription{Media: "video", PayloadTypes: []PayloadType{{ID: 96, Name: "VP8"}}}
	wantLines(t, toSDP(t, v, true), "a=rtpmap:96 VP8/90000")
}

func TestXEP0167_6_Bandwidth(t *testing.T) {
	d := desc0(t, fromSDP(t, section("video", "96", "b=AS:512", "b=TIAS:1000", "a=rtpmap:96 VP8/90000"), nil))
	if want := (&Bandwidth{Type: "AS", Value: "512"}); !reflect.DeepEqual(d.Bandwidth, want) {
		t.Errorf("bandwidth %+v, want %+v", d.Bandwidth, want)
	}
	if out := marshal(t, d); !strings.Contains(out, `<bandwidth xmlns="urn:xmpp:jingle:apps:rtp:1" type="AS">512</bandwidth>`) {
		t.Errorf("XML: %s", out)
	}
	j := peerAudio("actpass", true)
	j.Contents[0].Description.Bandwidth = &Bandwidth{Type: "AS", Value: "64"}
	sdp := toSDP(t, j, true)
	wantLines(t, sdp, "b=AS:64")
	if !strings.Contains(sdp, "c=IN IP4 0.0.0.0\r\nb=AS:64\r\n") {
		t.Errorf("b= not after c=:\n%s", sdp)
	}
}

func TestXEP0167_6_Fmtp(t *testing.T) {
	d := desc0(t, fromSDP(t, section("audio", "111", "a=rtpmap:111 opus/48000/2",
		"a=fmtp:111 minptime=10; useinbandfec=1;Foo=Bar"), nil))
	want := []Parameter{{"minptime", "10"}, {"useinbandfec", "1"}, {"Foo", "Bar"}}
	if got := d.PayloadTypes[0].Parameters; !reflect.DeepEqual(got, want) {
		t.Errorf("parameters %+v, want %+v", got, want)
	}
	if out := marshal(t, d); !strings.Contains(out, `<parameter xmlns="urn:xmpp:jingle:apps:rtp:1" name="Foo" value="Bar">`) {
		t.Errorf("XML: %s", out)
	}
	j := peerAudio("actpass", true)
	j.Contents[0].Description.PayloadTypes[0].Parameters = want
	wantLines(t, toSDP(t, j, true), "a=fmtp:111 minptime=10;useinbandfec=1;Foo=Bar")
}

func TestXEP0167_6_StaticPayloadType(t *testing.T) {
	d := desc0(t, fromSDP(t, section("audio", "111 13", "a=rtpmap:111 opus/48000/2"), nil))
	if got := d.PayloadTypes[1]; !reflect.DeepEqual(got, PayloadType{ID: 13}) {
		t.Errorf("static payload type %+v, want id only", got)
	}
	if out := marshal(t, d); !strings.Contains(out, `<payload-type xmlns="urn:xmpp:jingle:apps:rtp:1" id="13"></payload-type>`) {
		t.Errorf("XML: %s", out)
	}
	j := peerAudio("actpass", true)
	j.Contents[0].Description.PayloadTypes = append(j.Contents[0].Description.PayloadTypes, PayloadType{ID: 13, Name: "CN"})
	sdp := toSDP(t, j, true)
	wantLines(t, sdp, "m=audio 9 UDP/TLS/RTP/SAVPF 111 13")
	if strings.Contains(sdp, "a=rtpmap:13") {
		t.Errorf("rtpmap for static payload type:\n%s", sdp)
	}
}

func TestXEP0167_12_1_TelephoneEvent(t *testing.T) {
	d := desc0(t, fromSDP(t, section("audio", "111 126", "a=rtpmap:111 opus/48000/2",
		"a=rtpmap:126 telephone-event/8000", "a=fmtp:126 0-16"), nil))
	if want := (PayloadType{ID: 126, Name: "telephone-event", Clockrate: 8000}); !reflect.DeepEqual(d.PayloadTypes[1], want) {
		t.Errorf("telephone-event %+v, want %+v", d.PayloadTypes[1], want)
	}
	j := peerAudio("actpass", true)
	j.Contents[0].Description.PayloadTypes = append(j.Contents[0].Description.PayloadTypes,
		PayloadType{ID: 126, Name: "telephone-event", Clockrate: 8000, Parameters: []Parameter{{Value: "0-16"}}})
	wantLines(t, toSDP(t, j, true), "a=rtpmap:126 telephone-event/8000", "a=fmtp:126 0-16")
}

func TestXEP0176_5_2_Transport(t *testing.T) {
	j := fromSDP(t, simpleOffer, nil)
	tr := j.Contents[0].Transport
	if tr == nil || len(tr.Candidates) != 1 {
		t.Fatalf("transport %+v", tr)
	}
	if out := marshal(t, j); !strings.Contains(out, `<transport xmlns="urn:xmpp:jingle:transports:ice-udp:1" ufrag="abcd" pwd="1234567890abcdefghij">`) {
		t.Errorf("XML: %s", out)
	}

	tr = fromSDP(t, section("audio", "111", "a=rtpmap:111 opus/48000/2"), nil).Contents[0].Transport
	if tr == nil || len(tr.Candidates) != 0 || tr.Ufrag != "abcd" {
		t.Errorf("trickle transport %+v", tr)
	}

	ans := fromSDP(t, answerHead+answerTail+"a=candidate:2 1 udp 2130706431 192.168.1.200 43210 typ host\n", peerAudio("actpass", false))
	if tr := ans.Contents[0].Transport; tr == nil || len(tr.Candidates) != 1 || tr.Candidates[0].IP != "192.168.1.200" {
		t.Errorf("answer transport %+v", tr)
	}
}

func TestXEP0176_5_3_Credentials(t *testing.T) {
	cand := "a=candidate:1 1 udp 2130706431 192.168.1.100 54321 typ host"
	for name, sdp := range map[string]string{
		"no_ufrag": strings.Replace(simpleOffer, "a=ice-ufrag:abcd\n", "", 1),
		"no_pwd":   strings.Replace(simpleOffer, "a=ice-pwd:1234567890abcdefghij\n", "", 1),
	} {
		if _, err := FromSDP(nil, sdp, nil); err == nil {
			t.Errorf("%s: no error", name)
		}
	}

	sdp := "v=0\no=- 1 0 IN IP4 0.0.0.0\ns=-\nt=0 0\na=ice-ufrag:sess\na=ice-pwd:sesspwd\n" +
		"m=audio 9 UDP/TLS/RTP/SAVPF 111\na=mid:0\na=rtpmap:111 opus/48000/2\n" + cand + "\n" +
		"m=video 9 UDP/TLS/RTP/SAVPF 96\na=mid:1\na=ice-ufrag:med\na=rtpmap:96 VP8/90000\n" + cand + "\n"
	j := fromSDP(t, sdp, nil)
	if tr := j.Contents[0].Transport; tr.Ufrag != "sess" || tr.Pwd != "sesspwd" {
		t.Errorf("audio transport %+v", tr)
	}
	if tr := j.Contents[1].Transport; tr.Ufrag != "med" || tr.Pwd != "sesspwd" {
		t.Errorf("video transport %+v", tr)
	}
	for name, drop := range map[string]func(*ICEUDPTransport){
		"no_ufrag": func(tr *ICEUDPTransport) { tr.Ufrag = "" },
		"no_pwd":   func(tr *ICEUDPTransport) { tr.Pwd = "" },
	} {
		p := peerAudio("actpass", true)
		drop(p.Contents[0].Transport)
		if _, err := ToSDP(nil, p, true); err == nil {
			t.Errorf("ToSDP %s: no error", name)
		}
	}
}

func fbOffer(trr *TrrInt) *Jingle {
	j := peerAudio("actpass", true)
	j.Contents[0].Description = &RTPDescription{Media: "video",
		PayloadTypes: []PayloadType{{ID: 96, Name: "H264", Clockrate: 90000,
			Feedback: []RTCPFeedback{{Type: "nack", Subtype: "sli"}}}, {ID: 34, Name: "H263", Clockrate: 90000}},
		Feedback: []RTCPFeedback{{Type: "nack", Subtype: "pli"}, {Type: "ccm", Subtype: "fir"}},
		TrrInt:   trr,
	}
	return j
}

func TestXEP0293_5_RTCPFb(t *testing.T) {
	sdp := section("video", "96 97", "a=rtpmap:96 VP8/90000", "a=rtpmap:97 H264/90000",
		"a=rtcp-fb:96 nack pli", "a=rtcp-fb:96 nack", "a=rtcp-fb:* ccm fir", "a=rtcp-fb:96 trr-int 100",
		"a=rtcp-fb:* trr-int 50", "a=rtcp-fb:98 nack")
	d := desc0(t, fromSDP(t, sdp, nil))
	pt := d.PayloadTypes[0]
	if want := []RTCPFeedback{{"nack", "pli"}, {"nack", ""}}; !reflect.DeepEqual(pt.Feedback, want) {
		t.Errorf("PT 96 feedback %+v, want %+v", pt.Feedback, want)
	}
	if pt.TrrInt == nil || pt.TrrInt.Value != 100 || d.PayloadTypes[1].Feedback != nil {
		t.Errorf("PT trr-int %+v, PT 97 feedback %+v", pt.TrrInt, d.PayloadTypes[1].Feedback)
	}
	if want := []RTCPFeedback{{"ccm", "fir"}}; !reflect.DeepEqual(d.Feedback, want) || d.TrrInt == nil || d.TrrInt.Value != 50 {
		t.Errorf("description feedback %+v trr-int %+v", d.Feedback, d.TrrInt)
	}
	out := marshal(t, d)
	for _, w := range []string{
		`<rtcp-fb xmlns="urn:xmpp:jingle:apps:rtp:rtcp-fb:0" type="nack" subtype="pli">`,
		`<rtcp-fb xmlns="urn:xmpp:jingle:apps:rtp:rtcp-fb:0" type="nack"></rtcp-fb>`,
		`<rtcp-fb-trr-int xmlns="urn:xmpp:jingle:apps:rtp:rtcp-fb:0" value="50">`,
	} {
		if !strings.Contains(out, w) {
			t.Errorf("XML lacks %s: %s", w, out)
		}
	}
	j := peerAudio("actpass", true)
	j.Contents[0].Description = d
	wantLines(t, toSDP(t, j, true), "a=rtcp-fb:96 nack pli", "a=rtcp-fb:96 nack", "a=rtcp-fb:96 trr-int 100",
		"a=rtcp-fb:* ccm fir", "a=rtcp-fb:* trr-int 50")
}

func TestXEP0293_4_AnswerAsIs(t *testing.T) {

	sdp := strings.Replace(answerHead, "m=audio 9 UDP/TLS/RTP/SAVPF 111", "m=video 9 UDP/TLS/RTP/SAVPF 96 34", 1) +
		"a=rtpmap:96 H264/90000\na=rtpmap:34 H263/90000\na=rtcp-fb:* nack pli\na=rtcp-fb:96 trr-int 100\n"
	d := desc0(t, fromSDP(t, sdp, fbOffer(&TrrInt{Value: 100})))
	if want := []RTCPFeedback{{"nack", "pli"}}; !reflect.DeepEqual(d.Feedback, want) {
		t.Errorf("description feedback %+v, want %+v", d.Feedback, want)
	}
	if d.TrrInt != nil || d.PayloadTypes[0].Feedback != nil || d.PayloadTypes[1].Feedback != nil {
		t.Errorf("feedback added: trr-int %+v, PTs %+v", d.TrrInt, d.PayloadTypes)
	}
	if tr := d.PayloadTypes[0].TrrInt; tr == nil || tr.Value != 100 {
		t.Errorf("PT 96 trr-int %+v, want 100", tr)
	}
}

func TestXEP0293_4_TrrIntWhenAllRemoved(t *testing.T) {
	sdp := strings.Replace(answerHead, "m=audio 9 UDP/TLS/RTP/SAVPF 111", "m=video 9 UDP/TLS/RTP/SAVPF 96 34", 1) +
		"a=rtpmap:96 H264/90000\na=rtpmap:34 H263/90000\n"
	for _, tc := range []struct {
		name  string
		offer *Jingle
		want  *TrrInt
	}{
		{"offer_value", fbOffer(&TrrInt{Value: 100}), &TrrInt{Value: 100}},
		{"offer_no_value", fbOffer(nil), &TrrInt{}},
		{"offer_no_feedback", peerAudio("actpass", true), nil},
	} {
		if got := desc0(t, fromSDP(t, sdp, tc.offer)).TrrInt; !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s: trr-int %+v, want %+v", tc.name, got, tc.want)
		}
	}

	d := desc0(t, fromSDP(t, sdp+"a=rtcp-fb:96 nack\n", fbOffer(&TrrInt{Value: 100})))
	if d.TrrInt != nil {
		t.Errorf("trr-int %+v added with feedback left", d.TrrInt)
	}
}

const (
	uriLevel = "urn:ietf:params:rtp-hdrext:ssrc-audio-level"
	uriNTP   = "urn:ietf:params:rtp-hdrext:ntp-64"
	uriTOff  = "urn:ietf:params:rtp-hdrext:toffset"
)

func TestXEP0294_5_Extmap(t *testing.T) {
	sdp := "v=0\no=- 1 0 IN IP4 0.0.0.0\ns=-\nt=0 0\na=extmap-allow-mixed\n" +
		"m=audio 9 UDP/TLS/RTP/SAVPF 111\na=mid:0\na=rtpmap:111 opus/48000/2\n" +
		"a=extmap:1 " + uriLevel + "\na=extmap:4907/sendonly " + uriNTP + "\n"
	d := desc0(t, fromSDP(t, sdp, nil))
	want := []HdrExt{{ID: 1, URI: uriLevel}, {ID: 4907, URI: uriNTP, Senders: SendersInitiator}}
	if !reflect.DeepEqual(d.HdrExts, want) || d.ExtmapAllowMixed == nil {
		t.Errorf("hdrexts %+v allow-mixed %v, want %+v", d.HdrExts, d.ExtmapAllowMixed, want)
	}
	out := marshal(t, d)
	for _, w := range []string{
		`<rtp-hdrext xmlns="urn:xmpp:jingle:apps:rtp:rtp-hdrext:0" id="1" uri="` + uriLevel + `">`,
		`<extmap-allow-mixed xmlns="urn:xmpp:jingle:apps:rtp:rtp-hdrext:0">`,
	} {
		if !strings.Contains(out, w) {
			t.Errorf("XML lacks %s: %s", w, out)
		}
	}
	j := peerAudio("actpass", true)
	j.Contents[0].Description.HdrExts = want
	j.Contents[0].Description.ExtmapAllowMixed = &struct{}{}
	wantLines(t, toSDP(t, j, true), "a=extmap:1 "+uriLevel, "a=extmap:4907/sendonly "+uriNTP, "a=extmap-allow-mixed")
	j.Contents[0].Description.HdrExts = []HdrExt{{ID: 2, URI: uriTOff, Senders: SendersBoth}}
	wantLines(t, toSDP(t, j, true), "a=extmap:2 "+uriTOff)
}

func TestXEP0294_4_AnswerAsIs(t *testing.T) {
	offer := peerAudio("actpass", true)
	offer.Contents[0].Description.HdrExts = []HdrExt{{ID: 1, URI: uriLevel}, {ID: 2, URI: uriNTP}, {ID: 3, URI: uriTOff}}
	sdp := answerHead + answerTail + "a=extmap:1 " + uriLevel + "\na=extmap:3/recvonly " + uriTOff + "\n"
	d := desc0(t, fromSDP(t, sdp, offer))
	want := []HdrExt{{ID: 1, URI: uriLevel}, {ID: 3, URI: uriTOff, Senders: SendersInitiator}}
	if !reflect.DeepEqual(d.HdrExts, want) {
		t.Errorf("hdrexts %+v, want %+v", d.HdrExts, want)
	}
	if d.ExtmapAllowMixed != nil {
		t.Error("extmap-allow-mixed added")
	}
}

func TestFromSDPAs_ResponderOffer(t *testing.T) {
	for _, tc := range []struct {
		dir  string
		want Senders
	}{
		{"a=sendonly", SendersResponder},
		{"a=recvonly", SendersInitiator},
		{"a=inactive", SendersNone},
		{"a=sendrecv", SendersBoth},
	} {
		j, err := FromSDPAs(nil, section("audio", "111", "a=rtpmap:111 opus/48000/2", tc.dir), nil, SendersResponder)
		if err != nil {
			t.Fatal(err)
		}
		if got := j.Contents[0].Senders; got != tc.want {
			t.Errorf("%s: senders %q, want %q", tc.dir, got, tc.want)
		}
	}
}

func TestFromSDP_RejectedSection(t *testing.T) {
	sdp := section("audio", "111", "a=rtpmap:111 opus/48000/2") +
		"m=video 0 UDP/TLS/RTP/SAVPF 96\nc=IN IP4 0.0.0.0\na=mid:1\na=rtpmap:96 VP8/90000\n" +
		"m=video 0 UDP/TLS/RTP/SAVPF 97\nc=IN IP4 0.0.0.0\na=mid:2\na=bundle-only\na=rtpmap:97 VP8/90000\n"
	j, err := FromSDP(nil, sdp, nil)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, c := range j.Contents {
		names = append(names, c.Name)
	}
	if strings.Join(names, ",") != "0,2" {
		t.Fatalf("contents %v, want 0 and 2 (bundle-only)", names)
	}
	if _, err := FromSDP(nil, strings.Replace(section("audio", "111"), " 9 ", " 0 ", 1), nil); err == nil {
		t.Error("only a rejected section: no error")
	}
}
