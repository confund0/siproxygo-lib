// SPDX-License-Identifier: AGPL-3.0-only

package jingle

import (
	"encoding/xml"
	"reflect"
	"slices"
	"strings"
	"testing"
)

func fromSDP(t *testing.T, sdp string, offer *Jingle) *Jingle {
	t.Helper()
	j, err := FromSDP(nil, sdp, offer)
	if err != nil {
		t.Fatalf("FromSDP: %v", err)
	}
	return j
}

func toSDP(t *testing.T, j *Jingle, offer bool) string {
	t.Helper()
	sdp, err := ToSDP(nil, j, offer)
	if err != nil {
		t.Fatalf("ToSDP: %v", err)
	}
	return sdp
}

func parseJingle(t *testing.T, s string) *Jingle {
	t.Helper()
	var j Jingle
	if err := xml.Unmarshal([]byte(s), &j); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	return &j
}

func lines(sdp string) []string {
	return strings.Split(strings.TrimSuffix(sdp, "\r\n"), "\r\n")
}

func hasLine(sdp, line string) bool {
	return slices.Contains(lines(sdp), line)
}

func wantLines(t *testing.T, sdp string, want ...string) {
	t.Helper()
	for _, l := range want {
		if !hasLine(sdp, l) {
			t.Errorf("SDP lacks %q:\n%s", l, sdp)
		}
	}
}

func peerAudio(setup string, mux bool) *Jingle {
	d := &RTPDescription{Media: "audio", PayloadTypes: []PayloadType{{ID: 111, Name: "opus", Clockrate: 48000, Channels: 2}}}
	if mux {
		d.RTCPMux = &struct{}{}
	}
	return &Jingle{Action: "session-initiate", SID: "test-session-123", Contents: []Content{{
		Creator: "initiator", Name: "0", Senders: SendersBoth, Description: d,
		Transport: &ICEUDPTransport{Ufrag: "test-ufrag", Pwd: "test-password",
			Fingerprint: &Fingerprint{Hash: "sha-256", Setup: setup, Value: fingerprintA}},
	}}}
}

func TestXEP0166_7_1_JingleXML(t *testing.T) {
	t.Run("unmarshal_conversations_offer", func(t *testing.T) {
		j := parseJingle(t, conversationsOffer)
		if j.Action != "session-initiate" || j.SID != "s1" || len(j.Contents) != 2 {
			t.Fatalf("got action %q sid %q %d contents", j.Action, j.SID, len(j.Contents))
		}
		c := j.Contents[1]
		if c.Creator != "initiator" || c.Name != "1" || c.Senders != "" {
			t.Errorf("content: %+v", c)
		}
		d := c.Description
		if d == nil || d.Media != "audio" || d.RTCPMux == nil {
			t.Fatalf("description: %+v", d)
		}
		want := PayloadType{ID: 111, Name: "opus", Clockrate: 48000, Channels: 2}
		if !reflect.DeepEqual(d.PayloadTypes, []PayloadType{want}) {
			t.Errorf("payload types %+v, want %+v", d.PayloadTypes, want)
		}
		src := []Source{{SSRC: 669028746, Parameters: []SourceParameter{
			{Name: "cname", Value: "+t7O+tTdTBhUoj3D"}, {Name: "msid", Value: "- audio-track-235f4e2e"}}}}
		if !reflect.DeepEqual(d.Sources, src) {
			t.Errorf("sources %+v, want %+v", d.Sources, src)
		}
		if tr := c.Transport; tr == nil || tr.Ufrag != "JR2g" || tr.Pwd != "3o4y1DbEkqY+YzOQGYGPwvnd" {
			t.Errorf("transport: %+v", tr)
		}
	})
	t.Run("marshal_round_trip", func(t *testing.T) {
		j := fromSDP(t, sourcesOffer, nil)
		j.Action, j.SID, j.Initiator = "session-initiate", "s1", "alice@localhost/alice"
		out, err := xml.Marshal(j)
		if err != nil {
			t.Fatal(err)
		}
		back := parseJingle(t, string(out))
		back.XMLName = j.XMLName
		if !reflect.DeepEqual(back, j) {
			t.Errorf("round trip:\n got %+v\nwant %+v", back, j)
		}
	})
	t.Run("attributes", func(t *testing.T) {
		out, err := xml.Marshal(Jingle{Action: "session-initiate", Initiator: "alice@localhost/alice", SID: "s1"})
		if err != nil {
			t.Fatal(err)
		}
		want := `<jingle xmlns="urn:xmpp:jingle:1" action="session-initiate" initiator="alice@localhost/alice" sid="s1"></jingle>`
		if string(out) != want {
			t.Errorf("got  %s\nwant %s", out, want)
		}
	})
	t.Run("empty", func(t *testing.T) {
		j := parseJingle(t, `<jingle xmlns="urn:xmpp:jingle:1" action="session-terminate" sid="s1"/>`)
		if len(j.Contents) != 0 || j.Group != nil {
			t.Errorf("empty jingle: %+v", j)
		}
		out, err := xml.Marshal(j)
		if err != nil {
			t.Fatal(err)
		}
		want := `<jingle xmlns="urn:xmpp:jingle:1" action="session-terminate" sid="s1"></jingle>`
		if string(out) != want {
			t.Errorf("got  %s\nwant %s", out, want)
		}
	})
}

func TestXEP0320_1_Fingerprint(t *testing.T) {
	t.Run("optional_from_sdp", func(t *testing.T) {
		sdp := strings.Replace(simpleOffer, "a=fingerprint:sha-256 "+fingerprintA+"\n", "", 1)
		j := fromSDP(t, sdp, nil)
		if fp := j.Contents[0].Transport.Fingerprint; fp != nil {
			t.Errorf("fingerprint %+v, want none", fp)
		}
	})
	t.Run("optional_to_sdp", func(t *testing.T) {
		j := peerAudio("", false)
		j.Contents[0].Transport.Fingerprint = nil
		sdp := toSDP(t, j, true)
		if strings.Contains(sdp, "a=fingerprint:") || strings.Contains(sdp, "a=setup:") {
			t.Errorf("SDP has DTLS lines:\n%s", sdp)
		}
	})
	t.Run("session_level", func(t *testing.T) {
		sdp := strings.Replace(simpleOffer, "a=fingerprint:sha-256 "+fingerprintA+"\na=setup:actpass\n", "", 1)
		sdp = strings.Replace(sdp, "m=audio", "a=fingerprint:sha-256 "+fingerprintA+"\na=setup:actpass\nm=audio", 1)
		fp := fromSDP(t, sdp, nil).Contents[0].Transport.Fingerprint
		want := &Fingerprint{Hash: "sha-256", Setup: "actpass", Value: fingerprintA}
		if !reflect.DeepEqual(fp, want) {
			t.Errorf("fingerprint %+v, want %+v", fp, want)
		}
	})
	t.Run("value_trimmed", func(t *testing.T) {
		var fp Fingerprint
		in := `<fingerprint xmlns="urn:xmpp:jingle:apps:dtls:0" hash="sha-256" setup="active">
  ` + fingerprintA + `
</fingerprint>`
		if err := xml.Unmarshal([]byte(in), &fp); err != nil {
			t.Fatal(err)
		}
		if fp.Value != fingerprintA || fp.Hash != "sha-256" || fp.Setup != "active" {
			t.Errorf("fingerprint %+v", fp)
		}
	})
	t.Run("setup_default", func(t *testing.T) {
		for _, tc := range []struct {
			offer bool
			want  string
		}{{true, "a=setup:actpass"}, {false, "a=setup:active"}} {
			sdp := toSDP(t, peerAudio("", true), tc.offer)
			wantLines(t, sdp, "a=fingerprint:sha-256 "+fingerprintA, tc.want)
		}
	})
}
