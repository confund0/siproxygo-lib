// SPDX-License-Identifier: AGPL-3.0-only

package jingle

import (
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strconv"
	"strings"
	"unicode"
)

func ToSDP(log *slog.Logger, j *Jingle, offer bool) (string, error) {
	author := SendersInitiator
	if !offer {
		author = SendersResponder
	}
	return ToSDPAs(log, j, offer, author)
}

func ToSDPAs(log *slog.Logger, j *Jingle, offer bool, author Senders) (string, error) {
	log = discard(log)
	if j == nil || len(j.Contents) == 0 {
		return "", errors.New("jingle: no content")
	}
	w := &sdpWriter{}
	w.add("v=0")
	w.add("o=- 0 0 IN IP4 0.0.0.0")
	w.add("s=-")
	w.add("t=0 0")
	if g := j.Group; g != nil && len(g.Contents) > 0 {
		names := make([]string, len(g.Contents))
		for i, c := range g.Contents {
			names[i] = w.tok("group content", c.Name)
		}
		w.add("a=group:%s %s", w.tok("group semantics", g.Semantics), strings.Join(names, " "))
	}
	w.add("a=msid-semantic: WMS *")
	for i, c := range j.Contents {

		if slices.ContainsFunc(j.Contents[:i], func(o Content) bool { return o.Name == c.Name }) {
			return "", fmt.Errorf("jingle: duplicate content name %q", c.Name)
		}
		if err := w.content(log, c, author, offer, j.Group != nil); err != nil {
			return "", err
		}
	}
	if w.err != nil {
		return "", w.err
	}
	return strings.Join(w.lines, "\r\n") + "\r\n", nil
}

type sdpWriter struct {
	lines []string
	err   error
}

func (w *sdpWriter) add(format string, args ...any) {
	w.lines = append(w.lines, fmt.Sprintf(format, args...))
}

func (w *sdpWriter) tok(what, s string) string {
	if !isToken(s) && w.err == nil {
		w.err = fmt.Errorf("jingle: bad %s %q", what, s)
	}
	return s
}

func (w *sdpWriter) text(what, s string) string {
	if strings.ContainsAny(s, "\r\n") && w.err == nil {
		w.err = fmt.Errorf("jingle: bad %s %q", what, s)
	}
	return s
}

func isToken(s string) bool {
	return s != "" && strings.IndexFunc(s, unicode.IsSpace) < 0
}

func direction(s Senders, author Senders) (string, error) {
	switch s {
	case "", SendersBoth:
		return "sendrecv", nil
	case SendersNone:
		return "inactive", nil
	case author:
		return "sendonly", nil
	case other(author):
		return "recvonly", nil
	}
	return "", fmt.Errorf("jingle: bad senders %q", s)
}

func (w *sdpWriter) content(log *slog.Logger, c Content, author Senders, offer, group bool) error {
	d, tr := c.Description, c.Transport
	if d == nil || tr == nil {
		return fmt.Errorf("jingle: content %q needs an RTP description and an ICE-UDP transport", c.Name)
	}
	if tr.Ufrag == "" || tr.Pwd == "" {
		return fmt.Errorf("jingle: content %q transport without ufrag or pwd", c.Name)
	}
	if len(d.PayloadTypes) == 0 {
		return fmt.Errorf("jingle: content %q has no payload type", c.Name)
	}
	dir, err := direction(c.Senders, author)
	if err != nil {
		return err
	}

	ids := make([]string, len(d.PayloadTypes))
	for i, p := range d.PayloadTypes {
		ids[i] = strconv.Itoa(int(p.ID))
	}
	w.add("m=%s 9 UDP/TLS/RTP/SAVPF %s", w.tok("media", d.Media), strings.Join(ids, " "))
	w.add("c=IN IP4 0.0.0.0")
	if b := d.Bandwidth; b != nil {
		w.add("b=%s:%s", w.tok("bandwidth type", b.Type), w.tok("bandwidth", b.Value))
	}
	w.add("a=rtcp:9 IN IP4 0.0.0.0")
	w.add("a=ice-ufrag:%s", w.tok("ufrag", tr.Ufrag))
	w.add("a=ice-pwd:%s", w.tok("pwd", tr.Pwd))
	w.add("a=ice-options:trickle")
	if fp := tr.Fingerprint; fp != nil {

		setup := fp.Setup
		if setup == "" {
			setup = "active"
			if offer {
				setup = "actpass"
			}
		}
		w.add("a=fingerprint:%s %s", w.tok("hash", fp.Hash), w.tok("fingerprint", fp.Value))
		w.add("a=setup:%s", w.tok("setup", setup))
	}
	w.add("a=mid:%s", w.tok("content name", c.Name))
	w.add("a=%s", dir)

	if d.RTCPMux != nil || group {
		w.add("a=rtcp-mux")
	}

	for _, p := range d.PayloadTypes {
		w.payloadType(d.Media, p)
	}
	w.feedback("*", d.Feedback, d.TrrInt)

	for _, h := range d.HdrExts {
		id := strconv.Itoa(int(h.ID))
		if h.Senders != "" && h.Senders != SendersBoth {
			hdir, err := direction(h.Senders, author)
			if err != nil {
				return err
			}
			id += "/" + hdir
		}
		w.add("a=extmap:%s %s", id, w.tok("rtp-hdrext uri", h.URI))
	}
	if d.ExtmapAllowMixed != nil {
		w.add("a=extmap-allow-mixed")
	}

	for _, g := range d.SourceGroups {
		ssrcs := make([]string, len(g.Sources))
		for i, s := range g.Sources {
			ssrcs[i] = strconv.FormatUint(uint64(s.SSRC), 10)
		}
		w.add("a=ssrc-group:%s %s", w.tok("ssrc-group semantics", g.Semantics), strings.Join(ssrcs, " "))
	}
	for _, s := range d.Sources {
		if len(s.Parameters) == 0 {
			log.Debug("source without parameters skipped", "event", "jingle_source_skipped", "ssrc", s.SSRC)
		}
		for _, p := range s.Parameters {
			if p.Value == "" {
				w.add("a=ssrc:%d %s", s.SSRC, w.tok("source parameter", p.Name))
				continue
			}
			w.add("a=ssrc:%d %s:%s", s.SSRC, w.tok("source parameter", p.Name), w.text("source parameter value", p.Value))
		}
	}

	for _, cand := range tr.Candidates {
		line, err := cand.SDP()
		if errors.Is(err, ErrNotUDP) {
			log.Debug("non-UDP candidate skipped", "event", "jingle_candidate_skipped", "content", c.Name)
			continue
		}
		if err != nil {
			return err
		}
		w.add("a=%s", line)
	}
	return nil
}

func (w *sdpWriter) payloadType(media string, p PayloadType) {
	id := strconv.Itoa(int(p.ID))
	rate := p.Clockrate
	if rate == 0 && p.ID >= 96 {
		rate = 48000
		if media == "video" {
			rate = 90000
		}
	}

	if p.Name != "" && rate != 0 {
		if p.Channels > 1 {
			w.add("a=rtpmap:%s %s/%d/%d", id, w.tok("payload-type name", p.Name), rate, p.Channels)
		} else {
			w.add("a=rtpmap:%s %s/%d", id, w.tok("payload-type name", p.Name), rate)
		}
	}
	if len(p.Parameters) > 0 {
		params := make([]string, len(p.Parameters))
		for i, prm := range p.Parameters {

			if prm.Name == "" {
				params[i] = w.tok("parameter value", prm.Value)
				continue
			}
			v := prm.Value
			if v != "" {
				v = w.tok("parameter value", v)
			}
			params[i] = w.tok("parameter name", prm.Name) + "=" + v
		}
		w.add("a=fmtp:%s %s", id, strings.Join(params, ";"))
	}
	w.feedback(id, p.Feedback, p.TrrInt)
}

func (w *sdpWriter) feedback(id string, fbs []RTCPFeedback, trr *TrrInt) {
	for _, fb := range fbs {
		if fb.Subtype == "" {
			w.add("a=rtcp-fb:%s %s", id, w.tok("rtcp-fb type", fb.Type))
			continue
		}
		w.add("a=rtcp-fb:%s %s %s", id, w.tok("rtcp-fb type", fb.Type), w.tok("rtcp-fb subtype", fb.Subtype))
	}
	if trr != nil {
		w.add("a=rtcp-fb:%s trr-int %d", id, trr.Value)
	}
}
