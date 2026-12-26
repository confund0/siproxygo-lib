// SPDX-License-Identifier: AGPL-3.0-only

package jingle

import (
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strconv"
	"strings"
)

func FromSDP(log *slog.Logger, sdp string, offer *Jingle) (*Jingle, error) {
	author := SendersInitiator
	if offer != nil {
		author = SendersResponder
	}
	return FromSDPAs(log, sdp, offer, author)
}

func FromSDPAs(log *slog.Logger, sdp string, offer *Jingle, author Senders) (*Jingle, error) {
	log = discard(log)
	doc, err := parseSDP(sdp)
	if err != nil {
		return nil, err
	}
	j := &Jingle{}
	for _, m := range doc.media {
		mid, _ := attr(m.attrs, "mid")
		if mid == "" {
			return nil, fmt.Errorf("jingle: %s section has no mid", m.media)
		}
		if slices.ContainsFunc(j.Contents, func(c Content) bool { return c.Name == mid }) {
			return nil, fmt.Errorf("jingle: duplicate mid %q", mid)
		}
		if _, bundled := attr(m.attrs, "bundle-only"); m.port == "0" && !bundled {
			log.Debug("rejected SDP section skipped", "event", "jingle_section_rejected", "mid", mid)
			continue
		}
		var oc *RTPDescription
		if offer != nil {
			oc = offer.description(mid)
		}
		d, err := description(log, doc, m, author, offer != nil, oc)
		if err != nil {
			return nil, err
		}
		tr, err := transport(log, doc, m)
		if err != nil {
			return nil, err
		}
		dir := ""
		for _, a := range m.attrs {
			if a == "sendrecv" || a == "sendonly" || a == "recvonly" || a == "inactive" {
				dir = a
				break
			}
		}
		j.Contents = append(j.Contents, Content{Creator: "initiator", Name: mid,
			Senders: senders(dir, author), Description: d, Transport: tr})
	}
	if len(j.Contents) == 0 {
		return nil, errors.New("jingle: SDP has no media section")
	}
	if g := attrAll(doc.attrs, "group"); len(g) > 0 {
		f := strings.Fields(g[0])
		if len(f) > 0 {
			j.Group = &Group{Semantics: f[0]}
			for _, name := range f[1:] {
				j.Group.Contents = append(j.Group.Contents, GroupContent{Name: name})
			}
		}
		if len(g) > 1 {
			log.Debug("extra SDP group skipped", "event", "jingle_group_skipped", "count", len(g)-1)
		}
	}
	return j, nil
}

func (j *Jingle) description(name string) *RTPDescription {
	for _, c := range j.Contents {
		if c.Name == name {
			return c.Description
		}
	}
	return nil
}

func senders(dir string, author Senders) Senders {
	switch dir {
	case "inactive":
		return SendersNone
	case "sendonly":
		return author
	case "recvonly":
		return other(author)
	}
	return SendersBoth
}

func other(p Senders) Senders {
	if p == SendersInitiator {
		return SendersResponder
	}
	return SendersInitiator
}

func description(log *slog.Logger, doc *sdpDoc, m *sdpMedia, author Senders, answer bool, od *RTPDescription) (*RTPDescription, error) {
	d := &RTPDescription{Media: m.media}
	for _, f := range m.fmts {
		id, err := strconv.ParseUint(f, 10, 7)
		if err != nil {
			return nil, fmt.Errorf("jingle: bad payload type %q", f)
		}
		d.PayloadTypes = append(d.PayloadTypes, PayloadType{ID: uint8(id)})
	}
	pt := func(id string) *PayloadType {
		for i := range d.PayloadTypes {
			if strconv.Itoa(int(d.PayloadTypes[i].ID)) == id {
				return &d.PayloadTypes[i]
			}
		}
		return nil
	}

	for _, v := range attrAll(m.attrs, "rtpmap") {
		id, codec, _ := strings.Cut(v, " ")
		p := pt(id)
		if p == nil {
			log.Debug("rtpmap for no payload type skipped", "event", "jingle_rtpmap_skipped", "pt", id)
			continue
		}
		parts := strings.Split(codec, "/")
		p.Name = parts[0]
		if len(parts) > 1 {
			rate, err := strconv.ParseUint(parts[1], 10, 32)
			if err != nil {
				return nil, fmt.Errorf("jingle: bad rtpmap %q", v)
			}
			p.Clockrate = uint32(rate)
		}
		if len(parts) > 2 {
			ch, err := strconv.ParseUint(parts[2], 10, 8)
			if err != nil {
				return nil, fmt.Errorf("jingle: bad rtpmap %q", v)
			}
			if ch > 1 {
				p.Channels = uint8(ch)
			}
		}
	}

	for _, v := range attrAll(m.attrs, "fmtp") {
		id, params, _ := strings.Cut(v, " ")
		p := pt(id)
		if p == nil {
			log.Debug("fmtp for no payload type skipped", "event", "jingle_fmtp_skipped", "pt", id)
			continue
		}
		for param := range strings.SplitSeq(params, ";") {
			param = strings.TrimSpace(param)
			name, value, ok := strings.Cut(param, "=")
			if !ok {

				if param != "" {
					log.Debug("fmtp value without name dropped", "event", "jingle_fmtp_dropped", "pt", id)
				}
				continue
			}
			p.Parameters = append(p.Parameters, Parameter{Name: strings.TrimSpace(name), Value: strings.TrimSpace(value)})
		}
	}

	for _, v := range attrAll(m.attrs, "rtcp-fb") {
		f := strings.Fields(v)
		if len(f) < 2 {
			log.Debug("bad rtcp-fb skipped", "event", "jingle_rtcpfb_skipped", "value", v)
			continue
		}
		fbs, trr := &d.Feedback, &d.TrrInt
		if f[0] != "*" {
			p := pt(f[0])
			if p == nil {
				log.Debug("rtcp-fb for no payload type skipped", "event", "jingle_rtcpfb_skipped", "pt", f[0])
				continue
			}
			fbs, trr = &p.Feedback, &p.TrrInt
		}
		if f[1] == "trr-int" {
			if len(f) < 3 {
				return nil, fmt.Errorf("jingle: bad rtcp-fb %q", v)
			}
			n, err := strconv.ParseUint(f[2], 10, 32)
			if err != nil {
				return nil, fmt.Errorf("jingle: bad rtcp-fb %q", v)
			}
			*trr = &TrrInt{Value: uint32(n)}
			continue
		}
		fb := RTCPFeedback{Type: f[1]}
		if len(f) > 2 {
			fb.Subtype = f[2]
		}
		if len(f) > 3 {
			log.Debug("rtcp-fb parameters dropped", "event", "jingle_rtcpfb_params_dropped", "pt", f[0])
		}
		*fbs = append(*fbs, fb)
	}

	if m.bandwidth != "" {
		typ, val, ok := strings.Cut(m.bandwidth, ":")
		if !ok {
			return nil, fmt.Errorf("jingle: bad b= line %q", m.bandwidth)
		}
		d.Bandwidth = &Bandwidth{Type: typ, Value: val}
	}

	for _, v := range attrAll(m.attrs, "extmap") {
		f := strings.Fields(v)
		if len(f) < 2 {
			return nil, fmt.Errorf("jingle: bad extmap %q", v)
		}
		idStr, dir, _ := strings.Cut(f[0], "/")
		id, err := strconv.ParseUint(idStr, 10, 16)
		if err != nil {
			return nil, fmt.Errorf("jingle: bad extmap %q", v)
		}
		h := HdrExt{ID: uint16(id), URI: f[1]}
		if dir != "" {
			h.Senders = senders(dir, author)
		}
		d.HdrExts = append(d.HdrExts, h)
	}
	if _, ok := doc.attr(m, "extmap-allow-mixed"); ok {
		d.ExtmapAllowMixed = &struct{}{}
	}

	if err := sources(log, d, m, answer, od); err != nil {
		return nil, err
	}

	if _, ok := attr(m.attrs, "rtcp-mux"); ok {
		if !answer || (od != nil && od.RTCPMux != nil) {
			d.RTCPMux = &struct{}{}
		} else {
			log.Debug("rtcp-mux not in offer, left out of answer", "event", "jingle_rtcpmux_dropped", "media", m.media)
		}
	}

	if answer && od != nil && hasFeedback(od) && !hasFeedback(d) {
		d.TrrInt = &TrrInt{}
		if od.TrrInt != nil {
			d.TrrInt.Value = od.TrrInt.Value
		}
		log.Debug("trr-int added to answer", "event", "jingle_trrint_added", "media", m.media, "value", d.TrrInt.Value)
	}
	return d, nil
}

func hasFeedback(d *RTPDescription) bool {
	if len(d.Feedback) > 0 || d.TrrInt != nil {
		return true
	}
	return slices.ContainsFunc(d.PayloadTypes, func(p PayloadType) bool {
		return len(p.Feedback) > 0 || p.TrrInt != nil
	})
}

func sources(log *slog.Logger, d *RTPDescription, m *sdpMedia, answer bool, od *RTPDescription) error {
	allowed := []string{"cname"}
	if answer {
		allowed = nil
		if od != nil {
			for _, s := range od.Sources {
				for _, p := range s.Parameters {
					if p.Name != "msid" && !slices.Contains(allowed, p.Name) {
						allowed = append(allowed, p.Name)
					}
				}
			}
		}
	}
	lines := attrAll(m.attrs, "ssrc")
	if len(allowed) == 0 {
		if len(lines) > 0 {
			log.Debug("offer has no sources, sources left out", "event", "jingle_sources_dropped", "media", m.media)
		}
		return nil
	}
	for _, v := range lines {
		id, rest, _ := strings.Cut(v, " ")
		ssrc, err := strconv.ParseUint(id, 10, 32)
		if err != nil {
			return fmt.Errorf("jingle: bad ssrc %q", id)
		}
		i := slices.IndexFunc(d.Sources, func(s Source) bool { return s.SSRC == uint32(ssrc) })
		if i < 0 {
			d.Sources = append(d.Sources, Source{SSRC: uint32(ssrc)})
			i = len(d.Sources) - 1
		}
		name, value, _ := strings.Cut(rest, ":")
		if !slices.Contains(allowed, name) {
			log.Debug("ssrc parameter filtered", "event", "jingle_ssrc_param_dropped", "name", name)
			continue
		}
		d.Sources[i].Parameters = append(d.Sources[i].Parameters, SourceParameter{Name: name, Value: value})
	}
	for _, v := range attrAll(m.attrs, "ssrc-group") {
		f := strings.Fields(v)
		if len(f) < 2 {
			log.Debug("bad ssrc-group skipped", "event", "jingle_ssrc_group_skipped", "value", v)
			continue
		}

		g := SourceGroup{Semantics: f[0]}
		for _, id := range f[1:] {
			ssrc, err := strconv.ParseUint(id, 10, 32)
			if err != nil || !slices.ContainsFunc(d.Sources, func(s Source) bool { return s.SSRC == uint32(ssrc) }) {
				break
			}
			g.Sources = append(g.Sources, SourceRef{SSRC: uint32(ssrc)})
		}
		if len(g.Sources) != len(f)-1 {
			log.Debug("ssrc-group with unknown source skipped", "event", "jingle_ssrc_group_skipped", "semantics", f[0])
			continue
		}
		d.SourceGroups = append(d.SourceGroups, g)
	}
	return nil
}

func transport(log *slog.Logger, doc *sdpDoc, m *sdpMedia) (*ICEUDPTransport, error) {
	tr := &ICEUDPTransport{}
	tr.Ufrag, _ = doc.attr(m, "ice-ufrag")
	tr.Pwd, _ = doc.attr(m, "ice-pwd")
	for _, v := range attrAll(m.attrs, "candidate") {
		c, err := CandidateFromSDP("candidate:" + v)
		if errors.Is(err, ErrNotUDP) {
			log.Debug("non-UDP candidate skipped", "event", "jingle_candidate_skipped", "media", m.media)
			continue
		}
		if err != nil {
			return nil, err
		}
		tr.Candidates = append(tr.Candidates, c)
	}

	if len(tr.Candidates) > 0 && (tr.Ufrag == "" || tr.Pwd == "") {
		return nil, fmt.Errorf("jingle: %s candidates without ice-ufrag or ice-pwd", m.media)
	}
	if v, ok := doc.attr(m, "fingerprint"); ok {
		hash, value, ok := strings.Cut(strings.TrimSpace(v), " ")
		if !ok {
			return nil, fmt.Errorf("jingle: bad fingerprint %q", v)
		}
		tr.Fingerprint = &Fingerprint{Hash: hash, Value: strings.TrimSpace(value)}
		tr.Fingerprint.Setup, _ = doc.attr(m, "setup")
	}
	return tr, nil
}
