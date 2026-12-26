// SPDX-License-Identifier: AGPL-3.0-only

package jingle

import (
	"encoding/xml"
	"net"
	"slices"
	"strconv"

	"github.com/confund0/siproxygo-lib/internal/xmpp/jid"
)

const NSS5B = "urn:xmpp:jingle:transports:s5b:1"

type S5BTransport struct {
	XMLName        xml.Name       `xml:"urn:xmpp:jingle:transports:s5b:1 transport"`
	SID            string         `xml:"sid,attr"`
	DstAddr        string         `xml:"dstaddr,attr,omitempty"`
	Mode           string         `xml:"mode,attr,omitempty"`
	Candidates     []S5BCandidate `xml:"urn:xmpp:jingle:transports:s5b:1 candidate"`
	CandidateUsed  *S5BCID        `xml:"urn:xmpp:jingle:transports:s5b:1 candidate-used"`
	CandidateError *struct{}      `xml:"urn:xmpp:jingle:transports:s5b:1 candidate-error"`
	Activated      *S5BCID        `xml:"urn:xmpp:jingle:transports:s5b:1 activated"`
	ProxyError     *struct{}      `xml:"urn:xmpp:jingle:transports:s5b:1 proxy-error"`
}

type S5BCandidate struct {
	CID      string `xml:"cid,attr"`
	Host     string `xml:"host,attr"`
	JID      string `xml:"jid,attr"`
	Port     string `xml:"port,attr,omitempty"`
	Priority string `xml:"priority,attr"`
	Type     string `xml:"type,attr,omitempty"`
}

type S5BCID struct {
	CID string `xml:"cid,attr"`
}

type S5BPeer struct {
	CID      string
	Addr     string
	Priority uint32
	Proxy    bool
}

func (t *S5BTransport) Peers(max int) []S5BPeer {
	seen := make(map[string]bool, len(t.Candidates))
	peers := make([]S5BPeer, 0, len(t.Candidates))
	for _, c := range t.Candidates {
		if c.CID == "" || seen[c.CID] {
			continue
		}
		if c.Host == "" || len(c.Host) > 255 {
			continue
		}
		if _, err := jid.Parse(c.JID); err != nil {
			continue
		}
		port := c.Port
		if port == "" {
			port = "1080"
		}
		p, err := strconv.ParseUint(port, 10, 32)
		if err != nil || p < 1 || p > 65535 {
			continue
		}
		priority, err := strconv.ParseUint(c.Priority, 10, 32)
		if err != nil || priority < 1 {
			continue
		}
		proxy := false
		switch c.Type {
		case "", "direct", "assisted", "tunnel":
		case "proxy":
			proxy = true
		default:
			continue
		}
		seen[c.CID] = true
		peers = append(peers, S5BPeer{
			CID:      c.CID,
			Addr:     net.JoinHostPort(c.Host, port),
			Priority: uint32(priority),
			Proxy:    proxy,
		})
	}
	slices.SortStableFunc(peers, func(a, b S5BPeer) int {
		if a.Priority == b.Priority {
			return 0
		}
		if a.Priority > b.Priority {
			return -1
		}
		return 1
	})
	if len(peers) > max {
		peers = peers[:max]
	}
	return peers
}
