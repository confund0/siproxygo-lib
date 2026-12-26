// SPDX-License-Identifier: AGPL-3.0-only

package bisat

import (
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"mellium.im/xmlstream"

	"github.com/confund0/siproxygo-lib/internal/xmpp/form"
	"github.com/confund0/siproxygo-lib/internal/xmpp/jid"
	"github.com/confund0/siproxygo-lib/internal/xmpp/paging"
	"github.com/confund0/siproxygo-lib/internal/xmpp/stanza"
)

const nsChannelSearch = "urn:xmpp:channel-search:0:search"

const nsChannelSearchError = "urn:xmpp:channel-search:0:error"

const channelSearchFormType = "urn:xmpp:channel-search:0:search-params"

const (
	ChannelOrderUsers   = "{urn:xmpp:channel-search:0:order}nusers"
	ChannelOrderAddress = "{urn:xmpp:channel-search:0:order}address"
)

const (
	maxChannelPage      = 1000
	maxChannelName      = 512
	maxChannelDesc      = 4096
	maxChannelFieldLen  = 64
	maxChannelRSMIDLen  = 1024
	maxChannelQueryText = 1024
)

const (
	searchBackoffBase = 5 * time.Second
	searchBackoffMax  = 5 * time.Minute
	searchRetryMax    = 24 * time.Hour
)

type searchGate struct {
	mu sync.Mutex
	m  map[string]searchWait
}

type searchWait struct {
	until   time.Time
	backoff time.Duration
}

func (g *searchGate) left(svc string, now time.Time) time.Duration {
	g.mu.Lock()
	defer g.mu.Unlock()
	if w, ok := g.m[svc]; ok {
		if d := w.until.Sub(now); d > 0 {
			return d
		}
	}
	return 0
}

func (g *searchGate) limited(svc, retryAfter string, now time.Time) time.Duration {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.m == nil {
		g.m = make(map[string]searchWait)
	}
	w := g.m[svc]
	var d time.Duration
	if n, err := strconv.Atoi(strings.TrimSpace(retryAfter)); err == nil && n >= 0 {

		if maxSeconds := int(searchRetryMax / time.Second); n > maxSeconds {
			n = maxSeconds
		}
		d = time.Duration(n) * time.Second
	} else {
		if w.backoff <= 0 {
			w.backoff = searchBackoffBase
		} else {
			w.backoff *= 2
			if w.backoff > searchBackoffMax {
				w.backoff = searchBackoffMax
			}
		}
		d = w.backoff
	}
	w.until = now.Add(d)
	g.m[svc] = w
	return d
}

func (g *searchGate) ok(svc string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	delete(g.m, svc)
}

var rateLimitApp = xml.Name{Space: nsChannelSearchError, Local: "rate-limit"}

func retryAfterAttr(attr []xml.Attr) string {
	for _, a := range attr {
		if a.Name.Local == "retry-after" {
			return a.Value
		}
	}
	return ""
}

type ChannelQuery struct {
	Text          string
	All           bool
	NoName        bool
	NoDescription bool
	Order         string
	Max           int
	After         string
}

type Channel struct {
	Address     string
	Name        string
	Description string
	Language    string
	Users       int
	ServiceType string
	Open        bool
	Anonymity   string
}

type ChannelPage struct {
	Channels    []Channel
	First, Last string
	Total       int
}

type channelItemXML struct {
	Address     string `xml:"address,attr"`
	Name        string `xml:"urn:xmpp:channel-search:0:search name"`
	Description string `xml:"urn:xmpp:channel-search:0:search description"`
	Language    string `xml:"urn:xmpp:channel-search:0:search language"`
	Users       string `xml:"urn:xmpp:channel-search:0:search nusers"`
	ServiceType string `xml:"urn:xmpp:channel-search:0:search service-type"`
	Open        *struct {
		Text string `xml:",chardata"`
	} `xml:"urn:xmpp:channel-search:0:search is-open"`
	Anonymity string `xml:"urn:xmpp:channel-search:0:search anonymity-mode"`
}

type channelSearchReplyXML struct {
	XMLName xml.Name         `xml:"urn:xmpp:channel-search:0:search result"`
	Items   []channelItemXML `xml:"urn:xmpp:channel-search:0:search item"`
	Set     *channelRSMXML   `xml:"http://jabber.org/protocol/rsm set"`
}

type channelRSMXML struct {
	First struct {
		ID    string `xml:",chardata"`
		Index string `xml:"index,attr"`
	} `xml:"first"`
	Last  string `xml:"last"`
	Count string `xml:"count"`
}

func (c *Client) SearchChannels(ctx context.Context, service string, q ChannelQuery) (ChannelPage, error) {
	const op = "search channels"
	svc, err := jid.Parse(service)
	if err != nil {
		return ChannelPage{}, fmt.Errorf("bisat: %s: address: %w: %w", op, err, ErrInvalidArgument)
	}
	if (q.Text != "") == q.All {
		return ChannelPage{}, fmt.Errorf("bisat: %s: Text and All: %w", op, ErrInvalidArgument)
	}
	if len(q.Text) > maxChannelQueryText || !utf8.ValidString(q.Text) {
		return ChannelPage{}, fmt.Errorf("bisat: %s: Text: %w", op, ErrInvalidArgument)
	}
	if q.Max < 0 || q.Max > maxChannelPage {
		return ChannelPage{}, fmt.Errorf("bisat: %s: Max: %w", op, ErrInvalidArgument)
	}
	if d := c.search.left(svc.String(), time.Now()); d > 0 {
		c.log.Debug("channel search gated", "event", "channel_search_gated", "service", svc, "wait", d)
		return ChannelPage{}, fmt.Errorf("bisat: %s: %w", op, &RateLimitError{RetryAfter: d})
	}
	c.mu.Lock()
	sess := c.sess
	c.mu.Unlock()
	if sess == nil {
		return ChannelPage{}, fmt.Errorf("bisat: %s: %w", op, ErrNotConnected)
	}

	fields := []form.Field{form.Hidden("FORM_TYPE", form.Value(channelSearchFormType))}
	if q.Text != "" {
		fields = append(fields, form.Text("q", form.Value(q.Text)))
	}
	if q.All {
		fields = append(fields, form.Boolean("all", form.Value("true")))
	}
	if q.NoName {
		fields = append(fields, form.Boolean("sinname", form.Value("false")))
	}
	if q.NoDescription {
		fields = append(fields, form.Boolean("sindescription", form.Value("false")))
	}
	if q.Order != "" {
		fields = append(fields, form.List("key", form.Value(q.Order)))
	}
	data, _ := form.New(fields...).Submit()

	var set xml.TokenReader
	if q.Max > 0 || q.After != "" {
		set = (&paging.RequestNext{Max: uint64(q.Max), After: q.After}).TokenReader()
	}
	payload := xmlstream.Wrap(
		xmlstream.MultiReader(set, data),
		xml.StartElement{Name: xml.Name{Space: nsChannelSearch, Local: "search"}},
	)

	var reply channelSearchReplyXML
	if err := sess.UnmarshalIQElement(ctx, payload, stanza.IQ{Type: stanza.GetIQ, To: svc}, &reply); err != nil {
		var ue xml.UnmarshalError
		if errors.As(err, &ue) {
			c.log.Debug("channel search reply does not parse", "event", "channel_search_bad_reply", "service", svc, "err", ue.Error())
			return ChannelPage{}, fmt.Errorf("bisat: %s: %w: %s", op, ErrBadReply, ue.Error())
		}
		var se stanza.Error
		if errors.As(err, &se) && se.App == rateLimitApp {
			d := c.search.limited(svc.String(), retryAfterAttr(se.AppAttr), time.Now())
			c.log.Debug("channel search rate limited", "event", "channel_search_rate_limited", "service", svc, "wait", d)
			return ChannelPage{}, fmt.Errorf("bisat: %s: %w: %w", op, &RateLimitError{RetryAfter: d}, newStanzaError(&se))
		}
		c.log.Debug("channel search failed", "event", "channel_search_failed", "service", svc, "err", err)
		return ChannelPage{}, wrapIQErr(op, err)
	}
	c.search.ok(svc.String())
	if reply.XMLName.Local == "" {
		return ChannelPage{}, fmt.Errorf("bisat: %s: empty result: %w", op, ErrBadReply)
	}
	if len(reply.Items) > maxChannelPage {
		return ChannelPage{}, fmt.Errorf("bisat: %s: %d items: %w", op, len(reply.Items), ErrBadReply)
	}

	page := ChannelPage{Channels: make([]Channel, 0, len(reply.Items)), Total: -1}
	seen := make(map[string]bool, len(reply.Items))
	for _, it := range reply.Items {
		ch, ok := decodeChannel(c, it)
		if !ok {
			continue
		}
		if seen[ch.Address] {
			c.log.Debug("channel item dropped", "event", "channel_item_dropped", "reason", "duplicate")
			continue
		}
		seen[ch.Address] = true
		page.Channels = append(page.Channels, ch)
	}

	if reply.Set != nil {
		if len(reply.Set.First.ID) > maxChannelRSMIDLen || len(reply.Set.Last) > maxChannelRSMIDLen {
			return ChannelPage{}, fmt.Errorf("bisat: %s: rsm ids: %w", op, ErrBadReply)
		}
		page.First, page.Last = reply.Set.First.ID, reply.Set.Last

		if n, err := strconv.ParseInt(strings.TrimSpace(reply.Set.Count), 10, 64); err == nil && n >= 0 && n <= math.MaxInt32 {
			page.Total = int(n)
		} else if reply.Set.Count != "" {
			c.log.Debug("channel search count unusable", "event", "channel_search_count_unusable")
		}
	}

	c.log.Debug("channel search", "event", "channel_search", "service", svc, "items", len(page.Channels))
	return page, nil
}

func decodeChannel(c *Client, it channelItemXML) (ch Channel, ok bool) {
	j, err := jid.Parse(it.Address)
	if err != nil || j.Resourcepart() != "" {
		c.log.Debug("channel item dropped", "event", "channel_item_dropped", "reason", "bad_address")
		return Channel{}, false
	}
	ch.Address = j.Bare().String()
	ch.Name = truncateUTF8(it.Name, maxChannelName)
	if ch.Name != it.Name {
		c.log.Debug("channel field cut", "event", "channel_field_cut", "field", "name")
	}
	ch.Description = truncateUTF8(it.Description, maxChannelDesc)
	if ch.Description != it.Description {
		c.log.Debug("channel field cut", "event", "channel_field_cut", "field", "description")
	}
	var dropped bool
	if ch.Language, dropped = capChannelField(it.Language); dropped {
		c.log.Debug("channel field dropped", "event", "channel_field_dropped", "field", "language")
	}
	if ch.ServiceType, dropped = capChannelField(it.ServiceType); dropped {
		c.log.Debug("channel field dropped", "event", "channel_field_dropped", "field", "service-type")
	}
	ch.Users = parseChannelUsers(it.Users)
	ch.Open = it.Open != nil && !isChannelFalse(strings.TrimSpace(it.Open.Text))
	ch.Anonymity = decodeChannelAnonymity(it.Anonymity)
	return ch, true
}

func isChannelFalse(s string) bool { return s == "false" || s == "0" }

func capChannelField(s string) (out string, dropped bool) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", false
	}
	if len(s) > maxChannelFieldLen || !channelFieldChars(s) {
		return "", true
	}
	return s, false
}

func channelFieldChars(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '-':
		default:
			return false
		}
	}
	return true
}

func parseChannelUsers(s string) int {
	n, err := strconv.Atoi(strings.TrimSpace(s))
	if err != nil || n < 0 {
		return -1
	}
	return n
}

func decodeChannelAnonymity(s string) string {
	switch strings.TrimSpace(s) {
	case "":
		return ""
	case "{urn:xmpp:channel-search:0:anonymity}none":
		return "none"
	case "muc_semianonymous":
		return "semianonymous"
	default:
		return "none"
	}
}

func truncateUTF8(s string, max int) string {
	if len(s) <= max {
		return s
	}
	i := max
	for i > 0 && !utf8.RuneStart(s[i]) {
		i--
	}
	return s[:i]
}
