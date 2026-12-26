// SPDX-License-Identifier: AGPL-3.0-only

package bisat

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

const searchSvc = "search.example.net"

func TestXEP0433_4_2_SubmitFixedForm(t *testing.T) {
	t.Parallel()
	c, peer, d := servedClient(t, testConfig())
	ch := async(func() (ChannelPage, error) {
		return c.SearchChannels(context.Background(), searchSvc, ChannelQuery{Text: "games"})
	})
	q := readIQ(t, d, nsChannelSearch)
	if q.To != searchSvc {
		t.Errorf("search IQ went to %q, want %s", q.To, searchSvc)
	}
	if q.Type != "get" {
		t.Errorf("search IQ type = %q, want get", q.Type)
	}
	for _, want := range []string{channelSearchFormType, `var="q"`, "games", `type="submit"`} {
		if !strings.Contains(q.Inner, want) {
			t.Errorf("search IQ missing %s: %s", want, q.Inner)
		}
	}
	for _, bad := range []string{`var="all"`, `var="sinname"`, `var="sindescription"`, `var="key"`, "<option", "<set", "label="} {
		if strings.Contains(q.Inner, bad) {
			t.Errorf("search IQ has %s, want none: %s", bad, q.Inner)
		}
	}
	replyIQ(t, peer, q, "result", `<result xmlns="urn:xmpp:channel-search:0:search"/>`)
	page, err := wait(t, ch)
	if err != nil {
		t.Fatal(err)
	}
	if page.Channels == nil || len(page.Channels) != 0 {
		t.Fatalf("got %+v, want a non-nil empty page", page.Channels)
	}
}

func TestXEP0433_6_1_FormFields(t *testing.T) {
	t.Parallel()
	c, peer, d := servedClient(t, testConfig())
	ch := async(func() (ChannelPage, error) {
		return c.SearchChannels(context.Background(), searchSvc, ChannelQuery{
			All: true, NoName: true, NoDescription: true, Order: ChannelOrderUsers,
		})
	})
	q := readIQ(t, d, nsChannelSearch)
	for _, want := range []string{
		`<field type="boolean" var="all"><value>true</value></field>`,
		`<field type="boolean" var="sinname"><value>false</value></field>`,
		`<field type="boolean" var="sindescription"><value>false</value></field>`,
		`var="key"`, ChannelOrderUsers,
	} {
		if !strings.Contains(q.Inner, want) {
			t.Errorf("search IQ missing %s: %s", want, q.Inner)
		}
	}
	if strings.Contains(q.Inner, `var="q"`) {
		t.Errorf("search IQ has q, want none: %s", q.Inner)
	}
	replyIQ(t, peer, q, "result", `<result xmlns="urn:xmpp:channel-search:0:search"/>`)
	if _, err := wait(t, ch); err != nil {
		t.Fatal(err)
	}
}

func TestXEP0433_6_1_QueryAllConflict(t *testing.T) {
	t.Parallel()
	c, peer, d := servedClient(t, testConfig())
	cases := []struct {
		name string
		svc  string
		q    ChannelQuery
	}{
		{"text and all", searchSvc, ChannelQuery{Text: "x", All: true}},
		{"neither", searchSvc, ChannelQuery{}},
		{"text too long", searchSvc, ChannelQuery{Text: strings.Repeat("a", 1025)}},
		{"text bad utf8", searchSvc, ChannelQuery{Text: "\xff"}},
		{"max negative", searchSvc, ChannelQuery{Text: "x", Max: -1}},
		{"max too big", searchSvc, ChannelQuery{Text: "x", Max: 1001}},
		{"bad service", "@@", ChannelQuery{Text: "x"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := c.SearchChannels(context.Background(), tc.svc, tc.q)
			if !errors.Is(err, ErrInvalidArgument) {
				t.Fatalf("got %v, want ErrInvalidArgument", err)
			}
		})
	}

	ch := async(func() (DiscoInfo, error) { return c.DiscoInfo(context.Background(), "alice@example.net", "") })
	q := readIQ(t, d, "disco#info")
	replyIQ(t, peer, q, "result", ownDisco())
	if _, err := wait(t, ch); err != nil {
		t.Fatal(err)
	}
}

func TestXEP0433_4_2_2_RSMRequest(t *testing.T) {
	t.Parallel()
	c, peer, d := servedClient(t, testConfig())
	ch := async(func() (ChannelPage, error) {
		return c.SearchChannels(context.Background(), searchSvc, ChannelQuery{Text: "x", Max: 5, After: "x"})
	})
	q := readIQ(t, d, `<set xmlns="http://jabber.org/protocol/rsm"><max>5</max><after>x</after></set>`)
	replyIQ(t, peer, q, "result", `<result xmlns="urn:xmpp:channel-search:0:search"/>`)
	if _, err := wait(t, ch); err != nil {
		t.Fatal(err)
	}
}

func TestXEP0433_4_2_2_RSMResult(t *testing.T) {
	t.Parallel()
	c, peer, d := servedClient(t, testConfig())
	do := func(resultXML string) ChannelPage {
		t.Helper()
		ch := async(func() (ChannelPage, error) {
			return c.SearchChannels(context.Background(), searchSvc, ChannelQuery{Text: "x"})
		})
		q := readIQ(t, d, nsChannelSearch)
		replyIQ(t, peer, q, "result", resultXML)
		page, err := wait(t, ch)
		if err != nil {
			t.Fatal(err)
		}
		return page
	}

	full := do(`<result xmlns="urn:xmpp:channel-search:0:search"><set xmlns="http://jabber.org/protocol/rsm">` +
		`<first>a</first><last>b</last><count>3</count></set></result>`)
	if full.First != "a" || full.Last != "b" || full.Total != 3 {
		t.Fatalf("got %+v, want First a, Last b, Total 3", full)
	}

	noSet := do(`<result xmlns="urn:xmpp:channel-search:0:search"/>`)
	if noSet.First != "" || noSet.Last != "" || noSet.Total != -1 {
		t.Fatalf("got %+v, want First/Last empty, Total -1", noSet)
	}
	if noSet.Channels == nil || len(noSet.Channels) != 0 {
		t.Fatalf("got Channels %#v, want a non-nil empty slice", noSet.Channels)
	}
}

func TestXEP0433_4_2_2_RSMCountUnusable(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name  string
		count string
	}{
		{"not a number", "abc"},
		{"negative", "-5"},
		{"too big", "99999999999999999999999"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			c, peer, d := servedClient(t, testConfig())
			ch := async(func() (ChannelPage, error) {
				return c.SearchChannels(context.Background(), searchSvc, ChannelQuery{Text: "x"})
			})
			q := readIQ(t, d, nsChannelSearch)
			replyIQ(t, peer, q, "result", `<result xmlns="urn:xmpp:channel-search:0:search">`+
				`<item address="room@muc.example.net"/>`+
				`<set xmlns="http://jabber.org/protocol/rsm"><first index="x">a</first><count>`+tc.count+`</count></set>`+
				`</result>`)
			page, err := wait(t, ch)
			if err != nil {
				t.Fatal(err)
			}
			if len(page.Channels) != 1 {
				t.Fatalf("got %d channels, want 1", len(page.Channels))
			}
			if page.Total != -1 {
				t.Fatalf("got Total %d, want -1", page.Total)
			}
			if page.First != "a" {
				t.Fatalf("got First %q, want a (a bad index attribute must not break it)", page.First)
			}
		})
	}
}

func TestXEP0433_6_2_ItemFields(t *testing.T) {
	t.Parallel()
	c, peer, d := servedClient(t, testConfig())
	ch := async(func() (ChannelPage, error) {
		return c.SearchChannels(context.Background(), searchSvc, ChannelQuery{Text: "x"})
	})
	q := readIQ(t, d, nsChannelSearch)
	replyIQ(t, peer, q, "result", `<result xmlns="urn:xmpp:channel-search:0:search">`+
		`<item address="room1@muc.example.net"><name>Room One</name><description>Desc</description>`+
		`<language>en</language><nusers>10</nusers><service-type>xep-0045</service-type>`+
		`<is-open/><anonymity-mode>{urn:xmpp:channel-search:0:anonymity}none</anonymity-mode></item>`+
		`<item address="room2@muc.example.net"><is-open>false</is-open><anonymity-mode>muc_semianonymous</anonymity-mode></item>`+
		`</result>`)
	page, err := wait(t, ch)
	if err != nil {
		t.Fatal(err)
	}
	if len(page.Channels) != 2 {
		t.Fatalf("got %d channels, want 2", len(page.Channels))
	}
	want1 := Channel{Address: "room1@muc.example.net", Name: "Room One", Description: "Desc",
		Language: "en", Users: 10, ServiceType: "xep-0045", Open: true, Anonymity: "none"}
	if page.Channels[0] != want1 {
		t.Fatalf("got %+v, want %+v", page.Channels[0], want1)
	}
	want2 := Channel{Address: "room2@muc.example.net", Users: -1, Open: false, Anonymity: "semianonymous"}
	if page.Channels[1] != want2 {
		t.Fatalf("got %+v, want %+v", page.Channels[1], want2)
	}
}

func TestXEP0433_6_2_BadAddressDropped(t *testing.T) {
	t.Parallel()
	c, peer, d := servedClient(t, testConfig())
	ch := async(func() (ChannelPage, error) {
		return c.SearchChannels(context.Background(), searchSvc, ChannelQuery{Text: "x"})
	})
	q := readIQ(t, d, nsChannelSearch)
	replyIQ(t, peer, q, "result", `<result xmlns="urn:xmpp:channel-search:0:search">`+
		`<item><name>NoAddress</name></item>`+
		`<item address="@@"><name>Bad</name></item>`+
		`<item address="room@muc.example.net/res"><name>HasResource</name></item>`+
		`<item address="good@muc.example.net"><name>Good</name></item>`+
		`<item address="good@muc.example.net"><name>Dup</name></item>`+
		`</result>`)
	page, err := wait(t, ch)
	if err != nil {
		t.Fatal(err)
	}
	if len(page.Channels) != 1 || page.Channels[0].Name != "Good" {
		t.Fatalf("got %+v, want only the Good item kept", page.Channels)
	}
}

func TestXEP0433_6_2_OtherNamespace(t *testing.T) {
	t.Parallel()
	c, peer, d := servedClient(t, testConfig())
	ch := async(func() (ChannelPage, error) {
		return c.SearchChannels(context.Background(), searchSvc, ChannelQuery{Text: "x"})
	})
	q := readIQ(t, d, nsChannelSearch)
	replyIQ(t, peer, q, "result", `<result xmlns="urn:xmpp:channel-search:0:search">`+
		`<item address="room@muc.example.net"><name xmlns="urn:example:v2">x</name></item>`+
		`</result>`)
	page, err := wait(t, ch)
	if err != nil {
		t.Fatal(err)
	}
	if len(page.Channels) != 1 || page.Channels[0].Name != "" {
		t.Fatalf("got Name %q, want empty (a name in another namespace is not ours)", page.Channels[0].Name)
	}
}

func TestXEP0433_6_2_FutureVersionAlongside(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		item string
	}{
		{"ours first", `<item address="a@muc.example.net"><name>Ours</name><name xmlns="urn:example:v2">Future</name></item>`},
		{"other first", `<item address="b@muc.example.net"><name xmlns="urn:example:v2">Future</name><name>Ours</name></item>`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			c, peer, d := servedClient(t, testConfig())
			ch := async(func() (ChannelPage, error) {
				return c.SearchChannels(context.Background(), searchSvc, ChannelQuery{Text: "x"})
			})
			q := readIQ(t, d, nsChannelSearch)
			replyIQ(t, peer, q, "result", `<result xmlns="urn:xmpp:channel-search:0:search">`+tc.item+`</result>`)
			page, err := wait(t, ch)
			if err != nil {
				t.Fatal(err)
			}
			if len(page.Channels) != 1 || page.Channels[0].Name != "Ours" {
				t.Fatalf("got Name %q, want Ours", page.Channels[0].Name)
			}
		})
	}
}

func TestXEP0433_6_2_1_UnknownElements(t *testing.T) {
	t.Parallel()
	c, peer, d := servedClient(t, testConfig())
	ch := async(func() (ChannelPage, error) {
		return c.SearchChannels(context.Background(), searchSvc, ChannelQuery{Text: "x"})
	})
	q := readIQ(t, d, nsChannelSearch)
	replyIQ(t, peer, q, "result", `<result xmlns="urn:xmpp:channel-search:0:search">`+
		`<item address="room@muc.example.net" extra="x"><name>Room</name><future-field>z</future-field></item>`+
		`</result>`)
	page, err := wait(t, ch)
	if err != nil {
		t.Fatal(err)
	}
	if len(page.Channels) != 1 || page.Channels[0].Name != "Room" {
		t.Fatalf("got %+v, want the item kept with Name Room", page.Channels)
	}
}

func TestXEP0433_6_2_1_UnknownAnonymity(t *testing.T) {
	t.Parallel()
	c, peer, d := servedClient(t, testConfig())
	ch := async(func() (ChannelPage, error) {
		return c.SearchChannels(context.Background(), searchSvc, ChannelQuery{Text: "x"})
	})
	q := readIQ(t, d, nsChannelSearch)
	replyIQ(t, peer, q, "result", `<result xmlns="urn:xmpp:channel-search:0:search">`+
		`<item address="room@muc.example.net"><anonymity-mode>{urn:example}x</anonymity-mode></item>`+
		`</result>`)
	page, err := wait(t, ch)
	if err != nil {
		t.Fatal(err)
	}
	if len(page.Channels) != 1 || page.Channels[0].Anonymity != "none" {
		t.Fatalf("got Anonymity %q, want none", page.Channels[0].Anonymity)
	}
}

func TestXEP0433_Hostile(t *testing.T) {
	t.Parallel()

	t.Run("name and description cut", func(t *testing.T) {
		t.Parallel()
		c, peer, d := servedClient(t, testConfig())
		ch := async(func() (ChannelPage, error) {
			return c.SearchChannels(context.Background(), searchSvc, ChannelQuery{Text: "x"})
		})
		q := readIQ(t, d, nsChannelSearch)
		longName := strings.Repeat("€", 2000)
		longDesc := strings.Repeat("€", 3000)
		replyIQ(t, peer, q, "result", `<result xmlns="urn:xmpp:channel-search:0:search">`+
			`<item address="room@muc.example.net"><name>`+longName+`</name><description>`+longDesc+`</description></item>`+
			`</result>`)
		page, err := wait(t, ch)
		if err != nil {
			t.Fatal(err)
		}
		got := page.Channels[0]
		if len(got.Name) > maxChannelName || !utf8.ValidString(got.Name) {
			t.Fatalf("Name cut bad: %d bytes, valid=%v", len(got.Name), utf8.ValidString(got.Name))
		}
		if len(got.Description) > maxChannelDesc || !utf8.ValidString(got.Description) {
			t.Fatalf("Description cut bad: %d bytes, valid=%v", len(got.Description), utf8.ValidString(got.Description))
		}
	})

	t.Run("nusers bad values", func(t *testing.T) {
		t.Parallel()
		c, peer, d := servedClient(t, testConfig())
		ch := async(func() (ChannelPage, error) {
			return c.SearchChannels(context.Background(), searchSvc, ChannelQuery{Text: "x"})
		})
		q := readIQ(t, d, nsChannelSearch)
		replyIQ(t, peer, q, "result", `<result xmlns="urn:xmpp:channel-search:0:search">`+
			`<item address="a@muc.example.net"><nusers>-3</nusers></item>`+
			`<item address="b@muc.example.net"><nusers>x</nusers></item>`+
			`<item address="c@muc.example.net"><nusers>99999999999999999999</nusers></item>`+
			`</result>`)
		page, err := wait(t, ch)
		if err != nil {
			t.Fatal(err)
		}
		for _, got := range page.Channels {
			if got.Users != -1 {
				t.Errorf("%s: Users = %d, want -1", got.Address, got.Users)
			}
		}
	})

	t.Run("language too long", func(t *testing.T) {
		t.Parallel()
		c, peer, d := servedClient(t, testConfig())
		ch := async(func() (ChannelPage, error) {
			return c.SearchChannels(context.Background(), searchSvc, ChannelQuery{Text: "x"})
		})
		q := readIQ(t, d, nsChannelSearch)
		replyIQ(t, peer, q, "result", `<result xmlns="urn:xmpp:channel-search:0:search">`+
			`<item address="a@muc.example.net"><language>`+strings.Repeat("a", 65)+`</language></item>`+
			`</result>`)
		page, err := wait(t, ch)
		if err != nil {
			t.Fatal(err)
		}
		if page.Channels[0].Language != "" {
			t.Fatalf("Language = %q, want empty", page.Channels[0].Language)
		}
	})

	t.Run("language and service-type bad chars", func(t *testing.T) {
		t.Parallel()
		c, peer, d := servedClient(t, testConfig())
		ch := async(func() (ChannelPage, error) {
			return c.SearchChannels(context.Background(), searchSvc, ChannelQuery{Text: "x"})
		})
		q := readIQ(t, d, nsChannelSearch)
		replyIQ(t, peer, q, "result", `<result xmlns="urn:xmpp:channel-search:0:search">`+
			`<item address="a@muc.example.net"><language>en/US</language>`+
			`<service-type>xep 0045</service-type></item></result>`)
		page, err := wait(t, ch)
		if err != nil {
			t.Fatal(err)
		}
		if page.Channels[0].Language != "" {
			t.Fatalf("Language = %q, want empty", page.Channels[0].Language)
		}
		if page.Channels[0].ServiceType != "" {
			t.Fatalf("ServiceType = %q, want empty", page.Channels[0].ServiceType)
		}
	})

	t.Run("too many items", func(t *testing.T) {
		t.Parallel()
		c, peer, d := servedClient(t, testConfig())
		ch := async(func() (ChannelPage, error) {
			return c.SearchChannels(context.Background(), searchSvc, ChannelQuery{Text: "x"})
		})
		q := readIQ(t, d, nsChannelSearch)
		var items strings.Builder
		for i := 0; i < maxChannelPage+1; i++ {
			items.WriteString(`<item address="r`)
			items.WriteString(strconv.Itoa(i))
			items.WriteString(`@muc.example.net"/>`)
		}
		replyIQ(t, peer, q, "result", `<result xmlns="urn:xmpp:channel-search:0:search">`+items.String()+`</result>`)
		if _, err := wait(t, ch); !errors.Is(err, ErrBadReply) {
			t.Fatalf("got %v, want ErrBadReply", err)
		}
	})

	t.Run("rsm last too long", func(t *testing.T) {
		t.Parallel()
		c, peer, d := servedClient(t, testConfig())
		ch := async(func() (ChannelPage, error) {
			return c.SearchChannels(context.Background(), searchSvc, ChannelQuery{Text: "x"})
		})
		q := readIQ(t, d, nsChannelSearch)
		replyIQ(t, peer, q, "result", `<result xmlns="urn:xmpp:channel-search:0:search">`+
			`<set xmlns="http://jabber.org/protocol/rsm"><first>a</first><last>`+strings.Repeat("a", 1025)+`</last></set>`+
			`</result>`)
		if _, err := wait(t, ch); !errors.Is(err, ErrBadReply) {
			t.Fatalf("got %v, want ErrBadReply", err)
		}
	})

	t.Run("rsm first too long", func(t *testing.T) {
		t.Parallel()
		c, peer, d := servedClient(t, testConfig())
		ch := async(func() (ChannelPage, error) {
			return c.SearchChannels(context.Background(), searchSvc, ChannelQuery{Text: "x"})
		})
		q := readIQ(t, d, nsChannelSearch)
		replyIQ(t, peer, q, "result", `<result xmlns="urn:xmpp:channel-search:0:search">`+
			`<set xmlns="http://jabber.org/protocol/rsm"><first>`+strings.Repeat("a", 1025)+`</first><last>b</last></set>`+
			`</result>`)
		if _, err := wait(t, ch); !errors.Is(err, ErrBadReply) {
			t.Fatalf("got %v, want ErrBadReply", err)
		}
	})
}

func TestXEP0433_ErrorReply(t *testing.T) {
	t.Parallel()
	c, peer, d := servedClient(t, testConfig())
	ch := async(func() (ChannelPage, error) {
		return c.SearchChannels(context.Background(), searchSvc, ChannelQuery{Text: "x"})
	})
	q := readIQ(t, d, nsChannelSearch)
	replyIQ(t, peer, q, "error", `<error type="modify"><bad-request xmlns="urn:ietf:params:xml:ns:xmpp-stanzas"/></error>`)
	_, err := wait(t, ch)
	var se *StanzaError
	if !errors.As(err, &se) || se.Condition != "bad-request" {
		t.Fatalf("got %v, want *StanzaError bad-request", err)
	}
}

func TestXEP0433_5_WrongRootBadReply(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name    string
		payload string
	}{
		{"wrong root element", `<foo xmlns="urn:xmpp:channel-search:0:search"/>`},
		{"wrong root namespace", `<result xmlns="urn:x"/>`},
		{"empty IQ result", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			c, peer, d := servedClient(t, testConfig())
			ch := async(func() (ChannelPage, error) {
				return c.SearchChannels(context.Background(), searchSvc, ChannelQuery{Text: "x"})
			})
			q := readIQ(t, d, nsChannelSearch)
			replyIQ(t, peer, q, "result", tc.payload)
			if _, err := wait(t, ch); !errors.Is(err, ErrBadReply) {
				t.Fatalf("got %v, want ErrBadReply", err)
			}
		})
	}
}

func TestXEP0433_5_RetryAfter(t *testing.T) {
	t.Parallel()
	c, peer, d := servedClient(t, testConfig())
	ch := async(func() (ChannelPage, error) {
		return c.SearchChannels(context.Background(), searchSvc, ChannelQuery{Text: "x"})
	})
	q := readIQ(t, d, nsChannelSearch)
	replyIQ(t, peer, q, "error", `<error type="wait"><resource-constraint xmlns="urn:ietf:params:xml:ns:xmpp-stanzas"/>`+
		`<rate-limit xmlns="urn:xmpp:channel-search:0:error" retry-after="60"/></error>`)
	_, err := wait(t, ch)
	if !errors.Is(err, ErrRateLimited) {
		t.Fatalf("got %v, want ErrRateLimited", err)
	}
	var re *RateLimitError
	if !errors.As(err, &re) || re.RetryAfter != 60*time.Second {
		t.Fatalf("got %v, want *RateLimitError 60s", err)
	}
	var se *StanzaError
	if !errors.As(err, &se) || se.App != "rate-limit" {
		t.Fatalf("got %v, want *StanzaError App rate-limit", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	_, err = c.SearchChannels(ctx, searchSvc, ChannelQuery{Text: "x"})
	if !errors.As(err, &re) || re.RetryAfter <= 0 || re.RetryAfter > 60*time.Second {
		t.Fatalf("second call: got %v, want *RateLimitError 0 < wait <= 60s", err)
	}

	ch2 := async(func() (ChannelPage, error) {
		return c.SearchChannels(context.Background(), "search2.example.net", ChannelQuery{Text: "x"})
	})
	q2 := readIQ(t, d, nsChannelSearch)
	replyIQ(t, peer, q2, "result", `<result xmlns="urn:xmpp:channel-search:0:search"/>`)
	if _, err := wait(t, ch2); err != nil {
		t.Fatal(err)
	}

	ch3 := async(func() (DiscoInfo, error) { return c.DiscoInfo(context.Background(), "alice@example.net", "") })
	q3 := readIQ(t, d, "disco#info")
	replyIQ(t, peer, q3, "result", ownDisco())
	if _, err := wait(t, ch3); err != nil {
		t.Fatal(err)
	}
}

func TestXEP0433_5_Backoff(t *testing.T) {
	t.Parallel()
	var g searchGate
	now := time.Unix(0, 0)

	want := []time.Duration{
		5 * time.Second,
		10 * time.Second,
		20 * time.Second,
		40 * time.Second,
		80 * time.Second,
		160 * time.Second,
		5 * time.Minute,
	}
	for i, w := range want {
		if d := g.limited("svc", "abc", now); d != w {
			t.Fatalf("hit %d (abc): got %v, want %v", i, d, w)
		}
	}

	if d := g.limited("svc", "-1", now); d != searchBackoffMax {
		t.Fatalf("-1: got %v, want %v", d, searchBackoffMax)
	}

	if d := g.limited("svc", "999999999", now); d != 24*time.Hour {
		t.Fatalf("999999999: got %v, want 24h", d)
	}

	for _, v := range []string{"9223372037", "18446744074", "9223372036854775807"} {
		if d := g.limited("svc", v, now); d != 24*time.Hour {
			t.Fatalf("retry-after=%s: got %v, want 24h", v, d)
		}
	}
	if d := g.limited("svc", "abc", now); d != searchBackoffMax {
		t.Fatalf("after retry-after: got %v, want still capped %v", d, searchBackoffMax)
	}

	g.ok("svc")
	if d := g.limited("svc", "abc", now); d != searchBackoffBase {
		t.Fatalf("after ok: got %v, want %v", d, searchBackoffBase)
	}
}

func TestXEP0433_4_2_2_AppCondition(t *testing.T) {
	t.Parallel()
	c, peer, d := servedClient(t, testConfig())
	ch := async(func() (ChannelPage, error) {
		return c.SearchChannels(context.Background(), searchSvc, ChannelQuery{Text: "x"})
	})
	q := readIQ(t, d, nsChannelSearch)
	replyIQ(t, peer, q, "error", `<error type="modify"><bad-request xmlns="urn:ietf:params:xml:ns:xmpp-stanzas"/>`+
		`<text xmlns="urn:ietf:params:xml:ns:xmpp-stanzas">Search terms must have at least three characters.</text>`+
		`<invalid-search-terms xmlns="urn:xmpp:channel-search:0:error"/></error>`)
	_, err := wait(t, ch)
	var se *StanzaError
	if !errors.As(err, &se) || se.Condition != "bad-request" || se.App != "invalid-search-terms" ||
		!strings.Contains(se.Text, "three characters") {
		t.Fatalf("got %v, want *StanzaError bad-request/invalid-search-terms with text", err)
	}
	if errors.Is(err, ErrRateLimited) {
		t.Fatalf("got ErrRateLimited, want none")
	}

	ch2 := async(func() (ChannelPage, error) {
		return c.SearchChannels(context.Background(), searchSvc, ChannelQuery{Text: "x"})
	})
	q2 := readIQ(t, d, nsChannelSearch)
	replyIQ(t, peer, q2, "result", `<result xmlns="urn:xmpp:channel-search:0:search"/>`)
	if _, err := wait(t, ch2); err != nil {
		t.Fatal(err)
	}
}
