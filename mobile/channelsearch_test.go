// SPDX-License-Identifier: AGPL-3.0-only

package mobile

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/confund0/siproxygo-lib"
)

func TestChannelPageToJSON(t *testing.T) {
	for _, tc := range []struct {
		page bisat.ChannelPage
		want string
	}{
		{bisat.ChannelPage{
			Channels: []bisat.Channel{{Address: "coven@conference.localhost", Name: "The Coven",
				Description: "d", Language: "en", Users: -1, ServiceType: "text", Open: true, Anonymity: "none"}},
			First: "1", Last: "2", Total: 5,
		}, `{"channels":[{"address":"coven@conference.localhost","name":"The Coven","description":"d",` +
			`"language":"en","users":-1,"serviceType":"text","open":true,"anonymity":"none"}],` +
			`"first":"1","last":"2","total":5}`},
		{bisat.ChannelPage{Total: -1}, `{"channels":[],"first":"","last":"","total":-1}`},
	} {
		b, err := json.Marshal(channelPageToJSON(tc.page))
		if err != nil {
			t.Fatalf("marshal: %v", err)
		}
		if string(b) != tc.want {
			t.Fatalf("got  %s\nwant %s", b, tc.want)
		}
	}
}

func TestSearchChannels_BadQuery(t *testing.T) {
	c, l := newRoomDiscoTestClient(t)
	id := c.SearchChannels("conference.localhost", "{")
	r := waitRosterResult(t, l, id, 2*time.Second)
	if r.Error == nil || r.Error.Code != "invalidArgument" {
		t.Fatalf("error = %v, want code invalidArgument", r.Error)
	}
}

func TestSearchChannels_NotConnected(t *testing.T) {
	c, l := newRoomDiscoTestClient(t)
	id := c.SearchChannels("conference.localhost", "{}")
	r := waitRosterResult(t, l, id, 2*time.Second)
	if r.Error == nil || r.Error.Code != "notConnected" {
		t.Fatalf("error = %v, want code notConnected", r.Error)
	}
}
