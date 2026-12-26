// Copyright 2022 The Mellium Contributors.
// Use of this source code is governed by the BSD 2-clause
// license that can be found in the LICENSE file.

package bookmarks_test

import (
	"testing"

	"github.com/confund0/siproxygo-lib/internal/xmpp/bookmarks"
	"github.com/confund0/siproxygo-lib/internal/xmpp/internal/xmpptest"
)

var marshalTestCases = []xmpptest.EncodingTestCase{
	0: {
		Value: &bookmarks.Channel{},
		XML:   `<conference xmlns="urn:xmpp:bookmarks:1" autojoin="false"></conference>`,
	},
	1: {
		NoMarshal: true,
		Value:     &bookmarks.Channel{Autojoin: true},
		XML:       `<conference xmlns="urn:xmpp:bookmarks:1" autojoin="1"></conference>`,
	},
	2: {
		Value: &bookmarks.Channel{
			Autojoin:   true,
			Name:       "name",
			Nick:       "nick",
			Password:   "pass",
			Extensions: []byte("ext"),
		},
		XML: `<conference xmlns="urn:xmpp:bookmarks:1" autojoin="true" name="name"><nick xmlns="urn:xmpp:bookmarks:1">nick</nick><password xmlns="urn:xmpp:bookmarks:1">pass</password><extensions xmlns="urn:xmpp:bookmarks:1">ext</extensions></conference>`,
	},
	3: {
		Value: &bookmarks.Channel{
			Autojoin:   true,
			Name:       "name",
			Nick:       "nick",
			Password:   "pass",
			Extensions: []byte("ext"),
		},
		XML: `<conference xmlns="urn:xmpp:bookmarks:1" autojoin="true" name="name"><nick xmlns="urn:xmpp:bookmarks:1">nick</nick><password xmlns="urn:xmpp:bookmarks:1">pass</password><extensions xmlns="urn:xmpp:bookmarks:1">ext</extensions></conference>`,
	},
}

func TestEncode(t *testing.T) {
	xmpptest.RunEncodingTests(t, marshalTestCases)
}
