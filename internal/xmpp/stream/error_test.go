// Copyright 2015 The Mellium Contributors.
// Use of this source code is governed by the BSD 2-clause
// license that can be found in the LICENSE file.

package stream_test

import (
	"encoding/xml"
	"errors"
	"fmt"
	"net"
	"reflect"
	"testing"

	"github.com/confund0/siproxygo-lib/internal/xmpp/stream"
	"mellium.im/xmlstream"
)

var (
	_ error               = (*stream.Error)(nil)
	_ error               = stream.Error{}
	_ xml.Marshaler       = (*stream.Error)(nil)
	_ xml.Marshaler       = stream.Error{}
	_ xml.Unmarshaler     = (*stream.Error)(nil)
	_ xmlstream.Marshaler = (*stream.Error)(nil)
	_ xmlstream.WriterTo  = (*stream.Error)(nil)
)

func TestCompare(t *testing.T) {
	hostGoneApp := stream.HostGone.ApplicationError(xmlstream.Wrap(nil, xml.StartElement{}))
	//lint:ignore SA1032 false positive
	if !errors.Is(hostGoneApp, stream.HostGone) || !errors.Is(stream.HostGone, hostGoneApp) {
		t.Errorf("did not expect adding application error to affect comparison")
	}
	if errors.Is(stream.HostGone, stream.BadNamespacePrefix) {
		t.Errorf("did not expect two errors with different names to be equivalent")
	}
	//lint:ignore SA1032 false positive
	if !errors.Is(stream.HostGone, stream.Error{}) {
		t.Errorf("expected empty stream error to compare to any other stream error")
	}
}

func TestMarshal(t *testing.T) {
	marshalTests := [...]struct {
		se  stream.Error
		xml string
		err bool
	}{
		0: {

			se:  stream.SeeOtherHostError(&net.IPAddr{IP: net.ParseIP("::1")}),
			xml: `<error xmlns="http://etherx.jabber.org/streams"><see-other-host xmlns="urn:ietf:params:xml:ns:xmpp-streams">[::1]</see-other-host></error>`,
			err: false,
		},
		1: {

			se:  stream.SeeOtherHostError(&net.TCPAddr{IP: net.ParseIP("::1"), Port: 5222}),
			xml: `<error xmlns="http://etherx.jabber.org/streams"><see-other-host xmlns="urn:ietf:params:xml:ns:xmpp-streams">[::1]:5222</see-other-host></error>`,
			err: false,
		},
		2: {

			se:  stream.SeeOtherHostError(&net.IPAddr{IP: net.ParseIP("127.0.0.1")}),
			xml: `<error xmlns="http://etherx.jabber.org/streams"><see-other-host xmlns="urn:ietf:params:xml:ns:xmpp-streams">127.0.0.1</see-other-host></error>`,
			err: false,
		},
		3: {
			se:  stream.Error{Err: "unsupported-encoding", Content: "test"},
			xml: `<error xmlns="http://etherx.jabber.org/streams"><unsupported-encoding xmlns="urn:ietf:params:xml:ns:xmpp-streams">test</unsupported-encoding></error>`,
		},
		4: {
			se:  stream.UnsupportedEncoding.ApplicationError(xmlstream.Token(xml.CharData("test"))),
			xml: `<error xmlns="http://etherx.jabber.org/streams"><unsupported-encoding xmlns="urn:ietf:params:xml:ns:xmpp-streams"></unsupported-encoding>test</error>`,
		},
		5: {
			se:  stream.Error{Err: "unsupported-encoding", Content: "foo"}.ApplicationError(xmlstream.Token(xml.CharData("test"))),
			xml: `<error xmlns="http://etherx.jabber.org/streams"><unsupported-encoding xmlns="urn:ietf:params:xml:ns:xmpp-streams">foo</unsupported-encoding>test</error>`,
		},
		6: {
			se: stream.Error{Err: "undefined-condition", Text: []struct {
				Lang  string
				Value string
			}{{
				Lang:  "en",
				Value: "some value",
			}, {
				Value: "some error",
			}}},
			xml: `<error xmlns="http://etherx.jabber.org/streams"><undefined-condition xmlns="urn:ietf:params:xml:ns:xmpp-streams"></undefined-condition><text xmlns="urn:ietf:params:xml:ns:xmpp-streams" xml:lang="en">some value</text><text xmlns="urn:ietf:params:xml:ns:xmpp-streams">some error</text></error>`,
		},
	}

	for i, tc := range marshalTests {
		t.Run(fmt.Sprintf("%d", i), func(t *testing.T) {
			xb, err := xml.Marshal(tc.se)
			switch xbs := string(xb); {
			case tc.err && err == nil:
				t.Errorf("expected marshaling to fail")
				return
			case !tc.err && err != nil:
				t.Errorf("did not expect error, got=%v", err)
				return
			case err != nil:
				return
			case xbs != tc.xml:
				t.Errorf("bad output:\nwant=`%s`,\n got=`%s`", tc.xml, xbs)
			}
		})
	}
}

var unmarshalTests = [...]struct {
	xml string
	se  stream.Error
	err bool
}{
	0: {
		xml: `<stream:error><restricted-xml xmlns="urn:ietf:params:xml:ns:xmpp-streams"></restricted-xml></stream:error>`,
		se:  stream.RestrictedXML,
		err: false,
	},
	1: {
		xml: `<stream:error></a>`,
		se:  stream.RestrictedXML,
		err: true,
	},
	2: {
		xml: `<error xmlns="http://etherx.jabber.org/streams"><undefined-condition xmlns="urn:ietf:params:xml:ns:xmpp-streams"></undefined-condition><text xmlns="urn:ietf:params:xml:ns:xmpp-streams" xml:lang="en">some value</text><text xmlns="urn:ietf:params:xml:ns:xmpp-streams">some error</text></error>`,
		se: stream.Error{Err: "undefined-condition", Text: []struct {
			Lang  string
			Value string
		}{{
			Lang:  "en",
			Value: "some value",
		}, {
			Value: "some error",
		}}},
	},
	3: {
		xml: `<stream:error><see-other-host xmlns='urn:ietf:params:xml:ns:xmpp-streams'>127.0.0.1</see-other-host></stream:error>`,
		se:  stream.Error{Err: "see-other-host", Content: "127.0.0.1"},
		err: false,
	},
}

func TestUnmarshal(t *testing.T) {
	for i, test := range unmarshalTests {
		t.Run(fmt.Sprintf("%d", i), func(t *testing.T) {
			s := stream.Error{}
			err := xml.Unmarshal([]byte(test.xml), &s)
			switch {
			case test.err && err == nil:
				t.Errorf("expected unmarshaling error for `%v` to fail", test.xml)
				return
			case !test.err && err != nil:
				t.Errorf("unexpected error: %v", err)
				return
			case !reflect.DeepEqual(test.se.Text, s.Text):
				t.Errorf("invalid value for Text:\nwant=%+v\n got=%+v", test.se.Text, s.Text)
				return
			case test.se.Content != s.Content:
				t.Errorf("expected Content `%#v` but got `%#v`", test.se.Content, s.Content)
				return
			case err != nil:
				return
			case s.Err != test.se.Err:
				t.Errorf("expected Err `%#v` but got `%#v`", test.se, s)
				return
			}
		})
	}
}

func TestErrorAppSpecificCondition(t *testing.T) {
	const in = `<stream:error xmlns:stream='http://etherx.jabber.org/streams'>` +
		`<conflict xmlns='urn:ietf:params:xml:ns:xmpp-streams'/>` +
		`<x xmlns='app'/>` +
		`<text xmlns='urn:ietf:params:xml:ns:xmpp-streams'>gone</text>` +
		`</stream:error>`
	s := stream.Error{}
	if err := xml.Unmarshal([]byte(in), &s); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if s.Err != "conflict" {
		t.Errorf("wrong Err: want=conflict, got=%q", s.Err)
	}
	if len(s.Text) != 1 || s.Text[0].Value != "gone" {
		t.Errorf("wrong Text: want one entry gone, got=%+v", s.Text)
	}
}

func TestErrorReturnsCondition(t *testing.T) {
	if stream.RestrictedXML.Error() != "restricted-xml" {
		t.Error("error should return the error condition")
	}
}

func TestRFC6120_4_9_2_UnknownConditionIsUndefined(t *testing.T) {
	for name, in := range map[string]string{
		"unknown": `<stream:error xmlns:stream='http://etherx.jabber.org/streams'><new-thing xmlns='urn:ietf:params:xml:ns:xmpp-streams'/></stream:error>`,
		"empty":   `<stream:error xmlns:stream='http://etherx.jabber.org/streams'><text xmlns='urn:ietf:params:xml:ns:xmpp-streams'>gone</text></stream:error>`,
		"known":   `<stream:error xmlns:stream='http://etherx.jabber.org/streams'><conflict xmlns='urn:ietf:params:xml:ns:xmpp-streams'/></stream:error>`,
	} {
		t.Run(name, func(t *testing.T) {
			want := stream.UndefinedCondition.Err
			if name == "known" {
				want = stream.Conflict.Err
			}
			s := stream.Error{}
			if err := xml.Unmarshal([]byte(in), &s); err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if s.Err != want {
				t.Errorf("wrong Err: want=%q, got=%q", want, s.Err)
			}
		})
	}
}
