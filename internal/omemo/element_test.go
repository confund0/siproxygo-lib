// SPDX-License-Identifier: AGPL-3.0-only

package omemo_test

import (
	"bytes"
	"encoding/xml"
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/confund0/siproxygo-lib/internal/omemo"
)

func marshal(t *testing.T, e omemo.Encrypted) string {
	t.Helper()
	var buf bytes.Buffer
	if err := xml.NewEncoder(&buf).Encode(e); err != nil {
		t.Fatal(err)
	}
	return buf.String()
}

func unmarshal(s string) (omemo.Encrypted, error) {
	var e omemo.Encrypted
	err := xml.Unmarshal([]byte(s), &e)
	return e, err
}

func TestXEP0384_5_5_3_EncryptedRoundTrip(t *testing.T) {
	want := omemo.Encrypted{
		SID: 27183,
		Keys: []omemo.Keys{
			{JID: "juliet@capulet.lit", Key: []omemo.Key{{RID: 31415, Data: []byte{1, 2, 3}}}},
			{JID: "romeo@montague.lit", Key: []omemo.Key{
				{RID: 1337, Data: []byte{4}},
				{RID: 1<<31 - 1, KEX: true, Data: []byte{5, 6}},
			}},
		},
		Payload: []byte("payload"),
	}
	s := marshal(t, want)
	if strings.Count(s, "kex=") != 1 || !strings.Contains(s, `kex="true"`) {
		t.Errorf("kex written wrong: %s", s)
	}
	got, err := unmarshal(s)
	if err != nil {
		t.Fatalf("unmarshal %s: %v", s, err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v, want %+v", got, want)
	}
}

const example = `<encrypted xmlns='urn:xmpp:omemo:2'>
    <header sid='27183'>
      <keys jid='juliet@capulet.lit'>
        <key rid='31415'>AQID</key>
      </keys>
      <keys jid='romeo@montague.lit'>
        <key rid='1337'>BAUG</key>
        <key kex='true' rid='12321'>BwgJ</key>
        <!-- ... -->
      </keys>
    </header>
    <payload>
      cGF5bG9h
      ZA==
    </payload>
  </encrypted>`

func TestXEP0384_5_5_3_ParseExample(t *testing.T) {
	got, err := unmarshal(example)
	if err != nil {
		t.Fatal(err)
	}
	want := omemo.Encrypted{
		SID: 27183,
		Keys: []omemo.Keys{
			{JID: "juliet@capulet.lit", Key: []omemo.Key{{RID: 31415, Data: []byte{1, 2, 3}}}},
			{JID: "romeo@montague.lit", Key: []omemo.Key{
				{RID: 1337, Data: []byte{4, 5, 6}},
				{RID: 12321, KEX: true, Data: []byte{7, 8, 9}},
			}},
		},
		Payload: []byte("payload"),
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v, want %+v", got, want)
	}
}

func TestXEP0384_5_5_3_EmptyNoPayload(t *testing.T) {
	e := omemo.Encrypted{SID: 1, Keys: []omemo.Keys{{JID: "a@b", Key: []omemo.Key{{RID: 2, Data: []byte{1}}}}}}
	s := marshal(t, e)
	if strings.Contains(s, "payload") {
		t.Errorf("empty message has a payload: %s", s)
	}
	got, err := unmarshal(s)
	if err != nil {
		t.Fatal(err)
	}
	if got.Payload != nil {
		t.Errorf("payload %v, want nil", got.Payload)
	}

	got, err = unmarshal(`<encrypted xmlns='urn:xmpp:omemo:2'><header sid='1'><keys jid='a@b'><key rid='2'>AQ==</key></keys></header><payload/></encrypted>`)
	if err != nil {
		t.Fatal(err)
	}
	if got.Payload == nil {
		t.Error("empty <payload/> read as no payload")
	}
}

func TestXEP0384_5_5_3_KexDefaultFalse(t *testing.T) {
	for kex, want := range map[string]bool{"": false, "kex='false'": false, "kex='0'": false, "kex='true'": true, "kex='1'": true} {
		got, err := unmarshal(`<encrypted xmlns='urn:xmpp:omemo:2'><header sid='1'><keys jid='a@b'><key rid='2' ` + kex + `>AQ==</key></keys></header></encrypted>`)
		if err != nil {
			t.Fatalf("%q: %v", kex, err)
		}
		if got.Keys[0].Key[0].KEX != want {
			t.Errorf("%q: kex %v, want %v", kex, got.Keys[0].Key[0].KEX, want)
		}
	}
}

func TestXEP0384_5_5_3_Malformed(t *testing.T) {
	const keys = `<keys jid='a@b'><key rid='2'>AQ==</key></keys>`
	for name, s := range map[string]string{
		"no header":       `<payload>AQ==</payload>`,
		"sid 0":           `<header sid='0'>` + keys + `</header>`,
		"sid 2^31":        `<header sid='2147483648'>` + keys + `</header>`,
		"sid missing":     `<header>` + keys + `</header>`,
		"rid 0":           `<header sid='1'><keys jid='a@b'><key rid='0'>AQ==</key></keys></header>`,
		"rid 2^31":        `<header sid='1'><keys jid='a@b'><key rid='2147483648'>AQ==</key></keys></header>`,
		"no keys":         `<header sid='1'/>`,
		"keys no jid":     `<header sid='1'><keys><key rid='2'>AQ==</key></keys></header>`,
		"keys no key":     `<header sid='1'>` + keys + `<keys jid='c@d'/></header>`,
		"bad key b64":     `<header sid='1'><keys jid='a@b'><key rid='2'>!!</key></keys></header>`,
		"bad payload b64": `<header sid='1'>` + keys + `</header><payload>!!</payload>`,
	} {
		_, err := unmarshal(`<encrypted xmlns='urn:xmpp:omemo:2'>` + s + `</encrypted>`)
		if !errors.Is(err, omemo.ErrMalformed) {
			t.Errorf("%s: err %v, want ErrMalformed", name, err)
		}
	}
}

func TestXEP0384_5_6_KeyForOwnDevice(t *testing.T) {
	e, err := unmarshal(example)
	if err != nil {
		t.Fatal(err)
	}
	k, ok := e.KeyFor("romeo@montague.lit", 12321)
	if !ok || !k.KEX || !bytes.Equal(k.Data, []byte{7, 8, 9}) {
		t.Errorf("hit: %+v, %v", k, ok)
	}
	if _, ok := e.KeyFor("juliet@capulet.lit", 12321); ok {
		t.Error("key found for the wrong jid")
	}
	if _, ok := e.KeyFor("romeo@montague.lit", 31415); ok {
		t.Error("key found for the wrong rid")
	}
}
