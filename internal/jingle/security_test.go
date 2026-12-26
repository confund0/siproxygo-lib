// SPDX-License-Identifier: AGPL-3.0-only

package jingle

import (
	"encoding/xml"
	"regexp"
	"testing"

	"github.com/confund0/siproxygo-lib/internal/omemo"
)

const securityExample396 = `<security xmlns='urn:xmpp:jingle:jet:0'
          name='a-file-offer'
          cipher='urn:xmpp:ciphers:aes-128-gcm-nopadding'
          type='eu.siacs.conversations.axolotl'>
  <encrypted xmlns='eu.siacs.conversations.axolotl'>
    <header sid='27183'>
      <key rid='31415'>AQIDBA==</key>
      <key prekey='true' rid='12321'>BQYHCA==</key>
      <iv>AAECAwQFBgcICQoL</iv>
    </header>
  </encrypted>
</security>`

var doubledXMLNS = regexp.MustCompile(`<[a-zA-Z:]+[^>]*xmlns="[^"]*"[^>]*xmlns="[^"]*"`)

func TestXEP0391_4_1_SecurityRoundTrip(t *testing.T) {
	var sec Security
	if err := xml.Unmarshal([]byte(securityExample396), &sec); err != nil {
		t.Fatal(err)
	}
	if sec.Name != "a-file-offer" || sec.Cipher != CipherAES128GCM || sec.Type != "eu.siacs.conversations.axolotl" {
		t.Fatalf("attrs = %+v", sec)
	}
	e, err := omemo.ParseAxolotlElement(sec.Envelope)
	if err != nil {
		t.Fatalf("ParseAxolotlElement: %v", err)
	}
	if e.SID != 27183 || len(e.Keys) != 1 || len(e.Keys[0].Key) != 2 {
		t.Fatalf("envelope = %+v", e)
	}

	out, err := xml.Marshal(sec)
	if err != nil {
		t.Fatal(err)
	}
	if doubledXMLNS.Match(out) {
		t.Fatalf("doubled xmlns in output: %s", out)
	}

	var sec2 Security
	if err := xml.Unmarshal(out, &sec2); err != nil {
		t.Fatal(err)
	}
	if sec2.Name != sec.Name || sec2.Cipher != sec.Cipher || sec2.Type != sec.Type {
		t.Fatalf("second parse attrs = %+v, want %+v", sec2, sec)
	}
	e2, err := omemo.ParseAxolotlElement(sec2.Envelope)
	if err != nil {
		t.Fatalf("ParseAxolotlElement after re-marshal: %v", err)
	}
	if e2.SID != e.SID || len(e2.Keys) != 1 || len(e2.Keys[0].Key) != len(e.Keys[0].Key) {
		t.Fatalf("second envelope = %+v, want %+v", e2, e)
	}
}
