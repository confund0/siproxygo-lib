// SPDX-License-Identifier: AGPL-3.0-only

package omemo_test

import (
	"bytes"
	"encoding/base64"
	"encoding/xml"
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/confund0/siproxygo-lib/internal/omemo"
)

func TestAxolotl_DeviceListXML(t *testing.T) {
	want := omemo.AxolotlDeviceList{Devices: []omemo.ListedDevice{{ID: 12345}, {ID: 4223}}}
	b, err := xml.Marshal(want)
	if err != nil {
		t.Fatal(err)
	}
	const wire = `<list xmlns="eu.siacs.conversations.axolotl"><device id="12345"></device><device id="4223"></device></list>`
	if string(b) != wire {
		t.Fatalf("got %s, want %s", b, wire)
	}
	var got omemo.AxolotlDeviceList
	if err := xml.Unmarshal(b, &got); err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("round trip: got %+v, %v; want %+v", got, err, want)
	}

	b, err = xml.Marshal(omemo.AxolotlDeviceList{Devices: []omemo.ListedDevice{{ID: 7, Label: "l", LabelSig: "s"}}})
	if err != nil || strings.Contains(string(b), "label") {
		t.Fatalf("labels written: %s, %v", b, err)
	}

	in := `<list xmlns="eu.siacs.conversations.axolotl"><device id="x"/><device/>` +
		`<device id="4294967296"/><other/><device id="7" label="l"/></list>`
	got = omemo.AxolotlDeviceList{}
	if err := xml.Unmarshal([]byte(in), &got); err != nil {
		t.Fatal(err)
	}
	if want := (omemo.AxolotlDeviceList{Devices: []omemo.ListedDevice{{ID: 7}}}); !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v, want %+v", got, want)
	}

	for _, in := range []string{`<list xmlns="urn:x"/>`, `<devices xmlns="eu.siacs.conversations.axolotl"/>`} {
		if err := xml.Unmarshal([]byte(in), &got); !errors.Is(err, omemo.ErrMalformed) {
			t.Errorf("%s: err = %v, want ErrMalformed", in, err)
		}
	}
}

func TestAxolotl_BundleXML(t *testing.T) {
	key := func(b byte) []byte { return bytes.Repeat([]byte{b}, 32) }
	want := omemo.AxolotlBundle{
		IK: key(1), SPKID: 1, SPK: key(2), SPKSig: bytes.Repeat([]byte{3}, 64),
		PreKeys: []omemo.BundlePreKey{{ID: 1, Pub: key(4)}, {ID: 1<<31 - 1, Pub: key(5)}},
	}
	b, err := xml.Marshal(want)
	if err != nil {
		t.Fatal(err)
	}
	b64 := func(b []byte) string { return base64.StdEncoding.EncodeToString(b) }
	wk := func(b byte) string { return b64(append([]byte{5}, key(b)...)) }
	head := `<bundle xmlns="eu.siacs.conversations.axolotl"><signedPreKeyPublic signedPreKeyId="1">` + wk(2) +
		`</signedPreKeyPublic><signedPreKeySignature>` + b64(want.SPKSig) + `</signedPreKeySignature><identityKey>` +
		wk(1) + `</identityKey><prekeys><preKeyPublic preKeyId="1">` + wk(4) + `</preKeyPublic>`
	if !strings.HasPrefix(string(b), head) {
		t.Fatalf("got %s, want it to start with %s", b, head)
	}
	var got omemo.AxolotlBundle
	if err := xml.Unmarshal(b, &got); err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("round trip: got %+v, %v; want %+v", got, err, want)
	}

	spk := `<signedPreKeyPublic signedPreKeyId="1">` + wk(2) + `</signedPreKeyPublic>`
	spks := `<signedPreKeySignature>` + b64(want.SPKSig) + `</signedPreKeySignature>`
	ik := `<identityKey>` + wk(1) + `</identityKey>`
	pks := `<prekeys><preKeyPublic preKeyId="1">` + wk(4) + `</preKeyPublic></prekeys>`
	bundle := func(children ...string) string {
		return `<bundle xmlns="eu.siacs.conversations.axolotl">` + strings.Join(children, "") + `</bundle>`
	}

	in := bundle(spk, spks, ik, `<prekeys><preKeyPublic preKeyId="x">`+wk(4)+`</preKeyPublic>`+
		`<preKeyPublic preKeyId="2">`+b64(key(4))+`</preKeyPublic><preKeyPublic preKeyId="3">*</preKeyPublic>`+
		`<preKeyPublic>`+wk(4)+`</preKeyPublic><preKeyPublic preKeyId="9">`+wk(9)+`</preKeyPublic></prekeys>`)
	if err := xml.Unmarshal([]byte(in), &got); err != nil || len(got.PreKeys) != 1 || got.PreKeys[0].ID != 9 {
		t.Fatalf("bad prekeys: got %+v, %v; want PreKey 9 only", got.PreKeys, err)
	}
	for name, in := range map[string]string{
		"no identityKey":   bundle(spk, spks, pks),
		"no spk":           bundle(spks, ik, pks),
		"no signature":     bundle(spk, ik, pks),
		"32-byte key":      bundle(spk, spks, `<identityKey>`+b64(key(1))+`</identityKey>`, pks),
		"type byte 0x06":   bundle(spk, spks, `<identityKey>`+b64(append([]byte{6}, key(1)...))+`</identityKey>`, pks),
		"bad base64":       bundle(spk, spks, `<identityKey>!!</identityKey>`, pks),
		"bad spk base64":   bundle(`<signedPreKeyPublic signedPreKeyId="1">*</signedPreKeyPublic>`, spks, ik, pks),
		"bad sig base64":   bundle(spk, `<signedPreKeySignature>*</signedPreKeySignature>`, ik, pks),
		"bad spk id":       bundle(`<signedPreKeyPublic signedPreKeyId="0">`+wk(2)+`</signedPreKeyPublic>`, spks, ik, pks),
		"other element":    `<bundle xmlns="urn:x">` + spk + spks + ik + pks + `</bundle>`,
		"omemo:2 children": `<bundle xmlns="eu.siacs.conversations.axolotl"><spk id="1">` + wk(2) + `</spk></bundle>`,
	} {
		if err := xml.Unmarshal([]byte(in), &got); !errors.Is(err, omemo.ErrMalformed) {
			t.Errorf("%s: err = %v, want ErrMalformed", name, err)
		}
	}
}
