// SPDX-License-Identifier: AGPL-3.0-only

package omemo_test

import (
	"encoding/xml"
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/confund0/siproxygo-lib/internal/omemo"
)

func TestOMEMO2_DeviceListXML(t *testing.T) {
	want := omemo.DeviceList{Devices: []omemo.ListedDevice{
		{ID: 12345, Label: "Dino on <laptop>", LabelSig: "c2ln"},
		{ID: 4223},
	}}
	b, err := xml.Marshal(want)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(string(b), `<devices xmlns="urn:xmpp:omemo:2"><device id="12345" label=`) {
		t.Fatalf("got %s", b)
	}
	var got omemo.DeviceList
	if err := xml.Unmarshal(b, &got); err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("round trip: got %+v, %v; want %+v", got, err, want)
	}

	in := `<devices xmlns="urn:xmpp:omemo:2" x="1"><device id="x"/><device id="0"/><device/>` +
		`<device id="4294967296"/><other/><device id="7" label="l" labelsig="s" extra="e"/>` +
		`<device id="4294967295"/></devices>`
	got = omemo.DeviceList{}
	if err := xml.Unmarshal([]byte(in), &got); err != nil {
		t.Fatal(err)
	}
	want = omemo.DeviceList{Devices: []omemo.ListedDevice{{ID: 0}, {ID: 7, Label: "l", LabelSig: "s"}, {ID: 1<<32 - 1}}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v, want %+v", got, want)
	}

	for _, in := range []string{`<devices xmlns="urn:x"/>`, `<list xmlns="urn:xmpp:omemo:2"/>`} {
		if err := xml.Unmarshal([]byte(in), &got); !errors.Is(err, omemo.ErrMalformed) {
			t.Errorf("%s: err = %v, want ErrMalformed", in, err)
		}
	}
}

func TestOMEMO2_BundleXML(t *testing.T) {
	want := omemo.Bundle{
		IK: []byte{1, 2}, SPKID: 1, SPK: []byte{3}, SPKSig: []byte{4, 5},
		PreKeys: []omemo.BundlePreKey{{ID: 1, Pub: []byte{6}}, {ID: 1<<31 - 1, Pub: []byte{7}}},
	}
	b, err := xml.Marshal(want)
	if err != nil {
		t.Fatal(err)
	}
	const head = `<bundle xmlns="urn:xmpp:omemo:2"><spk id="1">Aw==</spk><spks>BAU=</spks><ik>AQI=</ik><prekeys><pk id="1">Bg==</pk>`
	if !strings.HasPrefix(string(b), head) {
		t.Fatalf("got %s, want it to start with %s", b, head)
	}
	var got omemo.Bundle
	if err := xml.Unmarshal(b, &got); err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("round trip: got %+v, %v; want %+v", got, err, want)
	}

	const spk, spks, ik = `<spk id="1">Aw==</spk>`, `<spks>BAU=</spks>`, `<ik>AQI=</ik>`
	const pks = `<prekeys><pk id="1">Bg==</pk></prekeys>`
	bundle := func(children ...string) string {
		return `<bundle xmlns="urn:xmpp:omemo:2">` + strings.Join(children, "") + `</bundle>`
	}

	if err := xml.Unmarshal([]byte(bundle(pks, ik, `<x/>`, spks, spk)), &got); err != nil || got.SPKID != 1 || len(got.PreKeys) != 1 {
		t.Fatalf("reordered bundle: got %+v, %v", got, err)
	}
	for name, in := range map[string]string{
		"no ik":          bundle(spk, spks, pks),
		"no spk":         bundle(spks, ik, pks),
		"no spks":        bundle(spk, ik, pks),
		"bad base64":     bundle(spk, spks, `<ik>!!</ik>`, pks),
		"bad spk id":     bundle(`<spk id="0">Aw==</spk>`, spks, ik, pks),
		"bad pk id":      bundle(spk, spks, ik, `<prekeys><pk id="x">Bg==</pk></prekeys>`),
		"bad pk base64":  bundle(spk, spks, ik, `<prekeys><pk id="2">*</pk></prekeys>`),
		"other element":  `<bundle xmlns="urn:x">` + spk + spks + ik + pks + `</bundle>`,
		"spk id too big": bundle(`<spk id="2147483648">Aw==</spk>`, spks, ik, pks),
	} {
		if err := xml.Unmarshal([]byte(in), &got); !errors.Is(err, omemo.ErrMalformed) {
			t.Errorf("%s: err = %v, want ErrMalformed", name, err)
		}
	}
}
