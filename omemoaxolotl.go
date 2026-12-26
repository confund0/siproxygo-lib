// SPDX-License-Identifier: AGPL-3.0-only

package bisat

import (
	"bytes"
	"crypto/rand"
	"encoding/xml"
	"fmt"
	"io"
	"strconv"
	"time"
	"unicode/utf8"

	"github.com/confund0/siproxygo-lib/internal/omemo"
	"github.com/confund0/siproxygo-lib/internal/xmpp/stanza"
)

type axolotl struct{}

type axolotlSession struct{ *omemo.Session }

func (axolotl) version() Version { return omemoAxolotl }
func (axolotl) ns() string       { return omemo.AxolotlNS }
func (axolotl) newSignedPreKey(ik omemo.IdentityKey, id uint32, now time.Time) (omemo.SignedPreKey, error) {
	return omemo.NewAxolotlSignedPreKey(ik, id, now)
}

func (axolotl) newSession(own omemo.IdentityKey, b omemo.Bundle) (omemoSession, error) {
	if err := b.VerifyAxolotl(); err != nil {
		return nil, err
	}
	s, err := omemo.NewAxolotlSession(own, b)
	if err != nil {
		return nil, err
	}
	return axolotlSession{s}, nil
}

func (axolotl) loadSession(b []byte) (omemoSession, error) {
	s, err := omemo.UnmarshalAxolotlSession(b)
	if err != nil {
		return nil, err
	}
	return axolotlSession{s}, nil
}

func (axolotl) decryptKeyExchange(own omemo.IdentityKey, keys omemo.OwnKeys, old omemoSession, msg []byte) (omemoSession, omemo.Decrypted, error) {
	var o *omemo.Session
	if old != nil {
		o = old.(axolotlSession).Session
	}
	s, d, err := omemo.DecryptAxolotlKeyExchange(own, keys, o, msg)
	if err != nil {
		return nil, d, err
	}
	return axolotlSession{s}, d, nil
}

func (axolotl) seal(children []byte, _, _ string, _ bool) (payload, keyMaterial []byte, err error) {
	d := xml.NewDecoder(bytes.NewReader(children))
	for {
		tok, err := d.Token()
		if err == io.EOF {
			return nil, nil, errOMEMONoBody
		}
		if err != nil {
			return nil, nil, err
		}
		start, ok := tok.(xml.StartElement)
		if !ok {
			continue
		}
		if start.Name.Local == "body" && (start.Name.Space == "" || start.Name.Space == stanza.NSClient) {
			var body string
			if err := d.DecodeElement(&body, &start); err != nil {
				return nil, nil, err
			}
			return omemo.EncryptAxolotlPayload([]byte(body))
		}
		if err := d.Skip(); err != nil {
			return nil, nil, err
		}
	}
}

func (axolotl) open(payload, keyMaterial []byte, _, _ string, _ time.Time, _ bool) ([]byte, bool, int, error) {
	text, err := omemo.DecryptAxolotlPayload(payload, keyMaterial)
	if err != nil {
		return nil, false, 0, err
	}
	if !utf8.Valid(text) {
		return nil, false, 0, fmt.Errorf("%w: body is not UTF-8", errOMEMOMalformed)
	}
	var b bytes.Buffer
	b.WriteString(`<body xmlns="` + stanza.NSClient + `">`)
	if err := xml.EscapeText(&b, text); err != nil {
		return nil, false, 0, err
	}
	b.WriteString(`</body>`)
	return b.Bytes(), false, 0, nil
}

func (axolotl) element(e omemo.Encrypted) xml.TokenReader { return omemo.AxolotlElement(e) }

func (axolotl) parseElement(raw []byte) (omemo.Encrypted, error) {
	return omemo.ParseAxolotlElement(raw)
}

func (axolotl) devicesNode() string { return omemo.AxolotlNS + ".devicelist" }

func (axolotl) devicesOpts() map[string]string {
	return map[string]string{"pubsub#access_model": "open"}
}

func (axolotl) bundleItem(rid uint32) (node, item string) {
	return omemo.AxolotlNS + ".bundles:" + strconv.FormatUint(uint64(rid), 10), "current"
}

func (axolotl) bundleOpts() map[string]string {
	return map[string]string{"pubsub#access_model": "open"}
}

func (axolotl) parseDevices(payload string) ([]omemo.ListedDevice, error) {
	var l omemo.AxolotlDeviceList
	if err := xml.Unmarshal([]byte(payload), &l); err != nil {
		return nil, err
	}
	return l.Devices, nil
}

func (axolotl) devicesPayload(l []omemo.ListedDevice) (string, error) {
	b, err := xml.Marshal(omemo.AxolotlDeviceList{Devices: l})
	return string(b), err
}

func (axolotl) parseBundle(payload string) (omemo.Bundle, error) {
	var b omemo.AxolotlBundle
	if err := xml.Unmarshal([]byte(payload), &b); err != nil {
		return omemo.Bundle{}, err
	}
	return omemo.Bundle(b), nil
}

func (axolotl) bundlePayload(b omemo.Bundle) (string, error) {
	p, err := xml.Marshal(omemo.AxolotlBundle(b))
	return string(p), err
}

func (axolotl) bundleIK(ik omemo.IdentityKey) ([]byte, error) {
	return omemo.CurveIdentity(ik.Public())
}

func (axolotl) bundleFetchID(uint32) string { return "" }

func (axolotl) emptyKeyMaterial() ([]byte, error) {
	km := make([]byte, 16)
	if _, err := rand.Read(km); err != nil {
		return nil, err
	}
	return km, nil
}

func (axolotl) bundleIdentity(b omemo.Bundle) ([]byte, error) {
	if err := b.VerifyAxolotl(); err != nil {
		return nil, err
	}
	return b.IK, nil
}
