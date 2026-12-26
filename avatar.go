// SPDX-License-Identifier: AGPL-3.0-only

package bisat

import (
	"context"
	"crypto/sha1"
	"encoding/base64"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"

	"github.com/confund0/siproxygo-lib/internal/xmpp/jid"
)

const (
	nsAvatarData     = "urn:xmpp:avatar:data"
	nsAvatarMetadata = "urn:xmpp:avatar:metadata"
)

const MaxAvatarBytes = 1 << 20

type AvatarChanged struct {
	JID, Hash, Type, Source string
	Room                    bool
}

type AvatarImage struct {
	Data          []byte
	Type          string
	Width, Height int
}

type avatarMetadataInfo struct {
	Bytes  int    `xml:"bytes,attr"`
	ID     string `xml:"id,attr"`
	Type   string `xml:"type,attr"`
	Width  int    `xml:"width,attr,omitempty"`
	Height int    `xml:"height,attr,omitempty"`
}

type avatarMetadataXML struct {
	XMLName xml.Name             `xml:"urn:xmpp:avatar:metadata metadata"`
	Info    []avatarMetadataInfo `xml:"info"`
}

func avatarOpts(open bool) map[string]string {
	am := "presence"
	if open {
		am = "open"
	}
	return map[string]string{"pubsub#access_model": am, "pubsub#persist_items": "true"}
}

func isAvatarType(t string) bool {
	rest, ok := strings.CutPrefix(t, "image/")
	if !ok || len(rest) == 0 || len(rest) > 60 || strings.HasPrefix(rest, "svg") {
		return false
	}
	for _, r := range rest {
		if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '.' || r == '+' || r == '-') {
			return false
		}
	}
	return true
}

func isAvatarHash(s string) bool {
	if len(s) != 40 {
		return false
	}
	for _, r := range s {
		if !(r >= '0' && r <= '9' || r >= 'a' && r <= 'f') {
			return false
		}
	}
	return true
}

func (c *Client) PublishAvatar(ctx context.Context, img AvatarImage, open bool) (string, error) {
	const op = "publish avatar"
	if len(img.Data) == 0 || len(img.Data) > MaxAvatarBytes || !isAvatarType(img.Type) || img.Width < 0 || img.Height < 0 {
		c.log.Debug("avatar publish failed", "event", "avatar_publish_failed", "reason", "bad_argument")
		return "", fmt.Errorf("bisat: %s: %w", op, ErrInvalidArgument)
	}
	sum := sha1.Sum(img.Data)
	hash := hex.EncodeToString(sum[:])
	opts := avatarOpts(open)

	data := `<data xmlns="` + nsAvatarData + `">` + base64.StdEncoding.EncodeToString(img.Data) + `</data>`
	if _, err := c.publishPEP(ctx, nsAvatarData, hash, data, opts); err != nil {
		return "", err
	}

	meta := avatarMetadataXML{Info: []avatarMetadataInfo{{
		Bytes: len(img.Data), ID: hash, Type: img.Type, Width: img.Width, Height: img.Height,
	}}}
	payload, err := xml.Marshal(meta)
	if err != nil {
		return "", fmt.Errorf("bisat: %s: metadata: %w", op, err)
	}
	if _, err := c.publishPEP(ctx, nsAvatarMetadata, hash, string(payload), opts); err != nil {
		return "", err
	}
	return hash, nil
}

func (c *Client) DeleteAvatar(ctx context.Context) error {
	if _, err := c.publishPEP(ctx, nsAvatarMetadata, "", `<metadata xmlns="urn:xmpp:avatar:metadata"/>`, nil); err != nil {
		return err
	}
	if err := c.deletePEPNode(ctx, nsAvatarMetadata); err != nil {
		return err
	}
	if err := c.deletePEPNode(ctx, nsAvatarData); err != nil {
		return err
	}
	return c.editVCardPhoto(ctx, "delete avatar", jid.JID{}, nil)
}

func (c *Client) AvatarMetadata(ctx context.Context, jidStr string) (AvatarChanged, error) {
	const op = "avatar metadata"
	j, err := jid.Parse(jidStr)
	if err != nil {
		c.log.Debug("avatar metadata failed", "event", "avatar_metadata_failed", "reason", "bad_address")
		return AvatarChanged{}, fmt.Errorf("bisat: %s: address: %w", op, ErrInvalidArgument)
	}
	bare := j.Bare().String()
	items, err := c.pepItems(ctx, bare, nsAvatarMetadata, "", 1)
	var se *StanzaError
	if errors.As(err, &se) && se.Condition == "item-not-found" {
		c.log.Debug("avatar metadata", "event", "avatar_metadata", "jid", bare, "hash", "", "reason", "no_node")
		return AvatarChanged{JID: bare, Source: "pep"}, nil
	}
	if err != nil {
		return AvatarChanged{}, err
	}
	ev, ok := c.avatarFromItems(pepEvent{From: bare, Items: items})
	if !ok {
		c.log.Debug("avatar metadata", "event", "avatar_metadata", "jid", bare, "hash", "")
		return AvatarChanged{JID: bare, Source: "pep"}, nil
	}
	ev.Source = "pep"
	c.log.Debug("avatar metadata", "event", "avatar_metadata", "jid", bare, "hash", ev.Hash)
	return ev, nil
}

type avatarDataXML struct {
	XMLName xml.Name `xml:"urn:xmpp:avatar:data data"`
	Data    string   `xml:",chardata"`
}

type avatarSpaceFilter struct{ r io.Reader }

func (f avatarSpaceFilter) Read(p []byte) (int, error) {
	for {
		n, err := f.r.Read(p)
		if n == 0 {
			return 0, err
		}
		out := p[:0]
		for _, b := range p[:n] {
			switch b {
			case ' ', '\t', '\r', '\n':
			default:
				out = append(out, b)
			}
		}
		if len(out) > 0 || err != nil {
			return len(out), err
		}
	}
}

func (c *Client) FetchAvatar(ctx context.Context, jidStr, hash string) ([]byte, error) {
	const op = "fetch avatar"
	j, err := jid.Parse(jidStr)
	if err != nil {
		c.log.Debug("avatar fetch failed", "event", "avatar_fetch_failed", "reason", "bad_address")
		return nil, fmt.Errorf("bisat: %s: address: %w", op, ErrInvalidArgument)
	}
	room := j.Resourcepart() != ""
	if room && !c.roomKnown(j.Bare().String()) {
		c.log.Debug("avatar fetch failed", "event", "avatar_fetch_failed", "reason", "bad_address")
		return nil, fmt.Errorf("bisat: %s: address: %w", op, ErrInvalidArgument)
	}
	if !isAvatarHash(hash) {
		c.log.Debug("avatar fetch failed", "event", "avatar_fetch_failed", "reason", "bad_hash")
		return nil, fmt.Errorf("bisat: %s: hash: %w", op, ErrInvalidArgument)
	}
	if hashes, ok := c.roomAvatarAccept(j.String(), hash); ok {
		c.log.Debug("avatar fetch", "event", "avatar_fetch", "source", "vcard", "room", true)
		return c.fetchVCardAvatar(ctx, j, hashes...)
	}
	if room {
		c.log.Debug("avatar fetch", "event", "avatar_fetch", "source", "vcard", "room", true)
		return c.fetchVCardAvatar(ctx, j, hash)
	}
	c.mu.Lock()
	st := c.avatars[j.String()]
	c.mu.Unlock()
	if hash == st.vcard && hash != st.pep {
		return c.fetchVCardAvatar(ctx, j, hash)
	}
	bs, err := c.fetchPEPAvatar(ctx, j, hash)
	if err == nil || hash == st.pep || errors.Is(err, context.Canceled) ||
		errors.Is(err, context.DeadlineExceeded) || errors.Is(err, ErrNotConnected) {
		return bs, err
	}
	var se *StanzaError
	if !errors.Is(err, ErrBadReply) && !errors.As(err, &se) {
		return bs, err
	}
	c.log.Debug("avatar fetch fallback", "event", "avatar_fetch_fallback", "jid", j.String())
	return c.fetchVCardAvatar(ctx, j, hash)
}

func (c *Client) fetchPEPAvatar(ctx context.Context, j jid.JID, hash string) ([]byte, error) {
	const op = "fetch avatar"
	items, err := c.pepItems(ctx, j.String(), nsAvatarData, hash, 0)
	if err != nil {
		return nil, err
	}
	var it *pepItem
	for i := range items {
		if items[i].ID == hash {
			it = &items[i]
			break
		}
	}
	if it == nil {
		c.log.Debug("avatar fetch failed", "event", "avatar_fetch_failed", "reason", "no_item")
		return nil, fmt.Errorf("bisat: %s: no data item for hash: %w", op, ErrBadReply)
	}
	var data avatarDataXML
	if err := xml.NewDecoder(strings.NewReader(it.Payload)).Decode(&data); err != nil {
		c.log.Debug("avatar fetch failed", "event", "avatar_fetch_failed", "reason", "bad_data_xml")
		return nil, fmt.Errorf("bisat: %s: not a data element: %w", op, ErrBadReply)
	}
	return c.decodeAvatar(op, data.Data, hash)
}

func (c *Client) decodeAvatar(op, text string, hashes ...string) ([]byte, error) {

	if len(text) > base64.StdEncoding.EncodedLen(MaxAvatarBytes)*2 {
		c.log.Debug("avatar fetch failed", "event", "avatar_fetch_failed", "reason", "text_too_large")
		return nil, fmt.Errorf("bisat: %s: data too large: %w", op, ErrBadReply)
	}
	dec := base64.NewDecoder(base64.StdEncoding, avatarSpaceFilter{strings.NewReader(text)})
	bs, err := io.ReadAll(io.LimitReader(dec, MaxAvatarBytes+1))
	if err != nil {
		c.log.Debug("avatar fetch failed", "event", "avatar_fetch_failed", "reason", "bad_base64")
		return nil, fmt.Errorf("bisat: %s: bad base64: %w: %w", op, ErrBadReply, err)
	}
	if len(bs) > MaxAvatarBytes {
		c.log.Debug("avatar fetch failed", "event", "avatar_fetch_failed", "reason", "data_too_large")
		return nil, fmt.Errorf("bisat: %s: data too large: %w", op, ErrBadReply)
	}
	gotSum := sha1.Sum(bs)
	if !slices.Contains(hashes, hex.EncodeToString(gotSum[:])) {
		c.log.Debug("avatar fetch failed", "event", "avatar_fetch_failed", "reason", "hash_mismatch")
		return nil, fmt.Errorf("bisat: %s: avatar hash mismatch: %w", op, ErrBadReply)
	}
	if !isImageBytes(bs) {
		c.log.Debug("avatar fetch failed", "event", "avatar_fetch_failed", "reason", "bad_type")
		return nil, fmt.Errorf("bisat: %s: avatar is no known image format: %w", op, ErrBadReply)
	}
	return bs, nil
}

func isImageBytes(bs []byte) bool {
	if strings.HasPrefix(http.DetectContentType(bs), "image/") {
		return true
	}
	if len(bs) < 12 || string(bs[4:8]) != "ftyp" {
		return false
	}
	switch string(bs[8:12]) {
	case "avif", "avis", "heic", "heix", "mif1", "msf1":
		return true
	}
	return false
}

type avatarMetadataPayload struct {
	Info []struct {
		ID   string `xml:"id,attr"`
		Type string `xml:"type,attr"`
		URL  string `xml:"url,attr"`
	} `xml:"info"`
}

func (c *Client) avatarFromItems(e pepEvent) (AvatarChanged, bool) {
	if len(e.Items) == 0 {
		return AvatarChanged{}, false
	}
	var last *pepItem
	for i := range e.Items {
		if e.Items[i].Payload != "" {
			last = &e.Items[i]
		}
	}
	if last == nil {
		c.log.Debug("avatar dropped", "event", "avatar_dropped", "reason", "no_payload", "from", e.From)
		return AvatarChanged{}, false
	}
	if err := oneElement(last.Payload); err != nil {
		c.log.Debug("avatar dropped", "event", "avatar_dropped", "reason", "bad_payload", "from", e.From, "err", err)
		return AvatarChanged{}, false
	}
	d := xml.NewDecoder(strings.NewReader(last.Payload))
	tok, err := d.Token()
	start, ok := tok.(xml.StartElement)
	if err != nil || !ok || start.Name.Space != nsAvatarMetadata || start.Name.Local != "metadata" {
		c.log.Debug("avatar dropped", "event", "avatar_dropped", "reason", "bad_root", "from", e.From)
		return AvatarChanged{}, false
	}
	var md avatarMetadataPayload
	if err := xml.Unmarshal([]byte(last.Payload), &md); err != nil {
		c.log.Debug("avatar dropped", "event", "avatar_dropped", "reason", "bad_payload", "from", e.From, "err", err)
		return AvatarChanged{}, false
	}
	if len(md.Info) == 0 {
		c.log.Debug("avatar changed", "event", "avatar_changed", "from", e.From, "hash", "")
		return AvatarChanged{JID: e.From}, true
	}

	if !isAvatarHash(last.ID) {
		c.log.Debug("avatar dropped", "event", "avatar_dropped", "reason", "bad_hash", "from", e.From)
		return AvatarChanged{}, false
	}
	for _, inf := range md.Info {
		if inf.ID == last.ID && inf.URL == "" {
			if !isAvatarType(inf.Type) {
				c.log.Debug("avatar dropped", "event", "avatar_dropped", "reason", "bad_type", "from", e.From)
				return AvatarChanged{}, false
			}
			c.log.Debug("avatar changed", "event", "avatar_changed", "from", e.From, "hash", inf.ID)
			return AvatarChanged{JID: e.From, Hash: inf.ID, Type: inf.Type}, true
		}
	}
	c.log.Debug("avatar dropped", "event", "avatar_dropped", "reason", "no_inband_info", "from", e.From)
	return AvatarChanged{}, false
}

func (c *Client) avatarHandler(e pepEvent) {
	var evs []AvatarChanged
	if ev, ok := c.avatarFromItems(e); ok {
		evs = append(evs, ev)
	}
	if len(e.Retracted) > 0 {
		c.log.Debug("avatar changed", "event", "avatar_changed", "from", e.From, "hash", "", "reason", "retract")
		evs = append(evs, AvatarChanged{JID: e.From})
	}
	if e.Purge || e.Delete {
		c.log.Debug("avatar changed", "event", "avatar_changed", "from", e.From, "hash", "", "reason", "node_gone")
		evs = append(evs, AvatarChanged{JID: e.From})
	}
	c.mu.Lock()
	for _, ev := range evs {
		c.emit(c.avatarPEP(ev))
	}
	c.mu.Unlock()
}
