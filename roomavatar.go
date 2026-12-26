// SPDX-License-Identifier: AGPL-3.0-only

package bisat

import (
	"context"
	"crypto/sha1"
	"encoding/base64"
	"encoding/hex"
	"encoding/xml"
	"fmt"
	"slices"

	"mellium.im/xmlstream"
)

func roomAvatarHashes(inf DiscoInfo) []string {
	i := slices.IndexFunc(inf.Forms, func(form DiscoForm) bool { return form.Type == nsRoomInfo })
	if i < 0 {
		return nil
	}
	var out []string
	for _, v := range inf.Forms[i].Fields["muc#roominfo_avatarhash"] {
		if isAvatarHash(v) {
			out = append(out, v)
		}
	}
	return out
}

func firstRoomAvatar(inf DiscoInfo) string {
	hs := roomAvatarHashes(inf)
	if len(hs) == 0 {
		return ""
	}
	return hs[0]
}

func (c *Client) roomAvatarAccept(bare, hash string) ([]string, bool) {
	c.roomsMu.Lock()
	defer c.roomsMu.Unlock()
	r := c.rooms[bare]
	if r == nil {
		return nil, false
	}
	hs := roomAvatarHashes(r.info)
	if slices.Contains(hs, hash) {
		return hs, true
	}
	return []string{hash}, true
}

func (c *Client) SetRoomAvatar(ctx context.Context, room string, img AvatarImage) (string, error) {
	const op = "set room avatar"
	rj, err := roomJID(room)
	if err != nil {
		c.log.Debug("room avatar set failed", "event", "room_avatar_set_failed", "reason", "bad_argument")
		return "", fmt.Errorf("bisat: %s: room: %w: %w", op, err, ErrInvalidArgument)
	}
	if len(img.Data) == 0 || len(img.Data) > MaxAvatarBytes || !isAvatarType(img.Type) {
		c.log.Debug("room avatar set failed", "event", "room_avatar_set_failed", "reason", "bad_argument")
		return "", fmt.Errorf("bisat: %s: image: %w", op, ErrInvalidArgument)
	}
	sum := sha1.Sum(img.Data)
	hash := hex.EncodeToString(sum[:])
	b64 := base64.StdEncoding.EncodeToString(img.Data)
	typeEl := xmlstream.Wrap(xmlstream.Token(xml.CharData(img.Type)),
		xml.StartElement{Name: xml.Name{Space: nsVCard, Local: "TYPE"}})
	binvalEl := xmlstream.Wrap(xmlstream.Token(xml.CharData(b64)),
		xml.StartElement{Name: xml.Name{Space: nsVCard, Local: "BINVAL"}})
	photo := xmlstream.Wrap(xmlstream.MultiReader(typeEl, binvalEl),
		xml.StartElement{Name: xml.Name{Space: nsVCard, Local: "PHOTO"}})
	if err := c.editVCardPhoto(ctx, op, rj, photo); err != nil {
		c.log.Debug("room avatar set failed", "event", "room_avatar_set_failed", "room", room, "err", err)
		return "", err
	}
	c.log.Debug("room avatar set", "event", "room_avatar_set", "room", room, "hash", hash)
	return hash, nil
}

func (c *Client) DeleteRoomAvatar(ctx context.Context, room string) error {
	const op = "delete room avatar"
	rj, err := roomJID(room)
	if err != nil {
		c.log.Debug("room avatar delete failed", "event", "room_avatar_delete_failed", "reason", "bad_argument")
		return fmt.Errorf("bisat: %s: room: %w: %w", op, err, ErrInvalidArgument)
	}
	if err := c.editVCardPhoto(ctx, op, rj, nil); err != nil {
		c.log.Debug("room avatar delete failed", "event", "room_avatar_delete_failed", "room", room, "err", err)
		return err
	}
	c.log.Debug("room avatar delete", "event", "room_avatar_delete", "room", room)
	return nil
}
