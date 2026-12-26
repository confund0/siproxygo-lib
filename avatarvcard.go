// SPDX-License-Identifier: AGPL-3.0-only

package bisat

import "strings"

const nsVCardUpdate = "vcard-temp:x:update"

type avatarState struct {
	pep   string
	vcard string
	last  string
}

func (c *Client) avatarPEP(ev AvatarChanged) AvatarChanged {
	out := ev
	out.Source = "pep"
	if _, ok := c.contacts[ev.JID]; !ok && ev.JID != c.jid.Bare().String() {

		c.log.Debug("avatar changed", "event", "avatar_changed", "jid", ev.JID, "source", "pep", "state", "none")
		return out
	}
	st := c.avatars[ev.JID]
	old := st.pep
	st.pep = ev.Hash
	switch {
	case ev.Hash == "" && old != "":

		st.vcard = ""
	case ev.Hash == "" && st.vcard != "":

		out = AvatarChanged{JID: ev.JID, Hash: st.vcard, Source: "vcard"}
	}
	st.last = out.Hash
	c.avatars[ev.JID] = st
	c.log.Debug("avatar changed", "event", "avatar_changed", "jid", ev.JID, "source", out.Source)
	return out
}

func (c *Client) avatarVCard(bare, hash string) (AvatarChanged, bool) {
	st := c.avatars[bare]
	st.vcard = hash
	switch {
	case st.pep != "":

		c.avatars[bare] = st
		c.log.Debug("avatar vcard ignored", "event", "avatar_vcard_ignored", "reason", "pep", "jid", bare)
		return AvatarChanged{}, false
	case hash == st.last:

		c.avatars[bare] = st
		c.log.Debug("avatar vcard ignored", "event", "avatar_vcard_ignored", "reason", "same", "jid", bare)
		return AvatarChanged{}, false
	}
	st.last = hash
	c.avatars[bare] = st
	c.log.Debug("avatar changed", "event", "avatar_changed", "jid", bare, "source", "vcard")
	return AvatarChanged{JID: bare, Hash: hash, Source: "vcard"}, true
}

func (c *Client) vcardUpdateHash(p *presenceXML) (hash string, ok bool) {
	if p.VCardUpdate == nil || p.VCardUpdate.Photo == nil {
		c.log.Debug("avatar vcard ignored", "event", "avatar_vcard_ignored", "reason", "not_ready", "jid", p.From.String())
		return "", false
	}
	photo := strings.TrimSpace(*p.VCardUpdate.Photo)
	if photo == "" {
		return "", true
	}
	if !isAvatarHash(photo) {
		c.log.Debug("avatar vcard ignored", "event", "avatar_vcard_ignored", "reason", "bad_hash", "jid", p.From.String())
		return "", false
	}
	return photo, true
}
