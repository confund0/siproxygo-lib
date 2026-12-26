// SPDX-License-Identifier: AGPL-3.0-only

package bisat

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strconv"

	"github.com/confund0/siproxygo-lib/internal/xmpp/jid"
	"github.com/confund0/siproxygo-lib/internal/xmpp/stanza"
)

const nsRoomInfo = "http://jabber.org/protocol/muc#roominfo"

func (c *Client) ResolveAddress(ctx context.Context, s string) (Address, error) {
	const op = "resolve address"
	a, err := parseAddress(s, c.log)
	if errors.Is(err, ErrInvitePage) {
		if c.dial != nil && c.proxy == nil {

			c.log.Debug("invite page not fetched", "event", "invite_page_skipped", "reason", "app_dial")
			return Address{}, err
		}
		a, err = fetchInvitePage(ctx, s, c.invite, c.log)
	}
	if err != nil {
		return Address{}, err
	}
	if a.JID == "" {
		c.logAddressResolved(a)
		return a, nil
	}
	switch a.Action {
	case ActionMessage, ActionRoster, ActionRegister:
		c.logAddressResolved(a)
		return a, nil
	}
	j, err := jid.Parse(a.JID)
	if err != nil {
		return Address{}, fmt.Errorf("bisat: %s: address: %w: %w", op, err, ErrInvalidArgument)
	}
	if j.Localpart() == "" {
		kind, err := c.resolveDomainKind(ctx, op, a.JID)
		if err != nil {
			return Address{}, err
		}
		a.Kind = kind
		c.logAddressResolved(a)
		return a, nil
	}
	c.mu.Lock()
	_, inRoster := c.contacts[a.JID]
	c.mu.Unlock()
	if a.Action == "" && inRoster {
		a.Kind = AddressPerson
		c.logAddressResolved(a)
		return a, nil
	}
	inf, err := c.discoInfo(ctx, op, a.JID, "")
	if err == nil {
		if hasCategory(inf, "conference") {
			a.Kind, a.Room = AddressRoom, roomFactsOf(inf, true, a.JID, c.log)
		} else {
			a.Kind = AddressPerson
		}
		c.logAddressResolved(a)
		return a, nil
	}
	var se *StanzaError
	if !errors.As(err, &se) {
		return Address{}, err
	}
	if notReachable(se) {
		return Address{}, fmt.Errorf("bisat: %s: %w: %w", op, ErrNotReachable, se)
	}
	c.logAddressDiscoError(a.JID, se)
	if se.Condition != "item-not-found" {
		a.Kind = fallbackKind(a.Action)
		c.logAddressResolved(a)
		return a, nil
	}

	domain := j.Domainpart()
	dinf, err := c.discoInfo(ctx, op, domain, "")
	if err == nil {
		if hasIdentity(dinf, "conference", "text") {
			a.Kind, a.Room = AddressRoom, roomFactsOf(DiscoInfo{}, false, a.JID, c.log)
		} else {
			a.Kind = fallbackKind(a.Action)
		}
		c.logAddressResolved(a)
		return a, nil
	}
	var se2 *StanzaError
	if !errors.As(err, &se2) {
		return Address{}, err
	}
	if notReachable(se2) {
		return Address{}, fmt.Errorf("bisat: %s: %w: %w", op, ErrNotReachable, se2)
	}
	c.logAddressDiscoError(domain, se2)
	a.Kind = fallbackKind(a.Action)
	c.logAddressResolved(a)
	return a, nil
}

func (c *Client) resolveDomainKind(ctx context.Context, op, domain string) (AddressKind, error) {
	inf, err := c.discoInfo(ctx, op, domain, "")
	if err == nil {
		return domainIdentityKind(inf), nil
	}
	var se *StanzaError
	if !errors.As(err, &se) {
		return AddressUnknown, err
	}
	if notReachable(se) {
		return AddressUnknown, fmt.Errorf("bisat: %s: %w: %w", op, ErrNotReachable, se)
	}
	c.logAddressDiscoError(domain, se)
	return AddressUnknown, nil
}

func notReachable(se *StanzaError) bool {
	return se.Condition == string(stanza.RemoteServerNotFound) || se.Condition == string(stanza.RemoteServerTimeout)
}

func fallbackKind(action AddressAction) AddressKind {
	if action == ActionJoin || action == ActionInvite {
		return AddressRoom
	}
	return AddressPerson
}

func domainIdentityKind(inf DiscoInfo) AddressKind {
	if hasIdentity(inf, "server", "im") {
		return AddressServer
	}
	if hasIdentity(inf, "conference", "text") {
		return AddressRoomService
	}
	return AddressUnknown
}

func hasCategory(inf DiscoInfo, category string) bool {
	return slices.ContainsFunc(inf.Identities, func(id DiscoIdentity) bool { return id.Category == category })
}

func hasIdentity(inf DiscoInfo, category, typ string) bool {
	return slices.ContainsFunc(inf.Identities, func(id DiscoIdentity) bool {
		return id.Category == category && id.Type == typ
	})
}

func roomFactsOf(inf DiscoInfo, exists bool, j string, log *slog.Logger) *RoomFacts {
	f := &RoomFacts{Exists: exists, Occupants: -1}
	for _, id := range inf.Identities {
		if id.Category == "conference" {
			f.Name = id.Name
			break
		}
	}
	f.Public = slices.Contains(inf.Features, "muc_public")
	f.MembersOnly = slices.Contains(inf.Features, "muc_membersonly")
	f.PasswordProtected = slices.Contains(inf.Features, "muc_passwordprotected")
	f.NonAnonymous = slices.Contains(inf.Features, "muc_nonanonymous")
	i := slices.IndexFunc(inf.Forms, func(form DiscoForm) bool { return form.Type == nsRoomInfo })
	if i < 0 {
		return f
	}
	fields := inf.Forms[i].Fields
	if v := fields["muc#roominfo_description"]; len(v) > 0 {
		f.Description = v[0]
	}
	if v := fields["muc#roominfo_subject"]; len(v) > 0 {
		f.Subject = v[0]
	}
	if v := fields["muc#roominfo_occupants"]; len(v) > 0 {
		n, err := strconv.Atoi(v[0])
		if err != nil || n < 0 {
			log.Debug("room occupants invalid", "event", "room_occupants_invalid", "jid", j)
		} else {
			f.Occupants = n
		}
	}
	if hs := roomAvatarHashes(inf); len(hs) > 0 {
		f.AvatarHash = hs[0]
	}
	return f
}

func (c *Client) logAddressResolved(a Address) {
	c.log.Debug("address resolved", "event", "address_resolved", "kind", a.Kind, "action", a.Action, "jid", a.JID)
}

func (c *Client) logAddressDiscoError(jid string, se *StanzaError) {
	c.log.Debug("address disco error", "event", "address_disco_error", "jid", jid, "condition", se.Condition)
}
