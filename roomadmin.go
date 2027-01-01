// SPDX-License-Identifier: AGPL-3.0-only

package bisat

import (
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"mellium.im/xmlstream"

	"github.com/confund0/siproxygo-lib/internal/xmpp"
	"github.com/confund0/siproxygo-lib/internal/xmpp/form"
	"github.com/confund0/siproxygo-lib/internal/xmpp/jid"
	"github.com/confund0/siproxygo-lib/internal/xmpp/muc"
	"github.com/confund0/siproxygo-lib/internal/xmpp/stanza"
)

type Form struct {
	Fields []FormField
}

type FormField struct {
	Var, Type, Label string
	Values           []string
	Options          []FormOption
	Required         bool
	Media            []FormMedia
}

type FormOption struct{ Label, Value string }

type RoomConfigChanged struct {
	Room  string
	Codes []int
}

type RoomInfoChanged struct {
	Room string
	Info DiscoInfo
}

var roomAffiliations = []string{"owner", "admin", "member", "none", "outcast"}

var roomRoles = []string{"moderator", "participant", "visitor", "none"}

const nsRegister = "jabber:iq:register"

func formOf(d *form.Data) Form {
	var f Form
	d.ForFields(func(fd form.FieldData) {
		ff := FormField{Var: fd.Var, Type: string(fd.Type), Label: fd.Label, Values: fd.Raw, Required: fd.Required}
		if fd.Type == form.TypeList || fd.Type == form.TypeListMulti {
			opts, _ := d.GetOptions(fd.Var)
			for _, o := range opts {
				ff.Options = append(ff.Options, FormOption{Label: o.Label, Value: o.Value})
			}
		}
		f.Fields = append(f.Fields, ff)
	})
	return f
}

func formValue(typ form.FieldType, vals []string) (any, error) {
	switch typ {
	case form.TypeBoolean:

		switch v := strings.Join(vals, ""); v {
		case "1", "true":
			return true, nil
		case "", "0", "false":
			return false, nil
		default:

			return nil, errors.New("bad boolean value")
		}
	case form.TypeJID:
		if len(vals) == 0 || vals[0] == "" {
			return jid.JID{}, nil
		}
		return jid.Parse(vals[0])
	case form.TypeJIDMulti:
		out := make([]jid.JID, 0, len(vals))
		for _, v := range vals {
			j, err := jid.Parse(v)
			if err != nil {
				return nil, err
			}
			out = append(out, j)
		}
		return out, nil
	case form.TypeListMulti:
		return slices.Clone(vals), nil
	case form.TypeTextMulti:

		return strings.Join(vals, "\n"), nil
	}
	if len(vals) == 0 {
		return "", nil
	}
	return vals[0], nil
}

func (c *Client) setFormFields(d *form.Data, f Form, room jid.JID) error {
	types := map[string]form.FieldType{}
	d.ForFields(func(fd form.FieldData) {
		if fd.Var != "" && fd.Type != form.TypeFixed {
			types[fd.Var] = fd.Type
		}
	})
	for _, ff := range f.Fields {
		typ, ok := types[ff.Var]
		if !ok {
			c.log.Debug("room config field skipped", "event", "room_config_skipped", "var", ff.Var, "room", room)
			continue
		}
		v, err := formValue(typ, ff.Values)
		if err == nil {
			_, err = d.Set(ff.Var, v)
		}
		if err != nil {
			return fmt.Errorf("field %s: %w: %w", ff.Var, err, ErrInvalidArgument)
		}
	}
	return nil
}

func (c *Client) configureRoom(ctx context.Context, sess *xmpp.Session, room jid.JID, f Form) error {
	d, err := muc.GetConfigIQ(ctx, stanza.IQ{To: room}, sess)
	if err != nil {
		return err
	}
	if err := c.setFormFields(d, f, room); err != nil {
		return err
	}
	return muc.SetConfigIQ(ctx, stanza.IQ{To: room}, d, sess)
}

func (c *Client) cancelRoomConfig(ctx context.Context, sess *xmpp.Session, room jid.JID) error {
	x := xmlstream.Wrap(nil, xml.StartElement{Name: xml.Name{Space: form.NS, Local: "x"},
		Attr: []xml.Attr{{Name: xml.Name{Local: "type"}, Value: "cancel"}}})
	err := sess.UnmarshalIQElement(ctx, xmlstream.Wrap(x, xml.StartElement{Name: xml.Name{Space: muc.NSOwner, Local: "query"}}),
		stanza.IQ{Type: stanza.SetIQ, To: room}, nil)
	c.log.Debug("room config cancelled", "event", "room_config_cancelled", "room", room, "err", err)
	return err
}

func (c *Client) roomAdminIQ(ctx context.Context, op string, room jid.JID, typ stanza.IQType, payload xml.TokenReader, v any) error {
	c.mu.Lock()
	sess := c.sess
	c.mu.Unlock()
	if sess == nil {
		return fmt.Errorf("bisat: %s: %w", op, ErrNotConnected)
	}
	if err := sess.UnmarshalIQElement(ctx, payload, stanza.IQ{Type: typ, To: room}, v); err != nil {
		c.log.Debug("room IQ failed", "event", "room_iq_failed", "op", op, "room", room, "err", err)
		return wrapIQErr(op, err)
	}
	return nil
}

func (c *Client) RoomConfig(ctx context.Context, room string) (Form, error) {
	const op = "room config"
	rj, err := roomJID(room)
	if err != nil {
		return Form{}, fmt.Errorf("bisat: %s: room: %w: %w", op, err, ErrInvalidArgument)
	}
	c.mu.Lock()
	sess := c.sess
	c.mu.Unlock()
	if sess == nil {
		return Form{}, fmt.Errorf("bisat: %s: %w", op, ErrNotConnected)
	}
	d, err := muc.GetConfigIQ(ctx, stanza.IQ{To: rj}, sess)
	if err != nil {
		c.log.Debug("room config failed", "event", "room_config_failed", "room", rj, "err", err)
		return Form{}, wrapIQErr(op, err)
	}
	return formOf(d), nil
}

func (c *Client) SetRoomConfig(ctx context.Context, room string, f Form) error {
	const op = "set room config"
	rj, err := roomJID(room)
	if err != nil {
		return fmt.Errorf("bisat: %s: room: %w: %w", op, err, ErrInvalidArgument)
	}
	c.mu.Lock()
	sess := c.sess
	c.mu.Unlock()
	if sess == nil {
		return fmt.Errorf("bisat: %s: %w", op, ErrNotConnected)
	}
	if err := c.configureRoom(ctx, sess, rj, f); err != nil {
		c.log.Debug("room config failed", "event", "room_config_failed", "room", rj, "err", err)
		return wrapIQErr(op, err)
	}
	return nil
}

func (c *Client) DestroyRoom(ctx context.Context, room, reason string) error {
	const op = "destroy room"
	rj, err := roomJID(room)
	if err != nil {
		return fmt.Errorf("bisat: %s: room: %w: %w", op, err, ErrInvalidArgument)
	}
	var r xml.TokenReader
	if reason != "" {
		r = xmlstream.Wrap(xmlstream.Token(xml.CharData(reason)), xml.StartElement{Name: xml.Name{Local: "reason"}})
	}
	payload := xmlstream.Wrap(xmlstream.Wrap(r, xml.StartElement{Name: xml.Name{Local: "destroy"}}),
		xml.StartElement{Name: xml.Name{Space: muc.NSOwner, Local: "query"}})
	return c.roomAdminIQ(ctx, op, rj, stanza.SetIQ, payload, nil)
}

func (c *Client) SetAffiliation(ctx context.Context, room, user, affiliation, reason string) error {
	const op = "set affiliation"
	rj, err := roomJID(room)
	if err != nil {
		return fmt.Errorf("bisat: %s: room: %w: %w", op, err, ErrInvalidArgument)
	}
	if !slices.Contains(roomAffiliations, affiliation) {
		return fmt.Errorf("bisat: %s: bad affiliation %q: %w", op, affiliation, ErrInvalidArgument)
	}
	j, err := jid.Parse(user)
	if err != nil {
		return fmt.Errorf("bisat: %s: address: %w: %w", op, err, ErrInvalidArgument)
	}
	var r xml.TokenReader
	if reason != "" {
		r = xmlstream.Wrap(xmlstream.Token(xml.CharData(reason)), xml.StartElement{Name: xml.Name{Local: "reason"}})
	}
	item := xmlstream.Wrap(r, xml.StartElement{Name: xml.Name{Local: "item"}, Attr: []xml.Attr{
		{Name: xml.Name{Local: "affiliation"}, Value: affiliation},
		{Name: xml.Name{Local: "jid"}, Value: j.Bare().String()},
	}})
	payload := xmlstream.Wrap(item, xml.StartElement{Name: xml.Name{Space: muc.NSAdmin, Local: "query"}})
	return c.roomAdminIQ(ctx, op, rj, stanza.SetIQ, payload, nil)
}

func (c *Client) SetRole(ctx context.Context, room, nick, role, reason string) error {
	const op = "set role"
	rj, err := roomJID(room)
	if err != nil {
		return fmt.Errorf("bisat: %s: room: %w: %w", op, err, ErrInvalidArgument)
	}
	if !slices.Contains(roomRoles, role) {
		return fmt.Errorf("bisat: %s: bad role %q: %w", op, role, ErrInvalidArgument)
	}
	if nick == "" {
		return fmt.Errorf("bisat: %s: empty nick: %w", op, ErrInvalidArgument)
	}
	var r xml.TokenReader
	if reason != "" {
		r = xmlstream.Wrap(xmlstream.Token(xml.CharData(reason)), xml.StartElement{Name: xml.Name{Local: "reason"}})
	}
	item := xmlstream.Wrap(r, xml.StartElement{Name: xml.Name{Local: "item"}, Attr: []xml.Attr{
		{Name: xml.Name{Local: "nick"}, Value: nick},
		{Name: xml.Name{Local: "role"}, Value: role},
	}})
	payload := xmlstream.Wrap(item, xml.StartElement{Name: xml.Name{Space: muc.NSAdmin, Local: "query"}})
	return c.roomAdminIQ(ctx, op, rj, stanza.SetIQ, payload, nil)
}

func (c *Client) RoomReservedNick(ctx context.Context, room string) (string, error) {
	const op = "room reserved nick"
	rj, err := roomJID(room)
	if err != nil {
		return "", fmt.Errorf("bisat: %s: room: %w: %w", op, err, ErrInvalidArgument)
	}
	inf, err := c.discoInfo(ctx, op, rj.String(), "x-roomuser-item")
	if err != nil {
		return "", err
	}
	for _, id := range inf.Identities {
		if id.Category == "conference" {
			return id.Name, nil
		}
	}
	return "", nil
}

func (c *Client) RoomRegistration(ctx context.Context, room string) (f Form, nick string, err error) {
	const op = "room registration"
	rj, err := roomJID(room)
	if err != nil {
		return Form{}, "", fmt.Errorf("bisat: %s: room: %w: %w", op, err, ErrInvalidArgument)
	}
	q, err := c.getRoomRegistration(ctx, op, rj)
	if err != nil {
		return Form{}, "", err
	}
	if q.Registered != nil {
		nick = q.Username
	}
	if q.X == nil {
		return Form{}, nick, nil
	}
	return formOf(q.X), nick, nil
}

type roomRegQ struct {
	Registered *struct{}  `xml:"jabber:iq:register registered"`
	Username   string     `xml:"jabber:iq:register username"`
	X          *form.Data `xml:"jabber:x:data x"`
}

func (c *Client) getRoomRegistration(ctx context.Context, op string, room jid.JID) (roomRegQ, error) {
	var q roomRegQ
	payload := xmlstream.Wrap(nil, xml.StartElement{Name: xml.Name{Space: nsRegister, Local: "query"}})
	if err := c.roomAdminIQ(ctx, op, room, stanza.GetIQ, payload, &q); err != nil {
		return roomRegQ{}, err
	}
	return q, nil
}

func (c *Client) RegisterWithRoom(ctx context.Context, room string, f Form) error {
	const op = "register with room"
	rj, err := roomJID(room)
	if err != nil {
		return fmt.Errorf("bisat: %s: room: %w: %w", op, err, ErrInvalidArgument)
	}
	q, err := c.getRoomRegistration(ctx, op, rj)
	if err != nil {
		return err
	}
	if q.X == nil {
		if q.Registered != nil {
			return fmt.Errorf("bisat: %s: already registered", op)
		}
		return fmt.Errorf("bisat: %s: no registration form", op)
	}
	if err := c.setFormFields(q.X, f, rj); err != nil {
		return fmt.Errorf("bisat: %s: %w", op, err)
	}
	submission, ok := q.X.Submit()
	if !ok {
		return fmt.Errorf("bisat: %s: a required field is not set: %w", op, ErrInvalidArgument)
	}
	payload := xmlstream.Wrap(submission, xml.StartElement{Name: xml.Name{Space: nsRegister, Local: "query"}})
	return c.roomAdminIQ(ctx, op, rj, stanza.SetIQ, payload, nil)
}

func (c *Client) RequestVoice(ctx context.Context, room string) error {
	const op = "request voice"
	rj, err := roomJID(room)
	if err != nil {
		return fmt.Errorf("bisat: %s: room: %w: %w", op, err, ErrInvalidArgument)
	}
	c.mu.Lock()
	c.roomsMu.Lock()
	r := c.rooms[rj.String()]
	joined := r != nil && r.state == RoomStateJoined
	c.roomsMu.Unlock()
	c.mu.Unlock()
	if !joined {
		return fmt.Errorf("bisat: %s: %w", op, ErrNotJoined)
	}
	req := form.New(
		form.Hidden("FORM_TYPE", form.Value("http://jabber.org/protocol/muc#request")),
		form.List("muc#role", form.Label("Requested role"), form.Value("participant")),
	)
	submission, _ := req.Submit()
	c.log.Debug("voice requested", "event", "voice_requested", "room", rj)
	return c.sendPlain(ctx, op, stanza.Message{To: rj, Type: stanza.NormalMessage}, submission)
}

func (c *Client) Members(ctx context.Context, room, affiliation string) ([]Occupant, error) {
	const op = "members"
	rj, err := roomJID(room)
	if err != nil {
		return nil, fmt.Errorf("bisat: %s: room: %w: %w", op, err, ErrInvalidArgument)
	}
	if !slices.Contains(roomAffiliations, affiliation) {
		return nil, fmt.Errorf("bisat: %s: bad affiliation %q: %w", op, affiliation, ErrInvalidArgument)
	}
	item := xmlstream.Wrap(nil, xml.StartElement{Name: xml.Name{Local: "item"},
		Attr: []xml.Attr{{Name: xml.Name{Local: "affiliation"}, Value: affiliation}}})
	payload := xmlstream.Wrap(item, xml.StartElement{Name: xml.Name{Space: muc.NSAdmin, Local: "query"}})
	var q struct {
		Items []struct {
			JID         string `xml:"jid,attr"`
			Nick        string `xml:"nick,attr"`
			Affiliation string `xml:"affiliation,attr"`
			Role        string `xml:"role,attr"`
		} `xml:"http://jabber.org/protocol/muc#admin item"`
	}
	if err := c.roomAdminIQ(ctx, op, rj, stanza.GetIQ, payload, &q); err != nil {
		return nil, err
	}
	out := make([]Occupant, 0, len(q.Items))
	for _, it := range q.Items {
		out = append(out, Occupant{Nick: it.Nick, JID: it.JID, Affiliation: it.Affiliation, Role: it.Role})
	}
	return out, nil
}

func (c *Client) SetRoomNick(ctx context.Context, room, nick string) error {
	const op = "set room nick"
	rj, err := roomJID(room)
	if err != nil {
		return fmt.Errorf("bisat: %s: room: %w: %w", op, err, ErrInvalidArgument)
	}
	if nick == "" {
		return fmt.Errorf("bisat: %s: empty nick: %w", op, ErrInvalidArgument)
	}
	occ, err := rj.WithResource(nick)
	if err != nil {
		return fmt.Errorf("bisat: %s: nick: %w: %w", op, err, ErrInvalidArgument)
	}
	key := rj.String()
	c.mu.Lock()
	sess, show, status := c.sess, c.show, c.status
	c.roomsMu.Lock()
	r := c.rooms[key]
	var done chan error
	switch {
	case r == nil || r.state != RoomStateJoined:
		err = ErrNotJoined
	case r.nick == nick:
	case r.renaming != nil:
		err = errors.New("a nick change runs")
	case sess == nil:
		err = ErrNotConnected
	default:
		done = make(chan error, 1)
		r.renaming, r.renamed, r.renameTo = done, false, occ.Resourcepart()
	}
	c.roomsMu.Unlock()
	c.mu.Unlock()
	if err != nil || done == nil {
		if err != nil {
			return fmt.Errorf("bisat: %s: %w", op, err)
		}
		return nil
	}
	c.log.Debug("room nick change", "event", "room_nick_change", "room", key)

	err = c.sendPresence(ctx, op, stanza.Presence{To: occ}, c.presencePayload(show, status, time.Time{}))
	if err == nil {
		select {
		case err = <-done:
			if err == nil {
				return nil
			}
			err = fmt.Errorf("bisat: %s: %w", op, err)
		case <-ctx.Done():
			err = fmt.Errorf("bisat: %s: %w", op, ctx.Err())
		}
	}
	c.roomsMu.Lock()
	if r.renaming == done {

		r.renaming, r.renamed = nil, false
	}
	c.roomsMu.Unlock()
	c.log.Debug("room nick change failed", "event", "room_nick_change_failed", "room", key, "err", err)
	return err
}

func (r *mucRoom) renameEnd(err error) {
	if r.renaming != nil {
		r.renaming <- err
		r.renaming, r.renamed = nil, false
	}
}

func (c *Client) roomStatus(room string, x *mucUserXML, body string) bool {
	if x == nil {
		return false
	}
	codes := x.codes()
	change := slices.ContainsFunc(codes, func(n int) bool { return n >= 102 && n <= 104 || n >= 170 && n <= 174 })
	switch {
	case change:
	case len(codes) > 0 && body == "":
		c.log.Debug("room status dropped", "event", "room_status_dropped", "room", room, "codes", fmt.Sprint(codes))
		return true
	default:
		return false
	}
	c.log.Debug("room config changed", "event", "room_config_changed", "room", room, "codes", fmt.Sprint(codes))
	c.mu.Lock()
	defer c.mu.Unlock()
	c.roomsMu.Lock()
	r := c.rooms[room]
	var seq int
	if r == nil {
		c.log.Debug("room info skipped", "event", "room_info_skipped", "room", room)
	} else {
		seq = r.infoStart()
	}
	c.roomsMu.Unlock()
	c.emit(RoomConfigChanged{Room: room, Codes: codes})
	if r == nil {
		return true
	}
	c.roomInfoReread(room, r, seq)
	return true
}

func (c *Client) roomInfoReread(room string, r *mucRoom, seq int) {
	c.goSess("room info", func(ctx context.Context) {
		inf, err := c.discoInfo(ctx, "room info", room, "")
		if err != nil {
			c.log.Debug("room info failed", "event", "room_info_failed", "room", room, "err", err)
			return
		}
		c.mu.Lock()
		c.roomsMu.Lock()
		ok := c.rooms[room] == r && r.setInfo(seq, inf)
		var occ jid.JID
		gained := false
		emitInfo := false
		var info DiscoInfo
		avatarChanged := false
		var avatarHash string
		if ok {
			gained = occupantIDResendNeeded(r)
			occ = r.occupantJID()
			if r.state == RoomStateJoined {
				emitInfo, info = true, r.info.clone()
				if h := firstRoomAvatar(r.info); h != r.avatar {
					r.avatar = h
					avatarChanged, avatarHash = true, h
				}
			}
		}
		if gained {
			c.log.Debug("room occupant-id resend", "event", "room_occupant_id_resend", "room", room)
		}
		if !ok {
			c.log.Debug("room info stale", "event", "room_info_stale", "room", room, "seq", seq)
		}
		c.roomsMu.Unlock()
		if emitInfo {
			c.emit(RoomInfoChanged{Room: room, Info: info})
		}
		if avatarChanged {
			c.emit(AvatarChanged{JID: room, Hash: avatarHash, Source: "vcard", Room: true})
			c.log.Debug("room avatar changed", "event", "room_avatar_changed", "room", room)
		}
		c.mu.Unlock()
		if gained {
			c.roomOccupantIDResend(ctx, room, occ)
		}
	})
}
