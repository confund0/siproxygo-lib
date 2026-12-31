// SPDX-License-Identifier: AGPL-3.0-only

package mobile

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/confund0/siproxygo-lib"
)

func init() {
	encoders = append(encoders,
		encodeRoomJoined,
		encodeRoomLeft,
		encodeOccupantChanged,
		encodeRoomSubject,
		encodeRoomMessageStanzaID,
	)
}

func millisToTime(ms int64) time.Time {
	if ms == 0 {
		return time.Time{}
	}
	return time.UnixMilli(ms)
}

func roomStateString(s bisat.RoomState) string {
	switch s {
	case bisat.RoomStateJoining:
		return "joining"
	case bisat.RoomStateJoined:
		return "joined"
	case bisat.RoomStateLeaving:
		return "leaving"
	default:
		return ""
	}
}

type discoInfoJSON struct {
	Identities []discoIdentityJSON `json:"identities,omitempty"`
	Features   []string            `json:"features,omitempty"`
	Forms      []discoFormJSON     `json:"forms,omitempty"`
}
type discoIdentityJSON struct {
	Category string `json:"category"`
	Type     string `json:"type"`
	Name     string `json:"name,omitempty"`
	Lang     string `json:"lang,omitempty"`
}
type discoFormJSON struct {
	Type   string              `json:"type"`
	Fields map[string][]string `json:"fields"`
}

func discoInfoToJSON(d bisat.DiscoInfo) *discoInfoJSON {
	if len(d.Identities) == 0 && len(d.Features) == 0 && len(d.Forms) == 0 {
		return nil
	}
	out := &discoInfoJSON{Features: d.Features}
	for _, id := range d.Identities {
		out.Identities = append(out.Identities, discoIdentityJSON{Category: id.Category, Type: id.Type, Name: id.Name, Lang: id.Lang})
	}
	for _, f := range d.Forms {
		out.Forms = append(out.Forms, discoFormJSON{Type: f.Type, Fields: f.Fields})
	}
	return out
}

type roomJSON struct {
	JID      string         `json:"jid"`
	Nick     string         `json:"nick"`
	State    string         `json:"state"`
	Subject  string         `json:"subject"`
	Info     *discoInfoJSON `json:"info,omitempty"`
	Codes    []int          `json:"codes,omitempty"`
	Occupant occupantJSON   `json:"occupant"`
}

func roomToJSON(r bisat.Room) roomJSON {
	return roomJSON{
		JID: r.JID, Nick: r.Nick, State: roomStateString(r.State),
		Subject: r.Subject, Info: discoInfoToJSON(r.Info), Codes: r.Codes,
		Occupant: occupantToJSON(r.Occupant),
	}
}

type occupantJSON struct {
	Nick        string `json:"nick"`
	JID         string `json:"jid,omitempty"`
	Affiliation string `json:"affiliation"`
	Role        string `json:"role"`
	Show        string `json:"show"`
	Status      string `json:"status"`
	Self        bool   `json:"self"`
	OccupantID  string `json:"occupantId,omitempty"`
}

func occupantToJSON(o bisat.Occupant) occupantJSON {
	return occupantJSON{
		Nick: o.Nick, JID: o.JID, Affiliation: o.Affiliation, Role: o.Role,
		Show: o.Show, Status: o.Status, Self: o.Self, OccupantID: o.OccupantID,
	}
}

func occupantsToJSON(occs []bisat.Occupant) []occupantJSON {
	out := make([]occupantJSON, len(occs))
	for i, o := range occs {
		out[i] = occupantToJSON(o)
	}
	return out
}

type roomJoinedEvent struct {
	Room      string         `json:"room"`
	Nick      string         `json:"nick"`
	Codes     []int          `json:"codes,omitempty"`
	Rejoin    bool           `json:"rejoin"`
	Occupant  occupantJSON   `json:"occupant"`
	Occupants []occupantJSON `json:"occupants"`
	Info      *discoInfoJSON `json:"info,omitempty"`
}

func encodeRoomJoined(e bisat.Event) (string, any, bool) {
	m, ok := e.(bisat.RoomJoined)
	if !ok {
		return "", nil, false
	}
	return "roomJoined", roomJoinedEvent{Room: m.Room, Nick: m.Nick, Codes: m.Codes, Rejoin: m.Rejoin,
		Occupant: occupantToJSON(m.Occupant), Occupants: occupantsToJSON(m.Occupants), Info: discoInfoToJSON(m.Info)}, true
}

type roomLeftEvent struct {
	Room      string     `json:"room"`
	Codes     []int      `json:"codes,omitempty"`
	Actor     string     `json:"actor,omitempty"`
	Reason    string     `json:"reason,omitempty"`
	Cause     string     `json:"cause"`
	Alternate string     `json:"alternate,omitempty"`
	Error     *errorJSON `json:"error,omitempty"`
}

func encodeRoomLeft(e bisat.Event) (string, any, bool) {
	m, ok := e.(bisat.RoomLeft)
	if !ok {
		return "", nil, false
	}
	return "roomLeft", roomLeftEvent{
		Room: m.Room, Codes: m.Codes, Actor: m.Actor, Reason: m.Reason,
		Cause: string(m.Cause), Alternate: m.Alternate, Error: newError(m.Err),
	}, true
}

type occupantChangedEvent struct {
	Room      string       `json:"room"`
	Occupant  occupantJSON `json:"occupant"`
	Available bool         `json:"available"`
	NewNick   string       `json:"newNick,omitempty"`
	Codes     []int        `json:"codes,omitempty"`
}

func encodeOccupantChanged(e bisat.Event) (string, any, bool) {
	m, ok := e.(bisat.OccupantChanged)
	if !ok {
		return "", nil, false
	}
	return "occupant", occupantChangedEvent{
		Room: m.Room, Occupant: occupantToJSON(m.Occupant),
		Available: m.Available, NewNick: m.NewNick, Codes: m.Codes,
	}, true
}

type roomSubjectEvent struct {
	Room        string `json:"room"`
	Subject     string `json:"subject"`
	From        string `json:"from"`
	DelayMillis int64  `json:"delay"`
}

func encodeRoomSubject(e bisat.Event) (string, any, bool) {
	m, ok := e.(bisat.RoomSubject)
	if !ok {
		return "", nil, false
	}
	return "roomSubject", roomSubjectEvent{
		Room: m.Room, Subject: m.Subject, From: m.From, DelayMillis: unixMillis(m.Delay),
	}, true
}

type roomMessageStanzaIDEvent struct {
	Room     string `json:"room"`
	ID       string `json:"id"`
	StanzaID string `json:"stanzaId"`
}

func encodeRoomMessageStanzaID(e bisat.Event) (string, any, bool) {
	m, ok := e.(bisat.RoomMessageStanzaID)
	if !ok {
		return "", nil, false
	}
	return "roomStanzaId", roomMessageStanzaIDEvent{Room: m.Room, ID: m.ID, StanzaID: m.StanzaID}, true
}

type joinOptionsInput struct {
	Password   string    `json:"password"`
	NoHistory  bool      `json:"noHistory"`
	MaxStanzas int       `json:"maxStanzas"`
	Since      int64     `json:"since"`
	Config     *formJSON `json:"config"`
}

func parseJoinOptions(optionsJSON string) (bisat.JoinOptions, error) {
	if optionsJSON == "" {
		return bisat.JoinOptions{}, nil
	}
	var in joinOptionsInput
	if err := json.Unmarshal([]byte(optionsJSON), &in); err != nil {
		return bisat.JoinOptions{}, fmt.Errorf("bad optionsJSON: %w", err)
	}
	var config *bisat.Form
	if in.Config != nil {
		f := formFromJSON(*in.Config)
		config = &f
	}
	return bisat.JoinOptions{
		Password: in.Password, NoHistory: in.NoHistory,
		MaxStanzas: in.MaxStanzas, Since: millisToTime(in.Since), Config: config,
	}, nil
}

func (c *Client) JoinRoom(room, nick, optionsJSON string) (reqID string) {
	defer c.recoverPanic("JoinRoom")
	opts, err := parseJoinOptions(optionsJSON)
	if err != nil {
		return c.doFailed("JoinRoom", inputError(err.Error()))
	}
	return c.do("JoinRoom", func(ctx context.Context, core *bisat.Client) (any, error) {
		r, err := core.JoinRoom(ctx, room, nick, opts)
		if err != nil {
			return nil, err
		}
		return roomToJSON(r), nil
	})
}

func (c *Client) LeaveRoom(room, status string) (reqID string) {
	defer c.recoverPanic("LeaveRoom")
	return c.do("LeaveRoom", func(ctx context.Context, core *bisat.Client) (any, error) {
		return nil, core.LeaveRoom(ctx, room, status)
	})
}

func (c *Client) SetRoomNick(room, nick string) (reqID string) {
	defer c.recoverPanic("SetRoomNick")
	return c.do("SetRoomNick", func(ctx context.Context, core *bisat.Client) (any, error) {
		return nil, core.SetRoomNick(ctx, room, nick)
	})
}

func (c *Client) SetRoomSubject(room, subject string) (reqID string) {
	defer c.recoverPanic("SetRoomSubject")
	return c.do("SetRoomSubject", func(ctx context.Context, core *bisat.Client) (any, error) {
		return nil, core.SetRoomSubject(ctx, room, subject)
	})
}

func (c *Client) SendRoomMessage(room, body, optionsJSON string) (reqID string) {
	defer c.recoverPanic("SendRoomMessage")
	opts, err := parseSendOptions(optionsJSON)
	if err != nil {
		return c.doFailed("SendRoomMessage", inputError(err.Error()))
	}
	return c.do("SendRoomMessage", func(ctx context.Context, core *bisat.Client) (any, error) {
		return core.SendRoomMessage(ctx, room, body, opts)
	})
}

func (c *Client) SendRoomEncrypted(room, body, optionsJSON string) (reqID string) {
	defer c.recoverPanic("SendRoomEncrypted")
	opts, err := parseSendOptions(optionsJSON)
	if err != nil {
		return c.doFailed("SendRoomEncrypted", inputError(err.Error()))
	}
	return c.do("SendRoomEncrypted", func(ctx context.Context, core *bisat.Client) (any, error) {
		return core.SendRoomEncrypted(ctx, room, body, opts)
	})
}

func (c *Client) Occupants(room string) (reqID string) {
	defer c.recoverPanic("Occupants")
	return c.do("Occupants", func(ctx context.Context, core *bisat.Client) (any, error) {
		occs, err := core.Occupants(room)
		if err != nil {
			return nil, err
		}
		return occupantsToJSON(occs), nil
	})
}

func (c *Client) RoomMembers(room string) (reqID string) {
	defer c.recoverPanic("RoomMembers")
	return c.do("RoomMembers", func(ctx context.Context, core *bisat.Client) (any, error) {
		members, err := core.RoomMembers(room)
		if err != nil {
			return nil, err
		}
		return members, nil
	})
}
