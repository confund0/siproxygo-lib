// SPDX-License-Identifier: AGPL-3.0-only

package mobile

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/confund0/siproxygo-lib"
)

func init() {
	encoders = append(encoders,
		encodeRoomConfigChanged,
		encodeRoomInfoChanged,
		encodeMessageRetracted,
		encodeMessageModerated,
	)
}

type formFieldJSON struct {
	Var      string           `json:"var"`
	Type     string           `json:"type"`
	Label    string           `json:"label,omitempty"`
	Values   []string         `json:"values,omitempty"`
	Options  []formOptionJSON `json:"options,omitempty"`
	Required bool             `json:"required,omitempty"`
	Media    []formMediaJSON  `json:"media,omitempty"`
}

type formOptionJSON struct {
	Label string `json:"label,omitempty"`
	Value string `json:"value"`
}

type formMediaJSON struct {
	Type string `json:"type"`
	URI  string `json:"uri"`
	Data []byte `json:"data,omitempty"`
}

type formJSON struct {
	Fields []formFieldJSON `json:"fields"`
}

func formToJSON(f bisat.Form) formJSON {
	out := formJSON{Fields: make([]formFieldJSON, len(f.Fields))}
	for i, ff := range f.Fields {
		fj := formFieldJSON{Var: ff.Var, Type: ff.Type, Label: ff.Label, Values: ff.Values, Required: ff.Required}
		for _, o := range ff.Options {
			fj.Options = append(fj.Options, formOptionJSON{Label: o.Label, Value: o.Value})
		}
		for _, m := range ff.Media {
			fj.Media = append(fj.Media, formMediaJSON{Type: m.Type, URI: m.URI, Data: m.Data})
		}
		out.Fields[i] = fj
	}
	return out
}

func formFromJSON(f formJSON) bisat.Form {
	out := bisat.Form{Fields: make([]bisat.FormField, len(f.Fields))}
	for i, fj := range f.Fields {
		ff := bisat.FormField{Var: fj.Var, Type: fj.Type, Label: fj.Label, Values: fj.Values, Required: fj.Required}
		for _, o := range fj.Options {
			ff.Options = append(ff.Options, bisat.FormOption{Label: o.Label, Value: o.Value})
		}
		for _, m := range fj.Media {
			ff.Media = append(ff.Media, bisat.FormMedia{Type: m.Type, URI: m.URI, Data: m.Data})
		}
		out.Fields[i] = ff
	}
	return out
}

func parseFormJSON(s string) (bisat.Form, error) {
	var f formJSON
	if err := json.Unmarshal([]byte(s), &f); err != nil {
		return bisat.Form{}, fmt.Errorf("bad formJSON: %w", err)
	}
	return formFromJSON(f), nil
}

type roomConfigChangedEvent struct {
	Room  string `json:"room"`
	Codes []int  `json:"codes,omitempty"`
}

func encodeRoomConfigChanged(e bisat.Event) (string, any, bool) {
	m, ok := e.(bisat.RoomConfigChanged)
	if !ok {
		return "", nil, false
	}
	return "roomConfigChanged", roomConfigChangedEvent{Room: m.Room, Codes: m.Codes}, true
}

type roomInfoChangedEvent struct {
	Room string         `json:"room"`
	Info *discoInfoJSON `json:"info,omitempty"`
}

func encodeRoomInfoChanged(e bisat.Event) (string, any, bool) {
	m, ok := e.(bisat.RoomInfoChanged)
	if !ok {
		return "", nil, false
	}
	return "roomInfoChanged", roomInfoChangedEvent{Room: m.Room, Info: discoInfoToJSON(m.Info)}, true
}

type messageRetractedEvent struct {
	ID          string `json:"id"`
	From        string `json:"from"`
	To          string `json:"to"`
	Type        string `json:"type"`
	Target      string `json:"target"`
	Reason      string `json:"reason,omitempty"`
	OccupantID  string `json:"occupantId,omitempty"`
	StanzaID    string `json:"stanzaId,omitempty"`
	Sent        bool   `json:"sent"`
	DelayMillis int64  `json:"delay"`
	Source      string `json:"source"`
	Device      uint32 `json:"device,omitempty"`
	Version     uint8  `json:"version,omitempty"`
	Trust       int    `json:"trust,omitempty"`
}

func encodeMessageRetracted(e bisat.Event) (string, any, bool) {
	m, ok := e.(bisat.MessageRetracted)
	if !ok {
		return "", nil, false
	}
	return "messageRetracted", messageRetractedEvent{
		ID: m.ID, From: m.From, To: m.To, Type: m.Type, Target: m.Target,
		Reason: m.Reason, OccupantID: m.OccupantID, StanzaID: m.StanzaID,
		Sent: m.Sent, DelayMillis: unixMillis(m.Delay), Source: sourceString(m.Source),
		Device: m.Device, Version: uint8(m.Version), Trust: int(m.Trust),
	}, true
}

type messageModeratedEvent struct {
	ID           string `json:"id"`
	Room         string `json:"room"`
	Target       string `json:"target"`
	By           string `json:"by,omitempty"`
	ByOccupantID string `json:"byOccupantId,omitempty"`
	Reason       string `json:"reason,omitempty"`
	StanzaID     string `json:"stanzaId,omitempty"`
	DelayMillis  int64  `json:"delay"`
	Source       string `json:"source"`
}

func encodeMessageModerated(e bisat.Event) (string, any, bool) {
	m, ok := e.(bisat.MessageModerated)
	if !ok {
		return "", nil, false
	}
	return "messageModerated", messageModeratedEvent{
		ID: m.ID, Room: m.Room, Target: m.Target, By: m.By, ByOccupantID: m.ByOccupantID,
		Reason: m.Reason, StanzaID: m.StanzaID, DelayMillis: unixMillis(m.Delay), Source: sourceString(m.Source),
	}, true
}

func (c *Client) RoomConfig(room string) (reqID string) {
	defer c.recoverPanic("RoomConfig")
	return c.do("RoomConfig", func(ctx context.Context, core *bisat.Client) (any, error) {
		f, err := core.RoomConfig(ctx, room)
		if err != nil {
			return nil, err
		}
		return formToJSON(f), nil
	})
}

func (c *Client) SetRoomConfig(room, formJSON string) (reqID string) {
	defer c.recoverPanic("SetRoomConfig")
	f, err := parseFormJSON(formJSON)
	if err != nil {
		return c.doFailed("SetRoomConfig", inputError(err.Error()))
	}
	return c.do("SetRoomConfig", func(ctx context.Context, core *bisat.Client) (any, error) {
		return nil, core.SetRoomConfig(ctx, room, f)
	})
}

func (c *Client) DestroyRoom(room, reason string) (reqID string) {
	defer c.recoverPanic("DestroyRoom")
	return c.do("DestroyRoom", func(ctx context.Context, core *bisat.Client) (any, error) {
		return nil, core.DestroyRoom(ctx, room, reason)
	})
}

func (c *Client) SetAffiliation(room, user, affiliation, reason string) (reqID string) {
	defer c.recoverPanic("SetAffiliation")
	return c.do("SetAffiliation", func(ctx context.Context, core *bisat.Client) (any, error) {
		return nil, core.SetAffiliation(ctx, room, user, affiliation, reason)
	})
}

func (c *Client) SetRole(room, nick, role, reason string) (reqID string) {
	defer c.recoverPanic("SetRole")
	return c.do("SetRole", func(ctx context.Context, core *bisat.Client) (any, error) {
		return nil, core.SetRole(ctx, room, nick, role, reason)
	})
}

func (c *Client) Members(room, affiliation string) (reqID string) {
	defer c.recoverPanic("Members")
	return c.do("Members", func(ctx context.Context, core *bisat.Client) (any, error) {
		occs, err := core.Members(ctx, room, affiliation)
		if err != nil {
			return nil, err
		}
		return occupantsToJSON(occs), nil
	})
}

func (c *Client) RequestVoice(room string) (reqID string) {
	defer c.recoverPanic("RequestVoice")
	return c.do("RequestVoice", func(ctx context.Context, core *bisat.Client) (any, error) {
		return nil, core.RequestVoice(ctx, room)
	})
}

func (c *Client) RoomReservedNick(room string) (reqID string) {
	defer c.recoverPanic("RoomReservedNick")
	return c.do("RoomReservedNick", func(ctx context.Context, core *bisat.Client) (any, error) {
		return core.RoomReservedNick(ctx, room)
	})
}

type roomRegistrationResult struct {
	Form formJSON `json:"form"`
	Nick string   `json:"nick"`
}

func (c *Client) RoomRegistration(room string) (reqID string) {
	defer c.recoverPanic("RoomRegistration")
	return c.do("RoomRegistration", func(ctx context.Context, core *bisat.Client) (any, error) {
		f, nick, err := core.RoomRegistration(ctx, room)
		if err != nil {
			return nil, err
		}
		return roomRegistrationResult{Form: formToJSON(f), Nick: nick}, nil
	})
}

func (c *Client) RegisterWithRoom(room, formJSON string) (reqID string) {
	defer c.recoverPanic("RegisterWithRoom")
	f, err := parseFormJSON(formJSON)
	if err != nil {
		return c.doFailed("RegisterWithRoom", inputError(err.Error()))
	}
	return c.do("RegisterWithRoom", func(ctx context.Context, core *bisat.Client) (any, error) {
		return nil, core.RegisterWithRoom(ctx, room, f)
	})
}

func (c *Client) ModerateMessage(room, target, reason string) (reqID string) {
	defer c.recoverPanic("ModerateMessage")
	return c.do("ModerateMessage", func(ctx context.Context, core *bisat.Client) (any, error) {
		return nil, core.ModerateMessage(ctx, room, target, reason)
	})
}

func (c *Client) RetractInRoom(room, target string) (reqID string) {
	defer c.recoverPanic("RetractInRoom")
	return c.do("RetractInRoom", func(ctx context.Context, core *bisat.Client) (any, error) {
		return core.RetractInRoom(ctx, room, target)
	})
}
