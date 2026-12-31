// SPDX-License-Identifier: AGPL-3.0-only

package bisat

import (
	"context"
	"errors"
	"fmt"
	"slices"
)

func omemoRoom(features []string) bool {
	return slices.Contains(features, "muc_nonanonymous") && slices.Contains(features, "muc_membersonly")
}

func (r *mucRoom) setMember(real, aff string) {
	bare, err := bareOf(real)
	if err != nil || bare == "" {
		return
	}
	switch aff {
	case "owner", "admin", "member":
		r.members[bare] = aff
	default:
		delete(r.members, bare)
	}
	if r.touched != nil {
		r.touched[bare] = true
	}
}

func (c *Client) roomMembersFetch(r *mucRoom) *devFetch {
	if r.membersFetch != nil {
		return r.membersFetch
	}
	f := &devFetch{done: make(chan struct{})}
	r.membersFetch, r.touched = f, map[string]bool{}
	key, gen := r.jid.String(), r.gen
	c.goSess("room members fetch", func(ctx context.Context) {
		defer func() {
			c.roomsMu.Lock()
			r.touched, r.membersFetch = nil, nil
			c.roomsMu.Unlock()
			close(f.done)
		}()
		f.err = errors.New("bisat: room members fetch ended with a panic")
		var owners, admins, members []Occupant
		var err error
		for _, step := range [...]struct {
			aff string
			dst *[]Occupant
		}{{"owner", &owners}, {"admin", &admins}, {"member", &members}} {
			*step.dst, err = c.Members(ctx, key, step.aff)
			if err != nil {
				break
			}
		}
		f.err = err
		n := 0
		stale := false
		c.roomsMu.Lock()
		if err == nil {
			if c.rooms[key] == r && r.gen == gen {
				nm := make(map[string]string, len(owners)+len(admins)+len(members))
				for _, grp := range [...]struct {
					list []Occupant
					aff  string
				}{{owners, "owner"}, {admins, "admin"}, {members, "member"}} {
					for _, o := range grp.list {
						if bare, err := bareOf(o.JID); err == nil && bare != "" {
							nm[bare] = grp.aff
						}
					}
				}
				for bare := range r.touched {
					if aff, ok := r.members[bare]; ok {
						nm[bare] = aff
					} else {
						delete(nm, bare)
					}
				}
				r.members, r.membersOK = nm, true
				n = len(nm)
			} else {
				stale = true
			}
		}
		c.roomsMu.Unlock()
		switch {
		case err != nil:
			c.log.Debug("room members fetch failed", "event", "room_members", "result", "failed", "err", err)
		case stale:
			c.log.Debug("room members fetch dropped", "event", "room_members", "result", "dropped", "reason", "stale")
		default:
			c.log.Debug("room members fetch ok", "event", "room_members", "result", "ok", "count", n)
		}
	})
	return f
}

func (c *Client) roomAffiliations(room string, x *mucUserXML) {
	c.roomsMu.Lock()
	defer c.roomsMu.Unlock()
	r := c.rooms[room]
	if r == nil {
		return
	}
	for _, it := range x.Items {
		if it.JID != "" && it.Affiliation != "" {
			r.setMember(it.JID, it.Affiliation)
		}
	}
}

func (r *mucRoom) recipientsLocked(me string) []string {
	out := make([]string, 0, len(r.members))
	for bare := range r.members {
		if bare != me {
			out = append(out, bare)
		}
	}
	slices.Sort(out)
	return out
}

func (c *Client) roomRecipients(ctx context.Context, room string) ([]string, error) {
	const op = "room recipients"
	rj, err := roomJID(room)
	if err != nil {
		return nil, fmt.Errorf("bisat: %s: room: %w", op, err)
	}
	key := rj.String()
	c.mu.Lock()
	c.roomsMu.Lock()
	r := c.rooms[key]
	switch {
	case r == nil || !(r.state == RoomStateJoined || r.held):
		c.roomsMu.Unlock()
		c.mu.Unlock()
		return nil, fmt.Errorf("bisat: %s: %w", op, ErrNotJoined)
	case !omemoRoom(r.info.Features):
		c.roomsMu.Unlock()
		c.mu.Unlock()
		return nil, fmt.Errorf("bisat: %s: %w", op, ErrNotAllowed)
	}
	var f *devFetch
	if !r.held && r.state == RoomStateJoined && !r.membersOK {
		f = c.roomMembersFetch(r)
	}
	c.roomsMu.Unlock()
	c.mu.Unlock()
	if f != nil {
		select {
		case <-f.done:
		case <-ctx.Done():
			return nil, fmt.Errorf("bisat: %s: %w", op, ctx.Err())
		}
	}

	return c.RoomMembers(room)
}

func (c *Client) RoomMembers(room string) ([]string, error) {
	const op = "room members"
	if err := c.offErr(op, FeatureOMEMO); err != nil {
		return nil, err
	}
	rj, err := roomJID(room)
	if err != nil {
		return nil, fmt.Errorf("bisat: %s: room: %w: %w", op, err, ErrInvalidArgument)
	}
	key := rj.String()
	c.mu.Lock()
	defer c.mu.Unlock()
	c.roomsMu.Lock()
	defer c.roomsMu.Unlock()
	r := c.rooms[key]
	switch {
	case r == nil || !(r.state == RoomStateJoined || r.held):
		return nil, fmt.Errorf("bisat: %s: %w", op, ErrNotJoined)
	case !omemoRoom(r.info.Features):
		return nil, fmt.Errorf("bisat: %s: %w", op, ErrNotAllowed)
	}
	if !r.held && r.state == RoomStateJoined && !r.membersOK {
		c.roomMembersFetch(r)
	}
	return r.recipientsLocked(c.jid.Bare().String()), nil
}
