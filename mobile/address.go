// SPDX-License-Identifier: AGPL-3.0-only

package mobile

import (
	"context"

	"github.com/confund0/siproxygo-lib"
)

type addressJSON struct {
	Kind     string         `json:"kind"`
	Address  string         `json:"address"`
	Action   string         `json:"action"`
	Body     string         `json:"body,omitempty"`
	Password string         `json:"password,omitempty"`
	Preauth  string         `json:"preauth,omitempty"`
	Name     string         `json:"name,omitempty"`
	IBR      bool           `json:"ibr"`
	OMEMO    []omemoKeyJSON `json:"omemo"`
	Room     *roomFactsJSON `json:"room,omitempty"`
}

type omemoKeyJSON struct {
	Device      uint32 `json:"device"`
	Fingerprint string `json:"fingerprint"`
}

type roomFactsJSON struct {
	Exists            bool   `json:"exists"`
	Name              string `json:"name"`
	Public            bool   `json:"public"`
	MembersOnly       bool   `json:"membersOnly"`
	PasswordProtected bool   `json:"passwordProtected"`
	NonAnonymous      bool   `json:"nonAnonymous"`
	Description       string `json:"description"`
	Subject           string `json:"subject"`
	Occupants         int    `json:"occupants"`
	AvatarHash        string `json:"avatarHash"`
}

func addressToJSON(a bisat.Address) addressJSON {
	keys := make([]omemoKeyJSON, len(a.OMEMO))
	for i, k := range a.OMEMO {
		keys[i] = omemoKeyJSON{Device: k.Device, Fingerprint: k.Fingerprint}
	}
	j := addressJSON{
		Kind: string(a.Kind), Address: a.JID, Action: string(a.Action),
		Body: a.Body, Password: a.Password, Preauth: a.Preauth, Name: a.Name,
		IBR: a.IBR, OMEMO: keys,
	}
	if a.Room != nil {
		j.Room = &roomFactsJSON{
			Exists: a.Room.Exists, Name: a.Room.Name, Public: a.Room.Public,
			MembersOnly: a.Room.MembersOnly, PasswordProtected: a.Room.PasswordProtected,
			NonAnonymous: a.Room.NonAnonymous, Description: a.Room.Description,
			Subject: a.Room.Subject, Occupants: a.Room.Occupants,
			AvatarHash: a.Room.AvatarHash,
		}
	}
	return j
}

func ParseAddress(input string) (res string) {
	defer func() {
		if r := recover(); r != nil {
			res = syncResultJSON(nil, panicError(r))
		}
	}()
	a, err := bisat.ParseAddress(input)
	if err != nil {
		return syncResultJSON(nil, newError(err))
	}
	return syncResultJSON(addressToJSON(a), nil)
}

func (c *Client) ResolveAddress(input string) (reqID string) {
	defer c.recoverPanic("ResolveAddress")
	return c.do("ResolveAddress", func(ctx context.Context, core *bisat.Client) (any, error) {
		a, err := core.ResolveAddress(ctx, input)
		if err != nil {
			return nil, err
		}
		return addressToJSON(a), nil
	})
}

func FetchInvitePage(link, proxy string) (res string) {
	defer func() {
		if r := recover(); r != nil {
			res = syncResultJSON(nil, panicError(r))
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), callTimeout)
	defer cancel()
	a, err := bisat.FetchInvitePage(ctx, link, proxy)
	if err != nil {
		return syncResultJSON(nil, newError(err))
	}
	return syncResultJSON(addressToJSON(a), nil)
}
