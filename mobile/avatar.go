// SPDX-License-Identifier: AGPL-3.0-only

package mobile

import (
	"context"
	"fmt"
	"io"
	"os"

	"github.com/confund0/siproxygo-lib"
)

func init() {
	encoders = append(encoders, encodeAvatarChanged)
}

type avatarEvent struct {
	JID    string `json:"jid"`
	Hash   string `json:"hash"`
	Type   string `json:"type,omitempty"`
	Source string `json:"source"`
	Room   bool   `json:"room"`
}

func encodeAvatarChanged(e bisat.Event) (string, any, bool) {
	m, ok := e.(bisat.AvatarChanged)
	if !ok {
		return "", nil, false
	}
	return "avatar", avatarEvent{JID: m.JID, Hash: m.Hash, Type: m.Type, Source: m.Source, Room: m.Room}, true
}

type publishAvatarResult struct {
	Hash string `json:"hash"`
}

func (c *Client) PublishAvatar(path, mediaType string, width, height int, open bool) (reqID string) {
	defer c.recoverPanic("PublishAvatar")
	return c.do("PublishAvatar", func(ctx context.Context, core *bisat.Client) (any, error) {
		data, err := readAvatarFile("publishavatar", path)
		if err != nil {
			return nil, err
		}
		hash, err := core.PublishAvatar(ctx, bisat.AvatarImage{
			Data: data, Type: mediaType, Width: width, Height: height,
		}, open)
		if err != nil {
			return nil, err
		}
		return publishAvatarResult{Hash: hash}, nil
	})
}

func (c *Client) SetRoomAvatar(room, path, mediaType string) (reqID string) {
	defer c.recoverPanic("SetRoomAvatar")
	return c.do("SetRoomAvatar", func(ctx context.Context, core *bisat.Client) (any, error) {
		data, err := readAvatarFile("setroomavatar", path)
		if err != nil {
			return nil, err
		}
		hash, err := core.SetRoomAvatar(ctx, room, bisat.AvatarImage{Data: data, Type: mediaType})
		if err != nil {
			return nil, err
		}
		return publishAvatarResult{Hash: hash}, nil
	})
}

func readAvatarFile(op, path string) ([]byte, error) {
	if fi, err := os.Stat(path); err != nil || !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("bisat: %s: not a regular file: %w", op, bisat.ErrInvalidArgument)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("bisat: %s: %w: %w", op, err, bisat.ErrInvalidArgument)
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() || fi.Size() > bisat.MaxAvatarBytes {
		return nil, fmt.Errorf("bisat: %s: not a regular file within the cap: %w", op, bisat.ErrInvalidArgument)
	}
	data, err := io.ReadAll(io.LimitReader(f, bisat.MaxAvatarBytes+1))
	if err != nil {
		return nil, fmt.Errorf("bisat: %s: %w: %w", op, err, bisat.ErrInvalidArgument)
	}
	return data, nil
}

func (c *Client) FetchAvatar(jid, hash, destPath string) (reqID string) {
	defer c.recoverPanic("FetchAvatar")
	return c.do("FetchAvatar", func(ctx context.Context, core *bisat.Client) (any, error) {
		data, err := core.FetchAvatar(ctx, jid, hash)
		if err != nil {
			return nil, err
		}

		partPath := destPath + ".part"
		f, err := os.Create(partPath)
		if err != nil {
			return nil, fmt.Errorf("bisat: fetchavatar: create: %w: %w", err, bisat.ErrInvalidArgument)
		}
		if _, err := f.Write(data); err != nil {
			f.Close()
			os.Remove(partPath)
			return nil, fmt.Errorf("bisat: fetchavatar: %w", err)
		}
		if err := f.Close(); err != nil {
			os.Remove(partPath)
			return nil, fmt.Errorf("bisat: fetchavatar: %w", err)
		}
		if err := os.Rename(partPath, destPath); err != nil {
			os.Remove(partPath)
			return nil, fmt.Errorf("bisat: fetchavatar: %w", err)
		}
		return downloadResult{Bytes: int64(len(data))}, nil
	})
}

func (c *Client) DeleteAvatar() (reqID string) {
	defer c.recoverPanic("DeleteAvatar")
	return c.do("DeleteAvatar", func(ctx context.Context, core *bisat.Client) (any, error) {
		return nil, core.DeleteAvatar(ctx)
	})
}

func (c *Client) DeleteRoomAvatar(room string) (reqID string) {
	defer c.recoverPanic("DeleteRoomAvatar")
	return c.do("DeleteRoomAvatar", func(ctx context.Context, core *bisat.Client) (any, error) {
		return nil, core.DeleteRoomAvatar(ctx, room)
	})
}

func (c *Client) AvatarMetadata(jid string) (reqID string) {
	defer c.recoverPanic("AvatarMetadata")
	return c.do("AvatarMetadata", func(ctx context.Context, core *bisat.Client) (any, error) {
		ev, err := core.AvatarMetadata(ctx, jid)
		if err != nil {
			return nil, err
		}
		return avatarEvent{JID: ev.JID, Hash: ev.Hash, Type: ev.Type, Source: ev.Source, Room: ev.Room}, nil
	})
}
