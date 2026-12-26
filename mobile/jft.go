// SPDX-License-Identifier: AGPL-3.0-only

package mobile

import (
	"context"
	"fmt"
	"os"

	"github.com/confund0/siproxygo-lib"
)

func init() {
	encoders = append(encoders, encodeFileOffer, encodeFileOfferEnded)
}

type fileOfferEvent struct {
	SID         string            `json:"sid"`
	From        string            `json:"from"`
	Name        string            `json:"name"`
	Size        int64             `json:"size"`
	MediaType   string            `json:"mediaType,omitempty"`
	Desc        string            `json:"desc,omitempty"`
	DateMillis  int64             `json:"date"`
	Hashes      map[string][]byte `json:"hashes,omitempty"`
	Device      uint32            `json:"device"`
	Version     uint8             `json:"version"`
	Trust       int               `json:"trust"`
	Fingerprint string            `json:"fingerprint,omitempty"`
}

type fileOfferEndedEvent struct {
	SID    string `json:"sid"`
	From   string `json:"from"`
	Reason string `json:"reason"`
	Text   string `json:"text,omitempty"`
}

type sendFileResult struct {
	SID   string `json:"sid"`
	Bytes int64  `json:"bytes"`
}

type acceptFileResult struct {
	Bytes    int64 `json:"bytes"`
	Verified bool  `json:"verified"`
}

func encodeFileOffer(e bisat.Event) (string, any, bool) {
	fo, ok := e.(bisat.FileOffer)
	if !ok {
		return "", nil, false
	}
	return "fileOffer", fileOfferEvent{
		SID: fo.SID, From: fo.From, Name: fo.Name, Size: fo.Size,
		MediaType: fo.MediaType, Desc: fo.Desc, DateMillis: unixMillis(fo.Date),
		Hashes:      fo.Hashes,
		Device:      fo.Device,
		Version:     uint8(fo.Version),
		Trust:       int(fo.Trust),
		Fingerprint: fo.Fingerprint,
	}, true
}

func encodeFileOfferEnded(e bisat.Event) (string, any, bool) {
	fe, ok := e.(bisat.FileOfferEnded)
	if !ok {
		return "", nil, false
	}
	reason := string(fe.Reason)
	if fe.Err != nil {
		reason = decryptFailedReason(fe.Err)
	}
	return "fileOfferEnded", fileOfferEndedEvent{
		SID: fe.SID, From: fe.From, Reason: reason, Text: fe.Text,
	}, true
}

func (c *Client) SendFile(to, path, name, mediaType string, encrypt bool) (reqID string) {
	defer c.recoverPanic("SendFile")
	f, err := os.Open(path)
	if err != nil {
		return c.doFailed("SendFile", inputError("open: "+err.Error()))
	}
	info, err := f.Stat()
	if err != nil {
		f.Close()
		return c.doFailed("SendFile", inputError("stat: "+err.Error()))
	}
	if !info.Mode().IsRegular() {
		f.Close()
		return c.doFailed("SendFile", inputError("not a regular file"))
	}
	if !c.hasCore() {
		f.Close()
		return c.doFailed("SendFile", notConnectedError())
	}
	size := info.Size()
	id := newRequestID()
	ctx, watch := newIdleStallWatch()
	tracker := newProgressTracker(c.l, id, size, watch)
	body := progressReader{r: f, p: tracker}
	c.startCancelable(id, "SendFile", ctx, watch.stop, func() { f.Close() }, func(ctx context.Context, core *bisat.Client) (any, error) {
		defer f.Close()
		defer tracker.final()
		sid, err := core.SendFile(ctx, to, bisat.FileSend{Name: name, Size: size, MediaType: mediaType, Encrypt: encrypt}, body)
		var v any
		if sid != "" {
			v = sendFileResult{SID: sid, Bytes: tracker.bytes()}
		}
		if err != nil {
			if watch.stalled.Load() {
				return v, errTransferStalled
			}
			return v, err
		}
		return v, nil
	})
	return id
}

type partFile struct {
	path    string
	f       *os.File
	created bool
}

func (p *partFile) Write(b []byte) (int, error) {
	if p.f == nil {
		f, err := os.Create(p.path)
		if err != nil {
			return 0, fmt.Errorf("%w: create: %v", bisat.ErrInvalidArgument, err)
		}
		p.f, p.created = f, true
	}
	return p.f.Write(b)
}

func (p *partFile) discard() {
	if p.f != nil {
		p.f.Close()
	}
	if p.created {
		os.Remove(p.path)
	}
}

func (p *partFile) commit(destPath string) error {
	if p.f == nil {
		return nil
	}
	if err := p.f.Close(); err != nil {
		os.Remove(p.path)
		return err
	}
	if err := os.Rename(p.path, destPath); err != nil {
		os.Remove(p.path)
		return err
	}
	return nil
}

func (c *Client) AcceptFile(sid, destPath string, maxBytes int64) (reqID string) {
	defer c.recoverPanic("AcceptFile")
	c.mu.Lock()
	core := c.core
	c.mu.Unlock()
	if core == nil {
		return c.doFailed("AcceptFile", notConnectedError())
	}
	var total int64
	if offer, ok := core.PendingFileOffer(sid); ok {
		total = offer.Size
	}
	id := newRequestID()
	ctx, watch := newStallWatch()
	tracker := newProgressTracker(c.l, id, total, watch)
	part := &partFile{path: destPath + ".part"}
	c.startCancelable(id, "AcceptFile", ctx, watch.stop, func() {}, func(ctx context.Context, core *bisat.Client) (any, error) {
		defer tracker.final()
		verified, err := core.ReceiveFile(ctx, sid, progressWriter{w: part, p: tracker}, maxBytes)
		if err != nil {
			part.discard()
			if watch.stalled.Load() {
				return nil, errTransferStalled
			}
			return nil, err
		}
		if err := part.commit(destPath); err != nil {
			return nil, fmt.Errorf("bisat: accept file: %w", err)
		}
		return acceptFileResult{Bytes: tracker.bytes(), Verified: verified}, nil
	})
	return id
}

func (c *Client) RejectFile(sid, reason string) (reqID string) {
	defer c.recoverPanic("RejectFile")
	return c.do("RejectFile", func(ctx context.Context, core *bisat.Client) (any, error) {
		return nil, core.RejectFile(sid, bisat.CallReason(reason))
	})
}
