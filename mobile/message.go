// SPDX-License-Identifier: AGPL-3.0-only

package mobile

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/confund0/siproxygo-lib"
)

func init() {
	encoders = append(encoders,
		encodeMessageReceived,
		encodeMessageAcked,
		encodeMessageDelivered,
		encodeMessageDisplayed,
		encodeMessageError,
		encodeChatStateChanged,
		encodeDecryptFailed,
		encodeCatchUpEnded,
		encodeHistoryEnded,
	)
}

type sharedFileEvent struct {
	ID           string            `json:"id"`
	Disposition  string            `json:"disposition"`
	Name         string            `json:"name"`
	MediaType    string            `json:"mediaType"`
	Desc         string            `json:"desc"`
	Size         int64             `json:"size"`
	Width        int               `json:"width"`
	Height       int               `json:"height"`
	LengthMillis int64             `json:"length"`
	Hashes       map[string][]byte `json:"hashes,omitempty"`
	URLs         []string          `json:"urls,omitempty"`
}

func encodeSharedFiles(files []bisat.SharedFile) []sharedFileEvent {
	if files == nil {
		return nil
	}
	out := make([]sharedFileEvent, len(files))
	for i, f := range files {
		out[i] = sharedFileToJSON(f)
	}
	return out
}

func unixMillis(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	return t.UnixMilli()
}

type messageEvent struct {
	ID            string            `json:"id"`
	From          string            `json:"from"`
	To            string            `json:"to"`
	Type          string            `json:"type"`
	Body          string            `json:"body"`
	OriginID      string            `json:"originId,omitempty"`
	StanzaID      string            `json:"stanzaId,omitempty"`
	Sent          bool              `json:"sent"`
	RoomSource    string            `json:"roomSource"`
	DelayMillis   int64             `json:"delay"`
	Device        uint32            `json:"device"`
	Version       uint8             `json:"version"`
	Trust         int               `json:"trust"`
	Fingerprint   string            `json:"fingerprint,omitempty"`
	Markable      bool              `json:"markable"`
	Files         []sharedFileEvent `json:"files,omitempty"`
	AttachTo      string            `json:"attachTo,omitempty"`
	Replace       string            `json:"replace,omitempty"`
	ReplyTo       string            `json:"replyTo,omitempty"`
	ReplyID       string            `json:"replyId,omitempty"`
	ReplyFallback string            `json:"replyFallback,omitempty"`
	OccupantID    string            `json:"occupantId,omitempty"`
	JID           string            `json:"jid,omitempty"`
	RefID         string            `json:"refId"`
	Source        string            `json:"source"`
}

func sourceString(s bisat.Source) string {
	switch s {
	case bisat.SourceCarbon:
		return "carbon"
	case bisat.SourceCatchUp:
		return "catchUp"
	case bisat.SourceHeld:
		return "held"
	case bisat.SourceHistory:
		return "history"
	default:
		return "live"
	}
}

func encodeMessageReceived(e bisat.Event) (string, any, bool) {
	m, ok := e.(bisat.MessageReceived)
	if !ok {
		return "", nil, false
	}
	return "message", messageEvent{
		ID:            m.ID,
		From:          m.From,
		To:            m.To,
		Type:          m.Type,
		Body:          m.Body,
		OriginID:      m.OriginID,
		StanzaID:      m.StanzaID,
		Sent:          m.Sent,
		RoomSource:    string(m.RoomSource),
		DelayMillis:   unixMillis(m.Delay),
		Device:        m.Device,
		Version:       uint8(m.Version),
		Trust:         int(m.Trust),
		Fingerprint:   m.Fingerprint,
		Markable:      m.Markable,
		Files:         encodeSharedFiles(m.Files),
		AttachTo:      m.AttachTo,
		Replace:       m.Replace,
		ReplyTo:       m.ReplyTo,
		ReplyID:       m.ReplyID,
		ReplyFallback: m.ReplyFallback,
		OccupantID:    m.OccupantID,
		JID:           m.JID,
		RefID:         m.RefID(),
		Source:        sourceString(m.Source),
	}, true
}

type messageAckedEvent struct {
	ID string `json:"id"`
}

func encodeMessageAcked(e bisat.Event) (string, any, bool) {
	m, ok := e.(bisat.MessageAcked)
	if !ok {
		return "", nil, false
	}
	return "acked", messageAckedEvent{ID: m.ID}, true
}

type messageDeliveredEvent struct {
	ID   string `json:"id"`
	From string `json:"from"`
}

func encodeMessageDelivered(e bisat.Event) (string, any, bool) {
	m, ok := e.(bisat.MessageDelivered)
	if !ok {
		return "", nil, false
	}
	return "delivered", messageDeliveredEvent{ID: m.ID, From: m.From}, true
}

type messageDisplayedEvent struct {
	ID   string `json:"id"`
	From string `json:"from"`
	To   string `json:"to"`
	Type string `json:"type"`
	Sent bool   `json:"sent"`
	JID  string `json:"jid"`
}

func encodeMessageDisplayed(e bisat.Event) (string, any, bool) {
	m, ok := e.(bisat.MessageDisplayed)
	if !ok {
		return "", nil, false
	}
	return "displayed", messageDisplayedEvent{
		ID: m.ID, From: m.From, To: m.To, Type: m.Type, Sent: m.Sent, JID: m.JID,
	}, true
}

type messageErrorEvent struct {
	ID    string     `json:"id"`
	From  string     `json:"from"`
	Type  string     `json:"type,omitempty"`
	Error *errorJSON `json:"error,omitempty"`
}

func encodeMessageError(e bisat.Event) (string, any, bool) {
	m, ok := e.(bisat.MessageError)
	if !ok {
		return "", nil, false
	}
	var ej *errorJSON
	if m.Err != nil {
		ej = newError(m.Err)
	}
	return "messageError", messageErrorEvent{ID: m.ID, From: m.From, Type: m.Type, Error: ej}, true
}

type chatStateEvent struct {
	From  string `json:"from"`
	To    string `json:"to"`
	State string `json:"state"`
	Sent  bool   `json:"sent"`
}

func encodeChatStateChanged(e bisat.Event) (string, any, bool) {
	m, ok := e.(bisat.ChatStateChanged)
	if !ok {
		return "", nil, false
	}
	return "chatState", chatStateEvent{From: m.From, To: m.To, State: string(m.State), Sent: m.Sent}, true
}

type decryptFailedEvent struct {
	From        string     `json:"from"`
	To          string     `json:"to"`
	ID          string     `json:"id"`
	Type        string     `json:"type"`
	Sent        bool       `json:"sent"`
	RoomSource  string     `json:"roomSource"`
	StanzaID    string     `json:"stanzaId,omitempty"`
	DelayMillis int64      `json:"delay"`
	Error       *errorJSON `json:"error,omitempty"`
	Reason      string     `json:"reason"`
	Device      uint32     `json:"device"`
	Version     uint8      `json:"version"`
	Namespace   string     `json:"namespace"`
	JID         string     `json:"jid,omitempty"`
	OccupantID  string     `json:"occupantId,omitempty"`
	Source      string     `json:"source"`
}

func decryptFailedReason(err error) string {
	switch {
	case err == nil:
		return ""
	case errors.Is(err, bisat.ErrNotForDevice):
		return "notForDevice"
	case errors.Is(err, bisat.ErrNoSession):
		return "noSession"
	case errors.Is(err, bisat.ErrEncryptionUnsupported):
		return "unsupported"
	case errors.Is(err, bisat.ErrUnknownSender):
		return "unknownSender"
	default:
		return "failed"
	}
}

func encodeDecryptFailed(e bisat.Event) (string, any, bool) {
	m, ok := e.(bisat.DecryptFailed)
	if !ok {
		return "", nil, false
	}
	return "decryptFailed", decryptFailedEvent{
		From: m.From, To: m.To, ID: m.ID, Type: m.Type, Sent: m.Sent,
		RoomSource: string(m.RoomSource),
		StanzaID:   m.StanzaID, DelayMillis: unixMillis(m.Delay), Error: newError(m.Err),
		Reason: decryptFailedReason(m.Err), Device: m.Device,
		Version: uint8(m.Version), Namespace: m.Namespace, JID: m.JID,
		OccupantID: m.OccupantID, Source: sourceString(m.Source),
	}, true
}

type catchUpEndedEvent struct {
	Room     string     `json:"room"`
	Count    int        `json:"count"`
	Complete bool       `json:"complete"`
	Error    *errorJSON `json:"error,omitempty"`
}

func encodeCatchUpEnded(e bisat.Event) (string, any, bool) {
	m, ok := e.(bisat.CatchUpEnded)
	if !ok {
		return "", nil, false
	}
	return "catchUpEnded", catchUpEndedEvent{
		Room: m.Room, Count: m.Count, Complete: m.Complete, Error: newError(m.Err),
	}, true
}

type historyEndedEvent struct {
	ID       string     `json:"id"`
	With     string     `json:"with"`
	Room     bool       `json:"room"`
	Count    int        `json:"count"`
	Oldest   string     `json:"oldest,omitempty"`
	Complete bool       `json:"complete"`
	Error    *errorJSON `json:"error,omitempty"`
}

func encodeHistoryEnded(e bisat.Event) (string, any, bool) {
	m, ok := e.(bisat.HistoryEnded)
	if !ok {
		return "", nil, false
	}
	return "historyEnded", historyEndedEvent{
		ID: m.ID, With: m.With, Room: m.Room, Count: m.Count,
		Oldest: m.Oldest, Complete: m.Complete, Error: newError(m.Err),
	}, true
}

type sendReplyInput struct {
	To    string `json:"to"`
	ID    string `json:"id"`
	Quote string `json:"quote"`
}

type sendOptionsInput struct {
	Replace string            `json:"replace"`
	Reply   *sendReplyInput   `json:"reply"`
	Files   []sharedFileEvent `json:"files"`
	ID      string            `json:"id"`
}

func parseSendOptions(optionsJSON string) (*bisat.SendOptions, error) {
	if optionsJSON == "" {
		return nil, nil
	}
	var in sendOptionsInput
	if err := json.Unmarshal([]byte(optionsJSON), &in); err != nil {
		return nil, fmt.Errorf("bad optionsJSON: %w", err)
	}
	opts := &bisat.SendOptions{Replace: in.Replace, ID: in.ID}
	if in.Reply != nil {
		opts.Reply = &bisat.Reply{To: in.Reply.To, ID: in.Reply.ID, Quote: in.Reply.Quote}
	}
	if len(in.Files) > 0 {
		opts.Files = make([]bisat.SharedFile, len(in.Files))
		for i, sf := range in.Files {
			opts.Files[i] = sharedFileFromJSON(sf)
		}
	}
	return opts, nil
}

type historyQueryInput struct {
	With   string `json:"with"`
	Room   bool   `json:"room"`
	Before string `json:"before"`
	End    int64  `json:"end"`
	Max    int    `json:"max"`
}

func (c *Client) FetchHistory(queryJSON string) (reqID string) {
	defer c.recoverPanic("FetchHistory")
	var in historyQueryInput
	if err := json.Unmarshal([]byte(queryJSON), &in); err != nil {
		return c.doFailed("FetchHistory", inputError(fmt.Sprintf("bad queryJSON: %v", err)))
	}
	q := bisat.HistoryQuery{
		With: in.With, Room: in.Room, Before: in.Before,
		End: millisToTime(in.End), Max: in.Max,
	}
	return c.do("FetchHistory", func(ctx context.Context, core *bisat.Client) (any, error) {
		return core.FetchHistory(q)
	})
}

func (c *Client) SendMessage(to, body, optionsJSON string) (reqID string) {
	defer c.recoverPanic("SendMessage")
	opts, err := parseSendOptions(optionsJSON)
	if err != nil {
		return c.doFailed("SendMessage", inputError(err.Error()))
	}
	return c.do("SendMessage", func(ctx context.Context, core *bisat.Client) (any, error) {
		return core.SendMessage(ctx, to, body, opts)
	})
}

type sendDisplayedInput struct {
	ID         string `json:"id"`
	From       string `json:"from"`
	To         string `json:"to"`
	Type       string `json:"type"`
	Sent       bool   `json:"sent"`
	StanzaID   string `json:"stanzaId"`
	Markable   bool   `json:"markable"`
	RoomSource string `json:"roomSource"`
}

func (c *Client) SendDisplayed(messageJSON string) (reqID string) {
	defer c.recoverPanic("SendDisplayed")
	var in sendDisplayedInput
	if err := json.Unmarshal([]byte(messageJSON), &in); err != nil {
		return c.doFailed("SendDisplayed", inputError(fmt.Sprintf("bad messageJSON: %v", err)))
	}
	m := bisat.MessageReceived{
		ID: in.ID, From: in.From, To: in.To, Type: in.Type,
		Sent: in.Sent, StanzaID: in.StanzaID, Markable: in.Markable,
	}
	return c.do("SendDisplayed", func(ctx context.Context, core *bisat.Client) (any, error) {
		return nil, core.SendDisplayed(ctx, m)
	})
}

func (c *Client) SendChatState(to, state string) (reqID string) {
	defer c.recoverPanic("SendChatState")
	return c.do("SendChatState", func(ctx context.Context, core *bisat.Client) (any, error) {
		return nil, core.SendChatState(ctx, to, bisat.ChatState(state))
	})
}

func (c *Client) doFailed(op string, ej *errorJSON) string {
	id := newRequestID()
	b, _ := json.Marshal(resultEvent{ID: id, Op: op, Error: ej})
	safeEvent(c.l, "result", string(b))
	return id
}
