// SPDX-License-Identifier: AGPL-3.0-only

package bisat

import (
	"reflect"
	"slices"
	"strings"
	"time"
)

type Event interface{ isEvent() }

type Key struct {
	Kind KeyKind
	JID  string
	SID  string
}

type KeyKind int

const (
	KeyState KeyKind = iota + 1

	KeyAccount

	KeyJID

	KeyRoom

	KeyCall
)

type Filter struct {
	Events []Event
	Keys   []Key
}

func (f Filter) match(e Event, k Key) bool {
	if len(f.Keys) > 0 && !slices.Contains(f.Keys, k) {
		return false
	}
	t := reflect.TypeOf(e)
	return len(f.Events) == 0 || slices.ContainsFunc(f.Events, func(fe Event) bool { return reflect.TypeOf(fe) == t })
}

func roomKey(s string) Key {
	bare, _, _ := strings.Cut(s, "/")
	return Key{Kind: KeyRoom, JID: bare}
}

func eventKey(e Event) Key {
	jidKey := func(s string) Key {
		bare, _, _ := strings.Cut(s, "/")
		return Key{Kind: KeyJID, JID: bare}
	}
	switch e := e.(type) {
	case StateChanged:
		return Key{Kind: KeyState}
	case MessageReceived:
		if e.Type == "groupchat" {
			return roomKey(e.From)
		}
		if e.Sent {
			return jidKey(e.To)
		}
		return jidKey(e.From)
	case DecryptFailed:
		if e.Type == "groupchat" {
			return roomKey(e.From)
		}
		if e.Sent {
			return jidKey(e.To)
		}
		return jidKey(e.From)
	case MessageError:
		if e.Type == "groupchat" {
			return roomKey(e.From)
		}
		return jidKey(e.From)
	case MessageDelivered:
		return jidKey(e.From)
	case MessageDisplayed:
		if e.Type == "groupchat" {
			return roomKey(e.From)
		}
		if e.Sent {
			return jidKey(e.To)
		}
		return jidKey(e.From)
	case ChatStateChanged:
		if e.Type == "groupchat" {
			return roomKey(e.From)
		}
		if e.Sent {
			return jidKey(e.To)
		}
		return jidKey(e.From)
	case MessageRetracted:
		if e.Type == "groupchat" {
			return roomKey(e.From)
		}
		if e.Sent {
			return jidKey(e.To)
		}
		return jidKey(e.From)
	case MessageModerated:
		return roomKey(e.Room)
	case CatchUpEnded:
		if e.Room != "" {
			return roomKey(e.Room)
		}
		return Key{Kind: KeyAccount}
	case HistoryEnded:
		if e.Room {
			return roomKey(e.With)
		}
		return jidKey(e.With)
	case ReactionsReceived:
		if e.Type == "groupchat" {
			return roomKey(e.From)
		}
		if e.Sent {
			return jidKey(e.To)
		}
		return jidKey(e.From)
	case RoomMessageStanzaID:
		return roomKey(e.Room)
	case PresenceChanged:
		return jidKey(e.From)
	case SubscriptionRequest:
		return jidKey(e.From)
	case PresenceError:
		return jidKey(e.From)
	case DevicesChanged:
		return jidKey(e.JID)
	case KeyMismatch:
		return jidKey(e.JID)
	case AvatarChanged:
		if e.Room {
			return roomKey(e.JID)
		}
		return jidKey(e.JID)
	case NickChanged:
		return jidKey(e.JID)
	case RoomJoined:
		return roomKey(e.Room)
	case RoomLeft:
		return roomKey(e.Room)
	case OccupantChanged:
		return roomKey(e.Room)
	case RoomSubject:
		return roomKey(e.Room)
	case RoomInvite:
		return roomKey(e.Room)
	case RoomDeclined:
		return roomKey(e.Room)
	case RoomConfigChanged:
		return roomKey(e.Room)
	case RoomInfoChanged:
		return roomKey(e.Room)
	case CallIncoming:
		return Key{Kind: KeyCall, SID: e.SID}
	case CallRinging:
		return Key{Kind: KeyCall, SID: e.SID}
	case CallAccepted:
		return Key{Kind: KeyCall, SID: e.SID}
	case CallOffer:
		return Key{Kind: KeyCall, SID: e.SID}
	case CallAnswer:
		return Key{Kind: KeyCall, SID: e.SID}
	case CallCandidate:
		return Key{Kind: KeyCall, SID: e.SID}
	case CallEnded:
		return Key{Kind: KeyCall, SID: e.SID}
	case CallMissed:
		return Key{Kind: KeyCall, SID: e.SID}
	case CallInfo:
		return Key{Kind: KeyCall, SID: e.SID}
	case CallRenegotiate:
		return Key{Kind: KeyCall, SID: e.SID}
	case CallContentAdd:
		return Key{Kind: KeyCall, SID: e.SID}
	case FileOffer:
		return jidKey(e.From)
	case FileOfferEnded:
		return jidKey(e.From)
	}
	return Key{Kind: KeyAccount}
}

type Source int

const (
	SourceLive Source = iota
	SourceCarbon
	SourceCatchUp
	SourceHeld
	SourceHistory
)

type MessageReceived struct {
	ID, From, To, Type, Body string
	OriginID                 string
	StanzaID                 string
	Sent                     bool
	Delay                    time.Time
	Source                   Source
	Device                   uint32
	Version                  Version
	Trust                    Trust
	Fingerprint              string
	History                  bool
	Markable                 bool
	Files                    []SharedFile
	AttachTo                 string
	Replace                  string
	ReplyTo, ReplyID         string
	ReplyFallback            string
	OccupantID               string
	JID                      string
	RoomSource               RoomSource
}

func (m MessageReceived) RefID() string {
	if m.Type == "groupchat" {
		return m.StanzaID
	}
	if m.OriginID != "" {
		return m.OriginID
	}
	return m.ID
}

type ChatState string

const (
	ChatActive    ChatState = "active"
	ChatComposing ChatState = "composing"
	ChatPaused    ChatState = "paused"
	ChatInactive  ChatState = "inactive"
	ChatGone      ChatState = "gone"
)

type MessageDisplayed struct {
	ID, From, To, Type string
	Sent               bool
	JID                string
}

type ChatStateChanged struct {
	From, To, Type string
	State          ChatState
	Sent           bool
}

type MessageRetracted struct {
	ID, From, To, Type string
	Target             string
	Reason             string
	OccupantID         string
	StanzaID           string
	Sent               bool
	Delay              time.Time
	Source             Source
	Device             uint32
	Version            Version
	Trust              Trust
}

type MessageModerated struct {
	ID, Room     string
	Target       string
	By           string
	ByOccupantID string
	Reason       string
	StanzaID     string
	Delay        time.Time
	Source       Source
}

type RoomMessageStanzaID struct{ Room, ID, StanzaID string }

type ReactionsReceived struct {
	ID, From, To, Type string
	Target             string
	Reactions          []string
	OccupantID         string
	StanzaID           string
	Sent               bool
	Delay              time.Time
	Source             Source
	Device             uint32
	Version            Version
	Trust              Trust
}

type DecryptFailed struct {
	ID, From   string
	To         string
	Type       string
	Sent       bool
	StanzaID   string
	Delay      time.Time
	Source     Source
	Device     uint32
	Version    Version
	Namespace  string
	JID        string
	RoomSource RoomSource
	OccupantID string
	Err        error
}

type MessageError struct {
	ID, From string
	Type     string
	Err      *StanzaError
}

type MessageAcked struct{ ID string }

type CatchUpEnded struct {
	Room  string
	Count int

	Complete bool
	Err      error
}

type HistoryEnded struct {
	ID       string
	With     string
	Room     bool
	Count    int
	Oldest   string
	Complete bool
	Err      error
}

type MessageDelivered struct{ ID, From string }

type RosterItem struct {
	JID, Name    string
	Subscription string
	Ask          bool
	Groups       []string
}

type RosterReceived struct{ Items []RosterItem }

type RosterChanged struct {
	Item    RosterItem
	Removed bool
}

type PresenceChanged struct {
	From      string
	Available bool
	Show      string
	Status    string
	Priority  int
	IdleSince time.Time
}

type SubscriptionRequest struct{ From, Status, Nick string }

type PresenceError struct {
	ID, From string
	Err      *StanzaError
}

type StateChanged struct {
	State State
	Err   error

	Resumed bool
}

type DevicesChanged struct {
	JID     string
	Devices []Device
}

type KeyMismatch struct {
	JID    string
	Device uint32
}

type BlocklistReceived struct{ JIDs []string }

type BlocklistChanged struct {
	JIDs    []string
	Blocked bool
	All     bool
}

func (MessageReceived) isEvent()     {}
func (DecryptFailed) isEvent()       {}
func (MessageError) isEvent()        {}
func (MessageAcked) isEvent()        {}
func (CatchUpEnded) isEvent()        {}
func (HistoryEnded) isEvent()        {}
func (MessageDelivered) isEvent()    {}
func (MessageDisplayed) isEvent()    {}
func (ChatStateChanged) isEvent()    {}
func (MessageRetracted) isEvent()    {}
func (MessageModerated) isEvent()    {}
func (ReactionsReceived) isEvent()   {}
func (RoomMessageStanzaID) isEvent() {}
func (RosterReceived) isEvent()      {}
func (RosterChanged) isEvent()       {}
func (PresenceChanged) isEvent()     {}
func (SubscriptionRequest) isEvent() {}
func (PresenceError) isEvent()       {}
func (StateChanged) isEvent()        {}
func (DevicesChanged) isEvent()      {}
func (KeyMismatch) isEvent()         {}
func (AvatarChanged) isEvent()       {}
func (NickChanged) isEvent()         {}
func (BookmarkChanged) isEvent()     {}
func (ChatDisplayed) isEvent()       {}
func (BlocklistReceived) isEvent()   {}
func (BlocklistChanged) isEvent()    {}
func (RoomJoined) isEvent()          {}
func (RoomLeft) isEvent()            {}
func (OccupantChanged) isEvent()     {}
func (RoomSubject) isEvent()         {}
func (RoomInvite) isEvent()          {}
func (RoomDeclined) isEvent()        {}
func (RoomConfigChanged) isEvent()   {}
func (RoomInfoChanged) isEvent()     {}
func (FileOffer) isEvent()           {}
func (FileOfferEnded) isEvent()      {}

type RoomJoined struct {
	Room, Nick string
	Codes      []int
	Rejoin     bool
	Occupant   Occupant
	Occupants  []Occupant
	Info       DiscoInfo
}

type RoomLeft struct {
	Room          string
	Codes         []int
	Actor, Reason string
	Cause         LeaveCause
	Alternate     string
	Err           error
}

type LeaveCause string

const (
	LeaveRequested   LeaveCause = "requested"
	LeaveJoinFailed  LeaveCause = "joinFailed"
	LeaveKicked      LeaveCause = "kicked"
	LeaveBanned      LeaveCause = "banned"
	LeaveAffiliation LeaveCause = "affiliation"
	LeaveMembersOnly LeaveCause = "membersOnly"
	LeaveShutdown    LeaveCause = "shutdown"
	LeaveDestroyed   LeaveCause = "destroyed"
	LeaveRemoved     LeaveCause = "removed"
)

type RoomSource string

const (
	RoomSourceNone      RoomSource = ""
	RoomSourceGroupchat RoomSource = "groupchat"
	RoomSourcePrivate   RoomSource = "private"
	RoomSourceRoom      RoomSource = "room"
)

type OccupantChanged struct {
	Room      string
	Occupant  Occupant
	Available bool
	NewNick   string
	Codes     []int
}

type RoomSubject struct {
	Room, Subject, From string
	Delay               time.Time
}

type State int

const (
	StateDisconnected State = iota

	StateConnecting

	StateConnected

	StateFailed
)

func (s State) String() string {
	switch s {
	case StateDisconnected:
		return "disconnected"
	case StateConnecting:
		return "connecting"
	case StateConnected:
		return "connected"
	case StateFailed:
		return "failed"
	}
	return "unknown"
}

type CallIncoming struct {
	SID, From string
	Media     []string
	Delay     time.Time
	Replaces  string
}

type CallRinging struct{ SID, From string }

type CallAccepted struct{ SID, From string }

type CallOffer struct{ SID, From, SDP string }

type CallAnswer struct{ SID, SDP string }

type CallCandidate struct {
	SID       string
	Candidate ICECandidate
}

type CallEnded struct {
	SID       string
	Reason    CallReason
	Text      string
	By        CallEndedBy
	Elsewhere bool
}

type CallMissed struct {
	SID, From string
	Media     []string
	Delay     time.Time
	Reason    CallReason
	Text      string
	Elsewhere bool
}

type CallInfo struct {
	SID        string
	Info       CallInfoKind
	Media, Mid string
}

type CallInfoKind string

const (
	CallInfoActive CallInfoKind = "active"
	CallInfoHold   CallInfoKind = "hold"
	CallInfoUnhold CallInfoKind = "unhold"
	CallInfoMute   CallInfoKind = "mute"
	CallInfoUnmute CallInfoKind = "unmute"
)

type CallRenegotiate struct {
	SID, SDP string
	Offer    bool
	Kind     RenegotiateKind
	Media    []string
}

type RenegotiateKind string

const (
	RenegotiateContentAdd    RenegotiateKind = "content-add"
	RenegotiateContentModify RenegotiateKind = "content-modify"
	RenegotiateContentRemove RenegotiateKind = "content-remove"
	RenegotiateICERestart    RenegotiateKind = "ice-restart"
)

type CallContentAdd struct {
	SID         string
	Media, Mids []string
	Withdrawn   bool
}

type FileOffer struct {
	SID         string
	From        string
	Name        string
	Size        int64
	MediaType   string
	Desc        string
	Date        time.Time
	Hashes      map[string][]byte
	Device      uint32
	Version     Version
	Trust       Trust
	Fingerprint string
}

type FileOfferEnded struct {
	SID    string
	From   string
	Reason CallReason
	Text   string
	Err    error
}

type ICECandidate struct {
	Candidate  string
	Mid        string
	MLineIndex int
	Ufrag      string
}

type CallReason string

const (
	ReasonAlternativeSession      CallReason = "alternative-session"
	ReasonBusy                    CallReason = "busy"
	ReasonCancel                  CallReason = "cancel"
	ReasonConnectivityError       CallReason = "connectivity-error"
	ReasonDecline                 CallReason = "decline"
	ReasonExpired                 CallReason = "expired"
	ReasonFailedApplication       CallReason = "failed-application"
	ReasonFailedTransport         CallReason = "failed-transport"
	ReasonGeneralError            CallReason = "general-error"
	ReasonGone                    CallReason = "gone"
	ReasonIncompatibleParameters  CallReason = "incompatible-parameters"
	ReasonMediaError              CallReason = "media-error"
	ReasonSecurityError           CallReason = "security-error"
	ReasonSuccess                 CallReason = "success"
	ReasonTimeout                 CallReason = "timeout"
	ReasonUnsupportedApplications CallReason = "unsupported-applications"
	ReasonUnsupportedTransports   CallReason = "unsupported-transports"
)

type CallEndedBy string

const (
	CallEndedByPeer  CallEndedBy = "peer"
	CallEndedByLocal CallEndedBy = "local"
)

func (CallIncoming) isEvent()  {}
func (CallRinging) isEvent()   {}
func (CallAccepted) isEvent()  {}
func (CallOffer) isEvent()     {}
func (CallAnswer) isEvent()    {}
func (CallCandidate) isEvent() {}
func (CallEnded) isEvent()     {}
func (CallMissed) isEvent()    {}
func (CallInfo) isEvent()      {}

func (CallRenegotiate) isEvent() {}
func (CallContentAdd) isEvent()  {}
