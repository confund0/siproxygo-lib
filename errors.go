// SPDX-License-Identifier: AGPL-3.0-only

package bisat

import (
	"encoding/xml"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/confund0/siproxygo-lib/internal/xmpp"
	"github.com/confund0/siproxygo-lib/internal/xmpp/stanza"
	"github.com/confund0/siproxygo-lib/internal/xmpp/stream"
)

var (
	ErrNotConnected = errors.New("bisat: not connected")

	ErrAuth = errors.New("bisat: authentication failed")

	ErrClientCert = errors.New("bisat: client certificate refused")

	ErrNoMechanism = fmt.Errorf("%w: no matching SASL mechanism", ErrAuth)

	ErrNotSupported = errors.New("bisat: not supported by the server")

	ErrNotFound = errors.New("bisat: not found")

	ErrStoreKey = errors.New("bisat: store value does not decrypt")

	ErrStoreVersion = errors.New("bisat: unknown store format version")

	ErrPingTimeout = errors.New("bisat: no data after ping")

	ErrNoDevice = errors.New("bisat: omemo recipient has no usable device")

	ErrNotForDevice = errors.New("bisat: omemo message is not encrypted for this device")

	ErrNoSession = errors.New("bisat: omemo has no session with the sending device")

	ErrEncryptionUnsupported = errors.New("bisat: message encryption not supported")

	ErrUnknownSender = errors.New("bisat: room occupant has no known real jid")

	ErrNotJoined = errors.New("bisat: not joined")

	ErrCallState = errors.New("bisat: call is not in a state for this")

	ErrBlocked = errors.New("bisat: blocked by our blocklist")

	ErrNotAllowed = errors.New("bisat: not allowed")

	ErrInvalidArgument = errors.New("bisat: invalid argument")

	ErrFileTooLarge = errors.New("bisat: file too large")

	ErrFileNotHTTPS = errors.New("bisat: file url is not https")

	ErrFileMismatch = errors.New("bisat: downloaded file does not match")

	ErrFingerprintMismatch = errors.New("bisat: omemo fingerprint does not match")

	ErrNoSource = errors.New("bisat: file has no usable source")

	ErrBadReply = errors.New("bisat: bad server reply")

	ErrBadOutageStatus = fmt.Errorf("%w: bad outage status", ErrBadReply)

	ErrNameTaken = errors.New("bisat: username already taken")

	ErrRateLimited = errors.New("bisat: rate limited")

	ErrWeakPassword = errors.New("bisat: password rejected")

	ErrCaptchaFailed = errors.New("bisat: captcha failed")

	ErrNoInBandRegistration = errors.New("bisat: server does not support in-band registration")

	ErrInviteInvalid = errors.New("bisat: invite token refused")

	ErrProxy = errors.New("bisat: proxy")

	ErrNotReachable = errors.New("bisat: remote server not reachable")

	ErrInvitePage = errors.New("bisat: address is an invite page")

	ErrNoInviteLink = errors.New("bisat: invite page has no xmpp link")
)

var blockedCondition = xml.Name{Space: "urn:xmpp:blocking:errors", Local: "blocked"}

type ResourcesError struct{ JIDs []string }

func (e *ResourcesError) Error() string { return "bisat: several resources can take the file" }

type StanzaError struct {
	Type, Condition, Text string
	App                   string
	app                   xml.Name
}

func (e *StanzaError) Error() string {
	if e.Text == "" {
		return e.Condition
	}
	return e.Condition + ": " + e.Text
}

func (e *StanzaError) Is(target error) bool {
	return target == ErrBlocked && e.app == blockedCondition
}

type TransferEndedError struct {
	SID    string
	Reason CallReason
	Text   string
	By     CallEndedBy
}

func (e *TransferEndedError) Error() string {
	s := fmt.Sprintf("bisat: file transfer ended: %s by %s", e.Reason, e.By)
	if e.Text != "" {
		s += ": " + e.Text
	}
	return s
}

func newStanzaError(se *stanza.Error) *StanzaError {
	if se == nil {
		return &StanzaError{Condition: string(stanza.UndefinedCondition)}
	}
	return &StanzaError{Type: string(se.Type), Condition: string(se.Condition), Text: langText(se.Text), App: se.App.Local, app: se.App}
}

type StreamError struct{ Condition, Text, Host string }

func (e *StreamError) Error() string {
	s := "bisat: stream error: " + e.Condition
	if e.Text != "" {
		s += ": " + e.Text
	}
	return s
}

type AuthError struct{ Condition, Text string }

func (e *AuthError) Error() string {
	s := ErrAuth.Error() + ": " + e.Condition
	if e.Text != "" {
		s += ": " + e.Text
	}
	return s
}

func (e *AuthError) Unwrap() error { return ErrAuth }

type RateLimitError struct{ RetryAfter time.Duration }

func (e *RateLimitError) Error() string {
	return "bisat: rate limited, retry after " + e.RetryAfter.String()
}

func (e *RateLimitError) Unwrap() error { return ErrRateLimited }

type HTTPStatusError struct {
	Code int
}

func (e *HTTPStatusError) Error() string {
	s := "status " + strconv.Itoa(e.Code)
	if t := http.StatusText(e.Code); t != "" {
		s += " " + t
	}
	return s
}

func regErr(op string, err error) error {
	var se stanza.Error
	if errors.As(err, &se) {
		text := strings.ToLower(langText(se.Text))
		var sentinel error
		switch se.Condition {
		case stanza.Conflict:
			sentinel = ErrNameTaken
		case stanza.ResourceConstraint:
			sentinel = ErrRateLimited
		case stanza.PolicyViolation:

			if se.Type == stanza.Wait {
				sentinel = ErrRateLimited
			}
		case stanza.NotAllowed:
			sentinel = ErrCaptchaFailed
		case stanza.NotAcceptable:
			switch {
			case strings.Contains(text, "password"):
				sentinel = ErrWeakPassword
			case strings.Contains(text, "captcha"):
				sentinel = ErrCaptchaFailed
			}
		case stanza.ServiceUnavailable:
			sentinel = ErrNoInBandRegistration
		}
		if sentinel != nil {
			return fmt.Errorf("bisat: %s: %w: %w", op, sentinel, newStanzaError(&se))
		}
	}
	return wrapIQErr(op, err)
}

func changePasswordErr(op string, err error) error {
	var se stanza.Error
	if errors.As(err, &se) {
		text := strings.ToLower(langText(se.Text))
		switch {
		case se.Condition == stanza.NotAcceptable && strings.Contains(text, "password"):
			return fmt.Errorf("bisat: %s: %w: %w", op, ErrWeakPassword, newStanzaError(&se))
		case se.Condition == stanza.ResourceConstraint:
			return fmt.Errorf("bisat: %s: %w: %w", op, ErrRateLimited, newStanzaError(&se))
		}
	}
	return wrapIQErr(op, err)
}

func streamError(err error) error {
	var se stream.Error
	if !errors.Is(err, xmpp.ErrPeerStream) || !errors.As(err, &se) {
		return err
	}
	texts := make(map[string]string, len(se.Text))
	for _, t := range se.Text {
		texts[t.Lang] = t.Value
	}
	e := &StreamError{Condition: se.Err, Text: langText(texts)}
	if se.Err == stream.SeeOtherHost.Err {
		e.Host = se.Content
	}
	return e
}
