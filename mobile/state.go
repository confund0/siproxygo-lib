// SPDX-License-Identifier: AGPL-3.0-only

package mobile

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/confund0/siproxygo-lib"
)

type stateEvent struct {
	State   string     `json:"state"`
	Error   *errorJSON `json:"error,omitempty"`
	Resumed bool       `json:"resumed"`
	JID     string     `json:"jid"`
}

func emitState(l Listener, state string, ej *errorJSON, boundJID string, resumed bool) {
	b, err := json.Marshal(stateEvent{State: state, Error: ej, Resumed: resumed, JID: boundJID})
	if err != nil {

		return
	}
	safeEvent(l, "state", string(b))
}

type errorJSON struct {
	Code         string   `json:"code"`
	Condition    string   `json:"condition,omitempty"`
	Status       int      `json:"status,omitempty"`
	Text         string   `json:"text"`
	ServerText   string   `json:"serverText,omitempty"`
	JIDs         []string `json:"jids,omitempty"`
	By           string   `json:"by,omitempty"`
	SPKI         string   `json:"spki,omitempty"`
	AppCondition string   `json:"appCondition,omitempty"`
	RetryAfterMs int64    `json:"retryAfterMs,omitempty"`
}

func newError(err error) *errorJSON {
	if err == nil {
		return nil
	}
	ej := &errorJSON{Code: errorCode(err), Text: err.Error()}
	var se *bisat.StanzaError
	var ae *bisat.AuthError
	var ste *bisat.StreamError
	var he *bisat.HTTPStatusError
	var re *bisat.ResourcesError
	var te *bisat.TransferEndedError
	var ce *bisat.CertError
	switch {
	case errors.As(err, &se):
		ej.Condition, ej.ServerText, ej.AppCondition = se.Condition, se.Text, se.App
	case errors.As(err, &ae):
		ej.Condition, ej.ServerText = ae.Condition, ae.Text
	case errors.As(err, &ste):
		ej.Condition, ej.ServerText = ste.Condition, ste.Text
	}
	if errors.As(err, &he) {
		ej.Status = he.Code
	}
	if errors.As(err, &re) {
		ej.JIDs = re.JIDs
	}
	if errors.As(err, &te) {
		ej.Condition, ej.Text, ej.By, ej.ServerText = string(te.Reason), te.Text, string(te.By), ""
	}
	if errors.As(err, &ce) {
		ej.SPKI = ce.SPKI
	}
	var rle *bisat.RateLimitError
	if errors.As(err, &rle) {
		ej.RetryAfterMs = int64((rle.RetryAfter + time.Millisecond - 1) / time.Millisecond)
	}
	return ej
}

func errorCode(err error) string {
	switch {
	case errors.Is(err, bisat.ErrNotConnected):
		return "notConnected"
	case errors.Is(err, context.Canceled):
		return "canceled"
	case errors.Is(err, bisat.ErrProxy):
		return "proxy"
	case errors.Is(err, context.DeadlineExceeded):
		return "timeout"
	case errors.Is(err, bisat.ErrNoMechanism):
		return "noMechanism"
	case errors.Is(err, bisat.ErrAuth):
		return "auth"
	case errors.Is(err, bisat.ErrFileNotHTTPS):
		return "fileNotHTTPS"
	case errors.Is(err, bisat.ErrInvalidArgument):
		return "invalidArgument"
	case errors.Is(err, bisat.ErrStoreKey):
		return "storeKey"
	case errors.Is(err, bisat.ErrStoreVersion):
		return "storeVersion"
	case errors.Is(err, bisat.ErrPingTimeout):
		return "pingTimeout"
	case errors.Is(err, bisat.ErrNotAllowed):
		return "notAllowed"
	case errors.Is(err, bisat.ErrNotJoined):
		return "notJoined"
	case errors.Is(err, bisat.ErrNoDevice):
		return "noDevice"
	case errors.Is(err, bisat.ErrNoSession):
		return "noSession"
	case errors.Is(err, bisat.ErrNotForDevice):
		return "notForDevice"
	case errors.Is(err, bisat.ErrEncryptionUnsupported):
		return "encryptionUnsupported"
	case errors.Is(err, bisat.ErrUnknownSender):
		return "unknownSender"
	case errors.Is(err, bisat.ErrFileMismatch):
		return "fileMismatch"
	case errors.Is(err, bisat.ErrFingerprintMismatch):
		return "fingerprintMismatch"
	case errors.Is(err, bisat.ErrBlocked):
		return "blocked"
	case errors.Is(err, bisat.ErrFileTooLarge):
		return "fileTooLarge"
	case errors.Is(err, bisat.ErrNoSource):
		return "noSource"
	case errors.Is(err, bisat.ErrCallState):
		return "callState"
	case errors.Is(err, bisat.ErrNotFound):
		return "notFound"
	case errors.Is(err, bisat.ErrNotSupported):
		return "notSupported"
	case errors.Is(err, bisat.ErrBadOutageStatus):
		return "badOutageStatus"
	case errors.Is(err, bisat.ErrBadReply):
		return "badReply"
	case errors.Is(err, bisat.ErrNameTaken):
		return "nameTaken"
	case errors.Is(err, bisat.ErrRateLimited):
		return "rateLimited"
	case errors.Is(err, bisat.ErrWeakPassword):
		return "weakPassword"
	case errors.Is(err, bisat.ErrCaptchaFailed):
		return "captchaFailed"
	case errors.Is(err, bisat.ErrNoInBandRegistration):
		return "noInBandRegistration"
	case errors.Is(err, bisat.ErrInviteInvalid):
		return "inviteInvalid"
	case errors.Is(err, bisat.ErrNotReachable):
		return "notReachable"
	case errors.Is(err, bisat.ErrInvitePage):
		return "invitePage"
	case errors.Is(err, bisat.ErrNoInviteLink):
		return "noInviteLink"
	case errors.Is(err, bisat.ErrClientCert):
		return "clientCert"
	}
	var re *bisat.ResourcesError
	if errors.As(err, &re) {
		return "severalResources"
	}
	var te *bisat.TransferEndedError
	if errors.As(err, &te) {
		return "transferEnded"
	}
	var he *bisat.HTTPStatusError
	if errors.As(err, &he) {
		return "http"
	}
	var se *bisat.StanzaError
	if errors.As(err, &se) {
		return "stanza"
	}
	var ste *bisat.StreamError
	if errors.As(err, &ste) {
		return "stream"
	}
	if errors.Is(err, errClientKey) || strings.Contains(err.Error(), errClientKey.Error()) {
		return "clientKey"
	}
	var certError *bisat.CertError
	if errors.As(err, &certError) {
		return "tlsCert"
	}
	var certErr *tls.CertificateVerificationError
	var hostErr x509.HostnameError
	var authErr x509.UnknownAuthorityError
	var invErr x509.CertificateInvalidError
	var recErr tls.RecordHeaderError
	var opErr *net.OpError
	if errors.As(err, &certErr) || errors.As(err, &hostErr) || errors.As(err, &authErr) ||
		errors.As(err, &invErr) || errors.As(err, &recErr) ||
		(errors.As(err, &opErr) && opErr.Op == "remote error") {
		return "tls"
	}
	return "net"
}

func inputError(text string) *errorJSON {
	return &errorJSON{Code: "invalidArgument", Text: text}
}

type jsonError struct{ ej *errorJSON }

func (e jsonError) Error() string {
	b, _ := json.Marshal(e.ej)
	return string(b)
}

func panicError(v any) *errorJSON {
	return &errorJSON{Code: "panic", Text: fmt.Sprint(v)}
}

func notConnectedError() *errorJSON {
	return &errorJSON{Code: "notConnected", Text: "not connected"}
}

func canceledError() *errorJSON {
	return &errorJSON{Code: "canceled", Text: "canceled"}
}

func sizeOverMaxError() *errorJSON {
	return &errorJSON{Code: "sizeOverMax", Text: "over max"}
}

func storeOpenError(err error) *errorJSON {
	return &errorJSON{Code: "store", Text: err.Error()}
}
