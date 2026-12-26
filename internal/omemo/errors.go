// SPDX-License-Identifier: AGPL-3.0-only

package omemo

import "errors"

var (
	ErrMalformed = errors.New("omemo: malformed input")

	ErrNoPreKey = errors.New("omemo: no pre key")

	ErrBadSignature = errors.New("omemo: bad signed pre key signature")

	ErrBadKey = errors.New("omemo: bad key")

	ErrAuth = errors.New("omemo: authentication failed")

	ErrDuplicate = errors.New("omemo: duplicate message")

	ErrTooManySkipped = errors.New("omemo: too many skipped messages")

	ErrUnknownKey = errors.New("omemo: unknown pre key")
)
