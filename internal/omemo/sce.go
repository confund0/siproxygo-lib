// SPDX-License-Identifier: AGPL-3.0-only

package omemo

import (
	"time"

	"github.com/confund0/siproxygo-lib/internal/sce"
	"github.com/confund0/siproxygo-lib/internal/xmpp/jid"
)

const TimeMargin = 24 * time.Hour

func Envelope(content []byte, from, to string, groupChat bool) (sce.Envelope, error) {
	f, err := jid.Parse(from)
	if err != nil {
		return sce.Envelope{}, err
	}
	e := sce.Envelope{Content: content, RPad: sce.RPad(), From: f.Bare().String()}
	if groupChat {
		t, err := jid.Parse(to)
		if err != nil {
			return sce.Envelope{}, err
		}
		e.To = t.Bare().String()
	}
	return e, nil
}

func CheckEnvelope(e sce.Envelope, stanzaFrom, stanzaTo string, sent time.Time, groupChat bool) (timeSkew bool, err error) {
	if err := sce.CheckFrom(e, stanzaFrom); err != nil {
		return false, err
	}
	if groupChat && e.To == "" {
		return false, sce.ErrToMismatch
	}
	if err := sce.CheckTo(e, stanzaTo); err != nil {
		return false, err
	}
	return sce.CheckTime(e, sent, TimeMargin) != nil, nil
}
