// SPDX-License-Identifier: AGPL-3.0-only

package bisat

import (
	"crypto/tls"
	"errors"
	"net"
)

var clientCertAlerts = []struct {
	code uint8
	text string
	name string
}{
	{42, "bad certificate", "bad_certificate"},
	{43, "unsupported certificate", "unsupported_certificate"},
	{44, "revoked certificate", "certificate_revoked"},
	{45, "expired certificate", "certificate_expired"},
	{46, "unknown certificate", "certificate_unknown"},
	{48, "unknown certificate authority", "unknown_ca"},
	{116, "certificate required", "certificate_required"},
}

func clientCertAlert(err error) (tls.AlertError, bool) {
	var ope *net.OpError
	if !errors.As(err, &ope) || ope.Op != "remote error" || ope.Err == nil {
		return 0, false
	}
	text := ope.Err.Error()
	for _, a := range clientCertAlerts {
		if text == "tls: "+a.text {
			return tls.AlertError(a.code), true
		}
	}
	return 0, false
}

func alertName(a tls.AlertError) string {
	for _, c := range clientCertAlerts {
		if tls.AlertError(c.code) == a {
			return c.name
		}
	}
	return ""
}
