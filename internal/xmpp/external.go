// SPDX-License-Identifier: AGPL-3.0-only

package xmpp

import "mellium.im/sasl"

func External(authzid string) sasl.Mechanism {
	return sasl.Mechanism{
		Name: "EXTERNAL",
		Start: func(n *sasl.Negotiator) (more bool, resp []byte, cache interface{}, err error) {
			return false, []byte(authzid), nil, nil
		},
		Next: func(n *sasl.Negotiator, challenge []byte, data interface{}) (more bool, resp []byte, cache interface{}, err error) {
			return false, nil, nil, nil
		},
	}
}
