// Copyright 2022 The Mellium Contributors.
// Use of this source code is governed by the BSD 2-clause
// license that can be found in the LICENSE file.

package crypto

import (
	"fmt"

	"github.com/confund0/siproxygo-lib/internal/xmpp/disco/info"
)

func Features(h ...Hash) info.FeatureIter {
	return handler(h)
}

type handler []Hash

func (h handler) ForFeatures(node string, f func(info.Feature) error) error {
	if node != "" {
		return nil
	}
	for _, h := range h {
		if !h.Available() {
			return fmt.Errorf("%w %s", ErrUnlinkedAlgo, h.String())
		}
		ns, err := h.Namespace()
		if err != nil {
			return err
		}
		err = f(info.Feature{Var: ns})
		if err != nil {
			return err
		}
	}
	return f(Feature)
}
