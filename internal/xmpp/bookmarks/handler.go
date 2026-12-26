// Copyright 2021 The Mellium Contributors.
// Use of this source code is governed by the BSD 2-clause
// license that can be found in the LICENSE file.

package bookmarks

import (
	"github.com/confund0/siproxygo-lib/internal/xmpp/disco/info"
)

type Handler struct {
}

func (h Handler) ForFeatures(node string, f func(info.Feature) error) error {
	if node != "" {
		return nil
	}

	err := f(FeatureNotify)
	if err != nil {
		return err
	}
	return f(Feature)
}
