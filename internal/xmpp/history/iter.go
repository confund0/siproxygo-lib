// Copyright 2021 The Mellium Contributors.
// Use of this source code is governed by the BSD 2-clause
// license that can be found in the LICENSE file.

package history

import (
	"encoding/xml"
)

type Iter struct {
	err  error
	msgC chan xml.TokenReader
	cur  xml.TokenReader
	h    *Handler
	id   string
	res  Result
}

func (i *Iter) Next() bool {
	var ok bool
	i.cur, ok = <-i.msgC
	return ok
}

func (i *Iter) Current() xml.TokenReader {
	return i.cur
}

func (i *Iter) Err() error {
	return i.err
}

func (i *Iter) Result() Result {
	return i.res
}

func (i *Iter) Close() error {
	i.h.remove(i.id)
	return nil
}
