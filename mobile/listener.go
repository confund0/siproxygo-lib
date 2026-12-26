// SPDX-License-Identifier: AGPL-3.0-only

package mobile

import "fmt"

type Listener interface {
	OnEvent(kind, json string)

	Log(line string)
}

func safeEvent(l Listener, kind, json string) {
	defer func() {
		if r := recover(); r != nil {
			safeLog(l, fmt.Sprintf("event=panic_recovered where=OnEvent panic=%q", fmt.Sprint(r)))
		}
	}()
	l.OnEvent(kind, json)
}

func safeLog(l Listener, line string) {

	defer func() { recover() }()
	l.Log(line)
}

type nopListener struct{}

func (nopListener) OnEvent(kind, json string) {}
func (nopListener) Log(line string)           {}
