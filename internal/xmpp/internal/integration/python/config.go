// Copyright 2022 The Mellium Contributors.
// Use of this source code is governed by the BSD 2-clause
// license that can be found in the LICENSE file.

package python

import (
	_ "embed"
	"io"
	"text/template"

	"github.com/confund0/siproxygo-lib/internal/xmpp/internal/integration"
	"github.com/confund0/siproxygo-lib/internal/xmpp/jid"
)

const (
	baseModule   = "xmpptest"
	baseFileName = baseModule + ".py"
	cfgFileName  = "python_config.ini"
	cfgFlag      = "-c"
)

var (
	//go:embed python_config.ini
	cfgBase string

	//go:embed xmpptest.py
	baseTest string
)

type Config struct {
	JID      jid.JID
	Password string
	Port     string
	Imports  [][]string
	Args     []string
}

func ConfigFile(cfg Config) integration.Option {
	cfgTmpl := template.Must(template.New("cfg").Parse(cfgBase))

	return func(cmd *integration.Cmd) error {
		cmd.Config = cfg
		return integration.TempFile(cfgFileName, func(cmd *integration.Cmd, w io.Writer) error {
			return cfgTmpl.Execute(w, cfg)
		})(cmd)
	}
}
