// Copyright 2020 The Mellium Contributors.
// Use of this source code is governed by the BSD 2-clause
// license that can be found in the LICENSE file.

package sendxmpp

import (
	"context"
	"fmt"
	"io"
	"path/filepath"
	"testing"

	"github.com/confund0/siproxygo-lib/internal/xmpp/internal/integration"
	"github.com/confund0/siproxygo-lib/internal/xmpp/jid"
)

const (
	cfgFileName = "sendxmpprc"
	cmdName     = "sendxmpp"
	configFlag  = "-f"
)

func Send(cmd *integration.Cmd, s string) error {
	stdin := cmd.Stdin()
	_, err := io.WriteString(stdin, s)
	if err != nil {
		return err
	}
	_, err = io.WriteString(stdin, "\n")
	return err
}

func Ping(cmd *integration.Cmd, to jid.JID) error {
	return Send(cmd, fmt.Sprintf(
		`<iq to="%s" id="123" type="get"><ping xmlns='urn:xmpp:ping'/></iq>`, to,
	))
}

func New(ctx context.Context, opts ...integration.Option) (*integration.Cmd, error) {
	return integration.New(
		ctx, cmdName,
		opts...,
	)
}

func ConfigFile(cfg Config) integration.Option {
	return func(cmd *integration.Cmd) error {
		cmd.Config = cfg
		err := integration.TempFile(cfgFileName, func(cmd *integration.Cmd, w io.Writer) error {
			return cfgTmpl.Execute(w, struct {
				Config
				ConfigDir string
			}{
				Config:    cfg,
				ConfigDir: cmd.ConfigDir(),
			})
		})(cmd)
		if err != nil {
			return err
		}
		cfgFilePath := filepath.Join(cmd.ConfigDir(), cfgFileName)
		return integration.Args(configFlag, cfgFilePath)(cmd)
	}
}

func Raw() integration.Option {
	return integration.Args("--raw")
}

func TLS() integration.Option {
	return integration.Args("--tls", "--no-tls-verify")
}

func Debug() integration.Option {
	return integration.Args("-d")
}

func getConfig(cmd *integration.Cmd) Config {
	if cmd.Config == nil {
		cmd.Config = Config{}
	}
	return cmd.Config.(Config)
}

func defaultConfig(cmd *integration.Cmd) error {
	err := integration.Args("-v", "-i", "-r", "sendxmpp")(cmd)
	if err != nil {
		return err
	}

	for _, arg := range cmd.Cmd.Args {
		if arg == configFlag {
			return nil
		}
	}

	cfg := getConfig(cmd)
	return ConfigFile(cfg)(cmd)
}

func Test(ctx context.Context, t *testing.T, opts ...integration.Option) integration.SubtestRunner {
	opts = append(opts, defaultConfig)
	return integration.Test(ctx, cmdName, t, opts...)
}
