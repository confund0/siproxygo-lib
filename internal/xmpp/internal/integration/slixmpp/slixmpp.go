// Copyright 2022 The Mellium Contributors.
// Use of this source code is governed by the BSD 2-clause
// license that can be found in the LICENSE file.

package slixmpp

import (
	"context"
	_ "embed"
	"io"
	"testing"
	"text/template"

	"github.com/confund0/siproxygo-lib/internal/xmpp/internal/integration"
	"github.com/confund0/siproxygo-lib/internal/xmpp/internal/integration/python"
)

const (
	baseFileName = "slixmpp_client.py"
)

var (
	//go:embed slixmpp_client.py
	baseTest string
)

func getConfig(cmd *integration.Cmd) python.Config {
	if cmd.Config == nil {
		cmd.Config = python.Config{}
	}
	return cmd.Config.(python.Config)
}

func defaultConfig(cmd *integration.Cmd) error {
	tmpl, err := template.New("slixmpp").Parse(baseTest)
	if err != nil {
		return err
	}

	err = integration.Name("slixmpp")(cmd)
	if err != nil {
		return err
	}

	return integration.TempFile(baseFileName, func(cmd *integration.Cmd, w io.Writer) error {
		cfg := getConfig(cmd)
		return tmpl.Execute(w, cfg)
	})(cmd)
}

func Test(ctx context.Context, t *testing.T, opts ...integration.Option) integration.SubtestRunner {
	opts = append(opts, defaultConfig)
	return python.Test(ctx, t, opts...)
}
