// Copyright 2022 The Mellium Contributors.
// Use of this source code is governed by the BSD 2-clause
// license that can be found in the LICENSE file.

package jackal

import (
	"context"
	"fmt"
	"io"
	"net"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/confund0/siproxygo-lib/internal/xmpp/internal/integration"
	"github.com/confund0/siproxygo-lib/internal/xmpp/jid"
)

const (
	cfgFileName = "config.yml"
	cmdName     = "jackal"
	configFlag  = "--config"
)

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

func Modules(mod ...string) integration.Option {
	return func(cmd *integration.Cmd) error {
		cfg := getConfig(cmd)
		cfg.Modules = append(cfg.Modules, mod...)
		cmd.Config = cfg
		return nil
	}
}

func Ctl(ctx context.Context, args ...string) integration.Option {
	return integration.Defer(ctlFunc(ctx, args...))
}

func ctlFunc(ctx context.Context, args ...string) func(*integration.Cmd) error {
	return func(cmd *integration.Cmd) error {
		cfg := getConfig(cmd)

		jackalCtl := exec.CommandContext(ctx, "jackalctl", "--host", net.JoinHostPort("127.0.0.1", strconv.Itoa(cfg.AdminPort)))
		jackalCtl.Args = append(jackalCtl.Args, args...)
		jackalCtl.Stdout = cmd.Stdout
		jackalCtl.Stderr = cmd.Stderr

		if cmd.Stdout != nil {
			fmt.Fprintf(cmd.Stdout, "running %q…", jackalCtl)
		}
		return jackalCtl.Run()
	}
}

func getConfig(cmd *integration.Cmd) Config {
	if cmd.Config == nil {
		cmd.Config = Config{}
	}
	return cmd.Config.(Config)
}

func ListenC2S() integration.Option {
	return func(cmd *integration.Cmd) error {
		c2sListener, err := cmd.C2SListen("tcp4", "127.0.0.1:0")
		if err != nil {
			return err
		}

		c2sPort := c2sListener.Addr().(*net.TCPAddr).Port
		err = c2sListener.Close()
		if err != nil {
			return err
		}

		cfg := getConfig(cmd)
		cfg.C2SPort = c2sPort
		cmd.Config = cfg
		return nil
	}
}

func defaultPorts() integration.Option {
	return func(cmd *integration.Cmd) error {
		adminLn, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			return err
		}
		httpLn, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			return err
		}

		adminPort := adminLn.Addr().(*net.TCPAddr).Port
		err = adminLn.Close()
		if err != nil {
			return err
		}
		httpPort := httpLn.Addr().(*net.TCPAddr).Port
		err = httpLn.Close()
		if err != nil {
			return err
		}

		cfg := getConfig(cmd)
		cfg.AdminPort = adminPort
		cfg.HTTPPort = httpPort
		cmd.Config = cfg
		return nil
	}
}

func VHost(hosts ...string) integration.Option {
	return func(cmd *integration.Cmd) error {
		cfg := getConfig(cmd)
		cfg.VHosts = append(cfg.VHosts, hosts...)
		cmd.Config = cfg
		return nil
	}
}

func CreateUser(ctx context.Context, addr, pass string) integration.Option {
	return func(cmd *integration.Cmd) error {
		j, err := jid.Parse(addr)
		if err != nil {
			return err
		}
		err = Ctl(ctx, "user", "add", fmt.Sprintf("%s:%s", j.Localpart(), pass))(cmd)
		if err != nil {
			return err
		}
		return integration.User(j, pass)(cmd)
	}
}

func defaultConfig(cmd *integration.Cmd) error {
	for _, arg := range cmd.Cmd.Args {
		if arg == configFlag {
			return nil
		}
	}
	err := defaultPorts()(cmd)
	if err != nil {
		return err
	}

	cfg := getConfig(cmd)
	if len(cfg.VHosts) == 0 {
		const vhost = "localhost"
		cfg.VHosts = append(cfg.VHosts, vhost)
		err := integration.Cert(vhost)(cmd)
		if err != nil {
			return err
		}
	}
	cmd.Config = cfg
	if j, _ := cmd.User(); j.Equal(jid.JID{}) {
		err := CreateUser(context.TODO(), "me@"+cfg.VHosts[0], "password")(cmd)
		if err != nil {
			return err
		}
	}

	return ConfigFile(cfg)(cmd)
}

func Test(ctx context.Context, t *testing.T, opts ...integration.Option) integration.SubtestRunner {
	opts = append(opts, defaultConfig)
	return integration.Test(ctx, cmdName, t, opts...)
}
