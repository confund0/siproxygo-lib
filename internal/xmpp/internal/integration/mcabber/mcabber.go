// Copyright 2020 The Mellium Contributors.
// Use of this source code is governed by the BSD 2-clause
// license that can be found in the LICENSE file.

package mcabber

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/confund0/siproxygo-lib/internal/xmpp/internal/integration"
	"github.com/confund0/siproxygo-lib/internal/xmpp/jid"
)

const (
	cfgFileName = "mcabberrc"
	cmdName     = "mcabber"
	configFlag  = "-f"
	controlFIFO = "command.socket"
	logFIFO     = "trace.fifo"
	logFile     = "trace.log"
)

func Send(cmd *integration.Cmd, s string) error {
	cfg := getConfig(cmd)
	_, err := fmt.Fprintln(cfg.FIFO, s)
	return err
}

func Ping(cmd *integration.Cmd, to jid.JID) error {
	return Send(cmd, fmt.Sprintf("request ping %s", to))
}

func ConfigFile(cfg Config) integration.Option {
	return func(cmd *integration.Cmd) error {
		if cfg.FIFO == nil {
			fifoPath := filepath.Join(cmd.ConfigDir(), controlFIFO)
			err := unix.Mkfifo(fifoPath, 0600)
			if err != nil {
				return err
			}

			cfg.FIFO, err = os.OpenFile(fifoPath, os.O_RDWR, os.ModeNamedPipe)
			if err != nil {
				return err
			}
		}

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

func getConfig(cmd *integration.Cmd) Config {
	if cmd.Config == nil {
		cmd.Config = Config{}
	}
	return cmd.Config.(Config)
}

func defaultConfig(cmd *integration.Cmd) error {
	err := integration.Shutdown(func(cmd *integration.Cmd) error {
		return Send(cmd, "quit")
	})(cmd)
	if err != nil {
		return err
	}
	logFIFOPath := filepath.Join(cmd.ConfigDir(), logFIFO)
	logFilePath := filepath.Join(cmd.ConfigDir(), logFile)
	err = unix.Mkfifo(logFIFOPath, 0600)
	if err != nil {
		return err
	}

	fd, err := os.Create(logFilePath)
	if err != nil {
		return err
	}
	pipeRead, pipeWrite := io.Pipe()
	err = integration.LogFile(logFIFOPath, pipeWrite)(cmd)
	if err != nil {
		return err
	}
	return integration.Defer(func(cmd *integration.Cmd) error {
		tr := io.TeeReader(pipeRead, fd)
		scanner := bufio.NewScanner(tr)
		connected := make(chan struct{})
		go func() {
			for scanner.Scan() {
				if strings.Contains(scanner.Text(), "] Connection established.") {
					close(connected)
					break
				}
			}
			for {

				_, err := io.Copy(io.Discard, tr)
				if err != nil {
					return
				}
			}
		}()
		<-connected
		return nil
	})(cmd)
}

func Test(ctx context.Context, t *testing.T, opts ...integration.Option) integration.SubtestRunner {
	opts = append(opts, defaultConfig)
	return integration.Test(ctx, cmdName, t, opts...)
}
