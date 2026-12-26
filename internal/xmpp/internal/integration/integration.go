// Copyright 2020 The Mellium Contributors.
// Use of this source code is governed by the BSD 2-clause
// license that can be found in the LICENSE file.

package integration

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/confund0/siproxygo-lib/internal/xmpp"
	"github.com/confund0/siproxygo-lib/internal/xmpp/jid"
)

var (
	envNoCleanup = os.Getenv("MELLIUM_INTEGRATION_NO_CLEANUP")
	envSkip      = os.Getenv("MELLIUM_INTEGRATION_SKIP")
)

type Cmd struct {
	*exec.Cmd

	name          string
	cfgDir        string
	killCtx       context.Context
	kill          context.CancelFunc
	cfgF          func() error
	deferF        func(*Cmd) error
	stdoutWriter  *testWriter
	in, out       *testWriter
	c2sListener   net.Listener
	s2sListener   net.Listener
	compListener  net.Listener
	c2sNetwork    string
	s2sNetwork    string
	httpsListener net.Listener
	httpListener  net.Listener
	httpsNetwork  string
	httpNetwork   string
	compNetwork   string
	shutdown      func(*Cmd) error
	user          jid.JID
	pass          string
	clientCrt     []byte
	clientCrtKey  interface{}
	stdinPipe     io.WriteCloser
	closed        chan error
	skip          bool

	Config interface{}
}

func New(ctx context.Context, name string, opts ...Option) (*Cmd, error) {
	ctx, cancel := context.WithCancel(ctx)
	cmd := &Cmd{

		Cmd:          exec.CommandContext(ctx, name),
		name:         name,
		killCtx:      ctx,
		kill:         cancel,
		closed:       make(chan error),
		stdoutWriter: &testWriter{},
	}
	var err error
	cmd.stdinPipe, err = cmd.Cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	cmd.cfgDir, err = os.MkdirTemp("", filepath.Base(cmd.name))
	if err != nil {
		return nil, err
	}
	cmd.Cmd.Dir = cmd.cfgDir
	for _, opt := range opts {
		err = opt(cmd)
		if err != nil {
			return nil, fmt.Errorf("error applying option: %v", err)
		}
	}
	if cmd.cfgF != nil {
		err = cmd.cfgF()
		if err != nil {
			return nil, fmt.Errorf("error running config func: %w", err)
		}
	}

	return cmd, nil
}

func (cmd *Cmd) Start() error {
	_, err := fmt.Fprintf(cmd.stdoutWriter, "starting command: %s", cmd)
	if err != nil {
		return err
	}
	err = cmd.Cmd.Start()
	go func() {
		cmd.closed <- cmd.Cmd.Wait()
		close(cmd.closed)
	}()
	return err
}

func (cmd *Cmd) Done() <-chan error {
	return cmd.closed
}

func (cmd *Cmd) Stdin() io.WriteCloser {
	return cmd.stdinPipe
}

func (cmd *Cmd) ClientCert(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
	return &tls.Certificate{
		Certificate: [][]byte{cmd.clientCrt},
		PrivateKey:  cmd.clientCrtKey,
	}, nil
}

func (cmd *Cmd) C2SListen(network, addr string) (net.Listener, error) {
	if cmd.c2sListener != nil {
		return cmd.c2sListener, nil
	}

	var err error
	cmd.c2sListener, err = net.Listen(network, addr)
	cmd.c2sNetwork = network
	return cmd.c2sListener, err
}

func (cmd *Cmd) S2SListen(network, addr string) (net.Listener, error) {
	if cmd.s2sListener != nil {
		return cmd.s2sListener, nil
	}

	var err error
	cmd.s2sListener, err = net.Listen(network, addr)
	cmd.s2sNetwork = network
	return cmd.s2sListener, err
}

func (cmd *Cmd) HTTPSListen(network, addr string) (net.Listener, error) {
	if cmd.httpsListener != nil {
		return cmd.httpsListener, nil
	}

	var err error
	cmd.httpsListener, err = net.Listen(network, addr)
	if err != nil {
		return nil, err
	}
	cmd.httpsNetwork = network
	return cmd.httpsListener, nil
}

func (cmd *Cmd) HTTPListen(network, addr string) (net.Listener, error) {
	if cmd.httpListener != nil {
		return cmd.httpListener, nil
	}

	var err error
	cmd.httpListener, err = net.Listen(network, addr)
	if err != nil {
		return nil, err
	}
	cmd.httpNetwork = network
	return cmd.httpListener, nil
}

func (cmd *Cmd) ComponentListen(network, addr string) (net.Listener, error) {
	if cmd.compListener != nil {
		return cmd.compListener, nil
	}

	var err error
	cmd.compListener, err = net.Listen(network, addr)
	cmd.compNetwork = network
	return cmd.compListener, err
}

func (cmd *Cmd) ConfigDir() string {
	return cmd.cfgDir
}

func (cmd *Cmd) Close() error {
	defer cmd.kill()

	err := cmd.stdinPipe.Close()
	if err != nil {
		return nil
	}

	var e error
	if cmd.shutdown != nil {
		e = cmd.shutdown(cmd)
	}
	ctx, cancel := context.WithTimeout(cmd.killCtx, 5*time.Second)
	defer cancel()
	select {
	case <-ctx.Done():
		return fmt.Errorf("command did not exit in time: %v", ctx.Err())
	case err = <-cmd.closed:
		if err != nil {
			return fmt.Errorf("error waiting on command to exit: %v", err)
		}
	}
	if err != nil {
		return fmt.Errorf("error waiting on command to exit: %v", err)
	}

	if noCleanup, err := strconv.ParseBool(envNoCleanup); err != nil || !noCleanup {
		err = os.RemoveAll(cmd.cfgDir)
		if err != nil {
			return err
		}
	}
	return e
}

func (cmd *Cmd) User() (jid.JID, string) {
	return cmd.user, cmd.pass
}

func (cmd *Cmd) DialClient(ctx context.Context, j jid.JID, t *testing.T, features ...xmpp.StreamFeature) (*xmpp.Session, error) {
	return cmd.dial(ctx, false, j.Domain(), j, t, features...)
}

func (cmd *Cmd) DialServer(ctx context.Context, location, origin jid.JID, t *testing.T, features ...xmpp.StreamFeature) (*xmpp.Session, error) {
	return cmd.dial(ctx, true, location, origin, t, features...)
}

func (cmd *Cmd) C2SAddr() (net.Addr, string) {
	return cmd.c2sListener.Addr(), cmd.c2sNetwork
}

func (cmd *Cmd) C2SPort() string {
	addr, _ := cmd.C2SAddr()

	_, port, _ := net.SplitHostPort(addr.String())
	return port
}

func (cmd *Cmd) HTTPSPort() string {
	addr := cmd.httpsListener.Addr()

	_, port, _ := net.SplitHostPort(addr.String())
	return port
}

func (cmd *Cmd) HTTPPort() string {
	addr := cmd.httpListener.Addr()

	_, port, _ := net.SplitHostPort(addr.String())
	return port
}

func (cmd *Cmd) S2SAddr() (net.Addr, string) {
	return cmd.s2sListener.Addr(), cmd.s2sNetwork
}

func (cmd *Cmd) ComponentAddr() (net.Addr, string) {
	return cmd.compListener.Addr(), cmd.compNetwork
}

func (cmd *Cmd) ComponentConn(ctx context.Context) (net.Conn, error) {
	if cmd.compListener == nil {
		return nil, errors.New("component not configured, please configure a component listener")
	}
	addr := cmd.compListener.Addr().String()
	network := cmd.compNetwork

	conn, err := net.Dial(network, addr)
	if err != nil {
		return nil, fmt.Errorf("error dialing %s: %w", addr, err)
	}
	return conn, nil
}

func (cmd *Cmd) Conn(ctx context.Context, s2s bool) (net.Conn, error) {
	switch {
	case s2s && cmd.s2sListener == nil:
		return nil, errors.New("s2s not configured, please configure an s2s listener")
	case !s2s && cmd.c2sListener == nil:
		return nil, errors.New("c2s not configured, please configure a c2s listener")
	}

	var addr, network string
	if s2s {
		addr = cmd.s2sListener.Addr().String()
		network = cmd.s2sNetwork
	} else {
		addr = cmd.c2sListener.Addr().String()
		network = cmd.c2sNetwork
	}

	conn, err := net.Dial(network, addr)
	if err != nil {
		return nil, fmt.Errorf("error dialing %s: %w", addr, err)
	}
	return conn, nil
}

func (cmd *Cmd) HTTPConn(ctx context.Context, secure bool) (net.Conn, error) {
	switch {
	case secure && cmd.httpsListener == nil:
		return nil, errors.New("HTTPS not configured, please configure an HTTPS listener")
	case !secure && cmd.httpListener == nil:
		return nil, errors.New("HTTP not configured, please configure an HTTP listener")
	}

	var addr, network string
	if secure {
		addr = cmd.httpsListener.Addr().String()
		network = cmd.httpsNetwork
	} else {
		addr = cmd.httpListener.Addr().String()
		network = cmd.httpNetwork
	}

	conn, err := net.Dial(network, addr)
	if err != nil {
		return nil, fmt.Errorf("error dialing %s: %w", addr, err)
	}
	return conn, nil
}

func (cmd *Cmd) dial(ctx context.Context, s2s bool, location, origin jid.JID, t *testing.T, features ...xmpp.StreamFeature) (*xmpp.Session, error) {
	conn, err := cmd.Conn(ctx, s2s)
	if err != nil {
		return nil, err
	}
	negotiator := xmpp.NewNegotiator(func(*xmpp.Session, *xmpp.StreamConfig) xmpp.StreamConfig {
		return xmpp.StreamConfig{
			Features: features,
			TeeIn:    cmd.in,
			TeeOut:   cmd.out,
		}
	})
	var mask xmpp.SessionState
	if s2s {
		mask |= xmpp.S2S
	}
	session, err := xmpp.NewSession(
		ctx,
		location,
		origin,
		conn,
		mask,
		negotiator,
	)
	if err != nil {
		return nil, fmt.Errorf("error establishing session: %w", err)
	}
	return session, nil
}

type Option func(cmd *Cmd) error

func User(user jid.JID, pass string) Option {
	return func(cmd *Cmd) error {
		cmd.user = user
		cmd.pass = pass
		return nil
	}
}

func Shutdown(f func(*Cmd) error) Option {
	return func(cmd *Cmd) error {
		if cmd.shutdown != nil {
			prev := cmd.shutdown
			cmd.shutdown = func(cmd *Cmd) error {
				err := prev(cmd)
				if err != nil {
					return err
				}
				return f(cmd)
			}
			return nil
		}
		cmd.shutdown = f
		return nil
	}
}

func Args(f ...string) Option {
	return func(cmd *Cmd) error {
		cmd.Cmd.Args = append(cmd.Args, f...)
		return nil
	}
}

func Cert(name string) Option {
	return cert(name, &x509.Certificate{
		SerialNumber: big.NewInt(1),
		NotBefore:    time.Now(),
		NotAfter:     time.Now().Add(365 * 24 * time.Hour),
		DNSNames:     []string{filepath.Base(name)},
	})
}

func ClientCert(name string) Option {
	return cert(name, &x509.Certificate{
		SerialNumber: big.NewInt(1),
		NotBefore:    time.Now(),
		NotAfter:     time.Now().Add(365 * 24 * time.Hour),
		DNSNames:     []string{filepath.Base(name)},
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	})
}

func cert(name string, crt *x509.Certificate) Option {
	return func(cmd *Cmd) error {
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			return err
		}
		err = TempFile(name+".key", func(_ *Cmd, w io.Writer) error {
			return pem.Encode(w, &pem.Block{
				Type:  "RSA PRIVATE KEY",
				Bytes: x509.MarshalPKCS1PrivateKey(key),
			})
		})(cmd)
		if err != nil {
			return err
		}
		return TempFile(name+".crt", func(_ *Cmd, w io.Writer) error {
			cert, err := x509.CreateCertificate(rand.Reader, crt, crt, key.Public(), key)
			if err != nil {
				return err
			}
			if len(crt.ExtKeyUsage) > 0 && crt.ExtKeyUsage[0] == x509.ExtKeyUsageClientAuth {
				cmd.clientCrt = cert
				cmd.clientCrtKey = key
			}
			return pem.Encode(w, &pem.Block{
				Type:  "CERTIFICATE",
				Bytes: cert,
			})
		})(cmd)
	}
}

func TempFile(cfgFileName string, f func(*Cmd, io.Writer) error) Option {
	return func(cmd *Cmd) (err error) {
		dir := filepath.Dir(cfgFileName)
		if dir != "" && dir != "." && dir != "/" && dir != ".." {
			err = os.MkdirAll(filepath.Join(cmd.cfgDir, dir), 0700)
			if err != nil {
				return err
			}
		}

		newF := func() error {
			cfgFilePath := filepath.Join(cmd.cfgDir, cfgFileName)

			cfgFile, err := os.OpenFile(cfgFilePath, os.O_RDWR|os.O_CREATE|os.O_TRUNC, 0600)
			if err != nil {
				return err
			}

			err = f(cmd, cfgFile)
			if err != nil {

				cfgFile.Close()
				return err
			}
			return cfgFile.Close()
		}
		if cmd.cfgF != nil {
			prev := cmd.cfgF
			cmd.cfgF = func() error {
				err := prev()
				if err != nil {
					return err
				}
				return newF()
			}
			return nil
		}
		cmd.cfgF = newF
		return nil
	}
}

type testWriter struct {
	sync.Mutex
	t   *testing.T
	tag string
}

func (w *testWriter) Write(p []byte) (int, error) {
	if w == nil {
		return len(p), nil
	}
	w.Lock()
	defer w.Unlock()

	if w.t != nil {
		w.t.Logf("%s%s", w.tag, p)
	}
	return len(p), nil
}

func (w *testWriter) Update(t *testing.T) {
	if w == nil {
		return
	}
	w.Lock()
	w.t = t
	w.Unlock()
}

func Log() Option {
	return func(cmd *Cmd) error {
		cmd.Cmd.Stdout = cmd.stdoutWriter
		cmd.Cmd.Stderr = cmd.stdoutWriter
		return nil
	}
}

func Skip() Option {
	return func(cmd *Cmd) error {
		cmd.skip = true
		return nil
	}
}

func LogFile(f string, tee io.Writer) Option {
	return Defer(func(cmd *Cmd) error {
		var r io.Reader

		fd, err := os.OpenFile(f, os.O_RDONLY, os.ModeNamedPipe)
		if err != nil {
			return err
		}
		if tee != nil {
			r = io.TeeReader(fd, tee)
		} else {
			r = fd
		}
		go func() {
			for {
				_, err := io.Copy(cmd.stdoutWriter, r)
				if err != nil {
					fmt.Fprintf(cmd.stdoutWriter, "error copying log file to stdout: %v", err)
					return
				}
			}
		}()
		return nil
	})
}

func LogXML() Option {
	return func(cmd *Cmd) error {
		cmd.in = &testWriter{tag: "RECV"}
		cmd.out = &testWriter{tag: "SENT"}
		return nil
	}
}

func Defer(f func(*Cmd) error) Option {
	return func(cmd *Cmd) error {
		if cmd.deferF != nil {
			prev := cmd.deferF
			cmd.deferF = func(cmd *Cmd) error {
				err := prev(cmd)
				if err != nil {
					return err
				}
				return f(cmd)
			}
			return nil
		}
		cmd.deferF = f
		return nil
	}
}

func Name(s string) Option {
	return func(cmd *Cmd) error {
		cmd.name = s
		return nil
	}
}

func Test(ctx context.Context, name string, t *testing.T, opts ...Option) SubtestRunner {
	ctx, cancel := context.WithCancel(ctx)
	t.Cleanup(cancel)

	i := -1
	skips := strings.Split(envSkip, ",")
	for _, v := range skips {
		v = strings.TrimSpace(v)
		if v == name {
			return func(f func(context.Context, *testing.T, *Cmd)) bool {
				i++
				return t.Run(fmt.Sprintf("%s/%d", filepath.Base(name), i), func(t *testing.T) {
					t.Skipf("skipping %s tests due to environment variable", name)
				})
			}
		}
	}

	_, err := exec.LookPath(name)
	if err != nil {
		return func(f func(context.Context, *testing.T, *Cmd)) bool {
			i++
			return t.Run(fmt.Sprintf("%s/%d", filepath.Base(name), i), func(t *testing.T) {
				t.Fatal(err.Error())
			})
		}
	}

	cmd, err := New(ctx, name, opts...)
	if err != nil {
		t.Fatalf("error creating command: %v", err)
	}

	if cmd.skip {
		return func(f func(context.Context, *testing.T, *Cmd)) bool {
			i++
			return t.Run(fmt.Sprintf("%s/%d", filepath.Base(cmd.name), i), func(t *testing.T) {
				t.Skip("skipping due to developer provided option")
			})
		}
	}

	t.Cleanup(func() {
		err := cmd.Close()
		if err != nil {
			t.Logf("error cleaning up test: %v", err)
		}
	})
	cmd.stdoutWriter.Update(t)
	cmd.in.Update(t)
	cmd.out.Update(t)
	err = cmd.Start()
	if err != nil {
		t.Fatal(err)
	}
	if cmd.c2sListener != nil {
		err = waitSocket(cmd.c2sNetwork, cmd.c2sListener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
	}
	if cmd.s2sListener != nil {
		err = waitSocket(cmd.s2sNetwork, cmd.s2sListener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
	}
	if cmd.deferF != nil {
		err = cmd.deferF(cmd)
		if err != nil {
			t.Fatal(err)
		}
	}

	return func(f func(context.Context, *testing.T, *Cmd)) bool {
		i++
		return t.Run(fmt.Sprintf("%s/%d", filepath.Base(cmd.name), i), func(t *testing.T) {
			if tw, ok := cmd.Cmd.Stdout.(*testWriter); ok {
				tw.Update(t)
			}
			cmd.in.Update(t)
			cmd.out.Update(t)
			f(ctx, t, cmd)
		})
	}
}

type SubtestRunner func(func(context.Context, *testing.T, *Cmd)) bool
