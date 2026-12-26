// Copyright 2016 The Mellium Contributors.
// Use of this source code is governed by the BSD 2-clause
// license that can be found in the LICENSE file.

package dial

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"strconv"
	"sync"

	"github.com/confund0/siproxygo-lib/internal/xmpp/internal/discover"
	"github.com/confund0/siproxygo-lib/internal/xmpp/jid"
)

func Client(ctx context.Context, network string, addr jid.JID) (net.Conn, error) {
	var d Dialer
	return d.Dial(ctx, network, addr)
}

func Server(ctx context.Context, network string, addr jid.JID) (net.Conn, error) {
	d := Dialer{
		S2S: true,
	}
	return d.Dial(ctx, network, addr)
}

type Dialer struct {
	net.Dialer

	NoLookup bool

	S2S bool

	NoTLS bool

	TLSConfig *tls.Config
}

func (d *Dialer) Dial(ctx context.Context, network string, addr jid.JID) (net.Conn, error) {
	return d.dial(ctx, network, addr, addr.Domainpart())
}

func (d *Dialer) DialServer(ctx context.Context, network string, addr jid.JID, server string) (net.Conn, error) {
	return d.dial(ctx, network, addr, server)
}

type connectionCandidate struct {
	tls bool
	srv *net.SRV
}

func (d *Dialer) dial(ctx context.Context, network string, addr jid.JID, server string) (net.Conn, error) {

	cfg := d.TLSConfig
	if cfg == nil {
		cfg = &tls.Config{
			ServerName: addr.Domainpart(),
			MinVersion: tls.VersionTLS12,
		}

		if d.S2S {
			cfg.NextProtos = []string{"xmpp-server"}
		} else {
			cfg.NextProtos = []string{"xmpp-client"}
		}
	}

	if d.NoLookup {
		return d.legacy(ctx, network, server, cfg)
	}

	var (
		xmppAddrs, xmppsAddrs           []*net.SRV
		xmppNotPresent, xmppsNotPresent bool
		xmppErr, xmppsErr               error
		wg                              sync.WaitGroup
		xmppsService                    = connType(true, d.S2S)
		xmppService                     = connType(false, d.S2S)
	)
	wg.Add(1)
	if !d.NoTLS {
		wg.Add(1)
		go func() {

			defer wg.Done()
			xmppsAddrs, xmppsNotPresent, xmppsErr = discover.LookupServiceByDomain(ctx, d.Resolver, xmppsService, server)
		}()
	}
	go func() {

		defer wg.Done()
		xmppAddrs, xmppNotPresent, xmppErr = discover.LookupServiceByDomain(ctx, d.Resolver, xmppService, server)
	}()
	wg.Wait()

	var addrs []connectionCandidate
	for _, srv := range xmppsAddrs {
		addrs = append(addrs, connectionCandidate{
			tls: true,
			srv: srv,
		})
	}
	for _, srv := range xmppAddrs {
		addrs = append(addrs, connectionCandidate{
			srv: srv,
		})
	}

	if !xmppNotPresent && len(xmppAddrs) == 0 {
		for _, srv := range discover.FallbackRecords(xmppService, server) {
			addrs = append(addrs, connectionCandidate{
				srv: srv,
			})
		}
	}
	if !d.NoTLS && !xmppsNotPresent && len(xmppsAddrs) == 0 {
		for _, srv := range discover.FallbackRecords(xmppsService, server) {
			addrs = append(addrs, connectionCandidate{
				tls: true,
				srv: srv,
			})
		}
	}

	if xmppsErr != nil && xmppErr != nil {
		return nil, errors.Join(xmppsErr, xmppErr)
	}
	if len(addrs) == 0 {
		return nil, fmt.Errorf("no xmpp service found at address %s", server)
	}

	var errs []error
	for _, addr := range addrs {
		var c net.Conn
		var e error
		hostport := net.JoinHostPort(
			addr.srv.Target,
			strconv.FormatUint(uint64(addr.srv.Port), 10),
		)

		if !addr.tls {
			c, e = d.Dialer.DialContext(ctx, network, hostport)
		} else {
			tlsDialer := &tls.Dialer{
				NetDialer: &d.Dialer,
				Config:    cfg,
			}
			c, e = tlsDialer.DialContext(ctx, network, hostport)
		}
		if e != nil {
			errs = append(errs, fmt.Errorf("%s: %w", hostport, e))
			continue
		}

		return c, nil
	}
	return nil, errors.Join(errs...)
}

func (d *Dialer) legacy(ctx context.Context, network string, domain string, cfg *tls.Config) (net.Conn, error) {
	conn, err := d.Dialer.DialContext(ctx, network, net.JoinHostPort(domain, "5222"))
	if err == nil || d.NoTLS {
		return conn, err
	}
	tlsDialer := &tls.Dialer{
		NetDialer: &d.Dialer,
		Config:    cfg,
	}
	return tlsDialer.DialContext(ctx, network, net.JoinHostPort(domain, "5223"))
}

func connType(useTLS, s2s bool) string {
	switch {
	case useTLS && s2s:
		return "xmpps-server"
	case !useTLS && s2s:
		return "xmpp-server"
	case useTLS && !s2s:
		return "xmpps-client"
	}
	return "xmpp-client"
}
