// SPDX-License-Identifier: AGPL-3.0-only

package bisat

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"syscall"
	"time"

	"github.com/confund0/siproxygo-lib/internal/proxydial"
)

const invitePageTimeout = 3 * time.Second

var errLocalAddress = errors.New("bisat: invite page: local address refused")

var (
	cgnatRange  = netip.MustParsePrefix("100.64.0.0/10")
	siteLocalV6 = netip.MustParsePrefix("fec0::/10")
)

func FetchInvitePage(ctx context.Context, link, proxy string) (Address, error) {
	var p *proxydial.Dialer
	if proxy != "" {
		var err error
		p, err = proxydial.New(proxy)
		if err != nil {
			return Address{}, fmt.Errorf("bisat: fetch invite page: proxy: %w: %w", err, ErrInvalidArgument)
		}
	}
	return fetchInvitePage(ctx, link, newInviteNet(p), slog.New(slog.DiscardHandler))
}

type inviteNet struct {
	dial    func(ctx context.Context, network, addr string) (net.Conn, error)
	proxied bool
	roots   *x509.CertPool
}

func newInviteNet(p *proxydial.Dialer) inviteNet {
	if p == nil {
		return inviteNet{dial: (&net.Dialer{Control: refuseLocal}).DialContext}
	}
	return inviteNet{
		proxied: true,
		dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
			conn, err := p.DialContext(ctx, network, addr)
			if err != nil && !errors.Is(err, proxydial.ErrTarget) {
				return nil, fmt.Errorf("%w: %w", ErrProxy, err)
			}
			return conn, err
		},
	}
}

func refuseLocal(_, address string, _ syscall.RawConn) error {
	ap, err := netip.ParseAddrPort(address)
	if err != nil {
		return err
	}
	if !publicAddr(ap.Addr()) {
		return errLocalAddress
	}
	return nil
}

func publicAddr(a netip.Addr) bool {
	a = a.Unmap()
	if !a.IsGlobalUnicast() || a.IsPrivate() {
		return false
	}
	return !cgnatRange.Contains(a) && !siteLocalV6.Contains(a)
}

func fetchInvitePage(ctx context.Context, link string, n inviteNet, log *slog.Logger) (Address, error) {
	s := strings.TrimSpace(link)
	if _, err := parseAddress(s, log); !errors.Is(err, ErrInvitePage) {
		return Address{}, fmt.Errorf("bisat: fetch invite page: not an invite page link: %w", ErrInvalidArgument)
	}
	u, _ := url.Parse(s)
	host := invitePageHost(s, u)

	ctx, cancel := context.WithTimeout(ctx, invitePageTimeout)
	defer cancel()

	log.Debug("invite page fetch", "event", "invite_page_fetch", "host", host, "proxy", n.proxied)

	tr := &http.Transport{
		DialContext:            n.dial,
		TLSClientConfig:        &tls.Config{RootCAs: n.roots, MinVersion: tls.VersionTLS12},
		DisableKeepAlives:      true,
		MaxResponseHeaderBytes: 64 << 10,
	}
	defer tr.CloseIdleConnections()
	hc := &http.Client{
		Transport:     tr,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, u.String(), nil)
	if err != nil {
		return Address{}, fmt.Errorf("bisat: fetch invite page %s: %w", host, err)
	}
	resp, err := hc.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}

		var ne net.Error
		var ce *tls.CertificateVerificationError
		var ae tls.AlertError
		var re tls.RecordHeaderError
		if !errors.As(err, &ne) && !errors.Is(err, ErrProxy) && ctx.Err() == nil &&
			!errors.As(err, &ce) && !errors.As(err, &ae) && !errors.As(err, &re) {
			err = errors.New("bad http reply")
		}
		log.Debug("invite page fetch failed", "event", "invite_page_error", "host", host, "err", err)
		return Address{}, fmt.Errorf("bisat: fetch invite page %s: %w", host, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		log.Debug("invite page fetch failed", "event", "invite_page_error", "host", host, "reason", "status", "status", resp.StatusCode)
		return Address{}, fmt.Errorf("bisat: fetch invite page %s: %w", host, ErrNoInviteLink)
	}
	uri := firstXMPPLink(resp.Header.Values("Link"))
	if uri == "" {
		log.Debug("invite page fetch failed", "event", "invite_page_error", "host", host, "reason", "no_xmpp_entry")
		return Address{}, fmt.Errorf("bisat: fetch invite page %s: %w", host, ErrNoInviteLink)
	}
	a, perr := parseAddress(uri, log)
	if perr != nil || a.JID == "" {

		log.Debug("invite page fetch failed", "event", "invite_page_error", "host", host, "reason", "bad_xmpp_link")
		return Address{}, fmt.Errorf("bisat: fetch invite page %s: %w", host, ErrNoInviteLink)
	}
	log.Debug("invite page found", "event", "invite_page_found", "host", host, "jid", a.JID, "kind", a.Kind, "action", a.Action)
	return a, nil
}

func firstXMPPLink(values []string) string {
	for _, v := range values {
		i := 0
		for i < len(v) {
			for i < len(v) && (v[i] == ' ' || v[i] == '\t' || v[i] == ',') {
				i++
			}
			if i >= len(v) || v[i] != '<' {
				break
			}
			i++
			start := i
			for i < len(v) && v[i] != '>' {
				i++
			}
			if i >= len(v) {
				break
			}
			uri := v[start:i]
			i++
			inQuote := false
			for i < len(v) {
				c := v[i]
				if inQuote {
					if c == '\\' {
						i += 2
						continue
					}
					if c == '"' {
						inQuote = false
					}
					i++
					continue
				}
				if c == '"' {
					inQuote = true
					i++
					continue
				}
				if c == ',' {
					break
				}
				i++
			}
			if len(uri) >= 5 && strings.EqualFold(uri[:5], "xmpp:") {
				return uri
			}
		}
	}
	return ""
}
