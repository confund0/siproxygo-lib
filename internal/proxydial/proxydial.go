// SPDX-License-Identifier: AGPL-3.0-only

package proxydial

import (
	"bufio"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"slices"
	"time"

	"golang.org/x/net/proxy"
)

const connectTimeout = 12 * time.Second

const maxReplyHeader = 64 * 1024

var aLongTimeAgo = time.Unix(1, 0)

var ErrTarget = errors.New("proxydial: proxy cannot reach the target")

var targetReplies = []string{
	"unknown error network unreachable",
	"unknown error host unreachable",
	"unknown error connection refused",
	"unknown error TTL expired",
}

type Dialer struct {
	u     *url.URL
	socks proxy.ContextDialer
}

func New(raw string) (*Dialer, error) {

	u, err := url.Parse(raw)
	if err != nil {
		return nil, errors.New("proxydial: invalid proxy URL")
	}
	switch u.Scheme {
	case "socks5", "socks5h", "http":
	default:
		return nil, errors.New("proxydial: unknown scheme, want socks5, socks5h or http")
	}
	if u.Host == "" {
		return nil, errors.New("proxydial: no host")
	}
	if u.Port() == "" {
		return nil, errors.New("proxydial: port required")
	}
	if u.Path != "" || u.RawQuery != "" || u.Fragment != "" {
		return nil, errors.New("proxydial: no path, query or fragment allowed")
	}

	d := &Dialer{u: u}
	if u.Scheme == "http" {
		return d, nil
	}

	var auth *proxy.Auth
	if u.User != nil {
		pass, _ := u.User.Password()
		auth = &proxy.Auth{User: u.User.Username(), Password: pass}
	}
	sd, err := proxy.SOCKS5("tcp", u.Host, auth, &net.Dialer{Timeout: connectTimeout})
	if err != nil {
		return nil, fmt.Errorf("proxydial: %w", err)
	}
	cd, ok := sd.(proxy.ContextDialer)
	if !ok {
		return nil, errors.New("proxydial: socks5 dialer has no context support")
	}
	d.socks = cd
	return d, nil
}

func (d *Dialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	if d.socks != nil {
		conn, err := d.socks.DialContext(ctx, network, addr)
		var oe *net.OpError
		if errors.As(err, &oe) && oe.Err != nil && slices.Contains(targetReplies, oe.Err.Error()) {
			return nil, fmt.Errorf("%w: %w", ErrTarget, err)
		}
		if err != nil {
			return nil, fmt.Errorf("proxydial: %w", err)
		}
		return conn, nil
	}
	return d.dialHTTPConnect(ctx, network, addr)
}

func (d *Dialer) dialHTTPConnect(ctx context.Context, network, addr string) (net.Conn, error) {
	switch network {
	case "tcp", "tcp4", "tcp6":
	default:
		return nil, errors.New("proxydial: network not implemented")
	}

	nd := &net.Dialer{Timeout: connectTimeout}
	conn, err := nd.DialContext(ctx, "tcp", d.u.Host)
	if err != nil {
		return nil, fmt.Errorf("proxydial: connect to proxy: %w", err)
	}

	stop := context.AfterFunc(ctx, func() { conn.SetDeadline(aLongTimeAgo) })
	defer stop()

	h := make(http.Header)
	if d.u.User != nil {
		pass, _ := d.u.User.Password()
		cred := base64.StdEncoding.EncodeToString([]byte(d.u.User.Username() + ":" + pass))
		h.Set("Proxy-Authorization", "Basic "+cred)
	}
	req := &http.Request{
		Method: "CONNECT",
		URL:    &url.URL{Opaque: addr},
		Host:   addr,
		Header: h,
	}
	if err := req.Write(conn); err != nil {
		conn.Close()
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, fmt.Errorf("proxydial: CONNECT: %w", err)
	}

	br := bufio.NewReader(&io.LimitedReader{R: conn, N: maxReplyHeader})
	resp, err := http.ReadResponse(br, req)
	if err != nil {
		conn.Close()
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, errors.New("proxydial: malformed CONNECT reply")
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		conn.Close()
		return nil, fmt.Errorf("proxydial: CONNECT refused: status %d", resp.StatusCode)
	}

	var out net.Conn = conn
	if n := br.Buffered(); n > 0 {
		buf := make([]byte, n)
		if _, err := io.ReadFull(br, buf); err != nil {
			conn.Close()
			return nil, fmt.Errorf("proxydial: CONNECT: %w", err)
		}
		out = &bufferedConn{Conn: conn, buf: buf}
	}

	if !stop() {
		conn.Close()
		return nil, ctx.Err()
	}
	return out, nil
}

type bufferedConn struct {
	net.Conn
	buf []byte
}

func (c *bufferedConn) Read(p []byte) (int, error) {
	if len(c.buf) > 0 {
		n := copy(p, c.buf)
		c.buf = c.buf[n:]
		return n, nil
	}
	return c.Conn.Read(p)
}

func (d *Dialer) URL() *url.URL {
	u := *d.u
	return &u
}

func (d *Dialer) String() string {
	u := url.URL{Scheme: d.u.Scheme, Host: d.u.Host}
	return u.String()
}
