// SPDX-License-Identifier: AGPL-3.0-only

package s5b

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"time"

	"crypto/sha1"

	"github.com/confund0/siproxygo-lib/internal/xmpp/jid"
)

func DstAddr(sid string, requester, target jid.JID) string {
	h := sha1.New()
	io.WriteString(h, sid)
	io.WriteString(h, requester.String())
	io.WriteString(h, target.String())
	return fmt.Sprintf("%x", h.Sum(nil))
}

var (
	noDeadline   time.Time
	aLongTimeAgo = time.Unix(1, 0)
)

func withCtxDeadline(ctx context.Context, conn net.Conn, fn func() error) (err error) {
	if deadline, ok := ctx.Deadline(); ok {
		conn.SetDeadline(deadline)
		defer conn.SetDeadline(noDeadline)
	}
	done := make(chan struct{})
	errCh := make(chan error, 1)
	defer func() {
		close(done)
		if err == nil {
			err = <-errCh
		}
	}()
	go func() {
		select {
		case <-ctx.Done():
			conn.SetDeadline(aLongTimeAgo)
			errCh <- ctx.Err()
		case <-done:
			errCh <- nil
		}
	}()
	err = fn()
	return err
}

func Connect(ctx context.Context, conn net.Conn, dst string) error {
	if len(dst) < 1 || len(dst) > 255 {
		return fmt.Errorf("s5b: dst %q is not 1-255 bytes", dst)
	}
	return withCtxDeadline(ctx, conn, func() error {
		if _, err := conn.Write([]byte{5, 1, 0}); err != nil {
			return err
		}
		greeting := make([]byte, 2)
		if _, err := io.ReadFull(conn, greeting); err != nil {
			return err
		}
		if greeting[0] != 5 || greeting[1] != 0 {
			return fmt.Errorf("s5b: greeting reply %v, want no-auth (05 00)", greeting)
		}

		req := make([]byte, 0, 7+len(dst))
		req = append(req, 5, 1, 0, 3, byte(len(dst)))
		req = append(req, dst...)
		req = append(req, 0, 0)
		if _, err := conn.Write(req); err != nil {
			return err
		}

		hdr := make([]byte, 4)
		if _, err := io.ReadFull(conn, hdr); err != nil {
			return err
		}
		if hdr[0] != 5 {
			return fmt.Errorf("s5b: reply VER %d, want 5", hdr[0])
		}
		if hdr[1] != 0 {
			return fmt.Errorf("s5b: reply REP %d, want 0 (success)", hdr[1])
		}

		var bndAddr []byte
		switch hdr[3] {
		case 1:
			bndAddr = make([]byte, 4)
		case 3:
			lb := make([]byte, 1)
			if _, err := io.ReadFull(conn, lb); err != nil {
				return err
			}
			bndAddr = make([]byte, lb[0])
		case 4:
			bndAddr = make([]byte, 16)
		default:
			return fmt.Errorf("s5b: reply ATYP %d, want 1, 3 or 4", hdr[3])
		}
		if len(bndAddr) > 0 {
			if _, err := io.ReadFull(conn, bndAddr); err != nil {
				return err
			}
		}
		port := make([]byte, 2)
		if _, err := io.ReadFull(conn, port); err != nil {
			return err
		}
		if hdr[3] == 3 && !strings.EqualFold(string(bndAddr), dst) {
			return fmt.Errorf("s5b: reply BND.ADDR %q, want %q", bndAddr, dst)
		}
		return nil
	})
}

func Request(ctx context.Context, conn net.Conn) (dst string, port uint16, err error) {
	err = withCtxDeadline(ctx, conn, func() error {
		greeting := make([]byte, 2)
		if _, err := io.ReadFull(conn, greeting); err != nil {
			return err
		}
		if greeting[0] != 5 {
			return fmt.Errorf("s5b: greeting VER %d, want 5", greeting[0])
		}
		nMethods := int(greeting[1])
		if nMethods == 0 {
			return fmt.Errorf("s5b: greeting NMETHODS 0")
		}
		methods := make([]byte, nMethods)
		if _, err := io.ReadFull(conn, methods); err != nil {
			return err
		}
		noAuth := false
		for _, m := range methods {
			if m == 0 {
				noAuth = true
				break
			}
		}
		if !noAuth {
			conn.Write([]byte{5, 0xFF})
			return fmt.Errorf("s5b: greeting has no no-auth method")
		}
		if _, err := conn.Write([]byte{5, 0}); err != nil {
			return err
		}

		hdr := make([]byte, 5)
		if _, err := io.ReadFull(conn, hdr); err != nil {
			return err
		}
		if hdr[0] != 5 {
			return fmt.Errorf("s5b: request VER %d, want 5", hdr[0])
		}
		if hdr[1] != 1 {
			return fmt.Errorf("s5b: request CMD %d, want 1 (CONNECT)", hdr[1])
		}
		if hdr[3] != 3 {
			return fmt.Errorf("s5b: request ATYP %d, want 3", hdr[3])
		}
		addrLen := int(hdr[4])
		if addrLen == 0 {
			return fmt.Errorf("s5b: request DST.ADDR length 0")
		}
		addr := make([]byte, addrLen)
		if _, err := io.ReadFull(conn, addr); err != nil {
			return err
		}
		portB := make([]byte, 2)
		if _, err := io.ReadFull(conn, portB); err != nil {
			return err
		}
		dst = string(addr)
		port = uint16(portB[0])<<8 | uint16(portB[1])
		return nil
	})
	return dst, port, err
}

func Reply(conn net.Conn, rep byte, dst string, port uint16) error {
	if len(dst) < 1 || len(dst) > 255 {
		return fmt.Errorf("s5b: dst %q is not 1-255 bytes", dst)
	}
	reply := make([]byte, 0, 7+len(dst))
	reply = append(reply, 5, rep, 0, 3, byte(len(dst)))
	reply = append(reply, dst...)
	reply = append(reply, byte(port>>8), byte(port))
	_, err := conn.Write(reply)
	return err
}

func usableAddr(addr netip.Addr) bool {
	if addr.IsLoopback() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() ||
		addr.IsMulticast() || addr.IsUnspecified() {
		return false
	}
	return true
}

func LocalAddrs(max int) ([]netip.Addr, error) {
	ifAddrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil, err
	}
	seen := make(map[netip.Addr]bool)
	var v4, v6 []netip.Addr
	for _, a := range ifAddrs {
		ipNet, ok := a.(*net.IPNet)
		if !ok {
			continue
		}
		addr, ok := netip.AddrFromSlice(ipNet.IP)
		if !ok {
			continue
		}
		addr = addr.Unmap().WithZone("")
		if !usableAddr(addr) || seen[addr] {
			continue
		}
		seen[addr] = true
		if addr.Is4() {
			v4 = append(v4, addr)
		} else {
			v6 = append(v6, addr)
		}
	}
	all := append(v4, v6...)
	if max >= 0 && len(all) > max {
		all = all[:max]
	}
	return all, nil
}
