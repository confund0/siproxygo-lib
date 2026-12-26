// SPDX-License-Identifier: AGPL-3.0-only

package jingle

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

var ErrNotUDP = errors.New("jingle: not a UDP candidate")

func CandidateFromSDP(line string) (Candidate, error) {
	rest, ok := strings.CutPrefix(strings.TrimPrefix(line, "a="), "candidate:")
	f := strings.Fields(rest)
	if !ok || len(f) < 6 {
		return Candidate{}, fmt.Errorf("jingle: bad candidate %q", line)
	}
	c := Candidate{Foundation: f[0], Protocol: strings.ToLower(f[2]), IP: f[4], ID: candidateID()}
	if c.Protocol != "udp" {
		return Candidate{}, ErrNotUDP
	}
	comp, err1 := strconv.ParseUint(f[1], 10, 8)
	prio, err2 := strconv.ParseUint(f[3], 10, 32)
	port, err3 := strconv.ParseUint(f[5], 10, 16)
	if err := errors.Join(err1, err2, err3); err != nil || len(f)%2 != 0 {
		return Candidate{}, fmt.Errorf("jingle: bad candidate %q", line)
	}
	c.Component, c.Priority, c.Port = uint8(comp), uint32(prio), uint16(port)

	for i := 6; i < len(f); i += 2 {
		var err error
		switch f[i] {
		case "typ":
			c.Type = f[i+1]
		case "raddr":
			c.RelAddr = f[i+1]
		case "rport":
			var n uint64
			n, err = strconv.ParseUint(f[i+1], 10, 16)
			c.RelPort = uint16(n)
		case "ufrag":
			c.Ufrag = f[i+1]
		case "generation":
			var n uint64
			n, err = strconv.ParseUint(f[i+1], 10, 8)
			c.Generation = uint8(n)
		}
		if err != nil {
			return Candidate{}, fmt.Errorf("jingle: bad candidate %q", line)
		}
	}
	if c.Type == "" {
		return Candidate{}, fmt.Errorf("jingle: candidate without typ %q", line)
	}
	return c, nil
}

func candidateID() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return "c" + hex.EncodeToString(b[:])
}

func (c Candidate) SDP() (string, error) {
	if !strings.EqualFold(c.Protocol, "udp") {
		return "", ErrNotUDP
	}
	for _, s := range []string{c.Foundation, c.IP, c.Type} {
		if !isToken(s) {
			return "", fmt.Errorf("jingle: bad candidate field %q", s)
		}
	}
	s := fmt.Sprintf("candidate:%s %d udp %d %s %d typ %s", c.Foundation, c.Component, c.Priority, c.IP, c.Port, c.Type)
	if c.RelAddr != "" {
		if !isToken(c.RelAddr) {
			return "", fmt.Errorf("jingle: bad candidate field %q", c.RelAddr)
		}
		s += fmt.Sprintf(" raddr %s rport %d", c.RelAddr, c.RelPort)
	}
	return s + fmt.Sprintf(" generation %d", c.Generation), nil
}
