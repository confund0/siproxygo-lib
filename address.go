// SPDX-License-Identifier: AGPL-3.0-only

package bisat

import (
	"encoding/hex"
	"fmt"
	"log/slog"
	"net/netip"
	"net/url"
	"strconv"
	"strings"

	"golang.org/x/net/idna"
	"golang.org/x/net/publicsuffix"

	"github.com/confund0/siproxygo-lib/internal/omemo"
	"github.com/confund0/siproxygo-lib/internal/xmpp/jid"
)

type AddressKind string

const (
	AddressUnknown     AddressKind = "unknown"
	AddressPerson      AddressKind = "person"
	AddressRoom        AddressKind = "room"
	AddressRoomService AddressKind = "roomService"
	AddressServer      AddressKind = "server"
)

type AddressAction string

const (
	ActionMessage  AddressAction = "message"
	ActionRoster   AddressAction = "roster"
	ActionJoin     AddressAction = "join"
	ActionInvite   AddressAction = "invite"
	ActionRegister AddressAction = "register"
)

type Address struct {
	Kind     AddressKind
	JID      string
	Action   AddressAction
	Body     string
	Password string
	Preauth  string
	Name     string
	IBR      bool
	OMEMO    []AddressKey
	Room     *RoomFacts
}

type AddressKey struct {
	Device      uint32
	Fingerprint string
}

type RoomFacts struct {
	Exists            bool
	Name              string
	Public            bool
	MembersOnly       bool
	PasswordProtected bool
	NonAnonymous      bool
	Description       string
	Subject           string
	Occupants         int
	AvatarHash        string
}

func invalidAddress(reason string) error {
	return fmt.Errorf("bisat: parse address: %s: %w", reason, ErrInvalidArgument)
}

func invalidAddressErr(err error) error {
	return fmt.Errorf("bisat: parse address: %w: %w", err, ErrInvalidArgument)
}

func ParseAddress(s string) (Address, error) {
	return parseAddress(s, slog.New(slog.DiscardHandler))
}

func parseAddress(s string, log *slog.Logger) (Address, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return Address{}, invalidAddress("empty address")
	}
	if strings.ContainsRune(s, '\n') {
		return parseVCard(s, log)
	}
	if len(s) >= 5 && strings.EqualFold(s[:5], "xmpp:") {
		return parseXMPPURI(s[5:], log)
	}
	if len(s) >= 8 && strings.EqualFold(s[:8], "https://") {
		return parseHTTPSAddress(s, log)
	}
	if len(s) >= 7 && strings.EqualFold(s[:7], "imto://") {
		var err error
		if s, err = imtoJID(s[7:]); err != nil {
			return Address{}, err
		}
	}
	j, err := jid.Parse(s)
	if err != nil {
		return Address{}, invalidAddressErr(err)
	}
	return Address{JID: j.Bare().String(), Kind: AddressUnknown}, nil
}

func unfoldVCard(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '\r' && i+2 < len(s) && s[i+1] == '\n' && (s[i+2] == ' ' || s[i+2] == '\t') {
			i += 2
			continue
		}
		if c == '\n' && i+1 < len(s) && (s[i+1] == ' ' || s[i+1] == '\t') {
			i++
			continue
		}
		b.WriteByte(c)
	}
	return b.String()
}

func parseVCard(s string, log *slog.Logger) (Address, error) {
	var lines []string
	for _, line := range strings.Split(unfoldVCard(s), "\n") {
		if line = strings.TrimSpace(line); line != "" {
			lines = append(lines, line)
		}
	}
	if len(lines) < 2 || !strings.EqualFold(lines[0], "BEGIN:VCARD") || !strings.EqualFold(lines[len(lines)-1], "END:VCARD") {
		return Address{}, invalidAddress("not a vcard")
	}
	for _, line := range lines[1 : len(lines)-1] {
		name, value, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		name, _, _ = strings.Cut(name, ";")
		if i := strings.LastIndexByte(name, '.'); i >= 0 {
			name = name[i+1:]
		}
		if !strings.EqualFold(name, "IMPP") || len(value) < 5 || !strings.EqualFold(value[:5], "xmpp:") {
			continue
		}
		a, err := parseXMPPURI(value[5:], log)
		if err != nil {
			return Address{}, err
		}
		if a.JID == "" {
			return Address{}, invalidAddress("vcard: no address")
		}
		return a, nil
	}
	return Address{}, invalidAddress("vcard: no xmpp address")
}

func imtoJID(rest string) (string, error) {
	rest, _, _ = strings.Cut(rest, "#")
	rest, _, _ = strings.Cut(rest, "?")
	host, path, _ := strings.Cut(rest, "/")
	if !strings.EqualFold(host, "jabber") && !strings.EqualFold(host, "xmpp") {
		return "", invalidAddress("imto link: host not jabber or xmpp")
	}
	if path == "" || strings.Contains(path, "/") {
		return "", invalidAddress("imto link: want one path segment")
	}
	p, err := url.PathUnescape(path)
	if err != nil {
		return "", invalidAddressErr(err)
	}
	return p, nil
}

func parseHTTPSAddress(s string, log *slog.Logger) (Address, error) {
	u, err := url.Parse(s)
	if err != nil {

		return Address{}, invalidAddress("https link: not a URL")
	}
	host := strings.ToLower(u.Hostname())
	switch host {
	case "xmpp.link", "invite.joinjabber.org":
		if (u.Path != "" && u.Path != "/") || u.EscapedFragment() == "" {
			return Address{}, invalidAddress("https link: no fragment")
		}
		frag, err := url.PathUnescape(u.EscapedFragment())
		if err != nil {
			return Address{}, invalidAddressErr(err)
		}
		a, err := parseXMPPURI(frag, log)
		if err != nil {
			return Address{}, err
		}
		if a.JID == "" {
			return Address{}, invalidAddress("https link: no address")
		}
		return a, nil
	case "conversations.im":
		return parseConversationsLink(u, log)
	default:
		if invitePageHost(s, u) != "" {
			return Address{}, fmt.Errorf("bisat: parse address: %w", ErrInvitePage)
		}
		return Address{}, invalidAddress("https link: unsupported host")
	}
}

func invitePageHost(s string, u *url.URL) string {
	if !strings.EqualFold(u.Scheme, "https") || strings.ContainsRune(s, '#') || u.User != nil {
		return ""
	}
	h := u.Hostname()
	if _, err := netip.ParseAddr(h); err == nil {
		return ""
	}
	h, err := idna.Lookup.ToASCII(strings.ToLower(h))
	if err != nil {
		return ""
	}
	if _, err := publicsuffix.EffectiveTLDPlusOne(h); err != nil {
		return ""
	}
	if ps, icann := publicsuffix.PublicSuffix(h); !icann && !strings.ContainsRune(ps, '.') {
		return ""
	}

	if h == "home.arpa" || strings.HasSuffix(h, ".home.arpa") ||
		h == "in-addr.arpa" || strings.HasSuffix(h, ".in-addr.arpa") ||
		h == "ip6.arpa" || strings.HasSuffix(h, ".ip6.arpa") {
		return ""
	}
	return h
}

func parseConversationsLink(u *url.URL, log *slog.Logger) (Address, error) {
	parts := strings.Split(u.EscapedPath(), "/")
	if len(parts) != 3 || parts[0] != "" || (parts[1] != "i" && parts[1] != "j") {
		return Address{}, invalidAddress("conversations.im link: bad path")
	}
	jidStr, err := url.PathUnescape(parts[2])
	if err != nil {
		return Address{}, invalidAddressErr(err)
	}
	j, err := jid.Parse(jidStr)
	if err != nil {
		return Address{}, invalidAddressErr(err)
	}
	var a Address
	a.JID = j.Bare().String()
	if parts[1] == "j" {
		a.Action = ActionJoin
	} else {
		applyQueryElements(&a, splitQueryElements(u.RawQuery, '&'), log)
	}
	a.Kind = kindFromAction(a.JID, a.Action)
	return a, nil
}

func parseXMPPURI(rest string, log *slog.Logger) (Address, error) {
	if i := strings.IndexByte(rest, '#'); i >= 0 {
		rest = rest[:i]
	}
	hier, query, _ := strings.Cut(rest, "?")
	if strings.HasPrefix(hier, "//") {
		if i := strings.IndexByte(hier[2:], '/'); i >= 0 {
			hier = hier[2+i+1:]
		} else {
			hier = ""
		}
	}
	path, err := url.PathUnescape(hier)
	if err != nil {
		return Address{}, invalidAddressErr(err)
	}
	elems := splitQueryElements(query, ';')
	if path == "" && len(elems) == 0 {
		return Address{}, invalidAddress("xmpp uri: no address and no query")
	}
	var a Address
	if path != "" {
		j, err := jid.Parse(path)
		if err != nil {
			return Address{}, invalidAddressErr(err)
		}
		a.JID = j.Bare().String()
	}
	applyQueryElements(&a, elems, log)
	a.Kind = kindFromAction(a.JID, a.Action)
	return a, nil
}

func splitQueryElements(query string, sep byte) []string {
	if query == "" {
		return nil
	}
	parts := strings.Split(query, string(sep))
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

func applyQueryElements(a *Address, elems []string, log *slog.Logger) {
	actionSet := false
	set := make(map[string]bool, 4)
	pairs := make(map[string]bool, len(elems))
	for _, e := range elems {
		key, value, hasEq := strings.Cut(e, "=")
		key = strings.ToLower(key)

		if !actionSet && (!hasEq || value == "") {
			switch key {
			case "message":
				a.Action, actionSet = ActionMessage, true
			case "roster", "subscribe":
				a.Action, actionSet = ActionRoster, true
			case "join":
				a.Action, actionSet = ActionJoin, true
			case "invite":
				a.Action, actionSet = ActionInvite, true
			case "register":
				a.Action, actionSet = ActionRegister, true
			}
		}
		if !hasEq {
			continue
		}
		if set[key] {
			continue
		}
		dv, err := url.QueryUnescape(value)
		if err != nil {
			log.Debug("address query value dropped", "event", "address_query_dropped", "key", key, "reason", "unescape_failed")
			dv = ""
		}
		switch {
		case key == "body":
			a.Body, set[key] = strings.ToValidUTF8(dv, "�"), true
		case key == "password":
			a.Password, set[key] = strings.ToValidUTF8(dv, "�"), true
		case key == "preauth":
			a.Preauth, set[key] = strings.ToValidUTF8(dv, "�"), true
		case key == "name":
			a.Name, set[key] = strings.ToValidUTF8(dv, "�"), true
		case key == "ibr":
			a.IBR, set[key] = strings.EqualFold(dv, "y"), true
		case key == "omemo":
			set[key] = true
			addOMEMOKey(a, 0, dv, pairs, key, log)
		case strings.HasPrefix(key, "omemo-sid-"):
			set[key] = true
			n, err := strconv.ParseUint(key[len("omemo-sid-"):], 10, 32)
			if err != nil || n == 0 {
				log.Debug("address omemo key dropped", "event", "address_omemo_dropped", "key", key, "reason", "bad_device_id")
				continue
			}
			addOMEMOKey(a, uint32(n), dv, pairs, key, log)
		}
	}
}

func parseFingerprint(s string) ([]byte, bool) {
	cleaned := strings.ToLower(strings.Join(strings.Fields(s), ""))
	if len(cleaned) != 64 || !isHex(cleaned) {
		return nil, false
	}
	decoded, err := hex.DecodeString(cleaned)
	if err != nil {
		return nil, false
	}
	return decoded, true
}

func addOMEMOKey(a *Address, device uint32, raw string, pairs map[string]bool, key string, log *slog.Logger) {
	decoded, ok := parseFingerprint(raw)
	if !ok {
		log.Debug("address omemo key dropped", "event", "address_omemo_dropped", "key", key, "reason", "not_64_hex")
		return
	}
	fp, err := omemo.Fingerprint(decoded)
	if err != nil {
		log.Debug("address omemo key dropped", "event", "address_omemo_dropped", "key", key, "reason", "bad_fingerprint")
		return
	}
	pairKey := strconv.FormatUint(uint64(device), 10) + ":" + fp
	if pairs[pairKey] {
		log.Debug("address omemo key dropped", "event", "address_omemo_dropped", "key", key, "reason", "duplicate_pair")
		return
	}
	pairs[pairKey] = true
	a.OMEMO = append(a.OMEMO, AddressKey{Device: device, Fingerprint: fp})
}

func isHex(s string) bool {
	for _, r := range s {
		if (r < '0' || r > '9') && (r < 'a' || r > 'f') {
			return false
		}
	}
	return true
}

func kindFromAction(jidStr string, action AddressAction) AddressKind {
	if jidStr == "" {
		return AddressUnknown
	}
	switch action {
	case ActionJoin, ActionInvite:
		return AddressRoom
	case ActionMessage, ActionRoster:
		return AddressPerson
	case ActionRegister:
		return AddressServer
	default:
		return AddressUnknown
	}
}
