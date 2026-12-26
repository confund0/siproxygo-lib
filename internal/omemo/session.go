// SPDX-License-Identifier: AGPL-3.0-only

package omemo

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"log/slog"
	"math"
	"math/big"
	"slices"
)

const (
	maxSkip = 1000

	maxStored = 1000

	staleChain = 53

	maxOldChains = 20
)

var newRatchetKey = func() (*ecdh.PrivateKey, error) { return ecdh.X25519().GenerateKey(rand.Reader) }

type wire struct {
	rootInfo string
	header   func(msg []byte) (header, error)
	seal     func(mk, ad, km []byte, h header) ([]byte, error)
	open     func(mk, ad, msg []byte, h header) ([]byte, error)
	kex      func(h kexHeader, msg []byte) ([]byte, error)
	parseKex func(msg []byte) (kexHeader, []byte, error)
	keyMat   func(km []byte) bool
}

var omemo2Wire = &wire{
	rootInfo: "OMEMO Root Chain",
	header:   omemo2Header,
	seal:     aeadEncrypt,
	open:     aeadDecrypt,
	kex:      omemo2Kex,
	parseKex: parseKeyExchange,
	keyMat:   func(km []byte) bool { return len(km) == 48 || bytes.Equal(km, EmptyKeyMaterial()) },
}

func omemo2Header(msg []byte) (header, error) {
	am, err := unmarshalAuthMessage(msg)
	if err != nil {
		return header{}, err
	}
	m, err := unmarshalOMEMOMessage(am.Message)
	if err != nil {
		return header{}, err
	}
	if len(m.DHPub) != 32 {
		return header{}, ErrMalformed
	}
	return header{N: m.N, PN: m.PN, DHPub: m.DHPub}, nil
}

func omemo2Kex(h kexHeader, msg []byte) ([]byte, error) {
	am, err := unmarshalAuthMessage(msg)
	if err != nil {
		return nil, err
	}
	return keyExchange{PKID: h.PKID, SPKID: h.SPKID, IK: h.IK, EK: h.EK, Message: am}.marshal(), nil
}

func parseKeyExchange(msg []byte) (kexHeader, []byte, error) {
	kx, err := unmarshalKeyExchange(msg)
	if err != nil {
		return kexHeader{}, nil, err
	}
	return kexHeader{PKID: kx.PKID, SPKID: kx.SPKID, IK: kx.IK, EK: kx.EK}, kx.Message.marshal(), nil
}

type Session struct {
	w                 *wire
	active, confirmed bool
	ad                []byte
	peerIK            []byte
	rk                []byte
	dhPriv            *ecdh.PrivateKey
	dhPeer            []byte
	sendCK            []byte
	ns, pn            uint32
	recvCK            []byte
	nr                uint32
	kex               kexHeader
	skipped           []skippedKey
	old               []oldChain
	recvLost          bool
}

type oldChain struct {
	dh   []byte
	lost bool
}

type skippedKey struct {
	dh []byte
	n  uint32
	mk []byte
}

type Decrypted struct {
	KeyMaterial []byte
	NewSession  bool
	UsedPreKey  uint32
	Heartbeat   bool
}

type OwnKeys interface {
	SignedPreKey(id uint32) (*ecdh.PrivateKey, error)
	PreKey(id uint32) (*ecdh.PrivateKey, error)
}

func NewSession(own IdentityKey, peer Bundle) (*Session, error) {
	return newSession(own, peer, omemo2Wire, x3dhActive)
}

func newSession(own IdentityKey, peer Bundle, w *wire,
	x3dh func(IdentityKey, Bundle, BundlePreKey) (sk, ad []byte, h kexHeader, err error)) (*Session, error) {
	if len(peer.PreKeys) == 0 {
		return nil, ErrNoPreKey
	}
	i, err := rand.Int(rand.Reader, big.NewInt(int64(len(peer.PreKeys))))
	if err != nil {
		return nil, err
	}
	sk, ad, h, err := x3dh(own, peer, peer.PreKeys[i.Int64()])
	if err != nil {
		return nil, err
	}
	s := &Session{w: w, active: true, ad: ad, peerIK: slices.Clone(peer.IK), rk: sk, dhPeer: slices.Clone(peer.SPK), kex: h}
	if err := s.newSendChain(); err != nil {
		return nil, err
	}
	return s, nil
}

func DecryptKeyExchange(own IdentityKey, keys OwnKeys, old *Session, msg []byte) (*Session, Decrypted, error) {
	return decryptKeyExchange(own, keys, old, msg, omemo2Wire, x3dhPassive)
}

func decryptKeyExchange(own IdentityKey, keys OwnKeys, old *Session, msg []byte, w *wire,
	x3dh func(IdentityKey, *ecdh.PrivateKey, *ecdh.PrivateKey, kexHeader) (sk, ad []byte, err error)) (*Session, Decrypted, error) {
	h, inner, err := w.parseKex(msg)
	if err != nil {
		return old, Decrypted{}, err
	}

	if old != nil && old.BuiltBy(msg) {
		d, err := old.Decrypt(inner)
		return old, d, err
	}
	spk, err := keys.SignedPreKey(h.SPKID)
	if err != nil {
		return old, Decrypted{}, err
	}
	pk, err := keys.PreKey(h.PKID)
	if err != nil {
		return old, Decrypted{}, err
	}
	sk, ad, err := x3dh(own, spk, pk, h)
	if err != nil {
		return old, Decrypted{}, err
	}

	s := &Session{w: w, confirmed: true, ad: ad, peerIK: h.IK, rk: sk, dhPriv: spk, kex: h}
	c, d, err := s.decrypt(inner)
	if err != nil {
		return old, Decrypted{}, err
	}
	d.NewSession, d.UsedPreKey = true, h.PKID
	return c, d, nil
}

func (s *Session) Encrypt(keyMaterial []byte) (msg []byte, kex bool, err error) {
	if !s.w.keyMat(keyMaterial) {
		return nil, false, ErrBadKey
	}
	mk, next := kdfCK(s.sendCK)
	h := header{N: s.ns, PN: s.pn, DHPub: s.dhPriv.PublicKey().Bytes()}
	msg, err = s.w.seal(mk, s.ad, keyMaterial, h)
	if err != nil {
		return nil, false, err
	}
	if !s.confirmed {
		if msg, err = s.w.kex(s.kex, msg); err != nil {
			return nil, false, err
		}
	}
	s.sendCK, s.ns = next, s.ns+1
	return msg, !s.confirmed, nil
}

func (s *Session) Decrypt(msg []byte) (Decrypted, error) {
	c, d, err := s.decrypt(msg)
	if err != nil {
		return Decrypted{}, err
	}
	*s = *c
	return d, nil
}

func (s *Session) Confirmed() bool { return s.confirmed }

func (s *Session) PeerIdentity() []byte { return slices.Clone(s.peerIK) }

func (s *Session) BuiltBy(msg []byte) bool {
	h, _, err := s.w.parseKex(msg)
	return err == nil && !s.active && s.kex.PKID == h.PKID && s.kex.SPKID == h.SPKID &&
		bytes.Equal(s.kex.IK, h.IK) && bytes.Equal(s.kex.EK, h.EK)
}

func (s Session) String() string {
	return fmt.Sprintf("Session{active:%v confirmed:%v keys:redacted}", s.active, s.confirmed)
}

func (s Session) LogValue() slog.Value { return slog.StringValue(s.String()) }

func (s Session) GoString() string { return s.String() }

func (s *Session) decrypt(msg []byte) (*Session, Decrypted, error) {
	h, err := s.w.header(msg)
	if err != nil {
		return nil, Decrypted{}, err
	}
	c := *s
	c.confirmed = true

	if i := slices.IndexFunc(s.skipped, func(k skippedKey) bool { return k.n == h.N && bytes.Equal(k.dh, h.DHPub) }); i >= 0 {
		km, err := c.open(s.skipped[i].mk, msg, h)
		if err != nil {
			return nil, Decrypted{}, err
		}
		c.skipped = slices.Delete(slices.Clone(s.skipped), i, i+1)
		return &c, Decrypted{KeyMaterial: km}, nil
	}

	var skipped []skippedKey
	if !bytes.Equal(h.DHPub, c.dhPeer) {

		if i := slices.IndexFunc(s.old, func(o oldChain) bool { return bytes.Equal(o.dh, h.DHPub) }); i >= 0 {
			if s.old[i].lost {
				return nil, Decrypted{}, ErrTooManySkipped
			}
			return nil, Decrypted{}, ErrDuplicate
		}
		if c.recvCK != nil {

			tooMany := h.PN > c.nr && h.PN-c.nr > maxSkip
			if h.PN > c.nr && !tooMany {
				skipped = c.skip(skipped, h.PN)
			}
			c.old = append(slices.Clone(s.old), oldChain{dh: c.dhPeer, lost: c.recvLost || tooMany})
			if n := len(c.old) - maxOldChains; n > 0 {
				c.old = c.old[n:]
			}
		}
		c.recvLost = false
		c.dhPeer = h.DHPub
		rk, ck, err := c.rootStep(c.dhPriv)
		if err != nil {
			return nil, Decrypted{}, err
		}
		c.rk, c.recvCK, c.nr = rk, ck, 0
		if err := c.newSendChain(); err != nil {
			return nil, Decrypted{}, err
		}
	}
	if c.recvCK == nil {

		return nil, Decrypted{}, ErrAuth
	}
	if h.N < c.nr {
		if c.recvLost {
			return nil, Decrypted{}, ErrTooManySkipped
		}
		return nil, Decrypted{}, ErrDuplicate
	}
	if h.N-c.nr > maxSkip {
		return nil, Decrypted{}, ErrTooManySkipped
	}
	nrBefore := c.nr
	skipped = c.skip(skipped, h.N)
	mk, next := kdfCK(c.recvCK)
	km, err := c.open(mk, msg, h)
	if err != nil {
		return nil, Decrypted{}, err
	}
	c.recvCK, c.nr = next, c.nr+1
	c.skipped = append(slices.Clone(s.skipped), skipped...)
	if n := len(c.skipped) - maxStored; n > 0 {
		c.dropped(c.skipped[:n])
		c.skipped = c.skipped[n:]
	}

	return &c, Decrypted{KeyMaterial: km, Heartbeat: nrBefore <= staleChain && c.nr > staleChain}, nil
}

func (s *Session) dropped(keys []skippedKey) {
	s.old = slices.Clone(s.old)
	for _, k := range keys {
		if bytes.Equal(k.dh, s.dhPeer) {
			s.recvLost = true
		} else if i := slices.IndexFunc(s.old, func(o oldChain) bool { return bytes.Equal(o.dh, k.dh) }); i >= 0 {
			s.old[i].lost = true
		}
	}
}

func (s *Session) skip(skipped []skippedKey, n uint32) []skippedKey {
	for ; s.nr < n; s.nr++ {
		var mk []byte
		mk, s.recvCK = kdfCK(s.recvCK)
		skipped = append(skipped, skippedKey{dh: s.dhPeer, n: s.nr, mk: mk})
	}
	return skipped
}

func (s *Session) open(mk, msg []byte, h header) ([]byte, error) {
	km, err := s.w.open(mk, s.ad, msg, h)
	if err != nil {
		return nil, err
	}
	if !s.w.keyMat(km) {
		return nil, ErrMalformed
	}
	return km, nil
}

func (s *Session) newSendChain() error {
	priv, err := newRatchetKey()
	if err != nil {
		return err
	}
	rk, ck, err := s.rootStep(priv)
	if err != nil {
		return err
	}
	s.dhPriv, s.rk, s.sendCK, s.pn, s.ns = priv, rk, ck, s.ns, 0
	return nil
}

func (s *Session) rootStep(priv *ecdh.PrivateKey) (rk, ck []byte, err error) {
	pub, err := ecdh.X25519().NewPublicKey(s.dhPeer)
	if err != nil {
		return nil, nil, ErrBadKey
	}
	dh, err := priv.ECDH(pub)
	if err != nil {
		return nil, nil, ErrBadKey
	}
	return kdfRK(s.rk, dh, s.w.rootInfo)
}

func (s *Session) MarshalBinary() ([]byte, error) {
	b := appendBool(nil, s.active)
	b = appendBool(b, s.confirmed)
	for _, f := range [][]byte{s.ad, s.peerIK, s.rk, s.dhPriv.Bytes(), s.dhPeer, s.sendCK} {
		b = appendLV(b, f)
	}
	b = binary.AppendUvarint(b, uint64(s.ns))
	b = binary.AppendUvarint(b, uint64(s.pn))
	b = appendLV(b, s.recvCK)
	b = binary.AppendUvarint(b, uint64(s.nr))
	b = binary.AppendUvarint(b, uint64(s.kex.PKID))
	b = binary.AppendUvarint(b, uint64(s.kex.SPKID))
	b = appendLV(b, s.kex.IK)
	b = appendLV(b, s.kex.EK)
	b = binary.AppendUvarint(b, uint64(len(s.skipped)))
	for _, k := range s.skipped {
		b = appendLV(b, k.dh)
		b = binary.AppendUvarint(b, uint64(k.n))
		b = appendLV(b, k.mk)
	}
	b = binary.AppendUvarint(b, uint64(len(s.old)))
	for _, o := range s.old {
		b = appendLV(b, o.dh)
		b = appendBool(b, o.lost)
	}
	return appendBool(b, s.recvLost), nil
}

func (s *Session) UnmarshalBinary(b []byte) error { return s.unmarshal(b, omemo2Wire, 64) }

func (s *Session) unmarshal(b []byte, w *wire, adLen uint64) error {
	r := &stateReader{b: b}
	u := Session{w: w}
	u.active, u.confirmed = r.bool(), r.bool()
	u.ad, u.peerIK, u.rk = r.bytes(adLen), r.bytes(32), r.bytes(32)
	if priv := r.bytes(32); r.err == nil {
		u.dhPriv, r.err = ecdh.X25519().NewPrivateKey(priv)
	}
	u.dhPeer, u.sendCK = r.bytes(32), r.bytes(32)
	u.ns, u.pn = r.uint32(), r.uint32()
	if u.recvCK = r.bytes(0, 32); len(u.recvCK) == 0 {
		u.recvCK = nil
	}
	u.nr = r.uint32()
	u.kex.PKID, u.kex.SPKID = r.uint32(), r.uint32()
	u.kex.IK, u.kex.EK = r.bytes(32), r.bytes(32)
	n := r.uvarint()
	if n > maxStored {
		r.err = ErrMalformed
	}
	for range n {
		if r.err != nil {
			break
		}
		u.skipped = append(u.skipped, skippedKey{dh: r.bytes(32), n: r.uint32(), mk: r.bytes(32)})
	}
	if n = r.uvarint(); n > maxOldChains {
		r.err = ErrMalformed
	}
	for range n {
		if r.err != nil {
			break
		}
		u.old = append(u.old, oldChain{dh: r.bytes(32), lost: r.bool()})
	}
	u.recvLost = r.bool()
	if r.err != nil || len(r.b) != 0 {
		return ErrMalformed
	}
	*s = u
	return nil
}

func appendBool(b []byte, v bool) []byte {
	if v {
		return append(b, 1)
	}
	return append(b, 0)
}

func appendLV(b, v []byte) []byte {
	return append(binary.AppendUvarint(b, uint64(len(v))), v...)
}

type stateReader struct {
	b   []byte
	err error
}

func (r *stateReader) uvarint() uint64 {
	if r.err != nil {
		return 0
	}
	v, n := binary.Uvarint(r.b)
	if n <= 0 {
		r.err = ErrMalformed
		return 0
	}
	r.b = r.b[n:]
	return v
}

func (r *stateReader) uint32() uint32 {
	v := r.uvarint()
	if v > math.MaxUint32 {
		r.err = ErrMalformed
	}
	return uint32(v)
}

func (r *stateReader) bool() bool {
	v := r.uvarint()
	if v > 1 {
		r.err = ErrMalformed
	}
	return v == 1
}

func (r *stateReader) bytes(sizes ...uint64) []byte {
	n := r.uvarint()
	if r.err != nil {
		return nil
	}
	if !slices.Contains(sizes, n) || n > uint64(len(r.b)) {
		r.err = ErrMalformed
		return nil
	}
	v := slices.Clone(r.b[:n])
	r.b = r.b[n:]
	return v
}
