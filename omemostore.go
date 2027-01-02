// SPDX-License-Identifier: AGPL-3.0-only

package bisat

import (
	"bytes"
	"cmp"
	"crypto/ecdh"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/confund0/siproxygo-lib/internal/omemo"
)

const (
	omemoNS             = "omemo"
	omemoOwnKey         = "own"
	omemoIDsPrefix      = "ids/"
	omemoSPKPrefix      = "spk/"
	omemoPKPrefix       = "pk/"
	omemoHiddenPKPrefix = "pkh/"
	omemoSessPrefix     = "sess/"
	omemoDevPrefix      = "dev/"
	omemoTrustPrefix    = "trust/"
	omemoSeenPrefix     = "seen/"
	omemoPendPrefix     = "pend/"

	omemoNewPreKeys      = 100
	omemoMaxID           = 1<<31 - 1
	omemoMaxDevices      = 200
	omemoMaxInactive     = 200
	omemoMaxUnlisted     = 16
	omemoMaxPrevSessions = 40
	omemoPendMaxAge      = 30 * 24 * time.Hour

	omemoSPKPeriod = 7 * 24 * time.Hour
	omemoKeyCheck  = 24 * time.Hour
)

var (
	errOMEMORecord        = errors.New("bisat: omemo record does not parse")
	errOMEMOUnknownDevice = errors.New("bisat: omemo device has no identity key")
	errOMEMOIDsUsedUp     = errors.New("bisat: omemo PreKey ids used up")
)

type omemoStore struct {
	s   sealer
	log *slog.Logger
	lc  *sync.Map
}

type omemoOwn struct {
	DeviceID uint32
	IK       omemo.IdentityKey
}

type omemoDevice struct {
	ID       uint32
	IK       []byte
	Pin      []byte
	Label    string
	LabelSig []byte
	Versions []omemoEntry
}

var verifyLabel = omemo.VerifyLabel

func (d omemoDevice) label() string {
	if d.IK == nil || !verifyLabel(d.IK, d.Label, d.LabelSig) {
		return ""
	}
	return d.Label
}

type omemoLabelKey struct {
	bare string
	id   uint32
}

type omemoLabelEntry struct {
	label, sig, ik string
	ok             bool
}

func (s omemoStore) cachedLabel(bare string, d omemoDevice) string {
	if d.Label == "" || len(d.IK) == 0 {
		return ""
	}
	if s.lc == nil {
		return d.label()
	}
	k := omemoLabelKey{bare: bare, id: d.ID}
	sig, ik := string(d.LabelSig), string(d.IK)
	if v, ok := s.lc.Load(k); ok {
		if e := v.(omemoLabelEntry); e.label == d.Label && e.sig == sig && e.ik == ik {
			if e.ok {
				return d.Label
			}
			return ""
		}
	}
	lbl := d.label()
	s.lc.Store(k, omemoLabelEntry{label: d.Label, sig: sig, ik: ik, ok: lbl != ""})
	return lbl
}

type omemoEntry struct {
	V       Version
	Active  bool
	Learned bool
}

type omemoTrust uint8

const (
	trustUndecided omemoTrust = iota
	trustTrusted
	trustUntrusted
	trustVerified
	trustHeld
)

func (t omemoTrust) public() Trust {
	if t == trustHeld {
		return TrustUndecided
	}
	return Trust(t)
}

func recordErr() error { return fmt.Errorf("bisat: store omemo: %w", errOMEMORecord) }

func (s omemoStore) get(key []byte) ([]byte, error) { return s.s.get([]byte(omemoNS), key) }

func omemoPut(key, value []byte) Op { return Op{NS: []byte(omemoNS), Key: key, Value: value} }

func verKey(prefix string, v Version) []byte { return append([]byte(prefix), byte(v)) }

func verIDKey(prefix string, v Version, id uint32) []byte {
	return binary.BigEndian.AppendUint32(verKey(prefix, v), id)
}

func (s omemoStore) sessKey(v Version, bare string, rid uint32) []byte {
	k := append([]byte(omemoSessPrefix), s.s.jidKey(bare)...)
	return append(binary.BigEndian.AppendUint32(k, rid), byte(v))
}

func (s omemoStore) prevSessKey(v Version, bare string, rid uint32) []byte {
	return append(s.sessKey(v, bare, rid), 'p')
}

func (s omemoStore) devKey(bare string) []byte {
	return append([]byte(omemoDevPrefix), s.s.jidKey(bare)...)
}

func (s omemoStore) seenKey(bare string) []byte {
	return append([]byte(omemoSeenPrefix), s.s.jidKey(bare)...)
}

func (s omemoStore) pendPrefix(room string) []byte {
	if room == "" {
		return []byte(omemoPendPrefix + "a")
	}
	return append([]byte(omemoPendPrefix+"r"), s.s.jidKey(room)...)
}

func (s omemoStore) pendKey(sender, room string, v Version, sid uint32, keyData []byte) []byte {
	h := sha256.New()
	h.Write(s.s.jidKey(sender))
	h.Write([]byte{byte(v)})
	h.Write(binary.BigEndian.AppendUint32(nil, sid))
	h.Write(keyData)
	return h.Sum(s.pendPrefix(room))
}

func (s omemoStore) logJK(bare string) string { return hex.EncodeToString(s.s.jidKey(bare)) }

func (s omemoStore) trustPrefix(bare string) []byte {
	return append([]byte(omemoTrustPrefix), s.s.jidKey(bare)...)
}

func (s omemoStore) signedPreKey(v Version, id uint32) (omemo.SignedPreKey, error) {
	b, err := s.get(verIDKey(omemoSPKPrefix, v, id))
	if errors.Is(err, ErrNotFound) {
		return omemo.SignedPreKey{}, fmt.Errorf("bisat: store omemo: %w", omemo.ErrUnknownKey)
	}
	if err != nil {
		return omemo.SignedPreKey{}, err
	}
	if len(b) != 32+64+8 {
		return omemo.SignedPreKey{}, recordErr()
	}
	priv, err := ecdh.X25519().NewPrivateKey(b[:32])
	if err != nil {
		return omemo.SignedPreKey{}, recordErr()
	}
	created := time.UnixMilli(int64(binary.BigEndian.Uint64(b[96:])))
	return omemo.SignedPreKey{ID: id, Priv: priv, Sig: slices.Clone(b[32:96]), Created: created}, nil
}

func (s omemoStore) preKey(v Version, id uint32) (omemo.PreKey, error) {
	b, err := s.get(verIDKey(omemoPKPrefix, v, id))
	if errors.Is(err, ErrNotFound) {
		b, err = s.get(verIDKey(omemoHiddenPKPrefix, v, id))
	}
	if errors.Is(err, ErrNotFound) {
		return omemo.PreKey{}, fmt.Errorf("bisat: store omemo: %w", omemo.ErrUnknownKey)
	}
	if err != nil {
		return omemo.PreKey{}, err
	}
	priv, err := ecdh.X25519().NewPrivateKey(b)
	if err != nil {
		return omemo.PreKey{}, recordErr()
	}
	return omemo.PreKey{ID: id, Priv: priv}, nil
}

type omemoOwnKeys struct {
	s omemoStore
	v Version
}

func (k omemoOwnKeys) SignedPreKey(id uint32) (*ecdh.PrivateKey, error) {
	spk, err := k.s.signedPreKey(k.v, id)
	return spk.Priv, err
}

func (k omemoOwnKeys) PreKey(id uint32) (*ecdh.PrivateKey, error) {
	pk, err := k.s.preKey(k.v, id)
	return pk.Priv, err
}

func (s omemoStore) ownKeys(v Version) omemo.OwnKeys { return omemoOwnKeys{s, v} }

func (s omemoStore) session(v Version, bare string, rid uint32) ([]byte, error) {
	return s.get(s.sessKey(v, bare, rid))
}

func (s omemoStore) prevSessions(v Version, bare string, rid uint32) ([][]byte, error) {
	b, err := s.get(s.prevSessKey(v, bare, rid))
	if errors.Is(err, ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	r := recordReader{b: b}
	var prev [][]byte
	for n := r.uvarint(); n > 0 && !r.bad; n-- {
		prev = append(prev, r.bytes())
	}
	if r.bad || len(r.b) != 0 {
		return nil, recordErr()
	}
	return prev, nil
}

func (s omemoStore) prevSessionsOp(v Version, bare string, rid uint32, prev [][]byte) Op {
	if len(prev) > omemoMaxPrevSessions {
		prev = prev[:omemoMaxPrevSessions]
	}
	b := binary.AppendUvarint(nil, uint64(len(prev)))
	for _, p := range prev {
		b = binary.AppendUvarint(b, uint64(len(p)))
		b = append(b, p...)
	}
	return omemoPut(s.prevSessKey(v, bare, rid), b)
}

func (s omemoStore) putSession(v Version, bare string, rid uint32, b []byte, prev [][]byte, usedPreKey uint32, hide []byte, pend *Op) error {
	ops := []Op{omemoPut(s.sessKey(v, bare, rid), b)}
	if prev != nil {
		ops = append(ops, s.prevSessionsOp(v, bare, rid, prev))
	}
	if pend != nil {
		ops = append(ops, *pend)
	}
	if usedPreKey != 0 {
		hk := verIDKey(omemoHiddenPKPrefix, v, usedPreKey)
		hop := Op{NS: []byte(omemoNS), Key: hk, Delete: true}
		if hide != nil {
			hop = omemoPut(hk, hide)
		}
		ops = append(ops, Op{NS: []byte(omemoNS), Key: verIDKey(omemoPKPrefix, v, usedPreKey), Delete: true}, hop)
	}
	if err := s.s.batch(ops); err != nil {
		return err
	}
	if usedPreKey != 0 {
		s.log.Debug("omemo prekey used", "event", "omemo_prekey_used", "version", v, "prekey_id", usedPreKey, "hidden", hide != nil)
	}
	return nil
}

func spkOp(v Version, spk omemo.SignedPreKey) Op {
	rec := slices.Concat(spk.Priv.Bytes(), spk.Sig, binary.BigEndian.AppendUint64(nil, uint64(spk.Created.UnixMilli())))
	return omemoPut(verIDKey(omemoSPKPrefix, v, spk.ID), rec)
}

func (s omemoStore) newPreKeyOps(v Version, first uint32, n int) ([]Op, error) {
	pks, err := omemo.NewPreKeys(first, n)
	if err != nil {
		return nil, err
	}
	ops := make([]Op, 0, n)
	for _, pk := range pks {
		ops = append(ops, omemoPut(verIDKey(omemoPKPrefix, v, pk.ID), pk.Priv.Bytes()))
	}
	return ops, nil
}

func idsOp(v Version, spkID, next uint32) Op {
	return omemoPut(verKey(omemoIDsPrefix, v), binary.BigEndian.AppendUint32(binary.BigEndian.AppendUint32(nil, spkID), next))
}

func (s omemoStore) maintainKeys(be omemoBackend, ik omemo.IdentityKey, now time.Time) error {
	v := be.version()
	ids, err := s.get(verKey(omemoIDsPrefix, v))
	if err != nil {
		return err
	}
	if len(ids) != 8 {
		return recordErr()
	}
	spkID, next := binary.BigEndian.Uint32(ids), binary.BigEndian.Uint32(ids[4:])
	cur, err := s.signedPreKey(v, spkID)
	if err != nil {
		return err
	}
	var ops []Op
	deleted := 0
	rotated := now.Sub(cur.Created) >= omemoSPKPeriod
	if rotated {
		from := verKey(omemoSPKPrefix, v)
		for kv, err := range s.s.scanRange([]byte(omemoNS), from, prefixEnd(from)) {
			if err != nil {
				return err
			}
			if !bytes.Equal(kv.Key, verIDKey(omemoSPKPrefix, v, spkID)) {
				ops = append(ops, Op{NS: []byte(omemoNS), Key: kv.Key, Delete: true})
				deleted++
			}
		}
		spkID = spkID%omemoMaxID + 1
		spk, err := be.newSignedPreKey(ik, spkID, now)
		if err != nil {
			return err
		}
		ops = append(ops, spkOp(v, spk))
	}

	have := 0
	from := verKey(omemoPKPrefix, v)
	for _, err := range s.s.scanRange([]byte(omemoNS), from, prefixEnd(from)) {
		if err != nil {
			return err
		}
		have++
	}
	added := max(omemoNewPreKeys-have, 0)
	if added > 0 {
		if uint64(next)+uint64(added)-1 > omemoMaxID {
			return errOMEMOIDsUsedUp
		}
		pks, err := s.newPreKeyOps(v, next, added)
		if err != nil {
			return err
		}
		ops = append(ops, pks...)
		next += uint32(added)
	}
	if len(ops) == 0 {
		return nil
	}
	if err := s.s.batch(append(ops, idsOp(v, spkID, next))); err != nil {
		return err
	}
	if rotated {
		s.log.Debug("omemo spk rotated", "event", "omemo_spk_rotated", "version", v, "spk_id", spkID, "deleted", deleted)
	}
	if added > 0 {
		s.log.Debug("omemo prekeys added", "event", "omemo_prekeys_added", "version", v, "n", added)
	}
	return nil
}

func (s omemoStore) identity(backends []omemoBackend, now time.Time) (omemoOwn, error) {
	var own omemoOwn
	var ops []Op
	b, err := s.get([]byte(omemoOwnKey))
	made := errors.Is(err, ErrNotFound)
	switch {
	case made:
		if own.DeviceID, err = omemo.NewDeviceID(); err != nil {
			return omemoOwn{}, err
		}
		if own.IK, err = omemo.NewIdentityKey(); err != nil {
			return omemoOwn{}, err
		}
		v := binary.BigEndian.AppendUint32(nil, own.DeviceID)
		ops = append(ops, omemoPut([]byte(omemoOwnKey), append(v, own.IK.Seed()...)))
	case err != nil:
		return omemoOwn{}, err
	case len(b) != 4+32:
		return omemoOwn{}, recordErr()
	default:
		own.DeviceID = binary.BigEndian.Uint32(b)
		if own.IK, err = omemo.IdentityKeyFromSeed(b[4:]); err != nil {
			return omemoOwn{}, recordErr()
		}
	}

	var added []Version
	for _, be := range backends {
		v := be.version()
		if _, err := s.get(verKey(omemoIDsPrefix, v)); err == nil {
			continue
		} else if !errors.Is(err, ErrNotFound) {
			return omemoOwn{}, err
		}
		spk, err := be.newSignedPreKey(own.IK, 1, now)
		if err != nil {
			return omemoOwn{}, err
		}
		pks, err := s.newPreKeyOps(v, 1, omemoNewPreKeys)
		if err != nil {
			return omemoOwn{}, err
		}
		ops = append(ops, spkOp(v, spk))
		ops = append(ops, pks...)
		ops = append(ops, idsOp(v, spk.ID, 1+omemoNewPreKeys))
		added = append(added, v)
	}
	if len(ops) == 0 {
		return own, nil
	}
	if err := s.s.batch(ops); err != nil {
		return omemoOwn{}, err
	}
	if made {
		s.log.Debug("omemo identity made", "event", "omemo_identity_new", "device_id", own.DeviceID)
	}
	for _, v := range added {
		s.log.Debug("omemo keys made", "event", "omemo_keys_new", "version", v, "spk_id", 1, "prekeys", omemoNewPreKeys)
	}
	return own, nil
}

func (s omemoStore) newDeviceID(own omemoOwn) (omemoOwn, error) {
	id, err := omemo.NewDeviceID()
	for err == nil && id == own.DeviceID {
		id, err = omemo.NewDeviceID()
	}
	if err != nil {
		return omemoOwn{}, err
	}
	v := binary.BigEndian.AppendUint32(nil, id)
	if err := s.s.batch([]Op{omemoPut([]byte(omemoOwnKey), append(v, own.IK.Seed()...))}); err != nil {
		return omemoOwn{}, err
	}
	s.log.Debug("omemo device id changed", "event", "omemo_device_id_clash", "old_id", own.DeviceID, "new_id", id)
	own.DeviceID = id
	return own, nil
}

func (s omemoStore) devices(bare string) ([]omemoDevice, error) {
	b, err := s.get(s.devKey(bare))
	if errors.Is(err, ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	r := recordReader{b: b}
	n := r.uvarint()
	var devs []omemoDevice
	for i := uint64(0); i < n && !r.bad; i++ {
		d := omemoDevice{ID: r.u32()}
		if ik := r.bytes(); len(ik) == 32 {
			d.IK = ik
		} else if len(ik) != 0 {
			r.bad = true
		}
		f := r.bytes()
		switch {
		case len(f) == 0:

		case len(f) <= 64:
			r.bad = true
		default:
			d.Label, d.LabelSig = string(f[:len(f)-64]), f[len(f)-64:]
		}
		for range r.uvarint() {
			if r.bad {
				break
			}
			e := omemoEntry{V: Version(r.u8())}
			f := r.u8()
			if e.V == 0 || f > 3 || len(d.Versions) > 0 && d.Versions[len(d.Versions)-1].V >= e.V {
				r.bad = true
			}
			e.Active, e.Learned = f&1 != 0, f&2 != 0
			d.Versions = append(d.Versions, e)
		}
		if len(devs) > 0 && devs[len(devs)-1].ID >= d.ID {
			r.bad = true
		}
		devs = append(devs, d)
	}
	if r.bad {
		return nil, recordErr()
	}

	if len(r.b) != 0 {
		p := r.uvarint()
		if p == 0 {
			r.bad = true
		}
		last := int64(-1)
		for ; p > 0 && !r.bad; p-- {
			rid := r.u32()
			pin := r.take(32)
			i, found := findDevice(devs, rid)
			if !found || devs[i].IK != nil || int64(rid) <= last {
				r.bad = true
				break
			}
			devs[i].Pin = slices.Clone(pin)
			last = int64(rid)
		}
	}
	if r.bad || len(r.b) != 0 {
		return nil, recordErr()
	}
	return devs, nil
}

func (s omemoStore) devicesOp(bare string, devs []omemoDevice) Op {
	b := binary.AppendUvarint(nil, uint64(len(devs)))
	for _, d := range devs {
		b = binary.BigEndian.AppendUint32(b, d.ID)
		b = binary.AppendUvarint(b, uint64(len(d.IK)))
		b = append(b, d.IK...)
		if d.Label == "" || len(d.LabelSig) != 64 {
			b = binary.AppendUvarint(b, 0)
		} else {
			b = binary.AppendUvarint(b, uint64(len(d.Label)+64))
			b = append(b, d.Label...)
			b = append(b, d.LabelSig...)
		}
		b = binary.AppendUvarint(b, uint64(len(d.Versions)))
		for _, e := range d.Versions {
			var f byte
			if e.Active {
				f |= 1
			}
			if e.Learned {
				f |= 2
			}
			b = append(b, byte(e.V), f)
		}
	}
	var pinned []omemoDevice
	for _, d := range devs {
		if d.Pin != nil {
			pinned = append(pinned, d)
		}
	}
	if len(pinned) > 0 {
		b = binary.AppendUvarint(b, uint64(len(pinned)))
		for _, d := range pinned {
			b = binary.BigEndian.AppendUint32(b, d.ID)
			b = append(b, d.Pin...)
		}
	}
	return omemoPut(s.devKey(bare), b)
}

func (s omemoStore) seen(bare string) (map[uint32]time.Time, error) {
	b, err := s.get(s.seenKey(bare))
	if errors.Is(err, ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	r := recordReader{b: b}
	n := r.uvarint()

	out := make(map[uint32]time.Time)
	last := int64(-1)
	for i := uint64(0); i < n && !r.bad; i++ {
		rid := r.u32()
		ms := r.u64()
		if ms == 0 || int64(rid) <= last {
			r.bad = true
			break
		}
		out[rid] = time.UnixMilli(int64(ms))
		last = int64(rid)
	}
	if r.bad || len(r.b) != 0 {
		return nil, recordErr()
	}
	return out, nil
}

func (s omemoStore) seenOp(bare string, seen map[uint32]time.Time) Op {
	ids := make([]uint32, 0, len(seen))
	for id, t := range seen {
		if !t.IsZero() {
			ids = append(ids, id)
		}
	}
	slices.Sort(ids)
	b := binary.AppendUvarint(nil, uint64(len(ids)))
	for _, id := range ids {
		b = binary.BigEndian.AppendUint32(b, id)
		b = binary.BigEndian.AppendUint64(b, uint64(seen[id].UnixMilli()))
	}
	return omemoPut(s.seenKey(bare), b)
}

type omemoPending struct {
	Written      time.Time
	ID, OriginID string
	Device       uint32
	Version      Version
	IK           []byte
	Children     []byte
}

func (s omemoStore) pendingOp(key []byte, p omemoPending) Op {
	b := binary.BigEndian.AppendUint64(nil, uint64(p.Written.UnixMilli()))
	b = binary.AppendUvarint(b, uint64(len(p.ID)))
	b = append(b, p.ID...)
	b = binary.AppendUvarint(b, uint64(len(p.OriginID)))
	b = append(b, p.OriginID...)
	b = binary.BigEndian.AppendUint32(b, p.Device)
	b = append(b, byte(p.Version))
	b = binary.AppendUvarint(b, uint64(len(p.IK)))
	b = append(b, p.IK...)
	b = binary.AppendUvarint(b, uint64(len(p.Children)))
	b = append(b, p.Children...)
	return omemoPut(key, b)
}

func (s omemoStore) pending(key []byte) (omemoPending, error) {
	b, err := s.get(key)
	if err != nil {
		return omemoPending{}, err
	}
	return decodePending(b)
}

func decodePending(b []byte) (omemoPending, error) {
	r := recordReader{b: b}
	ms := r.u64()
	id := string(r.bytes())
	originID := string(r.bytes())
	device := r.u32()
	ver := Version(r.u8())
	ik := r.bytes()
	children := r.bytes()
	if r.bad || len(r.b) != 0 || ms == 0 || (ver != VersionAxolotl && ver != VersionOMEMO2) || len(ik) != 32 {
		return omemoPending{}, recordErr()
	}
	return omemoPending{
		Written: time.UnixMilli(int64(ms)), ID: id, OriginID: originID,
		Device: device, Version: ver, IK: ik, Children: children,
	}, nil
}

func (s omemoStore) deletePending(key []byte) error {
	return s.s.batch([]Op{{NS: []byte(omemoNS), Key: key, Delete: true}})
}

func (s omemoStore) sweepPending(prefix []byte, before time.Time) (int, error) {
	var ops []Op
	for kv, err := range s.s.scanRange([]byte(omemoNS), prefix, prefixEnd(prefix)) {
		if err != nil {
			return 0, err
		}
		if p, perr := decodePending(kv.Value); perr != nil || p.Written.Before(before) {
			ops = append(ops, Op{NS: []byte(omemoNS), Key: kv.Key, Delete: true})
		}
	}
	if len(ops) == 0 {
		return 0, nil
	}
	if err := s.s.batch(ops); err != nil {
		return 0, err
	}
	return len(ops), nil
}

type recordReader struct {
	b   []byte
	bad bool
}

func (r *recordReader) take(n uint64) []byte {
	if r.bad || uint64(len(r.b)) < n {
		r.bad = true
		return nil
	}
	p := r.b[:n:n]
	r.b = r.b[n:]
	return p
}

func (r *recordReader) u8() byte {
	if p := r.take(1); p != nil {
		return p[0]
	}
	return 0
}

func (r *recordReader) u32() uint32 {
	if p := r.take(4); p != nil {
		return binary.BigEndian.Uint32(p)
	}
	return 0
}

func (r *recordReader) u64() uint64 {
	if p := r.take(8); p != nil {
		return binary.BigEndian.Uint64(p)
	}
	return 0
}

func (r *recordReader) uvarint() uint64 {
	if r.bad {
		return 0
	}
	v, n := binary.Uvarint(r.b)
	if n <= 0 {
		r.bad = true
		return 0
	}
	r.b = r.b[n:]
	return v
}

func (r *recordReader) bytes() []byte {
	p := r.take(r.uvarint())
	if len(p) == 0 {
		return nil
	}
	return slices.Clone(p)
}

func findDevice(devs []omemoDevice, id uint32) (int, bool) {
	return slices.BinarySearchFunc(devs, id, func(d omemoDevice, id uint32) int { return cmp.Compare(d.ID, id) })
}

func listedLabel(d omemo.ListedDevice) (label string, sig []byte, reason string) {
	if d.Label == "" {
		return "", nil, ""
	}
	if !utf8.ValidString(d.Label) {
		return "", nil, "text"
	}
	n := 0
	for _, r := range d.Label {
		if unicode.IsControl(r) {
			return "", nil, "text"
		}
		n++
	}
	if n > omemoMaxLabel {
		return "", nil, "length"
	}
	sig = omemo.LabelSig(d.LabelSig)
	if sig == nil {
		return "", nil, "labelsig"
	}
	return d.Label, sig, ""
}

func (s omemoStore) applyDeviceList(bare string, v Version, l []omemo.ListedDevice, own uint32) (added []uint32, changed bool, err error) {
	devs, err := s.devices(bare)
	if err != nil {
		return nil, false, err
	}
	listed := map[uint32]bool{}
	entries := map[uint32]omemo.ListedDevice{}
	var nRange, nRepeat, nCapped int
	kept := 0
	for _, d := range l {
		switch {
		case d.ID == 0 || d.ID > omemoMaxID:
			nRange++
			continue
		case listed[d.ID]:
			nRepeat++
			continue
		case d.ID != own && kept >= omemoMaxDevices:
			nCapped++
			continue
		}
		listed[d.ID] = true
		if d.ID != own {
			kept++
		}
		if v == omemoV2 {
			entries[d.ID] = d
		}
	}
	if nRange > 0 || nRepeat > 0 || nCapped > 0 {
		s.log.Debug("omemo device ids dropped", "event", "omemo_device_ids_dropped", "jk", s.logJK(bare), "version", v, "range", nRange, "repeat", nRepeat, "capped", nCapped)
	}

	write := false
	applyLabel := func(d *omemoDevice) {
		e, ok := entries[d.ID]
		if !ok {
			return
		}
		label, sig, reason := listedLabel(e)
		if reason != "" {
			s.log.Debug("omemo label dropped", "event", "omemo_label_dropped", "jk", s.logJK(bare), "version", v, "device_id", d.ID, "reason", reason)
		}
		if d.Label == label && bytes.Equal(d.LabelSig, sig) {
			return
		}
		before := s.cachedLabel(bare, *d)
		d.Label, d.LabelSig = label, sig
		write = true
		if s.cachedLabel(bare, *d) != before {
			changed = true
		}
	}

	for i := range devs {
		d := &devs[i]
		j, found := slices.BinarySearchFunc(d.Versions, v, func(e omemoEntry, v Version) int { return int(e.V) - int(v) })
		switch {
		case listed[d.ID] && !found:
			d.Versions = slices.Insert(d.Versions, j, omemoEntry{V: v, Active: true})
			added = append(added, d.ID)
			changed = true
		case listed[d.ID] && !d.Versions[j].Active:
			d.Versions[j].Active = true
			changed = true
			s.log.Debug("omemo device active", "event", "omemo_device_active", "jk", s.logJK(bare), "version", v, "device_id", d.ID)
		case !listed[d.ID] && found && d.Versions[j].Active:
			d.Versions[j].Active = false
			changed = true
			s.log.Debug("omemo device inactive", "event", "omemo_device_inactive", "jk", s.logJK(bare), "version", v, "device_id", d.ID)
		}
		if listed[d.ID] {
			applyLabel(d)
		}
		delete(listed, d.ID)
	}
	for id := range listed {
		i, _ := findDevice(devs, id)
		nd := omemoDevice{ID: id, Versions: []omemoEntry{{V: v, Active: true}}}
		applyLabel(&nd)
		devs = slices.Insert(devs, i, nd)
		added = append(added, id)
		changed = true
	}
	devs, pruneOps, pruned := s.pruneInactive(bare, v, devs, own)
	if pruned > 0 {
		changed = true
	}
	slices.Sort(added)
	for _, id := range added {
		s.log.Debug("omemo device new", "event", "omemo_device_new", "jk", s.logJK(bare), "version", v, "device_id", id)
	}
	if !changed && !write {
		return nil, false, nil
	}
	if err := s.s.batch(append([]Op{s.devicesOp(bare, devs)}, pruneOps...)); err != nil {
		return nil, false, err
	}
	return added, changed, nil
}

func (s omemoStore) pruneInactive(bare string, v Version, devs []omemoDevice, own uint32) (out []omemoDevice, ops []Op, pruned int) {
	var candidates []uint32
	hasIK := map[uint32]bool{}
	for _, d := range devs {
		j, found := slices.BinarySearchFunc(d.Versions, v, func(e omemoEntry, v Version) int { return int(e.V) - int(v) })
		if !found || d.Versions[j].Active || d.Pin != nil || (own != 0 && d.ID == own) {
			continue
		}
		candidates = append(candidates, d.ID)
		hasIK[d.ID] = d.IK != nil
	}
	if len(candidates) <= omemoMaxInactive {
		return devs, nil, 0
	}
	s.oldestFirst(bare, candidates, hasIK)
	drop := candidates[:len(candidates)-omemoMaxInactive]
	out = devs
	removed := 0
	for _, id := range drop {
		i, found := findDevice(out, id)
		if !found {
			continue
		}
		if j, found := slices.BinarySearchFunc(out[i].Versions, v, func(e omemoEntry, v Version) int { return int(e.V) - int(v) }); found {
			out[i].Versions = slices.Delete(out[i].Versions, j, j+1)
		}
		ops = append(ops,
			Op{NS: []byte(omemoNS), Key: s.sessKey(v, bare, id), Delete: true},
			Op{NS: []byte(omemoNS), Key: s.prevSessKey(v, bare, id), Delete: true})
		if len(out[i].Versions) == 0 {
			out = slices.Delete(out, i, i+1)
			if s.lc != nil {
				s.lc.Delete(omemoLabelKey{bare: bare, id: id})
			}
			removed++
		}
	}
	pruned = len(drop)
	s.log.Debug("omemo inactive devices pruned", "event", "omemo_devices_pruned", "jk", s.logJK(bare), "version", v, "pruned", pruned, "removed", removed)
	return out, ops, pruned
}

func (s omemoStore) oldestFirst(bare string, ids []uint32, hasIK map[uint32]bool) {
	seen, err := s.seen(bare)
	if err != nil {
		s.log.Debug("omemo seen record not read", "event", "omemo_prune_seen_failed", "jk", s.logJK(bare), "err", err)
		seen = nil
	}
	slices.SortFunc(ids, func(a, b uint32) int {
		ta, okA := seen[a]
		tb, okB := seen[b]
		if okA != okB {
			if !okA {
				return -1
			}
			return 1
		}
		if okA {
			if c := ta.Compare(tb); c != 0 {
				return c
			}
		}
		if hasIK[a] != hasIK[b] {
			if !hasIK[a] {
				return -1
			}
			return 1
		}
		return cmp.Compare(a, b)
	})
}

func (s omemoStore) deviceSessOps(bare string, rid uint32) ([]Op, error) {
	var ops []Op
	sess := binary.BigEndian.AppendUint32(append([]byte(omemoSessPrefix), s.s.jidKey(bare)...), rid)
	for kv, err := range s.s.scanRange([]byte(omemoNS), sess, prefixEnd(sess)) {
		if err != nil {
			return nil, err
		}
		ops = append(ops, Op{NS: []byte(omemoNS), Key: kv.Key, Delete: true})
	}
	return ops, nil
}

func (s omemoStore) setIK(bare string, rid uint32, curveIK []byte) (changed, pinMismatch bool, err error) {
	if len(curveIK) != 32 {
		return false, false, fmt.Errorf("bisat: omemo: %w", omemo.ErrBadKey)
	}
	if rid == 0 || rid > omemoMaxID {
		s.log.Debug("omemo device id dropped", "event", "omemo_device_id_dropped", "jk", s.logJK(bare), "device_id", rid, "reason", "range")
		return false, false, fmt.Errorf("bisat: omemo device id %d out of range", rid)
	}
	devs, err := s.devices(bare)
	if err != nil {
		return false, false, err
	}
	i, found := findDevice(devs, rid)
	var dropOps []Op
	if !found {

		var unlisted []uint32
		hasIK := map[uint32]bool{}
		for _, d := range devs {
			if len(d.Versions) == 0 && d.Pin == nil {
				unlisted = append(unlisted, d.ID)
				hasIK[d.ID] = d.IK != nil
			}
		}
		if n := len(unlisted); n >= omemoMaxUnlisted {
			s.oldestFirst(bare, unlisted, hasIK)
			drop := unlisted[:n-omemoMaxUnlisted+1]
			for _, id := range drop {
				di, ok := findDevice(devs, id)
				if !ok {
					continue
				}
				devs = slices.Delete(devs, di, di+1)
				sops, err := s.deviceSessOps(bare, id)
				if err != nil {
					return false, false, err
				}
				dropOps = append(dropOps, sops...)
				if s.lc != nil {
					s.lc.Delete(omemoLabelKey{bare: bare, id: id})
				}
			}
			s.log.Debug("omemo unlisted devices pruned", "event", "omemo_unlisted_pruned", "jk", s.logJK(bare), "pruned", len(drop))
		}
		i, _ = findDevice(devs, rid)
		devs = slices.Insert(devs, i, omemoDevice{ID: rid})
	}
	d := &devs[i]
	if bytes.Equal(d.IK, curveIK) {
		return false, false, nil
	}
	old := d.IK
	d.IK = slices.Clone(curveIK)
	if old != nil {
		for j := range d.Versions {
			d.Versions[j].Learned = false
		}
	}
	pin := d.Pin
	d.Pin = nil
	ops := []Op{s.devicesOp(bare, devs)}
	ops = append(ops, dropOps...)
	if pin != nil {
		pinMismatch = !bytes.Equal(pin, curveIK)
		switch {
		case !pinMismatch:

			cur, err := s.trust(bare, curveIK)
			if err != nil {
				return false, false, err
			}
			if cur != trustUntrusted {
				ops = append(ops, s.trustOp(bare, curveIK, trustVerified))
			}
		default:

			cur, err := s.trust(bare, curveIK)
			if err != nil {
				return false, false, err
			}
			if cur == trustUndecided {
				ops = append(ops, s.trustOp(bare, curveIK, trustHeld))
			}
		}
	}
	if old != nil {
		sessOps, err := s.deviceSessOps(bare, rid)
		if err != nil {
			return false, false, err
		}
		ops = append(ops, sessOps...)
		if err := s.s.batch(ops); err != nil {
			return false, false, err
		}
		s.log.Debug("omemo identity key changed", "event", "omemo_ik_changed", "jk", s.logJK(bare), "device_id", rid, "sessions_dropped", len(ops)-1)
		return true, false, nil
	}
	if err := s.s.batch(ops); err != nil {
		return false, false, err
	}
	s.log.Debug("omemo identity key set", "event", "omemo_ik_set", "jk", s.logJK(bare), "device_id", rid)
	if pin != nil {
		event := "omemo_pin_matched"
		if pinMismatch {
			event = "omemo_pin_mismatch"
		}
		s.log.Debug("omemo pin checked", "event", event, "jk", s.logJK(bare), "device_id", rid)
	}
	return true, pinMismatch, nil
}

func (s omemoStore) setLearned(bare string, rid uint32, v Version, ik []byte) error {
	devs, err := s.devices(bare)
	if err != nil {
		return err
	}
	i, found := findDevice(devs, rid)
	j := -1
	if found {
		j = slices.IndexFunc(devs[i].Versions, func(e omemoEntry) bool { return e.V == v })
	}
	reason := ""
	switch {
	case j < 0:
		reason = "no_entry"
	case !bytes.Equal(devs[i].IK, ik):
		reason = "ik_changed"
	}
	if reason != "" {
		s.log.Debug("omemo version not learned", "event", "omemo_version_learn_skipped", "jk", s.logJK(bare), "device_id", rid, "version", v, "reason", reason)
		return nil
	}
	if devs[i].Versions[j].Learned {
		return nil
	}
	devs[i].Versions[j].Learned = true
	if err := s.s.batch([]Op{s.devicesOp(bare, devs)}); err != nil {
		return err
	}
	s.log.Debug("omemo version learned", "event", "omemo_version_learned", "jk", s.logJK(bare), "device_id", rid, "version", v)
	return nil
}

func chooseVersion(d omemoDevice, backends []omemoBackend, sce bool) (b omemoBackend, why string) {
	entry := func(v Version) (omemoEntry, bool) {
		i := slices.IndexFunc(d.Versions, func(e omemoEntry) bool { return e.V == v })
		if i < 0 {
			return omemoEntry{}, false
		}
		return d.Versions[i], true
	}
	var active []omemoBackend
	for i, be := range backends {
		e, ok := entry(be.version())
		switch {
		case !ok:
			continue
		case e.Active:
			active = append(active, be)
			continue
		case len(active) > 0:
			continue
		}

		for _, lower := range backends[i+1:] {
			if e, ok := entry(lower.version()); ok && e.Active {
				return nil, "downgrade"
			}
		}
		return nil, "inactive"
	}
	switch len(active) {
	case 0:
		return nil, "inactive"
	case 1:
		return active[0], "single"
	}
	for _, be := range active {
		if e, _ := entry(be.version()); e.Learned {
			return be, "learned"
		}
		if be.version() == omemoV2 && sce {
			return be, "caps"
		}
	}
	return active[len(active)-1], "fallback"
}

func versionCandidates(d omemoDevice, backends []omemoBackend) []Version {
	var vs []Version
	for _, be := range backends {
		if slices.ContainsFunc(d.Versions, func(e omemoEntry) bool { return e.V == be.version() && e.Active }) {
			vs = append(vs, be.version())
		}
	}
	return vs
}

func (s omemoStore) trust(bare string, curveIK []byte) (omemoTrust, error) {
	b, err := s.get(append(s.trustPrefix(bare), curveIK...))
	if errors.Is(err, ErrNotFound) {
		return trustUndecided, nil
	}
	if err != nil {
		return 0, err
	}
	if len(b) != 1 || b[0] < byte(trustTrusted) || b[0] > byte(trustHeld) {
		return 0, recordErr()
	}
	return omemoTrust(b[0]), nil
}

func (s omemoStore) trustOp(bare string, curveIK []byte, t omemoTrust) Op {
	op := omemoPut(append(s.trustPrefix(bare), curveIK...), []byte{byte(t)})
	op.Delete = t == trustUndecided
	return op
}

func (s omemoStore) setTrust(bare string, rid uint32, t omemoTrust) error {
	if t > trustVerified {
		return fmt.Errorf("bisat: omemo trust %d out of range", t)
	}
	devs, err := s.devices(bare)
	if err != nil {
		return err
	}
	i, found := findDevice(devs, rid)
	if !found || (devs[i].IK == nil && devs[i].Pin == nil) {
		return errOMEMOUnknownDevice
	}
	if devs[i].IK == nil {
		return s.setTrustPinned(bare, devs, i, rid, t)
	}
	if t == trustUndecided {
		cur, err := s.trust(bare, devs[i].IK)
		if err != nil {
			return err
		}
		if cur == trustHeld {
			s.log.Debug("omemo trust kept held", "event", "omemo_trust_held_kept", "jk", s.logJK(bare), "device_id", rid)
			return nil
		}
	}
	if err := s.s.batch([]Op{s.trustOp(bare, devs[i].IK, t)}); err != nil {
		return err
	}
	s.log.Debug("omemo trust set", "event", "omemo_trust_set", "jk", s.logJK(bare), "device_id", rid, "trust", t)
	return nil
}

func (s omemoStore) setTrustPinned(bare string, devs []omemoDevice, i int, rid uint32, t omemoTrust) error {
	pin := devs[i].Pin
	if t != trustUndecided {
		if err := s.s.batch([]Op{s.trustOp(bare, pin, t)}); err != nil {
			return err
		}
		s.log.Debug("omemo pin trust", "event", "omemo_pin_trust", "jk", s.logJK(bare), "device_id", rid, "trust", t)
		return nil
	}
	cur, err := s.trust(bare, pin)
	if err != nil {
		return err
	}
	devs[i].Pin = nil
	ops := []Op{s.devicesOp(bare, devs)}
	if cur != trustHeld {
		ops = append(ops, s.trustOp(bare, pin, trustUndecided))
	}
	if err := s.s.batch(ops); err != nil {
		return err
	}
	s.log.Debug("omemo pin trust", "event", "omemo_pin_trust", "jk", s.logJK(bare), "device_id", rid, "trust", t)
	return nil
}

func (s omemoStore) pin(bare string, rid uint32, pin []byte) (changed bool, err error) {
	if len(pin) != 32 {
		return false, fmt.Errorf("bisat: omemo: %w", omemo.ErrBadKey)
	}
	devs, err := s.devices(bare)
	if err != nil {
		return false, err
	}
	i, found := findDevice(devs, rid)
	if found && devs[i].IK != nil {
		return false, fmt.Errorf("bisat: omemo pin: device %d has an identity key", rid)
	}
	replaced := false
	if !found {
		devs = slices.Insert(devs, i, omemoDevice{ID: rid, Pin: slices.Clone(pin)})
	} else {
		if bytes.Equal(devs[i].Pin, pin) {
			return false, nil
		}
		replaced = devs[i].Pin != nil
		devs[i].Pin = slices.Clone(pin)
	}
	if err := s.s.batch([]Op{s.devicesOp(bare, devs)}); err != nil {
		return false, err
	}
	s.log.Debug("omemo pin set", "event", "omemo_pin_set", "jk", s.logJK(bare), "device_id", rid, "replaced", replaced)
	return true, nil
}

func prefixEnd(p []byte) []byte {
	end := bytes.Clone(p)
	for i := len(end) - 1; i >= 0; i-- {
		if end[i] < 0xff {
			end[i]++
			return end[:i+1]
		}
	}
	return nil
}
