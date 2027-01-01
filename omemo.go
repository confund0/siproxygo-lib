// SPDX-License-Identifier: AGPL-3.0-only

package bisat

import (
	"bytes"
	"cmp"
	"context"
	"crypto/ecdh"
	"encoding/binary"
	"encoding/xml"
	"errors"
	"fmt"
	"hash/fnv"
	"log/slog"
	"maps"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/confund0/siproxygo-lib/internal/omemo"
	"github.com/confund0/siproxygo-lib/internal/sce"
	"github.com/confund0/siproxygo-lib/internal/xmpp/stanza"
)

const (
	omemoAxolotl = VersionAxolotl
	omemoV2      = VersionOMEMO2

	omemoSeenWrite = time.Hour
)

var (
	errOMEMOMalformed = errors.New("bisat: omemo element is malformed")
	errOMEMODuplicate = errors.New("bisat: omemo message was received before")
	errOMEMONoBody    = errors.New("bisat: omemo message has no body")
	errOMEMOReflected = errors.New("bisat: omemo message is from this device")
)

type omemoSession interface {
	Encrypt(keyMaterial []byte) (msg []byte, kex bool, err error)
	Decrypt(msg []byte) (omemo.Decrypted, error)
	PeerIdentity() []byte
	MarshalBinary() ([]byte, error)
	BuiltBy(msg []byte) bool
}

type omemoBackend interface {
	version() Version
	ns() string
	newSignedPreKey(ik omemo.IdentityKey, id uint32, now time.Time) (omemo.SignedPreKey, error)

	newSession(own omemo.IdentityKey, b omemo.Bundle) (omemoSession, error)
	loadSession(b []byte) (omemoSession, error)

	decryptKeyExchange(own omemo.IdentityKey, keys omemo.OwnKeys, old omemoSession, msg []byte) (omemoSession, omemo.Decrypted, error)
	seal(children []byte, from, to string, groupChat bool) (payload, keyMaterial []byte, err error)

	open(payload, keyMaterial []byte, from, to string, sent time.Time, groupChat bool) (children []byte, timeSkew bool, dropped int, err error)
	element(e omemo.Encrypted) xml.TokenReader
	parseElement(raw []byte) (omemo.Encrypted, error)
	devicesNode() string
	devicesOpts() map[string]string

	bundleItem(rid uint32) (node, item string)
	bundleOpts() map[string]string
	parseDevices(payload string) ([]omemo.ListedDevice, error)
	devicesPayload(l []omemo.ListedDevice) (string, error)
	parseBundle(payload string) (omemo.Bundle, error)
	bundlePayload(b omemo.Bundle) (string, error)

	bundleIK(ik omemo.IdentityKey) ([]byte, error)

	bundleFetchID(rid uint32) string

	emptyKeyMaterial() ([]byte, error)

	bundleIdentity(b omemo.Bundle) ([]byte, error)
}

type omemo2 struct{}

type omemo2Session struct {
	*omemo.Session
	curveIK []byte
}

func (s omemo2Session) PeerIdentity() []byte { return s.curveIK }

func wrapOMEMO2(s *omemo.Session) (omemoSession, error) {
	ik, err := omemo.CurveIdentity(s.PeerIdentity())
	if err != nil {
		return nil, err
	}
	return omemo2Session{s, ik}, nil
}

func (omemo2) version() Version { return omemoV2 }
func (omemo2) ns() string       { return omemo.NS }
func (omemo2) newSignedPreKey(ik omemo.IdentityKey, id uint32, now time.Time) (omemo.SignedPreKey, error) {
	return omemo.NewSignedPreKey(ik, id, now)
}

func (omemo2) newSession(own omemo.IdentityKey, b omemo.Bundle) (omemoSession, error) {
	if err := b.Verify(); err != nil {
		return nil, err
	}
	s, err := omemo.NewSession(own, b)
	if err != nil {
		return nil, err
	}
	return wrapOMEMO2(s)
}

func (omemo2) loadSession(b []byte) (omemoSession, error) {
	s := new(omemo.Session)
	if err := s.UnmarshalBinary(b); err != nil {
		return nil, err
	}
	return wrapOMEMO2(s)
}

func (omemo2) decryptKeyExchange(own omemo.IdentityKey, keys omemo.OwnKeys, old omemoSession, msg []byte) (omemoSession, omemo.Decrypted, error) {
	var o *omemo.Session
	if old != nil {
		o = old.(omemo2Session).Session
	}
	s, d, err := omemo.DecryptKeyExchange(own, keys, o, msg)
	if err != nil {
		return nil, d, err
	}
	ws, err := wrapOMEMO2(s)
	return ws, d, err
}

func (omemo2) seal(children []byte, from, to string, groupChat bool) (payload, keyMaterial []byte, err error) {
	env, err := omemo.Envelope(children, from, to, groupChat)
	if err != nil {
		return nil, nil, err
	}
	b, err := env.Marshal()
	if err != nil {
		return nil, nil, err
	}
	return omemo.EncryptPayload(b)
}

func (omemo2) open(payload, keyMaterial []byte, from, to string, sent time.Time, groupChat bool) ([]byte, bool, int, error) {
	b, err := omemo.DecryptPayload(payload, keyMaterial)
	if err != nil {
		return nil, false, 0, err
	}
	env, dropped, err := sce.Parse(b)
	if err != nil {
		return nil, false, 0, err
	}
	skew, err := omemo.CheckEnvelope(env, from, to, sent, groupChat)
	if err != nil {
		return nil, false, 0, err
	}
	return env.Content, skew, len(dropped), nil
}

func (omemo2) element(e omemo.Encrypted) xml.TokenReader { return e.TokenReader() }

func (omemo2) parseElement(raw []byte) (omemo.Encrypted, error) {
	var e omemo.Encrypted
	if err := xml.Unmarshal(raw, &e); err != nil {
		return omemo.Encrypted{}, err
	}
	return e, nil
}

func (omemo2) devicesNode() string { return omemo.NS + ":devices" }

func (omemo2) devicesOpts() map[string]string {
	return map[string]string{"pubsub#access_model": "open"}
}

func (omemo2) bundleItem(rid uint32) (node, item string) {
	return omemo.NS + ":bundles", strconv.FormatUint(uint64(rid), 10)
}

func (omemo2) bundleOpts() map[string]string {
	return map[string]string{"pubsub#max_items": "max", "pubsub#access_model": "open"}
}

func (omemo2) parseDevices(payload string) ([]omemo.ListedDevice, error) {
	var l omemo.DeviceList
	if err := xml.Unmarshal([]byte(payload), &l); err != nil {
		return nil, err
	}
	return l.Devices, nil
}

func (omemo2) devicesPayload(l []omemo.ListedDevice) (string, error) {
	b, err := xml.Marshal(omemo.DeviceList{Devices: l})
	return string(b), err
}

func (omemo2) parseBundle(payload string) (omemo.Bundle, error) {
	var b omemo.Bundle
	if err := xml.Unmarshal([]byte(payload), &b); err != nil {
		return omemo.Bundle{}, err
	}
	return b, nil
}

func (omemo2) bundlePayload(b omemo.Bundle) (string, error) {
	p, err := xml.Marshal(b)
	return string(p), err
}

func (omemo2) bundleIK(ik omemo.IdentityKey) ([]byte, error) { return ik.Public(), nil }

func (omemo2) bundleFetchID(rid uint32) string { return strconv.FormatUint(uint64(rid), 10) }

func (omemo2) emptyKeyMaterial() ([]byte, error) { return omemo.EmptyKeyMaterial(), nil }

func (omemo2) bundleIdentity(b omemo.Bundle) ([]byte, error) {
	if err := b.Verify(); err != nil {
		return nil, err
	}
	return omemo.CurveIdentity(b.IK)
}

func omemoBackends() []omemoBackend { return []omemoBackend{omemo2{}, axolotl{}} }

type omemoManager struct {
	mu        sync.Mutex
	pkMu      sync.Mutex
	bareLocks [64]sync.Mutex
	st        omemoStore
	backends  []omemoBackend
	bare      string
	own       omemoOwn
	fetch     func(ctx context.Context, v Version, bare string, rid uint32) (omemo.Bundle, error)
	choose    func(Device, []Version) Version
	trustHook func(Device) Trust
	sceHint   func(bare string) bool
	dirty     map[string]bool
	mismatch  []KeyMismatch
	keyFailed map[omemoAddr]bool
	dropGone  bool
	label     string
	gone      map[omemoAddr]bool
	kick      func()
	now       func() time.Time
	keyCheck  time.Duration
	seen      map[string]map[uint32]omemoSeen
	log       *slog.Logger
}

type omemoSeen struct{ last, stored time.Time }

func newOMEMOManager(st omemoStore, bare string, backends []omemoBackend,
	fetch func(ctx context.Context, v Version, bare string, rid uint32) (omemo.Bundle, error),
	now time.Time) (*omemoManager, error) {
	own, err := st.identity(backends, now)
	if err != nil {
		return nil, err
	}
	return &omemoManager{st: st, backends: backends, bare: bare, own: own, fetch: fetch,
		now: time.Now, keyCheck: omemoKeyCheck, seen: map[string]map[uint32]omemoSeen{}, log: st.log}, nil
}

func (m *omemoManager) maintain(v Version) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.st.maintainKeys(m.backend(v), m.own.IK, m.now())
}

func (m *omemoManager) endCatchUp() error {
	m.pkMu.Lock()
	defer m.pkMu.Unlock()
	var ops []Op
	from := []byte(omemoHiddenPKPrefix)
	for kv, err := range m.st.s.scanRange([]byte(omemoNS), from, prefixEnd(from)) {
		if err != nil {
			return err
		}
		ops = append(ops, Op{NS: []byte(omemoNS), Key: kv.Key, Delete: true})
	}
	if len(ops) == 0 {
		return nil
	}
	if err := m.st.s.batch(ops); err != nil {
		return err
	}
	m.log.Debug("omemo prekeys flushed", "event", "omemo_prekeys_flushed", "n", len(ops))
	return nil
}

func (m *omemoManager) lockBares(bares ...string) (unlock func()) {
	var idx []int
	for _, b := range bares {
		h := fnv.New32a()
		h.Write([]byte(b))
		if i := int(h.Sum32() % uint32(len(m.bareLocks))); !slices.Contains(idx, i) {
			idx = append(idx, i)
		}
	}
	slices.Sort(idx)
	for _, i := range idx {
		m.bareLocks[i].Lock()
	}
	return func() {
		for _, i := range slices.Backward(idx) {
			m.bareLocks[i].Unlock()
		}
	}
}

func (m *omemoManager) ownDev() omemoOwn {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.own
}

func (m *omemoManager) backend(v Version) omemoBackend {
	for _, be := range m.backends {
		if be.version() == v {
			return be
		}
	}
	return nil
}

func (m *omemoManager) bundle(v Version) (omemo.Bundle, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	ids, err := m.st.get(verKey(omemoIDsPrefix, v))
	if err != nil {
		return omemo.Bundle{}, err
	}
	if len(ids) != 8 {
		return omemo.Bundle{}, recordErr()
	}
	spk, err := m.st.signedPreKey(v, binary.BigEndian.Uint32(ids))
	if err != nil {
		return omemo.Bundle{}, err
	}
	ik, err := m.backend(v).bundleIK(m.own.IK)
	if err != nil {
		return omemo.Bundle{}, err
	}
	b := omemo.Bundle{IK: ik, SPKID: spk.ID, SPK: spk.Priv.PublicKey().Bytes(), SPKSig: spk.Sig}
	from := verKey(omemoPKPrefix, v)
	for kv, err := range m.st.s.scanRange([]byte(omemoNS), from, prefixEnd(from)) {
		if err != nil {
			return omemo.Bundle{}, err
		}
		if len(kv.Key) != len(from)+4 {
			return omemo.Bundle{}, recordErr()
		}
		priv, err := ecdh.X25519().NewPrivateKey(kv.Value)
		if err != nil {
			return omemo.Bundle{}, recordErr()
		}
		b.PreKeys = append(b.PreKeys, omemo.BundlePreKey{ID: binary.BigEndian.Uint32(kv.Key[len(from):]), Pub: priv.PublicKey().Bytes()})
	}
	return b, nil
}

type omemoSkip struct {
	JID    string
	ID     uint32
	Reason string
}

type omemoSkipped struct {
	omemoSkip
	v     Version
	cause error
	ik    []byte
}

type omemoAddr struct {
	v    Version
	bare string
	id   uint32
}

type omemoFetched struct {
	b   omemo.Bundle
	err error
}

type omemoTarget struct {
	bare string
	id   uint32
	sess omemoSession
}

type omemoPlan struct {
	byVer   map[Version][]omemoTarget
	missing []omemoAddr
	skips   []omemoSkipped
}

func (m *omemoManager) trustReason(bare string, curveIK []byte) (string, error) {
	t, err := m.st.trust(bare, curveIK)
	switch {
	case err != nil:
		return "", err
	case t == trustUndecided:
		return "undecided", nil
	case t == trustUntrusted:
		return "untrusted", nil
	case t == trustHeld:
		return "held", nil
	}
	return "", nil
}

func (m *omemoManager) plan(own omemoOwn, bares []string, choose func(bare string, d omemoDevice) (Version, string), fetched map[omemoAddr]omemoFetched, noted map[omemoAddr]bool, final bool) (omemoPlan, error) {
	p := omemoPlan{byVer: map[Version][]omemoTarget{}}
	skip := func(bare string, id uint32, v Version, reason string, cause error) {
		p.skips = append(p.skips, omemoSkipped{omemoSkip{bare, id, reason}, v, cause, nil})
	}
	trustSkip := func(bare string, id uint32, v Version, reason string, ik []byte) {
		p.skips = append(p.skips, omemoSkipped{omemoSkip{bare, id, reason}, v, nil, ik})
	}
	for _, bare := range bares {
		devs, err := m.st.devices(bare)
		if err != nil {
			return omemoPlan{}, err
		}
		for _, d := range devs {
			if bare == m.bare && d.ID == own.DeviceID {
				continue
			}
			v, reason := choose(bare, d)
			be := m.backend(v)
			if reason != "" || be == nil {
				skip(bare, d.ID, v, cmp.Or(reason, "inactive"), nil)
				continue
			}

			if d.IK != nil {
				if reason, err := m.trustReason(bare, d.IK); err != nil {
					return omemoPlan{}, err
				} else if reason != "" {
					trustSkip(bare, d.ID, v, reason, d.IK)
					continue
				}
			}
			var s omemoSession
			b, err := m.st.session(v, bare, d.ID)
			switch {
			case err == nil:
				if s, err = be.loadSession(b); err != nil {
					skip(bare, d.ID, v, "session", err)
					continue
				}
			case !errors.Is(err, ErrNotFound):
				return omemoPlan{}, err
			default:

				a := omemoAddr{v, bare, d.ID}
				f, ok := fetched[a]
				if !ok {
					m.mu.Lock()
					failed := m.keyFailed[a]
					m.mu.Unlock()
					if failed {
						skip(bare, d.ID, v, "bundle", nil)
						m.log.Debug("omemo bundle skipped", "event", "omemo_bundle_skipped", "jk", m.st.logJK(bare), "device_id", d.ID, "reason", "failed_before")
						continue
					}
					if !final {
						p.missing = append(p.missing, a)
						continue
					}
					skip(bare, d.ID, v, "bundle", nil)
					continue
				}
				if f.err == nil {
					if s, err = be.newSession(own.IK, f.b); err != nil {
						f.err = fmt.Errorf("%w: %w", errOmemoLocal, err)
					}
				}
				if f.err != nil {
					skip(bare, d.ID, v, "bundle", f.err)
					if !noted[a] {
						noted[a] = true
						m.noteFailed(a, f.err)
					}
					continue
				}
				if _, err := m.setIK(bare, d.ID, s.PeerIdentity()); err != nil {
					return omemoPlan{}, err
				}
			}
			if reason, err := m.trustReason(bare, s.PeerIdentity()); err != nil {
				return omemoPlan{}, err
			} else if reason != "" {
				trustSkip(bare, d.ID, v, reason, s.PeerIdentity())
				continue
			}
			p.byVer[v] = append(p.byVer[v], omemoTarget{bare, d.ID, s})
		}
	}
	return p, nil
}

const omemoFetchLimit = 32

func (m *omemoManager) fetchBundles(ctx context.Context, missing []omemoAddr) map[omemoAddr]omemoFetched {
	results := make([]omemoFetched, len(missing))
	sem := make(chan struct{}, omemoFetchLimit)
	var wg sync.WaitGroup
	var mu sync.Mutex
	var panicVal any
	for i, a := range missing {
		sem <- struct{}{}
		wg.Go(func() {
			defer func() { <-sem }()
			defer func() {
				if r := recover(); r != nil {
					mu.Lock()
					if panicVal == nil {
						panicVal = r
					}
					mu.Unlock()
				}
			}()
			b, err := m.fetch(ctx, a.v, a.bare, a.id)
			results[i] = omemoFetched{b, err}
		})
	}
	wg.Wait()
	if panicVal != nil {
		panic(panicVal)
	}
	fetched := make(map[omemoAddr]omemoFetched, len(missing))
	for i, a := range missing {
		fetched[a] = results[i]
	}
	return fetched
}

var errOmemoLocal = errors.New("bisat: omemo local bundle error")

func (m *omemoManager) noteFailed(a omemoAddr, err error) {
	var se *StanzaError
	hard := errors.Is(err, ErrNotFound) || errors.Is(err, errOmemoLocal) ||
		(errors.As(err, &se) && se.Type != string(stanza.Wait))
	if hard {
		m.mu.Lock()
		if m.keyFailed == nil {
			m.keyFailed = map[omemoAddr]bool{}
		}
		m.keyFailed[a] = true
		m.mu.Unlock()
	}
	m.log.Debug("omemo bundle fetch failed", "event", "omemo_bundle_failed", "jk", m.st.logJK(a.bare), "device_id", a.id, "retry", !hard, "err", err)
	m.noteGone(a, err)
}

func (m *omemoManager) noteGone(a omemoAddr, err error) {
	var se *StanzaError
	gone := errors.Is(err, ErrNotFound) || (errors.As(err, &se) && se.Condition == "item-not-found")
	if !gone || a.bare != m.bare {
		return
	}
	m.mu.Lock()
	if a.id == m.own.DeviceID {
		m.mu.Unlock()
		return
	}
	_, seen := m.gone[a]
	drop, reason := false, ""
	switch {
	case !m.dropGone:
		reason = "off"
	case seen:
		reason = "done_before"
	default:
		if m.gone == nil {
			m.gone = map[omemoAddr]bool{}
		}
		m.gone[a] = true
		drop = true
	}
	m.mu.Unlock()
	m.log.Debug("omemo own device gone", "event", "omemo_own_device_gone", "version", a.v, "device_id", a.id, "drop", drop, "reason", reason)
	if drop && m.kick != nil {
		m.kick()
	}
}

func (m *omemoManager) goneIDs(v Version) []uint32 {
	m.mu.Lock()
	defer m.mu.Unlock()
	var ids []uint32
	for a, pending := range m.gone {
		if a.v == v && pending && a.id != m.own.DeviceID {
			ids = append(ids, a.id)
		}
	}
	return ids
}

func (m *omemoManager) goneDone(v Version, ids []uint32) {
	if len(ids) == 0 {
		return
	}
	m.mu.Lock()
	for _, id := range ids {
		m.gone[omemoAddr{v: v, bare: m.bare, id: id}] = false
	}
	m.mu.Unlock()
}

func (m *omemoManager) setIK(bare string, rid uint32, curveIK []byte) (changed bool, err error) {
	var pinMismatch bool
	changed, pinMismatch, err = m.st.setIK(bare, rid, curveIK)
	if changed {
		m.markDirty(bare)
	}
	if pinMismatch {
		m.mu.Lock()
		m.mismatch = append(m.mismatch, KeyMismatch{JID: bare, Device: rid})
		m.mu.Unlock()
	}
	return changed, err
}

func (m *omemoManager) markDirty(bare string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.dirty == nil {
		m.dirty = map[string]bool{}
	}
	m.dirty[bare] = true
}

type omemoNewKey struct {
	dev Device
	ik  []byte
}

func (m *omemoManager) newKeys(skips []omemoSkipped) ([]omemoNewKey, error) {
	var keys []omemoNewKey
	for _, s := range skips {
		if s.Reason != "undecided" {
			continue
		}
		devs, err := m.st.devices(s.JID)
		if err != nil {
			return nil, err
		}
		i, ok := findDevice(devs, s.ID)
		if !ok || !bytes.Equal(devs[i].IK, s.ik) {
			continue
		}
		d, err := m.publicDevice(s.JID, devs[i])
		if err != nil {
			return nil, err
		}
		keys = append(keys, omemoNewKey{d, s.ik})
	}
	return keys, nil
}

func (m *omemoManager) decideTrust(keys []omemoNewKey) {
	if m.trustHook == nil || len(keys) == 0 {
		return
	}
	answers := make([]Trust, len(keys))
	for i, k := range keys {
		answers[i] = m.trustHook(k.dev)
	}
	var bares []string
	for _, k := range keys {
		bares = append(bares, k.dev.JID)
	}
	defer m.lockBares(bares...)()
	for i, k := range keys {
		bare, t := k.dev.JID, answers[i]
		var stored bool
		var err error
		if t > TrustUndecided && t <= TrustVerified {
			stored, err = m.storeNewTrust(bare, k.dev.ID, k.ik, omemoTrust(t))
		}
		m.log.Debug("omemo trust hook", "event", "omemo_trust_hook", "jk", m.st.logJK(bare), "device_id", k.dev.ID, "trust", t, "stored", stored, "err", err)
	}
}

func (m *omemoManager) storeNewTrust(bare string, rid uint32, ik []byte, t omemoTrust) (bool, error) {
	devs, err := m.st.devices(bare)
	if err != nil {
		return false, err
	}
	if i, ok := findDevice(devs, rid); !ok || !bytes.Equal(devs[i].IK, ik) {
		return false, nil
	}
	if cur, err := m.st.trust(bare, ik); err != nil || cur != trustUndecided {
		return false, err
	}
	if err := m.st.setTrust(bare, rid, t); err != nil {
		return false, err
	}
	m.markDirty(bare)
	return true, nil
}

type omemoDevKey struct {
	bare string
	id   uint32
}

func (m *omemoManager) pickVersions(own omemoOwn, bares []string) (map[omemoDevKey]Version, error) {
	if m.choose == nil {
		return nil, nil
	}
	type ask struct {
		k  omemoDevKey
		d  Device
		vs []Version
	}
	asks, err := func() ([]ask, error) {
		defer m.lockBares(bares...)()
		var asks []ask
		for _, bare := range bares {
			devs, err := m.st.devices(bare)
			if err != nil {
				return nil, err
			}
			for _, d := range devs {
				vs := versionCandidates(d, m.backends)
				if len(vs) == 0 || bare == m.bare && d.ID == own.DeviceID {
					continue
				}
				pd, err := m.publicDevice(bare, d)
				if err != nil {
					return nil, err
				}
				asks = append(asks, ask{omemoDevKey{bare, d.ID}, pd, vs})
			}
		}
		return asks, nil
	}()
	if err != nil {
		return nil, err
	}
	picks := make(map[omemoDevKey]Version, len(asks))
	for _, a := range asks {
		picks[a.k] = m.choose(a.d, a.vs)
	}
	return picks, nil
}

type omemoElement struct {
	ns      string
	r       xml.TokenReader
	devices int
}

type jetKey struct{ key, iv []byte }

func (m *omemoManager) jetEnvelope(ctx context.Context, bare string, k jetKey) (xml.TokenReader, []omemoSkip, error) {
	elems, skips, err := m.encrypt(ctx, []string{bare}, nil, "", "", false, &k)
	if err != nil {
		return nil, skips, err
	}

	return elems[0].r, skips, nil
}

func (m *omemoManager) encrypt(ctx context.Context, to []string, children []byte, from, stanzaTo string, groupChat bool, jet *jetKey) ([]omemoElement, []omemoSkip, error) {

	var bares []string
	for _, b := range append(slices.Clone(to), m.bare) {
		if !slices.Contains(bares, b) {
			bares = append(bares, b)
		}
	}
	own := m.ownDev()
	var picks map[omemoDevKey]Version
	if jet == nil {
		var err error
		if picks, err = m.pickVersions(own, bares); err != nil {
			return nil, nil, err
		}
	}

	type sealed struct{ payload, km []byte }
	seals := map[Version]sealed{}
	if jet != nil {
		seals[omemoAxolotl] = sealed{km: jet.key}
	} else {
		for _, be := range m.backends {
			var s sealed
			var err error
			if children == nil {
				s.km, err = be.emptyKeyMaterial()
			} else {
				s.payload, s.km, err = be.seal(children, from, stanzaTo, groupChat)
			}
			if errors.Is(err, errOMEMONoBody) {
				continue
			}
			if err != nil {
				return nil, nil, err
			}
			seals[be.version()] = s
		}
	}

	hints := map[string]bool{}
	if m.choose == nil && m.sceHint != nil {
		for _, bare := range bares {
			hints[bare] = m.sceHint(bare)
			m.log.Debug("omemo sce hint", "event", "omemo_sce_hint", "jk", m.st.logJK(bare), "hint", hints[bare])
		}
	}
	basis := map[omemoDevKey]string{}
	pickVersion := func(bare string, d omemoDevice) (Version, string) {
		if m.choose == nil {
			be, why := chooseVersion(d, m.backends, hints[bare])
			if be == nil {
				return 0, why
			}
			basis[omemoDevKey{bare, d.ID}] = why
			return be.version(), ""
		}
		vs := versionCandidates(d, m.backends)
		if len(vs) == 0 {
			return 0, "inactive"
		}

		v := picks[omemoDevKey{bare, d.ID}]
		if !slices.Contains(vs, v) {
			return v, "choice"
		}
		basis[omemoDevKey{bare, d.ID}] = "config"
		return v, ""
	}
	choose := func(bare string, d omemoDevice) (Version, string) {
		if jet != nil {
			if !slices.Contains(versionCandidates(d, m.backends), omemoAxolotl) {
				return 0, "jet"
			}
			basis[omemoDevKey{bare, d.ID}] = "jet"
			return omemoAxolotl, ""
		}
		v, reason := pickVersion(bare, d)
		if _, ok := seals[v]; reason == "" && !ok {
			return v, "content"
		}
		return v, reason
	}

	unlock := m.lockBares(bares...)
	defer func() { unlock() }()

	unlocked := func(f func()) {
		unlock()
		defer func() { unlock = m.lockBares(bares...) }()
		f()
	}
	fetched := map[omemoAddr]omemoFetched{}
	noted := map[omemoAddr]bool{}
	plan := func() (omemoPlan, error) {
		p, err := m.plan(own, bares, choose, fetched, noted, false)
		if err != nil || len(p.missing) == 0 {
			return p, err
		}
		unlocked(func() { maps.Copy(fetched, m.fetchBundles(ctx, p.missing)) })

		p, err = m.plan(own, bares, choose, fetched, noted, false)
		if err != nil || len(p.missing) == 0 {
			return p, err
		}
		unlocked(func() { maps.Copy(fetched, m.fetchBundles(ctx, p.missing)) })
		return m.plan(own, bares, choose, fetched, noted, true)
	}
	p, err := plan()
	if err == nil && m.trustHook != nil {
		var keys []omemoNewKey
		if keys, err = m.newKeys(p.skips); err == nil && len(keys) > 0 {
			unlocked(func() { m.decideTrust(keys) })

			p, err = plan()
		}
	}
	if err != nil {
		return nil, nil, err
	}
	for _, be := range m.backends {
		for _, t := range p.byVer[be.version()] {
			m.log.Debug("omemo device version", "event", "omemo_device_version", "jk", m.st.logJK(t.bare), "device_id", t.id, "version", be.version(), "basis", basis[omemoDevKey{t.bare, t.id}])
		}
	}
	skipped := func() []omemoSkip {
		var skips []omemoSkip
		for _, s := range p.skips {
			m.log.Debug("omemo device skipped", "event", "omemo_device_skipped", "jk", m.st.logJK(s.JID), "device_id", s.ID, "version", s.v, "reason", s.Reason, "err", s.cause)
			skips = append(skips, s.omemoSkip)
		}
		return skips
	}

	var elems []omemoElement
	var ops []Op
	got := map[string]bool{}
	for _, be := range m.backends {
		v := be.version()
		ts := p.byVer[v]
		if len(ts) == 0 {
			continue
		}
		s := seals[v]
		e, eops, skips := m.keyElement(own.DeviceID, be, s.payload, s.km, ts)
		p.skips = append(p.skips, skips...)
		ops = append(ops, eops...)
		devices := 0
		for _, k := range e.Keys {
			got[k.JID] = true
			devices += len(k.Key)
		}
		if len(e.Keys) > 0 {
			if jet != nil {
				e.IV = jet.iv
			}
			elems = append(elems, omemoElement{be.ns(), be.element(e), devices})
		}
	}
	skips := skipped()
	var missing []string
	for _, bare := range to {
		if !got[bare] {
			missing = append(missing, bare)
		}
	}
	switch {
	case len(missing) > 0:
		return nil, skips, fmt.Errorf("%w: %s", ErrNoDevice, strings.Join(missing, ", "))
	case len(elems) == 0:

		return nil, skips, ErrNoDevice
	}
	if len(ops) > 0 {
		if err := m.st.s.batch(ops); err != nil {
			return nil, skips, err
		}
	}
	return elems, skips, nil
}

func (m *omemoManager) keyElement(sid uint32, be omemoBackend, payload, km []byte, ts []omemoTarget) (omemo.Encrypted, []Op, []omemoSkipped) {
	v := be.version()
	e := omemo.Encrypted{SID: sid, Payload: payload}
	var ops []Op
	var skips []omemoSkipped
	for _, t := range ts {
		msg, kex, err := t.sess.Encrypt(km)
		var state []byte
		if err == nil {
			state, err = t.sess.MarshalBinary()
		}
		if err != nil {
			skips = append(skips, omemoSkipped{omemoSkip{t.bare, t.id, "session"}, v, err, nil})
			continue
		}
		k := omemo.Key{RID: t.id, KEX: kex, Data: msg}

		if n := len(e.Keys); n > 0 && e.Keys[n-1].JID == t.bare {
			e.Keys[n-1].Key = append(e.Keys[n-1].Key, k)
		} else {
			e.Keys = append(e.Keys, omemo.Keys{JID: t.bare, Key: []omemo.Key{k}})
		}
		ops = append(ops, omemoPut(m.st.sessKey(v, t.bare, t.id), state))
	}
	return e, ops, skips
}

func (m *omemoManager) emptyMessage(v Version, bare string, rid uint32) (xml.TokenReader, error) {
	be := m.backend(v)
	if be == nil {
		return nil, fmt.Errorf("bisat: omemo version %d not supported", v)
	}
	km, err := be.emptyKeyMaterial()
	if err != nil {
		return nil, err
	}
	own := m.ownDev()
	defer m.lockBares(bare)()
	b, err := m.st.session(v, bare, rid)
	if errors.Is(err, ErrNotFound) {
		return nil, ErrNoSession
	}
	if err != nil {
		return nil, err
	}
	s, err := be.loadSession(b)
	if err != nil {
		return nil, err
	}
	e, ops, skips := m.keyElement(own.DeviceID, be, nil, km, []omemoTarget{{bare, rid, s}})
	if len(skips) > 0 {
		return nil, skips[0].cause
	}
	if err := m.st.s.batch(ops); err != nil {
		return nil, err
	}
	return be.element(e), nil
}

type omemoIn struct {
	Sender       string
	From, To     string
	ID, OriginID string
	Sent         time.Time
	GroupChat    bool
	CatchUp      bool
	Elements     map[string][][]byte
}

type omemoResult struct {
	Children   []byte
	Device     uint32
	Version    Version
	Trust      omemoTrust
	Empty      bool
	NewSession bool
	Heartbeat  bool
	TimeSkew   bool
	UsedPreKey uint32
	IK         []byte
	KEX        bool

	KeyMaterial, IV []byte

	Pending []byte
	Replay  *omemoPending
}

func (m *omemoManager) loadSeen(bare string) bool {
	m.mu.Lock()
	_, ok := m.seen[bare]
	m.mu.Unlock()
	if ok {
		return true
	}
	rec, err := m.st.seen(bare)
	switch {
	case errors.Is(err, errOMEMORecord):
		m.log.Debug("omemo seen record bad", "event", "omemo_seen_bad", "jk", m.st.logJK(bare))
		rec = nil
	case err != nil:
		m.log.Debug("omemo seen record load failed", "event", "omemo_seen_load_failed", "jk", m.st.logJK(bare), "err", err)
		return false
	}
	byDev := make(map[uint32]omemoSeen, len(rec))
	for id, t := range rec {
		byDev[id] = omemoSeen{last: t, stored: t}
	}
	m.mu.Lock()
	m.seen[bare] = byDev
	m.mu.Unlock()
	return true
}

func (m *omemoManager) lastSeen(bare string, id uint32) time.Time {
	if !m.loadSeen(bare) {
		return time.Time{}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.seen[bare][id].last
}

func (m *omemoManager) noteSeen(bare string, rid uint32, t time.Time) {
	now := m.now()
	if t.IsZero() || t.After(now) || t.UnixMilli() <= 0 {

		t = now
	}
	t = time.UnixMilli(t.UnixMilli())

	logSeen := func(action string, err error) {
		if err != nil {
			m.log.Debug("omemo device seen", "event", "omemo_device_seen", "jk", m.st.logJK(bare), "device_id", rid, "action", action, "err", err)
			return
		}
		m.log.Debug("omemo device seen", "event", "omemo_device_seen", "jk", m.st.logJK(bare), "device_id", rid, "action", action)
	}

	if !m.loadSeen(bare) {

		logSeen("load_failed", nil)
		return
	}

	m.mu.Lock()
	byDev := m.seen[bare]
	e := byDev[rid]
	if !t.After(e.last) {
		m.mu.Unlock()
		logSeen("older", nil)
		return
	}
	e.last = t
	write := e.stored.IsZero() || t.Sub(e.stored) > omemoSeenWrite
	byDev[rid] = e
	var snap map[uint32]time.Time
	if write {
		snap = make(map[uint32]time.Time, len(byDev))
		for id, v := range byDev {
			snap[id] = v.last
		}
	}
	m.mu.Unlock()

	if !write {
		logSeen("memory", nil)
		return
	}

	devs, derr := m.st.devices(bare)
	if derr != nil {
		m.log.Debug("omemo seen devices not read", "event", "omemo_seen_devices_failed", "jk", m.st.logJK(bare), "err", derr)
	} else {
		have := make(map[uint32]bool, len(devs))
		for _, d := range devs {
			have[d.ID] = true
		}
		for id := range snap {
			if !have[id] {
				delete(snap, id)
			}
		}
		m.mu.Lock()
		for id := range byDev {
			if !have[id] {
				delete(byDev, id)
			}
		}
		m.mu.Unlock()
	}
	if err := m.st.s.batch([]Op{m.st.seenOp(bare, snap)}); err != nil {
		logSeen("store_failed", err)
		return
	}
	m.mu.Lock()
	for id, v := range snap {
		e := byDev[id]
		e.stored = v
		byDev[id] = e
	}
	m.mu.Unlock()
	logSeen("stored", nil)
}

func (m *omemoManager) decrypt(in omemoIn) (omemoResult, error) {
	own := m.ownDev()
	defer m.lockBares(in.Sender)()
	var res omemoResult
	fail := func(err error) (omemoResult, error) {
		m.log.Debug("omemo decrypt failed", "event", "omemo_decrypt_failed", "jk", m.st.logJK(in.Sender), "device_id", res.Device, "version", res.Version, "err", err)
		return res, err
	}

	for _, be := range m.backends {
		if len(in.Elements[be.ns()]) > 1 {
			return fail(errOMEMOMalformed)
		}
	}
	var be omemoBackend
	var e omemo.Encrypted
	var key omemo.Key
	for _, b := range m.backends {
		raws := in.Elements[b.ns()]
		if len(raws) == 0 {
			continue
		}
		pe, err := b.parseElement(raws[0])
		if err != nil {
			return fail(fmt.Errorf("%w: %w", errOMEMOMalformed, err))
		}
		parsed := omemoResult{Device: pe.SID, Version: b.version(), Empty: pe.Payload == nil}
		if res.Device == 0 {
			res = parsed
		}

		if in.Sender == m.bare && pe.SID == own.DeviceID {
			res = parsed
			return fail(errOMEMOReflected)
		}
		if k, ok := pe.KeyFor(m.bare, own.DeviceID); ok {
			be, e, key = b, pe, k
			break
		}
	}
	if be == nil {
		return fail(ErrNotForDevice)
	}
	sid, v := e.SID, be.version()

	res = omemoResult{Device: sid, Version: v, Empty: e.Payload == nil}

	room := ""
	if in.GroupChat {
		room = in.To
	}
	var pendKey []byte
	if e.Payload != nil {
		pendKey = m.st.pendKey(in.Sender, room, v, sid, key.Data)
	}

	var cur omemoSession
	curBytes, err := m.st.session(v, in.Sender, sid)
	switch {
	case err == nil:
		if cur, err = be.loadSession(curBytes); err != nil {
			return fail(err)
		}
	case !errors.Is(err, ErrNotFound):
		return fail(err)
	case !key.KEX:
		return fail(ErrNoSession)
	}

	var prevRaw [][]byte
	var prevLoaded bool
	var prevErr error
	loadPrev := func() ([][]byte, error) {
		if !prevLoaded {
			prevRaw, prevErr = m.st.prevSessions(v, in.Sender, sid)
			prevLoaded = true
		}
		return prevRaw, prevErr
	}

	s := cur
	var d omemo.Decrypted
	promoted := -1
	archiveCur := false
	if key.KEX {
		old := cur
		direct := cur != nil && cur.BuiltBy(key.Data)
		if !direct && cur != nil {
			raw, perr := loadPrev()
			if perr != nil {
				return fail(perr)
			}
			for i, pb := range raw {
				ps, lerr := be.loadSession(pb)
				if lerr != nil {
					m.log.Debug("omemo archived session not loaded", "event", "omemo_prev_session_bad", "jk", m.st.logJK(in.Sender), "device_id", sid, "version", v, "index", i)
					continue
				}
				if ps.BuiltBy(key.Data) {
					old, promoted = ps, i
					break
				}
			}
		}
		s, d, err = be.decryptKeyExchange(own.IK, m.st.ownKeys(v), old, key.Data)
		archiveCur = err == nil && !direct && promoted < 0 && cur != nil
	} else {
		d, err = cur.Decrypt(key.Data)
		if err != nil && !errors.Is(err, omemo.ErrDuplicate) {
			raw, perr := loadPrev()
			if perr != nil {
				return fail(perr)
			}
			for i, pb := range raw {
				ps, lerr := be.loadSession(pb)
				if lerr != nil {
					m.log.Debug("omemo archived session not loaded", "event", "omemo_prev_session_bad", "jk", m.st.logJK(in.Sender), "device_id", sid, "version", v, "index", i)
					continue
				}
				pd, derr := ps.Decrypt(key.Data)
				if errors.Is(derr, omemo.ErrDuplicate) {
					err = derr
					break
				}
				if derr == nil {
					s, d, err, promoted = ps, pd, nil, i
					break
				}
			}
		}
	}
	if errors.Is(err, omemo.ErrDuplicate) {

		if pendKey != nil {
			p, perr := m.st.pending(pendKey)
			var trust omemoTrust
			if perr == nil {
				trust, perr = m.st.trust(in.Sender, p.IK)
			}
			switch {
			case perr == nil:
				m.log.Debug("omemo message replayed", "event", "omemo_pending_replayed", "jk", m.st.logJK(in.Sender), "device_id", sid, "version", v)
				return omemoResult{Children: p.Children, Device: sid, Version: v, IK: p.IK, Trust: trust, Pending: pendKey, Replay: &p}, nil
			case !errors.Is(perr, ErrNotFound):
				m.log.Debug("omemo pending read failed", "event", "omemo_pending_read_failed", "jk", m.st.logJK(in.Sender), "device_id", sid, "version", v, "err", perr)
			}
		}
		return fail(errOMEMODuplicate)
	}
	if err != nil {
		return fail(err)
	}

	if e.Payload != nil {
		var dropped int
		if res.Children, res.TimeSkew, dropped, err = be.open(e.Payload, d.KeyMaterial, in.From, in.To, in.Sent, in.GroupChat); err != nil {
			return fail(err)
		}
		if dropped > 0 {
			m.log.Debug("omemo sce elements dropped", "event", "omemo_sce_dropped", "n", dropped)
		}
	} else {
		res.KeyMaterial, res.IV = d.KeyMaterial, e.IV
	}
	res.NewSession, res.Heartbeat, res.UsedPreKey = d.NewSession, d.Heartbeat, d.UsedPreKey
	ik := s.PeerIdentity()
	res.IK, res.KEX = ik, key.KEX
	var hide []byte
	if d.UsedPreKey != 0 {

		m.pkMu.Lock()
		defer m.pkMu.Unlock()
		pk, err := m.st.preKey(v, d.UsedPreKey)
		if err != nil {
			return fail(err)
		}
		if in.CatchUp {
			hide = pk.Priv.Bytes()
		}
	}
	var newPrev [][]byte
	switch {
	case promoted >= 0:
		newPrev = slices.Concat([][]byte{curBytes}, slices.Delete(slices.Clone(prevRaw), promoted, promoted+1))
	case archiveCur:
		newPrev = slices.Concat([][]byte{curBytes}, prevRaw)
	}

	if key.KEX {
		changed, err := m.setIK(in.Sender, sid, ik)
		if err != nil {
			return fail(err)
		}
		if changed {

			newPrev = nil
		}
	}
	if newPrev != nil {
		m.log.Debug("omemo session archived", "event", "omemo_session_archived", "jk", m.st.logJK(in.Sender), "device_id", sid, "version", v, "n", len(newPrev))
	}
	if promoted >= 0 {
		m.log.Debug("omemo session promoted", "event", "omemo_session_promoted", "jk", m.st.logJK(in.Sender), "device_id", sid, "version", v, "index", promoted)
	}
	state, err := s.MarshalBinary()
	if err != nil {
		return fail(err)
	}
	var pend *Op
	if e.Payload != nil {
		op := m.st.pendingOp(pendKey, omemoPending{Written: m.now(), ID: in.ID, OriginID: in.OriginID,
			Device: sid, Version: v, IK: ik, Children: res.Children})
		pend = &op
		res.Pending = pendKey
	}
	if err := m.st.putSession(v, in.Sender, sid, state, newPrev, d.UsedPreKey, hide, pend); err != nil {
		return fail(err)
	}

	if err := m.st.setLearned(in.Sender, sid, v, ik); err != nil {
		m.log.Debug("omemo version not learned", "event", "omemo_version_learn_skipped", "jk", m.st.logJK(in.Sender), "device_id", sid, "version", v, "reason", "store", "err", err)
	}
	m.noteSeen(in.Sender, sid, in.Sent)
	if res.Trust, err = m.st.trust(in.Sender, ik); err != nil {
		return fail(err)
	}
	return res, nil
}

func (m *omemoManager) dropPending(key []byte) {
	if err := m.st.deletePending(key); err != nil {
		m.log.Debug("omemo pending delete failed", "event", "omemo_pending_delete_failed", "err", err)
		return
	}
	m.log.Debug("omemo pending deleted", "event", "omemo_pending_deleted")
}

func (m *omemoManager) sweepPending(room string, allRooms bool, before time.Time) {
	scope, prefix := "account", m.st.pendPrefix("")
	switch {
	case allRooms:
		scope, prefix = "rooms", []byte(omemoPendPrefix+"r")
	case room != "":
		scope, prefix = "room", m.st.pendPrefix(room)
	}
	n, err := m.st.sweepPending(prefix, before)
	if err != nil {
		m.log.Debug("omemo pending sweep failed", "event", "omemo_pending_sweep_failed", "err", err)
		return
	}
	if n > 0 {
		m.log.Debug("omemo pending swept", "event", "omemo_pending_swept", "scope", scope, "n", n)
	}
}

func (m *omemoManager) resetSession(ctx context.Context, bare string, rid uint32) ([]Version, error) {
	unlock := m.lockBares(bare)
	var have []Version
	for _, be := range m.backends {
		if _, err := m.st.session(be.version(), bare, rid); err == nil {
			have = append(have, be.version())
		} else if !errors.Is(err, ErrNotFound) {
			unlock()
			return nil, err
		}
	}
	unlock()
	if len(have) == 0 {
		return nil, ErrNoSession
	}

	own := m.ownDev()
	addrs := make([]omemoAddr, len(have))
	for i, v := range have {
		addrs[i] = omemoAddr{v, bare, rid}
	}
	fetched := m.fetchBundles(ctx, addrs)
	bundles := make(map[Version]omemo.Bundle, len(have))
	for _, v := range have {
		f := fetched[omemoAddr{v, bare, rid}]
		if f.err != nil {
			return nil, f.err
		}
		bundles[v] = f.b
	}

	defer m.lockBares(bare)()
	done := make([]Version, 0, len(have))
	for _, v := range have {
		be := m.backend(v)
		s, err := be.newSession(own.IK, bundles[v])
		if err != nil {
			return done, err
		}
		if _, err := m.setIK(bare, rid, s.PeerIdentity()); err != nil {
			return done, err
		}

		var newPrev [][]byte
		cur, err := m.st.session(v, bare, rid)
		switch {
		case err == nil:
			prevRaw, perr := m.st.prevSessions(v, bare, rid)
			if perr != nil {
				return done, perr
			}
			newPrev = slices.Concat([][]byte{cur}, prevRaw)
		case !errors.Is(err, ErrNotFound):
			return done, err
		}
		state, err := s.MarshalBinary()
		if err != nil {
			return done, err
		}
		if err := m.st.putSession(v, bare, rid, state, newPrev, 0, nil, nil); err != nil {
			return done, err
		}
		m.log.Debug("omemo session reset", "event", "omemo_session_reset", "jk", m.st.logJK(bare), "device_id", rid, "version", v)
		done = append(done, v)
	}
	return done, nil
}
