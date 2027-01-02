// SPDX-License-Identifier: AGPL-3.0-only

package bisat

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"time"

	"github.com/confund0/siproxygo-lib/internal/omemo"
	"github.com/confund0/siproxygo-lib/internal/xmpp/jid"
)

type Trust int

const (
	TrustUndecided Trust = iota
	TrustTrusted
	TrustUntrusted
	TrustVerified
)

func (t Trust) String() string {
	switch t {
	case TrustUndecided:
		return "undecided"
	case TrustTrusted:
		return "trusted"
	case TrustUntrusted:
		return "untrusted"
	case TrustVerified:
		return "verified"
	}
	return "unknown"
}

type Version uint8

const (
	VersionNone    Version = 0
	VersionAxolotl Version = 1
	VersionOMEMO2  Version = 2
)

type Device struct {
	JID         string
	ID          uint32
	Fingerprint string
	Trust       Trust
	Active      bool
	Label       string
	LastSeen    time.Time
}

func (c *Client) OwnFingerprint() string {
	if c.omemo == nil {
		return ""
	}
	m := c.omemo
	m.mu.Lock()
	ik := m.own.IK.Public()
	m.mu.Unlock()
	curve, err := omemo.CurveIdentity(ik)
	if err == nil {
		var fp string
		if fp, err = omemo.Fingerprint(curve); err == nil {
			return fp
		}
	}
	c.log.Debug("omemo own fingerprint failed", "event", "omemo_fingerprint_failed", "err", err)
	return ""
}

func (c *Client) fingerprint(ik []byte) string {
	if ik == nil {
		return ""
	}
	fp, err := omemo.Fingerprint(ik)
	if err != nil {
		c.log.Debug("omemo fingerprint failed", "event", "omemo_fingerprint_failed", "err", err)
		return ""
	}
	return fp
}

func (c *Client) OMEMODeviceID() uint32 {
	if c.omemo == nil {
		return 0
	}
	c.omemo.mu.Lock()
	defer c.omemo.mu.Unlock()
	return c.omemo.own.DeviceID
}

func (c *Client) Devices(ctx context.Context, jid string) ([]Device, error) {
	if err := c.offErr("devices", FeatureOMEMO); err != nil {
		return nil, err
	}
	bare, err := bareOf(jid)
	if err != nil {
		return nil, fmt.Errorf("bisat: devices: address: %w: %w", err, ErrInvalidArgument)
	}
	c.watchDevices(bare)
	m := c.omemo
	unlock := m.lockBares(bare)
	devs, err := m.st.devices(bare)
	unlock()
	if err != nil {
		return nil, err
	}

	listed := slices.ContainsFunc(devs, func(d omemoDevice) bool {
		return slices.ContainsFunc(d.Versions, func(e omemoEntry) bool { return e.Active })
	})
	if !listed {
		if err := c.refreshDevices(ctx, bare); err != nil {
			return nil, err
		}
	}
	if err := c.fetchKeys(ctx, bare); err != nil {
		return nil, err
	}
	c.flushDevices()
	defer m.lockBares(bare)()
	return m.publicDevices(bare)
}

func (c *Client) KnownDevices(jid string) ([]Device, error) {
	if err := c.offErr("known devices", FeatureOMEMO); err != nil {
		return nil, err
	}
	bare, err := bareOf(jid)
	if err != nil {
		return nil, fmt.Errorf("bisat: known devices: address: %w: %w", err, ErrInvalidArgument)
	}
	m := c.omemo
	defer m.lockBares(bare)()
	return m.publicDevices(bare)
}

func (c *Client) fetchKeys(ctx context.Context, bare string) error {
	m := c.omemo
	unlock := m.lockBares(bare)
	devs, err := m.st.devices(bare)
	unlock()
	if err != nil {
		return err
	}
	m.mu.Lock()
	failed := maps.Clone(m.keyFailed)
	own := m.own
	m.mu.Unlock()
	pending := make([]omemoDevice, 0, len(devs))
	addrs := make([]omemoAddr, 0, len(devs))
	for _, d := range devs {
		vs := versionCandidates(d, m.backends)
		if d.IK != nil || len(vs) == 0 || bare == m.bare && d.ID == own.DeviceID {
			continue
		}
		a := omemoAddr{vs[0], bare, d.ID}
		if failed[a] {
			c.log.Debug("omemo bundle key skipped", "event", "omemo_bundle_ik_skipped", "jk", m.st.logJK(bare), "device_id", d.ID, "version", vs[0], "reason", "failed_before")
			continue
		}
		pending = append(pending, d)
		addrs = append(addrs, a)
	}
	fetched := m.fetchBundles(ctx, addrs)
	for i, d := range pending {
		a := addrs[i]
		f := fetched[a]
		var ik []byte
		err := f.err
		if err == nil {
			if ik, err = m.backend(a.v).bundleIdentity(f.b); err != nil {
				err = fmt.Errorf("%w: %w", errOmemoLocal, err)
			}
		}
		if err != nil {
			c.log.Debug("omemo bundle key failed", "event", "omemo_bundle_ik_failed", "jk", m.st.logJK(bare), "device_id", d.ID, "version", a.v, "err", err)
			m.noteFailed(a, err)
			continue
		}
		if err := m.setNewIK(bare, d.ID, ik); err != nil {
			return err
		}
	}
	return nil
}

func (m *omemoManager) setNewIK(bare string, rid uint32, ik []byte) error {
	defer m.lockBares(bare)()
	devs, err := m.st.devices(bare)
	if err != nil {
		return err
	}
	if i, ok := findDevice(devs, rid); !ok || devs[i].IK != nil {
		return nil
	}
	_, err = m.setIK(bare, rid, ik)
	return err
}

func (c *Client) SetTrust(jid string, id uint32, t Trust) error {
	if err := c.offErr("set trust", FeatureOMEMO); err != nil {
		return err
	}
	bare, err := bareOf(jid)
	if err != nil {
		return fmt.Errorf("bisat: set trust: address: %w: %w", err, ErrInvalidArgument)
	}
	if t < TrustUndecided || t > TrustVerified {
		return fmt.Errorf("bisat: set trust: trust %d out of range: %w", t, ErrInvalidArgument)
	}
	m := c.omemo
	unlock := m.lockBares(bare)
	err = m.st.setTrust(bare, id, omemoTrust(t))
	unlock()
	if err == nil {
		m.markDirty(bare)
	}
	if errors.Is(err, errOMEMOUnknownDevice) {
		return fmt.Errorf("bisat: set trust: %w", ErrNotFound)
	}
	if err != nil {
		return fmt.Errorf("bisat: set trust: %w", err)
	}
	c.flushDevices()
	return nil
}

func (c *Client) VerifyFingerprint(jid string, id uint32, fp string) (verifiedNow bool, err error) {
	if err := c.offErr("verify fingerprint", FeatureOMEMO); err != nil {
		return false, err
	}
	bare, err := bareOf(jid)
	if err != nil {
		return false, fmt.Errorf("bisat: verify fingerprint: address: %w: %w", err, ErrInvalidArgument)
	}
	if id == 0 || id > omemoMaxID {
		return false, fmt.Errorf("bisat: verify fingerprint: device id %d out of range: %w", id, ErrInvalidArgument)
	}
	ik, ok := parseFingerprint(fp)
	if !ok {
		return false, fmt.Errorf("bisat: verify fingerprint: fingerprint: %w", ErrInvalidArgument)
	}
	m := c.omemo
	unlock := m.lockBares(bare)
	outcome, verifiedNow, mismatch, werr := m.verifyFingerprint(bare, id, ik)
	unlock()
	if werr != nil {
		return false, fmt.Errorf("bisat: verify fingerprint: %w", werr)
	}
	c.log.Debug("omemo fingerprint verify", "event", "omemo_fingerprint_verify", "jk", m.st.logJK(bare), "device_id", id, "outcome", outcome)
	c.flushDevices()
	if mismatch {
		return false, fmt.Errorf("bisat: verify fingerprint: %w", ErrFingerprintMismatch)
	}
	return verifiedNow, nil
}

func (m *omemoManager) verifyFingerprint(bare string, id uint32, ik []byte) (outcome string, verifiedNow, mismatch bool, err error) {
	verify := func(curIK []byte) (string, bool, bool, error) {
		if !bytes.Equal(curIK, ik) {
			return "mismatch", false, true, nil
		}
		t, err := m.st.trust(bare, curIK)
		if err != nil {
			return "", false, false, err
		}
		if t != trustVerified {
			if err := m.st.s.batch([]Op{m.st.trustOp(bare, curIK, trustVerified)}); err != nil {
				return "", false, false, err
			}
			m.markDirty(bare)
		}
		return "verified", true, false, nil
	}
	if own := m.ownDev(); bare == m.bare && id == own.DeviceID {
		curve, err := omemo.CurveIdentity(own.IK.Public())
		if err != nil {
			return "", false, false, err
		}
		return verify(curve)
	}
	devs, err := m.st.devices(bare)
	if err != nil {
		return "", false, false, err
	}
	if i, found := findDevice(devs, id); found && devs[i].IK != nil {
		return verify(devs[i].IK)
	}
	changed, err := m.st.pin(bare, id, ik)
	if err != nil {
		return "", false, false, err
	}
	if changed {
		m.markDirty(bare)
		return "pinned", false, false, nil
	}
	return "pin_same", false, false, nil
}

func (c *Client) ResetSession(ctx context.Context, jid string, id uint32) error {
	if err := c.offErr("reset session", FeatureOMEMO); err != nil {
		return err
	}
	bare, err := bareOf(jid)
	if err != nil {
		return fmt.Errorf("bisat: reset session: address: %w: %w", err, ErrInvalidArgument)
	}
	versions, err := c.omemo.resetSession(ctx, bare, id)
	if err != nil {
		return fmt.Errorf("bisat: reset session: %w", err)
	}
	c.flushDevices()
	c.mu.Lock()
	sess := c.sess
	c.mu.Unlock()
	if sess == nil {
		return fmt.Errorf("bisat: reset session: %w", ErrNotConnected)
	}

	var sendErr error
	for _, v := range versions {
		if err := c.sendEmpty(ctx, sess, omemoAddr{v, bare, id}, "reset"); err != nil && sendErr == nil {
			sendErr = err
		}
	}
	if sendErr != nil {
		return fmt.Errorf("bisat: reset session: %w", sendErr)
	}
	return nil
}

func (c *Client) ClearOtherDevices(ctx context.Context) error {
	if err := c.offErr("clear other devices", FeatureOMEMO); err != nil {
		return err
	}
	c.mu.Lock()
	sess, wipe, sessCtx := c.sess, c.omemoWipe, c.sessCtx
	c.mu.Unlock()
	if sess == nil {
		return fmt.Errorf("bisat: clear other devices: %w", ErrNotConnected)
	}
	done := make(chan error, 1)
	select {
	case wipe <- omemoWipeReq{ctx: ctx, done: done}:
	case <-ctx.Done():
		return ctx.Err()
	case <-sessCtx.Done():
		return fmt.Errorf("bisat: clear other devices: %w", ErrNotConnected)
	}
	select {
	case err := <-done:
		if err != nil {
			return fmt.Errorf("bisat: clear other devices: %w", err)
		}
		return nil
	case <-ctx.Done():
		return ctx.Err()
	case <-sessCtx.Done():
		return fmt.Errorf("bisat: clear other devices: %w", ErrNotConnected)
	}
}

func (c *Client) RemoveDevices(ctx context.Context, ids []uint32) error {
	if err := c.offErr("remove devices", FeatureOMEMO); err != nil {
		return err
	}
	if len(ids) == 0 {
		c.log.Debug("remove devices refused", "event", "omemo_remove_devices_refused", "reason", "no ids")
		return fmt.Errorf("bisat: remove devices: no ids: %w", ErrInvalidArgument)
	}
	if own := c.omemo.ownDev().DeviceID; slices.Contains(ids, own) {
		c.log.Debug("remove devices refused", "event", "omemo_remove_devices_refused", "reason", "own device id")
		return fmt.Errorf("bisat: remove devices: own device id %d: %w", own, ErrInvalidArgument)
	}
	c.mu.Lock()
	sess, wipe, sessCtx := c.sess, c.omemoWipe, c.sessCtx
	c.mu.Unlock()
	if sess == nil {
		return fmt.Errorf("bisat: remove devices: %w", ErrNotConnected)
	}
	done := make(chan error, 1)
	select {
	case wipe <- omemoWipeReq{ctx: ctx, done: done, drop: slices.Compact(slices.Sorted(slices.Values(ids)))}:
	case <-ctx.Done():
		return ctx.Err()
	case <-sessCtx.Done():
		return fmt.Errorf("bisat: remove devices: %w", ErrNotConnected)
	}
	select {
	case err := <-done:
		if err != nil {
			return fmt.Errorf("bisat: remove devices: %w", err)
		}
		return nil
	case <-ctx.Done():
		return ctx.Err()
	case <-sessCtx.Done():
		return fmt.Errorf("bisat: remove devices: %w", ErrNotConnected)
	}
}

func (c *Client) RemoveOwnDevice(ctx context.Context) error {
	if c.off[FeatureOMEMO] {
		return c.offErr("remove own device", FeatureOMEMO)
	}
	c.mu.Lock()
	sess, wipe, sessCtx := c.sess, c.omemoWipe, c.sessCtx
	c.mu.Unlock()
	if sess == nil {
		return fmt.Errorf("bisat: remove own device: %w", ErrNotConnected)
	}
	c.omemoRemoved.Store(true)
	c.log.Debug("omemo remove start", "event", "omemo_remove_start", "device_id", c.omemo.ownDev().DeviceID)
	done := make(chan error, 1)
	select {
	case wipe <- omemoWipeReq{ctx: ctx, done: done, remove: true}:
	case <-ctx.Done():
		return ctx.Err()
	case <-sessCtx.Done():
		return fmt.Errorf("bisat: remove own device: %w", ErrNotConnected)
	}
	select {
	case err := <-done:
		if err != nil {
			return fmt.Errorf("bisat: remove own device: %w", err)
		}
		return nil
	case <-ctx.Done():
		return ctx.Err()
	case <-sessCtx.Done():
		return fmt.Errorf("bisat: remove own device: %w", ErrNotConnected)
	}
}

func (c *Client) flushDevices() {
	c.flushMu.Lock()
	defer c.flushMu.Unlock()
	m := c.omemo
	m.mu.Lock()
	dirty := m.dirty
	m.dirty = nil
	mismatch := m.mismatch
	m.mismatch = nil
	m.mu.Unlock()
	var evs []DevicesChanged
	for _, bare := range slices.Sorted(maps.Keys(dirty)) {
		unlock := m.lockBares(bare)
		devs, err := m.publicDevices(bare)
		unlock()
		if err != nil {
			c.log.Debug("omemo devices not read", "event", "omemo_devices_failed", "jk", m.st.logJK(bare), "err", err)
			continue
		}
		evs = append(evs, DevicesChanged{JID: bare, Devices: devs})
	}
	if len(evs) == 0 && len(mismatch) == 0 {
		return
	}
	c.mu.Lock()
	for _, e := range evs {
		c.emit(e)
	}
	for _, e := range mismatch {
		c.emit(e)
	}
	c.mu.Unlock()
}

func bareOf(s string) (string, error) {
	j, err := jid.Parse(s)
	if err != nil {
		return "", err
	}
	return j.Bare().String(), nil
}

func (m *omemoManager) publicDevices(bare string) ([]Device, error) {
	devs, err := m.st.devices(bare)
	if err != nil {
		return nil, err
	}
	out := make([]Device, 0, len(devs))
	for _, d := range devs {
		pd, err := m.publicDevice(bare, d)
		if err != nil {
			return nil, err
		}
		out = append(out, pd)
	}
	return out, nil
}

func (m *omemoManager) publicDevice(bare string, d omemoDevice) (Device, error) {
	own := m.ownDev()
	pd := Device{JID: bare, ID: d.ID, Active: slices.ContainsFunc(d.Versions, func(e omemoEntry) bool { return e.Active }), Label: m.st.cachedLabel(bare, d), LastSeen: m.lastSeen(bare, d.ID)}
	if bare == m.bare && d.ID == own.DeviceID {

		pd.Label = m.label
	}
	ik := d.IK
	if ik == nil && bare == m.bare && d.ID == own.DeviceID {

		var err error
		if ik, err = omemo.CurveIdentity(own.IK.Public()); err != nil {
			return Device{}, err
		}
	}
	if ik != nil {
		var err error
		if pd.Fingerprint, err = omemo.Fingerprint(ik); err != nil {
			return Device{}, err
		}
		t, err := m.st.trust(bare, ik)
		if err != nil {
			return Device{}, err
		}
		pd.Trust = t.public()
	} else if d.Pin != nil {
		var err error
		if pd.Fingerprint, err = omemo.Fingerprint(d.Pin); err != nil {
			return Device{}, err
		}
		pt, err := m.st.trust(bare, d.Pin)
		if err != nil {
			return Device{}, err
		}

		pd.Trust = TrustVerified
		if pt == trustUntrusted || pt == trustTrusted || pt == trustVerified {
			pd.Trust = pt.public()
		}
	}
	return pd, nil
}
