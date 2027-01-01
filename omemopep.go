// SPDX-License-Identifier: AGPL-3.0-only

package bisat

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/confund0/siproxygo-lib/internal/omemo"
)

const (
	deviceListItem   = "current"
	omemoSyncTimeout = 30 * time.Second
	omemoMaxSyncRuns = 3
	omemoMaxLabel    = 52
)

func checkDeviceLabel(s string) string {
	if s == "" {
		return ""
	}
	if !utf8.ValidString(s) {
		return "not UTF-8"
	}
	n := 0
	for _, r := range s {
		if unicode.IsControl(r) {
			return "control character"
		}
		n++
	}
	if n > omemoMaxLabel {
		return "over 52 code points"
	}
	return ""
}

func (c *Client) fetchBundle(ctx context.Context, v Version, bare string, rid uint32) (omemo.Bundle, error) {
	be := c.omemo.backend(v)
	node, item := be.bundleItem(rid)
	query := be.bundleFetchID(rid)
	items, err := c.pepItems(ctx, bare, node, query, 0)
	if err != nil {
		return omemo.Bundle{}, err
	}
	it, ok := c.pickItem(items, item, query, bare, "omemo_bundle_items")
	if !ok {
		return omemo.Bundle{}, fmt.Errorf("bisat: omemo bundle %d: %w", rid, ErrNotFound)
	}
	b, err := be.parseBundle(it.Payload)
	if err != nil {
		return omemo.Bundle{}, fmt.Errorf("bisat: omemo bundle %d: %w: %w", rid, errOmemoLocal, err)
	}
	return b, nil
}

func (c *Client) pickItem(items []pepItem, want, query, bare, event string) (it pepItem, ok bool) {
	if i := slices.IndexFunc(items, func(it pepItem) bool { return it.ID == want }); i >= 0 {
		return items[i], true
	}
	if query != "" || len(items) == 0 {
		return pepItem{}, false
	}
	if len(items) > 1 {
		c.log.Debug("omemo node has more items", "event", event, "jk", c.omemo.st.logJK(bare), "items", len(items))
	}
	return items[0], true
}

func (c *Client) fetchDeviceList(ctx context.Context, be omemoBackend, bare string) ([]omemo.ListedDevice, error) {
	items, err := c.pepItems(ctx, bare, be.devicesNode(), "", 0)
	var se *StanzaError
	if errors.As(err, &se) && se.Condition == "item-not-found" {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	it, ok := c.pickItem(items, deviceListItem, "", bare, "omemo_device_list_items")
	if !ok {
		return nil, nil
	}
	return be.parseDevices(it.Payload)
}

func (c *Client) applyDevices(v Version, bare string, l []omemo.ListedDevice) (bool, error) {
	m := c.omemo
	own := m.ownDev().DeviceID
	hasOwn := slices.ContainsFunc(l, func(d omemo.ListedDevice) bool { return d.ID == own })
	unlock := m.lockBares(bare)
	capOwn := uint32(0)
	if bare == m.bare {
		capOwn = own
	}
	_, changed, err := m.st.applyDeviceList(bare, v, l, capOwn)
	if changed {

		m.mu.Lock()
		maps.DeleteFunc(m.keyFailed, func(a omemoAddr, _ bool) bool { return a.bare == bare })
		m.mu.Unlock()
	}
	var devs []Device
	if err == nil && changed {
		devs, err = m.publicDevices(bare)
	}
	unlock()
	if err != nil {
		c.log.Debug("omemo device list not stored", "event", "omemo_device_list_failed", "jk", m.st.logJK(bare), "err", err)
		return hasOwn, err
	}
	if changed {
		c.mu.Lock()
		c.emit(DevicesChanged{JID: bare, Devices: devs})
		c.mu.Unlock()
	}
	return hasOwn, nil
}

func (c *Client) refreshDevices(ctx context.Context, bare string) error {
	for _, be := range c.omemo.backends {
		l, err := c.fetchDeviceList(ctx, be, bare)
		if err != nil {
			return err
		}
		if _, err := c.applyDevices(be.version(), bare, l); err != nil {
			return err
		}
	}
	c.markFresh(bare)
	return nil
}

type devFetch struct {
	done chan struct{}
	err  error
}

func (c *Client) devicesFetch(bare string) *devFetch {
	if f := c.omemoFetches[bare]; f != nil {
		return f
	}
	f := &devFetch{done: make(chan struct{})}
	c.omemoFetches[bare] = f
	c.goSess("omemo device list fetch", func(ctx context.Context) {

		defer func() {
			c.mu.Lock()
			if c.omemoFetches[bare] == f {
				delete(c.omemoFetches, bare)
			}
			c.mu.Unlock()
			close(f.done)
		}()
		f.err = errors.New("bisat: device list fetch ended with a panic")
		f.err = c.refreshDevices(ctx, bare)
	})
	return f
}

func (c *Client) markFresh(bare string) {
	c.mu.Lock()
	c.omemoRefreshed[bare] = true
	c.mu.Unlock()
	c.log.Debug("omemo device list fresh", "event", "omemo_device_list_fresh", "jk", c.omemo.st.logJK(bare))
}

func (c *Client) watchDevices(bare string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.sess == nil || bare == c.omemo.bare {
		return
	}
	if c.omemoWatched[bare] {
		return
	}
	if _, decided := c.omemoWatched[bare]; !decided && !c.contactsReady {

		c.log.Debug("omemo device list watch", "event", "omemo_device_list_watch", "jk", c.omemo.st.logJK(bare), "result", "deferred", "reason", "roster")
		return
	}
	sub := c.contacts[bare]
	notified := sub == "to" || sub == "both"
	if notified {
		if _, ok := c.omemoWatched[bare]; !ok {
			c.omemoWatched[bare] = false
			c.log.Debug("omemo device list watch", "event", "omemo_device_list_watch", "jk", c.omemo.st.logJK(bare), "result", "skipped", "reason", "presence")
		}
		return
	}
	c.omemoWatched[bare] = true
	backends := c.omemo.backends
	c.goSess("omemo device list subscribe", func(ctx context.Context) {
		for _, be := range backends {
			node := be.devicesNode()
			result := "ok"
			err := c.subscribeDevices(ctx, bare, node)
			if err != nil {
				result = "failed"
			}
			c.log.Debug("omemo device list watch", "event", "omemo_device_list_watch", "jk", c.omemo.st.logJK(bare), "node", node, "result", result, "err", err)
		}
	})
}

func (c *Client) devicePushAllowed(bare string) bool {
	if bare == c.omemo.bare {
		return true
	}
	c.mu.Lock()
	_, inRoster := c.contacts[bare]
	watched := c.omemoWatched[bare]
	c.mu.Unlock()
	if inRoster || watched {
		return true
	}
	return c.roomPeer(bare)
}

func (c *Client) deviceListHandler(be omemoBackend) pepHandler {
	return func(e pepEvent) {
		if c.omemoRemoved.Load() {

			c.log.Debug("omemo device list push dropped", "event", "omemo_push_dropped", "reason", "removed")
			return
		}
		if !c.devicePushAllowed(e.From) {
			c.log.Debug("omemo device list push dropped", "event", "omemo_push_dropped", "jk", c.omemo.st.logJK(e.From), "reason", "stranger")
			return
		}
		var l []omemo.ListedDevice
		if len(e.Items) > 0 {

			j := len(e.Items) - 1
			for j >= 0 && e.Items[j].Payload == "" {
				j--
			}
			if j < 0 {
				c.mu.Lock()
				c.goSess("omemo device list refresh", func(ctx context.Context) {
					l, err := c.fetchDeviceList(ctx, be, e.From)
					if err != nil {
						c.log.Debug("omemo device list refresh failed", "event", "omemo_device_list_failed", "jk", c.omemo.st.logJK(e.From), "err", err)
						return
					}
					c.applyDeviceEvent(be, e.From, l)
				})
				c.mu.Unlock()
				return
			}
			var err error
			if l, err = be.parseDevices(e.Items[j].Payload); err != nil {
				c.log.Debug("omemo device list dropped", "event", "omemo_device_list_dropped", "jk", c.omemo.st.logJK(e.From), "err", err)
				return
			}
		}

		c.applyDeviceEvent(be, e.From, l)
	}
}

func (c *Client) applyDeviceEvent(be omemoBackend, bare string, l []omemo.ListedDevice) {
	hasOwn, err := c.applyDevices(be.version(), bare, l)
	if err != nil {
		return
	}

	if bare != c.jid.Bare().String() {
		return
	}
	if c.omemoRemoved.Load() {

		if hasOwn {
			c.log.Debug("omemo own list after removal", "event", "omemo_removed_listed")
		}
		return
	}
	if !hasOwn {
		c.log.Debug("omemo own device id missing", "event", "omemo_own_id_missing")
		c.kickOMEMO()
		return
	}
	if be.version() != omemoV2 {
		return
	}
	m := c.omemo
	m.mu.Lock()
	own := m.own
	m.mu.Unlock()
	i := slices.IndexFunc(l, func(d omemo.ListedDevice) bool { return d.ID == own.DeviceID })
	if i < 0 || !ownLabelCurrent(l[i], own, m.label) {
		c.log.Debug("omemo own label stale", "event", "omemo_own_label_stale")
		c.kickOMEMO()
	}
}

func (c *Client) kickOMEMO() {
	c.mu.Lock()
	kick := c.omemoKick
	c.mu.Unlock()
	select {
	case kick <- struct{}{}:
	default:
	}
}

type omemoWipeReq struct {
	ctx    context.Context
	done   chan error
	remove bool
	drop   []uint32
}

func (c *Client) omemoWorker(ctx context.Context, kick <-chan struct{}, wipe <-chan omemoWipeReq) {
	published := map[Version]omemo.Bundle{}
	tick := time.NewTicker(c.omemo.keyCheck)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-kick:
			if c.omemoRemoved.Load() {
				c.log.Debug("omemo removed", "event", "omemo_removed_skip")
				continue
			}
			c.omemoSync(ctx, published, false, nil)
		case <-tick.C:
			if c.omemoRemoved.Load() {
				continue
			}
			c.omemoSync(ctx, published, false, nil)
		case req := <-wipe:
			rctx, cancel := context.WithCancel(ctx)
			stop := context.AfterFunc(req.ctx, cancel)
			var err error
			switch {
			case req.remove:
				err = c.omemoRemove(rctx)
			case c.omemoRemoved.Load():
				err = fmt.Errorf("omemo removed: %w", ErrNotAllowed)
			default:
				err = c.omemoSync(rctx, published, req.drop == nil, req.drop)
			}
			stop()
			cancel()
			req.done <- err
		}
	}
}

func (c *Client) omemoSync(ctx context.Context, published map[Version]omemo.Bundle, wipe bool, drop []uint32) error {
	ctx, cancel := context.WithTimeout(ctx, omemoSyncTimeout)
	defer cancel()
	ok := false
	defer func() {

		c.mu.Lock()
		first := !c.omemoOwnLogged
		c.omemoOwnLogged = true
		c.omemoSynced = ok
		var vs string
		if first {

			ids := make([]string, len(c.omemo.backends))
			for i, be := range c.omemo.backends {
				ids[i] = strconv.Itoa(int(be.version()))
			}
			vs = strings.Join(ids, ",")
		}
		c.mu.Unlock()
		if ok {
			c.log.Debug("omemo sync done", "event", "omemo_sync_ok")
		}
		if first {

			c.log.Debug("omemo own device", "event", "omemo_own_device", "device_id", c.omemo.ownDev().DeviceID, "versions", vs)
		}
	}()
	for range omemoMaxSyncRuns {
		c.log.Debug("omemo sync", "event", "omemo_sync_start")
		clash, err := c.omemoSyncRun(ctx, published, wipe, drop)
		if err != nil {
			c.log.Debug("omemo sync failed", "event", "omemo_sync_failed", "err", err)
			return err
		}
		if !clash {
			ok = true
			c.markFresh(c.jid.Bare().String())
			return nil
		}
		clear(published)
	}
	c.log.Debug("omemo sync stopped", "event", "omemo_sync_failed", "reason", "device_id_clash", "runs", omemoMaxSyncRuns)
	return fmt.Errorf("bisat: omemo sync: device id clash after %d runs", omemoMaxSyncRuns)
}

func (c *Client) omemoSyncRun(ctx context.Context, published map[Version]omemo.Bundle, wipe bool, drop []uint32) (clash bool, err error) {
	m := c.omemo
	bare := c.jid.Bare().String()
	for _, be := range m.backends {
		v := be.version()
		list, err := c.fetchDeviceList(ctx, be, bare)
		if err != nil {
			return false, err
		}
		if _, err := c.applyDevices(v, bare, list); err != nil {
			return false, err
		}

		if err := m.maintain(v); err != nil {
			return false, err
		}
		ours, err := m.bundle(v)
		if err != nil {
			return false, err
		}
		m.mu.Lock()
		own := m.own
		m.mu.Unlock()

		pub, ok := published[v]
		if !ok {
			got, err := c.fetchBundle(ctx, v, bare, own.DeviceID)
			switch {
			case err != nil:

				c.log.Debug("omemo own bundle not fetched", "event", "omemo_bundle_missing", "version", v, "err", err)
			case !bytes.Equal(got.IK, ours.IK):

				m.mu.Lock()
				defer m.mu.Unlock()
				if own, err = m.st.newDeviceID(own); err != nil {
					return false, err
				}
				m.own = own
				return true, nil
			default:
				pub, ok = got, true
			}
		}
		if ok && sameBundle(pub, ours) {
			c.log.Debug("omemo bundle same", "event", "omemo_bundle_same", "version", v)
		} else {
			node, item := be.bundleItem(own.DeviceID)
			payload, err := be.bundlePayload(ours)
			if err != nil {
				return false, err
			}
			if _, err := c.publishPEP(ctx, node, item, payload, be.bundleOpts()); err != nil {
				return false, err
			}
			c.log.Debug("omemo bundle published", "event", "omemo_bundle_published", "version", v, "prekeys", len(ours.PreKeys))
		}
		published[v] = ours

		want := list
		var gone []uint32
		dropped := 0
		switch {
		case wipe:
			want = []omemo.ListedDevice{{ID: own.DeviceID}}
			if v == omemoV2 {
				e, _ := ownEntry(list, own, m.label)
				want = []omemo.ListedDevice{e}
			}
			removed := 0
			for _, d := range list {
				if d.ID != own.DeviceID {
					removed++
				}
			}
			c.log.Debug("omemo wipe", "event", "omemo_wipe_decision", "version", v,
				"published", !sameDevices(list, want), "removed", removed)
		default:
			gone = m.goneIDs(v)
			want = slices.DeleteFunc(slices.Clone(list), func(d omemo.ListedDevice) bool {
				return slices.Contains(gone, d.ID) || slices.Contains(drop, d.ID)
			})
			for _, id := range gone {
				if slices.ContainsFunc(list, func(d omemo.ListedDevice) bool { return d.ID == id }) {
					dropped++
					c.log.Debug("omemo own device dropped", "event", "omemo_own_device_dropped", "version", v, "device_id", id)
				}
			}
			n := 0
			for _, id := range drop {
				if id != own.DeviceID && slices.ContainsFunc(list, func(d omemo.ListedDevice) bool { return d.ID == id }) {
					n++
				}
			}
			dropped += n
			if len(drop) > 0 {
				c.log.Debug("omemo remove devices", "event", "omemo_remove_devices_decision", "version", v, "removed", n, "not_listed", len(drop)-n)
			}
			if v == omemoV2 {
				e, current := ownEntry(list, own, m.label)
				if !current && slices.ContainsFunc(list, func(d omemo.ListedDevice) bool { return d.ID == own.DeviceID }) {
					c.log.Debug("omemo own label stale", "event", "omemo_own_label_stale", "version", v)
				}
				if i := slices.IndexFunc(want, func(d omemo.ListedDevice) bool { return d.ID == own.DeviceID }); i >= 0 {
					want[i] = e
				} else {
					want = append(want, e)
				}
			} else if !slices.ContainsFunc(want, func(d omemo.ListedDevice) bool { return d.ID == own.DeviceID }) {
				want = append(want, omemo.ListedDevice{ID: own.DeviceID})
			}
		}
		if sameDevices(list, want) {
			m.goneDone(v, gone)
			continue
		}
		payload, err := be.devicesPayload(want)
		if err != nil {
			return false, err
		}
		if _, err := c.publishPEP(ctx, be.devicesNode(), deviceListItem, payload, be.devicesOpts()); err != nil {
			return false, err
		}
		c.log.Debug("omemo device list published", "event", "omemo_device_list_published", "version", v, "devices", len(want))
		m.goneDone(v, gone)
		if wipe || dropped > 0 {
			if wipe {
				m.goneDone(v, m.goneIDs(v))
			}

			if _, err := c.applyDevices(v, bare, want); err != nil {
				return false, err
			}
		}
	}
	return false, nil
}

func (c *Client) omemoRemove(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, omemoSyncTimeout)
	defer cancel()
	m := c.omemo
	bare := c.jid.Bare().String()
	own := m.ownDev().DeviceID
	for _, be := range m.backends {
		v := be.version()
		list, err := c.fetchDeviceList(ctx, be, bare)
		if err != nil {
			return err
		}
		listed := slices.ContainsFunc(list, func(d omemo.ListedDevice) bool { return d.ID == own })
		if listed {
			want := slices.DeleteFunc(slices.Clone(list), func(d omemo.ListedDevice) bool { return d.ID == own })
			payload, err := be.devicesPayload(want)
			if err != nil {
				return err
			}
			if _, err := c.publishPEP(ctx, be.devicesNode(), deviceListItem, payload, be.devicesOpts()); err != nil {
				return err
			}
			if _, err := c.applyDevices(v, bare, want); err != nil {
				return err
			}
		}
		node, item := be.bundleItem(own)
		if v == omemoAxolotl {
			if err := c.deletePEPNode(ctx, node); err != nil {
				return err
			}
		} else if err := c.retractPEP(ctx, node, item); err != nil {
			var se *StanzaError
			if !errors.As(err, &se) || se.Condition != "item-not-found" {
				return err
			}
		}
		c.log.Debug("omemo device removed", "event", "omemo_device_removed", "version", v, "listed", listed)
	}
	return nil
}

func sameDevices(a, b []omemo.ListedDevice) bool {
	if len(a) != len(b) {
		return false
	}
	left := make(map[omemo.ListedDevice]int, len(a))
	for _, d := range a {
		left[d]++
	}
	for _, d := range b {
		if left[d] == 0 {
			return false
		}
		left[d]--
	}
	return true
}

func ownEntry(list []omemo.ListedDevice, own omemoOwn, label string) (e omemo.ListedDevice, current bool) {
	i := slices.IndexFunc(list, func(d omemo.ListedDevice) bool { return d.ID == own.DeviceID })
	if i >= 0 {
		d := list[i]
		noLabel := label == "" && d.LabelSig == ""
		verified := false
		if !noLabel {
			if curve, err := omemo.CurveIdentity(own.IK.Public()); err == nil {
				verified = omemo.VerifyLabel(curve, label, omemo.LabelSig(d.LabelSig))
			}
		}
		if d.Label == label && (noLabel || verified) {
			return d, true
		}
	}
	e = omemo.ListedDevice{ID: own.DeviceID, Label: label}
	if label != "" {
		e.LabelSig = omemo.SignLabel(own.IK, label)
	}
	return e, false
}

func ownLabelCurrent(d omemo.ListedDevice, own omemoOwn, label string) bool {
	if d.Label == "" {
		return label == ""
	}
	curve, err := omemo.CurveIdentity(own.IK.Public())
	if err != nil {
		return false
	}
	return omemo.VerifyLabel(curve, d.Label, omemo.LabelSig(d.LabelSig))
}

func sameBundle(a, b omemo.Bundle) bool {
	if !bytes.Equal(a.IK, b.IK) || a.SPKID != b.SPKID || !bytes.Equal(a.SPK, b.SPK) ||
		!bytes.Equal(a.SPKSig, b.SPKSig) || len(a.PreKeys) != len(b.PreKeys) {
		return false
	}
	pks := make(map[uint32][]byte, len(a.PreKeys))
	for _, pk := range a.PreKeys {
		pks[pk.ID] = pk.Pub
	}
	for _, pk := range b.PreKeys {
		if p, ok := pks[pk.ID]; !ok || !bytes.Equal(p, pk.Pub) {
			return false
		}
	}
	return len(pks) == len(b.PreKeys)
}
