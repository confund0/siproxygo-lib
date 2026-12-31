// SPDX-License-Identifier: AGPL-3.0-only

package mobile

import (
	"context"
	"fmt"
	"math"

	"github.com/confund0/siproxygo-lib"
)

func init() {
	encoders = append(encoders, encodeOMEMOEvent)
}

type deviceJSON struct {
	ID          int    `json:"id"`
	Fingerprint string `json:"fingerprint"`
	Trust       string `json:"trust"`
	Active      bool   `json:"active"`
	Label       string `json:"label,omitempty"`
	LastSeen    int64  `json:"lastSeen,omitempty"`
}

func deviceToJSON(d bisat.Device) deviceJSON {
	j := deviceJSON{
		ID:          int(d.ID),
		Fingerprint: d.Fingerprint,
		Trust:       d.Trust.String(),
		Active:      d.Active,
		Label:       d.Label,
	}
	if !d.LastSeen.IsZero() {
		j.LastSeen = d.LastSeen.UnixMilli()
	}
	return j
}

func devicesToJSON(devs []bisat.Device) []deviceJSON {
	out := make([]deviceJSON, 0, len(devs))
	for _, d := range devs {
		out = append(out, deviceToJSON(d))
	}
	return out
}

type devicesEvent struct {
	JID     string       `json:"jid"`
	Devices []deviceJSON `json:"devices"`
}

type keyMismatchEvent struct {
	JID    string `json:"jid"`
	Device int    `json:"device"`
}

func encodeOMEMOEvent(e bisat.Event) (kind string, payload any, ok bool) {
	switch ev := e.(type) {
	case bisat.DevicesChanged:
		return "devices", devicesEvent{JID: ev.JID, Devices: devicesToJSON(ev.Devices)}, true
	case bisat.KeyMismatch:
		return "keyMismatch", keyMismatchEvent{JID: ev.JID, Device: int(ev.Device)}, true
	}
	return "", nil, false
}

func (c *Client) OwnFingerprint() (fingerprint string) {
	defer c.recoverPanic("OwnFingerprint")
	c.mu.Lock()
	core := c.core
	c.mu.Unlock()
	if core == nil {
		return ""
	}
	return core.OwnFingerprint()
}

func (c *Client) OwnDeviceID() int {
	defer c.recoverPanic("OwnDeviceID")
	c.mu.Lock()
	core := c.core
	c.mu.Unlock()
	if core == nil {
		return 0
	}
	return int(core.OMEMODeviceID())
}

func parseTrust(t string) (bisat.Trust, error) {
	switch t {
	case "undecided":
		return bisat.TrustUndecided, nil
	case "trusted":
		return bisat.TrustTrusted, nil
	case "untrusted":
		return bisat.TrustUntrusted, nil
	case "verified":
		return bisat.TrustVerified, nil
	}
	return 0, fmt.Errorf("trust: unknown value %q", t)
}

func (c *Client) Devices(jid string) (reqID string) {
	defer c.recoverPanic("Devices")
	return c.do("Devices", func(ctx context.Context, core *bisat.Client) (any, error) {
		devs, err := core.Devices(ctx, jid)
		if err != nil {
			return nil, err
		}
		return devicesToJSON(devs), nil
	})
}

func (c *Client) SetTrust(jid string, deviceID int, trust string) (reqID string) {
	defer c.recoverPanic("SetTrust")
	t, err := parseTrust(trust)
	if err != nil {
		return c.doFailed("SetTrust", inputError(err.Error()))
	}
	return c.do("SetTrust", func(ctx context.Context, core *bisat.Client) (any, error) {
		return nil, core.SetTrust(jid, uint32(deviceID), t)
	})
}

func (c *Client) VerifyFingerprint(jid string, deviceID int, fingerprint string) (reqID string) {
	defer c.recoverPanic("VerifyFingerprint")
	if deviceID < 1 || deviceID > math.MaxInt32 {
		return c.doFailed("VerifyFingerprint", inputError("deviceID out of range"))
	}
	return c.do("VerifyFingerprint", func(ctx context.Context, core *bisat.Client) (any, error) {
		verifiedNow, err := core.VerifyFingerprint(jid, uint32(deviceID), fingerprint)
		if err != nil {
			return nil, err
		}
		if verifiedNow {
			return "verified", nil
		}
		return "pending", nil
	})
}

func (c *Client) SendEncrypted(to, body, optionsJSON string) (reqID string) {
	defer c.recoverPanic("SendEncrypted")
	opts, err := parseSendOptions(optionsJSON)
	if err != nil {
		return c.doFailed("SendEncrypted", inputError(err.Error()))
	}
	return c.do("SendEncrypted", func(ctx context.Context, core *bisat.Client) (any, error) {
		return core.SendEncrypted(ctx, to, body, opts)
	})
}

func (c *Client) ClearOtherDevices() (reqID string) {
	defer c.recoverPanic("ClearOtherDevices")
	return c.do("ClearOtherDevices", func(ctx context.Context, core *bisat.Client) (any, error) {
		return nil, core.ClearOtherDevices(ctx)
	})
}

func (c *Client) RemoveOwnDevice() (reqID string) {
	defer c.recoverPanic("RemoveOwnDevice")
	return c.do("RemoveOwnDevice", func(ctx context.Context, core *bisat.Client) (any, error) {
		return nil, core.RemoveOwnDevice(ctx)
	})
}
