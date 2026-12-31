// SPDX-License-Identifier: AGPL-3.0-only

package bisat

import (
	"fmt"

	"github.com/confund0/siproxygo-lib/internal/jingle"
	"github.com/confund0/siproxygo-lib/internal/sce"
)

type Feature string

const (
	FeatureCalls      Feature = "calls"
	FeatureReceipts   Feature = "receipts"
	FeatureCorrection Feature = "correction"
	FeatureIdle       Feature = "idle"
	FeatureChatStates Feature = "chatStates"
	FeatureOMEMO      Feature = "omemo"
)

var featureOf = map[string]Feature{
	nsReceipts: FeatureReceipts, nsMarkers: FeatureReceipts,
	nsCorrect: FeatureCorrection, nsIdle: FeatureIdle, nsChatStates: FeatureChatStates,
	jingle.NSRTP: FeatureCalls, jingle.NSAudio: FeatureCalls, jingle.NSVideo: FeatureCalls,
	jingle.NSICEUDP: FeatureCalls, jingle.NSDTLS: FeatureCalls, jingle.NSRTCPFB: FeatureCalls,
	jingle.NSHdrExt: FeatureCalls, jingle.NSRFC5576: FeatureCalls, jingle.NSJMI: FeatureCalls,
	sce.NS: FeatureOMEMO, jingle.NSJET: FeatureOMEMO, jingle.NSJETOMEMO: FeatureOMEMO,
}

func (c *Client) offErr(op string, f Feature) error {
	if !c.off[f] && !(f == FeatureOMEMO && c.omemoRemoved.Load()) {
		return nil
	}
	c.log.Debug("feature off", "event", "feature_off", "op", op, "feature", f)
	return fmt.Errorf("bisat: %s: %s off: %w", op, f, ErrNotAllowed)
}
