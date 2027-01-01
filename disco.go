// SPDX-License-Identifier: AGPL-3.0-only

package bisat

import (
	"bytes"
	"cmp"
	"context"
	"encoding/binary"
	"encoding/xml"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/confund0/siproxygo-lib/internal/jingle"
	"github.com/confund0/siproxygo-lib/internal/sce"
	"github.com/confund0/siproxygo-lib/internal/xmpp"
	"github.com/confund0/siproxygo-lib/internal/xmpp/crypto"
	"github.com/confund0/siproxygo-lib/internal/xmpp/disco"
	"github.com/confund0/siproxygo-lib/internal/xmpp/disco/info"
	"github.com/confund0/siproxygo-lib/internal/xmpp/form"
	"github.com/confund0/siproxygo-lib/internal/xmpp/jid"
	"github.com/confund0/siproxygo-lib/internal/xmpp/muc"
	"github.com/confund0/siproxygo-lib/internal/xmpp/oob"
	"github.com/confund0/siproxygo-lib/internal/xmpp/paging"
	"github.com/confund0/siproxygo-lib/internal/xmpp/stanza"
)

const defaultCapsNode = "https://github.com/confund0/siproxygo-lib"

const maxDiscoItems = 50000

type DiscoIdentity struct{ Category, Type, Name, Lang string }

type DiscoForm struct {
	Type   string
	Fields map[string][]string
}

type DiscoInfo struct {
	Identities []DiscoIdentity
	Features   []string
	Forms      []DiscoForm
}

type DiscoItem struct{ JID, Node, Name string }

type ownInfo struct {
	ident  info.Identity
	notify []string
	off    map[Feature]bool
}

func (o ownInfo) ForFeatures(node string, f func(info.Feature) error) error {
	if node != "" {
		return nil
	}
	for _, v := range []string{disco.NSInfo, disco.NSCaps, nsEME, nsReceipts, nsMarkers, nsChatStates, oob.NS, sce.NS, muc.NS, muc.NSConf,
		nsCorrect, nsReply, nsFallback, nsRetract, nsReactions, nsIdle,

		jingle.NS, jingle.NSRTP, jingle.NSAudio, jingle.NSVideo, jingle.NSICEUDP, jingle.NSDTLS,
		jingle.NSRTCPFB, jingle.NSHdrExt, jingle.NSRFC5576, jingle.NSJMI,

		jingle.NSFileTransfer, jingle.NSIBB, jingle.NSS5B, jingle.NSHashes,

		jingle.NSJET, jingle.NSJETOMEMO} {
		if o.off[featureOf[v]] {
			continue
		}
		if err := f(info.Feature{Var: v}); err != nil {
			return err
		}
	}
	for _, h := range fileHashAlgos {
		if err := f(info.Feature{Var: "urn:xmpp:hash-function-text-names:" + h.String()}); err != nil {
			return err
		}
	}
	for _, n := range o.notify {
		if err := f(info.Feature{Var: n + "+notify"}); err != nil {
			return err
		}
	}
	return nil
}

func (c *Client) setCapsVer() {

	inf, _ := disco.CollectInfo(c.mux(c.jid), "")
	c.capsVer = inf.Hash(crypto.SHA1.New())
}

func (o ownInfo) ForIdentities(node string, f func(info.Identity) error) error {
	if node != "" {
		return nil
	}
	return f(o.ident)
}

func (c *Client) DiscoInfo(ctx context.Context, jid, node string) (DiscoInfo, error) {
	return c.discoInfo(ctx, "disco info", jid, node)
}

func (c *Client) HasFeature(ctx context.Context, jid, feature string) (bool, error) {
	inf, err := c.discoInfo(ctx, "has feature", jid, "")
	if err != nil {
		return false, err
	}

	if feature == disco.NSInfo {
		return true, nil
	}
	for _, v := range inf.Features {
		if v == feature {
			return true, nil
		}
	}
	return false, nil
}

func (c *Client) discoInfo(ctx context.Context, op, to, node string) (DiscoInfo, error) {
	j, err := jid.Parse(to)
	if err != nil {
		return DiscoInfo{}, fmt.Errorf("bisat: %s: address: %w: %w", op, err, ErrInvalidArgument)
	}
	c.mu.Lock()
	sess := c.sess
	c.mu.Unlock()
	if sess == nil {
		return DiscoInfo{}, fmt.Errorf("bisat: %s: %w", op, ErrNotConnected)
	}
	var inf disco.Info
	cached := false
	if node == "" {
		inf, cached, err = c.capsInfo(ctx, sess, j)
	}
	if !cached {
		inf, err = disco.GetInfoIQ(ctx, node, stanza.IQ{To: j}, sess)
	}
	if err != nil {
		c.log.Debug("disco info failed", "event", "disco_info_failed", "jid", j, "err", err)
		return DiscoInfo{}, wrapIQErr(op, err)
	}
	return discoInfoOf(inf), nil
}

func discoInfoOf(inf disco.Info) DiscoInfo {
	var out DiscoInfo
	for _, id := range inf.Identity {
		out.Identities = append(out.Identities, DiscoIdentity{Category: id.Category, Type: id.Type, Name: id.Name, Lang: id.Lang})
	}
	for _, f := range inf.Features {
		out.Features = append(out.Features, f.Var)
	}
	for k := range inf.Form {
		if df, ok := discoForm(&inf.Form[k]); ok {
			out.Forms = append(out.Forms, df)
		}
	}
	return out
}

func (d DiscoInfo) clone() DiscoInfo {
	out := DiscoInfo{Identities: slices.Clone(d.Identities), Features: slices.Clone(d.Features)}
	if d.Forms != nil {
		out.Forms = make([]DiscoForm, len(d.Forms))
		for i, f := range d.Forms {
			nf := DiscoForm{Type: f.Type}
			if f.Fields != nil {
				nf.Fields = make(map[string][]string, len(f.Fields))
				for k, v := range f.Fields {
					nf.Fields[k] = slices.Clone(v)
				}
			}
			out.Forms[i] = nf
		}
	}
	return out
}

func discoForm(d *form.Data) (df DiscoForm, ok bool) {
	df.Fields = make(map[string][]string)
	d.ForFields(func(f form.FieldData) {
		switch {
		case f.Var == "FORM_TYPE":
			if !ok && len(f.Raw) > 0 {
				df.Type, ok = f.Raw[0], true
			}
		case f.Var != "":
			df.Fields[f.Var] = f.Raw
		}
	})
	return df, ok
}

func (c *Client) DiscoItems(ctx context.Context, to, node string) ([]DiscoItem, error) {
	j, err := jid.Parse(to)
	if err != nil {
		return nil, fmt.Errorf("bisat: disco items: address: %w: %w", err, ErrInvalidArgument)
	}
	c.mu.Lock()
	sess := c.sess
	c.mu.Unlock()
	if sess == nil {
		return nil, fmt.Errorf("bisat: disco items: %w", ErrNotConnected)
	}
	rsm, err := c.HasFeature(ctx, to, paging.NS)
	if err != nil {
		c.log.Debug("disco items no info", "event", "disco_items_no_info", "jid", j, "err", err)
		rsm = false
	}
	c.log.Debug("disco items rsm", "event", "disco_items_rsm", "jid", j, "rsm", rsm)

	var iter *disco.ItemIter
	if rsm {
		iter = disco.FetchItemsMaxIQ(ctx, node, 100, stanza.IQ{To: j}, sess)
	} else {
		iter = disco.FetchItemsIQ(ctx, node, stanza.IQ{To: j}, sess)
	}
	var list []DiscoItem
	for iter.Next() {
		if len(list) == maxDiscoItems {
			c.log.Debug("disco items over limit", "event", "disco_items_limit", "jid", j, "max", maxDiscoItems)
			if err := iter.Close(); err != nil {
				c.log.Debug("disco items close failed", "event", "disco_items_failed", "jid", j, "err", err)
			}
			return nil, fmt.Errorf("bisat: disco items: more than %d items", maxDiscoItems)
		}
		it := iter.Item()
		list = append(list, DiscoItem{JID: it.JID.String(), Node: it.Node, Name: it.Name})
	}
	err = iter.Err()
	if cerr := iter.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		c.log.Debug("disco items failed", "event", "disco_items_failed", "jid", j, "err", err)
		return nil, wrapIQErr("disco items", err)
	}
	return list, nil
}

const capsFetchTimeout = 30 * time.Second

const capsPerJID = 8

type capsRef struct {
	hash      crypto.Hash
	node, ver string
}

func (r capsRef) key(bare string) string { return bare + "\x00" + r.hash.String() + "\x00" + r.ver }

func (c *Client) capsStoreKey(bare string, r capsRef) []byte {
	return append(c.store.jidKey(bare), r.hash.String()+"\x00"+r.ver...)
}

type rawCaps struct {
	Hash string `xml:"hash,attr"`
	Node string `xml:"node,attr"`
	Ver  string `xml:"ver,attr"`
}

func (r rawCaps) ref() (ref capsRef, reason string) {
	if r.Hash == "" {
		return capsRef{0, r.Node, r.Ver}, "no_hash"
	}
	h, _ := crypto.Parse(r.Hash)
	return capsRef{h, r.Node, r.Ver}, "unknown_hash"
}

func serverCapsFeature() xmpp.StreamFeature {
	return xmpp.StreamFeature{
		Name: xml.Name{Space: disco.NSCaps, Local: "c"},
		Parse: func(_ context.Context, d *xml.Decoder, start *xml.StartElement) (bool, any, error) {
			var r rawCaps
			err := d.DecodeElement(&r, start)
			return false, r, err
		},
	}
}

type jidCaps struct {
	ver  string
	info disco.Info
}

func (c *Client) capsSeen(f jid.JID, ref capsRef, reason string) (fetch bool) {
	fs := f.String()
	if !ref.hash.Available() {
		c.log.Debug("caps ignored", "event", "caps_ignored", "reason", reason, "jid", fs)
		delete(c.peerCaps, fs)
		delete(c.jidInfo, fs)
		return false
	}
	c.peerCaps[fs] = ref
	key := ref.key(f.Bare().String())
	if jc, ok := c.jidInfo[fs]; c.capsKnown[key] || c.capsFetching[key] || (ok && jc.ver == ref.ver) {
		return false
	}
	return true
}

func (c *Client) dropCaps(f jid.JID) {
	s := f.String()
	for k := range c.peerCaps {
		if k == s || (f.Resourcepart() == "" && strings.HasPrefix(k, s+"/")) {
			delete(c.peerCaps, k)
		}
	}
	for k := range c.jidInfo {
		if k == s || (f.Resourcepart() == "" && strings.HasPrefix(k, s+"/")) {
			delete(c.jidInfo, k)
		}
	}
}

func (c *Client) capsFetch(ctx context.Context, sess *xmpp.Session, f jid.JID, ref capsRef) {
	defer func() {
		r := recover()
		c.mu.Lock()
		delete(c.capsFetching, ref.key(f.Bare().String()))
		same := c.sess == sess
		c.mu.Unlock()
		if r != nil {
			err := fmt.Errorf("bisat: panic in caps fetch: %v", r)
			c.log.Debug("panic recovered", "event", "panic", "err", err, "session_ended", !same)
			if same {
				c.end(StateFailed, err)
			}
		}
	}()
	ctx, cancel := context.WithTimeout(ctx, capsFetchTimeout)
	defer cancel()
	if _, err := c.capsGet(ctx, sess, f, ref); err != nil {
		c.log.Debug("caps fetch failed", "event", "caps_fetch_failed", "jid", f, "err", err)
	}
}

func (c *Client) capsInfo(ctx context.Context, sess *xmpp.Session, f jid.JID) (inf disco.Info, cached bool, err error) {
	c.mu.Lock()
	ref, ok := c.peerCaps[f.String()]
	jc, inJID := c.jidInfo[f.String()]
	c.mu.Unlock()
	if !ok {
		return disco.Info{}, false, nil
	}
	if inJID && jc.ver == ref.ver {
		c.log.Debug("caps for this JID", "event", "caps_hit", "source", "jid", "jid", f)
		return jc.info, true, nil
	}
	inf, err = c.capsGet(ctx, sess, f, ref)
	return inf, true, err
}

func (c *Client) peerCapsInfos(bare string) (infos []disco.Info, missing int) {
	var refs []capsRef
	c.mu.Lock()
	for full, ref := range c.peerCaps {
		if !strings.HasPrefix(full, bare+"/") {
			continue
		}
		if jc, ok := c.jidInfo[full]; ok && jc.ver == ref.ver {
			infos = append(infos, jc.info)
		} else {
			refs = append(refs, ref)
		}
	}
	c.mu.Unlock()
	for _, ref := range refs {
		if inf, ok := c.capsLoad(bare, ref); ok {
			infos = append(infos, inf)
		} else {
			missing++
		}
	}
	return infos, missing
}

func (c *Client) capsAll(bare, feature string) bool {
	infos, missing := c.peerCapsInfos(bare)
	if missing > 0 {
		return false
	}
	for _, inf := range infos {
		if !slices.ContainsFunc(inf.Features, func(f info.Feature) bool { return f.Var == feature }) {
			return false
		}
	}
	return len(infos) > 0
}

func (c *Client) capsAny(bare, feature string) bool {
	infos, _ := c.peerCapsInfos(bare)
	for _, inf := range infos {
		if slices.ContainsFunc(inf.Features, func(f info.Feature) bool { return f.Var == feature }) {
			return true
		}
	}
	return false
}

func (c *Client) capsResources(bare string, features ...string) []string {
	type known struct {
		full string
		inf  disco.Info
	}
	type unloaded struct {
		full string
		ref  capsRef
	}
	var have []known
	var wait []unloaded
	c.mu.Lock()
	for full, ref := range c.peerCaps {
		if !strings.HasPrefix(full, bare+"/") {
			continue
		}
		if jc, ok := c.jidInfo[full]; ok && jc.ver == ref.ver {
			have = append(have, known{full, jc.info})
		} else {
			wait = append(wait, unloaded{full, ref})
		}
	}
	c.mu.Unlock()
	var out []string
	for _, k := range have {
		if capsHasAll(k.inf, features) {
			out = append(out, k.full)
		}
	}
	for _, w := range wait {
		if inf, ok := c.capsLoad(bare, w.ref); ok && capsHasAll(inf, features) {
			out = append(out, w.full)
		}
	}
	return out
}

func capsHasAll(inf disco.Info, features []string) bool {
	for _, feat := range features {
		if !slices.ContainsFunc(inf.Features, func(f info.Feature) bool { return f.Var == feat }) {
			return false
		}
	}
	return true
}

func (c *Client) capsLacks(full, feature string) bool {
	c.mu.Lock()
	ref, ok := c.peerCaps[full]
	jc, inJID := c.jidInfo[full]
	c.mu.Unlock()
	if !ok {
		return false
	}
	inf := jc.info
	if !inJID || jc.ver != ref.ver {
		bare, _, _ := strings.Cut(full, "/")
		var found bool
		if inf, found = c.capsLoad(bare, ref); !found {
			return false
		}
	}
	return !slices.ContainsFunc(inf.Features, func(f info.Feature) bool { return f.Var == feature })
}

func (c *Client) capsGet(ctx context.Context, sess *xmpp.Session, f jid.JID, ref capsRef) (disco.Info, error) {
	bare := f.Bare().String()
	key := ref.key(bare)
	if inf, ok := c.capsLoad(bare, ref); ok {
		c.mu.Lock()
		c.capsKnown[key] = true
		c.mu.Unlock()
		c.log.Debug("caps from store", "event", "caps_hit", "source", "store", "jid", f)
		return inf, nil
	}
	inf, err := disco.GetInfoIQ(ctx, ref.node+"#"+ref.ver, stanza.IQ{To: f}, sess)
	if err != nil {
		return disco.Info{}, err
	}
	if err := inf.CapsCheck(); err != nil {
		c.log.Debug("caps reply ill-formed", "event", "caps_ill_formed", "jid", f, "err", err)
	} else if inf.Hash(ref.hash.New()) != ref.ver {
		c.log.Debug("caps hash mismatch", "event", "caps_mismatch", "jid", f)
	} else if err := c.capsSave(bare, ref, inf, time.Now()); err != nil {
		c.log.Debug("caps store write failed", "event", "caps_store_failed", "err", err)
	} else {
		c.mu.Lock()
		c.capsKnown[key] = true
		c.mu.Unlock()
		c.log.Debug("caps stored", "event", "caps_stored", "jid", f)
		return inf, nil
	}
	c.mu.Lock()
	c.jidInfo[f.String()] = jidCaps{ver: ref.ver, info: inf}
	c.mu.Unlock()
	return inf, nil
}

func (c *Client) capsLoad(bare string, ref capsRef) (inf disco.Info, ok bool) {
	v, err := c.store.get([]byte(capsNS), c.capsStoreKey(bare, ref))
	if errors.Is(err, ErrNotFound) {
		return disco.Info{}, false
	}
	if err == nil && len(v) < 8 {
		err = fmt.Errorf("bisat: caps value too short: %d bytes", len(v))
	}
	if err == nil {
		err = xml.Unmarshal(v[8:], &inf)
	}
	if err != nil {
		c.log.Debug("caps store read failed", "event", "caps_store_failed", "err", err)
		return disco.Info{}, false
	}
	return inf, true
}

func (c *Client) capsSave(bare string, ref capsRef, inf disco.Info, at time.Time) error {
	xv, err := xml.Marshal(inf)
	if err != nil {
		return err
	}
	v := binary.BigEndian.AppendUint64(nil, uint64(at.UnixMilli()))
	v = append(v, xv...)
	key := c.capsStoreKey(bare, ref)

	type aged struct {
		key []byte
		at  int64
	}
	var others []aged
	jk := c.store.jidKey(bare)
	for kv, err := range c.store.scanRange([]byte(capsNS), jk, prefixEnd(jk)) {
		if err != nil {
			return err
		}
		if bytes.Equal(kv.Key, key) {
			continue
		}
		var at int64
		if len(kv.Value) >= 8 {
			at = int64(binary.BigEndian.Uint64(kv.Value[:8]))
		}
		others = append(others, aged{bytes.Clone(kv.Key), at})
	}
	slices.SortStableFunc(others, func(a, b aged) int { return cmp.Compare(a.at, b.at) })

	ops := []Op{{NS: []byte(capsNS), Key: key, Value: v}}
	n := len(others) - (capsPerJID - 1)
	if n < 0 {
		n = 0
	}
	evicted := others[:n]
	for _, o := range evicted {
		ops = append(ops, Op{NS: []byte(capsNS), Key: o.key, Delete: true})
	}
	if err := c.store.batch(ops); err != nil {
		return err
	}
	if n > 0 {
		c.mu.Lock()
		for _, o := range evicted {
			delete(c.capsKnown, bare+"\x00"+string(o.key[16:]))
		}
		c.mu.Unlock()
		c.log.Debug("caps evicted", "event", "caps_evicted", "jid", bare, "n", n)
	}
	return nil
}

func (c *Client) dropOldCaps() {
	var ops []Op
	for kv, err := range c.store.s.Scan([]byte(oldCapsNS), nil, nil, false, 0) {
		if err != nil {
			c.log.Debug("old caps scan failed", "event", "caps_old_failed", "err", err)
			return
		}
		ops = append(ops, Op{NS: []byte(oldCapsNS), Key: bytes.Clone(kv.Key), Delete: true})
	}
	if len(ops) == 0 {
		return
	}
	if err := c.store.batch(ops); err != nil {
		c.log.Debug("old caps delete failed", "event", "caps_old_failed", "err", err)
		return
	}
	c.log.Debug("old caps deleted", "event", "caps_old_deleted", "n", len(ops))
}
