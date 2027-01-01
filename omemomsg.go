// SPDX-License-Identifier: AGPL-3.0-only

package bisat

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"mellium.im/xmlstream"

	"github.com/confund0/siproxygo-lib/internal/omemo"
	"github.com/confund0/siproxygo-lib/internal/xmpp"
	"github.com/confund0/siproxygo-lib/internal/xmpp/jid"
	"github.com/confund0/siproxygo-lib/internal/xmpp/stanza"
)

const (
	nsEME        = "urn:xmpp:eme:0"
	nsHints      = "urn:xmpp:hints"
	nsSFS        = "urn:xmpp:sfs:0"
	nsCorrect    = "urn:xmpp:message-correct:0"
	nsReply      = "urn:xmpp:reply:0"
	nsOccupantID = "urn:xmpp:occupant-id:0"

	omemoFallbackBody = "This message is OMEMO encrypted."
)

type encContent struct {
	children []byte
	orig     string
}

func prepEncrypted(o *SendOptions, body string) (encContent, error) {

	origBody := body
	chatExtra, body, err := chatExtras(o, body)
	if err != nil {
		return encContent{}, err
	}
	if o != nil && len(o.Files) > 0 {
		if body != "" || len(o.Files) != 1 || len(o.Files[0].URLs) == 0 {
			return encContent{}, fmt.Errorf("files with a body, more than one file or no url: %w", ErrInvalidArgument)
		}
		if _, _, _, ok := parseAesgcmURL(o.Files[0].URLs[0]); !ok {
			return encContent{}, fmt.Errorf("file url not aesgcm: %w", ErrInvalidArgument)
		}
		body = o.Files[0].URLs[0]
	}

	var children bytes.Buffer
	children.WriteString(`<body xmlns="` + stanza.NSClient + `">`)
	if err := xml.EscapeText(&children, []byte(body)); err != nil {
		return encContent{}, err
	}
	children.WriteString(`</body>`)
	if chatExtra != nil {
		s, err := encodePayload(chatExtra)
		if err != nil {
			return encContent{}, err
		}
		children.WriteString(s)
	}
	return encContent{children: children.Bytes(), orig: origBody}, nil
}

func (c *Client) freshDevices(ctx context.Context, bares []string) error {
	m := c.omemo
	var fetches []*devFetch
	for _, b := range bares {
		if b != m.bare {
			c.watchDevices(b)
		}
		unlock := m.lockBares(b)
		devs, err := m.st.devices(b)
		unlock()
		if err != nil {
			return err
		}

		listed := slices.ContainsFunc(devs, func(d omemoDevice) bool {
			return slices.ContainsFunc(d.Versions, func(e omemoEntry) bool { return e.Active })
		})
		c.mu.Lock()
		if c.sess == nil {
			c.mu.Unlock()
			return ErrNotConnected
		}

		stale := b != m.bare && !c.omemoRefreshed[b]
		running := c.omemoFetches[b] != nil
		if stale {
			c.log.Debug("omemo device list stale", "event", "omemo_device_list_fresh", "jk", m.st.logJK(b), "reason", "stale")
		}
		if !listed || stale || running {
			fetches = append(fetches, c.devicesFetch(b))
		}
		c.mu.Unlock()
	}
	for _, f := range fetches {
		select {
		case <-f.done:
			if f.err != nil {
				return f.err
			}
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return nil
}

type encCounts struct{ elements, devices, skipped int }

func (c *Client) encryptedParts(ctx context.Context, sess *xmpp.Session, o *SendOptions, ct encContent, to []string, stanzaTo jid.JID, groupChat bool, id string) ([]xml.TokenReader, encCounts, error) {
	m := c.omemo
	elems, skips, err := m.encrypt(ctx, to, ct.children, sess.LocalAddr().String(), stanzaTo.String(), groupChat, nil)
	if err != nil {
		return nil, encCounts{skipped: len(skips)}, err
	}
	devices := 0
	for _, e := range elems {
		devices += e.devices
	}
	counts := encCounts{elements: len(elems), devices: devices, skipped: len(skips)}
	parts := []xml.TokenReader{xmlstream.Wrap(xmlstream.Token(xml.CharData(omemoFallbackBody)), xml.StartElement{Name: xml.Name{Local: "body"}})}
	for _, e := range elems {
		parts = append(parts, e.r)
	}
	for _, e := range elems {
		parts = append(parts, xmlstream.Wrap(nil, xml.StartElement{
			Name: xml.Name{Space: nsEME, Local: "encryption"},
			Attr: []xml.Attr{{Name: xml.Name{Local: "namespace"}, Value: e.ns}},
		}))
	}
	if slices.ContainsFunc(elems, func(e omemoElement) bool { return e.ns == omemo.AxolotlNS }) {

		outer, _, err := chatExtras(o, ct.orig)
		if err != nil {
			return nil, counts, err
		}
		if outer != nil {
			c.log.Debug("omemo plain outer copy for 0.3", "event", "omemo_outer_extras", "id", id)
			parts = append(parts, outer)
		}
	}
	parts = append(parts, xmlstream.Wrap(nil, xml.StartElement{Name: xml.Name{Space: nsHints, Local: "store"}}))
	return parts, counts, nil
}

func (c *Client) SendEncrypted(ctx context.Context, to, body string, o *SendOptions) (id string, err error) {
	if err := c.offErr("send encrypted", FeatureOMEMO); err != nil {
		return "", err
	}
	if o != nil && o.Replace != "" {
		if err := c.offErr("send encrypted", FeatureCorrection); err != nil {
			return "", err
		}
	}
	ct, err := prepEncrypted(o, body)
	if err != nil {
		return "", fmt.Errorf("bisat: send encrypted: %w", err)
	}
	toJID, err := jid.Parse(to)
	if err != nil {
		return "", fmt.Errorf("bisat: send encrypted: address: %w: %w", err, ErrInvalidArgument)
	}
	c.mu.Lock()
	sess := c.sess
	c.mu.Unlock()
	if sess == nil {
		return "", fmt.Errorf("bisat: send encrypted: %w", ErrNotConnected)
	}
	id, queued, err := c.pickID(o)
	if err != nil {
		return "", fmt.Errorf("bisat: send encrypted: store: %w", err)
	}
	if queued {
		return id, nil
	}
	defer c.flushDevices()

	peer := toJID.Bare().String()
	pm := toJID.Resourcepart() != "" && c.roomOrLeft(peer)
	bare := peer
	if pm {
		bare, err = c.pmRecipient(toJID)
		if err != nil {
			return "", fmt.Errorf("bisat: send encrypted: %w", err)
		}
	}
	if err := c.freshDevices(ctx, []string{bare, c.omemo.bare}); err != nil {
		return "", fmt.Errorf("bisat: send encrypted: devices: %w", err)
	}

	parts, counts, err := c.encryptedParts(ctx, sess, o, ct, []string{bare}, toJID, false, id)
	if err != nil {
		return "", fmt.Errorf("bisat: send encrypted: %w", err)
	}
	parts = append(parts, originID(id))
	if c.wantsReceipt(toJID) {
		parts = append(parts, receiptRequest())
	}
	if !pm && !toJID.Bare().Equal(c.jid.Bare()) {

		parts = append(parts, markableElem())
	}
	parts = append(parts, c.activeIfChatty(peer))
	if pm {
		parts = append(parts, pmUserElem())
	}
	c.sentKey(id)
	c.log.Debug("omemo send", "event", "omemo_send", "id", id, "elements", counts.elements, "skipped", counts.skipped, "devices", counts.devices, "room_pm", pm)
	msg := stanza.Message{ID: id, To: toJID, Type: stanza.ChatMessage}
	return c.sendMessageStanza(ctx, sess, "send encrypted", id, msg.Wrap(xmlstream.MultiReader(parts...)))
}

type encMsg struct {
	Any []rawElem `xml:",any"`
	EME []emeXML  `xml:"urn:xmpp:eme:0 encryption"`
}

type emeXML struct {
	Namespace string `xml:"namespace,attr"`
}

type rawElem struct {
	Name xml.Name
	XML  string
}

func (r *rawElem) UnmarshalXML(d *xml.Decoder, start xml.StartElement) error {
	s, err := encodePayload(xmlstream.MultiReader(xmlstream.Token(start), xmlstream.InnerElement(d)))
	r.Name, r.XML = start.Name, s
	return err
}

func isOMEMONS(ns string) bool { return ns == omemo.NS || ns == omemo.AxolotlNS }

func encryptedXML(e *encMsg) string {
	var b strings.Builder
	for _, a := range e.Any {
		if a.Name.Local == "encrypted" && isOMEMONS(a.Name.Space) {
			b.WriteString(a.XML)
		}
	}
	return b.String()
}

func omemo2Only(e *encMsg) bool {
	has2, has03 := false, false
	for _, a := range e.Any {
		if a.Name.Local != "encrypted" || !isOMEMONS(a.Name.Space) {
			continue
		}
		if a.Name.Space == omemo.NS {
			has2 = true
		} else {
			has03 = true
		}
	}
	return has2 && !has03
}

func (c *Client) receiveEncrypted(base MessageReceived, lang string, msg *msgXML, catchUp bool, reqID string, plainMarkable bool, ack func(to jid.JID, id string, typ stanza.MessageType), real string) bool {
	id, from := base.ID, base.From
	fromJID, jerr := jid.Parse(from)
	sendAck := func() {
		if ack == nil || jerr != nil || !c.ackAllowed(base.Sent, fromJID, base.Type, reqID) {
			return
		}
		ack(fromJID, reqID, stanza.MessageType(base.Type))
		c.log.Debug("receipt sent", "event", "receipt_sent", "id", reqID)
	}
	elems := map[string][][]byte{}
	for _, a := range msg.Any {
		if a.Name.Local == "encrypted" && isOMEMONS(a.Name.Space) {
			elems[a.Name.Space] = append(elems[a.Name.Space], []byte(a.XML))
		}
	}
	if len(elems) == 0 && len(msg.EME) == 0 {
		return false
	}
	if len(elems) == 0 {

		ev := DecryptFailed{ID: id, From: from, To: base.To, Type: base.Type, Sent: base.Sent, StanzaID: base.StanzaID, Delay: base.Delay, Source: base.Source, JID: base.JID, RoomSource: base.RoomSource, OccupantID: base.OccupantID, Err: errOMEMOMalformed}
		if !slices.ContainsFunc(msg.EME, func(x emeXML) bool { return isOMEMONS(x.Namespace) }) {
			ev.Namespace, ev.Err = msg.EME[0].Namespace, ErrEncryptionUnsupported
		}
		c.log.Debug("encrypted message not read", "event", "decrypt_failed", "id", id, "namespace", ev.Namespace, "err", ev.Err)
		sendAck()
		c.mu.Lock()
		c.emit(ev)
		c.mu.Unlock()
		return true
	}
	if c.omemo == nil || c.omemoRemoved.Load() {
		return c.omemoOff(base, elems, sendAck)
	}
	defer c.flushDevices()

	groupChat := base.Type == "groupchat"
	pm := base.RoomSource == RoomSourcePrivate && !base.Sent
	var sender, omemoFrom, omemoTo string

	noRealJID := func() bool {
		c.log.Debug("encrypted message not read", "event", "decrypt_failed", "id", id, "reason", "no_real_jid")
		sendAck()
		c.mu.Lock()
		c.emit(DecryptFailed{ID: id, From: from, To: base.To, Type: base.Type, Sent: base.Sent, StanzaID: base.StanzaID, Delay: base.Delay, Source: base.Source, JID: base.JID, RoomSource: base.RoomSource, OccupantID: base.OccupantID, Err: ErrUnknownSender})
		c.mu.Unlock()
		return true
	}
	if groupChat {
		if real == "" {
			return noRealJID()
		}
		var rerr error
		sender, rerr = bareOf(real)
		if rerr == nil {
			omemoTo, rerr = bareOf(from)
		}
		if rerr != nil {
			c.log.Debug("message dropped", "event", "message_dropped", "reason", "from", "id", id, "err", rerr)
			return true
		}
		omemoFrom = real
	} else if pm {
		if base.JID == "" {
			return noRealJID()
		}
		sender, omemoFrom, omemoTo = base.JID, base.JID, base.To
	} else {
		var ferr error
		sender, ferr = bareOf(from)
		if ferr != nil {
			c.log.Debug("message dropped", "event", "message_dropped", "reason", "from", "id", id, "err", ferr)
			return true
		}
		omemoFrom, omemoTo = from, base.To
	}
	sent := base.Delay
	if sent.IsZero() {
		sent = time.Now()
	}
	res, err := c.decrypt(omemoIn{Sender: sender, From: omemoFrom, To: omemoTo, ID: id, OriginID: base.OriginID, Sent: sent, GroupChat: groupChat, CatchUp: catchUp, Elements: elems})
	if err == nil && res.UsedPreKey != 0 {

		c.kickOMEMO()
	}
	if res.Replay != nil {

		base.ID, base.OriginID, id = res.Replay.ID, res.Replay.OriginID, res.Replay.ID
	} else {
		c.afterReceive(sender, res, err)
	}
	if res.Pending != nil {
		defer c.releasePending(res.Pending, base)
	}
	switch {
	case errors.Is(err, errOMEMODuplicate), errors.Is(err, errOMEMOReflected), err != nil && res.Empty:

		c.log.Debug("omemo message dropped", "event", "omemo_message_dropped", "id", id, "empty", res.Empty, "err", err)
		return true
	case err != nil:
		c.log.Debug("omemo message not read", "event", "decrypt_failed", "id", id, "device_id", res.Device, "version", res.Version, "err", err)
		sendAck()
		c.mu.Lock()
		c.emit(DecryptFailed{ID: id, From: from, To: base.To, Type: base.Type, Sent: base.Sent, StanzaID: base.StanzaID, Delay: base.Delay, Source: base.Source, Device: res.Device, Version: res.Version, JID: base.JID, RoomSource: base.RoomSource, OccupantID: base.OccupantID, Err: err})
		c.mu.Unlock()
		return true
	}

	trust := res.Trust.public()
	m := c.omemo
	c.log.Debug("omemo message in", "event", "omemo_message_in", "jk", m.st.logJK(sender), "device_id", res.Device, "version", res.Version,
		"kex", res.KEX, "new_session", res.NewSession, "empty", res.Empty, "trust", trust)
	if res.TimeSkew {
		c.log.Debug("omemo message time skew", "event", "omemo_time_skew", "id", id)
	}
	if res.Empty {
		return true
	}

	body, extra, err := omemoContent(res.Children, lang)
	if err != nil {
		c.log.Debug("message dropped", "event", "message_dropped", "reason", "no_body", "id", id, "type", base.Type, "err", err)
		return true
	}

	replace, replyTo, replyID, fbs := extra.Replace, extra.ReplyTo, extra.ReplyID, extra.Fallback
	if res.Version != VersionOMEMO2 {
		replace, replyTo, replyID, fbs = "", "", "", msg.Fallback
		if msg.Replace != nil {
			replace = msg.Replace.ID
		}
		if msg.Reply != nil {
			replyTo, replyID = msg.Reply.To, msg.Reply.ID
		}
	} else if msg.Replace != nil || msg.Reply != nil {
		c.log.Debug("omemo outer ignored", "event", "omemo_outer_ignored", "replace", msg.Replace != nil, "reply", msg.Reply != nil)
	}

	var files []SharedFile
	u, rest, _ := strings.Cut(strings.TrimRight(body, "\n"), "\n")
	if rest == "" || strings.HasPrefix(rest, "data:") && !strings.Contains(rest, "\n") {
		if get, _, _, ok := parseAesgcmURL(u); ok {
			files = []SharedFile{{URLs: []string{u}, Name: aesgcmFileName(get)}}
			body = ""
		}
	}
	if extra.Request {
		reqID = id
	}

	if len(extra.Retract) > 0 {
		if len(extra.Retract) > 1 {
			c.log.Debug("message dropped", "event", "message_dropped", "reason", "retract_count", "id", id)
			return true
		}
		r := extra.Retract[0]
		if r.ID == "" {
			c.log.Debug("message dropped", "event", "message_dropped", "reason", "retract_no_id", "id", id)
			return true
		}
		base.Device, base.Version, base.Trust = res.Device, res.Version, trust
		sendAck()
		c.retracted(base, r, fromJID, reqID, nil)
		return true
	}

	if len(extra.Reactions) > 0 {
		if len(extra.Reactions) > 1 || extra.Reactions[0].ID == "" {
			reason := "reactions_count"
			if len(extra.Reactions) == 1 {
				reason = "reactions_no_id"
			}
			c.log.Debug("reactions dropped", "event", "reactions_dropped", "reason", reason, "id", id)
		} else {
			react := extra.Reactions[0]
			reactions := dedupKeep(react.Reaction)
			base.Device, base.Version, base.Trust = res.Device, res.Version, trust
			sendAck()
			c.reacted(base, react, reactions, fromJID, reqID, nil)
			rest, _ := stripFallback(c.log, body, extra.Fallback, nsReactions)
			if rest == "" && len(files) == 0 {
				return true
			}
			body = rest
			ack = nil
		}
	}
	if extra.Received != "" && !groupChat {
		if base.Sent {
			c.log.Debug("receipt in", "event", "receipt_in", "id", extra.Received, "reason", "own")
		} else {
			c.log.Debug("receipt in", "event", "receipt_in", "id", extra.Received)
			c.mu.Lock()
			c.emit(MessageDelivered{ID: extra.Received, From: from})
			c.mu.Unlock()
		}
	}
	if extra.Displayed != "" {
		c.log.Debug("marker in", "event", "marker_in", "id", extra.Displayed)
		c.mu.Lock()
		c.emit(MessageDisplayed{ID: extra.Displayed, From: from, To: base.To, Sent: base.Sent, Type: base.Type, JID: base.JID})
		c.mu.Unlock()
	}
	if chatStateEvent(extra.State, extra.HasState, catchUp, stanza.MessageType(base.Type), groupChat) {
		c.log.Debug("chat state in", "event", "chat_state_in", "state", extra.State)
		c.mu.Lock()
		c.emit(ChatStateChanged{From: from, To: base.To, State: extra.State, Sent: base.Sent, Type: base.Type})
		c.mu.Unlock()
	}

	if !base.Sent && base.Type == "chat" && !catchUp {
		_, outerOK := chatStateIn(msg.Any)

		c.chatImplicitUpdate(fromJID.Bare().String(), body != "" || len(files) > 0, extra.HasState || outerOK)
	}
	if body == "" && len(files) == 0 {

		c.log.Debug("message dropped", "event", "message_dropped", "reason", "no_body", "id", id, "type", base.Type)
		return true
	}
	body, base.ReplyFallback = stripFallback(c.log, body, fbs, nsReply)
	sendAck()
	c.mu.Lock()
	base.Body, base.Files, base.Device, base.Version, base.Trust = body, files, res.Device, res.Version, trust
	base.Fingerprint = c.fingerprint(res.IK)
	base.Replace, base.ReplyTo, base.ReplyID = replace, replyTo, replyID
	base.Markable = (plainMarkable || extra.Markable) && extra.Displayed == ""
	c.emit(base)
	c.mu.Unlock()
	return true
}

func (c *Client) omemoOff(base MessageReceived, elems map[string][][]byte, sendAck func()) bool {
	id, from := base.ID, base.From
	var device uint32
	var version Version
	var namespace string
	parsed, empty := false, true
	for _, be := range omemoBackends() {
		raw := elems[be.ns()]
		if raw == nil {
			continue
		}
		if namespace == "" {
			namespace = be.ns()
		}
		pe, err := be.parseElement(raw[0])
		if err != nil {
			empty = false
			continue
		}
		if !parsed {
			device, version, namespace, parsed = pe.SID, be.version(), be.ns(), true
		}
		if pe.Payload != nil {
			empty = false
		}
	}
	if parsed && empty {
		c.log.Debug("omemo message dropped", "event", "omemo_message_dropped", "id", id, "empty", true, "reason", "omemo_off")
		return true
	}
	c.log.Debug("encrypted message not read", "event", "decrypt_failed", "id", id, "reason", "omemo_off")
	sendAck()
	c.mu.Lock()
	c.emit(DecryptFailed{ID: id, From: from, To: base.To, Type: base.Type, Sent: base.Sent, StanzaID: base.StanzaID, Delay: base.Delay, Source: base.Source, Device: device, Version: version, Namespace: namespace, JID: base.JID, RoomSource: base.RoomSource, OccupantID: base.OccupantID, Err: fmt.Errorf("bisat: omemo off: %w", ErrEncryptionUnsupported)})
	c.mu.Unlock()
	return true
}

func (c *Client) decrypt(in omemoIn) (omemoResult, error) {
	c.decryptSlots <- struct{}{}
	defer func() { <-c.decryptSlots }()
	return c.omemo.decrypt(in)
}

func (c *Client) releasePending(key []byte, base MessageReceived) {
	keys := map[Key]bool{}
	if base.Type == "groupchat" {
		keys[roomKey(base.From)] = true
	} else {
		for _, s := range []string{base.From, base.To} {
			bare, _, _ := strings.Cut(s, "/")
			keys[Key{Kind: KeyJID, JID: bare}] = true
		}
	}
	c.afterEvents(keys, func() { c.omemo.dropPending(key) })
}

type omemoExtra struct {
	Markable  bool
	Displayed string
	State     ChatState
	HasState  bool
	Request   bool
	Received  string
	Replace   string
	ReplyTo   string
	ReplyID   string
	Fallback  []fallbackXML
	Retract   []retractXML
	Reactions []reactionsXML
}

func omemoContent(children []byte, lang string) (string, omemoExtra, error) {
	d := xml.NewDecoder(bytes.NewReader(children))
	texts := map[string]string{}
	var extra omemoExtra
	states := 0
	for {
		tok, err := d.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return "", omemoExtra{}, err
		}
		start, ok := tok.(xml.StartElement)
		if !ok {
			continue
		}
		switch {
		case start.Name == (xml.Name{Space: stanza.NSClient, Local: "body"}):
			var b struct {
				Lang string `xml:"http://www.w3.org/XML/1998/namespace lang,attr"`
				Text string `xml:",chardata"`
			}
			if err := d.DecodeElement(&b, &start); err != nil {
				return "", omemoExtra{}, err
			}

			if b.Lang == lang {
				b.Lang = ""
			}
			texts[b.Lang] = b.Text
			continue
		case start.Name == (xml.Name{Space: nsMarkers, Local: "markable"}):
			extra.Markable = true
		case start.Name == (xml.Name{Space: nsMarkers, Local: "displayed"}):
			extra.Displayed = attrID(start)
		case start.Name == (xml.Name{Space: nsReceipts, Local: "request"}):
			extra.Request = true
		case start.Name == (xml.Name{Space: nsReceipts, Local: "received"}):
			extra.Received = attrID(start)
		case start.Name == (xml.Name{Space: nsCorrect, Local: "replace"}):
			extra.Replace = attrID(start)
		case start.Name == (xml.Name{Space: nsReply, Local: "reply"}):
			var r struct {
				To string `xml:"to,attr"`
				ID string `xml:"id,attr"`
			}
			if err := d.DecodeElement(&r, &start); err != nil {
				return "", omemoExtra{}, err
			}
			extra.ReplyTo, extra.ReplyID = r.To, r.ID
			continue
		case start.Name == (xml.Name{Space: nsFallback, Local: "fallback"}):
			var fb fallbackXML
			if err := d.DecodeElement(&fb, &start); err != nil {
				return "", omemoExtra{}, err
			}
			extra.Fallback = append(extra.Fallback, fb)
			continue
		case start.Name == (xml.Name{Space: nsRetract, Local: "retract"}):
			var r retractXML
			if err := d.DecodeElement(&r, &start); err != nil {
				return "", omemoExtra{}, err
			}
			extra.Retract = append(extra.Retract, r)
			continue
		case start.Name == (xml.Name{Space: nsReactions, Local: "reactions"}):
			var r reactionsXML
			if err := d.DecodeElement(&r, &start); err != nil {
				return "", omemoExtra{}, err
			}
			extra.Reactions = append(extra.Reactions, r)
			continue
		case start.Name.Space == nsChatStates:
			if s, known := chatStateNames[start.Name.Local]; known {
				states++
				extra.State = s
			}
		}
		if err := d.Skip(); err != nil {
			return "", omemoExtra{}, err
		}
	}
	extra.HasState = states == 1
	if !extra.HasState {
		extra.State = ""
	}
	return langText(texts), extra, nil
}

func attrID(start xml.StartElement) string {
	for _, a := range start.Attr {
		if a.Name.Local == "id" {
			return a.Value
		}
	}
	return ""
}

const omemoMaxUnlistedBares = 1024

const omemoMaxReplied = 8

func (c *Client) afterReceive(sender string, res omemoResult, err error) {
	if res.Device == 0 {
		return
	}
	m := c.omemo
	a := omemoAddr{res.Version, sender, res.Device}
	refresh := false
	if err == nil || errors.Is(err, ErrNoSession) || errors.Is(err, ErrNotForDevice) {
		unlock := m.lockBares(sender)
		devs, lerr := m.st.devices(sender)
		unlock()
		if lerr != nil {
			c.log.Debug("omemo devices not read", "event", "omemo_devices_failed", "jk", m.st.logJK(sender), "err", lerr)
		}
		i, ok := findDevice(devs, res.Device)
		refresh = lerr == nil && !(ok && slices.ContainsFunc(devs[i].Versions, func(e omemoEntry) bool { return e.V == res.Version && e.Active }))
	}
	var allowed bool
	if refresh || err == nil {
		allowed = sender == m.bare || c.presenceAllowed(sender) || c.roomPeer(sender)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.sess == nil {
		c.log.Debug("omemo tasks dropped", "event", "task_dropped", "task", "after_receive", "reason", "no_session")
		return
	}
	if c.omemoRemoved.Load() {
		c.log.Debug("omemo tasks dropped", "event", "task_dropped", "task", "after_receive", "reason", "removed")
		return
	}

	if refresh {
		switch {
		case !allowed:
			c.log.Debug("omemo device list refresh skipped", "event", "omemo_refresh_skipped", "jk", m.st.logJK(sender), "device_id", res.Device, "reason", "stranger")
		case c.omemoUnlisted[sender]:
			c.log.Debug("omemo device list refresh skipped", "event", "omemo_refresh_skipped", "jk", m.st.logJK(sender), "device_id", res.Device, "reason", "done")
		case len(c.omemoUnlisted) >= omemoMaxUnlistedBares:
			c.log.Debug("omemo device list refresh skipped", "event", "omemo_refresh_skipped", "jk", m.st.logJK(sender), "device_id", res.Device, "reason", "cap")
		default:
			c.omemoUnlisted[sender] = true
			c.log.Debug("omemo device not listed", "event", "omemo_device_unlisted", "jk", m.st.logJK(sender), "device_id", res.Device, "version", res.Version)
			decrypted := err == nil
			f := c.devicesFetch(sender)
			c.goSess("omemo device list refresh", func(ctx context.Context) {
				select {
				case <-f.done:
				case <-ctx.Done():
					return
				}
				if f.err != nil {
					c.log.Debug("omemo device list refresh failed", "event", "omemo_device_list_failed", "jk", m.st.logJK(sender), "err", f.err)
					return
				}
				if !decrypted {
					return
				}

				defer m.lockBares(sender)()
				if err := m.st.setLearned(sender, res.Device, res.Version, res.IK); err != nil {
					c.log.Debug("omemo version not learned", "event", "omemo_version_learn_skipped", "jk", m.st.logJK(sender), "device_id", res.Device, "version", res.Version, "reason", "store", "err", err)
				}
			})
		}
	}
	if err != nil {
		return
	}
	var reason string
	switch {
	case res.NewSession || res.KEX && !c.replied(a):
		reason = "kex"
	case res.Heartbeat:
		reason = "heartbeat"
	default:
		return
	}
	if !allowed {
		c.log.Debug("omemo empty message skipped", "event", "omemo_empty_skipped", "jk", m.st.logJK(sender), "device_id", res.Device, "reason", "stranger")
		return
	}
	if reason == "kex" {
		c.noteReplied(a)
	}
	sess := c.sess
	c.goSess("omemo empty message", func(ctx context.Context) { c.sendEmpty(ctx, sess, a, reason) })
}

func (c *Client) replied(a omemoAddr) bool {
	return slices.Contains(c.omemoReplied[a.bare], a)
}

func (c *Client) noteReplied(a omemoAddr) {
	list := c.omemoReplied[a.bare]
	if slices.Contains(list, a) {
		return
	}
	list = append(list, a)
	if len(list) > omemoMaxReplied {
		list = list[len(list)-omemoMaxReplied:]
	}
	c.omemoReplied[a.bare] = list
}

func (c *Client) sendEmpty(ctx context.Context, sess *xmpp.Session, a omemoAddr, reason string) error {
	to, err := jid.Parse(a.bare)
	var el xml.TokenReader
	if err == nil {
		el, err = c.omemo.emptyMessage(a.v, a.bare, a.id)
	}
	if err == nil {
		msg := stanza.Message{ID: rand.Text(), To: to, Type: stanza.ChatMessage}
		store := xmlstream.Wrap(nil, xml.StartElement{Name: xml.Name{Space: nsHints, Local: "store"}})
		err = sess.Send(ctx, msg.Wrap(xmlstream.MultiReader(el, store)))
	}
	if err != nil {
		c.log.Debug("omemo empty message failed", "event", "omemo_empty_failed", "jk", c.omemo.st.logJK(a.bare), "device_id", a.id, "reason", reason, "err", err)
		return err
	}
	c.log.Debug("omemo empty message sent", "event", "omemo_empty_sent", "jk", c.omemo.st.logJK(a.bare), "device_id", a.id, "reason", reason)
	return nil
}

func (c *Client) goSess(name string, f func(ctx context.Context)) {
	sess, ctx := c.sess, c.sessCtx
	if sess == nil {
		c.log.Debug("task dropped", "event", "task_dropped", "task", name, "reason", "no_session")
		return
	}
	go func() {
		defer func() {
			r := recover()
			if r == nil {
				return
			}
			c.mu.Lock()
			same := c.sess == sess
			c.mu.Unlock()
			err := fmt.Errorf("bisat: panic in %s: %v", name, r)
			c.log.Debug("panic recovered", "event", "panic", "err", err, "session_ended", !same)
			if same {
				c.end(StateFailed, err)
			}
		}()
		f(ctx)
	}()
}
