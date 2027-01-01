// SPDX-License-Identifier: AGPL-3.0-only

package bisat

import (
	"cmp"
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"mellium.im/xmlstream"

	"github.com/confund0/siproxygo-lib/internal/xmpp"
	"github.com/confund0/siproxygo-lib/internal/xmpp/history"
	"github.com/confund0/siproxygo-lib/internal/xmpp/jid"
	"github.com/confund0/siproxygo-lib/internal/xmpp/muc"
	"github.com/confund0/siproxygo-lib/internal/xmpp/stanza"
)

const defaultRoomJoinTimeout = 30 * time.Second

const roomInHoldMax = 500

type RoomState int

const (
	RoomStateJoining RoomState = iota + 1

	RoomStateJoined

	RoomStateLeaving
)

type JoinOptions struct {
	Password   string
	NoHistory  bool
	MaxStanzas int
	Since      time.Time
	Config     *Form
}

type Room struct {
	JID, Nick string
	State     RoomState
	Subject   string
	Info      DiscoInfo
	Codes     []int
	Occupant  Occupant
}

type Occupant struct {
	Nick              string
	JID               string
	Affiliation, Role string
	Show, Status      string
	Self              bool
	OccupantID        string
}

type joinResult struct {
	nick   string
	codes  []int
	err    error
	inRoom bool
}

var errJoinEnded = errors.New("join ended")

type mucRoom struct {
	jid          jid.JID
	nick         string
	opts         JoinOptions
	state        RoomState
	info         DiscoInfo
	infoSeq      int
	infoAt       int
	occupants    map[string]Occupant
	avatars      map[string]string
	avatar       string
	members      map[string]string
	membersOK    bool
	membersFetch *devFetch
	touched      map[string]bool
	subject      string
	codes        []int
	last         time.Time
	activity     time.Duration
	lastPing     time.Duration
	pinging      bool
	pingDue      bool
	held         bool
	inHold       []func()
	inCut        int
	presSent     bool
	gen          int
	joined       chan joinResult
	done         chan struct{}
	res          *joinResult
	mamDone      bool
	renaming     chan error
	renamed      bool
	renameTo     string
	live         *liveMarks

	sendMu sync.Mutex
}

type roomRun struct {
	gen    int
	opts   JoinOptions
	rejoin bool
	joined chan joinResult
	done   chan struct{}
}

func (r *mucRoom) view() Room {
	v := Room{JID: r.jid.String(), Nick: r.nick, State: r.state, Subject: r.subject,
		Info: r.info.clone(), Codes: slices.Clone(r.codes)}
	if r.state == RoomStateJoined {
		v.Occupant = r.occupants[r.nick]
	}
	return v
}

func (r *mucRoom) infoStart() int {
	r.infoSeq++
	return r.infoSeq
}

func (r *mucRoom) setInfo(seq int, inf DiscoInfo) bool {
	if seq < r.infoAt {
		return false
	}
	r.info, r.infoAt = inf, seq
	return true
}

func (r *mucRoom) setAvatar(nick, hash string) bool {
	if r.avatars[nick] == hash {
		return false
	}
	if hash == "" {
		delete(r.avatars, nick)
		return true
	}
	if r.avatars == nil {
		r.avatars = map[string]string{}
	}
	r.avatars[nick] = hash
	return true
}

func (c *Client) roomAvatarLocked(r *mucRoom) {
	key := r.jid.String()
	h := firstRoomAvatar(r.info)
	if h != "" || r.avatar != "" {
		c.emit(AvatarChanged{JID: key, Hash: h, Source: "vcard", Room: true})
		c.log.Debug("room avatar changed", "event", "room_avatar_changed", "room", key)
	}
	r.avatar = h
}

func (c *Client) roomAvatarsLocked(r *mucRoom) {
	key := r.jid.String()
	for _, nick := range slices.Sorted(maps.Keys(r.avatars)) {
		c.emit(AvatarChanged{JID: key + "/" + nick, Hash: r.avatars[nick], Source: "vcard", Room: true})
		c.log.Debug("avatar changed", "event", "avatar_changed", "source", "vcard", "room", key, "nick", nick)
	}
}

func (r *mucRoom) occupantJID() jid.JID {
	j, _ := r.jid.WithResource(r.nick)
	return j
}

func (r *mucRoom) finish(res joinResult) {
	if r.res == nil {
		r.res = &res
		close(r.done)
	}
}

type mucUserXML struct {
	Items []struct {
		Affiliation string `xml:"affiliation,attr"`
		Role        string `xml:"role,attr"`
		JID         string `xml:"jid,attr"`
		Nick        string `xml:"nick,attr"`
		Actor       struct {
			Nick string `xml:"nick,attr"`
			JID  string `xml:"jid,attr"`
		} `xml:"actor"`
		Reason string `xml:"reason"`
	} `xml:"item"`
	Status []struct {
		Code string `xml:"code,attr"`
	} `xml:"status"`
	Destroy *struct {
		JID    string `xml:"jid,attr"`
		Reason string `xml:"reason"`
	} `xml:"destroy"`
	Invite *struct {
		From     string `xml:"from,attr"`
		To       string `xml:"to,attr"`
		Reason   string `xml:"reason"`
		Continue *struct {
			Thread string `xml:"thread,attr"`
		} `xml:"continue"`
	} `xml:"invite"`
	Decline *struct {
		From   string `xml:"from,attr"`
		To     string `xml:"to,attr"`
		Reason string `xml:"reason"`
	} `xml:"decline"`
	Password string `xml:"password"`
}

func (x *mucUserXML) codes() []int {
	var out []int
	for _, s := range x.Status {
		if n, err := strconv.Atoi(s.Code); err == nil {
			out = append(out, n)
		}
	}
	return out
}

func roomJID(room string) (jid.JID, error) {
	j, err := jid.Parse(room)
	if err != nil {
		return jid.JID{}, err
	}
	if j.Localpart() == "" || j.Resourcepart() != "" {
		return jid.JID{}, errors.New("not a bare JID with a localpart")
	}
	return j, nil
}

func (c *Client) JoinRoom(ctx context.Context, room, nick string, o JoinOptions) (Room, error) {
	const op = "join room"
	rj, err := roomJID(room)
	if err != nil {
		return Room{}, fmt.Errorf("bisat: %s: room: %w: %w", op, err, ErrInvalidArgument)
	}
	if nick == "" {
		return Room{}, fmt.Errorf("bisat: %s: empty nick: %w", op, ErrInvalidArgument)
	}
	if _, err := rj.WithResource(nick); err != nil {
		return Room{}, fmt.Errorf("bisat: %s: nick: %w: %w", op, err, ErrInvalidArgument)
	}
	if o.Config != nil {

		f := Form{Fields: slices.Clone(o.Config.Fields)}
		for i := range f.Fields {
			f.Fields[i].Values = slices.Clone(f.Fields[i].Values)
		}
		o.Config = &f
	}
	key := rj.String()
	c.mu.Lock()
	if c.sess == nil {
		c.mu.Unlock()
		return Room{}, fmt.Errorf("bisat: %s: %w", op, ErrNotConnected)
	}
	c.roomsMu.Lock()

	delete(c.invited, key)
	r := c.rooms[key]
	switch {
	case r == nil:
		r = &mucRoom{jid: rj, nick: nick, opts: o, occupants: map[string]Occupant{}, members: map[string]string{}, done: make(chan struct{})}
		c.rooms[key] = r
		c.log.Debug("room join", "event", "room_join", "room", key)
		c.startJoin(r, false)
	case r.nick != nick || r.state == RoomStateLeaving:
		c.roomsMu.Unlock()
		c.mu.Unlock()
		return Room{}, fmt.Errorf("bisat: %s: in the room as another nick, or leaving it", op)
	case r.state == RoomStateJoined:
		v := r.view()
		c.log.Debug("room joined again", "event", "room_join_again", "room", key)
		c.emit(RoomJoined{Room: key, Nick: r.nick, Rejoin: false, Occupant: v.Occupant, Occupants: r.occupantList(), Info: v.Info.clone()})
		c.roomsMu.Unlock()
		c.mu.Unlock()
		return v, nil
	}
	done := r.done
	c.roomsMu.Unlock()
	c.mu.Unlock()
	select {
	case <-done:
	case <-ctx.Done():
		if c.joinCancel(r) {
			return Room{}, fmt.Errorf("bisat: %s: %w", op, ctx.Err())
		}
	}
	c.roomsMu.Lock()
	defer c.roomsMu.Unlock()
	if r.res.err != nil {
		return Room{}, fmt.Errorf("bisat: %s: %w", op, r.res.err)
	}
	return r.view(), nil
}

func (c *Client) joinCancel(r *mucRoom) bool {
	key := r.jid.String()
	c.mu.Lock()
	c.roomsMu.Lock()
	mine := c.rooms[key] == r && r.res == nil
	held := r.held
	if mine {
		delete(c.rooms, key)
		r.held = false
		c.dropInHoldLocked(r, "cancel")
		r.finish(joinResult{err: context.Canceled})
	}
	occ := r.occupantJID()
	c.roomsMu.Unlock()
	c.mu.Unlock()
	if !mine {
		return false
	}
	c.log.Debug("room join cancelled", "event", "room_join_cancelled", "room", key)
	if held {
		c.roomHeldFail(r)
	}
	c.sendPresence(context.Background(), "join room", stanza.Presence{To: occ, Type: stanza.UnavailablePresence}, nil)
	return true
}

func (c *Client) startJoin(r *mucRoom, rejoin bool) {
	o := r.opts
	if rejoin {
		r.held = true
		r.occupants = map[string]Occupant{}
		r.avatars = nil
		if !r.last.IsZero() {

			o = JoinOptions{Password: o.Password, Since: r.last, Config: o.Config}
		}
	}
	if r.res != nil {
		r.done, r.res = make(chan struct{}), nil
	}
	r.renameEnd(ErrNotJoined)

	r.mamDone, r.live = false, r.live.carry()
	r.state, r.pingDue, r.presSent = RoomStateJoining, false, false
	r.gen++
	r.joined = make(chan joinResult, 1)
	run := roomRun{gen: r.gen, opts: o, rejoin: rejoin, joined: r.joined, done: r.done}
	sess := c.sess
	c.goSess("room join", func(ctx context.Context) { c.roomJoin(ctx, sess, r, run) })
}

func (c *Client) roomJoin(ctx context.Context, sess *xmpp.Session, r *mucRoom, run roomRun) {
	key := r.jid.String()
	res := c.roomJoinSteps(ctx, sess, r, run)
	if res.err != nil && ctx.Err() != nil {
		c.log.Debug("room join stopped", "event", "room_join_stopped", "room", key, "err", res.err)
		return
	}
	c.mu.Lock()
	c.roomsMu.Lock()
	if c.rooms[key] != r || r.gen != run.gen {
		c.roomsMu.Unlock()
		c.mu.Unlock()
		c.log.Debug("room join run stale", "event", "room_join_stale", "room", key)
		return
	}
	held, leave := r.held, false
	switch {
	case res.err != nil && r.state != RoomStateLeaving:
		c.log.Debug("room join failed", "event", "room_join_failed", "room", key, "rejoin", held, "err", res.err)
		delete(c.rooms, key)
		c.roomRecDrop(key, false)
		c.dropInHoldLocked(r, "join_failed")
		r.held, leave = false, res.inRoom
		if held || leave {
			c.emit(RoomLeft{Room: key, Cause: LeaveJoinFailed, Err: res.err})
		}
	case res.err == nil && r.state == RoomStateJoining:

		r.state = RoomStateJoined
		c.roomsJoined[key] = true
		c.log.Debug("room joined", "event", "room_joined", "room", key, "rejoin", held, "occupants", len(r.occupants))
		c.emit(RoomJoined{Room: key, Nick: r.nick, Codes: slices.Clone(r.codes), Rejoin: held,
			Occupant: r.occupants[r.nick], Occupants: r.occupantList(), Info: r.info.clone()})
		if r.inHold != nil {
			c.r.pushChat(key, func() { c.roomInReplay(r) })
		}
		c.roomAvatarLocked(r)
		c.roomAvatarsLocked(r)
	}
	r.finish(res)
	resend := false
	if res.err == nil && r.state == RoomStateJoined {
		c.roomMAMStart(r)
		if c.omemo != nil && !c.omemoRemoved.Load() && omemoRoom(r.info.Features) {
			r.membersOK = false
			c.roomMembersFetch(r)
		}
		if occupantIDResendNeeded(r) {
			c.log.Debug("room occupant-id resend", "event", "room_occupant_id_resend", "room", key)
			resend = true
		}
	}
	occ := r.occupantJID()
	c.roomsMu.Unlock()
	c.mu.Unlock()
	if leave {
		c.sendPresence(ctx, "join room", stanza.Presence{To: occ, Type: stanza.UnavailablePresence}, nil)
	}
	if resend {
		c.roomOccupantIDResend(ctx, key, occ)
	}
	switch {
	case !held:
	case res.err != nil:
		c.roomHeldFail(r)
	default:
		c.roomHeldSend(ctx, sess, r, run.gen)
	}
}

func (c *Client) roomJoinSteps(ctx context.Context, sess *xmpp.Session, r *mucRoom, run roomRun) joinResult {
	key := r.jid.String()
	res := c.roomJoinTry(ctx, sess, r, run)
	for n := 0; run.rejoin && joinRetry(res.err) && ctx.Err() == nil; n++ {
		c.mu.Lock()
		d := c.retryDelay(n)
		c.mu.Unlock()
		c.log.Debug("room rejoin retry", "event", "room_rejoin_retry", "room", key, "n", n, "delay", d, "err", res.err)
		t := time.NewTimer(d)
		select {
		case <-ctx.Done():
		case <-run.done:
			res = joinResult{err: errJoinEnded}
		case res = <-run.joined:

		case <-t.C:
			res = c.roomJoinTry(ctx, sess, r, run)
		}
		t.Stop()
	}
	if res.err != nil || !slices.Contains(res.codes, 201) {
		return res
	}
	sctx, cancel := c.joinStepCtx(ctx, run)
	if run.opts.Config != nil {

		err := c.configureRoom(sctx, sess, r.jid, *run.opts.Config)
		cancel()
		if err != nil {

			c.log.Debug("room config failed", "event", "room_config_failed", "room", key, "err", err)
			c.mu.Lock()
			d := c.roomJoinTimeout
			c.mu.Unlock()
			cctx, ccancel := context.WithTimeout(ctx, d)
			cerr := c.cancelRoomConfig(cctx, sess, r.jid)
			ccancel()
			return joinResult{err: wrapIQErr("configure room", err), inRoom: cerr != nil}
		}
	} else {

		iq := stanza.IQ{Type: stanza.SetIQ, To: r.jid}.Wrap(xmlstream.Wrap(
			xmlstream.Wrap(nil, xml.StartElement{Name: xml.Name{Space: "jabber:x:data", Local: "x"},
				Attr: []xml.Attr{{Name: xml.Name{Local: "type"}, Value: "submit"}}}),
			xml.StartElement{Name: xml.Name{Space: muc.NSOwner, Local: "query"}}))
		err := sess.UnmarshalIQ(sctx, iq, nil)
		cancel()
		if err != nil {

			c.log.Debug("instant room failed", "event", "room_instant_failed", "room", key, "err", err)
			return joinResult{err: wrapIQErr("instant room", err), inRoom: true}
		}
	}

	c.roomsMu.Lock()
	seq := r.infoStart()
	c.roomsMu.Unlock()
	sctx, cancel = c.joinStepCtx(ctx, run)
	inf, err := c.discoInfo(sctx, "join room", key, "")
	cancel()
	if err != nil {
		c.log.Debug("new room info failed", "event", "room_info_failed", "room", key, "err", err)
		return res
	}
	c.roomsMu.Lock()
	infoOK := true
	if c.rooms[key] == r && r.gen == run.gen {
		infoOK = r.setInfo(seq, inf)
	}
	c.roomsMu.Unlock()
	if !infoOK {
		c.log.Debug("room info stale", "event", "room_info_stale", "room", key, "seq", seq)
	}
	return res
}

func joinRetry(err error) bool {
	var se *StanzaError
	switch {
	case err == nil, errors.Is(err, errJoinEnded), errors.Is(err, ErrNotJoined):
		return false
	case errors.As(err, &se):
		return se.Condition == string(stanza.RemoteServerNotFound) || se.Condition == string(stanza.RemoteServerTimeout)
	}
	return true
}

func (c *Client) joinStepCtx(ctx context.Context, run roomRun) (context.Context, context.CancelFunc) {
	if !run.rejoin {
		return ctx, func() {}
	}
	c.mu.Lock()
	d := c.roomJoinTimeout
	c.mu.Unlock()
	return context.WithTimeout(ctx, d)
}

func (c *Client) roomJoinTry(ctx context.Context, sess *xmpp.Session, r *mucRoom, run roomRun) joinResult {
	const op = "join room"
	key := r.jid.String()
	c.roomsMu.Lock()
	seq := r.infoStart()
	c.roomsMu.Unlock()
	ctx, cancel := c.joinStepCtx(ctx, run)
	defer cancel()
	inf, err := c.discoInfo(ctx, op, key, "")
	var se *StanzaError
	switch {
	case err == nil:
	case errors.As(err, &se) && se.Condition == string(stanza.ItemNotFound):
		c.log.Debug("room is new", "event", "room_new", "room", key)
	default:
		return joinResult{err: err}
	}
	c.mu.Lock()
	show, status := c.show, c.status
	c.roomsMu.Lock()
	cur := c.rooms[key] == r && r.gen == run.gen && r.res == nil
	infoOK := r.setInfo(seq, inf)
	if cur {

		r.presSent = true
	}
	occ := r.occupantJID()
	c.roomsMu.Unlock()
	c.mu.Unlock()
	if !infoOK {
		c.log.Debug("room info stale", "event", "room_info_stale", "room", key, "seq", seq)
	}
	if !cur {
		return joinResult{err: errJoinEnded}
	}
	var opts []muc.Option
	if run.opts.Password != "" {
		opts = append(opts, muc.Password(run.opts.Password))
	}

	archive := slices.Contains(inf.Features, history.NS)
	if run.opts.NoHistory || archive {
		opts = append(opts, muc.MaxBytes(0))
	}
	if run.opts.MaxStanzas > 0 && !archive {
		opts = append(opts, muc.MaxHistory(uint64(run.opts.MaxStanzas)))
	}
	if !run.opts.Since.IsZero() && !archive {
		opts = append(opts, muc.Since(run.opts.Since))
	}
	p := stanza.Presence{To: occ}.Wrap(xmlstream.MultiReader(c.presencePayload(show, status, time.Time{}), muc.JoinPayload(opts...)))
	if err := sess.Send(ctx, p); err != nil {
		return joinResult{err: err}
	}
	c.log.Debug("room join sent", "event", "room_join_sent", "room", key, "since", !run.opts.Since.IsZero())
	select {
	case res := <-run.joined:
		return res
	case <-run.done:
		return joinResult{err: errJoinEnded}
	case <-ctx.Done():
		return joinResult{err: ctx.Err()}
	}
}

func (c *Client) roomHeldSend(ctx context.Context, sess *xmpp.Session, r *mucRoom, gen int) {
	key := r.jid.String()
	r.sendMu.Lock()
	defer r.sendMu.Unlock()
	c.mu.Lock()
	c.roomsMu.Lock()
	ok := c.rooms[key] == r && r.gen == gen && r.held && r.state == RoomStateJoined
	if ok {
		r.held = false
	}
	c.roomsMu.Unlock()
	c.mu.Unlock()
	if !ok {
		return
	}

	queued := c.smQueued()
	out, err := c.outboxScan(func(id string, raw []byte) bool {
		if queued[id] {
			c.log.Debug("outbox entry in the sm queue", "event", "outbox_skip_queued", "id", id)
			return false
		}
		return roomOf(messageTo(raw)) == key
	})
	if err != nil {

		c.log.Debug("outbox read failed", "event", "outbox_read_failed", "err", err)
		return
	}
	c.log.Debug("room messages sent after rejoin", "event", "room_held_sent", "room", key, "n", len(out))
	if err := c.outboxSend(ctx, sess, out); err != nil {
		c.log.Debug("room held send failed", "event", "room_held_send_failed", "room", key, "err", err)
	}
}

func (c *Client) roomHeldFail(r *mucRoom) {
	key := r.jid.String()
	r.sendMu.Lock()
	defer r.sendMu.Unlock()
	out, err := c.outboxScan(func(_ string, raw []byte) bool { return roomOf(messageTo(raw)) == key })
	if err != nil {
		c.log.Debug("outbox read failed", "event", "outbox_read_failed", "err", err)
		return
	}
	ops := make([]Op, len(out))
	for i, e := range out {
		ops[i] = Op{NS: []byte(outboxNS), Key: e.key, Delete: true}
	}
	if err := c.store.batch(ops); err != nil {
		c.log.Debug("outbox delete failed", "event", "outbox_delete_failed", "err", err)
	}
	c.log.Debug("room messages failed", "event", "room_held_failed", "room", key, "n", len(out))
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, e := range out {
		c.emit(MessageError{ID: string(e.key), From: key, Type: "groupchat", Err: &StanzaError{Type: string(stanza.Cancel), Condition: string(stanza.NotAcceptable)}})
	}
}

func (c *Client) roomInHold(bare string, f func()) bool {
	c.roomsMu.Lock()
	defer c.roomsMu.Unlock()
	r := c.rooms[bare]
	if r == nil || !(r.state == RoomStateJoining || r.inHold != nil) {
		return false
	}
	if len(r.inHold) == roomInHoldMax {
		copy(r.inHold, r.inHold[1:])
		r.inHold[len(r.inHold)-1] = f
		r.inCut++
	} else {
		r.inHold = append(r.inHold, f)
	}
	return true
}

func (c *Client) roomInReplay(r *mucRoom) {
	key := r.jid.String()
	c.roomsMu.Lock()
	ok := c.rooms[key] == r && r.state == RoomStateJoined
	var h []func()
	var cut int
	if ok {
		h, cut = r.inHold, r.inCut
		r.inHold, r.inCut = nil, 0
	}
	c.roomsMu.Unlock()
	if !ok {

		return
	}
	c.log.Debug("room in hold replayed", "event", "room_in_hold_replayed", "room", key, "n", len(h), "cut", cut)
	for _, f := range h {
		f()
	}
}

func (c *Client) dropInHoldLocked(r *mucRoom, reason string) {
	if r.inHold == nil {
		return
	}
	c.log.Debug("room in hold dropped", "event", "room_in_hold_dropped", "room", r.jid.String(), "n", len(r.inHold), "cut", r.inCut, "reason", reason)
	r.inHold, r.inCut = nil, 0
}

func roomOf(s string) string {
	bare, _, _ := strings.Cut(s, "/")
	return bare
}

func (c *Client) roomKnown(bare string) bool {
	c.roomsMu.Lock()
	defer c.roomsMu.Unlock()
	return c.rooms[bare] != nil
}

func (c *Client) roomOrLeft(bare string) bool {
	c.roomsMu.Lock()
	defer c.roomsMu.Unlock()
	return c.rooms[bare] != nil || c.roomsJoined[bare]
}

func (c *Client) roomSource(gc bool, from, peer string) RoomSource {
	switch {
	case gc && !strings.Contains(from, "/"):
		return RoomSourceRoom
	case gc:
		return RoomSourceGroupchat
	case !c.roomKnown(roomOf(peer)):
		return RoomSourceNone
	case strings.Contains(peer, "/"):
		return RoomSourcePrivate
	default:
		return RoomSourceRoom
	}
}

func (c *Client) roomWaits(to string, newStream bool) bool {
	c.roomsMu.Lock()
	defer c.roomsMu.Unlock()
	r := c.rooms[roomOf(to)]
	return r != nil && (r.held || newStream && r.state != RoomStateLeaving)
}

func (c *Client) roomsSession(resumed bool) {
	c.roomsMu.Lock()
	defer c.roomsMu.Unlock()
	for room, p := range c.invited {
		switch {
		case p.done && !resumed:

			delete(c.invited, room)
		case p.done:

		default:

			c.log.Debug("room invite check again", "event", "invite_check_again", "room", room)
			c.goSess("invite check", func(ctx context.Context) { c.checkInvite(ctx, p) })
		}
	}
	for key, r := range c.rooms {

		r.live = r.live.carry()
		switch {
		case r.state == RoomStateLeaving && !resumed:
			delete(c.rooms, key)
			c.log.Debug("room left with the session", "event", "room_left", "room", key, "cause", LeaveRequested)
			c.emit(RoomLeft{Room: key, Cause: LeaveRequested})
			c.roomRecDrop(key, true)
		case r.state == RoomStateLeaving:
		case !resumed || r.state == RoomStateJoining:

			c.log.Debug("room rejoin", "event", "room_rejoin", "room", key, "resumed", resumed)
			c.startJoin(r, true)
		default:
			r.pingDue = true
			if !r.mamDone {

				c.roomMAMStart(r)
			}
		}
	}
	c.kickRoomPing()
}

func (c *Client) roomPresence(p *presenceXML) {
	key := p.From.Bare().String()
	c.mu.Lock()
	ended := c.sess == nil
	c.roomsMu.Lock()
	r := c.rooms[key]

	failHeld := r != nil && !ended && c.roomPresenceLocked(r, p)
	c.roomsMu.Unlock()
	c.mu.Unlock()
	switch {
	case ended:
		c.log.Debug("presence dropped", "event", "room_presence_dropped", "reason", "no_session")
	case r == nil:
		c.log.Debug("presence dropped", "event", "room_presence_dropped", "reason", "room_gone")
	}
	if failHeld {
		c.roomHeldFail(r)
	}
}

func (c *Client) roomPresenceLocked(r *mucRoom, p *presenceXML) (failHeld bool) {
	key := r.jid.String()
	nick := p.From.Resourcepart()
	var x mucUserXML
	if p.MUCUser != nil {
		x = *p.MUCUser
	}
	codes := x.codes()

	self := slices.Contains(codes, 110) || nick != "" && nick == r.nick
	r.activity = now()
	o := Occupant{Nick: nick, Self: self}
	if len(x.Items) > 0 {
		it := x.Items[0]
		o.JID, o.Affiliation, o.Role = it.JID, it.Affiliation, it.Role
	}

	if p.OccupantID != nil {
		if slices.Contains(r.info.Features, nsOccupantID) {
			o.OccupantID = p.OccupantID.ID
		} else {
			c.log.Debug("occupant-id ignored", "event", "occupant_id_ignored", "room", key, "nick", nick)
		}
	}

	if nick == "" && p.Type != stanza.ErrorPresence {

		if p.Type == "" && r.state != RoomStateLeaving {

			h, ok := c.vcardUpdateHash(p)
			cur := firstRoomAvatar(r.info)
			reread := ok && h != cur || !ok && slices.Contains(codes, 104)
			if reread {
				seq := r.infoStart()
				c.roomInfoReread(key, r, seq)
			}
			c.log.Debug("room avatar hint", "event", "room_avatar_hint", "room", key, "reread", reread)
		}
		c.log.Debug("presence dropped", "event", "room_presence_dropped", "reason", "bare_room", "room", key)
		return false
	}
	if p.Type != stanza.ErrorPresence && o.JID != "" && o.Affiliation != "" {

		r.setMember(o.JID, o.Affiliation)
	}
	switch p.Type {
	case stanza.ErrorPresence:
		se := newStanzaError(p.Err)
		c.log.Debug("room presence error", "event", "room_presence_error", "room", key, "state", int(r.state), "condition", se.Condition)
		switch r.state {
		case RoomStateJoining:
			select {
			case r.joined <- joinResult{err: se}:
			default:
			}
		case RoomStateJoined:
			if r.renaming != nil && nick == r.renameTo {

				r.renameEnd(se)
				return false
			}

			c.pingRoomLocked(r)
		}
		return false

	case stanza.AvailablePresence:
		texts := make(map[string]string, len(p.Status))
		for _, s := range p.Status {
			texts[s.Lang] = s.Text
		}
		o.Status = langText(texts)
		if validShow(p.Show) {
			o.Show = p.Show
		}
		r.occupants[nick] = o
		hash, hashOK := c.vcardUpdateHash(p)
		changed := hashOK && r.setAvatar(nick, hash)
		if hashOK && !changed {
			c.log.Debug("avatar vcard ignored", "event", "avatar_vcard_ignored", "reason", "same", "room", key, "nick", nick)
		}
		switch {
		case r.state == RoomStateJoining && self:

			r.nick, r.codes = nick, codes
			if !slices.Contains(codes, 201) {
				r.state = RoomStateJoined
				c.roomsJoined[key] = true
				c.log.Debug("room joined", "event", "room_joined", "room", key, "rejoin", r.held, "occupants", len(r.occupants))
				c.emit(RoomJoined{Room: key, Nick: nick, Codes: slices.Clone(codes), Rejoin: r.held,
					Occupant: o, Occupants: r.occupantList(), Info: r.info.clone()})
				if r.inHold != nil {
					c.r.pushChat(key, func() { c.roomInReplay(r) })
				}
				c.roomAvatarLocked(r)
				c.roomAvatarsLocked(r)
			}
			select {
			case r.joined <- joinResult{nick: nick, codes: codes}:
			default:
			}
		case r.state == RoomStateJoined:
			if self && r.renamed {

				r.nick = nick
				r.renameEnd(nil)
			}
			c.emit(OccupantChanged{Room: key, Occupant: o, Available: true, Codes: codes})
			if changed {
				c.emit(AvatarChanged{JID: key + "/" + nick, Hash: hash, Source: "vcard", Room: true})
				c.log.Debug("avatar changed", "event", "avatar_changed", "source", "vcard", "room", key, "nick", nick)
			}
		}
		return false

	case stanza.UnavailablePresence:
	default:
		c.log.Debug("presence dropped", "event", "room_presence_dropped", "reason", "type", "type", p.Type)
		return false
	}

	if old, ok := r.occupants[nick]; ok {
		o.Show, o.Status = old.Show, old.Status
	}
	delete(r.occupants, nick)
	delete(r.avatars, nick)
	newNick := ""
	if slices.Contains(codes, 303) && len(x.Items) > 0 {
		newNick = x.Items[0].Nick
	}
	switch {
	case !self || newNick != "":
		if self {

			r.nick, r.renamed = newNick, r.renaming != nil
		}
		if r.state == RoomStateJoined {
			c.emit(OccupantChanged{Room: key, Occupant: o, NewNick: newNick, Codes: codes})
		}
		return false
	case r.state == RoomStateLeaving:
		delete(c.rooms, key)
		c.log.Debug("room left", "event", "room_left", "room", key, "cause", LeaveRequested)
		c.emit(RoomLeft{Room: key, Codes: codes, Cause: LeaveRequested})
		c.roomRecDrop(key, true)
		return false
	case r.state == RoomStateJoining:
		select {
		case r.joined <- joinResult{err: ErrNotJoined}:
		default:
		}
		return false
	case slices.Contains(codes, 333):

		c.pingRoomLocked(r)
		return false
	}

	delete(c.rooms, key)
	r.renameEnd(ErrNotJoined)
	c.dropInHoldLocked(r, "left")
	failHeld, r.held = r.held, false
	left := RoomLeft{Room: key, Codes: codes}
	if len(x.Items) > 0 {
		it := x.Items[0]
		left.Actor, left.Reason = cmp.Or(it.Actor.Nick, it.Actor.JID), it.Reason
	}
	if x.Destroy != nil {
		left.Alternate, left.Reason = x.Destroy.JID, x.Destroy.Reason
	}
	left.Cause = leaveCause(codes, x.Destroy != nil)
	c.log.Debug("room left", "event", "room_left", "room", key, "codes", fmt.Sprint(codes), "cause", left.Cause)
	c.emit(left)

	c.roomRecDrop(key, left.Cause == LeaveDestroyed)
	return failHeld
}

func leaveCause(codes []int, destroyed bool) LeaveCause {
	switch {
	case destroyed:
		return LeaveDestroyed
	case slices.Contains(codes, 332):
		return LeaveShutdown
	case slices.Contains(codes, 307):
		return LeaveKicked
	case slices.Contains(codes, 301):
		return LeaveBanned
	case slices.Contains(codes, 322):
		return LeaveMembersOnly
	case slices.Contains(codes, 321):
		return LeaveAffiliation
	default:
		return LeaveRemoved
	}
}

func (c *Client) roomMessage(local, from jid.JID, stamp time.Time, real, tag string, mam bool) (sent, sid, occupantID bool, realJID string, ok bool) {
	c.roomsMu.Lock()
	defer c.roomsMu.Unlock()
	r := c.rooms[from.Bare().String()]
	if r == nil || r.state != RoomStateJoined {
		return false, false, false, "", false
	}
	r.activity = now()
	if stamp.IsZero() {
		stamp = time.Now()
	}
	if stamp.After(r.last) {
		r.last = stamp
	}
	nick := from.Resourcepart()
	if real == "" && !mam {
		real = r.occupants[nick].JID
	}
	feature := slices.Contains(r.info.Features, nsOccupantID)

	sent = nick != "" && nick == r.nick || real != "" && roomOf(real) == local.Bare().String() ||
		feature && tag != "" && tag == r.occupants[r.nick].OccupantID
	return sent, slices.Contains(r.info.Features, nsSID), feature, real, true
}

func (c *Client) roomPM(occ jid.JID, tag string, arch bool) (real, occID string) {
	c.roomsMu.Lock()
	defer c.roomsMu.Unlock()
	key := occ.Bare().String()
	r := c.rooms[key]
	if r == nil || r.state != RoomStateJoined {
		c.log.Debug("room PM sender unknown", "event", "room_pm_sender", "reason", "not_joined", "room", key)
		return "", ""
	}
	feature := slices.Contains(r.info.Features, nsOccupantID)
	if feature && tag != "" {
		for _, o := range r.occupants {
			if o.OccupantID == tag {
				return o.JID, tag
			}
		}
		c.log.Debug("room PM sender unknown", "event", "room_pm_sender", "reason", "no_occupant_id", "room", key)
		return "", tag
	}
	if arch {
		c.log.Debug("room PM sender unknown", "event", "room_pm_sender", "reason", "mam_no_tag", "room", key)
		return "", ""
	}
	o := r.occupants[occ.Resourcepart()]
	return o.JID, o.OccupantID
}

func (c *Client) pmRecipient(to jid.JID) (string, error) {
	c.roomsMu.Lock()
	defer c.roomsMu.Unlock()
	key := to.Bare().String()
	r := c.rooms[key]
	if r == nil || r.state != RoomStateJoined || r.held {
		c.log.Debug("room PM recipient refused", "event", "omemo_room_pm", "reason", "not_joined", "room", key)
		return "", ErrNotJoined
	}
	if !slices.Contains(r.info.Features, "muc_nonanonymous") {
		c.log.Debug("room PM recipient refused", "event", "omemo_room_pm", "reason", "anonymous", "room", key)
		return "", ErrNotAllowed
	}
	o, ok := r.occupants[to.Resourcepart()]
	if !ok {
		c.log.Debug("room PM recipient refused", "event", "omemo_room_pm", "reason", "unknown_occupant", "room", key)
		return "", ErrUnknownSender
	}
	bare, err := bareOf(o.JID)
	if err != nil {
		c.log.Debug("room PM recipient refused", "event", "omemo_room_pm", "reason", "unknown_occupant", "room", key)
		return "", ErrUnknownSender
	}
	return bare, nil
}

func (c *Client) roomSubject(e MessageReceived, subject string) {
	key := roomOf(e.From)
	c.mu.Lock()
	defer c.mu.Unlock()
	c.roomsMu.Lock()
	if r := c.rooms[key]; r != nil {
		r.subject = subject
	}
	c.roomsMu.Unlock()
	c.log.Debug("room subject", "event", "room_subject", "room", key)
	c.emit(RoomSubject{Room: key, Subject: subject, From: e.From, Delay: e.Delay})
}

func (c *Client) SendRoomMessage(ctx context.Context, room, body string, o *SendOptions) (id string, err error) {
	const op = "send room message"
	if o != nil && o.Replace != "" {
		if err := c.offErr(op, FeatureCorrection); err != nil {
			return "", err
		}
	}
	var files []SharedFile
	if o != nil {
		files = o.Files
	}

	chatExtra, body, err := chatExtras(o, body)
	if err != nil {
		return "", fmt.Errorf("bisat: %s: %w", op, err)
	}
	var extra xml.TokenReader
	body, extra, err = fileShareElems(body, files)
	if err != nil {
		return "", fmt.Errorf("bisat: %s: %w", op, err)
	}
	id, queued, err := c.pickID(o)
	if err != nil {
		return "", fmt.Errorf("bisat: %s: store: %w", op, err)
	}
	if queued {
		return id, nil
	}
	return c.sendRoomStanza(ctx, op, room, id, func(id, key string) xml.TokenReader {
		return xmlstream.MultiReader(
			xmlstream.Wrap(xmlstream.Token(xml.CharData(body)), xml.StartElement{Name: xml.Name{Local: "body"}}),
			extra,
			chatExtra,
			originID(id),
			c.activeIfChatty(key),
		)
	})
}

func (c *Client) sendRoomStanza(ctx context.Context, op, room, id string, payload func(id, key string) xml.TokenReader) (string, error) {
	rj, err := roomJID(room)
	if err != nil {
		return "", fmt.Errorf("bisat: %s: room: %w: %w", op, err, ErrInvalidArgument)
	}
	key := rj.String()
	c.roomsMu.Lock()
	r := c.rooms[key]
	c.roomsMu.Unlock()
	if r == nil {
		return "", fmt.Errorf("bisat: %s: %w", op, ErrNotJoined)
	}
	r.sendMu.Lock()
	defer r.sendMu.Unlock()
	c.mu.Lock()
	sess := c.sess
	c.roomsMu.Lock()
	cur, held, joined := c.rooms[key] == r, r.held, r.state == RoomStateJoined
	c.roomsMu.Unlock()
	c.mu.Unlock()
	switch {
	case !cur || !held && !joined:
		return "", fmt.Errorf("bisat: %s: %w", op, ErrNotJoined)
	case !held && sess == nil:
		return "", fmt.Errorf("bisat: %s: %w", op, ErrNotConnected)
	}

	c.sentKey(id)
	msg := stanza.Message{ID: id, To: rj, Type: stanza.GroupChatMessage}.Wrap(payload(id, key))
	if !held {
		return c.sendMessageStanza(ctx, sess, op, id, msg)
	}
	raw, err := encodeStanza(msg)
	if err != nil {
		return "", fmt.Errorf("bisat: %s: store: %w", op, err)
	}
	queued, err := c.outboxPut(id, raw)
	if err != nil {
		return "", fmt.Errorf("bisat: %s: store: %w", op, err)
	}
	if queued {
		c.log.Debug("room message already queued", "event", "room_message_already_queued", "room", key, "id", id)
		return id, nil
	}
	c.log.Debug("room message held", "event", "room_message_held", "room", key, "id", id)
	return id, nil
}

func (c *Client) SetRoomSubject(ctx context.Context, room, subject string) error {
	const op = "set room subject"
	rj, err := roomJID(room)
	if err != nil {
		return fmt.Errorf("bisat: %s: room: %w: %w", op, err, ErrInvalidArgument)
	}
	c.mu.Lock()
	sess := c.sess
	c.roomsMu.Lock()
	r := c.rooms[rj.String()]
	joined := r != nil && r.state == RoomStateJoined
	c.roomsMu.Unlock()
	c.mu.Unlock()
	if !joined {
		return fmt.Errorf("bisat: %s: %w", op, ErrNotJoined)
	}
	if sess == nil {
		return fmt.Errorf("bisat: %s: %w", op, ErrNotConnected)
	}
	msg := stanza.Message{To: rj, Type: stanza.GroupChatMessage}.Wrap(
		xmlstream.Wrap(xmlstream.Token(xml.CharData(subject)), xml.StartElement{Name: xml.Name{Local: "subject"}}))
	if err := sess.Send(ctx, msg); err != nil {
		c.log.Debug("send failed", "event", "send_failed", "err", err)
		if errors.Is(err, xmpp.ErrOutputStreamClosed) {
			err = fmt.Errorf("%w: %w", ErrNotConnected, err)
		}
		return fmt.Errorf("bisat: %s: %w", op, err)
	}
	return nil
}

func (c *Client) LeaveRoom(ctx context.Context, room, status string) error {
	const op = "leave room"
	rj, err := roomJID(room)
	if err != nil {
		return fmt.Errorf("bisat: %s: room: %w: %w", op, err, ErrInvalidArgument)
	}
	key := rj.String()
	c.mu.Lock()
	c.roomsMu.Lock()
	r := c.rooms[key]
	if r == nil || r.state == RoomStateLeaving {
		c.roomsMu.Unlock()
		c.mu.Unlock()
		return fmt.Errorf("bisat: %s: %w", op, ErrNotJoined)
	}
	held, sent := r.held, r.presSent
	r.held = false
	c.dropInHoldLocked(r, "leave")
	r.finish(joinResult{err: ErrNotJoined})
	r.renameEnd(ErrNotJoined)
	if sent {
		r.state = RoomStateLeaving
	} else {

		delete(c.rooms, key)
		c.emit(RoomLeft{Room: key, Cause: LeaveRequested})
		c.roomRecDrop(key, true)
	}
	occ := r.occupantJID()
	c.roomsMu.Unlock()
	c.mu.Unlock()
	c.log.Debug("room leave", "event", "room_leave", "room", key, "presence", sent)
	if held {
		c.roomHeldFail(r)
	}
	if !sent {
		return nil
	}
	var payload xml.TokenReader
	if status != "" {
		payload = xmlstream.Wrap(xmlstream.Token(xml.CharData(status)), xml.StartElement{Name: xml.Name{Local: "status"}})
	}
	err = c.sendPresence(ctx, op, stanza.Presence{To: occ, Type: stanza.UnavailablePresence}, payload)
	if errors.Is(err, ErrNotConnected) {
		return nil
	}
	return err
}

func (c *Client) Rooms() []Room {
	c.roomsMu.Lock()
	defer c.roomsMu.Unlock()
	out := make([]Room, 0, len(c.rooms))
	for _, r := range c.rooms {
		out = append(out, r.view())
	}
	slices.SortFunc(out, func(a, b Room) int { return strings.Compare(a.JID, b.JID) })
	return out
}

func (c *Client) Occupants(room string) ([]Occupant, error) {
	rj, err := roomJID(room)
	if err != nil {
		return nil, fmt.Errorf("bisat: occupants: room: %w: %w", err, ErrInvalidArgument)
	}
	c.roomsMu.Lock()
	defer c.roomsMu.Unlock()
	r := c.rooms[rj.String()]
	if r == nil {
		return nil, fmt.Errorf("bisat: occupants: %w", ErrNotJoined)
	}
	return r.occupantList(), nil
}

func (r *mucRoom) occupantList() []Occupant {
	out := make([]Occupant, 0, len(r.occupants))
	for _, o := range r.occupants {
		out = append(out, o)
	}
	slices.SortFunc(out, func(a, b Occupant) int { return strings.Compare(a.Nick, b.Nick) })
	return out
}

func (c *Client) roomsPresence(ctx context.Context, show, status string) {
	c.roomsMu.Lock()
	var to []jid.JID
	for _, r := range c.rooms {
		if r.state == RoomStateJoined {
			to = append(to, r.occupantJID())
		}
	}
	c.roomsMu.Unlock()
	for _, j := range to {

		c.sendPresence(ctx, "set presence", stanza.Presence{To: j}, c.presencePayload(show, status, time.Time{}))
	}
}

func (c *Client) roomOccupantIDResend(ctx context.Context, room string, occ jid.JID) {
	c.mu.Lock()
	show, status := c.show, c.status
	c.mu.Unlock()

	c.sendPresence(ctx, "room occupant-id", stanza.Presence{To: occ}, c.presencePayload(show, status, time.Time{}))
}

func occupantIDResendNeeded(r *mucRoom) bool {
	return r.state == RoomStateJoined && slices.Contains(r.info.Features, nsOccupantID) && r.occupants[r.nick].OccupantID == ""
}
