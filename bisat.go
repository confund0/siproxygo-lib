// SPDX-License-Identifier: AGPL-3.0-only

package bisat

import (
	"bytes"
	"cmp"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"mellium.im/sasl"
	"mellium.im/xmlstream"

	"github.com/confund0/siproxygo-lib/internal/jingle"
	"github.com/confund0/siproxygo-lib/internal/proxydial"
	"github.com/confund0/siproxygo-lib/internal/s5b"
	"github.com/confund0/siproxygo-lib/internal/sce"
	"github.com/confund0/siproxygo-lib/internal/xmpp"
	"github.com/confund0/siproxygo-lib/internal/xmpp/blocklist"
	"github.com/confund0/siproxygo-lib/internal/xmpp/bookmarks"
	"github.com/confund0/siproxygo-lib/internal/xmpp/crypto"
	"github.com/confund0/siproxygo-lib/internal/xmpp/dial"
	"github.com/confund0/siproxygo-lib/internal/xmpp/disco"
	"github.com/confund0/siproxygo-lib/internal/xmpp/disco/info"
	"github.com/confund0/siproxygo-lib/internal/xmpp/ibb"
	"github.com/confund0/siproxygo-lib/internal/xmpp/jid"
	"github.com/confund0/siproxygo-lib/internal/xmpp/muc"
	"github.com/confund0/siproxygo-lib/internal/xmpp/mux"
	"github.com/confund0/siproxygo-lib/internal/xmpp/ping"
	"github.com/confund0/siproxygo-lib/internal/xmpp/roster"
	"github.com/confund0/siproxygo-lib/internal/xmpp/stanza"
)

const nsPreApproval = "urn:xmpp:features:pre-approval"

const closeWait = 2 * time.Second

const (
	defaultPingInterval = 5 * time.Minute
	defaultPingTimeout  = 15 * time.Second
)

const dialTimeout = 12 * time.Second

const handshakeTimeout = 90 * time.Second

const proxyDialTimeout = 90 * time.Second

type Config struct {
	JID         string
	Password    string
	AllowSHA1   bool
	Dial        func(ctx context.Context, addr string) (net.Conn, error)
	Addr        string
	Proxy       string
	NoS5BDirect bool
	DirectTLS   bool
	TLS         *tls.Config
	TLSPin      string
	Logger      *slog.Logger

	StanzaTrace io.Writer

	Store      Store
	StoreKey   []byte
	ClientName string
	ClientType string
	CapsNode   string

	Off []Feature

	HTTPClient *http.Client

	OnEvent func(Event)

	ChooseVersion func(d Device, vs []Version) Version

	TrustNewKey func(d Device) Trust

	DropGoneOwnDevices bool

	DeviceLabel string

	FirstCatchUp int

	PingInterval time.Duration
	PingTimeout  time.Duration

	Priority int8
}

type Client struct {
	jid              jid.JID
	password         string
	allowSHA1        bool
	dial             func(ctx context.Context, addr string) (net.Conn, error)
	addr             string
	proxy            *proxydial.Dialer
	s5bAddrs         func() ([]netip.Addr, error)
	invite           inviteNet
	s5bDirect        bool
	directTLS        bool
	tls              *tls.Config
	log              *slog.Logger
	r                *router
	trace            *lane
	traceW           io.Writer
	stall            time.Duration
	openFn           func(ctx context.Context, t target) (*xmpp.Session, error)
	subscribeDevices func(ctx context.Context, to, node string) error
	noSASL2          bool
	store            sealer
	rosterID         string
	blocklistID      string
	ident            info.Identity
	off              map[Feature]bool
	capsNode         string
	capsVer          string
	httpCfg          *http.Client

	pingInterval  time.Duration
	pingTimeout   time.Duration
	handshakeWait time.Duration
	firstCatchUp  int
	priority      int8

	retryDelay   func(n int) time.Duration
	shortSession time.Duration

	flushMu sync.Mutex

	csiMu   sync.Mutex
	pushMu  sync.Mutex
	blockMu sync.Mutex

	mamMu    sync.Mutex
	mamRec   mamRec
	roomRecs map[string]mamRec
	mamSlots chan struct{}

	decryptSlots chan struct{}

	mu             sync.Mutex
	state          State
	local          jid.JID
	run            *connectRun
	sess           *xmpp.Session
	serveDone      chan struct{}
	drop           sessDrop
	sessCtx        context.Context
	sessStop       context.CancelFunc
	sessWake       chan struct{}
	sm             *xmpp.SM
	smGen          int
	uaReset        atomic.Bool
	outboxDue      bool
	outboxLast     int64
	outboxMu       sync.Mutex
	retry          *retryRun
	upAt           time.Time
	upN            int
	removing       *removeRun
	netDown        bool
	listeners      []*listener
	held           []heldReply
	show           string
	status         string
	idle           time.Time
	sent           [2]string
	sentIdle       time.Time
	presMu         sync.Mutex
	preApproval    bool
	inactive       bool
	csi            bool
	push           *PushService
	pepSess        *xmpp.Session
	pepInfo        DiscoInfo
	pepHandlers    map[string]pepHandler
	seen           *seenSet
	chatInitOK     bool
	acctInfoID     string
	acctInfo       chan struct{}
	blocklistAsked bool
	uploadAsked    bool
	uploadJID      string
	uploadMax      int64
	mamLive        bool
	mamDone        *xmpp.Session
	mamOpen        map[string]*mamOpen
	live           *liveMarks
	omemo          *omemoManager
	omemoKick      chan struct{}
	omemoWipe      chan omemoWipeReq
	omemoSynced    bool
	omemoOwnLogged bool
	omemoRemoved   atomic.Bool

	omemoReplied   map[string][]omemoAddr
	omemoRefreshed map[string]bool
	omemoFetches   map[string]*devFetch
	omemoUnlisted  map[string]bool
	omemoWatched   map[string]bool

	peerCaps      map[string]capsRef
	jidInfo       map[string]jidCaps
	capsKnown     map[string]bool
	capsFetching  map[string]bool
	contacts      map[string]string
	contactsReady bool
	chatStates    map[string]ChatState
	chatImplicit  map[string]bool
	avatars       map[string]avatarState

	calls    map[string]*call
	callOut  []callSend
	callKick chan struct{}
	callBusy bool
	callGen  int

	callsEnded map[string]time.Time

	callRate map[string]callRateWin

	callHeld     []heldPropose
	callHoldGen  int
	callHoldPing bool

	callIQEv    []callEvent
	callIQSend  []callSend
	callIQAfter []func()

	xfers map[string]*xfer

	iceSets map[*ICEConfig]struct{}

	iceGen int

	search searchGate

	roomsMu         sync.Mutex
	rooms           map[string]*mucRoom
	roomsJoined     map[string]bool
	invited         map[string]*inviteCheck
	roomPingKick    chan struct{}
	roomPingIdle    time.Duration
	roomPingTimeout time.Duration
	roomJoinTimeout time.Duration
}

type sessDrop struct {
	sess *xmpp.Session
	st   State
	err  error
}

type connectRun struct {
	cancel   context.CancelFunc
	addr     string
	location string
}

type target struct {
	addr  string
	local jid.JID
}

type dialConfig struct {
	dial      func(ctx context.Context, addr string) (net.Conn, error)
	addr      string
	proxy     string
	directTLS bool
	tls       *tls.Config
	pin       string
}

func hasClientCert(cfg *tls.Config) bool {
	return cfg != nil && (len(cfg.Certificates) > 0 || cfg.GetClientCertificate != nil)
}

func newBase(j jid.JID, dc dialConfig, log *slog.Logger, trace io.Writer) (*Client, error) {
	pin, err := parsePin(dc.pin)
	if err != nil {
		return nil, err
	}
	if dc.directTLS && dc.addr == "" && dc.dial == nil {
		return nil, fmt.Errorf("bisat: DirectTLS needs Addr or Dial: %w", ErrInvalidArgument)
	}
	if dc.addr != "" {
		host, port, perr := net.SplitHostPort(dc.addr)
		if p, uerr := strconv.ParseUint(port, 10, 16); perr != nil || uerr != nil || p == 0 || host == "" {
			return nil, fmt.Errorf("bisat: Addr: bad host %q: %w", dc.addr, ErrInvalidArgument)
		}
	}
	var proxy *proxydial.Dialer
	if dc.proxy != "" {
		if dc.dial != nil {
			return nil, fmt.Errorf("bisat: Proxy and Dial: %w", ErrInvalidArgument)
		}
		var perr error
		proxy, perr = proxydial.New(dc.proxy)
		if perr != nil {
			return nil, fmt.Errorf("bisat: Proxy: %w: %w", perr, ErrInvalidArgument)
		}
	}

	cfg := &tls.Config{}
	if dc.tls != nil {
		cfg = dc.tls.Clone()
	}
	if cfg.ServerName == "" {
		cfg.ServerName = j.Domainpart()
	}
	if cfg.MinVersion < tls.VersionTLS12 {
		cfg.MinVersion = tls.VersionTLS12
	}

	c := &Client{
		jid:           j,
		local:         j,
		dial:          dc.dial,
		addr:          dc.addr,
		proxy:         proxy,
		directTLS:     dc.directTLS,
		tls:           cfg,
		log:           log,
		stall:         writeStall,
		handshakeWait: handshakeTimeout,
	}
	if c.log == nil {
		c.log = slog.New(slog.DiscardHandler)
	}
	if err := applyPin(cfg, pin, c.log); err != nil {
		return nil, err
	}

	cache := cfg.ClientSessionCache
	if cache == nil {
		cache = tls.NewLRUClientSessionCache(4)
	}
	cfg.ClientSessionCache = tls13Cache{ClientSessionCache: cache, log: c.log}
	c.r = newRouter(c)
	if trace != nil {

		c.trace = &lane{name: "trace", c: c}
		c.traceW = trace
	}

	c.sm = c.newSM()
	return c, nil
}

func New(cfg Config) (*Client, error) {
	if cfg.JID == "" || cfg.Password == "" && !hasClientCert(cfg.TLS) {
		return nil, fmt.Errorf("bisat: JID and a Password or a TLS client certificate are required: %w", ErrInvalidArgument)
	}
	j, err := jid.Parse(cfg.JID)
	if err != nil {
		return nil, fmt.Errorf("bisat: JID: %w: %w", err, ErrInvalidArgument)
	}
	if len(cfg.StoreKey) != 0 && len(cfg.StoreKey) != 32 {
		return nil, fmt.Errorf("bisat: StoreKey must be 32 bytes: %w", ErrInvalidArgument)
	}
	if cfg.Store != nil && len(cfg.StoreKey) == 0 {
		return nil, fmt.Errorf("bisat: Store needs a StoreKey: %w", ErrInvalidArgument)
	}
	if cfg.PingInterval < 0 || cfg.PingTimeout < 0 {
		return nil, fmt.Errorf("bisat: PingInterval and PingTimeout must not be negative: %w", ErrInvalidArgument)
	}
	if cfg.FirstCatchUp < 0 {
		return nil, fmt.Errorf("bisat: FirstCatchUp must not be negative: %w", ErrInvalidArgument)
	}
	for _, f := range cfg.Off {
		switch f {
		case FeatureCalls, FeatureReceipts, FeatureCorrection, FeatureIdle, FeatureChatStates, FeatureOMEMO:
		default:
			return nil, fmt.Errorf("bisat: Off: unknown feature %q: %w", f, ErrInvalidArgument)
		}
	}
	if reason := checkDeviceLabel(cfg.DeviceLabel); reason != "" {
		return nil, fmt.Errorf("bisat: DeviceLabel: %s: %w", reason, ErrInvalidArgument)
	}

	c, err := newBase(j, dialConfig{dial: cfg.Dial, addr: cfg.Addr, proxy: cfg.Proxy, directTLS: cfg.DirectTLS, tls: cfg.TLS, pin: cfg.TLSPin}, cfg.Logger, cfg.StanzaTrace)
	if err != nil {
		return nil, err
	}
	pin, err := parsePin(cfg.TLSPin)
	if err != nil {
		return nil, err
	}
	c.off = make(map[Feature]bool, len(cfg.Off))
	for _, f := range cfg.Off {
		c.off[f] = true
	}
	c.password = cfg.Password
	c.allowSHA1 = cfg.AllowSHA1
	c.s5bAddrs = func() ([]netip.Addr, error) { return s5b.LocalAddrs(maxS5BCandidates) }
	c.invite = newInviteNet(c.proxy)
	c.s5bDirect = !cfg.NoS5BDirect && cfg.Proxy == "" && cfg.Dial == nil
	c.rosterID = "roster-" + rand.Text()
	c.blocklistID = "blocklist-" + rand.Text()
	c.ident = info.Identity{Category: "client", Type: cmp.Or(cfg.ClientType, "phone"), Name: cfg.ClientName}
	c.capsNode = cmp.Or(cfg.CapsNode, defaultCapsNode)
	base := cfg.HTTPClient
	if base == nil || c.proxy != nil || pin != nil {

		hc := http.Client{}
		if base != nil {
			hc = *base
		}
		var tr *http.Transport
		switch t := hc.Transport.(type) {
		case nil:

			tr = &http.Transport{}
			if dt, ok := http.DefaultTransport.(*http.Transport); ok {
				tr = dt.Clone()
			}
		case *http.Transport:
			tr = t.Clone()
		default:
			return nil, fmt.Errorf("bisat: Proxy and TLSPin need an *http.Transport: %w", ErrInvalidArgument)
		}
		if c.proxy != nil {
			tr.Proxy = http.ProxyURL(c.proxy.URL())
		} else {
			tr.Proxy = nil
		}
		if pin != nil {
			//lint:ignore SA1019 DialTLS is deprecated but an app may still set it; TLSPin needs TLSClientConfig either way
			if tr.DialTLSContext != nil || tr.DialTLS != nil {
				return nil, fmt.Errorf("bisat: TLSPin needs TLSClientConfig, not DialTLSContext or DialTLS: %w", ErrInvalidArgument)
			}
			if len(tr.TLSNextProto) > 0 {

				tr.TLSNextProto = nil
				tr.ForceAttemptHTTP2 = true
			}
			tc := tr.TLSClientConfig.Clone()
			if tc == nil {
				tc = &tls.Config{}
			}
			if err := applyPin(tc, pin, c.log); err != nil {
				return nil, err
			}
			tr.TLSClientConfig = tc
		}
		hc.Transport = tr
		c.httpCfg = &hc
	} else {
		c.httpCfg = base
	}

	c.pingInterval = cmp.Or(cfg.PingInterval, defaultPingInterval)
	c.pingTimeout = cmp.Or(cfg.PingTimeout, defaultPingTimeout)
	c.firstCatchUp = min(cfg.FirstCatchUp, mamPageMax)
	c.priority = cfg.Priority
	c.decryptSlots = make(chan struct{}, max(runtime.GOMAXPROCS(0), 2))

	c.peerCaps = make(map[string]capsRef)
	c.jidInfo = make(map[string]jidCaps)
	c.capsKnown = make(map[string]bool)
	c.capsFetching = make(map[string]bool)
	c.contacts = make(map[string]string)
	c.avatars = make(map[string]avatarState)
	c.chatStates = make(map[string]ChatState)
	c.chatImplicit = make(map[string]bool)
	c.pepHandlers = make(map[string]pepHandler)
	c.seen = newSeenSet(seenCap)

	c.rooms = make(map[string]*mucRoom)
	c.roomsJoined = make(map[string]bool)
	c.invited = make(map[string]*inviteCheck)
	c.roomRecs = make(map[string]mamRec)
	c.mamSlots = make(chan struct{}, mamRoomParallel)
	c.mamOpen = make(map[string]*mamOpen)
	c.roomPingIdle = defaultRoomPingIdle
	c.roomPingTimeout = defaultRoomPingTimeout
	c.roomJoinTimeout = defaultRoomJoinTimeout

	c.omemoRefreshed = make(map[string]bool)
	c.omemoWatched = make(map[string]bool)

	if cfg.OnEvent != nil {
		c.listeners = []*listener{newListener(Filter{}, cfg.OnEvent)}
	}
	c.openFn = c.open
	c.retryDelay = retryDelay
	c.shortSession = shortSession
	c.setCapsVer()

	st, key := cfg.Store, cfg.StoreKey
	if st == nil {
		st = NewMemStore()
		if len(key) == 0 {
			key = make([]byte, 32)
			rand.Read(key)
		}
	}
	if c.store, err = newSealer(st, key); err != nil {
		return nil, fmt.Errorf("bisat: store: %w", err)
	}
	if err := c.store.init(c.log); err != nil {
		return nil, err
	}
	c.dropOldCaps()
	if !c.off[FeatureOMEMO] {
		if c.omemo, err = newOMEMOManager(omemoStore{s: c.store, log: c.log, lc: &sync.Map{}}, c.jid.Bare().String(), omemoBackends(), c.fetchBundle, time.Now()); err != nil {
			return nil, fmt.Errorf("bisat: omemo: %w", err)
		}
		c.omemo.choose = cfg.ChooseVersion
		c.omemo.trustHook = cfg.TrustNewKey
		c.omemo.dropGone = cfg.DropGoneOwnDevices
		c.omemo.label = cfg.DeviceLabel
		c.omemo.kick = c.kickOMEMO
		c.omemo.sceHint = func(bare string) bool { return c.capsAll(bare, sce.NS) }
		c.subscribeDevices = c.subscribePEP
		for _, be := range c.omemo.backends {
			c.onPEP(be.devicesNode(), c.deviceListHandler(be))
		}
	}
	c.onPEP(bookmarks.NS, c.bookmarkHandler)
	c.onPEP(nsAvatarMetadata, c.avatarHandler)
	c.onPEP(nsNick, c.nickHandler)
	c.onPEP(nsMDS, c.mdsHandler)
	c.nextSMGen()
	c.outboxDue = true
	return c, nil
}

func s5bConnLocalAddr(sess *xmpp.Session) netip.Addr {
	if sess == nil {
		return netip.Addr{}
	}
	conn := sess.Conn()
	if conn == nil {
		return netip.Addr{}
	}
	ap, err := netip.ParseAddrPort(conn.LocalAddr().String())
	if err != nil {
		return netip.Addr{}
	}
	addr := ap.Addr().Unmap().WithZone("")
	if addr.IsLoopback() || addr.IsLinkLocalUnicast() || addr.IsUnspecified() {
		return netip.Addr{}
	}
	return addr
}

func defaultDialer() dial.Dialer {
	return dial.Dialer{Dialer: net.Dialer{Timeout: dialTimeout}, NoTLS: true}
}

func (c *Client) Connect(ctx context.Context) error {
	c.mu.Lock()
	if c.state == StateConnecting || c.state == StateConnected {
		st := c.state
		c.mu.Unlock()
		return fmt.Errorf("bisat: connect: client is %s", st)
	}

	c.stopRetry("connect")
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	run := &connectRun{cancel: cancel}
	c.run = run
	c.setState(StateConnecting, nil)
	c.mu.Unlock()
	return c.connect(ctx, run)
}

func (c *Client) connect(ctx context.Context, run *connectRun) error {
	sess, err := c.openTargets(ctx, run.addr, run.location)

	c.mu.Lock()
	if c.run != run {

		c.mu.Unlock()
		c.log.Debug("connect ended by close", "event", "connect_aborted", "err", err)
		if sess != nil {
			sess.Conn().Close()
		}
		return fmt.Errorf("bisat: connect: ended by Close: %w", ErrNotConnected)
	}
	c.run = nil
	defer c.mu.Unlock()
	if err != nil {
		c.log.Debug("connect failed", "event", "connect_failed", "err", err)
		if errors.Is(err, ErrAuth) {
			c.stopRetry("auth")
		}
		if errors.Is(err, ErrClientCert) {
			c.stopRetry("client_cert")
		}
		if c.retry == nil {
			c.setState(StateFailed, err)
			return err
		}
		c.retry.n++
		c.setState(StateDisconnected, err)
		return err
	}
	if c.sent != [2]string{c.show, c.status} || !c.sentIdle.Equal(c.idle) {

		err := sess.Send(ctx, stanza.Presence{}.Wrap(c.presencePayload(c.show, c.status, c.idle)))
		if err != nil {
			c.log.Debug("presence send failed", "event", "presence_send_failed", "err", err)
		}
	}
	done := make(chan struct{})
	c.sess, c.serveDone = sess, done
	c.sessCtx, c.sessStop = context.WithCancel(context.Background())
	c.sessWake = make(chan struct{}, 1)

	for _, h := range c.held {
		c.r.out.push(func() { c.sendReply(h.gen, h.r) })
	}
	c.held = nil
	resumed := sess.SMResumed()
	if !resumed {

		_, c.preApproval = sess.Feature(nsPreApproval)
		_, c.csi = sess.Feature(nsCSI)
	}
	if c.csi && c.inactive {

		err := sess.Send(ctx, xmlstream.Wrap(nil, xml.StartElement{Name: xml.Name{Space: nsCSI, Local: "inactive"}}))
		if err != nil {
			c.log.Debug("csi send failed", "event", "csi_sent", "state", "inactive", "err", err)
		} else {
			c.log.Debug("csi sent", "event", "csi_sent", "state", "inactive")
		}
	}
	data, serverCaps := sess.Feature(disco.NSCaps)

	if !resumed {

		c.peerCaps, c.jidInfo = make(map[string]capsRef), make(map[string]jidCaps)
		c.avatars = make(map[string]avatarState)
		if caps, ok := data.(rawCaps); serverCaps && ok {

			ref, reason := caps.ref()
			c.capsSeen(sess.RemoteAddr(), ref, reason)
		}
	}
	c.log.Debug("server features", "event", "features", "pre_approval", c.preApproval, "csi", c.csi, "server_caps", serverCaps)

	c.log.Debug("keepalive started", "event", "keepalive_start", "idle_tracking", liveConnOf(sess) != nil,
		"interval", c.pingInterval, "timeout", c.pingTimeout)
	go c.serve(sess, done)
	go c.keepalive(sess, done)
	c.roomPingKick = make(chan struct{}, 1)
	pingKick := c.roomPingKick
	c.goSess("room ping", func(ctx context.Context) { c.roomPinger(ctx, pingKick) })
	c.roomsSession(resumed)

	c.omemoKick = make(chan struct{}, 1)
	c.omemoWipe = make(chan omemoWipeReq)

	c.live = c.live.carry()
	if !resumed {
		c.omemoSynced = false
		c.omemoOwnLogged = false
		c.omemoReplied, c.omemoRefreshed, c.omemoFetches = map[string][]omemoAddr{}, map[string]bool{}, map[string]*devFetch{}
		c.omemoUnlisted = map[string]bool{}
		c.omemoWatched = map[string]bool{}
		c.mamLive = false
		c.blocklistAsked = false
		c.uploadAsked = false

		c.endCalls(ReasonConnectivityError, true)
		c.endXfers(ReasonConnectivityError)
	} else {

		c.acctInfo = nil

		c.resetHoldPing()
	}
	if c.omemo != nil {
		if !c.omemoSynced {
			c.omemoKick <- struct{}{}
		}
		kick, wipe := c.omemoKick, c.omemoWipe
		c.goSess("omemo worker", func(ctx context.Context) { c.omemoWorker(ctx, kick, wipe) })
	}
	c.startCallSender(sess)

	if resumed && c.chatInitOK {
		c.pepSess = sess
	} else {
		if resumed {
			c.log.Debug("chat init again after resume", "event", "chat_init_rerun")
		}
		c.chatInitOK = false
		c.goSess("chat init", func(ctx context.Context) { c.chatInit(ctx, sess) })
	}

	c.upAt, c.upN = time.Now(), 0
	if c.retry != nil {
		c.upN = c.retry.n
	}
	c.stopRetry("connected")
	c.changeState(StateChanged{State: StateConnected, Resumed: resumed})
	return nil
}

func (c *Client) sasl2Config(mechanisms []sasl.Mechanism, sm *xmpp.SM, password string) xmpp.SASL2Config {
	if c.uaReset.Swap(false) {
		if _, err := c.resetUserAgentID(); err != nil {
			c.log.Debug("user-agent id reset failed", "event", "sasl2_ua_reset_failed", "err", err)
		} else {
			c.log.Debug("user-agent id reset", "event", "sasl2_ua_reset")
		}
	}
	uaID, uaErr := c.userAgentID()
	if uaErr != nil {
		c.log.Debug("user-agent id failed", "event", "sasl2_ua_failed", "err", uaErr)
		uaID = ""
	}
	cfg := xmpp.SASL2Config{
		Password:   password,
		Mechanisms: mechanisms,
		UserAgent:  xmpp.UserAgent{ID: uaID, Software: c.ident.Name},
		SM:         sm,
		Bind:       c.jid.Resourcepart() == "",
		Tag:        c.ident.Name,
		Carbons:    true,
		OnToken: func(t xmpp.FASTToken) {
			c.storeFASTToken(fastToken{Mechanism: t.Mechanism, Token: t.Token, Expiry: t.Expiry})
		},
		OnTokenFail: func() { c.deleteFASTToken("rejected") },
	}
	if tok, ok := c.loadFASTToken(); ok {
		cfg.Token = &xmpp.FASTToken{Mechanism: tok.Mechanism, Token: tok.Token, Expiry: tok.Expiry}
	}
	return cfg
}

func (c *Client) dialTLS(ctx context.Context, t target) (conn net.Conn, cfg *tls.Config, verified *atomic.Bool, stop func() bool, err error) {
	var raw net.Conn
	addr := cmp.Or(t.addr, c.addr)
	via := "srv"
	switch {
	case c.dial != nil:

		via = "dial"
		raw, err = c.dial(ctx, addr)
	case c.proxy != nil:

		via = "proxy"
		addr = cmp.Or(addr, net.JoinHostPort(c.jid.Domainpart(), "5222"))
		pctx, cancel := context.WithTimeout(ctx, proxyDialTimeout)
		raw, err = c.proxy.DialContext(pctx, "tcp", addr)
		cancel()
	case addr != "":

		via = "addr"
		d := net.Dialer{Timeout: dialTimeout}
		raw, err = d.DialContext(ctx, "tcp", addr)
	default:
		d := defaultDialer()
		raw, err = d.Dial(ctx, "tcp", c.jid)
	}
	args := []any{"event", "dial", "via", via, "target", addr}
	if c.proxy != nil {
		args = append(args, "proxy", c.proxy.String())
	}
	if err != nil {
		c.log.Debug("dial failed", append(args, "err", err)...)

		if c.proxy != nil && !errors.Is(err, proxydial.ErrTarget) {
			return nil, nil, nil, nil, fmt.Errorf("%w: %w", ErrProxy, err)
		}
		return nil, nil, nil, nil, fmt.Errorf("bisat: dial: %w", err)
	}
	c.log.Debug("dial", args...)

	if err := raw.SetReadDeadline(time.Now().Add(c.handshakeWait)); err != nil {
		c.log.Debug("read deadline not set", "event", "handshake_deadline_failed", "err", err)
	}

	stop = context.AfterFunc(ctx, func() { raw.Close() })

	conn = net.Conn(c.newLiveConn(raw))

	verified = &atomic.Bool{}
	cfg = c.tls.Clone()
	check := cfg.VerifyConnection
	cfg.VerifyConnection = func(cs tls.ConnectionState) error {
		if check != nil {
			if err := check(cs); err != nil {
				return err
			}
		}
		verified.Store(true)
		return nil
	}
	if c.directTLS {

		if cfg.NextProtos == nil {
			cfg.NextProtos = []string{"xmpp-client"}
		}
		conn = tls.Client(conn, cfg)
	}
	return conn, cfg, verified, stop, nil
}

func (c *Client) saslMechanisms(pw string) []sasl.Mechanism {
	var mechanisms []sasl.Mechanism
	switch {
	case pw != "":
		mechanisms = []sasl.Mechanism{sasl.ScramSha256Plus, sasl.ScramSha256}
		if c.allowSHA1 {
			mechanisms = append(mechanisms, sasl.ScramSha1Plus, sasl.ScramSha1)
		}
	case hasClientCert(c.tls):
		mechanisms = []sasl.Mechanism{xmpp.External("")}
	}

	for i, m := range mechanisms {
		start := m.Start
		mechanisms[i].Start = func(n *sasl.Negotiator) (bool, []byte, any, error) {
			c.log.Debug("sasl mechanism chosen", "event", "sasl", "mech", m.Name)
			return start(n)
		}
	}
	names := make([]string, len(mechanisms))
	for i, m := range mechanisms {
		names[i] = m.Name
	}
	c.log.Debug("sasl mechanisms", "event", "sasl_mechs", "mechs", strings.Join(names, " "))
	return mechanisms
}

func (c *Client) open(ctx context.Context, t target) (*xmpp.Session, error) {
	conn, cfg, verified, stop, err := c.dialTLS(ctx, t)
	if err != nil {
		return nil, err
	}
	defer stop()

	c.mu.Lock()
	sm := c.sm
	pw := c.password
	c.mu.Unlock()
	mechanisms := c.saslMechanisms(pw)
	features := []xmpp.StreamFeature{xmpp.StartTLS(cfg)}
	if !c.noSASL2 {
		features = append(features, xmpp.SASL2(c.sasl2Config(mechanisms, sm, pw)))
	}
	features = append(features,
		xmpp.SASL("", pw, mechanisms...),
		xmpp.StreamManagement(sm),
		xmpp.BindResource(),
		serverCapsFeature(),
	)
	sess, err := xmpp.NewClientSession(xmpp.WithLogger(ctx, c.log), t.local, conn, features...)
	if err == nil {
		if info, ok := sess.SASL2Info(); ok {
			c.log.Debug("sasl2", "event", "sasl2", "mech", info.Mechanism, "bound", info.Bound,
				"resumed", sess.SMResumed(), "sm_inline", sess.SMEnabled())
		}
		err = c.setup(ctx, sess)
	}
	if err == nil && !stop() {
		err = ctx.Err()
	}
	if err != nil {
		conn.Close()
		if ctx.Err() != nil {
			return nil, fmt.Errorf("bisat: connect: %w", ctx.Err())
		}
		if ac, ok := clientCertAlert(err); ok {
			c.log.Debug("client cert refused", "event", "client_cert_refused", "alert", int(ac), "name", alertName(ac))

			return nil, fmt.Errorf("bisat: connect: %w: %w%.0w", ErrClientCert, ac, err)
		}
		var fe xmpp.SASLError
		if errors.As(err, &fe) {
			return nil, &AuthError{Condition: fe.Condition.String(), Text: fe.Text}
		}
		if errors.Is(err, xmpp.ErrNoMechanisms) {

			return nil, fmt.Errorf("%w: %w", ErrNoMechanism, err)
		}
		if ce := asCertError(err); ce != nil {
			err = ce
		}
		err = fmt.Errorf("bisat: connect: %w", streamError(err))
		if verified.Load() {
			err = tlsDone{err}
		}
		return nil, err
	}

	if err := conn.SetReadDeadline(time.Time{}); err != nil {
		c.log.Debug("read deadline not cleared", "event", "handshake_deadline_failed", "err", err)
	}
	return sess, nil
}

func (c *Client) setup(ctx context.Context, sess *xmpp.Session) error {

	bound := sess.LocalAddr().Bare()
	want := c.jid.Bare()
	if !bound.Equal(want) {
		c.log.Debug("bound jid mismatch", "event", "bound_jid_mismatch", "bound", bound.String(), "want", want.String())
		c.mu.Lock()
		c.sm.FailWaiters(xmpp.ErrOutputStreamClosed)
		c.sm = c.newSM()
		c.nextSMGen()
		c.mu.Unlock()
		return fmt.Errorf("%w: bound JID %s does not match configured %s", ErrAuth, bound, want)
	}
	if sess.SMResumed() {
		c.log.Debug("resumed, no roster get and presence", "event", "sm_resume_skipped_start")
		c.mu.Lock()
		resend := c.outboxDue
		c.mu.Unlock()
		if !resend {

			return nil
		}

		if err := c.r.outbox.flush(ctx); err != nil {
			return err
		}
		return c.outboxResend(ctx, sess)
	}
	if !sess.SMEnabled() {

		c.mu.Lock()

		c.sm.FailWaiters(xmpp.ErrOutputStreamClosed)
		c.sm = c.newSM()
		sm := c.sm
		c.nextSMGen()
		c.mu.Unlock()
		if _, ok := sess.Feature(xmpp.NSSM); ok {
			if err := sess.EnableSM(ctx, sm); errors.Is(err, os.ErrDeadlineExceeded) || errors.Is(err, xmpp.ErrSMEarlyLimit) {

				return fmt.Errorf("bisat: enable sm: %w", err)
			} else if err != nil {
				c.log.Debug("session goes on without sm", "event", "sm_not_enabled", "err", err)
			}
		}
	} else {

		c.mu.Lock()
		c.nextSMGen()
		c.mu.Unlock()
	}
	if err := c.start(ctx, sess); err != nil {
		return err
	}

	if err := c.r.outbox.flush(ctx); err != nil {
		return err
	}
	return c.outboxResend(ctx, sess)
}

func (c *Client) start(ctx context.Context, sess *xmpp.Session) error {
	query := xml.StartElement{Name: xml.Name{Space: roster.NS, Local: "query"}}

	_, versioning := sess.Feature(roster.NSFeatures)
	if versioning {
		ver, _, _ := c.loadRoster()
		query.Attr = []xml.Attr{{Name: xml.Name{Local: "ver"}, Value: ver}}
	}
	c.log.Debug("roster get", "event", "roster_get", "versioning", versioning)
	get := stanza.IQ{ID: c.rosterID, Type: stanza.GetIQ}.Wrap(xmlstream.Wrap(nil, query))
	if err := sess.Send(ctx, get); err != nil {
		return err
	}
	id := "info-" + rand.Text()
	c.mu.Lock()
	c.acctInfoID, c.acctInfo = id, make(chan struct{})
	c.mu.Unlock()
	info := stanza.IQ{ID: id, Type: stanza.GetIQ, To: sess.LocalAddr().Bare()}.Wrap(
		xmlstream.Wrap(nil, xml.StartElement{Name: xml.Name{Space: disco.NSInfo, Local: "query"}}))
	if err := sess.Send(ctx, info); err != nil {
		return err
	}
	c.mu.Lock()
	show, status, idle := c.show, c.status, c.idle
	c.sent = [2]string{show, status}
	c.sentIdle = idle
	c.mu.Unlock()
	return sess.Send(ctx, stanza.Presence{Type: stanza.AvailablePresence}.Wrap(c.presencePayload(show, status, idle)))
}

func (c *Client) blocklistGet(sess *xmpp.Session) error {
	c.blockMu.Lock()
	defer c.blockMu.Unlock()
	c.mu.Lock()
	asked := c.blocklistAsked
	c.mu.Unlock()
	if asked {
		return nil
	}
	get := stanza.IQ{ID: c.blocklistID, Type: stanza.GetIQ}.Wrap(xmlstream.Wrap(nil,
		xml.StartElement{Name: xml.Name{Space: blocklist.NS, Local: "blocklist"}}))
	if err := sess.Send(context.Background(), get); err != nil {
		return err
	}
	c.mu.Lock()
	c.blocklistAsked = true
	c.mu.Unlock()
	return nil
}

func (c *Client) presencePayload(show, status string, idle time.Time) xml.TokenReader {
	var els []xml.TokenReader
	if show != "" {
		els = append(els, xmlstream.Wrap(xmlstream.Token(xml.CharData(show)), xml.StartElement{Name: xml.Name{Local: "show"}}))
	}
	if status != "" {
		els = append(els, xmlstream.Wrap(xmlstream.Token(xml.CharData(status)), xml.StartElement{Name: xml.Name{Local: "status"}}))
	}
	if c.priority != 0 {
		els = append(els, xmlstream.Wrap(xmlstream.Token(xml.CharData(strconv.Itoa(int(c.priority)))), xml.StartElement{Name: xml.Name{Local: "priority"}}))
	}
	if el := idleElement(idle); el != nil {
		els = append(els, el)
	}
	els = append(els, disco.Caps{Hash: crypto.SHA1, Node: c.capsNode, Ver: c.capsVer}.TokenReader())

	els = append(els, xmlstream.Wrap(nil, xml.StartElement{Name: xml.Name{Space: nsVCardUpdate, Local: "x"}}))
	return xmlstream.MultiReader(els...)
}

func (c *Client) serve(sess *xmpp.Session, done chan struct{}) {
	defer close(done)
	panicked, err := c.serveSafe(sess)
	sess.Conn().Close()
	c.log.Debug("serve ended", "event", "serve_end", "err", err)
	err = streamError(err)

	c.mu.Lock()
	defer c.mu.Unlock()
	drop := c.drop
	if drop.sess == sess {
		c.drop = sessDrop{}
	}
	if c.sess != sess {

		return
	}
	c.sess, c.serveDone = nil, nil
	c.sessStop()
	if rm := c.removing; rm != nil && rm.sess == sess {
		var se *StreamError

		gone := errors.As(err, &se) && (se.Condition == "not-authorized" ||
			(se.Condition == "conflict" && strings.Contains(strings.ToLower(se.Text), "user removed")))
		if gone {
			c.log.Debug("account gone", "event", "account_gone", "condition", se.Condition)
			rm.cond = se.Condition
			close(rm.gone)
			c.setState(StateDisconnected, nil)
			return
		}
	}
	switch {
	case panicked:
		c.setState(StateFailed, err)
	case drop.sess == sess:
		c.setState(drop.st, drop.err)
	default:
		c.setState(StateDisconnected, err)
	}
	if c.state == StateDisconnected {
		c.startRetry()
		c.retarget(err)
	}
}

func (c *Client) serveSafe(sess *xmpp.Session) (panicked bool, err error) {
	defer func() {
		if r := recover(); r != nil {
			panicked, err = true, fmt.Errorf("bisat: panic in serve: %v", r)
		}
	}()
	c.mu.Lock()
	gen := c.smGen
	c.mu.Unlock()
	send := func(r xml.TokenReader) { c.r.out.push(func() { c.sendReply(gen, r) }) }
	return false, sess.Serve(c.handler(sess.LocalAddr(), send))
}

type heldReply struct {
	gen int
	r   xml.TokenReader
}

func (c *Client) sendReply(gen int, r xml.TokenReader) {
	c.mu.Lock()
	sess, ctx := c.sess, c.sessCtx
	switch {
	case c.smGen != gen:
		c.mu.Unlock()
		c.log.Debug("reply dropped, new sm session", "event", "reply_dropped")
		return
	case sess == nil || ctx.Err() != nil:
		c.held = append(c.held, heldReply{gen, r})
		c.mu.Unlock()
		c.log.Debug("reply held, no stream", "event", "reply_held")
		return
	}
	c.mu.Unlock()

	toks, err := xmlstream.ReadAll(r)
	if err != nil {
		c.log.Debug("reply read failed", "event", "reply_read_failed", "err", err)
		return
	}
	wrote := make(chan struct{})
	var once sync.Once
	mark := func() { once.Do(func() { close(wrote) }) }
	ctx = xmpp.WithSMQueued(ctx, mark)
	if err := sess.Send(ctx, tokenReader(toks)); err != nil {
		switch {
		case isClosed(wrote):

			c.log.Debug("reply queued, sm resend", "event", "reply_sm_queued", "err", err)
		case ctx.Err() == nil:
			c.log.Debug("reply send failed", "event", "reply_send_failed", "err", err)
		default:

			c.mu.Lock()
			held := c.smGen == gen
			if held {
				c.held = append(c.held, heldReply{gen, tokenReader(toks)})
			}
			c.mu.Unlock()
			if held {
				c.log.Debug("reply held, no stream", "event", "reply_held")
			} else {
				c.log.Debug("reply dropped, new sm session", "event", "reply_dropped")
			}
		}
	}
}

func tokenReader(toks []xml.Token) xml.TokenReader {
	return xmlstream.ReaderFunc(func() (xml.Token, error) {
		if len(toks) == 0 {
			return nil, io.EOF
		}
		tok := toks[0]
		toks = toks[1:]
		return tok, nil
	})
}

func (c *Client) handler(local jid.JID, send func(xml.TokenReader)) xmpp.Handler {
	m := c.mux(local)
	return xmpp.HandlerFunc(func(t xmlstream.TokenReadEncoder, start *xml.StartElement) error {
		switch start.Name.Local {
		case "message":

			return c.handleMessage(local, t, start, send)
		case "presence":

			return c.handlePresence(local, t, start)
		case "iq":

			iq, err := stanza.NewIQ(*start)
			if err != nil {
				c.log.Debug("iq decode failed", "event", "iq_bad", "err", err)
				return nil
			}
			reqOK := (iq.Type == stanza.GetIQ || iq.Type == stanza.SetIQ) && iq.ID != ""
			if !reqOK && iq.Type != stanza.ResultIQ && iq.Type != stanza.ErrorIQ {
				return nil
			}

			toks, err := xmlstream.ReadAll(t)
			if err != nil {
				return err
			}
			if !reqOK && c.acctInfoReply(local, iq, toks) {
				return nil
			}
			st := start.Copy()
			l := c.iqLane(iq, toks)
			l.push(func() {
				if l == c.r.call && iq.Type == stanza.SetIQ && startElem(toks).Name.Space == ibb.NS {
					c.handleIBB(iq, toks, send)
				} else {
					c.handleIQ(m, iq, &st, toks, send)
				}
				if l == c.r.call {
					c.callAfterReply()
				}
			})
			if reqOK {
				return xmpp.ErrReplyLater
			}
			return nil
		}
		return m.HandleXMPP(t, start)
	})
}

func startElem(toks []xml.Token) xml.StartElement {
	for _, t := range toks {
		if el, ok := t.(xml.StartElement); ok {
			return el
		}
	}
	return xml.StartElement{}
}

func (c *Client) iqLane(iq stanza.IQ, toks []xml.Token) *lane {
	if iq.Type == stanza.ResultIQ || iq.Type == stanza.ErrorIQ {
		return c.r.presence
	}
	switch el := startElem(toks); el.Name {
	case xml.Name{Space: roster.NS, Local: "query"},
		xml.Name{Space: blocklist.NS, Local: "block"},
		xml.Name{Space: blocklist.NS, Local: "unblock"}:
		return c.r.presence
	case xml.Name{Space: jingle.NS, Local: "jingle"},
		xml.Name{Space: ibb.NS, Local: "open"},
		xml.Name{Space: ibb.NS, Local: "data"},
		xml.Name{Space: ibb.NS, Local: "close"}:
		return c.r.call
	}
	return c.r.iq
}

func (c *Client) handleIQ(m *mux.ServeMux, iq stanza.IQ, start *xml.StartElement, toks []xml.Token, send func(xml.TokenReader)) {
	var buf bytes.Buffer
	enc := xml.NewEncoder(&buf)
	rw := struct {
		xml.TokenReader
		xmlstream.Encoder
	}{tokenReader(toks), enc}
	if err := m.HandleXMPP(rw, start); err != nil {
		c.log.Debug("iq handler failed", "event", "iq_handler_error", "id", iq.ID, "err", err)
	}
	if err := enc.Flush(); err != nil {
		c.log.Debug("iq reply encode failed", "event", "iq_reply_bad", "id", iq.ID, "err", err)
		buf.Reset()
	}
	if buf.Len() > 0 {
		send(xml.NewDecoder(&buf))
		return
	}
	if iq.Type == stanza.GetIQ || iq.Type == stanza.SetIQ {
		send(stanza.IQ{ID: iq.ID, Type: stanza.ErrorIQ, To: iq.From}.Wrap(
			stanza.Error{Type: stanza.Cancel, Condition: stanza.ServiceUnavailable}.TokenReader()))
	}
}

func (c *Client) mux(local jid.JID) *mux.ServeMux {
	return mux.New(stanza.NSClient,
		roster.Handle(roster.Handler{Push: c.rosterPush, Logger: c.log}),
		ping.Handle(),
		mux.IQFunc(stanza.ResultIQ, xml.Name{Space: roster.NS, Local: "query"}, func(iq stanza.IQ, t xmlstream.TokenReadEncoder, start *xml.StartElement) error {
			return c.rosterResult(local, iq, t, start)
		}),
		mux.IQFunc(stanza.ResultIQ, xml.Name{}, func(iq stanza.IQ, _ xmlstream.TokenReadEncoder, start *xml.StartElement) error {
			return c.rosterNotModified(local, iq, start)
		}),
		mux.IQFunc(stanza.ErrorIQ, xml.Name{}, c.iqError),
		mux.IQFunc(stanza.SetIQ, xml.Name{Space: jingle.NS, Local: "jingle"}, c.handleJingle),
		mux.IQFunc(stanza.ResultIQ, xml.Name{Space: blocklist.NS, Local: "blocklist"}, func(iq stanza.IQ, t xmlstream.TokenReadEncoder, start *xml.StartElement) error {
			return c.blocklistResult(local, iq, t, start)
		}),

		mux.IQFunc(stanza.SetIQ, xml.Name{Space: blocklist.NS, Local: "block"}, func(iq stanza.IQ, t xmlstream.TokenReadEncoder, start *xml.StartElement) error {
			return c.blocklistPush(local, iq, t, start)
		}),
		mux.IQFunc(stanza.SetIQ, xml.Name{Space: blocklist.NS, Local: "unblock"}, func(iq stanza.IQ, t xmlstream.TokenReadEncoder, start *xml.StartElement) error {
			return c.blocklistPush(local, iq, t, start)
		}),
		disco.Handle(disco.URI(c.capsNode), disco.Hash(crypto.SHA1), disco.Logger(c.log)),
		mux.Feature(ownInfo{notify: c.pepNotify(), off: c.off}),
		mux.Ident(ownInfo{ident: c.ident}),
	)
}

func fromAccountOK(local jid.JID, iq stanza.IQ) bool {
	return iq.From.Equal(jid.JID{}) || iq.From.Equal(local) || iq.From.Equal(local.Domain())
}

func (c *Client) rosterReply(local jid.JID, iq stanza.IQ) bool {
	if iq.ID != c.rosterID || !fromAccountOK(local, iq) {
		c.log.Debug("iq result dropped", "event", "iq_result_dropped", "id", iq.ID)
		return false
	}
	return true
}

func (c *Client) blocklistReply(local jid.JID, iq stanza.IQ) bool {
	if iq.ID != c.blocklistID || !fromAccountOK(local, iq) {
		c.log.Debug("iq result dropped", "event", "iq_result_dropped", "id", iq.ID)
		return false
	}
	return true
}

func (c *Client) blocklistResult(local jid.JID, iq stanza.IQ, t xmlstream.TokenReadEncoder, start *xml.StartElement) error {
	if !c.blocklistReply(local, iq) {
		return nil
	}
	var data struct {
		Items []struct {
			JID string `xml:"jid,attr"`
		} `xml:"urn:xmpp:blocking item"`
	}
	if err := xml.NewTokenDecoder(xmlstream.MultiReader(xmlstream.Token(*start), t)).Decode(&data); err != nil {
		return err
	}
	jids := make([]string, 0, len(data.Items))
	for _, it := range data.Items {
		j, err := jid.Parse(it.JID)
		if err != nil {
			c.log.Debug("blocklist item skipped", "event", "blocklist_item_skipped", "err", err)
			continue
		}
		jids = append(jids, j.String())
	}
	c.log.Debug("blocklist received", "event", "blocklist_received", "jids", len(jids))
	c.mu.Lock()
	c.emit(BlocklistReceived{JIDs: jids})
	c.mu.Unlock()
	return nil
}

func (c *Client) blocklistPush(local jid.JID, iq stanza.IQ, t xmlstream.TokenReadEncoder, start *xml.StartElement) error {
	if !fromAccountOK(local, iq) {
		c.log.Debug("iq result dropped", "event", "iq_result_dropped", "id", iq.ID, "from", iq.From.String())
		return nil
	}
	var jids []string
	var all bool
	h := blocklist.Handler{
		Block:      func(i blocklist.Item) { jids = append(jids, i.JID.String()) },
		Unblock:    func(j jid.JID) { jids = append(jids, j.String()) },
		UnblockAll: func() { all = true },
		Logger:     c.log,
	}

	iq.From = jid.JID{}
	if err := h.HandleIQ(iq, t, start); err != nil {
		return err
	}
	if len(jids) == 0 && !all {
		return nil
	}
	blocked := start.Name.Local == "block"
	c.log.Debug("blocklist push", "event", "blocklist_push", "blocked", blocked, "all", all, "jids", len(jids))
	c.mu.Lock()
	c.emit(BlocklistChanged{JIDs: jids, Blocked: blocked, All: all})
	c.mu.Unlock()
	return nil
}

func (c *Client) rosterResult(local jid.JID, iq stanza.IQ, t xmlstream.TokenReadEncoder, query *xml.StartElement) error {
	if !c.rosterReply(local, iq) {
		return nil
	}
	iter := roster.NewIter(t)
	iter.SetLogger(c.log)
	defer iter.Close()
	var items []roster.Item
	for iter.Next() {
		items = append(items, iter.Item())
	}
	if err := iter.Err(); err != nil {
		return err
	}

	i := slices.IndexFunc(query.Attr, func(a xml.Attr) bool { return a.Name.Local == "ver" })
	if i < 0 {
		c.log.Debug("roster record dropped", "event", "roster_cache_drop", "reason", "no_ver")
		c.storeRoster(nil)
	} else {
		var q roster.IQ
		q.Query.Ver, q.Query.Item = query.Attr[i].Value, items
		c.storeRoster(&q)
	}
	c.rosterReceived(items)
	return nil
}

func (c *Client) rosterNotModified(local jid.JID, iq stanza.IQ, start *xml.StartElement) error {
	if start.Name.Local != "" || !c.rosterReply(local, iq) {
		return nil
	}
	_, items, ok := c.loadRoster()
	c.log.Debug("roster not modified", "event", "roster_not_modified", "cached", ok)
	c.rosterReceived(items)
	return nil
}

func (c *Client) rosterReceived(items []roster.Item) {
	out := []RosterItem{}
	contacts := make(map[string]string)
	for _, it := range items {
		if item, _, ok := c.rosterItem(it, false); ok {
			out = append(out, item)
			contacts[item.JID] = item.Subscription
		}
	}
	c.log.Debug("roster received", "event", "roster_received", "count", len(out))
	c.mu.Lock()
	c.contacts, c.contactsReady = contacts, true
	c.emit(RosterReceived{Items: out})
	c.mu.Unlock()
}

func (c *Client) loadRoster() (ver string, items []roster.Item, ok bool) {
	v, err := c.store.get([]byte(rosterNS), []byte(rosterKey))
	if errors.Is(err, ErrNotFound) {
		return "", nil, false
	}
	var q roster.IQ
	if err == nil {
		err = xml.Unmarshal(v, &q.Query)
	}
	if err != nil {
		c.log.Debug("roster record bad", "event", "roster_cache_bad", "err", err)
		c.storeRoster(nil)
		return "", nil, false
	}
	return q.Query.Ver, q.Query.Item, true
}

func (c *Client) storeRoster(q *roster.IQ) {
	op := Op{NS: []byte(rosterNS), Key: []byte(rosterKey), Delete: q == nil}
	var err error
	if q != nil {
		var b bytes.Buffer
		e := xml.NewEncoder(&b)
		err = e.EncodeElement(q.Query, xml.StartElement{Name: xml.Name{Space: roster.NS, Local: "query"}})
		if err == nil {
			err = e.Flush()
		}
		op.Value = b.Bytes()
	}
	if err == nil {
		err = c.store.batch([]Op{op})
	}
	if err == nil {
		return
	}
	deleted := false
	if !op.Delete {

		op.Delete, op.Value = true, nil
		deleted = c.store.batch([]Op{op}) == nil
	}
	c.log.Debug("roster record write failed", "event", "roster_cache_write_failed", "err", err, "deleted", deleted)
}

func (c *Client) pushRoster(ver string, it roster.Item, removed bool) {
	_, items, ok := c.loadRoster()
	if !ok {
		c.log.Debug("roster push not stored", "event", "roster_cache_skip")
		return
	}
	i := slices.IndexFunc(items, func(o roster.Item) bool { return o.JID.Equal(it.JID) })
	switch {
	case i >= 0 && removed:
		items = slices.Delete(items, i, i+1)
	case i >= 0:
		items[i] = it
	case !removed:
		items = append(items, it)
	}
	var q roster.IQ
	q.Query.Ver, q.Query.Item = ver, items
	c.storeRoster(&q)
}

func (c *Client) iqError(iq stanza.IQ, t xmlstream.TokenReadEncoder, start *xml.StartElement) error {
	if iq.ID != c.rosterID && iq.ID != c.blocklistID {
		return nil
	}
	var r xml.TokenReader = t
	if start.Name.Local != "" {

		r = xmlstream.MultiReader(xmlstream.Token(*start), t)
	}
	condition := string(stanza.UndefinedCondition)
	if se, err := stanza.UnmarshalError(r); err == nil {
		condition = string(se.Condition)
	}
	if iq.ID == c.blocklistID {

		c.log.Debug("blocklist get failed", "event", "blocklist_get_failed", "condition", condition)
		return nil
	}
	c.log.Debug("roster get failed", "event", "roster_get_failed", "condition", condition)
	return nil
}

func (c *Client) rosterPush(ver string, it roster.Item) error {
	item, removed, ok := c.rosterItem(it, true)
	if !ok {
		return nil
	}
	c.pushRoster(ver, it, removed)
	c.log.Debug("roster changed", "event", "roster_changed", "removed", removed)
	c.mu.Lock()
	if removed {
		delete(c.contacts, item.JID)
	} else {
		c.contacts[item.JID] = item.Subscription
	}
	c.emit(RosterChanged{Item: item, Removed: removed})
	c.mu.Unlock()
	return nil
}

func (c *Client) rosterItem(it roster.Item, push bool) (item RosterItem, removed, ok bool) {
	sub := it.Subscription
	switch {
	case sub == "":
		sub = "none"
	case sub == "remove" && push:
		sub, removed = "none", true
	case sub != "none" && sub != "to" && sub != "from" && sub != "both":
		c.log.Debug("roster item dropped", "event", "roster_item_dropped", "reason", "subscription")
		return item, false, false
	}
	return RosterItem{JID: it.JID.String(), Name: it.Name, Subscription: sub, Ask: it.Ask, Groups: it.Group}, removed, true
}

func (c *Client) presenceAllowed(bare string) bool {
	c.mu.Lock()
	sub := c.contacts[bare]
	c.mu.Unlock()
	if sub == "from" || sub == "both" {
		return true
	}
	return c.roomKnown(bare)
}

func (c *Client) handleMessage(local jid.JID, t xmlstream.TokenReadEncoder, start *xml.StartElement, send func(xml.TokenReader)) error {
	var m topMsgXML

	d := xml.NewTokenDecoder(xmlstream.MultiReader(xmlstream.Token(*start), t))
	if err := d.Decode(&m); err != nil && err != io.EOF {
		c.log.Debug("message decode failed", "event", "message_bad", "err", err)
		return nil
	}
	if m.Result != nil {

		c.mamResult(local, &m)
		return nil
	}
	if m.Type != stanza.ErrorMessage && m.Type != stanza.GroupChatMessage && hasJMI(&m) {

		c.r.call.push(func() { c.handleJMI(local, &m) })
		return nil
	}
	if isJMIError(&m) {

		c.r.call.push(func() { c.handleJMIError(&m) })
		return nil
	}
	if m.Type != stanza.ErrorMessage && m.Event != nil {
		c.r.pep.push(func() { c.dispatchPEP(local, m.From, m.Event) })
	}
	conv := conversation(local, &m)
	ack := func(to jid.JID, id string, typ stanza.MessageType) { send(receiptAck(to, id, typ)) }
	c.r.pushChat(conv, func() { c.message(local, &m, ack) })
	if id, in := liveID(local, &m); id != "" {
		c.liveMark(local, id, conv, in)
	}
	c.roomLiveMark(conv, &m)
	return nil
}

func (c *Client) acctInfoReply(local jid.JID, iq stanza.IQ, toks []xml.Token) bool {
	c.mu.Lock()
	mine := c.acctInfo != nil && iq.ID == c.acctInfoID
	c.mu.Unlock()

	if !mine || !iq.From.Equal(jid.JID{}) && !iq.From.Equal(local.Bare()) {
		return false
	}
	var inf disco.Info
	err := errors.New("error reply")
	if iq.Type == stanza.ResultIQ {
		err = xml.NewTokenDecoder(tokenReader(toks)).Decode(&inf)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.acctInfo == nil || iq.ID != c.acctInfoID {
		return true
	}
	close(c.acctInfo)
	c.acctInfo = nil
	if err != nil {

		c.log.Debug("account info failed", "event", "account_info_failed", "err", err)
		return true
	}
	c.pepSess, c.pepInfo = c.sess, discoInfoOf(inf)
	c.log.Debug("account info", "event", "account_info", "features", len(inf.Features))
	return true
}

func (c *Client) message(local jid.JID, m *topMsgXML, ack func(to jid.JID, id string, typ stanza.MessageType)) {
	if m.Type == stanza.ErrorMessage {
		from := m.From.String()
		if from == "" {
			from = local.Bare().String()
		}
		se := newStanzaError(m.Err)
		c.log.Debug("message error", "event", "message_error", "id", m.ID, "condition", se.Condition)
		typ := ""
		if bare := roomOf(from); bare == from && c.roomKnown(bare) {
			typ = "groupchat"
		}
		c.mu.Lock()
		c.emit(MessageError{ID: m.ID, From: from, Type: typ, Err: se})
		c.mu.Unlock()
		c.roomErrorPing(m.From, se.Condition)
		return
	}
	if m.Received != nil || m.Sent != nil {
		c.receiveCarbon(local, m)
		return
	}
	c.receiveChat(local, &m.msgXML, "live", time.Time{}, "", ack)
}

func (c *Client) handlePresence(local jid.JID, t xmlstream.TokenReadEncoder, start *xml.StartElement) error {
	var p presenceXML
	d := xml.NewTokenDecoder(xmlstream.MultiReader(xmlstream.Token(*start), t))
	if err := d.Decode(&p); err != nil && err != io.EOF {
		c.log.Debug("presence decode failed", "event", "presence_bad", "err", err)
		return nil
	}

	bare := p.From.Bare().String()
	switch {
	case c.roomKnown(bare):
		c.r.pushChat(bare, func() { c.roomPresence(&p) })
	case p.MUCUser != nil:
		c.log.Debug("presence dropped", "event", "room_presence_dropped", "reason", "unknown_room")
	default:
		c.r.presence.push(func() { c.presence(local, &p) })
	}
	return nil
}

func (c *Client) presence(local jid.JID, p *presenceXML) {

	from := p.From.String()
	domainOff := p.Type == stanza.UnavailablePresence && p.From.Equal(local.Domain())
	if p.Type != stanza.ErrorPresence && (from == "" || p.From.Equal(local) || domainOff) {
		c.log.Debug("presence dropped", "event", "presence_dropped", "reason", "own", "type", p.Type)
		return
	}
	texts := make(map[string]string, len(p.Status))
	for _, s := range p.Status {
		texts[s.Lang] = s.Text
	}
	status := langText(texts)

	switch p.Type {
	case stanza.ErrorPresence:
		if from == "" {
			from = local.Bare().String()
		}
		se := newStanzaError(p.Err)
		c.log.Debug("presence error", "event", "presence_error", "id", p.ID, "condition", se.Condition)
		c.mu.Lock()
		c.emit(PresenceError{ID: p.ID, From: from, Err: se})
		c.mu.Unlock()
	case stanza.SubscribePresence:
		bare := p.From.Bare().String()
		nick := firstNick(p.Nick)
		c.log.Debug("subscription request", "event", "subscription_request", "from", bare, "nick_len", len(nick))
		c.mu.Lock()
		c.emit(SubscriptionRequest{From: bare, Status: status, Nick: nick})
		c.mu.Unlock()
	case stanza.AvailablePresence, stanza.UnavailablePresence:
		e := PresenceChanged{From: from, Available: p.Type == stanza.AvailablePresence, Status: status}
		if e.Available && validShow(p.Show) {
			e.Show = p.Show
		}
		if e.Available && p.Idle != nil {
			e.IdleSince = c.idleTime(p.Idle.Since, from)
		}
		if p.Priority != "" {

			if n, err := strconv.ParseInt(p.Priority, 10, 8); err == nil {
				e.Priority = int(n)
			} else {
				c.log.Debug("presence priority invalid", "event", "presence_priority_bad", "from", from, "err", err)
			}
		}
		c.mu.Lock()
		_, inRoster := c.contacts[p.From.Bare().String()]
		c.emit(e)
		switch {
		case !e.Available:
			c.dropCaps(p.From)
		case p.Caps != nil && !inRoster && !p.From.Equal(local.Domain()) && !p.From.Bare().Equal(local.Bare()):

			c.log.Debug("caps ignored", "event", "caps_ignored", "reason", "not_in_roster", "jid", from)
		case p.Caps != nil:
			ref, reason := p.Caps.ref()
			if c.capsSeen(p.From, ref, reason) && c.sess != nil {
				c.log.Debug("caps fetch", "event", "caps_fetch", "jid", from)
				c.capsFetching[ref.key(p.From.Bare().String())] = true
				go c.capsFetch(c.sessCtx, c.sess, p.From, ref)
			}
		}

		if e.Available {
			switch {
			case !inRoster && !p.From.Bare().Equal(local.Bare()):
				c.log.Debug("avatar vcard ignored", "event", "avatar_vcard_ignored", "reason", "not_in_roster", "jid", from)
			default:
				if hash, ok := c.vcardUpdateHash(p); ok {
					if ev, send := c.avatarVCard(p.From.Bare().String(), hash); send {
						c.emit(ev)
					}
				}
			}
		}
		c.mu.Unlock()
	default:

		c.log.Debug("presence dropped", "event", "presence_dropped", "reason", "type", "type", p.Type)
	}
}

type presenceXML struct {
	stanza.Presence
	Show   string `xml:"jabber:client show"`
	Status []struct {
		Lang string `xml:"http://www.w3.org/XML/1998/namespace lang,attr"`
		Text string `xml:",chardata"`
	} `xml:"jabber:client status"`
	Priority   string        `xml:"jabber:client priority"`
	Err        *stanza.Error `xml:"jabber:client error"`
	Caps       *rawCaps      `xml:"http://jabber.org/protocol/caps c"`
	MUCUser    *mucUserXML   `xml:"http://jabber.org/protocol/muc#user x"`
	OccupantID *struct {
		ID string `xml:"id,attr"`
	} `xml:"urn:xmpp:occupant-id:0 occupant-id"`
	Idle *struct {
		Since string `xml:"since,attr"`
	} `xml:"urn:xmpp:idle:1 idle"`
	VCardUpdate *struct {
		Photo *string `xml:"photo"`
	} `xml:"vcard-temp:x:update x"`
	Nick []nickXML `xml:"http://jabber.org/protocol/nick nick"`
}

func validShow(show string) bool {
	switch show {
	case "", "away", "chat", "dnd", "xa":
		return true
	}
	return false
}

func langText(texts map[string]string) string {
	var lang, text string
	for l, t := range texts {
		if t != "" && (text == "" || l < lang) {
			lang, text = l, t
		}
	}
	return text
}

func (c *Client) BoundJID() string {
	c.mu.Lock()
	sess := c.sess
	c.mu.Unlock()
	if sess == nil {
		return ""
	}
	return sess.LocalAddr().String()
}

func (c *Client) Close() error {
	return c.end(StateDisconnected, nil)
}

func (c *Client) end(st State, reason error) error {
	c.mu.Lock()
	sess, done, sessStop := c.sess, c.serveDone, c.sessStop
	c.sess, c.serveDone = nil, nil

	c.sm.FailWaiters(xmpp.ErrOutputStreamClosed)
	c.sm = c.newSM()
	c.nextSMGen()
	run := c.run
	c.run = nil
	if run != nil {
		run.cancel()
	}
	rt := c.retry
	stop := "close"
	if st == StateFailed {
		stop = "panic"
	}
	c.stopRetry(stop)
	c.endCalls(ReasonConnectivityError, false)
	c.endXfers(ReasonConnectivityError)
	ice := c.iceSets
	c.iceSets = nil
	c.iceGen++
	if sess != nil || run != nil || rt != nil || st == StateFailed {
		c.setState(st, reason)
	}
	c.mu.Unlock()
	for s := range ice {
		s.Close()
	}
	if sess == nil {
		return nil
	}

	conn := sess.Conn()
	timer := time.AfterFunc(closeWait, func() {
		c.log.Debug("server did not close the stream", "event", "close_timeout")
		closeNow(sess)
	})
	defer timer.Stop()
	if st == StateDisconnected && reason == nil {

		if err := sess.Send(context.Background(), stanza.Presence{Type: stanza.UnavailablePresence}.Wrap(nil)); err != nil {
			c.log.Debug("presence send failed", "event", "presence_send_failed", "type", stanza.UnavailablePresence, "err", err)
		}
	}
	if sess.SMEnabled() {

		if err := sess.SendAck(context.Background()); err != nil {
			c.log.Debug("sm ack send failed", "event", "sm_ack_send_failed", "err", err)
		}
	}
	err := sess.Close()

	sessStop()
	<-done
	conn.Close()
	return err
}

func (c *Client) SendMessage(ctx context.Context, to, body string, o *SendOptions) (id string, err error) {
	if o != nil && o.Replace != "" {
		if err := c.offErr("send message", FeatureCorrection); err != nil {
			return "", err
		}
	}
	toJID, err := jid.Parse(to)
	if err != nil {
		return "", fmt.Errorf("bisat: send message: address: %w: %w", err, ErrInvalidArgument)
	}
	c.mu.Lock()
	sess := c.sess
	c.mu.Unlock()
	if sess == nil {
		return "", fmt.Errorf("bisat: send message: %w", ErrNotConnected)
	}
	var files []SharedFile
	if o != nil {
		files = o.Files
	}

	chatExtra, body, err := chatExtras(o, body)
	if err != nil {
		return "", fmt.Errorf("bisat: send message: %w", err)
	}
	var extra xml.TokenReader
	body, extra, err = fileShareElems(body, files)
	if err != nil {
		return "", fmt.Errorf("bisat: send message: %w", err)
	}

	id, queued, err := c.pickID(o)
	if err != nil {
		return "", fmt.Errorf("bisat: send message: store: %w", err)
	}
	if queued {
		return id, nil
	}

	c.sentKey(id)
	pm := c.isPM(toJID)
	var x xml.TokenReader
	if pm {
		x = pmUserElem()
	}
	var req, markable xml.TokenReader
	if c.wantsReceipt(toJID) {
		req = receiptRequest()
	}
	if !pm && !toJID.Bare().Equal(c.jid.Bare()) {

		markable = markableElem()
	}
	msg := stanza.Message{ID: id, To: toJID, Type: stanza.ChatMessage}
	return c.sendMessageStanza(ctx, sess, "send message", id, msg.Wrap(xmlstream.MultiReader(
		xmlstream.Wrap(xmlstream.Token(xml.CharData(body)), xml.StartElement{Name: xml.Name{Local: "body"}}),
		extra,
		chatExtra,
		originID(id),
		req,
		markable,
		c.activeIfChatty(toJID.Bare().String()),
		x,
	)))
}

func (c *Client) isPM(toJID jid.JID) bool {
	return toJID.Resourcepart() != "" && c.roomKnown(toJID.Bare().String())
}

func pmUserElem() xml.TokenReader {
	return xmlstream.Wrap(nil, xml.StartElement{Name: xml.Name{Space: muc.NSUser, Local: "x"}})
}

func (c *Client) pickID(o *SendOptions) (id string, queued bool, err error) {
	if o == nil || o.ID == "" {
		return rand.Text(), false, nil
	}
	id = o.ID
	_, err = c.store.get([]byte(outboxNS), []byte(id))
	switch {
	case err == nil:
		c.log.Debug("send id queued", "event", "send_id_queued", "id", id)
		return id, true, nil
	case errors.Is(err, ErrNotFound):
		return id, false, nil
	default:
		c.log.Debug("send id store get failed", "event", "send_id_store_failed", "id", id, "err", err)
		return "", false, err
	}
}

func (c *Client) sendMessageStanza(ctx context.Context, sess *xmpp.Session, op, id string, r xml.TokenReader) (string, error) {
	if sess.SMEnabled() {

		raw, err := encodeStanza(r)
		if err != nil {
			return "", fmt.Errorf("bisat: %s: %w", op, err)
		}
		queued, err := c.outboxPut(id, raw)
		if err != nil {
			return "", fmt.Errorf("bisat: %s: store: %w", op, err)
		}
		if queued {
			return id, nil
		}
		r = xml.NewDecoder(bytes.NewReader(raw))
	}
	if err := sess.Send(ctx, r); err != nil {
		if sess.SMEnabled() {

			c.log.Debug("outbox send failed", "event", "outbox_send_failed", "id", id, "err", err)
			c.mu.Lock()
			c.outboxDue = true
			c.mu.Unlock()
			return id, nil
		}
		c.log.Debug("send failed", "event", "send_failed", "id", id, "err", err)
		if errors.Is(err, xmpp.ErrOutputStreamClosed) {

			err = fmt.Errorf("%w: %w", ErrNotConnected, err)
		}
		return "", fmt.Errorf("bisat: %s: %w", op, err)
	}
	c.messageSent(ctx, sess)
	return id, nil
}

func (c *Client) messageSent(ctx context.Context, sess *xmpp.Session) {
	if sess.SMEnabled() {
		if err := sess.SendAckRequest(ctx); err != nil {
			c.log.Debug("sm ack request failed", "event", "sm_request_failed", "err", err)
		}
	}
	c.watchSend(sess)
}

func encodeStanza(r xml.TokenReader) ([]byte, error) {
	var raw bytes.Buffer
	e := xml.NewEncoder(&raw)
	if _, err := xmlstream.Copy(e, r); err != nil {
		return nil, err
	}
	if err := e.Flush(); err != nil {
		return nil, err
	}
	return raw.Bytes(), nil
}

func (c *Client) SetRosterItem(ctx context.Context, item RosterItem) error {
	j, err := jid.Parse(item.JID)
	if err != nil {
		return fmt.Errorf("bisat: set roster item: address: %w: %w", err, ErrInvalidArgument)
	}
	return c.rosterSet(ctx, "set roster item", roster.Item{JID: j, Name: item.Name, Group: item.Groups})
}

func (c *Client) RemoveRosterItem(ctx context.Context, contact string) error {
	j, err := jid.Parse(contact)
	if err != nil {
		return fmt.Errorf("bisat: remove roster item: address: %w: %w", err, ErrInvalidArgument)
	}
	return c.rosterSet(ctx, "remove roster item", roster.Item{JID: j, Subscription: "remove"})
}

func (c *Client) rosterSet(ctx context.Context, op string, it roster.Item) error {
	c.mu.Lock()
	sess := c.sess
	c.mu.Unlock()
	if sess == nil {
		return fmt.Errorf("bisat: %s: %w", op, ErrNotConnected)
	}
	err := roster.Set(ctx, sess, it)
	if err == nil {
		return nil
	}
	c.log.Debug("roster set failed", "event", "roster_set_failed", "err", err)
	return wrapIQErr(op, err)
}

func wrapIQErr(op string, err error) error {
	var se stanza.Error
	if errors.As(err, &se) {
		return fmt.Errorf("bisat: %s: %w", op, newStanzaError(&se))
	}
	if errors.Is(err, xmpp.ErrOutputStreamClosed) {
		err = fmt.Errorf("%w: %w", ErrNotConnected, err)
	}
	return fmt.Errorf("bisat: %s: %w", op, err)
}

func (c *Client) SetPresence(ctx context.Context, show, status string) error {
	if !validShow(show) {
		return fmt.Errorf("bisat: set presence: bad show %q: %w", show, ErrInvalidArgument)
	}
	c.presMu.Lock()
	defer c.presMu.Unlock()
	c.mu.Lock()
	c.show, c.status = show, status
	idle := c.idle
	c.mu.Unlock()
	err := c.sendPresence(ctx, "set presence", stanza.Presence{}, c.presencePayload(show, status, idle))
	if errors.Is(err, ErrNotConnected) {
		return nil
	}
	if err == nil {
		c.markPresenceSent(show, status, idle)
		c.roomsPresence(ctx, show, status)
	}
	return err
}

func (c *Client) markPresenceSent(show, status string, idle time.Time) {
	c.mu.Lock()
	c.sent, c.sentIdle = [2]string{show, status}, idle
	c.mu.Unlock()
}

func (c *Client) Subscribe(ctx context.Context, contact, nick string) error {
	nick, err := checkNick(nick)
	if err != nil {
		c.log.Debug("subscribe failed", "event", "subscribe_failed", "reason", "bad_nick")
		return fmt.Errorf("bisat: subscribe: nick: %w", ErrInvalidArgument)
	}
	var payload xml.TokenReader
	if nick != "" {
		payload = nickElem(nick)
	}
	return c.subscription(ctx, "subscribe", contact, stanza.SubscribePresence, payload)
}

func (c *Client) SubscribePreauth(ctx context.Context, contact, nick, token string) error {
	const op = "subscribe preauth"
	nick, err := checkNick(nick)
	if err != nil {
		c.log.Debug("subscribe preauth failed", "event", "subscribe_preauth_failed", "reason", "bad_nick")
		return fmt.Errorf("bisat: %s: nick: %w", op, ErrInvalidArgument)
	}
	if !validToken(token) {
		c.log.Debug("subscribe preauth failed", "event", "subscribe_preauth_failed", "reason", "bad_token")
		return fmt.Errorf("bisat: %s: token: %w", op, ErrInvalidArgument)
	}
	c.mu.Lock()
	preApproval := c.preApproval
	c.mu.Unlock()
	if preApproval {
		if err := c.subscription(ctx, op, contact, stanza.SubscribedPresence, nil); err != nil {
			return err
		}
	}
	preauth := xmlstream.Wrap(nil, xml.StartElement{Name: xml.Name{Space: nsPARS, Local: "preauth"},
		Attr: []xml.Attr{{Name: xml.Name{Local: "token"}, Value: token}}})
	payload := xml.TokenReader(preauth)
	if nick != "" {
		payload = xmlstream.MultiReader(preauth, nickElem(nick))
	}
	if err := c.subscription(ctx, op, contact, stanza.SubscribePresence, payload); err != nil {
		return err
	}
	c.log.Debug("subscribe preauth", "event", "subscribe_preauth", "pre_approval", preApproval)
	return nil
}

func (c *Client) Unsubscribe(ctx context.Context, contact string) error {
	return c.subscription(ctx, "unsubscribe", contact, stanza.UnsubscribePresence, nil)
}

func (c *Client) ApproveSubscription(ctx context.Context, contact string) error {
	return c.subscription(ctx, "approve subscription", contact, stanza.SubscribedPresence, nil)
}

func (c *Client) PreApproveSubscription(ctx context.Context, contact string) error {
	c.mu.Lock()
	sess, ok := c.sess, c.preApproval
	c.mu.Unlock()
	if sess == nil {
		return fmt.Errorf("bisat: pre-approve subscription: %w", ErrNotConnected)
	}
	if !ok {
		return fmt.Errorf("bisat: pre-approve subscription: %w", ErrNotSupported)
	}
	return c.subscription(ctx, "pre-approve subscription", contact, stanza.SubscribedPresence, nil)
}

func (c *Client) DenySubscription(ctx context.Context, contact string) error {
	return c.subscription(ctx, "deny subscription", contact, stanza.UnsubscribedPresence, nil)
}

func (c *Client) subscription(ctx context.Context, op, contact string, typ stanza.PresenceType, payload xml.TokenReader) error {
	j, err := jid.Parse(contact)
	if err != nil {
		return fmt.Errorf("bisat: %s: address: %w: %w", op, err, ErrInvalidArgument)
	}
	return c.sendPresence(ctx, op, stanza.Presence{To: j.Bare(), Type: typ}, payload)
}

func (c *Client) sendPresence(ctx context.Context, op string, p stanza.Presence, payload xml.TokenReader) error {
	c.mu.Lock()
	sess := c.sess
	c.mu.Unlock()
	if sess == nil {
		return fmt.Errorf("bisat: %s: %w", op, ErrNotConnected)
	}

	err := sess.Send(ctx, p.Wrap(payload))
	if err == nil {
		return nil
	}
	c.log.Debug("presence send failed", "event", "presence_send_failed", "type", p.Type, "err", err)
	if errors.Is(err, xmpp.ErrOutputStreamClosed) {
		err = fmt.Errorf("%w: %w", ErrNotConnected, err)
	}
	return fmt.Errorf("bisat: %s: %w", op, err)
}

func (c *Client) setState(st State, err error) {
	c.changeState(StateChanged{State: st, Err: err})
}

func (c *Client) changeState(e StateChanged) {
	c.state = e.State
	c.log.Info("state changed", "event", "state", "state", e.State.String(), "err", e.Err, "resumed", e.Resumed)
	c.emit(e)
}

func (c *Client) emit(e Event) {
	k := eventKey(e)
	for _, l := range c.listeners {
		if l.f.match(e, k) {
			l.push(c, k, e)
		}
	}
}

func (c *Client) Listen(f Filter, h func(Event)) (cancel func()) {
	l := newListener(f, h)
	c.mu.Lock()
	c.listeners = append(slices.Clip(c.listeners), l)
	c.mu.Unlock()
	return func() {
		l.off.Store(true)
		c.mu.Lock()
		defer c.mu.Unlock()
		c.listeners = slices.DeleteFunc(slices.Clone(c.listeners), func(o *listener) bool { return o == l })
	}
}

type listener struct {
	f   Filter
	h   func(Event)
	off atomic.Bool

	mu    sync.Mutex
	lanes map[Key]*lane
}

func newListener(f Filter, h func(Event)) *listener {
	return &listener{f: f, h: h, lanes: map[Key]*lane{}}
}

func (l *listener) push(c *Client, k Key, e Event) {
	l.mu.Lock()
	defer l.mu.Unlock()
	ln := l.lanes[k]
	if ln == nil {
		ln = &lane{name: "event", c: c}
		ln.idle = func() {
			l.mu.Lock()
			defer l.mu.Unlock()
			if l.lanes[k] == ln && ln.empty() {
				delete(l.lanes, k)
			}
		}
		l.lanes[k] = ln
	}
	ln.push(func() {
		if !l.off.Load() {
			c.deliver(l.h, e)
		}
	})
}

func (c *Client) afterEvents(keys map[Key]bool, done func()) {
	c.mu.Lock()
	ls := c.listeners
	c.mu.Unlock()
	var lanes []*lane
	for _, l := range ls {
		l.mu.Lock()
		for k := range keys {
			if ln := l.lanes[k]; ln != nil {
				lanes = append(lanes, ln)
			}
		}
		l.mu.Unlock()
	}
	if len(lanes) == 0 {
		done()
		return
	}
	var left atomic.Int32
	left.Store(int32(len(lanes)))
	for _, ln := range lanes {
		ln.push(func() {
			if left.Add(-1) == 0 {
				done()
			}
		})
	}
}

func (c *Client) flushEvents(ctx context.Context, keys map[Key]bool) error {
	done := make(chan struct{})
	c.afterEvents(keys, func() { close(done) })
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (c *Client) deliver(h func(Event), e Event) {
	defer func() {
		r := recover()
		if r == nil {
			return
		}
		err := fmt.Errorf("bisat: panic in OnEvent: %v", r)
		c.log.Debug("panic recovered", "event", "panic", "err", err)

		if sc, ok := e.(StateChanged); ok && sc.State == StateFailed {
			return
		}
		c.end(StateFailed, err)
	}()
	h(e)
}
