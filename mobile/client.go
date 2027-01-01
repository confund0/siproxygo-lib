// SPDX-License-Identifier: AGPL-3.0-only

package mobile

import (
	"context"
	"crypto/tls"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/confund0/siproxygo-lib"
	"github.com/confund0/siproxygo-lib/boltstore"
)

type Client struct {
	cfg parsedConfig
	l   Listener
	key ClientKey

	testDial func(ctx context.Context, _ string) (net.Conn, error)
	testTLS  *tls.Config
	testHTTP *http.Client

	testTraceOpened func(*traceWriter)

	openMu   sync.Mutex
	mu       sync.Mutex
	running  bool
	gen      int
	startGen int
	store    *boltstore.Store
	core     *bisat.Client
	trace    *traceWriter

	cancelMu  sync.Mutex
	cancelFns map[string]context.CancelFunc

	iceConfigs map[string]*bisat.ICEConfig
}

var (
	closingMu     sync.Mutex
	closingByPath = map[string]chan struct{}{}
)

func NewClient(configJSON string, l Listener) (c *Client, err error) {
	defer func() {
		if r := recover(); r != nil {
			err = jsonError{panicError(r)}
			if l != nil {
				safeLog(l, fmt.Sprintf("event=panic_recovered where=NewClient panic=%q", fmt.Sprint(r)))
			}
		}
	}()
	if l == nil {
		return nil, jsonError{inputError("listener is required")}
	}
	cfg, err := parseConfig(configJSON)
	if err != nil {
		return nil, jsonError{inputError(err.Error())}
	}
	return &Client{cfg: cfg, l: l, cancelFns: map[string]context.CancelFunc{}}, nil
}

func (c *Client) trustHook(core **bisat.Client) func(bisat.Device) bisat.Trust {
	if !c.cfg.btbv {
		return nil
	}
	return func(d bisat.Device) bisat.Trust {
		devs, err := (*core).KnownDevices(d.JID)
		if err != nil {
			safeLog(c.l, fmt.Sprintf("event=btbv_failed err=%q", err.Error()))
			return bisat.TrustUndecided
		}
		return btbvTrust(devs)
	}
}

func btbvTrust(devs []bisat.Device) bisat.Trust {
	for _, d := range devs {
		if d.Trust == bisat.TrustVerified {
			return bisat.TrustUndecided
		}
	}
	return bisat.TrustTrusted
}

func (c *Client) recoverPanic(where string) {
	if r := recover(); r != nil {
		safeLog(c.l, fmt.Sprintf("event=panic_recovered where=%s panic=%q", where, fmt.Sprint(r)))
	}
}

func (c *Client) Start() {
	defer c.recoverPanic("Start")
	c.mu.Lock()
	if c.running {
		c.mu.Unlock()
		safeLog(c.l, "event=start_noop reason=already_running")
		return
	}
	c.running = true
	c.gen++
	gen := c.gen
	c.startGen++
	startGen := c.startGen
	c.mu.Unlock()
	closingMu.Lock()
	waitClosing := closingByPath[c.cfg.storePath]
	closingMu.Unlock()
	go c.startWork(gen, startGen, waitClosing)
}

func (c *Client) startWork(gen, startGen int, waitClosing chan struct{}) {
	defer func() {
		if r := recover(); r != nil {
			safeLog(c.l, fmt.Sprintf("event=panic_recovered where=start_worker panic=%q", fmt.Sprint(r)))
			emitState(c.l, "failed", panicError(r), "", false)
			c.endGen(gen)
		}
	}()
	if waitClosing != nil {
		<-waitClosing
	}
	store, opened, err := c.openStore(gen)
	if !opened {
		safeLog(c.l, "event=start_dropped reason=stopped")
		return
	}
	emitState(c.l, "connecting", nil, "", false)
	if err != nil {
		emitState(c.l, "failed", storeOpenError(err), "", false)
		c.endGen(gen)
		return
	}

	level := slog.LevelInfo
	if c.cfg.debug {
		level = slog.LevelDebug
	}
	var tw *traceWriter
	if c.cfg.tracePath != "" {
		var err error
		tw, err = openTraceWriter(c.cfg.tracePath, traceMaxSize, c.l)
		if err != nil {
			safeLog(c.l, fmt.Sprintf("event=stanza_trace_open_failed err=%q", err.Error()))
			tw = nil
		} else if c.testTraceOpened != nil {
			c.testTraceOpened(tw)
		}
	}
	var core *bisat.Client
	c.mu.Lock()
	pw := c.cfg.password
	key := c.key
	c.mu.Unlock()
	coreCfg := bisat.Config{
		JID:        c.cfg.jid,
		Password:   pw,
		AllowSHA1:  c.cfg.allowSHA1,
		Store:      store,
		StoreKey:   c.cfg.storeKey,
		ClientName: c.cfg.clientName,
		Logger:     slog.New(newListenerHandler(c.l, level)),
		OnEvent: func(e bisat.Event) {
			c.forwardCoreEvent(startGen, &core, e)
		},
		TrustNewKey:        c.trustHook(&core),
		DropGoneOwnDevices: true,
		Off:                c.cfg.off,
		DeviceLabel:        c.cfg.deviceLabel,
		FirstCatchUp:       c.cfg.firstCatchUp,
	}
	if tw != nil {
		coreCfg.StanzaTrace = tw
	}
	switch {
	case c.testDial != nil:
		coreCfg.Dial = c.testDial
	case c.cfg.host != "":
		coreCfg.Addr = net.JoinHostPort(c.cfg.host, strconv.Itoa(c.cfg.port))
	}
	coreCfg.Proxy = c.cfg.proxy
	coreCfg.TLSPin = c.cfg.tlsPin
	if c.testTLS != nil {
		coreCfg.TLS = c.testTLS
	}
	if key != nil {
		tlsCfg := coreCfg.TLS
		if tlsCfg != nil {
			tlsCfg = tlsCfg.Clone()
		} else {
			tlsCfg = &tls.Config{}
		}
		tlsCfg.GetClientCertificate = c.getClientCert(key)
		coreCfg.TLS = tlsCfg
	}
	if c.testHTTP != nil {
		coreCfg.HTTPClient = c.testHTTP
	}

	core, err = bisat.New(coreCfg)
	if err != nil {
		store.Close()
		closeTrace(nil, tw)
		emitState(c.l, "failed", newError(err), "", false)
		c.endGen(gen)
		return
	}

	c.mu.Lock()
	if c.gen != gen {
		c.mu.Unlock()
		core.Close()
		closeTrace(core, tw)
		store.Close()
		return
	}
	c.store, c.core, c.trace = store, core, tw
	c.mu.Unlock()

	if c.cfg.show != "" || c.cfg.status != "" {
		if err := core.SetPresence(context.Background(), c.cfg.show, c.cfg.status); err != nil {
			safeLog(c.l, fmt.Sprintf("event=set_presence_failed err=%q", err.Error()))
		}
	}

	if err := core.Connect(context.Background()); err != nil {

		safeLog(c.l, fmt.Sprintf("event=connect_failed err=%q", err.Error()))
	}
}

func (c *Client) forwardCoreEvent(startGen int, core **bisat.Client, e bisat.Event) {
	c.mu.Lock()
	stale := c.startGen != startGen
	c.mu.Unlock()
	if stale {
		return
	}
	sc, ok := e.(bisat.StateChanged)
	if !ok {
		emitEvent(c.l, e)
		return
	}
	boundJID := ""
	if *core != nil {
		boundJID = (*core).BoundJID()
	}
	emitState(c.l, sc.State.String(), newError(sc.Err), boundJID, sc.Resumed)
}

func (c *Client) endGen(gen int) {
	c.mu.Lock()
	if c.gen == gen {
		c.running = false
	}
	c.mu.Unlock()
}

func (c *Client) openStore(gen int) (store *boltstore.Store, opened bool, err error) {
	c.openMu.Lock()
	defer c.openMu.Unlock()
	c.mu.Lock()
	stale := c.gen != gen
	c.mu.Unlock()
	if stale {
		return nil, false, nil
	}
	store, err = boltstore.Open(c.cfg.storePath)
	return store, true, err
}

func (c *Client) Stop() {
	defer c.recoverPanic("Stop")
	c.mu.Lock()
	if !c.running {
		c.mu.Unlock()
		safeLog(c.l, "event=stop_noop reason=not_running")
		return
	}
	c.running = false
	c.gen++
	core, store, tw := c.core, c.store, c.trace
	c.core, c.store, c.trace = nil, nil, nil
	c.iceConfigs = nil
	storePath := c.cfg.storePath

	done := make(chan struct{})
	closingMu.Lock()
	closingByPath[storePath] = done
	closingMu.Unlock()
	c.mu.Unlock()

	c.openMu.Lock()
	//lint:ignore SA2001 the empty section is the wait.
	c.openMu.Unlock()

	c.cancelAllTransfers()

	go func() {
		defer func() {
			closingMu.Lock()
			if closingByPath[storePath] == done {
				delete(closingByPath, storePath)
			}
			closingMu.Unlock()
			close(done)
		}()
		defer c.recoverPanic("stop_worker")
		if core != nil {
			core.Close()
		}
		closeTrace(core, tw)
		if store != nil {
			store.Close()
		}
	}()
}

func closeTrace(core *bisat.Client, tw *traceWriter) {
	if tw == nil {
		return
	}
	if core != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		if err := core.FlushTrace(ctx); err != nil {
			safeLog(tw.l, fmt.Sprintf("event=stanza_trace_flush_failed err=%q", err.Error()))
		}
		cancel()
	}
	if err := tw.Close(); err != nil {
		safeLog(tw.l, fmt.Sprintf("event=stanza_trace_close_failed err=%q", err.Error()))
	}
}

func (c *Client) NetworkChanged(up bool) {
	defer c.recoverPanic("NetworkChanged")
	c.mu.Lock()
	core := c.core
	c.mu.Unlock()
	if core != nil {
		core.NetworkChanged(up)
	}
}

func (c *Client) SetActive(active bool) {
	defer c.recoverPanic("SetActive")
	c.mu.Lock()
	core := c.core
	c.mu.Unlock()
	if core != nil {
		core.SetActive(active)
	}
}
