package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/net/http2"
)

const (
	Hydra16HandshakePath             = "/api/v5/c/handshake"
	Hydra16DefaultPath               = "/api/v5/c/sync"
	Hydra16StreamPath                = "/api/v5/c/stream"
	Hydra16CookieName                = "_px_c"
	Hydra16MaxSyncWireBytes          = 11500
	Hydra16DefaultSyncWireBytes      = 10240
	Hydra16MaxWorkers                = 8
	Hydra16DefaultWorkers            = 6
	Hydra16ClientMaxTxQueueBytes     = 48 * 1024
	Hydra16ClientMaxUnclampedTxBytes = 128 * 1024
	Hydra16DefaultCanaryInterval     = 5 * time.Minute

	Hydra16PreDialPoolMax       = 8
	Hydra16PreDialWarmTarget    = 4
	Hydra16PreDialIdleTarget    = 2
	Hydra16PreDialMaxAge        = 15 * time.Second
	Hydra16ColdResumptionBudget = 8192
	Hydra16WarmPollWindow       = 12 * time.Second

	hydra16OpHandshake byte = 1
	hydra16OpSync      byte = 2
	hydra16OpStream    byte = 3
)

type hydra16CtxKey int

const (
	hydra16PreDialUsedCtxKey hydra16CtxKey = iota + 1
	hydra16BypassPreDialCtxKey
)

type hydra16PreDialConn struct {
	conn      net.Conn
	dialAddr  string
	epoch     uint64
	createdAt time.Time
	didResume bool
}

// Hydra16AnycastPool returns Cloudflare Anycast IPs spread across >= 9 independent /16 subnets.
func Hydra16AnycastPool() []string {
	out := make([]string, len(defaultCloudflareAnycastFallbackIPs))
	copy(out, defaultCloudflareAnycastFallbackIPs)
	return out
}

// SealHydra16Cookie creates _px_c=<base64url(ChannelID|Nonce|AEAD(ChannelCookieKey,Nonce,Op|MaxBytes|UnixSec,AD=ChannelID))>.
func SealHydra16Cookie(keys PWP5HTTPCodecKeys, op byte, maxBytes uint32, now time.Time) (string, [12]byte, error) {
	var nonce [12]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return "", nonce, err
	}
	if now.IsZero() {
		now = time.Now()
	}
	aead, err := chacha20poly1305.New(keys.ChannelCookieKey[:])
	if err != nil {
		return "", nonce, err
	}
	var plain [9]byte
	plain[0] = op
	binary.BigEndian.PutUint32(plain[1:5], maxBytes)
	binary.BigEndian.PutUint32(plain[5:9], uint32(now.Unix()))
	ct := aead.Seal(nil, nonce[:], plain[:], keys.ChannelID[:])
	wire := make([]byte, 16+12+len(ct))
	copy(wire[0:16], keys.ChannelID[:])
	copy(wire[16:28], nonce[:])
	copy(wire[28:], ct)
	return base64.RawURLEncoding.EncodeToString(wire), nonce, nil
}

// Hydra16ClientConfig configures a Hydra-16 sub-12KB / HTTP2 adaptive carrier.
type Hydra16ClientConfig struct {
	Address          string
	SNI              string
	HostHeader       string
	BaseURL          string
	SyncPath         string
	StreamPath       string
	AnycastIPs       []string
	UUID             string
	HWID             string
	EdgeSecret       string
	ServerStaticPub  [32]byte
	UTLSProfile      string
	DPIProfile       DPIProfile
	EnableSplit      bool
	ForceTLS12       bool
	Pins             []string
	RequirePin       bool
	RootCAs          *x509.CertPool
	InsecureTestOnly bool
	Workers          int
	SyncMaxWireBytes int
	CanaryInterval   time.Duration
	CanaryProbeFunc     func(ctx context.Context) error
	DialControl         func(network, address string, c syscall.RawConn) error
	DialControlProvider func() func(network, address string, c syscall.RawConn) error
	DisablePreDial      bool
}

// Hydra16Stats captures live transport counters for Gate 2 & X-Ray HUD telemetry.
type Hydra16Stats struct {
	Requests         int64  `json:"requests"`
	TXFrames         int64  `json:"tx_frames"`
	RXFrames         int64  `json:"rx_frames"`
	TLSHandshakes    int64  `json:"tls_handshakes"`
	TLSResumptions   int64  `json:"tls_resumptions"`
	PreDialHits      int64  `json:"pre_dial_hits"`
	ConsecutiveErrs  int64  `json:"consecutive_errs"`
	UnclampedH2Mode  bool   `json:"unclamped_h2_mode"`
	ActiveAnycastIP  string `json:"active_anycast_ip"`
	LastCanaryOKUnix int64  `json:"last_canary_ok_unix"`
}

// Hydra16HandshakeResult contains the established carrier plus PWP-5 directional ciphers and session ticket metadata.
type Hydra16HandshakeResult struct {
	Carrier       *Hydra16ClientCarrier
	SessionID     uint64
	KeyType       string
	Status        byte
	ResumeTicket  [PWP5ResumeTicketWireLen]byte
	PaddingScheme string
	RXCipher      *PWP5SessionCipher
	TXCipher      *PWP5SessionCipher
	HTTPKeys      PWP5HTTPCodecKeys
}

// Hydra16ClientCarrier implements PWP5Carrier over Orange-Cloud HTTPS sub-12KB piggyback chunks and optional H2 upgrade.
type Hydra16ClientCarrier struct {
	cfg        Hydra16ClientConfig
	scheme     string
	baseHost   string
	baseURL    string
	syncPath   string
	streamPath string
	dialAddrs  []string
	dialSlot   atomic.Uint64
	pinDigest  string

	keys       PWP5HTTPCodecKeys
	workers    int
	syncBudget int

	h1Client          *http.Client
	h1UnclampedClient *http.Client
	h2Client          *http.Client
	h2ALPNUnsupported atomic.Bool
	unclampedMode     atomic.Bool

	rxCh             chan []byte
	txMu             sync.Mutex
	txQueue          [][]byte
	txQueueBytes     int
	txWake           chan struct{}
	txDrained        chan struct{}
	txSeq            atomic.Uint64
	hotDownlinkUntil atomic.Int64

	requestsSent     atomic.Int64
	txFramesSent     atomic.Int64
	rxFramesRecv     atomic.Int64
	tlsHandshakes    atomic.Int64
	tlsResumptions   atomic.Int64
	preDialHits      atomic.Int64
	consecutiveErrs  atomic.Int64
	lastCanaryOK     atomic.Int64
	activeAddr       atomic.Value
	resumptionBroken    atomic.Bool
	consecutiveNoResume atomic.Int32
	lastActivityNano    atomic.Int64

	preDialCh       chan hydra16PreDialConn
	preDialWant     chan struct{}
	preDialEpoch    atomic.Uint64
	preDialInflight atomic.Int32

	ctx       context.Context
	cancel    context.CancelFunc
	wg        sync.WaitGroup
	closeOnce sync.Once
}

func normalizeHydra16Config(cfg Hydra16ClientConfig) (Hydra16ClientConfig, string, string, string, []string, string) {
	if cfg.Workers <= 0 {
		cfg.Workers = Hydra16DefaultWorkers
	}
	if cfg.Workers > Hydra16MaxWorkers {
		cfg.Workers = Hydra16MaxWorkers
	}
	if cfg.SyncMaxWireBytes <= 0 {
		cfg.SyncMaxWireBytes = Hydra16DefaultSyncWireBytes
	}
	if cfg.SyncMaxWireBytes > Hydra16MaxSyncWireBytes {
		cfg.SyncMaxWireBytes = Hydra16MaxSyncWireBytes
	}
	if strings.TrimSpace(cfg.SyncPath) == "" {
		cfg.SyncPath = Hydra16DefaultPath
	}
	if !strings.HasPrefix(cfg.SyncPath, "/") {
		cfg.SyncPath = "/" + cfg.SyncPath
	}
	if strings.TrimSpace(cfg.StreamPath) == "" {
		cfg.StreamPath = Hydra16StreamPath
	}
	if !strings.HasPrefix(cfg.StreamPath, "/") {
		cfg.StreamPath = "/" + cfg.StreamPath
	}
	if strings.TrimSpace(cfg.UTLSProfile) == "" {
		cfg.UTLSProfile = "chrome"
	}
	if cfg.CanaryInterval <= 0 {
		cfg.CanaryInterval = Hydra16DefaultCanaryInterval
	}

	scheme := "https"
	baseHost := strings.TrimSpace(cfg.SNI)
	if baseHost == "" {
		baseHost = strings.TrimSpace(cfg.HostHeader)
	}
	if baseHost == "" {
		baseHost = "ws.pixelstore.space"
	}

	baseURL := strings.TrimSpace(cfg.BaseURL)
	if baseURL != "" {
		if u, err := url.Parse(baseURL); err == nil {
			if u.Scheme != "" {
				scheme = strings.ToLower(u.Scheme)
			}
			if u.Host != "" {
				baseHost = u.Host
			}
			if cfg.SNI == "" && u.Hostname() != "" {
				cfg.SNI = u.Hostname()
			}
		}
		baseURL = strings.TrimRight(baseURL, "/")
	} else {
		baseURL = scheme + "://" + baseHost
	}
	if cfg.HostHeader == "" {
		cfg.HostHeader = baseHost
	}
	if cfg.SNI == "" {
		cfg.SNI = hostOnlyWithoutPort(baseHost)
	}

	var dialAddrs []string
	seen := make(map[string]struct{})
	addDial := func(raw string) {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			return
		}
		if _, _, err := net.SplitHostPort(raw); err != nil {
			port := "443"
			if _, p, herr := net.SplitHostPort(baseHost); herr == nil && p != "" {
				port = p
			} else if scheme == "http" {
				port = "80"
			}
			raw = net.JoinHostPort(strings.Trim(raw, "[]"), port)
		}
		if _, ok := seen[raw]; !ok {
			seen[raw] = struct{}{}
			dialAddrs = append(dialAddrs, raw)
		}
	}
	if cfg.Address != "" {
		addDial(cfg.Address)
	}
	for _, ip := range cfg.AnycastIPs {
		addDial(ip)
	}
	if len(dialAddrs) == 0 && strings.TrimSpace(cfg.BaseURL) != "" {
		if u, err := url.Parse(baseURL); err == nil && u.Host != "" {
			addDial(u.Host)
		}
	}
	if len(dialAddrs) == 0 {
		for _, ip := range Hydra16AnycastPool() {
			addDial(ip)
		}
	}

	h := sha256.New()
	for _, p := range cfg.Pins {
		_, _ = h.Write([]byte(normalizeHexPin(p)))
		_, _ = h.Write([]byte{0})
	}
	if cfg.InsecureTestOnly {
		_, _ = h.Write([]byte{1})
	}
	pinDigest := hex.EncodeToString(h.Sum(nil)[:8])
	return cfg, scheme, baseHost, baseURL, dialAddrs, pinDigest
}

func hostOnlyWithoutPort(hostport string) string {
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		return h
	}
	return strings.Trim(hostport, "[]")
}

func newHydra16CarrierBase(cfg Hydra16ClientConfig, keys PWP5HTTPCodecKeys) *Hydra16ClientCarrier {
	ncfg, scheme, baseHost, baseURL, dialAddrs, pinDigest := normalizeHydra16Config(cfg)
	ctx, cancel := context.WithCancel(context.Background())
	wakeBuf := ncfg.Workers * 2
	if wakeBuf < 8 {
		wakeBuf = 8
	}
	c := &Hydra16ClientCarrier{
		cfg:         ncfg,
		scheme:      scheme,
		baseHost:    baseHost,
		baseURL:     baseURL,
		syncPath:    ncfg.SyncPath,
		streamPath:  ncfg.StreamPath,
		dialAddrs:   dialAddrs,
		pinDigest:   pinDigest,
		keys:        keys,
		workers:     ncfg.Workers,
		syncBudget:  ncfg.SyncMaxWireBytes,
		rxCh:        make(chan []byte, 512),
		txWake:      make(chan struct{}, wakeBuf),
		txDrained:   make(chan struct{}, 1),
		preDialCh:   make(chan hydra16PreDialConn, Hydra16PreDialPoolMax),
		preDialWant: make(chan struct{}, 1),
		ctx:         ctx,
		cancel:      cancel,
	}
	c.lastActivityNano.Store(time.Now().UnixNano())
	if len(dialAddrs) > 0 {
		c.activeAddr.Store(dialAddrs[0])
	}
	c.h1Client = c.buildHTTP1Client(true, true)
	c.h1UnclampedClient = c.buildHTTP1Client(false, false)
	c.h2Client = c.buildHTTP2Client()
	return c
}

func (c *Hydra16ClientCarrier) currentDialControl() func(network, address string, rawConn syscall.RawConn) error {
	if c == nil {
		return nil
	}
	if c.cfg.DialControlProvider != nil {
		if fn := c.cfg.DialControlProvider(); fn != nil {
			return fn
		}
	}
	return c.cfg.DialControl
}

func (c *Hydra16ClientCarrier) pickDialAddr() string {
	if len(c.dialAddrs) == 0 {
		return net.JoinHostPort(hostOnlyWithoutPort(c.baseHost), "443")
	}
	idx := int(c.dialSlot.Load()) % len(c.dialAddrs)
	addr := c.dialAddrs[idx]
	c.activeAddr.Store(addr)
	return addr
}

func (c *Hydra16ClientCarrier) advanceDialAddr() string {
	if len(c.dialAddrs) == 0 {
		return c.pickDialAddr()
	}
	idx := int(c.dialSlot.Add(1)) % len(c.dialAddrs)
	addr := c.dialAddrs[idx]
	c.activeAddr.Store(addr)
	if len(c.dialAddrs) > 1 {
		c.FlushPreDialPool()
	}
	return addr
}

func rankHydra16AnycastIPs(ctx context.Context, addrs []string, dialCtrl func(network, address string, c syscall.RawConn) error) []string {
	if len(addrs) < 3 {
		return addrs
	}
	probeCount := len(addrs)
	if probeCount > 8 {
		probeCount = 8
	}
	candidates := addrs[:probeCount]
	tail := addrs[probeCount:]

	probeCtx, cancel := context.WithTimeout(ctx, 350*time.Millisecond)
	defer cancel()

	type probeRes struct {
		idx  int
		addr string
		rtt  time.Duration
	}
	resCh := make(chan probeRes, probeCount)
	var wg sync.WaitGroup
	for i, addr := range candidates {
		wg.Add(1)
		go func(idx int, target string) {
			defer wg.Done()
			d := &net.Dialer{
				Timeout: 350 * time.Millisecond,
				Control: dialCtrl,
			}
			t0 := time.Now()
			conn, err := d.DialContext(probeCtx, "tcp", target)
			if err != nil {
				return
			}
			rtt := time.Since(t0)
			_ = conn.Close()
			select {
			case resCh <- probeRes{idx: idx, addr: target, rtt: rtt}:
			default:
			}
		}(i, addr)
	}
	go func() {
		wg.Wait()
		close(resCh)
	}()

	var winners []probeRes
	var graceTimer *time.Timer
	var graceCh <-chan time.Time
collectLoop:
	for {
		select {
		case r, ok := <-resCh:
			if !ok {
				break collectLoop
			}
			winners = append(winners, r)
			if len(winners) >= 2 && graceTimer == nil {
				graceTimer = time.NewTimer(40 * time.Millisecond)
				graceCh = graceTimer.C
			}
		case <-graceCh:
			cancel()
			break collectLoop
		case <-probeCtx.Done():
			break collectLoop
		}
	}
	if graceTimer != nil {
		graceTimer.Stop()
	}
	cancel()
	wg.Wait()

	if len(winners) == 0 {
		return addrs
	}
	sort.SliceStable(winners, func(i, j int) bool {
		if winners[i].rtt == winners[j].rtt {
			return winners[i].idx < winners[j].idx
		}
		return winners[i].rtt < winners[j].rtt
	})

	out := make([]string, 0, len(addrs))
	seen := make(map[string]struct{}, len(addrs))
	for _, w := range winners {
		if _, dup := seen[w.addr]; !dup {
			seen[w.addr] = struct{}{}
			out = append(out, w.addr)
		}
	}
	for _, a := range candidates {
		if _, ok := seen[a]; !ok {
			seen[a] = struct{}{}
			out = append(out, a)
		}
	}
	for _, a := range tail {
		if _, ok := seen[a]; !ok {
			seen[a] = struct{}{}
			out = append(out, a)
		}
	}
	return out
}

func (c *Hydra16ClientCarrier) signalPreDial() {
	if c == nil || c.preDialWant == nil {
		return
	}
	select {
	case c.preDialWant <- struct{}{}:
	default:
	}
}

func (c *Hydra16ClientCarrier) hasPendingTX() bool {
	c.txMu.Lock()
	n := len(c.txQueue)
	c.txMu.Unlock()
	return n > 0
}

func (c *Hydra16ClientCarrier) popPreDialConn(wantAddr string) (net.Conn, bool) {
	if c.preDialCh == nil || c.ctx.Err() != nil {
		return nil, false
	}
	curEpoch := c.preDialEpoch.Load()
	for {
		select {
		case item := <-c.preDialCh:
			if item.conn == nil {
				continue
			}
			if item.epoch != curEpoch || item.dialAddr != wantAddr || time.Since(item.createdAt) > Hydra16PreDialMaxAge {
				_ = item.conn.Close()
				continue
			}
			return item.conn, true
		default:
			return nil, false
		}
	}
}

func (c *Hydra16ClientCarrier) drainPreDialPool() {
	if c.preDialCh == nil {
		return
	}
	for {
		select {
		case item := <-c.preDialCh:
			if item.conn != nil {
				_ = item.conn.Close()
			}
		default:
			return
		}
	}
}

// FlushPreDialPool invalidates and closes all pre-warmed sockets and wakes the pool refiller.
func (c *Hydra16ClientCarrier) FlushPreDialPool() {
	if c == nil {
		return
	}
	c.preDialEpoch.Add(1)
	c.drainPreDialPool()
	c.signalPreDial()
}

func (c *Hydra16ClientCarrier) evictStalePreDialConns() {
	if c.preDialCh == nil {
		return
	}
	curEpoch := c.preDialEpoch.Load()
	n := len(c.preDialCh)
	for i := 0; i < n; i++ {
		select {
		case item := <-c.preDialCh:
			if item.conn == nil {
				continue
			}
			if item.epoch != curEpoch || time.Since(item.createdAt) > Hydra16PreDialMaxAge {
				_ = item.conn.Close()
				continue
			}
			select {
			case c.preDialCh <- item:
			default:
				_ = item.conn.Close()
			}
		default:
			return
		}
	}
}

func (c *Hydra16ClientCarrier) desiredPreDialCount() int {
	if c.ctx.Err() != nil || c.unclampedMode.Load() || c.scheme != "https" || c.cfg.DisablePreDial {
		return 0
	}
	if time.Now().UnixNano() < c.hotDownlinkUntil.Load() || c.hasPendingTX() {
		target := c.workers + 2
		if target > Hydra16PreDialPoolMax {
			target = Hydra16PreDialPoolMax
		}
		if target < 1 {
			target = 1
		}
		return target
	}
	if time.Since(time.Unix(0, c.lastActivityNano.Load())) < Hydra16WarmPollWindow {
		target := c.workers
		if target > Hydra16PreDialWarmTarget {
			target = Hydra16PreDialWarmTarget
		}
		if target < Hydra16PreDialIdleTarget {
			target = Hydra16PreDialIdleTarget
		}
		return target
	}
	return Hydra16PreDialIdleTarget
}

func (c *Hydra16ClientCarrier) preDialLoop() {
	defer c.wg.Done()
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()

	refill := func() {
		want := c.desiredPreDialCount()
		if want <= 0 {
			return
		}
		have := len(c.preDialCh) + int(c.preDialInflight.Load())
		for have < want {
			if c.ctx.Err() != nil {
				return
			}
			epoch := c.preDialEpoch.Load()
			c.preDialInflight.Add(1)
			c.wg.Add(1)
			go func(ep uint64) {
				defer c.wg.Done()
				defer c.preDialInflight.Add(-1)
				if c.ctx.Err() != nil || c.preDialEpoch.Load() != ep {
					return
				}
				dCtx, cancel := context.WithTimeout(c.ctx, 3*time.Second)
				conn, _, didResume, dialAddr, err := c.dialUTLSForHTTPWithMeta(dCtx, true)
				cancel()
				if err != nil || conn == nil {
					if conn != nil {
						_ = conn.Close()
					}
					return
				}
				if c.ctx.Err() != nil || c.preDialEpoch.Load() != ep || c.unclampedMode.Load() {
					_ = conn.Close()
					return
				}
				item := hydra16PreDialConn{
					conn:      conn,
					dialAddr:  dialAddr,
					epoch:     ep,
					createdAt: time.Now(),
					didResume: didResume,
				}
				select {
				case c.preDialCh <- item:
				default:
					_ = conn.Close()
				}
			}(epoch)
			have++
		}
	}

	refill()
	for {
		select {
		case <-c.ctx.Done():
			return
		case <-c.preDialWant:
			refill()
		case <-ticker.C:
			c.evictStalePreDialConns()
			refill()
		}
	}
}

func (c *Hydra16ClientCarrier) dialUTLSForHTTP(ctx context.Context, forceHTTP1 bool) (net.Conn, string, error) {
	conn, alpn, _, _, err := c.dialUTLSForHTTPWithMeta(ctx, forceHTTP1)
	return conn, alpn, err
}

func (c *Hydra16ClientCarrier) dialUTLSForHTTPWithMeta(ctx context.Context, forceHTTP1 bool) (net.Conn, string, bool, string, error) {
	dialAddr := c.pickDialAddr()
	alpnTag := "h2"
	if forceHTTP1 {
		alpnTag = "h1"
	}
	cacheKey := fmt.Sprintf("hydra16:%s:%s|%s|%s", alpnTag, dialAddr, strings.ToLower(c.cfg.SNI), c.pinDigest)
	sessCache := GetOrCreateUTLSSessionCache(cacheKey)

	res, err := DialUTLS(ctx, UTLSDialOptions{
		Address:          dialAddr,
		SNI:              c.cfg.SNI,
		Profile:          c.cfg.UTLSProfile,
		DPIProfile:       c.cfg.DPIProfile,
		EnableSplit:      c.cfg.EnableSplit,
		Pins:             c.cfg.Pins,
		RequirePin:       c.cfg.RequirePin,
		RootCAs:          c.cfg.RootCAs,
		ForceHTTP1ALPN:   forceHTTP1,
		ForceTLS12:       c.cfg.ForceTLS12,
		PreservePQ:       false, // Cloudflare edge: keep PQ stripped by default so initial ClientHello fits <1500B
		SessionCache:     sessCache,
		InsecureTestOnly: c.cfg.InsecureTestOnly,
		ConnectTimeout:   3 * time.Second,
		DialControl:      c.currentDialControl(),
	})
	if err != nil {
		return nil, "", false, dialAddr, err
	}
	hs := c.tlsHandshakes.Add(1)
	if res.DidResume {
		c.tlsResumptions.Add(1)
		c.consecutiveNoResume.Store(0)
		c.resumptionBroken.Store(false)
	} else if !c.cfg.InsecureTestOnly && hs >= 2 {
		if c.consecutiveNoResume.Add(1) >= 3 {
			c.resumptionBroken.Store(true)
		}
	}
	alpn := extractUTLSNegotiatedALPN(res.Conn)
	return res.Conn, alpn, res.DidResume, dialAddr, nil
}

type utlsALPNConn interface {
	ConnectionState() tls.ConnectionState
}

func extractUTLSNegotiatedALPN(conn net.Conn) string {
	type uconnIface interface {
		NegotiatedALPN() string
	}
	if getter, ok := conn.(uconnIface); ok {
		return getter.NegotiatedALPN()
	}
	// Standard check against *utls.UConn via type switch imported in utls_dialer.go.
	return utlsConnALPN(conn)
}

func (c *Hydra16ClientCarrier) buildHTTP1Client(forceHTTP1ALPN bool, disableKeepAlives bool) *http.Client {
	maxIdle := 4
	maxIdlePerHost := 4
	maxConnsPerHost := 4
	idleTimeout := 90 * time.Second
	respHdrTimeout := 12 * time.Second
	clientTimeout := 20 * time.Second
	if disableKeepAlives {
		maxIdle = -1
		maxIdlePerHost = -1
		maxConnsPerHost = 24
		idleTimeout = 0
		respHdrTimeout = 3500 * time.Millisecond
		clientTimeout = 6500 * time.Millisecond
	}
	tr := &http.Transport{
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			dialer := &net.Dialer{
				Timeout:   4 * time.Second,
				KeepAlive: 20 * time.Second,
				Control:   c.currentDialControl(),
			}
			return dialer.DialContext(ctx, network, c.pickDialAddr())
		},
		DialTLSContext: func(ctx context.Context, _ string, _ string) (net.Conn, error) {
			if disableKeepAlives && ctx.Value(hydra16BypassPreDialCtxKey) != true {
				if conn, ok := c.popPreDialConn(c.pickDialAddr()); ok {
					c.preDialHits.Add(1)
					if flag, hasFlag := ctx.Value(hydra16PreDialUsedCtxKey).(*atomic.Bool); hasFlag && flag != nil {
						flag.Store(true)
					}
					c.signalPreDial()
					return conn, nil
				}
			}
			conn, _, err := c.dialUTLSForHTTP(ctx, forceHTTP1ALPN)
			return conn, err
		},
		ForceAttemptHTTP2:     false,
		TLSNextProto:          make(map[string]func(authority string, conn *tls.Conn) http.RoundTripper),
		MaxIdleConns:          maxIdle,
		MaxIdleConnsPerHost:   maxIdlePerHost,
		MaxConnsPerHost:       maxConnsPerHost,
		DisableKeepAlives:     disableKeepAlives,
		IdleConnTimeout:       idleTimeout,
		ResponseHeaderTimeout: respHdrTimeout,
	}
	return &http.Client{
		Transport: tr,
		Timeout:   clientTimeout,
	}
}

func (c *Hydra16ClientCarrier) buildHTTP2Client() *http.Client {
	h2Tr := &http2.Transport{
		DialTLSContext: func(ctx context.Context, _ string, _ string, _ *tls.Config) (net.Conn, error) {
			conn, alpn, err := c.dialUTLSForHTTP(ctx, false)
			if err != nil {
				return nil, err
			}
			if alpn != "h2" {
				_ = conn.Close()
				c.h2ALPNUnsupported.Store(true)
				return nil, errors.New("hydra16: server did not negotiate h2 ALPN")
			}
			return conn, nil
		},
		ReadIdleTimeout: 30 * time.Second,
		PingTimeout:     10 * time.Second,
	}
	return &http.Client{
		Transport: h2Tr,
		Timeout:   20 * time.Second,
	}
}

func (c *Hydra16ClientCarrier) startLoops() {
	if c.scheme == "https" && !c.cfg.DisablePreDial {
		c.wg.Add(1)
		go c.preDialLoop()
	}
	for i := 0; i < c.workers; i++ {
		c.wg.Add(1)
		go c.workerLoop(i)
	}
	if c.cfg.CanaryProbeFunc != nil {
		c.wg.Add(1)
		go c.canaryLoop()
	}
}

// DialHydra16 performs a 1-RTT PWP-5 SessionInit over HTTPS POST /api/v5/c/handshake
// and returns a live Hydra16ClientCarrier plus derived PWP-5 session ciphers.
func DialHydra16(ctx context.Context, cfg Hydra16ClientConfig) (*Hydra16HandshakeResult, error) {
	return dialHydra16Internal(ctx, cfg, false, 0, 0, 0, nil)
}

// DialHydra16Resume attaches a new Hydra-16 channel to an existing/orphaned PWP5Session via /api/v5/c/handshake.
func DialHydra16Resume(
	ctx context.Context,
	cfg Hydra16ClientConfig,
	sessionID uint64,
	peerAckBase, peerSackMask uint64,
	resumeTicket []byte,
) (*Hydra16HandshakeResult, error) {
	if len(resumeTicket) != PWP5ResumeTicketWireLen {
		return nil, ErrPWP5InvalidTicket
	}
	return dialHydra16Internal(ctx, cfg, true, sessionID, peerAckBase, peerSackMask, resumeTicket)
}

func dialHydra16Internal(
	ctx context.Context,
	cfg Hydra16ClientConfig,
	isResume bool,
	sessionID uint64,
	peerAckBase, peerSackMask uint64,
	resumeTicket []byte,
) (*Hydra16HandshakeResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	initWire, ephPriv, initKey, err := SealPWP5SessionInit(
		cfg.ServerStaticPub,
		cfg.EdgeSecret,
		cfg.UUID,
		cfg.HWID,
		0,
		time.Now(),
	)
	if err != nil {
		return nil, err
	}

	reqBody := initWire
	if isResume {
		const prefix = 8 + 8 + 8 + PWP5ResumeTicketWireLen
		reqBody = make([]byte, prefix+len(initWire))
		binary.BigEndian.PutUint64(reqBody[0:8], sessionID)
		binary.BigEndian.PutUint64(reqBody[8:16], peerAckBase)
		binary.BigEndian.PutUint64(reqBody[16:24], peerSackMask)
		copy(reqBody[24:24+PWP5ResumeTicketWireLen], resumeTicket)
		copy(reqBody[prefix:], initWire)
	}

	var zeroKeys PWP5HTTPCodecKeys
	tmpCarrier := newHydra16CarrierBase(cfg, zeroKeys)
	if len(tmpCarrier.dialAddrs) >= 3 && !hasAnyLoopback(tmpCarrier.dialAddrs) && os.Getenv("PIXEL_TEST_LOCAL_SANDBOX") != "1" {
		ranked := rankHydra16AnycastIPs(ctx, tmpCarrier.dialAddrs, tmpCarrier.currentDialControl())
		if len(ranked) > 0 {
			tmpCarrier.dialAddrs = ranked
			tmpCarrier.activeAddr.Store(ranked[0])
		}
	}

	maxAttempts := len(tmpCarrier.dialAddrs)
	if maxAttempts < 1 {
		maxAttempts = 1
	} else if maxAttempts > 5 {
		maxAttempts = 5
	}
	perAttemptTimeout := 3500 * time.Millisecond
	if maxAttempts == 1 {
		perAttemptTimeout = 10 * time.Second
	}

	var respWire []byte
	var lastErr error
	for attempt := 0; attempt < maxAttempts; attempt++ {
		if ctx.Err() != nil {
			lastErr = ctx.Err()
			break
		}
		if attempt > 0 {
			tmpCarrier.advanceDialAddr()
		}

		hsCtx, hsCancel := context.WithTimeout(ctx, perAttemptTimeout)
		req, reqErr := http.NewRequestWithContext(hsCtx, http.MethodPost, tmpCarrier.baseURL+Hydra16HandshakePath, bytes.NewReader(reqBody))
		if reqErr != nil {
			hsCancel()
			tmpCarrier.closeTransportsOnly()
			return nil, reqErr
		}
		tmpCarrier.decorateRequest(req, "")
		req.Close = true
		if isResume {
			req.Header.Set("X-Pixel-Resume", "1")
		}

		resp, doErr := tmpCarrier.h1Client.Do(req)
		if doErr != nil {
			hsCancel()
			lastErr = doErr
			continue
		}
		bodyBytes, rErr := io.ReadAll(io.LimitReader(resp.Body, 16385))
		_ = resp.Body.Close()
		hsCancel()
		if rErr != nil {
			lastErr = rErr
			continue
		}
		if resp.StatusCode >= 500 {
			lastErr = fmt.Errorf("hydra16 handshake http %d", resp.StatusCode)
			continue
		}
		ct := strings.ToLower(resp.Header.Get("Content-Type"))
		if strings.Contains(ct, "text/html") {
			tmpCarrier.closeTransportsOnly()
			return nil, errors.New("hydra16 handshake rejected as decoy html")
		}
		if resp.StatusCode != http.StatusOK || len(bodyBytes) < 60 {
			tmpCarrier.closeTransportsOnly()
			return nil, fmt.Errorf("hydra16 handshake rejected (http %d, len=%d)", resp.StatusCode, len(bodyBytes))
		}
		respWire = bodyBytes
		lastErr = nil
		break
	}
	if len(respWire) == 0 {
		tmpCarrier.closeTransportsOnly()
		if lastErr == nil {
			lastErr = errors.New("no handshake attempts succeeded")
		}
		return nil, fmt.Errorf("hydra16 handshake: %w", lastErr)
	}

	respFields, ikm, salt, err := OpenPWP5SessionResp(ephPriv, initKey, cfg.EdgeSecret, respWire)
	if err != nil {
		tmpCarrier.closeTransportsOnly()
		return nil, fmt.Errorf("hydra16 decrypt SessionResp: %w", err)
	}
	if respFields.Status != PWP5StatusOK {
		tmpCarrier.closeTransportsOnly()
		return &Hydra16HandshakeResult{
			SessionID:     respFields.SessionID,
			KeyType:       respFields.KeyType,
			Status:        respFields.Status,
			ResumeTicket:  respFields.ResumeTicket,
			PaddingScheme: respFields.PaddingScheme,
		}, fmt.Errorf("hydra16 auth status=%d", respFields.Status)
	}

	rxCipher, txCipher, err := DerivePWP5DirectionalCiphers(ikm, salt, false)
	if err != nil {
		tmpCarrier.closeTransportsOnly()
		return nil, err
	}
	httpKeys, err := DerivePWP5HTTPKeys(ikm, salt)
	if err != nil {
		tmpCarrier.closeTransportsOnly()
		return nil, err
	}

	tmpCarrier.keys = httpKeys
	tmpCarrier.startLoops()
	return &Hydra16HandshakeResult{
		Carrier:       tmpCarrier,
		SessionID:     respFields.SessionID,
		KeyType:       respFields.KeyType,
		Status:        respFields.Status,
		ResumeTicket:  respFields.ResumeTicket,
		PaddingScheme: respFields.PaddingScheme,
		RXCipher:      rxCipher,
		TXCipher:      txCipher,
		HTTPKeys:      httpKeys,
	}, nil
}

func (c *Hydra16ClientCarrier) decorateRequest(req *http.Request, cookieVal string) {
	if c.cfg.HostHeader != "" {
		req.Host = c.cfg.HostHeader
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/134.0.0.0 Safari/537.36")
	req.Header.Set("Accept", "*/*")
	req.Header.Set("Cache-Control", "no-store")
	req.Header.Set("Content-Type", "application/octet-stream")
	if cookieVal != "" {
		req.AddCookie(&http.Cookie{Name: Hydra16CookieName, Value: cookieVal})
	}
}

func (c *Hydra16ClientCarrier) Name() string           { return "hydra-16" }
func (c *Hydra16ClientCarrier) IsReliableStream() bool { return false }

func (c *Hydra16ClientCarrier) wakeWorkers(n int) {
	if n < 1 {
		n = 1
	}
	for i := 0; i < n; i++ {
		select {
		case c.txWake <- struct{}{}:
		default:
			return
		}
	}
}

func (c *Hydra16ClientCarrier) extendHotDownlink(d time.Duration) {
	until := time.Now().Add(d).UnixNano()
	for {
		cur := c.hotDownlinkUntil.Load()
		if cur >= until {
			return
		}
		if c.hotDownlinkUntil.CompareAndSwap(cur, until) {
			return
		}
	}
}

// SetUnclampedStreamMode switches live traffic between sub-11.5KB H1 sync (<14.5KB/req) and unclamped /api/v5/c/stream (H2 ALPN).
func (c *Hydra16ClientCarrier) SetUnclampedStreamMode(enabled bool) {
	c.unclampedMode.Store(enabled)
	signalPWP5NonBlocking(c.txWake)
}

func (c *Hydra16ClientCarrier) IsUnclampedStreamMode() bool {
	return c.unclampedMode.Load()
}

// ProbeAndMaybeUpgrade runs the 36KB canary hook; if clean, upgrades Hydra-16 to unclamped H2 stream mode.
func (c *Hydra16ClientCarrier) ProbeAndMaybeUpgrade(ctx context.Context) error {
	if c.cfg.CanaryProbeFunc == nil {
		return nil
	}
	err := c.cfg.CanaryProbeFunc(ctx)
	if err == nil {
		c.lastCanaryOK.Store(time.Now().Unix())
		c.SetUnclampedStreamMode(true)
		return nil
	}
	c.SetUnclampedStreamMode(false)
	return err
}

func (c *Hydra16ClientCarrier) canaryLoop() {
	defer c.wg.Done()
	initialWait := minDurationHydra(30*time.Second, c.cfg.CanaryInterval)
	timer := time.NewTimer(initialWait)
	defer timer.Stop()
	for {
		select {
		case <-c.ctx.Done():
			return
		case <-timer.C:
			pCtx, cancel := context.WithTimeout(c.ctx, 8*time.Second)
			_ = c.ProbeAndMaybeUpgrade(pCtx)
			cancel()
			timer.Reset(c.cfg.CanaryInterval)
		}
	}
}

func (c *Hydra16ClientCarrier) Stats() Hydra16Stats {
	active, _ := c.activeAddr.Load().(string)
	return Hydra16Stats{
		Requests:         c.requestsSent.Load(),
		TXFrames:         c.txFramesSent.Load(),
		RXFrames:         c.rxFramesRecv.Load(),
		TLSHandshakes:    c.tlsHandshakes.Load(),
		TLSResumptions:   c.tlsResumptions.Load(),
		PreDialHits:      c.preDialHits.Load(),
		ConsecutiveErrs:  c.consecutiveErrs.Load(),
		UnclampedH2Mode:  c.unclampedMode.Load(),
		ActiveAnycastIP:  active,
		LastCanaryOKUnix: c.lastCanaryOK.Load(),
	}
}

func (c *Hydra16ClientCarrier) SendFrameRecord(ctx context.Context, plainFrame []byte) error {
	cp := make([]byte, len(plainFrame))
	copy(cp, plainFrame)
	c.lastActivityNano.Store(time.Now().UnixNano())
	c.signalPreDial()
	for {
		maxQ := Hydra16ClientMaxTxQueueBytes
		if c.unclampedMode.Load() {
			maxQ = Hydra16ClientMaxUnclampedTxBytes
		}
		c.txMu.Lock()
		if c.ctx.Err() != nil {
			c.txMu.Unlock()
			return io.ErrClosedPipe
		}
		if c.txQueueBytes+len(cp) <= maxQ || len(c.txQueue) == 0 {
			c.txQueue = append(c.txQueue, cp)
			c.txQueueBytes += len(cp)
			c.txMu.Unlock()
			c.wakeWorkers(1)
			return nil
		}
		c.txMu.Unlock()

		timer := time.NewTimer(15 * time.Millisecond)
		select {
		case <-c.ctx.Done():
			timer.Stop()
			return io.ErrClosedPipe
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-c.txDrained:
			timer.Stop()
		case <-timer.C:
		}
	}
}

func (c *Hydra16ClientCarrier) RecvFrameRecord(ctx context.Context) ([]byte, error) {
	select {
	case b := <-c.rxCh:
		return b, nil
	case <-c.ctx.Done():
		return nil, io.EOF
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (c *Hydra16ClientCarrier) popTX(budget int) ([][]byte, bool) {
	c.txMu.Lock()
	if len(c.txQueue) == 0 {
		c.txMu.Unlock()
		return nil, false
	}
	var taken [][]byte
	acc := 0
	cut := 0
	for cut < len(c.txQueue) {
		est := 10 + len(c.txQueue[cut]) + chacha20poly1305.Overhead
		if budget > 0 && len(taken) > 0 && acc+est > budget {
			break
		}
		taken = append(taken, c.txQueue[cut])
		c.txQueueBytes -= len(c.txQueue[cut])
		acc += est
		cut++
	}
	hasMore := cut < len(c.txQueue)
	if !hasMore {
		c.txQueue = nil
		c.txQueueBytes = 0
	} else {
		rem := make([][]byte, len(c.txQueue)-cut)
		copy(rem, c.txQueue[cut:])
		c.txQueue = rem
	}
	c.txMu.Unlock()
	signalPWP5NonBlocking(c.txDrained)
	return taken, hasMore
}

func (c *Hydra16ClientCarrier) prependTX(frames [][]byte) {
	if len(frames) == 0 {
		return
	}
	c.txMu.Lock()
	added := 0
	for _, f := range frames {
		added += len(f)
	}
	c.txQueue = append(frames, c.txQueue...)
	c.txQueueBytes += added
	c.txMu.Unlock()
	c.wakeWorkers(1)
}

func (c *Hydra16ClientCarrier) pushRX(frame []byte) bool {
	cp := make([]byte, len(frame))
	copy(cp, frame)
	select {
	case c.rxCh <- cp:
		return true
	case <-c.ctx.Done():
		return false
	}
}

func (c *Hydra16ClientCarrier) workerLoop(workerID int) {
	defer c.wg.Done()
	backoff := 20 * time.Millisecond
	idleStreak := 0
	emptyStreak := 0

	for {
		if c.ctx.Err() != nil {
			return
		}
		unclamped := c.unclampedMode.Load()
		budget := c.syncBudget
		if unclamped {
			budget = 65536
		}

		frames, hasMore := c.popTX(budget)
		if len(frames) == 0 {
			if workerID > 0 {
				isHot := time.Now().UnixNano() < c.hotDownlinkUntil.Load()
				maxEmpty := 0
				if workerID == 1 {
					maxEmpty = 1
				}
				if !isHot || emptyStreak > maxEmpty {
					select {
					case <-c.ctx.Done():
						return
					case <-c.txWake:
						emptyStreak = 0
						continue
					}
				}
			} else if idleStreak > 2 {
				// Worker 0 handles background downlink polling: stay warm for 12s after activity,
				// then back off smoothly up to 250ms while idle, waking immediately on txWake.
				sinceAct := time.Since(time.Unix(0, c.lastActivityNano.Load()))
				var sleepDur time.Duration
				if sinceAct < Hydra16WarmPollWindow {
					sleepDur = minDurationHydra(35*time.Millisecond+time.Duration(idleStreak-2)*5*time.Millisecond, 65*time.Millisecond)
				} else {
					sleepDur = minDurationHydra(time.Duration(idleStreak-2)*25*time.Millisecond, 250*time.Millisecond)
				}
				timer := time.NewTimer(sleepDur)
				select {
				case <-c.ctx.Done():
					timer.Stop()
					return
				case <-c.txWake:
					timer.Stop()
					idleStreak = 0
					emptyStreak = 0
					continue
				case <-timer.C:
				}
			}
		} else {
			idleStreak = 0
			emptyStreak = 0
			if hasMore {
				c.wakeWorkers(c.workers)
			}
		}

		rxCount, retryFrames, err := c.exchangeOnce(frames, budget, unclamped)
		if err != nil {
			if c.ctx.Err() != nil {
				return
			}
			if len(retryFrames) > 0 && !errors.Is(err, io.EOF) {
				c.prependTX(retryFrames)
			}
			if errors.Is(err, io.EOF) {
				go func() {
					_ = c.Close()
				}()
				return
			}
			c.advanceDialAddr()
			errs := c.consecutiveErrs.Add(1)
			if unclamped && errs >= 2 {
				// TSPU may have re-clamped this network; drop immediately back to safe sub-16KB fresh-TCP mode.
				c.SetUnclampedStreamMode(false)
			}
			if errs >= 6 {
				// Trigger carrier shutdown so PWP5Session fails over cleanly without stream EOF.
				go func() {
					_ = c.Close()
				}()
				return
			}
			timer := time.NewTimer(backoff)
			select {
			case <-c.ctx.Done():
				timer.Stop()
				return
			case <-timer.C:
			}
			backoff = minDurationHydra(backoff*2, 300*time.Millisecond)
			continue
		}

		c.consecutiveErrs.Store(0)
		backoff = 20 * time.Millisecond

		if rxCount > 0 {
			idleStreak = 0
			emptyStreak = 0
			c.lastActivityNano.Store(time.Now().UnixNano())
			c.extendHotDownlink(2500 * time.Millisecond)
			c.signalPreDial()
			c.wakeWorkers(c.workers)
		} else if len(frames) > 0 {
			idleStreak = 0
			emptyStreak = 0
			c.lastActivityNano.Store(time.Now().UnixNano())
			c.extendHotDownlink(1200 * time.Millisecond)
			c.signalPreDial()
			if hasMore {
				c.wakeWorkers(c.workers)
			}
		} else {
			idleStreak++
			emptyStreak++
		}
	}
}

func (c *Hydra16ClientCarrier) exchangeOnce(frames [][]byte, budget int, unclamped bool) (int, [][]byte, error) {
	op := hydra16OpSync
	path := c.syncPath
	if !unclamped && c.resumptionBroken.Load() && budget > Hydra16ColdResumptionBudget {
		budget = Hydra16ColdResumptionBudget
	}
	maxRespBytes := uint32(budget)
	if unclamped {
		op = hydra16OpStream
		path = c.streamPath
		maxRespBytes = 0
	}

	cookieVal, nonce, err := SealHydra16Cookie(c.keys, op, maxRespBytes, time.Now())
	if err != nil {
		return 0, frames, err
	}

	var reqBody []byte
	if len(frames) > 0 {
		wireBody, count, sErr := SealPWP5HTTPBody(
			c.keys.C2SHeaderMaskKey,
			c.keys.C2SDataKey,
			nonce,
			&c.txSeq,
			frames,
			budget,
		)
		if sErr != nil {
			return 0, frames, sErr
		}
		if count < len(frames) {
			c.prependTX(frames[count:])
			frames = frames[:count]
		}
		reqBody = wireBody
		c.txFramesSent.Add(int64(count))
	}

	reqTimeout := 6500 * time.Millisecond
	if unclamped {
		reqTimeout = 18 * time.Second
	}
	reqCtx, cancel := context.WithTimeout(c.ctx, reqTimeout)
	defer cancel()
	var usedPreDial atomic.Bool
	reqCtx = context.WithValue(reqCtx, hydra16PreDialUsedCtxKey, &usedPreDial)

	var bodyReader io.Reader
	if len(reqBody) > 0 {
		bodyReader = bytes.NewReader(reqBody)
	}
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, c.baseURL+path, bodyReader)
	if err != nil {
		return 0, frames, err
	}
	c.decorateRequest(req, cookieVal)
	if !unclamped {
		// Enforce 1 fresh TCP 4-tuple per sub-12KB request so TSPU 16KB stream counters never accumulate.
		req.Close = true
	}

	client := c.h1Client
	if unclamped {
		if c.scheme == "https" && !c.h2ALPNUnsupported.Load() {
			client = c.h2Client
		} else {
			client = c.h1UnclampedClient
		}
	}

	resp, err := client.Do(req)
	if err != nil && !unclamped && usedPreDial.Load() && c.ctx.Err() == nil && reqCtx.Err() == nil {
		// Expired/closed idle pre-dialed TLS socket: retry once on a fresh dial without penalizing IP or err count.
		var retryBody io.Reader
		if len(reqBody) > 0 {
			retryBody = bytes.NewReader(reqBody)
		}
		retryCtx := context.WithValue(reqCtx, hydra16BypassPreDialCtxKey, true)
		if req2, rErr := http.NewRequestWithContext(retryCtx, http.MethodPost, c.baseURL+path, retryBody); rErr == nil {
			c.decorateRequest(req2, cookieVal)
			req2.Close = true
			resp, err = client.Do(req2)
		}
	}
	if err != nil && client == c.h2Client && c.h2ALPNUnsupported.Load() {
		// Origin negotiated http/1.1 instead of h2; retry cleanly over pooled H1 unclamped client.
		var retryBody io.Reader
		if len(reqBody) > 0 {
			retryBody = bytes.NewReader(reqBody)
		}
		req2, rErr := http.NewRequestWithContext(reqCtx, http.MethodPost, c.baseURL+path, retryBody)
		if rErr == nil {
			c.decorateRequest(req2, cookieVal)
			resp, err = c.h1UnclampedClient.Do(req2)
		}
	}
	if err != nil {
		return 0, frames, err
	}

	maxRead := int64(256*1024 + 1)
	if !unclamped {
		maxRead = int64(Hydra16MaxSyncWireBytes + 4096)
		if alt := int64(budget + 8192); alt > maxRead {
			maxRead = alt
		}
	}
	respBody, readErr := io.ReadAll(io.LimitReader(resp.Body, maxRead))
	_ = resp.Body.Close()
	c.requestsSent.Add(1)

	if readErr != nil {
		return 0, frames, readErr
	}
	if resp.StatusCode == http.StatusGone {
		return 0, nil, io.EOF
	}
	if resp.StatusCode != http.StatusOK {
		return 0, frames, fmt.Errorf("hydra16 http %d", resp.StatusCode)
	}

	ct := strings.ToLower(resp.Header.Get("Content-Type"))
	if strings.Contains(ct, "text/html") {
		return 0, frames, errors.New("hydra16 rejected as decoy html")
	}
	if len(respBody) == 0 {
		return 0, nil, nil
	}

	rxFrames, err := OpenPWP5HTTPBody(c.keys.S2CHeaderMaskKey, c.keys.S2CDataKey, nonce, respBody)
	if err != nil {
		return 0, nil, err
	}
	for _, f := range rxFrames {
		if !c.pushRX(f) {
			return len(rxFrames), nil, io.EOF
		}
	}
	c.rxFramesRecv.Add(int64(len(rxFrames)))
	return len(rxFrames), nil, nil
}

func (c *Hydra16ClientCarrier) closeTransportsOnly() {
	c.cancel()
	c.drainPreDialPool()
	for _, cl := range []*http.Client{c.h1Client, c.h1UnclampedClient, c.h2Client} {
		if cl != nil && cl.Transport != nil {
			if ic, ok := cl.Transport.(interface{ CloseIdleConnections() }); ok {
				ic.CloseIdleConnections()
			}
		}
	}
}

func (c *Hydra16ClientCarrier) Close() error {
	c.closeOnce.Do(func() {
		c.closeTransportsOnly()
		c.wg.Wait()
		c.drainPreDialPool()
	})
	return nil
}

func minDurationHydra(a, b time.Duration) time.Duration {
	if a < b {
		return a
	}
	return b
}
