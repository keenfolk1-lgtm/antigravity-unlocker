package core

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
	Hydra16DefaultSyncWireBytes      = 5120
	Hydra16ClampedMaxSyncWireBytes   = 5120
	Hydra16MaxWorkers                = 4
	Hydra16DefaultWorkers            = 3
	Hydra16ClientMaxTxQueueBytes     = 6 * 1024
	Hydra16ClientMaxUnclampedTxBytes = 128 * 1024
	Hydra16DefaultCanaryInterval     = 5 * time.Minute

	Hydra16PreDialPoolMax       = 4
	Hydra16PreDialWarmTarget    = 3
	Hydra16PreDialIdleTarget    = 0
	Hydra16PreDialMaxAge        = 15 * time.Second
	Hydra16ColdResumptionBudget = 5120
	Hydra16WarmPollWindow       = 6 * time.Second
	hydra16AnycastPenaltyTTL    = 3 * time.Minute

	hydra16OpHandshake byte = 1
	hydra16OpSync      byte = 2
	hydra16OpStream    byte = 3
)

type hydra16CtxKey int

const (
	hydra16AttemptMetaCtxKey hydra16CtxKey = iota + 1
	hydra16BypassPreDialCtxKey
	hydra16WorkerIDCtxKey
)

type hydra16AttemptMeta struct {
	usedPreDial atomic.Bool
	didResume   atomic.Bool
	usedAddr    atomic.Value
}

type hydra16DialLimiter struct {
	mu         sync.Mutex
	tokens     float64
	maxTokens  float64
	refillRate float64
	lastRefill time.Time
}

var hydra16GlobalDialLimiter = &hydra16DialLimiter{
	tokens:     12,
	maxTokens:  12,
	refillRate: 24,
}

func waitGlobalHydra16DialSlot(ctx context.Context) error {
	if os.Getenv("PIXEL_TEST_LOCAL_SANDBOX") == "1" {
		return nil
	}
	for {
		now := time.Now()
		hydra16GlobalDialLimiter.mu.Lock()
		if hydra16GlobalDialLimiter.lastRefill.IsZero() {
			hydra16GlobalDialLimiter.lastRefill = now
		} else if elapsed := now.Sub(hydra16GlobalDialLimiter.lastRefill).Seconds(); elapsed > 0 {
			hydra16GlobalDialLimiter.tokens += elapsed * hydra16GlobalDialLimiter.refillRate
			if hydra16GlobalDialLimiter.tokens > hydra16GlobalDialLimiter.maxTokens {
				hydra16GlobalDialLimiter.tokens = hydra16GlobalDialLimiter.maxTokens
			}
			hydra16GlobalDialLimiter.lastRefill = now
		}
		if hydra16GlobalDialLimiter.tokens >= 1.0 {
			hydra16GlobalDialLimiter.tokens -= 1.0
			hydra16GlobalDialLimiter.mu.Unlock()
			return nil
		}
		need := (1.0 - hydra16GlobalDialLimiter.tokens) / hydra16GlobalDialLimiter.refillRate
		hydra16GlobalDialLimiter.mu.Unlock()

		waitDur := time.Duration(need * float64(time.Second))
		if waitDur < 15*time.Millisecond {
			waitDur = 15 * time.Millisecond
		}
		if waitDur > 250*time.Millisecond {
			waitDur = 250 * time.Millisecond
		}
		timer := time.NewTimer(waitDur)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
}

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
	ActiveStreamsFunc   func() int
	HasRxGapFunc        func() bool
	DisablePreDial      bool
}

// Hydra16Stats captures live transport counters for Gate 2 & X-Ray HUD telemetry.
type Hydra16Stats struct {
	Requests         int64  `json:"requests"`
	TXFrames         int64  `json:"tx_frames"`
	RXFrames         int64  `json:"rx_frames"`
	BodyStalls       int64  `json:"body_stalls"`
	DecoyHTMLs       int64  `json:"decoy_htmls"`
	TLSHandshakes    int64  `json:"tls_handshakes"`
	TLSResumptions   int64  `json:"tls_resumptions"`
	PreDialHits      int64  `json:"pre_dial_hits"`
	ConsecutiveErrs  int64  `json:"consecutive_errs"`
	UnclampedH2Mode  bool   `json:"unclamped_h2_mode"`
	ActiveAnycastIP  string `json:"active_anycast_ip"`
	LastCanaryOKUnix int64  `json:"last_canary_ok_unix"`
	SyncBudget       int    `json:"sync_budget"`
	TXQueueBytes     int    `json:"tx_queue_bytes"`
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
	bodyStalls       atomic.Int64
	decoyHTMLs       atomic.Int64
	tlsHandshakes    atomic.Int64
	tlsResumptions   atomic.Int64
	preDialHits      atomic.Int64
	consecutiveErrs  atomic.Int64
	lastCanaryOK        atomic.Int64
	activeAddr          atomic.Value
	resumptionBroken    atomic.Bool
	hasCompletedHTTP    atomic.Bool
	hasResumedTLS       atomic.Bool
	consecutiveNoResume atomic.Int32
	lastActivityNano    atomic.Int64
	lastSuccessNano     atomic.Int64
	lastRxFrameNano     atomic.Int64
	txWithoutRxStreak   atomic.Int32

	slotErrs          atomic.Int32
	lastRotateNano    atomic.Int64
	errWaves          atomic.Int32
	lastErrWaveNano   atomic.Int64
	consecutiveDecoys atomic.Int32

	adaptiveBudget       atomic.Int32
	adaptiveBudgetUntil  atomic.Int64
	canaryCleanStreak    atomic.Int32
	canaryIntervalNs     atomic.Int64
	unclampedProbationOK atomic.Int32
	hotSatStreak         atomic.Int32

	preDialMu           sync.Mutex
	preDialPool         []hydra16PreDialConn
	preDialDialOverride func(ctx context.Context) (net.Conn, bool, string, error)
	preDialWant         chan struct{}
	preDialEpoch    atomic.Uint64
	preDialInflight atomic.Int32
	preDialRR       atomic.Uint64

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
		preDialPool: make([]hydra16PreDialConn, 0, Hydra16PreDialPoolMax),
		preDialWant: make(chan struct{}, 1),
		ctx:         ctx,
		cancel:      cancel,
	}
	nowNs := time.Now().UnixNano()
	c.lastActivityNano.Store(nowNs)
	c.lastSuccessNano.Store(nowNs)
	c.lastRxFrameNano.Store(nowNs)
	initBudget := ncfg.SyncMaxWireBytes
	if initBudget > Hydra16ClampedMaxSyncWireBytes {
		initBudget = Hydra16ClampedMaxSyncWireBytes
	}
	c.adaptiveBudget.Store(int32(initBudget))
	c.canaryIntervalNs.Store(int64(ncfg.CanaryInterval))
	if len(dialAddrs) > 0 {
		c.activeAddr.Store(dialAddrs[0])
	}
	c.h1Client = c.buildHTTP1Client(true, true)
	c.h1UnclampedClient = c.buildHTTP1Client(true, false)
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

var (
	hydra16AnycastPenaltyMu  sync.Mutex
	hydra16AnycastPenaltyMap = make(map[string]time.Time)
)

func normalizeHydra16AnycastPenaltyKey(addr string) string {
	trimmed := strings.ToLower(strings.TrimSpace(addr))
	if trimmed == "" {
		return ""
	}
	if _, _, err := net.SplitHostPort(trimmed); err == nil {
		return trimmed
	}
	return net.JoinHostPort(strings.Trim(trimmed, "[]"), "443")
}

// RecordHydra16AnycastPenalty demotes a Cloudflare Anycast IP/address for 3 minutes after bodyStalled or text/html decoy.
func RecordHydra16AnycastPenalty(addr string, now time.Time) {
	key := normalizeHydra16AnycastPenaltyKey(addr)
	if key == "" {
		return
	}
	if now.IsZero() {
		now = time.Now()
	}
	hydra16AnycastPenaltyMu.Lock()
	hydra16AnycastPenaltyMap[key] = now.Add(hydra16AnycastPenaltyTTL)
	hydra16AnycastPenaltyMu.Unlock()
}

func isHydra16AnycastPenalized(addr string, now time.Time) bool {
	key := normalizeHydra16AnycastPenaltyKey(addr)
	if key == "" {
		return false
	}
	if now.IsZero() {
		now = time.Now()
	}
	hydra16AnycastPenaltyMu.Lock()
	defer hydra16AnycastPenaltyMu.Unlock()
	until, ok := hydra16AnycastPenaltyMap[key]
	if !ok {
		return false
	}
	if !now.Before(until) {
		delete(hydra16AnycastPenaltyMap, key)
		return false
	}
	return true
}

func clearHydra16AnycastPenalties() {
	hydra16AnycastPenaltyMu.Lock()
	hydra16AnycastPenaltyMap = make(map[string]time.Time)
	hydra16AnycastPenaltyMu.Unlock()
}

func ipPrefix16(addr string) string {
	h := hostOnlyWithoutPort(strings.TrimSpace(addr))
	if ip := net.ParseIP(h); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			return fmt.Sprintf("%d.%d", v4[0], v4[1])
		}
		return ip.String()
	}
	return strings.ToLower(addr)
}

func (c *Hydra16ClientCarrier) pickDialAddr() string {
	return c.pickDialAddrForWorker(-1)
}

func (c *Hydra16ClientCarrier) pickDialAddrForCtx(ctx context.Context) string {
	if ctx != nil {
		if wid, ok := ctx.Value(hydra16WorkerIDCtxKey).(int); ok {
			return c.pickDialAddrForWorker(wid)
		}
	}
	return c.pickDialAddrForWorker(-1)
}

func (c *Hydra16ClientCarrier) pickDialAddrForWorker(workerID int) string {
	if len(c.dialAddrs) == 0 {
		return net.JoinHostPort(hostOnlyWithoutPort(c.baseHost), "443")
	}
	n := len(c.dialAddrs)
	baseIdx := int(c.dialSlot.Load()) % n
	now := time.Now()

	healthy := make([]string, 0, n)
	for i := 0; i < n; i++ {
		cand := c.dialAddrs[(baseIdx+i)%n]
		if !isHydra16AnycastPenalized(cand, now) {
			healthy = append(healthy, cand)
		}
	}
	pool := healthy
	if len(pool) == 0 {
		pool = make([]string, 0, n)
		for i := 0; i < n; i++ {
			pool = append(pool, c.dialAddrs[(baseIdx+i)%n])
		}
	}

	if workerID <= 0 || len(pool) == 1 {
		addr := pool[0]
		c.activeAddr.Store(addr)
		return addr
	}

	// Stripe workers across distinct /16 subnets from the healthy pool.
	seen16 := make(map[string]struct{}, workerID+1)
	stripes := make([]string, 0, workerID+1)
	for _, cand := range pool {
		p16 := ipPrefix16(cand)
		if _, exists := seen16[p16]; exists {
			continue
		}
		seen16[p16] = struct{}{}
		stripes = append(stripes, cand)
		if len(stripes) == workerID+1 {
			return cand
		}
	}
	return pool[workerID%len(pool)]
}

func (c *Hydra16ClientCarrier) advanceDialAddr() string {
	if len(c.dialAddrs) == 0 {
		return c.pickDialAddr()
	}
	n := len(c.dialAddrs)
	now := time.Now()
	var addr string
	for i := 0; i < n; i++ {
		idx := int(c.dialSlot.Add(1)) % n
		cand := c.dialAddrs[idx]
		addr = cand
		if !isHydra16AnycastPenalized(cand, now) {
			break
		}
	}
	c.activeAddr.Store(addr)
	c.lastRotateNano.Store(now.UnixNano())
	c.slotErrs.Store(0)
	if len(c.dialAddrs) > 1 {
		c.preDialEpoch.Add(1)
		c.drainPreDialPool()
		c.signalPreDial()
	}
	return addr
}

func (c *Hydra16ClientCarrier) recordErrorAndMaybeRotate() {
	if len(c.dialAddrs) <= 1 {
		return
	}
	errs := c.slotErrs.Add(1)
	if errs < 2 {
		return
	}
	now := time.Now().UnixNano()
	last := c.lastRotateNano.Load()
	if last > 0 && now-last < int64(3*time.Second) {
		return
	}
	if c.lastRotateNano.CompareAndSwap(last, now) {
		c.advanceDialAddr()
	}
}

func rankHydra16AnycastIPs(ctx context.Context, addrs []string, dialCtrl func(network, address string, c syscall.RawConn) error) []string {
	if len(addrs) <= 1 {
		return addrs
	}
	now := time.Now()
	healthy := make([]string, 0, len(addrs))
	penalized := make([]string, 0, len(addrs))
	for _, a := range addrs {
		if isHydra16AnycastPenalized(a, now) {
			penalized = append(penalized, a)
		} else {
			healthy = append(healthy, a)
		}
	}
	if len(healthy) == 0 {
		// All POPs penalized; rank full list as fallback.
		healthy = append([]string(nil), addrs...)
		penalized = nil
	}
	if len(healthy) < 3 {
		out := make([]string, 0, len(addrs))
		out = append(out, healthy...)
		out = append(out, penalized...)
		return out
	}
	probeCount := len(healthy)
	if probeCount > 8 {
		probeCount = 8
	}
	candidates := healthy[:probeCount]
	tail := healthy[probeCount:]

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

	out := make([]string, 0, len(addrs))
	seen := make(map[string]struct{}, len(addrs))
	if len(winners) > 0 {
		sort.SliceStable(winners, func(i, j int) bool {
			if winners[i].rtt == winners[j].rtt {
				return winners[i].idx < winners[j].idx
			}
			return winners[i].rtt < winners[j].rtt
		})
		for _, w := range winners {
			if _, dup := seen[w.addr]; !dup {
				seen[w.addr] = struct{}{}
				out = append(out, w.addr)
			}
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
	for _, a := range penalized {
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

func (c *Hydra16ClientCarrier) preDialPoolLen() int {
	if c == nil {
		return 0
	}
	c.preDialMu.Lock()
	n := len(c.preDialPool)
	c.preDialMu.Unlock()
	return n
}

func (c *Hydra16ClientCarrier) pushPreDialConn(item hydra16PreDialConn) (bool, int) {
	if c == nil || item.conn == nil {
		return false, c.preDialPoolLen()
	}
	c.preDialMu.Lock()
	if c.ctx.Err() != nil || c.preDialEpoch.Load() != item.epoch || c.unclampedMode.Load() || len(c.preDialPool) >= Hydra16PreDialPoolMax {
		n := len(c.preDialPool)
		c.preDialMu.Unlock()
		_ = item.conn.Close()
		return false, n
	}
	c.preDialPool = append(c.preDialPool, item)
	n := len(c.preDialPool)
	c.preDialMu.Unlock()
	return true, n
}

func (c *Hydra16ClientCarrier) popPreDialConn(wantAddr string) (net.Conn, bool, bool) {
	if c == nil || c.ctx.Err() != nil {
		return nil, false, false
	}
	curEpoch := c.preDialEpoch.Load()
	now := time.Now()
	var stale []net.Conn
	var matched hydra16PreDialConn
	found := false

	c.preDialMu.Lock()
	kept := c.preDialPool[:0]
	for _, item := range c.preDialPool {
		if item.conn == nil {
			continue
		}
		if item.epoch != curEpoch || now.Sub(item.createdAt) > Hydra16PreDialMaxAge {
			stale = append(stale, item.conn)
			continue
		}
		if !found && (item.dialAddr == wantAddr || len(c.dialAddrs) <= 1) {
			matched = item
			found = true
			continue
		}
		kept = append(kept, item)
	}
	for i := len(kept); i < len(c.preDialPool); i++ {
		c.preDialPool[i] = hydra16PreDialConn{}
	}
	c.preDialPool = kept
	c.preDialMu.Unlock()

	for _, conn := range stale {
		_ = conn.Close()
	}
	if found {
		return matched.conn, matched.didResume, true
	}
	return nil, false, false
}

func (c *Hydra16ClientCarrier) drainPreDialPool() {
	if c == nil {
		return
	}
	c.preDialMu.Lock()
	toClose := c.preDialPool
	c.preDialPool = nil
	c.preDialMu.Unlock()
	for _, item := range toClose {
		if item.conn != nil {
			_ = item.conn.Close()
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
	if c == nil {
		return
	}
	curEpoch := c.preDialEpoch.Load()
	now := time.Now()
	var stale []net.Conn

	c.preDialMu.Lock()
	kept := c.preDialPool[:0]
	for _, item := range c.preDialPool {
		if item.conn == nil {
			continue
		}
		if item.epoch != curEpoch || now.Sub(item.createdAt) > Hydra16PreDialMaxAge {
			stale = append(stale, item.conn)
			continue
		}
		kept = append(kept, item)
	}
	for i := len(kept); i < len(c.preDialPool); i++ {
		c.preDialPool[i] = hydra16PreDialConn{}
	}
	c.preDialPool = kept
	c.preDialMu.Unlock()

	for _, conn := range stale {
		_ = conn.Close()
	}
}

func (c *Hydra16ClientCarrier) desiredPreDialCount() int {
	if c.ctx.Err() != nil || c.unclampedMode.Load() || c.scheme != "https" || c.cfg.DisablePreDial {
		return 0
	}
	if !c.hasCompletedHTTP.Load() || c.consecutiveErrs.Load() > 0 {
		return 0
	}
	if time.Now().UnixNano() < c.hotDownlinkUntil.Load() || c.hasPendingTX() {
		target := c.workers
		if target > Hydra16PreDialPoolMax {
			target = Hydra16PreDialPoolMax
		}
		if target < 1 {
			target = 1
		}
		return target
	}
	if time.Since(time.Unix(0, c.lastActivityNano.Load())) < Hydra16WarmPollWindow {
		target := Hydra16PreDialWarmTarget
		if target > Hydra16PreDialPoolMax {
			target = Hydra16PreDialPoolMax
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
		// Keep pre-dialing serial until TLS tickets populate (or resumption is known broken), then allow up to 2 concurrent
		// pre-dials so 3 clamped workers never starve waiting for cold TCP+TLS handshakes on >50ms links.
		maxInflight := int32(1)
		if c.hasResumedTLS.Load() || c.resumptionBroken.Load() {
			maxInflight = 2
		}
		for {
			cur := c.preDialInflight.Load()
			if cur >= maxInflight || c.preDialPoolLen()+int(cur) >= want || c.ctx.Err() != nil {
				return
			}
			if !c.preDialInflight.CompareAndSwap(cur, cur+1) {
				continue
			}
			epoch := c.preDialEpoch.Load()
			c.wg.Add(1)
			go func(ep uint64) {
				var shouldResignal bool
				defer func() {
					c.preDialInflight.Add(-1)
					if shouldResignal && c.ctx.Err() == nil && c.preDialPoolLen() < c.desiredPreDialCount() {
						c.signalPreDial()
					}
					c.wg.Done()
				}()
				if c.ctx.Err() != nil {
					return
				}
				if c.preDialEpoch.Load() != ep {
					shouldResignal = true
					return
				}
				dBaseCtx := c.ctx
				if c.workers > 1 && len(c.dialAddrs) > 1 {
					wSlot := int(c.preDialRR.Add(1)-1) % c.workers
					dBaseCtx = context.WithValue(dBaseCtx, hydra16WorkerIDCtxKey, wSlot)
				}
				dCtx, cancel := context.WithTimeout(dBaseCtx, 3*time.Second)
				var (
					conn      net.Conn
					didResume bool
					dialAddr  string
					err       error
				)
				if c.preDialDialOverride != nil {
					conn, didResume, dialAddr, err = c.preDialDialOverride(dCtx)
				} else {
					conn, _, didResume, dialAddr, err = c.dialUTLSForHTTPWithMeta(dCtx, true, true)
				}
				cancel()
				if err != nil || conn == nil {
					if conn != nil {
						_ = conn.Close()
					}
					if c.preDialEpoch.Load() != ep {
						shouldResignal = true
					}
					return
				}
				if c.ctx.Err() != nil || c.unclampedMode.Load() {
					_ = conn.Close()
					return
				}
				if c.preDialEpoch.Load() != ep {
					_ = conn.Close()
					shouldResignal = true
					return
				}
				item := hydra16PreDialConn{
					conn:      conn,
					dialAddr:  dialAddr,
					epoch:     ep,
					createdAt: time.Now(),
					didResume: didResume,
				}
				if pushed, _ := c.pushPreDialConn(item); pushed {
					shouldResignal = true
				} else if c.preDialEpoch.Load() != ep {
					shouldResignal = true
				}
			}(epoch)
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

func (c *Hydra16ClientCarrier) dialUTLSForHTTP(ctx context.Context, forceHTTP1 bool, skipProfileFallback bool) (net.Conn, string, bool, error) {
	conn, alpn, didResume, _, err := c.dialUTLSForHTTPWithMeta(ctx, forceHTTP1, skipProfileFallback)
	return conn, alpn, didResume, err
}

func (c *Hydra16ClientCarrier) dialUTLSForHTTPWithMeta(ctx context.Context, forceHTTP1 bool, skipProfileFallback bool) (net.Conn, string, bool, string, error) {
	dialAddr := c.pickDialAddrForCtx(ctx)
	if meta, _ := ctx.Value(hydra16AttemptMetaCtxKey).(*hydra16AttemptMeta); meta != nil {
		meta.usedAddr.Store(dialAddr)
	}
	if !c.cfg.InsecureTestOnly {
		if err := waitGlobalHydra16DialSlot(ctx); err != nil {
			return nil, "", false, dialAddr, err
		}
	}
	alpnTag := "h2"
	if forceHTTP1 {
		alpnTag = "h1"
	}
	// Key by ALPN+SNI+PinDigest so Cloudflare TLS 1.3 PSK session tickets survive Anycast IP rotation.
	cacheKey := fmt.Sprintf("hydra16:%s|%s|%s", alpnTag, strings.ToLower(c.cfg.SNI), c.pinDigest)
	sessCache := GetOrCreateUTLSSessionCache(cacheKey)

	res, err := DialUTLS(ctx, UTLSDialOptions{
		Address:                dialAddr,
		SNI:                    c.cfg.SNI,
		Profile:                c.cfg.UTLSProfile,
		DPIProfile:             c.cfg.DPIProfile,
		EnableSplit:            c.cfg.EnableSplit,
		Pins:                   c.cfg.Pins,
		RequirePin:             c.cfg.RequirePin,
		RootCAs:                c.cfg.RootCAs,
		ForceHTTP1ALPN:         forceHTTP1,
		ForceTLS12:             c.cfg.ForceTLS12,
		PreservePQ:             false, // Cloudflare edge: keep PQ stripped by default so initial ClientHello fits <1500B
		DisableProfileFallback: skipProfileFallback,
		SessionCache:           sessCache,
		InsecureTestOnly:       c.cfg.InsecureTestOnly,
		ConnectTimeout:         3 * time.Second,
		DialControl:            c.currentDialControl(),
	})
	if err != nil {
		return nil, "", false, dialAddr, err
	}
	c.tlsHandshakes.Add(1)
	if res.DidResume {
		c.tlsResumptions.Add(1)
		c.hasResumedTLS.Store(true)
		c.consecutiveNoResume.Store(0)
		c.resumptionBroken.Store(false)
	} else if !c.cfg.InsecureTestOnly && c.hasCompletedHTTP.Load() {
		if c.consecutiveNoResume.Add(1) >= 3 {
			c.resumptionBroken.Store(true)
			c.hasResumedTLS.Store(false)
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
		maxConnsPerHost = 16
		idleTimeout = 0
		respHdrTimeout = 3000 * time.Millisecond
		clientTimeout = 5500 * time.Millisecond
	}
	tr := &http.Transport{
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			if !c.cfg.InsecureTestOnly {
				if err := waitGlobalHydra16DialSlot(ctx); err != nil {
					return nil, err
				}
			}
			dialer := &net.Dialer{
				Timeout:   4 * time.Second,
				KeepAlive: 20 * time.Second,
				Control:   c.currentDialControl(),
			}
			addr := c.pickDialAddrForCtx(ctx)
			if meta, _ := ctx.Value(hydra16AttemptMetaCtxKey).(*hydra16AttemptMeta); meta != nil {
				meta.usedAddr.Store(addr)
			}
			return dialer.DialContext(ctx, network, addr)
		},
		DialTLSContext: func(ctx context.Context, _ string, _ string) (net.Conn, error) {
			meta, _ := ctx.Value(hydra16AttemptMetaCtxKey).(*hydra16AttemptMeta)
			wantAddr := c.pickDialAddrForCtx(ctx)
			if disableKeepAlives && ctx.Value(hydra16BypassPreDialCtxKey) != true {
				if conn, didResume, ok := c.popPreDialConn(wantAddr); ok {
					c.preDialHits.Add(1)
					if meta != nil {
						meta.usedPreDial.Store(true)
						meta.didResume.Store(didResume)
						meta.usedAddr.Store(wantAddr)
					}
					if c.preDialPoolLen() < c.desiredPreDialCount() {
						c.signalPreDial()
					}
					return conn, nil
				}
			}
			skipFallback := c.hasCompletedHTTP.Load()
			conn, _, didResume, err := c.dialUTLSForHTTP(ctx, forceHTTP1ALPN, skipFallback)
			if meta != nil {
				meta.didResume.Store(didResume)
			}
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
			conn, alpn, _, err := c.dialUTLSForHTTP(ctx, false, false)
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
			if !isResume {
				RecordHydra16AnycastPenalty(tmpCarrier.pickDialAddr(), time.Now())
			}
			tmpCarrier.decoyHTMLs.Add(1)
			lastErr = errors.New("hydra16 handshake rejected as decoy html")
			if attempt+1 < maxAttempts {
				continue
			}
			tmpCarrier.closeTransportsOnly()
			return nil, lastErr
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
		}, mapPWP5StatusErr("hydra16 auth", respFields.Status)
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
	tmpCarrier.hasCompletedHTTP.Store(true)
	hsNowNs := time.Now().UnixNano()
	tmpCarrier.lastSuccessNano.Store(hsNowNs)
	tmpCarrier.lastRxFrameNano.Store(hsNowNs)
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

// SetUnclampedStreamMode switches live traffic between sub-12KB H1 sync and unclamped /api/v5/c/stream (H2 ALPN).
func (c *Hydra16ClientCarrier) SetUnclampedStreamMode(enabled bool) {
	c.unclampedMode.Store(enabled)
	if enabled {
		c.unclampedProbationOK.Store(0)
		c.drainPreDialPool()
	} else {
		for _, cl := range []*http.Client{c.h2Client, c.h1UnclampedClient} {
			if cl != nil && cl.Transport != nil {
				if ic, ok := cl.Transport.(interface{ CloseIdleConnections() }); ok {
					ic.CloseIdleConnections()
				}
			}
		}
	}
	signalPWP5NonBlocking(c.txWake)
}

func (c *Hydra16ClientCarrier) IsUnclampedStreamMode() bool {
	return c.unclampedMode.Load()
}

// ProbeAndMaybeUpgrade runs the 36KB canary hook; requires 2 consecutive clean probes before upgrading to H2 stream mode.
func (c *Hydra16ClientCarrier) ProbeAndMaybeUpgrade(ctx context.Context) error {
	if c.cfg.CanaryProbeFunc == nil {
		return nil
	}
	err := c.cfg.CanaryProbeFunc(ctx)
	if err == nil {
		c.lastCanaryOK.Store(time.Now().Unix())
		if c.canaryCleanStreak.Add(1) >= 2 {
			c.SetUnclampedStreamMode(true)
		}
		return nil
	}
	c.canaryCleanStreak.Store(0)
	c.SetUnclampedStreamMode(false)
	return err
}

func (c *Hydra16ClientCarrier) bumpCanaryBackoff() {
	cur := time.Duration(c.canaryIntervalNs.Load())
	if cur <= 0 {
		cur = c.cfg.CanaryInterval
	}
	next := 10 * time.Minute
	if cur >= 10*time.Minute {
		next = 30 * time.Minute
	}
	if next > cur {
		c.canaryIntervalNs.Store(int64(next))
	}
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
			var err error
			if !c.unclampedMode.Load() {
				pCtx, cancel := context.WithTimeout(c.ctx, 8*time.Second)
				err = c.ProbeAndMaybeUpgrade(pCtx)
				cancel()
				if err != nil && c.ctx.Err() == nil {
					c.bumpCanaryBackoff()
				}
			}
			nextWait := time.Duration(c.canaryIntervalNs.Load())
			if nextWait <= 0 {
				nextWait = c.cfg.CanaryInterval
			}
			if err == nil && c.canaryCleanStreak.Load() == 1 && !c.unclampedMode.Load() {
				nextWait = 20 * time.Second
			}
			timer.Reset(nextWait)
		}
	}
}

func (c *Hydra16ClientCarrier) Stats() Hydra16Stats {
	active, _ := c.activeAddr.Load().(string)
	c.txMu.Lock()
	txQB := c.txQueueBytes
	c.txMu.Unlock()
	budget := c.currentClampedSyncBudget()
	if c.unclampedMode.Load() {
		budget = 65536
	}
	return Hydra16Stats{
		Requests:         c.requestsSent.Load(),
		TXFrames:         c.txFramesSent.Load(),
		RXFrames:         c.rxFramesRecv.Load(),
		BodyStalls:       c.bodyStalls.Load(),
		DecoyHTMLs:       c.decoyHTMLs.Load(),
		TLSHandshakes:    c.tlsHandshakes.Load(),
		TLSResumptions:   c.tlsResumptions.Load(),
		PreDialHits:      c.preDialHits.Load(),
		ConsecutiveErrs:  c.consecutiveErrs.Load(),
		UnclampedH2Mode:  c.unclampedMode.Load(),
		ActiveAnycastIP:  active,
		LastCanaryOKUnix: c.lastCanaryOK.Load(),
		SyncBudget:       budget,
		TXQueueBytes:     txQB,
	}
}

func (c *Hydra16ClientCarrier) TxQueueBytes() int {
	c.txMu.Lock()
	n := c.txQueueBytes
	c.txMu.Unlock()
	return n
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
	out := make([][]byte, 0, len(frames)+len(c.txQueue))
	out = append(out, frames...)
	out = append(out, c.txQueue...)
	c.txQueue = out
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

func (c *Hydra16ClientCarrier) currentClampedSyncBudget() int {
	budget := c.syncBudget
	if budget > Hydra16ClampedMaxSyncWireBytes {
		budget = Hydra16ClampedMaxSyncWireBytes
	}
	if exp := c.adaptiveBudgetUntil.Load(); exp > 0 {
		if time.Now().UnixNano() < exp {
			if ab := int(c.adaptiveBudget.Load()); ab > 0 && ab < budget {
				budget = ab
			}
		} else {
			c.adaptiveBudgetUntil.Store(0)
			resetBudget := c.syncBudget
			if resetBudget > Hydra16ClampedMaxSyncWireBytes {
				resetBudget = Hydra16ClampedMaxSyncWireBytes
			}
			c.adaptiveBudget.Store(int32(resetBudget))
		}
	}
	if !c.cfg.InsecureTestOnly && (!c.hasResumedTLS.Load() || c.resumptionBroken.Load()) && budget > Hydra16ColdResumptionBudget {
		budget = Hydra16ColdResumptionBudget
	}
	if budget > Hydra16ClampedMaxSyncWireBytes {
		budget = Hydra16ClampedMaxSyncWireBytes
	}
	if budget < 2048 {
		budget = 2048
	}
	return budget
}

func (c *Hydra16ClientCarrier) stepDownAdaptiveBudget() {
	cur := int(c.adaptiveBudget.Load())
	if cur <= 0 || cur > Hydra16ClampedMaxSyncWireBytes {
		cur = Hydra16ClampedMaxSyncWireBytes
	}
	var next int
	switch {
	case cur > 4096:
		next = 4096
	case cur > 3072:
		next = 3072
	default:
		next = 2560
	}
	if next < cur {
		c.adaptiveBudget.Store(int32(next))
	}
	c.adaptiveBudgetUntil.Store(time.Now().Add(60 * time.Second).UnixNano())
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
		budget := 65536
		txBudget := 65536
		if !unclamped {
			budget = c.currentClampedSyncBudget()
			txBudget = min(budget, 4096)
		}

		hasRxGap := c.cfg.HasRxGapFunc != nil && c.cfg.HasRxGapFunc()
		downlinkActive := time.Now().UnixNano() < c.hotDownlinkUntil.Load() || hasRxGap

		var frames [][]byte
		var hasMore bool
		if c.workers > 1 && workerID == 0 && downlinkActive {
			// Dedicate worker 0 as a pure Downlink-Pull worker (empty POST -> full maxRespBytes) while workers >= 1 drain txQueue.
			if c.hasPendingTX() {
				c.wakeWorkers(c.workers)
			}
		} else {
			frames, hasMore = c.popTX(txBudget)
		}
		if len(frames) == 0 {
			if workerID > 0 {
				isHot := time.Now().UnixNano() < c.hotDownlinkUntil.Load()
				if !isHot || emptyStreak > 0 {
					select {
					case <-c.ctx.Done():
						return
					case <-c.txWake:
						emptyStreak = 0
						continue
					}
				}
			} else if idleStreak > 2 {
				activeStreams := -1
				if c.cfg.ActiveStreamsFunc != nil {
					activeStreams = c.cfg.ActiveStreamsFunc()
				}
				sinceAct := time.Since(time.Unix(0, c.lastActivityNano.Load()))
				var sleepDur time.Duration
				if activeStreams == 0 {
					sleepDur = minDurationHydra(200*time.Millisecond+time.Duration(idleStreak-2)*1500*time.Millisecond, 18*time.Second)
				} else if sinceAct < Hydra16WarmPollWindow {
					sleepDur = minDurationHydra(60*time.Millisecond+time.Duration(idleStreak-2)*30*time.Millisecond, 250*time.Millisecond)
				} else {
					sleepDur = minDurationHydra(200*time.Millisecond+time.Duration(idleStreak-2)*150*time.Millisecond, 1000*time.Millisecond)
				}
				if hasRxGap && sleepDur > 80*time.Millisecond {
					sleepDur = 80 * time.Millisecond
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

		rxCount, rxWireBytes, usedTxCount, txRespCapped, retryFrames, err := c.exchangeOnce(workerID, frames, budget, unclamped)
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
			if unclamped {
				// Immediate zero-penalty fallback when speculative H2 stream hits a TSPU clamp.
				c.SetUnclampedStreamMode(false)
				c.canaryCleanStreak.Store(0)
				c.bumpCanaryBackoff()
				continue
			}

			c.recordErrorAndMaybeRotate()
			errs := c.consecutiveErrs.Add(1)
			nowNs := time.Now().UnixNano()
			lastWaveNs := c.lastErrWaveNano.Load()
			if lastWaveNs == 0 || nowNs-lastWaveNs >= int64(2*time.Second) {
				if c.lastErrWaveNano.CompareAndSwap(lastWaveNs, nowNs) {
					c.errWaves.Add(1)
				}
			}
			lastOkAge := time.Since(time.Unix(0, c.lastSuccessNano.Load()))
			if (c.errWaves.Load() >= 4 && lastOkAge >= 15*time.Second) || errs >= 16 {
				// Trigger carrier shutdown only across sustained error waves so one timeout burst doesn't kill streams.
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
			backoff = minDurationHydra(backoff*2, 500*time.Millisecond)
			continue
		}

		c.consecutiveDecoys.Store(0)
		backoff = 20 * time.Millisecond
		nowLoop := time.Now()
		nowLoopNs := nowLoop.UnixNano()
		if rxCount > 0 {
			c.consecutiveErrs.Store(0)
			c.slotErrs.Store(0)
			c.errWaves.Store(0)
			c.txWithoutRxStreak.Store(0)
			c.lastSuccessNano.Store(nowLoopNs)
			c.lastRxFrameNano.Store(nowLoopNs)
		} else if usedTxCount > 0 {
			// Do NOT let empty-RX HTTP 200 responses mask a dead/one-way downlink forever.
			rxSilent := nowLoop.Sub(time.Unix(0, c.lastRxFrameNano.Load()))
			if rxSilent < 12*time.Second {
				c.consecutiveErrs.Store(0)
				c.slotErrs.Store(0)
				c.errWaves.Store(0)
				c.lastSuccessNano.Store(nowLoopNs)
			} else if c.txWithoutRxStreak.Add(1) >= 12 {
				go func() {
					_ = c.Close()
				}()
				return
			}
		}

		if rxCount > 0 {
			idleStreak = 0
			emptyStreak = 0
			c.lastActivityNano.Store(time.Now().UnixNano())
			satThreshold := (budget * 55) / 100
			if satThreshold < 1000 {
				satThreshold = 1000
			}
			streak := c.hotSatStreak.Add(1)
			isSaturated := rxWireBytes >= satThreshold || hasMore || streak >= 2
			if isSaturated {
				c.extendHotDownlink(1500 * time.Millisecond)
				c.wakeWorkers(c.workers)
			}
			if isSaturated || rxWireBytes >= 800 {
				c.signalPreDial()
			}
		} else if usedTxCount > 0 {
			if !txRespCapped {
				c.hotSatStreak.Store(0)
			}
			idleStreak = 0
			emptyStreak = 0
			c.lastActivityNano.Store(time.Now().UnixNano())
			c.extendHotDownlink(900 * time.Millisecond)
			if hasMore {
				c.signalPreDial()
				c.wakeWorkers(c.workers)
			}
		} else {
			c.hotSatStreak.Store(0)
			idleStreak++
			emptyStreak++
		}
	}
}

func (c *Hydra16ClientCarrier) sealAndBuildReq(
	ctx context.Context,
	urlStr string,
	op byte,
	maxRespBytes uint32,
	frames [][]byte,
	txSealBudget int,
) (req *http.Request, nonce [12]byte, usedFrames [][]byte, err error) {
	req, nonce, usedFrames, _, err = c.sealAndBuildReqWithCap(ctx, urlStr, op, maxRespBytes, frames, txSealBudget)
	return req, nonce, usedFrames, err
}

func (c *Hydra16ClientCarrier) sealAndBuildReqWithCap(
	ctx context.Context,
	urlStr string,
	op byte,
	maxRespBytes uint32,
	frames [][]byte,
	txSealBudget int,
) (req *http.Request, nonce [12]byte, usedFrames [][]byte, effectiveMaxResp uint32, err error) {
	effectiveMaxResp = maxRespBytes
	usedFrames = frames
	if op == hydra16OpSync && len(frames) > 0 {
		// Exact pre-calculation of sealed wire bytes before AEAD encryption eliminates double ChaCha20 sealing & double txSeq increments.
		estWireBytes := 0
		estCount := 0
		for _, f := range frames {
			recLen := 10 + len(f) + chacha20poly1305.Overhead
			if txSealBudget > 0 && estCount > 0 && estWireBytes+recLen > txSealBudget {
				break
			}
			estWireBytes += recLen
			estCount++
		}
		if estCount < len(frames) {
			rem := make([][]byte, len(frames)-estCount)
			copy(rem, frames[estCount:])
			c.prependTX(rem)
			usedFrames = frames[:estCount:estCount]
		}
		if estWireBytes > 0 {
			capped := int(effectiveMaxResp)
			if estWireBytes > 3500 && capped > 1024 {
				capped = 1024
			} else if estWireBytes > 1536 && capped > 3072 {
				capped = 3072
			}
			effectiveMaxResp = uint32(capped)
		}
	}

	cookieVal, nonce, err := SealHydra16Cookie(c.keys, op, effectiveMaxResp, time.Now())
	if err != nil {
		return nil, nonce, usedFrames, effectiveMaxResp, err
	}

	var reqBody []byte
	if len(usedFrames) > 0 {
		wireBody, count, sErr := SealPWP5HTTPBody(
			c.keys.C2SHeaderMaskKey,
			c.keys.C2SDataKey,
			nonce,
			&c.txSeq,
			usedFrames,
			txSealBudget,
		)
		if sErr != nil {
			return nil, nonce, usedFrames, effectiveMaxResp, sErr
		}
		if count < len(usedFrames) {
			rem := make([][]byte, len(usedFrames)-count)
			copy(rem, usedFrames[count:])
			c.prependTX(rem)
			usedFrames = usedFrames[:count:count]
		}
		reqBody = wireBody
	}

	var bodyReader io.Reader
	if len(reqBody) > 0 {
		bodyReader = bytes.NewReader(reqBody)
	}
	req, err = http.NewRequestWithContext(ctx, http.MethodPost, urlStr, bodyReader)
	if err != nil {
		return nil, nonce, usedFrames, effectiveMaxResp, err
	}
	c.decorateRequest(req, cookieVal)
	if op == hydra16OpSync {
		// Enforce 1 fresh TCP 4-tuple per sub-12KB request so TSPU 16KB stream counters never accumulate.
		req.Close = true
	}
	return req, nonce, usedFrames, effectiveMaxResp, nil
}

func (c *Hydra16ClientCarrier) exchangeOnce(workerID int, frames [][]byte, budget int, unclamped bool) (int, int, int, bool, [][]byte, error) {
	op := hydra16OpSync
	path := c.syncPath
	maxRespBytes := uint32(budget)
	if unclamped {
		op = hydra16OpStream
		path = c.streamPath
		maxRespBytes = 0
	}

	reqTimeout := 5500 * time.Millisecond
	if unclamped {
		if c.unclampedProbationOK.Load() < 8 {
			reqTimeout = 4500 * time.Millisecond
		} else {
			reqTimeout = 14 * time.Second
		}
	}
	reqCtx, cancel := context.WithTimeout(c.ctx, reqTimeout)
	defer cancel()
	var attemptMeta hydra16AttemptMeta
	reqCtx = context.WithValue(reqCtx, hydra16WorkerIDCtxKey, workerID)
	reqCtx = context.WithValue(reqCtx, hydra16AttemptMetaCtxKey, &attemptMeta)
	usedMeta := &attemptMeta

	urlStr := c.baseURL + path
	req, nonce, usedFrames, effectiveMaxResp, err := c.sealAndBuildReqWithCap(reqCtx, urlStr, op, maxRespBytes, frames, budget)
	if err != nil {
		return 0, 0, 0, false, usedFrames, err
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
	if err != nil && !unclamped && attemptMeta.usedPreDial.Load() && c.ctx.Err() == nil && reqCtx.Err() == nil {
		if resp != nil && resp.Body != nil {
			_ = resp.Body.Close()
		}
		// Stale pre-dialed TLS socket: retry once with a BRAND-NEW cookie nonce and bypass pre-dial pool.
		var retryMeta hydra16AttemptMeta
		retryCtx := context.WithValue(reqCtx, hydra16BypassPreDialCtxKey, true)
		retryCtx = context.WithValue(retryCtx, hydra16AttemptMetaCtxKey, &retryMeta)
		if req2, nonce2, used2, eff2, rErr := c.sealAndBuildReqWithCap(retryCtx, urlStr, op, maxRespBytes, usedFrames, budget); rErr == nil {
			nonce = nonce2
			usedFrames = used2
			effectiveMaxResp = eff2
			usedMeta = &retryMeta
			resp, err = client.Do(req2)
		}
	}
	if err != nil && client == c.h2Client && c.h2ALPNUnsupported.Load() {
		if resp != nil && resp.Body != nil {
			_ = resp.Body.Close()
		}
		// Origin negotiated http/1.1 instead of h2; retry with fresh cookie nonce over pooled H1 unclamped client.
		if req2, nonce2, used2, eff2, rErr := c.sealAndBuildReqWithCap(reqCtx, urlStr, op, maxRespBytes, usedFrames, budget); rErr == nil {
			nonce = nonce2
			usedFrames = used2
			effectiveMaxResp = eff2
			resp, err = c.h1UnclampedClient.Do(req2)
		}
	}
	txRespCapped := !unclamped && maxRespBytes > 0 && effectiveMaxResp < maxRespBytes
	if err != nil {
		if resp != nil && resp.Body != nil {
			_ = resp.Body.Close()
		}
		return 0, 0, 0, txRespCapped, usedFrames, err
	}

	usedAddr, _ := usedMeta.usedAddr.Load().(string)
	if usedAddr == "" {
		usedAddr = c.pickDialAddrForWorker(workerID)
	}

	maxRead := int64(256*1024 + 1)
	var bodyWatchdog *time.Timer
	var bodyStalled atomic.Bool
	if !unclamped {
		maxRead = int64(Hydra16MaxSyncWireBytes + 4096)
		if alt := int64(budget + 8192); alt > maxRead {
			maxRead = alt
		}
		// Fast 2.2s mid-body stall detection catches 16KB TSPU tail freezes 3x sooner than full client timeout.
		bodyWatchdog = time.AfterFunc(2200*time.Millisecond, func() {
			bodyStalled.Store(true)
			cancel()
		})
	} else {
		// Unclamped H2 body watchdog (3.5s) catches sudden mid-body 16KB TSPU stalls after headers arrive.
		bodyWatchdog = time.AfterFunc(3500*time.Millisecond, func() {
			bodyStalled.Store(true)
			cancel()
		})
	}
	defer func() {
		if bodyWatchdog != nil {
			bodyWatchdog.Stop()
		}
	}()
	respBody, readErr := io.ReadAll(io.LimitReader(resp.Body, maxRead))
	bodyWatchdog.Stop()
	_ = resp.Body.Close()
	c.requestsSent.Add(1)

	if readErr != nil {
		if bodyStalled.Load() {
			c.bodyStalls.Add(1)
			if !unclamped {
				c.stepDownAdaptiveBudget()
			}
			if len(c.dialAddrs) > 1 {
				RecordHydra16AnycastPenalty(usedAddr, time.Now())
				c.advanceDialAddr()
			}
		}
		return 0, 0, 0, txRespCapped, usedFrames, readErr
	}
	if resp.StatusCode == http.StatusGone {
		return 0, 0, 0, txRespCapped, nil, io.EOF
	}
	if resp.StatusCode != http.StatusOK {
		return 0, 0, 0, txRespCapped, usedFrames, fmt.Errorf("hydra16 http %d", resp.StatusCode)
	}

	ct := strings.ToLower(resp.Header.Get("Content-Type"))
	if strings.Contains(ct, "text/html") {
		c.decoyHTMLs.Add(1)
		RecordHydra16AnycastPenalty(usedAddr, time.Now())
		if len(c.dialAddrs) > 1 {
			c.advanceDialAddr()
		}
		if c.consecutiveDecoys.Add(1) >= 3 {
			return 0, 0, 0, txRespCapped, usedFrames, io.EOF
		}
		return 0, 0, 0, txRespCapped, usedFrames, errors.New("hydra16 rejected as decoy html")
	}

	c.hasCompletedHTTP.Store(true)
	usedTxCount := len(usedFrames)
	if usedTxCount > 0 {
		c.txFramesSent.Add(int64(usedTxCount))
	}
	if unclamped {
		c.unclampedProbationOK.Add(1)
	}
	if len(respBody) == 0 {
		return 0, 0, usedTxCount, txRespCapped, nil, nil
	}

	rxFrames, err := OpenPWP5HTTPBody(c.keys.S2CHeaderMaskKey, c.keys.S2CDataKey, nonce, respBody)
	if err != nil {
		return 0, 0, usedTxCount, txRespCapped, nil, err
	}
	for _, f := range rxFrames {
		if !c.pushRX(f) {
			return len(rxFrames), len(respBody), usedTxCount, txRespCapped, nil, io.EOF
		}
	}
	c.rxFramesRecv.Add(int64(len(rxFrames)))
	return len(rxFrames), len(respBody), usedTxCount, txRespCapped, nil, nil
}

// CloseIdleHTTPConnections closes idle HTTP keep-alive sockets without canceling the carrier context.
func (c *Hydra16ClientCarrier) CloseIdleHTTPConnections() {
	for _, cl := range []*http.Client{c.h1Client, c.h1UnclampedClient, c.h2Client} {
		if cl != nil && cl.Transport != nil {
			if ic, ok := cl.Transport.(interface{ CloseIdleConnections() }); ok {
				ic.CloseIdleConnections()
			}
		}
	}
}

func (c *Hydra16ClientCarrier) closeTransportsOnly() {
	c.cancel()
	c.drainPreDialPool()
	c.CloseIdleHTTPConnections()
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
