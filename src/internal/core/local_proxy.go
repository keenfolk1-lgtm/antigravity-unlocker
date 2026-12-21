package core

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

var flushDNSCacheFn = FlushWindowsDNSCache

// LocalProxyServer serves HTTP/CONNECT proxy, SOCKS5h TCP+UDP proxy, optional WSL2 bridge,
// Zero-DNS PAC endpoint, /__pixelcore/telemetry, strict Host/Token/CSRF-protected v4 API, and Web-UI.
type LocalProxyServer struct {
	mu          sync.RWMutex
	cfg         *EngineConfig
	matcher     *DomainRuleMatcher
	mux         *MuxManager
	resolver    *DohResolver
	radar       *RouteRadar
	xray        *XRayRunner
	tun          *TUNController
	tunMu        sync.Mutex
	tunStartHook func() error
	tunStopHook  func() error
	manifestVer  int64
	manifestSrc  string

	localToken string

	httpListener      net.Listener
	httpSrv           *http.Server
	socksLn           net.Listener
	wslMu             sync.Mutex
	wslHTTPLn         net.Listener
	wslHTTPSrv        *http.Server
	wslSOCKSLn        net.Listener
	wslBridgeIP       string
	wslHTTPPort       int
	wslSOCKSPort      int
	findWSLBridgeIPFn func() (string, error)
	listenWSLFunc     func(network, address string) (net.Listener, error)

	speedtestClient *http.Client
	speedtestURL    string

	pacRev          atomic.Uint64
	pacCacheMu      sync.Mutex
	pacCacheRev     uint64
	pacCacheHost    string
	pacCacheOAuth   bool
	pacCacheExpiry  int64
	pacCacheJS      string
	activeConns     atomic.Int64
	bytesUp         atomic.Int64
	bytesDown       atomic.Int64
	startedAt       time.Time
	tempExpiryTimer *time.Timer

	onRulesReloaded func(cfg *EngineConfig, pacRev uint64)
	onOAuthHostSeen func(host, proc string)
	oauthGate       oauthNotifyGate
	diagMatrixHook     func(ctx context.Context) DiagMatrixReport
	standaloneHTTPPort int
	standaloneDialCtrl func(network, address string, c syscall.RawConn) error
	stopOnce           sync.Once
	stopCh          chan struct{}
	stopCtx         context.Context
	stopCancel      context.CancelFunc
}

// LocalProxyOptions configures LocalProxyServer startup.
type LocalProxyOptions struct {
	Config          *EngineConfig
	Mux             *MuxManager
	Resolver        *DohResolver
	Headless        bool
	LocalToken      string
	ManifestVer     int64
	ManifestSrc     string
	OnRulesReloaded func(cfg *EngineConfig, pacRev uint64)
	OnOAuthHostSeen func(host, proc string)
}

var oauthTriggerHosts = []string{
	"accounts.google.com",
	"oauth2.googleapis.com",
	"challenges.cloudflare.com",
	"auth.openai.com",
	"auth0.openai.com",
	"clerk.com",
	"workos.com",
	"accounts.youtube.com",
}

// IsOAuthTriggerHost reports whether host belongs to OAuth/Turnstile/AI challenge flows.
func IsOAuthTriggerHost(host string) bool {
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if h == "" {
		return false
	}
	for _, pat := range oauthTriggerHosts {
		if h == pat || strings.HasSuffix(h, "."+pat) {
			return true
		}
	}
	return false
}

const (
	oauthNotifyCooldown   = 2 * time.Second
	oauthNotifyMaxEntries = 256
)

type oauthNotifyGate struct {
	mu      sync.Mutex
	seenAt  map[string]time.Time
	window  time.Duration
	maxSize int
	nowFn   func() time.Time
}

func (g *oauthNotifyGate) allow(host string) bool {
	if g == nil {
		return true
	}
	key := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if key == "" {
		return false
	}
	window := g.window
	if window <= 0 {
		window = oauthNotifyCooldown
	}
	maxSize := g.maxSize
	if maxSize <= 0 {
		maxSize = oauthNotifyMaxEntries
	}
	nowFn := g.nowFn
	if nowFn == nil {
		nowFn = time.Now
	}
	now := nowFn()

	g.mu.Lock()
	defer g.mu.Unlock()
	if prev, ok := g.seenAt[key]; ok && now.Sub(prev) < window {
		return false
	}
	if g.seenAt == nil {
		g.seenAt = make(map[string]time.Time, 16)
	}
	if _, exists := g.seenAt[key]; !exists && len(g.seenAt) >= maxSize {
		for k, ts := range g.seenAt {
			if now.Sub(ts) >= window {
				delete(g.seenAt, k)
			}
		}
		for len(g.seenAt) >= maxSize {
			var oldestK string
			var oldestT time.Time
			first := true
			for k, ts := range g.seenAt {
				if first || ts.Before(oldestT) {
					oldestK = k
					oldestT = ts
					first = false
				}
			}
			if oldestK == "" {
				break
			}
			delete(g.seenAt, oldestK)
		}
	}
	g.seenAt[key] = now
	return true
}

func (s *LocalProxyServer) notifyOAuthHostSeen(host, proc string, remoteAddr net.Addr) {
	if s == nil || s.onOAuthHostSeen == nil || !IsOAuthTriggerHost(host) {
		return
	}
	if !s.oauthGate.allow(host) {
		return
	}
	fn := s.onOAuthHostSeen
	h := host
	p := proc
	httpP, socksP := s.HTTPPort(), s.SOCKSPort()
	go func() {
		if p == "" && remoteAddr != nil {
			_, p = LookupProcessForConnection(remoteAddr, httpP, socksP)
		}
		fn(h, p)
	}()
}

// NewLocalProxyServer initializes the server without starting listeners yet.
func NewLocalProxyServer(opts LocalProxyOptions) *LocalProxyServer {
	cfg := opts.Config
	if cfg == nil {
		cfg = DefaultEngineConfig()
	}
	token := strings.TrimSpace(opts.LocalToken)
	if token == "" {
		token = strings.TrimSpace(os.Getenv("PIXEL_LOCAL_TOKEN"))
	}
	if token == "" {
		var rnd [24]byte
		_, _ = rand.Read(rnd[:])
		token = hex.EncodeToString(rnd[:])
	}

	radar := NewRouteRadar(100)
	matcher := NewDomainRuleMatcher(cfg)

	stopCtx, stopCancel := context.WithCancel(context.Background())
	srv := &LocalProxyServer{
		cfg:               cfg,
		matcher:           matcher,
		mux:               opts.Mux,
		resolver:          opts.Resolver,
		radar:             radar,
		manifestVer:       opts.ManifestVer,
		manifestSrc:       opts.ManifestSrc,
		localToken:        token,
		startedAt:         time.Now(),
		onRulesReloaded:   opts.OnRulesReloaded,
		onOAuthHostSeen:   opts.OnOAuthHostSeen,
		findWSLBridgeIPFn: FindWSLBridgeIP,
		listenWSLFunc:     net.Listen,
		stopCh:            make(chan struct{}),
		stopCtx:           stopCtx,
		stopCancel:        stopCancel,
	}
	initRev := uint64(1)
	if cfg.V2.PACRev > 1 {
		initRev = cfg.V2.PACRev
	}
	srv.pacRev.Store(initRev)
	srv.tun = NewTUNController(TUNOptions{
		ClassifyFn: func(host string) RuleAction {
			return srv.matcher.Classify(host)
		},
		Resolver: opts.Resolver,
		Mux:      opts.Mux,
		Radar:    radar,
		OnOAuthHostSeen: opts.OnOAuthHostSeen,
		IsDirectIPFn: func(ip net.IP) bool {
			return IsPrivateOrReservedIP(ip) || IsRussianIP(ip)
		},
		BypassNodeIPsFn: srv.collectBypassNodeIPs,
		AllowRawVoiceUDPFn: func() bool {
			return false
		},
		CanProxyUDPFn: func() bool {
			return true
		},
	})
	srv.xray = NewXRayRunner(srv.getConfig, opts.Mux, opts.Resolver, radar)
	srv.xray.SetTUNStatusProvider(srv.tunStatusSnapshot)
	if opts.Resolver != nil {
		opts.Resolver.SetDialControlProvider(srv.currentDialControl)
	}
	if opts.Mux != nil {
		opts.Mux.SetDialControlProvider(srv.currentDialControl)
		opts.Mux.SetNetworkChangeHook(func() {
			_ = srv.RefreshTUNPhysicalInterface()
		})
	}
	return srv
}

// CurrentDialControl returns the active TUN physical NIC dial control callback.
func (s *LocalProxyServer) CurrentDialControl() func(network, address string, c syscall.RawConn) error {
	return s.currentDialControl()
}

// RefreshTUNPhysicalInterface re-detects the physical NIC and replaces TUN /32 bypass routes.
func (s *LocalProxyServer) RefreshTUNPhysicalInterface() error {
	if s == nil || s.tun == nil {
		return nil
	}
	return s.tun.RefreshPhysicalInterface()
}

func (s *LocalProxyServer) currentDialControl() func(network, address string, c syscall.RawConn) error {
	if s == nil {
		return nil
	}
	if s.standaloneDialCtrl != nil {
		return s.standaloneDialCtrl
	}
	if s.tun == nil {
		return nil
	}
	return s.tun.PhysicalDialControl()
}

// TUNStatus returns the current Wintun TUN controller status snapshot.
func (s *LocalProxyServer) TUNStatus() TUNStatusSnapshot {
	return s.tunStatusSnapshot()
}

func (s *LocalProxyServer) tunStatusSnapshot() TUNStatusSnapshot {
	if s == nil || s.tun == nil {
		return TUNStatusSnapshot{Status: "stopped", AdapterName: TUNAdapterName}
	}
	return s.tun.Status()
}

func (s *LocalProxyServer) syncTUNState() {
	if s == nil || s.tun == nil {
		return
	}
	s.tunMu.Lock()
	defer s.tunMu.Unlock()

	cfg := s.getConfig()
	want := cfg != nil && cfg.V2.TunMode
	select {
	case <-s.stopCh:
		want = false
	default:
	}

	cur := s.tun.Status()
	if want {
		if !cur.Active {
			if err := s.tun.Start(); err == nil {
				if s.resolver != nil {
					s.resolver.CloseIdleConnections()
				}
				if s.mux != nil {
					s.mux.OnTUNStateChanged()
				}
			} else {
				s.mu.Lock()
				if s.cfg != nil {
					rbCfg := s.cfg.Clone()
					rbCfg.V2.TunMode = false
					rbCfg.ProxyAll = false
					rbCfg.V2.ProxyAll = false
					s.cfg = rbCfg
					if s.matcher != nil {
						s.matcher.UpdateFromConfig(rbCfg)
					}
				}
				s.mu.Unlock()
			}
		}
		return
	}
	if cur.Active || cur.Enabled {
		_ = s.tun.Stop()
		if s.resolver != nil {
			s.resolver.CloseIdleConnections()
		}
		if s.mux != nil {
			s.mux.OnTUNStateChanged()
		}
	}
}

func (s *LocalProxyServer) collectBypassNodeIPs() []net.IP {
	cfg := s.getConfig()
	var hosts []string
	if cfg != nil {
		if cfg.ActiveNode.Host != "" {
			hosts = append(hosts, cfg.ActiveNode.Host)
		}
		for _, n := range cfg.Nodes {
			if n.Host != "" {
				hosts = append(hosts, n.Host)
			}
		}
	}
	hosts = append(hosts, DefaultHost)

	var out []net.IP
	seen := make(map[string]struct{})
	addIP := func(ip net.IP) {
		if ip == nil {
			return
		}
		v4 := ip.To4()
		if v4 == nil {
			return
		}
		key := v4.String()
		if _, ok := seen[key]; ok {
			return
		}
		seen[key] = struct{}{}
		out = append(out, v4)
	}
	for _, cfIP := range defaultCloudflareAnycastFallbackIPs {
		if ip := net.ParseIP(cfIP); ip != nil {
			addIP(ip)
		}
	}
	if cfg != nil {
		for _, vt := range cfg.V5Transports {
			ep := strings.TrimSpace(vt.Endpoint)
			if ep == "" {
				continue
			}
			if h, _, err := net.SplitHostPort(ep); err == nil {
				ep = h
			}
			ep = strings.Trim(ep, "[]")
			if ip := net.ParseIP(ep); ip != nil {
				addIP(ip)
				continue
			}
			if os.Getenv("PIXEL_TEST_LOCAL_SANDBOX") == "1" {
				continue
			}
			if s.resolver != nil {
				rctx, rcancel := context.WithTimeout(context.Background(), 800*time.Millisecond)
				ips, rerr := s.resolver.LookupHost(rctx, ep)
				rcancel()
				if rerr == nil {
					for _, ip := range ips {
						addIP(ip)
					}
					continue
				}
			}
			// DNS-08: do not fall back to plaintext net.DefaultResolver.LookupIPAddr.
		}
	}
	for _, h := range hosts {
		h = strings.TrimSpace(h)
		if h == "" {
			continue
		}
		if ip := net.ParseIP(h); ip != nil {
			addIP(ip)
			continue
		}
		if s.resolver != nil {
			rctx, rcancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
			ips, rerr := s.resolver.LookupHost(rctx, h)
			rcancel()
			if rerr == nil {
				for _, ip := range ips {
					addIP(ip)
				}
			}
		}
	}
	return out
}

func (s *LocalProxyServer) LocalToken() string { return s.localToken }

// ClassifyHost evaluates the live SmartRuleMatcher decision for host.
func (s *LocalProxyServer) ClassifyHost(host string) RuleAction {
	if s == nil || s.matcher == nil {
		return RuleAction{}
	}
	return s.matcher.Classify(host)
}
func (s *LocalProxyServer) PACRev() uint64     { return s.pacRev.Load() }
func (s *LocalProxyServer) WSLBridgeIP() string {
	if s == nil {
		return ""
	}
	s.mu.RLock()
	ip := s.wslBridgeIP
	s.mu.RUnlock()
	return ip
}

// RecentBlockedDomains returns up to limit deduplicated recent SuspectedBlocked domains
// from the RouteRadar ring buffer (newest first).
func (r *RouteRadar) RecentBlockedDomains(limit int) []RouteRadarEntry {
	if r == nil {
		return nil
	}
	if limit <= 0 {
		limit = 3
	}
	all := r.List(0)
	out := make([]RouteRadarEntry, 0, limit)
	seen := make(map[string]struct{}, limit)
	for _, ent := range all {
		if !ent.SuspectedBlocked {
			continue
		}
		dom := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(ent.Domain), "."))
		if dom == "" || net.ParseIP(dom) != nil {
			continue
		}
		if _, dup := seen[dom]; dup {
			continue
		}
		seen[dom] = struct{}{}
		ent.Domain = dom
		out = append(out, ent)
		if len(out) >= limit {
			break
		}
	}
	return out
}

// RecentBlockedDomains returns up to limit deduplicated recent SuspectedBlocked domains
// that are still routed DIRECT (hiding domains the user already added to the tunnel).
func (s *LocalProxyServer) RecentBlockedDomains(limit int) []RouteRadarEntry {
	if s == nil || s.radar == nil {
		return nil
	}
	if limit <= 0 {
		limit = 3
	}
	all := s.radar.List(0)
	matcher := s.siteMatcher()
	out := make([]RouteRadarEntry, 0, limit)
	seen := make(map[string]struct{}, limit)
	for _, ent := range all {
		if !ent.SuspectedBlocked {
			continue
		}
		dom := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(ent.Domain), "."))
		if dom == "" || net.ParseIP(dom) != nil {
			continue
		}
		if _, dup := seen[dom]; dup {
			continue
		}
		if matcher != nil && strings.EqualFold(strings.TrimSpace(matcher.Classify(dom).Action), "PROXY") {
			continue
		}
		seen[dom] = struct{}{}
		ent.Domain = dom
		out = append(out, ent)
		if len(out) >= limit {
			break
		}
	}
	return out
}
func (s *LocalProxyServer) Radar() *RouteRadar     { return s.radar }
func (s *LocalProxyServer) XRay() *XRayRunner      { return s.xray }
func (s *LocalProxyServer) HTTPAddr() string {
	if s.httpListener != nil {
		return s.httpListener.Addr().String()
	}
	return ""
}
func (s *LocalProxyServer) SOCKSAddr() string {
	if s.socksLn != nil {
		return s.socksLn.Addr().String()
	}
	return ""
}
func (s *LocalProxyServer) HTTPPort() int {
	if s.httpListener != nil {
		if ta, ok := s.httpListener.Addr().(*net.TCPAddr); ok {
			return ta.Port
		}
	}
	return s.getConfig().HTTPPort
}
func (s *LocalProxyServer) SOCKSPort() int {
	if s.socksLn != nil {
		if ta, ok := s.socksLn.Addr().(*net.TCPAddr); ok {
			return ta.Port
		}
	}
	return s.getConfig().SOCKSPort
}

// Start binds HTTP/CONNECT + SOCKS5h strictly on 127.0.0.1 and (if enabled) binds WSL2 bridge
// strictly to vEthernet (WSL) 172.16.0.0/12 (NEVER 0.0.0.0).
func (s *LocalProxyServer) Start() error {
	cfg := s.getConfig()
	httpBind := fmt.Sprintf("127.0.0.1:%d", cfg.HTTPPort)
	socksBind := fmt.Sprintf("127.0.0.1:%d", cfg.SOCKSPort)

	httpLn, err := net.Listen("tcp", httpBind)
	if err != nil && cfg.HTTPPort > 0 {
		httpLn, err = net.Listen("tcp", "127.0.0.1:0")
	}
	if err != nil {
		return fmt.Errorf("listen HTTP proxy %s: %w", httpBind, err)
	}
	socksLn, err := net.Listen("tcp", socksBind)
	if err != nil && cfg.SOCKSPort > 0 {
		socksLn, err = net.Listen("tcp", "127.0.0.1:0")
	}
	if err != nil {
		_ = httpLn.Close()
		return fmt.Errorf("listen SOCKS5 proxy %s: %w", socksBind, err)
	}
	s.httpListener = httpLn
	s.socksLn = socksLn

	httpSrv := &http.Server{
		Handler:           http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { s.serveProxyHTTP(w, r, originLoopback) }),
		ReadHeaderTimeout: 10 * time.Second,
	}
	s.mu.Lock()
	s.httpSrv = httpSrv
	s.mu.Unlock()
	go func() { _ = httpSrv.Serve(httpLn) }()
	go s.acceptSOCKSLoopWithOrigin(socksLn, originLoopback)

	if cfg.EnableWSLBridge {
		s.syncWSLBridge()
	}
	if cfg.V2.TunMode {
		go s.syncTUNState()
	}
	return nil
}

// BindWSLBridgeOnIP allows tests or explicit callers to bind WSL listeners on a validated 172.16.0.0/12 IP.
func (s *LocalProxyServer) BindWSLBridgeOnIP(ipStr string, httpPort, socksPort int) error {
	s.wslMu.Lock()
	defer s.wslMu.Unlock()
	return s.bindWSLBridge(ipStr, httpPort, socksPort)
}

func (s *LocalProxyServer) syncWSLBridge() {
	if s == nil {
		return
	}
	s.wslMu.Lock()
	defer s.wslMu.Unlock()

	cfg := s.getConfig()
	want := cfg != nil && cfg.EnableWSLBridge
	select {
	case <-s.stopCh:
		want = false
	default:
	}

	if !want {
		s.unbindWSLBridgeLocked()
		return
	}

	httpPort := s.HTTPPort()
	socksPort := s.SOCKSPort()

	s.mu.RLock()
	alreadyBound := s.wslHTTPLn != nil && s.wslSOCKSLn != nil && s.wslBridgeIP != ""
	s.mu.RUnlock()
	if alreadyBound {
		return
	}

	findFn := s.findWSLBridgeIPFn
	if findFn == nil {
		findFn = FindWSLBridgeIP
	}
	wslIP, wErr := findFn()
	if wErr != nil || wslIP == "" || wslIP == "0.0.0.0" {
		return
	}
	_ = s.bindWSLBridge(wslIP, httpPort, socksPort)
}

func (s *LocalProxyServer) unbindWSLBridgeLocked() {
	s.mu.Lock()
	wHTTP := s.wslHTTPLn
	wHTTPSrv := s.wslHTTPSrv
	wSOCKS := s.wslSOCKSLn
	s.wslHTTPLn = nil
	s.wslHTTPSrv = nil
	s.wslSOCKSLn = nil
	s.wslBridgeIP = ""
	s.wslHTTPPort = 0
	s.wslSOCKSPort = 0
	s.mu.Unlock()

	if wHTTPSrv != nil {
		_ = wHTTPSrv.Close()
	}
	if wHTTP != nil {
		_ = wHTTP.Close()
	}
	if wSOCKS != nil {
		_ = wSOCKS.Close()
	}
}

func (s *LocalProxyServer) bindWSLBridge(ipStr string, httpPort, socksPort int) error {
	ip := net.ParseIP(strings.TrimSpace(ipStr))
	if ip == nil || ip.IsUnspecified() || !isIPIn17216Range(ip) {
		return fmt.Errorf("refusing non-WSL2 bind IP %q (must be 172.16.0.0/12, never 0.0.0.0)", ipStr)
	}
	listenFn := s.listenWSLFunc
	if listenFn == nil {
		listenFn = net.Listen
	}
	wHTTP, err := listenFn("tcp", net.JoinHostPort(ip.String(), strconv.Itoa(httpPort)))
	if err != nil {
		return err
	}
	wSOCKS, err := listenFn("tcp", net.JoinHostPort(ip.String(), strconv.Itoa(socksPort)))
	if err != nil {
		_ = wHTTP.Close()
		return err
	}
	s.unbindWSLBridgeLocked()

	s.mu.Lock()
	s.wslBridgeIP = ip.String()
	s.wslHTTPLn = wHTTP
	s.wslSOCKSLn = wSOCKS
	if ta, ok := wHTTP.Addr().(*net.TCPAddr); ok {
		s.wslHTTPPort = ta.Port
	}
	if ta, ok := wSOCKS.Addr().(*net.TCPAddr); ok {
		s.wslSOCKSPort = ta.Port
	}
	s.mu.Unlock()

	wslSrv := &http.Server{
		Handler:           http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { s.serveProxyHTTP(w, r, originWSL) }),
		ReadHeaderTimeout: 10 * time.Second,
	}
	s.mu.Lock()
	s.wslHTTPSrv = wslSrv
	s.mu.Unlock()
	go func() { _ = wslSrv.Serve(wHTTP) }()
	go s.acceptSOCKSLoopWithOrigin(wSOCKS, originWSL)
	return nil
}

func (s *LocalProxyServer) serverContext() context.Context {
	if s != nil && s.stopCtx != nil {
		return s.stopCtx
	}
	return context.Background()
}

// Close closes all listeners and stops TUN safely.
func (s *LocalProxyServer) Close() {
	s.stopOnce.Do(func() {
		if s.stopCancel != nil {
			s.stopCancel()
		}
		close(s.stopCh)
		s.mu.Lock()
		if s.tempExpiryTimer != nil {
			s.tempExpiryTimer.Stop()
			s.tempExpiryTimer = nil
		}
		httpSrv := s.httpSrv
		s.httpSrv = nil
		s.mu.Unlock()
		s.syncTUNState()
		if httpSrv != nil {
			_ = httpSrv.Close()
		}
		if s.httpListener != nil {
			_ = s.httpListener.Close()
		}
		if s.socksLn != nil {
			_ = s.socksLn.Close()
		}
		s.wslMu.Lock()
		s.unbindWSLBridgeLocked()
		s.wslMu.Unlock()
	})
}

func (s *LocalProxyServer) getConfig() *EngineConfig {
	s.mu.RLock()
	c := s.cfg
	s.mu.RUnlock()
	return c
}

func (s *LocalProxyServer) manifestInfo() (int64, string) {
	s.mu.RLock()
	ver, src := s.manifestVer, s.manifestSrc
	s.mu.RUnlock()
	return ver, src
}

// UpdateManifestDoc atomically clones the latest active config under lock, merges verified
// manifest nodes/pins/SNIs (preserving user rules and PRO UUID), and updates the matcher/PAC.
func (s *LocalProxyServer) UpdateManifestDoc(doc *ManifestDocument, src string) *EngineConfig {
	if doc == nil {
		return nil
	}
	var cb func(*EngineConfig, uint64)
	var rev uint64
	var updated *EngineConfig
	var shouldUpgradeV5 bool

	s.mu.Lock()
	s.manifestVer = doc.Ver
	s.manifestSrc = src
	if s.cfg != nil {
		hadPhantom := hasPhantomTLSConfigured(s.cfg)
		updated = s.cfg.Clone()
		ApplyManifestToConfig(updated, doc)
		s.cfg = updated
		if s.mux != nil {
			s.mux.UpdateConfig(updated)
			if !hadPhantom && hasPhantomTLSConfigured(updated) {
				if aiSess, _ := s.mux.ActivePWP5Session(); aiSess != nil && aiSess.ActiveCarrierName() == "hydra-16" {
					shouldUpgradeV5 = true
				}
			}
		}
		s.matcher.UpdateFromConfig(updated)
		rev = s.pacRev.Add(1)
		cb = s.onRulesReloaded
	}
	s.mu.Unlock()

	if shouldUpgradeV5 && s.mux != nil {
		go s.mux.TryUpgradeFromHydra16ToPhantomTLS()
	}
	if cb != nil && updated != nil {
		cb(updated, rev)
	}
	return updated
}

type listenerOrigin uint8

const (
	originLoopback listenerOrigin = iota
	originWSL
)

func (s *LocalProxyServer) isSelfTarget(host string, port int) bool {
	s.mu.RLock()
	wslIP := s.wslBridgeIP
	wslHTTP := s.wslHTTPPort
	wslSOCKS := s.wslSOCKSPort
	s.mu.RUnlock()

	if port <= 0 {
		return false
	}
	isOwnPort := port == s.HTTPPort() || port == s.SOCKSPort() ||
		(wslHTTP > 0 && port == wslHTTP) || (wslSOCKS > 0 && port == wslSOCKS)
	if !isOwnPort {
		return false
	}
	h := normalizeHostForMatch(host)
	if h == "127.0.0.1" || h == "localhost" || h == "::1" ||
		(wslIP != "" && h == wslIP) {
		return true
	}
	if ip := net.ParseIP(h); ip != nil && (ip.IsLoopback() || ip.IsUnspecified()) {
		return true
	}
	return false
}

func (s *LocalProxyServer) isTargetForbiddenForOrigin(origin listenerOrigin, host string, port int) bool {
	if s.isSelfTarget(host, port) {
		return true
	}
	if origin == originWSL {
		return s.isWSLRestrictedHost(host)
	}
	return false
}

func (s *LocalProxyServer) isWSLRestrictedHost(host string) bool {
	h := normalizeHostForMatch(host)
	if h == "" || h == "localhost" || h == "localhost.localdomain" || h == "::1" || h == "0.0.0.0" || h == "::" {
		return true
	}
	s.mu.RLock()
	wslIP := s.wslBridgeIP
	s.mu.RUnlock()
	if wslIP != "" && h == wslIP {
		return true
	}
	if ip := net.ParseIP(h); ip != nil {
		return s.isWSLRestrictedIP(ip)
	}
	return false
}

func (s *LocalProxyServer) isWSLRestrictedIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	s.mu.RLock()
	wslIP := s.wslBridgeIP
	s.mu.RUnlock()
	if wslIP != "" && ip.String() == wslIP {
		return true
	}
	return ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() || IsPrivateOrReservedIP(ip)
}

func (s *LocalProxyServer) cachedPACJS(proxyHost string) string {
	if proxyHost == "" {
		proxyHost = "127.0.0.1"
	}
	rev := s.pacRev.Load()
	cfg := s.getConfig()
	oauthActive := false
	var expNano int64
	if cfg != nil && len(cfg.TemporaryProxy) > 0 {
		if cfg.TemporaryProxyExpiresAt.IsZero() {
			oauthActive = true
		} else if time.Now().Before(cfg.TemporaryProxyExpiresAt) {
			oauthActive = true
			expNano = cfg.TemporaryProxyExpiresAt.UnixNano()
		}
	}

	s.pacCacheMu.Lock()
	if s.pacCacheJS != "" && s.pacCacheRev == rev && s.pacCacheHost == proxyHost && s.pacCacheOAuth == oauthActive && s.pacCacheExpiry == expNano {
		js := s.pacCacheJS
		s.pacCacheMu.Unlock()
		return js
	}
	s.pacCacheMu.Unlock()

	js := GenerateSmartPACJS(cfg, proxyHost)
	s.pacCacheMu.Lock()
	if s.pacRev.Load() == rev {
		s.pacCacheRev = rev
		s.pacCacheHost = proxyHost
		s.pacCacheOAuth = oauthActive
		s.pacCacheExpiry = expNano
		s.pacCacheJS = js
	}
	s.pacCacheMu.Unlock()
	return js
}

func (s *LocalProxyServer) serveProxyHTTP(w http.ResponseWriter, r *http.Request, origin listenerOrigin) {

	if r.Method == http.MethodConnect {
		chost, cportStr, err := net.SplitHostPort(r.Host)
		cport := 443
		if err != nil {
			chost = r.Host
		} else {
			cport, _ = strconv.Atoi(cportStr)
		}
		if s.isTargetForbiddenForOrigin(origin, chost, cport) {
			http.Error(w, "Forbidden proxy target", http.StatusForbidden)
			return
		}
		s.handleHTTPConnectWithOrigin(w, r, origin)
		return
	}
	if r.URL.IsAbs() {
		ahost := r.URL.Hostname()
		aport := 80
		if p := r.URL.Port(); p != "" {
			aport, _ = strconv.Atoi(p)
		} else if strings.EqualFold(r.URL.Scheme, "https") {
			aport = 443
		}
		if s.isTargetForbiddenForOrigin(origin, ahost, aport) {
			http.Error(w, "Forbidden proxy target", http.StatusForbidden)
			return
		}
		if origin == originWSL && (strings.HasPrefix(r.URL.Path, "/__pixelcore") || r.URL.Path == "/ui" || strings.HasPrefix(r.URL.Path, "/ui/")) {
			http.Error(w, "Forbidden on bridge", http.StatusForbidden)
			return
		}
		s.handleHTTPForwardWithOrigin(w, r, origin)
		return
	}

	path := r.URL.Path

	// WSL2 bridge & LAN share MUST NOT access /__pixelcore/* or /ui local control endpoints.
	if origin == originWSL {
		if path == "/proxy.pac" {
			if isDisallowedPACRequest(r) {
				http.Error(w, "Forbidden", http.StatusForbidden)
				return
			}
			w.Header().Set("Content-Type", "application/x-ns-proxy-autoconfig; charset=utf-8")
			w.Header().Set("X-Content-Type-Options", "nosniff")
			w.Header().Set("Cache-Control", "no-store")
			_, _ = io.WriteString(w, s.cachedPACJS(s.WSLBridgeIP()))
			return
		}
		http.Error(w, "Forbidden on WSL bridge", http.StatusForbidden)
		return
	}
	switch {
	case path == "/proxy.pac":
		if !s.isValidLoopbackHost(r) {
			http.Error(w, "Invalid Host", http.StatusForbidden)
			return
		}
		if isDisallowedPACRequest(r) {
			http.Error(w, "Forbidden", http.StatusForbidden)
			return
		}
		w.Header().Set("Content-Type", "application/x-ns-proxy-autoconfig; charset=utf-8")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = io.WriteString(w, s.cachedPACJS("127.0.0.1"))

	case path == "/__pixelcore/telemetry":
		if !s.isValidLoopbackHost(r) {
			http.Error(w, "Invalid Host", http.StatusForbidden)
			return
		}
		if s.localToken != "" && !s.isAuthorizedLocalAPI(r) {
			http.Error(w, "Unauthorized local API request", http.StatusUnauthorized)
			return
		}
		s.handleLegacyTelemetry(w)

	case strings.HasPrefix(path, "/__pixelcore/v4/"):
		if !s.isValidLoopbackHost(r) {
			http.Error(w, "Invalid Host (DNS rebinding rejected)", http.StatusForbidden)
			return
		}
		if !s.isAuthorizedLocalAPI(r) {
			http.Error(w, "Unauthorized local API request", http.StatusUnauthorized)
			return
		}
		s.handleV4API(w, r)

	default:
		http.NotFound(w, r)
	}
}

func isDisallowedPACRequest(r *http.Request) bool {
	if r == nil {
		return false
	}
	if strings.TrimSpace(r.Header.Get("Origin")) != "" || strings.TrimSpace(r.Header.Get("Referer")) != "" {
		return true
	}
	if strings.EqualFold(strings.TrimSpace(r.Header.Get("Sec-Fetch-Dest")), "script") {
		return true
	}
	if strings.EqualFold(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site")), "cross-site") {
		return true
	}
	return false
}

func (s *LocalProxyServer) isValidLoopbackHost(r *http.Request) bool {
	// Require loopback Host: 127.0.0.1:<port>, localhost:<port>, or [::1]:<port> to block DNS-rebinding attacks
	portStr := strconv.Itoa(s.HTTPPort())
	if r.Host != "127.0.0.1:"+portStr &&
		!strings.EqualFold(r.Host, "localhost:"+portStr) &&
		r.Host != "[::1]:"+portStr {
		return false
	}
	// Verify peer TCP IP is also loopback when coming over real socket
	if r.RemoteAddr != "" {
		host, _, err := net.SplitHostPort(r.RemoteAddr)
		if err == nil {
			ip := net.ParseIP(host)
			if ip == nil || !ip.IsLoopback() {
				return false
			}
		}
	}
	return true
}

func (s *LocalProxyServer) isAuthorizedLocalAPI(r *http.Request) bool {
	tok := r.Header.Get("X-Pixel-Local-Token")
	return tok != "" && subtle.ConstantTimeCompare([]byte(tok), []byte(s.localToken)) == 1
}

func (s *LocalProxyServer) handleLegacyTelemetry(w http.ResponseWriter) {
	cfg := s.getConfig()
	var snap MuxManagerSnapshot
	if s.mux != nil {
		snap = s.mux.Snapshot()
	}
	tier := "FREE"
	if snap.License.Tier != "" {
		tier = strings.ToUpper(snap.License.Tier)
		if tier == "PAID" {
			tier = "PRO"
		}
	} else if !IsTrialOrFreeKey(cfg.ClientUUID) {
		tier = "PRO"
	}
	totalUp := s.bytesUp.Load() + snap.BytesUp
	totalDown := s.bytesDown.Load() + snap.BytesDown
	manifestVer, manifestSrc := s.manifestInfo()
	tunSnap := s.tunStatusSnapshot()
	pwp5Diag := PWP5DiagSnapshot{DPITrace: []string{}, PhantomNegCached: []string{}}
	if s.mux != nil {
		pwp5Diag = s.mux.DiagSnapshot()
	}

	payload := map[string]any{
		"engine":                EngineName,
		"engine_version":        EngineVersion,
		"protocol":              snap.Protocol,
		"region":                cfg.PreferredRegion,
		"manifest_ver":          manifestVer,
		"manifest_src":          manifestSrc,
		"mux_streams":           snap.MuxStreams,
		"udp_assocs":            0,
		"dpi_clienthello_split": cfg.ActiveNode.Frag || cfg.ActiveNode.EnableDpiSplit,
		"dpi_profile":           cfg.V2.DPIProfile,
		"dpi_strategy":          snap.DPIStrategy,
		"anti_freeze_ok":        !snap.Clamped16KB,
		"dpi_escalations":       snap.AutoTunePromotions,
		"doh_upstream":          snap.DoHUpstream,
		"clock_offset_sec":      snap.ClockOffsetSec,
		"license_tier":          tier,
		"days_left":             snap.License.DaysLeft,
		"hours_left":            snap.License.HoursLeft,
		"devices_used":          snap.License.DevicesUsed,
		"devices_max":           snap.License.DevicesMax,
		"speed_mbps":            0.0,
		"latest_version":        EngineVersion,
		"license_error":         snap.LastLicenseError,
		"last_error":            snap.LastConnectError,
		"external_desync":       DetectExternalPacketDesyncTool(),
		"uptime_sec":            int64(time.Since(s.startedAt).Seconds()),
		"active_connections":    s.activeConns.Load(),
		"bytes_up":              totalUp,
		"bytes_down":            totalDown,
		"nodes":                 snap.Nodes,
		// v4 additions
		"utls_profile":       snap.UTLSProfile,
		"standby_node":       snap.StandbyNode,
		"standby_ready":      snap.StandbyReady,
		"failover_count":     snap.FailoverCount,
		"instant_wake_count": snap.InstantWakeCount,
		"pac_rev":            s.pacRev.Load(),
		"ping_ms":            snap.PingMs,
		"wsl_bridge_ip":      s.WSLBridgeIP(),
		"sticky_ai_node":     snap.StickyAINode,
		"ai_migrations":      snap.AIMigrations,
		"media_pool_conns":   snap.MediaPoolConns,
		"tun_mode":           cfg.V2.TunMode,
		"tun_active":         tunSnap.Active,
		"tun_status":         tunSnap.Status,
		"fakeip_entries":     tunSnap.FakeIPEntries,
		"instant_wake":       cfg.IsInstantWakeEnabled(),
		"pwp5_diag":          pwp5Diag,
	}
	writeJSON(w, http.StatusOK, payload)
}

func (s *LocalProxyServer) handleV4API(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/__pixelcore/v4/status":
		if r.Method != http.MethodGet {
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		s.writeV4Status(w)

	case "/__pixelcore/v4/live-routes":
		if r.Method != http.MethodGet {
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		limit := 100
		if q := r.URL.Query().Get("limit"); q != "" {
			if n, err := strconv.Atoi(q); err == nil && n > 0 && n <= 100 {
				limit = n
			}
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":      true,
			"pac_rev": s.pacRev.Load(),
			"entries": s.radar.List(limit),
		})

	case "/__pixelcore/v4/ai-pulse":
		if r.Method != http.MethodGet {
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
		defer cancel()
		writeJSON(w, http.StatusOK, s.xray.QueryAIPulse(ctx))

	case "/__pixelcore/v4/reload-rules":
		if r.Method != http.MethodPost {
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		s.handleReloadRules(w, r)

	case "/__pixelcore/v4/instant-wake":
		if r.Method != http.MethodPost {
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		s.handleInstantWake(w, r)

	case "/__pixelcore/v4/run-xray":
		if r.Method != http.MethodGet && r.Method != http.MethodPost {
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		qFast := strings.TrimSpace(r.URL.Query().Get("fast"))
		fast := qFast == "1" || strings.EqualFold(qFast, "true")
		if fast {
			ctx, cancel := context.WithTimeout(r.Context(), 1350*time.Millisecond)
			defer cancel()
			writeJSON(w, http.StatusOK, s.xray.RunXRayWithOptions(ctx, "", RunXRayOptions{SkipTSPU: true}))
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
		defer cancel()
		writeJSON(w, http.StatusOK, s.xray.RunXRay(ctx))

	case "/__pixelcore/v4/diag-matrix":
		if r.Method != http.MethodGet {
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		s.handleDiagMatrix(w, r)

	case "/__pixelcore/v4/discover-deps":
		if r.Method != http.MethodGet {
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		s.handleDiscoverDeps(w, r)

	case "/__pixelcore/v4/test-site":
		if r.Method != http.MethodGet {
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		s.handleTestSite(w, r)

	case "/__pixelcore/v4/speedtest":
		if r.Method != http.MethodGet && r.Method != http.MethodPost {
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		s.handleSpeedtest(w, r)

	case "/__pixelcore/v4/activate":
		if r.Method != http.MethodPost {
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		s.handleActivateKeyAPI(w, r)

	case "/__pixelcore/v4/events":
		if r.Method != http.MethodGet {
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		s.handleXRayEventsSSE(w, r)

	default:
		http.NotFound(w, r)
	}
}

func (s *LocalProxyServer) writeV4Status(w http.ResponseWriter) {
	cfg := s.getConfig()
	var snap MuxManagerSnapshot
	if s.mux != nil {
		snap = s.mux.Snapshot()
	}
	tier := "FREE"
	if snap.License.Tier != "" {
		tier = strings.ToUpper(snap.License.Tier)
		if tier == "PAID" {
			tier = "PRO"
		}
	} else if !IsTrialOrFreeKey(cfg.ClientUUID) {
		tier = "PRO"
	}
	manifestVer, manifestSrc := s.manifestInfo()
	tunSnap := s.tunStatusSnapshot()
	pwp5Diag := PWP5DiagSnapshot{DPITrace: []string{}, PhantomNegCached: []string{}}
	if s.mux != nil {
		pwp5Diag = s.mux.DiagSnapshot()
	}
	lanIP := ""
	lanSetupURL := ""
	lanPacURL := ""
	lanQRSize := 0
	lanQRBits := ""
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":                    true,
		"engine":                EngineName,
		"engine_version":        EngineVersion,
		"connected":             snap.Connected,
		"protocol":              snap.Protocol,
		"utls_profile":          snap.UTLSProfile,
		"dpi_profile":           cfg.V2.DPIProfile,
		"dpi_strategy":          snap.DPIStrategy,
		"anti_freeze_ok":        !snap.Clamped16KB,
		"dpi_escalations":       snap.AutoTunePromotions,
		"hydra16_resumptions":   snap.Hydra16Resumptions,
		"hydra16_handshakes":    snap.Hydra16Handshakes,
		"hydra16_predial_hits":  snap.Hydra16PreDialHits,
		"hydra16_errs":          snap.Hydra16Errs,
		"hydra16_unclamped":     snap.Hydra16Unclamped,
		"doh_upstream":          snap.DoHUpstream,
		"active_node":           snap.ActiveNode,
		"active_role":           "ai",
		"standby_node":          snap.StandbyNode,
		"standby_ready":         snap.StandbyReady,
		"failover_count":        snap.FailoverCount,
		"instant_wake_count":    snap.InstantWakeCount,
		"last_wake_reason":      snap.LastWakeReason,
		"last_wake_unix":        snap.LastWakeUnix,
		"pac_rev":               s.pacRev.Load(),
		"http_port":             s.HTTPPort(),
		"socks_port":            s.SOCKSPort(),
		"ping_ms":                 snap.PingMs,
		"wsl_bridge_ip":           s.WSLBridgeIP(),
		"lan_sharing":             cfg.EnableLANSharing,
		"lan_proxy_all":           cfg.LANProxyAll,
		"lan_ip":                  lanIP,
		"lan_setup_url":           lanSetupURL,
		"lan_pac_url":             lanPacURL,
		"lan_qr_size":             lanQRSize,
		"lan_qr_bits":             lanQRBits,
		"license_tier":            tier,
		"days_left":             snap.License.DaysLeft,
		"hours_left":            snap.License.HoursLeft,
		"devices_used":          snap.License.DevicesUsed,
		"devices_max":           snap.License.DevicesMax,
		"license_error":         snap.LastLicenseError,
		"last_error":            snap.LastConnectError,
		"external_desync":       DetectExternalPacketDesyncTool(),
		"manifest_ver":          manifestVer,
		"manifest_src":          manifestSrc,
		"uptime_sec":            int64(time.Since(s.startedAt).Seconds()),
		"bytes_up":              s.bytesUp.Load() + snap.BytesUp,
		"bytes_down":            s.bytesDown.Load() + snap.BytesDown,
		"active_connections":    s.activeConns.Load(),
		"categories":            cfg.Categories,
		"custom_proxy_domains":  cfg.CustomProxy,
		"custom_direct_domains": cfg.CustomDirect,
		"proxy_all":             cfg.ProxyAll,
		"sticky_ai_node":        snap.StickyAINode,
		"ai_migrations":         snap.AIMigrations,
		"media_pool_conns":      snap.MediaPoolConns,
		"tun_mode":                cfg.V2.TunMode,
		"tun_active":              tunSnap.Active,
		"tun_status":              tunSnap.Status,
		"tun_last_error":          tunSnap.LastError,
		"is_elevated":             IsProcessElevated(),
		"clock_offset_sec":        snap.ClockOffsetSec,
		"fakeip_entries":          tunSnap.FakeIPEntries,
		"instant_wake":            cfg.IsInstantWakeEnabled(),
		"temporary_proxy_domains": cfg.ActiveTemporaryProxy(time.Now()),
		"pwp5_diag":               pwp5Diag,
	})
}

func (s *LocalProxyServer) handleDiagMatrix(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 4800*time.Millisecond)
	defer cancel()

	s.mu.RLock()
	hook := s.diagMatrixHook
	s.mu.RUnlock()
	if hook != nil {
		writeJSON(w, http.StatusOK, hook(ctx))
		return
	}
	cfg := s.getConfig()
	if s.mux != nil {
	writeJSON(w, http.StatusOK, s.mux.RunDiagMatrix(ctx, cfg, s.resolver, s.currentDialControl()))
		return
	}
	writeJSON(w, http.StatusOK, runDiagMatrixStandalone(ctx, cfg, s.resolver, nil, false, s.currentDialControl()))
}

var (
	discoverDepsTestClient *http.Client
	testSiteDirectClient   *http.Client
	testSiteProxyClient    *http.Client
	testSiteTunnelClient   *http.Client
	testSiteOSLookupIP     func(ctx context.Context, host string) ([]net.IP, error)
	testSiteDoHLookupIP    func(ctx context.Context, host string) ([]net.IP, error)
	discoverDepsAttrRe     = regexp.MustCompile(`(?is)(?:src|href)\s*=\s*["']([^"'<>]+)["']`)
	discoverDepsCssUrlRe   = regexp.MustCompile(`(?is)url\(\s*["']?([^"')<>]+)["']?\s*\)`)
)

func normalizeDiscoverDomain(raw string) (string, bool) {
	d := strings.TrimSpace(strings.ToLower(raw))
	if d == "" {
		return "", false
	}
	if strings.Contains(d, "://") {
		if u, err := url.Parse(d); err == nil {
			d = strings.ToLower(strings.TrimSpace(u.Hostname()))
		}
	} else {
		if idx := strings.IndexAny(d, "/?#"); idx >= 0 {
			d = d[:idx]
		}
		if h, _, err := net.SplitHostPort(d); err == nil {
			d = h
		}
	}
	d = strings.Trim(d, "[]")
	d = strings.TrimSuffix(d, ".")
	if len(d) < 3 || len(d) > 253 || !strings.Contains(d, ".") {
		return "", false
	}
	if net.ParseIP(d) != nil {
		return "", false
	}
	for i := 0; i < len(d); i++ {
		c := d[i]
		if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '-') {
			return "", false
		}
	}
	if isDiscoverPrivateOrIgnoredHost(d) {
		return "", false
	}
	return d, true
}

func isDiscoverPrivateOrIgnoredHost(h string) bool {
	if h == "" || h == "localhost" || strings.HasSuffix(h, ".localhost") ||
		strings.HasSuffix(h, ".local") || strings.HasSuffix(h, ".internal") ||
		strings.HasSuffix(h, ".lan") || strings.HasSuffix(h, ".home") ||
		strings.HasSuffix(h, ".arpa") || strings.HasSuffix(h, ".localdomain") {
		return true
	}
	return false
}

func isDiscoverBlockedSuffixOrAnalytics(h string) bool {
	for _, sfx := range []string{".ru", ".su", ".by", ".xn--p1ai"} {
		if strings.HasSuffix(h, sfx) {
			return true
		}
	}
	for _, ads := range []string{
		"google-analytics.com",
		"googletagmanager.com",
		"doubleclick.net",
		"mc.yandex.ru",
		"facebook.net",
		"hotjar.com",
		"clarity.ms",
	} {
		if h == ads || strings.HasSuffix(h, "."+ads) {
			return true
		}
	}
	return false
}

func (s *LocalProxyServer) handleDiscoverDeps(w http.ResponseWriter, r *http.Request) {
	domain, ok := normalizeDiscoverDomain(r.URL.Query().Get("domain"))
	if !ok {
		writeJSON(w, http.StatusBadRequest, map[string]any{
			"ok":     false,
			"domain": strings.TrimSpace(r.URL.Query().Get("domain")),
			"error":  "invalid domain",
			"deps":   []string{},
		})
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 4500*time.Millisecond)
	defer cancel()

	deps, err := s.discoverSiteDependencies(ctx, domain)
	if deps == nil {
		deps = []string{}
	}
	resp := map[string]any{
		"ok":     err == nil,
		"domain": domain,
		"deps":   deps,
	}
	if err != nil {
		resp["error"] = err.Error()
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *LocalProxyServer) localProxyAddrString() string {
	if p := s.HTTPPort(); p > 0 {
		return fmt.Sprintf("127.0.0.1:%d", p)
	}
	s.mu.RLock()
	ln := s.httpListener
	s.mu.RUnlock()
	if ln != nil {
		return ln.Addr().String()
	}
	if s.standaloneHTTPPort > 0 {
		return fmt.Sprintf("127.0.0.1:%d", s.standaloneHTTPPort)
	}
	return ""
}

func (s *LocalProxyServer) testMuxTLSConfig() *tls.Config {
	rootCAs := getRootCAsFromMux(s.mux)
	insecure := isInsecureTestFromMux(s.mux)
	if rootCAs == nil && !insecure {
		return nil
	}
	return &tls.Config{
		RootCAs:            rootCAs,
		InsecureSkipVerify: insecure,
	}
}

func (s *LocalProxyServer) newLocalProxyHTTPClient(timeout time.Duration) (*http.Client, *http.Transport, error) {
	proxyAddr := s.localProxyAddrString()
	if proxyAddr == "" {
		return nil, nil, errors.New("local proxy listener unavailable")
	}
	tr := &http.Transport{
		Proxy:           http.ProxyURL(&url.URL{Scheme: "http", Host: proxyAddr}),
		TLSClientConfig: s.testMuxTLSConfig(),
	}
	return newSiteProbeHTTPClient(tr, timeout), tr, nil
}

func (s *LocalProxyServer) newForcedTunnelHTTPClient(timeout time.Duration) (*http.Client, *http.Transport, error) {
	if s.mux == nil || s.mux.isStopped() {
		return nil, nil, errors.New("engine stopped")
	}
	tr := &http.Transport{
		TLSClientConfig: s.testMuxTLSConfig(),
		DialContext: func(dctx context.Context, network, addr string) (net.Conn, error) {
			host, portStr, err := net.SplitHostPort(addr)
			if err != nil {
				host = addr
				portStr = "443"
			}
			portNum := 443
			if portStr != "" {
				if p, pErr := strconv.Atoi(portStr); pErr == nil && p > 0 && p <= 65535 {
					portNum = p
				}
			}
			if s.isSelfTarget(host, portNum) {
				return nil, fmt.Errorf("blocked proxy target %s:%d", host, portNum)
			}
			conn, _, dialErr := s.mux.OpenStreamWithPayload(dctx, "media", host, portNum, nil)
			return conn, dialErr
		},
	}
	return newSiteProbeHTTPClient(tr, timeout), tr, nil
}

func isFakeIPv4(ip net.IP) bool {
	if ip == nil {
		return false
	}
	v4 := ip.To4()
	return v4 != nil && v4[0] == 198 && (v4[1] == 18 || v4[1] == 19)
}

func isSinkholeOrNonPublicIP(ip net.IP, tunActive bool) bool {
	if ip == nil {
		return false
	}
	if tunActive && isFakeIPv4(ip) {
		return false
	}
	return ip.IsLoopback() || ip.IsUnspecified() || ip.IsPrivate() ||
		ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || IsPrivateOrReservedIP(ip)
}

// DetectDNSPoisoning compares OS DNS results against DoH to detect genuine ISP DNS poisoning
// (NXDOMAIN sinkhole, bogus/private/loopback IPs, or Russian block-page stub IPs) while
// avoiding false positives on normal CDN geo-steering or PixelTunnel's own TUN FakeIP range.
func DetectDNSPoisoning(domain string, osIPs []net.IP, osErr error, dohIPs []net.IP, tunActive bool, directFailed bool) (bool, string) {
	var firstDoHPublic string
	dohHasRU := false
	for _, ip := range dohIPs {
		if ip == nil || isSinkholeOrNonPublicIP(ip, false) {
			continue
		}
		if firstDoHPublic == "" {
			firstDoHPublic = ip.String()
		}
		if IsRussianIP(ip) {
			dohHasRU = true
		}
	}
	if firstDoHPublic == "" {
		return false, ""
	}

	if tunActive && len(osIPs) > 0 {
		allFake := true
		for _, ip := range osIPs {
			if !isFakeIPv4(ip) {
				allFake = false
				break
			}
		}
		if allFake {
			return false, ""
		}
	}

	if osErr != nil || len(osIPs) == 0 {
		var dnsErr *net.DNSError
		if osErr != nil && !errors.As(osErr, &dnsErr) {
			return false, ""
		}
		if dnsErr != nil && !dnsErr.IsNotFound {
			return false, ""
		}
		return true, fmt.Sprintf("OS DNS не разрешил домен (DoH: %s)", firstDoHPublic)
	}

	allOSRU := true
	for _, ip := range osIPs {
		if ip == nil {
			continue
		}
		if isSinkholeOrNonPublicIP(ip, tunActive) {
			return true, fmt.Sprintf("OS DNS вернул заглушку %s вместо %s", ip.String(), firstDoHPublic)
		}
		if !IsRussianIP(ip) {
			allOSRU = false
		}
	}

	if allOSRU && !dohHasRU && !IsRUEcosystemDomain(domain) && directFailed {
		return true, fmt.Sprintf("OS DNS вернул РФ IP-заглушку %s вместо %s", osIPs[0].String(), firstDoHPublic)
	}
	return false, ""
}

// DetectSiteGeoOrChallenge classifies HTTP 403/451 responses and Cloudflare Challenge pages
// that indicate the exit node IP is geo-blocked or challenged by the target service.
func DetectSiteGeoOrChallenge(status int, hdr http.Header, body []byte) (bool, string) {
	if status == http.StatusUnavailableForLegalReasons {
		return true, "HTTP 451 (гео-блок)"
	}
	if hdr != nil && strings.EqualFold(strings.TrimSpace(hdr.Get("Cf-Mitigated")), "challenge") {
		return true, fmt.Sprintf("HTTP %d (Cloudflare Challenge)", status)
	}
	if len(body) > 0 {
		scan := body
		if len(scan) > 64*1024 {
			scan = scan[:64*1024]
		}
		low := strings.ToLower(string(scan))
		if strings.Contains(low, "/cdn-cgi/challenge-platform/") ||
			strings.Contains(low, "cf-browser-verification") ||
			strings.Contains(low, "attention required! | cloudflare") ||
			(strings.Contains(low, "just a moment") && strings.Contains(low, "cloudflare")) ||
			(strings.Contains(low, "checking your browser") && strings.Contains(low, "cloudflare")) {
			return true, fmt.Sprintf("HTTP %d (Cloudflare Challenge)", status)
		}
	}
	if status == http.StatusForbidden {
		return true, "HTTP 403 (гео-блок / WAF)"
	}
	return false, ""
}

func (s *LocalProxyServer) newDirectOSDNSHTTPClient(timeout time.Duration, initialDomain string, osIPs []net.IP, tunActive bool) (*http.Client, *http.Transport, error) {
	tr := &http.Transport{
		Proxy:           nil,
		TLSClientConfig: s.testMuxTLSConfig(),
		DialContext: func(dctx context.Context, network, addr string) (net.Conn, error) {
			host, portStr, err := net.SplitHostPort(addr)
			if err != nil {
				host = addr
				portStr = "443"
			}
			portNum := 443
			if portStr != "" {
				if p, pErr := strconv.Atoi(portStr); pErr == nil && p > 0 && p <= 65535 {
					portNum = p
				}
			}
			if s.isSelfTarget(host, portNum) {
				return nil, fmt.Errorf("blocked target %s:%d", host, portNum)
			}
			dialHost := host
			if net.ParseIP(host) == nil {
				var resolved []net.IP
				if strings.EqualFold(strings.TrimSuffix(host, "."), strings.TrimSuffix(initialDomain, ".")) && len(osIPs) > 0 {
					resolved = osIPs
				} else {
					addrs, rErr := net.DefaultResolver.LookupIPAddr(dctx, host)
					if rErr != nil || len(addrs) == 0 {
						if rErr == nil {
							rErr = errors.New("os dns returned no addresses")
						}
						return nil, rErr
					}
					resolved = make([]net.IP, 0, len(addrs))
					for _, a := range addrs {
						if a.IP != nil {
							resolved = append(resolved, a.IP)
						}
					}
				}
				var chosen net.IP
				for _, ip := range resolved {
					if ip == nil {
						continue
					}
					if s.isSelfTarget(ip.String(), portNum) {
						return nil, fmt.Errorf("os dns resolved to local proxy %s:%d", ip.String(), portNum)
					}
					if tunActive && isFakeIPv4(ip) {
						continue
					}
					if ip.IsLoopback() || ip.IsUnspecified() {
						return nil, fmt.Errorf("os dns sinkhole ip %s", ip.String())
					}
					if chosen == nil {
						chosen = ip
					}
				}
				if chosen == nil {
					return nil, fmt.Errorf("os dns returned no routable address for %s", host)
				}
				dialHost = chosen.String()
			}
			return (&net.Dialer{
				Timeout: timeout,
				Control: s.currentDialControl(),
			}).DialContext(dctx, network, net.JoinHostPort(dialHost, strconv.Itoa(portNum)))
		},
	}
	return newSiteProbeHTTPClient(tr, timeout), tr, nil
}

func newSiteProbeHTTPClient(tr http.RoundTripper, timeout time.Duration) *http.Client {
	return &http.Client{
		Timeout:   timeout,
		Transport: tr,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 3 {
				return errors.New("too many redirects")
			}
			return nil
		},
	}
}

type siteProbeOutcome struct {
	ok         bool
	status     int
	ms         int64
	errStr     string
	finalHost  string
	body       []byte
	geoBlocked bool
	geoReason  string
}

func isTestSiteHTTPHealthy(status int) bool {
	return status >= 100 && status <= 499 && status != 403 && status != 451
}

func probeSiteHTTP(ctx context.Context, cl *http.Client, domain string) siteProbeOutcome {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+domain+"/", nil)
	if err != nil {
		return siteProbeOutcome{errStr: err.Error()}
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")
	req.Header.Set("Accept", "text/html,application/xhtml+xml")

	t0 := time.Now()
	resp, err := cl.Do(req)
	ms := time.Since(t0).Milliseconds()
	if err != nil {
		return siteProbeOutcome{ms: ms, errStr: err.Error()}
	}
	defer resp.Body.Close()

	finalHost := ""
	if resp.Request != nil && resp.Request.URL != nil {
		fh := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(resp.Request.URL.Hostname()), "."))
		fh = strings.Trim(fh, "[]")
		if fh != "" {
			finalHost = fh
		}
	}
	body, rErr := io.ReadAll(io.LimitReader(resp.Body, 256<<10))
	geoBlocked, geoReason := DetectSiteGeoOrChallenge(resp.StatusCode, resp.Header, body)
	ok := isTestSiteHTTPHealthy(resp.StatusCode) && !geoBlocked
	errStr := ""
	if geoBlocked {
		errStr = geoReason
	} else if !ok {
		errStr = fmt.Sprintf("HTTP %d", resp.StatusCode)
	} else if rErr != nil && len(body) == 0 {
		errStr = rErr.Error()
	}
	return siteProbeOutcome{
		ok:         ok,
		status:     resp.StatusCode,
		ms:         ms,
		errStr:     errStr,
		finalHost:  finalHost,
		body:       body,
		geoBlocked: geoBlocked,
		geoReason:  geoReason,
	}
}

func (s *LocalProxyServer) siteMatcher() *DomainRuleMatcher {
	if s.matcher != nil {
		return s.matcher
	}
	return NewDomainRuleMatcher(s.getConfig())
}

func (s *LocalProxyServer) extractFilteredDeps(domain, finalHost string, body []byte) []string {
	if len(body) == 0 {
		return []string{}
	}
	matcher := s.siteMatcher()
	base := finalHost
	if base == "" {
		base = domain
	}
	rawDeps := extractDiscoverDepsFromHTML(base, body, func(host string) bool {
		if domain != "" && (host == domain || strings.HasSuffix(host, "."+domain)) {
			return true
		}
		act := matcher.Classify(host)
		return strings.EqualFold(strings.TrimSpace(act.Action), "PROXY")
	})
	if rawDeps == nil {
		return []string{}
	}
	return rawDeps
}

func (s *LocalProxyServer) discoverSiteDependencies(ctx context.Context, domain string) ([]string, error) {
	matcher := s.siteMatcher()
	decision := matcher.Classify(domain)
	useForcedTunnel := !strings.EqualFold(strings.TrimSpace(decision.Action), "PROXY") && s.mux != nil && !s.mux.isStopped()

	cl := discoverDepsTestClient
	var ownedTransport *http.Transport
	if cl == nil {
		var err error
		if useForcedTunnel {
			cl, ownedTransport, err = s.newForcedTunnelHTTPClient(4 * time.Second)
		} else {
			cl, ownedTransport, err = s.newLocalProxyHTTPClient(4 * time.Second)
		}
		if err != nil {
			return []string{}, err
		}
	}
	if ownedTransport != nil {
		defer ownedTransport.CloseIdleConnections()
	}

	probe := probeSiteHTTP(ctx, cl, domain)
	if probe.status == 0 && probe.errStr != "" {
		return []string{}, errors.New(probe.errStr)
	}
	return s.extractFilteredDeps(domain, probe.finalHost, probe.body), nil
}

// TestSiteResponse holds the 3-stage honest site probe verdict (OS DNS vs DoH,
// Direct via OS DNS vs Tunnel, and 403/451/CF Challenge geo-block detection).
type TestSiteResponse struct {
	OK                bool     `json:"ok"`
	Domain            string   `json:"domain"`
	FinalHost         string   `json:"final_host"`
	PACRoute          string   `json:"pac_route"`
	PACRule           string   `json:"pac_rule"`
	PACRole           string   `json:"pac_role"`
	TUNActive         bool     `json:"tun_active"`
	OSDNSOK           bool     `json:"os_dns_ok"`
	OSDNSIPs          []string `json:"os_dns_ips"`
	OSDNSErr          string   `json:"os_dns_err,omitempty"`
	DohOK             bool     `json:"doh_ok"`
	DohIPs            []string `json:"doh_ips"`
	DNSPoisoned       bool     `json:"dns_poisoned"`
	DNSPoisonReason   string   `json:"dns_poison_reason,omitempty"`
	DirectOK          bool     `json:"direct_ok"`
	DirectStatus      int      `json:"direct_status"`
	DirectMs          int64    `json:"direct_ms"`
	DirectErr         string   `json:"direct_err"`
	ProxyOK           bool     `json:"proxy_ok"`
	ProxyStatus       int      `json:"proxy_status"`
	ProxyMs           int64    `json:"proxy_ms"`
	ProxyErr          string   `json:"proxy_err"`
	TunnelOK          bool     `json:"tunnel_ok"`
	TunnelStatus      int      `json:"tunnel_status"`
	TunnelMs          int64    `json:"tunnel_ms"`
	TunnelErr         string   `json:"tunnel_err"`
	GeoBlockedOnNode  bool     `json:"geo_blocked_on_node"`
	GeoBlockReason    string   `json:"geo_block_reason,omitempty"`
	ActiveNode        string   `json:"active_node,omitempty"`
	ActiveRegion      string   `json:"active_region,omitempty"`
	Deps              []string `json:"deps"`
	VerdictCode       string   `json:"verdict_code"`
	VerdictRu         string   `json:"verdict_ru"`
	RecommendedAction string   `json:"recommended_action,omitempty"`
	CanAddToTunnel    bool     `json:"can_add_to_tunnel"`
}

func dedupeIPStrings(ips []net.IP, maxCount int) []string {
	if len(ips) == 0 {
		return []string{}
	}
	out := make([]string, 0, len(ips))
	seen := make(map[string]struct{}, len(ips))
	for _, ip := range ips {
		if ip == nil {
			continue
		}
		sIP := ip.String()
		if _, dup := seen[sIP]; dup {
			continue
		}
		seen[sIP] = struct{}{}
		out = append(out, sIP)
		if maxCount > 0 && len(out) >= maxCount {
			break
		}
	}
	return out
}

// SiteEvalOptions configures standalone site evaluation when LocalProxyServer is stopped or called from diag.
type SiteEvalOptions struct {
	CustomDomains []string
	BypassHosts   []string
	TUNActive     bool
	HTTPProxyPort int
	Resolver      *DohResolver
	DialControl   func(network, address string, c syscall.RawConn) error
}

// EvaluateSiteStandalone executes the 3-stage honest site check (OS DNS vs DoH, Direct via OS DNS,
// optional local HTTP proxy check, and geo/CF challenge detection) without requiring an active LocalProxyServer.
func EvaluateSiteStandalone(parentCtx context.Context, rawDomain string, opts SiteEvalOptions) (TestSiteResponse, error) {
	cfg := DefaultEngineConfig()
	cfg.CustomProxy = append([]string(nil), opts.CustomDomains...)
	cfg.CustomDirect = append([]string(nil), opts.BypassHosts...)
	matcher := NewDomainRuleMatcher(cfg)
	srv := &LocalProxyServer{
		cfg:                cfg,
		matcher:            matcher,
		resolver:           opts.Resolver,
		standaloneHTTPPort: opts.HTTPProxyPort,
		standaloneDialCtrl: opts.DialControl,
	}
	return srv.evaluateSiteWithOpts(parentCtx, rawDomain, opts.TUNActive, opts.HTTPProxyPort > 0, false)
}

// EvaluateSite executes the 3-stage honest site check (OS DNS vs DoH, Direct via OS DNS vs Tunnel,
// and 403/451/CF Challenge geo-block detection) and returns structured diagnostics plus companion deps.
func (s *LocalProxyServer) EvaluateSite(parentCtx context.Context, rawDomain string) (TestSiteResponse, error) {
	tunSnap := s.tunStatusSnapshot()
	engineRunning := s.mux != nil && !s.mux.isStopped()
	return s.evaluateSiteWithOpts(parentCtx, rawDomain, tunSnap.Active, engineRunning, true)
}

func (s *LocalProxyServer) evaluateSiteWithOpts(parentCtx context.Context, rawDomain string, tunActive bool, useProxy bool, useForcedTunnel bool) (TestSiteResponse, error) {
	domain, ok := normalizeDiscoverDomain(rawDomain)
	if !ok {
		return TestSiteResponse{OK: false, Domain: strings.TrimSpace(rawDomain)}, errors.New("invalid domain")
	}

	ctx, cancel := context.WithTimeout(parentCtx, 6500*time.Millisecond)
	defer cancel()

	matcher := s.siteMatcher()
	decision := matcher.Classify(domain)
	pacRoute := strings.ToUpper(strings.TrimSpace(decision.Action))
	if pacRoute == "" {
		pacRoute = "DIRECT"
	}
	engineRunning := useProxy
	var muxSnap MuxManagerSnapshot
	if s.mux != nil {
		muxSnap = s.mux.Snapshot()
	}
	isRU := IsRUEcosystemDomain(domain) ||
		decision.Rule == "direct_tld" ||
		decision.Rule == "direct_builtin" ||
		decision.Rule == "ru_cidr"

	var (
		osDNSOK   bool
		osRawIPs  []net.IP
		osDNSIPs  = []string{}
		osDNSErr  error
		dohOK     bool
		dohRawIPs []net.IP
		dohIPs    = []string{}
		dohAllRU  bool
		directRes siteProbeOutcome
		proxyRes  siteProbeOutcome
		tunnelRes siteProbeOutcome
	)

	osDNSDone := make(chan struct{})
	var wg sync.WaitGroup

	// 1a. OS DNS lookup (system resolver — never DoH — so ISP DNS poisoning is detected honestly)
	wg.Add(1)
	go func() {
		defer wg.Done()
		defer close(osDNSDone)
		dCtx, dCancel := context.WithTimeout(ctx, 1800*time.Millisecond)
		defer dCancel()
		if testSiteOSLookupIP != nil {
			ips, err := testSiteOSLookupIP(dCtx, domain)
			osRawIPs = ips
			osDNSErr = err
		} else {
			addrs, err := net.DefaultResolver.LookupIPAddr(dCtx, domain)
			osDNSErr = err
			if err == nil && len(addrs) > 0 {
				osRawIPs = make([]net.IP, 0, len(addrs))
				for _, a := range addrs {
					if a.IP != nil {
						osRawIPs = append(osRawIPs, a.IP)
					}
				}
			}
		}
		if osDNSErr == nil && len(osRawIPs) > 0 {
			osDNSOK = true
			osDNSIPs = dedupeIPStrings(osRawIPs, 8)
		}
	}()

	// 1b. DoH lookup (authoritative reference against OS DNS)
	wg.Add(1)
	go func() {
		defer wg.Done()
		dCtx, dCancel := context.WithTimeout(ctx, 1800*time.Millisecond)
		defer dCancel()
		var ips []net.IP
		var err error
		if testSiteDoHLookupIP != nil {
			ips, err = testSiteDoHLookupIP(dCtx, domain)
		} else if s.resolver != nil {
			ips, err = s.resolver.LookupHost(dCtx, domain)
		} else {
			return
		}
		if err == nil && len(ips) > 0 {
			dohOK = true
			dohRawIPs = ips
			allRU := true
			for _, ip := range ips {
				if ip != nil && !IsRussianIP(ip) {
					allRU = false
					break
				}
			}
			dohIPs = dedupeIPStrings(ips, 8)
			dohAllRU = allRU && len(dohIPs) > 0
		}
	}()

	// 2. Direct probe strictly via OS-resolved IP (NOT DoH!), bounded 2.2s
	wg.Add(1)
	go func() {
		defer wg.Done()
		select {
		case <-osDNSDone:
		case <-ctx.Done():
			directRes = siteProbeOutcome{errStr: ctx.Err().Error()}
			return
		}
		dCtx, dCancel := context.WithTimeout(ctx, 2200*time.Millisecond)
		defer dCancel()
		cl := testSiteDirectClient
		var tr *http.Transport
		if cl == nil {
			if osDNSErr != nil || len(osRawIPs) == 0 {
				if osDNSErr != nil {
					directRes = siteProbeOutcome{errStr: "OS DNS: " + osDNSErr.Error()}
				} else {
					directRes = siteProbeOutcome{errStr: "OS DNS returned no addresses"}
				}
				return
			}
			var err error
			cl, tr, err = s.newDirectOSDNSHTTPClient(2200*time.Millisecond, domain, osRawIPs, tunActive)
			if err != nil {
				directRes = siteProbeOutcome{errStr: err.Error()}
				return
			}
		}
		if tr != nil {
			defer tr.CloseIdleConnections()
		}
		directRes = probeSiteHTTP(dCtx, cl, domain)
	}()

	// 3. Proxy probe via local 127.0.0.1:HTTPPort
	wg.Add(1)
	go func() {
		defer wg.Done()
		if !engineRunning {
			proxyRes = siteProbeOutcome{errStr: "engine stopped"}
			return
		}
		pCtx, pCancel := context.WithTimeout(ctx, 3500*time.Millisecond)
		defer pCancel()
		cl := testSiteProxyClient
		var tr *http.Transport
		if cl == nil {
			var err error
			cl, tr, err = s.newLocalProxyHTTPClient(3500 * time.Millisecond)
			if err != nil {
				proxyRes = siteProbeOutcome{errStr: err.Error()}
				return
			}
		}
		if tr != nil {
			defer tr.CloseIdleConnections()
		}
		proxyRes = probeSiteHTTP(pCtx, cl, domain)
	}()

	// 4. Forced tunnel probe via s.mux when PAC route != PROXY
	if useForcedTunnel && pacRoute != "PROXY" {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if !engineRunning || s.mux == nil {
				tunnelRes = siteProbeOutcome{errStr: "engine stopped"}
				return
			}
			tCtx, tCancel := context.WithTimeout(ctx, 4000*time.Millisecond)
			defer tCancel()
			cl := testSiteTunnelClient
			var tr *http.Transport
			if cl == nil {
				var err error
				cl, tr, err = s.newForcedTunnelHTTPClient(4000 * time.Millisecond)
				if err != nil {
					tunnelRes = siteProbeOutcome{errStr: err.Error()}
					return
				}
			}
			if tr != nil {
				defer tr.CloseIdleConnections()
			}
			tunnelRes = probeSiteHTTP(tCtx, cl, domain)
		}()
	} else if !engineRunning {
		tunnelRes = siteProbeOutcome{errStr: "engine stopped"}
	}

	wg.Wait()

	if dohAllRU && pacRoute != "PROXY" {
		isRU = true
	}

	effTunnel := tunnelRes
	if pacRoute == "PROXY" {
		effTunnel = proxyRes
	}

	dnsPoisoned, dnsPoisonReason := DetectDNSPoisoning(domain, osRawIPs, osDNSErr, dohRawIPs, tunActive, !directRes.ok || directRes.geoBlocked)
	if tunActive {
		// In TUN mode OS DNS queries Wintun FakeIP/DoH directly, so OS-vs-DoH comparison is unreliable.
		dnsPoisoned = false
		dnsPoisonReason = ""
	}
	geoBlockedOnNode := engineRunning && effTunnel.geoBlocked
	geoBlockReason := ""
	if geoBlockedOnNode {
		geoBlockReason = effTunnel.geoReason
	}

	finalHost := domain
	switch {
	case pacRoute != "PROXY" && tunnelRes.finalHost != "":
		finalHost = tunnelRes.finalHost
	case proxyRes.finalHost != "":
		finalHost = proxyRes.finalHost
	case directRes.finalHost != "":
		finalHost = directRes.finalHost
	}

	var htmlForDeps []byte
	switch {
	case pacRoute != "PROXY" && tunnelRes.ok && len(tunnelRes.body) > 0:
		htmlForDeps = tunnelRes.body
	case pacRoute == "PROXY" && proxyRes.ok && len(proxyRes.body) > 0:
		htmlForDeps = proxyRes.body
	case !isRU && directRes.ok && len(directRes.body) > 0:
		htmlForDeps = directRes.body
	}
	deps := s.extractFilteredDeps(domain, finalHost, htmlForDeps)

	activeNode := strings.TrimSpace(muxSnap.ActiveNode)
	activeRegion := ""
	cfgSnap := s.getConfig()
	if cfgSnap != nil {
		if activeNode != "" {
			for _, n := range cfgSnap.Nodes {
				if strings.EqualFold(strings.TrimSpace(n.Name), activeNode) && strings.TrimSpace(n.Region) != "" {
					activeRegion = strings.ToUpper(strings.TrimSpace(n.Region))
					break
				}
			}
		}
		if activeRegion == "" && strings.TrimSpace(cfgSnap.ActiveNode.Region) != "" {
			activeRegion = strings.ToUpper(strings.TrimSpace(cfgSnap.ActiveNode.Region))
		}
	}
	nodeLabel := activeRegion
	if nodeLabel == "" {
		nodeLabel = activeNode
	}
	if nodeLabel == "" {
		nodeLabel = "текущий узел"
	}

	var verdictCode, verdictRu, recommendedAction string
	var canAddToTunnel bool

	switch {
	case !engineRunning:
		verdictCode = "ENGINE_STOPPED"
		verdictRu = "Туннель выключен — запустите подключение, чтобы проверить сайт через обход."
		recommendedAction = "connect"
		canAddToTunnel = false

	case geoBlockedOnNode:
		verdictCode = "GEO_403_NODE"
		verdictRu = fmt.Sprintf("403 Гео / CF-блок на узле %s (%s) — смените узел выхода.", nodeLabel, geoBlockReason)
		recommendedAction = "switch_node"
		canAddToTunnel = false

	case pacRoute == "PROXY":
		if proxyRes.ok {
			verdictCode = "TUNNEL_OK"
			verdictRu = "Сайт уже настроен через туннель и открывается нормально."
			canAddToTunnel = false
		} else {
			if directRes.ok || (!muxSnap.Connected && muxSnap.LastConnectError != "") {
				verdictCode = "TUNNEL_STALLED"
				verdictRu = "Сайт должен идти через туннель, но соединение через туннель не прошло — нажмите «Починить всё» или смените узел."
				recommendedAction = "autofix"
			} else {
				verdictCode = "SITE_UNREACHABLE_BOTH"
				verdictRu = "Сайт не открывается ни напрямую, ни через туннель — проверьте адрес или доступность сервиса."
			}
			canAddToTunnel = false
		}

	default:
		switch {
		case dnsPoisoned:
			verdictCode = "DNS_POISONED"
			if effTunnel.ok {
				verdictRu = fmt.Sprintf("DNS-подмена у провайдера (%s), но сайт открывается через туннель — добавьте его в обход.", dnsPoisonReason)
			} else {
				verdictRu = fmt.Sprintf("DNS-подмена у провайдера (%s) — добавьте сайт в обход.", dnsPoisonReason)
			}
			recommendedAction = "add_domain"
			canAddToTunnel = true
		case (!directRes.ok || directRes.geoBlocked) && effTunnel.ok:
			verdictCode = "DIRECT_BLOCKED"
			verdictRu = "Прямой доступ заблокирован (Блок ТСПУ / регион), но сайт загружается через туннель — добавьте его в обход."
			recommendedAction = "add_domain"
			canAddToTunnel = true
		case directRes.ok && isRU:
			verdictCode = "DIRECT_OK_RU"
			verdictRu = "Российский сайт — идёт напрямую без туннеля и открывается нормально."
			canAddToTunnel = false
		case directRes.ok:
			verdictCode = "DIRECT_OK"
			verdictRu = "Сайт идёт напрямую (без туннеля) и открывается нормально."
			canAddToTunnel = effTunnel.ok
		default:
			verdictCode = "SITE_UNREACHABLE_BOTH"
			verdictRu = "Сайт не открывается ни напрямую, ни через туннель — проверьте адрес или доступность сервиса."
			canAddToTunnel = false
		}
	}

	osErrStr := ""
	if osDNSErr != nil {
		osErrStr = osDNSErr.Error()
	}

	return TestSiteResponse{
		OK:                true,
		Domain:            domain,
		FinalHost:         finalHost,
		PACRoute:          pacRoute,
		PACRule:           decision.Rule,
		PACRole:           decision.Role,
		TUNActive:         tunActive,
		OSDNSOK:           osDNSOK,
		OSDNSIPs:          osDNSIPs,
		OSDNSErr:          osErrStr,
		DohOK:             dohOK,
		DohIPs:            dohIPs,
		DNSPoisoned:       dnsPoisoned,
		DNSPoisonReason:   dnsPoisonReason,
		DirectOK:          directRes.ok,
		DirectStatus:      directRes.status,
		DirectMs:          directRes.ms,
		DirectErr:         directRes.errStr,
		ProxyOK:           proxyRes.ok,
		ProxyStatus:       proxyRes.status,
		ProxyMs:           proxyRes.ms,
		ProxyErr:          proxyRes.errStr,
		TunnelOK:          tunnelRes.ok,
		TunnelStatus:      tunnelRes.status,
		TunnelMs:          tunnelRes.ms,
		TunnelErr:         tunnelRes.errStr,
		GeoBlockedOnNode:  geoBlockedOnNode,
		GeoBlockReason:    geoBlockReason,
		ActiveNode:        activeNode,
		ActiveRegion:      activeRegion,
		Deps:              deps,
		VerdictCode:       verdictCode,
		VerdictRu:         verdictRu,
		RecommendedAction: recommendedAction,
		CanAddToTunnel:    canAddToTunnel,
	}, nil
}

func (s *LocalProxyServer) handleTestSite(w http.ResponseWriter, r *http.Request) {
	res, err := s.EvaluateSite(r.Context(), r.URL.Query().Get("domain"))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{
			"ok":     false,
			"domain": res.Domain,
			"error":  err.Error(),
		})
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *LocalProxyServer) handleSpeedtest(w http.ResponseWriter, r *http.Request) {
	reqBytes := int64(5000000)
	if q := strings.TrimSpace(r.URL.Query().Get("bytes")); q != "" {
		if n, err := strconv.ParseInt(q, 10, 64); err == nil {
			reqBytes = n
		}
	}
	if reqBytes < 500000 {
		reqBytes = 500000
	} else if reqBytes > 10000000 {
		reqBytes = 10000000
	}

	ctx, cancel := context.WithTimeout(r.Context(), 12*time.Second)
	defer cancel()

	cl := s.speedtestClient
	var tr *http.Transport
	if cl == nil {
		if s.mux == nil || s.mux.isStopped() {
			writeJSON(w, http.StatusOK, map[string]any{
				"ok":            false,
				"download_mbps": 0.0,
				"ttfb_ms":       0,
				"bytes_read":    0,
				"elapsed_ms":    0,
				"grade":         "stopped",
				"verdict_ru":    "Туннель не запущен — нажмите «Запустить» для замера скорости",
				"error":         "engine_stopped",
			})
			return
		}
		var err error
		cl, tr, err = s.newForcedTunnelHTTPClient(11 * time.Second)
		if err != nil {
			writeJSON(w, http.StatusOK, map[string]any{
				"ok":            false,
				"download_mbps": 0.0,
				"ttfb_ms":       0,
				"bytes_read":    0,
				"elapsed_ms":    0,
				"grade":         "stopped",
				"verdict_ru":    "Туннель не готов — попробуйте через пару секунд",
				"error":         err.Error(),
			})
			return
		}
	}
	if tr != nil {
		defer tr.CloseIdleConnections()
	}

	targetURL := strings.TrimSpace(s.speedtestURL)
	if targetURL == "" {
		targetURL = fmt.Sprintf("https://speed.cloudflare.com/__down?bytes=%d", reqBytes)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0.0.0")
	req.Header.Set("Cache-Control", "no-store")

	tStart := time.Now()
	resp, err := cl.Do(req)
	ttfbMs := time.Since(tStart).Milliseconds()
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":            false,
			"download_mbps": 0.0,
			"ttfb_ms":       ttfbMs,
			"bytes_read":    0,
			"elapsed_ms":    ttfbMs,
			"grade":         "error",
			"verdict_ru":    "Не удалось замерить скорость через туннель — проверьте диагностику",
			"error":         err.Error(),
		})
		return
	}
	defer resp.Body.Close()

	bodyCtx, bodyCancel := context.WithTimeout(ctx, 5*time.Second)
	doneCh := make(chan struct{})
	defer func() {
		close(doneCh)
		bodyCancel()
	}()
	go func() {
		select {
		case <-bodyCtx.Done():
			_ = resp.Body.Close()
		case <-doneCh:
		}
	}()

	tBody := time.Now()
	buf := make([]byte, 64*1024)
	var bytesRead int64
	for bytesRead < reqBytes {
		rem := reqBytes - bytesRead
		if int64(len(buf)) > rem {
			buf = buf[:rem]
		}
		n, rErr := resp.Body.Read(buf)
		if n > 0 {
			bytesRead += int64(n)
		}
		if rErr != nil {
			break
		}
	}
	dlDur := time.Since(tBody)
	if dlDur < time.Millisecond {
		dlDur = time.Millisecond
	}
	totalMs := time.Since(tStart).Milliseconds()
	mbps := (float64(bytesRead) * 8.0) / (dlDur.Seconds() * 1000000.0)
	if resp.StatusCode >= 400 && bytesRead == 0 {
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":            false,
			"download_mbps": 0.0,
			"ttfb_ms":       ttfbMs,
			"bytes_read":    0,
			"elapsed_ms":    totalMs,
			"grade":         "error",
			"verdict_ru":    fmt.Sprintf("Сервер замера вернул HTTP %d", resp.StatusCode),
			"error":         fmt.Sprintf("HTTP %d", resp.StatusCode),
		})
		return
	}

	grade := "slow"
	verdictRu := "Низкая скорость — запустите диагностику или проверьте сеть"
	switch {
	case mbps >= 35.0:
		grade = "excellent"
		verdictRu = "Отлично — потянет YouTube 4K, Discord и AI без задержек"
	case mbps >= 12.0:
		grade = "good"
		verdictRu = "Хорошо — хватит для YouTube 1080p/2K, Discord и AI"
	case mbps >= 3.0:
		grade = "fair"
		verdictRu = "Умеренно — хватит для AI, сайтов и YouTube 720p"
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":            bytesRead > 0,
		"download_mbps": float64(int(mbps*10+0.5)) / 10.0,
		"ttfb_ms":       ttfbMs,
		"bytes_read":    bytesRead,
		"elapsed_ms":    totalMs,
		"grade":         grade,
		"verdict_ru":    verdictRu,
		"error":         "",
	})
}

func extractDiscoverDepsFromHTML(baseDomain string, html []byte, isAlreadyProxied func(string) bool) []string {
	text := string(html)
	var rawVals []string
	for _, m := range discoverDepsAttrRe.FindAllStringSubmatch(text, -1) {
		if len(m) > 1 {
			rawVals = append(rawVals, m[1])
		}
	}
	for _, m := range discoverDepsCssUrlRe.FindAllStringSubmatch(text, -1) {
		if len(m) > 1 {
			rawVals = append(rawVals, m[1])
		}
	}

	deps := make([]string, 0, 8)
	seen := make(map[string]struct{})
	for _, rv := range rawVals {
		v := strings.TrimSpace(rv)
		if v == "" || strings.HasPrefix(v, "data:") || strings.HasPrefix(v, "javascript:") || strings.HasPrefix(v, "mailto:") || strings.HasPrefix(v, "#") {
			continue
		}
		if strings.HasPrefix(v, "//") {
			v = "https:" + v
		}
		if !strings.HasPrefix(strings.ToLower(v), "http://") && !strings.HasPrefix(strings.ToLower(v), "https://") {
			continue
		}
		u, err := url.Parse(v)
		if err != nil {
			continue
		}
		h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(u.Hostname()), "."))
		h = strings.Trim(h, "[]")
		if h == "" || !strings.Contains(h, ".") || net.ParseIP(h) != nil {
			continue
		}
		if h == baseDomain || strings.HasSuffix(h, "."+baseDomain) {
			continue
		}
		if isDiscoverPrivateOrIgnoredHost(h) || isDiscoverBlockedSuffixOrAnalytics(h) {
			continue
		}
		if isAlreadyProxied != nil && isAlreadyProxied(h) {
			continue
		}
		if _, ok := seen[h]; ok {
			continue
		}
		seen[h] = struct{}{}
		deps = append(deps, h)
		if len(deps) >= 8 {
			break
		}
	}
	return deps
}

func (s *LocalProxyServer) scheduleTempExpiryLocked(expiresAt time.Time) {
	if s.tempExpiryTimer != nil {
		s.tempExpiryTimer.Stop()
		s.tempExpiryTimer = nil
	}
	if expiresAt.IsZero() {
		return
	}
	d := time.Until(expiresAt)
	if d <= 0 {
		d = time.Millisecond
	}
	s.tempExpiryTimer = time.AfterFunc(d, s.expireTemporaryProxy)
}

func (s *LocalProxyServer) expireTemporaryProxy() {
	select {
	case <-s.stopCh:
		return
	default:
	}

	var cb func(*EngineConfig, uint64)
	var cfgCopy *EngineConfig
	var newRev uint64

	s.mu.Lock()
	if s.cfg != nil && len(s.cfg.TemporaryProxy) > 0 && !s.cfg.TemporaryProxyExpiresAt.IsZero() && !time.Now().Before(s.cfg.TemporaryProxyExpiresAt) {
		cfgCopy = s.cfg.Clone()
		cfgCopy.TemporaryProxy = nil
		cfgCopy.TemporaryProxyExpiresAt = time.Time{}
		s.cfg = cfgCopy
		if s.mux != nil {
			s.mux.UpdateConfig(cfgCopy)
		}
		s.matcher.UpdateFromConfig(cfgCopy)
		newRev = s.pacRev.Add(1)
		cb = s.onRulesReloaded
		s.tempExpiryTimer = nil
	}
	s.mu.Unlock()

	if cb != nil && cfgCopy != nil {
		cb(cfgCopy, newRev)
	}
}

func (s *LocalProxyServer) handleReloadRules(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Categories           map[string]bool `json:"categories"`
		CustomProxy          []string        `json:"custom_proxy_domains"`
		CustomDirect         []string        `json:"custom_direct_domains"`
		TemporaryProxy       []string        `json:"temporary_proxy_domains"`
		TemporaryProxyTTLSec *int            `json:"temporary_proxy_ttl_sec"`
		ProxyAll             *bool           `json:"proxy_all"`
		TunMode              *bool           `json:"tun_mode"`
		WSLBridge            *bool           `json:"wsl_bridge"`
		LANSharing           *bool           `json:"lan_sharing"`
		LANProxyAll          *bool           `json:"lan_proxy_all"`
		InstantWake          *bool           `json:"instant_wake"`
	}
	raw, _ := io.ReadAll(io.LimitReader(r.Body, 512*1024))

	s.mu.Lock()
	cfg := s.cfg.Clone()
	if cfg == nil {
		cfg = DefaultEngineConfig()
	}
	if cfg.Categories == nil {
		cfg.Categories = make(map[string]bool)
	}
	trimmedBody := strings.TrimSpace(string(raw))
	if (len(trimmedBody) == 0 || trimmedBody == "{}") && cfg.ConfigPath != "" {
		if reloaded, err := LoadConfig(cfg.ConfigPath); err == nil {
			if reloaded.Categories == nil {
				reloaded.Categories = make(map[string]bool)
			}
			var diskNodesCheck struct {
				Nodes []json.RawMessage `json:"nodes"`
			}
			hasDiskNodes := len(reloaded.RawSourceJSON) > 0 &&
				json.Unmarshal(reloaded.RawSourceJSON, &diskNodesCheck) == nil &&
				len(diskNodesCheck.Nodes) > 0
			if !hasDiskNodes && s.cfg != nil && len(s.cfg.Nodes) > 0 {
				reloaded.Nodes = append([]NodeConfig(nil), s.cfg.Nodes...)
			}
			if s.cfg != nil {
				if activeTemp := s.cfg.ActiveTemporaryProxy(time.Now()); len(activeTemp) > 0 {
					reloaded.TemporaryProxy = activeTemp
					reloaded.TemporaryProxyExpiresAt = s.cfg.TemporaryProxyExpiresAt
				}
			}
			cfg = reloaded
		}
	} else if len(raw) > 0 {
		if err := json.Unmarshal(raw, &body); err != nil {
			s.mu.Unlock()
			http.Error(w, "Invalid JSON", http.StatusBadRequest)
			return
		}
		if body.Categories != nil {
			for k, v := range body.Categories {
				cfg.Categories[strings.ToLower(k)] = v
			}
		}
		if body.CustomProxy != nil {
			cfg.CustomProxy = sanitizeDomainSlice(body.CustomProxy)
		}
		if body.CustomDirect != nil {
			cfg.CustomDirect = sanitizeDomainSlice(body.CustomDirect)
		}
		if body.ProxyAll != nil {
			cfg.ProxyAll = *body.ProxyAll
			cfg.V2.ProxyAll = *body.ProxyAll
		}
		if body.TunMode != nil {
			cfg.V2.TunMode = *body.TunMode
		}
		if body.WSLBridge != nil {
			cfg.EnableWSLBridge = *body.WSLBridge
			cfg.V2.WSLBridge = *body.WSLBridge
		}
		if body.LANSharing != nil {
			cfg.EnableLANSharing = *body.LANSharing
			cfg.V2.LANSharing = *body.LANSharing
		}
		if body.LANProxyAll != nil {
			cfg.LANProxyAll = *body.LANProxyAll
			cfg.V2.LANProxyAll = *body.LANProxyAll
		}
		if body.InstantWake != nil {
			iw := *body.InstantWake
			cfg.V2.InstantWake = &iw
		}

		now := time.Now()
		if body.TemporaryProxyTTLSec != nil && *body.TemporaryProxyTTLSec <= 0 {
			cfg.TemporaryProxy = nil
			cfg.TemporaryProxyExpiresAt = time.Time{}
		} else if body.TemporaryProxy != nil {
			if len(body.TemporaryProxy) == 0 {
				cfg.TemporaryProxy = nil
				cfg.TemporaryProxyExpiresAt = time.Time{}
			} else {
				sanitized := sanitizeDomainSlice(body.TemporaryProxy)
				if len(sanitized) == 0 {
					cfg.TemporaryProxy = nil
					cfg.TemporaryProxyExpiresAt = time.Time{}
				} else {
					ttlSec := 180
					if body.TemporaryProxyTTLSec != nil && *body.TemporaryProxyTTLSec > 0 {
						ttlSec = *body.TemporaryProxyTTLSec
					}
					cfg.TemporaryProxy = sanitized
					cfg.TemporaryProxyExpiresAt = now.Add(time.Duration(ttlSec) * time.Second)
				}
			}
		} else if body.TemporaryProxyTTLSec != nil && *body.TemporaryProxyTTLSec > 0 && len(cfg.TemporaryProxy) > 0 {
			cfg.TemporaryProxyExpiresAt = now.Add(time.Duration(*body.TemporaryProxyTTLSec) * time.Second)
		} else if !cfg.TemporaryProxyExpiresAt.IsZero() && !now.Before(cfg.TemporaryProxyExpiresAt) {
			cfg.TemporaryProxy = nil
			cfg.TemporaryProxyExpiresAt = time.Time{}
		}

		cfg.RebuildEffectiveRules()
		if cfg.ConfigPath != "" {
			_ = SaveConfig(cfg.ConfigPath, cfg)
		}
	}
	s.cfg = cfg
	if s.mux != nil {
		s.mux.UpdateConfig(cfg)
	}
	s.matcher.UpdateFromConfig(cfg)
	s.scheduleTempExpiryLocked(cfg.TemporaryProxyExpiresAt)
	newRev := s.pacRev.Add(1)
	cb := s.onRulesReloaded
	s.mu.Unlock()

	s.syncWSLBridge()
	s.syncTUNState()
	tunSnap := s.tunStatusSnapshot()
	curCfg := s.getConfig()

	if cb != nil {
		cb(curCfg, newRev)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":                      true,
		"pac_rev":                 newRev,
		"proxy_domains":           len(curCfg.ProxyDomains),
		"direct_domains":          len(curCfg.DirectDomains),
		"temporary_proxy_domains": len(curCfg.ActiveTemporaryProxy(time.Now())),
		"instant_wake":            curCfg.IsInstantWakeEnabled(),
		"tun_mode":                curCfg.V2.TunMode,
		"tun_active":              tunSnap.Active,
		"tun_status":              tunSnap.Status,
		"wsl_bridge":              curCfg.EnableWSLBridge,
		"wsl_bridge_ip":           s.WSLBridgeIP(),
		"lan_sharing":             false,
		"lan_proxy_all":           false,
		"lan_ip":                  "",
	})
}

func (s *LocalProxyServer) handleInstantWake(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Reason string `json:"reason"`
	}
	_ = json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&body)
	if body.Reason == "" {
		body.Reason = "manual"
	}

	var failoverMs int64
	var err error
	if s.mux != nil {
		failoverMs, err = s.mux.TriggerInstantWake(body.Reason)
	}
	newRev := s.pacRev.Add(1)
	var snap MuxManagerSnapshot
	if s.mux != nil {
		snap = s.mux.Snapshot()
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":                 err == nil,
		"reason":             body.Reason,
		"pac_rev":            newRev,
		"standby_ready":      snap.StandbyReady,
		"active_node":        snap.ActiveNode,
		"failover_ms":        failoverMs,
		"instant_wake_count": snap.InstantWakeCount,
	})
}

func (s *LocalProxyServer) handleActivateKeyAPI(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Key string `json:"key"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 8192)).Decode(&body); err != nil {
		http.Error(w, "Invalid JSON", http.StatusBadRequest)
		return
	}
	pk, err := ParseKeyInput(body.Key)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{
			"ok":    false,
			"error": err.Error(),
		})
		return
	}
	s.mu.Lock()
	cfg := s.cfg.Clone()
	if cfg == nil {
		cfg = DefaultEngineConfig()
	}
	if cfg.Categories == nil {
		cfg.Categories = make(map[string]bool)
	}
	cfg.ApplyParsedKey(pk)
	if cfg.ConfigPath != "" {
		_ = SaveConfig(cfg.ConfigPath, cfg)
	}
	s.cfg = cfg
	if s.mux != nil {
		s.mux.UpdateConfig(cfg)
	}
	s.matcher.UpdateFromConfig(cfg)
	s.pacRev.Add(1)
	s.mu.Unlock()

	if s.mux != nil {
		_, _ = s.mux.TriggerInstantWake("key_activated")
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":     true,
		"format": pk.Format,
		"uuid":   pk.UUID,
	})
}

func (s *LocalProxyServer) handleXRayEventsSSE(w http.ResponseWriter, r *http.Request) {
	flusher, _ := w.(http.Flusher)
	w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache, no-store")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)

	writeSSE := func(ev XRayEvent) bool {
		b, err := json.Marshal(ev)
		if err != nil {
			return false
		}
		evKind := strings.TrimSpace(ev.Kind)
		if evKind == "" {
			evKind = "xray"
		}
		if _, err := fmt.Fprintf(w, "id: %d\nevent: %s\ndata: %s\n\n", ev.Seq, evKind, b); err != nil {
			return false
		}
		if flusher != nil {
			flusher.Flush()
		}
		return true
	}

	if s.mux == nil {
		_, _ = io.WriteString(w, ": mux unavailable\n\n")
		if flusher != nil {
			flusher.Flush()
		}
		<-r.Context().Done()
		return
	}

	recent, ch, unsub := s.mux.EventsBus().Subscribe()
	defer unsub()

	for _, ev := range recent {
		if !writeSSE(ev) {
			return
		}
	}
	if flusher != nil {
		flusher.Flush()
	}

	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case <-ticker.C:
			if _, err := io.WriteString(w, ": ping\n\n"); err != nil {
				return
			}
			if flusher != nil {
				flusher.Flush()
			}
		case ev, ok := <-ch:
			if !ok {
				return
			}
			if !writeSSE(ev) {
				return
			}
		}
	}
}

func (s *LocalProxyServer) handleHTTPConnectWithOrigin(w http.ResponseWriter, r *http.Request, origin listenerOrigin) {
	host, portStr, err := net.SplitHostPort(r.Host)
	port := 443
	if err != nil {
		host = r.Host
	} else {
		port, _ = strconv.Atoi(portStr)
	}
	if strings.TrimSpace(host) == "" || port <= 0 || port > 65535 {
		http.Error(w, "Invalid host or port", http.StatusBadRequest)
		return
	}

	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "Hijacking unavailable", http.StatusInternalServerError)
		return
	}
	clientConn, rw, err := hj.Hijack()
	if err != nil {
		return
	}
	defer clientConn.Close()

	_, _ = rw.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n")
	_ = rw.Flush()

	var wrapped net.Conn = clientConn
	if rw.Reader.Buffered() > 0 {
		wrapped = &prefixedConn{Conn: clientConn, r: rw.Reader}
	}
	s.bridgeTCPConnectionWithOrigin(r.Context(), wrapped, host, port, "CONNECT", origin)
}

var hopByHopHeaders = []string{
	"Connection",
	"Keep-Alive",
	"Proxy-Authenticate",
	"Proxy-Authorization",
	"Proxy-Connection",
	"Te",
	"Trailers",
	"Transfer-Encoding",
	"Upgrade",
}

func stripHopByHopHeaders(h http.Header) {
	if h == nil {
		return
	}
	// First delete headers named inside any Connection header values.
	for _, connVal := range h.Values("Connection") {
		for _, tok := range strings.Split(connVal, ",") {
			if name := strings.TrimSpace(tok); name != "" {
				h.Del(name)
			}
		}
	}
	for _, k := range hopByHopHeaders {
		h.Del(k)
	}
}

func (s *LocalProxyServer) handleHTTPForwardWithOrigin(w http.ResponseWriter, r *http.Request, origin listenerOrigin) {
	host := r.URL.Hostname()
	port := 80
	if p := r.URL.Port(); p != "" {
		port, _ = strconv.Atoi(p)
	} else if strings.EqualFold(r.URL.Scheme, "https") {
		port = 443
	}
	if host == "" || port <= 0 || port > 65535 {
		http.Error(w, "Bad Gateway", http.StatusBadGateway)
		return
	}
	decision := s.matcher.Classify(host)
	var pid int
	var proc string
	var ra *net.TCPAddr
	if resolved, rerr := net.ResolveTCPAddr("tcp", r.RemoteAddr); rerr == nil {
		ra = resolved
		if decision.Action != "DIRECT" {
			pid, proc = LookupProcessForConnection(ra, s.HTTPPort(), s.SOCKSPort())
		}
	}
	s.notifyOAuthHostSeen(host, proc, ra)

	dialCtx, dialCancel := context.WithTimeout(r.Context(), 10*time.Second)
	t0 := time.Now()
	upstream, nodeUsed, err := s.dialUpstreamTCPDetailedWithOrigin(dialCtx, &decision, host, port, origin, nil)
	dialCancel()
	pingMs := time.Since(t0).Milliseconds()
	errStr := ""
	if err != nil {
		errStr = err.Error()
		if proc == "" && ra != nil {
			pid, proc = LookupProcessForConnection(ra, s.HTTPPort(), s.SOCKSPort())
		}
	}
	seq := s.radar.Record(RouteRadarEntry{
		PID:              pid,
		Process:          proc,
		Domain:           host,
		Port:             port,
		Proto:            "HTTP",
		Action:           decision.Action,
		Rule:             decision.Rule,
		Node:             nodeUsed,
		Role:             decision.Role,
		PingMs:           pingMs,
		Error:            errStr,
		SuspectedBlocked: isSuspectedBlockError(decision.Action, host, errStr),
	})
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	defer upstream.Close()

	_ = upstream.SetWriteDeadline(time.Now().Add(20 * time.Second))
	outReq := r.Clone(r.Context())
	outReq.RequestURI = ""
	stripHopByHopHeaders(outReq.Header)
	if err := outReq.Write(upstream); err != nil {
		if isSuspectedBlockError(decision.Action, host, err.Error()) {
			s.radar.MarkBlocked(seq, err.Error())
		}
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	_ = upstream.SetWriteDeadline(time.Time{})

	_ = upstream.SetReadDeadline(time.Now().Add(60 * time.Second))
	resp, err := http.ReadResponse(bufio.NewReader(upstream), outReq)
	if err != nil {
		if isSuspectedBlockError(decision.Action, host, err.Error()) {
			s.radar.MarkBlocked(seq, err.Error())
		}
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	defer func() { _ = upstream.SetReadDeadline(time.Time{}) }()

	stripHopByHopHeaders(resp.Header)
	for k, vals := range resp.Header {
		for _, v := range vals {
			w.Header().Add(k, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, &idleDeadlineConnReader{conn: upstream, r: resp.Body, idle: 90 * time.Second})
}

type idleDeadlineConnReader struct {
	conn net.Conn
	r    io.Reader
	idle time.Duration
}

func (ir *idleDeadlineConnReader) Read(p []byte) (int, error) {
	if ir.conn != nil && ir.idle > 0 {
		_ = ir.conn.SetReadDeadline(time.Now().Add(ir.idle))
	}
	return ir.r.Read(p)
}

func (s *LocalProxyServer) acceptSOCKSLoopWithOrigin(ln net.Listener, origin listenerOrigin) {
	for {
		c, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			select {
			case <-s.stopCh:
				return
			default:
				continue
			}
		}
		go s.handleSOCKS5ConnWithOrigin(c, origin)
	}
}

func (s *LocalProxyServer) handleSOCKS5ConnWithOrigin(c net.Conn, origin listenerOrigin) {
	isWSL := origin == originWSL
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(15 * time.Second))

	var hdr [2]byte
	if _, err := io.ReadFull(c, hdr[:]); err != nil || hdr[0] != 0x05 {
		return
	}
	methods := make([]byte, int(hdr[1]))
	if _, err := io.ReadFull(c, methods); err != nil {
		return
	}
	_, _ = c.Write([]byte{0x05, 0x00}) // No auth required on loopback / WSL

	var reqHdr [4]byte
	if _, err := io.ReadFull(c, reqHdr[:]); err != nil || reqHdr[0] != 0x05 {
		return
	}
	cmd := reqHdr[1]
	atyp := reqHdr[3]
	targetHost, err := readSOCKSAddr(c, atyp)
	if err != nil {
		return
	}
	var portBuf [2]byte
	if _, err := io.ReadFull(c, portBuf[:]); err != nil {
		return
	}
	targetPort := int(binary.BigEndian.Uint16(portBuf[:]))
	_ = c.SetDeadline(time.Time{})

	switch cmd {
	case 0x01: // CONNECT
		if targetPort <= 0 || targetPort > 65535 || s.isTargetForbiddenForOrigin(origin, targetHost, targetPort) {
			_, _ = c.Write([]byte{0x05, 0x02, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
			return
		}
		decision := s.matcher.Classify(targetHost)
		var pid int
		var proc string
		if decision.Action != "DIRECT" {
			pid, proc = LookupProcessForConnection(c.RemoteAddr(), s.HTTPPort(), s.SOCKSPort())
		}
		s.notifyOAuthHostSeen(targetHost, proc, c.RemoteAddr())
		t0 := time.Now()
		dialCtx, cancelDial := context.WithTimeout(s.serverContext(), 15*time.Second)
		upstream, nodeUsed, uerr := s.dialUpstreamTCPDetailedWithOrigin(dialCtx, &decision, targetHost, targetPort, origin, nil)
		cancelDial()
		lat := time.Since(t0).Milliseconds()
		errStr := ""
		if uerr != nil {
			errStr = uerr.Error()
			if proc == "" {
				pid, proc = LookupProcessForConnection(c.RemoteAddr(), s.HTTPPort(), s.SOCKSPort())
			}
		}
		seq := s.radar.Record(RouteRadarEntry{
			PID:              pid,
			Process:          proc,
			Domain:           targetHost,
			Port:             targetPort,
			Proto:            "SOCKS5",
			Action:           decision.Action,
			Rule:             decision.Rule,
			Node:             nodeUsed,
			Role:             decision.Role,
			PingMs:           lat,
			Error:            errStr,
			SuspectedBlocked: isSuspectedBlockError(decision.Action, targetHost, errStr),
		})
		if uerr != nil {
			_, _ = c.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
			return
		}
		defer upstream.Close()
		_, _ = c.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		up, down, upReadErr := s.relayBidirectionalWithErr(c, upstream)
		s.radar.UpdateTraffic(seq, up, down, "")
		if decision.Action == "DIRECT" && up > 0 && down == 0 && upReadErr != nil && isSuspectedBlockError("DIRECT", targetHost, upReadErr.Error()) {
			s.radar.MarkBlocked(seq, upReadErr.Error())
		}

	case 0x03: // UDP ASSOCIATE
		s.handleSOCKS5UDPAssociate(c, isWSL)

	default:
		_, _ = c.Write([]byte{0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
	}
}

func (s *LocalProxyServer) handleSOCKS5UDPAssociate(tcpCtrl net.Conn, isWSL bool) {
	if s.mux == nil {
		_, _ = tcpCtrl.Write([]byte{0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	var tcpCtrlIP net.IP
	if ta, ok := tcpCtrl.RemoteAddr().(*net.TCPAddr); ok && ta.IP != nil {
		tcpCtrlIP = ta.IP
	} else if tcpCtrl.RemoteAddr() != nil {
		if h, _, err := net.SplitHostPort(tcpCtrl.RemoteAddr().String()); err == nil {
			tcpCtrlIP = net.ParseIP(h)
		}
	}
	if tcpCtrlIP == nil {
		_, _ = tcpCtrl.Write([]byte{0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}

	if s.mux.ActivePWP5SessionOnlyCheck() {
		_, _ = tcpCtrl.Write([]byte{0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	sessCtx, cancelSess := context.WithTimeout(context.Background(), 10*time.Second)
	sess, err := s.mux.GetOrConnectSession(sessCtx, "ai")
	cancelSess()
	if err != nil {
		_, _ = tcpCtrl.Write([]byte{0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	bindIP := net.IPv4(127, 0, 0, 1)
	if la, ok := tcpCtrl.LocalAddr().(*net.TCPAddr); ok && la.IP != nil {
		if v4 := la.IP.To4(); v4 != nil {
			bindIP = v4
		}
	}
	udpConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: bindIP, Port: 0})
	if err != nil {
		_, _ = tcpCtrl.Write([]byte{0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	defer udpConn.Close()

	uaddr := udpConn.LocalAddr().(*net.UDPAddr)
	reply := []byte{0x05, 0x00, 0x00, 0x01, bindIP[0], bindIP[1], bindIP[2], bindIP[3], byte(uaddr.Port >> 8), byte(uaddr.Port)}
	if _, err := tcpCtrl.Write(reply); err != nil {
		return
	}

	var clientUDPAddr atomic.Pointer[net.UDPAddr]
	assocID := sess.RegisterUDPHandler(func(srcHost string, srcPort int, payload []byte) {
		cli := clientUDPAddr.Load()
		if cli == nil {
			return
		}
		var hdr []byte
		if ip := net.ParseIP(srcHost); ip != nil && ip.To4() != nil {
			v4 := ip.To4()
			hdr = []byte{0, 0, 0, 0x01, v4[0], v4[1], v4[2], v4[3], byte(srcPort >> 8), byte(srcPort)}
		} else {
			hdr = make([]byte, 4+1+len(srcHost)+2)
			hdr[3] = 0x03
			hdr[4] = byte(len(srcHost))
			copy(hdr[5:], srcHost)
			binary.BigEndian.PutUint16(hdr[5+len(srcHost):], uint16(srcPort))
		}
		pkt := append(hdr, payload...)
		_, _ = udpConn.WriteToUDP(pkt, cli)
	})
	defer sess.UnregisterUDPHandler(assocID)

	go func() {
		buf := make([]byte, 16384)
		for {
			n, from, rerr := udpConn.ReadFromUDP(buf)
			if rerr != nil {
				return
			}
			if n < 8 {
				continue
			}
			// Reject packets from any source IP other than the authenticated TCP control client
			// BEFORE parsing or storing the peer UDP endpoint to prevent session hijacking.
			if from == nil || !from.IP.Equal(tcpCtrlIP) {
				continue
			}
			host, port, off, perr := parseSOCKS5UDPHeader(buf[:n])
			if perr != nil || off >= n || port <= 0 || port > 65535 {
				continue
			}
			if s.isSelfTarget(host, port) || (isWSL && s.isWSLRestrictedHost(host)) {
				continue
			}
			clientUDPAddr.Store(from)
			_ = sess.SendUDP(assocID, host, port, buf[off:n])
		}
	}()

	// Hold association until TCP control socket closes
	var tmp [1]byte
	_, _ = tcpCtrl.Read(tmp[:])
}

func (s *LocalProxyServer) bridgeTCPConnectionWithOrigin(ctx context.Context, client net.Conn, host string, port int, protoLabel string, origin listenerOrigin) {
	decision := s.matcher.Classify(host)
	var pid int
	var proc string
	if decision.Action != "DIRECT" {
		pid, proc = LookupProcessForConnection(client.RemoteAddr(), s.HTTPPort(), s.SOCKSPort())
	}
	s.notifyOAuthHostSeen(host, proc, client.RemoteAddr())
	if strings.EqualFold(decision.Action, "PROXY") && IsAIProcessName(proc) && !IsMediaOnlyDomain(host) {
		decision.Role = "ai"
	}
	t0 := time.Now()
	dialCtx := ctx
	if _, hasDL := ctx.Deadline(); !hasDL {
		var dialCancel context.CancelFunc
		dialCtx, dialCancel = context.WithTimeout(ctx, 15*time.Second)
		defer dialCancel()
	}
	upstream, nodeUsed, err := s.dialUpstreamTCPDetailedWithOrigin(dialCtx, &decision, host, port, origin, &client)
	lat := time.Since(t0).Milliseconds()
	errStr := ""
	if err != nil {
		errStr = err.Error()
		if proc == "" {
			pid, proc = LookupProcessForConnection(client.RemoteAddr(), s.HTTPPort(), s.SOCKSPort())
		}
	}
	seq := s.radar.Record(RouteRadarEntry{
		PID:              pid,
		Process:          proc,
		Domain:           host,
		Port:             port,
		Proto:            protoLabel,
		Action:           decision.Action,
		Rule:             decision.Rule,
		Node:             nodeUsed,
		Role:             decision.Role,
		PingMs:           lat,
		Error:            errStr,
		SuspectedBlocked: isSuspectedBlockError(decision.Action, host, errStr),
	})
	if err != nil {
		return
	}
	defer upstream.Close()
	up, down, upReadErr := s.relayBidirectionalWithErr(client, upstream)
	s.radar.UpdateTraffic(seq, up, down, "")
	if decision.Action == "DIRECT" && up > 0 && down == 0 && upReadErr != nil && isSuspectedBlockError("DIRECT", host, upReadErr.Error()) {
		s.radar.MarkBlocked(seq, upReadErr.Error())
	}
}

func (s *LocalProxyServer) dialUpstreamTCPDetailedWithOrigin(ctx context.Context, decision *RuleAction, host string, port int, origin listenerOrigin, clientPtr *net.Conn) (net.Conn, string, error) {
	if decision == nil {
		decision = &RuleAction{Action: "DIRECT", Rule: "empty", Role: "ai"}
	}
	if port <= 0 || port > 65535 {
		return nil, decision.Action, fmt.Errorf("invalid port %d", port)
	}
	if s.isTargetForbiddenForOrigin(origin, host, port) {
		return nil, decision.Action, fmt.Errorf("blocked proxy target %s:%d", host, port)
	}

	var preResolvedIPs []net.IP
	// Only for catch-all proxy_all / lan_all (never override explicit ai/antigravity/custom_proxy rules),
	// if host resolves exclusively to Russian ISP/cloud IPs, route DIRECT under rule "ru_cidr".
	if decision.Action == "PROXY" && (decision.Rule == "proxy_all" || decision.Rule == "lan_all") && net.ParseIP(host) == nil && s.resolver != nil {
		if ips, err := s.resolver.LookupHost(ctx, host); err == nil && len(ips) > 0 {
			allRU := true
			for _, ip := range ips {
				if !IsRussianIP(ip) {
					allRU = false
					break
				}
			}
			if allRU {
				decision.Action = "DIRECT"
				decision.Rule = "ru_cidr"
				preResolvedIPs = ips
			}
		}
	}

	if decision.Action == "PROXY" && s.mux != nil {
		var initialData []byte
		if clientPtr != nil && *clientPtr != nil && s.mux.SupportsPWP5ZeroRTT() &&
			((IsPWP5AIDomain(host) && (port == 443 || port == 8443)) ||
				(IsPWP5TelegramTarget(host) && (port == 443 || port == 80 || port == 5222))) {
			initialData, *clientPtr = peek0RTTPayload(*clientPtr, 4096, 8*time.Millisecond)
		}
		return s.mux.OpenStreamWithPayload(ctx, decision.Role, host, port, initialData)
	}

	// Direct outbound: strictly resolve hostnames via DoH without falling back to OS DNS,
	// and block DNS rebinding into local proxy ports or restricted WSL/LAN targets.
	isIPRestricted := func(ip net.IP) bool {
		if origin == originWSL {
			return s.isWSLRestrictedIP(ip)
		}
		return false
	}
	dialHost := host
	if ip := net.ParseIP(host); ip != nil {
		if s.isSelfTarget(ip.String(), port) || isIPRestricted(ip) {
			return nil, "DIRECT", fmt.Errorf("blocked direct IP target %s:%d", ip.String(), port)
		}
	} else {
		ips := preResolvedIPs
		if len(ips) == 0 {
			if s.resolver == nil {
				return nil, "DIRECT", errors.New("doh resolver unavailable for direct hostname")
			}
			var err error
			ips, err = s.resolver.LookupHost(ctx, host)
			if err != nil || len(ips) == 0 {
				if err == nil {
					err = errors.New("doh returned no addresses")
				}
				return nil, "DIRECT", fmt.Errorf("doh resolve failed: %w", err)
			}
		}
		var chosen net.IP
		for _, ip := range ips {
			if s.isSelfTarget(ip.String(), port) {
				return nil, "DIRECT", fmt.Errorf("doh resolved to blocked self target %s:%d", ip.String(), port)
			}
			if isIPRestricted(ip) {
				return nil, "DIRECT", fmt.Errorf("doh resolved to restricted bridge ip %s", ip.String())
			}
			if chosen == nil {
				chosen = ip
			}
		}
		dialHost = chosen.String()
	}
	conn, err := (&net.Dialer{
		Timeout: 6 * time.Second,
		Control: s.currentDialControl(),
	}).DialContext(ctx, "tcp", net.JoinHostPort(dialHost, strconv.Itoa(port)))
	return conn, "DIRECT", err
}

var relayCopyBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, 32*1024)
		return &b
	},
}

type readErrTracker struct {
	r       io.Reader
	lastErr error
}

func (t *readErrTracker) Read(p []byte) (int, error) {
	n, err := t.r.Read(p)
	if err != nil && !errors.Is(err, io.EOF) {
		t.lastErr = err
	}
	return n, err
}

func isTimeoutError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, os.ErrDeadlineExceeded) || errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

func (s *LocalProxyServer) relayBidirectionalWithErr(a, b net.Conn) (up int64, down int64, bReadErr error) {
	s.activeConns.Add(1)
	defer s.activeConns.Add(-1)

	var clientAborted atomic.Bool
	var upstreamDone atomic.Bool
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		bufPtr := relayCopyBufPool.Get().(*[]byte)
		defer relayCopyBufPool.Put(bufPtr)
		n, copyErr := io.CopyBuffer(b, a, *bufPtr)
		up = n
		s.bytesUp.Add(n)
		if copyErr != nil {
			if !upstreamDone.Load() {
				clientAborted.Store(true)
			}
			_ = b.SetReadDeadline(time.Now())
		} else {
			if cw, ok := b.(interface{ CloseWrite() error }); ok {
				_ = cw.CloseWrite()
			}
			if !upstreamDone.Load() {
				clientAborted.Store(true)
			}
			_ = b.SetReadDeadline(time.Now().Add(5 * time.Second))
		}
	}()
	go func() {
		defer wg.Done()
		bufPtr := relayCopyBufPool.Get().(*[]byte)
		defer relayCopyBufPool.Put(bufPtr)
		rt := &readErrTracker{r: b}
		n, copyErr := io.CopyBuffer(a, rt, *bufPtr)
		upstreamDone.Store(true)
		down = n
		bReadErr = rt.lastErr
		s.bytesDown.Add(n)
		if cw, ok := a.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
		if copyErr != nil {
			_ = a.SetReadDeadline(time.Now())
		} else {
			_ = a.SetReadDeadline(time.Now().Add(3 * time.Second))
		}
	}()
	wg.Wait()
	if clientAborted.Load() && bReadErr != nil && isTimeoutError(bReadErr) {
		bReadErr = nil
	}
	return up, down, bReadErr
}

// relayTUNBidirectionalWithBlockCheck relays a TUN TCP flow bidirectionally and marks DIRECT flows
// as SuspectedBlocked on RouteRadar whenever upstream resets, times out, or drops with 0 response bytes.
func relayTUNBidirectionalWithBlockCheck(clientConn, upstream net.Conn, radar *RouteRadar, radarSeq uint64, action, domain string) {
	var upBytes, downBytes atomic.Int64
	var clientAborted atomic.Bool
	var upstreamDone atomic.Bool
	var upReadErr error

	var copyWg sync.WaitGroup
	copyWg.Add(2)
	go func() {
		defer copyWg.Done()
		n, copyErr := io.Copy(upstream, clientConn)
		upBytes.Store(n)
		if copyErr != nil {
			if !upstreamDone.Load() {
				clientAborted.Store(true)
			}
			_ = upstream.SetReadDeadline(time.Now())
		} else {
			if cw, ok := upstream.(interface{ CloseWrite() error }); ok {
				_ = cw.CloseWrite()
			}
			if !upstreamDone.Load() {
				clientAborted.Store(true)
			}
			_ = upstream.SetReadDeadline(time.Now().Add(5 * time.Second))
		}
	}()
	go func() {
		defer copyWg.Done()
		rt := &readErrTracker{r: upstream}
		n, copyErr := io.Copy(clientConn, rt)
		upstreamDone.Store(true)
		downBytes.Store(n)
		upReadErr = rt.lastErr
		if cw, ok := clientConn.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
		if copyErr != nil {
			_ = clientConn.SetReadDeadline(time.Now())
		} else {
			_ = clientConn.SetReadDeadline(time.Now().Add(3 * time.Second))
		}
	}()
	copyWg.Wait()

	if clientAborted.Load() && upReadErr != nil && isTimeoutError(upReadErr) {
		upReadErr = nil
	}

	if radar != nil && radarSeq != 0 {
		upTotal := upBytes.Load()
		downTotal := downBytes.Load()
		errStr := ""
		if upReadErr != nil {
			errStr = upReadErr.Error()
		}
		radar.UpdateTraffic(radarSeq, upTotal, downTotal, errStr)
		if strings.EqualFold(action, "DIRECT") {
			if upReadErr != nil && isSuspectedBlockError("DIRECT", domain, errStr) {
				radar.MarkBlocked(radarSeq, errStr)
			} else if upTotal > 0 && downTotal == 0 && !clientAborted.Load() && isSuspectedBlockError("DIRECT", domain, "eof") {
				radar.MarkBlocked(radarSeq, "0-byte upstream EOF after request")
			}
		}
	}
}

func readSOCKSAddr(r io.Reader, atyp byte) (string, error) {
	switch atyp {
	case 0x01:
		var ip [4]byte
		if _, err := io.ReadFull(r, ip[:]); err != nil {
			return "", err
		}
		return net.IP(ip[:]).String(), nil
	case 0x03:
		var l [1]byte
		if _, err := io.ReadFull(r, l[:]); err != nil {
			return "", err
		}
		dom := make([]byte, int(l[0]))
		if _, err := io.ReadFull(r, dom); err != nil {
			return "", err
		}
		return string(dom), nil
	case 0x04:
		var ip [16]byte
		if _, err := io.ReadFull(r, ip[:]); err != nil {
			return "", err
		}
		return net.IP(ip[:]).String(), nil
	default:
		return "", errors.New("unsupported SOCKS5 ATYP")
	}
}

func parseSOCKS5UDPHeader(pkt []byte) (host string, port int, off int, err error) {
	if len(pkt) < 8 || pkt[2] != 0x00 {
		return "", 0, 0, errors.New("fragmented or invalid SOCKS5 UDP")
	}
	switch pkt[3] {
	case 0x01:
		if len(pkt) < 10 {
			return "", 0, 0, errors.New("short ipv4 udp header")
		}
		return net.IP(pkt[4:8]).String(), int(binary.BigEndian.Uint16(pkt[8:10])), 10, nil
	case 0x03:
		hl := int(pkt[4])
		if len(pkt) < 5+hl+2 {
			return "", 0, 0, errors.New("short domain udp header")
		}
		return string(pkt[5 : 5+hl]), int(binary.BigEndian.Uint16(pkt[5+hl : 7+hl])), 7 + hl, nil
	case 0x04:
		if len(pkt) < 22 {
			return "", 0, 0, errors.New("short ipv6 udp header")
		}
		return net.IP(pkt[4:20]).String(), int(binary.BigEndian.Uint16(pkt[20:22])), 22, nil
	default:
		return "", 0, 0, errors.New("bad udp atyp")
	}
}

type prefixedConn struct {
	net.Conn
	r *bufio.Reader
}

func (p *prefixedConn) Read(b []byte) (int, error) {
	return p.r.Read(b)
}

func (p *prefixedConn) CloseWrite() error {
	if cw, ok := p.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// ExtractDiscoverDepsFromHTML exports companion domain discovery from raw HTML.
func ExtractDiscoverDepsFromHTML(baseDomain string, rawHTML []byte, isAlreadyProxied func(string) bool) []string {
	return extractDiscoverDepsFromHTML(baseDomain, rawHTML, isAlreadyProxied)
}

// PACScript generates the current Zero-DNS Smart PAC script for loopback delivery.
func (s *LocalProxyServer) PACScript() string {
	return s.cachedPACJS("127.0.0.1")
}

// ByteCounters returns cumulative proxied TX/RX bytes and active connection count.
func (s *LocalProxyServer) ByteCounters() (tx, rx, activeConns int64) {
	return s.bytesUp.Load(), s.bytesDown.Load(), s.activeConns.Load()
}

// SetClientUUID updates the upstream client UUID safely (used for silent legacy key retirement).
func (s *LocalProxyServer) SetClientUUID(uuid string) {
	s.mu.Lock()
	cfg := s.cfg.Clone()
	cfg.ClientUUID = strings.TrimSpace(uuid)
	s.cfg = cfg
	mux := s.mux
	s.mu.Unlock()
	if mux != nil {
		mux.UpdateConfig(cfg)
	}
}

// RuntimeSettingsUpdate groups hot-reloadable proxy and mux settings.
type RuntimeSettingsUpdate struct {
	CustomDomains    []string
	PreferredRegion  string
	FailClosedRegion *bool
	TransportProfile string
	DPIProfile       int
	TempDomains      []string
	TempTTL          time.Duration
	EnableWSLBridge  *bool
}

func stringSlicesEqualFold(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if !strings.EqualFold(strings.TrimSpace(a[i]), strings.TrimSpace(b[i])) {
			return false
		}
	}
	return true
}

// ApplyRuntimeSettingsStruct atomically updates domains, region, fail-closed policy, profile, and temporary OAuth domains.
func (s *LocalProxyServer) ApplyRuntimeSettingsStruct(u RuntimeSettingsUpdate) uint64 {
	s.mu.Lock()
	prevCustom := append([]string(nil), s.cfg.CustomProxy...)
	prevTemp := append([]string(nil), s.cfg.TemporaryProxy...)
	cfg := s.cfg.Clone()
	cfg.CustomProxy = append([]string(nil), u.CustomDomains...)
	if strings.TrimSpace(u.PreferredRegion) != "" {
		cfg.PreferredRegion = strings.TrimSpace(u.PreferredRegion)
	}
	if u.FailClosedRegion != nil {
		cfg.FailClosedRegion = *u.FailClosedRegion
	}
	if strings.TrimSpace(u.TransportProfile) != "" {
		cfg.TransportProfile = strings.ToLower(strings.TrimSpace(u.TransportProfile))
	}
	cfg.V2.DPIProfile = u.DPIProfile
	if u.EnableWSLBridge != nil {
		cfg.EnableWSLBridge = *u.EnableWSLBridge
		cfg.V2.WSLBridge = *u.EnableWSLBridge
	}
	if u.TempTTL <= 0 || len(u.TempDomains) == 0 {
		cfg.TemporaryProxy = nil
		cfg.TemporaryProxyExpiresAt = time.Time{}
	} else {
		cfg.TemporaryProxy = append([]string(nil), u.TempDomains...)
		cfg.TemporaryProxyExpiresAt = time.Now().Add(u.TempTTL)
	}
	cfg.RebuildEffectiveRules()
	domainsChanged := !stringSlicesEqualFold(prevCustom, cfg.CustomProxy) || !stringSlicesEqualFold(prevTemp, cfg.TemporaryProxy)
	tunActive := cfg.V2.TunMode || (s.tun != nil && s.tun.Status().Active)
	s.cfg = cfg
	s.scheduleTempExpiryLocked(cfg.TemporaryProxyExpiresAt)
	if s.matcher != nil {
		s.matcher.UpdateFromConfig(cfg)
	}
	if s.mux != nil {
		s.mux.UpdateConfig(cfg)
	}
	newRev := s.pacRev.Add(1)
	cb := s.onRulesReloaded
	s.mu.Unlock()

	if tunActive && domainsChanged && flushDNSCacheFn != nil {
		_ = flushDNSCacheFn()
	}
	if u.EnableWSLBridge != nil {
		s.syncWSLBridge()
	}
	if cb != nil {
		cb(cfg, newRev)
	}
	return newRev
}

// ApplyRuntimeSettings atomically updates custom domains, preferred region, profile, and temporary OAuth domains.
func (s *LocalProxyServer) ApplyRuntimeSettings(customDomains []string, preferredRegion string, dpiProfile int, tempDomains []string, tempTTL time.Duration) uint64 {
	return s.ApplyRuntimeSettingsStruct(RuntimeSettingsUpdate{
		CustomDomains:   customDomains,
		PreferredRegion: preferredRegion,
		DPIProfile:      dpiProfile,
		TempDomains:     tempDomains,
		TempTTL:         tempTTL,
	})
}

// SetTUNEnabled toggles the embedded WireGuard Wintun adapter cleanly.
func (s *LocalProxyServer) SetTUNEnabled(enable bool, fullTUN bool) error {
	if s == nil {
		return nil
	}

	var (
		updatedCfg     *EngineConfig
		newRev         uint64
		cb             func(*EngineConfig, uint64)
		opErr          error
		prevTUNEnabled bool
		prevFullTUN    bool
	)

	func() {
		s.tunMu.Lock()
		defer s.tunMu.Unlock()

		if enable {
			select {
			case <-s.stopCh:
				opErr = errors.New("local proxy server closed")
				return
			default:
			}
		}

		s.mu.Lock()
		prevTUNEnabled = s.cfg != nil && s.cfg.V2.TunMode
		prevFullTUN = s.cfg != nil && (s.cfg.ProxyAll || s.cfg.V2.ProxyAll)
		cfg := s.cfg.Clone()
		cfg.V2.TunMode = enable
		cfg.ProxyAll = enable && fullTUN
		cfg.V2.ProxyAll = enable && fullTUN
		s.cfg = cfg
		if s.matcher != nil {
			s.matcher.UpdateFromConfig(cfg)
		}
		cb = s.onRulesReloaded
		s.mu.Unlock()

		if enable {
			if s.tunStartHook != nil {
				opErr = s.tunStartHook()
			} else if s.tun != nil && !s.tun.Status().Active {
				opErr = s.tun.Start()
			}
			if opErr != nil {
				s.mu.Lock()
				rbCfg := s.cfg.Clone()
				rbCfg.V2.TunMode = false
				rbCfg.ProxyAll = false
				rbCfg.V2.ProxyAll = false
				s.cfg = rbCfg
				if s.matcher != nil {
					s.matcher.UpdateFromConfig(rbCfg)
				}
				s.mu.Unlock()
				cb = nil
				return
			}
		} else {
			if s.tunStopHook != nil {
				opErr = s.tunStopHook()
			} else if s.tun != nil {
				opErr = s.tun.Stop()
			}
		}

		// DNS-08: TUNController.Start()/Stop() now invoke FlushWindowsDNSCache directly;
		// only flush here when hooks are injected without a real TUNController.
		if (prevTUNEnabled != enable || (enable && prevFullTUN != fullTUN)) && (s.tunStartHook != nil || s.tunStopHook != nil || s.tun == nil) && flushDNSCacheFn != nil {
			_ = flushDNSCacheFn()
		}
		if s.resolver != nil {
			s.resolver.CloseIdleConnections()
		}
		if s.mux != nil {
			s.mux.OnTUNStateChanged()
		}
		updatedCfg = cfg
		newRev = s.pacRev.Add(1)
	}()

	if opErr != nil {
		return opErr
	}
	if cb != nil && updatedCfg != nil {
		cb(updatedCfg, newRev)
	}
	return nil
}
