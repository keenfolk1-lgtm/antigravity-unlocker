package engine

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"pixeltunnel-v4/internal/config"
	"pixeltunnel-v4/internal/core"
	"pixeltunnel-v4/internal/diag"
	"pixeltunnel-v4/internal/pac"
)

const OAuthWindowDuration = 180 * time.Second

// LogDTO represents a compact log entry for UI inspection.
type LogDTO struct {
	Time   string `json:"time"`
	Level  string `json:"level"`
	Msg    string `json:"msg"`
	Detail string `json:"detail,omitempty"`
}

// RegionOptionDTO describes one real exit country discovered in the signed manifest.
type RegionOptionDTO struct {
	Code   string `json:"code"`   // "auto" | "NL" | "AT" | "SE" ...
	Label  string `json:"label"`  // "Авто" | "Нидерланды" | "Австрия (Вена)" ...
	Status string `json:"status"` // "fast" | "backup" | "limited"
	Hint   string `json:"hint"`   // short non-jargon hint
}

// StatusDTO represents the live Go PWP-5 engine state exposed to the UI.
type StatusDTO struct {
	State                  string                                `json:"state"` // "disconnected" | "connecting" | "connected"
	Mode                   string                                `json:"mode"`  // "pac" | "tun"
	FullTUN                bool                                  `json:"full_tun"`
	Profile                string                                `json:"profile"`
	StickyRegion           string                                `json:"sticky_region"`
	ActiveRegion           string                                `json:"active_region"`
	AvailableRegions       []RegionOptionDTO                     `json:"available_regions"`
	ActiveNode             string                                `json:"active_node"`
	FailClosedRegion       bool                                  `json:"fail_closed_region"`
	DeviceIDMasked         string                                `json:"device_id_masked"`
	ActiveTransport        string                                `json:"active_transport"`
	RTTMs                  int64                                 `json:"rtt_ms"`
	UptimeSec              int64                                 `json:"uptime_sec"`
	BytesTX                int64                                 `json:"bytes_tx"`
	BytesRX                int64                                 `json:"bytes_rx"`
	PACURL                 string                                `json:"pac_url"`
	HTTPAddr               string                                `json:"http_addr"`
	SOCKS5Addr             string                                `json:"socks5_addr"`
	SystemProxyApplied     bool                                  `json:"system_proxy_applied"`
	ManifestVersion        int64                                 `json:"manifest_version"`
	DonateURL              string                                `json:"donate_url,omitempty"`
	ProviderRoutes         map[string]core.ProviderRouteSnapshot `json:"provider_routes,omitempty"`
	MultiExitActive        bool                                  `json:"multi_exit_active,omitempty"`
	WSLBridgeIP            string                                `json:"wsl_bridge_ip,omitempty"`
	WSLNetworkingMode      string                                `json:"wsl_networking_mode,omitempty"`
	WSLAutoProxy           bool                                  `json:"wsl_auto_proxy,omitempty"`
	ExternalDesyncTool     string                                `json:"external_desync_tool,omitempty"`
	LegacyRunningNotice    string                                `json:"legacy_running_notice,omitempty"`
	LastError              string                                `json:"last_error,omitempty"`
	WintunStatus           string                                `json:"wintun_status"`
	IsElevated             bool                                  `json:"is_elevated"`
	TUNActive              bool                                  `json:"tun_active"`
	TUNState               string                                `json:"tun_state"` // "active" | "admin_required" | "error" | "stopped"
	TUNAdapterName         string                                `json:"tun_adapter_name"`
	TUNTCPFlows            int                                   `json:"tun_tcp_flows"`
	TUNUDPFlows            int                                   `json:"tun_udp_flows"`
	TUNFakeIPs             int                                   `json:"tun_fakeip_entries"`
	TUNLastError           string                                `json:"tun_last_error,omitempty"`
	TUNWFPActive           bool                                  `json:"tun_wfp_active,omitempty"`
	TUNWFPError            string                                `json:"tun_wfp_error,omitempty"`
	TUNIPv6SinkholeActive  bool                                  `json:"tun_ipv6_sinkhole_active,omitempty"`
	TUNPhysIfIndex         uint32                                `json:"tun_phys_if_index,omitempty"`
	LastConnectError       string                                `json:"last_connect_error,omitempty"`
	LastRegionError        string                                `json:"last_region_error,omitempty"`
	AIPulseDegraded        bool                                  `json:"ai_pulse_degraded,omitempty"`
	ConflictingProxyApps   []string                              `json:"conflicting_proxy_apps,omitempty"`
	OAuthActive            bool                                  `json:"oauth_active"`
	OAuthRemainingSec      int                                   `json:"oauth_remaining_sec"`
	OAuthHostsCount        int                                   `json:"oauth_hosts_count"`
	CleanBrowserCmd        string                                `json:"clean_browser_cmd"`
	CleanBrowserNote       string                                `json:"clean_browser_note,omitempty"`
	EffectiveProfile       string                                `json:"effective_profile,omitempty"`
	PrismState             string                                `json:"prism_state,omitempty"`
	RegionHealth           map[string]string                     `json:"region_health,omitempty"`
	ActiveIncident         *IncidentDTO                          `json:"active_incident,omitempty"`
	RecentLogs             []LogDTO                              `json:"recent_logs"`
	AppVersion             string                                `json:"app_version"`
	UpdateAvailableVersion string                                `json:"update_available_version"`
	UpdateState            string                                `json:"update_state"`
	UpdateProgressPct      int                                   `json:"update_progress_pct"`
	UpdateError            string                                `json:"update_error"`
}

type logRing struct {
	mu      sync.Mutex
	entries []LogDTO
	cap     int
}

func newLogRing(capacity int) *logRing {
	return &logRing{
		entries: make([]LogDTO, 0, capacity),
		cap:     capacity,
	}
}

func (r *logRing) Add(level, msg, detail string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.entries) >= r.cap {
		copy(r.entries, r.entries[1:])
		r.entries = r.entries[:len(r.entries)-1]
	}
	r.entries = append(r.entries, LogDTO{
		Time:   time.Now().Format("15:04:05"),
		Level:  level,
		Msg:    msg,
		Detail: detail,
	})
}

func (r *logRing) Snapshot(limit int) []LogDTO {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.entries) == 0 {
		return []LogDTO{}
	}
	start := 0
	if len(r.entries) > limit {
		start = len(r.entries) - limit
	}
	out := make([]LogDTO, len(r.entries)-start)
	copy(out, r.entries[start:])
	return out
}

// Manager owns the live core.DohResolver, core.MuxManager, and core.LocalProxyServer.
type Manager struct {
	store       *config.Store
	logs        *logRing
	sandboxMode bool
	dataDir     string

	lifecycleMu  sync.Mutex
	lifecycleGen atomic.Uint64
	applyLiveMu  sync.Mutex
	proxySyncMu  sync.Mutex
	elevatedOnce sync.Once
	elevatedFlag bool

	extDesyncMu         sync.Mutex
	lastExtDesyncAt     time.Time
	cachedExtDesync     string
	detectDesyncFn      func() string
	wslCfgMu            sync.Mutex
	lastWSLCfgAt        time.Time
	cachedWSLMode       string
	cachedWSLAutoProxy  bool
	readWSLConfigFn     func() (string, bool)
	configureSysProxyFn func(pacURL string, httpPort int, allowLoopbackFallback bool) error
	setAGProxyEnvFn     func(proxyURL string) error
	rollbackSysProxyFn  func(clearEnv bool) error
	nowFn               func() time.Time

	currentVersionFn func() string
	currentExeFn     func() (string, error)
	downloadUpdateFn func(ctx context.Context, cand *core.UpdateCandidate, proxyAddr string, destPath string, progress func(downloaded, total int64)) error
	verifySelftestFn func(ctx context.Context, exePath string) error
	stageAndSwapFn   func(currentExePath, stagedExePath string) (string, string, bool, error)
	launchReplaceFn  func(exePath string, extraArgs []string) error
	updateSleepFn    func(d time.Duration)

	mu                   sync.Mutex
	running              bool
	startedAt            time.Time
	lastErr              string
	tunLastErr           string
	tunLastState         string
	oauthUntil           time.Time
	oauthManualStopUntil time.Time
	oauthTimer           *time.Timer
	cleanBrowserNote     string
	systemProxyApplied   bool
	noSystemProxySession bool
	liveProfile          string
	liveRegion           string
	usingLegacyKey       bool
	legacyRunningNotice  string
	manifestVer          int64
	baseManifestDoc      *core.ManifestDocument
	manifestDoc          *core.ManifestDocument
	manifestSrc          string
	manifestOptsOverride *core.ManifestVerifierOptions
	privateNodesPath     string
	isolatedDataDir      bool

	onRequestQuitForUpdate func()
	preserveLaunchArgs     []string
	updateInFlight         bool
	pendingUpdate          *core.UpdateCandidate
	updateDismissedVersion string
	updateAvailableVersion string
	updateState            string
	updateProgressPct      int
	updateError            string

	incidents         *IncidentDetector
	pulseMu           sync.Mutex
	regionHealth      map[string]regionHealthEntry
	lastPulseByRegion map[string]time.Time
	pulseInFlight     bool

	resolver *core.DohResolver
	mux      *core.MuxManager
	proxySrv *core.LocalProxyServer
	bgCtx    context.Context
	bgCancel context.CancelFunc
}

type regionHealthEntry struct {
	state     string // "ok" | "warn" | "fail"
	expiresAt time.Time
}

// NewManager initializes an isolated Manager bound to store's directory (never touching v3.1.0 paths).
func NewManager(store *config.Store) *Manager {
	sandbox := os.Getenv("PIXEL_TEST_LOCAL_SANDBOX") == "1"
	dataDir := ""
	isolatedDataDir := false
	if store != nil {
		if dir := filepath.Dir(store.Path()); dir != "" && dir != "." {
			core.SetStateDir(dir)
			dataDir = dir
			isolatedDataDir = true
		}
	}
	if dataDir == "" {
		dataDir = core.DefaultStateDir()
	}
	if !sandbox {
		core.CleanupOrphanedSystemProxy()
		_ = core.CleanupCodexProxyEnvFile()
	}
	initPrivPath := resolvePrivateNodesPathFor(dataDir, "", sandbox, isolatedDataDir)
	var initBaseDoc *core.ManifestDocument
	var initDoc *core.ManifestDocument
	var initVer int64
	var initSrc string
	if doc, src, err := core.LoadCachedOrEmbeddedManifest(core.ManifestVerifierOptions{
		VersionFilePath: core.DefaultManifestVerPath(),
		CacheFilePath:   core.DefaultManifestCachePath(),
		AllowSameVer:    true,
	}); err == nil && doc != nil {
		initBaseDoc = doc
		initDoc = applyPrivateNodesOverlayForDir(doc, dataDir, initPrivPath, sandbox, isolatedDataDir)
		initVer = doc.Ver
		initSrc = src
	}
	mgr := &Manager{
		store:               store,
		logs:                newLogRing(200),
		sandboxMode:         sandbox,
		dataDir:             dataDir,
		isolatedDataDir:     isolatedDataDir,
		detectDesyncFn:      core.DetectExternalPacketDesyncTool,
		configureSysProxyFn: core.ConfigureSystemProxy,
		setAGProxyEnvFn:     core.SetAntigravityProxyEnv,
		rollbackSysProxyFn:  core.RollbackSystemProxy,
		nowFn:               time.Now,
		currentVersionFn:    func() string { return core.AppVersion },
		currentExeFn:        os.Executable,
		downloadUpdateFn:    core.DownloadVerifiedUpdate,
		verifySelftestFn:    core.VerifyStagedBinarySelftest,
		stageAndSwapFn:      core.StageAndSwapExecutable,
		launchReplaceFn:     core.LaunchReplacementExecutable,
		updateSleepFn:       time.Sleep,
		baseManifestDoc:     initBaseDoc,
		manifestDoc:         initDoc,
		manifestVer:         initVer,
		manifestSrc:         initSrc,
		incidents:           NewIncidentDetector(),
		regionHealth:        make(map[string]regionHealthEntry),
		lastPulseByRegion:   make(map[string]time.Time),
	}
	if !sandbox {
		go func() {
			rCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			mgr.RefreshManifest(rCtx, true)
		}()
	}
	return mgr
}

func effectiveManifestOpts(override *core.ManifestVerifierOptions) core.ManifestVerifierOptions {
	if override != nil {
		mOpts := *override
		mOpts.AllowSameVer = true
		return mOpts
	}
	return core.ManifestVerifierOptions{
		VersionFilePath: core.DefaultManifestVerPath(),
		CacheFilePath:   core.DefaultManifestCachePath(),
		AllowSameVer:    true,
	}
}

// RefreshManifest checks local cache and optionally remote channels for a newer signed manifest
// and hot-applies it to the running proxy and mux without requiring a reconnect.
func (m *Manager) RefreshManifest(ctx context.Context, includeRemote bool) bool {
	if m == nil {
		return false
	}
	if ctx == nil {
		ctx = context.Background()
	}

	m.mu.Lock()
	var curDoc *core.ManifestDocument
	if m.manifestDoc != nil {
		curDoc = m.baseManifestDoc
		if curDoc == nil {
			curDoc = m.manifestDoc
		}
	}
	sandbox := m.sandboxMode
	dataDir := m.dataDir
	privPath := m.privateNodesPath
	isolatedDir := m.isolatedDataDir
	resolver := m.resolver
	optsOverride := m.manifestOptsOverride
	m.mu.Unlock()

	mOpts := effectiveManifestOpts(optsOverride)

	var bestDoc *core.ManifestDocument
	var bestSrc string

	if doc, src, err := core.LoadCachedOrEmbeddedManifest(mOpts); err == nil && doc != nil && core.ManifestDocBetter(doc, curDoc) {
		bestDoc = doc
		bestSrc = src
	}

	if includeRemote && !sandbox && ctx.Err() == nil {
		rCtx, rCancel := context.WithTimeout(ctx, 5*time.Second)
		res := resolver
		if res == nil {
			res = core.NewDohResolver(nil, nil)
			m.mu.Lock()
			srv := m.proxySrv
			m.mu.Unlock()
			if srv != nil {
				res.SetDialControlProvider(srv.CurrentDialControl)
			}
		}
		remoteDoc, remoteSrc, err := core.FetchLatestManifest(rCtx, res, mOpts, "")
		rCancel()
		if err == nil && remoteDoc != nil && core.ManifestDocBetter(remoteDoc, curDoc) && (bestDoc == nil || core.ManifestDocBetter(remoteDoc, bestDoc)) {
			bestDoc = remoteDoc
			bestSrc = remoteSrc
		}
	}

	if bestDoc == nil || !core.ManifestDocBetter(bestDoc, curDoc) {
		return false
	}

	combinedDoc := applyPrivateNodesOverlayForDir(bestDoc, dataDir, privPath, sandbox, isolatedDir)

	var prevDoc *core.ManifestDocument
	m.mu.Lock()
	var curBase *core.ManifestDocument
	if m.manifestDoc != nil {
		curBase = m.baseManifestDoc
		if curBase == nil {
			curBase = m.manifestDoc
		}
	}
	if !core.ManifestDocBetter(bestDoc, curBase) {
		m.mu.Unlock()
		return false
	}
	prevDoc = m.manifestDoc
	m.baseManifestDoc = bestDoc
	m.manifestDoc = combinedDoc
	m.manifestVer = bestDoc.Ver
	m.manifestSrc = bestSrc
	proxySrv := m.proxySrv
	mux := m.mux
	m.mu.Unlock()

	// CLI-11: advance manifest_ver.dat only for verified on-disk cache hits here;
	// remote FetchLatestManifest commits manifest_ver.dat strictly after cache write succeeds.
	if bestSrc == "cache" && mOpts.VersionFilePath != "" && bestDoc.Ver > core.ReadPersistedManifestVersion(mOpts.VersionFilePath) {
		_ = core.WritePersistedManifestVersion(mOpts.VersionFilePath, bestDoc.Ver)
	}
	if proxySrv != nil {
		proxySrv.UpdateManifestDoc(combinedDoc, bestSrc)
	}
	if mux != nil {
		go mux.ReevaluateManifestUpdate(prevDoc, combinedDoc)
	}
	if m.logs != nil {
		m.logs.Add("INFO", "Список серверов обновлён", fmt.Sprintf("v%d (%s)", bestDoc.Ver, bestSrc))
	}
	m.checkManifestForAppUpdate(bestDoc)
	return true
}

// SetSandboxMode toggles offline sandbox protections (used by headless/live probe callers).
func (m *Manager) SetSandboxMode(v bool) {
	m.mu.Lock()
	m.sandboxMode = v
	m.mu.Unlock()
}

// IsSandbox reports whether offline sandbox mode is active.
func (m *Manager) IsSandbox() bool {
	m.mu.Lock()
	v := m.sandboxMode
	m.mu.Unlock()
	return v
}

// RecordTUNError stores the latest TUN activation failure for honest UI/diagnostics reporting.
func (m *Manager) RecordTUNError(state, msg string) {
	m.mu.Lock()
	m.lastErr = msg
	m.tunLastErr = msg
	m.tunLastState = state
	m.mu.Unlock()
	if msg != "" {
		m.logs.Add("WARN", "Ошибка TUN", msg)
	}
}

func (m *Manager) isElevated() bool {
	m.elevatedOnce.Do(func() {
		m.elevatedFlag = core.IsProcessElevated()
	})
	return m.elevatedFlag
}

// SetNoSystemProxySession suppresses OS/desktop system-proxy writes for this process
// without modifying persisted config.json settings (used by CLI --headless/--no-system-proxy).
func (m *Manager) SetNoSystemProxySession(disable bool) {
	if m == nil {
		return
	}
	m.mu.Lock()
	m.noSystemProxySession = disable
	m.mu.Unlock()
}

func (m *Manager) configureSystemProxyGuarded(expectedGen uint64, pacURL string, port int) (bool, error) {
	m.proxySyncMu.Lock()
	defer m.proxySyncMu.Unlock()
	if expectedGen != 0 && m.lifecycleGen.Load() != expectedGen {
		return false, nil
	}
	m.mu.Lock()
	running := m.running
	sandbox := m.sandboxMode
	noSys := m.noSystemProxySession
	m.mu.Unlock()
	if sandbox || !running || noSys {
		return false, nil
	}
	cfgFn := m.configureSysProxyFn
	if cfgFn == nil {
		cfgFn = core.ConfigureSystemProxy
	}
	if err := cfgFn(pacURL, port, false); err != nil {
		return false, err
	}
	envFn := m.setAGProxyEnvFn
	if envFn == nil {
		envFn = core.SetAntigravityProxyEnv
	}
	if err := envFn(fmt.Sprintf("http://127.0.0.1:%d", port)); err != nil {
		m.logs.Add("WARN", "Не удалось записать AG_LS_PROXY для Antigravity", err.Error())
	}
	m.mu.Lock()
	if expectedGen == 0 || m.lifecycleGen.Load() == expectedGen {
		if m.running {
			m.systemProxyApplied = true
		}
	}
	m.mu.Unlock()
	return true, nil
}

func (m *Manager) rollbackSystemProxyGuarded(expectedGen uint64) {
	m.proxySyncMu.Lock()
	defer m.proxySyncMu.Unlock()
	if expectedGen != 0 && m.lifecycleGen.Load() != expectedGen {
		return
	}
	m.mu.Lock()
	sandbox := m.sandboxMode
	m.mu.Unlock()
	if sandbox {
		return
	}
	rbFn := m.rollbackSysProxyFn
	if rbFn == nil {
		rbFn = core.RollbackSystemProxy
	}
	envFn := m.setAGProxyEnvFn
	if envFn == nil {
		envFn = core.SetAntigravityProxyEnv
	}
	_ = rbFn(false)
	_ = envFn("")
	m.mu.Lock()
	if expectedGen == 0 || m.lifecycleGen.Load() == expectedGen {
		m.systemProxyApplied = false
	}
	m.mu.Unlock()
}

// Start brings up the isolated local proxy, PWP-5/Phantom-TLS/Hydra-16 mux, and optional WinINet PAC.
func (m *Manager) Start(ctx context.Context) (StatusDTO, error) {
	m.lifecycleMu.Lock()
	defer m.lifecycleMu.Unlock()
	return m.startLocked(ctx)
}

func (m *Manager) startLocked(ctx context.Context) (StatusDTO, error) {
	m.mu.Lock()
	if m.running && m.proxySrv != nil {
		m.mu.Unlock()
		return m.Status(), nil
	}
	sandbox := m.sandboxMode
	dataDir := m.dataDir
	privPath := m.privateNodesPath
	isolatedDir := m.isolatedDataDir
	noSysSession := m.noSystemProxySession
	resolver := m.resolver
	optsOverride := m.manifestOptsOverride
	var existingDoc *core.ManifestDocument
	if m.manifestDoc != nil {
		existingDoc = m.baseManifestDoc
		if existingDoc == nil {
			existingDoc = m.manifestDoc
		}
	}
	existingVer := m.manifestVer
	existingSrc := m.manifestSrc
	m.mu.Unlock()

	gen := m.lifecycleGen.Add(1)
	cfg := m.store.Snapshot()

	engCfg := core.DefaultEngineConfig()
	engCfg.HTTPPort = cfg.HTTPProxyPort
	engCfg.SOCKSPort = cfg.SOCKSPort
	if !sandbox && cfg.HTTPProxyPort == config.DefaultHTTPProxyPort && IsLocalPortFree(17890) {
		engCfg.HTTPPort = 17890
		if IsLocalPortFree(17891) {
			engCfg.SOCKSPort = 17891
		}
	}
	if strings.TrimSpace(cfg.StickyRegion) != "" {
		engCfg.PreferredRegion = cfg.StickyRegion
	}
	engCfg.FailClosedRegion = cfg.FailClosedRegion
	engCfg.TransportProfile = cfg.Profile
	engCfg.EnableWSLBridge = cfg.EnableWSLBridge
	engCfg.V2.WSLBridge = cfg.EnableWSLBridge
	engCfg.CustomProxy = append([]string(nil), cfg.CustomDomains...)
	engCfg.Categories = map[string]bool{
		"antigravity": true,
		"ai":          true,
		"mcp":         true,
		"media":       false,
		"social":      true,
		"youtube":     false,
		"discord":     false,
		"telegram":    true,
	}
	engCfg.V2.DPIProfile = dpiProfileFor(cfg.Profile)
	engCfg.V2.TunMode = false
	engCfg.V2.ProxyAll = false
	engCfg.RebuildEffectiveRules()

	usingLegacy := false
	if !cfg.LegacyKeyRetired {
		if legacyUUID, _ := config.ReadLegacyV31Key(); legacyUUID != "" && !core.IsTrialOrFreeKey(legacyUUID) {
			engCfg.ClientUUID = legacyUUID
			usingLegacy = true
		}
	}

	manifestDoc := existingDoc
	manifestVer := existingVer
	manifestSrc := existingSrc
	mOpts := effectiveManifestOpts(optsOverride)
	if doc, src, err := core.LoadCachedOrEmbeddedManifest(mOpts); err == nil && doc != nil {
		if manifestDoc == nil || core.ManifestDocBetter(doc, manifestDoc) {
			manifestDoc = doc
			manifestVer = doc.Ver
			manifestSrc = src
		}
	}
	if manifestDoc != nil {
		combinedDoc := applyPrivateNodesOverlayForDir(manifestDoc, dataDir, privPath, sandbox, isolatedDir)
		core.ApplyManifestToConfig(engCfg, combinedDoc)
		manifestVer = manifestDoc.Ver
	}

	if resolver == nil {
		resolver = core.NewDohResolver(nil, nil)
	}
	muxMgr := core.NewMuxManager(engCfg, resolver)
	m.mu.Lock()
	initOAuthActive := !m.oauthUntil.IsZero() && m.now().Before(m.oauthUntil)
	if initOAuthActive {
		m.armOAuthTimerLocked(time.Until(m.oauthUntil))
	}
	m.mu.Unlock()
	if initOAuthActive {
		muxMgr.SetOAuthActive(true)
	}

	proxySrv := core.NewLocalProxyServer(core.LocalProxyOptions{
		Config:          engCfg,
		Mux:             muxMgr,
		Resolver:        resolver,
		Headless:        true,
		ManifestVer:     manifestVer,
		ManifestSrc:     manifestSrc,
		OnOAuthHostSeen: m.AutoArmOAuthWindow,
		OnRulesReloaded: func(updated *core.EngineConfig, rev uint64) {
			m.mu.Lock()
			applySys := !m.sandboxMode && !m.noSystemProxySession && m.systemProxyApplied && m.running
			srv := m.proxySrv
			m.mu.Unlock()
			if applySys && srv != nil {
				port := srv.HTTPPort()
				pacURL := fmt.Sprintf("http://127.0.0.1:%d/proxy.pac?r=%d", port, rev)
				_, _ = m.configureSystemProxyGuarded(gen, pacURL, port)
			}
		},
	})

	if err := proxySrv.Start(); err != nil {
		m.mu.Lock()
		m.lastErr = err.Error()
		m.resolver = resolver
		m.mu.Unlock()
		return m.Status(), err
	}
	// DNS-05: wire diagnostic DoH probes and site checks to live TUN physical NIC dial control & active state.
	diag.SetDoHDialControlProvider(proxySrv.CurrentDialControl)
	diag.SetTUNActiveProvider(func() bool {
		return proxySrv.TUNStatus().Active
	})

	httpPort := proxySrv.HTTPPort()
	sysApplied := false
	if cfg.ApplySystemProxy && !sandbox && !noSysSession {
		pacURL := fmt.Sprintf("http://127.0.0.1:%d/proxy.pac?r=%d", httpPort, proxySrv.PACRev())
		cfgFn := m.configureSysProxyFn
		if cfgFn == nil {
			cfgFn = core.ConfigureSystemProxy
		}
		envFn := m.setAGProxyEnvFn
		if envFn == nil {
			envFn = core.SetAntigravityProxyEnv
		}
		m.proxySyncMu.Lock()
		errSys := cfgFn(pacURL, httpPort, false)
		var errEnv error
		if errSys == nil {
			errEnv = envFn(fmt.Sprintf("http://127.0.0.1:%d", httpPort))
		}
		m.proxySyncMu.Unlock()
		if errSys != nil {
			m.logs.Add("WARN", "Не удалось применить системный Smart PAC Windows", errSys.Error())
		} else {
			sysApplied = true
			if errEnv != nil {
				m.logs.Add("WARN", "Не удалось записать AG_LS_PROXY для Antigravity", errEnv.Error())
			}
		}
	}
	if !sandbox {
		if synced, errCodex := core.SyncCodexProxyEnvIfInstalled(httpPort); errCodex != nil {
			m.logs.Add("WARN", "Не удалось обновить прокси в .codex\\.env", errCodex.Error())
		} else if synced {
			m.logs.Add("INFO", "Прокси для Codex Desktop синхронизирован", fmt.Sprintf("127.0.0.1:%d (.codex\\.env)", httpPort))
		}
	}

	muxMgr.StartMonitors(func(reason string, failoverMs int64) {
		m.logs.Add("INFO", "Аварийное переключение узла", fmt.Sprintf("%s (%d мс)", reason, failoverMs))
	})

	bgCtx, bgCancel := context.WithCancel(context.Background())

	var lateDoc *core.ManifestDocument
	var lateSrc string
	m.mu.Lock()
	m.running = true
	m.startedAt = time.Now()
	m.lastErr = ""
	m.tunLastErr = ""
	m.tunLastState = ""
	m.systemProxyApplied = sysApplied
	m.liveProfile = ""
	m.liveRegion = ""
	m.usingLegacyKey = usingLegacy
	m.legacyRunningNotice = ""
	if manifestDoc != nil {
		var curBase *core.ManifestDocument
		if m.manifestDoc != nil {
			curBase = m.baseManifestDoc
			if curBase == nil {
				curBase = m.manifestDoc
			}
		}
		if curBase == nil || core.ManifestDocBetter(manifestDoc, curBase) {
			m.baseManifestDoc = manifestDoc
			m.manifestDoc = applyPrivateNodesOverlayForDir(manifestDoc, dataDir, privPath, sandbox, isolatedDir)
			m.manifestVer = manifestVer
			m.manifestSrc = manifestSrc
		} else if core.ManifestDocBetter(curBase, manifestDoc) {
			lateDoc = m.manifestDoc
			lateSrc = m.manifestSrc
		}
	}
	m.resolver = resolver
	m.mux = muxMgr
	m.proxySrv = proxySrv
	m.bgCtx = bgCtx
	m.bgCancel = bgCancel
	m.mu.Unlock()

	if lateDoc != nil {
		proxySrv.UpdateManifestDoc(lateDoc, lateSrc)
	}

	if usingLegacy {
		m.logs.Add("INFO", "Обнаружен ранний ключ v3.1.0", "Подхвачен в тихом режиме; при истечении автоматически перейдёт на бесплатный режим.")
	}
	if !sandbox && httpPort != 17890 {
		go func() {
			if notice := detectLegacyV3RunningNotice(); notice != "" && bgCtx.Err() == nil {
				m.mu.Lock()
				if m.lifecycleGen.Load() == gen {
					m.legacyRunningNotice = notice
				}
				m.mu.Unlock()
				m.logs.Add("INFO", "Порт :17890 занят", notice)
			}
		}()
	}
	m.logs.Add("INFO", "Локальный обход v4 запущен", fmt.Sprintf("HTTP/PAC :%d · SOCKS5 :%d", httpPort, proxySrv.SOCKSPort()))

	if !sandbox {
		// Activate Wintun synchronously BEFORE WarmConnect so outbound sockets bind
		// via PhysicalDialControl (IP_UNICAST_IF) from the very first dial.
		if cfg.Mode == "tun" {
			if tunErr := m.applyModeLocked("tun", cfg.FullTUN); tunErr != nil {
				m.mu.Lock()
				m.lastErr = tunErr.Error()
				m.mu.Unlock()
				m.logs.Add("WARN", "Не удалось запустить TUN при старте — требуется запуск от Администратора", tunErr.Error())
			}
		}
		go m.backgroundConnectAndWatch(bgCtx, resolver, muxMgr, proxySrv, mOpts)
	}

	return m.Status(), nil
}

func (m *Manager) backgroundConnectAndWatch(
	ctx context.Context,
	resolver *core.DohResolver,
	muxMgr *core.MuxManager,
	proxySrv *core.LocalProxyServer,
	mOpts core.ManifestVerifierOptions,
) {
	// Start background manifest refresh asynchronously so WarmConnect begins on millisecond 0 using cached/embedded manifest.
	go func() {
		mCtx, mCancel := context.WithTimeout(ctx, 4*time.Second)
		doc, src, merr := core.FetchLatestManifest(mCtx, resolver, mOpts, "")
		mCancel()
		if ctx.Err() != nil {
			return
		}
		if merr == nil && doc != nil {
			var prevDoc *core.ManifestDocument
			var combinedDoc *core.ManifestDocument
			m.mu.Lock()
			curBase := m.baseManifestDoc
			if curBase == nil {
				curBase = m.manifestDoc
			}
			newer := core.ManifestDocBetter(doc, curBase)
			dataDir := m.dataDir
			privPath := m.privateNodesPath
			sandbox := m.sandboxMode
			isolatedDir := m.isolatedDataDir
			m.mu.Unlock()
			if newer {
				combinedDoc = applyPrivateNodesOverlayForDir(doc, dataDir, privPath, sandbox, isolatedDir)
				m.mu.Lock()
				curBase2 := m.baseManifestDoc
				if curBase2 == nil {
					curBase2 = m.manifestDoc
				}
				if core.ManifestDocBetter(doc, curBase2) {
					prevDoc = m.manifestDoc
					m.baseManifestDoc = doc
					m.manifestDoc = combinedDoc
					m.manifestVer = doc.Ver
					m.manifestSrc = src
				} else {
					newer = false
				}
				m.mu.Unlock()
			}
			if newer {
				// CLI-11: manifest_ver.dat is committed atomically by FetchLatestManifest only when cache write succeeds.
				proxySrv.UpdateManifestDoc(combinedDoc, src)
				m.logs.Add("INFO", "Список серверов обновлён", fmt.Sprintf("v%d (%s)", doc.Ver, src))
				go muxMgr.ReevaluateManifestUpdate(prevDoc, combinedDoc)
				m.checkManifestForAppUpdate(doc)
			}
		} else if merr != nil {
			m.logs.Add("WARN", "Свежий манифест недоступен, используется кэш/встроенный", merr.Error())
		}
	}()

	go m.watchManifestLoop(ctx)

	if ctx.Err() != nil {
		return
	}
	wCtx, wCancel := context.WithTimeout(ctx, 30*time.Second)
	err := muxMgr.WarmConnect(wCtx)
	wCancel()
	needConnectLog := false
	if err != nil && ctx.Err() == nil {
		if m.HandleLicenseError(err.Error()) {
			wCtx2, wCancel2 := context.WithTimeout(ctx, 15*time.Second)
			err2 := muxMgr.WarmConnect(wCtx2)
			wCancel2()
			if err2 == nil && ctx.Err() == nil {
				snap := muxMgr.Snapshot()
				m.logs.Add("INFO", "Туннель подключён", fmt.Sprintf("%s · %s", snap.Protocol, snap.ActiveNode))
			} else if ctx.Err() == nil {
				needConnectLog = true
			}
		} else {
			m.logs.Add("WARN", "Подключение к узлам заняло больше времени", err.Error())
			needConnectLog = true
		}
	} else if ctx.Err() == nil {
		snap := muxMgr.Snapshot()
		m.logs.Add("INFO", "Туннель подключён", fmt.Sprintf("%s · %s", snap.Protocol, snap.ActiveNode))
	}

	m.mu.Lock()
	watchLegacy := m.usingLegacyKey
	m.mu.Unlock()
	if !watchLegacy && !needConnectLog {
		return
	}

	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			snap := muxMgr.Snapshot()
			if needConnectLog && snap.Connected {
				needConnectLog = false
				m.logs.Add("INFO", "Туннель подключён", fmt.Sprintf("%s · %s (после задержки)", snap.Protocol, snap.ActiveNode))
			}
			m.mu.Lock()
			stillLegacy := m.usingLegacyKey
			m.mu.Unlock()
			if stillLegacy {
				if m.HandleLicenseError(snap.LastLicenseError) {
					wCtx3, wCancel3 := context.WithTimeout(ctx, 12*time.Second)
					_ = muxMgr.WarmConnect(wCtx3)
					wCancel3()
					return
				}
			} else if !needConnectLog {
				return
			}
		}
	}
}

func (m *Manager) watchManifestLoop(ctx context.Context) {
	localTicker := time.NewTicker(15 * time.Second)
	remoteTicker := time.NewTicker(5 * time.Minute)
	defer localTicker.Stop()
	defer remoteTicker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-localTicker.C:
			m.RefreshManifest(ctx, false)
		case <-remoteTicker.C:
			m.RefreshManifest(ctx, true)
		}
	}
}

// HandleLicenseError silently retires an expired legacy v3.1.0 key without disturbing the user.
func (m *Manager) HandleLicenseError(errText string) bool {
	up := strings.ToUpper(strings.TrimSpace(errText))
	if up == "" {
		return false
	}
	if !strings.Contains(up, "KEY_EXPIRED") && !strings.Contains(up, "INVALID_KEY") {
		return false
	}

	m.mu.Lock()
	wasLegacy := m.usingLegacyKey
	srv := m.proxySrv
	if wasLegacy {
		m.usingLegacyKey = false
		m.lastErr = ""
	}
	m.mu.Unlock()

	if !wasLegacy {
		return false
	}
	_ = m.store.RetireLegacyKey()
	if srv != nil {
		srv.SetClientUUID("")
	}
	m.logs.Add("INFO", "Срок раннего ключа завершился", "Переключено на бесплатный AI-режим автоматически, без сброса работы.")
	return true
}

// Stop tears down TUN, rolls back WinINet proxy cleanly if applied, and closes the local proxy.
func (m *Manager) Stop() (StatusDTO, error) {
	m.lifecycleMu.Lock()
	defer m.lifecycleMu.Unlock()
	return m.stopLocked()
}

func (m *Manager) stopLocked() (StatusDTO, error) {
	m.lifecycleGen.Add(1)
	m.mu.Lock()
	cancel := m.bgCancel
	srv := m.proxySrv
	mux := m.mux
	res := m.resolver
	wasSys := m.systemProxyApplied
	sandbox := m.sandboxMode
	m.running = false
	m.startedAt = time.Time{}
	m.oauthUntil = time.Time{}
	if m.oauthTimer != nil {
		m.oauthTimer.Stop()
		m.oauthTimer = nil
	}
	m.systemProxyApplied = false
	m.liveProfile = ""
	m.liveRegion = ""
	m.tunLastErr = ""
	m.tunLastState = ""
	m.bgCtx = nil
	m.bgCancel = nil
	m.proxySrv = nil
	m.mux = nil
	// Keep m.resolver persistent across reconnects (only drop idle sockets).
	m.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	if srv != nil {
		_ = srv.SetTUNEnabled(false, false)
		srv.Close()
	}
	if mux != nil {
		mux.SetOAuthActive(false)
		mux.Close()
	}
	if res != nil {
		res.CloseIdleConnections()
	}
	if !sandbox {
		if wasSys {
			m.rollbackSystemProxyGuarded(0)
		} else {
			// CLI-17: always clear AG_LS_PROXY on stopLocked even if WinINet PAC wasn't active.
			m.proxySyncMu.Lock()
			envFn := m.setAGProxyEnvFn
			if envFn == nil {
				envFn = core.SetAntigravityProxyEnv
			}
			_ = envFn("")
			m.proxySyncMu.Unlock()
		}
		if errCodex := core.CleanupCodexProxyEnvFile(); errCodex != nil {
			m.logs.Add("WARN", "Не удалось очистить прокси в .codex\\.env", errCodex.Error())
		}
	}
	m.logs.Add("INFO", "Обход и локальный прокси остановлены", "")
	return m.Status(), nil
}

// EffectiveProfile returns the active live transport profile override if set, otherwise the persisted store profile.
func (m *Manager) EffectiveProfile() string {
	if m == nil {
		return "auto"
	}
	m.mu.Lock()
	liveProf := strings.ToLower(strings.TrimSpace(m.liveProfile))
	m.mu.Unlock()
	if liveProf != "" {
		return liveProf
	}
	if m.store == nil {
		return "auto"
	}
	p := strings.ToLower(strings.TrimSpace(m.store.Snapshot().Profile))
	if p == "" {
		return "auto"
	}
	return p
}

// ClearLiveOverrides resets uncommitted trial profile/region overrides before applying persisted store settings.
func (m *Manager) ClearLiveOverrides(clearProfile, clearRegion bool) {
	if m == nil {
		return
	}
	m.mu.Lock()
	if clearProfile {
		m.liveProfile = ""
	}
	if clearRegion {
		m.liveRegion = ""
	}
	m.mu.Unlock()
}

// ApplyLiveSettings pushes custom domains, Sticky Region, FailClosed policy, profile, and OAuth hosts to the running engine
// while preserving uncommitted live transport/region trial overrides until ClearLiveOverrides is called.
func (m *Manager) ApplyLiveSettings() {
	m.applyLiveSettingsInternal()
}

func (m *Manager) applyLiveSettingsInternal() {
	m.applyLiveMu.Lock()
	defer m.applyLiveMu.Unlock()

	cfg := m.store.Snapshot()

	m.mu.Lock()
	srv := m.proxySrv
	mux := m.mux
	running := m.running
	sandbox := m.sandboxMode
	noSys := m.noSystemProxySession
	wasSys := m.systemProxyApplied
	liveProf := m.liveProfile
	liveReg := m.liveRegion
	gen := m.lifecycleGen.Load()
	var oauthHosts []string
	var oauthTTL time.Duration
	oauthActive := false
	if !m.oauthUntil.IsZero() {
		rem := time.Until(m.oauthUntil)
		if rem > 0 {
			oauthHosts = pac.DefaultOAuthTurnstileHosts
			oauthTTL = rem
			oauthActive = true
			m.armOAuthTimerLocked(rem)
		} else {
			m.oauthUntil = time.Time{}
			if m.oauthTimer != nil {
				m.oauthTimer.Stop()
				m.oauthTimer = nil
			}
		}
	}
	m.mu.Unlock()

	if !running || srv == nil || m.lifecycleGen.Load() != gen {
		return
	}
	if mux != nil {
		mux.SetOAuthActive(oauthActive)
	}
	effProf := cfg.Profile
	if liveProf != "" {
		effProf = liveProf
	}
	effReg := cfg.StickyRegion
	if liveReg != "" {
		effReg = liveReg
	}
	wslBridge := cfg.EnableWSLBridge
	rev := srv.ApplyRuntimeSettingsStruct(core.RuntimeSettingsUpdate{
		CustomDomains:    cfg.CustomDomains,
		PreferredRegion:  effReg,
		FailClosedRegion: &cfg.FailClosedRegion,
		TransportProfile: effProf,
		DPIProfile:       dpiProfileFor(effProf),
		TempDomains:      oauthHosts,
		TempTTL:          oauthTTL,
		EnableWSLBridge:  &wslBridge,
	})

	if !sandbox {
		if cfg.ApplySystemProxy && !wasSys && !noSys {
			port := srv.HTTPPort()
			pacURL := fmt.Sprintf("http://127.0.0.1:%d/proxy.pac?r=%d", port, rev)
			if applied, err := m.configureSystemProxyGuarded(gen, pacURL, port); err == nil && applied {
				m.mu.Lock()
				if m.lifecycleGen.Load() == gen && m.running {
					m.systemProxyApplied = true
				}
				m.mu.Unlock()
			}
		} else if !cfg.ApplySystemProxy && wasSys {
			m.rollbackSystemProxyGuarded(gen)
		}
	}
}

// ForceReapplySystemProxy writes the active PAC URL and AG_LS_PROXY for the running ports.
func (m *Manager) ForceReapplySystemProxy() error {
	m.mu.Lock()
	running := m.running
	sandbox := m.sandboxMode
	noSys := m.noSystemProxySession
	srv := m.proxySrv
	gen := m.lifecycleGen.Load()
	m.mu.Unlock()
	if !running || srv == nil || sandbox || noSys {
		return nil
	}
	port := srv.HTTPPort()
	pacURL := fmt.Sprintf("http://127.0.0.1:%d/proxy.pac?r=%d", port, srv.PACRev())
	applied, err := m.configureSystemProxyGuarded(gen, pacURL, port)
	if err != nil {
		return err
	}
	if applied {
		m.mu.Lock()
		if m.lifecycleGen.Load() == gen && m.running {
			m.systemProxyApplied = true
		}
		m.mu.Unlock()
		m.logs.Add("INFO", "Системный прокси и AG_LS_PROXY переприменены", fmt.Sprintf(":%d", port))
	}
	return nil
}

// SwitchTransportProfile hot-swaps the active PWP-5 transport profile ("auto", "stealth", "ip-bypass")
// without tearing down LocalProxyServer, WinINet, TUN, or DoH.
func (m *Manager) SwitchTransportProfile(ctx context.Context, profile string) error {
	m.mu.Lock()
	running := m.running
	sandbox := m.sandboxMode
	mux := m.mux
	m.liveProfile = strings.ToLower(strings.TrimSpace(profile))
	m.mu.Unlock()

	m.applyLiveSettingsInternal()
	if !running || sandbox || mux == nil {
		return nil
	}
	m.logs.Add("INFO", "Бесшовное переключение профиля DPI", profile)
	return mux.SwitchTransportProfile(ctx, profile, core.DPIProfile(dpiProfileFor(profile)))
}

// ForceReconnectProfile opens a brand-new Make-Before-Break PWP-5 session for profile without trying to resume a wedged carrier.
func (m *Manager) ForceReconnectProfile(ctx context.Context, profile string) error {
	m.mu.Lock()
	running := m.running
	sandbox := m.sandboxMode
	mux := m.mux
	m.liveProfile = strings.ToLower(strings.TrimSpace(profile))
	m.mu.Unlock()

	m.applyLiveSettingsInternal()
	if !running || sandbox || mux == nil {
		return nil
	}
	m.clearRegionHealthCache("")
	m.logs.Add("INFO", "Принудительный реконнект PWP-5 (свежая сессия)", profile)
	return mux.ForceReconnectProfile(ctx, profile, core.DPIProfile(dpiProfileFor(profile)))
}

// SwitchRegion cleanly switches the live exit region using Make-Before-Break draining (or Hard Cut for OAuth/403).
func (m *Manager) SwitchRegion(ctx context.Context, region string, hardCut bool) error {
	cfg := m.store.Snapshot()
	m.mu.Lock()
	running := m.running
	sandbox := m.sandboxMode
	mux := m.mux
	normReg := strings.ToUpper(strings.TrimSpace(region))
	if normReg == "" || normReg == "AUTO" {
		normReg = ""
	}
	m.liveRegion = normReg
	m.mu.Unlock()

	m.applyLiveSettingsInternal()
	if !running || sandbox || mux == nil {
		return nil
	}
	m.clearRegionHealthCache(region)
	m.logs.Add("INFO", "Переключение региона выхода", fmt.Sprintf("%s (failClosed=%v)", region, cfg.FailClosedRegion))
	return mux.SwitchRegion(ctx, region, cfg.FailClosedRegion, hardCut)
}

// OnSystemResume wakes active tunnel carriers asynchronously on Windows resume/power wake events.
func (m *Manager) OnSystemResume(reason string) {
	m.mu.Lock()
	running := m.running
	sandbox := m.sandboxMode
	mux := m.mux
	srv := m.proxySrv
	m.mu.Unlock()
	if !running || sandbox || mux == nil {
		return
	}
	go func() {
		if srv != nil {
			_ = srv.RefreshTUNPhysicalInterface()
		}
		_, _ = mux.TriggerInstantWake(reason)
	}()
}

// ReconnectForProfile switches transport profile without dropping listeners or TUN.
func (m *Manager) ReconnectForProfile(ctx context.Context, profile string) error {
	err := m.SwitchTransportProfile(ctx, profile)
	m.ClearLiveOverrides(true, false)
	return err
}

// IsLocalPortFree reports whether 127.0.0.1:port can be bound.
func IsLocalPortFree(port int) bool {
	if port <= 0 {
		return false
	}
	ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		return false
	}
	_ = ln.Close()
	return true
}

// ApplyMode toggles Windows Wintun TUN live when the engine is running.
func (m *Manager) ApplyMode(mode string, fullTUN bool) error {
	m.lifecycleMu.Lock()
	defer m.lifecycleMu.Unlock()
	return m.applyModeLocked(mode, fullTUN)
}

func (m *Manager) applyModeLocked(mode string, fullTUN bool) error {
	m.mu.Lock()
	running := m.running
	sandbox := m.sandboxMode
	srv := m.proxySrv
	m.mu.Unlock()

	enable := strings.EqualFold(strings.TrimSpace(mode), "tun")
	if sandbox {
		m.mu.Lock()
		m.tunLastErr = ""
		m.tunLastState = ""
		m.mu.Unlock()
		return nil
	}
	if enable && !core.IsProcessElevated() {
		msg := "Для системного TUN-адаптера запустите PixelTunnel v4 от имени Администратора."
		m.mu.Lock()
		m.lastErr = msg
		m.tunLastErr = msg
		m.tunLastState = "admin_required"
		m.mu.Unlock()
		m.logs.Add("WARN", "TUN требует прав Администратора", msg)
		return fmt.Errorf("%s", msg)
	}
	if !running || srv == nil {
		if !enable && srv != nil {
			_ = srv.SetTUNEnabled(false, false)
		}
		m.mu.Lock()
		m.lastErr = ""
		m.tunLastErr = ""
		m.tunLastState = ""
		m.mu.Unlock()
		return nil
	}
	if err := srv.SetTUNEnabled(enable, fullTUN); err != nil {
		tunState := "error"
		if !core.IsProcessElevated() {
			tunState = "admin_required"
		}
		m.mu.Lock()
		m.lastErr = err.Error()
		m.tunLastErr = err.Error()
		m.tunLastState = tunState
		m.mu.Unlock()
		m.logs.Add("WARN", "Не удалось изменить режим TUN", err.Error())
		return err
	}
	m.mu.Lock()
	m.lastErr = ""
	m.tunLastErr = ""
	m.tunLastState = ""
	m.mu.Unlock()
	if enable {
		if fullTUN {
			m.logs.Add("INFO", "Переключено на Весь ПК (TUN)", fmt.Sprintf("wintun.dll запущен (%s)", core.TUNAdapterName))
		} else {
			m.logs.Add("INFO", "Переключено на Точечный TUN", fmt.Sprintf("wintun.dll запущен (%s)", core.TUNAdapterName))
		}
	} else {
		m.logs.Add("INFO", "Переключено на Smart PAC", "")
	}
	return nil
}

// RefreshPAC delegates live settings update so PAC rules update atomically.
func (m *Manager) RefreshPAC() {
	m.ApplyLiveSettings()
}

func (m *Manager) armOAuthTimerLocked(rem time.Duration) {
	if m.oauthTimer != nil {
		m.oauthTimer.Stop()
		m.oauthTimer = nil
	}
	if rem <= 0 {
		return
	}
	m.oauthTimer = time.AfterFunc(rem+25*time.Millisecond, func() {
		m.mu.Lock()
		if m.oauthUntil.IsZero() || m.now().Before(m.oauthUntil) {
			m.mu.Unlock()
			return
		}
		m.oauthUntil = time.Time{}
		m.oauthTimer = nil
		mux := m.mux
		m.mu.Unlock()
		if mux != nil {
			mux.SetOAuthActive(false)
		}
	})
}

// StartOAuthWindow activates the 3-minute Clean OAuth + Turnstile host bundle through the active region.
func (m *Manager) StartOAuthWindow() StatusDTO {
	m.mu.Lock()
	m.oauthUntil = time.Now().Add(OAuthWindowDuration)
	m.oauthManualStopUntil = time.Time{}
	m.armOAuthTimerLocked(OAuthWindowDuration)
	mux := m.mux
	m.mu.Unlock()
	if mux != nil {
		mux.SetOAuthActive(true)
	}
	m.ApplyLiveSettings()
	m.logs.Add("INFO", "Окно «Чистый OAuth 3 мин» активно", fmt.Sprintf("%d хостов OAuth/Turnstile", len(pac.DefaultOAuthTurnstileHosts)))
	return m.Status()
}

// StopOAuthWindow closes the Clean OAuth window early and enforces a 60s auto-arm cooldown.
func (m *Manager) StopOAuthWindow() StatusDTO {
	m.mu.Lock()
	m.oauthUntil = time.Time{}
	if m.oauthTimer != nil {
		m.oauthTimer.Stop()
		m.oauthTimer = nil
	}
	m.oauthManualStopUntil = time.Now().Add(60 * time.Second)
	m.cleanBrowserNote = ""
	mux := m.mux
	m.mu.Unlock()
	if mux != nil {
		mux.SetOAuthActive(false)
	}
	m.ApplyLiveSettings()
	m.logs.Add("INFO", "Окно «Чистый OAuth» закрыто", "")
	return m.Status()
}

// AutoArmOAuthWindow silently arms or refreshes the 3-minute Clean OAuth window when OAuth/challenge hosts are observed.
func (m *Manager) AutoArmOAuthWindow(host, proc string) {
	if m == nil {
		return
	}
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if h == "" {
		return
	}
	// Shared Google hosts (accounts.google.com / accounts.youtube.com) require an AI/IDE process caller so Gmail/YouTube never triggers OAuth mode.
	if isSharedGoogleOAuthHost(h) && !core.IsAIProcessName(proc) {
		return
	}
	now := m.now()
	m.mu.Lock()
	if !m.running {
		m.mu.Unlock()
		return
	}
	if !m.oauthManualStopUntil.IsZero() && now.Before(m.oauthManualStopUntil) {
		m.mu.Unlock()
		return
	}
	if !m.oauthUntil.IsZero() && m.oauthUntil.Sub(now) > 150*time.Second {
		m.mu.Unlock()
		return
	}
	m.oauthUntil = now.Add(OAuthWindowDuration)
	m.armOAuthTimerLocked(OAuthWindowDuration)
	hasSrv := m.proxySrv != nil
	mux := m.mux
	gen := m.lifecycleGen.Load()
	bgCtx := m.bgCtx
	m.mu.Unlock()

	if mux != nil {
		mux.SetOAuthActive(true)
	}
	m.logs.Add("INFO", "Авто-активация окна «Чистый OAuth 3 мин»", fmt.Sprintf("%s (%s)", h, proc))
	if hasSrv {
		go func(expectedGen uint64, lifecycleCtx context.Context) {
			if m.lifecycleGen.Load() != expectedGen {
				return
			}
			if lifecycleCtx != nil && lifecycleCtx.Err() != nil {
				return
			}
			m.ApplyLiveSettings()
		}(gen, bgCtx)
	}
}

func isSharedGoogleOAuthHost(host string) bool {
	return host == "accounts.google.com" || strings.HasSuffix(host, ".accounts.google.com") ||
		host == "accounts.youtube.com" || strings.HasSuffix(host, ".accounts.youtube.com")
}

// LaunchCleanOAuthBrowser activates the 3-min Clean OAuth window and opens an isolated --disable-quic Edge/Chrome window.
func (m *Manager) LaunchCleanOAuthBrowser() StatusDTO {
	cfg := m.store.Snapshot()
	httpPort, _ := m.ActualPorts()
	cmdArgs := buildCleanBrowserCmd(httpPort)

	m.mu.Lock()
	if m.oauthUntil.Before(time.Now()) {
		m.oauthUntil = time.Now().Add(OAuthWindowDuration)
		m.armOAuthTimerLocked(OAuthWindowDuration)
	}
	sandbox := m.sandboxMode
	mux := m.mux
	m.mu.Unlock()
	if mux != nil {
		mux.SetOAuthActive(true)
	}
	m.ApplyLiveSettings()

	if sandbox {
		m.mu.Lock()
		m.cleanBrowserNote = fmt.Sprintf("Песочница: команда чистого браузера (--disable-quic, порт %d) проверена.", httpPort)
		m.mu.Unlock()
		m.logs.Add("INFO", "Чистое окно OAuth (sandbox)", cmdArgs)
		return m.Status()
	}

	if bin := findChromiumBinary(); bin != "" {
		profileDir := filepath.Join(core.DefaultStateDir(), "oauth_profile")
		_ = os.MkdirAll(profileDir, 0o700)
		args := []string{
			fmt.Sprintf("--proxy-server=http://127.0.0.1:%d", httpPort),
			"--disable-quic",
			"--no-first-run",
			"--user-data-dir=" + profileDir,
			"https://accounts.google.com",
		}
		if err := core.LaunchDeElevated(bin, args, "", nil); err == nil {
			m.mu.Lock()
			m.cleanBrowserNote = fmt.Sprintf("Открыто чистое окно %s (--disable-quic, профиль oauth_profile) через :%d.", filepath.Base(bin), httpPort)
			m.mu.Unlock()
			m.logs.Add("INFO", "Открыто чистое окно входа (--disable-quic)", cmdArgs)
			return m.Status()
		}
	}

	m.mu.Lock()
	m.cleanBrowserNote = fmt.Sprintf("Автозапуск Edge/Chrome не сработал; запустите вручную (%s, порт %d).", cfg.StickyRegion, httpPort)
	m.mu.Unlock()
	m.logs.Add("WARN", "Не найден Edge/Chrome для чистого окна", cmdArgs)
	return m.Status()
}

// BuildPACPreview returns the exact active Zero-DNS Smart PAC script.
func (m *Manager) BuildPACPreview() string {
	m.mu.Lock()
	srv := m.proxySrv
	oauthActive := !m.oauthUntil.IsZero() && time.Now().Before(m.oauthUntil)
	m.mu.Unlock()

	if srv != nil {
		return srv.PACScript()
	}
	cfg := m.store.Snapshot()
	var oauthHosts []string
	if oauthActive {
		oauthHosts = pac.DefaultOAuthTurnstileHosts
	}
	return pac.GenerateSmartPACJSWithOAuth(cfg.HTTPProxyPort, cfg.SOCKSPort, cfg.CustomDomains, oauthHosts, m.BypassHosts())
}

// ActualPorts returns currently bound HTTP/PAC and SOCKS5 ports, or configured defaults when stopped.
func (m *Manager) ActualPorts() (int, int) {
	cfg := m.store.Snapshot()
	m.mu.Lock()
	srv := m.proxySrv
	m.mu.Unlock()
	if srv != nil {
		return srv.HTTPPort(), srv.SOCKSPort()
	}
	return cfg.HTTPProxyPort, cfg.SOCKSPort
}

// BypassHosts returns server IPs that must go DIRECT to prevent proxy recursion.
func (m *Manager) BypassHosts() []string {
	m.mu.Lock()
	mux := m.mux
	m.mu.Unlock()
	var snap core.MuxManagerSnapshot
	hasSnap := false
	if mux != nil {
		snap = mux.Snapshot()
		hasSnap = true
	}
	return bypassHostsFromSnapshot(hasSnap, snap)
}

// LocalToken returns the loopback API auth token of the active local proxy, if running.
func (m *Manager) LocalToken() string {
	if m == nil {
		return ""
	}
	m.mu.Lock()
	srv := m.proxySrv
	m.mu.Unlock()
	if srv != nil {
		return srv.LocalToken()
	}
	return ""
}

// IsHostDirectBypass reports whether the active local proxy rule matcher routes host DIRECT.
func (m *Manager) IsHostDirectBypass(host string) (bool, string) {
	if m == nil {
		return false, ""
	}
	m.mu.Lock()
	srv := m.proxySrv
	m.mu.Unlock()
	if srv == nil {
		return false, ""
	}
	act := srv.ClassifyHost(host)
	if strings.EqualFold(act.Action, "DIRECT") {
		return true, strings.TrimSpace(act.Rule)
	}
	return false, ""
}

func bypassHostsFromSnapshot(hasSnap bool, snap core.MuxManagerSnapshot) []string {
	out := []string{"78.17.144.143", "46.8.112.107", "185.103.103.162"}
	if hasSnap {
		for _, n := range snap.Nodes {
			if n.Host != "" {
				out = append(out, n.Host)
			}
		}
	}
	return out
}

// Status returns the complete live snapshot of the engine.
func (m *Manager) Status() StatusDTO {
	cfg := m.store.Snapshot()
	httpPort, socksPort := m.ActualPorts()

	m.mu.Lock()
	running := m.running
	startedAt := m.startedAt
	lastErr := m.lastErr
	mgrTunLastErr := m.tunLastErr
	mgrTunLastState := m.tunLastState
	sysApplied := m.systemProxyApplied
	manifestVer := m.manifestVer
	baseManifestDoc := m.baseManifestDoc
	manifestDoc := m.manifestDoc
	legacyNotice := m.legacyRunningNotice
	cleanNote := m.cleanBrowserNote
	mux := m.mux
	srv := m.proxySrv
	bgCtx := m.bgCtx
	updAvail := m.updateAvailableVersion
	updState := m.updateState
	updPct := m.updateProgressPct
	updErr := m.updateError
	oauthRemaining := 0
	oauthActive := false
	oauthExpiredNow := false
	if !m.oauthUntil.IsZero() {
		rem := int(time.Until(m.oauthUntil).Seconds())
		if rem > 0 {
			oauthActive = true
			oauthRemaining = rem
		} else {
			m.oauthUntil = time.Time{}
			if m.oauthTimer != nil {
				m.oauthTimer.Stop()
				m.oauthTimer = nil
			}
			oauthExpiredNow = true
		}
	}
	m.mu.Unlock()

	if oauthExpiredNow && mux != nil {
		mux.SetOAuthActive(false)
	}

	var muxSnap core.MuxManagerSnapshot
	hasMuxSnap := false
	if mux != nil {
		muxSnap = mux.Snapshot()
		hasMuxSnap = true
	}
	clamped16KB := hasMuxSnap && muxSnap.Clamped16KB
	availableRegions := buildAvailableRegions(manifestDoc, clamped16KB)

	state := "disconnected"
	activeTransport := "Ожидание"
	activeNode := ""
	activeRegion := resolveDisplayStickyRegion(cfg.StickyRegion, availableRegions)
	var rtt int64
	var uptime int64
	var tx, rx int64

	if running {
		state = "connecting"
		activeTransport = transportLabelForProfile(cfg.Profile)
		if !startedAt.IsZero() {
			uptime = int64(time.Since(startedAt).Seconds())
		}
		if hasMuxSnap {
			if muxSnap.Connected {
				state = "connected"
				if muxSnap.Protocol != "" {
					activeTransport = muxSnap.Protocol
				}
				activeNode = muxSnap.ActiveNode
				if connReg := inferConnectedRegionLabel(activeNode, manifestDoc); connReg != "" {
					activeRegion = connReg
				}
				if muxSnap.PingMs > 0 {
					rtt = muxSnap.PingMs
				}
			} else if muxSnap.LastConnectError != "" && lastErr == "" {
				lastErr = muxSnap.LastConnectError
			}
			tx += muxSnap.BytesUp
			rx += muxSnap.BytesDown
		}
		if srv != nil {
			stx, srx, _ := srv.ByteCounters()
			if stx > tx {
				tx = stx
			}
			if srx > rx {
				rx = srx
			}
		}
	}

	pacURL := ""
	if running && httpPort > 0 {
		pacURL = fmt.Sprintf("http://127.0.0.1:%d/proxy.pac", httpPort)
	}

	isElevated := m.isElevated()
	tunActive := false
	tunState := "stopped"
	tunAdapterName := core.TUNAdapterName
	tunTCPFlows := 0
	tunUDPFlows := 0
	tunFakeIPs := 0
	tunLastErr := mgrTunLastErr
	tunWFPActive := false
	tunWFPErr := ""
	tunIPv6Sinkhole := false
	var tunPhysIfIdx uint32

	if srv != nil {
		ts := srv.TUNStatus()
		tunActive = ts.Active
		tunWFPActive = ts.WFPActive
		tunWFPErr = ts.WFPError
		tunIPv6Sinkhole = ts.IPv6SinkholeActive
		tunPhysIfIdx = ts.PhysIfIndex
		if strings.TrimSpace(ts.AdapterName) != "" {
			tunAdapterName = ts.AdapterName
		}
		tunTCPFlows = ts.TCPFlows
		tunUDPFlows = ts.UDPFlows
		tunFakeIPs = ts.FakeIPEntries
		switch {
		case ts.Active:
			tunState = "active"
			tunLastErr = ""
		case ts.Status == "admin_required":
			tunState = "admin_required"
			if ts.LastError != "" {
				tunLastErr = ts.LastError
			}
		case ts.Status == "error" || ts.Status == "unsupported":
			if strings.EqualFold(cfg.Mode, "tun") || tunLastErr != "" {
				tunState = "error"
				if ts.LastError != "" {
					tunLastErr = ts.LastError
				}
			}
		default:
			tunState = "stopped"
			if ts.LastError != "" && tunLastErr == "" && strings.EqualFold(cfg.Mode, "tun") {
				tunLastErr = ts.LastError
			}
		}
	}
	if !tunActive {
		if mgrTunLastState != "" && (tunState == "stopped" || tunState == "") {
			tunState = mgrTunLastState
		}
		if !isElevated && strings.EqualFold(cfg.Mode, "tun") && tunState == "stopped" {
			tunState = "admin_required"
		}
		if tunLastErr != "" && tunState == "stopped" {
			if !isElevated {
				tunState = "admin_required"
			} else {
				tunState = "error"
			}
		}
	}

	wintunStatus := fmt.Sprintf("Остановлен (%s · драйвер wintun готов)", tunAdapterName)
	switch {
	case tunActive:
		wintunStatus = fmt.Sprintf("Активен (%s · TCP:%d · UDP:%d · IP:%d)", tunAdapterName, tunTCPFlows, tunUDPFlows, tunFakeIPs)
	case tunState == "admin_required":
		wintunStatus = "Нужны права Администратора (UAC) для драйвера wintun"
	case tunState == "error" && tunLastErr != "":
		wintunStatus = fmt.Sprintf("Ошибка Wintun: %s", tunLastErr)
	case !isElevated:
		wintunStatus = fmt.Sprintf("Остановлен (%s · для TUN нужны права Администратора)", tunAdapterName)
	}

	effectiveSticky := cfg.StickyRegion
	if effectiveSticky != "auto" && !hasRegionCode(availableRegions, effectiveSticky) {
		effectiveSticky = "auto"
	}

	activeRegCode := inferRegionCodeFromText(activeRegion, activeNode)
	if activeRegCode == "" && effectiveSticky != "auto" {
		activeRegCode = strings.ToUpper(strings.TrimSpace(effectiveSticky))
	}
	if state == "connected" && activeRegCode != "" && bgCtx != nil {
		m.maybeRefreshAIPulse(bgCtx, activeRegCode)
	}
	regHealth := m.snapshotRegionHealth()
	activeHealth := regHealth[activeRegCode]
	altRegCode := ""
	for _, r := range availableRegions {
		c := strings.ToUpper(strings.TrimSpace(r.Code))
		if c == "" || c == "AUTO" || c == activeRegCode || regHealth[c] == "fail" {
			continue
		}
		altRegCode = c
		break
	}
	extDesync := m.detectExternalDesyncCached()
	var conflictProxyApps []string
	if !m.IsSandbox() {
		conflictProxyApps = core.DetectConflictingProxyApps()
	}
	lastRegErr := m.LastRegionError()
	lastConnErr := ""
	if hasMuxSnap {
		lastConnErr = muxSnap.LastConnectError
	}
	aiPulseDegraded := activeHealth == "fail" || activeHealth == "degraded"
	var activeInc *IncidentDTO
	if m.incidents != nil {
		var radarEntries []core.RouteRadarEntry
		if srv != nil && srv.Radar() != nil {
			radarEntries = srv.Radar().List(80)
		}
		activeInc = m.incidents.Evaluate(IncidentInput{
			Connected:          state == "connected",
			Connecting:         state == "connecting",
			SandboxMode:        m.IsSandbox(),
			Mode:               cfg.Mode,
			ExternalDesyncTool: extDesync,
			FailClosedRegion:   cfg.FailClosedRegion,
			LastRegionError:    lastRegErr,
			HTTPPort:           httpPort,
			SOCKSPort:          socksPort,
			ActiveRegionCode:   activeRegCode,
			ActiveRegionHealth: activeHealth,
			AltRegionCode:      altRegCode,
			CustomDomains:      cfg.CustomDomains,
			BypassHosts:        bypassHostsFromSnapshot(hasMuxSnap, muxSnap),
			RadarEntries:       radarEntries,
		})
	}
	effectiveProfile := m.EffectiveProfile()
	effProf := m.EffectiveProfileLabel(effectiveProfile, activeTransport)
	prismState := computePrismState(state, cfg.Mode, effectiveProfile, activeTransport, clamped16KB, tunLastErr, lastRegErr, activeInc)

	donateDoc := baseManifestDoc
	if donateDoc == nil {
		donateDoc = manifestDoc
	}
	donateURL := ""
	if donateDoc != nil {
		donateURL = sanitizeManifestDonateURL(donateDoc.DonateURL)
	}

	var providerRoutes map[string]core.ProviderRouteSnapshot
	multiExitActive := false
	if running && hasMuxSnap {
		if len(muxSnap.ProviderRoutes) > 0 {
			providerRoutes = make(map[string]core.ProviderRouteSnapshot, len(muxSnap.ProviderRoutes))
			for k, v := range muxSnap.ProviderRoutes {
				providerRoutes[k] = v
			}
		}
		multiExitActive = muxSnap.MultiExitActive
	}

	wslBridgeIP := ""
	if running && srv != nil {
		wslBridgeIP = srv.WSLBridgeIP()
	}
	wslMode, wslAutoProxy := m.readWSLConfigCached()

	return StatusDTO{
		State:                  state,
		Mode:                   cfg.Mode,
		FullTUN:                cfg.Mode == "tun" && cfg.FullTUN,
		Profile:                effectiveProfile,
		StickyRegion:           effectiveSticky,
		ActiveRegion:           activeRegion,
		AvailableRegions:       availableRegions,
		ActiveNode:             activeNode,
		FailClosedRegion:       cfg.FailClosedRegion,
		DeviceIDMasked:         cfg.DeviceID,
		ActiveTransport:        activeTransport,
		RTTMs:                  rtt,
		UptimeSec:              uptime,
		BytesTX:                tx,
		BytesRX:                rx,
		PACURL:                 pacURL,
		HTTPAddr:               fmt.Sprintf("127.0.0.1:%d", httpPort),
		SOCKS5Addr:             fmt.Sprintf("127.0.0.1:%d", socksPort),
		SystemProxyApplied:     sysApplied,
		ManifestVersion:        manifestVer,
		DonateURL:              donateURL,
		ProviderRoutes:         providerRoutes,
		MultiExitActive:        multiExitActive,
		WSLBridgeIP:            wslBridgeIP,
		WSLNetworkingMode:      wslMode,
		WSLAutoProxy:           wslAutoProxy,
		ExternalDesyncTool:     extDesync,
		LegacyRunningNotice:    legacyNotice,
		LastError:              lastErr,
		WintunStatus:           wintunStatus,
		IsElevated:             isElevated,
		TUNActive:              tunActive,
		TUNState:               tunState,
		TUNAdapterName:         tunAdapterName,
		TUNTCPFlows:            tunTCPFlows,
		TUNUDPFlows:            tunUDPFlows,
		TUNFakeIPs:             tunFakeIPs,
		TUNLastError:           tunLastErr,
		TUNWFPActive:           tunWFPActive,
		TUNWFPError:            tunWFPErr,
		TUNIPv6SinkholeActive:  tunIPv6Sinkhole,
		TUNPhysIfIndex:         tunPhysIfIdx,
		LastConnectError:       lastConnErr,
		LastRegionError:        lastRegErr,
		AIPulseDegraded:        aiPulseDegraded,
		ConflictingProxyApps:   conflictProxyApps,
		OAuthActive:            oauthActive,
		OAuthRemainingSec:      oauthRemaining,
		OAuthHostsCount:        len(pac.DefaultOAuthTurnstileHosts),
		CleanBrowserCmd:        buildCleanBrowserCmd(httpPort),
		CleanBrowserNote:       cleanNote,
		EffectiveProfile:       effProf,
		PrismState:             prismState,
		RegionHealth:           regHealth,
		ActiveIncident:         activeInc,
		RecentLogs:             m.logs.Snapshot(25),
		AppVersion:             m.currentVersion(),
		UpdateAvailableVersion: updAvail,
		UpdateState:            updState,
		UpdateProgressPct:      updPct,
		UpdateError:            updErr,
	}
}

// ProbeLiveUpstream starts an isolated ephemeral-port engine (zero HKCU mutation),
// establishes a live PWP-5/Phantom-TLS/Hydra-16 upstream session, and performs a real
// HTTPS request to Google Gemini API through the local proxy.
func ProbeLiveUpstream(ctx context.Context) map[string]any {
	tmpDir, err := os.MkdirTemp("", "pixel-v4-liveprobe-*")
	if err != nil {
		return map[string]any{"ok": false, "error": err.Error()}
	}
	defer func() {
		core.SetStateDir("")
		_ = os.RemoveAll(tmpDir)
	}()

	cfgPath := filepath.Join(tmpDir, "config.json")
	store, err := config.NewStore(cfgPath)
	if err != nil {
		return map[string]any{"ok": false, "error": err.Error()}
	}
	_, _ = store.UpdateSettings(config.SettingsPatch{ApplySystemProxy: boolPtr(false)})
	// Use ephemeral ports so we never collide with live v3.1.0 or v4 instances.
	store.ForceEphemeralPortsForProbe()

	mgr := NewManager(store)
	mgr.SetSandboxMode(false)
	defer func() { _, _ = mgr.Stop() }()

	if _, err := mgr.Start(ctx); err != nil {
		return map[string]any{"ok": false, "error": err.Error()}
	}

	deadline := time.Now().Add(28 * time.Second)
	var st StatusDTO
	for time.Now().Before(deadline) {
		st = mgr.Status()
		if st.State == "connected" {
			break
		}
		select {
		case <-ctx.Done():
			return map[string]any{"ok": false, "error": ctx.Err().Error()}
		case <-time.After(250 * time.Millisecond):
		}
	}

	httpPort, _ := mgr.ActualPorts()
	probeMs, statusCode, httpErr := diag.HTTPGetViaProxy(
		ctx,
		httpPort,
		"https://generativelanguage.googleapis.com/$discovery/rest?version=v1beta",
		10*time.Second,
	)
	st = mgr.Status()
	mgr.mu.Lock()
	curMux := mgr.mux
	mgr.mu.Unlock()
	var muxSnap core.MuxManagerSnapshot
	var diagSnap core.PWP5DiagSnapshot
	if curMux != nil {
		muxSnap = curMux.Snapshot()
		diagSnap = curMux.DiagSnapshot()
	}
	out := map[string]any{
		"ok":                st.State == "connected" && httpErr == nil && statusCode > 0,
		"state":             st.State,
		"protocol":          st.ActiveTransport,
		"active_node":       st.ActiveNode,
		"active_region":     st.ActiveRegion,
		"available_regions": st.AvailableRegions,
		"rtt_ms":            st.RTTMs,
		"manifest_ver":      st.ManifestVersion,
		"probe_ms":          probeMs,
		"http_status":       statusCode,
		"external_desync":   st.ExternalDesyncTool,
		"legacy_notice":     st.LegacyRunningNotice,
		"clamped_16kb":      muxSnap.Clamped16KB,
		"dpi_strategy":      muxSnap.DPIStrategy,
		"last_connect_err":  muxSnap.LastConnectError,
		"dpi_trace":         diagSnap.DPITrace,
		"recent_logs":       st.RecentLogs,
	}
	if httpErr != nil {
		out["error"] = httpErr.Error()
	} else if st.LastError != "" {
		out["error"] = st.LastError
	}
	return out
}

func boolPtr(v bool) *bool { return &v }

func detectLegacyV3RunningNotice() string {
	if pid, exe := core.FindTCPPortOwner(17890); exe != "" {
		return fmt.Sprintf("Порт :17890 занят процессом %s (PID %d). Новый v4 запущен на :17900/:17898 и не мешает ему.", exe, pid)
	}
	conn, err := net.DialTimeout("tcp", "127.0.0.1:17890", 100*time.Millisecond)
	if err != nil {
		return ""
	}
	_ = conn.Close()
	return "Порт :17890 занят другой программой. Новый v4 запущен на отдельных портах :17900/:17898 и не мешает ей."
}

func dpiProfileFor(profile string) int {
	switch strings.ToLower(strings.TrimSpace(profile)) {
	case "stealth":
		return 2
	case "ip-bypass":
		return 1
	default:
		return 0
	}
}

func transportLabelForProfile(profile string) string {
	switch profile {
	case "stealth":
		return "Анти-16КБ · Hydra-16 (подключение…)"
	case "ip-bypass":
		return "Резерв CF · Hydra-16 (подключение…)"
	default:
		return "PWP-5 Авто (подключение…)"
	}
}

// EffectiveProfileLabel returns a concise human-readable transport summary for headers and telemetry.
func (m *Manager) EffectiveProfileLabel(profile, activeTransport string) string {
	switch strings.ToLower(strings.TrimSpace(profile)) {
	case "stealth":
		return "Анти-16КБ · Hydra-16"
	case "ip-bypass":
		return "Резерв CF · Hydra-16"
	default:
		low := strings.ToLower(activeTransport)
		switch {
		case strings.Contains(low, "hydra"):
			return "Авто → Анти-16КБ"
		case strings.Contains(low, "phantom"):
			return "Авто → Phantom-TLS"
		case strings.Contains(low, "pwp5-mux") || strings.Contains(low, "mux"):
			return "Авто → Direct Mux"
		default:
			return "Авто"
		}
	}
}

// ClockOffsetSec returns PWP-5 clock skew relative to upstream servers in seconds.
func (m *Manager) ClockOffsetSec() int64 {
	m.mu.Lock()
	mux := m.mux
	m.mu.Unlock()
	if mux == nil {
		return 0
	}
	return mux.Snapshot().ClockOffsetSec
}

// DiagSnapshot returns live PWP-5/Hydra-16/DPIAutoTuner telemetry for diagnostics and Support Passport.
func (m *Manager) DiagSnapshot() core.PWP5DiagSnapshot {
	m.mu.Lock()
	mux := m.mux
	m.mu.Unlock()
	if mux == nil {
		return core.PWP5DiagSnapshot{DPITrace: []string{}, PhantomNegCached: []string{}}
	}
	return mux.DiagSnapshot()
}

// RunDiagMatrix executes the core 3-node multi-carrier probe matrix when connected or configured.
func (m *Manager) RunDiagMatrix(ctx context.Context) core.DiagMatrixReport {
	m.mu.Lock()
	mux := m.mux
	res := m.resolver
	m.mu.Unlock()
	if mux == nil {
		return core.DiagMatrixReport{}
	}
	// Pass nil cfg so MuxManager uses its live synced m.cfg (including ClientUUID, ActiveNode, V5Transports, and pins).
	return mux.RunDiagMatrix(ctx, nil, res, nil)
}

// RefreshTUNPhysicalInterface re-detects the physical NIC and updates TUN bypass routes.
func (m *Manager) RefreshTUNPhysicalInterface() error {
	m.mu.Lock()
	srv := m.proxySrv
	m.mu.Unlock()
	if srv == nil {
		return nil
	}
	return srv.RefreshTUNPhysicalInterface()
}

// QueryAIPulse returns cached or live server-side AI reachability telemetry from XRayRunner.
func (m *Manager) QueryAIPulse(ctx context.Context) *core.AIPulseResponse {
	m.mu.Lock()
	srv := m.proxySrv
	m.mu.Unlock()
	if srv == nil || srv.XRay() == nil {
		return nil
	}
	return srv.XRay().QueryAIPulse(ctx)
}

// RadarStats returns aggregate RouteRadar counters (never exposing full user browsing history in reports).
func (m *Manager) RadarStats() (total, direct, proxied, suspectedBlocked int, blockedHosts []string) {
	m.mu.Lock()
	srv := m.proxySrv
	m.mu.Unlock()
	if srv == nil || srv.Radar() == nil {
		return 0, 0, 0, 0, nil
	}
	entries := srv.Radar().List(100)
	seen := make(map[string]bool)
	for _, e := range entries {
		total++
		if strings.EqualFold(e.Action, "PROXY") {
			proxied++
		} else {
			direct++
		}
		if e.SuspectedBlocked {
			suspectedBlocked++
			if h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(e.Domain), ".")); h != "" && !seen[h] {
				seen[h] = true
				blockedHosts = append(blockedHosts, h)
			}
		}
	}
	return total, direct, proxied, suspectedBlocked, blockedHosts
}

// RecentBlockedDomains returns up to limit deduplicated recent SuspectedBlocked domains
// that are still routed DIRECT (omitting domains already in the tunnel).
func (m *Manager) RecentBlockedDomains(limit int) []core.RouteRadarEntry {
	if m == nil {
		return nil
	}
	m.mu.Lock()
	srv := m.proxySrv
	m.mu.Unlock()
	if srv == nil {
		return nil
	}
	return srv.RecentBlockedDomains(limit)
}

// EvaluateSite executes LocalProxyServer's 3-stage site check (OS DNS vs DoH, Direct via OS DNS,
// Forced Tunnel + 403/CF geo check). Returns handled=false when stopped or in sandbox mode.
func (m *Manager) EvaluateSite(ctx context.Context, rawDomain string) (core.TestSiteResponse, bool, error) {
	if m == nil {
		return core.TestSiteResponse{}, false, nil
	}
	m.mu.Lock()
	running := m.running
	sandbox := m.sandboxMode
	srv := m.proxySrv
	m.mu.Unlock()
	if !running || sandbox || srv == nil {
		return core.TestSiteResponse{}, false, nil
	}
	res, err := srv.EvaluateSite(ctx, rawDomain)
	return res, true, err
}

// SwitchNode switches to a clean alternate exit region (or reconnects on a fresh node when only 1 region exists).
func (m *Manager) SwitchNode(ctx context.Context) (string, error) {
	if m == nil {
		return "", errors.New("engine manager is nil")
	}
	st := m.Status()
	curCode := inferRegionCodeFromText(st.ActiveRegion, st.ActiveNode)
	if curCode == "" {
		curCode = strings.ToUpper(strings.TrimSpace(st.StickyRegion))
	}
	nextCode := ""
	for _, tier := range []string{"fast", "backup", ""} {
		for _, r := range st.AvailableRegions {
			code := strings.ToUpper(strings.TrimSpace(r.Code))
			if code == "" || code == "AUTO" || code == curCode {
				continue
			}
			if tier != "" && r.Status != tier {
				continue
			}
			if st.RegionHealth[code] == "fail" {
				continue
			}
			nextCode = code
			break
		}
		if nextCode != "" {
			break
		}
	}
	if nextCode != "" {
		if m.store != nil {
			_, _ = m.store.SetStickyRegion(nextCode)
		}
		if err := m.SwitchRegion(ctx, nextCode, true); err != nil {
			return "", err
		}
		return nextCode, nil
	}
	if err := m.ForceReconnectProfile(ctx, m.EffectiveProfile()); err != nil {
		return "", err
	}
	return curCode, nil
}

func (m *Manager) readWSLConfigCached() (string, bool) {
	if m == nil {
		return "", false
	}
	const cacheTTL = 15 * time.Second
	now := m.now()
	m.wslCfgMu.Lock()
	defer m.wslCfgMu.Unlock()
	fn := m.readWSLConfigFn
	if m.IsSandbox() && fn == nil {
		return "", false
	}
	if !m.lastWSLCfgAt.IsZero() && now.Sub(m.lastWSLCfgAt) < cacheTTL {
		return m.cachedWSLMode, m.cachedWSLAutoProxy
	}
	if fn == nil {
		fn = core.ReadWSLConfigNetworkingMode
	}
	mode, autoProxy := fn()
	m.cachedWSLMode = mode
	m.cachedWSLAutoProxy = autoProxy
	m.lastWSLCfgAt = now
	return mode, autoProxy
}

func sanitizeManifestDonateURL(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" || len(s) > 512 {
		return ""
	}
	for _, r := range s {
		if r <= 0x20 || r == 0x7f {
			return ""
		}
	}
	u, err := url.Parse(s)
	if err != nil || !strings.EqualFold(u.Scheme, "https") || u.User != nil {
		return ""
	}
	host := strings.ToLower(strings.TrimSpace(u.Hostname()))
	if host == "" {
		return ""
	}
	path := strings.TrimRight(strings.ToLower(strings.TrimSpace(u.Path)), "/")
	if host == "ai.pixelstore.space" && path == "/donate" {
		return ""
	}
	return s
}

// RadarEntries returns up to limit recent RouteRadar entries for local incident detection.
func (m *Manager) RadarEntries(limit int) []core.RouteRadarEntry {
	m.mu.Lock()
	srv := m.proxySrv
	m.mu.Unlock()
	if srv == nil || srv.Radar() == nil {
		return nil
	}
	return srv.Radar().List(limit)
}

// RecordRadarEvent appends a RouteRadar entry on the running LocalProxyServer.
func (m *Manager) RecordRadarEvent(ent core.RouteRadarEntry) {
	m.mu.Lock()
	srv := m.proxySrv
	m.mu.Unlock()
	if srv != nil && srv.Radar() != nil {
		srv.Radar().Record(ent)
	}
}

// RecentXRayEvents returns up to limit formatted recent XRayEventBus events.
func (m *Manager) RecentXRayEvents(limit int) []string {
	m.mu.Lock()
	mux := m.mux
	m.mu.Unlock()
	if mux == nil || mux.EventsBus() == nil {
		return nil
	}
	evs := mux.EventsBus().Recent()
	if limit > 0 && len(evs) > limit {
		evs = evs[len(evs)-limit:]
	}
	out := make([]string, 0, len(evs))
	for _, ev := range evs {
		out = append(out, fmt.Sprintf("[%s] %s/%s: %s", ev.Kind, ev.Carrier, ev.Node, ev.Detail))
	}
	return out
}

// LastRegionError returns the most recent FailClosedRegion error message from MuxManager.
func (m *Manager) LastRegionError() string {
	m.mu.Lock()
	mux := m.mux
	m.mu.Unlock()
	if mux == nil {
		return ""
	}
	return mux.LastRegionError()
}

// AddLog appends a structured log entry to the engine log ring.
func (m *Manager) AddLog(level, msg, detail string) {
	if m == nil || m.logs == nil {
		return
	}
	m.logs.Add(level, msg, detail)
}

// RecentLogs returns formatted engine log strings up to limit.
func (m *Manager) RecentLogs(limit int) []string {
	entries := m.logs.Snapshot(limit)
	out := make([]string, 0, len(entries))
	for _, e := range entries {
		if e.Detail != "" {
			out = append(out, fmt.Sprintf("%s [%s] %s (%s)", e.Time, e.Level, e.Msg, e.Detail))
		} else {
			out = append(out, fmt.Sprintf("%s [%s] %s", e.Time, e.Level, e.Msg))
		}
	}
	return out
}

// ClearNegativeCachesForNetFP clears negative transport caches for the current network.
func (m *Manager) ClearNegativeCachesForNetFP() {
	m.mu.Lock()
	mux := m.mux
	m.mu.Unlock()
	if mux != nil {
		mux.ClearNegativeCachesForNetFP()
	}
	m.clearRegionHealthCache("")
}

// Clamped16KB reports whether the live PWP-5 multiplexer observed TSPU 16KB clamping.
func (m *Manager) Clamped16KB() bool {
	m.mu.Lock()
	mux := m.mux
	m.mu.Unlock()
	if mux == nil {
		return false
	}
	return mux.Snapshot().Clamped16KB
}

// DismissIncident temporarily hides the given Ghost-Bar incident alert for 15 minutes.
func (m *Manager) DismissIncident(id string) {
	if m != nil && m.incidents != nil {
		m.incidents.Dismiss(id)
	}
}

func (m *Manager) now() time.Time {
	if m != nil && m.nowFn != nil {
		return m.nowFn()
	}
	return time.Now()
}

func (m *Manager) detectExternalDesyncCached() string {
	if m == nil || m.IsSandbox() {
		return ""
	}
	const cacheTTL = 20 * time.Second
	now := m.now()
	m.extDesyncMu.Lock()
	defer m.extDesyncMu.Unlock()
	if !m.lastExtDesyncAt.IsZero() && now.Sub(m.lastExtDesyncAt) < cacheTTL {
		return m.cachedExtDesync
	}
	fn := m.detectDesyncFn
	if fn == nil {
		fn = core.DetectExternalPacketDesyncTool
	}
	m.cachedExtDesync = fn()
	m.lastExtDesyncAt = now
	return m.cachedExtDesync
}

func (m *Manager) clearRegionHealthCache(regionCode string) {
	if m == nil {
		return
	}
	m.mu.Lock()
	srv := m.proxySrv
	m.mu.Unlock()
	if srv != nil && srv.XRay() != nil {
		srv.XRay().InvalidateAIPulseCache()
	}
	reg := strings.ToUpper(strings.TrimSpace(regionCode))
	m.pulseMu.Lock()
	if reg == "" || reg == "AUTO" {
		m.regionHealth = make(map[string]regionHealthEntry)
		m.lastPulseByRegion = make(map[string]time.Time)
	} else {
		delete(m.regionHealth, reg)
		delete(m.lastPulseByRegion, reg)
	}
	m.pulseMu.Unlock()
}

func (m *Manager) currentActiveRegionCode() string {
	if m == nil {
		return ""
	}
	m.mu.Lock()
	running := m.running
	mux := m.mux
	manifestDoc := m.manifestDoc
	m.mu.Unlock()
	if !running || mux == nil {
		return ""
	}
	snap := mux.Snapshot()
	if !snap.Connected {
		return ""
	}
	activeRegion := ""
	if connReg := inferConnectedRegionLabel(snap.ActiveNode, manifestDoc); connReg != "" {
		activeRegion = connReg
	}
	return inferRegionCodeFromText(activeRegion, snap.ActiveNode)
}

func classifyRegionPulseHealth(resp *core.AIPulseResponse) (state string, valid bool) {
	if resp == nil || len(resp.Providers) == 0 {
		return "", false
	}
	var okCount, geo403Count, downCount, degradedCount int
	for _, p := range resp.Providers {
		switch {
		case p.HTTPCode == 403 || p.HTTPCode == 451:
			geo403Count++
		case strings.EqualFold(p.Status, "down"):
			downCount++
		case strings.EqualFold(p.Status, "degraded"):
			degradedCount++
		case strings.EqualFold(p.Status, "ok"):
			okCount++
		}
	}
	if (okCount == 0 && (geo403Count > 0 || downCount > 0)) || geo403Count >= 2 {
		return "fail", true
	}
	if geo403Count == 1 || downCount > 0 || degradedCount > 0 || !resp.OK {
		return "warn", true
	}
	return "ok", true
}

func (m *Manager) maybeRefreshAIPulse(parentCtx context.Context, regionCode string) {
	if parentCtx == nil || parentCtx.Err() != nil {
		return
	}
	reg := strings.ToUpper(strings.TrimSpace(regionCode))
	if reg == "" || reg == "AUTO" || m.IsSandbox() {
		return
	}
	now := m.now()
	m.pulseMu.Lock()
	if m.pulseInFlight {
		m.pulseMu.Unlock()
		return
	}
	cooldown := 90 * time.Second
	if cur, ok := m.regionHealth[reg]; ok && now.Before(cur.expiresAt) && cur.state == "ok" {
		cooldown = 5 * time.Minute
	}
	if lastAt, ok := m.lastPulseByRegion[reg]; ok && now.Sub(lastAt) < cooldown {
		m.pulseMu.Unlock()
		return
	}
	m.pulseInFlight = true
	if m.lastPulseByRegion == nil {
		m.lastPulseByRegion = make(map[string]time.Time)
	}
	m.lastPulseByRegion[reg] = now
	m.pulseMu.Unlock()

	go func(lifeCtx context.Context, targetReg string) {
		defer func() {
			m.pulseMu.Lock()
			m.pulseInFlight = false
			m.pulseMu.Unlock()
		}()
		ctx, cancel := context.WithTimeout(lifeCtx, 6*time.Second)
		resp := m.QueryAIPulse(ctx)
		timedOutOrCanceled := lifeCtx.Err() != nil || ctx.Err() != nil
		cancel()
		if timedOutOrCanceled || resp == nil {
			return
		}
		if rNode := strings.TrimSpace(resp.Node); rNode != "" {
			if rCode := inferRegionCodeFromText(rNode); rCode != "" && rCode != targetReg {
				return
			}
		}
		if curReg := m.currentActiveRegionCode(); curReg != targetReg {
			return
		}
		state, valid := classifyRegionPulseHealth(resp)
		if !valid {
			return
		}
		ttl := 3 * time.Minute
		if state == "ok" {
			ttl = 10 * time.Minute
		}
		m.pulseMu.Lock()
		if m.regionHealth == nil {
			m.regionHealth = make(map[string]regionHealthEntry)
		}
		m.regionHealth[targetReg] = regionHealthEntry{
			state:     state,
			expiresAt: m.now().Add(ttl),
		}
		m.pulseMu.Unlock()
	}(parentCtx, reg)
}

func (m *Manager) snapshotRegionHealth() map[string]string {
	now := m.now()
	m.pulseMu.Lock()
	defer m.pulseMu.Unlock()
	if len(m.regionHealth) == 0 {
		return nil
	}
	out := make(map[string]string, len(m.regionHealth))
	for k, v := range m.regionHealth {
		if now.Before(v.expiresAt) {
			out[k] = v.state
		} else {
			delete(m.regionHealth, k)
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func computePrismState(state, mode, profile, activeTransport string, clamped16KB bool, tunLastErr, lastRegErr string, inc *IncidentDTO) string {
	switch state {
	case "disconnected", "":
		return "idle"
	case "connecting":
		return "sync"
	}
	if (inc != nil && inc.Severity == "critical") || (strings.EqualFold(mode, "tun") && strings.TrimSpace(tunLastErr) != "") || strings.TrimSpace(lastRegErr) != "" {
		return "warn"
	}
	tLow := strings.ToLower(activeTransport)
	if clamped16KB || (strings.EqualFold(profile, "auto") && (strings.Contains(tLow, "hydra") || strings.Contains(tLow, "cf"))) {
		return "heal"
	}
	return "live"
}

func buildCleanBrowserCmd(httpPort int) string {
	return fmt.Sprintf(`msedge.exe --proxy-server="http://127.0.0.1:%d" --disable-quic --user-data-dir="%%LOCALAPPDATA%%\PixelTunnel_v4\oauth_profile" https://accounts.google.com`, httpPort)
}

func findChromiumBinary() string {
	if runtime.GOOS == "windows" {
		candidates := []string{
			filepath.Join(os.Getenv("ProgramFiles(x86)"), "Microsoft", "Edge", "Application", "msedge.exe"),
			filepath.Join(os.Getenv("ProgramFiles"), "Microsoft", "Edge", "Application", "msedge.exe"),
			filepath.Join(os.Getenv("ProgramFiles"), "Google", "Chrome", "Application", "chrome.exe"),
			filepath.Join(os.Getenv("LOCALAPPDATA"), "Google", "Chrome", "Application", "chrome.exe"),
		}
		for _, p := range candidates {
			if p == "" {
				continue
			}
			if _, err := os.Stat(p); err == nil {
				return p
			}
		}
	}
	for _, name := range []string{"msedge", "google-chrome", "chromium"} {
		if p, err := exec.LookPath(name); err == nil {
			return p
		}
	}
	return ""
}

func regionLabelRU(code string) string {
	switch strings.ToUpper(strings.TrimSpace(code)) {
	case "auto", "AUTO", "":
		return "Авто"
	case "NL":
		return "Нидерланды"
	case "AT":
		return "Вена (AT)"
	case "SE":
		return "Швеция"
	case "DE":
		return "Германия"
	case "FI":
		return "Финляндия"
	case "LV":
		return "Латвия"
	case "US":
		return "США"
	case "GB":
		return "Великобритания"
	case "CH":
		return "Швейцария"
	case "PL":
		return "Польша"
	case "EU":
		return "Европа"
	default:
		return strings.ToUpper(strings.TrimSpace(code))
	}
}

func inferRegionCodeFromText(raw ...string) string {
	for _, s := range raw {
		up := strings.ToUpper(strings.TrimSpace(s))
		if len(up) == 2 && up[0] >= 'A' && up[0] <= 'Z' && up[1] >= 'A' && up[1] <= 'Z' && up != "EU" {
			return up
		}
		tokens := strings.FieldsFunc(up, func(r rune) bool {
			return r == '-' || r == '_' || r == '.' || r == ':' || r == ' ' || r == '/'
		})
		for _, tok := range tokens {
			switch tok {
			case "NL", "AT", "SE", "DE", "FI", "LV", "US", "GB", "CH", "PL":
				return tok
			case "AMSTERDAM":
				return "NL"
			case "VIENNA", "WIEN":
				return "AT"
			case "STOCKHOLM":
				return "SE"
			}
		}
	}
	return ""
}

func statusRank(st string) int {
	switch st {
	case "fast":
		return 3
	case "backup":
		return 2
	default:
		return 1
	}
}

type regAcc struct {
	status string
	hint   string
}

func buildAvailableRegions(doc *core.ManifestDocument, clamped16KB bool) []RegionOptionDTO {
	out := []RegionOptionDTO{
		{
			Code:   "auto",
			Label:  "Авто",
			Status: "fast",
			Hint:   "лучший узел",
		},
	}
	if doc == nil {
		return out
	}

	found := make(map[string]regAcc)
	order := make([]string, 0, 4)

	record := func(code, status, hint string) {
		if code == "" || code == "AUTO" || code == "EU" {
			return
		}
		prev, ok := found[code]
		if !ok {
			order = append(order, code)
			found[code] = regAcc{status: status, hint: hint}
			return
		}
		if statusRank(status) > statusRank(prev.status) {
			found[code] = regAcc{status: status, hint: hint}
		}
	}

	for _, vt := range doc.V5Transports {
		if strings.TrimSpace(vt.Endpoint) == "" {
			continue
		}
		code := inferRegionCodeFromText(vt.Region, vt.ID, vt.SNI)
		cLow := strings.ToLower(strings.TrimSpace(vt.Carrier))
		if vt.Emergency {
			record(code, "backup", "личный резерв")
		} else if strings.Contains(cLow, "phantom") {
			record(code, "fast", "Phantom-TLS")
		} else {
			hint := "резерв"
			if clamped16KB {
				hint = "резерв · 16КБ"
			}
			record(code, "backup", hint)
		}
	}

	for _, n := range doc.Nodes {
		code := inferRegionCodeFromText(n.Region, n.Name)
		if n.Emergency {
			record(code, "backup", "личный резерв")
		} else if n.PWP5 || strings.TrimSpace(n.Hydra16) != "" {
			hint := "резерв · Hydra-16"
			if clamped16KB {
				hint = "резерв · 16КБ"
			}
			record(code, "backup", hint)
		} else {
			record(code, "limited", "ограничен")
		}
	}
	return finalizeAvailableRegions(out, order, found)
}

func resolvePrivateNodesPathFor(dataDir, privPath string, sandbox, isolatedDataDir bool) string {
	if p := strings.TrimSpace(privPath); p != "" {
		return p
	}
	if sandbox && !isolatedDataDir {
		return ""
	}
	if d := strings.TrimSpace(dataDir); d != "" {
		return filepath.Join(d, "private_nodes.json")
	}
	if sandbox {
		return ""
	}
	return core.DefaultPrivateNodesPath()
}

func applyPrivateNodesOverlayForDir(doc *core.ManifestDocument, dataDir, privPath string, sandbox, isolatedDataDir bool) *core.ManifestDocument {
	target := resolvePrivateNodesPathFor(dataDir, privPath, sandbox, isolatedDataDir)
	if target == "" {
		return doc
	}
	return core.WithPrivateNodesOverlay(doc, target)
}

func finalizeAvailableRegions(out []RegionOptionDTO, order []string, found map[string]regAcc) []RegionOptionDTO {

	hasFast := false
	for _, code := range order {
		if found[code].status == "fast" {
			hasFast = true
			break
		}
	}

	// Priority order: fast first, then backup; hide limited-only dead nodes when fast exits exist.
	for _, tier := range []string{"fast", "backup", "limited"} {
		if tier == "limited" && hasFast {
			continue
		}
		for _, code := range order {
			acc := found[code]
			if acc.status != tier {
				continue
			}
			out = append(out, RegionOptionDTO{
				Code:   code,
				Label:  regionLabelRU(code),
				Status: acc.status,
				Hint:   acc.hint,
			})
		}
	}
	return out
}

func hasRegionCode(list []RegionOptionDTO, code string) bool {
	target := strings.ToUpper(strings.TrimSpace(code))
	for _, item := range list {
		if strings.ToUpper(item.Code) == target {
			return true
		}
	}
	return false
}

func resolveDisplayStickyRegion(sticky string, avail []RegionOptionDTO) string {
	s := strings.ToUpper(strings.TrimSpace(sticky))
	if s != "" && s != "AUTO" && hasRegionCode(avail, s) {
		return fmt.Sprintf("%s (%s)", regionLabelRU(s), s)
	}
	return "Авто"
}

func inferConnectedRegionLabel(activeNode string, doc *core.ManifestDocument) string {
	if code := inferRegionCodeFromText(activeNode); code != "" {
		return fmt.Sprintf("%s (%s)", regionLabelRU(code), code)
	}
	if doc != nil && strings.TrimSpace(activeNode) != "" {
		low := strings.ToLower(strings.TrimSpace(activeNode))
		for _, vt := range doc.V5Transports {
			if strings.Contains(low, strings.ToLower(strings.TrimSpace(vt.ID))) {
				if code := inferRegionCodeFromText(vt.Region, vt.ID); code != "" {
					return fmt.Sprintf("%s (%s)", regionLabelRU(code), code)
				}
			}
		}
		for _, n := range doc.Nodes {
			if strings.Contains(low, strings.ToLower(strings.TrimSpace(n.Name))) ||
				strings.Contains(low, strings.ToLower(strings.TrimSpace(n.Host))) {
				if code := inferRegionCodeFromText(n.Region, n.Name); code != "" {
					return fmt.Sprintf("%s (%s)", regionLabelRU(code), code)
				}
			}
		}
	}
	return ""
}

// SetQuitForUpdateHook registers the GUI quit callback invoked once a staged replacement executable is launched.
func (m *Manager) SetQuitForUpdateHook(fn func()) {
	if m == nil {
		return
	}
	m.mu.Lock()
	m.onRequestQuitForUpdate = fn
	doc := m.manifestDoc
	m.mu.Unlock()
	if fn != nil && doc != nil {
		m.checkManifestForAppUpdate(doc)
	}
}

// SetPreserveLaunchArgs records CLI launch flags to forward across self-update restarts.
func (m *Manager) SetPreserveLaunchArgs(args []string) {
	if m == nil {
		return
	}
	copied := make([]string, 0, len(args))
	for _, a := range args {
		if strings.TrimSpace(a) != "" {
			copied = append(copied, a)
		}
	}
	m.mu.Lock()
	m.preserveLaunchArgs = copied
	m.mu.Unlock()
}

// TriggerSelfUpdate is an alias for TriggerManualUpdate kept for backwards compatibility.
func (m *Manager) TriggerSelfUpdate() error {
	return m.TriggerManualUpdate()
}

// TriggerManualUpdate starts or retries a user-approved application update from the pending or latest verified manifest.
func (m *Manager) TriggerManualUpdate() error {
	if m == nil {
		return errors.New("engine manager is nil")
	}
	curVer := m.currentVersion()
	m.mu.Lock()
	if m.updateInFlight {
		m.mu.Unlock()
		return errors.New("обновление уже выполняется")
	}
	quitHook := m.onRequestQuitForUpdate
	if quitHook == nil {
		m.mu.Unlock()
		return errors.New("обновление недоступно в этом режиме")
	}
	var cand *core.UpdateCandidate
	if m.pendingUpdate != nil && core.CompareSemver(m.pendingUpdate.Version, curVer) > 0 {
		cp := *m.pendingUpdate
		cand = &cp
	}
	if docCand, ok := core.ResolveUpdateCandidate(m.manifestDoc, curVer); ok && docCand != nil {
		if cand == nil || core.CompareSemver(docCand.Version, cand.Version) > 0 {
			cp := *docCand
			cand = &cp
		}
	}
	if cand == nil {
		m.mu.Unlock()
		return errors.New("обновлений не найдено")
	}
	candCopy := *cand
	m.pendingUpdate = &candCopy
	m.updateDismissedVersion = ""
	m.updateInFlight = true
	m.updateAvailableVersion = candCopy.Version
	m.updateState = "downloading"
	m.updateProgressPct = 0
	m.updateError = ""
	m.mu.Unlock()

	go m.runSelfUpdate(&candCopy)
	return nil
}

// DismissUpdate hides the update banner for the current version for this session until a strictly newer version arrives.
func (m *Manager) DismissUpdate() {
	if m == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.updateInFlight {
		return
	}
	ver := strings.TrimSpace(m.updateAvailableVersion)
	if ver == "" && m.pendingUpdate != nil {
		ver = strings.TrimSpace(m.pendingUpdate.Version)
	}
	if ver != "" {
		m.updateDismissedVersion = ver
	}
	m.updateState = ""
	m.updateAvailableVersion = ""
	m.updateProgressPct = 0
	m.updateError = ""
}

// checkManifestForAppUpdate records an available update candidate from a verified manifest and exposes
// updateState="available" for the UI banner. It NEVER auto-downloads or auto-installs without user action.
func (m *Manager) checkManifestForAppUpdate(doc *core.ManifestDocument) {
	if m == nil || doc == nil {
		return
	}
	cand, ok := core.ResolveUpdateCandidate(doc, m.currentVersion())
	if !ok || cand == nil {
		return
	}
	candCopy := *cand
	var logNewVer string

	m.mu.Lock()
	if m.pendingUpdate == nil || core.CompareSemver(candCopy.Version, m.pendingUpdate.Version) >= 0 {
		cp := candCopy
		m.pendingUpdate = &cp
	}
	if m.updateInFlight {
		m.mu.Unlock()
		return
	}
	if m.updateDismissedVersion != "" {
		if core.CompareSemver(candCopy.Version, m.updateDismissedVersion) <= 0 {
			m.updateState = ""
			m.updateAvailableVersion = ""
			m.mu.Unlock()
			return
		}
		// Strictly newer version supersedes previous dismissal.
		m.updateDismissedVersion = ""
	}
	if m.updateState == "error" && m.updateAvailableVersion != "" && core.CompareSemver(candCopy.Version, m.updateAvailableVersion) <= 0 {
		m.mu.Unlock()
		return
	}
	if m.updateAvailableVersion != candCopy.Version || m.updateState != "available" {
		logNewVer = candCopy.Version
	}
	m.updateAvailableVersion = candCopy.Version
	m.updateState = "available"
	m.updateProgressPct = 0
	m.updateError = ""
	m.mu.Unlock()

	if logNewVer != "" && m.logs != nil {
		m.logs.Add("INFO", "Доступно обновление", logNewVer)
	}
}

func buildUpdateLaunchArgs(preserve []string, wasRunning bool, mode string, fullTUN bool, elevated bool) []string {
	args := make([]string, 0, len(preserve)+4)
	hasConnect := false
	hasTray := false
	hasMode := false
	hasFullTUN := false
	for _, raw := range preserve {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" || trimmed == "--replace" || trimmed == "-replace" {
			continue
		}
		if trimmed == "--connect" || trimmed == "-connect" {
			if !hasConnect {
				hasConnect = true
				args = append(args, "--connect")
			}
			continue
		}
		if trimmed == "--tray" || trimmed == "-tray" {
			if !hasTray {
				hasTray = true
				args = append(args, "--tray")
			}
			continue
		}
		if trimmed == "--mode" || trimmed == "-mode" || strings.HasPrefix(trimmed, "--mode=") || strings.HasPrefix(trimmed, "-mode=") {
			hasMode = true
		}
		if trimmed == "--full-tun" || trimmed == "-full-tun" || strings.HasPrefix(trimmed, "--full-tun=") || strings.HasPrefix(trimmed, "-full-tun=") {
			hasFullTUN = true
		}
		args = append(args, raw)
	}
	if wasRunning && strings.EqualFold(strings.TrimSpace(mode), "tun") && elevated && !hasMode {
		args = append(args, "--mode", "tun")
		if fullTUN && !hasFullTUN {
			args = append(args, "--full-tun")
		}
	}
	if wasRunning && !hasConnect {
		args = append(args, "--connect")
	}
	return args
}

func (m *Manager) runSelfUpdate(cand *core.UpdateCandidate) {
	defer func() {
		m.mu.Lock()
		m.updateInFlight = false
		m.mu.Unlock()
	}()

	setErr := func(err error) {
		msg := conciseUpdateError(err)
		m.mu.Lock()
		m.updateState = "error"
		m.updateError = msg
		m.mu.Unlock()
		if m.logs != nil {
			m.logs.Add("WARN", "Обновление не удалось", err.Error())
		}
	}

	exeFn := m.currentExeFn
	if exeFn == nil {
		exeFn = os.Executable
	}
	currentExe, err := exeFn()
	if err != nil {
		setErr(err)
		return
	}

	verClean := strings.TrimPrefix(core.NormalizeVersionTag(cand.Version), "v")
	if verClean == "" {
		verClean = "update"
	}
	stagedName := fmt.Sprintf("PixelTunnel_v4-%s.exe", verClean)
	if runtime.GOOS != "windows" {
		stagedName = fmt.Sprintf("pixeltunnel-%s", verClean)
	}
	stagedDir := filepath.Join(m.resolveDataDir(), "updates")
	if m.isElevated() && runtime.GOOS == "windows" {
		elevDir, eErr := core.ResolveElevatedAdminSubdir("updates")
		if eErr != nil {
			setErr(fmt.Errorf("hardened elevated updates dir unavailable: %w", eErr))
			return
		}
		stagedDir = elevDir
	}
	stagedPath := filepath.Join(stagedDir, stagedName)

	if m.logs != nil {
		m.logs.Add("INFO", "Загрузка обновления", cand.Version)
	}

	dlFn := m.downloadUpdateFn
	if dlFn == nil {
		dlFn = core.DownloadVerifiedUpdate
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()

	progressCb := func(downloaded, total int64) {
		pct := 0
		if total > 0 && downloaded > 0 {
			pct = int((downloaded * 100) / total)
			if pct > 100 {
				pct = 100
			}
		}
		m.mu.Lock()
		if m.updateState == "downloading" && pct != m.updateProgressPct {
			m.updateProgressPct = pct
		}
		m.mu.Unlock()
	}

	if err := dlFn(ctx, cand, m.proxyHTTPAddr(), stagedPath, progressCb); err != nil {
		setErr(err)
		return
	}

	m.mu.Lock()
	m.updateState = "verifying"
	m.updateProgressPct = 100
	m.mu.Unlock()

	// CLI-07: re-verify SHA-256 immediately before executing --selftest.
	if err := core.VerifyFileSHA256(stagedPath, cand.SHA256); err != nil {
		_ = os.Remove(stagedPath)
		setErr(err)
		return
	}

	verifyFn := m.verifySelftestFn
	if verifyFn == nil {
		verifyFn = core.VerifyStagedBinarySelftest
	}
	if err := verifyFn(ctx, stagedPath); err != nil {
		_ = os.Remove(stagedPath)
		setErr(err)
		return
	}

	m.mu.Lock()
	m.updateState = "installing"
	m.mu.Unlock()

	// CLI-07: re-verify SHA-256 immediately before StageAndSwapExecutable / LaunchReplacementExecutable.
	if err := core.VerifyFileSHA256(stagedPath, cand.SHA256); err != nil {
		_ = os.Remove(stagedPath)
		setErr(err)
		return
	}

	swapFn := m.stageAndSwapFn
	if swapFn == nil {
		swapFn = core.StageAndSwapExecutable
	}
	launchPath, _, _, err := swapFn(currentExe, stagedPath)
	if err != nil {
		setErr(err)
		return
	}

	cfgMode := ""
	cfgFullTUN := false
	if m.store != nil {
		snap := m.store.Snapshot()
		cfgMode = snap.Mode
		cfgFullTUN = snap.Mode == "tun" && snap.FullTUN
	}
	elevated := m.isElevated()

	m.mu.Lock()
	extraArgs := buildUpdateLaunchArgs(m.preserveLaunchArgs, m.running, cfgMode, cfgFullTUN, elevated)
	quitFn := m.onRequestQuitForUpdate
	m.mu.Unlock()

	launchFn := m.launchReplaceFn
	if launchFn == nil {
		launchFn = core.LaunchReplacementExecutable
	}
	if err := launchFn(launchPath, extraArgs); err != nil {
		setErr(err)
		return
	}

	sleepFn := m.updateSleepFn
	if sleepFn == nil {
		sleepFn = time.Sleep
	}
	sleepFn(150 * time.Millisecond)

	if m.logs != nil {
		m.logs.Add("INFO", "Перезапуск для завершения обновления", cand.Version)
	}
	if quitFn != nil {
		quitFn()
	}
}

func (m *Manager) currentVersion() string {
	if m != nil && m.currentVersionFn != nil {
		if v := strings.TrimSpace(m.currentVersionFn()); v != "" {
			return v
		}
	}
	return core.AppVersion
}

func (m *Manager) resolveDataDir() string {
	if m != nil && strings.TrimSpace(m.dataDir) != "" {
		return m.dataDir
	}
	return core.DefaultStateDir()
}

func (m *Manager) proxyHTTPAddr() string {
	m.mu.Lock()
	running := m.running
	srv := m.proxySrv
	m.mu.Unlock()
	if !running || srv == nil {
		return ""
	}
	if port := srv.HTTPPort(); port > 0 {
		return fmt.Sprintf("127.0.0.1:%d", port)
	}
	return ""
}

func conciseUpdateError(err error) string {
	if err == nil {
		return ""
	}
	switch {
	case errors.Is(err, core.ErrUpdateBadDigest):
		return "несовпадение SHA-256"
	case errors.Is(err, core.ErrUpdateSelftestFailed):
		return "проверка сборки не пройдена"
	case errors.Is(err, core.ErrUpdateInvalidURL):
		return "недопустимый URL обновления"
	case errors.Is(err, core.ErrUpdateSizeExceeded):
		return "превышен размер файла"
	case errors.Is(err, core.ErrUpdateTruncated):
		return "загрузка прервана"
	}
	msg := strings.TrimSpace(err.Error())
	if r := []rune(msg); len(r) > 64 {
		return string(r[:61]) + "..."
	}
	return msg
}
