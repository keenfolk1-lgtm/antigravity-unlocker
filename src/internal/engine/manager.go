package engine

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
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

// StatusDTO represents the live Go PWP-5 engine state exposed to the Wails UI.
type StatusDTO struct {
	State               string            `json:"state"` // "disconnected" | "connecting" | "connected"
	Mode                string            `json:"mode"`  // "pac" | "tun"
	FullTUN             bool              `json:"full_tun"`
	Profile             string            `json:"profile"`
	StickyRegion        string            `json:"sticky_region"`
	ActiveRegion        string            `json:"active_region"`
	AvailableRegions    []RegionOptionDTO `json:"available_regions"`
	ActiveNode          string            `json:"active_node"`
	FailClosedRegion    bool     `json:"fail_closed_region"`
	DeviceIDMasked      string   `json:"device_id_masked"`
	ActiveTransport     string   `json:"active_transport"`
	RTTMs               int64    `json:"rtt_ms"`
	UptimeSec           int64    `json:"uptime_sec"`
	BytesTX             int64    `json:"bytes_tx"`
	BytesRX             int64    `json:"bytes_rx"`
	PACURL              string   `json:"pac_url"`
	HTTPAddr            string   `json:"http_addr"`
	SOCKS5Addr          string   `json:"socks5_addr"`
	SystemProxyApplied  bool     `json:"system_proxy_applied"`
	ManifestVersion     int64    `json:"manifest_version"`
	ExternalDesyncTool  string   `json:"external_desync_tool,omitempty"`
	LegacyRunningNotice string   `json:"legacy_running_notice,omitempty"`
	LastError           string   `json:"last_error,omitempty"`
	WintunStatus        string   `json:"wintun_status"`
	OAuthActive         bool     `json:"oauth_active"`
	OAuthRemainingSec   int      `json:"oauth_remaining_sec"`
	OAuthHostsCount     int      `json:"oauth_hosts_count"`
	CleanBrowserCmd     string   `json:"clean_browser_cmd"`
	CleanBrowserNote    string   `json:"clean_browser_note,omitempty"`
	RecentLogs          []LogDTO `json:"recent_logs"`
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

	mu                  sync.Mutex
	running             bool
	startedAt           time.Time
	lastErr             string
	oauthUntil          time.Time
	cleanBrowserNote    string
	systemProxyApplied  bool
	usingLegacyKey      bool
	legacyRunningNotice string
	manifestVer         int64
	manifestDoc         *core.ManifestDocument

	resolver *core.DohResolver
	mux      *core.MuxManager
	proxySrv *core.LocalProxyServer
	bgCancel context.CancelFunc
}

// NewManager initializes an isolated Manager bound to store's directory (never touching v3.1.0 paths).
func NewManager(store *config.Store) *Manager {
	sandbox := os.Getenv("PIXEL_TEST_LOCAL_SANDBOX") == "1"
	if dir := filepath.Dir(store.Path()); dir != "" && dir != "." {
		core.SetStateDir(dir)
	}
	if !sandbox {
		core.CleanupOrphanedSystemProxy()
	}
	var initDoc *core.ManifestDocument
	var initVer int64
	if doc, _, err := core.LoadCachedOrEmbeddedManifest(core.ManifestVerifierOptions{
		VersionFilePath: core.DefaultManifestVerPath(),
		CacheFilePath:   core.DefaultManifestCachePath(),
		AllowSameVer:    true,
	}); err == nil && doc != nil {
		initDoc = doc
		initVer = doc.Ver
	}
	return &Manager{
		store:       store,
		logs:        newLogRing(200),
		sandboxMode: sandbox,
		manifestDoc: initDoc,
		manifestVer: initVer,
	}
}

// SetSandboxMode toggles offline sandbox protections (used by headless/live probe callers).
func (m *Manager) SetSandboxMode(v bool) {
	m.mu.Lock()
	m.sandboxMode = v
	m.mu.Unlock()
}

// Start brings up the isolated local proxy, PWP-5/Phantom-TLS/Hydra-16 mux, and optional WinINet PAC.
func (m *Manager) Start(ctx context.Context) (StatusDTO, error) {
	m.mu.Lock()
	if m.running && m.proxySrv != nil {
		m.mu.Unlock()
		return m.Status(), nil
	}
	sandbox := m.sandboxMode
	m.mu.Unlock()

	cfg := m.store.Snapshot()
	legacyNotice := detectLegacyV3RunningNotice()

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

	var manifestVer int64
	var manifestSrc string
	mOpts := core.ManifestVerifierOptions{
		VersionFilePath: core.DefaultManifestVerPath(),
		CacheFilePath:   core.DefaultManifestCachePath(),
		AllowSameVer:    true,
	}
	var manifestDoc *core.ManifestDocument
	if doc, src, err := core.LoadCachedOrEmbeddedManifest(mOpts); err == nil && doc != nil {
		core.ApplyManifestToConfig(engCfg, doc)
		manifestDoc = doc
		manifestVer = doc.Ver
		manifestSrc = src
	}

	resolver := core.NewDohResolver(nil, nil)
	muxMgr := core.NewMuxManager(engCfg, resolver)

	proxySrv := core.NewLocalProxyServer(core.LocalProxyOptions{
		Config:      engCfg,
		Mux:         muxMgr,
		Resolver:    resolver,
		Headless:    true,
		ManifestVer: manifestVer,
		ManifestSrc: manifestSrc,
		OnRulesReloaded: func(updated *core.EngineConfig, rev uint64) {
			m.mu.Lock()
			applySys := !m.sandboxMode && m.systemProxyApplied
			srv := m.proxySrv
			m.mu.Unlock()
			if applySys && srv != nil {
				port := srv.HTTPPort()
				pacURL := fmt.Sprintf("http://127.0.0.1:%d/proxy.pac?r=%d", port, rev)
				_ = core.ConfigureSystemProxy(pacURL, port, false)
			}
		},
	})

	if err := proxySrv.Start(); err != nil {
		m.mu.Lock()
		m.lastErr = err.Error()
		m.mu.Unlock()
		return m.Status(), err
	}

	httpPort := proxySrv.HTTPPort()
	sysApplied := false
	if cfg.ApplySystemProxy && !sandbox {
		pacURL := fmt.Sprintf("http://127.0.0.1:%d/proxy.pac?r=%d", httpPort, proxySrv.PACRev())
		if err := core.ConfigureSystemProxy(pacURL, httpPort, false); err != nil {
			m.logs.Add("WARN", "Не удалось применить системный Smart PAC Windows", err.Error())
		} else {
			sysApplied = true
		}
		if err := core.SetAntigravityProxyEnv(fmt.Sprintf("http://127.0.0.1:%d", httpPort)); err != nil {
			m.logs.Add("WARN", "Не удалось записать AG_LS_PROXY для Antigravity", err.Error())
		}
	}

	muxMgr.StartMonitors(func(reason string, failoverMs int64) {
		m.logs.Add("INFO", "Аварийное переключение узла", fmt.Sprintf("%s (%d мс)", reason, failoverMs))
	})

	bgCtx, bgCancel := context.WithCancel(context.Background())

	m.mu.Lock()
	m.running = true
	m.startedAt = time.Now()
	m.lastErr = ""
	m.systemProxyApplied = sysApplied
	m.usingLegacyKey = usingLegacy
	m.legacyRunningNotice = legacyNotice
	m.manifestVer = manifestVer
	if manifestDoc != nil {
		m.manifestDoc = manifestDoc
	}
	m.resolver = resolver
	m.mux = muxMgr
	m.proxySrv = proxySrv
	m.bgCancel = bgCancel
	m.mu.Unlock()

	if usingLegacy {
		m.logs.Add("INFO", "Обнаружен ранний ключ v3.1.0", "Подхвачен в тихом режиме; при истечении автоматически перейдёт на бесплатный режим.")
	}
	if legacyNotice != "" {
		m.logs.Add("INFO", "Обнаружен запущенный PixelTunnel v3", legacyNotice)
	}
	m.logs.Add("INFO", "Локальный обход v4 запущен", fmt.Sprintf("HTTP/PAC :%d · SOCKS5 :%d", httpPort, proxySrv.SOCKSPort()))

	if !sandbox {
		go m.backgroundConnectAndWatch(bgCtx, resolver, muxMgr, proxySrv, mOpts)
		if cfg.Mode == "tun" {
			_ = m.ApplyMode("tun", cfg.FullTUN)
		}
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
	mCtx, mCancel := context.WithTimeout(ctx, 2500*time.Millisecond)
	doc, src, merr := core.FetchLatestManifest(mCtx, resolver, mOpts, "")
	mCancel()
	if merr == nil && doc != nil && ctx.Err() == nil {
		proxySrv.UpdateManifestDoc(doc, src)
		m.mu.Lock()
		m.manifestDoc = doc
		m.manifestVer = doc.Ver
		m.mu.Unlock()
		m.logs.Add("INFO", "Список серверов обновлён", fmt.Sprintf("v%d (%s)", doc.Ver, src))
	} else if merr != nil && ctx.Err() == nil {
		m.logs.Add("WARN", "Свежий манифест недоступен, используется встроенный", merr.Error())
	}

	if ctx.Err() != nil {
		return
	}
	wCtx, wCancel := context.WithTimeout(ctx, 30*time.Second)
	err := muxMgr.WarmConnect(wCtx)
	wCancel()
	if err != nil && ctx.Err() == nil {
		if m.HandleLicenseError(err.Error()) {
			wCtx2, wCancel2 := context.WithTimeout(ctx, 15*time.Second)
			_ = muxMgr.WarmConnect(wCtx2)
			wCancel2()
		} else {
			m.logs.Add("WARN", "Подключение к узлам заняло больше времени", err.Error())
		}
	} else if ctx.Err() == nil {
		snap := muxMgr.Snapshot()
		m.logs.Add("INFO", "Туннель подключён", fmt.Sprintf("%s · %s", snap.Protocol, snap.ActiveNode))
	}

	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			snap := muxMgr.Snapshot()
			if m.HandleLicenseError(snap.LastLicenseError) {
				wCtx3, wCancel3 := context.WithTimeout(ctx, 12*time.Second)
				_ = muxMgr.WarmConnect(wCtx3)
				wCancel3()
			}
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
	m.mu.Lock()
	cancel := m.bgCancel
	srv := m.proxySrv
	mux := m.mux
	wasSys := m.systemProxyApplied
	sandbox := m.sandboxMode
	m.running = false
	m.startedAt = time.Time{}
	m.oauthUntil = time.Time{}
	m.systemProxyApplied = false
	m.bgCancel = nil
	m.proxySrv = nil
	m.mux = nil
	m.resolver = nil
	m.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	if srv != nil {
		_ = srv.SetTUNEnabled(false, false)
		srv.Close()
	}
	if mux != nil {
		mux.Close()
	}
	if wasSys && !sandbox {
		_ = core.RollbackSystemProxy(false)
		_ = core.SetAntigravityProxyEnv("")
	}
	m.logs.Add("INFO", "Обход и локальный прокси остановлены", "")
	return m.Status(), nil
}

// ApplyLiveSettings pushes custom domains, Sticky Region, profile, and OAuth hosts to the running core engine.
func (m *Manager) ApplyLiveSettings() {
	cfg := m.store.Snapshot()

	m.mu.Lock()
	srv := m.proxySrv
	running := m.running
	sandbox := m.sandboxMode
	wasSys := m.systemProxyApplied
	var oauthHosts []string
	var oauthTTL time.Duration
	if !m.oauthUntil.IsZero() {
		rem := time.Until(m.oauthUntil)
		if rem > 0 {
			oauthHosts = pac.DefaultOAuthTurnstileHosts
			oauthTTL = rem
		} else {
			m.oauthUntil = time.Time{}
		}
	}
	m.mu.Unlock()

	if !running || srv == nil {
		return
	}
	rev := srv.ApplyRuntimeSettings(cfg.CustomDomains, cfg.StickyRegion, dpiProfileFor(cfg.Profile), oauthHosts, oauthTTL)

	if !sandbox {
		if cfg.ApplySystemProxy && !wasSys {
			port := srv.HTTPPort()
			pacURL := fmt.Sprintf("http://127.0.0.1:%d/proxy.pac?r=%d", port, rev)
			if err := core.ConfigureSystemProxy(pacURL, port, false); err == nil {
				m.mu.Lock()
				m.systemProxyApplied = true
				m.mu.Unlock()
			}
			_ = core.SetAntigravityProxyEnv(fmt.Sprintf("http://127.0.0.1:%d", port))
		} else if !cfg.ApplySystemProxy && wasSys {
			_ = core.RollbackSystemProxy(false)
			_ = core.SetAntigravityProxyEnv("")
			m.mu.Lock()
			m.systemProxyApplied = false
			m.mu.Unlock()
		}
	}
}

// ForceReapplySystemProxy writes the active PAC URL and AG_LS_PROXY for the running ports.
func (m *Manager) ForceReapplySystemProxy() error {
	m.mu.Lock()
	running := m.running
	sandbox := m.sandboxMode
	srv := m.proxySrv
	m.mu.Unlock()
	if !running || srv == nil || sandbox {
		return nil
	}
	port := srv.HTTPPort()
	pacURL := fmt.Sprintf("http://127.0.0.1:%d/proxy.pac?r=%d", port, srv.PACRev())
	if err := core.ConfigureSystemProxy(pacURL, port, false); err != nil {
		return err
	}
	_ = core.SetAntigravityProxyEnv(fmt.Sprintf("http://127.0.0.1:%d", port))
	m.mu.Lock()
	m.systemProxyApplied = true
	m.mu.Unlock()
	m.logs.Add("INFO", "Системный прокси и AG_LS_PROXY переприменены", fmt.Sprintf(":%d", port))
	return nil
}

// ReconnectForProfile restarts the active tunnel when the PWP-5 transport profile changes.
func (m *Manager) ReconnectForProfile(ctx context.Context, profile string) error {
	m.mu.Lock()
	running := m.running
	sandbox := m.sandboxMode
	m.mu.Unlock()
	if !running || sandbox {
		m.ApplyLiveSettings()
		return nil
	}
	m.logs.Add("INFO", "Смена профиля PWP-5", profile)
	_, _ = m.Stop()
	_, err := m.Start(ctx)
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
	m.mu.Lock()
	running := m.running
	sandbox := m.sandboxMode
	srv := m.proxySrv
	m.mu.Unlock()

	if !running || srv == nil {
		return nil
	}
	enable := strings.EqualFold(strings.TrimSpace(mode), "tun")
	if sandbox {
		return nil
	}
	if enable && !core.IsProcessElevated() {
		msg := "Для системного TUN-адаптера запустите PixelTunnel v4 от имени Администратора."
		m.mu.Lock()
		m.lastErr = msg
		m.mu.Unlock()
		m.logs.Add("WARN", "TUN требует прав Администратора", msg)
		return fmt.Errorf("%s", msg)
	}
	if err := srv.SetTUNEnabled(enable, fullTUN); err != nil {
		m.mu.Lock()
		m.lastErr = err.Error()
		m.mu.Unlock()
		m.logs.Add("WARN", "Не удалось изменить режим TUN", err.Error())
		return err
	}
	m.mu.Lock()
	m.lastErr = ""
	m.mu.Unlock()
	if enable {
		m.logs.Add("INFO", "Системный TUN активен", "wintun.dll запущен")
	} else {
		m.logs.Add("INFO", "Переключено на Smart PAC", "")
	}
	return nil
}

// RefreshPAC delegates live settings update so PAC rules update atomically.
func (m *Manager) RefreshPAC() {
	m.ApplyLiveSettings()
}

// StartOAuthWindow activates the 3-minute Clean OAuth + Turnstile host bundle through the active region.
func (m *Manager) StartOAuthWindow() StatusDTO {
	m.mu.Lock()
	m.oauthUntil = time.Now().Add(OAuthWindowDuration)
	m.mu.Unlock()
	m.ApplyLiveSettings()
	m.logs.Add("INFO", "Окно «Чистый OAuth 3 мин» активно", fmt.Sprintf("%d хостов OAuth/Turnstile", len(pac.DefaultOAuthTurnstileHosts)))
	return m.Status()
}

// StopOAuthWindow closes the Clean OAuth window early.
func (m *Manager) StopOAuthWindow() StatusDTO {
	m.mu.Lock()
	m.oauthUntil = time.Time{}
	m.cleanBrowserNote = ""
	m.mu.Unlock()
	m.ApplyLiveSettings()
	m.logs.Add("INFO", "Окно «Чистый OAuth» закрыто", "")
	return m.Status()
}

// LaunchCleanOAuthBrowser activates the 3-min Clean OAuth window and opens an isolated --disable-quic Edge/Chrome window.
func (m *Manager) LaunchCleanOAuthBrowser() StatusDTO {
	cfg := m.store.Snapshot()
	httpPort, _ := m.ActualPorts()
	cmdArgs := buildCleanBrowserCmd(httpPort)

	m.mu.Lock()
	if m.oauthUntil.Before(time.Now()) {
		m.oauthUntil = time.Now().Add(OAuthWindowDuration)
	}
	sandbox := m.sandboxMode
	m.mu.Unlock()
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
		if err := exec.Command(bin, args...).Start(); err == nil {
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
	out := []string{"185.103.103.162", "46.8.112.107"}
	if mux != nil {
		snap := mux.Snapshot()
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
	sysApplied := m.systemProxyApplied
	manifestVer := m.manifestVer
	manifestDoc := m.manifestDoc
	legacyNotice := m.legacyRunningNotice
	cleanNote := m.cleanBrowserNote
	mux := m.mux
	srv := m.proxySrv
	oauthRemaining := 0
	oauthActive := false
	if !m.oauthUntil.IsZero() {
		rem := int(time.Until(m.oauthUntil).Seconds())
		if rem > 0 {
			oauthActive = true
			oauthRemaining = rem
		} else {
			m.oauthUntil = time.Time{}
		}
	}
	m.mu.Unlock()

	clamped16KB := false
	if mux != nil {
		clamped16KB = mux.Snapshot().Clamped16KB
	}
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
		if mux != nil {
			ms := mux.Snapshot()
			if ms.Connected {
				state = "connected"
				if ms.Protocol != "" {
					activeTransport = ms.Protocol
				}
				activeNode = ms.ActiveNode
				if connReg := inferConnectedRegionLabel(activeNode, manifestDoc); connReg != "" {
					activeRegion = connReg
				}
				if ms.PingMs > 0 {
					rtt = ms.PingMs
				}
			} else if ms.LastConnectError != "" && lastErr == "" {
				lastErr = ms.LastConnectError
			}
			tx += ms.BytesUp
			rx += ms.BytesDown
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

	wintunStatus := "%LOCALAPPDATA%\\PixelTunnel_v4 (wintun.dll, только при включении TUN)"
	if cfg.Mode == "tun" {
		wintunStatus = "Системный TUN выбран (требуется запуск от имени Администратора)"
	}

	effectiveSticky := cfg.StickyRegion
	if effectiveSticky != "auto" && !hasRegionCode(availableRegions, effectiveSticky) {
		effectiveSticky = "auto"
	}

	return StatusDTO{
		State:               state,
		Mode:                cfg.Mode,
		FullTUN:             cfg.Mode == "tun" && cfg.FullTUN,
		Profile:             cfg.Profile,
		StickyRegion:        effectiveSticky,
		ActiveRegion:        activeRegion,
		AvailableRegions:    availableRegions,
		ActiveNode:          activeNode,
		FailClosedRegion:    cfg.FailClosedRegion,
		DeviceIDMasked:      cfg.DeviceID,
		ActiveTransport:     activeTransport,
		RTTMs:               rtt,
		UptimeSec:           uptime,
		BytesTX:             tx,
		BytesRX:             rx,
		PACURL:              pacURL,
		HTTPAddr:            fmt.Sprintf("127.0.0.1:%d", httpPort),
		SOCKS5Addr:          fmt.Sprintf("127.0.0.1:%d", socksPort),
		SystemProxyApplied:  sysApplied,
		ManifestVersion:     manifestVer,
		ExternalDesyncTool:  core.DetectExternalPacketDesyncTool(),
		LegacyRunningNotice: legacyNotice,
		LastError:           lastErr,
		WintunStatus:        wintunStatus,
		OAuthActive:         oauthActive,
		OAuthRemainingSec:   oauthRemaining,
		OAuthHostsCount:     len(pac.DefaultOAuthTurnstileHosts),
		CleanBrowserCmd:     buildCleanBrowserCmd(httpPort),
		CleanBrowserNote:    cleanNote,
		RecentLogs:          m.logs.Snapshot(25),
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
		"rtt_ms":           st.RTTMs,
		"manifest_ver":     st.ManifestVersion,
		"probe_ms":         probeMs,
		"http_status":      statusCode,
		"external_desync":  st.ExternalDesyncTool,
		"legacy_notice":    st.LegacyRunningNotice,
		"clamped_16kb":     muxSnap.Clamped16KB,
		"dpi_strategy":     muxSnap.DPIStrategy,
		"last_connect_err": muxSnap.LastConnectError,
		"dpi_trace":        diagSnap.DPITrace,
		"recent_logs":      st.RecentLogs,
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
	conn, err := net.DialTimeout("tcp", "127.0.0.1:17890", 150*time.Millisecond)
	if err != nil {
		return ""
	}
	_ = conn.Close()
	return "Обнаружен работающий PixelTunnel v3 (:17890). Новый v4 запущен на отдельных портах :17900/:17898 и не мешает старому."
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
		return "Hydra-16 v2 (подключение…)"
	case "ip-bypass":
		return "Phantom-TLS (подключение…)"
	default:
		return "PWP-5 Direct (подключение…)"
	}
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
			case "NL", "AT", "SE", "DE", "FI", "LV", "US":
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

	type regAcc struct {
		status string
		hint   string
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
		if strings.Contains(cLow, "phantom") {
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
		if n.PWP5 || strings.TrimSpace(n.Hydra16) != "" {
			hint := "резерв · Hydra-16"
			if clamped16KB {
				hint = "резерв · 16КБ"
			}
			record(code, "backup", hint)
		} else {
			record(code, "limited", "ограничен")
		}
	}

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

