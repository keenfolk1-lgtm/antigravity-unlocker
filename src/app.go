package main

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
	"pixeltunnel-v4/internal/engine"
	"pixeltunnel-v4/internal/pac"
)

// App exposes PixelTunnel v4 operations to the native UI and CLI self-tests.
type App struct {
	ctx     context.Context
	store   *config.Store
	manager *engine.Manager

	// Optional unexported hooks for deterministic offline unit tests.
	clearNegCachesHook      func()
	reconnectProfileHook    func(ctx context.Context, profile string) error
	diagMatrixHook          func(ctx context.Context) core.DiagMatrixReport
	relaunchAntigravityHook func(httpPort int) (core.AntigravityRelaunchResult, error)
	relaunchCodexHook       func(httpPort int) (core.CodexRelaunchResult, error)
	relaunchElectronIDEHook func(ideName string, httpPort int) (string, error)
	copyClipboardHook       func(text string) error

	diagMatrixMu       sync.Mutex
	cachedDiagMatrix   core.DiagMatrixReport
	cachedDiagMatrixAt time.Time
}

const diagMatrixCacheTTL = 30 * time.Second

func (a *App) storeCachedDiagMatrix(rep core.DiagMatrixReport) {
	a.diagMatrixMu.Lock()
	a.cachedDiagMatrix = rep
	a.cachedDiagMatrixAt = time.Now()
	a.diagMatrixMu.Unlock()
}

func (a *App) getCachedDiagMatrix() (core.DiagMatrixReport, bool) {
	a.diagMatrixMu.Lock()
	defer a.diagMatrixMu.Unlock()
	if a.cachedDiagMatrixAt.IsZero() || time.Since(a.cachedDiagMatrixAt) > diagMatrixCacheTTL {
		return core.DiagMatrixReport{}, false
	}
	return a.cachedDiagMatrix, true
}

func (a *App) invalidateCachedDiagMatrix() {
	a.diagMatrixMu.Lock()
	a.cachedDiagMatrix = core.DiagMatrixReport{}
	a.cachedDiagMatrixAt = time.Time{}
	a.diagMatrixMu.Unlock()
}

// NewApp creates an isolated App instance with its own config store and engine manager.
func NewApp(storePath string) (*App, error) {
	store, err := config.NewStore(storePath)
	if err != nil {
		return nil, err
	}
	return &App{
		store:   store,
		manager: engine.NewManager(store),
	}, nil
}

func (a *App) startup(ctx context.Context) {
	a.ctx = ctx
}

func (a *App) shutdown(_ context.Context) {
	_, _ = a.manager.Stop()
}

// Shutdown cleanly stops the engine and rolls back system proxy state.
func (a *App) Shutdown() {
	a.shutdown(context.Background())
}

func (a *App) workCtx() context.Context {
	if a.ctx != nil {
		return a.ctx
	}
	return context.Background()
}

// GetStatus returns current live tunnel, PAC, Sticky Region, OAuth window, and telemetry snapshot.
func (a *App) GetStatus() engine.StatusDTO {
	return a.manager.Status()
}

// Connect starts the live Go PWP-5/Phantom-TLS/Hydra-16 tunnel and Smart PAC server.
func (a *App) Connect() (engine.StatusDTO, error) {
	return a.manager.Start(a.workCtx())
}

// Disconnect cleanly stops the local proxy server, TUN, and rolls back WinINet PAC.
func (a *App) Disconnect() (engine.StatusDTO, error) {
	return a.manager.Stop()
}

// SetMode switches between Smart PAC and system Wintun TUN (free for all users).
func (a *App) SetMode(mode string, fullTUN bool) (engine.StatusDTO, error) {
	wantTUN := strings.EqualFold(strings.TrimSpace(mode), "tun")
	if wantTUN && !a.manager.IsSandbox() && !core.IsProcessElevated() {
		msg := "Для системного TUN-адаптера запустите PixelTunnel v4 от имени Администратора."
		a.manager.RecordTUNError("admin_required", msg)
		return a.manager.Status(), fmt.Errorf("%s", msg)
	}
	if _, err := a.store.SetMode(mode, fullTUN); err != nil {
		return a.manager.Status(), err
	}
	if err := a.manager.ApplyMode(mode, fullTUN); err != nil {
		return a.manager.Status(), err
	}
	return a.manager.Status(), nil
}

// SetStickyRegion pins exit country ("auto", "SE", "NL", "AT") for AI & OAuth continuity and switches live sessions.
func (a *App) SetStickyRegion(region string) (engine.StatusDTO, error) {
	if _, err := a.store.SetStickyRegion(region); err != nil {
		return a.manager.Status(), err
	}
	err := a.manager.SwitchRegion(a.workCtx(), region, false)
	return a.manager.Status(), err
}

// OnSystemResume notifies the engine that Windows resumed from sleep/Standby.
func (a *App) OnSystemResume(reason string) {
	if a != nil && a.manager != nil {
		a.manager.OnSystemResume(reason)
	}
}

// StartOAuthWindow activates the 3-minute Clean OAuth + Turnstile host bundle through a single exit country.
func (a *App) StartOAuthWindow() engine.StatusDTO {
	return a.manager.StartOAuthWindow()
}

// StopOAuthWindow closes the Clean OAuth window and reverts PAC.
func (a *App) StopOAuthWindow() engine.StatusDTO {
	return a.manager.StopOAuthWindow()
}

// LaunchCleanOAuthBrowser opens an isolated --disable-quic Edge/Chrome window through the local proxy.
func (a *App) LaunchCleanOAuthBrowser() engine.StatusDTO {
	return a.manager.LaunchCleanOAuthBrowser()
}

// GetConfig returns secret-free configuration.
func (a *App) GetConfig() config.PublicConfigDTO {
	return a.store.Public()
}

// UpdateSettings updates UI theme, transport profile, fail-closed policy, or system proxy setting.
func (a *App) UpdateSettings(patch config.SettingsPatch) (config.PublicConfigDTO, error) {
	pub, err := a.store.UpdateSettings(patch)
	if err != nil {
		return pub, err
	}
	if patch.Autostart != nil {
		if exePath, exeErr := os.Executable(); exeErr == nil {
			_ = core.SetWindowsAutostart(*patch.Autostart, exePath)
		}
	}
	// CLI-18: decouple Profile, StickyRegion, and FailClosedRegion so simultaneous updates all apply.
	var firstErr error
	if patch.Profile != nil {
		prof := pub.Profile
		a.manager.ClearLiveOverrides(true, false)
		if prof == "auto" {
			if a.clearNegCachesHook != nil {
				a.clearNegCachesHook()
			} else {
				a.manager.ClearNegativeCachesForNetFP()
			}
		}
		var rErr error
		if a.reconnectProfileHook != nil {
			rErr = a.reconnectProfileHook(a.workCtx(), prof)
		} else {
			rErr = a.manager.ReconnectForProfile(a.workCtx(), prof)
		}
		if rErr != nil {
			firstErr = fmt.Errorf("переключение профиля %s: %w", prof, rErr)
		}
	}
	if patch.StickyRegion != nil {
		a.manager.ClearLiveOverrides(false, true)
		if rErr := a.manager.SwitchRegion(a.workCtx(), *patch.StickyRegion, false); rErr != nil && firstErr == nil {
			firstErr = fmt.Errorf("переключение региона %s: %w", *patch.StickyRegion, rErr)
		}
	} else if patch.FailClosedRegion != nil && *patch.FailClosedRegion {
		targetReg := strings.TrimSpace(pub.StickyRegion)
		if targetReg != "" && !strings.EqualFold(targetReg, "auto") {
			activeReg := strings.TrimSpace(a.manager.Status().ActiveRegion)
			if !strings.EqualFold(activeReg, targetReg) {
				if rErr := a.manager.SwitchRegion(a.workCtx(), targetReg, false); rErr != nil && firstErr == nil {
					firstErr = fmt.Errorf("применение fail-closed региона %s: %w", targetReg, rErr)
				}
			}
		}
	}
	if patch.Profile == nil && patch.StickyRegion == nil {
		a.manager.ApplyLiveSettings()
	}
	if firstErr != nil {
		return pub, firstErr
	}
	return pub, nil
}

// GetDomains returns user custom domains and built-in counts.
func (a *App) GetDomains() config.DomainsDTO {
	return a.store.Domains()
}

// AddCustomDomain validates, saves, and hot-updates Smart PAC.
func (a *App) AddCustomDomain(domain string) (config.DomainsDTO, error) {
	res, err := a.store.AddCustomDomain(domain)
	if err == nil {
		a.manager.RefreshPAC()
	}
	return res, err
}

// AddCustomDomainsBatch adds multiple discovered companion domains in one atomic update.
func (a *App) AddCustomDomainsBatch(domains []string) (config.DomainsDTO, error) {
	res, err := a.store.AddCustomDomainsBatch(domains)
	if err == nil {
		a.manager.RefreshPAC()
	}
	return res, err
}

// RemoveCustomDomain removes a custom domain and hot-updates Smart PAC.
func (a *App) RemoveCustomDomain(domain string) (config.DomainsDTO, error) {
	res, err := a.store.RemoveCustomDomain(domain)
	if err == nil {
		a.manager.RefreshPAC()
	}
	return res, err
}

// RunDiagnostics runs non-destructive Diagnostics 3.0 probes and causal evaluation.
func (a *App) RunDiagnostics() (diag.CausalReport, error) {
	return a.RunDiagnosticsForSymptom("full", "")
}

func isExcludedAutoSiteHost(host string) bool {
	if host == "" || host == "localhost" || net.ParseIP(host) != nil {
		return true
	}
	for _, sfx := range []string{".ru", ".su", ".by", ".xn--p1ai", ".local", ".internal", ".lan"} {
		if strings.HasSuffix(host, sfx) {
			return true
		}
	}
	return false
}

func (a *App) resolveSymptomCustomHost(symptom, customHost string) string {
	if !strings.EqualFold(strings.TrimSpace(symptom), "site") {
		return customHost
	}
	if norm, err := config.NormalizeDomain(customHost); err == nil && norm != "" {
		return norm
	}
	if a != nil && a.manager != nil {
		_, _, _, _, blockedHosts := a.manager.RadarStats()
		for _, raw := range blockedHosts {
			norm, err := config.NormalizeDomain(raw)
			if err != nil || norm == "" || isExcludedAutoSiteHost(norm) {
				continue
			}
			return norm
		}
	}
	return ""
}

// RunDiagnosticsForSymptom runs targeted non-destructive Diagnostics 3.0 probes for a user symptom.
func (a *App) RunDiagnosticsForSymptom(symptom, customHost string) (diag.CausalReport, error) {
	resolvedHost := a.resolveSymptomCustomHost(symptom, customHost)
	st := a.manager.Status()
	httpPort, socksPort := a.manager.ActualPorts()
	pacPort := httpPort
	if st.State == "disconnected" {
		pacPort = 0
		httpPort = 0
	}
	cfg := a.store.Snapshot()
	proxyEnable, proxyServer, autoURL, _, _ := core.ReadSystemProxySettings()
	agEnv := core.ReadAntigravityProxyEnv()
	snap := a.manager.DiagSnapshot()
	availRegs := make([]string, 0, len(st.AvailableRegions))
	for _, r := range st.AvailableRegions {
		if strings.TrimSpace(r.Code) != "" {
			availRegs = append(availRegs, r.Code)
		}
	}
	var diagMatrixFn func(context.Context) string
	if st.State != "disconnected" {
		if a.diagMatrixHook != nil {
			hook := a.diagMatrixHook
			diagMatrixFn = func(dmCtx context.Context) string {
				m := hook(dmCtx)
				a.storeCachedDiagMatrix(m)
				return m.Classification
			}
		} else if !a.manager.IsSandbox() && os.Getenv("PIXEL_TEST_LOCAL_SANDBOX") != "1" {
			diagMatrixFn = func(dmCtx context.Context) string {
				m := a.manager.RunDiagMatrix(dmCtx)
				a.storeCachedDiagMatrix(m)
				return m.Classification
			}
		}
	}
	var googleDirect bool
	var googleDirectRule string
	if st.State != "disconnected" {
		googleDirect, googleDirectRule = a.manager.IsHostDirectBypass("policies.google.com")
	}
	var wslAutoProxyPtr *bool
	if strings.TrimSpace(st.WSLNetworkingMode) != "" {
		v := st.WSLAutoProxy
		wslAutoProxyPtr = &v
	}
	rep := diag.RunSymptomProbes(a.workCtx(), symptom, resolvedHost, diag.ProbeInputs{
		Symptom:                   symptom,
		CustomHost:                resolvedHost,
		PACPort:                   pacPort,
		HTTPProxyPort:             httpPort,
		SOCKSPort:                 socksPort,
		EngineState:               st.State,
		ActiveTransport:           st.ActiveTransport,
		ActiveRegion:              st.ActiveRegion,
		AvailableRegions:          availRegs,
		ApplySystemProxy:          cfg.ApplySystemProxy,
		Mode:                      st.Mode,
		Profile:                   a.manager.EffectiveProfile(),
		ExternalDesyncTool:        st.ExternalDesyncTool,
		SystemAutoConfigURL:       autoURL,
		ProxyEnable:               proxyEnable,
		ProxyServer:               proxyServer,
		AGLSProxyEnv:              agEnv,
		TUNActive:                 st.TUNActive,
		TUNAdapterName:            st.TUNAdapterName,
		TUNLastError:              st.TUNLastError,
		TUNWFPActive:              st.TUNWFPActive,
		TUNWFPError:               st.TUNWFPError,
		TUNIPv6SinkholeActive:     st.TUNIPv6SinkholeActive,
		TUNPhysIfIndex:            st.TUNPhysIfIndex,
		FailClosedRegion:          st.FailClosedRegion,
		LastRegionError:           st.LastRegionError,
		LastConnectError:          st.LastConnectError,
		AIPulseDegraded:           st.AIPulseDegraded,
		ConflictingProxyApps:      st.ConflictingProxyApps,
		IsElevated:                st.IsElevated,
		ClockOffsetSec:            a.manager.ClockOffsetSec(),
		Clamped16KB:               a.manager.Clamped16KB(),
		DiagMatrixFn:              diagMatrixFn,
		DPIStrategy:               snap.Carrier,
		CustomDomains:             cfg.CustomDomains,
		BypassHosts:               a.manager.BypassHosts(),
		GoogleTermsDirectBypassed: googleDirect,
		GoogleTermsDirectRule:     googleDirectRule,
		WSLBridgeEnabled:          cfg.EnableWSLBridge,
		WSLBridgeIP:               st.WSLBridgeIP,
		WSLNetworkingMode:         st.WSLNetworkingMode,
		WSLAutoProxy:              wslAutoProxyPtr,
	})
	return rep, nil
}

// TestSite checks Smart PAC routing and direct TLS reachability for a domain using live TUN state and proxy port.
func (a *App) TestSite(target string) (diag.SiteTestResult, error) {
	cfg := a.store.Snapshot()
	st := a.manager.Status()
	proxyPort := 0
	if st.State != "disconnected" {
		proxyPort, _ = a.manager.ActualPorts()
	}
	return diag.TestSiteWithTUN(a.workCtx(), target, cfg.CustomDomains, a.manager.BypassHosts(), st.TUNActive, proxyPort)
}

// DiscoverSiteDeps inspects a site and resolves companion API/Auth/CDN hosts for 1-click addition.
func (a *App) DiscoverSiteDeps(target string) (diag.SiteDepsResult, error) {
	cfg := a.store.Snapshot()
	bypassHosts := a.manager.BypassHosts()
	if evalRes, handled, err := a.manager.EvaluateSite(a.workCtx(), target); handled && err == nil && evalRes.OK {
		return siteDepsFromEvaluateSite(evalRes, cfg.CustomDomains, bypassHosts), nil
	}
	st := a.manager.Status()
	proxyPort := 0
	if st.State != "disconnected" {
		proxyPort, _ = a.manager.ActualPorts()
	}
	return diag.DiscoverSiteDeps(a.workCtx(), target, cfg.CustomDomains, bypassHosts, proxyPort)
}

func siteDepsFromEvaluateSite(ev core.TestSiteResponse, customDomains, bypassHosts []string) diag.SiteDepsResult {
	alreadyProxy := strings.EqualFold(strings.TrimSpace(ev.PACRoute), "PROXY")
	lat := ev.TunnelMs
	if alreadyProxy && ev.ProxyMs > 0 {
		lat = ev.ProxyMs
	} else if lat <= 0 && ev.DirectMs > 0 {
		lat = ev.DirectMs
	}
	status := "ok"
	switch ev.VerdictCode {
	case "DNS_POISONED", "DIRECT_BLOCKED", "GEO_403_NODE", "TUNNEL_STALLED", "SITE_UNREACHABLE_BOTH":
		status = "blocked"
	case "ENGINE_STOPPED":
		status = "error"
	}

	existingSet := make(map[string]struct{}, len(customDomains))
	for _, d := range customDomains {
		existingSet[strings.ToLower(strings.TrimSpace(d))] = struct{}{}
	}
	companions := make([]string, 0, len(ev.Deps))
	allToAdd := make([]string, 0, len(ev.Deps)+1)
	if !alreadyProxy && !ev.GeoBlockedOnNode && ev.Domain != "" {
		allToAdd = append(allToAdd, ev.Domain)
	}
	seen := make(map[string]struct{}, len(ev.Deps))
	for _, dep := range ev.Deps {
		norm, err := config.NormalizeDomain(dep)
		if err != nil || norm == ev.Domain {
			continue
		}
		if _, dup := seen[norm]; dup {
			continue
		}
		seen[norm] = struct{}{}
		companions = append(companions, norm)
		if !ev.GeoBlockedOnNode {
			if _, exists := existingSet[norm]; !exists && pac.MatchHostRoute(norm, customDomains, bypassHosts) != "PROXY" {
				allToAdd = append(allToAdd, norm)
			}
		}
		if len(companions) >= 8 {
			break
		}
	}

	return diag.SiteDepsResult{
		Domain:            ev.Domain,
		PACRoute:          ev.PACRoute,
		Status:            status,
		LatencyMs:         lat,
		Summary:           ev.VerdictRu,
		AlreadyProxy:      alreadyProxy,
		SuggestAdd:        ev.CanAddToTunnel && !ev.GeoBlockedOnNode && len(allToAdd) > 0,
		CompanionDomains:  companions,
		AllToAdd:          allToAdd,
		OSDNSIPs:          ev.OSDNSIPs,
		DohIPs:            ev.DohIPs,
		DNSPoisoned:       ev.DNSPoisoned,
		GeoBlockedOnNode:  ev.GeoBlockedOnNode,
		VerdictCode:       ev.VerdictCode,
		RecommendedAction: ev.RecommendedAction,
	}
}

// RecentBlockedDomains returns up to limit recent SuspectedBlocked domains still routed DIRECT.
func (a *App) RecentBlockedDomains(limit int) []core.RouteRadarEntry {
	if a == nil || a.manager == nil {
		return nil
	}
	return a.manager.RecentBlockedDomains(limit)
}

// GetLegacyMigrationPreview performs a read-only scan for v3.1.0 profile files.
func (a *App) GetLegacyMigrationPreview() config.LegacyMigrationPreview {
	return config.InspectLegacyV31Profile()
}

// GetPACPreview returns the current Zero-DNS Smart PAC script.
func (a *App) GetPACPreview() string {
	return a.manager.BuildPACPreview()
}

// OpenTelegramProxy opens Telegram Desktop's native tg://socks setup dialog for the active SOCKS5 port.
func (a *App) OpenTelegramProxy() error {
	_, socksPort := a.manager.ActualPorts()
	if socksPort <= 0 {
		socksPort = config.DefaultSOCKSPort
	}
	tgURL := fmt.Sprintf("tg://socks?server=127.0.0.1&port=%d", socksPort)
	switch runtime.GOOS {
	case "windows":
		return core.LaunchDeElevated(core.System32Exe("rundll32.exe"), []string{"url.dll,FileProtocolHandler", tgURL}, "", nil)
	case "darwin":
		return exec.Command("open", tgURL).Start()
	default:
		return exec.Command("xdg-open", tgURL).Start()
	}
}

type appAutoFixOps struct {
	app        *App
	customHost string
}

func (o appAutoFixOps) SnapshotState() (string, string, string, bool, bool, int, []string, string) {
	st := o.app.manager.Status()
	cfg := o.app.store.Snapshot()
	httpPort, _ := o.app.manager.ActualPorts()
	regs := make([]string, 0, len(st.AvailableRegions))
	for _, r := range st.AvailableRegions {
		regs = append(regs, r.Code)
	}
	ext := ""
	if !o.app.manager.IsSandbox() {
		ext = core.DetectExternalPacketDesyncTool()
	}
	return cfg.Mode, cfg.Profile, cfg.StickyRegion, cfg.ApplySystemProxy, st.State != "disconnected", httpPort, regs, ext
}

func (o appAutoFixOps) SwitchToPACAndSave() error {
	_, _ = o.app.store.SetMode("pac", false)
	return o.app.manager.ApplyMode("pac", false)
}

func (o appAutoFixOps) EnableApplySystemProxy() error {
	t := true
	_, err := o.app.store.UpdateSettings(config.SettingsPatch{ApplySystemProxy: &t})
	o.app.manager.ApplyLiveSettings()
	return err
}

func (o appAutoFixOps) ForceReapplySystemProxy() error {
	return o.app.manager.ForceReapplySystemProxy()
}

func (o appAutoFixOps) StartEngine(ctx context.Context) error {
	_, err := o.app.manager.Start(ctx)
	return err
}

func (o appAutoFixOps) ReclaimPrimaryPortIfFree(ctx context.Context) error {
	if !engine.IsLocalPortFree(17890) {
		return nil
	}
	_, _ = o.app.manager.Stop()
	_, err := o.app.manager.Start(ctx)
	return err
}

func (o appAutoFixOps) ClearNegativeCaches() {
	o.app.invalidateCachedDiagMatrix()
	o.app.manager.ClearNegativeCachesForNetFP()
}

func (o appAutoFixOps) ReconnectSession(ctx context.Context) error {
	o.app.invalidateCachedDiagMatrix()
	cfg := o.app.store.Snapshot()
	st := o.app.manager.Status()
	if st.State == "disconnected" {
		_, err := o.app.manager.Start(ctx)
		return err
	}
	return o.app.manager.ForceReconnectProfile(ctx, cfg.Profile)
}

func (o appAutoFixOps) TrySwitchProfile(ctx context.Context, profile string, commit bool) error {
	o.app.invalidateCachedDiagMatrix()
	if err := o.app.manager.SwitchTransportProfile(ctx, profile); err != nil {
		return err
	}
	if commit {
		_, err := o.app.store.SetProfile(profile)
		return err
	}
	return nil
}

func (o appAutoFixOps) TrySwitchRegion(ctx context.Context, region string, hardCut bool, commit bool) error {
	o.app.invalidateCachedDiagMatrix()
	if err := o.app.manager.SwitchRegion(ctx, region, hardCut); err != nil {
		return err
	}
	if commit {
		_, err := o.app.store.SetStickyRegion(region)
		return err
	}
	return nil
}

func (o appAutoFixOps) RefreshManifestPTM3(ctx context.Context) error {
	o.app.invalidateCachedDiagMatrix()
	o.app.manager.RefreshManifest(ctx, true)
	return nil
}

func (o appAutoFixOps) CommitProfileAndRegion(profile, stickyRegion string) {
	if strings.TrimSpace(profile) != "" {
		_, _ = o.app.store.SetProfile(profile)
	}
	if strings.TrimSpace(stickyRegion) != "" {
		_, _ = o.app.store.SetStickyRegion(stickyRegion)
	}
	o.app.manager.ClearLiveOverrides(true, true)
	o.app.manager.ApplyLiveSettings()
}

func (o appAutoFixOps) RefreshTUNPhysicalInterface() error {
	return o.app.manager.RefreshTUNPhysicalInterface()
}

func (o appAutoFixOps) ClearLiveOverrides(clearProfile, clearRegion bool) {
	o.app.manager.ClearLiveOverrides(clearProfile, clearRegion)
}

func (o appAutoFixOps) RunCheck(_ context.Context, symptom string) diag.CausalReport {
	rep, _ := o.app.RunDiagnosticsForSymptom(symptom, o.customHost)
	return rep
}

// AutoFix runs closed-loop Diagnostics 3.0 remediation on default "full" symptom.
func (a *App) AutoFix() (diag.CausalReport, error) {
	out, err := a.AutoFixForSymptom("full", "", nil)
	return out.FinalReport, err
}

// AutoFixForSymptom executes closed-loop remediation tailored to a user symptom with atomic step progress callbacks.
func (a *App) AutoFixForSymptom(symptom, customHost string, onStep func(diag.FixStepResult)) (diag.AutoFixOutcome, error) {
	resolvedHost := a.resolveSymptomCustomHost(symptom, customHost)
	out := diag.RunAutoFixPlaybook(a.workCtx(), symptom, appAutoFixOps{app: a, customHost: resolvedHost}, onStep)
	return out, nil
}

// ExecuteAdviceAction performs a 1-click user-approved remediation action from Diagnostics or Ghost-Bar.
func (a *App) ExecuteAdviceAction(actionID string) (string, error) {
	act := strings.TrimSpace(actionID)
	switch {
	case act == "connect":
		if _, err := a.Connect(); err != nil {
			return "", err
		}
		return "Туннель запущен", nil
	case act == "mode_pac":
		if _, err := a.SetMode("pac", false); err != nil {
			return "", err
		}
		return "Переключено на Smart PAC", nil
	case act == "switch_smart_tun":
		if _, err := a.SetMode("tun", false); err != nil {
			return "", err
		}
		return "Включён Точечный (TUN)", nil
	case act == "set_stealth":
		p := "stealth"
		if _, err := a.UpdateSettings(config.SettingsPatch{Profile: &p}); err != nil {
			return "", err
		}
		return "Включён профиль «Анти-16КБ»", nil
	case act == "set_ip_bypass":
		p := "ip-bypass"
		if _, err := a.UpdateSettings(config.SettingsPatch{Profile: &p}); err != nil {
			return "", err
		}
		return "Включён профиль «Резерв CF»", nil
	case act == "set_auto_profile":
		p := "auto"
		if _, err := a.UpdateSettings(config.SettingsPatch{Profile: &p}); err != nil {
			return "", err
		}
		return "Включён профиль «Авто»", nil
	case strings.HasPrefix(act, "switch_region:"):
		code := strings.TrimSpace(strings.TrimPrefix(act, "switch_region:"))
		if code == "" {
			code = "auto"
		}
		if strings.EqualFold(code, "auto") {
			f := false
			_, _ = a.store.UpdateSettings(config.SettingsPatch{FailClosedRegion: &f})
		}
		if _, err := a.SetStickyRegion(code); err != nil {
			return "", err
		}
		return "Регион переключён: " + code, nil
	case act == "relax_fail_closed":
		f := false
		if _, err := a.store.UpdateSettings(config.SettingsPatch{FailClosedRegion: &f}); err != nil {
			return "", err
		}
		_, err := a.SetStickyRegion("auto")
		if err != nil {
			return "", err
		}
		return "Разрешён автоподбор страны", nil
	case strings.HasPrefix(act, "add_domain:"):
		host := strings.TrimSpace(strings.TrimPrefix(act, "add_domain:"))
		if _, err := a.AddCustomDomain(host); err != nil {
			return "", err
		}
		return "Домен добавлен в обход: " + host, nil
	case act == "open_clean_oauth":
		a.LaunchCleanOAuthBrowser()
		return "Запущено чистое окно входа (--disable-quic)", nil
	case act == "open_oauth_window":
		a.StartOAuthWindow()
		return "Окно OAuth активно на 3 минуты", nil
	case act == "open_telegram":
		if err := a.OpenTelegramProxy(); err != nil {
			return "", err
		}
		return "Открыта настройка прокси в Telegram", nil
	case act == "restart_ide":
		return a.RelaunchAntigravity()
	case act == "restart_codex":
		return a.RelaunchCodex()
	case act == "copy_cli_proxy_env":
		httpPort, _ := a.manager.ActualPorts()
		if httpPort <= 0 {
			httpPort = config.DefaultHTTPProxyPort
		}
		cmd := diag.BuildCLIProxyEnvCommand(httpPort)
		if a.copyClipboardHook != nil {
			if err := a.copyClipboardHook(cmd); err != nil {
				return "", err
			}
		}
		return "Команда прокси для CLI скопирована", nil
	case act == "copy_wsl_proxy_env":
		st := a.manager.Status()
		httpPort, _ := a.manager.ActualPorts()
		if httpPort <= 0 {
			httpPort = config.DefaultHTTPProxyPort
		}
		mirrored := strings.EqualFold(strings.TrimSpace(st.WSLNetworkingMode), "mirrored")
		cmd := diag.BuildWSLProxyEnvCommand(st.WSLBridgeIP, httpPort, mirrored)
		if a.copyClipboardHook != nil {
			if err := a.copyClipboardHook(cmd); err != nil {
				return "", err
			}
		}
		return "Команда прокси для WSL2 скопирована", nil
	case act == "relaunch_cursor":
		return a.RelaunchElectronIDE("Cursor")
	case act == "relaunch_windsurf":
		return a.RelaunchElectronIDE("Windsurf")
	case act == "switch_node":
		nextCode, err := a.manager.SwitchNode(a.workCtx())
		if err != nil {
			return "", err
		}
		if nextCode != "" {
			return "Узел переключён: " + nextCode, nil
		}
		return "Узел выхода обновлён", nil
	case act == "open_hosts_dir":
		if runtime.GOOS == "windows" && !a.manager.IsSandbox() {
			etcDir := filepath.Join(os.Getenv("SystemRoot"), "System32", "drivers", "etc")
			_ = core.LaunchDeElevated(core.WindowsExplorerExe(), []string{etcDir}, "", nil)
		}
		return "Открыта папка hosts", nil
	case act == "reveal_exe":
		if runtime.GOOS == "windows" && !a.manager.IsSandbox() {
			if exe, err := os.Executable(); err == nil {
				_ = core.LaunchDeElevated(core.WindowsExplorerExe(), []string{"/select," + exe}, "", nil)
			}
		}
		return "Открыта папка программы", nil
	default:
		return "", fmt.Errorf("неизвестное действие: %s", act)
	}
}

func (a *App) passportEnvFor(rep diag.CausalReport) diag.PassportEnv {
	st := a.manager.Status()
	cfg := a.store.Snapshot()
	total, direct, proxied, blocked, _ := a.manager.RadarStats()
	snap := a.manager.DiagSnapshot()
	matrix, ok := a.getCachedDiagMatrix()
	if !ok && !a.manager.IsSandbox() && os.Getenv("PIXEL_TEST_LOCAL_SANDBOX") != "1" {
		if a.diagMatrixHook != nil {
			matrix = a.diagMatrixHook(a.workCtx())
			a.storeCachedDiagMatrix(matrix)
		} else {
			ctx, cancel := context.WithTimeout(a.workCtx(), 4800*time.Millisecond)
			matrix = a.manager.RunDiagMatrix(ctx)
			cancel()
			a.storeCachedDiagMatrix(matrix)
		}
	}
	return diag.PassportEnv{
		AppVersion:        core.AppVersion,
		StickyRegion:      cfg.StickyRegion,
		ActiveRegion:      st.ActiveRegion,
		Profile:           cfg.Profile,
		EffectiveProfile:  a.manager.EffectiveProfileLabel(cfg.Profile, st.ActiveTransport),
		Mode:              st.Mode,
		FullTUN:           st.FullTUN,
		ManifestVersion:   st.ManifestVersion,
		UptimeSec:         st.UptimeSec,
		RadarTotal:        total,
		RadarDirect:       direct,
		RadarProxied:      proxied,
		RadarBlockedCount: blocked,
		DiagSnap:          snap,
		DiagMatrix:        matrix,
		RecentXRayEvents:  a.manager.RecentXRayEvents(15),
		RecentEngineLogs:  a.manager.RecentLogs(20),
		CrashLogPath:      filepath.Join(core.DefaultStateDir(), "crash.log"),
	}
}

// BuildSupportPassport builds the secret-free, zero-history .txt diagnostic passport for support escalation.
func (a *App) BuildSupportPassport(rep diag.CausalReport, fix *diag.AutoFixOutcome) string {
	return diag.BuildSupportPassport(rep, fix, a.passportEnvFor(rep))
}

// BuildBotPassportCard builds the compact (<=1.2KB) secret-free summary card for pasting into the Telegram helper bot.
func (a *App) BuildBotPassportCard(rep diag.CausalReport, fix *diag.AutoFixOutcome) string {
	return diag.BuildBotPassportCard(rep, fix, a.passportEnvFor(rep))
}

// DismissIncident hides the currently active Ghost-Bar incident notification.
func (a *App) DismissIncident(id string) {
	a.manager.DismissIncident(id)
}

// RelaunchAntigravity starts the tunnel if needed, patches language_server.exe, sets proxy env,
// and relaunches Antigravity IDE routed through the active local HTTP proxy port.
func (a *App) RelaunchAntigravity() (string, error) {
	if a == nil || a.manager == nil {
		return "", fmt.Errorf("движок не инициализирован")
	}
	st := a.manager.Status()
	httpPort, _ := a.manager.ActualPorts()
	if st.State == "disconnected" || httpPort <= 0 {
		if _, err := a.Connect(); err != nil {
			a.manager.AddLog("WARN", "Рестарт Antigravity: не удалось запустить туннель", err.Error())
			return "", fmt.Errorf("не удалось запустить туннель перед рестартом IDE: %w", err)
		}
		httpPort, _ = a.manager.ActualPorts()
	}
	if httpPort <= 0 {
		return "", fmt.Errorf("локальный прокси не готов — повторите попытку")
	}

	relaunchFn := a.relaunchAntigravityHook
	if relaunchFn == nil {
		relaunchFn = core.RelaunchAntigravityInTunnel
	}
	res, err := relaunchFn(httpPort)
	if err != nil {
		a.manager.AddLog("WARN", "Рестарт Antigravity не удался", err.Error())
		return "", err
	}
	detail := fmt.Sprintf("127.0.0.1:%d", httpPort)
	if res.Patched {
		detail += " · language_server обновлён"
	}
	a.manager.AddLog("INFO", "Antigravity перезапущен в туннеле", detail)
	return fmt.Sprintf("Antigravity перезапущен в туннеле :%d", httpPort), nil
}

// RelaunchCodex starts the tunnel if needed, syncs the managed proxy block in ~/.codex/.env,
// and relaunches OpenAI Codex Desktop routed through the active local HTTP proxy port.
func (a *App) RelaunchCodex() (string, error) {
	if a == nil || a.manager == nil {
		return "", fmt.Errorf("движок не инициализирован")
	}
	st := a.manager.Status()
	httpPort, _ := a.manager.ActualPorts()
	if st.State == "disconnected" || httpPort <= 0 {
		if _, err := a.Connect(); err != nil {
			a.manager.AddLog("WARN", "Рестарт Codex: не удалось запустить туннель", err.Error())
			return "", fmt.Errorf("не удалось запустить туннель перед рестартом Codex: %w", err)
		}
		httpPort, _ = a.manager.ActualPorts()
	}
	if httpPort <= 0 {
		return "", fmt.Errorf("локальный прокси не готов — повторите попытку")
	}

	relaunchFn := a.relaunchCodexHook
	if relaunchFn == nil {
		relaunchFn = core.RelaunchCodexInTunnel
	}
	res, err := relaunchFn(httpPort)
	if err != nil {
		a.manager.AddLog("WARN", "Рестарт Codex не удался", err.Error())
		return "", err
	}
	detail := fmt.Sprintf("127.0.0.1:%d", httpPort)
	if res.LaunchKind != "" {
		detail += " · " + res.LaunchKind
	}
	a.manager.AddLog("INFO", "Codex Desktop перезапущен в туннеле", detail)
	return fmt.Sprintf("Codex перезапущен в туннеле :%d", httpPort), nil
}

// RelaunchElectronIDE launches Cursor or Windsurf with --proxy-server and --disable-quic strictly
// in process memory (and process env) without ever reading or mutating User/settings.json.
func (a *App) RelaunchElectronIDE(ideName string) (string, error) {
	if a == nil || a.manager == nil {
		return "", fmt.Errorf("движок не инициализирован")
	}
	name := strings.TrimSpace(ideName)
	if name == "" {
		return "", fmt.Errorf("не указана IDE для запуска")
	}
	st := a.manager.Status()
	httpPort, _ := a.manager.ActualPorts()
	if st.State == "disconnected" || httpPort <= 0 {
		if _, err := a.Connect(); err != nil {
			a.manager.AddLog("WARN", fmt.Sprintf("Запуск %s: не удалось запустить туннель", name), err.Error())
			return "", fmt.Errorf("не удалось запустить туннель перед запуском %s: %w", name, err)
		}
		httpPort, _ = a.manager.ActualPorts()
	}
	if httpPort <= 0 {
		return "", fmt.Errorf("локальный прокси не готов — повторите попытку")
	}
	if a.relaunchElectronIDEHook != nil {
		msg, err := a.relaunchElectronIDEHook(name, httpPort)
		if err != nil {
			a.manager.AddLog("WARN", fmt.Sprintf("Запуск %s с прокси не удался", name), err.Error())
			return "", err
		}
		a.manager.AddLog("INFO", fmt.Sprintf("%s запущен в туннеле", name), fmt.Sprintf("127.0.0.1:%d", httpPort))
		if msg != "" {
			return msg, nil
		}
		return fmt.Sprintf("%s запущен с прокси :%d", name, httpPort), nil
	}

	proxyURL := fmt.Sprintf("http://127.0.0.1:%d", httpPort)
	if a.manager.IsSandbox() {
		return fmt.Sprintf("%s (sandbox): --proxy-server=%s --disable-quic", name, proxyURL), nil
	}

	exePath := discoverElectronIDEExecutable(name)
	if exePath == "" {
		return "", fmt.Errorf("%s не найден; запустите вручную с --proxy-server=%s --disable-quic", name, proxyURL)
	}
	// Never terminate running Cursor/Windsurf instances (zero-kill invariant: protects unsaved buffers & shells).
	exeBase := filepath.Base(exePath)
	if runtime.GOOS == "windows" && core.IsNamedProcessRunning(exeBase) {
		flags := fmt.Sprintf("--proxy-server=%s --disable-quic", proxyURL)
		if a.copyClipboardHook != nil {
			_ = a.copyClipboardHook(flags)
		}
		return "", fmt.Errorf("Закройте %s и повторите, либо включите Точечный TUN (флаги: %s)", name, flags)
	}
	args := []string{
		"--proxy-server=" + proxyURL,
		"--disable-quic",
	}
	env := mergeProcessProxyEnv(os.Environ(), proxyURL)
	if err := core.LaunchDeElevated(exePath, args, filepath.Dir(exePath), env); err != nil {
		a.manager.AddLog("WARN", fmt.Sprintf("Не удалось запустить %s", name), err.Error())
		return "", fmt.Errorf("не удалось запустить %s: %w", name, err)
	}
	a.manager.AddLog("INFO", fmt.Sprintf("%s запущен в туннеле", name), fmt.Sprintf("127.0.0.1:%d (без правки settings.json)", httpPort))
	return fmt.Sprintf("%s запущен с прокси :%d", name, httpPort), nil
}

func discoverElectronIDEExecutable(ideName string) string {
	low := strings.ToLower(strings.TrimSpace(ideName))
	var candidates []string
	var pathNames []string
	switch low {
	case "cursor":
		pathNames = []string{"cursor.exe", "cursor"}
		if runtime.GOOS == "windows" {
			if local := strings.TrimSpace(os.Getenv("LOCALAPPDATA")); local != "" {
				candidates = append(candidates,
					filepath.Join(local, "Programs", "cursor", "Cursor.exe"),
					filepath.Join(local, "Programs", "Cursor", "Cursor.exe"),
				)
			}
			if pf := strings.TrimSpace(os.Getenv("ProgramFiles")); pf != "" {
				candidates = append(candidates, filepath.Join(pf, "Cursor", "Cursor.exe"))
			}
		} else if runtime.GOOS == "darwin" {
			candidates = append(candidates, "/Applications/Cursor.app/Contents/MacOS/Cursor")
		}
	case "windsurf":
		pathNames = []string{"windsurf.exe", "windsurf"}
		if runtime.GOOS == "windows" {
			if local := strings.TrimSpace(os.Getenv("LOCALAPPDATA")); local != "" {
				candidates = append(candidates,
					filepath.Join(local, "Programs", "Windsurf", "Windsurf.exe"),
					filepath.Join(local, "Programs", "windsurf", "Windsurf.exe"),
				)
			}
			if pf := strings.TrimSpace(os.Getenv("ProgramFiles")); pf != "" {
				candidates = append(candidates, filepath.Join(pf, "Windsurf", "Windsurf.exe"))
			}
		} else if runtime.GOOS == "darwin" {
			candidates = append(candidates, "/Applications/Windsurf.app/Contents/MacOS/Windsurf")
		}
	default:
		return ""
	}
	for _, p := range candidates {
		if p == "" {
			continue
		}
		if fi, err := os.Stat(p); err == nil && !fi.IsDir() {
			return p
		}
	}
	for _, name := range pathNames {
		if p, err := exec.LookPath(name); err == nil && strings.TrimSpace(p) != "" {
			return p
		}
	}
	return ""
}

func mergeProcessProxyEnv(base []string, proxyURL string) []string {
	overrides := map[string]string{
		"HTTP_PROXY":  proxyURL,
		"HTTPS_PROXY": proxyURL,
		"NO_PROXY":    "127.0.0.1,localhost,.ru,.su,.local",
	}
	out := make([]string, 0, len(base)+len(overrides))
	seen := make(map[string]struct{}, len(overrides))
	for _, kv := range base {
		k, _, ok := strings.Cut(kv, "=")
		if !ok {
			out = append(out, kv)
			continue
		}
		up := strings.ToUpper(strings.TrimSpace(k))
		if val, replace := overrides[up]; replace {
			if _, already := seen[up]; !already {
				out = append(out, up+"="+val)
				seen[up] = struct{}{}
			}
			continue
		}
		out = append(out, kv)
	}
	for _, k := range []string{"HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY"} {
		if _, already := seen[k]; !already {
			out = append(out, k+"="+overrides[k])
		}
	}
	return out
}

// StartUpdate starts or retries a user-approved application update from the pending verified manifest.
func (a *App) StartUpdate() error {
	if a == nil || a.manager == nil {
		return fmt.Errorf("движок не инициализирован")
	}
	return a.manager.TriggerManualUpdate()
}

// DismissUpdate hides the available update banner for the current version during this session.
func (a *App) DismissUpdate() {
	if a == nil || a.manager == nil {
		return
	}
	a.manager.DismissUpdate()
}

// TriggerUpdate is a compatibility alias for StartUpdate.
func (a *App) TriggerUpdate() error {
	return a.StartUpdate()
}
