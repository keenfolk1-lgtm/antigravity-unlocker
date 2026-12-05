package main

import (
	"context"

	"pixeltunnel-v4/internal/config"
	"pixeltunnel-v4/internal/diag"
	"pixeltunnel-v4/internal/engine"
)

// App exposes PixelTunnel v4 operations to the Wails WebView2 frontend.
type App struct {
	ctx     context.Context
	store   *config.Store
	manager *engine.Manager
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
	if _, err := a.store.SetMode(mode, fullTUN); err != nil {
		return a.manager.Status(), err
	}
	if err := a.manager.ApplyMode(mode, fullTUN); err != nil {
		return a.manager.Status(), err
	}
	return a.manager.Status(), nil
}

// SetProfile updates the PWP-5 transport profile ("auto", "stealth", "ip-bypass").
func (a *App) SetProfile(profile string) (engine.StatusDTO, error) {
	if _, err := a.store.SetProfile(profile); err != nil {
		return a.manager.Status(), err
	}
	a.manager.ApplyLiveSettings()
	return a.manager.Status(), nil
}

// SetStickyRegion pins exit country ("auto", "SE", "NL", "DE") for AI & OAuth continuity.
func (a *App) SetStickyRegion(region string) (engine.StatusDTO, error) {
	if _, err := a.store.SetStickyRegion(region); err != nil {
		return a.manager.Status(), err
	}
	a.manager.ApplyLiveSettings()
	return a.manager.Status(), nil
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
	if err == nil {
		a.manager.ApplyLiveSettings()
	}
	return pub, err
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

// RunDiagnostics runs non-destructive 5-node Diagnostics 3.0 probes and causal evaluation.
func (a *App) RunDiagnostics() (diag.CausalReport, error) {
	st := a.manager.Status()
	httpPort, socksPort := a.manager.ActualPorts()
	pacPort := httpPort
	if st.State == "disconnected" {
		pacPort = 0
		httpPort = 0
	}
	rep := diag.RunProbes(a.workCtx(), diag.ProbeInputs{
		PACPort:         pacPort,
		HTTPProxyPort:   httpPort,
		SOCKSPort:       socksPort,
		EngineState:     st.State,
		ActiveTransport: st.ActiveTransport,
	})
	return rep, nil
}

// TestSite checks Smart PAC routing and direct TLS reachability for a domain.
func (a *App) TestSite(target string) (diag.SiteTestResult, error) {
	cfg := a.store.Snapshot()
	return diag.TestSite(a.workCtx(), target, cfg.CustomDomains, a.manager.BypassHosts())
}

// DiscoverSiteDeps inspects a site and resolves companion API/Auth/CDN hosts for 1-click addition.
func (a *App) DiscoverSiteDeps(target string) (diag.SiteDepsResult, error) {
	cfg := a.store.Snapshot()
	st := a.manager.Status()
	proxyPort := 0
	if st.State != "disconnected" {
		proxyPort, _ = a.manager.ActualPorts()
	}
	return diag.DiscoverSiteDeps(a.workCtx(), target, cfg.CustomDomains, a.manager.BypassHosts(), proxyPort)
}

// GetLegacyMigrationPreview performs a read-only scan for v3.1.0 profile files.
func (a *App) GetLegacyMigrationPreview() config.LegacyMigrationPreview {
	return config.InspectLegacyV31Profile()
}

// GetPACPreview returns the current Zero-DNS Smart PAC script.
func (a *App) GetPACPreview() string {
	return a.manager.BuildPACPreview()
}
