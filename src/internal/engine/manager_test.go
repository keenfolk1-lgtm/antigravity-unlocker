package engine

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"pixeltunnel-v4/internal/config"
	"pixeltunnel-v4/internal/core"
)

func TestDynamicAvailableRegionsFromManifestAndConnectedLabel(t *testing.T) {
	doc := &core.ManifestDocument{
		V5Transports: []core.V5TransportEntry{
			{ID: "ptls-nl-heise", Carrier: "phantom-tls", Endpoint: "198.51.100.10:443"},
		},
		Nodes: []core.NodeConfig{
			{Name: "Cloudflare-CDN-WS", Region: "at", Host: "ws.pixelstore.space", PWP5: true, Hydra16: "/api/v5/c/sync"},
			{Name: "SE-Locked-Legacy", Region: "se", Host: "se.example.com", PWP5: false},
		},
	}

	opts := buildAvailableRegions(doc, true)
	if len(opts) != 3 {
		t.Fatalf("expected auto + NL (fast) + AT (backup), excluding limited SE, got %+v", opts)
	}
	if opts[0].Code != "auto" || opts[1].Code != "NL" || opts[1].Status != "fast" || opts[2].Code != "AT" || opts[2].Status != "backup" {
		t.Fatalf("unexpected region priority/status: %+v", opts)
	}
	for _, o := range opts {
		if o.Code == "DE" {
			t.Fatalf("fake DE region must never appear: %+v", opts)
		}
	}
	if got := inferConnectedRegionLabel("Phantom-TLS:ptls-nl-heise", doc); got != "Нидерланды (NL)" {
		t.Fatalf("expected connected NL label, got %q", got)
	}
	if got := resolveDisplayStickyRegion("DE", opts); !strings.Contains(got, "Авто") {
		t.Fatalf("stale DE config must cleanly fall back to Авто, got %q", got)
	}
}

func TestSilentLegacyKeyReadOnlyAndRetirementOnExpiry(t *testing.T) {
	t.Setenv("PIXEL_TEST_LOCAL_SANDBOX", "1")

	legacyDir := t.TempDir()
	legacyKeyPath := filepath.Join(legacyDir, "saved_key.txt")
	wantUUID := "11111111-2222-3333-4444-555555555555"
	if err := os.WriteFile(legacyKeyPath, []byte(wantUUID+"\n"), 0o600); err != nil {
		t.Fatalf("write legacy key: %v", err)
	}

	gotUUID, gotDir := config.ReadLegacyV31KeyFromDirs([]string{legacyDir})
	if gotUUID != wantUUID || gotDir != legacyDir {
		t.Fatalf("expected legacy UUID %q from %q, got %q from %q", wantUUID, legacyDir, gotUUID, gotDir)
	}

	v4Dir := t.TempDir()
	cfgPath := filepath.Join(v4Dir, "config.json")
	rawCfg, _ := json.Marshal(map[string]any{
		"pac_port":           0,
		"http_proxy_port":    0,
		"socks_port":         0,
		"apply_system_proxy": false,
	})
	if err := os.WriteFile(cfgPath, rawCfg, 0o600); err != nil {
		t.Fatalf("write v4 cfg: %v", err)
	}

	store, err := config.NewStore(cfgPath)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	mgr := NewManager(store)
	if _, err := mgr.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer func() { _, _ = mgr.Stop() }()

	// Simulate an active legacy key session expiring mid-lifecycle
	mgr.mu.Lock()
	mgr.usingLegacyKey = true
	mgr.mu.Unlock()

	if !mgr.HandleLicenseError("PWP-5 KEY_EXPIRED (status=403)") {
		t.Fatalf("expected HandleLicenseError to silently retire expired legacy key")
	}
	if !store.Snapshot().LegacyKeyRetired {
		t.Fatalf("expected LegacyKeyRetired=true in v4 store")
	}
	st := mgr.Status()
	if st.LastError != "" {
		t.Fatalf("expected calm silent sunset with empty LastError, got %q", st.LastError)
	}

	// Verify old v3.1.0 saved_key.txt was NEVER mutated or deleted
	rawAfter, err := os.ReadFile(legacyKeyPath)
	if err != nil || string(rawAfter) != wantUUID+"\n" {
		t.Fatalf("legacy saved_key.txt must remain untouched, err=%v got=%q", err, string(rawAfter))
	}
}

func TestManagerStatusDTOHonestTUNAndLifecycleSerialization(t *testing.T) {
	t.Setenv("PIXEL_TEST_LOCAL_SANDBOX", "1")

	cfgPath := filepath.Join(t.TempDir(), "config.json")
	rawCfg, _ := json.Marshal(map[string]any{
		"pac_port":           0,
		"http_proxy_port":    0,
		"socks_port":         0,
		"apply_system_proxy": false,
	})
	if err := os.WriteFile(cfgPath, rawCfg, 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	store, err := config.NewStore(cfgPath)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	mgr := NewManager(store)
	defer func() { _, _ = mgr.Stop() }()

	initSt := mgr.Status()
	if initSt.TUNActive || initSt.TUNState != "stopped" || initSt.TUNAdapterName != "PixelTunnel v4" {
		t.Fatalf("unexpected initial TUN StatusDTO: %+v", initSt)
	}
	if initSt.IsElevated != core.IsProcessElevated() {
		t.Fatalf("expected IsElevated=%v, got %v", core.IsProcessElevated(), initSt.IsElevated)
	}

	// Concurrent Start() calls must serialize cleanly via lifecycleMu without creating duplicate servers.
	var wg sync.WaitGroup
	errs := make(chan error, 4)
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, sErr := mgr.Start(context.Background())
			errs <- sErr
		}()
	}
	wg.Wait()
	close(errs)
	for sErr := range errs {
		if sErr != nil {
			t.Fatalf("concurrent Start returned error: %v", sErr)
		}
	}

	mgr.RecordTUNError("admin_required", "Нужны права Администратора")
	errSt := mgr.Status()
	if errSt.TUNActive || errSt.TUNState != "admin_required" || errSt.TUNLastError != "Нужны права Администратора" {
		t.Fatalf("unexpected TUN error StatusDTO: %+v", errSt)
	}

	rawJSON, err := json.Marshal(errSt)
	if err != nil {
		t.Fatalf("marshal StatusDTO: %v", err)
	}
	js := string(rawJSON)
	for _, field := range []string{
		`"is_elevated"`,
		`"tun_active"`,
		`"tun_state"`,
		`"tun_adapter_name":"PixelTunnel v4"`,
		`"tun_tcp_flows"`,
		`"tun_udp_flows"`,
		`"tun_fakeip_entries"`,
		`"tun_last_error"`,
	} {
		if !strings.Contains(js, field) {
			t.Fatalf("expected StatusDTO JSON to contain %s, got %s", field, js)
		}
	}
}

func TestManagerStatusCachesDesyncLifecyclePulseAndOAuthConcurrency(t *testing.T) {
	t.Setenv("PIXEL_TEST_LOCAL_SANDBOX", "1")

	cfgPath := filepath.Join(t.TempDir(), "config.json")
	rawCfg, _ := json.Marshal(map[string]any{
		"pac_port":           0,
		"http_proxy_port":    0,
		"socks_port":         0,
		"apply_system_proxy": false,
	})
	if err := os.WriteFile(cfgPath, rawCfg, 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	store, err := config.NewStore(cfgPath)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	mgr := NewManager(store)
	defer func() { _, _ = mgr.Stop() }()

	// 1. DetectExternalPacketDesyncTool is cached for 20s and bypassed in sandbox.
	mgr.SetSandboxMode(false)
	var nowMu sync.Mutex
	curNow := time.Now()
	mgr.nowFn = func() time.Time {
		nowMu.Lock()
		defer nowMu.Unlock()
		return curNow
	}
	var scanCalls atomic.Int32
	mgr.detectDesyncFn = func() string {
		n := scanCalls.Add(1)
		if n == 1 {
			return "zapret"
		}
		return ""
	}
	if st := mgr.Status(); st.ExternalDesyncTool != "zapret" {
		t.Fatalf("expected initial desync zapret, got %q", st.ExternalDesyncTool)
	}
	for i := 0; i < 5; i++ {
		nowMu.Lock()
		curNow = curNow.Add(3 * time.Second)
		nowMu.Unlock()
		if st := mgr.Status(); st.ExternalDesyncTool != "zapret" {
			t.Fatalf("expected cached desync zapret within 20s, got %q", st.ExternalDesyncTool)
		}
	}
	if scanCalls.Load() != 1 {
		t.Fatalf("expected DetectExternalPacketDesyncTool cached (1 call within 15s), got %d", scanCalls.Load())
	}
	nowMu.Lock()
	curNow = curNow.Add(6 * time.Second) // >20s total elapsed
	nowMu.Unlock()
	if st := mgr.Status(); st.ExternalDesyncTool != "" || scanCalls.Load() != 2 {
		t.Fatalf("expected cache refresh after 20s (calls=2, tool=''), got calls=%d tool=%q", scanCalls.Load(), st.ExternalDesyncTool)
	}
	mgr.SetSandboxMode(true)

	// 2. Start binds bgCtx and Stop cancels it; maybeRefreshAIPulse respects canceled lifecycle context.
	if _, err := mgr.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	mgr.mu.Lock()
	bgCtx := mgr.bgCtx
	mgr.mu.Unlock()
	if bgCtx == nil || bgCtx.Err() != nil {
		t.Fatalf("expected active bgCtx after Start")
	}
	if _, err := mgr.Stop(); err != nil {
		t.Fatalf("Stop: %v", err)
	}
	if bgCtx.Err() == nil {
		t.Fatalf("expected Stop() to cancel Manager bgCtx")
	}
	mgr.maybeRefreshAIPulse(bgCtx, "NL")
	mgr.pulseMu.Lock()
	if mgr.pulseInFlight {
		mgr.pulseMu.Unlock()
		t.Fatalf("maybeRefreshAIPulse must not start goroutine on canceled lifecycle context")
	}
	mgr.pulseMu.Unlock()

	// 3. Concurrent AutoArmOAuthWindow + StopOAuthWindow must remain race-free and respect manual stop cooldown.
	if _, err := mgr.Start(context.Background()); err != nil {
		t.Fatalf("Restart: %v", err)
	}
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			mgr.AutoArmOAuthWindow("accounts.google.com", "Antigravity.exe")
			mgr.AutoArmOAuthWindow("challenges.cloudflare.com", "chrome.exe")
			if idx%3 == 0 {
				mgr.StopOAuthWindow()
			}
		}(i)
	}
	wg.Wait()
	stFinal := mgr.StopOAuthWindow()
	if stFinal.OAuthActive {
		t.Fatalf("expected OAuth inactive after StopOAuthWindow, got %+v", stFinal)
	}
	mgr.AutoArmOAuthWindow("challenges.cloudflare.com", "Antigravity.exe")
	if stCooldown := mgr.Status(); stCooldown.OAuthActive {
		t.Fatalf("expected AutoArmOAuthWindow to respect 60s manual stop cooldown")
	}
}

func TestManagerStopAGProxyEnvRaceAndLiveTrialOverridePreservation(t *testing.T) {
	t.Setenv("PIXEL_TEST_LOCAL_SANDBOX", "1")

	cfgPath := filepath.Join(t.TempDir(), "config.json")
	rawCfg, _ := json.Marshal(map[string]any{
		"pac_port":           0,
		"http_proxy_port":    0,
		"socks_port":         0,
		"apply_system_proxy": true,
		"profile":            "auto",
		"sticky_region":      "NL",
	})
	if err := os.WriteFile(cfgPath, rawCfg, 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	store, err := config.NewStore(cfgPath)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	mgr := NewManager(store)
	defer func() { _, _ = mgr.Stop() }()

	var envMu sync.Mutex
	curAGEnv := ""
	mgr.configureSysProxyFn = func(string, int, bool) error { return nil }
	mgr.rollbackSysProxyFn = func(bool) error { return nil }
	mgr.setAGProxyEnvFn = func(v string) error {
		envMu.Lock()
		curAGEnv = v
		envMu.Unlock()
		return nil
	}

	// Keep sandbox=true during Start/SwitchTransportProfile/SwitchRegion so zero real network dials occur.
	if _, err := mgr.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}

	// Uncommitted trial profile + region must survive ApplyLiveSettings().
	_ = mgr.SwitchTransportProfile(context.Background(), "stealth")
	_ = mgr.SwitchRegion(context.Background(), "AT", true)
	mgr.ApplyLiveSettings()
	mgr.mu.Lock()
	liveProf := mgr.liveProfile
	liveReg := mgr.liveRegion
	mgr.systemProxyApplied = true
	mgr.mu.Unlock()
	if liveProf != "stealth" || liveReg != "AT" {
		t.Fatalf("expected live overrides (stealth, AT) preserved, got (%q, %q)", liveProf, liveReg)
	}
	if got := mgr.EffectiveProfile(); got != "stealth" {
		t.Fatalf("expected EffectiveProfile()=stealth while live trial active, got %q", got)
	}
	if st := mgr.Status(); st.Profile != "stealth" {
		t.Fatalf("expected StatusDTO.Profile=stealth while live trial active, got %q", st.Profile)
	}

	// ReconnectForProfile (committed profile switch) must leave liveProfile cleared so store config stays authoritative.
	if err := mgr.ReconnectForProfile(context.Background(), "auto"); err != nil {
		t.Fatalf("ReconnectForProfile(auto): %v", err)
	}
	mgr.mu.Lock()
	liveProfAfterReconnect := mgr.liveProfile
	mgr.mu.Unlock()
	if liveProfAfterReconnect != "" {
		t.Fatalf("expected ReconnectForProfile to clear liveProfile override, got %q", liveProfAfterReconnect)
	}
	if got := mgr.EffectiveProfile(); got != "auto" {
		t.Fatalf("expected EffectiveProfile()=auto after ReconnectForProfile, got %q", got)
	}

	// Enable mocked WinINet/AG_LS_PROXY sync and race ForceReapplySystemProxy/ApplyLiveSettings against Stop().
	mgr.SetSandboxMode(false)
	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = mgr.ForceReapplySystemProxy()
			mgr.ApplyLiveSettings()
		}()
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		_, _ = mgr.Stop()
	}()
	wg.Wait()

	// Stale generation configureSystemProxyGuarded call after Stop() must be a no-op and never clobber AG_LS_PROXY.
	gen := mgr.lifecycleGen.Load()
	if applied, _ := mgr.configureSystemProxyGuarded(gen, "http://127.0.0.1:17900/proxy.pac", 17900); applied {
		t.Fatalf("expected configureSystemProxyGuarded to refuse stopped manager")
	}
	envMu.Lock()
	gotEnv := curAGEnv
	envMu.Unlock()
	if gotEnv != "" {
		t.Fatalf("expected AG_LS_PROXY rolled back to empty after Stop(), got %q", gotEnv)
	}
}
