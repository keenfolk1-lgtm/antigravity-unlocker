package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"pixeltunnel-v4/internal/config"
	"pixeltunnel-v4/internal/core"
	"pixeltunnel-v4/internal/diag"
	"pixeltunnel-v4/internal/pac"
)

func TestSmartPACRoutingAIOnlyZeroDNSAndCleanOAuth(t *testing.T) {
	js := pac.GenerateSmartPACJSWithOAuth(17900, 17898, []string{"perplexity.ai"}, pac.DefaultOAuthTurnstileHosts, []string{"198.51.100.10"})
	if strings.Contains(js, "dnsResolve") {
		t.Fatalf("PAC script must not call dnsResolve()")
	}
	if !strings.Contains(js, "PROXY 127.0.0.1:17900; SOCKS5 127.0.0.1:17898") {
		t.Fatalf("unexpected proxy chain in PAC script")
	}
	if !strings.Contains(js, "challenges.cloudflare.com") {
		t.Fatalf("expected OAuth/Turnstile hosts in PAC script")
	}

	cases := []struct {
		host string
		want string
	}{
		{"cloudcode-pa.googleapis.com", "PROXY"},
		{"policies.google.com", "PROXY"},
		{"aistudio.google.com", "PROXY"},
		{"accounts.youtube.com", "PROXY"},
		{"challenges.cloudflare.com", "PROXY"},
		{"claude.ai", "PROXY"},
		{"cursor.sh", "PROXY"},
		{"perplexity.ai", "PROXY"},
		{"sub.perplexity.ai", "PROXY"},
		{"youtube.com", "DIRECT"},
		{"googlevideo.com", "DIRECT"},
		{"discord.com", "DIRECT"},
		{"discord.gg", "DIRECT"},
		{"sberbank.ru", "DIRECT"},
		{"gosuslugi.ru", "DIRECT"},
		{"ya.ru", "DIRECT"},
		{"fc-cdn.example.org", "DIRECT"},
		{"198.51.100.10", "DIRECT"},
		{"192.168.1.1", "DIRECT"},
		{"localhost", "DIRECT"},
	}

	for _, tc := range cases {
		got := pac.MatchHostRouteWithOAuth(tc.host, []string{"perplexity.ai"}, pac.DefaultOAuthTurnstileHosts, []string{"198.51.100.10"})
		if got != tc.want {
			t.Errorf("MatchHostRouteWithOAuth(%q) = %q, want %q", tc.host, got, tc.want)
		}
	}
}

func TestStoreFreeAIStickyRegionTUNAndBatchDomains(t *testing.T) {
	cfgPath := filepath.Join(t.TempDir(), "config.json")
	store, err := config.NewStore(cfgPath)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}

	// Regression: Domains() JSON must serialize empty custom_domains as [] instead of null
	domBytes, err := json.Marshal(store.Domains())
	if err != nil {
		t.Fatalf("marshal Domains(): %v", err)
	}
	if strings.Contains(string(domBytes), `"custom_domains":null`) {
		t.Fatalf("expected non-null empty array for custom_domains, got %s", string(domBytes))
	}

	// Country pinning & TUN are free for all users in v4
	if _, err := store.SetMode("tun", true); err != nil {
		t.Fatalf("SetMode(tun, true): %v", err)
	}
	if _, err := store.SetStickyRegion("NL"); err != nil {
		t.Fatalf("SetStickyRegion(NL): %v", err)
	}

	// Batch add domains from DiscoverDeps
	batchRes, err := store.AddCustomDomainsBatch([]string{"perplexity.ai", "api.perplexity.ai", "perplexity.ai"})
	if err != nil || len(batchRes.CustomDomains) != 2 {
		t.Fatalf("AddCustomDomainsBatch unexpected: len=%d err=%v", len(batchRes.CustomDomains), err)
	}

	// Reload from disk and verify persistence
	reloaded, err := config.NewStore(cfgPath)
	if err != nil {
		t.Fatalf("reload store: %v", err)
	}
	pub := reloaded.Public()
	if pub.Mode != "tun" || !pub.FullTUN || pub.StickyRegion != "NL" {
		t.Fatalf("expected persisted free TUN + sticky NL, got %+v", pub)
	}
}

func TestDiagnostics3CausalityAndDiscoverDeps(t *testing.T) {
	t.Setenv("PIXEL_TEST_LOCAL_SANDBOX", "1")

	repNoNet := diag.EvaluateCausality(diag.SignalSnapshot{InternetReachable: false})
	if repNoNet.RootCauseID != "CAUSE_NO_INTERNET" || repNoNet.Severity != "critical" {
		t.Fatalf("unexpected no-internet cause: %+v", repNoNet)
	}

	repTiers := diag.EvaluateCausality(diag.SignalSnapshot{
		InternetReachable: true,
		PACReachable:      true,
		PACPort:           17900,
		EngineState:       "connected",
		IneligibleTiers:   2,
	})
	if repTiers.RootCauseID != "CAUSE_INELIGIBLE_TIERS" {
		t.Fatalf("expected CAUSE_INELIGIBLE_TIERS, got %+v", repTiers)
	}

	repMismatch := diag.EvaluateCausality(diag.SignalSnapshot{
		InternetReachable:   true,
		PACReachable:        true,
		PACPort:             17900,
		EngineState:         "connected",
		ApplySystemProxy:    true,
		SystemAutoConfigURL: "http://127.0.0.1:17890/proxy.pac?r=2",
		PACMismatch:         true,
	})
	if repMismatch.RootCauseID != "CAUSE_PAC_MISMATCH" || repMismatch.Severity != "critical" {
		t.Fatalf("expected CAUSE_PAC_MISMATCH, got %+v", repMismatch)
	}

	repZapret := diag.EvaluateCausality(diag.SignalSnapshot{
		InternetReachable:  true,
		PACReachable:       true,
		PACPort:            17900,
		EngineState:        "connected",
		Mode:               "tun",
		ExternalDesyncTool: "zapret (winws)",
		TUNZapretConflict:  true,
	})
	if repZapret.RootCauseID != "CAUSE_TUN_ZAPRET_CONFLICT" || repZapret.Severity != "warn" {
		t.Fatalf("expected CAUSE_TUN_ZAPRET_CONFLICT, got %+v", repZapret)
	}

	repAGEnv := diag.EvaluateCausality(diag.SignalSnapshot{
		InternetReachable: true,
		PACReachable:      true,
		PACPort:           17900,
		EngineState:       "connected",
		ApplySystemProxy:  true,
		AGEnvMissing:      true,
	})
	if repAGEnv.RootCauseID != "CAUSE_AG_ENV_MISSING" || repAGEnv.Severity != "warn" {
		t.Fatalf("expected CAUSE_AG_ENV_MISSING, got %+v", repAGEnv)
	}

	deps, err := diag.DiscoverSiteDeps(t.Context(), "https://perplexity.ai/search", []string{}, nil)
	if err != nil {
		t.Fatalf("DiscoverSiteDeps failed: %v", err)
	}
	if deps.Domain != "perplexity.ai" || len(deps.CompanionDomains) < 2 || len(deps.AllToAdd) < 3 {
		t.Fatalf("unexpected DiscoverSiteDeps output: %+v", deps)
	}
}

func TestEngineManagerLiveCoreLifecycleAndCleanOAuth(t *testing.T) {
	t.Setenv("PIXEL_TEST_LOCAL_SANDBOX", "1")

	ln1, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ephemeral listen 1: %v", err)
	}
	httpPort := ln1.Addr().(*net.TCPAddr).Port
	_ = ln1.Close()

	ln2, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ephemeral listen 2: %v", err)
	}
	socksPort := ln2.Addr().(*net.TCPAddr).Port
	_ = ln2.Close()

	cfgPath := filepath.Join(t.TempDir(), "config.json")
	rawCfg, _ := json.Marshal(map[string]any{
		"mode":               "pac",
		"pac_port":           httpPort,
		"http_proxy_port":    httpPort,
		"socks_port":         socksPort,
		"apply_system_proxy": false,
		"theme":              "dark",
	})
	if err := os.WriteFile(cfgPath, rawCfg, 0o600); err != nil {
		t.Fatalf("write temp config: %v", err)
	}

	app, err := NewApp(cfgPath)
	if err != nil {
		t.Fatalf("NewApp: %v", err)
	}
	defer func() { _, _ = app.Disconnect() }()

	if code := runSelfTest(app); code != 0 {
		t.Fatalf("runSelfTest returned exit code %d", code)
	}

	st, err := app.Connect()
	if err != nil {
		t.Fatalf("Connect live core: %v", err)
	}
	if st.State == "disconnected" || !strings.Contains(st.PACURL, fmt.Sprintf(":%d/proxy.pac", httpPort)) {
		t.Fatalf("unexpected connected status: %+v", st)
	}

	stOAuth := app.LaunchCleanOAuthBrowser()
	if !stOAuth.OAuthActive || stOAuth.OAuthRemainingSec <= 0 {
		t.Fatalf("expected active OAuth window: %+v", stOAuth)
	}

	resp, err := http.Get(st.PACURL)
	if err != nil {
		t.Fatalf("GET %s: %v", st.PACURL, err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "FindProxyForURL") || !strings.Contains(string(body), "accounts.google.com") {
		t.Fatalf("unexpected PAC HTTP response: %d", resp.StatusCode)
	}

	diagRep, dErr := app.RunDiagnostics()
	if dErr != nil || diagRep.RootCauseID != "OK_HEALTHY" {
		t.Fatalf("expected healthy diagnostics with PAC up, got err=%v rep=%+v", dErr, diagRep)
	}

	stStop, err := app.Disconnect()
	if err != nil {
		t.Fatalf("Disconnect: %v", err)
	}
	if stStop.State != "disconnected" || stStop.OAuthActive {
		t.Fatalf("expected disconnected and OAuth stopped, got %+v", stStop)
	}
}

func TestAppHonestStatusDTOSetModeUACAndTUNL3Diagnostics(t *testing.T) {
	t.Setenv("PIXEL_TEST_LOCAL_SANDBOX", "1")

	cfgPath := filepath.Join(t.TempDir(), "config.json")
	app, err := NewApp(cfgPath)
	if err != nil {
		t.Fatalf("NewApp: %v", err)
	}
	defer func() { _, _ = app.Disconnect() }()

	st := app.GetStatus()
	if st.TUNActive {
		t.Fatalf("expected TUNActive=false when stopped, got %+v", st)
	}
	if st.IsElevated != core.IsProcessElevated() {
		t.Fatalf("expected IsElevated=%v, got %v", core.IsProcessElevated(), st.IsElevated)
	}
	if st.TUNAdapterName != "PixelTunnel v4" {
		t.Fatalf("expected TUNAdapterName=%q, got %q", "PixelTunnel v4", st.TUNAdapterName)
	}

	// Verify non-elevated SetMode("tun", true) refuses to persist "tun" into store.
	if !core.IsProcessElevated() {
		app.manager.SetSandboxMode(false)
		stErr, mErr := app.SetMode("tun", true)
		app.manager.SetSandboxMode(true)
		if mErr == nil {
			t.Fatalf("expected SetMode(tun) error when non-elevated")
		}
		if app.GetConfig().Mode != "pac" {
			t.Fatalf("expected config mode to remain pac on non-elevated SetMode(tun), got %q", app.GetConfig().Mode)
		}
		if stErr.TUNActive || stErr.TUNState != "admin_required" || stErr.TUNLastError == "" {
			t.Fatalf("expected honest admin_required status, got %+v", stErr)
		}
	}

	t.Run("diagnostics L3 TUN healthy in sandbox", func(t *testing.T) {
		rep := diag.RunProbes(t.Context(), diag.ProbeInputs{
			PACPort:        0,
			EngineState:    "connected",
			Mode:           "tun",
			TUNActive:      true,
			TUNAdapterName: "PixelTunnel v4",
			IsElevated:     true,
		})
		if len(rep.Nodes) < 3 || rep.Nodes[2].ID != "tun" || rep.Nodes[2].State != "ok" {
			t.Fatalf("expected healthy TUN / L3 node at index 2, got %+v", rep.Nodes)
		}
		if !strings.Contains(rep.Nodes[2].Summary, "PixelTunnel v4") || !strings.Contains(rep.Nodes[2].Summary, "IP sandbox") {
			t.Fatalf("expected TUN node summary to show adapter and direct IP, got %q", rep.Nodes[2].Summary)
		}
		if !strings.Contains(rep.PlainReport, "TUN: active=true | adapter=PixelTunnel v4") {
			t.Fatalf("expected TUN details in PlainReport, got:\n%s", rep.PlainReport)
		}
	})

	t.Run("diagnostics L3 TUN inactive without elevation flags CAUSE_TUN_ADMIN_REQUIRED", func(t *testing.T) {
		rep := diag.RunProbes(t.Context(), diag.ProbeInputs{
			PACPort:        0,
			EngineState:    "connected",
			Mode:           "tun",
			TUNActive:      false,
			TUNAdapterName: "PixelTunnel v4",
			IsElevated:     false,
		})
		if len(rep.Nodes) < 3 || rep.Nodes[2].ID != "tun" || rep.Nodes[2].State != "fail" {
			t.Fatalf("expected failed TUN / L3 node from RunProbes, got %+v", rep.Nodes)
		}
		cRep := diag.EvaluateCausality(diag.SignalSnapshot{
			InternetReachable: true,
			PACReachable:      true,
			PACPort:           17900,
			EngineState:       "connected",
			Mode:              "tun",
			TUNActive:         false,
			TUNAdapterName:    "PixelTunnel v4",
			IsElevated:        false,
		})
		if cRep.RootCauseID != "CAUSE_TUN_ADMIN_REQUIRED" || cRep.Severity != "critical" {
			t.Fatalf("expected CAUSE_TUN_ADMIN_REQUIRED, got %+v", cRep)
		}
		if len(cRep.Nodes) < 3 || cRep.Nodes[2].ID != "tun" || cRep.Nodes[2].State != "fail" {
			t.Fatalf("expected failed TUN / L3 node, got %+v", cRep.Nodes)
		}
	})
}

func TestAppSiteSymptomAutoPicksNonRuBlockedDomainFromRadar(t *testing.T) {
	t.Setenv("PIXEL_TEST_LOCAL_SANDBOX", "1")

	cfgPath := filepath.Join(t.TempDir(), "config.json")
	rawCfg, _ := json.Marshal(map[string]any{
		"mode":               "pac",
		"pac_port":           0,
		"http_proxy_port":    0,
		"socks_port":         0,
		"apply_system_proxy": false,
	})
	if err := os.WriteFile(cfgPath, rawCfg, 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	app, err := NewApp(cfgPath)
	if err != nil {
		t.Fatalf("NewApp: %v", err)
	}
	defer func() { _, _ = app.Disconnect() }()

	if _, err := app.Connect(); err != nil {
		t.Fatalf("Connect: %v", err)
	}

	// Empty radar falls back to cursor.com.
	repFallback, err := app.RunDiagnosticsForSymptom("site", "")
	if err != nil || len(repFallback.Services) == 0 || repFallback.Services[0].Host != "cursor.com" {
		t.Fatalf("expected fallback cursor.com, got err=%v services=%+v", err, repFallback.Services)
	}

	// Push older blocked non-.ru domain, newer non-.ru domain, then newest .ru / IP blocked entries;
	// auto-pick must skip IP/.ru and pick the most recent non-.ru suspected-blocked domain (perplexity.ai).
	app.manager.RecordRadarEvent(core.RouteRadarEntry{Domain: "older.example.org", Action: "DIRECT", SuspectedBlocked: true})
	app.manager.RecordRadarEvent(core.RouteRadarEntry{Domain: "perplexity.ai", Action: "DIRECT", SuspectedBlocked: true})
	app.manager.RecordRadarEvent(core.RouteRadarEntry{Domain: "gosuslugi.ru", Action: "DIRECT", SuspectedBlocked: true})
	app.manager.RecordRadarEvent(core.RouteRadarEntry{Domain: "203.0.113.9", Action: "DIRECT", SuspectedBlocked: true})

	repAuto, err := app.RunDiagnosticsForSymptom("site", "")
	if err != nil || len(repAuto.Services) == 0 || repAuto.Services[0].Host != "perplexity.ai" {
		t.Fatalf("expected auto-picked perplexity.ai from RadarStats, got err=%v services=%+v", err, repAuto.Services)
	}

	// Verify explicit customHost takes precedence over RadarStats.
	repExplicit, err := app.RunDiagnosticsForSymptom("site", "https://claude.ai/chat")
	if err != nil || len(repExplicit.Services) == 0 || repExplicit.Services[0].Host != "claude.ai" {
		t.Fatalf("expected explicit claude.ai, got err=%v services=%+v", err, repExplicit.Services)
	}
}

func TestStoreOneTimeV422ProfileMigrationAndPostMigrationPersistence(t *testing.T) {
	cases := []struct {
		name            string
		initialJSON     string
		wantAfterLoad   string
		wantFlagOnDisk  bool
		skipExplicitSet bool
	}{
		{
			name:           "v421 ip-bypass auto-migrates once to auto",
			initialJSON:    `{"mode":"pac","profile":"ip-bypass","sticky_region":"NL"}`,
			wantAfterLoad:  "auto",
			wantFlagOnDisk: true,
		},
		{
			name:           "v421 stealth auto-migrates once to auto",
			initialJSON:    `{"mode":"pac","profile":"stealth","sticky_region":"auto"}`,
			wantAfterLoad:  "auto",
			wantFlagOnDisk: true,
		},
		{
			name:            "already migrated ip-bypass stays ip-bypass on reload",
			initialJSON:     `{"mode":"pac","profile":"ip-bypass","profile_auto_migrated_v422":true}`,
			wantAfterLoad:   "ip-bypass",
			wantFlagOnDisk:  true,
			skipExplicitSet: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfgPath := filepath.Join(t.TempDir(), "config.json")
			if err := os.WriteFile(cfgPath, []byte(tc.initialJSON), 0o600); err != nil {
				t.Fatalf("write legacy config: %v", err)
			}

			store, err := config.NewStore(cfgPath)
			if err != nil {
				t.Fatalf("NewStore: %v", err)
			}
			snap := store.Snapshot()
			if snap.Profile != tc.wantAfterLoad {
				t.Fatalf("after Load() profile = %q, want %q", snap.Profile, tc.wantAfterLoad)
			}
			if !snap.ProfileAutoMigratedV422 {
				t.Fatalf("expected ProfileAutoMigratedV422=true after Load()")
			}

			// Verify persisted JSON on disk has migrated flag & profile.
			rawDisk, err := os.ReadFile(cfgPath)
			if err != nil {
				t.Fatalf("read config after load: %v", err)
			}
			var persisted config.AppConfig
			if err := json.Unmarshal(rawDisk, &persisted); err != nil {
				t.Fatalf("unmarshal persisted config: %v", err)
			}
			if persisted.Profile != tc.wantAfterLoad || persisted.ProfileAutoMigratedV422 != tc.wantFlagOnDisk {
				t.Fatalf("persisted config = {Profile:%q, Migrated:%v}, want {%q, %v}",
					persisted.Profile, persisted.ProfileAutoMigratedV422, tc.wantAfterLoad, tc.wantFlagOnDisk)
			}

			if tc.skipExplicitSet {
				return
			}

			// Subsequent explicit user choice of "ip-bypass" in Settings must persist across restarts.
			explicit := "ip-bypass"
			if _, err := store.UpdateSettings(config.SettingsPatch{Profile: &explicit}); err != nil {
				t.Fatalf("UpdateSettings(ip-bypass): %v", err)
			}
			reloaded, err := config.NewStore(cfgPath)
			if err != nil {
				t.Fatalf("reload NewStore: %v", err)
			}
			if got := reloaded.Snapshot().Profile; got != "ip-bypass" {
				t.Fatalf("post-migration explicit ip-bypass was overwritten on reload: got %q", got)
			}
			if !reloaded.Snapshot().ProfileAutoMigratedV422 {
				t.Fatalf("expected ProfileAutoMigratedV422=true to persist after UpdateSettings")
			}
		})
	}
}

func TestAppUpdateSettingsAutoPurgesNegCacheAndPropagatesError(t *testing.T) {
	t.Setenv("PIXEL_TEST_LOCAL_SANDBOX", "1")

	cfgPath := filepath.Join(t.TempDir(), "config.json")
	app, err := NewApp(cfgPath)
	if err != nil {
		t.Fatalf("NewApp: %v", err)
	}
	defer func() { _, _ = app.Disconnect() }()

	// Move to ip-bypass first.
	ipBypass := "ip-bypass"
	if _, err := app.UpdateSettings(config.SettingsPatch{Profile: &ipBypass}); err != nil {
		t.Fatalf("initial ip-bypass UpdateSettings: %v", err)
	}

	var callOrder []string
	app.clearNegCachesHook = func() {
		callOrder = append(callOrder, "clear_neg_cache")
	}
	reconnectErr := errors.New("dial phantom failed")
	app.reconnectProfileHook = func(_ context.Context, profile string) error {
		callOrder = append(callOrder, "reconnect:"+profile)
		return reconnectErr
	}

	autoProf := "auto"
	pub, uErr := app.UpdateSettings(config.SettingsPatch{Profile: &autoProf})
	if !errors.Is(uErr, reconnectErr) {
		t.Fatalf("expected ReconnectForProfile error to be returned (not swallowed), got err=%v", uErr)
	}
	if pub.Profile != "auto" || app.GetConfig().Profile != "auto" {
		t.Fatalf("expected config saved as auto even on reconnect error, got pub=%q store=%q", pub.Profile, app.GetConfig().Profile)
	}
	if len(callOrder) != 2 || callOrder[0] != "clear_neg_cache" || callOrder[1] != "reconnect:auto" {
		t.Fatalf("expected clear_neg_cache BEFORE reconnect:auto, got %v", callOrder)
	}

	// ExecuteAdviceAction("set_auto_profile") must follow the same error-propagating path.
	if _, actErr := app.ExecuteAdviceAction("set_auto_profile"); !errors.Is(actErr, reconnectErr) {
		t.Fatalf("expected ExecuteAdviceAction(set_auto_profile) to surface reconnect error, got %v", actErr)
	}

	// Switching to stealth must NOT purge negative caches.
	callOrder = nil
	app.reconnectProfileHook = func(_ context.Context, profile string) error {
		callOrder = append(callOrder, "reconnect:"+profile)
		return nil
	}
	stealth := "stealth"
	if _, err := app.UpdateSettings(config.SettingsPatch{Profile: &stealth}); err != nil {
		t.Fatalf("UpdateSettings(stealth): %v", err)
	}
	if len(callOrder) != 1 || callOrder[0] != "reconnect:stealth" {
		t.Fatalf("expected stealth switch without negative cache purge, got %v", callOrder)
	}
}

func TestAppRunDiagnosticsForSymptomPropagatesProfileAndDiagMatrixAndVersion(t *testing.T) {
	t.Setenv("PIXEL_TEST_LOCAL_SANDBOX", "1")

	cfgPath := filepath.Join(t.TempDir(), "config.json")
	rawCfg, _ := json.Marshal(map[string]any{
		"mode":                       "pac",
		"pac_port":                   0,
		"http_proxy_port":            0,
		"socks_port":                 0,
		"apply_system_proxy":         false,
		"profile":                    "ip-bypass",
		"profile_auto_migrated_v422": true,
	})
	if err := os.WriteFile(cfgPath, rawCfg, 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	app, err := NewApp(cfgPath)
	if err != nil {
		t.Fatalf("NewApp: %v", err)
	}
	defer func() { _, _ = app.Disconnect() }()

	if _, err := app.Connect(); err != nil {
		t.Fatalf("Connect: %v", err)
	}

	// 1. CF_ONLY_16KB while on ip-bypass must propagate into CausalReport and emit priority set_auto_profile card.
	app.diagMatrixHook = func(context.Context) core.DiagMatrixReport {
		return core.DiagMatrixReport{Classification: "CF_ONLY_16KB"}
	}
	repCF, err := app.RunDiagnosticsForSymptom("full", "")
	if err != nil {
		t.Fatalf("RunDiagnosticsForSymptom(CF_ONLY_16KB): %v", err)
	}
	if repCF.DiagMatrixClass != "CF_ONLY_16KB" {
		t.Fatalf("expected DiagMatrixClass=CF_ONLY_16KB, got %q", repCF.DiagMatrixClass)
	}
	if repCF.SystemInfo["profile"] != "ip-bypass" {
		t.Fatalf("expected SystemInfo[profile]=ip-bypass, got %q", repCF.SystemInfo["profile"])
	}
	if repCF.RootCauseID != "CAUSE_TSPU_16KB" || repCF.Severity != "warn" {
		t.Fatalf("expected CAUSE_TSPU_16KB warn on ip-bypass+CF_ONLY_16KB, got %s (%s)", repCF.RootCauseID, repCF.Severity)
	}
	if len(repCF.Actions) == 0 || repCF.Actions[0].Action != "set_auto_profile" {
		t.Fatalf("expected set_auto_profile at index 0, got %+v", repCF.Actions)
	}

	// 2. FOREIGN_ASN_16KB while on ip-bypass must NOT advise switching back to auto.
	app.diagMatrixHook = func(context.Context) core.DiagMatrixReport {
		return core.DiagMatrixReport{Classification: "FOREIGN_ASN_16KB"}
	}
	repASN, err := app.RunDiagnosticsForSymptom("full", "")
	if err != nil {
		t.Fatalf("RunDiagnosticsForSymptom(FOREIGN_ASN_16KB): %v", err)
	}
	if repASN.DiagMatrixClass != "FOREIGN_ASN_16KB" {
		t.Fatalf("expected DiagMatrixClass=FOREIGN_ASN_16KB, got %q", repASN.DiagMatrixClass)
	}
	for _, act := range repASN.Actions {
		if act.Action == "set_auto_profile" {
			t.Fatalf("must NOT advise set_auto_profile under FOREIGN_ASN_16KB, got %+v", repASN.Actions)
		}
	}

	// 3. Support passport reports bumped AppVersion (core.AppVersion).
	passport := app.BuildSupportPassport(repCF, nil)
	if !strings.Contains(passport, core.AppVersion) {
		t.Fatalf("expected Support Passport to contain %s, got:\n%s", core.AppVersion, passport)
	}
	if st := app.GetStatus(); st.AppVersion != core.AppVersion {
		t.Fatalf("expected Status().AppVersion=%q, got %q", core.AppVersion, st.AppVersion)
	}
}

func TestAppAutoFixEndToEndEscapesIPBypassOnCFOnly16KB(t *testing.T) {
	t.Setenv("PIXEL_TEST_LOCAL_SANDBOX", "1")

	cfgPath := filepath.Join(t.TempDir(), "config.json")
	rawCfg, _ := json.Marshal(map[string]any{
		"mode":                       "pac",
		"pac_port":                   0,
		"http_proxy_port":            0,
		"socks_port":                 0,
		"apply_system_proxy":         false,
		"profile":                    "ip-bypass",
		"profile_auto_migrated_v422": true,
	})
	if err := os.WriteFile(cfgPath, rawCfg, 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	app, err := NewApp(cfgPath)
	if err != nil {
		t.Fatalf("NewApp: %v", err)
	}
	defer func() { _, _ = app.Disconnect() }()

	if _, err := app.Connect(); err != nil {
		t.Fatalf("Connect: %v", err)
	}
	app.diagMatrixHook = func(context.Context) core.DiagMatrixReport {
		return core.DiagMatrixReport{Classification: "CF_ONLY_16KB"}
	}

	out, err := app.AutoFixForSymptom("full", "", nil)
	if err != nil {
		t.Fatalf("AutoFixForSymptom: %v", err)
	}
	if !out.Fixed || out.RolledBack {
		t.Fatalf("expected end-to-end AutoFix to rescue stuck ip-bypass on CF_ONLY_16KB, got fixed=%v rolledBack=%v final=%+v steps=%+v",
			out.Fixed, out.RolledBack, out.FinalReport, out.Steps)
	}
	if got := app.GetConfig().Profile; got != "auto" {
		t.Fatalf("expected persisted config profile=auto after AutoFix rescue, got %q", got)
	}
	if got := app.manager.EffectiveProfile(); got != "auto" {
		t.Fatalf("expected manager.EffectiveProfile()=auto after AutoFix rescue, got %q", got)
	}
	if out.FinalReport.RootCauseID != "OK_HEALTHY" {
		t.Fatalf("expected FinalReport.RootCauseID=OK_HEALTHY, got %q", out.FinalReport.RootCauseID)
	}
}

func TestAppRelaunchAntigravityAndRestartIDEAction(t *testing.T) {
	t.Setenv("PIXEL_TEST_LOCAL_SANDBOX", "1")

	cfgPath := filepath.Join(t.TempDir(), "config.json")
	rawCfg, _ := json.Marshal(map[string]any{
		"mode":               "pac",
		"pac_port":           0,
		"http_proxy_port":    0,
		"socks_port":         0,
		"apply_system_proxy": false,
	})
	if err := os.WriteFile(cfgPath, rawCfg, 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	app, err := NewApp(cfgPath)
	if err != nil {
		t.Fatalf("NewApp: %v", err)
	}
	defer func() { _, _ = app.Disconnect() }()

	var gotPort int
	var calls int
	app.relaunchAntigravityHook = func(httpPort int) (core.AntigravityRelaunchResult, error) {
		calls++
		gotPort = httpPort
		return core.AntigravityRelaunchResult{
			ExePath:  `C:\Users\test\AppData\Local\Programs\antigravity\Antigravity.exe`,
			ProxyURL: fmt.Sprintf("http://127.0.0.1:%d", httpPort),
			Patched:  true,
		}, nil
	}

	// Disconnected app must auto-start tunnel first, then invoke relaunch hook with active HTTP port.
	msg, err := app.RelaunchAntigravity()
	if err != nil {
		t.Fatalf("RelaunchAntigravity: %v", err)
	}
	actualPort, _ := app.manager.ActualPorts()
	if calls != 1 || gotPort <= 0 || gotPort != actualPort {
		t.Fatalf("expected hook called once with active port %d, got calls=%d port=%d", actualPort, calls, gotPort)
	}
	wantMsg := fmt.Sprintf("Antigravity перезапущен в туннеле :%d", actualPort)
	if msg != wantMsg {
		t.Fatalf("msg = %q, want %q", msg, wantMsg)
	}

	// ExecuteAdviceAction("restart_ide") routes directly to RelaunchAntigravity().
	msg2, err := app.ExecuteAdviceAction("restart_ide")
	if err != nil || msg2 != wantMsg || calls != 2 {
		t.Fatalf("ExecuteAdviceAction(restart_ide): msg=%q err=%v calls=%d", msg2, err, calls)
	}

	// Hook error propagates cleanly.
	boom := errors.New("Antigravity.exe не найден")
	app.relaunchAntigravityHook = func(int) (core.AntigravityRelaunchResult, error) {
		return core.AntigravityRelaunchResult{}, boom
	}
	if _, err := app.ExecuteAdviceAction("restart_ide"); !errors.Is(err, boom) {
		t.Fatalf("expected hook error to propagate, got %v", err)
	}
}

func TestAppRelaunchCodexAndRestartCodexAction(t *testing.T) {
	t.Setenv("PIXEL_TEST_LOCAL_SANDBOX", "1")

	cfgPath := filepath.Join(t.TempDir(), "config.json")
	rawCfg, _ := json.Marshal(map[string]any{
		"mode":               "pac",
		"pac_port":           0,
		"http_proxy_port":    0,
		"socks_port":         0,
		"apply_system_proxy": false,
	})
	if err := os.WriteFile(cfgPath, rawCfg, 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	app, err := NewApp(cfgPath)
	if err != nil {
		t.Fatalf("NewApp: %v", err)
	}
	defer func() { _, _ = app.Disconnect() }()

	var gotPort int
	var calls int
	app.relaunchCodexHook = func(httpPort int) (core.CodexRelaunchResult, error) {
		calls++
		gotPort = httpPort
		return core.CodexRelaunchResult{
			LaunchKind: "msix",
			ProxyURL:   fmt.Sprintf("http://127.0.0.1:%d", httpPort),
		}, nil
	}

	msg, err := app.RelaunchCodex()
	if err != nil {
		t.Fatalf("RelaunchCodex: %v", err)
	}
	actualPort, _ := app.manager.ActualPorts()
	if calls != 1 || gotPort <= 0 || gotPort != actualPort {
		t.Fatalf("expected hook called once with active port %d, got calls=%d port=%d", actualPort, calls, gotPort)
	}
	wantMsg := fmt.Sprintf("Codex перезапущен в туннеле :%d", actualPort)
	if msg != wantMsg {
		t.Fatalf("msg = %q, want %q", msg, wantMsg)
	}

	msg2, err := app.ExecuteAdviceAction("restart_codex")
	if err != nil || msg2 != wantMsg || calls != 2 {
		t.Fatalf("ExecuteAdviceAction(restart_codex): msg=%q err=%v calls=%d", msg2, err, calls)
	}

	boom := errors.New("Codex Desktop не найден")
	app.relaunchCodexHook = func(int) (core.CodexRelaunchResult, error) {
		return core.CodexRelaunchResult{}, boom
	}
	if _, err := app.ExecuteAdviceAction("restart_codex"); !errors.Is(err, boom) {
		t.Fatalf("expected hook error to propagate, got %v", err)
	}
}

func TestAppManualUpdateMethods(t *testing.T) {
	t.Setenv("PIXEL_TEST_LOCAL_SANDBOX", "1")
	cfgPath := filepath.Join(t.TempDir(), "config.json")
	app, err := NewApp(cfgPath)
	if err != nil {
		t.Fatalf("NewApp: %v", err)
	}
	// StartUpdate without quit hook returns clear error (no panic).
	if err := app.StartUpdate(); err == nil {
		t.Fatalf("expected StartUpdate error when quit hook is unset")
	}
	// DismissUpdate is safe even when idle.
	app.DismissUpdate()
}

func TestResolveStartupModeAndSmartTUNTransitions(t *testing.T) {
	cases := []struct {
		name        string
		startupMode string
		fullFlag    bool
		fullSet     bool
		cfgFull     bool
		wantMode    string
		wantFull    bool
		wantOK      bool
	}{
		{"tun defaults to Smart TUN when cfgFull false", "tun", false, false, false, "tun", false, true},
		{"tun preserves cfgFull true when -full-tun omitted", "tun", false, false, true, "tun", true, true},
		{"tun -full-tun=false overrides cfgFull true", "tun", false, true, true, "tun", false, true},
		{"tun -full-tun enables Full TUN", "tun", true, true, false, "tun", true, true},
		{"smart-tun forces Smart TUN", "smart-tun", true, true, true, "tun", false, true},
		{"full-tun forces Full TUN", "full-tun", false, false, false, "tun", true, true},
		{"pac resets to pac", "pac", true, true, true, "pac", false, true},
		{"empty returns ok=false", "", false, false, false, "", false, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			mode, full, ok := resolveStartupMode(tc.startupMode, tc.fullFlag, tc.fullSet, tc.cfgFull)
			if mode != tc.wantMode || full != tc.wantFull || ok != tc.wantOK {
				t.Fatalf("got (%q, %v, %v), want (%q, %v, %v)", mode, full, ok, tc.wantMode, tc.wantFull, tc.wantOK)
			}
		})
	}

	t.Setenv("PIXEL_TEST_LOCAL_SANDBOX", "1")
	app, err := NewApp(filepath.Join(t.TempDir(), "config.json"))
	if err != nil {
		t.Fatalf("NewApp: %v", err)
	}
	defer func() { _, _ = app.Disconnect() }()

	if _, err := app.Connect(); err != nil {
		t.Fatalf("Connect: %v", err)
	}
	if _, err := app.SetMode("tun", false); err != nil {
		t.Fatalf("SetMode(tun, false): %v", err)
	}
	if cfg := app.GetConfig(); cfg.Mode != "tun" || cfg.FullTUN {
		t.Fatalf("expected Smart TUN config, got %+v", cfg)
	}
	passportSmart := app.BuildSupportPassport(diag.CausalReport{
		RootCauseID: "CAUSE_IDLE",
		Severity:    "ok",
		SystemInfo:  map[string]string{"mode": "tun", "tun_active": "true", "tun_direct_ip": "sandbox"},
	}, nil)
	if !strings.Contains(passportSmart, "scope=smart") {
		t.Fatalf("expected scope=smart in Smart TUN passport:\n%s", passportSmart)
	}

	if _, err := app.SetMode("tun", true); err != nil {
		t.Fatalf("SetMode(tun, true): %v", err)
	}
	if cfg := app.GetConfig(); cfg.Mode != "tun" || !cfg.FullTUN {
		t.Fatalf("expected Full TUN config, got %+v", cfg)
	}
	passportFull := app.BuildSupportPassport(diag.CausalReport{
		RootCauseID: "CAUSE_IDLE",
		Severity:    "ok",
		SystemInfo:  map[string]string{"mode": "tun", "tun_active": "true", "tun_direct_ip": "sandbox"},
	}, nil)
	if !strings.Contains(passportFull, "scope=full") {
		t.Fatalf("expected scope=full in Full TUN passport:\n%s", passportFull)
	}

	if msg, err := app.ExecuteAdviceAction("switch_smart_tun"); err != nil || msg == "" {
		t.Fatalf("ExecuteAdviceAction(switch_smart_tun): msg=%q err=%v", msg, err)
	}
	if cfg := app.GetConfig(); cfg.Mode != "tun" || cfg.FullTUN {
		t.Fatalf("expected Smart TUN after switch_smart_tun advice, got %+v", cfg)
	}
}

func TestAppDiagMatrixCacheAndBotPassportCard(t *testing.T) {
	t.Setenv("PIXEL_TEST_LOCAL_SANDBOX", "1")
	app, err := NewApp(filepath.Join(t.TempDir(), "config.json"))
	if err != nil {
		t.Fatalf("NewApp: %v", err)
	}
	defer func() { _, _ = app.Disconnect() }()
	app.storeCachedDiagMatrix(core.DiagMatrixReport{
		Classification: "HEALTHY",
		DurationMs:     42,
		Probes: []core.DiagMatrixProbe{
			{Target: "Direct-NL", TCPMs: 25, TLSOK: true, PhantomOK: true, Probe36KB: true},
		},
	})
	rep := diag.CausalReport{
		RootCauseID: "CAUSE_TUN_INACTIVE",
		Severity:    "critical",
		Headline:    "TUN не активен",
		Symptom:     "tun",
		SystemInfo:  map[string]string{"mode": "tun"},
	}
	fix := &diag.AutoFixOutcome{
		Fixed:      false,
		RolledBack: false,
		Steps:      []diag.FixStepResult{{ID: "hygiene", Title: "Проверка", Status: "ok"}},
	}
	full := app.BuildSupportPassport(rep, fix)
	if !strings.Contains(full, "DiagMatrix (HEALTHY, 42 ms):") {
		t.Fatalf("expected cached DiagMatrix reused in BuildSupportPassport:\n%s", full)
	}
	card := app.BuildBotPassportCard(rep, fix)
	if len(card) > 1200 || strings.Contains(card, "Schema: PT2") || !strings.Contains(card, "DiagMatrix: HEALTHY") {
		t.Fatalf("unexpected bot card (%d bytes):\n%s", len(card), card)
	}
	if !strings.Contains(card, "AutoFixTrace (fixed=false rolledBack=false):") {
		t.Fatalf("expected AutoFixTrace in bot card:\n%s", card)
	}
}
