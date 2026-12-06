package main

import (
	"encoding/json"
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
