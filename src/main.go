package main

import (
	"context"
	"embed"
	"encoding/json"
	"flag"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"time"

	"github.com/wailsapp/wails/v2"
	"github.com/wailsapp/wails/v2/pkg/options"
	"github.com/wailsapp/wails/v2/pkg/options/assetserver"
	"github.com/wailsapp/wails/v2/pkg/options/windows"

	"pixeltunnel-v4/internal/config"
	"pixeltunnel-v4/internal/engine"
	"pixeltunnel-v4/internal/pac"
)

//go:embed all:frontend/dist
var embeddedAssets embed.FS

func main() {
	selftest := flag.Bool("selftest", false, "Run isolated headless self-test and exit without launching WebView2")
	probeLive := flag.Bool("probe-live", false, "Run isolated non-disruptive live PWP-5 upstream probe without mutating Windows proxy")
	flag.Parse()

	if *probeLive {
		os.Exit(runLiveProbe())
	}

	if *selftest {
		_ = os.Setenv("PIXEL_TEST_LOCAL_SANDBOX", "1")
		tmpDir, err := os.MkdirTemp("", "pixel-v4-selftest-*")
		if err != nil {
			fmt.Fprintf(os.Stderr, "selftest temp dir error: %v\n", err)
			os.Exit(1)
		}
		defer func() { _ = os.RemoveAll(tmpDir) }()
		app, err := NewApp(filepath.Join(tmpDir, "config.json"))
		if err != nil {
			fmt.Fprintf(os.Stderr, "selftest init error: %v\n", err)
			os.Exit(1)
		}
		os.Exit(runSelfTest(app))
	}

	app, err := NewApp("")
	if err != nil {
		fmt.Fprintf(os.Stderr, "init error: %v\n", err)
		os.Exit(1)
	}

	subFS, err := fs.Sub(embeddedAssets, "frontend/dist")
	if err != nil {
		fmt.Fprintf(os.Stderr, "embed assets error: %v\n", err)
		os.Exit(1)
	}

	err = wails.Run(&options.App{
		Title:     "PixelTunnel v4 — Обход для AI и IDE",
		Width:     980,
		Height:    670,
		MinWidth:  840,
		MinHeight: 590,
		AssetServer: &assetserver.Options{
			Assets: subFS,
		},
		OnStartup:  app.startup,
		OnShutdown: app.shutdown,
		Bind: []interface{}{
			app,
		},
		Windows: &windows.Options{
			Theme: windows.SystemDefault,
		},
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "wails error: %v\n", err)
		os.Exit(1)
	}
}

func runLiveProbe() int {
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	out := engine.ProbeLiveUpstream(ctx)
	enc, _ := json.MarshalIndent(out, "", "  ")
	fmt.Println(string(enc))
	if ok, _ := out["ok"].(bool); !ok {
		return 1
	}
	return 0
}

func runSelfTest(app *App) int {
	pacScript := app.GetPACPreview()
	routeAG := pac.MatchHostRoute("cloudcode-pa.googleapis.com", nil, nil)
	routeRU := pac.MatchHostRoute("sberbank.ru", nil, nil)
	routeYT := pac.MatchHostRoute("youtube.com", nil, nil)
	routeDS := pac.MatchHostRoute("discord.com", nil, nil)
	routeFC := pac.MatchHostRoute("fc-cdn.example.org", nil, nil)
	_, _ = app.store.UpdateSettings(config.SettingsPatch{})
	stOAuth := app.StartOAuthWindow()
	deps, dErr := app.DiscoverSiteDeps("perplexity.ai")

	out := map[string]any{
		"ok":             routeAG == "PROXY" && routeRU == "DIRECT" && routeYT == "DIRECT" && routeDS == "DIRECT" && routeFC == "DIRECT" && len(pacScript) > 200 && stOAuth.OAuthActive && dErr == nil && len(deps.CompanionDomains) >= 2,
		"pac_bytes":      len(pacScript),
		"route_ag":       routeAG,
		"route_ru":       routeRU,
		"route_yt":       routeYT,
		"route_ds":       routeDS,
		"route_fc":       routeFC,
		"oauth_active":   stOAuth.OAuthActive,
		"oauth_hosts":    stOAuth.OAuthHostsCount,
		"deps_found":     len(deps.CompanionDomains),
		"config":         app.GetConfig(),
		"status":         app.GetStatus(),
		"legacy_found":   app.GetLegacyMigrationPreview().Found,
	}
	enc, _ := json.MarshalIndent(out, "", "  ")
	fmt.Println(string(enc))
	if ok, _ := out["ok"].(bool); !ok {
		return 1
	}
	return 0
}
