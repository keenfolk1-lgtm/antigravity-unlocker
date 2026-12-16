package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"pixeltunnel-v4/internal/config"
	"pixeltunnel-v4/internal/core"
	"pixeltunnel-v4/internal/engine"
	"pixeltunnel-v4/internal/pac"
	"pixeltunnel-v4/internal/ui"
)

func main() {
	if handled, code := maybeRunNonWindowsCLI(os.Args[1:]); handled {
		os.Exit(code)
	}

	selftest := flag.Bool("selftest", false, "Run isolated headless self-test and exit without opening UI")
	probeLive := flag.Bool("probe-live", false, "Run isolated non-disruptive live PWP-5 upstream probe without mutating Windows proxy")
	modeFlag := flag.String("mode", "", "Startup routing mode override (pac, tun, smart-tun, or full-tun)")
	fullTUNFlag := flag.Bool("full-tun", false, "Route all non-RU traffic through TUN (full VPN mode)")
	connectFlag := flag.Bool("connect", false, "Automatically connect tunnel on startup")
	trayFlag := flag.Bool("tray", false, "Start minimized in the Windows system tray")
	replaceFlag := flag.Bool("replace", false, "Replace any running PixelTunnel instance during startup/self-update")
	flag.Parse()

	fullTUNSet := false
	flag.Visit(func(f *flag.Flag) {
		if f.Name == "full-tun" {
			fullTUNSet = true
		}
	})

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

	// Register Go runtime crash output (%LOCALAPPDATA%\PixelTunnel_v4\crash.log)
	// before any GUI/engine initialization so panics/AVs are never silent under -H=windowsgui.
	_ = ui.InitCrashOutput()

	// Enforce single instance BEFORE NewApp("") so a second launch cannot trigger
	// CleanupOrphanedSystemProxy() and wipe out the running instance's proxy state.
	releaseSingleInstance, acquired, instErr := ui.AcquireSingleInstanceForLaunch(*replaceFlag)
	if instErr != nil {
		ui.LogFatalError("AcquireSingleInstanceForLaunch", instErr)
		fmt.Fprintf(os.Stderr, "single-instance error: %v\n", instErr)
		os.Exit(1)
	}
	if !acquired {
		return
	}
	if releaseSingleInstance != nil {
		defer releaseSingleInstance()
	}

	if exePath, exeErr := os.Executable(); exeErr == nil {
		core.CleanupStaleUpdateArtifacts(exePath, core.DefaultStateDir())
	}

	startupMode := strings.ToLower(strings.TrimSpace(*modeFlag))

	app, err := NewApp("")
	if err != nil {
		ui.LogFatalError("NewApp", err)
		fmt.Fprintf(os.Stderr, "init error: %v\n", err)
		os.Exit(1)
	}

	if extraArgs := extractPreserveLaunchArgs(); len(extraArgs) > 0 {
		app.manager.SetPreserveLaunchArgs(extraArgs)
	}
	app.manager.SetQuitForUpdateHook(ui.QuitApp)

	if app.GetConfig().Autostart {
		if exePath, exeErr := os.Executable(); exeErr == nil {
			_ = core.SetWindowsAutostart(true, exePath)
		}
	}

	opts := ui.RunOptions{
		AutoConnect:   *connectFlag,
		StartInTray:   *trayFlag,
		OnPowerResume: func() { app.OnSystemResume("power_resume") },
	}
	if targetMode, wantFullTUN, ok := resolveStartupMode(startupMode, *fullTUNFlag, fullTUNSet, app.GetConfig().FullTUN); ok {
		if _, setErr := app.SetMode(targetMode, wantFullTUN); setErr != nil {
			ui.LogFatalError(fmt.Sprintf("startup SetMode(%s)", targetMode), setErr)
			if targetMode == "tun" {
				opts.StartupToast = "TUN не активирован: " + setErr.Error()
				opts.StartupTone = "err"
				opts.AutoConnect = false
			}
		}
	}

	if err := ui.RunNativeWithOptions(app, opts); err != nil {
		ui.LogFatalError("RunNative", err)
		fmt.Fprintf(os.Stderr, "native ui error: %v\n", err)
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
		"ok":           routeAG == "PROXY" && routeRU == "DIRECT" && routeYT == "DIRECT" && routeDS == "DIRECT" && routeFC == "DIRECT" && len(pacScript) > 200 && stOAuth.OAuthActive && dErr == nil && len(deps.CompanionDomains) >= 2,
		"pac_bytes":    len(pacScript),
		"route_ag":     routeAG,
		"route_ru":     routeRU,
		"route_yt":     routeYT,
		"route_ds":     routeDS,
		"route_fc":     routeFC,
		"oauth_active": stOAuth.OAuthActive,
		"oauth_hosts":  stOAuth.OAuthHostsCount,
		"deps_found":   len(deps.CompanionDomains),
		"config":       app.GetConfig(),
		"status":       app.GetStatus(),
		"legacy_found": app.GetLegacyMigrationPreview().Found,
	}
	enc, _ := json.MarshalIndent(out, "", "  ")
	fmt.Println(string(enc))
	if ok, _ := out["ok"].(bool); !ok {
		return 1
	}
	return 0
}

func resolveStartupMode(startupMode string, fullTUNFlag, fullTUNSet, cfgFullTUN bool) (string, bool, bool) {
	switch strings.ToLower(strings.TrimSpace(startupMode)) {
	case "tun":
		if fullTUNSet {
			return "tun", fullTUNFlag, true
		}
		return "tun", cfgFullTUN, true
	case "smart-tun":
		return "tun", false, true
	case "full-tun":
		return "tun", true, true
	case "pac":
		return "pac", false, true
	default:
		return "", false, false
	}
}

func extractPreserveLaunchArgs() []string {
	var args []string
	flag.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "connect", "tray", "full-tun":
			if f.Value.String() == "true" {
				args = append(args, "--"+f.Name)
			}
		case "mode":
			if val := strings.TrimSpace(f.Value.String()); val != "" {
				args = append(args, "--mode", val)
			}
		}
	})
	return args
}
