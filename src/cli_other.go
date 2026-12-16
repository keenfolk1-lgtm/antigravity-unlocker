//go:build !windows

package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"pixeltunnel-v4/internal/config"
	"pixeltunnel-v4/internal/core"
	"pixeltunnel-v4/internal/diag"
)

type cliRuntimeState struct {
	PID        int    `json:"pid"`
	HTTPPort   int    `json:"http_port"`
	SOCKSPort  int    `json:"socks_port"`
	PACURL     string `json:"pac_url"`
	Token      string `json:"token,omitempty"`
	ConfigPath string `json:"config_path,omitempty"`
}

type daemonV4Status struct {
	OK                  bool     `json:"ok"`
	Connected           bool     `json:"connected"`
	Protocol            string   `json:"protocol"`
	DPIProfile          string   `json:"dpi_profile"`
	DPIStrategy         string   `json:"dpi_strategy"`
	ActiveNode          string   `json:"active_node"`
	StandbyNode         string   `json:"standby_node"`
	HTTPPort            int      `json:"http_port"`
	SOCKSPort           int      `json:"socks_port"`
	PingMs              int64    `json:"ping_ms"`
	ManifestVer         int64    `json:"manifest_ver"`
	UptimeSec           int64    `json:"uptime_sec"`
	BytesUp             int64    `json:"bytes_up"`
	BytesDown           int64    `json:"bytes_down"`
	ActiveConnections   int64    `json:"active_connections"`
	CustomProxyDomains  []string `json:"custom_proxy_domains"`
	CustomDirectDomains []string `json:"custom_direct_domains"`
	TUNMode             bool     `json:"tun_mode"`
	TUNActive           bool     `json:"tun_active"`
	TUNLastError        string   `json:"tun_last_error"`
	IsElevated          bool     `json:"is_elevated"`
	ClockOffsetSec      int64    `json:"clock_offset_sec"`
	LastError           string   `json:"last_error"`
}

func maybeRunNonWindowsCLI(args []string) (bool, int) {
	if isMainStandaloneFlag(args) {
		return false, 0
	}
	return true, runCLI(args, os.Stdout, os.Stderr, waitForShutdownSignal)
}

func isMainStandaloneFlag(args []string) bool {
	if len(args) == 0 {
		return false
	}
	first := strings.TrimSpace(args[0])
	return first == "--selftest" || first == "-selftest" || first == "--probe-live" || first == "-probe-live"
}

func waitForShutdownSignal(ctx context.Context) {
	sigCtx, cancel := signal.NotifyContext(ctx, syscall.SIGINT, syscall.SIGTERM)
	defer cancel()
	<-sigCtx.Done()
}

func runCLI(args []string, stdout, stderr io.Writer, waitFn func(context.Context)) int {
	if len(args) == 0 {
		printCLIHelp(stdout)
		return 0
	}
	cmd := strings.TrimSpace(args[0])
	rest := args[1:]

	if strings.HasPrefix(strings.ToLower(cmd), "pixeltunnel://") {
		return runCLIActivate([]string{cmd}, stdout)
	}

	switch strings.ToLower(cmd) {
	case "version", "-v", "--version":
		_, _ = fmt.Fprintf(stdout, "PixelTunnel %s (%s/%s)\n", core.AppVersion, runtime.GOOS, runtime.GOARCH)
		return 0
	case "help", "-h", "--help":
		printCLIHelp(stdout)
		return 0
	case "start":
		return runCLIStart(rest, stdout, stderr, waitFn)
	case "stop":
		return runCLIStop(rest, stdout, stderr)
	case "status":
		return runCLIStatus(rest, stdout, stderr)
	case "doctor":
		return runCLIDoctor(rest, stdout, stderr)
	case "env":
		return runCLIEnv(rest, stdout, stderr)
	case "activate":
		return runCLIActivate(rest, stdout)
	default:
		_, _ = fmt.Fprintf(stderr, "Unknown command: %s\n", cmd)
		printCLIHelp(stderr)
		return 2
	}
}

func printCLIHelp(w io.Writer) {
	_, _ = fmt.Fprintf(w, `PixelTunnel %s (%s/%s)

Usage:
  pixeltunnel <command> [flags]

Commands:
  start      Start local tunnel, Smart PAC, and loopback status API
  stop       Stop running daemon and roll back OS proxy settings
  status     Show live tunnel status [--json]
  doctor     Run Diagnostics 3.0 checks [--json] [--symptom full|antigravity|site|ai|tun|telegram] [--host domain]
  env        Print shell proxy exports [--ps]
  activate   Inspect/note legacy PRO key or pixeltunnel:// URI
  version    Show version and platform
  help       Show this help
`, core.AppVersion, runtime.GOOS, runtime.GOARCH)
}

func cliRuntimePath(configPath string) string {
	if strings.TrimSpace(configPath) != "" {
		return filepath.Join(filepath.Dir(configPath), "runtime.json")
	}
	return filepath.Join(config.DefaultStoreDir(), "runtime.json")
}

func writeCLIRuntimeState(path string, st cliRuntimeState) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, "runtime-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if _, err := tmp.Write(append(raw, '\n')); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func readCLIRuntimeState(path string) (cliRuntimeState, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return cliRuntimeState{}, err
	}
	var st cliRuntimeState
	if err := json.Unmarshal(raw, &st); err != nil {
		return cliRuntimeState{}, err
	}
	return st, nil
}

func runCLIStart(args []string, stdout, stderr io.Writer, waitFn func(context.Context)) int {
	fs := flag.NewFlagSet("start", flag.ContinueOnError)
	fs.SetOutput(stderr)
	modeFlag := fs.String("mode", "", "Routing mode (pac, tun, smart-tun, full-tun)")
	fullTUNFlag := fs.Bool("full-tun", false, "Route all non-RU traffic through TUN")
	regionFlag := fs.String("region", "", "Sticky region (auto, fi, nl)")
	profileFlag := fs.String("profile", "", "Transport profile (auto, stealth, ip-bypass)")
	noSysProxy := fs.Bool("no-system-proxy", false, "Do not configure OS/desktop proxy settings")
	headlessFlag := fs.Bool("headless", false, "Run headless without modifying desktop proxy settings")
	cfgFlag := fs.String("config", "", "Path to config.json")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	fullTUNSet := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "full-tun" {
			fullTUNSet = true
		}
	})

	app, err := NewApp(*cfgFlag)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "init error: %v\n", err)
		return 1
	}

	if targetMode, wantFullTUN, ok := resolveStartupMode(*modeFlag, *fullTUNFlag, fullTUNSet, app.GetConfig().FullTUN); ok {
		if _, setErr := app.SetMode(targetMode, wantFullTUN); setErr != nil {
			_, _ = fmt.Fprintf(stderr, "set mode error: %v\n", setErr)
			return 1
		}
	}

	var patch config.SettingsPatch
	needPatch := false
	if r := strings.TrimSpace(*regionFlag); r != "" {
		patch.StickyRegion = &r
		needPatch = true
	}
	if p := strings.TrimSpace(*profileFlag); p != "" {
		norm := strings.ToLower(p)
		if norm != "auto" && norm != "stealth" && norm != "ip-bypass" {
			_, _ = fmt.Fprintf(stderr, "invalid profile %q (want auto|stealth|ip-bypass)\n", p)
			return 2
		}
		patch.Profile = &norm
		needPatch = true
	}
	if *noSysProxy || *headlessFlag {
		app.manager.SetNoSystemProxySession(true)
	}
	if needPatch {
		if _, err := app.store.UpdateSettings(patch); err != nil {
			_, _ = fmt.Fprintf(stderr, "update settings error: %v\n", err)
			return 1
		}
	}

	st, err := app.Connect()
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "connect error: %v\n", err)
		return 1
	}

	httpPort, socksPort := app.manager.ActualPorts()
	pacURL := strings.TrimSpace(st.PACURL)
	if pacURL == "" && httpPort > 0 {
		pacURL = fmt.Sprintf("http://127.0.0.1:%d/proxy.pac", httpPort)
	}
	rtPath := cliRuntimePath(app.store.Path())
	rt := cliRuntimeState{
		PID:        os.Getpid(),
		HTTPPort:   httpPort,
		SOCKSPort:  socksPort,
		PACURL:     pacURL,
		Token:      app.manager.LocalToken(),
		ConfigPath: app.store.Path(),
	}
	if err := writeCLIRuntimeState(rtPath, rt); err != nil {
		_, _ = fmt.Fprintf(stderr, "warning: write runtime state failed: %v\n", err)
	}
	defer func() {
		_, _ = app.Disconnect()
		_ = os.Remove(rtPath)
	}()

	_, _ = fmt.Fprintf(stdout, "PixelTunnel %s started (pid=%d, region=%s, transport=%s)\n", core.AppVersion, rt.PID, st.ActiveRegion, st.ActiveTransport)
	_, _ = fmt.Fprintf(stdout, "HTTP/PAC: http://127.0.0.1:%d (PAC: %s)\n", httpPort, pacURL)
	_, _ = fmt.Fprintf(stdout, "SOCKS5:   socks5h://127.0.0.1:%d\n", socksPort)
	_, _ = fmt.Fprintf(stdout, "Env:      eval \"$(pixeltunnel env)\"\n")

	if waitFn != nil {
		waitFn(context.Background())
	}
	return 0
}

func runCLIStop(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("stop", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cfgFlag := fs.String("config", "", "Path to config.json")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	rtPath := cliRuntimePath(*cfgFlag)
	rt, err := readCLIRuntimeState(rtPath)
	stoppedPID := 0
	if err == nil && rt.PID > 0 && rt.PID != os.Getpid() {
		if kErr := syscall.Kill(rt.PID, 0); kErr == nil {
			_ = syscall.Kill(rt.PID, syscall.SIGTERM)
			stoppedPID = rt.PID
			deadline := time.Now().Add(3 * time.Second)
			for time.Now().Before(deadline) {
				if pErr := syscall.Kill(rt.PID, 0); errors.Is(pErr, syscall.ESRCH) {
					break
				}
				time.Sleep(50 * time.Millisecond)
			}
		}
	}
	_ = os.Remove(rtPath)

	if os.Getenv("PIXEL_TEST_LOCAL_SANDBOX") != "1" {
		_ = core.RollbackSystemProxy(false)
		_ = core.SetAntigravityProxyEnv("")
	}

	if stoppedPID > 0 {
		_, _ = fmt.Fprintf(stdout, "PixelTunnel stopped (pid=%d)\n", stoppedPID)
	} else {
		_, _ = fmt.Fprintln(stdout, "PixelTunnel stopped (cleaned runtime state)")
	}
	return 0
}

func queryDaemonV4Status(ctx context.Context, rt cliRuntimeState) (*daemonV4Status, []byte, error) {
	if rt.HTTPPort <= 0 {
		return nil, nil, errors.New("daemon http port unavailable")
	}
	reqCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, fmt.Sprintf("http://127.0.0.1:%d/__pixelcore/v4/status", rt.HTTPPort), nil)
	if err != nil {
		return nil, nil, err
	}
	if rt.Token != "" {
		req.Header.Set("X-Pixel-Local-Token", rt.Token)
	}
	cl := &http.Client{Timeout: 2 * time.Second}
	resp, err := cl.Do(req)
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 512*1024))
	if err != nil {
		return nil, nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, nil, fmt.Errorf("status HTTP %d", resp.StatusCode)
	}
	var st daemonV4Status
	if err := json.Unmarshal(raw, &st); err != nil {
		return nil, nil, err
	}
	return &st, raw, nil
}

func runCLIStatus(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("status", flag.ContinueOnError)
	fs.SetOutput(stderr)
	jsonOut := fs.Bool("json", false, "Print JSON status")
	cfgFlag := fs.String("config", "", "Path to config.json")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	rtPath := cliRuntimePath(*cfgFlag)
	if rt, err := readCLIRuntimeState(rtPath); err == nil && rt.HTTPPort > 0 {
		if st, raw, qErr := queryDaemonV4Status(context.Background(), rt); qErr == nil && st != nil {
			if *jsonOut {
				_, _ = fmt.Fprintf(stdout, "%s\n", strings.TrimSpace(string(raw)))
				return 0
			}
			stateLbl := "connected"
			if !st.Connected {
				stateLbl = "connecting"
			}
			_, _ = fmt.Fprintf(stdout, "PixelTunnel %s: %s | node=%s | transport=%s | ping=%dms | http=127.0.0.1:%d | socks=127.0.0.1:%d\n",
				core.AppVersion, stateLbl, st.ActiveNode, st.DPIStrategy, st.PingMs, st.HTTPPort, st.SOCKSPort)
			return 0
		}
	}

	app, err := NewApp(*cfgFlag)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "status error: %v\n", err)
		return 1
	}
	st := app.GetStatus()
	if *jsonOut {
		enc, _ := json.MarshalIndent(st, "", "  ")
		_, _ = fmt.Fprintln(stdout, string(enc))
		return 0
	}
	_, _ = fmt.Fprintf(stdout, "PixelTunnel %s: %s | mode=%s | region=%s | http=%s | socks=%s\n",
		core.AppVersion, st.State, st.Mode, st.ActiveRegion, st.HTTPAddr, st.SOCKS5Addr)
	return 0
}

func runCLIDoctor(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("doctor", flag.ContinueOnError)
	fs.SetOutput(stderr)
	jsonOut := fs.Bool("json", false, "Print JSON report")
	symptom := fs.String("symptom", "full", "Diagnostic symptom (full, antigravity, ai, tun, site, telegram)")
	hostFlag := fs.String("host", "", "Custom host for site diagnostics")
	cfgFlag := fs.String("config", "", "Path to config.json")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	app, err := NewApp(*cfgFlag)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "doctor init error: %v\n", err)
		return 1
	}

	var rep diag.CausalReport
	rtPath := cliRuntimePath(app.store.Path())
	if rt, rErr := readCLIRuntimeState(rtPath); rErr == nil && rt.HTTPPort > 0 {
		if st, _, qErr := queryDaemonV4Status(context.Background(), rt); qErr == nil && st != nil {
			cfg := app.store.Snapshot()
			appSt := app.GetStatus()
			availRegs := make([]string, 0, len(appSt.AvailableRegions))
			for _, r := range appSt.AvailableRegions {
				if code := strings.TrimSpace(r.Code); code != "" {
					availRegs = append(availRegs, code)
				}
			}
			proxyEnable, proxyServer, autoURL, _, _ := core.ReadSystemProxySettings()
			engState := "connecting"
			if st.Connected {
				engState = "connected"
			}
			modeStr := cfg.Mode
			if st.TUNMode {
				modeStr = "tun"
			}
			in := diag.ProbeInputs{
				Symptom:             *symptom,
				CustomHost:          *hostFlag,
				PACPort:             st.HTTPPort,
				HTTPProxyPort:       st.HTTPPort,
				SOCKSPort:           st.SOCKSPort,
				EngineState:         engState,
				ActiveTransport:     st.Protocol,
				ActiveRegion:        cfg.StickyRegion,
				AvailableRegions:    availRegs,
				ApplySystemProxy:    cfg.ApplySystemProxy,
				Mode:                modeStr,
				Profile:             cfg.Profile,
				SystemAutoConfigURL: autoURL,
				ProxyEnable:         proxyEnable,
				ProxyServer:         proxyServer,
				AGLSProxyEnv:        core.ReadAntigravityProxyEnv(),
				TUNActive:           st.TUNActive,
				TUNLastError:        st.TUNLastError,
				IsElevated:          st.IsElevated,
				ClockOffsetSec:      st.ClockOffsetSec,
				DPIStrategy:         st.DPIStrategy,
				CustomDomains:       cfg.CustomDomains,
				BypassHosts:         app.manager.BypassHosts(),
				CustomDirectDomains: st.CustomDirectDomains,
			}
			rep = diag.RunSymptomProbes(context.Background(), *symptom, *hostFlag, in)
		} else {
			rep, err = app.RunDiagnosticsForSymptom(*symptom, *hostFlag)
		}
	} else {
		rep, err = app.RunDiagnosticsForSymptom(*symptom, *hostFlag)
	}
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "doctor error: %v\n", err)
		return 1
	}

	if *jsonOut {
		enc, _ := json.MarshalIndent(rep, "", "  ")
		_, _ = fmt.Fprintln(stdout, string(enc))
		return 0
	}
	_, _ = fmt.Fprint(stdout, rep.PlainReport)
	if rep.Explanation != "" {
		_, _ = fmt.Fprintf(stdout, "Explanation: %s\n", rep.Explanation)
	}
	for i, card := range rep.Actions {
		_, _ = fmt.Fprintf(stdout, "Action #%d [%s]: %s — %s\n", i+1, card.Severity, card.Title, card.Detail)
	}
	return 0
}

func runCLIEnv(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("env", flag.ContinueOnError)
	fs.SetOutput(stderr)
	psFlag := fs.Bool("ps", false, "Print PowerShell environment syntax")
	cfgFlag := fs.String("config", "", "Path to config.json")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	httpPort := config.DefaultHTTPProxyPort
	socksPort := config.DefaultSOCKSPort

	rtPath := cliRuntimePath(*cfgFlag)
	if rt, err := readCLIRuntimeState(rtPath); err == nil && rt.HTTPPort > 0 {
		httpPort = rt.HTTPPort
		if rt.SOCKSPort > 0 {
			socksPort = rt.SOCKSPort
		}
	} else if st, err := config.NewStore(*cfgFlag); err == nil {
		snap := st.Snapshot()
		if snap.HTTPProxyPort > 0 {
			httpPort = snap.HTTPProxyPort
		}
		if snap.SOCKSPort > 0 {
			socksPort = snap.SOCKSPort
		}
	}

	httpURL := fmt.Sprintf("http://127.0.0.1:%d", httpPort)
	socksURL := fmt.Sprintf("socks5h://127.0.0.1:%d", socksPort)
	if *psFlag {
		_, _ = fmt.Fprintf(stdout, "$env:HTTP_PROXY=%q\n$env:HTTPS_PROXY=%q\n$env:ALL_PROXY=%q\n$env:AG_LS_PROXY=%q\n",
			httpURL, httpURL, socksURL, httpURL)
	} else {
		_, _ = fmt.Fprintf(stdout, "export HTTP_PROXY=%q\nexport HTTPS_PROXY=%q\nexport ALL_PROXY=%q\nexport AG_LS_PROXY=%q\n",
			httpURL, httpURL, socksURL, httpURL)
	}
	return 0
}

func extractActivationInput(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	if strings.HasPrefix(strings.ToLower(trimmed), "pixeltunnel://") {
		if u, err := url.Parse(trimmed); err == nil {
			for _, k := range []string{"key", "token", "code"} {
				if val := strings.TrimSpace(u.Query().Get(k)); val != "" {
					return val
				}
			}
			if p := strings.Trim(u.Path, "/"); p != "" {
				return p
			}
			if h := strings.TrimSpace(u.Host); h != "" && !strings.EqualFold(h, "activate") {
				return h
			}
		}
	}
	return trimmed
}

func runCLIActivate(args []string, stdout io.Writer) int {
	raw := ""
	if len(args) > 0 {
		raw = extractActivationInput(args[0])
	}
	if raw == "" {
		_, _ = fmt.Fprintf(stdout, "PixelTunnel %s: key not required (all AI & Dev servers are free out of the box).\n", core.AppVersion)
		return 0
	}
	pk, err := core.ParseKeyInput(raw)
	if err == nil && pk != nil {
		_, _ = fmt.Fprintf(stdout, "PixelTunnel %s: key recognized (%s, host=%s); all AI & Dev servers work free out of the box.\n",
			core.AppVersion, pk.Format, pk.Host)
		return 0
	}
	_, _ = fmt.Fprintf(stdout, "PixelTunnel %s: free mode active (key %q noted; no PRO key required).\n", core.AppVersion, raw)
	return 0
}
