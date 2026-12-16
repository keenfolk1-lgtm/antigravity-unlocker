//go:build !windows

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"pixeltunnel-v4/internal/config"
	"pixeltunnel-v4/internal/diag"
)

func TestCLIVersionAndHelp(t *testing.T) {
	var out, errBuf bytes.Buffer
	code := runCLI([]string{"version"}, &out, &errBuf, nil)
	if code != 0 {
		t.Fatalf("version exit = %d, stderr=%s", code, errBuf.String())
	}
	wantVer := "PixelTunnel " + "v4.2.10 (" + runtime.GOOS + "/" + runtime.GOARCH + ")"
	if !strings.Contains(out.String(), wantVer) {
		t.Fatalf("version output = %q, want %q", out.String(), wantVer)
	}

	out.Reset()
	errBuf.Reset()
	code = runCLI([]string{"--help"}, &out, &errBuf, nil)
	if code != 0 || !strings.Contains(out.String(), "pixeltunnel <command>") {
		t.Fatalf("help exit=%d out=%q", code, out.String())
	}

	out.Reset()
	errBuf.Reset()
	if code = runCLI([]string{"unknown-cmd"}, &out, &errBuf, nil); code != 2 {
		t.Fatalf("unknown cmd exit=%d, want 2", code)
	}
}

func TestCLIEnvAndRuntimeJSON(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	rtPath := cliRuntimePath(cfgPath)
	rt := cliRuntimeState{
		PID:        12345,
		HTTPPort:   17890,
		SOCKSPort:  17891,
		PACURL:     "http://127.0.0.1:17890/proxy.pac",
		Token:      "tok_test_abc",
		ConfigPath: cfgPath,
	}
	if err := writeCLIRuntimeState(rtPath, rt); err != nil {
		t.Fatalf("writeCLIRuntimeState: %v", err)
	}
	info, err := os.Stat(rtPath)
	if err != nil {
		t.Fatalf("stat runtime.json: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("runtime.json perm = %v, want 0600", info.Mode().Perm())
	}
	readBack, err := readCLIRuntimeState(rtPath)
	if err != nil || readBack.HTTPPort != 17890 || readBack.Token != "tok_test_abc" {
		t.Fatalf("readCLIRuntimeState = %+v, err=%v", readBack, err)
	}

	var out, errBuf bytes.Buffer
	if code := runCLI([]string{"env", "--config", cfgPath}, &out, &errBuf, nil); code != 0 {
		t.Fatalf("env exit=%d err=%s", code, errBuf.String())
	}
	for _, want := range []string{
		`export HTTP_PROXY="http://127.0.0.1:17890"`,
		`export HTTPS_PROXY="http://127.0.0.1:17890"`,
		`export ALL_PROXY="socks5h://127.0.0.1:17891"`,
		`export AG_LS_PROXY="http://127.0.0.1:17890"`,
	} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("env output missing %q:\n%s", want, out.String())
		}
	}

	out.Reset()
	if code := runCLI([]string{"env", "--ps", "--config", cfgPath}, &out, &errBuf, nil); code != 0 {
		t.Fatalf("env --ps exit=%d", code)
	}
	if !strings.Contains(out.String(), `$env:HTTP_PROXY="http://127.0.0.1:17890"`) {
		t.Fatalf("env --ps unexpected output:\n%s", out.String())
	}
}

func TestCLIStatusAndDoctorWithMockDaemon(t *testing.T) {
	t.Setenv("PIXEL_TEST_LOCAL_SANDBOX", "1")

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/proxy.pac" {
			_, _ = w.Write([]byte("function FindProxyForURL(u,h){return 'DIRECT';}"))
			return
		}
		if r.URL.Path == "/__pixelcore/v4/status" {
			if r.Header.Get("X-Pixel-Local-Token") != "secret-tok" {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			_ = json.NewEncoder(w).Encode(daemonV4Status{
				OK:          true,
				Connected:   true,
				Protocol:    "PWP-5/phantom-tls",
				DPIStrategy: "phantom-tls",
				ActiveNode:  "FI-Edge-443",
				PingMs:      31,
				ManifestVer: 179606029,
			})
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()

	_, portStr, _ := net.SplitHostPort(srv.Listener.Addr().String())
	port, _ := strconv.Atoi(portStr)

	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	if err := writeCLIRuntimeState(cliRuntimePath(cfgPath), cliRuntimeState{
		PID:       os.Getpid(),
		HTTPPort:  port,
		SOCKSPort: port,
		PACURL:    srv.URL + "/proxy.pac",
		Token:     "secret-tok",
	}); err != nil {
		t.Fatalf("write runtime: %v", err)
	}

	var out, errBuf bytes.Buffer
	if code := runCLI([]string{"status", "--json", "--config", cfgPath}, &out, &errBuf, nil); code != 0 {
		t.Fatalf("status --json exit=%d err=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), `"active_node":"FI-Edge-443"`) {
		t.Fatalf("status --json missing active_node:\n%s", out.String())
	}

	out.Reset()
	if code := runCLI([]string{"doctor", "--json", "--symptom", "antigravity", "--config", cfgPath}, &out, &errBuf, nil); code != 0 {
		t.Fatalf("doctor --json exit=%d err=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), `"root_cause_id": "OK_HEALTHY"`) {
		t.Fatalf("doctor --json unexpected report:\n%s", out.String())
	}
}

func TestCLIActivateAndStartLifecycle(t *testing.T) {
	t.Setenv("PIXEL_TEST_LOCAL_SANDBOX", "1")

	var out, errBuf bytes.Buffer
	if code := runCLI([]string{"activate", "pixeltunnel://activate?key=free"}, &out, &errBuf, nil); code != 0 {
		t.Fatalf("activate exit=%d err=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "free mode active") {
		t.Fatalf("unexpected activate output: %q", out.String())
	}

	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	store, sErr := config.NewStore(cfgPath)
	if sErr != nil {
		t.Fatalf("NewStore: %v", sErr)
	}
	if !store.Snapshot().ApplySystemProxy {
		t.Fatalf("expected initial ApplySystemProxy=true")
	}

	out.Reset()
	sawRuntime := false
	code := runCLI([]string{"start", "--mode", "pac", "--region", "fi", "--no-system-proxy", "--config", cfgPath}, &out, &errBuf, func(context.Context) {
		if _, err := os.Stat(cliRuntimePath(cfgPath)); err == nil {
			sawRuntime = true
		}
	})
	if code != 0 || !sawRuntime {
		t.Fatalf("start lifecycle failed: code=%d sawRuntime=%v err=%s", code, sawRuntime, errBuf.String())
	}
	if _, err := os.Stat(cliRuntimePath(cfgPath)); !os.IsNotExist(err) {
		t.Fatalf("expected runtime.json to be cleaned up on exit, err=%v", err)
	}
	reloaded, rErr := config.NewStore(cfgPath)
	if rErr != nil {
		t.Fatalf("reload config.json: %v", rErr)
	}
	if !reloaded.Snapshot().ApplySystemProxy {
		t.Fatalf("expected --no-system-proxy not to overwrite ApplySystemProxy=false in config.json")
	}

	out.Reset()
	errBuf.Reset()
	code = runCLI([]string{"start", "--headless", "--config", cfgPath}, &out, &errBuf, func(context.Context) {})
	if code != 0 {
		t.Fatalf("start --headless failed: code=%d err=%s", code, errBuf.String())
	}
	reloadedHeadless, rErr := config.NewStore(cfgPath)
	if rErr != nil || !reloadedHeadless.Snapshot().ApplySystemProxy {
		t.Fatalf("expected --headless not to overwrite config.json ApplySystemProxy, got %+v err=%v", reloadedHeadless.Snapshot(), rErr)
	}
}

func TestCLIDoctorNonSandboxedNonWindowsHealthy(t *testing.T) {
	t.Setenv("PIXEL_TEST_LOCAL_SANDBOX", "")

	pacSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/proxy.pac" {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("function FindProxyForURL(u,h){return 'DIRECT';}"))
			return
		}
		http.NotFound(w, r)
	}))
	defer pacSrv.Close()
	_, portStr, _ := net.SplitHostPort(pacSrv.Listener.Addr().String())
	port, _ := strconv.Atoi(portStr)

	geoSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte("<p>Country version: Sweden</p>"))
	}))
	defer geoSrv.Close()

	rep := diag.RunSymptomProbes(t.Context(), "antigravity", "", diag.ProbeInputs{
		EngineState:         "connected",
		PACPort:             port,
		HTTPProxyPort:       port,
		ApplySystemProxy:    true,
		SystemAutoConfigURL: "",
		AGLSProxyEnv:        "",
		ActiveRegion:        "FI",
		AvailableRegions:    []string{"auto", "FI", "NL"},
		LiveProbeHooks: &diag.LiveProbeHooks{
			ForeignTUN: func() (string, bool) { return "", false },
			LocalHygiene: func() ([]string, string, int, string, int) {
				return nil, "", 0, "", 0
			},
			DirectNet: func(context.Context) (bool, int64, bool, int64, bool) {
				return true, 10, false, 0, false
			},
			ProxyHTTPGet: func(context.Context, int, string, time.Duration) (int64, int, string, error) {
				return 20, http.StatusOK, "", nil
			},
		},
		GoogleGeoProbeFn: func(ctx context.Context, _ int) diag.GoogleGeoResult {
			resp, err := http.Get(geoSrv.URL + "/terms?hl=en")
			if err != nil {
				return diag.GoogleGeoResult{Err: err}
			}
			_ = resp.Body.Close()
			return diag.GoogleGeoResult{Country: "Sweden", HTTPStatus: resp.StatusCode}
		},
	})
	if rep.RootCauseID != "OK_HEALTHY" || rep.Severity != "ok" {
		t.Fatalf("expected OK_HEALTHY on %s when PIXEL_TEST_LOCAL_SANDBOX is unset, got %s (%s): %+v",
			runtime.GOOS, rep.RootCauseID, rep.Severity, rep.RootCauses)
	}
}
