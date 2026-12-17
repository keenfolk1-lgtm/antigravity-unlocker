//go:build windows

package core

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCodexMSIXParsingAndManifest(t *testing.T) {
	t.Run("parsePFNFromPackageFullName", func(t *testing.T) {
		tests := []struct {
			name string
			in   string
			want string
		}{
			{name: "standard x64 store package", in: "OpenAI.Codex_26.305.950.0_x64__2p2nqsd0c76g0", want: "OpenAI.Codex_2p2nqsd0c76g0"},
			{name: "arm64 store package", in: "OpenAI.Codex_1.2.3.4_arm64__2p2nqsd0c76g0", want: "OpenAI.Codex_2p2nqsd0c76g0"},
			{name: "unrelated package", in: "Microsoft.WindowsTerminal_1.20.0_x64__8wekyb3d8bbwe", want: ""},
			{name: "empty input", in: "", want: ""},
		}
		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				if got := parsePFNFromPackageFullName(tt.in); got != tt.want {
					t.Fatalf("parsePFNFromPackageFullName(%q) = %q, want %q", tt.in, got, tt.want)
				}
			})
		}
	})

	t.Run("extractCodexPackageDirFromPath", func(t *testing.T) {
		img := `C:\Program Files\WindowsApps\OpenAI.Codex_26.305.950.0_x64__2p2nqsd0c76g0\app\Codex.exe`
		dir, pfn := extractCodexPackageDirFromPath(img)
		if dir != `C:\Program Files\WindowsApps\OpenAI.Codex_26.305.950.0_x64__2p2nqsd0c76g0` {
			t.Fatalf("unexpected pkgDir: %q", dir)
		}
		if pfn != "OpenAI.Codex_2p2nqsd0c76g0" {
			t.Fatalf("unexpected pfn: %q", pfn)
		}
	})

	t.Run("parseAppxManifestAppID", func(t *testing.T) {
		dir := t.TempDir()
		manifest := filepath.Join(dir, "AppxManifest.xml")
		xmlBody := `<?xml version="1.0" encoding="utf-8"?>
<Package xmlns="http://schemas.microsoft.com/appx/manifest/foundation/windows10">
  <Applications>
    <Application Id="CodexDesktopApp" Executable="app\Codex.exe" />
  </Applications>
</Package>`
		if err := os.WriteFile(manifest, []byte(xmlBody), 0o600); err != nil {
			t.Fatalf("write manifest: %v", err)
		}
		if got := parseAppxManifestAppID(manifest); got != "CodexDesktopApp" {
			t.Fatalf("parseAppxManifestAppID = %q, want CodexDesktopApp", got)
		}
		if got := parseAppxManifestAppID(filepath.Join(dir, "missing.xml")); got != "App" {
			t.Fatalf("fallback AppID = %q, want App", got)
		}
	})
}

func TestShouldStopCodexProcessProtectsUnrelatedCLI(t *testing.T) {
	target := CodexTarget{
		Kind:       "exe",
		ExePath:    `C:\Users\dev\AppData\Local\Programs\Codex\Codex.exe`,
		InstallDir: `C:\Users\dev\AppData\Local\Programs\Codex`,
	}
	tests := []struct {
		name string
		proc runningWindowsProc
		want bool
	}{
		{
			name: "stops desktop Codex.exe",
			proc: runningWindowsProc{pid: 101, exeName: "Codex.exe", imgPath: target.ExePath},
			want: true,
		},
		{
			name: "stops bundled helper inside install dir",
			proc: runningWindowsProc{pid: 102, exeName: "codex-app-server.exe", imgPath: `C:\Users\dev\AppData\Local\Programs\Codex\resources\codex-app-server.exe`},
			want: true,
		},
		{
			name: "stops WindowsApps Store Codex process",
			proc: runningWindowsProc{pid: 103, exeName: "Codex.exe", imgPath: `C:\Program Files\WindowsApps\OpenAI.Codex_26.305.950.0_x64__2p2nqsd0c76g0\app\Codex.exe`},
			want: true,
		},
		{
			name: "never stops standalone npm CLI codex.exe",
			proc: runningWindowsProc{pid: 104, exeName: "codex.exe", imgPath: `C:\Users\dev\AppData\Roaming\npm\node_modules\@openai\codex\bin\codex.exe`},
			want: false,
		},
		{
			name: "never stops cargo CLI codex.exe",
			proc: runningWindowsProc{pid: 105, exeName: "codex.exe", imgPath: `C:\Users\dev\.cargo\bin\codex.exe`},
			want: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := shouldStopCodexProcess(tt.proc, target); got != tt.want {
				t.Fatalf("shouldStopCodexProcess(%+v) = %v, want %v", tt.proc, got, tt.want)
			}
		})
	}
}

func TestCodexManagedEnvFileLifecycle(t *testing.T) {
	dir := t.TempDir()
	envPath := filepath.Join(dir, ".codex", ".env")

	codexHooksMu.Lock()
	origEnvPath := codexEnvPathHook
	codexEnvPathHook = func() (string, error) { return envPath, nil }
	codexHooksMu.Unlock()
	t.Cleanup(func() {
		codexHooksMu.Lock()
		codexEnvPathHook = origEnvPath
		codexHooksMu.Unlock()
	})

	t.Run("UpdateActiveCodexProxyEnvPort is a no-op when file does not exist", func(t *testing.T) {
		if err := UpdateActiveCodexProxyEnvPort(17890); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if _, err := os.Stat(envPath); !os.IsNotExist(err) {
			t.Fatalf("expected .env not to be created unprompted, stat err=%v", err)
		}
	})

	t.Run("Sync creates managed block and Cleanup deletes empty file", func(t *testing.T) {
		gotPath, err := SyncCodexProxyEnvFile("http://127.0.0.1:17890")
		if err != nil {
			t.Fatalf("SyncCodexProxyEnvFile: %v", err)
		}
		if gotPath != envPath {
			t.Fatalf("got path %q, want %q", gotPath, envPath)
		}
		raw, err := os.ReadFile(envPath)
		if err != nil {
			t.Fatalf("read env: %v", err)
		}
		s := string(raw)
		for _, want := range []string{
			codexEnvBeginMarker,
			"HTTP_PROXY=http://127.0.0.1:17890",
			"HTTPS_PROXY=http://127.0.0.1:17890",
			"NODE_USE_ENV_PROXY=1",
			codexEnvEndMarker,
		} {
			if !strings.Contains(s, want) {
				t.Fatalf("expected %q in .env, got:\n%s", want, s)
			}
		}

		if err := UpdateActiveCodexProxyEnvPort(18123); err != nil {
			t.Fatalf("UpdateActiveCodexProxyEnvPort: %v", err)
		}
		raw2, _ := os.ReadFile(envPath)
		if !strings.Contains(string(raw2), "HTTPS_PROXY=http://127.0.0.1:18123") ||
			strings.Contains(string(raw2), "17890") {
			t.Fatalf("expected updated port 18123 without old port, got:\n%s", string(raw2))
		}

		if err := CleanupCodexProxyEnvFile(); err != nil {
			t.Fatalf("CleanupCodexProxyEnvFile: %v", err)
		}
		if _, err := os.Stat(envPath); !os.IsNotExist(err) {
			t.Fatalf("expected empty managed-only .env to be deleted, stat err=%v", err)
		}
	})

	t.Run("Preserves user lines on Sync and Cleanup", func(t *testing.T) {
		if err := os.MkdirAll(filepath.Dir(envPath), 0o700); err != nil {
			t.Fatalf("mkdir: %v", err)
		}
		userOrig := "OPENAI_ORG=org-123\nCUSTOM_FLAG=true\n"
		if err := os.WriteFile(envPath, []byte(userOrig), 0o600); err != nil {
			t.Fatalf("write user .env: %v", err)
		}

		// Cleanup must not touch user-only .env
		if err := CleanupCodexProxyEnvFile(); err != nil {
			t.Fatalf("Cleanup user-only: %v", err)
		}
		rawBefore, _ := os.ReadFile(envPath)
		if string(rawBefore) != userOrig {
			t.Fatalf("user-only .env was modified: %q", string(rawBefore))
		}

		if _, err := SyncCodexProxyEnvFile("http://127.0.0.1:17890"); err != nil {
			t.Fatalf("Sync with user lines: %v", err)
		}
		rawMid, _ := os.ReadFile(envPath)
		if !strings.Contains(string(rawMid), "OPENAI_ORG=org-123") || !strings.Contains(string(rawMid), "HTTPS_PROXY=http://127.0.0.1:17890") {
			t.Fatalf("expected both user lines and managed block, got:\n%s", string(rawMid))
		}

		if err := CleanupCodexProxyEnvFile(); err != nil {
			t.Fatalf("Cleanup with user lines: %v", err)
		}
		rawAfter, err := os.ReadFile(envPath)
		if err != nil {
			t.Fatalf("read after cleanup: %v", err)
		}
		if string(rawAfter) != userOrig {
			t.Fatalf("expected exact user lines preserved, got %q, want %q", string(rawAfter), userOrig)
		}
	})

	t.Run("SyncCodexProxyEnvIfInstalled skips missing Codex and syncs existing ~/.codex", func(t *testing.T) {
		freshDir := t.TempDir()
		freshEnv := filepath.Join(freshDir, ".codex", ".env")

		codexHooksMu.Lock()
		origDisc := codexDiscoverHook
		origEnv := codexEnvPathHook
		origLB := codexLoopbackHook
		codexDiscoverHook = func() CodexTarget { return CodexTarget{} }
		codexEnvPathHook = func() (string, error) { return freshEnv, nil }
		codexLoopbackHook = func(string) error { return nil }
		codexHooksMu.Unlock()
		t.Cleanup(func() {
			codexHooksMu.Lock()
			codexDiscoverHook = origDisc
			codexEnvPathHook = origEnv
			codexLoopbackHook = origLB
			codexHooksMu.Unlock()
		})

		synced, err := SyncCodexProxyEnvIfInstalled(17890)
		if err != nil || synced {
			t.Fatalf("expected no-op when Codex absent, synced=%v err=%v", synced, err)
		}
		if _, err := os.Stat(freshEnv); !os.IsNotExist(err) {
			t.Fatalf("expected no .env created when Codex absent")
		}

		if err := os.MkdirAll(filepath.Dir(freshEnv), 0o700); err != nil {
			t.Fatalf("mkdir .codex: %v", err)
		}
		synced, err = SyncCodexProxyEnvIfInstalled(17890)
		if err != nil || !synced {
			t.Fatalf("expected sync when .codex dir exists, synced=%v err=%v", synced, err)
		}
		raw, err := os.ReadFile(freshEnv)
		if err != nil || !strings.Contains(string(raw), "HTTPS_PROXY=http://127.0.0.1:17890") {
			t.Fatalf("expected managed proxy block, err=%v raw=%q", err, string(raw))
		}
	})
}

func TestRelaunchCodexInTunnelStandaloneAndMSIX(t *testing.T) {
	t.Run("rejects invalid port", func(t *testing.T) {
		if _, err := RelaunchCodexInTunnel(0); err == nil {
			t.Fatal("expected error for port 0")
		}
		if _, err := RelaunchCodexInTunnel(70000); err == nil {
			t.Fatal("expected error for port 70000")
		}
	})

	t.Run("standalone exe stops first, syncs .env, and spawns with proxy args and env", func(t *testing.T) {
		dir := t.TempDir()
		envPath := filepath.Join(dir, ".codex", ".env")
		exePath := filepath.Join(dir, "Codex.exe")
		if err := os.WriteFile(exePath, []byte("MZ"), 0o600); err != nil {
			t.Fatalf("write exe: %v", err)
		}

		var order []string
		var gotSpawn codexSpawnRequest

		codexHooksMu.Lock()
		origDiscover := codexDiscoverHook
		origStop := codexStopHook
		origSpawn := codexSpawnHook
		origEnvPath := codexEnvPathHook
		origLoopback := codexLoopbackHook
		codexDiscoverHook = func() CodexTarget {
			return CodexTarget{Kind: "exe", ExePath: exePath, InstallDir: dir}
		}
		codexStopHook = func(CodexTarget) { order = append(order, "stop") }
		codexEnvPathHook = func() (string, error) { return envPath, nil }
		codexLoopbackHook = func(string) error { order = append(order, "loopback"); return nil }
		codexSpawnHook = func(req codexSpawnRequest) error {
			order = append(order, "spawn")
			gotSpawn = req
			return nil
		}
		codexHooksMu.Unlock()
		t.Cleanup(func() {
			codexHooksMu.Lock()
			codexDiscoverHook = origDiscover
			codexStopHook = origStop
			codexSpawnHook = origSpawn
			codexEnvPathHook = origEnvPath
			codexLoopbackHook = origLoopback
			codexHooksMu.Unlock()
		})

		res, err := RelaunchCodexInTunnel(17890)
		if err != nil {
			t.Fatalf("RelaunchCodexInTunnel: %v", err)
		}
		if res.LaunchKind != "exe" || res.ProxyURL != "http://127.0.0.1:17890" || res.EnvFilePath != envPath {
			t.Fatalf("unexpected result: %+v", res)
		}
		if strings.Join(order, ",") != "stop,spawn" {
			t.Fatalf("unexpected call order: %v", order)
		}
		wantArgs := "--proxy-server=http://127.0.0.1:17890,--disable-quic"
		if strings.Join(gotSpawn.Args, ",") != wantArgs {
			t.Fatalf("spawn args = %v, want %s", gotSpawn.Args, wantArgs)
		}
		envMap := make(map[string]string)
		for _, kv := range gotSpawn.Env {
			if k, v, ok := strings.Cut(kv, "="); ok {
				envMap[strings.ToUpper(k)] = v
			}
		}
		for k, want := range map[string]string{
			"HTTP_PROXY":         "http://127.0.0.1:17890",
			"HTTPS_PROXY":        "http://127.0.0.1:17890",
			"NODE_USE_ENV_PROXY": "1",
		} {
			if envMap[k] != want {
				t.Fatalf("env %s = %q, want %q", k, envMap[k], want)
			}
		}
		rawEnv, err := os.ReadFile(envPath)
		if err != nil || !strings.Contains(string(rawEnv), "HTTPS_PROXY=http://127.0.0.1:17890") {
			t.Fatalf("expected managed .env written, err=%v content=%q", err, string(rawEnv))
		}
	})

	t.Run("MSIX package calls loopback hook and launches via AUMID", func(t *testing.T) {
		dir := t.TempDir()
		envPath := filepath.Join(dir, ".codex", ".env")
		var gotPFN string
		var gotSpawn codexSpawnRequest

		codexHooksMu.Lock()
		origDiscover := codexDiscoverHook
		origStop := codexStopHook
		origSpawn := codexSpawnHook
		origEnvPath := codexEnvPathHook
		origLoopback := codexLoopbackHook
		codexDiscoverHook = func() CodexTarget {
			return CodexTarget{
				Kind:              "msix",
				PackageFamilyName: "OpenAI.Codex_2p2nqsd0c76g0",
				AppUserModelID:    "OpenAI.Codex_2p2nqsd0c76g0!App",
				InstallDir:        `C:\Program Files\WindowsApps\OpenAI.Codex_26.305.950.0_x64__2p2nqsd0c76g0`,
			}
		}
		codexStopHook = func(CodexTarget) {}
		codexEnvPathHook = func() (string, error) { return envPath, nil }
		codexLoopbackHook = func(pfn string) error { gotPFN = pfn; return nil }
		codexSpawnHook = func(req codexSpawnRequest) error { gotSpawn = req; return nil }
		codexHooksMu.Unlock()
		t.Cleanup(func() {
			codexHooksMu.Lock()
			codexDiscoverHook = origDiscover
			codexStopHook = origStop
			codexSpawnHook = origSpawn
			codexEnvPathHook = origEnvPath
			codexLoopbackHook = origLoopback
			codexHooksMu.Unlock()
		})

		res, err := RelaunchCodexInTunnel(17890)
		if err != nil {
			t.Fatalf("RelaunchCodexInTunnel MSIX: %v", err)
		}
		if res.LaunchKind != "msix" || gotPFN != "OpenAI.Codex_2p2nqsd0c76g0" {
			t.Fatalf("unexpected MSIX launch: res=%+v pfn=%q", res, gotPFN)
		}
		if gotSpawn.Target.AppUserModelID != "OpenAI.Codex_2p2nqsd0c76g0!App" {
			t.Fatalf("unexpected spawn target: %+v", gotSpawn.Target)
		}
	})
}
