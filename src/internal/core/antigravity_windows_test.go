//go:build windows

package core

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

func resetAntigravityHooksForTest(t *testing.T) {
	t.Helper()
	t.Setenv("PIXEL_TEST_LOCAL_SANDBOX", "1")
	antigravityHooksMu.Lock()
	origList := agListProcsHook
	origDiscExe := agDiscoverExeHook
	origDiscLS := agDiscoverLSBinsHook
	origStopLS := agStopLSForPathHook
	origStopAll := agStopAllHook
	origPatchAll := agPatchAllHook
	origPatchBins := agPatchBinsHook
	origSetEnv := agSetProxyEnvHook
	origSpawn := agSpawnProcessHook
	origChunk := scanChunkSize
	antigravityHooksMu.Unlock()

	t.Cleanup(func() {
		antigravityHooksMu.Lock()
		agListProcsHook = origList
		agDiscoverExeHook = origDiscExe
		agDiscoverLSBinsHook = origDiscLS
		agStopLSForPathHook = origStopLS
		agStopAllHook = origStopAll
		agPatchAllHook = origPatchAll
		agPatchBinsHook = origPatchBins
		agSetProxyEnvHook = origSetEnv
		agSpawnProcessHook = origSpawn
		scanChunkSize = origChunk
		antigravityHooksMu.Unlock()
	})
}

func TestAntigravityPatchP1AndTiersIdempotent(t *testing.T) {
	resetAntigravityHooksForTest(t)

	binPath := filepath.Join(t.TempDir(), "language_server.exe")
	payload := []byte("MZ\x90\x00header---ineligible_tiers---middle---ineligibleTiers---tail---HTTPS_PROXYhttps_proxy---end")
	if err := os.WriteFile(binPath, payload, 0644); err != nil {
		t.Fatalf("write temp bin: %v", err)
	}

	tiersOK, proxyOK, patchedNow, detail, err := PatchSingleLanguageServerBinary(binPath)
	if err != nil {
		t.Fatalf("first patch failed: %v (detail=%s)", err, detail)
	}
	if !tiersOK || !proxyOK || !patchedNow {
		t.Fatalf("expected tiersOK=true proxyOK=true patchedNow=true, got %v %v %v (detail=%s)", tiersOK, proxyOK, patchedNow, detail)
	}
	if !strings.Contains(detail, "P1") {
		t.Fatalf("expected P1 tag in detail, got %q", detail)
	}

	patchedBytes, err := os.ReadFile(binPath)
	if err != nil {
		t.Fatalf("read patched bin: %v", err)
	}
	if len(patchedBytes) != len(payload) {
		t.Fatalf("binary length changed: got %d want %d", len(patchedBytes), len(payload))
	}
	if bytes.Contains(patchedBytes, patTiers1) || bytes.Contains(patchedBytes, patTiers2) || bytes.Contains(patchedBytes, patProxyP1) {
		t.Fatalf("unpatched patterns remain in binary: %q", string(patchedBytes))
	}
	if !bytes.Contains(patchedBytes, repTiers1) || !bytes.Contains(patchedBytes, repTiers2) || !bytes.Contains(patchedBytes, repProxyP1) {
		t.Fatalf("expected patched replacements missing: %q", string(patchedBytes))
	}

	stBefore, err := os.Stat(binPath)
	if err != nil {
		t.Fatalf("stat before idempotent pass: %v", err)
	}
	time.Sleep(20 * time.Millisecond)

	// Second pass must be completely idempotent and leave file untouched.
	tiersOK2, proxyOK2, patchedNow2, detail2, err2 := PatchSingleLanguageServerBinary(binPath)
	if err2 != nil {
		t.Fatalf("second patch failed: %v", err2)
	}
	if !tiersOK2 || !proxyOK2 || patchedNow2 {
		t.Fatalf("expected idempotent verified untouched result, got tiers=%v proxy=%v patchedNow=%v detail=%q", tiersOK2, proxyOK2, patchedNow2, detail2)
	}
	stAfter, err := os.Stat(binPath)
	if err != nil {
		t.Fatalf("stat after idempotent pass: %v", err)
	}
	if !stBefore.ModTime().Equal(stAfter.ModTime()) {
		t.Fatalf("expected mtime unchanged on already-patched binary")
	}
}

func TestAntigravityPatchP2UpgradeFromTiersOnly(t *testing.T) {
	resetAntigravityHooksForTest(t)

	binPath := filepath.Join(t.TempDir(), "language_server.exe")
	payload := []byte("stub---inexigible_tiers---pad---retry-afterHTTPS_PROXY---mid---retry-afterhttps_proxy---end")
	if err := os.WriteFile(binPath, payload, 0644); err != nil {
		t.Fatalf("write temp bin: %v", err)
	}

	tiersOK, proxyOK, patchedNow, detail, err := PatchSingleLanguageServerBinary(binPath)
	if err != nil {
		t.Fatalf("P2 patch failed: %v", err)
	}
	if !tiersOK || !proxyOK || !patchedNow {
		t.Fatalf("expected full P2 patch success, got tiers=%v proxy=%v patchedNow=%v detail=%q", tiersOK, proxyOK, patchedNow, detail)
	}
	if !strings.Contains(detail, "P2") || !strings.Contains(detail, "АВТО-ПАТЧ ПРОКСИ") {
		t.Fatalf("expected P2 proxy upgrade detail, got %q", detail)
	}

	got, err := os.ReadFile(binPath)
	if err != nil {
		t.Fatalf("read patched bin: %v", err)
	}
	if !bytes.Contains(got, repProxyP2a) || !bytes.Contains(got, repProxyP2b) {
		t.Fatalf("expected P2 replacements in binary, got %q", string(got))
	}
	if bytes.Contains(got, patProxyP2a) || bytes.Contains(got, patProxyP2b) {
		t.Fatalf("unpatched P2 patterns remain: %q", string(got))
	}
}

func TestAntigravityPatchP3ContextAndBoundaries(t *testing.T) {
	resetAntigravityHooksForTest(t)

	binPath := filepath.Join(t.TempDir(), "language_server.exe")
	var buf bytes.Buffer
	buf.WriteString("ineligible_tiers\x00")
	// False positives near anchor (disallowed adjacent bytes: '_', '=', '2'):
	buf.WriteString("HTTP_PROXY\x00MY_HTTPS_PROXY\x00HTTPS_PROXY=http://bad\x00HTTPS_PROXY2\x00")
	// Valid P3 upper & lower near HTTP_PROXY / NO_PROXY:
	buf.WriteString("\x00HTTP_PROXY\x00\x00HTTPS_PROXY\x00\x00NO_PROXY\x00\"https_proxy\"\x00")
	// Isolated HTTPS_PROXY far (>512 bytes) from any anchor:
	buf.Write(bytes.Repeat([]byte{'.'}, 700))
	buf.WriteString("\x00HTTPS_PROXY\x00")
	buf.Write(bytes.Repeat([]byte{'.'}, 700))

	if err := os.WriteFile(binPath, buf.Bytes(), 0644); err != nil {
		t.Fatalf("write temp bin: %v", err)
	}

	tiersOK, proxyOK, patchedNow, detail, err := PatchSingleLanguageServerBinary(binPath)
	if err != nil {
		t.Fatalf("P3 patch failed: %v", err)
	}
	if !tiersOK || !proxyOK || !patchedNow {
		t.Fatalf("expected P3 patch success, got tiers=%v proxy=%v patchedNow=%v detail=%q", tiersOK, proxyOK, patchedNow, detail)
	}
	if !strings.Contains(detail, "P3") {
		t.Fatalf("expected P3 tag in detail, got %q", detail)
	}

	got, err := os.ReadFile(binPath)
	if err != nil {
		t.Fatalf("read patched bin: %v", err)
	}
	// Valid P3 hits were patched:
	if !bytes.Contains(got, []byte("\x00HTTP_PROXY\x00\x00AG_LS_PROXY\x00\x00NO_PROXY\x00\"ag_ls_proxy\"\x00")) {
		t.Fatalf("expected valid P3 occurrences to be patched")
	}
	// Disallowed boundary occurrences were NOT touched:
	for _, untouched := range []string{"MY_HTTPS_PROXY", "HTTPS_PROXY=http://bad", "HTTPS_PROXY2"} {
		if !bytes.Contains(got, []byte(untouched)) {
			t.Fatalf("disallowed P3 false positive %q was unexpectedly modified", untouched)
		}
	}
	// Far isolated HTTPS_PROXY (>512B from anchors) was NOT touched:
	farNeedle := append(bytes.Repeat([]byte{'.'}, 20), []byte("\x00HTTPS_PROXY\x00")...)
	if !bytes.Contains(got, farNeedle) {
		t.Fatalf("isolated HTTPS_PROXY >512B from anchors was unexpectedly modified")
	}
}

func TestAntigravityPatchAlreadyPatchedSkipsProxy(t *testing.T) {
	resetAntigravityHooksForTest(t)

	binPath := filepath.Join(t.TempDir(), "language_server.exe")
	payload := []byte("inexigibleTiers---AG_LS_PROXY---other-HTTPS_PROXYhttps_proxy---end")
	if err := os.WriteFile(binPath, payload, 0644); err != nil {
		t.Fatalf("write temp bin: %v", err)
	}

	tiersOK, proxyOK, patchedNow, _, err := PatchSingleLanguageServerBinary(binPath)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !tiersOK || !proxyOK || patchedNow {
		t.Fatalf("expected already-patched binary to skip proxy patch: tiers=%v proxy=%v patchedNow=%v", tiersOK, proxyOK, patchedNow)
	}
	got, _ := os.ReadFile(binPath)
	if !bytes.Equal(got, payload) {
		t.Fatalf("already-patched binary was modified unexpectedly")
	}
}

func TestAntigravityPatchChunkBoundaryStraddling(t *testing.T) {
	resetAntigravityHooksForTest(t)
	scanChunkSize = 128 // force tight chunk boundaries

	binPath := filepath.Join(t.TempDir(), "language_server.exe")
	var buf bytes.Buffer
	// Place ineligible_tiers straddling byte 128:
	buf.Write(bytes.Repeat([]byte{'A'}, 120))
	buf.Write(patTiers1) // spans [120..136)
	// Place ineligibleTiers straddling byte 256:
	buf.Write(bytes.Repeat([]byte{'B'}, 250-buf.Len()))
	buf.Write(patTiers2) // spans [250..265)
	// Place P1 straddling byte 384:
	buf.Write(bytes.Repeat([]byte{'C'}, 375-buf.Len()))
	buf.Write(patProxyP1) // spans [375..397)
	buf.Write(bytes.Repeat([]byte{'D'}, 50))

	if err := os.WriteFile(binPath, buf.Bytes(), 0644); err != nil {
		t.Fatalf("write temp bin: %v", err)
	}

	tiersOK, proxyOK, patchedNow, detail, err := PatchSingleLanguageServerBinary(binPath)
	if err != nil || !tiersOK || !proxyOK || !patchedNow {
		t.Fatalf("boundary straddling patch failed: tiers=%v proxy=%v patchedNow=%v err=%v detail=%q", tiersOK, proxyOK, patchedNow, err, detail)
	}
	got, _ := os.ReadFile(binPath)
	if bytes.Contains(got, patTiers1) || bytes.Contains(got, patTiers2) || bytes.Contains(got, patProxyP1) {
		t.Fatalf("chunk-boundary pattern missed")
	}
	if !bytes.Contains(got, repTiers1) || !bytes.Contains(got, repTiers2) || !bytes.Contains(got, repProxyP1) {
		t.Fatalf("chunk-boundary replacement missing")
	}
}

func TestAntigravityPatchLockedFileFallback(t *testing.T) {
	resetAntigravityHooksForTest(t)

	dir := t.TempDir()
	binPath := filepath.Join(dir, "language_server.exe")
	payload := []byte("MZ---ineligible_tiers---HTTPS_PROXYhttps_proxy---locked-test")
	if err := os.WriteFile(binPath, payload, 0644); err != nil {
		t.Fatalf("write temp bin: %v", err)
	}

	// Simulate Windows executable image lock: FILE_SHARE_READ | FILE_SHARE_DELETE (NO FILE_SHARE_WRITE).
	// Direct O_RDWR open fails with ERROR_SHARING_VIOLATION while rename to .old succeeds.
	pathUTF16, err := syscall.UTF16PtrFromString(binPath)
	if err != nil {
		t.Fatalf("utf16: %v", err)
	}
	hLock, err := windows.CreateFile(
		pathUTF16,
		windows.GENERIC_READ,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_DELETE,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_ATTRIBUTE_NORMAL,
		0,
	)
	if err != nil {
		t.Fatalf("CreateFile lock handle: %v", err)
	}
	defer windows.CloseHandle(hLock)

	tiersOK, proxyOK, patchedNow, detail, pErr := PatchSingleLanguageServerBinary(binPath)
	if pErr != nil || !tiersOK || !proxyOK || !patchedNow {
		t.Fatalf("locked fallback patch failed: tiers=%v proxy=%v patchedNow=%v err=%v detail=%q", tiersOK, proxyOK, patchedNow, pErr, detail)
	}

	got, err := os.ReadFile(binPath)
	if err != nil {
		t.Fatalf("read replaced bin: %v", err)
	}
	if !bytes.Contains(got, repTiers1) || !bytes.Contains(got, repProxyP1) {
		t.Fatalf("replaced binary missing expected patches: %q", string(got))
	}
}

func TestAntigravityDiscoveryDedupeCaseInsensitive(t *testing.T) {
	resetAntigravityHooksForTest(t)

	root := t.TempDir()
	localApp := filepath.Join(root, "LocalAppData")
	progFiles := filepath.Join(root, "ProgramFiles")
	t.Setenv("LOCALAPPDATA", localApp)
	t.Setenv("ProgramFiles", progFiles)

	agDir := filepath.Join(localApp, "Programs", "antigravity")
	lsBinDir := filepath.Join(agDir, "resources", "bin")
	if err := os.MkdirAll(lsBinDir, 0755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	agExe := filepath.Join(agDir, "Antigravity.exe")
	lsExe := filepath.Join(lsBinDir, "language_server.exe")
	lsOld := filepath.Join(lsBinDir, "language_server.exe.old")
	for _, p := range []string{agExe, lsExe, lsOld} {
		if err := os.WriteFile(p, []byte("stub"), 0644); err != nil {
			t.Fatalf("write %s: %v", p, err)
		}
	}

	// Mock running process list with uppercase variant of same path to verify case-insensitive dedupe.
	antigravityHooksMu.Lock()
	agListProcsHook = func() []runningWindowsProc {
		return []runningWindowsProc{
			{pid: 4242, exeName: "Antigravity.exe", imgPath: strings.ToUpper(agExe)},
			{pid: 4243, exeName: "language_server.exe", imgPath: strings.ToUpper(lsExe)},
		}
	}
	antigravityHooksMu.Unlock()

	foundExe := DiscoverAntigravityExePath()
	if !strings.EqualFold(foundExe, agExe) {
		t.Fatalf("DiscoverAntigravityExePath = %q, want %q", foundExe, agExe)
	}

	bins := DiscoverAntigravityLanguageServerBinaries()
	if len(bins) != 1 {
		t.Fatalf("expected exactly 1 deduped language_server binary, got %d: %v", len(bins), bins)
	}
	if !strings.EqualFold(bins[0], lsExe) {
		t.Fatalf("expected %q, got %q", lsExe, bins[0])
	}
}

func TestAntigravityRelaunchInTunnelMocked(t *testing.T) {
	resetAntigravityHooksForTest(t)

	// 1. Invalid port validation
	if _, err := RelaunchAntigravityInTunnel(0); err == nil {
		t.Fatalf("expected error for port 0")
	}
	if _, err := RelaunchAntigravityInTunnel(70000); err == nil {
		t.Fatalf("expected error for port 70000")
	}

	// 2. Missing Antigravity.exe returns clear Russian error
	antigravityHooksMu.Lock()
	agDiscoverExeHook = func() string { return "" }
	antigravityHooksMu.Unlock()
	if _, err := RelaunchAntigravityInTunnel(17890); err == nil || !strings.Contains(err.Error(), "Antigravity.exe не найден") {
		t.Fatalf("expected clear Russian missing-exe error, got %v", err)
	}

	// 3. Full mocked relaunch verifies call order, args, working dir, and deduplicated env
	agDir := t.TempDir()
	agExe := filepath.Join(agDir, "Antigravity.exe")
	if err := os.WriteFile(agExe, []byte("stub"), 0644); err != nil {
		t.Fatalf("write dummy Antigravity.exe: %v", err)
	}

	t.Setenv("https_proxy", "http://stale-proxy:9999")
	t.Setenv("AG_LS_PROXY", "http://127.0.0.1:1111")

	var steps []string
	var envWritten string
	var capturedSpawn agSpawnRequest

	antigravityHooksMu.Lock()
	agDiscoverExeHook = func() string { return agExe }
	agListProcsHook = func() []runningWindowsProc { return nil }
	agStopAllHook = func(targetDir string) {
		if targetDir != agDir {
			t.Errorf("stopAll targetDir = %q, want %q", targetDir, agDir)
		}
		steps = append(steps, "stop")
	}
	agPatchBinsHook = func(bins []string) AntigravityPatchResult {
		steps = append(steps, "patch")
		return AntigravityPatchResult{
			FoundBinaries: 1,
			PatchedCount:  1,
			VerifiedCount: 1,
			Details:       []string{"[АВТО-ПАТЧ] language_server.exe: OK"},
		}
	}
	agSetProxyEnvHook = func(proxyURL string) error {
		steps = append(steps, "setenv")
		envWritten = proxyURL
		return nil
	}
	agSpawnProcessHook = func(req agSpawnRequest) error {
		steps = append(steps, "spawn")
		capturedSpawn = req
		return nil
	}
	antigravityHooksMu.Unlock()

	res, err := RelaunchAntigravityInTunnel(17890)
	if err != nil {
		t.Fatalf("RelaunchAntigravityInTunnel failed: %v", err)
	}
	if res.ExePath != agExe || res.ProxyURL != "http://127.0.0.1:17890" || !res.Patched {
		t.Fatalf("unexpected relaunch result: %+v", res)
	}
	if strings.Join(steps, "->") != "stop->patch->setenv->spawn" {
		t.Fatalf("unexpected execution order: %v", steps)
	}
	if envWritten != "http://127.0.0.1:17890" {
		t.Fatalf("SetAntigravityProxyEnv got %q", envWritten)
	}
	if capturedSpawn.ExePath != agExe || capturedSpawn.Dir != agDir {
		t.Fatalf("spawn exe/dir mismatch: exe=%q dir=%q", capturedSpawn.ExePath, capturedSpawn.Dir)
	}
	wantArgs := []string{"--proxy-server=http://127.0.0.1:17890", "--disable-quic"}
	if strings.Join(capturedSpawn.Args, "|") != strings.Join(wantArgs, "|") {
		t.Fatalf("spawn args = %v, want %v", capturedSpawn.Args, wantArgs)
	}

	envMap := make(map[string][]string)
	for _, entry := range capturedSpawn.Env {
		k, v, ok := strings.Cut(entry, "=")
		if !ok {
			continue
		}
		kl := strings.ToLower(k)
		envMap[kl] = append(envMap[kl], k+"="+v)
	}
	for k, wantVal := range map[string]string{
		"ag_ls_proxy": "AG_LS_PROXY=http://127.0.0.1:17890",
		"https_proxy": "HTTPS_PROXY=http://127.0.0.1:17890",
		"http_proxy":  "HTTP_PROXY=http://127.0.0.1:17890",
		"no_proxy":    "NO_PROXY=localhost,127.0.0.1,::1,*.ru,*.su,*.pixelstore.space",
	} {
		vals := envMap[k]
		if len(vals) != 1 || vals[0] != wantVal {
			t.Fatalf("env %s = %v, want single [%q]", k, vals, wantVal)
		}
	}
	if len(envMap["path"]) == 0 {
		t.Fatalf("expected inherited PATH in spawned process env")
	}
}

func TestAntigravityPatchAllAggregationAndMissingBinary(t *testing.T) {
	resetAntigravityHooksForTest(t)

	// Case 1: No binaries discovered
	antigravityHooksMu.Lock()
	agDiscoverLSBinsHook = func() []string { return nil }
	antigravityHooksMu.Unlock()
	emptyRes := PatchAntigravityLanguageServer()
	if emptyRes.FoundBinaries != 0 || emptyRes.PatchedCount != 0 || emptyRes.VerifiedCount != 0 || len(emptyRes.Details) == 0 {
		t.Fatalf("unexpected empty patch result: %+v", emptyRes)
	}

	// Case 2: Multiple binaries (one fresh P1+tiers, one already verified)
	dir := t.TempDir()
	b1 := filepath.Join(dir, "language_server.exe")
	b2 := filepath.Join(dir, "language_server_windows_x64.exe")
	if err := os.WriteFile(b1, []byte("ineligible_tiers---HTTPS_PROXYhttps_proxy"), 0644); err != nil {
		t.Fatalf("write b1: %v", err)
	}
	if err := os.WriteFile(b2, []byte("inexigible_tiers---AG_LS_PROXY"), 0644); err != nil {
		t.Fatalf("write b2: %v", err)
	}

	antigravityHooksMu.Lock()
	agDiscoverLSBinsHook = func() []string { return []string{b1, b2} }
	antigravityHooksMu.Unlock()

	res := PatchAntigravityLanguageServer()
	if res.FoundBinaries != 2 || res.PatchedCount != 1 || res.VerifiedCount != 2 || len(res.Details) != 2 {
		t.Fatalf("unexpected multi-binary patch result: %+v", res)
	}

	// Missing binary returns non-nil error
	tiersOK, proxyOK, patchedNow, _, err := PatchSingleLanguageServerBinary(filepath.Join(dir, "does_not_exist.exe"))
	if err == nil || tiersOK || proxyOK || patchedNow {
		t.Fatalf("expected error for missing binary, got tiers=%v proxy=%v patched=%v err=%v", tiersOK, proxyOK, patchedNow, err)
	}
}

func TestAntigravityRelaunchCustomDirPatchesAfterStop(t *testing.T) {
	resetAntigravityHooksForTest(t)

	// Point standard roots to an empty temp dir so ONLY the custom install dir exists.
	emptyBase := t.TempDir()
	localApp := filepath.Join(emptyBase, "LocalAppData")
	t.Setenv("LOCALAPPDATA", localApp)
	t.Setenv("ProgramFiles", filepath.Join(emptyBase, "empty_pf"))

	// CLI-06: arbitrary running process path outside candidate install roots must NOT be trusted.
	untrustedDir := filepath.Join(t.TempDir(), "CustomApps", "MyAG")
	if err := os.MkdirAll(untrustedDir, 0755); err != nil {
		t.Fatalf("mkdir untrusted dir: %v", err)
	}
	untrustedExe := filepath.Join(untrustedDir, "Antigravity.exe")
	if err := os.WriteFile(untrustedExe, []byte("stub-ag"), 0644); err != nil {
		t.Fatalf("write untrustedExe: %v", err)
	}
	antigravityHooksMu.Lock()
	agListProcsHook = func() []runningWindowsProc {
		return []runningWindowsProc{{pid: 9000, exeName: "Antigravity.exe", imgPath: untrustedExe}}
	}
	antigravityHooksMu.Unlock()
	if got := DiscoverAntigravityExePath(); got != "" {
		t.Fatalf("CLI-06: expected untrusted path outside install roots rejected, got %q", got)
	}

	customDir := filepath.Join(localApp, "Programs", "Antigravity IDE")
	lsDir := filepath.Join(customDir, "resources", "bin")
	if err := os.MkdirAll(lsDir, 0755); err != nil {
		t.Fatalf("mkdir custom dir: %v", err)
	}
	agExe := filepath.Join(customDir, "Antigravity.exe")
	lsExe := filepath.Join(lsDir, "language_server.exe")
	if err := os.WriteFile(agExe, []byte("stub-ag"), 0644); err != nil {
		t.Fatalf("write agExe: %v", err)
	}
	if err := os.WriteFile(lsExe, []byte("MZ---ineligible_tiers---HTTPS_PROXYhttps_proxy---end"), 0644); err != nil {
		t.Fatalf("write lsExe: %v", err)
	}

	alive := true
	antigravityHooksMu.Lock()
	agListProcsHook = func() []runningWindowsProc {
		if !alive {
			return nil
		}
		return []runningWindowsProc{
			{pid: 9001, exeName: "Antigravity.exe", imgPath: agExe},
			{pid: 9002, exeName: "language_server.exe", imgPath: lsExe},
		}
	}
	agStopAllHook = func(targetDir string) {
		// Simulate killing Antigravity + language_server before patching runs.
		alive = false
	}
	agSpawnProcessHook = func(req agSpawnRequest) error { return nil }
	antigravityHooksMu.Unlock()

	res, err := RelaunchAntigravityInTunnel(17890)
	if err != nil {
		t.Fatalf("RelaunchAntigravityInTunnel custom dir failed: %v", err)
	}
	if !res.Patched {
		t.Fatalf("expected custom-dir sibling language_server.exe to be patched after stopAll, res=%+v", res)
	}

	got, err := os.ReadFile(lsExe)
	if err != nil {
		t.Fatalf("read custom lsExe: %v", err)
	}
	if !bytes.Contains(got, repTiers1) || !bytes.Contains(got, repProxyP1) {
		t.Fatalf("custom-dir language_server.exe was not patched: %q", string(got))
	}
}

func TestAntigravityStopProcessFilterProtectsOtherIDEs(t *testing.T) {
	targetDir := `D:\CustomIDE\MyEditor`
	cases := []struct {
		name string
		proc runningWindowsProc
		want bool
	}{
		{
			name: "windsurf language_server_windows_x64 must not be killed",
			proc: runningWindowsProc{
				pid:     101,
				exeName: "language_server_windows_x64.exe",
				imgPath: `C:\Users\me\AppData\Local\Programs\Windsurf\resources\app\extensions\windsurf\bin\language_server_windows_x64.exe`,
			},
			want: false,
		},
		{
			name: "codeium language_server must not be killed",
			proc: runningWindowsProc{
				pid:     102,
				exeName: "language_server_windows_x64.exe",
				imgPath: `C:\Users\me\.vscode\extensions\codeium.codeium-1.2\dist\language_server_windows_x64.exe`,
			},
			want: false,
		},
		{
			name: "sibling dir prefix MyEditor2 must not be killed",
			proc: runningWindowsProc{
				pid:     103,
				exeName: "language_server.exe",
				imgPath: `D:\CustomIDE\MyEditor2\resources\bin\language_server.exe`,
			},
			want: false,
		},
		{
			name: "target custom dir language_server is killed",
			proc: runningWindowsProc{
				pid:     104,
				exeName: "language_server.exe",
				imgPath: `D:\CustomIDE\MyEditor\resources\bin\language_server.exe`,
			},
			want: true,
		},
		{
			name: "antigravity path language_server is killed",
			proc: runningWindowsProc{
				pid:     105,
				exeName: "language_server_windows_x64.exe",
				imgPath: `C:\Users\me\AppData\Local\Programs\antigravity\resources\bin\language_server_windows_x64.exe`,
			},
			want: true,
		},
		{
			name: "unrelated exe name is never killed",
			proc: runningWindowsProc{
				pid:     106,
				exeName: "PixelTunnel_v4.exe",
				imgPath: `D:\CustomIDE\MyEditor\PixelTunnel_v4.exe`,
			},
			want: false,
		},
	}

	for _, tc := range cases {
		if got := shouldTerminateLanguageServerProc(tc.proc, targetDir); got != tc.want {
			t.Errorf("%s: got %v, want %v", tc.name, got, tc.want)
		}
	}
}

