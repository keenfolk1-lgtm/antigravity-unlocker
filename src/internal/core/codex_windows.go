//go:build windows

package core

import (
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

const (
	codexNoProxy        = "localhost,127.0.0.1,::1,.ru,.su,.by,.xn--p1ai,.pixelstore.space,.local"
	codexEnvBeginMarker = "# BEGIN PIXELTUNNEL PROXY"
	codexEnvEndMarker   = "# END PIXELTUNNEL PROXY"
	codexAppModelKey    = `Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\Repository\Packages`
)

// CodexTarget describes a discovered Windows installation of OpenAI Codex Desktop.
type CodexTarget struct {
	Kind              string // "exe", "alias", or "msix"
	ExePath           string
	PackageFamilyName string
	AppUserModelID    string
	InstallDir        string
}

// CodexRelaunchResult summarizes a relaunch of Codex Desktop routed through the local HTTP proxy.
type CodexRelaunchResult struct {
	ExePath     string
	LaunchKind  string
	ProxyURL    string
	EnvFilePath string
	Details     []string
}

type codexSpawnRequest struct {
	Target   CodexTarget
	ProxyURL string
	Args     []string
	Dir      string
	Env      []string
}

var (
	codexHooksMu         sync.RWMutex
	codexListProcsHook   = listCodexRelatedProcesses
	codexDiscoverHook    = discoverCodexTargetReal
	codexStopHook        = stopCodexDesktopProcessesReal
	codexSpawnHook       = spawnCodexDesktopReal
	codexEnvPathHook     func() (string, error)
	codexLoopbackHook    = ensureCodexLoopbackExemptReal
	codexRegistryFindFn  = discoverCodexMSIXFromRegistry
)

func isCodexDesktopExeName(exeName string) bool {
	low := strings.ToLower(strings.TrimSpace(exeName))
	return low == "codex.exe" || low == "codex-desktop.exe"
}

func isCodexBundledHelperExeName(exeName string) bool {
	low := strings.ToLower(strings.TrimSpace(exeName))
	return isCodexDesktopExeName(low) ||
		low == "codex-app-server.exe" ||
		low == "codex-windows-sandbox.exe" ||
		low == "codex-windows-sandbox-setup.exe"
}

func isLikelyCodexCLIPath(imgPath string) bool {
	low := strings.ToLower(filepath.Clean(strings.TrimSpace(imgPath)))
	if low == "" {
		return false
	}
	for _, marker := range []string{
		`\node_modules\`,
		`\npm\`,
		`\pnpm\`,
		`\yarn\`,
		`\bun\`,
		`\.cargo\`,
		`\scoop\`,
		`\chocolatey\`,
		`\winget\links\`,
		`\python`,
		`\scripts\`,
	} {
		if strings.Contains(low, marker) {
			return true
		}
	}
	return false
}

func isCodexWindowsAppsPath(imgPath string) bool {
	low := strings.ToLower(filepath.Clean(strings.TrimSpace(imgPath)))
	return strings.Contains(low, `\windowsapps\openai.codex_`)
}

func parsePFNFromPackageFullName(fullName string) string {
	name := strings.TrimSpace(fullName)
	if name == "" {
		return ""
	}
	parts := strings.Split(name, "_")
	if len(parts) < 2 {
		return ""
	}
	pkgName := strings.TrimSpace(parts[0])
	pubID := strings.TrimSpace(parts[len(parts)-1])
	if pkgName == "" || pubID == "" {
		return ""
	}
	if !strings.HasPrefix(strings.ToLower(pkgName), "openai.codex") {
		return ""
	}
	return pkgName + "_" + pubID
}

func extractCodexPackageDirFromPath(imgPath string) (pkgDir string, pfn string) {
	cleaned := filepath.Clean(strings.TrimSpace(imgPath))
	low := strings.ToLower(cleaned)
	const needle = `\windowsapps\openai.codex_`
	idx := strings.Index(low, needle)
	if idx < 0 {
		return "", ""
	}
	start := idx + len(`\windowsapps\`)
	rest := cleaned[start:]
	slash := strings.IndexByte(rest, '\\')
	fullName := rest
	if slash > 0 {
		fullName = rest[:slash]
		pkgDir = cleaned[:start+slash]
	} else {
		pkgDir = cleaned
	}
	return pkgDir, parsePFNFromPackageFullName(fullName)
}

func parseAppxManifestAppID(manifestPath string) string {
	f, err := os.Open(manifestPath)
	if err != nil {
		return "App"
	}
	defer f.Close()

	dec := xml.NewDecoder(io.LimitReader(f, 512*1024))
	for {
		tok, err := dec.Token()
		if err != nil {
			break
		}
		se, ok := tok.(xml.StartElement)
		if !ok {
			continue
		}
		if strings.EqualFold(se.Name.Local, "Application") {
			for _, attr := range se.Attr {
				if strings.EqualFold(attr.Name.Local, "Id") {
					if id := strings.TrimSpace(attr.Value); id != "" {
						return id
					}
				}
			}
		}
	}
	return "App"
}

func isExistingPathOrReparsePoint(p string) bool {
	if strings.TrimSpace(p) == "" {
		return false
	}
	info, err := os.Lstat(p)
	return err == nil && !info.IsDir()
}

func findCodexExecutionAlias(pfn string) string {
	localApp := strings.TrimSpace(os.Getenv("LOCALAPPDATA"))
	if localApp == "" {
		return ""
	}
	winApps := filepath.Join(localApp, "Microsoft", "WindowsApps")
	candidates := make([]string, 0, 4)
	if strings.TrimSpace(pfn) != "" {
		candidates = append(candidates,
			filepath.Join(winApps, pfn, "Codex.exe"),
			filepath.Join(winApps, pfn, "codex.exe"),
		)
	}
	candidates = append(candidates, filepath.Join(winApps, "Codex.exe"))
	for _, cand := range candidates {
		if isExistingPathOrReparsePoint(cand) {
			return cand
		}
	}
	return ""
}

func listCodexRelatedProcesses() []runningWindowsProc {
	if isSandboxMode() {
		return nil
	}
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil || snap == 0 || snap == windows.InvalidHandle {
		return nil
	}
	defer windows.CloseHandle(snap)

	var entry windows.ProcessEntry32
	entry.Size = uint32(unsafe.Sizeof(entry))
	if err := windows.Process32First(snap, &entry); err != nil {
		return nil
	}

	var out []runningWindowsProc
	for {
		exe := windows.UTF16ToString(entry.ExeFile[:])
		if isCodexBundledHelperExeName(exe) {
			out = append(out, runningWindowsProc{
				pid:     entry.ProcessID,
				exeName: exe,
				imgPath: queryProcessFullImagePath(entry.ProcessID),
			})
		}
		if err := windows.Process32Next(snap, &entry); err != nil {
			break
		}
	}
	return out
}

func buildMSIXCodexTarget(pkgDir, pfn, fallbackExe string) CodexTarget {
	appID := "App"
	if strings.TrimSpace(pkgDir) != "" {
		appID = parseAppxManifestAppID(filepath.Join(pkgDir, "AppxManifest.xml"))
	}
	aumid := ""
	if pfn != "" {
		aumid = pfn + "!" + appID
	}
	if alias := findCodexExecutionAlias(pfn); alias != "" {
		return CodexTarget{
			Kind:              "alias",
			ExePath:           alias,
			PackageFamilyName: pfn,
			AppUserModelID:    aumid,
			InstallDir:        pkgDir,
		}
	}
	exePath := strings.TrimSpace(fallbackExe)
	if exePath == "" && strings.TrimSpace(pkgDir) != "" {
		for _, rel := range []string{filepath.Join("app", "Codex.exe"), "Codex.exe"} {
			cand := filepath.Join(pkgDir, rel)
			if isRegularExistingFile(cand) {
				exePath = cand
				break
			}
		}
	}
	return CodexTarget{
		Kind:              "msix",
		ExePath:           exePath,
		PackageFamilyName: pfn,
		AppUserModelID:    aumid,
		InstallDir:        pkgDir,
	}
}

func discoverCodexMSIXFromRegistry() (CodexTarget, bool) {
	if isSandboxMode() {
		return CodexTarget{}, false
	}
	k, err := registry.OpenKey(registry.CURRENT_USER, codexAppModelKey, registry.READ)
	if err != nil {
		return CodexTarget{}, false
	}
	defer k.Close()

	names, err := k.ReadSubKeyNames(-1)
	if err != nil || len(names) == 0 {
		return CodexTarget{}, false
	}
	var matches []string
	for _, n := range names {
		if strings.HasPrefix(strings.ToLower(n), "openai.codex_") {
			matches = append(matches, n)
		}
	}
	if len(matches) == 0 {
		return CodexTarget{}, false
	}
	sort.Sort(sort.Reverse(sort.StringSlice(matches)))
	for _, fullName := range matches {
		pfn := parsePFNFromPackageFullName(fullName)
		if pfn == "" {
			continue
		}
		sk, err := registry.OpenKey(k, fullName, registry.QUERY_VALUE)
		if err != nil {
			continue
		}
		root, _, rErr := sk.GetStringValue("PackageRootFolder")
		sk.Close()
		if rErr != nil || strings.TrimSpace(root) == "" {
			continue
		}
		return buildMSIXCodexTarget(strings.TrimSpace(root), pfn, ""), true
	}
	return CodexTarget{}, false
}

func codexStandaloneCandidatePaths() []string {
	var out []string
	seen := make(map[string]struct{})
	add := func(p string) {
		c := filepath.Clean(strings.TrimSpace(p))
		if c == "" || c == "." {
			return
		}
		low := strings.ToLower(c)
		if _, dup := seen[low]; dup {
			return
		}
		seen[low] = struct{}{}
		out = append(out, c)
	}
	if localApp := strings.TrimSpace(os.Getenv("LOCALAPPDATA")); localApp != "" {
		add(filepath.Join(localApp, "Programs", "Codex", "Codex.exe"))
		add(filepath.Join(localApp, "Programs", "OpenAI Codex", "Codex.exe"))
		add(filepath.Join(localApp, "Codex", "Codex.exe"))
	}
	if progFiles := strings.TrimSpace(os.Getenv("ProgramFiles")); progFiles != "" {
		add(filepath.Join(progFiles, "Codex", "Codex.exe"))
		add(filepath.Join(progFiles, "OpenAI Codex", "Codex.exe"))
	}
	return out
}

// DiscoverCodexTarget locates an installed or running OpenAI Codex Desktop app on Windows.
func DiscoverCodexTarget() CodexTarget {
	codexHooksMu.RLock()
	fn := codexDiscoverHook
	codexHooksMu.RUnlock()
	return fn()
}

func discoverCodexTargetReal() CodexTarget {
	codexHooksMu.RLock()
	listProcs := codexListProcsHook
	regFind := codexRegistryFindFn
	codexHooksMu.RUnlock()

	standaloneCandidates := codexStandaloneCandidatePaths()
	standaloneRoots := make([]string, 0, len(standaloneCandidates))
	for _, sc := range standaloneCandidates {
		standaloneRoots = append(standaloneRoots, filepath.Dir(sc))
	}

	for _, p := range listProcs() {
		if !isCodexDesktopExeName(p.exeName) || strings.TrimSpace(p.imgPath) == "" {
			continue
		}
		if isCodexWindowsAppsPath(p.imgPath) {
			pkgDir, pfn := extractCodexPackageDirFromPath(p.imgPath)
			if pfn != "" {
				return buildMSIXCodexTarget(pkgDir, pfn, p.imgPath)
			}
		}
		if !isLikelyCodexCLIPath(p.imgPath) && isRegularExistingFile(p.imgPath) && isUnderAnyRootCaseInsensitive(p.imgPath, standaloneRoots) {
			return CodexTarget{
				Kind:       "exe",
				ExePath:    p.imgPath,
				InstallDir: filepath.Dir(p.imgPath),
			}
		}
	}

	if target, ok := regFind(); ok && (target.ExePath != "" || target.AppUserModelID != "") {
		return target
	}

	if alias := findCodexExecutionAlias(""); alias != "" {
		return CodexTarget{
			Kind:       "alias",
			ExePath:    alias,
			InstallDir: filepath.Dir(alias),
		}
	}

	for _, cand := range codexStandaloneCandidatePaths() {
		if isRegularExistingFile(cand) {
			return CodexTarget{
				Kind:       "exe",
				ExePath:    cand,
				InstallDir: filepath.Dir(cand),
			}
		}
	}
	return CodexTarget{}
}

func shouldStopCodexProcess(p runningWindowsProc, target CodexTarget) bool {
	if p.pid == 0 {
		return false
	}
	if isCodexWindowsAppsPath(p.imgPath) {
		return true
	}
	if target.InstallDir != "" && isPathUnderDirCaseInsensitive(p.imgPath, target.InstallDir) {
		return true
	}
	if isCodexDesktopExeName(p.exeName) {
		if strings.TrimSpace(p.imgPath) == "" {
			return true
		}
		return !isLikelyCodexCLIPath(p.imgPath)
	}
	return false
}

func stopCodexDesktopProcessesReal(target CodexTarget) {
	if isSandboxMode() {
		return
	}
	codexHooksMu.RLock()
	listProcs := codexListProcsHook
	codexHooksMu.RUnlock()

	procs := listProcs()
	if len(procs) == 0 {
		return
	}
	closePIDs := make(map[uint32]struct{})
	for _, p := range procs {
		if shouldStopCodexProcess(p, target) && isCodexDesktopExeName(p.exeName) {
			closePIDs[p.pid] = struct{}{}
		}
	}
	if len(closePIDs) > 0 {
		postCloseToProcessWindows(closePIDs)
		for i := 0; i < 10; i++ {
			time.Sleep(250 * time.Millisecond)
			stillRunning := false
			for _, p := range listProcs() {
				if shouldStopCodexProcess(p, target) {
					stillRunning = true
					break
				}
			}
			if !stillRunning {
				return
			}
		}
	}
	for _, p := range listProcs() {
		if shouldStopCodexProcess(p, target) {
			terminateProcessByPID(p.pid)
		}
	}
	time.Sleep(350 * time.Millisecond)
}

func defaultCodexEnvFilePath() (string, error) {
	if home := strings.TrimSpace(os.Getenv("CODEX_HOME")); home != "" {
		return filepath.Join(home, ".env"), nil
	}
	userHome, err := os.UserHomeDir()
	if err != nil || strings.TrimSpace(userHome) == "" {
		return "", errors.New("не удалось определить домашнюю папку пользователя для .codex\\.env")
	}
	return filepath.Join(userHome, ".codex", ".env"), nil
}

func resolveCodexEnvFilePath() (string, bool, error) {
	codexHooksMu.RLock()
	hook := codexEnvPathHook
	codexHooksMu.RUnlock()
	if hook != nil {
		p, err := hook()
		return p, true, err
	}
	if isSandboxMode() {
		return "", false, nil
	}
	p, err := defaultCodexEnvFilePath()
	return p, false, err
}

func stripManagedCodexEnvBlock(raw string) (cleaned string, hadBlock bool) {
	norm := strings.ReplaceAll(raw, "\r\n", "\n")
	lines := strings.Split(norm, "\n")
	out := make([]string, 0, len(lines))
	inBlock := false
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if !inBlock && trimmed == codexEnvBeginMarker {
			inBlock = true
			hadBlock = true
			continue
		}
		if inBlock {
			if trimmed == codexEnvEndMarker {
				inBlock = false
			}
			continue
		}
		out = append(out, line)
	}
	for len(out) > 0 && strings.TrimSpace(out[len(out)-1]) == "" {
		out = out[:len(out)-1]
	}
	if len(out) == 0 {
		return "", hadBlock
	}
	return strings.Join(out, "\n") + "\n", hadBlock
}

func formatManagedCodexEnvBlock(proxyURL string) string {
	return strings.Join([]string{
		codexEnvBeginMarker,
		"HTTP_PROXY=" + proxyURL,
		"HTTPS_PROXY=" + proxyURL,
		"NO_PROXY=" + codexNoProxy,
		"NODE_USE_ENV_PROXY=1",
		codexEnvEndMarker,
	}, "\n") + "\n"
}

func writeFileAtomically(path string, content []byte) error {
	dir := filepath.Dir(path)
	if err := CheckNoSymlinkOrMountPoint(dir); err != nil {
		return fmt.Errorf("refuse writing under reparse point dir: %w", err)
	}
	if err := CheckNoSymlinkOrMountPoint(path); err != nil {
		return fmt.Errorf("refuse writing to reparse point file: %w", err)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".env.pt-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	if _, err := tmp.Write(content); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		// Windows os.Rename may fail if destination exists in older edge cases; fallback replace.
		_ = os.Remove(path)
		if err2 := os.Rename(tmpPath, path); err2 != nil {
			_ = os.Remove(tmpPath)
			return err2
		}
	}
	return nil
}

// SyncCodexProxyEnvFile writes or updates the PixelTunnel-managed proxy block inside ~/.codex/.env
// while preserving any user-defined variables outside the managed markers.
func SyncCodexProxyEnvFile(proxyURL string) (string, error) {
	proxyURL = strings.TrimSpace(proxyURL)
	if proxyURL == "" {
		return "", errors.New("пустой адрес прокси для .codex\\.env")
	}
	path, custom, err := resolveCodexEnvFilePath()
	if err != nil {
		return "", err
	}
	if path == "" && !custom {
		return "", nil
	}

	var existing string
	if raw, rErr := os.ReadFile(path); rErr == nil {
		existing = string(raw)
	} else if !errors.Is(rErr, os.ErrNotExist) {
		return "", rErr
	}

	base, _ := stripManagedCodexEnvBlock(existing)
	var b strings.Builder
	if base != "" {
		b.WriteString(base)
		b.WriteByte('\n')
	}
	b.WriteString(formatManagedCodexEnvBlock(proxyURL))

	if err := writeFileAtomically(path, []byte(b.String())); err != nil {
		return "", err
	}
	return path, nil
}

// SyncCodexProxyEnvIfInstalled writes/updates the managed proxy block in ~/.codex/.env when
// OpenAI Codex is detected on the machine (installed Codex Desktop or existing ~/.codex dir),
// enabling Codex Desktop to route through the local smart proxy automatically in PAC mode.
// No file or directory is created on machines without Codex.
func SyncCodexProxyEnvIfInstalled(httpPort int) (bool, error) {
	if httpPort <= 0 || httpPort > 65535 {
		return false, nil
	}
	path, custom, err := resolveCodexEnvFilePath()
	if err != nil || (path == "" && !custom) {
		return false, err
	}

	codexPresent := false
	if raw, rErr := os.ReadFile(path); rErr == nil && strings.Contains(string(raw), codexEnvBeginMarker) {
		codexPresent = true
	}
	if !codexPresent {
		if info, sErr := os.Stat(filepath.Dir(path)); sErr == nil && info.IsDir() {
			codexPresent = true
		}
	}
	var target CodexTarget
	if !codexPresent {
		target = DiscoverCodexTarget()
		if target.Kind != "" {
			codexPresent = true
		}
	}
	if !codexPresent {
		return false, nil
	}

	if _, err := SyncCodexProxyEnvFile(fmt.Sprintf("http://127.0.0.1:%d", httpPort)); err != nil {
		return false, err
	}
	if target.PackageFamilyName == "" {
		target = DiscoverCodexTarget()
	}
	if target.PackageFamilyName != "" {
		codexHooksMu.RLock()
		loopbackFn := codexLoopbackHook
		codexHooksMu.RUnlock()
		_ = loopbackFn(target.PackageFamilyName)
	}
	return true, nil
}

// UpdateActiveCodexProxyEnvPort refreshes an already-present PixelTunnel proxy block in ~/.codex/.env
// to match the current local HTTP proxy port without creating the file if unused.
func UpdateActiveCodexProxyEnvPort(httpPort int) error {
	if httpPort <= 0 || httpPort > 65535 {
		return nil
	}
	path, custom, err := resolveCodexEnvFilePath()
	if err != nil || (path == "" && !custom) {
		return err
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	if !strings.Contains(string(raw), codexEnvBeginMarker) {
		return nil
	}
	_, err = SyncCodexProxyEnvFile(fmt.Sprintf("http://127.0.0.1:%d", httpPort))
	return err
}

// CleanupCodexProxyEnvFile removes only the PixelTunnel-managed proxy block from ~/.codex/.env
// on tunnel disconnect/exit so Codex Desktop never hangs on a closed local proxy port.
func CleanupCodexProxyEnvFile() error {
	path, custom, err := resolveCodexEnvFilePath()
	if err != nil || (path == "" && !custom) {
		return err
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	base, hadBlock := stripManagedCodexEnvBlock(string(raw))
	if !hadBlock {
		return nil
	}
	if strings.TrimSpace(base) == "" {
		if rErr := os.Remove(path); rErr != nil && !errors.Is(rErr, os.ErrNotExist) {
			return rErr
		}
		return nil
	}
	return writeFileAtomically(path, []byte(base))
}

func ensureCodexLoopbackExemptReal(pfn string) error {
	if isSandboxMode() || strings.TrimSpace(pfn) == "" || !IsProcessElevated() {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, System32Exe("CheckNetIsolation.exe"), "LoopbackExempt", "-a", "-n="+strings.TrimSpace(pfn))
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	return cmd.Run()
}

func spawnCodexDesktopReal(req codexSpawnRequest) error {
	if isSandboxMode() {
		return nil
	}
	launchMSIX := func(aumid string) error {
		if strings.TrimSpace(aumid) == "" {
			return errors.New("не найден AppUserModelID для MSIX-пакета Codex")
		}
		return LaunchDeElevated(WindowsExplorerExe(), []string{"shell:AppsFolder\\" + strings.TrimSpace(aumid)}, "", nil)
	}

	if req.Target.Kind == "msix" {
		return launchMSIX(req.Target.AppUserModelID)
	}

	if err := LaunchDeElevated(req.Target.ExePath, req.Args, req.Dir, req.Env); err != nil {
		if req.Target.Kind == "alias" && strings.TrimSpace(req.Target.AppUserModelID) != "" {
			return launchMSIX(req.Target.AppUserModelID)
		}
		return err
	}
	return nil
}

// RelaunchCodexInTunnel closes running OpenAI Codex Desktop processes, syncs the managed proxy
// block in ~/.codex/.env (automatically cleaned on tunnel disconnect), and relaunches Codex
// Desktop routed through the active local HTTP proxy port (supports standalone exe, AppExecutionAlias,
// and Microsoft Store MSIX packages).
func RelaunchCodexInTunnel(httpPort int) (CodexRelaunchResult, error) {
	var res CodexRelaunchResult
	if httpPort <= 0 || httpPort > 65535 {
		return res, fmt.Errorf("некорректный порт локального прокси: %d", httpPort)
	}

	target := DiscoverCodexTarget()
	if target.Kind == "" || (strings.TrimSpace(target.ExePath) == "" && strings.TrimSpace(target.AppUserModelID) == "") {
		return res, errors.New("Codex Desktop не найден. Запустите Codex один раз вручную или установите приложение OpenAI Codex.")
	}

	proxyURL := fmt.Sprintf("http://127.0.0.1:%d", httpPort)
	res.ExePath = target.ExePath
	res.LaunchKind = target.Kind
	res.ProxyURL = proxyURL

	codexHooksMu.RLock()
	stopFn := codexStopHook
	spawnFn := codexSpawnHook
	loopbackFn := codexLoopbackHook
	codexHooksMu.RUnlock()

	stopFn(target)

	envPath, envErr := SyncCodexProxyEnvFile(proxyURL)
	if envErr != nil {
		res.Details = append(res.Details, fmt.Sprintf("Предупреждение .codex\\.env: %v", envErr))
	} else if envPath != "" {
		res.EnvFilePath = envPath
		res.Details = append(res.Details, ".codex\\.env обновлён")
	}

	if target.PackageFamilyName != "" {
		if lbErr := loopbackFn(target.PackageFamilyName); lbErr != nil {
			res.Details = append(res.Details, fmt.Sprintf("LoopbackExempt: %v", lbErr))
		}
	}

	dir := ""
	if target.ExePath != "" {
		dir = filepath.Dir(target.ExePath)
	}
	spawnReq := codexSpawnRequest{
		Target:   target,
		ProxyURL: proxyURL,
		Args: []string{
			"--proxy-server=" + proxyURL,
			"--disable-quic",
		},
		Dir: dir,
		Env: mergeWindowsEnv(os.Environ(), map[string]string{
			"HTTP_PROXY":         proxyURL,
			"HTTPS_PROXY":        proxyURL,
			"NO_PROXY":           codexNoProxy,
			"NODE_USE_ENV_PROXY": "1",
		}),
	}
	if err := spawnFn(spawnReq); err != nil {
		return res, fmt.Errorf("не удалось запустить Codex Desktop: %w", err)
	}
	return res, nil
}
