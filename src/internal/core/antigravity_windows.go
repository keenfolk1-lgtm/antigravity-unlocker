//go:build windows

package core

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// AntigravityPatchResult summarizes binary discovery, patching, and verification for Antigravity language_server binaries.
type AntigravityPatchResult struct {
	FoundBinaries int
	PatchedCount  int
	VerifiedCount int
	Details       []string
}

// AntigravityRelaunchResult summarizes a relaunch of Antigravity IDE inside the PixelTunnel local proxy.
type AntigravityRelaunchResult struct {
	ExePath  string
	ProxyURL string
	Patched  bool
	Details  []string
}

var (
	procEnumWindows              = modUser32.NewProc("EnumWindows")
	procGetWindowThreadProcessId = modUser32.NewProc("GetWindowThreadProcessId")
	procPostMessageW             = modUser32.NewProc("PostMessageW")
	procIsWindowVisible          = modUser32.NewProc("IsWindowVisible")
)

const (
	wmClose              = 0x0010
	antigravityNoProxy   = "localhost,127.0.0.1,::1,*.ru,*.su,*.pixelstore.space"
	p3ContextRadiusBytes = 512
)

var (
	patTiers1 = []byte("ineligible_tiers")
	repTiers1 = []byte("inexigible_tiers")
	patTiers2 = []byte("ineligibleTiers")
	repTiers2 = []byte("inexigibleTiers")

	patAgLsProxy    = []byte("AG_LS_PROXY")
	patProxyP1      = []byte("HTTPS_PROXYhttps_proxy")
	repProxyP1      = []byte("AG_LS_PROXYag_ls_proxy")
	patProxyP2a     = []byte("retry-afterHTTPS_PROXY")
	repProxyP2a     = []byte("retry-afterAG_LS_PROXY")
	patProxyP2b     = []byte("retry-afterhttps_proxy")
	repProxyP2b     = []byte("retry-afterag_ls_proxy")
	patProxyP3Upper = []byte("HTTPS_PROXY")
	repProxyP3Upper = []byte("AG_LS_PROXY")
	patProxyP3Lower = []byte("https_proxy")
	repProxyP3Lower = []byte("ag_ls_proxy")

	p3ContextAnchors = [][]byte{
		[]byte("HTTP_PROXY"),
		[]byte("http_proxy"),
		[]byte("NO_PROXY"),
		[]byte("no_proxy"),
	}

	antigravityLSRelPaths = []string{
		filepath.Join("resources", "bin", "language_server.exe"),
		filepath.Join("resources", "bin", "language_server_windows_x64.exe"),
		filepath.Join("resources", "app", "extensions", "antigravity", "bin", "language_server.exe"),
		filepath.Join("resources", "app", "extensions", "antigravity", "bin", "language_server_windows_x64.exe"),
	}

	// scanChunkSize controls the streaming chunk size for scanning 220MB+ language_server binaries.
	// Kept as a variable so unit tests can exercise chunk-boundary straddling with small buffers.
	scanChunkSize = 4 * 1024 * 1024
)

// Testable hooks (protected by antigravityHooksMu for safe parallel/race test execution).
type agSpawnRequest struct {
	ExePath string
	Args    []string
	Dir     string
	Env     []string
}

var (
	antigravityHooksMu   sync.RWMutex
	agListProcsHook      = listAntigravityRelatedProcesses
	agDiscoverExeHook    = discoverAntigravityExePathReal
	agDiscoverLSBinsHook = discoverAntigravityLSBinariesReal
	agStopLSForPathHook  = stopLanguageServerProcessesForPathReal
	agStopAllHook        = stopAntigravityAndLanguageServerProcessesReal
	agPatchAllHook       = patchAntigravityLanguageServerReal
	agPatchBinsHook      = patchAntigravityBinariesReal
	agSetProxyEnvHook    = SetAntigravityProxyEnv
	agSpawnProcessHook   = spawnAntigravityProcessReal
)

type runningWindowsProc struct {
	pid     uint32
	exeName string
	imgPath string
}

func isSandboxMode() bool {
	return os.Getenv("PIXEL_TEST_LOCAL_SANDBOX") == "1"
}

func isRegularExistingFile(p string) bool {
	if strings.TrimSpace(p) == "" {
		return false
	}
	st, err := os.Stat(p)
	return err == nil && st.Mode().IsRegular()
}

func queryProcessFullImagePath(pid uint32) string {
	if pid == 0 || pid == 4 {
		return ""
	}
	h, _, _ := procOpenProcess.Call(uintptr(processQueryLimitedInfo), 0, uintptr(pid))
	if h == 0 {
		return ""
	}
	defer syscall.CloseHandle(syscall.Handle(h))

	var utf16Buf [1024]uint16
	size := uint32(len(utf16Buf))
	r1, _, _ := procQueryFullProcessImageW.Call(
		h,
		0,
		uintptr(unsafe.Pointer(&utf16Buf[0])),
		uintptr(unsafe.Pointer(&size)),
	)
	if r1 == 0 || size == 0 {
		return ""
	}
	return syscall.UTF16ToString(utf16Buf[:size])
}

func isAntigravityProcessName(exeName string) bool {
	return strings.EqualFold(strings.TrimSpace(exeName), "Antigravity.exe")
}

func isLanguageServerProcessName(exeName string) bool {
	low := strings.ToLower(strings.TrimSpace(exeName))
	return low == "language_server.exe" || low == "language_server_windows_x64.exe" || strings.HasPrefix(low, "language_server")
}

func listAntigravityRelatedProcesses() []runningWindowsProc {
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil
	}
	defer windows.CloseHandle(snap)

	selfPID := uint32(os.Getpid())
	var out []runningWindowsProc
	var pe windows.ProcessEntry32
	pe.Size = uint32(unsafe.Sizeof(pe))
	if windows.Process32First(snap, &pe) != nil {
		return nil
	}
	for {
		pid := pe.ProcessID
		exe := strings.TrimSpace(windows.UTF16ToString(pe.ExeFile[:]))
		if pid != 0 && pid != 4 && pid != selfPID && (isAntigravityProcessName(exe) || isLanguageServerProcessName(exe)) {
			out = append(out, runningWindowsProc{
				pid:     pid,
				exeName: exe,
				imgPath: queryProcessFullImagePath(pid),
			})
		}
		if windows.Process32Next(snap, &pe) != nil {
			break
		}
	}
	return out
}

func antigravityCandidateRoots() []string {
	localApp := strings.TrimSpace(os.Getenv("LOCALAPPDATA"))
	progFiles := strings.TrimSpace(os.Getenv("ProgramFiles"))
	var roots []string
	if localApp != "" {
		roots = append(roots,
			filepath.Join(localApp, "Programs", "antigravity"),
			filepath.Join(localApp, "Programs", "Antigravity"),
			filepath.Join(localApp, "Programs", "Antigravity IDE"),
		)
	}
	if progFiles != "" {
		roots = append(roots,
			filepath.Join(progFiles, "Antigravity"),
			filepath.Join(progFiles, "Antigravity IDE"),
		)
	}
	return roots
}

// DiscoverAntigravityExePath locates Antigravity.exe by inspecting live Antigravity.exe
// processes via Win32 Toolhelp + QueryFullProcessImageNameW and standard Windows install paths.
func DiscoverAntigravityExePath() string {
	antigravityHooksMu.RLock()
	fn := agDiscoverExeHook
	antigravityHooksMu.RUnlock()
	return fn()
}

func isUnderAnyRootCaseInsensitive(childPath string, roots []string) bool {
	for _, r := range roots {
		if strings.TrimSpace(r) != "" && isPathUnderDirCaseInsensitive(childPath, r) {
			return true
		}
	}
	return false
}

func discoverAntigravityExePathReal() string {
	roots := antigravityCandidateRoots()

	antigravityHooksMu.RLock()
	listProcs := agListProcsHook
	antigravityHooksMu.RUnlock()

	for _, p := range listProcs() {
		if isAntigravityProcessName(p.exeName) && isRegularExistingFile(p.imgPath) && isUnderAnyRootCaseInsensitive(p.imgPath, roots) {
			return filepath.Clean(p.imgPath)
		}
	}

	for _, root := range roots {
		candidate := filepath.Join(root, "Antigravity.exe")
		if isRegularExistingFile(candidate) {
			return filepath.Clean(candidate)
		}
	}
	return ""
}

// DiscoverAntigravityLanguageServerBinaries locates Antigravity language_server*.exe binaries
// across standard Windows install roots and running Antigravity.exe / language_server*.exe processes,
// deduplicated case-insensitively.
func DiscoverAntigravityLanguageServerBinaries() []string {
	antigravityHooksMu.RLock()
	fn := agDiscoverLSBinsHook
	antigravityHooksMu.RUnlock()
	return fn()
}

func discoverAntigravityLSBinariesReal() []string {
	return discoverAntigravityLSBinariesForRoots(nil)
}

func discoverAntigravityLSBinariesForRoots(extraRoots []string) []string {
	seen := make(map[string]struct{})
	var out []string

	addCandidate := func(raw string) {
		p := strings.TrimSpace(raw)
		if p == "" || isIgnoredLanguageServerCandidate(p) {
			return
		}
		abs, err := filepath.Abs(p)
		if err != nil {
			abs = filepath.Clean(p)
		}
		if isIgnoredLanguageServerCandidate(abs) || !isRegularExistingFile(abs) {
			return
		}
		key := strings.ToLower(abs)
		if _, exists := seen[key]; exists {
			return
		}
		seen[key] = struct{}{}
		out = append(out, abs)
	}

	for _, root := range extraRoots {
		if strings.TrimSpace(root) == "" {
			continue
		}
		for _, rel := range antigravityLSRelPaths {
			addCandidate(filepath.Join(root, rel))
		}
	}

	for _, root := range antigravityCandidateRoots() {
		for _, rel := range antigravityLSRelPaths {
			addCandidate(filepath.Join(root, rel))
		}
	}

	antigravityHooksMu.RLock()
	listProcs := agListProcsHook
	antigravityHooksMu.RUnlock()

	allowedRoots := append(append([]string(nil), extraRoots...), antigravityCandidateRoots()...)
	for _, p := range listProcs() {
		if strings.TrimSpace(p.imgPath) == "" || !isUnderAnyRootCaseInsensitive(p.imgPath, allowedRoots) {
			continue
		}
		if isAntigravityProcessName(filepath.Base(p.imgPath)) {
			dir := filepath.Dir(p.imgPath)
			for _, rel := range antigravityLSRelPaths {
				addCandidate(filepath.Join(dir, rel))
			}
		} else if isLanguageServerProcessName(filepath.Base(p.imgPath)) {
			addCandidate(p.imgPath)
		}
	}

	return out
}

func mergeBinaryPathsCaseInsensitive(lists ...[]string) []string {
	seen := make(map[string]struct{})
	var out []string
	for _, list := range lists {
		for _, raw := range list {
			p := strings.TrimSpace(raw)
			if p == "" || isIgnoredLanguageServerCandidate(p) {
				continue
			}
			abs, err := filepath.Abs(p)
			if err != nil {
				abs = filepath.Clean(p)
			}
			key := strings.ToLower(abs)
			if _, exists := seen[key]; exists {
				continue
			}
			seen[key] = struct{}{}
			out = append(out, abs)
		}
	}
	return out
}

// StopLanguageServerProcessesForPath terminates running language_server processes whose image path matches binPath.
// Never terminates host processes when PIXEL_TEST_LOCAL_SANDBOX=1.
func StopLanguageServerProcessesForPath(binPath string) {
	antigravityHooksMu.RLock()
	fn := agStopLSForPathHook
	antigravityHooksMu.RUnlock()
	fn(binPath, false)
}

func stopLanguageServerProcessesForPathReal(binPath string, fallbackAll bool) {
	if isSandboxMode() || strings.TrimSpace(binPath) == "" {
		return
	}
	targetAbs, err := filepath.Abs(binPath)
	if err != nil {
		targetAbs = filepath.Clean(binPath)
	}

	antigravityHooksMu.RLock()
	listProcs := agListProcsHook
	antigravityHooksMu.RUnlock()

	for _, p := range listProcs() {
		if !isLanguageServerProcessName(p.exeName) {
			continue
		}
		shouldKill := false
		if p.imgPath != "" {
			procAbs, aerr := filepath.Abs(p.imgPath)
			if aerr != nil {
				procAbs = filepath.Clean(p.imgPath)
			}
			if strings.EqualFold(procAbs, targetAbs) {
				shouldKill = true
			}
		} else if fallbackAll {
			low := strings.ToLower(strings.TrimSpace(p.exeName))
			if low == "language_server.exe" || low == "language_server_windows_x64.exe" {
				shouldKill = true
			}
		}
		if shouldKill {
			terminateProcessByPID(p.pid)
		}
	}
}

func terminateProcessByPID(pid uint32) {
	if isSandboxMode() || pid == 0 || pid == 4 || pid == uint32(os.Getpid()) {
		return
	}
	h, err := windows.OpenProcess(windows.PROCESS_TERMINATE|windows.SYNCHRONIZE, false, pid)
	if err != nil || h == 0 {
		return
	}
	defer windows.CloseHandle(h)
	_ = windows.TerminateProcess(h, 0)
	_, _ = windows.WaitForSingleObject(h, 1000)
}

var (
	enumCloseMu     sync.Mutex
	enumClosePIDs   map[uint32]struct{}
	enumCloseCBOnce sync.Once
	enumCloseCBPtr  uintptr
)

func getEnumCloseCallback() uintptr {
	enumCloseCBOnce.Do(func() {
		enumCloseCBPtr = syscall.NewCallback(func(hwnd uintptr, _ uintptr) uintptr {
			var pid uint32
			_, _, _ = procGetWindowThreadProcessId.Call(hwnd, uintptr(unsafe.Pointer(&pid)))
			if pid != 0 {
				if _, ok := enumClosePIDs[pid]; ok {
					vis, _, _ := procIsWindowVisible.Call(hwnd)
					if vis != 0 {
						_, _, _ = procPostMessageW.Call(hwnd, uintptr(wmClose), 0, 0)
					}
				}
			}
			return 1
		})
	})
	return enumCloseCBPtr
}

func postCloseToProcessWindows(pids map[uint32]struct{}) {
	if isSandboxMode() || len(pids) == 0 {
		return
	}
	enumCloseMu.Lock()
	enumClosePIDs = pids
	cb := getEnumCloseCallback()
	_, _, _ = procEnumWindows.Call(cb, 0)
	enumClosePIDs = nil
	enumCloseMu.Unlock()
}

func isPathUnderDirCaseInsensitive(childPath, parentDir string) bool {
	if strings.TrimSpace(childPath) == "" || strings.TrimSpace(parentDir) == "" {
		return false
	}
	cAbs, err := filepath.Abs(childPath)
	if err != nil {
		cAbs = filepath.Clean(childPath)
	}
	pAbs, err := filepath.Abs(parentDir)
	if err != nil {
		pAbs = filepath.Clean(parentDir)
	}
	pLower := strings.ToLower(pAbs)
	if !strings.HasSuffix(pLower, string(os.PathSeparator)) {
		pLower += string(os.PathSeparator)
	}
	return strings.HasPrefix(strings.ToLower(cAbs), pLower)
}

func shouldTerminateLanguageServerProc(p runningWindowsProc, targetAgDir string) bool {
	low := strings.ToLower(strings.TrimSpace(p.exeName))
	if low != "language_server.exe" && low != "language_server_windows_x64.exe" {
		return false
	}
	img := strings.TrimSpace(p.imgPath)
	if img == "" {
		return true
	}
	if isPathUnderDirCaseInsensitive(img, targetAgDir) {
		return true
	}
	return strings.Contains(strings.ToLower(img), "antigravity")
}

func stopAntigravityAndLanguageServerProcessesReal(targetAgDir string) {
	if isSandboxMode() {
		return
	}
	antigravityHooksMu.RLock()
	listProcs := agListProcsHook
	antigravityHooksMu.RUnlock()

	// Step 1: Gracefully close Antigravity.exe visible top-level windows.
	agPIDs := make(map[uint32]struct{})
	for _, p := range listProcs() {
		if isAntigravityProcessName(p.exeName) {
			agPIDs[p.pid] = struct{}{}
		}
	}
	if len(agPIDs) > 0 {
		postCloseToProcessWindows(agPIDs)
		deadline := time.Now().Add(900 * time.Millisecond)
		for time.Now().Before(deadline) {
			stillAlive := false
			for _, p := range listProcs() {
				if isAntigravityProcessName(p.exeName) {
					stillAlive = true
					break
				}
			}
			if !stillAlive {
				break
			}
			time.Sleep(100 * time.Millisecond)
		}
	}

	// Step 2: Force-terminate remaining Antigravity.exe and Antigravity-owned language_server*.exe processes
	// (never killing language_server binaries belonging to other IDEs such as Windsurf/Codeium).
	for _, p := range listProcs() {
		if isAntigravityProcessName(p.exeName) || shouldTerminateLanguageServerProc(p, targetAgDir) {
			terminateProcessByPID(p.pid)
		}
	}
}

type binaryScanReport struct {
	offTiers1    []int64
	offTiers2    []int64
	hasRepTiers  bool
	hasAgLsProxy bool
	offP1        []int64
	offP2a       []int64
	offP2b       []int64
	rawP3Upper   []int64
	rawP3Lower   []int64
}

func findAllInWindow(buf []byte, carry int, bufFileStart int64, pat []byte, out *[]int64) {
	patLen := len(pat)
	if patLen == 0 || len(buf) < patLen {
		return
	}
	startIdx := 0
	if carry > 0 {
		startIdx = carry - (patLen - 1)
		if startIdx < 0 {
			startIdx = 0
		}
	}
	for startIdx <= len(buf)-patLen {
		rel := bytes.Index(buf[startIdx:], pat)
		if rel < 0 {
			break
		}
		idx := startIdx + rel
		absOff := bufFileStart + int64(idx)
		if len(*out) == 0 || absOff > (*out)[len(*out)-1] {
			*out = append(*out, absOff)
		}
		startIdx = idx + patLen
	}
}

func containsInWindow(buf []byte, carry int, pat []byte) bool {
	patLen := len(pat)
	if patLen == 0 || len(buf) < patLen {
		return false
	}
	startIdx := 0
	if carry > 0 {
		startIdx = carry - (patLen - 1)
		if startIdx < 0 {
			startIdx = 0
		}
	}
	return bytes.Index(buf[startIdx:], pat) >= 0
}

// scanAntigravityBinary performs a single streamed chunked pass over filePath to locate all
// tiers and P1/P2/P3 proxy offsets without loading the entire 220MB+ binary into memory.
func scanAntigravityBinary(filePath string, collectProxyCandidates bool) (binaryScanReport, error) {
	var rep binaryScanReport
	f, err := os.Open(filePath)
	if err != nil {
		return rep, err
	}
	defer f.Close()

	chunkSize := scanChunkSize
	if chunkSize < 128 {
		chunkSize = 128
	}
	const overlap = 64
	buf := make([]byte, chunkSize+overlap)

	var filePos int64
	carry := 0

	for {
		n, rerr := f.Read(buf[carry : carry+chunkSize])
		if n > 0 {
			total := carry + n
			window := buf[:total]
			bufFileStart := filePos - int64(carry)

			findAllInWindow(window, carry, bufFileStart, patTiers1, &rep.offTiers1)
			findAllInWindow(window, carry, bufFileStart, patTiers2, &rep.offTiers2)
			if !rep.hasRepTiers {
				if containsInWindow(window, carry, repTiers1) || containsInWindow(window, carry, repTiers2) {
					rep.hasRepTiers = true
				}
			}
			if !rep.hasAgLsProxy && containsInWindow(window, carry, patAgLsProxy) {
				rep.hasAgLsProxy = true
			}

			if collectProxyCandidates {
				findAllInWindow(window, carry, bufFileStart, patProxyP1, &rep.offP1)
				findAllInWindow(window, carry, bufFileStart, patProxyP2a, &rep.offP2a)
				findAllInWindow(window, carry, bufFileStart, patProxyP2b, &rep.offP2b)
				findAllInWindow(window, carry, bufFileStart, patProxyP3Upper, &rep.rawP3Upper)
				findAllInWindow(window, carry, bufFileStart, patProxyP3Lower, &rep.rawP3Lower)
			}

			filePos += int64(n)
			if total > overlap {
				copy(buf[:overlap], window[total-overlap:total])
				carry = overlap
			} else {
				carry = total
			}
		}
		if rerr != nil {
			if errors.Is(rerr, io.EOF) {
				break
			}
			return rep, rerr
		}
	}

	return rep, nil
}

func isDisallowedProxyAdjacentByte(b byte) bool {
	return b == '_' || b == '=' ||
		(b >= '0' && b <= '9') ||
		(b >= 'A' && b <= 'Z') ||
		(b >= 'a' && b <= 'z')
}

func filterP3ContextProxyOffsets(filePath string, rawOffsets []int64, patternLen int) ([]int64, error) {
	if len(rawOffsets) == 0 {
		return nil, nil
	}
	f, err := os.Open(filePath)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	fileLen := st.Size()

	winBuf := make([]byte, p3ContextRadiusBytes*2+patternLen+4)
	var adj [1]byte
	var accepted []int64

	for _, pos := range rawOffsets {
		if pos < 0 || pos+int64(patternLen) > fileLen {
			continue
		}
		if pos > 0 {
			n, rerr := f.ReadAt(adj[:], pos-1)
			if n != 1 || (rerr != nil && !errors.Is(rerr, io.EOF)) || isDisallowedProxyAdjacentByte(adj[0]) {
				continue
			}
		}
		if pos+int64(patternLen) < fileLen {
			n, rerr := f.ReadAt(adj[:], pos+int64(patternLen))
			if n != 1 || (rerr != nil && !errors.Is(rerr, io.EOF)) || isDisallowedProxyAdjacentByte(adj[0]) {
				continue
			}
		}

		winStart := pos - p3ContextRadiusBytes
		if winStart < 0 {
			winStart = 0
		}
		winEnd := pos + int64(patternLen) + p3ContextRadiusBytes
		if winEnd > fileLen {
			winEnd = fileLen
		}
		winLen := int(winEnd - winStart)
		if winLen <= 0 || winLen > len(winBuf) {
			continue
		}

		n, rerr := f.ReadAt(winBuf[:winLen], winStart)
		if rerr != nil && !errors.Is(rerr, io.EOF) {
			continue
		}
		slice := winBuf[:n]
		hasAnchor := false
		for _, anchor := range p3ContextAnchors {
			if bytes.Contains(slice, anchor) {
				hasAnchor = true
				break
			}
		}
		if hasAnchor {
			accepted = append(accepted, pos)
		}
	}
	return accepted, nil
}

type offsetPatch struct {
	offsets     []int64
	replacement []byte
}

func applyOffsetPatchesToFile(f *os.File, patches []offsetPatch) error {
	for _, p := range patches {
		for _, off := range p.offsets {
			n, err := f.WriteAt(p.replacement, off)
			if err != nil {
				return err
			}
			if n != len(p.replacement) {
				return io.ErrShortWrite
			}
		}
	}
	return f.Sync()
}

func copyFileStreamed(srcPath, dstPath string, mode os.FileMode) error {
	src, err := os.Open(srcPath)
	if err != nil {
		return err
	}
	defer src.Close()

	dst, err := os.OpenFile(dstPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
	if err != nil {
		return err
	}
	buf := make([]byte, 1024*1024)
	if _, err := io.CopyBuffer(dst, src, buf); err != nil {
		_ = dst.Close()
		_ = os.Remove(dstPath)
		return err
	}
	if err := dst.Sync(); err != nil {
		_ = dst.Close()
		_ = os.Remove(dstPath)
		return err
	}
	if err := dst.Close(); err != nil {
		_ = os.Remove(dstPath)
		return err
	}
	return nil
}

func patchBinaryWithLockedFallback(binPath string, patches []offsetPatch) error {
	if err := CheckNoSymlinkOrMountPoint(filepath.Dir(binPath)); err != nil {
		return fmt.Errorf("refuse patching under reparse point dir: %w", err)
	}
	if err := CheckNoSymlinkOrMountPoint(binPath); err != nil {
		return fmt.Errorf("refuse patching reparse point binary: %w", err)
	}
	// Primary in-place write attempt (zero extra disk space when unlocked).
	f, errPrimary := os.OpenFile(binPath, os.O_RDWR, 0)
	if errPrimary == nil {
		wErr := applyOffsetPatchesToFile(f, patches)
		cErr := f.Close()
		if wErr == nil && cErr == nil {
			return nil
		}
		if wErr != nil {
			errPrimary = wErr
		} else {
			errPrimary = cErr
		}
	}

	// Fallback for locked Windows executables: rename active .exe -> .old, copy -> .ptmp,
	// patch .ptmp, sync, and atomically rename .ptmp -> binPath. Roll back on any failure.
	isTempPath := strings.Contains(strings.ToLower(binPath), `\temp\`)
	if !isTempPath {
		antigravityHooksMu.RLock()
		stopLS := agStopLSForPathHook
		antigravityHooksMu.RUnlock()
		stopLS(binPath, true)
	}

	origMode := os.FileMode(0755)
	if st, serr := os.Stat(binPath); serr == nil {
		origMode = st.Mode().Perm()
		if origMode == 0 {
			origMode = 0755
		}
	}

	oldBak := binPath + ".old"
	_ = os.Remove(oldBak)
	if _, serr := os.Stat(oldBak); serr == nil {
		oldBak = fmt.Sprintf("%s.old.%d", binPath, time.Now().UnixNano())
	}

	tmpPath := fmt.Sprintf("%s.ptmp.%d", binPath, time.Now().UnixNano())
	if err := os.Rename(binPath, oldBak); err != nil {
		return fmt.Errorf("primary write failed (%w); .old rename failed: %w", errPrimary, err)
	}

	rollback := func() {
		_ = os.Remove(tmpPath)
		if _, serr := os.Stat(binPath); os.IsNotExist(serr) {
			_ = os.Rename(oldBak, binPath)
		}
	}

	if err := copyFileStreamed(oldBak, tmpPath, origMode); err != nil {
		rollback()
		return fmt.Errorf("locked fallback copy failed: %w", err)
	}

	tf, err := os.OpenFile(tmpPath, os.O_RDWR, 0)
	if err != nil {
		rollback()
		return fmt.Errorf("locked fallback open temp failed: %w", err)
	}
	wErr := applyOffsetPatchesToFile(tf, patches)
	cErr := tf.Close()
	if wErr != nil || cErr != nil {
		rollback()
		if wErr != nil {
			return fmt.Errorf("locked fallback patch write failed: %w", wErr)
		}
		return fmt.Errorf("locked fallback close temp failed: %w", cErr)
	}

	if err := os.Rename(tmpPath, binPath); err != nil {
		rollback()
		return fmt.Errorf("locked fallback final rename failed: %w", err)
	}

	// Best-effort cleanup of .old backup (may stay locked until running language_server exits).
	_ = os.Remove(oldBak)
	return nil
}

// PatchSingleLanguageServerBinary scans and patches a single Antigravity language_server binary
// with P1/P2/P3 AG_LS_PROXY redirection and ineligible_tiers / ineligibleTiers bypass.
// Idempotent, single-pass chunked scan, safe locked-file .old fallback with rollback.
func PatchSingleLanguageServerBinary(binPath string) (tiersOK, proxyOK, patchedNow bool, detail string, err error) {
	cleaned := strings.TrimSpace(binPath)
	if cleaned == "" || !isRegularExistingFile(cleaned) {
		detail = "Бинарник language_server не найден: " + cleaned
		return false, false, false, detail, os.ErrNotExist
	}
	fileName := filepath.Base(cleaned)

	pre, scanErr := scanAntigravityBinary(cleaned, true)
	if scanErr != nil {
		detail = fmt.Sprintf("%s: ошибка чтения (%v)", fileName, scanErr)
		return false, false, false, detail, scanErr
	}

	hadTiersOnlyBefore := len(pre.offTiers1) == 0 && len(pre.offTiers2) == 0 && pre.hasRepTiers
	var patches []offsetPatch
	if len(pre.offTiers1) > 0 {
		patches = append(patches, offsetPatch{offsets: pre.offTiers1, replacement: repTiers1})
	}
	if len(pre.offTiers2) > 0 {
		patches = append(patches, offsetPatch{offsets: pre.offTiers2, replacement: repTiers2})
	}

	proxyPatchTag := ""
	patchingProxyNow := false
	if !pre.hasAgLsProxy {
		if len(pre.offP1) > 0 {
			patches = append(patches, offsetPatch{offsets: pre.offP1, replacement: repProxyP1})
			proxyPatchTag = "P1"
			patchingProxyNow = true
		} else if len(pre.offP2a) > 0 || len(pre.offP2b) > 0 {
			if len(pre.offP2a) > 0 {
				patches = append(patches, offsetPatch{offsets: pre.offP2a, replacement: repProxyP2a})
			}
			if len(pre.offP2b) > 0 {
				patches = append(patches, offsetPatch{offsets: pre.offP2b, replacement: repProxyP2b})
			}
			proxyPatchTag = "P2"
			patchingProxyNow = true
		} else {
			offP3Upper, p3ErrU := filterP3ContextProxyOffsets(cleaned, pre.rawP3Upper, len(patProxyP3Upper))
			if p3ErrU != nil {
				detail = fmt.Sprintf("%s: ошибка анализа P3-контекста (%v)", fileName, p3ErrU)
				return false, false, false, detail, p3ErrU
			}
			offP3Lower, p3ErrL := filterP3ContextProxyOffsets(cleaned, pre.rawP3Lower, len(patProxyP3Lower))
			if p3ErrL != nil {
				detail = fmt.Sprintf("%s: ошибка анализа P3-контекста (%v)", fileName, p3ErrL)
				return false, false, false, detail, p3ErrL
			}
			if len(offP3Upper) > 0 {
				patches = append(patches, offsetPatch{offsets: offP3Upper, replacement: repProxyP3Upper})
			}
			if len(offP3Lower) > 0 {
				patches = append(patches, offsetPatch{offsets: offP3Lower, replacement: repProxyP3Lower})
			}
			if len(offP3Upper) > 0 || len(offP3Lower) > 0 {
				proxyPatchTag = "P3"
				patchingProxyNow = true
			}
		}
	}

	var writeErr error
	if len(patches) > 0 {
		antigravityHooksMu.RLock()
		stopLS := agStopLSForPathHook
		antigravityHooksMu.RUnlock()
		stopLS(cleaned, false)

		if wErr := patchBinaryWithLockedFallback(cleaned, patches); wErr != nil {
			writeErr = wErr
		} else {
			patchedNow = true
		}
	}

	// Independent on-disk verification when we modified the file (reuse pre-scan when untouched).
	verify := pre
	if patchedNow {
		if post, pErr := scanAntigravityBinary(cleaned, false); pErr == nil {
			verify = post
		}
	}

	tiersOK = verify.hasRepTiers || (patchedNow && len(verify.offTiers1) == 0 && len(verify.offTiers2) == 0)
	proxyOK = verify.hasAgLsProxy
	bothOK := tiersOK && proxyOK

	tiersText := "Tiers (ОТСУТСТВУЕТ)"
	if tiersOK {
		tiersText = "Tiers (inexigible_tiers OK)"
	}
	proxyText := "Proxy (AG_LS_PROXY ОТСУТСТВУЕТ)"
	if proxyOK {
		proxyText = "Proxy (AG_LS_PROXY bin-patch OK)"
	}

	switch {
	case writeErr != nil:
		detail = fmt.Sprintf("[ПРАВА / ФАЙЛ ЗАНЯТ] %s: не удалось записать патч (%v). Статус: %s | %s.", fileName, writeErr, tiersText, proxyText)
		return tiersOK, proxyOK, false, detail, writeErr
	case bothOK && patchedNow && hadTiersOnlyBefore && patchingProxyNow:
		detail = fmt.Sprintf("[АВТО-ПАТЧ ПРОКСИ] Доустановлен патч прокси-шлюза AG_LS_PROXY (%s) в %s | %s | %s.", proxyPatchTag, fileName, tiersText, proxyText)
	case bothOK && patchedNow:
		tag := proxyPatchTag
		if tag == "" {
			tag = "tiers"
		}
		detail = fmt.Sprintf("[АВТО-ПАТЧ] %s: успешно пропатчен (%s) | %s | %s.", fileName, tag, tiersText, proxyText)
	case bothOK:
		detail = fmt.Sprintf("[OK] %s: %s | %s.", fileName, tiersText, proxyText)
	default:
		detail = fmt.Sprintf("[НЕПОЛНЫЙ ПАТЧ] %s: %s | %s.", fileName, tiersText, proxyText)
	}

	return tiersOK, proxyOK, patchedNow, detail, nil
}

// PatchAntigravityLanguageServer discovers and patches all Antigravity language_server binaries on Windows.
func PatchAntigravityLanguageServer() AntigravityPatchResult {
	antigravityHooksMu.RLock()
	fn := agPatchAllHook
	antigravityHooksMu.RUnlock()
	return fn()
}

func patchAntigravityLanguageServerReal() AntigravityPatchResult {
	return patchAntigravityBinariesReal(DiscoverAntigravityLanguageServerBinaries())
}

func patchAntigravityBinariesReal(bins []string) AntigravityPatchResult {
	var res AntigravityPatchResult
	res.FoundBinaries = len(bins)
	if len(bins) == 0 {
		res.Details = append(res.Details, "Исполняемые файлы Antigravity language_server.exe не найдены.")
		return res
	}
	for _, binPath := range bins {
		tiersOK, proxyOK, patchedNow, detail, _ := PatchSingleLanguageServerBinary(binPath)
		if detail != "" {
			res.Details = append(res.Details, detail)
		}
		if patchedNow {
			res.PatchedCount++
		}
		if tiersOK && proxyOK {
			res.VerifiedCount++
		}
	}
	return res
}

func mergeWindowsEnv(base []string, overrides map[string]string) []string {
	overrideLower := make(map[string]struct{}, len(overrides))
	for k := range overrides {
		overrideLower[strings.ToLower(k)] = struct{}{}
	}
	out := make([]string, 0, len(base)+len(overrides))
	for _, entry := range base {
		eq := strings.IndexByte(entry, '=')
		if eq > 0 {
			keyLower := strings.ToLower(entry[:eq])
			if _, drop := overrideLower[keyLower]; drop {
				continue
			}
		}
		out = append(out, entry)
	}
	keys := make([]string, 0, len(overrides))
	for k := range overrides {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		out = append(out, k+"="+overrides[k])
	}
	return out
}

func spawnAntigravityProcessReal(req agSpawnRequest) error {
	if isSandboxMode() {
		return nil
	}
	return LaunchDeElevated(req.ExePath, req.Args, req.Dir, req.Env)
}

// RelaunchAntigravityInTunnel closes Antigravity IDE and language_server processes, patches
// language_server.exe for AG_LS_PROXY + tiers, sets HKCU AG_LS_PROXY, and relaunches
// Antigravity.exe detached with --proxy-server, --disable-quic, and explicit proxy environment.
func RelaunchAntigravityInTunnel(httpPort int) (AntigravityRelaunchResult, error) {
	var res AntigravityRelaunchResult
	if httpPort <= 0 || httpPort > 65535 {
		return res, fmt.Errorf("некорректный порт локального прокси: %d", httpPort)
	}

	agExe := DiscoverAntigravityExePath()
	if strings.TrimSpace(agExe) == "" || !isRegularExistingFile(agExe) {
		return res, errors.New("Antigravity.exe не найден. Запустите Antigravity IDE один раз вручную, чтобы определить путь установки.")
	}

	agDir := filepath.Dir(agExe)
	proxyURL := fmt.Sprintf("http://127.0.0.1:%d", httpPort)
	res.ExePath = agExe
	res.ProxyURL = proxyURL

	antigravityHooksMu.RLock()
	stopAll := agStopAllHook
	patchBins := agPatchBinsHook
	setEnv := agSetProxyEnvHook
	spawnProc := agSpawnProcessHook
	antigravityHooksMu.RUnlock()

	// Discover candidate language_server binaries BEFORE stopping live processes so custom
	// (non-standard) install directories discovered from running processes are never lost.
	preStopBins := discoverAntigravityLSBinariesForRoots([]string{agDir})

	stopAll(agDir)

	postStopBins := discoverAntigravityLSBinariesForRoots([]string{agDir})
	allBins := mergeBinaryPathsCaseInsensitive(preStopBins, postStopBins)

	patchRes := patchBins(allBins)
	res.Details = append(res.Details, patchRes.Details...)
	res.Patched = patchRes.PatchedCount > 0 || patchRes.VerifiedCount > 0

	if envErr := setEnv(proxyURL); envErr != nil {
		res.Details = append(res.Details, fmt.Sprintf("Предупреждение AG_LS_PROXY: %v", envErr))
	}

	spawnReq := agSpawnRequest{
		ExePath: agExe,
		Args: []string{
			"--proxy-server=" + proxyURL,
			"--disable-quic",
		},
		Dir: filepath.Dir(agExe),
		Env: mergeWindowsEnv(os.Environ(), map[string]string{
			"AG_LS_PROXY": proxyURL,
			"HTTPS_PROXY": proxyURL,
			"HTTP_PROXY":  proxyURL,
			"NO_PROXY":    antigravityNoProxy,
		}),
	}
	if err := spawnProc(spawnReq); err != nil {
		return res, fmt.Errorf("не удалось запустить Antigravity.exe: %w", err)
	}
	return res, nil
}
