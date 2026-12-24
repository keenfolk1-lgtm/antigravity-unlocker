package core

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const (
	// AppVersion is the canonical PixelTunnel_v4 application semver tag.
	AppVersion = "v4.4.3"

	// PlatformAssetKeyWindowsV4AMD64 is the manifest platform_assets key for PixelTunnel_v4 Windows amd64 builds.
	PlatformAssetKeyWindowsV4AMD64 = "windows_v4_amd64"
	PlatformAssetKeyLinuxV4AMD64   = "linux_v4_amd64"
	PlatformAssetKeyLinuxAMD64     = "linux-amd64"
	PlatformAssetKeyLinuxV4ARM64   = "linux_v4_arm64"
	PlatformAssetKeyLinuxARM64     = "linux-arm64"
	PlatformAssetKeyDarwinV4AMD64  = "darwin_v4_amd64"
	PlatformAssetKeyDarwinAMD64    = "darwin-amd64"
	PlatformAssetKeyDarwinV4ARM64  = "darwin_v4_arm64"
	PlatformAssetKeyDarwinARM64    = "darwin-arm64"

	maxUpdateDownloadBytes int64 = 128 * 1024 * 1024
	selftestTimeout              = 15 * time.Second

	windowsCreateNewProcessGroup uint32 = 0x00000200
	windowsDetachedProcess       uint32 = 0x00000008
	windowsCreateNoWindow        uint32 = 0x08000000
)

var (
	ErrUpdateInvalidURL       = errors.New("update URL is not an allowed HTTPS origin")
	ErrUpdateBadDigest        = errors.New("update SHA-256 mismatch")
	ErrUpdateTruncated        = errors.New("update download truncated or Content-Length mismatch")
	ErrUpdateSizeExceeded     = errors.New("update download exceeds maximum allowed size")
	ErrUpdateSelftestFailed   = errors.New("staged update binary --selftest failed")
	ErrUpdateInvalidSignature = errors.New("update asset metadata invalid")
)

var semverExtractRegex = regexp.MustCompile(`v?(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)`)

// UpdateCandidate describes a verified, newer application update resolved from a signed manifest.
type UpdateCandidate struct {
	Version string `json:"version"`
	URL     string `json:"url"`
	SHA256  string `json:"sha256"`
	Source  string `json:"source"`
}

// NormalizeVersionTag trims whitespace and ensures a lowercase leading "v" prefix when non-empty.
func NormalizeVersionTag(v string) string {
	trimmed := strings.TrimSpace(v)
	if trimmed == "" {
		return ""
	}
	trimmed = strings.TrimPrefix(strings.TrimPrefix(trimmed, "v"), "V")
	if trimmed == "" {
		return ""
	}
	return "v" + trimmed
}

type parsedSemver struct {
	parts []int
	pre   string
	valid bool
}

func parseSemver(raw string) parsedSemver {
	s := strings.TrimSpace(raw)
	s = strings.TrimPrefix(strings.TrimPrefix(s, "v"), "V")
	if s == "" {
		return parsedSemver{}
	}
	if plusIdx := strings.IndexByte(s, '+'); plusIdx >= 0 {
		s = s[:plusIdx]
	}
	var pre string
	if dashIdx := strings.IndexByte(s, '-'); dashIdx >= 0 {
		pre = s[dashIdx+1:]
		s = s[:dashIdx]
	}
	if s == "" {
		return parsedSemver{}
	}
	rawParts := strings.Split(s, ".")
	parts := make([]int, len(rawParts))
	for i, p := range rawParts {
		if p == "" {
			return parsedSemver{}
		}
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 {
			return parsedSemver{}
		}
		parts[i] = n
	}
	for len(parts) < 3 {
		parts = append(parts, 0)
	}
	return parsedSemver{parts: parts, pre: pre, valid: true}
}

// CompareSemver compares two semver strings (with optional leading "v"), returning -1, 0, or 1.
func CompareSemver(a, b string) int {
	pa := parseSemver(a)
	pb := parseSemver(b)
	if !pa.valid && !pb.valid {
		return 0
	}
	if !pa.valid {
		return -1
	}
	if !pb.valid {
		return 1
	}

	maxLen := len(pa.parts)
	if len(pb.parts) > maxLen {
		maxLen = len(pb.parts)
	}
	for i := 0; i < maxLen; i++ {
		var av, bv int
		if i < len(pa.parts) {
			av = pa.parts[i]
		}
		if i < len(pb.parts) {
			bv = pb.parts[i]
		}
		if av < bv {
			return -1
		}
		if av > bv {
			return 1
		}
	}

	switch {
	case pa.pre == "" && pb.pre != "":
		return 1
	case pa.pre != "" && pb.pre == "":
		return -1
	case pa.pre < pb.pre:
		return -1
	case pa.pre > pb.pre:
		return 1
	default:
		return 0
	}
}

func normalizeSHA256Hex(raw string) (string, bool) {
	s := strings.ToLower(strings.TrimSpace(raw))
	if len(s) != 64 {
		return "", false
	}
	if _, err := hex.DecodeString(s); err != nil {
		return "", false
	}
	return s, true
}

// IsAllowedUpdateURL enforces HTTPS and an explicit allowlist of trusted PixelTunnel release hosts.
func IsAllowedUpdateURL(rawURL string) bool {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return false
	}
	if !strings.EqualFold(u.Scheme, "https") || u.User != nil {
		return false
	}
	if p := u.Port(); p != "" && p != "443" {
		return false
	}
	host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	if host == "" {
		return false
	}
	switch host {
	case "github.com",
		"objects.githubusercontent.com",
		"release-assets.githubusercontent.com",
		"pixelstore.space":
		return true
	}
	if strings.HasSuffix(host, ".pixelstore.space") {
		prefix := strings.TrimSuffix(host, ".pixelstore.space")
		return prefix != "" && !strings.HasSuffix(prefix, ".")
	}
	return false
}

func isAllowedLoopbackTestURL(rawURL string) bool {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return false
	}
	if !strings.EqualFold(u.Scheme, "http") && !strings.EqualFold(u.Scheme, "https") {
		return false
	}
	return isLoopbackHostOrIP(u.Hostname())
}

// ResolveUpdateCandidate extracts a verified PixelTunnel_v4 update candidate for the current
// runtime OS/Arch from doc if doc.LatestVersion is strictly greater than currentVersion.
func ResolveUpdateCandidate(doc *ManifestDocument, currentVersion string) (*UpdateCandidate, bool) {
	return resolveUpdateCandidateForOSArch(doc, currentVersion, runtime.GOOS, runtime.GOARCH)
}

func platformAssetCandidateKeys(goos, goarch string) []string {
	switch strings.ToLower(strings.TrimSpace(goos)) {
	case "windows":
		if strings.EqualFold(strings.TrimSpace(goarch), "amd64") {
			return []string{PlatformAssetKeyWindowsV4AMD64}
		}
	case "linux":
		switch strings.ToLower(strings.TrimSpace(goarch)) {
		case "amd64":
			return []string{PlatformAssetKeyLinuxV4AMD64, PlatformAssetKeyLinuxAMD64}
		case "arm64":
			return []string{PlatformAssetKeyLinuxV4ARM64, PlatformAssetKeyLinuxARM64}
		}
	case "darwin":
		switch strings.ToLower(strings.TrimSpace(goarch)) {
		case "amd64":
			return []string{PlatformAssetKeyDarwinV4AMD64, PlatformAssetKeyDarwinAMD64}
		case "arm64":
			return []string{PlatformAssetKeyDarwinV4ARM64, PlatformAssetKeyDarwinARM64}
		}
	}
	return nil
}

func resolveUpdateCandidateForOSArch(doc *ManifestDocument, currentVersion, goos, goarch string) (*UpdateCandidate, bool) {
	if doc == nil {
		return nil, false
	}
	latest := strings.TrimSpace(doc.LatestVersion)
	if !parseSemver(latest).valid {
		return nil, false
	}
	cur := strings.TrimSpace(currentVersion)
	if cur == "" {
		cur = AppVersion
	}
	if !parseSemver(cur).valid || CompareSemver(latest, cur) <= 0 {
		return nil, false
	}

	for _, key := range platformAssetCandidateKeys(goos, goarch) {
		asset, ok := doc.PlatformAssets[key]
		if !ok {
			continue
		}
		assetURL := strings.TrimSpace(asset.URL)
		if !IsAllowedUpdateURL(assetURL) {
			return nil, false
		}
		shaNorm, shaOK := normalizeSHA256Hex(asset.SHA256)
		if !shaOK {
			return nil, false
		}
		return &UpdateCandidate{
			Version: NormalizeVersionTag(latest),
			URL:     assetURL,
			SHA256:  shaNorm,
			Source:  key,
		}, true
	}
	return nil, false
}

// ValidateWindowsPEFile checks that path begins with a valid Windows PE MZ header and PE\0\0 signature.
func ValidateWindowsPEFile(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()

	var hdr [128]byte
	n, err := io.ReadFull(f, hdr[:64])
	if err != nil {
		return fmt.Errorf("pe header too short (%d bytes): %w", n, err)
	}
	if hdr[0] != 'M' || hdr[1] != 'Z' {
		return errors.New("invalid PE magic (expected MZ)")
	}
	peOffset := int64(binary.LittleEndian.Uint32(hdr[60:64]))
	if peOffset < 64 || peOffset > 1024*1024 {
		return fmt.Errorf("invalid PE header offset %d", peOffset)
	}
	var peSig [4]byte
	if _, err := f.Seek(peOffset, io.SeekStart); err != nil {
		return err
	}
	if _, err := io.ReadFull(f, peSig[:]); err != nil {
		return fmt.Errorf("read PE signature: %w", err)
	}
	if string(peSig[:]) != "PE\x00\x00" {
		return errors.New("invalid PE signature")
	}
	return nil
}

// ValidateLinuxELFFile checks that path begins with a valid ELF magic header (\x7fELF).
func ValidateLinuxELFFile(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()

	var hdr [52]byte
	n, err := io.ReadFull(f, hdr[:])
	if err != nil {
		return fmt.Errorf("elf header too short (%d bytes): %w", n, err)
	}
	if hdr[0] != 0x7f || hdr[1] != 'E' || hdr[2] != 'L' || hdr[3] != 'F' {
		return errors.New("invalid ELF magic")
	}
	return nil
}

// ValidateDarwinMachOFile checks that path begins with a valid Mach-O or universal binary magic header.
func ValidateDarwinMachOFile(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()

	var hdr [4]byte
	n, err := io.ReadFull(f, hdr[:])
	if err != nil {
		return fmt.Errorf("mach-o header too short (%d bytes): %w", n, err)
	}
	magic := binary.BigEndian.Uint32(hdr[:])
	magicLE := binary.LittleEndian.Uint32(hdr[:])
	switch {
	case magic == 0xfeedface || magic == 0xfeedfacf || magic == 0xcafebabe || magic == 0xcafebabf:
		return nil
	case magicLE == 0xfeedface || magicLE == 0xfeedfacf:
		return nil
	default:
		return errors.New("invalid Mach-O magic")
	}
}

// ValidateUpdateBinaryForOS verifies that path matches the expected executable format for runtime.GOOS.
func ValidateUpdateBinaryForOS(path string) error {
	return validateUpdateBinaryForOS(path, runtime.GOOS)
}

func validateUpdateBinaryForOS(path, goos string) error {
	switch strings.ToLower(strings.TrimSpace(goos)) {
	case "windows":
		return ValidateWindowsPEFile(path)
	case "linux":
		return ValidateLinuxELFFile(path)
	case "darwin":
		return ValidateDarwinMachOFile(path)
	default:
		return nil
	}
}

func newUpdateHTTPClient(proxyAddr string) (*http.Client, func(), error) {
	tr := &http.Transport{
		DialContext: (&net.Dialer{
			Timeout:   10 * time.Second,
			KeepAlive: 15 * time.Second,
		}).DialContext,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 20 * time.Second,
		ExpectContinueTimeout: 2 * time.Second,
		DisableCompression:    false,
		DisableKeepAlives:     true,
		MaxConnsPerHost:       1,
		MaxIdleConnsPerHost:   1,
	}
	if addr := strings.TrimSpace(proxyAddr); addr != "" {
		if !strings.Contains(addr, "://") {
			addr = "http://" + addr
		}
		pu, err := url.Parse(addr)
		if err != nil || pu.Host == "" {
			return nil, func() {}, fmt.Errorf("invalid proxy address %q", proxyAddr)
		}
		tr.Proxy = http.ProxyURL(pu)
	}
	client := &http.Client{
		Transport: tr,
	}
	return client, tr.CloseIdleConnections, nil
}

// DownloadVerifiedUpdate downloads cand.URL via a single-stream HTTP GET (trying proxyAddr first
// when non-empty and falling back once to a direct connection on error), verifies Content-Length
// and streaming SHA-256 into a .part file, and atomically renames to destPath.
func DownloadVerifiedUpdate(ctx context.Context, cand *UpdateCandidate, proxyAddr string, destPath string, progress func(downloaded, total int64)) error {
	return downloadVerifiedUpdate(ctx, cand, proxyAddr, destPath, progress, false, nil)
}

func downloadVerifiedUpdate(
	ctx context.Context,
	cand *UpdateCandidate,
	proxyAddr string,
	destPath string,
	progress func(downloaded, total int64),
	allowTestLoopback bool,
	clientOverride func(proxyAddr string) (*http.Client, func(), error),
) error {
	if cand == nil {
		return errors.New("update candidate is nil")
	}
	rawURL := strings.TrimSpace(cand.URL)
	if !IsAllowedUpdateURL(rawURL) && !(allowTestLoopback && isAllowedLoopbackTestURL(rawURL)) {
		return fmt.Errorf("%w: %q", ErrUpdateInvalidURL, rawURL)
	}
	wantSHA, ok := normalizeSHA256Hex(cand.SHA256)
	if !ok {
		return fmt.Errorf("%w: invalid expected sha256", ErrUpdateInvalidSignature)
	}
	dest := strings.TrimSpace(destPath)
	if dest == "" {
		return errors.New("destination path is required")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, 5*time.Minute)
		defer cancel()
	}

	if err := os.MkdirAll(filepath.Dir(dest), 0755); err != nil {
		return err
	}

	makeClient := newUpdateHTTPClient
	if clientOverride != nil {
		makeClient = clientOverride
	}

	attempt := func(attemptCtx context.Context, useProxy string) error {
		client, closeIdle, err := makeClient(useProxy)
		if err != nil {
			return err
		}
		defer closeIdle()

		partPath := dest + ".part"
		_ = os.Remove(partPath)
		cleanupPart := true
		defer func() {
			if cleanupPart {
				_ = os.Remove(partPath)
			}
		}()

		req, err := http.NewRequestWithContext(attemptCtx, http.MethodGet, rawURL, nil)
		if err != nil {
			return err
		}
		req.Header.Del("Range")
		req.Header.Set("User-Agent", "PixelTunnel/"+AppVersion)

		resp, err := client.Do(req)
		if err != nil {
			return err
		}
		defer resp.Body.Close()

		if resp.StatusCode != http.StatusOK {
			return fmt.Errorf("unexpected HTTP status %d", resp.StatusCode)
		}
		if resp.ContentLength > maxUpdateDownloadBytes {
			return fmt.Errorf("%w: content-length %d", ErrUpdateSizeExceeded, resp.ContentLength)
		}

		f, err := os.OpenFile(partPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0755)
		if err != nil {
			return err
		}
		fileClosed := false
		defer func() {
			if !fileClosed {
				_ = f.Close()
			}
		}()

		h := sha256.New()
		buf := make([]byte, 32*1024)
		lr := io.LimitReader(resp.Body, maxUpdateDownloadBytes+1)
		var written int64
		for {
			nr, rErr := lr.Read(buf)
			if nr > 0 {
				written += int64(nr)
				if written > maxUpdateDownloadBytes {
					return ErrUpdateSizeExceeded
				}
				if _, wErr := f.Write(buf[:nr]); wErr != nil {
					return wErr
				}
				_, _ = h.Write(buf[:nr])
				if progress != nil {
					progress(written, resp.ContentLength)
				}
			}
			if rErr == io.EOF {
				break
			}
			if rErr != nil {
				return rErr
			}
		}

		if err := f.Close(); err != nil {
			fileClosed = true
			return err
		}
		fileClosed = true

		if written == 0 {
			return fmt.Errorf("%w: empty response body", ErrUpdateTruncated)
		}
		if resp.ContentLength > 0 && written != resp.ContentLength {
			return fmt.Errorf("%w: got %d bytes, want %d", ErrUpdateTruncated, written, resp.ContentLength)
		}

		gotSHA := hex.EncodeToString(h.Sum(nil))
		if gotSHA != wantSHA {
			return fmt.Errorf("%w: got %s, want %s", ErrUpdateBadDigest, gotSHA, wantSHA)
		}

		if err := os.Rename(partPath, dest); err != nil {
			return err
		}
		cleanupPart = false
		return nil
	}

	trimmedProxy := strings.TrimSpace(proxyAddr)
	if trimmedProxy != "" {
		proxyErr := attempt(ctx, trimmedProxy)
		if proxyErr == nil {
			return nil
		}
		if ctx.Err() != nil {
			return proxyErr
		}
		directErr := attempt(ctx, "")
		if directErr != nil {
			return fmt.Errorf("proxy download failed (%v); direct fallback failed: %w", proxyErr, directErr)
		}
		return nil
	}

	return attempt(ctx, "")
}

// VerifyStagedBinarySelftest runs "<exePath> --selftest" silently and verifies exit code 0 and JSON {"ok":true}.
func VerifyStagedBinarySelftest(ctx context.Context, exePath string) error {
	return verifyStagedBinarySelftest(ctx, exePath, nil)
}

func verifyStagedBinarySelftest(
	ctx context.Context,
	exePath string,
	cmdBuilder func(runCtx context.Context, target string) *exec.Cmd,
) error {
	target := strings.TrimSpace(exePath)
	if target == "" {
		return errors.New("staged executable path is empty")
	}
	info, err := os.Stat(target)
	if err != nil {
		return fmt.Errorf("stat staged executable: %w", err)
	}
	if info.IsDir() {
		return fmt.Errorf("staged path %q is a directory", target)
	}
	if err := ValidateUpdateBinaryForOS(target); err != nil {
		return fmt.Errorf("%w: %v", ErrUpdateSelftestFailed, err)
	}
	if ctx == nil {
		ctx = context.Background()
	}
	runCtx, cancel := context.WithTimeout(ctx, selftestTimeout)
	defer cancel()

	var cmd *exec.Cmd
	if cmdBuilder != nil {
		cmd = cmdBuilder(runCtx, target)
	} else {
		cmd = exec.CommandContext(runCtx, target, "--selftest")
	}
	cmd.Dir = filepath.Dir(target)
	applyWindowsProcAttr(cmd, windowsCreateNoWindow)

	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	if err := cmd.Run(); err != nil {
		errOut := strings.TrimSpace(stderr.String())
		if errOut == "" {
			errOut = strings.TrimSpace(stdout.String())
		}
		if errOut != "" {
			return fmt.Errorf("%w: %v (%s)", ErrUpdateSelftestFailed, err, errOut)
		}
		return fmt.Errorf("%w: %v", ErrUpdateSelftestFailed, err)
	}

	var parsed struct {
		OK bool `json:"ok"`
	}
	if err := json.Unmarshal(bytes.TrimSpace(stdout.Bytes()), &parsed); err != nil {
		return fmt.Errorf("%w: parse selftest JSON: %v", ErrUpdateSelftestFailed, err)
	}
	if !parsed.OK {
		return fmt.Errorf("%w: selftest returned ok=false", ErrUpdateSelftestFailed)
	}
	return nil
}

// StageAndSwapExecutable atomically replaces currentExePath with stagedExePath when its directory
// is writable (backing up currentExePath to .old and rolling back on mid-way swap failure), or falls
// back to staging under <LocalAppData>\PixelTunnel_v4\bin\PixelTunnel_v4-<ver>.exe when not writable.
func StageAndSwapExecutable(currentExePath, stagedExePath string) (launchPath string, backupPath string, replaced bool, err error) {
	return stageAndSwapExecutable(currentExePath, stagedExePath, "", defaultSwapOps())
}

type swapOps struct {
	checkDirWritable func(dir string) error
	renameFile       func(oldpath, newpath string) error
	installFile      func(src, dst string) error
	removeFile       func(path string) error
	statFile         func(path string) (os.FileInfo, error)
}

func defaultSwapOps() swapOps {
	return swapOps{
		checkDirWritable: checkDirectoryWritable,
		renameFile:       os.Rename,
		installFile:      moveOrCopyUpdateFile,
		removeFile:       os.Remove,
		statFile:         os.Stat,
	}
}

func checkDirectoryWritable(dir string) error {
	f, err := os.CreateTemp(dir, ".pixel-write-probe-*.tmp")
	if err != nil {
		return err
	}
	name := f.Name()
	_ = f.Close()
	_ = os.Remove(name)
	return nil
}

func isPermissionDeniedErr(err error) bool {
	if err == nil {
		return false
	}
	if os.IsPermission(err) || errors.Is(err, os.ErrPermission) {
		return true
	}
	// Windows ERROR_ACCESS_DENIED (5)
	var errno syscall.Errno
	if errors.As(err, &errno) && errno == 5 {
		return true
	}
	low := strings.ToLower(err.Error())
	return strings.Contains(low, "access is denied") || strings.Contains(low, "permission denied")
}

func extractVersionFromPathOrDefault(stagedExePath, explicitVer string) string {
	if v := strings.TrimSpace(explicitVer); v != "" {
		return strings.TrimPrefix(NormalizeVersionTag(v), "v")
	}
	base := filepath.Base(stagedExePath)
	if m := semverExtractRegex.FindStringSubmatch(base); len(m) == 2 {
		return m[1]
	}
	return strings.TrimPrefix(AppVersion, "v")
}

// VerifyFileSHA256 verifies that the file at path matches wantHex (case-insensitive SHA-256 hex).
func VerifyFileSHA256(path, wantHex string) error {
	want, ok := normalizeSHA256Hex(wantHex)
	if !ok {
		return fmt.Errorf("%w: invalid expected sha256", ErrUpdateBadDigest)
	}
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return err
	}
	got := hex.EncodeToString(h.Sum(nil))
	if got != want {
		return fmt.Errorf("%w: got %s, want %s", ErrUpdateBadDigest, got, want)
	}
	return nil
}

func resolveFallbackBinDir(stagedExePath, localAppDataOverride string) string {
	// CLI-07: when elevated on Windows, refuse persisting future-elevated binaries in %LOCALAPPDATA%.
	if localAppDataOverride == "" && runtime.GOOS == "windows" && IsProcessElevated() {
		if dir, err := ResolveElevatedAdminSubdir("bin"); err == nil && dir != "" {
			return dir
		}
	}
	local := strings.TrimSpace(localAppDataOverride)
	if local == "" {
		local = strings.TrimSpace(os.Getenv("LOCALAPPDATA"))
	}
	if local != "" {
		return filepath.Join(local, "PixelTunnel_v4", "bin")
	}
	if cacheDir, err := os.UserCacheDir(); err == nil && strings.TrimSpace(cacheDir) != "" {
		return filepath.Join(cacheDir, "PixelTunnel_v4", "bin")
	}
	return filepath.Dir(stagedExePath)
}

func stageAndSwapExecutable(currentExePath, stagedExePath, localAppDataOverride string, ops swapOps) (launchPath string, backupPath string, replaced bool, err error) {
	cur := strings.TrimSpace(currentExePath)
	staged := strings.TrimSpace(stagedExePath)
	if cur == "" || staged == "" {
		return "", "", false, errors.New("currentExePath and stagedExePath are required")
	}

	stInfo, sErr := ops.statFile(staged)
	if sErr != nil {
		return "", "", false, fmt.Errorf("stat staged executable: %w", sErr)
	}
	if stInfo.IsDir() || stInfo.Size() == 0 {
		return "", "", false, errors.New("staged executable must be a non-empty file")
	}

	stageToFallback := func() (string, string, bool, error) {
		if localAppDataOverride == "" && runtime.GOOS == "windows" && IsProcessElevated() {
			if _, err := ResolveElevatedAdminSubdir("bin"); err != nil {
				return "", "", false, fmt.Errorf("hardened elevated bin dir unavailable: %w", err)
			}
		}
		ver := extractVersionFromPathOrDefault(staged, "")
		binDir := resolveFallbackBinDir(staged, localAppDataOverride)
		fallbackName := fmt.Sprintf("PixelTunnel_v4-%s.exe", ver)
		if runtime.GOOS != "windows" {
			fallbackName = fmt.Sprintf("pixeltunnel-%s", ver)
		}
		fallbackPath := filepath.Join(binDir, fallbackName)
		if err := ops.installFile(staged, fallbackPath); err != nil {
			return "", "", false, fmt.Errorf("stage fallback executable: %w", err)
		}
		return fallbackPath, "", false, nil
	}

	curDir := filepath.Dir(cur)
	if wErr := ops.checkDirWritable(curDir); wErr != nil {
		if isPermissionDeniedErr(wErr) {
			return stageToFallback()
		}
		return "", "", false, fmt.Errorf("check install directory writable: %w", wErr)
	}

	oldPath := cur + ".old"
	_ = ops.removeFile(oldPath)

	movedOld := false
	if _, statErr := ops.statFile(cur); statErr == nil {
		if rErr := ops.renameFile(cur, oldPath); rErr != nil {
			if isPermissionDeniedErr(rErr) {
				return stageToFallback()
			}
			return "", "", false, fmt.Errorf("rename current executable to .old: %w", rErr)
		}
		movedOld = true
	}

	if iErr := ops.installFile(staged, cur); iErr != nil {
		if movedOld {
			_ = ops.renameFile(oldPath, cur)
		}
		return "", "", false, fmt.Errorf("install staged executable (rolled back): %w", iErr)
	}

	if !movedOld {
		oldPath = ""
	}
	return cur, oldPath, true, nil
}

func moveOrCopyUpdateFile(src, dst string) error {
	if filepath.Clean(src) == filepath.Clean(dst) {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0755); err != nil {
		return err
	}
	if err := os.Rename(src, dst); err == nil {
		return nil
	}
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()

	mode := os.FileMode(0755)
	if info, sErr := in.Stat(); sErr == nil && info.Mode() != 0 {
		mode = info.Mode()
	}

	f, err := os.CreateTemp(filepath.Dir(dst), filepath.Base(dst)+".*.staged.tmp")
	if err != nil {
		return err
	}
	tmp := f.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmp)
		}
	}()

	if _, err := io.Copy(f, in); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Chmod(mode); err != nil && runtime.GOOS != "windows" {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, dst); err != nil {
		return err
	}
	cleanup = false
	_ = in.Close()
	_ = os.Remove(src)
	return nil
}

func buildReplacementExecCommand(exePath string, extraArgs []string) *exec.Cmd {
	args := make([]string, 0, len(extraArgs)+1)
	args = append(args, "--replace")
	seenBool := map[string]bool{"--replace": true}
	for _, a := range extraArgs {
		trimmed := strings.TrimSpace(a)
		if trimmed == "" {
			continue
		}
		if trimmed == "--replace" || trimmed == "--connect" || trimmed == "--tray" {
			if seenBool[trimmed] {
				continue
			}
			seenBool[trimmed] = true
			args = append(args, trimmed)
			continue
		}
		args = append(args, a)
	}
	cmd := exec.Command(exePath, args...)
	cmd.Dir = filepath.Dir(exePath)
	applyWindowsProcAttr(cmd, windowsCreateNewProcessGroup|windowsDetachedProcess)
	return cmd
}

// LaunchReplacementExecutable starts exePath detached with "--replace" and preserved extraArgs,
// releasing the process handle immediately without waiting.
func LaunchReplacementExecutable(exePath string, extraArgs []string) error {
	target := strings.TrimSpace(exePath)
	if target == "" {
		return errors.New("replacement executable path is empty")
	}
	info, err := os.Stat(target)
	if err != nil {
		return fmt.Errorf("stat replacement executable: %w", err)
	}
	if info.IsDir() {
		return fmt.Errorf("replacement path %q is a directory", target)
	}

	cmd := buildReplacementExecCommand(target, extraArgs)
	if err := cmd.Start(); err != nil {
		return err
	}
	if cmd.Process != nil {
		_ = cmd.Process.Release()
	}
	return nil
}

// CleanupStaleUpdateArtifacts performs best-effort startup cleanup of leftover .old, .part, and
// *.staged.tmp files next to currentExePath and inside <localAppDataDir>\updates\.
func CleanupStaleUpdateArtifacts(currentExePath string, localAppDataDir string) {
	if cur := strings.TrimSpace(currentExePath); cur != "" {
		_ = os.Remove(cur + ".old")
		_ = os.Remove(cur + ".part")
		cleanupMatchingDirArtifacts(filepath.Dir(cur), false)
	}
	if local := strings.TrimSpace(localAppDataDir); local != "" {
		cleanupMatchingDirArtifacts(filepath.Join(local, "updates"), true)
		if !strings.EqualFold(filepath.Base(filepath.Clean(local)), "PixelTunnel_v4") {
			cleanupMatchingDirArtifacts(filepath.Join(local, "PixelTunnel_v4", "updates"), true)
		}
	}
}

func cleanupMatchingDirArtifacts(dir string, includeOld bool) {
	if strings.TrimSpace(dir) == "" {
		return
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, ent := range entries {
		if ent.IsDir() {
			continue
		}
		low := strings.ToLower(ent.Name())
		if strings.HasSuffix(low, ".staged.tmp") || strings.HasSuffix(low, ".part") || (includeOld && strings.HasSuffix(low, ".old")) {
			_ = os.Remove(filepath.Join(dir, ent.Name()))
		}
	}
}

func applyWindowsProcAttr(cmd *exec.Cmd, creationFlags uint32) {
	if runtime.GOOS != "windows" || cmd == nil {
		return
	}
	attr := &syscall.SysProcAttr{}
	v := reflect.ValueOf(attr).Elem()
	if f := v.FieldByName("HideWindow"); f.IsValid() && f.CanSet() && f.Kind() == reflect.Bool {
		f.SetBool(true)
	}
	if creationFlags != 0 {
		if f := v.FieldByName("CreationFlags"); f.IsValid() && f.CanSet() && f.Kind() == reflect.Uint32 {
			f.SetUint(uint64(creationFlags))
		}
	}
	cmd.SysProcAttr = attr
}
