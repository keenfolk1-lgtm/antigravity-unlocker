package core

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
)

func makeTestPEBytes(size int) []byte {
	if size < 256 {
		size = 256
	}
	buf := make([]byte, size)
	buf[0] = 'M'
	buf[1] = 'Z'
	const peOffset = 0x80
	binary.LittleEndian.PutUint32(buf[60:64], peOffset)
	copy(buf[peOffset:peOffset+4], "PE\x00\x00")
	for i := peOffset + 4; i < len(buf); i++ {
		buf[i] = byte((i * 31) & 0xff)
	}
	return buf
}

func sha256HexBytes(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func TestCompareSemver(t *testing.T) {
	if AppVersion != "v4.2.10" {
		t.Fatalf("AppVersion = %q, want v4.2.10", AppVersion)
	}

	cases := []struct {
		a, b string
		want int
	}{
		{"v4.2.5", "4.2.5", 0},
		{"V4.2.5", "v4.2.5", 0},
		{"4.2.7", "v4.2.6", 1},
		{"v4.2.6", "4.2.7", -1},
		{"v4.10.0", "v4.2.9", 1},
		{"v4.2", "v4.2.0", 0},
		{"v5.0.0", "v4.99.99", 1},
		{"v4.2.5", "v4.2.5-rc1", 1},
		{"v4.2.5-rc1", "v4.2.5", -1},
		{"v4.2.5+build1", "4.2.5", 0},
		{"invalid", "v4.2.5", -1},
		{"v4.2.5", "invalid", 1},
		{"", "", 0},
	}
	for _, tc := range cases {
		got := CompareSemver(tc.a, tc.b)
		if got != tc.want {
			t.Errorf("CompareSemver(%q, %q) = %d, want %d", tc.a, tc.b, got, tc.want)
		}
	}
}

func TestIsAllowedUpdateURL(t *testing.T) {
	allowed := []string{
		"https://github.com/keenfolk1-lgtm/antigravity-unlocker/releases/download/v4.2.6/PixelTunnel_v4.exe",
		"https://objects.githubusercontent.com/github-production-release-asset-2e65be/abc",
		"https://release-assets.githubusercontent.com/foo/bar.exe",
		"https://pixelstore.space/releases/PixelTunnel_v4.exe",
		"https://ai.pixelstore.space/releases/PixelTunnel_v4.exe",
		"https://dl.cdn.pixelstore.space/PixelTunnel_v4.exe",
		"https://github.com:443/keenfolk1-lgtm/antigravity-unlocker/releases/download/v4.2.6/PixelTunnel_v4.exe",
	}
	for _, u := range allowed {
		if !IsAllowedUpdateURL(u) {
			t.Errorf("IsAllowedUpdateURL(%q) = false, want true", u)
		}
	}

	rejected := []string{
		"",
		"   ",
		"http://github.com/keenfolk1-lgtm/antigravity-unlocker/releases/download/v4.2.6/PixelTunnel_v4.exe",
		"http://127.0.0.1:8080/PixelTunnel_v4.exe",
		"http://localhost/PixelTunnel_v4.exe",
		"https://127.0.0.1/PixelTunnel_v4.exe",
		"https://evil.com/PixelTunnel_v4.exe",
		"https://evilpixelstore.space/PixelTunnel_v4.exe",
		"https://github.com.evil.com/PixelTunnel_v4.exe",
		"https://user:pass@github.com/PixelTunnel_v4.exe",
		"https://github.com:8443/PixelTunnel_v4.exe",
		"https://.pixelstore.space/PixelTunnel_v4.exe",
		"ftp://github.com/PixelTunnel_v4.exe",
	}
	for _, u := range rejected {
		if IsAllowedUpdateURL(u) {
			t.Errorf("IsAllowedUpdateURL(%q) = true, want false", u)
		}
	}
}

func TestResolveUpdateCandidate(t *testing.T) {
	validSHAUpper := strings.ToUpper(strings.Repeat("ab", 32))
	validSHALower := strings.ToLower(validSHAUpper)
	validURL := "https://github.com/keenfolk1-lgtm/antigravity-unlocker/releases/download/v4.2.6/PixelTunnel_v4.exe"

	t.Run("valid windows_v4_amd64 candidate", func(t *testing.T) {
		doc := &ManifestDocument{
			LatestVersion: "4.2.6",
			UpdateURL:     "https://github.com/legacy/v3/PixelTunnel.exe",
			UpdateSHA256:  strings.Repeat("ff", 32),
			PlatformAssets: map[string]PlatformAsset{
				PlatformAssetKeyWindowsV4AMD64: {
					URL:    validURL,
					SHA256: validSHAUpper,
				},
			},
		}
		cand, ok := ResolveUpdateCandidate(doc, "v4.2.5")
		if !ok || cand == nil {
			t.Fatalf("ResolveUpdateCandidate returned ok=%v, want true", ok)
		}
		if cand.Version != "v4.2.6" {
			t.Fatalf("Version = %q, want v4.2.6", cand.Version)
		}
		if cand.URL != validURL {
			t.Fatalf("URL = %q, want %q", cand.URL, validURL)
		}
		if cand.SHA256 != validSHALower {
			t.Fatalf("SHA256 = %q, want %q", cand.SHA256, validSHALower)
		}
		if cand.Source != PlatformAssetKeyWindowsV4AMD64 {
			t.Fatalf("Source = %q, want %q", cand.Source, PlatformAssetKeyWindowsV4AMD64)
		}
	})

	t.Run("ignores legacy UpdateURL when windows_v4_amd64 absent", func(t *testing.T) {
		doc := &ManifestDocument{
			LatestVersion: "v4.2.6",
			UpdateURL:     validURL,
			UpdateSHA256:  validSHALower,
		}
		if cand, ok := ResolveUpdateCandidate(doc, "v4.2.5"); ok || cand != nil {
			t.Fatalf("expected legacy UpdateURL without windows_v4_amd64 to be ignored, got %+v", cand)
		}
	})

	t.Run("rejects missing or bad SHA256", func(t *testing.T) {
		for _, badSHA := range []string{"", "abc123", strings.Repeat("zz", 32), strings.Repeat("ab", 31)} {
			doc := &ManifestDocument{
				LatestVersion: "v4.2.6",
				UpdateURL:     validURL,
				UpdateSHA256:  validSHALower,
				PlatformAssets: map[string]PlatformAsset{
					PlatformAssetKeyWindowsV4AMD64: {URL: validURL, SHA256: badSHA},
				},
			}
			if cand, ok := ResolveUpdateCandidate(doc, "v4.2.5"); ok || cand != nil {
				t.Fatalf("expected bad sha256 %q to be rejected, got %+v", badSHA, cand)
			}
		}
	})

	t.Run("rejects disallowed asset URL", func(t *testing.T) {
		doc := &ManifestDocument{
			LatestVersion: "v4.2.6",
			PlatformAssets: map[string]PlatformAsset{
				PlatformAssetKeyWindowsV4AMD64: {
					URL:    "http://github.com/keenfolk1-lgtm/antigravity-unlocker/releases/download/v4.2.6/PixelTunnel_v4.exe",
					SHA256: validSHALower,
				},
			},
		}
		if cand, ok := ResolveUpdateCandidate(doc, "v4.2.5"); ok || cand != nil {
			t.Fatalf("expected http URL to be rejected, got %+v", cand)
		}
	})

	t.Run("rejects equal and downgrade versions", func(t *testing.T) {
		for _, ver := range []string{"v4.2.5", "4.2.5", "v4.2.4", "3.1.0", "", "not-a-semver"} {
			doc := &ManifestDocument{
				LatestVersion: ver,
				PlatformAssets: map[string]PlatformAsset{
					PlatformAssetKeyWindowsV4AMD64: {URL: validURL, SHA256: validSHALower},
				},
			}
			if cand, ok := ResolveUpdateCandidate(doc, "v4.2.5"); ok || cand != nil {
				t.Fatalf("expected version %q vs v4.2.5 to be rejected, got %+v", ver, cand)
			}
		}
		if cand, ok := ResolveUpdateCandidate(nil, "v4.2.5"); ok || cand != nil {
			t.Fatalf("expected nil doc to be rejected")
		}
	})

	t.Run("linux amd64 prefers linux_v4_amd64 and falls back to linux-amd64", func(t *testing.T) {
		linuxURL := "https://github.com/keenfolk1-lgtm/antigravity-unlocker/releases/download/v4.2.10/pixeltunnel-linux-amd64"
		docFallback := &ManifestDocument{
			LatestVersion: "v4.2.10",
			PlatformAssets: map[string]PlatformAsset{
				PlatformAssetKeyLinuxAMD64: {URL: linuxURL, SHA256: validSHALower},
			},
		}
		cand, ok := resolveUpdateCandidateForOSArch(docFallback, "v4.2.9", "linux", "amd64")
		if !ok || cand == nil || cand.Source != PlatformAssetKeyLinuxAMD64 || cand.URL != linuxURL {
			t.Fatalf("expected linux-amd64 fallback candidate, got ok=%v cand=%+v", ok, cand)
		}

		v4URL := "https://github.com/keenfolk1-lgtm/antigravity-unlocker/releases/download/v4.2.10/pixeltunnel_v4-linux-amd64"
		docFallback.PlatformAssets[PlatformAssetKeyLinuxV4AMD64] = PlatformAsset{URL: v4URL, SHA256: validSHALower}
		candV4, ok := resolveUpdateCandidateForOSArch(docFallback, "v4.2.9", "linux", "amd64")
		if !ok || candV4 == nil || candV4.Source != PlatformAssetKeyLinuxV4AMD64 || candV4.URL != v4URL {
			t.Fatalf("expected linux_v4_amd64 primary candidate, got ok=%v cand=%+v", ok, candV4)
		}
	})

	t.Run("linux arm64 prefers linux_v4_arm64 and falls back to linux-arm64", func(t *testing.T) {
		armURL := "https://github.com/keenfolk1-lgtm/antigravity-unlocker/releases/download/v4.2.10/pixeltunnel-linux-arm64"
		doc := &ManifestDocument{
			LatestVersion: "v4.2.10",
			PlatformAssets: map[string]PlatformAsset{
				PlatformAssetKeyLinuxARM64: {URL: armURL, SHA256: validSHALower},
			},
		}
		cand, ok := resolveUpdateCandidateForOSArch(doc, "v4.2.9", "linux", "arm64")
		if !ok || cand == nil || cand.Source != PlatformAssetKeyLinuxARM64 {
			t.Fatalf("expected linux-arm64 fallback candidate, got ok=%v cand=%+v", ok, cand)
		}

		v4ArmURL := "https://github.com/keenfolk1-lgtm/antigravity-unlocker/releases/download/v4.2.10/pixeltunnel_v4-linux-arm64"
		doc.PlatformAssets[PlatformAssetKeyLinuxV4ARM64] = PlatformAsset{URL: v4ArmURL, SHA256: validSHALower}
		candV4, ok := resolveUpdateCandidateForOSArch(doc, "v4.2.9", "linux", "arm64")
		if !ok || candV4 == nil || candV4.Source != PlatformAssetKeyLinuxV4ARM64 {
			t.Fatalf("expected linux_v4_arm64 primary candidate, got ok=%v cand=%+v", ok, candV4)
		}
	})
}

func makeTestELFBytes(size int) []byte {
	if size < 64 {
		size = 64
	}
	buf := make([]byte, size)
	copy(buf[:4], "\x7fELF")
	buf[4] = 2 // 64-bit
	buf[5] = 1 // little-endian
	buf[6] = 1 // ELF version
	return buf
}

func TestValidateUpdateBinaryForOS(t *testing.T) {
	dir := t.TempDir()
	pePath := filepath.Join(dir, "app.exe")
	elfPath := filepath.Join(dir, "app-linux")
	badPath := filepath.Join(dir, "bad.bin")

	if err := os.WriteFile(pePath, makeTestPEBytes(512), 0o755); err != nil {
		t.Fatalf("write pe: %v", err)
	}
	if err := os.WriteFile(elfPath, makeTestELFBytes(512), 0o755); err != nil {
		t.Fatalf("write elf: %v", err)
	}
	if err := os.WriteFile(badPath, []byte("not-a-binary"), 0o644); err != nil {
		t.Fatalf("write bad: %v", err)
	}

	if err := validateUpdateBinaryForOS(pePath, "windows"); err != nil {
		t.Fatalf("expected valid PE on windows: %v", err)
	}
	if err := validateUpdateBinaryForOS(elfPath, "windows"); err == nil {
		t.Fatalf("expected ELF to fail windows PE check")
	}
	if err := validateUpdateBinaryForOS(elfPath, "linux"); err != nil {
		t.Fatalf("expected valid ELF on linux: %v", err)
	}
	if err := validateUpdateBinaryForOS(pePath, "linux"); err == nil {
		t.Fatalf("expected PE to fail linux ELF check")
	}
	if err := validateUpdateBinaryForOS(badPath, "linux"); err == nil {
		t.Fatalf("expected short non-ELF to fail linux check")
	}
}

func TestDownloadVerifiedUpdate(t *testing.T) {
	payload := makeTestPEBytes(4096)
	wantSHA := sha256HexBytes(payload)

	t.Run("exported DownloadVerifiedUpdate rejects insecure loopback URL", func(t *testing.T) {
		dest := filepath.Join(t.TempDir(), "PixelTunnel_v4.exe")
		err := DownloadVerifiedUpdate(context.Background(), &UpdateCandidate{
			Version: "v4.2.6",
			URL:     "http://127.0.0.1:9999/PixelTunnel_v4.exe",
			SHA256:  wantSHA,
		}, "", dest, nil)
		if !errors.Is(err, ErrUpdateInvalidURL) {
			t.Fatalf("err = %v, want ErrUpdateInvalidURL", err)
		}
	})

	t.Run("successful single-stream download without Range header", func(t *testing.T) {
		var sawRange atomic.Bool
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Range") != "" {
				sawRange.Store(true)
			}
			w.Header().Set("Content-Length", fmt.Sprintf("%d", len(payload)))
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(payload)
		}))
		defer srv.Close()

		dest := filepath.Join(t.TempDir(), "PixelTunnel_v4.exe")
		var lastDownloaded, lastTotal int64
		var progressCalls int
		err := downloadVerifiedUpdate(context.Background(), &UpdateCandidate{
			Version: "v4.2.6",
			URL:     srv.URL + "/PixelTunnel_v4.exe",
			SHA256:  wantSHA,
		}, "", dest, func(downloaded, total int64) {
			progressCalls++
			lastDownloaded = downloaded
			lastTotal = total
		}, true, nil)
		if err != nil {
			t.Fatalf("downloadVerifiedUpdate failed: %v", err)
		}
		if sawRange.Load() {
			t.Fatalf("expected no Range header on single-stream download")
		}
		if progressCalls == 0 || lastDownloaded != int64(len(payload)) || lastTotal != int64(len(payload)) {
			t.Fatalf("unexpected progress: calls=%d downloaded=%d total=%d", progressCalls, lastDownloaded, lastTotal)
		}
		got, err := os.ReadFile(dest)
		if err != nil {
			t.Fatalf("read dest: %v", err)
		}
		if !bytes.Equal(got, payload) {
			t.Fatalf("downloaded bytes mismatch")
		}
		if err := ValidateWindowsPEFile(dest); err != nil {
			t.Fatalf("ValidateWindowsPEFile failed: %v", err)
		}
		if _, err := os.Stat(dest + ".part"); !os.IsNotExist(err) {
			t.Fatalf("expected .part file to be cleaned up, stat err=%v", err)
		}
	})

	t.Run("proxy failure falls back once to direct connection", func(t *testing.T) {
		var directHits atomic.Int32
		directSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			directHits.Add(1)
			w.Header().Set("Content-Length", fmt.Sprintf("%d", len(payload)))
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(payload)
		}))
		defer directSrv.Close()

		var proxyHits atomic.Int32
		badProxySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			proxyHits.Add(1)
			http.Error(w, "proxy upstream broken", http.StatusBadGateway)
		}))
		defer badProxySrv.Close()

		dest := filepath.Join(t.TempDir(), "PixelTunnel_v4.exe")
		err := downloadVerifiedUpdate(context.Background(), &UpdateCandidate{
			Version: "v4.2.6",
			URL:     directSrv.URL + "/PixelTunnel_v4.exe",
			SHA256:  wantSHA,
		}, strings.TrimPrefix(badProxySrv.URL, "http://"), dest, nil, true, nil)
		if err != nil {
			t.Fatalf("expected direct fallback to succeed, got: %v", err)
		}
		if proxyHits.Load() != 1 || directHits.Load() != 1 {
			t.Fatalf("expected 1 proxy attempt and 1 direct attempt, got proxy=%d direct=%d", proxyHits.Load(), directHits.Load())
		}
		got, err := os.ReadFile(dest)
		if err != nil || !bytes.Equal(got, payload) {
			t.Fatalf("fallback downloaded bytes invalid (err=%v)", err)
		}
	})

	t.Run("SHA-256 mismatch rejects and removes .part", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Length", fmt.Sprintf("%d", len(payload)))
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(payload)
		}))
		defer srv.Close()

		dest := filepath.Join(t.TempDir(), "PixelTunnel_v4.exe")
		wrongSHA := strings.Repeat("0", 64)
		err := downloadVerifiedUpdate(context.Background(), &UpdateCandidate{
			Version: "v4.2.6",
			URL:     srv.URL + "/PixelTunnel_v4.exe",
			SHA256:  wrongSHA,
		}, "", dest, nil, true, nil)
		if !errors.Is(err, ErrUpdateBadDigest) {
			t.Fatalf("err = %v, want ErrUpdateBadDigest", err)
		}
		if _, statErr := os.Stat(dest); !os.IsNotExist(statErr) {
			t.Fatalf("dest should not exist after SHA mismatch")
		}
		if _, statErr := os.Stat(dest + ".part"); !os.IsNotExist(statErr) {
			t.Fatalf(".part should be deleted after SHA mismatch")
		}
	})

	t.Run("truncated Content-Length is rejected", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen: %v", err)
		}
		defer ln.Close()

		done := make(chan struct{})
		go func() {
			defer close(done)
			conn, aErr := ln.Accept()
			if aErr != nil {
				return
			}
			defer conn.Close()
			buf := make([]byte, 1024)
			_, _ = conn.Read(buf)
			_, _ = io.WriteString(conn, fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n", len(payload)))
			_, _ = conn.Write(payload[:len(payload)/2])
		}()

		dest := filepath.Join(t.TempDir(), "PixelTunnel_v4.exe")
		err = downloadVerifiedUpdate(context.Background(), &UpdateCandidate{
			Version: "v4.2.6",
			URL:     "http://" + ln.Addr().String() + "/PixelTunnel_v4.exe",
			SHA256:  wantSHA,
		}, "", dest, nil, true, nil)
		<-done
		if err == nil {
			t.Fatalf("expected error on truncated Content-Length stream")
		}
		if _, statErr := os.Stat(dest); !os.IsNotExist(statErr) {
			t.Fatalf("dest should not exist after truncated stream")
		}
		if _, statErr := os.Stat(dest + ".part"); !os.IsNotExist(statErr) {
			t.Fatalf(".part should be deleted after truncated stream")
		}
	})
}

func TestVerifyStagedBinarySelftestHelper(t *testing.T) {
	if os.Getenv("PIXEL_TEST_SELFTEST_HELPER") != "1" {
		return
	}
	mode := os.Getenv("PIXEL_TEST_SELFTEST_MODE")
	switch mode {
	case "ok":
		fmt.Println(`{"ok":true,"pac_bytes":4011}`)
		os.Exit(0)
	case "not_ok":
		fmt.Println(`{"ok":false}`)
		os.Exit(0)
	case "bad_json":
		fmt.Println(`not-json`)
		os.Exit(0)
	default:
		fmt.Fprintln(os.Stderr, "simulated selftest crash")
		os.Exit(2)
	}
}

func TestVerifyStagedBinarySelftest(t *testing.T) {
	if err := VerifyStagedBinarySelftest(context.Background(), ""); err == nil {
		t.Fatalf("expected error for empty path")
	}
	if err := VerifyStagedBinarySelftest(context.Background(), filepath.Join(t.TempDir(), "missing.exe")); err == nil {
		t.Fatalf("expected error for missing file")
	}
	if err := VerifyStagedBinarySelftest(context.Background(), t.TempDir()); err == nil {
		t.Fatalf("expected error for directory path")
	}

	selfExe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	runWithMode := func(mode string) error {
		return verifyStagedBinarySelftest(context.Background(), selfExe, func(runCtx context.Context, target string) *exec.Cmd {
			cmd := exec.CommandContext(runCtx, target, "-test.run=^TestVerifyStagedBinarySelftestHelper$")
			cmd.Env = append(os.Environ(), "PIXEL_TEST_SELFTEST_HELPER=1", "PIXEL_TEST_SELFTEST_MODE="+mode)
			return cmd
		})
	}

	if err := runWithMode("ok"); err != nil {
		t.Fatalf("selftest ok mode failed: %v", err)
	}
	for _, failMode := range []string{"not_ok", "bad_json", "exit2"} {
		if err := runWithMode(failMode); !errors.Is(err, ErrUpdateSelftestFailed) {
			t.Fatalf("mode %q: err = %v, want ErrUpdateSelftestFailed", failMode, err)
		}
	}
}

func TestStageAndSwapExecutable(t *testing.T) {
	t.Run("writable directory atomic swap", func(t *testing.T) {
		dir := t.TempDir()
		curPath := filepath.Join(dir, "PixelTunnel_v4.exe")
		stagedDir := t.TempDir()
		stagedPath := filepath.Join(stagedDir, "PixelTunnel_v4-4.2.6.exe")

		oldBytes := []byte("old-v4.2.5-binary")
		newBytes := []byte("new-v4.2.6-binary")
		if err := os.WriteFile(curPath, oldBytes, 0755); err != nil {
			t.Fatalf("write cur: %v", err)
		}
		if err := os.WriteFile(stagedPath, newBytes, 0755); err != nil {
			t.Fatalf("write staged: %v", err)
		}

		launchPath, backupPath, replaced, err := StageAndSwapExecutable(curPath, stagedPath)
		if err != nil {
			t.Fatalf("StageAndSwapExecutable failed: %v", err)
		}
		if !replaced || launchPath != curPath || backupPath != curPath+".old" {
			t.Fatalf("unexpected swap result: launch=%q backup=%q replaced=%v", launchPath, backupPath, replaced)
		}
		gotCur, err := os.ReadFile(curPath)
		if err != nil || !bytes.Equal(gotCur, newBytes) {
			t.Fatalf("cur content mismatch after swap: %v", err)
		}
		gotOld, err := os.ReadFile(backupPath)
		if err != nil || !bytes.Equal(gotOld, oldBytes) {
			t.Fatalf(".old backup content mismatch: %v", err)
		}
	})

	t.Run("mid-way swap failure rolls back .old to current", func(t *testing.T) {
		dir := t.TempDir()
		curPath := filepath.Join(dir, "PixelTunnel_v4.exe")
		stagedPath := filepath.Join(t.TempDir(), "PixelTunnel_v4-4.2.6.exe")

		oldBytes := []byte("original-working-binary")
		if err := os.WriteFile(curPath, oldBytes, 0755); err != nil {
			t.Fatalf("write cur: %v", err)
		}
		if err := os.WriteFile(stagedPath, []byte("new-binary"), 0755); err != nil {
			t.Fatalf("write staged: %v", err)
		}

		ops := defaultSwapOps()
		ops.installFile = func(src, dst string) error {
			return errors.New("simulated disk write failure")
		}

		_, _, replaced, err := stageAndSwapExecutable(curPath, stagedPath, "", ops)
		if err == nil {
			t.Fatalf("expected error on simulated mid-way swap failure")
		}
		if replaced {
			t.Fatalf("expected replaced=false on failure")
		}
		gotCur, readErr := os.ReadFile(curPath)
		if readErr != nil || !bytes.Equal(gotCur, oldBytes) {
			t.Fatalf("expected .old to be rolled back to %q, got err=%v data=%q", curPath, readErr, gotCur)
		}
		if _, oldErr := os.Stat(curPath + ".old"); !os.IsNotExist(oldErr) {
			t.Fatalf("expected .old to be moved back on rollback, stat err=%v", oldErr)
		}
	})

	t.Run("non-writable directory falls back to LocalAppData bin", func(t *testing.T) {
		installDir := t.TempDir()
		localAppData := t.TempDir()
		curPath := filepath.Join(installDir, "PixelTunnel_v4.exe")
		stagedPath := filepath.Join(t.TempDir(), "PixelTunnel_v4-4.2.6.exe")

		oldBytes := []byte("program-files-binary")
		newBytes := []byte("fallback-staged-binary")
		if err := os.WriteFile(curPath, oldBytes, 0755); err != nil {
			t.Fatalf("write cur: %v", err)
		}
		if err := os.WriteFile(stagedPath, newBytes, 0755); err != nil {
			t.Fatalf("write staged: %v", err)
		}

		ops := defaultSwapOps()
		ops.checkDirWritable = func(dir string) error {
			return os.ErrPermission
		}

		launchPath, backupPath, replaced, err := stageAndSwapExecutable(curPath, stagedPath, localAppData, ops)
		if err != nil {
			t.Fatalf("fallback stage failed: %v", err)
		}
		wantFallback := filepath.Join(localAppData, "PixelTunnel_v4", "bin", "PixelTunnel_v4-4.2.6.exe")
		if replaced || backupPath != "" || launchPath != wantFallback {
			t.Fatalf("unexpected fallback result: launch=%q (want %q), backup=%q, replaced=%v", launchPath, wantFallback, backupPath, replaced)
		}
		gotFallback, err := os.ReadFile(launchPath)
		if err != nil || !bytes.Equal(gotFallback, newBytes) {
			t.Fatalf("fallback binary mismatch: err=%v", err)
		}
		gotCur, err := os.ReadFile(curPath)
		if err != nil || !bytes.Equal(gotCur, oldBytes) {
			t.Fatalf("expected original read-only cur binary untouched, err=%v", err)
		}
	})
}

func TestLaunchReplacementCommandSpec(t *testing.T) {
	if err := LaunchReplacementExecutable("", nil); err == nil {
		t.Fatalf("expected error on empty exePath")
	}
	if err := LaunchReplacementExecutable(t.TempDir(), nil); err == nil {
		t.Fatalf("expected error on directory exePath")
	}

	exePath := filepath.Join(t.TempDir(), "PixelTunnel_v4.exe")
	cmd := buildReplacementExecCommand(exePath, []string{"--connect", "--tray", "--mode", "tun", "--replace", "--connect", "--tray", "", "--region", "NL"})
	wantArgs := []string{exePath, "--replace", "--connect", "--tray", "--mode", "tun", "--region", "NL"}
	if !reflect.DeepEqual(cmd.Args, wantArgs) {
		t.Fatalf("cmd.Args = %v, want %v", cmd.Args, wantArgs)
	}
	if runtime.GOOS == "windows" {
		if cmd.SysProcAttr == nil {
			t.Fatalf("expected Windows SysProcAttr to be populated")
		}
		v := reflect.ValueOf(cmd.SysProcAttr).Elem()
		if !v.FieldByName("HideWindow").Bool() {
			t.Fatalf("expected HideWindow=true")
		}
		wantFlags := uint64(windowsCreateNewProcessGroup | windowsDetachedProcess)
		if got := v.FieldByName("CreationFlags").Uint(); got != wantFlags {
			t.Fatalf("CreationFlags = 0x%x, want 0x%x", got, wantFlags)
		}
	}
}

func TestCleanupStaleUpdateArtifacts(t *testing.T) {
	installDir := t.TempDir()
	localAppData := t.TempDir()
	updatesDir := filepath.Join(localAppData, "updates")
	if err := os.MkdirAll(updatesDir, 0755); err != nil {
		t.Fatalf("mkdir updates: %v", err)
	}

	curExe := filepath.Join(installDir, "PixelTunnel_v4.exe")
	keepFiles := []string{
		curExe,
		filepath.Join(installDir, "config.json"),
		filepath.Join(installDir, "keep.exe"),
		filepath.Join(updatesDir, "PixelTunnel_v4-4.2.6.exe"),
	}
	staleFiles := []string{
		curExe + ".old",
		curExe + ".part",
		filepath.Join(installDir, "PixelTunnel_v4.exe.123.staged.tmp"),
		filepath.Join(installDir, "extra.part"),
		filepath.Join(updatesDir, "dl.part"),
		filepath.Join(updatesDir, "stage.staged.tmp"),
		filepath.Join(updatesDir, "prev.old"),
	}

	for _, p := range append(append([]string(nil), keepFiles...), staleFiles...) {
		if err := os.WriteFile(p, []byte("test"), 0644); err != nil {
			t.Fatalf("write %s: %v", p, err)
		}
	}

	CleanupStaleUpdateArtifacts(curExe, localAppData)

	for _, p := range staleFiles {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Errorf("expected stale file %s to be removed, stat err=%v", p, err)
		}
	}
	for _, p := range keepFiles {
		if _, err := os.Stat(p); err != nil {
			t.Errorf("expected kept file %s to remain, stat err=%v", p, err)
		}
	}

	// Locked artifact must be ignored safely without panicking while other artifacts still clean.
	lockedPart := filepath.Join(installDir, "locked.part")
	lf, lErr := os.OpenFile(lockedPart, os.O_CREATE|os.O_RDWR, 0644)
	if lErr != nil {
		t.Fatalf("open locked file: %v", lErr)
	}
	unlockedPart := filepath.Join(installDir, "unlocked.part")
	if err := os.WriteFile(unlockedPart, []byte("x"), 0644); err != nil {
		_ = lf.Close()
		t.Fatalf("write unlocked file: %v", err)
	}
	CleanupStaleUpdateArtifacts(curExe, localAppData)
	_ = lf.Close()
	if _, err := os.Stat(unlockedPart); !os.IsNotExist(err) {
		t.Errorf("expected unlocked.part to be removed even when locked.part exists, stat err=%v", err)
	}

	// Non-existent paths must not panic.
	CleanupStaleUpdateArtifacts("", "")
	CleanupStaleUpdateArtifacts(filepath.Join(installDir, "missing.exe"), filepath.Join(localAppData, "missing"))
}
