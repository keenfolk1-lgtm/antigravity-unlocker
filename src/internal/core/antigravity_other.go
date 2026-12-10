//go:build !windows

package core

import "errors"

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

// DiscoverAntigravityExePath is a Windows-specific helper; returns empty on non-Windows platforms.
func DiscoverAntigravityExePath() string {
	return ""
}

// PatchAntigravityLanguageServer is a no-op stub on non-Windows platforms.
func PatchAntigravityLanguageServer() AntigravityPatchResult {
	return AntigravityPatchResult{}
}

// PatchSingleLanguageServerBinary is unsupported on non-Windows platforms via this helper.
func PatchSingleLanguageServerBinary(binPath string) (tiersOK, proxyOK, patchedNow bool, detail string, err error) {
	_ = binPath
	return false, false, false, "", errors.New("Antigravity Windows binary patcher is only supported on Windows")
}

// RelaunchAntigravityInTunnel is only supported on Windows.
func RelaunchAntigravityInTunnel(httpPort int) (AntigravityRelaunchResult, error) {
	_ = httpPort
	return AntigravityRelaunchResult{}, errors.New("перезапуск Antigravity в туннеле поддерживается только на Windows")
}
