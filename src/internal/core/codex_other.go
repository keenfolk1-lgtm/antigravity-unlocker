//go:build !windows

package core

import "errors"

// CodexTarget describes a discovered desktop installation of OpenAI Codex.
type CodexTarget struct {
	Kind              string
	ExePath           string
	PackageFamilyName string
	AppUserModelID    string
	InstallDir        string
}

// CodexRelaunchResult summarizes a relaunch of Codex Desktop inside the PixelTunnel local proxy.
type CodexRelaunchResult struct {
	ExePath     string
	LaunchKind  string
	ProxyURL    string
	EnvFilePath string
	Details     []string
}

// DiscoverCodexTarget is a Windows-specific helper; returns zero value on non-Windows platforms.
func DiscoverCodexTarget() CodexTarget {
	return CodexTarget{}
}

// SyncCodexProxyEnvFile is a no-op stub on non-Windows platforms.
func SyncCodexProxyEnvFile(proxyURL string) (string, error) {
	_ = proxyURL
	return "", nil
}

// SyncCodexProxyEnvIfInstalled is a no-op stub on non-Windows platforms.
func SyncCodexProxyEnvIfInstalled(httpPort int) (bool, error) {
	_ = httpPort
	return false, nil
}

// UpdateActiveCodexProxyEnvPort is a no-op stub on non-Windows platforms.
func UpdateActiveCodexProxyEnvPort(httpPort int) error {
	_ = httpPort
	return nil
}

// CleanupCodexProxyEnvFile is a no-op stub on non-Windows platforms.
func CleanupCodexProxyEnvFile() error {
	return nil
}

// RelaunchCodexInTunnel is only supported on Windows.
func RelaunchCodexInTunnel(httpPort int) (CodexRelaunchResult, error) {
	_ = httpPort
	return CodexRelaunchResult{}, errors.New("перезапуск Codex Desktop в туннеле поддерживается только на Windows")
}
