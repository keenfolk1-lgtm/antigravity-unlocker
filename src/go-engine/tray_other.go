//go:build !windows

package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// BuildEdgeAppHUDArgs returns desktop web-app launch arguments for Chromium/Edge HUD mode.
func BuildEdgeAppHUDArgs(appURL string) []string {
	profileDir := filepath.Join(os.TempDir(), "PixelTunnel-WebUIProfile")
	return []string{
		"--app=" + strings.TrimSpace(appURL),
		"--user-data-dir=" + profileDir,
		"--window-size=440,680",
		"--no-first-run",
	}
}

// LaunchEdgeAppHUD reports unsupported native Win32 HUD launcher on non-Windows hosts.
func LaunchEdgeAppHUD(appURL string) error {
	return fmt.Errorf("Edge --app HUD launcher is supported on Windows desktop builds (URL: %s)", strings.TrimSpace(appURL))
}

// RunSystemTray waits on ctx cancellation on non-Windows hosts without rendering a tray icon.
func RunSystemTray(ctx context.Context, _ string, _ int, _ *MuxManager, _ func()) error {
	if ctx != nil {
		<-ctx.Done()
	}
	return nil
}
