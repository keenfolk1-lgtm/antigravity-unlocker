//go:build darwin

package core

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
)

// FindWSLBridgeIP returns empty on macOS (WSL2 bridge is Windows-only).
func FindWSLBridgeIP() (string, error) {
	return "", nil
}

// ReadWSLConfigNetworkingMode returns empty on non-Windows hosts.
func ReadWSLConfigNetworkingMode() (mode string, autoProxy bool) {
	return "", false
}

// ListActiveTCPSockets parses lsof -nP -iTCP -F pcn on macOS.
func ListActiveTCPSockets() []SocketProcessInfo {
	cmd := exec.Command("lsof", "-nP", "-iTCP", "-sTCP:ESTABLISHED", "-F", "pcn")
	out, err := cmd.Output()
	if err != nil {
		return nil
	}
	var res []SocketProcessInfo
	curPID := 0
	curProc := ""
	for _, line := range strings.Split(string(out), "\n") {
		if line == "" {
			continue
		}
		tag, val := line[0], line[1:]
		switch tag {
		case 'p':
			curPID, _ = strconv.Atoi(strings.TrimSpace(val))
			curProc = ""
		case 'c':
			curProc = strings.TrimSpace(val)
		case 'n':
			parts := strings.SplitN(val, "->", 2)
			if len(parts) != 2 {
				continue
			}
			lip, lport := splitHostPortLenient(parts[0])
			rip, rport := splitHostPortLenient(parts[1])
			if lport > 0 {
				res = append(res, SocketProcessInfo{
					PID:        curPID,
					Process:    curProc,
					LocalAddr:  lip,
					LocalPort:  lport,
					RemoteIP:   rip,
					RemotePort: rport,
					State:      "ESTABLISHED",
				})
			}
		}
	}
	return res
}

func splitHostPortLenient(s string) (string, int) {
	idx := strings.LastIndexByte(s, ':')
	if idx <= 0 {
		return s, 0
	}
	p, err := strconv.Atoi(strings.TrimSpace(s[idx+1:]))
	if err != nil {
		return s[:idx], 0
	}
	return strings.Trim(s[:idx], "[]"), p
}

// ConfigureSystemProxy configures macOS Auto Proxy URL across active network services
// and persists rollback state in ~/.config/pixeltunnel/proxy_state.json.
func ConfigureSystemProxy(pacURL string, httpPort int, headless bool) error {
	if headless {
		return nil
	}
	// Rollback any leftover crashed session first
	if st, err := readProxyRollbackState(); err == nil && st.Managed {
		_ = RollbackSystemProxy(false)
	}

	svcs, err := listMacNetworkServices()
	if err != nil {
		return err
	}

	st := &ProxyRollbackState{
		Managed:         true,
		OS:              "darwin",
		PACURL:          pacURL,
		Services:        svcs,
		PrevAutoProxyOn: make(map[string]bool),
		PrevAutoURL:     make(map[string]string),
	}

	for _, svc := range svcs {
		out, gErr := exec.Command("networksetup", "-getautoproxyurl", svc).Output()
		if gErr == nil {
			for _, ln := range strings.Split(string(out), "\n") {
				if strings.HasPrefix(ln, "URL:") {
					u := strings.TrimSpace(strings.TrimPrefix(ln, "URL:"))
					if u != "(null)" {
						st.PrevAutoURL[svc] = u
					}
				} else if strings.HasPrefix(ln, "Enabled:") {
					v := strings.TrimSpace(strings.TrimPrefix(ln, "Enabled:"))
					st.PrevAutoProxyOn[svc] = strings.EqualFold(v, "Yes")
				}
			}
		}
	}
	_ = writeProxyRollbackState(st)

	for _, svc := range svcs {
		_ = exec.Command("networksetup", "-setautoproxyurl", svc, pacURL).Run()
		_ = exec.Command("networksetup", "-setautoproxystate", svc, "on").Run()
	}
	_ = exec.Command("launchctl", "setenv", "AG_LS_PROXY", fmt.Sprintf("http://127.0.0.1:%d", httpPort)).Run()
	return nil
}

// RollbackSystemProxy restores macOS networksetup auto proxy state from proxy_state.json.
func RollbackSystemProxy(headless bool) error {
	if headless {
		return nil
	}
	st, err := readProxyRollbackState()
	if err != nil || !st.Managed {
		_ = exec.Command("launchctl", "unsetenv", "AG_LS_PROXY").Run()
		return nil
	}
	for _, svc := range st.Services {
		if prevURL := st.PrevAutoURL[svc]; prevURL != "" && !strings.Contains(prevURL, "127.0.0.1") {
			_ = exec.Command("networksetup", "-setautoproxyurl", svc, prevURL).Run()
		}
		if st.PrevAutoProxyOn[svc] && !strings.Contains(st.PrevAutoURL[svc], "127.0.0.1") {
			_ = exec.Command("networksetup", "-setautoproxystate", svc, "on").Run()
		} else {
			_ = exec.Command("networksetup", "-setautoproxystate", svc, "off").Run()
		}
	}
	_ = exec.Command("launchctl", "unsetenv", "AG_LS_PROXY").Run()
	st.Managed = false
	return writeProxyRollbackState(st)
}

// HealIDEConfigurations updates Antigravity and Cursor User/settings.json on macOS.
func HealIDEConfigurations(httpPort int, enable bool, headless bool) {
	if headless {
		return
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return
	}
	appSupport := filepath.Join(home, "Library", "Application Support")
	for _, ide := range []string{"Antigravity", "Cursor"} {
		_ = patchIDESettingsFile(filepath.Join(appSupport, ide, "User", "settings.json"), httpPort, enable)
	}
}

func listMacNetworkServices() ([]string, error) {
	out, err := exec.Command("networksetup", "-listallnetworkservices").Output()
	if err != nil {
		return nil, err
	}
	var svcs []string
	for i, ln := range strings.Split(string(out), "\n") {
		ln = strings.TrimSpace(ln)
		if i == 0 || ln == "" || strings.HasPrefix(ln, "*") || strings.HasPrefix(ln, "An asterisk") {
			continue
		}
		svcs = append(svcs, ln)
	}
	return svcs, nil
}

// ListActiveUDPSockets parses lsof -nP -iUDP -F pcn on macOS for pre-NAT tuple attribution.
func ListActiveUDPSockets() []SocketProcessInfo {
	cmd := exec.Command("lsof", "-nP", "-iUDP", "-F", "pcn")
	out, err := cmd.Output()
	if err != nil {
		return nil
	}
	var res []SocketProcessInfo
	curPID := 0
	curProc := ""
	for _, line := range strings.Split(string(out), "\n") {
		if line == "" {
			continue
		}
		tag, val := line[0], line[1:]
		switch tag {
		case 'p':
			curPID, _ = strconv.Atoi(strings.TrimSpace(val))
			curProc = ""
		case 'c':
			curProc = strings.TrimSpace(val)
		case 'n':
			lip, lport := splitHostPortLenient(strings.SplitN(val, "->", 2)[0])
			if lport > 0 {
				res = append(res, SocketProcessInfo{
					PID:       curPID,
					Process:   curProc,
					LocalAddr: lip,
					LocalPort: lport,
					State:     "UDP",
				})
			}
		}
	}
	return res
}

// SnapshotProcessTree captures PID -> (PPID, ExeName) via `ps -eo pid=,ppid=,comm=` on macOS.
func SnapshotProcessTree() map[int]ProcessTreeNode {
	cmd := exec.Command("ps", "-eo", "pid=,ppid=,comm=")
	out, err := cmd.Output()
	if err != nil {
		return nil
	}
	nodes := make(map[int]ProcessTreeNode, 128)
	for _, line := range strings.Split(string(out), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 3 {
			continue
		}
		pid, e1 := strconv.Atoi(fields[0])
		ppid, e2 := strconv.Atoi(fields[1])
		if e1 != nil || e2 != nil || pid <= 0 {
			continue
		}
		exe := filepath.Base(strings.Join(fields[2:], " "))
		nodes[pid] = ProcessTreeNode{PID: pid, PPID: ppid, ExeName: exe}
	}
	return nodes
}

// DetectExternalPacketDesyncTool is a Windows-specific WinDivert probe (empty on macOS).
func DetectExternalPacketDesyncTool() string {
	return ""
}

// DetectConflictingProxyApps returns running VPN/proxy GUI/CLI apps for diagnostics telemetry only.
func DetectConflictingProxyApps() []string {
	return nil
}

// IsNamedProcessRunning reports whether a process with the given executable base name is running.
func IsNamedProcessRunning(exeName string) bool {
	_ = exeName
	return false
}

// ShouldAutoPatchAntigravity is false in v3.0 to prevent routine binary modification unless explicitly requested.
func ShouldAutoPatchAntigravity() bool {
	return false
}

// ResignPatchedBinary applies an ad-hoc codesign signature before atomic rename on macOS (required on Apple Silicon).
func ResignPatchedBinary(tmpPath string) error {
	out, err := exec.Command("codesign", "--force", "--sign", "-", tmpPath).CombinedOutput()
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if msg != "" {
			return fmt.Errorf("codesign failed: %w (%s)", err, msg)
		}
		return fmt.Errorf("codesign failed: %w", err)
	}
	return nil
}

func collectDarwinCandidateHomes() []string {
	seen := make(map[string]struct{})
	var homes []string
	addHome := func(h string) {
		h = strings.TrimSpace(h)
		if h == "" || h == "/" {
			return
		}
		h = filepath.Clean(h)
		if _, ok := seen[h]; !ok {
			seen[h] = struct{}{}
			homes = append(homes, h)
		}
	}
	if h, err := os.UserHomeDir(); err == nil {
		addHome(h)
	}
	if sudoUser := strings.TrimSpace(os.Getenv("SUDO_USER")); sudoUser != "" && sudoUser != "root" {
		addHome(filepath.Join("/Users", sudoUser))
	}
	return homes
}

// DiscoverAntigravityLanguageServerBinaries finds Antigravity language_server binaries across macOS app bundles, user dirs, and ps.
func DiscoverAntigravityLanguageServerBinaries() []string {
	var rawCandidates []string
	appendGlobs := func(patterns ...string) {
		for _, pat := range patterns {
			if matches, err := filepath.Glob(pat); err == nil {
				rawCandidates = append(rawCandidates, matches...)
			}
		}
	}

	appendGlobs(
		"/Applications/Antigravity.app/Contents/Resources/app/extensions/antigravity/bin/language_server*",
		"/Applications/Antigravity.app/Contents/Resources/bin/language_server*",
	)
	for _, home := range collectDarwinCandidateHomes() {
		appendGlobs(
			filepath.Join(home, "Applications", "Antigravity.app", "Contents", "Resources", "app", "extensions", "antigravity", "bin", "language_server*"),
			filepath.Join(home, "Applications", "Antigravity.app", "Contents", "Resources", "bin", "language_server*"),
			filepath.Join(home, ".antigravity-server", "bin", "*", "extensions", "antigravity", "bin", "language_server*"),
			filepath.Join(home, ".antigravity-server", "bin", "*", "resources", "app", "extensions", "antigravity", "bin", "language_server*"),
		)
	}

	if out, err := exec.Command("ps", "-ax", "-o", "comm=").Output(); err == nil {
		for _, line := range strings.Split(string(out), "\n") {
			p := strings.TrimSpace(line)
			if p == "" || !filepath.IsAbs(p) {
				continue
			}
			if strings.HasPrefix(filepath.Base(p), "language_server") {
				rawCandidates = append(rawCandidates, p)
			}
		}
	}

	return resolveAndDedupeBinaryPaths(rawCandidates)
}

// StopLanguageServerProcessesForPath sends SIGTERM to running language_server processes matching binPath on macOS.
func StopLanguageServerProcessesForPath(binPath string) {
	if strings.TrimSpace(binPath) == "" {
		return
	}
	target, err := filepath.EvalSymlinks(binPath)
	if err != nil {
		target = filepath.Clean(binPath)
	}
	out, err := exec.Command("ps", "-ax", "-o", "pid=,comm=").Output()
	if err != nil {
		return
	}
	selfPID := os.Getpid()
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		pid, perr := strconv.Atoi(fields[0])
		if perr != nil || pid <= 0 || pid == selfPID {
			continue
		}
		comm := strings.TrimSpace(strings.TrimPrefix(line, fields[0]))
		if !filepath.IsAbs(comm) || !strings.HasPrefix(filepath.Base(comm), "language_server") {
			continue
		}
		resolved, rerr := filepath.EvalSymlinks(comm)
		if rerr != nil {
			resolved = filepath.Clean(comm)
		}
		if resolved == target {
			_ = syscall.Kill(pid, syscall.SIGTERM)
		}
	}
}

// IsProcessElevated reports whether the current macOS process runs as root (euid == 0).
func IsProcessElevated() bool {
	return os.Geteuid() == 0
}

// FlushWindowsDNSCache is a Windows-specific DNS cache flush stub (no-op on macOS).
func FlushWindowsDNSCache() bool {
	return false
}

// ReadSystemProxySettings returns empty WinINet settings on macOS.
func ReadSystemProxySettings() (uint32, string, string, bool, error) {
	return 0, "", "", false, nil
}

// SetAntigravityProxyEnv updates process AG_LS_PROXY on macOS.
func SetAntigravityProxyEnv(proxyURL string) error {
	trimmed := strings.TrimSpace(proxyURL)
	if trimmed == "" {
		return os.Unsetenv("AG_LS_PROXY")
	}
	return os.Setenv("AG_LS_PROXY", trimmed)
}

// ReadAntigravityProxyEnv reads AG_LS_PROXY on macOS.
func ReadAntigravityProxyEnv() string {
	return strings.TrimSpace(os.Getenv("AG_LS_PROXY"))
}

// SetWindowsAutostart is a no-op on macOS.
func SetWindowsAutostart(_ bool, _ string) error {
	return nil
}

// FindTCPPortOwner resolves a listening process on port (best-effort on macOS).
func FindTCPPortOwner(_ int) (uint32, string) {
	return 0, ""
}

// IsOnBatteryPower reports false on non-Windows hosts unless implemented.
func IsOnBatteryPower() bool {
	return false
}

// ComputeGatewayFingerprint builds a sorted IPv4 interface fingerprint on macOS.
func ComputeGatewayFingerprint() string {
	var parts []string
	if ifaces, err := net.Interfaces(); err == nil {
		for _, iface := range ifaces {
			if (iface.Flags&net.FlagUp) == 0 || (iface.Flags&net.FlagLoopback) != 0 {
				continue
			}
			addrs, _ := iface.Addrs()
			for _, a := range addrs {
				if ipNet, ok := a.(*net.IPNet); ok && ipNet.IP != nil && ipNet.IP.To4() != nil {
					parts = append(parts, iface.Name+"="+ipNet.IP.To4().String())
				}
			}
		}
	}
	if len(parts) == 0 {
		return "none"
	}
	sort.Strings(parts)
	sum := sha256.Sum256([]byte(strings.Join(parts, "|")))
	return hex.EncodeToString(sum[:8])
}

// WatchNetworkChanges blocks until ctx is done on non-Windows platforms.
func WatchNetworkChanges(ctx context.Context, _ func()) error {
	if ctx != nil {
		<-ctx.Done()
	}
	return nil
}

// CleanupOrphanedSystemProxy rolls back OS proxy settings if a prior crash left proxy_state.json managed.
func CleanupOrphanedSystemProxy() bool {
	st, err := readProxyRollbackState()
	if err != nil || st == nil || !st.Managed {
		return false
	}
	_ = RollbackSystemProxy(false)
	return true
}

func System32Exe(name string) string { return name }

func WindowsExplorerExe() string { return "" }

func ResolveElevatedAdminSubdir(string) (string, error) {
	return "", fmt.Errorf("not supported on darwin")
}

func LaunchDeElevated(exePath string, args []string, dir string, env []string) error {
	cmd := exec.Command(exePath, args...)
	if strings.TrimSpace(dir) != "" {
		cmd.Dir = dir
	}
	if len(env) > 0 {
		cmd.Env = env
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	if cmd.Process != nil {
		_ = cmd.Process.Release()
	}
	return nil
}

func CheckNoSymlinkOrMountPoint(string) error { return nil }
