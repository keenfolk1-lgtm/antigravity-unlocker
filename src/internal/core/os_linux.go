//go:build linux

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

// FindWSLBridgeIP returns empty on Linux host OS (WSL2 bridge listener runs on Windows host).
func FindWSLBridgeIP() (string, error) {
	return "", nil
}

// ReadWSLConfigNetworkingMode returns empty on non-Windows hosts.
func ReadWSLConfigNetworkingMode() (mode string, autoProxy bool) {
	return "", false
}

// ListActiveTCPSockets reads /proc/net/tcp and maps socket inodes via /proc/<pid>/fd -> comm.
func ListActiveTCPSockets() []SocketProcessInfo {
	inodeToPID := make(map[string]int)
	pidToName := make(map[int]string)

	procEntries, err := os.ReadDir("/proc")
	if err != nil {
		return nil
	}
	for _, ent := range procEntries {
		if !ent.IsDir() {
			continue
		}
		pid, perr := strconv.Atoi(ent.Name())
		if perr != nil || pid <= 0 {
			continue
		}
		fdDir := filepath.Join("/proc", ent.Name(), "fd")
		fds, ferr := os.ReadDir(fdDir)
		if ferr != nil {
			continue
		}
		for _, fd := range fds {
			link, lerr := os.Readlink(filepath.Join(fdDir, fd.Name()))
			if lerr != nil || !strings.HasPrefix(link, "socket:[") {
				continue
			}
			inode := strings.TrimSuffix(strings.TrimPrefix(link, "socket:["), "]")
			inodeToPID[inode] = pid
			if _, ok := pidToName[pid]; !ok {
				if comm, cerr := os.ReadFile(filepath.Join("/proc", ent.Name(), "comm")); cerr == nil {
					pidToName[pid] = strings.TrimSpace(string(comm))
				}
			}
		}
	}

	raw, err := os.ReadFile("/proc/net/tcp")
	if err != nil {
		return nil
	}
	var res []SocketProcessInfo
	for i, line := range strings.Split(string(raw), "\n") {
		if i == 0 {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 10 {
			continue
		}
		// st == "01" is TCP_ESTABLISHED
		if fields[3] != "01" {
			continue
		}
		lip, lport := parseProcHexIPPort(fields[1])
		rip, rport := parseProcHexIPPort(fields[2])
		inode := fields[9]
		pid := inodeToPID[inode]
		res = append(res, SocketProcessInfo{
			PID:        pid,
			Process:    pidToName[pid],
			LocalAddr:  lip,
			LocalPort:  lport,
			RemoteIP:   rip,
			RemotePort: rport,
			State:      "ESTABLISHED",
		})
	}
	return res
}

func parseProcHexIPPort(hexPair string) (string, int) {
	parts := strings.SplitN(hexPair, ":", 2)
	if len(parts) != 2 {
		return "", 0
	}
	ipBytes, err := hex.DecodeString(parts[0])
	if err != nil || len(ipBytes) != 4 {
		return "", 0
	}
	// /proc/net/tcp IPv4 hex is little-endian uint32 on x86_64/arm64
	ip := net.IPv4(ipBytes[3], ipBytes[2], ipBytes[1], ipBytes[0]).String()
	portVal, _ := strconv.ParseInt(parts[1], 16, 32)
	return ip, int(portVal)
}

func hasLinuxDesktopSession() bool {
	return os.Getenv("DISPLAY") != "" || os.Getenv("WAYLAND_DISPLAY") != "" || os.Getenv("DBUS_SESSION_BUS_ADDRESS") != ""
}

func isKDESessionEnv() bool {
	de := strings.ToUpper(os.Getenv("XDG_CURRENT_DESKTOP"))
	sess := strings.ToUpper(os.Getenv("DESKTOP_SESSION"))
	return strings.Contains(de, "KDE") || strings.Contains(de, "PLASMA") ||
		strings.Contains(sess, "KDE") || strings.Contains(sess, "PLASMA") ||
		strings.EqualFold(os.Getenv("KDE_FULL_SESSION"), "true")
}

func isGNOMESessionEnv() bool {
	de := strings.ToUpper(os.Getenv("XDG_CURRENT_DESKTOP"))
	sess := strings.ToUpper(os.Getenv("DESKTOP_SESSION"))
	for _, tok := range []string{"GNOME", "UBUNTU", "CINNAMON", "MATE", "BUDGIE"} {
		if strings.Contains(de, tok) || strings.Contains(sess, tok) {
			return true
		}
	}
	return false
}

func configureGNOMEProxy(pacURL string, st *ProxyRollbackState) bool {
	if _, gErr := exec.LookPath("gsettings"); gErr != nil {
		return false
	}
	prevModeOut, err := exec.Command("gsettings", "get", "org.gnome.system.proxy", "mode").Output()
	if err != nil {
		return false
	}
	prevURLOut, _ := exec.Command("gsettings", "get", "org.gnome.system.proxy", "autoconfig-url").Output()
	st.DesktopEnv = "gnome"
	st.PrevMode = strings.Trim(strings.TrimSpace(string(prevModeOut)), "'")
	st.PrevAutoURL = map[string]string{"gnome": strings.Trim(strings.TrimSpace(string(prevURLOut)), "'")}
	_ = writeProxyRollbackState(st)

	_ = exec.Command("gsettings", "set", "org.gnome.system.proxy", "mode", "auto").Run()
	_ = exec.Command("gsettings", "set", "org.gnome.system.proxy", "autoconfig-url", pacURL).Run()
	return true
}

func configureKDEProxy(pacURL string, st *ProxyRollbackState) bool {
	for _, ktool := range []string{"kwriteconfig6", "kwriteconfig5"} {
		if _, kErr := exec.LookPath(ktool); kErr != nil {
			continue
		}
		kread := "kreadconfig" + strings.TrimPrefix(ktool, "kwriteconfig")
		prevType := "0"
		prevScript := ""
		if _, rErr := exec.LookPath(kread); rErr == nil {
			if out, err := exec.Command(kread, "--file", "kioslaverc", "--group", "Proxy Settings", "--key", "ProxyType").Output(); err == nil {
				if v := strings.TrimSpace(string(out)); v != "" {
					prevType = v
				}
			}
			if out, err := exec.Command(kread, "--file", "kioslaverc", "--group", "Proxy Settings", "--key", "Proxy Config Script").Output(); err == nil {
				prevScript = strings.TrimSpace(string(out))
			}
		}
		st.DesktopEnv = ktool
		st.PrevKdeMode = prevType
		st.PrevAutoURL = map[string]string{"kde": prevScript}
		_ = writeProxyRollbackState(st)

		_ = exec.Command(ktool, "--file", "kioslaverc", "--group", "Proxy Settings", "--key", "ProxyType", "2").Run()
		_ = exec.Command(ktool, "--file", "kioslaverc", "--group", "Proxy Settings", "--key", "Proxy Config Script", pacURL).Run()
		notifyKDEReparse()
		return true
	}
	return false
}

func notifyKDEReparse() {
	if _, err := exec.LookPath("dbus-send"); err == nil {
		_ = exec.Command("dbus-send", "--type=signal", "/KIO/Scheduler", "org.kde.KIO.Scheduler.reparseConfiguration", "string:").Run()
	}
	for _, qb := range []string{"qdbus6", "qdbus"} {
		if _, err := exec.LookPath(qb); err == nil {
			_ = exec.Command(qb, "org.kde.kded6", "/modules/proxyscout", "org.kde.KPAC.reparseConfiguration").Run()
			_ = exec.Command(qb, "org.kde.kded5", "/modules/proxyscout", "org.kde.KPAC.reparseConfiguration").Run()
			break
		}
	}
}

// ConfigureSystemProxy configures GNOME gsettings or KDE kioslaverc when a desktop session exists.
// Safely becomes a no-op on headless Linux servers.
func ConfigureSystemProxy(pacURL string, httpPort int, headless bool) error {
	if headless || !hasLinuxDesktopSession() {
		return nil
	}
	if st, err := readProxyRollbackState(); err == nil && st.Managed {
		_ = RollbackSystemProxy(false)
	}

	if _, err := exec.LookPath("systemctl"); err == nil {
		_ = exec.Command("systemctl", "--user", "set-environment", fmt.Sprintf("AG_LS_PROXY=http://127.0.0.1:%d", httpPort)).Run()
	}
	if _, err := exec.LookPath("dbus-update-activation-environment"); err == nil {
		cmd := exec.Command("dbus-update-activation-environment", "--systemd", "AG_LS_PROXY")
		cmd.Env = append(os.Environ(), fmt.Sprintf("AG_LS_PROXY=http://127.0.0.1:%d", httpPort))
		_ = cmd.Run()
	}

	st := &ProxyRollbackState{
		Managed: true,
		OS:      "linux",
		PACURL:  pacURL,
	}

	if isKDESessionEnv() {
		if configureKDEProxy(pacURL, st) {
			return nil
		}
		_ = configureGNOMEProxy(pacURL, st)
		return nil
	}
	if isGNOMESessionEnv() || strings.TrimSpace(os.Getenv("XDG_CURRENT_DESKTOP")) == "" {
		if configureGNOMEProxy(pacURL, st) {
			return nil
		}
	}
	_ = configureKDEProxy(pacURL, st)
	return nil
}

// RollbackSystemProxy restores GNOME/KDE proxy configuration cleanly.
func RollbackSystemProxy(headless bool) error {
	if headless {
		return nil
	}
	if _, err := exec.LookPath("systemctl"); err == nil {
		_ = exec.Command("systemctl", "--user", "unset-environment", "AG_LS_PROXY").Run()
	}
	st, err := readProxyRollbackState()
	if err != nil || !st.Managed {
		return nil
	}
	if st.DesktopEnv == "gnome" {
		if prevURL := st.PrevAutoURL["gnome"]; prevURL != "" && !strings.Contains(prevURL, "127.0.0.1") {
			_ = exec.Command("gsettings", "set", "org.gnome.system.proxy", "autoconfig-url", prevURL).Run()
		} else {
			_ = exec.Command("gsettings", "reset", "org.gnome.system.proxy", "autoconfig-url").Run()
		}
		if st.PrevMode != "" && st.PrevMode != "auto" {
			_ = exec.Command("gsettings", "set", "org.gnome.system.proxy", "mode", st.PrevMode).Run()
		} else {
			_ = exec.Command("gsettings", "set", "org.gnome.system.proxy", "mode", "none").Run()
		}
	} else if st.DesktopEnv == "kwriteconfig6" || st.DesktopEnv == "kwriteconfig5" {
		restoredType, restoredScript, deleteScript := resolveKDERollbackSettings(st.PrevKdeMode, st.PrevAutoURL["kde"])
		_ = exec.Command(st.DesktopEnv, "--file", "kioslaverc", "--group", "Proxy Settings", "--key", "ProxyType", restoredType).Run()
		if !deleteScript {
			_ = exec.Command(st.DesktopEnv, "--file", "kioslaverc", "--group", "Proxy Settings", "--key", "Proxy Config Script", restoredScript).Run()
		} else {
			_ = exec.Command(st.DesktopEnv, "--file", "kioslaverc", "--group", "Proxy Settings", "--key", "Proxy Config Script", "--delete").Run()
		}
		notifyKDEReparse()
	}
	st.Managed = false
	return writeProxyRollbackState(st)
}

// HealIDEConfigurations updates ~/.config/{Antigravity,Cursor}/User/settings.json on Linux.
func HealIDEConfigurations(httpPort int, enable bool, headless bool) {
	if headless {
		return
	}
	cfgDir, err := os.UserConfigDir()
	if err != nil {
		return
	}
	for _, ide := range []string{"Antigravity", "Cursor"} {
		_ = patchIDESettingsFile(filepath.Join(cfgDir, ide, "User", "settings.json"), httpPort, enable)
	}
}

// ListActiveUDPSockets reads /proc/net/udp and maps socket inodes via /proc/<pid>/fd -> comm.
func ListActiveUDPSockets() []SocketProcessInfo {
	inodeToPID := make(map[string]int)
	pidToName := make(map[int]string)

	procEntries, err := os.ReadDir("/proc")
	if err == nil {
		for _, ent := range procEntries {
			if !ent.IsDir() {
				continue
			}
			pid, perr := strconv.Atoi(ent.Name())
			if perr != nil || pid <= 0 {
				continue
			}
			fdDir := filepath.Join("/proc", ent.Name(), "fd")
			fds, ferr := os.ReadDir(fdDir)
			if ferr != nil {
				continue
			}
			for _, fd := range fds {
				link, lerr := os.Readlink(filepath.Join(fdDir, fd.Name()))
				if lerr != nil || !strings.HasPrefix(link, "socket:[") {
					continue
				}
				inode := strings.TrimSuffix(strings.TrimPrefix(link, "socket:["), "]")
				inodeToPID[inode] = pid
				if _, ok := pidToName[pid]; !ok {
					if comm, cerr := os.ReadFile(filepath.Join("/proc", ent.Name(), "comm")); cerr == nil {
						pidToName[pid] = strings.TrimSpace(string(comm))
					}
				}
			}
		}
	}

	raw, err := os.ReadFile("/proc/net/udp")
	if err != nil {
		return nil
	}
	var res []SocketProcessInfo
	for i, line := range strings.Split(string(raw), "\n") {
		if i == 0 {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 10 {
			continue
		}
		lip, lport := parseProcHexIPPort(fields[1])
		if lport <= 0 {
			continue
		}
		pid := inodeToPID[fields[9]]
		res = append(res, SocketProcessInfo{
			PID:       pid,
			Process:   pidToName[pid],
			LocalAddr: lip,
			LocalPort: lport,
			State:     "UDP",
		})
	}
	return res
}

// SnapshotProcessTree reads /proc/<pid>/stat and /proc/<pid>/comm on Linux.
func SnapshotProcessTree() map[int]ProcessTreeNode {
	ents, err := os.ReadDir("/proc")
	if err != nil {
		return nil
	}
	nodes := make(map[int]ProcessTreeNode, 256)
	for _, ent := range ents {
		if !ent.IsDir() {
			continue
		}
		pid, perr := strconv.Atoi(ent.Name())
		if perr != nil || pid <= 0 {
			continue
		}
		statRaw, err := os.ReadFile(filepath.Join("/proc", ent.Name(), "stat"))
		if err != nil {
			continue
		}
		s := string(statRaw)
		rparen := strings.LastIndexByte(s, ')')
		if rparen <= 0 || rparen+2 >= len(s) {
			continue
		}
		rest := strings.Fields(s[rparen+2:])
		if len(rest) < 2 {
			continue
		}
		ppid, _ := strconv.Atoi(rest[1])
		exe := ""
		if lparen := strings.IndexByte(s, '('); lparen >= 0 && lparen < rparen {
			exe = strings.TrimSpace(s[lparen+1 : rparen])
		}
		if comm, cErr := os.ReadFile(filepath.Join("/proc", ent.Name(), "comm")); cErr == nil && strings.TrimSpace(string(comm)) != "" {
			exe = strings.TrimSpace(string(comm))
		}
		nodes[pid] = ProcessTreeNode{PID: pid, PPID: ppid, ExeName: exe}
	}
	return nodes
}

// DetectExternalPacketDesyncTool is a Windows-specific WinDivert probe (empty on Linux).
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

// ResignPatchedBinary is a no-op on Linux (ad-hoc codesigning is macOS-specific).
func ResignPatchedBinary(tmpPath string) error {
	_ = tmpPath
	return nil
}

func collectLinuxCandidateHomes() []string {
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
		if raw, err := os.ReadFile("/etc/passwd"); err == nil {
			prefix := sudoUser + ":"
			for _, line := range strings.Split(string(raw), "\n") {
				if strings.HasPrefix(line, prefix) {
					fields := strings.Split(line, ":")
					if len(fields) >= 6 {
						addHome(fields[5])
					}
					break
				}
			}
		}
		addHome(filepath.Join("/home", sudoUser))
	}
	return homes
}

// DiscoverAntigravityLanguageServerBinaries finds Antigravity language_server binaries across system, user, and running processes on Linux.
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
		"/usr/share/antigravity/resources/app/extensions/antigravity/bin/language_server*",
		"/usr/share/antigravity/resources/bin/language_server*",
		"/opt/antigravity/resources/app/extensions/antigravity/bin/language_server*",
		"/opt/Antigravity/resources/app/extensions/antigravity/bin/language_server*",
		"/usr/lib/antigravity/resources/app/extensions/antigravity/bin/language_server*",
	)

	for _, home := range collectLinuxCandidateHomes() {
		appendGlobs(
			filepath.Join(home, ".antigravity-server", "bin", "*", "extensions", "antigravity", "bin", "language_server*"),
			filepath.Join(home, ".antigravity-server", "bin", "*", "resources", "app", "extensions", "antigravity", "bin", "language_server*"),
			filepath.Join(home, ".antigravity", "bin", "language_server*"),
			filepath.Join(home, ".local", "share", "antigravity", "resources", "app", "extensions", "antigravity", "bin", "language_server*"),
			filepath.Join(home, ".local", "share", "Antigravity", "resources", "app", "extensions", "antigravity", "bin", "language_server*"),
		)
	}

	if procEntries, err := os.ReadDir("/proc"); err == nil {
		for _, ent := range procEntries {
			if !ent.IsDir() {
				continue
			}
			pid, perr := strconv.Atoi(ent.Name())
			if perr != nil || pid <= 0 {
				continue
			}
			exe, lerr := os.Readlink(filepath.Join("/proc", ent.Name(), "exe"))
			if lerr != nil {
				continue
			}
			exe = strings.TrimSuffix(exe, " (deleted)")
			base := filepath.Base(exe)
			if strings.HasPrefix(base, "language_server") {
				rawCandidates = append(rawCandidates, exe)
			} else if strings.EqualFold(base, "antigravity") {
				dir := filepath.Dir(exe)
				appendGlobs(
					filepath.Join(dir, "resources", "app", "extensions", "antigravity", "bin", "language_server*"),
					filepath.Join(dir, "resources", "bin", "language_server*"),
				)
			}
		}
	}

	return resolveAndDedupeBinaryPaths(rawCandidates)
}

// StopLanguageServerProcessesForPath sends SIGTERM to running language_server processes matching binPath.
func StopLanguageServerProcessesForPath(binPath string) {
	if strings.TrimSpace(binPath) == "" {
		return
	}
	target, err := filepath.EvalSymlinks(binPath)
	if err != nil {
		target = filepath.Clean(binPath)
	}
	selfPID := os.Getpid()
	procEntries, err := os.ReadDir("/proc")
	if err != nil {
		return
	}
	for _, ent := range procEntries {
		if !ent.IsDir() {
			continue
		}
		pid, perr := strconv.Atoi(ent.Name())
		if perr != nil || pid <= 0 || pid == selfPID {
			continue
		}
		exe, lerr := os.Readlink(filepath.Join("/proc", ent.Name(), "exe"))
		if lerr != nil {
			continue
		}
		exe = strings.TrimSuffix(exe, " (deleted)")
		if !strings.HasPrefix(filepath.Base(exe), "language_server") {
			continue
		}
		resolvedExe, rerr := filepath.EvalSymlinks(exe)
		if rerr != nil {
			resolvedExe = filepath.Clean(exe)
		}
		if resolvedExe == target {
			_ = syscall.Kill(pid, syscall.SIGTERM)
		}
	}
}

// IsProcessElevated reports whether the current Linux process runs as root (euid == 0).
func IsProcessElevated() bool {
	return os.Geteuid() == 0
}

// FlushWindowsDNSCache is a Windows-specific DNS cache flush stub (no-op on Linux).
func FlushWindowsDNSCache() bool {
	return false
}

// ReadSystemProxySettings returns empty WinINet settings on Linux.
func ReadSystemProxySettings() (uint32, string, string, bool, error) {
	return 0, "", "", false, nil
}

// SetAntigravityProxyEnv updates process AG_LS_PROXY on Linux.
func SetAntigravityProxyEnv(proxyURL string) error {
	trimmed := strings.TrimSpace(proxyURL)
	if trimmed == "" {
		return os.Unsetenv("AG_LS_PROXY")
	}
	return os.Setenv("AG_LS_PROXY", trimmed)
}

// ReadAntigravityProxyEnv reads AG_LS_PROXY on Linux.
func ReadAntigravityProxyEnv() string {
	return strings.TrimSpace(os.Getenv("AG_LS_PROXY"))
}

// SetWindowsAutostart is a no-op on Linux.
func SetWindowsAutostart(_ bool, _ string) error {
	return nil
}

// FindTCPPortOwner resolves a listening process on port (best-effort stub on Linux).
func FindTCPPortOwner(_ int) (uint32, string) {
	return 0, ""
}

// IsOnBatteryPower reports false on Linux fallback.
func IsOnBatteryPower() bool {
	return false
}

// ComputeGatewayFingerprint builds a sorted IPv4 interface fingerprint on Linux.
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
	return "", fmt.Errorf("not supported on linux")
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
