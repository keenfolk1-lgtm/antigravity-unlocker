package core

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

var (
	sockTableCacheMu   sync.Mutex
	tcpTableCached     []SocketProcessInfo
	tcpTableAt         time.Time
	udpTableCached     []SocketProcessInfo
	udpTableAt         time.Time
	listTCPSocketsFn   = ListActiveTCPSockets
	listUDPSocketsFn   = ListActiveUDPSockets
)

func listActiveTCPSocketsCached() []SocketProcessInfo {
	socks, _ := listActiveTCPSocketsCachedState()
	return socks
}

func listActiveTCPSocketsCachedState() ([]SocketProcessInfo, bool) {
	sockTableCacheMu.Lock()
	if time.Since(tcpTableAt) < 250*time.Millisecond && tcpTableCached != nil {
		out := tcpTableCached
		sockTableCacheMu.Unlock()
		return out, true
	}
	sockTableCacheMu.Unlock()

	return refreshActiveTCPSockets(), false
}

func refreshActiveTCPSockets() []SocketProcessInfo {
	fresh := listTCPSocketsFn()
	sockTableCacheMu.Lock()
	tcpTableCached = fresh
	tcpTableAt = time.Now()
	sockTableCacheMu.Unlock()
	return fresh
}

func listActiveUDPSocketsCached() []SocketProcessInfo {
	socks, _ := listActiveUDPSocketsCachedState()
	return socks
}

func listActiveUDPSocketsCachedState() ([]SocketProcessInfo, bool) {
	sockTableCacheMu.Lock()
	if time.Since(udpTableAt) < 250*time.Millisecond && udpTableCached != nil {
		out := udpTableCached
		sockTableCacheMu.Unlock()
		return out, true
	}
	sockTableCacheMu.Unlock()

	return refreshActiveUDPSockets(), false
}

func refreshActiveUDPSockets() []SocketProcessInfo {
	fresh := listUDPSocketsFn()
	sockTableCacheMu.Lock()
	udpTableCached = fresh
	udpTableAt = time.Now()
	sockTableCacheMu.Unlock()
	return fresh
}

// SocketProcessInfo represents an active TCP/UDP socket owned by a local process.
type SocketProcessInfo struct {
	PID        int    `json:"pid"`
	Process    string `json:"process"`
	LocalAddr  string `json:"local_addr"`
	LocalPort  int    `json:"local_port"`
	RemoteIP   string `json:"remote_ip"`
	RemotePort int    `json:"remote_port"`
	State      string `json:"state"`
}

// ProcessTreeNode represents one live process snapshot entry for PPID inheritance tracking.
type ProcessTreeNode struct {
	PID     int
	PPID    int
	ExeName string
}

var aiProcessKeywords = []string{
	"antigravity",
	"language_server",
	"cursor",
	"windsurf",
	"claude",
	"codex",
	"gemini",
}

// IsAIProcessName checks whether an executable name belongs to a supported AI IDE / agent binary.
func IsAIProcessName(name string) bool {
	low := strings.ToLower(strings.TrimSpace(name))
	if low == "" {
		return false
	}
	for _, kw := range aiProcessKeywords {
		if strings.Contains(low, kw) {
			return true
		}
	}
	return false
}

// ResolveAIProcessAncestor walks parent PIDs (max depth 8, cycle-guarded) to identify
// child processes (e.g. node, python, uvx, npx) launched by an AI IDE / MCP host.
func ResolveAIProcessAncestor(pid int, leafName string, tree map[int]ProcessTreeNode) (bool, string) {
	if IsAIProcessName(leafName) {
		return true, leafName
	}
	if pid <= 0 || len(tree) == 0 {
		return false, ""
	}
	seen := make(map[int]struct{}, 8)
	cur := pid
	for depth := 0; depth < 8; depth++ {
		if cur <= 0 {
			break
		}
		if _, dup := seen[cur]; dup {
			break
		}
		seen[cur] = struct{}{}
		node, ok := tree[cur]
		if !ok {
			break
		}
		if IsAIProcessName(node.ExeName) {
			return true, node.ExeName
		}
		if node.PPID <= 0 || node.PPID == cur {
			break
		}
		cur = node.PPID
	}
	return false, ""
}

func matchUDPSockets(socks []SocketProcessInfo, srcStr string, srcPort int) (int, string) {
	var bestPID int
	var bestProc string
	for _, s := range socks {
		if s.LocalPort == srcPort && (srcStr == "" || s.LocalAddr == srcStr || s.LocalAddr == "0.0.0.0") {
			bestPID, bestProc = s.PID, s.Process
			if s.LocalAddr == srcStr {
				break
			}
		}
	}
	return bestPID, bestProc
}

func matchTCPSockets(socks []SocketProcessInfo, srcStr string, srcPort int, dstStr string, dstPort int) (int, string) {
	// Pass 1: exact 5-tuple match (catches both ESTABLISHED and SYN_SENT sockets).
	for _, s := range socks {
		if s.LocalPort == srcPort && (dstPort <= 0 || s.RemotePort == dstPort) &&
			(dstStr == "" || s.RemoteIP == dstStr) &&
			(srcStr == "" || s.LocalAddr == srcStr) {
			return s.PID, s.Process
		}
	}
	// Pass 2: (srcPort, dstPort) match.
	if dstPort > 0 {
		for _, s := range socks {
			if s.LocalPort == srcPort && s.RemotePort == dstPort {
				return s.PID, s.Process
			}
		}
	}
	// Pass 3: srcPort match.
	for _, s := range socks {
		if s.LocalPort == srcPort {
			return s.PID, s.Process
		}
	}
	return 0, ""
}

// LookupProcessByTuple resolves a pre-NAT 5-tuple (proto, srcIP, srcPort, dstIP, dstPort) to
// its owning PID, executable name, and AI IDE ancestor inheritance BEFORE TUN NAT rewrite.
func LookupProcessByTuple(proto string, srcIP net.IP, srcPort int, dstIP net.IP, dstPort int) (pid int, proc string, isAI bool, rootIDE string) {
	if srcPort <= 0 {
		return 0, "", false, ""
	}
	srcStr := ""
	if srcIP != nil {
		if v4 := srcIP.To4(); v4 != nil {
			srcStr = v4.String()
		} else {
			srcStr = srcIP.String()
		}
	}
	dstStr := ""
	if dstIP != nil {
		if v4 := dstIP.To4(); v4 != nil {
			dstStr = v4.String()
		} else {
			dstStr = dstIP.String()
		}
	}

	var bestPID int
	var bestProc string
	if strings.EqualFold(proto, "udp") {
		socks, fromCache := listActiveUDPSocketsCachedState()
		bestPID, bestProc = matchUDPSockets(socks, srcStr, srcPort)
		if bestPID == 0 && fromCache {
			bestPID, bestProc = matchUDPSockets(refreshActiveUDPSockets(), srcStr, srcPort)
		}
	} else {
		socks, fromCache := listActiveTCPSocketsCachedState()
		bestPID, bestProc = matchTCPSockets(socks, srcStr, srcPort, dstStr, dstPort)
		if bestPID == 0 && fromCache {
			bestPID, bestProc = matchTCPSockets(refreshActiveTCPSockets(), srcStr, srcPort, dstStr, dstPort)
		}
	}
	if bestPID == 0 {
		return 0, "", false, ""
	}
	tree := SnapshotProcessTree()
	isAI, rootIDE = ResolveAIProcessAncestor(bestPID, bestProc, tree)
	return bestPID, bestProc, isAI, rootIDE
}

// ProxyRollbackState tracks OS proxy changes so stop/SIGINT/crash always restores clean settings.
type ProxyRollbackState struct {
	Managed         bool              `json:"managed"`
	OS              string            `json:"os"`
	PACURL          string            `json:"pac_url"`
	DesktopEnv      string            `json:"desktop_env,omitempty"`
	Services        []string          `json:"services,omitempty"`
	PrevAutoProxyOn map[string]bool   `json:"prev_autoproxy_on,omitempty"`
	PrevAutoURL     map[string]string `json:"prev_autourl,omitempty"`
	PrevMode        string            `json:"prev_mode,omitempty"`
	PrevKdeMode     string            `json:"prev_kde_mode,omitempty"`
}

func proxyStateFilePath() string {
	return filepath.Join(DefaultStateDir(), "proxy_state.json")
}

func readProxyRollbackState() (*ProxyRollbackState, error) {
	raw, err := os.ReadFile(proxyStateFilePath())
	if err != nil {
		return nil, err
	}
	var st ProxyRollbackState
	if err := json.Unmarshal(raw, &st); err != nil {
		return nil, err
	}
	return &st, nil
}

func writeProxyRollbackState(st *ProxyRollbackState) error {
	p := proxyStateFilePath()
	if err := os.MkdirAll(filepath.Dir(p), 0700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(p, data, 0600)
}

func isIPIn17216Range(ip net.IP) bool {
	v4 := ip.To4()
	if v4 == nil {
		return false
	}
	return v4[0] == 172 && v4[1] >= 16 && v4[1] <= 31
}

func matchConnectionSocket(socks []SocketProcessInfo, localPort, targetHTTPPort, targetSOCKSPort int) (int, string) {
	for _, s := range socks {
		if s.LocalPort == localPort && (s.RemotePort == targetHTTPPort || s.RemotePort == targetSOCKSPort || s.RemotePort == 0) {
			return s.PID, s.Process
		}
	}
	for _, s := range socks {
		if s.LocalPort == localPort {
			return s.PID, s.Process
		}
	}
	return 0, ""
}

// LookupProcessForConnection matches a local TCP client address (e.g. 127.0.0.1:54321) to its owning PID/process.
func LookupProcessForConnection(localAddr net.Addr, targetHTTPPort, targetSOCKSPort int) (int, string) {
	tcpAddr, ok := localAddr.(*net.TCPAddr)
	if !ok || tcpAddr == nil || tcpAddr.Port <= 0 {
		return 0, ""
	}
	socks, fromCache := listActiveTCPSocketsCachedState()
	pid, proc := matchConnectionSocket(socks, tcpAddr.Port, targetHTTPPort, targetSOCKSPort)
	if pid == 0 && fromCache {
		pid, proc = matchConnectionSocket(refreshActiveTCPSockets(), tcpAddr.Port, targetHTTPPort, targetSOCKSPort)
	}
	return pid, proc
}

var (
	ideLeakKeywords       = []string{"antigravity", "cursor", "language_server", "claude", "codex", "gemini", "code", "node"}
	strictIDELeakKeywords = []string{"antigravity", "language_server", "cursor", "windsurf", "claude", "codex"}
)

func filterIDELeakedSockets(all []SocketProcessInfo, httpPort, socksPort int, keywords []string) []SocketProcessInfo {
	var leaks []SocketProcessInfo
	for _, s := range all {
		procLower := strings.ToLower(s.Process)
		isIDE := false
		for _, kw := range keywords {
			if strings.Contains(procLower, kw) {
				isIDE = true
				break
			}
		}
		if !isIDE {
			continue
		}
		if s.RemotePort != 443 && s.RemotePort != 80 && s.RemotePort != 8443 {
			continue
		}
		ip := net.ParseIP(s.RemoteIP)
		if ip == nil || ip.IsLoopback() || ip.IsUnspecified() {
			continue
		}
		if s.RemotePort == httpPort || s.RemotePort == socksPort {
			continue
		}
		leaks = append(leaks, s)
	}
	return leaks
}

// FindIDELeakedSockets scans active non-loopback 443/80 sockets owned by AI IDEs / CLIs
// that are bypassing the local proxy ports.
func FindIDELeakedSockets(httpPort, socksPort int) []SocketProcessInfo {
	return filterIDELeakedSockets(ListActiveTCPSockets(), httpPort, socksPort, ideLeakKeywords)
}

// FindStrictIDELeakedSockets scans active non-loopback 80/443/8443 sockets owned strictly
// by dedicated AI/IDE executables (excluding generic "node"/"code" noise).
func FindStrictIDELeakedSockets(httpPort, socksPort int) []SocketProcessInfo {
	return filterIDELeakedSockets(listActiveTCPSocketsCached(), httpPort, socksPort, strictIDELeakKeywords)
}

// stripJSONCommentsAndTrailingCommas strips // line comments, /* block */ comments,
// and trailing commas outside string literals so VS Code / Antigravity / Cursor JSONC
// settings.json files can be parsed safely without corrupting URLs inside strings.
func stripJSONCommentsAndTrailingCommas(src []byte) []byte {
	noComments := make([]byte, 0, len(src))
	inStr := false
	escaped := false
	for i := 0; i < len(src); i++ {
		c := src[i]
		if inStr {
			noComments = append(noComments, c)
			if escaped {
				escaped = false
			} else if c == '\\' {
				escaped = true
			} else if c == '"' {
				inStr = false
			}
			continue
		}
		if c == '"' {
			inStr = true
			noComments = append(noComments, c)
			continue
		}
		if c == '/' && i+1 < len(src) && src[i+1] == '/' {
			i += 2
			for i < len(src) && src[i] != '\n' {
				i++
			}
			if i < len(src) {
				noComments = append(noComments, '\n')
			}
			continue
		}
		if c == '/' && i+1 < len(src) && src[i+1] == '*' {
			i += 2
			for i+1 < len(src) && !(src[i] == '*' && src[i+1] == '/') {
				i++
			}
			i++
			continue
		}
		noComments = append(noComments, c)
	}

	out := make([]byte, 0, len(noComments))
	inStr = false
	escaped = false
	for i := 0; i < len(noComments); i++ {
		c := noComments[i]
		if inStr {
			out = append(out, c)
			if escaped {
				escaped = false
			} else if c == '\\' {
				escaped = true
			} else if c == '"' {
				inStr = false
			}
			continue
		}
		if c == '"' {
			inStr = true
			out = append(out, c)
			continue
		}
		if c == ',' {
			j := i + 1
			for j < len(noComments) && (noComments[j] == ' ' || noComments[j] == '\t' || noComments[j] == '\r' || noComments[j] == '\n') {
				j++
			}
			if j < len(noComments) && (noComments[j] == '}' || noComments[j] == ']') {
				continue
			}
		}
		out = append(out, c)
	}
	return out
}

// patchIDESettingsFile updates Antigravity/Cursor User/settings.json cleanly (supporting JSONC).
func patchIDESettingsFile(settingsPath string, httpPort int, enable bool) error {
	if settingsPath == "" {
		return nil
	}
	var obj map[string]any
	raw, err := os.ReadFile(settingsPath)
	if err != nil {
		if !enable {
			return nil
		}
		if err := os.MkdirAll(filepath.Dir(settingsPath), 0700); err != nil {
			return err
		}
		obj = make(map[string]any)
	} else {
		if err := json.Unmarshal(raw, &obj); err != nil {
			cleaned := stripJSONCommentsAndTrailingCommas(raw)
			if len(strings.TrimSpace(string(cleaned))) == 0 {
				obj = make(map[string]any)
			} else if err2 := json.Unmarshal(cleaned, &obj); err2 != nil {
				// Avoid overwriting corrupted/unparseable user settings
				return nil
			}
		}
	}
	if obj == nil {
		obj = make(map[string]any)
	}

	isCursor := strings.Contains(strings.ToLower(settingsPath), "cursor")
	if enable {
		obj["http.proxy"] = fmt.Sprintf("http://127.0.0.1:%d", httpPort)
		obj["http.proxySupport"] = "on"
		obj["http.proxyStrictSSL"] = false
		if isCursor {
			obj["cursor.general.disableHttp2"] = true
		}
	} else {
		delete(obj, "http.proxy")
		delete(obj, "http.proxySupport")
		delete(obj, "http.proxyStrictSSL")
		if isCursor {
			delete(obj, "cursor.general.disableHttp2")
		}
	}

	out, err := json.MarshalIndent(obj, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(settingsPath, append(out, '\n'), 0600)
}

func resolveKDERollbackSettings(prevType, prevScript string) (restoredType, restoredScript string, deleteScript bool) {
	t := strings.TrimSpace(prevType)
	s := strings.TrimSpace(prevScript)
	hasExternalPAC := s != "" && !strings.Contains(s, "127.0.0.1")
	if t == "" || (t == "2" && !hasExternalPAC) {
		return "0", "", true
	}
	if hasExternalPAC {
		return t, s, false
	}
	return t, "", true
}

func isIgnoredLanguageServerCandidate(path string) bool {
	lower := strings.ToLower(path)
	for _, suf := range []string{".bak", ".old", ".tmp", ".log", ".json", ".js", ".map", ".txt", ".sh", ".so"} {
		if strings.HasSuffix(lower, suf) {
			return true
		}
	}
	return false
}

func resolveAndDedupeBinaryPaths(candidates []string) []string {
	seen := make(map[string]struct{}, len(candidates))
	var out []string
	for _, raw := range candidates {
		p := strings.TrimSpace(raw)
		if p == "" || isIgnoredLanguageServerCandidate(p) {
			continue
		}
		resolved, err := filepath.EvalSymlinks(p)
		if err != nil {
			resolved = filepath.Clean(p)
		}
		if isIgnoredLanguageServerCandidate(resolved) {
			continue
		}
		st, err := os.Stat(resolved)
		if err != nil || !st.Mode().IsRegular() {
			continue
		}
		if _, ok := seen[resolved]; ok {
			continue
		}
		seen[resolved] = struct{}{}
		out = append(out, resolved)
	}
	return out
}
