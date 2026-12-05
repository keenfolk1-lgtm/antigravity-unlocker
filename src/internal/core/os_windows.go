//go:build windows

package core

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

var (
	modIphlpapi                = syscall.NewLazyDLL("iphlpapi.dll")
	procGetExtendedTcpTable    = modIphlpapi.NewProc("GetExtendedTcpTable")
	procGetExtendedUdpTable    = modIphlpapi.NewProc("GetExtendedUdpTable")
	modKernel32                = syscall.NewLazyDLL("kernel32.dll")
	procOpenProcess            = modKernel32.NewProc("OpenProcess")
	procQueryFullProcessImageW = modKernel32.NewProc("QueryFullProcessImageNameW")
	modWininet                 = syscall.NewLazyDLL("wininet.dll")
	procInternetSetOptionW     = modWininet.NewProc("InternetSetOptionW")
	modUser32                  = syscall.NewLazyDLL("user32.dll")
	procSendMessageTimeoutW    = modUser32.NewProc("SendMessageTimeoutW")
)

const (
	afInet                  = 2
	tcpTableOwnerPidAll     = 5
	udpTableOwnerPid        = 1
	processQueryLimitedInfo = 0x1000
	mibTcpStateSynSent      = 3
	mibTcpStateEstablished  = 5

	internetOptionRefresh             = 37
	internetOptionSettingsChanged     = 39
	internetOptionPerConnectionOption = 75

	internetPerConnFlags         = 1
	internetPerConnProxyServer   = 2
	internetPerConnAutoConfigURL = 4

	proxyTypeDirect       = 0x00000001
	proxyTypeProxy        = 0x00000002
	proxyTypeAutoProxyURL = 0x00000004
	proxyTypeAutoDetect   = 0x00000008

	winInetRegSubkey = `Software\Microsoft\Windows\CurrentVersion\Internet Settings`
)

type internetPerConnectionOptionW struct {
	dwOption uint32
	value    uintptr
}

type internetPerConnectionOptionListW struct {
	dwSize        uint32
	pszConnection *uint16
	dwOptionCount uint32
	dwOptionError uint32
	pOptions      *internetPerConnectionOptionW
}

// WininetBackend abstracts Windows Internet Settings registry + WinINet notification
// so unit tests verify Configure/Rollback/CrashOrphanCleanup without mutating host HKCU.
type WininetBackend interface {
	ReadSettings() (proxyEnable uint32, proxyServer string, autoConfigURL string, hasAutoURL bool, err error)
	WriteSettings(proxyEnable uint32, proxyServer string, setAutoURL bool, autoConfigURL string) error
	NotifyChanged()
}

type osWininetBackend struct{}

func (b *osWininetBackend) ReadSettings() (uint32, string, string, bool, error) {
	k, err := registry.OpenKey(registry.CURRENT_USER, winInetRegSubkey, registry.QUERY_VALUE)
	if err != nil {
		return 0, "", "", false, err
	}
	defer k.Close()

	var proxyEnable uint32
	if v, _, err := k.GetIntegerValue("ProxyEnable"); err == nil {
		proxyEnable = uint32(v)
	}
	proxyServer, _, _ := k.GetStringValue("ProxyServer")
	autoURL, _, errAuto := k.GetStringValue("AutoConfigURL")
	return proxyEnable, proxyServer, autoURL, errAuto == nil && autoURL != "", nil
}

func (b *osWininetBackend) WriteSettings(proxyEnable uint32, proxyServer string, setAutoURL bool, autoConfigURL string) error {
	k, _, err := registry.CreateKey(registry.CURRENT_USER, winInetRegSubkey, registry.SET_VALUE|registry.QUERY_VALUE)
	if err != nil {
		return err
	}
	defer k.Close()

	if err := k.SetDWordValue("ProxyEnable", proxyEnable); err != nil {
		return err
	}
	if proxyServer != "" {
		if err := k.SetStringValue("ProxyServer", proxyServer); err != nil {
			return err
		}
	} else {
		_ = k.DeleteValue("ProxyServer")
	}
	if setAutoURL && autoConfigURL != "" {
		if err := k.SetStringValue("AutoConfigURL", autoConfigURL); err != nil {
			return err
		}
	} else {
		_ = k.DeleteValue("AutoConfigURL")
	}

	// Atomically update DefaultConnectionSettings / SavedLegacySettings via INTERNET_OPTION_PER_CONNECTION_OPTION (75)
	// so Chromium / Edge / Antigravity / Electron pick up changes without dropping PAC between updates.
	flags := uint32(proxyTypeDirect)
	opts := make([]internetPerConnectionOptionW, 0, 3)
	var pacUTF16, srvUTF16 *uint16
	if setAutoURL && autoConfigURL != "" {
		flags |= proxyTypeAutoProxyURL
		pacUTF16, _ = syscall.UTF16PtrFromString(autoConfigURL)
		opts = append(opts, internetPerConnectionOptionW{
			dwOption: internetPerConnAutoConfigURL,
			value:    uintptr(unsafe.Pointer(pacUTF16)),
		})
	} else if proxyEnable != 0 && proxyServer != "" {
		flags |= proxyTypeProxy
		srvUTF16, _ = syscall.UTF16PtrFromString(proxyServer)
		opts = append(opts, internetPerConnectionOptionW{
			dwOption: internetPerConnProxyServer,
			value:    uintptr(unsafe.Pointer(srvUTF16)),
		})
	} else {
		flags |= proxyTypeAutoDetect
	}
	opts = append([]internetPerConnectionOptionW{{
		dwOption: internetPerConnFlags,
		value:    uintptr(flags),
	}}, opts...)
	list := internetPerConnectionOptionListW{
		dwSize:        uint32(unsafe.Sizeof(internetPerConnectionOptionListW{})),
		pszConnection: nil,
		dwOptionCount: uint32(len(opts)),
		dwOptionError: 0,
		pOptions:      &opts[0],
	}
	_, _, _ = procInternetSetOptionW.Call(
		0,
		uintptr(internetOptionPerConnectionOption),
		uintptr(unsafe.Pointer(&list)),
		uintptr(list.dwSize),
	)
	runtime.KeepAlive(pacUTF16)
	runtime.KeepAlive(srvUTF16)
	runtime.KeepAlive(opts)
	return nil
}

func (b *osWininetBackend) NotifyChanged() {
	_, _, _ = procInternetSetOptionW.Call(0, uintptr(internetOptionSettingsChanged), 0, 0)
	_, _, _ = procInternetSetOptionW.Call(0, uintptr(internetOptionRefresh), 0, 0)
}

var (
	wininetMu     sync.Mutex
	activeWininet WininetBackend = &osWininetBackend{}
)

// SetWininetBackendForTest replaces the WinINet backend cleanly for isolated unit tests.
func SetWininetBackendForTest(b WininetBackend) func() {
	wininetMu.Lock()
	prev := activeWininet
	if b != nil {
		activeWininet = b
	} else {
		activeWininet = &osWininetBackend{}
	}
	wininetMu.Unlock()
	return func() {
		wininetMu.Lock()
		activeWininet = prev
		wininetMu.Unlock()
	}
}

// FindWSLBridgeIP locates ONLY a vEthernet (WSL) interface IPv4 address in 172.16.0.0/12.
// Never returns 0.0.0.0 or LAN adapter IPs.
func FindWSLBridgeIP() (string, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return "", err
	}
	for _, iface := range ifaces {
		if (iface.Flags & net.FlagUp) == 0 {
			continue
		}
		nameLower := strings.ToLower(iface.Name)
		if !strings.Contains(nameLower, "wsl") {
			continue
		}
		addrs, aErr := iface.Addrs()
		if aErr != nil {
			continue
		}
		for _, addr := range addrs {
			ipNet, ok := addr.(*net.IPNet)
			if !ok || ipNet.IP == nil {
				continue
			}
			v4 := ipNet.IP.To4()
			if v4 != nil && isIPIn17216Range(v4) {
				return v4.String(), nil
			}
		}
	}
	return "", errors.New("vEthernet (WSL) 172.16.0.0/12 adapter not found")
}

// ListActiveTCPSockets uses iphlpapi.dll GetExtendedTcpTable (TCP_TABLE_OWNER_PID_ALL)
// to enumerate IPv4 sockets (both ESTABLISHED=5 and SYN_SENT=3 for fast pre-NAT lookup)
// and resolves each PID to its executable basename.
func ListActiveTCPSockets() []SocketProcessInfo {
	var size uint32 = 32 * 1024
	buf := make([]byte, size)
	for attempt := 0; attempt < 3; attempt++ {
		r1, _, _ := procGetExtendedTcpTable.Call(
			uintptr(unsafe.Pointer(&buf[0])),
			uintptr(unsafe.Pointer(&size)),
			0,
			uintptr(afInet),
			uintptr(tcpTableOwnerPidAll),
			0,
		)
		if r1 == 0 {
			break
		}
		if r1 == 122 { // ERROR_INSUFFICIENT_BUFFER
			if size > 16*1024*1024 {
				return nil
			}
			buf = make([]byte, size+4096)
			continue
		}
		return nil
	}

	if len(buf) < 4 {
		return nil
	}
	count := int(binary.LittleEndian.Uint32(buf[0:4]))
	const rowSize = 24
	if 4+count*rowSize > len(buf) {
		count = (len(buf) - 4) / rowSize
	}

	pidNameCache := make(map[int]string)
	out := make([]SocketProcessInfo, 0, count)
	for i := 0; i < count; i++ {
		row := buf[4+i*rowSize : 4+(i+1)*rowSize]
		state := binary.LittleEndian.Uint32(row[0:4])
		stateName := ""
		switch state {
		case mibTcpStateEstablished:
			stateName = "ESTABLISHED"
		case mibTcpStateSynSent:
			stateName = "SYN_SENT"
		default:
			continue
		}
		localIP := net.IPv4(row[4], row[5], row[6], row[7]).String()
		localPort := int(binary.BigEndian.Uint16(row[8:10]))
		remoteIP := net.IPv4(row[12], row[13], row[14], row[15]).String()
		remotePort := int(binary.BigEndian.Uint16(row[16:18]))
		pid := int(binary.LittleEndian.Uint32(row[20:24]))

		procName, cached := pidNameCache[pid]
		if !cached {
			procName = lookupWindowsProcessName(uint32(pid))
			pidNameCache[pid] = procName
		}

		out = append(out, SocketProcessInfo{
			PID:        pid,
			Process:    procName,
			LocalAddr:  localIP,
			LocalPort:  localPort,
			RemoteIP:   remoteIP,
			RemotePort: remotePort,
			State:      stateName,
		})
	}
	return out
}

// ListActiveUDPSockets uses iphlpapi.dll GetExtendedUdpTable (UDP_TABLE_OWNER_PID)
// to map IPv4 UDP sockets to local PIDs.
func ListActiveUDPSockets() []SocketProcessInfo {
	var size uint32 = 16 * 1024
	buf := make([]byte, size)
	for attempt := 0; attempt < 3; attempt++ {
		r1, _, _ := procGetExtendedUdpTable.Call(
			uintptr(unsafe.Pointer(&buf[0])),
			uintptr(unsafe.Pointer(&size)),
			0,
			uintptr(afInet),
			uintptr(udpTableOwnerPid),
			0,
		)
		if r1 == 0 {
			break
		}
		if r1 == 122 {
			if size > 16*1024*1024 {
				return nil
			}
			buf = make([]byte, size+4096)
			continue
		}
		return nil
	}

	if len(buf) < 4 {
		return nil
	}
	count := int(binary.LittleEndian.Uint32(buf[0:4]))
	const rowSize = 12
	if 4+count*rowSize > len(buf) {
		count = (len(buf) - 4) / rowSize
	}
	pidNameCache := make(map[int]string)
	out := make([]SocketProcessInfo, 0, count)
	for i := 0; i < count; i++ {
		row := buf[4+i*rowSize : 4+(i+1)*rowSize]
		localIP := net.IPv4(row[0], row[1], row[2], row[3]).String()
		localPort := int(binary.BigEndian.Uint16(row[4:6]))
		pid := int(binary.LittleEndian.Uint32(row[8:12]))

		procName, cached := pidNameCache[pid]
		if !cached {
			procName = lookupWindowsProcessName(uint32(pid))
			pidNameCache[pid] = procName
		}
		out = append(out, SocketProcessInfo{
			PID:       pid,
			Process:   procName,
			LocalAddr: localIP,
			LocalPort: localPort,
			State:     "UDP",
		})
	}
	return out
}

var (
	procTreeMu     sync.Mutex
	procTreeCached map[int]ProcessTreeNode
	procTreeAt     time.Time
)

// SnapshotProcessTree returns a cached (1.5s TTL) PID -> (PPID, ExeName) map via CreateToolhelp32Snapshot.
func SnapshotProcessTree() map[int]ProcessTreeNode {
	procTreeMu.Lock()
	if procTreeCached != nil && time.Since(procTreeAt) < 1500*time.Millisecond {
		cp := procTreeCached
		procTreeMu.Unlock()
		return cp
	}
	procTreeMu.Unlock()

	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil
	}
	defer windows.CloseHandle(snap)

	nodes := make(map[int]ProcessTreeNode, 256)
	var pe windows.ProcessEntry32
	pe.Size = uint32(unsafe.Sizeof(pe))
	if windows.Process32First(snap, &pe) == nil {
		for {
			pid := int(pe.ProcessID)
			ppid := int(pe.ParentProcessID)
			exe := strings.TrimSpace(windows.UTF16ToString(pe.ExeFile[:]))
			nodes[pid] = ProcessTreeNode{PID: pid, PPID: ppid, ExeName: exe}
			if windows.Process32Next(snap, &pe) != nil {
				break
			}
		}
	}

	procTreeMu.Lock()
	procTreeCached = nodes
	procTreeAt = time.Now()
	procTreeMu.Unlock()
	return nodes
}

type cachedPidNameEntry struct {
	name      string
	expiresAt time.Time
}

var (
	winPidNameMu    sync.RWMutex
	winPidNameCache = make(map[uint32]cachedPidNameEntry)
)

func lookupWindowsProcessName(pid uint32) string {
	if pid == 0 {
		return "SystemIdle"
	}
	if pid == 4 {
		return "System"
	}
	now := time.Now()
	winPidNameMu.RLock()
	if ent, ok := winPidNameCache[pid]; ok && now.Before(ent.expiresAt) {
		winPidNameMu.RUnlock()
		return ent.name
	}
	winPidNameMu.RUnlock()

	h, _, _ := procOpenProcess.Call(uintptr(processQueryLimitedInfo), 0, uintptr(pid))
	if h == 0 {
		return ""
	}
	defer syscall.CloseHandle(syscall.Handle(h))

	var utf16Buf [520]uint16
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
	name := filepath.Base(syscall.UTF16ToString(utf16Buf[:size]))

	winPidNameMu.Lock()
	if len(winPidNameCache) > 512 {
		for k, v := range winPidNameCache {
			if now.After(v.expiresAt) {
				delete(winPidNameCache, k)
			}
		}
		if len(winPidNameCache) > 512 {
			winPidNameCache = make(map[uint32]cachedPidNameEntry)
		}
	}
	winPidNameCache[pid] = cachedPidNameEntry{name: name, expiresAt: now.Add(2 * time.Second)}
	winPidNameMu.Unlock()
	return name
}

func parseWinPrevMode(raw string) (uint32, string) {
	parts := strings.SplitN(raw, "|", 2)
	if len(parts) == 0 {
		return 0, ""
	}
	v, _ := strconv.Atoi(strings.TrimSpace(parts[0]))
	srv := ""
	if len(parts) > 1 {
		srv = parts[1]
	}
	return uint32(v), srv
}

// CleanupOrphanedSystemProxy restores WinINet settings if a prior standalone crash left proxy_state.json managed.
func CleanupOrphanedSystemProxy() bool {
	wininetMu.Lock()
	defer wininetMu.Unlock()
	return cleanupOrphanedSystemProxyLocked(activeWininet)
}

func cleanupOrphanedSystemProxyLocked(backend WininetBackend) bool {
	st, err := readProxyRollbackState()
	if err != nil || st == nil || !st.Managed || st.OS != "windows" {
		return false
	}
	prevEnable, prevServer := parseWinPrevMode(st.PrevMode)
	prevAuto := st.PrevAutoURL["wininet"]
	hadAuto := st.PrevAutoProxyOn["wininet"]
	if backend != nil {
		if wErr := backend.WriteSettings(prevEnable, prevServer, hadAuto && prevAuto != "", prevAuto); wErr == nil {
			backend.NotifyChanged()
		}
	}
	_ = os.Remove(proxyStateFilePath())
	return true
}

// ConfigureSystemProxy configures WinINet PAC/HTTP proxy on Windows standalone runs with crash-orphan rollback.
// Remains a strict no-op when headless == true (C# WPF NativeUtlsEngineHost owns WinINet lifecycle).
func ConfigureSystemProxy(pacURL string, httpPort int, headless bool) error {
	if headless {
		return nil
	}
	wininetMu.Lock()
	defer wininetMu.Unlock()
	return configureSystemProxyWithBackend(activeWininet, pacURL, httpPort)
}

func configureSystemProxyWithBackend(backend WininetBackend, pacURL string, httpPort int) error {
	if backend == nil {
		return errors.New("wininet backend unavailable")
	}
	// Preserve original pre-PixelTunnel settings across atomic PAC rev hot-updates (no rollback-gap drop!).
	st, rErr := readProxyRollbackState()
	if rErr != nil || st == nil || !st.Managed || st.OS != "windows" {
		prevEnable, prevServer, prevAuto, hasAuto, _ := backend.ReadSettings()
		if isLocalPixelTunnelPAC(prevAuto) {
			hasAuto = false
			prevAuto = ""
		}
		st = &ProxyRollbackState{
			Managed:         true,
			OS:              "windows",
			PACURL:          pacURL,
			PrevAutoProxyOn: map[string]bool{"wininet": hasAuto},
			PrevAutoURL:     map[string]string{"wininet": prevAuto},
			PrevMode:        fmt.Sprintf("%d|%s", prevEnable, prevServer),
		}
	} else {
		st.PACURL = pacURL
	}
	if err := writeProxyRollbackState(st); err != nil {
		return err
	}

	if strings.TrimSpace(pacURL) != "" {
		if err := backend.WriteSettings(0, "", true, strings.TrimSpace(pacURL)); err != nil {
			return err
		}
	} else {
		srv := fmt.Sprintf("127.0.0.1:%d", httpPort)
		if err := backend.WriteSettings(1, srv, false, ""); err != nil {
			return err
		}
	}
	backend.NotifyChanged()
	return nil
}

// RollbackSystemProxy restores the saved pre-PixelTunnel WinINet settings cleanly.
func RollbackSystemProxy(headless bool) error {
	if headless {
		return nil
	}
	wininetMu.Lock()
	defer wininetMu.Unlock()
	return rollbackSystemProxyWithBackend(activeWininet)
}

func rollbackSystemProxyWithBackend(backend WininetBackend) error {
	if backend == nil {
		return nil
	}
	if !cleanupOrphanedSystemProxyLocked(backend) {
		return nil
	}
	return nil
}

func isLocalPixelTunnelPAC(raw string) bool {
	u := strings.ToLower(strings.TrimSpace(raw))
	return strings.HasPrefix(u, "http://127.0.0.1:") && strings.Contains(u, "/proxy.pac")
}

// ReadSystemProxySettings reads the live WinINet proxy settings from HKCU.
func ReadSystemProxySettings() (uint32, string, string, bool, error) {
	wininetMu.Lock()
	b := activeWininet
	wininetMu.Unlock()
	if b == nil {
		return 0, "", "", false, errors.New("wininet backend unavailable")
	}
	return b.ReadSettings()
}

// SetAntigravityProxyEnv writes or removes HKCU\Environment\AG_LS_PROXY so Antigravity language_server
// routes AI traffic through PixelTunnel v4 even when WinINet PAC is ignored by Go HTTP clients.
func SetAntigravityProxyEnv(proxyURL string) error {
	trimmed := strings.TrimSpace(proxyURL)
	if trimmed == "" {
		_ = os.Unsetenv("AG_LS_PROXY")
	} else {
		_ = os.Setenv("AG_LS_PROXY", trimmed)
	}
	if os.Getenv("PIXEL_TEST_LOCAL_SANDBOX") == "1" {
		return nil
	}
	k, _, err := registry.CreateKey(registry.CURRENT_USER, `Environment`, registry.SET_VALUE|registry.QUERY_VALUE)
	if err != nil {
		return err
	}
	defer k.Close()
	if trimmed == "" {
		_ = k.DeleteValue("AG_LS_PROXY")
	} else {
		if err := k.SetStringValue("AG_LS_PROXY", trimmed); err != nil {
			return err
		}
	}
	envPtr, _ := syscall.UTF16PtrFromString("Environment")
	var result uintptr
	_, _, _ = procSendMessageTimeoutW.Call(
		0xFFFF, // HWND_BROADCAST
		0x001A, // WM_SETTINGCHANGE
		0,
		uintptr(unsafe.Pointer(envPtr)),
		0x0002, // SMTO_ABORTIFHUNG
		500,
		uintptr(unsafe.Pointer(&result)),
	)
	runtime.KeepAlive(envPtr)
	return nil
}

// ReadAntigravityProxyEnv reads HKCU\Environment\AG_LS_PROXY (or process env in sandbox).
func ReadAntigravityProxyEnv() string {
	if os.Getenv("PIXEL_TEST_LOCAL_SANDBOX") == "1" {
		return strings.TrimSpace(os.Getenv("AG_LS_PROXY"))
	}
	k, err := registry.OpenKey(registry.CURRENT_USER, `Environment`, registry.QUERY_VALUE)
	if err != nil {
		return strings.TrimSpace(os.Getenv("AG_LS_PROXY"))
	}
	defer k.Close()
	val, _, err := k.GetStringValue("AG_LS_PROXY")
	if err != nil {
		return ""
	}
	return strings.TrimSpace(val)
}

// HealIDEConfigurations is intentionally a no-op in PixelTunnel v4 to keep user IDE/MCP files untouched.
func HealIDEConfigurations(httpPort int, enable bool, headless bool) {
	_, _, _ = httpPort, enable, headless
}

var (
	extDesyncMu     sync.Mutex
	extDesyncCached string
	extDesyncAt     time.Time
)

// DetectExternalPacketDesyncTool inspects running Windows processes via CreateToolhelp32Snapshot
// (cached for 5 seconds, zero subprocesses) to detect active packet-splitting tools like Zapret or GoodbyeDPI.
func DetectExternalPacketDesyncTool() string {
	extDesyncMu.Lock()
	if !extDesyncAt.IsZero() && time.Since(extDesyncAt) < 5*time.Second {
		cached := extDesyncCached
		extDesyncMu.Unlock()
		return cached
	}
	extDesyncMu.Unlock()

	detected := ""
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err == nil {
		var pe windows.ProcessEntry32
		pe.Size = uint32(unsafe.Sizeof(pe))
		if windows.Process32First(snap, &pe) == nil {
			for {
				exe := strings.ToLower(strings.TrimSpace(windows.UTF16ToString(pe.ExeFile[:])))
				switch exe {
				case "winws.exe", "winws2.exe":
					detected = "zapret (winws)"
				case "goodbyedpi.exe":
					if detected == "" {
						detected = "goodbyedpi"
					}
				case "ciadpi.exe", "byedpi.exe":
					if detected == "" {
						detected = "byedpi"
					}
				case "spoofdpi.exe":
					if detected == "" {
						detected = "spoofdpi"
					}
				}
				if detected == "zapret (winws)" {
					break
				}
				if windows.Process32Next(snap, &pe) != nil {
					break
				}
			}
		}
		_ = windows.CloseHandle(snap)
	}

	extDesyncMu.Lock()
	extDesyncCached = detected
	extDesyncAt = time.Now()
	extDesyncMu.Unlock()
	return detected
}

// ShouldAutoPatchAntigravity is quarantined (false) by default in v3.0 to eliminate routine binary modification.
// Operators/users can explicitly trigger --tiers-only patching if geo-tier restriction is confirmed in logs.
func ShouldAutoPatchAntigravity() bool {
	return false
}

// DiscoverAntigravityLanguageServerBinaries is a no-op on Windows unless explicit paths are passed.
func DiscoverAntigravityLanguageServerBinaries() []string {
	return nil
}

// StopLanguageServerProcessesForPath is non-disruptive on Windows.
func StopLanguageServerProcessesForPath(binPath string) {
	_ = binPath
}

// ResignPatchedBinary is a no-op on Windows.
func ResignPatchedBinary(tmpPath string) error {
	_ = tmpPath
	return nil
}

// IsProcessElevated reports whether the current Windows process token has Administrator elevation.
func IsProcessElevated() bool {
	return windows.GetCurrentProcessToken().IsElevated()
}
