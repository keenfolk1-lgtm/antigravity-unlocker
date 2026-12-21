//go:build windows

package core

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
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
	modIphlpapi                = windows.NewLazySystemDLL("iphlpapi.dll")
	procGetExtendedTcpTable    = modIphlpapi.NewProc("GetExtendedTcpTable")
	procGetExtendedUdpTable    = modIphlpapi.NewProc("GetExtendedUdpTable")
	procNotifyAddrChange       = modIphlpapi.NewProc("NotifyAddrChange")
	procNotifyRouteChange      = modIphlpapi.NewProc("NotifyRouteChange")
	procCancelIPChangeNotify   = modIphlpapi.NewProc("CancelIPChangeNotify")
	modKernel32                = windows.NewLazySystemDLL("kernel32.dll")
	procOpenProcess            = modKernel32.NewProc("OpenProcess")
	procQueryFullProcessImageW = modKernel32.NewProc("QueryFullProcessImageNameW")
	procGetSystemPowerStatus   = modKernel32.NewProc("GetSystemPowerStatus")
	modWininet                 = windows.NewLazySystemDLL("wininet.dll")
	procInternetSetOptionW     = modWininet.NewProc("InternetSetOptionW")
	modUser32                  = windows.NewLazySystemDLL("user32.dll")
	procSendMessageTimeoutW    = modUser32.NewProc("SendMessageTimeoutW")
	modDnsapi                  = windows.NewLazySystemDLL("dnsapi.dll")
	procDnsFlushResolverCache  = modDnsapi.NewProc("DnsFlushResolverCache")
	modAdvapi32                = windows.NewLazySystemDLL("advapi32.dll")
	procCreateProcessWithToken = modAdvapi32.NewProc("CreateProcessWithTokenW")
	procGetShellWindow         = modUser32.NewProc("GetShellWindow")
	procGetWindowThreadPID     = modUser32.NewProc("GetWindowThreadProcessId")
)

const (
	ioReparseTagSymlink       uint32 = 0xA000000C
	ioReparseTagMountPoint    uint32 = 0xA0000003
	ioReparseTagAppExecLink   uint32 = 0x8000001B
	tokenElevationTypeDefault uint32 = 1
)

// CheckNoSymlinkOrMountPoint rejects paths that are symlinks or directory junctions (mount points),
// while allowing WindowsApps MSIX AppExecLinks (IO_REPARSE_TAG_APPEXECLINK).
// Non-existent paths return nil.
func CheckNoSymlinkOrMountPoint(path string) error {
	p := strings.TrimSpace(path)
	if p == "" {
		return nil
	}
	pUTF16, err := windows.UTF16PtrFromString(p)
	if err != nil {
		return err
	}
	var fd windows.Win32finddata
	h, err := windows.FindFirstFile(pUTF16, &fd)
	if err != nil {
		if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) || errors.Is(err, windows.ERROR_PATH_NOT_FOUND) {
			return nil
		}
		return err
	}
	_ = windows.FindClose(h)
	if fd.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		tag := fd.Reserved0
		if tag == ioReparseTagAppExecLink {
			return nil
		}
		if tag == ioReparseTagSymlink || tag == ioReparseTagMountPoint {
			return fmt.Errorf("reparse point (tag=0x%08x) rejected for %s", tag, p)
		}
	}
	return nil
}

// WindowsExplorerExe returns the absolute path to explorer.exe inside Windows.
func WindowsExplorerExe() string {
	root := strings.TrimSpace(os.Getenv("SystemRoot"))
	if root == "" {
		root = `C:\Windows`
	}
	return filepath.Join(root, "explorer.exe")
}

func currentTokenElevationType() (uint32, bool) {
	var tok windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_QUERY, &tok); err != nil {
		return 0, false
	}
	defer tok.Close()
	var elevType uint32
	var outLen uint32
	err := windows.GetTokenInformation(tok, windows.TokenElevationType, (*byte)(unsafe.Pointer(&elevType)), uint32(unsafe.Sizeof(elevType)), &outLen)
	runtime.KeepAlive(&elevType)
	if err != nil {
		return 0, false
	}
	return elevType, true
}

func findSameSessionExplorerPID() uint32 {
	if hwnd, _, _ := procGetShellWindow.Call(); hwnd != 0 {
		var pid uint32
		_, _, _ = procGetWindowThreadPID.Call(hwnd, uintptr(unsafe.Pointer(&pid)))
		runtime.KeepAlive(&pid)
		if pid != 0 {
			return pid
		}
	}
	var mySession uint32
	_ = windows.ProcessIdToSessionId(windows.GetCurrentProcessId(), &mySession)
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return 0
	}
	defer windows.CloseHandle(snap)
	var pe windows.ProcessEntry32
	pe.Size = uint32(unsafe.Sizeof(pe))
	if err := windows.Process32First(snap, &pe); err != nil {
		return 0
	}
	for {
		name := windows.UTF16ToString(pe.ExeFile[:])
		if strings.EqualFold(name, "explorer.exe") {
			var sess uint32
			if err := windows.ProcessIdToSessionId(pe.ProcessID, &sess); err == nil && sess == mySession {
				return pe.ProcessID
			}
		}
		if err := windows.Process32Next(snap, &pe); err != nil {
			break
		}
	}
	return 0
}

func buildUnicodeEnvBlock(env []string) ([]uint16, error) {
	if len(env) == 0 {
		return nil, nil
	}
	var block []uint16
	for _, entry := range env {
		u, err := windows.UTF16FromString(entry)
		if err != nil {
			return nil, err
		}
		block = append(block, u...)
	}
	block = append(block, 0)
	return block, nil
}

// LaunchDeElevated launches exePath using the desktop shell (explorer.exe) token when running
// elevated with UAC enabled. Falls back to direct exec.Command when not elevated or when UAC is
// disabled (TokenElevationTypeDefault).
func LaunchDeElevated(exePath string, args []string, dir string, env []string) error {
	runDirect := func() error {
		cmd := exec.Command(exePath, args...)
		if strings.TrimSpace(dir) != "" {
			cmd.Dir = dir
		}
		if len(env) > 0 {
			cmd.Env = env
		}
		cmd.SysProcAttr = &syscall.SysProcAttr{
			CreationFlags:    windows.CREATE_NEW_PROCESS_GROUP,
			NoInheritHandles: true,
		}
		if err := cmd.Start(); err != nil {
			return err
		}
		if cmd.Process != nil {
			_ = cmd.Process.Release()
		}
		return nil
	}

	if !IsProcessElevated() {
		return runDirect()
	}
	if elevType, ok := currentTokenElevationType(); ok && elevType == tokenElevationTypeDefault {
		return runDirect()
	}

	expPID := findSameSessionExplorerPID()
	if expPID == 0 {
		return errors.New("de-elevated launch failed: no same-session explorer.exe found")
	}
	hProc, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, expPID)
	if err != nil {
		return fmt.Errorf("de-elevated launch OpenProcess(explorer): %w", err)
	}
	defer windows.CloseHandle(hProc)

	var hTok windows.Token
	if err := windows.OpenProcessToken(hProc, windows.TOKEN_DUPLICATE, &hTok); err != nil {
		return fmt.Errorf("de-elevated launch OpenProcessToken: %w", err)
	}
	defer hTok.Close()

	var hPrimary windows.Token
	if err := windows.DuplicateTokenEx(hTok, windows.MAXIMUM_ALLOWED, nil, windows.SecurityImpersonation, windows.TokenPrimary, &hPrimary); err != nil {
		return fmt.Errorf("de-elevated launch DuplicateTokenEx: %w", err)
	}
	defer hPrimary.Close()

	exePtr, err := windows.UTF16PtrFromString(exePath)
	if err != nil {
		return err
	}
	var cmdParts []string
	cmdParts = append(cmdParts, windows.EscapeArg(exePath))
	for _, a := range args {
		cmdParts = append(cmdParts, windows.EscapeArg(a))
	}
	cmdPtr, err := windows.UTF16PtrFromString(strings.Join(cmdParts, " "))
	if err != nil {
		return err
	}
	var dirPtr *uint16
	if strings.TrimSpace(dir) != "" {
		dirPtr, err = windows.UTF16PtrFromString(dir)
		if err != nil {
			return err
		}
	}
	var flags uint32 = windows.CREATE_NEW_PROCESS_GROUP
	var envBlock []uint16
	var envPtr uintptr
	if len(env) > 0 {
		envBlock, err = buildUnicodeEnvBlock(env)
		if err != nil {
			return err
		}
		flags |= windows.CREATE_UNICODE_ENVIRONMENT
		envPtr = uintptr(unsafe.Pointer(&envBlock[0]))
	}

	desktopPtr, _ := windows.UTF16PtrFromString(`winsta0\default`)
	var si windows.StartupInfo
	si.Cb = uint32(unsafe.Sizeof(si))
	si.Desktop = desktopPtr
	var pi windows.ProcessInformation

	r1, _, callErr := procCreateProcessWithToken.Call(
		uintptr(hPrimary),
		0,
		uintptr(unsafe.Pointer(exePtr)),
		uintptr(unsafe.Pointer(cmdPtr)),
		uintptr(flags),
		envPtr,
		uintptr(unsafe.Pointer(dirPtr)),
		uintptr(unsafe.Pointer(&si)),
		uintptr(unsafe.Pointer(&pi)),
	)
	runtime.KeepAlive(exePtr)
	runtime.KeepAlive(cmdPtr)
	runtime.KeepAlive(dirPtr)
	runtime.KeepAlive(envBlock)
	runtime.KeepAlive(desktopPtr)
	if r1 == 0 {
		return fmt.Errorf("CreateProcessWithTokenW failed: %w", callErr)
	}
	_ = windows.CloseHandle(pi.Thread)
	_ = windows.CloseHandle(pi.Process)
	return nil
}

// System32Exe returns the absolute path to an executable inside Windows System32.
func System32Exe(name string) string {
	dir, err := windows.GetSystemDirectory()
	if err != nil || strings.TrimSpace(dir) == "" {
		root := strings.TrimSpace(os.Getenv("SystemRoot"))
		if root == "" {
			root = `C:\Windows`
		}
		dir = filepath.Join(root, "System32")
	}
	return filepath.Join(dir, name)
}

const (
	afInet                  = 2
	afInet6                 = 23
	tcpTableOwnerPidAll     = 5
	udpTableOwnerPid        = 1
	processQueryLimitedInfo = 0x1000
	mibTcpStateListen       = 2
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

// ReadWSLConfigNetworkingMode reads %USERPROFILE%\.wslconfig cleanly without executing wsl.exe.
// Returns "mirrored" or "nat" and whether autoProxy is enabled (WSL2 default is "nat", true).
func ReadWSLConfigNetworkingMode() (mode string, autoProxy bool) {
	home := strings.TrimSpace(os.Getenv("USERPROFILE"))
	if home == "" {
		if h, err := os.UserHomeDir(); err == nil {
			home = strings.TrimSpace(h)
		}
	}
	if home == "" {
		return "nat", true
	}
	raw, err := os.ReadFile(filepath.Join(home, ".wslconfig"))
	if err != nil {
		return "nat", true
	}
	return parseWSLConfigNetworkingMode(string(raw))
}

func queryExtendedTCPTable(family uint32) ([]byte, bool) {
	var size uint32 = 32 * 1024
	buf := make([]byte, size)
	for attempt := 0; attempt < 3; attempt++ {
		r1, _, _ := procGetExtendedTcpTable.Call(
			uintptr(unsafe.Pointer(&buf[0])),
			uintptr(unsafe.Pointer(&size)),
			0,
			uintptr(family),
			uintptr(tcpTableOwnerPidAll),
			0,
		)
		runtime.KeepAlive(buf)
		runtime.KeepAlive(&size)
		if r1 == 0 {
			if int(size) > 0 && int(size) <= len(buf) {
				return buf[:size], true
			}
			return buf, true
		}
		if r1 == 122 { // ERROR_INSUFFICIENT_BUFFER
			if size == 0 || size > 16*1024*1024 {
				return nil, false
			}
			alloc := size + 4096
			if alloc > 16*1024*1024 {
				alloc = 16 * 1024 * 1024
			}
			buf = make([]byte, alloc)
			size = alloc
			continue
		}
		return nil, false
	}
	return nil, false
}

// ListActiveTCPSockets uses iphlpapi.dll GetExtendedTcpTable (TCP_TABLE_OWNER_PID_ALL)
// to enumerate BOTH IPv4 (AF_INET) and IPv6 (AF_INET6) sockets (ESTABLISHED=5 and SYN_SENT=3)
// and resolves each PID to its executable basename and full path.
func ListActiveTCPSockets() []SocketProcessInfo {
	type cachedProc struct {
		name string
		path string
	}
	pidCache := make(map[uint32]cachedProc)
	resolve := func(pid uint32) (string, string) {
		if ent, ok := pidCache[pid]; ok {
			return ent.name, ent.path
		}
		name, fullPath := lookupWindowsProcessInfo(pid)
		pidCache[pid] = cachedProc{name: name, path: fullPath}
		return name, fullPath
	}

	var out []SocketProcessInfo
	if buf4, ok := queryExtendedTCPTable(afInet); ok {
		out = append(out, parseWindowsTCP4Table(buf4, resolve)...)
	}
	if buf6, ok := queryExtendedTCPTable(afInet6); ok {
		out = append(out, parseWindowsTCP6Table(buf6, resolve)...)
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
		runtime.KeepAlive(buf)
		runtime.KeepAlive(&size)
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
	fullPath  string
	expiresAt time.Time
}

var (
	winPidNameMu    sync.RWMutex
	winPidNameCache = make(map[uint32]cachedPidNameEntry)
)

func lookupWindowsProcessName(pid uint32) string {
	name, _ := lookupWindowsProcessInfo(pid)
	return name
}

func lookupWindowsProcessInfo(pid uint32) (string, string) {
	if pid == 0 {
		return "SystemIdle", ""
	}
	if pid == 4 {
		return "System", ""
	}
	now := time.Now()
	winPidNameMu.RLock()
	if ent, ok := winPidNameCache[pid]; ok && now.Before(ent.expiresAt) {
		winPidNameMu.RUnlock()
		return ent.name, ent.fullPath
	}
	winPidNameMu.RUnlock()

	h, _, _ := procOpenProcess.Call(uintptr(processQueryLimitedInfo), 0, uintptr(pid))
	if h == 0 {
		return "", ""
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
		return "", ""
	}
	fullPath := syscall.UTF16ToString(utf16Buf[:size])
	name := filepath.Base(fullPath)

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
	winPidNameCache[pid] = cachedPidNameEntry{name: name, fullPath: fullPath, expiresAt: now.Add(2 * time.Second)}
	winPidNameMu.Unlock()
	return name, fullPath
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
	if _, isReal := backend.(*osWininetBackend); isReal {
		_ = SetAntigravityProxyEnv("")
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

var (
	proxyAppsMu     sync.Mutex
	proxyAppsCached []string
	proxyAppsAt     time.Time
)

var conflictingProxyAppNames = map[string]string{
	"v2rayn.exe":      "v2rayN",
	"hiddify.exe":     "Hiddify",
	"amneziawg.exe":   "AmneziaWG",
	"xray.exe":        "Xray",
	"clash-verge.exe": "Clash Verge",
	"mihomo.exe":      "Mihomo",
	"sing-box.exe":    "sing-box",
	"nekoray.exe":     "Nekoray",
	"happ.exe":        "Happ",
}

// DetectConflictingProxyApps inspects running Windows processes (cached 5s) for competing VPN/proxy clients.
// Used strictly for Diagnostics/Passport telemetry — never alters TLS splitting or TUN behavior.
func DetectConflictingProxyApps() []string {
	proxyAppsMu.Lock()
	if !proxyAppsAt.IsZero() && time.Since(proxyAppsAt) < 5*time.Second {
		out := append([]string(nil), proxyAppsCached...)
		proxyAppsMu.Unlock()
		return out
	}
	proxyAppsMu.Unlock()

	found := make(map[string]struct{})
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err == nil {
		var pe windows.ProcessEntry32
		pe.Size = uint32(unsafe.Sizeof(pe))
		if windows.Process32First(snap, &pe) == nil {
			for {
				exe := strings.ToLower(strings.TrimSpace(windows.UTF16ToString(pe.ExeFile[:])))
				if label, ok := conflictingProxyAppNames[exe]; ok {
					found[label] = struct{}{}
				}
				if windows.Process32Next(snap, &pe) != nil {
					break
				}
			}
		}
		_ = windows.CloseHandle(snap)
	}
	var out []string
	for k := range found {
		out = append(out, k)
	}
	sort.Strings(out)

	proxyAppsMu.Lock()
	proxyAppsCached = append([]string(nil), out...)
	proxyAppsAt = time.Now()
	proxyAppsMu.Unlock()
	return out
}

// IsNamedProcessRunning reports whether a process with the given executable base name is running.
func IsNamedProcessRunning(exeName string) bool {
	want := strings.ToLower(strings.TrimSpace(exeName))
	if want == "" {
		return false
	}
	if !strings.HasSuffix(want, ".exe") {
		want += ".exe"
	}
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return false
	}
	defer func() { _ = windows.CloseHandle(snap) }()
	var pe windows.ProcessEntry32
	pe.Size = uint32(unsafe.Sizeof(pe))
	if windows.Process32First(snap, &pe) != nil {
		return false
	}
	for {
		exe := strings.ToLower(strings.TrimSpace(windows.UTF16ToString(pe.ExeFile[:])))
		if exe == want {
			return true
		}
		if windows.Process32Next(snap, &pe) != nil {
			break
		}
	}
	return false
}

// ShouldAutoPatchAntigravity is quarantined (false) by default in v3.0 to eliminate routine binary modification.
// Operators/users can explicitly trigger --tiers-only patching if geo-tier restriction is confirmed in logs.
func ShouldAutoPatchAntigravity() bool {
	return false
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

// FlushWindowsDNSCache flushes the Windows DNS resolver cache on a best-effort basis
// so live Smart TUN <-> Full TUN switches drop stale cached FakeIP or real IPs immediately.
func FlushWindowsDNSCache() bool {
	if os.Getenv("PIXEL_TEST_LOCAL_SANDBOX") == "1" {
		return false
	}
	if err := procDnsFlushResolverCache.Find(); err != nil {
		return false
	}
	r1, _, _ := procDnsFlushResolverCache.Call()
	return r1 != 0
}

// SetWindowsAutostart registers or removes PixelTunnel_v4 in HKCU\...\Run.
// Registers with "--tray --connect" so Windows login starts silently in the tray and connects automatically.
func SetWindowsAutostart(enabled bool, exePath string) error {
	if os.Getenv("PIXEL_TEST_LOCAL_SANDBOX") == "1" {
		return nil
	}
	k, _, err := registry.CreateKey(registry.CURRENT_USER, `Software\Microsoft\Windows\CurrentVersion\Run`, registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer k.Close()
	if !enabled {
		if delErr := k.DeleteValue("PixelTunnel_v4"); delErr != nil && !errors.Is(delErr, registry.ErrNotExist) {
			return delErr
		}
		return nil
	}
	cleaned := strings.TrimSpace(exePath)
	if cleaned == "" {
		return errors.New("empty executable path")
	}
	return k.SetStringValue("PixelTunnel_v4", `"`+cleaned+`" --tray --connect`)
}

// FindTCPPortOwner resolves the PID and executable basename listening on a local IPv4 TCP port.
// Kept separate from ListActiveTCPSockets so active connection lookups never match LISTEN sockets.
func FindTCPPortOwner(port int) (uint32, string) {
	if port <= 0 {
		return 0, ""
	}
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
		runtime.KeepAlive(buf)
		runtime.KeepAlive(&size)
		runtime.KeepAlive(buf)
		if r1 == 0 {
			break
		}
		if r1 == 122 {
			if size > 16*1024*1024 {
				return 0, ""
			}
			buf = make([]byte, size+4096)
			continue
		}
		return 0, ""
	}
	if len(buf) < 4 {
		return 0, ""
	}
	count := int(binary.LittleEndian.Uint32(buf[0:4]))
	const rowSize = 24
	if 4+count*rowSize > len(buf) {
		count = (len(buf) - 4) / rowSize
	}
	for i := 0; i < count; i++ {
		row := buf[4+i*rowSize : 4+(i+1)*rowSize]
		state := binary.LittleEndian.Uint32(row[0:4])
		if state != mibTcpStateListen {
			continue
		}
		localPort := int(binary.BigEndian.Uint16(row[8:10]))
		if localPort != port {
			continue
		}
		pid := binary.LittleEndian.Uint32(row[20:24])
		return pid, lookupWindowsProcessName(pid)
	}
	return 0, ""
}

type systemPowerStatus struct {
	ACLineStatus        byte
	BatteryFlag         byte
	BatteryLifePercent  byte
	SystemStatusFlag    byte
	BatteryLifeTime     uint32
	BatteryFullLifeTime uint32
}

// IsOnBatteryPower reports whether Windows is running on battery or has Battery Saver enabled.
// Unknown ACLineStatus (255) is treated as AC power.
func IsOnBatteryPower() bool {
	var s systemPowerStatus
	r1, _, _ := procGetSystemPowerStatus.Call(uintptr(unsafe.Pointer(&s)))
	runtime.KeepAlive(&s)
	if r1 == 0 {
		return false
	}
	if s.SystemStatusFlag == 1 {
		return true
	}
	return s.ACLineStatus == 0
}

// ComputeGatewayFingerprint hashes the primary physical interface LUID, default gateway IP,
// and IPv4 prefix so distinct Wi-Fi/tethering networks sharing 192.168.1.x are distinguished.
func ComputeGatewayFingerprint() string {
	var parts []string
	if ifIdx, ifLuid, gwIP, err := detectPrimaryPhysicalNIC(); err == nil {
		parts = append(parts, fmt.Sprintf("luid=%x|gw=%s", ifLuid, gwIP.String()))
		if iface, ierr := net.InterfaceByIndex(int(ifIdx)); ierr == nil && iface != nil {
			if addrs, aerr := iface.Addrs(); aerr == nil {
				var cidrs []string
				for _, a := range addrs {
					if ipNet, ok := a.(*net.IPNet); ok && ipNet.IP != nil {
						if v4 := ipNet.IP.To4(); v4 != nil && !v4.IsLoopback() {
							cidrs = append(cidrs, v4.String())
						}
					}
				}
				sort.Strings(cidrs)
				parts = append(parts, "ips="+strings.Join(cidrs, ","))
			}
		}
	}
	if len(parts) == 0 {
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
			sort.Strings(parts)
		}
	}
	if len(parts) == 0 {
		return "none"
	}
	sum := sha256.Sum256([]byte(strings.Join(parts, "|")))
	return hex.EncodeToString(sum[:8])
}

// WatchNetworkChanges monitors Windows IP address and routing table transitions using
// overlapped NotifyAddrChange + NotifyRouteChange events (zero C callbacks) and invokes
// onChange with a 400ms debounce until ctx is canceled.
//
// Per MSDN NotifyAddrChange/NotifyRouteChange docs ("Do not close this handle"), the
// file handle output parameter is owned internally by iphlpapi.dll and must NOT be
// passed to CloseHandle; pending async notifications are released via CancelIPChangeNotify.
func WatchNetworkChanges(ctx context.Context, onChange func()) error {
	if ctx == nil || onChange == nil || os.Getenv("PIXEL_TEST_LOCAL_SANDBOX") == "1" {
		return nil
	}
	if procNotifyAddrChange.Find() != nil || procNotifyRouteChange.Find() != nil || procCancelIPChangeNotify.Find() != nil {
		return errors.New("iphlpapi change notifications unavailable")
	}

	addrEv, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		return err
	}
	defer func() { _ = windows.CloseHandle(addrEv) }()

	routeEv, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		return err
	}
	defer func() { _ = windows.CloseHandle(routeEv) }()

	stopEv, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		return err
	}
	defer func() { _ = windows.CloseHandle(stopEv) }()

	addrHandle := new(windows.Handle)
	routeHandle := new(windows.Handle)
	addrOvl := &windows.Overlapped{HEvent: addrEv}
	routeOvl := &windows.Overlapped{HEvent: routeEv}

	// Pin overlapped structs and output handle slots across async Win32 kernel IRPs.
	var pinner runtime.Pinner
	pinner.Pin(addrHandle)
	pinner.Pin(routeHandle)
	pinner.Pin(addrOvl)
	pinner.Pin(routeOvl)
	defer pinner.Unpin()

	var addrArmed, routeArmed bool
	defer func() {
		if addrArmed {
			_, _, _ = procCancelIPChangeNotify.Call(uintptr(unsafe.Pointer(addrOvl)))
		}
		if routeArmed {
			_, _, _ = procCancelIPChangeNotify.Call(uintptr(unsafe.Pointer(routeOvl)))
		}
		runtime.KeepAlive(addrHandle)
		runtime.KeepAlive(routeHandle)
		runtime.KeepAlive(addrOvl)
		runtime.KeepAlive(routeOvl)
	}()

	armNotify := func(proc *windows.LazyProc, h *windows.Handle, ovl *windows.Overlapped, ev windows.Handle) (armed bool, immediate bool, ok bool) {
		_ = windows.ResetEvent(ev)
		*ovl = windows.Overlapped{HEvent: ev}
		r1, _, _ := proc.Call(uintptr(unsafe.Pointer(h)), uintptr(unsafe.Pointer(ovl)))
		switch r1 {
		case uintptr(windows.ERROR_IO_PENDING):
			return true, false, true
		case 0:
			// Synchronous completion; prevent WaitForMultipleObjects spin.
			_ = windows.ResetEvent(ev)
			return false, true, true
		default:
			return false, false, false
		}
	}

	var addrImmediate, routeImmediate, ok bool
	addrArmed, addrImmediate, ok = armNotify(procNotifyAddrChange, addrHandle, addrOvl, addrEv)
	if !ok {
		return errors.New("failed to arm Windows IP address watcher")
	}
	routeArmed, routeImmediate, ok = armNotify(procNotifyRouteChange, routeHandle, routeOvl, routeEv)
	if !ok {
		return errors.New("failed to arm Windows IP route watcher")
	}

	rawCh := make(chan struct{}, 1)
	stopWatcher := make(chan struct{})
	var watchWG sync.WaitGroup

	watchWG.Add(1)
	go func() {
		defer watchWG.Done()
		select {
		case <-ctx.Done():
			_ = windows.SetEvent(stopEv)
		case <-stopWatcher:
		}
	}()

	watchWG.Add(1)
	go func() {
		defer watchWG.Done()
		var timer *time.Timer
		var timerC <-chan time.Time
		for {
			select {
			case <-ctx.Done():
				if timer != nil {
					timer.Stop()
				}
				return
			case <-stopWatcher:
				if timer != nil {
					timer.Stop()
				}
				return
			case <-rawCh:
				if timer == nil {
					timer = time.NewTimer(400 * time.Millisecond)
					timerC = timer.C
				} else {
					if !timer.Stop() {
						select {
						case <-timer.C:
						default:
						}
					}
					timer.Reset(400 * time.Millisecond)
				}
			case <-timerC:
				timerC = nil
				timer = nil
				onChange()
			}
		}
	}()

	const maxArmFailures = 5
	rearmWithBackoff := func(proc *windows.LazyProc, h *windows.Handle, ovl *windows.Overlapped, ev windows.Handle, alreadyTried bool) (bool, error) {
		backoff := 100 * time.Millisecond
		for attempt := 0; attempt < maxArmFailures; attempt++ {
			if attempt > 0 || alreadyTried {
				t := time.NewTimer(backoff)
				select {
				case <-ctx.Done():
					t.Stop()
					return false, nil
				case <-stopWatcher:
					t.Stop()
					return false, nil
				case <-t.C:
				}
				if backoff < 3200*time.Millisecond {
					backoff *= 2
				}
			}
			armed, immediate, armOK := armNotify(proc, h, ovl, ev)
			if armed {
				return true, nil
			}
			if immediate {
				select {
				case rawCh <- struct{}{}:
				default:
				}
			}
			_ = armOK
			alreadyTried = true
		}
		return false, errors.New("failed to re-arm Windows IP change watcher after bounded backoff")
	}

	var loopErr error
	if addrImmediate {
		var rErr error
		addrArmed, rErr = rearmWithBackoff(procNotifyAddrChange, addrHandle, addrOvl, addrEv, true)
		if rErr != nil {
			loopErr = rErr
		}
	}
	if loopErr == nil && routeImmediate {
		var rErr error
		routeArmed, rErr = rearmWithBackoff(procNotifyRouteChange, routeHandle, routeOvl, routeEv, true)
		if rErr != nil {
			loopErr = rErr
		}
	}

	handles := []windows.Handle{stopEv, addrEv, routeEv}
	for loopErr == nil {
		waitRes, werr := windows.WaitForMultipleObjects(handles, false, windows.INFINITE)
		if ctx.Err() != nil || werr != nil || waitRes == windows.WAIT_OBJECT_0 || waitRes == windows.WAIT_FAILED {
			break
		}
		if waitRes == windows.WAIT_OBJECT_0+1 {
			addrArmed = false
			select {
			case rawCh <- struct{}{}:
			default:
			}
			var rErr error
			addrArmed, rErr = rearmWithBackoff(procNotifyAddrChange, addrHandle, addrOvl, addrEv, false)
			if rErr != nil {
				loopErr = rErr
				break
			}
		} else if waitRes == windows.WAIT_OBJECT_0+2 {
			routeArmed = false
			select {
			case rawCh <- struct{}{}:
			default:
			}
			var rErr error
			routeArmed, rErr = rearmWithBackoff(procNotifyRouteChange, routeHandle, routeOvl, routeEv, false)
			if rErr != nil {
				loopErr = rErr
				break
			}
		}
	}

	close(stopWatcher)
	watchWG.Wait()
	return loopErr
}
