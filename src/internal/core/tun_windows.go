//go:build windows

package core

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

//go:embed wintun_amd64.dll.gz
var embeddedWintunDLLGz []byte

const (
	wintunRingCapacity uint32 = 0x400000
	ipUnicastIf        int    = 31
	ipv6UnicastIf      int    = 31
	createNoWindowFlag uint32 = 0x08000000
)

var pixelTunnelAdapterGUID = windows.GUID{
	Data1: 0x7E9A3B14,
	Data2: 0x4F51,
	Data3: 0x4C8A,
	Data4: [8]byte{0x9B, 0x0D, 0x2E, 0x1A, 0x4C, 0x8D, 0x6F, 0x04},
}

var (
	modKernel32TUN                  = windows.NewLazySystemDLL("kernel32.dll")
	procRtlMoveMemory               = modKernel32TUN.NewProc("RtlMoveMemory")
	modIphlpapiTUN                  = windows.NewLazySystemDLL("iphlpapi.dll")
	procInitializeUnicastIpAddress  = modIphlpapiTUN.NewProc("InitializeUnicastIpAddressEntry")
	procCreateUnicastIpAddress      = modIphlpapiTUN.NewProc("CreateUnicastIpAddressEntry")
	procSetIpInterfaceEntry         = modIphlpapiTUN.NewProc("SetIpInterfaceEntry")
	procInitializeIpForwardEntry    = modIphlpapiTUN.NewProc("InitializeIpForwardEntry")
	procCreateIpForwardEntry2       = modIphlpapiTUN.NewProc("CreateIpForwardEntry2")
	procDeleteIpForwardEntry2       = modIphlpapiTUN.NewProc("DeleteIpForwardEntry2")
	procConvertInterfaceLuidToIndex = modIphlpapiTUN.NewProc("ConvertInterfaceLuidToIndex")
	procConvertInterfaceLuidToAlias = modIphlpapiTUN.NewProc("ConvertInterfaceLuidToAlias")
)

type wintunBindings struct {
	dll                *windows.LazyDLL
	createAdapter      *windows.LazyProc
	openAdapter        *windows.LazyProc
	closeAdapter       *windows.LazyProc
	deleteDriver       *windows.LazyProc
	getAdapterLUID     *windows.LazyProc
	startSession       *windows.LazyProc
	endSession         *windows.LazyProc
	getReadWaitEvent   *windows.LazyProc
	receivePacket      *windows.LazyProc
	releaseReceivePkt  *windows.LazyProc
	allocateSendPacket *windows.LazyProc
	sendPacket         *windows.LazyProc
}

// TUNController manages the Windows Wintun L3 TUN adapter, routes, physical NIC
// binding, internal TCP relay listener, and TUNPacketProcessor lifecycle.
type TUNController struct {
	opts TUNOptions

	opMu        sync.Mutex
	txMu        sync.Mutex
	statusMu           sync.RWMutex
	statusText         string
	lastErrText        string
	wfpErrText         string
	enabled            atomic.Bool
	active             atomic.Bool
	wfpActive          atomic.Bool
	ipv6SinkholeActive atomic.Bool
	physIfIndex        atomic.Uint32

	wintun     *wintunBindings
	adapter    uintptr
	session    uintptr
	stopEvent  windows.Handle
	tunLuid    uint64
	tunIfIndex uint32
	tunAlias   string

	tcpRelayLn   net.Listener
	processor    *TUNPacketProcessor
	routes       []windows.MibIpForwardRow2
	bypassRoutes []windows.MibIpForwardRow2
	wfpSession   uintptr

	ctx       context.Context
	cancel    context.CancelFunc
	rxWG           *sync.WaitGroup
	relayWG        *sync.WaitGroup
	oauthGate      oauthNotifyGate
	openStreamHook func(ctx context.Context, role, host string, port int, initialData []byte) (net.Conn, string, error)
	dialDirectHook func(ctx context.Context, network, addr string) (net.Conn, error)
}

// NewTUNController constructs a TUNController in disabled/stopped state.
func NewTUNController(opts TUNOptions) *TUNController {
	return &TUNController{
		opts:       opts,
		statusText: "stopped",
	}
}

func (c *TUNController) setStatus(enabled, active bool, status, lastErr string) {
	c.enabled.Store(enabled)
	c.active.Store(active)
	c.statusMu.Lock()
	c.statusText = status
	c.lastErrText = lastErr
	c.statusMu.Unlock()
}

// Status returns the current TUN status snapshot.
func (c *TUNController) Status() TUNStatusSnapshot {
	c.statusMu.RLock()
	st := c.statusText
	lastErr := c.lastErrText
	wfpErr := c.wfpErrText
	alias := c.tunAlias
	proc := c.processor
	c.statusMu.RUnlock()

	snap := TUNStatusSnapshot{
		Enabled:            c.enabled.Load(),
		Active:             c.active.Load(),
		Status:             st,
		AdapterName:        TUNAdapterName,
		LastError:          lastErr,
		WFPActive:          c.wfpActive.Load(),
		WFPError:           wfpErr,
		IPv6SinkholeActive: c.ipv6SinkholeActive.Load(),
		PhysIfIndex:        c.physIfIndex.Load(),
	}
	if alias != "" {
		snap.AdapterName = alias
	}
	if proc != nil {
		snap.FakeIPEntries = proc.FakeIPCount()
		snap.UDPFlows = proc.UDPFlowCount()
		snap.TCPFlows = proc.TCPFlowCount()
	}
	return snap
}

// PhysicalDialControl returns a net.Dialer Control callback binding outbound sockets
// via IP_UNICAST_IF (31) to the primary physical NIC when TUN is active, or nil when inactive.
func (c *TUNController) PhysicalDialControl() func(network, address string, rawConn syscall.RawConn) error {
	if c == nil || !c.active.Load() {
		return nil
	}
	ifIdx := c.physIfIndex.Load()
	if ifIdx == 0 {
		return nil
	}
	return func(network, address string, rawConn syscall.RawConn) error {
		if !c.active.Load() {
			return nil
		}
		curIdx := c.physIfIndex.Load()
		if curIdx == 0 {
			return nil
		}
		host, _, err := net.SplitHostPort(address)
		if err != nil {
			host = address
		}
		host = strings.Trim(strings.TrimSpace(host), "[]")
		if strings.EqualFold(host, "localhost") {
			return nil
		}
		ip := net.ParseIP(host)
		if ip != nil && (ip.IsLoopback() || ip.IsUnspecified()) {
			return nil
		}
		var sockErr error
		ctrlErr := rawConn.Control(func(fd uintptr) {
			isV6 := strings.HasSuffix(network, "6") || (ip != nil && ip.To4() == nil)
			if isV6 {
				sockErr = windows.SetsockoptInt(windows.Handle(fd), windows.IPPROTO_IPV6, ipv6UnicastIf, int(curIdx))
				return
			}
			var be [4]byte
			binary.BigEndian.PutUint32(be[:], curIdx)
			sockErr = windows.SetsockoptInet4Addr(windows.Handle(fd), windows.IPPROTO_IP, ipUnicastIf, be)
		})
		if ctrlErr != nil {
			return ctrlErr
		}
		return sockErr
	}
}

func isWindowsElevated() bool {
	return windows.GetCurrentProcessToken().IsElevated()
}

// Start elevates-checks, extracts wintun.dll, opens Wintun, configures IP/DNS/routes,
// binds the internal TCP relay listener, and starts packet processing loops.
func (c *TUNController) Start() error {
	c.opMu.Lock()
	defer c.opMu.Unlock()

	if c.active.Load() {
		return nil
	}

	if !isWindowsElevated() {
		err := errors.New("administrator privileges required for Wintun TUN mode")
		c.setStatus(false, false, "admin_required", err.Error())
		return err
	}

	if runtime.GOARCH != "amd64" {
		err := fmt.Errorf("embedded wintun_amd64.dll only supports amd64 (current arch: %s)", runtime.GOARCH)
		c.setStatus(false, false, "error", err.Error())
		return err
	}

	c.setStatus(true, false, "starting", "")

	dllPath, err := extractEmbeddedWintunDLL()
	if err != nil {
		c.setStatus(false, false, "error", err.Error())
		return err
	}
	wt, err := loadWintunBindings(dllPath)
	if err != nil {
		c.setStatus(false, false, "error", err.Error())
		return err
	}
	c.wintun = wt

	// Detect physical NIC index and default gateway BEFORE adding TUN routes.
	physIdx, physLuid, physGW, err := detectPrimaryPhysicalNIC()
	if err != nil {
		c.setStatus(false, false, "error", err.Error())
		return err
	}
	c.physIfIndex.Store(physIdx)

	adapter, err := wt.createOrOpenAdapter(TUNAdapterName)
	if err != nil {
		c.physIfIndex.Store(0)
		c.setStatus(false, false, "error", err.Error())
		return err
	}
	c.adapter = adapter

	var luid uint64
	_, _, _ = wt.getAdapterLUID.Call(adapter, uintptr(unsafe.Pointer(&luid)))
	runtime.KeepAlive(&luid)
	if luid == 0 {
		c.cleanupFailedStartLocked()
		err := errors.New("failed to obtain Wintun adapter LUID")
		c.setStatus(false, false, "error", err.Error())
		return err
	}
	c.tunLuid = luid

	tunIdx, err := luidToInterfaceIndex(luid)
	if err != nil {
		c.cleanupFailedStartLocked()
		c.setStatus(false, false, "error", err.Error())
		return err
	}
	c.tunIfIndex = tunIdx
	c.statusMu.Lock()
	if alias, aErr := luidToInterfaceAlias(luid); aErr == nil && alias != "" {
		c.tunAlias = alias
	} else {
		c.tunAlias = TUNAdapterName
	}
	c.statusMu.Unlock()

	sess, _, lastErr := wt.startSession.Call(adapter, uintptr(wintunRingCapacity))
	if sess == 0 {
		c.cleanupFailedStartLocked()
		err := fmt.Errorf("WintunStartSession failed: %w", lastErr)
		c.setStatus(false, false, "error", err.Error())
		return err
	}
	c.session = sess

	stopEv, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		c.cleanupFailedStartLocked()
		err = fmt.Errorf("CreateEvent stop handle: %w", err)
		c.setStatus(false, false, "error", err.Error())
		return err
	}
	c.stopEvent = stopEv

	if err := configureWintunInterface(luid, tunIdx, c.tunAlias); err != nil {
		c.cleanupFailedStartLocked()
		c.setStatus(false, false, "error", err.Error())
		return err
	}

	relayLn, relayPort, err := listenTUNRelayWithRetry(net.JoinHostPort(TUNAdapterIPStr, "0"))
	if err != nil {
		c.cleanupFailedStartLocked()
		c.setStatus(false, false, "error", err.Error())
		return err
	}
	c.tcpRelayLn = relayLn

	runCtx, cancel := context.WithCancel(context.Background())
	c.ctx = runCtx
	c.cancel = cancel
	proc := NewTUNPacketProcessor(c.opts, net.ParseIP(TUNAdapterIPStr), relayPort, c.writeWintunPacket)
	proc.SetRelayHandlesTCPRadar(true)
	c.statusMu.Lock()
	c.processor = proc
	c.statusMu.Unlock()
	// Active must be true when PhysicalDialControl is called for direct sockets.
	c.active.Store(true)
	proc.SetDirectDialControl(c.PhysicalDialControl())

	// Install /32 bypass routes via physical NIC BEFORE adding 0.0.0.0/1 + 128.0.0.0/1 TUN routes.
	bypassIPs := c.collectBypassIPv4s()
	for _, bip := range bypassIPs {
		row, rErr := addIPv4Route(physLuid, physIdx, bip, 32, physGW, 1)
		if rErr == nil {
			c.bypassRoutes = append(c.bypassRoutes, row)
		}
	}

	// DNS-05: drop any pooled DoH connections opened before 0.0.0.0/1 takes effect.
	if c.opts.Resolver != nil {
		c.opts.Resolver.CloseIdleConnections()
	}

	// Add split default routes covering 0.0.0.0/0 via PixelTunnel Wintun adapter.
	splitPrefixes := []struct {
		ip  net.IP
		len uint8
	}{
		{net.IPv4(0, 0, 0, 0), 1},
		{net.IPv4(128, 0, 0, 0), 1},
	}
	for _, sp := range splitPrefixes {
		row, rErr := addIPv4Route(luid, tunIdx, sp.ip, sp.len, net.IPv4zero, 2)
		if rErr != nil {
			c.active.Store(false)
			c.cleanupFailedStartLocked()
			c.setStatus(false, false, "error", rErr.Error())
			return rErr
		}
		c.routes = append(c.routes, row)
	}

	// CLI-08: non-fatal IPv6 sinkhole (::/1 + 8000::/1 + fd00::1/128) so IPv6 never leaks outside TUN.
	if v6Rows, v6Err := configureWintunIPv6Sinkhole(luid, tunIdx); v6Err == nil && len(v6Rows) > 0 {
		c.routes = append(c.routes, v6Rows...)
		c.ipv6SinkholeActive.Store(true)
	} else {
		c.ipv6SinkholeActive.Store(false)
	}

	// CLI-08: non-fatal dynamic WFP SMHNR leak guard (auto-cleaned by kernel on exit/crash).
	wfpErrMsg := ""
	c.wfpActive.Store(false)
	if exePath, exeErr := os.Executable(); exeErr == nil && exePath != "" {
		if sessH, wfpErr := openWFPDNSLeakGuard(exePath); wfpErr == nil && sessH != 0 {
			c.wfpSession = sessH
			c.wfpActive.Store(true)
		} else if wfpErr != nil {
			wfpErrMsg = wfpErr.Error()
		}
	} else if exeErr != nil {
		wfpErrMsg = exeErr.Error()
	}
	c.statusMu.Lock()
	c.wfpErrText = wfpErrMsg
	c.statusMu.Unlock()

	// DNS-08: flush Windows DNS cache after TUN routes are installed.
	if flushDNSCacheFn != nil {
		_ = flushDNSCacheFn()
	}

	readWaitRaw, _, _ := wt.getReadWaitEvent.Call(sess)
	readWait := windows.Handle(readWaitRaw)

	rxWG := &sync.WaitGroup{}
	relayWG := &sync.WaitGroup{}
	c.rxWG = rxWG
	c.relayWG = relayWG
	rxWG.Add(1)
	go c.wintunRXLoop(sess, readWait, stopEv, proc, rxWG)
	relayWG.Add(1)
	go c.relayAcceptLoop(runCtx, relayLn, proc, relayWG)

	c.setStatus(true, true, "active", "")
	return nil
}

// Stop tears down routes, Wintun session/adapter, relay listener, and packet processor cleanly.
func (c *TUNController) Stop() error {
	c.opMu.Lock()
	defer c.opMu.Unlock()
	c.teardownLocked()
	c.setStatus(false, false, "stopped", "")
	return nil
}

func (c *TUNController) cleanupFailedStartLocked() {
	c.teardownLocked()
}

func (c *TUNController) teardownLocked() {
	// Close dynamic WFP SMHNR session first (kernel auto-cleans filters immediately).
	if c.wfpSession != 0 {
		closeWFPDNSLeakGuard(c.wfpSession)
		c.wfpSession = 0
	}
	c.wfpActive.Store(false)
	c.ipv6SinkholeActive.Store(false)
	c.statusMu.Lock()
	c.wfpErrText = ""
	c.statusMu.Unlock()

	// (a) Remove installed split-default and /32 bypass routes FIRST so normal
	// internet connectivity returns immediately even before goroutines drain.
	for i := len(c.routes) - 1; i >= 0; i-- {
		row := c.routes[i]
		_, _, _ = procDeleteIpForwardEntry2.Call(uintptr(unsafe.Pointer(&row)))
		runtime.KeepAlive(&row)
	}
	c.routes = nil
	for i := len(c.bypassRoutes) - 1; i >= 0; i-- {
		row := c.bypassRoutes[i]
		_, _, _ = procDeleteIpForwardEntry2.Call(uintptr(unsafe.Pointer(&row)))
		runtime.KeepAlive(&row)
	}
	c.bypassRoutes = nil

	// (b) Stop accepting new work, cancel active relay connections, and wake RX loop.
	c.active.Store(false)
	c.enabled.Store(false)
	c.physIfIndex.Store(0)

	if c.cancel != nil {
		c.cancel()
		c.cancel = nil
	}
	c.ctx = nil
	if c.tcpRelayLn != nil {
		_ = c.tcpRelayLn.Close()
		c.tcpRelayLn = nil
	}
	if c.stopEvent != 0 {
		_ = windows.SetEvent(c.stopEvent)
	}

	// (c) Wait unboundedly for wintunRXLoop to exit BEFORE freeing Wintun session/adapter/stopEvent,
	// and keep the bounded 2.5s timeout only for active TCP relay goroutines.
	if rxWG := c.rxWG; rxWG != nil {
		c.rxWG = nil
		rxWG.Wait()
	}
	if relayWG := c.relayWG; relayWG != nil {
		c.relayWG = nil
		done := make(chan struct{})
		go func() {
			relayWG.Wait()
			close(done)
		}()
		timer := time.NewTimer(2500 * time.Millisecond)
		select {
		case <-done:
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
		case <-timer.C:
		}
	}

	// (d) Tear down Wintun session, adapter, event handle, and packet processor.
	c.txMu.Lock()
	sess := c.session
	c.session = 0
	c.txMu.Unlock()
	if sess != 0 && c.wintun != nil {
		_, _, _ = c.wintun.endSession.Call(sess)
	}

	if c.adapter != 0 && c.wintun != nil {
		_, _, _ = c.wintun.closeAdapter.Call(c.adapter)
		c.adapter = 0
	}
	if c.stopEvent != 0 {
		_ = windows.CloseHandle(c.stopEvent)
		c.stopEvent = 0
	}
	c.statusMu.Lock()
	proc := c.processor
	c.processor = nil
	c.statusMu.Unlock()
	if proc != nil {
		proc.Close()
	}
	c.tunLuid = 0
	c.tunIfIndex = 0
	// DNS-08: flush Windows DNS cache after TUN teardown so FakeIPs do not linger.
	if flushDNSCacheFn != nil {
		_ = flushDNSCacheFn()
	}
}

// RefreshPhysicalInterface re-detects the real physical NIC (ignoring Wintun) and atomically
// replaces /32 server bypass routes after a network change or system resume.
func (c *TUNController) RefreshPhysicalInterface() error {
	c.opMu.Lock()
	defer c.opMu.Unlock()
	if !c.active.Load() {
		return nil
	}
	physIdx, physLuid, physGW, err := detectPrimaryPhysicalNIC()
	if err != nil {
		return err
	}
	c.physIfIndex.Store(physIdx)

	newRows := make([]windows.MibIpForwardRow2, 0, len(c.bypassRoutes)+4)
	for _, bip := range c.collectBypassIPv4s() {
		row, rErr := addIPv4Route(physLuid, physIdx, bip, 32, physGW, 1)
		if rErr == nil {
			newRows = append(newRows, row)
		}
	}
	// Delete old /32 bypass rows that are not identical to the newly installed ones.
	for _, oldRow := range c.bypassRoutes {
		keep := false
		for _, nr := range newRows {
			if oldRow.InterfaceLuid == nr.InterfaceLuid &&
				oldRow.DestinationPrefix == nr.DestinationPrefix &&
				oldRow.NextHop == nr.NextHop {
				keep = true
				break
			}
		}
		if !keep {
			r := oldRow
			_, _, _ = procDeleteIpForwardEntry2.Call(uintptr(unsafe.Pointer(&r)))
			runtime.KeepAlive(&r)
		}
	}
	c.bypassRoutes = newRows
	return nil
}

func (c *TUNController) collectBypassIPv4s() []net.IP {
	seen := make(map[string]struct{})
	var out []net.IP
	addIP := func(ip net.IP) {
		if ip == nil {
			return
		}
		v4 := ip.To4()
		if v4 == nil || v4.IsLoopback() || v4.IsUnspecified() || v4.IsMulticast() || IsPrivateOrReservedIP(v4) {
			return
		}
		if v4[0] == 198 && (v4[1] == 18 || v4[1] == 19) {
			return
		}
		s := v4.String()
		if _, exists := seen[s]; exists {
			return
		}
		seen[s] = struct{}{}
		out = append(out, append(net.IP(nil), v4...))
	}

	if c.opts.BypassNodeIPsFn != nil {
		for _, ip := range c.opts.BypassNodeIPsFn() {
			addIP(ip)
		}
	}
	// DNS-05: public DoH resolver IPs are no longer added as system-wide /32 bypass routes;
	// DoH clients bind directly to the physical NIC via DialControlProvider.
	return out
}

func (c *TUNController) writeWintunPacket(pkt []byte) error {
	if len(pkt) == 0 || !c.active.Load() {
		return nil
	}
	c.txMu.Lock()
	defer c.txMu.Unlock()

	if c.session == 0 || c.wintun == nil || !c.active.Load() {
		return errors.New("wintun session closed")
	}
	ptr, _, err := c.wintun.allocateSendPacket.Call(c.session, uintptr(len(pkt)))
	if ptr == 0 {
		return fmt.Errorf("WintunAllocateSendPacket: %w", err)
	}
	_, _, _ = procRtlMoveMemory.Call(ptr, uintptr(unsafe.Pointer(&pkt[0])), uintptr(len(pkt)))
	runtime.KeepAlive(pkt)
	_, _, _ = c.wintun.sendPacket.Call(c.session, ptr)
	return nil
}

func (c *TUNController) wintunRXLoop(sess uintptr, readWait, stopEv windows.Handle, pktProc *TUNPacketProcessor, wg *sync.WaitGroup) {
	defer wg.Done()
	handles := []windows.Handle{readWait, stopEv}
	rxBuf := make([]byte, 65536)

	for c.active.Load() {
		var pktSize uint32
		ptr, _, err := c.wintun.receivePacket.Call(sess, uintptr(unsafe.Pointer(&pktSize)))
		runtime.KeepAlive(&pktSize)
		if ptr == 0 {
			if errors.Is(err, windows.ERROR_NO_MORE_ITEMS) {
				ev, wErr := windows.WaitForMultipleObjects(handles, false, windows.INFINITE)
				if wErr != nil || ev != windows.WAIT_OBJECT_0 {
					return
				}
				continue
			}
			return
		}

		n := 0
		if pktSize > 0 && pktSize <= 65536 {
			n = int(pktSize)
			_, _, _ = procRtlMoveMemory.Call(uintptr(unsafe.Pointer(&rxBuf[0])), ptr, uintptr(pktSize))
			runtime.KeepAlive(rxBuf)
		}
		_, _, _ = c.wintun.releaseReceivePkt.Call(sess, ptr)

		if n > 0 && pktProc != nil {
			pktProc.ProcessPacket(rxBuf[:n])
		}
	}
}

func (c *TUNController) relayAcceptLoop(ctx context.Context, ln net.Listener, pktProc *TUNPacketProcessor, wg *sync.WaitGroup) {
	defer wg.Done()
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		wg.Add(1)
		go func(cl net.Conn) {
			defer wg.Done()
			c.handleRelayTCPConn(ctx, pktProc, cl)
		}(conn)
	}
}

func (c *TUNController) handleRelayTCPConn(ctx context.Context, pktProc *TUNPacketProcessor, clientConn net.Conn) {
	rawClient := clientConn
	defer rawClient.Close()

	if ctx == nil {
		ctx = context.Background()
	}
	if ctx.Err() != nil {
		return
	}
	stopCloseClient := context.AfterFunc(ctx, func() {
		_ = rawClient.Close()
	})
	defer stopCloseClient()

	tcpAddr, ok := clientConn.RemoteAddr().(*net.TCPAddr)
	if !ok || tcpAddr == nil || tcpAddr.Port <= 0 || pktProc == nil {
		return
	}

	host, port, isFakeIP, found := pktProc.NAT.LookupOriginalTargetForAddr(tcpAddr.IP, tcpAddr.Port)
	if !found || host == "" || port <= 0 || port > 65535 {
		return
	}
	if port == 53 {
		handleRelayDNSTCP(ctx, clientConn, pktProc)
		return
	}
	prePID, preProc, preIsAI, preRoot := pktProc.NAT.LookupProcessForAddr(tcpAddr.IP, tcpAddr.Port)
	pid, proc := prePID, preProc
	if pid == 0 {
		pid, proc = LookupProcessForConnection(clientConn.RemoteAddr(), 0, 0)
		if pid > 0 && !preIsAI {
			if IsAIProcessName(proc) {
				preIsAI = true
				preRoot = proc
			} else {
				preIsAI, preRoot = ResolveAIProcessAncestor(pid, proc, SnapshotProcessTree())
			}
		}
	}
	if proc == "" && preRoot != "" {
		proc = preRoot
	}

	decision := RuleAction{Action: "PROXY", Rule: "default", Role: "ai"}
	if c.opts.ClassifyFn != nil {
		decision = c.opts.ClassifyFn(host)
	}
	isDirectIP := false
	if !isFakeIP && c.opts.IsDirectIPFn != nil {
		if ip := net.ParseIP(host); ip != nil && c.opts.IsDirectIPFn(ip) {
			isDirectIP = true
			decision.Action = "DIRECT"
		}
	}
	radarDomain := host
	peekedSNI := ""
	if !isFakeIP && !isDirectIP && !strings.EqualFold(decision.Action, "PROXY") &&
		!isProtectedDirectRule(decision.Rule) &&
		(port == 443 || port == 8443 || port == 2053 || port == 2083 || port == 2087 || port == 2096) &&
		c.opts.ClassifyFn != nil {
		sni, wrappedConn := PeekConnTLSClientHelloSNI(clientConn, 250*time.Millisecond)
		clientConn = wrappedConn
		peekedSNI = sni
		if sni != "" && !IsECHCoverDomain(sni) {
			radarDomain = sni
			sniDecision := c.opts.ClassifyFn(sni)
			decision = sniDecision
			if strings.EqualFold(sniDecision.Action, "PROXY") {
				host = sni
			}
		}
	}
	if preIsAI && !isDirectIP && !strings.EqualFold(decision.Action, "BLOCK") && !isProtectedDirectRule(decision.Rule) {
		if !strings.EqualFold(decision.Action, "PROXY") {
			decision.Action = "PROXY"
			decision.Role = "ai"
			decision.Rule = "process_ai_tree"
			if !isFakeIP && peekedSNI != "" && !IsECHCoverDomain(peekedSNI) {
				host = peekedSNI
			}
		} else if !IsMediaOnlyDomain(host) {
			decision.Role = "ai"
		}
	}

	dialCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()

	if c.opts.OnOAuthHostSeen != nil && IsOAuthTriggerHost(host) && c.oauthGate.allow(host) {
		fn := c.opts.OnOAuthHostSeen
		hCopy, pCopy := host, proc
		go fn(hCopy, pCopy)
	}
	t0 := time.Now()
	var upstream net.Conn
	var nodeUsed string
	var err error
	if strings.EqualFold(decision.Action, "PROXY") && (c.opts.Mux != nil || c.openStreamHook != nil) {
		var initialData []byte
		if c.opts.Mux != nil && c.opts.Mux.SupportsPWP5ZeroRTT() &&
			((IsPWP5AIDomain(host) && (port == 443 || port == 8443)) ||
				(IsPWP5TelegramTarget(host) && (port == 443 || port == 80 || port == 5222))) {
			initialData, clientConn = peek0RTTPayload(clientConn, 4096, 8*time.Millisecond)
		}
		if c.openStreamHook != nil {
			upstream, nodeUsed, err = c.openStreamHook(dialCtx, decision.Role, host, port, initialData)
		} else {
			upstream, nodeUsed, err = c.opts.Mux.OpenStreamWithPayload(dialCtx, decision.Role, host, port, initialData)
		}
	} else {
		nodeUsed = "DIRECT"
		dialHost := host
		if isFakeIP {
			if c.opts.Resolver == nil {
				if c.opts.Radar != nil {
					c.opts.Radar.Record(RouteRadarEntry{
						PID:     pid,
						Process: proc,
						Domain:  host,
						Port:    port,
						Proto:   "TUN-TCP",
						Action:  strings.ToUpper(decision.Action),
						Rule:    decision.Rule,
						Node:    nodeUsed,
						Role:    decision.Role,
						PingMs:  time.Since(t0).Milliseconds(),
						Error:   "doh resolver unavailable",
					})
				}
				return
			}
			ips, rErr := c.opts.Resolver.LookupHost(dialCtx, host)
			if rErr != nil {
				if c.opts.Radar != nil {
					c.opts.Radar.Record(RouteRadarEntry{
						PID:     pid,
						Process: proc,
						Domain:  host,
						Port:    port,
						Proto:   "TUN-TCP",
						Action:  strings.ToUpper(decision.Action),
						Rule:    decision.Rule,
						Node:    nodeUsed,
						Role:    decision.Role,
						PingMs:  time.Since(t0).Milliseconds(),
						Error:   rErr.Error(),
					})
				}
				return
			}
			var chosen net.IP
			for _, ip := range ips {
				if v4 := ip.To4(); v4 != nil {
					chosen = v4
					break
				}
			}
			if chosen == nil {
				if c.opts.Radar != nil {
					c.opts.Radar.Record(RouteRadarEntry{
						PID:     pid,
						Process: proc,
						Domain:  host,
						Port:    port,
						Proto:   "TUN-TCP",
						Action:  strings.ToUpper(decision.Action),
						Rule:    decision.Rule,
						Node:    nodeUsed,
						Role:    decision.Role,
						PingMs:  time.Since(t0).Milliseconds(),
						Error:   "no IPv4 address resolved for FakeIP DIRECT target",
					})
				}
				return
			}
			dialHost = chosen.String()
		}
		if c.dialDirectHook != nil {
			upstream, err = c.dialDirectHook(dialCtx, "tcp4", net.JoinHostPort(dialHost, strconv.Itoa(port)))
		} else {
			d := &net.Dialer{
				Timeout:   6 * time.Second,
				KeepAlive: 30 * time.Second,
				Control:   c.PhysicalDialControl(),
			}
			upstream, err = d.DialContext(dialCtx, "tcp4", net.JoinHostPort(dialHost, strconv.Itoa(port)))
		}
	}
	latMs := time.Since(t0).Milliseconds()
	if latMs <= 0 && strings.EqualFold(decision.Action, "PROXY") && c.opts.Mux != nil {
		if snap := c.opts.Mux.Snapshot(); snap.PingMs > 0 {
			latMs = snap.PingMs
		}
	}
	action := strings.ToUpper(strings.TrimSpace(decision.Action))
	if action == "" {
		action = "DIRECT"
	}
	var radarSeq uint64
	if c.opts.Radar != nil {
		errStr := ""
		if err != nil {
			errStr = err.Error()
		}
		radarSeq = c.opts.Radar.Record(RouteRadarEntry{
			PID:              pid,
			Process:          proc,
			Domain:           radarDomain,
			Port:             port,
			Proto:            "TUN-TCP",
			Action:           action,
			Rule:             decision.Rule,
			Node:             nodeUsed,
			Role:             decision.Role,
			PingMs:           latMs,
			Error:            errStr,
			SuspectedBlocked: isSuspectedBlockError(action, radarDomain, errStr),
		})
	}
	if err != nil || upstream == nil {
		return
	}
	defer upstream.Close()
	upConn := upstream
	stopCloseUpstream := context.AfterFunc(ctx, func() {
		_ = upConn.Close()
	})
	defer stopCloseUpstream()

	relayTUNBidirectionalWithBlockCheck(clientConn, upstream, c.opts.Radar, radarSeq, action, radarDomain)
}

// ResolveElevatedAdminSubdir creates and ACL-hardens %ProgramData%\PixelTunnel_v4\<subdir>.
// Refuses fallback to %LOCALAPPDATA% (fail closed).
func ResolveElevatedAdminSubdir(subdir string) (string, error) {
	progData := strings.TrimSpace(os.Getenv("ProgramData"))
	if progData == "" {
		progData = strings.TrimSpace(os.Getenv("ALLUSERSPROFILE"))
	}
	if progData == "" {
		progData = `C:\ProgramData`
	}
	rootDir := filepath.Join(progData, "PixelTunnel_v4")
	subDir := filepath.Join(rootDir, subdir)
	if err := os.MkdirAll(subDir, 0755); err != nil {
		return "", fmt.Errorf("create elevated dir %s: %w", subDir, err)
	}
	if err := hardenAdminDirACL(rootDir); err != nil {
		return "", fmt.Errorf("harden elevated root dir %s: %w", rootDir, err)
	}
	if err := hardenAdminDirACL(subDir); err != nil {
		return "", fmt.Errorf("harden elevated dir %s: %w", subDir, err)
	}
	probe := filepath.Join(subDir, ".write_probe")
	if wErr := os.WriteFile(probe, []byte("1"), 0600); wErr != nil {
		return "", fmt.Errorf("probe elevated dir %s: %w", subDir, wErr)
	}
	_ = os.Remove(probe)
	return subDir, nil
}

func resolveWintunBinDir() (string, error) {
	if isWindowsElevated() {
		// CLI-05: fail closed when elevated; never fall back to user-writable %LOCALAPPDATA%.
		return ResolveElevatedAdminSubdir("bin")
	}

	baseDir := strings.TrimSpace(os.Getenv("LOCALAPPDATA"))
	if baseDir == "" {
		if uc, uErr := os.UserCacheDir(); uErr == nil && uc != "" {
			baseDir = uc
		} else {
			home, _ := os.UserHomeDir()
			baseDir = filepath.Join(home, "AppData", "Local")
		}
	}
	binDir := filepath.Join(baseDir, "PixelTunnel_v4", "bin")
	if err := os.MkdirAll(binDir, 0700); err != nil {
		return "", fmt.Errorf("create wintun bin dir: %w", err)
	}
	return binDir, nil
}

func hardenAdminDirACL(dirPath string) error {
	pUTF16, err := windows.UTF16PtrFromString(dirPath)
	if err != nil {
		return err
	}
	h, err := windows.CreateFile(
		pUTF16,
		windows.READ_CONTROL|windows.WRITE_DAC|windows.WRITE_OWNER,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT,
		0,
	)
	if err != nil {
		return fmt.Errorf("open dir handle %s: %w", dirPath, err)
	}
	defer windows.CloseHandle(h)

	var fi windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &fi); err != nil {
		return fmt.Errorf("GetFileInformationByHandle %s: %w", dirPath, err)
	}
	if fi.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return fmt.Errorf("refusing to harden reparse point dir %s", dirPath)
	}
	if fi.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY == 0 {
		return fmt.Errorf("path is not a directory: %s", dirPath)
	}

	// Owner: Administrators (BA). Protected DACL: SYSTEM Full, BA Full, Authenticated Users RX.
	sd, err := windows.SecurityDescriptorFromString("O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;GRGX;;;AU)")
	if err != nil || sd == nil {
		return fmt.Errorf("parse admin SDDL: %w", err)
	}
	owner, _, err := sd.Owner()
	if err != nil || owner == nil {
		return fmt.Errorf("extract admin owner SID: %w", err)
	}
	dacl, _, err := sd.DACL()
	if err != nil || dacl == nil {
		return fmt.Errorf("extract admin DACL: %w", err)
	}
	if err := windows.SetSecurityInfo(
		h,
		windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		owner,
		nil,
		dacl,
		nil,
	); err != nil {
		return fmt.Errorf("SetSecurityInfo %s: %w", dirPath, err)
	}
	return nil
}

func extractEmbeddedWintunDLL() (string, error) {
	if len(embeddedWintunDLLGz) == 0 {
		return "", errors.New("embedded wintun_amd64.dll.gz is empty")
	}
	gz, err := gzip.NewReader(bytes.NewReader(embeddedWintunDLLGz))
	if err != nil {
		return "", fmt.Errorf("decompress wintun.dll: %w", err)
	}
	dllBytes, err := io.ReadAll(io.LimitReader(gz, 8*1024*1024))
	_ = gz.Close()
	if err != nil || len(dllBytes) < 4096 {
		return "", fmt.Errorf("invalid decompressed wintun.dll (len=%d): %w", len(dllBytes), err)
	}

	binDir, err := resolveWintunBinDir()
	if err != nil {
		return "", err
	}
	dstPath := filepath.Join(binDir, "wintun.dll")

	wantSum := sha256.Sum256(dllBytes)
	if existing, rErr := os.ReadFile(dstPath); rErr == nil && sha256.Sum256(existing) == wantSum {
		return dstPath, nil
	}

	tmpPath := dstPath + ".tmp"
	if err := os.WriteFile(tmpPath, dllBytes, 0700); err != nil {
		return "", fmt.Errorf("write temp wintun.dll: %w", err)
	}
	if err := os.Rename(tmpPath, dstPath); err != nil {
		_ = os.Remove(tmpPath)
		if existing, rErr := os.ReadFile(dstPath); rErr == nil && sha256.Sum256(existing) == wantSum {
			return dstPath, nil
		}
		if wErr := os.WriteFile(dstPath, dllBytes, 0700); wErr != nil {
			return "", fmt.Errorf("install wintun.dll: %w", wErr)
		}
	}
	return dstPath, nil
}

func loadWintunBindings(dllPath string) (*wintunBindings, error) {
	dll := windows.NewLazyDLL(dllPath)
	if err := dll.Load(); err != nil {
		return nil, fmt.Errorf("load %s: %w", dllPath, err)
	}
	b := &wintunBindings{
		dll:                dll,
		createAdapter:      dll.NewProc("WintunCreateAdapter"),
		openAdapter:        dll.NewProc("WintunOpenAdapter"),
		closeAdapter:       dll.NewProc("WintunCloseAdapter"),
		deleteDriver:       dll.NewProc("WintunDeleteDriver"),
		getAdapterLUID:     dll.NewProc("WintunGetAdapterLUID"),
		startSession:       dll.NewProc("WintunStartSession"),
		endSession:         dll.NewProc("WintunEndSession"),
		getReadWaitEvent:   dll.NewProc("WintunGetReadWaitEvent"),
		receivePacket:      dll.NewProc("WintunReceivePacket"),
		releaseReceivePkt:  dll.NewProc("WintunReleaseReceivePacket"),
		allocateSendPacket: dll.NewProc("WintunAllocateSendPacket"),
		sendPacket:         dll.NewProc("WintunSendPacket"),
	}
	for _, p := range []*windows.LazyProc{
		b.createAdapter, b.openAdapter, b.closeAdapter, b.getAdapterLUID,
		b.startSession, b.endSession, b.getReadWaitEvent,
		b.receivePacket, b.releaseReceivePkt, b.allocateSendPacket, b.sendPacket,
	} {
		if err := p.Find(); err != nil {
			return nil, fmt.Errorf("wintun export %s missing: %w", p.Name, err)
		}
	}
	if err := b.deleteDriver.Find(); err != nil {
		b.deleteDriver = nil
	}
	return b, nil
}

func runHiddenSC(args ...string) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, System32Exe("sc.exe"), args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{
		HideWindow:    true,
		CreationFlags: createNoWindowFlag,
	}
	_, _ = cmd.CombinedOutput()
}

func (b *wintunBindings) tryCreateAdapter(nameUTF16, typeUTF16 *uint16, guid *windows.GUID) (uintptr, error) {
	var guidPtr uintptr
	if guid != nil {
		guidPtr = uintptr(unsafe.Pointer(guid))
	}
	h, _, callErr := b.createAdapter.Call(
		uintptr(unsafe.Pointer(nameUTF16)),
		uintptr(unsafe.Pointer(typeUTF16)),
		guidPtr,
	)
	runtime.KeepAlive(nameUTF16)
	runtime.KeepAlive(typeUTF16)
	if guid != nil {
		runtime.KeepAlive(guid)
	}
	if h != 0 {
		return h, nil
	}
	if callErr == windows.ERROR_ALREADY_EXISTS {
		h2, _, _ := b.openAdapter.Call(uintptr(unsafe.Pointer(nameUTF16)))
		runtime.KeepAlive(nameUTF16)
		if h2 != 0 {
			return h2, nil
		}
	}
	return 0, callErr
}

func (b *wintunBindings) createOrOpenAdapter(name string) (uintptr, error) {
	nameUTF16, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return 0, err
	}
	typeUTF16, err := windows.UTF16PtrFromString("Wintun")
	if err != nil {
		return 0, err
	}

	// Attempt 1: standard fixed adapter GUID with canonical "Wintun" tunnel type.
	guid := pixelTunnelAdapterGUID
	h, callErr := b.tryCreateAdapter(nameUTF16, typeUTF16, &guid)
	if h != 0 {
		return h, nil
	}

	// Attempt 2: clean Wintun driver state and retry with fixed GUID.
	if b.deleteDriver != nil {
		_, _, _ = b.deleteDriver.Call()
		time.Sleep(350 * time.Millisecond)
		guid = pixelTunnelAdapterGUID
		if h, callErr = b.tryCreateAdapter(nameUTF16, typeUTF16, &guid); h != 0 {
			return h, nil
		}
	}

	// Attempt 3: bypass wedged PnP SWD\Wintun\{GUID} instance using dynamic GUID.
	if h, callErr = b.tryCreateAdapter(nameUTF16, typeUTF16, nil); h != 0 {
		return h, nil
	}

	// Attempt 4: stop/delete wedged wintun kernel service + reset driver + dynamic GUID.
	runHiddenSC("stop", "wintun")
	runHiddenSC("delete", "wintun")
	if b.deleteDriver != nil {
		_, _, _ = b.deleteDriver.Call()
	}
	time.Sleep(500 * time.Millisecond)
	if h, callErr = b.tryCreateAdapter(nameUTF16, typeUTF16, nil); h != 0 {
		return h, nil
	}

	h2, _, openErr := b.openAdapter.Call(uintptr(unsafe.Pointer(nameUTF16)))
	runtime.KeepAlive(nameUTF16)
	if h2 != 0 {
		return h2, nil
	}
	if errors.Is(callErr, windows.ERROR_FILE_NOT_FOUND) || errors.Is(callErr, windows.ERROR_GEN_FAILURE) {
		return 0, fmt.Errorf("WintunCreateAdapter(%s): %w — драйвер Wintun заблокирован Windows (0x1F/0x2), перезагрузите ПК после обновлений драйверов", name, callErr)
	}
	return 0, fmt.Errorf("WintunCreateAdapter(%s): %w (open fallback: %v)", name, callErr, openErr)
}

func isVirtualTunnelAlias(alias string) bool {
	al := strings.ToLower(strings.TrimSpace(alias))
	if al == "" {
		return false
	}
	for _, marker := range []string{
		"pixeltunnel", "pixeltun", "wintun", "sing-tun", "singbox", "sing-box",
		"wireguard", "nekoray", "nekobox", "hiddify", "amnezia", "outline",
		"clash", "mihomo", "tailscale", "zerotier", "nordlynx", "tap-windows",
		"radmin", "vgate", "tun2socks", "xray", "v2ray", "proton", "mullvad",
		"windscribe", "kaspersky", "adguard", "openvpn", "softether", "teredo",
	} {
		if strings.Contains(al, marker) {
			return true
		}
	}
	return false
}

type nicAdapterMeta struct {
	ifIndex      uint32
	luid         uint64
	ifType       uint32
	operStatus   uint32
	friendlyName string
	description  string
}

func loadIPv4AdapterInfoMap() (map[uint64]nicAdapterMeta, map[uint32]nicAdapterMeta) {
	byLuid := make(map[uint64]nicAdapterMeta)
	byIdx := make(map[uint32]nicAdapterMeta)
	size := uint32(16384)
	for attempt := 0; attempt < 3; attempt++ {
		if size < 4096 {
			size = 4096
		}
		buf := make([]byte, size)
		aa := (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0]))
		err := windows.GetAdaptersAddresses(windows.AF_INET, 0, 0, aa, &size)
		if err == nil {
			for cur := aa; cur != nil; cur = cur.Next {
				meta := nicAdapterMeta{
					ifIndex:    cur.IfIndex,
					luid:       cur.Luid,
					ifType:     cur.IfType,
					operStatus: cur.OperStatus,
				}
				if cur.FriendlyName != nil {
					meta.friendlyName = windows.UTF16PtrToString(cur.FriendlyName)
				}
				if cur.Description != nil {
					meta.description = windows.UTF16PtrToString(cur.Description)
				}
				if cur.Luid != 0 {
					byLuid[cur.Luid] = meta
				}
				if cur.IfIndex != 0 {
					byIdx[cur.IfIndex] = meta
				}
			}
			runtime.KeepAlive(buf)
			return byLuid, byIdx
		}
		runtime.KeepAlive(buf)
		if !errors.Is(err, windows.ERROR_BUFFER_OVERFLOW) {
			break
		}
	}
	return byLuid, byIdx
}

func detectPrimaryPhysicalNIC() (uint32, uint64, net.IP, error) {
	var bestIdx uint32
	sa := &windows.SockaddrInet4{Addr: [4]byte{8, 8, 8, 8}}
	_ = windows.GetBestInterfaceEx(sa, &bestIdx)

	var table *windows.MibIpForwardTable2
	if err := windows.GetIpForwardTable2(windows.AF_INET, &table); err != nil {
		return 0, 0, nil, fmt.Errorf("GetIpForwardTable2: %w", err)
	}
	defer windows.FreeMibTable(unsafe.Pointer(table))

	adaptersByLuid, adaptersByIdx := loadIPv4AdapterInfoMap()

	var bestRow *windows.MibIpForwardRow2
	for _, row := range table.Rows() {
		if row.DestinationPrefix.PrefixLength != 0 || row.Loopback != 0 || row.InterfaceIndex <= 1 {
			continue
		}
		prefix4 := (*windows.RawSockaddrInet4)(unsafe.Pointer(&row.DestinationPrefix.Prefix))
		if prefix4.Family != windows.AF_INET || prefix4.Addr != ([4]byte{}) {
			continue
		}
		nh := (*windows.RawSockaddrInet4)(unsafe.Pointer(&row.NextHop))
		isZeroNextHop := nh.Addr == ([4]byte{})

		meta, hasMeta := adaptersByLuid[row.InterfaceLuid]
		if !hasMeta {
			meta, hasMeta = adaptersByIdx[row.InterfaceIndex]
		}
		if hasMeta {
			if meta.operStatus != windows.IfOperStatusUp {
				continue
			}
			if meta.ifType == 131 || meta.ifType == 53 || meta.ifType == 24 {
				continue
			}
			if isVirtualTunnelAlias(meta.friendlyName) || isVirtualTunnelAlias(meta.description) {
				continue
			}
			isPPPOrWWAN := meta.ifType == 23 || meta.ifType == 243 || meta.ifType == 244
			if isZeroNextHop && !isPPPOrWWAN {
				continue
			}
		} else {
			if alias, err := luidToInterfaceAlias(row.InterfaceLuid); err == nil {
				if isVirtualTunnelAlias(alias) {
					continue
				}
			}
			if isZeroNextHop {
				continue
			}
		}
		if bestRow == nil {
			r := row
			bestRow = &r
			continue
		}
		if bestIdx != 0 && row.InterfaceIndex == bestIdx && bestRow.InterfaceIndex != bestIdx {
			r := row
			bestRow = &r
			continue
		}
		if bestIdx != 0 && bestRow.InterfaceIndex == bestIdx && row.InterfaceIndex != bestIdx {
			continue
		}
		if row.Metric < bestRow.Metric {
			r := row
			bestRow = &r
		}
	}

	if bestRow == nil {
		return 0, 0, nil, errors.New("no active physical IPv4 default gateway found")
	}
	nh := (*windows.RawSockaddrInet4)(unsafe.Pointer(&bestRow.NextHop))
	gw := net.IPv4(nh.Addr[0], nh.Addr[1], nh.Addr[2], nh.Addr[3])
	return bestRow.InterfaceIndex, bestRow.InterfaceLuid, gw, nil
}

func luidToInterfaceIndex(luid uint64) (uint32, error) {
	var idx uint32
	r1, _, _ := procConvertInterfaceLuidToIndex.Call(uintptr(unsafe.Pointer(&luid)), uintptr(unsafe.Pointer(&idx)))
	runtime.KeepAlive(&luid)
	runtime.KeepAlive(&idx)
	if r1 != 0 {
		return 0, fmt.Errorf("ConvertInterfaceLuidToIndex: %w", syscall.Errno(r1))
	}
	return idx, nil
}

func luidToInterfaceAlias(luid uint64) (string, error) {
	var buf [260]uint16
	r1, _, _ := procConvertInterfaceLuidToAlias.Call(
		uintptr(unsafe.Pointer(&luid)),
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(len(buf)),
	)
	runtime.KeepAlive(&luid)
	runtime.KeepAlive(&buf)
	if r1 != 0 {
		return "", fmt.Errorf("ConvertInterfaceLuidToAlias: %w", syscall.Errno(r1))
	}
	return windows.UTF16ToString(buf[:]), nil
}

func configureWintunInterface(luid uint64, ifIdx uint32, alias string) error {
	var ifRow windows.MibIpInterfaceRow
	ifRow.Family = windows.AF_INET
	ifRow.InterfaceLuid = luid
	if err := windows.GetIpInterfaceEntry(&ifRow); err == nil {
		ifRow.SitePrefixLength = 0 // Must be 0 for IPv4 SetIpInterfaceEntry.
		ifRow.DadTransmits = 0
		ifRow.UseAutomaticMetric = 0
		ifRow.Metric = 2
		ifRow.NlMtu = 1500
		_, _, _ = procSetIpInterfaceEntry.Call(uintptr(unsafe.Pointer(&ifRow)))
		runtime.KeepAlive(&ifRow)
	}

	var addrRow windows.MibUnicastIpAddressRow
	_, _, _ = procInitializeUnicastIpAddress.Call(uintptr(unsafe.Pointer(&addrRow)))
	runtime.KeepAlive(&addrRow)
	addrRow.InterfaceLuid = luid
	addrRow.InterfaceIndex = ifIdx
	addrRow.OnLinkPrefixLength = TUNPrefixLen
	addrRow.DadState = 4 // IpDadStatePreferred
	addr4 := (*windows.RawSockaddrInet4)(unsafe.Pointer(&addrRow.Address))
	addr4.Family = windows.AF_INET
	addr4.Addr = [4]byte{198, 18, 0, 1}

	r1, _, _ := procCreateUnicastIpAddress.Call(uintptr(unsafe.Pointer(&addrRow)))
	runtime.KeepAlive(&addrRow)
	if r1 != 0 && syscall.Errno(r1) != windows.ERROR_OBJECT_ALREADY_EXISTS {
		return fmt.Errorf("CreateUnicastIpAddressEntry: %w", syscall.Errno(r1))
	}

	netshPath := filepath.Join(os.Getenv("SystemRoot"), "System32", "netsh.exe")
	if _, err := os.Stat(netshPath); err != nil {
		netshPath = "netsh.exe"
	}
	cmd := exec.Command(netshPath, "interface", "ipv4", "set", "dnsservers", "name="+alias, "source=static", "address="+TUNDNSIPStr, "register=none", "validate=no")
	cmd.SysProcAttr = &syscall.SysProcAttr{
		HideWindow:    true,
		CreationFlags: createNoWindowFlag,
	}
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("set TUN DNS via netsh (%s): %w (%s)", alias, err, strings.TrimSpace(string(out)))
	}
	return nil
}

func listenTUNRelayWithRetry(addr string) (net.Listener, int, error) {
	deadline := time.Now().Add(2500 * time.Millisecond)
	var lastErr error
	for {
		ln, err := net.Listen("tcp4", addr)
		if err == nil {
			ta, _ := ln.Addr().(*net.TCPAddr)
			if ta == nil || ta.Port <= 0 {
				_ = ln.Close()
				return nil, 0, errors.New("TUN relay listener returned invalid port")
			}
			return ln, ta.Port, nil
		}
		lastErr = err
		if time.Now().After(deadline) {
			return nil, 0, fmt.Errorf("bind TUN relay %s: %w", addr, lastErr)
		}
		time.Sleep(30 * time.Millisecond)
	}
}

func addIPv4Route(luid uint64, ifIdx uint32, dst net.IP, prefixLen uint8, nextHop net.IP, metric uint32) (windows.MibIpForwardRow2, error) {
	var row windows.MibIpForwardRow2
	_, _, _ = procInitializeIpForwardEntry.Call(uintptr(unsafe.Pointer(&row)))
	runtime.KeepAlive(&row)
	row.InterfaceLuid = luid
	row.InterfaceIndex = ifIdx
	row.DestinationPrefix.PrefixLength = prefixLen

	dst4 := dst.To4()
	if dst4 == nil {
		dst4 = net.IPv4zero.To4()
	}
	dstSa := (*windows.RawSockaddrInet4)(unsafe.Pointer(&row.DestinationPrefix.Prefix))
	dstSa.Family = windows.AF_INET
	copy(dstSa.Addr[:], dst4)

	nh4 := nextHop.To4()
	if nh4 == nil {
		nh4 = net.IPv4zero.To4()
	}
	nhSa := (*windows.RawSockaddrInet4)(unsafe.Pointer(&row.NextHop))
	nhSa.Family = windows.AF_INET
	copy(nhSa.Addr[:], nh4)

	row.Metric = metric
	r1, _, _ := procCreateIpForwardEntry2.Call(uintptr(unsafe.Pointer(&row)))
	runtime.KeepAlive(&row)
	if r1 != 0 && syscall.Errno(r1) != windows.ERROR_OBJECT_ALREADY_EXISTS {
		return row, fmt.Errorf("CreateIpForwardEntry2(%s/%d): %w", dst4.String(), prefixLen, syscall.Errno(r1))
	}
	return row, nil
}

func configureWintunIPv6Sinkhole(luid uint64, ifIdx uint32) ([]windows.MibIpForwardRow2, error) {
	var ifRow6 windows.MibIpInterfaceRow
	ifRow6.Family = windows.AF_INET6
	ifRow6.InterfaceLuid = luid
	if err := windows.GetIpInterfaceEntry(&ifRow6); err != nil {
		return nil, err
	}
	ifRow6.DadTransmits = 0
	ifRow6.UseAutomaticMetric = 0
	ifRow6.Metric = 2
	_, _, _ = procSetIpInterfaceEntry.Call(uintptr(unsafe.Pointer(&ifRow6)))
	runtime.KeepAlive(&ifRow6)

	var addrRow windows.MibUnicastIpAddressRow
	_, _, _ = procInitializeUnicastIpAddress.Call(uintptr(unsafe.Pointer(&addrRow)))
	runtime.KeepAlive(&addrRow)
	addrRow.InterfaceLuid = luid
	addrRow.InterfaceIndex = ifIdx
	addrRow.OnLinkPrefixLength = 128
	addrRow.DadState = 4 // IpDadStatePreferred
	addr6 := (*windows.RawSockaddrInet6)(unsafe.Pointer(&addrRow.Address))
	addr6.Family = windows.AF_INET6
	addr6.Addr = [16]byte{0xfd, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}
	r1, _, _ := procCreateUnicastIpAddress.Call(uintptr(unsafe.Pointer(&addrRow)))
	runtime.KeepAlive(&addrRow)
	if r1 != 0 && syscall.Errno(r1) != windows.ERROR_OBJECT_ALREADY_EXISTS {
		return nil, fmt.Errorf("CreateUnicastIpAddressEntry(IPv6): %w", syscall.Errno(r1))
	}

	var rows []windows.MibIpForwardRow2
	for _, firstByte := range []byte{0x00, 0x80} {
		var row windows.MibIpForwardRow2
		_, _, _ = procInitializeIpForwardEntry.Call(uintptr(unsafe.Pointer(&row)))
		runtime.KeepAlive(&row)
		row.InterfaceLuid = luid
		row.InterfaceIndex = ifIdx
		row.DestinationPrefix.PrefixLength = 1
		dstSa := (*windows.RawSockaddrInet6)(unsafe.Pointer(&row.DestinationPrefix.Prefix))
		dstSa.Family = windows.AF_INET6
		dstSa.Addr[0] = firstByte
		nhSa := (*windows.RawSockaddrInet6)(unsafe.Pointer(&row.NextHop))
		nhSa.Family = windows.AF_INET6
		row.Metric = 2
		rr, _, _ := procCreateIpForwardEntry2.Call(uintptr(unsafe.Pointer(&row)))
		runtime.KeepAlive(&row)
		if rr == 0 || syscall.Errno(rr) == windows.ERROR_OBJECT_ALREADY_EXISTS {
			rows = append(rows, row)
		}
	}
	return rows, nil
}

func isProtectedDirectRule(rule string) bool {
	switch strings.ToLower(strings.TrimSpace(rule)) {
	case "private_ip", "self_bypass", "custom_direct", "direct_tld", "direct_builtin", "ru_cidr":
		return true
	default:
		return false
	}
}
