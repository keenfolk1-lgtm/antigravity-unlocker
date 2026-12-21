//go:build darwin

package core

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"

	"golang.org/x/sys/unix"
)

const (
	darwinUtunControlName = "com.apple.net.utun_control"
	darwinSysProtoControl = 2
	darwinUtunOptIfName   = 2
)

// TUNController manages a macOS utun device, BSD routes, and physical NIC binding.
type TUNController struct {
	opts TUNOptions

	opMu        sync.Mutex
	physMu      sync.RWMutex
	statusMu    sync.RWMutex
	statusText  string
	lastErrText string
	enabled     atomic.Bool
	active      atomic.Bool

	physIf   string
	physIdx  int
	physGW   net.IP
	tunFile  *os.File
	ifName   string
	runner   *fdTUNRunner
	cleanups [][]string
}

// NewTUNController constructs a macOS L3 utun TUNController in stopped state.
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

// Status returns the current macOS utun status snapshot.
func (c *TUNController) Status() TUNStatusSnapshot {
	c.statusMu.RLock()
	st := c.statusText
	lastErr := c.lastErrText
	c.statusMu.RUnlock()

	snap := TUNStatusSnapshot{
		Enabled:     c.enabled.Load(),
		Active:      c.active.Load(),
		Status:      st,
		AdapterName: TUNAdapterName,
		LastError:   lastErr,
	}
	c.opMu.Lock()
	if c.ifName != "" {
		snap.AdapterName = c.ifName
	}
	r := c.runner
	c.opMu.Unlock()
	if r != nil {
		snap.FakeIPEntries, snap.UDPFlows, snap.TCPFlows = r.counts()
	}
	return snap
}

func (c *TUNController) detectPhysicalNIC() error {
	out, err := exec.Command("route", "-n", "get", "default").CombinedOutput()
	if err != nil {
		return fmt.Errorf("route -n get default: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	var ifName string
	var gw net.IP
	for _, line := range strings.Split(string(out), "\n") {
		trim := strings.TrimSpace(line)
		if strings.HasPrefix(trim, "interface:") {
			ifName = strings.TrimSpace(strings.TrimPrefix(trim, "interface:"))
		} else if strings.HasPrefix(trim, "gateway:") {
			gw = net.ParseIP(strings.TrimSpace(strings.TrimPrefix(trim, "gateway:"))).To4()
		}
	}
	if ifName == "" {
		return errors.New("no active physical interface found via route -n get default")
	}
	ifi, err := net.InterfaceByName(ifName)
	if err != nil {
		return fmt.Errorf("lookup physical interface %s: %w", ifName, err)
	}
	c.physMu.Lock()
	c.physIf = ifName
	c.physIdx = ifi.Index
	c.physGW = gw
	c.physMu.Unlock()
	return nil
}

// PhysicalDialControl pins direct outbound sockets to the physical NIC via IP_BOUND_IF.
func (c *TUNController) PhysicalDialControl() func(network, address string, raw syscall.RawConn) error {
	return func(network, _ string, raw syscall.RawConn) error {
		if !c.active.Load() {
			return nil
		}
		c.physMu.RLock()
		idx := c.physIdx
		c.physMu.RUnlock()
		if idx <= 0 {
			return nil
		}
		var optErr error
		if err := raw.Control(func(fd uintptr) {
			if strings.Contains(network, "6") {
				optErr = unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_BOUND_IF, idx)
			} else {
				optErr = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_BOUND_IF, idx)
			}
		}); err != nil {
			return err
		}
		return optErr
	}
}

// Start creates a dynamic macOS utunN interface, assigns 198.18.0.1/15, installs BSD routes, and starts the L3 engine.
func (c *TUNController) Start() error {
	c.opMu.Lock()
	defer c.opMu.Unlock()

	if c.active.Load() {
		return nil
	}
	c.setStatus(true, false, "starting", "")

	if err := c.detectPhysicalNIC(); err != nil {
		c.setStatus(false, false, "error", err.Error())
		return err
	}

	fd, err := unix.Socket(unix.AF_SYSTEM, unix.SOCK_DGRAM, darwinSysProtoControl)
	if err != nil {
		err = fmt.Errorf("socket AF_SYSTEM utun: %w", err)
		c.setStatus(false, false, "error", err.Error())
		return err
	}

	var info unix.CtlInfo
	copy(info.Name[:], darwinUtunControlName)
	if err := unix.IoctlCtlInfo(fd, &info); err != nil {
		_ = unix.Close(fd)
		err = fmt.Errorf("ioctl CTLIOCGINFO: %w", err)
		c.setStatus(false, false, "error", err.Error())
		return err
	}
	sa := &unix.SockaddrCtl{
		ID:   info.Id,
		Unit: 0,
	}
	if err := unix.Connect(fd, sa); err != nil {
		_ = unix.Close(fd)
		err = fmt.Errorf("connect utun socket: %w", err)
		c.setStatus(false, false, "error", err.Error())
		return err
	}
	ifName, err := unix.GetsockoptString(fd, darwinSysProtoControl, darwinUtunOptIfName)
	if err != nil {
		_ = unix.Close(fd)
		err = fmt.Errorf("getsockopt UTUN_OPT_IFNAME: %w", err)
		c.setStatus(false, false, "error", err.Error())
		return err
	}
	ifName = strings.TrimRight(ifName, "\x00")
	if err := unix.SetNonblock(fd, true); err != nil {
		_ = unix.Close(fd)
		c.setStatus(false, false, "error", err.Error())
		return err
	}

	tunFile := os.NewFile(uintptr(fd), ifName)
	c.tunFile = tunFile
	c.ifName = ifName

	if err := runTUNShellCmd("ifconfig", ifName, "inet", TUNAdapterIPStr, TUNAdapterIPStr, "netmask", "255.254.0.0", "mtu", "1380", "up"); err != nil {
		c.teardownLocked()
		c.setStatus(false, false, "error", err.Error())
		return err
	}
	if err := runTUNShellCmd("route", "-n", "add", "-net", "198.18.0.0/15", "-interface", ifName); err != nil {
		c.teardownLocked()
		c.setStatus(false, false, "error", err.Error())
		return err
	}
	c.cleanups = append(c.cleanups, []string{"route", "-n", "delete", "-net", "198.18.0.0/15"})

	c.physMu.RLock()
	physGW := c.physGW
	c.physMu.RUnlock()
	if physGW != nil {
		for _, ip := range collectTUNBypassIPv4s(c.opts) {
			ipStr := ip.String()
			if err := runTUNShellCmd("route", "-n", "add", "-host", ipStr, physGW.String()); err == nil {
				c.cleanups = append(c.cleanups, []string{"route", "-n", "delete", "-host", ipStr})
			}
		}
	}

	for _, half := range []string{"0.0.0.0/1", "128.0.0.0/1"} {
		if err := runTUNShellCmd("route", "-n", "add", "-net", half, "-interface", ifName); err != nil {
			c.teardownLocked()
			c.setStatus(false, false, "error", err.Error())
			return err
		}
		c.cleanups = append(c.cleanups, []string{"route", "-n", "delete", "-net", half})
	}

	runner := newFDTUNRunner(tunFile, true, c.opts, c.PhysicalDialControl())
	if err := runner.start(context.Background()); err != nil {
		c.teardownLocked()
		c.setStatus(false, false, "error", err.Error())
		return err
	}
	c.runner = runner
	c.setStatus(true, true, "active", "")
	return nil
}

// Stop removes installed BSD routes, shuts down the FD packet runner, and closes utun.
func (c *TUNController) Stop() error {
	c.opMu.Lock()
	defer c.opMu.Unlock()
	c.teardownLocked()
	c.setStatus(false, false, "stopped", "")
	return nil
}

func (c *TUNController) teardownLocked() {
	for i := len(c.cleanups) - 1; i >= 0; i-- {
		if len(c.cleanups[i]) > 0 {
			_ = runTUNShellCmd(c.cleanups[i][0], c.cleanups[i][1:]...)
		}
	}
	c.cleanups = nil
	if c.runner != nil {
		c.runner.stop()
		c.runner = nil
	} else if c.tunFile != nil {
		_ = c.tunFile.Close()
	}
	c.tunFile = nil
	c.physMu.Lock()
	c.physIf = ""
	c.physIdx = 0
	c.physGW = nil
	c.physMu.Unlock()
}

// RefreshPhysicalInterface re-detects the active physical interface after network transitions.
func (c *TUNController) RefreshPhysicalInterface() error {
	if !c.active.Load() {
		return nil
	}
	return c.detectPhysicalNIC()
}
