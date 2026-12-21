//go:build linux

package core

import (
	"bufio"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"

	"golang.org/x/sys/unix"
)

type linuxTUNRouteCleanup struct {
	args []string
}

// TUNController manages a Linux /dev/net/tun device, iproute2 routes, and physical NIC binding.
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
	physGW   net.IP
	tunFile  *os.File
	ifName   string
	runner   *fdTUNRunner
	cleanups []linuxTUNRouteCleanup
}

// NewTUNController constructs a Linux L3 TUNController in stopped state.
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

// Status returns the current Linux TUN status snapshot.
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
	f, err := os.Open("/proc/net/route")
	if err != nil {
		return fmt.Errorf("open /proc/net/route: %w", err)
	}
	defer f.Close()

	var bestIf string
	var bestGW net.IP
	bestMetric := int(^uint(0) >> 1)

	sc := bufio.NewScanner(f)
	first := true
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if first {
			first = false
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 8 {
			continue
		}
		ifname := fields[0]
		if fields[1] != "00000000" || fields[7] != "00000000" {
			continue
		}
		if strings.HasPrefix(ifname, "tun") || strings.HasPrefix(ifname, "pixel") || ifname == "lo" {
			continue
		}
		gwBytes, err := hex.DecodeString(fields[2])
		if err != nil || len(gwBytes) != 4 {
			continue
		}
		gw := net.IPv4(gwBytes[3], gwBytes[2], gwBytes[1], gwBytes[0])
		metric, _ := strconv.Atoi(fields[6])
		if bestIf == "" || metric < bestMetric {
			bestIf = ifname
			bestGW = gw
			bestMetric = metric
		}
	}
	if bestIf == "" {
		return errors.New("no active IPv4 default gateway found in /proc/net/route")
	}

	c.physMu.Lock()
	c.physIf = bestIf
	c.physGW = bestGW
	c.physMu.Unlock()
	return nil
}

// PhysicalDialControl pins direct outbound sockets to the physical NIC via SO_BINDTODEVICE.
func (c *TUNController) PhysicalDialControl() func(network, address string, raw syscall.RawConn) error {
	return func(_, _ string, raw syscall.RawConn) error {
		if !c.active.Load() {
			return nil
		}
		c.physMu.RLock()
		ifname := c.physIf
		c.physMu.RUnlock()
		if ifname == "" {
			return nil
		}
		var optErr error
		if err := raw.Control(func(fd uintptr) {
			optErr = unix.SetsockoptString(int(fd), unix.SOL_SOCKET, unix.SO_BINDTODEVICE, ifname)
		}); err != nil {
			return err
		}
		return optErr
	}
}

// Start opens /dev/net/tun ("pixel0"), assigns 198.18.0.1/15, installs iproute2 routes, and starts the L3 engine.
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

	c.physMu.RLock()
	physIf := c.physIf
	physGW := c.physGW
	c.physMu.RUnlock()

	ifName := "pixel0"
	fd, err := unix.Open("/dev/net/tun", unix.O_RDWR|unix.O_CLOEXEC, 0)
	if err != nil {
		err = fmt.Errorf("open /dev/net/tun: %w", err)
		c.setStatus(false, false, "error", err.Error())
		return err
	}
	ifr, err := unix.NewIfreq(ifName)
	if err != nil {
		_ = unix.Close(fd)
		c.setStatus(false, false, "error", err.Error())
		return err
	}
	ifr.SetUint16(unix.IFF_TUN | unix.IFF_NO_PI)
	if err := unix.IoctlIfreq(fd, unix.TUNSETIFF, ifr); err != nil {
		_ = unix.Close(fd)
		err = fmt.Errorf("ioctl TUNSETIFF: %w", err)
		c.setStatus(false, false, "error", err.Error())
		return err
	}
	if err := unix.SetNonblock(fd, true); err != nil {
		_ = unix.Close(fd)
		c.setStatus(false, false, "error", err.Error())
		return err
	}
	actualName := ifr.Name()
	if actualName == "" {
		actualName = ifName
	}
	tunFile := os.NewFile(uintptr(fd), filepath.Base(actualName))
	c.tunFile = tunFile
	c.ifName = actualName

	if err := runTUNShellCmd("ip", "addr", "add", TUNAdapterIPStr+"/15", "dev", actualName); err != nil {
		c.teardownLocked()
		c.setStatus(false, false, "error", err.Error())
		return err
	}
	if err := runTUNShellCmd("ip", "link", "set", "dev", actualName, "mtu", "1380", "up"); err != nil {
		c.teardownLocked()
		c.setStatus(false, false, "error", err.Error())
		return err
	}

	if physGW != nil && !physGW.IsUnspecified() && physIf != "" {
		for _, ip := range collectTUNBypassIPv4s(c.opts) {
			ipStr := ip.String()
			if err := runTUNShellCmd("ip", "route", "replace", ipStr+"/32", "via", physGW.String(), "dev", physIf); err == nil {
				c.cleanups = append(c.cleanups, linuxTUNRouteCleanup{args: []string{"route", "del", ipStr + "/32"}})
			}
		}
	}

	for _, cidr := range []string{"0.0.0.0/1", "128.0.0.0/1"} {
		if err := runTUNShellCmd("ip", "route", "replace", cidr, "dev", actualName, "metric", "5"); err != nil {
			c.teardownLocked()
			c.setStatus(false, false, "error", err.Error())
			return err
		}
		c.cleanups = append(c.cleanups, linuxTUNRouteCleanup{args: []string{"route", "del", cidr, "dev", actualName}})
	}

	runner := newFDTUNRunner(tunFile, false, c.opts, c.PhysicalDialControl())
	if err := runner.start(context.Background()); err != nil {
		c.teardownLocked()
		c.setStatus(false, false, "error", err.Error())
		return err
	}
	c.runner = runner
	c.setStatus(true, true, "active", "")
	return nil
}

// Stop deletes installed iproute2 routes, shuts down the FD packet runner, and closes /dev/net/tun.
func (c *TUNController) Stop() error {
	c.opMu.Lock()
	defer c.opMu.Unlock()
	c.teardownLocked()
	c.setStatus(false, false, "stopped", "")
	return nil
}

func (c *TUNController) teardownLocked() {
	for i := len(c.cleanups) - 1; i >= 0; i-- {
		if len(c.cleanups[i].args) > 0 {
			_ = runTUNShellCmd("ip", c.cleanups[i].args...)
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
