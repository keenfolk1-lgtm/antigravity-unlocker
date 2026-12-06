//go:build windows

package core

import (
	"context"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestTUNWindowsIsolationAndFastTeardown(t *testing.T) {
	t.Run("unique GUID and isolated bin dir", func(t *testing.T) {
		if pixelTunnelAdapterGUID.Data1 != 0x7E9A3B14 || pixelTunnelAdapterGUID.Data4[7] != 0x04 {
			t.Fatalf("expected isolated v4 GUID (Data1=0x7E9A3B14, Data4[7]=0x04), got %+v", pixelTunnelAdapterGUID)
		}
		binDir, err := resolveWintunBinDir()
		if err != nil {
			t.Fatalf("resolveWintunBinDir: %v", err)
		}
		low := strings.ToLower(binDir)
		if !strings.Contains(low, `pixeltunnel_v4\bin`) {
			t.Fatalf("expected isolated PixelTunnel_v4\\bin directory, got %q", binDir)
		}
	})

	t.Run("teardown immediately cancels active relay io.Copy without hang", func(t *testing.T) {
		// Silent upstream listener that accepts and holds the TCP connection open forever.
		upLn, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen upstream: %v", err)
		}
		defer upLn.Close()
		upPort := upLn.Addr().(*net.TCPAddr).Port

		upAccepted := make(chan net.Conn, 1)
		go func() {
			conn, aErr := upLn.Accept()
			if aErr == nil {
				upAccepted <- conn
			}
		}()

		relayLn, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen relay: %v", err)
		}
		relayPort := relayLn.Addr().(*net.TCPAddr).Port

		c := NewTUNController(TUNOptions{
			ClassifyFn: func(host string) RuleAction {
				return RuleAction{Action: "DIRECT", Rule: "test"}
			},
		})
		runCtx, cancel := context.WithCancel(context.Background())
		proc := NewTUNPacketProcessor(c.opts, net.ParseIP("127.0.0.1"), relayPort, func([]byte) error { return nil })
		c.ctx = runCtx
		c.cancel = cancel
		c.tcpRelayLn = relayLn
		c.processor = proc
		c.active.Store(true)

		// Dial first (queued in relayLn backlog) so we know localAddr.Port before Accept().
		clientConn, err := net.DialTimeout("tcp4", relayLn.Addr().String(), 2*time.Second)
		if err != nil {
			_ = relayLn.Close()
			t.Fatalf("dial relay: %v", err)
		}
		defer clientConn.Close()
		localAddr := clientConn.LocalAddr().(*net.TCPAddr)

		ent := &TUNNATEntry{
			ClientIP:    localAddr.IP,
			ClientPort:  localAddr.Port,
			OrigDstIP:   net.IPv4(127, 0, 0, 1),
			OrigDstPort: upPort,
			LastSeen:    time.Now(),
		}
		proc.NAT.mu.Lock()
		proc.NAT.byPort[localAddr.Port] = ent
		if pk, ok := makeNATKey(localAddr.IP, localAddr.Port); ok {
			proc.NAT.byRelayPeer[pk] = ent
		}
		proc.NAT.mu.Unlock()

		wg := &sync.WaitGroup{}
		c.relayWG = wg
		wg.Add(1)
		go c.relayAcceptLoop(runCtx, relayLn, proc, wg)

		// Confirm handleRelayTCPConn dialed upstream and entered active bidirectional io.Copy.
		select {
		case upConn := <-upAccepted:
			defer upConn.Close()
		case <-time.After(2 * time.Second):
			_ = c.Stop()
			t.Fatalf("timed out waiting for handleRelayTCPConn to connect to upstream")
		}

		start := time.Now()
		if err := c.Stop(); err != nil {
			t.Fatalf("Stop: %v", err)
		}
		if elapsed := time.Since(start); elapsed > 1000*time.Millisecond {
			t.Fatalf("expected Stop() to unblock active relay immediately (<1s), took %v", elapsed)
		}
		st := c.Status()
		if st.Active || st.Status != "stopped" {
			t.Fatalf("expected stopped status after Stop(), got %+v", st)
		}
	})
}
