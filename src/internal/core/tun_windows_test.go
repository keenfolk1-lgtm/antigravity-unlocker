//go:build windows

package core

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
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

func buildTestTLSClientHello(sni string) []byte {
	var ext bytes.Buffer
	if sni != "" {
		nameBytes := []byte(sni)
		// Server Name extension (0x0000): list len + type(0) + name len + name
		listLen := 1 + 2 + len(nameBytes)
		extLen := 2 + listLen
		_ = binary.Write(&ext, binary.BigEndian, uint16(0x0000))
		_ = binary.Write(&ext, binary.BigEndian, uint16(extLen))
		_ = binary.Write(&ext, binary.BigEndian, uint16(listLen))
		ext.WriteByte(0x00)
		_ = binary.Write(&ext, binary.BigEndian, uint16(len(nameBytes)))
		ext.Write(nameBytes)
	}
	var body bytes.Buffer
	body.Write([]byte{0x03, 0x03})            // TLS 1.2 legacy version
	body.Write(make([]byte, 32))              // Random
	body.WriteByte(0x00)                      // SessionID len = 0
	_ = binary.Write(&body, binary.BigEndian, uint16(2))
	_ = binary.Write(&body, binary.BigEndian, uint16(0x1301)) // CipherSuite
	body.Write([]byte{0x01, 0x00})            // Compression methods
	_ = binary.Write(&body, binary.BigEndian, uint16(ext.Len()))
	body.Write(ext.Bytes())

	hsLen := body.Len()
	var hs bytes.Buffer
	hs.WriteByte(0x01) // ClientHello
	hs.WriteByte(byte(hsLen >> 16))
	hs.WriteByte(byte(hsLen >> 8))
	hs.WriteByte(byte(hsLen))
	hs.Write(body.Bytes())

	var rec bytes.Buffer
	rec.Write([]byte{0x16, 0x03, 0x01})
	_ = binary.Write(&rec, binary.BigEndian, uint16(hs.Len()))
	rec.Write(hs.Bytes())
	return rec.Bytes()
}

func TestSmartTUNProcessAITreeAndDirectBypass(t *testing.T) {
	cfg := DefaultEngineConfig()
	cfg.ProxyAll = false
	cfg.V2.ProxyAll = false
	cfg.Categories = map[string]bool{
		"antigravity": true,
		"ai":          true,
	}
	cfg.CustomDirect = []string{"custom-direct.example.com"}
	cfg.RebuildEffectiveRules()
	matcher := NewDomainRuleMatcher(cfg)

	runRelayCase := func(t *testing.T, origHost string, origPort int, isFakeIP bool, preIsAI bool, sni string) (proxyCalls int, proxyHost, proxyRole string, directCount int, radarEntries []RouteRadarEntry) {
		t.Helper()
		upLn, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen direct upstream: %v", err)
		}
		defer upLn.Close()
		upPort := upLn.Addr().(*net.TCPAddr).Port

		var mu sync.Mutex
		go func() {
			for {
				conn, aErr := upLn.Accept()
				if aErr != nil {
					return
				}
				mu.Lock()
				directCount++
				mu.Unlock()
				_ = conn.Close()
			}
		}()

		radar := NewRouteRadar(32)
		c := NewTUNController(TUNOptions{
			ClassifyFn: func(h string) RuleAction {
				return matcher.Classify(h)
			},
			Radar: radar,
		})
		c.openStreamHook = func(_ context.Context, role, host string, port int, _ []byte) (net.Conn, string, error) {
			mu.Lock()
			proxyCalls++
			proxyHost = host
			proxyRole = role
			mu.Unlock()
			c1, c2 := net.Pipe()
			_ = c2.Close()
			return c1, "NL-01", nil
		}
		c.dialDirectHook = func(_ context.Context, _, _ string) (net.Conn, error) {
			mu.Lock()
			directCount++
			mu.Unlock()
			c1, c2 := net.Pipe()
			_ = c2.Close()
			return c1, nil
		}

		proc := NewTUNPacketProcessor(c.opts, net.ParseIP("127.0.0.1"), 0, func([]byte) error { return nil })
		relayLn, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen relay: %v", err)
		}
		defer relayLn.Close()

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		clientConn, err := net.DialTimeout("tcp4", relayLn.Addr().String(), 2*time.Second)
		if err != nil {
			t.Fatalf("dial relay: %v", err)
		}
		defer clientConn.Close()
		srvConn, err := relayLn.Accept()
		if err != nil {
			t.Fatalf("accept relay: %v", err)
		}
		defer srvConn.Close()

		localAddr := clientConn.LocalAddr().(*net.TCPAddr)
		origIP := net.ParseIP(origHost)
		if origIP == nil {
			origIP = proc.FakeIP.Assign(origHost)
		}
		// Route DIRECT dials to local test listener by overriding OrigDstPort only when OrigDstIP is 127.0.0.1.
		dstPort := origPort
		if origHost == "127.0.0.1" {
			dstPort = upPort
		}
		ent := &TUNNATEntry{
			ClientIP:    localAddr.IP,
			ClientPort:  localAddr.Port,
			OrigDstIP:   origIP,
			OrigDstPort: dstPort,
			PID:         4242,
			Process:     "codex.exe",
			IsAIProcess: preIsAI,
			RootIDE:     "codex.exe",
			LastSeen:    time.Now(),
		}
		proc.NAT.mu.Lock()
		proc.NAT.byPort[localAddr.Port] = ent
		if pk, ok := makeNATKey(localAddr.IP, localAddr.Port); ok {
			proc.NAT.byRelayPeer[pk] = ent
		}
		proc.NAT.mu.Unlock()

		done := make(chan struct{})
		go func() {
			defer close(done)
			c.handleRelayTCPConn(ctx, proc, srvConn)
		}()

		if sni != "" {
			_, _ = clientConn.Write(buildTestTLSClientHello(sni))
		}
		_ = clientConn.Close()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatalf("handleRelayTCPConn timed out")
		}

		mu.Lock()
		defer mu.Unlock()
		return proxyCalls, proxyHost, proxyRole, directCount, radar.List(32)
	}

	t.Run("raw non-RU IP with unknown SNI upgrades via process_ai_tree and sends SNI hostname", func(t *testing.T) {
		pCalls, pHost, pRole, _, entries := runRelayCase(t, "104.18.10.20", 443, false, true, "api.new-ai-tool.dev")
		if pCalls != 1 || pHost != "api.new-ai-tool.dev" || pRole != "ai" {
			t.Fatalf("got proxyCalls=%d host=%q role=%q, want 1 / api.new-ai-tool.dev / ai", pCalls, pHost, pRole)
		}
		if len(entries) == 0 || entries[0].Action != "PROXY" || entries[0].Rule != "process_ai_tree" || entries[0].Domain != "api.new-ai-tool.dev" {
			t.Fatalf("unexpected radar entry: %+v", entries)
		}
	})

	t.Run("raw IP with ECH cover SNI upgrades to PROXY without sending ECH cover domain", func(t *testing.T) {
		pCalls, pHost, _, _, entries := runRelayCase(t, "104.18.10.20", 443, false, true, "cloudflare-ech.com")
		if pCalls != 1 || pHost != "104.18.10.20" {
			t.Fatalf("expected raw IP 104.18.10.20 (never ECH cover domain), got calls=%d host=%q", pCalls, pHost)
		}
		if len(entries) == 0 || entries[0].Rule != "process_ai_tree" {
			t.Fatalf("expected process_ai_tree rule, got %+v", entries)
		}
	})

	for _, tc := range []struct {
		name     string
		sni      string
		wantRule string
	}{
		{name: "custom_direct SNI not overridden by process_ai_tree", sni: "custom-direct.example.com", wantRule: "custom_direct"},
		{name: "direct_tld (.ru) SNI not overridden by process_ai_tree", sni: "yandex.ru", wantRule: "direct_tld"},
		{name: "direct_builtin (vk.com) SNI not overridden by process_ai_tree", sni: "vk.com", wantRule: "direct_builtin"},
		{name: "self_bypass (pixelstore.space) SNI not overridden by process_ai_tree", sni: "pixelstore.space", wantRule: "self_bypass"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pCalls, _, _, _, entries := runRelayCase(t, "104.18.10.20", 443, false, true, tc.sni)
			if pCalls != 0 {
				t.Fatalf("expected %s to stay DIRECT (0 proxy calls), got %d", tc.sni, pCalls)
			}
			if len(entries) == 0 || entries[0].Action != "DIRECT" || entries[0].Rule != tc.wantRule {
				t.Fatalf("expected DIRECT rule=%q, got %+v", tc.wantRule, entries)
			}
		})
	}

	t.Run("FakeIP custom_direct and direct_tld stay DIRECT even for preIsAI", func(t *testing.T) {
		for _, tc := range []struct {
			domain   string
			wantRule string
		}{
			{"custom-direct.example.com", "custom_direct"},
			{"sberbank.ru", "direct_tld"},
			{"ai.pixelstore.space", "self_bypass"},
		} {
			pCalls, _, _, _, entries := runRelayCase(t, tc.domain, 443, true, true, "")
			if pCalls != 0 {
				t.Fatalf("expected FakeIP %s to stay DIRECT, got %d proxy calls", tc.domain, pCalls)
			}
			if len(entries) == 0 || entries[0].Action != "DIRECT" || entries[0].Rule != tc.wantRule {
				t.Fatalf("expected DIRECT rule=%q for %s, got %+v", tc.wantRule, tc.domain, entries)
			}
		}
	})
}

func TestSmartFullTUNLiveSwitchFlushesDNSAndReloadSyncsV2(t *testing.T) {
	cfg := DefaultEngineConfig()
	cfg.Categories = map[string]bool{"antigravity": true, "ai": true}
	cfg.RebuildEffectiveRules()

	srv := NewLocalProxyServer(LocalProxyOptions{
		Config:   cfg,
		Headless: true,
	})
	startCalls := 0
	srv.tunStartHook = func() error {
		startCalls++
		return nil
	}
	srv.tunStopHook = func() error { return nil }

	origFlush := flushDNSCacheFn
	flushCalls := 0
	flushDNSCacheFn = func() bool {
		flushCalls++
		return true
	}
	t.Cleanup(func() { flushDNSCacheFn = origFlush })

	// 1. Enable Smart TUN (fullTUN = false)
	if err := srv.SetTUNEnabled(true, false); err != nil {
		t.Fatalf("SetTUNEnabled(true, false): %v", err)
	}
	if got := srv.matcher.Classify("api.ipify.org"); got.Action != "DIRECT" {
		t.Fatalf("expected api.ipify.org DIRECT in Smart TUN, got %+v", got)
	}
	if flushCalls != 1 {
		t.Fatalf("expected 1 DNS flush on PAC->SmartTUN, got %d", flushCalls)
	}

	// 2. Live switch Smart TUN -> Full TUN (flushes DNS + flips ProxyAll without errors)
	if err := srv.SetTUNEnabled(true, true); err != nil {
		t.Fatalf("SetTUNEnabled(true, true): %v", err)
	}
	if got := srv.matcher.Classify("api.ipify.org"); got.Action != "PROXY" {
		t.Fatalf("expected api.ipify.org PROXY in Full TUN, got %+v", got)
	}
	if flushCalls != 2 {
		t.Fatalf("expected DNS flush on SmartTUN->FullTUN, got %d", flushCalls)
	}

	// 3. Live switch Full TUN -> Smart TUN
	if err := srv.SetTUNEnabled(true, false); err != nil {
		t.Fatalf("SetTUNEnabled(true, false): %v", err)
	}
	if got := srv.matcher.Classify("api.ipify.org"); got.Action != "DIRECT" {
		t.Fatalf("expected api.ipify.org DIRECT after FullTUN->SmartTUN, got %+v", got)
	}
	if flushCalls != 3 {
		t.Fatalf("expected DNS flush on FullTUN->SmartTUN, got %d", flushCalls)
	}

	// 4. handleReloadRules syncs both cfg.ProxyAll and cfg.V2.ProxyAll.
	bodyBytes, _ := json.Marshal(map[string]any{"proxy_all": true})
	req := httptest.NewRequest(http.MethodPost, "/api/rules/reload", bytes.NewReader(bodyBytes))
	req.Host = "127.0.0.1:17890"
	req.Header.Set("X-Pixel-Token", srv.localToken)
	rec := httptest.NewRecorder()
	srv.handleReloadRules(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("handleReloadRules status=%d body=%s", rec.Code, rec.Body.String())
	}
	curCfg := srv.getConfig()
	if !curCfg.ProxyAll || !curCfg.V2.ProxyAll {
		t.Fatalf("expected both ProxyAll and V2.ProxyAll true after reload, got ProxyAll=%v V2.ProxyAll=%v", curCfg.ProxyAll, curCfg.V2.ProxyAll)
	}
}

func TestLookupProcessByTupleRefreshesOnCacheMiss(t *testing.T) {
	origTCP := listTCPSocketsFn
	t.Cleanup(func() {
		listTCPSocketsFn = origTCP
		sockTableCacheMu.Lock()
		tcpTableCached = nil
		tcpTableAt = time.Time{}
		sockTableCacheMu.Unlock()
	})

	callCount := 0
	var table []SocketProcessInfo
	listTCPSocketsFn = func() []SocketProcessInfo {
		callCount++
		cp := make([]SocketProcessInfo, len(table))
		copy(cp, table)
		return cp
	}

	// Prime 250ms cache with empty table.
	sockTableCacheMu.Lock()
	tcpTableCached = nil
	tcpTableAt = time.Time{}
	sockTableCacheMu.Unlock()
	if got := listActiveTCPSocketsCached(); len(got) != 0 {
		t.Fatalf("expected initial empty cache, got %d", len(got))
	}

	// Simulate brand-new SYN_SENT socket arriving <250ms after previous cache fill.
	table = []SocketProcessInfo{{
		PID:        7777,
		Process:    "codex.exe",
		LocalAddr:  "10.10.0.2",
		LocalPort:  54321,
		RemoteIP:   "104.18.10.20",
		RemotePort: 443,
		State:      "SYN_SENT",
	}}
	pid, proc, isAI, root := LookupProcessByTuple("tcp", net.ParseIP("10.10.0.2"), 54321, net.ParseIP("104.18.10.20"), 443)
	if pid != 7777 || proc != "codex.exe" || !isAI || root != "codex.exe" {
		t.Fatalf("expected cache-miss refresh to find codex.exe, got pid=%d proc=%q isAI=%v root=%q (calls=%d)", pid, proc, isAI, root, callCount)
	}
	if callCount != 2 {
		t.Fatalf("expected 2 listTCPSocketsFn calls (prime + cache-miss refresh), got %d", callCount)
	}
}
