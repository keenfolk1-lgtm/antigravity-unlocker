package core

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestV44PatchIDESettingsRemovesProxyStrictSSL(t *testing.T) {
	dir := t.TempDir()
	settingsPath := filepath.Join(dir, "Cursor", "User", "settings.json")
	if err := patchIDESettingsFile(settingsPath, 17890, true); err != nil {
		t.Fatalf("patchIDESettingsFile enable: %v", err)
	}
	raw, err := os.ReadFile(settingsPath)
	if err != nil {
		t.Fatalf("read settings.json: %v", err)
	}
	var obj map[string]any
	if err := json.Unmarshal(raw, &obj); err != nil {
		t.Fatalf("unmarshal settings.json: %v", err)
	}
	if _, hasStrictSSL := obj["http.proxyStrictSSL"]; hasStrictSSL {
		t.Fatalf("SECURITY REGRESSION: patchIDESettingsFile must NEVER write http.proxyStrictSSL=false, got %v", obj)
	}
	if obj["http.proxy"] != "http://127.0.0.1:17890" {
		t.Fatalf("expected http.proxy set, got %v", obj["http.proxy"])
	}
}

func TestV44ReadWSLConfigNetworkingMode(t *testing.T) {
	tests := []struct {
		name      string
		content   string
		wantMode  string
		wantAuto  bool
	}{
		{
			name:     "empty file defaults to nat and autoProxy true",
			content:  "",
			wantMode: "nat",
			wantAuto: true,
		},
		{
			name:     "mirrored with autoProxy true",
			content:  "[wsl2]\nnetworkingMode=mirrored\nautoProxy=true\n",
			wantMode: "mirrored",
			wantAuto: true,
		},
		{
			name:     "UTF-8 BOM CRLF comments mirrored autoProxy false",
			content:  "\xef\xbb\xbf# comment\r\n[WSL2]\r\nnetworkingMode = Mirrored ; win11\r\nautoProxy = false # manual\r\n",
			wantMode: "mirrored",
			wantAuto: false,
		},
		{
			name:     "explicit nat with autoProxy false",
			content:  "[wsl2]\nnetworkingMode=nat\nautoProxy=false\n",
			wantMode: "nat",
			wantAuto: false,
		},
		{
			name:     "wsl2 section overrides experimental fallback",
			content:  "[experimental]\nnetworkingMode=mirrored\n[wsl2]\nnetworkingMode=nat\n",
			wantMode: "nat",
			wantAuto: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			mode, autoProxy := parseWSLConfigNetworkingMode(tc.content)
			if mode != tc.wantMode || autoProxy != tc.wantAuto {
				t.Fatalf("parseWSLConfigNetworkingMode() = (%q, %v), want (%q, %v)", mode, autoProxy, tc.wantMode, tc.wantAuto)
			}
		})
	}

	t.Run("ReadWSLConfigNetworkingMode reads USERPROFILE .wslconfig on Windows", func(t *testing.T) {
		tmpHome := t.TempDir()
		t.Setenv("USERPROFILE", tmpHome)
		if err := os.WriteFile(filepath.Join(tmpHome, ".wslconfig"), []byte("[wsl2]\nnetworkingMode=mirrored\nautoProxy=false\n"), 0o600); err != nil {
			t.Fatalf("write .wslconfig: %v", err)
		}
		mode, autoProxy := ReadWSLConfigNetworkingMode()
		if runtime.GOOS == "windows" {
			if mode != "mirrored" || autoProxy != false {
				t.Fatalf("ReadWSLConfigNetworkingMode() = (%q, %v), want (mirrored, false)", mode, autoProxy)
			}
		} else {
			if mode != "" || autoProxy != false {
				t.Fatalf("non-Windows ReadWSLConfigNetworkingMode() = (%q, %v), want (\"\", false)", mode, autoProxy)
			}
		}
	})
}

func TestV44ParseWindowsTCP6TableAndIPv6Leaks(t *testing.T) {
	// Build synthetic MIB_TCP6TABLE_OWNER_PID with 3 rows (ESTABLISHED IPv6, SYN_SENT IPv4-mapped, LISTEN ignored).
	const rowSize = 56
	buf := make([]byte, 4+3*rowSize)
	binary.LittleEndian.PutUint32(buf[0:4], 3)

	writeRow := func(idx int, localIP, remoteIP net.IP, lport, rport uint16, state, pid uint32) {
		row := buf[4+idx*rowSize : 4+(idx+1)*rowSize]
		copy(row[0:16], localIP.To16())
		binary.BigEndian.PutUint16(row[20:22], lport)
		copy(row[24:40], remoteIP.To16())
		binary.BigEndian.PutUint16(row[44:46], rport)
		binary.LittleEndian.PutUint32(row[48:52], state)
		binary.LittleEndian.PutUint32(row[52:56], pid)
	}

	writeRow(0, net.ParseIP("2001:db8::1"), net.ParseIP("2a00:1450:4001:829::200e"), 51234, 443, winMIBTcpStateEstablished, 1001)
	writeRow(1, net.ParseIP("::1"), net.ParseIP("::ffff:149.154.167.50"), 51235, 443, winMIBTcpStateSynSent, 1002)
	writeRow(2, net.ParseIP("::"), net.ParseIP("::"), 443, 0, 2, 1003) // LISTEN must be skipped

	resolve := func(pid uint32) (string, string) {
		switch pid {
		case 1001:
			return "claude.exe", `C:\Users\dev\.local\bin\claude.exe`
		case 1002:
			return "Telegram.exe", `C:\Users\dev\Telegram\Telegram.exe`
		default:
			return "other.exe", ""
		}
	}

	got := parseWindowsTCP6Table(buf, resolve)
	if len(got) != 2 {
		t.Fatalf("expected 2 active IPv6 sockets (ESTABLISHED + SYN_SENT), got %d: %+v", len(got), got)
	}
	if got[0].PID != 1001 || got[0].Process != "claude.exe" || got[0].RemoteIP != "2a00:1450:4001:829::200e" || got[0].RemotePort != 443 || got[0].State != "ESTABLISHED" {
		t.Fatalf("unexpected row 0: %+v", got[0])
	}
	if got[0].ProcessPath != `C:\Users\dev\.local\bin\claude.exe` {
		t.Fatalf("expected ProcessPath populated, got %q", got[0].ProcessPath)
	}
	if got[1].PID != 1002 || got[1].Process != "Telegram.exe" || got[1].RemoteIP != "149.154.167.50" || got[1].State != "SYN_SENT" {
		t.Fatalf("unexpected row 1: %+v", got[1])
	}

	// Verify IPv6 non-loopback AI leak is caught by passiveAILeakKeywords, while ::1 loopback is excluded.
	leaks := filterIDELeakedSockets(append(got, SocketProcessInfo{
		PID: 1004, Process: "claude.exe", RemoteIP: "::1", RemotePort: 443, State: "ESTABLISHED",
	}), 17890, 17891, passiveAILeakKeywords)
	if len(leaks) != 1 || leaks[0].PID != 1001 {
		t.Fatalf("expected only non-loopback IPv6 claude.exe leak, got %+v", leaks)
	}

	// Truncated buffer with inflated count must not panic.
	malformed := make([]byte, 4+rowSize/2)
	binary.LittleEndian.PutUint32(malformed[0:4], 999999)
	if rows := parseWindowsTCP6Table(malformed, resolve); len(rows) != 0 {
		t.Fatalf("expected 0 rows for truncated TCP6 buffer, got %d", len(rows))
	}
}

func TestV44EnableWSLBridgeLiveToggleWithoutRestart(t *testing.T) {
	cfg := DefaultEngineConfig()
	cfg.HTTPPort = 0
	cfg.SOCKSPort = 0
	cfg.EnableWSLBridge = false

	srv := NewLocalProxyServer(LocalProxyOptions{Config: cfg, Headless: true})
	defer srv.Close()

	var requestedAddrs []string
	var mu sync.Mutex
	srv.findWSLBridgeIPFn = func() (string, error) {
		return "172.24.16.1", nil
	}
	srv.listenWSLFunc = func(network, address string) (net.Listener, error) {
		mu.Lock()
		requestedAddrs = append(requestedAddrs, address)
		mu.Unlock()
		// Bind loopback ephemeral port in sandbox while validating WSL IP was selected.
		return net.Listen("tcp", "127.0.0.1:0")
	}

	if err := srv.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	if got := srv.WSLBridgeIP(); got != "" {
		t.Fatalf("expected WSLBridgeIP empty before enable, got %q", got)
	}

	on := true
	srv.ApplyRuntimeSettingsStruct(RuntimeSettingsUpdate{EnableWSLBridge: &on})
	if got := srv.WSLBridgeIP(); got != "172.24.16.1" {
		t.Fatalf("expected live WSLBridgeIP 172.24.16.1 after enable, got %q", got)
	}

	mu.Lock()
	addrsCopy := append([]string(nil), requestedAddrs...)
	mu.Unlock()
	if len(addrsCopy) != 2 || !strings.HasPrefix(addrsCopy[0], "172.24.16.1:") || !strings.HasPrefix(addrsCopy[1], "172.24.16.1:") {
		t.Fatalf("expected HTTP + SOCKS WSL binds on 172.24.16.1, got %v", addrsCopy)
	}

	off := false
	srv.ApplyRuntimeSettingsStruct(RuntimeSettingsUpdate{EnableWSLBridge: &off})
	if got := srv.WSLBridgeIP(); got != "" {
		t.Fatalf("expected WSLBridgeIP empty after live disable, got %q", got)
	}
}

type failingReadConn struct {
	net.Conn
	mu       sync.Mutex
	firstBuf []byte
	sent     bool
	readErr  error
}

func (c *failingReadConn) Read(p []byte) (int, error) {
	c.mu.Lock()
	if !c.sent && len(c.firstBuf) > 0 {
		n := copy(p, c.firstBuf)
		c.firstBuf = c.firstBuf[n:]
		if len(c.firstBuf) == 0 {
			c.sent = true
		}
		c.mu.Unlock()
		return n, nil
	}
	err := c.readErr
	c.mu.Unlock()
	if err != nil {
		return 0, err
	}
	return c.Conn.Read(p)
}

func TestV44RelayClientAbortedFixAndTUNBlockedRadar(t *testing.T) {
	t.Run("client abrupt close does not report fake upstream i/o timeout", func(t *testing.T) {
		srv := NewLocalProxyServer(LocalProxyOptions{Headless: true})
		defer srv.Close()

		aLocal, aPeer := net.Pipe()
		bLocal, bPeer := net.Pipe()
		defer aLocal.Close()
		defer aPeer.Close()
		defer bLocal.Close()
		defer bPeer.Close()

		// Drain upstream reads on bPeer so client write completes, while bPeer never writes back (idle upstream).
		go func() {
			_, _ = io.Copy(io.Discard, bPeer)
		}()

		errClient := &failingReadConn{
			Conn:     aLocal,
			firstBuf: []byte("GET / HTTP/1.1\r\n\r\n"),
			readErr:  errors.New("wsarecv: connection aborted by client"),
		}
		done := make(chan struct {
			up  int64
			err error
		}, 1)
		go func() {
			up, _, bErr := srv.relayBidirectionalWithErr(errClient, bLocal)
			done <- struct {
				up  int64
				err error
			}{up: up, err: bErr}
		}()

		select {
		case got := <-done:
			if got.up == 0 {
				t.Fatalf("expected client bytes written before abort, got up=0")
			}
			if got.err != nil {
				t.Fatalf("expected nil bReadErr on client-aborted close (no fake i/o timeout), got %v", got.err)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("relayBidirectionalWithErr hung after client abort")
		}
	})

	t.Run("genuine upstream reset is preserved in relayBidirectionalWithErr", func(t *testing.T) {
		srv := NewLocalProxyServer(LocalProxyOptions{Headless: true})
		defer srv.Close()

		aLocal, aPeer := net.Pipe()
		bLocal, bPeer := net.Pipe()
		defer aLocal.Close()
		defer aPeer.Close()
		defer bLocal.Close()
		defer bPeer.Close()

		resetErr := errors.New("read tcp: connection reset by peer")
		upConn := &failingReadConn{Conn: bLocal, readErr: resetErr}

		_, _, gotErr := srv.relayBidirectionalWithErr(aLocal, upConn)
		if gotErr == nil || !strings.Contains(gotErr.Error(), "connection reset by peer") {
			t.Fatalf("expected genuine upstream reset preserved, got %v", gotErr)
		}
	})

	t.Run("TUN direct upstream reset and 0-byte EOF mark RouteRadar SuspectedBlocked", func(t *testing.T) {
		radar := NewRouteRadar(16)

		// Case 1: upstream reset on DIRECT flow
		seq1 := radar.Record(RouteRadarEntry{Domain: "blocked-reset.example", Port: 443, Proto: "TUN-TCP", Action: "DIRECT"})
		a1, a1Peer := net.Pipe()
		b1, b1Peer := net.Pipe()
		defer a1.Close()
		defer a1Peer.Close()
		defer b1.Close()
		defer b1Peer.Close()
		upReset := &failingReadConn{Conn: b1, readErr: errors.New("wsarecv: connection reset by peer")}
		relayTUNBidirectionalWithBlockCheck(a1, upReset, radar, seq1, "DIRECT", "blocked-reset.example")

		// Case 2: 0-byte upstream EOF after request payload on DIRECT flow
		seq2 := radar.Record(RouteRadarEntry{Domain: "blocked-eof.example", Port: 443, Proto: "TUN-TCP", Action: "DIRECT"})
		a2, a2Peer := net.Pipe()
		b2, b2Peer := net.Pipe()
		defer a2.Close()
		defer a2Peer.Close()
		defer b2.Close()
		defer b2Peer.Close()
		go func() {
			buf := make([]byte, 64)
			_, _ = b2Peer.Read(buf)
			// DPI drops connection immediately with 0 response bytes.
			_ = b2Peer.Close()
			time.Sleep(25 * time.Millisecond)
			_ = a2Peer.Close()
		}()
		go func() {
			_, _ = a2Peer.Write([]byte("client-hello-payload"))
		}()
		relayTUNBidirectionalWithBlockCheck(a2, b2, radar, seq2, "DIRECT", "blocked-eof.example")

		blocked := radar.RecentBlockedDomains(5)
		if len(blocked) != 2 {
			t.Fatalf("expected 2 blocked TUN domains in RouteRadar, got %d: %+v", len(blocked), blocked)
		}
		if blocked[0].Domain != "blocked-eof.example" || blocked[1].Domain != "blocked-reset.example" {
			t.Fatalf("unexpected blocked domains order/content: %+v", blocked)
		}
	})
}

func newLoopbackHTTPSClientForServer(ts *httptest.Server) *http.Client {
	cl := ts.Client()
	tr := cl.Transport.(*http.Transport).Clone()
	tr.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, network, ts.Listener.Addr().String())
	}
	tr.TLSClientConfig.InsecureSkipVerify = true
	cl.Transport = tr
	return cl
}

func TestV44HandleTestSiteVerdictsAndRecentBlockedDomains(t *testing.T) {
	okSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`<html><script src="https://cdn.helper.example/app.js"></script></html>`))
	}))
	defer okSrv.Close()

	geo403Srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte("403 Forbidden in this country"))
	}))
	defer geo403Srv.Close()

	cfSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cf-Mitigated", "challenge")
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte("<html><title>Just a moment...</title>cloudflare /cdn-cgi/challenge-platform/</html>"))
	}))
	defer cfSrv.Close()

	failClient := &http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return nil, errors.New("dial tcp: connection reset by peer")
			},
		},
	}

	cfg := DefaultEngineConfig()
	cfg.Nodes = nil
	cfg.V5Transports = nil
	mux := NewMuxManager(cfg, nil)
	defer mux.Close()
	srv := NewLocalProxyServer(LocalProxyOptions{Config: cfg, Mux: mux, Headless: true})
	defer srv.Close()

	origDirect, origProxy, origTunnel := testSiteDirectClient, testSiteProxyClient, testSiteTunnelClient
	origOS, origDoH := testSiteOSLookupIP, testSiteDoHLookupIP
	t.Cleanup(func() {
		testSiteDirectClient = origDirect
		testSiteProxyClient = origProxy
		testSiteTunnelClient = origTunnel
		testSiteOSLookupIP = origOS
		testSiteDoHLookupIP = origDoH
	})

	t.Run("DNS_POISONED when OS DNS returns sinkhole 127.0.0.1 vs public DoH", func(t *testing.T) {
		testSiteOSLookupIP = func(ctx context.Context, host string) ([]net.IP, error) {
			return []net.IP{net.ParseIP("127.0.0.1")}, nil
		}
		testSiteDoHLookupIP = func(ctx context.Context, host string) ([]net.IP, error) {
			return []net.IP{net.ParseIP("104.18.10.20")}, nil
		}
		testSiteDirectClient = failClient
		testSiteProxyClient = failClient
		testSiteTunnelClient = newLoopbackHTTPSClientForServer(okSrv)

		req := httptest.NewRequest(http.MethodGet, "/api/v4/test-site?domain=poisoned.example", nil)
		rec := httptest.NewRecorder()
		srv.handleTestSite(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("HTTP %d: %s", rec.Code, rec.Body.String())
		}
		var res TestSiteResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &res); err != nil {
			t.Fatalf("unmarshal: %v", err)
		}
		if !res.DNSPoisoned || res.VerdictCode != "DNS_POISONED" || !res.CanAddToTunnel || res.RecommendedAction != "add_domain" {
			t.Fatalf("unexpected DNS_POISONED verdict: %+v", res)
		}
	})

	t.Run("DIRECT_BLOCKED when OS DNS matches public IP, direct resets, tunnel succeeds", func(t *testing.T) {
		testSiteOSLookupIP = func(ctx context.Context, host string) ([]net.IP, error) {
			return []net.IP{net.ParseIP("104.18.10.20")}, nil
		}
		testSiteDoHLookupIP = func(ctx context.Context, host string) ([]net.IP, error) {
			return []net.IP{net.ParseIP("104.18.10.20")}, nil
		}
		testSiteDirectClient = failClient
		testSiteProxyClient = failClient
		testSiteTunnelClient = newLoopbackHTTPSClientForServer(okSrv)

		res, err := srv.EvaluateSite(t.Context(), "tspu-blocked.example")
		if err != nil {
			t.Fatalf("EvaluateSite: %v", err)
		}
		if res.DNSPoisoned || res.VerdictCode != "DIRECT_BLOCKED" || !res.CanAddToTunnel || res.RecommendedAction != "add_domain" {
			t.Fatalf("unexpected DIRECT_BLOCKED verdict: %+v", res)
		}
	})

	t.Run("GEO_403_NODE when tunnel returns HTTP 403", func(t *testing.T) {
		testSiteOSLookupIP = func(ctx context.Context, host string) ([]net.IP, error) {
			return []net.IP{net.ParseIP("104.18.10.20")}, nil
		}
		testSiteDoHLookupIP = func(ctx context.Context, host string) ([]net.IP, error) {
			return []net.IP{net.ParseIP("104.18.10.20")}, nil
		}
		testSiteDirectClient = failClient
		testSiteProxyClient = newLoopbackHTTPSClientForServer(geo403Srv)
		testSiteTunnelClient = newLoopbackHTTPSClientForServer(geo403Srv)

		res, err := srv.EvaluateSite(t.Context(), "geo-blocked.example")
		if err != nil {
			t.Fatalf("EvaluateSite: %v", err)
		}
		if !res.GeoBlockedOnNode || res.VerdictCode != "GEO_403_NODE" || res.RecommendedAction != "switch_node" {
			t.Fatalf("unexpected GEO_403_NODE verdict: %+v", res)
		}
	})

	t.Run("GEO_403_NODE when tunnel returns Cloudflare Challenge", func(t *testing.T) {
		testSiteOSLookupIP = func(ctx context.Context, host string) ([]net.IP, error) {
			return []net.IP{net.ParseIP("104.18.10.20")}, nil
		}
		testSiteDoHLookupIP = func(ctx context.Context, host string) ([]net.IP, error) {
			return []net.IP{net.ParseIP("104.18.10.20")}, nil
		}
		testSiteDirectClient = failClient
		testSiteProxyClient = newLoopbackHTTPSClientForServer(cfSrv)
		testSiteTunnelClient = newLoopbackHTTPSClientForServer(cfSrv)

		res, err := srv.EvaluateSite(t.Context(), "cf-challenged.example")
		if err != nil {
			t.Fatalf("EvaluateSite: %v", err)
		}
		if !res.GeoBlockedOnNode || res.VerdictCode != "GEO_403_NODE" || res.RecommendedAction != "switch_node" {
			t.Fatalf("unexpected CF challenge verdict: %+v", res)
		}
	})

	t.Run("CDN geo-steering and TUN FakeIP are NOT falsely flagged as DNS_POISONED", func(t *testing.T) {
		if poisoned, reason := DetectDNSPoisoning("cdn-site.example", []net.IP{net.ParseIP("104.18.1.1")}, nil, []net.IP{net.ParseIP("104.18.2.2")}, false, false); poisoned {
			t.Fatalf("unexpected DNS poisoning on normal CDN steering: %q", reason)
		}
		if poisoned, reason := DetectDNSPoisoning("tun-site.example", []net.IP{net.ParseIP("198.18.0.5")}, nil, []net.IP{net.ParseIP("104.18.2.2")}, true, false); poisoned {
			t.Fatalf("unexpected DNS poisoning on active TUN FakeIP: %q", reason)
		}
	})

	t.Run("RecentBlockedDomains deduplicates and hides domains once added to CustomProxy", func(t *testing.T) {
		srv.radar.Record(RouteRadarEntry{Domain: "alpha.example", Action: "DIRECT", SuspectedBlocked: true, Error: "reset"})
		srv.radar.Record(RouteRadarEntry{Domain: "beta.example", Action: "DIRECT", SuspectedBlocked: false})
		srv.radar.Record(RouteRadarEntry{Domain: "alpha.example", Action: "DIRECT", SuspectedBlocked: true, Error: "reset"})
		srv.radar.Record(RouteRadarEntry{Domain: "gamma.example", Action: "DIRECT", SuspectedBlocked: true, Error: "timeout"})

		got := srv.RecentBlockedDomains(3)
		if len(got) != 2 || got[0].Domain != "gamma.example" || got[1].Domain != "alpha.example" {
			t.Fatalf("unexpected RecentBlockedDomains: %+v", got)
		}

		// Adding gamma.example to custom proxy domains removes it immediately from pending blocked list.
		srv.ApplyRuntimeSettingsStruct(RuntimeSettingsUpdate{CustomDomains: []string{"gamma.example"}})
		gotAfter := srv.RecentBlockedDomains(3)
		if len(gotAfter) != 1 || gotAfter[0].Domain != "alpha.example" {
			t.Fatalf("expected gamma.example filtered once routed PROXY, got %+v", gotAfter)
		}
	})
}
