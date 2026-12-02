package main

import (
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func gfEvalPoly(cw []byte, x byte) byte {
	var acc byte
	for _, c := range cw {
		acc = gfMul(acc, x) ^ c
	}
	return acc
}

func TestEncodeQRByteL_VersionsAndReedSolomonSyndrome(t *testing.T) {
	if got := qrFormatCodeL(0); got != 0x77C4 {
		t.Fatalf("qrFormatCodeL(0) = 0x%04X, want 0x77C4", got)
	}

	cases := []struct {
		url      string
		wantSize int
	}{
		{"http://10.0.0.2", 21},
		{"http://192.168.1.10:17890/lan", 25},
		{"http://192.168.100.254:17890/lan-setup", 29},
		{"http://192.168.100.254:17890/lan-setup?mode=smart&port=17890&v=310", 33},
		{"http://192.168.100.254:17890/lan-setup?mode=smart&port=17890&note=v310-long-payload-test-90bytes", 37},
	}

	for _, tc := range cases {
		spec, allCW, err := EncodeQRCodeWords(tc.url)
		if err != nil {
			t.Fatalf("EncodeQRCodeWords(%q): %v", tc.url, err)
		}
		if spec.size != tc.wantSize {
			t.Fatalf("EncodeQRCodeWords(%q) size = %d, want %d", tc.url, spec.size, tc.wantSize)
		}
		for i := 0; i < spec.ecCW; i++ {
			if syn := gfEvalPoly(allCW, gfExp[i]); syn != 0 {
				t.Fatalf("QR Reed-Solomon syndrome != 0 at root %d for %q: got %d", i, tc.url, syn)
			}
		}

		sz, bits, err := EncodeQRByteL(tc.url)
		if err != nil {
			t.Fatalf("EncodeQRByteL(%q): %v", tc.url, err)
		}
		if sz != tc.wantSize || len(bits) != sz*sz {
			t.Fatalf("EncodeQRByteL(%q) got sz=%d len=%d", tc.url, sz, len(bits))
		}
		at := func(r, c int) byte { return bits[r*sz+c] }

		// Top-left, top-right, bottom-left 7x7 finders: center 3x3 '1', ring '0', border '1'
		for _, tl := range [][2]int{{0, 0}, {0, sz - 7}, {sz - 7, 0}} {
			r0, c0 := tl[0], tl[1]
			if at(r0+3, c0+3) != '1' || at(r0+2, c0+2) != '1' || at(r0, c0) != '1' || at(r0+1, c0+1) != '0' {
				t.Fatalf("invalid finder pattern at (%d,%d) for %q", r0, c0, tc.url)
			}
		}
		if at(7, 0) != '0' || at(0, 7) != '0' {
			t.Fatalf("expected white separator around top-left finder")
		}
		// Timing pattern alternating on row 6
		for col := 8; col < sz-8; col++ {
			want := byte('0')
			if col%2 == 0 {
				want = '1'
			}
			if at(6, col) != want || at(col, 6) != want {
				t.Fatalf("invalid timing module at %d for %q", col, tc.url)
			}
		}
		// Mandatory dark module
		if at(4*spec.version+9, 8) != '1' {
			t.Fatalf("missing dark module for version %d", spec.version)
		}
	}

	if _, _, err := EncodeQRByteL(strings.Repeat("x", 120)); err == nil {
		t.Fatal("expected oversized payload to fail cleanly")
	}
}

func TestLANShareSecurityHTMLAndV4Status(t *testing.T) {
	if !isVirtualOrTunnelAdapterName("vEthernet (WSL)") ||
		!isVirtualOrTunnelAdapterName("Rust Wintun Tunnel #2") ||
		!isVirtualOrTunnelAdapterName("Radmin VPN Ethernet Adapter") {
		t.Fatal("expected virtual/VPN adapter names to be excluded from LAN discovery")
	}
	if isVirtualOrTunnelAdapterName("Беспроводная сеть") || isVirtualOrTunnelAdapterName("Ethernet") {
		t.Fatal("expected physical LAN adapter names to be allowed")
	}

	_, lanNet, _ := net.ParseCIDR("192.168.50.0/24")
	if !isLANClientAllowed(&net.TCPAddr{IP: net.ParseIP("192.168.50.77"), Port: 12345}, lanNet) {
		t.Fatal("expected same-subnet client IP to be allowed")
	}
	if isLANClientAllowed(&net.TCPAddr{IP: net.ParseIP("192.168.51.77"), Port: 12345}, lanNet) {
		t.Fatal("expected different-subnet IP to be rejected")
	}

	cfg := DefaultEngineConfig()
	cfg.HTTPPort = 17890
	cfg.SOCKSPort = 17891
	cfg.EnableLANSharing = true
	cfg.LANProxyAll = false
	cfg.RebuildEffectiveRules()

	srv := NewLocalProxyServer(LocalProxyOptions{
		Config:     cfg,
		LocalToken: "test-tok-lan",
	})
	srv.mu.Lock()
	srv.lanShareIP = "192.168.50.10"
	srv.lanShareNet = lanNet
	srv.lanHTTPPort = 17890
	srv.lanSOCKSPort = 17891
	srv.mu.Unlock()

	if err := srv.BindLANShareOnIP("127.0.0.1", nil, 17890, 17891); err == nil {
		t.Fatal("expected BindLANShareOnIP to reject non-RFC1918 loopback address")
	}

	// 1. Out-of-subnet HTTP request on LAN listener -> 403
	reqBadSubnet := httptest.NewRequest(http.MethodGet, "/lan-setup", nil)
	reqBadSubnet.RemoteAddr = "10.9.9.9:55555"
	rrBadSubnet := httptest.NewRecorder()
	srv.serveProxyHTTP(rrBadSubnet, reqBadSubnet, originLAN)
	if rrBadSubnet.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for out-of-subnet LAN client, got %d", rrBadSubnet.Code)
	}

	// 2. Same-subnet LAN client blocked from /__pixelcore/* and /ui
	for _, blockedPath := range []string{"/__pixelcore/v4/status", "/ui", "/ui/index.html"} {
		req := httptest.NewRequest(http.MethodGet, blockedPath, nil)
		req.RemoteAddr = "192.168.50.25:51234"
		rr := httptest.NewRecorder()
		srv.serveProxyHTTP(rr, req, originLAN)
		if rr.Code != http.StatusForbidden {
			t.Fatalf("expected 403 on LAN %s, got %d", blockedPath, rr.Code)
		}
	}

	// 3. Same-subnet LAN client blocked from SSRF targets
	for _, ssrfHost := range []string{"127.0.0.1:17890", "192.168.50.1:80", "localhost:8080", "169.254.169.254:80"} {
		req := httptest.NewRequest(http.MethodConnect, "http://"+ssrfHost, nil)
		req.Host = ssrfHost
		req.RemoteAddr = "192.168.50.25:51234"
		rr := httptest.NewRecorder()
		srv.serveProxyHTTP(rr, req, originLAN)
		if rr.Code != http.StatusForbidden {
			t.Fatalf("expected 403 SSRF block for CONNECT %s on LAN, got %d", ssrfHost, rr.Code)
		}
	}

	// 4. Same-subnet GET /lan-setup -> 200 HTML with color-scheme + HTTP clipboard fallback + LAN IP
	reqPage := httptest.NewRequest(http.MethodGet, "/lan-setup", nil)
	reqPage.RemoteAddr = "192.168.50.25:51234"
	rrPage := httptest.NewRecorder()
	srv.serveProxyHTTP(rrPage, reqPage, originLAN)
	if rrPage.Code != http.StatusOK {
		t.Fatalf("GET /lan-setup code = %d, want 200", rrPage.Code)
	}
	htmlBody := rrPage.Body.String()
	for _, want := range []string{
		`<meta name="color-scheme" content="light dark">`,
		`color-scheme:light dark`,
		`execCommand("copy")`,
		`192.168.50.10`,
		`17890`,
	} {
		if !strings.Contains(htmlBody, want) {
			t.Fatalf("/lan-setup HTML missing %q", want)
		}
	}

	// 5. GET /proxy.pac on LAN in smart vs proxy-all mode
	reqPAC := httptest.NewRequest(http.MethodGet, "/proxy.pac", nil)
	reqPAC.RemoteAddr = "192.168.50.25:51234"
	rrPAC := httptest.NewRecorder()
	srv.serveProxyHTTP(rrPAC, reqPAC, originLAN)
	if rrPAC.Code != http.StatusOK || !strings.Contains(rrPAC.Body.String(), "PROXY 192.168.50.10:17890") {
		t.Fatalf("expected LAN PAC to use 192.168.50.10:17890, got code=%d", rrPAC.Code)
	}

	// 6. writeV4Status includes LAN URL & QR bits
	rrStatus := httptest.NewRecorder()
	srv.writeV4Status(rrStatus)
	var st map[string]any
	if err := json.Unmarshal(rrStatus.Body.Bytes(), &st); err != nil {
		t.Fatalf("unmarshal status: %v", err)
	}
	if st["lan_sharing"] != true || st["lan_ip"] != "192.168.50.10" {
		t.Fatalf("unexpected lan status fields: %+v", st)
	}
	qrSz, _ := st["lan_qr_size"].(float64)
	qrBits, _ := st["lan_qr_bits"].(string)
	if int(qrSz) < 21 || len(qrBits) != int(qrSz)*int(qrSz) {
		t.Fatalf("invalid status QR: size=%v len=%d", st["lan_qr_size"], len(qrBits))
	}
}

func TestSpeedtestEndpointOfflineAndBlockedRadarSignal(t *testing.T) {
	cfg := DefaultEngineConfig()
	srv := NewLocalProxyServer(LocalProxyOptions{Config: cfg, LocalToken: "tok"})

	// Stopped mux returns friendly Russian stopped status without error HTTP 500
	reqStop := httptest.NewRequest(http.MethodPost, "/__pixelcore/v4/speedtest", nil)
	rrStop := httptest.NewRecorder()
	srv.handleSpeedtest(rrStop, reqStop)
	var stopOut map[string]any
	if err := json.Unmarshal(rrStop.Body.Bytes(), &stopOut); err != nil {
		t.Fatalf("speedtest stopped json: %v", err)
	}
	if stopOut["ok"] != false || stopOut["error"] != "engine_stopped" {
		t.Fatalf("expected engine_stopped when mux is nil, got %+v", stopOut)
	}

	// Working local httptest payload -> measures speed & returns grade/verdict
	payload := strings.Repeat("A", 512*1024)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(payload))
	}))
	defer ts.Close()

	srv.speedtestClient = ts.Client()
	srv.speedtestURL = ts.URL

	reqRun := httptest.NewRequest(http.MethodPost, "/__pixelcore/v4/speedtest?bytes=524288", nil)
	rrRun := httptest.NewRecorder()
	srv.handleSpeedtest(rrRun, reqRun)
	var runOut map[string]any
	if err := json.Unmarshal(rrRun.Body.Bytes(), &runOut); err != nil {
		t.Fatalf("speedtest run json: %v", err)
	}
	if runOut["ok"] != true {
		t.Fatalf("expected speedtest ok=true, got %+v", runOut)
	}
	if mbps, _ := runOut["download_mbps"].(float64); mbps <= 0 {
		t.Fatalf("expected positive download_mbps, got %+v", runOut)
	}

	// Suspected-block error filtering & RouteRadar.MarkBlocked
	if !isSuspectedBlockError("DIRECT", "nicnames.com", "read tcp: wsarecv: connection reset by peer") {
		t.Fatal("expected foreign DIRECT reset to be flagged suspected_blocked")
	}
	if isSuspectedBlockError("DIRECT", "gosuslugi.ru", "connection reset by peer") {
		t.Fatal("expected .ru domain not to be flagged suspected_blocked")
	}
	if isSuspectedBlockError("DIRECT", "www.google-analytics.com", "EOF") {
		t.Fatal("expected telemetry domain not to be flagged suspected_blocked")
	}
	if isSuspectedBlockError("PROXY", "youtube.com", "connection reset") {
		t.Fatal("expected PROXY domain not to be flagged suspected_blocked")
	}

	seq := srv.radar.Record(RouteRadarEntry{
		Domain: "nicnames.com",
		Proto:  "CONNECT",
		Action: "DIRECT",
	})
	srv.radar.MarkBlocked(seq, "EOF")
	entries := srv.radar.List(5)
	if len(entries) != 1 || !entries[0].SuspectedBlocked || entries[0].Error != "EOF" {
		t.Fatalf("expected MarkBlocked to persist on radar entry, got %+v", entries)
	}
}
