package main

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
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func buildMockDoHServer(t *testing.T, ipByHost map[string]net.IP) (*httptest.Server, *DohResolver) {
	t.Helper()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, err := io.ReadAll(r.Body)
		if err != nil || len(raw) < 12 {
			http.Error(w, "bad dns query", http.StatusBadRequest)
			return
		}
		qname, _, ok := parseDNSQuestionForTest(raw)
		if !ok {
			http.Error(w, "bad qname", http.StatusBadRequest)
			return
		}
		ip, found := ipByHost[strings.ToLower(strings.TrimSuffix(qname, "."))]
		resp := buildDNSAResponseForTest(raw, ip, found)
		w.Header().Set("Content-Type", "application/dns-message")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(resp)
	}))
	t.Cleanup(srv.Close)

	tlsCfg := srv.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
	resolver := NewDohResolver([]DohEndpoint{{URL: srv.URL + "/dns-query", ServerName: "127.0.0.1"}}, tlsCfg)
	return srv, resolver
}

func parseDNSQuestionForTest(pkt []byte) (string, uint16, bool) {
	if len(pkt) < 13 {
		return "", 0, false
	}
	off := 12
	var labels []string
	for off < len(pkt) {
		l := int(pkt[off])
		off++
		if l == 0 {
			break
		}
		if off+l > len(pkt) {
			return "", 0, false
		}
		labels = append(labels, string(pkt[off:off+l]))
		off += l
	}
	if off+4 > len(pkt) {
		return "", 0, false
	}
	qtype := binary.BigEndian.Uint16(pkt[off : off+2])
	return strings.Join(labels, "."), qtype, true
}

func buildDNSAResponseForTest(req []byte, ip net.IP, found bool) []byte {
	// Echo header + question section, set QR=1, RCODE=0 or 3 (NXDOMAIN), ANCOUNT=1 if found.
	qEnd := 12
	for qEnd < len(req) {
		l := int(req[qEnd])
		qEnd++
		if l == 0 {
			break
		}
		qEnd += l
	}
	if qEnd+4 <= len(req) {
		qEnd += 4
	} else {
		qEnd = len(req)
	}
	hdr := make([]byte, 12)
	copy(hdr, req[:12])
	hdr[2] = 0x81
	hdr[3] = 0x80
	binary.BigEndian.PutUint16(hdr[4:6], 1) // QDCOUNT
	binary.BigEndian.PutUint16(hdr[8:10], 0)
	binary.BigEndian.PutUint16(hdr[10:12], 0)
	if !found || ip == nil || ip.To4() == nil {
		hdr[3] = 0x83 // NXDOMAIN
		binary.BigEndian.PutUint16(hdr[6:8], 0)
		return append(hdr, req[12:qEnd]...)
	}
	binary.BigEndian.PutUint16(hdr[6:8], 1)
	out := make([]byte, 0, qEnd+16)
	out = append(out, hdr...)
	out = append(out, req[12:qEnd]...)
	v4 := ip.To4()
	out = append(out,
		0xC0, 0x0C, // Name ptr to offset 12
		0x00, 0x01, // TYPE A
		0x00, 0x01, // CLASS IN
		0x00, 0x00, 0x00, 0x3C, // TTL 60
		0x00, 0x04, // RDLENGTH 4
		v4[0], v4[1], v4[2], v4[3],
	)
	return out
}

func TestV4RunXRayFastModeHTTPAndStatusFields(t *testing.T) {
	t.Setenv("PIXEL_TEST_LOCAL_SANDBOX", "1")

	cfg := DefaultEngineConfig()
	cfg.HTTPPort = 0
	cfg.SOCKSPort = 0
	cfg.ActiveNode = NodeConfig{Name: "Test-NL", Host: "127.0.0.1", Port: 1, SNI: "127.0.0.1"}

	mux := NewMuxManager(cfg, nil)
	defer mux.Close()
	mux.clockOffset.Store(123)

	srv := NewLocalProxyServer(LocalProxyOptions{
		Config:     cfg,
		Mux:        mux,
		LocalToken: "diag3-tok",
	})
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	baseURL := "http://" + srv.HTTPAddr()

	// 1. Extended /__pixelcore/v4/status fields
	reqSt, _ := http.NewRequest(http.MethodGet, baseURL+"/__pixelcore/v4/status", nil)
	reqSt.Header.Set("X-Pixel-Local-Token", "diag3-tok")
	respSt, err := (&http.Client{Timeout: 2 * time.Second}).Do(reqSt)
	if err != nil {
		t.Fatalf("GET status: %v", err)
	}
	var statusBody map[string]any
	_ = json.NewDecoder(respSt.Body).Decode(&statusBody)
	_ = respSt.Body.Close()
	if respSt.StatusCode != http.StatusOK {
		t.Fatalf("status code = %d", respSt.StatusCode)
	}
	if _, ok := statusBody["is_elevated"].(bool); !ok {
		t.Fatalf("expected bool is_elevated in v4 status, got %T (%v)", statusBody["is_elevated"], statusBody["is_elevated"])
	}
	if _, ok := statusBody["tun_last_error"].(string); !ok {
		t.Fatalf("expected string tun_last_error in v4 status, got %T (%v)", statusBody["tun_last_error"], statusBody["tun_last_error"])
	}
	if statusBody["clock_offset_sec"] != float64(123) {
		t.Fatalf("clock_offset_sec = %v, want 123", statusBody["clock_offset_sec"])
	}

	// 2. GET and POST /__pixelcore/v4/run-xray?fast=1 finish < 1.5s and skip TSPU
	for _, method := range []string{http.MethodGet, http.MethodPost} {
		t0 := time.Now()
		req, _ := http.NewRequest(method, baseURL+"/__pixelcore/v4/run-xray?fast=1", nil)
		req.Header.Set("X-Pixel-Local-Token", "diag3-tok")
		resp, err := (&http.Client{Timeout: 3 * time.Second}).Do(req)
		if err != nil {
			t.Fatalf("%s run-xray?fast=1: %v", method, err)
		}
		var rep XRayReport
		_ = json.NewDecoder(resp.Body).Decode(&rep)
		_ = resp.Body.Close()
		elapsed := time.Since(t0)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("%s run-xray?fast=1 status=%d", method, resp.StatusCode)
		}
		if elapsed >= 1500*time.Millisecond {
			t.Fatalf("%s run-xray?fast=1 elapsed %v >= 1.5s", method, elapsed)
		}
		if len(rep.Cards) != 6 {
			t.Fatalf("%s expected 6 cards, got %d", method, len(rep.Cards))
		}
		var hasTSPU, hasUTLS, hasISP, hasIDE bool
		for _, c := range rep.Cards {
			switch c.ID {
			case "tspu_mtu":
				hasTSPU = true
				if c.Metrics["skipped"] != true {
					t.Fatalf("%s expected tspu_mtu skipped=true, got %+v", method, c)
				}
			case "utls_mitm":
				hasUTLS = true
			case "isp_hosts":
				hasISP = true
			case "ide_sockets":
				hasIDE = true
			}
		}
		if !hasTSPU || !hasUTLS || !hasISP || !hasIDE {
			t.Fatalf("%s missing expected structured cards: %+v", method, rep.Cards)
		}
	}

	// 3. fast=0 runs full mode (tspu_mtu is NOT marked skipped)
	reqFull, _ := http.NewRequest(http.MethodGet, baseURL+"/__pixelcore/v4/run-xray?fast=0", nil)
	reqFull.Header.Set("X-Pixel-Local-Token", "diag3-tok")
	ctxFull, cancelFull := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancelFull()
	reqFull = reqFull.WithContext(ctxFull)
	respFull, err := (&http.Client{Timeout: 3 * time.Second}).Do(reqFull)
	if err != nil {
		t.Fatalf("GET run-xray?fast=0: %v", err)
	}
	var repFull XRayReport
	_ = json.NewDecoder(respFull.Body).Decode(&repFull)
	_ = respFull.Body.Close()
	if respFull.StatusCode != http.StatusOK || len(repFull.Cards) != 6 {
		t.Fatalf("GET run-xray?fast=0 unexpected status=%d cards=%d", respFull.StatusCode, len(repFull.Cards))
	}
	for _, c := range repFull.Cards {
		if c.ID == "tspu_mtu" && c.Metrics["skipped"] == true {
			t.Fatalf("fast=0 must run full mode without skipping tspu_mtu: %+v", c)
		}
	}
}

func TestV4HealMCPGetReadOnlyAndPatchTiersSilentRestart(t *testing.T) {
	t.Setenv("PIXEL_TEST_LOCAL_SANDBOX", "1")

	tmpDir := t.TempDir()
	mcpCfg := filepath.Join(tmpDir, "mcp_config.json")
	origMCP := `{"mcpServers":{"srv1":{"command":"node","env":{"HTTP_PROXY":"http://127.0.0.1:29999"}}}}`
	if err := os.WriteFile(mcpCfg, []byte(origMCP), 0o600); err != nil {
		t.Fatal(err)
	}

	prevPaths := mcpHealerTestPaths
	mcpHealerTestPaths = []string{mcpCfg}
	t.Cleanup(func() { mcpHealerTestPaths = prevPaths })

	lsBin := filepath.Join(tmpDir, "language_server_test")
	if err := os.WriteFile(lsBin, []byte("hdr\x00ineligible_tiers\x00ftr"), 0o755); err != nil {
		t.Fatal(err)
	}
	var stoppedCalls atomic.Int32
	prevPatchHook := patchTiersTestOptsHook
	patchTiersTestOptsHook = func(opts *AntigravityPatchOptions) {
		opts.ExplicitPaths = []string{lsBin}
		opts.ResignFunc = func(string) error { return nil }
		opts.StopProcessesFunc = func(string) { stoppedCalls.Add(1) }
	}
	t.Cleanup(func() { patchTiersTestOptsHook = prevPatchHook })

	cfg := DefaultEngineConfig()
	cfg.HTTPPort = 0
	cfg.SOCKSPort = 0
	srv := NewLocalProxyServer(LocalProxyOptions{Config: cfg, LocalToken: "heal-tok"})
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	baseURL := "http://" + srv.HTTPAddr()

	// 1. GET /__pixelcore/v4/heal-mcp must be strictly read-only and report scanned, needing_heal, stale_port_configs
	reqGet, _ := http.NewRequest(http.MethodGet, baseURL+"/__pixelcore/v4/heal-mcp", nil)
	reqGet.Header.Set("X-Pixel-Local-Token", "heal-tok")
	respGet, err := (&http.Client{Timeout: 2 * time.Second}).Do(reqGet)
	if err != nil {
		t.Fatal(err)
	}
	var inspectOut struct {
		OK                 bool     `json:"ok"`
		ConfigsScanned     int      `json:"configs_scanned"`
		ServersNeedingHeal int      `json:"servers_needing_heal"`
		StalePortConfigs   []string `json:"stale_port_configs"`
	}
	_ = json.NewDecoder(respGet.Body).Decode(&inspectOut)
	_ = respGet.Body.Close()
	if respGet.StatusCode != http.StatusOK || !inspectOut.OK || inspectOut.ConfigsScanned != 1 || inspectOut.ServersNeedingHeal != 1 {
		t.Fatalf("unexpected GET heal-mcp: status=%d out=%+v", respGet.StatusCode, inspectOut)
	}
	if len(inspectOut.StalePortConfigs) != 1 || inspectOut.StalePortConfigs[0] != mcpCfg {
		t.Fatalf("stale_port_configs = %v, want [%s]", inspectOut.StalePortConfigs, mcpCfg)
	}
	rawAfterGet, _ := os.ReadFile(mcpCfg)
	if string(rawAfterGet) != origMCP {
		t.Fatalf("GET /heal-mcp mutated disk file: %s", string(rawAfterGet))
	}

	// 2. POST /__pixelcore/v4/heal-mcp mutates cleanly
	reqPost, _ := http.NewRequest(http.MethodPost, baseURL+"/__pixelcore/v4/heal-mcp", strings.NewReader(`{}`))
	reqPost.Header.Set("X-Pixel-Local-Token", "heal-tok")
	respPost, err := (&http.Client{Timeout: 2 * time.Second}).Do(reqPost)
	if err != nil {
		t.Fatal(err)
	}
	_ = respPost.Body.Close()
	if respPost.StatusCode != http.StatusOK {
		t.Fatalf("POST heal-mcp status=%d", respPost.StatusCode)
	}
	rawAfterPost, _ := os.ReadFile(mcpCfg)
	if !strings.Contains(string(rawAfterPost), "NODE_USE_ENV_PROXY") {
		t.Fatalf("expected POST /heal-mcp to inject NODE_USE_ENV_PROXY, got %s", string(rawAfterPost))
	}

	// 3. POST /__pixelcore/v4/patch-tiers?restart=0 patches without stopping processes
	reqSilent, _ := http.NewRequest(http.MethodPost, baseURL+"/__pixelcore/v4/patch-tiers?restart=0", nil)
	reqSilent.Header.Set("X-Pixel-Local-Token", "heal-tok")
	respSilent, err := (&http.Client{Timeout: 2 * time.Second}).Do(reqSilent)
	if err != nil {
		t.Fatal(err)
	}
	_ = respSilent.Body.Close()
	if respSilent.StatusCode != http.StatusOK || stoppedCalls.Load() != 0 {
		t.Fatalf("expected ?restart=0 not to invoke StopProcessesFunc, got status=%d stopped=%d", respSilent.StatusCode, stoppedCalls.Load())
	}

	// 4. Re-seed unpatched binary and POST /__pixelcore/v4/patch-tiers (default restart=true) -> DOES call StopProcessesFunc
	if err := os.WriteFile(lsBin, []byte("hdr\x00ineligible_tiers\x00ftr"), 0o755); err != nil {
		t.Fatal(err)
	}
	reqDefault, _ := http.NewRequest(http.MethodPost, baseURL+"/__pixelcore/v4/patch-tiers", nil)
	reqDefault.Header.Set("X-Pixel-Local-Token", "heal-tok")
	respDefault, err := (&http.Client{Timeout: 2 * time.Second}).Do(reqDefault)
	if err != nil {
		t.Fatal(err)
	}
	_ = respDefault.Body.Close()
	if respDefault.StatusCode != http.StatusOK || stoppedCalls.Load() != 1 {
		t.Fatalf("expected default POST /patch-tiers to invoke StopProcessesFunc once, got status=%d stopped=%d", respDefault.StatusCode, stoppedCalls.Load())
	}
}

func TestV4DiscoverDepsForcedTunnelFallbackWhenNotInProxy(t *testing.T) {
	t.Setenv("PIXEL_TEST_LOCAL_SANDBOX", "1")

	siteSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(`<html><head>
			<script src="https://cdn.example-blocked.org/bundle.js"></script>
			<img src="https://mc.yandex.ru/pixel.gif">
		</head></html>`))
	}))
	defer siteSrv.Close()

	cfg := DefaultEngineConfig()
	cfg.HTTPPort = 0
	cfg.SOCKSPort = 0
	cfg.V5Transports = []V5TransportEntry{{ID: "pt-mock", Carrier: "phantom-tls", Endpoint: "127.0.0.1:443", SNI: "dl.google.com", Pub: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}}

	mux := NewMuxManager(cfg, nil)
	defer mux.Close()
	var tunnelCalls atomic.Int32
	var seenRole string
	mux.mu.Lock()
	mux.insecureTest = true
	mux.pwp5FallbackOverride = func(ctx context.Context, role, targetHost string, targetPort int, initialData []byte) (net.Conn, string, error) {
		tunnelCalls.Add(1)
		seenRole = role
		c, err := (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, "tcp", siteSrv.Listener.Addr().String())
		return c, "MockTunnel", err
	}
	mux.mu.Unlock()

	// Intentionally leave resolver=nil so local 127.0.0.1 DIRECT routing would fail if used!
	srv := NewLocalProxyServer(LocalProxyOptions{
		Config:     cfg,
		Mux:        mux,
		LocalToken: "deps-fallback-tok",
	})
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	// Ensure discoverDepsTestClient is nil so real fallback path runs
	prevClient := discoverDepsTestClient
	discoverDepsTestClient = nil
	t.Cleanup(func() { discoverDepsTestClient = prevClient })

	req, _ := http.NewRequest(http.MethodGet, "http://"+srv.HTTPAddr()+"/__pixelcore/v4/discover-deps?domain=blocked-direct.example", nil)
	req.Header.Set("X-Pixel-Local-Token", "deps-fallback-tok")
	resp, err := (&http.Client{Timeout: 3 * time.Second}).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	var out struct {
		OK     bool     `json:"ok"`
		Domain string   `json:"domain"`
		Deps   []string `json:"deps"`
		Error  string   `json:"error"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&out)
	_ = resp.Body.Close()

	if resp.StatusCode != http.StatusOK || !out.OK {
		t.Fatalf("discover-deps forced tunnel failed: status=%d out=%+v", resp.StatusCode, out)
	}
	if tunnelCalls.Load() == 0 || seenRole != "media" {
		t.Fatalf("expected forced tunnel via mux media role, got calls=%d role=%q", tunnelCalls.Load(), seenRole)
	}
	if len(out.Deps) != 1 || out.Deps[0] != "cdn.example-blocked.org" {
		t.Fatalf("deps = %v, want [cdn.example-blocked.org]", out.Deps)
	}
}

func TestV4TestSiteAuthValidationSchemaAndAllVerdicts(t *testing.T) {
	t.Setenv("PIXEL_TEST_LOCAL_SANDBOX", "1")

	lockedKeys := []string{
		"ok", "domain", "final_host",
		"pac_route", "pac_rule", "pac_role",
		"tun_active", "doh_ok", "doh_ips",
		"direct_ok", "direct_status", "direct_ms", "direct_err",
		"proxy_ok", "proxy_status", "proxy_ms", "proxy_err",
		"tunnel_ok", "tunnel_status", "tunnel_ms", "tunnel_err",
		"deps", "verdict_code", "verdict_ru", "can_add_to_tunnel",
	}

	// 1. Auth, loopback, 400 validation, and ENGINE_STOPPED
	t.Run("SecurityValidationAndEngineStopped", func(t *testing.T) {
		cfg := DefaultEngineConfig()
		cfg.HTTPPort = 0
		cfg.SOCKSPort = 0
		srv := NewLocalProxyServer(LocalProxyOptions{Config: cfg, LocalToken: "ts-tok"})
		if err := srv.Start(); err != nil {
			t.Fatal(err)
		}
		defer srv.Close()
		baseURL := "http://" + srv.HTTPAddr()

		// Missing token -> 401
		rUnauth, err := (&http.Client{Timeout: 2 * time.Second}).Get(baseURL + "/__pixelcore/v4/test-site?domain=claude.ai")
		if err != nil {
			t.Fatal(err)
		}
		_ = rUnauth.Body.Close()
		if rUnauth.StatusCode != http.StatusUnauthorized {
			t.Fatalf("expected 401 without token, got %d", rUnauth.StatusCode)
		}

		// Bad Host header -> 403
		reqHost, _ := http.NewRequest(http.MethodGet, baseURL+"/__pixelcore/v4/test-site?domain=claude.ai", nil)
		reqHost.Host = "evil.example:17890"
		reqHost.Header.Set("X-Pixel-Local-Token", "ts-tok")
		rHost, err := (&http.Client{Timeout: 2 * time.Second}).Do(reqHost)
		if err != nil {
			t.Fatal(err)
		}
		_ = rHost.Body.Close()
		if rHost.StatusCode != http.StatusForbidden {
			t.Fatalf("expected 403 for non-loopback Host, got %d", rHost.StatusCode)
		}

		// Invalid domains -> 400
		for _, bad := range []string{"", "localhost", "127.0.0.1", "192.168.1.5", "notadomain", "bad host!"} {
			reqBad, _ := http.NewRequest(http.MethodGet, baseURL+"/__pixelcore/v4/test-site?domain="+bad, nil)
			reqBad.Header.Set("X-Pixel-Local-Token", "ts-tok")
			rBad, err := (&http.Client{Timeout: 2 * time.Second}).Do(reqBad)
			if err != nil {
				t.Fatal(err)
			}
			_ = rBad.Body.Close()
			if rBad.StatusCode != http.StatusBadRequest {
				t.Fatalf("domain=%q status=%d, want 400", bad, rBad.StatusCode)
			}
		}

		// ENGINE_STOPPED with nil mux + locked JSON keys check
		reqStop, _ := http.NewRequest(http.MethodGet, baseURL+"/__pixelcore/v4/test-site?domain=https://Claude.AI:443/chat", nil)
		reqStop.Header.Set("X-Pixel-Local-Token", "ts-tok")
		rStop, err := (&http.Client{Timeout: 3 * time.Second}).Do(reqStop)
		if err != nil {
			t.Fatal(err)
		}
		var doc map[string]any
		_ = json.NewDecoder(rStop.Body).Decode(&doc)
		_ = rStop.Body.Close()
		if rStop.StatusCode != http.StatusOK {
			t.Fatalf("stopped engine test-site status=%d", rStop.StatusCode)
		}
		for _, k := range lockedKeys {
			if _, exists := doc[k]; !exists {
				t.Fatalf("missing locked JSON key %q in test-site response: %+v", k, doc)
			}
		}
		if doc["domain"] != "claude.ai" || doc["verdict_code"] != "ENGINE_STOPPED" || doc["can_add_to_tunnel"] != false {
			t.Fatalf("unexpected ENGINE_STOPPED response: %+v", doc)
		}
	})

	// 2. All 6 active verdicts via offline mock transports (including redirect final_host + deps)
	t.Run("ActiveVerdictsMatrix", func(t *testing.T) {
		_, resolver := buildMockDoHServer(t, map[string]net.IP{
			"claude.ai":         net.ParseIP("104.18.1.1"),
			"youtu.be":          net.ParseIP("142.250.1.1"),
			"vk.com":            net.ParseIP("87.240.137.164"),
			"example.com":       net.ParseIP("93.184.216.34"),
			"dead-both.example": net.ParseIP("198.51.100.10"),
		})

		cfg := DefaultEngineConfig()
		cfg.HTTPPort = 0
		cfg.SOCKSPort = 0
		cfg.CustomProxy = []string{"claude.ai"}
		cfg.Categories["media"] = false

		mux := NewMuxManager(cfg, resolver)
		defer mux.Close()
		srv := NewLocalProxyServer(LocalProxyOptions{
			Config:     cfg,
			Mux:        mux,
			Resolver:   resolver,
			LocalToken: "ts-matrix-tok",
		})
		if err := srv.Start(); err != nil {
			t.Fatal(err)
		}
		defer srv.Close()

		prevD, prevP, prevT := testSiteDirectClient, testSiteProxyClient, testSiteTunnelClient
		t.Cleanup(func() {
			testSiteDirectClient, testSiteProxyClient, testSiteTunnelClient = prevD, prevP, prevT
		})

		type tc struct {
			name         string
			domain       string
			direct       roundTripFunc
			proxy        roundTripFunc
			tunnel       roundTripFunc
			wantVerdict  string
			wantCanAdd   bool
			wantFinal    string
			wantFirstDep string
			wantPACRoute string
		}

		cases := []tc{
			{
				name:   "TUNNEL_OK",
				domain: "claude.ai",
				direct: func(r *http.Request) (*http.Response, error) {
					return &http.Response{StatusCode: 403, Header: make(http.Header), Body: io.NopCloser(strings.NewReader("")), Request: r}, nil
				},
				proxy: func(r *http.Request) (*http.Response, error) {
					return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(`<script src="https://cdn.claude-assets.net/x.js"></script>`)), Request: r}, nil
				},
				wantVerdict:  "TUNNEL_OK",
				wantCanAdd:   false,
				wantFinal:    "claude.ai",
				wantFirstDep: "cdn.claude-assets.net",
				wantPACRoute: "PROXY",
			},
			{
				name:   "TUNNEL_STALLED",
				domain: "claude.ai",
				direct: func(r *http.Request) (*http.Response, error) {
					return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader("ok")), Request: r}, nil
				},
				proxy: func(r *http.Request) (*http.Response, error) {
					return nil, errors.New("mux stall")
				},
				wantVerdict:  "TUNNEL_STALLED",
				wantCanAdd:   false,
				wantFinal:    "claude.ai",
				wantPACRoute: "PROXY",
			},
			{
				name:   "NEEDS_TUNNEL_RULE_WithRedirectAndDeps",
				domain: "youtu.be",
				direct: func(r *http.Request) (*http.Response, error) {
					return nil, errors.New("i/o timeout")
				},
				proxy: func(r *http.Request) (*http.Response, error) {
					return nil, errors.New("i/o timeout")
				},
				tunnel: func(r *http.Request) (*http.Response, error) {
					redirReq := r.Clone(r.Context())
					redirReq.URL.Host = "www.youtube.com"
					return &http.Response{
						StatusCode: 200,
						Header:     make(http.Header),
						Body:       io.NopCloser(strings.NewReader(`<script src="https://i.ytimg.com/s.js"></script><script src="https://www.googletagmanager.com/gtm.js"></script>`)),
						Request:    redirReq,
					}, nil
				},
				wantVerdict:  "NEEDS_TUNNEL_RULE",
				wantCanAdd:   true,
				wantFinal:    "www.youtube.com",
				wantFirstDep: "i.ytimg.com",
				wantPACRoute: "DIRECT",
			},
			{
				name:   "NEEDS_TUNNEL_RULE_GeoBlocked403",
				domain: "example.com",
				direct: func(r *http.Request) (*http.Response, error) {
					return &http.Response{StatusCode: 403, Header: make(http.Header), Body: io.NopCloser(strings.NewReader("geo blocked")), Request: r}, nil
				},
				proxy: func(r *http.Request) (*http.Response, error) {
					return &http.Response{StatusCode: 403, Header: make(http.Header), Body: io.NopCloser(strings.NewReader("geo blocked")), Request: r}, nil
				},
				tunnel: func(r *http.Request) (*http.Response, error) {
					return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader("ok")), Request: r}, nil
				},
				wantVerdict:  "NEEDS_TUNNEL_RULE",
				wantCanAdd:   true,
				wantFinal:    "example.com",
				wantPACRoute: "DIRECT",
			},
			{
				name:   "DIRECT_OK_RU",
				domain: "vk.com",
				direct: func(r *http.Request) (*http.Response, error) {
					return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader("vk")), Request: r}, nil
				},
				proxy: func(r *http.Request) (*http.Response, error) {
					return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader("vk")), Request: r}, nil
				},
				tunnel: func(r *http.Request) (*http.Response, error) {
					return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader("vk")), Request: r}, nil
				},
				wantVerdict:  "DIRECT_OK_RU",
				wantCanAdd:   false,
				wantFinal:    "vk.com",
				wantPACRoute: "DIRECT",
			},
			{
				name:   "DIRECT_OK",
				domain: "example.com",
				direct: func(r *http.Request) (*http.Response, error) {
					return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader("ok")), Request: r}, nil
				},
				proxy: func(r *http.Request) (*http.Response, error) {
					return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader("ok")), Request: r}, nil
				},
				tunnel: func(r *http.Request) (*http.Response, error) {
					return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader("ok")), Request: r}, nil
				},
				wantVerdict:  "DIRECT_OK",
				wantCanAdd:   true,
				wantFinal:    "example.com",
				wantPACRoute: "DIRECT",
			},
			{
				name:   "SITE_UNREACHABLE_BOTH",
				domain: "dead-both.example",
				direct: func(r *http.Request) (*http.Response, error) {
					return nil, errors.New("connection refused")
				},
				proxy: func(r *http.Request) (*http.Response, error) {
					return nil, errors.New("connection refused")
				},
				tunnel: func(r *http.Request) (*http.Response, error) {
					return nil, errors.New("connection refused")
				},
				wantVerdict:  "SITE_UNREACHABLE_BOTH",
				wantCanAdd:   false,
				wantFinal:    "dead-both.example",
				wantPACRoute: "DIRECT",
			},
		}

		for _, c := range cases {
			t.Run(c.name, func(t *testing.T) {
				testSiteDirectClient = &http.Client{Transport: c.direct}
				testSiteProxyClient = &http.Client{Transport: c.proxy}
				if c.tunnel != nil {
					testSiteTunnelClient = &http.Client{Transport: c.tunnel}
				} else {
					testSiteTunnelClient = nil
				}

				req, _ := http.NewRequest(http.MethodGet, "http://"+srv.HTTPAddr()+"/__pixelcore/v4/test-site?domain="+c.domain, nil)
				req.Header.Set("X-Pixel-Local-Token", "ts-matrix-tok")
				resp, err := (&http.Client{Timeout: 4 * time.Second}).Do(req)
				if err != nil {
					t.Fatal(err)
				}
				raw, _ := io.ReadAll(resp.Body)
				_ = resp.Body.Close()
				if resp.StatusCode != http.StatusOK {
					t.Fatalf("status=%d body=%s", resp.StatusCode, string(raw))
				}

				var rawMap map[string]any
				if err := json.Unmarshal(raw, &rawMap); err != nil {
					t.Fatal(err)
				}
				for _, k := range lockedKeys {
					if _, exists := rawMap[k]; !exists {
						t.Fatalf("missing locked key %q in %s", k, string(raw))
					}
				}

				var parsed testSiteResponse
				if err := json.Unmarshal(raw, &parsed); err != nil {
					t.Fatal(err)
				}
				if !parsed.OK || !parsed.DohOK || len(parsed.DohIPs) == 0 {
					t.Fatalf("expected ok & doh_ok for %s: %+v", c.domain, parsed)
				}
				if parsed.VerdictCode != c.wantVerdict || parsed.CanAddToTunnel != c.wantCanAdd || parsed.FinalHost != c.wantFinal || parsed.PACRoute != c.wantPACRoute {
					t.Fatalf("got verdict=%q can_add=%v final=%q pac=%q; want (%q, %v, %q, %q) body=%s",
						parsed.VerdictCode, parsed.CanAddToTunnel, parsed.FinalHost, parsed.PACRoute,
						c.wantVerdict, c.wantCanAdd, c.wantFinal, c.wantPACRoute, string(raw))
				}
				if c.wantFirstDep != "" && (len(parsed.Deps) == 0 || parsed.Deps[0] != c.wantFirstDep) {
					t.Fatalf("deps = %v, want first %q", parsed.Deps, c.wantFirstDep)
				}
			})
		}
	})

	// 3. End-to-end real LocalProxyServer + MuxManager forced tunnel + local httptest.NewTLSServer (zero probe mocks!)
	t.Run("RealMuxAndLocalProxyEndToEnd", func(t *testing.T) {
		targetSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte(`<html><script src="https://cdn.e2e-test.org/app.js"></script></html>`))
		}))
		defer targetSrv.Close()

		// DoH maps domain to unreachable local port 1 for direct probe, while mux dials targetSrv!
		_, resolver := buildMockDoHServer(t, map[string]net.IP{
			"blocked-e2e.example": net.ParseIP("127.0.0.1"),
		})
		cfg := DefaultEngineConfig()
		cfg.HTTPPort = 0
		cfg.SOCKSPort = 0
		cfg.V5Transports = []V5TransportEntry{{ID: "pt-e2e", Carrier: "phantom-tls", Endpoint: "127.0.0.1:443", SNI: "dl.google.com", Pub: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}}

		mux := NewMuxManager(cfg, resolver)
		defer mux.Close()
		mux.mu.Lock()
		mux.insecureTest = true
		mux.pwp5FallbackOverride = func(ctx context.Context, role, targetHost string, targetPort int, initialData []byte) (net.Conn, string, error) {
			c, err := (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, "tcp", targetSrv.Listener.Addr().String())
			return c, "E2ETunnel", err
		}
		mux.mu.Unlock()

		srv := NewLocalProxyServer(LocalProxyOptions{
			Config:     cfg,
			Mux:        mux,
			Resolver:   resolver,
			LocalToken: "e2e-tok",
		})
		if err := srv.Start(); err != nil {
			t.Fatal(err)
		}
		defer srv.Close()

		// Override only direct client to simulate TSPU timeout on direct while proxy and forced-tunnel run real!
		prevD, prevP, prevT := testSiteDirectClient, testSiteProxyClient, testSiteTunnelClient
		testSiteDirectClient = &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			return nil, errors.New("tspu direct timeout")
		})}
		testSiteProxyClient = nil
		testSiteTunnelClient = nil
		t.Cleanup(func() {
			testSiteDirectClient, testSiteProxyClient, testSiteTunnelClient = prevD, prevP, prevT
		})

		req, _ := http.NewRequest(http.MethodGet, "http://"+srv.HTTPAddr()+"/__pixelcore/v4/test-site?domain=blocked-e2e.example", nil)
		req.Header.Set("X-Pixel-Local-Token", "e2e-tok")
		resp, err := (&http.Client{Timeout: 5 * time.Second}).Do(req)
		if err != nil {
			t.Fatal(err)
		}
		var out testSiteResponse
		_ = json.NewDecoder(resp.Body).Decode(&out)
		_ = resp.Body.Close()

		if resp.StatusCode != http.StatusOK || out.VerdictCode != "NEEDS_TUNNEL_RULE" || !out.TunnelOK || !out.CanAddToTunnel {
			t.Fatalf("unexpected real E2E test-site result: status=%d out=%+v", resp.StatusCode, out)
		}
		if len(out.Deps) != 1 || out.Deps[0] != "cdn.e2e-test.org" {
			t.Fatalf("expected cdn.e2e-test.org dep from real forced tunnel, got %v", out.Deps)
		}
	})
}
