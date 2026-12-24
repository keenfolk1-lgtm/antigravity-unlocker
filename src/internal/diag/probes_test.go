package diag

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestHTTPGetDirectNoProxyIgnoresEnvProxy(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("203.0.113.42\n"))
	}))
	defer ts.Close()

	// Point env proxy to an invalid address to prove Proxy: nil bypasses proxy settings.
	t.Setenv("HTTP_PROXY", "http://127.0.0.1:1")
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:1")

	ipStr, _, err := httpGetDirectNoProxy(t.Context(), ts.URL, 2*time.Second)
	if err != nil {
		t.Fatalf("httpGetDirectNoProxy failed despite direct server: %v", err)
	}
	if ipStr != "203.0.113.42" {
		t.Fatalf("expected 203.0.113.42, got %q", ipStr)
	}
}

func TestRunProbesAndCausalityHonestTUNL3(t *testing.T) {
	t.Setenv("PIXEL_TEST_LOCAL_SANDBOX", "1")

	tests := []struct {
		name          string
		snap          SignalSnapshot
		wantCause     string
		wantSeverity  string
		wantNodeState string
		wantSubstr    string
	}{
		{
			name: "healthy active TUN shows adapter and direct IP",
			snap: SignalSnapshot{
				InternetReachable: true,
				PACReachable:      true,
				PACPort:           17900,
				EngineState:       "connected",
				Mode:              "tun",
				TUNActive:         true,
				TUNAdapterName:    "PixelTunnel v4",
				TUNAdapterUp:      true,
				TUNProbeRan:       true,
				IsElevated:        true,
				TUNDirectIP:       "198.51.100.77",
				TUNDirectIPLatMs:  42,
			},
			wantCause:     "OK_HEALTHY",
			wantSeverity:  "ok",
			wantNodeState: "ok",
			wantSubstr:    "198.51.100.77",
		},
		{
			name: "TUN inactive without elevation reports CAUSE_TUN_ADMIN_REQUIRED",
			snap: SignalSnapshot{
				InternetReachable: true,
				PACReachable:      true,
				PACPort:           17900,
				EngineState:       "connected",
				Mode:              "tun",
				TUNActive:         false,
				TUNAdapterName:    "PixelTunnel v4",
				IsElevated:        false,
			},
			wantCause:     "CAUSE_TUN_ADMIN_REQUIRED",
			wantSeverity:  "critical",
			wantNodeState: "fail",
			wantSubstr:    "UAC",
		},
		{
			name: "TUN inactive with elevation reports CAUSE_TUN_INACTIVE",
			snap: SignalSnapshot{
				InternetReachable: true,
				PACReachable:      true,
				PACPort:           17900,
				EngineState:       "connected",
				Mode:              "tun",
				TUNActive:         false,
				TUNAdapterName:    "PixelTunnel v4",
				IsElevated:        true,
				TUNLastError:      "WintunStartSession failed",
			},
			wantCause:     "CAUSE_TUN_INACTIVE",
			wantSeverity:  "critical",
			wantNodeState: "fail",
			wantSubstr:    "WintunStartSession failed",
		},
		{
			name: "TUN active but OS adapter missing reports CAUSE_TUN_ADAPTER_DOWN",
			snap: SignalSnapshot{
				InternetReachable: true,
				PACReachable:      true,
				PACPort:           17900,
				EngineState:       "connected",
				Mode:              "tun",
				TUNActive:         true,
				TUNAdapterName:    "PixelTunnel v4",
				TUNProbeRan:       true,
				TUNAdapterUp:      false,
				IsElevated:        true,
			},
			wantCause:     "CAUSE_TUN_ADAPTER_DOWN",
			wantSeverity:  "critical",
			wantNodeState: "fail",
			wantSubstr:    "PixelTunnel v4",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			rep := EvaluateCausality(tc.snap)
			if rep.RootCauseID != tc.wantCause || rep.Severity != tc.wantSeverity {
				t.Fatalf("got cause=%q severity=%q, want %q/%q", rep.RootCauseID, rep.Severity, tc.wantCause, tc.wantSeverity)
			}
			if len(rep.Nodes) != 5 || rep.Nodes[2].ID != "tun" || rep.Nodes[2].State != tc.wantNodeState {
				t.Fatalf("unexpected TUN node at index 2: %+v", rep.Nodes)
			}
			if !strings.Contains(rep.Nodes[2].Summary, tc.wantSubstr) {
				t.Fatalf("expected TUN node summary %q to contain %q", rep.Nodes[2].Summary, tc.wantSubstr)
			}
		})
	}

	t.Run("RunProbes sandbox TUN mode populates TUN node and report", func(t *testing.T) {
		rep := RunProbes(t.Context(), ProbeInputs{
			EngineState:    "connected",
			Mode:           "tun",
			TUNActive:      true,
			TUNAdapterName: "PixelTunnel v4",
			IsElevated:     true,
		})
		if len(rep.Nodes) != 5 || rep.Nodes[2].ID != "tun" || rep.Nodes[2].State != "ok" {
			t.Fatalf("unexpected RunProbes TUN nodes: %+v", rep.Nodes)
		}
		if !strings.Contains(rep.PlainReport, "TUN: active=true | adapter=PixelTunnel v4 | os_up=true | elevated=true | direct_ip=sandbox") {
			t.Fatalf("unexpected PlainReport:\n%s", rep.PlainReport)
		}
	})
}

func TestScanAntigravityLogsDirForIneligibleTiers(t *testing.T) {
	now := time.Now()

	t.Run("Antigravity 2.0 top-level language_server.log alongside newer main.log", func(t *testing.T) {
		logsDir := t.TempDir()
		lsLog := filepath.Join(logsDir, "language_server.log")
		mainLog := filepath.Join(logsDir, "main.log")
		if err := os.WriteFile(lsLog, []byte("WARN rpc error: ineligible_tiers=[FREE] and ineligibleTiers\n"), 0o600); err != nil {
			t.Fatalf("write language_server.log: %v", err)
		}
		if err := os.WriteFile(mainLog, []byte("INFO startup ok\n"), 0o600); err != nil {
			t.Fatalf("write main.log: %v", err)
		}
		_ = os.Chtimes(lsLog, now.Add(-2*time.Minute), now.Add(-2*time.Minute))
		_ = os.Chtimes(mainLog, now.Add(-1*time.Minute), now.Add(-1*time.Minute))

		got := scanAntigravityLogsDirForIneligibleTiers(logsDir, now)
		if got != 2 {
			t.Fatalf("expected 2 ineligible_tiers hits from top-level language_server.log, got %d", got)
		}
	})

	t.Run("Legacy nested subdirectory logs are still scanned", func(t *testing.T) {
		logsDir := t.TempDir()
		nestedDir := filepath.Join(logsDir, "20261210T100000", "window1", "exthost")
		if err := os.MkdirAll(nestedDir, 0o755); err != nil {
			t.Fatalf("mkdir nested: %v", err)
		}
		nestedLog := filepath.Join(nestedDir, "antigravity.log")
		if err := os.WriteFile(nestedLog, []byte("ERR ineligible tier detected\n"), 0o600); err != nil {
			t.Fatalf("write nested log: %v", err)
		}
		got := scanAntigravityLogsDirForIneligibleTiers(logsDir, now)
		if got != 1 {
			t.Fatalf("expected 1 hit from legacy nested log, got %d", got)
		}
	})

	t.Run("Stale logs older than 24h and head beyond 64KB tail are ignored", func(t *testing.T) {
		logsDir := t.TempDir()
		staleLog := filepath.Join(logsDir, "old.log")
		if err := os.WriteFile(staleLog, []byte("ineligible_tiers\n"), 0o600); err != nil {
			t.Fatalf("write stale log: %v", err)
		}
		oldTime := now.Add(-25 * time.Hour)
		_ = os.Chtimes(staleLog, oldTime, oldTime)

		bigLog := filepath.Join(logsDir, "language_server.log")
		head := "ineligible_tiers\n" + strings.Repeat("x", 70*1024)
		if err := os.WriteFile(bigLog, []byte(head), 0o600); err != nil {
			t.Fatalf("write big log: %v", err)
		}
		if got := scanAntigravityLogsDirForIneligibleTiers(logsDir, now); got != 0 {
			t.Fatalf("expected 0 hits for stale/out-of-tail logs, got %d", got)
		}
	})
}

func TestParseGoogleTermsCountryVersionAndBlocked(t *testing.T) {
	tests := []struct {
		name        string
		html        string
		wantCountry string
		wantOK      bool
		wantBlocked bool
	}{
		{
			name:        "plain Russia",
			html:        `<html><body><p>Country version: Russia</p></body></html>`,
			wantCountry: "Russia",
			wantOK:      true,
			wantBlocked: true,
		},
		{
			name:        "span wrapped Russia",
			html:        `<div>Country version: <span class="country">Russia</span></div>`,
			wantCountry: "Russia",
			wantOK:      true,
			wantBlocked: true,
		},
		{
			name:        "nbsp and tag separated Belarus",
			html:        `<strong>Country version:</strong>&nbsp;<span id="cv">Belarus</span>`,
			wantCountry: "Belarus",
			wantOK:      true,
			wantBlocked: true,
		},
		{
			name:        "multiline div split Russian Federation",
			html:        "<div>Country version:</div>\n  <div>Russian Federation</div>",
			wantCountry: "Russian Federation",
			wantOK:      true,
			wantBlocked: true,
		},
		{
			name:        "clean Sweden",
			html:        `<p>Country version: Sweden</p>`,
			wantCountry: "Sweden",
			wantOK:      true,
			wantBlocked: false,
		},
		{
			name:        "clean Netherlands with entity",
			html:        `<span>Country version:</span>&#160;<span>Netherlands</span>`,
			wantCountry: "Netherlands",
			wantOK:      true,
			wantBlocked: false,
		},
		{
			name:        "prose mention without colon ignored before real marker",
			html:        `<p>Your Country version determines which affiliate serves you.</p><p>Country version: United States</p>`,
			wantCountry: "United States",
			wantOK:      true,
			wantBlocked: false,
		},
		{
			name:        "multi-span Hong Kong SAR blocked",
			html:        `<p>Country version: <span>Hong</span> <span>Kong</span> <span>SAR</span></p>`,
			wantCountry: "Hong Kong SAR",
			wantOK:      true,
			wantBlocked: true,
		},
		{
			name:        "Taiwan Republic of China not blocked",
			html:        `<p>Country version: Republic of China (Taiwan)</p>`,
			wantCountry: "Republic of China (Taiwan)",
			wantOK:      true,
			wantBlocked: false,
		},
		{
			name:        "script JSON placeholder skipped before real DOM Russia marker",
			html:        `<script>window.__cfg={"lbl":"Country version: placeholder"};</script><p>Country version: <span>Russia</span></p>`,
			wantCountry: "Russia",
			wantOK:      true,
			wantBlocked: true,
		},
		{
			name:        "UTF-8 multi-byte padding inside 256-rune window stays valid",
			html:        `<p>Country version: ` + strings.Repeat("Ж", 240) + `</p><p>Country version: Sweden</p>`,
			wantCountry: "Sweden",
			wantOK:      true,
			wantBlocked: false,
		},
		{
			name:        "missing marker",
			html:        `<html><body><h1>Before you continue to Google</h1></body></html>`,
			wantCountry: "",
			wantOK:      false,
			wantBlocked: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			country, ok := parseGoogleTermsCountryVersion(tt.html)
			if ok != tt.wantOK || country != tt.wantCountry {
				t.Fatalf("parseGoogleTermsCountryVersion() = (%q, %v), want (%q, %v)", country, ok, tt.wantCountry, tt.wantOK)
			}
			if gotBlocked := isBlockedGoogleCountryVersion(country); gotBlocked != tt.wantBlocked {
				t.Fatalf("isBlockedGoogleCountryVersion(%q) = %v, want %v", country, gotBlocked, tt.wantBlocked)
			}
		})
	}
}

func startMockHTTPConnectProxy(t *testing.T, targetAddr string) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect {
			http.Error(w, "CONNECT required", http.StatusMethodNotAllowed)
			return
		}
		hits.Add(1)
		upConn, err := net.DialTimeout("tcp", targetAddr, 2*time.Second)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		hj, ok := w.(http.Hijacker)
		if !ok {
			_ = upConn.Close()
			http.Error(w, "hijack unsupported", http.StatusInternalServerError)
			return
		}
		clientConn, bufRW, err := hj.Hijack()
		if err != nil {
			_ = upConn.Close()
			return
		}
		_, _ = bufRW.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n")
		_ = bufRW.Flush()

		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			_, _ = io.Copy(upConn, bufRW)
			if tc, ok := upConn.(*net.TCPConn); ok {
				_ = tc.CloseWrite()
			}
		}()
		go func() {
			defer wg.Done()
			_, _ = io.Copy(clientConn, upConn)
			if tc, ok := clientConn.(*net.TCPConn); ok {
				_ = tc.CloseWrite()
			}
		}()
		wg.Wait()
		_ = upConn.Close()
		_ = clientConn.Close()
	}))
	t.Cleanup(srv.Close)
	return srv, &hits
}

func TestProbeGoogleTermsViaProxyMockServer(t *testing.T) {
	var (
		mu         sync.Mutex
		mockStatus = http.StatusOK
		mockBody   = "<p>Country version: Sweden</p>"
		mockDelay  time.Duration
		lastAccept string
		lastCookie string
	)
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		st := mockStatus
		body := mockBody
		delay := mockDelay
		lastAccept = r.Header.Get("Accept-Language")
		lastCookie = r.Header.Get("Cookie")
		mu.Unlock()
		if delay > 0 {
			select {
			case <-time.After(delay):
			case <-r.Context().Done():
				return
			}
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(st)
		_, _ = io.WriteString(w, body)
	}))
	defer ts.Close()

	proxySrv, proxyHits := startMockHTTPConnectProxy(t, ts.Listener.Addr().String())
	proxyURL, err := url.Parse(proxySrv.URL)
	if err != nil {
		t.Fatalf("parse proxy URL: %v", err)
	}
	baseTLS := ts.Client().Transport.(*http.Transport).TLSClientConfig
	makeTransport := func() *http.Transport {
		return &http.Transport{
			Proxy:             http.ProxyURL(proxyURL),
			TLSClientConfig:   baseTLS.Clone(),
			DisableKeepAlives: true,
		}
	}

	t.Run("Russia Country version detected via proxy", func(t *testing.T) {
		mu.Lock()
		mockStatus = http.StatusOK
		mockBody = `<div>Country version: <span>Russia</span></div>`
		mockDelay = 0
		mu.Unlock()

		tr := makeTransport()
		defer tr.CloseIdleConnections()
		res := probeGoogleTermsWithTransport(t.Context(), tr, ts.URL+"/terms?hl=en", 2*time.Second)
		if res.Err != nil || !res.Blocked || res.Country != "Russia" {
			t.Fatalf("unexpected Russia geo result: %+v", res)
		}
		if proxyHits.Load() < 1 {
			t.Fatalf("expected request to traverse CONNECT proxy, hits=%d", proxyHits.Load())
		}
		mu.Lock()
		al, ck := lastAccept, lastCookie
		mu.Unlock()
		if !strings.Contains(al, "en-US") || !strings.Contains(ck, "SOCS=") {
			t.Fatalf("expected English Accept-Language and SOCS cookie, got al=%q cookie=%q", al, ck)
		}
	})

	t.Run("Belarus Country version detected via proxy", func(t *testing.T) {
		mu.Lock()
		mockStatus = http.StatusOK
		mockBody = `<span>Country version:</span>&nbsp;<strong>Belarus</strong>`
		mockDelay = 0
		mu.Unlock()

		tr := makeTransport()
		defer tr.CloseIdleConnections()
		res := probeGoogleTermsWithTransport(t.Context(), tr, ts.URL+"/terms?hl=en", 2*time.Second)
		if res.Err != nil || !res.Blocked || res.Country != "Belarus" {
			t.Fatalf("unexpected Belarus geo result: %+v", res)
		}
	})

	t.Run("Sweden and Netherlands stay clean", func(t *testing.T) {
		for _, country := range []string{"Sweden", "Netherlands"} {
			mu.Lock()
			mockStatus = http.StatusOK
			mockBody = `<p>Country version: ` + country + `</p>`
			mockDelay = 0
			mu.Unlock()

			tr := makeTransport()
			res := probeGoogleTermsWithTransport(t.Context(), tr, ts.URL+"/terms?hl=en", 2*time.Second)
			tr.CloseIdleConnections()
			if res.Err != nil || res.Blocked || res.Country != country {
				t.Fatalf("country %q: unexpected result %+v", country, res)
			}
		}
	})

	t.Run("HTTP 403 triggers geo block", func(t *testing.T) {
		mu.Lock()
		mockStatus = http.StatusForbidden
		mockBody = "Forbidden"
		mockDelay = 0
		mu.Unlock()

		tr := makeTransport()
		defer tr.CloseIdleConnections()
		res := probeGoogleTermsWithTransport(t.Context(), tr, ts.URL+"/terms?hl=en", 2*time.Second)
		if res.Err != nil || !res.Blocked || res.HTTPStatus != http.StatusForbidden {
			t.Fatalf("expected HTTP 403 block, got %+v", res)
		}
	})

	t.Run("Missing marker is non-blocking", func(t *testing.T) {
		mu.Lock()
		mockStatus = http.StatusOK
		mockBody = "<html><body>Consent interstitial</body></html>"
		mockDelay = 0
		mu.Unlock()

		tr := makeTransport()
		defer tr.CloseIdleConnections()
		res := probeGoogleTermsWithTransport(t.Context(), tr, ts.URL+"/terms?hl=en", 2*time.Second)
		if res.Blocked || res.Err == nil {
			t.Fatalf("expected non-blocking error on missing marker, got %+v", res)
		}
	})

	t.Run("Large >512KB terms page still detects Russia Country version", func(t *testing.T) {
		mu.Lock()
		mockStatus = http.StatusOK
		mockBody = "<html><head><style>" + strings.Repeat("a", 700*1024) + "</style></head><body><p>Country version: Russia</p></body></html>"
		mockDelay = 0
		mu.Unlock()

		tr := makeTransport()
		defer tr.CloseIdleConnections()
		res := probeGoogleTermsWithTransport(t.Context(), tr, ts.URL+"/terms?hl=en", 2*time.Second)
		if res.Err != nil || !res.Blocked || res.Country != "Russia" {
			t.Fatalf("expected large-page Russia detection, got %+v", res)
		}
	})

	t.Run("Invalid local proxy port rejected immediately", func(t *testing.T) {
		for _, badPort := range []int{0, -1} {
			res := probeGoogleTermsViaProxy(t.Context(), badPort, time.Second)
			if res.Blocked || res.Err == nil || !strings.Contains(res.Err.Error(), "invalid local proxy port") {
				t.Fatalf("port %d: expected invalid proxy port error, got %+v", badPort, res)
			}
		}
	})

	t.Run("Bounded timeout aborts slow terms endpoint quickly", func(t *testing.T) {
		mu.Lock()
		mockStatus = http.StatusOK
		mockBody = `<p>Country version: Sweden</p>`
		mockDelay = 2 * time.Second
		mu.Unlock()

		tr := makeTransport()
		defer tr.CloseIdleConnections()
		start := time.Now()
		res := probeGoogleTermsWithTransport(t.Context(), tr, ts.URL+"/terms?hl=en", 120*time.Millisecond)
		elapsed := time.Since(start)
		if res.Blocked || res.Err == nil {
			t.Fatalf("expected timeout error without false block, got %+v", res)
		}
		if elapsed > time.Second {
			t.Fatalf("probe took too long despite 120ms bound: %v", elapsed)
		}
	})
}

func TestRunProbesGoogleGeoDetectionInSandbox(t *testing.T) {
	t.Setenv("PIXEL_TEST_LOCAL_SANDBOX", "1")

	pacSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/proxy.pac" {
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, "function FindProxyForURL(u,h){return 'DIRECT';}")
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer pacSrv.Close()
	_, pacPortStr, err := net.SplitHostPort(pacSrv.Listener.Addr().String())
	if err != nil {
		t.Fatalf("split pac addr: %v", err)
	}
	pacPort, err := strconv.Atoi(pacPortStr)
	if err != nil {
		t.Fatalf("parse pac port: %v", err)
	}

	var (
		mu       sync.Mutex
		mockHTML = "<p>Country version: Sweden</p>"
		mockSlow time.Duration
	)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		body := mockHTML
		delay := mockSlow
		mu.Unlock()
		if delay > 0 {
			select {
			case <-time.After(delay):
			case <-r.Context().Done():
				return
			}
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = io.WriteString(w, body)
	}))
	defer ts.Close()

	var observedProxyPort atomic.Int64
	injectedFn := func(ctx context.Context, httpProxyPort int) GoogleGeoResult {
		observedProxyPort.Store(int64(httpProxyPort))
		tr := &http.Transport{DisableKeepAlives: true}
		defer tr.CloseIdleConnections()
		return probeGoogleTermsWithTransport(ctx, tr, ts.URL+"/terms?hl=en", 2*time.Second)
	}

	t.Run("Sandbox without injected probe skips Google Terms and returns OK_HEALTHY", func(t *testing.T) {
		rep := RunProbes(t.Context(), ProbeInputs{
			EngineState:      "connected",
			HTTPProxyPort:    pacPort,
			PACPort:          pacPort,
			ActiveRegion:     "NL",
			AvailableRegions: []string{"NL", "SE"},
		})
		if rep.RootCauseID != "OK_HEALTHY" || rep.Severity != "ok" {
			t.Fatalf("expected OK_HEALTHY in uninjected sandbox, got %s (%s)", rep.RootCauseID, rep.Severity)
		}
		if got := rep.SystemInfo["google_geo_country"]; got != "" {
			t.Fatalf("expected empty google_geo_country when skipped, got %q", got)
		}
	})

	for _, sym := range []string{"full", "antigravity", "ai", "tun"} {
		t.Run("Russia Country version overrides false OK_HEALTHY for symptom "+sym, func(t *testing.T) {
			mu.Lock()
			mockHTML = `<div>Country version: <span>Russia</span></div>`
			mockSlow = 0
			mu.Unlock()

			in := ProbeInputs{
				EngineState:      "connected",
				HTTPProxyPort:    pacPort,
				PACPort:          pacPort,
				ActiveRegion:     "NL",
				AvailableRegions: []string{"NL", "SE"},
				GoogleGeoProbeFn: injectedFn,
			}
			if sym == "tun" {
				in.Mode = "tun"
				in.TUNActive = true
				in.IsElevated = true
			}
			rep := RunSymptomProbes(t.Context(), sym, "", in)
			if observedProxyPort.Load() != int64(pacPort) {
				t.Fatalf("expected HTTPProxyPort %d passed to GoogleGeoProbeFn, got %d", pacPort, observedProxyPort.Load())
			}
			if rep.RootCauseID != "CAUSE_AI_GEOBLOCK_403" || rep.Severity != "critical" {
				t.Fatalf("got %s (%s), want CAUSE_AI_GEOBLOCK_403 (critical)", rep.RootCauseID, rep.Severity)
			}
			if !strings.Contains(rep.Headline, "NL") || !strings.Contains(rep.Headline, "Russia") {
				t.Fatalf("expected Russian headline mentioning NL and Russia, got %q", rep.Headline)
			}
			if !strings.Contains(rep.Explanation, "Russia") {
				t.Fatalf("expected explanation mentioning Russia, got %q", rep.Explanation)
			}
			if rep.SystemInfo["google_geo_country"] != "Russia" {
				t.Fatalf("expected system_info google_geo_country=Russia, got %q", rep.SystemInfo["google_geo_country"])
			}
			if len(rep.Nodes) != 5 || rep.Nodes[4].ID != "ai" || rep.Nodes[4].State != "fail" {
				t.Fatalf("expected failed ai node, got %+v", rep.Nodes)
			}
			if len(rep.Actions) == 0 || rep.Actions[0].Action != "switch_region:SE" {
				t.Fatalf("expected switch_region:SE action card, got %+v", rep.Actions)
			}
			if !strings.Contains(rep.PlainReport, "GoogleTerms: Country version=Russia | geoblock=true") {
				t.Fatalf("expected GoogleTerms marker in PlainReport:\n%s", rep.PlainReport)
			}
			foundGeoSvc := false
			for _, sc := range rep.Services {
				if isGoogleGeoAffectedHost(sc.Host) {
					if sc.OK || !sc.GeoBlock || !strings.Contains(sc.Detail, "Russia") {
						t.Fatalf("expected Google AI service %s flagged as GeoBlock Russia, got %+v", sc.Host, sc)
					}
					foundGeoSvc = true
				}
			}
			if !foundGeoSvc {
				t.Fatalf("expected at least one Google AI service flagged in %+v", rep.Services)
			}
		})
	}

	t.Run("Belarus Country version surfaces CAUSE_AI_GEOBLOCK_403", func(t *testing.T) {
		mu.Lock()
		mockHTML = `<p>Country version: Belarus</p>`
		mockSlow = 0
		mu.Unlock()

		rep := RunProbes(t.Context(), ProbeInputs{
			EngineState:      "connected",
			HTTPProxyPort:    pacPort,
			PACPort:          pacPort,
			ActiveRegion:     "NL",
			AvailableRegions: []string{"NL", "AT"},
			GoogleGeoProbeFn: injectedFn,
		})
		if rep.RootCauseID != "CAUSE_AI_GEOBLOCK_403" || rep.SystemInfo["google_geo_country"] != "Belarus" {
			t.Fatalf("expected CAUSE_AI_GEOBLOCK_403 with Belarus, got cause=%q country=%q", rep.RootCauseID, rep.SystemInfo["google_geo_country"])
		}
	})

	for _, cleanCountry := range []string{"Sweden", "Netherlands"} {
		t.Run("Clean country "+cleanCountry+" stays OK_HEALTHY", func(t *testing.T) {
			mu.Lock()
			mockHTML = `<p>Country version: ` + cleanCountry + `</p>`
			mockSlow = 0
			mu.Unlock()

			rep := RunProbes(t.Context(), ProbeInputs{
				EngineState:      "connected",
				HTTPProxyPort:    pacPort,
				PACPort:          pacPort,
				ActiveRegion:     "SE",
				AvailableRegions: []string{"SE", "NL"},
				GoogleGeoProbeFn: injectedFn,
			})
			if rep.RootCauseID != "OK_HEALTHY" || rep.Severity != "ok" {
				t.Fatalf("expected OK_HEALTHY for %s, got %s (%s): %s", cleanCountry, rep.RootCauseID, rep.Severity, rep.Headline)
			}
			if rep.SystemInfo["google_geo_country"] != cleanCountry {
				t.Fatalf("expected google_geo_country=%q, got %q", cleanCountry, rep.SystemInfo["google_geo_country"])
			}
			for _, sc := range rep.Services {
				if !sc.OK || sc.GeoBlock {
					t.Fatalf("expected clean service check for %s, got %+v", cleanCountry, sc)
				}
			}
		})
	}

	t.Run("Probe error does not cause false geoblock and records google_geo_err", func(t *testing.T) {
		rep := RunProbes(t.Context(), ProbeInputs{
			EngineState:   "connected",
			HTTPProxyPort: pacPort,
			PACPort:       pacPort,
			ActiveRegion:  "SE",
			GoogleGeoProbeFn: func(context.Context, int) GoogleGeoResult {
				return GoogleGeoResult{Err: context.DeadlineExceeded}
			},
		})
		if rep.RootCauseID != "OK_HEALTHY" || rep.Severity != "ok" {
			t.Fatalf("expected OK_HEALTHY when terms probe errors, got %s (%s)", rep.RootCauseID, rep.Severity)
		}
		if rep.SystemInfo["google_geo_err"] == "" || !strings.Contains(rep.PlainReport, "GoogleTermsErr:") {
			t.Fatalf("expected google_geo_err in SystemInfo and PlainReport, sys=%+v report=\n%s", rep.SystemInfo, rep.PlainReport)
		}
	})

	t.Run("CustomDirect google.com bypasses exit-region geoblock and surfaces direct-bypass warning", func(t *testing.T) {
		called := false
		rep := RunProbes(t.Context(), ProbeInputs{
			EngineState:         "connected",
			HTTPProxyPort:       pacPort,
			PACPort:             pacPort,
			ActiveRegion:        "FI",
			AvailableRegions:    []string{"FI", "NL"},
			CustomDirectDomains: []string{"google.com"},
			GoogleGeoProbeFn: func(context.Context, int) GoogleGeoResult {
				called = true
				return GoogleGeoResult{Country: "Russia", Blocked: true}
			},
		})
		if called {
			t.Fatalf("expected Google geo probe to be skipped when google.com is in CustomDirectDomains")
		}
		if rep.RootCauseID != "CAUSE_GOOGLE_TERMS_DIRECT_BYPASS" || rep.Severity != "warn" {
			t.Fatalf("expected CAUSE_GOOGLE_TERMS_DIRECT_BYPASS (warn), got %s (%s)", rep.RootCauseID, rep.Severity)
		}
		if rep.SystemInfo["google_geo_bypass"] != "custom_direct" || !strings.Contains(rep.PlainReport, "direct bypass rule=custom_direct") {
			t.Fatalf("expected bypass recorded in SystemInfo/PlainReport, sys=%+v", rep.SystemInfo)
		}
	})

	t.Run("TUN inactive with clean HTTP proxy geo flags google_geo_tun_unverified", func(t *testing.T) {
		mu.Lock()
		mockHTML = `<p>Country version: Sweden</p>`
		mockSlow = 0
		mu.Unlock()

		rep := RunSymptomProbes(t.Context(), "tun", "", ProbeInputs{
			EngineState:      "connected",
			Mode:             "tun",
			TUNActive:        false,
			IsElevated:       true,
			HTTPProxyPort:    pacPort,
			PACPort:          pacPort,
			ActiveRegion:     "FI",
			GoogleGeoProbeFn: injectedFn,
		})
		if rep.SystemInfo["google_geo_tun_unverified"] != "true" {
			t.Fatalf("expected google_geo_tun_unverified=true when TUN inactive, got %+v", rep.SystemInfo)
		}
		if len(rep.Nodes) != 5 || rep.Nodes[4].State != "warn" {
			t.Fatalf("expected ai node warn when TUN unverified, got %+v", rep.Nodes)
		}
		if !strings.Contains(rep.PlainReport, "TUN inactive/IPv6 leak") {
			t.Fatalf("expected TUN unverified warning in PlainReport:\n%s", rep.PlainReport)
		}
	})

	t.Run("Disconnected engine skips Google geo probe and reports CAUSE_IDLE", func(t *testing.T) {
		called := false
		rep := RunProbes(t.Context(), ProbeInputs{
			EngineState: "disconnected",
			GoogleGeoProbeFn: func(context.Context, int) GoogleGeoResult {
				called = true
				return GoogleGeoResult{Country: "Russia", Blocked: true}
			},
		})
		if called {
			t.Fatalf("did not expect Google geo probe to run while disconnected")
		}
		if rep.RootCauseID != "CAUSE_IDLE" {
			t.Fatalf("expected CAUSE_IDLE when disconnected, got %q", rep.RootCauseID)
		}
	})

	t.Run("Telegram symptom does not fail on Google geo block", func(t *testing.T) {
		called := false
		rep := RunSymptomProbes(t.Context(), "telegram", "", ProbeInputs{
			EngineState:   "connected",
			HTTPProxyPort: pacPort,
			PACPort:       pacPort,
			ActiveRegion:  "NL",
			GoogleGeoProbeFn: func(context.Context, int) GoogleGeoResult {
				called = true
				return GoogleGeoResult{Country: "Russia", Blocked: true}
			},
		})
		if called {
			t.Fatalf("did not expect Google geo probe on telegram symptom")
		}
		if rep.RootCauseID != "OK_HEALTHY" {
			t.Fatalf("expected OK_HEALTHY for telegram symptom, got %q", rep.RootCauseID)
		}
	})

	t.Run("Site symptom checks Google geo only for Google AI sites", func(t *testing.T) {
		mu.Lock()
		mockHTML = `<p>Country version: Russia</p>`
		mockSlow = 0
		mu.Unlock()

		repCursor := RunSymptomProbes(t.Context(), "site", "cursor.com", ProbeInputs{
			EngineState:      "connected",
			HTTPProxyPort:    pacPort,
			PACPort:          pacPort,
			ActiveRegion:     "NL",
			GoogleGeoProbeFn: injectedFn,
		})
		if repCursor.RootCauseID != "OK_HEALTHY" {
			t.Fatalf("expected cursor.com site probe not to fail on Google geo, got %q", repCursor.RootCauseID)
		}

		repStudio := RunSymptomProbes(t.Context(), "site", "aistudio.google.com", ProbeInputs{
			EngineState:      "connected",
			HTTPProxyPort:    pacPort,
			PACPort:          pacPort,
			ActiveRegion:     "NL",
			AvailableRegions: []string{"NL", "SE"},
			GoogleGeoProbeFn: injectedFn,
		})
		if repStudio.RootCauseID != "CAUSE_AI_GEOBLOCK_403" {
			t.Fatalf("expected aistudio.google.com site probe to flag CAUSE_AI_GEOBLOCK_403, got %q", repStudio.RootCauseID)
		}
	})

	t.Run("Bounded context cancellation stops slow Google geo probe cleanly", func(t *testing.T) {
		mu.Lock()
		mockHTML = `<p>Country version: Russia</p>`
		mockSlow = 2 * time.Second
		mu.Unlock()

		ctx, cancel := context.WithTimeout(t.Context(), 120*time.Millisecond)
		defer cancel()
		start := time.Now()
		rep := RunProbes(ctx, ProbeInputs{
			EngineState:      "connected",
			HTTPProxyPort:    pacPort,
			PACPort:          pacPort,
			ActiveRegion:     "NL",
			GoogleGeoProbeFn: injectedFn,
		})
		if elapsed := time.Since(start); elapsed > time.Second {
			t.Fatalf("RunProbes exceeded bounded context timeout: %v", elapsed)
		}
		if rep.RootCauseID != "OK_HEALTHY" {
			t.Fatalf("expected OK_HEALTHY when geo probe times out, got %q", rep.RootCauseID)
		}
	})
}

func TestRunProbesNonWindowsNonSandboxedProxySignals(t *testing.T) {
	t.Setenv("PIXEL_TEST_LOCAL_SANDBOX", "")

	pacSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/proxy.pac" {
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, "function FindProxyForURL(u,h){return 'DIRECT';}")
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer pacSrv.Close()
	_, pacPortStr, err := net.SplitHostPort(pacSrv.Listener.Addr().String())
	if err != nil {
		t.Fatalf("split pac addr: %v", err)
	}
	pacPort, err := strconv.Atoi(pacPortStr)
	if err != nil {
		t.Fatalf("parse pac port: %v", err)
	}

	geoSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = io.WriteString(w, "<p>Country version: Sweden</p>")
	}))
	defer geoSrv.Close()

	hooks := &LiveProbeHooks{
		ForeignTUN: func() (string, bool) { return "", false },
		LocalHygiene: func() ([]string, string, int, string, int) {
			return nil, "", 0, "", 0
		},
		DirectNet: func(context.Context) (bool, int64, bool, int64, bool) {
			return true, 12, false, 0, false
		},
		ProxyHTTPGet: func(context.Context, int, string, time.Duration) (int64, int, string, error) {
			return 25, http.StatusOK, "", nil
		},
	}
	geoFn := func(ctx context.Context, httpProxyPort int) GoogleGeoResult {
		tr := &http.Transport{DisableKeepAlives: true}
		defer tr.CloseIdleConnections()
		return probeGoogleTermsWithTransport(ctx, tr, geoSrv.URL+"/terms?hl=en", 2*time.Second)
	}

	for _, goos := range []string{"linux", "darwin"} {
		t.Run("Empty WinINet/AG_LS_PROXY on "+goos+" returns OK_HEALTHY", func(t *testing.T) {
			rep := RunSymptomProbes(t.Context(), "antigravity", "", ProbeInputs{
				TargetGOOS:          goos,
				EngineState:         "connected",
				PACPort:             pacPort,
				HTTPProxyPort:       pacPort,
				ApplySystemProxy:    true,
				SystemAutoConfigURL: "",
				AGLSProxyEnv:        "",
				ActiveRegion:        "FI",
				AvailableRegions:    []string{"auto", "FI", "NL"},
				LiveProbeHooks:      hooks,
				GoogleGeoProbeFn:    geoFn,
			})
			if rep.RootCauseID != "OK_HEALTHY" || rep.Severity != "ok" {
				t.Fatalf("%s: expected OK_HEALTHY without false CAUSE_PAC_MISMATCH, got %s (%s): %+v",
					goos, rep.RootCauseID, rep.Severity, rep.RootCauses)
			}
		})
	}

	t.Run("Explicit mismatched AG_LS_PROXY on linux warns CAUSE_AG_ENV_MISSING only", func(t *testing.T) {
		rep := RunSymptomProbes(t.Context(), "antigravity", "", ProbeInputs{
			TargetGOOS:          "linux",
			EngineState:         "connected",
			PACPort:             pacPort,
			HTTPProxyPort:       pacPort,
			ApplySystemProxy:    true,
			SystemAutoConfigURL: "",
			AGLSProxyEnv:        "http://127.0.0.1:9999",
			ActiveRegion:        "FI",
			LiveProbeHooks:      hooks,
			GoogleGeoProbeFn:    geoFn,
		})
		if rep.RootCauseID != "CAUSE_AG_ENV_MISSING" {
			t.Fatalf("expected CAUSE_AG_ENV_MISSING when AG_LS_PROXY explicitly mismatched, got %s (%+v)",
				rep.RootCauseID, rep.RootCauses)
		}
	})

	t.Run("Empty WinINet registry on windows still triggers CAUSE_PAC_MISMATCH", func(t *testing.T) {
		rep := RunSymptomProbes(t.Context(), "antigravity", "", ProbeInputs{
			TargetGOOS:          "windows",
			EngineState:         "connected",
			PACPort:             pacPort,
			HTTPProxyPort:       pacPort,
			ApplySystemProxy:    true,
			SystemAutoConfigURL: "",
			AGLSProxyEnv:        "",
			ActiveRegion:        "FI",
			LiveProbeHooks:      hooks,
			GoogleGeoProbeFn:    geoFn,
		})
		if rep.RootCauseID != "CAUSE_PAC_MISMATCH" || rep.Severity != "critical" {
			t.Fatalf("windows: expected CAUSE_PAC_MISMATCH (critical), got %s (%s)", rep.RootCauseID, rep.Severity)
		}
	})
}

func TestIsForeignTUNName(t *testing.T) {
	tests := []struct {
		name string
		want bool
	}{
		{"Teredo Tunneling Pseudo-Interface", false},
		{"Microsoft Teredo Tunneling Adapter", false},
		{"Microsoft ISATAP Adapter #2", false},
		{"PixelTunnel v4", false},
		{"pixeltun0", false},
		{"Ethernet", false},
		{"WireGuard Tunnel", true},
		{"sing-tun", true},
		{"utun3", true},
		{"CloudflareWARP", true},
		{"TAP-Windows Adapter V9", true},
	}
	for _, tc := range tests {
		if got := isForeignTUNName(tc.name); got != tc.want {
			t.Errorf("isForeignTUNName(%q) = %v, want %v", tc.name, got, tc.want)
		}
	}
}
