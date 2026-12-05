package diag

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"pixeltunnel-v4/internal/config"
	"pixeltunnel-v4/internal/core"
	"pixeltunnel-v4/internal/pac"
)

// SiteTestResult is returned for the single-site diagnostic probe.
type SiteTestResult struct {
	Domain       string `json:"domain"`
	PACRoute     string `json:"pac_route"` // "PROXY" | "DIRECT"
	Status       string `json:"status"`    // "ok" | "blocked" | "timeout" | "error"
	LatencyMs    int64  `json:"latency_ms"`
	Summary      string `json:"summary"`
	SuggestAdd   bool   `json:"suggest_add"`
	AlreadyProxy bool   `json:"already_proxy"`
}

// SiteDepsResult combines reachability check with discovered companion auth/API/CDN domains.
type SiteDepsResult struct {
	Domain           string   `json:"domain"`
	PACRoute         string   `json:"pac_route"` // "PROXY" | "DIRECT"
	Status           string   `json:"status"`
	LatencyMs        int64    `json:"latency_ms"`
	Summary          string   `json:"summary"`
	AlreadyProxy     bool     `json:"already_proxy"`
	SuggestAdd       bool     `json:"suggest_add"`
	CompanionDomains []string `json:"companion_domains"`
	AllToAdd         []string `json:"all_to_add"`
}

// ProbeInputs passes live engine state into non-destructive diagnostics.
type ProbeInputs struct {
	PACPort             int
	HTTPProxyPort       int
	SOCKSPort           int
	EngineState         string
	ActiveTransport     string
	ApplySystemProxy    bool
	Mode                string
	ExternalDesyncTool  string
	SystemAutoConfigURL string
	AGLSProxyEnv        string
}

var knownCompanionDeps = map[string][]string{
	"perplexity.ai":  {"api.perplexity.ai", "pplx-res.cloudinary.com", "challenges.cloudflare.com"},
	"claude.ai":      {"api.anthropic.com", "statsig.anthropic.com", "challenges.cloudflare.com"},
	"chatgpt.com":    {"auth.openai.com", "auth0.openai.com", "cdn.oaistatic.com", "challenges.cloudflare.com"},
	"openai.com":     {"api.openai.com", "auth.openai.com", "cdn.oaistatic.com"},
	"cursor.com":     {"api2.cursor.sh", "authenticator.cursor.sh", "downloads.cursor.com"},
	"cursor.sh":      {"api2.cursor.sh", "authenticator.cursor.sh", "cursor.com"},
	"notion.so":      {"api.notion.com", "msgstore.www.notion.so", "s3-us-west-2.amazonaws.com"},
	"linear.app":     {"api.linear.app", "uploads.linear.app", "accounts.google.com"},
	"figma.com":      {"static.figma.com", "api.figma.com", "s3-alpha.figma.com"},
	"github.com":     {"api.github.com", "raw.githubusercontent.com", "githubcopilot.com"},
}

// DiscoverSiteDeps inspects a site and discovers companion API/Auth/CDN domains needed so 1-click "+ Add All" works reliably.
func DiscoverSiteDeps(ctx context.Context, rawTarget string, customDomains, bypassHosts []string, proxyPorts ...int) (SiteDepsResult, error) {
	testRes, err := TestSite(ctx, rawTarget, customDomains, bypassHosts)
	if err != nil {
		return SiteDepsResult{}, err
	}

	rawCompanions := append([]string(nil), knownCompanionDeps[testRes.Domain]...)
	if os.Getenv("PIXEL_TEST_LOCAL_SANDBOX") != "1" {
		httpProxyPort := 0
		if len(proxyPorts) > 0 {
			httpProxyPort = proxyPorts[0]
		}
		if htmlBytes := fetchBoundedSiteHTML(ctx, testRes.Domain, httpProxyPort); len(htmlBytes) > 0 {
			extracted := core.ExtractDiscoverDepsFromHTML(testRes.Domain, htmlBytes, nil)
			rawCompanions = append(rawCompanions, extracted...)
		}
	}
	if len(rawCompanions) == 0 {
		rawCompanions = []string{
			"api." + testRes.Domain,
			"auth." + testRes.Domain,
			"cdn." + testRes.Domain,
		}
	}

	existingSet := make(map[string]struct{}, len(customDomains))
	for _, d := range customDomains {
		existingSet[d] = struct{}{}
	}

	allToAdd := make([]string, 0, len(rawCompanions)+1)
	if !testRes.AlreadyProxy {
		allToAdd = append(allToAdd, testRes.Domain)
	}
	companions := make([]string, 0, len(rawCompanions))
	seenComp := make(map[string]struct{}, len(rawCompanions))
	for _, c := range rawCompanions {
		norm, nErr := config.NormalizeDomain(c)
		if nErr != nil || norm == testRes.Domain {
			continue
		}
		if _, dup := seenComp[norm]; dup {
			continue
		}
		seenComp[norm] = struct{}{}
		companions = append(companions, norm)
		if _, exists := existingSet[norm]; !exists && pac.MatchHostRoute(norm, customDomains, bypassHosts) != "PROXY" {
			allToAdd = append(allToAdd, norm)
		}
		if len(companions) >= 8 {
			break
		}
	}

	return SiteDepsResult{
		Domain:           testRes.Domain,
		PACRoute:         testRes.PACRoute,
		Status:           testRes.Status,
		LatencyMs:        testRes.LatencyMs,
		Summary:          testRes.Summary,
		AlreadyProxy:     testRes.AlreadyProxy,
		SuggestAdd:       len(allToAdd) > 0,
		CompanionDomains: companions,
		AllToAdd:         allToAdd,
	}, nil
}

func fetchBoundedSiteHTML(ctx context.Context, domain string, httpProxyPort int) []byte {
	fCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	tr := &http.Transport{DisableKeepAlives: true}
	if httpProxyPort > 0 {
		if pu, err := url.Parse(fmt.Sprintf("http://127.0.0.1:%d", httpProxyPort)); err == nil {
			tr.Proxy = http.ProxyURL(pu)
		}
	}
	client := &http.Client{Transport: tr, Timeout: 5 * time.Second}
	req, err := http.NewRequestWithContext(fCtx, http.MethodGet, "https://"+domain+"/", nil)
	if err != nil {
		return nil
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil
	}
	defer func() { _ = resp.Body.Close() }()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
	return raw
}

// RunProbes executes fast, bounded, non-destructive checks across all 5 diagnostic nodes.
func RunProbes(ctx context.Context, in ProbeInputs) CausalReport {
	offline := os.Getenv("PIXEL_TEST_LOCAL_SANDBOX") == "1"

	sig := SignalSnapshot{
		EngineState:         in.EngineState,
		ActiveTransport:     in.ActiveTransport,
		PACPort:             in.PACPort,
		SOCKSPort:           in.SOCKSPort,
		AIProbeSummary:      "Не проверено",
		ApplySystemProxy:    in.ApplySystemProxy,
		Mode:                in.Mode,
		ExternalDesyncTool:  in.ExternalDesyncTool,
		SystemAutoConfigURL: in.SystemAutoConfigURL,
		AGLSProxyEnv:        in.AGLSProxyEnv,
		TUNZapretConflict:   strings.EqualFold(in.Mode, "tun") && strings.TrimSpace(in.ExternalDesyncTool) != "",
	}
	if !offline && in.EngineState != "disconnected" && in.ApplySystemProxy && in.PACPort > 0 {
		expected := fmt.Sprintf("127.0.0.1:%d", in.PACPort)
		sig.PACMismatch = !strings.Contains(strings.ToLower(in.SystemAutoConfigURL), expected)
		sig.AGEnvMissing = !strings.Contains(strings.ToLower(in.AGLSProxyEnv), expected)
	}

	var wg sync.WaitGroup
	var mu sync.Mutex

	// 1. Local PAC check (uses /proxy.pac on core.LocalProxyServer)
	wg.Add(1)
	go func() {
		defer wg.Done()
		if in.PACPort <= 0 {
			return
		}
		start := time.Now()
		client := &http.Client{Timeout: 1500 * time.Millisecond}
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, fmt.Sprintf("http://127.0.0.1:%d/proxy.pac", in.PACPort), nil)
		resp, err := client.Do(req)
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				mu.Lock()
				sig.PACReachable = true
				sig.PACLatencyMs = time.Since(start).Milliseconds()
				mu.Unlock()
			}
		}
	}()

	// 2. Foreign TUN interface detection (non-invasive net.Interfaces check)
	wg.Add(1)
	go func() {
		defer wg.Done()
		if name, ok := detectForeignTUN(); ok {
			mu.Lock()
			sig.ForeignTUNActive = true
			sig.ForeignTUNName = name
			mu.Unlock()
		}
	}()

	// 3. Network & AI/Service endpoint probes (skipped in PIXEL_TEST_LOCAL_SANDBOX=1)
	if offline {
		sig.InternetReachable = true
		sig.NetLatencyMs = 12
		sig.AIReachable = true
		sig.AILatencyMs = 45
		sig.AIProbeSummary = "Sandbox OK"
		sig.Services = []ServiceCheck{
			{Name: "Antigravity", Host: "cloudcode-pa.googleapis.com", OK: true, Status: 200, LatencyMs: 42, Detail: "HTTP 200 (sandbox)"},
			{Name: "Gemini API", Host: "generativelanguage.googleapis.com", OK: true, Status: 200, LatencyMs: 45, Detail: "HTTP 200 (sandbox)"},
			{Name: "Claude", Host: "claude.ai", OK: true, Status: 200, LatencyMs: 51, Detail: "HTTP 200 (sandbox)"},
			{Name: "Telegram", Host: "telegram.org", OK: true, Status: 200, LatencyMs: 39, Detail: "HTTP 200 (sandbox)"},
		}
	} else {
		wg.Add(2)
		go func() {
			defer wg.Done()
			ms, err := tcpTLSProbe(ctx, "ya.ru:443", "ya.ru", 3500*time.Millisecond)
			mu.Lock()
			if err == nil {
				sig.InternetReachable = true
				sig.NetLatencyMs = ms
			}
			mu.Unlock()
		}()
		go func() {
			defer wg.Done()
			if in.HTTPProxyPort > 0 && in.EngineState != "disconnected" {
				targets := []struct {
					name string
					host string
					url  string
				}{
					{"Antigravity", "cloudcode-pa.googleapis.com", "https://cloudcode-pa.googleapis.com/"},
					{"Gemini API", "generativelanguage.googleapis.com", "https://generativelanguage.googleapis.com/$discovery/rest?version=v1beta"},
					{"Claude", "claude.ai", "https://claude.ai/"},
					{"Telegram", "telegram.org", "https://telegram.org/"},
				}
				results := make([]ServiceCheck, len(targets))
				var swg sync.WaitGroup
				for i, tgt := range targets {
					swg.Add(1)
					go func(idx int, name, host, targetURL string) {
						defer swg.Done()
						ms, status, err := HTTPGetViaProxy(ctx, in.HTTPProxyPort, targetURL, 5000*time.Millisecond)
						ok := err == nil && status > 0 && status < 500
						detail := fmt.Sprintf("HTTP %d", status)
						if err != nil {
							detail = err.Error()
							if len(detail) > 64 {
								detail = detail[:64]
							}
						} else if status >= 500 {
							detail = fmt.Sprintf("HTTP %d (ошибка сервера)", status)
						}
						results[idx] = ServiceCheck{
							Name:      name,
							Host:      host,
							OK:        ok,
							Status:    status,
							LatencyMs: ms,
							Detail:    detail,
						}
					}(i, tgt.name, tgt.host, tgt.url)
				}
				swg.Wait()

				mu.Lock()
				sig.Services = results
				agCheck := results[0]
				gemCheck := results[1]
				sig.AntigravityFailed = !agCheck.OK
				if agCheck.OK && gemCheck.OK {
					sig.AIReachable = true
					sig.AILatencyMs = gemCheck.LatencyMs
					sig.AIProbeSummary = fmt.Sprintf("Antigravity %d мс · Gemini %d мс", agCheck.LatencyMs, gemCheck.LatencyMs)
				} else {
					sig.TSPU16KBSuspected = true
					sig.AILatencyMs = agCheck.LatencyMs
					sig.AIProbeSummary = "Ошибка через прокси"
				}
				mu.Unlock()
				return
			}
			ms, err := tcpTLSProbe(ctx, "generativelanguage.googleapis.com:443", "generativelanguage.googleapis.com", 3500*time.Millisecond)
			mu.Lock()
			if err == nil {
				sig.AIReachable = true
				sig.AILatencyMs = ms
				sig.AIProbeSummary = fmt.Sprintf("%d мс", ms)
			} else {
				sig.TSPU16KBSuspected = true
				sig.AIProbeSummary = "Таймаут/Блок"
			}
			mu.Unlock()
		}()
	}

	wg.Wait()
	return EvaluateCausality(sig)
}

// TestSite checks PAC routing and direct TCP/TLS reachability for a single user-supplied domain.
func TestSite(ctx context.Context, rawTarget string, customDomains, bypassHosts []string) (SiteTestResult, error) {
	dom, err := config.NormalizeDomain(rawTarget)
	if err != nil {
		return SiteTestResult{}, err
	}
	route := pac.MatchHostRoute(dom, customDomains, bypassHosts)
	res := SiteTestResult{
		Domain:       dom,
		PACRoute:     route,
		AlreadyProxy: route == "PROXY",
	}

	if os.Getenv("PIXEL_TEST_LOCAL_SANDBOX") == "1" {
		res.Status = "ok"
		res.LatencyMs = 18
		res.Summary = "Sandbox probe: маршрут Smart PAC определён корректно."
		res.SuggestAdd = !res.AlreadyProxy
		return res, nil
	}

	ms, pErr := tcpTLSProbe(ctx, net.JoinHostPort(dom, "443"), dom, 4*time.Second)
	res.LatencyMs = ms
	if pErr == nil {
		res.Status = "ok"
		if res.AlreadyProxy {
			res.Summary = fmt.Sprintf("Домен уже в обходе (Smart PAC -> PROXY). Прямой отклик: %d мс.", ms)
		} else {
			res.Summary = fmt.Sprintf("Открывается напрямую (%d мс), маршрут сейчас DIRECT.", ms)
		}
		return res, nil
	}

	if ne, ok := pErr.(net.Error); ok && ne.Timeout() {
		res.Status = "timeout"
		res.Summary = "Таймаут прямого TLS-соединения (возможна блокировка провайдера)."
	} else {
		res.Status = "blocked"
		res.Summary = fmt.Sprintf("Прямой TLS не прошёл: %v", pErr)
	}
	res.SuggestAdd = !res.AlreadyProxy
	return res, nil
}

// HTTPGetViaProxy executes a real bounded HTTPS GET through the local HTTP proxy port and returns latency & status.
func HTTPGetViaProxy(ctx context.Context, httpProxyPort int, targetURL string, timeout time.Duration) (int64, int, error) {
	pCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	pu, err := url.Parse(fmt.Sprintf("http://127.0.0.1:%d", httpProxyPort))
	if err != nil {
		return 0, 0, err
	}
	client := &http.Client{
		Transport: &http.Transport{
			Proxy:             http.ProxyURL(pu),
			DisableKeepAlives: true,
		},
		Timeout: timeout,
	}
	start := time.Now()
	req, err := http.NewRequestWithContext(pCtx, http.MethodGet, targetURL, nil)
	if err != nil {
		return time.Since(start).Milliseconds(), 0, err
	}
	resp, err := client.Do(req)
	elapsed := time.Since(start).Milliseconds()
	if err != nil {
		return elapsed, 0, err
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	return elapsed, resp.StatusCode, nil
}

func tcpTLSProbe(ctx context.Context, addr, serverName string, timeout time.Duration) (int64, error) {
	pCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	start := time.Now()
	d := &net.Dialer{Timeout: timeout}
	rawConn, err := d.DialContext(pCtx, "tcp", addr)
	if err != nil {
		return time.Since(start).Milliseconds(), err
	}
	defer func() { _ = rawConn.Close() }()

	tlsConn := tls.Client(rawConn, &tls.Config{
		ServerName: serverName,
		MinVersion: tls.VersionTLS12,
	})
	_ = tlsConn.SetDeadline(time.Now().Add(timeout))
	if err := tlsConn.HandshakeContext(pCtx); err != nil {
		return time.Since(start).Milliseconds(), err
	}
	return time.Since(start).Milliseconds(), nil
}

func detectForeignTUN() (string, bool) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return "", false
	}
	known := []string{"wintun", "wireguard", "tun", "tap", "sing-tun", "amnezia", "nekobox", "clash"}
	for _, iface := range ifaces {
		if (iface.Flags & net.FlagUp) == 0 {
			continue
		}
		low := strings.ToLower(iface.Name)
		if strings.Contains(low, "pixeltun") {
			continue
		}
		for _, k := range known {
			if strings.Contains(low, k) {
				return iface.Name, true
			}
		}
	}
	return "", false
}
