package diag

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"sort"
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
	Symptom             string
	CustomHost          string
	PACPort             int
	HTTPProxyPort       int
	SOCKSPort           int
	EngineState         string
	ActiveTransport     string
	ActiveRegion        string
	AvailableRegions    []string
	ApplySystemProxy    bool
	Mode                string
	Profile             string
	ExternalDesyncTool  string
	SystemAutoConfigURL string
	ProxyEnable         uint32
	ProxyServer         string
	AGLSProxyEnv        string
	TUNActive           bool
	TUNAdapterName      string
	TUNLastError        string
	IsElevated          bool
	ClockOffsetSec      int64
	Clamped16KB         bool
	DiagMatrixClass     string
	DiagMatrixFn        func(context.Context) string
	DPIStrategy         string
	AIPulseDegraded     bool
	CustomDomains       []string
	BypassHosts         []string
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
	testRes, err := TestSite(ctx, rawTarget, customDomains, bypassHosts, proxyPorts...)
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
	defer tr.CloseIdleConnections()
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

func classifyServiceStatus(status int, err error) (ok bool, geoBlock bool, detail string) {
	if err != nil {
		d := err.Error()
		if len(d) > 64 {
			d = d[:64]
		}
		return false, false, d
	}
	switch status {
	case http.StatusOK, http.StatusNoContent:
		return true, false, "Доступен через туннель"
	case http.StatusMovedPermanently, http.StatusFound,
		http.StatusUnauthorized, http.StatusNotFound, http.StatusMethodNotAllowed:
		return true, false, "Доступен (API ответил)"
	case http.StatusForbidden, http.StatusUnavailableForLegalReasons:
		return false, true, fmt.Sprintf("HTTP %d (регион/геоблок)", status)
	case http.StatusTooManyRequests, http.StatusServiceUnavailable, 529:
		return false, false, fmt.Sprintf("HTTP %d (перегрузка сервиса)", status)
	default:
		if status >= 500 || status == 0 {
			return false, false, fmt.Sprintf("HTTP %d (ошибка сервера)", status)
		}
		return false, false, fmt.Sprintf("HTTP %d", status)
	}
}

type diagTargetSpec struct {
	name string
	host string
	url  string
}

func resolveSiteTargetHost(customHost string) string {
	dom := strings.TrimSpace(customHost)
	if n, err := config.NormalizeDomain(dom); err == nil && n != "" {
		return n
	}
	return "cursor.com"
}

func targetsForSymptom(symptom, customHost string) []diagTargetSpec {
	switch strings.ToLower(strings.TrimSpace(symptom)) {
	case "antigravity":
		return []diagTargetSpec{
			{"Antigravity API", "cloudcode-pa.googleapis.com", "https://cloudcode-pa.googleapis.com/"},
			{"Google OAuth", "accounts.google.com", "https://accounts.google.com/"},
			{"Turnstile Auth", "challenges.cloudflare.com", "https://challenges.cloudflare.com/"},
			{"Gemini API", "generativelanguage.googleapis.com", "https://generativelanguage.googleapis.com/$discovery/rest?version=v1beta"},
		}
	case "ai":
		return []diagTargetSpec{
			{"Gemini API", "generativelanguage.googleapis.com", "https://generativelanguage.googleapis.com/$discovery/rest?version=v1beta"},
			{"Google AI Studio", "aistudio.google.com", "https://aistudio.google.com/"},
			{"Anthropic API", "api.anthropic.com", "https://api.anthropic.com/"},
			{"OpenAI Auth", "auth.openai.com", "https://auth.openai.com/"},
		}
	case "telegram":
		return []diagTargetSpec{
			{"Telegram Web", "telegram.org", "https://telegram.org/"},
			{"Telegram API", "api.telegram.org", "https://api.telegram.org/"},
			{"SOCKS5 -> DC2", "149.154.167.50", ""},
			{"Antigravity", "cloudcode-pa.googleapis.com", "https://cloudcode-pa.googleapis.com/"},
		}
	case "site":
		dom := resolveSiteTargetHost(customHost)
		return []diagTargetSpec{
			{dom, dom, "https://" + dom + "/"},
			{"Turnstile", "challenges.cloudflare.com", "https://challenges.cloudflare.com/"},
			{"Antigravity", "cloudcode-pa.googleapis.com", "https://cloudcode-pa.googleapis.com/"},
			{"Gemini API", "generativelanguage.googleapis.com", "https://generativelanguage.googleapis.com/$discovery/rest?version=v1beta"},
		}
	case "tun":
		return []diagTargetSpec{
			{"Antigravity", "cloudcode-pa.googleapis.com", "https://cloudcode-pa.googleapis.com/"},
			{"Gemini API", "generativelanguage.googleapis.com", "https://generativelanguage.googleapis.com/$discovery/rest?version=v1beta"},
			{"Anthropic API", "api.anthropic.com", "https://api.anthropic.com/"},
			{"Telegram", "telegram.org", "https://telegram.org/"},
		}
	default:
		return []diagTargetSpec{
			{"Antigravity", "cloudcode-pa.googleapis.com", "https://cloudcode-pa.googleapis.com/"},
			{"Gemini API", "generativelanguage.googleapis.com", "https://generativelanguage.googleapis.com/$discovery/rest?version=v1beta"},
			{"Claude API", "api.anthropic.com", "https://api.anthropic.com/"},
			{"Telegram", "telegram.org", "https://telegram.org/"},
		}
	}
}

// RunProbes executes fast, bounded, non-destructive checks across all 5 diagnostic nodes.
func RunProbes(ctx context.Context, in ProbeInputs) CausalReport {
	return RunSymptomProbes(ctx, in.Symptom, in.CustomHost, in)
}

// RunSymptomProbes executes targeted diagnostics tailored to the selected user symptom (or "full").
func RunSymptomProbes(ctx context.Context, symptom, customHost string, in ProbeInputs) CausalReport {
	offline := os.Getenv("PIXEL_TEST_LOCAL_SANDBOX") == "1"
	sym := strings.ToLower(strings.TrimSpace(symptom))
	if sym == "" {
		sym = "full"
	}

	adapterName := strings.TrimSpace(in.TUNAdapterName)
	if adapterName == "" {
		adapterName = core.TUNAdapterName
	}

	sig := SignalSnapshot{
		Symptom:             sym,
		EngineState:         in.EngineState,
		ActiveTransport:     in.ActiveTransport,
		ActiveRegion:        in.ActiveRegion,
		AvailableRegions:    append([]string(nil), in.AvailableRegions...),
		PACPort:             in.PACPort,
		SOCKSPort:           in.SOCKSPort,
		AIProbeSummary:      "Не проверено",
		ApplySystemProxy:    in.ApplySystemProxy,
		Mode:                in.Mode,
		Profile:             in.Profile,
		ExternalDesyncTool:  in.ExternalDesyncTool,
		SystemAutoConfigURL: in.SystemAutoConfigURL,
		ProxyEnable:         in.ProxyEnable,
		ProxyServer:         in.ProxyServer,
		AGLSProxyEnv:        in.AGLSProxyEnv,
		TUNZapretConflict:   strings.EqualFold(in.Mode, "tun") && strings.TrimSpace(in.ExternalDesyncTool) != "",
		TUNActive:           in.TUNActive,
		TUNAdapterName:      adapterName,
		TUNLastError:        strings.TrimSpace(in.TUNLastError),
		IsElevated:          in.IsElevated,
		ClockOffsetSec:      in.ClockOffsetSec,
		Clamped16KB:         in.Clamped16KB,
		DiagMatrixClass:     strings.ToUpper(strings.TrimSpace(in.DiagMatrixClass)),
		DPIStrategy:         in.DPIStrategy,
		AIPulseDegraded:     in.AIPulseDegraded,
	}
	siteHost := ""
	siteInProxy := false
	if sym == "site" {
		siteHost = resolveSiteTargetHost(customHost)
		siteInProxy = strings.EqualFold(in.Mode, "tun") || pac.MatchHostRoute(siteHost, in.CustomDomains, in.BypassHosts) == "PROXY"
		sig.SiteHost = siteHost
		sig.SiteInProxy = siteInProxy
	}
	if in.ClockOffsetSec != 0 && int64(math.Abs(float64(in.ClockOffsetSec))) > 60 {
		sig.ClockSkewWarning = true
	}

	if !offline && in.EngineState != "disconnected" && in.ApplySystemProxy && in.PACPort > 0 {
		expected := fmt.Sprintf("127.0.0.1:%d", in.PACPort)
		sig.PACMismatch = !strings.Contains(strings.ToLower(in.SystemAutoConfigURL), expected)
		sig.AGEnvMissing = !strings.Contains(strings.ToLower(in.AGLSProxyEnv), expected)
		if in.ProxyEnable == 1 && strings.TrimSpace(in.ProxyServer) != "" &&
			!strings.Contains(strings.ToLower(in.ProxyServer), expected) {
			sig.ManualProxyConflict = true
		}
	}

	var wg sync.WaitGroup
	var mu sync.Mutex

	// 0. Optional live DiagMatrix probe (bounded 4.5s, in parallel with other probes when active).
	if sig.DiagMatrixClass == "" && in.DiagMatrixFn != nil && in.EngineState != "disconnected" {
		wg.Add(1)
		go func() {
			defer wg.Done()
			dmCtx, dmCancel := context.WithTimeout(ctx, 4500*time.Millisecond)
			defer dmCancel()
			if cls := strings.ToUpper(strings.TrimSpace(in.DiagMatrixFn(dmCtx))); cls != "" {
				mu.Lock()
				sig.DiagMatrixClass = cls
				mu.Unlock()
			}
		}()
	}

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

	// 2. Foreign TUN interface detection (skipped in offline sandbox so unit tests stay host-independent)
	if !offline {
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
	}

	// 2b. Honest L3 Wintun adapter & direct no-proxy external IP (IPv4 + IPv6 leak) verification in TUN mode
	if strings.EqualFold(in.Mode, "tun") {
		if offline {
			sig.TUNProbeRan = true
			sig.TUNAdapterUp = in.TUNActive
			if in.TUNActive {
				sig.TUNDirectIP = "sandbox"
				sig.TUNDirectIPLatMs = 15
			}
		} else {
			wg.Add(1)
			go func(targetAdapter string) {
				defer wg.Done()
				adapterUp := false
				if targetAdapter != "" {
					if iface, err := net.InterfaceByName(targetAdapter); err == nil && iface != nil && (iface.Flags&net.FlagUp) != 0 {
						adapterUp = true
					}
				}
				ipStr, latMs, ipErr := httpGetDirectNoProxy(ctx, "https://api.ipify.org", 3500*time.Millisecond)
				ipv6Leak := false
				if adapterUp {
					if v6, _, v6Err := httpGetDirectNoProxy(ctx, "https://api6.ipify.org", 1800*time.Millisecond); v6Err == nil && strings.Contains(v6, ":") {
						ipv6Leak = true
					}
				}
				mu.Lock()
				sig.TUNProbeRan = true
				sig.TUNAdapterUp = adapterUp
				sig.TUNDirectIPLatMs = latMs
				sig.IPv6LeakDetected = ipv6Leak
				if ipErr == nil && ipStr != "" {
					sig.TUNDirectIP = ipStr
				} else if ipErr != nil {
					errTxt := ipErr.Error()
					if len(errTxt) > 64 {
						errTxt = errTxt[:64]
					}
					sig.TUNDirectIPErr = errTxt
				}
				mu.Unlock()
			}(adapterName)
		}
	}

	// 3. Host / Network / AI Service probes (skipped in PIXEL_TEST_LOCAL_SANDBOX=1 so tests stay deterministic!)
	targets := targetsForSymptom(sym, customHost)
	if offline {
		sig.InternetReachable = true
		sig.NetLatencyMs = 12
		sig.AIReachable = true
		sig.AILatencyMs = 45
		sig.AIProbeSummary = "Sandbox OK"
		sig.Services = make([]ServiceCheck, 0, len(targets))
		for _, tgt := range targets {
			sig.Services = append(sig.Services, ServiceCheck{
				Name:      tgt.name,
				Host:      tgt.host,
				OK:        true,
				Status:    200,
				LatencyMs: 42,
				Detail:    "HTTP 200 (sandbox)",
			})
		}
	} else {
		// 3a. Local Windows hygiene checks (hosts, :17890 owner, IDE leaked sockets, IDE 64KB log counter)
		wg.Add(1)
		go func() {
			defer wg.Done()
			hostsHits := core.InspectSystemHostsFile()
			_, owner17890 := core.FindTCPPortOwner(17890)
			leakedCount := 0
			leakedProc := ""
			if in.EngineState != "disconnected" && in.HTTPProxyPort > 0 && !strings.EqualFold(in.Mode, "tun") {
				leaked := core.FindStrictIDELeakedSockets(in.HTTPProxyPort, in.SOCKSPort)
				for _, l := range leaked {
					p := strings.TrimSpace(l.Process)
					if !core.IsAIProcessName(p) {
						continue
					}
					leakedCount++
					if leakedProc == "" {
						leakedProc = p
					}
				}
			}
			tiersCount := 0
			if sym == "full" || sym == "antigravity" || sym == "ai" {
				tiersCount = scanAntigravityLogsForIneligibleTiers()
			}
			mu.Lock()
			sig.HostsAnomalies = hostsHits
			sig.Port17890Owner = owner17890
			sig.IDELeakedCount = leakedCount
			sig.IDELeakedProc = leakedProc
			if tiersCount > 0 {
				sig.IneligibleTiers = tiersCount
			}
			mu.Unlock()
		}()

		// 3b. Direct network + captive portal + HTTP Date clock check
		wg.Add(1)
		go func() {
			defer wg.Done()
			ms, err := tcpTLSProbe(ctx, "ya.ru:443", "ya.ru", 3500*time.Millisecond)
			captive := detectCaptivePortal(ctx)
			skewSec, skewWarn := measureClockSkewHTTP(ctx)
			mu.Lock()
			if err == nil {
				sig.InternetReachable = true
				sig.NetLatencyMs = ms
			}
			sig.CaptivePortalDetected = captive
			if skewWarn && !sig.ClockSkewWarning {
				sig.ClockSkewWarning = true
				sig.ClockOffsetSec = skewSec
			}
			mu.Unlock()
		}()

		// 3c. Proxy service probes (and direct fallback if disconnected)
		wg.Add(1)
		go func() {
			defer wg.Done()
			if in.HTTPProxyPort > 0 && in.EngineState != "disconnected" {
				results := make([]ServiceCheck, len(targets))
				var swg sync.WaitGroup
				var avMu sync.Mutex
				avIssuer := ""

				for i, tgt := range targets {
					swg.Add(1)
					go func(idx int, spec diagTargetSpec) {
						defer swg.Done()
						if spec.name == "SOCKS5 -> DC2" && spec.url == "" {
							ms, sErr := probeTelegramSOCKS5(ctx, in.SOCKSPort, 3500*time.Millisecond)
							ok := sErr == nil
							detail := fmt.Sprintf("SOCKS5 :%d -> DC2 OK", in.SOCKSPort)
							if sErr != nil {
								detail = sErr.Error()
							}
							mu.Lock()
							sig.TelegramSOCKSChecked = true
							sig.TelegramSOCKSOK = ok
							mu.Unlock()
							results[idx] = ServiceCheck{
								Name:      spec.name,
								Host:      spec.host,
								OK:        ok,
								Status:    200,
								LatencyMs: ms,
								Detail:    detail,
							}
							return
						}

						ms, status, issuer, err := httpGetViaProxyWithMeta(ctx, in.HTTPProxyPort, spec.url, 5000*time.Millisecond)
						if issuer != "" && core.LooksLikeAVMitmIssuer(issuer) {
							avMu.Lock()
							if avIssuer == "" {
								avIssuer = issuer
							}
							avMu.Unlock()
						}
						ok, geoBlock, detail := classifyServiceStatus(status, err)
						results[idx] = ServiceCheck{
							Name:      spec.name,
							Host:      spec.host,
							OK:        ok,
							Status:    status,
							LatencyMs: ms,
							GeoBlock:  geoBlock,
							Detail:    detail,
						}
					}(i, tgt)
				}
				swg.Wait()

				if (sym == "telegram" || sym == "full") && !sig.TelegramSOCKSChecked && in.SOCKSPort > 0 {
					_, sErr := probeTelegramSOCKS5(ctx, in.SOCKSPort, 3000*time.Millisecond)
					mu.Lock()
					sig.TelegramSOCKSChecked = true
					sig.TelegramSOCKSOK = sErr == nil
					mu.Unlock()
				}

				anyGeoBlock := false
				agOK := true
				gemOK := true
				siteOK := true
				var bestLat int64
				for _, r := range results {
					if r.GeoBlock {
						anyGeoBlock = true
					}
					if sym == "site" && siteHost != "" && strings.EqualFold(r.Host, siteHost) && !r.OK {
						siteOK = false
					}
					if strings.Contains(strings.ToLower(r.Host), "cloudcode-pa") && !r.OK {
						agOK = false
					}
					if strings.Contains(strings.ToLower(r.Host), "generativelanguage") {
						gemOK = r.OK
						bestLat = r.LatencyMs
					}
					if bestLat == 0 && r.OK && r.LatencyMs > 0 {
						bestLat = r.LatencyMs
					}
				}

				mu.Lock()
				sig.Services = results
				sig.AVMitmIssuer = avIssuer
				sig.AIGeoBlocked = anyGeoBlock
				sig.AntigravityFailed = !agOK
				sig.SiteFailed = !siteOK
				if agOK && gemOK && siteOK && !anyGeoBlock {
					sig.AIReachable = true
					sig.AILatencyMs = bestLat
					sig.AIProbeSummary = fmt.Sprintf("%d мс", bestLat)
				} else if anyGeoBlock {
					sig.AIProbeSummary = "HTTP 403 (регион)"
					sig.AILatencyMs = bestLat
				} else if !siteOK {
					sig.AIProbeSummary = fmt.Sprintf("Сбой %s", siteHost)
					if siteInProxy || !agOK || !gemOK {
						sig.TSPU16KBSuspected = true
					}
				} else {
					sig.TSPU16KBSuspected = true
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

func detectCaptivePortal(ctx context.Context) bool {
	cCtx, cancel := context.WithTimeout(ctx, 2500*time.Millisecond)
	defer cancel()
	tr := &http.Transport{Proxy: nil, DisableKeepAlives: true}
	defer tr.CloseIdleConnections()
	cl := &http.Client{
		Transport: tr,
		Timeout:   2500 * time.Millisecond,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	req, err := http.NewRequestWithContext(cCtx, http.MethodGet, "http://connectivitycheck.gstatic.com/generate_204", nil)
	if err != nil {
		return false
	}
	resp, err := cl.Do(req)
	if err != nil {
		return false
	}
	_ = resp.Body.Close()
	if resp.StatusCode == http.StatusFound || resp.StatusCode == http.StatusTemporaryRedirect || resp.StatusCode == http.StatusMovedPermanently {
		return true
	}
	return false
}

func measureClockSkewHTTP(ctx context.Context) (int64, bool) {
	cCtx, cancel := context.WithTimeout(ctx, 2500*time.Millisecond)
	defer cancel()
	tr := &http.Transport{Proxy: nil, DisableKeepAlives: true}
	defer tr.CloseIdleConnections()
	cl := &http.Client{Transport: tr, Timeout: 2500 * time.Millisecond}
	req, err := http.NewRequestWithContext(cCtx, http.MethodHead, "https://ya.ru/", nil)
	if err != nil {
		return 0, false
	}
	resp, err := cl.Do(req)
	if err != nil {
		return 0, false
	}
	_ = resp.Body.Close()
	dateHdr := strings.TrimSpace(resp.Header.Get("Date"))
	if dateHdr == "" {
		return 0, false
	}
	srvTime, err := http.ParseTime(dateHdr)
	if err != nil {
		return 0, false
	}
	diff := int64(time.Since(srvTime).Seconds())
	if diff < 0 && -diff > 60 || diff > 60 {
		return diff, true
	}
	return diff, false
}

func probeTelegramSOCKS5(ctx context.Context, socksPort int, timeout time.Duration) (int64, error) {
	if socksPort <= 0 {
		return 0, fmt.Errorf("SOCKS5 не запущен")
	}
	start := time.Now()
	d := &net.Dialer{Timeout: timeout}
	conn, err := d.DialContext(ctx, "tcp", fmt.Sprintf("127.0.0.1:%d", socksPort))
	if err != nil {
		return time.Since(start).Milliseconds(), err
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(timeout))

	if _, err := conn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		return time.Since(start).Milliseconds(), err
	}
	var methodResp [2]byte
	if _, err := io.ReadFull(conn, methodResp[:]); err != nil {
		return time.Since(start).Milliseconds(), err
	}
	if methodResp[0] != 0x05 || methodResp[1] != 0x00 {
		return time.Since(start).Milliseconds(), fmt.Errorf("socks5 auth rejected")
	}
	// CONNECT IPv4 149.154.167.50:443 (Telegram DC2)
	req := []byte{0x05, 0x01, 0x00, 0x01, 149, 154, 167, 50, 0x01, 0xBB}
	if _, err := conn.Write(req); err != nil {
		return time.Since(start).Milliseconds(), err
	}
	var hdr [4]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		return time.Since(start).Milliseconds(), err
	}
	var tailLen int
	switch hdr[3] {
	case 0x01:
		tailLen = 6
	case 0x04:
		tailLen = 18
	case 0x03:
		var bl [1]byte
		if _, err := io.ReadFull(conn, bl[:]); err != nil {
			return time.Since(start).Milliseconds(), err
		}
		tailLen = int(bl[0]) + 2
	}
	if tailLen > 0 {
		discard := make([]byte, tailLen)
		_, _ = io.ReadFull(conn, discard)
	}
	if hdr[1] != 0x00 {
		return time.Since(start).Milliseconds(), fmt.Errorf("socks5 reply 0x%02x", hdr[1])
	}
	return time.Since(start).Milliseconds(), nil
}

// scanAntigravityLogsForIneligibleTiers performs a read-only tail scan (max 64KB per recent log)
// across both top-level *.log files (Antigravity 2.0) and nested session subdirectories (legacy),
// returning ONLY an integer count of ineligible_tiers / geo-tier errors (never storing raw log lines).
func scanAntigravityLogsForIneligibleTiers() int {
	if runtime.GOOS != "windows" {
		return 0
	}
	appData := strings.TrimSpace(os.Getenv("APPDATA"))
	if appData == "" {
		return 0
	}
	logsDir := filepath.Join(appData, "Antigravity", "logs")
	return scanAntigravityLogsDirForIneligibleTiers(logsDir, time.Now())
}

type agLogCandidate struct {
	path     string
	modTime  time.Time
	priority bool
}

func scanAntigravityLogsDirForIneligibleTiers(logsDir string, now time.Time) int {
	entries, err := os.ReadDir(logsDir)
	if err != nil || len(entries) == 0 {
		return 0
	}

	var candidates []agLogCandidate
	var subdirs []os.DirEntry

	for _, ent := range entries {
		if ent.IsDir() {
			subdirs = append(subdirs, ent)
			continue
		}
		nameLow := strings.ToLower(ent.Name())
		if !strings.HasSuffix(nameLow, ".log") {
			continue
		}
		info, iErr := ent.Info()
		if iErr != nil || info.Size() <= 0 || now.Sub(info.ModTime()) > 24*time.Hour {
			continue
		}
		candidates = append(candidates, agLogCandidate{
			path:     filepath.Join(logsDir, ent.Name()),
			modTime:  info.ModTime(),
			priority: strings.Contains(nameLow, "language_server") || strings.Contains(nameLow, "antigravity"),
		})
	}

	sort.Slice(subdirs, func(i, j int) bool {
		return subdirs[i].Name() > subdirs[j].Name()
	})
	for i := 0; i < len(subdirs) && i < 3; i++ {
		sub := filepath.Join(logsDir, subdirs[i].Name())
		_ = filepath.WalkDir(sub, func(p string, d os.DirEntry, werr error) error {
			if werr != nil || d.IsDir() {
				return nil
			}
			nameLow := strings.ToLower(d.Name())
			if !strings.HasSuffix(nameLow, ".log") {
				return nil
			}
			info, serr := d.Info()
			if serr != nil || info.Size() <= 0 || now.Sub(info.ModTime()) > 24*time.Hour {
				return nil
			}
			candidates = append(candidates, agLogCandidate{
				path:     p,
				modTime:  info.ModTime(),
				priority: strings.Contains(nameLow, "language_server") || strings.Contains(nameLow, "antigravity"),
			})
			return nil
		})
	}

	if len(candidates) == 0 {
		return 0
	}

	sort.Slice(candidates, func(i, j int) bool {
		if candidates[i].priority != candidates[j].priority {
			return candidates[i].priority
		}
		return candidates[i].modTime.After(candidates[j].modTime)
	})

	const (
		maxFiles = 5
		maxTail  = 64 * 1024
	)
	total := 0
	for i := 0; i < len(candidates) && i < maxFiles; i++ {
		total += countIneligibleTiersInLogTail(candidates[i].path, maxTail)
	}
	return total
}

func countIneligibleTiersInLogTail(path string, maxTail int64) int {
	f, err := os.Open(path)
	if err != nil {
		return 0
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil || info.Size() <= 0 {
		return 0
	}
	offset := int64(0)
	if info.Size() > maxTail {
		offset = info.Size() - maxTail
	}
	if _, err := f.Seek(offset, io.SeekStart); err != nil {
		return 0
	}
	buf, err := io.ReadAll(io.LimitReader(f, maxTail))
	if err != nil {
		return 0
	}
	low := strings.ToLower(string(buf))
	cnt := strings.Count(low, "ineligible_tiers")
	cnt += strings.Count(low, "ineligibletiers")
	cnt += strings.Count(low, "ineligible tier")
	return cnt
}

// TestSite checks Smart PAC routing and reachability (paired Direct vs Via-Proxy when proxyPort is given) for a domain.
func TestSite(ctx context.Context, rawTarget string, customDomains, bypassHosts []string, proxyPorts ...int) (SiteTestResult, error) {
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

	httpProxyPort := 0
	if len(proxyPorts) > 0 {
		httpProxyPort = proxyPorts[0]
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
	if httpProxyPort > 0 && !res.AlreadyProxy {
		if pMs, status, pGErr := HTTPGetViaProxy(ctx, httpProxyPort, "https://"+dom+"/", 4500*time.Millisecond); pGErr == nil && status > 0 && status < 500 && status != 403 {
			res.Summary = fmt.Sprintf("Прямой TLS не прошёл, но через туннель открывается (%d мс, HTTP %d) — добавьте в обход!", pMs, status)
		}
	}
	res.SuggestAdd = !res.AlreadyProxy
	return res, nil
}

// HTTPGetViaProxy executes a real bounded HTTPS GET through the local HTTP proxy port and returns latency & status.
func HTTPGetViaProxy(ctx context.Context, httpProxyPort int, targetURL string, timeout time.Duration) (int64, int, error) {
	ms, status, _, err := httpGetViaProxyWithMeta(ctx, httpProxyPort, targetURL, timeout)
	return ms, status, err
}

func httpGetViaProxyWithMeta(ctx context.Context, httpProxyPort int, targetURL string, timeout time.Duration) (int64, int, string, error) {
	pCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	pu, err := url.Parse(fmt.Sprintf("http://127.0.0.1:%d", httpProxyPort))
	if err != nil {
		return 0, 0, "", err
	}
	tr := &http.Transport{
		Proxy:             http.ProxyURL(pu),
		DisableKeepAlives: true,
	}
	defer tr.CloseIdleConnections()
	client := &http.Client{
		Transport: tr,
		Timeout:   timeout,
	}
	start := time.Now()
	req, err := http.NewRequestWithContext(pCtx, http.MethodGet, targetURL, nil)
	if err != nil {
		return time.Since(start).Milliseconds(), 0, "", err
	}
	resp, err := client.Do(req)
	elapsed := time.Since(start).Milliseconds()
	if err != nil {
		return elapsed, 0, "", err
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	issuer := ""
	if resp.TLS != nil && len(resp.TLS.PeerCertificates) > 0 {
		issuer = resp.TLS.PeerCertificates[0].Issuer.CommonName
	}
	return elapsed, resp.StatusCode, issuer, nil
}

// httpGetDirectNoProxy performs a bounded direct HTTPS GET explicitly bypassing any proxy.
func httpGetDirectNoProxy(ctx context.Context, targetURL string, timeout time.Duration) (string, int64, error) {
	pCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	tr := &http.Transport{
		Proxy:             nil,
		DisableKeepAlives: true,
	}
	defer tr.CloseIdleConnections()
	client := &http.Client{
		Transport: tr,
		Timeout:   timeout,
	}
	start := time.Now()
	req, err := http.NewRequestWithContext(pCtx, http.MethodGet, targetURL, nil)
	if err != nil {
		return "", time.Since(start).Milliseconds(), err
	}
	resp, err := client.Do(req)
	elapsed := time.Since(start).Milliseconds()
	if err != nil {
		return "", elapsed, err
	}
	defer func() { _ = resp.Body.Close() }()
	raw, readErr := io.ReadAll(io.LimitReader(resp.Body, 128))
	if readErr != nil {
		return "", elapsed, readErr
	}
	if resp.StatusCode != http.StatusOK {
		return "", elapsed, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	body := strings.TrimSpace(string(raw))
	if net.ParseIP(body) == nil {
		return "", elapsed, fmt.Errorf("invalid IP response")
	}
	return body, elapsed, nil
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
	known := []string{
		"wintun", "wireguard", "tun", "tap", "sing-tun", "amnezia", "nekobox", "clash",
		"warp", "cloudflare", "openvpn", "cisco", "anyconnect", "forti", "outline",
		"hiddify", "v2ray", "happ", "proton", "mullvad", "tailscale", "adguard", "kaspersky",
	}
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
