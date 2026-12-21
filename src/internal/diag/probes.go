package diag

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"html"
	"io"
	"math"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"pixeltunnel-v4/internal/config"
	"pixeltunnel-v4/internal/core"
	"pixeltunnel-v4/internal/pac"
)

const (
	googleTermsGeoURL       = "https://policies.google.com/terms?hl=en"
	googleTermsProbeTimeout = 5500 * time.Millisecond
	googleTermsMaxBodyBytes = 2 << 20
	googleTermsChromeUA     = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
	googleTermsConsentCook  = "SOCS=CAISHAgBEhJnd3NfMjAyMzA4MTAtMF9SQzIaAmVuIAEaBgiAo_CmBg"
)

var (
	reGoogleTermsCountryLabel = regexp.MustCompile(`(?is)(?:country\s+version|версия\s+для\s+страны)(?:\s|<[^>]+>)*:(?:\s|<[^>]+>)*`)
	reGoogleTermsBlockTag     = regexp.MustCompile(`(?is)<(?:/?(?:p|div|li|tr|td|th|section|article|header|footer|aside|nav|main|script|style|h[1-6]|ul|ol)|br\b)`)
	reGoogleTermsHTMLTag      = regexp.MustCompile(`(?s)<[^>]*>`)
)

// GoogleGeoResult captures the outcome of probing Google Terms ("Country version").
type GoogleGeoResult struct {
	Country    string
	Blocked    bool
	HTTPStatus int
	LatencyMs  int64
	Issuer     string
	Err        error
}

// SiteTestResult is returned for the single-site diagnostic probe.
type SiteTestResult struct {
	Domain            string   `json:"domain"`
	PACRoute          string   `json:"pac_route"` // "PROXY" | "DIRECT"
	Status            string   `json:"status"`    // "ok" | "blocked" | "timeout" | "error"
	LatencyMs         int64    `json:"latency_ms"`
	Summary           string   `json:"summary"`
	SuggestAdd        bool     `json:"suggest_add"`
	AlreadyProxy      bool     `json:"already_proxy"`
	OSDNSIPs          []string `json:"os_dns_ips,omitempty"`
	DohIPs            []string `json:"doh_ips,omitempty"`
	DNSPoisoned       bool     `json:"dns_poisoned,omitempty"`
	GeoBlockedOnNode  bool     `json:"geo_blocked_on_node,omitempty"`
	VerdictCode       string   `json:"verdict_code,omitempty"`
	RecommendedAction string   `json:"recommended_action,omitempty"`
}

// SiteDepsResult combines reachability check with discovered companion auth/API/CDN domains.
type SiteDepsResult struct {
	Domain            string   `json:"domain"`
	PACRoute          string   `json:"pac_route"` // "PROXY" | "DIRECT"
	Status            string   `json:"status"`
	LatencyMs         int64    `json:"latency_ms"`
	Summary           string   `json:"summary"`
	AlreadyProxy      bool     `json:"already_proxy"`
	SuggestAdd        bool     `json:"suggest_add"`
	CompanionDomains  []string `json:"companion_domains"`
	AllToAdd          []string `json:"all_to_add"`
	OSDNSIPs          []string `json:"os_dns_ips,omitempty"`
	DohIPs            []string `json:"doh_ips,omitempty"`
	DNSPoisoned       bool     `json:"dns_poisoned,omitempty"`
	GeoBlockedOnNode  bool     `json:"geo_blocked_on_node,omitempty"`
	VerdictCode       string   `json:"verdict_code,omitempty"`
	RecommendedAction string   `json:"recommended_action,omitempty"`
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
	TUNActive                 bool
	TUNAdapterName            string
	TUNLastError              string
	TUNWFPActive              bool
	TUNWFPError               string
	TUNIPv6SinkholeActive     bool
	TUNPhysIfIndex            uint32
	FailClosedRegion          bool
	LastRegionError           string
	LastConnectError          string
	ConflictingProxyApps      []string
	IsElevated                bool
	ClockOffsetSec      int64
	Clamped16KB         bool
	DiagMatrixClass     string
	DiagMatrixFn        func(context.Context) string
	DPIStrategy         string
	AIPulseDegraded     bool
	CustomDomains             []string
	BypassHosts               []string
	CustomDirectDomains       []string
	GoogleTermsDirectBypassed bool
	GoogleTermsDirectRule     string
	WSLBridgeEnabled          bool
	WSLBridgeIP               string
	WSLNetworkingMode         string
	WSLAutoProxy              *bool
	// TargetGOOS optionally overrides runtime.GOOS for OS-specific proxy checks in tests.
	TargetGOOS string
	// LiveProbeHooks optionally injects external probe checks for deterministic non-sandboxed tests.
	LiveProbeHooks *LiveProbeHooks
	// GoogleGeoProbeFn optionally overrides the bounded Google Terms geolocation probe
	// (when non-nil, executes even in PIXEL_TEST_LOCAL_SANDBOX=1 for deterministic tests).
	GoogleGeoProbeFn func(ctx context.Context, httpProxyPort int) GoogleGeoResult
}

// LiveProbeHooks overrides live network/host OS checks so non-sandboxed tests stay offline and deterministic.
type LiveProbeHooks struct {
	ForeignTUN    func() (string, bool)
	LocalHygiene  func() (hosts []string, port17890Owner string, leakedCount int, leakedProc string, tiersCount int)
	LeakedSockets func(httpPort, socksPort int) []core.SocketProcessInfo
	WSLConfig     func() (mode string, autoProxy bool)
	DirectNet     func(ctx context.Context) (internetOK bool, netLatMs int64, captive bool, skewSec int64, skewWarn bool)
	ProxyHTTPGet  func(ctx context.Context, httpProxyPort int, targetURL string, timeout time.Duration) (latencyMs int64, status int, issuer string, err error)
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
		Domain:            testRes.Domain,
		PACRoute:          testRes.PACRoute,
		Status:            testRes.Status,
		LatencyMs:         testRes.LatencyMs,
		Summary:           testRes.Summary,
		AlreadyProxy:      testRes.AlreadyProxy,
		SuggestAdd:        len(allToAdd) > 0 && !testRes.GeoBlockedOnNode,
		CompanionDomains:  companions,
		AllToAdd:          allToAdd,
		OSDNSIPs:          testRes.OSDNSIPs,
		DohIPs:            testRes.DohIPs,
		DNSPoisoned:       testRes.DNSPoisoned,
		GeoBlockedOnNode:  testRes.GeoBlockedOnNode,
		VerdictCode:       testRes.VerdictCode,
		RecommendedAction: testRes.RecommendedAction,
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
	ok, geoBlock, _, detail = classifyServiceStatusWithRateLimit(status, err)
	return ok, geoBlock, detail
}

func classifyServiceStatusWithRateLimit(status int, err error) (ok bool, geoBlock bool, rateLimited bool, detail string) {
	if err != nil {
		return false, false, false, TakeMaxRunes(err.Error(), 64)
	}
	switch status {
	case http.StatusOK, http.StatusNoContent:
		return true, false, false, "Доступен через туннель"
	case http.StatusMovedPermanently, http.StatusFound,
		http.StatusUnauthorized, http.StatusNotFound, http.StatusMethodNotAllowed:
		return true, false, false, "Доступен (API ответил)"
	case http.StatusForbidden, http.StatusUnavailableForLegalReasons:
		return false, true, false, fmt.Sprintf("HTTP %d (регион/геоблок)", status)
	case http.StatusTooManyRequests, http.StatusServiceUnavailable, 529:
		return false, false, true, fmt.Sprintf("HTTP %d (перегрузка сервиса)", status)
	default:
		if status >= 500 || status == 0 {
			return false, false, false, fmt.Sprintf("HTTP %d (ошибка сервера)", status)
		}
		return false, false, false, fmt.Sprintf("HTTP %d", status)
	}
}

func detectWAFChallengeOnly(status int, hdr http.Header, body []byte) bool {
	if hdr != nil && strings.EqualFold(strings.TrimSpace(hdr.Get("Cf-Mitigated")), "challenge") {
		return true
	}
	if len(body) > 0 {
		scan := body
		if len(scan) > 64*1024 {
			scan = scan[:64*1024]
		}
		low := strings.ToLower(string(scan))
		if strings.Contains(low, "/cdn-cgi/challenge-platform/") ||
			strings.Contains(low, "cf-browser-verification") ||
			strings.Contains(low, "attention required! | cloudflare") ||
			(strings.Contains(low, "just a moment") && strings.Contains(low, "cloudflare")) ||
			(strings.Contains(low, "checking your browser") && strings.Contains(low, "cloudflare")) {
			return true
		}
	}
	_ = status
	return false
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
			{"OpenAI API", "api.openai.com", "https://api.openai.com/v1/models"},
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
		TUNActive:             in.TUNActive,
		TUNAdapterName:        adapterName,
		TUNLastError:          strings.TrimSpace(in.TUNLastError),
		TUNWFPActive:          in.TUNWFPActive,
		TUNWFPError:           strings.TrimSpace(in.TUNWFPError),
		TUNIPv6SinkholeActive: in.TUNIPv6SinkholeActive,
		TUNPhysIfIndex:        in.TUNPhysIfIndex,
		FailClosedRegion:      in.FailClosedRegion,
		LastRegionError:       strings.TrimSpace(in.LastRegionError),
		LastConnectError:      strings.TrimSpace(in.LastConnectError),
		ConflictingProxyApps:  append([]string(nil), in.ConflictingProxyApps...),
		IsElevated:            in.IsElevated,
		ClockOffsetSec:      in.ClockOffsetSec,
		Clamped16KB:         in.Clamped16KB,
		DiagMatrixClass:     strings.ToUpper(strings.TrimSpace(in.DiagMatrixClass)),
		DPIStrategy:         in.DPIStrategy,
		AIPulseDegraded:     in.AIPulseDegraded,
		WSLBridgeEnabled:    in.WSLBridgeEnabled,
		WSLBridgeIP:         strings.TrimSpace(in.WSLBridgeIP),
	}
	if errLow := strings.ToLower(strings.TrimSpace(in.LastConnectError)); errLow != "" {
		if strings.Contains(errLow, strings.ToLower(core.ErrCertPinMismatch.Error())) {
			sig.CertPinMismatch = true
		}
		if strings.Contains(errLow, strings.ToLower(core.ErrMitmDetected.Error())) && sig.AVMitmIssuer == "" {
			sig.AVMitmIssuer = "TLS MITM (mux)"
		}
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

	targetOS := strings.TrimSpace(in.TargetGOOS)
	if targetOS == "" {
		targetOS = runtime.GOOS
	}
	if strings.TrimSpace(in.WSLNetworkingMode) != "" {
		sig.WSLNetworkingMode = strings.ToLower(strings.TrimSpace(in.WSLNetworkingMode))
		if in.WSLAutoProxy != nil {
			sig.WSLAutoProxy = *in.WSLAutoProxy
		} else {
			sig.WSLAutoProxy = true
		}
	} else if in.LiveProbeHooks != nil && in.LiveProbeHooks.WSLConfig != nil {
		sig.WSLNetworkingMode, sig.WSLAutoProxy = in.LiveProbeHooks.WSLConfig()
	} else if !offline && strings.EqualFold(targetOS, "windows") {
		sig.WSLNetworkingMode, sig.WSLAutoProxy = core.ReadWSLConfigNetworkingMode()
	}
	if !offline {
		sig.PACMismatch, sig.ManualProxyConflict, sig.AGEnvMissing = evaluateOSProxySignals(targetOS, in)
	}

	var wg sync.WaitGroup
	var mu sync.Mutex
	var geoRes GoogleGeoResult
	var geoRan bool
	wantGoogleGeo := strings.EqualFold(strings.TrimSpace(in.EngineState), "connected") && shouldProbeGoogleGeo(sym, siteHost)
	directBypass, directRule := false, ""
	if wantGoogleGeo {
		directBypass, directRule = detectGoogleTermsDirectBypass(in)
		if directBypass {
			sig.GoogleTermsDirectBypassed = true
			sig.GoogleTermsDirectRule = directRule
			wantGoogleGeo = false
		}
	}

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
			foreignTUNFn := detectForeignTUN
			if in.LiveProbeHooks != nil && in.LiveProbeHooks.ForeignTUN != nil {
				foreignTUNFn = in.LiveProbeHooks.ForeignTUN
			}
			if name, ok := foreignTUNFn(); ok {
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
				var (
					ipStr    string
					latMs    int64
					ipErr    error
					ipv6Leak bool
					ipWG     sync.WaitGroup
				)
				ipWG.Add(1)
				go func() {
					defer ipWG.Done()
					ipStr, latMs, ipErr = httpGetDirectNoProxy(ctx, "https://api.ipify.org", 3500*time.Millisecond)
				}()
				if adapterUp {
					ipWG.Add(1)
					go func() {
						defer ipWG.Done()
						if v6, _, v6Err := httpGetDirectNoProxy(ctx, "https://api6.ipify.org", 800*time.Millisecond); v6Err == nil && strings.Contains(v6, ":") {
							ipv6Leak = true
						}
					}()
				}
				ipWG.Wait()
				mu.Lock()
				sig.TUNProbeRan = true
				sig.TUNAdapterUp = adapterUp
				sig.TUNDirectIPLatMs = latMs
				sig.IPv6LeakDetected = ipv6Leak
				if ipErr == nil && ipStr != "" {
					sig.TUNDirectIP = ipStr
				} else if ipErr != nil {
					sig.TUNDirectIPErr = TakeMaxRunes(ipErr.Error(), 64)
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
		if in.LiveProbeHooks != nil && in.LiveProbeHooks.LeakedSockets != nil && in.EngineState != "disconnected" && in.HTTPProxyPort > 0 && !strings.EqualFold(in.Mode, "tun") {
			leakedCount, leakedProc, leakedPath, leakedApps := summarizeLeakedAISockets(in.LiveProbeHooks.LeakedSockets(in.HTTPProxyPort, in.SOCKSPort))
			sig.IDELeakedCount = leakedCount
			sig.IDELeakedProc = leakedProc
			sig.IDELeakedProcPath = leakedPath
			sig.LeakedAIApps = leakedApps
		}
		if wantGoogleGeo && in.GoogleGeoProbeFn != nil {
			wg.Add(1)
			go func() {
				defer wg.Done()
				gCtx, gCancel := context.WithTimeout(ctx, googleTermsProbeTimeout)
				defer gCancel()
				res := in.GoogleGeoProbeFn(gCtx, in.HTTPProxyPort)
				mu.Lock()
				geoRes = res
				geoRan = true
				mu.Unlock()
			}()
		}
	} else {
		// 3a. Local Windows hygiene checks (hosts, :17890 owner, IDE/CLI leaked sockets, IDE 64KB log counter)
		wg.Add(1)
		go func() {
			defer wg.Done()
			var hostsHits []string
			var owner17890, leakedProc, leakedPath string
			var leakedApps []string
			var leakedCount, tiersCount int
			if in.LiveProbeHooks != nil && in.LiveProbeHooks.LocalHygiene != nil {
				hostsHits, owner17890, leakedCount, leakedProc, tiersCount = in.LiveProbeHooks.LocalHygiene()
			} else {
				hostsHits = core.InspectSystemHostsFile()
				_, owner17890 = core.FindTCPPortOwner(17890)
				if in.EngineState != "disconnected" && in.HTTPProxyPort > 0 && !strings.EqualFold(in.Mode, "tun") {
					var leaked []core.SocketProcessInfo
					if in.LiveProbeHooks != nil && in.LiveProbeHooks.LeakedSockets != nil {
						leaked = in.LiveProbeHooks.LeakedSockets(in.HTTPProxyPort, in.SOCKSPort)
					} else {
						leaked = core.FindPassiveAILeakedSockets(in.HTTPProxyPort, in.SOCKSPort)
					}
					leakedCount, leakedProc, leakedPath, leakedApps = summarizeLeakedAISockets(leaked)
				}
				if sym == "full" || sym == "antigravity" || sym == "ai" {
					tiersCount = scanAntigravityLogsForIneligibleTiers()
				}
			}
			mu.Lock()
			sig.HostsAnomalies = hostsHits
			sig.Port17890Owner = owner17890
			sig.IDELeakedCount = leakedCount
			sig.IDELeakedProc = leakedProc
			sig.IDELeakedProcPath = leakedPath
			sig.LeakedAIApps = leakedApps
			if tiersCount > 0 {
				sig.IneligibleTiers = tiersCount
			}
			mu.Unlock()
		}()

		// 3b. Direct network + captive portal + HTTP Date clock check (parallelized)
		wg.Add(1)
		go func() {
			defer wg.Done()
			var internetOK, captive, skewWarn bool
			var ms, skewSec int64
			if in.LiveProbeHooks != nil && in.LiveProbeHooks.DirectNet != nil {
				internetOK, ms, captive, skewSec, skewWarn = in.LiveProbeHooks.DirectNet(ctx)
			} else {
				var dWG sync.WaitGroup
				dWG.Add(2)
				go func() {
					defer dWG.Done()
					var err error
					ms, err = tcpTLSProbe(ctx, "ya.ru:443", "ya.ru", 3500*time.Millisecond)
					internetOK = err == nil
				}()
				go func() {
					defer dWG.Done()
					captive, skewSec, skewWarn = detectCaptivePortalAndClock(ctx)
				}()
				dWG.Wait()
			}
			mu.Lock()
			if internetOK {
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

				hasTGInTargets := false
				for _, tgt := range targets {
					if tgt.name == "SOCKS5 -> DC2" && tgt.url == "" {
						hasTGInTargets = true
						break
					}
				}
				if (sym == "telegram" || sym == "full") && !hasTGInTargets && in.SOCKSPort > 0 {
					swg.Add(1)
					go func() {
						defer swg.Done()
						_, sErr := probeTelegramSOCKS5(ctx, in.SOCKSPort, 3000*time.Millisecond)
						mu.Lock()
						sig.TelegramSOCKSChecked = true
						sig.TelegramSOCKSOK = sErr == nil
						mu.Unlock()
					}()
				}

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

						var (
							ms           int64
							status       int
							issuer       string
							wafChallenge bool
							err          error
						)
						if in.LiveProbeHooks != nil && in.LiveProbeHooks.ProxyHTTPGet != nil {
							ms, status, issuer, err = in.LiveProbeHooks.ProxyHTTPGet(ctx, in.HTTPProxyPort, spec.url, 5000*time.Millisecond)
						} else {
							ms, status, issuer, wafChallenge, err = httpGetViaProxyWithDetail(ctx, in.HTTPProxyPort, spec.url, 5000*time.Millisecond)
						}
						if issuer == "" && err != nil {
							var unkAuth x509.UnknownAuthorityError
							if errors.As(err, &unkAuth) && unkAuth.Cert != nil {
								issuer = unkAuth.Cert.Issuer.CommonName
								if issuer == "" {
									issuer = "Untrusted CA"
								}
							}
						}
						if issuer != "" && (core.LooksLikeAVMitmIssuer(issuer) || issuer == "Untrusted CA") {
							avMu.Lock()
							if avIssuer == "" {
								avIssuer = issuer
							}
							avMu.Unlock()
						}
						ok, geoBlock, rateLimited, detail := classifyServiceStatusWithRateLimit(status, err)
						if wafChallenge {
							ok = false
							geoBlock = false
							detail = fmt.Sprintf("HTTP %d (проверка WAF/CF)", status)
						}
						results[idx] = ServiceCheck{
							Name:         spec.name,
							Host:         spec.host,
							OK:           ok,
							Status:       status,
							LatencyMs:    ms,
							GeoBlock:     geoBlock,
							RateLimited:  rateLimited,
							WAFChallenge: wafChallenge,
							Detail:       detail,
						}
					}(i, tgt)
				}
				var localGeoRes GoogleGeoResult
				var localGeoRan bool
				if wantGoogleGeo {
					swg.Add(1)
					go func() {
						defer swg.Done()
						gCtx, gCancel := context.WithTimeout(ctx, googleTermsProbeTimeout)
						defer gCancel()
						if in.GoogleGeoProbeFn != nil {
							localGeoRes = in.GoogleGeoProbeFn(gCtx, in.HTTPProxyPort)
						} else {
							localGeoRes = probeGoogleTermsViaProxy(gCtx, in.HTTPProxyPort, googleTermsProbeTimeout)
						}
						localGeoRan = true
					}()
				}
				swg.Wait()
				if localGeoRan && localGeoRes.Issuer != "" && core.LooksLikeAVMitmIssuer(localGeoRes.Issuer) && avIssuer == "" {
					avIssuer = localGeoRes.Issuer
				}

				anyGeoBlock := false
				anyRateLimited := false
				anyWAFChallenge := false
				allSvcOK := len(results) > 0
				agOK := true
				gemOK := true
				siteOK := true
				var bestLat int64
				for _, r := range results {
					if !r.OK {
						allSvcOK = false
					}
					if r.GeoBlock {
						anyGeoBlock = true
					}
					if r.RateLimited {
						anyRateLimited = true
					}
					if r.WAFChallenge {
						anyWAFChallenge = true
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
				sig.AntigravityFailed = !agOK && !anyRateLimited && !anyWAFChallenge
				sig.SiteFailed = !siteOK && !anyRateLimited && !anyWAFChallenge
				if localGeoRan {
					geoRes = localGeoRes
					geoRan = true
				}
				if allSvcOK && agOK && gemOK && siteOK && !anyGeoBlock {
					sig.AIReachable = true
					sig.AILatencyMs = bestLat
					sig.AIProbeSummary = fmt.Sprintf("%d мс", bestLat)
				} else if anyGeoBlock {
					sig.AIProbeSummary = "HTTP 403 (регион)"
					sig.AILatencyMs = bestLat
				} else if anyWAFChallenge && !anyGeoBlock && agOK && gemOK {
					sig.WAFChallengeOnly = true
					sig.AIProbeSummary = "Проверка WAF/CF"
					sig.AILatencyMs = bestLat
				} else if anyRateLimited && !anyGeoBlock {
					nonRLFail := false
					for _, r := range results {
						if !r.OK && !r.RateLimited && !r.WAFChallenge {
							nonRLFail = true
							break
						}
					}
					if !nonRLFail {
						sig.RateLimitedOnly = true
						sig.AIProbeSummary = "Перегрузка API (429/503)"
						sig.AILatencyMs = bestLat
					} else {
						sig.TSPU16KBSuspected = true
						sig.AIProbeSummary = "Ошибка через прокси"
					}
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
	if geoRan {
		applyGoogleGeoResult(&sig, geoRes)
	}
	if strings.EqualFold(sig.Mode, "tun") && strings.EqualFold(strings.TrimSpace(sig.EngineState), "connected") {
		if (!sig.TUNActive || (sig.TUNProbeRan && !sig.TUNAdapterUp) || sig.IPv6LeakDetected) && (geoRan || sig.GoogleGeoCountry != "") && !sig.GoogleGeoBlocked {
			sig.GoogleGeoUnverifiedTUN = true
		}
	}
	return EvaluateCausality(sig)
}

func evaluateOSProxySignals(goos string, in ProbeInputs) (pacMismatch, manualConflict, agEnvMissing bool) {
	if in.EngineState == "disconnected" || !in.ApplySystemProxy || in.PACPort <= 0 {
		return false, false, false
	}
	expected := fmt.Sprintf("127.0.0.1:%d", in.PACPort)
	isWin := strings.EqualFold(strings.TrimSpace(goos), "windows")
	autoURL := strings.TrimSpace(in.SystemAutoConfigURL)
	proxyServer := strings.TrimSpace(in.ProxyServer)
	agEnv := strings.TrimSpace(in.AGLSProxyEnv)

	// WinINet AutoConfigURL/ProxyEnable checks apply unconditionally on Windows;
	// on Linux/macOS (where registry reads return empty), only flag when explicitly configured and mismatched.
	if isWin || autoURL != "" {
		pacMismatch = !strings.Contains(strings.ToLower(autoURL), expected)
	}
	if isWin || agEnv != "" {
		agEnvMissing = !strings.Contains(strings.ToLower(agEnv), expected)
	}
	if (isWin || proxyServer != "") && in.ProxyEnable == 1 && proxyServer != "" &&
		!strings.Contains(strings.ToLower(proxyServer), expected) {
		manualConflict = true
	}
	return pacMismatch, manualConflict, agEnvMissing
}

func hostMatchesAnyRule(host string, rules []string) bool {
	h := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	if h == "" {
		return false
	}
	for _, raw := range rules {
		r := strings.TrimSpace(strings.ToLower(raw))
		r = strings.TrimPrefix(r, "*.")
		r = strings.TrimPrefix(r, ".")
		r = strings.TrimSuffix(r, ".")
		if r == "" {
			continue
		}
		if h == r || strings.HasSuffix(h, "."+r) {
			return true
		}
	}
	return false
}

func detectGoogleTermsDirectBypass(in ProbeInputs) (bool, string) {
	if in.GoogleTermsDirectBypassed {
		return true, nonEmptyStr(in.GoogleTermsDirectRule, "custom_direct")
	}
	if hostMatchesAnyRule("policies.google.com", in.CustomDirectDomains) {
		return true, "custom_direct"
	}
	if hostMatchesAnyRule("policies.google.com", in.BypassHosts) {
		return true, "bypass_hosts"
	}
	return false, ""
}

func shouldProbeGoogleGeo(sym, siteHost string) bool {
	switch sym {
	case "full", "antigravity", "ai", "tun":
		return true
	case "site":
		h := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(siteHost)), ".")
		return hostMatchesAnyRule(h, []string{
			"antigravity.google",
			"antigravity.dev",
			"antigravity-unleash.goog",
			"aistudio.google.com",
			"aistudio.google",
			"gemini.google.com",
			"gemini.google",
			"ai.studio",
			"policies.google.com",
			"accounts.google.com",
			"googleapis.com",
			"google.com",
		})
	default:
		return false
	}
}

func isGoogleGeoAffectedHost(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	return strings.Contains(h, "cloudcode-pa") ||
		strings.Contains(h, "generativelanguage") ||
		strings.Contains(h, "aistudio.google") ||
		strings.Contains(h, "gemini.google") ||
		strings.Contains(h, "antigravity.google") ||
		strings.Contains(h, "cloudaicompanion.googleapis.com") ||
		strings.Contains(h, "aicode.googleapis.com")
}

// TakeMaxRunes truncates s to at most maxRunes Unicode code points without splitting multi-byte UTF-8 sequences.
func TakeMaxRunes(s string, maxRunes int) string {
	if maxRunes <= 0 || len(s) <= maxRunes {
		return s
	}
	count := 0
	for idx := range s {
		if count == maxRunes {
			return s[:idx]
		}
		count++
	}
	return s
}

func takeMaxRunes(s string, maxRunes int) string {
	return TakeMaxRunes(s, maxRunes)
}

func applyGoogleGeoResult(sig *SignalSnapshot, geo GoogleGeoResult) {
	if sig == nil {
		return
	}
	if geo.Issuer != "" && core.LooksLikeAVMitmIssuer(geo.Issuer) && sig.AVMitmIssuer == "" {
		sig.AVMitmIssuer = geo.Issuer
	}
	if gc := strings.TrimSpace(geo.Country); gc != "" {
		sig.GoogleGeoCountry = gc
	}
	if geo.Err != nil {
		sig.GoogleGeoErr = takeMaxRunes(strings.TrimSpace(geo.Err.Error()), 96)
	}
	if !geo.Blocked {
		return
	}
	countryLbl := nonEmptyStr(geo.Country, fmt.Sprintf("HTTP %d", geo.HTTPStatus))
	sig.AIGeoBlocked = true
	sig.GoogleGeoBlocked = true
	sig.AIReachable = false
	sig.AIProbeSummary = fmt.Sprintf("Геоблок Google (%s)", countryLbl)
	if sig.AILatencyMs == 0 && geo.LatencyMs > 0 {
		sig.AILatencyMs = geo.LatencyMs
	}
	for i := range sig.Services {
		if sig.Services[i].OK && isGoogleGeoAffectedHost(sig.Services[i].Host) {
			sig.Services[i].OK = false
			sig.Services[i].GeoBlock = true
			sig.Services[i].Detail = fmt.Sprintf("Google Terms: %s (геоблок)", countryLbl)
		}
	}
}

func probeGoogleTermsViaProxy(ctx context.Context, httpProxyPort int, timeout time.Duration) GoogleGeoResult {
	if httpProxyPort <= 0 {
		return GoogleGeoResult{Err: fmt.Errorf("invalid local proxy port %d", httpProxyPort)}
	}
	pu, err := url.Parse(fmt.Sprintf("http://127.0.0.1:%d", httpProxyPort))
	if err != nil {
		return GoogleGeoResult{Err: fmt.Errorf("parse local proxy URL: %w", err)}
	}
	tr := &http.Transport{
		Proxy:             http.ProxyURL(pu),
		DisableKeepAlives: true,
	}
	defer tr.CloseIdleConnections()
	return probeGoogleTermsWithTransport(ctx, tr, googleTermsGeoURL, timeout)
}

func probeGoogleTermsWithTransport(ctx context.Context, tr *http.Transport, targetURL string, timeout time.Duration) GoogleGeoResult {
	pCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	client := &http.Client{
		Transport: tr,
		Timeout:   timeout,
	}
	start := time.Now()
	req, err := http.NewRequestWithContext(pCtx, http.MethodGet, targetURL, nil)
	if err != nil {
		return GoogleGeoResult{LatencyMs: time.Since(start).Milliseconds(), Err: fmt.Errorf("build google terms request: %w", err)}
	}
	req.Header.Set("User-Agent", googleTermsChromeUA)
	req.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
	req.Header.Set("Accept-Language", "en-US,en;q=0.9")
	req.Header.Set("Cookie", googleTermsConsentCook)

	resp, err := client.Do(req)
	elapsed := time.Since(start).Milliseconds()
	if err != nil {
		return GoogleGeoResult{LatencyMs: elapsed, Err: fmt.Errorf("fetch google terms: %w", err)}
	}
	defer func() { _ = resp.Body.Close() }()

	issuer := ""
	if resp.TLS != nil && len(resp.TLS.PeerCertificates) > 0 {
		issuer = resp.TLS.PeerCertificates[0].Issuer.CommonName
	}

	if resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusUnavailableForLegalReasons {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return GoogleGeoResult{
			Blocked:    true,
			HTTPStatus: resp.StatusCode,
			LatencyMs:  elapsed,
			Issuer:     issuer,
		}
	}
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return GoogleGeoResult{
			HTTPStatus: resp.StatusCode,
			LatencyMs:  elapsed,
			Issuer:     issuer,
			Err:        fmt.Errorf("google terms HTTP %d", resp.StatusCode),
		}
	}

	raw, readErr := io.ReadAll(io.LimitReader(resp.Body, googleTermsMaxBodyBytes))
	if readErr != nil && len(raw) == 0 {
		return GoogleGeoResult{
			HTTPStatus: resp.StatusCode,
			LatencyMs:  elapsed,
			Issuer:     issuer,
			Err:        fmt.Errorf("read google terms body: %w", readErr),
		}
	}

	country, ok := parseGoogleTermsCountryVersion(string(raw))
	if !ok {
		return GoogleGeoResult{
			HTTPStatus: resp.StatusCode,
			LatencyMs:  elapsed,
			Issuer:     issuer,
			Err:        fmt.Errorf("google terms country version marker not found"),
		}
	}
	return GoogleGeoResult{
		Country:    country,
		Blocked:    isBlockedGoogleCountryVersion(country),
		HTTPStatus: resp.StatusCode,
		LatencyMs:  elapsed,
		Issuer:     issuer,
	}
}

func parseGoogleTermsCountryVersion(rawHTML string) (string, bool) {
	if strings.TrimSpace(rawHTML) == "" {
		return "", false
	}
	for _, loc := range reGoogleTermsCountryLabel.FindAllStringIndex(rawHTML, -1) {
		rest := takeMaxRunes(rawHTML[loc[1]:], 256)
		if bLoc := reGoogleTermsBlockTag.FindStringIndex(rest); bLoc != nil {
			rest = rest[:bLoc[0]]
		}
		if nl := strings.IndexAny(rest, "\r\n"); nl >= 0 {
			rest = rest[:nl]
		}
		candidate := reGoogleTermsHTMLTag.ReplaceAllString(rest, " ")
		candidate = html.UnescapeString(candidate)
		candidate = strings.ReplaceAll(candidate, "\u00a0", " ")
		if strings.ContainsAny(candidate, "\"\\{}[]=") {
			continue
		}
		candidate = strings.Join(strings.Fields(candidate), " ")
		candidate = strings.TrimRight(candidate, ".,;:!?\"'")
		candidate = strings.TrimSpace(candidate)
		if candidate == "" || len(candidate) > 80 {
			continue
		}
		return candidate, true
	}
	return "", false
}

func isBlockedGoogleCountryVersion(country string) bool {
	norm := strings.ToLower(strings.TrimSpace(country))
	if norm == "" {
		return false
	}
	base := norm
	if idx := strings.IndexAny(base, "(,|·—"); idx >= 0 {
		base = strings.TrimSpace(base[:idx])
	}
	isBlockedExact := func(s string) bool {
		switch s {
		case "russia", "russian federation", "россия", "российская федерация",
			"belarus", "republic of belarus", "беларусь", "республика беларусь",
			"china", "mainland china", "people's republic of china", "китай",
			"hong kong", "hong kong sar", "hong kong sar china", "гонконг",
			"macao", "macau", "macao sar", "macau sar", "macao sar china", "macau sar china", "макао",
			"iran", "islamic republic of iran", "иран",
			"north korea", "democratic people's republic of korea", "dprk", "кндр",
			"syria", "syrian arab republic", "сирия",
			"cuba", "куба",
			"crimea", "крым":
			return true
		}
		return false
	}
	if isBlockedExact(norm) || isBlockedExact(base) {
		return true
	}
	for _, kw := range []string{"russia", "russian federation", "belarus", "россия", "беларусь"} {
		if strings.HasPrefix(norm, kw+" ") || strings.HasPrefix(norm, kw+"-") {
			return true
		}
	}
	return false
}

func isFakeIPv4Addr(ip net.IP) bool {
	v4 := ip.To4()
	return v4 != nil && v4[0] == 198 && (v4[1] == 18 || v4[1] == 19)
}

func isNetUnreachableErr(err error) bool {
	if err == nil {
		return false
	}
	low := strings.ToLower(err.Error())
	return strings.Contains(low, "network is unreachable") ||
		strings.Contains(low, "wsaenetunreach") ||
		strings.Contains(low, "10051")
}

// diagDialRealIP resolves host via diagDoHResolver(), filters out 198.18.0.0/15 FakeIPs,
// and dials the real IP with diagDialCtrlFn() (single fallback without Control on WSAENETUNREACH).
func diagDialRealIP(ctx context.Context, network, addr string, timeout time.Duration) (net.Conn, error) {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		host = addr
		portStr = "443"
	}
	dialHost := strings.Trim(strings.TrimSpace(host), "[]")
	if net.ParseIP(dialHost) == nil {
		rCtx, rCancel := context.WithTimeout(ctx, 1800*time.Millisecond)
		ips, rErr := diagDoHResolver().LookupHost(rCtx, dialHost)
		rCancel()
		if rErr == nil {
			var chosen net.IP
			for _, ip := range ips {
				if ip == nil || isFakeIPv4Addr(ip) || ip.IsLoopback() || ip.IsUnspecified() {
					continue
				}
				if ip.To4() != nil {
					chosen = ip
					break
				}
				if chosen == nil {
					chosen = ip
				}
			}
			if chosen != nil {
				dialHost = chosen.String()
			}
		}
	}
	target := net.JoinHostPort(dialHost, portStr)
	diagDoHMu.Lock()
	ctrlFn := diagDialCtrlFn
	diagDoHMu.Unlock()
	var ctrl func(string, string, syscall.RawConn) error
	if ctrlFn != nil {
		ctrl = ctrlFn()
	}
	d := &net.Dialer{Timeout: timeout, Control: ctrl}
	conn, err := d.DialContext(ctx, network, target)
	if err != nil && ctrl != nil && isNetUnreachableErr(err) {
		d2 := &net.Dialer{Timeout: timeout}
		return d2.DialContext(ctx, network, target)
	}
	return conn, err
}

func parseClockSkewHeader(dateHdr string) (int64, bool) {
	dateHdr = strings.TrimSpace(dateHdr)
	if dateHdr == "" {
		return 0, false
	}
	srvTime, err := http.ParseTime(dateHdr)
	if err != nil {
		return 0, false
	}
	diff := int64(time.Since(srvTime).Seconds())
	if diff < -60 || diff > 60 {
		return diff, true
	}
	return diff, false
}

// detectCaptivePortalAndClock checks captive portal via connectivitycheck.gstatic.com/generate_204
// using DoH-resolved real IP (avoiding TUN FakeIP blackhole), reuses its Date header when !captive,
// and falls back to HEAD http://ya.ru/ with CheckRedirect: ErrUseLastResponse (never following 301->HTTPS).
func detectCaptivePortalAndClock(ctx context.Context) (captive bool, skewSec int64, skewWarn bool) {
	tr := &http.Transport{
		Proxy:             nil,
		DisableKeepAlives: true,
		DialContext: func(dctx context.Context, network, addr string) (net.Conn, error) {
			return diagDialRealIP(dctx, network, addr, 2200*time.Millisecond)
		},
	}
	defer tr.CloseIdleConnections()
	cl := &http.Client{
		Transport: tr,
		Timeout:   2500 * time.Millisecond,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	cCtx, cancel := context.WithTimeout(ctx, 2500*time.Millisecond)
	req, err := http.NewRequestWithContext(cCtx, http.MethodGet, "http://connectivitycheck.gstatic.com/generate_204", nil)
	if err == nil {
		if resp, doErr := cl.Do(req); doErr == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusFound || resp.StatusCode == http.StatusTemporaryRedirect || resp.StatusCode == http.StatusMovedPermanently {
				captive = true
			} else if resp.StatusCode == http.StatusNoContent {
				if dHdr := strings.TrimSpace(resp.Header.Get("Date")); dHdr != "" {
					if diff, warn := parseClockSkewHeader(dHdr); true {
						cancel()
						return false, diff, warn
					}
				}
			}
		}
	}
	cancel()

	if captive {
		// Never trust plain-HTTP Date returned by a captive router portal.
		return true, 0, false
	}

	yCtx, yCancel := context.WithTimeout(ctx, 2500*time.Millisecond)
	defer yCancel()
	yReq, yErr := http.NewRequestWithContext(yCtx, http.MethodHead, "http://ya.ru/", nil)
	if yErr != nil {
		return false, 0, false
	}
	yResp, yDoErr := cl.Do(yReq)
	if yDoErr != nil {
		return false, 0, false
	}
	_ = yResp.Body.Close()
	skewSec, skewWarn = parseClockSkewHeader(yResp.Header.Get("Date"))
	return false, skewSec, skewWarn
}

func detectCaptivePortal(ctx context.Context) bool {
	captive, _, _ := detectCaptivePortalAndClock(ctx)
	return captive
}

func measureClockSkewHTTP(ctx context.Context) (int64, bool) {
	_, skewSec, skewWarn := detectCaptivePortalAndClock(ctx)
	return skewSec, skewWarn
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

var (
	diagDoHOnce     sync.Once
	diagDoHInstance *core.DohResolver
	diagDoHMu       sync.Mutex
	diagDialCtrlFn  func() func(network, address string, c syscall.RawConn) error
	diagTUNActiveFn func() bool
)

// SetTUNActiveProvider wires live TUN active state into standalone site checks.
func SetTUNActiveProvider(fn func() bool) {
	diagDoHMu.Lock()
	diagTUNActiveFn = fn
	diagDoHMu.Unlock()
}

func diagTUNActive() bool {
	diagDoHMu.Lock()
	fn := diagTUNActiveFn
	diagDoHMu.Unlock()
	if fn == nil {
		return false
	}
	return fn()
}

// SetDoHDialControlProvider wires diagnostic DoH probes to the active TUN physical NIC dial control.
func SetDoHDialControlProvider(fn func() func(network, address string, c syscall.RawConn) error) {
	diagDoHMu.Lock()
	diagDialCtrlFn = fn
	inst := diagDoHInstance
	diagDoHMu.Unlock()
	if inst != nil {
		inst.SetDialControlProvider(fn)
	}
}

func diagDoHResolver() *core.DohResolver {
	diagDoHOnce.Do(func() {
		inst := core.NewDohResolver(nil, nil)
		diagDoHMu.Lock()
		fn := diagDialCtrlFn
		diagDoHInstance = inst
		diagDoHMu.Unlock()
		if fn != nil {
			inst.SetDialControlProvider(fn)
		}
	})
	return diagDoHInstance
}

func summarizeLeakedAISockets(leaked []core.SocketProcessInfo) (count int, primaryProc, primaryPath string, appKinds []string) {
	seen := make(map[string]struct{}, 4)
	for _, l := range leaked {
		p := strings.TrimSpace(l.Process)
		if !core.IsAIProcessName(p) {
			continue
		}
		count++
		if primaryProc == "" {
			primaryProc = p
			primaryPath = strings.TrimSpace(l.ProcessPath)
		}
		if kind := classifyLeakedAIKind(p, l.ProcessPath); kind != "" {
			if _, dup := seen[kind]; !dup {
				seen[kind] = struct{}{}
				appKinds = append(appKinds, kind)
			}
		}
	}
	return count, primaryProc, primaryPath, appKinds
}

func ipStringsFromSlice(ips []net.IP, maxCount int) []string {
	if len(ips) == 0 {
		return nil
	}
	out := make([]string, 0, len(ips))
	seen := make(map[string]struct{}, len(ips))
	for _, ip := range ips {
		if ip == nil {
			continue
		}
		s := ip.String()
		if _, dup := seen[s]; dup {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
		if maxCount > 0 && len(out) >= maxCount {
			break
		}
	}
	return out
}

// TestSite checks Smart PAC routing and executes 3 honest checks (OS DNS vs DoH,
// Direct via OS-resolved IP vs Tunnel, and 403/451/CF Challenge geo-block detection).
// TestSite executes the 3-stage honest site check via the shared core.EvaluateSiteStandalone helper.
func TestSite(ctx context.Context, rawTarget string, customDomains, bypassHosts []string, proxyPorts ...int) (SiteTestResult, error) {
	httpProxyPort := 0
	if len(proxyPorts) > 0 {
		httpProxyPort = proxyPorts[0]
	}
	return TestSiteWithTUN(ctx, rawTarget, customDomains, bypassHosts, diagTUNActive(), httpProxyPort)
}

// TestSiteWithTUN executes the 3-stage honest site check with explicit TUN active state and optional HTTP proxy port.
func TestSiteWithTUN(ctx context.Context, rawTarget string, customDomains, bypassHosts []string, tunActive bool, httpProxyPort int) (SiteTestResult, error) {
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
		if res.AlreadyProxy {
			res.VerdictCode = "TUNNEL_OK"
		} else {
			res.VerdictCode = "DIRECT_OK"
		}
		return res, nil
	}

	diagDoHMu.Lock()
	ctrlFn := diagDialCtrlFn
	diagDoHMu.Unlock()
	var dialCtrl func(string, string, syscall.RawConn) error
	if ctrlFn != nil {
		dialCtrl = ctrlFn()
	}

	eval, evalErr := core.EvaluateSiteStandalone(ctx, dom, core.SiteEvalOptions{
		CustomDomains: customDomains,
		BypassHosts:   bypassHosts,
		TUNActive:     tunActive,
		HTTPProxyPort: httpProxyPort,
		Resolver:      diagDoHResolver(),
		DialControl:   dialCtrl,
	})
	if evalErr != nil {
		return res, evalErr
	}
	res.PACRoute = nonEmptyStr(eval.PACRoute, route)
	res.AlreadyProxy = res.PACRoute == "PROXY"
	res.OSDNSIPs = eval.OSDNSIPs
	res.DohIPs = eval.DohIPs
	res.DNSPoisoned = eval.DNSPoisoned
	res.GeoBlockedOnNode = eval.GeoBlockedOnNode
	res.VerdictCode = eval.VerdictCode
	res.RecommendedAction = eval.RecommendedAction
	res.SuggestAdd = eval.CanAddToTunnel

	switch {
	case eval.GeoBlockedOnNode:
		res.Status = "blocked"
		res.LatencyMs = eval.ProxyMs
		res.Summary = nonEmptyStr(eval.VerdictRu, fmt.Sprintf("403 Гео / CF-блок на текущем узле (%s) — смените узел выхода.", eval.GeoBlockReason))
		return res, nil
	case eval.DNSPoisoned && !res.AlreadyProxy:
		res.Status = "blocked"
		res.LatencyMs = eval.DirectMs
		res.Summary = nonEmptyStr(eval.VerdictRu, fmt.Sprintf("DNS-подмена у провайдера (%s) — добавьте сайт в обход.", eval.DNSPoisonReason))
		return res, nil
	case eval.DirectOK:
		res.Status = "ok"
		res.LatencyMs = eval.DirectMs
		if res.AlreadyProxy {
			res.VerdictCode = "TUNNEL_OK"
			res.Summary = fmt.Sprintf("Домен уже в обходе (Smart PAC -> PROXY). Прямой отклик: %d мс.", eval.DirectMs)
		} else {
			res.VerdictCode = "DIRECT_OK"
			res.Summary = fmt.Sprintf("Открывается напрямую (%d мс), маршрут сейчас DIRECT.", eval.DirectMs)
		}
		return res, nil
	default:
		res.LatencyMs = eval.DirectMs
		if strings.Contains(strings.ToLower(eval.DirectErr), "timeout") || strings.Contains(strings.ToLower(eval.DirectErr), "deadline exceeded") {
			res.Status = "timeout"
			res.Summary = "Таймаут прямого TLS-соединения (возможна блокировка ТСПУ)."
		} else {
			res.Status = "blocked"
			if eval.DirectErr != "" {
				res.Summary = fmt.Sprintf("Прямой TLS не прошёл: %s", TakeMaxRunes(eval.DirectErr, 120))
			} else if eval.ProxyErr != "" {
				res.Summary = fmt.Sprintf("Ошибка через прокси: %s", TakeMaxRunes(eval.ProxyErr, 120))
			} else {
				res.Summary = nonEmptyStr(eval.VerdictRu, "Сайт недоступен напрямую.")
			}
		}
		res.VerdictCode = "DIRECT_BLOCKED"
		if httpProxyPort > 0 && eval.ProxyOK && !res.AlreadyProxy {
			res.Summary = fmt.Sprintf("Блок ТСПУ напрямую, но через туннель открывается (%d мс, HTTP %d) — добавьте в обход!", eval.ProxyMs, eval.ProxyStatus)
		} else if httpProxyPort > 0 && eval.ProxyErr != "" && res.AlreadyProxy {
			res.Summary = fmt.Sprintf("Ошибка через прокси: %s", TakeMaxRunes(eval.ProxyErr, 120))
		}
		if !res.AlreadyProxy {
			res.SuggestAdd = true
			res.RecommendedAction = "add_domain"
		}
		return res, nil
	}
}

func httpGetViaProxySiteCheck(ctx context.Context, httpProxyPort int, targetURL string, timeout time.Duration) (latencyMs int64, status int, geoBlocked bool, geoReason string, err error) {
	pCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	pu, err := url.Parse(fmt.Sprintf("http://127.0.0.1:%d", httpProxyPort))
	if err != nil {
		return 0, 0, false, "", err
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
		return time.Since(start).Milliseconds(), 0, false, "", err
	}
	req.Header.Set("User-Agent", googleTermsChromeUA)
	resp, err := client.Do(req)
	elapsed := time.Since(start).Milliseconds()
	if err != nil {
		return elapsed, 0, false, "", err
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	geoBlocked, geoReason = core.DetectSiteGeoOrChallenge(resp.StatusCode, resp.Header, body)
	return elapsed, resp.StatusCode, geoBlocked, geoReason, nil
}

// HTTPGetViaProxy executes a real bounded HTTPS GET through the local HTTP proxy port and returns latency & status.
func HTTPGetViaProxy(ctx context.Context, httpProxyPort int, targetURL string, timeout time.Duration) (int64, int, error) {
	ms, status, _, err := httpGetViaProxyWithMeta(ctx, httpProxyPort, targetURL, timeout)
	return ms, status, err
}

func httpGetViaProxyWithMeta(ctx context.Context, httpProxyPort int, targetURL string, timeout time.Duration) (int64, int, string, error) {
	ms, status, issuer, _, err := httpGetViaProxyWithDetail(ctx, httpProxyPort, targetURL, timeout)
	return ms, status, issuer, err
}

func httpGetViaProxyWithDetail(ctx context.Context, httpProxyPort int, targetURL string, timeout time.Duration) (int64, int, string, bool, error) {
	pCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	pu, err := url.Parse(fmt.Sprintf("http://127.0.0.1:%d", httpProxyPort))
	if err != nil {
		return 0, 0, "", false, err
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
		return time.Since(start).Milliseconds(), 0, "", false, err
	}
	req.Header.Set("User-Agent", googleTermsChromeUA)
	resp, err := client.Do(req)
	elapsed := time.Since(start).Milliseconds()
	if err != nil {
		return elapsed, 0, "", false, err
	}
	defer func() { _ = resp.Body.Close() }()
	var body []byte
	if resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusServiceUnavailable || strings.EqualFold(strings.TrimSpace(resp.Header.Get("Cf-Mitigated")), "challenge") {
		body, _ = io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	} else {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	}
	wafChallenge := detectWAFChallengeOnly(resp.StatusCode, resp.Header, body)
	issuer := ""
	if resp.TLS != nil && len(resp.TLS.PeerCertificates) > 0 {
		issuer = resp.TLS.PeerCertificates[0].Issuer.CommonName
	}
	return elapsed, resp.StatusCode, issuer, wafChallenge, nil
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
	rawConn, err := diagDialRealIP(pCtx, "tcp", addr, timeout)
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
