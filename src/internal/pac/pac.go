package pac

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"pixeltunnel-v4/internal/config"
)

// DefaultOAuthTurnstileHosts lists exact OAuth + Turnstile + Captcha hostnames (never HTTPS paths)
// routed through a single pinned exit country during the 3-minute Clean OAuth window.
var DefaultOAuthTurnstileHosts = []string{
	"accounts.google.com",
	"oauth2.googleapis.com",
	"accounts.youtube.com",
	"challenges.cloudflare.com",
	"auth.openai.com",
	"auth0.openai.com",
	"clerk.com",
	"workos.com",
	"login.microsoftonline.com",
	"recaptcha.net",
}

var (
	preNormBuiltinSelfBypass []string
	preNormRUDirect          []string
	preNormAIAndIDE          []string
)

func init() {
	preNormBuiltinSelfBypass = mergeUnique(config.BuiltinSelfBypassDomains)
	preNormRUDirect = mergeUnique(config.RUDirectDomains)
	preNormAIAndIDE = mergeUnique(config.AIAndIDEDomains)
}

// GenerateSmartPACJS produces a Zero-DNS Smart PAC v4 script.
// Precedence: private/plain -> bypassHosts -> customDomains -> RU direct -> AIAndIDEDomains -> DIRECT.
func GenerateSmartPACJS(httpProxyPort, socksPort int, customDomains, bypassHosts []string) string {
	return GenerateSmartPACJSWithOAuth(httpProxyPort, socksPort, customDomains, nil, bypassHosts)
}

// GenerateSmartPACJSWithOAuth produces a Zero-DNS Smart PAC v4 script with an optional temporary
// 3-minute OAuth + Turnstile domain tier evaluated ahead of RU/DIRECT split rules.
func GenerateSmartPACJSWithOAuth(httpProxyPort, socksPort int, customDomains, oauthDomains, bypassHosts []string) string {
	if httpProxyPort <= 0 {
		httpProxyPort = config.DefaultHTTPProxyPort
	}
	if socksPort <= 0 {
		socksPort = config.DefaultSOCKSPort
	}

	bypass := mergeUnique(preNormBuiltinSelfBypass, bypassHosts)
	oauth := mergeUnique(oauthDomains)
	custom := mergeUnique(customDomains)
	ruDirect := preNormRUDirect
	aiProxy := preNormAIAndIDE

	bypassJSON, _ := json.Marshal(bypass)
	oauthJSON, _ := json.Marshal(oauth)
	customJSON, _ := json.Marshal(custom)
	ruDirectJSON, _ := json.Marshal(ruDirect)
	aiProxyJSON, _ := json.Marshal(aiProxy)
	chainJSON, _ := json.Marshal(fmt.Sprintf("PROXY 127.0.0.1:%d; SOCKS5 127.0.0.1:%d", httpProxyPort, socksPort))

	var b strings.Builder
	b.WriteString("// PixelTunnel v4 Smart PAC (Zero local DNS queries)\n")
	b.WriteString("var _pxFind = (function() {\n")
	b.WriteString("var BYPASS_RULES = ")
	b.Write(bypassJSON)
	b.WriteString(";\nvar TEMP_OAUTH_RULES = ")
	b.Write(oauthJSON)
	b.WriteString(";\nvar CUSTOM_PROXY_RULES = ")
	b.Write(customJSON)
	b.WriteString(";\nvar DIRECT_RULES = ")
	b.Write(ruDirectJSON)
	b.WriteString(";\nvar AI_PROXY_RULES = ")
	b.Write(aiProxyJSON)
	b.WriteString(";\nvar PROXY_CHAIN = ")
	b.Write(chainJSON)
	b.WriteString(";\n\n")

	b.WriteString(`function _endsWith(str, suf) {
  return str.length >= suf.length && str.slice(str.length - suf.length) === suf;
}

function _matchRule(h, rule) {
  if (!rule) return false;
  if (rule.charAt(0) === '.') {
    return _endsWith(h, rule) || h === rule.slice(1);
  }
  return h === rule || _endsWith(h, '.' + rule);
}

function _isPrivateIPLiteral(h) {
  if (h === 'localhost' || h === '::1' || h === '[::1]' || h === '0.0.0.0') return true;
  if (/^127\./.test(h) || /^10\./.test(h) || /^192\.168\./.test(h) || /^169\.254\./.test(h)) return true;
  var m172 = /^172\.(\d+)\./.exec(h);
  if (m172) {
    var sec = parseInt(m172[1], 10);
    if (sec >= 16 && sec <= 31) return true;
  }
  var m100 = /^100\.(\d+)\./.exec(h);
  if (m100) {
    var sec100 = parseInt(m100[1], 10);
    if (sec100 >= 64 && sec100 <= 127) return true;
  }
  var raw6 = h.replace(/^\[|\]$/g, '');
  if (raw6.indexOf(':') >= 0 && /^(fc|fd|fe80)/i.test(raw6)) return true;
  return false;
}

return function(url, host) {
  var h = (host || '').toLowerCase().replace(/\.$/, '');
  if (!h || isPlainHostName(h) || _isPrivateIPLiteral(h)) {
    return 'DIRECT';
  }
  for (var b = 0; b < BYPASS_RULES.length; b++) {
    if (_matchRule(h, BYPASS_RULES[b])) return 'DIRECT';
  }
  for (var oa = 0; oa < TEMP_OAUTH_RULES.length; oa++) {
    if (_matchRule(h, TEMP_OAUTH_RULES[oa])) return PROXY_CHAIN;
  }
  for (var cp = 0; cp < CUSTOM_PROXY_RULES.length; cp++) {
    if (_matchRule(h, CUSTOM_PROXY_RULES[cp])) return PROXY_CHAIN;
  }
  if (_endsWith(h, '.ru') || _endsWith(h, '.рф') || _endsWith(h, '.xn--p1ai') || _endsWith(h, '.su') || _endsWith(h, '.by')) {
    return 'DIRECT';
  }
  for (var d = 0; d < DIRECT_RULES.length; d++) {
    if (_matchRule(h, DIRECT_RULES[d])) return 'DIRECT';
  }
  for (var p = 0; p < AI_PROXY_RULES.length; p++) {
    if (_matchRule(h, AI_PROXY_RULES[p])) return PROXY_CHAIN;
  }
  return 'DIRECT';
};
})();

function FindProxyForURL(url, host) {
  return _pxFind(url, host);
}
`)
	return b.String()
}

// MatchHostRoute mirrors FindProxyForURL in Go for diagnostics and unit verification.
func MatchHostRoute(host string, customDomains, bypassHosts []string) string {
	return MatchHostRouteWithOAuth(host, customDomains, nil, bypassHosts)
}

// MatchHostRouteWithOAuth mirrors FindProxyForURL including optional temporary OAuth domains.
func MatchHostRouteWithOAuth(host string, customDomains, oauthDomains, bypassHosts []string) string {
	h := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	if h == "" || !strings.Contains(h, ".") || isPrivateIPLiteral(h) {
		return "DIRECT"
	}
	for _, b := range preNormBuiltinSelfBypass {
		if matchNormalizedDomainRule(h, b) {
			return "DIRECT"
		}
	}
	for _, b := range bypassHosts {
		if matchDomainRule(h, b) {
			return "DIRECT"
		}
	}
	for _, o := range oauthDomains {
		if matchDomainRule(h, o) {
			return "PROXY"
		}
	}
	for _, c := range customDomains {
		if matchDomainRule(h, c) {
			return "PROXY"
		}
	}
	for _, suf := range []string{".ru", ".рф", ".xn--p1ai", ".su", ".by"} {
		if strings.HasSuffix(h, suf) {
			return "DIRECT"
		}
	}
	for _, d := range preNormRUDirect {
		if matchNormalizedDomainRule(h, d) {
			return "DIRECT"
		}
	}
	for _, p := range preNormAIAndIDE {
		if matchNormalizedDomainRule(h, p) {
			return "PROXY"
		}
	}
	return "DIRECT"
}

func matchNormalizedDomainRule(h, r string) bool {
	if r == "" {
		return false
	}
	if strings.HasPrefix(r, ".") {
		return strings.HasSuffix(h, r) || h == strings.TrimPrefix(r, ".")
	}
	return h == r || strings.HasSuffix(h, "."+r)
}

func matchDomainRule(h, rule string) bool {
	return matchNormalizedDomainRule(h, strings.ToLower(strings.TrimSpace(rule)))
}

func isPrivateIPLiteral(h string) bool {
	raw := strings.Trim(h, "[]")
	if raw == "localhost" || raw == "::1" || raw == "0.0.0.0" {
		return true
	}
	if ip := net.ParseIP(raw); ip != nil {
		return ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsUnspecified()
	}
	return false
}

func mergeUnique(lists ...[]string) []string {
	seen := make(map[string]struct{})
	out := make([]string, 0, 32)
	for _, l := range lists {
		for _, item := range l {
			norm := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(item)), ".")
			if norm == "" {
				continue
			}
			if _, ok := seen[norm]; ok {
				continue
			}
			seen[norm] = struct{}{}
			out = append(out, norm)
		}
	}
	return out
}

// PACServer serves /proxy.pac and /health on loopback without interfering with live v3.1.0 ports.
type PACServer struct {
	mu      sync.RWMutex
	pacJS   string
	addr    string
	ln      net.Listener
	srv     *http.Server
	running bool
}

// NewPACServer constructs an isolated loopback PAC server.
func NewPACServer(initialJS string) *PACServer {
	return &PACServer{pacJS: initialJS}
}

// UpdateJS hot-swaps the served PAC script.
func (p *PACServer) UpdateJS(js string) {
	p.mu.Lock()
	p.pacJS = js
	p.mu.Unlock()
}

// Start binds to listenAddr (e.g. "127.0.0.1:17899" or "127.0.0.1:0") and starts serving.
func (p *PACServer) Start(listenAddr string) (string, error) {
	p.mu.Lock()
	if p.running {
		addr := p.addr
		p.mu.Unlock()
		return addr, nil
	}
	p.mu.Unlock()

	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		return "", fmt.Errorf("pac listen %s: %w", listenAddr, err)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/proxy.pac", func(w http.ResponseWriter, r *http.Request) {
		if !isValidLoopbackHost(r, p.Addr()) {
			http.Error(w, "Invalid Host", http.StatusForbidden)
			return
		}
		if isDisallowedPACBrowserRequest(r) {
			http.Error(w, "Forbidden", http.StatusForbidden)
			return
		}
		p.mu.RLock()
		body := p.pacJS
		p.mu.RUnlock()
		w.Header().Set("Content-Type", "application/x-ns-proxy-autoconfig; charset=utf-8")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write([]byte(body))
	})
	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		_, _ = w.Write([]byte(`{"ok":true,"service":"pixeltunnel-v4-pac"}`))
	})

	srv := &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 3 * time.Second,
	}

	p.mu.Lock()
	p.ln = ln
	p.srv = srv
	p.addr = ln.Addr().String()
	p.running = true
	bound := p.addr
	p.mu.Unlock()

	go func() {
		_ = srv.Serve(ln)
	}()
	return bound, nil
}

// Stop shuts down the loopback PAC HTTP server cleanly.
func (p *PACServer) Stop() {
	p.mu.Lock()
	srv := p.srv
	ln := p.ln
	p.srv = nil
	p.ln = nil
	p.addr = ""
	p.running = false
	p.mu.Unlock()

	if srv != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		_ = srv.Shutdown(ctx)
		cancel()
	} else if ln != nil {
		_ = ln.Close()
	}
}

// Addr returns the active listen address or empty string when stopped.
func (p *PACServer) Addr() string {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.addr
}

func isValidLoopbackHost(r *http.Request, boundAddr string) bool {
	if r == nil || r.Host == "" {
		return false
	}
	_, portStr, err := net.SplitHostPort(boundAddr)
	if err != nil || portStr == "" {
		return false
	}
	return r.Host == "127.0.0.1:"+portStr ||
		strings.EqualFold(r.Host, "localhost:"+portStr) ||
		r.Host == "[::1]:"+portStr
}

func isDisallowedPACBrowserRequest(r *http.Request) bool {
	if r == nil {
		return false
	}
	if strings.TrimSpace(r.Header.Get("Origin")) != "" || strings.TrimSpace(r.Header.Get("Referer")) != "" {
		return true
	}
	if strings.EqualFold(strings.TrimSpace(r.Header.Get("Sec-Fetch-Dest")), "script") {
		return true
	}
	if strings.EqualFold(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site")), "cross-site") {
		return true
	}
	return false
}
