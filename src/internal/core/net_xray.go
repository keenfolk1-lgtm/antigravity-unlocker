package core

import (
	"bufio"
	"container/list"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// RouteRadarEntry records one routed TCP/UDP/HTTP connection in the 100-entry ring buffer.
type RouteRadarEntry struct {
	Seq       uint64 `json:"seq"`
	TS        int64  `json:"ts"`
	Time      string `json:"time"`
	PID       int    `json:"pid"`
	Process   string `json:"process"`
	Domain    string `json:"domain"`
	Port      int    `json:"port"`
	Proto     string `json:"proto"`
	Action    string `json:"action"` // "PROXY" or "DIRECT"
	Rule      string `json:"rule"`
	Node      string `json:"node"`
	Role      string `json:"role"`
	PingMs           int64  `json:"ping_ms"`
	BytesUp          int64  `json:"bytes_up"`
	BytesDown        int64  `json:"bytes_down"`
	Error            string `json:"error,omitempty"`
	SuspectedBlocked bool   `json:"suspected_blocked,omitempty"`
}

type radarUDPKey struct {
	Proto  string
	Domain string
	Action string
}

type radarNode struct {
	entry     RouteRadarEntry
	udpKey    radarUDPKey
	isTUNUDP  bool
	aliasSeqs []uint64
	orderElem *list.Element
	udpElem   *list.Element
}

// RouteRadar is a fixed-capacity lock-safe ring buffer of live routing events.
// TUN-UDP entries are coalesced by (Proto, Domain, Action) with O(1) lookup and
// capped at 30% of capacity so STUN/ICE bursts never evict TCP/AI routes.
type RouteRadar struct {
	mu          sync.RWMutex
	capSize     int
	udpMaxSlots int
	order       *list.List
	udpOrder    *list.List
	udpIndex    map[radarUDPKey]*radarNode
	seqIndex    map[uint64]*radarNode
	seq         atomic.Uint64
}

// NewRouteRadar constructs a RouteRadar ring buffer (default capacity 100).
func NewRouteRadar(capacity int) *RouteRadar {
	if capacity <= 0 {
		capacity = 100
	}
	udpMax := (capacity * 30) / 100
	if udpMax < 1 {
		udpMax = 1
	}
	return &RouteRadar{
		capSize:     capacity,
		udpMaxSlots: udpMax,
		order:       list.New(),
		udpOrder:    list.New(),
		udpIndex:    make(map[radarUDPKey]*radarNode),
		seqIndex:    make(map[uint64]*radarNode),
	}
}

func (r *RouteRadar) evictNodeLocked(n *radarNode) {
	if n == nil {
		return
	}
	if n.orderElem != nil {
		r.order.Remove(n.orderElem)
		n.orderElem = nil
	}
	if n.udpElem != nil {
		r.udpOrder.Remove(n.udpElem)
		n.udpElem = nil
	}
	if n.isTUNUDP {
		if cur, ok := r.udpIndex[n.udpKey]; ok && cur == n {
			delete(r.udpIndex, n.udpKey)
		}
	}
	delete(r.seqIndex, n.entry.Seq)
	for _, s := range n.aliasSeqs {
		delete(r.seqIndex, s)
	}
	n.aliasSeqs = nil
}

// Record appends (or coalesces for TUN-UDP) an entry into the bounded radar buffer.
func (r *RouteRadar) Record(ent RouteRadarEntry) uint64 {
	seq := r.seq.Add(1)
	now := time.Now()
	if ent.TS == 0 {
		ent.TS = now.Unix()
	}
	if ent.Time == "" {
		ent.Time = now.Format("15:04:05")
	}
	ent.Seq = seq

	r.mu.Lock()
	defer r.mu.Unlock()

	if ent.Proto == "TUN-UDP" {
		key := radarUDPKey{Proto: ent.Proto, Domain: ent.Domain, Action: ent.Action}
		if existing, ok := r.udpIndex[key]; ok {
			prevSeq := existing.entry.Seq
			ent.BytesUp += existing.entry.BytesUp
			ent.BytesDown += existing.entry.BytesDown
			if ent.PID == 0 && existing.entry.PID != 0 {
				ent.PID = existing.entry.PID
				ent.Process = existing.entry.Process
			}
			if prevSeq != 0 {
				if len(existing.aliasSeqs) >= 32 {
					dropped := existing.aliasSeqs[0]
					copy(existing.aliasSeqs, existing.aliasSeqs[1:])
					existing.aliasSeqs[len(existing.aliasSeqs)-1] = prevSeq
					delete(r.seqIndex, dropped)
				} else {
					existing.aliasSeqs = append(existing.aliasSeqs, prevSeq)
				}
			}
			existing.entry = ent
			r.seqIndex[seq] = existing
			r.order.MoveToFront(existing.orderElem)
			r.udpOrder.MoveToFront(existing.udpElem)
			return seq
		}

		for len(r.udpIndex) >= r.udpMaxSlots && r.udpOrder.Len() > 0 {
			back := r.udpOrder.Back()
			if back == nil {
				break
			}
			r.evictNodeLocked(back.Value.(*radarNode))
		}
		for r.order.Len() >= r.capSize {
			back := r.order.Back()
			if back == nil {
				break
			}
			r.evictNodeLocked(back.Value.(*radarNode))
		}

		node := &radarNode{
			entry:    ent,
			udpKey:   key,
			isTUNUDP: true,
		}
		node.orderElem = r.order.PushFront(node)
		node.udpElem = r.udpOrder.PushFront(node)
		r.udpIndex[key] = node
		r.seqIndex[seq] = node
		return seq
	}

	for r.order.Len() >= r.capSize {
		back := r.order.Back()
		if back == nil {
			break
		}
		r.evictNodeLocked(back.Value.(*radarNode))
	}

	node := &radarNode{entry: ent}
	node.orderElem = r.order.PushFront(node)
	r.seqIndex[seq] = node
	return seq
}

// UpdateTraffic adds bytes transferred to an existing entry matching seq in O(1) if still present.
func (r *RouteRadar) UpdateTraffic(seq uint64, bytesUp, bytesDown int64, errStr string) {
	if seq == 0 {
		return
	}
	r.mu.Lock()
	if node, ok := r.seqIndex[seq]; ok && node != nil {
		node.entry.BytesUp += bytesUp
		node.entry.BytesDown += bytesDown
		if errStr != "" {
			node.entry.Error = errStr
		}
	}
	r.mu.Unlock()
}

// MarkBlocked flags an existing RouteRadar entry as suspected blocked when a DIRECT transfer fails/resets.
func (r *RouteRadar) MarkBlocked(seq uint64, errStr string) {
	if r == nil || seq == 0 {
		return
	}
	r.mu.Lock()
	if node, ok := r.seqIndex[seq]; ok && node != nil {
		node.entry.SuspectedBlocked = true
		if errStr != "" && node.entry.Error == "" {
			node.entry.Error = errStr
		}
	}
	r.mu.Unlock()
}

func isSuspectedBlockError(action, domain, errStr string) bool {
	if !strings.EqualFold(action, "DIRECT") || strings.TrimSpace(errStr) == "" {
		return false
	}
	d := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(domain), "."))
	if d == "" || !strings.Contains(d, ".") || net.ParseIP(d) != nil {
		return false
	}
	if strings.HasSuffix(d, ".ru") || strings.HasSuffix(d, ".su") || strings.HasSuffix(d, ".xn--p1ai") ||
		strings.HasSuffix(d, ".local") || isPixelStoreSNI(d) {
		return false
	}
	for _, noise := range []string{
		"google-analytics.com", "googletagmanager.com", "doubleclick.net",
		"mc.yandex", "sentry.io", "amplitude.com", "segment.io",
	} {
		if d == noise || strings.HasSuffix(d, "."+noise) {
			return false
		}
	}
	el := strings.ToLower(errStr)
	for _, sig := range []string{
		"reset", "wsarecv", "broken pipe", "eof", "timeout", "deadline", "refused", "aborted",
	} {
		if strings.Contains(el, sig) {
			return true
		}
	}
	return false
}

// List returns up to limit entries ordered newest-first.
func (r *RouteRadar) List(limit int) []RouteRadarEntry {
	r.mu.RLock()
	defer r.mu.RUnlock()
	n := r.order.Len()
	if limit <= 0 || limit > n {
		limit = n
	}
	out := make([]RouteRadarEntry, 0, limit)
	for el := r.order.Front(); el != nil && len(out) < limit; el = el.Next() {
		out = append(out, el.Value.(*radarNode).entry)
	}
	return out
}

// AIProviderPulse mirrors PixelCore_v3_Server /api/v4/ai-pulse provider status.
type AIProviderPulse struct {
	Status    string `json:"status"` // "ok", "degraded", "down"
	HTTPCode  int    `json:"http_code"`
	LatencyMs int64  `json:"latency_ms"`
	Host      string `json:"host"`
}

// AIPulseResponse matches server /api/v4/ai-pulse JSON schema 100%.
type AIPulseResponse struct {
	OK        bool                       `json:"ok"`
	Node      string                     `json:"node"`
	CheckedAt int64                      `json:"checked_at"`
	TTLSec    int                        `json:"ttl_sec"`
	Cached    bool                       `json:"cached"`
	Providers map[string]AIProviderPulse `json:"providers"`
}

// XRayCard represents one diagnostic card in Diagnostics 4.0.
type XRayCard struct {
	ID        string         `json:"id"`
	Title     string         `json:"title"`
	Status    string         `json:"status"` // "ok", "warn", "fail"
	Summary   string         `json:"summary"`
	LatencyMs int64          `json:"latency_ms"`
	Metrics   map[string]any `json:"metrics,omitempty"`
}

// XRayReport is the complete 6-card Diagnostics 4.0 payload with local report text only (NO #PT codes).
type XRayReport struct {
	OK         bool               `json:"ok"`
	CheckedAt  int64              `json:"checked_at"`
	DurationMs int64              `json:"duration_ms"`
	Overall    string             `json:"overall"` // "ok", "warn", "fail"
	Cards      []XRayCard         `json:"cards"`
	TUNStatus  *TUNStatusSnapshot `json:"tun_status,omitempty"`
	ReportText string             `json:"report_text"`
}

type aiPulseCall struct {
	done chan struct{}
	resp *AIPulseResponse
}

// XRayRunner executes non-destructive Diagnostics 4.0 and AI Pulse checks.
type XRayRunner struct {
	cfgFn       func() *EngineConfig
	mux         *MuxManager
	resolver    *DohResolver
	radar       *RouteRadar
	tunFn       func() TUNStatusSnapshot
	pulseMu         sync.Mutex
	cachedPulse     *AIPulseResponse
	cachedPulseNode string
	pulseExp        time.Time
	pulseFlight     *aiPulseCall
}

// NewXRayRunner creates an XRayRunner tied to MuxManager and DohResolver.
func NewXRayRunner(cfgFn func() *EngineConfig, mux *MuxManager, resolver *DohResolver, radar *RouteRadar) *XRayRunner {
	return &XRayRunner{
		cfgFn:    cfgFn,
		mux:      mux,
		resolver: resolver,
		radar:    radar,
	}
}

// SetTUNStatusProvider registers a callback to include live TUN status in Diagnostics 4.0 reports.
func (x *XRayRunner) SetTUNStatusProvider(fn func() TUNStatusSnapshot) {
	if x != nil {
		x.tunFn = fn
	}
}

// InvalidateAIPulseCache clears the cached AI Pulse response so the next check probes the active node freshly.
func (x *XRayRunner) InvalidateAIPulseCache() {
	if x == nil {
		return
	}
	x.pulseMu.Lock()
	x.cachedPulse = nil
	x.cachedPulseNode = ""
	x.pulseExp = time.Time{}
	x.pulseMu.Unlock()
}

func (x *XRayRunner) currentActiveNodeKey() string {
	if x == nil {
		return ""
	}
	if x.mux != nil {
		if snap := x.mux.Snapshot(); strings.TrimSpace(snap.ActiveNode) != "" {
			return strings.TrimSpace(snap.ActiveNode)
		}
	}
	if x.cfgFn != nil {
		if cfg := x.cfgFn(); cfg != nil {
			return strings.TrimSpace(cfg.ActiveNode.Name)
		}
	}
	return ""
}

// QueryAIPulse fetches AI provider reachability over the authenticated mux session
// (`diag.internal.pixel:443` AI_PULSE), falling back to signed /api/v4/ai-pulse and
// finally direct mux TLS probes for v1.9.0 nodes. Concurrent callers share a single flight
// so replay nonces on /api/v4/ai-pulse are never collided.
func (x *XRayRunner) QueryAIPulse(ctx context.Context) *AIPulseResponse {
	nodeKey := x.currentActiveNodeKey()
	x.pulseMu.Lock()
	if x.cachedPulse != nil && time.Now().Before(x.pulseExp) && (nodeKey == "" || x.cachedPulseNode == nodeKey) {
		cp := *x.cachedPulse
		cp.Cached = true
		x.pulseMu.Unlock()
		return &cp
	}
	if call := x.pulseFlight; call != nil {
		x.pulseMu.Unlock()
		select {
		case <-call.done:
			if call.resp != nil {
				cp := *call.resp
				cp.Cached = true
				return &cp
			}
			return &AIPulseResponse{
				OK:        false,
				CheckedAt: time.Now().Unix(),
				Providers: map[string]AIProviderPulse{},
			}
		case <-ctx.Done():
			return &AIPulseResponse{
				OK:        false,
				CheckedAt: time.Now().Unix(),
				Providers: map[string]AIProviderPulse{},
			}
		}
	}
	call := &aiPulseCall{done: make(chan struct{})}
	x.pulseFlight = call
	x.pulseMu.Unlock()

	resp := x.queryAIPulseUncached(ctx)
	if resp != nil && len(resp.Providers) > 0 {
		storeKey := nodeKey
		if strings.TrimSpace(resp.Node) != "" {
			storeKey = strings.TrimSpace(resp.Node)
		}
		x.storeCachedPulse(resp, storeKey)
	}

	x.pulseMu.Lock()
	call.resp = resp
	if x.pulseFlight == call {
		x.pulseFlight = nil
	}
	close(call.done)
	x.pulseMu.Unlock()
	return resp
}

func (x *XRayRunner) queryAIPulseUncached(ctx context.Context) *AIPulseResponse {
	var cfg *EngineConfig
	if x.cfgFn != nil {
		cfg = x.cfgFn()
	}
	nodeName := ""
	if cfg != nil {
		nodeName = cfg.ActiveNode.Name
	}
	if x.mux != nil {
		snap := x.mux.Snapshot()
		if snap.ActiveNode != "" {
			nodeName = snap.ActiveNode
		}
	}

	if resp, ok := x.fetchMuxDiagAIPulse(ctx, nodeName); ok {
		return resp
	}

	skipStaticNodeFallback := false
	if x.mux != nil && cfg != nil {
		if activeOrigin := x.mux.ActivePWP5OriginHost(); activeOrigin != "" && !strings.EqualFold(activeOrigin, strings.TrimSpace(cfg.ActiveNode.Host)) {
			skipStaticNodeFallback = true
		}
	}
	if !skipStaticNodeFallback {
		if resp, ok := x.fetchNodeAIPulse(ctx, cfg); ok {
			if resp.Node == "" {
				resp.Node = nodeName
			}
			return resp
		}
	}

	// Fallback: probe Gemini / Claude / OpenAI over active mux session
	providers := make(map[string]AIProviderPulse, 3)
	targets := []struct {
		key  string
		host string
	}{
		{"gemini", "daily-cloudcode-pa.googleapis.com"},
		{"claude", "api.anthropic.com"},
		{"openai", "api.openai.com"},
	}
	var wg sync.WaitGroup
	var pMu sync.Mutex
	for _, t := range targets {
		wg.Add(1)
		go func(key, host string) {
			defer wg.Done()
			p := x.probeSingleAIHost(ctx, host)
			pMu.Lock()
			providers[key] = p
			pMu.Unlock()
		}(t.key, t.host)
	}
	wg.Wait()

	return &AIPulseResponse{
		OK:        true,
		Node:      nodeName,
		CheckedAt: time.Now().Unix(),
		TTLSec:    60,
		Cached:    false,
		Providers: providers,
	}
}

func (x *XRayRunner) fetchMuxDiagAIPulse(ctx context.Context, nodeName string) (*AIPulseResponse, bool) {
	if x.mux == nil || ctx.Err() != nil {
		return nil, false
	}
	var st net.Conn
	var err error
	if p5, _ := x.mux.ActivePWP5Session(); p5 != nil {
		oCtx, cancel := context.WithTimeout(ctx, remainingTimeout(ctx, 6*time.Second))
		st, err = p5.OpenStream(oCtx, "diag.internal.pixel:443", nil)
		cancel()
	} else {
		sess := x.mux.ActiveSession("ai")
		if sess == nil || sess.IsClosed() {
			return nil, false
		}
		st, err = sess.OpenTCPStream("diag.internal.pixel", 443, remainingTimeout(ctx, 6*time.Second))
	}
	if err != nil || st == nil {
		return nil, false
	}
	defer st.Close()

	_ = st.SetDeadline(time.Now().Add(remainingTimeout(ctx, 6*time.Second)))
	if _, err := st.Write([]byte("AI_PULSE\n")); err != nil {
		return nil, false
	}
	body, err := io.ReadAll(io.LimitReader(st, 64*1024))
	if err != nil && len(body) == 0 {
		return nil, false
	}
	var parsed AIPulseResponse
	if err := json.Unmarshal(body, &parsed); err != nil || len(parsed.Providers) == 0 {
		return nil, false
	}
	if parsed.Node == "" {
		parsed.Node = nodeName
	}
	return &parsed, true
}

func (x *XRayRunner) storeCachedPulse(resp *AIPulseResponse, nodeKey string) {
	x.pulseMu.Lock()
	x.cachedPulse = resp
	x.cachedPulseNode = strings.TrimSpace(nodeKey)
	ttl := time.Duration(resp.TTLSec) * time.Second
	if ttl <= 0 {
		ttl = 30 * time.Second
	}
	x.pulseExp = time.Now().Add(ttl)
	x.pulseMu.Unlock()
}

func (x *XRayRunner) fetchNodeAIPulse(ctx context.Context, cfg *EngineConfig) (*AIPulseResponse, bool) {
	if cfg == nil || cfg.ActiveNode.Host == "" {
		return nil, false
	}
	dialHost := cfg.ActiveNode.Host
	if net.ParseIP(dialHost) == nil {
		if x.resolver == nil {
			return nil, false
		}
		ips, err := x.resolver.LookupHost(ctx, dialHost)
		if err != nil || len(ips) == 0 {
			return nil, false
		}
		dialHost = ips[0].String()
	}
	port := cfg.ActiveNode.Port
	if port <= 0 {
		port = 443
	}
	sni := cfg.ActiveNode.SNI
	if sni == "" {
		sni = DefaultSNI
	}
	rootCAs := getRootCAsFromMux(x.mux)
	insecure := isInsecureTestFromMux(x.mux)
	res, err := DialUTLS(ctx, UTLSDialOptions{
		Address:          net.JoinHostPort(dialHost, strconv.Itoa(port)),
		SNI:              sni,
		Profile:          cfg.V2.UTLSProfile,
		Pins:             cfg.PinnedSPKI,
		RequirePin:       len(cfg.PinnedSPKI) > 0 && rootCAs == nil && !insecure,
		RootCAs:          rootCAs,
		ForceHTTP1ALPN:   true,
		InsecureTestOnly: insecure,
		ConnectTimeout:   remainingTimeout(ctx, 4*time.Second),
		DialControl:      x.resolver.currentDialControl(),
	})
	if err != nil {
		return nil, false
	}
	defer res.Conn.Close()

	var nonceRaw [8]byte
	_, _ = rand.Read(nonceRaw[:])
	nonceHex := hex.EncodeToString(nonceRaw[:])

	tsOffset := int64(0)
	if x.mux != nil {
		tsOffset = x.mux.Snapshot().ClockOffsetSec
	}
	tsStr := strconv.FormatInt(time.Now().Unix()+tsOffset, 10)
	mac := hmac.New(sha256.New, []byte(cfg.ActiveNode.Secret))
	_, _ = mac.Write([]byte("ai-pulse:" + tsStr + ":" + nonceHex))
	sigHex32 := hex.EncodeToString(mac.Sum(nil)[:16])

	req := fmt.Sprintf(
		"GET /api/v4/ai-pulse HTTP/1.1\r\nHost: %s\r\nX-Pixel-Ts: %s\r\nX-Pixel-Nonce: %s\r\nX-Pixel-Sig: %s\r\nAccept: application/json\r\nConnection: close\r\n\r\n",
		sni, tsStr, nonceHex, sigHex32,
	)
	_ = res.Conn.SetDeadline(time.Now().Add(4 * time.Second))
	if err := writeFull(res.Conn, []byte(req)); err != nil {
		return nil, false
	}
	br := bufio.NewReader(res.Conn)
	statusLine, hdrs, err := readHTTPResponseHeaders(br)
	if err != nil || !strings.Contains(statusLine, " 200 ") {
		return nil, false
	}
	if !strings.Contains(strings.ToLower(hdrs.Get("Content-Type")), "application/json") {
		return nil, false
	}
	body, err := io.ReadAll(io.LimitReader(br, 64*1024))
	if err != nil {
		return nil, false
	}
	var parsed AIPulseResponse
	if err := json.Unmarshal(body, &parsed); err != nil || len(parsed.Providers) == 0 {
		return nil, false
	}
	return &parsed, true
}

func (x *XRayRunner) probeSingleAIHost(ctx context.Context, host string) AIProviderPulse {
	out := AIProviderPulse{Host: host, Status: "down"}
	if x.mux == nil {
		return out
	}
	t0 := time.Now()
	st, _, err := x.mux.OpenStreamWithPayload(ctx, "ai", host, 443, nil)
	if err != nil {
		return out
	}
	defer st.Close()

	tlsRes, err := DialUTLSOverConn(ctx, st, host)
	if err != nil {
		out.LatencyMs = time.Since(t0).Milliseconds()
		return out
	}
	defer tlsRes.Close()

	req := fmt.Sprintf("HEAD / HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", host)
	_ = tlsRes.SetDeadline(time.Now().Add(4 * time.Second))
	if _, err := tlsRes.Write([]byte(req)); err != nil {
		out.LatencyMs = time.Since(t0).Milliseconds()
		return out
	}
	br := bufio.NewReader(tlsRes)
	line, err := br.ReadString('\n')
	out.LatencyMs = time.Since(t0).Milliseconds()
	if err != nil {
		return out
	}
	parts := strings.Fields(line)
	if len(parts) >= 2 {
		code, _ := strconv.Atoi(parts[1])
		out.HTTPCode = code
		switch {
		case code >= 100 && code <= 499 && code != 429:
			out.Status = "ok"
		case code == 429 || code == 503 || code == 529:
			out.Status = "degraded"
		default:
			out.Status = "down"
		}
	}
	return out
}

// RunXRayOptions configures optional Diagnostics 4.0 execution behavior.
type RunXRayOptions struct {
	SkipTSPU bool
}

func remainingTimeout(ctx context.Context, fallback time.Duration) time.Duration {
	if ctx == nil {
		return fallback
	}
	if dl, ok := ctx.Deadline(); ok {
		rem := time.Until(dl)
		if rem <= 0 {
			return 50 * time.Millisecond
		}
		if rem < fallback {
			return rem
		}
	}
	return fallback
}

// RunXRay runs all 6 non-destructive Diagnostics 4.0 cards and returns a copyable/downloadable report.
func (x *XRayRunner) RunXRay(ctx context.Context) *XRayReport {
	rep := x.RunXRayWithOptions(ctx, "", RunXRayOptions{})
	return &rep
}

// RunXRayWithOptions runs Diagnostics 4.0 cards with optional fast mode (SkipTSPU) and optional serverAddr override.
func (x *XRayRunner) RunXRayWithOptions(ctx context.Context, serverAddr string, opts RunXRayOptions) XRayReport {
	started := time.Now()
	if x == nil {
		return XRayReport{
			OK:        false,
			CheckedAt: time.Now().Unix(),
			Overall:   "fail",
			Cards:     []XRayCard{},
		}
	}
	if ctx == nil {
		ctx = context.Background()
	}

	var cfg *EngineConfig
	if x.cfgFn != nil {
		cfg = x.cfgFn()
	}
	if addr := strings.TrimSpace(serverAddr); addr != "" {
		var cloned EngineConfig
		if cfg != nil {
			cloned = *cfg
		} else {
			cloned = *DefaultEngineConfig()
		}
		host, portStr, err := net.SplitHostPort(addr)
		if err != nil {
			host = addr
		}
		if host = strings.TrimSpace(host); host != "" {
			cloned.ActiveNode.Host = host
		}
		if portStr != "" {
			if p, pErr := strconv.Atoi(portStr); pErr == nil && p > 0 && p <= 65535 {
				cloned.ActiveNode.Port = p
			}
		}
		cfg = &cloned
	}

	probeCtx := ctx
	var probeCancel context.CancelFunc
	if opts.SkipTSPU {
		const fastBudget = 1100 * time.Millisecond
		if dl, ok := ctx.Deadline(); !ok || time.Until(dl) > fastBudget {
			probeCtx, probeCancel = context.WithTimeout(ctx, fastBudget)
			defer probeCancel()
		}
	}

	cards := make([]XRayCard, 6)
	var wg sync.WaitGroup
	wg.Add(6)
	go func() { defer wg.Done(); cards[0] = x.cardISPHosts(probeCtx) }()
	go func() {
		defer wg.Done()
		if opts.SkipTSPU {
			cards[1] = XRayCard{
				ID:      "tspu_mtu",
				Title:   "TSPU & MTU (64KB DL / 32KB UL)",
				Status:  "ok",
				Summary: "Skipped in fast mode",
				Metrics: map[string]any{"skipped": true, "fast_mode": true},
			}
			return
		}
		cards[1] = x.cardTSPU(probeCtx)
	}()
	go func() { defer wg.Done(); cards[2] = x.cardUTLSMITMWithOptions(probeCtx, cfg, opts.SkipTSPU) }()
	go func() { defer wg.Done(); cards[3] = x.cardNodeMatrixWithOptions(probeCtx, cfg, !opts.SkipTSPU) }()
	go func() { defer wg.Done(); cards[4] = x.cardIDESockets(cfg) }()
	go func() { defer wg.Done(); cards[5] = x.cardAIPulse(probeCtx) }()
	wg.Wait()

	overall := "ok"
	for _, c := range cards {
		if c.Status == "fail" {
			overall = "fail"
			break
		}
		if c.Status == "warn" && overall == "ok" {
			overall = "warn"
		}
	}

	rep := XRayReport{
		OK:         overall != "fail",
		CheckedAt:  time.Now().Unix(),
		DurationMs: time.Since(started).Milliseconds(),
		Overall:    overall,
		Cards:      cards,
	}
	if x.tunFn != nil {
		st := x.tunFn()
		rep.TUNStatus = &st
	}
	rep.ReportText = FormatLocalDiagnosticReport(&rep, cfg, x.mux, x.radar)
	return rep
}

func (x *XRayRunner) cardISPHosts(ctx context.Context) XRayCard {
	card := XRayCard{
		ID:     "isp_hosts",
		Title:  "ISP & Hosts",
		Status: "ok",
	}
	blockedHosts := InspectSystemHostsFile()
	t0 := time.Now()
	dohOK := false
	sinkhole := false
	var resolvedIP string
	var dohUpstream string
	if x.resolver != nil {
		ips, err := x.resolver.LookupHost(ctx, DefaultSNI)
		if err == nil && len(ips) > 0 {
			dohOK = true
			resolvedIP = ips[0].String()
		} else if err != nil && strings.Contains(err.Error(), ErrSinkholeIP.Error()) {
			sinkhole = true
		}
		dohUpstream = x.resolver.ActiveUpstream()
	}
	lat := time.Since(t0).Milliseconds()
	card.LatencyMs = lat
	card.Metrics = map[string]any{
		"hosts_blocked": len(blockedHosts) > 0,
		"hosts_entries": blockedHosts,
		"doh_ok":        dohOK,
		"doh_ms":        lat,
		"dns_sinkhole":  sinkhole,
		"resolved_ip":   resolvedIP,
	}
	if dohUpstream != "" {
		card.Metrics["doh_upstream"] = dohUpstream
	}
	switch {
	case len(blockedHosts) > 0 || sinkhole:
		card.Status = "warn"
		card.Summary = fmt.Sprintf("Hosts hijacks=%d, DoH sinkhole=%v (%dms)", len(blockedHosts), sinkhole, lat)
	case !dohOK:
		card.Status = "warn"
		card.Summary = fmt.Sprintf("Hosts clean; DoH lookup unreachable (%dms)", lat)
	default:
		card.Summary = fmt.Sprintf("Hosts clean; DoH %s OK (%dms)", resolvedIP, lat)
	}
	return card
}

func (x *XRayRunner) cardTSPU(ctx context.Context) XRayCard {
	card := XRayCard{
		ID:     "tspu_mtu",
		Title:  "TSPU & MTU (64KB DL / 32KB UL)",
		Status: "ok",
	}
	if x.mux == nil {
		card.Status = "fail"
		card.Summary = "Mux engine offline"
		return card
	}
	var openStream diagStreamOpener
	openStream = func(host string, port int) (net.Conn, error) {
		oCtx, cancel := context.WithTimeout(ctx, 12*time.Second)
		defer cancel()
		st, _, sErr := x.mux.OpenStreamWithPayload(oCtx, "ai", host, port, nil)
		if sErr == nil && st != nil {
			_ = st.SetDeadline(time.Now().Add(15 * time.Second))
		}
		return st, sErr
	}

	t0 := time.Now()
	echoOK, echoProto, echoErr := runDiagEchoMeta(openStream)
	dlOK, dlMs, dlErr := runDiagDownload64K(openStream)
	ulOK, ulMs, ulErr := runDiagUpload32K(openStream)

	// If server is v1.9.0 and lacks diag.internal.pixel:443, fall back to probe.internal.pixel:36
	fallback36OK := false
	if !dlOK && !ulOK {
		if fOK, fMs := runLegacyProbe36K(openStream); fOK {
			fallback36OK = true
			dlOK = true
			dlMs = fMs
		}
	}

	lat := time.Since(t0).Milliseconds()
	card.LatencyMs = lat
	card.Metrics = map[string]any{
		"echo_ok":      echoOK,
		"echo_proto":   echoProto,
		"dl_64k_ok":    dlOK,
		"dl_ms":        dlMs,
		"ul_32k_ok":    ulOK,
		"ul_ms":        ulMs,
		"fallback_36k": fallback36OK,
	}

	if dlOK && ulOK {
		card.Summary = fmt.Sprintf("DL 64KB OK (%dms), UL 32KB OK (%dms) [%s]", dlMs, ulMs, echoProto)
	} else if fallback36OK {
		card.Status = "warn"
		card.Summary = fmt.Sprintf("v1.9 node: 36KB anti-freeze OK (%dms); PWP-4 diag unavailable", dlMs)
	} else {
		card.Status = "fail"
		card.Summary = fmt.Sprintf("TSPU test partial/failed (echo=%v, dl=%v, ul=%v)", echoErr, dlErr, ulErr)
	}
	return card
}

func (x *XRayRunner) cardUTLSMITM(ctx context.Context, cfg *EngineConfig) XRayCard {
	return x.cardUTLSMITMWithOptions(ctx, cfg, false)
}

func (x *XRayRunner) cardUTLSMITMWithOptions(ctx context.Context, cfg *EngineConfig, fast bool) XRayCard {
	card := XRayCard{
		ID:     "utls_mitm",
		Title:  "Chrome uTLS & SSL MITM",
		Status: "ok",
	}
	prof := "HelloChrome_Auto"
	if x.mux != nil {
		snap := x.mux.Snapshot()
		if snap.UTLSProfile != "" {
			prof = snap.UTLSProfile
		}
	}
	if cfg == nil || cfg.ActiveNode.Host == "" {
		card.Status = "warn"
		card.Summary = "No upstream node configured for SSL pin probe"
		return card
	}
	t0 := time.Now()
	dialHost := cfg.ActiveNode.Host
	if net.ParseIP(dialHost) == nil {
		if x.resolver == nil {
			card.Status = "fail"
			card.Summary = "DoH resolver unavailable for TLS pin probe"
			return card
		}
		ips, err := x.resolver.LookupHost(ctx, dialHost)
		if err != nil || len(ips) == 0 {
			card.Status = "fail"
			card.Summary = fmt.Sprintf("DoH lookup failed for TLS pin probe: %v", err)
			return card
		}
		dialHost = ips[0].String()
	}
	port := cfg.ActiveNode.Port
	if port <= 0 {
		port = 443
	}
	sni := cfg.ActiveNode.SNI
	if sni == "" {
		sni = DefaultSNI
	}
	rootCAs := getRootCAsFromMux(x.mux)
	insecure := isInsecureTestFromMux(x.mux)
	var tuner *DPIAutoTuner
	var netFP string
	if x.mux != nil {
		tuner = x.mux.getAutoTuner()
		netFP = x.mux.currentNetFingerprint()
	}
	stepTimeout := 2000 * time.Millisecond
	if fast {
		stepTimeout = 700 * time.Millisecond
	}
	isDomainNode := net.ParseIP(strings.TrimSpace(cfg.ActiveNode.Host)) == nil
	res, usedStrat, err := tuner.DialAdaptiveTLS(ctx, AdaptiveDialOptions{
		Address:          net.JoinHostPort(dialHost, strconv.Itoa(port)),
		SNI:              sni,
		BaseUTLSProfile:  cfg.V2.UTLSProfile,
		BaseDPIProfile:   DPIProfile(cfg.V2.DPIProfile),
		EnableSplit:      true,
		DecoySNIs:        cfg.DecoySNIs,
		AllowDecoySNI:    !isWSHost(cfg.ActiveNode) && len(cfg.PinnedSPKI) > 0 && !insecure,
		Pins:             cfg.PinnedSPKI,
		RequirePin:       len(cfg.PinnedSPKI) > 0 && rootCAs == nil && !insecure && !isDomainNode,
		RootCAs:          rootCAs,
		ForceHTTP1ALPN:   true,
		InsecureTestOnly: insecure,
		StepTimeout:      stepTimeout,
		NetFingerprint:   netFP,
		DialControl:      x.resolver.currentDialControl(),
	})
	lat := time.Since(t0).Milliseconds()
	card.LatencyMs = lat
	promotions := int64(0)
	if tuner != nil {
		promotions = tuner.Promotions()
	}
	if err != nil {
		mitm := strings.Contains(err.Error(), ErrCertPinMismatch.Error()) || strings.Contains(err.Error(), ErrMitmDetected.Error())
		card.Status = "fail"
		card.Metrics = map[string]any{
			"utls_profile":        prof,
			"spki_pin_ok":         false,
			"mitm_detected":       mitm,
			"autotune_promotions": promotions,
			"error":               err.Error(),
		}
		if tuner != nil && tuner.ActiveStrategy() != "" {
			card.Metrics["dpi_strategy"] = tuner.ActiveStrategy()
		}
		if mitm {
			card.Summary = fmt.Sprintf("Possible SSL MITM or SPKI mismatch: %v", err)
		} else {
			card.Summary = fmt.Sprintf("uTLS handshake error: %v", err)
		}
		return card
	}
	_ = res.Conn.Close()
	avMitm := LooksLikeAVMitmIssuer(res.Issuer)
	card.Metrics = map[string]any{
		"utls_profile":        res.Profile,
		"dpi_strategy":        usedStrat.Label(),
		"autotune_promotions": promotions,
		"spki_pin_ok":         res.PinMatched,
		"mitm_detected":       avMitm,
		"issuer":              res.Issuer,
		"spki_sha256":         res.SPKISHA256,
	}
	if avMitm {
		card.Status = "warn"
		card.Summary = fmt.Sprintf("%s [%s]; AV SSL scanner issuer detected (%s)", res.Profile, usedStrat.Label(), res.Issuer)
	} else {
		card.Summary = fmt.Sprintf("%s [%s], SPKI pin valid=%v (%dms)", res.Profile, usedStrat.Label(), res.PinMatched, lat)
	}
	return card
}

func (x *XRayRunner) cardNodeMatrix(ctx context.Context, cfg *EngineConfig) XRayCard {
	return x.cardNodeMatrixWithOptions(ctx, cfg, true)
}

func (x *XRayRunner) cardNodeMatrixWithOptions(ctx context.Context, cfg *EngineConfig, allowConnect bool) XRayCard {
	card := XRayCard{
		ID:     "node_matrix",
		Title:  "Node Matrix & Warm Standby",
		Status: "ok",
	}
	if x.mux == nil {
		card.Status = "fail"
		card.Summary = "Mux manager offline"
		return card
	}
	t0 := time.Now()
	snap := x.mux.Snapshot()
	if !snap.Connected && allowConnect {
		if _, err := x.mux.GetOrConnectSession(ctx, "ai"); err == nil {
			snap = x.mux.Snapshot()
		}
	}
	lat := time.Since(t0).Milliseconds()
	onlineCount := 0
	for _, n := range snap.Nodes {
		if n.Online {
			onlineCount++
		}
	}
	if onlineCount == 0 && snap.Connected {
		onlineCount = 1
	}
	card.LatencyMs = lat
	card.Metrics = map[string]any{
		"active_node":    snap.ActiveNode,
		"protocol":       snap.Protocol,
		"standby_node":   snap.StandbyNode,
		"standby_ready":  snap.StandbyReady,
		"failover_count": snap.FailoverCount,
		"online_nodes":   onlineCount,
		"nodes":          snap.Nodes,
	}
	if !snap.Connected {
		card.Status = "fail"
		card.Summary = "No active tunnel node connected"
	} else if !snap.StandbyReady {
		card.Status = "warn"
		card.Summary = fmt.Sprintf("Active: %s (%s); standby warming", snap.ActiveNode, snap.Protocol)
	} else {
		card.Summary = fmt.Sprintf("Active: %s (%s), Standby ready: %s", snap.ActiveNode, snap.Protocol, snap.StandbyNode)
	}
	return card
}

func (x *XRayRunner) cardIDESockets(cfg *EngineConfig) XRayCard {
	card := XRayCard{
		ID:     "ide_sockets",
		Title:  "IDE Sockets & PAC Bypass",
		Status: "ok",
	}
	httpPort, socksPort := DefaultHTTPPort, DefaultSOCKSPort
	if cfg != nil {
		if cfg.HTTPPort > 0 {
			httpPort = cfg.HTTPPort
		}
		if cfg.SOCKSPort > 0 {
			socksPort = cfg.SOCKSPort
		}
	}
	t0 := time.Now()
	leaks := FindIDELeakedSockets(httpPort, socksPort)
	card.LatencyMs = time.Since(t0).Milliseconds()
	card.Metrics = map[string]any{
		"leaked_sockets": len(leaks),
		"leaks":          leaks,
	}
	if len(leaks) > 0 {
		card.Status = "warn"
		card.Summary = fmt.Sprintf("%d direct 80/443 IDE sockets bypassing proxy (first: %s -> %s:%d)", len(leaks), leaks[0].Process, leaks[0].RemoteIP, leaks[0].RemotePort)
	} else {
		card.Summary = "0 bypassed AI IDE sockets detected"
	}
	return card
}

func (x *XRayRunner) cardAIPulse(ctx context.Context) XRayCard {
	card := XRayCard{
		ID:     "ai_pulse",
		Title:  "AI Endpoints Probe",
		Status: "ok",
	}
	t0 := time.Now()
	pulse := x.QueryAIPulse(ctx)
	card.LatencyMs = time.Since(t0).Milliseconds()
	card.Metrics = map[string]any{
		"node":      pulse.Node,
		"providers": pulse.Providers,
	}
	downCount := 0
	var parts []string
	for _, k := range []string{"gemini", "claude", "openai"} {
		if p, ok := pulse.Providers[k]; ok {
			parts = append(parts, fmt.Sprintf("%s=%s(%dms)", k, strings.ToUpper(p.Status), p.LatencyMs))
			if p.Status == "down" {
				downCount++
			}
		}
	}
	if downCount == len(pulse.Providers) && downCount > 0 {
		card.Status = "fail"
	} else if downCount > 0 {
		card.Status = "warn"
	}
	if len(parts) > 0 {
		card.Summary = strings.Join(parts, ", ")
	} else {
		card.Summary = "No AI provider probe data"
	}
	return card
}

// FormatLocalDiagnosticReport formats a pure local clipboard/download report (STRICTLY NO #PT-XXXX ticket code).
func FormatLocalDiagnosticReport(rep *XRayReport, cfg *EngineConfig, mux *MuxManager, radar *RouteRadar) string {
	var b strings.Builder
	b.WriteString(fmt.Sprintf("PixelTunnel Diagnostics 4.0 Report (%s)\n", time.Now().UTC().Format(time.RFC3339)))
	b.WriteString(fmt.Sprintf("OS: %s/%s | Engine: %s %s\n", runtime.GOOS, runtime.GOARCH, EngineName, EngineVersion))
	if mux != nil {
		snap := mux.Snapshot()
		b.WriteString(fmt.Sprintf("Node: %s | Protocol: %s | uTLS: %s | Standby: %v (%s) | Failovers: %d | Wakes: %d\n",
			snap.ActiveNode, snap.Protocol, snap.UTLSProfile, snap.StandbyReady, snap.StandbyNode, snap.FailoverCount, snap.InstantWakeCount))
		if snap.DPIStrategy != "" || snap.DoHUpstream != "" {
			b.WriteString(fmt.Sprintf("Bypass: DPI=%s (escalations=%d) | DoH=%s\n",
				snap.DPIStrategy, snap.AutoTunePromotions, snap.DoHUpstream))
		}
		b.WriteString(fmt.Sprintf("SmartRouting: sticky_ai_node=%s | ai_migrations=%d | media_pool_conns=%d\n",
			snap.StickyAINode, snap.AIMigrations, snap.MediaPoolConns))
	}
	tunMode := false
	if cfg != nil {
		tunMode = cfg.V2.TunMode
	}
	tunActive := false
	tunStatus := "stopped"
	fakeIPEntries := 0
	if rep != nil && rep.TUNStatus != nil {
		tunActive = rep.TUNStatus.Active
		if rep.TUNStatus.Status != "" {
			tunStatus = rep.TUNStatus.Status
		}
		fakeIPEntries = rep.TUNStatus.FakeIPEntries
	}
	b.WriteString(fmt.Sprintf("TUN: tun_mode=%v | tun_active=%v | tun_status=%s | fakeip_entries=%d\n",
		tunMode, tunActive, tunStatus, fakeIPEntries))
	if cfg != nil {
		b.WriteString(fmt.Sprintf("Ports: HTTP 127.0.0.1:%d | SOCKS5 127.0.0.1:%d\n\n", cfg.HTTPPort, cfg.SOCKSPort))
	}
	if rep != nil {
		b.WriteString(fmt.Sprintf("Overall: %s (%dms)\n", strings.ToUpper(rep.Overall), rep.DurationMs))
		for _, c := range rep.Cards {
			b.WriteString(fmt.Sprintf("- [%s] %s: %s (%dms)\n", strings.ToUpper(c.Status), c.Title, c.Summary, c.LatencyMs))
		}
	}
	if radar != nil {
		entries := radar.List(15)
		if len(entries) > 0 {
			b.WriteString("\nRecent Live Route Radar (latest 15):\n")
			for _, e := range entries {
				b.WriteString(fmt.Sprintf("  %s [%s:%s] %s (%d) -> %s:%d (%s, %dms)\n",
					e.Time, e.Action, e.Rule, e.Process, e.PID, e.Domain, e.Port, e.Node, e.PingMs))
			}
		}
	}
	return b.String()
}

type diagStreamOpener func(host string, port int) (net.Conn, error)

func runDiagEchoMeta(openStream diagStreamOpener) (bool, string, error) {
	st, err := openStream("diag.internal.pixel", 443)
	if err != nil {
		return false, "", err
	}
	defer st.Close()
	if _, err := st.Write([]byte("ECHO_META\n")); err != nil {
		return false, "", err
	}
	br := bufio.NewReader(st)
	line, err := br.ReadString('\n')
	if err != nil {
		return false, "", err
	}
	var res struct {
		OK    bool   `json:"ok"`
		Proto string `json:"proto"`
	}
	if jErr := json.Unmarshal([]byte(line), &res); jErr != nil {
		return false, "", jErr
	}
	return res.OK, res.Proto, nil
}

func runDiagDownload64K(openStream diagStreamOpener) (bool, int64, error) {
	t0 := time.Now()
	st, err := openStream("diag.internal.pixel", 443)
	if err != nil {
		return false, 0, err
	}
	defer st.Close()
	if _, err := st.Write([]byte("DL_64K\n")); err != nil {
		return false, 0, err
	}
	br := bufio.NewReader(st)
	hdr, err := br.ReadString('\n')
	if err != nil {
		return false, 0, err
	}
	hdr = strings.TrimSpace(hdr)
	if !strings.HasPrefix(hdr, "PWP4_DL_OK:") {
		return false, 0, fmt.Errorf("unexpected diag DL header %q", hdr)
	}
	expectedHex := strings.TrimPrefix(hdr, "PWP4_DL_OK:")
	buf := make([]byte, 65536)
	if _, err := io.ReadFull(br, buf); err != nil {
		return false, 0, err
	}
	sum := sha256.Sum256(buf)
	if !strings.EqualFold(hex.EncodeToString(sum[:]), expectedHex) {
		return false, 0, fmt.Errorf("DL_64K SHA-256 mismatch")
	}
	return true, time.Since(t0).Milliseconds(), nil
}

func runDiagUpload32K(openStream diagStreamOpener) (bool, int64, error) {
	t0 := time.Now()
	st, err := openStream("diag.internal.pixel", 443)
	if err != nil {
		return false, 0, err
	}
	defer st.Close()
	ulBuf := make([]byte, 32768)
	for i := range ulBuf {
		ulBuf[i] = byte((i*37 + 11) & 0xFF)
	}
	sum := sha256.Sum256(ulBuf)
	expectedHex := hex.EncodeToString(sum[:])

	if _, err := st.Write([]byte("UL_32K\n")); err != nil {
		return false, 0, err
	}
	if _, err := st.Write(ulBuf); err != nil {
		return false, 0, err
	}
	br := bufio.NewReader(st)
	resp, err := br.ReadString('\n')
	if err != nil {
		return false, 0, err
	}
	resp = strings.TrimSpace(resp)
	if !strings.HasPrefix(resp, "PWP4_UL_OK:") {
		return false, 0, fmt.Errorf("unexpected diag UL response %q", resp)
	}
	parts := strings.Split(strings.TrimPrefix(resp, "PWP4_UL_OK:"), ":")
	if len(parts) == 0 || !strings.EqualFold(parts[0], expectedHex) {
		return false, 0, fmt.Errorf("UL_32K SHA-256 mismatch")
	}
	return true, time.Since(t0).Milliseconds(), nil
}

func runLegacyProbe36K(openStream diagStreamOpener) (bool, int64) {
	t0 := time.Now()
	st, err := openStream("probe.internal.pixel", 36)
	if err != nil {
		return false, 0
	}
	defer st.Close()
	n, err := io.CopyN(io.Discard, st, 36*1024)
	return n >= 32*1024 && (err == nil || err == io.EOF), time.Since(t0).Milliseconds()
}

// InspectSystemHostsFile scans the OS hosts file for overrides of AI/IDE/tunnel domains.
func InspectSystemHostsFile() []string {
	hostsPath := "/etc/hosts"
	if runtime.GOOS == "windows" {
		sysRoot := os.Getenv("SystemRoot")
		if sysRoot == "" {
			sysRoot = `C:\Windows`
		}
		hostsPath = sysRoot + `\System32\drivers\etc\hosts`
	}
	raw, err := os.ReadFile(hostsPath)
	if err != nil {
		return nil
	}
	watched := []string{"googleapis.com", "anthropic.com", "openai.com", "claude.ai", "cursor.sh", "github.com", "pixelstore.space"}
	var hits []string
	for _, line := range strings.Split(string(raw), "\n") {
		if idx := strings.IndexByte(line, '#'); idx >= 0 {
			line = line[:idx]
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		for _, dom := range fields[1:] {
			low := strings.ToLower(dom)
			for _, w := range watched {
				if low == w || strings.HasSuffix(low, "."+w) {
					hits = append(hits, fields[0]+" -> "+dom)
					break
				}
			}
		}
	}
	return hits
}

// LooksLikeAVMitmIssuer checks whether a TLS issuer string belongs to an AV SSL-MITM or debugging proxy.
func LooksLikeAVMitmIssuer(issuer string) bool {
	low := strings.ToLower(issuer)
	for _, kw := range []string{"kaspersky", "eset", "avast", "avg", "bitdefender", "dr.web", "fiddler", "charles", "mitmproxy", "zscaler"} {
		if strings.Contains(low, kw) {
			return true
		}
	}
	return false
}

func getRootCAsFromMux(mux *MuxManager) (pool *x509.CertPool) {
	if mux == nil {
		return nil
	}
	mux.mu.Lock()
	pool = mux.rootCAs
	mux.mu.Unlock()
	return pool
}

func isInsecureTestFromMux(mux *MuxManager) bool {
	if mux == nil {
		return false
	}
	mux.mu.Lock()
	v := mux.insecureTest
	mux.mu.Unlock()
	return v
}
