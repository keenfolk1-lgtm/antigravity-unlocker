package core

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// startMockPWP5MultiExitPair spins up an in-process PWP-5 client/server pair over net.Pipe
// that answers diag.internal.pixel:443 AI_PULSE queries and echoes accepted target addresses.
func startMockPWP5MultiExitPair(t *testing.T, sid uint64, carrierName string, pulseResp AIPulseResponse) (*PWP5Session, *atomic.Int64, func()) {
	t.Helper()
	cConn, sConn := net.Pipe()
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 17)
	}
	cRx, cTx, err := DerivePWP5DirectionalCiphers(key, []byte("salt-v44-multi-exit"), false)
	if err != nil {
		t.Fatalf("client ciphers: %v", err)
	}
	sRx, sTx, err := DerivePWP5DirectionalCiphers(key, []byte("salt-v44-multi-exit"), true)
	if err != nil {
		t.Fatalf("server ciphers: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	if carrierName == "" {
		carrierName = "phantom-tls"
	}
	cCarrier := NewPWP5EncryptedStreamCarrier(carrierName, cConn, cRx, cTx)
	sCarrier := NewPWP5EncryptedStreamCarrier(carrierName, sConn, sRx, sTx)

	cSess := NewPWP5Session(ctx, cCarrier, PWP5SessionConfig{
		SessionID: sid,
		IsServer:  false,
	})
	sSess := NewPWP5Session(ctx, sCarrier, PWP5SessionConfig{
		SessionID: sid,
		IsServer:  true,
	})

	var nonDiagStreams atomic.Int64
	go func() {
		for {
			st, aErr := sSess.AcceptStream(ctx)
			if aErr != nil {
				return
			}
			go func(st *PWP5Stream) {
				defer st.Close()
				if strings.EqualFold(st.TargetAddr(), "diag.internal.pixel:443") {
					br := bufio.NewReader(st)
					line, _ := br.ReadString('\n')
					if strings.TrimSpace(line) == "AI_PULSE" {
						raw, _ := json.Marshal(pulseResp)
						raw = append(raw, '\n')
						_, _ = st.Write(raw)
					}
					_ = st.CloseWrite()
					return
				}
				nonDiagStreams.Add(1)
				_, _ = st.Write([]byte("ok:" + st.TargetAddr()))
				_ = st.CloseWrite()
			}(st)
		}
	}()

	cleanup := func() {
		cancel()
		_ = cSess.Close()
		_ = sSess.Close()
		_ = cConn.Close()
		_ = sConn.Close()
	}
	return cSess, &nonDiagStreams, cleanup
}

func TestMultiExitClassifyAIProvider(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		host string
		want AIProvider
	}{
		{name: "gemini_api", host: "generativelanguage.googleapis.com", want: AIProviderGemini},
		{name: "google_accounts_with_port", host: "accounts.google.com:443", want: AIProviderGemini},
		{name: "google_oauth2", host: "oauth2.googleapis.com", want: AIProviderGemini},
		{name: "aistudio", host: "aistudio.google.com", want: AIProviderGemini},
		{name: "antigravity_google", host: "antigravity.google", want: AIProviderGemini},
		{name: "antigravity_dev", host: "api.antigravity.dev:443", want: AIProviderGemini},
		{name: "antigravity_unleash", host: "antigravity-unleash.goog", want: AIProviderGemini},
		{name: "claude_api", host: "api.anthropic.com", want: AIProviderClaude},
		{name: "claude_ai", host: "claude.ai:443", want: AIProviderClaude},
		{name: "claude_com", host: "www.claude.com.", want: AIProviderClaude},
		{name: "openai_api", host: "api.openai.com", want: AIProviderOpenAI},
		{name: "chatgpt", host: "chatgpt.com:443", want: AIProviderOpenAI},
		{name: "oaistatic", host: "cdn.oaistatic.com", want: AIProviderOpenAI},
		{name: "oaiusercontent", host: "files.oaiusercontent.com", want: AIProviderOpenAI},
		{name: "openai_auth", host: "auth.openai.com", want: AIProviderOpenAI},
		{name: "github_default", host: "github.com", want: AIProviderDefault},
		{name: "youtube_default", host: "www.youtube.com", want: AIProviderDefault},
		{name: "gstatic_default", host: "fonts.gstatic.com", want: AIProviderDefault},
		{name: "internal_diag", host: "diag.internal.pixel:443", want: AIProviderDefault},
		{name: "raw_ip", host: "1.1.1.1:443", want: AIProviderDefault},
		{name: "empty", host: "", want: AIProviderDefault},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := ClassifyAIProvider(tt.host); got != tt.want {
				t.Fatalf("ClassifyAIProvider(%q) = %q, want %q", tt.host, got, tt.want)
			}
		})
	}
}

func TestMultiExitSmartNodeSelectorPerProviderTelemetry(t *testing.T) {
	t.Parallel()
	sel := NewSmartNodeSelector()

	nodeNL := NodeConfig{Name: "NL-Edge", Region: "NL", Host: "198.51.100.10", Port: 443}
	nodeAT := NodeConfig{Name: "AT-Edge", Region: "AT", Host: "198.51.100.20", Port: 443}
	nodeDE := NodeConfig{Name: "DE-Edge", Region: "DE", Host: "198.51.100.30", Port: 443}

	// NL: Gemini OK, OpenAI OK, Claude 403 geo-blocked.
	sel.RecordAIPulse(nodeNL, AIPulseResponse{
		OK: true,
		Providers: map[string]AIProviderPulse{
			"gemini": {Status: "ok", HTTPCode: 200, LatencyMs: 42},
			"claude": {Status: "geo_blocked", HTTPCode: 403, LatencyMs: 55},
			"openai": {Status: "ok", HTTPCode: 200, LatencyMs: 48},
		},
	})
	// AT: Gemini 451 geo-blocked, Claude OK, OpenAI OK (partially healthy!).
	sel.RecordAIPulse(nodeAT, AIPulseResponse{
		OK: true,
		Providers: map[string]AIProviderPulse{
			"gemini": {Status: "geo_blocked", HTTPCode: 451, LatencyMs: 60},
			"claude": {Status: "ok", HTTPCode: 401, LatencyMs: 35},
			"openai": {Status: "ok", HTTPCode: 200, LatencyMs: 40},
		},
	})
	sel.RecordProbe(nodeNL, true, 30)
	sel.RecordProbe(nodeAT, true, 38)
	sel.RecordProbe(nodeDE, true, 65)

	// Backward compatibility: global IsHostAIDegraded is true on both NL and AT.
	if !sel.IsHostAIDegraded(nodeNL.Host) || !sel.IsHostAIDegraded(nodeAT.Host) {
		t.Fatal("expected global IsHostAIDegraded=true on both partially degraded nodes")
	}
	if sel.IsHostAIDegraded(nodeDE.Host) {
		t.Fatal("expected global IsHostAIDegraded=false on unprobed DE node")
	}

	// Per-provider accuracy:
	if !sel.IsHostProviderDegraded(nodeNL.Host, AIProviderClaude) {
		t.Fatal("expected NL degraded for claude")
	}
	if sel.IsHostProviderDegraded(nodeNL.Host, AIProviderGemini) {
		t.Fatal("expected NL healthy for gemini")
	}
	if sel.IsHostProviderDegraded(nodeAT.Host, AIProviderClaude) {
		t.Fatal("expected AT healthy for claude")
	}
	if !sel.IsHostProviderDegraded(nodeAT.Host, AIProviderGemini) {
		t.Fatal("expected AT degraded for gemini")
	}

	st, ok := sel.ProviderStateForHost(nodeAT.Host, AIProviderClaude)
	if !ok || st.State != "ok" || st.HTTPCode != 401 || st.LatencyMs != 35 || st.Degraded {
		t.Fatalf("unexpected ProviderStateForHost(AT, claude): %+v ok=%v", st, ok)
	}

	deg, okList := sel.ProviderCountsForHost(nodeNL.Host)
	if len(deg) != 1 || deg[0] != AIProviderClaude || len(okList) != 2 {
		t.Fatalf("ProviderCountsForHost(NL) = deg=%v ok=%v, want [claude] and 2 healthy", deg, okList)
	}

	// BestCandidateForProvider must select AT (known healthy for claude) over unprobed DE
	// and MUST NOT reject AT just because AT is degraded for gemini.
	best, found := sel.BestCandidateForProvider(AIProviderClaude, []NodeConfig{nodeNL, nodeDE, nodeAT}, []string{nodeNL.Host})
	if !found || best.Host != nodeAT.Host {
		t.Fatalf("BestCandidateForProvider(claude) = (%+v, %v), want AT (%s)", best, found, nodeAT.Host)
	}

	// BestCandidateForProvider for gemini excluding NL must skip AT (degraded for gemini) and pick DE.
	bestGem, foundGem := sel.BestCandidateForProvider(AIProviderGemini, []NodeConfig{nodeNL, nodeAT, nodeDE}, []string{nodeNL.Host})
	if !foundGem || bestGem.Host != nodeDE.Host {
		t.Fatalf("BestCandidateForProvider(gemini) = (%+v, %v), want DE (%s)", bestGem, foundGem, nodeDE.Host)
	}

	// ProviderHealthSnapshot returns a defensive deep copy.
	snap := sel.ProviderHealthSnapshot()
	if snap[nodeNL.Host][AIProviderClaude].State != "geo_blocked" {
		t.Fatalf("unexpected ProviderHealthSnapshot: %+v", snap)
	}
	snap[nodeNL.Host][AIProviderClaude] = ProviderTelemetrySnapshot{State: "tampered"}
	if st2, _ := sel.ProviderStateForHost(nodeNL.Host, AIProviderClaude); st2.State != "geo_blocked" {
		t.Fatal("ProviderHealthSnapshot must return a defensive copy")
	}
}

func TestMultiExitCommonCaseSingleSessionZeroExtraSockets(t *testing.T) {
	cleanPulse := AIPulseResponse{
		OK: true,
		Providers: map[string]AIProviderPulse{
			"gemini": {Status: "ok", HTTPCode: 200, LatencyMs: 25},
			"claude": {Status: "ok", HTTPCode: 401, LatencyMs: 30},
			"openai": {Status: "ok", HTTPCode: 200, LatencyMs: 28},
		},
	}
	primarySess, primaryCount, stopPrimary := startMockPWP5MultiExitPair(t, 4401, "phantom-tls", cleanPulse)
	defer stopPrimary()

	cfg := &EngineConfig{
		PreferredRegion: "auto",
		V5Transports: []V5TransportEntry{
			{ID: "nl-1", Carrier: "phantom-tls", Endpoint: "198.51.100.1:443", Region: "NL"},
			{ID: "at-1", Carrier: "phantom-tls", Endpoint: "198.51.100.2:443", Region: "AT"},
		},
	}
	m := NewMuxManager(cfg, nil)
	defer m.Close()

	m.pwp5Mu.Lock()
	m.pwp5Sess = primarySess
	m.pwp5Label = "Phantom-TLS:nl-1"
	m.pwp5OriginHost = "198.51.100.1"
	m.pwp5Mu.Unlock()
	m.selector.RecordAIPulse(nodeForPWP5Origin(cfg, "198.51.100.1", "Phantom-TLS:nl-1"), cleanPulse)

	var auxDials atomic.Int32
	m.pwp5DialFreshOverride = func(_ context.Context, _ string, _ bool, _ bool, _ pwp5DialOpts) (*PWP5Session, *Hydra16ClientCarrier, string, string, string, error) {
		auxDials.Add(1)
		return nil, nil, "", "", "", errors.New("unexpected aux dial in healthy common case")
	}

	for _, target := range []string{"generativelanguage.googleapis.com", "api.anthropic.com", "api.openai.com", "github.com"} {
		conn, lbl, err, handled := m.openPWP5StreamIfEnabledWithOpts(context.Background(), "ai", target, 443, nil, true, pwp5DialOpts{})
		if !handled || err != nil || conn == nil {
			t.Fatalf("open stream %s failed: handled=%v err=%v", target, handled, err)
		}
		if lbl != "Phantom-TLS:nl-1" {
			t.Fatalf("target %s routed to %q, want primary Phantom-TLS:nl-1", target, lbl)
		}
		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		gotEcho, _ := io.ReadAll(conn)
		if !strings.HasPrefix(string(gotEcho), "ok:"+target) {
			t.Fatalf("target %s unexpected echo %q", target, string(gotEcho))
		}
		_ = conn.Close()
	}

	if auxDials.Load() != 0 {
		t.Fatalf("expected 0 aux dials in healthy common case, got %d", auxDials.Load())
	}
	if auxSess, _, _, _ := m.ActivePWP5AuxSession(); auxSess != nil {
		t.Fatal("expected nil aux session in healthy common case")
	}
	if primaryCount.Load() < 4 {
		t.Fatalf("expected all 4 streams on primary, got %d", primaryCount.Load())
	}
	snap := m.Snapshot()
	if snap.MultiExitActive {
		t.Fatal("expected MultiExitActive=false when only primary session is open")
	}
	if snap.ProviderRoutes["claude"].Region != "NL" || snap.ProviderRoutes["gemini"].Region != "NL" || snap.ProviderRoutes["openai"].Region != "NL" {
		t.Fatalf("unexpected ProviderRoutes in common case: %+v", snap.ProviderRoutes)
	}
}

func TestMultiExitLazyAuxSlotPartiallyHealthyNodeAndSnapshot(t *testing.T) {
	nlPulse := AIPulseResponse{
		OK: true,
		Providers: map[string]AIProviderPulse{
			"gemini": {Status: "ok", HTTPCode: 200, LatencyMs: 22},
			"claude": {Status: "geo_blocked", HTTPCode: 403, LatencyMs: 50},
			"openai": {Status: "ok", HTTPCode: 200, LatencyMs: 26},
		},
	}
	atPulse := AIPulseResponse{
		OK: true,
		Providers: map[string]AIProviderPulse{
			"gemini": {Status: "geo_blocked", HTTPCode: 451, LatencyMs: 60},
			"claude": {Status: "ok", HTTPCode: 401, LatencyMs: 31},
			"openai": {Status: "ok", HTTPCode: 200, LatencyMs: 34},
		},
	}
	nlSess, _, stopNL := startMockPWP5MultiExitPair(t, 4402, "phantom-tls", nlPulse)
	defer stopNL()
	atSess, atStreams, stopAT := startMockPWP5MultiExitPair(t, 4403, "phantom-tls", atPulse)
	defer stopAT()

	cfg := &EngineConfig{
		PreferredRegion: "auto",
		V5Transports: []V5TransportEntry{
			{ID: "nl-1", Carrier: "phantom-tls", Endpoint: "198.51.100.1:443", Region: "NL"},
			{ID: "at-1", Carrier: "phantom-tls", Endpoint: "198.51.100.2:443", Region: "AT"},
		},
	}
	m := NewMuxManager(cfg, nil)
	defer m.Close()

	m.pwp5Mu.Lock()
	m.pwp5Sess = nlSess
	m.pwp5Label = "Phantom-TLS:nl-1"
	m.pwp5OriginHost = "198.51.100.1"
	m.pwp5Mu.Unlock()
	m.selector.RecordAIPulse(nodeForPWP5Origin(cfg, "198.51.100.1", "Phantom-TLS:nl-1"), nlPulse)
	m.selector.RecordAIPulse(nodeForPWP5Origin(cfg, "198.51.100.2", "Phantom-TLS:at-1"), atPulse)

	// Verify pwp5_manager.go per-provider dial filter accepts partially-healthy AT for claude
	// while rejecting NL for claude and AT for gemini.
	if m.isHostDegradedForDialOpts("198.51.100.2", pwp5DialOpts{forProvider: AIProviderClaude}) {
		t.Fatal("AT must NOT be treated as degraded when dialing for claude")
	}
	if !m.isHostDegradedForDialOpts("198.51.100.2", pwp5DialOpts{forProvider: AIProviderGemini}) {
		t.Fatal("AT must be treated as degraded when dialing for gemini")
	}
	if !m.isHostDegradedForDialOpts("198.51.100.2", pwp5DialOpts{}) {
		t.Fatal("global dial opts without forProvider must keep IsHostAIDegraded backward compatibility")
	}

	var dialCount atomic.Int32
	var gotOpts pwp5DialOpts
	m.pwp5DialFreshOverride = func(_ context.Context, _ string, _ bool, _ bool, opts pwp5DialOpts) (*PWP5Session, *Hydra16ClientCarrier, string, string, string, error) {
		dialCount.Add(1)
		gotOpts = opts
		return atSess, nil, "Phantom-TLS:at-1", "198.51.100.2", "phantom-tls", nil
	}

	// 1. Healthy provider (gemini) stays on primary and does NOT open aux slot.
	cGem, lblGem, err, handled := m.openPWP5StreamIfEnabledWithOpts(context.Background(), "ai", "generativelanguage.googleapis.com", 443, nil, true, pwp5DialOpts{})
	if !handled || err != nil || lblGem != "Phantom-TLS:nl-1" {
		t.Fatalf("gemini stream: handled=%v err=%v lbl=%q", handled, err, lblGem)
	}
	_ = cGem.Close()
	if dialCount.Load() != 0 {
		t.Fatalf("aux slot must stay lazy for healthy provider, got %d dials", dialCount.Load())
	}

	// 2. Degraded provider (claude) lazily opens the single aux slot on AT.
	cCl1, lblCl1, err, handled := m.openPWP5StreamIfEnabledWithOpts(context.Background(), "ai", "api.anthropic.com", 443, nil, true, pwp5DialOpts{})
	if !handled || err != nil || lblCl1 != "Phantom-TLS:at-1" {
		t.Fatalf("claude stream #1: handled=%v err=%v lbl=%q", handled, err, lblCl1)
	}
	_ = cCl1.SetReadDeadline(time.Now().Add(2 * time.Second))
	if echo1, _ := io.ReadAll(cCl1); !strings.HasPrefix(string(echo1), "ok:api.anthropic.com") {
		t.Fatalf("claude stream #1 unexpected echo %q", string(echo1))
	}
	_ = cCl1.Close()

	if dialCount.Load() != 1 {
		t.Fatalf("expected exactly 1 aux dial, got %d", dialCount.Load())
	}
	if gotOpts.forProvider != AIProviderClaude || !gotOpts.isAux || !gotOpts.skipDegraded || !gotOpts.isExcludedHost("198.51.100.1") {
		t.Fatalf("unexpected aux dial opts: %+v", gotOpts)
	}

	// 3. Second claude stream reuses the open aux slot (still 1 dial).
	cCl2, lblCl2, err, handled := m.openPWP5StreamIfEnabledWithOpts(context.Background(), "ai", "claude.ai", 443, nil, true, pwp5DialOpts{})
	if !handled || err != nil || lblCl2 != "Phantom-TLS:at-1" {
		t.Fatalf("claude stream #2: handled=%v err=%v lbl=%q", handled, err, lblCl2)
	}
	_ = cCl2.SetReadDeadline(time.Now().Add(2 * time.Second))
	if echo2, _ := io.ReadAll(cCl2); !strings.HasPrefix(string(echo2), "ok:claude.ai") {
		t.Fatalf("claude stream #2 unexpected echo %q", string(echo2))
	}
	_ = cCl2.Close()
	if dialCount.Load() != 1 {
		t.Fatalf("expected aux reuse without re-dial, got %d dials", dialCount.Load())
	}
	if atStreams.Load() < 2 {
		t.Fatalf("expected >=2 streams served by AT aux, got %d", atStreams.Load())
	}

	// 4. Snapshot reports MultiExitActive and distinct per-provider regions.
	snap := m.Snapshot()
	if !snap.MultiExitActive {
		t.Fatal("expected MultiExitActive=true while aux slot is active")
	}
	if snap.ProviderRoutes["claude"].Region != "AT" || snap.ProviderRoutes["claude"].Status != "ok" {
		t.Fatalf("unexpected claude route: %+v", snap.ProviderRoutes["claude"])
	}
	if snap.ProviderRoutes["gemini"].Region != "NL" || snap.ProviderRoutes["openai"].Region != "NL" {
		t.Fatalf("unexpected primary routes: %+v", snap.ProviderRoutes)
	}
}

func TestMultiExitTwoOrMoreDegradedMigratesPrimaryNeverOpensAux(t *testing.T) {
	dirtyPulse := AIPulseResponse{
		OK: true,
		Providers: map[string]AIProviderPulse{
			"gemini": {Status: "geo_blocked", HTTPCode: 403},
			"claude": {Status: "geo_blocked", HTTPCode: 403},
			"openai": {Status: "ok", HTTPCode: 200},
		},
	}
	cleanPulse := AIPulseResponse{
		OK: true,
		Providers: map[string]AIProviderPulse{
			"gemini": {Status: "ok", HTTPCode: 200},
			"claude": {Status: "ok", HTTPCode: 401},
			"openai": {Status: "ok", HTTPCode: 200},
		},
	}
	dirtySess, _, stopDirty := startMockPWP5MultiExitPair(t, 4404, "phantom-tls", dirtyPulse)
	defer stopDirty()
	cleanSess, _, stopClean := startMockPWP5MultiExitPair(t, 4405, "phantom-tls", cleanPulse)
	defer stopClean()

	cfg := &EngineConfig{
		PreferredRegion: "auto",
		V5Transports: []V5TransportEntry{
			{ID: "nl-dirty", Carrier: "phantom-tls", Endpoint: "198.51.100.1:443", Region: "NL"},
			{ID: "de-clean", Carrier: "phantom-tls", Endpoint: "198.51.100.3:443", Region: "DE"},
		},
	}
	m := NewMuxManager(cfg, nil)
	defer m.Close()

	m.pwp5Mu.Lock()
	m.pwp5Sess = dirtySess
	m.pwp5Label = "Phantom-TLS:nl-dirty"
	m.pwp5OriginHost = "198.51.100.1"
	m.pwp5Mu.Unlock()
	m.selector.NotifyConnected("ai", nodeForPWP5Origin(cfg, "198.51.100.1", "Phantom-TLS:nl-dirty"))
	m.selector.RecordAIPulse(nodeForPWP5Origin(cfg, "198.51.100.1", "Phantom-TLS:nl-dirty"), dirtyPulse)

	var sawAuxDial atomic.Bool
	primaryMigDone := make(chan struct{}, 1)
	m.pwp5DialFreshOverride = func(_ context.Context, _ string, _ bool, _ bool, opts pwp5DialOpts) (*PWP5Session, *Hydra16ClientCarrier, string, string, string, error) {
		if opts.isAux {
			sawAuxDial.Store(true)
			return nil, nil, "", "", "", errors.New("must not dial aux when >=2 providers degraded")
		}
		select {
		case primaryMigDone <- struct{}{}:
		default:
		}
		return cleanSess, nil, "Phantom-TLS:de-clean", "198.51.100.3", "phantom-tls", nil
	}

	c, _, err, handled := m.openPWP5StreamIfEnabledWithOpts(context.Background(), "ai", "api.anthropic.com", 443, nil, true, pwp5DialOpts{})
	if !handled || err != nil {
		t.Fatalf("open stream failed: handled=%v err=%v", handled, err)
	}
	_ = c.Close()

	select {
	case <-primaryMigDone:
	case <-time.After(3 * time.Second):
		t.Fatal("expected async primary migration when >=2 AI providers are degraded")
	}
	if sawAuxDial.Load() {
		t.Fatal("aux slot must NEVER be dialed when >=2 AI providers are degraded on primary")
	}
	if auxSess, _, _, _ := m.ActivePWP5AuxSession(); auxSess != nil {
		t.Fatal("expected no aux slot when >=2 AI providers degraded")
	}
}

func TestMultiExitSingleflightAndAntiThrashCooldown(t *testing.T) {
	nlPulse := AIPulseResponse{
		OK: true,
		Providers: map[string]AIProviderPulse{
			"gemini": {Status: "ok", HTTPCode: 200},
			"claude": {Status: "geo_blocked", HTTPCode: 403},
			"openai": {Status: "ok", HTTPCode: 200},
		},
	}
	atPulse := AIPulseResponse{
		OK: true,
		Providers: map[string]AIProviderPulse{
			"gemini": {Status: "ok", HTTPCode: 200},
			"claude": {Status: "ok", HTTPCode: 401},
			"openai": {Status: "ok", HTTPCode: 200},
		},
	}
	nlSess, _, stopNL := startMockPWP5MultiExitPair(t, 4406, "phantom-tls", nlPulse)
	defer stopNL()
	atSess, _, stopAT := startMockPWP5MultiExitPair(t, 4407, "phantom-tls", atPulse)
	defer stopAT()

	cfg := &EngineConfig{
		PreferredRegion: "auto",
		V5Transports: []V5TransportEntry{
			{ID: "nl-1", Carrier: "phantom-tls", Endpoint: "198.51.100.1:443", Region: "NL"},
			{ID: "at-1", Carrier: "phantom-tls", Endpoint: "198.51.100.2:443", Region: "AT"},
		},
	}
	m := NewMuxManager(cfg, nil)
	defer m.Close()

	m.pwp5Mu.Lock()
	m.pwp5Sess = nlSess
	m.pwp5Label = "Phantom-TLS:nl-1"
	m.pwp5OriginHost = "198.51.100.1"
	m.pwp5Mu.Unlock()
	m.selector.RecordAIPulse(nodeForPWP5Origin(cfg, "198.51.100.1", "Phantom-TLS:nl-1"), nlPulse)

	var dialCalls atomic.Int32
	m.pwp5DialFreshOverride = func(_ context.Context, _ string, _ bool, _ bool, _ pwp5DialOpts) (*PWP5Session, *Hydra16ClientCarrier, string, string, string, error) {
		dialCalls.Add(1)
		time.Sleep(40 * time.Millisecond)
		return atSess, nil, "Phantom-TLS:at-1", "198.51.100.2", "phantom-tls", nil
	}

	const workers = 8
	var wg sync.WaitGroup
	wg.Add(workers)
	for i := 0; i < workers; i++ {
		go func() {
			defer wg.Done()
			c, lbl, err, handled := m.openPWP5StreamIfEnabledWithOpts(context.Background(), "ai", "api.anthropic.com", 443, nil, true, pwp5DialOpts{})
			if !handled || err != nil || lbl != "Phantom-TLS:at-1" {
				t.Errorf("concurrent claude stream failed: handled=%v err=%v lbl=%q", handled, err, lbl)
				return
			}
			_ = c.Close()
		}()
	}
	wg.Wait()

	if dialCalls.Load() != 1 {
		t.Fatalf("expected singleflight to coalesce %d concurrent requests into 1 aux dial, got %d", workers, dialCalls.Load())
	}

	// Now test anti-thrash 2m cooldown on dial failure.
	m.clearAuxSlot(true)
	dialCalls.Store(0)
	m.pwp5DialFreshOverride = func(_ context.Context, _ string, _ bool, _ bool, _ pwp5DialOpts) (*PWP5Session, *Hydra16ClientCarrier, string, string, string, error) {
		dialCalls.Add(1)
		return nil, nil, "", "", "", errors.New("aux unreachable")
	}

	for i := 0; i < 3; i++ {
		c, lbl, err, handled := m.openPWP5StreamIfEnabledWithOpts(context.Background(), "ai", "api.anthropic.com", 443, nil, true, pwp5DialOpts{})
		if !handled || err != nil || lbl != "Phantom-TLS:nl-1" {
			t.Fatalf("fallback #%d failed: handled=%v err=%v lbl=%q", i, handled, err, lbl)
		}
		_ = c.Close()
	}
	if dialCalls.Load() != 1 {
		t.Fatalf("expected anti-thrash cooldown to allow only 1 failed dial attempt, got %d", dialCalls.Load())
	}
}

func TestMultiExitOAuthCollapseInvariant(t *testing.T) {
	nlPulse := AIPulseResponse{
		OK: true,
		Providers: map[string]AIProviderPulse{
			"gemini": {Status: "ok", HTTPCode: 200},
			"claude": {Status: "geo_blocked", HTTPCode: 403},
			"openai": {Status: "ok", HTTPCode: 200},
		},
	}
	atPulse := AIPulseResponse{
		OK: true,
		Providers: map[string]AIProviderPulse{
			"gemini": {Status: "ok", HTTPCode: 200},
			"claude": {Status: "ok", HTTPCode: 401},
			"openai": {Status: "ok", HTTPCode: 200},
		},
	}
	nlSess, _, stopNL := startMockPWP5MultiExitPair(t, 4408, "phantom-tls", nlPulse)
	defer stopNL()
	atSess, _, stopAT := startMockPWP5MultiExitPair(t, 4409, "phantom-tls", atPulse)
	defer stopAT()

	cfg := &EngineConfig{
		PreferredRegion: "auto",
		V5Transports: []V5TransportEntry{
			{ID: "nl-1", Carrier: "phantom-tls", Endpoint: "198.51.100.1:443", Region: "NL"},
			{ID: "at-1", Carrier: "phantom-tls", Endpoint: "198.51.100.2:443", Region: "AT"},
		},
	}
	m := NewMuxManager(cfg, nil)
	defer m.Close()

	m.pwp5Mu.Lock()
	m.pwp5Sess = nlSess
	m.pwp5Label = "Phantom-TLS:nl-1"
	m.pwp5OriginHost = "198.51.100.1"
	m.pwp5Mu.Unlock()
	m.selector.RecordAIPulse(nodeForPWP5Origin(cfg, "198.51.100.1", "Phantom-TLS:nl-1"), nlPulse)

	var dialCalls atomic.Int32
	m.pwp5DialFreshOverride = func(_ context.Context, _ string, _ bool, _ bool, _ pwp5DialOpts) (*PWP5Session, *Hydra16ClientCarrier, string, string, string, error) {
		dialCalls.Add(1)
		return atSess, nil, "Phantom-TLS:at-1", "198.51.100.2", "phantom-tls", nil
	}

	// Open aux slot first.
	c1, lbl1, err, _ := m.openPWP5StreamIfEnabledWithOpts(context.Background(), "ai", "claude.ai", 443, nil, true, pwp5DialOpts{})
	if err != nil || lbl1 != "Phantom-TLS:at-1" {
		t.Fatalf("expected aux AT before OAuth, got lbl=%q err=%v", lbl1, err)
	}
	_ = c1.Close()

	// Activate OAuth collapse window: aux slot must immediately close and ALL traffic collapses to primary.
	m.SetOAuthActive(true)
	if !m.IsOAuthActive() {
		t.Fatal("expected IsOAuthActive=true")
	}
	if auxSess, _, _, _ := m.ActivePWP5AuxSession(); auxSess != nil {
		t.Fatal("expected aux session collapsed immediately on SetOAuthActive(true)")
	}
	if snap := m.Snapshot(); snap.MultiExitActive {
		t.Fatal("expected MultiExitActive=false during OAuth collapse window")
	}

	dialCalls.Store(0)
	for _, target := range []string{"claude.ai", "accounts.google.com", "challenges.cloudflare.com", "github.com"} {
		c, lbl, sErr, handled := m.openPWP5StreamIfEnabledWithOpts(context.Background(), "ai", target, 443, nil, true, pwp5DialOpts{})
		if !handled || sErr != nil || lbl != "Phantom-TLS:nl-1" {
			t.Fatalf("OAuth window target %s routed to %q (err=%v), want unified primary Phantom-TLS:nl-1", target, lbl, sErr)
		}
		_ = c.Close()
	}
	if dialCalls.Load() != 0 {
		t.Fatalf("expected 0 aux dials during OAuth window, got %d", dialCalls.Load())
	}
}

func TestMultiExitStickyRegionFailClosedAndSwitchRegionEarlyReturn(t *testing.T) {
	nlPulse := AIPulseResponse{
		OK: true,
		Providers: map[string]AIProviderPulse{
			"gemini": {Status: "ok", HTTPCode: 200},
			"claude": {Status: "geo_blocked", HTTPCode: 403},
			"openai": {Status: "ok", HTTPCode: 200},
		},
	}
	atPulse := AIPulseResponse{
		OK: true,
		Providers: map[string]AIProviderPulse{
			"gemini": {Status: "ok", HTTPCode: 200},
			"claude": {Status: "ok", HTTPCode: 401},
			"openai": {Status: "ok", HTTPCode: 200},
		},
	}
	nlSess, _, stopNL := startMockPWP5MultiExitPair(t, 4410, "phantom-tls", nlPulse)
	defer stopNL()
	atSess, _, stopAT := startMockPWP5MultiExitPair(t, 4411, "phantom-tls", atPulse)
	defer stopAT()

	// Part A: StickyRegion="NL" + FailClosedRegion=true must strictly disable cross-country aux slot.
	cfgStrict := &EngineConfig{
		PreferredRegion:  "NL",
		FailClosedRegion: true,
		V5Transports: []V5TransportEntry{
			{ID: "nl-1", Carrier: "phantom-tls", Endpoint: "198.51.100.1:443", Region: "NL"},
			{ID: "at-1", Carrier: "phantom-tls", Endpoint: "198.51.100.2:443", Region: "AT"},
		},
	}
	mStrict := NewMuxManager(cfgStrict, nil)
	defer mStrict.Close()
	mStrict.pwp5Mu.Lock()
	mStrict.pwp5Sess = nlSess
	mStrict.pwp5Label = "Phantom-TLS:nl-1"
	mStrict.pwp5OriginHost = "198.51.100.1"
	mStrict.pwp5Mu.Unlock()
	mStrict.selector.RecordAIPulse(nodeForPWP5Origin(cfgStrict, "198.51.100.1", "Phantom-TLS:nl-1"), nlPulse)

	var strictDials atomic.Int32
	mStrict.pwp5DialFreshOverride = func(_ context.Context, _ string, _ bool, _ bool, _ pwp5DialOpts) (*PWP5Session, *Hydra16ClientCarrier, string, string, string, error) {
		strictDials.Add(1)
		return atSess, nil, "Phantom-TLS:at-1", "198.51.100.2", "phantom-tls", nil
	}
	c, lbl, err, handled := mStrict.openPWP5StreamIfEnabledWithOpts(context.Background(), "ai", "api.anthropic.com", 443, nil, true, pwp5DialOpts{})
	if !handled || err != nil || lbl != "Phantom-TLS:nl-1" {
		t.Fatalf("strict NL stream: handled=%v err=%v lbl=%q", handled, err, lbl)
	}
	_ = c.Close()
	if strictDials.Load() != 0 {
		t.Fatalf("cross-country aux dial must be strictly disabled in FailClosedRegion=NL, got %d dials", strictDials.Load())
	}

	// Part B: SwitchRegion to pinned FailClosed NL while primary already matches NL (early return path L4081)
	// MUST clear/drain existing AT aux slot BEFORE returning nil.
	cfgAuto := cfgStrict.Clone()
	cfgAuto.PreferredRegion = "auto"
	cfgAuto.FailClosedRegion = false
	mAuto := NewMuxManager(cfgAuto, nil)
	defer mAuto.Close()
	mAuto.pwp5Mu.Lock()
	mAuto.pwp5Sess = nlSess
	mAuto.pwp5Label = "Phantom-TLS:nl-1"
	mAuto.pwp5OriginHost = "198.51.100.1"
	mAuto.pwp5Aux = &pwp5AuxSlot{
		originHost: "198.51.100.2",
		region:     "AT",
		label:      "Phantom-TLS:at-1",
		sess:       atSess,
		provider:   AIProviderClaude,
	}
	mAuto.pwp5Aux.lastUsedNano.Store(time.Now().UnixNano())
	mAuto.pwp5Mu.Unlock()

	if err := mAuto.SwitchRegion(context.Background(), "NL", true, false); err != nil {
		t.Fatalf("SwitchRegion(NL, failClosed=true) failed: %v", err)
	}
	if auxSess, _, _, _ := mAuto.ActivePWP5AuxSession(); auxSess != nil {
		t.Fatal("SwitchRegion early return path MUST clear/drain cross-country aux slot before returning nil")
	}
	if snap := mAuto.Snapshot(); snap.MultiExitActive {
		t.Fatal("expected MultiExitActive=false after SwitchRegion to pinned NL")
	}
}

func TestMultiExitIdleReapAndCleanupHooks(t *testing.T) {
	pulse := AIPulseResponse{
		OK: true,
		Providers: map[string]AIProviderPulse{
			"gemini": {Status: "ok", HTTPCode: 200},
			"claude": {Status: "ok", HTTPCode: 401},
		},
	}
	nlSess, _, stopNL := startMockPWP5MultiExitPair(t, 4412, "phantom-tls", pulse)
	defer stopNL()
	auxPhantom, _, stopAuxP := startMockPWP5MultiExitPair(t, 4413, "phantom-tls", pulse)
	defer stopAuxP()
	auxHydra, _, stopAuxH := startMockPWP5MultiExitPair(t, 4414, "hydra-16", pulse)
	defer stopAuxH()

	cfg := &EngineConfig{
		PreferredRegion: "auto",
		V5Transports: []V5TransportEntry{
			{ID: "nl-1", Carrier: "phantom-tls", Endpoint: "198.51.100.1:443", Region: "NL"},
			{ID: "at-1", Carrier: "phantom-tls", Endpoint: "198.51.100.2:443", Region: "AT"},
		},
	}
	m := NewMuxManager(cfg, nil)
	defer m.Close()

	// Verify default idle reap constants: 3m Phantom-TLS vs 90s Hydra-16 / 16KB-clamped.
	pSlot := &pwp5AuxSlot{originHost: "198.51.100.2", region: "AT", label: "Phantom-TLS:at-1", sess: auxPhantom, provider: AIProviderClaude}
	hSlot := &pwp5AuxSlot{originHost: "198.51.100.2", region: "AT", label: "Hydra-16:at-1", sess: auxHydra, provider: AIProviderClaude}
	if got := m.auxIdleTTL(pSlot); got != 3*time.Minute {
		t.Fatalf("Phantom-TLS auxIdleTTL = %v, want 3m", got)
	}
	if got := m.auxIdleTTL(hSlot); got != 90*time.Second {
		t.Fatalf("Hydra-16 auxIdleTTL = %v, want 90s", got)
	}
	m.markNetwork16KBClamped(m.currentNetFingerprint(), "test-clamp")
	if got := m.auxIdleTTL(pSlot); got != 90*time.Second {
		t.Fatalf("16KB-clamped auxIdleTTL = %v, want 90s", got)
	}

	// Verify maintainAuxSlot actually reaps idle aux session past TTL.
	m.pwp5Mu.Lock()
	m.pwp5Sess = nlSess
	m.pwp5Label = "Phantom-TLS:nl-1"
	m.pwp5OriginHost = "198.51.100.1"
	m.pwp5Aux = pSlot
	m.pwp5Aux.lastUsedNano.Store(time.Now().Add(-2 * time.Minute).UnixNano())
	m.pwp5Mu.Unlock()

	m.maintainAuxSlot(time.Now())
	if auxSess, _, _, _ := m.ActivePWP5AuxSession(); auxSess != nil {
		t.Fatal("expected maintainAuxSlot to reap idle aux session past 90s TTL")
	}
	if !auxPhantom.Closed() {
		t.Fatal("expected reaped aux session to be closed")
	}

	// Verify ReevaluateManifestUpdate clears aux slot when aux origin is removed from manifest.
	aux2, _, stopAux2 := startMockPWP5MultiExitPair(t, 4415, "phantom-tls", pulse)
	defer stopAux2()
	m.pwp5Mu.Lock()
	m.pwp5Aux = &pwp5AuxSlot{originHost: "198.51.100.2", region: "AT", label: "Phantom-TLS:at-1", sess: aux2, provider: AIProviderClaude}
	m.pwp5Mu.Unlock()

	prevDoc := &ManifestDocument{V5Transports: cfg.V5Transports}
	newDoc := &ManifestDocument{V5Transports: cfg.V5Transports[:1]} // removed 198.51.100.2
	m.ReevaluateManifestUpdate(prevDoc, newDoc)
	if auxSess, _, _, _ := m.ActivePWP5AuxSession(); auxSess != nil {
		t.Fatal("expected ReevaluateManifestUpdate to clear removed aux origin")
	}
}

func TestMultiExitImmediateInitialAIPulseAndRecoveryCollapse(t *testing.T) {
	recoveredPulse := AIPulseResponse{
		OK: true,
		Providers: map[string]AIProviderPulse{
			"gemini": {Status: "ok", HTTPCode: 200, LatencyMs: 18},
			"claude": {Status: "ok", HTTPCode: 401, LatencyMs: 21},
			"openai": {Status: "ok", HTTPCode: 200, LatencyMs: 19},
		},
	}
	nlSess, _, stopNL := startMockPWP5MultiExitPair(t, 4416, "phantom-tls", recoveredPulse)
	defer stopNL()
	auxSess, _, stopAux := startMockPWP5MultiExitPair(t, 4417, "phantom-tls", recoveredPulse)
	defer stopAux()

	cfg := &EngineConfig{
		PreferredRegion: "auto",
		V5Transports: []V5TransportEntry{
			{ID: "nl-1", Carrier: "phantom-tls", Endpoint: "198.51.100.1:443", Region: "NL"},
			{ID: "at-1", Carrier: "phantom-tls", Endpoint: "198.51.100.2:443", Region: "AT"},
		},
	}
	m := NewMuxManager(cfg, nil)
	defer m.Close()

	// 1. triggerInitialAIPulseAsync populates per-provider telemetry immediately (<1s, no 10s wait).
	m.triggerInitialAIPulseAsync(nlSess, "198.51.100.1", "Phantom-TLS:nl-1", cfg)
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if st, ok := m.selector.ProviderStateForHost("198.51.100.1", AIProviderClaude); ok && st.State == "ok" {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	st, ok := m.selector.ProviderStateForHost("198.51.100.1", AIProviderClaude)
	if !ok || st.State != "ok" {
		t.Fatalf("expected immediate async initial AI_PULSE telemetry on connect, got ok=%v st=%+v", ok, st)
	}

	// 2. When primary recovers for aux.provider, checkAndMigratePWP5AI collapses aux slot back to 1 session.
	m.pwp5Mu.Lock()
	m.pwp5Sess = nlSess
	m.pwp5Label = "Phantom-TLS:nl-1"
	m.pwp5OriginHost = "198.51.100.1"
	m.pwp5Aux = &pwp5AuxSlot{
		originHost: "198.51.100.2",
		region:     "AT",
		label:      "Phantom-TLS:at-1",
		sess:       auxSess,
		provider:   AIProviderClaude,
	}
	m.pwp5Mu.Unlock()

	m.checkAndMigratePWP5AI(context.Background())
	if curAux, _, _, _ := m.ActivePWP5AuxSession(); curAux != nil {
		t.Fatal("expected checkAndMigratePWP5AI to collapse aux slot once primary recovered for claude")
	}
}
