package core

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync/atomic"
	"time"
)

const (
	auxDefaultCooldown = 2 * time.Minute
	auxIdleReapPhantom = 3 * time.Minute
	auxIdleReapHydra   = 90 * time.Second
)

// ProviderRouteSnapshot describes the active exit node and health for one AI provider.
type ProviderRouteSnapshot struct {
	Region  string `json:"region"`
	Node    string `json:"node"`
	Carrier string `json:"carrier"`
	Status  string `json:"status"`
	RTTMs   int64  `json:"rtt_ms"`
}

// pwp5AuxSlot holds the single lazy auxiliary PWP-5 session opened only when the primary
// exit node is degraded for exactly one AI provider while healthy for others.
type pwp5AuxSlot struct {
	originHost   string
	region       string
	label        string
	sess         *PWP5Session
	hydra        *Hydra16ClientCarrier
	provider     AIProvider
	lastUsedNano atomic.Int64
	migrating    atomic.Bool
}

type auxDialCall struct {
	done chan struct{}
	slot *pwp5AuxSlot
	err  error
}

var (
	claudeHostSuffixes = []string{
		"anthropic.com",
		"claude.ai",
		"claude.com",
	}
	openAIHostSuffixes = []string{
		"openai.com",
		"chatgpt.com",
		"oaistatic.com",
		"oaiusercontent.com",
	}
	geminiHostSuffixes = []string{
		"google.com",
		"googleapis.com",
		"google.dev",
		"gemini.google",
		"aistudio.google",
		"ai.studio",
		"cloud.google",
		"deepmind.google",
		"labs.google",
		"usercontent.goog",
		"antigravity.google",
		"antigravity.dev",
		"antigravity-unleash.goog",
	}
)

func hostMatchesAnySuffix(host string, suffixes []string) bool {
	for _, suf := range suffixes {
		if host == suf || strings.HasSuffix(host, "."+suf) {
			return true
		}
	}
	return false
}

// ClassifyAIProvider maps a target hostname (or host:port) to its AI provider family.
func ClassifyAIProvider(host string) AIProvider {
	h := strings.TrimSpace(host)
	if h == "" {
		return AIProviderDefault
	}
	if splitHost, _, err := net.SplitHostPort(h); err == nil {
		h = splitHost
	}
	h = strings.Trim(strings.TrimSpace(h), "[]")
	h = strings.TrimSuffix(strings.ToLower(h), ".")
	if h == "" || strings.HasSuffix(h, ".internal.pixel") || net.ParseIP(h) != nil {
		return AIProviderDefault
	}
	if hostMatchesAnySuffix(h, claudeHostSuffixes) {
		return AIProviderClaude
	}
	if hostMatchesAnySuffix(h, openAIHostSuffixes) {
		return AIProviderOpenAI
	}
	if hostMatchesAnySuffix(h, geminiHostSuffixes) {
		return AIProviderGemini
	}
	return AIProviderDefault
}

// SetOAuthActive enables or disables the Clean OAuth single-IP collapse window.
// While active, all traffic (AI, OAuth, Turnstile, GitHub) collapses onto one unified
// primary session and any open auxiliary slot is drained/closed immediately.
func (m *MuxManager) SetOAuthActive(active bool) {
	if m == nil {
		return
	}
	prev := m.oauthActive.Swap(active)
	if active {
		if closed := m.clearAuxSlot(false); closed {
			m.PublishXRayEvent(XRayEvent{
				Kind:   "multi_exit",
				Detail: "OAuth window active; collapsed aux exit back to unified primary session",
			})
		}
	} else if prev {
		m.PublishXRayEvent(XRayEvent{
			Kind:   "multi_exit",
			Detail: "OAuth window ended; lazy multi-exit re-armed",
		})
	}
}

// IsOAuthActive reports whether the Clean OAuth single-IP collapse window is active.
func (m *MuxManager) IsOAuthActive() bool {
	if m == nil {
		return false
	}
	return m.oauthActive.Load()
}

// ActivePWP5AuxSession returns the currently active lazy auxiliary session, if open.
func (m *MuxManager) ActivePWP5AuxSession() (*PWP5Session, AIProvider, string, string) {
	if m == nil {
		return nil, AIProviderDefault, "", ""
	}
	m.pwp5Mu.Lock()
	aux := m.pwp5Aux
	m.pwp5Mu.Unlock()
	if aux != nil && aux.sess != nil && !aux.sess.Closed() && !aux.sess.IsDraining() {
		return aux.sess, aux.provider, aux.label, aux.region
	}
	return nil, AIProviderDefault, "", ""
}

func (m *MuxManager) auxCooldownTTL() time.Duration {
	if m != nil && m.auxCooldownOverride > 0 {
		return m.auxCooldownOverride
	}
	return auxDefaultCooldown
}

func (m *MuxManager) setAuxCooldown(prov AIProvider, ttl time.Duration) {
	if m == nil || prov == "" || prov == AIProviderDefault {
		return
	}
	if ttl <= 0 {
		ttl = m.auxCooldownTTL()
	}
	m.pwp5AuxSFMu.Lock()
	if m.pwp5AuxCooldown == nil {
		m.pwp5AuxCooldown = make(map[AIProvider]time.Time)
	}
	m.pwp5AuxCooldown[prov] = time.Now().Add(ttl)
	m.pwp5AuxSFMu.Unlock()
}

func (m *MuxManager) isAuxCooldownActive(prov AIProvider, now time.Time) bool {
	if m == nil || prov == "" || prov == AIProviderDefault {
		return false
	}
	m.pwp5AuxSFMu.Lock()
	until := m.pwp5AuxCooldown[prov]
	m.pwp5AuxSFMu.Unlock()
	return !until.IsZero() && now.Before(until)
}

func (m *MuxManager) resetAuxCooldowns() {
	if m == nil {
		return
	}
	m.pwp5AuxSFMu.Lock()
	m.pwp5AuxCooldown = make(map[AIProvider]time.Time)
	m.pwp5AuxSFMu.Unlock()
}

// clearAuxSlot atomically detaches and drains/closes the single aux slot if present.
// Returns true if an active aux slot was removed.
func (m *MuxManager) clearAuxSlot(hardCut bool) bool {
	if m == nil {
		return false
	}
	m.pwp5Mu.Lock()
	old := m.pwp5Aux
	m.pwp5Aux = nil
	m.pwp5Mu.Unlock()
	if old == nil || old.sess == nil {
		return false
	}
	m.retireDrainingSession(old.sess, hardCut)
	return true
}

func (m *MuxManager) closeAuxSlotIfSame(target *PWP5Session) bool {
	if m == nil || target == nil {
		return false
	}
	var removed *pwp5AuxSlot
	m.pwp5Mu.Lock()
	if m.pwp5Aux != nil && m.pwp5Aux.sess == target {
		removed = m.pwp5Aux
		m.pwp5Aux = nil
	}
	m.pwp5Mu.Unlock()
	if removed == nil || removed.sess == nil {
		return false
	}
	m.addRetiredSessionBytes(removed.sess)
	_ = removed.sess.Close()
	return true
}

func (m *MuxManager) handleAuxCarrierErr(cur *PWP5Session, cErr error) {
	if m == nil || cur == nil {
		return
	}
	var removed *pwp5AuxSlot
	m.pwp5Mu.Lock()
	if m.pwp5Aux != nil && m.pwp5Aux.sess == cur && m.pwp5Aux.migrating.CompareAndSwap(false, true) {
		removed = m.pwp5Aux
		m.pwp5Aux = nil
	}
	m.pwp5Mu.Unlock()
	if removed != nil {
		m.setAuxCooldown(removed.provider, m.auxCooldownTTL())
		m.addRetiredSessionBytes(removed.sess)
		_ = removed.sess.Close()
		m.PublishXRayEvent(XRayEvent{
			Kind:   "multi_exit",
			Node:   removed.label,
			Detail: fmt.Sprintf("Aux exit for %s closed after carrier error (%v); falling back to primary", removed.provider, cErr),
		})
	}
}

func regionForPWP5Origin(cfg *EngineConfig, originHost, label string) string {
	host := strings.TrimSpace(originHost)
	if cfg != nil && host != "" {
		for _, vt := range cfg.V5Transports {
			vtHost, _ := parseV5EndpointHostPort(vt.Endpoint)
			if strings.EqualFold(vtHost, host) && strings.TrimSpace(vt.Region) != "" {
				return strings.ToUpper(strings.TrimSpace(vt.Region))
			}
		}
		for _, n := range cfg.Nodes {
			if strings.EqualFold(strings.TrimSpace(n.Host), host) && strings.TrimSpace(n.Region) != "" {
				return strings.ToUpper(strings.TrimSpace(n.Region))
			}
		}
	}
	for _, tok := range strings.FieldsFunc(label, func(r rune) bool {
		return r == ':' || r == '-' || r == '_' || r == ' ' || r == '.'
	}) {
		up := strings.ToUpper(strings.TrimSpace(tok))
		if len(up) == 2 && up >= "AA" && up <= "ZZ" {
			return up
		}
	}
	return ""
}

func pwp5CandidateNodesForAIWithPolicy(cfg *EngineConfig) []NodeConfig {
	if cfg == nil {
		return nil
	}
	return pwp5CandidateNodesForAI(cfg)
}

func (m *MuxManager) triggerAsyncPrimaryAIMigration() {
	if m == nil || m.selector == nil || m.isStopped() || m.oauthActive.Load() {
		return
	}
	if !m.aiMigrateRunning.CompareAndSwap(false, true) {
		return
	}
	migCtx := m.stopCtx
	if migCtx == nil {
		migCtx = context.Background()
	}
	go func() {
		defer m.aiMigrateRunning.Store(false)
		m.checkAndMigratePWP5AI(migCtx)
	}()
}

// triggerInitialAIPulseAsync runs an immediate asynchronous first AI_PULSE right after PWP-5
// connect so per-provider health is populated without waiting 10s for standbyMaintenanceLoop.
func (m *MuxManager) triggerInitialAIPulseAsync(sess *PWP5Session, originHost, label string, cfg *EngineConfig) {
	if m == nil || m.selector == nil || sess == nil || sess.Closed() || m.isStopped() {
		return
	}
	baseCtx := m.stopCtx
	if baseCtx == nil {
		baseCtx = context.Background()
	}
	curNode := nodeForPWP5Origin(cfg, originHost, label)
	go func() {
		if m.isStopped() || sess.Closed() || sess.IsDraining() {
			return
		}
		pCtx, cancel := context.WithTimeout(baseCtx, 4*time.Second)
		defer cancel()
		if _, err := m.selector.ProbePWP5SessionAIPulse(pCtx, sess, curNode); err == nil {
			m.pwp5LastAIPulseCheckNs.Store(time.Now().UnixNano())
			degraded, healthy := m.selector.ProviderCountsForHost(originHost)
			if len(degraded) >= 2 || (len(degraded) >= 1 && len(healthy) == 0) {
				m.triggerAsyncPrimaryAIMigration()
			}
		}
	}()
}

// selectPWP5SessionForTarget selects the PWP-5 session for a new stream:
//   - Bulk/media streams use the dedicated bulk slot.
//   - Common case (primary healthy for all AI providers): 1 session total (0 extra sockets).
//   - OAuth window active: collapses all traffic onto the single unified primary session.
//   - Primary degraded for >=2 AI providers (or no healthy providers): migrates primary instead.
//   - Primary degraded for exactly 1 AI provider and healthy for others: lazily opens and reuses
//     the single aux slot for that degraded provider (respecting StickyRegion+FailClosedRegion,
//     per-provider singleflight, and 2m anti-thrash cooldown).
func (m *MuxManager) selectPWP5SessionForTarget(
	ctx context.Context,
	role, targetHost string,
	allowHydra16, isBulk bool,
	opts pwp5DialOpts,
) (*PWP5Session, string, error) {
	if isBulk {
		return m.getOrConnectPWP5SessionForSlotWithOpts(ctx, role, allowHydra16, true, opts)
	}
	primarySess, primaryLabel, err := m.getOrConnectPWP5SessionForSlotWithOpts(ctx, role, allowHydra16, false, opts)
	if err != nil || primarySess == nil {
		return nil, "", err
	}

	prov := ClassifyAIProvider(targetHost)
	if prov == AIProviderDefault || m.oauthActive.Load() || m.selector == nil {
		return primarySess, primaryLabel, nil
	}

	m.mu.Lock()
	cfg := m.cfg
	m.mu.Unlock()
	if cfg == nil {
		return primarySess, primaryLabel, nil
	}

	primaryOrigin := m.ActivePWP5OriginHost()
	if primaryOrigin == "" {
		return primarySess, primaryLabel, nil
	}

	degradedProvs, healthyProvs := m.selector.ProviderCountsForHost(primaryOrigin)
	if len(degradedProvs) == 0 {
		return primarySess, primaryLabel, nil
	}
	if len(degradedProvs) >= 2 || len(healthyProvs) == 0 {
		m.triggerAsyncPrimaryAIMigration()
		return primarySess, primaryLabel, nil
	}
	// Primary is degraded for exactly 1 AI provider and healthy for at least 1 other provider.
	if degradedProvs[0] != prov {
		return primarySess, primaryLabel, nil
	}

	pref := strings.TrimSpace(cfg.PreferredRegion)
	isAutoRegion := pref == "" || strings.EqualFold(pref, "auto")
	strictRegion := cfg.FailClosedRegion && !isAutoRegion

	// Fast path: reuse an already-open healthy aux slot for this provider.
	m.pwp5Mu.Lock()
	aux := m.pwp5Aux
	m.pwp5Mu.Unlock()
	if aux != nil && aux.sess != nil && !aux.sess.Closed() && !aux.sess.IsDraining() &&
		aux.provider == prov && !strings.EqualFold(aux.originHost, primaryOrigin) &&
		(!strictRegion || regionTokenMatch(aux.region, aux.label, pref)) &&
		!m.selector.IsHostProviderDegraded(aux.originHost, prov) {
		aux.lastUsedNano.Store(time.Now().UnixNano())
		return aux.sess, aux.label, nil
	}

	// Enforce anti-thrash cooldown before attempting a new aux dial.
	if m.isAuxCooldownActive(prov, time.Now()) {
		return primarySess, primaryLabel, nil
	}

	// Check whether any clean non-primary candidate exists (enforces StickyRegion+FailClosedRegion
	// before ever touching singleflight or dialing).
	candidates := pwp5CandidateNodesForAIWithPolicy(cfg)
	if _, hasCand := m.selector.BestCandidateForProvider(prov, candidates, []string{primaryOrigin}); !hasCand {
		return primarySess, primaryLabel, nil
	}

	auxSlot, auxErr := m.ensureAuxSlotForProvider(ctx, prov, primaryOrigin, allowHydra16, cfg, strictRegion, pref)
	if auxErr == nil && auxSlot != nil && auxSlot.sess != nil && !auxSlot.sess.Closed() && !auxSlot.sess.IsDraining() {
		auxSlot.lastUsedNano.Store(time.Now().UnixNano())
		return auxSlot.sess, auxSlot.label, nil
	}
	return primarySess, primaryLabel, nil
}

func (m *MuxManager) ensureAuxSlotForProvider(
	ctx context.Context,
	prov AIProvider,
	primaryOrigin string,
	allowHydra16 bool,
	cfg *EngineConfig,
	strictRegion bool,
	prefRegion string,
) (*pwp5AuxSlot, error) {
	if m == nil || m.isStopped() {
		return nil, errors.New("mux manager closed")
	}
	if m.oauthActive.Load() {
		return nil, errors.New("aux disabled during oauth window")
	}

	m.pwp5AuxSFMu.Lock()
	if m.pwp5AuxInflight == nil {
		m.pwp5AuxInflight = make(map[AIProvider]*auxDialCall)
	}
	if call, ok := m.pwp5AuxInflight[prov]; ok {
		m.pwp5AuxSFMu.Unlock()
		select {
		case <-call.done:
			return call.slot, call.err
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-m.stopCh:
			return nil, errors.New("mux manager closed")
		}
	}
	call := &auxDialCall{done: make(chan struct{})}
	m.pwp5AuxInflight[prov] = call
	m.pwp5AuxSFMu.Unlock()

	defer func() {
		m.pwp5AuxSFMu.Lock()
		if m.pwp5AuxInflight[prov] == call {
			delete(m.pwp5AuxInflight, prov)
		}
		m.pwp5AuxSFMu.Unlock()
		close(call.done)
	}()

	// Re-check post-singleflight entry in case another flight just completed.
	if m.isStopped() || m.oauthActive.Load() {
		call.err = errors.New("aux aborted")
		return nil, call.err
	}
	m.pwp5Mu.Lock()
	curAux := m.pwp5Aux
	m.pwp5Mu.Unlock()
	if curAux != nil && curAux.sess != nil && !curAux.sess.Closed() && !curAux.sess.IsDraining() &&
		curAux.provider == prov && !strings.EqualFold(curAux.originHost, primaryOrigin) &&
		(!strictRegion || regionTokenMatch(curAux.region, curAux.label, prefRegion)) &&
		!m.selector.IsHostProviderDegraded(curAux.originHost, prov) {
		call.slot = curAux
		return curAux, nil
	}
	if m.isAuxCooldownActive(prov, time.Now()) {
		call.err = errors.New("aux cooldown active")
		return nil, call.err
	}

	baseCtx := m.stopCtx
	if baseCtx == nil {
		baseCtx = context.Background()
	}
	dialCtx, cancel := context.WithTimeout(baseCtx, 8*time.Second)
	defer cancel()

	dialFn := m.dialFreshPWP5SessionForSlotWithOpts
	if m.pwp5DialFreshOverride != nil {
		dialFn = m.pwp5DialFreshOverride
	}
	auxOpts := pwp5DialOpts{
		excludeOriginHost:  primaryOrigin,
		excludeOriginHosts: []string{primaryOrigin},
		skipDegraded:       true,
		forProvider:        prov,
		isAux:              true,
	}
	newSess, newHydra, newLabel, newOrigin, newCarrierName, err := dialFn(dialCtx, "ai", allowHydra16, false, auxOpts)
	if err != nil || newSess == nil {
		if err == nil {
			err = errors.New("aux dial returned nil session")
		}
		m.setAuxCooldown(prov, m.auxCooldownTTL())
		call.err = err
		return nil, err
	}

	if m.isStopped() || m.oauthActive.Load() || strings.EqualFold(strings.TrimSpace(newOrigin), strings.TrimSpace(primaryOrigin)) {
		_ = newSess.Close()
		call.err = errors.New("aux session invalidated during dial")
		return nil, call.err
	}

	newRegion := regionForPWP5Origin(cfg, newOrigin, newLabel)
	if strictRegion && !regionTokenMatch(newRegion, newLabel, prefRegion) {
		_ = newSess.Close()
		m.setAuxCooldown(prov, m.auxCooldownTTL())
		call.err = fmt.Errorf("aux session %s violates strict region %s", newLabel, prefRegion)
		return nil, call.err
	}

	// Verify target provider health on the newly dialed aux origin if not already known.
	if m.selector != nil {
		if snap, known := m.selector.ProviderStateForHost(newOrigin, prov); known {
			if snap.Degraded {
				_ = newSess.Close()
				m.setAuxCooldown(prov, m.auxCooldownTTL())
				call.err = fmt.Errorf("aux origin %s is degraded for %s", newOrigin, prov)
				return nil, call.err
			}
		} else {
			pCtx, pCancel := context.WithTimeout(dialCtx, 2500*time.Millisecond)
			_, pErr := m.selector.ProbePWP5SessionAIPulse(pCtx, newSess, nodeForPWP5Origin(cfg, newOrigin, newLabel))
			pCancel()
			if pErr == nil && m.selector.IsHostProviderDegraded(newOrigin, prov) {
				_ = newSess.Close()
				m.setAuxCooldown(prov, m.auxCooldownTTL())
				call.err = fmt.Errorf("aux origin %s pulse degraded for %s", newOrigin, prov)
				return nil, call.err
			}
		}
	}

	if m.isStopped() || m.oauthActive.Load() {
		_ = newSess.Close()
		call.err = errors.New("aux aborted before commit")
		return nil, call.err
	}

	slot := &pwp5AuxSlot{
		originHost: strings.TrimSpace(newOrigin),
		region:     newRegion,
		label:      newLabel,
		sess:       newSess,
		hydra:      newHydra,
		provider:   prov,
	}
	slot.lastUsedNano.Store(time.Now().UnixNano())

	var oldAux *pwp5AuxSlot
	m.pwp5Mu.Lock()
	if m.isStopped() || m.oauthActive.Load() {
		m.pwp5Mu.Unlock()
		_ = newSess.Close()
		call.err = errors.New("aux aborted during commit")
		return nil, call.err
	}
	oldAux = m.pwp5Aux
	m.pwp5Aux = slot
	m.pwp5Mu.Unlock()

	if oldAux != nil && oldAux.sess != nil {
		m.retireDrainingSession(oldAux.sess, false)
	}

	m.PublishXRayEvent(XRayEvent{
		Kind:    "multi_exit",
		Carrier: newCarrierName,
		Node:    newLabel,
		Detail:  fmt.Sprintf("Opened lazy aux exit for %s via %s (%s)", prov, newLabel, newRegion),
	})
	call.slot = slot
	return slot, nil
}

func (m *MuxManager) auxIdleTTL(aux *pwp5AuxSlot) time.Duration {
	isHydra := aux != nil && (aux.hydra != nil || (aux.sess != nil && aux.sess.ActiveCarrierName() == "hydra-16"))
	if isHydra || m.IsCurrentNetwork16KBClamped() {
		if m.auxIdleReapHydraOverride > 0 {
			return m.auxIdleReapHydraOverride
		}
		return auxIdleReapHydra
	}
	if m.auxIdleReapPhantomOverride > 0 {
		return m.auxIdleReapPhantomOverride
	}
	return auxIdleReapPhantom
}

// maintainAuxSlot updates activity timestamps and idle-reaps the lazy aux slot
// (3 min on Phantom-TLS, 90s on Hydra-16 or 16KB-clamped networks).
func (m *MuxManager) maintainAuxSlot(now time.Time) {
	if m == nil {
		return
	}
	m.pwp5Mu.Lock()
	aux := m.pwp5Aux
	m.pwp5Mu.Unlock()
	if aux == nil || aux.sess == nil {
		return
	}
	if aux.sess.Closed() {
		m.closeAuxSlotIfSame(aux.sess)
		return
	}
	activeStreams := aux.sess.ActiveStreamCount() > 0
	if activeStreams {
		aux.lastUsedNano.Store(now.UnixNano())
		return
	}
	busy := aux.sess.OldestUnackedAge(now) > 0 || aux.sess.OutOfOrderGapAge(now) > 0
	if busy {
		return
	}
	lastUsed := aux.lastUsedNano.Load()
	if lastUsed <= 0 {
		aux.lastUsedNano.Store(now.UnixNano())
		return
	}
	ttl := m.auxIdleTTL(aux)
	if now.Sub(time.Unix(0, lastUsed)) >= ttl {
		if m.closeAuxSlotIfSame(aux.sess) {
			m.PublishXRayEvent(XRayEvent{
				Kind:   "multi_exit",
				Node:   aux.label,
				Detail: fmt.Sprintf("Idle-reaped aux exit for %s after %s idle", aux.provider, ttl),
			})
		}
	}
}

// buildProviderRoutesSnapshot builds per-provider exit snapshots for MuxManagerSnapshot
// without taking m.mu or m.pwp5Mu.
func (m *MuxManager) buildProviderRoutesSnapshot(
	cfg *EngineConfig,
	aiSess *PWP5Session,
	aiLabel, aiOrigin string,
	aux *pwp5AuxSlot,
	legacySess *ClientMuxSession,
) (map[string]ProviderRouteSnapshot, bool) {
	if aiSess != nil && !aiSess.Closed() {
		primaryRegion := regionForPWP5Origin(cfg, aiOrigin, aiLabel)
		primaryCarrier := aiSess.ActiveCarrierName()
		_, _, _, primaryRTTDur := aiSess.Stats()
		primaryRTT := primaryRTTDur.Milliseconds()
		if primaryRTT <= 0 && m.selector != nil {
			primaryRTT = m.selector.NodeEWMA(nodeForPWP5Origin(cfg, aiOrigin, aiLabel))
		}

		auxActive := aux != nil && aux.sess != nil && !aux.sess.Closed() && !aux.sess.IsDraining() && !m.oauthActive.Load()
		var auxCarrier string
		var auxRTT int64
		if auxActive {
			auxCarrier = aux.sess.ActiveCarrierName()
			_, _, _, dur := aux.sess.Stats()
			auxRTT = dur.Milliseconds()
			if auxRTT <= 0 && m.selector != nil {
				auxRTT = m.selector.NodeEWMA(nodeForPWP5Origin(cfg, aux.originHost, aux.label))
			}
		}

		routes := make(map[string]ProviderRouteSnapshot, len(trackedAIProviders))
		for _, prov := range trackedAIProviders {
			if auxActive && aux.provider == prov {
				status := "unknown"
				rtt := auxRTT
				if m.selector != nil {
					if ps, ok := m.selector.ProviderStateForHost(aux.originHost, prov); ok {
						if ps.State != "" {
							status = ps.State
						}
						if ps.LatencyMs > 0 && rtt <= 0 {
							rtt = ps.LatencyMs
						}
					}
				}
				routes[string(prov)] = ProviderRouteSnapshot{
					Region:  aux.region,
					Node:    aux.label,
					Carrier: auxCarrier,
					Status:  status,
					RTTMs:   rtt,
				}
				continue
			}

			status := "unknown"
			rtt := primaryRTT
			if m.selector != nil {
				if ps, ok := m.selector.ProviderStateForHost(aiOrigin, prov); ok {
					if ps.State != "" {
						status = ps.State
					}
					if ps.LatencyMs > 0 && rtt <= 0 {
						rtt = ps.LatencyMs
					}
				}
			}
			routes[string(prov)] = ProviderRouteSnapshot{
				Region:  primaryRegion,
				Node:    aiLabel,
				Carrier: primaryCarrier,
				Status:  status,
				RTTMs:   rtt,
			}
		}
		return routes, auxActive
	}

	if legacySess != nil && !legacySess.IsClosed() {
		n := legacySess.Node()
		reg := strings.ToUpper(strings.TrimSpace(n.Region))
		proto := legacySess.Protocol()
		baseRTT := int64(0)
		if m.selector != nil {
			baseRTT = m.selector.NodeEWMA(n)
		}
		routes := make(map[string]ProviderRouteSnapshot, len(trackedAIProviders))
		for _, prov := range trackedAIProviders {
			status := "unknown"
			rtt := baseRTT
			if m.selector != nil {
				if ps, ok := m.selector.ProviderStateForHost(n.Host, prov); ok {
					if ps.State != "" {
						status = ps.State
					}
					if ps.LatencyMs > 0 && rtt <= 0 {
						rtt = ps.LatencyMs
					}
				}
			}
			routes[string(prov)] = ProviderRouteSnapshot{
				Region:  reg,
				Node:    n.Name,
				Carrier: proto,
				Status:  status,
				RTTMs:   rtt,
			}
		}
		return routes, false
	}

	return nil, false
}
