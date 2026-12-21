package engine

import (
	"fmt"
	"net"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/publicsuffix"

	"pixeltunnel-v4/internal/core"
	"pixeltunnel-v4/internal/pac"
)

const (
	incidentDismissCooldown = 15 * time.Minute
	leakCheckThrottle       = 20 * time.Second
)

// IncidentDTO describes the highest-priority live operational issue shown in the Ghost-Bar.
type IncidentDTO struct {
	ID          string `json:"id"`
	Kind        string `json:"kind"`     // "fail_closed_region" | "ide_leaked" | "ai_403" | "radar_blocked" | "tun_conflict"
	Severity    string `json:"severity"` // "warn" | "critical"
	Title       string `json:"title"`
	ActionLabel string `json:"action_label,omitempty"`
	ActionID    string `json:"action_id,omitempty"`
	Target      string `json:"target,omitempty"`
}

// IncidentInput supplies live runtime signals into IncidentDetector.Evaluate.
type IncidentInput struct {
	Connected          bool
	Connecting         bool
	SandboxMode        bool
	Mode               string
	ExternalDesyncTool string
	FailClosedRegion   bool
	LastRegionError    string
	HTTPPort           int
	SOCKSPort          int
	ActiveRegionCode   string
	ActiveRegionHealth string
	AltRegionCode      string
	CustomDomains      []string
	BypassHosts        []string
	RadarEntries       []core.RouteRadarEntry
}

// IncidentDetector evaluates passive live signals into at most one Ghost-Bar incident card.
type IncidentDetector struct {
	mu              sync.Mutex
	nowFn           func() time.Time
	findLeaksFn     func(httpPort, socksPort int) []core.SocketProcessInfo
	dismissedUntil  map[string]time.Time
	lastLeakCheck   time.Time
	cachedLeakCount int
	cachedLeakProc  string
}

// NewIncidentDetector creates an IncidentDetector with production socket & clock defaults.
func NewIncidentDetector() *IncidentDetector {
	return &IncidentDetector{
		nowFn:          time.Now,
		dismissedUntil: make(map[string]time.Time),
	}
}

// Dismiss suppresses the incident ID for 15 minutes.
func (d *IncidentDetector) Dismiss(id string) {
	id = strings.TrimSpace(id)
	if id == "" || d == nil {
		return
	}
	d.mu.Lock()
	if d.dismissedUntil == nil {
		d.dismissedUntil = make(map[string]time.Time)
	}
	d.dismissedUntil[id] = d.now().Add(incidentDismissCooldown)
	d.mu.Unlock()
}

func (d *IncidentDetector) now() time.Time {
	if d.nowFn != nil {
		return d.nowFn()
	}
	return time.Now()
}

func (d *IncidentDetector) isDismissedLocked(id string, now time.Time) bool {
	until, ok := d.dismissedUntil[id]
	if !ok {
		return false
	}
	if !now.Before(until) {
		delete(d.dismissedUntil, id)
		return false
	}
	return true
}

func isDedicatedAIIDEProcess(proc string) bool {
	return core.IsAIProcessName(proc)
}

func (d *IncidentDetector) detectIDELeakedLocked(now time.Time, in IncidentInput) (int, string) {
	if !in.Connected || strings.EqualFold(in.Mode, "tun") {
		return 0, ""
	}
	if in.SandboxMode && d.findLeaksFn == nil {
		return 0, ""
	}
	if now.Sub(d.lastLeakCheck) < leakCheckThrottle && !d.lastLeakCheck.IsZero() {
		return d.cachedLeakCount, d.cachedLeakProc
	}
	fn := d.findLeaksFn
	if fn == nil {
		fn = core.FindStrictIDELeakedSockets
	}
	leaks := fn(in.HTTPPort, in.SOCKSPort)
	d.lastLeakCheck = now
	d.cachedLeakCount = 0
	d.cachedLeakProc = ""
	for _, l := range leaks {
		p := strings.TrimSpace(l.Process)
		if !isDedicatedAIIDEProcess(p) {
			continue
		}
		d.cachedLeakCount++
		if d.cachedLeakProc == "" {
			d.cachedLeakProc = p
		}
	}
	return d.cachedLeakCount, d.cachedLeakProc
}

// Evaluate inspects runtime telemetry in strict priority order and returns at most one non-dismissed incident.
func (d *IncidentDetector) Evaluate(in IncidentInput) *IncidentDTO {
	if d == nil {
		return nil
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	now := d.now()

	// 1. FailClosedRegion unavailable (highest priority — fires when connected OR connecting)
	if (in.Connected || in.Connecting) && in.FailClosedRegion && strings.TrimSpace(in.LastRegionError) != "" {
		id := "fail_closed_region:" + strings.ToUpper(strings.TrimSpace(in.ActiveRegionCode))
		if !d.isDismissedLocked(id, now) {
			return &IncidentDTO{
				ID:          id,
				Kind:        "fail_closed_region",
				Severity:    "critical",
				Title:       "Строгий регион недоступен",
				ActionLabel: "Автовыбор",
				ActionID:    "relax_fail_closed",
			}
		}
	}

	// 2. IDE opened before tunnel (leaked direct sockets) — advise manual restart only, never kill IDE.
	if leakCnt, leakProc := d.detectIDELeakedLocked(now, in); leakCnt > 0 {
		procLbl := strings.TrimSpace(leakProc)
		if procLbl == "" {
			procLbl = "IDE"
		}
		id := "ide_leaked:" + strings.ToLower(procLbl)
		if !d.isDismissedLocked(id, now) {
			actionLabel := "Диагностика"
			actionID := "open_diag"
			if strings.Contains(strings.ToLower(procLbl), "codex") {
				actionLabel = "Рестарт Codex"
				actionID = "restart_codex"
			}
			return &IncidentDTO{
				ID:          id,
				Kind:        "ide_leaked",
				Severity:    "warn",
				Title:       fmt.Sprintf("%s запущен в обход прокси (%d)", procLbl, leakCnt),
				ActionLabel: actionLabel,
				ActionID:    actionID,
			}
		}
	}

	// 3. Active exit region rejected AI API with 403/fail
	actCode := strings.ToUpper(strings.TrimSpace(in.ActiveRegionCode))
	altCode := strings.ToUpper(strings.TrimSpace(in.AltRegionCode))
	if in.Connected && actCode != "" && actCode != "AUTO" && in.ActiveRegionHealth == "fail" && altCode != "" && altCode != actCode {
		id := "ai_403:" + actCode
		if !d.isDismissedLocked(id, now) {
			return &IncidentDTO{
				ID:          id,
				Kind:        "ai_403",
				Severity:    "warn",
				Title:       fmt.Sprintf("AI-сервисы отклоняют %s (403)", actCode),
				ActionLabel: "На " + altCode,
				ActionID:    "switch_region:" + altCode,
				Target:      altCode,
			}
		}
	}

	// 4. RouteRadar repeated suspected blocks collapsed via publicsuffix eTLD+1 (>=2 hits anti-noise)
	if in.Connected && len(in.RadarEntries) > 0 {
		counts := make(map[string]int)
		domainEligible := make(map[string]bool)
		bestDomain := ""
		bestCount := 0
		for _, e := range in.RadarEntries {
			if !e.SuspectedBlocked && strings.TrimSpace(e.Error) == "" {
				continue
			}
			host := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(e.Domain), "."))
			if host == "" || net.ParseIP(host) != nil {
				continue
			}
			if isLocalOrRuSuffix(host) {
				continue
			}
			etld1, err := publicsuffix.EffectiveTLDPlusOne(host)
			if err != nil || etld1 == "" {
				continue
			}
			eligible, seen := domainEligible[etld1]
			if !seen {
				id := "radar_blocked:" + etld1
				eligible = !d.isDismissedLocked(id, now) &&
					pac.MatchHostRoute(etld1, in.CustomDomains, in.BypassHosts) != "PROXY"
				domainEligible[etld1] = eligible
			}
			if !eligible {
				continue
			}
			counts[etld1]++
			if counts[etld1] > bestCount {
				bestCount = counts[etld1]
				bestDomain = etld1
			}
		}
		if bestCount >= 2 && bestDomain != "" {
			return &IncidentDTO{
				ID:          "radar_blocked:" + bestDomain,
				Kind:        "radar_blocked",
				Severity:    "warn",
				Title:       fmt.Sprintf("Заблокирован сайт %s", bestDomain),
				ActionLabel: "+ В обход",
				ActionID:    "add_domain:" + bestDomain,
				Target:      bestDomain,
			}
		}
	}

	// 5. TUN + External Desync Tool conflict
	if strings.EqualFold(in.Mode, "tun") && strings.TrimSpace(in.ExternalDesyncTool) != "" {
		id := "tun_conflict:" + strings.ToLower(strings.TrimSpace(in.ExternalDesyncTool))
		if !d.isDismissedLocked(id, now) {
			return &IncidentDTO{
				ID:          id,
				Kind:        "tun_conflict",
				Severity:    "warn",
				Title:       fmt.Sprintf("Конфликт TUN и %s", strings.TrimSpace(in.ExternalDesyncTool)),
				ActionLabel: "Включить PAC",
				ActionID:    "mode_pac",
			}
		}
	}

	return nil
}

func isLocalOrRuSuffix(host string) bool {
	for _, sfx := range []string{".ru", ".su", ".by", ".xn--p1ai", ".local", ".internal", ".lan"} {
		if strings.HasSuffix(host, sfx) {
			return true
		}
	}
	return host == "localhost"
}
