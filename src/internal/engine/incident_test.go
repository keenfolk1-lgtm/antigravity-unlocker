package engine

import (
	"testing"
	"time"

	"pixeltunnel-v4/internal/core"
)

func TestIncidentDetectorPriorityAndCollapse(t *testing.T) {
	now := time.Now()
	det := NewIncidentDetector()
	det.nowFn = func() time.Time { return now }
	det.findLeaksFn = func(_, _ int) []core.SocketProcessInfo {
		return []core.SocketProcessInfo{{Process: "Antigravity.exe"}}
	}

	base := IncidentInput{
		Connected:          true,
		Mode:               "pac",
		ExternalDesyncTool: "zapret",
		FailClosedRegion:   true,
		LastRegionError:    "region SE unavailable",
		ActiveRegionCode:   "SE",
		ActiveRegionHealth: "fail",
		AltRegionCode:      "AT",
		RadarEntries: []core.RouteRadarEntry{
			{Domain: "cdn1.blockedsite.io", SuspectedBlocked: true},
			{Domain: "api.blockedsite.io", SuspectedBlocked: true},
			{Domain: "single.noise.org", SuspectedBlocked: true},
		},
	}

	// 1. FailClosedRegion takes precedence over everything.
	inc := det.Evaluate(base)
	if inc == nil || inc.Kind != "fail_closed_region" || inc.ActionID != "relax_fail_closed" {
		t.Fatalf("expected fail_closed_region first, got %+v", inc)
	}
	det.Dismiss(inc.ID)

	// 2. IDE leaked comes next after dismissing #1 (in PAC mode).
	inc = det.Evaluate(base)
	if inc == nil || inc.Kind != "ide_leaked" || inc.ActionID != "open_diag" {
		t.Fatalf("expected ide_leaked second, got %+v", inc)
	}
	det.Dismiss(inc.ID)

	// 3. AI 403 comes third.
	inc = det.Evaluate(base)
	if inc == nil || inc.Kind != "ai_403" || inc.ActionID != "switch_region:AT" {
		t.Fatalf("expected ai_403 third, got %+v", inc)
	}
	det.Dismiss(inc.ID)

	// 4. Radar blocked collapses sub1/api -> blockedsite.io (>=2 hits), ignoring single.noise.org.
	inc = det.Evaluate(base)
	if inc == nil || inc.Kind != "radar_blocked" || inc.Target != "blockedsite.io" || inc.ActionID != "add_domain:blockedsite.io" {
		t.Fatalf("expected radar_blocked blockedsite.io fourth, got %+v", inc)
	}
	det.Dismiss(inc.ID)

	// 5. TUN conflict comes fifth when Mode is "tun"; noise single.noise.org (<2 hits) is NOT surfaced.
	tunBase := base
	tunBase.Mode = "tun"
	inc = det.Evaluate(tunBase)
	if inc == nil || inc.Kind != "tun_conflict" || inc.ActionID != "mode_pac" {
		t.Fatalf("expected tun_conflict fifth, got %+v", inc)
	}
	det.Dismiss(inc.ID)

	if inc = det.Evaluate(tunBase); inc != nil {
		t.Fatalf("expected nil once all incidents dismissed and single hit ignored, got %+v", inc)
	}

	// Dismiss cooldown expires after 15m.
	now = now.Add(16 * time.Minute)
	if inc = det.Evaluate(base); inc == nil || inc.Kind != "fail_closed_region" {
		t.Fatalf("expected fail_closed_region to resurface after 15m dismiss cooldown, got %+v", inc)
	}
}

func TestIncidentDetectorIgnoresTUNAndGenericNodeCode(t *testing.T) {
	now := time.Now()
	det := NewIncidentDetector()
	det.nowFn = func() time.Time { return now }
	findCalls := 0
	det.findLeaksFn = func(_, _ int) []core.SocketProcessInfo {
		findCalls++
		return []core.SocketProcessInfo{
			{Process: "node.exe"},
			{Process: "Code.exe"},
			{Process: "antigravity.exe"},
		}
	}

	// TUN mode must immediately return no IDE leak without even scanning sockets.
	inc := det.Evaluate(IncidentInput{
		Connected: true,
		Mode:      "tun",
	})
	if inc != nil || findCalls != 0 {
		t.Fatalf("expected nil incident and 0 socket scans in TUN mode, got inc=%+v calls=%d", inc, findCalls)
	}

	// PAC mode with only generic node/code processes must ignore them cleanly.
	det2 := NewIncidentDetector()
	det2.nowFn = func() time.Time { return now }
	det2.findLeaksFn = func(_, _ int) []core.SocketProcessInfo {
		return []core.SocketProcessInfo{
			{Process: "node.exe"},
			{Process: "node"},
			{Process: "Code.exe"},
			{Process: "code"},
		}
	}
	if inc2 := det2.Evaluate(IncidentInput{Connected: true, Mode: "pac"}); inc2 != nil {
		t.Fatalf("expected generic node/code to be ignored, got %+v", inc2)
	}

	// Mixed list: node.exe + Code.exe + Cursor.exe must surface Cursor.exe with count=1 (not 3).
	det3 := NewIncidentDetector()
	det3.nowFn = func() time.Time { return now }
	det3.findLeaksFn = func(_, _ int) []core.SocketProcessInfo {
		return []core.SocketProcessInfo{
			{Process: "node.exe"},
			{Process: "Code.exe"},
			{Process: "Cursor.exe"},
		}
	}
	inc3 := det3.Evaluate(IncidentInput{Connected: true, Mode: "pac"})
	if inc3 == nil || inc3.Kind != "ide_leaked" || inc3.ID != "ide_leaked:cursor.exe" || inc3.Title != "Cursor.exe запущен в обход прокси (1)" {
		t.Fatalf("expected filtered Cursor.exe (1) incident, got %+v", inc3)
	}

	// Codex.exe leak in PAC mode offers direct 1-click restart_codex Ghost-Bar action.
	det4 := NewIncidentDetector()
	det4.nowFn = func() time.Time { return now }
	det4.findLeaksFn = func(_, _ int) []core.SocketProcessInfo {
		return []core.SocketProcessInfo{{Process: "Codex.exe"}}
	}
	inc4 := det4.Evaluate(IncidentInput{Connected: true, Mode: "pac"})
	if inc4 == nil || inc4.Kind != "ide_leaked" || inc4.ActionID != "restart_codex" || inc4.ActionLabel != "Рестарт Codex" {
		t.Fatalf("expected direct restart_codex incident for Codex.exe, got %+v", inc4)
	}
}

func TestIncidentDetectorSkipsAlreadyProxiedAndRuDomains(t *testing.T) {
	det := NewIncidentDetector()
	det.findLeaksFn = func(_, _ int) []core.SocketProcessInfo { return nil }
	inc := det.Evaluate(IncidentInput{
		Connected: true,
		Mode:      "pac",
		RadarEntries: []core.RouteRadarEntry{
			{Domain: "a.vk.ru", SuspectedBlocked: true},
			{Domain: "b.vk.ru", SuspectedBlocked: true},
			{Domain: "api.openai.com", SuspectedBlocked: true},
			{Domain: "chat.openai.com", SuspectedBlocked: true},
			{Domain: "1.1.1.1", SuspectedBlocked: true},
			{Domain: "1.1.1.1", SuspectedBlocked: true},
		},
	})
	if inc != nil {
		t.Fatalf("expected nil for .ru, builtin PROXY (openai.com), and raw IP, got %+v", inc)
	}
}
