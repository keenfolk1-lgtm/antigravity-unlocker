package diag

import (
	"context"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestEvaluateCausalityDisconnectedNotTSPU16KB(t *testing.T) {
	rep := EvaluateCausality(SignalSnapshot{
		InternetReachable: true,
		EngineState:       "disconnected",
		TSPU16KBSuspected: true,
		Clamped16KB:       true,
	})
	if rep.RootCauseID != "CAUSE_IDLE" {
		t.Fatalf("expected CAUSE_IDLE when disconnected even if TSPU16KBSuspected, got %q", rep.RootCauseID)
	}
	for _, rc := range rep.RootCauses {
		if rc.ID == "CAUSE_TSPU_16KB" {
			t.Fatalf("did not expect CAUSE_TSPU_16KB while engine is disconnected")
		}
	}
}

func TestClassifyServiceStatus403IsGeoBlock(t *testing.T) {
	ok, geo, detail := classifyServiceStatus(403, nil)
	if ok || !geo {
		t.Fatalf("expected HTTP 403 -> ok=false geo=true, got ok=%v geo=%v (%s)", ok, geo, detail)
	}
	ok451, geo451, _ := classifyServiceStatus(451, nil)
	if ok451 || !geo451 {
		t.Fatalf("expected HTTP 451 -> ok=false geo=true")
	}
	for _, code := range []int{200, 204, 301, 302, 401, 404, 405} {
		okCode, g, d := classifyServiceStatus(code, nil)
		if !okCode || g {
			t.Fatalf("expected HTTP %d -> ok=true geo=false, got ok=%v geo=%v (%s)", code, okCode, g, d)
		}
		if strings.Contains(d, "HTTP 404") {
			t.Fatalf("healthy OK service detail must not expose scary HTTP 404 text: got %q", d)
		}
	}
}

func TestEvaluateCausalityIgnoresBenignNonCoreProcLeakWhenAIOK(t *testing.T) {
	rep := EvaluateCausality(SignalSnapshot{
		InternetReachable: true,
		PACReachable:      true,
		EngineState:       "connected",
		AIReachable:       true,
		IDELeakedCount:    2,
		IDELeakedProc:     "Gemini.exe",
		Services: []ServiceCheck{
			{Name: "Antigravity", Host: "cloudcode-pa.googleapis.com", OK: true, Status: 404, Detail: "Доступен (API ответил)"},
		},
	})
	if rep.RootCauseID == "CAUSE_IDE_LAUNCHED_BEFORE_TUNNEL" {
		t.Fatalf("did not expect false-positive CAUSE_IDE_LAUNCHED_BEFORE_TUNNEL when AI is OK and proc is %q", "Gemini.exe")
	}
}

func TestEvaluateCausalityMultiRootAndClockSkew(t *testing.T) {
	rep := EvaluateCausality(SignalSnapshot{
		InternetReachable: true,
		PACReachable:      true,
		EngineState:       "connected",
		ActiveRegion:      "NL",
		AvailableRegions:  []string{"NL", "AT"},
		ClockSkewWarning:  true,
		ClockOffsetSec:    145,
		AIGeoBlocked:      true,
		IneligibleTiers:   2,
	})
	if rep.RootCauseID != "CAUSE_CLOCK_SKEW" {
		t.Fatalf("expected primary CAUSE_CLOCK_SKEW, got %q", rep.RootCauseID)
	}
	seen := map[string]bool{}
	for _, rc := range rep.RootCauses {
		seen[rc.ID] = true
	}
	for _, want := range []string{"CAUSE_CLOCK_SKEW", "CAUSE_AI_GEOBLOCK_403", "CAUSE_INELIGIBLE_TIERS"} {
		if !seen[want] {
			t.Fatalf("missing root cause %q in RootCauses: %+v", want, rep.RootCauses)
		}
	}
	if len(rep.Actions) < 2 {
		t.Fatalf("expected actionable AdviceCards, got %d", len(rep.Actions))
	}
}

type fakeAutoFixOps struct {
	mode         string
	profile      string
	stickyRegion string
	applySys     bool
	running      bool
	httpPort     int
	availRegions []string
	extDesync    string

	committedProfile string
	committedRegion  string
	switchProfCalls  int
	switchRegCalls   int
	fixOnReapply     bool
	fixOnProfile     string
	fixOnRegion      string
	requireBothProf  string
	requireBothReg   string
	curSymptom403    bool
	hit403OnProfile  string
	advisoryOnlyWarn bool
	diagMatrixClass  string
	fixOnReconnect   bool
	reconnected      bool
	triedProfiles    []string
	negCacheCleared  int
}

func (f *fakeAutoFixOps) SnapshotState() (string, string, string, bool, bool, int, []string, string) {
	return f.mode, f.profile, f.stickyRegion, f.applySys, f.running, f.httpPort, f.availRegions, f.extDesync
}
func (f *fakeAutoFixOps) SwitchToPACAndSave() error                { f.mode = "pac"; return nil }
func (f *fakeAutoFixOps) EnableApplySystemProxy() error            { f.applySys = true; return nil }
func (f *fakeAutoFixOps) ForceReapplySystemProxy() error           { return nil }
func (f *fakeAutoFixOps) StartEngine(context.Context) error        { f.running = true; return nil }
func (f *fakeAutoFixOps) ReclaimPrimaryPortIfFree(context.Context) error {
	return nil
}
func (f *fakeAutoFixOps) ClearNegativeCaches() { f.negCacheCleared++ }
func (f *fakeAutoFixOps) ReconnectSession(context.Context) error {
	f.reconnected = true
	return nil
}
func (f *fakeAutoFixOps) TrySwitchProfile(_ context.Context, profile string, commit bool) error {
	f.switchProfCalls++
	f.triedProfiles = append(f.triedProfiles, profile)
	f.profile = profile
	if commit {
		f.committedProfile = profile
	}
	return nil
}
func (f *fakeAutoFixOps) TrySwitchRegion(_ context.Context, region string, _ bool, commit bool) error {
	f.switchRegCalls++
	f.stickyRegion = region
	if commit {
		f.committedRegion = region
	}
	return nil
}
func (f *fakeAutoFixOps) CommitProfileAndRegion(profile, stickyRegion string) {
	f.committedProfile = profile
	f.committedRegion = stickyRegion
}
func (f *fakeAutoFixOps) RunCheck(_ context.Context, symptom string) CausalReport {
	if f.advisoryOnlyWarn {
		return CausalReport{
			RootCauseID: "CAUSE_INELIGIBLE_TIERS",
			Severity:    "warn",
			Symptom:     symptom,
			RootCauses:  []RootCause{{ID: "CAUSE_INELIGIBLE_TIERS", Severity: "warn"}},
			Services: []ServiceCheck{
				{Name: "Antigravity", Host: "cloudcode-pa.googleapis.com", OK: true, Status: 200},
				{Name: "Gemini", Host: "generativelanguage.googleapis.com", OK: true, Status: 200},
			},
		}
	}
	if f.requireBothProf != "" && f.requireBothReg != "" {
		if f.profile == f.requireBothProf && strings.EqualFold(f.stickyRegion, f.requireBothReg) {
			return CausalReport{RootCauseID: "OK_HEALTHY", Severity: "ok", Symptom: symptom}
		}
		if f.profile == f.requireBothProf && !strings.EqualFold(f.stickyRegion, f.requireBothReg) {
			return CausalReport{
				RootCauseID: "CAUSE_AI_GEOBLOCK_403",
				Severity:    "critical",
				Symptom:     symptom,
				RootCauses:  []RootCause{{ID: "CAUSE_AI_GEOBLOCK_403", Severity: "critical"}},
			}
		}
		return CausalReport{RootCauseID: "CAUSE_ANTIGRAVITY_BLOCKED", Severity: "critical", Symptom: symptom}
	}
	if f.fixOnReapply && f.applySys && f.running {
		return CausalReport{RootCauseID: "OK_HEALTHY", Severity: "ok", Symptom: symptom, DiagMatrixClass: f.diagMatrixClass}
	}
	if f.fixOnProfile != "" && f.profile == f.fixOnProfile {
		return CausalReport{RootCauseID: "OK_HEALTHY", Severity: "ok", Symptom: symptom, DiagMatrixClass: f.diagMatrixClass}
	}
	if f.fixOnReconnect && f.reconnected {
		return CausalReport{RootCauseID: "OK_HEALTHY", Severity: "ok", Symptom: symptom, DiagMatrixClass: f.diagMatrixClass}
	}
	if f.fixOnRegion != "" && strings.EqualFold(f.stickyRegion, f.fixOnRegion) {
		return CausalReport{RootCauseID: "OK_HEALTHY", Severity: "ok", Symptom: symptom, DiagMatrixClass: f.diagMatrixClass}
	}
	if f.curSymptom403 || (f.hit403OnProfile != "" && f.profile == f.hit403OnProfile) {
		return CausalReport{
			RootCauseID:     "CAUSE_AI_GEOBLOCK_403",
			Severity:        "critical",
			Symptom:         symptom,
			DiagMatrixClass: f.diagMatrixClass,
			RootCauses:      []RootCause{{ID: "CAUSE_AI_GEOBLOCK_403", Severity: "critical"}},
		}
	}
	return CausalReport{RootCauseID: "CAUSE_ANTIGRAVITY_BLOCKED", Severity: "critical", Symptom: symptom, DiagMatrixClass: f.diagMatrixClass}
}

func TestAutoFixPlaybookOutcomes(t *testing.T) {
	ctx := context.Background()

	// 1. Early exit on hygiene fix.
	ops1 := &fakeAutoFixOps{mode: "pac", profile: "auto", stickyRegion: "auto", running: true, httpPort: 17890, fixOnReapply: true}
	out1 := RunAutoFixPlaybook(ctx, "antigravity", ops1, nil)
	if !out1.Fixed || out1.RolledBack || len(out1.Steps) != 1 {
		t.Fatalf("expected early exit after 1 hygiene step, got fixed=%v rollback=%v steps=%d", out1.Fixed, out1.RolledBack, len(out1.Steps))
	}

	// 2. Profile escalation (stealth commits).
	ops2 := &fakeAutoFixOps{mode: "pac", profile: "auto", stickyRegion: "NL", applySys: true, running: true, httpPort: 17890, fixOnProfile: "stealth"}
	out2 := RunAutoFixPlaybook(ctx, "ai", ops2, nil)
	if !out2.Fixed || out2.RolledBack || ops2.committedProfile != "stealth" {
		t.Fatalf("expected committed stealth profile, got fixed=%v rb=%v committed=%q", out2.Fixed, out2.RolledBack, ops2.committedProfile)
	}

	// 3. 403 geo-block switches directly to working region (AT) without waiting for transport fallback.
	ops3 := &fakeAutoFixOps{
		mode: "pac", profile: "auto", stickyRegion: "NL", applySys: true, running: true,
		httpPort: 17890, availRegions: []string{"NL", "AT"}, curSymptom403: true, fixOnRegion: "AT",
	}
	out3 := RunAutoFixPlaybook(ctx, "ai", ops3, nil)
	if !out3.Fixed || out3.RolledBack || ops3.committedRegion != "AT" {
		t.Fatalf("expected region escalation to AT, got fixed=%v rb=%v region=%q", out3.Fixed, out3.RolledBack, ops3.committedRegion)
	}

	// 4. Exhausted failure safely rolls back original profile and sticky region.
	ops4 := &fakeAutoFixOps{
		mode: "pac", profile: "auto", stickyRegion: "NL", applySys: true, running: true,
		httpPort: 17890, availRegions: []string{"NL", "AT"},
	}
	out4 := RunAutoFixPlaybook(ctx, "ai", ops4, nil)
	if out4.Fixed || !out4.RolledBack || ops4.profile != "auto" || ops4.stickyRegion != "NL" {
		t.Fatalf("expected safe rollback to auto/NL, got fixed=%v rb=%v profile=%q region=%q", out4.Fixed, out4.RolledBack, ops4.profile, ops4.stickyRegion)
	}

	// 5. Step 3 switches to stealth -> hits 403 -> Step 4 succeeds on AT -> live profile MUST be restored to origProfile ("auto") before commit!
	ops5 := &fakeAutoFixOps{
		mode: "pac", profile: "auto", stickyRegion: "NL", applySys: true, running: true,
		httpPort: 17890, availRegions: []string{"NL", "AT"}, hit403OnProfile: "stealth", fixOnRegion: "AT",
	}
	out5 := RunAutoFixPlaybook(ctx, "ai", ops5, nil)
	if !out5.Fixed || out5.RolledBack || ops5.profile != "auto" || ops5.committedProfile != "auto" || ops5.committedRegion != "AT" {
		t.Fatalf("expected live profile restored to auto and committed (auto, AT), got fixed=%v rb=%v liveProf=%q committed=(%q,%q)",
			out5.Fixed, out5.RolledBack, ops5.profile, ops5.committedProfile, ops5.committedRegion)
	}

	// 6. When no ephemeral trials ran (e.g. profile already ip-bypass/stealth or only hygiene ran), Step 5 rollback MUST NOT run.
	ops6 := &fakeAutoFixOps{
		mode: "pac", profile: "auto", stickyRegion: "NL", applySys: true, running: true,
		httpPort: 17890, advisoryOnlyWarn: true,
	}
	out6 := RunAutoFixPlaybook(ctx, "full", ops6, nil)
	if !out6.Fixed || out6.RolledBack || ops6.switchProfCalls != 0 || ops6.switchRegCalls != 0 {
		t.Fatalf("expected advisory-only warning on healthy full check to exit fixed=true with zero profile/region churn, got fixed=%v rb=%v profCalls=%d regCalls=%d",
			out6.Fixed, out6.RolledBack, ops6.switchProfCalls, ops6.switchRegCalls)
	}

	// 7. Step 4 succeeds under trial profile "stealth" on "AT", restoring "auto" fails re-verify -> falls back to "stealth" and commits ("stealth", "AT").
	ops7 := &fakeAutoFixOps{
		mode: "pac", profile: "auto", stickyRegion: "NL", applySys: true, running: true,
		httpPort: 17890, availRegions: []string{"NL", "AT"},
		requireBothProf: "stealth", requireBothReg: "AT",
	}
	out7 := RunAutoFixPlaybook(ctx, "ai", ops7, nil)
	if !out7.Fixed || out7.RolledBack || ops7.profile != "stealth" || ops7.committedProfile != "stealth" || ops7.committedRegion != "AT" {
		t.Fatalf("expected fallback to verified (stealth, AT), got fixed=%v rb=%v liveProf=%q committed=(%q,%q)",
			out7.Fixed, out7.RolledBack, ops7.profile, ops7.committedProfile, ops7.committedRegion)
	}

	// 8. When stuck in "stealth" (Hydra-16) and "auto" (Phantom-TLS) is healthy, AutoFix escapes stealth back to "auto" and commits it.
	ops8 := &fakeAutoFixOps{
		mode: "pac", profile: "stealth", stickyRegion: "auto", applySys: true, running: true,
		httpPort: 17890, fixOnProfile: "auto",
	}
	out8 := RunAutoFixPlaybook(ctx, "full", ops8, nil)
	if !out8.Fixed || out8.RolledBack || ops8.committedProfile != "auto" {
		t.Fatalf("expected AutoFix to escape stuck stealth profile back to auto, got fixed=%v rb=%v committed=%q",
			out8.Fixed, out8.RolledBack, ops8.committedProfile)
	}

	// 9. Stuck "ip-bypass" user MUST test "auto" BEFORE Step 2 ReconnectSession can exit early on ip-bypass.
	ops9 := &fakeAutoFixOps{
		mode: "pac", profile: "ip-bypass", stickyRegion: "auto", applySys: true, running: true,
		httpPort: 17890, diagMatrixClass: "CF_ONLY_16KB", fixOnReconnect: true, fixOnProfile: "auto",
	}
	out9 := RunAutoFixPlaybook(ctx, "full", ops9, nil)
	if !out9.Fixed || out9.RolledBack || ops9.committedProfile != "auto" {
		t.Fatalf("expected AutoFix to upgrade stuck ip-bypass to auto before reconnect exit, got fixed=%v rb=%v committed=%q",
			out9.Fixed, out9.RolledBack, ops9.committedProfile)
	}
	if ops9.reconnected {
		t.Fatalf("expected AutoFix to test auto first without running Step 2 reconnect on broken ip-bypass")
	}
	if ops9.negCacheCleared == 0 {
		t.Fatalf("expected AutoFix to clear negative caches before trying auto")
	}

	// 10. Under FOREIGN_ASN_16KB while on "ip-bypass", AutoFix MUST NOT force "auto" first; Step 2 reconnect recovers ip-bypass.
	ops10 := &fakeAutoFixOps{
		mode: "pac", profile: "ip-bypass", stickyRegion: "auto", applySys: true, running: true,
		httpPort: 17890, diagMatrixClass: "FOREIGN_ASN_16KB", fixOnReconnect: true, fixOnProfile: "auto",
	}
	out10 := RunAutoFixPlaybook(ctx, "full", ops10, nil)
	if !out10.Fixed || out10.RolledBack || !ops10.reconnected || len(ops10.triedProfiles) != 0 {
		t.Fatalf("expected FOREIGN_ASN_16KB to recover via Step 2 reconnect without trying auto, got fixed=%v rb=%v reconnected=%v tried=%v",
			out10.Fixed, out10.RolledBack, ops10.reconnected, ops10.triedProfiles)
	}

	// 11. Step 3 escalation from "auto" under CF_ONLY_16KB MUST skip "ip-bypass" (Cloudflare is the clamped path).
	ops11 := &fakeAutoFixOps{
		mode: "pac", profile: "auto", stickyRegion: "NL", applySys: true, running: true,
		httpPort: 17890, diagMatrixClass: "CF_ONLY_16KB",
	}
	out11 := RunAutoFixPlaybook(ctx, "full", ops11, nil)
	if out11.Fixed || !out11.RolledBack {
		t.Fatalf("expected exhausted escalation on CF_ONLY_16KB to roll back, got fixed=%v rb=%v", out11.Fixed, out11.RolledBack)
	}
	for _, tried := range ops11.triedProfiles {
		if tried == "ip-bypass" {
			t.Fatalf("Step 3 MUST skip ip-bypass when DiagMatrixClass==CF_ONLY_16KB, tried=%v", ops11.triedProfiles)
		}
	}

	// 12. Stale pinned StickyRegion ("AT") absent from availRegions (["auto", "NL"]) MUST be reset to "auto"
	// before Step 2/3 transport probes so FOREIGN_ASN_16KB escalation to "ip-bypass" can succeed.
	ops12 := &fakeAutoFixOps{
		mode: "pac", profile: "auto", stickyRegion: "AT", applySys: true, running: true,
		httpPort: 17890, availRegions: []string{"auto", "NL"}, diagMatrixClass: "FOREIGN_ASN_16KB",
		requireBothProf: "ip-bypass", requireBothReg: "auto",
	}
	out12 := RunAutoFixPlaybook(ctx, "full", ops12, nil)
	if !out12.Fixed || out12.RolledBack || ops12.stickyRegion != "auto" || ops12.committedRegion != "auto" || ops12.committedProfile != "ip-bypass" {
		t.Fatalf("expected stale AT region to reset to auto and commit (ip-bypass, auto), got fixed=%v rb=%v liveReg=%q committed=(%q,%q)",
			out12.Fixed, out12.RolledBack, ops12.stickyRegion, ops12.committedProfile, ops12.committedRegion)
	}
}

func TestReportHealthyForSymptomAdvisoryWarnings(t *testing.T) {
	advisories := []string{
		"CAUSE_INELIGIBLE_TIERS",
		"CAUSE_AV_SSL_MITM",
		"CAUSE_HOSTS_OVERRIDE",
	}
	for _, adv := range advisories {
		for _, sym := range []string{"full", "tun", "site", "ai", "antigravity", "telegram"} {
			rep := CausalReport{
				RootCauseID: adv,
				Severity:    "warn",
				Symptom:     sym,
				RootCauses:  []RootCause{{ID: adv, Severity: "warn"}},
				Services: []ServiceCheck{
					{Name: "Antigravity", Host: "cloudcode-pa.googleapis.com", OK: true, Status: 200},
					{Name: "Gemini", Host: "generativelanguage.googleapis.com", OK: true, Status: 200},
				},
			}
			if !reportHealthyForSymptom(rep, sym) {
				t.Fatalf("expected advisory %s with all services OK to be healthy for symptom %s", adv, sym)
			}
		}
	}

	// CAUSE_IDE_LAUNCHED_BEFORE_TUNNEL must NOT report healthy for "antigravity", "full", or ""
	// because leaked IDE sockets still require clicking "Рестарт IDE".
	for _, sym := range []string{"antigravity", "full", ""} {
		rep := CausalReport{
			RootCauseID: "CAUSE_IDE_LAUNCHED_BEFORE_TUNNEL",
			Severity:    "warn",
			Symptom:     sym,
			RootCauses:  []RootCause{{ID: "CAUSE_IDE_LAUNCHED_BEFORE_TUNNEL", Severity: "warn"}},
			Services: []ServiceCheck{
				{Name: "Antigravity", Host: "cloudcode-pa.googleapis.com", OK: true, Status: 200},
				{Name: "Gemini", Host: "generativelanguage.googleapis.com", OK: true, Status: 200},
			},
		}
		if reportHealthyForSymptom(rep, sym) {
			t.Fatalf("expected CAUSE_IDE_LAUNCHED_BEFORE_TUNNEL to be unhealthy for symptom %q", sym)
		}
	}
	for _, sym := range []string{"tun", "site", "ai", "telegram"} {
		rep := CausalReport{
			RootCauseID: "CAUSE_IDE_LAUNCHED_BEFORE_TUNNEL",
			Severity:    "warn",
			Symptom:     sym,
			RootCauses:  []RootCause{{ID: "CAUSE_IDE_LAUNCHED_BEFORE_TUNNEL", Severity: "warn"}},
			Services: []ServiceCheck{
				{Name: "Antigravity", Host: "cloudcode-pa.googleapis.com", OK: true, Status: 200},
				{Name: "Gemini", Host: "generativelanguage.googleapis.com", OK: true, Status: 200},
			},
		}
		if !reportHealthyForSymptom(rep, sym) {
			t.Fatalf("expected CAUSE_IDE_LAUNCHED_BEFORE_TUNNEL to stay advisory for non-IDE symptom %q", sym)
		}
	}

	// A failed service or auto-fixable TSPU warning or critical cause must still return false.
	failSvc := CausalReport{
		RootCauseID: "CAUSE_INELIGIBLE_TIERS",
		Severity:    "warn",
		RootCauses:  []RootCause{{ID: "CAUSE_INELIGIBLE_TIERS", Severity: "warn"}},
		Services:    []ServiceCheck{{Name: "Site", Host: "cursor.com", OK: false, Detail: "timeout"}},
	}
	if reportHealthyForSymptom(failSvc, "site") {
		t.Fatalf("expected failed service to return false even when advisory warning present")
	}

	tspuWarn := CausalReport{
		RootCauseID: "CAUSE_TSPU_16KB",
		Severity:    "warn",
		RootCauses:  []RootCause{{ID: "CAUSE_TSPU_16KB", Severity: "warn"}},
	}
	if reportHealthyForSymptom(tspuWarn, "full") {
		t.Fatalf("expected auto-fixable CAUSE_TSPU_16KB to return false for full symptom")
	}

	// Non-ok report with zero probed services must NOT report healthy for ai/antigravity/telegram/full.
	emptyServicesWarn := CausalReport{
		RootCauseID: "CAUSE_INELIGIBLE_TIERS",
		Severity:    "warn",
		RootCauses:  []RootCause{{ID: "CAUSE_INELIGIBLE_TIERS", Severity: "warn"}},
	}
	for _, sym := range []string{"ai", "antigravity", "telegram", "full"} {
		if reportHealthyForSymptom(emptyServicesWarn, sym) {
			t.Fatalf("expected empty Services report to return false for symptom %s", sym)
		}
	}
}

func TestEvaluateCausalityRestartIDECardsAndAutoFixNoChurn(t *testing.T) {
	t.Run("CAUSE_IDE_LAUNCHED_BEFORE_TUNNEL emits 1-click restart_ide card", func(t *testing.T) {
		rep := EvaluateCausality(SignalSnapshot{
			Symptom:           "antigravity",
			InternetReachable: true,
			PACReachable:      true,
			PACPort:           17890,
			EngineState:       "connected",
			AIReachable:       true,
			IDELeakedCount:    3,
			IDELeakedProc:     "language_server.exe",
		})
		if rep.RootCauseID != "CAUSE_IDE_LAUNCHED_BEFORE_TUNNEL" {
			t.Fatalf("RootCauseID = %q, want CAUSE_IDE_LAUNCHED_BEFORE_TUNNEL", rep.RootCauseID)
		}
		if len(rep.Actions) == 0 || rep.Actions[0].Action != "restart_ide" || rep.Actions[0].ButtonLabel != "Рестарт IDE" || rep.Actions[0].External {
			t.Fatalf("expected actionable 1-click restart_ide card, got %+v", rep.Actions)
		}
	})

	t.Run("CAUSE_AG_ENV_MISSING and CAUSE_INELIGIBLE_TIERS emit restart_ide card", func(t *testing.T) {
		repEnv := EvaluateCausality(SignalSnapshot{
			InternetReachable: true,
			PACReachable:      true,
			PACPort:           17890,
			EngineState:       "connected",
			ApplySystemProxy:  true,
			AGEnvMissing:      true,
		})
		if len(repEnv.Actions) == 0 || repEnv.Actions[0].Action != "restart_ide" || repEnv.Actions[0].External {
			t.Fatalf("expected restart_ide card for CAUSE_AG_ENV_MISSING, got %+v", repEnv.Actions)
		}

		repTiers := EvaluateCausality(SignalSnapshot{
			InternetReachable: true,
			PACReachable:      true,
			PACPort:           17890,
			EngineState:       "connected",
			IneligibleTiers:   4,
		})
		if len(repTiers.Actions) < 2 || repTiers.Actions[0].Action != "restart_ide" || repTiers.Actions[1].Action != "open_clean_oauth" {
			t.Fatalf("expected restart_ide + open_clean_oauth cards for CAUSE_INELIGIBLE_TIERS, got %+v", repTiers.Actions)
		}
	})

	t.Run("AutoFix on leaked IDE returns Fixed=false without churning profiles or regions", func(t *testing.T) {
		ops := &ideLeakAutoFixOps{
			fakeAutoFixOps: fakeAutoFixOps{
				mode: "pac", profile: "auto", stickyRegion: "NL", applySys: true, running: true,
				httpPort: 17890, availRegions: []string{"NL", "AT"},
			},
		}
		out := RunAutoFixPlaybook(context.Background(), "antigravity", ops, nil)
		if out.Fixed || out.RolledBack || ops.switchProfCalls != 0 || ops.switchRegCalls != 0 {
			t.Fatalf("expected Fixed=false with zero churn on IDE leak, got fixed=%v rb=%v prof=%d reg=%d",
				out.Fixed, out.RolledBack, ops.switchProfCalls, ops.switchRegCalls)
		}
	})
}

type ideLeakAutoFixOps struct {
	fakeAutoFixOps
}

func (f *ideLeakAutoFixOps) RunCheck(_ context.Context, symptom string) CausalReport {
	return CausalReport{
		RootCauseID: "CAUSE_IDE_LAUNCHED_BEFORE_TUNNEL",
		Severity:    "warn",
		Symptom:     symptom,
		RootCauses:  []RootCause{{ID: "CAUSE_IDE_LAUNCHED_BEFORE_TUNNEL", Severity: "warn"}},
		Services: []ServiceCheck{
			{Name: "Antigravity", Host: "cloudcode-pa.googleapis.com", OK: true, Status: 200},
			{Name: "Gemini", Host: "generativelanguage.googleapis.com", OK: true, Status: 200},
		},
	}
}

func TestEvaluateCausalitySiteBlockedAdviceCards(t *testing.T) {
	repAdd := EvaluateCausality(SignalSnapshot{
		Symptom:           "site",
		InternetReachable: true,
		PACReachable:      true,
		PACPort:           17900,
		EngineState:       "connected",
		SiteHost:          "perplexity.ai",
		SiteInProxy:       false,
		SiteFailed:        true,
	})
	if repAdd.RootCauseID != "CAUSE_SITE_BLOCKED" || repAdd.Severity != "critical" {
		t.Fatalf("expected CAUSE_SITE_BLOCKED, got %s (%s)", repAdd.RootCauseID, repAdd.Severity)
	}
	if len(repAdd.Actions) < 2 || repAdd.Actions[0].Action != "add_domain:perplexity.ai" || repAdd.Actions[1].Action != "open_domains" {
		t.Fatalf("expected add_domain:perplexity.ai and open_domains AdviceCards, got %+v", repAdd.Actions)
	}
}

func TestBuildSupportPassportRedactsAndBounds(t *testing.T) {
	rep := CausalReport{
		RootCauseID: "CAUSE_AI_GEOBLOCK_403",
		Severity:    "critical",
		Symptom:     "ai",
		Headline:    "GEO 403",
		Explanation: "Path C:\\Users\\bob\\secret\\file.log token 0123456789abcdef0123456789abcdef",
		SystemInfo: map[string]string{
			"mode":          "pac",
			"tun_direct_ip": "95.165.42.19",
			"clamped_16kb":  "false",
		},
		PlainReport: strings.Repeat("Ж", 15000) + " 550e8400-e29b-41d4-a716-446655440000 ",
	}
	txt := BuildSupportPassport(rep, nil, PassportEnv{
		AppVersion:   "v4.2",
		RadarTotal:   42,
		RadarProxied: 12,
		RecentEngineLogs: []string{
			`opened C:\Users\alice\AppData\Local\secret key=deadbeefdeadbeefdeadbeefdeadbeef`,
			`Authorization: Bearer ya29.a0AfH6SMBxSecretToken123 user=alice.bob@example.com url=https://accounts.google.com/o/oauth2/auth?code=4/0SecretCode&state=xyz`,
			`Authorization: Basic dXNlcjpzZWNyZXRwYXNz X-Pixel-Token: tok_super_secret_88 key=PX-AbCd1234EfGh56`,
			`dial failed src=203.0.113.77 via local=127.0.0.1:17900 lan=192.168.1.10`,
			`GET http://127.0.0.1:17900/proxy.pac?token=abc123secret`,
		},
	})
	if len(txt) > maxSupportPassportBytes {
		t.Fatalf("support passport exceeded 24KB cap: %d bytes", len(txt))
	}
	if !utf8.ValidString(txt) {
		t.Fatalf("truncated support passport must remain valid UTF-8")
	}
	for _, secret := range []string{
		"bob", "alice", "95.165.42.19", "203.0.113.77",
		"0123456789abcdef0123456789abcdef",
		"deadbeefdeadbeefdeadbeefdeadbeef",
		"550e8400-e29b-41d4-a716-446655440000",
		"ya29.a0AfH6SMBxSecretToken123",
		"dXNlcjpzZWNyZXRwYXNz",
		"tok_super_secret_88",
		"PX-AbCd1234EfGh56",
		"alice.bob@example.com",
		"0SecretCode",
		"abc123secret",
	} {
		if strings.Contains(txt, secret) {
			t.Fatalf("support passport leaked sensitive string %q", secret)
		}
	}
	for _, marker := range []string{"95.165.*.*", "127.0.0.1", "192.168.1.10", "total=42", "<TOKEN-REDACTED>", "<CRED-REDACTED>", "<PX-KEY-REDACTED>", "<IP-REDACTED>", "<EMAIL-REDACTED>", "<QUERY-REDACTED>"} {
		if !strings.Contains(txt, marker) {
			t.Fatalf("expected marker %q in passport:\n%s", marker, txt)
		}
	}
}

func TestEvaluateCausalityHydra16ProfileSuggestsAuto(t *testing.T) {
	tests := []struct {
		name               string
		snap               SignalSnapshot
		wantRootCause      string
		wantSeverity       string
		wantAction         string
		forbidActions      []string
		wantMaxActionIndex int // >=0 checks action index <= wantMaxActionIndex
		wantHeadline       string
		checkExplMaxRunes  int
		forbidDetailSubstr string
	}{
		{
			name: "ip-bypass with TSPU16KBSuspected suggests auto",
			snap: SignalSnapshot{
				Symptom: "full", InternetReachable: true, PACReachable: true, PACPort: 17900,
				EngineState: "connected", Profile: "ip-bypass", TSPU16KBSuspected: true,
			},
			wantRootCause:      "CAUSE_TSPU_16KB",
			wantSeverity:       "warn",
			wantAction:         "set_auto_profile",
			forbidActions:      []string{"set_stealth"},
			wantMaxActionIndex: 0,
			wantHeadline:       "Сбой через резервный профиль Hydra-16",
			checkExplMaxRunes:  125,
		},
		{
			name: "stealth with TSPU16KBSuspected suggests auto",
			snap: SignalSnapshot{
				Symptom: "full", InternetReachable: true, PACReachable: true, PACPort: 17900,
				EngineState: "connected", Profile: "stealth", TSPU16KBSuspected: true,
			},
			wantRootCause:      "CAUSE_TSPU_16KB",
			wantSeverity:       "warn",
			wantAction:         "set_auto_profile",
			forbidActions:      []string{"set_stealth"},
			wantMaxActionIndex: 0,
			wantHeadline:       "Сбой через резервный профиль Hydra-16",
			checkExplMaxRunes:  125,
		},
		{
			name: "whitespace and uppercase ip-bypass normalization",
			snap: SignalSnapshot{
				Symptom: "full", InternetReachable: true, PACReachable: true, PACPort: 17900,
				EngineState: "connected", Profile: "  IP-BYPASS ", DiagMatrixClass: "cf_only_16kb", AIReachable: true,
			},
			wantRootCause:      "CAUSE_TSPU_16KB",
			wantSeverity:       "warn",
			wantAction:         "set_auto_profile",
			forbidActions:      []string{"set_stealth"},
			wantMaxActionIndex: 0,
			wantHeadline:       "Сбой через резервный профиль Hydra-16",
			checkExplMaxRunes:  125,
		},
		{
			name: "ip-bypass with CF_ONLY_16KB warns even when 4KB probes pass",
			snap: SignalSnapshot{
				Symptom: "full", InternetReachable: true, PACReachable: true, PACPort: 17900,
				EngineState: "connected", Profile: "ip-bypass", AIReachable: true, DiagMatrixClass: "CF_ONLY_16KB",
			},
			wantRootCause:      "CAUSE_TSPU_16KB",
			wantSeverity:       "warn",
			wantAction:         "set_auto_profile",
			wantMaxActionIndex: 0,
			wantHeadline:       "Сбой через резервный профиль Hydra-16",
			checkExplMaxRunes:  125,
		},
		{
			name: "stealth with HEALTHY matrix advises returning to auto",
			snap: SignalSnapshot{
				Symptom: "full", InternetReachable: true, PACReachable: true, PACPort: 17900,
				EngineState: "connected", Profile: "stealth", AIReachable: true, DiagMatrixClass: "HEALTHY",
			},
			wantRootCause:      "CAUSE_TSPU_16KB",
			wantSeverity:       "warn",
			wantAction:         "set_auto_profile",
			wantMaxActionIndex: 0,
			wantHeadline:       "Сбой через резервный профиль Hydra-16",
			checkExplMaxRunes:  125,
		},
		{
			name: "ip-bypass with FOREIGN_ASN_16KB must NOT advise auto",
			snap: SignalSnapshot{
				Symptom: "full", InternetReachable: true, PACReachable: true, PACPort: 17900,
				EngineState: "connected", Profile: "ip-bypass", TSPU16KBSuspected: true, DiagMatrixClass: "FOREIGN_ASN_16KB",
			},
			wantRootCause:      "CAUSE_TSPU_16KB",
			wantSeverity:       "warn",
			wantAction:         "autofix",
			forbidActions:      []string{"set_auto_profile", "set_stealth"},
			wantMaxActionIndex: 1,
			checkExplMaxRunes:  125,
		},
		{
			name: "stealth with FOREIGN_ASN_16KB must NOT advise auto or stealth",
			snap: SignalSnapshot{
				Symptom: "full", InternetReachable: true, PACReachable: true, PACPort: 17900,
				EngineState: "connected", Profile: "stealth", TSPU16KBSuspected: true, DiagMatrixClass: "FOREIGN_ASN_16KB",
			},
			wantRootCause:      "CAUSE_TSPU_16KB",
			wantSeverity:       "warn",
			wantAction:         "set_ip_bypass",
			forbidActions:      []string{"set_auto_profile", "set_stealth"},
			wantMaxActionIndex: 1,
			checkExplMaxRunes:  125,
		},
		{
			name: "auto profile with TSPU16KBSuspected suggests set_stealth with updated Settings copy",
			snap: SignalSnapshot{
				Symptom: "full", InternetReachable: true, PACReachable: true, PACPort: 17900,
				EngineState: "connected", Profile: "auto", TSPU16KBSuspected: true,
			},
			wantRootCause:      "CAUSE_TSPU_16KB",
			wantSeverity:       "warn",
			wantAction:         "set_stealth",
			forbidActions:      []string{"set_auto_profile"},
			wantMaxActionIndex: 1,
			forbidDetailSubstr: "На главном экране",
		},
		{
			name: "empty profile defaults to auto and suggests set_stealth",
			snap: SignalSnapshot{
				Symptom: "full", InternetReachable: true, PACReachable: true, PACPort: 17900,
				EngineState: "connected", Profile: "", TSPU16KBSuspected: true,
			},
			wantRootCause:      "CAUSE_TSPU_16KB",
			wantSeverity:       "warn",
			wantAction:         "set_stealth",
			forbidActions:      []string{"set_auto_profile"},
			wantMaxActionIndex: 1,
			forbidDetailSubstr: "На главном экране",
		},
		{
			name: "disconnected overrides ip-bypass CF_ONLY_16KB and emits CAUSE_IDLE",
			snap: SignalSnapshot{
				Symptom: "full", InternetReachable: true, EngineState: "disconnected",
				Profile: "ip-bypass", TSPU16KBSuspected: true, DiagMatrixClass: "CF_ONLY_16KB",
			},
			wantRootCause:      "CAUSE_IDLE",
			wantSeverity:       "ok",
			wantAction:         "connect",
			forbidActions:      []string{"set_auto_profile", "set_stealth"},
			wantMaxActionIndex: 0,
		},
		{
			name: "set_auto_profile card stays <= index 1 even with AV MITM + hosts + ForeignTUN + AntigravityFailed",
			snap: SignalSnapshot{
				Symptom: "full", InternetReachable: true, PACReachable: true, PACPort: 17900,
				EngineState: "connected", Profile: "ip-bypass", TSPU16KBSuspected: true, DiagMatrixClass: "CF_ONLY_16KB",
				ForeignTUNActive: true, ForeignTUNName: "WireGuard",
				AVMitmIssuer:      "Kaspersky",
				HostsAnomalies:    []string{"1.2.3.4 api.openai.com"},
				AntigravityFailed: true,
			},
			wantAction:         "set_auto_profile",
			wantMaxActionIndex: 1,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rep := EvaluateCausality(tt.snap)
			if tt.wantRootCause != "" && rep.RootCauseID != tt.wantRootCause {
				t.Fatalf("RootCauseID = %q, want %q (causes=%+v)", rep.RootCauseID, tt.wantRootCause, rep.RootCauses)
			}
			if tt.wantSeverity != "" && rep.Severity != tt.wantSeverity {
				t.Fatalf("Severity = %q, want %q", rep.Severity, tt.wantSeverity)
			}
			if tt.wantHeadline != "" && rep.Headline != tt.wantHeadline {
				t.Fatalf("Headline = %q, want %q", rep.Headline, tt.wantHeadline)
			}
			if tt.checkExplMaxRunes > 0 {
				if n := utf8.RuneCountInString(rep.Explanation); n > tt.checkExplMaxRunes {
					t.Fatalf("Explanation too long (%d > %d runes): %q", n, tt.checkExplMaxRunes, rep.Explanation)
				}
			}
			foundIdx := -1
			for i, act := range rep.Actions {
				if act.Action == tt.wantAction {
					foundIdx = i
				}
				for _, f := range tt.forbidActions {
					if act.Action == f {
						t.Fatalf("unexpected forbidden action %q in %+v", f, rep.Actions)
					}
				}
				if tt.forbidDetailSubstr != "" && strings.Contains(act.Detail, tt.forbidDetailSubstr) {
					t.Fatalf("stale detail substring %q found in card %+v", tt.forbidDetailSubstr, act)
				}
			}
			if tt.wantAction != "" {
				if foundIdx < 0 {
					t.Fatalf("expected action %q in %+v", tt.wantAction, rep.Actions)
				}
				if tt.wantMaxActionIndex >= 0 && foundIdx > tt.wantMaxActionIndex {
					t.Fatalf("action %q landed at index %d (want <= %d so 2-card UI cap never hides it): %+v",
						tt.wantAction, foundIdx, tt.wantMaxActionIndex, rep.Actions)
				}
			}
		})
	}
}

func TestEvaluateCausalityCLINeedsTUNAndPassportScope(t *testing.T) {
	for _, proc := range []string{"codex.exe", "claude.exe", "Gemini.exe", "Cursor.exe", "windsurf.exe"} {
		t.Run("CLI leak "+proc, func(t *testing.T) {
			rep := EvaluateCausality(SignalSnapshot{
				Symptom:           "full",
				InternetReachable: true,
				PACReachable:      true,
				PACPort:           17900,
				EngineState:       "connected",
				Mode:              "pac",
				TUNActive:         false,
				IDELeakedCount:    2,
				IDELeakedProc:     proc,
			})
			if rep.RootCauseID != "CAUSE_CLI_NEEDS_TUN" || rep.Severity != "warn" {
				t.Fatalf("got root=%q severity=%q, want CAUSE_CLI_NEEDS_TUN/warn (causes=%+v)", rep.RootCauseID, rep.Severity, rep.RootCauses)
			}
			for _, rc := range rep.RootCauses {
				if rc.ID == "CAUSE_IDE_LAUNCHED_BEFORE_TUNNEL" {
					t.Fatalf("unexpected CAUSE_IDE_LAUNCHED_BEFORE_TUNNEL for CLI process %q", proc)
				}
			}
			if len(rep.Actions) == 0 || rep.Actions[0].Action != "switch_smart_tun" || rep.Actions[0].ButtonLabel != "Точечный TUN" {
				t.Fatalf("expected switch_smart_tun AdviceCard, got %+v", rep.Actions)
			}
			isCodex := strings.Contains(strings.ToLower(proc), "codex")
			hasRestartCodex := len(rep.Actions) > 1 && rep.Actions[1].Action == "restart_codex"
			if isCodex && !hasRestartCodex {
				t.Fatalf("expected second AdviceCard restart_codex for %q, got %+v", proc, rep.Actions)
			}
			if !isCodex && hasRestartCodex {
				t.Fatalf("did not expect restart_codex AdviceCard for %q, got %+v", proc, rep.Actions)
			}
			if rep.Nodes[3].ID != "hygiene" || rep.Nodes[3].Summary != "CLI без TUN" || rep.Nodes[3].State != "warn" {
				t.Fatalf("unexpected hygiene node: %+v", rep.Nodes[3])
			}
		})
	}

	t.Run("CLI leak ignored when TUNActive is true", func(t *testing.T) {
		rep := EvaluateCausality(SignalSnapshot{
			InternetReachable: true,
			EngineState:       "connected",
			Mode:              "tun",
			TUNActive:         true,
			TUNProbeRan:       true,
			TUNAdapterUp:      true,
			AIReachable:       true,
			IDELeakedCount:    2,
			IDELeakedProc:     "codex.exe",
		})
		if rep.RootCauseID == "CAUSE_CLI_NEEDS_TUN" {
			t.Fatalf("did not expect CAUSE_CLI_NEEDS_TUN when TUNActive is true")
		}
	})

	t.Run("Antigravity and language_server still emit CAUSE_IDE_LAUNCHED_BEFORE_TUNNEL", func(t *testing.T) {
		for _, proc := range []string{"Antigravity.exe", "language_server.exe"} {
			rep := EvaluateCausality(SignalSnapshot{
				Symptom:           "antigravity",
				InternetReachable: true,
				PACReachable:      true,
				PACPort:           17900,
				EngineState:       "connected",
				Mode:              "pac",
				IDELeakedCount:    3,
				IDELeakedProc:     proc,
			})
			if rep.RootCauseID != "CAUSE_IDE_LAUNCHED_BEFORE_TUNNEL" {
				t.Fatalf("proc %q: RootCauseID = %q, want CAUSE_IDE_LAUNCHED_BEFORE_TUNNEL", proc, rep.RootCauseID)
			}
			if rep.Nodes[3].Summary != "IDE без прокси" {
				t.Fatalf("proc %q: hygiene summary = %q, want IDE без прокси", proc, rep.Nodes[3].Summary)
			}
		}
	})

	t.Run("BuildSupportPassport includes scope=smart or scope=full", func(t *testing.T) {
		rep := CausalReport{
			RootCauseID: "OK_HEALTHY",
			Severity:    "ok",
			SystemInfo: map[string]string{
				"mode":           "tun",
				"tun_active":     "true",
				"tun_adapter_up": "true",
				"tun_direct_ip":  "95.165.42.19",
			},
		}
		smartTxt := BuildSupportPassport(rep, nil, PassportEnv{Mode: "tun", FullTUN: false})
		if !strings.Contains(smartTxt, "TUN: active=true | up=true | direct_ip=95.165.*.* | last_err=none | scope=smart") {
			t.Fatalf("expected scope=smart in passport:\n%s", smartTxt)
		}
		fullTxt := BuildSupportPassport(rep, nil, PassportEnv{Mode: "tun", FullTUN: true})
		if !strings.Contains(fullTxt, "TUN: active=true | up=true | direct_ip=95.165.*.* | last_err=none | scope=full") {
			t.Fatalf("expected scope=full in passport:\n%s", fullTxt)
		}
	})
}

func TestEvaluateCausalityGoogleGeoBlocked(t *testing.T) {
	t.Run("GoogleGeoBlocked Russia surfaces CAUSE_AI_GEOBLOCK_403 and passport country", func(t *testing.T) {
		rep := EvaluateCausality(SignalSnapshot{
			Symptom:           "antigravity",
			InternetReachable: true,
			PACReachable:      true,
			PACPort:           17900,
			EngineState:       "connected",
			ActiveRegion:      "NL",
			AvailableRegions:  []string{"NL", "SE"},
			GoogleGeoBlocked:  true,
			GoogleGeoCountry:  "Russia",
		})
		if rep.RootCauseID != "CAUSE_AI_GEOBLOCK_403" || rep.Severity != "critical" {
			t.Fatalf("got %s (%s), want CAUSE_AI_GEOBLOCK_403 (critical)", rep.RootCauseID, rep.Severity)
		}
		if !strings.Contains(rep.Headline, "NL") || !strings.Contains(rep.Headline, "Russia") {
			t.Fatalf("unexpected headline %q", rep.Headline)
		}
		if !strings.Contains(rep.Explanation, "Google Terms") || !strings.Contains(rep.Explanation, "Russia") {
			t.Fatalf("unexpected explanation %q", rep.Explanation)
		}
		if len(rep.Nodes) != 5 || rep.Nodes[4].Summary != "Регион Russia" {
			t.Fatalf("unexpected ai node: %+v", rep.Nodes)
		}
		if len(rep.Actions) == 0 || rep.Actions[0].Action != "switch_region:SE" {
			t.Fatalf("expected switch_region:SE action card, got %+v", rep.Actions)
		}
		passport := BuildSupportPassport(rep, nil, PassportEnv{ActiveRegion: "NL"})
		if !strings.Contains(passport, "GoogleTermsGeo: Russia") {
			t.Fatalf("expected GoogleTermsGeo in SupportPassport:\n%s", passport)
		}
	})

	t.Run("HTTP 403 geoblock with clean GoogleGeoCountry preserves HTTP 403 headline", func(t *testing.T) {
		rep := EvaluateCausality(SignalSnapshot{
			Symptom:           "ai",
			InternetReachable: true,
			PACReachable:      true,
			PACPort:           17900,
			EngineState:       "connected",
			ActiveRegion:      "NL",
			AvailableRegions:  []string{"NL", "AT"},
			AIGeoBlocked:      true,
			GoogleGeoBlocked:  false,
			GoogleGeoCountry:  "Netherlands",
		})
		if rep.RootCauseID != "CAUSE_AI_GEOBLOCK_403" {
			t.Fatalf("got %q, want CAUSE_AI_GEOBLOCK_403", rep.RootCauseID)
		}
		if !strings.Contains(rep.Headline, "403") {
			t.Fatalf("expected HTTP 403 headline when GoogleGeoBlocked=false, got %q", rep.Headline)
		}
		if strings.Contains(rep.Headline, "Netherlands") {
			t.Fatalf("must not blame clean country Netherlands in headline: %q", rep.Headline)
		}
	})

	t.Run("AutoFix escalates directly to region switch on GoogleGeoBlocked", func(t *testing.T) {
		ops := &fakeAutoFixOps{
			mode: "pac", profile: "auto", stickyRegion: "NL", applySys: true, running: true,
			httpPort: 17890, availRegions: []string{"NL", "SE"}, curSymptom403: true, fixOnRegion: "SE",
		}
		out := RunAutoFixPlaybook(context.Background(), "antigravity", ops, nil)
		if !out.Fixed || out.RolledBack || ops.committedRegion != "SE" || ops.switchProfCalls != 0 {
			t.Fatalf("expected direct region escalation to SE without profile churn, got fixed=%v rb=%v reg=%q profCalls=%d",
				out.Fixed, out.RolledBack, ops.committedRegion, ops.switchProfCalls)
		}
	})

	t.Run("firstAlternativeRegion defaults to FI or NL without stale AT", func(t *testing.T) {
		if got := firstAlternativeRegion("", nil); got != "FI" {
			t.Fatalf("firstAlternativeRegion empty = %q, want FI", got)
		}
		if got := firstAlternativeRegion("FI", nil); got != "NL" {
			t.Fatalf("firstAlternativeRegion FI = %q, want NL", got)
		}
	})

	t.Run("TUN IPv6 leak with clean HTTP proxy geo warns about unverified TUN", func(t *testing.T) {
		rep := EvaluateCausality(SignalSnapshot{
			Symptom:                "tun",
			InternetReachable:      true,
			PACReachable:           true,
			EngineState:            "connected",
			Mode:                   "tun",
			TUNActive:              true,
			TUNProbeRan:            true,
			TUNAdapterUp:           true,
			IsElevated:             true,
			IPv6LeakDetected:       true,
			AIReachable:            true,
			GoogleGeoCountry:       "Sweden",
			GoogleGeoUnverifiedTUN: true,
		})
		if rep.RootCauseID != "CAUSE_TUN_IPV6_LEAK" || !strings.Contains(rep.Explanation, "Sweden") {
			t.Fatalf("expected CAUSE_TUN_IPV6_LEAK mentioning HTTP-proxy Sweden note, got %s: %s", rep.RootCauseID, rep.Explanation)
		}
		if len(rep.Nodes) != 5 || rep.Nodes[4].State != "warn" {
			t.Fatalf("expected warn ai node on unverified TUN, got %+v", rep.Nodes)
		}
		passport := BuildSupportPassport(rep, nil, PassportEnv{Mode: "tun"})
		if !strings.Contains(passport, "GoogleTermsTUNUnverified: true") {
			t.Fatalf("expected GoogleTermsTUNUnverified in SupportPassport:\n%s", passport)
		}
	})

	t.Run("isGoogleGeoAffectedHost covers antigravity.google and cloudaicompanion", func(t *testing.T) {
		for _, host := range []string{"antigravity.google", "cloudaicompanion.googleapis.com", "cloudcode-pa.googleapis.com", "generativelanguage.googleapis.com"} {
			if !isGoogleGeoAffectedHost(host) {
				t.Fatalf("expected %q to be treated as Google geo affected host", host)
			}
		}
	})
}
