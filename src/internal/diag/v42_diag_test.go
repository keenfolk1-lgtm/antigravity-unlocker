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
func (f *fakeAutoFixOps) ClearNegativeCaches() {}
func (f *fakeAutoFixOps) ReconnectSession(context.Context) error {
	return nil
}
func (f *fakeAutoFixOps) TrySwitchProfile(_ context.Context, profile string, commit bool) error {
	f.switchProfCalls++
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
		return CausalReport{RootCauseID: "OK_HEALTHY", Severity: "ok", Symptom: symptom}
	}
	if f.fixOnProfile != "" && f.profile == f.fixOnProfile {
		return CausalReport{RootCauseID: "OK_HEALTHY", Severity: "ok", Symptom: symptom}
	}
	if f.fixOnRegion != "" && strings.EqualFold(f.stickyRegion, f.fixOnRegion) {
		return CausalReport{RootCauseID: "OK_HEALTHY", Severity: "ok", Symptom: symptom}
	}
	if f.curSymptom403 || (f.hit403OnProfile != "" && f.profile == f.hit403OnProfile) {
		return CausalReport{
			RootCauseID: "CAUSE_AI_GEOBLOCK_403",
			Severity:    "critical",
			Symptom:     symptom,
			RootCauses:  []RootCause{{ID: "CAUSE_AI_GEOBLOCK_403", Severity: "critical"}},
		}
	}
	return CausalReport{RootCauseID: "CAUSE_ANTIGRAVITY_BLOCKED", Severity: "critical", Symptom: symptom}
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
}

func TestReportHealthyForSymptomAdvisoryWarnings(t *testing.T) {
	advisories := []string{
		"CAUSE_INELIGIBLE_TIERS",
		"CAUSE_AV_SSL_MITM",
		"CAUSE_HOSTS_OVERRIDE",
		"CAUSE_IDE_LAUNCHED_BEFORE_TUNNEL",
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
