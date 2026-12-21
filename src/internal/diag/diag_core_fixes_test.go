package diag

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"
	"unicode/utf8"

	"pixeltunnel-v4/internal/core"
)

func TestSanitizePassportTextExtendedSecrets(t *testing.T) {
	raw := strings.Join([]string{
		"path=C:/Users/Ivan Petrov/AppData/Local/app.log",
		"sock=socks5://alice:s3cr3t@proxy.example:1080",
		"wininet=http=bob:pw99@10.0.0.1:8080",
		"jwt=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
		"X-Pixel-Signature: abcdef123456",
		"Cookie: session=supersecretvalue; foo=bar",
		"-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcw\n-----END PRIVATE KEY-----",
		"ipv6_pub=2a00:1450:4001:812::200e ipv6_lo=::1 ipv6_unspec=::",
		"time=2026-12-21 15:04:05",
		"key=sk-1234567890abcdefghijklmnop",
	}, "\n")
	got := SanitizePassportText(raw)
	for _, leaked := range []string{
		"Ivan Petrov",
		"alice:s3cr3t",
		"bob:pw99",
		"eyJhbGciOiJIUzI1NiJ9",
		"abcdef123456",
		"supersecretvalue",
		"MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcw",
		"2a00:1450:4001:812::200e",
		"sk-1234567890abcdefghijklmnop",
	} {
		if strings.Contains(got, leaked) {
			t.Fatalf("secret %q leaked in sanitized text:\n%s", leaked, got)
		}
	}
	if !strings.Contains(got, "::1") || !strings.Contains(got, "15:04:05") {
		t.Fatalf("expected loopback ::1 and timestamp 15:04:05 preserved:\n%s", got)
	}
}

func TestBuildBotPassportCardAndTUNExtraOrder(t *testing.T) {
	rep := CausalReport{
		RootCauseID: "CAUSE_TUN_INACTIVE",
		Severity:    "critical",
		Headline:    "Системный TUN-адаптер Wintun не активен",
		Symptom:     "tun",
		SystemInfo: map[string]string{
			"mode":              "tun",
			"tun_active":        "true",
			"tun_adapter_up":    "true",
			"tun_direct_ip":     "95.165.42.19",
			"tun_wfp_active":    "true",
			"tun_ipv6_sinkhole": "false",
		},
	}
	fix := &AutoFixOutcome{
		Fixed:      false,
		RolledBack: true,
		Steps: []FixStepResult{
			{ID: "hygiene", Title: "Проверка реестра PAC и AG_LS_PROXY", Status: "ok", Detail: "ok", DurationMs: 12},
		},
	}
	full := BuildSupportPassport(rep, fix, PassportEnv{Mode: "tun", FullTUN: false})
	wantTUN := "TUN: active=true | up=true | direct_ip=95.165.*.* | last_err=none | scope=smart | wfp_smhnr=true | v6_sinkhole=false"
	if !strings.Contains(full, wantTUN) {
		t.Fatalf("expected exact TUN ordering %q in full passport:\n%s", wantTUN, full)
	}

	card := BuildBotPassportCard(rep, fix, PassportEnv{Mode: "tun", FullTUN: false})
	if len(card) > 1200 {
		t.Fatalf("expected bot card <= 1200 bytes, got %d", len(card))
	}
	if strings.Contains(card, "Schema: PT2") {
		t.Fatalf("bot card must not contain Schema: PT2")
	}
	if !strings.Contains(card, "AutoFixTrace (fixed=false rolledBack=true):") {
		t.Fatalf("expected AutoFixTrace in bot card:\n%s", card)
	}
	if !strings.Contains(card, "carrier=none node=none") {
		t.Fatalf("expected carrier=none node=none in bot card:\n%s", card)
	}
}

func TestTakeMaxRunesCyrillicUTF8Safe(t *testing.T) {
	s := "Для системного TUN-адаптера запустите PixelTunnel v4 от имени Администратора."
	got := TakeMaxRunes(s, 48)
	if !utf8.ValidString(got) {
		t.Fatalf("TakeMaxRunes produced invalid UTF-8: %q", got)
	}
	if len([]rune(got)) != 48 {
		t.Fatalf("expected 48 runes, got %d", len([]rune(got)))
	}
}

func TestEvaluateCausalityNewCausesAndWAF(t *testing.T) {
	repFC := EvaluateCausality(SignalSnapshot{
		Symptom:           "full",
		InternetReachable: true,
		PACReachable:      true,
		EngineState:       "connecting",
		FailClosedRegion:  true,
		LastRegionError:   "region FI unavailable",
		ActiveRegion:      "FI",
	})
	if repFC.RootCauseID != "CAUSE_FAIL_CLOSED_REGION" {
		t.Fatalf("expected CAUSE_FAIL_CLOSED_REGION, got %q", repFC.RootCauseID)
	}

	repPin := EvaluateCausality(SignalSnapshot{
		Symptom:           "full",
		InternetReachable: true,
		PACReachable:      true,
		EngineState:       "connected",
		CertPinMismatch:   true,
	})
	if repPin.RootCauseID != "CAUSE_CERT_PIN_MISMATCH" {
		t.Fatalf("expected CAUSE_CERT_PIN_MISMATCH, got %q", repPin.RootCauseID)
	}

	repRL := EvaluateCausality(SignalSnapshot{
		Symptom:           "ai",
		InternetReachable: true,
		PACReachable:      true,
		EngineState:       "connected",
		RateLimitedOnly:   true,
	})
	if repRL.RootCauseID != "CAUSE_UPSTREAM_RATE_LIMIT" {
		t.Fatalf("expected CAUSE_UPSTREAM_RATE_LIMIT, got %q", repRL.RootCauseID)
	}

	repWAF := EvaluateCausality(SignalSnapshot{
		Symptom:           "site",
		InternetReachable: true,
		PACReachable:      true,
		EngineState:       "connected",
		WAFChallengeOnly:  true,
	})
	if repWAF.RootCauseID != "CAUSE_WAF_CHALLENGE" {
		t.Fatalf("expected CAUSE_WAF_CHALLENGE, got %q", repWAF.RootCauseID)
	}

	repGeo := EvaluateCausality(SignalSnapshot{
		Symptom:                "antigravity",
		InternetReachable:      true,
		PACReachable:           true,
		EngineState:            "connected",
		Mode:                   "tun",
		TUNActive:              false,
		IsElevated:             true,
		GoogleGeoUnverifiedTUN: true,
		GoogleGeoCountry:       "Netherlands",
	})
	if !hasRootCause(repGeo, "CAUSE_TUN_GEO_UNVERIFIED") || hasRootCause(repGeo, "CAUSE_TUN_IPV6_LEAK") {
		t.Fatalf("expected CAUSE_TUN_GEO_UNVERIFIED without CAUSE_TUN_IPV6_LEAK, got %+v", repGeo.RootCauses)
	}

	hdr := http.Header{}
	hdr.Set("Cf-Mitigated", "challenge")
	if !detectWAFChallengeOnly(403, hdr, nil) {
		t.Fatalf("expected Cf-Mitigated: challenge to trigger detectWAFChallengeOnly")
	}
	if ok, geo, rl, _ := classifyServiceStatusWithRateLimit(429, nil); ok || geo || !rl {
		t.Fatalf("expected 429 -> ok=false geo=false rl=true, got %v %v %v", ok, geo, rl)
	}
}

type tunRollbackOps struct {
	enableSysProxyCalled int
	clearedProfile       bool
	clearedRegion        bool
	curMode              string
	curApplySys          bool
	failRollback         bool
}

func (o *tunRollbackOps) SnapshotState() (string, string, string, bool, bool, int, []string, string) {
	return o.curMode, "auto", "NL", o.curApplySys, true, 17890, []string{"NL", "AT"}, ""
}
func (o *tunRollbackOps) SwitchToPACAndSave() error       { o.curMode = "pac"; return nil }
func (o *tunRollbackOps) EnableApplySystemProxy() error   { o.enableSysProxyCalled++; return nil }
func (o *tunRollbackOps) ForceReapplySystemProxy() error  { return nil }
func (o *tunRollbackOps) StartEngine(context.Context) error { return nil }
func (o *tunRollbackOps) ReclaimPrimaryPortIfFree(context.Context) error { return nil }
func (o *tunRollbackOps) ClearNegativeCaches()            {}
func (o *tunRollbackOps) ReconnectSession(context.Context) error { return nil }
func (o *tunRollbackOps) TrySwitchProfile(_ context.Context, _ string, commit bool) error {
	if commit && o.failRollback {
		return errors.New("rollback dial failed")
	}
	return nil
}
func (o *tunRollbackOps) TrySwitchRegion(context.Context, string, bool, bool) error { return nil }
func (o *tunRollbackOps) CommitProfileAndRegion(string, string)                     {}
func (o *tunRollbackOps) ClearLiveOverrides(cp, cr bool) {
	o.clearedProfile = cp
	o.clearedRegion = cr
}
func (o *tunRollbackOps) RunCheck(_ context.Context, sym string) CausalReport {
	return CausalReport{RootCauseID: "CAUSE_ANTIGRAVITY_BLOCKED", Severity: "critical", Symptom: sym}
}

func TestAutoFixGatesSysProxyInTUNAndClearsOverridesOnRollbackFail(t *testing.T) {
	ops := &tunRollbackOps{curMode: "tun", curApplySys: false, failRollback: true}
	out := RunAutoFixPlaybook(context.Background(), "full", ops, nil)
	if ops.enableSysProxyCalled != 0 {
		t.Fatalf("expected EnableApplySystemProxy NOT called in TUN mode, got %d", ops.enableSysProxyCalled)
	}
	if out.RolledBack {
		t.Fatalf("expected RolledBack=false when rollback fails")
	}
	if !ops.clearedProfile || !ops.clearedRegion {
		t.Fatalf("expected ClearLiveOverrides(true, true) called on failed rollback, got (%v, %v)", ops.clearedProfile, ops.clearedRegion)
	}
}

func TestFormatPlainPassportSanitizesDirectIP(t *testing.T) {
	txt := formatPlainPassport(CausalReport{
		RootCauseID: "OK_HEALTHY",
		Severity:    "ok",
		SystemInfo:  map[string]string{"mode": "tun", "profile": "auto"},
	}, SignalSnapshot{
		Mode:        "tun",
		TUNActive:   true,
		TUNDirectIP: "95.165.42.19",
	})
	if strings.Contains(txt, "95.165.42.19") {
		t.Fatalf("plain passport leaked raw TUNDirectIP:\n%s", txt)
	}
	if !strings.Contains(txt, core.AppVersion) {
		t.Fatalf("expected dynamic AppVersion %q in plain passport:\n%s", core.AppVersion, txt)
	}
}

type healthyStickyUSOps struct {
	regionSwitchCalls int
}

func (o *healthyStickyUSOps) SnapshotState() (string, string, string, bool, bool, int, []string, string) {
	return "pac", "auto", "US", true, true, 17890, []string{"FI", "SE", "NL"}, ""
}
func (o *healthyStickyUSOps) SwitchToPACAndSave() error                { return nil }
func (o *healthyStickyUSOps) EnableApplySystemProxy() error            { return nil }
func (o *healthyStickyUSOps) ForceReapplySystemProxy() error           { return nil }
func (o *healthyStickyUSOps) StartEngine(context.Context) error        { return nil }
func (o *healthyStickyUSOps) ReclaimPrimaryPortIfFree(context.Context) error { return nil }
func (o *healthyStickyUSOps) ClearNegativeCaches()                     {}
func (o *healthyStickyUSOps) ReconnectSession(context.Context) error   { return nil }
func (o *healthyStickyUSOps) TrySwitchProfile(context.Context, string, bool) error { return nil }
func (o *healthyStickyUSOps) TrySwitchRegion(context.Context, string, bool, bool) error {
	o.regionSwitchCalls++
	return nil
}
func (o *healthyStickyUSOps) CommitProfileAndRegion(string, string) {}
func (o *healthyStickyUSOps) RunCheck(_ context.Context, sym string) CausalReport {
	return CausalReport{
		RootCauseID:     "CAUSE_CERT_PIN_MISMATCH",
		Severity:        "critical",
		Symptom:         sym,
		DiagMatrixClass: "CERT_PIN_MISMATCH",
		Services: []ServiceCheck{
			{Name: "Antigravity", OK: true},
			{Name: "Gemini API", OK: true},
		},
	}
}

func TestHealthyServicesSuppressCertPinAndStickyRegionReset(t *testing.T) {
	rep := EvaluateCausality(SignalSnapshot{
		Symptom:           "full",
		InternetReachable: true,
		PACReachable:      true,
		EngineState:       "connected",
		CertPinMismatch:   true,
		DiagMatrixClass:   "CERT_PIN_MISMATCH",
		Services: []ServiceCheck{
			{Name: "Antigravity", OK: true},
			{Name: "Gemini API", OK: true},
		},
	})
	if hasRootCause(rep, "CAUSE_CERT_PIN_MISMATCH") {
		t.Fatalf("expected CAUSE_CERT_PIN_MISMATCH suppressed when all probed services are OK, got %+v", rep.RootCauses)
	}

	ops := &healthyStickyUSOps{}
	_ = RunAutoFixPlaybook(context.Background(), "full", ops, nil)
	if ops.regionSwitchCalls != 0 {
		t.Fatalf("expected AutoFix NOT to reset StickyRegion US->auto when all services are OK, got %d calls", ops.regionSwitchCalls)
	}
}
