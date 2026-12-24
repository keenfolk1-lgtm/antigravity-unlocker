package diag

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

func toUTF16LE(s string) []byte {
	out := make([]byte, 0, len(s)*2)
	for i := 0; i < len(s); i++ {
		out = append(out, s[i], 0)
	}
	return out
}

func TestScanAntigravityLogsRealFixtureAndNULSafety(t *testing.T) {
	now := time.Date(2026, 12, 24, 15, 25, 0, 0, time.UTC)
	logsDir := t.TempDir()

	lsContent := strings.Join([]string{
		"I1224 15:17:50.100000 4120 server.go:10] Starting language server process with pid 4120",
		"I1224 15:17:50.150000 4120 server.go:12] Language server version: 2.42.0",
		"I1224 15:17:51.000000 4120 auth.go:30] [auth-status] rpc=has_auth_token has_token=false",
		"I1224 15:17:51.050000 4120 auth.go:32] Auth succeeded, refreshing features and managers",
		`I1224 15:17:55.000000 4120 env.go:40] workspace=C:\Users\BBCBY\AppData\Roaming\Antigravity Trace: 0xd89ef3416314ce0c`,
		`I1224 15:18:01.000000 4120 plans.go:88] Plans of the unified session: 0 listed; personal lookup: PLAN_SOURCE_STATUS_OK; business lookup: PLAN_SOURCE_STATUS_OK; refusal: ""; Workspace: false; preserveFreeTier: false`,
		`I1224 15:18:01.200000 4120 auth.go:210] [auth-login] attempt=1 done outcome=error error_kind=licenxe_required error_stage=validate failure_kind=licenxe_required plan_resolution=no_plans account_kind=consumer last_step=code_exchanged loopback_conn=callback_hit load_code_assist_ms=578 err="C:\Users\BBCBY\secret.json bob@example.com"`,
	}, "\n")

	var mainBuf []byte
	mainBuf = append(mainBuf, []byte("[2026-12-24 15:17:45.100] [info] Starting app (v2.42.0)\r\n")...)
	mainBuf = append(mainBuf, []byte("[2026-12-24 15:17:46.200] [warn] wsl.exe stderr: ")...)
	mainBuf = append(mainBuf, toUTF16LE("The Windows Subsystem for Linux has no installed distributions.")...)
	mainBuf = append(mainBuf, []byte("\r\n[2026-12-24 15:17:48.300] [info] callback=http://127.0.0.1:58375/#t=SECRET_TOKEN_XYZ\r\n")...)
	mainBuf = append(mainBuf, []byte("[2026-12-24 15:18:10.400] [info] [AutoUpdater] Update available: 2.43.1\r\n")...)
	mainBuf = append(mainBuf, []byte("[2026-12-24 15:18:30.500] [info] [AutoUpdater] Update downloaded: 2.43.1\r\n")...)

	lsPath := filepath.Join(logsDir, "language_server.log")
	mainPath := filepath.Join(logsDir, "main.log")
	if err := os.WriteFile(lsPath, []byte(lsContent), 0o600); err != nil {
		t.Fatalf("write language_server.log: %v", err)
	}
	if err := os.WriteFile(mainPath, mainBuf, 0o600); err != nil {
		t.Fatalf("write main.log: %v", err)
	}
	_ = os.Chtimes(lsPath, now.Add(-2*time.Minute), now.Add(-2*time.Minute))
	_ = os.Chtimes(mainPath, now.Add(-1*time.Minute), now.Add(-1*time.Minute))

	sum := scanAntigravityLogsDir(logsDir, now)

	if sum.AppVersion != "2.42.0" || sum.LSVersion != "2.42.0" {
		t.Fatalf("unexpected versions: app=%q ls=%q", sum.AppVersion, sum.LSVersion)
	}
	if sum.PendingUpdateVersion != "2.43.1" || !sum.UpdateDownloaded {
		t.Fatalf("unexpected update state: ver=%q dl=%v", sum.PendingUpdateVersion, sum.UpdateDownloaded)
	}
	if !sum.NoPlansDetected || sum.AuthOutcome != "error" || sum.AuthPlanResolution != "no_plans" {
		t.Fatalf("unexpected auth outcome: %+v", sum)
	}
	if sum.AuthAccountKind != "consumer" || sum.AuthErrorKind != "licenxe_required" || sum.AuthErrorStage != "validate" || sum.AuthFailureKind != "licenxe_required" {
		t.Fatalf("unexpected auth error fields: %+v", sum)
	}
	if sum.AuthLastStep != "code_exchanged" || sum.AuthLoopbackConn != "callback_hit" || sum.AuthLoadCodeAssistMs != 578 {
		t.Fatalf("unexpected auth detail fields: %+v", sum)
	}
	if !sum.PlansObserved || sum.PlansListed != 0 || sum.PersonalLookupStatus != "OK" || sum.BusinessLookupStatus != "OK" || sum.PlansRefusal != "" || sum.PlansWorkspace || sum.PlansPreserveFreeTier {
		t.Fatalf("unexpected plans fields: %+v", sum)
	}

	// Ensure zero NUL bytes and zero secrets in all string fields.
	for _, s := range []string{
		sum.AppVersion, sum.LSVersion, sum.PendingUpdateVersion, sum.AuthOutcome,
		sum.AuthPlanResolution, sum.AuthAccountKind, sum.AuthErrorKind, sum.AuthErrorStage,
		sum.AuthFailureKind, sum.AuthLastStep, sum.AuthLoopbackConn,
		sum.PersonalLookupStatus, sum.BusinessLookupStatus, sum.PlansRefusal,
	} {
		if strings.ContainsRune(s, 0) {
			t.Fatalf("NUL byte leaked in field %q", s)
		}
		for _, secret := range []string{"BBCBY", "SECRET_TOKEN_XYZ", "0xd89ef3416314ce0c", "bob@example.com"} {
			if strings.Contains(s, secret) {
				t.Fatalf("secret %q leaked in field %q", secret, s)
			}
		}
	}
}

func TestScanAntigravityLogsVariantLegacyAndHeadPeekBoundary(t *testing.T) {
	now := time.Date(2026, 12, 24, 15, 25, 0, 0, time.UTC)

	t.Run("license_required spelling in legacy nested directory", func(t *testing.T) {
		logsDir := t.TempDir()
		nested := filepath.Join(logsDir, "20261224T151800", "window1")
		if err := os.MkdirAll(nested, 0o755); err != nil {
			t.Fatalf("mkdir nested: %v", err)
		}
		lsPath := filepath.Join(nested, "language_server.log")
		mainPath := filepath.Join(logsDir, "20261224T151800", "main.log")
		lsData := "I1224 15:18:01.000000 100 auth.go:1] [auth-login] attempt=1 done outcome=error error_kind=license_required error_stage=validate\n"
		mainData := "[2026-12-24 15:18:00.000] [info] Starting app (v2.42.0)\n[2026-12-24 15:18:05.000] [info] [AutoUpdater] Update available: 2.44.0\n"
		if err := os.WriteFile(lsPath, []byte(lsData), 0o600); err != nil {
			t.Fatalf("write nested ls: %v", err)
		}
		if err := os.WriteFile(mainPath, []byte(mainData), 0o600); err != nil {
			t.Fatalf("write nested main: %v", err)
		}
		_ = os.Chtimes(lsPath, now.Add(-1*time.Minute), now.Add(-1*time.Minute))
		_ = os.Chtimes(mainPath, now.Add(-1*time.Minute), now.Add(-1*time.Minute))

		sum := scanAntigravityLogsDir(logsDir, now)
		if !sum.NoPlansDetected || sum.AuthErrorKind != "license_required" {
			t.Fatalf("expected license_required NoPlansDetected=true, got %+v", sum)
		}
		if sum.AppVersion != "2.42.0" || sum.PendingUpdateVersion != "2.44.0" || sum.UpdateDownloaded {
			t.Fatalf("expected pending available 2.44.0, got %+v", sum)
		}
	})

	t.Run("file > 64KB peeks 4KB head for LSVersion and discards split line at 64KB seam", func(t *testing.T) {
		logsDir := t.TempDir()
		lsPath := filepath.Join(logsDir, "language_server.log")

		head := "I1224 15:10:00.000000 100 server.go:1] Language server version: 2.42.0\n"
		tailEvent := "I1224 15:20:00.000000 100 auth.go:1] [auth-login] attempt=1 done outcome=error error_kind=licenxe_required plan_resolution=no_plans\n"
		// Position the seam line so offset = totalSize - 64KB lands right at seamSuffix.
		// If the split line at the 64KB boundary were NOT discarded, LSVersion would become "9.9.9".
		seamPrefix := "I1224 15:12:00.000000 100 server.go:1] "
		seamSuffix := "Language server version: 9.9.9\n"
		padNeed := agLogMaxTailBytes - len(seamSuffix) - len(tailEvent)
		if padNeed <= 0 {
			t.Fatalf("unexpected padNeed=%d", padNeed)
		}
		noiseLine := "I1224 15:15:00.000000 100 noise.go:1] filler_line_content\n"
		var padBuf strings.Builder
		for padBuf.Len()+len(noiseLine) < padNeed {
			padBuf.WriteString(noiseLine)
		}
		rem := padNeed - padBuf.Len()
		if rem > 1 {
			padBuf.WriteString(strings.Repeat("x", rem-1))
			padBuf.WriteByte('\n')
		} else if rem == 1 {
			padBuf.WriteByte('\n')
		}
		afterSeam := padBuf.String() + tailEvent
		if len(seamSuffix)+len(afterSeam) != agLogMaxTailBytes {
			t.Fatalf("expected exact 64KB from seamSuffix to EOF, got %d", len(seamSuffix)+len(afterSeam))
		}
		prePad := strings.Repeat("p", 4096) + "\n"
		data := head + prePad + seamPrefix + seamSuffix + afterSeam
		if err := os.WriteFile(lsPath, []byte(data), 0o600); err != nil {
			t.Fatalf("write large ls log: %v", err)
		}
		_ = os.Chtimes(lsPath, now.Add(-1*time.Minute), now.Add(-1*time.Minute))

		sum := scanAntigravityLogsDir(logsDir, now)
		if sum.LSVersion != "2.42.0" {
			t.Fatalf("expected LSVersion=2.42.0 from 4KB head peek (and seam line discarded), got %q", sum.LSVersion)
		}
		if !sum.NoPlansDetected || sum.AuthErrorKind != "licenxe_required" {
			t.Fatalf("expected tail event parsed cleanly, got %+v", sum)
		}
	})
}

func TestScanAntigravityLogsStateMachineTransitionsAndFreshness(t *testing.T) {
	now := time.Date(2026, 12, 24, 15, 25, 0, 0, time.UTC)

	runLS := func(t *testing.T, nowTime time.Time, modAge time.Duration, lines ...string) AntigravityLogSummary {
		t.Helper()
		dir := t.TempDir()
		p := filepath.Join(dir, "language_server.log")
		if err := os.WriteFile(p, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
			t.Fatalf("write ls: %v", err)
		}
		mt := nowTime.Add(-modAge)
		_ = os.Chtimes(p, mt, mt)
		return scanAntigravityLogsDir(dir, nowTime)
	}

	t.Run("recovery via done outcome=success clears NoPlans and stale listed=0", func(t *testing.T) {
		sum := runLS(t, now, time.Minute,
			`I1224 15:18:00.000000 10 plans.go:1] Plans of the unified session: 0 listed; personal lookup: PLAN_SOURCE_STATUS_OK; business lookup: PLAN_SOURCE_STATUS_OK; refusal: ""; Workspace: false; preserveFreeTier: false`,
			`I1224 15:18:01.000000 10 auth.go:1] [auth-login] attempt=1 done outcome=error error_kind=licenxe_required plan_resolution=no_plans last_step=code_exchanged load_code_assist_ms=578`,
			`I1224 15:19:00.000000 10 auth.go:1] [auth-login] attempt=2 done outcome=success plan_resolution=single_plan`,
		)
		if sum.NoPlansDetected || sum.AuthOutcome != "ok" || sum.AuthPlanResolution != "single_plan" {
			t.Fatalf("expected clean ok recovery, got %+v", sum)
		}
		if sum.PlansObserved || sum.AuthErrorKind != "" || sum.AuthLoadCodeAssistMs != 0 {
			t.Fatalf("expected stale listed=0 and prior Auth* cleared on ok recovery, got %+v", sum)
		}
	})

	t.Run("recovery via auth-status has_token=true clears NoPlans and stale listed=0", func(t *testing.T) {
		sum := runLS(t, now, time.Minute,
			`I1224 15:18:00.000000 10 plans.go:1] Plans of the unified session: 0 listed; personal lookup: PLAN_SOURCE_STATUS_OK; business lookup: PLAN_SOURCE_STATUS_OK; refusal: "REGION_RESTRICTED"; Workspace: false; preserveFreeTier: false`,
			`I1224 15:18:01.000000 10 auth.go:1] [auth-login] attempt=1 done outcome=error error_kind=licenxe_required plan_resolution=no_plans last_step=code_exchanged`,
			`I1224 15:19:00.000000 10 auth.go:1] [auth-status] rpc=has_auth_token has_token=true`,
		)
		if sum.NoPlansDetected || sum.AuthOutcome != "ok" || sum.PlansObserved || sum.PlansRefusal != "" || sum.AuthLastStep != "" {
			t.Fatalf("expected full reset on has_token=true recovery, got %+v", sum)
		}
	})

	t.Run("recovery via Plans 1 listed clears NoPlans", func(t *testing.T) {
		sum := runLS(t, now, time.Minute,
			`I1224 15:18:01.000000 10 auth.go:1] [auth-login] attempt=1 done outcome=error error_kind=licenxe_required plan_resolution=no_plans`,
			`I1224 15:19:00.000000 10 plans.go:1] Plans of the unified session: 1 listed; personal lookup: PLAN_SOURCE_STATUS_OK; business lookup: PLAN_SOURCE_STATUS_OK; refusal: ""; Workspace: false; preserveFreeTier: false`,
		)
		if sum.NoPlansDetected || !sum.PlansObserved || sum.PlansListed != 1 || sum.AuthErrorKind != "" || sum.AuthPlanResolution != "" {
			t.Fatalf("expected Plans 1 listed to clear NoPlans, got %+v", sum)
		}
	})

	t.Run("new process session resets prior NoPlans", func(t *testing.T) {
		sum := runLS(t, now, time.Minute,
			`I1224 15:18:01.000000 10 auth.go:1] [auth-login] attempt=1 done outcome=error error_kind=licenxe_required plan_resolution=no_plans`,
			`I1224 15:20:00.000000 999 server.go:1] Starting language server process with pid 999`,
		)
		if sum.NoPlansDetected || sum.AuthOutcome != "" || sum.PlansObserved {
			t.Fatalf("expected new session to reset state, got %+v", sum)
		}
	})

	t.Run("in-flight retry step=started and cancelled done preserve NoPlans", func(t *testing.T) {
		sum := runLS(t, now, time.Minute,
			`I1224 15:18:01.000000 10 auth.go:1] [auth-login] attempt=1 done outcome=error error_kind=licenxe_required plan_resolution=no_plans last_step=code_exchanged`,
			`I1224 15:19:00.000000 10 auth.go:1] [auth-login] attempt=2 step=started`,
			`I1224 15:19:10.000000 10 auth.go:1] [auth-login] attempt=2 done outcome=cancelled`,
		)
		if !sum.NoPlansDetected || sum.AuthOutcome != "error" || sum.AuthLastStep != "code_exchanged" {
			t.Fatalf("expected in-flight/cancelled retry to preserve NoPlans, got %+v", sum)
		}
	})

	t.Run("attempt-2 non-no_plans done error resets all attempt-1 Auth* and stale Plans*", func(t *testing.T) {
		sum := runLS(t, now, time.Minute,
			`I1224 15:18:00.000000 10 plans.go:1] Plans of the unified session: 0 listed; personal lookup: PLAN_SOURCE_STATUS_OK; business lookup: PLAN_SOURCE_STATUS_OK; refusal: ""; Workspace: false; preserveFreeTier: false`,
			`I1224 15:18:01.000000 10 auth.go:1] [auth-login] attempt=1 done outcome=error error_kind=licenxe_required failure_kind=licenxe_required plan_resolution=no_plans account_kind=consumer last_step=code_exchanged loopback_conn=callback_hit load_code_assist_ms=578`,
			`I1224 15:19:00.000000 10 auth.go:1] [auth-login] attempt=2 step=started`,
			`I1224 15:19:05.000000 10 auth.go:1] [auth-login] attempt=2 done outcome=error error_kind=network_error error_stage=exchange`,
		)
		if sum.NoPlansDetected {
			t.Fatalf("attempt-2 network_error must clear NoPlansDetected, got %+v", sum)
		}
		if sum.AuthOutcome != "error" || sum.AuthErrorKind != "network_error" || sum.AuthErrorStage != "exchange" {
			t.Fatalf("unexpected attempt-2 error fields: %+v", sum)
		}
		if sum.AuthPlanResolution != "" || sum.AuthFailureKind != "" || sum.AuthAccountKind != "" || sum.AuthLastStep != "" || sum.AuthLoopbackConn != "" || sum.AuthLoadCodeAssistMs != 0 {
			t.Fatalf("attempt-1 Auth* fields leaked into attempt-2: %+v", sum)
		}
		if sum.PlansObserved {
			t.Fatalf("stale attempt-1 PlansObserved should be cleared when attempt-2 had no plans line: %+v", sum)
		}
	})

	t.Run("attempt-2 non-no_plans done error WITHOUT step=started also clears stale attempt-1 Plans*", func(t *testing.T) {
		sum := runLS(t, now, time.Minute,
			`I1224 15:18:00.000000 10 plans.go:1] Plans of the unified session: 0 listed; personal lookup: PLAN_SOURCE_STATUS_OK; business lookup: PLAN_SOURCE_STATUS_OK; refusal: ""; Workspace: false; preserveFreeTier: false`,
			`I1224 15:18:01.000000 10 auth.go:1] [auth-login] attempt=1 done outcome=error error_kind=licenxe_required plan_resolution=no_plans`,
			`I1224 15:19:05.000000 10 auth.go:1] [auth-login] attempt=2 done outcome=error error_kind=network_error error_stage=exchange`,
		)
		if sum.NoPlansDetected || sum.PlansObserved || sum.AuthErrorKind != "network_error" {
			t.Fatalf("attempt-2 done without step=started must clear stale attempt-1 Plans*, got %+v", sum)
		}
	})

	t.Run("non-done no_plans after prior AuthOutcome=ok flips AuthOutcome to error", func(t *testing.T) {
		sum := runLS(t, now, time.Minute,
			`I1224 15:18:00.000000 10 auth.go:1] [auth-status] rpc=has_auth_token has_token=true`,
			`I1224 15:19:00.000000 10 auth.go:1] [auth-login] attempt=2 plan_resolution=no_plans error_kind=licenxe_required`,
		)
		if !sum.NoPlansDetected || sum.AuthOutcome != "error" {
			t.Fatalf("expected non-done no_plans after ok to set AuthOutcome=error, got %+v", sum)
		}
	})

	t.Run("strict no_plans gating does NOT false-positive on 0 listed + validate network_error", func(t *testing.T) {
		sum := runLS(t, now, time.Minute,
			`I1224 15:18:00.000000 10 plans.go:1] Plans of the unified session: 0 listed; personal lookup: PLAN_SOURCE_STATUS_ERROR; business lookup: PLAN_SOURCE_STATUS_OK; refusal: ""; Workspace: false; preserveFreeTier: false`,
			`I1224 15:18:01.000000 10 auth.go:1] [auth-login] attempt=1 done outcome=error error_kind=network_error error_stage=validate`,
		)
		if sum.NoPlansDetected {
			t.Fatalf("0 listed with network_error must NOT trigger NoPlansDetected, got %+v", sum)
		}
		if sum.AuthErrorKind != "network_error" {
			t.Fatalf("expected AuthErrorKind=network_error, got %q", sum.AuthErrorKind)
		}
	})

	t.Run("non-done plan_resolution recovery clears error fields and stale listed=0", func(t *testing.T) {
		sum := runLS(t, now, time.Minute,
			`I1224 15:18:00.000000 10 plans.go:1] Plans of the unified session: 0 listed; personal lookup: PLAN_SOURCE_STATUS_OK; business lookup: PLAN_SOURCE_STATUS_OK; refusal: ""; Workspace: false; preserveFreeTier: false`,
			`I1224 15:18:01.000000 10 auth.go:1] [auth-login] attempt=1 done outcome=error error_kind=licenxe_required error_stage=validate failure_kind=licenxe_required plan_resolution=no_plans`,
			`I1224 15:19:00.000000 10 auth.go:1] [auth-login] attempt=2 plan_resolution=single_plan`,
		)
		if sum.NoPlansDetected || sum.AuthPlanResolution != "single_plan" || sum.AuthErrorKind != "" || sum.AuthErrorStage != "" || sum.AuthFailureKind != "" || sum.PlansObserved {
			t.Fatalf("expected non-done plan_resolution=single_plan to clear prior error and listed=0, got %+v", sum)
		}
	})

	t.Run("stale file >24h and stale glog timestamp >24h ignored", func(t *testing.T) {
		staleFile := runLS(t, now, 25*time.Hour,
			`I1224 15:18:01.000000 10 auth.go:1] [auth-login] attempt=1 done outcome=error error_kind=licenxe_required plan_resolution=no_plans`,
		)
		if staleFile.NoPlansDetected {
			t.Fatalf("stale file must be ignored")
		}
		staleLine := runLS(t, now, time.Minute,
			`I1222 10:00:00.000000 10 auth.go:1] [auth-login] attempt=1 done outcome=error error_kind=licenxe_required plan_resolution=no_plans`,
		)
		if staleLine.NoPlansDetected {
			t.Fatalf("stale glog line (>24h) inside fresh file must be ignored, got %+v", staleLine)
		}
	})

	t.Run("year-rollover Dec 31 -> Jan 1 glog timestamp treated as fresh", func(t *testing.T) {
		jan1 := time.Date(2027, 1, 1, 1, 0, 0, 0, time.UTC)
		sum := runLS(t, jan1, 30*time.Minute,
			`I1231 23:30:00.123456 10 auth.go:1] [auth-login] attempt=1 done outcome=error error_kind=licenxe_required plan_resolution=no_plans`,
		)
		if !sum.NoPlansDetected {
			t.Fatalf("expected Dec 31 23:30 at Jan 1 01:00 to be treated as fresh, got %+v", sum)
		}
	})

	t.Run("main.log upgrade clears PendingUpdateVersion via Starting app, Up to date, and LSVersion reconciliation", func(t *testing.T) {
		// Case 1: Starting app (v2.43.1) after Update downloaded: 2.43.1
		d1 := t.TempDir()
		p1 := filepath.Join(d1, "main.log")
		_ = os.WriteFile(p1, []byte(strings.Join([]string{
			"[2026-12-24 14:00:00.000] [info] Starting app (v2.42.0)",
			"[2026-12-24 14:05:00.000] [info] [AutoUpdater] Update downloaded: 2.43.1",
			"[2026-12-24 15:00:00.000] [info] Starting app (v2.43.1)",
		}, "\n")), 0o600)
		_ = os.Chtimes(p1, now.Add(-time.Minute), now.Add(-time.Minute))
		s1 := scanAntigravityLogsDir(d1, now)
		if s1.AppVersion != "2.43.1" || s1.PendingUpdateVersion != "" || s1.UpdateDownloaded {
			t.Fatalf("Starting app v2.43.1 must clear pending update, got %+v", s1)
		}

		// Case 2: [AutoUpdater] Up to date (2.43.1)
		d2 := t.TempDir()
		p2 := filepath.Join(d2, "main.log")
		_ = os.WriteFile(p2, []byte(strings.Join([]string{
			"[2026-12-24 14:00:00.000] [info] Starting app (v2.42.0)",
			"[2026-12-24 14:05:00.000] [info] [AutoUpdater] Update downloaded: 2.43.1",
			"[2026-12-24 15:00:00.000] [info] [AutoUpdater] Up to date (2.43.1)",
		}, "\n")), 0o600)
		_ = os.Chtimes(p2, now.Add(-time.Minute), now.Add(-time.Minute))
		s2 := scanAntigravityLogsDir(d2, now)
		if s2.PendingUpdateVersion != "" || s2.UpdateDownloaded {
			t.Fatalf("Up to date must clear pending update, got %+v", s2)
		}

		// Case 3: Post-merge LSVersion reconciliation
		d3 := t.TempDir()
		m3 := filepath.Join(d3, "main.log")
		ls3 := filepath.Join(d3, "language_server.log")
		_ = os.WriteFile(m3, []byte("[2026-12-24 14:00:00.000] [info] [AutoUpdater] Update downloaded: 2.43.1\n"), 0o600)
		_ = os.WriteFile(ls3, []byte("I1224 15:00:00.000000 10 s.go:1] Language server version: 2.43.1\n"), 0o600)
		_ = os.Chtimes(m3, now.Add(-time.Minute), now.Add(-time.Minute))
		_ = os.Chtimes(ls3, now.Add(-time.Minute), now.Add(-time.Minute))
		s3 := scanAntigravityLogsDir(d3, now)
		if s3.LSVersion != "2.43.1" || s3.PendingUpdateVersion != "" || s3.UpdateDownloaded {
			t.Fatalf("LSVersion >= pending must reconcile away pending update, got %+v", s3)
		}

		// Case 4: Stale [AutoUpdater] timestamp (>24h) inside fresh main.log is ignored
		d4 := t.TempDir()
		m4 := filepath.Join(d4, "main.log")
		_ = os.WriteFile(m4, []byte(strings.Join([]string{
			"[2026-12-20 10:00:00.000] [info] Starting app (v2.42.0)",
			"[2026-12-20 10:05:00.000] [info] [AutoUpdater] Update downloaded: 2.43.1",
		}, "\n")), 0o600)
		_ = os.Chtimes(m4, now.Add(-time.Minute), now.Add(-time.Minute))
		s4 := scanAntigravityLogsDir(d4, now)
		if s4.AppVersion != "2.42.0" || s4.PendingUpdateVersion != "" || s4.UpdateDownloaded {
			t.Fatalf("stale AutoUpdater entry must be ignored while Starting app kept, got %+v", s4)
		}
	})
}

func TestStrictRedactionAndInjectionResistance(t *testing.T) {
	now := time.Date(2026, 12, 24, 15, 25, 0, 0, time.UTC)

	t.Run("SanitizePassportText redacts fragment tokens before query, Trace hex, and bare CR/C0", func(t *testing.T) {
		raw := strings.Join([]string{
			"url1=http://127.0.0.1:58375/#t=SuperSecretToken99",
			"url2=https://example.com/cb?state=1#access_token=SECRET_ACCESS_1",
			"url3=https://example.com/cb?q=1#t=SECRET_Q_T",
			"url4=https://example.com/cb#a=1&access_token=SECRET_ACCESS_2",
			"url5=https://example.com/cb#a=1&t=SECRET_MULTI_2&b=3",
			"url6=https://example.com/cb?jwt=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c#t=SECRET_JWT_FRAG",
			"url7=https://example.com/cb?key=PX-1234567890abcd#access_token=SECRET_PX_FRAG",
			"trace=Trace: 0xd89ef3416314ce0c",
			"ctrl=ok\x00bell\x07cr\rspoof\x1b[31mred\x7f",
			"crlf=line1\r\nline2",
		}, "\n")
		got := SanitizePassportText(raw)
		for _, leaked := range []string{
			"SuperSecretToken99",
			"SECRET_ACCESS_1",
			"SECRET_Q_T",
			"SECRET_ACCESS_2",
			"SECRET_MULTI_2",
			"SECRET_JWT_FRAG",
			"SECRET_PX_FRAG",
			"eyJhbGciOiJIUzI1NiJ9",
			"PX-1234567890abcd",
			"0xd89ef3416314ce0c",
			"state=1",
		} {
			if strings.Contains(got, leaked) {
				t.Fatalf("secret %q leaked in SanitizePassportText:\n%s", leaked, got)
			}
		}
		if !strings.Contains(got, "url2=https://example.com/cb?<QUERY-REDACTED>#<TOKEN-REDACTED>") {
			t.Fatalf("expected query+fragment double redaction:\n%s", got)
		}
		if !strings.Contains(got, "url3=https://example.com/cb?<QUERY-REDACTED>#<TOKEN-REDACTED>") {
			t.Fatalf("expected ?q=1#t= double redaction:\n%s", got)
		}
		if !strings.Contains(got, "url4=https://example.com/cb#<TOKEN-REDACTED>") {
			t.Fatalf("expected #a=1&access_token= redaction:\n%s", got)
		}
		if !strings.Contains(got, "url5=https://example.com/cb#<TOKEN-REDACTED>") {
			t.Fatalf("expected multi-param fragment redaction:\n%s", got)
		}
		if !strings.Contains(got, "#<TOKEN-REDACTED>") || !strings.Contains(got, "<JWT-REDACTED>#<TOKEN-REDACTED>") || !strings.Contains(got, "<PX-KEY-REDACTED>#<TOKEN-REDACTED>") {
			t.Fatalf("expected JWT/PX-key + fragment token double redaction:\n%s", got)
		}
		if !strings.Contains(got, "Trace: <TRACE-REDACTED>") {
			t.Fatalf("expected Trace hex redaction:\n%s", got)
		}
		for i := 0; i < len(got); i++ {
			c := got[i]
			if c == '\r' || (c < 0x20 && c != '\n' && c != '\t') || c == 0x7F {
				t.Fatalf("control byte 0x%02x survived SanitizePassportText:\n%q", c, got)
			}
		}
		if !strings.Contains(got, "crlf=line1\nline2") {
			t.Fatalf("expected CRLF normalized to LF:\n%q", got)
		}
	})

	t.Run("log parser rejects secrets, 32-hex tokens, CRLF injection, and free-text refusal while allowing enum refusal", func(t *testing.T) {
		dirFree := t.TempDir()
		pFree := filepath.Join(dirFree, "language_server.log")
		linesFree := strings.Join([]string{
			`I1224 15:18:00.000000 10 plans.go:1] Plans of the unified session: 0 listed; personal lookup: PLAN_SOURCE_STATUS_OK; business lookup: PLAN_SOURCE_STATUS_OK; refusal: "User bob@corp.com restricted"; Workspace: false; preserveFreeTier: false`,
			"I1224 15:18:01.000000 10 auth.go:1] [auth-login] attempt=1 done outcome=error error_kind=0123456789abcdef0123456789abcdef failure_kind=licenxe_required plan_resolution=no_plans err=\"plan_resolution=single_plan C:\\Users\\Alice\\file bob@example.com\" last_step=bad\r\ninjected_line",
		}, "\n")
		_ = os.WriteFile(pFree, []byte(linesFree), 0o600)
		_ = os.Chtimes(pFree, now.Add(-time.Minute), now.Add(-time.Minute))

		sumFree := scanAntigravityLogsDir(dirFree, now)
		if sumFree.PlansRefusal != "redacted" {
			t.Fatalf("expected free-text refusal -> redacted, got %q", sumFree.PlansRefusal)
		}
		if sumFree.AuthErrorKind != "" {
			t.Fatalf("expected 32-char hex token rejected from error_kind, got %q", sumFree.AuthErrorKind)
		}
		if !sumFree.NoPlansDetected || sumFree.AuthPlanResolution != "no_plans" {
			t.Fatalf("quoted err= must not hijack plan_resolution, got %+v", sumFree)
		}

		// Enum refusal passes through cleanly.
		dirEnum := t.TempDir()
		pEnum := filepath.Join(dirEnum, "language_server.log")
		_ = os.WriteFile(pEnum, []byte(
			`I1224 15:18:00.000000 10 plans.go:1] Plans of the unified session: 0 listed; personal lookup: PLAN_SOURCE_STATUS_OK; business lookup: PLAN_SOURCE_STATUS_OK; refusal: "REGION_RESTRICTED"; Workspace: true; preserveFreeTier: false`+"\n",
		), 0o600)
		_ = os.Chtimes(pEnum, now.Add(-time.Minute), now.Add(-time.Minute))
		sumEnum := scanAntigravityLogsDir(dirEnum, now)
		if sumEnum.PlansRefusal != "REGION_RESTRICTED" || !sumEnum.PlansWorkspace {
			t.Fatalf("expected enum REGION_RESTRICTED preserved, got %+v", sumEnum)
		}

		// End-to-end check across CausalReport, PlainReport, SupportPassport, BotCard with dirty TUNWFPError.
		rep := EvaluateCausality(SignalSnapshot{
			Symptom:           "full",
			InternetReachable: true,
			PACReachable:      true,
			EngineState:       "connected",
			Mode:              "tun",
			TUNActive:         true,
			TUNWFPError:       "C:\\Users\\Ivan\\app.exe\x00\r\nFwpmEngineOpen0: 0x80320009 bob@example.com",
			AGLog:             sumFree,
		})
		passport := BuildSupportPassport(rep, nil, PassportEnv{Mode: "tun"})
		botCard := BuildBotPassportCard(rep, nil, PassportEnv{Mode: "tun"})

		for name, text := range map[string]string{
			"sysInfo[tun_wfp_error]": rep.SystemInfo["tun_wfp_error"],
			"PlainReport":            rep.PlainReport,
			"SupportPassport":        passport,
			"BotCard":                botCard,
		} {
			for _, bad := range []string{"Ivan", "Alice", "bob@corp.com", "bob@example.com", "0123456789abcdef0123456789abcdef", "\x00", "\r"} {
				if strings.Contains(text, bad) {
					t.Fatalf("%s leaked %q:\n%s", name, bad, text)
				}
			}
		}
		if strings.Contains(rep.SystemInfo["tun_wfp_error"], "\n") {
			t.Fatalf("tun_wfp_error must be single-line: %q", rep.SystemInfo["tun_wfp_error"])
		}
	})
}

func TestCausalityNoPlansPrecedenceCopyDedupAndReconciliation(t *testing.T) {
	baseOK := func() SignalSnapshot {
		return SignalSnapshot{
			Symptom:           "full",
			InternetReachable: true,
			PACReachable:      true,
			PACPort:           17890,
			EngineState:       "connected",
			Mode:              "pac",
			AIReachable:       true,
			Services: []ServiceCheck{
				{Name: "Gemini", Host: "generativelanguage.googleapis.com", OK: true, Status: 200},
				{Name: "Antigravity", Host: "cloudcode-pa.googleapis.com", OK: true, Status: 200},
			},
		}
	}

	t.Run("CAUSE_ANTIGRAVITY_NO_PLANS overrides OK_HEALTHY, sets hygiene node, cards, and <=125 rune copy", func(t *testing.T) {
		variants := []struct {
			name   string
			ver    string
			dl     bool
			expect bool
		}{
			{"downloaded update", "2.43.1", true, true},
			{"available update", "2.43.1", false, true},
			{"no pending update", "", false, false},
		}
		for _, tc := range variants {
			t.Run(tc.name, func(t *testing.T) {
				snap := baseOK()
				snap.AGLog = AntigravityLogSummary{
					AppVersion:           "2.42.0",
					LSVersion:            "2.42.0",
					PendingUpdateVersion: tc.ver,
					UpdateDownloaded:     tc.dl,
					AuthOutcome:          "error",
					AuthPlanResolution:   "no_plans",
					AuthErrorKind:        "licenxe_required",
					NoPlansDetected:      true,
				}
				rep := EvaluateCausality(snap)
				if rep.RootCauseID != "CAUSE_ANTIGRAVITY_NO_PLANS" || rep.Severity != "warn" {
					t.Fatalf("got %s (%s), want CAUSE_ANTIGRAVITY_NO_PLANS (warn)", rep.RootCauseID, rep.Severity)
				}
				if runes := utf8.RuneCountInString(rep.Explanation); runes > 125 {
					t.Fatalf("Explanation too long (%d runes > 125): %q", runes, rep.Explanation)
				}
				if len(rep.Nodes) != 5 || rep.Nodes[3].Summary != "AG: 0 планов" || rep.Nodes[3].State != "warn" {
					t.Fatalf("unexpected hygiene node: %+v", rep.Nodes)
				}
				hasOAuth, hasUpdate := false, false
				for _, card := range rep.Actions {
					if card.ID == "ag_no_plans_account" && card.Action == "open_clean_oauth" {
						hasOAuth = true
					}
					if card.ID == "ag_no_plans_update" {
						hasUpdate = true
						if !card.External || card.Action == "restart_ide" {
							t.Fatalf("ag_no_plans_update must be External=true without restart_ide: %+v", card)
						}
					}
				}
				if !hasOAuth {
					t.Fatalf("expected ag_no_plans_account open_clean_oauth card: %+v", rep.Actions)
				}
				if hasUpdate != tc.expect {
					t.Fatalf("hasUpdate=%v, want %v: %+v", hasUpdate, tc.expect, rep.Actions)
				}
			})
		}
	})

	t.Run("higher-priority causes stay primary over CAUSE_ANTIGRAVITY_NO_PLANS", func(t *testing.T) {
		noPlansAG := AntigravityLogSummary{NoPlansDetected: true, AuthOutcome: "error", AuthPlanResolution: "no_plans"}
		cases := []struct {
			name string
			mod  func(*SignalSnapshot)
			want string
		}{
			{"no internet", func(s *SignalSnapshot) { s.InternetReachable = false }, "CAUSE_NO_INTERNET"},
			{"pac mismatch", func(s *SignalSnapshot) { s.PACMismatch = true }, "CAUSE_PAC_MISMATCH"},
			{"geoblock 403", func(s *SignalSnapshot) { s.AIGeoBlocked = true }, "CAUSE_AI_GEOBLOCK_403"},
			{"antigravity blocked", func(s *SignalSnapshot) { s.AntigravityFailed = true }, "CAUSE_ANTIGRAVITY_BLOCKED"},
			{"idle disconnected", func(s *SignalSnapshot) { s.EngineState = "disconnected" }, "CAUSE_IDLE"},
			{"tspu 16kb", func(s *SignalSnapshot) { s.TSPU16KBSuspected = true }, "CAUSE_TSPU_16KB"},
		}
		for _, tc := range cases {
			snap := baseOK()
			snap.AGLog = noPlansAG
			tc.mod(&snap)
			rep := EvaluateCausality(snap)
			if rep.RootCauseID != tc.want {
				t.Fatalf("%s: got primary %q, want %q", tc.name, rep.RootCauseID, tc.want)
			}
			if !hasRootCause(rep, "CAUSE_ANTIGRAVITY_NO_PLANS") {
				t.Fatalf("%s: expected CAUSE_ANTIGRAVITY_NO_PLANS in RootCauses", tc.name)
			}
		}
	})

	t.Run("no_plans beats ineligible_tiers, keeps both, deduplicates open_clean_oauth, and reconciles max tiers", func(t *testing.T) {
		snap := baseOK()
		snap.IneligibleTiers = 1
		snap.AGLog = AntigravityLogSummary{
			IneligibleTiers:      4,
			PendingUpdateVersion: "2.43.1",
			UpdateDownloaded:     true,
			NoPlansDetected:      true,
		}
		rep := EvaluateCausality(snap)
		if rep.RootCauseID != "CAUSE_ANTIGRAVITY_NO_PLANS" {
			t.Fatalf("got primary %q, want CAUSE_ANTIGRAVITY_NO_PLANS", rep.RootCauseID)
		}
		if !hasRootCause(rep, "CAUSE_INELIGIBLE_TIERS") {
			t.Fatalf("expected CAUSE_INELIGIBLE_TIERS also in RootCauses: %+v", rep.RootCauses)
		}
		if rep.SystemInfo["ineligible_tiers"] != "4" {
			t.Fatalf("expected reconciled max ineligible_tiers=4, got %q", rep.SystemInfo["ineligible_tiers"])
		}
		oauthCount := 0
		hasUpdate := false
		for _, card := range rep.Actions {
			if card.Action == "open_clean_oauth" {
				oauthCount++
			}
			if card.ID == "ag_no_plans_update" {
				hasUpdate = true
			}
		}
		if oauthCount != 1 {
			t.Fatalf("expected exactly 1 open_clean_oauth card (deduplicated), got %d: %+v", oauthCount, rep.Actions)
		}
		if !hasUpdate {
			t.Fatalf("expected ag_no_plans_update preserved without being crowded out: %+v", rep.Actions)
		}

		// Also verify hygiene node uses max(s.IneligibleTiers, s.AGLog.IneligibleTiers) when NoPlansDetected=false.
		snapTiersOnly := baseOK()
		snapTiersOnly.IneligibleTiers = 0
		snapTiersOnly.AGLog = AntigravityLogSummary{IneligibleTiers: 3}
		repTiers := EvaluateCausality(snapTiersOnly)
		if repTiers.RootCauseID != "CAUSE_INELIGIBLE_TIERS" || repTiers.Nodes[3].Summary != "tiers:3" {
			t.Fatalf("expected CAUSE_INELIGIBLE_TIERS / tiers:3 from AGLog.IneligibleTiers, got %s / %+v", repTiers.RootCauseID, repTiers.Nodes[3])
		}
	})
}

type noThrashAutoFixOps struct {
	report          CausalReport
	reconnected     int
	switchProfCalls int
	switchRegCalls  int
}

func (o *noThrashAutoFixOps) SnapshotState() (string, string, string, bool, bool, int, []string, string) {
	return "tun", "auto", "NL", true, true, 17890, []string{"NL", "FI", "SE"}, ""
}
func (o *noThrashAutoFixOps) SwitchToPACAndSave() error                      { return nil }
func (o *noThrashAutoFixOps) EnableApplySystemProxy() error                  { return nil }
func (o *noThrashAutoFixOps) ForceReapplySystemProxy() error                 { return nil }
func (o *noThrashAutoFixOps) StartEngine(context.Context) error              { return nil }
func (o *noThrashAutoFixOps) ReclaimPrimaryPortIfFree(context.Context) error { return nil }
func (o *noThrashAutoFixOps) ClearNegativeCaches()                           {}
func (o *noThrashAutoFixOps) ReconnectSession(context.Context) error {
	o.reconnected++
	return nil
}
func (o *noThrashAutoFixOps) TrySwitchProfile(context.Context, string, bool) error {
	o.switchProfCalls++
	return nil
}
func (o *noThrashAutoFixOps) TrySwitchRegion(context.Context, string, bool, bool) error {
	o.switchRegCalls++
	return nil
}
func (o *noThrashAutoFixOps) CommitProfileAndRegion(string, string) {}
func (o *noThrashAutoFixOps) RunCheck(_ context.Context, sym string) CausalReport {
	r := o.report
	r.Symptom = sym
	return r
}

func TestAutoFixNoThrashingOnNoPlansAndWFP(t *testing.T) {
	okServices := []ServiceCheck{
		{Name: "Gemini", Host: "generativelanguage.googleapis.com", OK: true, Status: 200},
		{Name: "Antigravity", Host: "cloudcode-pa.googleapis.com", OK: true, Status: 200},
	}

	noPlansRep := EvaluateCausality(SignalSnapshot{
		InternetReachable: true,
		PACReachable:      true,
		EngineState:       "connected",
		Mode:              "pac",
		AIReachable:       true,
		Services:          okServices,
		AGLog:             AntigravityLogSummary{NoPlansDetected: true},
	})
	combinedRep := EvaluateCausality(SignalSnapshot{
		InternetReachable: true,
		PACReachable:      true,
		EngineState:       "connected",
		Mode:              "tun",
		TUNActive:         true,
		TUNWFPError:       "FwpmEngineOpen0: 0x80320009",
		AIReachable:       true,
		Services:          okServices,
		AGLog:             AntigravityLogSummary{NoPlansDetected: true},
	})

	for _, tc := range []struct {
		name string
		rep  CausalReport
		sym  string
	}{
		{"no_plans full", noPlansRep, "full"},
		{"no_plans antigravity", noPlansRep, "antigravity"},
		{"combined wfp+no_plans full", combinedRep, "full"},
		{"combined wfp+no_plans antigravity", combinedRep, "antigravity"},
		{"combined wfp+no_plans tun", combinedRep, "tun"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ops := &noThrashAutoFixOps{report: tc.rep}
			out := RunAutoFixPlaybook(t.Context(), tc.sym, ops, nil)
			if out.Fixed || out.RolledBack {
				t.Fatalf("expected Fixed=false RolledBack=false, got fixed=%v rolledBack=%v", out.Fixed, out.RolledBack)
			}
			if ops.switchProfCalls != 0 || ops.switchRegCalls != 0 || ops.reconnected != 0 {
				t.Fatalf("AutoFix thrashed on non-fixable cause: prof=%d reg=%d reconn=%d", ops.switchProfCalls, ops.switchRegCalls, ops.reconnected)
			}
		})
	}

	t.Run("unrelated ai symptom stays healthy and non-blocking", func(t *testing.T) {
		ops := &noThrashAutoFixOps{report: noPlansRep}
		out := RunAutoFixPlaybook(t.Context(), "ai", ops, nil)
		if !out.Fixed || out.RolledBack {
			t.Fatalf("expected Fixed=true for unrelated ai symptom, got fixed=%v rolledBack=%v", out.Fixed, out.RolledBack)
		}
		if ops.switchProfCalls != 0 || ops.switchRegCalls != 0 || ops.reconnected != 0 {
			t.Fatalf("unexpected thrashing on healthy ai symptom: prof=%d reg=%d reconn=%d", ops.switchProfCalls, ops.switchRegCalls, ops.reconnected)
		}
	})
}

func TestPassportAndBotCardFormattingAndByteBounds(t *testing.T) {
	t.Run("full passport and plain report include wfp_err, AntigravityLog, AntigravityPlans; legacy TUN line preserved when wfp_err empty", func(t *testing.T) {
		snap := SignalSnapshot{
			Symptom:               "full",
			InternetReachable:     true,
			PACReachable:          true,
			EngineState:           "connected",
			Mode:                  "tun",
			TUNActive:             true,
			TUNProbeRan:           true,
			TUNAdapterUp:          true,
			TUNDirectIP:           "95.165.42.19",
			TUNWFPActive:          false,
			TUNIPv6SinkholeActive: true,
			TUNWFPError:           "FwpmEngineOpen0: 0x80320009",
			AIReachable:           true,
			AGLog: AntigravityLogSummary{
				AppVersion:            "2.42.0",
				LSVersion:             "2.42.0",
				PendingUpdateVersion:  "2.43.1",
				UpdateDownloaded:      true,
				AuthOutcome:           "error",
				AuthPlanResolution:    "no_plans",
				AuthAccountKind:       "consumer",
				AuthErrorKind:         "licenxe_required",
				AuthErrorStage:        "validate",
				AuthFailureKind:       "licenxe_required",
				AuthLastStep:          "code_exchanged",
				AuthLoopbackConn:      "callback_hit",
				AuthLoadCodeAssistMs:  578,
				PlansObserved:         true,
				PlansListed:           0,
				PersonalLookupStatus:  "OK",
				BusinessLookupStatus:  "OK",
				PlansWorkspace:        false,
				PlansPreserveFreeTier: false,
				NoPlansDetected:       true,
			},
		}
		rep := EvaluateCausality(snap)
		full := BuildSupportPassport(rep, nil, PassportEnv{Mode: "tun"})
		card := BuildBotPassportCard(rep, nil, PassportEnv{Mode: "tun"})

		wantTUN := "TUN: active=true | up=true | direct_ip=95.165.*.* | last_err=none | scope=smart | wfp_smhnr=false | v6_sinkhole=true | wfp_err=FwpmEngineOpen0: 0x80320009"
		if !strings.Contains(full, wantTUN) {
			t.Fatalf("expected TUN line with wfp_err in full passport:\n%s", full)
		}
		wantAGLog := "AntigravityLog: app=2.42.0 | ls=2.42.0 | update=2.43.1 (downloaded) | auth=error | plan=no_plans | kind=consumer | err=licenxe_required | stage=validate | step=code_exchanged | loopback=callback_hit | lca_ms=578"
		wantAGPlans := "AntigravityPlans: listed=0 personal=OK business=OK workspace=false preserve_free=false"
		if !strings.Contains(full, wantAGLog) || !strings.Contains(full, wantAGPlans) {
			t.Fatalf("expected AntigravityLog and AntigravityPlans in full passport:\n%s", full)
		}
		if len(full) > maxSupportPassportBytes {
			t.Fatalf("full passport exceeded 24KB: %d", len(full))
		}
		if !strings.Contains(rep.PlainReport, "TUN WFP Error: FwpmEngineOpen0: 0x80320009") || !strings.Contains(rep.PlainReport, wantAGLog) || !strings.Contains(rep.PlainReport, wantAGPlans) {
			t.Fatalf("expected TUN WFP Error and AntigravityLog/Plans in PlainReport:\n%s", rep.PlainReport)
		}

		wantBotAG := "AG: v2.42.0->2.43.1(dl) | auth=error | plan=no_plans | err=licenxe_required | listed=0"
		if !strings.Contains(card, wantBotAG) {
			t.Fatalf("expected %q in bot card:\n%s", wantBotAG, card)
		}
		if !strings.Contains(card, "| wfp_err=FwpmEngineOpen0: 0x80320009") {
			t.Fatalf("expected wfp_err in bot card:\n%s", card)
		}
		if len(card) > maxBotPassportBytes || !utf8.ValidString(card) || strings.Contains(card, "Schema: PT2") {
			t.Fatalf("invalid bot card (len=%d, validUTF8=%v):\n%s", len(card), utf8.ValidString(card), card)
		}

		// Legacy TUN line without tun_wfp_error must stay byte-for-byte identical.
		snapNoWFP := snap
		snapNoWFP.TUNWFPError = ""
		repNoWFP := EvaluateCausality(snapNoWFP)
		fullNoWFP := BuildSupportPassport(repNoWFP, nil, PassportEnv{Mode: "tun"})
		wantLegacyTUN := "TUN: active=true | up=true | direct_ip=95.165.*.* | last_err=none | scope=smart | wfp_smhnr=false | v6_sinkhole=true\n"
		if !strings.Contains(fullNoWFP, wantLegacyTUN) || strings.Contains(fullNoWFP, "wfp_err=") {
			t.Fatalf("legacy TUN line mutated when tun_wfp_error empty:\n%s", fullNoWFP)
		}

		// Control-char-only TUNWFPError must NOT emit a spurious TUN: line in PAC mode.
		repCtrlWFP := EvaluateCausality(SignalSnapshot{
			Symptom:           "full",
			InternetReachable: true,
			PACReachable:      true,
			EngineState:       "connected",
			Mode:              "pac",
			TUNWFPError:       "\x00\x07\r",
		})
		if strings.Contains(repCtrlWFP.PlainReport, "TUN:") {
			t.Fatalf("control-char-only TUNWFPError emitted spurious TUN line in PlainReport:\n%s", repCtrlWFP.PlainReport)
		}
		repDirectCtrl := CausalReport{
			RootCauseID: "OK_HEALTHY",
			Severity:    "ok",
			SystemInfo:  map[string]string{"mode": "pac", "tun_wfp_error": "\x00\x07\r"},
		}
		if fullCtrl := BuildSupportPassport(repDirectCtrl, nil, PassportEnv{Mode: "pac"}); strings.Contains(fullCtrl, "TUN:") {
			t.Fatalf("control-char-only tun_wfp_error emitted spurious TUN line in SupportPassport:\n%s", fullCtrl)
		}
	})

	t.Run("Cyrillic wfp_err capped UTF-8-safely at <=64B and worst-case Bot Card stays <=1200B", func(t *testing.T) {
		cyrErr := "Ошибка инициализации фильтра утечек системного DNS Windows: недостаточно прав доступа к WFP подсистеме"
		rep := EvaluateCausality(SignalSnapshot{
			Symptom:               "full",
			InternetReachable:     true,
			PACReachable:          true,
			EngineState:           "connected",
			Mode:                  "tun",
			TUNActive:             true,
			TUNProbeRan:           true,
			TUNAdapterUp:          true,
			TUNDirectIP:           "95.165.42.19",
			TUNWFPActive:          false,
			TUNIPv6SinkholeActive: true,
			TUNWFPError:           cyrErr,
			AGLog: AntigravityLogSummary{
				LSVersion:            "2.42.0",
				PendingUpdateVersion: "2.43.1",
				UpdateDownloaded:     false,
				AuthOutcome:          "error",
				AuthPlanResolution:   "no_plans",
				AuthFailureKind:      "licenxe_required",
				PlansObserved:        true,
				PlansListed:          0,
				NoPlansDetected:      true,
			},
		})
		fix := &AutoFixOutcome{
			Fixed:      false,
			RolledBack: true,
			Steps: []FixStepResult{
				{ID: "1", Status: "ok", Title: "Проверка реестра PAC и системного прокси"},
				{ID: "2", Status: "ok", Title: "Сброс кэшей и переподключение PWP-5"},
				{ID: "3", Status: "skip", Title: "Проба профиля Анти-16КБ (Hydra-16)"},
				{ID: "4", Status: "skip", Title: "Проба профиля Резерв CF (Cloudflare)"},
				{ID: "5", Status: "ok", Title: "Безопасный откат пробных изменений"},
			},
		}
		card := BuildBotPassportCard(rep, fix, PassportEnv{Mode: "tun"})
		if len(card) > maxBotPassportBytes {
			t.Fatalf("bot card exceeded %d bytes: got %d\n%s", maxBotPassportBytes, len(card), card)
		}
		if strings.Contains(card, "[truncated") {
			t.Fatalf("worst-case bot card should fit cleanly without truncation:\n%s", card)
		}
		if !utf8.ValidString(card) {
			t.Fatalf("bot card contains invalid UTF-8")
		}
		// Verify AG: fallback to LSVersion + (avail) tag + AuthFailureKind fallback.
		if !strings.Contains(card, "AG: v2.42.0->2.43.1(avail) | auth=error | plan=no_plans | err=licenxe_required | listed=0") {
			t.Fatalf("unexpected AG: fallback line in bot card:\n%s", card)
		}
		// Verify wfp_err portion is <= 64 bytes.
		idx := strings.Index(card, "wfp_err=")
		if idx < 0 {
			t.Fatalf("expected wfp_err= in bot card:\n%s", card)
		}
		rest := card[idx+len("wfp_err="):]
		if nl := strings.IndexByte(rest, '\n'); nl >= 0 {
			rest = rest[:nl]
		}
		if len(rest) > 64 || !utf8.ValidString(rest) {
			t.Fatalf("compact wfp_err must be <=64 UTF-8 bytes, got %d bytes: %q", len(rest), rest)
		}

		// Verify formatAntigravityBotLine edge cases: only version, only update, neither.
		if got := formatAntigravityBotLine(map[string]string{"ag_app_version": "2.42.0"}); got != "v2.42.0" {
			t.Fatalf("version-only bot line = %q, want v2.42.0", got)
		}
		if got := formatAntigravityBotLine(map[string]string{"ag_update_version": "2.43.1", "ag_update_state": "available"}); got != "upd=2.43.1(avail)" {
			t.Fatalf("update-only bot line = %q, want upd=2.43.1(avail)", got)
		}
		if got := formatAntigravityBotLine(map[string]string{"ag_auth_outcome": "error"}); got != "auth=error" {
			t.Fatalf("no-version bot line = %q, want auth=error", got)
		}
	})
}

func TestAntigravityLogsDirForOSAndCrossPlatformHooks(t *testing.T) {
	t.Run("antigravityLogsDirForOS deterministic across windows/darwin/linux", func(t *testing.T) {
		winDir := antigravityLogsDirForOS("windows", `C:\Users\Ignored`, func(k string) string {
			if k == "APPDATA" {
				return `C:\Users\TestUser\AppData\Roaming`
			}
			return ""
		}, nil)
		if winDir != filepath.Join(`C:\Users\TestUser\AppData\Roaming`, "Antigravity", "logs") {
			t.Fatalf("windows dir mismatch: %q", winDir)
		}
		if empty := antigravityLogsDirForOS("windows", `C:\Users\TestUser`, nil, nil); empty != "" {
			t.Fatalf("windows without APPDATA should be empty, got %q", empty)
		}

		macPrimary := filepath.Join("/Users/alice", "Library", "Application Support", "Antigravity", "logs")
		macFallback := filepath.Join("/Users/alice", "Library", "Logs", "Antigravity")
		if got := antigravityLogsDirForOS("darwin", "/Users/alice", nil, func(p string) bool { return p == macPrimary }); got != macPrimary {
			t.Fatalf("darwin primary mismatch: %q", got)
		}
		if got := antigravityLogsDirForOS("darwin", "/Users/alice", nil, func(p string) bool { return p == macFallback }); got != macFallback {
			t.Fatalf("darwin fallback mismatch: %q", got)
		}

		linuxDefault := antigravityLogsDirForOS("linux", "/home/bob", nil, nil)
		if linuxDefault != filepath.Join("/home/bob", ".config", "Antigravity", "logs") {
			t.Fatalf("linux default mismatch: %q", linuxDefault)
		}
		linuxXDG := antigravityLogsDirForOS("linux", "/home/bob", func(k string) string {
			if k == "XDG_CONFIG_HOME" {
				return "/var/xdg"
			}
			return ""
		}, nil)
		if linuxXDG != filepath.Join("/var/xdg", "Antigravity", "logs") {
			t.Fatalf("linux XDG mismatch: %q", linuxXDG)
		}
	})

	t.Run("RunSymptomProbes honors LiveProbeHooks.AntigravityLogs on linux and darwin", func(t *testing.T) {
		t.Setenv("PIXEL_TEST_LOCAL_SANDBOX", "1")
		for _, goos := range []string{"linux", "darwin"} {
			called := 0
			rep := RunSymptomProbes(t.Context(), "antigravity", "", ProbeInputs{
				TargetGOOS:  goos,
				EngineState: "connected",
				Mode:        "pac",
				PACPort:     17890,
				LiveProbeHooks: &LiveProbeHooks{
					AntigravityLogs: func() AntigravityLogSummary {
						called++
						return AntigravityLogSummary{
							AppVersion:         "2.42.0",
							AuthOutcome:        "error",
							AuthPlanResolution: "no_plans",
							NoPlansDetected:    true,
						}
					},
				},
			})
			if called != 1 {
				t.Fatalf("goos=%s: expected AntigravityLogs hook called once, got %d", goos, called)
			}
			if rep.RootCauseID != "CAUSE_ANTIGRAVITY_NO_PLANS" {
				t.Fatalf("goos=%s: expected CAUSE_ANTIGRAVITY_NO_PLANS, got %q", goos, rep.RootCauseID)
			}
		}
	})

	t.Run("non-sandbox RunSymptomProbes with LocalHygiene hook stays offline and respects AntigravityLogs hook", func(t *testing.T) {
		t.Setenv("PIXEL_TEST_LOCAL_SANDBOX", "0")
		pacSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))
		defer pacSrv.Close()
		pacPort := pacSrv.Listener.Addr().(*net.TCPAddr).Port

		agHookCalled := 0
		rep := RunSymptomProbes(t.Context(), "antigravity", "", ProbeInputs{
			TargetGOOS:    "linux",
			EngineState:   "connected",
			Mode:          "pac",
			PACPort:       pacPort,
			HTTPProxyPort: 17890,
			LiveProbeHooks: &LiveProbeHooks{
				ForeignTUN: func() (string, bool) { return "", false },
				LocalHygiene: func() ([]string, string, int, string, int) {
					return nil, "", 0, "", 0
				},
				AntigravityLogs: func() AntigravityLogSummary {
					agHookCalled++
					return AntigravityLogSummary{
						LSVersion:          "2.42.0",
						AuthOutcome:        "error",
						AuthPlanResolution: "no_plans",
						NoPlansDetected:    true,
					}
				},
				DirectNet: func(context.Context) (bool, int64, bool, int64, bool) {
					return true, 10, false, 0, false
				},
				ProxyHTTPGet: func(context.Context, int, string, time.Duration) (int64, int, string, error) {
					return 25, 200, "", nil
				},
			},
			GoogleGeoProbeFn: func(context.Context, int) GoogleGeoResult {
				return GoogleGeoResult{Country: "Netherlands", HTTPStatus: 200, LatencyMs: 20}
			},
		})
		if agHookCalled != 1 {
			t.Fatalf("expected AntigravityLogs hook called once in non-sandbox mode, got %d", agHookCalled)
		}
		if rep.RootCauseID != "CAUSE_ANTIGRAVITY_NO_PLANS" {
			t.Fatalf("expected CAUSE_ANTIGRAVITY_NO_PLANS, got %q (%+v)", rep.RootCauseID, rep.RootCauses)
		}
	})
}
