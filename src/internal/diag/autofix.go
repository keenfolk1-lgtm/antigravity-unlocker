package diag

import (
	"context"
	"fmt"
	"strings"
	"time"
)

// FixStepResult reports one atomic step inside the closed-loop AutoFix playbook.
type FixStepResult struct {
	ID         string `json:"id"`
	Title      string `json:"title"`
	Status     string `json:"status"` // "running" | "ok" | "skip" | "fail"
	Detail     string `json:"detail"`
	DurationMs int64  `json:"duration_ms"`
}

// AutoFixOutcome summarizes the full Closed-Loop AutoFix execution and verification verdict.
type AutoFixOutcome struct {
	Fixed       bool            `json:"fixed"`
	Symptom     string          `json:"symptom"`
	Steps       []FixStepResult `json:"steps"`
	RolledBack  bool            `json:"rolled_back"`
	FinalReport CausalReport    `json:"final_report"`
}

// AutoFixOps abstracts engine mutations for closed-loop AutoFix (strictly zero process-kill operations).
type AutoFixOps interface {
	SnapshotState() (mode string, profile string, stickyRegion string, applySysProxy bool, running bool, httpPort int, availRegions []string, extDesync string)
	SwitchToPACAndSave() error
	EnableApplySystemProxy() error
	ForceReapplySystemProxy() error
	StartEngine(ctx context.Context) error
	ReclaimPrimaryPortIfFree(ctx context.Context) error
	ClearNegativeCaches()
	ReconnectSession(ctx context.Context) error
	TrySwitchProfile(ctx context.Context, profile string, commit bool) error
	TrySwitchRegion(ctx context.Context, region string, hardCut bool, commit bool) error
	CommitProfileAndRegion(profile, stickyRegion string)
	RunCheck(ctx context.Context, symptom string) CausalReport
}

func hasRootCause(rep CausalReport, id string) bool {
	if rep.RootCauseID == id {
		return true
	}
	for _, rc := range rep.RootCauses {
		if rc.ID == id {
			return true
		}
	}
	return false
}

func isAdvisoryNonFixableCause(id string) bool {
	switch id {
	case "CAUSE_INELIGIBLE_TIERS",
		"CAUSE_AV_SSL_MITM",
		"CAUSE_HOSTS_OVERRIDE",
		"CAUSE_GOOGLE_TERMS_DIRECT_BYPASS",
		"CAUSE_IDE_LAUNCHED_BEFORE_TUNNEL":
		return true
	default:
		return false
	}
}

func hasOnlyAdvisoryWarnings(rep CausalReport) bool {
	if len(rep.RootCauses) == 0 {
		return isAdvisoryNonFixableCause(rep.RootCauseID)
	}
	for _, rc := range rep.RootCauses {
		if !isAdvisoryNonFixableCause(rc.ID) {
			return false
		}
	}
	return true
}

func allServicesOK(services []ServiceCheck) bool {
	for _, sc := range services {
		if !sc.OK {
			return false
		}
	}
	return true
}

func reportHealthyForSymptom(rep CausalReport, symptom string) bool {
	if rep.RootCauseID == "CAUSE_IDLE" {
		return false
	}
	if rep.RootCauseID == "OK_HEALTHY" || rep.Severity == "ok" {
		return true
	}
	if rep.Severity == "critical" {
		return false
	}
	if hasRootCause(rep, "CAUSE_TSPU_16KB") {
		return false
	}
	sym := strings.ToLower(strings.TrimSpace(symptom))
	if hasRootCause(rep, "CAUSE_IDE_LAUNCHED_BEFORE_TUNNEL") && (sym == "" || sym == "full" || sym == "antigravity") {
		return false
	}
	// Non-auto-fixable advisory warnings must not mask a healthy working tunnel.
	if len(rep.Services) > 0 && allServicesOK(rep.Services) && hasOnlyAdvisoryWarnings(rep) {
		return true
	}
	switch sym {
	case "ai":
		if len(rep.Services) == 0 {
			return false
		}
		verified := false
		for _, sc := range rep.Services {
			if strings.Contains(strings.ToLower(sc.Host), "generativelanguage") {
				if !sc.OK {
					return false
				}
				verified = true
			}
		}
		return verified
	case "antigravity":
		if len(rep.Services) == 0 {
			return false
		}
		verified := false
		for _, sc := range rep.Services {
			if strings.Contains(strings.ToLower(sc.Host), "cloudcode-pa") {
				if !sc.OK {
					return false
				}
				verified = true
			}
		}
		return verified
	case "telegram":
		return len(rep.Services) > 0 && allServicesOK(rep.Services)
	}
	return false
}

// RunAutoFixPlaybook executes deterministic hygiene repairs, tunnel resuscitation,
// and verified ephemeral transport/region trials with safe rollback on regression/failure.
func RunAutoFixPlaybook(ctx context.Context, symptom string, ops AutoFixOps, onStep func(FixStepResult)) AutoFixOutcome {
	sym := strings.ToLower(strings.TrimSpace(symptom))
	if sym == "" {
		sym = "full"
	}
	outcome := AutoFixOutcome{
		Symptom: sym,
		Steps:   make([]FixStepResult, 0, 6),
	}
	emit := func(st FixStepResult) {
		outcome.Steps = append(outcome.Steps, st)
		if onStep != nil {
			onStep(st)
		}
	}
	if ops == nil {
		return outcome
	}

	origMode, origProfile, origRegion, origApplySys, origRunning, origPort, availRegions, extDesync := ops.SnapshotState()
	origProfNorm := strings.ToLower(strings.TrimSpace(origProfile))
	isBackupOrig := origProfNorm == "ip-bypass" || origProfNorm == "stealth"
	matrixClass := ""
	updateMatrix := func(r CausalReport) {
		if mc := strings.ToUpper(strings.TrimSpace(r.DiagMatrixClass)); mc != "" {
			matrixClass = mc
		}
	}

	// Step 1: Deterministic OS/hygiene repairs (never rolled back once fixed).
	t0 := time.Now()
	if strings.EqualFold(origMode, "tun") && strings.TrimSpace(extDesync) != "" {
		_ = ops.SwitchToPACAndSave()
	}
	if !origApplySys {
		_ = ops.EnableApplySystemProxy()
	}
	if !origRunning {
		if err := ops.StartEngine(ctx); err != nil {
			emit(FixStepResult{ID: "hygiene", Title: "Запуск обхода и Smart PAC", Status: "fail", Detail: err.Error(), DurationMs: time.Since(t0).Milliseconds()})
		} else {
			emit(FixStepResult{ID: "hygiene", Title: "Запуск обхода и Smart PAC", Status: "ok", Detail: "Локальный прокси и PAC запущены", DurationMs: time.Since(t0).Milliseconds()})
		}
	} else {
		if origPort != 17890 {
			_ = ops.ReclaimPrimaryPortIfFree(ctx)
		}
		if err := ops.ForceReapplySystemProxy(); err != nil {
			emit(FixStepResult{ID: "hygiene", Title: "Проверка реестра PAC и AG_LS_PROXY", Status: "fail", Detail: err.Error(), DurationMs: time.Since(t0).Milliseconds()})
		} else {
			emit(FixStepResult{ID: "hygiene", Title: "Проверка реестра PAC и AG_LS_PROXY", Status: "ok", Detail: "Реестр Windows и AG_LS_PROXY обновлены", DurationMs: time.Since(t0).Milliseconds()})
		}
	}

	rep := ops.RunCheck(ctx, sym)
	updateMatrix(rep)
	if reportHealthyForSymptom(rep, sym) {
		outcome.Fixed = true
		outcome.FinalReport = rep
		return outcome
	}
	// If all probed tunnel services are healthy and only manual/IDE-relaunch warnings remain
	// (e.g. CAUSE_IDE_LAUNCHED_BEFORE_TUNNEL on "antigravity"/"full"), do not churn profiles/regions.
	if len(rep.Services) > 0 && allServicesOK(rep.Services) && hasOnlyAdvisoryWarnings(rep) {
		outcome.Fixed = false
		outcome.FinalReport = rep
		return outcome
	}

	// Step 1b: If the pinned StickyRegion is absent from the active manifest's available regions,
	// reset it to "auto" before transport trials so reconnect/profile probes are not blocked by
	// ErrRegionUnavailable ("region XX unavailable").
	if staleReg := strings.ToUpper(strings.TrimSpace(origRegion)); staleReg != "" && staleReg != "AUTO" && len(availRegions) > 0 && !containsRegionCode(availRegions, staleReg) {
		tr := time.Now()
		title := fmt.Sprintf("Сброс недоступного региона (%s → Авто)", staleReg)
		if err := ops.TrySwitchRegion(ctx, "auto", false, true); err != nil {
			emit(FixStepResult{ID: "reset_stale_region", Title: title, Status: "fail", Detail: err.Error(), DurationMs: time.Since(tr).Milliseconds()})
		} else {
			origRegion = "auto"
			emit(FixStepResult{ID: "reset_stale_region", Title: title, Status: "ok", Detail: "Регион отсутствует в манифесте; переключено на Авто", DurationMs: time.Since(tr).Milliseconds()})
			rep = ops.RunCheck(ctx, sym)
			updateMatrix(rep)
			if reportHealthyForSymptom(rep, sym) {
				outcome.Fixed = true
				outcome.FinalReport = rep
				return outcome
			}
		}
	}

	// If geo-block 403 happened, prioritize region switch over transport escalation; otherwise start with cache flush + recovery.
	has403 := hasRootCause(rep, "CAUSE_AI_GEOBLOCK_403")
	triedEphemeral := false
	switchedProfile := false
	switchedRegion := false
	curTrialProfile := ""
	triedAutoFirst := false

	if !has403 {
		ops.ClearNegativeCaches()

		// When recovering from a backup profile ("ip-bypass"/"stealth") and Direct-NL is not proven 16KB-clamped,
		// test "auto" (Phantom-TLS) FIRST so Step 2 reconnect on origProfile never exits early leaving the user trapped.
		if isBackupOrig && matrixClass != "FOREIGN_ASN_16KB" {
			triedAutoFirst = true
			ts := time.Now()
			title := "Проба профиля «Авто» (Phantom-TLS)"
			if err := ops.TrySwitchProfile(ctx, "auto", false); err != nil {
				emit(FixStepResult{ID: "prof_auto", Title: title, Status: "fail", Detail: err.Error(), DurationMs: time.Since(ts).Milliseconds()})
			} else {
				triedEphemeral = true
				switchedProfile = true
				curTrialProfile = "auto"
				rep = ops.RunCheck(ctx, sym)
				updateMatrix(rep)
				if reportHealthyForSymptom(rep, sym) {
					ops.CommitProfileAndRegion("auto", origRegion)
					emit(FixStepResult{ID: "prof_auto", Title: title, Status: "ok", Detail: "Сработал и закреплён в настройках", DurationMs: time.Since(ts).Milliseconds()})
					outcome.Fixed = true
					outcome.FinalReport = rep
					return outcome
				}
				emit(FixStepResult{ID: "prof_auto", Title: title, Status: "skip", Detail: "Не улучшил проверку цели", DurationMs: time.Since(ts).Milliseconds()})
				if hasRootCause(rep, "CAUSE_AI_GEOBLOCK_403") {
					has403 = true
				}
			}
		}

		// Step 2: Resuscitate session & purge stale negative caches for current network.
		if !has403 {
			t1 := time.Now()
			if err := ops.ReconnectSession(ctx); err != nil {
				emit(FixStepResult{ID: "reconnect", Title: "Сброс кэшей и реконнект PWP-5", Status: "fail", Detail: err.Error(), DurationMs: time.Since(t1).Milliseconds()})
			} else {
				curTrialProfile = origProfile
				emit(FixStepResult{ID: "reconnect", Title: "Сброс кэшей и реконнект PWP-5", Status: "ok", Detail: "Кэш очищен, сессия обновлена", DurationMs: time.Since(t1).Milliseconds()})
			}
			rep = ops.RunCheck(ctx, sym)
			updateMatrix(rep)
			if reportHealthyForSymptom(rep, sym) {
				if switchedProfile {
					ops.CommitProfileAndRegion(origProfile, origRegion)
				}
				outcome.Fixed = true
				outcome.FinalReport = rep
				return outcome
			}
			if hasRootCause(rep, "CAUSE_AI_GEOBLOCK_403") {
				has403 = true
			}
		}

		// Step 3: Ephemeral zero-drop transport profile escalation (commit ONLY if verified!).
		if !has403 {
			escalationOrder := []struct {
				profile string
				title   string
			}{
				{"auto", "Проба профиля «Авто» (Phantom-TLS)"},
				{"stealth", "Проба профиля «Анти-16КБ» (Hydra-16)"},
				{"ip-bypass", "Проба профиля «Резерв CF» (Cloudflare)"},
			}
			for _, cand := range escalationOrder {
				if strings.EqualFold(origProfile, cand.profile) || (origProfNorm == "" && cand.profile == "auto") {
					continue
				}
				if cand.profile == "auto" && (triedAutoFirst || matrixClass == "FOREIGN_ASN_16KB") {
					continue
				}
				if cand.profile == "ip-bypass" && matrixClass == "CF_ONLY_16KB" {
					emit(FixStepResult{ID: "prof_ip-bypass", Title: cand.title, Status: "skip", Detail: "Пропущено: Cloudflare ограничен 16 КБ ТСПУ"})
					continue
				}
				ts := time.Now()
				if err := ops.TrySwitchProfile(ctx, cand.profile, false); err != nil {
					emit(FixStepResult{ID: "prof_" + cand.profile, Title: cand.title, Status: "fail", Detail: err.Error(), DurationMs: time.Since(ts).Milliseconds()})
					continue
				}
				triedEphemeral = true
				switchedProfile = true
				curTrialProfile = cand.profile
				rep = ops.RunCheck(ctx, sym)
				updateMatrix(rep)
				if reportHealthyForSymptom(rep, sym) {
					ops.CommitProfileAndRegion(cand.profile, origRegion)
					emit(FixStepResult{ID: "prof_" + cand.profile, Title: cand.title, Status: "ok", Detail: "Сработал и закреплён в настройках", DurationMs: time.Since(ts).Milliseconds()})
					outcome.Fixed = true
					outcome.FinalReport = rep
					return outcome
				}
				emit(FixStepResult{ID: "prof_" + cand.profile, Title: cand.title, Status: "skip", Detail: "Не улучшил проверку цели", DurationMs: time.Since(ts).Milliseconds()})
				if hasRootCause(rep, "CAUSE_AI_GEOBLOCK_403") {
					has403 = true
					break
				}
			}
		}
	}

	// Step 4: Ephemeral region trial (Hard Cut) when 403 geo-block is present.
	if has403 || sym == "ai" || sym == "antigravity" {
		for _, reg := range availRegions {
			up := strings.ToUpper(strings.TrimSpace(reg))
			if up == "" || up == "AUTO" || strings.EqualFold(up, origRegion) {
				continue
			}
			tr := time.Now()
			title := fmt.Sprintf("Проба страны выхода (%s)", up)
			if err := ops.TrySwitchRegion(ctx, up, true, false); err != nil {
				emit(FixStepResult{ID: "reg_" + up, Title: title, Status: "fail", Detail: err.Error(), DurationMs: time.Since(tr).Milliseconds()})
				continue
			}
			triedEphemeral = true
			switchedRegion = true
			rep = ops.RunCheck(ctx, sym)
			if reportHealthyForSymptom(rep, sym) {
				commitProf := origProfile
				if switchedProfile && curTrialProfile != "" && !strings.EqualFold(curTrialProfile, origProfile) {
					// Restore origProfile and re-verify (origProfile, up); if it regresses, restore curTrialProfile and commit (curTrialProfile, up).
					if err := ops.TrySwitchProfile(ctx, origProfile, true); err == nil {
						recheck := ops.RunCheck(ctx, sym)
						if reportHealthyForSymptom(recheck, sym) {
							rep = recheck
						} else {
							if rErr := ops.TrySwitchProfile(ctx, curTrialProfile, false); rErr != nil {
								emit(FixStepResult{ID: "reg_" + up, Title: title, Status: "fail", Detail: rErr.Error(), DurationMs: time.Since(tr).Milliseconds()})
								continue
							}
							recheckTrial := ops.RunCheck(ctx, sym)
							if !reportHealthyForSymptom(recheckTrial, sym) {
								emit(FixStepResult{ID: "reg_" + up, Title: title, Status: "skip", Detail: "Не удалось подтвердить итоговый профиль", DurationMs: time.Since(tr).Milliseconds()})
								continue
							}
							rep = recheckTrial
							commitProf = curTrialProfile
						}
					} else {
						commitProf = curTrialProfile
					}
				}
				ops.CommitProfileAndRegion(commitProf, up)
				emit(FixStepResult{ID: "reg_" + up, Title: title, Status: "ok", Detail: fmt.Sprintf("Регион %s прошёл проверку", up), DurationMs: time.Since(tr).Milliseconds()})
				outcome.Fixed = true
				outcome.FinalReport = rep
				return outcome
			}
			emit(FixStepResult{ID: "reg_" + up, Title: title, Status: "skip", Detail: "Тоже недоступен", DurationMs: time.Since(tr).Milliseconds()})
		}
	}

	// Step 5: Safe Rollback of ephemeral profile/region trials (only when an ephemeral switch actually occurred).
	if triedEphemeral {
		rbStart := time.Now()
		if switchedProfile {
			rbProfCtx, rbProfCancel := context.WithTimeout(context.Background(), 4*time.Second)
			_ = ops.TrySwitchProfile(rbProfCtx, origProfile, true)
			rbProfCancel()
		}
		if switchedRegion {
			rbRegCtx, rbRegCancel := context.WithTimeout(context.Background(), 4*time.Second)
			_ = ops.TrySwitchRegion(rbRegCtx, origRegion, false, true)
			rbRegCancel()
		}
		outcome.RolledBack = true
		emit(FixStepResult{ID: "rollback", Title: "Безопасный откат пробных изменений", Status: "ok", Detail: fmt.Sprintf("Восстановлен профиль %s / регион %s", nonEmptyStr(origProfile, "auto"), nonEmptyStr(origRegion, "auto")), DurationMs: time.Since(rbStart).Milliseconds()})
		rep = ops.RunCheck(ctx, sym)
	}
	outcome.FinalReport = rep
	outcome.Fixed = reportHealthyForSymptom(rep, sym)
	return outcome
}

func containsRegionCode(avail []string, code string) bool {
	target := strings.ToUpper(strings.TrimSpace(code))
	for _, r := range avail {
		if strings.ToUpper(strings.TrimSpace(r)) == target {
			return true
		}
	}
	return false
}
