package diag

import (
	"fmt"
	"runtime"
	"strings"
	"time"

	"pixeltunnel-v4/internal/core"
)

// RootCause describes one ranked cause detected during causal evaluation.
type RootCause struct {
	ID       string `json:"id"`
	Severity string `json:"severity"` // "ok" | "warn" | "critical"
	Headline string `json:"headline"`
}

// NodeStatus represents one step in the 5-node diagnostic scanner.
type NodeStatus struct {
	ID        string `json:"id"`
	Label     string `json:"label"`
	State     string `json:"state"` // "idle" | "ok" | "warn" | "fail"
	LatencyMs int64  `json:"latency_ms"`
	Summary   string `json:"summary"`
}

// AdviceCard describes an actionable remediation card in Russian with an optional 1-click Action.
type AdviceCard struct {
	ID          string `json:"id"`
	Severity    string `json:"severity,omitempty"` // "critical" | "warn" | "info"
	Title       string `json:"title"`
	Detail      string `json:"detail"`
	ButtonLabel string `json:"button_label,omitempty"`
	Action      string `json:"action,omitempty"`
	External    bool   `json:"external,omitempty"`
}

// ServiceCheck describes a single upstream service reachability check through the proxy.
type ServiceCheck struct {
	Name         string `json:"name"`
	Host         string `json:"host"`
	OK           bool   `json:"ok"`
	Status       int    `json:"status"`
	LatencyMs    int64  `json:"latency_ms"`
	GeoBlock     bool   `json:"geo_block,omitempty"`
	RateLimited  bool   `json:"rate_limited,omitempty"`
	WAFChallenge bool   `json:"waf_challenge,omitempty"`
	Detail       string `json:"detail"`
}

// CausalReport is the Diagnostics output across all 5 chain nodes, root causes, and actionable advice.
type CausalReport struct {
	RootCauseID     string            `json:"root_cause_id"`
	RootCauses      []RootCause       `json:"root_causes,omitempty"`
	Symptom         string            `json:"symptom,omitempty"`
	DiagMatrixClass string            `json:"diag_matrix_class,omitempty"`
	Severity        string            `json:"severity"` // "ok" | "warn" | "critical"
	Headline        string            `json:"headline"`
	Explanation     string            `json:"explanation"`
	Actions         []AdviceCard      `json:"actions"`
	Nodes           []NodeStatus      `json:"nodes"`
	Services        []ServiceCheck    `json:"services,omitempty"`
	SystemInfo      map[string]string `json:"system_info,omitempty"`
	GeneratedAt     string            `json:"generated_at"`
	PlainReport     string            `json:"plain_report"`
}

// AntigravityLogSummary holds strictly zero-secrets, allowlisted diagnostic signals
// parsed from recent Antigravity IDE logs (language_server.log and main.log).
type AntigravityLogSummary struct {
	IneligibleTiers       int
	AppVersion            string // semver from main.log "Starting app (vX.Y.Z)"
	LSVersion             string // semver from language_server.log "Language server version: X.Y.Z"
	PendingUpdateVersion  string // semver from [AutoUpdater] Update available/downloaded (cleared if current >= pending or Up to date)
	UpdateDownloaded      bool
	AuthOutcome           string // whitelisted: "ok" | "error" | "cancelled" | ""
	AuthPlanResolution    string // whitelisted ident e.g. "no_plans", "single_plan"
	AuthAccountKind       string // whitelisted ident e.g. "consumer", "business", "workspace"
	AuthErrorKind         string // whitelisted ident e.g. "licenxe_required", "license_required"
	AuthErrorStage        string // whitelisted ident e.g. "validate"
	AuthFailureKind       string // whitelisted ident e.g. "licenxe_required"
	AuthLastStep          string // whitelisted ident e.g. "code_exchanged"
	AuthLoopbackConn      string // whitelisted ident e.g. "callback_hit"
	AuthLoadCodeAssistMs  int    // 0..600000
	PlansObserved         bool
	PlansListed           int    // 0..1000 (valid only when PlansObserved)
	PersonalLookupStatus  string // uppercase enum, PLAN_SOURCE_STATUS_ prefix stripped (e.g. "OK")
	BusinessLookupStatus  string // uppercase enum, PLAN_SOURCE_STATUS_ prefix stripped (e.g. "OK")
	PlansRefusal          string // "" if empty; uppercase enum if ^[A-Z][A-Z0-9_]{1,32}$; else literal "redacted"
	PlansWorkspace        bool
	PlansPreserveFreeTier bool
	NoPlansDetected       bool // true ONLY if latest fresh session ended in no_plans / license_required / licenxe_required
}

// SignalSnapshot captures raw probe observations for deterministic causal evaluation.
type SignalSnapshot struct {
	Symptom                   string
	InternetReachable         bool
	NetLatencyMs              int64
	CaptivePortalDetected     bool
	ForeignTUNActive          bool
	ForeignTUNName            string
	PACReachable              bool
	PACLatencyMs              int64
	PACPort                   int
	SOCKSPort                 int
	EngineState               string // "disconnected" | "connecting" | "preview" | "connected" | "error"
	ActiveTransport           string
	ActiveRegion              string
	AvailableRegions          []string
	ClockSkewWarning          bool
	ClockOffsetSec            int64
	TSPU16KBSuspected         bool
	Clamped16KB               bool
	DiagMatrixClass           string
	DPIStrategy               string
	AIReachable               bool
	AILatencyMs               int64
	AIProbeSummary            string
	AIGeoBlocked              bool
	GoogleGeoBlocked          bool
	GoogleGeoCountry          string
	GoogleGeoErr              string
	GoogleTermsDirectBypassed bool
	GoogleTermsDirectRule     string
	GoogleGeoUnverifiedTUN    bool
	AIPulseDegraded           bool
	IneligibleTiers           int
	AGLog                     AntigravityLogSummary
	ApplySystemProxy          bool
	Mode                      string
	Profile                   string
	ExternalDesyncTool        string
	SystemAutoConfigURL       string
	ProxyEnable               uint32
	ProxyServer               string
	ManualProxyConflict       bool
	AGLSProxyEnv              string
	PACMismatch               bool
	AGEnvMissing              bool
	TUNZapretConflict         bool
	TUNActive                 bool
	TUNAdapterName            string
	TUNAdapterUp              bool
	TUNProbeRan               bool
	TUNLastError              string
	TUNWFPActive              bool
	TUNWFPError               string
	TUNIPv6SinkholeActive     bool
	TUNPhysIfIndex            uint32
	FailClosedRegion          bool
	LastRegionError           string
	LastConnectError          string
	CertPinMismatch           bool
	ConflictingProxyApps      []string
	RateLimitedOnly           bool
	WAFChallengeOnly          bool
	IsElevated                bool
	TUNDirectIP               string
	TUNDirectIPLatMs          int64
	TUNDirectIPErr            string
	IPv6LeakDetected          bool
	Port17890Owner            string
	HostsAnomalies            []string
	AVMitmIssuer              string
	IDELeakedCount            int
	IDELeakedProc             string
	IDELeakedProcPath         string
	LeakedAIApps              []string
	WSLBridgeEnabled          bool
	WSLBridgeIP               string
	WSLNetworkingMode         string
	WSLAutoProxy              bool
	TelegramSOCKSOK           bool
	TelegramSOCKSChecked      bool
	AntigravityFailed         bool
	SiteHost                  string
	SiteInProxy               bool
	SiteFailed                bool
	Services                  []ServiceCheck
}

func firstAlternativeRegion(active string, avail []string) string {
	act := strings.ToUpper(strings.TrimSpace(active))
	for _, r := range avail {
		up := strings.ToUpper(strings.TrimSpace(r))
		if up != "" && up != "AUTO" && up != act {
			return up
		}
	}
	if act == "FI" {
		return "NL"
	}
	return "FI"
}

// EvaluateCausality computes ordered RootCauses, primary root cause, 5-node status, and AdviceCards.
func EvaluateCausality(s SignalSnapshot) CausalReport {
	nodes := []NodeStatus{
		buildNetNode(s),
		buildTransportNode(s),
		buildRouteNode(s),
		buildAccountHygieneNode(s),
		buildAINode(s),
	}

	pacReg := RedactSensitiveURL(strings.TrimSpace(s.SystemAutoConfigURL))
	if pacReg == "" {
		pacReg = "не задан"
	}
	agEnv := RedactSensitiveURL(strings.TrimSpace(s.AGLSProxyEnv))
	if agEnv == "" {
		agEnv = "не задан"
	}
	desync := strings.TrimSpace(s.ExternalDesyncTool)
	if desync == "" {
		desync = "нет"
	}
	modeStr := strings.TrimSpace(s.Mode)
	if modeStr == "" {
		modeStr = "pac"
	}
	portsStr := "не активны"
	if s.PACPort > 0 || s.SOCKSPort > 0 {
		portsStr = fmt.Sprintf("HTTP :%d / SOCKS5 :%d", s.PACPort, s.SOCKSPort)
	}
	tunAdapter := strings.TrimSpace(s.TUNAdapterName)
	if tunAdapter == "" {
		tunAdapter = "PixelTunnel v4"
	}

	prof := strings.ToLower(strings.TrimSpace(s.Profile))
	matrixClass := strings.ToUpper(strings.TrimSpace(s.DiagMatrixClass))
	ineligibleTiers := max(s.IneligibleTiers, s.AGLog.IneligibleTiers)

	sysInfo := map[string]string{
		"app_version":      core.AppVersion,
		"pac_registry":     pacReg,
		"ag_ls_proxy":      agEnv,
		"ports":            portsStr,
		"mode":             modeStr,
		"profile":          nonEmptyStr(prof, "auto"),
		"external_desync":  desync,
		"is_elevated":      fmt.Sprintf("%v", s.IsElevated),
		"tun_active":       fmt.Sprintf("%v", s.TUNActive),
		"tun_adapter":      tunAdapter,
		"clock_skew_sec":   fmt.Sprintf("%d", s.ClockOffsetSec),
		"clamped_16kb":     fmt.Sprintf("%v", s.Clamped16KB),
		"ipv6_leak":        fmt.Sprintf("%v", s.IPv6LeakDetected),
		"ineligible_tiers": fmt.Sprintf("%d", ineligibleTiers),
	}
	if len(s.ConflictingProxyApps) > 0 {
		sysInfo["conflicting_proxy_apps"] = strings.Join(s.ConflictingProxyApps, ", ")
	}
	if s.TUNActive || strings.EqualFold(s.Mode, "tun") {
		sysInfo["tun_wfp_active"] = fmt.Sprintf("%v", s.TUNWFPActive)
		sysInfo["tun_ipv6_sinkhole"] = fmt.Sprintf("%v", s.TUNIPv6SinkholeActive)
		if s.TUNPhysIfIndex > 0 {
			sysInfo["tun_phys_if_index"] = fmt.Sprintf("%d", s.TUNPhysIfIndex)
		}
	}
	if wfpErr := sanitizeSingleLineValue(s.TUNWFPError, 120); wfpErr != "" {
		sysInfo["tun_wfp_error"] = wfpErr
	}
	if s.FailClosedRegion {
		sysInfo["fail_closed_region"] = "true"
	}
	if lr := strings.TrimSpace(s.LastRegionError); lr != "" {
		sysInfo["last_region_error"] = TakeMaxRunes(lr, 120)
	}
	if lc := strings.TrimSpace(s.LastConnectError); lc != "" {
		sysInfo["last_connect_error"] = TakeMaxRunes(lc, 120)
	}
	if matrixClass != "" {
		sysInfo["diag_matrix_class"] = matrixClass
	}
	if s.Port17890Owner != "" {
		sysInfo["port_17890_owner"] = s.Port17890Owner
	}
	if s.ManualProxyConflict && s.ProxyServer != "" {
		sysInfo["manual_proxy"] = RedactSensitiveURL(s.ProxyServer)
	}
	if s.AVMitmIssuer != "" {
		sysInfo["av_mitm"] = s.AVMitmIssuer
	}
	if len(s.HostsAnomalies) > 0 {
		sysInfo["hosts_anomalies"] = strings.Join(s.HostsAnomalies, "; ")
	}
	if s.IDELeakedCount > 0 {
		sysInfo["ide_leaked_sockets"] = fmt.Sprintf("%d (%s)", s.IDELeakedCount, s.IDELeakedProc)
	}
	if len(s.LeakedAIApps) > 0 {
		sysInfo["leaked_ai_apps"] = strings.Join(s.LeakedAIApps, ", ")
	}
	wslMode := strings.ToLower(strings.TrimSpace(s.WSLNetworkingMode))
	if wslMode != "" {
		sysInfo["wsl_networking_mode"] = wslMode
		sysInfo["wsl_auto_proxy"] = fmt.Sprintf("%v", s.WSLAutoProxy)
	}
	if s.WSLBridgeEnabled {
		sysInfo["wsl_bridge_enabled"] = "true"
	}
	if wip := strings.TrimSpace(s.WSLBridgeIP); wip != "" {
		sysInfo["wsl_bridge_ip"] = wip
	}
	if s.TUNProbeRan {
		sysInfo["tun_adapter_up"] = fmt.Sprintf("%v", s.TUNAdapterUp)
	}
	if s.TUNDirectIP != "" {
		sysInfo["tun_direct_ip"] = s.TUNDirectIP
	} else if s.TUNDirectIPErr != "" {
		sysInfo["tun_direct_ip"] = "err: " + s.TUNDirectIPErr
	}
	if strings.TrimSpace(s.TUNLastError) != "" {
		sysInfo["tun_last_error"] = strings.TrimSpace(s.TUNLastError)
	}
	if gc := strings.TrimSpace(s.GoogleGeoCountry); gc != "" {
		sysInfo["google_geo_country"] = gc
	}
	if s.GoogleTermsDirectBypassed {
		sysInfo["google_geo_bypass"] = nonEmptyStr(s.GoogleTermsDirectRule, "custom_direct")
	}
	if ge := strings.TrimSpace(s.GoogleGeoErr); ge != "" {
		sysInfo["google_geo_err"] = ge
	}
	if s.GoogleGeoUnverifiedTUN {
		sysInfo["google_geo_tun_unverified"] = "true"
	}
	if v := sanitizeSingleLineValue(s.AGLog.AppVersion, 32); v != "" {
		sysInfo["ag_app_version"] = v
	}
	if v := sanitizeSingleLineValue(s.AGLog.LSVersion, 32); v != "" {
		sysInfo["ag_ls_version"] = v
	}
	if updVer := sanitizeSingleLineValue(s.AGLog.PendingUpdateVersion, 32); updVer != "" {
		sysInfo["ag_update_version"] = updVer
		if s.AGLog.UpdateDownloaded {
			sysInfo["ag_update_state"] = "downloaded"
		} else {
			sysInfo["ag_update_state"] = "available"
		}
	}
	if v := sanitizeSingleLineValue(s.AGLog.AuthOutcome, 36); v != "" {
		sysInfo["ag_auth_outcome"] = v
	}
	if v := sanitizeSingleLineValue(s.AGLog.AuthPlanResolution, 36); v != "" {
		sysInfo["ag_auth_plan_resolution"] = v
	}
	if v := sanitizeSingleLineValue(s.AGLog.AuthAccountKind, 36); v != "" {
		sysInfo["ag_auth_account_kind"] = v
	}
	if v := sanitizeSingleLineValue(s.AGLog.AuthErrorKind, 36); v != "" {
		sysInfo["ag_auth_error_kind"] = v
	}
	if v := sanitizeSingleLineValue(s.AGLog.AuthErrorStage, 36); v != "" {
		sysInfo["ag_auth_error_stage"] = v
	}
	if v := sanitizeSingleLineValue(s.AGLog.AuthFailureKind, 36); v != "" {
		sysInfo["ag_auth_failure_kind"] = v
	}
	if v := sanitizeSingleLineValue(s.AGLog.AuthLastStep, 36); v != "" {
		sysInfo["ag_auth_last_step"] = v
	}
	if v := sanitizeSingleLineValue(s.AGLog.AuthLoopbackConn, 36); v != "" {
		sysInfo["ag_auth_loopback"] = v
	}
	if s.AGLog.AuthLoadCodeAssistMs > 0 {
		sysInfo["ag_auth_lca_ms"] = fmt.Sprintf("%d", s.AGLog.AuthLoadCodeAssistMs)
	}
	if s.AGLog.PlansObserved {
		sysInfo["ag_plans_listed"] = fmt.Sprintf("%d", s.AGLog.PlansListed)
		planParts := []string{fmt.Sprintf("listed=%d", s.AGLog.PlansListed)}
		if p := sanitizeSingleLineValue(s.AGLog.PersonalLookupStatus, 40); p != "" {
			planParts = append(planParts, "personal="+p)
		}
		if b := sanitizeSingleLineValue(s.AGLog.BusinessLookupStatus, 40); b != "" {
			planParts = append(planParts, "business="+b)
		}
		planParts = append(planParts,
			fmt.Sprintf("workspace=%v", s.AGLog.PlansWorkspace),
			fmt.Sprintf("preserve_free=%v", s.AGLog.PlansPreserveFreeTier),
		)
		if ref := sanitizeSingleLineValue(s.AGLog.PlansRefusal, 36); ref != "" {
			planParts = append(planParts, "refusal="+ref)
		}
		sysInfo["ag_plans_summary"] = strings.Join(planParts, " ")
	}
	if s.AGLog.NoPlansDetected {
		sysInfo["ag_no_plans"] = "true"
	}

	rep := CausalReport{
		Symptom:         s.Symptom,
		DiagMatrixClass: matrixClass,
		Severity:        "ok",
		Actions:         []AdviceCard{},
		Nodes:           nodes,
		Services:        append([]ServiceCheck(nil), s.Services...),
		SystemInfo:      sysInfo,
		GeneratedAt:     time.Now().Format("2006-01-02 15:04:05"),
	}

	var causes []RootCause
	var primaryExpl string

	addCause := func(id, sev, head, expl string, card *AdviceCard) {
		causes = append(causes, RootCause{ID: id, Severity: sev, Headline: head})
		if rep.RootCauseID == "" {
			rep.RootCauseID = id
			rep.Severity = sev
			rep.Headline = head
			primaryExpl = expl
		}
		if card != nil && len(rep.Actions) < 4 {
			dup := false
			for _, ex := range rep.Actions {
				if ex.ID == card.ID {
					dup = true
					break
				}
			}
			if !dup {
				rep.Actions = append(rep.Actions, *card)
			}
		}
	}

	isDisconnected := s.EngineState == "disconnected"
	altRegion := firstAlternativeRegion(s.ActiveRegion, s.AvailableRegions)

	if s.CaptivePortalDetected {
		addCause("CAUSE_CAPTIVE_PORTAL", "critical",
			"Сеть требует авторизации (Wi-Fi портал)",
			"Публичный Wi-Fi перехватывает HTTP-запросы и просит вход на странице провайдера. Откройте браузер и пройдите авторизацию сети.",
			&AdviceCard{
				ID:       "captive_portal",
				Severity: "critical",
				Title:    "Авторизуйтесь в Wi-Fi сети",
				Detail:   "Откройте любую страницу без HTTPS (например http://neverssl.com) и подтвердите доступ.",
				External: true,
			})
	}
	if !s.InternetReachable {
		addCause("CAUSE_NO_INTERNET", "critical",
			"Нет базового доступа в сеть",
			"Локальный сетевой интерфейс не отвечает. Проверьте Wi-Fi/кабель или сторонние файрволы до запуска обхода.",
			&AdviceCard{
				ID:       "check_nic",
				Severity: "critical",
				Title:    "Проверьте подключение к интернету",
				Detail:   "Убедитесь, что открываются .ru сайты без прокси, затем повторите проверку.",
				External: true,
			})
	}
	if s.ForeignTUNActive {
		addCause("CAUSE_FOREIGN_TUN", "warn",
			fmt.Sprintf("Обнаружен сторонний TUN-адаптер (%s)", s.ForeignTUNName),
			"Другой VPN или системный перехватчик маршрутизирует трафик в свой интерфейс и может конфликтовать с обходом.",
			&AdviceCard{
				ID:          "disable_foreign_vpn",
				Severity:    "warn",
				Title:       "Закройте сторонний VPN или перейдите на PAC",
				Detail:      fmt.Sprintf("Адаптер %s может перехватывать трафик мимо PixelTunnel.", s.ForeignTUNName),
				ButtonLabel: "Режим PAC",
				Action:      "mode_pac",
			})
	}
	if s.ClockSkewWarning {
		addCause("CAUSE_CLOCK_SKEW", "critical",
			fmt.Sprintf("Сбиты часы Windows (%+d сек)", s.ClockOffsetSec),
			"Окно рукопожатия PWP-5 — 90 секунд. При расхождении часов токен сессии отклоняется сервером.",
			&AdviceCard{
				ID:          "sync_clock",
				Severity:    "critical",
				Title:       "Синхронизируйте системное время",
				Detail:      "Параметры Windows → Время и язык → Синхронизировать сейчас.",
				ButtonLabel: "Время Windows",
				Action:      "open_win_time",
			})
	}
	if s.ManualProxyConflict {
		addCause("CAUSE_MANUAL_PROXY_CONFLICT", "critical",
			"В Windows включён ручной прокси",
			fmt.Sprintf("ProxyEnable=1 (%s) перекрывает Smart PAC — приложения стучатся в сторонний или мёртвый прокси.", RedactSensitiveURL(s.ProxyServer)),
			&AdviceCard{
				ID:          "fix_manual_proxy",
				Severity:    "critical",
				Title:       "Сбросить ручной прокси Windows",
				Detail:      "«Починить автоматически» переключит Windows на чистый Smart PAC v4.",
				ButtonLabel: "Починить",
				Action:      "autofix",
			})
	}
	if !s.PACReachable && !isDisconnected {
		addCause("CAUSE_PAC_UNREACHABLE", "critical",
			"Локальный Smart PAC сервер не отвечает",
			fmt.Sprintf("Порт 127.0.0.1:%d недоступен. Перезапустите обход или проверьте порт.", s.PACPort),
			&AdviceCard{
				ID:          "restart_pac",
				Severity:    "critical",
				Title:       "Перезапустить контур обхода",
				Detail:      "Перепривяжет локальные порты 127.0.0.1 и восстановит PAC.",
				ButtonLabel: "Починить",
				Action:      "autofix",
			})
	}
	if s.PACMismatch {
		addCause("CAUSE_PAC_MISMATCH", "critical",
			"Системный прокси Windows смотрит не на порт v4",
			fmt.Sprintf("В реестре прописано %q вместо 127.0.0.1:%d — браузеры и IDE идут мимо обхода.", pacReg, s.PACPort),
			&AdviceCard{
				ID:          "fix_pac_reg",
				Severity:    "critical",
				Title:       "Переприменить системный Smart PAC",
				Detail:      "Обновит AutoConfigURL в реестре на активный порт v4.",
				ButtonLabel: "Починить",
				Action:      "autofix",
			})
	}
	if s.TUNZapretConflict {
		addCause("CAUSE_TUN_ZAPRET_CONFLICT", "warn",
			fmt.Sprintf("Конфликт режима TUN с %s", s.ExternalDesyncTool),
			"TUN перехватывает пакеты в виртуальный адаптер мимо zapret — сайты и YouTube могут зависать. Перейдите на Smart PAC + SOCKS5 для Telegram.",
			&AdviceCard{
				ID:          "disable_tun_zapret",
				Severity:    "warn",
				Title:       "Переключитесь на Smart PAC",
				Detail:      "Smart PAC не конфликтует с zapret и включает обход точечно для AI и IDE.",
				ButtonLabel: "Включить PAC",
				Action:      "mode_pac",
			})
	}
	if strings.EqualFold(s.Mode, "tun") && !isDisconnected && !s.TUNActive && !s.IsElevated {
		addCause("CAUSE_TUN_ADMIN_REQUIRED", "critical",
			"Режим TUN не запущен: требуются права Администратора",
			"Драйвер Wintun не может создать адаптер без UAC-элевации. Запустите от имени Администратора или верните Smart PAC.",
			&AdviceCard{
				ID:          "elevate_tun_uac",
				Severity:    "critical",
				Title:       "Запросить права Администратора (UAC)",
				Detail:      "Либо перейдите на Smart PAC, которому права Администратора не нужны.",
				ButtonLabel: "Запросить UAC",
				Action:      "elevate_tun",
			})
	}
	if strings.EqualFold(s.Mode, "tun") && !isDisconnected && !s.TUNActive && s.IsElevated {
		expl := fmt.Sprintf("Адаптер %s не активен, хотя выбран режим TUN.", tunAdapter)
		if strings.TrimSpace(s.TUNLastError) != "" {
			expl = fmt.Sprintf("Адаптер %s не поднялся: %s.", tunAdapter, strings.TrimSpace(s.TUNLastError))
		}
		addCause("CAUSE_TUN_INACTIVE", "critical",
			"Системный TUN-адаптер Wintun не активен",
			expl,
			&AdviceCard{
				ID:          "restart_tun",
				Severity:    "critical",
				Title:       "Переключиться на Smart PAC или починить TUN",
				Detail:      "Проверьте, не блокирует ли антивирус драйвер wintun.dll.",
				ButtonLabel: "Починить",
				Action:      "autofix",
			})
	}
	if strings.EqualFold(s.Mode, "tun") && !isDisconnected && s.TUNActive && s.TUNProbeRan && !s.TUNAdapterUp {
		addCause("CAUSE_TUN_ADAPTER_DOWN", "critical",
			fmt.Sprintf("Сетевой интерфейс %s не поднят в Windows", tunAdapter),
			"Ядро считает TUN включённым, но ОС не видит интерфейс UP. Перезапустите обход.",
			&AdviceCard{
				ID:          "restart_tun_adapter",
				Severity:    "critical",
				Title:       "Перезапустить адаптер TUN",
				Detail:      "Сбросит и пересоздаст виртуальный интерфейс Wintun.",
				ButtonLabel: "Починить",
				Action:      "autofix",
			})
	}
	if s.FailClosedRegion && strings.TrimSpace(s.LastRegionError) != "" && !isDisconnected {
		addCause("CAUSE_FAIL_CLOSED_REGION", "critical",
			fmt.Sprintf("Строгий регион %s недоступен", nonEmptyStr(s.ActiveRegion, "")),
			"Включён строгий режим региона, но его серверы сейчас не отвечают. Переключите на Автовыбор, чтобы вернуть связь.",
			&AdviceCard{
				ID:          "relax_fail_closed_diag",
				Severity:    "critical",
				Title:       "Включить автовыбор страны",
				Detail:      "Снимет жёсткую привязку к недоступному региону и переподключится к рабочему серверу.",
				ButtonLabel: "Автовыбор",
				Action:      "relax_fail_closed",
			})
	}
	servicesAllOK := len(s.Services) > 0 && allServicesOK(s.Services)
	if (s.CertPinMismatch || matrixClass == "CERT_PIN_MISMATCH") && !isDisconnected && !servicesAllOK {
		addCause("CAUSE_CERT_PIN_MISMATCH", "critical",
			"Не совпал сертификат узла",
			"SPKI-пин сервера не совпадает с манифестом. Обновите список серверов или запустите автопочинку.",
			&AdviceCard{
				ID:          "cert_pin_autofix",
				Severity:    "critical",
				Title:       "Обновить конфигурацию серверов",
				Detail:      "Переподключит сессию и проверит актуальные ключи узлов.",
				ButtonLabel: "Починить",
				Action:      "autofix",
			})
	}
	if strings.TrimSpace(s.TUNWFPError) != "" && s.TUNActive {
		addCause("CAUSE_TUN_WFP_ERROR", "warn",
			"Защита DNS (WFP) не активирована",
			"Не удалось включить фильтр утечек DNS Windows. Трафик может идти через системный DNS провайдера.",
			&AdviceCard{
				ID:          "tun_wfp_pac",
				Severity:    "warn",
				Title:       "Переключиться на Smart PAC",
				Detail:      "Smart PAC работает без драйвера WFP и защищает AI-запросы на уровне прокси.",
				ButtonLabel: "Режим PAC",
				Action:      "mode_pac",
			})
	}
	if strings.TrimSpace(s.Port17890Owner) != "" && !s.PACReachable && !isDisconnected {
		addCause("CAUSE_PORT_17890_OCCUPIED", "warn",
			fmt.Sprintf("Порт 17890 занят (%s)", s.Port17890Owner),
			"Другая программа заняла основной порт локального прокси. Закройте её или нажмите «Починить».",
			&AdviceCard{
				ID:          "port_17890_autofix",
				Severity:    "warn",
				Title:       "Освободить или сменить порт",
				Detail:      "Перезапустит локальный прокси на свободном порту и обновит настройки Windows.",
				ButtonLabel: "Починить",
				Action:      "autofix",
			})
	}
	if s.IPv6LeakDetected && s.TUNActive {
		expl := "Провайдер выдаёт рабочий IPv6, но TUN перехватывает только IPv4 — браузер может ходить напрямую в РФ по AAAA."
		if s.GoogleGeoUnverifiedTUN && strings.TrimSpace(s.GoogleGeoCountry) != "" {
			expl = fmt.Sprintf("HTTP-прокси видит %s, но из-за утечки IPv6 трафик TUN может идти напрямую в РФ. Перейдите на Smart PAC или отключите IPv6.", strings.TrimSpace(s.GoogleGeoCountry))
		}
		addCause("CAUSE_TUN_IPV6_LEAK", "warn",
			"Обнаружена утечка IPv6 мимо TUN",
			expl,
			&AdviceCard{
				ID:          "tun_ipv6_pac",
				Severity:    "warn",
				Title:       "Перейти на Smart PAC или отключить IPv6",
				Detail:      "Smart PAC перехватывает домены целиком (включая AAAA-резолв на узле выхода).",
				ButtonLabel: "Режим PAC",
				Action:      "mode_pac",
			})
	} else if s.GoogleGeoUnverifiedTUN && !isDisconnected {
		addCause("CAUSE_TUN_GEO_UNVERIFIED", "warn",
			"Геолокация TUN не подтверждена",
			fmt.Sprintf("HTTP-прокси видит %s, но TUN-интерфейс неактивен — реальный трафик в режиме TUN не защищён.", nonEmptyStr(s.GoogleGeoCountry, "чистый регион")),
			&AdviceCard{
				ID:          "tun_geo_unverified",
				Severity:    "warn",
				Title:       "Перейти на Smart PAC или починить TUN",
				Detail:      "Проверка Google Terms прошла только через HTTP-прокси, а не через Wintun TUN.",
				ButtonLabel: "Режим PAC",
				Action:      "mode_pac",
			})
	}
	if s.AVMitmIssuer != "" || matrixClass == "AV_SSL_MITM" {
		mitmSev := "warn"
		if matrixClass == "AV_SSL_MITM" || strings.Contains(strings.ToLower(s.LastConnectError), "ssl interception") || s.AVMitmIssuer == "Untrusted CA" || s.AVMitmIssuer == "TLS MITM (mux)" {
			mitmSev = "critical"
		}
		issuerLbl := nonEmptyStr(s.AVMitmIssuer, "SSL MITM")
		addCause("CAUSE_AV_SSL_MITM", mitmSev,
			fmt.Sprintf("HTTPS-проверка антивируса (%s)", issuerLbl),
			"Антивирус подменяет TLS-сертификаты и может ломать uTLS/handshake. Добавьте папку PixelTunnel v4 в исключения.",
			&AdviceCard{
				ID:          "av_exclude_exe",
				Severity:    mitmSev,
				Title:       "Добавьте .exe в исключения антивируса",
				Detail:      "Откройте расположение PixelTunnel_v4.exe и добавьте его в доверенные программы.",
				ButtonLabel: "Открыть папку",
				Action:      "reveal_exe",
				External:    true,
			})
	}
	if len(s.HostsAnomalies) > 0 {
		addCause("CAUSE_HOSTS_OVERRIDE", "warn",
			"Переопределение AI-доменов в файле hosts",
			fmt.Sprintf("В System32\\drivers\\etc\\hosts найдены записи (%d) для AI/IDE доменов — они обходят Smart PAC.", len(s.HostsAnomalies)),
			&AdviceCard{
				ID:          "hosts_check",
				Severity:    "warn",
				Title:       "Очистите лишние записи в файле hosts",
				Detail:      "Откройте папку etc и удалите устаревшие IP для googleapis.com/anthropic.com/openai.com.",
				ButtonLabel: "Папка hosts",
				Action:      "open_hosts_dir",
				External:    true,
			})
	}
	if s.AGEnvMissing {
		addCause("CAUSE_AG_ENV_MISSING", "warn",
			"Antigravity IDE не привязан к локальному прокси (AG_LS_PROXY)",
			"Переменная AG_LS_PROXY не указывает на порт v4. Нажмите «Рестарт IDE» для записи прокси и перезапуска Antigravity.",
			&AdviceCard{
				ID:          "restart_ag_proxy",
				Severity:    "warn",
				Title:       "Привязать AG_LS_PROXY и перезапустить IDE",
				Detail:      "Перезапустит Antigravity с --disable-quic, HTTPS_PROXY/AG_LS_PROXY и обновит language_server.exe.",
				ButtonLabel: "Рестарт IDE",
				Action:      "restart_ide",
				External:    false,
			})
	}
	appendUniqueAction := func(card AdviceCard) {
		if len(rep.Actions) >= 4 {
			return
		}
		for _, ex := range rep.Actions {
			if ex.ID == card.ID {
				return
			}
		}
		rep.Actions = append(rep.Actions, card)
	}

	if shouldFlagCLILeak(s) {
		procLbl := strings.TrimSpace(s.IDELeakedProc)
		if procLbl == "" {
			procLbl = "AI CLI"
		}
		if strings.Contains(strings.ToLower(procLbl), "language_server") && isWindsurfPath(s.IDELeakedProcPath) {
			procLbl = "Windsurf (language_server)"
		}
		port := s.PACPort
		if port <= 0 {
			port = 17890
		}
		addCause("CAUSE_CLI_NEEDS_TUN", "warn",
			fmt.Sprintf("%s не поддерживает Smart PAC (%d сок.)", procLbl, s.IDELeakedCount),
			"Приложение игнорирует PAC-файл Windows и ходит в сеть напрямую с РФ IP. Включите «Точечный (TUN)» или используйте недеструктивный запуск/env без правки settings.json.",
			&AdviceCard{
				ID:          "switch_smart_tun",
				Severity:    "warn",
				Title:       "Включить Точечный (TUN)",
				Detail:      "Перехватит трафик Codex, Claude, Cursor, Windsurf и других CLI/IDE без перенаправления остального трафика ПК.",
				ButtonLabel: "Точечный TUN",
				Action:      "switch_smart_tun",
			})
		for _, kind := range leakedAIAppKinds(s) {
			switch kind {
			case "codex":
				appendUniqueAction(AdviceCard{
					ID:          "restart_codex_in_tunnel",
					Severity:    "warn",
					Title:       "Перезапустить Codex Desktop в прокси",
					Detail:      "Перезапустит Codex Desktop через локальный прокси — работает и в режиме PAC без TUN.",
					ButtonLabel: "Рестарт Codex",
					Action:      "restart_codex",
				})
			case "claude", "gemini":
				appendUniqueAction(AdviceCard{
					ID:          "copy_cli_proxy_env",
					Severity:    "warn",
					Title:       "Скопировать переменные прокси для CLI",
					Detail:      fmt.Sprintf("Скопирует HTTP_PROXY/HTTPS_PROXY=http://127.0.0.1:%d и NO_PROXY (127.0.0.1, .ru) без изменения файлов конфигурации.", port),
					ButtonLabel: "Скопировать env",
					Action:      "copy_cli_proxy_env",
				})
			case "cursor":
				appendUniqueAction(AdviceCard{
					ID:          "relaunch_cursor_proxy",
					Severity:    "warn",
					Title:       "Перезапустить Cursor с --proxy-server",
					Detail:      fmt.Sprintf("Запустит Cursor с --proxy-server=http://127.0.0.1:%d --disable-quic без правки User/settings.json.", port),
					ButtonLabel: "Рестарт Cursor",
					Action:      "relaunch_cursor",
				})
			case "windsurf":
				appendUniqueAction(AdviceCard{
					ID:          "relaunch_windsurf_proxy",
					Severity:    "warn",
					Title:       "Перезапустить Windsurf с --proxy-server",
					Detail:      fmt.Sprintf("Запустит Windsurf с --proxy-server=http://127.0.0.1:%d --disable-quic без правки User/settings.json.", port),
					ButtonLabel: "Рестарт Windsurf",
					Action:      "relaunch_windsurf",
				})
			}
		}
	} else if shouldFlagIDELeak(s) {
		procLbl := s.IDELeakedProc
		if procLbl == "" {
			procLbl = "Antigravity IDE"
		}
		addCause("CAUSE_IDE_LAUNCHED_BEFORE_TUNNEL", "warn",
			fmt.Sprintf("%s открыт в обход прокси (%d сок.)", procLbl, s.IDELeakedCount),
			"IDE запущена до включения туннеля и шлёт запросы напрямую с РФ IP. Нажмите «Рестарт IDE», чтобы перезапустить Antigravity в туннеле.",
			&AdviceCard{
				ID:          "restart_ide_in_tunnel",
				Severity:    "warn",
				Title:       fmt.Sprintf("Перезапустить %s в туннеле", procLbl),
				Detail:      "Перезапустит Antigravity с --disable-quic, HTTPS_PROXY/AG_LS_PROXY и обновит language_server.exe.",
				ButtonLabel: "Рестарт IDE",
				Action:      "restart_ide",
				External:    false,
			})
	}
	if s.GoogleTermsDirectBypassed {
		ruleLbl := nonEmptyStr(s.GoogleTermsDirectRule, "custom_direct")
		addCause("CAUSE_GOOGLE_TERMS_DIRECT_BYPASS", "warn",
			"Google идёт напрямую (custom_direct / исключения)",
			fmt.Sprintf("policies.google.com направлен в DIRECT (%s) — проверка региона и AI могут идти с РФ IP.", ruleLbl),
			&AdviceCard{
				ID:          "open_domains_direct_bypass",
				Severity:    "warn",
				Title:       "Уберите google.com из прямых исключений",
				Detail:      "Домен сейчас идёт DIRECT мимо туннеля. Проверьте custom_direct_domains и вкладку «Домены».",
				ButtonLabel: "Домены",
				Action:      "open_domains",
			})
	}
	geoBlocked := s.AIGeoBlocked || s.GoogleGeoBlocked
	if geoBlocked {
		head := fmt.Sprintf("Текущая страна (%s) получила 403 от AI", nonEmptyStr(s.ActiveRegion, "выход"))
		expl := "Сервис отклонил запрос по региону выхода (HTTP 403/451). Переключите страну выхода или запустите «Починить автоматически»."
		if s.GoogleGeoBlocked {
			countryLbl := nonEmptyStr(s.GoogleGeoCountry, "неподдерживаемый регион")
			head = fmt.Sprintf("Регион %s заблокирован Google (%s)", nonEmptyStr(s.ActiveRegion, "выход"), countryLbl)
			expl = fmt.Sprintf("Google Terms определяет выход как %s — Antigravity и AI недоступны. Смените страну выхода или запустите автопочинку.", countryLbl)
		}
		addCause("CAUSE_AI_GEOBLOCK_403", "critical",
			head,
			expl,
			&AdviceCard{
				ID:          "switch_region_403",
				Severity:    "critical",
				Title:       fmt.Sprintf("Сменить страну на %s", altRegion),
				Detail:      "Безопасно перенесёт AI-запросы на альтернативную страну выхода.",
				ButtonLabel: fmt.Sprintf("Страна %s", altRegion),
				Action:      "switch_region:" + altRegion,
			})
	}
	if s.AntigravityFailed && !isDisconnected && !geoBlocked {
		addCause("CAUSE_ANTIGRAVITY_BLOCKED", "critical",
			"Antigravity API не отвечает через обход",
			"Проверка cloudcode-pa.googleapis.com через прокси не прошла. Запустите автопочинку или переключите профиль.",
			&AdviceCard{
				ID:          "autofix_antigravity",
				Severity:    "critical",
				Title:       "Запустить замкнутую автопочинку",
				Detail:      "Проверит реестр, сбросит кэши и подберёт рабочий транспорт (Авто → Анти-16КБ → CF).",
				ButtonLabel: "Починить",
				Action:      "autofix",
			})
	}
	if s.SiteFailed && !isDisconnected {
		siteLbl := nonEmptyStr(s.SiteHost, "целевой сайт")
		if !geoBlocked {
			card := &AdviceCard{
				ID:          "site_open_domains",
				Severity:    "critical",
				Title:       "Открыть «Домены» и проверить сайт",
				Detail:      fmt.Sprintf("Проверьте %s и companion-домены (API/CDN/Auth) во вкладке «Домены».", siteLbl),
				ButtonLabel: "Домены",
				Action:      "open_domains",
			}
			expl := fmt.Sprintf("Проверка %s через локальный прокси не прошла. Проверьте домен и его companion-зависимости во вкладке «Домены».", siteLbl)
			if s.SiteHost != "" && !s.SiteInProxy {
				expl = fmt.Sprintf("Домен %s сейчас не входит в Smart PAC (идёт напрямую) и не отвечает. Добавьте его в обход в один клик.", s.SiteHost)
				card = &AdviceCard{
					ID:          "site_add_domain",
					Severity:    "critical",
					Title:       fmt.Sprintf("Добавить %s в обход", s.SiteHost),
					Detail:      "Домен сейчас идёт DIRECT мимо туннеля — добавление направит его через обход.",
					ButtonLabel: "+ В обход",
					Action:      "add_domain:" + s.SiteHost,
				}
			}
			addCause("CAUSE_SITE_BLOCKED", "critical",
				fmt.Sprintf("Сайт %s не открывается", siteLbl),
				expl,
				card)
		}
		if len(rep.Actions) < 4 {
			extra := AdviceCard{
				ID:          "site_open_domains",
				Severity:    "warn",
				Title:       "Открыть «Домены» для подбора API/CDN",
				Detail:      "Некоторые сайты требуют добавить также связанные домены авторизации и CDN.",
				ButtonLabel: "Домены",
				Action:      "open_domains",
			}
			if geoBlocked && s.SiteHost != "" && !s.SiteInProxy {
				extra = AdviceCard{
					ID:          "site_add_domain",
					Severity:    "warn",
					Title:       fmt.Sprintf("Добавить %s в обход", s.SiteHost),
					Detail:      "Закрепит домен в пользовательском списке обхода Smart PAC.",
					ButtonLabel: "+ В обход",
					Action:      "add_domain:" + s.SiteHost,
				}
			}
			dup := false
			for _, ex := range rep.Actions {
				if ex.ID == extra.ID {
					dup = true
					break
				}
			}
			if !dup {
				rep.Actions = append(rep.Actions, extra)
			}
		}
	}
	// Crucial bugfix: disconnected tunnel MUST take precedence over direct TSPU 16KB failure!
	if isDisconnected {
		addCause("CAUSE_IDLE", "ok",
			"Готов к запуску (туннель остановлен)",
			"Базовая сеть проверена. Включите обход на главном экране или кнопкой «Включить».",
			&AdviceCard{
				ID:          "connect_now",
				Severity:    "info",
				Title:       "Включите обход на главном экране",
				Detail:      "Полная проверка AI-сервисов и обхода ТСПУ выполняется при подключённом туннеле.",
				ButtonLabel: "Включить",
				Action:      "connect",
			})
	}
	insertPriorityCard := func(card AdviceCard) {
		filtered := make([]AdviceCard, 0, len(rep.Actions)+1)
		for _, ex := range rep.Actions {
			if ex.ID != card.ID {
				filtered = append(filtered, ex)
			}
		}
		pos := 0
		if len(filtered) > 0 && filtered[0].Severity == "critical" {
			pos = 1
		}
		out := make([]AdviceCard, 0, len(filtered)+1)
		out = append(out, filtered[:pos]...)
		out = append(out, card)
		out = append(out, filtered[pos:]...)
		if len(out) > 4 {
			out = out[:4]
		}
		rep.Actions = out
	}

	isBackupProf := prof == "stealth" || prof == "ip-bypass"
	if !isDisconnected {
		if isBackupProf && matrixClass != "FOREIGN_ASN_16KB" && (s.TSPU16KBSuspected || matrixClass == "CF_ONLY_16KB" || matrixClass == "HEALTHY") {
			head := "Сбой через резервный профиль Hydra-16"
			expl := "Активен резервный профиль Hydra-16 — он режет скорость и даёт высокий пинг. Верните «Авто» (Phantom-TLS)."
			if !s.TSPU16KBSuspected && matrixClass == "CF_ONLY_16KB" {
				expl = "Cloudflare ограничен на 16 КБ, а прямой канал работает. Верните профиль «Авто» (Phantom-TLS)."
			} else if !s.TSPU16KBSuspected && matrixClass == "HEALTHY" {
				expl = "Прямой канал работает без ограничений, но закреплён резервный Hydra-16. Верните «Авто» (Phantom-TLS)."
			}
			card := AdviceCard{
				ID:          "profile_auto",
				Severity:    "warn",
				Title:       "Вернуть профиль «Авто» (Phantom-TLS)",
				Detail:      "Прямой быстрый канал Phantom-TLS с автооткатом при 16 КБ ТСПУ.",
				ButtonLabel: "Режим «Авто»",
				Action:      "set_auto_profile",
			}
			causes = append(causes, RootCause{ID: "CAUSE_TSPU_16KB", Severity: "warn", Headline: head})
			if rep.RootCauseID == "" || isAdvisoryNonFixableCause(rep.RootCauseID) {
				rep.RootCauseID = "CAUSE_TSPU_16KB"
				rep.Severity = "warn"
				rep.Headline = head
				primaryExpl = expl
			}
			insertPriorityCard(card)
		} else if isBackupProf && matrixClass == "FOREIGN_ASN_16KB" && s.TSPU16KBSuspected {
			card := &AdviceCard{
				ID:          "autofix_tspu_16kb",
				Severity:    "warn",
				Title:       "Запустить автопочинку канала",
				Detail:      "Сбросит кэши и подберёт рабочий узел или регион при 16 КБ ТСПУ.",
				ButtonLabel: "Починить",
				Action:      "autofix",
			}
			if prof == "stealth" {
				card = &AdviceCard{
					ID:          "profile_ip_bypass",
					Severity:    "warn",
					Title:       "Попробовать резервный профиль CF",
					Detail:      "Переключит Hydra-16 на Cloudflare (Резерв CF) для обхода 16 КБ ТСПУ.",
					ButtonLabel: "Резерв CF",
					Action:      "set_ip_bypass",
				}
			}
			addCause("CAUSE_TSPU_16KB", "warn",
				"Ограничение ТСПУ 16 КБ у провайдера",
				"Прямой канал режется провайдером на 16 КБ — режим «Авто» не поможет. Запустите автопочинку или смените сеть.",
				card)
		} else if !isBackupProf && s.TSPU16KBSuspected {
			addCause("CAUSE_TSPU_16KB", "warn",
				"ТСПУ-лимит 16 КБ / сбой прямого канала",
				"Транспорт наткнулся на 16 КБ лимит или обрыв у провайдера. Переключите профиль обхода DPI на «Анти-16КБ» (Hydra-16).",
				&AdviceCard{
					ID:          "profile_stealth",
					Severity:    "warn",
					Title:       "Включить режим «Анти-16КБ» (Hydra-16)",
					Detail:      "В «Настройки → Профиль обхода DPI → Анти-16КБ» или кнопкой справа.",
					ButtonLabel: "Анти-16КБ",
					Action:      "set_stealth",
				})
		}
	}
	if s.RateLimitedOnly && !isDisconnected {
		addCause("CAUSE_UPSTREAM_RATE_LIMIT", "warn",
			"Временная перегрузка AI-сервиса (429/503)",
			"Туннель работает исправно, но сам AI-сервис ограничил запросы или временно недоступен. Подождите 1–2 минуты.",
			nil)
	}
	if s.WAFChallengeOnly && !isDisconnected {
		addCause("CAUSE_WAF_CHALLENGE", "warn",
			"Сайт показал проверку Cloudflare (WAF)",
			"Запрос дошёл до сайта, но Cloudflare запросил браузерную проверку. Откройте сайт в обычном браузере.",
			nil)
	}
	if s.AIPulseDegraded && !isDisconnected && !geoBlocked {
		addCause("CAUSE_AI_PULSE_DEGRADED", "warn",
			"Серверы AI отмечают сбой на текущем регионе",
			"Попробуйте переключиться на другую страну выхода.",
			&AdviceCard{
				ID:          "switch_region_pulse",
				Severity:    "warn",
				Title:       fmt.Sprintf("Сменить страну на %s", altRegion),
				Detail:      "Перенесёт трафик на запасной регион выхода.",
				ButtonLabel: fmt.Sprintf("Страна %s", altRegion),
				Action:      "switch_region:" + altRegion,
			})
	}
	if s.AGLog.NoPlansDetected {
		updVer := sanitizeSingleLineValue(s.AGLog.PendingUpdateVersion, 32)
		expl := "Туннель исправен, но Google вернул 0 планов для аккаунта. Смена профиля не поможет — войдите в другой аккаунт Google."
		if s.AGLog.UpdateDownloaded && updVer != "" {
			expl = fmt.Sprintf("Google вернул 0 планов для аккаунта. Уже скачан Antigravity %s — закройте IDE для обновления или смените аккаунт.", updVer)
		} else if updVer != "" {
			expl = fmt.Sprintf("Google вернул 0 планов для аккаунта. Обновите Antigravity до %s или войдите в другой аккаунт Google в чистом окне.", updVer)
		}
		addCause("CAUSE_ANTIGRAVITY_NO_PLANS", "warn",
			"Аккаунт Google: 0 планов Antigravity",
			expl,
			&AdviceCard{
				ID:          "ag_no_plans_account",
				Severity:    "warn",
				Title:       "Проверьте аккаунт Google (0 планов)",
				Detail:      "Туннель до Google работает, но сервер не выдал план этому аккаунту. Попробуйте другой Google-аккаунт в чистом окне.",
				ButtonLabel: "Чистый вход",
				Action:      "open_clean_oauth",
				External:    false,
			})
		if updVer != "" {
			if s.AGLog.UpdateDownloaded {
				appendUniqueAction(AdviceCard{
					ID:       "ag_no_plans_update",
					Severity: "warn",
					Title:    fmt.Sprintf("Установите обновление Antigravity %s", updVer),
					Detail:   "Обновление уже скачано: закройте Antigravity вручную (Выход / Restart to Update), дождитесь установки, затем войдите снова.",
					External: true,
				})
			} else {
				appendUniqueAction(AdviceCard{
					ID:       "ag_no_plans_update",
					Severity: "warn",
					Title:    fmt.Sprintf("Доступно обновление Antigravity %s", updVer),
					Detail:   "Обновите Antigravity до новой версии и повторите вход в чистом окне.",
					External: true,
				})
			}
		}
	}
	if ineligibleTiers > 0 {
		addCause("CAUSE_INELIGIBLE_TIERS", "warn",
			fmt.Sprintf("В логе Antigravity замечен ineligible_tiers (%d)", ineligibleTiers),
			"Google/IDE зафиксировали неподдерживаемый регион или неподпатченный language_server.exe. Перезапустите IDE в туннеле или войдите через чистое окно.",
			&AdviceCard{
				ID:          "restart_ide_tiers",
				Severity:    "warn",
				Title:       "Перезапустить Antigravity в туннеле",
				Detail:      "Обновит language_server.exe и перезапустит Antigravity с --disable-quic и HTTPS_PROXY/AG_LS_PROXY.",
				ButtonLabel: "Рестарт IDE",
				Action:      "restart_ide",
				External:    false,
			})
		if len(rep.Actions) < 4 {
			cleanCard := AdviceCard{
				ID:          "clean_oauth",
				Severity:    "warn",
				Title:       "Войти через чистое окно (--disable-quic)",
				Detail:      "Откроет изолированный профиль браузера без UDP/QUIC утечек.",
				ButtonLabel: "Чистый вход",
				Action:      "open_clean_oauth",
			}
			dup := false
			for _, ex := range rep.Actions {
				if ex.ID == cleanCard.ID || (cleanCard.Action != "" && ex.Action == cleanCard.Action) {
					dup = true
					break
				}
			}
			if !dup {
				rep.Actions = append(rep.Actions, cleanCard)
			}
		}
	}
	if s.TelegramSOCKSChecked && !s.TelegramSOCKSOK && !isDisconnected {
		addCause("CAUSE_TELEGRAM_SOCKS", "warn",
			"Локальный SOCKS5-прокси для Telegram не ответил",
			fmt.Sprintf("Порт 127.0.0.1:%d не открыл тестовый канал до Telegram DC2.", s.SOCKSPort),
			&AdviceCard{
				ID:          "open_tg",
				Severity:    "warn",
				Title:       "Переподключить Telegram Desktop",
				Detail:      "Проверьте прокси в Telegram через кнопку «Подключить» (127.0.0.1:" + fmt.Sprintf("%d", s.SOCKSPort) + ").",
				ButtonLabel: "Открыть TG",
				Action:      "open_telegram",
			})
	}

	// Honest WSL2 networking diagnostics (never report false green OK for NAT without firewall verification).
	wslPort := s.PACPort
	if wslPort <= 0 {
		wslPort = 17890
	}
	if wslMode == "mirrored" {
		sysInfo["wsl_status"] = fmt.Sprintf("mirrored: 127.0.0.1:%d работает напрямую из WSL2", wslPort)
		if s.WSLBridgeEnabled && !isDisconnected {
			appendUniqueAction(AdviceCard{
				ID:          "wsl_mirrored_direct",
				Severity:    "info",
				Title:       "WSL2 (mirrored): 127.0.0.1 работает напрямую",
				Detail:      fmt.Sprintf("В .wslconfig включён networkingMode=mirrored — WSL2 подключается к http://127.0.0.1:%d напрямую без моста 172.16.x.x.", wslPort),
				ButtonLabel: "Скопировать env",
				Action:      "copy_wsl_proxy_env",
			})
		}
	} else if s.WSLBridgeEnabled && !isDisconnected {
		wip := strings.TrimSpace(s.WSLBridgeIP)
		if wip != "" {
			sysInfo["wsl_status"] = fmt.Sprintf("NAT (%s:%d) — проверьте входящее правило Windows Firewall", wip, wslPort)
			addCause("CAUSE_WSL_NAT_FIREWALL", "warn",
				fmt.Sprintf("Мост WSL2 (NAT %s): проверьте Windows Firewall", wip),
				fmt.Sprintf("WSL2 работает в режиме NAT. Мост слушает %s:%d, но Windows Firewall может блокировать входящие подключения к 172.16.x.x из WSL2 — разрешите входящий TCP на %s:%d или включите networkingMode=mirrored в .wslconfig.", wip, wslPort, wip, wslPort),
				&AdviceCard{
					ID:          "wsl_nat_firewall",
					Severity:    "warn",
					Title:       "Проверьте Windows Firewall для WSL2 (172.16.x.x)",
					Detail:      fmt.Sprintf("В режиме NAT брандмауэр Windows может блокировать входящий трафик из WSL2 на %s:%d. Разрешите порт или переключите .wslconfig в networkingMode=mirrored.", wip, wslPort),
					ButtonLabel: "Скопировать env",
					Action:      "copy_wsl_proxy_env",
				})
		} else {
			sysInfo["wsl_status"] = "NAT: адаптер vEthernet (WSL) 172.16.x.x не найден"
			addCause("CAUSE_WSL_BRIDGE_UNBOUND", "warn",
				"Мост WSL2 включён (NAT), но адаптер 172.16.x.x не найден",
				"Мост WSL2 привязывается строго к интерфейсу vEthernet (WSL) 172.16.0.0/12. Запустите WSL2 и убедитесь, что Windows Firewall разрешает входящие подключения к 172.16.x.x, либо задайте networkingMode=mirrored в .wslconfig.",
				&AdviceCard{
					ID:          "wsl_nat_unbound",
					Severity:    "warn",
					Title:       "Запустите WSL2 и проверьте Windows Firewall",
					Detail:      "Адаптер vEthernet (WSL) 172.16.x.x не найден. После запуска WSL2 проверьте разрешение входящего трафика в брандмауэре Windows.",
					ButtonLabel: "Скопировать env",
					Action:      "copy_wsl_proxy_env",
				})
		}
	}

	if rep.RootCauseID == "" {
		rep.RootCauseID = "OK_HEALTHY"
		rep.Severity = "ok"
		rep.Headline = "Все ключевые узлы работают штатно"
		primaryExpl = "Smart PAC и PWP-5 активны, конфликтов маршрутизации нет, сервисы доступны."
		causes = append(causes, RootCause{ID: rep.RootCauseID, Severity: rep.Severity, Headline: rep.Headline})
	}
	rep.Explanation = primaryExpl
	rep.RootCauses = causes
	rep.PlainReport = formatPlainPassport(rep, s)
	return rep
}

func nonEmptyStr(v, fb string) string {
	if strings.TrimSpace(v) != "" {
		return strings.TrimSpace(v)
	}
	return fb
}

// RedactSensitiveURL removes query strings and userinfo credentials from URLs before rendering/exporting.
func RedactSensitiveURL(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	low := strings.ToLower(s)
	if strings.HasPrefix(low, "http://127.0.0.1") || strings.HasPrefix(low, "http://localhost") ||
		strings.HasPrefix(low, "https://127.0.0.1") || strings.HasPrefix(low, "https://localhost") {
		if q := strings.IndexByte(s, '?'); q >= 0 {
			return s[:q] + "?..."
		}
		return s
	}
	if strings.Contains(s, "://") {
		if at := strings.IndexByte(s, '@'); at >= 0 {
			if scheme := strings.Index(s, "://"); scheme >= 0 && at > scheme {
				s = s[:scheme+3] + "<redacted>@" + s[at+1:]
			}
		}
		return "<external-url-redacted>"
	}
	if strings.Contains(s, "@") && (strings.Contains(low, "http=") || strings.Contains(low, "https=") || strings.Contains(low, "socks=")) {
		return reWinINetUserInfo.ReplaceAllString(s, `${1}<USER-REDACTED>@`)
	}
	return s
}

func buildNetNode(s SignalSnapshot) NodeStatus {
	if s.CaptivePortalDetected {
		return NodeStatus{ID: "net", Label: "Сеть", State: "fail", Summary: "Wi-Fi портал"}
	}
	if !s.InternetReachable {
		return NodeStatus{ID: "net", Label: "Сеть", State: "fail", Summary: "Офлайн"}
	}
	return NodeStatus{ID: "net", Label: "Сеть", State: "ok", LatencyMs: s.NetLatencyMs, Summary: fmt.Sprintf("%d мс", s.NetLatencyMs)}
}

func buildTransportNode(s SignalSnapshot) NodeStatus {
	switch s.EngineState {
	case "connected":
		tr := s.ActiveTransport
		if tr == "" {
			tr = "PWP-5"
		}
		return NodeStatus{ID: "transport", Label: "Туннель", State: "ok", Summary: tr}
	case "connecting":
		return NodeStatus{ID: "transport", Label: "Туннель", State: "warn", Summary: "Подключение…"}
	case "preview":
		return NodeStatus{ID: "transport", Label: "Туннель", State: "warn", Summary: "PAC Preview"}
	case "error":
		return NodeStatus{ID: "transport", Label: "Туннель", State: "fail", Summary: "Ошибка"}
	default:
		return NodeStatus{ID: "transport", Label: "Туннель", State: "idle", Summary: "Ожидание"}
	}
}

func buildRouteNode(s SignalSnapshot) NodeStatus {
	if !strings.EqualFold(s.Mode, "tun") {
		return buildPACNode(s)
	}
	adapter := strings.TrimSpace(s.TUNAdapterName)
	if adapter == "" {
		adapter = "PixelTunnel v4"
	}
	if s.EngineState == "disconnected" {
		if !s.IsElevated {
			return NodeStatus{ID: "tun", Label: "TUN / L3", State: "warn", Summary: "Выкл · нужен UAC"}
		}
		return NodeStatus{ID: "tun", Label: "TUN / L3", State: "idle", Summary: "Выкл"}
	}
	if !s.TUNActive {
		if !s.IsElevated {
			return NodeStatus{ID: "tun", Label: "TUN / L3", State: "fail", Summary: "Нужны права Админа (UAC)"}
		}
		if errTxt := strings.TrimSpace(s.TUNLastError); errTxt != "" {
			return NodeStatus{ID: "tun", Label: "TUN / L3", State: "fail", Summary: TakeMaxRunes(errTxt, 48)}
		}
		return NodeStatus{ID: "tun", Label: "TUN / L3", State: "fail", Summary: "Wintun не активен"}
	}
	if s.TUNProbeRan && !s.TUNAdapterUp {
		return NodeStatus{ID: "tun", Label: "TUN / L3", State: "fail", Summary: fmt.Sprintf("%s не найден в ОС", adapter)}
	}
	if s.IPv6LeakDetected {
		return NodeStatus{ID: "tun", Label: "TUN / L3", State: "warn", Summary: "Утечка IPv6"}
	}
	if s.TUNDirectIP != "" {
		return NodeStatus{
			ID:        "tun",
			Label:     "TUN / L3",
			State:     "ok",
			LatencyMs: s.TUNDirectIPLatMs,
			Summary:   fmt.Sprintf("%s UP · IP %s", adapter, s.TUNDirectIP),
		}
	}
	if s.TUNDirectIPErr != "" {
		return NodeStatus{
			ID:        "tun",
			Label:     "TUN / L3",
			State:     "warn",
			LatencyMs: s.TUNDirectIPLatMs,
			Summary:   fmt.Sprintf("%s UP · прямой IP: сбой", adapter),
		}
	}
	return NodeStatus{ID: "tun", Label: "TUN / L3", State: "ok", Summary: fmt.Sprintf("%s UP", adapter)}
}

func buildPACNode(s SignalSnapshot) NodeStatus {
	if s.ManualProxyConflict {
		return NodeStatus{ID: "pac", Label: "Маршрут", State: "fail", Summary: "Ручной прокси"}
	}
	if s.PACMismatch {
		return NodeStatus{ID: "pac", Label: "Маршрут", State: "fail", Summary: "Реестр: другой порт"}
	}
	if s.PACReachable {
		return NodeStatus{ID: "pac", Label: "Маршрут", State: "ok", LatencyMs: s.PACLatencyMs, Summary: fmt.Sprintf(":%d OK", s.PACPort)}
	}
	if s.EngineState == "disconnected" {
		return NodeStatus{ID: "pac", Label: "Маршрут", State: "idle", Summary: "Выкл"}
	}
	return NodeStatus{ID: "pac", Label: "Маршрут", State: "fail", Summary: "Не отвечает"}
}

// BuildCLIProxyEnvCommand returns a non-destructive shell command setting HTTP_PROXY, HTTPS_PROXY,
// and NO_PROXY (bypassing loopback and .ru domains) on the active local proxy port.
func BuildCLIProxyEnvCommand(httpPort int) string {
	if httpPort <= 0 {
		httpPort = 17890
	}
	proxyURL := fmt.Sprintf("http://127.0.0.1:%d", httpPort)
	if runtime.GOOS == "windows" {
		return fmt.Sprintf(`$env:HTTP_PROXY=%q; $env:HTTPS_PROXY=%q; $env:NO_PROXY="127.0.0.1,localhost,.ru,.su,.local"`, proxyURL, proxyURL)
	}
	return fmt.Sprintf("export HTTP_PROXY=%s HTTPS_PROXY=%s NO_PROXY=127.0.0.1,localhost,.ru,.su,.local", proxyURL, proxyURL)
}

// BuildWSLProxyEnvCommand returns a ready-to-paste bash export command for WSL2 terminals.
// In mirrored mode (or when bridge IP is empty), it targets 127.0.0.1 directly; in NAT mode it targets wslIP.
func BuildWSLProxyEnvCommand(wslIP string, httpPort int, mirrored bool) string {
	if httpPort <= 0 {
		httpPort = 17890
	}
	host := strings.TrimSpace(wslIP)
	if mirrored || host == "" {
		host = "127.0.0.1"
	}
	return fmt.Sprintf("export HTTP_PROXY=http://%s:%d HTTPS_PROXY=http://%s:%d NO_PROXY=127.0.0.1,localhost,.ru,.su,.local", host, httpPort, host, httpPort)
}

func isWindsurfPath(path string) bool {
	p := strings.ToLower(strings.TrimSpace(path))
	return strings.Contains(p, `\windsurf\`) || strings.Contains(p, `/windsurf/`)
}

func classifyLeakedAIKind(proc, procPath string) string {
	p := strings.ToLower(strings.TrimSpace(proc))
	if p == "" {
		return ""
	}
	switch {
	case strings.Contains(p, "codex"):
		return "codex"
	case strings.Contains(p, "claude"):
		return "claude"
	case strings.Contains(p, "gemini"):
		return "gemini"
	case strings.Contains(p, "cursor"):
		return "cursor"
	case strings.Contains(p, "windsurf"):
		return "windsurf"
	case strings.Contains(p, "language_server") && isWindsurfPath(procPath):
		return "windsurf"
	case strings.Contains(p, "antigravity") || strings.Contains(p, "language_server"):
		return "antigravity"
	default:
		return ""
	}
}

func leakedAIAppKinds(s SignalSnapshot) []string {
	var out []string
	seen := make(map[string]struct{}, 4)
	add := func(k string) {
		k = strings.ToLower(strings.TrimSpace(k))
		if k == "" {
			return
		}
		if _, dup := seen[k]; dup {
			return
		}
		seen[k] = struct{}{}
		out = append(out, k)
	}
	add(classifyLeakedAIKind(s.IDELeakedProc, s.IDELeakedProcPath))
	for _, app := range s.LeakedAIApps {
		add(app)
	}
	return out
}

func isNonPACCLIProcess(proc string) bool {
	p := strings.ToLower(strings.TrimSpace(proc))
	if p == "" {
		return false
	}
	for _, kw := range []string{"codex", "claude", "gemini", "cursor", "windsurf"} {
		if strings.Contains(p, kw) {
			return true
		}
	}
	return false
}

func isNonPACCLIProcessWithPath(proc, procPath string) bool {
	if isNonPACCLIProcess(proc) {
		return true
	}
	p := strings.ToLower(strings.TrimSpace(proc))
	return strings.Contains(p, "language_server") && isWindsurfPath(procPath)
}

func hasNonPACCLIKind(apps []string) bool {
	for _, app := range apps {
		switch strings.ToLower(strings.TrimSpace(app)) {
		case "codex", "claude", "gemini", "cursor", "windsurf":
			return true
		}
	}
	return false
}

func shouldFlagCLILeak(s SignalSnapshot) bool {
	if s.IDELeakedCount <= 0 || s.TUNActive {
		return false
	}
	return isNonPACCLIProcessWithPath(s.IDELeakedProc, s.IDELeakedProcPath) || hasNonPACCLIKind(s.LeakedAIApps)
}

func shouldFlagIDELeak(s SignalSnapshot) bool {
	if s.IDELeakedCount <= 0 || shouldFlagCLILeak(s) {
		return false
	}
	proc := strings.ToLower(strings.TrimSpace(s.IDELeakedProc))
	return s.AntigravityFailed || !s.AIReachable ||
		strings.EqualFold(s.Symptom, "antigravity") ||
		proc == "" ||
		strings.Contains(proc, "antigravity") ||
		strings.Contains(proc, "language_server")
}

func buildAccountHygieneNode(s SignalSnapshot) NodeStatus {
	if s.ClockSkewWarning {
		return NodeStatus{ID: "hygiene", Label: "Система", State: "fail", Summary: "Сбой часов"}
	}
	if s.AGLog.NoPlansDetected {
		return NodeStatus{ID: "hygiene", Label: "Система", State: "warn", Summary: "AG: 0 планов"}
	}
	if tiers := max(s.IneligibleTiers, s.AGLog.IneligibleTiers); tiers > 0 {
		return NodeStatus{ID: "hygiene", Label: "Система", State: "warn", Summary: fmt.Sprintf("tiers:%d", tiers)}
	}
	if shouldFlagCLILeak(s) {
		return NodeStatus{ID: "hygiene", Label: "Система", State: "warn", Summary: "CLI без TUN"}
	}
	if shouldFlagIDELeak(s) {
		return NodeStatus{ID: "hygiene", Label: "Система", State: "warn", Summary: "IDE без прокси"}
	}
	if s.AVMitmIssuer != "" {
		return NodeStatus{ID: "hygiene", Label: "Система", State: "warn", Summary: "AV MITM"}
	}
	if s.TUNZapretConflict {
		return NodeStatus{ID: "hygiene", Label: "Система", State: "warn", Summary: "TUN + zapret"}
	}
	if s.AGEnvMissing {
		return NodeStatus{ID: "hygiene", Label: "Система", State: "warn", Summary: "Нет AG_LS_PROXY"}
	}
	if s.ForeignTUNActive {
		return NodeStatus{ID: "hygiene", Label: "Система", State: "warn", Summary: s.ForeignTUNName}
	}
	if len(s.HostsAnomalies) > 0 {
		return NodeStatus{ID: "hygiene", Label: "Система", State: "warn", Summary: "hosts изменён"}
	}
	if s.WSLBridgeEnabled && !strings.EqualFold(strings.TrimSpace(s.WSLNetworkingMode), "mirrored") && s.EngineState != "disconnected" {
		return NodeStatus{ID: "hygiene", Label: "Система", State: "warn", Summary: "WSL2 NAT/FW"}
	}
	return NodeStatus{ID: "hygiene", Label: "Система", State: "ok", Summary: "Чисто"}
}

func buildAINode(s SignalSnapshot) NodeStatus {
	if s.AIGeoBlocked || s.GoogleGeoBlocked {
		summary := "403 Регион"
		if s.GoogleGeoBlocked && strings.TrimSpace(s.GoogleGeoCountry) != "" {
			summary = "Регион " + strings.TrimSpace(s.GoogleGeoCountry)
		}
		return NodeStatus{ID: "ai", Label: "Сервисы", State: "fail", LatencyMs: s.AILatencyMs, Summary: summary}
	}
	if s.GoogleGeoUnverifiedTUN && s.EngineState != "disconnected" {
		return NodeStatus{ID: "ai", Label: "Сервисы", State: "warn", LatencyMs: s.AILatencyMs, Summary: "Риск утечки TUN"}
	}
	if s.AIReachable {
		return NodeStatus{ID: "ai", Label: "Сервисы", State: "ok", LatencyMs: s.AILatencyMs, Summary: fmt.Sprintf("%d мс", s.AILatencyMs)}
	}
	if s.SiteFailed && s.EngineState != "disconnected" {
		return NodeStatus{ID: "ai", Label: "Сервисы", State: "fail", Summary: nonEmptyStr(s.AIProbeSummary, "Сбой сайта")}
	}
	if s.TSPU16KBSuspected && s.EngineState != "disconnected" {
		return NodeStatus{ID: "ai", Label: "Сервисы", State: "warn", Summary: "Блок/ТСПУ"}
	}
	return NodeStatus{ID: "ai", Label: "Сервисы", State: "idle", Summary: s.AIProbeSummary}
}

func formatPlainPassport(rep CausalReport, s SignalSnapshot) string {
	var b strings.Builder
	b.WriteString(fmt.Sprintf("=== PIXELTUNNEL %s DIAGNOSTICS (ZERO-TELEMETRY) ===\n", core.AppVersion))
	b.WriteString(fmt.Sprintf("Time: %s | Symptom: %s\n", rep.GeneratedAt, nonEmptyStr(s.Symptom, "full")))
	b.WriteString(fmt.Sprintf("State: %s | Transport: %s | Region: %s\n", s.EngineState, s.ActiveTransport, nonEmptyStr(s.ActiveRegion, "auto")))
	if s.GoogleTermsDirectBypassed {
		b.WriteString(fmt.Sprintf("GoogleTerms: skipped (direct bypass rule=%s)\n", nonEmptyStr(s.GoogleTermsDirectRule, "custom_direct")))
	} else if gc := strings.TrimSpace(s.GoogleGeoCountry); gc != "" {
		if s.GoogleGeoUnverifiedTUN {
			b.WriteString(fmt.Sprintf("GoogleTerms: Country version=%s | geoblock=%v (HTTP proxy only; TUN inactive/IPv6 leak)\n", gc, s.GoogleGeoBlocked))
		} else {
			b.WriteString(fmt.Sprintf("GoogleTerms: Country version=%s | geoblock=%v\n", gc, s.GoogleGeoBlocked))
		}
	}
	if ge := strings.TrimSpace(s.GoogleGeoErr); ge != "" {
		b.WriteString(fmt.Sprintf("GoogleTermsErr: %s\n", ge))
	}
	if rep.DiagMatrixClass != "" {
		b.WriteString(fmt.Sprintf("DiagMatrix: %s | Profile: %s\n", rep.DiagMatrixClass, rep.SystemInfo["profile"]))
	}
	b.WriteString(fmt.Sprintf("Ports: %s | Mode: %s | Desync: %s\n", rep.SystemInfo["ports"], rep.SystemInfo["mode"], rep.SystemInfo["external_desync"]))
	b.WriteString(fmt.Sprintf("Registry AutoConfigURL: %s\n", rep.SystemInfo["pac_registry"]))
	b.WriteString(fmt.Sprintf("AG_LS_PROXY: %s\n", rep.SystemInfo["ag_ls_proxy"]))
	if strings.TrimSpace(s.WSLNetworkingMode) != "" || s.WSLBridgeEnabled {
		b.WriteString(fmt.Sprintf("WSL2: mode=%s | bridge_enabled=%v | bridge_ip=%s | auto_proxy=%v\n",
			nonEmptyStr(s.WSLNetworkingMode, "nat"), s.WSLBridgeEnabled, nonEmptyStr(s.WSLBridgeIP, "none"), s.WSLAutoProxy))
	}
	wfpErr := sanitizeSingleLineValue(s.TUNWFPError, 120)
	if strings.EqualFold(s.Mode, "tun") || s.TUNActive || strings.TrimSpace(s.TUNLastError) != "" || wfpErr != "" {
		directIP := MaskPublicIPv4(s.TUNDirectIP)
		if directIP == "" {
			if s.TUNDirectIPErr != "" {
				directIP = "ERR(" + s.TUNDirectIPErr + ")"
			} else {
				directIP = "n/a"
			}
		}
		b.WriteString(fmt.Sprintf("TUN: active=%v | adapter=%s | os_up=%v | elevated=%v | direct_ip=%s (%d ms)\n",
			s.TUNActive, rep.SystemInfo["tun_adapter"], s.TUNAdapterUp, s.IsElevated, directIP, s.TUNDirectIPLatMs))
		if strings.TrimSpace(s.TUNLastError) != "" {
			b.WriteString(fmt.Sprintf("TUN Error: %s\n", strings.TrimSpace(s.TUNLastError)))
		}
		if wfpErr != "" {
			b.WriteString(fmt.Sprintf("TUN WFP Error: %s\n", wfpErr))
		}
	}
	if agLine := formatAntigravityLogLine(rep.SystemInfo); agLine != "" {
		b.WriteString(fmt.Sprintf("AntigravityLog: %s\n", agLine))
	}
	if agPlans := strings.TrimSpace(rep.SystemInfo["ag_plans_summary"]); agPlans != "" {
		b.WriteString(fmt.Sprintf("AntigravityPlans: %s\n", agPlans))
	}
	b.WriteString(fmt.Sprintf("RootCause: %s (%s)\n", rep.RootCauseID, rep.Severity))
	b.WriteString(fmt.Sprintf("Headline: %s\n", rep.Headline))
	for _, n := range rep.Nodes {
		b.WriteString(fmt.Sprintf("- [%s] %s: %s (%d ms)\n", strings.ToUpper(n.State), n.Label, n.Summary, n.LatencyMs))
	}
	if len(rep.Services) > 0 {
		b.WriteString("Services (via proxy):\n")
		for _, svc := range rep.Services {
			tag := "OK"
			if svc.GeoBlock {
				tag = "403-REGION"
			} else if svc.RateLimited {
				tag = "429-LIMIT"
			} else if svc.WAFChallenge {
				tag = "WAF"
			} else if !svc.OK {
				tag = "FAIL"
			}
			statusPart := ""
			if svc.Status > 0 {
				statusPart = fmt.Sprintf("HTTP %d · ", svc.Status)
			}
			b.WriteString(fmt.Sprintf("  - [%s] %s (%s): %s%s (%d ms)\n", tag, svc.Name, svc.Host, statusPart, svc.Detail, svc.LatencyMs))
		}
	}
	return SanitizePassportText(b.String())
}
