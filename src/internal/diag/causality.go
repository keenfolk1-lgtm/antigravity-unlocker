package diag

import (
	"fmt"
	"strings"
	"time"
)

// NodeStatus represents one step in the 5-node diagnostic scanner.
type NodeStatus struct {
	ID        string `json:"id"`
	Label     string `json:"label"`
	State     string `json:"state"` // "idle" | "ok" | "warn" | "fail"
	LatencyMs int64  `json:"latency_ms"`
	Summary   string `json:"summary"`
}

// AdviceCard describes an actionable remediation card in Russian.
type AdviceCard struct {
	ID     string `json:"id"`
	Title  string `json:"title"`
	Detail string `json:"detail"`
	Action string `json:"action,omitempty"`
}

// ServiceCheck describes a single upstream service reachability check through the proxy.
type ServiceCheck struct {
	Name      string `json:"name"`
	Host      string `json:"host"`
	OK        bool   `json:"ok"`
	Status    int    `json:"status"`
	LatencyMs int64  `json:"latency_ms"`
	Detail    string `json:"detail"`
}

// CausalReport is the Diagnostics 3.0 output.
type CausalReport struct {
	RootCauseID string            `json:"root_cause_id"`
	Severity    string            `json:"severity"` // "ok" | "warn" | "critical"
	Headline    string            `json:"headline"`
	Explanation string            `json:"explanation"`
	Actions     []AdviceCard      `json:"actions"`
	Nodes       []NodeStatus      `json:"nodes"`
	Services    []ServiceCheck    `json:"services,omitempty"`
	SystemInfo  map[string]string `json:"system_info,omitempty"`
	GeneratedAt string            `json:"generated_at"`
	PlainReport string            `json:"plain_report"`
}

// SignalSnapshot captures raw probe observations for deterministic causal evaluation.
type SignalSnapshot struct {
	InternetReachable bool
	NetLatencyMs      int64
	ForeignTUNActive  bool
	ForeignTUNName    string
	PACReachable        bool
	PACLatencyMs        int64
	PACPort             int
	SOCKSPort           int
	EngineState         string // "disconnected" | "preview" | "connected" | "error"
	ActiveTransport     string
	ClockSkewWarning    bool
	TSPU16KBSuspected   bool
	AIReachable         bool
	AILatencyMs         int64
	AIProbeSummary      string
	IneligibleTiers     int
	ApplySystemProxy    bool
	Mode                string
	ExternalDesyncTool  string
	SystemAutoConfigURL string
	AGLSProxyEnv        string
	PACMismatch         bool
	AGEnvMissing        bool
	TUNZapretConflict   bool
	AntigravityFailed   bool
	Services            []ServiceCheck
}

// EvaluateCausality computes the single primary root cause and 5-node scanner state.
func EvaluateCausality(s SignalSnapshot) CausalReport {
	nodes := []NodeStatus{
		buildNetNode(s),
		buildTransportNode(s),
		buildPACNode(s),
		buildAccountHygieneNode(s),
		buildAINode(s),
	}

	pacReg := strings.TrimSpace(s.SystemAutoConfigURL)
	if pacReg == "" {
		pacReg = "не задан"
	}
	agEnv := strings.TrimSpace(s.AGLSProxyEnv)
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

	rep := CausalReport{
		Severity: "ok",
		Actions:  []AdviceCard{},
		Nodes:    nodes,
		Services: append([]ServiceCheck(nil), s.Services...),
		SystemInfo: map[string]string{
			"pac_registry":    pacReg,
			"ag_ls_proxy":     agEnv,
			"ports":           portsStr,
			"mode":            modeStr,
			"external_desync": desync,
		},
		GeneratedAt: time.Now().Format("2006-01-02 15:04:05"),
	}

	switch {
	case !s.InternetReachable:
		rep.RootCauseID = "CAUSE_NO_INTERNET"
		rep.Severity = "critical"
		rep.Headline = "Нет базового доступа в сеть"
		rep.Explanation = "Локальный сетевой интерфейс не отвечает. Проверьте Wi-Fi/кабель или сторонние файрволы до запуска обхода."
		rep.Actions = append(rep.Actions, AdviceCard{
			ID:     "check_nic",
			Title:  "Проверьте подключение к интернету",
			Detail: "Убедитесь, что открываются локальные сайты (.ru) без прокси, затем повторите диагностику.",
		})

	case s.ForeignTUNActive:
		rep.RootCauseID = "CAUSE_FOREIGN_TUN"
		rep.Severity = "warn"
		rep.Headline = fmt.Sprintf("Обнаружен сторонний TUN-адаптер (%s)", s.ForeignTUNName)
		rep.Explanation = "Другой VPN или системный перехватчик маршрутизирует трафик в свой интерфейс и может конфликтовать с режимом TUN."
		rep.Actions = append(rep.Actions, AdviceCard{
			ID:     "disable_foreign_vpn",
			Title:  "Отключите сторонний VPN на время работы",
			Detail: "Либо используйте режим Smart PAC (без TUN), чтобы не создавать конфликт таблиц маршрутизации.",
		})

	case s.ClockSkewWarning:
		rep.RootCauseID = "CAUSE_CLOCK_SKEW"
		rep.Severity = "critical"
		rep.Headline = "Возможен сбой системного времени"
		rep.Explanation = "При расхождении часов более 3 минут TLS 1.3 и токены PWP-5 не проходят проверку подлинности."
		rep.Actions = append(rep.Actions, AdviceCard{
			ID:     "sync_clock",
			Title:  "Синхронизируйте время Windows",
			Detail: "Откройте Параметры -> Время и язык -> Синхронизировать.",
		})

	case !s.PACReachable && s.EngineState != "disconnected":
		rep.RootCauseID = "CAUSE_PAC_UNREACHABLE"
		rep.Severity = "critical"
		rep.Headline = "Локальный Smart PAC сервер не отвечает"
		rep.Explanation = fmt.Sprintf("Порт 127.0.0.1:%d недоступен. Перезапустите обход или проверьте, не занят ли порт.", s.PACPort)
		rep.Actions = append(rep.Actions, AdviceCard{
			ID:     "restart_pac",
			Title:  "Перезапустите туннель",
			Detail: "Остановите и заново включите обход на главном экране.",
		})

	case s.PACMismatch:
		rep.RootCauseID = "CAUSE_PAC_MISMATCH"
		rep.Severity = "critical"
		rep.Headline = "Системный прокси Windows смотрит не на порт v4"
		rep.Explanation = fmt.Sprintf("В реестре прописано %q вместо 127.0.0.1:%d — браузеры и IDE идут мимо обхода. Перезапустите обход или отключите старую версию.", s.SystemAutoConfigURL, s.PACPort)
		rep.Actions = append(rep.Actions, AdviceCard{
			ID:     "fix_pac_reg",
			Title:  "Перепримените системный Smart PAC",
			Detail: "Остановите и заново включите обход на главном экране.",
		})

	case s.TUNZapretConflict:
		rep.RootCauseID = "CAUSE_TUN_ZAPRET_CONFLICT"
		rep.Severity = "warn"
		rep.Headline = fmt.Sprintf("Конфликт режима TUN с %s", s.ExternalDesyncTool)
		rep.Explanation = "Режим TUN перехватывает трафик в виртуальный адаптер мимо zapret — YouTube может перестать открываться. Переключитесь на Smart PAC, а Telegram подключите по SOCKS5 в 1 клик."
		rep.Actions = append(rep.Actions, AdviceCard{
			ID:     "disable_tun_zapret",
			Title:  "Отключите системный TUN в Настройках",
			Detail: "Переключитесь на Smart PAC и используйте кнопку «Telegram (SOCKS5)» на Главной.",
		})

	case s.AGEnvMissing:
		rep.RootCauseID = "CAUSE_AG_ENV_MISSING"
		rep.Severity = "warn"
		rep.Headline = "Antigravity IDE не привязан к локальному прокси (AG_LS_PROXY)"
		rep.Explanation = "Переменная AG_LS_PROXY не указывает на порт v4. Переподключите обход и перезапустите Antigravity IDE."
		rep.Actions = append(rep.Actions, AdviceCard{
			ID:     "restart_ag_proxy",
			Title:  "Переподключите обход и перезапустите IDE",
			Detail: "После включения обхода перезапустите Antigravity IDE, чтобы подхватить AG_LS_PROXY.",
		})

	case s.AntigravityFailed && s.EngineState != "disconnected":
		rep.RootCauseID = "CAUSE_ANTIGRAVITY_BLOCKED"
		rep.Severity = "critical"
		rep.Headline = "Antigravity API не отвечает через обход"
		rep.Explanation = "Проверка cloudcode-pa.googleapis.com через локальный прокси не прошла. Нажмите «Автопочинка» или смените регион-якорь."
		rep.Actions = append(rep.Actions, AdviceCard{
			ID:     "autofix_antigravity",
			Title:  "Нажмите «Автопочинка»",
			Detail: "Перенастроит локальный прокси (:17890/:17900), AG_LS_PROXY и проверит соединение.",
		})

	case s.TSPU16KBSuspected:
		rep.RootCauseID = "CAUSE_TSPU_16KB"
		rep.Severity = "warn"
		rep.Headline = "Подозрение на 16 КБ ТСПУ-ограничение провайдера"
		rep.Explanation = "Прямой handshake к AI API обрывается или сильно тормозит. Переключите профиль на Hydra-16 v2 (Anti-16KB)."
		rep.Actions = append(rep.Actions, AdviceCard{
			ID:     "profile_stealth",
			Title:  "Переключите профиль на «Макс. скрытность»",
			Detail: "Откройте «Настройки» -> Профиль транспорта -> Hydra-16 v2 (Anti-16KB).",
			Action: "set_stealth",
		})

	case s.IneligibleTiers > 0:
		rep.RootCauseID = "CAUSE_INELIGIBLE_TIERS"
		rep.Severity = "warn"
		rep.Headline = fmt.Sprintf("В логе Antigravity замечен ineligible_tiers (%d)", s.IneligibleTiers)
		rep.Explanation = "Аккаунт или регион мог зафиксироваться вне поддерживаемой страны. Включите Sticky Region и перейдите через «Чистый OAuth (3 мин)»."
		rep.Actions = append(rep.Actions, AdviceCard{
			ID:     "clean_oauth",
			Title:  "Пройдите Чистый OAuth (3 мин)",
			Detail: "На «Главной» запустите «Чистый OAuth 3 мин» и откройте чистое окно браузера (--disable-quic).",
		})

	case s.EngineState == "disconnected":
		rep.RootCauseID = "CAUSE_IDLE"
		rep.Severity = "ok"
		rep.Headline = "Готов к запуску (туннель остановлен)"
		rep.Explanation = "Базовая сеть и окружение в порядке. Нажмите «Подключить обход» на главном экране."

	default:
		rep.RootCauseID = "OK_HEALTHY"
		rep.Severity = "ok"
		rep.Headline = "Все ключевые узлы работают штатно"
		rep.Explanation = "Smart PAC и PWP-5 активны, конфликтов маршрутизации нет, Sticky Region удерживает стабильный выход."
	}

	rep.PlainReport = formatPlainPassport(rep, s)
	return rep
}

func buildNetNode(s SignalSnapshot) NodeStatus {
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
		return NodeStatus{ID: "transport", Label: "PWP-5", State: "ok", Summary: tr}
	case "preview":
		return NodeStatus{ID: "transport", Label: "PWP-5", State: "warn", Summary: "PAC Preview"}
	case "error":
		return NodeStatus{ID: "transport", Label: "PWP-5", State: "fail", Summary: "Ошибка"}
	default:
		return NodeStatus{ID: "transport", Label: "PWP-5", State: "idle", Summary: "Ожидание"}
	}
}

func buildPACNode(s SignalSnapshot) NodeStatus {
	if s.PACMismatch {
		return NodeStatus{ID: "pac", Label: "PAC", State: "fail", Summary: "Реестр: другой порт"}
	}
	if s.PACReachable {
		return NodeStatus{ID: "pac", Label: "PAC", State: "ok", LatencyMs: s.PACLatencyMs, Summary: fmt.Sprintf(":%d OK", s.PACPort)}
	}
	if s.EngineState == "disconnected" {
		return NodeStatus{ID: "pac", Label: "PAC", State: "idle", Summary: "Выкл"}
	}
	return NodeStatus{ID: "pac", Label: "PAC", State: "fail", Summary: "Не отвечает"}
}

func buildAccountHygieneNode(s SignalSnapshot) NodeStatus {
	if s.IneligibleTiers > 0 {
		return NodeStatus{ID: "hygiene", Label: "Антибан / ОС", State: "warn", Summary: fmt.Sprintf("tiers:%d", s.IneligibleTiers)}
	}
	if s.TUNZapretConflict {
		return NodeStatus{ID: "hygiene", Label: "Антибан / ОС", State: "warn", Summary: "TUN + zapret"}
	}
	if s.AGEnvMissing {
		return NodeStatus{ID: "hygiene", Label: "Антибан / ОС", State: "warn", Summary: "Нет AG_LS_PROXY"}
	}
	if s.ForeignTUNActive {
		return NodeStatus{ID: "hygiene", Label: "Антибан / ОС", State: "warn", Summary: s.ForeignTUNName}
	}
	return NodeStatus{ID: "hygiene", Label: "Антибан / ОС", State: "ok", Summary: "Чисто"}
}

func buildAINode(s SignalSnapshot) NodeStatus {
	if s.AIReachable {
		return NodeStatus{ID: "ai", Label: "AI API", State: "ok", LatencyMs: s.AILatencyMs, Summary: fmt.Sprintf("%d мс", s.AILatencyMs)}
	}
	if s.TSPU16KBSuspected {
		return NodeStatus{ID: "ai", Label: "AI API", State: "warn", Summary: "Блок/ТСПУ"}
	}
	return NodeStatus{ID: "ai", Label: "AI API", State: "idle", Summary: s.AIProbeSummary}
}

func formatPlainPassport(rep CausalReport, s SignalSnapshot) string {
	var b strings.Builder
	b.WriteString("=== PIXELTUNNEL v4 DIAGNOSTICS 3.0 (ZERO-TELEMETRY) ===\n")
	b.WriteString(fmt.Sprintf("Time: %s\n", rep.GeneratedAt))
	b.WriteString(fmt.Sprintf("State: %s | Transport: %s\n", s.EngineState, s.ActiveTransport))
	b.WriteString(fmt.Sprintf("Ports: %s | Mode: %s | Desync: %s\n", rep.SystemInfo["ports"], rep.SystemInfo["mode"], rep.SystemInfo["external_desync"]))
	b.WriteString(fmt.Sprintf("Registry AutoConfigURL: %s\n", rep.SystemInfo["pac_registry"]))
	b.WriteString(fmt.Sprintf("AG_LS_PROXY: %s\n", rep.SystemInfo["ag_ls_proxy"]))
	b.WriteString(fmt.Sprintf("RootCause: %s (%s)\n", rep.RootCauseID, rep.Severity))
	b.WriteString(fmt.Sprintf("Headline: %s\n", rep.Headline))
	for _, n := range rep.Nodes {
		b.WriteString(fmt.Sprintf("- [%s] %s: %s (%d ms)\n", strings.ToUpper(n.State), n.Label, n.Summary, n.LatencyMs))
	}
	if len(rep.Services) > 0 {
		b.WriteString("Services (via proxy):\n")
		for _, svc := range rep.Services {
			tag := "OK"
			if !svc.OK {
				tag = "FAIL"
			}
			b.WriteString(fmt.Sprintf("  - [%s] %s (%s): %s (%d ms)\n", tag, svc.Name, svc.Host, svc.Detail, svc.LatencyMs))
		}
	}
	return b.String()
}
