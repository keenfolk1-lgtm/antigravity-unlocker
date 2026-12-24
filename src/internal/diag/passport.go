package diag

import (
	"fmt"
	"net"
	"os"
	"regexp"
	"runtime"
	"strings"
	"unicode/utf8"

	"pixeltunnel-v4/internal/core"
)

const (
	maxSupportPassportBytes = 24 * 1024
	maxBotPassportBytes     = 1200
)

// PassportEnv carries non-secret runtime environment context for Support Passport (.txt).
type PassportEnv struct {
	AppVersion        string
	StickyRegion      string
	ActiveRegion      string
	Profile           string
	EffectiveProfile  string
	Mode              string
	FullTUN           bool
	ManifestVersion   int64
	UptimeSec         int64
	RadarTotal        int
	RadarDirect       int
	RadarProxied      int
	RadarBlockedCount int
	DiagSnap          core.PWP5DiagSnapshot
	DiagMatrix        core.DiagMatrixReport
	RecentXRayEvents  []string
	RecentEngineLogs  []string
	CrashLogPath      string
}

var (
	reUUID             = regexp.MustCompile(`(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b`)
	reLongHex          = regexp.MustCompile(`(?i)\b[0-9a-f]{32,}\b`)
	rePixelKey         = regexp.MustCompile(`(?i)\bPX-[A-Za-z0-9_-]{8,}\b`)
	reXPixelHeader     = regexp.MustCompile(`(?i)\bX-Pixel-[A-Za-z0-9-]+\s*[:=]\s*[^\s"'<>]+`)
	reCookieHeader     = regexp.MustCompile(`(?i)\bCookie\s*:\s*[^\r\n]+`)
	rePEMBlock         = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]+-----.*?-----END [A-Z0-9 ]+-----`)
	reJWT              = regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b`)
	reAPIKey           = regexp.MustCompile(`\b(?:sk-[A-Za-z0-9_-]{16,}|AIza[0-9A-Za-z_-]{20,}|ghp_[A-Za-z0-9]{20,})\b`)
	reAuthBasic        = regexp.MustCompile(`(?i)\bAuthorization\s*:\s*Basic\s+[^\s"'<>]+`)
	reBasicCred        = regexp.MustCompile(`(?i)\bBasic\s+[A-Za-z0-9+/]{12,}={0,2}`)
	reBearerToken      = regexp.MustCompile(`(?i)\bBearer\s+[^\s"'<>]+`)
	reURLUserInfo      = regexp.MustCompile(`(?i)((?:https?|socks[45]a?|ftp)://)[^\s/@"'<>]+@`)
	reWinINetUserInfo  = regexp.MustCompile(`(?i)((?:http|https|socks)=)[^\s/@;"'<>]+@`)
	reURLFragmentToken = regexp.MustCompile(`(?i)(https?://[^\s"'<>#]+)#(?:[^\s"'<>]*&)?(?:t|token|access_token|id_token|code)=[^\s"'<>]*`)
	reURLQuery         = regexp.MustCompile(`(?i)(https?://[^\s?#"'<>]+)\?[^\s#"'<>]*`)
	reTraceHex         = regexp.MustCompile(`(?i)\bTrace\s*[:=]\s*0x[0-9a-f]{8,}\b`)
	reEmail            = regexp.MustCompile(`\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b`)
	reWinUserPath      = regexp.MustCompile(`(?i)[A-Z]:[\\/]+Users[\\/]+[^\\/:*?"<>|\r\n]+`)
	reUnixHomePath     = regexp.MustCompile(`(?i)(?:/home/|/Users/)[^/\s]+`)
	reIPv4Octets       = regexp.MustCompile(`\b(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\b`)
	reIPv6Candidate    = regexp.MustCompile(`(?i)\b(?:[0-9a-f]{1,4}:){2,7}[0-9a-f]{0,4}\b|::[0-9a-f:]+`)
)

func stripPassportControlChars(in string) string {
	s := strings.ReplaceAll(in, "\r\n", "\n")
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '\n' || c == '\t' || (c >= 0x20 && c != 0x7F) {
			b.WriteByte(c)
		}
	}
	return b.String()
}

// sanitizeSingleLineValue strips NUL/C0/DEL control characters, collapses line breaks and tabs to
// single spaces, redacts secrets via SanitizePassportText, trims spaces, and caps length to maxRunes.
func sanitizeSingleLineValue(raw string, maxRunes int) string {
	if raw == "" {
		return ""
	}
	var b strings.Builder
	b.Grow(len(raw))
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		switch {
		case c == '\r' || c == '\n' || c == '\t':
			b.WriteByte(' ')
		case c >= 0x20 && c != 0x7F:
			b.WriteByte(c)
		}
	}
	cleaned := SanitizePassportText(b.String())
	cleaned = strings.Join(strings.Fields(cleaned), " ")
	if maxRunes > 0 {
		cleaned = TakeMaxRunes(cleaned, maxRunes)
	}
	return cleaned
}

// takeMaxUTF8Bytes truncates s to at most maxBytes bytes without splitting a multi-byte UTF-8 rune.
func takeMaxUTF8Bytes(s string, maxBytes int) string {
	if maxBytes <= 0 || len(s) <= maxBytes {
		return s
	}
	limit := maxBytes
	for limit > 0 && !utf8.RuneStart(s[limit]) {
		limit--
	}
	return s[:limit]
}

// SanitizePassportText scrubs usernames, Bearer/Basic auth, Pixel keys/tokens, JWT/API keys, PEM blocks, Cookie headers, URL/SOCKS credentials/queries/fragment tokens, Trace IDs, control bytes, emails, UUIDs, long hex secrets, and bare public IPv4/IPv6 addresses.
func SanitizePassportText(in string) string {
	out := stripPassportControlChars(in)
	out = rePEMBlock.ReplaceAllString(out, `<PEM-REDACTED>`)
	out = reWinUserPath.ReplaceAllString(out, `%USERPROFILE%`)
	out = reUnixHomePath.ReplaceAllString(out, `$HOME`)
	out = reAuthBasic.ReplaceAllString(out, `Authorization: Basic <CRED-REDACTED>`)
	out = reBasicCred.ReplaceAllString(out, `Basic <CRED-REDACTED>`)
	out = reCookieHeader.ReplaceAllString(out, `Cookie: <COOKIE-REDACTED>`)
	out = reXPixelHeader.ReplaceAllString(out, `X-Pixel-Header: <TOKEN-REDACTED>`)
	out = reURLFragmentToken.ReplaceAllString(out, `${1}#<TOKEN-REDACTED>`)
	out = reJWT.ReplaceAllString(out, `<JWT-REDACTED>`)
	out = reAPIKey.ReplaceAllString(out, `<APIKEY-REDACTED>`)
	out = rePixelKey.ReplaceAllString(out, `<PX-KEY-REDACTED>`)
	out = reBearerToken.ReplaceAllString(out, `Bearer <TOKEN-REDACTED>`)
	out = reURLUserInfo.ReplaceAllString(out, `${1}<USER-REDACTED>@`)
	out = reWinINetUserInfo.ReplaceAllString(out, `${1}<USER-REDACTED>@`)
	out = reURLQuery.ReplaceAllString(out, `${1}?<QUERY-REDACTED>`)
	out = reEmail.ReplaceAllString(out, `<EMAIL-REDACTED>`)
	out = reTraceHex.ReplaceAllString(out, `Trace: <TRACE-REDACTED>`)
	out = reUUID.ReplaceAllString(out, `<UUID-REDACTED>`)
	out = reLongHex.ReplaceAllString(out, `<HEX-REDACTED>`)
	out = reIPv4Octets.ReplaceAllStringFunc(out, func(match string) string {
		ip := net.ParseIP(match)
		if ip == nil {
			return match
		}
		ip4 := ip.To4()
		if ip4 == nil || ip4.IsLoopback() || ip4.IsPrivate() || ip4.IsUnspecified() || ip4.IsLinkLocalUnicast() {
			return match
		}
		return `<IP-REDACTED>`
	})
	out = reIPv6Candidate.ReplaceAllStringFunc(out, func(match string) string {
		ip := net.ParseIP(match)
		if ip == nil || ip.To4() != nil {
			return match
		}
		if ip.IsLoopback() || ip.IsUnspecified() || ip.IsLinkLocalUnicast() || ip.IsPrivate() {
			return match
		}
		return `<IPV6-REDACTED>`
	})
	return out
}

// MaskPublicIPv4 masks real ISP/client IPv4 addresses into x.x.*.* while keeping loopback/test literals intact.
func MaskPublicIPv4(ip string) string {
	s := strings.TrimSpace(ip)
	if s == "" || s == "sandbox" || s == "n/a" || strings.HasPrefix(s, "127.") || strings.HasPrefix(s, "ERR(") {
		return s
	}
	return reIPv4Octets.ReplaceAllString(s, `$1.$2.*.*`)
}

// BuildBotPassportCard produces a compact (<=1.2KB), secret-free, zero-history summary card
// suitable for pasting directly into the Telegram helper bot (no "Schema: PT2" header).
func BuildBotPassportCard(rep CausalReport, fix *AutoFixOutcome, env PassportEnv) string {
	var b strings.Builder
	writePassportCore(&b, rep, fix, env, true)
	sanitized := SanitizePassportText(b.String())
	if len(sanitized) <= maxBotPassportBytes {
		return sanitized
	}
	return truncatePassportUTF8(sanitized, maxBotPassportBytes)
}

func writePassportCore(b *strings.Builder, rep CausalReport, fix *AutoFixOutcome, env PassportEnv, compact bool) {
	appVer := nonEmptyStr(env.AppVersion, core.AppVersion)
	if compact {
		b.WriteString(fmt.Sprintf("PixelTunnel %s | %s/%s | Symptom: %s\n", appVer, runtime.GOOS, runtime.GOARCH, nonEmptyStr(rep.Symptom, "full")))
	} else {
		b.WriteString(fmt.Sprintf("=== PIXELTUNNEL %s SUPPORT PASSPORT (ZERO-SECRETS / ZERO-HISTORY) ===\n", appVer))
		b.WriteString(fmt.Sprintf("Time: %s | OS: %s/%s | Symptom: %s\n", rep.GeneratedAt, runtime.GOOS, runtime.GOARCH, nonEmptyStr(rep.Symptom, "full")))
	}
	b.WriteString(fmt.Sprintf("Mode: %s | Profile: %s (%s) | StickyRegion: %s | ActiveRegion: %s\n",
		nonEmptyStr(env.Mode, rep.SystemInfo["mode"]),
		nonEmptyStr(env.Profile, "auto"),
		nonEmptyStr(env.EffectiveProfile, env.Profile),
		nonEmptyStr(env.StickyRegion, "auto"),
		nonEmptyStr(env.ActiveRegion, "auto"),
	))
	if !compact {
		b.WriteString(fmt.Sprintf("Manifest: PTM3 v%d | UptimeSec: %d | Elevated: %s | ClockOffsetSec: %s\n",
			env.ManifestVersion, env.UptimeSec, rep.SystemInfo["is_elevated"], rep.SystemInfo["clock_skew_sec"]))
		b.WriteString(fmt.Sprintf("Ports: %s | Desync: %s | Port17890Owner: %s\n",
			rep.SystemInfo["ports"], rep.SystemInfo["external_desync"], nonEmptyStr(rep.SystemInfo["port_17890_owner"], "none")))
		b.WriteString(fmt.Sprintf("RegistryPAC: %s | AG_LS_PROXY: %s | ManualProxy: %s\n",
			rep.SystemInfo["pac_registry"], rep.SystemInfo["ag_ls_proxy"], nonEmptyStr(rep.SystemInfo["manual_proxy"], "none")))
		b.WriteString(fmt.Sprintf("Clamped16KB: %s | DPIStrategy: %s | IPv6Leak: %s | IDELeakedSockets: %s | IneligibleTiers: %s\n",
			rep.SystemInfo["clamped_16kb"], nonEmptyStr(env.DiagSnap.Carrier, "none"),
			rep.SystemInfo["ipv6_leak"], nonEmptyStr(rep.SystemInfo["ide_leaked_sockets"], "0"), rep.SystemInfo["ineligible_tiers"]))
		if cpa := strings.TrimSpace(rep.SystemInfo["conflicting_proxy_apps"]); cpa != "" {
			b.WriteString(fmt.Sprintf("ConflictingProxyApps: %s\n", cpa))
		}
	}

	tunScope := strings.TrimSpace(rep.SystemInfo["tun_scope"])
	if tunScope == "" {
		modeEff := strings.TrimSpace(nonEmptyStr(env.Mode, rep.SystemInfo["mode"]))
		if env.FullTUN {
			tunScope = "full"
		} else if strings.EqualFold(modeEff, "tun") || rep.SystemInfo["tun_active"] == "true" {
			tunScope = "smart"
		}
	}
	tunExtra := ""
	if wfpVal := strings.TrimSpace(rep.SystemInfo["tun_wfp_active"]); wfpVal != "" {
		tunExtra += " | wfp_smhnr=" + wfpVal
	}
	if v6Val := strings.TrimSpace(rep.SystemInfo["tun_ipv6_sinkhole"]); v6Val != "" {
		tunExtra += " | v6_sinkhole=" + v6Val
	}
	wfpErr := sanitizeSingleLineValue(rep.SystemInfo["tun_wfp_error"], 120)
	if wfpErr != "" {
		wfpDisplay := wfpErr
		if compact {
			wfpDisplay = takeMaxUTF8Bytes(TakeMaxRunes(wfpDisplay, 48), 64)
		}
		tunExtra += " | wfp_err=" + wfpDisplay
	}
	if rawIP, ok := rep.SystemInfo["tun_direct_ip"]; ok && rawIP != "" {
		if tunScope != "" {
			b.WriteString(fmt.Sprintf("TUN: active=%s | up=%s | direct_ip=%s | last_err=%s | scope=%s%s\n",
				rep.SystemInfo["tun_active"], nonEmptyStr(rep.SystemInfo["tun_adapter_up"], "n/a"),
				MaskPublicIPv4(rawIP), nonEmptyStr(rep.SystemInfo["tun_last_error"], "none"), tunScope, tunExtra))
		} else {
			b.WriteString(fmt.Sprintf("TUN: active=%s | up=%s | direct_ip=%s | last_err=%s%s\n",
				rep.SystemInfo["tun_active"], nonEmptyStr(rep.SystemInfo["tun_adapter_up"], "n/a"),
				MaskPublicIPv4(rawIP), nonEmptyStr(rep.SystemInfo["tun_last_error"], "none"), tunExtra))
		}
	} else if tunScope != "" || rep.SystemInfo["tun_last_error"] != "" || wfpErr != "" {
		b.WriteString(fmt.Sprintf("TUN: active=%s | up=%s | direct_ip=%s | last_err=%s | scope=%s%s\n",
			nonEmptyStr(rep.SystemInfo["tun_active"], "false"), nonEmptyStr(rep.SystemInfo["tun_adapter_up"], "n/a"),
			"n/a", nonEmptyStr(rep.SystemInfo["tun_last_error"], "none"), nonEmptyStr(tunScope, "smart"), tunExtra))
	}

	if !compact {
		if av := rep.SystemInfo["av_mitm"]; av != "" {
			b.WriteString(fmt.Sprintf("AV_SSL_MITM: %s\n", av))
		}
		if h := rep.SystemInfo["hosts_anomalies"]; h != "" {
			b.WriteString(fmt.Sprintf("HostsAnomalies: %s\n", h))
		}
		if gc := strings.TrimSpace(rep.SystemInfo["google_geo_country"]); gc != "" {
			b.WriteString(fmt.Sprintf("GoogleTermsGeo: %s\n", gc))
		}
		if gb := strings.TrimSpace(rep.SystemInfo["google_geo_bypass"]); gb != "" {
			b.WriteString(fmt.Sprintf("GoogleTermsBypass: %s\n", gb))
		}
		if ge := strings.TrimSpace(rep.SystemInfo["google_geo_err"]); ge != "" {
			b.WriteString(fmt.Sprintf("GoogleTermsErr: %s\n", ge))
		}
		if rep.SystemInfo["google_geo_tun_unverified"] == "true" {
			b.WriteString("GoogleTermsTUNUnverified: true\n")
		}
		if agLine := formatAntigravityLogLine(rep.SystemInfo); agLine != "" {
			b.WriteString(fmt.Sprintf("AntigravityLog: %s\n", agLine))
		}
		if agPlans := strings.TrimSpace(rep.SystemInfo["ag_plans_summary"]); agPlans != "" {
			b.WriteString(fmt.Sprintf("AntigravityPlans: %s\n", agPlans))
		}
	} else {
		if agCompact := formatAntigravityBotLine(rep.SystemInfo); agCompact != "" {
			b.WriteString(fmt.Sprintf("AG: %s\n", agCompact))
		}
	}

	b.WriteString(fmt.Sprintf("PrimaryCause: %s (%s) — %s\n", rep.RootCauseID, rep.Severity, rep.Headline))
	if !compact && len(rep.RootCauses) > 1 {
		b.WriteString("AllRootCauses:\n")
		for _, rc := range rep.RootCauses {
			b.WriteString(fmt.Sprintf("  - [%s] %s: %s\n", rc.Severity, rc.ID, rc.Headline))
		}
	}

	if compact {
		if env.DiagMatrix.Classification != "" {
			b.WriteString(fmt.Sprintf("DiagMatrix: %s\n", env.DiagMatrix.Classification))
		}
		b.WriteString(fmt.Sprintf("PWP5Diag: carrier=%s node=%s\n",
			nonEmptyStr(env.DiagSnap.Carrier, "none"), nonEmptyStr(env.DiagSnap.Node, "none")))
		if fix != nil && len(fix.Steps) > 0 {
			b.WriteString(fmt.Sprintf("AutoFixTrace (fixed=%v rolledBack=%v):\n", fix.Fixed, fix.RolledBack))
			for _, st := range fix.Steps {
				b.WriteString(fmt.Sprintf("  - [%s] %s\n", st.Status, TakeMaxRunes(st.Title, 40)))
			}
		}
		return
	}

	b.WriteString(fmt.Sprintf("RouteRadarCounts (aggregate only, no history): total=%d direct=%d proxied=%d suspected_blocked=%d\n",
		env.RadarTotal, env.RadarDirect, env.RadarProxied, env.RadarBlockedCount))

	b.WriteString(fmt.Sprintf("PWP5Diag: carrier=%s node=%s reqs=%d stalls=%d decoy=%d retrans=%d ooo=%d streams=%d+%d txq=%dB unacked_ms=%d last_rx_ms=%d dpi_trace=%v\n",
		nonEmptyStr(env.DiagSnap.Carrier, "none"), nonEmptyStr(env.DiagSnap.Node, "none"), env.DiagSnap.HydraReqs, env.DiagSnap.HydraBodyStalls,
		env.DiagSnap.HydraDecoyHTML, env.DiagSnap.Retransmits, env.DiagSnap.RxOOOLen,
		env.DiagSnap.AIStreams, env.DiagSnap.BulkStreams, env.DiagSnap.HydraTXQueueBytes,
		env.DiagSnap.OldestUnackedMs, env.DiagSnap.LastRxAgeMs, env.DiagSnap.DPITrace))

	if len(rep.Nodes) > 0 {
		b.WriteString("Nodes:\n")
		for _, n := range rep.Nodes {
			b.WriteString(fmt.Sprintf("  - [%s] %s: %s (%d ms)\n", strings.ToUpper(n.State), n.Label, n.Summary, n.LatencyMs))
		}
	}
	if len(rep.Services) > 0 {
		b.WriteString("ServiceChecks (built-in probes only):\n")
		for _, sc := range rep.Services {
			b.WriteString(fmt.Sprintf("  - [%v] %s (%s): %s (%d ms)\n", sc.OK, sc.Name, sc.Host, sc.Detail, sc.LatencyMs))
		}
	}
	if len(env.DiagMatrix.Probes) > 0 {
		b.WriteString(fmt.Sprintf("DiagMatrix (%s, %d ms):\n", env.DiagMatrix.Classification, env.DiagMatrix.DurationMs))
		for _, row := range env.DiagMatrix.Probes {
			b.WriteString(fmt.Sprintf("  - %s: tcp=%dms tls=%v phantom=%v 36kb=%v hydra4kb=%dms detail=%s\n",
				row.Target, row.TCPMs, row.TLSOK, row.PhantomOK, row.Probe36KB, row.Hydra4KBMs, row.Detail))
		}
	}

	if fix != nil && len(fix.Steps) > 0 {
		b.WriteString(fmt.Sprintf("AutoFixTrace (fixed=%v rolledBack=%v):\n", fix.Fixed, fix.RolledBack))
		for _, st := range fix.Steps {
			b.WriteString(fmt.Sprintf("  - [%s] %s: %s (%d ms)\n", st.Status, st.Title, st.Detail, st.DurationMs))
		}
	}
}

func formatAntigravityLogLine(sys map[string]string) string {
	if len(sys) == 0 {
		return ""
	}
	var parts []string
	if v := strings.TrimSpace(sys["ag_app_version"]); v != "" {
		parts = append(parts, "app="+v)
	}
	if v := strings.TrimSpace(sys["ag_ls_version"]); v != "" {
		parts = append(parts, "ls="+v)
	}
	if upd := strings.TrimSpace(sys["ag_update_version"]); upd != "" {
		state := nonEmptyStr(sys["ag_update_state"], "available")
		parts = append(parts, fmt.Sprintf("update=%s (%s)", upd, state))
	}
	if v := strings.TrimSpace(sys["ag_auth_outcome"]); v != "" {
		parts = append(parts, "auth="+v)
	}
	if v := strings.TrimSpace(sys["ag_auth_plan_resolution"]); v != "" {
		parts = append(parts, "plan="+v)
	}
	if v := strings.TrimSpace(sys["ag_auth_account_kind"]); v != "" {
		parts = append(parts, "kind="+v)
	}
	errKind := strings.TrimSpace(sys["ag_auth_error_kind"])
	if errKind != "" {
		parts = append(parts, "err="+errKind)
	}
	if failKind := strings.TrimSpace(sys["ag_auth_failure_kind"]); failKind != "" && failKind != errKind {
		parts = append(parts, "fail="+failKind)
	}
	if v := strings.TrimSpace(sys["ag_auth_error_stage"]); v != "" {
		parts = append(parts, "stage="+v)
	}
	if v := strings.TrimSpace(sys["ag_auth_last_step"]); v != "" {
		parts = append(parts, "step="+v)
	}
	if v := strings.TrimSpace(sys["ag_auth_loopback"]); v != "" {
		parts = append(parts, "loopback="+v)
	}
	if v := strings.TrimSpace(sys["ag_auth_lca_ms"]); v != "" {
		parts = append(parts, "lca_ms="+v)
	}
	return strings.Join(parts, " | ")
}

func formatAntigravityBotLine(sys map[string]string) string {
	if len(sys) == 0 {
		return ""
	}
	var parts []string
	ver := nonEmptyStr(sys["ag_app_version"], sys["ag_ls_version"])
	upd := strings.TrimSpace(sys["ag_update_version"])
	tag := "avail"
	if strings.TrimSpace(sys["ag_update_state"]) == "downloaded" {
		tag = "dl"
	}
	switch {
	case ver != "" && upd != "":
		parts = append(parts, fmt.Sprintf("v%s->%s(%s)", ver, upd, tag))
	case ver != "":
		parts = append(parts, "v"+ver)
	case upd != "":
		parts = append(parts, fmt.Sprintf("upd=%s(%s)", upd, tag))
	}
	if v := strings.TrimSpace(sys["ag_auth_outcome"]); v != "" {
		parts = append(parts, "auth="+v)
	}
	if v := strings.TrimSpace(sys["ag_auth_plan_resolution"]); v != "" {
		parts = append(parts, "plan="+v)
	}
	if errTok := nonEmptyStr(sys["ag_auth_error_kind"], sys["ag_auth_failure_kind"]); errTok != "" {
		parts = append(parts, "err="+errTok)
	}
	if v := strings.TrimSpace(sys["ag_plans_listed"]); v != "" {
		parts = append(parts, "listed="+v)
	}
	return strings.Join(parts, " | ")
}

// BuildSupportPassport produces a compact (<=24KB), zero-secrets, zero-browsing-history .txt passport
// for escalation ONLY after diagnostics / closed-loop AutoFix.
func BuildSupportPassport(rep CausalReport, fix *AutoFixOutcome, env PassportEnv) string {
	var b strings.Builder
	writePassportCore(&b, rep, fix, env, false)
	if len(env.RecentXRayEvents) > 0 {
		b.WriteString("RecentXRayEvents:\n")
		start := 0
		if len(env.RecentXRayEvents) > 15 {
			start = len(env.RecentXRayEvents) - 15
		}
		for _, ev := range env.RecentXRayEvents[start:] {
			b.WriteString("  " + ev + "\n")
		}
	}
	if len(env.RecentEngineLogs) > 0 {
		b.WriteString("RecentEngineLogs:\n")
		start := 0
		if len(env.RecentEngineLogs) > 20 {
			start = len(env.RecentEngineLogs) - 20
		}
		for _, ln := range env.RecentEngineLogs[start:] {
			b.WriteString("  " + ln + "\n")
		}
	}
	if crashTail := readScrubbedCrashTail(env.CrashLogPath, 4096, 40); crashTail != "" {
		b.WriteString("CrashLogTail:\n")
		b.WriteString(crashTail)
		if !strings.HasSuffix(crashTail, "\n") {
			b.WriteString("\n")
		}
	}

	sanitized := SanitizePassportText(b.String())
	return truncatePassportUTF8(sanitized, maxSupportPassportBytes)
}

func truncatePassportUTF8(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	const truncSuffix = "\n... [truncated <=24KB]\n"
	limit := maxBytes - len(truncSuffix)
	if limit <= 0 {
		return ""
	}
	for limit > 0 && !utf8.RuneStart(s[limit]) {
		limit--
	}
	return s[:limit] + truncSuffix
}

func readScrubbedCrashTail(path string, maxBytes int, maxLines int) string {
	p := strings.TrimSpace(path)
	if p == "" {
		return ""
	}
	f, err := os.Open(p)
	if err != nil {
		return ""
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil || info.Size() <= 0 {
		return ""
	}
	offset := int64(0)
	if info.Size() > int64(maxBytes) {
		offset = info.Size() - int64(maxBytes)
	}
	if _, err := f.Seek(offset, 0); err != nil {
		return ""
	}
	buf := make([]byte, maxBytes)
	n, _ := f.Read(buf)
	if n <= 0 {
		return ""
	}
	lines := strings.Split(strings.ReplaceAll(string(buf[:n]), "\r\n", "\n"), "\n")
	if len(lines) > maxLines {
		lines = lines[len(lines)-maxLines:]
	}
	return strings.Join(lines, "\n")
}
