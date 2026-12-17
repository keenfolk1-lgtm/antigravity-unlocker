package diag

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"pixeltunnel-v4/internal/core"
)

func TestDiagV44PassiveAILeaksAndNonDestructiveAdvice(t *testing.T) {
	t.Setenv("PIXEL_TEST_LOCAL_SANDBOX", "1")

	tests := []struct {
		name           string
		sockets        []core.SocketProcessInfo
		wantRootCause  string
		wantActions    []string
		forbidActions  []string
		wantDetailSub  string
	}{
		{
			name: "Claude Code CLI leak offers smart TUN and copy_cli_proxy_env with actual port",
			sockets: []core.SocketProcessInfo{
				{PID: 501, Process: "claude.exe", ProcessPath: `C:\Users\dev\.local\bin\claude.exe`, RemoteIP: "160.79.104.10", RemotePort: 443, State: "ESTABLISHED"},
			},
			wantRootCause: "CAUSE_CLI_NEEDS_TUN",
			wantActions:   []string{"switch_smart_tun", "copy_cli_proxy_env"},
			forbidActions: []string{"restart_ide", "restart_codex"},
			wantDetailSub: "17955",
		},
		{
			name: "Gemini CLI leak over IPv6 offers smart TUN and copy_cli_proxy_env",
			sockets: []core.SocketProcessInfo{
				{PID: 502, Process: "gemini-cli.exe", ProcessPath: `C:\tools\gemini-cli.exe`, RemoteIP: "2a00:1450:4001:829::200a", RemotePort: 443, State: "ESTABLISHED"},
			},
			wantRootCause: "CAUSE_CLI_NEEDS_TUN",
			wantActions:   []string{"switch_smart_tun", "copy_cli_proxy_env"},
			forbidActions: []string{"restart_ide"},
			wantDetailSub: "NO_PROXY",
		},
		{
			name: "Cursor IDE leak offers relaunch_cursor without mutating settings.json",
			sockets: []core.SocketProcessInfo{
				{PID: 503, Process: "Cursor.exe", ProcessPath: `C:\Users\dev\AppData\Local\Programs\cursor\Cursor.exe`, RemoteIP: "34.117.59.81", RemotePort: 443, State: "ESTABLISHED"},
			},
			wantRootCause: "CAUSE_CLI_NEEDS_TUN",
			wantActions:   []string{"switch_smart_tun", "relaunch_cursor"},
			forbidActions: []string{"restart_ide"},
			wantDetailSub: "--proxy-server=http://127.0.0.1:17955",
		},
		{
			name: "Windsurf language_server identified by path emits relaunch_windsurf not Antigravity restart_ide",
			sockets: []core.SocketProcessInfo{
				{PID: 504, Process: "language_server_windows_x64.exe", ProcessPath: `C:\Users\dev\AppData\Local\Programs\Windsurf\resources\app\extensions\windsurf\bin\language_server_windows_x64.exe`, RemoteIP: "35.223.10.20", RemotePort: 443, State: "ESTABLISHED"},
			},
			wantRootCause: "CAUSE_CLI_NEEDS_TUN",
			wantActions:   []string{"switch_smart_tun", "relaunch_windsurf"},
			forbidActions: []string{"restart_ide"},
			wantDetailSub: "User/settings.json",
		},
		{
			name: "Antigravity language_server keeps CAUSE_IDE_LAUNCHED_BEFORE_TUNNEL and restart_ide",
			sockets: []core.SocketProcessInfo{
				{PID: 505, Process: "language_server_windows_x64.exe", ProcessPath: `C:\Users\dev\AppData\Local\Programs\Antigravity\bin\language_server_windows_x64.exe`, RemoteIP: "142.250.74.14", RemotePort: 443, State: "ESTABLISHED"},
			},
			wantRootCause: "CAUSE_IDE_LAUNCHED_BEFORE_TUNNEL",
			wantActions:   []string{"restart_ide"},
			forbidActions: []string{"relaunch_windsurf", "copy_cli_proxy_env"},
			wantDetailSub: "AG_LS_PROXY",
		},
		{
			name: "Codex leak preserves switch_smart_tun and restart_codex",
			sockets: []core.SocketProcessInfo{
				{PID: 506, Process: "codex.exe", ProcessPath: `C:\Program Files\Codex\codex.exe`, RemoteIP: "104.18.32.47", RemotePort: 443, State: "ESTABLISHED"},
			},
			wantRootCause: "CAUSE_CLI_NEEDS_TUN",
			wantActions:   []string{"switch_smart_tun", "restart_codex"},
			forbidActions: []string{"copy_cli_proxy_env", "relaunch_cursor"},
			wantDetailSub: "Codex",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			rep := RunProbes(t.Context(), ProbeInputs{
				Symptom:       "full",
				EngineState:   "connected",
				Mode:          "pac",
				PACPort:       17955,
				HTTPProxyPort: 17955,
				SOCKSPort:     17956,
				LiveProbeHooks: &LiveProbeHooks{
					LeakedSockets: func(httpPort, socksPort int) []core.SocketProcessInfo {
						return tc.sockets
					},
				},
			})

			if rep.RootCauseID != tc.wantRootCause {
				// In sandbox RunProbes PACReachable is false when no local PAC server runs, so verify RootCauses directly too.
				found := false
				for _, rc := range rep.RootCauses {
					if rc.ID == tc.wantRootCause {
						found = true
						break
					}
				}
				if !found {
					t.Fatalf("missing root cause %q in %+v (primary=%q)", tc.wantRootCause, rep.RootCauses, rep.RootCauseID)
				}
			}

			gotActs := make(map[string]AdviceCard, len(rep.Actions))
			for _, a := range rep.Actions {
				gotActs[a.Action] = a
			}
			for _, wantAct := range tc.wantActions {
				if _, ok := gotActs[wantAct]; !ok {
					t.Fatalf("expected action %q in %+v", wantAct, rep.Actions)
				}
			}
			for _, badAct := range tc.forbidActions {
				if _, ok := gotActs[badAct]; ok {
					t.Fatalf("unexpected forbidden action %q in %+v", badAct, rep.Actions)
				}
			}
			if tc.wantDetailSub != "" {
				matched := false
				for _, a := range rep.Actions {
					if strings.Contains(a.Detail, tc.wantDetailSub) || strings.Contains(a.Title, tc.wantDetailSub) {
						matched = true
						break
					}
				}
				if !matched {
					t.Fatalf("expected at least one card to mention %q, got %+v", tc.wantDetailSub, rep.Actions)
				}
			}
		})
	}
}

func TestDiagV44PreservesExistingIneligibleTiersAndAGEnvMissing(t *testing.T) {
	rep := EvaluateCausality(SignalSnapshot{
		InternetReachable: true,
		PACReachable:      true,
		PACPort:           17890,
		EngineState:       "connected",
		Mode:              "pac",
		AIReachable:       true,
		AGEnvMissing:      true,
		IneligibleTiers:   3,
	})
	seen := make(map[string]bool)
	for _, rc := range rep.RootCauses {
		seen[rc.ID] = true
	}
	if !seen["CAUSE_AG_ENV_MISSING"] {
		t.Fatalf("expected CAUSE_AG_ENV_MISSING preserved, got %+v", rep.RootCauses)
	}
	if !seen["CAUSE_INELIGIBLE_TIERS"] {
		t.Fatalf("expected CAUSE_INELIGIBLE_TIERS preserved, got %+v", rep.RootCauses)
	}
}

func TestDiagV44HonestWSL2Diagnostics(t *testing.T) {
	t.Run("mirrored mode notes 127.0.0.1 works directly without false warning", func(t *testing.T) {
		rep := EvaluateCausality(SignalSnapshot{
			InternetReachable: true,
			PACReachable:      true,
			PACPort:           17890,
			EngineState:       "connected",
			Mode:              "pac",
			AIReachable:       true,
			WSLBridgeEnabled:  true,
			WSLNetworkingMode: "mirrored",
			WSLAutoProxy:      true,
		})
		if rep.RootCauseID != "OK_HEALTHY" || rep.Severity != "ok" {
			t.Fatalf("expected OK_HEALTHY/ok in mirrored mode, got %q/%q", rep.RootCauseID, rep.Severity)
		}
		if rep.SystemInfo["wsl_networking_mode"] != "mirrored" {
			t.Fatalf("expected wsl_networking_mode=mirrored, got %q", rep.SystemInfo["wsl_networking_mode"])
		}
		if !strings.Contains(rep.SystemInfo["wsl_status"], "127.0.0.1") {
			t.Fatalf("expected wsl_status to mention 127.0.0.1, got %q", rep.SystemInfo["wsl_status"])
		}
		if len(rep.Actions) == 0 || rep.Actions[0].Action != "copy_wsl_proxy_env" || !strings.Contains(rep.Actions[0].Detail, "127.0.0.1") {
			t.Fatalf("expected mirrored info card mentioning 127.0.0.1, got %+v", rep.Actions)
		}
	})

	t.Run("NAT mode with bridge bound warns about Windows Firewall 172.16.x.x (never false OK)", func(t *testing.T) {
		rep := EvaluateCausality(SignalSnapshot{
			InternetReachable: true,
			PACReachable:      true,
			PACPort:           17890,
			EngineState:       "connected",
			Mode:              "pac",
			AIReachable:       true,
			WSLBridgeEnabled:  true,
			WSLBridgeIP:       "172.24.16.1",
			WSLNetworkingMode: "nat",
			WSLAutoProxy:      true,
		})
		if rep.RootCauseID == "OK_HEALTHY" || rep.Severity == "ok" {
			t.Fatalf("NAT + bridge enabled must NEVER return false OK_HEALTHY, got %q/%q", rep.RootCauseID, rep.Severity)
		}
		if rep.RootCauseID != "CAUSE_WSL_NAT_FIREWALL" || rep.Severity != "warn" {
			t.Fatalf("got %q/%q, want CAUSE_WSL_NAT_FIREWALL/warn", rep.RootCauseID, rep.Severity)
		}
		if !strings.Contains(rep.Explanation, "Firewall") || !strings.Contains(rep.Explanation, "172.16.x.x") {
			t.Fatalf("expected Firewall + 172.16.x.x warning in Explanation, got %q", rep.Explanation)
		}
		if rep.Nodes[3].ID != "hygiene" || rep.Nodes[3].State != "warn" {
			t.Fatalf("expected hygiene node warn in WSL NAT mode, got %+v", rep.Nodes[3])
		}
	})

	t.Run("NAT mode with bridge enabled but unbound warns clearly", func(t *testing.T) {
		rep := EvaluateCausality(SignalSnapshot{
			InternetReachable: true,
			PACReachable:      true,
			PACPort:           17890,
			EngineState:       "connected",
			Mode:              "pac",
			AIReachable:       true,
			WSLBridgeEnabled:  true,
			WSLBridgeIP:       "",
			WSLNetworkingMode: "nat",
		})
		if rep.RootCauseID != "CAUSE_WSL_BRIDGE_UNBOUND" || rep.Severity != "warn" {
			t.Fatalf("got %q/%q, want CAUSE_WSL_BRIDGE_UNBOUND/warn", rep.RootCauseID, rep.Severity)
		}
	})

	t.Run("env command builders include actual port, NO_PROXY, and mirrored vs NAT host", func(t *testing.T) {
		cliCmd := BuildCLIProxyEnvCommand(17955)
		if !strings.Contains(cliCmd, "127.0.0.1:17955") || !strings.Contains(cliCmd, "NO_PROXY") || !strings.Contains(cliCmd, ".ru") {
			t.Fatalf("unexpected CLI env command: %q", cliCmd)
		}
		wslMirrored := BuildWSLProxyEnvCommand("172.24.16.1", 17955, true)
		if !strings.Contains(wslMirrored, "http://127.0.0.1:17955") {
			t.Fatalf("expected mirrored WSL command to use 127.0.0.1:17955, got %q", wslMirrored)
		}
		wslNAT := BuildWSLProxyEnvCommand("172.24.16.1", 17955, false)
		if !strings.Contains(wslNAT, "http://172.24.16.1:17955") || !strings.Contains(wslNAT, "NO_PROXY=") {
			t.Fatalf("expected NAT WSL command to use 172.24.16.1:17955 + NO_PROXY, got %q", wslNAT)
		}
	})
}

func TestDiagV44ViaProxySiteCheckDetects403AndCFChallenge(t *testing.T) {
	// Loopback proxy server simulating a 403 geo-blocked upstream and a CF challenge page.
	var mode string
	proxySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch mode {
		case "403":
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte("Access denied in your region"))
		case "cf":
			w.Header().Set("Cf-Mitigated", "challenge")
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte("<html><title>Just a moment...</title>cloudflare /cdn-cgi/challenge-platform/</html>"))
		default:
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("<html>OK</html>"))
		}
	}))
	defer proxySrv.Close()

	u, err := url.Parse(proxySrv.URL)
	if err != nil {
		t.Fatalf("parse proxy url: %v", err)
	}
	port, err := strconv.Atoi(u.Port())
	if err != nil {
		t.Fatalf("parse proxy port: %v", err)
	}

	mode = "403"
	_, st, geo, reason, err := httpGetViaProxySiteCheck(t.Context(), port, "http://example.test/", 2*time.Second)
	if err != nil || st != http.StatusForbidden || !geo || reason == "" {
		t.Fatalf("403 check: st=%d geo=%v reason=%q err=%v", st, geo, reason, err)
	}

	mode = "cf"
	_, st, geo, reason, err = httpGetViaProxySiteCheck(t.Context(), port, "http://example.test/", 2*time.Second)
	if err != nil || !geo || !strings.Contains(reason, "Cloudflare") {
		t.Fatalf("CF check: st=%d geo=%v reason=%q err=%v", st, geo, reason, err)
	}

	mode = "ok"
	_, st, geo, _, err = httpGetViaProxySiteCheck(t.Context(), port, "http://example.test/", 2*time.Second)
	if err != nil || st != http.StatusOK || geo {
		t.Fatalf("OK check: st=%d geo=%v err=%v", st, geo, err)
	}
}
