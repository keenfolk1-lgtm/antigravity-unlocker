package diag

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestHTTPGetDirectNoProxyIgnoresEnvProxy(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("203.0.113.42\n"))
	}))
	defer ts.Close()

	// Point env proxy to an invalid address to prove Proxy: nil bypasses proxy settings.
	t.Setenv("HTTP_PROXY", "http://127.0.0.1:1")
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:1")

	ipStr, _, err := httpGetDirectNoProxy(t.Context(), ts.URL, 2*time.Second)
	if err != nil {
		t.Fatalf("httpGetDirectNoProxy failed despite direct server: %v", err)
	}
	if ipStr != "203.0.113.42" {
		t.Fatalf("expected 203.0.113.42, got %q", ipStr)
	}
}

func TestRunProbesAndCausalityHonestTUNL3(t *testing.T) {
	t.Setenv("PIXEL_TEST_LOCAL_SANDBOX", "1")

	tests := []struct {
		name          string
		snap          SignalSnapshot
		wantCause     string
		wantSeverity  string
		wantNodeState string
		wantSubstr    string
	}{
		{
			name: "healthy active TUN shows adapter and direct IP",
			snap: SignalSnapshot{
				InternetReachable: true,
				PACReachable:      true,
				PACPort:           17900,
				EngineState:       "connected",
				Mode:              "tun",
				TUNActive:         true,
				TUNAdapterName:    "PixelTunnel v4",
				TUNAdapterUp:      true,
				TUNProbeRan:       true,
				IsElevated:        true,
				TUNDirectIP:       "198.51.100.77",
				TUNDirectIPLatMs:  42,
			},
			wantCause:     "OK_HEALTHY",
			wantSeverity:  "ok",
			wantNodeState: "ok",
			wantSubstr:    "198.51.100.77",
		},
		{
			name: "TUN inactive without elevation reports CAUSE_TUN_ADMIN_REQUIRED",
			snap: SignalSnapshot{
				InternetReachable: true,
				PACReachable:      true,
				PACPort:           17900,
				EngineState:       "connected",
				Mode:              "tun",
				TUNActive:         false,
				TUNAdapterName:    "PixelTunnel v4",
				IsElevated:        false,
			},
			wantCause:     "CAUSE_TUN_ADMIN_REQUIRED",
			wantSeverity:  "critical",
			wantNodeState: "fail",
			wantSubstr:    "UAC",
		},
		{
			name: "TUN inactive with elevation reports CAUSE_TUN_INACTIVE",
			snap: SignalSnapshot{
				InternetReachable: true,
				PACReachable:      true,
				PACPort:           17900,
				EngineState:       "connected",
				Mode:              "tun",
				TUNActive:         false,
				TUNAdapterName:    "PixelTunnel v4",
				IsElevated:        true,
				TUNLastError:      "WintunStartSession failed",
			},
			wantCause:     "CAUSE_TUN_INACTIVE",
			wantSeverity:  "critical",
			wantNodeState: "fail",
			wantSubstr:    "WintunStartSession failed",
		},
		{
			name: "TUN active but OS adapter missing reports CAUSE_TUN_ADAPTER_DOWN",
			snap: SignalSnapshot{
				InternetReachable: true,
				PACReachable:      true,
				PACPort:           17900,
				EngineState:       "connected",
				Mode:              "tun",
				TUNActive:         true,
				TUNAdapterName:    "PixelTunnel v4",
				TUNProbeRan:       true,
				TUNAdapterUp:      false,
				IsElevated:        true,
			},
			wantCause:     "CAUSE_TUN_ADAPTER_DOWN",
			wantSeverity:  "critical",
			wantNodeState: "fail",
			wantSubstr:    "PixelTunnel v4",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			rep := EvaluateCausality(tc.snap)
			if rep.RootCauseID != tc.wantCause || rep.Severity != tc.wantSeverity {
				t.Fatalf("got cause=%q severity=%q, want %q/%q", rep.RootCauseID, rep.Severity, tc.wantCause, tc.wantSeverity)
			}
			if len(rep.Nodes) != 5 || rep.Nodes[2].ID != "tun" || rep.Nodes[2].State != tc.wantNodeState {
				t.Fatalf("unexpected TUN node at index 2: %+v", rep.Nodes)
			}
			if !strings.Contains(rep.Nodes[2].Summary, tc.wantSubstr) {
				t.Fatalf("expected TUN node summary %q to contain %q", rep.Nodes[2].Summary, tc.wantSubstr)
			}
		})
	}

	t.Run("RunProbes sandbox TUN mode populates TUN node and report", func(t *testing.T) {
		rep := RunProbes(t.Context(), ProbeInputs{
			EngineState:    "connected",
			Mode:           "tun",
			TUNActive:      true,
			TUNAdapterName: "PixelTunnel v4",
			IsElevated:     true,
		})
		if len(rep.Nodes) != 5 || rep.Nodes[2].ID != "tun" || rep.Nodes[2].State != "ok" {
			t.Fatalf("unexpected RunProbes TUN nodes: %+v", rep.Nodes)
		}
		if !strings.Contains(rep.PlainReport, "TUN: active=true | adapter=PixelTunnel v4 | os_up=true | elevated=true | direct_ip=sandbox") {
			t.Fatalf("unexpected PlainReport:\n%s", rep.PlainReport)
		}
	})
}

func TestScanAntigravityLogsDirForIneligibleTiers(t *testing.T) {
	now := time.Now()

	t.Run("Antigravity 2.0 top-level language_server.log alongside newer main.log", func(t *testing.T) {
		logsDir := t.TempDir()
		lsLog := filepath.Join(logsDir, "language_server.log")
		mainLog := filepath.Join(logsDir, "main.log")
		if err := os.WriteFile(lsLog, []byte("WARN rpc error: ineligible_tiers=[FREE] and ineligibleTiers\n"), 0o600); err != nil {
			t.Fatalf("write language_server.log: %v", err)
		}
		if err := os.WriteFile(mainLog, []byte("INFO startup ok\n"), 0o600); err != nil {
			t.Fatalf("write main.log: %v", err)
		}
		_ = os.Chtimes(lsLog, now.Add(-2*time.Minute), now.Add(-2*time.Minute))
		_ = os.Chtimes(mainLog, now.Add(-1*time.Minute), now.Add(-1*time.Minute))

		got := scanAntigravityLogsDirForIneligibleTiers(logsDir, now)
		if got != 2 {
			t.Fatalf("expected 2 ineligible_tiers hits from top-level language_server.log, got %d", got)
		}
	})

	t.Run("Legacy nested subdirectory logs are still scanned", func(t *testing.T) {
		logsDir := t.TempDir()
		nestedDir := filepath.Join(logsDir, "20261210T100000", "window1", "exthost")
		if err := os.MkdirAll(nestedDir, 0o755); err != nil {
			t.Fatalf("mkdir nested: %v", err)
		}
		nestedLog := filepath.Join(nestedDir, "antigravity.log")
		if err := os.WriteFile(nestedLog, []byte("ERR ineligible tier detected\n"), 0o600); err != nil {
			t.Fatalf("write nested log: %v", err)
		}
		got := scanAntigravityLogsDirForIneligibleTiers(logsDir, now)
		if got != 1 {
			t.Fatalf("expected 1 hit from legacy nested log, got %d", got)
		}
	})

	t.Run("Stale logs older than 24h and head beyond 64KB tail are ignored", func(t *testing.T) {
		logsDir := t.TempDir()
		staleLog := filepath.Join(logsDir, "old.log")
		if err := os.WriteFile(staleLog, []byte("ineligible_tiers\n"), 0o600); err != nil {
			t.Fatalf("write stale log: %v", err)
		}
		oldTime := now.Add(-25 * time.Hour)
		_ = os.Chtimes(staleLog, oldTime, oldTime)

		bigLog := filepath.Join(logsDir, "language_server.log")
		head := "ineligible_tiers\n" + strings.Repeat("x", 70*1024)
		if err := os.WriteFile(bigLog, []byte(head), 0o600); err != nil {
			t.Fatalf("write big log: %v", err)
		}
		if got := scanAntigravityLogsDirForIneligibleTiers(logsDir, now); got != 0 {
			t.Fatalf("expected 0 hits for stale/out-of-tail logs, got %d", got)
		}
	})
}
