package diag

import (
	"net/http"
	"net/http/httptest"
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
