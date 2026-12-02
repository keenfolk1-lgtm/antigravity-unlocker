package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestRunXRayWithOptionsFastModeSkipsTSPUAndFinishesFast(t *testing.T) {
	t.Setenv("PIXEL_TEST_LOCAL_SANDBOX", "1")

	cfg := DefaultEngineConfig()
	cfg.HTTPPort = 0
	cfg.SOCKSPort = 0
	// Clear ActiveNode host or use loopback blackhole so offline fast-mode stays deterministic and fast.
	cfg.ActiveNode = NodeConfig{Name: "TestNode", Host: "127.0.0.1", Port: 1, SNI: "127.0.0.1"}

	mux := NewMuxManager(cfg, nil)
	defer mux.Close()
	radar := NewRouteRadar(16)
	runner := NewXRayRunner(func() *EngineConfig { return cfg }, mux, nil, radar)

	t.Run("SkipTSPUTrue", func(t *testing.T) {
		start := time.Now()
		rep := runner.RunXRayWithOptions(context.Background(), "", RunXRayOptions{SkipTSPU: true})
		elapsed := time.Since(start)
		if elapsed >= 1500*time.Millisecond {
			t.Fatalf("fast X-Ray took %v, want < 1.5s", elapsed)
		}
		if len(rep.Cards) != 6 {
			t.Fatalf("expected 6 X-Ray cards, got %d", len(rep.Cards))
		}
		byID := make(map[string]XRayCard, len(rep.Cards))
		for _, c := range rep.Cards {
			byID[c.ID] = c
		}
		for _, reqID := range []string{"isp_hosts", "tspu_mtu", "utls_mitm", "node_matrix", "ide_sockets", "ai_pulse"} {
			if _, ok := byID[reqID]; !ok {
				t.Fatalf("missing card %q in fast X-Ray report", reqID)
			}
		}
		tspu := byID["tspu_mtu"]
		if tspu.Status != "ok" || tspu.Metrics["skipped"] != true {
			t.Fatalf("expected tspu_mtu card skipped cleanly, got %+v", tspu)
		}
		if byID["utls_mitm"].ID != "utls_mitm" || byID["isp_hosts"].ID != "isp_hosts" || byID["ide_sockets"].ID != "ide_sockets" {
			t.Fatalf("structured cards missing or renamed: %+v", rep.Cards)
		}
	})

	t.Run("ServerAddrOverride", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 1200*time.Millisecond)
		defer cancel()
		rep := runner.RunXRayWithOptions(ctx, "127.0.0.1:1", RunXRayOptions{SkipTSPU: true})
		if len(rep.Cards) != 6 {
			t.Fatalf("expected 6 cards with serverAddr override, got %d", len(rep.Cards))
		}
	})

	t.Run("HangingDoHFastModeStillUnder1500ms", func(t *testing.T) {
		hangStop := make(chan struct{})
		hangSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			select {
			case <-r.Context().Done():
			case <-hangStop:
			}
		}))
		t.Cleanup(func() {
			close(hangStop)
			hangSrv.Close()
		})
		tlsCfg := hangSrv.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
		hangingResolver := NewDohResolver([]DohEndpoint{{URL: hangSrv.URL + "/dns-query", ServerName: "127.0.0.1"}}, tlsCfg)
		hangingRunner := NewXRayRunner(func() *EngineConfig { return cfg }, mux, hangingResolver, radar)

		start := time.Now()
		rep := hangingRunner.RunXRayWithOptions(context.Background(), "", RunXRayOptions{SkipTSPU: true})
		elapsed := time.Since(start)
		if elapsed >= 1500*time.Millisecond {
			t.Fatalf("fast X-Ray with hanging DoH took %v, want < 1.5s", elapsed)
		}
		if len(rep.Cards) != 6 {
			t.Fatalf("expected 6 cards, got %d", len(rep.Cards))
		}
	})

	t.Run("LegacyRunXRayPreserved", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
		defer cancel()
		rep := runner.RunXRay(ctx)
		if rep == nil || len(rep.Cards) != 6 {
			t.Fatalf("expected RunXRay to return 6 cards, got %+v", rep)
		}
		var tspu XRayCard
		for _, c := range rep.Cards {
			if c.ID == "tspu_mtu" {
				tspu = c
			}
		}
		if tspu.Metrics["skipped"] == true {
			t.Fatalf("full RunXRay must not mark tspu_mtu skipped: %+v", tspu)
		}
	})
}
