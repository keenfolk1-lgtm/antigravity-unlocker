package core

import (
	"errors"
	"testing"
)

func TestSetTUNEnabledFullTUNAndRollback(t *testing.T) {
	t.Run("enable full TUN sets ProxyAll and routes non-RU to PROXY", func(t *testing.T) {
		cfg := DefaultEngineConfig()
		cfg.Categories = map[string]bool{
			"antigravity": true,
			"ai":          true,
		}
		cfg.RebuildEffectiveRules()

		reloadedCount := 0
		var reloadedProxyAll bool
		srv := NewLocalProxyServer(LocalProxyOptions{
			Config:   cfg,
			Headless: true,
			OnRulesReloaded: func(updated *EngineConfig, rev uint64) {
				reloadedCount++
				if updated != nil {
					reloadedProxyAll = updated.ProxyAll
				}
			},
		})
		srv.tunStartHook = func() error { return nil }
		srv.tunStopHook = func() error { return nil }

		if srv.getConfig().ProxyAll {
			t.Fatalf("expected ProxyAll=false initially")
		}
		if got := srv.matcher.Classify("api.ipify.org"); got.Action != "DIRECT" {
			t.Fatalf("expected api.ipify.org DIRECT before FullTUN, got %+v", got)
		}

		revBefore := srv.PACRev()
		if err := srv.SetTUNEnabled(true, true); err != nil {
			t.Fatalf("SetTUNEnabled(true, true): %v", err)
		}

		curCfg := srv.getConfig()
		if !curCfg.ProxyAll || !curCfg.V2.ProxyAll || !curCfg.V2.TunMode {
			t.Fatalf("expected ProxyAll=true, V2.ProxyAll=true, V2.TunMode=true; got %+v / %+v", curCfg.ProxyAll, curCfg.V2)
		}
		if got := srv.matcher.Classify("api.ipify.org"); got.Action != "PROXY" {
			t.Fatalf("expected api.ipify.org PROXY in FullTUN, got %+v", got)
		}
		if got := srv.matcher.Classify("sberbank.ru"); got.Action != "DIRECT" {
			t.Fatalf("expected sberbank.ru DIRECT in FullTUN, got %+v", got)
		}
		if srv.PACRev() <= revBefore {
			t.Fatalf("expected PACRev to increment on SetTUNEnabled, before=%d after=%d", revBefore, srv.PACRev())
		}
		if reloadedCount != 1 || !reloadedProxyAll {
			t.Fatalf("expected OnRulesReloaded called once with ProxyAll=true, count=%d proxyAll=%v", reloadedCount, reloadedProxyAll)
		}

		if err := srv.SetTUNEnabled(false, false); err != nil {
			t.Fatalf("SetTUNEnabled(false, false): %v", err)
		}
		curCfg = srv.getConfig()
		if curCfg.ProxyAll || curCfg.V2.ProxyAll || curCfg.V2.TunMode {
			t.Fatalf("expected TUN/ProxyAll cleared after disable, got ProxyAll=%v V2=%+v", curCfg.ProxyAll, curCfg.V2)
		}
		if got := srv.matcher.Classify("api.ipify.org"); got.Action != "DIRECT" {
			t.Fatalf("expected api.ipify.org DIRECT after disable, got %+v", got)
		}
		if reloadedCount != 2 || reloadedProxyAll {
			t.Fatalf("expected OnRulesReloaded called on disable with ProxyAll=false, count=%d proxyAll=%v", reloadedCount, reloadedProxyAll)
		}
	})

	t.Run("start failure rolls back ProxyAll and matcher", func(t *testing.T) {
		cfg := DefaultEngineConfig()
		cfg.RebuildEffectiveRules()

		reloadedCount := 0
		srv := NewLocalProxyServer(LocalProxyOptions{
			Config:   cfg,
			Headless: true,
			OnRulesReloaded: func(updated *EngineConfig, rev uint64) {
				reloadedCount++
			},
		})
		wantErr := errors.New("wintun start failed")
		srv.tunStartHook = func() error { return wantErr }

		revBefore := srv.PACRev()
		err := srv.SetTUNEnabled(true, true)
		if !errors.Is(err, wantErr) {
			t.Fatalf("expected error %v, got %v", wantErr, err)
		}
		curCfg := srv.getConfig()
		if curCfg.ProxyAll || curCfg.V2.ProxyAll || curCfg.V2.TunMode {
			t.Fatalf("expected full rollback on start error, got ProxyAll=%v V2=%+v", curCfg.ProxyAll, curCfg.V2)
		}
		if got := srv.matcher.Classify("api.ipify.org"); got.Action != "DIRECT" {
			t.Fatalf("expected api.ipify.org DIRECT after rollback, got %+v", got)
		}
		if srv.PACRev() != revBefore || reloadedCount != 0 {
			t.Fatalf("expected no PAC bump or reload callback on failure, revBefore=%d revAfter=%d reloaded=%d", revBefore, srv.PACRev(), reloadedCount)
		}
	})

	t.Run("TUNStatus reports isolated v4 adapter name", func(t *testing.T) {
		if TUNAdapterName != "PixelTunnel v4" {
			t.Fatalf("expected TUNAdapterName=%q, got %q", "PixelTunnel v4", TUNAdapterName)
		}
		srv := NewLocalProxyServer(LocalProxyOptions{Headless: true})
		st := srv.TUNStatus()
		if st.Active || st.Status != "stopped" || st.AdapterName != "PixelTunnel v4" {
			t.Fatalf("unexpected initial TUNStatus: %+v", st)
		}
	})

	t.Run("Smart TUN live custom domain update classifies PROXY and flushes DNS cache", func(t *testing.T) {
		origFlush := flushDNSCacheFn
		flushCalls := 0
		flushDNSCacheFn = func() bool {
			flushCalls++
			return true
		}
		t.Cleanup(func() { flushDNSCacheFn = origFlush })

		cfg := DefaultEngineConfig()
		cfg.RebuildEffectiveRules()
		srv := NewLocalProxyServer(LocalProxyOptions{
			Config:   cfg,
			Headless: true,
		})
		srv.tunStartHook = func() error { return nil }
		srv.tunStopHook = func() error { return nil }

		if err := srv.SetTUNEnabled(true, false); err != nil {
			t.Fatalf("SetTUNEnabled(true, false): %v", err)
		}
		if flushCalls != 1 {
			t.Fatalf("expected 1 flush on Smart TUN enable, got %d", flushCalls)
		}
		if got := srv.matcher.Classify("custom-tun-test.example"); got.Action != "DIRECT" {
			t.Fatalf("expected custom-tun-test.example DIRECT initially, got %+v", got)
		}

		srv.ApplyRuntimeSettingsStruct(RuntimeSettingsUpdate{
			CustomDomains: []string{"custom-tun-test.example"},
		})
		if got := srv.matcher.Classify("custom-tun-test.example"); got.Action != "PROXY" || got.Rule != "custom_proxy" {
			t.Fatalf("expected custom-tun-test.example PROXY(custom_proxy) in Smart TUN, got %+v", got)
		}
		if flushCalls != 2 {
			t.Fatalf("expected DNS flush on live custom domain add in Smart TUN, got %d", flushCalls)
		}

		// Non-domain update (same custom domains, different region) should NOT spuriously flush DNS.
		srv.ApplyRuntimeSettingsStruct(RuntimeSettingsUpdate{
			CustomDomains:   []string{"custom-tun-test.example"},
			PreferredRegion: "NL",
		})
		if flushCalls != 2 {
			t.Fatalf("expected no extra DNS flush when domains did not change, got %d", flushCalls)
		}

		// Removing the custom domain returns it to DIRECT and flushes DNS again.
		srv.ApplyRuntimeSettingsStruct(RuntimeSettingsUpdate{
			CustomDomains: nil,
		})
		if got := srv.matcher.Classify("custom-tun-test.example"); got.Action != "DIRECT" {
			t.Fatalf("expected custom-tun-test.example DIRECT after removal, got %+v", got)
		}
		if flushCalls != 3 {
			t.Fatalf("expected DNS flush on live custom domain removal in Smart TUN, got %d", flushCalls)
		}
	})
}
