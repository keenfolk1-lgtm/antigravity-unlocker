//go:build windows

package ui

import (
	"image"
	"image/png"
	"math"
	"os"
	"path/filepath"
	"testing"
	"unsafe"

	"pixeltunnel-v4/internal/config"
	"pixeltunnel-v4/internal/diag"
	"pixeltunnel-v4/internal/engine"
)

// TestDumpVisualScreenshots renders real Win32 GDI + ClearType PNG frames when
// PIXEL_DUMP_PNG_DIR is set, allowing direct visual inspection of fonts, icons,
// layout balance, and wrapping without launching the interactive tray app.
func TestDumpVisualScreenshots(t *testing.T) {
	outDir := os.Getenv("PIXEL_DUMP_PNG_DIR")
	if outDir == "" {
		t.Skip("set PIXEL_DUMP_PNG_DIR to dump rendered GDI PNGs")
	}
	if err := os.MkdirAll(outDir, 0755); err != nil {
		t.Fatal(err)
	}

	renderAndSave := func(name string, ctrl *Controller, dpiScale float64) {
		t.Helper()
		w := &nativeWindow{
			ctrl: ctrl,
			dpi:  96.0 * dpiScale,
		}
		defer func() {
			w.freeFonts()
			w.freeBuffer()
		}()

		cw := int(math.Round(float64(BaseWindowWidth) * dpiScale))
		ch := int(math.Round(float64(BaseWindowHeight) * dpiScale))

		dc, _, _ := procCreateCompatibleDC.Call(0)
		if dc == 0 {
			t.Fatal("CreateCompatibleDC(0) failed")
		}
		defer procDeleteDC.Call(dc)

		w.dirty.Store(true)
		if !w.renderToBuffer(dc, cw, ch) {
			t.Fatal("renderToBuffer failed")
		}
		procGdiFlush.Call()

		img := image.NewRGBA(image.Rect(0, 0, cw, ch))
		// Read back from dibBits (top-down BGRA)
		if !w.ensureBuffer(dc, cw, ch) {
			t.Fatal("ensureBuffer missing")
		}
		src := make([]byte, cw*ch*4)
		copy(src, unsafe.Slice((*byte)(w.dibBits), cw*ch*4))
		for i := 0; i < cw*ch; i++ {
			b := src[i*4+0]
			g := src[i*4+1]
			r := src[i*4+2]
			img.Pix[i*4+0] = r
			img.Pix[i*4+1] = g
			img.Pix[i*4+2] = b
			img.Pix[i*4+3] = 255
		}
		outPath := filepath.Join(outDir, name)
		f, err := os.Create(outPath)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = f.Close() }()
		if err := png.Encode(f, img); err != nil {
			t.Fatal(err)
		}
	}

	// 1. Clean Home (connected PAC, NL)
	bHome := &stubBackend{
		status: engine.StatusDTO{
			State:           "connected",
			ActiveTransport: "PWP-5/phantom-tls",
			ActiveRegion:    "Нидерланды (NL)",
			RTTMs:           67,
			BytesRX:         1572864,
			SOCKS5Addr:      "127.0.0.1:17891",
			PrismState:      "live",
			IsElevated:      true,
			RegionHealth:    map[string]string{"NL": "ok", "AT": "ok"},
			AvailableRegions: []engine.RegionOptionDTO{
				{Code: "auto", Label: "Авто"},
				{Code: "NL", Label: "Нидерланды"},
				{Code: "AT", Label: "Австрия"},
			},
		},
		cfg: config.PublicConfigDTO{
			Mode:         "pac",
			Profile:      "auto",
			StickyRegion: "auto",
			AlwaysTray:   true,
			Theme:        "dark",
		},
		doms: config.DomainsDTO{
			CustomDomains: []string{"1.com", "2.com", "3.com", "4.com", "5.com", "6.com", "7.com"},
		},
	}
	cHome := NewController(bHome, &stubHooks{})
	cHome.rxBps = 2000
	cHome.txBps = 4000
	cHome.sparkSamples = []float64{800, 1900, 1400, 2600, 2100, 1600, 2800, 2400, 1900, 2200, 2000}
	renderAndSave("v42_home_dark_clean.png", cHome, 1.0)

	// 1b. Clean Home Light theme (connected PAC, NL)
	bHomeLight := &stubBackend{
		status: bHome.status,
		cfg: config.PublicConfigDTO{
			Mode:         "pac",
			Profile:      "auto",
			StickyRegion: "auto",
			AlwaysTray:   true,
			Theme:        "light",
		},
		doms: bHome.doms,
	}
	cHomeLight := NewController(bHomeLight, &stubHooks{})
	cHomeLight.rxBps = 2000
	cHomeLight.txBps = 4000
	cHomeLight.sparkSamples = []float64{800, 1900, 1400, 2600, 2100, 1600, 2800, 2400, 1900, 2200, 2000}
	renderAndSave("v42_home_light_clean.png", cHomeLight, 1.0)

	// 2. Light theme Diagnostics without filter bar + showing closed crescent moon icon
	bDiagLight := &stubBackend{
		status: bHome.status,
		cfg: config.PublicConfigDTO{
			Mode:         "pac",
			Profile:      "auto",
			StickyRegion: "auto",
			AlwaysTray:   true,
			Theme:        "light",
		},
		doms: bHome.doms,
		report: diag.CausalReport{
			RootCauseID: "OK_HEALTHY",
			Severity:    "ok",
			Headline:    "Все ключевые узлы работают штатно",
			Explanation: "PWP-5, маршрутизация и доступ к AI-сервисам проверены через прокси без ошибок.",
			Nodes: []diag.NodeStatus{
				{ID: "net", Label: "Сеть", State: "ok", LatencyMs: 35},
				{ID: "transport", Label: "Туннель", State: "ok"},
				{ID: "pac", Label: "Маршрут", State: "ok"},
				{ID: "hygiene", Label: "Система", State: "ok"},
				{ID: "ai", Label: "Сервисы", State: "ok", LatencyMs: 175},
			},
			Services: []diag.ServiceCheck{
				{Name: "Antigravity", OK: true, LatencyMs: 137, Detail: "Доступен (API ответил)"},
				{Name: "Gemini API", OK: true, LatencyMs: 175, Detail: "Доступен через туннель"},
				{Name: "Claude API", OK: true, LatencyMs: 234, Detail: "Доступен (API ответил)"},
				{Name: "Telegram", OK: true, LatencyMs: 174, Detail: "Доступен через туннель"},
			},
		},
	}
	cDiagLight := NewController(bDiagLight, &stubHooks{})
	cDiagLight.diagReport = &bDiagLight.report
	cDiagLight.SetPanel("diag")
	renderAndSave("v42_diag_light_clean.png", cDiagLight, 1.0)

	// 3. Dark Home with Update Available Banner ("Плашка") + Restart IDE quick action
	stUpd := bHome.status
	stUpd.UpdateState = "available"
	stUpd.UpdateAvailableVersion = "v4.2.9"
	bHomeUpd := &stubBackend{
		status: stUpd,
		cfg:    bHome.cfg,
		doms:   bHome.doms,
	}
	cHomeUpd := NewController(bHomeUpd, &stubHooks{})
	cHomeUpd.rxBps = 2000
	cHomeUpd.txBps = 4000
	cHomeUpd.sparkSamples = []float64{800, 1900, 1400, 2600, 2100, 1600, 2800, 2400, 1900, 2200, 2000}
	renderAndSave("v42_home_dark_update_banner.png", cHomeUpd, 1.0)

	// 4. Light Home with Warm Amber IDE Leak Warning + Update Available Banner
	stLeak := stUpd
	stLeak.ActiveIncident = &engine.IncidentDTO{
		ID:       "ide_leaked:antigravity.exe",
		Kind:     "ide_leaked",
		Severity: "warn",
		Title:    "Antigravity.exe открыт в обход прокси (2)",
	}
	bHomeLeak := &stubBackend{
		status: stLeak,
		cfg:    bHomeLight.cfg,
		doms:   bHome.doms,
	}
	cHomeLeak := NewController(bHomeLeak, &stubHooks{})
	cHomeLeak.rxBps = 1800
	cHomeLeak.txBps = 3200
	cHomeLeak.sparkSamples = []float64{600, 1500, 1200, 2200, 1900, 1700, 2500, 2100}
	renderAndSave("v42_home_light_ide_warn_update.png", cHomeLeak, 1.0)

	// 5. Dark Diagnostics with Restart IDE AdviceCard
	bDiagRestart := &stubBackend{
		status: bHome.status,
		cfg:    bHome.cfg,
		doms:   bHome.doms,
		report: diag.CausalReport{
			RootCauseID: "CAUSE_IDE_LAUNCHED_BEFORE_TUNNEL",
			Severity:    "warn",
			Headline:    "Antigravity.exe открыт в обход прокси (2 сок.)",
			Explanation: "IDE была запущена до включения туннеля и держит старые соединения напрямую.",
			Nodes: []diag.NodeStatus{
				{ID: "net", Label: "Сеть", State: "ok", LatencyMs: 32},
				{ID: "transport", Label: "Туннель", State: "ok"},
				{ID: "pac", Label: "Маршрут", State: "ok"},
				{ID: "hygiene", Label: "Система", State: "warn"},
				{ID: "ai", Label: "Сервисы", State: "ok", LatencyMs: 142},
			},
			Services: bDiagLight.report.Services,
			Actions: []diag.AdviceCard{
				{
					ID:          "restart_ide_notice",
					Severity:    "warn",
					Title:       "Перезапустить Antigravity",
					Detail:      "Закроет старые сокеты, пропатчит language_server.exe и запустит IDE в туннеле.",
					ButtonLabel: "Рестарт IDE",
					Action:      "restart_ide",
				},
			},
		},
	}
	cDiagRestart := NewController(bDiagRestart, &stubHooks{})
	cDiagRestart.diagReport = &bDiagRestart.report
	cDiagRestart.SetPanel("diag")
	renderAndSave("v42_diag_dark_restart_ide.png", cDiagRestart, 1.0)

	// 6. v4.2.9 Home Smart TUN (dark & light) and Full TUN (dark & light)
	for _, tc := range []struct {
		file    string
		theme   string
		fullTUN bool
	}{
		{"v429_home_dark_smart_tun.png", "dark", false},
		{"v429_home_light_smart_tun.png", "light", false},
		{"v429_home_dark_full_tun.png", "dark", true},
		{"v429_home_light_full_tun.png", "light", true},
	} {
		stTUN := bHome.status
		stTUN.Mode = "tun"
		stTUN.FullTUN = tc.fullTUN
		stTUN.TUNActive = true
		stTUN.TUNState = "active"
		stTUN.TUNAdapterName = "PixelTunnelV4"
		stTUN.TUNTCPFlows = 8
		stTUN.TUNFakeIPs = 24
		bTUN := &stubBackend{
			status: stTUN,
			cfg: config.PublicConfigDTO{
				Mode:         "tun",
				FullTUN:      tc.fullTUN,
				Profile:      "auto",
				StickyRegion: "auto",
				AlwaysTray:   true,
				Theme:        tc.theme,
			},
			doms: bHome.doms,
		}
		cTUN := NewController(bTUN, &stubHooks{})
		cTUN.rxBps = 2400
		cTUN.txBps = 4800
		cTUN.sparkSamples = []float64{800, 1900, 1400, 2600, 2100, 1600, 2800, 2400, 1900, 2200, 2000}
		renderAndSave(tc.file, cTUN, 1.0)
	}
}
