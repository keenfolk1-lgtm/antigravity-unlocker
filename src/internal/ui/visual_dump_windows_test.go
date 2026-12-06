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
}
