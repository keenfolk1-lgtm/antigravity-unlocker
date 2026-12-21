package ui

import (
	"bytes"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"pixeltunnel-v4/internal/config"
	"pixeltunnel-v4/internal/core"
	"pixeltunnel-v4/internal/diag"
	"pixeltunnel-v4/internal/engine"
)

type stubBackend struct {
	mu                  sync.Mutex
	status              engine.StatusDTO
	cfg                 config.PublicConfigDTO
	doms                config.DomainsDTO
	report              diag.CausalReport
	tgOpened            bool
	setModeCalls        int
	lastSetMode         string
	lastSetFull         bool
	setModeBlock        chan struct{}
	refreshCalls        int
	refreshBlock        chan struct{}
	updateSettingsCalls int
	updateSettingsErr   error
	diagCalls           int
	autoFixBlock        chan struct{}
	adviceCalls         int
	adviceBlock         chan struct{}
	advicePanic         bool
	adviceErr           error
	dismissedID         string
	startUpdateCalls    int
	startUpdateErr      error
	dismissUpdateCalls  int
	relaunchIDECalls    int
	relaunchIDEMsg      string
	relaunchIDEErr      error
	relaunchIDEBlock    chan struct{}
	relaunchCodexCalls  int
	relaunchCodexMsg    string
	relaunchCodexErr    error
	relaunchCodexBlock  chan struct{}
	blockedDomains      []core.RouteRadarEntry
	lastAdviceAction    string
}

func (s *stubBackend) GetStatus() engine.StatusDTO {
	s.mu.Lock()
	s.refreshCalls++
	blk := s.refreshBlock
	st := s.status
	s.mu.Unlock()
	if blk != nil {
		<-blk
	}
	return st
}
func (s *stubBackend) GetConfig() config.PublicConfigDTO {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.cfg
}
func (s *stubBackend) Connect() (engine.StatusDTO, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.status, nil
}
func (s *stubBackend) Disconnect() (engine.StatusDTO, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.status, nil
}
func (s *stubBackend) SetStickyRegion(r string) (engine.StatusDTO, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.cfg.StickyRegion = r
	return s.status, nil
}
func (s *stubBackend) UpdateSettings(p config.SettingsPatch) (config.PublicConfigDTO, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.updateSettingsCalls++
	if s.updateSettingsErr != nil {
		return config.PublicConfigDTO{}, s.updateSettingsErr
	}
	if p.Theme != nil {
		s.cfg.Theme = *p.Theme
	}
	if p.Profile != nil {
		s.cfg.Profile = *p.Profile
	}
	if p.ApplySystemProxy != nil {
		s.cfg.ApplySystemProxy = *p.ApplySystemProxy
	}
	if p.FailClosedRegion != nil {
		s.cfg.FailClosedRegion = *p.FailClosedRegion
	}
	if p.Autostart != nil {
		s.cfg.Autostart = *p.Autostart
	}
	if p.AlwaysTray != nil {
		s.cfg.AlwaysTray = *p.AlwaysTray
	}
	if p.EnableWSLBridge != nil {
		s.cfg.EnableWSLBridge = *p.EnableWSLBridge
	}
	return s.cfg, nil
}
func (s *stubBackend) OpenTelegramProxy() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.tgOpened = true
	return nil
}
func (s *stubBackend) RunDiagnostics() (diag.CausalReport, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.diagCalls++
	return s.report, nil
}
func (s *stubBackend) RunDiagnosticsForSymptom(_, _ string) (diag.CausalReport, error) {
	return s.RunDiagnostics()
}
func (s *stubBackend) AutoFix() (diag.CausalReport, error) {
	s.mu.Lock()
	blk := s.autoFixBlock
	s.mu.Unlock()
	if blk != nil {
		<-blk
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.report, nil
}
func (s *stubBackend) AutoFixForSymptom(symptom, _ string, _ func(diag.FixStepResult)) (diag.AutoFixOutcome, error) {
	rep, err := s.AutoFix()
	return diag.AutoFixOutcome{Fixed: rep.Severity != "critical", Symptom: symptom, FinalReport: rep}, err
}
func (s *stubBackend) ExecuteAdviceAction(actionID string) (string, error) {
	s.mu.Lock()
	blk := s.adviceBlock
	doPanic := s.advicePanic
	aErr := s.adviceErr
	s.adviceCalls++
	s.lastAdviceAction = actionID
	s.mu.Unlock()
	if blk != nil {
		<-blk
	}
	if doPanic {
		panic("simulated-advice-panic")
	}
	if aErr != nil {
		return "", aErr
	}
	return "ok:" + actionID, nil
}
func (s *stubBackend) BuildSupportPassport(rep diag.CausalReport, fix *diag.AutoFixOutcome) string {
	if strings.TrimSpace(rep.PlainReport) != "" {
		return rep.PlainReport
	}
	return diag.BuildSupportPassport(rep, fix, diag.PassportEnv{AppVersion: "v4.2"})
}
func (s *stubBackend) BuildBotPassportCard(rep diag.CausalReport, fix *diag.AutoFixOutcome) string {
	return diag.BuildBotPassportCard(rep, fix, diag.PassportEnv{
		AppVersion:   core.AppVersion,
		Mode:         s.status.Mode,
		ActiveRegion: s.status.ActiveRegion,
	})
}
func (s *stubBackend) StartOAuthWindow() engine.StatusDTO        { return s.GetStatus() }
func (s *stubBackend) StopOAuthWindow() engine.StatusDTO         { return s.GetStatus() }
func (s *stubBackend) LaunchCleanOAuthBrowser() engine.StatusDTO { return s.GetStatus() }
func (s *stubBackend) DismissIncident(id string) {
	s.mu.Lock()
	s.dismissedID = id
	if s.status.ActiveIncident != nil && s.status.ActiveIncident.ID == id {
		s.status.ActiveIncident = nil
	}
	s.mu.Unlock()
}
func (s *stubBackend) SetMode(m string, tun bool) (engine.StatusDTO, error) {
	s.mu.Lock()
	blk := s.setModeBlock
	s.mu.Unlock()
	if blk != nil {
		<-blk
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.setModeCalls++
	s.lastSetMode = m
	s.lastSetFull = tun
	s.cfg.Mode = m
	s.cfg.FullTUN = tun
	return s.status, nil
}
func (s *stubBackend) GetDomains() config.DomainsDTO {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.doms
}
func (s *stubBackend) AddCustomDomain(d string) (config.DomainsDTO, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.doms.CustomDomains = append(s.doms.CustomDomains, d)
	return s.doms, nil
}
func (s *stubBackend) AddCustomDomainsBatch(ds []string) (config.DomainsDTO, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.doms.CustomDomains = append(s.doms.CustomDomains, ds...)
	return s.doms, nil
}
func (s *stubBackend) RemoveCustomDomain(d string) (config.DomainsDTO, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]string, 0, len(s.doms.CustomDomains))
	for _, x := range s.doms.CustomDomains {
		if x != d {
			out = append(out, x)
		}
	}
	s.doms.CustomDomains = out
	return s.doms, nil
}
func (s *stubBackend) DiscoverSiteDeps(target string) (diag.SiteDepsResult, error) {
	return diag.SiteDepsResult{
		Domain:           target,
		PACRoute:         "PROXY",
		Summary:          "OK",
		CompanionDomains: []string{"api." + target},
		AllToAdd:         []string{target, "api." + target},
	}, nil
}
func (s *stubBackend) RecentBlockedDomains(limit int) []core.RouteRadarEntry {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.blockedDomains) == 0 {
		return nil
	}
	n := len(s.blockedDomains)
	if limit > 0 && n > limit {
		n = limit
	}
	out := make([]core.RouteRadarEntry, n)
	copy(out, s.blockedDomains[:n])
	return out
}
func (s *stubBackend) RelaunchAntigravity() (string, error) {
	s.mu.Lock()
	blk := s.relaunchIDEBlock
	s.mu.Unlock()
	if blk != nil {
		<-blk
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.relaunchIDECalls++
	if s.relaunchIDEErr != nil {
		return "", s.relaunchIDEErr
	}
	if s.relaunchIDEMsg != "" {
		return s.relaunchIDEMsg, nil
	}
	return "Antigravity перезапущен в туннеле :17890", nil
}
func (s *stubBackend) RelaunchCodex() (string, error) {
	s.mu.Lock()
	blk := s.relaunchCodexBlock
	s.mu.Unlock()
	if blk != nil {
		<-blk
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.relaunchCodexCalls++
	if s.relaunchCodexErr != nil {
		return "", s.relaunchCodexErr
	}
	if s.relaunchCodexMsg != "" {
		return s.relaunchCodexMsg, nil
	}
	return "Codex перезапущен в туннеле :17890", nil
}
func (s *stubBackend) StartUpdate() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.startUpdateCalls++
	return s.startUpdateErr
}
func (s *stubBackend) DismissUpdate() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.dismissUpdateCalls++
	s.status.UpdateState = ""
	s.status.UpdateAvailableVersion = ""
	s.status.UpdateError = ""
}
func (s *stubBackend) Shutdown() {}

type stubHooks struct {
	mu                sync.Mutex
	editVal           string
	copied            string
	openedURL         string
	savedName         string
	savedContent      string
	editVis           bool
	editRect          rectF
	syncEditCalls     int
	quitCalled        bool
	elevateCalls      int
	lastElevateFull   bool
	elevateErr        error
	elevateBlock      chan struct{}
	openedWinSettings string
	trayTooltipCalls  int
}

func (h *stubHooks) RequestRender()         {}
func (h *stubHooks) UpdateThemeMode(_ bool) {}
func (h *stubHooks) UpdateTrayTooltip(_ string) {
	h.mu.Lock()
	h.trayTooltipCalls++
	h.mu.Unlock()
}
func (h *stubHooks) SyncTimer(_ bool) {}
func (h *stubHooks) OpenExternalURL(u string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.openedURL = u
}
func (h *stubHooks) CopyToClipboard(text string) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.copied = text
	return nil
}
func (h *stubHooks) SaveTextFileAndReveal(filename, content string) (string, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.savedName = filename
	h.savedContent = content
	return `C:\Users\test\Desktop\` + filename, nil
}
func (h *stubHooks) SyncDomainInput(v bool, r rectF, _ bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.syncEditCalls++
	h.editVis = v
	h.editRect = r
}
func (h *stubHooks) ReadDomainInput() string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.editVal
}
func (h *stubHooks) ClearDomainInput() {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.editVal = ""
}
func (h *stubHooks) LaunchElevatedForTUN(fullTUN bool) error {
	h.mu.Lock()
	blk := h.elevateBlock
	h.mu.Unlock()
	if blk != nil {
		<-blk
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	h.elevateCalls++
	h.lastElevateFull = fullTUN
	return h.elevateErr
}
func (h *stubHooks) OpenWindowsSettings(uri string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.openedWinSettings = uri
}
func (h *stubHooks) RevealPath(_ string) {}
func (h *stubHooks) MinimizeWindow()     {}
func (h *stubHooks) HideToTray()         {}
func (h *stubHooks) QuitApp() {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.quitCalled = true
}

func countDiffPixels(c *Canvas, bg Color) int {
	n := 0
	for y := 0; y < c.H; y++ {
		for x := 0; x < c.W; x++ {
			i := y*c.Stride + x*4
			if c.Pix[i+0] != bg.B || c.Pix[i+1] != bg.G || c.Pix[i+2] != bg.R {
				n++
			}
		}
	}
	return n
}

func hasTextContaining(items []TextItem, sub string) bool {
	for _, it := range items {
		if strings.Contains(it.Text, sub) {
			return true
		}
	}
	return false
}

func hasPixelColorNear(c *Canvas, cx, cy, radius int, want Color) bool {
	for y := cy - radius; y <= cy+radius; y++ {
		if y < 0 || y >= c.H {
			continue
		}
		for x := cx - radius; x <= cx+radius; x++ {
			if x < 0 || x >= c.W {
				continue
			}
			i := y*c.Stride + x*4
			if c.Pix[i+0] == want.B && c.Pix[i+1] == want.G && c.Pix[i+2] == want.R {
				return true
			}
		}
	}
	return false
}

func TestThemesAndCanvasPrimitives(t *testing.T) {
	dark := DarkTheme()
	light := LightTheme()
	if !dark.Dark || light.Dark {
		t.Fatalf("unexpected theme Dark flags: dark=%v light=%v", dark.Dark, light.Dark)
	}
	if dark.Bg.COLORREF() == 0 && light.Bg.COLORREF() == 0 {
		t.Fatal("expected distinct COLORREF values")
	}

	c := NewCanvas(120, 120)
	c.Clear(dark.Bg)
	c.DrawCard(10, 10, 100, 100, 12, 1.5, dark.Surface, dark.Border)
	c.DrawLineAA(20, 20, 100, 100, 2, dark.Accent)
	c.DrawCircleArcAA(60, 60, 24, 2, 30, 320, dark.Ok)
	if countDiffPixels(c, dark.Bg) < 500 {
		t.Fatalf("expected non-empty rendered canvas pixels")
	}
}

func TestV4LogoAndVectorIcons(t *testing.T) {
	dark := DarkTheme()
	for _, st := range []string{"disconnected", "connecting", "connected"} {
		for _, isDark := range []bool{true, false} {
			c := NewCanvas(64, 64)
			c.Clear(dark.Bg)
			DrawV4Logo(c, 8, 8, 48, st, isDark)
			if countDiffPixels(c, dark.Bg) < 200 {
				t.Fatalf("DrawV4Logo(state=%s, dark=%v) drew too few pixels", st, isDark)
			}
			chromatic := 0
			for py := 8; py < 56; py++ {
				for px := 8; px < 56; px++ {
					i := py*c.Stride + px*4
					b, g, r := int(c.Pix[i+0]), int(c.Pix[i+1]), int(c.Pix[i+2])
					mx := maxInt(r, maxInt(g, b))
					mn := minInt(r, minInt(g, b))
					if mx-mn >= 40 {
						chromatic++
					}
				}
			}
			if chromatic < 30 {
				t.Fatalf("expected rainbow chromatic pixels in v4 logo (state=%s, dark=%v), got %d", st, isDark, chromatic)
			}
		}
	}

	iconNames := []string{
		"power", "globe", "diag", "sliders", "telegram",
		"domains", "heart", "sun", "moon", "chevron", "shield",
		"back", "close", "check", "plus", "copy", "search", "wrench", "trash",
		"min", "gear", "arrowRight", "download", "chevronDown", "chevronUp", "exit", "external", "refresh",
	}
	for _, name := range iconNames {
		c := NewCanvas(40, 40)
		c.Clear(dark.Bg)
		DrawIcon(c, name, 4, 4, 32, dark.Ink)
		if countDiffPixels(c, dark.Bg) < 8 {
			t.Fatalf("DrawIcon(%q) produced empty canvas", name)
		}
	}

	pc := NewCanvas(120, 100)
	pc.Clear(dark.Bg)
	DrawPrismEmblem(pc, 60, 50, 64, true)
	DrawSignalBars(pc, 10, 10, 18, 14, true, dark.Ok, dark.Faint)
	DrawSparkline(pc, 10, 70, 100, 20, []float64{10, 50, 25, 80, 60}, dark.Ok)
	if countDiffPixels(pc, dark.Bg) < 100 {
		t.Fatal("expected PRISM emblem, bars, and sparkline to draw pixels")
	}
}

func TestPrismEngineCoverageAndStates(t *testing.T) {
	ch := rectF{X: 30, Y: 100, W: 244, H: 130}
	for _, st := range []string{"connected", "connecting", "disconnected"} {
		for _, dark := range []bool{true, false} {
			glyphs := ComputePrismGlyphs(ch, st, dark, 2.35, true, 0.7, 0.3)
			if len(glyphs) < 35 {
				t.Fatalf("ComputePrismGlyphs(state=%s, dark=%v) returned too few glyphs: %d", st, dark, len(glyphs))
			}
			uniqColors := map[Color]struct{}{}
			for _, g := range glyphs {
				if g.Rect.X+g.Rect.W*0.5 < ch.X || g.Rect.X+g.Rect.W*0.5 > ch.X+ch.W {
					t.Fatalf("glyph X out of chamber bounds: %+v", g.Rect)
				}
				if g.Rect.Y+g.Rect.H*0.5 < ch.Y || g.Rect.Y+g.Rect.H*0.5 > ch.Y+ch.H-22 {
					t.Fatalf("glyph Y collides with bottom badge zone: %+v", g.Rect)
				}
				uniqColors[g.Color] = struct{}{}
			}
			if st == "connected" && len(uniqColors) < 6 {
				t.Fatalf("expected iridescent rainbow spectrum in connected state, got %d unique colors", len(uniqColors))
			}
		}
	}
}

func TestControllerRenderAllPanelsAndInteractions(t *testing.T) {
	b := &stubBackend{
		status: engine.StatusDTO{
			State:           "connected",
			ActiveTransport: "PWP-5/phantom-tls",
			ActiveRegion:    "Нидерланды",
			RTTMs:           42,
			HTTPAddr:        "127.0.0.1:17900",
			SOCKS5Addr:      "127.0.0.1:17898",
			ManifestVersion: 179606014,
			AvailableRegions: []engine.RegionOptionDTO{
				{Code: "auto", Label: "Авто"},
				{Code: "NL", Label: "Нидерланды"},
				{Code: "AT", Label: "Австрия"},
			},
		},
		cfg: config.PublicConfigDTO{
			Mode:             "pac",
			Profile:          "auto",
			StickyRegion:     "auto",
			ApplySystemProxy: true,
			FailClosedRegion: true,
			AlwaysTray:       true,
			Theme:            "dark",
		},
		doms: config.DomainsDTO{
			CustomDomains: []string{"example.ai", "cursor.com"},
			BuiltinCount:  48,
		},
		report: diag.CausalReport{
			Severity:    "ok",
			Headline:    "Все ключевые узлы работают штатно",
			Explanation: "PWP-5 активен",
			PlainReport: "REPORT_OK",
			Nodes: []diag.NodeStatus{
				{Label: "Сеть", State: "ok", LatencyMs: 12, Summary: "12 мс"},
			},
			Services: []diag.ServiceCheck{
				{Name: "Antigravity", OK: true, LatencyMs: 45, Detail: "HTTP 200"},
				{Name: "Gemini API", OK: true, LatencyMs: 55, Detail: "HTTP 200"},
				{Name: "Claude", OK: true, LatencyMs: 62, Detail: "HTTP 200"},
				{Name: "Telegram", OK: true, LatencyMs: 48, Detail: "HTTP 200"},
			},
		},
	}

	hooks := &stubHooks{editVal: "perplexity.ai"}
	ctrl := NewController(b, hooks)
	ctrl.diagReport = &b.report
	ctrl.siteDeps = &diag.SiteDepsResult{
		Domain:           "perplexity.ai",
		PACRoute:         "PROXY",
		LatencyMs:        120,
		Summary:          "Доступно через туннель",
		CompanionDomains: []string{"api.perplexity.ai"},
		AllToAdd:         []string{"perplexity.ai", "api.perplexity.ai"},
	}

	canvas := NewCanvas(BaseWindowWidth, BaseWindowHeight)
	for _, panel := range []string{"home", "diag", "domains", "settings"} {
		ctrl.SetPanel(panel)
		beforeSync := hooks.syncEditCalls
		texts := ctrl.RenderLogicalFrame(canvas, 1.0)
		if len(texts) < 6 {
			t.Fatalf("panel %q rendered too few texts: %d", panel, len(texts))
		}
		if hooks.syncEditCalls != beforeSync {
			t.Fatalf("RenderLogicalFrame must not re-entrantly invoke SyncDomainInput inside WM_PAINT (panel=%q)", panel)
		}
		ctrl.SyncPendingDomainInput()
		if panel == "domains" && !hooks.editVis {
			t.Fatal("expected native EDIT control visible on domains panel")
		}
		if panel != "domains" && hooks.editVis {
			t.Fatalf("expected native EDIT control hidden on panel %q", panel)
		}
	}

	ctrl.SaveDiagReportToFile()
	ctrl.WaitBackground()
	if hooks.savedContent != "REPORT_OK" || !strings.HasPrefix(hooks.savedName, "pixeltunnel-diag-") {
		t.Fatalf("expected saved diag report file, got name=%q content=%q", hooks.savedName, hooks.savedContent)
	}

	ctrl.TriggerAddDomain()
	ctrl.WaitBackground()
	if hooks.editVal != "" || len(b.GetDomains().CustomDomains) != 3 {
		t.Fatalf("expected domain added & input cleared, got doms=%v editVal=%q", b.GetDomains().CustomDomains, hooks.editVal)
	}

	// Verify AlwaysTray toggle and Quit button in settings
	ctrl.SetPanel("settings")
	_ = ctrl.RenderLogicalFrame(canvas, 1.0)
	ctrl.HandleClick(100, 320) // AlwaysTray card (4th switch row y=294..354)
	ctrl.HandleClick(500, 440) // Выйти из PixelTunnel button (y=420..462)
	ctrl.WaitBackground()
	if !hooks.quitCalled {
		t.Fatal("expected QuitApp hook invoked from settings quit button")
	}

	ctrl.HandleEscape()
	if ctrl.ActivePanel() != "home" {
		t.Fatalf("expected HandleEscape to return to home, got %q", ctrl.ActivePanel())
	}
	_ = ctrl.RenderLogicalFrame(canvas, 1.0)

	if !ctrl.IsHeaderDragArea(280, 20) {
		t.Fatal("expected empty header space to be draggable")
	}
	if ctrl.IsHeaderDragArea(500, 26) {
		t.Fatal("expected Diagnostics header button NOT to be draggable header area")
	}
	if ctrl.IsHeaderDragArea(688, 26) {
		t.Fatal("expected close button NOT to be draggable header area")
	}
	if !ctrl.HandleMouseMove(624, 26) {
		t.Fatal("expected theme button hitbox hover at (624, 26)")
	}
	ctrl.HandleClick(624, 26)
	ctrl.WaitBackground()
	if ctrl.IsDark() {
		t.Fatal("expected clicking theme button to switch to light mode")
	}

	ctrl.SetPanel("home")

	// Diagnostics header button opens diag panel (x=366..488)
	ctrl.HandleClick(427, 26)
	ctrl.WaitBackground()
	if ctrl.ActivePanel() != "diag" {
		t.Fatalf("expected header Diagnostics button to open diag panel, got %q", ctrl.ActivePanel())
	}
	ctrl.SetPanel("home")
	_ = ctrl.RenderLogicalFrame(canvas, 1.0)
	// Settings header button opens settings panel (x=496..602)
	ctrl.HandleClick(540, 26)
	ctrl.WaitBackground()
	if ctrl.ActivePanel() != "settings" {
		t.Fatalf("expected header Settings button to open settings panel, got %q", ctrl.ActivePanel())
	}
	ctrl.SetPanel("home")

	// Idle guard for Telegram
	b.mu.Lock()
	b.status.State = "disconnected"
	b.mu.Unlock()
	ctrl.Refresh()
	ctrl.TriggerTelegram()
	ctrl.WaitBackground()
	if b.tgOpened {
		t.Fatal("expected TriggerTelegram NOT to launch tg://socks while disconnected")
	}
}

func TestHonestTUNRendering(t *testing.T) {
	dark := DarkTheme()
	// TUN card top-right status dot coordinate at 1.0 scale:
	// rightX=298, modeW=197, tunCard.X = 298+197+10 = 505, tunCard.W = 197 -> dot at (505+197-16, 82+18) = (686, 100).
	const tunDotX, tunDotY = 686, 100

	tests := []struct {
		name             string
		status           engine.StatusDTO
		cfg              config.PublicConfigDTO
		wantSubstrings   []string
		forbidSubstrings []string
		wantTUNDot       bool
	}{
		{
			name: "non-elevated config tun must never claim active TUN",
			status: engine.StatusDTO{
				State:      "connected",
				Mode:       "tun",
				IsElevated: false,
				TUNActive:  false,
				TUNState:   "admin_required",
			},
			cfg: config.PublicConfigDTO{Mode: "tun", FullTUN: true, Theme: "dark"},
			wantSubstrings: []string{
				"Нужны права Админа (UAC)",
				"Весь трафик (VPN) · кроме РФ",
			},
			forbidSubstrings: []string{
				"Весь трафик Windows (TUN)",
				"Точечный обход · AI и CLI (TUN)",
				"Весь ПК (VPN): Вкл",
			},
			wantTUNDot: false,
		},
		{
			name: "elevated tun error shows red error and no active TUN",
			status: engine.StatusDTO{
				State:        "connected",
				Mode:         "tun",
				IsElevated:   true,
				TUNActive:    false,
				TUNState:     "error",
				TUNLastError: "wintun adapter busy",
			},
			cfg: config.PublicConfigDTO{Mode: "tun", FullTUN: true, Theme: "dark"},
			wantSubstrings: []string{
				"wintun adapter busy",
			},
			forbidSubstrings: []string{
				"Весь трафик Windows (TUN)",
				"Точечный обход · AI и CLI (TUN)",
			},
			wantTUNDot: false,
		},
		{
			name: "active full wintun renders green dot and full VPN scope pill",
			status: engine.StatusDTO{
				State:          "connected",
				Mode:           "tun",
				FullTUN:        true,
				IsElevated:     true,
				TUNActive:      true,
				TUNState:       "active",
				TUNAdapterName: "PixelTunnelV4",
				TUNTCPFlows:    7,
				TUNFakeIPs:     19,
			},
			cfg: config.PublicConfigDTO{Mode: "tun", FullTUN: true, Theme: "dark"},
			wantSubstrings: []string{
				"Весь трафик Windows (TUN)",
				"Весь ПК (TUN)",
				"Весь трафик (VPN) · кроме РФ",
				"Весь ПК (VPN): Вкл",
				"Список доменов (0) →",
			},
			forbidSubstrings: []string{
				"Точечный обход · AI и CLI (TUN)",
				"Весь ПК (VPN): Выкл",
			},
			wantTUNDot: true,
		},
		{
			name: "active smart wintun keeps custom domains active and shows VPN off pill",
			status: engine.StatusDTO{
				State:          "connected",
				Mode:           "tun",
				FullTUN:        false,
				IsElevated:     true,
				TUNActive:      true,
				TUNState:       "active",
				TUNAdapterName: "PixelTunnelV4",
				TUNTCPFlows:    5,
				TUNFakeIPs:     11,
			},
			cfg: config.PublicConfigDTO{Mode: "tun", FullTUN: false, Theme: "dark"},
			wantSubstrings: []string{
				"Точечный обход · AI и CLI (TUN)",
				"Точечный (TUN)",
				"AI, Codex, Claude, IDE · не VPN",
				"Весь ПК (VPN): Выкл",
				"Свои домены (0) →",
			},
			forbidSubstrings: []string{
				"Весь трафик Windows (TUN)",
				"Весь ПК (VPN): Вкл",
				"Список доменов",
			},
			wantTUNDot: true,
		},
		{
			name: "elevated idle PAC shows Smart TUN card and VPN off pill",
			status: engine.StatusDTO{
				State:               "disconnected",
				Mode:                "pac",
				IsElevated:          true,
				TUNActive:           false,
				TUNState:            "stopped",
				ExternalDesyncTool:  "zapret",
				LegacyRunningNotice: "Найден v3.1.0",
			},
			cfg: config.PublicConfigDTO{Mode: "pac", Theme: "dark"},
			wantSubstrings: []string{
				"Точечный (PAC)",
				"Точечный (TUN)",
				"AI, Codex, Claude, IDE · не VPN",
				"Весь ПК (VPN): Выкл",
				"zapret",
			},
			forbidSubstrings: []string{
				"Весь трафик Windows (TUN)",
				"Точечный обход · AI и CLI (TUN)",
			},
			wantTUNDot: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			b := &stubBackend{status: tt.status, cfg: tt.cfg}
			hooks := &stubHooks{}
			ctrl := NewController(b, hooks)
			canvas := NewCanvas(BaseWindowWidth, BaseWindowHeight)

			texts := ctrl.RenderLogicalFrame(canvas, 1.0)
			for _, want := range tt.wantSubstrings {
				if !hasTextContaining(texts, want) {
					t.Errorf("expected rendered UI text containing %q", want)
				}
			}
			for _, forbid := range tt.forbidSubstrings {
				if hasTextContaining(texts, forbid) {
					t.Errorf("rendered UI must NOT contain %q", forbid)
				}
			}
			gotDot := hasPixelColorNear(canvas, tunDotX, tunDotY, 2, dark.Ok)
			if gotDot != tt.wantTUNDot {
				t.Errorf("TUN green dot presence = %v, want %v", gotDot, tt.wantTUNDot)
			}
		})
	}

	// Diagnostics panel must display TUNLastError visibly.
	t.Run("diag panel displays TUNLastError", func(t *testing.T) {
		b := &stubBackend{
			status: engine.StatusDTO{
				State:        "connected",
				Mode:         "tun",
				IsElevated:   true,
				TUNActive:    false,
				TUNLastError: "wintun session failed: access denied",
			},
			cfg: config.PublicConfigDTO{Mode: "tun", Theme: "dark"},
		}
		ctrl := NewController(b, &stubHooks{})
		ctrl.diagReport = &diag.CausalReport{Severity: "warn", Headline: "TUN недоступен"}
		ctrl.SetPanel("diag")
		canvas := NewCanvas(BaseWindowWidth, BaseWindowHeight)
		texts := ctrl.RenderLogicalFrame(canvas, 1.0)
		if !hasTextContaining(texts, "wintun session failed: access denied") {
			t.Fatal("expected Diagnostics panel to render TUNLastError")
		}
	})
}

func TestSetModeElevationAndBusyGuard(t *testing.T) {
	t.Run("non-elevated TUN triggers UAC elevation instead of fake backend switch", func(t *testing.T) {
		blk := make(chan struct{})
		b := &stubBackend{
			status: engine.StatusDTO{State: "disconnected", IsElevated: false},
			cfg:    config.PublicConfigDTO{Mode: "pac", Theme: "dark"},
		}
		hooks := &stubHooks{elevateBlock: blk}
		ctrl := NewController(b, hooks)

		// Rapid double click should be deduplicated by busyMode guard.
		ctrl.SetMode("tun", true)
		ctrl.SetMode("tun", true)
		close(blk)
		ctrl.WaitBackground()

		if hooks.elevateCalls != 1 {
			t.Fatalf("expected LaunchElevatedForTUN called once, got %d", hooks.elevateCalls)
		}
		if b.setModeCalls != 0 {
			t.Fatalf("expected backend.SetMode NOT called without elevation, got %d", b.setModeCalls)
		}
	})

	t.Run("elevated TUN calls backend SetMode with busyMode guard", func(t *testing.T) {
		blk := make(chan struct{})
		b := &stubBackend{
			status:       engine.StatusDTO{State: "connected", IsElevated: true, TUNActive: true},
			cfg:          config.PublicConfigDTO{Mode: "pac", Theme: "dark"},
			setModeBlock: blk,
		}
		hooks := &stubHooks{}
		ctrl := NewController(b, hooks)

		ctrl.SetMode("tun", true)
		ctrl.SetMode("tun", true) // blocked by busyMode
		close(blk)
		ctrl.WaitBackground()

		if hooks.elevateCalls != 0 {
			t.Fatalf("expected no UAC prompt when already elevated, got %d", hooks.elevateCalls)
		}
		if b.setModeCalls != 1 || b.lastSetMode != "tun" || !b.lastSetFull {
			t.Fatalf("expected 1 SetMode(tun, true) call, got count=%d mode=%q full=%v", b.setModeCalls, b.lastSetMode, b.lastSetFull)
		}
	})
}

func TestSafeGoRecoversAndLogsCrash(t *testing.T) {
	logFile := filepath.Join(t.TempDir(), "crash.log")
	crashLogMu.Lock()
	prev := crashLogOverride
	crashLogOverride = logFile
	crashLogMu.Unlock()
	t.Cleanup(func() {
		crashLogMu.Lock()
		crashLogOverride = prev
		crashLogMu.Unlock()
	})

	done := make(chan struct{})
	safeGoWithCleanup("unit-panic-test", func() {
		panic("simulated-ui-panic")
	}, func() {
		close(done)
	})
	<-done

	data, err := os.ReadFile(logFile)
	if err != nil {
		t.Fatalf("expected crash.log to be written: %v", err)
	}
	text := string(data)
	if !strings.Contains(text, "PANIC in goroutine:unit-panic-test: simulated-ui-panic") {
		t.Fatalf("unexpected crash.log contents:\n%s", text)
	}
}

func TestRefreshAsyncSingleFlightAndRepeatedRender(t *testing.T) {
	b := &stubBackend{
		status: engine.StatusDTO{
			State:      "connected",
			IsElevated: true,
			TUNActive:  true,
		},
		cfg: config.PublicConfigDTO{Mode: "tun", Theme: "dark"},
	}
	ctrl := NewController(b, &stubHooks{})

	blk := make(chan struct{})
	b.mu.Lock()
	b.refreshBlock = blk
	b.mu.Unlock()

	ctrl.RefreshAsync()
	ctrl.RefreshAsync()
	ctrl.RefreshAsync()
	close(blk)
	ctrl.WaitBackground()

	b.mu.Lock()
	b.refreshBlock = nil
	calls := b.refreshCalls
	b.mu.Unlock()
	// NewController makes 1 initial GetStatus call; single-flight RefreshAsync should add only 1 more.
	if calls > 2 {
		t.Fatalf("expected single-flight RefreshAsync to coalesce concurrent refreshes, got %d GetStatus calls", calls)
	}

	canvas := NewCanvas(BaseWindowWidth, BaseWindowHeight)
	for i := 0; i < 5; i++ {
		texts := ctrl.RenderLogicalFrame(canvas, 1.25)
		if len(texts) < 10 {
			t.Fatalf("iteration %d rendered too few texts: %d", i, len(texts))
		}
	}
}

func TestGhostBarPrecedenceAndDismiss(t *testing.T) {
	b := &stubBackend{
		status: engine.StatusDTO{
			State:              "connected",
			PrismState:         "heal",
			EffectiveProfile:   "Авто · Hydra-16",
			OAuthActive:        true,
			OAuthRemainingSec:  125,
			ExternalDesyncTool: "zapret",
			RegionHealth: map[string]string{
				"NL": "ok",
				"AT": "warn",
			},
			ActiveIncident: &engine.IncidentDTO{
				ID:          "radar_blocked:example.org",
				Kind:        "radar_blocked",
				Severity:    "warn",
				Title:       "Заблокирован сайт example.org",
				ActionLabel: "+ В обход",
				ActionID:    "add_domain:example.org",
			},
		},
		cfg: config.PublicConfigDTO{Mode: "pac", Profile: "auto", StickyRegion: "NL", Theme: "dark"},
	}
	ctrl := NewController(b, &stubHooks{})
	canvas := NewCanvas(BaseWindowWidth, BaseWindowHeight)

	// 1. ActiveIncident takes precedence over envWarn below Telegram card.
	texts := ctrl.RenderLogicalFrame(canvas, 1.0)
	if !hasTextContaining(texts, "Заблокирован сайт example.org") {
		t.Fatal("expected Ghost-Bar ActiveIncident to render over envWarn")
	}
	if !hasTextContaining(texts, "NL · OAuth 2:05") || !hasTextContaining(texts, "HEAL") {
		t.Fatal("expected Prism OAuth timer pill and HEAL micro-label")
	}

	// 2. Dismissing Ghost-Bar reveals fallback envWarn cleanly.
	ctrl.DismissActiveIncident("radar_blocked:example.org")
	ctrl.WaitBackground()
	texts = ctrl.RenderLogicalFrame(canvas, 1.0)
	if !hasTextContaining(texts, "Обнаружен zapret") {
		t.Fatal("expected envWarn fallback after Ghost-Bar dismissal")
	}
}

func TestDiagPanelBoundsAndToastClearance(t *testing.T) {
	b := &stubBackend{
		status: engine.StatusDTO{
			State:        "connected",
			Mode:         "tun",
			TUNLastError: "wintun session failed: access denied",
		},
		cfg: config.PublicConfigDTO{Mode: "tun", Theme: "dark"},
	}
	ctrl := NewController(b, &stubHooks{})
	ctrl.diagReport = &diag.CausalReport{
		RootCauseID: "CAUSE_AI_GEOBLOCK_403",
		Severity:    "critical",
		Headline:    "GEO 403",
		Explanation: "Сервис отклонил NL",
		Services: []diag.ServiceCheck{
			{Name: "Antigravity", OK: false, GeoBlock: true, Detail: "HTTP 403"},
		},
		Actions: []diag.AdviceCard{
			{ID: "sw_at", Severity: "critical", Title: "На AT", Detail: "Сменить страну", ButtonLabel: "AT", Action: "switch_region:AT"},
		},
	}
	ctrl.SetPanel("diag")
	canvas := NewCanvas(BaseWindowWidth, BaseWindowHeight)
	texts := ctrl.RenderLogicalFrame(canvas, 1.0)

	if !hasTextContaining(texts, "403 · Регион") {
		t.Fatal("expected 403 · Регион badge on GeoBlock service check")
	}
	ctrl.mu.Lock()
	hits := append([]hitAction(nil), ctrl.hits...)
	ctrl.mu.Unlock()
	for _, h := range hits {
		if h.Rect.X < 0 || h.Rect.Y < 0 || h.Rect.X+h.Rect.W > float64(BaseWindowWidth) || h.Rect.Y+h.Rect.H > float64(BaseWindowHeight) {
			t.Fatalf("hit %q out of window bounds: %+v", h.ID, h.Rect)
		}
		if h.ID == "diag-run" || h.ID == "diag-fix" || h.ID == "diag-save" {
			if h.Rect.Y+h.Rect.H > 448 {
				t.Fatalf("action button %q overlaps floating toast zone y=448..478: %+v", h.ID, h.Rect)
			}
		}
	}

	// Settings panel must also keep noteCard text and Quit button strictly <= 448 (above floating toast y=448..478).
	ctrl.SetPanel("settings")
	setTexts := ctrl.RenderLogicalFrame(canvas, 1.0)
	for _, it := range setTexts {
		if it.Rect.Y+it.Rect.H > 448 {
			t.Fatalf("settings text %q intrudes into floating toast zone y=448..478: %+v", it.Text, it.Rect)
		}
	}
	ctrl.mu.Lock()
	setHits := append([]hitAction(nil), ctrl.hits...)
	ctrl.mu.Unlock()
	for _, h := range setHits {
		if h.Rect.Y+h.Rect.H > 448 {
			t.Fatalf("settings hit %q intrudes into floating toast zone y=448..478: %+v", h.ID, h.Rect)
		}
	}
}

func rectsOverlap(a, b rectF) bool {
	const eps = 0.01
	if a.X+a.W <= b.X+eps || b.X+b.W <= a.X+eps {
		return false
	}
	if a.Y+a.H <= b.Y+eps || b.Y+b.H <= a.Y+eps {
		return false
	}
	return true
}

func TestDPIScalingBoundsAndNoOverlapAllPanels(t *testing.T) {
	scales := []float64{1.0, 1.25, 1.5, 2.0}
	dark := DarkTheme()

	for _, scale := range scales {
		t.Run(strings.ReplaceAll(fmt.Sprintf("%.2f", scale), ".", "_"), func(t *testing.T) {
			b := &stubBackend{
				status: engine.StatusDTO{
					State:             "connected",
					ActiveTransport:   "PWP-5/hydra-16",
					ActiveRegion:      "Нидерланды",
					RTTMs:             42,
					HTTPAddr:          "127.0.0.1:17900",
					SOCKS5Addr:        "127.0.0.1:17898",
					ManifestVersion:   179606014,
					PrismState:        "heal",
					OAuthActive:       true,
					OAuthRemainingSec: 95,
					RegionHealth: map[string]string{
						"NL": "ok",
						"AT": "warn",
					},
					AvailableRegions: []engine.RegionOptionDTO{
						{Code: "auto", Label: "Авто"},
						{Code: "NL", Label: "Нидерланды"},
						{Code: "AT", Label: "Австрия"},
					},
					ActiveIncident: &engine.IncidentDTO{
						ID:          "radar_blocked:cursor.com",
						Kind:        "radar_blocked",
						Severity:    "warn",
						Title:       "Заблокирован сайт cursor.com",
						ActionLabel: "+ В обход",
						ActionID:    "add_domain:cursor.com",
					},
				},
				cfg: config.PublicConfigDTO{
					Mode:             "pac",
					Profile:          "auto",
					StickyRegion:     "NL",
					ApplySystemProxy: true,
					FailClosedRegion: true,
					AlwaysTray:       true,
					Theme:            "dark",
				},
				doms: config.DomainsDTO{
					CustomDomains: []string{"cursor.com", "claude.ai", "perplexity.ai", "openai.com", "x.ai", "poe.com"},
					BuiltinCount:  48,
					DirectCount:   12,
				},
				report: diag.CausalReport{
					RootCauseID: "CAUSE_AI_GEOBLOCK_403",
					Severity:    "critical",
					Headline:    "GEO 403",
					Explanation: "Сервис отклонил NL",
					Nodes: []diag.NodeStatus{
						{Label: "Сеть", State: "ok", LatencyMs: 12},
						{Label: "PWP-5", State: "ok", LatencyMs: 42},
						{Label: "Smart PAC", State: "ok"},
						{Label: "Система", State: "ok"},
						{Label: "AI / API", State: "fail"},
					},
					Services: []diag.ServiceCheck{
						{Name: "Antigravity IDE", OK: true, LatencyMs: 45, Detail: "HTTP 200"},
						{Name: "Gemini API", OK: false, GeoBlock: true, Detail: "HTTP 403"},
						{Name: "Claude API", OK: true, LatencyMs: 62, Detail: "HTTP 200"},
						{Name: "Telegram", OK: true, LatencyMs: 48, Detail: "SOCKS5 OK"},
					},
					Actions: []diag.AdviceCard{
						{ID: "sw_at", Severity: "critical", Title: "Сменить страну на AT", Detail: "Перенесёт AI на AT", ButtonLabel: "Страна AT", Action: "switch_region:AT"},
						{ID: "open_dom", Severity: "warn", Title: "Добавить домен", Detail: "Откроет список доменов", ButtonLabel: "Домены", Action: "open_domains"},
					},
				},
			}
			hooks := &stubHooks{}
			ctrl := NewController(b, hooks)
			ctrl.diagReport = &b.report
			ctrl.siteDeps = &diag.SiteDepsResult{
				Domain:           "cursor.com",
				PACRoute:         "PROXY",
				LatencyMs:        88,
				Summary:          "Найдены зависимые домены",
				CompanionDomains: []string{"api2.cursor.sh", "auth.cursor.sh"},
				AllToAdd:         []string{"cursor.com", "api2.cursor.sh", "auth.cursor.sh"},
			}

			cw := int(math.Round(float64(BaseWindowWidth) * scale))
			ch := int(math.Round(float64(BaseWindowHeight) * scale))
			canvas := NewCanvas(cw, ch)

			checkFrame := func(label string, items []TextItem) {
				t.Helper()
				var nonMono []TextItem
				for _, it := range items {
					if it.Rect.W <= 0 || it.Rect.H <= 0 {
						t.Fatalf("[%s @ %.2f] non-positive text rect for %q: %+v", label, scale, it.Text, it.Rect)
					}
					if it.Rect.X < 0 || it.Rect.Y < 0 || it.Rect.X+it.Rect.W > float64(cw)+0.5 || it.Rect.Y+it.Rect.H > float64(ch)+0.5 {
						t.Fatalf("[%s @ %.2f] text %q out of scaled bounds %dx%d: %+v", label, scale, it.Text, cw, ch, it.Rect)
					}
					if it.Font != fontMono {
						nonMono = append(nonMono, it)
					}
				}
				for i := 0; i < len(nonMono); i++ {
					for j := i + 1; j < len(nonMono); j++ {
						if rectsOverlap(nonMono[i].Rect, nonMono[j].Rect) {
							t.Fatalf("[%s @ %.2f] overlapping text rects: %q %+v vs %q %+v",
								label, scale, nonMono[i].Text, nonMono[i].Rect, nonMono[j].Text, nonMono[j].Rect)
						}
					}
				}
				ctrl.mu.Lock()
				hits := append([]hitAction(nil), ctrl.hits...)
				ctrl.mu.Unlock()
				for _, h := range hits {
					if h.Rect.W <= 0 || h.Rect.H <= 0 {
						t.Fatalf("[%s @ %.2f] non-positive hit rect %q: %+v", label, scale, h.ID, h.Rect)
					}
					if h.Rect.X < 0 || h.Rect.Y < 0 || h.Rect.X+h.Rect.W > float64(BaseWindowWidth)+0.01 || h.Rect.Y+h.Rect.H > float64(BaseWindowHeight)+0.01 {
						t.Fatalf("[%s @ %.2f] hit %q out of logical bounds: %+v", label, scale, h.ID, h.Rect)
					}
				}
			}

			// 1. Home with Ghost-Bar + Region Chips (RTT + 5x5px AI-pulse dots)
			ctrl.SetPanel("home")
			homeTexts := ctrl.RenderLogicalFrame(canvas, scale)
			checkFrame("home-ghostbar", homeTexts)

			// Verify Region Chip RTT + 5x5px AI-pulse dot positions & rendered pixels:
			// NL is "ok" so it must NOT show a stray green dot; AT is "warn" so it MUST show amber dot at cr.X+cr.W-11, cr.Y+14.
			const rightX = 298.0
			const chipGap = 8.0
			chipW := (404.0 - chipGap*2) / 3.0
			nlChipX := rightX + 1*(chipW+chipGap)
			atChipX := rightX + 2*(chipW+chipGap)
			nlDotPxX := int(math.Round((nlChipX + 42) * scale))
			nlDotPxY := int(math.Round((198 + 15) * scale))
			if hasPixelColorNear(canvas, nlDotPxX, nlDotPxY, 2, dark.Ok) {
				t.Fatalf("[scale=%.2f] expected healthy NL chip NOT to render stray green AI-pulse dot", scale)
			}
			atDotPxX := int(math.Round((atChipX + chipW - 11) * scale))
			atDotPxY := int(math.Round((198 + 14) * scale))
			if !hasPixelColorNear(canvas, atDotPxX, atDotPxY, 2, dark.Warn) {
				t.Fatalf("[scale=%.2f] expected AT 5x5px AI-pulse warn dot at (%d,%d)", scale, atDotPxX, atDotPxY)
			}

			// 2. Diagnostics with 2 AdviceCards, then with 5 Live AutoFix Steps
			ctrl.SetPanel("diag")
			checkFrame("diag-advice", ctrl.RenderLogicalFrame(canvas, scale))

			ctrl.mu.Lock()
			ctrl.busyAutoFix = true
			ctrl.autoFixSteps = []diag.FixStepResult{
				{Title: "Шаг 1: Прокси Windows", Detail: "Smart PAC применён", Status: "ok"},
				{Title: "Шаг 2: Окружение IDE", Detail: "AG_LS_PROXY обновлён", Status: "ok"},
				{Title: "Шаг 3: Профиль DPI", Detail: "Пробую Анти-16КБ", Status: "ok"},
				{Title: "Шаг 4: Проверка AI", Detail: "403 на NL, меняю регион", Status: "fail"},
				{Title: "Шаг 5: Регион AT", Detail: "Доступ восстановлен", Status: "ok"},
			}
			ctrl.mu.Unlock()
			checkFrame("diag-autofix-steps", ctrl.RenderLogicalFrame(canvas, scale))

			// 4. Domains & Settings (both auto and ip-bypass profiles, asserting <= 448 toast clearance)
			ctrl.SetPanel("domains")
			domItems := ctrl.RenderLogicalFrame(canvas, scale)
			checkFrame("domains", domItems)
			maxAllowedDomY := 448.0*scale + 0.5
			for _, it := range domItems {
				if it.Rect.Y+it.Rect.H > maxAllowedDomY {
					t.Fatalf("[domains @ %.2f] text %q intrudes into toast zone (>%.1f): %+v", scale, it.Text, maxAllowedDomY, it.Rect)
				}
			}
			ctrl.mu.Lock()
			for _, h := range ctrl.hits {
				if h.Rect.Y+h.Rect.H > 448.01 {
					ctrl.mu.Unlock()
					t.Fatalf("[domains @ %.2f] hit %q intrudes into toast zone (>448): %+v", scale, h.ID, h.Rect)
				}
			}
			ctrl.mu.Unlock()

			for _, prof := range []string{"auto", "ip-bypass"} {
				ctrl.mu.Lock()
				ctrl.cfg.Profile = prof
				ctrl.mu.Unlock()
				ctrl.SetPanel("settings")
				setItems := ctrl.RenderLogicalFrame(canvas, scale)
				checkFrame("settings-"+prof, setItems)
				maxAllowedY := 448.0*scale + 0.5
				for _, it := range setItems {
					if it.Rect.Y+it.Rect.H > maxAllowedY {
						t.Fatalf("[settings-%s @ %.2f] text %q intrudes into toast zone (>%.1f): %+v", prof, scale, it.Text, maxAllowedY, it.Rect)
					}
				}
				ctrl.mu.Lock()
				for _, h := range ctrl.hits {
					if h.Rect.Y+h.Rect.H > 448.01 {
						ctrl.mu.Unlock()
						t.Fatalf("[settings-%s @ %.2f] hit %q intrudes into toast zone (>448): %+v", prof, scale, h.ID, h.Rect)
					}
				}
				ctrl.mu.Unlock()
			}
		})
	}
}

func TestTriggerAdviceActionNavigationAndTime(t *testing.T) {
	b := &stubBackend{
		status: engine.StatusDTO{State: "connected"},
		cfg:    config.PublicConfigDTO{Mode: "pac", Theme: "dark"},
	}
	hooks := &stubHooks{}
	ctrl := NewController(b, hooks)
	canvas := NewCanvas(BaseWindowWidth, BaseWindowHeight)

	ctrl.TriggerAdviceAction("open_domains")
	if ctrl.ActivePanel() != "domains" {
		t.Fatalf("expected TriggerAdviceAction(open_domains) to switch to domains panel, got %q", ctrl.ActivePanel())
	}
	_ = ctrl.RenderLogicalFrame(canvas, 1.0)
	ctrl.SyncPendingDomainInput()
	if !hooks.editVis {
		t.Fatal("expected domain EDIT control visible after open_domains")
	}

	ctrl.TriggerAdviceAction("open_diag")
	ctrl.WaitBackground()
	if ctrl.ActivePanel() != "diag" {
		t.Fatalf("expected TriggerAdviceAction(open_diag) to switch to diag panel, got %q", ctrl.ActivePanel())
	}

	ctrl.TriggerAdviceAction("open_win_time")
	hooks.mu.Lock()
	gotURI := hooks.openedWinSettings
	hooks.mu.Unlock()
	if gotURI != "ms-settings:dateandtime" {
		t.Fatalf("expected open_win_time to open ms-settings:dateandtime, got %q", gotURI)
	}
}

func refFillRoundedRect(c *Canvas, x, y, w, h, r float64, col Color) {
	if w <= 0 || h <= 0 || col.A == 0 {
		return
	}
	if r*2 > w {
		r = w * 0.5
	}
	if r*2 > h {
		r = h * 0.5
	}
	cx, cy := x+w*0.5, y+h*0.5
	hx, hy := w*0.5, h*0.5
	x0 := maxInt(0, int(math.Floor(x-1)))
	y0 := maxInt(0, int(math.Floor(y-1)))
	x1 := minInt(c.W-1, int(math.Ceil(x+w+1)))
	y1 := minInt(c.H-1, int(math.Ceil(y+h+1)))
	for py := y0; py <= y1; py++ {
		fy := float64(py) + 0.5
		for px := x0; px <= x1; px++ {
			d := sdRoundedBox(float64(px)+0.5, fy, cx, cy, hx, hy, r)
			if cov := clamp01(0.5 - d); cov > 0 {
				c.BlendPixel(px, py, col, cov)
			}
		}
	}
}

func refStrokeRoundedRect(c *Canvas, x, y, w, h, r, strokeW float64, col Color) {
	if w <= 0 || h <= 0 || strokeW <= 0 || col.A == 0 {
		return
	}
	if r*2 > w {
		r = w * 0.5
	}
	if r*2 > h {
		r = h * 0.5
	}
	cx, cy := x+w*0.5, y+h*0.5
	hx, hy := w*0.5, h*0.5
	halfS := strokeW * 0.5
	x0 := maxInt(0, int(math.Floor(x-strokeW-1)))
	y0 := maxInt(0, int(math.Floor(y-strokeW-1)))
	x1 := minInt(c.W-1, int(math.Ceil(x+w+strokeW+1)))
	y1 := minInt(c.H-1, int(math.Ceil(y+h+strokeW+1)))
	for py := y0; py <= y1; py++ {
		fy := float64(py) + 0.5
		for px := x0; px <= x1; px++ {
			d := sdRoundedBox(float64(px)+0.5, fy, cx, cy, hx, hy, r)
			if cov := clamp01(0.5 + halfS - math.Abs(d)); cov > 0 {
				c.BlendPixel(px, py, col, cov)
			}
		}
	}
}

func TestCanvasRoundedRectFastPathAccuracy(t *testing.T) {
	bg := RGB(17, 17, 17)
	cases := []struct {
		name      string
		x, y      float64
		w, h      float64
		r, stroke float64
		col       Color
	}{
		{"small-radius-opaque", 5, 5, 42, 26, 0.25, 1.0, RGB(59, 130, 246)},
		{"zero-radius-opaque", 8, 8, 31, 19, 0.0, 1.5, RGB(250, 250, 250)},
		{"card-radius-opaque", 10, 12, 120, 80, 12.0, 1.0, RGB(52, 211, 153)},
		{"pill-radius-opaque", 15, 20, 42, 22, 11.0, 2.5, RGB(251, 191, 36)},
		{"partially-offcanvas", -6, -4, 50, 40, 8.0, 2.0, RGB(248, 113, 113)},
		{"translucent-fill", 12, 14, 75, 55, 10.0, 1.5, RGBA(59, 130, 246, 160)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			gotFill := NewCanvas(140, 110)
			refFill := NewCanvas(140, 110)
			gotFill.Clear(bg)
			refFill.Clear(bg)
			gotFill.FillRoundedRect(tc.x, tc.y, tc.w, tc.h, tc.r, tc.col)
			refFillRoundedRect(refFill, tc.x, tc.y, tc.w, tc.h, tc.r, tc.col)
			if !bytes.Equal(gotFill.Pix, refFill.Pix) {
				t.Fatalf("FillRoundedRect fast path diverged from SDF reference for %s", tc.name)
			}

			gotStroke := NewCanvas(140, 110)
			refStroke := NewCanvas(140, 110)
			gotStroke.Clear(bg)
			refStroke.Clear(bg)
			gotStroke.StrokeRoundedRect(tc.x, tc.y, tc.w, tc.h, tc.r, tc.stroke, tc.col)
			refStrokeRoundedRect(refStroke, tc.x, tc.y, tc.w, tc.h, tc.r, tc.stroke, tc.col)
			if !bytes.Equal(gotStroke.Pix, refStroke.Pix) {
				t.Fatalf("StrokeRoundedRect fast path diverged from SDF reference for %s", tc.name)
			}
		})
	}

	// Verify Clear and FillRect with padded Stride and off-canvas clipping.
	c := &Canvas{W: 10, H: 6, Stride: 48, Pix: make([]byte, 6*48)}
	c.Clear(RGB(10, 20, 30))
	c.FillRect(-5, -5, 2, 2, RGB(255, 0, 0)) // off-canvas no-op
	c.FillRect(2, 1, 4, 3, RGB(40, 50, 60))
	for y := 0; y < c.H; y++ {
		for x := 0; x < c.W; x++ {
			i := y*c.Stride + x*4
			want := RGB(10, 20, 30)
			if x >= 2 && x < 6 && y >= 1 && y < 4 {
				want = RGB(40, 50, 60)
			}
			if c.Pix[i+0] != want.B || c.Pix[i+1] != want.G || c.Pix[i+2] != want.R || c.Pix[i+3] != 255 {
				t.Fatalf("unexpected pixel at (%d,%d): got BGR=(%d,%d,%d) A=%d", x, y, c.Pix[i+0], c.Pix[i+1], c.Pix[i+2], c.Pix[i+3])
			}
		}
	}
}

func TestTriggerAdviceActionLifecycleGuard(t *testing.T) {
	t.Run("mutating advice actions serialize on busyLifecycle and reset on panic", func(t *testing.T) {
		logFile := filepath.Join(t.TempDir(), "crash.log")
		crashLogMu.Lock()
		prev := crashLogOverride
		crashLogOverride = logFile
		crashLogMu.Unlock()
		t.Cleanup(func() {
			crashLogMu.Lock()
			crashLogOverride = prev
			crashLogMu.Unlock()
		})

		blk := make(chan struct{})
		b := &stubBackend{
			status:      engine.StatusDTO{State: "connected"},
			cfg:         config.PublicConfigDTO{Mode: "pac", Theme: "dark"},
			adviceBlock: blk,
		}
		ctrl := NewController(b, &stubHooks{})

		ctrl.TriggerAdviceAction("switch_region:AT")
		ctrl.TriggerAdviceAction("set_stealth") // blocked by busyLifecycle
		close(blk)
		ctrl.WaitBackground()

		b.mu.Lock()
		calls := b.adviceCalls
		b.adviceBlock = nil
		b.advicePanic = true
		b.mu.Unlock()
		if calls != 1 {
			t.Fatalf("expected concurrent mutating advice actions to serialize to 1 call, got %d", calls)
		}

		// Simulate a panic in ExecuteAdviceAction and verify busyLifecycle is still cleared via defer.
		ctrl.TriggerAdviceAction("switch_region:NL")
		ctrl.WaitBackground()

		b.mu.Lock()
		b.advicePanic = false
		b.mu.Unlock()
		ctrl.TriggerAdviceAction("switch_region:AT")
		ctrl.WaitBackground()

		b.mu.Lock()
		callsAfterPanic := b.adviceCalls
		b.mu.Unlock()
		if callsAfterPanic != 3 {
			t.Fatalf("expected busyLifecycle to unlock after panic and allow next call, got adviceCalls=%d", callsAfterPanic)
		}
	})

	t.Run("add_domain advice action serializes on busyDomains", func(t *testing.T) {
		blk := make(chan struct{})
		b := &stubBackend{
			status:      engine.StatusDTO{State: "connected"},
			cfg:         config.PublicConfigDTO{Mode: "pac", Theme: "dark"},
			adviceBlock: blk,
		}
		ctrl := NewController(b, &stubHooks{})

		ctrl.TriggerAdviceAction("add_domain:example.org")
		ctrl.TriggerAdviceAction("add_domain:other.org")
		close(blk)
		ctrl.WaitBackground()

		b.mu.Lock()
		calls := b.adviceCalls
		b.mu.Unlock()
		if calls != 1 {
			t.Fatalf("expected concurrent add_domain advice actions to serialize via busyDomains, got %d", calls)
		}
	})

	t.Run("non-mutating OS advice action skips status/config/domain refresh", func(t *testing.T) {
		b := &stubBackend{
			status: engine.StatusDTO{State: "connected"},
			cfg:    config.PublicConfigDTO{Mode: "pac", Theme: "dark"},
		}
		ctrl := NewController(b, &stubHooks{})
		b.mu.Lock()
		beforeRefresh := b.refreshCalls
		b.mu.Unlock()

		ctrl.TriggerAdviceAction("open_hosts_dir")
		ctrl.WaitBackground()

		b.mu.Lock()
		afterRefresh := b.refreshCalls
		calls := b.adviceCalls
		b.mu.Unlock()
		if calls != 1 {
			t.Fatalf("expected open_hosts_dir to invoke ExecuteAdviceAction once, got %d", calls)
		}
		if afterRefresh != beforeRefresh {
			t.Fatalf("expected non-mutating OS advice action to skip GetStatus refresh (%d -> %d)", beforeRefresh, afterRefresh)
		}
	})
}

func TestV42UXPolishHeaderLabelsAndDiag(t *testing.T) {
	b := &stubBackend{
		status: engine.StatusDTO{
			State:           "connected",
			ActiveTransport: "PWP-5/phantom-tls",
			ActiveRegion:    "Нидерланды (NL)",
			RTTMs:           67,
			IsElevated:      true,
			TUNLastError:    "WintunCreateAdapter(PixelTunnel v4): The system cannot find the file specified. (open fallback: Element not found.)",
		},
		cfg: config.PublicConfigDTO{
			Mode:         "pac",
			Profile:      "auto",
			StickyRegion: "auto",
			AlwaysTray:   true,
			Theme:        "dark",
		},
	}
	ctrl := NewController(b, &stubHooks{})
	ctrl.rxBps = 2000
	ctrl.txBps = 4000
	canvas := NewCanvas(BaseWindowWidth, BaseWindowHeight)

	// 1. Home header/footer/prism/labels must be clean & human-friendly.
	homeTexts := ctrl.RenderLogicalFrame(canvas, 1.0)
	if !hasTextContaining(homeTexts, "Настройки") || !hasTextContaining(homeTexts, "Диагностика") {
		t.Fatal("expected labeled Настройки and Диагностика pills in header")
	}
	if hasTextContaining(homeTexts, "в трее") || hasTextContaining(homeTexts, "сворачивает в трей") {
		t.Fatal("must NOT render noisy tray hint text in header or footer")
	}
	if hasTextContaining(homeTexts, "Авто · Авто") {
		t.Fatal("prism badge must show real region/transport, never Авто · Авто")
	}
	if !hasTextContaining(homeTexts, "NL · Phantom-TLS") {
		t.Fatal("expected prism badge NL · Phantom-TLS")
	}
	if !hasTextContaining(homeTexts, "↓ 2 Кб/с · ↑ 4 Кб/с") {
		t.Fatalf("expected both speed directions to show units, got texts=%v", homeTexts)
	}
	if hasTextContaining(homeTexts, "WintunCreateAdapter") {
		t.Fatal("home UI must NOT dump raw Win32 WintunCreateAdapter string")
	}
	if hasTextContaining(homeTexts, "Обход DPI") || hasTextContaining(homeTexts, "Анти-16КБ") || hasTextContaining(homeTexts, "Резерв CF") {
		t.Fatal("home UI must NOT show DPI profile switcher controls")
	}
	if !hasTextContaining(homeTexts, "Сбой TUN · см. Диагностику") {
		t.Fatal("expected clean Russian short TUN error on Home card")
	}
	hasPlainNL := false
	for _, it := range homeTexts {
		if it.Text == "Нидерланды" {
			hasPlainNL = true
			break
		}
	}
	if !hasPlainNL {
		t.Fatal("expected Выход metadata label to show concise Нидерланды without (NL)")
	}

	// 2. Diagnostics panel must keep AdviceCards visible after AutoFix completes and render filter pills cleanly.
	ctrl.diagReport = &diag.CausalReport{
		Severity:    "warn",
		Headline:    "Проверка завершена",
		Explanation: "Требуется действие пользователя.",
		Actions: []diag.AdviceCard{
			{ID: "a1", Severity: "warn", Title: "Совет пользователю", Detail: "Подробное описание не должно пропадать после автопочинки.", ButtonLabel: "Открыть", Action: "open_domains"},
		},
	}
	ctrl.autoFixSteps = []diag.FixStepResult{
		{Title: "Реестр Windows и AG_LS_PROXY обновлены", Status: "ok"},
	}
	ctrl.SetPanel("diag")
	diagTexts := ctrl.RenderLogicalFrame(canvas, 1.0)
	if hasTextContaining(diagTexts, "Журнал замкнутой автопочинки") {
		t.Fatal("must NOT hide AdviceCards permanently behind Журнал замкнутой автопочинки")
	}
	if !hasTextContaining(diagTexts, "Починено: Реестр Windows") || !hasTextContaining(diagTexts, "Совет пользователю") {
		t.Fatal("expected compact AutoFix summary strip AND AdviceCard visible simultaneously")
	}
	if !hasTextContaining(diagTexts, "WintunCreateAdapter") {
		t.Fatal("expected detailed Ошибка TUN text preserved in Diagnostics panel")
	}
	ctrl.mu.Lock()
	for _, h := range ctrl.hits {
		if strings.HasPrefix(h.ID, "sym-") {
			ctrl.mu.Unlock()
			t.Fatalf("diagnostics panel must NOT render filter pills, found hit %q", h.ID)
		}
	}
	ctrl.mu.Unlock()
}

func TestSettingsDPIProfileSwitcherReturnsToAuto(t *testing.T) {
	b := &stubBackend{
		status: engine.StatusDTO{State: "connected", Mode: "pac", ActiveTransport: "PWP-5/hydra-16", ActiveNode: "Hydra-16:NL-Edge-443", ActiveRegion: "NL"},
		cfg: config.PublicConfigDTO{
			Mode:    "pac",
			Profile: "ip-bypass",
			Theme:   "dark",
		},
	}
	hooks := &stubHooks{}
	ctrl := NewController(b, hooks)
	canvas := NewCanvas(BaseWindowWidth, BaseWindowHeight)
	ctrl.SetPanel("settings")
	texts := ctrl.RenderLogicalFrame(canvas, 1.0)
	if !hasTextContaining(texts, "Профиль обхода DPI") || !hasTextContaining(texts, "Резерв CF") {
		t.Fatalf("expected DPI profile switcher in Settings panel")
	}
	if !hasTextContaining(texts, "Резерв Hydra-16 · верните «Авто»") {
		t.Fatalf("expected shortened warn profHint when on ip-bypass")
	}
	// Active profile pill ("Резерв CF") must use fontBadge; inactive pills must use fontSmall.
	for _, it := range texts {
		if it.Text == "Резерв CF" && it.Font != fontBadge {
			t.Fatalf("expected active profile button to use fontBadge, got %v", it.Font)
		}
		if it.Text == "Авто" && it.Font != fontSmall {
			t.Fatalf("expected inactive Авто button to use fontSmall, got %v", it.Font)
		}
	}

	var autoRect rectF
	found := false
	ctrl.mu.Lock()
	for _, h := range ctrl.hits {
		if h.ID == "prof-auto" {
			autoRect = h.Rect
			found = true
			break
		}
	}
	ctrl.mu.Unlock()
	if !found {
		t.Fatal("expected prof-auto hit target in Settings panel")
	}
	ctrl.HandleClick(autoRect.X+autoRect.W/2, autoRect.Y+autoRect.H/2)
	ctrl.WaitBackground()

	if got := b.GetConfig().Profile; got != "auto" {
		t.Fatalf("expected clicking prof-auto in Settings to switch profile to auto, got %q", got)
	}
	hooks.mu.Lock()
	trayCalls := hooks.trayTooltipCalls
	hooks.mu.Unlock()
	if trayCalls == 0 {
		t.Fatal("expected SetProfile to call UpdateTrayTooltip")
	}
	textsAfter := ctrl.RenderLogicalFrame(canvas, 1.0)
	if !hasTextContaining(textsAfter, "Авто (Phantom-TLS) · оптимально") {
		t.Fatalf("expected optimal profHint after switching to auto")
	}

	// When still degraded on Hydra-16 after switching to "auto", clicking "auto" MUST NOT short-circuit (allows retry).
	b.mu.Lock()
	beforeRetryCalls := b.updateSettingsCalls
	b.mu.Unlock()
	ctrl.SetProfile("auto")
	ctrl.WaitBackground()
	b.mu.Lock()
	afterRetryCalls := b.updateSettingsCalls
	b.status.ActiveTransport = "PWP-5/phantom-tls"
	b.mu.Unlock()
	if afterRetryCalls != beforeRetryCalls+1 {
		t.Fatalf("expected SetProfile(auto) while activeTransport is still hydra-16 to retry (%d -> %d)", beforeRetryCalls, afterRetryCalls)
	}

	// Once healthy on Phantom-TLS and already on "auto", repeat SetProfile("auto") short-circuits with info toast.
	ctrl.Refresh()
	b.mu.Lock()
	beforeCalls := b.updateSettingsCalls
	b.mu.Unlock()
	ctrl.SetProfile("auto")
	ctrl.WaitBackground()
	b.mu.Lock()
	afterCalls := b.updateSettingsCalls
	b.mu.Unlock()
	if afterCalls != beforeCalls {
		t.Fatalf("expected repeat SetProfile(auto) while connected on Phantom-TLS to short-circuit (%d -> %d)", beforeCalls, afterCalls)
	}
}

func TestSetProfileErrorNeverZeroesConfigAndBusyAutoFixBlocks(t *testing.T) {
	t.Run("UpdateSettings error never zeroes c.cfg", func(t *testing.T) {
		b := &stubBackend{
			status: engine.StatusDTO{State: "connected", Mode: "pac"},
			cfg: config.PublicConfigDTO{
				Mode:             "pac",
				Profile:          "ip-bypass",
				StickyRegion:     "NL",
				ApplySystemProxy: true,
				AlwaysTray:       true,
				Theme:            "dark",
			},
			updateSettingsErr: errors.New("disk write failed"),
		}
		ctrl := NewController(b, &stubHooks{})
		ctrl.SetProfile("auto")
		ctrl.WaitBackground()

		ctrl.mu.Lock()
		gotCfg := ctrl.cfg
		gotTone := ctrl.toastTone
		ctrl.mu.Unlock()
		if gotCfg.Profile != "ip-bypass" || !gotCfg.AlwaysTray || !gotCfg.ApplySystemProxy || gotCfg.StickyRegion != "NL" {
			t.Fatalf("SetProfile error zero-clobbered c.cfg: %+v", gotCfg)
		}
		if gotTone != "err" {
			t.Fatalf("expected error toast tone on UpdateSettings error, got %q", gotTone)
		}
	})

	t.Run("SetProfile allows retry after failed reconnect even when config saved auto", func(t *testing.T) {
		b := &stubBackend{
			status:            engine.StatusDTO{State: "connected", Mode: "pac", ActiveTransport: "PWP-5/phantom-tls"},
			cfg:               config.PublicConfigDTO{Mode: "pac", Profile: "auto", Theme: "dark"},
			updateSettingsErr: errors.New("transient dial timeout"),
		}
		ctrl := NewController(b, &stubHooks{})
		// Force previous error state by failing first switch from ip-bypass -> auto while store holds auto.
		ctrl.mu.Lock()
		ctrl.cfg.Profile = "ip-bypass"
		ctrl.mu.Unlock()
		ctrl.SetProfile("auto")
		ctrl.WaitBackground()

		// Now c.cfg.Profile is "auto" (reloaded from backend) and previous switch failed; retry MUST NOT short-circuit.
		b.mu.Lock()
		b.updateSettingsErr = nil
		beforeRetry := b.updateSettingsCalls
		b.mu.Unlock()

		ctrl.SetProfile("auto")
		ctrl.WaitBackground()

		b.mu.Lock()
		afterRetry := b.updateSettingsCalls
		b.mu.Unlock()
		if afterRetry != beforeRetry+1 {
			t.Fatalf("expected SetProfile(auto) retry after previous failure to invoke UpdateSettings (%d -> %d)", beforeRetry, afterRetry)
		}
	})

	t.Run("busyAutoFix blocks SetProfile and TriggerAutoFix acquires busyLifecycle", func(t *testing.T) {
		blk := make(chan struct{})
		b := &stubBackend{
			status:       engine.StatusDTO{State: "connected", Mode: "pac"},
			cfg:          config.PublicConfigDTO{Mode: "pac", Profile: "ip-bypass", Theme: "dark"},
			autoFixBlock: blk,
		}
		ctrl := NewController(b, &stubHooks{})

		// Direct busyAutoFix flag blocks SetProfile cleanly.
		ctrl.mu.Lock()
		ctrl.busyAutoFix = true
		ctrl.mu.Unlock()
		ctrl.SetProfile("auto")
		ctrl.WaitBackground()
		b.mu.Lock()
		callsBlockedFlag := b.updateSettingsCalls
		b.mu.Unlock()
		if callsBlockedFlag != 0 {
			t.Fatalf("expected busyAutoFix=true to block SetProfile, got %d UpdateSettings calls", callsBlockedFlag)
		}

		// Live running TriggerAutoFix blocks SetProfile via mutual exclusion.
		ctrl.mu.Lock()
		ctrl.busyAutoFix = false
		ctrl.mu.Unlock()
		ctrl.TriggerAutoFix()
		ctrl.SetProfile("auto")
		close(blk)
		ctrl.WaitBackground()

		b.mu.Lock()
		callsDuringAutoFix := b.updateSettingsCalls
		b.mu.Unlock()
		if callsDuringAutoFix != 0 {
			t.Fatalf("expected running TriggerAutoFix to block concurrent SetProfile, got %d calls", callsDuringAutoFix)
		}
	})
}

func TestTriggerAdviceActionRefreshesDiagOnProfileAndRegionSwitch(t *testing.T) {
	b := &stubBackend{
		status: engine.StatusDTO{State: "connected", Mode: "pac"},
		cfg:    config.PublicConfigDTO{Mode: "pac", Profile: "ip-bypass", Theme: "dark"},
		report: diag.CausalReport{
			RootCauseID: "OK_HEALTHY",
			Severity:    "ok",
			Headline:    "Все ключевые узлы работают штатно",
		},
	}
	ctrl := NewController(b, &stubHooks{})
	stale := diag.CausalReport{
		RootCauseID: "CAUSE_TSPU_16KB",
		Severity:    "warn",
		Headline:    "Сбой через резервный профиль Hydra-16",
		Actions: []diag.AdviceCard{
			{ID: "profile_auto", Severity: "warn", Title: "Вернуть «Авто»", ButtonLabel: "Режим «Авто»", Action: "set_auto_profile"},
		},
	}
	ctrl.diagReport = &stale
	ctrl.SetPanel("diag")

	b.mu.Lock()
	beforeDiag := b.diagCalls
	b.mu.Unlock()

	ctrl.TriggerAdviceAction("set_auto_profile")
	ctrl.WaitBackground()

	b.mu.Lock()
	afterDiag := b.diagCalls
	b.mu.Unlock()
	if afterDiag != beforeDiag+1 {
		t.Fatalf("expected set_auto_profile on diag panel to re-run diagnostics (%d -> %d)", beforeDiag, afterDiag)
	}
	ctrl.mu.Lock()
	gotRep := ctrl.diagReport
	ctrl.mu.Unlock()
	if gotRep == nil || gotRep.RootCauseID != "OK_HEALTHY" {
		t.Fatalf("expected stale diag report to refresh to OK_HEALTHY, got %+v", gotRep)
	}

	// If set_auto_profile saves "auto" to disk but reconnect returns an error, stale ip-bypass diagReport must still be cleared.
	b.mu.Lock()
	b.cfg.Profile = "auto"
	b.adviceErr = errors.New("reconnect timeout")
	b.mu.Unlock()
	ctrl.mu.Lock()
	ctrl.diagReport = &stale
	ctrl.mu.Unlock()

	ctrl.TriggerAdviceAction("set_auto_profile")
	ctrl.WaitBackground()

	ctrl.mu.Lock()
	clearedRep := ctrl.diagReport
	ctrl.mu.Unlock()
	if clearedRep != nil {
		t.Fatalf("expected stale diagReport to clear when set_auto_profile saved auto before reconnect error, got %+v", clearedRep)
	}
}

func TestProfileLabelAndShortTransportLabelConsistency(t *testing.T) {
	if got := profileLabel("stealth"); got != "Анти-16КБ" {
		t.Fatalf("profileLabel(stealth) = %q, want Анти-16КБ", got)
	}
	if got := profileLabel("ip-bypass"); got != "Резерв CF" {
		t.Fatalf("profileLabel(ip-bypass) = %q, want Резерв CF", got)
	}
	if got := profileLabel("auto"); got != "Авто" {
		t.Fatalf("profileLabel(auto) = %q, want Авто", got)
	}

	cases := []struct {
		name      string
		transport string
		node      string
		profile   string
		want      string
	}{
		{"direct NL-Edge-443 fallback under ip-bypass must not say CF", "PWP-5/hydra-16", "Hydra-16:NL-Edge-443", "ip-bypass", "Hydra-16"},
		{"CF WS node under ip-bypass says CF", "PWP-5/hydra-16", "Hydra-16:Cloudflare-CDN-WS", "ip-bypass", "CF"},
		{"Phantom-TLS active overrides stale profile", "PWP-5/phantom-tls", "Phantom-TLS:ptls-nl-heise", "ip-bypass", "Phantom-TLS"},
		{"disconnected falls back to cfgProfile stealth", "", "", "stealth", "Анти-16КБ"},
		{"disconnected falls back to cfgProfile ip-bypass", "", "", "ip-bypass", "CF"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := shortTransportLabel(tc.transport, tc.node, tc.profile); got != tc.want {
				t.Fatalf("shortTransportLabel(%q, %q, %q) = %q, want %q", tc.transport, tc.node, tc.profile, got, tc.want)
			}
		})
	}
}

func TestGhostBarUpdateStatesAndSettingsVersion(t *testing.T) {
	canvas := NewCanvas(BaseWindowWidth, BaseWindowHeight)

	t.Run("normal Ghost-Bar untouched when no update fields set", func(t *testing.T) {
		b := &stubBackend{
			status: engine.StatusDTO{
				State:              "connected",
				ExternalDesyncTool: "zapret",
				AppVersion:         core.AppVersion,
			},
			cfg: config.PublicConfigDTO{Mode: "pac", Profile: "auto", Theme: "dark"},
		}
		ctrl := NewController(b, &stubHooks{})
		texts := ctrl.RenderLogicalFrame(canvas, 1.0)
		if !hasTextContaining(texts, "Обнаружен zapret") || !hasTextContaining(texts, "Диагностика →") {
			t.Fatal("expected normal env warning Ghost-Bar when no update state is active")
		}
	})

	t.Run("downloading verifying installing states and ShouldRunTimer", func(t *testing.T) {
		b := &stubBackend{
			status: engine.StatusDTO{
				State:                  "disconnected",
				AppVersion:             core.AppVersion,
				UpdateAvailableVersion: "v4.2.6",
				UpdateState:            "downloading",
				UpdateProgressPct:      42,
			},
			cfg: config.PublicConfigDTO{Mode: "pac", Profile: "auto", Theme: "dark"},
		}
		ctrl := NewController(b, &stubHooks{})
		if !ctrl.ShouldRunTimer() || !ctrl.ShouldPollInBackground() {
			t.Fatal("expected ShouldRunTimer and ShouldPollInBackground true during downloading")
		}
		texts := ctrl.RenderLogicalFrame(canvas, 1.0)
		if !hasTextContaining(texts, "Загрузка v4.2.6 · 42%") {
			t.Fatalf("expected downloading progress label, got %v", texts)
		}

		b.mu.Lock()
		b.status.UpdateState = "verifying"
		b.mu.Unlock()
		ctrl.Refresh()
		if !ctrl.ShouldRunTimer() {
			t.Fatal("expected ShouldRunTimer true during verifying")
		}
		if texts := ctrl.RenderLogicalFrame(canvas, 1.0); !hasTextContaining(texts, "Проверка подписи…") {
			t.Fatalf("expected verifying label, got %v", texts)
		}

		b.mu.Lock()
		b.status.UpdateState = "installing"
		b.mu.Unlock()
		ctrl.Refresh()
		if !ctrl.ShouldRunTimer() {
			t.Fatal("expected ShouldRunTimer true during installing")
		}
		if texts := ctrl.RenderLogicalFrame(canvas, 1.0); !hasTextContaining(texts, "Установка…") {
			t.Fatalf("expected installing label, got %v", texts)
		}
	})

	t.Run("available banner click triggers StartUpdate and dismiss hides banner", func(t *testing.T) {
		b := &stubBackend{
			status: engine.StatusDTO{
				State:                  "disconnected",
				AppVersion:             core.AppVersion,
				UpdateState:            "available",
				UpdateAvailableVersion: "v4.2.9",
			},
			cfg: config.PublicConfigDTO{Mode: "pac", Profile: "auto", Theme: "dark"},
		}
		ctrl := NewController(b, &stubHooks{})
		if ctrl.ShouldRunTimer() || ctrl.ShouldPollInBackground() {
			t.Fatal("expected available state NOT to spin timers while idle")
		}
		texts := ctrl.RenderLogicalFrame(canvas, 1.0)
		if !hasTextContaining(texts, "Доступна версия v4.2.9") || !hasTextContaining(texts, "Обновить") || !hasTextContaining(texts, "×") {
			t.Fatalf("expected available update banner with Обновить and × buttons, got %v", texts)
		}

		var updRect, dismissRect rectF
		var foundUpd, foundDismiss bool
		ctrl.mu.Lock()
		for _, h := range ctrl.hits {
			if h.ID == "ghost-update" {
				updRect = h.Rect
				foundUpd = true
			}
			if h.ID == "ghost-update-dismiss" {
				dismissRect = h.Rect
				foundDismiss = true
			}
		}
		ctrl.mu.Unlock()
		if !foundUpd || !foundDismiss {
			t.Fatalf("expected both ghost-update (%v) and ghost-update-dismiss (%v) hit targets", foundUpd, foundDismiss)
		}
		if rectsOverlap(updRect, dismissRect) {
			t.Fatalf("ghost-update (%+v) and ghost-update-dismiss (%+v) must not overlap", updRect, dismissRect)
		}

		ctrl.HandleClick(updRect.X+updRect.W/2, updRect.Y+updRect.H/2)
		ctrl.WaitBackground()

		b.mu.Lock()
		calls1 := b.startUpdateCalls
		b.status.UpdateState = "error"
		b.status.UpdateError = "проверка сборки не пройдена"
		b.mu.Unlock()
		if calls1 != 1 {
			t.Fatalf("expected StartUpdate called once on Обновить click, got %d", calls1)
		}

		ctrl.Refresh()
		errTexts := ctrl.RenderLogicalFrame(canvas, 1.0)
		if !hasTextContaining(errTexts, "Повторить") || !hasTextContaining(errTexts, "проверка сборки не пройдена") {
			t.Fatalf("expected error Ghost-Bar with Повторить button, got %v", errTexts)
		}
		ctrl.mu.Lock()
		foundUpd, foundDismiss = false, false
		for _, h := range ctrl.hits {
			if h.ID == "ghost-update" {
				updRect = h.Rect
				foundUpd = true
			}
			if h.ID == "ghost-update-dismiss" {
				dismissRect = h.Rect
				foundDismiss = true
			}
		}
		ctrl.mu.Unlock()
		if !foundUpd || !foundDismiss {
			t.Fatalf("expected retry (%v) and dismiss (%v) hit targets on error state", foundUpd, foundDismiss)
		}
		ctrl.HandleClick(updRect.X+updRect.W/2, updRect.Y+updRect.H/2)
		ctrl.WaitBackground()
		b.mu.Lock()
		calls2 := b.startUpdateCalls
		b.mu.Unlock()
		if calls2 != 2 {
			t.Fatalf("expected StartUpdate called again on Повторить click, got %d", calls2)
		}

		// Dismiss button calls backend.DismissUpdate() and hides the banner
		ctrl.HandleClick(dismissRect.X+dismissRect.W/2, dismissRect.Y+dismissRect.H/2)
		ctrl.WaitBackground()
		b.mu.Lock()
		dCalls := b.dismissUpdateCalls
		b.mu.Unlock()
		if dCalls != 1 {
			t.Fatalf("expected DismissUpdate called once, got %d", dCalls)
		}
		afterTexts := ctrl.RenderLogicalFrame(canvas, 1.0)
		if hasTextContaining(afterTexts, "Повторить") || hasTextContaining(afterTexts, "Доступна версия") {
			t.Fatalf("expected update banner hidden after dismiss, got %v", afterTexts)
		}
	})

	t.Run("stale UpdateAvailableVersion with empty UpdateState does not leak ghost banner", func(t *testing.T) {
		b := &stubBackend{
			status: engine.StatusDTO{
				State:                  "connected",
				UpdateState:            "",
				UpdateAvailableVersion: "v4.2.9",
				ExternalDesyncTool:     "zapret",
			},
			cfg: config.PublicConfigDTO{Mode: "pac", Profile: "auto", Theme: "dark"},
		}
		ctrl := NewController(b, &stubHooks{})
		texts := ctrl.RenderLogicalFrame(canvas, 1.0)
		if hasTextContaining(texts, "Доступна версия") || hasTextContaining(texts, "Обновить") {
			t.Fatalf("expected empty UpdateState NOT to render update banner, got %v", texts)
		}
		if !hasTextContaining(texts, "Обнаружен zapret") {
			t.Fatalf("expected fallback env warning when UpdateState is empty, got %v", texts)
		}
	})

	t.Run("settings Build card displays AppVersion with core.AppVersion fallback", func(t *testing.T) {
		b := &stubBackend{
			status: engine.StatusDTO{State: "disconnected", ManifestVersion: 42},
			cfg:    config.PublicConfigDTO{Mode: "pac", Profile: "auto", Theme: "dark"},
		}
		ctrl := NewController(b, &stubHooks{})
		ctrl.SetPanel("settings")
		texts := ctrl.RenderLogicalFrame(canvas, 1.0)
		if !hasTextContaining(texts, "Версия "+core.AppVersion+" · PTM3 v42") {
			t.Fatalf("expected settings Build card to fall back to %s, got %v", core.AppVersion, texts)
		}
	})
}

func TestHomeMultiRowRegionsFourAndFiveFitAboveFooter(t *testing.T) {
	cases := []struct {
		name    string
		regions []engine.RegionOptionDTO
	}{
		{
			name: "4 regions 2x2 grid",
			regions: []engine.RegionOptionDTO{
				{Code: "auto", Label: "Авто"},
				{Code: "NL", Label: "Нидерланды"},
				{Code: "AT", Label: "Австрия"},
				{Code: "FI", Label: "Финляндия"},
			},
		},
		{
			name: "5 regions 3+2 grid",
			regions: []engine.RegionOptionDTO{
				{Code: "auto", Label: "Авто"},
				{Code: "NL", Label: "Нидерланды"},
				{Code: "AT", Label: "Австрия"},
				{Code: "SE", Label: "Швеция"},
				{Code: "FI", Label: "Финляндия"},
			},
		},
	}

	canvas := NewCanvas(BaseWindowWidth, BaseWindowHeight)
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			b := &stubBackend{
				status: engine.StatusDTO{
					State:            "connected",
					RTTMs:            48,
					SOCKS5Addr:       "127.0.0.1:17898",
					AvailableRegions: tc.regions,
					ActiveIncident: &engine.IncidentDTO{
						ID:          "radar_blocked:example.org",
						Kind:        "radar_blocked",
						Severity:    "warn",
						Title:       "Заблокирован сайт example.org",
						ActionLabel: "+ В обход",
						ActionID:    "add_domain:example.org",
					},
				},
				cfg: config.PublicConfigDTO{
					Mode:         "pac",
					Profile:      "auto",
					StickyRegion: "auto",
					Theme:        "dark",
				},
			}
			ctrl := NewController(b, &stubHooks{})
			ctrl.SetPanel("home")
			texts := ctrl.RenderLogicalFrame(canvas, 1.0)
			if !hasTextContaining(texts, "Финляндия") {
				t.Fatalf("expected 4th+ region label Финляндия to render, got %v", texts)
			}

			hitMap := make(map[string]rectF)
			ctrl.mu.Lock()
			for _, h := range ctrl.hits {
				hitMap[h.ID] = h.Rect
			}
			ctrl.mu.Unlock()

			chipRects := make([]rectF, 0, len(tc.regions))
			maxChipBottom := 0.0
			for _, r := range tc.regions {
				id := "reg-" + r.Code
				rc, ok := hitMap[id]
				if !ok {
					t.Fatalf("missing region hitbox %q", id)
				}
				chipRects = append(chipRects, rc)
				if rc.Y+rc.H > maxChipBottom {
					maxChipBottom = rc.Y + rc.H
				}
			}
			for i := 0; i < len(chipRects); i++ {
				for j := i + 1; j < len(chipRects); j++ {
					if rectsOverlap(chipRects[i], chipRects[j]) {
						t.Fatalf("region chips %d (%+v) and %d (%+v) overlap", i, chipRects[i], j, chipRects[j])
					}
				}
			}

			tgRect, ok := hitMap["tg-open"]
			if !ok {
				t.Fatal("missing tg-open hitbox")
			}
			if tgRect.Y <= maxChipBottom {
				t.Fatalf("expected tg-open (Y=%.1f) below lowest region chip (bottom=%.1f)", tgRect.Y, maxChipBottom)
			}

			ghostRect, ok := hitMap["ghost-dismiss"]
			if !ok {
				t.Fatal("missing ghost-dismiss hitbox")
			}
			if ghostRect.Y <= tgRect.Y+tgRect.H {
				t.Fatalf("expected ghost-dismiss (Y=%.1f) below tg-open (bottom=%.1f)", ghostRect.Y, tgRect.Y+tgRect.H)
			}
			if ghostRect.Y+ghostRect.H >= 454 {
				t.Fatalf("expected ghost-dismiss (bottom=%.1f) strictly above footer (454)", ghostRect.Y+ghostRect.H)
			}

			fiRect := hitMap["reg-FI"]
			ctrl.HandleClick(fiRect.X+fiRect.W/2, fiRect.Y+fiRect.H/2)
			ctrl.WaitBackground()
			b.mu.Lock()
			sticky := b.cfg.StickyRegion
			b.mu.Unlock()
			if sticky != "FI" {
				t.Fatalf("expected clicking reg-FI to set StickyRegion=FI, got %q", sticky)
			}
		})
	}

	t.Run("over 8 regions preserves active region", func(t *testing.T) {
		regions := []engine.RegionOptionDTO{
			{Code: "auto", Label: "Авто"},
			{Code: "NL", Label: "Нидерланды"},
			{Code: "AT", Label: "Австрия"},
			{Code: "SE", Label: "Швеция"},
			{Code: "FI", Label: "Финляндия"},
			{Code: "PL", Label: "Польша"},
			{Code: "LV", Label: "Латвия"},
			{Code: "LT", Label: "Литва"},
			{Code: "DE", Label: "Германия"},
		}
		b := &stubBackend{
			status: engine.StatusDTO{State: "disconnected", AvailableRegions: regions},
			cfg:    config.PublicConfigDTO{Mode: "pac", Profile: "auto", StickyRegion: "DE", Theme: "dark"},
		}
		ctrl := NewController(b, &stubHooks{})
		ctrl.SetPanel("home")
		ctrl.RenderLogicalFrame(canvas, 1.0)
		foundDE := false
		ctrl.mu.Lock()
		for _, h := range ctrl.hits {
			if h.ID == "reg-DE" {
				foundDE = true
				break
			}
		}
		ctrl.mu.Unlock()
		if !foundDE {
			t.Fatal("expected active region reg-DE beyond 8th slot to remain visible")
		}
	})
}

func TestRestartIDEHomeDiagBusyAndUpdateBannerDPILayout(t *testing.T) {
	t.Run("Home Restart IDE click runs async with busy state and guards re-entry", func(t *testing.T) {
		blk := make(chan struct{})
		b := &stubBackend{
			status: engine.StatusDTO{
				State:      "connected",
				SOCKS5Addr: "127.0.0.1:17898",
			},
			cfg:              config.PublicConfigDTO{Mode: "pac", Profile: "auto", Theme: "dark"},
			relaunchIDEBlock: blk,
			relaunchIDEMsg:   "Antigravity перезапущен в туннеле :17890",
		}
		ctrl := NewController(b, &stubHooks{})
		canvas := NewCanvas(BaseWindowWidth, BaseWindowHeight)
		texts := ctrl.RenderLogicalFrame(canvas, 1.0)
		if !hasTextContaining(texts, "Antigravity IDE") || !hasTextContaining(texts, "Рестарт IDE") {
			t.Fatalf("expected Home Antigravity IDE card with Рестарт IDE button, got %v", texts)
		}

		var ideRect rectF
		found := false
		ctrl.mu.Lock()
		for _, h := range ctrl.hits {
			if h.ID == "home-restart-ide" {
				ideRect = h.Rect
				found = true
				break
			}
		}
		ctrl.mu.Unlock()
		if !found {
			t.Fatal("expected home-restart-ide hit target")
		}

		// Click starts async relaunch and switches button to busy state
		ctrl.HandleClick(ideRect.X+ideRect.W/2, ideRect.Y+ideRect.H/2)
		busyTexts := ctrl.RenderLogicalFrame(canvas, 1.0)
		if !hasTextContaining(busyTexts, "Перезапуск…") {
			t.Fatalf("expected busy Перезапуск… label while relaunch is in flight, got %v", busyTexts)
		}

		// Second click while busy must be ignored
		ctrl.HandleClick(ideRect.X+ideRect.W/2, ideRect.Y+ideRect.H/2)
		close(blk)
		ctrl.WaitBackground()

		b.mu.Lock()
		calls := b.relaunchIDECalls
		b.mu.Unlock()
		if calls != 1 {
			t.Fatalf("expected RelaunchAntigravity called once with busy guard, got %d", calls)
		}
		ctrl.mu.Lock()
		toast := ctrl.toast
		tone := ctrl.toastTone
		ctrl.mu.Unlock()
		if toast != "Antigravity перезапущен в туннеле :17890" || tone != "ok" {
			t.Fatalf("expected ok toast with backend message, got %q (%q)", toast, tone)
		}
	})

	t.Run("Home Restart Codex click runs async with busy state and guards re-entry", func(t *testing.T) {
		blk := make(chan struct{})
		b := &stubBackend{
			status: engine.StatusDTO{
				State:      "connected",
				SOCKS5Addr: "127.0.0.1:17898",
			},
			cfg:                config.PublicConfigDTO{Mode: "pac", Profile: "auto", Theme: "dark"},
			relaunchCodexBlock: blk,
			relaunchCodexMsg:   "Codex перезапущен в туннеле :17890",
		}
		ctrl := NewController(b, &stubHooks{})
		canvas := NewCanvas(BaseWindowWidth, BaseWindowHeight)
		texts := ctrl.RenderLogicalFrame(canvas, 1.0)
		if !hasTextContaining(texts, "Codex") {
			t.Fatalf("expected Home Codex button, got %v", texts)
		}

		var codexRect rectF
		found := false
		ctrl.mu.Lock()
		for _, h := range ctrl.hits {
			if h.ID == "home-restart-codex" {
				codexRect = h.Rect
				found = true
				break
			}
		}
		ctrl.mu.Unlock()
		if !found {
			t.Fatal("expected home-restart-codex hit target")
		}

		ctrl.HandleClick(codexRect.X+codexRect.W/2, codexRect.Y+codexRect.H/2)
		busyTexts := ctrl.RenderLogicalFrame(canvas, 1.0)
		if !hasTextContaining(busyTexts, "Запуск…") {
			t.Fatalf("expected busy Запуск… label while Codex relaunch is in flight, got %v", busyTexts)
		}

		// Second click while busy must be ignored
		ctrl.HandleClick(codexRect.X+codexRect.W/2, codexRect.Y+codexRect.H/2)
		close(blk)
		ctrl.WaitBackground()

		b.mu.Lock()
		calls := b.relaunchCodexCalls
		b.mu.Unlock()
		if calls != 1 {
			t.Fatalf("expected RelaunchCodex called once with busy guard, got %d", calls)
		}
		ctrl.mu.Lock()
		toast := ctrl.toast
		tone := ctrl.toastTone
		ctrl.mu.Unlock()
		if toast != "Codex перезапущен в туннеле :17890" || tone != "ok" {
			t.Fatalf("expected ok toast with backend message, got %q (%q)", toast, tone)
		}
	})

	t.Run("Home IDE card highlights warm amber on ide_leaked incident and handles errors", func(t *testing.T) {
		b := &stubBackend{
			status: engine.StatusDTO{
				State: "connected",
				ActiveIncident: &engine.IncidentDTO{
					ID:       "ide_leaked:antigravity.exe",
					Kind:     "ide_leaked",
					Severity: "warn",
					Title:    "Antigravity.exe открыт в обход прокси (2)",
				},
			},
			cfg:            config.PublicConfigDTO{Mode: "pac", Profile: "auto", Theme: "dark"},
			relaunchIDEErr: errors.New("Antigravity.exe не найден"),
		}
		ctrl := NewController(b, &stubHooks{})
		canvas := NewCanvas(BaseWindowWidth, BaseWindowHeight)
		texts := ctrl.RenderLogicalFrame(canvas, 1.0)
		if !hasTextContaining(texts, "Обход прокси · нужен перезапуск") {
			t.Fatalf("expected warm amber leak warning subtitle on IDE card, got %v", texts)
		}
		dark := DarkTheme()
		if !hasPixelColorNear(canvas, 320, 355, 8, dark.WarnSoft) {
			t.Fatal("expected IDE card to render with warm amber WarnSoft fill when ide_leaked is active")
		}

		ctrl.TriggerRestartIDE()
		ctrl.WaitBackground()
		ctrl.mu.Lock()
		toast := ctrl.toast
		tone := ctrl.toastTone
		ctrl.mu.Unlock()
		if tone != "err" || !strings.Contains(toast, "Antigravity.exe не найден") {
			t.Fatalf("expected error toast on failed relaunch, got %q (%q)", toast, tone)
		}
	})

	t.Run("Diagnostics AdviceCard restart_ide calls RelaunchAntigravity and refreshes diagnostics", func(t *testing.T) {
		b := &stubBackend{
			status: engine.StatusDTO{State: "connected"},
			cfg:    config.PublicConfigDTO{Mode: "pac", Profile: "auto", Theme: "light"},
			report: diag.CausalReport{
				RootCauseID: "CAUSE_IDE_LAUNCHED_BEFORE_TUNNEL",
				Severity:    "warn",
				Headline:    "Antigravity открыт в обход прокси",
				Explanation: "Перезапустите IDE в туннеле.",
				Actions: []diag.AdviceCard{
					{
						ID:          "restart_ide_card",
						Severity:    "warn",
						Title:       "Перезапустить Antigravity",
						Detail:      "Применит патч и перезапустит IDE с прокси",
						ButtonLabel: "Рестарт IDE",
						Action:      "restart_ide",
					},
				},
			},
		}
		ctrl := NewController(b, &stubHooks{})
		ctrl.diagReport = &b.report
		ctrl.SetPanel("diag")

		canvas := NewCanvas(BaseWindowWidth, BaseWindowHeight)
		texts := ctrl.RenderLogicalFrame(canvas, 1.0)
		if !hasTextContaining(texts, "Рестарт IDE") {
			t.Fatalf("expected Diagnostics AdviceCard Рестарт IDE button, got %v", texts)
		}
		var advRect rectF
		found := false
		ctrl.mu.Lock()
		for _, h := range ctrl.hits {
			if h.ID == "advice-restart_ide_card" {
				advRect = h.Rect
				found = true
				break
			}
		}
		ctrl.mu.Unlock()
		if !found {
			t.Fatal("expected advice-restart_ide_card hit target")
		}

		ctrl.HandleClick(advRect.X+advRect.W/2, advRect.Y+advRect.H/2)
		ctrl.WaitBackground()

		b.mu.Lock()
		rCalls := b.relaunchIDECalls
		dCalls := b.diagCalls
		b.mu.Unlock()
		if rCalls != 1 {
			t.Fatalf("expected RelaunchAntigravity called once from Diagnostics card, got %d", rCalls)
		}
		if dCalls < 1 {
			t.Fatalf("expected Diagnostics to refresh after restart_ide, diagCalls=%d", dCalls)
		}
	})

	t.Run("Update Available banner + IDE restart card have zero overlap across DPI and multi-row regions", func(t *testing.T) {
		for _, scale := range []float64{1.0, 1.25, 1.5, 2.0} {
			for _, theme := range []string{"dark", "light"} {
				b := &stubBackend{
					status: engine.StatusDTO{
						State:                  "connected",
						RTTMs:                  52,
						SOCKS5Addr:             "127.0.0.1:17898",
						UpdateState:            "available",
						UpdateAvailableVersion: "v4.2.9",
						AvailableRegions: []engine.RegionOptionDTO{
							{Code: "auto", Label: "Авто"},
							{Code: "NL", Label: "Нидерланды"},
							{Code: "AT", Label: "Австрия"},
							{Code: "SE", Label: "Швеция"},
							{Code: "FI", Label: "Финляндия"},
						},
					},
					cfg: config.PublicConfigDTO{Mode: "pac", Profile: "auto", Theme: theme},
				}
				ctrl := NewController(b, &stubHooks{})
				cw := int(math.Round(float64(BaseWindowWidth) * scale))
				ch := int(math.Round(float64(BaseWindowHeight) * scale))
				canvas := NewCanvas(cw, ch)
				items := ctrl.RenderLogicalFrame(canvas, scale)

				var nonMono []TextItem
				for _, it := range items {
					if it.Rect.X < 0 || it.Rect.Y < 0 || it.Rect.X+it.Rect.W > float64(cw)+0.5 || it.Rect.Y+it.Rect.H > float64(ch)+0.5 {
						t.Fatalf("[%s @ %.2f] text %q out of bounds: %+v", theme, scale, it.Text, it.Rect)
					}
					if it.Font != fontMono {
						nonMono = append(nonMono, it)
					}
				}
				for i := 0; i < len(nonMono); i++ {
					for j := i + 1; j < len(nonMono); j++ {
						if rectsOverlap(nonMono[i].Rect, nonMono[j].Rect) {
							t.Fatalf("[%s @ %.2f] overlapping texts: %q %+v vs %q %+v",
								theme, scale, nonMono[i].Text, nonMono[i].Rect, nonMono[j].Text, nonMono[j].Rect)
						}
					}
				}
			}
		}
	})
}

func TestSmartTUNAndFullVPNControlsAndDPI(t *testing.T) {
	t.Run("clicking mode-tun from PAC enters Smart TUN and non-elevated preserves UAC", func(t *testing.T) {
		b := &stubBackend{
			status: engine.StatusDTO{State: "connected", Mode: "pac", IsElevated: true},
			cfg:    config.PublicConfigDTO{Mode: "pac", FullTUN: false, Theme: "dark"},
		}
		hooks := &stubHooks{}
		ctrl := NewController(b, hooks)
		canvas := NewCanvas(BaseWindowWidth, BaseWindowHeight)
		_ = ctrl.RenderLogicalFrame(canvas, 1.0)

		// Click top part of tunCard (mode-tun, outside mode-tun-scope pill)
		ctrl.HandleClick(540, 100)
		ctrl.WaitBackground()

		b.mu.Lock()
		calls, mode, full := b.setModeCalls, b.lastSetMode, b.lastSetFull
		b.mu.Unlock()
		if calls != 1 || mode != "tun" || full {
			t.Fatalf("expected SetMode(tun, false) from PAC card click, got calls=%d mode=%q full=%v", calls, mode, full)
		}

		// Non-elevated click on mode-tun from PAC requests Smart TUN UAC
		b2 := &stubBackend{
			status: engine.StatusDTO{State: "connected", Mode: "pac", IsElevated: false},
			cfg:    config.PublicConfigDTO{Mode: "pac", FullTUN: false, Theme: "dark"},
		}
		hooks2 := &stubHooks{}
		ctrl2 := NewController(b2, hooks2)
		_ = ctrl2.RenderLogicalFrame(canvas, 1.0)
		ctrl2.HandleClick(540, 120)
		ctrl2.WaitBackground()
		if hooks2.elevateCalls != 1 || hooks2.lastElevateFull {
			t.Fatalf("expected LaunchElevatedForTUN(false), got calls=%d full=%v", hooks2.elevateCalls, hooks2.lastElevateFull)
		}

		// Non-elevated click when config already had FullTUN=true preserves FullTUN UAC
		b3 := &stubBackend{
			status: engine.StatusDTO{State: "connected", Mode: "tun", IsElevated: false},
			cfg:    config.PublicConfigDTO{Mode: "tun", FullTUN: true, Theme: "dark"},
		}
		hooks3 := &stubHooks{}
		ctrl3 := NewController(b3, hooks3)
		_ = ctrl3.RenderLogicalFrame(canvas, 1.0)
		ctrl3.HandleClick(540, 120)
		ctrl3.WaitBackground()
		if hooks3.elevateCalls != 1 || !hooks3.lastElevateFull {
			t.Fatalf("expected LaunchElevatedForTUN(true) when cfg.FullTUN=true, got calls=%d full=%v", hooks3.elevateCalls, hooks3.lastElevateFull)
		}
	})

	t.Run("mode-tun-scope registered before mode-tun and toggles Full VPN cleanly", func(t *testing.T) {
		b := &stubBackend{
			status: engine.StatusDTO{State: "connected", Mode: "tun", FullTUN: false, IsElevated: true, TUNActive: true, TUNTCPFlows: 5, TUNFakeIPs: 11},
			cfg:    config.PublicConfigDTO{Mode: "tun", FullTUN: false, Theme: "dark"},
			doms:   config.DomainsDTO{CustomDomains: []string{"codex.openai.com", "claude.ai"}},
		}
		ctrl := NewController(b, &stubHooks{})
		canvas := NewCanvas(BaseWindowWidth, BaseWindowHeight)
		_ = ctrl.RenderLogicalFrame(canvas, 1.0)

		ctrl.mu.Lock()
		hits := append([]hitAction(nil), ctrl.hits...)
		ctrl.mu.Unlock()

		scopeIdx, tunIdx := -1, -1
		var scopeRect, tunRect rectF
		for i, h := range hits {
			switch h.ID {
			case "mode-tun-scope":
				scopeIdx, scopeRect = i, h.Rect
			case "mode-tun":
				tunIdx, tunRect = i, h.Rect
			}
		}
		if scopeIdx < 0 || tunIdx < 0 {
			t.Fatalf("expected both mode-tun-scope and mode-tun hitboxes, got scope=%d tun=%d", scopeIdx, tunIdx)
		}
		if scopeIdx > tunIdx {
			t.Fatalf("expected mode-tun-scope (idx %d) registered BEFORE mode-tun (idx %d)", scopeIdx, tunIdx)
		}

		// Clicking tunCard outside scope pill while TUNActive is a no-op
		ctrl.HandleClick(tunRect.X+20, tunRect.Y+16)
		ctrl.WaitBackground()
		b.mu.Lock()
		if b.setModeCalls != 0 {
			b.mu.Unlock()
			t.Fatalf("expected no-op clicking active mode-tun card outside scope pill, got %d calls", b.setModeCalls)
		}
		b.mu.Unlock()

		// Clicking mode-tun-scope toggles FullTUN on
		ctrl.HandleClick(scopeRect.X+scopeRect.W/2, scopeRect.Y+scopeRect.H/2)
		ctrl.WaitBackground()
		b.mu.Lock()
		calls, mode, full := b.setModeCalls, b.lastSetMode, b.lastSetFull
		b.mu.Unlock()
		if calls != 1 || mode != "tun" || !full {
			t.Fatalf("expected SetMode(tun, true) from mode-tun-scope click, got calls=%d mode=%q full=%v", calls, mode, full)
		}

		// Flip back off when FullTUN is active
		b.mu.Lock()
		b.status.FullTUN = true
		b.mu.Unlock()
		ctrl.Refresh()
		_ = ctrl.RenderLogicalFrame(canvas, 1.0)
		ctrl.HandleClick(scopeRect.X+scopeRect.W/2, scopeRect.Y+scopeRect.H/2)
		ctrl.WaitBackground()
		b.mu.Lock()
		calls, mode, full = b.setModeCalls, b.lastSetMode, b.lastSetFull
		b.mu.Unlock()
		if calls != 2 || mode != "tun" || full {
			t.Fatalf("expected SetMode(tun, false) from second mode-tun-scope click, got calls=%d mode=%q full=%v", calls, mode, full)
		}
	})

	t.Run("TriggerAdviceAction switch_smart_tun and elevate_tun switch to Smart TUN", func(t *testing.T) {
		for _, act := range []string{"switch_smart_tun", "elevate_tun"} {
			b := &stubBackend{
				status: engine.StatusDTO{State: "connected", Mode: "pac", IsElevated: true},
				cfg:    config.PublicConfigDTO{Mode: "pac", FullTUN: true, Theme: "dark"},
			}
			ctrl := NewController(b, &stubHooks{})
			ctrl.TriggerAdviceAction(act)
			ctrl.WaitBackground()
			b.mu.Lock()
			calls, mode, full := b.setModeCalls, b.lastSetMode, b.lastSetFull
			b.mu.Unlock()
			if calls != 1 || mode != "tun" || full {
				t.Fatalf("action %q: expected SetMode(tun, false), got calls=%d mode=%q full=%v", act, calls, mode, full)
			}
		}
	})

	t.Run("TrayTooltip and Settings panel distinguish Smart TUN vs Full TUN", func(t *testing.T) {
		for _, full := range []bool{false, true} {
			b := &stubBackend{
				status: engine.StatusDTO{
					State:       "connected",
					Mode:        "tun",
					FullTUN:     full,
					IsElevated:  true,
					TUNActive:   true,
					RTTMs:       45,
					TUNTCPFlows: 5,
					TUNFakeIPs:  11,
				},
				cfg: config.PublicConfigDTO{Mode: "tun", FullTUN: full, Theme: "dark"},
			}
			ctrl := NewController(b, &stubHooks{})
			tip := ctrl.TrayTooltip()
			ctrl.SetPanel("settings")
			canvas := NewCanvas(BaseWindowWidth, BaseWindowHeight)
			texts := ctrl.RenderLogicalFrame(canvas, 1.0)
			if full {
				if !strings.Contains(tip, "Весь ПК TUN") {
					t.Fatalf("expected TrayTooltip for Full TUN to contain Весь ПК TUN, got %q", tip)
				}
				if !hasTextContaining(texts, "Весь ПК (TUN · TCP:5)") || !hasTextContaining(texts, "Весь ПК TUN UP · TCP:5 · IP:11") {
					t.Fatalf("expected Settings panel to show Full TUN labels")
				}
			} else {
				if !strings.Contains(tip, "Точечный TUN") {
					t.Fatalf("expected TrayTooltip for Smart TUN to contain Точечный TUN, got %q", tip)
				}
				if !hasTextContaining(texts, "Точечный (TUN · TCP:5)") || !hasTextContaining(texts, "Точечный TUN UP · TCP:5 · IP:11") {
					t.Fatalf("expected Settings panel to show Smart TUN labels")
				}
			}
		}
	})

	t.Run("no overlap or out-of-bounds clipping across 100-200% DPI for PAC SmartTUN FullTUN and UAC", func(t *testing.T) {
		states := []struct {
			name   string
			status engine.StatusDTO
			cfg    config.PublicConfigDTO
		}{
			{
				name:   "pac",
				status: engine.StatusDTO{State: "connected", Mode: "pac", IsElevated: true, RTTMs: 42, ActiveRegion: "NL"},
				cfg:    config.PublicConfigDTO{Mode: "pac", StickyRegion: "NL", Theme: "dark"},
			},
			{
				name:   "smart_tun",
				status: engine.StatusDTO{State: "connected", Mode: "tun", FullTUN: false, IsElevated: true, TUNActive: true, TUNTCPFlows: 99, TUNFakeIPs: 250, RTTMs: 42, ActiveRegion: "NL"},
				cfg:    config.PublicConfigDTO{Mode: "tun", FullTUN: false, StickyRegion: "NL", Theme: "dark"},
			},
			{
				name:   "full_tun",
				status: engine.StatusDTO{State: "connected", Mode: "tun", FullTUN: true, IsElevated: true, TUNActive: true, TUNTCPFlows: 99, TUNFakeIPs: 250, RTTMs: 42, ActiveRegion: "NL"},
				cfg:    config.PublicConfigDTO{Mode: "tun", FullTUN: true, StickyRegion: "NL", Theme: "light"},
			},
			{
				name:   "tun_uac",
				status: engine.StatusDTO{State: "connected", Mode: "tun", IsElevated: false, TUNActive: false, RTTMs: 42, ActiveRegion: "NL"},
				cfg:    config.PublicConfigDTO{Mode: "tun", FullTUN: false, StickyRegion: "NL", Theme: "dark"},
			},
		}
		for _, stCase := range states {
			for _, scale := range []float64{1.0, 1.25, 1.5, 2.0} {
				b := &stubBackend{
					status: stCase.status,
					cfg:    stCase.cfg,
					doms:   config.DomainsDTO{CustomDomains: []string{"codex.openai.com", "claude.ai", "cursor.com"}},
				}
				ctrl := NewController(b, &stubHooks{})
				cw := int(math.Round(float64(BaseWindowWidth) * scale))
				ch := int(math.Round(float64(BaseWindowHeight) * scale))
				canvas := NewCanvas(cw, ch)
				for _, panel := range []string{"home", "settings"} {
					ctrl.SetPanel(panel)
					items := ctrl.RenderLogicalFrame(canvas, scale)
					var nonMono []TextItem
					for _, it := range items {
						if it.Rect.X < 0 || it.Rect.Y < 0 || it.Rect.X+it.Rect.W > float64(cw)+0.5 || it.Rect.Y+it.Rect.H > float64(ch)+0.5 {
							t.Fatalf("[%s/%s @ %.2f] out of bounds %q: %+v", stCase.name, panel, scale, it.Text, it.Rect)
						}
						if panel == "settings" && it.Rect.Y+it.Rect.H > 448.0*scale+0.5 {
							t.Fatalf("[%s/%s @ %.2f] settings text %q intrudes into toast zone: %+v", stCase.name, panel, scale, it.Text, it.Rect)
						}
						if it.Font != fontMono {
							nonMono = append(nonMono, it)
						}
					}
					for i := 0; i < len(nonMono); i++ {
						for j := i + 1; j < len(nonMono); j++ {
							if rectsOverlap(nonMono[i].Rect, nonMono[j].Rect) {
								t.Fatalf("[%s/%s @ %.2f] overlapping texts %q %+v vs %q %+v",
									stCase.name, panel, scale, nonMono[i].Text, nonMono[i].Rect, nonMono[j].Text, nonMono[j].Rect)
							}
						}
					}
				}
			}
		}
	})
}

func TestV44DonatePanelTributeCardAndSignedOverride(t *testing.T) {
	if DonateURL != "https://t.me/tribute/app?startapp=dU4B" {
		t.Fatalf("unexpected default DonateURL: %q", DonateURL)
	}
	if DonateCard != "2200 1537 7651 3229" {
		t.Fatalf("unexpected default DonateCard: %q", DonateCard)
	}

	// 1. Default status (empty manifest DonateURL): Home footer shows Донат -> clicking opens "donate" panel with Tribute + Card.
	bDef := &stubBackend{
		status: engine.StatusDTO{State: "connected", ActiveRegion: "Нидерланды (NL)", RTTMs: 35, DonateURL: ""},
		cfg:    config.PublicConfigDTO{Mode: "pac", StickyRegion: "NL", Theme: "dark"},
	}
	hDef := &stubHooks{}
	ctrl := NewController(bDef, hDef)
	canvas := NewCanvas(BaseWindowWidth, BaseWindowHeight)
	homeItems := ctrl.RenderLogicalFrame(canvas, 1.0)
	if !hasTextContaining(homeItems, "Донат →") {
		t.Fatal("expected Donate pill visible on Home footer")
	}

	var donHit *hitAction
	ctrl.mu.Lock()
	for i := range ctrl.hits {
		if ctrl.hits[i].ID == "donate" {
			cp := ctrl.hits[i]
			donHit = &cp
			break
		}
	}
	ctrl.mu.Unlock()
	if donHit == nil {
		t.Fatal("expected 'donate' hitbox on Home footer")
	}
	ctrl.HandleClick(donHit.Rect.X+donHit.Rect.W*0.5, donHit.Rect.Y+donHit.Rect.H*0.5)

	// Verify donate panel bounds & zero overlaps across all 4 DPI scales.
	for _, scale := range []float64{1.0, 1.25, 1.5, 2.0} {
		cw := int(math.Round(float64(BaseWindowWidth) * scale))
		ch := int(math.Round(float64(BaseWindowHeight) * scale))
		c := NewCanvas(cw, ch)
		items := ctrl.RenderLogicalFrame(c, scale)
		if !hasTextContaining(items, "Telegram Tribute") || !hasTextContaining(items, DonateCard) {
			t.Fatalf("[scale=%.2f] expected Tribute and card %q on donate panel", scale, DonateCard)
		}
		var nonMono []TextItem
		for _, it := range items {
			if it.Rect.X < 0 || it.Rect.Y < 0 || it.Rect.X+it.Rect.W > float64(cw)+0.5 || it.Rect.Y+it.Rect.H > float64(ch)+0.5 {
				t.Fatalf("[scale=%.2f] donate panel text %q out of bounds: %+v", scale, it.Text, it.Rect)
			}
			if it.Font != fontMono {
				nonMono = append(nonMono, it)
			}
		}
		for i := 0; i < len(nonMono); i++ {
			for j := i + 1; j < len(nonMono); j++ {
				if rectsOverlap(nonMono[i].Rect, nonMono[j].Rect) {
					t.Fatalf("[scale=%.2f] overlapping texts on donate panel: %q vs %q", scale, nonMono[i].Text, nonMono[j].Text)
				}
			}
		}
		ctrl.mu.Lock()
		for _, h := range ctrl.hits {
			if h.Rect.Y+h.Rect.H > 448.01 {
				ctrl.mu.Unlock()
				t.Fatalf("[scale=%.2f] donate hit %q intrudes into toast zone (>448): %+v", scale, h.ID, h.Rect)
			}
		}
		ctrl.mu.Unlock()
	}

	// Clicking open opens default Tribute URL; clicking copy copies bank card number.
	ctrl.RenderLogicalFrame(canvas, 1.0)
	var openHit, copyHit *hitAction
	ctrl.mu.Lock()
	for i := range ctrl.hits {
		if ctrl.hits[i].ID == "donate-open-url" {
			cp := ctrl.hits[i]
			openHit = &cp
		}
		if ctrl.hits[i].ID == "donate-copy-card" {
			cp := ctrl.hits[i]
			copyHit = &cp
		}
	}
	ctrl.mu.Unlock()
	if openHit == nil || copyHit == nil {
		t.Fatalf("missing donate panel buttons: open=%v copy=%v", openHit != nil, copyHit != nil)
	}
	ctrl.HandleClick(openHit.Rect.X+openHit.Rect.W*0.5, openHit.Rect.Y+openHit.Rect.H*0.5)
	if hDef.openedURL != DonateURL {
		t.Fatalf("expected Tribute URL %q opened, got %q", DonateURL, hDef.openedURL)
	}
	ctrl.HandleClick(copyHit.Rect.X+copyHit.Rect.W*0.5, copyHit.Rect.Y+copyHit.Rect.H*0.5)
	if hDef.copied != DonateCard {
		t.Fatalf("expected card %q copied, got %q", DonateCard, hDef.copied)
	}

	// 2. Signed manifest DonateURL overrides default link cleanly.
	wantOverride := "https://t.me/tribute/app?startapp=override"
	bDef.mu.Lock()
	bDef.status.DonateURL = wantOverride
	bDef.mu.Unlock()
	ctrl.Refresh()
	ctrl.RenderLogicalFrame(canvas, 1.0)
	ctrl.mu.Lock()
	openHit = nil
	for i := range ctrl.hits {
		if ctrl.hits[i].ID == "donate-open-url" {
			cp := ctrl.hits[i]
			openHit = &cp
			break
		}
	}
	ctrl.mu.Unlock()
	ctrl.HandleClick(openHit.Rect.X+openHit.Rect.W*0.5, openHit.Rect.Y+openHit.Rect.H*0.5)
	if hDef.openedURL != wantOverride {
		t.Fatalf("expected signed manifest override %q, got %q", wantOverride, hDef.openedURL)
	}

	// Esc returns to home.
	ctrl.HandleEscape()
	ctrl.mu.Lock()
	panelAfterEsc := ctrl.activePanel
	ctrl.mu.Unlock()
	if panelAfterEsc != "home" {
		t.Fatalf("expected HandleEscape to return to home, got %q", panelAfterEsc)
	}
}

func TestV44MultiExitHomeBadgeAndDiagServiceCards(t *testing.T) {
	// 1. Single-exit normal mode: Home must NOT show Multi-AI.
	bSingle := &stubBackend{
		status: engine.StatusDTO{
			State:           "connected",
			ActiveRegion:    "Нидерланды (NL)",
			ActiveTransport: "PWP-5/phantom-tls",
			RTTMs:           38,
			MultiExitActive: false,
		},
		cfg: config.PublicConfigDTO{Mode: "pac", StickyRegion: "NL", Theme: "dark"},
	}
	ctrlSingle := NewController(bSingle, &stubHooks{})
	canvas := NewCanvas(BaseWindowWidth, BaseWindowHeight)
	singleItems := ctrlSingle.RenderLogicalFrame(canvas, 1.0)
	if hasTextContaining(singleItems, "Multi-AI") {
		t.Fatal("single-exit mode must render normal region badge, not Multi-AI")
	}
	if !hasTextContaining(singleItems, "NL · Phantom-TLS") || !hasTextContaining(singleItems, "Нидерланды") {
		t.Fatal("single-exit mode must keep NL · Phantom-TLS and Нидерланды")
	}

	// 2. MultiExitActive == true: Home shows Multi-AI (NL · AT) and Diag shows per-provider exits.
	bMulti := &stubBackend{
		status: engine.StatusDTO{
			State:           "connected",
			ActiveRegion:    "Нидерланды (NL)",
			ActiveTransport: "PWP-5/phantom-tls",
			RTTMs:           38,
			MultiExitActive: true,
			ProviderRoutes: map[string]core.ProviderRouteSnapshot{
				"default": {Region: "NL", Node: "nl-edge", Carrier: "phantom-tls", Status: "ok", RTTMs: 38},
				"gemini":  {Region: "NL", Node: "nl-edge", Carrier: "phantom-tls", Status: "ok", RTTMs: 38},
				"claude":  {Region: "AT", Node: "at-edge", Carrier: "phantom-tls", Status: "ok", RTTMs: 44},
			},
		},
		cfg: config.PublicConfigDTO{Mode: "pac", StickyRegion: "auto", Theme: "dark"},
		report: diag.CausalReport{
			RootCauseID: "OK_HEALTHY",
			Severity:    "ok",
			Headline:    "Всё работает",
			Services: []diag.ServiceCheck{
				{Name: "Antigravity IDE", OK: true, LatencyMs: 40, Detail: "HTTP 200"},
				{Name: "Gemini API", OK: true, LatencyMs: 38, Detail: "HTTP 200"},
				{Name: "Claude API", OK: true, LatencyMs: 44, Detail: "HTTP 200"},
				{Name: "Telegram", OK: true, LatencyMs: 39, Detail: "SOCKS5 OK"},
			},
		},
	}
	ctrlMulti := NewController(bMulti, &stubHooks{})
	ctrlMulti.diagReport = &bMulti.report
	for _, scale := range []float64{1.0, 1.25, 1.5, 2.0} {
		cw := int(math.Round(float64(BaseWindowWidth) * scale))
		ch := int(math.Round(float64(BaseWindowHeight) * scale))
		c := NewCanvas(cw, ch)
		ctrlMulti.SetPanel("home")
		hItems := ctrlMulti.RenderLogicalFrame(c, scale)
		if !hasTextContaining(hItems, "Multi-AI (NL · AT)") {
			t.Fatalf("[scale=%.2f] expected Multi-AI (NL · AT) on Home when MultiExitActive=true", scale)
		}
		ctrlMulti.SetPanel("diag")
		dItems := ctrlMulti.RenderLogicalFrame(c, scale)
		if !hasTextContaining(dItems, "AT · Phantom-TLS") || !hasTextContaining(dItems, "NL · Phantom-TLS") {
			t.Fatalf("[scale=%.2f] expected per-provider exits in Diag service cards", scale)
		}
		var nonMono []TextItem
		for _, it := range dItems {
			if it.Rect.Y+it.Rect.H > 448.0*scale+0.5 {
				t.Fatalf("[diag @ %.2f] text %q intrudes into toast zone: %+v", scale, it.Text, it.Rect)
			}
			if it.Font != fontMono {
				nonMono = append(nonMono, it)
			}
		}
		for i := 0; i < len(nonMono); i++ {
			for j := i + 1; j < len(nonMono); j++ {
				if rectsOverlap(nonMono[i].Rect, nonMono[j].Rect) {
					t.Fatalf("[diag @ %.2f] overlapping texts: %q vs %q", scale, nonMono[i].Text, nonMono[j].Text)
				}
			}
		}
	}
}

func TestV44DomainsSmartVerdictsRouteRadarAndToastClearance(t *testing.T) {
	b := &stubBackend{
		status: engine.StatusDTO{State: "connected", ActiveRegion: "NL"},
		cfg:    config.PublicConfigDTO{Mode: "pac", Theme: "dark"},
		doms: config.DomainsDTO{
			CustomDomains: []string{"cursor.com", "claude.ai", "perplexity.ai", "openai.com", "x.ai"},
			BuiltinCount:  50,
			DirectCount:   12,
		},
		blockedDomains: []core.RouteRadarEntry{
			{Domain: "blocked1.example", SuspectedBlocked: true, Action: "DIRECT"},
			{Domain: "blocked2.example", SuspectedBlocked: true, Action: "DIRECT"},
			{Domain: "blocked3.example", SuspectedBlocked: true, Action: "DIRECT"},
		},
	}
	hooks := &stubHooks{}
	ctrl := NewController(b, hooks)
	ctrl.SetPanel("domains")
	ctrl.WaitBackground()

	// 1. siteDeps == nil renders up to 3 RouteRadar SuspectedBlocked domains with 1-click "+ В обход" & <= 448 clearance.
	for _, scale := range []float64{1.0, 1.25, 1.5, 2.0} {
		cw := int(math.Round(float64(BaseWindowWidth) * scale))
		ch := int(math.Round(float64(BaseWindowHeight) * scale))
		c := NewCanvas(cw, ch)
		items := ctrl.RenderLogicalFrame(c, scale)
		if !hasTextContaining(items, "RouteRadar") || !hasTextContaining(items, "blocked1.example") || !hasTextContaining(items, "blocked3.example") {
			t.Fatalf("[scale=%.2f] expected RouteRadar blocked list in Domains right column", scale)
		}
		var nonMono []TextItem
		for _, it := range items {
			if it.Rect.Y+it.Rect.H > 448.0*scale+0.5 {
				t.Fatalf("[domains radar @ %.2f] text %q intrudes into toast zone (>448): %+v", scale, it.Text, it.Rect)
			}
			if it.Font != fontMono {
				nonMono = append(nonMono, it)
			}
		}
		for i := 0; i < len(nonMono); i++ {
			for j := i + 1; j < len(nonMono); j++ {
				if rectsOverlap(nonMono[i].Rect, nonMono[j].Rect) {
					t.Fatalf("[domains radar @ %.2f] overlapping texts: %q vs %q", scale, nonMono[i].Text, nonMono[j].Text)
				}
			}
		}
	}

	// Click 1-click "+ В обход" for blocked1.example
	var radarHit *hitAction
	ctrl.mu.Lock()
	for i := range ctrl.hits {
		if ctrl.hits[i].ID == "dom-radar-blocked1.example" {
			cp := ctrl.hits[i]
			radarHit = &cp
			break
		}
	}
	ctrl.mu.Unlock()
	if radarHit == nil {
		t.Fatal("expected 1-click hit dom-radar-blocked1.example")
	}
	ctrl.HandleClick(radarHit.Rect.X+2, radarHit.Rect.Y+2)
	ctrl.WaitBackground()
	foundAdded := false
	for _, d := range b.GetDomains().CustomDomains {
		if d == "blocked1.example" {
			foundAdded = true
			break
		}
	}
	if !foundAdded {
		t.Fatalf("expected blocked1.example added via 1-click radar button, got %v", b.GetDomains().CustomDomains)
	}

	// 2. Smart verdicts: DNS_POISONED, DIRECT_BLOCKED, GEO_403_NODE (switch_node button).
	cases := []struct {
		name      string
		deps      diag.SiteDepsResult
		wantBadge string
		wantHit   string
	}{
		{
			name: "dns_poisoned",
			deps: diag.SiteDepsResult{
				Domain: "poisoned.test", PACRoute: "DIRECT", DNSPoisoned: true, VerdictCode: "DNS_POISONED",
				Summary: "DNS-подмена у провайдера", AllToAdd: []string{"poisoned.test"},
			},
			wantBadge: "DNS-подмена",
			wantHit:   "dom-batch",
		},
		{
			name: "direct_blocked",
			deps: diag.SiteDepsResult{
				Domain: "tspu.test", PACRoute: "DIRECT", VerdictCode: "DIRECT_BLOCKED",
				Summary: "Блок ТСПУ напрямую", AllToAdd: []string{"tspu.test", "api.tspu.test"},
			},
			wantBadge: "Блок ТСПУ",
			wantHit:   "dom-batch",
		},
		{
			name: "geo_403_switch_node",
			deps: diag.SiteDepsResult{
				Domain: "geo.test", PACRoute: "PROXY", GeoBlockedOnNode: true, VerdictCode: "GEO_403_NODE",
				RecommendedAction: "switch_node", Summary: "403 Гео на узле NL",
			},
			wantBadge: "403 Гео на узле",
			wantHit:   "dom-switch-node",
		},
	}
	canvas := NewCanvas(BaseWindowWidth, BaseWindowHeight)
	for _, tc := range cases {
		cp := tc.deps
		ctrl.mu.Lock()
		ctrl.siteDeps = &cp
		ctrl.mu.Unlock()
		items := ctrl.RenderLogicalFrame(canvas, 1.0)
		if !hasTextContaining(items, tc.wantBadge) {
			t.Fatalf("[%s] expected badge %q in Domains panel", tc.name, tc.wantBadge)
		}
		var hitFound *hitAction
		ctrl.mu.Lock()
		for i := range ctrl.hits {
			if ctrl.hits[i].ID == tc.wantHit {
				hcp := ctrl.hits[i]
				hitFound = &hcp
				break
			}
		}
		ctrl.mu.Unlock()
		if hitFound == nil {
			t.Fatalf("[%s] expected hit %q", tc.name, tc.wantHit)
		}
		if hitFound.Rect.Y+hitFound.Rect.H > 448 {
			t.Fatalf("[%s] hit %q overlaps toast zone: %+v", tc.name, tc.wantHit, hitFound.Rect)
		}
		if tc.wantHit == "dom-switch-node" {
			ctrl.HandleClick(hitFound.Rect.X+4, hitFound.Rect.Y+4)
			ctrl.WaitBackground()
			if b.lastAdviceAction != "switch_node" {
				t.Fatalf("expected switch_node button to invoke ExecuteAdviceAction(switch_node), got %q", b.lastAdviceAction)
			}
		}
	}
}

func TestV44SettingsWSLBridgeAndRegionLabels(t *testing.T) {
	if got := shortRegionLabel("US"); got != "США" {
		t.Fatalf("shortRegionLabel(US) = %q, want США", got)
	}
	b := &stubBackend{
		status: engine.StatusDTO{
			State:             "connected",
			HTTPAddr:          "127.0.0.1:17890",
			SOCKS5Addr:        "127.0.0.1:17891",
			WSLBridgeIP:       "172.24.16.1",
			WSLNetworkingMode: "nat",
		},
		cfg: config.PublicConfigDTO{
			Mode:            "pac",
			Profile:         "auto",
			Theme:           "dark",
			EnableWSLBridge: false,
		},
	}
	hooks := &stubHooks{}
	ctrl := NewController(b, hooks)
	ctrl.SetPanel("settings")

	checkSettingsDPI := func(label string) {
		t.Helper()
		ctrl.mu.Lock()
		ctrl.toast = ""
		ctrl.toastTone = ""
		ctrl.mu.Unlock()
		for _, scale := range []float64{1.0, 1.25, 1.5, 2.0} {
			cw := int(math.Round(float64(BaseWindowWidth) * scale))
			ch := int(math.Round(float64(BaseWindowHeight) * scale))
			c := NewCanvas(cw, ch)
			items := ctrl.RenderLogicalFrame(c, scale)
			var nonMono []TextItem
			for _, it := range items {
				if it.Rect.Y+it.Rect.H > 448.0*scale+0.5 {
					t.Fatalf("[%s @ %.2f] text %q intrudes into toast zone (>448): %+v", label, scale, it.Text, it.Rect)
				}
				if it.Font != fontMono {
					nonMono = append(nonMono, it)
				}
			}
			for i := 0; i < len(nonMono); i++ {
				for j := i + 1; j < len(nonMono); j++ {
					if rectsOverlap(nonMono[i].Rect, nonMono[j].Rect) {
						t.Fatalf("[%s @ %.2f] overlapping texts: %q %+v vs %q %+v",
							label, scale, nonMono[i].Text, nonMono[i].Rect, nonMono[j].Text, nonMono[j].Rect)
					}
				}
			}
			ctrl.mu.Lock()
			for _, h := range ctrl.hits {
				if h.Rect.Y+h.Rect.H > 448.01 {
					ctrl.mu.Unlock()
					t.Fatalf("[%s @ %.2f] hit %q intrudes into toast zone (>448): %+v", label, scale, h.ID, h.Rect)
				}
			}
			ctrl.mu.Unlock()
		}
	}

	// Verify Settings stays clean: no BYO-VPS card and no WSL2 toggle cluttering Settings.
	checkSettingsDPI("settings-clean")
	canvas := NewCanvas(BaseWindowWidth, BaseWindowHeight)
	items := ctrl.RenderLogicalFrame(canvas, 1.0)
	if hasTextContaining(items, "BYO-VPS") || hasTextContaining(items, "Свой сервер") {
		t.Fatal("expected BYO-VPS card removed from Settings")
	}
	if hasTextContaining(items, "WSL2") || hasTextContaining(items, "vEthernet") {
		t.Fatal("expected WSL2 toggle removed from Settings")
	}
}

func TestV44EngineManagerDonateFilterAndOAuthCollapse(t *testing.T) {
	t.Setenv("PIXEL_TEST_LOCAL_SANDBOX", "1")
	dir := t.TempDir()
	core.SetStateDir(dir)
	t.Cleanup(func() { core.SetStateDir("") })

	store, err := config.NewStore(filepath.Join(dir, "config.json"))
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	if store.Snapshot().EnableWSLBridge {
		t.Fatal("expected default EnableWSLBridge=false")
	}

	mgr := engine.NewManager(store)
	defer func() { _, _ = mgr.Stop() }()

	st := mgr.Status()
	// Verify retired dead donate URL never leaks into StatusDTO.
	if strings.Contains(st.DonateURL, "ai.pixelstore.space/donate") {
		t.Fatalf("retired dead donate URL must be filtered out, got %q", st.DonateURL)
	}

	// Start/Stop OAuth window cleanly without races.
	stOAuth := mgr.StartOAuthWindow()
	if !stOAuth.OAuthActive || stOAuth.OAuthRemainingSec <= 0 {
		t.Fatalf("expected active OAuth window, got %+v", stOAuth)
	}
	stOAuthStop := mgr.StopOAuthWindow()
	if stOAuthStop.OAuthActive {
		t.Fatalf("expected OAuth window stopped")
	}
}

func TestDiagBottomBarBotCardSummaryBadgeEnvWarnAndIdleInvalidation(t *testing.T) {
	b := &stubBackend{
		status: engine.StatusDTO{
			State:              "connected",
			Mode:               "pac",
			ActiveRegion:       "Нидерланды (NL)",
			ExternalDesyncTool: "GoodbyeDPI",
		},
		cfg: config.PublicConfigDTO{Mode: "pac", Theme: "dark"},
	}
	hooks := &stubHooks{}
	ctrl := NewController(b, hooks)
	ctrl.diagReport = &diag.CausalReport{
		RootCauseID: "CAUSE_AI_GEOBLOCK_403",
		Severity:    "critical",
		Symptom:     "full",
		Headline:    "Сервис отклонил регион выхода",
		Explanation: "Попробуйте сменить регион выхода или повторить проверку.",
		Nodes: []diag.NodeStatus{
			{Label: "Сеть", State: "ok", Summary: "OK · 12 мс"},
			{Label: "Туннель", State: "ok", Summary: "PixelTunnel v4 UP · IP 198.51.100.77"},
			{Label: "Маршрут", State: "warn", Summary: "Ожидается переключение маршрута"},
			{Label: "Система", State: "ok", Summary: "PAC OK"},
			{Label: "Сервисы", State: "fail", Summary: "HTTP 403 гео-блок"},
		},
		Services: []diag.ServiceCheck{
			{Name: "Antigravity IDE", OK: true, LatencyMs: 42, Detail: "HTTP 200"},
			{Name: "Gemini API", OK: false, GeoBlock: true, Detail: "HTTP 403"},
			{Name: "Claude API", OK: true, LatencyMs: 55, Detail: "HTTP 200"},
			{Name: "Telegram", OK: true, LatencyMs: 48, Detail: "SOCKS5 OK"},
		},
		Actions: []diag.AdviceCard{
			{ID: "a1", Severity: "critical", Title: "Сменить на AT", Detail: "Переключит выход", ButtonLabel: "AT", Action: "switch_region:AT"},
			{ID: "a2", Severity: "warn", Title: "Открыть домены", Detail: "Проверить правила", ButtonLabel: "Домены", Action: "open_domains"},
			{ID: "a3", Severity: "info", Title: "Проверить сеть", Detail: "Доп. совет 3", ButtonLabel: "OK", Action: "open_diag"},
			{ID: "a4", Severity: "info", Title: "Сохранить отчёт", Detail: "Доп. совет 4", ButtonLabel: "OK", Action: "open_diag"},
		},
	}
	ctrl.diagStatusMsg = "Отчёт сохранён в файл."
	ctrl.SetPanel("diag")

	// Wait a beat? No, SetPanel only sets diagStatusMsg="" when panel=="diag". Restore diagStatusMsg after SetPanel.
	ctrl.mu.Lock()
	ctrl.diagStatusMsg = "Отчёт сохранён в файл."
	ctrl.mu.Unlock()

	expectedSummary := diag.TakeMaxRunes("PixelTunnel v4 UP · IP 198.51.100.77", 15)
	for _, scale := range []float64{1.0, 1.25, 1.5, 2.0} {
		cw := int(math.Round(float64(BaseWindowWidth) * scale))
		ch := int(math.Round(float64(BaseWindowHeight) * scale))
		canvas := NewCanvas(cw, ch)
		items := ctrl.RenderLogicalFrame(canvas, scale)

		if !hasTextContaining(items, expectedSummary) {
			t.Fatalf("[scale=%.2f] expected truncated node summary %q", scale, expectedSummary)
		}
		if !hasTextContaining(items, "+2 ещё") {
			t.Fatalf("[scale=%.2f] expected inline '+2 ещё' badge when len(Actions)==4", scale)
		}
		if !hasTextContaining(items, "GoodbyeDPI") || !hasTextContaining(items, "Отчёт сохранён в файл.") {
			t.Fatalf("[scale=%.2f] envWarn must not shadow diagStatusMsg", scale)
		}
		if !hasTextContaining(items, "Проверить") || !hasTextContaining(items, "Починить") || !hasTextContaining(items, "Для бота") || !hasTextContaining(items, ".txt") {
			t.Fatalf("[scale=%.2f] expected all 4 bottom action bar labels", scale)
		}

		var nonMono []TextItem
		for _, it := range items {
			if it.Rect.Y+it.Rect.H > 448.0*scale+0.5 {
				t.Fatalf("[diag4 @ %.2f] text %q intrudes into toast zone: %+v", scale, it.Text, it.Rect)
			}
			if it.Font != fontMono {
				nonMono = append(nonMono, it)
			}
		}
		for i := 0; i < len(nonMono); i++ {
			for j := i + 1; j < len(nonMono); j++ {
				if rectsOverlap(nonMono[i].Rect, nonMono[j].Rect) {
					t.Fatalf("[diag4 @ %.2f] overlapping texts: %q %+v vs %q %+v", scale, nonMono[i].Text, nonMono[i].Rect, nonMono[j].Text, nonMono[j].Rect)
				}
			}
		}

		ctrl.mu.Lock()
		hits := append([]hitAction(nil), ctrl.hits...)
		ctrl.mu.Unlock()
		wantIDs := map[string]rectF{}
		for _, h := range hits {
			if h.ID == "diag-run" || h.ID == "diag-fix" || h.ID == "diag-copy" || h.ID == "diag-save" {
				if h.Rect.Y+h.Rect.H > 448.0 {
					t.Fatalf("[diag4 @ %.2f] button %q intrudes into toast zone: %+v", scale, h.ID, h.Rect)
				}
				if h.Rect.X < 0 || h.Rect.X+h.Rect.W > float64(BaseWindowWidth) {
					t.Fatalf("[diag4 @ %.2f] button %q out of width bounds: %+v", scale, h.ID, h.Rect)
				}
				wantIDs[h.ID] = h.Rect
			}
		}
		for _, id := range []string{"diag-run", "diag-fix", "diag-copy", "diag-save"} {
			if _, ok := wantIDs[id]; !ok {
				t.Fatalf("[diag4 @ %.2f] missing bottom button hit %q", scale, id)
			}
		}
		ids := []string{"diag-run", "diag-fix", "diag-copy", "diag-save"}
		for i := 0; i < len(ids); i++ {
			for j := i + 1; j < len(ids); j++ {
				if rectsOverlap(wantIDs[ids[i]], wantIDs[ids[j]]) {
					t.Fatalf("[diag4 @ %.2f] overlapping bottom buttons %q vs %q", scale, ids[i], ids[j])
				}
			}
		}
	}

	// Verify busyDiag and busyAutoFix states reflect in button labels.
	ctrl.mu.Lock()
	ctrl.busyDiag = true
	ctrl.busyAutoFix = false
	ctrl.mu.Unlock()
	busyItems := ctrl.RenderLogicalFrame(NewCanvas(BaseWindowWidth, BaseWindowHeight), 1.0)
	if !hasTextContaining(busyItems, "Проверка…") {
		t.Fatal("expected 'Проверка…' when busyDiag=true")
	}

	ctrl.mu.Lock()
	ctrl.busyAutoFix = true
	ctrl.mu.Unlock()
	fixItems := ctrl.RenderLogicalFrame(NewCanvas(BaseWindowWidth, BaseWindowHeight), 1.0)
	if !hasTextContaining(fixItems, "Починка…") {
		t.Fatal("expected 'Починка…' when busyAutoFix=true")
	}

	ctrl.mu.Lock()
	ctrl.busyDiag = false
	ctrl.busyAutoFix = false
	ctrl.mu.Unlock()

	// Verify clicking diag-copy calls BuildBotPassportCard and copies to clipboard with expected toast.
	ctrl.CopyBotPassportCard()
	ctrl.WaitBackground()
	hooks.mu.Lock()
	copied := hooks.copied
	hooks.mu.Unlock()
	if strings.TrimSpace(copied) == "" {
		t.Fatal("expected non-empty bot passport card copied to clipboard")
	}
	if len(copied) > 1200 {
		t.Fatalf("expected bot passport card <=1200B, got %d", len(copied))
	}
	if strings.Contains(copied, "Schema: PT2") {
		t.Fatalf("bot passport card must not include Schema: PT2, got %q", copied)
	}
	ctrl.mu.Lock()
	gotToast := ctrl.toast
	ctrl.mu.Unlock()
	if gotToast != "Карточка для бота скопирована" {
		t.Fatalf("expected toast %q, got %q", "Карточка для бота скопирована", gotToast)
	}

	// Verify stale CAUSE_IDLE report auto-invalidates on connection transition, while non-IDLE persists.
	ctrl.mu.Lock()
	ctrl.status.State = "disconnected"
	ctrl.diagReport = &diag.CausalReport{RootCauseID: "CAUSE_IDLE"}
	ctrl.applyStatusLocked(engine.StatusDTO{State: "connected"})
	afterIdleConnect := ctrl.diagReport
	ctrl.mu.Unlock()
	if afterIdleConnect != nil {
		t.Fatal("expected stale CAUSE_IDLE report invalidated on disconnected -> connected")
	}

	ctrl.mu.Lock()
	ctrl.diagReport = &diag.CausalReport{RootCauseID: "CAUSE_AI_GEOBLOCK_403"}
	ctrl.applyStatusLocked(engine.StatusDTO{State: "disconnected"})
	afterNonIdle := ctrl.diagReport
	ctrl.mu.Unlock()
	if afterNonIdle == nil || afterNonIdle.RootCauseID != "CAUSE_AI_GEOBLOCK_403" {
		t.Fatal("expected non-CAUSE_IDLE report preserved on connection transition")
	}
}
