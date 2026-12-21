package ui

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime/debug"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"pixeltunnel-v4/internal/config"
	"pixeltunnel-v4/internal/core"
	"pixeltunnel-v4/internal/diag"
	"pixeltunnel-v4/internal/engine"
)

var (
	crashLogMu       sync.Mutex
	crashLogOverride string
)

// CrashLogPath returns the append-only crash log path (%LOCALAPPDATA%\PixelTunnel_v4\crash.log).
func CrashLogPath() string {
	crashLogMu.Lock()
	ov := crashLogOverride
	crashLogMu.Unlock()
	if ov != "" {
		return ov
	}
	if local := strings.TrimSpace(os.Getenv("LOCALAPPDATA")); local != "" {
		return filepath.Join(local, "PixelTunnel_v4", "crash.log")
	}
	if cfgDir, err := os.UserConfigDir(); err == nil && cfgDir != "" {
		return filepath.Join(cfgDir, "PixelTunnel_v4", "crash.log")
	}
	return filepath.Join(os.TempDir(), "PixelTunnel_v4", "crash.log")
}

// InitCrashOutput opens crash.log in append mode and registers Go's runtime crash output.
func InitCrashOutput() error {
	path := CrashLogPath()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	return debug.SetCrashOutput(f, debug.CrashOptions{})
}

// LogCrash appends a recovered panic with its stack trace to crash.log.
func LogCrash(source string, panicVal any, stack []byte) {
	path := CrashLogPath()
	crashLogMu.Lock()
	defer crashLogMu.Unlock()
	_ = os.MkdirAll(filepath.Dir(path), 0o700)
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return
	}
	defer f.Close()
	_, _ = fmt.Fprintf(f, "\n=== [%s] PANIC in %s: %v ===\n%s\n",
		time.Now().Format(time.RFC3339), source, panicVal, string(stack))
}

// LogFatalError appends a startup or UI fatal error to crash.log.
func LogFatalError(source string, err error) {
	if err == nil {
		return
	}
	path := CrashLogPath()
	crashLogMu.Lock()
	defer crashLogMu.Unlock()
	_ = os.MkdirAll(filepath.Dir(path), 0o700)
	f, openErr := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if openErr != nil {
		return
	}
	defer f.Close()
	_, _ = fmt.Fprintf(f, "[%s] FATAL %s: %v\n",
		time.Now().Format(time.RFC3339), source, err)
}

func safeGo(name string, fn func()) {
	safeGoWithCleanup(name, fn, nil)
}

func safeGoWithCleanup(name string, fn func(), after func()) {
	go func() {
		if after != nil {
			defer after()
		}
		defer func() {
			if r := recover(); r != nil {
				LogCrash("goroutine:"+name, r, debug.Stack())
			}
		}()
		fn()
	}()
}

// RunOptions controls optional startup behavior (e.g. after UAC relaunch for TUN or --tray autostart).
type RunOptions struct {
	AutoConnect   bool
	StartInTray   bool
	StartupToast  string
	StartupTone   string // "info" | "ok" | "err"
	OnPowerResume func()
}

const (
	BaseWindowWidth  = 720
	BaseWindowHeight = 492
	DonateURL        = "https://t.me/tribute/app?startapp=dU4B"
	DonateCard       = "2200 1537 7651 3229"
	ChannelURL       = "https://t.me/+DLRXwh4-IphlOTFi"
)

// Backend defines the runtime engine and configuration contract used by the native UI.
type Backend interface {
	GetStatus() engine.StatusDTO
	GetConfig() config.PublicConfigDTO
	Connect() (engine.StatusDTO, error)
	Disconnect() (engine.StatusDTO, error)
	SetStickyRegion(region string) (engine.StatusDTO, error)
	UpdateSettings(patch config.SettingsPatch) (config.PublicConfigDTO, error)
	OpenTelegramProxy() error
	RunDiagnostics() (diag.CausalReport, error)
	RunDiagnosticsForSymptom(symptom, customHost string) (diag.CausalReport, error)
	AutoFix() (diag.CausalReport, error)
	AutoFixForSymptom(symptom, customHost string, onStep func(diag.FixStepResult)) (diag.AutoFixOutcome, error)
	ExecuteAdviceAction(actionID string) (string, error)
	BuildSupportPassport(rep diag.CausalReport, fix *diag.AutoFixOutcome) string
	StartOAuthWindow() engine.StatusDTO
	StopOAuthWindow() engine.StatusDTO
	LaunchCleanOAuthBrowser() engine.StatusDTO
	DismissIncident(id string)
	SetMode(mode string, fullTUN bool) (engine.StatusDTO, error)
	GetDomains() config.DomainsDTO
	AddCustomDomain(domain string) (config.DomainsDTO, error)
	AddCustomDomainsBatch(domains []string) (config.DomainsDTO, error)
	RemoveCustomDomain(domain string) (config.DomainsDTO, error)
	DiscoverSiteDeps(target string) (diag.SiteDepsResult, error)
	RecentBlockedDomains(limit int) []core.RouteRadarEntry
	RelaunchAntigravity() (string, error)
	RelaunchCodex() (string, error)
	StartUpdate() error
	DismissUpdate()
	Shutdown()
}

type rectF struct {
	X, Y, W, H float64
}

func (r rectF) contains(px, py float64) bool {
	return px >= r.X && px <= r.X+r.W && py >= r.Y && py <= r.Y+r.H
}

type hitAction struct {
	ID   string
	Rect rectF
	On   func()
}

type textAlign uint32

const (
	alignLeft   textAlign = 0
	alignCenter textAlign = 1
	alignRight  textAlign = 2
)

type fontRole int

const (
	fontTitle fontRole = iota
	fontBrand
	fontBodyBold
	fontBody
	fontSmall
	fontBadge
	fontMono
)

// TextItem represents a single GDI ClearType text draw call positioned in scaled physical coordinates.
type TextItem struct {
	Text   string
	Rect   rectF
	Color  Color
	Font   fontRole
	Align  textAlign
	Single bool
}

// HostHooks connects the OS windowing shell to UI state updates.
type HostHooks interface {
	RequestRender()
	UpdateThemeMode(dark bool)
	UpdateTrayTooltip(tip string)
	SyncTimer(active bool)
	OpenExternalURL(url string)
	CopyToClipboard(text string) error
	SaveTextFileAndReveal(filename, content string) (string, error)
	SyncDomainInput(visible bool, r rectF, dark bool)
	ReadDomainInput() string
	ClearDomainInput()
	LaunchElevatedForTUN(fullTUN bool) error
	OpenWindowsSettings(uri string)
	RevealPath(path string)
	MinimizeWindow()
	HideToTray()
	QuitApp()
}

// Controller holds native UI state across Home, Diagnostics, Domains, and Settings panels.
type Controller struct {
	backend Backend
	hooks   HostHooks

	mu                   sync.Mutex
	bgWG                 sync.WaitGroup
	activePanel          string // "home" | "diag" | "domains" | "settings"
	dark                 bool
	status               engine.StatusDTO
	cfg                  config.PublicConfigDTO
	domains              config.DomainsDTO
	domainPage           int
	diagSymptom          string
	diagReport           *diag.CausalReport
	diagStatusMsg        string
	autoFixSteps         []diag.FixStepResult
	lastAutoFix          *diag.AutoFixOutcome
	busyAutoFix          bool
	lastAutoFixFailed    bool
	siteDeps             *diag.SiteDepsResult
	blockedDomains       []core.RouteRadarEntry
	hoverID              string
	busyLifecycle        bool
	busyConnect          bool
	busyMode             bool
	busyRefresh          bool
	busyDiag             bool
	busySite             bool
	busySave             bool
	busyDomains          bool
	busyUpdate           bool
	busyRestartIDE       bool
	busyRestartCodex     bool
	lastProfileSwitchErr bool
	prevRX               int64
	prevTX               int64
	prevSampleAt         time.Time
	rxBps                float64
	txBps                float64
	sparkSamples         []float64
	prismRect            rectF
	prismTime            float64
	prismPtrActive       bool
	prismPtrX            float64
	prismPtrY            float64
	toast                string
	toastTone            string // "info" | "ok" | "err"
	toastUntil           time.Time
	hits                 []hitAction
	editVis              bool
	editRect             rectF
	editDark             bool
}

// NewController creates a Controller initialized from backend snapshots.
func NewController(b Backend, hooks HostHooks) *Controller {
	st := b.GetStatus()
	cfg := b.GetConfig()
	doms := b.GetDomains()
	blocked := b.RecentBlockedDomains(3)
	dark := true
	if strings.EqualFold(cfg.Theme, "light") {
		dark = false
	}
	return &Controller{
		backend:        b,
		hooks:          hooks,
		activePanel:    "home",
		dark:           dark,
		status:         st,
		cfg:            cfg,
		domains:        doms,
		blockedDomains: blocked,
		prevSampleAt:   time.Now(),
		prismTime:      1.85,
	}
}

func (c *Controller) goRun(name string, fn func()) {
	c.bgWG.Add(1)
	safeGoWithCleanup(name, fn, c.bgWG.Done)
}

// WaitBackground waits for all in-flight asynchronous controller actions to complete.
func (c *Controller) WaitBackground() {
	c.bgWG.Wait()
}

// CurrentState returns the cached engine state without touching the backend on the UI thread.
func (c *Controller) CurrentState() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.status.State
}

// DomainInputLayout returns the latest computed native EDIT control layout outside WM_PAINT.
func (c *Controller) DomainInputLayout() (bool, rectF, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.editVis, c.editRect, c.editDark
}

// SyncPendingDomainInput pushes the latest computed EDIT control layout to HostHooks (call outside WM_PAINT).
func (c *Controller) SyncPendingDomainInput() {
	if c.hooks == nil {
		return
	}
	vis, r, dark := c.DomainInputLayout()
	c.hooks.SyncDomainInput(vis, r, dark)
}

// SetStartupNotice shows an initial toast message after the window is created.
func (c *Controller) SetStartupNotice(msg, tone string) {
	if strings.TrimSpace(msg) == "" {
		return
	}
	if tone == "" {
		tone = "info"
	}
	c.setToast(msg, tone)
}

// IsDark returns true when the dark Quiet Monochrome theme is active.
func (c *Controller) IsDark() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.dark
}

// AlwaysTray returns whether the tray icon must persist across Explorer restarts.
func (c *Controller) AlwaysTray() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.cfg.AlwaysTray
}

// ShouldAnimatePrism reports whether the 45ms ASCII prism loop should tick.
func (c *Controller) ShouldAnimatePrism() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.activePanel == "home" && (c.status.State == "connected" || c.status.State == "connecting")
}

// AdvancePrism advances the v3.1 ASCII prism shader phase.
func (c *Controller) AdvancePrism(dt float64) {
	c.mu.Lock()
	speed := 1.0
	if c.status.State == "connecting" {
		speed = 1.6
	}
	c.prismTime += dt * speed
	c.mu.Unlock()
}

// ActivePanel returns the current panel name ("home" | "diag" | "domains" | "settings").
func (c *Controller) ActivePanel() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.activePanel
}

// IsHeaderDragArea reports whether (lx, ly) sits in the draggable frameless header outside clickable buttons.
func (c *Controller) IsHeaderDragArea(lx, ly float64) bool {
	if ly < 0 || ly > 52 {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, h := range c.hits {
		if h.Rect.contains(lx, ly) {
			return false
		}
	}
	return true
}

// SetPanel switches the displayed view cleanly.
func (c *Controller) SetPanel(panel string) {
	c.mu.Lock()
	c.activePanel = panel
	c.hoverID = ""
	if panel != "domains" {
		c.editVis = false
	}
	if panel == "diag" {
		c.diagStatusMsg = ""
	}
	needDiag := panel == "diag" && c.diagReport == nil && !c.busyDiag
	needBlockedRefresh := panel == "domains"
	c.mu.Unlock()

	if c.hooks != nil {
		c.hooks.SyncTimer(c.ShouldRunTimer())
		c.hooks.RequestRender()
	}
	if needDiag {
		c.TriggerDiagnostics()
	}
	if needBlockedRefresh {
		c.RefreshBlockedDomainsAsync()
	}
}

// HandleEscape returns sub-panels back to "home".
func (c *Controller) HandleEscape() {
	c.mu.Lock()
	cur := c.activePanel
	c.mu.Unlock()
	if cur != "home" {
		c.SetPanel("home")
	}
}

// HandleEnter submits domain addition when in the "domains" panel.
func (c *Controller) HandleEnter() {
	c.mu.Lock()
	cur := c.activePanel
	c.mu.Unlock()
	if cur == "domains" {
		c.TriggerAddDomain()
	}
}

// ShouldRunTimer returns true when tunnel is active or a toast timer is pending.
func (c *Controller) ShouldRunTimer() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	updating := c.status.UpdateState == "downloading" || c.status.UpdateState == "verifying" || c.status.UpdateState == "installing"
	return c.status.State == "connected" || c.status.State == "connecting" || c.status.OAuthActive || updating || (c.toast != "" && time.Now().Before(c.toastUntil))
}

// ShouldPollInBackground returns true when hidden in tray during a transient state or active OAuth countdown.
func (c *Controller) ShouldPollInBackground() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	updating := c.status.UpdateState == "downloading" || c.status.UpdateState == "verifying" || c.status.UpdateState == "installing"
	return c.status.State == "connecting" || c.status.OAuthActive || c.busyConnect || updating
}

// TrayTooltip returns a short Windows tray tooltip describing current tunnel status.
func (c *Controller) TrayTooltip() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	suffix := ""
	switch c.status.PrismState {
	case "heal":
		suffix += " · HEAL"
	case "warn":
		suffix += " · Внимание"
	}
	if c.status.OAuthActive && c.status.OAuthRemainingSec > 0 {
		suffix += fmt.Sprintf(" · OAuth %d:%02d", c.status.OAuthRemainingSec/60, c.status.OAuthRemainingSec%60)
	}
	switch c.status.State {
	case "connected":
		if c.status.TUNActive {
			tunLbl := "Точечный TUN"
			if c.status.FullTUN {
				tunLbl = "Весь ПК TUN"
			}
			if c.status.RTTMs > 0 {
				return fmt.Sprintf("PixelTunnel %s — %s (%d мс)%s", core.AppVersion, tunLbl, c.status.RTTMs, suffix)
			}
			return fmt.Sprintf("PixelTunnel %s — Подключено (%s)%s", core.AppVersion, tunLbl, suffix)
		}
		if c.status.RTTMs > 0 {
			return fmt.Sprintf("PixelTunnel %s — Подключено (%d мс)%s", core.AppVersion, c.status.RTTMs, suffix)
		}
		return fmt.Sprintf("PixelTunnel %s — Подключено%s", core.AppVersion, suffix)
	case "connecting":
		return fmt.Sprintf("PixelTunnel %s — Подключение…", core.AppVersion)
	default:
		return fmt.Sprintf("PixelTunnel %s — Отключено", core.AppVersion)
	}
}

// RefreshAsync pulls fresh backend snapshots on a background goroutine (single-flight, never blocks UI thread).
func (c *Controller) RefreshAsync() {
	c.mu.Lock()
	if c.busyRefresh {
		c.mu.Unlock()
		return
	}
	c.busyRefresh = true
	c.mu.Unlock()

	c.goRun("RefreshAsync", func() {
		defer func() {
			c.mu.Lock()
			c.busyRefresh = false
			c.mu.Unlock()
		}()
		c.Refresh()
	})
}

// Refresh pulls fresh status and config from the backend and updates sparkline, timer, and tray hints.
func (c *Controller) Refresh() {
	st := c.backend.GetStatus()
	cfg := c.backend.GetConfig()
	doms := c.backend.GetDomains()
	blocked := c.backend.RecentBlockedDomains(3)
	now := time.Now()

	c.mu.Lock()
	if st.State == "connected" {
		dt := now.Sub(c.prevSampleAt).Seconds()
		if dt >= 0.5 && st.BytesRX >= c.prevRX && st.BytesTX >= c.prevTX {
			rxDelta := float64(st.BytesRX - c.prevRX)
			txDelta := float64(st.BytesTX - c.prevTX)
			rxRate := (rxDelta * 8.0) / dt
			txRate := (txDelta * 8.0) / dt
			c.rxBps = rxRate
			c.txBps = txRate
			c.sparkSamples = append(c.sparkSamples, rxRate+txRate)
			if len(c.sparkSamples) > 24 {
				c.sparkSamples = c.sparkSamples[len(c.sparkSamples)-24:]
			}
		}
		c.prevRX = st.BytesRX
		c.prevTX = st.BytesTX
		c.prevSampleAt = now
	} else {
		c.rxBps = 0
		c.txBps = 0
		c.prevRX = 0
		c.prevTX = 0
		c.prevSampleAt = now
	}

	c.applyStatusLocked(st)
	c.cfg = cfg
	c.domains = doms
	c.blockedDomains = blocked
	if c.toast != "" && !c.toastUntil.IsZero() && now.After(c.toastUntil) {
		c.toast = ""
		c.toastTone = ""
	}
	c.mu.Unlock()

	if c.hooks != nil {
		c.hooks.UpdateTrayTooltip(c.TrayTooltip())
		c.hooks.SyncTimer(c.ShouldRunTimer())
		c.hooks.RequestRender()
	}
}

func (c *Controller) applyStatusLocked(st engine.StatusDTO) {
	prevConnected := c.status.State == "connected"
	nextConnected := st.State == "connected"
	c.status = st
	if prevConnected != nextConnected && c.diagReport != nil && c.diagReport.RootCauseID == "CAUSE_IDLE" {
		c.diagReport = nil
	}
}

func (c *Controller) setToast(msg, tone string) {
	c.mu.Lock()
	c.toast = msg
	c.toastTone = tone
	c.toastUntil = time.Now().Add(4 * time.Second)
	c.mu.Unlock()
	if c.hooks != nil {
		c.hooks.SyncTimer(c.ShouldRunTimer())
		c.hooks.RequestRender()
	}
}

// ToggleConnect starts or stops the tunnel asynchronously.
func (c *Controller) ToggleConnect() {
	c.mu.Lock()
	if c.busyConnect || c.busyLifecycle || c.busyAutoFix {
		c.mu.Unlock()
		return
	}
	wasConnected := c.status.State == "connected" || c.status.State == "connecting"
	c.busyConnect = true
	c.busyLifecycle = true
	if !wasConnected {
		c.status.State = "connecting"
	}
	c.mu.Unlock()

	if c.hooks != nil {
		c.hooks.SyncTimer(true)
		c.hooks.RequestRender()
	}

	c.goRun("ToggleConnect", func() {
		defer func() {
			c.mu.Lock()
			c.busyConnect = false
			c.busyLifecycle = false
			c.mu.Unlock()
		}()
		var (
			st  engine.StatusDTO
			err error
		)
		if wasConnected {
			st, err = c.backend.Disconnect()
		} else {
			st, err = c.backend.Connect()
		}
		cfg := c.backend.GetConfig()

		c.mu.Lock()
		c.applyStatusLocked(st)
		c.cfg = cfg
		if st.State == "disconnected" {
			c.sparkSamples = nil
			c.rxBps = 0
			c.txBps = 0
			c.diagStatusMsg = ""
		}
		c.mu.Unlock()

		if err != nil {
			c.setToast("Ошибка подключения: "+err.Error(), "err")
		} else if st.State == "connected" {
			if st.TUNActive {
				c.setToast("Туннель подключён (TUN)", "ok")
			} else if strings.EqualFold(cfg.Mode, "tun") && strings.TrimSpace(st.TUNLastError) != "" {
				c.setToast("Подключено (PAC) · TUN: "+strings.TrimSpace(st.TUNLastError), "err")
			} else {
				c.setToast("Туннель подключён", "ok")
			}
		} else if st.State == "disconnected" && wasConnected {
			c.setToast("Туннель отключён", "info")
		}
		if c.hooks != nil {
			c.hooks.UpdateTrayTooltip(c.TrayTooltip())
			c.hooks.SyncTimer(c.ShouldRunTimer())
			c.hooks.RequestRender()
		}
	})
}

// ToggleTheme flips between Dark and Light themes immediately and persists asynchronously.
func (c *Controller) ToggleTheme() {
	c.mu.Lock()
	c.dark = !c.dark
	dark := c.dark
	c.mu.Unlock()

	if c.hooks != nil {
		c.hooks.UpdateThemeMode(dark)
		c.hooks.RequestRender()
	}

	val := "light"
	if dark {
		val = "dark"
	}
	c.goRun("ToggleTheme", func() {
		pub, err := c.backend.UpdateSettings(config.SettingsPatch{Theme: &val})
		if err == nil {
			c.mu.Lock()
			c.cfg = pub
			c.mu.Unlock()
		}
	})
}

// SelectRegion changes Sticky Region asynchronously.
func (c *Controller) SelectRegion(code string) {
	c.mu.Lock()
	if c.busyLifecycle || c.busyAutoFix {
		c.mu.Unlock()
		return
	}
	c.busyLifecycle = true
	c.mu.Unlock()
	c.setToast("Переключаю регион: "+shortRegionLabel(code)+"…", "info")
	c.goRun("SelectRegion", func() {
		defer func() {
			c.mu.Lock()
			c.busyLifecycle = false
			c.mu.Unlock()
		}()
		st, err := c.backend.SetStickyRegion(code)
		cfg := c.backend.GetConfig()
		c.mu.Lock()
		c.applyStatusLocked(st)
		c.cfg = cfg
		c.mu.Unlock()
		if err != nil {
			c.setToast("Регион не применён: "+err.Error(), "err")
		} else {
			c.setToast("Регион выхода: "+shortRegionLabel(code), "ok")
		}
		if c.hooks != nil {
			c.hooks.RequestRender()
		}
	})
}

// SetProfile updates the PWP-5 transport profile ("auto" | "stealth" | "ip-bypass") with live reconnect.
func (c *Controller) SetProfile(profile string) {
	prof := strings.ToLower(strings.TrimSpace(profile))
	if prof == "" {
		prof = "auto"
	}
	c.mu.Lock()
	if c.busyLifecycle || c.busyAutoFix {
		c.mu.Unlock()
		return
	}
	curProf := strings.ToLower(strings.TrimSpace(c.cfg.Profile))
	if curProf == "" {
		curProf = "auto"
	}
	transportDegradedForAuto := prof == "auto" && (strings.Contains(strings.ToLower(c.status.ActiveTransport), "hydra") ||
		strings.Contains(strings.ToLower(c.status.ActiveTransport), "cf") ||
		c.status.PrismState == "heal" || c.status.PrismState == "warn")
	if strings.EqualFold(curProf, prof) && c.status.State == "connected" && !c.lastProfileSwitchErr && !transportDegradedForAuto {
		c.mu.Unlock()
		c.setToast("Профиль «"+profileLabel(prof)+"» уже активен", "info")
		return
	}
	c.busyLifecycle = true
	c.mu.Unlock()
	c.setToast("Профиль PWP-5: "+profileLabel(prof)+"…", "info")
	c.goRun("SetProfile", func() {
		defer func() {
			c.mu.Lock()
			c.busyLifecycle = false
			c.mu.Unlock()
		}()
		pub, err := c.backend.UpdateSettings(config.SettingsPatch{Profile: &prof})
		st := c.backend.GetStatus()
		if err != nil {
			// Guard against zero-clobbering c.cfg when UpdateSettings returns an error; reload persisted config.
			pub = c.backend.GetConfig()
		}
		c.mu.Lock()
		c.cfg = pub
		c.applyStatusLocked(st)
		c.lastProfileSwitchErr = (err != nil)
		c.mu.Unlock()
		if err != nil {
			c.setToast("Ошибка профиля: "+err.Error(), "err")
		} else {
			c.setToast("Профиль: "+profileLabel(prof), "ok")
		}
		if c.hooks != nil {
			c.hooks.UpdateTrayTooltip(c.TrayTooltip())
			c.hooks.RequestRender()
		}
	})
}

// SetMode switches between Smart PAC ("pac", false), Smart TUN ("tun", false), and Full TUN ("tun", true).
// When switching to TUN without Administrator rights, it requests UAC elevation via HostHooks.
func (c *Controller) SetMode(mode string, fullTUN bool) {
	c.mu.Lock()
	if c.busyMode || c.busyLifecycle || c.busyAutoFix {
		c.mu.Unlock()
		return
	}
	st := c.status
	c.busyMode = true
	c.busyLifecycle = true
	c.mu.Unlock()

	if strings.EqualFold(mode, "tun") && !st.IsElevated {
		c.setToast("Запрос прав Администратора (UAC) для TUN…", "info")
		c.goRun("LaunchElevatedForTUN", func() {
			defer func() {
				c.mu.Lock()
				c.busyMode = false
				c.busyLifecycle = false
				c.mu.Unlock()
			}()
			if c.hooks == nil {
				c.setToast("Для TUN запустите PixelTunnel от имени Администратора", "err")
				return
			}
			if err := c.hooks.LaunchElevatedForTUN(fullTUN); err != nil {
				c.setToast("UAC: "+err.Error(), "err")
			}
		})
		return
	}

	label := "Smart PAC"
	if strings.EqualFold(mode, "tun") {
		if fullTUN {
			label = "Весь ПК (TUN)"
		} else {
			label = "Точечный (TUN)"
		}
	}
	c.setToast("Режим: "+label+"…", "info")
	c.goRun("SetMode", func() {
		defer func() {
			c.mu.Lock()
			c.busyMode = false
			c.busyLifecycle = false
			c.mu.Unlock()
		}()
		newSt, err := c.backend.SetMode(mode, fullTUN)
		cfg := c.backend.GetConfig()
		c.mu.Lock()
		c.applyStatusLocked(newSt)
		c.cfg = cfg
		c.mu.Unlock()
		if err != nil {
			c.setToast("Ошибка режима: "+err.Error(), "err")
		} else if strings.EqualFold(mode, "tun") {
			if newSt.TUNActive {
				c.setToast("Активен режим: "+label, "ok")
			} else if newSt.State == "disconnected" {
				c.setToast("Выбран режим "+label+" — запустите туннель", "info")
			} else if strings.TrimSpace(newSt.TUNLastError) != "" {
				c.setToast("TUN не запущен: "+strings.TrimSpace(newSt.TUNLastError), "err")
			} else {
				c.setToast("Режим TUN ожидает адаптер wintun", "info")
			}
		} else {
			c.setToast("Активен режим: Smart PAC", "ok")
		}
		if c.hooks != nil {
			c.hooks.UpdateTrayTooltip(c.TrayTooltip())
			c.hooks.RequestRender()
		}
	})
}

// ToggleSettingBool updates a boolean setting on the backend asynchronously.
func (c *Controller) ToggleSettingBool(key string) {
	c.mu.Lock()
	cfg := c.cfg
	c.mu.Unlock()

	var patch config.SettingsPatch
	switch key {
	case "proxy":
		v := !cfg.ApplySystemProxy
		patch.ApplySystemProxy = &v
	case "failclosed":
		v := !cfg.FailClosedRegion
		patch.FailClosedRegion = &v
	case "autostart":
		v := !cfg.Autostart
		patch.Autostart = &v
	case "tray":
		v := !cfg.AlwaysTray
		patch.AlwaysTray = &v
	case "wsl":
		v := !cfg.EnableWSLBridge
		patch.EnableWSLBridge = &v
	default:
		return
	}

	c.goRun("ToggleSettingBool", func() {
		pub, err := c.backend.UpdateSettings(patch)
		st := c.backend.GetStatus()
		c.mu.Lock()
		if err == nil {
			c.cfg = pub
		}
		c.applyStatusLocked(st)
		c.mu.Unlock()
		if err != nil {
			c.setToast("Ошибка настройки: "+err.Error(), "err")
		} else {
			c.setToast("Настройки сохранены", "ok")
		}
		if c.hooks != nil {
			c.hooks.RequestRender()
		}
	})
}

// SelectDiagSymptom selects a diagnostic symptom chip (toggles back to "full" on repeat click) and runs targeted probes.
func (c *Controller) SelectDiagSymptom(sym string) {
	norm := strings.ToLower(strings.TrimSpace(sym))
	c.mu.Lock()
	if c.busyDiag || c.busyAutoFix {
		c.mu.Unlock()
		return
	}
	if norm == "" || norm == "all" || norm == "full" || c.diagSymptom == norm {
		c.diagSymptom = "full"
	} else {
		c.diagSymptom = norm
	}
	c.autoFixSteps = nil
	c.mu.Unlock()
	c.TriggerDiagnostics()
}

// TriggerDiagnostics runs real Diagnostics 3.0 checks asynchronously.
func (c *Controller) TriggerDiagnostics() {
	c.mu.Lock()
	if c.busyDiag || c.busyAutoFix {
		c.mu.Unlock()
		return
	}
	sym := strings.TrimSpace(c.diagSymptom)
	if sym == "" {
		sym = "full"
	}
	c.busyDiag = true
	c.diagStatusMsg = "Выполняется проверка цепочки и сервисов…"
	c.mu.Unlock()
	c.setToast("Проверка связи…", "info")

	c.goRun("TriggerDiagnostics", func() {
		defer func() {
			c.mu.Lock()
			c.busyDiag = false
			c.mu.Unlock()
		}()
		rep, err := c.backend.RunDiagnosticsForSymptom(sym, "")
		st := c.backend.GetStatus()
		c.mu.Lock()
		c.applyStatusLocked(st)
		if err == nil {
			repCopy := rep
			c.diagReport = &repCopy
			c.diagStatusMsg = fmt.Sprintf("Проверено в %s: %s", time.Now().Format("15:04:05"), rep.Headline)
		} else {
			c.diagStatusMsg = "Ошибка проверки: " + err.Error()
		}
		c.mu.Unlock()

		if err != nil {
			c.setToast("Ошибка диагностики: "+err.Error(), "err")
			return
		}
		tone := "ok"
		if rep.Severity == "warn" {
			tone = "info"
		} else if rep.Severity == "critical" {
			tone = "err"
		}
		c.setToast(rep.Headline, tone)
	})
}

// TriggerAutoFix runs Closed-Loop AutoFix with live step streaming and refreshes the diagnostic report.
func (c *Controller) TriggerAutoFix() {
	c.mu.Lock()
	if c.busyDiag || c.busyAutoFix || c.busyLifecycle {
		c.mu.Unlock()
		return
	}
	sym := strings.TrimSpace(c.diagSymptom)
	if sym == "" {
		sym = "full"
	}
	c.busyDiag = true
	c.busyAutoFix = true
	c.busyLifecycle = true
	c.autoFixSteps = nil
	c.lastAutoFixFailed = false
	c.diagStatusMsg = "Применяю пошаговое восстановление маршрута…"
	c.mu.Unlock()
	c.setToast("Выполняю автопочинку…", "info")

	c.goRun("TriggerAutoFix", func() {
		defer func() {
			c.mu.Lock()
			c.busyDiag = false
			c.busyAutoFix = false
			c.busyLifecycle = false
			c.mu.Unlock()
		}()
		out, err := c.backend.AutoFixForSymptom(sym, "", func(step diag.FixStepResult) {
			c.mu.Lock()
			c.autoFixSteps = append(c.autoFixSteps, step)
			c.mu.Unlock()
			if c.hooks != nil {
				c.hooks.RequestRender()
			}
		})
		st := c.backend.GetStatus()
		cfg := c.backend.GetConfig()
		c.mu.Lock()
		c.applyStatusLocked(st)
		c.cfg = cfg
		if err == nil {
			outCopy := out
			c.lastAutoFix = &outCopy
			if len(out.Steps) > 0 {
				c.autoFixSteps = append([]diag.FixStepResult(nil), out.Steps...)
			}
			repCopy := out.FinalReport
			c.diagReport = &repCopy
			c.lastAutoFixFailed = !out.Fixed
			if out.Fixed {
				c.diagStatusMsg = fmt.Sprintf("Исправлено (%s): %s", time.Now().Format("15:04:05"), out.FinalReport.Headline)
			} else {
				c.diagStatusMsg = "Не удалось починить автоматически — сохраните отчёт .txt"
			}
		} else {
			c.lastAutoFixFailed = true
			c.diagStatusMsg = "Ошибка автопочинки: " + err.Error()
		}
		c.mu.Unlock()
		if c.hooks != nil {
			c.hooks.UpdateTrayTooltip(c.TrayTooltip())
		}
		if err != nil {
			c.setToast("Ошибка автопочинки: "+err.Error(), "err")
			return
		}
		if out.Fixed {
			c.setToast("Готово: "+out.FinalReport.Headline, "ok")
		} else {
			c.setToast("Автопочинка не решила проблему — сохраните отчёт .txt", "err")
		}
	})
}

// TriggerAdviceAction executes a 1-click remediation action from an AdviceCard or Ghost-Bar.
func (c *Controller) TriggerAdviceAction(action string) {
	act := strings.TrimSpace(action)
	if act == "" {
		return
	}
	switch act {
	case "autofix":
		c.TriggerAutoFix()
		return
	case "restart_ide":
		c.TriggerRestartIDE()
		return
	case "restart_codex":
		c.TriggerRestartCodex()
		return
	case "switch_smart_tun":
		c.SetMode("tun", false)
		return
	case "elevate_tun":
		c.SetMode("tun", false)
		return
	case "open_domains":
		c.SetPanel("domains")
		return
	case "open_diag":
		c.SetPanel("diag")
		return
	case "open_time_settings", "open_win_time":
		if c.hooks != nil {
			c.hooks.OpenWindowsSettings("ms-settings:dateandtime")
		}
		c.setToast("Открыты настройки даты и времени", "info")
		return
	}
	isAddDomain := strings.HasPrefix(act, "add_domain:")
	isClipboardEnv := act == "copy_cli_proxy_env" || act == "copy_wsl_proxy_env"
	isNonMutatingOS := act == "open_telegram" || act == "open_hosts_dir" || act == "reveal_exe" || isClipboardEnv || act == "relaunch_cursor" || act == "relaunch_windsurf"
	isProfileOrRegion := act == "set_auto_profile" || act == "set_stealth" || act == "set_ip_bypass" || act == "switch_node" || strings.HasPrefix(act, "switch_region:")

	if isAddDomain {
		c.mu.Lock()
		if c.busyDomains {
			c.mu.Unlock()
			return
		}
		c.busyDomains = true
		c.mu.Unlock()
	} else if !isNonMutatingOS {
		c.mu.Lock()
		if c.busyLifecycle || c.busyAutoFix {
			c.mu.Unlock()
			return
		}
		c.busyLifecycle = true
		c.mu.Unlock()
	}

	c.goRun("AdviceAction", func() {
		lifecycleHeld := !isAddDomain && !isNonMutatingOS
		if isAddDomain {
			defer func() {
				c.mu.Lock()
				c.busyDomains = false
				c.mu.Unlock()
			}()
		} else if lifecycleHeld {
			defer func() {
				c.mu.Lock()
				if lifecycleHeld {
					c.busyLifecycle = false
				}
				c.mu.Unlock()
			}()
		}

		msg, err := c.backend.ExecuteAdviceAction(act)
		if isClipboardEnv && err == nil && c.hooks != nil {
			c.mu.Lock()
			stSnap := c.status
			c.mu.Unlock()
			httpPort := parseAddrPort(stSnap.HTTPAddr, config.DefaultHTTPProxyPort)
			var clipText string
			if act == "copy_cli_proxy_env" {
				clipText = diag.BuildCLIProxyEnvCommand(httpPort)
			} else {
				mirrored := strings.EqualFold(strings.TrimSpace(stSnap.WSLNetworkingMode), "mirrored")
				clipText = diag.BuildWSLProxyEnvCommand(stSnap.WSLBridgeIP, httpPort, mirrored)
			}
			if copyErr := c.hooks.CopyToClipboard(clipText); copyErr != nil {
				c.setToast("Не удалось скопировать: "+copyErr.Error(), "err")
				return
			}
		}
		if isNonMutatingOS {
			if err != nil {
				c.setToast("Ошибка действия: "+err.Error(), "err")
			} else if msg != "" {
				c.setToast(msg, "ok")
			}
			return
		}

		st := c.backend.GetStatus()
		cfg := c.backend.GetConfig()
		doms := c.backend.GetDomains()
		var rerunDiag bool
		var sym string
		c.mu.Lock()
		c.applyStatusLocked(st)
		c.cfg = cfg
		c.domains = doms
		if isProfileOrRegion {
			c.lastProfileSwitchErr = (err != nil)
		}
		if isProfileOrRegion && c.activePanel == "diag" && !c.busyDiag && !c.busyAutoFix {
			if err == nil {
				rerunDiag = true
				c.busyDiag = true
				c.diagReport = nil
				c.diagStatusMsg = "Обновляю диагностику после переключения…"
				sym = strings.TrimSpace(c.diagSymptom)
				if sym == "" {
					sym = "full"
				}
				if lifecycleHeld {
					c.busyLifecycle = false
					lifecycleHeld = false
				}
			} else if act == "set_auto_profile" && strings.EqualFold(cfg.Profile, "auto") {
				// Config already persisted "auto" even though live reconnect failed; clear stale backup-profile report.
				c.diagReport = nil
				c.diagStatusMsg = "Профиль «Авто» сохранён, но переподключение не удалось — повторите проверку."
			}
		}
		c.mu.Unlock()
		if err != nil {
			c.setToast("Ошибка действия: "+err.Error(), "err")
		} else if msg != "" {
			c.setToast(msg, "ok")
		}
		if c.hooks != nil {
			c.hooks.UpdateTrayTooltip(c.TrayTooltip())
			c.hooks.SyncTimer(c.ShouldRunTimer())
			c.hooks.RequestRender()
		}
		if rerunDiag {
			defer func() {
				c.mu.Lock()
				c.busyDiag = false
				c.mu.Unlock()
			}()
			rep, dErr := c.backend.RunDiagnosticsForSymptom(sym, "")
			st2 := c.backend.GetStatus()
			c.mu.Lock()
			c.applyStatusLocked(st2)
			if dErr == nil {
				repCopy := rep
				c.diagReport = &repCopy
				c.diagStatusMsg = fmt.Sprintf("Проверено в %s: %s", time.Now().Format("15:04:05"), rep.Headline)
			} else {
				c.diagStatusMsg = "Ошибка проверки: " + dErr.Error()
			}
			c.mu.Unlock()
			if c.hooks != nil {
				c.hooks.UpdateTrayTooltip(c.TrayTooltip())
				c.hooks.RequestRender()
			}
		}
	})
}

// DismissActiveIncident hides the Ghost-Bar incident card cleanly.
func (c *Controller) DismissActiveIncident(id string) {
	if strings.TrimSpace(id) == "" {
		return
	}
	c.goRun("DismissIncident", func() {
		c.backend.DismissIncident(id)
		st := c.backend.GetStatus()
		c.mu.Lock()
		c.applyStatusLocked(st)
		c.mu.Unlock()
		if c.hooks != nil {
			c.hooks.RequestRender()
		}
	})
}

// TriggerRestartIDE restarts Antigravity IDE inside the active tunnel proxy asynchronously.
func (c *Controller) TriggerRestartIDE() {
	c.mu.Lock()
	if c.busyRestartIDE || c.busyAutoFix {
		c.mu.Unlock()
		return
	}
	c.busyRestartIDE = true
	inDiag := c.activePanel == "diag"
	if inDiag {
		c.diagStatusMsg = "Перезапускаю Antigravity в туннеле…"
	}
	c.mu.Unlock()
	c.setToast("Перезапускаю Antigravity в туннеле…", "info")

	c.goRun("RelaunchAntigravity", func() {
		defer func() {
			c.mu.Lock()
			c.busyRestartIDE = false
			c.mu.Unlock()
			if c.hooks != nil {
				c.hooks.RequestRender()
			}
		}()

		msg, err := c.backend.RelaunchAntigravity()
		st := c.backend.GetStatus()

		var rerunDiag bool
		var sym string
		c.mu.Lock()
		c.applyStatusLocked(st)
		if err != nil {
			if c.activePanel == "diag" {
				c.diagStatusMsg = "Ошибка рестарта IDE: " + err.Error()
			}
		} else if c.activePanel == "diag" && !c.busyDiag && !c.busyAutoFix {
			rerunDiag = true
			c.busyDiag = true
			c.diagReport = nil
			c.diagStatusMsg = "Antigravity перезапущен — обновляю диагностику…"
			sym = strings.TrimSpace(c.diagSymptom)
			if sym == "" {
				sym = "full"
			}
		}
		c.mu.Unlock()

		if err != nil {
			c.setToast("Ошибка рестарта IDE: "+err.Error(), "err")
		} else if strings.TrimSpace(msg) != "" {
			c.setToast(strings.TrimSpace(msg), "ok")
		} else {
			c.setToast("Antigravity перезапущен в туннеле", "ok")
		}
		if c.hooks != nil {
			c.hooks.UpdateTrayTooltip(c.TrayTooltip())
			c.hooks.SyncTimer(c.ShouldRunTimer())
			c.hooks.RequestRender()
		}

		if rerunDiag {
			defer func() {
				c.mu.Lock()
				c.busyDiag = false
				c.mu.Unlock()
				if c.hooks != nil {
					c.hooks.RequestRender()
				}
			}()
			rep, dErr := c.backend.RunDiagnosticsForSymptom(sym, "")
			st2 := c.backend.GetStatus()
			c.mu.Lock()
			c.applyStatusLocked(st2)
			if dErr == nil {
				repCopy := rep
				c.diagReport = &repCopy
				c.diagStatusMsg = fmt.Sprintf("Проверено в %s: %s", time.Now().Format("15:04:05"), rep.Headline)
			} else {
				c.diagStatusMsg = "Ошибка проверки: " + dErr.Error()
			}
			c.mu.Unlock()
			if c.hooks != nil {
				c.hooks.UpdateTrayTooltip(c.TrayTooltip())
				c.hooks.RequestRender()
			}
		}
	})
}

// TriggerRestartCodex restarts OpenAI Codex Desktop inside the active tunnel proxy asynchronously.
func (c *Controller) TriggerRestartCodex() {
	c.mu.Lock()
	if c.busyRestartCodex || c.busyAutoFix {
		c.mu.Unlock()
		return
	}
	c.busyRestartCodex = true
	inDiag := c.activePanel == "diag"
	if inDiag {
		c.diagStatusMsg = "Перезапускаю Codex в туннеле…"
	}
	c.mu.Unlock()
	c.setToast("Перезапускаю Codex в туннеле…", "info")

	c.goRun("RelaunchCodex", func() {
		defer func() {
			c.mu.Lock()
			c.busyRestartCodex = false
			c.mu.Unlock()
			if c.hooks != nil {
				c.hooks.RequestRender()
			}
		}()

		msg, err := c.backend.RelaunchCodex()
		st := c.backend.GetStatus()

		var rerunDiag bool
		var sym string
		c.mu.Lock()
		c.applyStatusLocked(st)
		if err != nil {
			if c.activePanel == "diag" {
				c.diagStatusMsg = "Ошибка рестарта Codex: " + err.Error()
			}
		} else if c.activePanel == "diag" && !c.busyDiag && !c.busyAutoFix {
			rerunDiag = true
			c.busyDiag = true
			c.diagReport = nil
			c.diagStatusMsg = "Codex перезапущен — обновляю диагностику…"
			sym = strings.TrimSpace(c.diagSymptom)
			if sym == "" {
				sym = "full"
			}
		}
		c.mu.Unlock()

		if err != nil {
			c.setToast("Ошибка рестарта Codex: "+err.Error(), "err")
		} else if strings.TrimSpace(msg) != "" {
			c.setToast(strings.TrimSpace(msg), "ok")
		} else {
			c.setToast("Codex перезапущен в туннеле", "ok")
		}
		if c.hooks != nil {
			c.hooks.UpdateTrayTooltip(c.TrayTooltip())
			c.hooks.SyncTimer(c.ShouldRunTimer())
			c.hooks.RequestRender()
		}

		if rerunDiag {
			defer func() {
				c.mu.Lock()
				c.busyDiag = false
				c.mu.Unlock()
				if c.hooks != nil {
					c.hooks.RequestRender()
				}
			}()
			rep, dErr := c.backend.RunDiagnosticsForSymptom(sym, "")
			st2 := c.backend.GetStatus()
			c.mu.Lock()
			c.applyStatusLocked(st2)
			if dErr == nil {
				repCopy := rep
				c.diagReport = &repCopy
				c.diagStatusMsg = fmt.Sprintf("Проверено в %s: %s", time.Now().Format("15:04:05"), rep.Headline)
			} else {
				c.diagStatusMsg = "Ошибка проверки: " + dErr.Error()
			}
			c.mu.Unlock()
			if c.hooks != nil {
				c.hooks.UpdateTrayTooltip(c.TrayTooltip())
				c.hooks.RequestRender()
			}
		}
	})
}

// StartUpdate starts or retries an application self-update asynchronously after user confirmation.
func (c *Controller) StartUpdate() {
	c.mu.Lock()
	if c.busyUpdate {
		c.mu.Unlock()
		return
	}
	c.busyUpdate = true
	c.mu.Unlock()
	if c.hooks != nil {
		c.hooks.RequestRender()
	}

	c.goRun("StartUpdate", func() {
		defer func() {
			c.mu.Lock()
			c.busyUpdate = false
			c.mu.Unlock()
			if c.hooks != nil {
				c.hooks.RequestRender()
			}
		}()
		err := c.backend.StartUpdate()
		st := c.backend.GetStatus()
		c.mu.Lock()
		c.applyStatusLocked(st)
		c.mu.Unlock()
		if err != nil {
			c.setToast("Ошибка обновления: "+err.Error(), "err")
		} else {
			c.setToast("Загружаю обновление…", "info")
		}
		if c.hooks != nil {
			c.hooks.UpdateTrayTooltip(c.TrayTooltip())
			c.hooks.SyncTimer(c.ShouldRunTimer())
			c.hooks.RequestRender()
		}
	})
}

// TriggerUpdate is an alias for StartUpdate kept for controller callers.
func (c *Controller) TriggerUpdate() {
	c.StartUpdate()
}

// DismissUpdate hides the update-available banner for the current version asynchronously.
func (c *Controller) DismissUpdate() {
	c.goRun("DismissUpdate", func() {
		c.backend.DismissUpdate()
		st := c.backend.GetStatus()
		c.mu.Lock()
		c.applyStatusLocked(st)
		c.mu.Unlock()
		if c.hooks != nil {
			c.hooks.SyncTimer(c.ShouldRunTimer())
			c.hooks.RequestRender()
		}
	})
}

func buildDiagReportSnapshot(rep *diag.CausalReport, st engine.StatusDTO) diag.CausalReport {
	if rep != nil {
		return *rep
	}
	return diag.CausalReport{
		RootCauseID: "UNCHECKED",
		Severity:    "info",
		Symptom:     "full",
		Headline:    "Сохранён быстрый слепок (диагностика ещё не запускалась)",
		GeneratedAt: time.Now().Format(time.RFC3339),
		SystemInfo: map[string]string{
			"mode":            st.Mode,
			"tun_active":      fmt.Sprintf("%v", st.TUNActive),
			"tun_last_error":  st.TUNLastError,
			"external_desync": st.ExternalDesyncTool,
			"clamped_16kb":    "false",
		},
	}
}

// CopyBotPassportCard builds the compact secret-free bot diagnostic card and copies it to the clipboard.
func (c *Controller) CopyBotPassportCard() {
	c.mu.Lock()
	rep := c.diagReport
	fix := c.lastAutoFix
	st := c.status
	c.mu.Unlock()

	if c.hooks == nil {
		return
	}
	c.goRun("CopyBotPassportCard", func() {
		repVal := buildDiagReportSnapshot(rep, st)
		var content string
		if bb, ok := c.backend.(interface {
			BuildBotPassportCard(rep diag.CausalReport, fix *diag.AutoFixOutcome) string
		}); ok {
			content = bb.BuildBotPassportCard(repVal, fix)
		}
		if strings.TrimSpace(content) == "" {
			content = diag.BuildBotPassportCard(repVal, fix, diag.PassportEnv{
				AppVersion:   core.AppVersion,
				Mode:         st.Mode,
				ActiveRegion: st.ActiveRegion,
			})
		}
		if err := c.hooks.CopyToClipboard(content); err != nil {
			c.setToast("Не удалось скопировать: "+err.Error(), "err")
			return
		}
		c.mu.Lock()
		c.diagStatusMsg = "Карточка для бота скопирована в буфер обмена."
		c.mu.Unlock()
		c.setToast("Карточка для бота скопирована", "ok")
	})
}

// SaveDiagReportToFile saves the secret-free Support Passport .txt file asynchronously.
func (c *Controller) SaveDiagReportToFile() {
	c.mu.Lock()
	if c.busySave {
		c.mu.Unlock()
		return
	}
	c.busySave = true
	rep := c.diagReport
	fix := c.lastAutoFix
	st := c.status
	c.mu.Unlock()

	if c.hooks == nil {
		c.mu.Lock()
		c.busySave = false
		c.mu.Unlock()
		return
	}
	fname := fmt.Sprintf("pixeltunnel-diag-%s.txt", time.Now().Format("20060102-150405"))
	c.goRun("SaveDiagReport", func() {
		defer func() {
			c.mu.Lock()
			c.busySave = false
			c.mu.Unlock()
		}()
		repVal := buildDiagReportSnapshot(rep, st)
		content := c.backend.BuildSupportPassport(repVal, fix)
		if strings.TrimSpace(content) == "" {
			content = repVal.PlainReport
		}
		savedPath, err := c.hooks.SaveTextFileAndReveal(fname, content)
		if err != nil {
			c.setToast("Не удалось сохранить файл: "+err.Error(), "err")
			return
		}
		c.mu.Lock()
		c.diagStatusMsg = "Отчёт сохранён в файл (" + fname + ") — прикрепите его в поддержку."
		c.mu.Unlock()
		if savedPath != "" {
			c.setToast("Файл отчёта сохранён — прикрепите его в поддержку", "ok")
		} else {
			c.setToast("Отчёт сохранён в файл", "ok")
		}
	})
}

// TriggerAddDomain adds the domain from the native EDIT control into custom rules asynchronously.
func (c *Controller) TriggerAddDomain() {
	if c.hooks == nil {
		return
	}
	raw := strings.TrimSpace(c.hooks.ReadDomainInput())
	if raw == "" {
		c.setToast("Введите домен (например, cursor.com)", "info")
		return
	}
	c.mu.Lock()
	if c.busyDomains {
		c.mu.Unlock()
		return
	}
	c.busyDomains = true
	c.mu.Unlock()

	c.goRun("AddCustomDomain", func() {
		defer func() {
			c.mu.Lock()
			c.busyDomains = false
			c.mu.Unlock()
		}()
		doms, err := c.backend.AddCustomDomain(raw)
		if err != nil {
			c.setToast("Не добавлено: "+err.Error(), "err")
			return
		}
		c.hooks.ClearDomainInput()
		blocked := c.backend.RecentBlockedDomains(3)
		c.mu.Lock()
		c.domains = doms
		c.blockedDomains = blocked
		c.siteDeps = nil
		c.mu.Unlock()
		c.setToast("Домен добавлен и применён на лету", "ok")
	})
}

// RefreshBlockedDomainsAsync refreshes the recent RouteRadar SuspectedBlocked list off the UI thread.
func (c *Controller) RefreshBlockedDomainsAsync() {
	c.goRun("RefreshBlockedDomains", func() {
		blocked := c.backend.RecentBlockedDomains(3)
		c.mu.Lock()
		c.blockedDomains = blocked
		c.mu.Unlock()
		if c.hooks != nil {
			c.hooks.RequestRender()
		}
	})
}

// TriggerAddQuickDomain adds a single domain (e.g. from RouteRadar SuspectedBlocked list) in 1 click.
func (c *Controller) TriggerAddQuickDomain(domain string) {
	dom := strings.TrimSpace(domain)
	if dom == "" {
		return
	}
	c.mu.Lock()
	if c.busyDomains {
		c.mu.Unlock()
		return
	}
	c.busyDomains = true
	c.mu.Unlock()

	c.goRun("AddQuickDomain", func() {
		defer func() {
			c.mu.Lock()
			c.busyDomains = false
			c.mu.Unlock()
		}()
		doms, err := c.backend.AddCustomDomain(dom)
		if err != nil {
			c.setToast("Не добавлено: "+err.Error(), "err")
			return
		}
		blocked := c.backend.RecentBlockedDomains(3)
		c.mu.Lock()
		c.domains = doms
		c.blockedDomains = blocked
		c.mu.Unlock()
		c.setToast("Добавлено в обход: "+dom, "ok")
	})
}

// CopyWSLProxyEnv copies the ready-to-paste bash export line for WSL2 to the clipboard.
func (c *Controller) CopyWSLProxyEnv() {
	if c.hooks == nil {
		return
	}
	c.mu.Lock()
	st := c.status
	c.mu.Unlock()
	httpPort := parseAddrPort(st.HTTPAddr, config.DefaultHTTPProxyPort)
	mirrored := strings.EqualFold(strings.TrimSpace(st.WSLNetworkingMode), "mirrored")
	cmd := diag.BuildWSLProxyEnvCommand(st.WSLBridgeIP, httpPort, mirrored)
	if err := c.hooks.CopyToClipboard(cmd); err != nil {
		c.setToast("Не удалось скопировать: "+err.Error(), "err")
		return
	}
	c.setToast("Команда export для WSL2 скопирована", "ok")
}

// TriggerRemoveDomain removes a domain from custom rules asynchronously.
func (c *Controller) TriggerRemoveDomain(domain string) {
	c.mu.Lock()
	if c.busyDomains {
		c.mu.Unlock()
		return
	}
	c.busyDomains = true
	c.mu.Unlock()

	c.goRun("RemoveCustomDomain", func() {
		defer func() {
			c.mu.Lock()
			c.busyDomains = false
			c.mu.Unlock()
		}()
		doms, err := c.backend.RemoveCustomDomain(domain)
		if err != nil {
			c.setToast("Ошибка удаления: "+err.Error(), "err")
			return
		}
		c.mu.Lock()
		c.domains = doms
		maxPage := maxInt(0, (len(doms.CustomDomains)-1)/5)
		if c.domainPage > maxPage {
			c.domainPage = maxPage
		}
		c.mu.Unlock()
		c.setToast("Удалён домен: "+domain, "info")
	})
}

// TriggerDiscoverSite checks site reachability and discovers companion hosts.
func (c *Controller) TriggerDiscoverSite() {
	if c.hooks == nil {
		return
	}
	raw := strings.TrimSpace(c.hooks.ReadDomainInput())
	if raw == "" {
		c.setToast("Введите сайт или URL для проверки", "info")
		return
	}
	c.mu.Lock()
	if c.busySite {
		c.mu.Unlock()
		return
	}
	c.busySite = true
	c.mu.Unlock()
	c.setToast("Проверяю сайт и зависимости…", "info")

	c.goRun("DiscoverSiteDeps", func() {
		defer func() {
			c.mu.Lock()
			c.busySite = false
			c.mu.Unlock()
		}()
		res, err := c.backend.DiscoverSiteDeps(raw)
		c.mu.Lock()
		if err == nil {
			resCopy := res
			c.siteDeps = &resCopy
		}
		c.mu.Unlock()
		if err != nil {
			c.setToast("Ошибка проверки сайта: "+err.Error(), "err")
			return
		}
		c.setToast(res.Domain+": "+res.PACRoute, "ok")
	})
}

// TriggerAddBatchDomains adds all discovered companion domains in one click asynchronously.
func (c *Controller) TriggerAddBatchDomains() {
	c.mu.Lock()
	if c.busyDomains {
		c.mu.Unlock()
		return
	}
	deps := c.siteDeps
	if deps == nil || len(deps.AllToAdd) == 0 {
		c.mu.Unlock()
		return
	}
	allToAdd := append([]string(nil), deps.AllToAdd...)
	c.busyDomains = true
	c.mu.Unlock()

	c.goRun("AddBatchDomains", func() {
		defer func() {
			c.mu.Lock()
			c.busyDomains = false
			c.mu.Unlock()
		}()
		doms, err := c.backend.AddCustomDomainsBatch(allToAdd)
		if err != nil {
			c.setToast("Ошибка добавления: "+err.Error(), "err")
			return
		}
		if c.hooks != nil {
			c.hooks.ClearDomainInput()
		}
		blocked := c.backend.RecentBlockedDomains(3)
		c.mu.Lock()
		c.domains = doms
		c.blockedDomains = blocked
		c.siteDeps = nil
		c.mu.Unlock()
		c.setToast(fmt.Sprintf("Добавлено доменов: %d", len(allToAdd)), "ok")
	})
}

// TriggerTelegram opens Telegram Desktop's native tg://socks prompt when tunnel is connected.
func (c *Controller) TriggerTelegram() {
	c.mu.Lock()
	state := c.status.State
	c.mu.Unlock()
	if state != "connected" {
		c.setToast("Сначала запустите туннель для прокси Telegram", "info")
		return
	}
	c.goRun("OpenTelegramProxy", func() {
		if err := c.backend.OpenTelegramProxy(); err != nil {
			c.setToast("Не удалось открыть Telegram: "+err.Error(), "err")
			return
		}
		c.setToast("Ссылка SOCKS5 отправлена в Telegram Desktop", "ok")
	})
}

// CopyTelegramAddr copies the local SOCKS5 address (e.g. 127.0.0.1:17898) to clipboard.
func (c *Controller) CopyTelegramAddr() {
	c.mu.Lock()
	addr := strings.TrimSpace(c.status.SOCKS5Addr)
	if addr == "" {
		addr = fmt.Sprintf("127.0.0.1:%d", config.DefaultSOCKSPort)
	}
	c.mu.Unlock()
	if c.hooks == nil {
		return
	}
	if err := c.hooks.CopyToClipboard(addr); err != nil {
		c.setToast("Не удалось скопировать: "+err.Error(), "err")
		return
	}
	c.setToast("Адрес "+addr+" скопирован", "ok")
}

// HandleMouseMove updates hovered hitbox and prism pointer tilt.
func (c *Controller) HandleMouseMove(lx, ly float64) bool {
	c.mu.Lock()
	found := ""
	for _, h := range c.hits {
		if h.Rect.contains(lx, ly) {
			found = h.ID
			break
		}
	}
	changed := found != c.hoverID
	c.hoverID = found
	if c.activePanel == "home" && c.prismRect.W > 0 && c.prismRect.contains(lx, ly) {
		c.prismPtrActive = true
		c.prismPtrX = mathClamp((lx-c.prismRect.X)/c.prismRect.W, 0, 1)
		c.prismPtrY = mathClamp((ly-c.prismRect.Y)/c.prismRect.H, 0, 1)
	} else {
		c.prismPtrActive = false
	}
	c.mu.Unlock()

	if changed && c.hooks != nil {
		c.hooks.RequestRender()
	}
	return found != ""
}

// ClearHover resets hover state on WM_MOUSELEAVE.
func (c *Controller) ClearHover() {
	c.mu.Lock()
	changed := c.hoverID != ""
	c.hoverID = ""
	c.prismPtrActive = false
	c.mu.Unlock()
	if changed && c.hooks != nil {
		c.hooks.RequestRender()
	}
}

// HandleClick dispatches clicks matching rendered hitboxes.
func (c *Controller) HandleClick(lx, ly float64) {
	c.mu.Lock()
	var fn func()
	for _, h := range c.hits {
		if h.Rect.contains(lx, ly) {
			fn = h.On
			break
		}
	}
	c.mu.Unlock()
	if fn != nil {
		fn()
	}
}

// RenderLogicalFrame renders the active 720x492 view into Canvas scaled by dpiScale.
func (c *Controller) RenderLogicalFrame(canvas *Canvas, dpiScale float64) []TextItem {
	c.mu.Lock()
	panel := c.activePanel
	dark := c.dark
	st := c.status
	cfg := c.cfg
	doms := c.domains
	domPage := c.domainPage
	diagSym := c.diagSymptom
	diagRep := c.diagReport
	diagMsg := c.diagStatusMsg
	fixSteps := append([]diag.FixStepResult(nil), c.autoFixSteps...)
	busyDiag := c.busyDiag
	busyAutoFix := c.busyAutoFix
	busyRestartIDE := c.busyRestartIDE
	busyRestartCodex := c.busyRestartCodex
	busyUpdate := c.busyUpdate
	lastFixFailed := c.lastAutoFixFailed
	siteDeps := c.siteDeps
	blockedDomains := append([]core.RouteRadarEntry(nil), c.blockedDomains...)
	hoverID := c.hoverID
	rxBps := c.rxBps
	txBps := c.txBps
	spark := append([]float64{}, c.sparkSamples...)
	pTime := c.prismTime
	ptrActive := c.prismPtrActive
	ptrX := c.prismPtrX
	ptrY := c.prismPtrY
	toast := c.toast
	toastTone := c.toastTone
	if toast != "" && !c.toastUntil.IsZero() && time.Now().After(c.toastUntil) {
		toast = ""
		c.toast = ""
	}
	c.mu.Unlock()

	th := DarkTheme()
	if !dark {
		th = LightTheme()
	}
	s := dpiScale
	if s <= 0 {
		s = 1.0
	}
	px := func(v float64) float64 { return v * s }
	scaleRect := func(r rectF) rectF {
		return rectF{X: r.X * s, Y: r.Y * s, W: r.W * s, H: r.H * s}
	}

	canvas.Clear(th.Bg)
	canvas.StrokeRoundedRect(px(0.5), px(0.5), px(float64(BaseWindowWidth)-1), px(float64(BaseWindowHeight)-1), px(12), px(1), th.Border)

	texts := make([]TextItem, 0, 140)
	var hits []hitAction
	addText := func(txt string, r rectF, col Color, f fontRole, align textAlign, single bool) {
		texts = append(texts, TextItem{
			Text:   txt,
			Rect:   scaleRect(r),
			Color:  col,
			Font:   f,
			Align:  align,
			Single: single,
		})
	}
	addHit := func(id string, r rectF, on func()) {
		hits = append(hits, hitAction{ID: id, Rect: r, On: on})
	}

	var domainEditVisible bool
	var domainEditRect rectF

	switch panel {
	case "diag":
		c.renderDiagPanel(canvas, th, s, hoverID, st, diagSym, diagRep, diagMsg, fixSteps, busyDiag, busyAutoFix, busyRestartIDE, busyRestartCodex, lastFixFailed, addText, addHit)
	case "domains":
		domainEditVisible, domainEditRect = c.renderDomainsPanel(canvas, th, s, hoverID, doms, domPage, siteDeps, blockedDomains, addText, addHit)
	case "settings":
		c.renderSettingsPanel(canvas, th, s, hoverID, st, cfg, addText, addHit)
	case "donate":
		c.renderDonatePanel(canvas, th, s, hoverID, st, addText, addHit)
	default:
		c.renderHomePanel(canvas, th, s, dark, hoverID, st, cfg, doms, diagRep, busyRestartIDE, busyRestartCodex, busyUpdate, rxBps, txBps, spark, pTime, ptrActive, ptrX, ptrY, addText, addHit)
	}

	// Floating bottom toast notification
	if toast != "" {
		tw := 440.0
		tx := (float64(BaseWindowWidth) - tw) * 0.5
		tr := rectF{tx, float64(BaseWindowHeight) - 44, tw, 30}
		tFill, tBorder, tInk := th.Surface, th.BorderStrong, th.Ink
		if toastTone == "ok" {
			tFill, tBorder, tInk = th.OkSoft, th.OkBorder, th.Ok
		} else if toastTone == "err" {
			tFill, tBorder, tInk = th.ErrSoft, th.ErrBorder, th.Err
		}
		canvas.DrawCard(px(tr.X), px(tr.Y), px(tr.W), px(tr.H), px(8), px(1), tFill, tBorder)
		addText(toast, rectF{tr.X + 12, tr.Y + 5, tr.W - 24, 20}, tInk, fontBody, alignCenter, true)
	}

	c.mu.Lock()
	c.hits = hits
	c.editVis = domainEditVisible
	c.editRect = scaleRect(domainEditRect)
	c.editDark = dark
	c.mu.Unlock()

	return texts
}

// RenderPrismOnly updates only the ASCII prism chamber in Canvas + returns its TextItems for 45ms animation ticks.
func (c *Controller) RenderPrismOnly(canvas *Canvas, dpiScale float64) (rectF, []TextItem) {
	c.mu.Lock()
	pr := c.prismRect
	panel := c.activePanel
	dark := c.dark
	st := c.status
	cfg := c.cfg
	t := c.prismTime
	ptrActive := c.prismPtrActive
	ptrX := c.prismPtrX
	ptrY := c.prismPtrY
	c.mu.Unlock()

	if panel != "home" || pr.W <= 0 || pr.H <= 0 {
		return rectF{}, nil
	}
	th := DarkTheme()
	if !dark {
		th = LightTheme()
	}
	s := dpiScale
	if s <= 0 {
		s = 1.0
	}
	scaleRect := func(r rectF) rectF {
		return rectF{X: r.X * s, Y: r.Y * s, W: r.W * s, H: r.H * s}
	}

	texts := make([]TextItem, 0, 140)
	addText := func(txt string, r rectF, col Color, f fontRole, align textAlign, single bool) {
		texts = append(texts, TextItem{
			Text:   txt,
			Rect:   scaleRect(r),
			Color:  col,
			Font:   f,
			Align:  align,
			Single: single,
		})
	}

	c.drawPrismChamberContent(canvas, th, s, dark, pr, st, cfg, t, ptrActive, ptrX, ptrY, addText)
	return scaleRect(pr), texts
}

func (c *Controller) drawPrismChamberContent(
	canvas *Canvas,
	th Theme,
	s float64,
	dark bool,
	pr rectF,
	st engine.StatusDTO,
	cfg config.PublicConfigDTO,
	pTime float64,
	ptrActive bool,
	ptrX, ptrY float64,
	addText func(string, rectF, Color, fontRole, textAlign, bool),
) {
	px := func(v float64) float64 { return v * s }
	// Clear backing pixels cleanly to th.StatusCardBg before drawing rounded chamber border.
	canvas.FillRect(px(pr.X), px(pr.Y), px(pr.W), px(pr.H), th.StatusCardBg)
	canvas.DrawCard(px(pr.X), px(pr.Y), px(pr.W), px(pr.H), px(9), px(1), th.ChamberBg, th.Border)

	glyphs := ComputePrismGlyphs(pr, st.State, dark, pTime, ptrActive, ptrX, ptrY)
	for _, g := range glyphs {
		addText(g.Text, g.Rect, g.Color, fontMono, alignCenter, true)
	}

	// Top-right LIVE / HEAL / WARN / SYNC / IDLE status micro-label
	liveLabel, liveCol := "IDLE", th.Faint
	switch st.PrismState {
	case "live":
		liveLabel, liveCol = "LIVE", th.Ok
	case "heal":
		liveLabel, liveCol = "HEAL", th.Warn
	case "warn":
		liveLabel, liveCol = "WARN", th.Err
	case "sync":
		liveLabel, liveCol = "SYNC", th.Accent
	default:
		if st.State == "connected" {
			liveLabel, liveCol = "LIVE", th.Ok
		} else if st.State == "connecting" {
			liveLabel, liveCol = "SYNC", th.Accent
		}
	}
	addText(liveLabel, rectF{pr.X + pr.W - 48, pr.Y + 6, 40, 15}, liveCol, fontSmall, alignRight, true)

	// Bottom-left context badge
	regCode := extractRegionCode(st.ActiveRegion, cfg.StickyRegion)
	profTxt := shortTransportLabel(st.ActiveTransport, st.ActiveNode, cfg.Profile)
	badgeTxt := "Готов · Smart PAC"
	if strings.EqualFold(cfg.Mode, "tun") {
		if !st.IsElevated {
			badgeTxt = "TUN · нужен UAC"
		} else if cfg.FullTUN {
			badgeTxt = "Готов · Весь ПК TUN"
		} else {
			badgeTxt = "Готов · Точечный TUN"
		}
	}
	if st.State == "connected" {
		if st.OAuthActive && st.OAuthRemainingSec > 0 {
			badgeTxt = fmt.Sprintf("%s · OAuth %d:%02d", regCode, st.OAuthRemainingSec/60, st.OAuthRemainingSec%60)
		} else if st.MultiExitActive {
			badgeTxt = multiExitBadgeSummary(st, regCode)
		} else if st.TUNActive {
			if st.FullTUN {
				badgeTxt = regCode + " · Весь ПК TUN"
			} else {
				badgeTxt = regCode + " · Точечный TUN"
			}
		} else {
			badgeTxt = regCode + " · " + profTxt
		}
	} else if st.State == "connecting" {
		badgeTxt = "PWP-5 · " + regCode
	}
	badgeW := mathClamp(float64(len([]rune(badgeTxt)))*6.4+16, 78, 184)
	badgeR := rectF{pr.X + 8, pr.Y + pr.H - 23, badgeW, 17}
	canvas.DrawCard(px(badgeR.X), px(badgeR.Y), px(badgeR.W), px(badgeR.H), px(5), px(1), th.StatusCardBg, th.Border)
	addText(badgeTxt, badgeR, th.Muted, fontSmall, alignCenter, true)
}

func (c *Controller) renderWindowControls(
	canvas *Canvas,
	th Theme,
	s float64,
	hoverID string,
	diagRep *diag.CausalReport,
	includeDiag bool,
	includeGear bool,
	addText func(string, rectF, Color, fontRole, textAlign, bool),
	addHit func(string, rectF, func()),
) {
	px := func(v float64) float64 { return v * s }

	if includeDiag {
		diagX := 480.0
		if includeGear {
			diagX = 366.0
		}
		diagR := rectF{diagX, 12, 122, 28}
		fill, brd := th.Surface, th.Border
		if hoverID == "hdr-diag" {
			fill, brd = th.SurfaceHover, th.BorderStrong
		}
		canvas.DrawCard(px(diagR.X), px(diagR.Y), px(diagR.W), px(diagR.H), px(8), px(1), fill, brd)
		DrawIcon(canvas, "diag", px(diagR.X+9), px(diagR.Y+7), px(14), th.Ink)
		addText("Диагностика", rectF{diagR.X + 27, diagR.Y + 4, 76, 20}, th.Ink, fontBody, alignLeft, true)

		dotCol := th.Faint
		if diagRep != nil {
			switch diagRep.Severity {
			case "ok":
				dotCol = th.Ok
			case "warn":
				dotCol = th.Warn
			case "critical":
				dotCol = th.Err
			}
		}
		canvas.FillCircle(px(diagR.X+diagR.W-11), px(diagR.Y+14), px(3.2), dotCol)
		addHit("hdr-diag", diagR, func() { c.SetPanel("diag") })
	}

	drawIconBtn := func(id, icon string, x float64, on func()) {
		r := rectF{x, 12, 28, 28}
		fill, col, brd := th.Surface, th.Muted, th.Border
		if hoverID == id {
			fill, col, brd = th.SurfaceHover, th.Ink, th.BorderStrong
		}
		canvas.DrawCard(px(r.X), px(r.Y), px(r.W), px(r.H), px(8), px(1), fill, brd)
		DrawIcon(canvas, icon, px(r.X+7), px(r.Y+7), px(14), col)
		addHit(id, r, on)
	}

	if includeGear {
		setR := rectF{496, 12, 106, 28}
		fill, brd, col := th.Surface, th.Border, th.Ink
		if hoverID == "hdr-settings" {
			fill, brd = th.SurfaceHover, th.BorderStrong
		}
		canvas.DrawCard(px(setR.X), px(setR.Y), px(setR.W), px(setR.H), px(8), px(1), fill, brd)
		DrawIcon(canvas, "sliders", px(setR.X+10), px(setR.Y+7), px(14), th.Muted)
		addText("Настройки", rectF{setR.X + 28, setR.Y + 4, setR.W - 34, 20}, col, fontBody, alignLeft, true)
		addHit("hdr-settings", setR, func() { c.SetPanel("settings") })
	}
	themeIcon := "sun"
	if !th.Dark {
		themeIcon = "moon"
	}
	drawIconBtn("theme", themeIcon, 610, func() { c.ToggleTheme() })
	drawIconBtn("win-min", "min", 644, func() {
		if c.hooks != nil {
			c.hooks.MinimizeWindow()
		}
	})
	drawIconBtn("win-close", "close", 674, func() {
		if c.hooks != nil {
			c.hooks.HideToTray()
		}
	})
}

func (c *Controller) renderHomePanel(
	canvas *Canvas,
	th Theme,
	s float64,
	dark bool,
	hoverID string,
	st engine.StatusDTO,
	cfg config.PublicConfigDTO,
	doms config.DomainsDTO,
	diagRep *diag.CausalReport,
	busyRestartIDE bool,
	busyRestartCodex bool,
	busyUpdate bool,
	rxBps float64,
	txBps float64,
	spark []float64,
	pTime float64,
	ptrActive bool,
	ptrX, ptrY float64,
	addText func(string, rectF, Color, fontRole, textAlign, bool),
	addHit func(string, rectF, func()),
) {
	px := func(v float64) float64 { return v * s }
	const pad = 18.0

	// --- Custom Header (y=0..52) ---
	DrawV4Logo(canvas, px(pad), px(12), px(28), st.State, dark)
	addText("PixelTunnel", rectF{pad + 36, 14, 90, 24}, th.Ink, fontBrand, alignLeft, true)

	verRect := rectF{pad + 128, 16, 48, 20}
	canvas.DrawCard(px(verRect.X), px(verRect.Y), px(verRect.W), px(verRect.H), px(6), px(1), th.Well, th.BorderStrong)
	addText(core.AppVersion, verRect, th.Muted, fontBadge, alignCenter, true)

	canvas.DrawLineAA(px(pad), px(52), px(float64(BaseWindowWidth)-pad), px(52), px(1), th.Border)
	c.renderWindowControls(canvas, th, s, hoverID, diagRep, true, true, addText, addHit)

	// --- Left Column (x=18, w=268) ---
	const leftX = 18.0
	const leftW = 268.0
	isConnected := st.State == "connected"
	isConnecting := st.State == "connecting"
	isTUNMode := strings.EqualFold(cfg.Mode, "tun")
	isTUNActive := st.TUNActive

	// Status Card (y=62, h=330)
	statusCard := rectF{leftX, 62, leftW, 330}
	cardBorder := th.Border
	dotCol := th.Faint
	statusTitle := "Туннель остановлен"
	if isConnected {
		cardBorder = th.OkBorder
		dotCol = th.Ok
		statusTitle = "Туннель работает"
	} else if isConnecting {
		cardBorder = th.BorderStrong
		dotCol = th.Warn
		statusTitle = "Подключение…"
	}
	canvas.DrawCard(px(statusCard.X), px(statusCard.Y), px(statusCard.W), px(statusCard.H), px(10), px(1), th.StatusCardBg, cardBorder)
	canvas.FillCircle(px(leftX+17), px(81), px(4), dotCol)
	addText(statusTitle, rectF{leftX + 26, 70, 168, 22}, th.Ink, fontBrand, alignLeft, true)

	DrawSignalBars(canvas, px(leftX+196), px(74), px(15), px(13), isConnected, th.Ok, th.Faint)
	pingTxt := "—"
	pingInk := th.Faint
	if isConnected && st.RTTMs > 0 {
		pingTxt = fmt.Sprintf("%d мс", st.RTTMs)
		pingInk = th.Ink
	}
	addText(pingTxt, rectF{leftX + 214, 71, 42, 20}, pingInk, fontBodyBold, alignRight, true)

	// Live v3.1 Rainbow ASCII Prism Chamber
	prismR := rectF{leftX + 12, 100, leftW - 24, 130}
	c.mu.Lock()
	c.prismRect = prismR
	c.mu.Unlock()
	c.drawPrismChamberContent(canvas, th, s, dark, prismR, st, cfg, pTime, ptrActive, ptrX, ptrY, addText)

	// Dynamic coverage line (y=240)
	subTxt := "Готов к запуску"
	subInk := th.Muted
	if isConnecting {
		subTxt = "Подключаем защищённый канал…"
	} else if isConnected {
		if isTUNActive {
			if st.FullTUN {
				subTxt = "Весь трафик Windows (TUN)"
			} else if n := len(doms.CustomDomains); n > 0 {
				subTxt = fmt.Sprintf("Точечный (TUN) · AI, CLI и +%d %s", n, pluralDomainWord(n))
			} else {
				subTxt = "Точечный обход · AI и CLI (TUN)"
			}
			subInk = th.Ok
		} else if isTUNMode && strings.TrimSpace(st.TUNLastError) != "" {
			subTxt = "Smart PAC (TUN не запущен)"
			subInk = th.Warn
		} else if isTUNMode && !st.IsElevated {
			subTxt = "TUN: нужен UAC · активен PAC"
			subInk = th.Warn
		} else if n := len(doms.CustomDomains); n > 0 {
			subTxt = fmt.Sprintf("AI, IDE, Telegram и +%d %s", n, pluralDomainWord(n))
		} else {
			subTxt = "Antigravity, нейросети и Telegram"
		}
	} else if strings.TrimSpace(st.LastError) != "" {
		subTxt = st.LastError
		subInk = th.Err
	} else if strings.TrimSpace(st.TUNLastError) != "" {
		subTxt = formatShortTUNError(st.TUNLastError)
		subInk = th.Err
	} else if warn := formatEnvWarning(st); warn != "" {
		subTxt = warn
		subInk = th.Warn
	}
	addText(subTxt, rectF{leftX + 12, 240, leftW - 24, 18}, subInk, fontBody, alignLeft, true)

	// Honest telemetry row: speed vs total session bytes (y=264)
	speedTxt := "Ожидание"
	volTxt := "0 Б"
	if isConnecting {
		speedTxt = "Соединение с узлом…"
	} else if isConnected {
		speedTxt = fmt.Sprintf("↓ %s · ↑ %s", formatRatePair(rxBps), formatRatePair(txBps))
		volTxt = formatBytesShort(st.BytesRX + st.BytesTX)
	}
	addText(speedTxt, rectF{leftX + 12, 265, 184, 18}, th.Ink, fontSmall, alignLeft, true)
	addText(volTxt, rectF{leftX + 198, 265, 58, 18}, th.Muted, fontSmall, alignRight, true)

	// Sparkline (y=292, h=24)
	sparkCol := th.Ok
	if !isConnected {
		sparkCol = th.BorderStrong
	}
	DrawSparkline(canvas, px(leftX+12), px(292), px(leftW-24), px(24), spark, sparkCol)

	// Internal divider + Metadata pairs (y=328..382)
	canvas.DrawLineAA(px(leftX+12), px(328), px(leftX+leftW-12), px(328), px(1), th.Border)
	modeVal := "Точечный (PAC)"
	modeInk := th.Ink
	if isTUNActive {
		if st.FullTUN {
			modeVal = "Весь ПК (TUN)"
		} else {
			modeVal = "Точечный (TUN)"
		}
		modeInk = th.Ok
	} else if isTUNMode {
		if !st.IsElevated {
			modeVal = "TUN (нужен UAC)"
			modeInk = th.Warn
		} else if strings.TrimSpace(st.TUNLastError) != "" {
			modeVal = "Сбой TUN"
			modeInk = th.Err
		} else if cfg.FullTUN {
			modeVal = "Весь ПК (TUN)"
		} else {
			modeVal = "Точечный (TUN)"
		}
	}
	regVal := conciseRegionLabel(st.ActiveRegion, cfg.StickyRegion, isConnected)
	if isConnected && st.MultiExitActive {
		regVal = multiExitBadgeSummary(st, extractRegionCode(st.ActiveRegion, cfg.StickyRegion))
	}
	addText("Режим", rectF{leftX + 12, 338, 122, 16}, th.Faint, fontSmall, alignLeft, true)
	addText(modeVal, rectF{leftX + 12, 356, 122, 20}, modeInk, fontBodyBold, alignLeft, true)
	addText("Выход", rectF{leftX + 138, 338, 118, 16}, th.Faint, fontSmall, alignRight, true)
	addText(regVal, rectF{leftX + 138, 356, 118, 20}, th.Ink, fontBodyBold, alignRight, true)

	// Main CTA (y=402, h=42)
	ctaRect := rectF{leftX, 402, leftW, 42}
	ctaFill, ctaBorder, ctaInk := th.CtaIdleBg, th.CtaIdleBg, th.CtaIdleInk
	ctaLabel := "Запустить туннель"
	if isConnected {
		ctaFill, ctaBorder, ctaInk = th.Surface, th.BorderStrong, th.Ink
		ctaLabel = "Остановить туннель"
		if hoverID == "connect" {
			ctaFill, ctaBorder, ctaInk = th.ErrSoft, th.ErrBorder, th.Err
		}
	} else if isConnecting {
		ctaFill, ctaBorder, ctaInk = th.Well, th.BorderStrong, th.Ink
		ctaLabel = "Подключение…"
	} else if hoverID == "connect" {
		ctaFill = Mix(th.CtaIdleBg, th.Muted, 0.22)
		ctaBorder = ctaFill
	}
	canvas.DrawCard(px(ctaRect.X), px(ctaRect.Y), px(ctaRect.W), px(ctaRect.H), px(8), px(1), ctaFill, ctaBorder)
	if isConnected {
		dotC := th.Ok
		if hoverID == "connect" {
			dotC = th.Err
		}
		canvas.FillCircle(px(ctaRect.X+ctaRect.W*0.5-76), px(ctaRect.Y+21), px(3.8), dotC)
		addText(ctaLabel, rectF{ctaRect.X + 12, ctaRect.Y, ctaRect.W - 12, ctaRect.H}, ctaInk, fontBodyBold, alignCenter, true)
	} else {
		DrawIcon(canvas, "power", px(ctaRect.X+ctaRect.W*0.5-78), px(ctaRect.Y+14), px(14), ctaInk)
		addText(ctaLabel, rectF{ctaRect.X + 14, ctaRect.Y, ctaRect.W - 14, ctaRect.H}, ctaInk, fontBodyBold, alignCenter, true)
	}
	addHit("connect", ctaRect, func() { c.ToggleConnect() })

	// --- Right Column (x=298, w=404) ---
	const rightX = 298.0
	const rightW = 404.0

	// 1. Traffic Mode Cards (y=62..168)
	addText("Режим трафика", rectF{rightX + 2, 62, 200, 16}, th.Faint, fontBadge, alignLeft, true)
	const modeW = 197.0
	pacCard := rectF{rightX, 82, modeW, 86}
	tunCard := rectF{rightX + modeW + 10, 82, modeW, 86}

	pacEffective := !isTUNActive && (!isTUNMode || isConnected || !st.IsElevated)
	pacFill, pacBrd := th.Surface, th.Border
	if pacEffective {
		pacFill, pacBrd = th.Well, th.Ink
	} else if hoverID == "mode-pac" {
		pacFill, pacBrd = th.SurfaceHover, th.BorderStrong
	}
	canvas.DrawCard(px(pacCard.X), px(pacCard.Y), px(pacCard.W), px(pacCard.H), px(10), px(1), pacFill, pacBrd)
	addText("Точечный (PAC)", rectF{pacCard.X + 12, pacCard.Y + 10, 152, 20}, th.Ink, fontBodyBold, alignLeft, true)
	if pacEffective {
		canvas.FillCircle(px(pacCard.X+pacCard.W-16), px(pacCard.Y+18), px(3.8), th.Ok)
	}
	addText("AI, IDE, Telegram и сайты", rectF{pacCard.X + 12, pacCard.Y + 32, pacCard.W - 24, 18}, th.Muted, fontSmall, alignLeft, true)

	// Inline domains link inside PAC card (register hitbox BEFORE enclosing pacCard)
	domLinkR := rectF{pacCard.X + 10, pacCard.Y + 54, pacCard.W - 20, 22}
	domFill := th.StatusCardBg
	if hoverID == "home-domains" {
		domFill = th.SurfaceHover
	}
	canvas.DrawCard(px(domLinkR.X), px(domLinkR.Y), px(domLinkR.W), px(domLinkR.H), px(6), px(1), domFill, th.Border)
	domLinkTxt := fmt.Sprintf("Свои домены (%d) →", len(doms.CustomDomains))
	domLinkCol := th.Ink
	if isTUNActive && st.FullTUN {
		domLinkTxt = fmt.Sprintf("Список доменов (%d) →", len(doms.CustomDomains))
		domLinkCol = th.Muted
	}
	addText(domLinkTxt, rectF{domLinkR.X + 8, domLinkR.Y + 2, domLinkR.W - 16, 18}, domLinkCol, fontSmall, alignLeft, true)
	addHit("home-domains", domLinkR, func() { c.SetPanel("domains") })
	addHit("mode-pac", pacCard, func() { c.SetMode("pac", false) })

	isFullTUN := (isTUNActive && st.FullTUN) || (!isTUNActive && isTUNMode && cfg.FullTUN)
	tunErrTxt := strings.TrimSpace(st.TUNLastError)
	tunFill, tunBrd := th.Surface, th.Border
	if isTUNActive {
		tunFill, tunBrd = th.Well, th.Ink
	} else if tunErrTxt != "" && (isTUNMode || !isTUNActive) {
		tunFill, tunBrd = th.ErrSoft, th.ErrBorder
	} else if isTUNMode && !st.IsElevated {
		tunFill, tunBrd = th.Surface, th.WarnBorder
	} else if isTUNMode {
		tunFill, tunBrd = th.Well, th.BorderStrong
	} else if hoverID == "mode-tun" {
		tunFill, tunBrd = th.SurfaceHover, th.BorderStrong
	}
	canvas.DrawCard(px(tunCard.X), px(tunCard.Y), px(tunCard.W), px(tunCard.H), px(10), px(1), tunFill, tunBrd)
	tunTitle := "Точечный (TUN)"
	tunSub := "AI, Codex, Claude, IDE · не VPN"
	if isFullTUN {
		tunTitle = "Весь ПК (TUN)"
		tunSub = "Весь трафик (VPN) · кроме РФ"
	}
	addText(tunTitle, rectF{tunCard.X + 12, tunCard.Y + 10, 152, 20}, th.Ink, fontBodyBold, alignLeft, true)
	if isTUNActive {
		canvas.FillCircle(px(tunCard.X+tunCard.W-16), px(tunCard.Y+18), px(3.8), th.Ok)
	}
	addText(tunSub, rectF{tunCard.X + 12, tunCard.Y + 32, tunCard.W - 24, 18}, th.Muted, fontSmall, alignLeft, true)
	if tunErrTxt != "" {
		addText(formatShortTUNError(tunErrTxt), rectF{tunCard.X + 12, tunCard.Y + 56, tunCard.W - 24, 18}, th.Err, fontSmall, alignLeft, true)
	} else if !st.IsElevated && !isTUNActive {
		addText("Нужны права Админа (UAC)", rectF{tunCard.X + 12, tunCard.Y + 56, tunCard.W - 24, 18}, th.Warn, fontSmall, alignLeft, true)
	} else {
		tunScopeR := rectF{tunCard.X + 10, tunCard.Y + 54, tunCard.W - 20, 22}
		scopeFill, scopeBrd := th.StatusCardBg, th.Border
		scopeTxt, scopeCol := "Весь ПК (VPN): Выкл", th.Muted
		if isFullTUN {
			scopeFill, scopeBrd = th.Well, th.Ok
			scopeTxt, scopeCol = "Весь ПК (VPN): Вкл", th.Ok
		}
		if hoverID == "mode-tun-scope" {
			scopeFill = th.SurfaceHover
		}
		canvas.DrawCard(px(tunScopeR.X), px(tunScopeR.Y), px(tunScopeR.W), px(tunScopeR.H), px(6), px(1), scopeFill, scopeBrd)
		addText(scopeTxt, rectF{tunScopeR.X + 8, tunScopeR.Y + 2, tunScopeR.W - 16, 18}, scopeCol, fontSmall, alignCenter, true)
		nextFull := !cfg.FullTUN
		addHit("mode-tun-scope", tunScopeR, func() { c.SetMode("tun", nextFull) })
	}
	addHit("mode-tun", tunCard, func() {
		if isTUNActive {
			return
		}
		targetFull := false
		if isTUNMode {
			targetFull = cfg.FullTUN
		}
		c.SetMode("tun", targetFull)
	})

	// 2. Exit Country Chips (y=178..248)
	addText("Страна выхода", rectF{rightX + 2, 178, 200, 16}, th.Faint, fontBadge, alignLeft, true)
	regions := st.AvailableRegions
	if len(regions) == 0 {
		regions = []engine.RegionOptionDTO{
			{Code: "auto", Label: "Авто"},
			{Code: "NL", Label: "Нидерланды"},
			{Code: "AT", Label: "Австрия"},
		}
	}
	activeReg := strings.ToLower(strings.TrimSpace(cfg.StickyRegion))
	if activeReg == "" {
		activeReg = "auto"
	}
	if len(regions) > 8 {
		kept := append([]engine.RegionOptionDTO(nil), regions[:8]...)
		hasActive := false
		for _, r := range kept {
			if strings.ToLower(strings.TrimSpace(r.Code)) == activeReg {
				hasActive = true
				break
			}
		}
		if !hasActive {
			for _, r := range regions[8:] {
				if strings.ToLower(strings.TrimSpace(r.Code)) == activeReg {
					kept = append(append([]engine.RegionOptionDTO(nil), regions[:7]...), r)
					break
				}
			}
		}
		regions = kept
	}

	const chipGap = 8.0
	cols := len(regions)
	chipH := 50.0
	chipStartY := 198.0
	rowGap := 0.0
	multiRowRegions := len(regions) >= 4
	if multiRowRegions {
		switch {
		case len(regions) == 4:
			cols = 2
		case len(regions) <= 6:
			cols = 3
		default:
			cols = 4
		}
		chipH = 40.0
		chipStartY = 194.0
		rowGap = 5.0
	}
	if cols < 1 {
		cols = 1
	}
	chipW := (rightW - chipGap*float64(cols-1)) / float64(cols)
	padX := 10.0
	if cols >= 4 {
		padX = 8.0
	}
	for i, reg := range regions {
		col := i % cols
		row := i / cols
		cx := rightX + float64(col)*(chipW+chipGap)
		cy := chipStartY + float64(row)*(chipH+rowGap)
		cr := rectF{cx, cy, chipW, chipH}
		isSel := strings.ToLower(reg.Code) == activeReg
		cFill, cBrd, cInk := th.Surface, th.Border, th.Muted
		if isSel {
			cFill, cBrd, cInk = th.Well, th.Ink, th.Ink
		} else if hoverID == "reg-"+reg.Code {
			cFill, cBrd, cInk = th.SurfaceHover, th.BorderStrong, th.Ink
		}
		canvas.DrawCard(px(cr.X), px(cr.Y), px(cr.W), px(cr.H), px(8), px(1), cFill, cBrd)
		codeLbl := strings.ToUpper(strings.TrimSpace(reg.Code))
		codeW := 28.0
		if codeLbl == "" || codeLbl == "AUTO" {
			codeLbl = "AUTO"
			codeW = 56.0
			if cols >= 4 {
				codeW = 42.0
			}
		}
		codeY := cr.Y + 7
		codeH := 18.0
		rttY := cr.Y + 8
		rttH := 16.0
		subY := cr.Y + 26
		subH := 16.0
		if multiRowRegions {
			codeY = cr.Y + 4
			codeH = 17.0
			rttY = cr.Y + 5
			rttH = 15.0
			subY = cr.Y + 21
			subH = 15.0
		}
		addText(codeLbl, rectF{cr.X + padX, codeY, codeW, codeH}, cInk, fontBodyBold, alignLeft, true)
		hasRTT := isSel && isConnected && st.RTTMs > 0
		if hasRTT {
			rttW := 44.0
			if cols >= 4 {
				rttW = 40.0
			}
			addText(fmt.Sprintf("%d мс", st.RTTMs), rectF{cr.X + cr.W - padX - rttW, rttY, rttW, rttH}, th.Ok, fontSmall, alignRight, true)
		}
		if codeLbl != "AUTO" && len(st.RegionHealth) > 0 {
			if rh, ok := st.RegionHealth[codeLbl]; ok && rh != "" && rh != "ok" {
				var pCol Color
				switch rh {
				case "warn":
					pCol = th.Warn
				case "fail":
					pCol = th.Err
				}
				if pCol.A > 0 {
					dotX := cr.X + cr.W - 11
					dotY := cr.Y + 14
					if cols >= 4 {
						dotX = cr.X + cr.W - 9
					}
					if multiRowRegions {
						dotY = cr.Y + 11
					}
					if hasRTT {
						dotX = cr.X + 42
						dotY = cr.Y + 15
						if cols >= 4 {
							dotX = cr.X + padX + 26
						}
						if multiRowRegions {
							dotY = cr.Y + 12
						}
					}
					canvas.FillCircle(px(dotX), px(dotY), px(2.5), pCol)
				}
			}
		}
		subName := shortRegionLabel(reg.Code)
		if codeLbl == "AUTO" {
			subName = "Оптимальный"
		}
		addText(subName, rectF{cr.X + padX, subY, cr.W - padX*2, subH}, th.Muted, fontSmall, alignLeft, true)
		codeCopy := reg.Code
		addHit("reg-"+codeCopy, cr, func() { c.SelectRegion(codeCopy) })
	}

	// 3. Quick Actions: Telegram Desktop + Antigravity IDE Restart
	qaLabelY := 256.0
	tgY := 275.0
	qaCardH := 52.0
	qaGap := 8.0
	ghostY := 397.0
	ghostH := 46.0
	iconOffY := 18.0
	titleOffY, titleH := 8.0, 18.0
	subOffY, subH := 27.0, 16.0
	btnOffY := 12.0
	if multiRowRegions {
		qaLabelY = 285.0
		tgY = 303.0
		qaCardH = 44.0
		qaGap = 6.0
		ghostY = 403.0
		ghostH = 44.0
		iconOffY = 14.0
		titleOffY, titleH = 5.0, 17.0
		subOffY, subH = 23.0, 15.0
		btnOffY = 8.0
	}

	addText("Быстрые действия", rectF{rightX + 2, qaLabelY, 200, 15}, th.Faint, fontBadge, alignLeft, true)
	tgCard := rectF{rightX, tgY, rightW, qaCardH}
	canvas.DrawCard(px(tgCard.X), px(tgCard.Y), px(tgCard.W), px(tgCard.H), px(10), px(1), th.Surface, th.Border)
	DrawIcon(canvas, "telegram", px(tgCard.X+14), px(tgCard.Y+iconOffY), px(16), th.Muted)
	addText("Telegram · SOCKS5", rectF{tgCard.X + 38, tgCard.Y + titleOffY, 188, titleH}, th.Ink, fontBodyBold, alignLeft, true)

	socksAddr := strings.TrimSpace(st.SOCKS5Addr)
	if socksAddr == "" {
		socksAddr = fmt.Sprintf("127.0.0.1:%d", config.DefaultSOCKSPort)
	}
	tgSub := "Туннель остановлен"
	tgSubCol := th.Faint
	if isConnected {
		tgSub = socksAddr + " · активен"
		tgSubCol = th.Ok
	}
	addText(tgSub, rectF{tgCard.X + 38, tgCard.Y + subOffY, 188, subH}, tgSubCol, fontSmall, alignLeft, true)

	copyBtn := rectF{tgCard.X + rightW - 166, tgCard.Y + btnOffY, 28, 28}
	copyFill := th.StatusCardBg
	if hoverID == "tg-copy" {
		copyFill = th.SurfaceHover
	}
	canvas.DrawCard(px(copyBtn.X), px(copyBtn.Y), px(copyBtn.W), px(copyBtn.H), px(7), px(1), copyFill, th.Border)
	DrawIcon(canvas, "copy", px(copyBtn.X+7), px(copyBtn.Y+7), px(14), th.Muted)
	addHit("tg-copy", copyBtn, func() { c.CopyTelegramAddr() })

	tgBtn := rectF{tgCard.X + rightW - 132, tgCard.Y + btnOffY, 120, 28}
	tgBtnFill, tgBtnBrd, tgBtnInk := th.StatusCardBg, th.Border, th.Faint
	if isConnected {
		tgBtnFill, tgBtnBrd, tgBtnInk = th.Well, th.BorderStrong, th.Ink
		if hoverID == "tg-open" {
			tgBtnFill = th.SurfaceHover
		}
	}
	canvas.DrawCard(px(tgBtn.X), px(tgBtn.Y), px(tgBtn.W), px(tgBtn.H), px(7), px(1), tgBtnFill, tgBtnBrd)
	addText("Настроить в TG ↗", tgBtn, tgBtnInk, fontBadge, alignCenter, true)
	addHit("tg-open", tgBtn, func() { c.TriggerTelegram() })

	// 3b. Antigravity IDE + Codex Desktop Restart Quick-Action Card
	ideWarn := isIDELeakWarning(st, diagRep)
	codexWarn := isCodexLeakWarning(st, diagRep)
	ideCard := rectF{rightX, tgY + qaCardH + qaGap, rightW, qaCardH}
	ideCardFill, ideCardBrd := th.Surface, th.Border
	ideIconCol := th.Muted
	ideSub := "Запустит туннель и IDE в прокси"
	ideSubCol := th.Faint
	if isConnected {
		ideSub = "Перезапуск с прокси и патчем"
		ideSubCol = th.Muted
	}
	if ideWarn || codexWarn {
		ideCardFill, ideCardBrd = th.WarnSoft, th.WarnBorder
		ideIconCol = th.Warn
		ideSub = "Обход прокси · нужен перезапуск"
		ideSubCol = th.Warn
	}
	if busyRestartIDE {
		ideSub = "Перезапускаю IDE в туннеле…"
		ideSubCol = th.Accent
	} else if busyRestartCodex {
		ideSub = "Перезапускаю Codex в туннеле…"
		ideSubCol = th.Accent
	}
	canvas.DrawCard(px(ideCard.X), px(ideCard.Y), px(ideCard.W), px(ideCard.H), px(10), px(1), ideCardFill, ideCardBrd)
	DrawIcon(canvas, "refresh", px(ideCard.X+14), px(ideCard.Y+iconOffY), px(16), ideIconCol)
	addText("Antigravity IDE · Codex", rectF{ideCard.X + 38, ideCard.Y + titleOffY, rightW - 224, titleH}, th.Ink, fontBodyBold, alignLeft, true)
	addText(ideSub, rectF{ideCard.X + 38, ideCard.Y + subOffY, rightW - 224, subH}, ideSubCol, fontSmall, alignLeft, true)

	codexBtn := rectF{ideCard.X + rightW - 180, ideCard.Y + btnOffY, 68, 28}
	codexBtnFill, codexBtnBrd, codexBtnInk := th.Well, th.BorderStrong, th.Ink
	if codexWarn {
		codexBtnFill, codexBtnBrd, codexBtnInk = Mix(th.WarnSoft, th.Warn, 0.16), th.WarnBorder, th.Warn
		if hoverID == "home-restart-codex" {
			codexBtnFill = Mix(th.WarnSoft, th.Warn, 0.28)
		}
	} else if busyRestartCodex {
		codexBtnFill, codexBtnBrd, codexBtnInk = th.AccentSoft, th.AccentBorder, th.Accent
	} else if hoverID == "home-restart-codex" {
		codexBtnFill = th.SurfaceHover
	}
	canvas.DrawCard(px(codexBtn.X), px(codexBtn.Y), px(codexBtn.W), px(codexBtn.H), px(7), px(1), codexBtnFill, codexBtnBrd)
	codexBtnLbl := "Codex"
	if busyRestartCodex {
		codexBtnLbl = "Запуск…"
	}
	addText(codexBtnLbl, codexBtn, codexBtnInk, fontBadge, alignCenter, true)
	addHit("home-restart-codex", codexBtn, func() { c.TriggerRestartCodex() })

	ideBtn := rectF{ideCard.X + rightW - 106, ideCard.Y + btnOffY, 94, 28}
	ideBtnFill, ideBtnBrd, ideBtnInk := th.Well, th.BorderStrong, th.Ink
	if ideWarn && !codexWarn {
		ideBtnFill, ideBtnBrd, ideBtnInk = Mix(th.WarnSoft, th.Warn, 0.16), th.WarnBorder, th.Warn
		if hoverID == "home-restart-ide" {
			ideBtnFill = Mix(th.WarnSoft, th.Warn, 0.28)
		}
	} else if busyRestartIDE {
		ideBtnFill, ideBtnBrd, ideBtnInk = th.AccentSoft, th.AccentBorder, th.Accent
	} else if hoverID == "home-restart-ide" {
		ideBtnFill = th.SurfaceHover
	}
	canvas.DrawCard(px(ideBtn.X), px(ideBtn.Y), px(ideBtn.W), px(ideBtn.H), px(7), px(1), ideBtnFill, ideBtnBrd)
	ideBtnLbl := "Рестарт IDE"
	if busyRestartIDE {
		ideBtnLbl = "Перезапуск…"
	}
	addText(ideBtnLbl, ideBtn, ideBtnInk, fontBadge, alignCenter, true)
	addHit("home-restart-ide", ideBtn, func() { c.TriggerRestartIDE() })

	// 4. Contextual Alert / Update Banner ("Плашка") / Ghost-Bar
	updState := strings.TrimSpace(st.UpdateState)
	if isActiveUpdateState(updState) {
		updR := rectF{rightX, ghostY, rightW, ghostH}
		updVer := strings.TrimSpace(st.UpdateAvailableVersion)
		midTextY := updR.Y + (updR.H-20)*0.5
		dotY := updR.Y + updR.H*0.5
		switch updState {
		case "downloading":
			canvas.DrawCard(px(updR.X), px(updR.Y), px(updR.W), px(updR.H), px(8), px(1), th.Surface, th.BorderStrong)
			canvas.FillCircle(px(updR.X+13), px(updR.Y+updR.H*0.44), px(3.2), th.Accent)
			lbl := fmt.Sprintf("Загрузка · %d%%", st.UpdateProgressPct)
			if updVer != "" {
				lbl = fmt.Sprintf("Загрузка %s · %d%%", updVer, st.UpdateProgressPct)
			}
			addText(lbl, rectF{updR.X + 24, updR.Y + 9, updR.W - 36, 20}, th.Ink, fontSmall, alignLeft, true)
			barBg := rectF{updR.X + 12, updR.Y + updR.H - 6, updR.W - 24, 2.5}
			canvas.FillRect(px(barBg.X), px(barBg.Y), px(barBg.W), px(barBg.H), th.Well)
			pct := mathClamp(float64(st.UpdateProgressPct)/100.0, 0, 1)
			if pct > 0 {
				canvas.FillRect(px(barBg.X), px(barBg.Y), px(barBg.W*pct), px(barBg.H), th.Accent)
			}
		case "verifying":
			canvas.DrawCard(px(updR.X), px(updR.Y), px(updR.W), px(updR.H), px(8), px(1), th.Surface, th.BorderStrong)
			canvas.FillCircle(px(updR.X+13), px(dotY), px(3.2), th.Accent)
			addText("Проверка подписи…", rectF{updR.X + 24, midTextY, updR.W - 36, 20}, th.Ink, fontSmall, alignLeft, true)
		case "installing":
			canvas.DrawCard(px(updR.X), px(updR.Y), px(updR.W), px(updR.H), px(8), px(1), th.Surface, th.OkBorder)
			canvas.FillCircle(px(updR.X+13), px(dotY), px(3.2), th.Ok)
			addText("Установка…", rectF{updR.X + 24, midTextY, updR.W - 36, 20}, th.Ok, fontSmall, alignLeft, true)
		case "error":
			canvas.DrawCard(px(updR.X), px(updR.Y), px(updR.W), px(updR.H), px(8), px(1), th.ErrSoft, th.ErrBorder)
			canvas.FillCircle(px(updR.X+13), px(dotY), px(3.2), th.Err)
			dismissR := rectF{updR.X + updR.W - 26, updR.Y + (updR.H-28)*0.5, 20, 28}
			dInk := th.Muted
			if hoverID == "ghost-update-dismiss" {
				dInk = th.Ink
			}
			addText("×", dismissR, dInk, fontBodyBold, alignCenter, true)
			addHit("ghost-update-dismiss", dismissR, func() { c.DismissUpdate() })

			btnR := rectF{updR.X + updR.W - 118, updR.Y + (updR.H-26)*0.5, 86, 26}
			bFill := th.Surface
			if hoverID == "ghost-update" {
				bFill = th.SurfaceHover
			}
			canvas.DrawCard(px(btnR.X), px(btnR.Y), px(btnR.W), px(btnR.H), px(6), px(1), bFill, th.ErrBorder)
			addText("Повторить", btnR, th.Err, fontBadge, alignCenter, true)
			addHit("ghost-update", btnR, func() { c.StartUpdate() })

			errMsg := "Ошибка обновления"
			if e := strings.TrimSpace(st.UpdateError); e != "" {
				errMsg = "Ошибка: " + e
			}
			addText(errMsg, rectF{updR.X + 24, midTextY, updR.W - 148, 20}, th.Err, fontSmall, alignLeft, true)
		case "available":
			canvas.DrawCard(px(updR.X), px(updR.Y), px(updR.W), px(updR.H), px(8), px(1), th.AccentSoft, th.AccentBorder)
			canvas.FillCircle(px(updR.X+13), px(dotY), px(3.2), th.Accent)
			dismissR := rectF{updR.X + updR.W - 26, updR.Y + (updR.H-28)*0.5, 20, 28}
			dInk := th.Muted
			if hoverID == "ghost-update-dismiss" {
				dInk = th.Ink
			}
			addText("×", dismissR, dInk, fontBodyBold, alignCenter, true)
			addHit("ghost-update-dismiss", dismissR, func() { c.DismissUpdate() })

			btnR := rectF{updR.X + updR.W - 118, updR.Y + (updR.H-26)*0.5, 86, 26}
			bFill := th.Accent
			if hoverID == "ghost-update" {
				bFill = Mix(th.Accent, th.Ink, 0.14)
			}
			canvas.DrawCard(px(btnR.X), px(btnR.Y), px(btnR.W), px(btnR.H), px(6), px(1), bFill, th.Accent)
			updBtnLbl := "Обновить"
			if busyUpdate {
				updBtnLbl = "Запуск…"
			}
			addText(updBtnLbl, btnR, th.AccentInk, fontBadge, alignCenter, true)
			addHit("ghost-update", btnR, func() { c.StartUpdate() })

			msg := "Доступно обновление"
			if updVer != "" {
				msg = fmt.Sprintf("Доступна версия %s", updVer)
			}
			addText(msg, rectF{updR.X + 24, midTextY, updR.W - 148, 20}, th.Ink, fontSmall, alignLeft, true)
		}
	} else if st.ActiveIncident != nil {
		inc := st.ActiveIncident
		incR := rectF{rightX, ghostY, rightW, ghostH}
		gFill, gBrd, gInk := th.WarnSoft, th.WarnBorder, th.Warn
		if inc.Severity == "critical" {
			gFill, gBrd, gInk = th.ErrSoft, th.ErrBorder, th.Err
		}
		canvas.DrawCard(px(incR.X), px(incR.Y), px(incR.W), px(incR.H), px(8), px(1), gFill, gBrd)
		canvas.FillCircle(px(incR.X+13), px(incR.Y+incR.H*0.5), px(3.2), gInk)

		dismissR := rectF{incR.X + incR.W - 26, incR.Y + (incR.H-28)*0.5, 20, 28}
		dInk := th.Muted
		if hoverID == "ghost-dismiss" {
			dInk = th.Ink
		}
		addText("×", dismissR, dInk, fontBodyBold, alignCenter, true)
		incID := inc.ID
		addHit("ghost-dismiss", dismissR, func() { c.DismissActiveIncident(incID) })

		titleMaxW := incR.W - 56
		if strings.TrimSpace(inc.ActionLabel) != "" && strings.TrimSpace(inc.ActionID) != "" {
			btnR := rectF{incR.X + incR.W - 122, incR.Y + (incR.H-26)*0.5, 92, 26}
			titleMaxW = incR.W - 152
			bFill := th.Surface
			if hoverID == "ghost-action" {
				bFill = th.SurfaceHover
			}
			canvas.DrawCard(px(btnR.X), px(btnR.Y), px(btnR.W), px(btnR.H), px(6), px(1), bFill, gBrd)
			addText(inc.ActionLabel, btnR, gInk, fontBadge, alignCenter, true)
			actID := inc.ActionID
			addHit("ghost-action", btnR, func() {
				c.TriggerAdviceAction(actID)
			})
		}
		addText(inc.Title, rectF{incR.X + 24, incR.Y + (incR.H-20)*0.5, titleMaxW, 20}, gInk, fontSmall, alignLeft, true)
	} else if envWarn := formatEnvWarning(st); envWarn != "" {
		warnR := rectF{rightX, ghostY, rightW, ghostH}
		wFill := th.WarnSoft
		if hoverID == "home-env-warn" {
			wFill = Mix(th.WarnSoft, th.Warn, 0.12)
		}
		canvas.DrawCard(px(warnR.X), px(warnR.Y), px(warnR.W), px(warnR.H), px(8), px(1), wFill, th.WarnBorder)
		canvas.FillCircle(px(warnR.X+14), px(warnR.Y+warnR.H*0.5), px(3.5), th.Warn)
		addText(envWarn, rectF{warnR.X + 26, warnR.Y + (warnR.H-20)*0.5, warnR.W - 118, 20}, th.Warn, fontSmall, alignLeft, true)
		addText("Диагностика →", rectF{warnR.X + warnR.W - 92, warnR.Y + (warnR.H-20)*0.5, 82, 20}, th.Warn, fontBadge, alignRight, true)
		addHit("home-env-warn", warnR, func() { c.SetPanel("diag") })
	}

	// --- Quiet Full-Width Footer (y=452..492) ---
	canvas.DrawLineAA(px(pad), px(454), px(float64(BaseWindowWidth)-pad), px(454), px(1), th.Border)

	chBtn := rectF{pad, 460, 178, 24}
	if hoverID == "channel" {
		canvas.DrawCard(px(chBtn.X), px(chBtn.Y), px(chBtn.W), px(chBtn.H), px(6), px(1), th.SurfaceHover, th.Border)
	}
	DrawIcon(canvas, "telegram", px(chBtn.X+6), px(chBtn.Y+5), px(14), th.Muted)
	addText("Telegram · PixelTunnel ↗", rectF{chBtn.X + 24, chBtn.Y + 3, chBtn.W - 28, 18}, th.Ink, fontSmall, alignLeft, true)
	addHit("channel", chBtn, func() {
		if c.hooks != nil {
			c.hooks.OpenExternalURL(ChannelURL)
		}
	})

	donateURL := strings.TrimSpace(st.DonateURL)
	if donateURL == "" {
		donateURL = strings.TrimSpace(DonateURL)
	}
	if donateURL != "" || strings.TrimSpace(DonateCard) != "" {
		donBtn := rectF{float64(BaseWindowWidth) - pad - 220, 460, 220, 24}
		if hoverID == "donate" {
			canvas.DrawCard(px(donBtn.X), px(donBtn.Y), px(donBtn.W), px(donBtn.H), px(6), px(1), th.SurfaceHover, th.Border)
		}
		addText("Серверы бесплатны ·", rectF{donBtn.X + 6, donBtn.Y + 3, 114, 18}, th.Faint, fontSmall, alignRight, true)
		DrawIcon(canvas, "heart", px(donBtn.X+126), px(donBtn.Y+6), px(13), th.Warn)
		addText("Донат →", rectF{donBtn.X + 143, donBtn.Y + 3, 70, 18}, th.Warn, fontBadge, alignRight, true)
		addHit("donate", donBtn, func() {
			c.SetPanel("donate")
		})
	}
}

// CopyDonateCard copies the support bank card number to the clipboard and shows a confirmation toast.
func (c *Controller) CopyDonateCard() {
	card := strings.TrimSpace(DonateCard)
	if card == "" || c.hooks == nil {
		return
	}
	if err := c.hooks.CopyToClipboard(card); err != nil {
		c.setToast("Не удалось скопировать номер карты", "err")
		return
	}
	c.setToast("Номер карты скопирован: "+card, "ok")
}

func isActiveUpdateState(state string) bool {
	switch state {
	case "available", "downloading", "verifying", "installing", "error":
		return true
	default:
		return false
	}
}

func isIDELeakWarning(st engine.StatusDTO, diagRep *diag.CausalReport) bool {
	if st.ActiveIncident != nil && st.ActiveIncident.Kind == "ide_leaked" {
		return true
	}
	if diagRep != nil {
		switch diagRep.RootCauseID {
		case "CAUSE_IDE_LAUNCHED_BEFORE_TUNNEL", "CAUSE_AG_ENV_MISSING", "CAUSE_INELIGIBLE_TIERS":
			return true
		}
	}
	return false
}

func isCodexLeakWarning(st engine.StatusDTO, diagRep *diag.CausalReport) bool {
	if st.ActiveIncident != nil && st.ActiveIncident.Kind == "ide_leaked" {
		if strings.Contains(strings.ToLower(st.ActiveIncident.ID), "codex") ||
			strings.Contains(strings.ToLower(st.ActiveIncident.Title), "codex") ||
			st.ActiveIncident.ActionID == "restart_codex" {
			return true
		}
	}
	if diagRep != nil {
		for _, a := range diagRep.Actions {
			if a.Action == "restart_codex" {
				return true
			}
		}
	}
	return false
}

func formatEnvWarning(st engine.StatusDTO) string {
	var parts []string
	if tool := strings.TrimSpace(st.ExternalDesyncTool); tool != "" {
		parts = append(parts, "Обнаружен "+tool+" (может мешать TUN)")
	}
	if leg := strings.TrimSpace(st.LegacyRunningNotice); leg != "" {
		parts = append(parts, leg)
	}
	return strings.Join(parts, " · ")
}

func pluralDomainWord(n int) string {
	m100 := n % 100
	if m100 >= 11 && m100 <= 14 {
		return "доменов"
	}
	switch n % 10 {
	case 1:
		return "домен"
	case 2, 3, 4:
		return "домена"
	default:
		return "доменов"
	}
}

func shortRegionLabel(code string) string {
	switch strings.ToUpper(strings.TrimSpace(code)) {
	case "", "AUTO":
		return "Авто"
	case "NL":
		return "Нидерланды"
	case "AT":
		return "Австрия"
	case "SE":
		return "Швеция"
	case "DE":
		return "Германия"
	case "FI":
		return "Финляндия"
	case "US":
		return "США"
	case "GB", "UK":
		return "Британия"
	case "CH":
		return "Швейцария"
	case "PL":
		return "Польша"
	case "FR":
		return "Франция"
	default:
		return strings.ToUpper(code)
	}
}

func profileLabel(p string) string {
	switch strings.ToLower(strings.TrimSpace(p)) {
	case "stealth":
		return "Анти-16КБ"
	case "ip-bypass":
		return "Резерв CF"
	default:
		return "Авто"
	}
}

func extractRegionCode(activeRegion, stickyRegion string) string {
	st := strings.ToUpper(strings.TrimSpace(stickyRegion))
	if st != "" && st != "AUTO" {
		return st
	}
	act := strings.TrimSpace(activeRegion)
	if idx := strings.LastIndex(act, "("); idx >= 0 {
		if end := strings.IndexByte(act[idx:], ')'); end > 1 {
			code := strings.ToUpper(strings.TrimSpace(act[idx+1 : idx+end]))
			if len(code) == 2 || len(code) == 3 {
				return code
			}
		}
	}
	low := strings.ToLower(act)
	switch {
	case strings.Contains(low, "нидерланд") || low == "nl":
		return "NL"
	case strings.Contains(low, "австр") || low == "at":
		return "AT"
	case strings.Contains(low, "швец") || low == "se":
		return "SE"
	case strings.Contains(low, "герман") || low == "de":
		return "DE"
	case strings.Contains(low, "финлянд") || low == "fi":
		return "FI"
	default:
		return "Авто"
	}
}

func conciseRegionLabel(activeRegion, stickyRegion string, isConnected bool) string {
	act := strings.TrimSpace(activeRegion)
	if act != "" && !strings.EqualFold(act, "auto") && !strings.EqualFold(act, "авто") {
		if idx := strings.Index(act, " ("); idx > 0 {
			act = strings.TrimSpace(act[:idx])
		}
		if len(act) <= 3 {
			return shortRegionLabel(act)
		}
		return act
	}
	if !isConnected && (stickyRegion == "" || strings.EqualFold(stickyRegion, "auto")) {
		return "Авто"
	}
	return shortRegionLabel(stickyRegion)
}

func shortTransportLabel(activeTransport, activeNode, cfgProfile string) string {
	low := strings.ToLower(strings.TrimSpace(activeTransport))
	nodeLow := strings.ToLower(strings.TrimSpace(activeNode))
	isCF := low == "cf" || nodeLow == "cf" ||
		strings.Contains(low, "cloudflare") || strings.Contains(low, " cf") || strings.Contains(low, "/cf") ||
		strings.Contains(nodeLow, "cloudflare") || strings.Contains(nodeLow, "-ws") ||
		strings.Contains(nodeLow, "ws.") || strings.Contains(nodeLow, "cf-") || strings.Contains(nodeLow, "-cf")
	switch {
	case strings.Contains(low, "phantom"):
		return "Phantom-TLS"
	case strings.Contains(low, "hydra"):
		if isCF {
			return "CF"
		}
		return "Hydra-16"
	case isCF:
		return "CF"
	case strings.Contains(low, "mux"):
		return "PWP-5"
	}
	switch strings.ToLower(strings.TrimSpace(cfgProfile)) {
	case "stealth":
		return "Анти-16КБ"
	case "ip-bypass":
		return "CF"
	default:
		return "PWP-5"
	}
}

func formatShortTUNError(raw string) string {
	msg := strings.TrimSpace(raw)
	if msg == "" {
		return ""
	}
	if len([]rune(msg)) <= 32 && !strings.Contains(msg, "WintunCreateAdapter") {
		return msg
	}
	low := strings.ToLower(msg)
	switch {
	case strings.Contains(low, "администратор") || strings.Contains(low, "administrator") || strings.Contains(low, "access denied") || strings.Contains(low, "uac"):
		return "Нужны права Админа (UAC)"
	case strings.Contains(low, "wintuncreateadapter") || strings.Contains(low, "cannot find the file") || strings.Contains(low, "element not found") || strings.Contains(low, "0x1f") || strings.Contains(low, "0x2"):
		return "Сбой TUN · см. Диагностику"
	case strings.Contains(low, "busy"):
		return "Адаптер TUN занят"
	default:
		return "Сбой TUN — см. Диагностику"
	}
}

func formatRatePair(bps float64) string {
	if bps <= 1024 {
		return "0 Кб/с"
	}
	kbps := bps / 1000.0
	if kbps < 1000 {
		return fmt.Sprintf("%.0f Кб/с", kbps)
	}
	return fmt.Sprintf("%.1f Мб/с", kbps/1000.0)
}

func formatBytesShort(b int64) string {
	if b < 1024 {
		return fmt.Sprintf("%d Б", b)
	}
	kb := float64(b) / 1024.0
	if kb < 1024 {
		return fmt.Sprintf("%.0f КБ", kb)
	}
	mb := kb / 1024.0
	return fmt.Sprintf("%.1f МБ", mb)
}

func multiExitBadgeSummary(st engine.StatusDTO, fallbackCode string) string {
	seen := make(map[string]struct{}, 4)
	codes := make([]string, 0, 4)
	addCode := func(raw string) {
		c := strings.ToUpper(strings.TrimSpace(raw))
		if len(c) != 2 || c == "EU" {
			return
		}
		if _, dup := seen[c]; dup {
			return
		}
		seen[c] = struct{}{}
		codes = append(codes, c)
	}
	if fb := strings.ToUpper(strings.TrimSpace(fallbackCode)); len(fb) == 2 {
		addCode(fb)
	}
	if def, ok := st.ProviderRoutes["default"]; ok {
		addCode(def.Region)
	}
	keys := make([]string, 0, len(st.ProviderRoutes))
	for k := range st.ProviderRoutes {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		addCode(st.ProviderRoutes[k].Region)
	}
	if len(codes) >= 2 {
		if len(codes) > 2 {
			return fmt.Sprintf("Multi-AI (%s · %s)", codes[0], codes[1])
		}
		return fmt.Sprintf("Multi-AI (%s · %s)", codes[0], codes[1])
	}
	return "Multi-AI"
}

func parseAddrPort(addr string, fallback int) int {
	_, portStr, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err == nil {
		if p, pErr := strconv.Atoi(portStr); pErr == nil && p > 0 && p <= 65535 {
			return p
		}
	}
	return fallback
}

func mathClamp(v, lo, hi float64) float64 {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}
