//go:build windows

package main

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	wmNull           = 0x0000
	wmDestroy        = 0x0002
	wmContextMenu    = 0x007B
	wmCommand        = 0x0111
	wmLButtonUp      = 0x0202
	wmLButtonDblClk  = 0x0203
	wmRButtonUp      = 0x0205
	wmUser           = 0x0400
	ninSelect        = 0x0400
	wmTrayCallback   = wmUser + 20
	wmAppRefreshTray = wmUser + 21

	nimAdd        = 0x00000000
	nimModify     = 0x00000001
	nimDelete     = 0x00000002
	nimSetVersion = 0x00000004

	nifMessage = 0x00000001
	nifIcon    = 0x00000002
	nifTip     = 0x00000004

	notifyIconVersion4 = 4

	mfString    = 0x00000000
	mfSeparator = 0x00000800
	mfGrayed    = 0x00000001

	tpmRightAlign  = 0x0008
	tpmBottomAlign = 0x0020
	tpmRightButton = 0x0002

	menuIDStatus  = 2000
	menuIDOpen    = 2001
	menuIDWake    = 2002
	menuIDHealMCP = 2003
	menuIDQuit    = 2004
	trayUID       = 1
	wsOverlapped  = 0x00000000
	biRGB         = 0
	dibRGBColors  = 0
	idcArrow      = 32512
)

var (
	trayUser32   = windows.NewLazySystemDLL("user32.dll")
	trayShell32  = windows.NewLazySystemDLL("shell32.dll")
	trayKernel32 = windows.NewLazySystemDLL("kernel32.dll")
	trayGdi32    = windows.NewLazySystemDLL("gdi32.dll")

	pRegisterClassExW       = trayUser32.NewProc("RegisterClassExW")
	pCreateWindowExW        = trayUser32.NewProc("CreateWindowExW")
	pDefWindowProcW         = trayUser32.NewProc("DefWindowProcW")
	pGetMessageW            = trayUser32.NewProc("GetMessageW")
	pTranslateMessage       = trayUser32.NewProc("TranslateMessage")
	pDispatchMessageW       = trayUser32.NewProc("DispatchMessageW")
	pPostMessageW           = trayUser32.NewProc("PostMessageW")
	pPostQuitMessage        = trayUser32.NewProc("PostQuitMessage")
	pCreatePopupMenu        = trayUser32.NewProc("CreatePopupMenu")
	pAppendMenuW            = trayUser32.NewProc("AppendMenuW")
	pTrackPopupMenu         = trayUser32.NewProc("TrackPopupMenu")
	pDestroyMenu            = trayUser32.NewProc("DestroyMenu")
	pSetForegroundWindow    = trayUser32.NewProc("SetForegroundWindow")
	pGetCursorPos           = trayUser32.NewProc("GetCursorPos")
	pLoadCursorW            = trayUser32.NewProc("LoadCursorW")
	pCreateIconIndirect     = trayUser32.NewProc("CreateIconIndirect")
	pDestroyIcon            = trayUser32.NewProc("DestroyIcon")
	pRegisterWindowMessageW = trayUser32.NewProc("RegisterWindowMessageW")

	pShellNotifyIconW = trayShell32.NewProc("Shell_NotifyIconW")
	pGetModuleHandleW = trayKernel32.NewProc("GetModuleHandleW")
	pCreateDIBSection = trayGdi32.NewProc("CreateDIBSection")
	pCreateBitmap     = trayGdi32.NewProc("CreateBitmap")
	pDeleteObject     = trayGdi32.NewProc("DeleteObject")
)

type winGUID struct {
	Data1 uint32
	Data2 uint16
	Data3 uint16
	Data4 [8]byte
}

type notifyIconDataW struct {
	CbSize           uint32
	HWnd             uintptr
	UID              uint32
	UFlags           uint32
	UCallbackMessage uint32
	HIcon            uintptr
	SzTip            [128]uint16
	DwState          uint32
	DwStateMask      uint32
	SzInfo           [256]uint16
	UTimeoutOrVer    uint32
	SzInfoTitle      [64]uint16
	DwInfoFlags      uint32
	GuidItem         winGUID
	HBalloonIcon     uintptr
}

type wndClassExW struct {
	CbSize        uint32
	Style         uint32
	LpfnWndProc   uintptr
	CbClsExtra    int32
	CbWndExtra    int32
	HInstance     uintptr
	HIcon         uintptr
	HCursor       uintptr
	HbrBackground uintptr
	LpszMenuName  *uint16
	LpszClassName *uint16
	HIconSm       uintptr
}

type winPoint struct {
	X int32
	Y int32
}

type winMSG struct {
	HWnd    uintptr
	Message uint32
	WParam  uintptr
	LParam  uintptr
	Time    uint32
	Pt      winPoint
}

type winIconInfo struct {
	FIcon    int32
	XHotspot uint32
	YHotspot uint32
	HbmMask  uintptr
	HbmColor uintptr
}

type winBitmapInfoHeader struct {
	BiSize          uint32
	BiWidth         int32
	BiHeight        int32
	BiPlanes        uint16
	BiBitCount      uint16
	BiCompression   uint32
	BiSizeImage     uint32
	BiXPelsPerMeter int32
	BiYPelsPerMeter int32
	BiClrUsed       uint32
	BiClrImportant  uint32
}

type pixelTrayController struct {
	appURL   string
	httpPort int
	mux      *MuxManager
	onQuit   func()

	hwnd           uintptr
	iconConnected  uintptr
	iconStandby    uintptr
	iconIdle       uintptr
	taskbarCreated uint32
	closeOnce      sync.Once
	quitOnce       sync.Once
}

var (
	activePixelTrayMu sync.RWMutex
	activePixelTray   *pixelTrayController
)

func hudProfileDir() string {
	if localAppData := strings.TrimSpace(os.Getenv("LOCALAPPDATA")); localAppData != "" {
		return filepath.Join(localAppData, "PixelTunnel", "WebUIProfile")
	}
	return filepath.Join(os.TempDir(), "PixelTunnel-WebUIProfile")
}

// BuildEdgeAppHUDArgs constructs Chromium/Edge --app kiosk-less HUD window arguments.
func BuildEdgeAppHUDArgs(appURL string) []string {
	return []string{
		"--app=" + strings.TrimSpace(appURL),
		"--user-data-dir=" + hudProfileDir(),
		"--window-size=440,680",
		"--no-first-run",
	}
}

// LaunchEdgeAppHUD opens the local web HUD in a clean Edge/Chrome --app frame (no browser tabs/chrome),
// falling back to ShellExecute open if no Chromium browser is found.
func LaunchEdgeAppHUD(appURL string) error {
	cleanURL := strings.TrimSpace(appURL)
	if cleanURL == "" {
		return fmt.Errorf("empty HUD URL")
	}
	if browser := findChromiumAppBrowser(); browser != "" {
		cmd := exec.Command(browser, BuildEdgeAppHUDArgs(cleanURL)...)
		if err := cmd.Start(); err == nil {
			return nil
		}
	}
	return windows.ShellExecute(
		0,
		windows.StringToUTF16Ptr("open"),
		windows.StringToUTF16Ptr(cleanURL),
		nil,
		nil,
		windows.SW_SHOWNORMAL,
	)
}

func findChromiumAppBrowser() string {
	candidates := []string{
		filepath.Join(os.Getenv("ProgramFiles(x86)"), "Microsoft", "Edge", "Application", "msedge.exe"),
		filepath.Join(os.Getenv("ProgramFiles"), "Microsoft", "Edge", "Application", "msedge.exe"),
		filepath.Join(os.Getenv("LOCALAPPDATA"), "Microsoft", "Edge", "Application", "msedge.exe"),
		filepath.Join(os.Getenv("ProgramFiles"), "Google", "Chrome", "Application", "chrome.exe"),
		filepath.Join(os.Getenv("ProgramFiles(x86)"), "Google", "Chrome", "Application", "chrome.exe"),
		filepath.Join(os.Getenv("LOCALAPPDATA"), "Google", "Chrome", "Application", "chrome.exe"),
	}
	for _, p := range candidates {
		if p != "" {
			if _, err := os.Stat(p); err == nil {
				return p
			}
		}
	}
	for _, name := range []string{"msedge.exe", "chrome.exe"} {
		if p, err := exec.LookPath(name); err == nil {
			return p
		}
	}
	return ""
}

// RunSystemTray displays a native Win32 notification icon with menu controls and Edge --app HUD launcher.
func RunSystemTray(ctx context.Context, uiURL string, httpPort int, mux *MuxManager, onQuit func()) error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	tc := &pixelTrayController{
		appURL:   uiURL,
		httpPort: httpPort,
		mux:      mux,
		onQuit:   onQuit,
	}
	activePixelTrayMu.Lock()
	activePixelTray = tc
	activePixelTrayMu.Unlock()
	defer func() {
		activePixelTrayMu.Lock()
		if activePixelTray == tc {
			activePixelTray = nil
		}
		activePixelTrayMu.Unlock()
	}()

	tc.iconConnected = createTrayShieldIcon(0x24, 0x8A, 0x3D) // Emerald
	tc.iconStandby = createTrayShieldIcon(0xE5, 0xA0, 0x38)   // Amber
	tc.iconIdle = createTrayShieldIcon(0x8E, 0x8E, 0x93)      // Neutral Gray
	defer func() {
		destroyTrayHIcon(tc.iconConnected)
		destroyTrayHIcon(tc.iconStandby)
		destroyTrayHIcon(tc.iconIdle)
	}()

	tcMsg, _, _ := pRegisterWindowMessageW.Call(uintptr(unsafe.Pointer(windows.StringToUTF16Ptr("TaskbarCreated"))))
	tc.taskbarCreated = uint32(tcMsg)

	hInst, _, _ := pGetModuleHandleW.Call(0)
	clsName := windows.StringToUTF16Ptr("PixelTunnelTrayWndClass")
	hCursor, _, _ := pLoadCursorW.Call(0, idcArrow)

	wc := wndClassExW{
		CbSize:        uint32(unsafe.Sizeof(wndClassExW{})),
		LpfnWndProc:   syscall.NewCallback(pixelTrayWndProc),
		HInstance:     hInst,
		HIcon:         tc.iconIdle,
		HCursor:       hCursor,
		LpszClassName: clsName,
		HIconSm:       tc.iconIdle,
	}
	_, _, _ = pRegisterClassExW.Call(uintptr(unsafe.Pointer(&wc)))

	hwnd, _, err := pCreateWindowExW.Call(
		0,
		uintptr(unsafe.Pointer(clsName)),
		uintptr(unsafe.Pointer(windows.StringToUTF16Ptr("PixelTunnel"))),
		wsOverlapped,
		0, 0, 0, 0,
		0, 0, hInst, 0,
	)
	if hwnd == 0 {
		return err
	}
	tc.hwnd = hwnd
	tc.updateTrayIcon(nimAdd)

	stopTicker := make(chan struct{})
	defer close(stopTicker)
	go func() {
		t := time.NewTicker(1 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-stopTicker:
				return
			case <-ctx.Done():
				_, _, _ = pPostMessageW.Call(hwnd, wmDestroy, 0, 0)
				return
			case <-t.C:
				_, _, _ = pPostMessageW.Call(hwnd, wmAppRefreshTray, 0, 0)
			}
		}
	}()

	var msg winMSG
	for {
		r, _, _ := pGetMessageW.Call(uintptr(unsafe.Pointer(&msg)), 0, 0, 0)
		if int32(r) <= 0 {
			break
		}
		_, _, _ = pTranslateMessage.Call(uintptr(unsafe.Pointer(&msg)))
		_, _, _ = pDispatchMessageW.Call(uintptr(unsafe.Pointer(&msg)))
	}

	tc.removeTrayIcon()
	return nil
}

func pixelTrayWndProc(hwnd uintptr, msg uint32, wParam, lParam uintptr) uintptr {
	activePixelTrayMu.RLock()
	tc := activePixelTray
	activePixelTrayMu.RUnlock()

	if tc != nil && tc.taskbarCreated != 0 && msg == tc.taskbarCreated {
		tc.updateTrayIcon(nimAdd)
		return 0
	}

	switch msg {
	case wmTrayCallback:
		event := uint32(lParam & 0xFFFF)
		switch event {
		case wmLButtonUp, wmLButtonDblClk, ninSelect:
			if tc != nil {
				go func() { _ = LaunchEdgeAppHUD(tc.appURL) }()
			}
		case wmRButtonUp, wmContextMenu:
			if tc != nil {
				tc.showContextMenu(hwnd)
			}
		}
		return 0

	case wmAppRefreshTray:
		if tc != nil {
			tc.updateTrayIcon(nimModify)
		}
		return 0

	case wmCommand:
		if tc != nil {
			tc.handleMenuCommand(uint16(wParam & 0xFFFF))
		}
		return 0

	case wmDestroy:
		if tc != nil {
			tc.removeTrayIcon()
		}
		_, _, _ = pPostQuitMessage.Call(0)
		return 0
	}

	r, _, _ := pDefWindowProcW.Call(hwnd, uintptr(msg), wParam, lParam)
	return r
}

func (tc *pixelTrayController) updateTrayIcon(action uint32) {
	icon := tc.iconIdle
	tip := fmt.Sprintf("PixelTunnel %s: Disconnected", EngineVersion)
	if tc.mux != nil {
		snap := tc.mux.Snapshot()
		if snap.Connected {
			icon = tc.iconConnected
			proto := snap.Protocol
			if proto == "" {
				proto = "connected"
			}
			node := snap.ActiveNode
			if node == "" {
				node = "auto"
			}
			tip = fmt.Sprintf("PixelTunnel %s: %s (%s)", EngineVersion, node, proto)
		} else if snap.StandbyReady {
			icon = tc.iconStandby
			tip = fmt.Sprintf("PixelTunnel %s: Standby Ready", EngineVersion)
		}
	}

	var nid notifyIconDataW
	nid.CbSize = uint32(unsafe.Sizeof(nid))
	nid.HWnd = tc.hwnd
	nid.UID = trayUID
	nid.UFlags = nifMessage | nifIcon | nifTip
	nid.UCallbackMessage = wmTrayCallback
	nid.HIcon = icon
	copyPixelTipUTF16(&nid.SzTip, tip)

	_, _, _ = pShellNotifyIconW.Call(uintptr(action), uintptr(unsafe.Pointer(&nid)))
	if action == nimAdd {
		nid.UTimeoutOrVer = notifyIconVersion4
		_, _, _ = pShellNotifyIconW.Call(nimSetVersion, uintptr(unsafe.Pointer(&nid)))
	}
}

func (tc *pixelTrayController) removeTrayIcon() {
	tc.closeOnce.Do(func() {
		var nid notifyIconDataW
		nid.CbSize = uint32(unsafe.Sizeof(nid))
		nid.HWnd = tc.hwnd
		nid.UID = trayUID
		_, _, _ = pShellNotifyIconW.Call(nimDelete, uintptr(unsafe.Pointer(&nid)))
	})
}

func (tc *pixelTrayController) showContextMenu(hwnd uintptr) {
	hMenu, _, _ := pCreatePopupMenu.Call()
	if hMenu == 0 {
		return
	}
	defer func() { _, _, _ = pDestroyMenu.Call(hMenu) }()

	statusLine := fmt.Sprintf("PixelTunnel %s — Offline", EngineVersion)
	if tc.mux != nil {
		snap := tc.mux.Snapshot()
		if snap.Connected {
			statusLine = fmt.Sprintf("PixelTunnel %s — %s (%s, %d streams)", EngineVersion, snap.ActiveNode, snap.Protocol, snap.MuxStreams)
		} else if snap.StandbyReady {
			statusLine = fmt.Sprintf("PixelTunnel %s — Standby Ready (%s)", EngineVersion, snap.StandbyNode)
		}
	}

	appendPixelMenuItem(hMenu, mfString|mfGrayed, menuIDStatus, statusLine)
	appendPixelMenuItem(hMenu, mfString, menuIDOpen, "Open Control HUD")
	appendPixelMenuItem(hMenu, mfSeparator, 0, "")
	appendPixelMenuItem(hMenu, mfString, menuIDWake, "Instant Wake / Switch Node")
	appendPixelMenuItem(hMenu, mfString, menuIDHealMCP, "Heal IDE MCP Configs")
	appendPixelMenuItem(hMenu, mfSeparator, 0, "")
	appendPixelMenuItem(hMenu, mfString, menuIDQuit, "Quit PixelTunnel")

	var pt winPoint
	_, _, _ = pGetCursorPos.Call(uintptr(unsafe.Pointer(&pt)))
	_, _, _ = pSetForegroundWindow.Call(hwnd)
	_, _, _ = pTrackPopupMenu.Call(
		hMenu,
		tpmRightAlign|tpmBottomAlign|tpmRightButton,
		uintptr(pt.X),
		uintptr(pt.Y),
		0,
		hwnd,
		0,
	)
	_, _, _ = pPostMessageW.Call(hwnd, wmNull, 0, 0)
}

func appendPixelMenuItem(hMenu uintptr, flags, id uintptr, label string) {
	var ptr uintptr
	if label != "" {
		ptr = uintptr(unsafe.Pointer(windows.StringToUTF16Ptr(label)))
	}
	_, _, _ = pAppendMenuW.Call(hMenu, flags, id, ptr)
}

func (tc *pixelTrayController) handleMenuCommand(id uint16) {
	switch id {
	case menuIDOpen:
		go func() { _ = LaunchEdgeAppHUD(tc.appURL) }()
	case menuIDWake:
		if tc.mux != nil {
			go tc.mux.TriggerInstantWake("tray_manual")
		}
	case menuIDHealMCP:
		if tc.httpPort > 0 {
			go HealMCPConfigs(tc.httpPort)
		}
	case menuIDQuit:
		tc.quitOnce.Do(func() {
			if tc.onQuit != nil {
				tc.onQuit()
			}
			_, _, _ = pPostMessageW.Call(tc.hwnd, wmDestroy, 0, 0)
		})
	}
}

func copyPixelTipUTF16(dst *[128]uint16, s string) {
	u := windows.StringToUTF16(s)
	if len(u) > len(*dst) {
		copy(dst[:len(*dst)-1], u[:len(*dst)-1])
		dst[len(*dst)-1] = 0
		return
	}
	copy(dst[:], u)
}

func createTrayShieldIcon(rCol, gCol, bCol byte) uintptr {
	const w, h = 32, 32
	bi := winBitmapInfoHeader{
		BiSize:        uint32(unsafe.Sizeof(winBitmapInfoHeader{})),
		BiWidth:       w,
		BiHeight:      -h,
		BiPlanes:      1,
		BiBitCount:    32,
		BiCompression: biRGB,
	}
	var bits unsafe.Pointer
	hColor, _, _ := pCreateDIBSection.Call(0, uintptr(unsafe.Pointer(&bi)), dibRGBColors, uintptr(unsafe.Pointer(&bits)), 0, 0)
	if hColor == 0 || bits == nil {
		return 0
	}
	defer func() { _, _, _ = pDeleteObject.Call(hColor) }()

	hMask, _, _ := pCreateBitmap.Call(w, h, 1, 1, 0)
	if hMask == 0 {
		return 0
	}
	defer func() { _, _, _ = pDeleteObject.Call(hMask) }()

	pixels := unsafe.Slice((*byte)(bits), w*h*4)
	for y := 0; y < h; y++ {
		for x := 0; x < w; x++ {
			off := (y*w + x) * 4
			nx := float64(x) - 15.5
			if nx < 0 {
				nx = -nx
			}
			halfWidth := 11.5
			if y < 4 {
				halfWidth = 6.0 + float64(y)*1.3
			} else if y > 17 {
				t := float64(y-17) / 13.0
				halfWidth = 11.5 * (1.0 - t*t)
			}
			inShield := y >= 2 && y <= 29 && nx <= halfWidth
			if !inShield {
				continue
			}

			isBorder := y <= 3 || y >= 28 || nx >= halfWidth-2.0
			isCore := nx <= 4.0 && y >= 11 && y <= 19
			if isBorder || isCore {
				pixels[off+0] = bCol
				pixels[off+1] = gCol
				pixels[off+2] = rCol
				pixels[off+3] = 255
			} else {
				pixels[off+0] = 0x26
				pixels[off+1] = 0x18
				pixels[off+2] = 0x12
				pixels[off+3] = 245
			}
		}
	}

	ii := winIconInfo{
		FIcon:    1,
		HbmMask:  hMask,
		HbmColor: hColor,
	}
	hIcon, _, _ := pCreateIconIndirect.Call(uintptr(unsafe.Pointer(&ii)))
	return hIcon
}

func destroyTrayHIcon(h uintptr) {
	if h != 0 {
		_, _, _ = pDestroyIcon.Call(h)
	}
}
