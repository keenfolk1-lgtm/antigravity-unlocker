//go:build windows

package ui

import (
	"errors"
	"fmt"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf16"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

var (
	user32   = windows.NewLazySystemDLL("user32.dll")
	gdi32    = windows.NewLazySystemDLL("gdi32.dll")
	kernel32 = windows.NewLazySystemDLL("kernel32.dll")
	shell32  = windows.NewLazySystemDLL("shell32.dll")
	dwmapi   = windows.NewLazySystemDLL("dwmapi.dll")
	ole32    = windows.NewLazySystemDLL("ole32.dll")

	procRegisterClassExW            = user32.NewProc("RegisterClassExW")
	procCreateWindowExW             = user32.NewProc("CreateWindowExW")
	procDefWindowProcW              = user32.NewProc("DefWindowProcW")
	procGetMessageW                 = user32.NewProc("GetMessageW")
	procTranslateMessage            = user32.NewProc("TranslateMessage")
	procDispatchMessageW            = user32.NewProc("DispatchMessageW")
	procPostQuitMessage             = user32.NewProc("PostQuitMessage")
	procShowWindow                  = user32.NewProc("ShowWindow")
	procUpdateWindow                = user32.NewProc("UpdateWindow")
	procInvalidateRect              = user32.NewProc("InvalidateRect")
	procBeginPaint                  = user32.NewProc("BeginPaint")
	procEndPaint                    = user32.NewProc("EndPaint")
	procGetClientRect               = user32.NewProc("GetClientRect")
	procAdjustWindowRectEx          = user32.NewProc("AdjustWindowRectEx")
	procAdjustWindowRectExForDpi    = user32.NewProc("AdjustWindowRectExForDpi")
	procGetDpiForWindow             = user32.NewProc("GetDpiForWindow")
	procGetSystemMetrics            = user32.NewProc("GetSystemMetrics")
	procLoadImageW                  = user32.NewProc("LoadImageW")
	procLoadIconW                   = user32.NewProc("LoadIconW")
	procLoadCursorW                 = user32.NewProc("LoadCursorW")
	procSetCursor                   = user32.NewProc("SetCursor")
	procDestroyIcon                 = user32.NewProc("DestroyIcon")
	procSendMessageW                = user32.NewProc("SendMessageW")
	procPostMessageW                = user32.NewProc("PostMessageW")
	procSetForegroundWindow         = user32.NewProc("SetForegroundWindow")
	procCreatePopupMenu             = user32.NewProc("CreatePopupMenu")
	procAppendMenuW                 = user32.NewProc("AppendMenuW")
	procTrackPopupMenu              = user32.NewProc("TrackPopupMenu")
	procDestroyMenu                 = user32.NewProc("DestroyMenu")
	procGetCursorPos                = user32.NewProc("GetCursorPos")
	procDestroyWindow               = user32.NewProc("DestroyWindow")
	procSetTimer                    = user32.NewProc("SetTimer")
	procKillTimer                   = user32.NewProc("KillTimer")
	procTrackMouseEvent             = user32.NewProc("TrackMouseEvent")
	procDrawTextW                   = user32.NewProc("DrawTextW")
	procSetProcessDpiAwarenessCtx   = user32.NewProc("SetProcessDpiAwarenessContext")
	procIsWindowVisible             = user32.NewProc("IsWindowVisible")
	procIsIconic                    = user32.NewProc("IsIconic")
	procSetWindowPos                = user32.NewProc("SetWindowPos")
	procMoveWindow                  = user32.NewProc("MoveWindow")
	procGetWindowTextW              = user32.NewProc("GetWindowTextW")
	procSetWindowTextW              = user32.NewProc("SetWindowTextW")
	procSetFocus                    = user32.NewProc("SetFocus")
	procOpenClipboard               = user32.NewProc("OpenClipboard")
	procEmptyClipboard              = user32.NewProc("EmptyClipboard")
	procSetClipboardData            = user32.NewProc("SetClipboardData")
	procCloseClipboard              = user32.NewProc("CloseClipboard")
	procScreenToClient              = user32.NewProc("ScreenToClient")
	procRegisterWindowMessageW      = user32.NewProc("RegisterWindowMessageW")
	procFindWindowW                 = user32.NewProc("FindWindowW")
	procChangeWindowMessageFilterEx = user32.NewProc("ChangeWindowMessageFilterEx")
	procGetWindowThreadProcessId    = user32.NewProc("GetWindowThreadProcessId")
	procMessageBoxW                 = user32.NewProc("MessageBoxW")

	procCreateCompatibleDC = gdi32.NewProc("CreateCompatibleDC")
	procDeleteDC           = gdi32.NewProc("DeleteDC")
	procSelectObject       = gdi32.NewProc("SelectObject")
	procDeleteObject       = gdi32.NewProc("DeleteObject")
	procCreateDIBSection   = gdi32.NewProc("CreateDIBSection")
	procBitBlt             = gdi32.NewProc("BitBlt")
	procGdiFlush           = gdi32.NewProc("GdiFlush")
	procSetBkMode          = gdi32.NewProc("SetBkMode")
	procSetBkColor         = gdi32.NewProc("SetBkColor")
	procSetTextColor       = gdi32.NewProc("SetTextColor")
	procCreateFontW        = gdi32.NewProc("CreateFontW")
	procCreateSolidBrush   = gdi32.NewProc("CreateSolidBrush")

	procGetModuleHandleW     = kernel32.NewProc("GetModuleHandleW")
	procCreateMutexW         = kernel32.NewProc("CreateMutexW")
	procGlobalAlloc          = kernel32.NewProc("GlobalAlloc")
	procGlobalFree           = kernel32.NewProc("GlobalFree")
	procGlobalLock           = kernel32.NewProc("GlobalLock")
	procGlobalUnlock         = kernel32.NewProc("GlobalUnlock")
	procRtlMoveMemory        = kernel32.NewProc("RtlMoveMemory")
	procGetSystemPowerStatus = kernel32.NewProc("GetSystemPowerStatus")
	procShellNotifyIconW     = shell32.NewProc("Shell_NotifyIconW")
	procShellExecuteW        = shell32.NewProc("ShellExecuteW")
	procDwmSetWindowAttr     = dwmapi.NewProc("DwmSetWindowAttribute")
	procCoInitializeEx       = ole32.NewProc("CoInitializeEx")
	procCoUninitialize       = ole32.NewProc("CoUninitialize")
)

const (
	singleInstanceMutexName = `Local\PixelTunnelV4_SingleInstance`
	windowClassName         = "PixelTunnelV4NativeWindow"

	csVRedraw = 0x0001
	csHRedraw = 0x0002
	csDblClks = 0x0008

	wsPopup       = 0x80000000
	wsOverlapped  = 0x00000000
	wsCaption     = 0x00C00000
	wsSysMenu     = 0x00080000
	wsMinimizeBox = 0x00020000
	wsMainStyle   = wsPopup | wsSysMenu | wsMinimizeBox
	wsChild       = 0x40000000
	esAutoHScroll = 0x0080

	swHide     = 0
	swShow     = 5
	swMinimize = 6
	swRestore  = 9

	wmNull           = 0x0000
	wmCreate         = 0x0001
	wmDestroy        = 0x0002
	wmSize           = 0x0005
	wmActivate       = 0x0006
	wmPaint          = 0x000F
	wmClose          = 0x0010
	wmEraseBkgnd     = 0x0014
	wmSetCursor      = 0x0020
	wmSetFont        = 0x0030
	wmSetIcon        = 0x0080
	wmNcCreate       = 0x0081
	wmNcHitTest      = 0x0084
	wmKeyDown        = 0x0100
	wmCommand        = 0x0111
	wmTimer          = 0x0113
	wmCtlColorEdit   = 0x0133
	wmMouseMove      = 0x0200
	wmLButtonUp      = 0x0202
	wmLButtonDbl     = 0x0203
	wmRButtonUp      = 0x0205
	wmPowerBroadcast = 0x0218
	wmMouseLeave     = 0x02A3
	wmDpiChanged     = 0x02E0

	pbtApmPowerStatusChange = 0x000A
	pbtApmResumeAutomatic   = 0x0012
	pbtApmResumeSuspend     = 0x0007
	emSetCueBanner          = 0x1501
	wmAppTray               = 0x8001
	wmAppSyncUI             = 0x8002
	wmAppOpenURL            = 0x8003
	wmAppWake               = 0x8004
	wmAppClearEdit          = 0x8005
	wmAppReplace            = 0x8006

	mbOK            = 0x00000000
	mbIconWarning   = 0x00000030
	mbSetForeground = 0x00010000

	msgfltAllow             = 1
	coinitApartmentThreaded = 0x2
	coinitDisableOLE1DDE    = 0x4

	vkReturn = 0x0D
	vkEscape = 0x1B

	gmemMoveable = 0x0002
	cfUnicode    = 13

	timerPollID      = 1
	timerAnimID      = 2
	timerTrayWatchID = 3

	iconSmall = 0
	iconBig   = 1
	imageIcon = 1

	lrDefaultSize = 0x0040
	lrShared      = 0x8000

	idcArrow       = 32512
	idcHand        = 32649
	idiApplication = 32512

	smCxScreen = 0
	smCyScreen = 1
	smCxSmIcon = 49
	smCySmIcon = 50

	tmeLeave = 0x00000002

	dibRGBColors = 0
	srcCopy      = 0x00CC0020
	transparent  = 1

	dtLeft        = 0x00000000
	dtCenter      = 0x00000001
	dtRight       = 0x00000002
	dtVCenter     = 0x00000004
	dtWordBreak   = 0x00000010
	dtSingleLine  = 0x00000020
	dtNoPrefix    = 0x00000800
	dtEndEllipsis = 0x00008000

	fwNormal          = 400
	fwSemiBold        = 600
	fwBold            = 700
	clearTypeQ        = 5
	clearTypeNaturalQ = 6
	defaultCS         = 1

	nimAdd    = 0x00000000
	nimModify = 0x00000001
	nimDelete = 0x00000002

	nifMessage = 0x00000001
	nifIcon    = 0x00000002
	nifTip     = 0x00000004

	mfString    = 0x00000000
	mfSeparator = 0x00000800
	tpmBottomAl = 0x0020
	tpmRightAl  = 0x0008

	menuShowID         = 1001
	menuToggleID       = 1002
	menuExitID         = 1003
	menuRestartIDEID   = 1004
	menuRestartCodexID = 1005

	elevatedTUNLaunchParams      = "-mode=tun -connect -replace"
	elevatedSmartTUNLaunchParams = "-mode=smart-tun -connect -replace"
	elevatedFullTUNLaunchParams  = "-mode=full-tun -connect -replace"
	trayRestartIDELabel          = "Перезапустить Antigravity в туннеле"
	trayRestartCodexLabel        = "Перезапустить Codex в туннеле"

	dwmUseImmersiveDarkMode   = 20
	dwmWindowCornerPreference = 33
	dwmwcpRound               = 2
	htClient                  = 1
	htCaption                 = 2
	swpNoMove                 = 0x0002
	swpNoZOrder               = 0x0004
	swpNoActivate             = 0x0010
)

var (
	emptyUTF16 [1]uint16
	asciiUTF16 [128][2]uint16

	singleInstanceMu     sync.Mutex
	singleInstanceHandle uintptr
	activeWindowHwnd     atomic.Uintptr
)

func init() {
	for i := 1; i < len(asciiUTF16); i++ {
		asciiUTF16[i][0] = uint16(i)
		asciiUTF16[i][1] = 0
	}
}

// safeUTF16Ptr converts s to a NUL-terminated UTF-16 pointer, sanitizing embedded NUL bytes
// and guaranteeing a non-nil pointer.
func safeUTF16Ptr(s string) *uint16 {
	if s == "" {
		return &emptyUTF16[0]
	}
	if strings.IndexByte(s, 0) >= 0 {
		s = strings.ReplaceAll(s, "\x00", "")
		if s == "" {
			return &emptyUTF16[0]
		}
	}
	p, err := windows.UTF16PtrFromString(s)
	if err != nil || p == nil {
		return &emptyUTF16[0]
	}
	return p
}

// SingleInstanceOptions configures single-instance mutex acquisition and old-instance handoff.
type SingleInstanceOptions struct {
	Wait            time.Duration
	WakeExisting    bool
	ReplaceExisting bool
	Silent          bool
}

// AcquireSingleInstanceForLaunch acquires the single-instance mutex for application startup.
// When replaceMode is true or an existing instance is running from a different executable path,
// it asks the old instance to exit cleanly (with a verified TerminateProcess fallback) and takes over.
func AcquireSingleInstanceForLaunch(replaceMode bool) (func(), bool, error) {
	return AcquireSingleInstanceWithConfig(SingleInstanceOptions{
		WakeExisting:    true,
		ReplaceExisting: replaceMode,
	})
}

// AcquireSingleInstanceWithConfig tries to acquire the single-instance mutex using opts.
// Case A (same executable and !ReplaceExisting): wakes the existing window and returns (nil, false, nil).
// Case B (different executable or ReplaceExisting): asks the old instance to exit, waits up to 6s,
// falls back to verified TerminateProcess after 3.5s, and surfaces an elevated-instance prompt on access denied.
func AcquireSingleInstanceWithConfig(opts SingleInstanceOptions) (func(), bool, error) {
	if hasSingleInstanceHandle() {
		return ReleaseSingleInstance, true, nil
	}

	namePtr := safeUTF16Ptr(singleInstanceMutexName)
	acquired, alreadyRunning, mutexAccessDenied, err := tryCreateSingleInstanceMutex(namePtr)
	if acquired {
		return ReleaseSingleInstance, true, nil
	}
	if !alreadyRunning {
		if err != nil && err != windows.ERROR_SUCCESS {
			LogFatalError("CreateMutexW", err)
		}
		return ReleaseSingleInstance, true, nil
	}

	currentExe, _ := os.Executable()
	hwnd, pid, existingExe, inspectErr := inspectExistingInstance()

	if !shouldReplaceExistingInstance(currentExe, existingExe, opts.ReplaceExisting) {
		if opts.Wait > 0 {
			deadline := time.Now().Add(opts.Wait)
			for time.Now().Before(deadline) {
				time.Sleep(100 * time.Millisecond)
				if acq, stillRunning, _, pollErr := tryCreateSingleInstanceMutex(namePtr); acq {
					return ReleaseSingleInstance, true, nil
				} else if !stillRunning {
					if pollErr != nil && pollErr != windows.ERROR_SUCCESS {
						LogFatalError("CreateMutexW", pollErr)
					}
					return ReleaseSingleInstance, true, nil
				}
			}
		}
		if opts.WakeExisting {
			if hwnd != 0 {
				procPostMessageW.Call(hwnd, wmAppWake, 0, 0)
			} else {
				wakeExistingInstance()
			}
		}
		return nil, false, nil
	}

	// Case B: replace existing instance (different exe path or explicit replaceMode).
	const (
		defaultReplaceTimeout = 6 * time.Second
		terminateAfter        = 3500 * time.Millisecond
	)
	totalTimeout := defaultReplaceTimeout
	if opts.Wait > totalTimeout {
		totalTimeout = opts.Wait
	}

	var lastSignaledHwnd uintptr
	if hwnd != 0 && pid != uint32(os.Getpid()) {
		postReplaceQuitMessages(hwnd)
		lastSignaledHwnd = hwnd
	}

	start := time.Now()
	deadline := start.Add(totalTimeout)
	terminateAttempted := false

	for {
		time.Sleep(100 * time.Millisecond)

		if acq, stillRunning, accessDenied, pollErr := tryCreateSingleInstanceMutex(namePtr); acq {
			return ReleaseSingleInstance, true, nil
		} else if !stillRunning {
			if pollErr != nil && pollErr != windows.ERROR_SUCCESS {
				LogFatalError("CreateMutexW", pollErr)
			}
			return ReleaseSingleInstance, true, nil
		} else if accessDenied {
			mutexAccessDenied = true
		}

		if curHwnd, curPid, curExe, curErr := inspectExistingInstance(); curHwnd != 0 {
			hwnd, pid, existingExe, inspectErr = curHwnd, curPid, curExe, curErr
			if curHwnd != lastSignaledHwnd && curPid != uint32(os.Getpid()) {
				postReplaceQuitMessages(curHwnd)
				lastSignaledHwnd = curHwnd
			}
		}

		if !terminateAttempted && time.Since(start) >= terminateAfter {
			terminateAttempted = true
			if pid != 0 && pid != uint32(os.Getpid()) && isPixelTunnelExePath(existingExe) {
				hProc, openErr := windows.OpenProcess(windows.PROCESS_TERMINATE|windows.SYNCHRONIZE, false, pid)
				if openErr != nil {
					if errors.Is(openErr, windows.ERROR_ACCESS_DENIED) {
						return nil, false, elevatedInstanceError(opts, pid, openErr)
					}
				} else {
					termErr := windows.TerminateProcess(hProc, 0)
					if termErr == nil {
						_, _ = windows.WaitForSingleObject(hProc, 2000)
					}
					_ = windows.CloseHandle(hProc)
					if errors.Is(termErr, windows.ERROR_ACCESS_DENIED) {
						return nil, false, elevatedInstanceError(opts, pid, termErr)
					}
					if acq, _, _, _ := tryCreateSingleInstanceMutex(namePtr); acq {
						return ReleaseSingleInstance, true, nil
					}
				}
			} else if errors.Is(inspectErr, windows.ERROR_ACCESS_DENIED) || mutexAccessDenied {
				return nil, false, elevatedInstanceError(opts, pid, inspectErr)
			}
		}

		if !time.Now().Before(deadline) {
			break
		}
	}

	if errors.Is(inspectErr, windows.ERROR_ACCESS_DENIED) || mutexAccessDenied {
		return nil, false, elevatedInstanceError(opts, pid, inspectErr)
	}
	return nil, false, fmt.Errorf("existing PixelTunnel instance did not exit within %s", totalTimeout)
}

func elevatedInstanceError(opts SingleInstanceOptions, pid uint32, cause error) error {
	if !opts.Silent {
		showElevatedInstancePrompt()
	}
	if pid != 0 && cause != nil {
		return fmt.Errorf("running elevated PixelTunnel instance (pid %d) must be closed before relaunch: %w", pid, cause)
	}
	if cause != nil {
		return fmt.Errorf("running elevated PixelTunnel instance must be closed before relaunch: %w", cause)
	}
	return fmt.Errorf("running elevated PixelTunnel instance must be closed before relaunch")
}

func tryCreateSingleInstanceMutex(namePtr *uint16) (acquired bool, alreadyRunning bool, accessDenied bool, err error) {
	h, _, callErr := procCreateMutexW.Call(0, 0, uintptr(unsafe.Pointer(namePtr)))
	runtime.KeepAlive(namePtr)

	if h != 0 && callErr != windows.ERROR_ALREADY_EXISTS {
		singleInstanceMu.Lock()
		if singleInstanceHandle == 0 {
			singleInstanceHandle = h
			singleInstanceMu.Unlock()
			return true, false, false, nil
		}
		singleInstanceMu.Unlock()
		_ = windows.CloseHandle(windows.Handle(h))
		return true, false, false, nil
	}

	if h != 0 && callErr == windows.ERROR_ALREADY_EXISTS {
		_ = windows.CloseHandle(windows.Handle(h))
		return false, true, false, nil
	}
	if h == 0 && callErr == windows.ERROR_ACCESS_DENIED {
		return false, true, true, nil
	}
	if h != 0 {
		_ = windows.CloseHandle(windows.Handle(h))
	}
	return false, false, false, callErr
}

func inspectExistingInstance() (hwnd uintptr, pid uint32, exePath string, err error) {
	cls := safeUTF16Ptr(windowClassName)
	hwnd, _, _ = procFindWindowW.Call(uintptr(unsafe.Pointer(cls)), 0)
	runtime.KeepAlive(cls)
	if hwnd == 0 {
		return 0, 0, "", nil
	}
	procGetWindowThreadProcessId.Call(hwnd, uintptr(unsafe.Pointer(&pid)))
	if pid == 0 {
		return hwnd, 0, "", nil
	}
	exePath, err = queryProcessExePath(pid)
	return hwnd, pid, exePath, err
}

func queryProcessExePath(pid uint32) (string, error) {
	if pid == 0 {
		return "", nil
	}
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return "", err
	}
	defer windows.CloseHandle(h)

	buf := make([]uint16, 1024)
	size := uint32(len(buf))
	if err := windows.QueryFullProcessImageName(h, 0, &buf[0], &size); err != nil {
		return "", err
	}
	return windows.UTF16ToString(buf[:size]), nil
}

func postReplaceQuitMessages(hwnd uintptr) {
	if hwnd == 0 {
		return
	}
	procPostMessageW.Call(hwnd, wmAppReplace, 0, 0)
	// Backward compatibility with v4.2.0-v4.2.4 instances that do not handle wmAppReplace (0x8006).
	procPostMessageW.Call(hwnd, wmCommand, menuExitID, 0)
}

func showElevatedInstancePrompt() {
	titlePtr := safeUTF16Ptr("PixelTunnel")
	textPtr := safeUTF16Ptr(
		"Уже запущен экземпляр PixelTunnel с правами Администратора.\n" +
			"Закройте его через иконку в трее (Выход) и повторите запуск.\n\n" +
			"An elevated PixelTunnel instance is already running. Please exit it from the system tray and retry.",
	)
	procMessageBoxW.Call(0, uintptr(unsafe.Pointer(textPtr)), uintptr(unsafe.Pointer(titlePtr)), mbOK|mbIconWarning|mbSetForeground)
	runtime.KeepAlive(textPtr)
	runtime.KeepAlive(titlePtr)
}

func normalizeExecutablePath(p string) string {
	p = strings.TrimSpace(p)
	if p == "" {
		return ""
	}
	if resolved, err := filepath.EvalSymlinks(p); err == nil && resolved != "" {
		p = resolved
	}
	return filepath.Clean(p)
}

func shouldReplaceExistingInstance(currentPath, existingPath string, replaceMode bool) bool {
	if replaceMode {
		return true
	}
	cur := normalizeExecutablePath(currentPath)
	ext := normalizeExecutablePath(existingPath)
	if cur == "" || ext == "" {
		return false
	}
	return !strings.EqualFold(cur, ext)
}

func isPixelTunnelExePath(exePath string) bool {
	p := strings.TrimSpace(exePath)
	if p == "" {
		return false
	}
	base := strings.ToLower(filepath.Base(p))
	if strings.HasSuffix(base, ".exe.old") {
		base = strings.TrimSuffix(base, ".old")
	}
	if !strings.HasSuffix(base, ".exe") {
		return false
	}
	stem := strings.TrimSuffix(base, ".exe")
	return strings.HasPrefix(stem, "pixeltunnel") || strings.HasPrefix(stem, "antigravity-unlocker")
}

// AcquireSingleInstance creates the per-session single-instance mutex immediately.
// If another instance is already running, it wakes the existing window and returns false.
func AcquireSingleInstance() bool {
	return AcquireSingleInstanceWithWait(0)
}

// AcquireSingleInstanceWithWait tries to acquire the single-instance mutex, retrying up to wait
// when handing off from a non-elevated instance during UAC elevation, and wakes any existing window.
func AcquireSingleInstanceWithWait(wait time.Duration) bool {
	return AcquireSingleInstanceWithOptions(wait, true)
}

// AcquireSingleInstanceWithOptions tries to acquire the single-instance mutex, retrying up to wait.
// If another instance already owns the mutex, it wakes the existing window only when wakeExisting is true.
func AcquireSingleInstanceWithOptions(wait time.Duration, wakeExisting bool) bool {
	if hasSingleInstanceHandle() {
		return true
	}

	namePtr := safeUTF16Ptr(singleInstanceMutexName)
	deadline := time.Now().Add(wait)
	for {
		acquired, alreadyRunning, _, err := tryCreateSingleInstanceMutex(namePtr)
		if acquired {
			return true
		}
		if !alreadyRunning {
			// Unexpected failure (e.g. restricted sandbox); fail open rather than blocking launch.
			if err != nil && err != windows.ERROR_SUCCESS {
				LogFatalError("CreateMutexW", err)
			}
			return true
		}

		if wait > 0 && time.Now().Before(deadline) {
			time.Sleep(100 * time.Millisecond)
			continue
		}
		if wakeExisting {
			wakeExistingInstance()
		}
		return false
	}
}

// ReleaseSingleInstance closes the single-instance mutex handle held by this process.
func ReleaseSingleInstance() {
	singleInstanceMu.Lock()
	h := singleInstanceHandle
	singleInstanceHandle = 0
	singleInstanceMu.Unlock()
	if h != 0 {
		_ = windows.CloseHandle(windows.Handle(h))
	}
}

func hasSingleInstanceHandle() bool {
	singleInstanceMu.Lock()
	ok := singleInstanceHandle != 0
	singleInstanceMu.Unlock()
	return ok
}

func wakeExistingInstance() {
	cls := safeUTF16Ptr(windowClassName)
	existing, _, _ := procFindWindowW.Call(uintptr(unsafe.Pointer(cls)), 0)
	runtime.KeepAlive(cls)
	if existing != 0 {
		procPostMessageW.Call(existing, wmAppWake, 0, 0)
	}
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

type rectWin struct {
	Left, Top, Right, Bottom int32
}

type pointWin struct {
	X, Y int32
}

type msgWin struct {
	Hwnd    uintptr
	Message uint32
	WParam  uintptr
	LParam  uintptr
	Time    uint32
	Pt      pointWin
}

type paintStruct struct {
	Hdc        uintptr
	FErase     int32
	RcPaint    rectWin
	FRestore   int32
	FIncUpdate int32
	RgbRes     [32]byte
}

type bitmapInfoHeader struct {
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

type bitmapInfo struct {
	BmiHeader bitmapInfoHeader
	BmiColors [1]uint32
}

type trackMouseEventStruct struct {
	CbSize      uint32
	DwFlags     uint32
	HwndTrack   uintptr
	DwHoverTime uint32
}

type guidWin struct {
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
	UVersion         uint32
	SzInfoTitle      [64]uint16
	DwInfoFlags      uint32
	GuidItem         guidWin
	HBalloonIcon     uintptr
}

type winSystemPowerStatus struct {
	ACLineStatus        byte
	BatteryFlag         byte
	BatteryLifePercent  byte
	SystemStatusFlag    byte
	BatteryLifeTime     uint32
	BatteryFullLifeTime uint32
}

func winIsOnBatteryPower() bool {
	var s winSystemPowerStatus
	r1, _, _ := procGetSystemPowerStatus.Call(uintptr(unsafe.Pointer(&s)))
	runtime.KeepAlive(&s)
	if r1 == 0 {
		return false
	}
	return s.SystemStatusFlag == 1 || s.ACLineStatus == 0
}

type nativeWindow struct {
	backend          Backend
	opts             RunOptions
	ctrl             *Controller
	hwnd             atomic.Uintptr
	dirty            atomic.Bool
	hInst            uintptr
	iconBig          uintptr
	iconSmall        uintptr
	curArrow         uintptr
	curHand          uintptr
	overClickable    bool
	trackingMouse    bool
	quitting         bool
	inactive         bool
	onBattery        bool
	animInterval     uint32
	trayAdded        bool
	trayWatchOn      bool
	trayPromoted     atomic.Bool
	lastTrayTip      string
	wmTaskbarCreated uint32
	timerOn          bool
	animTimerOn      bool
	lastAnimTick     time.Time

	dpi          float64
	memDC        uintptr
	origBitmap   uintptr
	dibBitmap    uintptr
	dibBits      unsafe.Pointer
	dibW         int
	dibH         int
	fontsDPI     float64
	fonts        [7]uintptr
	texts        []TextItem
	editHwnd     uintptr
	editVisible  bool
	editBrush    uintptr
	editBrushCol uint32
	lastEditRect rectWin
	lastEditFont uintptr
}

func (w *nativeWindow) RequestRender() {
	if hwnd := w.hwnd.Load(); hwnd != 0 {
		w.dirty.Store(true)
		procPostMessageW.Call(hwnd, wmAppSyncUI, 1, 0)
	}
}

func (w *nativeWindow) UpdateThemeMode(_ bool) {
	if hwnd := w.hwnd.Load(); hwnd != 0 {
		w.dirty.Store(true)
		procPostMessageW.Call(hwnd, wmAppSyncUI, 2, 0)
	}
}

func (w *nativeWindow) UpdateTrayTooltip(_ string) {
	if hwnd := w.hwnd.Load(); hwnd != 0 {
		procPostMessageW.Call(hwnd, wmAppSyncUI, 0, 0)
	}
}

func (w *nativeWindow) SyncTimer(_ bool) {
	if hwnd := w.hwnd.Load(); hwnd != 0 {
		procPostMessageW.Call(hwnd, wmAppSyncUI, 0, 0)
	}
}

func (w *nativeWindow) OpenExternalURL(url string) {
	safeGo("OpenExternalURL", func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		comInited := false
		if procCoInitializeEx.Find() == nil {
			hr, _, _ := procCoInitializeEx.Call(0, coinitApartmentThreaded|coinitDisableOLE1DDE)
			if hr == 0 || hr == 1 {
				comInited = true
			}
		}
		if comInited && procCoUninitialize.Find() == nil {
			defer procCoUninitialize.Call()
		}
		verb := safeUTF16Ptr("open")
		target := safeUTF16Ptr(url)
		procShellExecuteW.Call(0, uintptr(unsafe.Pointer(verb)), uintptr(unsafe.Pointer(target)), 0, 0, swShow)
		runtime.KeepAlive(verb)
		runtime.KeepAlive(target)
	})
}

func elevatedTUNParams(fullTUN bool) string {
	if fullTUN {
		return elevatedFullTUNLaunchParams
	}
	return elevatedSmartTUNLaunchParams
}

func (w *nativeWindow) LaunchElevatedForTUN(fullTUN bool) error {
	exePath, err := os.Executable()
	if err != nil || strings.TrimSpace(exePath) == "" {
		return fmt.Errorf("не найден путь к PixelTunnel_v4.exe: %w", err)
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	comInited := false
	if procCoInitializeEx.Find() == nil {
		hr, _, _ := procCoInitializeEx.Call(0, coinitApartmentThreaded|coinitDisableOLE1DDE)
		if hr == 0 || hr == 1 {
			comInited = true
		}
	}
	if comInited && procCoUninitialize.Find() == nil {
		defer procCoUninitialize.Call()
	}

	hwnd := w.hwnd.Load()
	verb := safeUTF16Ptr("runas")
	target := safeUTF16Ptr(exePath)
	params := safeUTF16Ptr(elevatedTUNParams(fullTUN))
	ret, _, callErr := procShellExecuteW.Call(
		hwnd,
		uintptr(unsafe.Pointer(verb)),
		uintptr(unsafe.Pointer(target)),
		uintptr(unsafe.Pointer(params)),
		0,
		swShow,
	)
	runtime.KeepAlive(verb)
	runtime.KeepAlive(target)
	runtime.KeepAlive(params)

	if ret <= 32 {
		if ret == 5 || callErr == windows.ERROR_CANCELLED {
			return fmt.Errorf("запрос прав Администратора отменён")
		}
		return fmt.Errorf("не удалось запустить с правами Админа (код %d)", ret)
	}
	w.QuitApp()
	return nil
}

func (w *nativeWindow) CopyToClipboard(text string) error {
	hwnd := w.hwnd.Load()
	u16 := utf16.Encode([]rune(text))
	u16 = append(u16, 0)
	nBytes := uintptr(len(u16) * 2)

	r, _, err := procOpenClipboard.Call(hwnd)
	if r == 0 {
		return fmt.Errorf("OpenClipboard: %w", err)
	}
	defer procCloseClipboard.Call()
	procEmptyClipboard.Call()

	hMem, _, allocErr := procGlobalAlloc.Call(gmemMoveable, nBytes)
	if hMem == 0 {
		return fmt.Errorf("GlobalAlloc: %w", allocErr)
	}
	dstAddr, _, _ := procGlobalLock.Call(hMem)
	if dstAddr == 0 {
		procGlobalFree.Call(hMem)
		return fmt.Errorf("GlobalLock failed")
	}
	procRtlMoveMemory.Call(dstAddr, uintptr(unsafe.Pointer(&u16[0])), nBytes)
	runtime.KeepAlive(u16)
	procGlobalUnlock.Call(hMem)

	setRes, _, setErr := procSetClipboardData.Call(cfUnicode, hMem)
	if setRes == 0 {
		procGlobalFree.Call(hMem)
		return fmt.Errorf("SetClipboardData: %w", setErr)
	}
	return nil
}

func (w *nativeWindow) ensureEditControl() {
	hwnd := w.hwnd.Load()
	if w.editHwnd != 0 || hwnd == 0 {
		return
	}
	cls := safeUTF16Ptr("EDIT")
	empty := safeUTF16Ptr("")
	eh, _, _ := procCreateWindowExW.Call(
		0,
		uintptr(unsafe.Pointer(cls)),
		uintptr(unsafe.Pointer(empty)),
		wsChild|esAutoHScroll,
		0, 0, 100, 20,
		hwnd,
		101,
		w.hInst,
		0,
	)
	runtime.KeepAlive(cls)
	runtime.KeepAlive(empty)
	if eh != 0 {
		w.editHwnd = eh
		cue := safeUTF16Ptr("Например: cursor.com или https://...")
		procSendMessageW.Call(eh, emSetCueBanner, 1, uintptr(unsafe.Pointer(cue)))
		runtime.KeepAlive(cue)
	}
}

func (w *nativeWindow) SyncDomainInput(visible bool, r rectF, _ bool) {
	if w.hwnd.Load() == 0 {
		return
	}
	if !visible {
		if w.editHwnd != 0 && w.editVisible {
			procShowWindow.Call(w.editHwnd, swHide)
			w.editVisible = false
		}
		return
	}
	w.ensureEditControl()
	if w.editHwnd == 0 {
		return
	}
	if w.fonts[fontBody] != 0 && w.lastEditFont != w.fonts[fontBody] {
		procSendMessageW.Call(w.editHwnd, wmSetFont, w.fonts[fontBody], 0)
		w.lastEditFont = w.fonts[fontBody]
	}
	targetRect := rectWin{
		Left:   int32(math.Round(r.X)),
		Top:    int32(math.Round(r.Y)),
		Right:  int32(math.Round(r.W)),
		Bottom: int32(math.Round(r.H)),
	}
	if targetRect != w.lastEditRect || !w.editVisible {
		procMoveWindow.Call(
			w.editHwnd,
			uintptr(targetRect.Left),
			uintptr(targetRect.Top),
			uintptr(targetRect.Right),
			uintptr(targetRect.Bottom),
			1,
		)
		w.lastEditRect = targetRect
	}
	if !w.editVisible {
		procShowWindow.Call(w.editHwnd, swShow)
		procSetFocus.Call(w.editHwnd)
		w.editVisible = true
	}
}

func (w *nativeWindow) ReadDomainInput() string {
	if w.editHwnd == 0 {
		return ""
	}
	buf := make([]uint16, 512)
	procGetWindowTextW.Call(w.editHwnd, uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
	runtime.KeepAlive(buf)
	return windows.UTF16ToString(buf)
}

func (w *nativeWindow) ClearDomainInput() {
	if hwnd := w.hwnd.Load(); hwnd != 0 {
		procPostMessageW.Call(hwnd, wmAppClearEdit, 0, 0)
	}
}

func (w *nativeWindow) clearEditOnUIThread() {
	if w.editHwnd == 0 {
		return
	}
	empty := safeUTF16Ptr("")
	procSetWindowTextW.Call(w.editHwnd, uintptr(unsafe.Pointer(empty)))
	runtime.KeepAlive(empty)
}

func (w *nativeWindow) ensureEditBrush(col Color) {
	ref := col.COLORREF()
	if w.editBrush != 0 && w.editBrushCol == ref {
		return
	}
	if w.editBrush != 0 {
		procDeleteObject.Call(w.editBrush)
	}
	b, _, _ := procCreateSolidBrush.Call(uintptr(ref))
	w.editBrush = b
	w.editBrushCol = ref
}

func (w *nativeWindow) MinimizeWindow() {
	if hwnd := w.hwnd.Load(); hwnd != 0 {
		procShowWindow.Call(hwnd, swMinimize)
	}
}

func (w *nativeWindow) SaveTextFileAndReveal(filename, content string) (string, error) {
	base := filepath.Base(filename)
	if base == "" || base == "." || base == string(filepath.Separator) {
		base = "pixeltunnel-diag-report.txt"
	}

	targetDir := ""
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		desktop := filepath.Join(home, "Desktop")
		if info, err := os.Stat(desktop); err == nil && info.IsDir() {
			targetDir = desktop
		}
	}
	if targetDir == "" {
		if local := os.Getenv("LOCALAPPDATA"); local != "" {
			reportsDir := filepath.Join(local, "PixelTunnel_v4", "reports")
			if err := os.MkdirAll(reportsDir, 0o700); err == nil {
				targetDir = reportsDir
			}
		}
	}
	if targetDir == "" {
		targetDir = os.TempDir()
	}

	fullPath := filepath.Join(targetDir, base)
	if err := os.WriteFile(fullPath, []byte(content), 0o600); err != nil {
		fallback := filepath.Join(os.TempDir(), base)
		if err2 := os.WriteFile(fallback, []byte(content), 0o600); err2 != nil {
			return "", err
		}
		fullPath = fallback
	}
	_ = exec.Command("explorer.exe", "/select,"+fullPath).Start()
	return fullPath, nil
}

func (w *nativeWindow) HideToTray() {
	if hwnd := w.hwnd.Load(); hwnd != 0 {
		if !w.ensureTrayIcon(true) {
			procShowWindow.Call(hwnd, swMinimize)
			return
		}
		procShowWindow.Call(hwnd, swHide)
		w.freeBuffer()
		w.syncTimerState()
	}
}

// QuitApp requests a clean shutdown of the active native window from any goroutine.
func QuitApp() {
	if hwnd := activeWindowHwnd.Load(); hwnd != 0 {
		procPostMessageW.Call(hwnd, wmAppReplace, 0, 0)
	}
}

func (w *nativeWindow) QuitApp() {
	if hwnd := w.hwnd.Load(); hwnd != 0 {
		procPostMessageW.Call(hwnd, wmAppReplace, 0, 0)
	}
}

func (w *nativeWindow) beginQuit(hwnd uintptr) {
	if w.quitting || hwnd == 0 {
		return
	}
	w.quitting = true
	procDestroyWindow.Call(hwnd)
}

func (w *nativeWindow) OpenWindowsSettings(uri string) {
	u := strings.TrimSpace(uri)
	if u == "" {
		return
	}
	safeGo("OpenWindowsSettings", func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		comInited := false
		if procCoInitializeEx.Find() == nil {
			hr, _, _ := procCoInitializeEx.Call(0, coinitApartmentThreaded|coinitDisableOLE1DDE)
			if hr == 0 || hr == 1 {
				comInited = true
			}
		}
		if comInited && procCoUninitialize.Find() == nil {
			defer procCoUninitialize.Call()
		}
		verbPtr := safeUTF16Ptr("open")
		uriPtr := safeUTF16Ptr(u)
		procShellExecuteW.Call(
			0,
			uintptr(unsafe.Pointer(verbPtr)),
			uintptr(unsafe.Pointer(uriPtr)),
			0,
			0,
			swShow,
		)
		runtime.KeepAlive(verbPtr)
		runtime.KeepAlive(uriPtr)
	})
}

func (w *nativeWindow) RevealPath(path string) {
	p := strings.TrimSpace(path)
	if p == "" {
		return
	}
	info, err := os.Stat(p)
	if err == nil && info.IsDir() {
		_ = exec.Command("explorer.exe", p).Start()
		return
	}
	_ = exec.Command("explorer.exe", "/select,"+p).Start()
}

// RunNative launches the native Win32 + SDF UI and blocks until the user exits from tray.
func RunNative(b Backend) error {
	return RunNativeWithOptions(b, RunOptions{})
}

// RunNativeWithOptions launches the native Win32 + SDF UI with optional startup automation.
func RunNativeWithOptions(b Backend, opts RunOptions) error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	// Safety net if RunNative was called directly without main.go acquiring the single-instance mutex.
	if !hasSingleInstanceHandle() {
		if !AcquireSingleInstance() {
			return nil
		}
		defer ReleaseSingleInstance()
	}

	// Always roll back system proxy / TUN after message loop exits (including GetMessageW == -1 or init failure),
	// then give in-flight UI background goroutines a bounded 1500ms window to finish cleanly.
	var w *nativeWindow
	defer func() {
		if b != nil {
			b.Shutdown()
		}
		if w != nil && w.ctrl != nil {
			done := make(chan struct{})
			safeGo("wait_background_exit", func() {
				w.ctrl.WaitBackground()
				close(done)
			})
			select {
			case <-done:
			case <-time.After(1500 * time.Millisecond):
			}
		}
	}()

	if unsafe.Sizeof(notifyIconDataW{}) != 976 {
		return fmt.Errorf("unexpected NOTIFYICONDATAW size: %d", unsafe.Sizeof(notifyIconDataW{}))
	}

	// Per-Monitor DPI v2 (-4), best-effort with version check for pre-1703 Windows.
	if procSetProcessDpiAwarenessCtx.Find() == nil {
		procSetProcessDpiAwarenessCtx.Call(^uintptr(3))
	}

	hInst, _, _ := procGetModuleHandleW.Call(0)
	w = &nativeWindow{
		backend:   b,
		opts:      opts,
		hInst:     hInst,
		dpi:       96.0,
		onBattery: winIsOnBatteryPower(),
	}
	w.dirty.Store(true)
	w.ctrl = NewController(b, w)

	w.iconBig, _, _ = procLoadImageW.Call(hInst, uintptr(3), imageIcon, 0, 0, lrDefaultSize|lrShared)
	smCx, _, _ := procGetSystemMetrics.Call(smCxSmIcon)
	smCy, _, _ := procGetSystemMetrics.Call(smCySmIcon)
	if smCx == 0 || smCx > 64 {
		smCx = 16
	}
	if smCy == 0 || smCy > 64 {
		smCy = 16
	}
	w.iconSmall, _, _ = procLoadImageW.Call(hInst, uintptr(3), imageIcon, smCx, smCy, lrShared)
	if w.iconSmall == 0 {
		w.iconSmall, _, _ = procLoadImageW.Call(hInst, uintptr(3), imageIcon, 16, 16, lrShared)
	}
	if w.iconSmall == 0 {
		w.iconSmall = w.iconBig
	}
	if w.iconSmall == 0 {
		w.iconSmall, _, _ = procLoadIconW.Call(0, idiApplication)
	}
	w.curArrow, _, _ = procLoadCursorW.Call(0, idcArrow)
	w.curHand, _, _ = procLoadCursorW.Call(0, idcHand)

	tbMsgName := safeUTF16Ptr("TaskbarCreated")
	tbMsg, _, _ := procRegisterWindowMessageW.Call(uintptr(unsafe.Pointer(tbMsgName)))
	runtime.KeepAlive(tbMsgName)
	w.wmTaskbarCreated = uint32(tbMsg)

	className := safeUTF16Ptr(windowClassName)
	wcx := wndClassExW{
		CbSize:        uint32(unsafe.Sizeof(wndClassExW{})),
		Style:         csHRedraw | csVRedraw | csDblClks,
		LpfnWndProc:   windows.NewCallback(w.wndProc),
		HInstance:     hInst,
		HIcon:         w.iconBig,
		HCursor:       w.curArrow,
		LpszClassName: className,
		HIconSm:       w.iconSmall,
	}
	atom, _, regErr := procRegisterClassExW.Call(uintptr(unsafe.Pointer(&wcx)))
	runtime.KeepAlive(&wcx)
	runtime.KeepAlive(className)
	if atom == 0 {
		return fmt.Errorf("RegisterClassExW: %w", regErr)
	}

	title := safeUTF16Ptr("PixelTunnel")
	screenW, _, _ := procGetSystemMetrics.Call(smCxScreen)
	screenH, _, _ := procGetSystemMetrics.Call(smCyScreen)

	rc := rectWin{Left: 0, Top: 0, Right: BaseWindowWidth, Bottom: BaseWindowHeight}
	procAdjustWindowRectEx.Call(uintptr(unsafe.Pointer(&rc)), wsMainStyle, 0, 0)
	runtime.KeepAlive(&rc)
	winW := rc.Right - rc.Left
	winH := rc.Bottom - rc.Top
	posX := (int32(screenW) - winW) / 2
	posY := (int32(screenH) - winH) / 2
	if posX < 0 {
		posX = 40
	}
	if posY < 0 {
		posY = 40
	}

	hwnd, _, crErr := procCreateWindowExW.Call(
		0,
		uintptr(unsafe.Pointer(className)),
		uintptr(unsafe.Pointer(title)),
		wsMainStyle,
		uintptr(posX),
		uintptr(posY),
		uintptr(winW),
		uintptr(winH),
		0, 0, hInst, 0,
	)
	runtime.KeepAlive(className)
	runtime.KeepAlive(title)
	if hwnd == 0 {
		return fmt.Errorf("CreateWindowExW: %w", crErr)
	}
	w.hwnd.Store(hwnd)
	activeWindowHwnd.Store(hwnd)
	defer w.cleanupResources()

	if procGetDpiForWindow.Find() == nil {
		if d, _, _ := procGetDpiForWindow.Call(hwnd); d >= 96 {
			w.dpi = float64(d)
			w.resizeForDPI(uint32(d), true)
		}
	}
	w.applyDwmTheme()
	w.addTrayIcon()
	procSetTimer.Call(hwnd, timerTrayWatchID, 10000, 0)
	w.trayWatchOn = true
	w.syncTimerState()

	if !opts.StartInTray {
		procShowWindow.Call(hwnd, swShow)
		procUpdateWindow.Call(hwnd)
	} else {
		w.syncTimerState()
	}

	if opts.StartupToast != "" {
		w.ctrl.SetStartupNotice(opts.StartupToast, opts.StartupTone)
	}
	if opts.AutoConnect {
		w.ctrl.ToggleConnect()
	}

	stopStartupRefresh := make(chan struct{})
	defer close(stopStartupRefresh)
	if os.Getenv("PIXEL_TEST_LOCAL_SANDBOX") != "1" {
		safeGo("startup_manifest_refresh", func() {
			for _, delay := range []time.Duration{3 * time.Second, 5 * time.Second} {
				timer := time.NewTimer(delay)
				select {
				case <-stopStartupRefresh:
					timer.Stop()
					return
				case <-timer.C:
				}
				if w.hwnd.Load() == 0 {
					return
				}
				w.ctrl.RefreshAsync()
			}
		})
	}

	var m msgWin
	for {
		ret, _, _ := procGetMessageW.Call(uintptr(unsafe.Pointer(&m)), 0, 0, 0)
		runtime.KeepAlive(&m)
		if int32(ret) <= 0 {
			break
		}
		if m.Message == wmKeyDown {
			if m.WParam == vkEscape {
				w.ctrl.HandleEscape()
				continue
			}
			if m.WParam == vkReturn && m.Hwnd == w.editHwnd {
				w.ctrl.HandleEnter()
				continue
			}
		}
		procTranslateMessage.Call(uintptr(unsafe.Pointer(&m)))
		procDispatchMessageW.Call(uintptr(unsafe.Pointer(&m)))
		runtime.KeepAlive(&m)
	}
	return nil
}

func (w *nativeWindow) allowWakeMessage(hwnd uintptr) {
	if procChangeWindowMessageFilterEx.Find() == nil && hwnd != 0 {
		procChangeWindowMessageFilterEx.Call(hwnd, wmAppWake, msgfltAllow, 0)
		procChangeWindowMessageFilterEx.Call(hwnd, wmAppReplace, msgfltAllow, 0)
		if w.wmTaskbarCreated != 0 {
			procChangeWindowMessageFilterEx.Call(hwnd, uintptr(w.wmTaskbarCreated), msgfltAllow, 0)
		}
	}
}

func (w *nativeWindow) cleanupResources() {
	hwnd := w.hwnd.Load()
	if hwnd != 0 {
		if w.timerOn {
			procKillTimer.Call(hwnd, timerPollID)
			w.timerOn = false
		}
		if w.animTimerOn {
			procKillTimer.Call(hwnd, timerAnimID)
			w.animTimerOn = false
		}
		if w.trayWatchOn {
			procKillTimer.Call(hwnd, timerTrayWatchID)
			w.trayWatchOn = false
		}
	}
	w.removeTrayIcon()
	w.freeBuffer()
	w.freeFonts()
	w.editHwnd = 0
	w.editVisible = false
	if w.editBrush != 0 {
		procDeleteObject.Call(w.editBrush)
		w.editBrush = 0
	}
	w.hwnd.Store(0)
	if hwnd != 0 {
		activeWindowHwnd.CompareAndSwap(hwnd, 0)
	}
}

func (w *nativeWindow) resizeForDPI(dpi uint32, center bool) {
	hwnd := w.hwnd.Load()
	if hwnd == 0 {
		return
	}
	scale := float64(dpi) / 96.0
	rc := rectWin{
		Left:   0,
		Top:    0,
		Right:  int32(math.Round(float64(BaseWindowWidth) * scale)),
		Bottom: int32(math.Round(float64(BaseWindowHeight) * scale)),
	}
	if procAdjustWindowRectExForDpi.Find() == nil {
		procAdjustWindowRectExForDpi.Call(uintptr(unsafe.Pointer(&rc)), wsMainStyle, 0, 0, uintptr(dpi))
	} else {
		procAdjustWindowRectEx.Call(uintptr(unsafe.Pointer(&rc)), wsMainStyle, 0, 0)
	}
	runtime.KeepAlive(&rc)
	winW := rc.Right - rc.Left
	winH := rc.Bottom - rc.Top
	if !center {
		procSetWindowPos.Call(hwnd, 0, 0, 0, uintptr(winW), uintptr(winH), swpNoMove|swpNoZOrder|swpNoActivate)
		return
	}
	screenW, _, _ := procGetSystemMetrics.Call(smCxScreen)
	screenH, _, _ := procGetSystemMetrics.Call(smCyScreen)
	posX := (int32(screenW) - winW) / 2
	posY := (int32(screenH) - winH) / 2
	procSetWindowPos.Call(hwnd, 0, uintptr(posX), uintptr(posY), uintptr(winW), uintptr(winH), swpNoZOrder|swpNoActivate)
}

func (w *nativeWindow) applyDwmTheme() {
	hwnd := w.hwnd.Load()
	if procDwmSetWindowAttr.Find() != nil || hwnd == 0 {
		return
	}
	var dark int32
	if w.ctrl.IsDark() {
		dark = 1
	}
	procDwmSetWindowAttr.Call(hwnd, dwmUseImmersiveDarkMode, uintptr(unsafe.Pointer(&dark)), unsafe.Sizeof(dark))
	runtime.KeepAlive(&dark)
	var round int32 = dwmwcpRound
	procDwmSetWindowAttr.Call(hwnd, dwmWindowCornerPreference, uintptr(unsafe.Pointer(&round)), unsafe.Sizeof(round))
	runtime.KeepAlive(&round)
}

func (w *nativeWindow) syncTimerState() {
	hwnd := w.hwnd.Load()
	if hwnd == 0 {
		return
	}
	vis, _, _ := procIsWindowVisible.Call(hwnd)
	iconic, _, _ := procIsIconic.Call(hwnd)
	activeVisible := vis != 0 && iconic == 0

	want := (activeVisible && w.ctrl.ShouldRunTimer()) || (!activeVisible && w.ctrl.ShouldPollInBackground())
	if want && !w.timerOn {
		procSetTimer.Call(hwnd, timerPollID, 2000, 0)
		w.timerOn = true
	} else if !want && w.timerOn {
		procKillTimer.Call(hwnd, timerPollID)
		w.timerOn = false
	}

	wantAnim := activeVisible && w.ctrl.ShouldAnimatePrism()
	desiredInterval := uint32(45)
	if w.inactive || w.onBattery {
		desiredInterval = 125
	}
	if wantAnim && (!w.animTimerOn || w.animInterval != desiredInterval) {
		if w.animTimerOn {
			procKillTimer.Call(hwnd, timerAnimID)
		}
		w.lastAnimTick = time.Now()
		procSetTimer.Call(hwnd, timerAnimID, uintptr(desiredInterval), 0)
		w.animTimerOn = true
		w.animInterval = desiredInterval
	} else if !wantAnim && w.animTimerOn {
		procKillTimer.Call(hwnd, timerAnimID)
		w.animTimerOn = false
		w.animInterval = 0
	}
}

func (w *nativeWindow) trayIconHandle() uintptr {
	if w.iconSmall != 0 {
		return w.iconSmall
	}
	if w.iconBig != 0 {
		return w.iconBig
	}
	h, _, _ := procLoadIconW.Call(0, idiApplication)
	return h
}

func (w *nativeWindow) addTrayIcon() {
	hwnd := w.hwnd.Load()
	if hwnd == 0 {
		return
	}
	tip := w.ctrl.TrayTooltip()
	var nid notifyIconDataW
	nid.CbSize = uint32(unsafe.Sizeof(nid))
	nid.HWnd = hwnd
	nid.UID = 1
	nid.UFlags = nifMessage | nifIcon | nifTip
	nid.UCallbackMessage = wmAppTray
	nid.HIcon = w.trayIconHandle()
	copyUTF16(nid.SzTip[:], tip)

	ret, _, _ := procShellNotifyIconW.Call(nimAdd, uintptr(unsafe.Pointer(&nid)))
	runtime.KeepAlive(&nid)
	if ret == 0 {
		// Clear any stale tray slot for (hwnd, uID=1) and retry once.
		var delNid notifyIconDataW
		delNid.CbSize = uint32(unsafe.Sizeof(delNid))
		delNid.HWnd = hwnd
		delNid.UID = 1
		procShellNotifyIconW.Call(nimDelete, uintptr(unsafe.Pointer(&delNid)))
		runtime.KeepAlive(&delNid)
		ret, _, _ = procShellNotifyIconW.Call(nimAdd, uintptr(unsafe.Pointer(&nid)))
		runtime.KeepAlive(&nid)
	}
	w.trayAdded = ret != 0
	if w.trayAdded {
		w.lastTrayTip = tip
		w.scheduleWin11TrayPromotion()
	}
}

func (w *nativeWindow) ensureTrayIcon(forceVerify bool) bool {
	hwnd := w.hwnd.Load()
	if hwnd == 0 {
		return false
	}
	if !w.trayAdded {
		w.addTrayIcon()
		return w.trayAdded
	}
	tip := w.ctrl.TrayTooltip()
	if !forceVerify && tip == w.lastTrayTip {
		return true
	}
	var nid notifyIconDataW
	nid.CbSize = uint32(unsafe.Sizeof(nid))
	nid.HWnd = hwnd
	nid.UID = 1
	nid.UFlags = nifTip | nifIcon | nifMessage
	nid.UCallbackMessage = wmAppTray
	nid.HIcon = w.trayIconHandle()
	copyUTF16(nid.SzTip[:], tip)
	ret, _, _ := procShellNotifyIconW.Call(nimModify, uintptr(unsafe.Pointer(&nid)))
	runtime.KeepAlive(&nid)
	if ret != 0 {
		w.lastTrayTip = tip
		return true
	}
	w.trayAdded = false
	w.lastTrayTip = ""
	w.addTrayIcon()
	return w.trayAdded
}

func (w *nativeWindow) updateTrayIcon() {
	if w.trayAdded || w.ctrl == nil || w.ctrl.AlwaysTray() {
		w.ensureTrayIcon(false)
	}
}

func (w *nativeWindow) removeTrayIcon() {
	if !w.trayAdded {
		return
	}
	hwnd := w.hwnd.Load()
	var nid notifyIconDataW
	nid.CbSize = uint32(unsafe.Sizeof(nid))
	nid.HWnd = hwnd
	nid.UID = 1
	procShellNotifyIconW.Call(nimDelete, uintptr(unsafe.Pointer(&nid)))
	runtime.KeepAlive(&nid)
	w.trayAdded = false
	w.lastTrayTip = ""
}

func shouldPromoteNotifyIconEntry(entryExe, targetExe, iconGuid string, hasIsPromoted bool) bool {
	if hasIsPromoted || strings.TrimSpace(iconGuid) != "" {
		return false
	}
	e := strings.TrimSpace(entryExe)
	t := strings.TrimSpace(targetExe)
	if e == "" || t == "" {
		return false
	}
	return strings.EqualFold(filepath.Clean(e), filepath.Clean(t))
}

func promoteWin11TrayIconForExe(exePath string) bool {
	target := strings.TrimSpace(exePath)
	if target == "" {
		return false
	}
	root, err := registry.OpenKey(registry.CURRENT_USER, `Control Panel\NotifyIconSettings`, registry.ENUMERATE_SUB_KEYS)
	if err != nil {
		return false
	}
	defer func() { _ = root.Close() }()

	subkeys, err := root.ReadSubKeyNames(-1)
	if err != nil {
		return false
	}
	cleanTarget := filepath.Clean(target)
	resolved := false
	for _, name := range subkeys {
		k, err := registry.OpenKey(root, name, registry.QUERY_VALUE|registry.SET_VALUE)
		if err != nil {
			continue
		}
		exeVal, _, _ := k.GetStringValue("ExecutablePath")
		guidVal, _, _ := k.GetStringValue("IconGuid")
		_, _, promErr := k.GetIntegerValue("IsPromoted")
		hasPromoted := promErr == nil
		if shouldPromoteNotifyIconEntry(exeVal, target, guidVal, hasPromoted) {
			_ = k.SetDWordValue("IsPromoted", 1)
			resolved = true
		} else if exeVal != "" && strings.EqualFold(filepath.Clean(strings.TrimSpace(exeVal)), cleanTarget) && strings.TrimSpace(guidVal) == "" && hasPromoted {
			resolved = true
		}
		_ = k.Close()
	}
	return resolved
}

func (w *nativeWindow) scheduleWin11TrayPromotion() {
	if os.Getenv("PIXEL_TEST_LOCAL_SANDBOX") == "1" {
		return
	}
	if w.ctrl != nil && !w.ctrl.AlwaysTray() {
		return
	}
	if !w.trayPromoted.CompareAndSwap(false, true) {
		return
	}
	exePath, err := os.Executable()
	if err != nil || strings.TrimSpace(exePath) == "" {
		return
	}
	safeGo("promote_tray_icon", func() {
		time.Sleep(300 * time.Millisecond)
		if promoteWin11TrayIconForExe(exePath) {
			return
		}
		time.Sleep(1200 * time.Millisecond)
		_ = promoteWin11TrayIconForExe(exePath)
	})
}

func (w *nativeWindow) showTrayMenu() {
	hwnd := w.hwnd.Load()
	if hwnd == 0 {
		return
	}
	menu, _, _ := procCreatePopupMenu.Call()
	if menu == 0 {
		return
	}
	defer procDestroyMenu.Call(menu)

	state := w.ctrl.CurrentState()
	toggleLabel := "Подключить"
	if state == "connected" || state == "connecting" {
		toggleLabel = "Отключить"
	}

	s1 := safeUTF16Ptr("Показать окно")
	s2 := safeUTF16Ptr(toggleLabel)
	sRestart := safeUTF16Ptr(trayRestartIDELabel)
	sRestartCodex := safeUTF16Ptr(trayRestartCodexLabel)
	s3 := safeUTF16Ptr("Выход")

	procAppendMenuW.Call(menu, mfString, menuShowID, uintptr(unsafe.Pointer(s1)))
	procAppendMenuW.Call(menu, mfString, menuToggleID, uintptr(unsafe.Pointer(s2)))
	procAppendMenuW.Call(menu, mfString, menuRestartIDEID, uintptr(unsafe.Pointer(sRestart)))
	procAppendMenuW.Call(menu, mfString, menuRestartCodexID, uintptr(unsafe.Pointer(sRestartCodex)))
	procAppendMenuW.Call(menu, mfSeparator, 0, 0)
	procAppendMenuW.Call(menu, mfString, menuExitID, uintptr(unsafe.Pointer(s3)))
	runtime.KeepAlive(s1)
	runtime.KeepAlive(s2)
	runtime.KeepAlive(sRestart)
	runtime.KeepAlive(sRestartCodex)
	runtime.KeepAlive(s3)

	var pt pointWin
	procGetCursorPos.Call(uintptr(unsafe.Pointer(&pt)))
	runtime.KeepAlive(&pt)
	procSetForegroundWindow.Call(hwnd)
	procTrackPopupMenu.Call(menu, tpmBottomAl|tpmRightAl, uintptr(pt.X), uintptr(pt.Y), 0, hwnd, 0)
	procPostMessageW.Call(hwnd, wmNull, 0, 0)
}

func (w *nativeWindow) handleTrayCommand(hwnd uintptr, cmdID uintptr) {
	switch cmdID {
	case menuShowID:
		w.restoreFromTray()
	case menuToggleID:
		if w.ctrl != nil {
			w.ctrl.ToggleConnect()
		}
	case menuRestartIDEID:
		if w.ctrl != nil {
			w.ctrl.TriggerRestartIDE()
		}
	case menuRestartCodexID:
		if w.ctrl != nil {
			w.ctrl.TriggerRestartCodex()
		}
	case menuExitID:
		w.beginQuit(hwnd)
	}
}

func (w *nativeWindow) restoreFromTray() {
	hwnd := w.hwnd.Load()
	if hwnd == 0 {
		return
	}
	procShowWindow.Call(hwnd, swRestore)
	procShowWindow.Call(hwnd, swShow)
	procSetForegroundWindow.Call(hwnd)
	w.dirty.Store(true)
	w.ctrl.RefreshAsync()
	w.syncTimerState()
	procInvalidateRect.Call(hwnd, 0, 0)
}

func (w *nativeWindow) ensureFonts() {
	if w.fontsDPI == w.dpi && w.fonts[0] != 0 {
		return
	}
	scale := w.dpi / 96.0
	makeFont := func(faceName string, px float64, weight uintptr) uintptr {
		h := -int32(math.Round(px * scale))
		face := safeUTF16Ptr(faceName)
		f, _, _ := procCreateFontW.Call(
			uintptr(h), 0, 0, 0, weight, 0, 0, 0,
			defaultCS, 0, 0, clearTypeNaturalQ, 0,
			uintptr(unsafe.Pointer(face)),
		)
		runtime.KeepAlive(face)
		return f
	}
	var newFonts [7]uintptr
	newFonts[fontTitle] = makeFont("Segoe UI Semibold", 16, fwNormal)
	newFonts[fontBrand] = makeFont("Segoe UI Semibold", 14, fwNormal)
	newFonts[fontBodyBold] = makeFont("Segoe UI Semibold", 13, fwNormal)
	newFonts[fontBody] = makeFont("Segoe UI", 12, fwNormal)
	newFonts[fontSmall] = makeFont("Segoe UI", 11, fwNormal)
	newFonts[fontBadge] = makeFont("Segoe UI Semibold", 11, fwNormal)
	newFonts[fontMono] = makeFont("Consolas", 10, fwNormal)

	// Rebind child EDIT control to the new HFONT BEFORE deleting old HFONTs.
	if w.editHwnd != 0 && newFonts[fontBody] != 0 {
		procSendMessageW.Call(w.editHwnd, wmSetFont, newFonts[fontBody], 0)
		w.lastEditFont = newFonts[fontBody]
	}

	oldFonts := w.fonts
	w.fonts = newFonts
	w.fontsDPI = w.dpi
	for _, f := range oldFonts {
		if f != 0 {
			procDeleteObject.Call(f)
		}
	}
}

func (w *nativeWindow) freeFonts() {
	if w.editHwnd != 0 {
		procSendMessageW.Call(w.editHwnd, wmSetFont, 0, 0)
		w.lastEditFont = 0
	}
	for i, f := range w.fonts {
		if f != 0 {
			procDeleteObject.Call(f)
			w.fonts[i] = 0
		}
	}
	w.fontsDPI = 0
}

func (w *nativeWindow) ensureBuffer(paintDC uintptr, width, height int) bool {
	if width <= 0 || height <= 0 {
		return false
	}
	if w.memDC == 0 {
		w.memDC, _, _ = procCreateCompatibleDC.Call(paintDC)
		if w.memDC == 0 {
			return false
		}
	}
	if w.dibBitmap != 0 && w.dibW == width && w.dibH == height {
		return true
	}
	if w.dibBitmap != 0 {
		if w.origBitmap != 0 {
			procSelectObject.Call(w.memDC, w.origBitmap)
		}
		procDeleteObject.Call(w.dibBitmap)
		w.dibBitmap = 0
		w.dibBits = nil
	}
	bmi := bitmapInfo{
		BmiHeader: bitmapInfoHeader{
			BiSize:        uint32(unsafe.Sizeof(bitmapInfoHeader{})),
			BiWidth:       int32(width),
			BiHeight:      -int32(height), // top-down DIB
			BiPlanes:      1,
			BiBitCount:    32,
			BiCompression: 0,
		},
	}
	var bits unsafe.Pointer
	bmp, _, _ := procCreateDIBSection.Call(
		w.memDC,
		uintptr(unsafe.Pointer(&bmi)),
		dibRGBColors,
		uintptr(unsafe.Pointer(&bits)),
		0, 0,
	)
	runtime.KeepAlive(&bmi)
	runtime.KeepAlive(&bits)
	if bmp == 0 || bits == nil {
		if bmp != 0 {
			procDeleteObject.Call(bmp)
		}
		return false
	}
	prev, _, _ := procSelectObject.Call(w.memDC, bmp)
	if w.origBitmap == 0 && prev != 0 {
		w.origBitmap = prev
	}
	w.dibBitmap = bmp
	w.dibBits = bits
	w.dibW = width
	w.dibH = height
	w.dirty.Store(true)
	return true
}

func (w *nativeWindow) freeBuffer() {
	if w.memDC != 0 && w.origBitmap != 0 {
		procSelectObject.Call(w.memDC, w.origBitmap)
		w.origBitmap = 0
	}
	if w.dibBitmap != 0 {
		procDeleteObject.Call(w.dibBitmap)
		w.dibBitmap = 0
		w.dibBits = nil
	}
	if w.memDC != 0 {
		procDeleteDC.Call(w.memDC)
		w.memDC = 0
	}
	w.dibW = 0
	w.dibH = 0
}

func (w *nativeWindow) drawTextItems(texts []TextItem) {
	if w.memDC == 0 || len(texts) == 0 {
		return
	}
	procSetBkMode.Call(w.memDC, transparent)
	var origFont uintptr
	var curFont uintptr
	defer func() {
		if origFont != 0 {
			procSelectObject.Call(w.memDC, origFont)
		}
	}()

	for _, t := range texts {
		if t.Text == "" {
			continue
		}
		var f uintptr
		if int(t.Font) >= 0 && int(t.Font) < len(w.fonts) {
			f = w.fonts[t.Font]
		}
		if f != 0 && f != curFont {
			prev, _, _ := procSelectObject.Call(w.memDC, f)
			if origFont == 0 && prev != 0 {
				origFont = prev
			}
			curFont = f
		}
		procSetTextColor.Call(w.memDC, uintptr(t.Color.COLORREF()))
		rc := rectWin{
			Left:   int32(math.Round(t.Rect.X)),
			Top:    int32(math.Round(t.Rect.Y)),
			Right:  int32(math.Round(t.Rect.X + t.Rect.W)),
			Bottom: int32(math.Round(t.Rect.Y + t.Rect.H)),
		}
		flags := uintptr(dtNoPrefix)
		if t.Font != fontMono {
			flags |= dtEndEllipsis
		}
		switch t.Align {
		case alignCenter:
			flags |= dtCenter
		case alignRight:
			flags |= dtRight
		default:
			flags |= dtLeft
		}
		if t.Single {
			flags |= dtSingleLine | dtVCenter
		} else {
			flags |= dtWordBreak
		}

		// Zero-allocation fast path for 1-byte ASCII glyphs (e.g. 45ms fontMono prism animation).
		var textPtr *uint16
		var textLen uintptr = ^uintptr(0)
		if len(t.Text) == 1 && t.Text[0] > 0 && t.Text[0] < 128 {
			textPtr = &asciiUTF16[t.Text[0]][0]
			textLen = 1
		} else {
			textPtr = safeUTF16Ptr(t.Text)
		}
		procDrawTextW.Call(w.memDC, uintptr(unsafe.Pointer(textPtr)), textLen, uintptr(unsafe.Pointer(&rc)), flags)
		runtime.KeepAlive(textPtr)
		runtime.KeepAlive(&rc)
	}
}

func (w *nativeWindow) renderToBuffer(paintDC uintptr, width, height int) bool {
	if !w.ensureBuffer(paintDC, width, height) {
		return false
	}
	// Atomically consume dirty BEFORE rendering so concurrent RequestRender() calls are never dropped.
	if !w.dirty.Swap(false) {
		return true
	}

	w.ensureFonts()
	procGdiFlush.Call()

	pix := unsafe.Slice((*byte)(w.dibBits), width*height*4)
	canvas := &Canvas{
		W:      width,
		H:      height,
		Stride: width * 4,
		Pix:    pix,
	}
	scale := w.dpi / 96.0
	w.texts = w.ctrl.RenderLogicalFrame(canvas, scale)
	w.drawTextItems(w.texts)
	return true
}

func (w *nativeWindow) renderPrismRegion(hwnd uintptr) {
	if w.memDC == 0 || w.dibBits == nil || w.dibW <= 0 || w.dibH <= 0 || w.dirty.Load() {
		return
	}
	w.ensureFonts()
	procGdiFlush.Call()

	pix := unsafe.Slice((*byte)(w.dibBits), w.dibW*w.dibH*4)
	canvas := &Canvas{
		W:      w.dibW,
		H:      w.dibH,
		Stride: w.dibW * 4,
		Pix:    pix,
	}
	scale := w.dpi / 96.0
	pr, prismTexts := w.ctrl.RenderPrismOnly(canvas, scale)
	if pr.W <= 0 || pr.H <= 0 {
		return
	}
	w.drawTextItems(prismTexts)

	inv := rectWin{
		Left:   int32(maxInt(0, int(math.Floor(pr.X))-1)),
		Top:    int32(maxInt(0, int(math.Floor(pr.Y))-1)),
		Right:  int32(minInt(w.dibW, int(math.Ceil(pr.X+pr.W))+1)),
		Bottom: int32(minInt(w.dibH, int(math.Ceil(pr.Y+pr.H))+1)),
	}
	procInvalidateRect.Call(hwnd, uintptr(unsafe.Pointer(&inv)), 0)
	runtime.KeepAlive(&inv)
}

func (w *nativeWindow) wndProc(hwnd uintptr, msg uint32, wp, lp uintptr) (ret uintptr) {
	defer func() {
		if r := recover(); r != nil {
			LogCrash("wndProc", r, debug.Stack())
			ret, _, _ = procDefWindowProcW.Call(hwnd, uintptr(msg), wp, lp)
		}
	}()

	if w.wmTaskbarCreated != 0 && msg == w.wmTaskbarCreated {
		vis, _, _ := procIsWindowVisible.Call(hwnd)
		if w.ctrl == nil || w.ctrl.AlwaysTray() || vis == 0 {
			w.trayAdded = false
			w.lastTrayTip = ""
			w.trayPromoted.Store(false)
			w.addTrayIcon()
		}
		return 0
	}

	switch msg {
	case wmNcCreate:
		w.hwnd.Store(hwnd)
		activeWindowHwnd.Store(hwnd)

	case wmCreate:
		w.hwnd.Store(hwnd)
		activeWindowHwnd.Store(hwnd)
		w.allowWakeMessage(hwnd)
		if w.iconBig != 0 {
			procSendMessageW.Call(hwnd, wmSetIcon, iconBig, w.iconBig)
		}
		if w.iconSmall != 0 {
			procSendMessageW.Call(hwnd, wmSetIcon, iconSmall, w.iconSmall)
		}
		return 0

	case wmEraseBkgnd:
		return 1

	case wmNcHitTest:
		pt := pointWin{
			X: int32(int16(lp & 0xFFFF)),
			Y: int32(int16((lp >> 16) & 0xFFFF)),
		}
		procScreenToClient.Call(hwnd, uintptr(unsafe.Pointer(&pt)))
		runtime.KeepAlive(&pt)
		scale := w.dpi / 96.0
		if scale <= 0 {
			scale = 1.0
		}
		if w.ctrl.IsHeaderDragArea(float64(pt.X)/scale, float64(pt.Y)/scale) {
			return htCaption
		}
		return htClient

	case wmSize:
		w.dirty.Store(true)
		w.syncTimerState()
		procInvalidateRect.Call(hwnd, 0, 0)
		return 0

	case wmDpiChanged:
		newDPI := float64(wp & 0xFFFF)
		if newDPI >= 96 {
			w.dpi = newDPI
		}
		if lp != 0 {
			var suggested rectWin
			procRtlMoveMemory.Call(uintptr(unsafe.Pointer(&suggested)), lp, unsafe.Sizeof(suggested))
			runtime.KeepAlive(&suggested)
			winW := suggested.Right - suggested.Left
			winH := suggested.Bottom - suggested.Top
			if winW > 0 && winH > 0 {
				procSetWindowPos.Call(
					hwnd, 0,
					uintptr(suggested.Left), uintptr(suggested.Top),
					uintptr(winW), uintptr(winH),
					swpNoZOrder|swpNoActivate,
				)
			} else {
				w.resizeForDPI(uint32(w.dpi), false)
			}
		} else {
			w.resizeForDPI(uint32(w.dpi), false)
		}
		w.dirty.Store(true)
		procInvalidateRect.Call(hwnd, 0, 0)
		return 0

	case wmPaint:
		var ps paintStruct
		hdc, _, _ := procBeginPaint.Call(hwnd, uintptr(unsafe.Pointer(&ps)))
		func() {
			defer func() {
				procEndPaint.Call(hwnd, uintptr(unsafe.Pointer(&ps)))
				runtime.KeepAlive(&ps)
			}()
			var cr rectWin
			procGetClientRect.Call(hwnd, uintptr(unsafe.Pointer(&cr)))
			runtime.KeepAlive(&cr)
			cw := int(cr.Right - cr.Left)
			ch := int(cr.Bottom - cr.Top)
			if hdc != 0 && cw > 0 && ch > 0 {
				if w.renderToBuffer(hdc, cw, ch) {
					procBitBlt.Call(hdc, 0, 0, uintptr(cw), uintptr(ch), w.memDC, 0, 0, srcCopy)
				}
			}
		}()
		// Sync child EDIT control strictly OUTSIDE BeginPaint..EndPaint to prevent WM_PAINT re-entrancy.
		w.ctrl.SyncPendingDomainInput()
		return 0

	case wmMouseMove:
		px := float64(int16(lp & 0xFFFF))
		py := float64(int16((lp >> 16) & 0xFFFF))
		scale := w.dpi / 96.0
		if scale <= 0 {
			scale = 1.0
		}
		w.overClickable = w.ctrl.HandleMouseMove(px/scale, py/scale)
		if !w.trackingMouse {
			tme := trackMouseEventStruct{
				CbSize:    uint32(unsafe.Sizeof(trackMouseEventStruct{})),
				DwFlags:   tmeLeave,
				HwndTrack: hwnd,
			}
			procTrackMouseEvent.Call(uintptr(unsafe.Pointer(&tme)))
			runtime.KeepAlive(&tme)
			w.trackingMouse = true
		}
		return 0

	case wmMouseLeave:
		w.trackingMouse = false
		w.overClickable = false
		w.ctrl.ClearHover()
		return 0

	case wmSetCursor:
		if (lp & 0xFFFF) == htClient {
			if w.overClickable && w.curHand != 0 {
				procSetCursor.Call(w.curHand)
				return 1
			}
			if w.curArrow != 0 {
				procSetCursor.Call(w.curArrow)
				return 1
			}
		}

	case wmLButtonUp:
		px := float64(int16(lp & 0xFFFF))
		py := float64(int16((lp >> 16) & 0xFFFF))
		scale := w.dpi / 96.0
		if scale <= 0 {
			scale = 1.0
		}
		w.ctrl.HandleClick(px/scale, py/scale)
		return 0

	case wmTimer:
		if wp == timerPollID {
			w.ctrl.RefreshAsync()
		} else if wp == timerAnimID {
			now := time.Now()
			dt := now.Sub(w.lastAnimTick).Seconds()
			w.lastAnimTick = now
			if dt <= 0 || dt > 0.25 {
				if w.animInterval > 0 {
					dt = float64(w.animInterval) / 1000.0
				} else {
					dt = 0.045
				}
			}
			w.ctrl.AdvancePrism(dt)
			w.renderPrismRegion(hwnd)
		} else if wp == timerTrayWatchID {
			vis, _, _ := procIsWindowVisible.Call(hwnd)
			if w.ctrl == nil || w.ctrl.AlwaysTray() || vis == 0 {
				w.ensureTrayIcon(true)
			}
		}
		return 0

	case wmAppSyncUI:
		if wp == 2 {
			w.applyDwmTheme()
			if w.editHwnd != 0 && w.editVisible {
				procInvalidateRect.Call(w.editHwnd, 0, 1)
			}
		}
		w.updateTrayIcon()
		w.syncTimerState()
		if vis, _, _ := w.ctrl.DomainInputLayout(); !vis && w.editVisible {
			w.SyncDomainInput(false, rectF{}, false)
		}
		if wp >= 1 {
			w.dirty.Store(true)
			procInvalidateRect.Call(hwnd, 0, 0)
		}
		return 0

	case wmAppWake:
		w.restoreFromTray()
		return 0

	case wmAppReplace:
		w.beginQuit(hwnd)
		return 0

	case wmAppClearEdit:
		w.clearEditOnUIThread()
		return 0

	case wmCtlColorEdit:
		if w.editHwnd != 0 && lp == w.editHwnd {
			th := DarkTheme()
			if !w.ctrl.IsDark() {
				th = LightTheme()
			}
			procSetTextColor.Call(wp, uintptr(th.Ink.COLORREF()))
			procSetBkColor.Call(wp, uintptr(th.StatusCardBg.COLORREF()))
			w.ensureEditBrush(th.StatusCardBg)
			return w.editBrush
		}

	case wmAppTray:
		switch lp {
		case wmLButtonUp, wmLButtonDbl:
			w.restoreFromTray()
		case wmRButtonUp:
			w.showTrayMenu()
		}
		return 0

	case wmCommand:
		w.handleTrayCommand(hwnd, wp&0xFFFF)
		return 0

	case wmActivate:
		w.inactive = (wp & 0xFFFF) == 0
		w.syncTimerState()
		return 0

	case wmPowerBroadcast:
		switch wp {
		case pbtApmResumeAutomatic, pbtApmResumeSuspend:
			w.onBattery = winIsOnBatteryPower()
			w.syncTimerState()
			if fn := w.opts.OnPowerResume; fn != nil {
				safeGo("power_resume", fn)
			}
		case pbtApmPowerStatusChange:
			w.onBattery = winIsOnBatteryPower()
			w.syncTimerState()
		}
		return 1

	case wmClose:
		if !w.quitting {
			if !w.ensureTrayIcon(true) {
				procShowWindow.Call(hwnd, swMinimize)
				return 0
			}
			procShowWindow.Call(hwnd, swHide)
			w.freeBuffer()
			w.syncTimerState()
			return 0
		}

	case wmDestroy:
		w.cleanupResources()
		procPostQuitMessage.Call(0)
		return 0
	}

	ret, _, _ = procDefWindowProcW.Call(hwnd, uintptr(msg), wp, lp)
	return ret
}

func copyUTF16(dst []uint16, src string) {
	if len(dst) == 0 {
		return
	}
	u := utf16.Encode([]rune(src))
	if len(u) >= len(dst) {
		u = u[:len(dst)-1]
		// Do not leave a dangling UTF-16 high surrogate (0xD800..0xDBFF) before the NUL terminator.
		if len(u) > 0 && u[len(u)-1] >= 0xD800 && u[len(u)-1] <= 0xDBFF {
			u = u[:len(u)-1]
		}
	}
	copy(dst, u)
	dst[len(u)] = 0
}
