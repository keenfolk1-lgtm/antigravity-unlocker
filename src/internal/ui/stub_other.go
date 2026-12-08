//go:build !windows

package ui

import (
	"errors"
	"time"
)

// SingleInstanceOptions configures single-instance mutex acquisition and old-instance handoff.
type SingleInstanceOptions struct {
	Wait            time.Duration
	WakeExisting    bool
	ReplaceExisting bool
	Silent          bool
}

// AcquireSingleInstance is a no-op stub on non-Windows platforms.
func AcquireSingleInstance() bool { return true }

// AcquireSingleInstanceWithWait is a no-op stub on non-Windows platforms.
func AcquireSingleInstanceWithWait(_ time.Duration) bool { return true }

// AcquireSingleInstanceWithOptions is a no-op stub on non-Windows platforms.
func AcquireSingleInstanceWithOptions(_ time.Duration, _ bool) bool { return true }

// AcquireSingleInstanceWithConfig is a no-op stub on non-Windows platforms.
func AcquireSingleInstanceWithConfig(_ SingleInstanceOptions) (func(), bool, error) {
	return func() {}, true, nil
}

// AcquireSingleInstanceForLaunch is a no-op stub on non-Windows platforms.
func AcquireSingleInstanceForLaunch(_ bool) (func(), bool, error) {
	return func() {}, true, nil
}

// ReleaseSingleInstance is a no-op stub on non-Windows platforms.
func ReleaseSingleInstance() {}

// QuitApp is a no-op stub on non-Windows platforms.
func QuitApp() {}

// RunNative is only supported on Windows in Stage 1.
func RunNative(_ Backend) error {
	return errors.New("native Win32 UI requires Windows")
}

// RunNativeWithOptions is only supported on Windows.
func RunNativeWithOptions(_ Backend, _ RunOptions) error {
	return errors.New("native Win32 UI requires Windows")
}
