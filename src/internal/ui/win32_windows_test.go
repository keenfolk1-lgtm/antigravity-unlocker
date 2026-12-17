//go:build windows

package ui

import (
	"testing"
	"unicode/utf16"
)

func TestCopyUTF16SurrogateTruncation(t *testing.T) {
	// "ab🚀" encodes in UTF-16 as ['a', 'b', 0xD83D, 0xDE80] (4 code units).
	// A buffer of length 4 leaves room for 3 code units + NUL, which would split the surrogate pair.
	// copyUTF16 must back off 1 word so no dangling high surrogate precedes the NUL terminator.
	dst4 := make([]uint16, 4)
	copyUTF16(dst4, "ab🚀")
	if dst4[0] != 'a' || dst4[1] != 'b' || dst4[2] != 0 {
		t.Fatalf("expected surrogate-safe truncation to \"ab\\x00\", got %v", dst4)
	}
	if got := string(utf16.Decode(dst4[:2])); got != "ab" {
		t.Fatalf("unexpected decoded string: %q", got)
	}

	// Buffer of length 5 fits all 4 UTF-16 code units + NUL cleanly.
	dst5 := make([]uint16, 5)
	copyUTF16(dst5, "ab🚀")
	if dst5[4] != 0 {
		t.Fatalf("expected NUL terminator at dst5[4], got %d", dst5[4])
	}
	if got := string(utf16.Decode(dst5[:4])); got != "ab🚀" {
		t.Fatalf("expected full surrogate pair preserved, got %q", got)
	}

	// Edge cases: dst len 1 (NUL only) and len 0 (no panic).
	dst1 := make([]uint16, 1)
	copyUTF16(dst1, "🚀")
	if dst1[0] != 0 {
		t.Fatalf("expected NUL in len-1 buffer, got %d", dst1[0])
	}
	copyUTF16(nil, "ab🚀")
}

func TestShouldReplaceExistingInstance(t *testing.T) {
	cases := []struct {
		name        string
		current     string
		existing    string
		replaceMode bool
		want        bool
	}{
		{
			name:        "same path without replace wakes existing",
			current:     `C:\Program Files\PixelTunnel\PixelTunnel_v4.exe`,
			existing:    `C:\Program Files\PixelTunnel\PixelTunnel_v4.exe`,
			replaceMode: false,
			want:        false,
		},
		{
			name:        "normalized casing and slashes match without replace",
			current:     `C:\Program Files\PixelTunnel\PixelTunnel_v4.exe`,
			existing:    `c:/program files/pixeltunnel/./PixelTunnel_v4.exe`,
			replaceMode: false,
			want:        false,
		},
		{
			name:        "same path with replace forces replacement",
			current:     `C:\Program Files\PixelTunnel\PixelTunnel_v4.exe`,
			existing:    `C:\Program Files\PixelTunnel\PixelTunnel_v4.exe`,
			replaceMode: true,
			want:        true,
		},
		{
			name:        "different path without replace triggers replacement",
			current:     `C:\Users\user\Downloads\PixelTunnel_v4-4.2.5.exe`,
			existing:    `C:\Program Files\PixelTunnel\PixelTunnel_v4.exe`,
			replaceMode: false,
			want:        true,
		},
		{
			name:        "empty existing path without replace preserves wake",
			current:     `C:\Program Files\PixelTunnel\PixelTunnel_v4.exe`,
			existing:    "",
			replaceMode: false,
			want:        false,
		},
		{
			name:        "empty existing path with replace forces replacement",
			current:     `C:\Program Files\PixelTunnel\PixelTunnel_v4.exe`,
			existing:    "",
			replaceMode: true,
			want:        true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := shouldReplaceExistingInstance(tc.current, tc.existing, tc.replaceMode); got != tc.want {
				t.Fatalf("shouldReplaceExistingInstance(%q, %q, %v) = %v, want %v",
					tc.current, tc.existing, tc.replaceMode, got, tc.want)
			}
		})
	}
}

func TestIsPixelTunnelExePath(t *testing.T) {
	cases := []struct {
		path string
		want bool
	}{
		{path: `C:\Program Files\PixelTunnel\PixelTunnel_v4.exe`, want: true},
		{path: `C:\Users\user\Downloads\PixelTunnel_v4 (2).exe`, want: true},
		{path: `D:\Releases\PixelTunnel_v4-4.2.5.exe`, want: true},
		{path: `C:\Tools\PixelTunnel.exe`, want: true},
		{path: `C:\Program Files\PixelTunnel\PixelTunnel_v4.exe.old`, want: true},
		{path: `C:\Windows\System32\notepad.exe`, want: false},
		{path: `C:\Windows\explorer.exe`, want: false},
		{path: `C:\Users\user\AppData\Local\Programs\Antigravity\Antigravity.exe`, want: false},
		{path: `C:\Program Files\PixelTunnel\PixelTunnel_v4.txt`, want: false},
		{path: "", want: false},
		{path: "   ", want: false},
	}

	for _, tc := range cases {
		t.Run(tc.path, func(t *testing.T) {
			if got := isPixelTunnelExePath(tc.path); got != tc.want {
				t.Fatalf("isPixelTunnelExePath(%q) = %v, want %v", tc.path, got, tc.want)
			}
		})
	}
}

func TestWindowMessageConstants(t *testing.T) {
	if wmAppReplace != 0x8006 {
		t.Fatalf("expected wmAppReplace = 0x8006, got 0x%X", wmAppReplace)
	}
	if elevatedTUNLaunchParams != "-mode=tun -connect -replace" {
		t.Fatalf("expected elevatedTUNLaunchParams to include -replace, got %q", elevatedTUNLaunchParams)
	}
	if got := elevatedTUNParams(false); got != "-mode=smart-tun -connect -replace" {
		t.Fatalf("expected elevatedTUNParams(false) to use -mode=smart-tun, got %q", got)
	}
	if got := elevatedTUNParams(true); got != "-mode=full-tun -connect -replace" {
		t.Fatalf("expected elevatedTUNParams(true) to use -mode=full-tun, got %q", got)
	}
	if trayRestartIDELabel != "Перезапустить Antigravity в туннеле" {
		t.Fatalf("unexpected trayRestartIDELabel: %q", trayRestartIDELabel)
	}
}

func TestTrayCommandRestartIDETriggersBackend(t *testing.T) {
	b := &stubBackend{}
	ctrl := NewController(b, &stubHooks{})
	w := &nativeWindow{ctrl: ctrl}

	w.handleTrayCommand(0, menuRestartIDEID)
	ctrl.WaitBackground()

	b.mu.Lock()
	calls := b.relaunchIDECalls
	b.mu.Unlock()
	if calls != 1 {
		t.Fatalf("expected tray menuRestartIDEID to invoke RelaunchAntigravity once, got %d", calls)
	}
}

func TestTrayCommandRestartCodexTriggersBackend(t *testing.T) {
	if trayRestartCodexLabel != "Перезапустить Codex в туннеле" {
		t.Fatalf("unexpected trayRestartCodexLabel: %q", trayRestartCodexLabel)
	}
	b := &stubBackend{}
	ctrl := NewController(b, &stubHooks{})
	w := &nativeWindow{ctrl: ctrl}

	w.handleTrayCommand(0, menuRestartCodexID)
	ctrl.WaitBackground()

	b.mu.Lock()
	calls := b.relaunchCodexCalls
	b.mu.Unlock()
	if calls != 1 {
		t.Fatalf("expected tray menuRestartCodexID to invoke RelaunchCodex once, got %d", calls)
	}
}
