//go:build windows

package ui

import (
	"testing"
	"unsafe"
)

func TestNotifyIconDataWStructAndWin11PromotionRules(t *testing.T) {
	if got := unsafe.Sizeof(notifyIconDataW{}); got != 976 {
		t.Fatalf("expected NOTIFYICONDATAW size 976 bytes on amd64, got %d", got)
	}

	target := `C:\Program Files\PixelTunnel\PixelTunnel_v4.exe`

	cases := []struct {
		name        string
		entryExe    string
		targetExe   string
		iconGuid    string
		hasPromoted bool
		want        bool
	}{
		{
			name:        "matching clean exe without IsPromoted gets promoted",
			entryExe:    `c:\program files\pixeltunnel\pixeltunnel_v4.exe`,
			targetExe:   target,
			iconGuid:    "",
			hasPromoted: false,
			want:        true,
		},
		{
			name:        "respects explicit user IsPromoted setting",
			entryExe:    target,
			targetExe:   target,
			iconGuid:    "",
			hasPromoted: true,
			want:        false,
		},
		{
			name:        "ignores legacy IconGuid entry",
			entryExe:    target,
			targetExe:   target,
			iconGuid:    "{6F4A9C12-7B3E-41D8-9A24-51E83C70B419}",
			hasPromoted: false,
			want:        false,
		},
		{
			name:        "ignores other executable path",
			entryExe:    `C:\Users\user\Desktop\PixelTunnel_v3.1.0.exe`,
			targetExe:   target,
			iconGuid:    "",
			hasPromoted: false,
			want:        false,
		},
		{
			name:        "ignores empty exe path",
			entryExe:    "",
			targetExe:   target,
			iconGuid:    "",
			hasPromoted: false,
			want:        false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := shouldPromoteNotifyIconEntry(tc.entryExe, tc.targetExe, tc.iconGuid, tc.hasPromoted)
			if got != tc.want {
				t.Fatalf("shouldPromoteNotifyIconEntry(%q, %q, %q, %v) = %v, want %v",
					tc.entryExe, tc.targetExe, tc.iconGuid, tc.hasPromoted, got, tc.want)
			}
		})
	}
}
