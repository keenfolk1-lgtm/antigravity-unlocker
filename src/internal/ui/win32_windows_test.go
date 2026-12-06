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
