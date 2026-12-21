//go:build windows

package core

import (
	"testing"
	"unsafe"
)

func TestWFP_StructSizesAndOffsets_AMD64(t *testing.T) {
	var sess fwpmSession0
	if sz := unsafe.Sizeof(sess); sz != 72 {
		t.Fatalf("fwpmSession0 size = %d, want 72", sz)
	}
	var sub fwpmSublayer0
	if sz := unsafe.Sizeof(sub); sz != 72 {
		t.Fatalf("fwpmSublayer0 size = %d, want 72", sz)
	}
	var cond fwpmFilterCondition0
	if sz := unsafe.Sizeof(cond); sz != 40 {
		t.Fatalf("fwpmFilterCondition0 size = %d, want 40", sz)
	}
	var act fwpmAction0
	if sz := unsafe.Sizeof(act); sz != 24 {
		t.Fatalf("fwpmAction0 size = %d, want 24", sz)
	}
	var filt fwpmFilter0
	if sz := unsafe.Sizeof(filt); sz != 200 {
		t.Fatalf("fwpmFilter0 size = %d, want 200", sz)
	}
	if off := unsafe.Offsetof(filt.action); off != 128 {
		t.Fatalf("fwpmFilter0.action offset = %d, want 128", off)
	}
	if off := unsafe.Offsetof(filt.filterId); off != 176 {
		t.Fatalf("fwpmFilter0.filterId offset = %d, want 176", off)
	}
	if fwpByteBlobType != 12 {
		t.Fatalf("fwpByteBlobType = %d, want 12 (FWP_BYTE_BLOB_TYPE)", fwpByteBlobType)
	}
}
