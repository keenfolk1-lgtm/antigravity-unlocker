package engine

import "testing"

func TestIncidentDetectorFailClosedWhileConnecting(t *testing.T) {
	det := NewIncidentDetector()
	inc := det.Evaluate(IncidentInput{
		Connected:        false,
		Connecting:       true,
		FailClosedRegion: true,
		LastRegionError:  "region FI unavailable",
		ActiveRegionCode: "FI",
	})
	if inc == nil || inc.Kind != "fail_closed_region" || inc.ActionID != "relax_fail_closed" {
		t.Fatalf("expected fail_closed_region incident while connecting, got %+v", inc)
	}
}
