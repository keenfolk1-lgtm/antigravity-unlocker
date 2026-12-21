package core

import (
	"context"
	"errors"
	"net"
	"testing"
)

func TestClassifyDiagMatrixSkippedTimedOutAndCertErrors(t *testing.T) {
	t.Run("skipped CF 36KB does not false-positive CF_ONLY_16KB", func(t *testing.T) {
		cls, _ := classifyDiagMatrix([]DiagMatrixProbe{
			{Target: "Direct-NL (46.8.112.107:443)", TCPMs: 40, TLSOK: true, PhantomOK: true, Probe36KB: true},
			{Target: "Cloudflare (ws.pixelstore.space)", TCPMs: 35, TLSOK: true, Probe36KB: false, Probe36KBSkipped: true},
		})
		if cls != "HEALTHY" {
			t.Fatalf("expected HEALTHY when CF 36KB skipped, got %q", cls)
		}
	})

	t.Run("timed out CF 36KB does not false-positive HYDRA_STALL or CF_ONLY_16KB", func(t *testing.T) {
		cls, _ := classifyDiagMatrix([]DiagMatrixProbe{
			{Target: "Direct-NL (46.8.112.107:443)", TCPMs: 40, TLSOK: true, PhantomOK: true, Probe36KB: true},
			{Target: "Cloudflare (ws.pixelstore.space)", TCPMs: 35, TLSOK: true, Probe36KB: false, Probe36KBTimedOut: true},
		})
		if cls != "HEALTHY" {
			t.Fatalf("expected HEALTHY when CF 36KB timed out, got %q", cls)
		}
		cls2, _ := classifyDiagMatrix([]DiagMatrixProbe{
			{Target: "Direct-NL (46.8.112.107:443)", TCPMs: 40, TLSOK: true, PhantomOK: true, Probe36KB: false, Probe36KBTimedOut: true},
			{Target: "Cloudflare (ws.pixelstore.space)", TCPMs: 35, TLSOK: true, Probe36KB: false, Probe36KBTimedOut: true},
		})
		if cls2 != "UNKNOWN" {
			t.Fatalf("expected UNKNOWN when probes timed out, got %q", cls2)
		}
	})

	t.Run("CERT_PIN_MISMATCH and AV_SSL_MITM beat SNI_ONLY_BLOCK", func(t *testing.T) {
		clsPin, _ := classifyDiagMatrix([]DiagMatrixProbe{
			{Target: "Direct-NL (46.8.112.107:443)", TCPMs: 40, TLSOK: false, PinMismatch: true, Detail: "tls_fail: " + ErrCertPinMismatch.Error()},
			{Target: "Cloudflare (ws.pixelstore.space)", TCPMs: 35, TLSOK: false},
		})
		if clsPin != "CERT_PIN_MISMATCH" {
			t.Fatalf("expected CERT_PIN_MISMATCH, got %q", clsPin)
		}
		clsMitm, _ := classifyDiagMatrix([]DiagMatrixProbe{
			{Target: "Direct-NL (46.8.112.107:443)", TCPMs: 40, TLSOK: false, MitmDetected: true, Detail: "tls_fail: " + ErrMitmDetected.Error()},
			{Target: "Cloudflare (ws.pixelstore.space)", TCPMs: 35, TLSOK: false},
		})
		if clsMitm != "AV_SSL_MITM" {
			t.Fatalf("expected AV_SSL_MITM, got %q", clsMitm)
		}
	})
}

func TestDPIAutoTunerActiveStrategyStruct(t *testing.T) {
	tuner := NewDPIAutoTuner("")
	if _, ok := tuner.ActiveStrategyStruct(); ok {
		t.Fatalf("expected no active strategy struct initially")
	}
	want := DPIStrategy{
		DPIProfile:   DPIProfileComboMultiRecord,
		UTLSProfile:  "firefox",
		DisableSplit: true,
	}
	tuner.RecordSuccess("net-fp", "1.2.3.4:443", want, true)
	got, ok := tuner.ActiveStrategyStruct()
	if !ok {
		t.Fatalf("expected active strategy struct after RecordSuccess")
	}
	if got.UTLSProfile != want.UTLSProfile || got.DPIProfile != want.DPIProfile || got.DisableSplit != want.DisableSplit {
		t.Fatalf("got %+v, want %+v", got, want)
	}
}

func TestDetectDNSPoisoningTimeoutVsNXDOMAIN(t *testing.T) {
	dohIPs := []net.IP{net.ParseIP("104.18.2.2")}

	if poisoned, reason := DetectDNSPoisoning("slow.example", nil, context.DeadlineExceeded, dohIPs, false, true); poisoned {
		t.Fatalf("timeout must not flag DNS poisoning, got %q", reason)
	}
	if poisoned, reason := DetectDNSPoisoning("tmp.example", nil, &net.DNSError{IsTimeout: true}, dohIPs, false, true); poisoned {
		t.Fatalf("DNSError timeout must not flag DNS poisoning, got %q", reason)
	}
	if poisoned, _ := DetectDNSPoisoning("nx.example", nil, &net.DNSError{IsNotFound: true}, dohIPs, false, true); !poisoned {
		t.Fatalf("NXDOMAIN with valid DoH should flag DNS poisoning")
	}
	if poisoned, reason := DetectDNSPoisoning("err.example", nil, errors.New("temporary failure"), dohIPs, false, true); poisoned {
		t.Fatalf("generic non-DNSError must not flag DNS poisoning, got %q", reason)
	}
}

func TestEvaluateSiteStandaloneSkipsPoisoningInTUN(t *testing.T) {
	origOS := testSiteOSLookupIP
	origDoH := testSiteDoHLookupIP
	defer func() {
		testSiteOSLookupIP = origOS
		testSiteDoHLookupIP = origDoH
	}()
	testSiteOSLookupIP = func(context.Context, string) ([]net.IP, error) {
		return nil, &net.DNSError{IsNotFound: true}
	}
	testSiteDoHLookupIP = func(context.Context, string) ([]net.IP, error) {
		return []net.IP{net.ParseIP("104.18.2.2")}, nil
	}

	res, err := EvaluateSiteStandalone(context.Background(), "example.com", SiteEvalOptions{TUNActive: true})
	if err != nil {
		t.Fatalf("EvaluateSiteStandalone: %v", err)
	}
	if !res.TUNActive {
		t.Fatalf("expected TUNActive=true")
	}
	if res.DNSPoisoned {
		t.Fatalf("expected DNSPoisoned=false when TUNActive=true, got reason=%q", res.DNSPoisonReason)
	}
}
