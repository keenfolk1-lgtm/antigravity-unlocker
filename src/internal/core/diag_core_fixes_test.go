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

	t.Run("CERT_PIN_MISMATCH and AV_SSL_MITM do not override working 36KB channel", func(t *testing.T) {
		clsPin, _ := classifyDiagMatrix([]DiagMatrixProbe{
			{Target: "Direct-US (207.174.22.232:8443)", TCPMs: 160, TLSOK: false, PhantomOK: true, Probe36KB: true, PinMismatch: true},
			{Target: "Cloudflare (ws.pixelstore.space)", TCPMs: 35, TLSOK: true, Probe36KB: true},
		})
		if clsPin != "HEALTHY" {
			t.Fatalf("expected HEALTHY when 36KB works despite one pin mismatch, got %q", clsPin)
		}
		clsMitm, _ := classifyDiagMatrix([]DiagMatrixProbe{
			{Target: "Direct-US (207.174.22.232:8443)", TCPMs: 160, TLSOK: false, MitmDetected: true},
			{Target: "Cloudflare (ws.pixelstore.space)", TCPMs: 35, TLSOK: true, Probe36KB: true},
		})
		if clsMitm == "AV_SSL_MITM" {
			t.Fatalf("expected AV_SSL_MITM suppressed when CF 36KB works, got %q", clsMitm)
		}
	})
}

func TestResolveDiagTargetsPrefersPublicOverEmergencyNodes(t *testing.T) {
	cfg := DefaultEngineConfig()
	cfg.PinnedSPKI = []string{"057ab81186e5e5beae4ac0fade013988ca7abfa9d69dafe3bfb548f94ec434f0"}
	emgNode := NodeConfig{
		Name: "US-Private", Region: "US", Host: "203.0.113.50", Port: 8443,
		SNI: "www.cloudflare.com", PWP5: true, Mux: true, Emergency: true,
		Pins: []string{"437c742af0e0347814ba2d62fc3675fce50f3f9ef3c8de82905eb1de5ccf29c6"},
	}
	pubFI := NodeConfig{
		Name: "FI-Edge-443", Region: "FI", Host: "78.17.144.143", Port: 443,
		SNI: "ai.pixelstore.space", PWP5: true, Mux: true, Emergency: false,
	}
	pubSE := NodeConfig{
		Name: "SE-Edge-443", Region: "SE", Host: "185.103.103.162", Port: 443,
		SNI: "ai.pixelstore.space", PWP5: true, Mux: true, Emergency: false,
	}
	cfg.ActiveNode = emgNode
	cfg.Nodes = []NodeConfig{emgNode, pubFI, pubSE}
	cfg.V5Transports = []V5TransportEntry{
		{ID: "us-emg", Carrier: "phantom-tls", Endpoint: "203.0.113.50:25443", Region: "US", Emergency: true, Pins: emgNode.Pins},
		{ID: "se-pub", Carrier: "phantom-tls", Endpoint: "185.103.103.162:443", Region: "SE", Emergency: false},
	}

	slot0 := resolveDiagPrimaryDirectTarget(cfg)
	if slot0.host == "203.0.113.50" {
		t.Fatalf("expected slot 0 to skip emergency overlay node when public nodes exist, got %s", slot0.host)
	}
	slot1 := resolveDiagSecondaryDirectTarget(cfg, slot0.host, slot0.port)
	if slot1.host == "203.0.113.50" {
		t.Fatalf("expected slot 1 to skip emergency overlay node when public nodes exist, got %s", slot1.host)
	}
	// When only emergency node exists, fallback should retain its scoped pin.
	cfgOnlyEmg := DefaultEngineConfig()
	cfgOnlyEmg.PinnedSPKI = cfg.PinnedSPKI
	cfgOnlyEmg.ActiveNode = emgNode
	cfgOnlyEmg.Nodes = []NodeConfig{emgNode}
	onlySlot := resolveDiagPrimaryDirectTarget(cfgOnlyEmg)
	if onlySlot.node == nil || len(onlySlot.node.Pins) != 1 || onlySlot.node.Pins[0] != emgNode.Pins[0] {
		t.Fatalf("expected scoped node pin preserved on emergency fallback, got %+v", onlySlot.node)
	}
	eff := nodeEffectivePins(*onlySlot.node, cfgOnlyEmg)
	if len(eff) != 1 || eff[0] != emgNode.Pins[0] {
		t.Fatalf("expected nodeEffectivePins to return scoped pin, got %v", eff)
	}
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
