package core

import (
	"context"
	"errors"
	"net"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestV43MultiSNIDeduplicationAndPerSNINegCacheOrdering(t *testing.T) {
	vt := V5TransportEntry{
		ID:       "fi-phantom-443",
		Carrier:  "phantom-tls",
		Endpoint: "78.17.144.143:443",
		SNI:      "www.heise.de",
		SNIs:     []string{"WWW.HEISE.DE", "www.svt.se", "www.kernel.org", "www.svt.se", ""},
	}
	want := []string{"www.heise.de", "www.svt.se", "www.kernel.org"}
	if got := vt.DonorSNIs(); !reflect.DeepEqual(got, want) {
		t.Fatalf("DonorSNIs() = %v, want %v", got, want)
	}

	m := NewMuxManager(DefaultEngineConfig(), nil)
	defer m.Close()

	// Negative-caching only donor SNI #1 must demote it behind healthy donor SNIs #2 and #3
	// without negative-caching the entire node ID.
	m.recordPhantomFailure("net-fp-1", phantomSNINegKey(vt.ID, "www.heise.de"), errors.New("tls reset by dpi"))
	if m.isPhantomNegCached("net-fp-1", vt.ID) {
		t.Fatal("per-SNI failure must not negative-cache entire node ID")
	}
	ordered := m.orderPhantomDonorSNIs("net-fp-1", vt)
	wantOrdered := []string{"www.svt.se", "www.kernel.org", "www.heise.de"}
	if !reflect.DeepEqual(ordered, wantOrdered) {
		t.Fatalf("orderPhantomDonorSNIs() = %v, want %v", ordered, wantOrdered)
	}

	// Clearing SNI #1 restores original order.
	m.recordPhantomSuccess("net-fp-1", phantomSNINegKey(vt.ID, "www.heise.de"))
	if got := m.orderPhantomDonorSNIs("net-fp-1", vt); !reflect.DeepEqual(got, want) {
		t.Fatalf("after recovery orderPhantomDonorSNIs() = %v, want %v", got, want)
	}
}

func TestV43Probe36KBFast16KBStallDetection(t *testing.T) {
	cConn, sConn := net.Pipe()
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 7)
	}
	cRx, cTx, err := DerivePWP5DirectionalCiphers(key, []byte("salt-16kb-fast"), false)
	if err != nil {
		t.Fatal(err)
	}
	sRx, sTx, err := DerivePWP5DirectionalCiphers(key, []byte("salt-16kb-fast"), true)
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	cSess := NewPWP5Session(ctx, NewPWP5EncryptedStreamCarrier("phantom-tls", cConn, cRx, cTx), PWP5SessionConfig{SessionID: 4301, IsServer: false})
	sSess := NewPWP5Session(ctx, NewPWP5EncryptedStreamCarrier("phantom-tls", sConn, sRx, sTx), PWP5SessionConfig{SessionID: 4301, IsServer: true})
	defer func() {
		_ = cSess.Close()
		_ = sSess.Close()
		_ = cConn.Close()
		_ = sConn.Close()
	}()

	// Mock server that immediately sends 15KB and then stalls forever (simulating TSPU 16KB drop).
	go func() {
		st, aErr := sSess.AcceptStream(ctx)
		if aErr != nil {
			return
		}
		defer st.Close()
		_, _ = st.Write(make([]byte, 15*1024))
		<-ctx.Done()
	}()

	start := time.Now()
	pErr := probePWP5Session36KB(ctx, cSess, 4000*time.Millisecond)
	elapsed := time.Since(start)
	if !errors.Is(pErr, ErrTSPUFreeze16KB) {
		t.Fatalf("expected ErrTSPUFreeze16KB on 15KB stall, got %v", pErr)
	}
	if elapsed >= 2500*time.Millisecond {
		t.Fatalf("expected fast 16KB stall detection (<2.5s vs 4s overall timeout), took %v", elapsed)
	}
}

func TestV43CDNAgnosticHydra16V5Params(t *testing.T) {
	if !isHydra16Carrier("hydra-16") || !isHydra16Carrier("cdn-hydra") || isHydra16Carrier("phantom-tls") {
		t.Fatal("unexpected isHydra16Carrier classification")
	}

	m := NewMuxManager(DefaultEngineConfig(), nil)
	defer m.Close()

	vt := V5TransportEntry{
		ID:          "gcore-hydra-eu",
		Carrier:     "hydra-16",
		Endpoint:    "cdn-alt.example.net:443",
		CDNHost:     "edge-alt.example.net",
		CDNProvider: "gcore",
		SNI:         "edge-alt.example.net",
		SyncPath:    "/v2/telemetry/sync",
		AnycastIPs:  []string{"92.223.80.10", "92.223.80.11:8443"},
		Pins:        []string{"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},
		Secret:      "cdn-specific-secret",
		Region:      "NL",
	}
	syncPath, sni, hostHdr, sec, anycast, pins, requirePin, _, port := m.buildHydra16V5Params(
		context.Background(), vt, "fallback-sec", DefaultEngineConfig(), nil, false,
	)
	if syncPath != "/v2/telemetry/sync" {
		t.Fatalf("syncPath = %q, want /v2/telemetry/sync", syncPath)
	}
	if sni != "edge-alt.example.net" || hostHdr != "edge-alt.example.net" {
		t.Fatalf("sni/hostHdr = (%q, %q), want edge-alt.example.net", sni, hostHdr)
	}
	if sec != "cdn-specific-secret" || port != 443 {
		t.Fatalf("sec/port = (%q, %d)", sec, port)
	}
	wantAddrs := []string{"92.223.80.10:443", "92.223.80.11:8443"}
	if !reflect.DeepEqual(anycast, wantAddrs) {
		t.Fatalf("anycast = %v, want %v (must NOT inject Cloudflare IPs)", anycast, wantAddrs)
	}
	for _, a := range anycast {
		if strings.HasPrefix(a, "104.") || strings.HasPrefix(a, "172.67.") {
			t.Fatalf("unexpected Cloudflare IP %q in non-CF CDN Hydra-16 config", a)
		}
	}
	if len(pins) != 1 || requirePin {
		t.Fatalf("expected 1 pin and requirePin=false for multi-IP CDN, got pins=%v requirePin=%v", pins, requirePin)
	}
}
