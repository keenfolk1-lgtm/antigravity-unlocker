package core

import (
	"bufio"
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

func reserveClosedAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

func TestWithPrivateNodesOverlay_MergesPinsSecretsAndSkipsEmergencyActiveNode(t *testing.T) {
	base := &ManifestDocument{
		Ver:        179606031,
		Secret:     "public-edge-secret",
		SPKISHA256: []string{strings.Repeat("a", 64)},
		Nodes: []NodeConfig{
			{Name: "FI-Edge-443", Region: "FI", Host: "198.51.100.10", Port: 443, PWP5: true, Mux: true, TLS: true, Frag: true},
		},
		V5Transports: []V5TransportEntry{
			{ID: "fi-phantom-443", Carrier: "phantom-tls", Endpoint: "198.51.100.10:443", Region: "FI", SNI: "www.heise.de"},
		},
	}

	tmpDir := t.TempDir()
	privPath := filepath.Join(tmpDir, "private_nodes.json")
	privPin := strings.Repeat("b", 64)
	privJSON := `{
  "secret": "private-us-secret",
  "spki_sha256": ["` + privPin + `"],
  "v5_transports": [
    {"id": "us-private-25443", "carrier": "phantom-tls", "endpoint": "203.0.113.50:25443", "region": "US", "sni": "www.cloudflare.com", "pub": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", "emergency": true}
  ],
  "nodes": [
    {"name": "US-Private-8443", "region": "US", "host": "203.0.113.50", "port": 8443, "sni": "www.cloudflare.com", "pwp5": true, "mux": true, "tls": true, "frag": true, "emergency": true}
  ]
}`
	if err := os.WriteFile(privPath, []byte(privJSON), 0o600); err != nil {
		t.Fatalf("write private_nodes.json: %v", err)
	}

	merged := WithPrivateNodesOverlay(base, privPath)
	if merged == nil || merged.Ver != base.Ver {
		t.Fatalf("expected Ver=%d preserved, got %+v", base.Ver, merged)
	}
	if len(base.Nodes) != 1 || len(base.V5Transports) != 1 {
		t.Fatalf("WithPrivateNodesOverlay must not mutate base doc")
	}
	if len(merged.Nodes) != 2 || !merged.Nodes[1].Emergency || merged.Nodes[1].Secret != "private-us-secret" {
		t.Fatalf("unexpected merged nodes: %+v", merged.Nodes)
	}
	if len(merged.V5Transports) != 2 || !merged.V5Transports[1].Emergency || merged.V5Transports[1].Secret != "private-us-secret" {
		t.Fatalf("unexpected merged V5Transports: %+v", merged.V5Transports)
	}

	cfg := DefaultEngineConfig()
	cfg.PreferredRegion = "auto"
	ApplyManifestToConfig(cfg, merged)
	if cfg.ActiveNode.Emergency || cfg.ActiveNode.Name != "FI-Edge-443" {
		t.Fatalf("expected non-emergency ActiveNode FI-Edge-443, got %+v", cfg.ActiveNode)
	}
	if got := resolvePWP5EdgeSecret(cfg); got != "public-edge-secret" {
		t.Fatalf("expected resolvePWP5EdgeSecret to stay public-edge-secret, got %q", got)
	}
	if got := resolveV5EdgeSecret(merged.V5Transports[1], "public-edge-secret"); got != "private-us-secret" {
		t.Fatalf("expected resolveV5EdgeSecret to return private-us-secret, got %q", got)
	}
	pinFound := false
	for _, p := range cfg.PinnedSPKI {
		if p == privPin {
			pinFound = true
			break
		}
	}
	if pinFound {
		t.Fatalf("CLI-12: private SPKI pin %s must NOT pollute global cfg.PinnedSPKI: %v", privPin, cfg.PinnedSPKI)
	}
	if len(merged.Nodes[1].Pins) == 0 || merged.Nodes[1].Pins[0] != privPin {
		t.Fatalf("CLI-12: expected private SPKI pin scoped to overlay node Pins, got %+v", merged.Nodes[1].Pins)
	}
	if len(merged.V5Transports[1].Pins) == 0 || merged.V5Transports[1].Pins[0] != privPin {
		t.Fatalf("CLI-12: expected private SPKI pin scoped to overlay V5Transport Pins, got %+v", merged.V5Transports[1].Pins)
	}
}

func TestAutoModeNeverDialsEmergencyWhilePublicPrimaryPassRunsAndUsesEmergencyOnlyLast(t *testing.T) {
	pubAddr := reserveClosedAddr(t)
	pubHost, pubPortStr, _ := net.SplitHostPort(pubAddr)
	_ = pubHost

	emLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen emergency: %v", err)
	}
	defer func() { _ = emLn.Close() }()
	emAddr := emLn.Addr().String()
	emHost, _, _ := net.SplitHostPort(emAddr)
	go func() {
		for {
			c, err := emLn.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()

	cfg := DefaultEngineConfig()
	cfg.PreferredRegion = "auto"
	cfg.FailClosedRegion = false
	cfg.ActiveNode = NodeConfig{
		Name: "FI-Closed", Region: "FI", Host: "127.0.0.1", Port: mustAtoiDefault(pubPortStr, 443),
		PWP5: true, Mux: true, TLS: true, Secret: "pub-sec",
	}
	cfg.Nodes = []NodeConfig{
		cfg.ActiveNode,
		{Name: "US-Emergency", Region: "US", Host: emHost, Port: mustAtoiDefault(strings.Split(emAddr, ":")[1], 8443), PWP5: true, Mux: true, TLS: true, Secret: "priv-sec", Emergency: true},
	}
	cfg.V5Transports = []V5TransportEntry{
		{ID: "fi-closed", Carrier: "phantom-tls", Endpoint: pubAddr, Region: "FI", SNI: "www.heise.de"},
		{ID: "us-emergency", Carrier: "phantom-tls", Endpoint: emAddr, Region: "US", SNI: "www.cloudflare.com", Secret: "priv-sec", Emergency: true},
	}

	m := NewMuxManager(cfg, nil)
	defer m.Close()

	var mu sync.Mutex
	var dialed []string
	m.SetDialControlProvider(func() func(string, string, syscall.RawConn) error {
		return func(_, addr string, _ syscall.RawConn) error {
			mu.Lock()
			dialed = append(dialed, addr)
			mu.Unlock()
			return nil
		}
	})

	// 1. PWP-4 candidate selector in AUTO omits Emergency nodes when primary nodes exist.
	m.mu.Lock()
	autoCands := m.selectCandidateNodesLocked("ai")
	emCands := m.selectCandidateNodesLockedFiltered("ai", true)
	m.mu.Unlock()
	if len(autoCands) != 1 || autoCands[0].Emergency {
		t.Fatalf("AUTO selectCandidateNodesLocked must omit emergency nodes, got %+v", autoCands)
	}
	if len(emCands) != 1 || !emCands[0].Emergency {
		t.Fatalf("emergency-only selector must return only emergency node, got %+v", emCands)
	}

	// 2. Primary PWP-5 pass in AUTO must NEVER dial the emergency endpoint even though it is listening.
	p5Ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	_, _, _, _, _, _ = m.dialFreshPWP5SessionForSlotWithOpts(p5Ctx, "ai", false, false, pwp5DialOpts{})
	cancel()

	mu.Lock()
	for _, a := range dialed {
		if a == emAddr {
			mu.Unlock()
			t.Fatalf("primary AUTO pass must NEVER dial emergency addr %s (dialed=%v)", emAddr, dialed)
		}
	}
	dialed = nil
	mu.Unlock()

	// 3. WarmConnect in AUTO tries public first and ONLY falls back to emergency after public fails.
	wcCtx, wcCancel := context.WithTimeout(context.Background(), 3*time.Second)
	_ = m.WarmConnect(wcCtx)
	wcCancel()

	mu.Lock()
	firstPubIdx, firstEmIdx := -1, -1
	for i, a := range dialed {
		if a == pubAddr && firstPubIdx == -1 {
			firstPubIdx = i
		}
		if a == emAddr && firstEmIdx == -1 {
			firstEmIdx = i
		}
	}
	gotDialed := append([]string(nil), dialed...)
	mu.Unlock()

	if firstPubIdx == -1 {
		t.Fatalf("expected public addr %s to be tried first; dialed=%v", pubAddr, gotDialed)
	}
	if firstEmIdx == -1 || firstEmIdx < firstPubIdx {
		t.Fatalf("expected emergency addr %s to be dialed strictly after public %s; dialed=%v", emAddr, pubAddr, gotDialed)
	}

	// 4. Manual PreferredRegion="US" dials emergency immediately without dialing public FI first.
	mu.Lock()
	dialed = nil
	mu.Unlock()
	cfgUS := cfg.Clone()
	cfgUS.PreferredRegion = "US"
	cfgUS.FailClosedRegion = true
	m.UpdateConfig(cfgUS)

	usCtx, usCancel := context.WithTimeout(context.Background(), 2*time.Second)
	_, _, _, _, _, _ = m.dialFreshPWP5SessionForSlotWithOpts(usCtx, "ai", true, false, pwp5DialOpts{})
	usCancel()

	mu.Lock()
	usDialed := append([]string(nil), dialed...)
	mu.Unlock()
	sawEm := false
	for _, a := range usDialed {
		if a == pubAddr {
			t.Fatalf("strict US selection must not dial FI addr %s; dialed=%v", pubAddr, usDialed)
		}
		if a == emAddr {
			sawEm = true
		}
	}
	if !sawEm {
		t.Fatalf("expected manual US selection to dial emergency addr %s; dialed=%v", emAddr, usDialed)
	}
}

func mustAtoiDefault(s string, def int) int {
	n := 0
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return def
		}
		n = n*10 + int(s[i]-'0')
	}
	if n == 0 {
		return def
	}
	return n
}

func TestLiveUSEmergencyEndpoint_OptIn(t *testing.T) {
	if os.Getenv("PIXEL_LIVE_US_VERIFY") != "1" {
		t.Skip("opt-in live US verify")
	}
	overlay := WithPrivateNodesOverlay(&ManifestDocument{Ver: 1}, "")
	if overlay == nil || len(overlay.V5Transports) == 0 || len(overlay.Nodes) == 0 {
		t.Fatalf("missing private_nodes.json overlay at %s", DefaultPrivateNodesPath())
	}
	vt := overlay.V5Transports[0]
	node := overlay.Nodes[0]
	privSecret := strings.TrimSpace(vt.Secret)
	if privSecret == "" {
		t.Fatalf("missing private secret in overlay")
	}
	hwid := ComputeDeviceHWID()
	staticPub := decodeBase64Key32(vt.Pub)

	// 1. Positive Phantom-TLS (:25443) + live HTTP/TLS stream through US tunnel to policies.google.com/terms
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	ptRes, err := DialPhantomTLS(ctx, PhantomTLSClientConfig{
		Address:         vt.Endpoint,
		DonorSNI:        vt.SNI,
		UTLSProfile:     "chrome",
		DPIProfile:      DPIProfileStandardSplit,
		EnableSplit:     DetectExternalPacketDesyncTool() == "",
		EdgeSecret:      privSecret,
		ServerStaticPub: staticPub,
		HWID:            hwid,
	})
	if err != nil || ptRes == nil || ptRes.Carrier == nil {
		t.Fatalf("DialPhantomTLS live US failed: %v", err)
	}
	sess := NewPWP5Session(ctx, ptRes.Carrier, PWP5SessionConfig{
		SessionID:      ptRes.SessionID,
		IsServer:       false,
		Role:           ptRes.KeyType,
		HWID:           hwid,
		ResumeTicket:   append([]byte(nil), ptRes.ResumeTicket[:]...),
		MaxReplayBytes: PWP5DefaultClientReplayBytes,
		MaxQueueBytes:  PWP5DefaultClientQueueBytes,
	})
	defer func() { _ = sess.Close() }()
	if err := probePWP5Session36KB(ctx, sess, 6*time.Second); err != nil {
		t.Fatalf("PhantomTLS 36KB probe failed: %v", err)
	}
	st, err := sess.OpenStream(ctx, "policies.google.com:443", nil)
	if err != nil {
		t.Fatalf("OpenStream policies.google.com:443 failed: %v", err)
	}
	tConn := tls.Client(st, &tls.Config{ServerName: "policies.google.com"})
	if err := tConn.HandshakeContext(ctx); err != nil {
		t.Fatalf("TLS through US PhantomTLS tunnel failed: %v", err)
	}
	_, _ = io.WriteString(tConn, "GET /terms?hl=en HTTP/1.1\r\nHost: policies.google.com\r\nUser-Agent: Mozilla/5.0\r\nConnection: close\r\n\r\n")
	resp, err := http.ReadResponse(bufio.NewReader(tConn), nil)
	if err != nil {
		t.Fatalf("ReadResponse via US tunnel failed: %v", err)
	}
	bodyBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 512*1024))
	_ = resp.Body.Close()
	_ = tConn.Close()
	if !strings.Contains(string(bodyBytes), "United States") {
		t.Fatalf("expected Google Terms United States through US tunnel, status=%d", resp.StatusCode)
	}
	t.Logf("PhantomTLS (:25443) E2E OK -> Google Terms US confirmed (keyType=%s)", ptRes.KeyType)

	// 2. Negative auth check: wrong secret on PhantomTLS (:25443) MUST be rejected.
	negCtx, negCancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer negCancel()
	if _, nErr := DialPhantomTLS(negCtx, PhantomTLSClientConfig{
		Address:         vt.Endpoint,
		DonorSNI:        vt.SNI,
		UTLSProfile:     "chrome",
		DPIProfile:      DPIProfileStandardSplit,
		EdgeSecret:      "0000000000000000000000000000000000000000000000000000000000000000",
		ServerStaticPub: staticPub,
		HWID:            hwid,
	}); nErr == nil {
		t.Fatalf("expected DialPhantomTLS with wrong secret to fail")
	}
	t.Logf("Negative PhantomTLS wrong-secret rejection OK")

	// 3. DirectMux (:8443) with scoped SPKI pin + private secret
	dmAddr := net.JoinHostPort(node.Host, "8443")
	dmPins := nodeEffectivePins(node, nil)
	if len(dmPins) == 0 {
		dmPins = overlay.SPKISHA256
	}
	dmCtx, dmCancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer dmCancel()
	dmCar, _, _, _, dmErr := DialPWP5DirectMux(dmCtx, dmAddr, node.SNI, "chrome", node.Secret, "", hwid, [32]byte{}, DPIProfileStandardSplit, true, dmPins, true, nil, false, nil)
	if dmErr != nil || dmCar == nil {
		t.Fatalf("DialPWP5DirectMux (:8443) failed: %v", dmErr)
	}
	_ = dmCar.Close()
	t.Logf("DirectMux (:8443) SPKI-pinned E2E handshake OK")

	// 4. Negative DirectMux (:8443) wrong-secret check
	dmNegCtx, dmNegCancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer dmNegCancel()
	if cBad, _, _, _, badErr := DialPWP5DirectMux(dmNegCtx, dmAddr, node.SNI, "chrome", "1111111111111111111111111111111111111111111111111111111111111111", "", hwid, [32]byte{}, DPIProfileStandardSplit, true, dmPins, true, nil, false, nil); badErr == nil && cBad != nil {
		_ = cBad.Close()
		t.Fatalf("expected DirectMux with wrong secret to be rejected")
	}
	t.Logf("Negative DirectMux wrong-secret rejection OK")
}
