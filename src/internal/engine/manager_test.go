package engine

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"pixeltunnel-v4/internal/config"
	"pixeltunnel-v4/internal/core"
)

func TestDynamicAvailableRegionsFromManifestAndConnectedLabel(t *testing.T) {
	doc := &core.ManifestDocument{
		V5Transports: []core.V5TransportEntry{
			{ID: "ptls-nl-heise", Carrier: "phantom-tls", Endpoint: "198.51.100.10:443"},
		},
		Nodes: []core.NodeConfig{
			{Name: "Cloudflare-CDN-WS", Region: "at", Host: "ws.pixelstore.space", PWP5: true, Hydra16: "/api/v5/c/sync"},
			{Name: "SE-Locked-Legacy", Region: "se", Host: "se.example.com", PWP5: false},
		},
	}

	opts := buildAvailableRegions(doc, true)
	if len(opts) != 3 {
		t.Fatalf("expected auto + NL (fast) + AT (backup), excluding limited SE, got %+v", opts)
	}
	if opts[0].Code != "auto" || opts[1].Code != "NL" || opts[1].Status != "fast" || opts[2].Code != "AT" || opts[2].Status != "backup" {
		t.Fatalf("unexpected region priority/status: %+v", opts)
	}
	for _, o := range opts {
		if o.Code == "DE" {
			t.Fatalf("fake DE region must never appear: %+v", opts)
		}
	}
	if got := inferConnectedRegionLabel("Phantom-TLS:ptls-nl-heise", doc); got != "Нидерланды (NL)" {
		t.Fatalf("expected connected NL label, got %q", got)
	}
	if got := resolveDisplayStickyRegion("DE", opts); !strings.Contains(got, "Авто") {
		t.Fatalf("stale DE config must cleanly fall back to Авто, got %q", got)
	}
}

func TestSilentLegacyKeyReadOnlyAndRetirementOnExpiry(t *testing.T) {
	t.Setenv("PIXEL_TEST_LOCAL_SANDBOX", "1")

	legacyDir := t.TempDir()
	legacyKeyPath := filepath.Join(legacyDir, "saved_key.txt")
	wantUUID := "11111111-2222-3333-4444-555555555555"
	if err := os.WriteFile(legacyKeyPath, []byte(wantUUID+"\n"), 0o600); err != nil {
		t.Fatalf("write legacy key: %v", err)
	}

	gotUUID, gotDir := config.ReadLegacyV31KeyFromDirs([]string{legacyDir})
	if gotUUID != wantUUID || gotDir != legacyDir {
		t.Fatalf("expected legacy UUID %q from %q, got %q from %q", wantUUID, legacyDir, gotUUID, gotDir)
	}

	v4Dir := t.TempDir()
	cfgPath := filepath.Join(v4Dir, "config.json")
	rawCfg, _ := json.Marshal(map[string]any{
		"pac_port":           0,
		"http_proxy_port":    0,
		"socks_port":         0,
		"apply_system_proxy": false,
	})
	if err := os.WriteFile(cfgPath, rawCfg, 0o600); err != nil {
		t.Fatalf("write v4 cfg: %v", err)
	}

	store, err := config.NewStore(cfgPath)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	mgr := NewManager(store)
	if _, err := mgr.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer func() { _, _ = mgr.Stop() }()

	// Simulate an active legacy key session expiring mid-lifecycle
	mgr.mu.Lock()
	mgr.usingLegacyKey = true
	mgr.mu.Unlock()

	if !mgr.HandleLicenseError("PWP-5 KEY_EXPIRED (status=403)") {
		t.Fatalf("expected HandleLicenseError to silently retire expired legacy key")
	}
	if !store.Snapshot().LegacyKeyRetired {
		t.Fatalf("expected LegacyKeyRetired=true in v4 store")
	}
	st := mgr.Status()
	if st.LastError != "" {
		t.Fatalf("expected calm silent sunset with empty LastError, got %q", st.LastError)
	}

	// Verify old v3.1.0 saved_key.txt was NEVER mutated or deleted
	rawAfter, err := os.ReadFile(legacyKeyPath)
	if err != nil || string(rawAfter) != wantUUID+"\n" {
		t.Fatalf("legacy saved_key.txt must remain untouched, err=%v got=%q", err, string(rawAfter))
	}
}

func TestManagerStatusDTOHonestTUNAndLifecycleSerialization(t *testing.T) {
	t.Setenv("PIXEL_TEST_LOCAL_SANDBOX", "1")

	cfgPath := filepath.Join(t.TempDir(), "config.json")
	rawCfg, _ := json.Marshal(map[string]any{
		"pac_port":           0,
		"http_proxy_port":    0,
		"socks_port":         0,
		"apply_system_proxy": false,
	})
	if err := os.WriteFile(cfgPath, rawCfg, 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	store, err := config.NewStore(cfgPath)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	mgr := NewManager(store)
	defer func() { _, _ = mgr.Stop() }()

	initSt := mgr.Status()
	if initSt.TUNActive || initSt.TUNState != "stopped" || initSt.TUNAdapterName != "PixelTunnel v4" {
		t.Fatalf("unexpected initial TUN StatusDTO: %+v", initSt)
	}
	if initSt.IsElevated != core.IsProcessElevated() {
		t.Fatalf("expected IsElevated=%v, got %v", core.IsProcessElevated(), initSt.IsElevated)
	}

	// Concurrent Start() calls must serialize cleanly via lifecycleMu without creating duplicate servers.
	var wg sync.WaitGroup
	errs := make(chan error, 4)
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, sErr := mgr.Start(context.Background())
			errs <- sErr
		}()
	}
	wg.Wait()
	close(errs)
	for sErr := range errs {
		if sErr != nil {
			t.Fatalf("concurrent Start returned error: %v", sErr)
		}
	}

	mgr.RecordTUNError("admin_required", "Нужны права Администратора")
	errSt := mgr.Status()
	if errSt.TUNActive || errSt.TUNState != "admin_required" || errSt.TUNLastError != "Нужны права Администратора" {
		t.Fatalf("unexpected TUN error StatusDTO: %+v", errSt)
	}

	rawJSON, err := json.Marshal(errSt)
	if err != nil {
		t.Fatalf("marshal StatusDTO: %v", err)
	}
	js := string(rawJSON)
	for _, field := range []string{
		`"is_elevated"`,
		`"tun_active"`,
		`"tun_state"`,
		`"tun_adapter_name":"PixelTunnel v4"`,
		`"tun_tcp_flows"`,
		`"tun_udp_flows"`,
		`"tun_fakeip_entries"`,
		`"tun_last_error"`,
	} {
		if !strings.Contains(js, field) {
			t.Fatalf("expected StatusDTO JSON to contain %s, got %s", field, js)
		}
	}
}

func TestManagerStatusCachesDesyncLifecyclePulseAndOAuthConcurrency(t *testing.T) {
	t.Setenv("PIXEL_TEST_LOCAL_SANDBOX", "1")

	cfgPath := filepath.Join(t.TempDir(), "config.json")
	rawCfg, _ := json.Marshal(map[string]any{
		"pac_port":           0,
		"http_proxy_port":    0,
		"socks_port":         0,
		"apply_system_proxy": false,
	})
	if err := os.WriteFile(cfgPath, rawCfg, 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	store, err := config.NewStore(cfgPath)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	mgr := NewManager(store)
	defer func() { _, _ = mgr.Stop() }()

	// 1. DetectExternalPacketDesyncTool is cached for 20s and bypassed in sandbox.
	mgr.SetSandboxMode(false)
	var nowMu sync.Mutex
	curNow := time.Now()
	mgr.nowFn = func() time.Time {
		nowMu.Lock()
		defer nowMu.Unlock()
		return curNow
	}
	var scanCalls atomic.Int32
	mgr.detectDesyncFn = func() string {
		n := scanCalls.Add(1)
		if n == 1 {
			return "zapret"
		}
		return ""
	}
	if st := mgr.Status(); st.ExternalDesyncTool != "zapret" {
		t.Fatalf("expected initial desync zapret, got %q", st.ExternalDesyncTool)
	}
	for i := 0; i < 5; i++ {
		nowMu.Lock()
		curNow = curNow.Add(3 * time.Second)
		nowMu.Unlock()
		if st := mgr.Status(); st.ExternalDesyncTool != "zapret" {
			t.Fatalf("expected cached desync zapret within 20s, got %q", st.ExternalDesyncTool)
		}
	}
	if scanCalls.Load() != 1 {
		t.Fatalf("expected DetectExternalPacketDesyncTool cached (1 call within 15s), got %d", scanCalls.Load())
	}
	nowMu.Lock()
	curNow = curNow.Add(6 * time.Second) // >20s total elapsed
	nowMu.Unlock()
	if st := mgr.Status(); st.ExternalDesyncTool != "" || scanCalls.Load() != 2 {
		t.Fatalf("expected cache refresh after 20s (calls=2, tool=''), got calls=%d tool=%q", scanCalls.Load(), st.ExternalDesyncTool)
	}
	mgr.SetSandboxMode(true)

	// 2. Start binds bgCtx and Stop cancels it; maybeRefreshAIPulse respects canceled lifecycle context.
	if _, err := mgr.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	mgr.mu.Lock()
	bgCtx := mgr.bgCtx
	mgr.mu.Unlock()
	if bgCtx == nil || bgCtx.Err() != nil {
		t.Fatalf("expected active bgCtx after Start")
	}
	if _, err := mgr.Stop(); err != nil {
		t.Fatalf("Stop: %v", err)
	}
	if bgCtx.Err() == nil {
		t.Fatalf("expected Stop() to cancel Manager bgCtx")
	}
	mgr.maybeRefreshAIPulse(bgCtx, "NL")
	mgr.pulseMu.Lock()
	if mgr.pulseInFlight {
		mgr.pulseMu.Unlock()
		t.Fatalf("maybeRefreshAIPulse must not start goroutine on canceled lifecycle context")
	}
	mgr.pulseMu.Unlock()

	// 3. Concurrent AutoArmOAuthWindow + StopOAuthWindow must remain race-free and respect manual stop cooldown.
	if _, err := mgr.Start(context.Background()); err != nil {
		t.Fatalf("Restart: %v", err)
	}
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			mgr.AutoArmOAuthWindow("accounts.google.com", "Antigravity.exe")
			mgr.AutoArmOAuthWindow("challenges.cloudflare.com", "chrome.exe")
			if idx%3 == 0 {
				mgr.StopOAuthWindow()
			}
		}(i)
	}
	wg.Wait()
	stFinal := mgr.StopOAuthWindow()
	if stFinal.OAuthActive {
		t.Fatalf("expected OAuth inactive after StopOAuthWindow, got %+v", stFinal)
	}
	mgr.AutoArmOAuthWindow("challenges.cloudflare.com", "Antigravity.exe")
	if stCooldown := mgr.Status(); stCooldown.OAuthActive {
		t.Fatalf("expected AutoArmOAuthWindow to respect 60s manual stop cooldown")
	}
}

func TestManagerStopAGProxyEnvRaceAndLiveTrialOverridePreservation(t *testing.T) {
	t.Setenv("PIXEL_TEST_LOCAL_SANDBOX", "1")

	cfgPath := filepath.Join(t.TempDir(), "config.json")
	rawCfg, _ := json.Marshal(map[string]any{
		"pac_port":           0,
		"http_proxy_port":    0,
		"socks_port":         0,
		"apply_system_proxy": true,
		"profile":            "auto",
		"sticky_region":      "NL",
	})
	if err := os.WriteFile(cfgPath, rawCfg, 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	store, err := config.NewStore(cfgPath)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	mgr := NewManager(store)
	defer func() { _, _ = mgr.Stop() }()

	var envMu sync.Mutex
	curAGEnv := ""
	mgr.configureSysProxyFn = func(string, int, bool) error { return nil }
	mgr.rollbackSysProxyFn = func(bool) error { return nil }
	mgr.setAGProxyEnvFn = func(v string) error {
		envMu.Lock()
		curAGEnv = v
		envMu.Unlock()
		return nil
	}

	// Keep sandbox=true during Start/SwitchTransportProfile/SwitchRegion so zero real network dials occur.
	if _, err := mgr.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}

	// Uncommitted trial profile + region must survive ApplyLiveSettings().
	_ = mgr.SwitchTransportProfile(context.Background(), "stealth")
	_ = mgr.SwitchRegion(context.Background(), "AT", true)
	mgr.ApplyLiveSettings()
	mgr.mu.Lock()
	liveProf := mgr.liveProfile
	liveReg := mgr.liveRegion
	mgr.systemProxyApplied = true
	mgr.mu.Unlock()
	if liveProf != "stealth" || liveReg != "AT" {
		t.Fatalf("expected live overrides (stealth, AT) preserved, got (%q, %q)", liveProf, liveReg)
	}
	if got := mgr.EffectiveProfile(); got != "stealth" {
		t.Fatalf("expected EffectiveProfile()=stealth while live trial active, got %q", got)
	}
	if st := mgr.Status(); st.Profile != "stealth" {
		t.Fatalf("expected StatusDTO.Profile=stealth while live trial active, got %q", st.Profile)
	}

	// ReconnectForProfile (committed profile switch) must leave liveProfile cleared so store config stays authoritative.
	if err := mgr.ReconnectForProfile(context.Background(), "auto"); err != nil {
		t.Fatalf("ReconnectForProfile(auto): %v", err)
	}
	mgr.mu.Lock()
	liveProfAfterReconnect := mgr.liveProfile
	mgr.mu.Unlock()
	if liveProfAfterReconnect != "" {
		t.Fatalf("expected ReconnectForProfile to clear liveProfile override, got %q", liveProfAfterReconnect)
	}
	if got := mgr.EffectiveProfile(); got != "auto" {
		t.Fatalf("expected EffectiveProfile()=auto after ReconnectForProfile, got %q", got)
	}

	// Enable mocked WinINet/AG_LS_PROXY sync and race ForceReapplySystemProxy/ApplyLiveSettings against Stop().
	mgr.SetSandboxMode(false)
	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = mgr.ForceReapplySystemProxy()
			mgr.ApplyLiveSettings()
		}()
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		_, _ = mgr.Stop()
	}()
	wg.Wait()

	// Stale generation configureSystemProxyGuarded call after Stop() must be a no-op and never clobber AG_LS_PROXY.
	gen := mgr.lifecycleGen.Load()
	if applied, _ := mgr.configureSystemProxyGuarded(gen, "http://127.0.0.1:17900/proxy.pac", 17900); applied {
		t.Fatalf("expected configureSystemProxyGuarded to refuse stopped manager")
	}
	envMu.Lock()
	gotEnv := curAGEnv
	envMu.Unlock()
	if gotEnv != "" {
		t.Fatalf("expected AG_LS_PROXY rolled back to empty after Stop(), got %q", gotEnv)
	}
}

func encodeTestCNGECS1PubKey(t *testing.T, pub *ecdsa.PublicKey) string {
	t.Helper()
	blob := make([]byte, 72)
	copy(blob[0:4], "ECS1")
	binary.LittleEndian.PutUint32(blob[4:8], 32)
	pub.X.FillBytes(blob[8:40])
	pub.Y.FillBytes(blob[40:72])
	return base64.StdEncoding.EncodeToString(blob)
}

func signTestPTM3Manifest(t *testing.T, priv *ecdsa.PrivateKey, aesKey []byte, doc core.ManifestDocument) string {
	t.Helper()
	plain, err := json.Marshal(doc)
	if err != nil {
		t.Fatalf("marshal manifest doc: %v", err)
	}
	padLen := aes.BlockSize - (len(plain) % aes.BlockSize)
	padded := make([]byte, len(plain)+padLen)
	copy(padded, plain)
	for i := len(plain); i < len(padded); i++ {
		padded[i] = byte(padLen)
	}
	block, err := aes.NewCipher(aesKey)
	if err != nil {
		t.Fatalf("aes.NewCipher: %v", err)
	}
	ivAndCipher := make([]byte, aes.BlockSize+len(padded))
	if _, err := rand.Read(ivAndCipher[:aes.BlockSize]); err != nil {
		t.Fatalf("rand IV: %v", err)
	}
	cipher.NewCBCEncrypter(block, ivAndCipher[:aes.BlockSize]).CryptBlocks(ivAndCipher[aes.BlockSize:], padded)

	digest := sha256.Sum256(ivAndCipher)
	r, s, err := ecdsa.Sign(rand.Reader, priv, digest[:])
	if err != nil {
		t.Fatalf("ecdsa.Sign: %v", err)
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[0:32])
	s.FillBytes(sig[32:64])

	return "PTM3." + base64.RawURLEncoding.EncodeToString(ivAndCipher) + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func TestManagerRefreshManifestHotAppliesAddedAndRemovedRegions(t *testing.T) {
	t.Setenv("PIXEL_TEST_LOCAL_SANDBOX", "1")

	tmpDir := t.TempDir()
	cfgPath := filepath.Join(tmpDir, "config.json")
	cachePath := filepath.Join(tmpDir, "nodes_v3.cache.enc")
	verPath := filepath.Join(tmpDir, "manifest_ver.dat")

	rawCfg, _ := json.Marshal(map[string]any{
		"pac_port":           0,
		"http_proxy_port":    0,
		"socks_port":         0,
		"apply_system_proxy": false,
	})
	if err := os.WriteFile(cfgPath, rawCfg, 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	aesKey := make([]byte, 32)
	if _, err := rand.Read(aesKey); err != nil {
		t.Fatalf("rand aesKey: %v", err)
	}
	mOpts := core.ManifestVerifierOptions{
		PubKeyB64:       encodeTestCNGECS1PubKey(t, &priv.PublicKey),
		AesKeyHex:       hex.EncodeToString(aesKey),
		VersionFilePath: verPath,
		CacheFilePath:   cachePath,
		AllowSameVer:    true,
	}

	nowUTC := time.Now().UTC().Format(time.RFC3339)
	const testSecret = "test-manifest-secret-0123456789"
	atNode := core.NodeConfig{
		Name:    "Primary-Edge-443",
		Region:  "at",
		Host:    "198.51.100.1",
		Port:    443,
		TLS:     true,
		Mux:     true,
		PWP5:    true,
		Hydra16: "/api/v5/c/sync",
		Secret:  testSecret,
	}
	atV5 := core.V5TransportEntry{
		ID:       "at-phantom-443",
		Carrier:  "phantom-tls",
		Endpoint: "198.51.100.1:443",
		Region:   "AT",
		SNI:      "www.orf.at",
	}
	fiNode := core.NodeConfig{
		Name:    "FI-Edge-443",
		Region:  "fi",
		Host:    "198.51.100.2",
		Port:    443,
		TLS:     true,
		Mux:     true,
		PWP5:    true,
		Hydra16: "/api/v5/c/sync",
		Secret:  testSecret,
	}
	fiV5 := core.V5TransportEntry{
		ID:       "fi-phantom-443",
		Carrier:  "phantom-tls",
		Endpoint: "198.51.100.2:443",
		Region:   "FI",
		SNI:      "www.heise.de",
	}

	v1Env := signTestPTM3Manifest(t, priv, aesKey, core.ManifestDocument{
		Ver:          1,
		IssuedUTC:    nowUTC,
		Secret:       testSecret,
		Nodes:        []core.NodeConfig{atNode},
		V5Transports: []core.V5TransportEntry{atV5},
	})
	if err := core.WriteCachedManifestEnvelope(cachePath, v1Env); err != nil {
		t.Fatalf("write v1 cache: %v", err)
	}

	store, err := config.NewStore(cfgPath)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	mgr := NewManager(store)
	defer func() { _, _ = mgr.Stop() }()

	mgr.mu.Lock()
	mgr.manifestVer = 0
	mgr.manifestDoc = nil
	mgr.manifestOptsOverride = &mOpts
	mgr.mu.Unlock()

	if _, err := mgr.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}

	st1 := mgr.Status()
	if st1.ManifestVersion != 1 {
		t.Fatalf("expected initial ManifestVersion=1, got %d", st1.ManifestVersion)
	}
	if hasRegionCode(st1.AvailableRegions, "FI") {
		t.Fatalf("expected FI absent in v1, got %+v", st1.AvailableRegions)
	}
	if mgr.RefreshManifest(context.Background(), false) {
		t.Fatalf("expected RefreshManifest to return false when cache version is unchanged")
	}

	// v2 adds FI -> RefreshManifest hot-adds FI ("Финляндия", fast) without restart.
	v2Env := signTestPTM3Manifest(t, priv, aesKey, core.ManifestDocument{
		Ver:          2,
		IssuedUTC:    nowUTC,
		Secret:       testSecret,
		Nodes:        []core.NodeConfig{atNode, fiNode},
		V5Transports: []core.V5TransportEntry{atV5, fiV5},
	})
	if err := core.WriteCachedManifestEnvelope(cachePath, v2Env); err != nil {
		t.Fatalf("write v2 cache: %v", err)
	}
	if !mgr.RefreshManifest(context.Background(), false) {
		t.Fatalf("expected RefreshManifest(v2) to return true")
	}

	st2 := mgr.Status()
	if st2.ManifestVersion != 2 {
		t.Fatalf("expected ManifestVersion=2 after v2 refresh, got %d", st2.ManifestVersion)
	}
	var foundFI *RegionOptionDTO
	for i := range st2.AvailableRegions {
		if st2.AvailableRegions[i].Code == "FI" {
			foundFI = &st2.AvailableRegions[i]
			break
		}
	}
	if foundFI == nil || foundFI.Label != "Финляндия" || foundFI.Status != "fast" {
		t.Fatalf("expected FI (Финляндия, fast) in AvailableRegions, got %+v", st2.AvailableRegions)
	}

	// Verify newly added region labels (GB, CH, PL) match PixelRescue_v4 regions.
	if regionLabelRU("GB") != "Великобритания" || regionLabelRU("CH") != "Швейцария" || regionLabelRU("PL") != "Польша" {
		t.Fatalf("unexpected Russian labels for GB/CH/PL: %q %q %q", regionLabelRU("GB"), regionLabelRU("CH"), regionLabelRU("PL"))
	}
	if inferRegionCodeFromText("GB-Edge-443") != "GB" || inferRegionCodeFromText("ch-phantom-443") != "CH" || inferRegionCodeFromText("PL-Mux-25443") != "PL" {
		t.Fatalf("failed to infer GB/CH/PL region codes from text")
	}

	// Pin sticky region to FI, then ship v3 (AT only) -> hot-removes FI and falls back StickyRegion to "auto" without restart.
	if _, err := store.SetStickyRegion("FI"); err != nil {
		t.Fatalf("SetStickyRegion(FI): %v", err)
	}
	if got := mgr.Status().StickyRegion; got != "FI" {
		t.Fatalf("expected StickyRegion=FI while FI is present, got %q", got)
	}

	v3Env := signTestPTM3Manifest(t, priv, aesKey, core.ManifestDocument{
		Ver:          3,
		IssuedUTC:    nowUTC,
		Secret:       testSecret,
		Nodes:        []core.NodeConfig{atNode},
		V5Transports: []core.V5TransportEntry{atV5},
	})
	if err := core.WriteCachedManifestEnvelope(cachePath, v3Env); err != nil {
		t.Fatalf("write v3 cache: %v", err)
	}
	if !mgr.RefreshManifest(context.Background(), false) {
		t.Fatalf("expected RefreshManifest(v3) to return true")
	}

	st3 := mgr.Status()
	if st3.ManifestVersion != 3 {
		t.Fatalf("expected ManifestVersion=3 after v3 refresh, got %d", st3.ManifestVersion)
	}
	if st3.State == "disconnected" {
		t.Fatalf("expected Manager to remain running without restart, got state=%q", st3.State)
	}
	if hasRegionCode(st3.AvailableRegions, "FI") {
		t.Fatalf("expected FI hot-removed in v3, got %+v", st3.AvailableRegions)
	}
	if !hasRegionCode(st3.AvailableRegions, "AT") {
		t.Fatalf("expected AT preserved in v3, got %+v", st3.AvailableRegions)
	}
	if st3.StickyRegion != "auto" {
		t.Fatalf("expected sticky FI to auto-fall back to 'auto' when FI removed, got %q", st3.StickyRegion)
	}
}

func TestManagerRefreshManifestHealsStrippedSameVersionAndBlocksDowngrade(t *testing.T) {
	t.Setenv("PIXEL_TEST_LOCAL_SANDBOX", "1")

	tmpDir := t.TempDir()
	cfgPath := filepath.Join(tmpDir, "config.json")
	cachePath := filepath.Join(tmpDir, "nodes_v3.cache.enc")
	verPath := filepath.Join(tmpDir, "manifest_ver.dat")

	rawCfg, _ := json.Marshal(map[string]any{
		"pac_port":           0,
		"http_proxy_port":    0,
		"socks_port":         0,
		"apply_system_proxy": false,
	})
	if err := os.WriteFile(cfgPath, rawCfg, 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	aesKey := make([]byte, 32)
	if _, err := rand.Read(aesKey); err != nil {
		t.Fatalf("rand aesKey: %v", err)
	}
	mOpts := core.ManifestVerifierOptions{
		PubKeyB64:       encodeTestCNGECS1PubKey(t, &priv.PublicKey),
		AesKeyHex:       hex.EncodeToString(aesKey),
		VersionFilePath: verPath,
		CacheFilePath:   cachePath,
		AllowSameVer:    true,
	}

	nowUTC := time.Now().UTC().Format(time.RFC3339)
	const testSecret = "test-manifest-secret-0123456789"
	atNode := core.NodeConfig{
		Name:    "Primary-Edge-443",
		Region:  "at",
		Host:    "198.51.100.1",
		Port:    443,
		TLS:     true,
		Mux:     true,
		PWP5:    true,
		Hydra16: "/api/v5/c/sync",
		Secret:  testSecret,
	}
	euNode := core.NodeConfig{
		Name:    "Standby-443",
		Region:  "eu",
		Host:    "198.51.100.2",
		Port:    443,
		TLS:     true,
		Mux:     true,
		PWP5:    true,
		Hydra16: "/api/v5/c/sync",
		Secret:  testSecret,
	}
	nlNode := core.NodeConfig{
		Name:    "NL-Edge-443",
		Region:  "nl",
		Host:    "198.51.100.3",
		Port:    443,
		TLS:     true,
		Mux:     true,
		PWP5:    true,
		Hydra16: "/api/v5/c/sync",
		Secret:  testSecret,
	}
	nlV5 := core.V5TransportEntry{
		ID:       "ptls-nl-heise",
		Carrier:  "phantom-tls",
		Endpoint: "198.51.100.3:443",
		Region:   "NL",
		SNI:      "www.heise.de",
	}
	atV5 := core.V5TransportEntry{
		ID:       "ptls-at-orf",
		Carrier:  "phantom-tls",
		Endpoint: "198.51.100.1:443",
		Region:   "AT",
		SNI:      "www.orf.at",
	}

	strippedEnv := signTestPTM3Manifest(t, priv, aesKey, core.ManifestDocument{
		Ver:       10,
		IssuedUTC: nowUTC,
		Secret:    testSecret,
		Nodes:     []core.NodeConfig{atNode, euNode},
	})
	fullEnv := signTestPTM3Manifest(t, priv, aesKey, core.ManifestDocument{
		Ver:          10,
		IssuedUTC:    nowUTC,
		Secret:       testSecret,
		Nodes:        []core.NodeConfig{atNode, nlNode},
		V5Transports: []core.V5TransportEntry{nlV5, atV5},
	})

	// 1. Seed manager with stripped v10 (0 V5Transports, only AT + EU) -> AvailableRegions has [auto, AT].
	if err := core.WriteCachedManifestEnvelope(cachePath, strippedEnv); err != nil {
		t.Fatalf("write stripped v10 cache: %v", err)
	}
	store, err := config.NewStore(cfgPath)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	mgr := NewManager(store)
	defer func() { _, _ = mgr.Stop() }()

	mgr.mu.Lock()
	mgr.manifestVer = 0
	mgr.manifestDoc = nil
	mgr.manifestSrc = ""
	mgr.manifestOptsOverride = &mOpts
	mgr.mu.Unlock()

	if _, err := mgr.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}

	st1 := mgr.Status()
	if st1.ManifestVersion != 10 {
		t.Fatalf("expected ManifestVersion=10, got %d", st1.ManifestVersion)
	}
	if len(st1.AvailableRegions) != 2 || st1.AvailableRegions[0].Code != "auto" || st1.AvailableRegions[1].Code != "AT" {
		t.Fatalf("expected initial AvailableRegions=[auto, AT], got %+v", st1.AvailableRegions)
	}

	// 2. Write full v10 (with V5Transports for NL + AT) to cache and call RefreshManifest(ctx, false) -> true, NL + AT present.
	if err := core.WriteCachedManifestEnvelope(cachePath, fullEnv); err != nil {
		t.Fatalf("write full v10 cache: %v", err)
	}
	if !mgr.RefreshManifest(context.Background(), false) {
		t.Fatalf("expected RefreshManifest(full v10) to heal stripped v10 and return true")
	}

	st2 := mgr.Status()
	if st2.ManifestVersion != 10 {
		t.Fatalf("expected ManifestVersion=10 after heal, got %d", st2.ManifestVersion)
	}
	if !hasRegionCode(st2.AvailableRegions, "NL") || !hasRegionCode(st2.AvailableRegions, "AT") {
		t.Fatalf("expected NL and AT in AvailableRegions after heal, got %+v", st2.AvailableRegions)
	}

	// 3. Call RefreshManifest(ctx, false) again with unchanged full v10 -> returns false.
	if mgr.RefreshManifest(context.Background(), false) {
		t.Fatalf("expected RefreshManifest with unchanged full v10 to return false")
	}

	// 4. Write stripped v10 back to cache and call RefreshManifest(ctx, false) -> returns false, NL and V5Transports stay intact.
	if err := core.WriteCachedManifestEnvelope(cachePath, strippedEnv); err != nil {
		t.Fatalf("write stripped v10 downgrade cache: %v", err)
	}
	if mgr.RefreshManifest(context.Background(), false) {
		t.Fatalf("expected RefreshManifest to block same-version stripped downgrade")
	}

	st4 := mgr.Status()
	if !hasRegionCode(st4.AvailableRegions, "NL") || !hasRegionCode(st4.AvailableRegions, "AT") {
		t.Fatalf("expected NL and AT preserved after blocked downgrade, got %+v", st4.AvailableRegions)
	}
	mgr.mu.Lock()
	gotV5Len := len(mgr.manifestDoc.V5Transports)
	mgr.mu.Unlock()
	if gotV5Len != 2 {
		t.Fatalf("expected 2 V5Transports to stay intact after blocked downgrade, got %d", gotV5Len)
	}
}

func newTestUpdateStore(t *testing.T) *config.Store {
	t.Helper()
	cfgPath := filepath.Join(t.TempDir(), "config.json")
	rawCfg, _ := json.Marshal(map[string]any{
		"pac_port":           0,
		"http_proxy_port":    0,
		"socks_port":         0,
		"apply_system_proxy": false,
	})
	if err := os.WriteFile(cfgPath, rawCfg, 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	store, err := config.NewStore(cfgPath)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	return store
}

func testUpdateManifestDoc(ver, sha string) *core.ManifestDocument {
	return &core.ManifestDocument{
		Ver:           99,
		LatestVersion: ver,
		PlatformAssets: map[string]core.PlatformAsset{
			core.PlatformAssetKeyWindowsV4AMD64: {
				URL:    "https://github.com/keenfolk1-lgtm/antigravity-unlocker/releases/download/v" + strings.TrimPrefix(ver, "v") + "/PixelTunnel_v4.exe",
				SHA256: sha,
			},
		},
	}
}

func TestManagerUpdateDiscoveryStopsAtAvailableAndDismissWorks(t *testing.T) {
	sha := strings.Repeat("a", 64)
	doc450 := testUpdateManifestDoc("4.5.0", sha)
	doc460 := testUpdateManifestDoc("4.6.0", strings.Repeat("d", 64))

	t.Setenv("PIXEL_TEST_LOCAL_SANDBOX", "")
	mgr := NewManager(newTestUpdateStore(t))
	mgr.SetSandboxMode(false)
	var dlCalls atomic.Int32
	mgr.downloadUpdateFn = func(context.Context, *core.UpdateCandidate, string, string, func(int64, int64)) error {
		dlCalls.Add(1)
		return nil
	}
	mgr.SetQuitForUpdateHook(func() {})

	// Discovery MUST stop at "available" and NEVER auto-download even with quit hook set and sandbox disabled.
	mgr.checkManifestForAppUpdate(doc450)
	time.Sleep(30 * time.Millisecond)
	if dlCalls.Load() != 0 {
		t.Fatalf("expected discovery to never auto-download, got %d download calls", dlCalls.Load())
	}
	st := mgr.Status()
	if st.UpdateState != "available" || st.UpdateAvailableVersion != "v4.5.0" {
		t.Fatalf("expected UpdateState=available for v4.5.0, got %+v", st)
	}

	// DismissUpdate hides banner and suppresses identical version on subsequent manifest checks.
	mgr.DismissUpdate()
	st = mgr.Status()
	if st.UpdateState != "" || st.UpdateAvailableVersion != "" {
		t.Fatalf("expected dismissed banner to be hidden, got state=%q ver=%q", st.UpdateState, st.UpdateAvailableVersion)
	}
	mgr.checkManifestForAppUpdate(doc450)
	st = mgr.Status()
	if st.UpdateState != "" || st.UpdateAvailableVersion != "" {
		t.Fatalf("expected same version v4.5.0 to stay suppressed after dismiss, got state=%q ver=%q", st.UpdateState, st.UpdateAvailableVersion)
	}

	// Strictly newer version v4.6.0 MUST supersede dismiss and re-show "available" without auto-downloading.
	mgr.checkManifestForAppUpdate(doc460)
	time.Sleep(30 * time.Millisecond)
	if dlCalls.Load() != 0 {
		t.Fatalf("expected newer version discovery to still never auto-download, got %d calls", dlCalls.Load())
	}
	st = mgr.Status()
	if st.UpdateState != "available" || st.UpdateAvailableVersion != "v4.6.0" {
		t.Fatalf("expected newer v4.6.0 to re-show available banner, got state=%q ver=%q", st.UpdateState, st.UpdateAvailableVersion)
	}
}

func TestBuildUpdateLaunchArgs(t *testing.T) {
	// Connected GUI launch (empty preserve) adds --connect.
	if got := strings.Join(buildUpdateLaunchArgs(nil, true, "pac", false, false), " "); got != "--connect" {
		t.Fatalf("connected PAC args = %q, want --connect", got)
	}
	// Connected tray launch preserves --tray and adds --connect once.
	if got := strings.Join(buildUpdateLaunchArgs([]string{"--tray", "--tray", "--replace"}, true, "pac", false, false), " "); got != "--tray --connect" {
		t.Fatalf("connected tray args = %q, want --tray --connect", got)
	}
	// Connected elevated Smart TUN adds --mode tun (without --full-tun) and --connect.
	if got := strings.Join(buildUpdateLaunchArgs([]string{"--tray"}, true, "tun", false, true), " "); got != "--tray --mode tun --connect" {
		t.Fatalf("connected elevated Smart TUN args = %q, want --tray --mode tun --connect", got)
	}
	// Connected elevated Full TUN adds --mode tun --full-tun and --connect.
	if got := strings.Join(buildUpdateLaunchArgs([]string{"--tray"}, true, "tun", true, true), " "); got != "--tray --mode tun --full-tun --connect" {
		t.Fatalf("connected elevated Full TUN args = %q, want --tray --mode tun --full-tun --connect", got)
	}
	// Disconnected GUI launch does not force --connect.
	if got := strings.Join(buildUpdateLaunchArgs([]string{"--tray"}, false, "pac", false, false), " "); got != "--tray" {
		t.Fatalf("disconnected tray args = %q, want --tray", got)
	}
	// Existing --mode and --connect are preserved without duplication.
	if got := strings.Join(buildUpdateLaunchArgs([]string{"--mode", "tun", "--connect"}, true, "tun", false, true), " "); got != "--mode tun --connect" {
		t.Fatalf("preserved mode+connect args = %q, want --mode tun --connect", got)
	}
}

func TestManagerSelfUpdateLifecycleTransitionsAndLaunch(t *testing.T) {
	t.Setenv("PIXEL_TEST_LOCAL_SANDBOX", "1")
	store := newTestUpdateStore(t)
	mgr := NewManager(store)
	mgr.SetSandboxMode(false)
	t.Setenv("PIXEL_TEST_LOCAL_SANDBOX", "")

	sum := sha256.Sum256([]byte("staged"))
	sha := hex.EncodeToString(sum[:])
	doc := testUpdateManifestDoc("4.5.0", sha)

	var (
		mu           sync.Mutex
		seenStates   []string
		seenPct      int
		launchedPath string
		launchedArgs []string
		quitCalled   atomic.Bool
		doneCh       = make(chan struct{})
	)

	mgr.SetPreserveLaunchArgs([]string{"--tray"})
	mgr.mu.Lock()
	mgr.running = true
	mgr.mu.Unlock()
	mgr.currentExeFn = func() (string, error) {
		return filepath.Join(filepath.Dir(store.Path()), "PixelTunnel_v4.exe"), nil
	}
	mgr.updateSleepFn = func(time.Duration) {}
	mgr.downloadUpdateFn = func(_ context.Context, cand *core.UpdateCandidate, _ string, destPath string, progress func(int64, int64)) error {
		mu.Lock()
		seenStates = append(seenStates, mgr.Status().UpdateState)
		mu.Unlock()
		progress(42, 100)
		mu.Lock()
		seenPct = mgr.Status().UpdateProgressPct
		mu.Unlock()
		if err := os.MkdirAll(filepath.Dir(destPath), 0o755); err != nil {
			return err
		}
		return os.WriteFile(destPath, []byte("staged"), 0o755)
	}
	mgr.verifySelftestFn = func(_ context.Context, _ string) error {
		mu.Lock()
		seenStates = append(seenStates, mgr.Status().UpdateState)
		mu.Unlock()
		return nil
	}
	mgr.stageAndSwapFn = func(curExe, stagedExe string) (string, string, bool, error) {
		mu.Lock()
		seenStates = append(seenStates, mgr.Status().UpdateState)
		mu.Unlock()
		return curExe, curExe + ".old", true, nil
	}
	mgr.launchReplaceFn = func(exePath string, extraArgs []string) error {
		mu.Lock()
		launchedPath = exePath
		launchedArgs = append([]string(nil), extraArgs...)
		mu.Unlock()
		return nil
	}
	mgr.SetQuitForUpdateHook(func() {
		quitCalled.Store(true)
		close(doneCh)
	})

	// Discovery stops at "available".
	mgr.checkManifestForAppUpdate(doc)
	if st := mgr.Status(); st.UpdateState != "available" || st.UpdateAvailableVersion != "v4.5.0" {
		t.Fatalf("expected UpdateState=available before manual trigger, got %+v", st)
	}

	// User clicks "Обновить" -> TriggerManualUpdate runs full pipeline and appends --connect because tunnel is running.
	if err := mgr.TriggerManualUpdate(); err != nil {
		t.Fatalf("TriggerManualUpdate: %v", err)
	}

	select {
	case <-doneCh:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for manual update quit hook")
	}

	mu.Lock()
	defer mu.Unlock()
	if strings.Join(seenStates, ",") != "downloading,verifying,installing" {
		t.Fatalf("unexpected state transitions: %v", seenStates)
	}
	if seenPct != 42 {
		t.Fatalf("expected progress pct 42 during download, got %d", seenPct)
	}
	if !strings.HasSuffix(launchedPath, "PixelTunnel_v4.exe") {
		t.Fatalf("unexpected launchPath %q", launchedPath)
	}
	if strings.Join(launchedArgs, " ") != "--tray --connect" {
		t.Fatalf("unexpected launch args (expected --tray --connect when running): %v", launchedArgs)
	}
	if !quitCalled.Load() {
		t.Fatal("expected quit hook to be invoked")
	}
}

func TestManagerSelfUpdateFailureAndManualRetry(t *testing.T) {
	t.Setenv("PIXEL_TEST_LOCAL_SANDBOX", "1")
	store := newTestUpdateStore(t)
	mgr := NewManager(store)
	mgr.SetSandboxMode(false)
	t.Setenv("PIXEL_TEST_LOCAL_SANDBOX", "")

	sum := sha256.Sum256([]byte("bad"))
	sha := hex.EncodeToString(sum[:])
	doc := testUpdateManifestDoc("4.5.0", sha)

	var (
		dlAttempts atomic.Int32
		quitCalled atomic.Bool
		failVerify atomic.Bool
		doneCh     = make(chan struct{})
	)
	failVerify.Store(true)

	mgr.currentExeFn = func() (string, error) {
		return filepath.Join(filepath.Dir(store.Path()), "PixelTunnel_v4.exe"), nil
	}
	mgr.updateSleepFn = func(time.Duration) {}
	mgr.downloadUpdateFn = func(_ context.Context, _ *core.UpdateCandidate, _ string, destPath string, _ func(int64, int64)) error {
		dlAttempts.Add(1)
		if err := os.MkdirAll(filepath.Dir(destPath), 0o755); err != nil {
			return err
		}
		return os.WriteFile(destPath, []byte("bad"), 0o755)
	}
	mgr.verifySelftestFn = func(_ context.Context, _ string) error {
		if failVerify.Load() {
			return core.ErrUpdateSelftestFailed
		}
		return nil
	}
	mgr.stageAndSwapFn = func(curExe, _ string) (string, string, bool, error) {
		return curExe, curExe + ".old", true, nil
	}
	mgr.launchReplaceFn = func(_ string, _ []string) error {
		return nil
	}
	mgr.SetQuitForUpdateHook(func() {
		quitCalled.Store(true)
		close(doneCh)
	})

	mgr.mu.Lock()
	mgr.manifestDoc = doc
	mgr.mu.Unlock()

	mgr.checkManifestForAppUpdate(doc)
	if err := mgr.TriggerManualUpdate(); err != nil {
		t.Fatalf("first TriggerManualUpdate: %v", err)
	}

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		st := mgr.Status()
		if st.UpdateState == "error" {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}

	st := mgr.Status()
	if st.UpdateState != "error" || st.UpdateError == "" {
		t.Fatalf("expected UpdateState=error with message, got %+v", st)
	}
	if quitCalled.Load() {
		t.Fatal("quit hook must NOT be called when selftest fails")
	}

	// Re-checking identical manifest must keep error state and must not auto-retry.
	mgr.checkManifestForAppUpdate(doc)
	time.Sleep(30 * time.Millisecond)
	if dlAttempts.Load() != 1 || mgr.Status().UpdateState != "error" {
		t.Fatalf("expected error state preserved without auto-retry, attempts=%d state=%q", dlAttempts.Load(), mgr.Status().UpdateState)
	}

	// Manual TriggerManualUpdate() retries cleanly.
	failVerify.Store(false)
	if err := mgr.TriggerManualUpdate(); err != nil {
		t.Fatalf("TriggerManualUpdate retry: %v", err)
	}
	select {
	case <-doneCh:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for TriggerManualUpdate retry completion")
	}
	if dlAttempts.Load() != 2 || !quitCalled.Load() {
		t.Fatalf("expected retry attempt=2 and quitCalled=true, got attempts=%d quit=%v", dlAttempts.Load(), quitCalled.Load())
	}
}

func TestRegionPulseHealthClassificationTTLAndCacheKey(t *testing.T) {
	if st, valid := classifyRegionPulseHealth(&core.AIPulseResponse{Providers: map[string]core.AIProviderPulse{}}); valid || st != "" {
		t.Fatalf("empty Providers must be invalid, got (%q, %v)", st, valid)
	}
	// Single-provider 403 (even if probeSingleAIHost tagged Status="ok") -> warn, not fail.
	stSingle403, valid := classifyRegionPulseHealth(&core.AIPulseResponse{
		OK: true,
		Providers: map[string]core.AIProviderPulse{
			"gemini": {Status: "ok", HTTPCode: 200},
			"claude": {Status: "ok", HTTPCode: 200},
			"openai": {Status: "ok", HTTPCode: 403},
		},
	})
	if !valid || stSingle403 != "warn" {
		t.Fatalf("expected single 403 with healthy peers -> warn, got (%q, %v)", stSingle403, valid)
	}
	// Single-provider down/timeout with healthy peers -> warn, not fail.
	stSingleDown, _ := classifyRegionPulseHealth(&core.AIPulseResponse{
		OK: true,
		Providers: map[string]core.AIProviderPulse{
			"gemini": {Status: "ok", HTTPCode: 200},
			"claude": {Status: "ok", HTTPCode: 200},
			"openai": {Status: "down", HTTPCode: 0},
		},
	})
	if stSingleDown != "warn" {
		t.Fatalf("expected single down with healthy peers -> warn, got %q", stSingleDown)
	}
	// Multi-provider 403 or all-down -> fail.
	stMulti403, _ := classifyRegionPulseHealth(&core.AIPulseResponse{
		OK: true,
		Providers: map[string]core.AIProviderPulse{
			"gemini": {Status: "ok", HTTPCode: 200},
			"claude": {Status: "ok", HTTPCode: 403},
			"openai": {Status: "ok", HTTPCode: 403},
		},
	})
	if stMulti403 != "fail" {
		t.Fatalf("expected >=2 403s -> fail, got %q", stMulti403)
	}

	// snapshotRegionHealth uses m.now() cleanly for 3m warn/fail vs 10m ok expiry.
	mgr := NewManager(newTestUpdateStore(t))
	cur := time.Date(2026, 12, 8, 19, 0, 0, 0, time.UTC)
	mgr.nowFn = func() time.Time { return cur }
	mgr.pulseMu.Lock()
	mgr.regionHealth["NL"] = regionHealthEntry{state: "warn", expiresAt: cur.Add(3 * time.Minute)}
	mgr.regionHealth["AT"] = regionHealthEntry{state: "ok", expiresAt: cur.Add(10 * time.Minute)}
	mgr.pulseMu.Unlock()

	cur = cur.Add(4 * time.Minute)
	snap := mgr.snapshotRegionHealth()
	if _, hasNL := snap["NL"]; hasNL {
		t.Fatalf("expected 3m warn entry for NL to expire at +4m, got %+v", snap)
	}
	if snap["AT"] != "ok" {
		t.Fatalf("expected 10m ok entry for AT to remain at +4m, got %+v", snap)
	}

	// XRayRunner.QueryAIPulse cache bypasses stale node entry when ActiveNode changes.
	cfg := core.DefaultEngineConfig()
	cfg.ActiveNode = core.NodeConfig{Name: "Phantom-TLS:ptls-nl-heise"}
	xr := core.NewXRayRunner(func() *core.EngineConfig { return cfg }, nil, nil, nil)
	xr.InvalidateAIPulseCache()
	first := xr.QueryAIPulse(context.Background())
	if first == nil || first.Cached {
		t.Fatalf("expected initial uncached QueryAIPulse response, got %+v", first)
	}
	cfg.ActiveNode.Name = "Phantom-TLS:ptls-at-heise"
	second := xr.QueryAIPulse(context.Background())
	if second != nil && second.Cached {
		t.Fatalf("expected QueryAIPulse to bypass cache when ActiveNode changed, got Cached=true")
	}
}

func TestManagerNoSystemProxySessionPreservesConfigAndSkipsApply(t *testing.T) {
	t.Setenv("PIXEL_TEST_LOCAL_SANDBOX", "1")

	cfgPath := filepath.Join(t.TempDir(), "config.json")
	rawCfg, _ := json.Marshal(map[string]any{
		"pac_port":           0,
		"http_proxy_port":    0,
		"socks_port":         0,
		"apply_system_proxy": true,
	})
	if err := os.WriteFile(cfgPath, rawCfg, 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	store, err := config.NewStore(cfgPath)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	mgr := NewManager(store)

	var sysCalls atomic.Int32
	mgr.mu.Lock()
	mgr.sandboxMode = false
	mgr.configureSysProxyFn = func(string, int, bool) error {
		sysCalls.Add(1)
		return nil
	}
	mgr.setAGProxyEnvFn = func(string) error { return nil }
	mgr.rollbackSysProxyFn = func(bool) error { return nil }
	mgr.mu.Unlock()

	mgr.SetNoSystemProxySession(true)
	t.Cleanup(func() { _, _ = mgr.Stop() })

	st, err := mgr.Start(context.Background())
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	mgr.ApplyLiveSettings()
	if err := mgr.ForceReapplySystemProxy(); err != nil {
		t.Fatalf("ForceReapplySystemProxy: %v", err)
	}
	if sysCalls.Load() != 0 || st.SystemProxyApplied {
		t.Fatalf("expected SetNoSystemProxySession(true) to skip OS proxy apply, sysCalls=%d applied=%v",
			sysCalls.Load(), st.SystemProxyApplied)
	}
	if !store.Snapshot().ApplySystemProxy {
		t.Fatalf("expected persisted config ApplySystemProxy to remain true")
	}
}
