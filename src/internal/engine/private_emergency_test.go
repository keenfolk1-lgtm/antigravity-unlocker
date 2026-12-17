package engine

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"pixeltunnel-v4/internal/config"
	"pixeltunnel-v4/internal/core"
)

func TestManagerPrivateOverlayPreservesManifestUpdatesAndRegions(t *testing.T) {
	t.Setenv("PIXEL_TEST_LOCAL_SANDBOX", "1")

	tmpDir := t.TempDir()
	core.SetStateDir(tmpDir)
	t.Cleanup(func() { core.SetStateDir("") })

	cfgPath := filepath.Join(tmpDir, "config.json")
	cachePath := filepath.Join(tmpDir, "nodes_v3.cache.enc")
	verPath := filepath.Join(tmpDir, "manifest_ver.dat")
	privPath := filepath.Join(tmpDir, "private_nodes.json")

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
	docV10 := core.ManifestDocument{
		Ver:       10,
		IssuedUTC: nowUTC,
		Secret:    "public-v10-secret",
		Nodes: []core.NodeConfig{
			{Name: "FI-Edge-443", Region: "FI", Host: "198.51.100.1", Port: 443, PWP5: true, Mux: true, TLS: true},
		},
		V5Transports: []core.V5TransportEntry{
			{ID: "fi-phantom-443", Carrier: "phantom-tls", Endpoint: "198.51.100.1:443", Region: "FI", SNI: "www.heise.de"},
		},
	}
	if err := os.WriteFile(cachePath, []byte(signTestPTM3Manifest(t, priv, aesKey, docV10)), 0o600); err != nil {
		t.Fatalf("write cache v10: %v", err)
	}

	store, err := config.NewStore(cfgPath)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	mgr := NewManager(store)
	defer func() { _, _ = mgr.Stop() }()
	mgr.SetSandboxMode(true)
	mgr.mu.Lock()
	mgr.manifestVer = 0
	mgr.manifestDoc = nil
	mgr.manifestOptsOverride = &mOpts
	mgr.mu.Unlock()

	// Without private_nodes.json, US is completely absent.
	if !mgr.RefreshManifest(context.Background(), false) {
		t.Fatalf("expected initial RefreshManifest(v10) to apply")
	}
	regsWithout := mgr.Status().AvailableRegions
	if hasRegionCode(regsWithout, "US") {
		t.Fatalf("expected US hidden when private_nodes.json is absent, got %+v", regsWithout)
	}

	// Write private_nodes.json and verify overlay on RefreshManifest to public v11.
	privJSON := `{
  "secret": "private-us-secret",
  "v5_transports": [
    {"id": "us-private-25443", "carrier": "phantom-tls", "endpoint": "203.0.113.50:25443", "region": "US", "sni": "www.cloudflare.com", "emergency": true}
  ],
  "nodes": [
    {"name": "US-Private-8443", "region": "US", "host": "203.0.113.50", "port": 8443, "sni": "www.cloudflare.com", "pwp5": true, "mux": true, "tls": true, "emergency": true}
  ]
}`
	if err := os.WriteFile(privPath, []byte(privJSON), 0o600); err != nil {
		t.Fatalf("write private_nodes.json: %v", err)
	}
	mgr.privateNodesPath = privPath

	docV11 := docV10
	docV11.Ver = 11
	if err := os.WriteFile(cachePath, []byte(signTestPTM3Manifest(t, priv, aesKey, docV11)), 0o600); err != nil {
		t.Fatalf("write cache v11: %v", err)
	}
	if !mgr.RefreshManifest(context.Background(), false) {
		t.Fatalf("expected RefreshManifest(v11) to succeed without being blocked by private overlay")
	}
	if gotVer := core.ReadPersistedManifestVersion(verPath); gotVer != 11 {
		t.Fatalf("expected persisted public version 11, got %d", gotVer)
	}
	regsWith := mgr.Status().AvailableRegions
	var usDTO *RegionOptionDTO
	for i := range regsWith {
		if regsWith[i].Code == "US" {
			usDTO = &regsWith[i]
			break
		}
	}
	if usDTO == nil || usDTO.Status != "backup" || usDTO.Hint != "личный резерв" {
		t.Fatalf("expected US personal backup region, got %+v (all=%+v)", usDTO, regsWith)
	}
}
