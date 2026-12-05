package engine

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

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
