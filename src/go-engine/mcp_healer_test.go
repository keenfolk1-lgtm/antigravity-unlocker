package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestInspectMCPConfigsReadOnlyAndStalePorts(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	unhealedPath := filepath.Join(dir, "mcp_config.json")
	stalePath := filepath.Join(dir, "cursor_mcp.json")
	healthyPath := filepath.Join(dir, "claude.json")
	missingPath := filepath.Join(dir, "does_not_exist.json")

	unhealedRaw := `{"mcpServers":{"fetch":{"command":"npx","args":["@mcp/fetch"]}}}`
	staleRaw := `{"mcpServers":{"gh":{"command":"node","env":{"NODE_USE_ENV_PROXY":"1","HTTP_PROXY":"http://127.0.0.1:17892","HTTPS_PROXY":"http://127.0.0.1:17892","NO_PROXY":"localhost,127.0.0.1,.ru"}}}}`
	healthyRaw := `{"projects":{"/app":{"mcpServers":{"fs":{"command":"node","env":{"NODE_USE_ENV_PROXY":"1","HTTP_PROXY":"http://127.0.0.1:17890","HTTPS_PROXY":"http://127.0.0.1:17890","NO_PROXY":"localhost,127.0.0.1,.ru"}}}}}}`

	for p, content := range map[string]string{
		unhealedPath: unhealedRaw,
		stalePath:    staleRaw,
		healthyPath:  healthyRaw,
	} {
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	paths := []string{unhealedPath, stalePath, healthyPath, missingPath}
	rep := InspectMCPConfigs(17890, paths)

	if rep.ConfigsScanned != 3 {
		t.Fatalf("ConfigsScanned = %d, want 3", rep.ConfigsScanned)
	}
	if rep.ServersTotal != 3 {
		t.Fatalf("ServersTotal = %d, want 3", rep.ServersTotal)
	}
	if rep.ServersNeedingHeal != 2 {
		t.Fatalf("ServersNeedingHeal = %d, want 2", rep.ServersNeedingHeal)
	}
	if len(rep.StalePortConfigs) != 1 || rep.StalePortConfigs[0] != stalePath {
		t.Fatalf("StalePortConfigs = %v, want [%s]", rep.StalePortConfigs, stalePath)
	}
	if len(rep.Errors) != 0 {
		t.Fatalf("unexpected inspect errors: %v", rep.Errors)
	}

	// Verify ZERO disk writes: original contents unchanged, no .pixel_backup or .pixel_meta.json created.
	for p, want := range map[string]string{
		unhealedPath: unhealedRaw,
		stalePath:    staleRaw,
		healthyPath:  healthyRaw,
	} {
		got, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != want {
			t.Fatalf("InspectMCPConfigs modified %s:\n got=%s\nwant=%s", p, string(got), want)
		}
		if _, err := os.Stat(p + ".pixel_backup"); !os.IsNotExist(err) {
			t.Fatalf("InspectMCPConfigs created backup file for %s", p)
		}
		if _, err := os.Stat(p + ".pixel_meta.json"); !os.IsNotExist(err) {
			t.Fatalf("InspectMCPConfigs created meta file for %s", p)
		}
	}

	// Now mutate via HealMCPConfigs and verify subsequent InspectMCPConfigs reports 0 needing heal & 0 stale.
	healRep := HealMCPConfigs(17890, paths...)
	if healRep.ServersHealed != 3 || len(healRep.UpdatedFiles) != 2 {
		t.Fatalf("unexpected HealMCPConfigs result: %+v", healRep)
	}
	afterRep := InspectMCPConfigs(17890, paths)
	if afterRep.ServersNeedingHeal != 0 || len(afterRep.StalePortConfigs) != 0 {
		t.Fatalf("expected 0 needing heal and 0 stale after HealMCPConfigs, got %+v", afterRep)
	}

	// If port relocates to 18890, InspectMCPConfigs flags all 3 files as stale port configs read-only.
	relocatedRep := InspectMCPConfigs(18890, paths)
	if relocatedRep.ServersNeedingHeal != 3 || len(relocatedRep.StalePortConfigs) != 3 {
		t.Fatalf("expected 3 needing heal and 3 stale after port change, got %+v", relocatedRep)
	}
}
