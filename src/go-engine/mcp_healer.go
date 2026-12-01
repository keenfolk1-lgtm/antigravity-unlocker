package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const (
	// NodeMinMajorEnvProxy / NodeMinMinorEnvProxy mark Node 22.15+, where NODE_USE_ENV_PROXY=1 is built in.
	NodeMinMajorEnvProxy = 22
	NodeMinMinorEnvProxy = 15
)

// MCPHealReport summarizes scoped env injection inside AI IDE / CLI MCP configs.
type MCPHealReport struct {
	CheckedFiles     int      `json:"checked_files"`
	UpdatedFiles     []string `json:"updated_files,omitempty"`
	ServersHealed    int      `json:"servers_healed"`
	Backups          []string `json:"backups,omitempty"`
	NodeVersion      string   `json:"node_version,omitempty"`
	NodeSupportsEnv  bool     `json:"node_supports_env_proxy"`
	NodeNeedsUpgrade bool     `json:"node_needs_upgrade"`
	NodeWarning      string   `json:"node_warning,omitempty"`
	Errors           []string `json:"errors,omitempty"`
}

type mcpHealSavedEntry struct {
	HadEnv   bool              `json:"had_env"`
	Existed  map[string]bool   `json:"existed,omitempty"`
	PrevVals map[string]string `json:"prev_vals,omitempty"`
}

type mcpHealMeta struct {
	HTTPPort int                          `json:"http_port"`
	Entries  map[string]mcpHealSavedEntry `json:"entries"`
}

// DefaultMCPConfigPaths returns standard non-admin MCP JSON config paths under homeDir.
func DefaultMCPConfigPaths(homeDir string) []string {
	home := strings.TrimSpace(homeDir)
	if home == "" {
		if h, err := os.UserHomeDir(); err == nil {
			home = h
		}
	}
	if home == "" {
		return nil
	}
	return []string{
		filepath.Join(home, ".gemini", "antigravity", "mcp_config.json"),
		filepath.Join(home, ".cursor", "mcp.json"),
		filepath.Join(home, ".claude.json"),
	}
}

// ParseNodeSemver parses versions like "v22.15.0" or "24.1.2" and returns whether NODE_USE_ENV_PROXY=1 is supported.
func ParseNodeSemver(raw string) (clean string, supportsEnvProxy bool, ok bool) {
	s := strings.TrimSpace(raw)
	s = strings.TrimPrefix(strings.ToLower(s), "v")
	if idx := strings.IndexAny(s, "-+"); idx > 0 {
		s = s[:idx]
	}
	parts := strings.Split(s, ".")
	if len(parts) < 2 {
		return strings.TrimSpace(raw), false, false
	}
	maj, err1 := strconv.Atoi(parts[0])
	minV, err2 := strconv.Atoi(parts[1])
	if err1 != nil || err2 != nil || maj < 0 || minV < 0 {
		return strings.TrimSpace(raw), false, false
	}
	sup := maj > NodeMinMajorEnvProxy || (maj == NodeMinMajorEnvProxy && minV >= NodeMinMinorEnvProxy)
	return s, sup, true
}

// DetectNodeVersion checks installed `node -v` (bounded 2s timeout) for Node >= 22.15 NODE_USE_ENV_PROXY=1 support.
func DetectNodeVersion() (version string, supportsEnvProxy bool, warning string) {
	bin, err := exec.LookPath("node")
	if err != nil {
		return "", false, ""
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, bin, "-v").CombinedOutput()
	if err != nil {
		return "", false, ""
	}
	clean, sup, ok := ParseNodeSemver(string(out))
	if !ok {
		return strings.TrimSpace(string(out)), false, ""
	}
	if !sup {
		return clean, false, fmt.Sprintf(
			"Node %s detected (< 22.15): NODE_USE_ENV_PROXY=1 may be ignored without Admin Wintun TUN or stdio wrapper; update Node to 22.15+/24.",
			clean,
		)
	}
	return clean, true, ""
}

// HealMCPConfigs scopes NODE_USE_ENV_PROXY=1, HTTP_PROXY, HTTPS_PROXY, and NO_PROXY=localhost,127.0.0.1,.ru
// strictly inside each MCP server's "env" object (never mutating OS global env), saving backups for lossless rollback.
func HealMCPConfigs(httpPort int, customPaths ...string) MCPHealReport {
	var rep MCPHealReport
	ver, sup, warn := DetectNodeVersion()
	rep.NodeVersion = ver
	rep.NodeSupportsEnv = sup
	rep.NodeNeedsUpgrade = ver != "" && !sup
	rep.NodeWarning = warn

	if httpPort <= 0 {
		httpPort = DefaultHTTPPort
	}
	paths := customPaths
	if len(paths) == 0 {
		paths = DefaultMCPConfigPaths("")
	}
	proxyURL := fmt.Sprintf("http://127.0.0.1:%d", httpPort)
	desired := map[string]string{
		"NODE_USE_ENV_PROXY": "1",
		"HTTP_PROXY":         proxyURL,
		"HTTPS_PROXY":        proxyURL,
		"NO_PROXY":           "localhost,127.0.0.1,.ru",
	}

	for _, p := range paths {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		raw, err := os.ReadFile(p)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			rep.Errors = append(rep.Errors, fmt.Sprintf("%s: %v", p, err))
			continue
		}
		rep.CheckedFiles++

		var doc map[string]any
		if len(strings.TrimSpace(string(raw))) == 0 {
			continue
		}
		if err := json.Unmarshal(raw, &doc); err != nil {
			rep.Errors = append(rep.Errors, fmt.Sprintf("%s: parse json: %v", p, err))
			continue
		}

		metaPath := p + ".pixel_meta.json"
		backupPath := p + ".pixel_backup"
		meta := loadOrInitMCPHealMeta(metaPath)
		meta.HTTPPort = httpPort

		healedHere := 0
		changedFile := false

		healMap := func(prefix string, servers map[string]any) {
			for srvName, rawSrv := range servers {
				srvObj, ok := rawSrv.(map[string]any)
				if !ok || srvObj == nil {
					continue
				}
				entryKey := prefix + srvName
				envObj, hadEnv := srvObj["env"].(map[string]any)
				if envObj == nil {
					envObj = make(map[string]any)
				}
				saved, alreadyTracked := meta.Entries[entryKey]
				if !alreadyTracked {
					saved = mcpHealSavedEntry{
						HadEnv:   hadEnv,
						Existed:  make(map[string]bool),
						PrevVals: make(map[string]string),
					}
					for k := range desired {
						if prev, ok := envObj[k]; ok {
							saved.Existed[k] = true
							if ps, ok := prev.(string); ok {
								saved.PrevVals[k] = ps
							}
						}
					}
					meta.Entries[entryKey] = saved
				}
				for k, v := range desired {
					if cur, ok := envObj[k].(string); !ok || cur != v {
						envObj[k] = v
						changedFile = true
					}
				}
				srvObj["env"] = envObj
				servers[srvName] = srvObj
				healedHere++
			}
		}

		if topServers, ok := doc["mcpServers"].(map[string]any); ok && len(topServers) > 0 {
			healMap("root:", topServers)
			doc["mcpServers"] = topServers
		}
		if projects, ok := doc["projects"].(map[string]any); ok {
			for projPath, rawProj := range projects {
				projObj, ok := rawProj.(map[string]any)
				if !ok {
					continue
				}
				if pServers, ok := projObj["mcpServers"].(map[string]any); ok && len(pServers) > 0 {
					healMap("proj:"+projPath+":", pServers)
					projObj["mcpServers"] = pServers
					projects[projPath] = projObj
				}
			}
		}

		if healedHere == 0 {
			continue
		}
		rep.ServersHealed += healedHere

		if !changedFile {
			if _, serr := os.Stat(backupPath); serr == nil {
				rep.Backups = append(rep.Backups, backupPath)
			}
			continue
		}

		if _, err := os.Stat(backupPath); os.IsNotExist(err) {
			if wErr := atomicWriteBytes(backupPath, raw, 0600); wErr != nil {
				rep.Errors = append(rep.Errors, fmt.Sprintf("%s backup: %v", backupPath, wErr))
				continue
			}
		}
		rep.Backups = append(rep.Backups, backupPath)

		metaBytes, _ := json.MarshalIndent(meta, "", "  ")
		_ = atomicWriteBytes(metaPath, metaBytes, 0600)

		outBytes, err := json.MarshalIndent(doc, "", "  ")
		if err != nil {
			rep.Errors = append(rep.Errors, fmt.Sprintf("%s marshal: %v", p, err))
			continue
		}
		outBytes = append(outBytes, '\n')
		if err := atomicWriteBytes(p, outBytes, 0600); err != nil {
			rep.Errors = append(rep.Errors, fmt.Sprintf("%s write: %v", p, err))
			continue
		}
		rep.UpdatedFiles = append(rep.UpdatedFiles, p)
	}
	return rep
}

// RollbackMCPConfigs cleanly restores original pre-heal MCP "env" state across configured files.
func RollbackMCPConfigs(customPaths ...string) (int, error) {
	paths := customPaths
	if len(paths) == 0 {
		paths = DefaultMCPConfigPaths("")
	}
	managedKeys := []string{"NODE_USE_ENV_PROXY", "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY"}
	restored := 0
	var firstErr error

	for _, p := range paths {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		metaPath := p + ".pixel_meta.json"
		backupPath := p + ".pixel_backup"

		rawMeta, mErr := os.ReadFile(metaPath)
		if mErr != nil {
			if rawBak, bErr := os.ReadFile(backupPath); bErr == nil {
				if wErr := atomicWriteBytes(p, rawBak, 0600); wErr == nil {
					_ = os.Remove(backupPath)
					restored++
				} else if firstErr == nil {
					firstErr = wErr
				}
			}
			continue
		}

		var meta mcpHealMeta
		if err := json.Unmarshal(rawMeta, &meta); err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		rawDoc, rErr := os.ReadFile(p)
		if rErr != nil {
			continue
		}
		var doc map[string]any
		if err := json.Unmarshal(rawDoc, &doc); err != nil {
			continue
		}

		restoreMap := func(prefix string, servers map[string]any) {
			for srvName, rawSrv := range servers {
				srvObj, ok := rawSrv.(map[string]any)
				if !ok || srvObj == nil {
					continue
				}
				saved, tracked := meta.Entries[prefix+srvName]
				if !tracked {
					continue
				}
				envObj, ok := srvObj["env"].(map[string]any)
				if !ok || envObj == nil {
					continue
				}
				for _, k := range managedKeys {
					if saved.Existed[k] {
						if prev, ok := saved.PrevVals[k]; ok {
							envObj[k] = prev
						}
					} else {
						delete(envObj, k)
					}
				}
				if !saved.HadEnv && len(envObj) == 0 {
					delete(srvObj, "env")
				} else {
					srvObj["env"] = envObj
				}
				servers[srvName] = srvObj
			}
		}

		if topServers, ok := doc["mcpServers"].(map[string]any); ok {
			restoreMap("root:", topServers)
			doc["mcpServers"] = topServers
		}
		if projects, ok := doc["projects"].(map[string]any); ok {
			for projPath, rawProj := range projects {
				if projObj, ok := rawProj.(map[string]any); ok {
					if pServers, ok := projObj["mcpServers"].(map[string]any); ok {
						restoreMap("proj:"+projPath+":", pServers)
						projObj["mcpServers"] = pServers
					}
				}
			}
		}

		outBytes, err := json.MarshalIndent(doc, "", "  ")
		if err == nil {
			outBytes = append(outBytes, '\n')
			if wErr := atomicWriteBytes(p, outBytes, 0600); wErr == nil {
				restored++
				_ = os.Remove(metaPath)
				_ = os.Remove(backupPath)
			} else if firstErr == nil {
				firstErr = wErr
			}
		}
	}
	return restored, firstErr
}

func loadOrInitMCPHealMeta(path string) mcpHealMeta {
	raw, err := os.ReadFile(path)
	if err == nil {
		var m mcpHealMeta
		if json.Unmarshal(raw, &m) == nil && m.Entries != nil {
			return m
		}
	}
	return mcpHealMeta{Entries: make(map[string]mcpHealSavedEntry)}
}

func atomicWriteBytes(dstPath string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(dstPath)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".pixel-atomic-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	_ = tmp.Chmod(mode)
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, dstPath); err != nil {
		return err
	}
	cleanup = false
	return nil
}
