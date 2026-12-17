package config

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
)

const (
	DefaultPACPort       = 17900
	DefaultHTTPProxyPort = 17900
	DefaultSOCKSPort     = 17898
)

// AppConfig holds persistent PixelTunnel v4 user settings (100% free AI & Dev).
type AppConfig struct {
	Mode             string   `json:"mode"` // "pac" | "tun"
	FullTUN          bool     `json:"full_tun"`
	Profile          string   `json:"profile"` // "auto" | "stealth" | "ip-bypass"
	StickyRegion     string   `json:"sticky_region"`
	FailClosedRegion bool     `json:"fail_closed_region"`
	DeviceID         string   `json:"device_id"`
	PACPort          int      `json:"pac_port"`
	HTTPProxyPort    int      `json:"http_proxy_port"`
	SOCKSPort        int      `json:"socks_port"`
	ApplySystemProxy bool     `json:"apply_system_proxy"`
	Autostart        bool     `json:"autostart"`
	AlwaysTray       bool     `json:"always_tray"`
	Theme                   string   `json:"theme"` // "system" | "light" | "dark"
	EnableWSLBridge         bool     `json:"enable_wsl_bridge,omitempty"`
	CustomDomains           []string `json:"custom_domains,omitempty"`
	LegacyKeyRetired        bool     `json:"legacy_key_retired,omitempty"`
	ProfileAutoMigratedV422 bool     `json:"profile_auto_migrated_v422,omitempty"`
}

// PublicConfigDTO is safe to return to the WebView frontend.
type PublicConfigDTO struct {
	Mode             string `json:"mode"`
	FullTUN          bool   `json:"full_tun"`
	Profile          string `json:"profile"`
	StickyRegion     string `json:"sticky_region"`
	FailClosedRegion bool   `json:"fail_closed_region"`
	DeviceIDMasked   string `json:"device_id_masked"`
	PACPort          int    `json:"pac_port"`
	HTTPProxyPort    int    `json:"http_proxy_port"`
	SOCKSPort        int    `json:"socks_port"`
	ApplySystemProxy bool   `json:"apply_system_proxy"`
	Autostart        bool   `json:"autostart"`
	AlwaysTray       bool   `json:"always_tray"`
	Theme            string `json:"theme"`
	EnableWSLBridge  bool   `json:"enable_wsl_bridge"`
	ConfigPath       string `json:"config_path"`
}

// SettingsPatch updates user settings selectively.
type SettingsPatch struct {
	Theme            *string `json:"theme,omitempty"`
	Profile          *string `json:"profile,omitempty"`
	StickyRegion     *string `json:"sticky_region,omitempty"`
	FailClosedRegion *bool   `json:"fail_closed_region,omitempty"`
	ApplySystemProxy *bool   `json:"apply_system_proxy,omitempty"`
	Autostart        *bool   `json:"autostart,omitempty"`
	AlwaysTray       *bool   `json:"always_tray,omitempty"`
	EnableWSLBridge  *bool   `json:"enable_wsl_bridge,omitempty"`
}

// DomainsDTO is returned to the Domains management screen.
type DomainsDTO struct {
	CustomDomains []string `json:"custom_domains"`
	BuiltinCount  int      `json:"builtin_count"`
	DirectCount   int      `json:"direct_count"`
}

// LegacyMigrationPreview describes read-only v3.1.0 settings found on disk.
type LegacyMigrationPreview struct {
	Found         bool     `json:"found"`
	KeyDetected   bool     `json:"key_detected"`
	CustomDomains []string `json:"custom_domains"`
	SourceDir     string   `json:"source_dir,omitempty"`
	Note          string   `json:"note"`
}

func generateDeviceID() string {
	var b [4]byte
	_, _ = rand.Read(b[:])
	return "dev-" + hex.EncodeToString(b[:])
}

// DefaultAppConfig returns safe isolated v4 defaults.
func DefaultAppConfig() AppConfig {
	return AppConfig{
		Mode:             "pac",
		FullTUN:          false,
		Profile:          "auto",
		StickyRegion:     "auto",
		FailClosedRegion: true,
		DeviceID:         generateDeviceID(),
		PACPort:          DefaultPACPort,
		HTTPProxyPort:    DefaultHTTPProxyPort,
		SOCKSPort:        DefaultSOCKSPort,
		ApplySystemProxy: true,
		Autostart:        false,
		AlwaysTray:       true,
		Theme:                   "system",
		EnableWSLBridge:         false,
		CustomDomains:           []string{},
		ProfileAutoMigratedV422: true,
	}
}

// DefaultStoreDir returns the isolated config directory for PixelTunnel v4 (never %APPDATA%\PixelTunnel).
func DefaultStoreDir() string {
	if runtime.GOOS == "windows" {
		if local := strings.TrimSpace(os.Getenv("LOCALAPPDATA")); local != "" {
			return filepath.Join(local, "PixelTunnel_v4")
		}
	}
	if dir, err := os.UserConfigDir(); err == nil && strings.TrimSpace(dir) != "" {
		return filepath.Join(dir, "PixelTunnel_v4")
	}
	return filepath.Join(os.TempDir(), "PixelTunnel_v4")
}

// Path returns the active config file path.
func (s *Store) Path() string {
	return s.path
}

// ForceEphemeralPortsForProbe sets HTTP/PAC/SOCKS ports to 0 in memory (for isolated live probing without disk save).
func (s *Store) ForceEphemeralPortsForProbe() {
	s.mu.Lock()
	s.cfg.PACPort = 0
	s.cfg.HTTPProxyPort = 0
	s.cfg.SOCKSPort = 0
	s.cfg.ApplySystemProxy = false
	s.mu.Unlock()
}

// Store persists AppConfig atomically with mutex synchronization.
type Store struct {
	mu   sync.RWMutex
	path string
	cfg  AppConfig
}

// NewStore opens or initializes an isolated config store at path (or default path if empty).
func NewStore(path string) (*Store, error) {
	if strings.TrimSpace(path) == "" {
		path = filepath.Join(DefaultStoreDir(), "config.json")
	}
	s := &Store{
		path: path,
		cfg:  DefaultAppConfig(),
	}
	if err := s.Load(); err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	return s, nil
}

// Load reads config from disk if present and normalizes defaults.
func (s *Store) Load() error {
	s.mu.Lock()
	defer s.mu.Unlock()

	raw, err := os.ReadFile(s.path)
	if err != nil {
		if os.IsNotExist(err) {
			s.cfg = DefaultAppConfig()
			return nil
		}
		return err
	}
	cfg := DefaultAppConfig()
	// Existing pre-v4.2.2 configs omit profile_auto_migrated_v422; reset before unmarshal so absence is detected.
	cfg.ProfileAutoMigratedV422 = false
	raw = bytes.TrimPrefix(raw, []byte{0xEF, 0xBB, 0xBF})
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return fmt.Errorf("parse config: %w", err)
	}
	normalizeAppConfig(&cfg)
	if !cfg.ProfileAutoMigratedV422 {
		cfg.ProfileAutoMigratedV422 = true
		if cfg.Profile == "ip-bypass" || cfg.Profile == "stealth" {
			cfg.Profile = "auto"
			s.cfg = cfg
			// Best-effort atomic persist; transient file locks (e.g. AV scan) must not abort startup.
			_ = s.saveLocked()
			return nil
		}
	}
	s.cfg = cfg
	return nil
}

// Save writes config atomically (0600 permissions) without mutating v3.1.0 paths.
func (s *Store) Save() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.saveLocked()
}

func (s *Store) saveLocked() error {
	normalizeAppConfig(&s.cfg)
	dir := filepath.Dir(s.path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(s.cfg, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, "cfg-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	if err := os.Rename(tmpName, s.path); err != nil {
		_ = os.Remove(s.path)
		if err2 := os.Rename(tmpName, s.path); err2 != nil {
			_ = os.Remove(tmpName)
			return err2
		}
	}
	return nil
}

// Snapshot returns a deep copy of AppConfig for engine consumption.
func (s *Store) Snapshot() AppConfig {
	s.mu.RLock()
	defer s.mu.RUnlock()
	cp := s.cfg
	cp.CustomDomains = nonNilStrings(s.cfg.CustomDomains)
	return cp
}

// Public returns the secret-free DTO for UI rendering.
func (s *Store) Public() PublicConfigDTO {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return publicDTOFromConfig(&s.cfg, s.path)
}

func publicDTOFromConfig(cfg *AppConfig, path string) PublicConfigDTO {
	return PublicConfigDTO{
		Mode:             cfg.Mode,
		FullTUN:          cfg.Mode == "tun" && cfg.FullTUN,
		Profile:          cfg.Profile,
		StickyRegion:     cfg.StickyRegion,
		FailClosedRegion: cfg.FailClosedRegion,
		DeviceIDMasked:   cfg.DeviceID,
		PACPort:          cfg.PACPort,
		HTTPProxyPort:    cfg.HTTPProxyPort,
		SOCKSPort:        cfg.SOCKSPort,
		ApplySystemProxy: cfg.ApplySystemProxy,
		Autostart:        cfg.Autostart,
		AlwaysTray:       cfg.AlwaysTray,
		Theme:            cfg.Theme,
		EnableWSLBridge:  cfg.EnableWSLBridge,
		ConfigPath:       path,
	}
}

// SetMode updates pac/tun mode and FullTUN (free for all users).
func (s *Store) SetMode(mode string, fullTUN bool) (PublicConfigDTO, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "pac":
		s.cfg.Mode = "pac"
		s.cfg.FullTUN = false
	case "tun":
		s.cfg.Mode = "tun"
		s.cfg.FullTUN = fullTUN
	default:
		return PublicConfigDTO{}, fmt.Errorf("неизвестный режим: %s", mode)
	}
	if err := s.saveLocked(); err != nil {
		return PublicConfigDTO{}, err
	}
	return publicDTOFromConfig(&s.cfg, s.path), nil
}

// SetProfile updates transport profile ("auto", "stealth", "ip-bypass").
func (s *Store) SetProfile(profile string) (PublicConfigDTO, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p := strings.ToLower(strings.TrimSpace(profile))
	switch p {
	case "auto", "stealth", "ip-bypass":
		s.cfg.Profile = p
		s.cfg.ProfileAutoMigratedV422 = true
	default:
		return PublicConfigDTO{}, fmt.Errorf("неизвестный профиль: %s", profile)
	}
	if err := s.saveLocked(); err != nil {
		return PublicConfigDTO{}, err
	}
	return publicDTOFromConfig(&s.cfg, s.path), nil
}

// SetStickyRegion pins a specific country ("auto", "SE", "NL", "DE") for AI & OAuth continuity.
func (s *Store) SetStickyRegion(region string) (PublicConfigDTO, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.cfg.StickyRegion = normalizeRegion(region)
	if err := s.saveLocked(); err != nil {
		return PublicConfigDTO{}, err
	}
	return publicDTOFromConfig(&s.cfg, s.path), nil
}

// UpdateSettings applies selective UI and runtime settings.
func (s *Store) UpdateSettings(patch SettingsPatch) (PublicConfigDTO, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if patch.Theme != nil {
		t := strings.ToLower(strings.TrimSpace(*patch.Theme))
		if t == "system" || t == "light" || t == "dark" {
			s.cfg.Theme = t
		}
	}
	if patch.Profile != nil {
		p := strings.ToLower(strings.TrimSpace(*patch.Profile))
		if p == "auto" || p == "stealth" || p == "ip-bypass" {
			s.cfg.Profile = p
		}
	}
	if patch.StickyRegion != nil {
		s.cfg.StickyRegion = normalizeRegion(*patch.StickyRegion)
	}
	if patch.FailClosedRegion != nil {
		s.cfg.FailClosedRegion = *patch.FailClosedRegion
	}
	if patch.ApplySystemProxy != nil {
		s.cfg.ApplySystemProxy = *patch.ApplySystemProxy
	}
	if patch.Autostart != nil {
		s.cfg.Autostart = *patch.Autostart
	}
	if patch.AlwaysTray != nil {
		s.cfg.AlwaysTray = *patch.AlwaysTray
	}
	if patch.EnableWSLBridge != nil {
		s.cfg.EnableWSLBridge = *patch.EnableWSLBridge
	}
	s.cfg.ProfileAutoMigratedV422 = true
	if err := s.saveLocked(); err != nil {
		return PublicConfigDTO{}, err
	}
	return publicDTOFromConfig(&s.cfg, s.path), nil
}

// RetireLegacyKey marks any discovered v3.1.0 legacy key as retired in v4 config without mutating old files.
func (s *Store) RetireLegacyKey() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cfg.LegacyKeyRetired {
		return nil
	}
	s.cfg.LegacyKeyRetired = true
	return s.saveLocked()
}

// Domains returns custom and built-in domain counts.
func (s *Store) Domains() DomainsDTO {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return DomainsDTO{
		CustomDomains: nonNilStrings(s.cfg.CustomDomains),
		BuiltinCount:  len(AIAndIDEDomains),
		DirectCount:   len(RUDirectDomains),
	}
}

// AddCustomDomain normalizes and appends a domain to CustomDomains.
func (s *Store) AddCustomDomain(raw string) (DomainsDTO, error) {
	return s.AddCustomDomainsBatch([]string{raw})
}

// AddCustomDomainsBatch normalizes, deduplicates, and saves multiple custom domains in one atomic write.
func (s *Store) AddCustomDomainsBatch(rawList []string) (DomainsDTO, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	seen := make(map[string]struct{}, len(s.cfg.CustomDomains)+len(rawList))
	for _, existing := range s.cfg.CustomDomains {
		seen[existing] = struct{}{}
	}
	addedAny := false
	for _, raw := range rawList {
		dom, err := NormalizeDomain(raw)
		if err != nil {
			if len(rawList) == 1 {
				return DomainsDTO{}, err
			}
			continue
		}
		if _, ok := seen[dom]; ok {
			continue
		}
		seen[dom] = struct{}{}
		s.cfg.CustomDomains = append(s.cfg.CustomDomains, dom)
		addedAny = true
	}
	if addedAny {
		if err := s.saveLocked(); err != nil {
			return DomainsDTO{}, err
		}
	}
	return DomainsDTO{
		CustomDomains: nonNilStrings(s.cfg.CustomDomains),
		BuiltinCount:  len(AIAndIDEDomains),
		DirectCount:   len(RUDirectDomains),
	}, nil
}

// RemoveCustomDomain removes a domain from CustomDomains.
func (s *Store) RemoveCustomDomain(raw string) (DomainsDTO, error) {
	target := strings.TrimSpace(strings.ToLower(raw))
	s.mu.Lock()
	defer s.mu.Unlock()
	next := make([]string, 0, len(s.cfg.CustomDomains))
	for _, existing := range s.cfg.CustomDomains {
		if existing != target {
			next = append(next, existing)
		}
	}
	s.cfg.CustomDomains = next
	if err := s.saveLocked(); err != nil {
		return DomainsDTO{}, err
	}
	return DomainsDTO{
		CustomDomains: nonNilStrings(s.cfg.CustomDomains),
		BuiltinCount:  len(AIAndIDEDomains),
		DirectCount:   len(RUDirectDomains),
	}, nil
}

func nonNilStrings(in []string) []string {
	if len(in) == 0 {
		return []string{}
	}
	out := make([]string, len(in))
	copy(out, in)
	return out
}

func legacyCandidateDirs() []string {
	candidates := []string{}
	if appData := strings.TrimSpace(os.Getenv("APPDATA")); appData != "" {
		candidates = append(candidates, filepath.Join(appData, "PixelTunnel"))
	}
	if localData := strings.TrimSpace(os.Getenv("LOCALAPPDATA")); localData != "" {
		candidates = append(candidates, filepath.Join(localData, "PixelTunnel"))
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		candidates = append(candidates, filepath.Join(home, ".config", "pixeltunnel"))
	}
	return candidates
}

// ReadLegacyV31Key reads any existing v3.1.0 saved_key.txt strictly read-only for silent sunsetting.
func ReadLegacyV31Key() (string, string) {
	return ReadLegacyV31KeyFromDirs(legacyCandidateDirs())
}

// ReadLegacyV31KeyFromDirs allows tests to verify read-only legacy key loading in isolated temp dirs.
func ReadLegacyV31KeyFromDirs(dirs []string) (string, string) {
	for _, dir := range dirs {
		info, err := os.Stat(dir)
		if err != nil || !info.IsDir() {
			continue
		}
		keyRaw, err := os.ReadFile(filepath.Join(dir, "saved_key.txt"))
		if err != nil {
			continue
		}
		key := strings.TrimSpace(string(keyRaw))
		if key == "" || strings.EqualFold(key, "free") {
			continue
		}
		return key, dir
	}
	return "", ""
}

// InspectLegacyV31Profile performs a strictly read-only check of v3.1.0 user files.
func InspectLegacyV31Profile() LegacyMigrationPreview {
	for _, dir := range legacyCandidateDirs() {
		info, err := os.Stat(dir)
		if err != nil || !info.IsDir() {
			continue
		}
		rep := LegacyMigrationPreview{
			Found:         true,
			SourceDir:     dir,
			CustomDomains: []string{},
		}
		if keyRaw, err := os.ReadFile(filepath.Join(dir, "saved_key.txt")); err == nil && len(strings.TrimSpace(string(keyRaw))) > 0 {
			rep.KeyDetected = true
		}
		if cfgRaw, err := os.ReadFile(filepath.Join(dir, "active_config.json")); err == nil {
			var doc struct {
				CustomProxy []string `json:"custom_proxy"`
			}
			if json.Unmarshal(cfgRaw, &doc) == nil {
				for _, d := range doc.CustomProxy {
					if norm, err := NormalizeDomain(d); err == nil {
						rep.CustomDomains = append(rep.CustomDomains, norm)
					}
				}
			}
		}
		rep.Note = "Профиль v3.1.0 найден (только чтение; настройки перенесутся мягко, без вмешательства в старую версию)."
		return rep
	}

	return LegacyMigrationPreview{
		Found:         false,
		CustomDomains: []string{},
		Note:          "Локальный профиль v3.1.0 на этом ПК не найден или чистая установка.",
	}
}

func normalizeRegion(raw string) string {
	s := strings.ToUpper(strings.TrimSpace(raw))
	if len(s) == 2 && s[0] >= 'A' && s[0] <= 'Z' && s[1] >= 'A' && s[1] <= 'Z' {
		return s
	}
	return "auto"
}

func normalizeAppConfig(cfg *AppConfig) {
	if cfg.Mode != "pac" && cfg.Mode != "tun" {
		cfg.Mode = "pac"
	}
	if cfg.Mode != "tun" {
		cfg.FullTUN = false
	}
	if cfg.Profile != "auto" && cfg.Profile != "stealth" && cfg.Profile != "ip-bypass" {
		cfg.Profile = "auto"
	}
	cfg.StickyRegion = normalizeRegion(cfg.StickyRegion)
	if cfg.DeviceID == "" {
		cfg.DeviceID = generateDeviceID()
	}
	if cfg.PACPort <= 0 {
		cfg.PACPort = DefaultPACPort
	}
	if cfg.HTTPProxyPort <= 0 {
		cfg.HTTPProxyPort = DefaultHTTPProxyPort
	}
	if cfg.SOCKSPort <= 0 {
		cfg.SOCKSPort = DefaultSOCKSPort
	}
	if cfg.Theme != "system" && cfg.Theme != "light" && cfg.Theme != "dark" {
		cfg.Theme = "system"
	}
	if cfg.CustomDomains == nil {
		cfg.CustomDomains = []string{}
	}
}
