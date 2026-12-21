package core

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/tls"
	_ "embed"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

var manifestPersistMu sync.Mutex

//go:embed embedded_nodes_v3.enc
var embeddedManifestPTM3 string

var (
	ErrManifestInvalidFormat = errors.New("invalid PTM3 envelope format")
	ErrManifestBadSignature  = errors.New("PTM3 ECDSA signature verification failed")
	ErrManifestRollback      = errors.New("manifest version rejected by anti-rollback check")
	ErrManifestExpired       = errors.New("manifest issued_utc outside valid window")
)

// PlatformAsset describes a platform binary URL and SHA-256 digest inside manifest.
type PlatformAsset struct {
	URL    string `json:"url"`
	SHA256 string `json:"sha256"`
}

// V5TransportEntry describes a PWP-5 carrier transport endpoint (uses "endpoint", never "host",
// so legacy v2.2.x regex node parsers ignore it cleanly).
type V5TransportEntry struct {
	ID          string   `json:"id"`
	Carrier     string   `json:"carrier"`
	Endpoint    string   `json:"endpoint"`
	SNI         string   `json:"sni,omitempty"`
	SNIs        []string `json:"snis,omitempty"`
	Pub         string   `json:"pub,omitempty"`
	Secret      string   `json:"secret,omitempty"`
	ProtoVer    int      `json:"proto_ver,omitempty"`
	Region      string   `json:"region,omitempty"`
	Roles       []string `json:"roles,omitempty"`
	Emergency   bool     `json:"emergency,omitempty"`
	CDNHost     string   `json:"cdn_host,omitempty"`
	CDNProvider string   `json:"cdn_provider,omitempty"`
	SyncPath    string   `json:"sync_path,omitempty"`
	AnycastIPs  []string `json:"anycast_ips,omitempty"`
	Pins        []string `json:"pins,omitempty"`
}

func cloneV5TransportEntry(vt V5TransportEntry) V5TransportEntry {
	if len(vt.SNIs) > 0 {
		vt.SNIs = append([]string(nil), vt.SNIs...)
	}
	if len(vt.Roles) > 0 {
		vt.Roles = append([]string(nil), vt.Roles...)
	}
	if len(vt.AnycastIPs) > 0 {
		vt.AnycastIPs = append([]string(nil), vt.AnycastIPs...)
	}
	if len(vt.Pins) > 0 {
		vt.Pins = append([]string(nil), vt.Pins...)
	}
	return vt
}

// DonorSNIs returns the deduplicated, ordered list of donor SNIs (primary SNI first, then fallback SNIs).
func (vt V5TransportEntry) DonorSNIs() []string {
	seen := make(map[string]struct{}, 1+len(vt.SNIs))
	out := make([]string, 0, 1+len(vt.SNIs))
	add := func(raw string) {
		s := strings.TrimSpace(raw)
		if s == "" {
			return
		}
		k := strings.ToLower(s)
		if _, ok := seen[k]; ok {
			return
		}
		seen[k] = struct{}{}
		out = append(out, s)
	}
	add(vt.SNI)
	for _, s := range vt.SNIs {
		add(s)
	}
	return out
}

// ManifestDocument mirrors PixelStore signed manifest JSON v2/v3 payload.
type ManifestDocument struct {
	Ver            int64                    `json:"ver"`
	Version        int64                    `json:"version,omitempty"`
	Secret         string                   `json:"secret,omitempty"`
	Pub            string                   `json:"pub,omitempty"`
	IssuedUTC      string                   `json:"issued_utc"`
	LatestVersion  string                   `json:"latest_version,omitempty"`
	UpdateURL      string                   `json:"update_url,omitempty"`
	UpdateSHA256   string                   `json:"update_sha256,omitempty"`
	DonateURL      string                   `json:"donate_url,omitempty"`
	SPKISHA256     []string                 `json:"spki_sha256,omitempty"`
	CertPins       []string                 `json:"cert_pins,omitempty"`
	EdgeSNIs       []string                 `json:"edge_snis,omitempty"`
	DecoySNIs      []string                 `json:"decoy_snis,omitempty"`
	PlatformAssets map[string]PlatformAsset `json:"platform_assets,omitempty"`
	Nodes          []NodeConfig             `json:"nodes"`
	V5Transports   []V5TransportEntry       `json:"v5_transports,omitempty"`
}

// UnmarshalJSON accepts both "ver" and legacy/shared "version" (taking max/non-zero)
// and inherits top-level "secret" into any node whose per-node "secret" is empty.
func (d *ManifestDocument) UnmarshalJSON(data []byte) error {
	type manifestDocumentAlias ManifestDocument
	var raw manifestDocumentAlias
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	*d = ManifestDocument(raw)
	d.normalize()
	return nil
}

func (d *ManifestDocument) normalize() {
	if d == nil {
		return
	}
	if d.Version > 0 && (d.Ver <= 0 || d.Version > d.Ver) {
		d.Ver = d.Version
	}
	if d.Ver > 0 && d.Version <= 0 {
		d.Version = d.Ver
	}
	topSecret := strings.TrimSpace(d.Secret)
	if topSecret != "" {
		d.Secret = topSecret
		for i := range d.Nodes {
			if strings.TrimSpace(d.Nodes[i].Secret) == "" {
				d.Nodes[i].Secret = topSecret
			}
		}
		for i := range d.V5Transports {
			if strings.TrimSpace(d.V5Transports[i].Secret) == "" {
				d.V5Transports[i].Secret = topSecret
			}
		}
	}
	topPub := strings.TrimSpace(d.Pub)
	if topPub != "" {
		d.Pub = topPub
		for i := range d.Nodes {
			if strings.TrimSpace(d.Nodes[i].Pub) == "" {
				d.Nodes[i].Pub = topPub
			}
		}
		for i := range d.V5Transports {
			if strings.TrimSpace(d.V5Transports[i].Pub) == "" {
				d.V5Transports[i].Pub = topPub
			}
		}
	}
}

// ParseX25519PubB64 validates and decodes a base64-encoded 32-byte X25519 public key.
// Empty input returns (zero, false, nil) for backward compatibility with legacy manifests.
// Any non-empty malformed, wrong-length, or all-zero value returns an error (fail closed).
func ParseX25519PubB64(raw string) ([32]byte, bool, error) {
	var out [32]byte
	s := strings.TrimSpace(raw)
	if s == "" {
		return out, false, nil
	}
	for _, dec := range []*base64.Encoding{
		base64.StdEncoding,
		base64.RawStdEncoding,
		base64.URLEncoding,
		base64.RawURLEncoding,
	} {
		if b, err := dec.DecodeString(s); err == nil && len(b) == 32 {
			var nonZero byte
			for _, x := range b {
				nonZero |= x
			}
			if nonZero == 0 {
				return out, false, errors.New("X25519 public key is all zeros")
			}
			if _, err := ecdh.X25519().NewPublicKey(b); err != nil {
				return out, false, fmt.Errorf("invalid X25519 public key: %w", err)
			}
			copy(out[:], b)
			return out, true, nil
		}
	}
	return out, false, fmt.Errorf("malformed base64 X25519 pub key (len=%d)", len(s))
}

func validateManifestPubKeys(doc *ManifestDocument) error {
	if doc == nil {
		return nil
	}
	if _, _, err := ParseX25519PubB64(doc.Pub); err != nil {
		return fmt.Errorf("manifest pub: %w", err)
	}
	for i, n := range doc.Nodes {
		if _, _, err := ParseX25519PubB64(n.Pub); err != nil {
			return fmt.Errorf("manifest node[%d] (%s) pub: %w", i, n.Name, err)
		}
	}
	for i, vt := range doc.V5Transports {
		if _, _, err := ParseX25519PubB64(vt.Pub); err != nil {
			return fmt.Errorf("manifest v5_transport[%d] (%s) pub: %w", i, vt.ID, err)
		}
	}
	return nil
}

// ManifestVerifierOptions allows sandbox unit tests to override keys or version persistence paths.
type ManifestVerifierOptions struct {
	PubKeyB64       string
	AesKeyHex       string
	VersionFilePath string
	CacheFilePath   string
	EdgeURLs        []string
	ClockNow        func() time.Time
	AllowSameVer    bool
	AllowExpired    bool
}

// DecodeCNGECDSA256PublicKey decodes Windows CNG ECS1 72-byte P-256 public key blob
// and checks elliptic.P256().IsOnCurve(X, Y).
func DecodeCNGECDSA256PublicKey(blob []byte) (*ecdsa.PublicKey, error) {
	if len(blob) != 72 {
		return nil, fmt.Errorf("invalid CNG ECS1 blob length %d (want 72)", len(blob))
	}
	if string(blob[0:4]) != "ECS1" {
		return nil, fmt.Errorf("unexpected CNG magic %q (want ECS1)", string(blob[0:4]))
	}
	cbKey := binary.LittleEndian.Uint32(blob[4:8])
	if cbKey != 32 {
		return nil, fmt.Errorf("unexpected P-256 key size %d (want 32)", cbKey)
	}
	curve := elliptic.P256()
	x := new(big.Int).SetBytes(blob[8:40])
	y := new(big.Int).SetBytes(blob[40:72])
	p := curve.Params().P
	if x.Sign() < 0 || x.Cmp(p) >= 0 || y.Sign() < 0 || y.Cmp(p) >= 0 {
		return nil, errors.New("ECDSA P-256 coordinates out of field bounds")
	}
	if x.Sign() == 0 && y.Sign() == 0 {
		return nil, errors.New("ECDSA P-256 point at infinity")
	}
	// Explicit curve membership check matching requirement.
	if !curve.IsOnCurve(x, y) {
		return nil, errors.New("ECDSA P-256 public key not on curve")
	}
	return &ecdsa.PublicKey{Curve: curve, X: x, Y: y}, nil
}

// VerifyAndDecryptPTM3 verifies a signed PTM3.<b64url(iv||cipher)>.<b64url(sig64)> envelope,
// validates anti-rollback version file, checks issued_utc, and parses ManifestDocument.
func VerifyAndDecryptPTM3(envelope string, opts ManifestVerifierOptions) (*ManifestDocument, error) {
	trimmed := strings.TrimSpace(envelope)
	parts := strings.Split(trimmed, ".")
	if len(parts) != 3 || parts[0] != "PTM3" {
		return nil, ErrManifestInvalidFormat
	}

	ivAndCipher, err := decodeBase64Flexible(parts[1])
	if err != nil {
		return nil, fmt.Errorf("%w: payload decode: %v", ErrManifestInvalidFormat, err)
	}
	sigRaw, err := decodeBase64Flexible(parts[2])
	if err != nil {
		return nil, fmt.Errorf("%w: sig decode: %v", ErrManifestInvalidFormat, err)
	}
	if len(ivAndCipher) < 32 || (len(ivAndCipher)-16)%aes.BlockSize != 0 || len(sigRaw) != 64 {
		return nil, ErrManifestInvalidFormat
	}

	pubB64 := opts.PubKeyB64
	if pubB64 == "" {
		pubB64 = DefaultManifestPubKeyB64
	}
	pubBlob, err := base64.StdEncoding.DecodeString(pubB64)
	if err != nil {
		return nil, fmt.Errorf("decode manifest pubkey: %w", err)
	}
	pubKey, err := DecodeCNGECDSA256PublicKey(pubBlob)
	if err != nil {
		return nil, err
	}

	// ECDSA-SHA256 over ivAndCipher using raw IEEE P1363 R(32B)||S(32B) signature.
	digest := sha256.Sum256(ivAndCipher)
	r := new(big.Int).SetBytes(sigRaw[:32])
	s := new(big.Int).SetBytes(sigRaw[32:64])
	if r.Sign() <= 0 || s.Sign() <= 0 || !ecdsa.Verify(pubKey, digest[:], r, s) {
		return nil, ErrManifestBadSignature
	}

	aesHex := opts.AesKeyHex
	if aesHex == "" {
		aesHex = DefaultManifestAesHex
	}
	aesKey, err := hex.DecodeString(strings.TrimSpace(aesHex))
	if err != nil || len(aesKey) != 32 {
		return nil, errors.New("invalid AES-256 manifest key")
	}
	block, err := aes.NewCipher(aesKey)
	if err != nil {
		return nil, err
	}
	iv := ivAndCipher[:aes.BlockSize]
	ct := make([]byte, len(ivAndCipher)-aes.BlockSize)
	copy(ct, ivAndCipher[aes.BlockSize:])
	cipher.NewCBCDecrypter(block, iv).CryptBlocks(ct, ct)

	plainJSON, err := pkcs7Unpad(ct, aes.BlockSize)
	if err != nil {
		return nil, fmt.Errorf("manifest decrypt unpad: %w", err)
	}

	var doc ManifestDocument
	if err := json.Unmarshal(plainJSON, &doc); err != nil {
		return nil, fmt.Errorf("manifest json unmarshal: %w", err)
	}
	doc.normalize()
	if doc.Ver <= 0 || len(doc.Nodes) == 0 {
		return nil, errors.New("manifest missing ver or nodes")
	}
	if err := validateManifestPubKeys(&doc); err != nil {
		return nil, err
	}

	nowFn := opts.ClockNow
	if nowFn == nil {
		nowFn = time.Now
	}
	nowUTC := nowFn().UTC()
	if !opts.AllowExpired {
		if strings.TrimSpace(doc.IssuedUTC) == "" {
			return nil, fmt.Errorf("%w: missing issued_utc", ErrManifestExpired)
		}
		issued, perr := parseFlexibleUTCTime(doc.IssuedUTC)
		if perr != nil {
			return nil, fmt.Errorf("%w: %v", ErrManifestExpired, perr)
		}
		if issued.Before(time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)) {
			return nil, fmt.Errorf("%w: pre-2025 timestamp", ErrManifestExpired)
		}
		if issued.Before(nowUTC.Add(-180*24*time.Hour)) || issued.After(nowUTC.Add(48*time.Hour)) {
			return nil, fmt.Errorf("%w: %s outside window", ErrManifestExpired, issued.Format(time.RFC3339))
		}
	}

	// Anti-rollback check + persistence.
	if opts.VersionFilePath != "" {
		prevVer := ReadPersistedManifestVersion(opts.VersionFilePath)
		if prevVer > 0 && (doc.Ver < prevVer || (!opts.AllowSameVer && doc.Ver == prevVer)) {
			return nil, fmt.Errorf("%w: got ver=%d, persisted=%d", ErrManifestRollback, doc.Ver, prevVer)
		}
		if err := WritePersistedManifestVersion(opts.VersionFilePath, doc.Ver); err != nil {
			return nil, fmt.Errorf("persist manifest version: %w", err)
		}
	}

	// Fill defaults on parsed nodes (pwp4_path when mux==true, EnableDpiSplit, inherited secret).
	for i := range doc.Nodes {
		if doc.Nodes[i].Port <= 0 {
			doc.Nodes[i].Port = 443
		}
		if doc.Nodes[i].Path == "" {
			doc.Nodes[i].Path = DefaultPWP3Path
		}
		doc.Nodes[i].PWP4Path = normalizePWP4Path(doc.Nodes[i].PWP4Path)
		if doc.Nodes[i].Mux && doc.Nodes[i].PWP4Path == "" {
			doc.Nodes[i].PWP4Path = DefaultPWP4Path
		}
		if strings.TrimSpace(doc.Nodes[i].Secret) == "" && doc.Secret != "" {
			doc.Nodes[i].Secret = doc.Secret
		}
		doc.Nodes[i].EnableDpiSplit = doc.Nodes[i].Frag
	}

	doc.Nodes = filterRetiredManifestNodes(doc.Nodes)
	return &doc, nil
}

func isRetiredManifestHost(host string) bool {
	switch strings.ToLower(strings.TrimSpace(host)) {
	case "201.34.152.97", "147.45.135.71":
		return true
	default:
		return false
	}
}

// filterRetiredManifestNodes strips retired NL hosts when at least one non-retired node remains.
func filterRetiredManifestNodes(nodes []NodeConfig) []NodeConfig {
	if len(nodes) == 0 {
		return nodes
	}
	nonRetired := make([]NodeConfig, 0, len(nodes))
	for _, n := range nodes {
		if !isRetiredManifestHost(n.Host) {
			nonRetired = append(nonRetired, n)
		}
	}
	if len(nonRetired) > 0 {
		return nonRetired
	}
	return nodes
}

// ReadPersistedManifestVersion returns 0 if version file does not exist or is invalid.
func ReadPersistedManifestVersion(path string) int64 {
	if path == "" {
		return 0
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return 0
	}
	v, err := strconv.ParseInt(strings.TrimSpace(string(raw)), 10, 64)
	if err != nil || v < 0 {
		return 0
	}
	return v
}

func atomicWriteManifestFile(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, filepath.Base(path)+".*.tmp")
	if err != nil {
		return err
	}
	tmp := f.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmp)
		}
	}()
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func writePersistedManifestVersionLocked(path string, ver int64) error {
	if path == "" {
		return nil
	}
	return atomicWriteManifestFile(path, []byte(strconv.FormatInt(ver, 10)))
}

// WritePersistedManifestVersion atomically updates the anti-rollback version file.
func WritePersistedManifestVersion(path string, ver int64) error {
	if path == "" {
		return nil
	}
	manifestPersistMu.Lock()
	defer manifestPersistMu.Unlock()
	return writePersistedManifestVersionLocked(path, ver)
}

// ApplyManifestToConfig merges verified nodes, SPKI pins, SNIs, and active node secret into cfg.
func ApplyManifestToConfig(cfg *EngineConfig, doc *ManifestDocument) {
	if cfg == nil || doc == nil {
		return
	}

	pinSet := make(map[string]struct{})
	addPin := func(p string) {
		if norm := normalizeHexPin(p); norm != "" {
			pinSet[norm] = struct{}{}
		}
	}
	addPin(DefaultPinnedSPKISHA256)
	for _, p := range cfg.PinnedSPKI {
		addPin(p)
	}
	for _, p := range doc.SPKISHA256 {
		addPin(p)
	}
	for _, p := range doc.CertPins {
		addPin(p)
	}
	cfg.PinnedSPKI = sortedSetKeys(pinSet)

	if len(doc.EdgeSNIs) > 0 {
		cfg.EdgeSNIs = append([]string(nil), doc.EdgeSNIs...)
	}
	if len(doc.DecoySNIs) > 0 {
		cfg.DecoySNIs = append([]string(nil), doc.DecoySNIs...)
	}
	if len(doc.V5Transports) > 0 {
		cfg.V5Transports = make([]V5TransportEntry, len(doc.V5Transports))
		for i, vt := range doc.V5Transports {
			cfg.V5Transports[i] = cloneV5TransportEntry(vt)
		}
	}

	doc.normalize()
	doc.Nodes = filterRetiredManifestNodes(doc.Nodes)

	nodes := make([]NodeConfig, len(doc.Nodes))
	for i, n := range doc.Nodes {
		nodes[i] = cloneNodeConfig(n)
	}
	for i := range nodes {
		if nodes[i].UUID == "" {
			nodes[i].UUID = cfg.ClientUUID
		}
		nodes[i].PWP4Path = normalizePWP4Path(nodes[i].PWP4Path)
		if nodes[i].Mux && nodes[i].PWP4Path == "" {
			nodes[i].PWP4Path = DefaultPWP4Path
		}
		if strings.TrimSpace(nodes[i].Secret) == "" && doc.Secret != "" {
			nodes[i].Secret = doc.Secret
		}
	}
	cfg.Nodes = nodes

	if len(nodes) > 0 {
		chosen := nodes[0]
		for _, n := range nodes {
			if !n.Emergency {
				chosen = n
				break
			}
		}
		if cfg.PreferredRegion != "" && !strings.EqualFold(cfg.PreferredRegion, "auto") {
			for _, n := range nodes {
				if strings.EqualFold(n.Region, cfg.PreferredRegion) || strings.EqualFold(n.Name, cfg.PreferredRegion) {
					chosen = n
					break
				}
			}
		} else if cfg.ActiveNode.Host != "" {
			for _, n := range nodes {
				if !n.Emergency && n.Host == cfg.ActiveNode.Host && n.Port == cfg.ActiveNode.Port {
					chosen = n
					break
				}
			}
		}
		if chosen.UUID == "" {
			chosen.UUID = cfg.ClientUUID
		}
		cfg.ActiveNode = cloneNodeConfig(chosen)
		cfg.RebuildEffectiveRules()
	}
}

// DefaultPrivateNodesPath returns the path to the optional local private/emergency nodes overlay JSON.
func DefaultPrivateNodesPath() string {
	return filepath.Join(DefaultStateDir(), "private_nodes.json")
}

func cloneManifestDoc(doc *ManifestDocument) *ManifestDocument {
	if doc == nil {
		return nil
	}
	cp := *doc
	cp.SPKISHA256 = append([]string(nil), doc.SPKISHA256...)
	cp.CertPins = append([]string(nil), doc.CertPins...)
	cp.EdgeSNIs = append([]string(nil), doc.EdgeSNIs...)
	cp.DecoySNIs = append([]string(nil), doc.DecoySNIs...)
	if len(doc.PlatformAssets) > 0 {
		cp.PlatformAssets = make(map[string]PlatformAsset, len(doc.PlatformAssets))
		for k, v := range doc.PlatformAssets {
			cp.PlatformAssets[k] = v
		}
	}
	if len(doc.Nodes) > 0 {
		cp.Nodes = make([]NodeConfig, len(doc.Nodes))
		for i, n := range doc.Nodes {
			cp.Nodes[i] = cloneNodeConfig(n)
		}
	}
	if len(doc.V5Transports) > 0 {
		cp.V5Transports = make([]V5TransportEntry, len(doc.V5Transports))
		for i, vt := range doc.V5Transports {
			cp.V5Transports[i] = cloneV5TransportEntry(vt)
		}
	}
	return &cp
}

// WithPrivateNodesOverlay clones doc and merges any local private_nodes.json entries on top
// without modifying doc.Ver or cached public manifest state.
func WithPrivateNodesOverlay(doc *ManifestDocument, overlayPath string) *ManifestDocument {
	path := strings.TrimSpace(overlayPath)
	if path == "" {
		path = DefaultPrivateNodesPath()
	}
	raw, err := os.ReadFile(path)
	if err != nil || len(bytes.TrimSpace(raw)) == 0 {
		return doc
	}
	var overlay ManifestDocument
	if err := json.Unmarshal(raw, &overlay); err != nil {
		return doc
	}
	overlay.normalize()
	if len(overlay.Nodes) == 0 && len(overlay.V5Transports) == 0 && len(overlay.SPKISHA256) == 0 && len(overlay.CertPins) == 0 {
		return doc
	}

	out := cloneManifestDoc(doc)
	if out == nil {
		out = &ManifestDocument{}
	}

	appendUniqueStrings := func(base []string, extra []string) []string {
		seen := make(map[string]struct{}, len(base))
		for _, s := range base {
			seen[strings.ToLower(strings.TrimSpace(s))] = struct{}{}
		}
		for _, s := range extra {
			k := strings.ToLower(strings.TrimSpace(s))
			if k == "" {
				continue
			}
			if _, ok := seen[k]; ok {
				continue
			}
			seen[k] = struct{}{}
			base = append(base, strings.TrimSpace(s))
		}
		return base
	}

	// CLI-12: overlay pins stay scoped strictly to appended overlay entries (never merged into global out.SPKISHA256/CertPins).
	overlayPins := appendUniqueStrings(nil, overlay.SPKISHA256)
	overlayPins = appendUniqueStrings(overlayPins, overlay.CertPins)

	for _, vt := range overlay.V5Transports {
		if strings.TrimSpace(vt.Endpoint) == "" {
			continue
		}
		vt = cloneV5TransportEntry(vt)
		vt.Emergency = true
		if len(overlayPins) > 0 {
			vt.Pins = appendUniqueStrings(vt.Pins, overlayPins)
		}
		vtID := strings.ToLower(strings.TrimSpace(vt.ID))
		exists := false
		for i := range out.V5Transports {
			if vtID != "" && strings.ToLower(strings.TrimSpace(out.V5Transports[i].ID)) == vtID {
				exists = true
				break
			}
			if strings.EqualFold(strings.TrimSpace(out.V5Transports[i].Endpoint), strings.TrimSpace(vt.Endpoint)) {
				exists = true
				break
			}
		}
		if !exists {
			out.V5Transports = append(out.V5Transports, vt)
		}
	}

	for _, n := range overlay.Nodes {
		if strings.TrimSpace(n.Host) == "" {
			continue
		}
		n = cloneNodeConfig(n)
		n.Emergency = true
		if len(overlayPins) > 0 {
			n.Pins = appendUniqueStrings(n.Pins, overlayPins)
		}
		nName := strings.ToLower(strings.TrimSpace(n.Name))
		exists := false
		for i := range out.Nodes {
			cur := out.Nodes[i]
			if (nName != "" && strings.ToLower(strings.TrimSpace(cur.Name)) == nName) ||
				(strings.EqualFold(strings.TrimSpace(cur.Host), strings.TrimSpace(n.Host)) && cur.Port == n.Port) {
				exists = true
				break
			}
		}
		if !exists {
			out.Nodes = append(out.Nodes, n)
		}
	}
	return out
}

func manifestHasUsableSecret(doc *ManifestDocument) bool {
	if doc == nil {
		return false
	}
	if strings.TrimSpace(doc.Secret) != "" {
		return true
	}
	for _, n := range doc.Nodes {
		if strings.TrimSpace(n.Secret) != "" {
			return true
		}
	}
	return false
}

// ManifestRichness scores how complete a verified ManifestDocument is so equal-version
// and cached/embedded comparisons prefer full manifests over compact DoH TXT subsets.
func ManifestRichness(doc *ManifestDocument) int {
	if doc == nil {
		return 0
	}
	score := 0

	v5Count := 0
	for _, vt := range doc.V5Transports {
		if strings.TrimSpace(vt.Endpoint) != "" {
			v5Count++
		}
	}
	if v5Count > 0 {
		if v5Count > 10 {
			v5Count = 10
		}
		score += 100 + v5Count
	}

	pwp5Count := 0
	for _, n := range doc.Nodes {
		if n.PWP5 || strings.TrimSpace(n.Hydra16) != "" {
			pwp5Count++
		}
	}
	if pwp5Count > 0 {
		if pwp5Count > 10 {
			pwp5Count = 10
		}
		score += 20 + pwp5Count
	}

	countries := make(map[string]struct{})
	addRegion := func(raw string) {
		r := strings.ToUpper(strings.TrimSpace(raw))
		if len(r) == 2 && r != "EU" && r[0] >= 'A' && r[0] <= 'Z' && r[1] >= 'A' && r[1] <= 'Z' {
			countries[r] = struct{}{}
		}
	}
	for _, n := range doc.Nodes {
		addRegion(n.Region)
	}
	for _, vt := range doc.V5Transports {
		addRegion(vt.Region)
	}
	countryCount := len(countries)
	if countryCount > 4 {
		countryCount = 4
	}
	score += countryCount * 10

	if strings.TrimSpace(doc.LatestVersion) != "" {
		score += 2
	}
	if len(doc.SPKISHA256)+len(doc.CertPins) > 0 {
		score += 1
	}
	if len(doc.EdgeSNIs) > 0 {
		score += 1
	}
	if len(doc.Nodes) > 1 {
		score += 1
	}
	return score
}

// ManifestDocBetter reports whether candidate strictly outranks current by usable secret,
// version, and richness. It is nil-safe, irreflexive, and never breaks ties by source name.
func ManifestDocBetter(candidate, current *ManifestDocument) bool {
	if candidate == nil {
		return false
	}
	if current == nil {
		return true
	}
	candSec := manifestHasUsableSecret(candidate)
	curSec := manifestHasUsableSecret(current)
	if candSec != curSec {
		return candSec
	}
	if candidate.Ver != current.Ver {
		return candidate.Ver > current.Ver
	}
	return ManifestRichness(candidate) > ManifestRichness(current)
}

func defaultManifestCachePaths() []string {
	p := defaultManifestCachePath()
	if p == "" {
		return nil
	}
	return []string{filepath.Clean(p)}
}

func DefaultManifestCachePath() string {
	return defaultManifestCachePath()
}

func DefaultManifestVerPath() string {
	return filepath.Join(DefaultStateDir(), "manifest_ver.dat")
}

func defaultManifestCachePath() string {
	return filepath.Join(DefaultStateDir(), "nodes_v3.cache.enc")
}

func writeCachedManifestEnvelopeLocked(path, envelope string) error {
	trimmed := strings.TrimSpace(envelope)
	if path == "" || trimmed == "" {
		return nil
	}
	return atomicWriteManifestFile(path, []byte(trimmed))
}

// WriteCachedManifestEnvelope atomically persists a verified PTM3 envelope to disk.
func WriteCachedManifestEnvelope(path, envelope string) error {
	trimmed := strings.TrimSpace(envelope)
	if path == "" || trimmed == "" {
		return nil
	}
	manifestPersistMu.Lock()
	defer manifestPersistMu.Unlock()
	return writeCachedManifestEnvelopeLocked(path, trimmed)
}

// LoadCachedOrEmbeddedManifest loads the highest-version verified manifest from local cache
// or the compiled-in signed PTM3 fallback envelope, ensuring at least one usable node secret.
func LoadCachedOrEmbeddedManifest(opts ManifestVerifierOptions) (*ManifestDocument, string, error) {
	var embeddedDoc *ManifestDocument
	var embeddedErr error
	if strings.TrimSpace(embeddedManifestPTM3) != "" {
		embeddedDoc, embeddedErr = VerifyAndDecryptPTM3(embeddedManifestPTM3, ManifestVerifierOptions{
			PubKeyB64:    opts.PubKeyB64,
			AesKeyHex:    opts.AesKeyHex,
			AllowExpired: true,
		})
	}

	var cachePaths []string
	if opts.CacheFilePath != "" {
		cachePaths = []string{opts.CacheFilePath}
	} else {
		cachePaths = defaultManifestCachePaths()
	}

	prevVer := ReadPersistedManifestVersion(opts.VersionFilePath)
	var bestCached *ManifestDocument
	for _, cp := range cachePaths {
		raw, err := os.ReadFile(cp)
		if err != nil {
			continue
		}
		parsed, verr := VerifyAndDecryptPTM3(string(raw), ManifestVerifierOptions{
			PubKeyB64:    opts.PubKeyB64,
			AesKeyHex:    opts.AesKeyHex,
			AllowSameVer: true,
			AllowExpired: true,
		})
		if verr != nil || !manifestHasUsableSecret(parsed) {
			continue
		}
		if prevVer > 0 && parsed.Ver < prevVer {
			continue
		}
		if bestCached == nil || ManifestDocBetter(parsed, bestCached) {
			bestCached = parsed
		}
	}

	if bestCached != nil && (embeddedDoc == nil || !manifestHasUsableSecret(embeddedDoc) || !ManifestDocBetter(embeddedDoc, bestCached)) {
		return bestCached, "cache", nil
	}
	if embeddedDoc != nil {
		return embeddedDoc, "embedded", nil
	}
	if embeddedErr != nil {
		return nil, "", embeddedErr
	}
	return nil, "", errors.New("no cached or embedded manifest available")
}

type manifestURLCandidate struct {
	url string
	src string
	sni string
}

func manifestSourceRank(src string, _ *ManifestDocument) int {
	switch src {
	case "edge":
		return 30
	case "github":
		return 25
	case "cache", "embedded":
		return 20
	case "doh_txt":
		return 10
	default:
		return 5
	}
}

func defaultManifestURLs(githubURL string, overrideEdgeURLs []string) []manifestURLCandidate {
	if githubURL == "" {
		githubURL = DefaultGitHubManifestURL
	}
	var urls []manifestURLCandidate
	if len(overrideEdgeURLs) > 0 {
		for _, u := range overrideEdgeURLs {
			u = strings.TrimSpace(u)
			if u != "" {
				urls = append(urls, manifestURLCandidate{url: u, src: "edge"})
			}
		}
	} else {
		urls = append(urls,
			manifestURLCandidate{url: "https://ai.pixelstore.space/manifest/nodes_v3.enc", src: "edge", sni: DefaultSNI},
			manifestURLCandidate{url: "https://ai.pixelstore.space/nodes_v3.enc", src: "edge", sni: DefaultSNI},
			manifestURLCandidate{url: "https://ws.pixelstore.space/nodes_v3.enc", src: "edge", sni: "ws.pixelstore.space"},
			manifestURLCandidate{url: "https://78.17.144.143/manifest/nodes_v3.enc", src: "edge", sni: DefaultSNI},
			manifestURLCandidate{url: "https://78.17.144.143/nodes_v3.enc", src: "edge", sni: DefaultSNI},
			manifestURLCandidate{url: "https://185.103.103.162/manifest/nodes_v3.enc", src: "edge", sni: DefaultSNI},
			manifestURLCandidate{url: "https://185.103.103.162/nodes_v3.enc", src: "edge", sni: DefaultSNI},
		)
	}
	if githubURL != "" && githubURL != "-" {
		urls = append(urls, manifestURLCandidate{url: githubURL, src: "github"})
	}
	return urls
}

func isRawTCPDialError(err error) bool {
	if err == nil {
		return false
	}
	var tcpErr *tcpConnectError
	if errors.As(err, &tcpErr) {
		return true
	}
	var opErr *net.OpError
	return errors.As(err, &opErr) && opErr.Op == "dial"
}

func newManifestHTTPClient(resolver *DohResolver, forcedSNI, decoySNI string) (*http.Client, func()) {
	dialPlain := func(dctx context.Context, network, addr string) (net.Conn, error) {
		dialer := &net.Dialer{
			Timeout: 1800 * time.Millisecond,
			Control: resolver.currentDialControl(),
		}
		host, port, serr := net.SplitHostPort(addr)
		if serr != nil {
			return dialer.DialContext(dctx, network, addr)
		}
		if resolver != nil && net.ParseIP(host) == nil {
			if ips, rerr := resolver.LookupHost(dctx, host); rerr == nil && len(ips) > 0 {
				return dialer.DialContext(dctx, network, net.JoinHostPort(ips[0].String(), port))
			}
		}
		return dialer.DialContext(dctx, network, addr)
	}

	tr := &http.Transport{
		DialContext:       dialPlain,
		ForceAttemptHTTP2: false,
	}
	tr.DialTLSContext = func(dctx context.Context, network, addr string) (net.Conn, error) {
		host, port, serr := net.SplitHostPort(addr)
		if serr != nil {
			host = addr
			port = "443"
		}
		dialHost := host
		if resolver != nil && net.ParseIP(dialHost) == nil {
			if ips, rerr := resolver.LookupHost(dctx, dialHost); rerr == nil && len(ips) > 0 {
				dialHost = ips[0].String()
			}
		}
		sni := host
		if forcedSNI != "" {
			sni = forcedSNI
		}
		expectedSNI := sni
		if decoySNI != "" {
			sni = decoySNI
		}
		ctrl := resolver.currentDialControl()
		if isLoopbackHostOrIP(dialHost) {
			d := &tls.Dialer{
				NetDialer: &net.Dialer{Timeout: 1800 * time.Millisecond, Control: ctrl},
				Config: &tls.Config{
					ServerName: sni,
					MinVersion: tls.VersionTLS12,
				},
			}
			return d.DialContext(dctx, network, net.JoinHostPort(dialHost, port))
		}
		uOpts := UTLSDialOptions{
			Address:        net.JoinHostPort(dialHost, port),
			SNI:            sni,
			Profile:        "chrome",
			DPIProfile:     DPIProfileTlsRecordSplit,
			EnableSplit:    DetectExternalPacketDesyncTool() == "",
			ForceHTTP1ALPN: true,
			ConnectTimeout: 1800 * time.Millisecond,
			DialControl:    ctrl,
		}
		if decoySNI != "" {
			uOpts.MaskedDecoySNI = true
			uOpts.ExpectedServerName = expectedSNI
			uOpts.Pins = []string{DefaultPinnedSPKISHA256}
			uOpts.RequirePin = true
		}
		res, err := DialUTLS(dctx, uOpts)
		if err == nil {
			return res.Conn, nil
		}
		if !isRawTCPDialError(err) && !errors.Is(err, ErrCertPinMismatch) && !errors.Is(err, ErrMitmDetected) && dctx.Err() == nil {
			uOpts.DPIProfile = DPIProfileComboMultiRecord
			if res2, err2 := DialUTLS(dctx, uOpts); err2 == nil {
				return res2.Conn, nil
			} else {
				return nil, err2
			}
		}
		return nil, err
	}

	client := &http.Client{
		Timeout:   2500 * time.Millisecond,
		Transport: tr,
	}
	return client, tr.CloseIdleConnections
}

// FetchLatestManifest downloads PTM3 envelope via Edge/GitHub HTTPS and DoH TXT
// in PARALLEL, then selects the envelope with the highest valid ver (B3 fix:
// never exits on the first valid response so a stale GitHub result cannot block
// a fresher DoH TXT).
func FetchLatestManifest(ctx context.Context, resolver *DohResolver, opts ManifestVerifierOptions, githubURL string) (doc *ManifestDocument, src string, err error) {
	defaultClient, closeDefault := newManifestHTTPClient(resolver, "", "")
	defer closeDefault()
	edgeIPClient, closeEdge := newManifestHTTPClient(resolver, DefaultSNI, "")
	defer closeEdge()
	decoyClient, closeDecoy := newManifestHTTPClient(resolver, DefaultSNI, "dl.google.com")
	defer closeDecoy()

	parseOpts := opts
	parseOpts.VersionFilePath = ""

	type fetchResult struct {
		doc    *ManifestDocument
		env    string
		src    string
		isHTTP bool
		err    error
	}

	type fetchTask struct {
		isHTTP bool
		fn     func() fetchResult
	}

	urls := defaultManifestURLs(githubURL, opts.EdgeURLs)

	raceCtx, raceCancel := context.WithCancel(ctx)
	defer raceCancel()

	// Collect all fetch tasks (HTTP URLs + DoH TXT) and run them in parallel.
	tasks := make([]fetchTask, 0, len(urls)+1)

	failedDialHostsMu := sync.Mutex{}
	failedDialHosts := make(map[string]bool)

	for _, item := range urls {
		item := item // capture
		tasks = append(tasks, fetchTask{isHTTP: true, fn: func() fetchResult {
			if raceCtx.Err() != nil {
				return fetchResult{err: raceCtx.Err()}
			}
			u, perr := url.Parse(item.url)
			if perr != nil {
				return fetchResult{err: perr}
			}
			hostKey := strings.ToLower(u.Host)
			failedDialHostsMu.Lock()
			skip := failedDialHosts[hostKey]
			failedDialHostsMu.Unlock()
			if skip {
				return fetchResult{err: fmt.Errorf("skipping failed host %s", hostKey)}
			}

			reqCtx, reqCancel := context.WithTimeout(raceCtx, 2200*time.Millisecond)
			defer reqCancel()
			req, rerr := http.NewRequestWithContext(reqCtx, http.MethodGet, item.url, nil)
			if rerr != nil {
				return fetchResult{err: rerr}
			}
			if item.sni != "" {
				req.Host = item.sni
			}

			c := defaultClient
			isDirectEdgeIP := item.sni != "" && net.ParseIP(u.Hostname()) != nil
			if isDirectEdgeIP {
				c = edgeIPClient
			}

			resp, derr := c.Do(req)
			if derr != nil && isDirectEdgeIP && !isRawTCPDialError(derr) && !isLoopbackHostOrIP(u.Hostname()) && reqCtx.Err() == nil && raceCtx.Err() == nil {
				if req2, rerr2 := http.NewRequestWithContext(reqCtx, http.MethodGet, item.url, nil); rerr2 == nil {
					req2.Host = item.sni
					resp, derr = decoyClient.Do(req2)
				}
			}
			if derr != nil {
				if isRawTCPDialError(derr) {
					failedDialHostsMu.Lock()
					failedDialHosts[hostKey] = true
					failedDialHostsMu.Unlock()
				}
				return fetchResult{err: derr}
			}
			body, _ := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				return fetchResult{err: fmt.Errorf("HTTP %d from %s", resp.StatusCode, item.src)}
			}
			rawBody := string(body)
			parsed, verr := VerifyAndDecryptPTM3(rawBody, parseOpts)
			if verr != nil {
				return fetchResult{err: verr}
			}
			return fetchResult{doc: parsed, env: rawBody, src: item.src}
		}})
	}

	// DoH TXT task
	if resolver != nil {
		tasks = append(tasks, fetchTask{isHTTP: false, fn: func() fetchResult {
			if raceCtx.Err() != nil {
				return fetchResult{err: raceCtx.Err()}
			}
			txts, terr := resolver.LookupTXT(raceCtx, DefaultDohTXTDomain)
			if terr != nil {
				return fetchResult{err: terr}
			}
			var combined strings.Builder
			for _, t := range txts {
				t = strings.TrimSpace(t)
				if strings.HasPrefix(t, "PTM3.") {
					if parsed, verr := VerifyAndDecryptPTM3(t, parseOpts); verr == nil {
						return fetchResult{doc: parsed, env: t, src: "doh_txt"}
					}
				} else {
					combined.WriteString(t)
				}
			}
			if s := combined.String(); strings.HasPrefix(s, "PTM3.") {
				if parsed, verr := VerifyAndDecryptPTM3(s, parseOpts); verr == nil {
					return fetchResult{doc: parsed, env: s, src: "doh_txt"}
				}
			}
			return fetchResult{err: errors.New("no valid PTM3 TXT record")}
		}})
	}

	// Run all tasks in parallel and collect results with B3-safe grace window.
	httpRemaining := len(urls)
	resultCh := make(chan fetchResult, len(tasks))
	for _, t := range tasks {
		t := t
		go func() {
			res := t.fn()
			res.isHTTP = t.isHTTP
			resultCh <- res
		}()
	}

	var bestDoc *ManifestDocument
	var bestEnv, bestSrc string
	var lastErr error
	var graceTimer *time.Timer
	var graceC <-chan time.Time
	var graceDeadline time.Time
	defer func() {
		if graceTimer != nil {
			graceTimer.Stop()
		}
	}()

	setGrace := func(d time.Duration, allowShorten bool) {
		target := time.Now().Add(d)
		if graceTimer == nil {
			graceTimer = time.NewTimer(d)
			graceC = graceTimer.C
			graceDeadline = target
			return
		}
		if allowShorten && target.Before(graceDeadline) {
			if !graceTimer.Stop() {
				select {
				case <-graceTimer.C:
				default:
				}
			}
			graceTimer.Reset(d)
			graceDeadline = target
		}
	}

collectLoop:
	for remaining := len(tasks); remaining > 0; {
		select {
		case <-ctx.Done():
			if lastErr == nil {
				lastErr = ctx.Err()
			}
			break collectLoop
		case <-graceC:
			break collectLoop
		case r := <-resultCh:
			remaining--
			if r.isHTTP {
				httpRemaining--
			}
			if r.err != nil {
				if lastErr == nil {
					lastErr = r.err
				}
				if bestDoc != nil && manifestHasUsableSecret(bestDoc) && httpRemaining == 0 {
					break collectLoop
				}
				continue
			}
			if r.doc == nil {
				if bestDoc != nil && manifestHasUsableSecret(bestDoc) && httpRemaining == 0 {
					break collectLoop
				}
				continue
			}
			if bestDoc == nil || ManifestDocBetter(r.doc, bestDoc) ||
				(r.doc.Ver == bestDoc.Ver &&
					ManifestRichness(r.doc) == ManifestRichness(bestDoc) &&
					manifestHasUsableSecret(r.doc) == manifestHasUsableSecret(bestDoc) &&
					manifestSourceRank(r.src, r.doc) > manifestSourceRank(bestSrc, bestDoc)) {
				bestDoc, bestEnv, bestSrc = r.doc, r.env, r.src
			}
			if bestDoc != nil && manifestHasUsableSecret(bestDoc) {
				if httpRemaining == 0 {
					break collectLoop
				}
				if bestSrc != "doh_txt" && len(bestDoc.V5Transports) > 0 {
					setGrace(400*time.Millisecond, true)
				} else {
					setGrace(2200*time.Millisecond, false)
				}
			}
		}
	}
	raceCancel()

	if bestDoc == nil {
		return nil, "", lastErr
	}

	// Commit the winning result under lock (unconditional cache-downgrade guard + anti-rollback).
	manifestPersistMu.Lock()
	defer manifestPersistMu.Unlock()

	var existingCached *ManifestDocument
	if opts.CacheFilePath != "" {
		if rawCached, rerr := os.ReadFile(opts.CacheFilePath); rerr == nil {
			if parsedCached, verr := VerifyAndDecryptPTM3(string(rawCached), ManifestVerifierOptions{
				PubKeyB64:    opts.PubKeyB64,
				AesKeyHex:    opts.AesKeyHex,
				AllowSameVer: true,
				AllowExpired: true,
			}); verr == nil && manifestHasUsableSecret(parsedCached) {
				existingCached = parsedCached
			}
		}
	}

	if opts.VersionFilePath != "" {
		prevVer := ReadPersistedManifestVersion(opts.VersionFilePath)
		if prevVer > 0 && (bestDoc.Ver < prevVer || (!opts.AllowSameVer && bestDoc.Ver == prevVer)) {
			return nil, "", fmt.Errorf("%w: got ver=%d, persisted=%d", ErrManifestRollback, bestDoc.Ver, prevVer)
		}
	}

	if bestSrc == "doh_txt" && len(bestDoc.V5Transports) == 0 && existingCached != nil && len(existingCached.V5Transports) > 0 {
		if bestDoc.Ver <= existingCached.Ver {
			return existingCached, "cache", nil
		}
		return bestDoc, bestSrc, nil
	}

	if opts.CacheFilePath != "" && (existingCached == nil || ManifestDocBetter(bestDoc, existingCached)) {
		if werr := writeCachedManifestEnvelopeLocked(opts.CacheFilePath, bestEnv); werr == nil && opts.VersionFilePath != "" {
			if verr := writePersistedManifestVersionLocked(opts.VersionFilePath, bestDoc.Ver); verr != nil {
				return nil, "", fmt.Errorf("persist manifest version: %w", verr)
			}
		}
	} else if opts.CacheFilePath == "" && opts.VersionFilePath != "" {
		if werr := writePersistedManifestVersionLocked(opts.VersionFilePath, bestDoc.Ver); werr != nil {
			return nil, "", fmt.Errorf("persist manifest version: %w", werr)
		}
	}
	return bestDoc, bestSrc, nil
}

func decodeBase64Flexible(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	if strings.ContainsAny(s, "-_") {
		if b, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(s, "=")); err == nil {
			return b, nil
		}
		return base64.URLEncoding.DecodeString(s)
	}
	if b, err := base64.RawStdEncoding.DecodeString(strings.TrimRight(s, "=")); err == nil {
		return b, nil
	}
	return base64.StdEncoding.DecodeString(s)
}

func pkcs7Unpad(data []byte, blockSize int) ([]byte, error) {
	if len(data) == 0 || len(data)%blockSize != 0 {
		return nil, errors.New("invalid ciphertext alignment")
	}
	pad := int(data[len(data)-1])
	if pad <= 0 || pad > blockSize || pad > len(data) {
		return nil, errors.New("invalid pkcs7 padding byte")
	}
	var bad byte
	for i := len(data) - pad; i < len(data); i++ {
		bad |= data[i] ^ byte(pad)
	}
	if bad != 0 {
		return nil, errors.New("corrupt pkcs7 padding")
	}
	out := make([]byte, len(data)-pad)
	copy(out, data[:len(data)-pad])
	return out, nil
}

func parseFlexibleUTCTime(raw string) (time.Time, error) {
	s := strings.TrimSpace(raw)
	layouts := []string{
		time.RFC3339Nano,
		time.RFC3339,
		"2006-01-02T15:04:05Z",
		"2006-01-02 15:04:05Z",
		"2006-01-02",
	}
	for _, l := range layouts {
		if t, err := time.Parse(l, s); err == nil {
			return t.UTC(), nil
		}
	}
	if !strings.HasSuffix(bytes.NewBufferString(s).String(), "Z") {
		if t, err := time.Parse("2006-01-02T15:04:05", s); err == nil {
			return t.UTC(), nil
		}
	}
	return time.Time{}, fmt.Errorf("unparseable issued_utc %q", raw)
}
