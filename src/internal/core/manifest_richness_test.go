package core

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func signTestManifestWithKey(t *testing.T, priv *ecdsa.PrivateKey, aesKey []byte, doc ManifestDocument) (envelope, pubB64, aesHex string) {
	t.Helper()
	rawJSON, err := json.Marshal(doc)
	if err != nil {
		t.Fatalf("marshal doc: %v", err)
	}
	padLen := aes.BlockSize - (len(rawJSON) % aes.BlockSize)
	padded := append(rawJSON, bytes.Repeat([]byte{byte(padLen)}, padLen)...)

	iv := make([]byte, aes.BlockSize)
	_, _ = rand.Read(iv)
	block, err := aes.NewCipher(aesKey)
	if err != nil {
		t.Fatalf("aes cipher: %v", err)
	}
	ct := make([]byte, len(padded))
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(ct, padded)

	ivAndCipher := append(iv, ct...)
	digest := sha256.Sum256(ivAndCipher)
	r, s, err := ecdsa.Sign(rand.Reader, priv, digest[:])
	if err != nil {
		t.Fatalf("ecdsa sign: %v", err)
	}
	sig64 := make([]byte, 64)
	r.FillBytes(sig64[0:32])
	s.FillBytes(sig64[32:64])

	pubBlob := make([]byte, 72)
	copy(pubBlob[0:4], "ECS1")
	binary.LittleEndian.PutUint32(pubBlob[4:8], 32)
	priv.PublicKey.X.FillBytes(pubBlob[8:40])
	priv.PublicKey.Y.FillBytes(pubBlob[40:72])

	envelope = "PTM3." + base64.RawURLEncoding.EncodeToString(ivAndCipher) + "." + base64.RawURLEncoding.EncodeToString(sig64)
	pubB64 = base64.StdEncoding.EncodeToString(pubBlob)
	aesHex = hex.EncodeToString(aesKey)
	return envelope, pubB64, aesHex
}

func makeTestTXTDNSResponse(query []byte, txtVal string) []byte {
	var out bytes.Buffer
	out.Write(query[0:2])
	out.Write([]byte{0x81, 0x80})
	out.Write(query[4:6])
	out.Write([]byte{0x00, 0x01})
	out.Write([]byte{0x00, 0x00, 0x00, 0x00})
	out.Write(query[12:])

	out.Write([]byte{0xC0, 0x0C, 0x00, 0x10, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C})
	var rdata bytes.Buffer
	for pos := 0; pos < len(txtVal); {
		step := len(txtVal) - pos
		if step > 250 {
			step = 250
		}
		rdata.WriteByte(byte(step))
		rdata.WriteString(txtVal[pos : pos+step])
		pos += step
	}
	var rdLen [2]byte
	binary.BigEndian.PutUint16(rdLen[:], uint16(rdata.Len()))
	out.Write(rdLen[:])
	out.Write(rdata.Bytes())
	return out.Bytes()
}

func TestManifestRichnessAndDocBetter(t *testing.T) {
	if got := ManifestRichness(nil); got != 0 {
		t.Fatalf("ManifestRichness(nil) = %d, want 0", got)
	}

	richDoc := &ManifestDocument{
		Ver:           100,
		Secret:        "s1",
		LatestVersion: "4.2.4",
		SPKISHA256:    []string{"pin1"},
		EdgeSNIs:      []string{"ai.pixelstore.space"},
		Nodes: []NodeConfig{
			{Name: "N1", Region: "nl", Host: "1.1.1.1", PWP5: true},
			{Name: "N2", Region: "EU", Host: "2.2.2.2", Hydra16: "h16-cfg"},
			{Name: "N3", Region: " de ", Host: "3.3.3.3"},
		},
		V5Transports: []V5TransportEntry{
			{ID: "t1", Endpoint: "1.1.1.1:443", Region: "at"},
			{ID: "t2", Endpoint: "2.2.2.2:443", Region: "se"},
			{ID: "t3", Endpoint: "3.3.3.3:443", Region: "fi"}, // 5th country -> capped at +40
			{ID: "t4", Endpoint: "   ", Region: "us"},        // empty endpoint ignored for V5 count
		},
	}
	// V5 active=3 -> +103
	// PWP5/Hydra16=2 -> +22
	// Countries: NL, DE, AT, SE, FI, US (6 distinct, EU excluded) -> capped at 4 -> +40
	// Metadata: LatestVersion(+2) + pins(+1) + EdgeSNIs(+1) + >1 nodes(+1) = +5
	// Total = 103 + 22 + 40 + 5 = 170
	if got := ManifestRichness(richDoc); got != 170 {
		t.Fatalf("ManifestRichness(richDoc) = %d, want 170", got)
	}

	// Nil-safety and irreflexivity.
	if ManifestDocBetter(nil, nil) {
		t.Fatal("ManifestDocBetter(nil, nil) must be false")
	}
	if ManifestDocBetter(nil, richDoc) {
		t.Fatal("ManifestDocBetter(nil, richDoc) must be false")
	}
	if !ManifestDocBetter(richDoc, nil) {
		t.Fatal("ManifestDocBetter(richDoc, nil) must be true")
	}
	if ManifestDocBetter(richDoc, richDoc) {
		t.Fatal("ManifestDocBetter(doc, doc) must be false (irreflexive)")
	}

	// Secret precedence beats higher Ver.
	noSecHighVer := &ManifestDocument{
		Ver:   999,
		Nodes: []NodeConfig{{Host: "1.1.1.1"}},
	}
	secLowVer := &ManifestDocument{
		Ver:    1,
		Secret: "ok",
		Nodes:  []NodeConfig{{Host: "1.1.1.1"}},
	}
	if ManifestDocBetter(noSecHighVer, secLowVer) {
		t.Fatal("ManifestDocBetter must prefer usable secret over higher Ver without secret")
	}
	if !ManifestDocBetter(secLowVer, noSecHighVer) {
		t.Fatal("ManifestDocBetter must return true when candidate has secret and current does not")
	}

	// Higher Ver beats lower Ver when both have usable secret.
	v2Poor := &ManifestDocument{Ver: 101, Secret: "s1", Nodes: []NodeConfig{{Host: "1.1.1.1"}}}
	if !ManifestDocBetter(v2Poor, richDoc) {
		t.Fatal("higher Ver with usable secret must win over lower Ver")
	}
	if ManifestDocBetter(richDoc, v2Poor) {
		t.Fatal("lower Ver must lose to higher Ver")
	}

	// Equal Ver uses richness.
	v100Poor := &ManifestDocument{Ver: 100, Secret: "s1", Nodes: []NodeConfig{{Host: "1.1.1.1"}}}
	if !ManifestDocBetter(richDoc, v100Poor) || ManifestDocBetter(v100Poor, richDoc) {
		t.Fatal("equal Ver must prefer higher ManifestRichness")
	}
}

func TestDefaultManifestCachePathsNoLegacyV3Leak(t *testing.T) {
	tmp := t.TempDir()
	SetStateDir(tmp)
	t.Cleanup(func() { SetStateDir("") })

	paths := defaultManifestCachePaths()
	if len(paths) != 1 {
		t.Fatalf("expected exactly 1 cache path in v4, got %d: %v", len(paths), paths)
	}
	want := filepath.Clean(filepath.Join(tmp, "nodes_v3.cache.enc"))
	if paths[0] != want {
		t.Fatalf("expected %q, got %q", want, paths[0])
	}
}

func TestFetchLatestManifestDohTXTRacePrefersRicherEdge(t *testing.T) {
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	aesKey := make([]byte, 32)
	_, _ = rand.Read(aesKey)

	const curVer = 1000
	const nextVer = curVer + 1
	nowStr := time.Now().UTC().Format(time.RFC3339)

	dohDoc := ManifestDocument{
		Ver:       nextVer,
		IssuedUTC: nowStr,
		Secret:    "s1",
		Nodes:     []NodeConfig{{Name: "TXT", Host: "185.103.103.162", Port: 443, SNI: "ai.pixelstore.space"}},
	}
	edgeDoc := ManifestDocument{
		Ver:           nextVer,
		IssuedUTC:     nowStr,
		LatestVersion: "4.2.4",
		Secret:        "s1",
		Nodes:         []NodeConfig{{Name: "NL", Region: "NL", Host: "185.103.103.162", Port: 443, PWP5: true}},
		V5Transports: []V5TransportEntry{
			{ID: "v5-1", Carrier: "phantomtls", Endpoint: "46.8.112.107:443", Region: "NL"},
			{ID: "v5-2", Carrier: "hydra16", Endpoint: "45.88.183.168:443", Region: "AT"},
			{ID: "v5-3", Carrier: "phantomtls", Endpoint: "185.103.103.162:443", Region: "SE"},
		},
	}
	dohEnv, pubB64, aesHex := signTestManifestWithKey(t, priv, aesKey, dohDoc)
	edgeEnv, _, _ := signTestManifestWithKey(t, priv, aesKey, edgeDoc)

	edgeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(120 * time.Millisecond) // slower than DoH TXT
		_, _ = w.Write([]byte(edgeEnv))
	}))
	defer edgeSrv.Close()

	dohSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		qWire := make([]byte, 64)
		n, _ := r.Body.Read(qWire)
		if n < 12 {
			http.Error(w, "bad query", 400)
			return
		}
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(makeTestTXTDNSResponse(qWire[:n], dohEnv))
	}))
	defer dohSrv.Close()

	tmpDir := t.TempDir()
	verPath := filepath.Join(tmpDir, "manifest_ver.dat")
	cachePath := filepath.Join(tmpDir, "nodes_v3.cache.enc")
	if err := WritePersistedManifestVersion(verPath, curVer); err != nil {
		t.Fatalf("seed ver: %v", err)
	}

	resolver := NewDohResolver([]DohEndpoint{{URL: dohSrv.URL}}, &tls.Config{InsecureSkipVerify: true})
	fetched, src, err := FetchLatestManifest(context.Background(), resolver, ManifestVerifierOptions{
		PubKeyB64:       pubB64,
		AesKeyHex:       aesHex,
		VersionFilePath: verPath,
		CacheFilePath:   cachePath,
		EdgeURLs:        []string{edgeSrv.URL + "/nodes_v3.enc"},
	}, "-")
	if err != nil {
		t.Fatalf("FetchLatestManifest: %v", err)
	}
	if src != "edge" || fetched.Ver != nextVer || len(fetched.V5Transports) != 3 {
		t.Fatalf("expected rich edge v%d with 3 V5Transports, got src=%s ver=%d v5=%d", nextVer, src, fetched.Ver, len(fetched.V5Transports))
	}
}

func TestFetchLatestManifestFastStaleEdgeVsSlowerGitHub(t *testing.T) {
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	aesKey := make([]byte, 32)
	_, _ = rand.Read(aesKey)

	const curVer = 2000
	nowStr := time.Now().UTC().Format(time.RFC3339)

	edgeStale := ManifestDocument{
		Ver:       curVer + 1,
		IssuedUTC: nowStr,
		Secret:    "s1",
		Nodes:     []NodeConfig{{Name: "Edge", Region: "NL", Host: "185.103.103.162", Port: 443, PWP5: true}},
		V5Transports: []V5TransportEntry{
			{ID: "v5-1", Carrier: "phantomtls", Endpoint: "46.8.112.107:443", Region: "NL"},
		},
	}
	githubFresh := ManifestDocument{
		Ver:       curVer + 2,
		IssuedUTC: nowStr,
		Secret:    "s1",
		Nodes:     []NodeConfig{{Name: "GH", Region: "SE", Host: "185.103.103.162", Port: 443, PWP5: true}},
		V5Transports: []V5TransportEntry{
			{ID: "v5-1", Carrier: "phantomtls", Endpoint: "46.8.112.107:443", Region: "NL"},
		},
	}
	edgeEnv, pubB64, aesHex := signTestManifestWithKey(t, priv, aesKey, edgeStale)
	ghEnv, _, _ := signTestManifestWithKey(t, priv, aesKey, githubFresh)

	edgeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(edgeEnv))
	}))
	defer edgeSrv.Close()

	ghSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(120 * time.Millisecond) // slower than edge, within 400ms grace window
		_, _ = w.Write([]byte(ghEnv))
	}))
	defer ghSrv.Close()

	tmpDir := t.TempDir()
	verPath := filepath.Join(tmpDir, "manifest_ver.dat")
	cachePath := filepath.Join(tmpDir, "nodes_v3.cache.enc")
	if err := WritePersistedManifestVersion(verPath, curVer); err != nil {
		t.Fatalf("seed ver: %v", err)
	}

	fetched, src, err := FetchLatestManifest(context.Background(), nil, ManifestVerifierOptions{
		PubKeyB64:       pubB64,
		AesKeyHex:       aesHex,
		VersionFilePath: verPath,
		CacheFilePath:   cachePath,
		EdgeURLs:        []string{edgeSrv.URL + "/nodes_v3.enc"},
	}, ghSrv.URL+"/nodes_v3.enc")
	if err != nil {
		t.Fatalf("FetchLatestManifest: %v", err)
	}
	if src != "github" || fetched.Ver != curVer+2 {
		t.Fatalf("expected slower github v%d to beat fast stale edge v%d, got src=%s ver=%d", curVer+2, curVer+1, src, fetched.Ver)
	}
}

func TestLoadCachedOrEmbeddedManifestHealsPoisonedSameVersionCache(t *testing.T) {
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	aesKey := make([]byte, 32)
	_, _ = rand.Read(aesKey)
	nowStr := time.Now().UTC().Format(time.RFC3339)

	richEmbedded := ManifestDocument{
		Ver:           500,
		IssuedUTC:     nowStr,
		LatestVersion: "4.2.4",
		Secret:        "s1",
		Nodes:         []NodeConfig{{Name: "NL", Region: "NL", Host: "46.8.112.107", Port: 443, PWP5: true}},
		V5Transports: []V5TransportEntry{
			{ID: "v5-1", Carrier: "phantomtls", Endpoint: "46.8.112.107:443", Region: "NL"},
			{ID: "v5-2", Carrier: "hydra16", Endpoint: "45.88.183.168:443", Region: "AT"},
		},
	}
	poisonedCache := ManifestDocument{
		Ver:       500,
		IssuedUTC: nowStr,
		Secret:    "s1",
		Nodes:     []NodeConfig{{Name: "CDN", Region: "EU", Host: "ws.pixelstore.space", Port: 443}},
	}
	embEnv, pubB64, aesHex := signTestManifestWithKey(t, priv, aesKey, richEmbedded)
	poisonEnv, _, _ := signTestManifestWithKey(t, priv, aesKey, poisonedCache)

	origEmbedded := embeddedManifestPTM3
	embeddedManifestPTM3 = embEnv
	t.Cleanup(func() { embeddedManifestPTM3 = origEmbedded })

	cachePath := filepath.Join(t.TempDir(), "nodes_v3.cache.enc")
	if err := WriteCachedManifestEnvelope(cachePath, poisonEnv); err != nil {
		t.Fatalf("write poisoned cache: %v", err)
	}

	doc, src, err := LoadCachedOrEmbeddedManifest(ManifestVerifierOptions{
		PubKeyB64:     pubB64,
		AesKeyHex:     aesHex,
		CacheFilePath: cachePath,
	})
	if err != nil {
		t.Fatalf("LoadCachedOrEmbeddedManifest: %v", err)
	}
	if src != "embedded" || len(doc.V5Transports) != 2 {
		t.Fatalf("expected embedded to heal poisoned same-ver cache, got src=%s v5=%d", src, len(doc.V5Transports))
	}

	// Equal richness on same version must keep "cache".
	if err := WriteCachedManifestEnvelope(cachePath, embEnv); err != nil {
		t.Fatalf("write equal cache: %v", err)
	}
	docEq, srcEq, errEq := LoadCachedOrEmbeddedManifest(ManifestVerifierOptions{
		PubKeyB64:     pubB64,
		AesKeyHex:     aesHex,
		CacheFilePath: cachePath,
	})
	if errEq != nil || srcEq != "cache" || docEq.Ver != 500 {
		t.Fatalf("expected equal richness to keep cache, got src=%s ver=%d err=%v", srcEq, docEq.Ver, errEq)
	}
}

func TestFetchLatestManifestCacheWriteGuardBlocksDohDowngrade(t *testing.T) {
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	aesKey := make([]byte, 32)
	_, _ = rand.Read(aesKey)
	nowStr := time.Now().UTC().Format(time.RFC3339)

	fullV10 := ManifestDocument{
		Ver:           10,
		IssuedUTC:     nowStr,
		LatestVersion: "4.2.4",
		Secret:        "s1",
		Nodes:         []NodeConfig{{Name: "NL", Region: "NL", Host: "46.8.112.107", Port: 443, PWP5: true}},
		V5Transports: []V5TransportEntry{
			{ID: "v5-1", Carrier: "phantomtls", Endpoint: "46.8.112.107:443", Region: "NL"},
			{ID: "v5-2", Carrier: "hydra16", Endpoint: "45.88.183.168:443", Region: "AT"},
		},
	}
	dohV10 := ManifestDocument{
		Ver:       10,
		IssuedUTC: nowStr,
		Secret:    "s1",
		Nodes:     []NodeConfig{{Name: "TXT", Region: "EU", Host: "185.103.103.162", Port: 443}},
	}
	dohV11 := ManifestDocument{
		Ver:       11,
		IssuedUTC: nowStr,
		Secret:    "s1",
		Nodes:     []NodeConfig{{Name: "TXT11", Region: "EU", Host: "185.103.103.162", Port: 443}},
	}

	fullV10Env, pubB64, aesHex := signTestManifestWithKey(t, priv, aesKey, fullV10)
	dohV10Env, _, _ := signTestManifestWithKey(t, priv, aesKey, dohV10)
	dohV11Env, _, _ := signTestManifestWithKey(t, priv, aesKey, dohV11)

	var activeTxtEnv string
	dohSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		qWire := make([]byte, 64)
		n, _ := r.Body.Read(qWire)
		if n < 12 {
			http.Error(w, "bad query", 400)
			return
		}
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(makeTestTXTDNSResponse(qWire[:n], activeTxtEnv))
	}))
	defer dohSrv.Close()

	tmpDir := t.TempDir()
	verPath := filepath.Join(tmpDir, "manifest_ver.dat")
	cachePath := filepath.Join(tmpDir, "nodes_v3.cache.enc")
	if err := WriteCachedManifestEnvelope(cachePath, fullV10Env); err != nil {
		t.Fatalf("seed cache: %v", err)
	}
	if err := WritePersistedManifestVersion(verPath, 10); err != nil {
		t.Fatalf("seed ver: %v", err)
	}

	resolver := NewDohResolver([]DohEndpoint{{URL: dohSrv.URL}}, &tls.Config{InsecureSkipVerify: true})
	opts := ManifestVerifierOptions{
		PubKeyB64:       pubB64,
		AesKeyHex:       aesHex,
		VersionFilePath: verPath,
		CacheFilePath:   cachePath,
		EdgeURLs:        []string{"http://127.0.0.1:1/unreachable"},
		AllowSameVer:    true,
	}

	// Stripped doh_txt v10 must return existing cached full v10 ("cache") and leave disk intact.
	activeTxtEnv = dohV10Env
	doc10, src10, err := FetchLatestManifest(context.Background(), resolver, opts, "-")
	if err != nil {
		t.Fatalf("FetchLatestManifest dohV10: %v", err)
	}
	if src10 != "cache" || doc10.Ver != 10 || len(doc10.V5Transports) != 2 {
		t.Fatalf("expected full cached v10 to win over stripped doh_txt v10, got src=%s ver=%d v5=%d", src10, doc10.Ver, len(doc10.V5Transports))
	}

	// Stripped doh_txt v11 must return v11 in-memory ONLY, NOT overwrite full v10 cache, and NOT bump verPath.
	// Use a fresh DohResolver because DohResolver.LookupTXT caches TXT records for >=30s.
	activeTxtEnv = dohV11Env
	resolver11 := NewDohResolver([]DohEndpoint{{URL: dohSrv.URL}}, &tls.Config{InsecureSkipVerify: true})
	doc11, src11, err := FetchLatestManifest(context.Background(), resolver11, opts, "-")
	if err != nil {
		t.Fatalf("FetchLatestManifest dohV11: %v", err)
	}
	if src11 != "doh_txt" || doc11.Ver != 11 {
		t.Fatalf("expected in-memory doh_txt v11, got src=%s ver=%d", src11, doc11.Ver)
	}
	if gotVer := ReadPersistedManifestVersion(verPath); gotVer != 10 {
		t.Fatalf("VersionFilePath must remain 10 when stripped doh_txt v11 did not overwrite cache, got %d", gotVer)
	}
	rawOnDisk, err := os.ReadFile(cachePath)
	if err != nil {
		t.Fatalf("read cache: %v", err)
	}
	diskDoc, err := VerifyAndDecryptPTM3(string(rawOnDisk), ManifestVerifierOptions{
		PubKeyB64:    pubB64,
		AesKeyHex:    aesHex,
		AllowSameVer: true,
		AllowExpired: true,
	})
	if err != nil || diskDoc.Ver != 10 || len(diskDoc.V5Transports) != 2 {
		t.Fatalf("expected full v10 cache preserved on disk, got ver=%d v5=%d err=%v", diskDoc.Ver, len(diskDoc.V5Transports), err)
	}
}

func TestManifestAtomicWritesConcurrentNoTmpLeftovers(t *testing.T) {
	tmpDir := t.TempDir()
	cachePath := filepath.Join(tmpDir, "nodes_v3.cache.enc")
	verPath := filepath.Join(tmpDir, "manifest_ver.dat")

	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		i := i
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := WriteCachedManifestEnvelope(cachePath, "PTM3.payload."+string(rune('a'+i))); err != nil {
				t.Errorf("WriteCachedManifestEnvelope(%d): %v", i, err)
			}
			if err := WritePersistedManifestVersion(verPath, int64(100+i)); err != nil {
				t.Errorf("WritePersistedManifestVersion(%d): %v", i, err)
			}
		}()
	}
	wg.Wait()

	entries, err := os.ReadDir(tmpDir)
	if err != nil {
		t.Fatalf("readdir: %v", err)
	}
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".tmp") {
			t.Fatalf("leftover temp file %s after concurrent atomic writes", e.Name())
		}
	}
	if ReadPersistedManifestVersion(verPath) < 100 {
		t.Fatalf("unexpected persisted ver %d", ReadPersistedManifestVersion(verPath))
	}
}
