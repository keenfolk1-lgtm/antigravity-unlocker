package main

import (
	"bufio"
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
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	utls "github.com/refraction-networking/utls"
)

func buildSignedTestPTM3WithKey(t *testing.T, priv *ecdsa.PrivateKey, aesKey []byte, doc ManifestDocument) (envelope, pubB64, aesHex string) {
	t.Helper()
	aesHex = hex.EncodeToString(aesKey)

	rawJSON, err := json.Marshal(doc)
	if err != nil {
		t.Fatalf("marshal doc: %v", err)
	}
	padLen := aes.BlockSize - (len(rawJSON) % aes.BlockSize)
	padded := append(rawJSON, bytes.Repeat([]byte{byte(padLen)}, padLen)...)

	iv := make([]byte, aes.BlockSize)
	if _, err := rand.Read(iv); err != nil {
		t.Fatalf("rand iv: %v", err)
	}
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
	return envelope, pubB64, aesHex
}

func TestSanitizeSpecStripsECHAndPQ(t *testing.T) {
	t.Setenv("PIXEL_TEST_LOCAL_SANDBOX", "1")

	for _, id := range []utls.ClientHelloID{utls.HelloChrome_Auto, utls.HelloFirefox_Auto} {
		spec, err := utls.UTLSIdToSpec(id)
		if err != nil {
			t.Fatalf("UTLSIdToSpec(%v): %v", id, err)
		}
		sanitizeSpecForAntiDPI(&spec, true, false)

		for _, ext := range spec.Extensions {
			if _, isECH := ext.(utls.EncryptedClientHelloExtension); isECH {
				t.Fatalf("expected ECH extension stripped from %v", id)
			}
			if ge, isGen := ext.(*utls.GenericExtension); isGen && ge.Id == 0xfe0d {
				t.Fatalf("expected GenericExtension(0xfe0d) stripped from %v", id)
			}
			if sc, ok := ext.(*utls.SupportedCurvesExtension); ok {
				for _, c := range sc.Curves {
					if isPostQuantumCurve(c) {
						t.Fatalf("expected PQ curve %#x stripped from SupportedCurves of %v", uint16(c), id)
					}
				}
			}
			if ks, ok := ext.(*utls.KeyShareExtension); ok {
				for _, k := range ks.KeyShares {
					if isPostQuantumCurve(k.Group) {
						t.Fatalf("expected PQ key share %#x stripped from KeyShare of %v", uint16(k.Group), id)
					}
				}
			}
		}

		c1, s1 := net.Pipe()
		u1 := utls.UClient(c1, &utls.Config{ServerName: "ws.pixelstore.space"}, utls.HelloCustom)
		if err := u1.ApplyPreset(&spec); err != nil {
			t.Fatalf("ApplyPreset(%v, tls13) failed: %v", id, err)
		}
		if err := u1.BuildHandshakeState(); err != nil {
			t.Fatalf("BuildHandshakeState(%v, tls13) failed: %v", id, err)
		}
		_ = c1.Close()
		_ = s1.Close()

		// With forceTLS12=true, verify pure TLS 1.2 spec without KeyShare or TLS 1.3 cipher suites.
		spec12, err := utls.UTLSIdToSpec(id)
		if err != nil {
			t.Fatalf("UTLSIdToSpec(%v) tls12: %v", id, err)
		}
		sanitizeSpecForAntiDPI(&spec12, true, true)
		if spec12.TLSVersMax != utls.VersionTLS12 {
			t.Fatalf("expected TLSVersMax=VersionTLS12 for %v, got %#x", id, spec12.TLSVersMax)
		}
		for _, cs := range spec12.CipherSuites {
			if isTLS13CipherSuite(cs) {
				t.Fatalf("expected TLS 1.3 cipher suite %#x stripped in forceTLS12 mode for %v", cs, id)
			}
		}
		for _, ext := range spec12.Extensions {
			switch e := ext.(type) {
			case *utls.KeyShareExtension, *utls.PSKKeyExchangeModesExtension, *utls.UtlsCompressCertExtension:
				t.Fatalf("expected TLS 1.3 extension %T stripped in forceTLS12 mode for %v", ext, id)
			case *utls.SupportedVersionsExtension:
				if len(e.Versions) != 1 || e.Versions[0] != utls.VersionTLS12 {
					t.Fatalf("expected SupportedVersions=[VersionTLS12] for %v, got %v", id, e.Versions)
				}
			}
		}

		c2, s2 := net.Pipe()
		u2 := utls.UClient(c2, &utls.Config{ServerName: "ws.pixelstore.space", MaxVersion: utls.VersionTLS12}, utls.HelloCustom)
		if err := u2.ApplyPreset(&spec12); err != nil {
			t.Fatalf("ApplyPreset(%v, tls12) failed: %v", id, err)
		}
		if err := u2.BuildHandshakeState(); err != nil {
			t.Fatalf("BuildHandshakeState(%v, tls12) failed: %v", id, err)
		}
		_ = c2.Close()
		_ = s2.Close()
	}
}

func TestBuildAdaptiveLadderWSNoSplitEscalates(t *testing.T) {
	t.Setenv("PIXEL_TEST_LOCAL_SANDBOX", "1")
	tuner := NewDPIAutoTuner(filepath.Join(t.TempDir(), "dpi_ws.json"))

	ladder, hadCached := tuner.BuildAdaptiveLadder(AdaptiveDialOptions{
		Address:         "104.21.16.219:443",
		SNI:             "ws.pixelstore.space",
		BaseUTLSProfile: "chrome",
		EnableSplit:     false,
		DecoySNIs:       []string{"dl.google.com", "www.microsoft.com"},
		AllowDecoySNI:   false,
		Pins:            []string{DefaultPinnedSPKISHA256},
	})
	if hadCached {
		t.Fatalf("expected empty cache initially")
	}
	if len(ladder) < 5 {
		t.Fatalf("expected WS ladder with nosplit + split + tls12 escalations, got %+v", ladder)
	}
	if ladder[0].Label() != "nosplit/chrome" || ladder[1].Label() != "nosplit/firefox" {
		t.Fatalf("expected first two WS entries nosplit/chrome, nosplit/firefox; got %q, %q", ladder[0].Label(), ladder[1].Label())
	}
	hasSplit := false
	hasTLS12 := false
	for _, s := range ladder {
		if s.UseDecoySNI {
			t.Fatalf("WS ladder must never emit Decoy-SNI entry: %+v", s)
		}
		if !s.DisableSplit {
			hasSplit = true
		}
		if s.ForceTLS12 {
			hasTLS12 = true
		}
	}
	if !hasSplit || !hasTLS12 {
		t.Fatalf("expected split and TLS 1.2 escalations in WS ladder, got %+v", ladder)
	}
}

func startLocalPWP3ProbeSession(t *testing.T, probeMode string) (*ClientMuxSession, func()) {
	t.Helper()
	cliConn, srvConn := net.Pipe()
	secret := "probe-unit-test-secret"
	cNonce := "c2s-probe-salt"
	sSalt := "s2c-probe-salt"

	cCodec := &pwp3Codec{
		tx: NewPixelStreamCipher(secret, cNonce+":c2s"),
		rx: NewPixelStreamCipher(secret, sSalt+":s2c"),
	}
	sCodec := &pwp3Codec{
		rx: NewPixelStreamCipher(secret, cNonce+":c2s"),
		tx: NewPixelStreamCipher(secret, sSalt+":s2c"),
	}

	stopSrv := make(chan struct{})
	go func() {
		defer srvConn.Close()
		for {
			ft, sid, payload, err := sCodec.ReadFrame(srvConn)
			if err != nil {
				return
			}
			if ft != FrameSynTCP {
				continue
			}
			_ = payload
			switch probeMode {
			case "ok36":
				_ = sCodec.WriteFrame(srvConn, FrameSynAck, sid, 0, nil, 0)
				chunk := bytes.Repeat([]byte{0x5A}, 12*1024)
				for i := 0; i < 3; i++ {
					_ = sCodec.WriteFrame(srvConn, FrameData, sid, 0, chunk, 0)
				}
				_ = sCodec.WriteFrame(srvConn, FrameFin, sid, 0, nil, 0)
			case "freeze16":
				_ = sCodec.WriteFrame(srvConn, FrameSynAck, sid, 0, nil, 0)
				_ = sCodec.WriteFrame(srvConn, FrameData, sid, 0, bytes.Repeat([]byte{0x5A}, 16*1024), 0)
			case "legacy_rst":
				_ = sCodec.WriteFrame(srvConn, FrameRst, sid, 0, []byte{0x01}, 0)
			}
		}
	}()

	sess := NewClientMuxSession(cliConn, bufio.NewReader(cliConn), cCodec, NodeConfig{Name: "TestProbe"}, LicenseMetadata{Proto: "PWP-3"})
	cleanup := func() {
		close(stopSrv)
		_ = sess.Close()
		_ = srvConn.Close()
	}
	return sess, cleanup
}

func TestClientMuxSessionRunAntiFreezeProbe(t *testing.T) {
	t.Setenv("PIXEL_TEST_LOCAL_SANDBOX", "1")

	t.Run("36kb_ok", func(t *testing.T) {
		sess, cleanup := startLocalPWP3ProbeSession(t, "ok36")
		defer cleanup()
		if err := sess.RunAntiFreezeProbe(2 * time.Second); err != nil {
			t.Fatalf("expected 36KB probe to succeed, got: %v", err)
		}
	})

	t.Run("16kb_freeze_times_out_with_err", func(t *testing.T) {
		sess, cleanup := startLocalPWP3ProbeSession(t, "freeze16")
		defer cleanup()
		start := time.Now()
		err := sess.RunAntiFreezeProbe(220 * time.Millisecond)
		if !errors.Is(err, ErrTSPUFreeze16KB) {
			t.Fatalf("expected ErrTSPUFreeze16KB, got: %v", err)
		}
		if time.Since(start) > 1500*time.Millisecond {
			t.Fatalf("expected prompt timeout near 220ms, took %v", time.Since(start))
		}
	})

	t.Run("legacy_immediate_rst_allowed", func(t *testing.T) {
		sess, cleanup := startLocalPWP3ProbeSession(t, "legacy_rst")
		defer cleanup()
		if err := sess.RunAntiFreezeProbe(2 * time.Second); err != nil {
			t.Fatalf("expected 0-byte legacy RST to be tolerated, got: %v", err)
		}
	})
}

func TestFetchLatestManifestPrefersFullOverDohTxtOnEqualVersion(t *testing.T) {
	t.Setenv("PIXEL_TEST_LOCAL_SANDBOX", "1")
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("keygen: %v", err)
	}
	aesKey := make([]byte, 32)
	if _, err := rand.Read(aesKey); err != nil {
		t.Fatalf("rand aesKey: %v", err)
	}

	const ver = 179606003
	dohDoc := ManifestDocument{
		Ver:       ver,
		IssuedUTC: time.Now().UTC().Format(time.RFC3339),
		Secret:    "s1",
		Nodes: []NodeConfig{
			{Name: "Cloudflare-CDN-WS", Host: "ws.pixelstore.space", Port: 443, SNI: "ws.pixelstore.space"},
		},
	}
	fullDoc := ManifestDocument{
		Ver:           ver,
		IssuedUTC:     time.Now().UTC().Format(time.RFC3339),
		LatestVersion: "2.2.4",
		Secret:        "s1",
		Nodes: []NodeConfig{
			{Name: "Cloudflare-CDN-WS", Host: "ws.pixelstore.space", Port: 443, SNI: "ws.pixelstore.space", TLS: true, Mux: true, Frag: false},
		},
	}
	sharedDohEnv, pubB64, aesHex := buildSignedTestPTM3WithKey(t, priv, aesKey, dohDoc)
	sharedFullEnv, _, _ := buildSignedTestPTM3WithKey(t, priv, aesKey, fullDoc)

	edgeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(60 * time.Millisecond) // finish slower than DoH TXT
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, sharedFullEnv)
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
		_, _ = w.Write(buildFakeTXTDNSResponse(qWire[:n], sharedDohEnv))
	}))
	defer dohSrv.Close()

	resolver := NewDohResolver([]DohEndpoint{{URL: dohSrv.URL}}, &tls.Config{InsecureSkipVerify: true})
	fetched, src, err := FetchLatestManifest(context.Background(), resolver, ManifestVerifierOptions{
		PubKeyB64: pubB64,
		AesKeyHex: aesHex,
		EdgeURLs:  []string{edgeSrv.URL + "/nodes_v3.enc"},
	}, "-")
	if err != nil {
		t.Fatalf("FetchLatestManifest: %v", err)
	}
	if src != "edge" {
		t.Fatalf("expected equal-ver tie-break to prefer full 'edge' over 'doh_txt', got src=%q", src)
	}
	if fetched.LatestVersion != "2.2.4" {
		t.Fatalf("expected full LatestVersion='2.2.4', got %q", fetched.LatestVersion)
	}
}

func TestMuxManagerWSRotatesOn16KBFreeze(t *testing.T) {
	t.Setenv("PIXEL_TEST_LOCAL_SANDBOX", "1")
	cert, pool, _, _ := generateTestCert(t, "ws.pixelstore.space")
	secret := "ws-rotate-secret"

	serveWS := func(ln net.Listener, tag string) {
		for {
			c, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				br := bufio.NewReader(conn)
				reqLine, err := br.ReadString('\n')
				if err != nil || !strings.Contains(reqLine, DefaultPWP3Path) {
					return
				}
				hdrs := make(map[string]string)
				for {
					line, lerr := br.ReadString('\n')
					if lerr != nil {
						return
					}
					line = strings.TrimRight(line, "\r\n")
					if line == "" {
						break
					}
					if idx := strings.IndexByte(line, ':'); idx > 0 {
						hdrs[strings.ToLower(strings.TrimSpace(line[:idx]))] = strings.TrimSpace(line[idx+1:])
					}
				}
				wsKey := hdrs["sec-websocket-key"]
				salt := hex.EncodeToString(bytes.Repeat([]byte{0xCD}, 16))
				resp := fmt.Sprintf("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nX-Edge-Telemetry: t=pro;d=15;n=%s;p=pwp3\r\nSet-Cookie: __cfruid=%s.m3.n; Path=/\r\n\r\n", tag, salt)
				_, _ = io.WriteString(conn, resp)
				codec := &pwp3Codec{
					rx:            NewPixelStreamCipher(secret, wsKey+":c2s"),
					tx:            NewPixelStreamCipher(secret, salt+":s2c"),
					nativeTLSBulk: true,
				}
				for {
					ft, sid, _, rerr := codec.ReadFrame(br)
					if rerr != nil {
						return
					}
					if ft == FramePing {
						_ = codec.WriteFrame(conn, FramePong, sid, 0, nil, 0)
					}
				}
			}(c)
		}
	}

	ln1, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}})
	if err != nil {
		t.Fatalf("listen ip1: %v", err)
	}
	defer ln1.Close()
	_, portStr, _ := net.SplitHostPort(ln1.Addr().String())
	var port int
	_, _ = fmt.Sscanf(portStr, "%d", &port)

	ln2, err := tls.Listen("tcp", fmt.Sprintf("127.0.0.2:%d", port), &tls.Config{Certificates: []tls.Certificate{cert}})
	if err != nil {
		t.Skipf("secondary loopback 127.0.0.2 unavailable on this OS: %v", err)
	}
	defer ln2.Close()

	go serveWS(ln1, "FrozenEdge")
	go serveWS(ln2, "CleanEdge")

	resolver := NewDohResolver([]DohEndpoint{{URL: "https://127.0.0.1:1/unused"}}, nil)
	resolver.mu.Lock()
	resolver.cache["A:ws.pixelstore.space"] = cachedDNS{
		ips:        []net.IP{net.ParseIP("127.0.0.1")},
		expiresAt:  time.Now().Add(5 * time.Minute),
		staleUntil: time.Now().Add(5 * time.Minute),
	}
	resolver.mu.Unlock()

	cfg := DefaultEngineConfig()
	cfg.ClientUUID = "11111111-2222-3333-4444-555555555555"
	cfg.V2.PreferPWP4 = false
	cfg.V2.StandbyEnabled = false
	wsNode := NodeConfig{
		Name:   "Cloudflare-CDN-WS",
		Host:   "ws.pixelstore.space",
		Port:   port,
		SNI:    "ws.pixelstore.space",
		Secret: secret,
		TLS:    true,
		Mux:    true,
		Frag:   false,
		Roles:  []string{"ai", "media"},
	}
	cfg.ActiveNode = wsNode
	cfg.Nodes = []NodeConfig{wsNode}

	mgr := NewMuxManager(cfg, resolver)
	mgr.rootCAs = pool
	mgr.SetAutoTuner(NewDPIAutoTuner(filepath.Join(t.TempDir(), "tuner.json")))
	mgr.wsFallbackIPsOverride = []string{"127.0.0.2"}

	var ip1Hits, ip2Hits atomic.Int32
	mgr.wsAntiFreezeProbeOverride = func(s *ClientMuxSession) error {
		raddr := s.RemoteAddrString()
		if strings.HasPrefix(raddr, "127.0.0.1:") {
			ip1Hits.Add(1)
			return ErrTSPUFreeze16KB
		}
		if strings.HasPrefix(raddr, "127.0.0.2:") {
			ip2Hits.Add(1)
			return nil
		}
		return fmt.Errorf("unexpected addr %s", raddr)
	}
	defer mgr.Close()

	sess, _, err := mgr.dialSessionWithFallback(context.Background(), wsNode)
	if err != nil {
		t.Fatalf("expected WS rotation to recover on 127.0.0.2, got: %v", err)
	}
	if !strings.HasPrefix(sess.RemoteAddrString(), "127.0.0.2:") {
		t.Fatalf("expected connected session on 127.0.0.2, got %s", sess.RemoteAddrString())
	}
	if ip1Hits.Load() < 2 || ip2Hits.Load() != 1 {
		t.Fatalf("expected ip1 probed twice (initial + TLS12 escalation) and ip2 once, got ip1=%d ip2=%d", ip1Hits.Load(), ip2Hits.Load())
	}
	ent, ok := mgr.getWSVerifiedEndpoint(mgr.currentNetFingerprint(), "ws.pixelstore.space")
	if !ok || ent.ip != "127.0.0.2" || ent.forceTLS12 {
		t.Fatalf("expected cached clean WS endpoint 127.0.0.2 (forceTLS12=false), got ok=%v ent=%+v", ok, ent)
	}
	_ = sess.Close()
}

func TestFirstByteSniSplitClientHello(t *testing.T) {
	t.Setenv("PIXEL_TEST_LOCAL_SANDBOX", "1")

	short := []byte{0x16, 0x03, 0x01, 0x00, 0x05}
	if segs := FirstByteSniSplitClientHello(short, "ws.pixelstore.space"); len(segs) != 1 || !bytes.Equal(segs[0], short) {
		t.Fatalf("expected short ClientHello untouched, got %+v", segs)
	}

	sni := "ws.pixelstore.space"
	raw := append([]byte{0x16, 0x03, 0x01, 0x00, 0x40}, bytes.Repeat([]byte{0xAA}, 24)...)
	raw = append(raw, []byte(sni)...)
	raw = append(raw, bytes.Repeat([]byte{0xBB}, 21)...)

	segs := FirstByteSniSplitClientHello(raw, sni)
	if len(segs) != 3 {
		t.Fatalf("expected 3 TCP segments, got %d", len(segs))
	}
	if len(segs[0]) != 1 || segs[0][0] != 0x16 {
		t.Fatalf("expected 1-byte 0x16 first segment, got %x", segs[0])
	}
	if bytes.Contains(segs[1], []byte(sni)) || bytes.Contains(segs[2], []byte(sni)) {
		t.Fatalf("expected SNI split across segment boundary, got seg1=%q seg2=%q", string(segs[1]), string(segs[2]))
	}
	if reassembled := bytes.Join(segs, nil); !bytes.Equal(reassembled, raw) {
		t.Fatalf("expected lossless reassembly, len=%d want=%d", len(reassembled), len(raw))
	}
}

func TestBuildCloudflareWSMatrixDiversity(t *testing.T) {
	t.Setenv("PIXEL_TEST_LOCAL_SANDBOX", "1")

	cands := append([]string{"172.67.216.63"}, defaultCloudflareAnycastFallbackIPs...)
	targets := buildCloudflareWSMatrix(cands, 443, "ws.pixelstore.space", "chrome")
	if len(targets) != 16 {
		t.Fatalf("expected 16 matrix targets, got %d", len(targets))
	}

	ipSet := make(map[string]struct{})
	portSet := make(map[int]struct{})
	sniSet := make(map[string]struct{})
	dpiSet := make(map[DPIProfile]struct{})
	utlsSet := make(map[string]struct{})
	hasTLS12 := false
	hasTLS13 := false

	type uniqKey struct {
		ip          string
		port        int
		sni         string
		utlsProfile string
		dpiProfile  DPIProfile
		enableSplit bool
		forceTLS12  bool
	}
	uniq := make(map[uniqKey]struct{})

	for _, tg := range targets {
		ipSet[tg.ip] = struct{}{}
		portSet[tg.port] = struct{}{}
		sniSet[tg.sni] = struct{}{}
		dpiSet[tg.dpiProfile] = struct{}{}
		utlsSet[tg.utlsProfile] = struct{}{}
		if tg.forceTLS12 {
			hasTLS12 = true
		} else {
			hasTLS13 = true
		}
		if tg.port == 2083 && strings.EqualFold(tg.sni, "ai.pixelstore.space") {
			t.Fatalf("matrix must never pair ai.pixelstore.space with port 2083: %+v", tg)
		}
		k := uniqKey{
			ip:          tg.ip,
			port:        tg.port,
			sni:         tg.sni,
			utlsProfile: tg.utlsProfile,
			dpiProfile:  tg.dpiProfile,
			enableSplit: tg.enableSplit,
			forceTLS12:  tg.forceTLS12,
		}
		if _, dup := uniq[k]; dup {
			t.Fatalf("duplicate target in matrix: %+v", tg)
		}
		uniq[k] = struct{}{}
	}

	if len(ipSet) < 12 {
		t.Fatalf("expected >=12 distinct Cloudflare IPs, got %d", len(ipSet))
	}
	for _, wantPort := range []int{443, 2087, 2083} {
		if _, ok := portSet[wantPort]; !ok {
			t.Fatalf("expected port %d in matrix, got %v", wantPort, portSet)
		}
	}
	if _, ok := sniSet["ws.pixelstore.space"]; !ok {
		t.Fatalf("expected ws.pixelstore.space in SNIs, got %v", sniSet)
	}
	if _, ok := sniSet["ai.pixelstore.space"]; !ok {
		t.Fatalf("expected ai.pixelstore.space in SNIs, got %v", sniSet)
	}
	for _, wantProf := range []DPIProfile{DPIProfileFirstByteSniSplit, DPIProfileSniMicroChunk, DPIProfileTlsRecordSplit, DPIProfileComboMultiRecord} {
		if _, ok := dpiSet[wantProf]; !ok {
			t.Fatalf("expected DPI profile %s in matrix, got %v", wantProf.String(), dpiSet)
		}
	}
	if !hasTLS12 || !hasTLS13 {
		t.Fatalf("expected both TLS 1.2 and TLS 1.3 in matrix (tls12=%v tls13=%v)", hasTLS12, hasTLS13)
	}
	if len(utlsSet) < 2 {
		t.Fatalf("expected both chrome and firefox uTLS profiles, got %v", utlsSet)
	}
}

func TestRaceWSCandidatesParallelWinnerAndCleanup(t *testing.T) {
	t.Setenv("PIXEL_TEST_LOCAL_SANDBOX", "1")

	t.Run("fast_winner_cancels_losers_and_closes_extra_sessions", func(t *testing.T) {
		targets := []wsDialTarget{
			{ip: "104.18.2.2", port: 2087, sni: "ws.pixelstore.space", label: "slow-cancel"},
			{ip: "141.101.90.96", port: 2083, sni: "ws.pixelstore.space", label: "fast-winner"},
			{ip: "172.64.155.209", port: 2087, sni: "ai.pixelstore.space", label: "late-loser"},
			{ip: "162.159.192.1", port: 443, sni: "ws.pixelstore.space", label: "freeze-loser"},
			{ip: "104.19.192.102", port: 443, sni: "ws.pixelstore.space", label: "wave2-unreached"},
		}

		var mu sync.Mutex
		var cleanups []func()
		defer func() {
			mu.Lock()
			list := append([]func(){}, cleanups...)
			mu.Unlock()
			for _, fn := range list {
				fn()
			}
		}()

		var slowCanceled atomic.Bool
		var wave2Called atomic.Bool
		var lateSess *ClientMuxSession

		sess, prof, winner, err := raceWSCandidates(context.Background(), targets, func(ctx context.Context, tgt wsDialTarget) (*ClientMuxSession, string, error) {
			switch tgt.ip {
			case "141.101.90.96":
				time.Sleep(15 * time.Millisecond)
				s, cl := startLocalPWP3ProbeSession(t, "ok36")
				mu.Lock()
				cleanups = append(cleanups, cl)
				mu.Unlock()
				return s, "HelloChrome_Auto", nil
			case "104.18.2.2":
				<-ctx.Done()
				slowCanceled.Store(true)
				return nil, "", ctx.Err()
			case "172.64.155.209":
				time.Sleep(55 * time.Millisecond)
				s, cl := startLocalPWP3ProbeSession(t, "ok36")
				mu.Lock()
				lateSess = s
				cleanups = append(cleanups, cl)
				mu.Unlock()
				return s, "HelloChrome_Auto", nil
			case "162.159.192.1":
				time.Sleep(35 * time.Millisecond)
				return nil, "", ErrTSPUFreeze16KB
			default:
				wave2Called.Store(true)
				return nil, "", errors.New("unexpected wave 2 call")
			}
		})
		if err != nil {
			t.Fatalf("raceWSCandidates failed: %v", err)
		}
		if sess == nil || sess.IsClosed() || winner.ip != "141.101.90.96" || prof != "HelloChrome_Auto" {
			t.Fatalf("unexpected winner result: sess=%v winner=%+v prof=%q", sess, winner, prof)
		}
		if wave2Called.Load() {
			t.Fatalf("expected wave 2 not to run after wave 1 winner")
		}

		deadline := time.Now().Add(800 * time.Millisecond)
		for time.Now().Before(deadline) {
			mu.Lock()
			ls := lateSess
			mu.Unlock()
			if slowCanceled.Load() && (ls == nil || ls.IsClosed()) {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		if !slowCanceled.Load() {
			t.Fatalf("expected slow wave goroutine to observe canceled ctx")
		}
		mu.Lock()
		ls := lateSess
		mu.Unlock()
		if ls != nil && !ls.IsClosed() {
			t.Fatalf("expected late losing session to be closed automatically")
		}
	})

	t.Run("license_rejected_short_circuits_without_wave2", func(t *testing.T) {
		targets := []wsDialTarget{
			{ip: "104.18.2.2", port: 443, sni: "ws.pixelstore.space", label: "lic-fail"},
			{ip: "141.101.90.96", port: 2087, sni: "ws.pixelstore.space", label: "slow"},
			{ip: "172.64.155.209", port: 2083, sni: "ws.pixelstore.space", label: "slow2"},
			{ip: "162.159.192.1", port: 2087, sni: "ai.pixelstore.space", label: "slow3"},
			{ip: "104.19.192.102", port: 443, sni: "ws.pixelstore.space", label: "wave2"},
		}
		var wave2Called atomic.Bool
		_, _, _, err := raceWSCandidates(context.Background(), targets, func(ctx context.Context, tgt wsDialTarget) (*ClientMuxSession, string, error) {
			if tgt.ip == "104.19.192.102" {
				wave2Called.Store(true)
			}
			if tgt.ip == "104.18.2.2" {
				return nil, "", fmt.Errorf("%w: KEY_EXPIRED", ErrLicenseRejected)
			}
			<-ctx.Done()
			return nil, "", ctx.Err()
		})
		if !errors.Is(err, ErrLicenseRejected) {
			t.Fatalf("expected ErrLicenseRejected, got %v", err)
		}
		if wave2Called.Load() {
			t.Fatalf("expected ErrLicenseRejected to skip wave 2")
		}
	})

	t.Run("all_freeze_preserves_ErrTSPUFreeze16KB_and_byte_counts", func(t *testing.T) {
		targets := []wsDialTarget{
			{ip: "104.18.2.2", port: 443, sni: "ws.pixelstore.space", label: "w1-1"},
			{ip: "141.101.90.96", port: 2087, sni: "ws.pixelstore.space", label: "w1-2"},
		}
		_, _, _, err := raceWSCandidates(context.Background(), targets, func(ctx context.Context, tgt wsDialTarget) (*ClientMuxSession, string, error) {
			return nil, "", fmt.Errorf("Cloudflare %s:%d [%s]: %w: received 16384/36864 bytes (timeout)", tgt.ip, tgt.port, tgt.label, ErrTSPUFreeze16KB)
		})
		if !errors.Is(err, ErrTSPUFreeze16KB) {
			t.Fatalf("expected ErrTSPUFreeze16KB preserved, got %v", err)
		}
		if !strings.Contains(err.Error(), "16384/36864") || !strings.Contains(err.Error(), "2/2 froze16kb") {
			t.Fatalf("expected byte-count and freeze summary in error, got %q", err.Error())
		}
	})
}
