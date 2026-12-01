package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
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
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
)

func TestV300Legacy0RTTFallbackDelivery(t *testing.T) {
	pCli, pSrv := net.Pipe()
	defer pSrv.Close()

	mat, _ := DerivePWP4KeyMaterial("fallback-0rtt-secret", "cli", "srv")
	cTx, _ := newPWP4Cipher(mat[0:32], mat[64:80])
	cRx, _ := newPWP4Cipher(mat[32:64], mat[80:96])
	sRx, _ := newPWP4Cipher(mat[0:32], mat[64:80])
	sTx, _ := newPWP4Cipher(mat[32:64], mat[80:96])

	go func() {
		br := bufio.NewReader(pSrv)
		for {
			ft, sid, payload, _, err := sRx.OpenFrame(br, nil)
			if err != nil {
				return
			}
			switch ft {
			case FrameSynTCP:
				f, _ := sTx.SealFrame(FrameSynAck, sid, nil)
				_, _ = pSrv.Write(f)
			case FrameData:
				f, _ := sTx.SealFrame(FrameData, sid, payload)
				_, _ = pSrv.Write(f)
			}
		}
	}()

	cfg := DefaultEngineConfig()
	cfg.HTTPPort = 0
	cfg.SOCKSPort = 0
	cfg.RebuildEffectiveRules()

	mux := NewMuxManager(cfg, nil)
	defer mux.Close()
	sess := NewClientMuxSession(pCli, bufio.NewReader(pCli), &pwp4ClientCodec{rx: cRx, tx: cTx}, NodeConfig{Name: "LegacyPWP4", Host: "10.0.0.1", Port: 443}, LicenseMetadata{Proto: "PWP-4", Tier: "paid"})
	mux.mu.Lock()
	mux.sessions["ai"] = sess
	mux.mu.Unlock()

	if mux.SupportsPWP5ZeroRTT() {
		t.Fatal("expected SupportsPWP5ZeroRTT=false for legacy PWP-4 session")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	st, nodeUsed, err := mux.OpenStreamWithPayload(ctx, "ai", "generativelanguage.googleapis.com", 443, []byte("INIT_TLS_HELLO"))
	if err != nil {
		t.Fatalf("OpenStreamWithPayload fallback: %v", err)
	}
	defer st.Close()
	if nodeUsed != "LegacyPWP4" {
		t.Fatalf("unexpected nodeUsed %q", nodeUsed)
	}
	got := make([]byte, len("INIT_TLS_HELLO"))
	if _, err := io.ReadFull(st, got); err != nil || string(got) != "INIT_TLS_HELLO" {
		t.Fatalf("legacy 0-RTT initial payload lost/mismatched: got %q err=%v", string(got), err)
	}
}

func TestV300LocalAPISSEAndMCPEndpoints(t *testing.T) {
	cfg := DefaultEngineConfig()
	cfg.HTTPPort = 0
	cfg.SOCKSPort = 0
	cfg.RebuildEffectiveRules()

	mux := NewMuxManager(cfg, nil)
	defer mux.Close()
	srv := NewLocalProxyServer(LocalProxyOptions{
		Config:     cfg,
		Mux:        mux,
		LocalToken: "v300-local-tok",
	})
	if err := srv.Start(); err != nil {
		t.Fatalf("LocalProxyServer Start: %v", err)
	}
	defer srv.Close()

	baseURL := "http://" + srv.HTTPAddr()

	// Unauthorized CSRF check
	unauthResp, err := http.Get(baseURL + "/__pixelcore/v4/events")
	if err != nil {
		t.Fatal(err)
	}
	_ = unauthResp.Body.Close()
	if unauthResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token/CSRF on /events, got %d", unauthResp.StatusCode)
	}

	// Authorized SSE stream receives published XRayEvent
	sseCtx, sseCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer sseCancel()
	req, _ := http.NewRequestWithContext(sseCtx, http.MethodGet, baseURL+"/__pixelcore/v4/events", nil)
	req.Header.Set("X-Pixel-Local-Token", "v300-local-tok")
	resp, err := (&http.Client{}).Do(req)
	if err != nil {
		t.Fatalf("GET /events: %v", err)
	}
	defer resp.Body.Close()
	if !strings.HasPrefix(resp.Header.Get("Content-Type"), "text/event-stream") {
		t.Fatalf("expected text/event-stream, got %q", resp.Header.Get("Content-Type"))
	}

	mux.PublishXRayEvent(XRayEvent{
		Kind:    "carrier",
		Carrier: "hydra-16",
		Node:    "Edge-Test",
		Detail:  "v300-sse-ok",
	})

	br := bufio.NewReader(resp.Body)
	foundEvent := false
	for i := 0; i < 30; i++ {
		line, lErr := br.ReadString('\n')
		if lErr != nil {
			break
		}
		if strings.Contains(line, "v300-sse-ok") {
			foundEvent = true
			break
		}
	}
	if !foundEvent {
		t.Fatal("did not observe published XRayEvent on /__pixelcore/v4/events SSE stream")
	}
	sseCancel()

	// GET /__pixelcore/v4/heal-mcp & /__pixelcore/v4/patch-tiers
	for _, ep := range []string{"/__pixelcore/v4/heal-mcp", "/__pixelcore/v4/patch-tiers"} {
		r2, _ := http.NewRequest(http.MethodGet, baseURL+ep, nil)
		r2.Header.Set("X-Pixel-Local-Token", "v300-local-tok")
		res2, err := http.DefaultClient.Do(r2)
		if err != nil {
			t.Fatalf("GET %s: %v", ep, err)
		}
		var doc map[string]any
		_ = json.NewDecoder(res2.Body).Decode(&doc)
		_ = res2.Body.Close()
		if res2.StatusCode != http.StatusOK || doc["ok"] != true {
			t.Fatalf("GET %s unexpected status=%d body=%+v", ep, res2.StatusCode, doc)
		}
	}
}

func TestV300MCPHealerSemverAndRollback(t *testing.T) {
	if _, okOld, valid := ParseNodeSemver("v20.19.0"); !valid || okOld {
		t.Fatalf("expected v20.19.0 <22.15 (valid=%v ok=%v)", valid, okOld)
	}
	if _, okEdge, valid := ParseNodeSemver("v22.15.0"); !valid || !okEdge {
		t.Fatalf("expected v22.15.0 >=22.15 (valid=%v ok=%v)", valid, okEdge)
	}

	tmpDir := t.TempDir()
	cfgPath := filepath.Join(tmpDir, "claude_desktop_config.json")
	origJSON := `{"mcpServers":{"fetch":{"command":"npx","args":["-y","@modelcontextprotocol/server-fetch"]}}}`
	if err := os.WriteFile(cfgPath, []byte(origJSON), 0o600); err != nil {
		t.Fatal(err)
	}

	rep := HealMCPConfigs(17890, cfgPath)
	if rep.ServersHealed != 1 || len(rep.UpdatedFiles) != 1 {
		t.Fatalf("expected 1 MCP server healed, got %+v", rep)
	}
	healedBytes, _ := os.ReadFile(cfgPath)
	if !strings.Contains(string(healedBytes), `"NODE_USE_ENV_PROXY": "1"`) || !strings.Contains(string(healedBytes), `"http://127.0.0.1:17890"`) {
		t.Fatalf("unexpected healed MCP JSON:\n%s", string(healedBytes))
	}

	// Second heal is idempotent
	rep2 := HealMCPConfigs(17890, cfgPath)
	if len(rep2.Errors) > 0 {
		t.Fatalf("unexpected errors on idempotent heal: %+v", rep2.Errors)
	}

	// Rollback restores pre-heal clean JSON
	restored, err := RollbackMCPConfigs(cfgPath)
	if err != nil || restored != 1 {
		t.Fatalf("RollbackMCPConfigs: restored=%d err=%v", restored, err)
	}
	afterRB, _ := os.ReadFile(cfgPath)
	if strings.Contains(string(afterRB), "NODE_USE_ENV_PROXY") || strings.Contains(string(afterRB), "17890") {
		t.Fatalf("expected RollbackMCPConfigs to remove injected proxy env, got:\n%s", string(afterRB))
	}
}

func TestV300AntigravityLogScanAndNoAutoPatch(t *testing.T) {
	if ShouldAutoPatchAntigravity() {
		t.Fatal("ShouldAutoPatchAntigravity() must default to false")
	}

	cleanDir := t.TempDir()
	if s := ScanLanguageServerGeoError(cleanDir); s.Detected {
		t.Fatalf("expected clean log dir not to detect geo error: %+v", s)
	}

	ignoredBrainDir := filepath.Join(cleanDir, "brain", "conv1")
	if err := os.MkdirAll(ignoredBrainDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ignoredBrainDir, "task.log"), []byte("discussed ineligible_tiers in brain artifact\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if s := ScanLanguageServerGeoError(cleanDir); s.Detected {
		t.Fatalf("expected brain/ subdir log to be skipped, got %+v", s)
	}

	logDir := t.TempDir()
	logFile := filepath.Join(logDir, "language_server.log")
	_ = os.WriteFile(logFile, []byte("info boot ok\nerror PRECONDITION_FAILED: ineligible_tiers for region RU\n"), 0o600)
	s2 := ScanLanguageServerGeoError(logDir)
	if !s2.Detected || s2.MatchToken != "ineligible_tiers" {
		t.Fatalf("expected ScanLanguageServerGeoError to detect ineligible_tiers, got %+v", s2)
	}
}

func TestV300TUNPreNATAttributionAndAITree(t *testing.T) {
	tree := map[int]ProcessTreeNode{
		100:  {PID: 100, PPID: 1, ExeName: "Antigravity.exe"},
		200:  {PID: 200, PPID: 100, ExeName: "cmd.exe"},
		4242: {PID: 4242, PPID: 200, ExeName: "node.exe"},
		9999: {PID: 9999, PPID: 1, ExeName: "chrome.exe"},
	}
	isAI, rootIDE := ResolveAIProcessAncestor(4242, "node.exe", tree)
	if !isAI || rootIDE != "Antigravity.exe" {
		t.Fatalf("expected node.exe under Antigravity.exe -> (true, Antigravity.exe), got (%v, %q)", isAI, rootIDE)
	}
	nonAI, _ := ResolveAIProcessAncestor(9999, "chrome.exe", tree)
	if nonAI {
		t.Fatal("chrome.exe should not match AI IDE tree")
	}

	nat := NewTUNNATTable(net.ParseIP("198.18.0.1"), 55555, NewFakeIPPool(64), 64)
	synPkt := make([]byte, 40)
	synPkt[0] = 0x45
	binary.BigEndian.PutUint16(synPkt[2:4], 40)
	synPkt[9] = 6
	copy(synPkt[12:16], net.IPv4(198, 18, 0, 1).To4())
	dstIP := net.IPv4(198, 18, 0, 20).To4()
	copy(synPkt[16:20], dstIP)
	binary.BigEndian.PutUint16(synPkt[20:22], 51234) // srcPort
	binary.BigEndian.PutUint16(synPkt[22:24], 443)   // dstPort
	synPkt[33] = tcpFlagSYN
	SetIPv4Checksum(synPkt)
	UpdateIPv4TCPChecksums(synPkt)

	if _, ok := nat.TranslateOutbound(synPkt); !ok {
		t.Fatal("TranslateOutbound SYN failed")
	}
	nat.SetEntryProcess(dstIP, 51234, 4242, "node.exe", isAI, rootIDE)
	gotPID, gotProc, gotIsAI, gotRoot := nat.LookupProcessForAddr(dstIP, 51234)
	if gotPID != 4242 || gotProc != "node.exe" || !gotIsAI || gotRoot != "Antigravity.exe" {
		t.Fatalf("LookupProcessForAddr mismatch: pid=%d proc=%q ai=%v root=%q", gotPID, gotProc, gotIsAI, gotRoot)
	}
}

func TestV300TrayHUDArgsAndSignedUpdaterRollback(t *testing.T) {
	args := BuildEdgeAppHUDArgs("http://127.0.0.1:17890/ui?t=abc")
	joined := strings.Join(args, " ")
	if !strings.Contains(joined, "--app=http://127.0.0.1:17890/ui?t=abc") ||
		!strings.Contains(joined, "--user-data-dir=") ||
		!strings.Contains(joined, "--no-first-run") {
		t.Fatalf("unexpected Edge HUD args: %v", args)
	}

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var pubBlob [72]byte
	copy(pubBlob[0:4], "ECS1")
	binary.LittleEndian.PutUint32(pubBlob[4:8], 32)
	priv.PublicKey.X.FillBytes(pubBlob[8:40])
	priv.PublicKey.Y.FillBytes(pubBlob[40:72])
	pubB64 := base64.StdEncoding.EncodeToString(pubBlob[:])

	tmpDir := t.TempDir()
	curPath := filepath.Join(tmpDir, "pixelcore.exe")
	newPath := filepath.Join(tmpDir, "pixelcore-new.exe")
	if err := os.WriteFile(curPath, []byte("old-v2-bytes"), 0o755); err != nil {
		t.Fatal(err)
	}
	newBytes := []byte("new-v3-bytes-verified")
	if err := os.WriteFile(newPath, newBytes, 0o755); err != nil {
		t.Fatal(err)
	}

	digest := sha256.Sum256(newBytes)
	wantHex := hex.EncodeToString(digest[:])
	r, s, err := ecdsa.Sign(rand.Reader, priv, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	var sig64 [64]byte
	r.FillBytes(sig64[0:32])
	s.FillBytes(sig64[32:64])

	if _, err := VerifySignedUpdateBinary(newPath, strings.Repeat("0", 64), sig64[:], pubB64); !errors.Is(err, ErrUpdateBadSHA256) {
		t.Fatalf("expected ErrUpdateBadSHA256, got %v", err)
	}
	badSig := append([]byte(nil), sig64[:]...)
	badSig[0] ^= 0xFF
	if _, err := VerifySignedUpdateBinary(newPath, wantHex, badSig, pubB64); !errors.Is(err, ErrUpdateBadSignature) {
		t.Fatalf("expected ErrUpdateBadSignature, got %v", err)
	}

	// Failing healthcheck rolls back cleanly to .old
	rbRes, rbErr := ApplyUpdateWithHealthcheckRollback(SelfUpdateOptions{
		CurrentExePath: curPath,
		NewExePath:     newPath,
		ExpectedSHA256: wantHex,
		SignatureRaw:   sig64[:],
		PubKeyB64:      pubB64,
		RollbackGrace:  500 * time.Millisecond,
		HealthcheckFn: func(_ context.Context, _ string) error {
			return errors.New("doctor check failed")
		},
	})
	if !errors.Is(rbErr, ErrUpdateHealthFailed) || !rbRes.RolledBack {
		t.Fatalf("expected healthcheck rollback, got res=%+v err=%v", rbRes, rbErr)
	}
	curAfterRB, _ := os.ReadFile(curPath)
	if string(curAfterRB) != "old-v2-bytes" {
		t.Fatalf("rollback failed to restore original content: %q", string(curAfterRB))
	}

	// Healthy upgrade swaps cleanly
	newPath2 := filepath.Join(tmpDir, "pixelcore-new2.exe")
	_ = os.WriteFile(newPath2, newBytes, 0o755)
	okRes, okErr := ApplyUpdateWithHealthcheckRollback(SelfUpdateOptions{
		CurrentExePath: curPath,
		NewExePath:     newPath2,
		ExpectedSHA256: wantHex,
		SignatureRaw:   sig64[:],
		PubKeyB64:      pubB64,
		RollbackGrace:  2 * time.Second,
		HealthcheckFn: func(_ context.Context, _ string) error {
			return nil
		},
	})
	if okErr != nil || !okRes.Applied || okRes.RolledBack {
		t.Fatalf("expected clean upgrade success, got res=%+v err=%v", okRes, okErr)
	}
	curAfterOK, _ := os.ReadFile(curPath)
	if string(curAfterOK) != string(newBytes) {
		t.Fatalf("upgrade binary mismatch: %q", string(curAfterOK))
	}
}

func startMockHydra16Server(t *testing.T, edgeSecret string, recordSync func(remoteAddr string, reqClose bool, maxBytes uint32)) (*httptest.Server, error) {
	t.Helper()
	replay := NewPWP5NonceReplayCache(64, time.Minute)
	var mu sync.Mutex
	channels := make(map[[16]byte]PWP5HTTPCodecKeys)
	var srvTxSeq atomic.Uint64

	mux := http.NewServeMux()
	mux.HandleFunc(Hydra16HandshakePath, func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(io.LimitReader(r.Body, 8192))
		if err != nil {
			http.Error(w, "bad body", http.StatusBadRequest)
			return
		}
		_, clientEphPub, initKey, matchedSecret, err := OpenPWP5SessionInit(nil, []string{edgeSecret}, replay, body, time.Now())
		if err != nil {
			http.Error(w, "unauthorized", http.StatusForbidden)
			return
		}
		var ticket [PWP5ResumeTicketWireLen]byte
		respWire, ikm, salt, err := SealPWP5SessionResp(clientEphPub, initKey, matchedSecret, PWP5SessionRespFields{
			Status:        PWP5StatusOK,
			KeyType:       "free",
			SessionID:     0x16001600,
			ResumeTicket:  ticket,
			PaddingScheme: "stop=8",
		})
		if err != nil {
			http.Error(w, "seal resp failed", http.StatusInternalServerError)
			return
		}
		hk, err := DerivePWP5HTTPKeys(ikm, salt)
		if err != nil {
			http.Error(w, "derive keys failed", http.StatusInternalServerError)
			return
		}
		mu.Lock()
		channels[hk.ChannelID] = hk
		mu.Unlock()
		w.Header().Set("Content-Type", "application/octet-stream")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(respWire)
	})

	mux.HandleFunc(Hydra16DefaultPath, func(w http.ResponseWriter, r *http.Request) {
		ck, err := r.Cookie(Hydra16CookieName)
		if err != nil || ck == nil {
			http.Error(w, "missing cookie", http.StatusBadRequest)
			return
		}
		raw, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(ck.Value))
		if err != nil || len(raw) != 16+12+9+chacha20poly1305.Overhead {
			http.Error(w, "bad cookie", http.StatusBadRequest)
			return
		}
		var chID [16]byte
		var nonce [12]byte
		copy(chID[:], raw[0:16])
		copy(nonce[:], raw[16:28])

		mu.Lock()
		hk, ok := channels[chID]
		mu.Unlock()
		if !ok {
			http.Error(w, "unknown channel", http.StatusGone)
			return
		}
		aead, err := chacha20poly1305.New(hk.ChannelCookieKey[:])
		if err != nil {
			http.Error(w, "aead err", http.StatusInternalServerError)
			return
		}
		plain, err := aead.Open(nil, nonce[:], raw[28:], chID[:])
		if err != nil || len(plain) != 9 {
			http.Error(w, "cookie decrypt failed", http.StatusForbidden)
			return
		}
		maxBytes := binary.BigEndian.Uint32(plain[1:5])
		if recordSync != nil {
			recordSync(r.RemoteAddr, r.Close, maxBytes)
		}

		reqBody, err := io.ReadAll(io.LimitReader(r.Body, 64*1024))
		if err != nil {
			http.Error(w, "read err", http.StatusBadRequest)
			return
		}
		var respBody []byte
		if len(reqBody) > 0 {
			frames, oErr := OpenPWP5HTTPBody(hk.C2SHeaderMaskKey, hk.C2SDataKey, nonce, reqBody)
			if oErr != nil {
				http.Error(w, "open body failed", http.StatusBadRequest)
				return
			}
			if len(frames) > 0 {
				var sErr error
				respBody, _, sErr = SealPWP5HTTPBody(hk.S2CHeaderMaskKey, hk.S2CDataKey, nonce, &srvTxSeq, frames, int(maxBytes))
				if sErr != nil {
					http.Error(w, "seal body failed", http.StatusInternalServerError)
					return
				}
			}
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		w.WriteHeader(http.StatusOK)
		if len(respBody) > 0 {
			_, _ = w.Write(respBody)
		}
	})

	ts := httptest.NewTLSServer(mux)
	return ts, nil
}

func TestV300Hydra16ClampedFreshTCPAndWireBudget(t *testing.T) {
	const edgeSecret = "hydra16-test-secret-clamped-16kb"

	var recMu sync.Mutex
	var syncAddrs []string
	var closeFlags []bool
	var budgets []uint32

	ts, err := startMockHydra16Server(t, edgeSecret, func(remoteAddr string, reqClose bool, maxBytes uint32) {
		recMu.Lock()
		syncAddrs = append(syncAddrs, remoteAddr)
		closeFlags = append(closeFlags, reqClose)
		budgets = append(budgets, maxBytes)
		recMu.Unlock()
	})
	if err != nil {
		t.Fatal(err)
	}
	defer ts.Close()

	liveAddr := ts.Listener.Addr().String()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	res, err := DialHydra16(ctx, Hydra16ClientConfig{
		BaseURL:          ts.URL,
		AnycastIPs:       []string{liveAddr},
		SNI:              "ws.pixelstore.space",
		EdgeSecret:       edgeSecret,
		UUID:             "free",
		HWID:             "test-hwid-clamped",
		InsecureTestOnly: true,
		Workers:          1,
	})
	if err != nil {
		t.Fatalf("DialHydra16 failed: %v", err)
	}
	defer res.Carrier.Close()

	for i := 0; i < 5; i++ {
		payload := []byte(fmt.Sprintf("hydra16-fresh-tcp-msg-%d-%s", i, strings.Repeat("A", 128)))
		if err := res.Carrier.SendFrameRecord(ctx, payload); err != nil {
			t.Fatalf("SendFrameRecord(%d): %v", i, err)
		}
		got, err := res.Carrier.RecvFrameRecord(ctx)
		if err != nil {
			t.Fatalf("RecvFrameRecord(%d): %v", i, err)
		}
		if !bytes.Equal(got, payload) {
			t.Fatalf("echoed frame %d mismatch: got len=%d want len=%d", i, len(got), len(payload))
		}
	}

	_ = res.Carrier.Close()

	recMu.Lock()
	defer recMu.Unlock()
	if len(syncAddrs) < 5 {
		t.Fatalf("expected >=5 /api/v5/c/sync calls, got %d", len(syncAddrs))
	}
	uniqueAddrs := make(map[string]struct{}, len(syncAddrs))
	for idx, addr := range syncAddrs {
		if !closeFlags[idx] {
			t.Fatalf("sync request %d had r.Close=false (expected HTTP Connection: close in clamped mode)", idx)
		}
		if budgets[idx] != Hydra16DefaultSyncWireBytes {
			t.Fatalf("sync request %d maxBytes=%d, want %d", idx, budgets[idx], Hydra16DefaultSyncWireBytes)
		}
		uniqueAddrs[addr] = struct{}{}
	}
	if len(uniqueAddrs) != len(syncAddrs) {
		t.Fatalf("expected fresh TCP RemoteAddr per clamped sync request: unique=%d total=%d (%v)", len(uniqueAddrs), len(syncAddrs), syncAddrs)
	}
}

func TestV300Hydra16HandshakeFailoverAcrossAnycastIPs(t *testing.T) {
	const edgeSecret = "hydra16-test-secret-failover"

	deadLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	deadAddr := deadLn.Addr().String()
	_ = deadLn.Close()

	ts, err := startMockHydra16Server(t, edgeSecret, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer ts.Close()
	liveAddr := ts.Listener.Addr().String()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	res, err := DialHydra16(ctx, Hydra16ClientConfig{
		BaseURL:          ts.URL,
		AnycastIPs:       []string{deadAddr, liveAddr},
		SNI:              "ws.pixelstore.space",
		EdgeSecret:       edgeSecret,
		UUID:             "free",
		HWID:             "test-hwid-failover",
		InsecureTestOnly: true,
		Workers:          1,
	})
	if err != nil {
		t.Fatalf("expected DialHydra16 to fail over from dead port %s to %s, got err=%v", deadAddr, liveAddr, err)
	}
	defer res.Carrier.Close()

	stats := res.Carrier.Stats()
	if stats.ActiveAnycastIP != liveAddr {
		t.Fatalf("expected ActiveAnycastIP=%q after failover, got %q", liveAddr, stats.ActiveAnycastIP)
	}
}

func TestLiveHydra16EndToEnd(t *testing.T) {
	if os.Getenv("PIXEL_LIVE_HYDRA16_PROBE") != "1" || os.Getenv("PIXEL_TEST_LOCAL_SANDBOX") == "1" {
		t.Skip("live probe disabled")
	}

	absentCache := filepath.Join(t.TempDir(), "absent_nodes_v3.enc")
	doc, src, err := LoadCachedOrEmbeddedManifest(ManifestVerifierOptions{
		CacheFilePath: absentCache,
		AllowExpired:  true,
	})
	if err != nil || doc == nil {
		t.Fatalf("LoadCachedOrEmbeddedManifest failed (src=%q): %v", src, err)
	}
	var wsNode *NodeConfig
	for i := range doc.Nodes {
		if strings.TrimSpace(doc.Nodes[i].Hydra16) != "" {
			wsNode = &doc.Nodes[i]
			break
		}
	}
	if wsNode == nil {
		t.Fatalf("no hydra16 node found in embedded manifest ver=%d", doc.Ver)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()

	res, err := DialHydra16(ctx, Hydra16ClientConfig{
		SNI:         wsNode.SNI,
		AnycastIPs:  Hydra16AnycastPool(),
		SyncPath:    wsNode.Hydra16,
		UUID:        "",
		HWID:        "live-verify-hydra16",
		EdgeSecret:  wsNode.Secret,
		UTLSProfile: "chrome",
		EnableSplit: wsNode.Frag,
		Workers:     Hydra16DefaultWorkers,
	})
	if err != nil {
		t.Fatalf("DialHydra16 live failed: %v", err)
	}

	sess := NewPWP5Session(ctx, res.Carrier, PWP5SessionConfig{
		SessionID:      res.SessionID,
		IsServer:       false,
		Role:           res.KeyType,
		UUID:           "",
		HWID:           "live-verify-hydra16",
		ResumeTicket:   append([]byte(nil), res.ResumeTicket[:]...),
		MaxReplayBytes: PWP5DefaultClientReplayBytes,
		MaxQueueBytes:  PWP5DefaultClientQueueBytes,
	})
	defer sess.Close()

	openStream := func(host string, port int) (net.Conn, error) {
		oCtx, oCancel := context.WithTimeout(ctx, 10*time.Second)
		defer oCancel()
		st, sErr := sess.OpenStream(oCtx, net.JoinHostPort(host, strconv.Itoa(port)), nil)
		if sErr == nil && st != nil {
			_ = st.SetDeadline(time.Now().Add(20 * time.Second))
		}
		return st, sErr
	}

	echoOK, echoProto, echoErr := runDiagEchoMeta(openStream)
	dlOK, dlMs, dlErr := runDiagDownload64K(openStream)
	ulOK, ulMs, ulErr := runDiagUpload32K(openStream)
	stStats := res.Carrier.Stats()
	t.Logf("Live Hydra-16 metrics (manifest ver=%d src=%s): echoOK=%v proto=%q echoErr=%v | dlOK=%v (%dms) dlErr=%v | ulOK=%v (%dms) ulErr=%v | stats=%+v",
		doc.Ver, src, echoOK, echoProto, echoErr, dlOK, dlMs, dlErr, ulOK, ulMs, ulErr, stStats)

	if !echoOK || echoProto != "PWP-5" {
		t.Fatalf("ECHO_META failed: ok=%v proto=%q err=%v", echoOK, echoProto, echoErr)
	}
	if !dlOK {
		t.Fatalf("DL_64K failed: %v", dlErr)
	}
	if !ulOK {
		t.Fatalf("UL_32K failed: %v", ulErr)
	}
	if stStats.Requests < 7 {
		t.Fatalf("expected >=7 Hydra-16 HTTP requests across 64KB+32KB transfers, got %d", stStats.Requests)
	}
}
