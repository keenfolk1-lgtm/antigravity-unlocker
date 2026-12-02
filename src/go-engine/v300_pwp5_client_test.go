package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdh"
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
	"syscall"
	"testing"
	"time"

	utls "github.com/refraction-networking/utls"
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

type flakyMemPWP5Carrier struct {
	name      string
	reliable  bool
	txCh      chan []byte
	rxCh      chan []byte
	closedCh  chan struct{}
	closeOnce sync.Once
	dropOnce  func(raw []byte) bool
}

func (c *flakyMemPWP5Carrier) Name() string           { return c.name }
func (c *flakyMemPWP5Carrier) IsReliableStream() bool { return c.reliable }
func (c *flakyMemPWP5Carrier) Close() error {
	c.closeOnce.Do(func() { close(c.closedCh) })
	return nil
}
func (c *flakyMemPWP5Carrier) SendFrameRecord(ctx context.Context, raw []byte) error {
	if c.dropOnce != nil && c.dropOnce(raw) {
		return nil
	}
	cp := append([]byte(nil), raw...)
	select {
	case c.txCh <- cp:
		return nil
	case <-c.closedCh:
		return io.ErrClosedPipe
	case <-ctx.Done():
		return ctx.Err()
	}
}
func (c *flakyMemPWP5Carrier) RecvFrameRecord(ctx context.Context) ([]byte, error) {
	select {
	case b := <-c.rxCh:
		return b, nil
	case <-c.closedCh:
		return nil, io.EOF
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func TestV301AdaptiveWSFirstAndAutomaticHydra16Fallback(t *testing.T) {
	makeDualConfig := func() *EngineConfig {
		cfg := DefaultEngineConfig()
		cfg.HTTPPort = 0
		cfg.SOCKSPort = 0
		cfg.Nodes = []NodeConfig{
			{
				Name:    "Cloudflare-CDN-WS",
				Host:    "ws.pixelstore.space",
				Port:    443,
				SNI:     "ws.pixelstore.space",
				Secret:  "dual-test-secret",
				TLS:     true,
				Mux:     true,
				PWP5:    true,
				Hydra16: "/api/v5/c/sync",
				Roles:   []string{"ai", "media"},
			},
		}
		cfg.ActiveNode = cfg.Nodes[0]
		cfg.RebuildEffectiveRules()
		return cfg
	}

	t.Run("clean_ws_preferred_over_hydra16", func(t *testing.T) {
		cfg := makeDualConfig()
		mux := NewMuxManager(cfg, nil)
		defer mux.Close()

		var wsDials atomic.Int32
		var hydraCalls atomic.Int32
		var cleanups []func()
		defer func() {
			for _, fn := range cleanups {
				fn()
			}
		}()

		mux.mu.Lock()
		mux.dialNodeOverride = func(ctx context.Context, node NodeConfig, forcePWP3 bool) (*ClientMuxSession, string, error) {
			wsDials.Add(1)
			pCli, pSrv := net.Pipe()
			mat, _ := DerivePWP4KeyMaterial("ws-first-secret", "c1", "s1")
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
			cleanups = append(cleanups, func() { _ = pSrv.Close() })
			return NewClientMuxSession(pCli, bufio.NewReader(pCli), &pwp4ClientCodec{rx: cRx, tx: cTx}, node, LicenseMetadata{Proto: "PWP-4", Tier: "paid"}), "HelloChrome_Auto", nil
		}
		mux.pwp5FallbackOverride = func(ctx context.Context, role, targetHost string, targetPort int, initialData []byte) (net.Conn, string, error) {
			hydraCalls.Add(1)
			return nil, "", errors.New("hydra16 should not be called when full-duplex WS works")
		}
		mux.mu.Unlock()

		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		defer cancel()
		conn, nodeUsed, err := mux.OpenStreamWithPayload(ctx, "ai", "api.telegram.org", 443, []byte("FAST_WS"))
		if err != nil {
			t.Fatalf("OpenStreamWithPayload failed: %v", err)
		}
		defer conn.Close()
		if nodeUsed != "Cloudflare-CDN-WS" || wsDials.Load() != 1 || hydraCalls.Load() != 0 {
			t.Fatalf("expected full-duplex WS without Hydra-16 fallback: node=%q wsDials=%d hydraCalls=%d", nodeUsed, wsDials.Load(), hydraCalls.Load())
		}
		got := make([]byte, len("FAST_WS"))
		if _, err := io.ReadFull(conn, got); err != nil || string(got) != "FAST_WS" {
			t.Fatalf("WS stream echo mismatch: got=%q err=%v", string(got), err)
		}
	})

	t.Run("16kb_freeze_automatically_activates_hydra16_and_caches_network", func(t *testing.T) {
		cfg := makeDualConfig()
		mux := NewMuxManager(cfg, nil)
		defer mux.Close()

		var wsDials atomic.Int32
		var hydraCalls atomic.Int32

		mux.mu.Lock()
		mux.dialNodeOverride = func(ctx context.Context, node NodeConfig, forcePWP3 bool) (*ClientMuxSession, string, error) {
			wsDials.Add(1)
			return nil, "", fmt.Errorf("Cloudflare ws: %w", ErrTSPUFreeze16KB)
		}
		mux.pwp5FallbackOverride = func(ctx context.Context, role, targetHost string, targetPort int, initialData []byte) (net.Conn, string, error) {
			hydraCalls.Add(1)
			c1, c2 := net.Pipe()
			go func() {
				defer c2.Close()
				_, _ = c2.Write(initialData)
			}()
			return c1, "Hydra-16:Cloudflare-CDN-WS", nil
		}
		mux.mu.Unlock()

		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		defer cancel()

		conn1, node1, err := mux.OpenStreamWithPayload(ctx, "ai", "generativelanguage.googleapis.com", 443, []byte("HYDRA_FALLBACK_1"))
		if err != nil {
			t.Fatalf("first stream fallback failed: %v", err)
		}
		got1 := make([]byte, len("HYDRA_FALLBACK_1"))
		_, _ = io.ReadFull(conn1, got1)
		_ = conn1.Close()
		if node1 != "Hydra-16:Cloudflare-CDN-WS" || string(got1) != "HYDRA_FALLBACK_1" {
			t.Fatalf("unexpected fallback stream 1: node=%q payload=%q", node1, string(got1))
		}
		if !mux.isNetwork16KBClamped(mux.currentNetFingerprint()) {
			t.Fatal("expected network fingerprint to be cached as 16KB clamped")
		}

		wsDialsAfterFirst := wsDials.Load()
		conn2, node2, err := mux.OpenStreamWithPayload(ctx, "media", "youtube.com", 443, []byte("HYDRA_CACHED_2"))
		if err != nil {
			t.Fatalf("second stream on clamped network failed: %v", err)
		}
		_ = conn2.Close()
		if node2 != "Hydra-16:Cloudflare-CDN-WS" || wsDials.Load() != wsDialsAfterFirst || hydraCalls.Load() != 2 {
			t.Fatalf("expected second stream to bypass WS directly into Hydra-16: wsDials=%d->%d hydraCalls=%d", wsDialsAfterFirst, wsDials.Load(), hydraCalls.Load())
		}
	})
}

func TestV301Hydra16UnreliableRetransmitAndSelfHealMigrate(t *testing.T) {
	// 1. Hydra16ClientCarrier MUST report IsReliableStream() == false so PWP5Session runs SACK RTO retransmit.
	var zeroKeys PWP5HTTPCodecKeys
	tmp := newHydra16CarrierBase(Hydra16ClientConfig{SNI: "ws.pixelstore.space", AnycastIPs: []string{"127.0.0.1:443"}}, zeroKeys)
	if tmp.IsReliableStream() {
		t.Fatal("Hydra16ClientCarrier.IsReliableStream() must return false to prevent lost-response deadlocks")
	}
	tmp.closeTransportsOnly()

	// 2. Simulate an already-deployed v3.0.0 server (IsReliableStream()==true, no server-side RTO)
	// that drops S2C frame #1 (SynAck) while delivering frame #2 (Data). Client MUST self-heal via PWP5FrameMigrate!
	c2s := make(chan []byte, 64)
	s2c := make(chan []byte, 64)
	var droppedFirstS2C atomic.Bool
	var clientSentMigrate atomic.Bool

	cliCarrier := &flakyMemPWP5Carrier{
		name:     "hydra-16",
		reliable: false,
		txCh:     c2s,
		rxCh:     s2c,
		closedCh: make(chan struct{}),
		dropOnce: func(raw []byte) bool {
			if f, err := UnmarshalPWP5Frame(raw); err == nil && f.Type == PWP5FrameMigrate {
				clientSentMigrate.Store(true)
			}
			return false
		},
	}
	srvCarrier := &flakyMemPWP5Carrier{
		name:     "hydra-16-v300-srv",
		reliable: true, // simulates already-deployed v3.0.0 VPS without server-side RTO
		txCh:     s2c,
		rxCh:     c2s,
		closedCh: make(chan struct{}),
		dropOnce: func(raw []byte) bool {
			if f, err := UnmarshalPWP5Frame(raw); err == nil && f.Type == PWP5FrameSynAck && droppedFirstS2C.CompareAndSwap(false, true) {
				return true // drop first S2C reliable frame to create rxOutOfOrder gap!
			}
			return false
		},
	}

	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	cliSess := NewPWP5Session(ctx, cliCarrier, PWP5SessionConfig{SessionID: 0x3011, IsServer: false})
	srvSess := NewPWP5Session(ctx, srvCarrier, PWP5SessionConfig{SessionID: 0x3011, IsServer: true})
	defer cliSess.Close()
	defer srvSess.Close()

	go func() {
		st, err := srvSess.AcceptStream(ctx)
		if err != nil {
			return
		}
		defer st.Close()
		buf := make([]byte, 32)
		n, err := st.Read(buf)
		if err == nil && n > 0 {
			_, _ = st.Write(buf[:n])
		}
	}()

	st, err := cliSess.OpenStream(ctx, "example.com:443", []byte("SELF_HEAL_V301"))
	if err != nil {
		t.Fatalf("OpenStream failed: %v", err)
	}
	defer st.Close()

	got := make([]byte, len("SELF_HEAL_V301"))
	if _, err := io.ReadFull(st, got); err != nil || string(got) != "SELF_HEAL_V301" {
		t.Fatalf("expected PWP5FrameMigrate self-healing recovery after dropped S2C frame, got %q err=%v", string(got), err)
	}
	if !droppedFirstS2C.Load() || !clientSentMigrate.Load() {
		t.Fatalf("expected dropped S2C frame (%v) to trigger client PWP5FrameMigrate (%v)", droppedFirstS2C.Load(), clientSentMigrate.Load())
	}
}

func TestV301Hydra16TightBackpressureAndMultiWorkerDownlink(t *testing.T) {
	// 1. Tight TX backpressure prevents 2 MiB FIFO bufferbloat inside Hydra16ClientCarrier.
	var zeroKeys PWP5HTTPCodecKeys
	c := newHydra16CarrierBase(Hydra16ClientConfig{SNI: "ws.pixelstore.space", AnycastIPs: []string{"127.0.0.1:443"}}, zeroKeys)
	defer c.closeTransportsOnly()

	chunk := bytes.Repeat([]byte("B"), 2*1024)
	for i := 0; i < 3; i++ {
		if err := c.SendFrameRecord(context.Background(), chunk); err != nil {
			t.Fatalf("SendFrameRecord(%d) 2KB: %v", i, err)
		}
	}
	// Fourth 2KB frame exceeds 6KB Hydra16ClientMaxTxQueueBytes and MUST block (backpressure into PWP5PriorityScheduler).
	shortCtx, shortCancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
	defer shortCancel()
	if err := c.SendFrameRecord(shortCtx, chunk); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected tight 6KB Hydra-16 TX queue backpressure, got err=%v", err)
	}

	// 2. Active multi-worker downlink striping: 4 workers pull downlink chunks concurrently when server has queued data.
	const edgeSecret = "hydra16-stripe-secret"
	replay := NewPWP5NonceReplayCache(64, time.Minute)
	var mu sync.Mutex
	channels := make(map[[16]byte]PWP5HTTPCodecKeys)
	var srvTxSeq atomic.Uint64
	var dlQueue [][]byte
	for i := 0; i < 8; i++ {
		dlQueue = append(dlQueue, []byte(fmt.Sprintf("CHUNK-%02d-%s", i, strings.Repeat("Z", 1024))))
	}
	var inflight atomic.Int32
	var maxInflight atomic.Int32

	mux := http.NewServeMux()
	mux.HandleFunc(Hydra16HandshakePath, func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(io.LimitReader(r.Body, 8192))
		_, ephPub, initKey, sec, err := OpenPWP5SessionInit(nil, []string{edgeSecret}, replay, body, time.Now())
		if err != nil {
			http.Error(w, "unauth", http.StatusForbidden)
			return
		}
		var ticket [PWP5ResumeTicketWireLen]byte
		respWire, ikm, salt, _ := SealPWP5SessionResp(ephPub, initKey, sec, PWP5SessionRespFields{
			Status: PWP5StatusOK, KeyType: "free", SessionID: 0x3012, ResumeTicket: ticket, PaddingScheme: "stop=8",
		})
		hk, _ := DerivePWP5HTTPKeys(ikm, salt)
		mu.Lock()
		channels[hk.ChannelID] = hk
		mu.Unlock()
		w.Header().Set("Content-Type", "application/octet-stream")
		_, _ = w.Write(respWire)
	})
	mux.HandleFunc(Hydra16DefaultPath, func(w http.ResponseWriter, r *http.Request) {
		cur := inflight.Add(1)
		for {
			prev := maxInflight.Load()
			if cur <= prev || maxInflight.CompareAndSwap(prev, cur) {
				break
			}
		}
		defer inflight.Add(-1)

		ck, err := r.Cookie(Hydra16CookieName)
		if err != nil {
			http.Error(w, "no cookie", http.StatusBadRequest)
			return
		}
		raw, _ := base64.RawURLEncoding.DecodeString(strings.TrimSpace(ck.Value))
		var chID [16]byte
		var nonce [12]byte
		copy(chID[:], raw[0:16])
		copy(nonce[:], raw[16:28])
		mu.Lock()
		hk, ok := channels[chID]
		var oneFrame []byte
		if ok && len(dlQueue) > 0 {
			oneFrame = dlQueue[0]
			dlQueue = dlQueue[1:]
		}
		mu.Unlock()
		if !ok {
			http.Error(w, "gone", http.StatusGone)
			return
		}
		// Hold briefly so sibling workers overlap cleanly during hot downlink burst.
		time.Sleep(45 * time.Millisecond)
		w.Header().Set("Content-Type", "application/octet-stream")
		if len(oneFrame) > 0 {
			respBody, _, _ := SealPWP5HTTPBody(hk.S2CHeaderMaskKey, hk.S2CDataKey, nonce, &srvTxSeq, [][]byte{oneFrame}, Hydra16DefaultSyncWireBytes)
			_, _ = w.Write(respBody)
		}
	})

	ts := httptest.NewTLSServer(mux)
	defer ts.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	res, err := DialHydra16(ctx, Hydra16ClientConfig{
		BaseURL:          ts.URL,
		AnycastIPs:       []string{ts.Listener.Addr().String()},
		SNI:              "ws.pixelstore.space",
		EdgeSecret:       edgeSecret,
		UUID:             "free",
		HWID:             "hwid-stripe",
		InsecureTestOnly: true,
		Workers:          4,
	})
	if err != nil {
		t.Fatalf("DialHydra16 stripe test: %v", err)
	}
	defer res.Carrier.Close()

	for i := 0; i < 8; i++ {
		if _, err := res.Carrier.RecvFrameRecord(ctx); err != nil {
			t.Fatalf("RecvFrameRecord(%d): %v", i, err)
		}
	}
	if maxInflight.Load() < 2 {
		t.Fatalf("expected multi-worker parallel downlink striping (maxInflight>=2), got %d", maxInflight.Load())
	}
}

func TestV302Hydra16PreDialPoolAndStaleRetry(t *testing.T) {
	const edgeSecret = "hydra16-predial-secret"

	var recMu sync.Mutex
	var syncAddrs []string
	var closeFlags []bool

	ts, err := startMockHydra16Server(t, edgeSecret, func(remoteAddr string, reqClose bool, _ uint32) {
		recMu.Lock()
		syncAddrs = append(syncAddrs, remoteAddr)
		closeFlags = append(closeFlags, reqClose)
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
		HWID:             "test-hwid-predial",
		InsecureTestOnly: true,
		Workers:          2,
		DisablePreDial:   false,
	})
	if err != nil {
		t.Fatalf("DialHydra16 pre-dial test failed: %v", err)
	}

	// Wait briefly for background pre-dial pool to warm at least 1 TLS socket.
	deadline := time.Now().Add(2 * time.Second)
	for len(res.Carrier.preDialCh) == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}

	for i := 0; i < 4; i++ {
		payload := []byte(fmt.Sprintf("predial-echo-%d-%s", i, strings.Repeat("P", 64)))
		if err := res.Carrier.SendFrameRecord(ctx, payload); err != nil {
			_ = res.Carrier.Close()
			t.Fatalf("SendFrameRecord(%d): %v", i, err)
		}
		got, err := res.Carrier.RecvFrameRecord(ctx)
		if err != nil {
			_ = res.Carrier.Close()
			t.Fatalf("RecvFrameRecord(%d): %v", i, err)
		}
		if !bytes.Equal(got, payload) {
			_ = res.Carrier.Close()
			t.Fatalf("echoed payload %d mismatch", i)
		}
		time.Sleep(15 * time.Millisecond)
	}

	stats := res.Carrier.Stats()
	_ = res.Carrier.Close()

	if stats.PreDialHits < 1 {
		t.Fatalf("expected PreDialHits >= 1, got %d", stats.PreDialHits)
	}
	recMu.Lock()
	syncAddrsCopy := append([]string(nil), syncAddrs...)
	closeFlagsCopy := append([]bool(nil), closeFlags...)
	recMu.Unlock()
	if len(syncAddrsCopy) < 4 {
		t.Fatalf("expected >=4 sync calls, got %d", len(syncAddrsCopy))
	}
	unique := make(map[string]struct{}, len(syncAddrsCopy))
	for i, addr := range syncAddrsCopy {
		if !closeFlagsCopy[i] {
			t.Fatalf("sync call %d missing Connection: close", i)
		}
		unique[addr] = struct{}{}
	}
	if len(unique) != len(syncAddrsCopy) {
		t.Fatalf("expected fresh TCP RemoteAddr per pre-dialed request: unique=%d total=%d", len(unique), len(syncAddrsCopy))
	}

	// Part 2: Inject a closed stale pre-dialed socket and verify transparent single retry with 0 errors.
	res2, err := DialHydra16(ctx, Hydra16ClientConfig{
		BaseURL:          ts.URL,
		AnycastIPs:       []string{liveAddr},
		SNI:              "ws.pixelstore.space",
		EdgeSecret:       edgeSecret,
		UUID:             "free",
		HWID:             "test-hwid-stale-retry",
		InsecureTestOnly: true,
		Workers:          1,
		DisablePreDial:   true,
	})
	if err != nil {
		t.Fatalf("DialHydra16 stale retry setup failed: %v", err)
	}
	defer res2.Carrier.Close()

	c1, c2 := net.Pipe()
	_ = c1.Close()
	_ = c2.Close()
	res2.Carrier.preDialCh <- hydra16PreDialConn{
		conn:      c1,
		dialAddr:  liveAddr,
		epoch:     res2.Carrier.preDialEpoch.Load(),
		createdAt: time.Now(),
	}

	stalePayload := []byte("stale-predial-retry-ok")
	if err := res2.Carrier.SendFrameRecord(ctx, stalePayload); err != nil {
		t.Fatalf("SendFrameRecord after stale pre-dial: %v", err)
	}
	got2, err := res2.Carrier.RecvFrameRecord(ctx)
	if err != nil || !bytes.Equal(got2, stalePayload) {
		t.Fatalf("expected stale pre-dial socket to transparently retry and echo %q, got %q err=%v", stalePayload, got2, err)
	}
	st2 := res2.Carrier.Stats()
	if st2.PreDialHits < 1 || st2.ConsecutiveErrs != 0 {
		t.Fatalf("expected PreDialHits>=1 and ConsecutiveErrs==0 after stale retry, got %+v", st2)
	}
}

func TestV302Hydra16AnycastRTTRanking(t *testing.T) {
	deadLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closedAddr := deadLn.Addr().String()
	_ = deadLn.Close()

	liveLn1, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer liveLn1.Close()
	go func() {
		for {
			c, err := liveLn1.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()

	liveLn2, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer liveLn2.Close()
	go func() {
		for {
			c, err := liveLn2.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()

	live1 := liveLn1.Addr().String()
	live2 := liveLn2.Addr().String()
	ranked := rankHydra16AnycastIPs(context.Background(), []string{closedAddr, live1, live2}, nil)
	if len(ranked) != 3 {
		t.Fatalf("expected 3 ranked addresses, got %v", ranked)
	}
	if ranked[0] != live1 && ranked[0] != live2 {
		t.Fatalf("expected live address at index 0, got %v", ranked)
	}
	if ranked[2] != closedAddr {
		t.Fatalf("expected closed address demoted to tail (index 2), got %v", ranked)
	}
}

func TestV302TelegramDC0RTTAndHydra16PassthroughShaper(t *testing.T) {
	for _, tc := range []struct {
		target string
		want   bool
	}{
		{"149.154.167.50:443", true},
		{"91.108.56.130:443", true},
		{"web.telegram.org:443", true},
		{"t.me:443", true},
		{"example.com:443", false},
	} {
		if got := IsPWP5TelegramTarget(tc.target); got != tc.want {
			t.Fatalf("IsPWP5TelegramTarget(%q) = %v, want %v", tc.target, got, tc.want)
		}
	}

	dyn := NewDynamicShaper(DefaultPaddingScheme())
	ss := NewStreamShaper(dyn)

	// Build a synthetic >96B TLS ClientHello record to ensure passthrough bypasses LooksLikeInnerTLSHandshake too.
	fakeHello := make([]byte, 200)
	fakeHello[0] = 0x16
	fakeHello[1] = 0x03
	fakeHello[2] = 0x01
	fakeHello[5] = 0x01
	mtproto := bytes.Repeat([]byte{0x42}, 64)

	dyn.SetPassthrough(true)
	if segs := ss.ShapeNextWrite(mtproto); len(segs) != 1 || segs[0].PadLen != 0 || segs[0].IsWaste || !bytes.Equal(segs[0].Payload, mtproto) {
		t.Fatalf("expected unsplit zero-pad passthrough for 64B MTProto payload, got %+v", segs)
	}
	if segs := ss.ShapeNextWrite(fakeHello); len(segs) != 1 || segs[0].PadLen != 0 || segs[0].IsWaste || !bytes.Equal(segs[0].Payload, fakeHello) {
		t.Fatalf("expected unsplit zero-pad passthrough for 200B TLS ClientHello, got %+v", segs)
	}

	dyn.SetPassthrough(false)
	if segs := ss.ShapeNextWrite(fakeHello); len(segs) < 2 {
		t.Fatalf("expected splitting when passthrough is disabled, got %d segment(s)", len(segs))
	}

	srv := NewLocalProxyServer(LocalProxyOptions{Config: DefaultEngineConfig()})
	bypassIPs := srv.collectBypassNodeIPs()
	foundCF := false
	for _, ip := range bypassIPs {
		if ip.String() == "188.114.96.3" {
			foundCF = true
			break
		}
	}
	if !foundCF {
		t.Fatalf("expected collectBypassNodeIPs() to include Cloudflare Anycast IP 188.114.96.3, got %v", bypassIPs)
	}
}

func TestV303Hydra16PreDialRetryUsesFreshCookieNonce(t *testing.T) {
	const edgeSecret = "hydra16-fresh-nonce-secret"
	replay := NewPWP5NonceReplayCache(64, time.Minute)
	var mu sync.Mutex
	channels := make(map[[16]byte]PWP5HTTPCodecKeys)
	var srvTxSeq atomic.Uint64
	var syncCookies []string

	mux := http.NewServeMux()
	mux.HandleFunc(Hydra16HandshakePath, func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(io.LimitReader(r.Body, 8192))
		_, ephPub, initKey, sec, err := OpenPWP5SessionInit(nil, []string{edgeSecret}, replay, body, time.Now())
		if err != nil {
			http.Error(w, "unauth", http.StatusForbidden)
			return
		}
		var ticket [PWP5ResumeTicketWireLen]byte
		respWire, ikm, salt, _ := SealPWP5SessionResp(ephPub, initKey, sec, PWP5SessionRespFields{
			Status: PWP5StatusOK, KeyType: "free", SessionID: 0x3030, ResumeTicket: ticket, PaddingScheme: "stop=8",
		})
		hk, _ := DerivePWP5HTTPKeys(ikm, salt)
		mu.Lock()
		channels[hk.ChannelID] = hk
		mu.Unlock()
		w.Header().Set("Content-Type", "application/octet-stream")
		_, _ = w.Write(respWire)
	})
	mux.HandleFunc(Hydra16DefaultPath, func(w http.ResponseWriter, r *http.Request) {
		ck, err := r.Cookie(Hydra16CookieName)
		if err != nil || ck == nil {
			http.Error(w, "missing cookie", http.StatusBadRequest)
			return
		}
		raw, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(ck.Value))
		if err != nil || len(raw) < 28 {
			http.Error(w, "bad cookie", http.StatusBadRequest)
			return
		}
		var chID [16]byte
		var nonce [12]byte
		copy(chID[:], raw[0:16])
		copy(nonce[:], raw[16:28])
		mu.Lock()
		syncCookies = append(syncCookies, strings.TrimSpace(ck.Value))
		hk, ok := channels[chID]
		mu.Unlock()
		if !ok {
			http.Error(w, "gone", http.StatusGone)
			return
		}
		reqBody, _ := io.ReadAll(io.LimitReader(r.Body, 64*1024))
		var respBody []byte
		if len(reqBody) > 0 {
			frames, oErr := OpenPWP5HTTPBody(hk.C2SHeaderMaskKey, hk.C2SDataKey, nonce, reqBody)
			if oErr != nil {
				http.Error(w, "open body failed", http.StatusBadRequest)
				return
			}
			respBody, _, _ = SealPWP5HTTPBody(hk.S2CHeaderMaskKey, hk.S2CDataKey, nonce, &srvTxSeq, frames, Hydra16DefaultSyncWireBytes)
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		_, _ = w.Write(respBody)
	})

	ts := httptest.NewTLSServer(mux)
	defer ts.Close()
	liveAddr := ts.Listener.Addr().String()

	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	res, err := DialHydra16(ctx, Hydra16ClientConfig{
		BaseURL:          ts.URL,
		AnycastIPs:       []string{liveAddr},
		SNI:              "ws.pixelstore.space",
		EdgeSecret:       edgeSecret,
		UUID:             "free",
		HWID:             "hwid-v303-retry",
		InsecureTestOnly: true,
		Workers:          1,
		DisablePreDial:   true,
	})
	if err != nil {
		t.Fatalf("DialHydra16 failed: %v", err)
	}
	defer res.Carrier.Close()

	// Inject a synthetic pre-dial socket that reads attempt #1's cookie and drops before HTTP response headers,
	// forcing exchangeOnce to retry on a fresh socket with a distinct cookie nonce.
	pipeCli, pipeSrv := net.Pipe()
	firstCookieCh := make(chan string, 1)
	go func() {
		defer pipeSrv.Close()
		_ = pipeSrv.SetReadDeadline(time.Now().Add(3 * time.Second))
		req, rErr := http.ReadRequest(bufio.NewReader(pipeSrv))
		if rErr == nil && req != nil {
			if ck, cErr := req.Cookie(Hydra16CookieName); cErr == nil && ck != nil {
				firstCookieCh <- strings.TrimSpace(ck.Value)
				return
			}
		}
		firstCookieCh <- ""
	}()

	res.Carrier.preDialCh <- hydra16PreDialConn{
		conn:      pipeCli,
		dialAddr:  liveAddr,
		epoch:     res.Carrier.preDialEpoch.Load(),
		createdAt: time.Now(),
	}

	wantPayload := []byte("v303-fresh-cookie-nonce-echo")
	if err := res.Carrier.SendFrameRecord(ctx, wantPayload); err != nil {
		t.Fatalf("SendFrameRecord: %v", err)
	}
	gotPayload, err := res.Carrier.RecvFrameRecord(ctx)
	if err != nil {
		t.Fatalf("RecvFrameRecord after pre-dial retry: %v", err)
	}
	if !bytes.Equal(gotPayload, wantPayload) {
		t.Fatalf("echo mismatch: got=%q want=%q", string(gotPayload), string(wantPayload))
	}

	firstCookie := <-firstCookieCh
	if firstCookie == "" {
		t.Fatalf("expected attempt #1 over pre-dial conn to carry %s cookie", Hydra16CookieName)
	}
	mu.Lock()
	var secondCookie string
	if len(syncCookies) > 0 {
		secondCookie = syncCookies[0]
	}
	mu.Unlock()
	if secondCookie == "" {
		t.Fatalf("expected server retry to receive %s cookie", Hydra16CookieName)
	}
	if firstCookie == secondCookie {
		t.Fatalf("pre-dial retry reused identical cookie/nonce %q", firstCookie)
	}
	raw1, _ := base64.RawURLEncoding.DecodeString(firstCookie)
	raw2, _ := base64.RawURLEncoding.DecodeString(secondCookie)
	if len(raw1) < 28 || len(raw2) < 28 || bytes.Equal(raw1[16:28], raw2[16:28]) {
		t.Fatalf("expected distinct 12B nonces on retry")
	}
}

type v303RecordingHydraCarrier struct {
	mu       sync.Mutex
	sent     [][]byte
	closedCh chan struct{}
	once     sync.Once
}

func (c *v303RecordingHydraCarrier) SendFrameRecord(ctx context.Context, plainFrame []byte) error {
	c.mu.Lock()
	c.sent = append(c.sent, bytes.Clone(plainFrame))
	c.mu.Unlock()
	return nil
}

func (c *v303RecordingHydraCarrier) RecvFrameRecord(ctx context.Context) ([]byte, error) {
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-c.closedCh:
		return nil, io.EOF
	}
}

func (c *v303RecordingHydraCarrier) IsReliableStream() bool { return false }
func (c *v303RecordingHydraCarrier) Name() string           { return "hydra-16" }
func (c *v303RecordingHydraCarrier) Close() error {
	c.once.Do(func() { close(c.closedCh) })
	return nil
}

func TestV303Hydra16BidirectionalCapAndCoalescedControl(t *testing.T) {
	// 1. AckOnly and WinUpdate coalescing prevents ErrPWP5ControlOverflow under bursty control updates.
	ps := NewPWP5PriorityScheduler(64 << 10)
	for i := 1; i <= 700; i++ {
		ok, err := ps.tryEnqueueNonBlocking(PWP5PrioControl, PWP5Frame{Type: PWP5FrameAckOnly, AckBase: uint64(i)})
		if err != nil || !ok {
			t.Fatalf("AckOnly enqueue #%d unexpected fail: ok=%v err=%v", i, ok, err)
		}
		var win [4]byte
		binary.BigEndian.PutUint32(win[:], 1024)
		ok, err = ps.tryEnqueueNonBlocking(PWP5PrioControl, PWP5Frame{Type: PWP5FrameWinUpdate, StreamID: 7, Payload: win[:]})
		if err != nil || !ok {
			t.Fatalf("WinUpdate enqueue #%d unexpected fail: ok=%v err=%v", i, ok, err)
		}
	}
	f1, err := ps.Dequeue(context.Background())
	if err != nil {
		t.Fatalf("Dequeue #1: %v", err)
	}
	f2, err := ps.Dequeue(context.Background())
	if err != nil {
		t.Fatalf("Dequeue #2: %v", err)
	}
	var mergedWin uint32
	for _, f := range []PWP5Frame{f1, f2} {
		if f.Type == PWP5FrameWinUpdate && len(f.Payload) == 4 {
			mergedWin = binary.BigEndian.Uint32(f.Payload)
		}
	}
	if mergedWin != 700*1024 {
		t.Fatalf("expected coalesced WinUpdate sum=%d, got=%d", 700*1024, mergedWin)
	}

	// 2. Bidirectional TSPU budget cap clamps S2C maxRespBytes when C2S payload is large.
	ikm := bytes.Repeat([]byte{0x11}, 32)
	salt := bytes.Repeat([]byte{0x22}, 16)
	hk, err := DerivePWP5HTTPKeys(ikm, salt)
	if err != nil {
		t.Fatalf("DerivePWP5HTTPKeys: %v", err)
	}
	c := newHydra16CarrierBase(Hydra16ClientConfig{SNI: "ws.pixelstore.space", AnycastIPs: []string{"127.0.0.1:443"}}, hk)
	defer c.closeTransportsOnly()

	decodeReqCookieMaxBytes := func(req *http.Request) uint32 {
		ck, err := req.Cookie(Hydra16CookieName)
		if err != nil {
			t.Fatalf("missing cookie: %v", err)
		}
		raw, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(ck.Value))
		if err != nil || len(raw) < 28 {
			t.Fatalf("invalid cookie encoding: err=%v len=%d", err, len(raw))
		}
		aead, err := chacha20poly1305.New(hk.ChannelCookieKey[:])
		if err != nil {
			t.Fatal(err)
		}
		plain, err := aead.Open(nil, raw[16:28], raw[28:], raw[0:16])
		if err != nil || len(plain) != 9 {
			t.Fatalf("cookie decrypt failed: %v", err)
		}
		return binary.BigEndian.Uint32(plain[1:5])
	}

	reqBig, _, _, err := c.sealAndBuildReq(context.Background(), "https://ws.pixelstore.space/api/v5/c/sync", hydra16OpSync, 8192, [][]byte{bytes.Repeat([]byte("U"), 3600)}, 8192)
	if err != nil {
		t.Fatalf("sealAndBuildReq big: %v", err)
	}
	if gotMax := decodeReqCookieMaxBytes(reqBig); gotMax > 1024 {
		t.Fatalf("expected >3500B uplink to clamp S2C maxBytes <= 1024, got %d", gotMax)
	}

	reqMid, _, _, err := c.sealAndBuildReq(context.Background(), "https://ws.pixelstore.space/api/v5/c/sync", hydra16OpSync, 8192, [][]byte{bytes.Repeat([]byte("M"), 1600)}, 8192)
	if err != nil {
		t.Fatalf("sealAndBuildReq mid: %v", err)
	}
	if gotMax := decodeReqCookieMaxBytes(reqMid); gotMax > 3072 {
		t.Fatalf("expected >1536B uplink to clamp S2C maxBytes <= 3072, got %d", gotMax)
	}

	// 3. PWP5Stream.Write caps chunk payload to <= 4096 bytes over Hydra-16 carrier.
	rec := &v303RecordingHydraCarrier{closedCh: make(chan struct{})}
	dyn := NewDynamicShaper(DefaultPaddingScheme())
	dyn.SetPassthrough(true)
	sess := NewPWP5Session(context.Background(), rec, PWP5SessionConfig{
		SessionID:      0x3033,
		IsServer:       false,
		Shaper:         dyn,
		MaxReplayBytes: PWP5DefaultClientReplayBytes,
		MaxQueueBytes:  PWP5DefaultClientQueueBytes,
	})
	defer sess.Close()

	st, err := sess.OpenStream(context.Background(), "generativelanguage.googleapis.com:443", nil)
	if err != nil {
		t.Fatalf("OpenStream: %v", err)
	}
	defer st.Close()
	if n, err := st.Write(bytes.Repeat([]byte("D"), 10*1024)); err != nil || n != 10*1024 {
		t.Fatalf("st.Write 10KB: n=%d err=%v", n, err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		rec.mu.Lock()
		totalData := 0
		for _, raw := range rec.sent {
			if f, ferr := UnmarshalPWP5Frame(raw); ferr == nil && f.Type == PWP5FrameData {
				if len(f.Payload) > 4096 {
					rec.mu.Unlock()
					t.Fatalf("PWP5FrameData payload %d > 4096 cap over hydra-16", len(f.Payload))
				}
				totalData += len(f.Payload)
			}
		}
		rec.mu.Unlock()
		if totalData == 10*1024 {
			return
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for 10KB chunked DATA frames")
}

func TestV303DualIsolatedPWP5SessionsAndRoleSingleflight(t *testing.T) {
	// Part 1: AI & realtime Telegram stay on primary PWP-5 slot while non-realtime media routes to isolated Bulk slot.
	const edgeSecret = "v303-dual-slot-secret"
	replay := NewPWP5NonceReplayCache(64, time.Minute)
	var mu sync.Mutex
	var nextSID atomic.Uint64
	nextSID.Store(0x4000)

	mux := http.NewServeMux()
	mux.HandleFunc(Hydra16HandshakePath, func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(io.LimitReader(r.Body, 8192))
		_, ephPub, initKey, sec, err := OpenPWP5SessionInit(nil, []string{edgeSecret}, replay, body, time.Now())
		if err != nil {
			http.Error(w, "unauth", http.StatusForbidden)
			return
		}
		var ticket [PWP5ResumeTicketWireLen]byte
		sid := nextSID.Add(1)
		respWire, _, _, _ := SealPWP5SessionResp(ephPub, initKey, sec, PWP5SessionRespFields{
			Status: PWP5StatusOK, KeyType: "paid", SessionID: sid, ResumeTicket: ticket, PaddingScheme: "stop=8",
		})
		w.Header().Set("Content-Type", "application/octet-stream")
		_, _ = w.Write(respWire)
	})
	mux.HandleFunc(Hydra16DefaultPath, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/octet-stream")
		w.WriteHeader(http.StatusOK)
	})

	ts := httptest.NewTLSServer(mux)
	defer func() {
		ts.CloseClientConnections()
		ts.Close()
	}()
	_, portStr, err := net.SplitHostPort(ts.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	tsPort, _ := strconv.Atoi(portStr)

	cfg := DefaultEngineConfig()
	cfg.ClientUUID = "paid-user-uuid"
	cfg.Nodes = []NodeConfig{
		{
			Name:    "Mock-Hydra16-Dual",
			Host:    "127.0.0.1",
			Port:    tsPort,
			SNI:     "127.0.0.1",
			Secret:  edgeSecret,
			TLS:     true,
			Mux:     false,
			PWP5:    true,
			Hydra16: Hydra16DefaultPath,
			Roles:   []string{"ai", "media"},
		},
	}
	cfg.ActiveNode = cfg.Nodes[0]
	cfg.RebuildEffectiveRules()

	mgr := NewMuxManager(cfg, nil)
	mgr.mu.Lock()
	mgr.insecureTest = true
	mgr.mu.Unlock()
	defer mgr.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()

	stAI, _, err := mgr.OpenStreamWithPayload(ctx, "ai", "generativelanguage.googleapis.com", 443, []byte("AI_HELLO"))
	if err != nil {
		t.Fatalf("OpenStream AI: %v", err)
	}
	defer stAI.Close()

	stTG, _, err := mgr.OpenStreamWithPayload(ctx, "media", "api.telegram.org", 443, []byte("TG_HELLO"))
	if err != nil {
		t.Fatalf("OpenStream Telegram: %v", err)
	}
	defer stTG.Close()

	if bulkSess, _ := mgr.ActivePWP5BulkSession(); bulkSess != nil {
		t.Fatalf("realtime Telegram target should stay on primary AI PWP-5 slot, not bulk slot")
	}

	stBulk, _, err := mgr.OpenStreamWithPayload(ctx, "media", "youtube.com", 443, []byte("YT_HELLO"))
	if err != nil {
		t.Fatalf("OpenStream Bulk: %v", err)
	}
	defer stBulk.Close()

	aiSess, _ := mgr.ActivePWP5Session()
	bulkSess, _ := mgr.ActivePWP5BulkSession()
	if aiSess == nil || bulkSess == nil {
		t.Fatalf("expected both AI (%v) and Bulk (%v) PWP-5 sessions active", aiSess != nil, bulkSess != nil)
	}
	if aiSess.SessionID() == bulkSess.SessionID() {
		t.Fatalf("expected distinct SessionIDs for AI and Bulk isolation, both got %x", aiSess.SessionID())
	}
	if gotAI := aiSess.ActiveStreamCount(); gotAI != 2 {
		t.Fatalf("expected 2 streams on AI slot (Gemini+Telegram), got %d", gotAI)
	}
	if gotBulk := bulkSess.ActiveStreamCount(); gotBulk != 1 {
		t.Fatalf("expected 1 stream on Bulk slot (YouTube), got %d", gotBulk)
	}
	if total := mgr.Snapshot().MuxStreams; total != 3 {
		t.Fatalf("expected Snapshot().MuxStreams == 3 across both slots, got %d", total)
	}

	// Part 2: Per-role singleflight deduplicates concurrent getOrConnectRole dial storms to 1 call.
	cfgSF := DefaultEngineConfig()
	cfgSF.Nodes = []NodeConfig{
		{Name: "WS-Singleflight", Host: "127.0.0.1", Port: 443, Secret: "sf-sec", Mux: true, Roles: []string{"media"}},
	}
	cfgSF.ActiveNode = cfgSF.Nodes[0]
	mgrSF := NewMuxManager(cfgSF, nil)
	defer mgrSF.Close()

	var dialCalls atomic.Int32
	var srvMu sync.Mutex
	var srvConns []net.Conn
	defer func() {
		srvMu.Lock()
		for _, c := range srvConns {
			_ = c.Close()
		}
		srvMu.Unlock()
	}()
	mgrSF.mu.Lock()
	mgrSF.dialNodeOverride = func(ctx context.Context, node NodeConfig, forcePWP3 bool) (*ClientMuxSession, string, error) {
		dialCalls.Add(1)
		time.Sleep(40 * time.Millisecond)
		pCli, pSrv := net.Pipe()
		mat, _ := DerivePWP4KeyMaterial("sf-sec", "c1", "s1")
		cTx, _ := newPWP4Cipher(mat[0:32], mat[64:80])
		cRx, _ := newPWP4Cipher(mat[32:64], mat[80:96])
		srvMu.Lock()
		srvConns = append(srvConns, pSrv)
		srvMu.Unlock()
		return NewClientMuxSession(pCli, bufio.NewReader(pCli), &pwp4ClientCodec{rx: cRx, tx: cTx}, node, LicenseMetadata{Proto: "PWP-4", Tier: "paid"}), "HelloChrome_Auto", nil
	}
	mgrSF.mu.Unlock()

	const nWaiters = 8
	var wg sync.WaitGroup
	results := make([]*ClientMuxSession, nWaiters)
	errs := make([]error, nWaiters)
	for i := 0; i < nWaiters; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			results[idx], errs[idx] = mgrSF.getOrConnectRole(ctx, "media")
		}(i)
	}
	wg.Wait()

	if calls := dialCalls.Load(); calls != 1 {
		t.Fatalf("expected role singleflight to perform 1 dial for %d concurrent callers, got %d", nWaiters, calls)
	}
	for i := 0; i < nWaiters; i++ {
		if errs[i] != nil || results[i] == nil || results[i] != results[0] {
			t.Fatalf("caller %d mismatch: sess=%p (want %p) err=%v", i, results[i], results[0], errs[i])
		}
	}
	_ = &mu
}

func TestV304AIDomainPriorityIncludesAIStudioAndGemini(t *testing.T) {
	for _, tc := range []struct {
		target string
		wantAI bool
		wantRT bool
	}{
		{"aistudio.google.com:443", true, true},
		{"gemini.google.com:443", true, true},
		{"ai.studio:443", true, true},
		{"makersuite.google.com:443", true, true},
		{"accounts.google.com:443", true, true},
		{"oauth2.googleapis.com:443", true, true},
		{"cloudcode-pa.googleapis.com:443", true, true},
		{"api.telegram.org:443", false, true},
		{"youtube.com:443", false, false},
	} {
		if gotAI := IsPWP5AIDomain(tc.target); gotAI != tc.wantAI {
			t.Fatalf("IsPWP5AIDomain(%q) = %v, want %v", tc.target, gotAI, tc.wantAI)
		}
		if gotRT := IsPWP5RealtimeTarget(tc.target); gotRT != tc.wantRT {
			t.Fatalf("IsPWP5RealtimeTarget(%q) = %v, want %v", tc.target, gotRT, tc.wantRT)
		}
	}
}

type v305HydraProbeCarrier struct {
	mu       sync.Mutex
	sent     [][]byte
	rxCh     chan []byte
	closedCh chan struct{}
	once     sync.Once
}

func newV305HydraProbeCarrier() *v305HydraProbeCarrier {
	return &v305HydraProbeCarrier{
		rxCh:     make(chan []byte, 32),
		closedCh: make(chan struct{}),
	}
}

func (c *v305HydraProbeCarrier) SendFrameRecord(_ context.Context, plainFrame []byte) error {
	c.mu.Lock()
	c.sent = append(c.sent, bytes.Clone(plainFrame))
	c.mu.Unlock()
	if f, err := UnmarshalPWP5Frame(plainFrame); err == nil && f.Type == PWP5FrameSyn {
		ack, _ := (PWP5Frame{
			Type:        PWP5FrameSynAck,
			StreamID:    f.StreamID,
			ReliableSeq: 1,
		}).Marshal()
		select {
		case c.rxCh <- ack:
		default:
		}
	}
	return nil
}

func (c *v305HydraProbeCarrier) RecvFrameRecord(ctx context.Context) ([]byte, error) {
	select {
	case b := <-c.rxCh:
		return b, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-c.closedCh:
		return nil, io.EOF
	}
}

func (c *v305HydraProbeCarrier) IsReliableStream() bool { return false }
func (c *v305HydraProbeCarrier) Name() string           { return "hydra-16" }
func (c *v305HydraProbeCarrier) Close() error {
	c.once.Do(func() { close(c.closedCh) })
	return nil
}

func generatePWP5ServerKeypairForTest(t *testing.T) (*ecdh.PrivateKey, [32]byte) {
	t.Helper()
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("X25519 GenerateKey: %v", err)
	}
	var pub [32]byte
	copy(pub[:], priv.PublicKey().Bytes())
	return priv, pub
}

func newV305MockHydra16Server(
	t *testing.T,
	edgeSecret string,
	onExchange func(w http.ResponseWriter, r *http.Request, hk PWP5HTTPCodecKeys, nonce [12]byte, frames [][]byte, seq *atomic.Uint64),
) (*httptest.Server, [32]byte) {
	t.Helper()
	priv, pub := generatePWP5ServerKeypairForTest(t)
	replay := NewPWP5NonceReplayCache(1024, time.Minute)
	var mu sync.Mutex
	var hk PWP5HTTPCodecKeys
	var srvTxSeq atomic.Uint64

	mux := http.NewServeMux()
	mux.HandleFunc(Hydra16HandshakePath, func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		const resumePrefix = 8 + 8 + 8 + PWP5ResumeTicketWireLen
		if r.Header.Get("X-Pixel-Resume") == "1" && len(body) > resumePrefix {
			body = body[resumePrefix:]
		}
		_, ephPub, initKey, sec, err := OpenPWP5SessionInit(priv, []string{edgeSecret}, replay, body, time.Now())
		if err != nil {
			http.Error(w, err.Error(), http.StatusForbidden)
			return
		}
		respWire, ikm, salt, err := SealPWP5SessionResp(ephPub, initKey, sec, PWP5SessionRespFields{
			Status:    PWP5StatusOK,
			KeyType:   "paid",
			SessionID: 5050,
		})
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		derived, _ := DerivePWP5HTTPKeys(ikm, salt)
		mu.Lock()
		hk = derived
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(respWire)
	})
	mux.HandleFunc(Hydra16DefaultPath, func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		ck, err := r.Cookie("_px_c")
		if err != nil {
			http.Error(w, "missing cookie", http.StatusBadRequest)
			return
		}
		raw, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(ck.Value))
		if err != nil || len(raw) < 28 {
			http.Error(w, "bad cookie", http.StatusBadRequest)
			return
		}
		var nonce [12]byte
		copy(nonce[:], raw[16:28])
		mu.Lock()
		curHK := hk
		mu.Unlock()
		frames, oErr := OpenPWP5HTTPBody(curHK.C2SHeaderMaskKey, curHK.C2SDataKey, nonce, body)
		if oErr != nil {
			http.Error(w, oErr.Error(), http.StatusForbidden)
			return
		}
		onExchange(w, r, curHK, nonce, frames, &srvTxSeq)
	})
	return httptest.NewTLSServer(mux), pub
}

func TestV305Hydra16RoleSplitAndStreamChunk2400(t *testing.T) {
	t.Setenv("PIXEL_TEST_LOCAL_SANDBOX", "1")

	var mu sync.Mutex
	var pollSizes []int
	delivered := make(chan int, 16)
	ts, pub := newV305MockHydra16Server(t, "v305-role-split-sec", func(w http.ResponseWriter, r *http.Request, hk PWP5HTTPCodecKeys, nonce [12]byte, frames [][]byte, seq *atomic.Uint64) {
		mu.Lock()
		pollSizes = append(pollSizes, len(frames))
		mu.Unlock()
		if len(frames) > 0 {
			delivered <- len(frames)
		}
		respBody, _, _ := SealPWP5HTTPBody(hk.S2CHeaderMaskKey, hk.S2CDataKey, nonce, seq, nil, 4096)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(respBody)
	})
	defer ts.Close()

	// Construct carrier directly without auto-starting workers so worker 0 vs worker 1 can be exercised deterministically.
	addr := strings.TrimPrefix(ts.URL, "https://")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	hRes, err := DialHydra16(ctx, Hydra16ClientConfig{
		Address:          addr,
		SNI:              "ws.pixelstore.space",
		HostHeader:       "ws.pixelstore.space",
		AnycastIPs:       []string{"127.0.0.1"},
		UUID:             "550e8400-e29b-41d4-a716-446655440305",
		HWID:             "hwid-v305-split",
		EdgeSecret:       "v305-role-split-sec",
		ServerStaticPub:  pub,
		InsecureTestOnly: true,
		DisablePreDial:   true,
		Workers:          2,
	})
	if err != nil {
		t.Fatalf("DialHydra16: %v", err)
	}
	c := hRes.Carrier
	defer c.Close()
	c.hotDownlinkUntil.Store(time.Now().Add(4 * time.Second).UnixNano())
	_ = c.SendFrameRecord(ctx, bytes.Repeat([]byte("X"), 1200))

	// Wait briefly while both workers run; worker 0 must send empty downlink pull (pollSize=0) while worker 1 delivers TX (pollSize=1).
	select {
	case n := <-delivered:
		if n != 1 {
			t.Fatalf("expected 1 queued frame delivered by worker >= 1, got %d", n)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for worker 1 to deliver txQueue frame while worker 0 handles downlink pull")
	}

	// Verify pure role-split: construct a carrier with only worker 0 running while hotDownlinkUntil is active
	// and txQueue is non-empty; worker 0 must perform empty downlink-pull POST without draining txQueue.
	w0Ctx, w0Cancel := context.WithCancel(context.Background())
	defer w0Cancel()
	var w0Seen atomic.Int32
	var w0NonEmpty atomic.Int32
	tsW0, pubW0 := newV305MockHydra16Server(t, "v305-w0-sec", func(w http.ResponseWriter, r *http.Request, hk PWP5HTTPCodecKeys, nonce [12]byte, frames [][]byte, seq *atomic.Uint64) {
		w0Seen.Add(1)
		if len(frames) > 0 {
			w0NonEmpty.Add(int32(len(frames)))
		}
		respBody, _, _ := SealPWP5HTTPBody(hk.S2CHeaderMaskKey, hk.S2CDataKey, nonce, seq, nil, 4096)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(respBody)
	})
	defer tsW0.Close()
	w0Addr := strings.TrimPrefix(tsW0.URL, "https://")
	hW0Res, err := DialHydra16(w0Ctx, Hydra16ClientConfig{
		Address:          w0Addr,
		SNI:              "ws.pixelstore.space",
		HostHeader:       "ws.pixelstore.space",
		AnycastIPs:       []string{"127.0.0.1"},
		UUID:             "550e8400-e29b-41d4-a716-446655440310",
		HWID:             "hwid-v305-w0",
		EdgeSecret:       "v305-w0-sec",
		ServerStaticPub:  pubW0,
		InsecureTestOnly: true,
		DisablePreDial:   true,
		Workers:          1,
	})
	if err != nil {
		t.Fatalf("DialHydra16(w0): %v", err)
	}
	w0Carrier := hW0Res.Carrier
	_ = w0Carrier.Close() // stop default single worker, then run isolated workerLoop(0) with workers=2
	splitCarrier := &Hydra16ClientCarrier{
		ctx:         w0Ctx,
		cancel:      w0Cancel,
		cfg:         w0Carrier.cfg,
		dialAddrs:   w0Carrier.dialAddrs,
		baseHost:    w0Carrier.baseHost,
		baseURL:     w0Carrier.baseURL,
		syncPath:    w0Carrier.syncPath,
		streamPath:  w0Carrier.streamPath,
		scheme:      w0Carrier.scheme,
		keys:        w0Carrier.keys,
		workers:     2,
		syncBudget:  Hydra16DefaultSyncWireBytes,
		rxCh:        make(chan []byte, 16),
		txWake:      make(chan struct{}, 8),
		txDrained:   make(chan struct{}, 4),
		preDialCh:   make(chan hydra16PreDialConn, 1),
		preDialWant: make(chan struct{}, 1),
	}
	splitCarrier.adaptiveBudget.Store(Hydra16DefaultSyncWireBytes)
	splitCarrier.h1Client = splitCarrier.buildHTTP1Client(false, true)
	splitCarrier.h1UnclampedClient = splitCarrier.buildHTTP1Client(false, false)
	splitCarrier.h2Client = splitCarrier.buildHTTP2Client()
	splitCarrier.hotDownlinkUntil.Store(time.Now().Add(4 * time.Second).UnixNano())
	_ = splitCarrier.SendFrameRecord(w0Ctx, []byte("must-stay-for-worker1"))
	splitCarrier.wg.Add(1)
	go splitCarrier.workerLoop(0)
	w0Deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(w0Deadline) && w0Seen.Load() < 1 {
		time.Sleep(15 * time.Millisecond)
	}
	w0Cancel()
	splitCarrier.wg.Wait()
	if w0Seen.Load() < 1 {
		t.Fatal("worker 0 did not perform downlink pull poll")
	}
	if w0NonEmpty.Load() != 0 || !splitCarrier.hasPendingTX() {
		t.Fatalf("expected worker 0 with downlink active to send empty POST and leave txQueue for worker>=1, nonEmpty=%d pendingTX=%v",
			w0NonEmpty.Load(), splitCarrier.hasPendingTX())
	}

	// Verify PWP5Stream.Write caps Hydra-16 chunks at <= 2400 bytes.
	probeCarrier := newV305HydraProbeCarrier()
	sessCtx, sessCancel := context.WithCancel(context.Background())
	defer sessCancel()
	sess := NewPWP5Session(sessCtx, probeCarrier, PWP5SessionConfig{
		SessionID:      5051,
		MaxReplayBytes: PWP5DefaultClientReplayBytes,
		MaxQueueBytes:  PWP5DefaultClientQueueBytes,
	})
	defer sess.Close()
	st, err := sess.OpenStream(ctx, "example.com:443", nil)
	if err != nil {
		t.Fatalf("OpenStream: %v", err)
	}
	payload := bytes.Repeat([]byte("H"), 6000)
	if _, err := st.Write(payload); err != nil {
		t.Fatalf("PWP5Stream.Write(6000B): %v", err)
	}
	deadline := time.Now().Add(2 * time.Second)
	var dataChunks int
	for time.Now().Before(deadline) {
		probeCarrier.mu.Lock()
		copied := append([][]byte(nil), probeCarrier.sent...)
		probeCarrier.mu.Unlock()
		totalBytes := 0
		dataChunks = 0
		for _, raw := range copied {
			f, err := UnmarshalPWP5Frame(raw)
			if err == nil && f.Type == PWP5FrameData {
				dataChunks++
				totalBytes += len(f.Payload)
				if len(f.Payload) > 2400 {
					t.Fatalf("Hydra-16 chunk size %d exceeded 2400-byte cap", len(f.Payload))
				}
			}
		}
		if totalBytes >= len(payload) {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if dataChunks < 3 {
		t.Fatalf("expected 6000B over Hydra-16 to split into >=3 <=2400B chunks, got %d chunks", dataChunks)
	}
}

func TestV305Hydra16ClampedBudgetCapAndUTLSCacheReset(t *testing.T) {
	t.Setenv("PIXEL_TEST_LOCAL_SANDBOX", "1")

	c := &Hydra16ClientCarrier{syncBudget: 8192}
	c.hasResumedTLS.Store(true)
	c.unclampedMode.Store(false)
	c.adaptiveBudget.Store(8192)
	if got := c.currentClampedSyncBudget(); got != 5120 {
		t.Fatalf("expected clamped sync budget == 5120B (never 8192B) even with resumed TLS, got %d", got)
	}
	for i := 0; i < 12; i++ {
		c.stepDownAdaptiveBudget()
	}
	if got := c.currentClampedSyncBudget(); got != 2560 {
		t.Fatalf("expected stepDownAdaptiveBudget floor at 2560B, got %d", got)
	}

	c1 := GetOrCreateUTLSSessionCache("v305_prefix_1")
	c2 := GetOrCreateUTLSSessionCache("v305_other_2")
	c1.Put("host-a", &utls.ClientSessionState{})
	c2.Put("host-b", &utls.ClientSessionState{})

	ResetUTLSSessionCache("v305_prefix_")
	if _, ok := GetOrCreateUTLSSessionCache("v305_prefix_1").Get("host-a"); ok {
		t.Fatal("expected ResetUTLSSessionCache(prefix) to wipe matching uTLS session cache")
	}
	if _, ok := GetOrCreateUTLSSessionCache("v305_other_2").Get("host-b"); !ok {
		t.Fatal("expected non-matching uTLS session cache to survive prefix reset")
	}

	// TriggerInstantWake must reset all uTLS session caches to avoid TLS resumption post-wake cliff.
	cfg := DefaultEngineConfig()
	cfg.HTTPPort = 0
	cfg.SOCKSPort = 0
	cfg.RebuildEffectiveRules()
	mux := NewMuxManager(cfg, nil)
	defer mux.Close()
	_, _ = mux.TriggerInstantWake("test_reset_cache")
	if _, ok := GetOrCreateUTLSSessionCache("v305_other_2").Get("host-b"); ok {
		t.Fatal("expected TriggerInstantWake to clear uTLS session caches")
	}
}

func TestV305Hydra16AnycastPenaltyStripingAndEmptyPollNonReset(t *testing.T) {
	t.Setenv("PIXEL_TEST_LOCAL_SANDBOX", "1")
	clearHydra16AnycastPenalties()
	defer clearHydra16AnycastPenalties()

	if got := ipPrefix16("104.16.132.229:443"); got != "104.16" {
		t.Fatalf("ipPrefix16 = %q, want 104.16", got)
	}

	RecordHydra16AnycastPenalty("104.16.132.229:443", time.Now())
	if !isHydra16AnycastPenalized("104.16.132.229:443", time.Now()) {
		t.Fatal("expected penalized Anycast IP to be flagged")
	}

	// TriggerInstantWake must NOT wipe the 3-min Anycast penalty map.
	cfg := DefaultEngineConfig()
	cfg.HTTPPort = 0
	cfg.SOCKSPort = 0
	cfg.RebuildEffectiveRules()
	mux := NewMuxManager(cfg, nil)
	defer mux.Close()
	_, _ = mux.TriggerInstantWake("test_preserve_anycast_penalty")
	if !isHydra16AnycastPenalized("104.16.132.229:443", time.Now()) {
		t.Fatal("TriggerInstantWake must preserve Anycast 3-min negative penalty map")
	}

	carrier := &Hydra16ClientCarrier{
		dialAddrs: []string{"104.16.132.229:443", "172.64.155.1:443", "104.17.24.14:443"},
	}
	w0 := carrier.pickDialAddrForWorker(0)
	w1 := carrier.pickDialAddrForWorker(1)
	if w0 == "104.16.132.229:443" || w1 == "104.16.132.229:443" {
		t.Fatalf("expected penalized /16 104.16.132.229:443 to be avoided when healthy /16s exist, got w0=%s w1=%s", w0, w1)
	}
	if ipPrefix16(w0) == ipPrefix16(w1) {
		t.Fatalf("expected workers 0 and 1 to stripe across distinct /16 Anycast prefixes, got w0=%s w1=%s", w0, w1)
	}

	// Empty 0-byte 200 OK poll must NOT reset consecutiveErrs / errWaves; text/html must increment DecoyHTMLs and penalize active POP.
	var pollMode atomic.Int32 // 0 = empty 200 OK, 1 = text/html decoy
	ts, pub := newV305MockHydra16Server(t, "v305-empty-poll-sec", func(w http.ResponseWriter, r *http.Request, hk PWP5HTTPCodecKeys, nonce [12]byte, frames [][]byte, seq *atomic.Uint64) {
		if pollMode.Load() == 1 {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("<html>challenge</html>"))
			return
		}
		w.WriteHeader(http.StatusOK)
	})
	defer ts.Close()

	addr := strings.TrimPrefix(ts.URL, "https://")
	hRes, err := DialHydra16(context.Background(), Hydra16ClientConfig{
		Address:          addr,
		SNI:              "ws.pixelstore.space",
		HostHeader:       "ws.pixelstore.space",
		AnycastIPs:       []string{"127.0.0.1"},
		UUID:             "550e8400-e29b-41d4-a716-446655440306",
		HWID:             "hwid-v305-empty",
		EdgeSecret:       "v305-empty-poll-sec",
		ServerStaticPub:  pub,
		InsecureTestOnly: true,
		DisablePreDial:   true,
		Workers:          1,
	})
	if err != nil {
		t.Fatalf("DialHydra16: %v", err)
	}
	hc := hRes.Carrier
	defer hc.Close()

	startReqs := hc.Stats().Requests
	hc.consecutiveErrs.Store(3)
	hc.errWaves.Store(2)
	prevSuccess := time.Now().Add(-20 * time.Second).UnixNano()
	hc.lastSuccessNano.Store(prevSuccess)

	// Wait until worker executes at least two additional empty-body exchanges after storing error state.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if hc.Stats().Requests >= startReqs+2 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if hc.Stats().Requests < startReqs+1 {
		t.Fatal("expected worker to complete empty-body polls")
	}
	if hc.consecutiveErrs.Load() != 3 || hc.errWaves.Load() != 2 || hc.lastSuccessNano.Load() != prevSuccess {
		t.Fatalf("empty 0-byte poll wrongly reset error state: errs=%d waves=%d lastSuccessChanged=%v",
			hc.consecutiveErrs.Load(), hc.errWaves.Load(), hc.lastSuccessNano.Load() != prevSuccess)
	}

	pollMode.Store(1)
	deadline = time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if hc.Stats().DecoyHTMLs > 0 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if hc.Stats().DecoyHTMLs == 0 {
		t.Fatal("expected text/html response to increment Hydra16Stats.DecoyHTMLs")
	}
}

func TestV305WatchdogFirstSentAtAndHoLIsolation(t *testing.T) {
	t.Setenv("PIXEL_TEST_LOCAL_SANDBOX", "1")

	re := newPWP5Reliability(false, PWP5DefaultClientReplayBytes)
	t0 := time.Now().Add(-15 * time.Second)
	f := re.PrepareOutbound(PWP5Frame{Type: PWP5FrameData, StreamID: 1, Payload: []byte("probe")}, t0)
	_ = re.CollectDueRetransmissions(t0.Add(2 * time.Second))
	_ = re.CollectDueRetransmissions(t0.Add(6 * time.Second))
	re.mu.Lock()
	entry := re.unacked[f.ReliableSeq]
	re.mu.Unlock()
	if entry == nil || !entry.firstSentAt.Equal(t0) {
		t.Fatalf("expected firstSentAt=%v preserved across retransmits, got %+v", t0, entry)
	}
	now := time.Now()
	if age := re.OldestUnackedAge(now); age < 14*time.Second {
		t.Fatalf("expected OldestUnackedAge >= 14s, got %v", age)
	}
	if m := re.Metrics(); m.OldestUnackedAgeMs < 14000 || m.Retransmits < 1 {
		t.Fatalf("expected reliability metrics OldestUnackedAgeMs>=14000 & Retransmits>=1, got %+v", m)
	}

	// OutOfOrder gap tracking
	_, _, _, _ = re.OnReceiveAt(PWP5Frame{
		Type:        PWP5FrameData,
		Flags:       PWP5FlagReliable,
		StreamID:    1,
		ReliableSeq: 2, // seq 1 missing
		Payload:     []byte("ooo"),
	}, now.Add(-11*time.Second))
	if re.OutOfOrderLen() != 1 || re.OutOfOrderGapAge(now) < 10*time.Second {
		t.Fatalf("expected OutOfOrderLen=1 and gap>=10s, got len=%d age=%v", re.OutOfOrderLen(), re.OutOfOrderGapAge(now))
	}
	if m := re.Metrics(); m.RxOutOfOrderLen != 1 || m.OutOfOrderGapAgeMs < 10000 {
		t.Fatalf("expected OOO metrics len=1 age>=10000ms, got %+v", m)
	}

	// Proactive watchdog triggers migration on unacked > 12s even when lastRx is fresh (<25s).
	cfg := DefaultEngineConfig()
	cfg.HTTPPort = 0
	cfg.SOCKSPort = 0
	cfg.Nodes = nil
	cfg.ActiveNode = NodeConfig{}
	cfg.RebuildEffectiveRules()
	mux := NewMuxManager(cfg, nil)
	defer mux.Close()

	c := newV305HydraProbeCarrier()
	sess := NewPWP5Session(context.Background(), c, PWP5SessionConfig{
		SessionID:      5052,
		MaxReplayBytes: PWP5DefaultClientReplayBytes,
		MaxQueueBytes:  PWP5DefaultClientQueueBytes,
	})
	defer sess.Close()
	if _, oErr := sess.OpenStream(context.Background(), "api.openai.com:443", nil); oErr != nil {
		t.Fatalf("OpenStream(sess): %v", oErr)
	}
	_ = sess.reliability.PrepareOutbound(PWP5Frame{Type: PWP5FrameData, StreamID: 1, Payload: []byte("stall")}, now.Add(-14*time.Second))
	sess.lastRxNano.Store(now.UnixNano()) // Pong just arrived -> lastRx is 0s old!
	mux.pwp5Mu.Lock()
	mux.pwp5Sess = sess
	mux.pwp5Label = "mock-ai"
	mux.pwp5Mu.Unlock()

	mux.checkPWP5SessionWatchdog(sess, "ai", false, now)
	deadline := time.Now().Add(1 * time.Second)
	for time.Now().Before(deadline) {
		if sess.Closed() {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if !sess.Closed() {
		t.Fatal("expected checkPWP5SessionWatchdog to trigger migration and close stalled session despite fresh lastRx")
	}

	// Stream carrier (>20s without RX) sends Ping and triggers migration if no RX arrives within grace window.
	streamCarrier := newV305HydraProbeCarrier()
	streamReliable := &v305ReliableStreamCarrier{v305HydraProbeCarrier: streamCarrier}
	streamSess := NewPWP5Session(context.Background(), streamReliable, PWP5SessionConfig{
		SessionID:      5059,
		MaxReplayBytes: PWP5DefaultClientReplayBytes,
		MaxQueueBytes:  PWP5DefaultClientQueueBytes,
	})
	defer streamSess.Close()
	if _, oErr := streamSess.OpenStream(context.Background(), "api.openai.com:443", nil); oErr != nil {
		t.Fatalf("OpenStream(streamSess): %v", oErr)
	}
	// Wait for 0-RTT OpenStream's SynAck to land in rxLoop before backdating lastRxNano.
	ackWait := time.Now().Add(1 * time.Second)
	for time.Now().Before(ackWait) {
		if _, rxB, _, _ := streamSess.Stats(); rxB >= 34 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	nowStream := time.Now()
	streamSess.lastRxNano.Store(nowStream.Add(-22 * time.Second).UnixNano())
	mux2 := NewMuxManager(cfg, nil)
	defer mux2.Close()
	mux2.pwp5Mu.Lock()
	mux2.pwp5StreamPingGrace = 120 * time.Millisecond
	mux2.pwp5Sess = streamSess
	mux2.pwp5Label = "AT (phantom-tls)"
	mux2.pwp5Mu.Unlock()
	mux2.checkPWP5SessionWatchdog(streamSess, "ai", false, nowStream)
	pingDeadline := time.Now().Add(1 * time.Second)
	for time.Now().Before(pingDeadline) && !streamSess.Closed() {
		time.Sleep(15 * time.Millisecond)
	}
	if !streamSess.Closed() {
		txB, rxB, lRx, _ := streamSess.Stats()
		streamCarrier.mu.Lock()
		nSent := len(streamCarrier.sent)
		streamCarrier.mu.Unlock()
		t.Fatalf("expected stream carrier with active stream & no RX after Ping grace to trigger migration/close (activeStreams=%d lastRxAge=%v txB=%d rxB=%d sentFrames=%d pingActive=%v migrating=%v)",
			streamSess.ActiveStreamCount(), time.Since(lRx), txB, rxB, nSent, streamSess.pingWatchdogActive.Load(), mux2.pwp5Migrating.Load())
	}
	streamCarrier.mu.Lock()
	var sawPing bool
	for _, raw := range streamCarrier.sent {
		if f, uErr := UnmarshalPWP5Frame(raw); uErr == nil && f.Type == PWP5FramePing {
			sawPing = true
			break
		}
	}
	streamCarrier.mu.Unlock()
	if !sawPing {
		t.Fatal("expected stream carrier watchdog to send Ping before closing")
	}

	// HoL isolation: bulk web domains infer "media" while AI & Telegram stay prioritized ("ai"/"telegram"),
	// and bulk traffic uses pwp5BulkSess while AI/Telegram use pwp5Sess.
	matcher := NewDomainRuleMatcher(cfg)
	if got := matcher.inferRole("example.com"); got != "media" {
		t.Fatalf("inferRole(example.com) = %q, want media", got)
	}
	if got := matcher.inferRole("cdn.jsdelivr.net"); got != "media" {
		t.Fatalf("inferRole(cdn.jsdelivr.net) = %q, want media", got)
	}
	if got := matcher.inferRole("aistudio.google.com"); got != "ai" {
		t.Fatalf("inferRole(aistudio.google.com) = %q, want ai", got)
	}
	if got := matcher.inferRole("api.telegram.org"); got != "ai" {
		t.Fatalf("inferRole(api.telegram.org) = %q, want ai (high-priority slot)", got)
	}
	holCfg := DefaultEngineConfig()
	holCfg.HTTPPort = 0
	holCfg.SOCKSPort = 0
	holCfg.ActiveNode = NodeConfig{Name: "AT", Host: "45.88.183.168", Port: 443, Secret: "sec-hol", PWP5: true}
	holCfg.Nodes = []NodeConfig{holCfg.ActiveNode}
	holCfg.RebuildEffectiveRules()
	holMux := NewMuxManager(holCfg, nil)
	defer holMux.Close()
	aiSlotCarrier := newV305HydraProbeCarrier()
	bulkSlotCarrier := newV305HydraProbeCarrier()
	aiSlotSess := NewPWP5Session(context.Background(), aiSlotCarrier, PWP5SessionConfig{
		SessionID: 5061, MaxReplayBytes: PWP5DefaultClientReplayBytes, MaxQueueBytes: PWP5DefaultClientQueueBytes,
	})
	bulkSlotSess := NewPWP5Session(context.Background(), bulkSlotCarrier, PWP5SessionConfig{
		SessionID: 5062, MaxReplayBytes: PWP5DefaultClientReplayBytes, MaxQueueBytes: PWP5DefaultClientQueueBytes,
	})
	defer aiSlotSess.Close()
	defer bulkSlotSess.Close()
	holMux.pwp5Mu.Lock()
	holMux.pwp5Sess = aiSlotSess
	holMux.pwp5Label = "AI-Slot"
	holMux.pwp5BulkSess = bulkSlotSess
	holMux.pwp5BulkLabel = "Bulk-Slot"
	holMux.pwp5Mu.Unlock()
	if stBulk, labelBulk, bErr, ok := holMux.openPWP5StreamIfEnabled(context.Background(), "media", "example.com", 443, nil, true); bErr != nil || !ok || labelBulk != "Bulk-Slot" {
		t.Fatalf("expected media/bulk to use Bulk-Slot, got ok=%v label=%q err=%v", ok, labelBulk, bErr)
	} else {
		defer stBulk.Close()
	}
	if stAI, labelAI, aErr, ok := holMux.openPWP5StreamIfEnabled(context.Background(), "ai", "api.openai.com", 443, nil, true); aErr != nil || !ok || labelAI != "AI-Slot" {
		t.Fatalf("expected AI to use AI-Slot, got ok=%v label=%q err=%v", ok, labelAI, aErr)
	} else {
		defer stAI.Close()
	}
	if !waitCarrierTarget(aiSlotCarrier, "api.openai.com", time.Second) {
		t.Fatalf("AI carrier did not carry api.openai.com:443")
	}
	if !waitCarrierTarget(bulkSlotCarrier, "example.com", time.Second) {
		t.Fatalf("Bulk carrier did not carry example.com:443")
	}
}

func waitCarrierTarget(c *v305HydraProbeCarrier, substr string, timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		c.mu.Lock()
		for _, raw := range c.sent {
			if f, err := UnmarshalPWP5Frame(raw); err == nil && f.Type == PWP5FrameSyn && strings.Contains(string(f.Payload), substr) {
				c.mu.Unlock()
				return true
			}
		}
		c.mu.Unlock()
		time.Sleep(10 * time.Millisecond)
	}
	return false
}

type v305ReliableStreamCarrier struct {
	*v305HydraProbeCarrier
}

func (c *v305ReliableStreamCarrier) IsReliableStream() bool { return true }
func (c *v305ReliableStreamCarrier) Name() string           { return "phantom-tls" }

func TestV305PhantomTLSGateNegCacheAndMigrationOrder(t *testing.T) {
	t.Setenv("PIXEL_TEST_LOCAL_SANDBOX", "1")

	// 1. Verify Phantom-TLS PQ attempt 0 uses an independent ~2.5s timeout inside an 8s parent context.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer ln.Close()

	var connTimes []time.Time
	var ctMu sync.Mutex
	var acceptWG sync.WaitGroup
	acceptWG.Add(2)
	go func() {
		for i := 0; i < 2; i++ {
			conn, aErr := ln.Accept()
			if aErr != nil {
				return
			}
			ctMu.Lock()
			connTimes = append(connTimes, time.Now())
			ctMu.Unlock()
			idx := i
			go func(c net.Conn, attempt int) {
				defer acceptWG.Done()
				defer c.Close()
				if attempt == 0 {
					time.Sleep(3200 * time.Millisecond) // silent PQ blackhole
					return
				}
			}(conn, idx)
		}
	}()

	_, pub := generatePWP5ServerKeypairForTest(t)
	dCtx, dCancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer dCancel()
	_, _ = DialPhantomTLS(dCtx, PhantomTLSClientConfig{
		Address:            ln.Addr().String(),
		DonorSNI:           "localhost",
		InsecureSkipVerify: true,
		EdgeSecret:         "v305-pt-sec",
		ServerStaticPub:    pub,
		UUID:               "550e8400-e29b-41d4-a716-446655440307",
		HWID:               "hwid-pt",
	})
	acceptWG.Wait()
	ctMu.Lock()
	if len(connTimes) < 2 {
		ctMu.Unlock()
		t.Fatalf("expected 2 dial attempts (PQ + non-PQ fallback), got %d", len(connTimes))
	}
	gap := connTimes[1].Sub(connTimes[0])
	ctMu.Unlock()
	if gap < 2000*time.Millisecond || gap > 4500*time.Millisecond {
		t.Fatalf("expected non-PQ retry around ~2.5s independent timeout inside 8s dCtx, got gap=%v", gap)
	}

	// 2. Phantom-TLS 10-min negative cache + snapshot listing + clamped direct fallback flag.
	cfg := DefaultEngineConfig()
	cfg.HTTPPort = 0
	cfg.SOCKSPort = 0
	cfg.Nodes = []NodeConfig{
		{Name: "Direct-AT", Host: "45.88.183.168", Port: 443, SNI: "dl.google.com", Secret: "sec-at"},
		{Name: "CF-WS", Host: "ws.pixelstore.space", Port: 443, SNI: "ws.pixelstore.space", Secret: "sec-cf"},
	}
	cfg.ActiveNode = cfg.Nodes[0]
	cfg.RebuildEffectiveRules()

	mux := NewMuxManager(cfg, nil)
	defer mux.Close()
	if !mux.hasDirectNonCFNode() {
		t.Fatal("expected hasDirectNonCFNode()=true when non-CF node exists")
	}

	netFP := mux.currentNetFingerprint()
	mux.recordPhantomNegCache(netFP, "pt-at-443")
	if !mux.isPhantomNegCached(netFP, "pt-at-443") {
		t.Fatal("expected isPhantomNegCached=true after recording")
	}
	if ids := mux.activePhantomNegCachedIDs(netFP); len(ids) != 1 || ids[0] != "pt-at-443" {
		t.Fatalf("unexpected activePhantomNegCachedIDs: %v", ids)
	}
	mux.clearPhantomNegCache()
	if mux.isPhantomNegCached(netFP, "pt-at-443") {
		t.Fatal("expected clearPhantomNegCache to remove negative cache entries")
	}

	// 3. Port 25443 skipped for Direct Hydra-16 fallback while Direct non-25443 Hydra-16 wins before CF fallback.
	var cfCalls atomic.Int32
	tsDirect, pubDirect := newV305MockHydra16Server(t, "v305-mig-sec", func(w http.ResponseWriter, r *http.Request, hk PWP5HTTPCodecKeys, nonce [12]byte, frames [][]byte, seq *atomic.Uint64) {
		respBody, _, _ := SealPWP5HTTPBody(hk.S2CHeaderMaskKey, hk.S2CDataKey, nonce, seq, nil, 4096)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(respBody)
	})
	defer tsDirect.Close()
	tsCF, _ := newV305MockHydra16Server(t, "v305-mig-sec", func(w http.ResponseWriter, r *http.Request, hk PWP5HTTPCodecKeys, nonce [12]byte, frames [][]byte, seq *atomic.Uint64) {
		cfCalls.Add(1)
		w.WriteHeader(http.StatusOK)
	})
	defer tsCF.Close()

	_, dirPortStr, _ := net.SplitHostPort(strings.TrimPrefix(tsDirect.URL, "https://"))
	dirPort, _ := strconv.Atoi(dirPortStr)
	_, cfPortStr, _ := net.SplitHostPort(strings.TrimPrefix(tsCF.URL, "https://"))
	cfPort, _ := strconv.Atoi(cfPortStr)

	var dialedAddrs []string
	var daMu sync.Mutex
	migCfg := DefaultEngineConfig()
	migCfg.HTTPPort = 0
	migCfg.SOCKSPort = 0
	migCfg.ClientUUID = "550e8400-e29b-41d4-a716-446655440308"
	migCfg.DeviceHWID = "hwid-mig"
	migCfg.Nodes = []NodeConfig{
		{Name: "FailedNode", Host: "127.0.0.1", Port: 25443, SNI: "localhost", Secret: "v305-mig-sec", PWP5: true},
		{Name: "DirectHydraOK", Host: "127.0.0.1", Port: dirPort, SNI: "localhost", Secret: "v305-mig-sec", PWP5: true, Hydra16: "/api/v5/c/sync"},
		{Name: "Cloudflare-CDN-WS", Host: "ws.pixelstore.space", Port: cfPort, SNI: "ws.pixelstore.space", Secret: "v305-mig-sec", PWP5: true, Hydra16: "/api/v5/c/sync"},
	}
	migCfg.ActiveNode = migCfg.Nodes[0]
	migCfg.V5Transports = []V5TransportEntry{
		{ID: "h16-direct", Carrier: "hydra-16", Endpoint: fmt.Sprintf("127.0.0.1:%d", dirPort), SNI: "localhost", Pub: base64.StdEncoding.EncodeToString(pubDirect[:])},
	}
	migCfg.RebuildEffectiveRules()

	migMux := NewMuxManager(migCfg, nil)
	migMux.SetDialControlProvider(func() func(network, address string, c syscall.RawConn) error {
		return func(_, addr string, _ syscall.RawConn) error {
			daMu.Lock()
			dialedAddrs = append(dialedAddrs, addr)
			daMu.Unlock()
			return nil
		}
	})
	migMux.mu.Lock()
	migMux.insecureTest = true
	migMux.mu.Unlock()
	oldCarrier := newV305HydraProbeCarrier()
	oldSess := NewPWP5Session(context.Background(), oldCarrier, PWP5SessionConfig{
		SessionID:      5053,
		ResumeTicket:   bytes.Repeat([]byte{0x42}, PWP5ResumeTicketWireLen),
		MaxReplayBytes: PWP5DefaultClientReplayBytes,
		MaxQueueBytes:  PWP5DefaultClientQueueBytes,
	})
	migMux.pwp5Mu.Lock()
	migMux.pwp5Sess = oldSess
	migMux.pwp5Label = "FailedNode"
	migMux.pwp5Mu.Unlock()
	defer migMux.Close()

	migMux.migratePWP5SessionForSlot(oldSess, oldCarrier, "ai", false, errors.New("simulated_fail"))
	newSess, newLabel := migMux.ActivePWP5Session()
	if newSess == nil || newSess.Closed() || !strings.Contains(newLabel, "DirectHydraOK") {
		t.Fatalf("expected zero-drop migration onto DirectHydraOK before CF, got sess=%v closed=%v label=%q",
			newSess != nil, newSess != nil && newSess.Closed(), newLabel)
	}
	if migMux.failoverCount.Load() < 1 {
		t.Fatalf("expected failoverCount >= 1 after migration, got %d", migMux.failoverCount.Load())
	}
	if cfCalls.Load() != 0 {
		t.Fatalf("expected Cloudflare-CDN-WS NOT to be called when DirectHydraOK succeeded, got cfCalls=%d", cfCalls.Load())
	}
	daMu.Lock()
	for _, a := range dialedAddrs {
		if strings.HasSuffix(a, ":25443") {
			daMu.Unlock()
			t.Fatalf("expected port 25443 to be skipped during Hydra-16 fallback, saw dial to %s", a)
		}
	}
	daMu.Unlock()
}

func TestV305ConfigV5TransportsUpgradeAndDiagMatrixAPI(t *testing.T) {
	t.Setenv("PIXEL_TEST_LOCAL_SANDBOX", "1")

	if EngineVersion != "3.0.6" {
		t.Fatalf("EngineVersion = %q, want 3.0.6", EngineVersion)
	}

	// 1. active_config.json v5_transports parsing via LoadConfigBytes.
	rawCfg := `{
		"http_port": 0,
		"socks_port": 0,
		"client_uuid": "550e8400-e29b-41d4-a716-446655440309",
		"active_node": {"name": "AT", "host": "45.88.183.168", "port": 443, "sni": "dl.google.com", "secret": "s1", "pwp5": true},
		"v5_transports": [
			{"id": "pt-at", "carrier": "phantom-tls", "endpoint": "45.88.183.168:443", "sni": "dl.google.com", "pub": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", "roles": ["ai", "telegram"]}
		]
	}`
	parsedCfg, err := LoadConfigBytes([]byte(rawCfg))
	if err != nil {
		t.Fatalf("LoadConfigBytes: %v", err)
	}
	parsedCfg.HTTPPort = 0
	parsedCfg.SOCKSPort = 0
	if len(parsedCfg.V5Transports) != 1 || parsedCfg.V5Transports[0].Carrier != "phantom-tls" || parsedCfg.V5Transports[0].Endpoint != "45.88.183.168:443" {
		t.Fatalf("v5_transports not parsed cleanly by LoadConfigBytes: %+v", parsedCfg.V5Transports)
	}

	// 2. LocalProxyServer /__pixelcore/v4/status, /__pixelcore/telemetry pwp5_diag contract,
	//    /__pixelcore/v4/diag-matrix auth + JSON contract, and UpdateManifestDoc upgrade trigger.
	mux := NewMuxManager(parsedCfg, nil)
	defer mux.Close()

	aiCarrier := newV305HydraProbeCarrier()
	aiSess := NewPWP5Session(context.Background(), aiCarrier, PWP5SessionConfig{
		SessionID:      5054,
		MaxReplayBytes: PWP5DefaultClientReplayBytes,
		MaxQueueBytes:  PWP5DefaultClientQueueBytes,
	})
	defer aiSess.Close()
	mux.pwp5Mu.Lock()
	mux.pwp5Sess = aiSess
	mux.pwp5Label = "AT (hydra-16)"
	mux.pwp5Mu.Unlock()
	mux.recordPhantomNegCache(mux.currentNetFingerprint(), "pt-se-443")

	srv := NewLocalProxyServer(LocalProxyOptions{
		Config:     parsedCfg,
		Mux:        mux,
		LocalToken: "v305-diag-token",
	})
	srv.mu.Lock()
	srv.diagMatrixHook = func(_ context.Context) DiagMatrixReport {
		return DiagMatrixReport{
			DurationMs:     42,
			Classification: "CF_ONLY_16KB",
			SummaryRU:      "Тестовый отчёт матрицы",
			Probes: []DiagMatrixProbe{
				{Target: "Direct-AT (45.88.183.168:443)", TCPMs: 35, TLSOK: true, PhantomOK: true, Probe36KB: true, Hydra4KBMs: 0, Detail: "phantom_36kb_ok"},
				{Target: "Standby-SE (185.103.103.162:443)", TCPMs: 41, TLSOK: true, PhantomOK: false, Probe36KB: true, Hydra4KBMs: 0, Detail: "direct_36kb_ok"},
				{Target: "Cloudflare (ws.pixelstore.space)", TCPMs: 28, TLSOK: true, PhantomOK: false, Probe36KB: false, Hydra4KBMs: 112, Detail: "ws_36kb_fail; hydra_4kb_ok"},
			},
		}
	}
	srv.mu.Unlock()
	if err := srv.Start(); err != nil {
		t.Fatalf("LocalProxyServer.Start: %v", err)
	}
	defer srv.Close()

	baseURL := "http://" + srv.HTTPAddr()
	client := &http.Client{Timeout: 3 * time.Second}

	requiredDiagKeys := []string{
		"carrier", "node", "hydra_active_ip", "hydra_reqs", "hydra_body_stalls",
		"hydra_decoy_html", "hydra_tls_handshakes", "hydra_tls_resumptions",
		"hydra_budget", "hydra_tx_queue_bytes", "rx_ooo_len", "rx_ooo_gap_ms",
		"oldest_unacked_ms", "retransmits", "ai_streams", "bulk_streams",
		"dpi_trace", "phantom_neg_cached",
	}
	for _, ep := range []string{"/__pixelcore/v4/status", "/__pixelcore/telemetry"} {
		req, _ := http.NewRequest(http.MethodGet, baseURL+ep, nil)
		req.Header.Set("X-Pixel-Local-Token", "v305-diag-token")
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("GET %s: %v", ep, err)
		}
		var doc map[string]any
		decErr := json.NewDecoder(resp.Body).Decode(&doc)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK || decErr != nil {
			t.Fatalf("%s status=%d err=%v", ep, resp.StatusCode, decErr)
		}
		pwp5Diag, ok := doc["pwp5_diag"].(map[string]any)
		if !ok {
			t.Fatalf("%s missing pwp5_diag object: %v", ep, doc)
		}
		for _, k := range requiredDiagKeys {
			if _, exists := pwp5Diag[k]; !exists {
				t.Fatalf("%s pwp5_diag missing exact key %q", ep, k)
			}
		}
	}

	// Unauthenticated diag-matrix returns 401; authenticated returns 200 with exact schema.
	unauthResp, err := client.Get(baseURL + "/__pixelcore/v4/diag-matrix")
	if err != nil {
		t.Fatalf("unauth GET diag-matrix: %v", err)
	}
	_ = unauthResp.Body.Close()
	if unauthResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 on unauthenticated diag-matrix, got %d", unauthResp.StatusCode)
	}

	dmReq, _ := http.NewRequest(http.MethodGet, baseURL+"/__pixelcore/v4/diag-matrix", nil)
	dmReq.Header.Set("X-Pixel-Local-Token", "v305-diag-token")
	dmResp, err := client.Do(dmReq)
	if err != nil {
		t.Fatalf("auth GET diag-matrix: %v", err)
	}
	var dmDoc map[string]any
	dmErr := json.NewDecoder(dmResp.Body).Decode(&dmDoc)
	_ = dmResp.Body.Close()
	if dmResp.StatusCode != http.StatusOK || dmErr != nil {
		t.Fatalf("diag-matrix status=%d err=%v", dmResp.StatusCode, dmErr)
	}
	for _, topKey := range []string{"duration_ms", "classification", "summary_ru", "probes"} {
		if _, ok := dmDoc[topKey]; !ok {
			t.Fatalf("diag-matrix missing key %q", topKey)
		}
	}
	probesList, ok := dmDoc["probes"].([]any)
	if !ok || len(probesList) != 3 {
		t.Fatalf("diag-matrix probes want len=3, got %v", dmDoc["probes"])
	}
	firstProbe, ok := probesList[0].(map[string]any)
	if !ok {
		t.Fatalf("diag-matrix probe[0] not object: %T", probesList[0])
	}
	for _, pk := range []string{"target", "tcp_ms", "tls_ok", "phantom_ok", "probe36kb", "hydra4kb_ms", "detail"} {
		if _, exists := firstProbe[pk]; !exists {
			t.Fatalf("diag-matrix probe missing key %q", pk)
		}
	}

	// 3. classifyDiagMatrix covers all 6 classifications cleanly.
	cases := []struct {
		name   string
		probes []DiagMatrixProbe
		want   string
	}{
		{
			name: "HEALTHY",
			probes: []DiagMatrixProbe{
				{Target: "Direct-AT (45.88.183.168:443)", TCPMs: 30, TLSOK: true, PhantomOK: true, Probe36KB: true},
				{Target: "Cloudflare (ws.pixelstore.space)", TCPMs: 25, TLSOK: true, Probe36KB: true, Hydra4KBMs: 80},
			},
			want: "HEALTHY",
		},
		{
			name: "CF_ONLY_16KB",
			probes: []DiagMatrixProbe{
				{Target: "Direct-AT (45.88.183.168:443)", TCPMs: 30, TLSOK: true, PhantomOK: true, Probe36KB: true},
				{Target: "Cloudflare (ws.pixelstore.space)", TCPMs: 25, TLSOK: true, Probe36KB: false, Hydra4KBMs: 90},
			},
			want: "CF_ONLY_16KB",
		},
		{
			name: "SNI_ONLY_BLOCK",
			probes: []DiagMatrixProbe{
				{Target: "Direct-AT (45.88.183.168:443)", TCPMs: 30, TLSOK: false},
				{Target: "Cloudflare (ws.pixelstore.space)", TCPMs: 25, TLSOK: false},
			},
			want: "SNI_ONLY_BLOCK",
		},
		{
			name: "FOREIGN_ASN_16KB",
			probes: []DiagMatrixProbe{
				{Target: "Direct-AT (45.88.183.168:443)", TCPMs: 30, TLSOK: true, Probe36KB: false},
				{Target: "Cloudflare (ws.pixelstore.space)", TCPMs: 25, TLSOK: true, Probe36KB: false, Hydra4KBMs: 95},
			},
			want: "FOREIGN_ASN_16KB",
		},
		{
			name: "HYDRA_STALL",
			probes: []DiagMatrixProbe{
				{Target: "Direct-AT (45.88.183.168:443)", TCPMs: 30, TLSOK: true, Probe36KB: false},
				{Target: "Cloudflare (ws.pixelstore.space)", TCPMs: 25, TLSOK: true, Probe36KB: false, Hydra4KBMs: 0},
			},
			want: "HYDRA_STALL",
		},
		{
			name: "UNKNOWN",
			probes: []DiagMatrixProbe{
				{Target: "Direct-AT (45.88.183.168:443)", TCPMs: 0},
				{Target: "Cloudflare (ws.pixelstore.space)", TCPMs: 0},
			},
			want: "UNKNOWN",
		},
	}
	for _, tc := range cases {
		got, summary := classifyDiagMatrix(tc.probes)
		if got != tc.want || summary == "" {
			t.Fatalf("classifyDiagMatrix(%s) = (%q, %q), want %q", tc.name, got, summary, tc.want)
		}
	}

	// 4. Standalone offline diag-matrix completes fast under sandbox and returns 3 probes.
	offlineRep := runDiagMatrixStandalone(context.Background(), parsedCfg, nil, nil, true, nil)
	if len(offlineRep.Probes) != 3 || offlineRep.Classification == "" || offlineRep.SummaryRU == "" {
		t.Fatalf("unexpected standalone sandbox diag-matrix report: %+v", offlineRep)
	}

	// 5. UpdateManifestDoc when running on Hydra-16 leaves existing Hydra-16 intact if Phantom-TLS upgrade probe fails offline.
	baseNoV5, err := LoadConfigBytes([]byte(`{
		"http_port": 0, "socks_port": 0,
		"active_node": {"name": "AT", "host": "45.88.183.168", "port": 443, "secret": "s1", "pwp5": true}
	}`))
	if err != nil {
		t.Fatalf("LoadConfigBytes(baseNoV5): %v", err)
	}
	baseNoV5.HTTPPort = 0
	baseNoV5.SOCKSPort = 0
	muxUp := NewMuxManager(baseNoV5, nil)
	defer muxUp.Close()
	upCarrier := newV305HydraProbeCarrier()
	upSess := NewPWP5Session(context.Background(), upCarrier, PWP5SessionConfig{
		SessionID: 5055, MaxReplayBytes: PWP5DefaultClientReplayBytes, MaxQueueBytes: PWP5DefaultClientQueueBytes,
	})
	defer upSess.Close()
	muxUp.pwp5Mu.Lock()
	muxUp.pwp5Sess = upSess
	muxUp.pwp5Label = "AT (hydra-16)"
	muxUp.pwp5Mu.Unlock()
	srvUp := NewLocalProxyServer(LocalProxyOptions{Config: baseNoV5, Mux: muxUp, LocalToken: "v305-up-tok"})
	_ = srvUp.UpdateManifestDoc(&ManifestDocument{
		Ver: 99,
		Nodes: []NodeConfig{
			{Name: "AT", Host: "45.88.183.168", Port: 443, Secret: "s1", PWP5: true},
		},
		V5Transports: []V5TransportEntry{
			{ID: "pt-at-new", Carrier: "phantom-tls", Endpoint: "45.88.183.168:443", SNI: "dl.google.com", Pub: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="},
		},
	}, "test")
	time.Sleep(80 * time.Millisecond)
	if upSess.Closed() {
		t.Fatal("expected working Hydra-16 session to stay open when offline Phantom-TLS upgrade probe fails")
	}
}

func TestV306Hydra16AntiRetransmitStormAndDiagMatrixDeadline(t *testing.T) {
	t.Setenv("PIXEL_TEST_LOCAL_SANDBOX", "1")

	if Hydra16ClientMaxTxQueueBytes != 6*1024 {
		t.Fatalf("Hydra16ClientMaxTxQueueBytes = %d, want %d", Hydra16ClientMaxTxQueueBytes, 6*1024)
	}

	re := newPWP5Reliability(false, PWP5DefaultClientReplayBytes)
	re.SetUnreliableCarrier(true)
	t0 := time.Now()
	for i := 0; i < 6; i++ {
		_ = re.PrepareOutbound(PWP5Frame{Type: PWP5FrameData, StreamID: 1, Payload: []byte("h16")}, t0)
	}

	if due := re.CollectDueRetransmissionsLimited(t0.Add(600*time.Millisecond), 4); len(due) != 0 {
		t.Fatalf("expected zero sub-second retransmits on unreliable carrier at 600ms, got %d", len(due))
	}

	re.mu.Lock()
	re.updateRTTLocked(100 * time.Millisecond)
	rtoAfterFastSample := re.rto
	re.mu.Unlock()
	if rtoAfterFastSample < 1200*time.Millisecond {
		t.Fatalf("expected unreliable carrier minRTO >= 1200ms after fast RTT sample, got %v", rtoAfterFastSample)
	}

	// Simulate fast-retransmit guard: 500ms < 800ms must NOT mark frames for fast retransmit.
	reFast := newPWP5Reliability(false, PWP5DefaultClientReplayBytes)
	reFast.SetUnreliableCarrier(true)
	var seqs []uint64
	for i := 0; i < 10; i++ {
		f := reFast.PrepareOutbound(PWP5Frame{Type: PWP5FrameData, StreamID: 1, Payload: []byte("f")}, t0)
		seqs = append(seqs, f.ReliableSeq)
	}
	// ACK seq 10 via SACK (ackBase=0, bit 9=seq 10) at +500ms -> gap >= 8 but age < 800ms.
	_, _, _ = reFast.ProcessPeerAckAt(0, uint64(1)<<(seqs[9]-1), t0.Add(500*time.Millisecond))
	if dueFast500 := reFast.CollectDueRetransmissionsLimited(t0.Add(500*time.Millisecond), 4); len(dueFast500) != 0 {
		t.Fatalf("expected fastRetransMinAge 800ms to block premature retransmit at 500ms, got %d", len(dueFast500))
	}

	// CollectDueRetransmissionsLimited caps at 4 and must NOT inflate retransCnt on unemitted frames.
	due4 := re.CollectDueRetransmissionsLimited(t0.Add(1600*time.Millisecond), 4)
	if len(due4) != 4 {
		t.Fatalf("expected CollectDueRetransmissionsLimited(4) to return 4 frames, got %d", len(due4))
	}
	if m := re.Metrics(); m.Retransmits != 4 {
		t.Fatalf("expected Retransmits == 4, got %d", m.Retransmits)
	}
	re.mu.Lock()
	unemittedCnt := re.unacked[6].retransCnt
	re.mu.Unlock()
	if unemittedCnt != 0 {
		t.Fatalf("expected unemitted frame #6 retransCnt == 0, got %d", unemittedCnt)
	}

	// Bounded RunDiagMatrix deadline returns promptly with 3 probes.
	dCtx, dCancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer dCancel()
	tStart := time.Now()
	rep := runDiagMatrixStandalone(dCtx, &EngineConfig{HTTPPort: 0, SOCKSPort: 0}, nil, nil, true, nil)
	if elapsed := time.Since(tStart); elapsed > 600*time.Millisecond {
		t.Fatalf("expected bounded RunDiagMatrix completion <= 600ms, took %v", elapsed)
	}
	if len(rep.Probes) != 3 {
		t.Fatalf("expected 3 diag matrix probes, got %d", len(rep.Probes))
	}
}
