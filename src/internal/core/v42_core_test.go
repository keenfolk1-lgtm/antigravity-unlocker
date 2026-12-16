package core

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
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
)

func TestOrderV5TransportsByRegionStrict_NoSubstringFalsePositive(t *testing.T) {
	transports := []V5TransportEntry{
		{ID: "ptls-nl-heise", Region: "NL", Carrier: "phantom-tls", Endpoint: "1.2.3.4:443"},
		{ID: "ptls-se-stockholm", Region: "SE", Carrier: "phantom-tls", Endpoint: "5.6.7.8:443"},
	}

	gotSE := orderV5TransportsByRegionStrict(transports, "SE", true)
	if len(gotSE) != 1 || gotSE[0].ID != "ptls-se-stockholm" {
		t.Fatalf("expected only Stockholm node for SE FailClosed, got %+v", gotSE)
	}

	// Ensure "ptls-nl-heise" NEVER matches "SE" even without Region field.
	noRegionField := []V5TransportEntry{
		{ID: "ptls-nl-heise", Carrier: "phantom-tls", Endpoint: "1.2.3.4:443"},
	}
	gotNone := orderV5TransportsByRegionStrict(noRegionField, "SE", true)
	if len(gotNone) != 0 {
		t.Fatalf("ptls-nl-heise must NOT match SE substring, got %+v", gotNone)
	}

	// RegionUnavailableError wraps ErrRegionUnavailable cleanly.
	var rErr error = &RegionUnavailableError{Region: "AT", Alternatives: []string{"NL", "SE"}}
	if !errors.Is(rErr, ErrRegionUnavailable) {
		t.Fatalf("expected errors.Is(RegionUnavailableError, ErrRegionUnavailable)")
	}
}

func TestHydra16SealAndBuildReqSinglePassAndPrependTX(t *testing.T) {
	sec := sha256.Sum256([]byte("test-edge-secret"))
	keys, err := DerivePWP5HTTPKeys(sec[:], make([]byte, 16))
	if err != nil {
		t.Fatalf("DerivePWP5HTTPKeys: %v", err)
	}
	c := &Hydra16ClientCarrier{
		keys: keys,
	}

	// Build a payload > 1536B so /sync triggers TSPU S2C clamp <= 3072.
	payload := make([]byte, 1800)
	for i := range payload {
		payload[i] = byte(i)
	}
	f1, err := (PWP5Frame{Type: PWP5FrameData, StreamID: 1, Payload: payload}).Marshal()
	if err != nil {
		t.Fatalf("marshal frame: %v", err)
	}
	f2, err := (PWP5Frame{Type: PWP5FrameData, StreamID: 2, Payload: make([]byte, 2200)}).Marshal()
	if err != nil {
		t.Fatalf("marshal frame 2: %v", err)
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	req, _, used, err := c.sealAndBuildReq(context.Background(), srv.URL, hydra16OpSync, 8192, [][]byte{f1, f2}, 3000)
	if err != nil {
		t.Fatalf("sealAndBuildReq: %v", err)
	}
	if req == nil {
		t.Fatalf("expected non-nil http request")
	}
	// Single-pass AEAD sealing must advance txSeq by strictly 1 even with S2C budget clamping.
	if gotSeq := c.txSeq.Load(); gotSeq != 1 {
		t.Fatalf("expected single-pass txSeq=1, got %d", gotSeq)
	}
	if len(used) != 1 {
		t.Fatalf("expected budget 3000 to fit 1 frame and requeue remainder, got len(used)=%d", len(used))
	}

	// Test prependTX does not mutate caller slice backing array.
	orig := [][]byte{[]byte("a"), []byte("b")}
	sub := orig[:1]
	c.txQueue = [][]byte{[]byte("c")}
	c.txQueueBytes = 1
	c.prependTX(sub)
	if string(orig[1]) != "b" {
		t.Fatalf("prependTX aliased/overwrote backing array of orig[1]=%q", string(orig[1]))
	}
}

func TestPWP5ReliabilityDemandDrivenMaintenanceDelay(t *testing.T) {
	re := newPWP5Reliability(false, PWP5DefaultClientReplayBytes)
	now := time.Now()

	// Completely idle reliable and unreliable sessions must return hasWork=false (0 wakeups/sec).
	if _, work := re.NextMaintenanceDelay(now, true); work {
		t.Fatalf("expected no maintenance work when reliable & clean")
	}
	if _, work := re.NextMaintenanceDelay(now, false); work {
		t.Fatalf("expected no maintenance work when unreliable & clean")
	}

	// Receive reliable data frame -> dirty ACK triggers work immediately on reliable, or ack-delay on unreliable.
	_, _, _, _ = re.OnReceiveAt(PWP5Frame{Type: PWP5FrameData, ReliableSeq: 1}, now)
	if delay, work := re.NextMaintenanceDelay(now, true); !work || delay != 0 {
		t.Fatalf("expected immediate ACK work on dirty reliable session, got work=%v delay=%v", work, delay)
	}
	if delay, work := re.NextMaintenanceDelay(now, false); !work || delay <= 0 {
		t.Fatalf("expected delayed ACK work on dirty unreliable session, got work=%v delay=%v", work, delay)
	}
}

func TestOAuthNotifyGateAndLocalProxyBurstCooldown(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	gate := &oauthNotifyGate{
		window:  2 * time.Second,
		maxSize: 3,
		nowFn:   func() time.Time { return now },
	}
	if !gate.allow("challenges.cloudflare.com") {
		t.Fatalf("first allow for challenges.cloudflare.com must succeed")
	}
	if gate.allow("CHALLENGES.CLOUDFLARE.COM.") {
		t.Fatalf("burst duplicate within cooldown window must be suppressed")
	}
	now = now.Add(1500 * time.Millisecond)
	if gate.allow("challenges.cloudflare.com") {
		t.Fatalf("call at 1.5s (<2s) must still be suppressed")
	}
	now = now.Add(600 * time.Millisecond)
	if !gate.allow("challenges.cloudflare.com") {
		t.Fatalf("call after 2.1s (>=2s) must be allowed again")
	}

	// Verify bounded map cap evicts expired/oldest entries without unbounded growth.
	for i := 0; i < 10; i++ {
		now = now.Add(10 * time.Millisecond)
		gate.allow(fmt.Sprintf("host-%d.example.com", i))
	}
	gate.mu.Lock()
	gotLen := len(gate.seenAt)
	gate.mu.Unlock()
	if gotLen > 3 {
		t.Fatalf("expected bounded map size <= 3, got %d", gotLen)
	}

	// Verify LocalProxyServer.notifyOAuthHostSeen deduplicates burst notifications.
	var calls atomic.Int32
	done := make(chan struct{}, 2)
	srv := NewLocalProxyServer(LocalProxyOptions{
		OnOAuthHostSeen: func(host, proc string) {
			calls.Add(1)
			select {
			case done <- struct{}{}:
			default:
			}
		},
	})
	for i := 0; i < 25; i++ {
		srv.notifyOAuthHostSeen("accounts.google.com", "Antigravity.exe", nil)
	}
	// Non-OAuth host must never trigger callback.
	srv.notifyOAuthHostSeen("example.com", "Antigravity.exe", nil)
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for first OAuth callback")
	}
	time.Sleep(50 * time.Millisecond)
	if got := calls.Load(); got != 1 {
		t.Fatalf("expected exactly 1 coalesced OAuth callback during burst, got %d", got)
	}
}

func TestStrictIDELeakFilteringExcludesNodeAndCode(t *testing.T) {
	sockets := []SocketProcessInfo{
		{PID: 101, Process: "node.exe", RemoteIP: "104.18.1.1", RemotePort: 443},
		{PID: 102, Process: "Code.exe", RemoteIP: "104.18.1.2", RemotePort: 443},
		{PID: 103, Process: "Antigravity.exe", RemoteIP: "142.250.74.14", RemotePort: 443},
		{PID: 104, Process: "language_server_windows_x64.exe", RemoteIP: "34.117.59.81", RemotePort: 443},
		{PID: 105, Process: "windsurf.exe", RemoteIP: "1.1.1.1", RemotePort: 8443},
		{PID: 106, Process: "Cursor.exe", RemoteIP: "127.0.0.1", RemotePort: 443},   // loopback ignored
		{PID: 107, Process: "claude.exe", RemoteIP: "104.18.1.3", RemotePort: 8080}, // non-80/443/8443 ignored
		{PID: 108, Process: "codex.exe", RemoteIP: "104.18.1.4", RemotePort: 80},
		{PID: 109, Process: "Gemini.exe", RemoteIP: "142.250.74.20", RemotePort: 443},
	}

	legacy := filterIDELeakedSockets(sockets, 10809, 10808, ideLeakKeywords)
	if len(legacy) != 6 {
		t.Fatalf("expected legacy filter to match 6 sockets, got %d: %+v", len(legacy), legacy)
	}

	strict := filterIDELeakedSockets(sockets, 10809, 10808, strictIDELeakKeywords)
	if len(strict) != 4 {
		t.Fatalf("expected strict filter to match 4 dedicated AI/IDE sockets (excluding node/code/gemini/loopback/8080), got %d: %+v", len(strict), strict)
	}
	for _, s := range strict {
		if s.Process == "node.exe" || s.Process == "Code.exe" || s.Process == "Gemini.exe" {
			t.Fatalf("strict IDE leak filter must exclude %q", s.Process)
		}
	}
}

type stubPWP5Carrier struct {
	name       string
	unreliable bool
	sentCount  atomic.Int32
	closed     atomic.Bool
	recvCh     chan struct{}
}

func (c *stubPWP5Carrier) SendFrameRecord(ctx context.Context, plainFrame []byte) error {
	if c.closed.Load() {
		return errors.New("closed")
	}
	c.sentCount.Add(1)
	return nil
}

func (c *stubPWP5Carrier) RecvFrameRecord(ctx context.Context) ([]byte, error) {
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-c.recvCh:
		return nil, errors.New("closed")
	}
}

func (c *stubPWP5Carrier) IsReliableStream() bool { return !c.unreliable }
func (c *stubPWP5Carrier) Name() string           { return c.name }
func (c *stubPWP5Carrier) Close() error {
	if c.closed.CompareAndSwap(false, true) && c.recvCh != nil {
		close(c.recvCh)
	}
	return nil
}

func TestPWP5SessionSwitchCarrierRejectedWhenDraining(t *testing.T) {
	c1 := &stubPWP5Carrier{name: "c1", recvCh: make(chan struct{})}
	c2 := &stubPWP5Carrier{name: "c2", recvCh: make(chan struct{})}
	sess := NewPWP5Session(context.Background(), c1, PWP5SessionConfig{
		SessionID:      1,
		MaxReplayBytes: PWP5DefaultClientReplayBytes,
	})
	defer func() { _ = sess.Close() }()

	sess.MarkDraining()
	err := sess.SwitchCarrierWithPeerAck(c2, 0, 0, false)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled when switching carrier on draining session, got %v", err)
	}
	if !c2.closed.Load() {
		t.Fatalf("expected rejected newCarrier to be closed")
	}
}

func TestNetProfileStoreFlushErrorPreservesDirtyFlag(t *testing.T) {
	dir := t.TempDir()
	// Use a path inside a regular file so MkdirAll/CreateTemp fails deterministically.
	blockingFile := filepath.Join(dir, "not_a_dir")
	if err := os.WriteFile(blockingFile, []byte("x"), 0600); err != nil {
		t.Fatalf("setup file: %v", err)
	}
	store := NewNetProfileStore(filepath.Join(blockingFile, "net_profile_v1.json"))
	defer store.Close()

	store.Update("fp-test", func(ent *NetProfileEntry) {
		ent.PreferredCarrier = "phantom-tls"
	})
	if !store.dirty.Load() {
		t.Fatalf("expected store dirty flag true after Update")
	}
	if err := store.Flush(); err == nil {
		t.Fatalf("expected Flush to fail when parent path is a regular file")
	}
	if !store.dirty.Load() {
		t.Fatalf("expected dirty flag to remain true after failed Flush")
	}
}

func TestEmptyHostDirectMuxMigrationDoesNotPanic(t *testing.T) {
	cfg := DefaultEngineConfig()
	cfg.Nodes = []NodeConfig{
		{Name: "blank-host", Host: "", Port: 443, PWP5: true, Mux: true},
	}
	m := NewMuxManager(cfg, nil)
	defer m.Close()

	c1 := &stubPWP5Carrier{name: "phantom-tls", recvCh: make(chan struct{})}
	sess := NewPWP5Session(context.Background(), c1, PWP5SessionConfig{
		SessionID:      42,
		ResumeTicket:   make([]byte, PWP5ResumeTicketWireLen),
		MaxReplayBytes: PWP5DefaultClientReplayBytes,
	})
	defer func() { _ = sess.Close() }()

	m.pwp5Mu.Lock()
	m.pwp5Sess = sess
	m.pwp5Label = "Phantom-TLS:test"
	m.pwp5Mu.Unlock()

	if hosts := m.resolveNodeHostIPs(context.Background(), ""); len(hosts) != 0 {
		t.Fatalf("expected empty hosts for blank node host, got %v", hosts)
	}
	// Must not panic on empty Host in directMuxNodes / tryDirectMuxNode.
	m.migratePWP5SessionForSlot(sess, c1, "ai", false, errors.New("test migration"))
}

func TestLocalProxyCachedPACInvalidatesOnUpdate(t *testing.T) {
	srv := NewLocalProxyServer(LocalProxyOptions{Headless: true})
	defer srv.Close()

	js1 := srv.PACScript()
	js2 := srv.PACScript()
	if js1 != js2 || !strings.Contains(js1, "FindProxyForURL") {
		t.Fatalf("expected cached PAC script to be stable and valid")
	}
	srv.ApplyRuntimeSettingsStruct(RuntimeSettingsUpdate{
		CustomDomains: []string{"custom-pac-cache-test.example"},
	})
	js3 := srv.PACScript()
	if !strings.Contains(js3, "custom-pac-cache-test.example") {
		t.Fatalf("expected PAC cache to invalidate and include updated custom domain")
	}
}

func TestWatchdogDetectsSilentHydra16AndIdlePhantomKeepalive(t *testing.T) {
	cfg := DefaultEngineConfig()
	cfg.Nodes = nil
	cfg.V5Transports = nil
	m := NewMuxManager(cfg, nil)
	m.pwp5StreamPingGrace = 25 * time.Millisecond
	defer m.Close()

	// 1. Unreliable Hydra-16 carrier with an active stream and stale lastRx MUST trigger ping watchdog & close/migrate.
	hydraStub := &stubPWP5Carrier{name: "hydra-16", unreliable: true, recvCh: make(chan struct{})}
	sess := NewPWP5Session(context.Background(), hydraStub, PWP5SessionConfig{
		SessionID:      77,
		MaxReplayBytes: PWP5DefaultClientReplayBytes,
	})
	defer func() { _ = sess.Close() }()

	if _, err := sess.OpenStream(context.Background(), "cloudcode-pa.googleapis.com:443", nil); err != nil {
		t.Fatalf("OpenStream: %v", err)
	}
	// Clear unacked to isolate the lastRx/ping watchdog path (e.g. when txLoop is backed up or server silently drops responses).
	sess.reliability.mu.Lock()
	sess.reliability.unacked = make(map[uint64]*pwp5InflightEntry)
	sess.reliability.unackedBytes = 0
	sess.reliability.mu.Unlock()
	sess.lastRxNano.Store(time.Now().Add(-20 * time.Second).UnixNano())

	m.pwp5Mu.Lock()
	m.pwp5Sess = sess
	m.pwp5Label = "Hydra-16:NL-Edge-443"
	m.pwp5OriginHost = "198.51.100.10"
	m.pwp5Mu.Unlock()

	m.checkPWP5SessionWatchdog(sess, "ai", false, time.Now())

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if sess.Closed() {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if !sess.Closed() {
		t.Fatalf("expected silent Hydra-16 carrier to fail 2-probe ping watchdog and close orphaned session")
	}

	// 2. Idle reliable Phantom-TLS carrier (>40s silent, 0 active streams) must send keepalive Ping.
	ptStub := &stubPWP5Carrier{name: "phantom-tls", unreliable: false, recvCh: make(chan struct{})}
	ptSess := NewPWP5Session(context.Background(), ptStub, PWP5SessionConfig{
		SessionID:      78,
		MaxReplayBytes: PWP5DefaultClientReplayBytes,
	})
	defer func() { _ = ptSess.Close() }()
	ptSess.lastRxNano.Store(time.Now().Add(-45 * time.Second).UnixNano())

	before := ptStub.sentCount.Load()
	m.checkPWP5SessionWatchdog(ptSess, "ai", false, time.Now())
	waitEnd := time.Now().Add(500 * time.Millisecond)
	for time.Now().Before(waitEnd) && ptStub.sentCount.Load() <= before {
		time.Sleep(10 * time.Millisecond)
	}
	if ptStub.sentCount.Load() <= before {
		t.Fatalf("expected idle reliable Phantom-TLS session to transmit keepalive ping")
	}
}

func TestResolveNodeHostIPsSkipsExpiredCtxAndLongLivedPhantomSkipsNegCache(t *testing.T) {
	cfg := DefaultEngineConfig()
	cfg.Nodes = nil
	cfg.V5Transports = nil
	m := NewMuxManager(cfg, nil)
	defer m.Close()

	// Expired ctx must NOT fall back to raw hostname (prevents OS DNS lookup node.pixelstore.space timeout).
	expiredCtx, cancel := context.WithCancel(context.Background())
	cancel()
	if hosts := m.resolveNodeHostIPs(expiredCtx, "node.pixelstore.space"); len(hosts) != 0 {
		t.Fatalf("expected nil hosts on canceled context, got %v", hosts)
	}

	// Long-lived healthy Phantom-TLS carrier (>=45s) dropping via TCP reset must NOT poison 10m negative cache.
	c := &stubPWP5Carrier{name: "phantom-tls", recvCh: make(chan struct{})}
	sess := NewPWP5Session(context.Background(), c, PWP5SessionConfig{
		SessionID:      99,
		ResumeTicket:   make([]byte, PWP5ResumeTicketWireLen),
		MaxReplayBytes: PWP5DefaultClientReplayBytes,
	})
	defer func() { _ = sess.Close() }()
	sess.carrierAttachedNano.Store(time.Now().Add(-10 * time.Minute).UnixNano())

	m.pwp5Mu.Lock()
	m.pwp5Sess = sess
	m.pwp5Label = "Phantom-TLS:ptls-nl-heise"
	m.pwp5Mu.Unlock()

	m.migratePWP5SessionForSlot(sess, c, "ai", false, errors.New("tcp reset"))
	if m.isPhantomNegCached(m.currentNetFingerprint(), "ptls-nl-heise") {
		t.Fatalf("long-lived healthy Phantom-TLS endpoint must NOT be negative-cached on routine TCP drop")
	}
}

func TestBuildHydra16CanaryFnExecutionAndDirectMuxCancel(t *testing.T) {
	t.Run("direct_probe_uses_per_node_secret_dpiprofile_and_publishes_xray", func(t *testing.T) {
		phantomLn, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen phantom sentinel: %v", err)
		}
		defer phantomLn.Close()
		var phantomDials atomic.Int32
		go func() {
			for {
				c, lErr := phantomLn.Accept()
				if lErr != nil {
					return
				}
				phantomDials.Add(1)
				_ = c.Close()
			}
		}()

		cfg := DefaultEngineConfig()
		cfg.V2.DPIProfile = int(DPIProfileComboMultiRecord)
		cfg.V5Transports = []V5TransportEntry{
			{
				ID:       "ptls-nl-heise",
				Region:   "NL",
				Carrier:  "phantom-tls",
				Endpoint: phantomLn.Addr().String(),
				SNI:      "www.heise.de",
			},
		}
		m := NewMuxManager(cfg, nil)
		defer m.Close()

		var (
			gotAddr       string
			gotSNI        string
			gotSecret     string
			gotDPI        DPIProfile
			gotRequirePin bool
			probeCalls    atomic.Int32
		)
		m.directMux36KBProbeOverride = func(
			ctx context.Context,
			address, sni, utlsProfile, edgeSecret, uuid, hwid string,
			dpiProfile DPIProfile,
			enableSplit bool,
			pins []string,
			requirePin bool,
			rootCAs *x509.CertPool,
			insecure bool,
			dialControl func(network, address string, c syscall.RawConn) error,
		) error {
			probeCalls.Add(1)
			gotAddr = address
			gotSNI = sni
			gotSecret = edgeSecret
			gotDPI = dpiProfile
			gotRequirePin = requirePin
			return nil
		}

		directNode := NodeConfig{
			Name:   "NL-Edge-443",
			Host:   "198.51.100.10",
			Port:   443,
			SNI:    "ai.pixelstore.space",
			PWP5:   true,
			Mux:    true,
			Secret: "node-specific-secret",
		}
		pins := []string{"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"}
		fn := m.buildHydra16CanaryFn(directNode, 443, "ai.pixelstore.space", "chrome", "uuid-1", "hwid-1", false, pins, nil, []string{"198.51.100.10:443"}, false)
		if fn == nil {
			t.Fatalf("expected non-nil canary fn for direct Mux-enabled node")
		}
		if err := fn(context.Background()); err != nil {
			t.Fatalf("canary fn returned unexpected error: %v", err)
		}
		if probeCalls.Load() != 1 {
			t.Fatalf("expected 1 direct mux probe call, got %d", probeCalls.Load())
		}
		if gotAddr != "198.51.100.10:443" || gotSNI != "ai.pixelstore.space" {
			t.Fatalf("unexpected probe target: addr=%q sni=%q", gotAddr, gotSNI)
		}
		if gotSecret != "node-specific-secret" {
			t.Fatalf("expected per-node secret, got %q", gotSecret)
		}
		if gotDPI != DPIProfileComboMultiRecord {
			t.Fatalf("expected cfg.V2.DPIProfile=%v, got %v", DPIProfileComboMultiRecord, gotDPI)
		}
		if !gotRequirePin {
			t.Fatalf("expected requirePin=true for IP direct node with pins")
		}
		if phantomDials.Load() != 0 {
			t.Fatalf("canary must never dial Phantom-TLS sentinel, got %d dials", phantomDials.Load())
		}
		events := m.EventsBus().Recent()
		foundCanary := false
		for _, ev := range events {
			if ev.Kind == "canary" && ev.Unclamped && ev.Node == "NL-Edge-443" {
				foundCanary = true
				break
			}
		}
		if !foundCanary {
			t.Fatalf("expected XRayEvent(kind=canary, unclamped=true) to be published, got %+v", events)
		}
	})

	t.Run("direct_probe_failure_does_not_fallback_to_cross_sni_phantom_tls", func(t *testing.T) {
		phantomLn, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen phantom sentinel: %v", err)
		}
		defer phantomLn.Close()
		var phantomDials atomic.Int32
		go func() {
			for {
				c, lErr := phantomLn.Accept()
				if lErr != nil {
					return
				}
				phantomDials.Add(1)
				_ = c.Close()
			}
		}()

		cfg := DefaultEngineConfig()
		cfg.V5Transports = []V5TransportEntry{
			{
				ID:       "ptls-nl-heise",
				Region:   "NL",
				Carrier:  "phantom-tls",
				Endpoint: phantomLn.Addr().String(),
				SNI:      "www.heise.de",
			},
		}
		m := NewMuxManager(cfg, nil)
		defer m.Close()

		wantErr := errors.New("simulated 16kb clamp on ai.pixelstore.space")
		m.directMux36KBProbeOverride = func(
			ctx context.Context,
			address, sni, utlsProfile, edgeSecret, uuid, hwid string,
			dpiProfile DPIProfile,
			enableSplit bool,
			pins []string,
			requirePin bool,
			rootCAs *x509.CertPool,
			insecure bool,
			dialControl func(network, address string, c syscall.RawConn) error,
		) error {
			return wantErr
		}

		directNode := NodeConfig{
			Name:   "NL-Edge-443",
			Host:   "127.0.0.1",
			Port:   443,
			SNI:    "ai.pixelstore.space",
			PWP5:   true,
			Mux:    true,
			Secret: "test-secret",
		}
		fn := m.buildHydra16CanaryFn(directNode, 443, "ai.pixelstore.space", "chrome", "uuid-1", "hwid-1", false, nil, nil, []string{"127.0.0.1:443"}, false)
		if fn == nil {
			t.Fatalf("expected non-nil canary fn")
		}
		if err := fn(context.Background()); !errors.Is(err, wantErr) {
			t.Fatalf("expected direct probe error %v, got %v", wantErr, err)
		}
		if phantomDials.Load() != 0 {
			t.Fatalf("direct canary failure MUST NOT fall back to cross-SNI Phantom-TLS, got %d dials", phantomDials.Load())
		}
	})

	t.Run("returns_nil_for_non_mux_or_insecure_or_custom_roots", func(t *testing.T) {
		m := NewMuxManager(DefaultEngineConfig(), nil)
		defer m.Close()

		directNoMux := NodeConfig{Name: "NL-NoMux", Host: "198.51.100.10", Port: 443, PWP5: true, Mux: false, Secret: "s"}
		if fn := m.buildHydra16CanaryFn(directNoMux, 443, "ai.pixelstore.space", "chrome", "u", "h", false, nil, nil, []string{"198.51.100.10:443"}, false); fn != nil {
			t.Fatalf("expected nil canary fn when direct node Mux=false")
		}
		wsNoMux := NodeConfig{Name: "CF-NoMux", Host: "ws.pixelstore.space", Port: 443, PWP5: true, Mux: false}
		if fn := m.buildHydra16CanaryFn(wsNoMux, 443, "ws.pixelstore.space", "chrome", "u", "h", false, nil, nil, []string{"104.18.2.2:443"}, false); fn != nil {
			t.Fatalf("expected nil canary fn when WS node Mux=false")
		}
		directMux := NodeConfig{Name: "NL-Mux", Host: "198.51.100.10", Port: 443, PWP5: true, Mux: true, Secret: "s"}
		if fn := m.buildHydra16CanaryFn(directMux, 443, "ai.pixelstore.space", "chrome", "u", "h", true, nil, nil, []string{"198.51.100.10:443"}, false); fn != nil {
			t.Fatalf("expected nil canary fn when insecure=true")
		}
		if fn := m.buildHydra16CanaryFn(directMux, 443, "ai.pixelstore.space", "chrome", "u", "h", false, nil, x509.NewCertPool(), []string{"198.51.100.10:443"}, false); fn != nil {
			t.Fatalf("expected nil canary fn when custom rootCAs!=nil")
		}
	})

	t.Run("dialPWP5DirectMuxInternal_cancel_exits_fast_on_stalled_server", func(t *testing.T) {
		certSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
		tlsCert := certSrv.TLS.Certificates[0]
		certSrv.Close()

		ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
			Certificates: []tls.Certificate{tlsCert},
			NextProtos:   []string{"http/1.1"},
		})
		if err != nil {
			t.Fatalf("tls.Listen: %v", err)
		}
		defer ln.Close()

		releaseSrv := make(chan struct{})
		defer close(releaseSrv)
		go func() {
			conn, aErr := ln.Accept()
			if aErr != nil {
				return
			}
			defer conn.Close()
			if tc, ok := conn.(*tls.Conn); ok {
				_ = tc.Handshake()
			}
			// Read the client POST /api/v5/mux headers/body and intentionally stall without replying.
			buf := make([]byte, 4096)
			_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
			_, _ = conn.Read(buf)
			<-releaseSrv
		}()

		ctx, cancel := context.WithTimeout(context.Background(), 220*time.Millisecond)
		defer cancel()
		start := time.Now()
		c, _, _, _, dErr := DialPWP5DirectMux(
			ctx, ln.Addr().String(), "ai.pixelstore.space", "chrome",
			"test-edge-secret", "uuid-1", "hwid-1", [32]byte{},
			DPIProfileStandardSplit, false, nil, false, nil, true, nil,
		)
		elapsed := time.Since(start)
		if c != nil {
			_ = c.Close()
		}
		if dErr == nil {
			t.Fatalf("expected DialPWP5DirectMux to fail on stalled server")
		}
		if elapsed > 1200*time.Millisecond {
			t.Fatalf("DialPWP5DirectMux hung for %v despite 220ms ctx deadline (expected fast cancel via context.AfterFunc + deadline cap)", elapsed)
		}
	})

	t.Run("h1UnclampedClient_forces_http1_alpn", func(t *testing.T) {
		certSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
		tlsCert := certSrv.TLS.Certificates[0]
		certSrv.Close()

		var (
			mu          sync.Mutex
			seenProtos  []string
			negotiated  string
		)
		ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
			Certificates: []tls.Certificate{tlsCert},
			NextProtos:   []string{"h2", "http/1.1"},
			GetConfigForClient: func(chi *tls.ClientHelloInfo) (*tls.Config, error) {
				mu.Lock()
				seenProtos = append([]string(nil), chi.SupportedProtos...)
				mu.Unlock()
				return nil, nil
			},
		})
		if err != nil {
			t.Fatalf("tls.Listen: %v", err)
		}
		defer ln.Close()

		go func() {
			conn, aErr := ln.Accept()
			if aErr != nil {
				return
			}
			defer conn.Close()
			tc := conn.(*tls.Conn)
			if hErr := tc.Handshake(); hErr != nil {
				return
			}
			mu.Lock()
			negotiated = tc.ConnectionState().NegotiatedProtocol
			mu.Unlock()
			buf := make([]byte, 2048)
			_, _ = tc.Read(buf)
			_, _ = io.WriteString(tc, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
		}()

		var zeroKeys PWP5HTTPCodecKeys
		carrier := newHydra16CarrierBase(Hydra16ClientConfig{
			Address:          ln.Addr().String(),
			SNI:              "ai.pixelstore.space",
			InsecureTestOnly: true,
			DisablePreDial:   true,
		}, zeroKeys)
		defer carrier.Close()

		reqCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, carrier.baseURL+Hydra16StreamPath, nil)
		if err != nil {
			t.Fatalf("NewRequest: %v", err)
		}
		resp, err := carrier.h1UnclampedClient.Do(req)
		if err != nil {
			t.Fatalf("h1UnclampedClient.Do: %v", err)
		}
		_ = resp.Body.Close()

		mu.Lock()
		protos := append([]string(nil), seenProtos...)
		neg := negotiated
		mu.Unlock()
		if len(protos) != 1 || protos[0] != "http/1.1" {
			t.Fatalf("h1UnclampedClient must force ALPN [http/1.1] (no h2), got ClientHello SupportedProtos=%v", protos)
		}
		if neg == "h2" {
			t.Fatalf("h1UnclampedClient must never negotiate h2 ALPN, got %q", neg)
		}
	})
}

func TestMigratePWP5IPBypassAllowsDirectFallbackResume(t *testing.T) {
	t.Cleanup(clearHydra16AnycastPenalties)

	t.Run("cf_first_then_direct_fallback_succeeds_zero_drop", func(t *testing.T) {
		clearHydra16AnycastPenalties()
		const testSecret = "test-edge-secret"
		const testSID = uint64(101)
		replay := NewPWP5NonceReplayCache(64, time.Minute)

		var orderMu sync.Mutex
		var order []string
		recordOrder := func(tag string) {
			orderMu.Lock()
			order = append(order, tag)
			orderMu.Unlock()
		}

		// CF mock (SNI="ws.pixelstore.space" -> isWSHost=true, Host="127.0.0.1" == originHost) fails with 503.
		cfSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == Hydra16HandshakePath && r.Header.Get("X-Pixel-Resume") == "1" {
				recordOrder("cf")
			}
			w.WriteHeader(http.StatusServiceUnavailable)
		}))
		defer cfSrv.Close()

		// Direct mock returns a genuine sealed PWP-5 SessionResp so DialHydra16Resume succeeds end-to-end.
		directSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == Hydra16HandshakePath && r.Header.Get("X-Pixel-Resume") == "1" {
				recordOrder("direct")
				body, rErr := io.ReadAll(r.Body)
				const resumePrefix = 8 + 8 + 8 + PWP5ResumeTicketWireLen
				if rErr != nil || len(body) <= resumePrefix {
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				_, clientPub, initKey, matchedSec, oErr := OpenPWP5SessionInit(nil, []string{testSecret}, replay, body[resumePrefix:], time.Now())
				if oErr != nil {
					w.WriteHeader(http.StatusForbidden)
					return
				}
				var ticket [PWP5ResumeTicketWireLen]byte
				respWire, _, _, sErr := SealPWP5SessionResp(clientPub, initKey, matchedSec, PWP5SessionRespFields{
					Status:       PWP5StatusOK,
					KeyType:      "pro",
					SessionID:    testSID,
					ResumeTicket: ticket,
				})
				if sErr != nil {
					w.WriteHeader(http.StatusInternalServerError)
					return
				}
				w.Header().Set("Content-Type", "application/octet-stream")
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write(respWire)
				return
			}
			w.Header().Set("Content-Type", "application/octet-stream")
			w.WriteHeader(http.StatusOK)
		}))
		defer directSrv.Close()

		cfHost, cfPortStr, err := net.SplitHostPort(cfSrv.Listener.Addr().String())
		if err != nil {
			t.Fatalf("SplitHostPort cf: %v", err)
		}
		cfPort, _ := strconv.Atoi(cfPortStr)

		directHost, directPortStr, err := net.SplitHostPort(directSrv.Listener.Addr().String())
		if err != nil {
			t.Fatalf("SplitHostPort direct: %v", err)
		}
		directPort, _ := strconv.Atoi(directPortStr)

		cfg := DefaultEngineConfig()
		cfg.TransportProfile = "ip-bypass"
		cfg.V5Transports = nil
		cfg.Nodes = []NodeConfig{
			{
				Name:    "Cloudflare-CDN-WS",
				Host:    cfHost,
				Port:    cfPort,
				SNI:     "ws.pixelstore.space",
				PWP5:    true,
				Hydra16: "/api/v5/c/sync",
				Secret:  testSecret,
				Roles:   []string{"ai"},
			},
			{
				Name:    "NL-Edge-443",
				Host:    directHost,
				Port:    directPort,
				SNI:     "ai.pixelstore.space",
				PWP5:    true,
				Hydra16: "/api/v5/c/sync",
				Secret:  testSecret,
				Roles:   []string{"ai"},
			},
		}
		m := NewMuxManager(cfg, nil)
		m.insecureTest = true
		defer m.Close()

		c := &stubPWP5Carrier{name: "hydra-16", unreliable: true, recvCh: make(chan struct{})}
		sess := NewPWP5Session(context.Background(), c, PWP5SessionConfig{
			SessionID:      testSID,
			ResumeTicket:   make([]byte, PWP5ResumeTicketWireLen),
			MaxReplayBytes: PWP5DefaultClientReplayBytes,
		})
		defer func() { _ = sess.Close() }()

		m.pwp5Mu.Lock()
		m.pwp5Sess = sess
		m.pwp5Label = "Hydra-16:Old-Edge"
		m.pwp5OriginHost = directHost
		m.pwp5Mu.Unlock()

		m.migratePWP5SessionForSlot(sess, c, "ai", false, errors.New("proactive stall watchdog"))

		orderMu.Lock()
		gotOrder := append([]string(nil), order...)
		orderMu.Unlock()
		if len(gotOrder) < 2 || gotOrder[0] != "cf" || gotOrder[1] != "direct" {
			t.Fatalf("expected ip-bypass migration to try CF first then direct fallback, got order=%v", gotOrder)
		}
		if sess.Closed() {
			t.Fatalf("expected session to stay alive after successful direct fallback resume")
		}
		if gotCarrier := sess.ActiveCarrierName(); gotCarrier != "hydra-16" {
			t.Fatalf("expected active carrier hydra-16, got %q", gotCarrier)
		}
		_, gotLabel := m.ActivePWP5Session()
		if gotLabel != "Hydra-16:NL-Edge-443" {
			t.Fatalf("expected updated label Hydra-16:NL-Edge-443, got %q", gotLabel)
		}
		if isHydra16AnycastPenalized(directHost, time.Now()) || isHydra16AnycastPenalized(net.JoinHostPort(directHost, directPortStr), time.Now()) {
			t.Fatalf("successful migration must not penalize direct fallback host")
		}
	})

	t.Run("ws_failure_does_not_penalize_ws_hostname_and_no_matching_candidate_skips_second_round", func(t *testing.T) {
		clearHydra16AnycastPenalties()
		cfg := DefaultEngineConfig()
		cfg.TransportProfile = "stealth"
		// V5Transports + DirectMux node are disabled in "stealth" profile, and originHost is ws.pixelstore.space
		// which does not match NL-Edge-443 -> hasAnyCandidate must be false (fast exit, no 600ms sleep) and no ws.* penalty.
		cfg.V5Transports = []V5TransportEntry{
			{ID: "ptls-nl", Carrier: "phantom-tls", Endpoint: "46.8.112.107:443", SNI: "www.heise.de"},
		}
		cfg.Nodes = []NodeConfig{
			{Name: "NL-Edge-443", Host: "46.8.112.107", Port: 443, PWP5: true, Mux: true, Roles: []string{"ai"}},
		}
		m := NewMuxManager(cfg, nil)
		defer m.Close()

		c := &stubPWP5Carrier{name: "hydra-16", unreliable: true, recvCh: make(chan struct{})}
		sess := NewPWP5Session(context.Background(), c, PWP5SessionConfig{
			SessionID:      102,
			ResumeTicket:   make([]byte, PWP5ResumeTicketWireLen),
			MaxReplayBytes: PWP5DefaultClientReplayBytes,
		})
		defer func() { _ = sess.Close() }()

		m.pwp5Mu.Lock()
		m.pwp5Sess = sess
		m.pwp5Label = "Hydra-16:Cloudflare-CDN-WS"
		m.pwp5OriginHost = "ws.pixelstore.space"
		m.pwp5Mu.Unlock()

		start := time.Now()
		m.migratePWP5SessionForSlot(sess, c, "ai", false, errors.New("test fail"))
		if elapsed := time.Since(start); elapsed > 400*time.Millisecond {
			t.Fatalf("expected immediate exit when no candidates match profile/originHost, took %v", elapsed)
		}
		if isHydra16AnycastPenalized("ws.pixelstore.space", time.Now()) || isHydra16AnycastPenalized("ws.pixelstore.space:443", time.Now()) {
			t.Fatalf("must NOT record :443 penalty for ws.pixelstore.space")
		}
	})
}

type trackingMockConn struct {
	net.Conn
	closed       atomic.Bool
	closeWrites  atomic.Int32
	deadlineMu   sync.Mutex
	readDeadline time.Time
	deadlineSet  chan time.Time
	closeOrder   func(event string)
}

func newTrackingMockConn(inner net.Conn, onEvent func(string)) *trackingMockConn {
	return &trackingMockConn{
		Conn:        inner,
		deadlineSet: make(chan time.Time, 8),
		closeOrder:  onEvent,
	}
}

func (c *trackingMockConn) Close() error {
	c.closed.Store(true)
	if c.Conn != nil {
		return c.Conn.Close()
	}
	return nil
}

func (c *trackingMockConn) CloseWrite() error {
	c.closeWrites.Add(1)
	if c.closeOrder != nil {
		c.closeOrder("CloseWrite")
	}
	return nil
}

func (c *trackingMockConn) SetReadDeadline(t time.Time) error {
	c.deadlineMu.Lock()
	c.readDeadline = t
	c.deadlineMu.Unlock()
	if c.closeOrder != nil {
		c.closeOrder("SetReadDeadline")
	}
	select {
	case c.deadlineSet <- t:
	default:
	}
	if c.Conn != nil {
		return c.Conn.SetReadDeadline(t)
	}
	return nil
}

func TestHydra16PreDialPoolConcurrencyEpochAndCloseDrain(t *testing.T) {
	t.Run("serial_before_resume_and_parallel_on_resumed_or_resumptionBroken", func(t *testing.T) {
		var zeroKeys PWP5HTTPCodecKeys
		for _, tc := range []struct {
			name             string
			hasResumed       bool
			resumptionBroken bool
			wantMaxInflight  int32
		}{
			{name: "cold_serial", hasResumed: false, resumptionBroken: false, wantMaxInflight: 1},
			{name: "resumed_parallel", hasResumed: true, resumptionBroken: false, wantMaxInflight: 2},
			{name: "resumption_broken_parallel", hasResumed: false, resumptionBroken: true, wantMaxInflight: 2},
		} {
			t.Run(tc.name, func(t *testing.T) {
				c := newHydra16CarrierBase(Hydra16ClientConfig{
					SNI:              "ai.pixelstore.space",
					AnycastIPs:       []string{"127.0.0.1:443"},
					Workers:          3,
					InsecureTestOnly: true,
				}, zeroKeys)
				c.hasCompletedHTTP.Store(true)
				c.hasResumedTLS.Store(tc.hasResumed)
				c.resumptionBroken.Store(tc.resumptionBroken)
				c.lastActivityNano.Store(time.Now().UnixNano())

				var curInflight atomic.Int32
				var maxInflight atomic.Int32
				var createdMu sync.Mutex
				var created []*trackingMockConn

				c.preDialDialOverride = func(ctx context.Context) (net.Conn, bool, string, error) {
					n := curInflight.Add(1)
					for {
						prev := maxInflight.Load()
						if n <= prev || maxInflight.CompareAndSwap(prev, n) {
							break
						}
					}
					time.Sleep(25 * time.Millisecond)
					curInflight.Add(-1)
					p1, p2 := net.Pipe()
					_ = p2.Close()
					tcConn := newTrackingMockConn(p1, nil)
					createdMu.Lock()
					created = append(created, tcConn)
					createdMu.Unlock()
					return tcConn, tc.hasResumed, "127.0.0.1:443", nil
				}

				c.wg.Add(1)
				go c.preDialLoop()

				deadline := time.Now().Add(2 * time.Second)
				for time.Now().Before(deadline) && c.preDialPoolLen() < Hydra16PreDialWarmTarget {
					time.Sleep(10 * time.Millisecond)
				}
				if got := c.preDialPoolLen(); got != Hydra16PreDialWarmTarget {
					_ = c.Close()
					t.Fatalf("expected pool to refill cleanly to %d (no lost wakeup), got %d", Hydra16PreDialWarmTarget, got)
				}
				if gotMax := maxInflight.Load(); gotMax != tc.wantMaxInflight {
					_ = c.Close()
					t.Fatalf("expected maxInflight=%d, got %d", tc.wantMaxInflight, gotMax)
				}

				_ = c.Close()
				if got := c.preDialPoolLen(); got != 0 {
					t.Fatalf("expected empty preDialPool after Close, got %d", got)
				}
				createdMu.Lock()
				for i, mc := range created {
					if !mc.closed.Load() {
						t.Fatalf("pooled conn #%d was not closed on carrier Close()", i)
					}
				}
				createdMu.Unlock()
			})
		}
	})

	t.Run("concurrent_pop_and_evict_race_free_no_dropped_sockets", func(t *testing.T) {
		var zeroKeys PWP5HTTPCodecKeys
		c := newHydra16CarrierBase(Hydra16ClientConfig{
			SNI:              "ws.pixelstore.space",
			AnycastIPs:       []string{"10.0.0.1:443", "10.0.0.2:443"},
			InsecureTestOnly: true,
		}, zeroKeys)
		defer c.Close()

		var validConns []*trackingMockConn
		var staleConns []*trackingMockConn
		ep := c.preDialEpoch.Load()

		for i := 0; i < 2; i++ {
			p1, p2 := net.Pipe()
			_ = p2.Close()
			vc := newTrackingMockConn(p1, nil)
			validConns = append(validConns, vc)
			c.preDialMu.Lock()
			c.preDialPool = append(c.preDialPool, hydra16PreDialConn{
				conn:      vc,
				dialAddr:  "10.0.0.1:443",
				epoch:     ep,
				createdAt: time.Now(),
				didResume: true,
			})
			c.preDialMu.Unlock()
		}
		for i := 0; i < 2; i++ {
			p1, p2 := net.Pipe()
			_ = p2.Close()
			sc := newTrackingMockConn(p1, nil)
			staleConns = append(staleConns, sc)
			c.preDialMu.Lock()
			c.preDialPool = append(c.preDialPool, hydra16PreDialConn{
				conn:      sc,
				dialAddr:  "10.0.0.2:443",
				epoch:     ep,
				createdAt: time.Now().Add(-Hydra16PreDialMaxAge - time.Second),
			})
			c.preDialMu.Unlock()
		}

		var popped atomic.Int32
		var wg sync.WaitGroup
		for g := 0; g < 6; g++ {
			wg.Add(1)
			go func(id int) {
				defer wg.Done()
				if id%2 == 0 {
					if conn, _, ok := c.popPreDialConn("10.0.0.1:443"); ok {
						popped.Add(1)
						_ = conn.Close()
					}
				} else {
					c.evictStalePreDialConns()
				}
			}(g)
		}
		wg.Wait()

		// Drain any remaining valid conn not popped by racers.
		for {
			conn, _, ok := c.popPreDialConn("10.0.0.1:443")
			if !ok {
				break
			}
			popped.Add(1)
			_ = conn.Close()
		}
		if popped.Load() != 2 {
			t.Fatalf("expected all 2 healthy sockets to be popped with zero drops, got %d", popped.Load())
		}
		for i, sc := range staleConns {
			if !sc.closed.Load() {
				t.Fatalf("expected stale conn #%d to be evicted and closed", i)
			}
		}
	})

	t.Run("epoch_flush_mid_dial_closes_stale_and_immediately_resignals", func(t *testing.T) {
		var zeroKeys PWP5HTTPCodecKeys
		c := newHydra16CarrierBase(Hydra16ClientConfig{
			SNI:              "ai.pixelstore.space",
			AnycastIPs:       []string{"127.0.0.1:443"},
			Workers:          2,
			InsecureTestOnly: true,
		}, zeroKeys)
		c.hasCompletedHTTP.Store(true)
		c.hasResumedTLS.Store(true)
		c.lastActivityNano.Store(time.Now().UnixNano())

		firstStarted := make(chan struct{})
		releaseFirst := make(chan struct{})
		var dialNum atomic.Int32
		var firstConn *trackingMockConn

		c.preDialDialOverride = func(ctx context.Context) (net.Conn, bool, string, error) {
			idx := dialNum.Add(1)
			p1, p2 := net.Pipe()
			_ = p2.Close()
			mc := newTrackingMockConn(p1, nil)
			if idx == 1 {
				firstConn = mc
				close(firstStarted)
				<-releaseFirst
			}
			return mc, true, "127.0.0.1:443", nil
		}

		c.wg.Add(1)
		go c.preDialLoop()

		select {
		case <-firstStarted:
		case <-time.After(time.Second):
			_ = c.Close()
			t.Fatalf("timed out waiting for first pre-dial")
		}
		// Flush mid-dial: bumps epoch from 0 -> 1.
		c.FlushPreDialPool()
		close(releaseFirst)

		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) && (c.preDialPoolLen() < Hydra16PreDialWarmTarget || firstConn == nil || !firstConn.closed.Load()) {
			time.Sleep(10 * time.Millisecond)
		}
		if firstConn == nil || !firstConn.closed.Load() {
			_ = c.Close()
			t.Fatalf("expected stale epoch-0 conn to be closed on completion")
		}
		if got := c.preDialPoolLen(); got < Hydra16PreDialWarmTarget {
			_ = c.Close()
			t.Fatalf("expected immediate epoch-1 refill to %d without 5s ticker stall, got %d", Hydra16PreDialWarmTarget, got)
		}
		_ = c.Close()
	})
}

func TestPWP5PeekAckStateDoesNotClearDirtyAck(t *testing.T) {
	c := &stubPWP5Carrier{name: "hydra-16", unreliable: true, recvCh: make(chan struct{})}
	sess := NewPWP5Session(context.Background(), c, PWP5SessionConfig{
		SessionID:      201,
		MaxReplayBytes: PWP5DefaultClientReplayBytes,
	})
	defer func() { _ = sess.Close() }()

	now := time.Now()
	_, _, _, _ = sess.reliability.OnReceiveAt(PWP5Frame{Type: PWP5FrameData, ReliableSeq: 1}, now)
	_, _, _, _ = sess.reliability.OnReceiveAt(PWP5Frame{Type: PWP5FrameData, ReliableSeq: 3}, now)

	ackBase, sackMask := sess.PeekAckState()
	if ackBase != 1 || sackMask != 2 {
		t.Fatalf("expected PeekAckState=(1, 2), got (%d, %d)", ackBase, sackMask)
	}
	_, hasGap, dirty := sess.reliability.PendingAckAge(now.Add(50 * time.Millisecond))
	if !dirty || !hasGap {
		t.Fatalf("PeekAckState must NOT clear rxDirtyAck/rxDirtySince (dirty=%v hasGap=%v)", dirty, hasGap)
	}

	// Second Peek still reports dirty.
	pBase, pMask, pDirty := sess.reliability.PeekAckState()
	if pBase != 1 || pMask != 2 || !pDirty {
		t.Fatalf("expected second PeekAckState=(1, 2, true), got (%d, %d, %v)", pBase, pMask, pDirty)
	}

	// Mutating AckState consumes the dirty flag.
	aBase, aMask, hadDirty := sess.reliability.AckState()
	if aBase != 1 || aMask != 2 || !hadDirty {
		t.Fatalf("expected AckState=(1, 2, true), got (%d, %d, %v)", aBase, aMask, hadDirty)
	}
	if _, _, stillDirty := sess.reliability.PendingAckAge(now.Add(50 * time.Millisecond)); stillDirty {
		t.Fatalf("expected AckState to clear rxDirtyAck")
	}
}

type blockingSendCarrier struct {
	stubPWP5Carrier
	blockCh chan struct{}
}

func (b *blockingSendCarrier) SendFrameRecord(ctx context.Context, plainFrame []byte) error {
	select {
	case <-b.blockCh:
		return b.stubPWP5Carrier.SendFrameRecord(ctx, plainFrame)
	case <-ctx.Done():
		return ctx.Err()
	}
}

func TestPWP5OpenStreamUnblocksOnSessionCloseAndCallerCtx(t *testing.T) {
	t.Run("wait_replay_space_unblocks_on_session_close", func(t *testing.T) {
		c := &stubPWP5Carrier{name: "hydra-16", unreliable: true, recvCh: make(chan struct{})}
		sess := NewPWP5Session(context.Background(), c, PWP5SessionConfig{
			SessionID:      301,
			MaxReplayBytes: 64,
		})
		defer func() { _ = sess.Close() }()

		// Fill replay buffer past MaxReplayBytes so WaitReplaySpace blocks.
		sess.reliability.PrepareOutbound(PWP5Frame{Type: PWP5FrameData, StreamID: 1, Payload: make([]byte, 128)}, time.Now())

		errCh := make(chan error, 1)
		go func() {
			_, err := sess.OpenStream(context.Background(), "example.com:443", nil)
			errCh <- err
		}()

		time.Sleep(30 * time.Millisecond)
		_ = sess.Close()

		select {
		case err := <-errCh:
			if err == nil {
				t.Fatalf("expected error from OpenStream after session Close")
			}
		case <-time.After(1 * time.Second):
			t.Fatalf("OpenStream hung in WaitReplaySpace after session Close()")
		}
	})

	t.Run("scheduler_enqueue_unblocks_on_caller_ctx_cancel", func(t *testing.T) {
		blockCh := make(chan struct{})
		bc := &blockingSendCarrier{
			stubPWP5Carrier: stubPWP5Carrier{name: "hydra-16", unreliable: true, recvCh: make(chan struct{})},
			blockCh:         blockCh,
		}
		sess := NewPWP5Session(context.Background(), bc, PWP5SessionConfig{
			SessionID:      302,
			MaxReplayBytes: PWP5DefaultClientReplayBytes,
			MaxQueueBytes:  128,
		})
		defer func() {
			close(blockCh)
			_ = sess.Close()
		}()

		// First frame parks txLoop inside blocking SendFrameRecord; second frame fills the 128B scheduler.
		_, _ = sess.scheduler.tryEnqueueNonBlocking(PWP5PrioInteractive, PWP5Frame{Type: PWP5FrameData, StreamID: 99, Payload: make([]byte, 64)})
		time.Sleep(25 * time.Millisecond)
		_, _ = sess.scheduler.tryEnqueueNonBlocking(PWP5PrioInteractive, PWP5Frame{Type: PWP5FrameData, StreamID: 99, Payload: make([]byte, 200)})

		callerCtx, cancel := context.WithTimeout(context.Background(), 60*time.Millisecond)
		defer cancel()
		start := time.Now()
		st, err := sess.OpenStream(callerCtx, "example.com:443", nil)
		elapsed := time.Since(start)
		if st != nil || !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("expected context.DeadlineExceeded when scheduler full and caller ctx expires, got st=%v err=%v", st, err)
		}
		if elapsed > 1*time.Second {
			t.Fatalf("OpenStream ignored caller ctx deadline (elapsed=%v)", elapsed)
		}
		if gotStreams := sess.ActiveStreamCount(); gotStreams != 0 {
			t.Fatalf("failed OpenStream must clean up stream map entry, got %d streams", gotStreams)
		}
	})
}

type txQueueStubCarrier struct {
	stubPWP5Carrier
	txQ atomic.Int32
}

func (c *txQueueStubCarrier) TxQueueBytes() int { return int(c.txQ.Load()) }

func TestHydra16CanaryLoopSkipBackoffAndTxQueueLimits(t *testing.T) {
	t.Run("tx_queue_reverted_to_6kb", func(t *testing.T) {
		if Hydra16ClientMaxTxQueueBytes != 6*1024 {
			t.Fatalf("expected Hydra16ClientMaxTxQueueBytes == 6144, got %d", Hydra16ClientMaxTxQueueBytes)
		}
	})

	t.Run("canaryLoop_skips_probes_while_unclamped", func(t *testing.T) {
		var probes atomic.Int32
		var zeroKeys PWP5HTTPCodecKeys
		c := newHydra16CarrierBase(Hydra16ClientConfig{
			SNI:              "ai.pixelstore.space",
			AnycastIPs:       []string{"127.0.0.1:443"},
			CanaryInterval:   15 * time.Millisecond,
			InsecureTestOnly: true,
			DisablePreDial:   true,
			CanaryProbeFunc: func(ctx context.Context) error {
				probes.Add(1)
				return errors.New("transient hiccup")
			},
		}, zeroKeys)
		c.unclampedMode.Store(true)
		c.wg.Add(1)
		go c.canaryLoop()

		time.Sleep(75 * time.Millisecond)
		_ = c.Close()

		if probes.Load() != 0 {
			t.Fatalf("canaryLoop must skip probes while unclampedMode=true, got %d probes", probes.Load())
		}
		if !c.IsUnclampedStreamMode() {
			t.Fatalf("healthy unclamped session must stay unclamped")
		}
	})

	t.Run("canaryLoop_bumps_backoff_on_failure", func(t *testing.T) {
		probed := make(chan struct{}, 2)
		var zeroKeys PWP5HTTPCodecKeys
		c := newHydra16CarrierBase(Hydra16ClientConfig{
			SNI:              "ai.pixelstore.space",
			AnycastIPs:       []string{"127.0.0.1:443"},
			CanaryInterval:   15 * time.Millisecond,
			InsecureTestOnly: true,
			DisablePreDial:   true,
			CanaryProbeFunc: func(ctx context.Context) error {
				select {
				case probed <- struct{}{}:
				default:
				}
				return errors.New("16kb clamped")
			},
		}, zeroKeys)
		c.wg.Add(1)
		go c.canaryLoop()

		select {
		case <-probed:
		case <-time.After(1 * time.Second):
			_ = c.Close()
			t.Fatalf("timed out waiting for canaryLoop probe")
		}
		// Give canaryLoop a moment to call bumpCanaryBackoff after ProbeAndMaybeUpgrade returns.
		deadline := time.Now().Add(500 * time.Millisecond)
		for time.Now().Before(deadline) && time.Duration(c.canaryIntervalNs.Load()) < 10*time.Minute {
			time.Sleep(5 * time.Millisecond)
		}
		gotInterval := time.Duration(c.canaryIntervalNs.Load())
		_ = c.Close()

		if gotInterval < 10*time.Minute {
			t.Fatalf("expected canaryLoop to bump backoff to >=10m on failure, got %v", gotInterval)
		}
	})

	t.Run("maintenanceLoop_gates_retrans_at_4096_and_scheduler_headroom", func(t *testing.T) {
		c := &txQueueStubCarrier{
			stubPWP5Carrier: stubPWP5Carrier{name: "hydra-16", unreliable: true, recvCh: make(chan struct{})},
		}
		c.txQ.Store(4096) // exactly at reverted 4096B txBusy threshold (previously allowed up to 8191B)
		sess := NewPWP5Session(context.Background(), c, PWP5SessionConfig{
			SessionID:      401,
			MaxReplayBytes: PWP5DefaultClientReplayBytes,
			MaxQueueBytes:  16384,
		})
		defer func() { _ = sess.Close() }()

		// Insert an overdue reliable frame.
		oldSent := time.Now().Add(-5 * time.Second)
		sess.reliability.PrepareOutbound(PWP5Frame{Type: PWP5FrameData, StreamID: 1, Payload: []byte("abc")}, oldSent)
		sess.reliability.mu.Lock()
		for _, ent := range sess.reliability.unacked {
			ent.sentAt = oldSent
		}
		sess.reliability.mu.Unlock()
		sess.reliability.signalWake()

		time.Sleep(60 * time.Millisecond)
		if got := sess.ReliabilityMetrics().Retransmits; got != 0 {
			t.Fatalf("expected 0 retransmits when carrier TxQueueBytes()==4096, got %d", got)
		}

		// Positive control: dropping below 4096B (4095B) immediately allows due retransmission.
		c.txQ.Store(4095)
		sess.reliability.signalWake()
		retransDeadline := time.Now().Add(500 * time.Millisecond)
		for time.Now().Before(retransDeadline) && sess.ReliabilityMetrics().Retransmits == 0 {
			time.Sleep(10 * time.Millisecond)
		}
		if got := sess.ReliabilityMetrics().Retransmits; got == 0 {
			t.Fatalf("expected positive-control retransmit when carrier TxQueueBytes()==4095, got 0")
		}

		// Verify scheduler headroom guard: with MaxQueueBytes=10000 (headroom=min(12288, 5000)=5000),
		// queuing 6000B leaves qBytes+headroom > MaxQueueBytes so retransmits are suppressed.
		blockCh := make(chan struct{})
		bc := &blockingSendCarrier{
			stubPWP5Carrier: stubPWP5Carrier{name: "hydra-16", unreliable: true, recvCh: make(chan struct{})},
			blockCh:         blockCh,
		}
		sess2 := NewPWP5Session(context.Background(), bc, PWP5SessionConfig{
			SessionID:      402,
			MaxReplayBytes: PWP5DefaultClientReplayBytes,
			MaxQueueBytes:  10000,
		})
		defer func() {
			close(blockCh)
			_ = sess2.Close()
		}()
		_, _ = sess2.scheduler.tryEnqueueNonBlocking(PWP5PrioBulk, PWP5Frame{Type: PWP5FrameData, StreamID: 2, Payload: make([]byte, 3000)})
		time.Sleep(25 * time.Millisecond)
		_, _ = sess2.scheduler.tryEnqueueNonBlocking(PWP5PrioBulk, PWP5Frame{Type: PWP5FrameData, StreamID: 2, Payload: make([]byte, 6000)})
		sess2.reliability.PrepareOutbound(PWP5Frame{Type: PWP5FrameData, StreamID: 2, Payload: []byte("overdue")}, oldSent)
		sess2.reliability.mu.Lock()
		for _, ent := range sess2.reliability.unacked {
			ent.sentAt = oldSent
		}
		sess2.reliability.mu.Unlock()
		sess2.reliability.signalWake()

		time.Sleep(60 * time.Millisecond)
		if got := sess2.ReliabilityMetrics().Retransmits; got != 0 {
			t.Fatalf("expected 0 retransmits when scheduler lacks headroom, got %d", got)
		}
	})

	t.Run("exchangeOnce_reports_txRespCapped_and_preserves_hotSatStreak", func(t *testing.T) {
		sec := sha256.Sum256([]byte("test-edge-secret"))
		keys, err := DerivePWP5HTTPKeys(sec[:], make([]byte, 16))
		if err != nil {
			t.Fatalf("DerivePWP5HTTPKeys: %v", err)
		}
		var reqNum atomic.Int32
		var observedStreakOnSecondReq atomic.Int32
		observedStreakOnSecondReq.Store(-1)
		secondReqSeen := make(chan struct{})
		releaseSecondReq := make(chan struct{})
		var carrierRef atomic.Pointer[Hydra16ClientCarrier]

		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			n := reqNum.Add(1)
			if n == 3 {
				// Request 1 = direct exchangeOnce test; Request 2 = workerLoop TX-capped upload;
				// Request 3 = workerLoop's immediate follow-up poll right after processing Request 2.
				if cur := carrierRef.Load(); cur != nil {
					observedStreakOnSecondReq.Store(cur.hotSatStreak.Load())
				}
				close(secondReqSeen)
				<-releaseSecondReq
			}
			w.Header().Set("Content-Type", "application/octet-stream")
			w.WriteHeader(http.StatusOK)
		}))
		defer func() {
			close(releaseSecondReq)
			srv.Close()
		}()

		c := newHydra16CarrierBase(Hydra16ClientConfig{
			BaseURL:          srv.URL,
			InsecureTestOnly: true,
			DisablePreDial:   true,
			Workers:          1,
		}, keys)
		carrierRef.Store(c)
		defer c.Close()

		bigFrame, err := (PWP5Frame{Type: PWP5FrameData, StreamID: 1, Payload: make([]byte, 2000)}).Marshal()
		if err != nil {
			t.Fatalf("Marshal: %v", err)
		}
		rxCount, _, usedTx, txRespCapped, _, err := c.exchangeOnce(0, [][]byte{bigFrame}, 5120, false)
		if err != nil {
			t.Fatalf("exchangeOnce: %v", err)
		}
		if rxCount != 0 || usedTx != 1 || !txRespCapped {
			t.Fatalf("expected rxCount=0 usedTx=1 txRespCapped=true for 2000B frame under 5120B budget, got rx=%d tx=%d capped=%v", rxCount, usedTx, txRespCapped)
		}

		// Run workerLoop for one TX-capped upload and verify hotSatStreak is preserved right after Request 2 completes.
		c.hotSatStreak.Store(3)
		c.txMu.Lock()
		c.txQueue = append(c.txQueue, bigFrame)
		c.txQueueBytes = len(bigFrame)
		c.txMu.Unlock()
		c.wg.Add(1)
		go c.workerLoop(1)

		select {
		case <-secondReqSeen:
		case <-time.After(1 * time.Second):
			_ = c.Close()
			t.Fatalf("timed out waiting for workerLoop follow-up poll after TX-capped upload")
		}
		got := observedStreakOnSecondReq.Load()
		_ = c.Close()
		if got != 3 {
			t.Fatalf("workerLoop must NOT reset hotSatStreak on TX-capped response, got %d (want 3)", got)
		}
	})
}

func TestLocalProxyRelayHalfCloseSetsReadDeadline(t *testing.T) {
	srv := NewLocalProxyServer(LocalProxyOptions{Headless: true})
	defer srv.Close()

	aLocal, aPeer := net.Pipe()
	bLocal, bPeer := net.Pipe()
	defer aLocal.Close()
	defer aPeer.Close()
	defer bLocal.Close()
	defer bPeer.Close()

	var eventsMu sync.Mutex
	var events []string
	spyB := newTrackingMockConn(bLocal, func(ev string) {
		eventsMu.Lock()
		events = append(events, ev)
		eventsMu.Unlock()
	})

	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _, _ = srv.relayBidirectionalWithErr(aLocal, spyB)
	}()

	// Drain client->remote bytes on bPeer so io.CopyBuffer(spyB, aLocal) finishes cleanly on client FIN.
	go func() {
		_, _ = io.Copy(io.Discard, bPeer)
	}()

	// Client sends payload and performs clean FIN (Close -> io.CopyBuffer returns nil).
	beforeFIN := time.Now()
	_, _ = aPeer.Write([]byte("hello"))
	_ = aPeer.Close()

	var gotDeadline time.Time
	select {
	case gotDeadline = <-spyB.deadlineSet:
	case <-time.After(1 * time.Second):
		t.Fatalf("expected relayBidirectionalWithErr to call b.SetReadDeadline after clean client FIN")
	}
	// Close bPeer now so the relay exits immediately without waiting 5s.
	_ = bPeer.Close()
	select {
	case <-done:
	case <-time.After(1 * time.Second):
		t.Fatalf("relayBidirectionalWithErr did not return after bPeer close")
	}

	if spyB.closeWrites.Load() != 1 {
		t.Fatalf("expected b.CloseWrite() to be called once, got %d", spyB.closeWrites.Load())
	}
	delta := gotDeadline.Sub(beforeFIN)
	if delta < 3500*time.Millisecond || delta > 7*time.Second {
		t.Fatalf("expected half-close read deadline ~5s after client FIN, got %v", delta)
	}
	eventsMu.Lock()
	gotEvents := append([]string(nil), events...)
	eventsMu.Unlock()
	if len(gotEvents) < 2 || gotEvents[0] != "CloseWrite" || gotEvents[1] != "SetReadDeadline" {
		t.Fatalf("expected CloseWrite before SetReadDeadline on clean client FIN, got %v", gotEvents)
	}
}

func TestWatchdogSustainedHydra16CongestionAndDiagMatrix(t *testing.T) {
	t.Run("watchdog_migrates_after_3_consecutive_congested_hydra16_ticks", func(t *testing.T) {
		cfg := DefaultEngineConfig()
		cfg.Nodes = nil
		cfg.V5Transports = nil
		m := NewMuxManager(cfg, nil)
		defer m.Close()

		hydraStub := &stubPWP5Carrier{name: "hydra-16", unreliable: true, recvCh: make(chan struct{})}
		sess := NewPWP5Session(context.Background(), hydraStub, PWP5SessionConfig{
			SessionID:      501,
			MaxReplayBytes: PWP5DefaultClientReplayBytes,
		})
		defer func() { _ = sess.Close() }()

		if _, err := sess.OpenStream(context.Background(), "cloudcode-pa.googleapis.com:443", nil); err != nil {
			t.Fatalf("OpenStream: %v", err)
		}
		m.pwp5Mu.Lock()
		m.pwp5Sess = sess
		m.pwp5Label = "Hydra-16:NL-Edge-443"
		m.pwp5Mu.Unlock()

		now := time.Now()
		// Fresh lastRx (7ms ago) + unackedAge 2.5s (below 6s stallThresh, mimicking incident log).
		sess.lastRxNano.Store(now.Add(-7 * time.Millisecond).UnixNano())
		sess.reliability.mu.Lock()
		for _, ent := range sess.reliability.unacked {
			ent.firstSentAt = now.Add(-2500 * time.Millisecond)
			ent.sentAt = now.Add(-2500 * time.Millisecond)
		}
		sess.reliability.mu.Unlock()

		// 2 congested ticks must NOT trigger migration yet.
		m.checkPWP5SessionWatchdog(sess, "ai", false, now)
		m.checkPWP5SessionWatchdog(sess, "ai", false, now)
		time.Sleep(30 * time.Millisecond)
		if sess.Closed() {
			t.Fatalf("watchdog must wait for 3 consecutive congested ticks, closed after 2")
		}

		// A healthy tick resets the streak.
		sess.reliability.mu.Lock()
		for _, ent := range sess.reliability.unacked {
			ent.firstSentAt = now.Add(-500 * time.Millisecond)
		}
		sess.reliability.mu.Unlock()
		m.checkPWP5SessionWatchdog(sess, "ai", false, now)
		if got := sess.hydraCongestTicks.Load(); got != 0 {
			t.Fatalf("healthy tick must reset hydraCongestTicks to 0, got %d", got)
		}

		// 3 consecutive congested ticks trigger migration (and close orphaned session with no candidates).
		sess.reliability.mu.Lock()
		for _, ent := range sess.reliability.unacked {
			ent.firstSentAt = now.Add(-2500 * time.Millisecond)
		}
		sess.reliability.mu.Unlock()
		m.checkPWP5SessionWatchdog(sess, "ai", false, now)
		m.checkPWP5SessionWatchdog(sess, "ai", false, now)
		m.checkPWP5SessionWatchdog(sess, "ai", false, now)

		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) && !sess.Closed() {
			time.Sleep(15 * time.Millisecond)
		}
		if !sess.Closed() {
			t.Fatalf("expected 3 consecutive congested hydra-16 ticks to trigger migration/close")
		}
	})

	t.Run("diag_matrix_uses_manager_dial_control_and_dynamic_secondary_target", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen: %v", err)
		}
		defer ln.Close()
		go func() {
			for {
				c, aErr := ln.Accept()
				if aErr != nil {
					return
				}
				_ = c.Close()
			}
		}()

		cfg := DefaultEngineConfig()
		cfg.V5Transports = []V5TransportEntry{
			{ID: "ptls-nl-heise", Region: "NL", Carrier: "phantom-tls", Endpoint: "46.8.112.107:443", SNI: "www.heise.de"},
			{ID: "ptls-at-heise", Region: "AT", Carrier: "phantom-tls", Endpoint: "45.88.183.168:443", SNI: "www.heise.de"},
		}
		secSpec := resolveDiagSecondaryDirectTarget(cfg, diagMatrixDirectNLHost, 443)
		if secSpec.host != "45.88.183.168" || secSpec.port != 443 {
			t.Fatalf("expected dynamic secondary DiagMatrix target 45.88.183.168:443, got %s:%d (%s)", secSpec.host, secSpec.port, secSpec.label)
		}

		// Managed cluster direct IP listed only in cfg.Nodes (no V5Transports) must NOT be skipped by isClusterHost,
		// and empty region must NOT pass "" hint to match an unrelated loopback node.
		nodesOnlyCfg := DefaultEngineConfig()
		nodesOnlyCfg.ActiveNode = NodeConfig{Name: "NL-Edge-443", Host: diagMatrixDirectNLHost, Port: 443, PWP5: true, Mux: true}
		nodesOnlyCfg.V5Transports = nil
		nodesOnlyCfg.Nodes = []NodeConfig{
			{Name: "Loopback-Test", Host: "127.0.0.1", Port: 9999, PWP5: false, Mux: false},
			{Name: "AT-Standby", Host: "45.88.183.168", Port: 443, PWP5: true, Mux: true, Region: ""},
		}
		nodesOnlySpec := resolveDiagSecondaryDirectTarget(nodesOnlyCfg, diagMatrixDirectNLHost, 443)
		if nodesOnlySpec.host != "45.88.183.168" || nodesOnlySpec.port != 443 {
			t.Fatalf("expected Nodes fallback to pick managed standby IP 45.88.183.168:443, got %s:%d (%s)", nodesOnlySpec.host, nodesOnlySpec.port, nodesOnlySpec.label)
		}

		// Verify RunDiagMatrix falls back to m.getDialControl() when dialCtrl == nil.
		host, portStr, _ := net.SplitHostPort(ln.Addr().String())
		port, _ := strconv.Atoi(portStr)
		loopCfg := DefaultEngineConfig()
		loopCfg.Nodes = []NodeConfig{
			{Name: "Direct-NL", Host: host, Port: port, PWP5: true, Mux: true},
		}
		loopCfg.V5Transports = nil
		m := NewMuxManager(loopCfg, nil)
		defer m.Close()

		var dialCtrlCalls atomic.Int32
		m.SetDialControlProvider(func() func(network, address string, c syscall.RawConn) error {
			return func(network, address string, c syscall.RawConn) error {
				dialCtrlCalls.Add(1)
				return nil
			}
		})

		ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
		defer cancel()
		_ = m.RunDiagMatrix(ctx, loopCfg, nil, nil)
		if dialCtrlCalls.Load() == 0 {
			t.Fatalf("expected RunDiagMatrix with dialCtrl=nil to fall back to m.getDialControl()")
		}
	})

	t.Run("cross_origin_upgrade_dials_phantom_and_does_not_poison_neg_cache_on_stop", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen: %v", err)
		}
		defer ln.Close()

		accepted := make(chan struct{}, 1)
		release := make(chan struct{})
		defer close(release)
		go func() {
			c, aErr := ln.Accept()
			if aErr != nil {
				return
			}
			defer c.Close()
			select {
			case accepted <- struct{}{}:
			default:
			}
			<-release
		}()

		cfg := DefaultEngineConfig()
		cfg.TransportProfile = "auto"
		cfg.V5Transports = []V5TransportEntry{
			{
				ID:       "ptls-nl-heise",
				Region:   "NL",
				Carrier:  "phantom-tls",
				Endpoint: ln.Addr().String(),
				SNI:      "www.heise.de",
			},
		}
		m := NewMuxManager(cfg, nil)
		m.insecureTest = true

		hydraStub := &stubPWP5Carrier{name: "hydra-16", unreliable: true, recvCh: make(chan struct{})}
		sess := NewPWP5Session(context.Background(), hydraStub, PWP5SessionConfig{
			SessionID:      502,
			MaxReplayBytes: PWP5DefaultClientReplayBytes,
		})
		defer func() { _ = sess.Close() }()

		// originHost differs from vtHost (ws.pixelstore.space vs 127.0.0.1) — previously skipped as dead code!
		m.pwp5Mu.Lock()
		m.pwp5Sess = sess
		m.pwp5Label = "Hydra-16:Cloudflare-CDN-WS"
		m.pwp5OriginHost = "ws.pixelstore.space"
		m.pwp5Mu.Unlock()

		done := make(chan struct{})
		go func() {
			defer close(done)
			m.TryUpgradeFromHydra16ToPhantomTLS()
		}()

		select {
		case <-accepted:
		case <-time.After(2 * time.Second):
			m.Close()
			t.Fatalf("expected cross-origin TryUpgradeFromHydra16ToPhantomTLS to dial Phantom-TLS endpoint")
		}

		// Canceling manager stopCtx mid-upgrade must NOT poison phantomNegCache.
		m.Close()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatalf("TryUpgradeFromHydra16ToPhantomTLS did not exit promptly on m.Close()")
		}
		if m.isPhantomNegCached(m.currentNetFingerprint(), "ptls-nl-heise") {
			t.Fatalf("TryUpgradeFromHydra16ToPhantomTLS must NOT poison phantomNegCache when m.stopCtx is canceled")
		}
	})
}

type frameFeedCarrier struct {
	name   string
	rxCh   chan []byte
	closeC chan struct{}
	closed atomic.Bool
}

func (c *frameFeedCarrier) SendFrameRecord(_ context.Context, _ []byte) error {
	if c.closed.Load() {
		return errors.New("closed")
	}
	return nil
}

func (c *frameFeedCarrier) RecvFrameRecord(ctx context.Context) ([]byte, error) {
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-c.closeC:
		return nil, io.EOF
	case b := <-c.rxCh:
		return b, nil
	}
}

func (c *frameFeedCarrier) IsReliableStream() bool { return true }
func (c *frameFeedCarrier) Name() string           { return c.name }
func (c *frameFeedCarrier) Close() error {
	if c.closed.CompareAndSwap(false, true) && c.closeC != nil {
		close(c.closeC)
	}
	return nil
}

func TestCarrierAgeMonotonicAcrossFramesAndResetOnSwitch(t *testing.T) {
	c1 := &frameFeedCarrier{name: "phantom-tls", rxCh: make(chan []byte, 4), closeC: make(chan struct{})}
	sess := NewPWP5Session(context.Background(), c1, PWP5SessionConfig{
		SessionID:      701,
		MaxReplayBytes: PWP5DefaultClientReplayBytes,
	})
	defer func() { _ = sess.Close() }()

	sess.carrierAttachedNano.Store(time.Now().Add(-60 * time.Second).UnixNano())
	sess.pingRTTNanos.Store(int64(1500 * time.Millisecond))
	sess.lastPongNanos.Store(time.Now().UnixNano())
	sess.lastPongRawRTTNanos.Store(int64(1500 * time.Millisecond))
	sess.rttNanos.Store(int64(1500 * time.Millisecond))
	sess.phantomDegradeTicks.Store(2)

	wasteWire, err := (PWP5Frame{Type: PWP5FrameWaste, Payload: []byte("ok")}).Marshal()
	if err != nil {
		t.Fatalf("marshal waste frame: %v", err)
	}
	c1.rxCh <- wasteWire

	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) && sess.rxBytes.Load() == 0 {
		time.Sleep(5 * time.Millisecond)
	}
	if sess.rxBytes.Load() == 0 {
		t.Fatal("expected runCarrierReader to deliver frame")
	}
	if age := sess.CarrierAge(time.Now()); age < 55*time.Second {
		t.Fatalf("CarrierAge must NOT reset on incoming frames: got %v", age)
	}

	c2 := &frameFeedCarrier{name: "phantom-tls", rxCh: make(chan []byte, 4), closeC: make(chan struct{})}
	if err := sess.SwitchCarrierWithPeerAck(c2, 0, 0, false); err != nil {
		t.Fatalf("SwitchCarrierWithPeerAck: %v", err)
	}
	if got := sess.phantomDegradeTicks.Load(); got != 0 {
		t.Fatalf("expected phantomDegradeTicks reset on switch, got %d", got)
	}
	if raw, age := sess.LastPongRawRTT(); raw != 0 || age != -1 {
		t.Fatalf("expected LastPongRawRTT reset on switch, got raw=%v age=%v", raw, age)
	}
	if _, _, _, rtt := sess.Stats(); rtt != 0 {
		t.Fatalf("expected Stats() rtt reset on switch, got %v", rtt)
	}
}

func TestGraduatedPhantomNegCacheAndHydrationNoStretch(t *testing.T) {
	store := NewNetProfileStore(filepath.Join(t.TempDir(), "net_profile_v1.json"))
	defer store.Close()

	cfg := DefaultEngineConfig()
	m := NewMuxManager(cfg, nil)
	m.netProfiles = store
	defer m.Close()

	netFP := m.currentNetFingerprint()
	vtID := "ptls-at-heise"

	// 1. 1st transient failure -> 90s in-memory only (NOT persisted to netProfiles).
	m.recordPhantomFailure(netFP, vtID, context.DeadlineExceeded)
	if !m.isPhantomNegCached(netFP, vtID) {
		t.Fatalf("expected %s to be negative-cached after 1st transient failure", vtID)
	}
	if ent, ok := store.Get(netFP); ok && ent.PhantomNegUntil[vtID] > 0 {
		t.Fatalf("1st transient failure must NOT persist 10m disk ban: %+v", ent.PhantomNegUntil)
	}

	// 2. Concurrent/duplicate failure inside active neg-cache window must NOT escalate to disk ban.
	m.recordPhantomFailure(netFP, vtID, context.DeadlineExceeded)
	if ent, ok := store.Get(netFP); ok && ent.PhantomNegUntil[vtID] > 0 {
		t.Fatalf("duplicate failure during active 90s window must NOT escalate to disk: %+v", ent.PhantomNegUntil)
	}

	// 3. Simulate 90s expiry + past 10s debounce -> 2nd transient failure escalates to 10m + disk.
	m.phantomNegMu.Lock()
	m.phantomNegCache[phantomNegKey(netFP, vtID)] = time.Now().Add(-time.Second)
	ft := m.phantomTransientFails[phantomNegKey(netFP, vtID)]
	ft.lastAt = time.Now().Add(-15 * time.Second)
	m.phantomTransientFails[phantomNegKey(netFP, vtID)] = ft
	m.phantomNegMu.Unlock()

	m.recordPhantomFailure(netFP, vtID, context.DeadlineExceeded)
	if ent, ok := store.Get(netFP); !ok || ent.PhantomNegUntil[vtID] == 0 {
		t.Fatalf("expected 2nd transient failure within 5m window to persist 10m disk ban")
	}

	// 4. Genuine partial-bytes ErrTSPUFreeze16KB -> immediate 10m + disk; 0-byte timeout -> NOT ErrTSPUFreeze16KB.
	m.recordPhantomFailure(netFP, "ptls-16kb", fmt.Errorf("%w: read 16384/36864", ErrTSPUFreeze16KB))
	if ent, ok := store.Get(netFP); !ok || ent.PhantomNegUntil["ptls-16kb"] == 0 {
		t.Fatalf("expected genuine ErrTSPUFreeze16KB to persist 10m disk ban immediately")
	}

	deadStub := &stubPWP5Carrier{name: "phantom-tls", recvCh: make(chan struct{})}
	deadSess := NewPWP5Session(context.Background(), deadStub, PWP5SessionConfig{SessionID: 702, MaxReplayBytes: PWP5DefaultClientReplayBytes})
	defer func() { _ = deadSess.Close() }()
	probeErr := probePWP5Session36KB(context.Background(), deadSess, 40*time.Millisecond)
	if probeErr == nil || errors.Is(probeErr, ErrTSPUFreeze16KB) {
		t.Fatalf("0-byte 36KB probe timeout must NOT be classified as ErrTSPUFreeze16KB, got %v", probeErr)
	}

	// 5. Hydration with 30s remaining TTL must NOT stretch to 10m.
	shortUntil := time.Now().Add(30 * time.Second)
	m.recordPhantomNegCacheUntil(netFP, "ptls-hydrate", shortUntil)
	m.phantomNegMu.Lock()
	gotUntil := m.phantomNegCache[phantomNegKey(netFP, "ptls-hydrate")]
	m.phantomNegMu.Unlock()
	if rem := time.Until(gotUntil); rem <= 15*time.Second || rem > 40*time.Second {
		t.Fatalf("expected hydrated TTL ~30s without 10m stretch, got %v", rem)
	}
}

func TestWatchdogPhantomSustainedDegradationAndAutoCrossOriginMBB(t *testing.T) {
	resetRTT := func() {
		v5PhantomRTTMu.Lock()
		v5PhantomRTTCache = make(map[string]v5PhantomRTTEntry)
		v5PhantomRTTMu.Unlock()
	}
	resetRTT()
	defer resetRTT()

	cfg := DefaultEngineConfig()
	cfg.TransportProfile = "auto"
	cfg.PreferredRegion = "auto"
	cfg.V5Transports = []V5TransportEntry{
		{ID: "ptls-nl-heise", Region: "NL", Carrier: "phantom-tls", Endpoint: "46.8.112.107:443", SNI: "www.heise.de"},
		{ID: "ptls-at-heise", Region: "AT", Carrier: "phantom-tls", Endpoint: "45.88.183.168:443", SNI: "www.heise.de"},
	}
	m := NewMuxManager(cfg, nil)
	defer m.Close()

	// 1. Stale Pong (> 25s) with high rawRTT must NOT trip phantomDegradeTicks.
	ptStub := &stubPWP5Carrier{name: "phantom-tls", recvCh: make(chan struct{})}
	sess := NewPWP5Session(context.Background(), ptStub, PWP5SessionConfig{
		SessionID:      703,
		MaxReplayBytes: PWP5DefaultClientReplayBytes,
	})
	defer func() { _ = sess.Close() }()
	if _, err := sess.OpenStream(context.Background(), "example.com:443", nil); err != nil {
		t.Fatalf("OpenStream: %v", err)
	}
	sess.reliability.mu.Lock()
	sess.reliability.unacked = make(map[uint64]*pwp5InflightEntry)
	sess.reliability.unackedBytes = 0
	sess.reliability.mu.Unlock()
	sess.lastRxNano.Store(time.Now().UnixNano())
	sess.lastPongNanos.Store(time.Now().Add(-35 * time.Second).UnixNano())
	sess.lastPongRawRTTNanos.Store(int64(1800 * time.Millisecond))

	m.checkPWP5SessionWatchdog(sess, "ai", false, time.Now())
	if got := sess.phantomDegradeTicks.Load(); got != 0 {
		t.Fatalf("stale Pong must not increment phantomDegradeTicks, got %d", got)
	}

	// 2. Bulk session saturation must NOT increment phantomDegradeTicks or degrade originHost.
	sess.lastPongNanos.Store(time.Now().UnixNano())
	m.checkPWP5SessionWatchdog(sess, "media", true, time.Now())
	if got := sess.phantomDegradeTicks.Load(); got != 0 {
		t.Fatalf("bulk session must not trip phantomDegradeTicks, got %d", got)
	}

	// 3. Fresh Pong >= 1200ms for 3 ticks on primary AI Phantom-TLS triggers migration, degrades originHost & invalidates RTT cache.
	v5PhantomRTTMu.Lock()
	v5PhantomRTTCache["46.8.112.107:443"] = v5PhantomRTTEntry{rtt: 50 * time.Millisecond, ok: true, expiresAt: time.Now().Add(3 * time.Minute)}
	v5PhantomRTTMu.Unlock()
	m.pwp5Mu.Lock()
	m.pwp5Sess = sess
	m.pwp5Label = "Phantom-TLS:ptls-nl-heise"
	m.pwp5OriginHost = "46.8.112.107"
	m.pwp5Mu.Unlock()

	for tick := 0; tick < 3; tick++ {
		sess.lastPongNanos.Store(time.Now().UnixNano())
		sess.lastPongRawRTTNanos.Store(int64(1800 * time.Millisecond))
		m.checkPWP5SessionWatchdog(sess, "ai", false, time.Now())
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && !m.isPhantomHostDegraded("46.8.112.107") {
		time.Sleep(15 * time.Millisecond)
	}
	if !m.isPhantomHostDegraded("46.8.112.107") {
		t.Fatalf("expected 3 consecutive degraded Phantom-TLS ticks to mark 46.8.112.107 degraded")
	}
	v5PhantomRTTMu.Lock()
	_, rttStillCached := v5PhantomRTTCache["46.8.112.107:443"]
	v5PhantomRTTMu.Unlock()
	if rttStillCached {
		t.Fatalf("expected degraded host RTT cache entry to be invalidated")
	}

	// 4. Non-failClosed sticky region NL keeps NL ordered ahead of AT even when degraded.
	pinnedNL := orderV5TransportsByRegionStrict(cfg.V5Transports, "NL", false)
	if len(pinnedNL) != 2 || pinnedNL[0].ID != "ptls-nl-heise" {
		t.Fatalf("non-failClosed sticky NL must keep NL first, got %+v", pinnedNL)
	}
}

func TestDiagMatrixSummaryNotesPartialDirectFailure(t *testing.T) {
	clsCF, sumCF := classifyDiagMatrix([]DiagMatrixProbe{
		{Target: "Direct-NL (46.8.112.107:443)", TCPMs: 0, Detail: "tcp_fail: timeout"},
		{Target: "Standby-AT (45.88.183.168:443)", TCPMs: 60, TLSOK: true, PhantomOK: true, Probe36KB: true},
		{Target: "Cloudflare (ws.pixelstore.space)", TCPMs: 41, TLSOK: true, Hydra4KBMs: 630, Probe36KB: false},
	})
	if clsCF != "CF_ONLY_16KB" || !strings.Contains(sumCF, "недоступен") {
		t.Fatalf("expected CF_ONLY_16KB noting partial outage, got (%q, %q)", clsCF, sumCF)
	}
	clsOK, sumOK := classifyDiagMatrix([]DiagMatrixProbe{
		{Target: "Direct-NL (46.8.112.107:443)", TCPMs: 0, Detail: "tcp_fail: timeout"},
		{Target: "Standby-AT (45.88.183.168:443)", TCPMs: 60, TLSOK: true, PhantomOK: true, Probe36KB: true},
		{Target: "Cloudflare (ws.pixelstore.space)", TCPMs: 41, TLSOK: true, Probe36KB: true},
	})
	if clsOK != "HEALTHY" || !strings.Contains(sumOK, "недоступен") {
		t.Fatalf("expected HEALTHY noting partial outage, got (%q, %q)", clsOK, sumOK)
	}
}

func TestWatchdogUnackedBlindSpotAckProgressAndBulkStall(t *testing.T) {
	cfg := DefaultEngineConfig()
	cfg.TransportProfile = "auto"
	cfg.PreferredRegion = "auto"
	m := NewMuxManager(cfg, nil)
	defer m.Close()

	// 1. Slow-uplink continuous ACK progress (unackedAge=4.5s, lastAckProgress=now-500ms) must NOT false-trigger stall.
	slowStub := &stubPWP5Carrier{name: "phantom-tls", recvCh: make(chan struct{})}
	slowSess := NewPWP5Session(context.Background(), slowStub, PWP5SessionConfig{
		SessionID:      801,
		MaxReplayBytes: PWP5DefaultClientReplayBytes,
	})
	defer func() { _ = slowSess.Close() }()
	now := time.Now()
	slowSess.reliability.mu.Lock()
	slowSess.reliability.unacked[1] = &pwp5InflightEntry{
		frame:       PWP5Frame{Type: PWP5FrameData, StreamID: 3, ReliableSeq: 1},
		wireBytes:   128,
		firstSentAt: now.Add(-4500 * time.Millisecond),
		sentAt:      now.Add(-4500 * time.Millisecond),
	}
	slowSess.reliability.unackedBytes = 128
	slowSess.reliability.lastAckProgress = now.Add(-500 * time.Millisecond)
	slowSess.reliability.mu.Unlock()
	m.pwp5Mu.Lock()
	m.pwp5Sess = slowSess
	m.pwp5Label = "Phantom-TLS:ptls-at-heise"
	m.pwp5OriginHost = "45.88.183.168"
	m.pwp5Mu.Unlock()

	m.checkPWP5SessionWatchdog(slowSess, "ai", false, now)
	time.Sleep(40 * time.Millisecond)
	if slowSess.Closed() || m.isPhantomHostDegraded("45.88.183.168") {
		t.Fatalf("continuous ACK progress on slow uplink must NOT trigger proactive stall or degrade AT")
	}

	// 2. Closed stream (activeStreams == 0, queuedFrames == 0) with unackedAge=4.5s and NO ACK progress MUST migrate and degrade host.
	stalledStub := &stubPWP5Carrier{name: "phantom-tls", recvCh: make(chan struct{})}
	stalledSess := NewPWP5Session(context.Background(), stalledStub, PWP5SessionConfig{
		SessionID:      802,
		MaxReplayBytes: PWP5DefaultClientReplayBytes,
	})
	defer func() { _ = stalledSess.Close() }()
	stalledSess.reliability.mu.Lock()
	stalledSess.reliability.unacked[1] = &pwp5InflightEntry{
		frame:       PWP5Frame{Type: PWP5FrameFin, StreamID: 3, ReliableSeq: 1},
		wireBytes:   64,
		firstSentAt: now.Add(-4500 * time.Millisecond),
		sentAt:      now.Add(-4500 * time.Millisecond),
	}
	stalledSess.reliability.unackedBytes = 64
	stalledSess.reliability.mu.Unlock()
	m.pwp5Mu.Lock()
	m.pwp5Sess = stalledSess
	m.pwp5Label = "Phantom-TLS:ptls-nl-heise"
	m.pwp5OriginHost = "46.8.112.107"
	m.pwp5Mu.Unlock()

	m.checkPWP5SessionWatchdog(stalledSess, "ai", false, now)
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && !m.isPhantomHostDegraded("46.8.112.107") {
		time.Sleep(15 * time.Millisecond)
	}
	if !m.isPhantomHostDegraded("46.8.112.107") {
		t.Fatalf("expected closed-stream 4.5s unacked stall to trigger migration and degrade 46.8.112.107")
	}

	// 3. Bulk session hard unacked stall (6s > bulk 5s thresh) MUST degrade origin and close bulk without touching AI session.
	aiAliveStub := &stubPWP5Carrier{name: "phantom-tls", recvCh: make(chan struct{})}
	aiAliveSess := NewPWP5Session(context.Background(), aiAliveStub, PWP5SessionConfig{
		SessionID:      803,
		MaxReplayBytes: PWP5DefaultClientReplayBytes,
	})
	defer func() { _ = aiAliveSess.Close() }()
	bulkStub := &stubPWP5Carrier{name: "phantom-tls", recvCh: make(chan struct{})}
	bulkSess := NewPWP5Session(context.Background(), bulkStub, PWP5SessionConfig{
		SessionID:      804,
		MaxReplayBytes: PWP5DefaultClientReplayBytes,
	})
	defer func() { _ = bulkSess.Close() }()
	bulkSess.reliability.mu.Lock()
	bulkSess.reliability.unacked[1] = &pwp5InflightEntry{
		frame:       PWP5Frame{Type: PWP5FrameSyn, StreamID: 5, ReliableSeq: 1},
		wireBytes:   96,
		firstSentAt: now.Add(-6 * time.Second),
		sentAt:      now.Add(-6 * time.Second),
	}
	bulkSess.reliability.unackedBytes = 96
	bulkSess.reliability.mu.Unlock()

	m.pwp5Mu.Lock()
	m.pwp5Sess = aiAliveSess
	m.pwp5Label = "Phantom-TLS:ptls-at-heise"
	m.pwp5OriginHost = "45.88.183.168"
	m.pwp5BulkSess = bulkSess
	m.pwp5BulkLabel = "Phantom-TLS:ptls-nl-svt"
	m.pwp5BulkOriginHost = "198.51.100.77"
	m.pwp5Mu.Unlock()

	m.checkPWP5SessionWatchdog(bulkSess, "media", true, now)
	deadline2 := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline2) && !m.isPhantomHostDegraded("198.51.100.77") {
		time.Sleep(15 * time.Millisecond)
	}
	if !m.isPhantomHostDegraded("198.51.100.77") {
		t.Fatalf("expected stalled bulk session to degrade 198.51.100.77")
	}
	if aiAliveSess.Closed() {
		t.Fatalf("bulk watchdog migration must not disturb healthy AI session")
	}
}

func TestClearNegativeCachesPreservesDegradedHostsAndWakeClears(t *testing.T) {
	path := filepath.Join(t.TempDir(), "net_profile_v1.json")
	store := NewNetProfileStore(path)
	defer store.Close()

	cfg := DefaultEngineConfig()
	m := NewMuxManager(cfg, nil)
	m.netProfiles = store
	defer m.Close()

	netFP := "test-fp-auto"
	m.netFP.Store(netFP)
	m.recordPhantomNegCache(netFP, "ptls-nl-svt")
	m.markPhantomHostDegraded("46.8.112.107", 5*time.Minute)

	m.ClearNegativeCachesForNetFP()
	if m.isPhantomNegCached(netFP, "ptls-nl-svt") {
		t.Fatalf("expected ClearNegativeCachesForNetFP to clear phantomNegCache")
	}
	if !m.isPhantomHostDegraded("46.8.112.107") {
		t.Fatalf("expected ClearNegativeCachesForNetFP to preserve in-memory degraded host")
	}
	if ent, ok := store.Get(netFP); !ok || ent.DegradedHosts["46.8.112.107"] == 0 {
		t.Fatalf("expected ClearNegativeCachesForNetFP to preserve persisted DegradedHosts, got %+v", ent.DegradedHosts)
	}

	// Simulate TriggerInstantWake("network_change") after instantWakeWatchLoop already updated m.netFP.
	m.mu.Lock()
	m.cfg = nil // offline-safe TriggerInstantWake (WarmConnect skips dial cleanly)
	m.mu.Unlock()
	_, _ = m.TriggerInstantWake("network_change")

	curFP := m.currentNetFingerprint()
	if m.isPhantomHostDegraded("46.8.112.107") {
		t.Fatalf("expected TriggerInstantWake(network_change) to clear in-memory degraded host")
	}
	if ent, ok := store.Get(curFP); ok && len(ent.DegradedHosts) != 0 {
		t.Fatalf("expected TriggerInstantWake(network_change) to clear persisted DegradedHosts, got %+v", ent.DegradedHosts)
	}
}

func TestDegradedHostGraduatedTTLAndHydration(t *testing.T) {
	path := filepath.Join(t.TempDir(), "net_profile_v1.json")
	store := NewNetProfileStore(path)
	defer store.Close()

	cfg := DefaultEngineConfig()
	m := NewMuxManager(cfg, nil)
	m.netProfiles = store
	defer m.Close()

	netFP := "test-fp-grad"
	m.netFP.Store(netFP)

	// 1st stall -> 5m; concurrent stall while still active must NOT double-escalate to 15m.
	m.markPhantomHostDegraded("46.8.112.107", phantomHostDegradedTTL)
	m.markPhantomHostDegraded("46.8.112.107", phantomHostDegradedTTL)
	m.phantomNegMu.Lock()
	firstUntil := m.phantomDegradedHosts["46.8.112.107"]
	m.phantomNegMu.Unlock()
	if rem := time.Until(firstUntil); rem < 4*time.Minute || rem > 6*time.Minute {
		t.Fatalf("expected 5m TTL without concurrent double-escalation, got %v", rem)
	}

	// Simulate expiry of 1st ban within 30m window -> 2nd stall escalates to 15m and persists.
	m.phantomNegMu.Lock()
	m.phantomDegradedHosts["46.8.112.107"] = time.Now().Add(-time.Second)
	m.phantomNegMu.Unlock()
	m.markPhantomHostDegraded("46.8.112.107", phantomHostDegradedTTL)
	m.phantomNegMu.Lock()
	secondUntil := m.phantomDegradedHosts["46.8.112.107"]
	m.phantomNegMu.Unlock()
	if rem := time.Until(secondUntil); rem < 14*time.Minute || rem > 16*time.Minute {
		t.Fatalf("expected 2nd stall within 30m window to escalate to 15m, got %v", rem)
	}

	// Fresh MuxManager sharing netProfiles hydrates persisted DegradedHosts.
	m2 := NewMuxManager(cfg, nil)
	m2.netProfiles = store
	defer m2.Close()
	m2.hydrateNetProfileHints(netFP)
	if !m2.isPhantomHostDegraded("46.8.112.107") {
		t.Fatalf("expected fresh MuxManager to hydrate persisted degraded host from NetProfileStore")
	}
}

func TestProbePWP5Session36KBCancelUnblocksImmediately(t *testing.T) {
	stub := &stubPWP5Carrier{name: "phantom-tls", recvCh: make(chan struct{})}
	sess := NewPWP5Session(context.Background(), stub, PWP5SessionConfig{
		SessionID:      805,
		MaxReplayBytes: PWP5DefaultClientReplayBytes,
	})
	defer func() { _ = sess.Close() }()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Feed 1KB once the probe stream opens, then cancel ctx mid-36KB probe.
	go func() {
		deadline := time.Now().Add(500 * time.Millisecond)
		for time.Now().Before(deadline) {
			var sid uint32
			sess.streamsMu.RLock()
			for id := range sess.streams {
				sid = id
				break
			}
			sess.streamsMu.RUnlock()
			if sid != 0 {
				sess.dispatchFrame(PWP5Frame{Type: PWP5FrameData, StreamID: sid, Payload: make([]byte, 1024)})
				time.Sleep(20 * time.Millisecond)
				cancel()
				return
			}
			time.Sleep(5 * time.Millisecond)
		}
	}()

	start := time.Now()
	err := probePWP5Session36KB(ctx, sess, 3*time.Second)
	elapsed := time.Since(start)
	if err == nil {
		t.Fatalf("expected canceled 36KB probe to return error")
	}
	if elapsed > 400*time.Millisecond {
		t.Fatalf("expected canceled 36KB probe to unblock immediately, took %v", elapsed)
	}
	if errors.Is(err, ErrTSPUFreeze16KB) {
		t.Fatalf("canceled 36KB probe must NOT be classified as ErrTSPUFreeze16KB, got %v", err)
	}
}

func TestSoftDegradationCadenceUploadGuardAndLastSessionPreservation(t *testing.T) {
	cfg := DefaultEngineConfig()
	cfg.TransportProfile = "auto"
	cfg.PreferredRegion = "auto"
	cfg.V5Transports = []V5TransportEntry{
		{ID: "ptls-at-heise", Region: "AT", Carrier: "phantom-tls", Endpoint: "45.88.183.168:443", SNI: "www.heise.de"},
	}
	m := NewMuxManager(cfg, nil)
	defer m.Close()

	stub := &stubPWP5Carrier{name: "phantom-tls", recvCh: make(chan struct{})}
	sess := NewPWP5Session(context.Background(), stub, PWP5SessionConfig{
		SessionID:      901,
		MaxReplayBytes: PWP5DefaultClientReplayBytes,
	})
	defer func() { _ = sess.Close() }()
	if _, err := sess.OpenStream(context.Background(), "example.com:443", nil); err != nil {
		t.Fatalf("OpenStream: %v", err)
	}
	sess.lastRxNano.Store(time.Now().UnixNano())

	m.pwp5Mu.Lock()
	m.pwp5Sess = sess
	m.pwp5Label = "Phantom-TLS:ptls-at-heise"
	m.pwp5OriginHost = "45.88.183.168"
	m.pwp5Mu.Unlock()

	now := time.Now()
	sess.lastPongNanos.Store(now.UnixNano())
	sess.lastPongRawRTTNanos.Store(int64(1500 * time.Millisecond))

	// 1. Fast 2.5s tick (allowSlowDegrade=false) must NOT increment phantomDegradeTicks.
	m.checkPWP5SessionWatchdogWithTick(sess, "ai", false, now, false)
	m.checkPWP5SessionWatchdogWithTick(sess, "ai", false, now, false)
	if got := sess.phantomDegradeTicks.Load(); got != 0 {
		t.Fatalf("allowSlowDegrade=false must not increment phantomDegradeTicks, got %d", got)
	}

	// 2. Unacked=2.5s with flowing ACKs (lastAckProgress=now-150ms) during upload must NOT increment ticks.
	sess.lastPongRawRTTNanos.Store(int64(200 * time.Millisecond))
	sess.reliability.mu.Lock()
	sess.reliability.unacked[1] = &pwp5InflightEntry{
		frame:       PWP5Frame{Type: PWP5FrameData, StreamID: 3, ReliableSeq: 1},
		wireBytes:   128,
		firstSentAt: now.Add(-2500 * time.Millisecond),
		sentAt:      now.Add(-2500 * time.Millisecond),
	}
	sess.reliability.unackedBytes = 128
	sess.reliability.lastAckProgress = now.Add(-150 * time.Millisecond)
	sess.reliability.mu.Unlock()
	m.checkPWP5SessionWatchdogWithTick(sess, "ai", false, now, true)
	if got := sess.phantomDegradeTicks.Load(); got != 0 {
		t.Fatalf("flowing ACKs on upload must not trip soft degradation, got %d", got)
	}

	// 3. Stale Pong (pongAge=10s > 8s) with high rawRTT must NOT increment ticks.
	sess.reliability.mu.Lock()
	sess.reliability.unacked = make(map[uint64]*pwp5InflightEntry)
	sess.reliability.unackedBytes = 0
	sess.reliability.lastAckProgress = time.Time{}
	sess.reliability.mu.Unlock()
	sess.lastPongNanos.Store(now.Add(-10 * time.Second).UnixNano())
	sess.lastPongRawRTTNanos.Store(int64(1500 * time.Millisecond))
	m.checkPWP5SessionWatchdogWithTick(sess, "ai", false, now, true)
	if got := sess.phantomDegradeTicks.Load(); got != 0 {
		t.Fatalf("10s-old Pong must not increment phantomDegradeTicks (8s window), got %d", got)
	}

	// 4. 3 slow ticks with fresh rawRTT=1500ms when NO alternative origin is reachable degrades AT
	//    while preserving the active live session and all its streams!
	for tick := 0; tick < 3; tick++ {
		curNow := time.Now()
		sess.lastPongNanos.Store(curNow.UnixNano())
		sess.lastPongRawRTTNanos.Store(int64(1500 * time.Millisecond))
		m.checkPWP5SessionWatchdogWithTick(sess, "ai", false, curNow, true)
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && !m.isPhantomHostDegraded("45.88.183.168") {
		time.Sleep(15 * time.Millisecond)
	}
	if !m.isPhantomHostDegraded("45.88.183.168") {
		t.Fatalf("expected 45.88.183.168 marked degraded after 3 soft-degradation ticks")
	}
	time.Sleep(100 * time.Millisecond)
	if sess.Closed() || sess.IsDraining() {
		t.Fatalf("soft degradation without reachable alternative must keep live session open")
	}
	m.pwp5Mu.Lock()
	curSess := m.pwp5Sess
	m.pwp5Mu.Unlock()
	if curSess != sess {
		t.Fatalf("expected active pwp5Sess to remain preserved")
	}
}

func TestDirectMuxSkipsDNSAliasResolvingToExcludedOrDegradedIP(t *testing.T) {
	cfg := DefaultEngineConfig()
	m := NewMuxManager(cfg, nil)
	defer m.Close()

	m.markPhantomHostDegraded("46.8.112.107", 5*time.Minute)
	resolved := []string{"45.88.183.168", "46.8.112.107", "78.17.144.143"}
	got := m.filterDialIPs(resolved, "45.88.183.168", true)
	if len(got) != 1 || got[0] != "78.17.144.143" {
		t.Fatalf("expected excluded 45.88.183.168 and degraded 46.8.112.107 dropped, got %v", got)
	}
	gotAny := m.filterHydraAnycastAddrs([]string{"45.88.183.168:443", "46.8.112.107:443", "78.17.144.143:443"}, "45.88.183.168", true)
	if len(gotAny) != 1 || gotAny[0] != "78.17.144.143:443" {
		t.Fatalf("expected clean 78.17.144.143:443 only, got %v", gotAny)
	}
}

func TestReevaluateManifestUpdateOriginDiffAndRTTDecision(t *testing.T) {
	prev := &ManifestDocument{
		Ver: 179606019,
		Nodes: []NodeConfig{
			{Name: "AT-Primary", Host: "45.88.183.168", Region: "AT"},
			{Name: "NL-Edge-443", Host: "46.8.112.107", Region: "NL"},
		},
		V5Transports: []V5TransportEntry{
			{ID: "ptls-at-heise", Region: "AT", Carrier: "phantom-tls", Endpoint: "45.88.183.168:443"},
			{ID: "ptls-nl-heise", Region: "NL", Carrier: "phantom-tls", Endpoint: "46.8.112.107:443"},
		},
	}
	added := &ManifestDocument{
		Ver: 179606020,
		Nodes: []NodeConfig{
			{Name: "AT-Primary", Host: "45.88.183.168", Region: "AT"},
			{Name: "FI-Edge-443", Host: "78.17.144.143", Region: "fi"},
		},
		V5Transports: []V5TransportEntry{
			{ID: "ptls-at-heise", Region: "AT", Carrier: "phantom-tls", Endpoint: "45.88.183.168:443"},
			{ID: "fi-phantom-443", Region: "FI", Carrier: "phantom-tls", Endpoint: "78.17.144.143:443"},
		},
	}

	newV5, newHosts, activeRemoved := diffManifestOrigins(prev, added)
	if len(newV5) != 1 || newV5[0].ID != "fi-phantom-443" || !newHosts["78.17.144.143"] {
		t.Fatalf("expected newly added FI origin, got newV5=%+v newHosts=%v", newV5, newHosts)
	}
	if activeRemoved("45.88.183.168") {
		t.Fatalf("45.88.183.168 is still present, must not be marked removed")
	}
	if !activeRemoved("46.8.112.107") {
		t.Fatalf("46.8.112.107 was removed in new manifest, expected activeRemoved=true")
	}

	// FI 30ms vs healthy AT 125ms -> adopt.
	if !shouldAdoptNewOriginByRTT(false, v5PhantomRTTEntry{ok: true, rtt: 125 * time.Millisecond}, v5PhantomRTTEntry{ok: true, rtt: 30 * time.Millisecond}) {
		t.Fatalf("expected 30ms FI to be adopted over 125ms AT")
	}
	// Degraded current host with clean new origin -> adopt even with similar RTT.
	if !shouldAdoptNewOriginByRTT(true, v5PhantomRTTEntry{ok: true, rtt: 40 * time.Millisecond}, v5PhantomRTTEntry{ok: true, rtt: 55 * time.Millisecond}) {
		t.Fatalf("expected clean new origin adopted when current origin is degraded")
	}
	// Already fast clean current host (40ms vs 55ms, or 30ms vs 25ms) -> do NOT flap.
	if shouldAdoptNewOriginByRTT(false, v5PhantomRTTEntry{ok: true, rtt: 40 * time.Millisecond}, v5PhantomRTTEntry{ok: true, rtt: 55 * time.Millisecond}) {
		t.Fatalf("must not flap when new origin is slower")
	}
	if shouldAdoptNewOriginByRTT(false, v5PhantomRTTEntry{ok: true, rtt: 30 * time.Millisecond}, v5PhantomRTTEntry{ok: true, rtt: 25 * time.Millisecond}) {
		t.Fatalf("must not flap for negligible 5ms difference")
	}
	// Lossy new origin -> never adopt.
	if shouldAdoptNewOriginByRTT(true, v5PhantomRTTEntry{ok: true, rtt: 150 * time.Millisecond}, v5PhantomRTTEntry{ok: true, lossy: true, rtt: 20 * time.Millisecond}) {
		t.Fatalf("lossy new origin must never be adopted")
	}
}

type deadlineRecordingConn struct {
	net.Conn
	mu        sync.Mutex
	deadlines []time.Time
}

func (d *deadlineRecordingConn) SetReadDeadline(t time.Time) error {
	d.mu.Lock()
	d.deadlines = append(d.deadlines, t)
	d.mu.Unlock()
	return d.Conn.SetReadDeadline(t)
}

func TestIdleDeadlineConnReaderRefreshesOnRead(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	rec := &deadlineRecordingConn{Conn: c1}
	reader := &idleDeadlineConnReader{conn: rec, r: rec, idle: 90 * time.Second}

	go func() {
		_, _ = c2.Write([]byte("chunk1"))
		_, _ = c2.Write([]byte("chunk2"))
	}()

	buf := make([]byte, 16)
	if _, err := reader.Read(buf); err != nil {
		t.Fatalf("first Read: %v", err)
	}
	time.Sleep(35 * time.Millisecond)
	if _, err := reader.Read(buf); err != nil {
		t.Fatalf("second Read: %v", err)
	}

	rec.mu.Lock()
	defer rec.mu.Unlock()
	if len(rec.deadlines) < 2 {
		t.Fatalf("expected SetReadDeadline called on every Read, got %d", len(rec.deadlines))
	}
	if !rec.deadlines[1].After(rec.deadlines[0]) {
		t.Fatalf("expected second deadline (%v) strictly after first (%v)", rec.deadlines[1], rec.deadlines[0])
	}
}

func TestFIClusterDefaultsAndManifestOrder(t *testing.T) {
	if DefaultHost != "78.17.144.143" {
		t.Fatalf("DefaultHost = %q, want 78.17.144.143", DefaultHost)
	}
	for _, h := range []string{"78.17.144.143", "46.8.112.107", "185.103.103.162", "node.pixelstore.space"} {
		if !isClusterHost(h) {
			t.Fatalf("expected isClusterHost(%q) = true", h)
		}
	}
	urls := defaultManifestURLs("", nil)
	idxFI, idxSE := -1, -1
	for i, cand := range urls {
		if strings.Contains(cand.url, "78.17.144.143") && idxFI < 0 {
			idxFI = i
		}
		if strings.Contains(cand.url, "185.103.103.162") && idxSE < 0 {
			idxSE = i
		}
	}
	if idxFI < 0 || idxSE < 0 || idxFI > idxSE {
		t.Fatalf("expected FI manifest URL before SE fallback, got idxFI=%d idxSE=%d (%+v)", idxFI, idxSE, urls)
	}
	sec := resolveDiagSecondaryDirectTarget(&EngineConfig{}, diagMatrixDirectNLHost, 443)
	if sec.host != "78.17.144.143" {
		t.Fatalf("expected DiagMatrix secondary fallback to FI 78.17.144.143, got %q", sec.host)
	}
}
