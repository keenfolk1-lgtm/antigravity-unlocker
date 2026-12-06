package core

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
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
	name   string
	closed atomic.Bool
	recvCh chan struct{}
}

func (c *stubPWP5Carrier) SendFrameRecord(ctx context.Context, plainFrame []byte) error {
	if c.closed.Load() {
		return errors.New("closed")
	}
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

func (c *stubPWP5Carrier) IsReliableStream() bool { return true }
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
