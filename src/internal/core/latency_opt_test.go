package core

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"testing"
	"time"
)

func TestProcessPeerAckAt_MinBatchRTTAndSingleUpdate(t *testing.T) {
	now := time.Now()
	delays := []time.Duration{
		400 * time.Millisecond,
		300 * time.Millisecond,
		200 * time.Millisecond,
		100 * time.Millisecond,
		20 * time.Millisecond,
	}

	// Repeat across multiple iterations to defeat Go map random iteration order.
	for iter := 0; iter < 15; iter++ {
		re := newPWP5Reliability(false, PWP5DefaultClientReplayBytes)
		for i, d := range delays {
			re.PrepareOutbound(PWP5Frame{
				Type:     PWP5FrameData,
				StreamID: 1,
				Payload:  []byte{byte(i)},
			}, now.Add(-d))
		}

		ackedBytes, rttSample, _ := re.ProcessPeerAckAt(uint64(len(delays)), 0, now)
		if ackedBytes == 0 {
			t.Fatalf("iter %d: expected non-zero ackedBytes", iter)
		}
		if rttSample != 20*time.Millisecond {
			t.Fatalf("iter %d: expected minBatchRTT 20ms, got %v", iter, rttSample)
		}
		if gotSRTT := re.SRTT(); gotSRTT != 20*time.Millisecond {
			t.Fatalf("iter %d: expected single SRTT update to 20ms, got %v (batch inflation detected)", iter, gotSRTT)
		}

		// Second batch with minimum 60ms must step EWMA exactly once: (7*20ms + 60ms)/8 = 25ms.
		re.PrepareOutbound(PWP5Frame{Type: PWP5FrameData, StreamID: 1, Payload: []byte{9}}, now.Add(-180*time.Millisecond))
		re.PrepareOutbound(PWP5Frame{Type: PWP5FrameData, StreamID: 1, Payload: []byte{10}}, now.Add(-60*time.Millisecond))
		_, rttSample2, _ := re.ProcessPeerAckAt(uint64(len(delays)+2), 0, now)
		if rttSample2 != 60*time.Millisecond {
			t.Fatalf("iter %d: expected second batch minBatchRTT 60ms, got %v", iter, rttSample2)
		}
		if gotSRTT2 := re.SRTT(); gotSRTT2 != 25*time.Millisecond {
			t.Fatalf("iter %d: expected single EWMA step to 25ms, got %v", iter, gotSRTT2)
		}
	}
}

type feedPWP5Carrier struct {
	name       string
	unreliable bool
	inCh       chan []byte
	closed     chan struct{}
}

func newFeedPWP5Carrier(name string) *feedPWP5Carrier {
	return &feedPWP5Carrier{
		name:   name,
		inCh:   make(chan []byte, 16),
		closed: make(chan struct{}),
	}
}

func (c *feedPWP5Carrier) SendFrameRecord(_ context.Context, _ []byte) error { return nil }
func (c *feedPWP5Carrier) IsReliableStream() bool                            { return !c.unreliable }
func (c *feedPWP5Carrier) Name() string                                      { return c.name }
func (c *feedPWP5Carrier) Close() error {
	select {
	case <-c.closed:
	default:
		close(c.closed)
	}
	return nil
}
func (c *feedPWP5Carrier) RecvFrameRecord(ctx context.Context) ([]byte, error) {
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-c.closed:
		return nil, errors.New("closed")
	case b := <-c.inCh:
		return b, nil
	}
}

func TestPWP5Session_PongEWMA_StatsPreference_AndDataACKGuard(t *testing.T) {
	c := newFeedPWP5Carrier("phantom-tls")
	sess := NewPWP5Session(context.Background(), c, PWP5SessionConfig{
		SessionID:      777,
		MaxReplayBytes: PWP5DefaultClientReplayBytes,
	})
	defer func() { _ = sess.Close() }()

	if age := sess.LastPongAge(); age >= 0 {
		t.Fatalf("expected negative LastPongAge before any Pong, got %v", age)
	}

	makePong := func(age time.Duration) PWP5Frame {
		var buf [8]byte
		binary.BigEndian.PutUint64(buf[:], uint64(time.Now().Add(-age).UnixNano()))
		return PWP5Frame{Type: PWP5FramePong, Payload: buf[:]}
	}

	// First valid Pong (~40ms) initializes pingRTTNanos directly.
	sess.dispatchFrame(makePong(40 * time.Millisecond))
	if age := sess.LastPongAge(); age < 0 || age > 5*time.Second {
		t.Fatalf("expected fresh LastPongAge after Pong, got %v", age)
	}
	_, _, _, rtt1 := sess.Stats()
	if rtt1 < 35*time.Millisecond || rtt1 > 100*time.Millisecond {
		t.Fatalf("expected initial Pong RTT ~40ms, got %v", rtt1)
	}

	// Second valid Pong (~120ms) updates EWMA: (7*40 + 120)/8 ~= 50ms.
	sess.dispatchFrame(makePong(120 * time.Millisecond))
	_, _, _, rtt2 := sess.Stats()
	if rtt2 < 45*time.Millisecond || rtt2 > 110*time.Millisecond {
		t.Fatalf("expected smoothed Pong EWMA ~50ms, got %v", rtt2)
	}

	// Outlier Pong >= 15s must be ignored.
	sess.dispatchFrame(makePong(20 * time.Second))
	_, _, _, rttAfterOutlier := sess.Stats()
	if rttAfterOutlier != rtt2 {
		t.Fatalf("expected >=15s Pong outlier to be ignored (want %v, got %v)", rtt2, rttAfterOutlier)
	}

	// Prepare an inflight frame sent 900ms ago and feed an inbound AckOnly frame via runCarrierReader:
	// while fresh Pong EWMA is active (<= 60s), noisy data-ACK RTT must NOT overwrite Stats() or s.rttNanos.
	sess.rttNanos.Store(int64(42 * time.Millisecond))
	sess.reliability.PrepareOutbound(PWP5Frame{
		Type:     PWP5FrameData,
		StreamID: 1,
		Payload:  []byte("payload"),
	}, time.Now().Add(-900*time.Millisecond))

	ackWire, err := (PWP5Frame{Type: PWP5FrameAckOnly, AckBase: 1}).Marshal()
	if err != nil {
		t.Fatalf("marshal AckOnly: %v", err)
	}
	c.inCh <- ackWire

	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) && sess.reliability.UnackedCount() > 0 {
		time.Sleep(5 * time.Millisecond)
	}
	if sess.reliability.UnackedCount() != 0 {
		t.Fatalf("expected inbound AckOnly to ack inflight frame")
	}
	if gotDataRTT := time.Duration(sess.rttNanos.Load()); gotDataRTT != 42*time.Millisecond {
		t.Fatalf("expected fresh Pong EWMA to guard s.rttNanos from data-ACK spike, got %v", gotDataRTT)
	}
	_, _, _, rttStats := sess.Stats()
	if rttStats != rtt2 {
		t.Fatalf("expected Stats() to prefer fresh pingRTTNanos=%v, got %v", rtt2, rttStats)
	}

	// When Pong becomes stale (> 60s), Stats() falls back to s.rttNanos.
	sess.lastPongNanos.Store(time.Now().Add(-65 * time.Second).UnixNano())
	_, _, _, rttFallback := sess.Stats()
	if rttFallback != 42*time.Millisecond {
		t.Fatalf("expected stale Pong fallback to s.rttNanos (42ms), got %v", rttFallback)
	}
}

func TestCheckPWP5SessionWatchdog_PeriodicPingEvery20sWithoutSpam(t *testing.T) {
	cfg := DefaultEngineConfig()
	cfg.Nodes = nil
	cfg.V5Transports = nil
	m := NewMuxManager(cfg, nil)
	defer m.Close()

	// 1. Busy primary session (active stream + fresh lastRx): sends control Ping at t0, skips at +10s, sends at +20s.
	busyStub := &stubPWP5Carrier{name: "phantom-tls", recvCh: make(chan struct{})}
	busySess := NewPWP5Session(context.Background(), busyStub, PWP5SessionConfig{
		SessionID:      801,
		MaxReplayBytes: PWP5DefaultClientReplayBytes,
	})
	defer func() { _ = busySess.Close() }()

	waitSent := func(stub *stubPWP5Carrier, wantMin int32) {
		deadline := time.Now().Add(500 * time.Millisecond)
		for time.Now().Before(deadline) && stub.sentCount.Load() < wantMin {
			time.Sleep(5 * time.Millisecond)
		}
		if stub.sentCount.Load() < wantMin {
			t.Fatalf("expected sentCount >= %d, got %d", wantMin, stub.sentCount.Load())
		}
	}

	if _, err := busySess.OpenStream(context.Background(), "example.com:443", nil); err != nil {
		t.Fatalf("OpenStream: %v", err)
	}
	// Wait for SYN to be transmitted and recorded in unacked, then clear unacked
	// so stall watchdog does not fire across synthetic +20s step.
	waitSent(busyStub, 1)
	busySess.reliability.mu.Lock()
	busySess.reliability.unacked = make(map[uint64]*pwp5InflightEntry)
	busySess.reliability.unackedBytes = 0
	busySess.reliability.mu.Unlock()

	t0 := time.Now()
	busySess.lastRxNano.Store(t0.UnixNano())
	m.checkPWP5SessionWatchdog(busySess, "ai", false, t0)
	waitSent(busyStub, 2)
	afterFirst := busyStub.sentCount.Load()

	// At +10s, must NOT spam another Ping.
	busySess.lastRxNano.Store(t0.Add(10 * time.Second).UnixNano())
	m.checkPWP5SessionWatchdog(busySess, "ai", false, t0.Add(10*time.Second))
	time.Sleep(25 * time.Millisecond)
	if got := busyStub.sentCount.Load(); got != afterFirst {
		t.Fatalf("expected no ping spam at +10s (want %d, got %d)", afterFirst, got)
	}

	// At +20s, must send second periodic Ping.
	busySess.lastRxNano.Store(t0.Add(20 * time.Second).UnixNano())
	m.checkPWP5SessionWatchdog(busySess, "ai", false, t0.Add(20*time.Second))
	waitSent(busyStub, afterFirst+1)

	// 2. Idle primary session with fresh lastRx (< 40s) still gets periodic ~20s Ping to keep Pong EWMA warm.
	idleStub := &stubPWP5Carrier{name: "phantom-tls", recvCh: make(chan struct{})}
	idleSess := NewPWP5Session(context.Background(), idleStub, PWP5SessionConfig{
		SessionID:      802,
		MaxReplayBytes: PWP5DefaultClientReplayBytes,
	})
	defer func() { _ = idleSess.Close() }()

	idleSess.lastRxNano.Store(t0.UnixNano())
	m.checkPWP5SessionWatchdog(idleSess, "ai", false, t0)
	waitSent(idleStub, 1)
	idleAfterFirst := idleStub.sentCount.Load()

	m.checkPWP5SessionWatchdog(idleSess, "ai", false, t0.Add(10*time.Second))
	time.Sleep(25 * time.Millisecond)
	if got := idleStub.sentCount.Load(); got != idleAfterFirst {
		t.Fatalf("expected idle session not to spam ping at +10s (want %d, got %d)", idleAfterFirst, got)
	}

	// Fresh Pong (< 18s) suppresses redundant ping even past lastWatchdogPingNanos interval.
	idleSess.lastPongNanos.Store(time.Now().UnixNano())
	m.checkPWP5SessionWatchdog(idleSess, "ai", false, t0.Add(25*time.Second))
	time.Sleep(25 * time.Millisecond)
	if got := idleStub.sentCount.Load(); got != idleAfterFirst {
		t.Fatalf("expected fresh Pong to suppress redundant ping, got %d (want %d)", got, idleAfterFirst)
	}
}

func TestOrderV5TransportsByRegionStrict_AutoPreRaceAndPinnedUntouched(t *testing.T) {
	resetCache := func() {
		v5PhantomRTTMu.Lock()
		v5PhantomRTTCache = make(map[string]v5PhantomRTTEntry)
		v5PhantomRTTMu.Unlock()
	}
	resetCache()
	defer resetCache()

	// Start a reachable local listener and find an unreachable closed local port.
	lnReachable, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen reachable: %v", err)
	}
	defer lnReachable.Close()
	go func() {
		for {
			c, aErr := lnReachable.Accept()
			if aErr != nil {
				return
			}
			_ = c.Close()
		}
	}()

	lnClosed, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen closed: %v", err)
	}
	closedAddr := lnClosed.Addr().String()
	_ = lnClosed.Close()

	transports := []V5TransportEntry{
		{ID: "ptls-dead", Region: "NL", Carrier: "phantom-tls", Endpoint: closedAddr},
		{ID: "ptls-live", Region: "AT", Carrier: "phantom-tls", Endpoint: lnReachable.Addr().String()},
	}

	// Pinned region ("NL") must NOT reorder or dial.
	pinned := orderV5TransportsByRegionStrict(transports, "NL", false)
	if len(pinned) != 2 || pinned[0].ID != "ptls-dead" {
		t.Fatalf("expected pinned region ordering untouched, got %+v", pinned)
	}

	// AUTO mode must race TCP connects with 550ms hard cap and sort reachable before unreachable.
	tStart := time.Now()
	autoOrdered := orderV5TransportsByRegionStrict(transports, "AUTO", false)
	elapsed := time.Since(tStart)
	if elapsed > 850*time.Millisecond {
		t.Fatalf("expected AUTO pre-race hard cap <= ~550ms, took %v", elapsed)
	}
	if len(autoOrdered) != 2 || autoOrdered[0].ID != "ptls-live" {
		t.Fatalf("expected reachable ptls-live sorted first in AUTO, got %+v", autoOrdered)
	}

	// Verify 3m RTT cache sorting + tie preservation without dialing.
	resetCache()
	now := time.Now()
	v5PhantomRTTMu.Lock()
	v5PhantomRTTCache["10.0.0.1:443"] = v5PhantomRTTEntry{rtt: 90 * time.Millisecond, ok: true, expiresAt: now.Add(3 * time.Minute)}
	v5PhantomRTTCache["10.0.0.2:443"] = v5PhantomRTTEntry{rtt: 15 * time.Millisecond, ok: true, expiresAt: now.Add(3 * time.Minute)}
	v5PhantomRTTCache["10.0.0.3:443"] = v5PhantomRTTEntry{rtt: 15 * time.Millisecond, ok: true, expiresAt: now.Add(3 * time.Minute)}
	v5PhantomRTTMu.Unlock()

	cachedList := []V5TransportEntry{
		{ID: "other-carrier", Carrier: "hydra-16", Endpoint: "10.0.0.9:443"},
		{ID: "ptls-slow", Carrier: "phantom-tls", Endpoint: "10.0.0.1:443"},
		{ID: "ptls-tie-1", Carrier: "phantom-tls", Endpoint: "10.0.0.2:443"},
		{ID: "ptls-tie-2", Carrier: "phantom-tls", Endpoint: "10.0.0.3:443"},
	}
	sortedCached := orderV5TransportsByRegionStrict(cachedList, "", false)
	if sortedCached[0].ID != "other-carrier" ||
		sortedCached[1].ID != "ptls-tie-1" ||
		sortedCached[2].ID != "ptls-tie-2" ||
		sortedCached[3].ID != "ptls-slow" {
		t.Fatalf("unexpected cached RTT sort order: %+v", sortedCached)
	}
}

type sinkConn struct {
	bytes.Buffer
}

func (s *sinkConn) Read(_ []byte) (int, error)         { return 0, io.EOF }
func (s *sinkConn) Close() error                       { return nil }
func (s *sinkConn) LocalAddr() net.Addr                { return nil }
func (s *sinkConn) RemoteAddr() net.Addr               { return nil }
func (s *sinkConn) SetDeadline(_ time.Time) error      { return nil }
func (s *sinkConn) SetReadDeadline(_ time.Time) error  { return nil }
func (s *sinkConn) SetWriteDeadline(_ time.Time) error { return nil }

func TestPhantomClientAppDataFramer_ZeroAllocReuseAndFraming(t *testing.T) {
	conn := &sinkConn{}
	framer := NewPhantomClientAppDataFramer(conn)

	// Multi-chunk write > phantomMaxRecordBytes verifies correct TLS 1.3 0x17 framing.
	payload := bytes.Repeat([]byte{0xAB}, phantomMaxRecordBytes+128)
	n, err := framer.Write(payload)
	if err != nil || n != len(payload) {
		t.Fatalf("Write multi-chunk: n=%d err=%v", n, err)
	}
	raw := conn.Bytes()
	wantLen := (5 + phantomMaxRecordBytes) + (5 + 128)
	if len(raw) != wantLen {
		t.Fatalf("expected framed length %d, got %d", wantLen, len(raw))
	}
	if raw[0] != phantomClientRecordApp || raw[1] != 0x03 || raw[2] != 0x03 {
		t.Fatalf("unexpected TLS record header: %x", raw[:5])
	}
	if gotRec1 := int(binary.BigEndian.Uint16(raw[3:5])); gotRec1 != phantomMaxRecordBytes {
		t.Fatalf("expected first record len %d, got %d", phantomMaxRecordBytes, gotRec1)
	}

	// Single-chunk hot path must perform 0 heap allocations.
	small := make([]byte, 512)
	discard := &discardConn{}
	hotFramer := NewPhantomClientAppDataFramer(discard)
	allocs := testing.AllocsPerRun(20, func() {
		if _, wErr := hotFramer.Write(small); wErr != nil {
			t.Fatalf("hot Write: %v", wErr)
		}
	})
	if allocs != 0 {
		t.Fatalf("expected 0 allocations per PhantomClientAppDataFramer.Write, got %v", allocs)
	}
}

type discardConn struct{ sinkConn }

func (d *discardConn) Write(p []byte) (int, error) { return len(p), nil }

func TestDialPhantomTLSOnce_TCPSocketTuningSmoke(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	accepted := make(chan struct{}, 1)
	go func() {
		c, aErr := ln.Accept()
		if aErr != nil {
			return
		}
		select {
		case accepted <- struct{}{}:
		default:
		}
		_ = c.Close()
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	_, err = dialPhantomTLSOnce(ctx, PhantomTLSClientConfig{
		Address:            ln.Addr().String(),
		DonorSNI:           "www.example.com",
		InsecureSkipVerify: true,
		EdgeSecret:         "test-secret",
		ConnectTimeout:     300 * time.Millisecond,
	}, false, false, 0, 0, 0, nil)
	if err == nil {
		t.Fatalf("expected handshake error against immediate-close listener")
	}
	var tcpErr *tcpConnectError
	if errors.As(err, &tcpErr) {
		t.Fatalf("expected TCP connect + TCPConn tuning to succeed before handshake error, got tcpErr: %v", err)
	}
	select {
	case <-accepted:
	case <-time.After(300 * time.Millisecond):
		t.Fatalf("expected listener to accept tuned TCP connection")
	}
}

func TestOrderV5TransportsDualSYNLossPenaltyAndHostInvalidation(t *testing.T) {
	clearV5PhantomRTTCache()
	defer clearV5PhantomRTTCache()

	lnClean, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen clean: %v", err)
	}
	defer lnClean.Close()
	go func() {
		for {
			c, aErr := lnClean.Accept()
			if aErr != nil {
				return
			}
			_ = c.Close()
		}
	}()

	// Lossy listener: accepts 1st SYN, closes listener before 2nd SYN or rejects via refused dial?
	// Deterministic simulation: pre-seed lossy 1/2 cache alongside clean live probe & dead listener.
	lnDead, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen dead: %v", err)
	}
	deadAddr := lnDead.Addr().String()
	_ = lnDead.Close()

	// Verify 4-SYN clean (4/4) + dead (0/4) completes within <= 850ms and populates cache.
	start := time.Now()
	res := probeV5PhantomEndpointsRTT([]string{lnClean.Addr().String(), deadAddr})
	if elapsed := time.Since(start); elapsed > 850*time.Millisecond {
		t.Fatalf("4-SYN probe exceeded 850ms cap: %v", elapsed)
	}
	if !res[lnClean.Addr().String()].ok || res[lnClean.Addr().String()].lossy || res[lnClean.Addr().String()].succCount != 4 || res[deadAddr].ok {
		t.Fatalf("unexpected 4-SYN results: clean=%+v dead=%+v", res[lnClean.Addr().String()], res[deadAddr])
	}

	// Verify 1/2 lossy penalty sorts behind clean 2/2 and ahead of dead 0/2.
	clearV5PhantomRTTCache()
	now := time.Now()
	v5PhantomRTTMu.Lock()
	v5PhantomRTTCache["10.0.0.1:443"] = v5PhantomRTTEntry{rtt: 1520 * time.Millisecond, ok: true, expiresAt: now.Add(30 * time.Second)}
	v5PhantomRTTCache["10.0.0.2:443"] = v5PhantomRTTEntry{rtt: 80 * time.Millisecond, ok: true, expiresAt: now.Add(3 * time.Minute)}
	v5PhantomRTTCache["10.0.0.3:443"] = v5PhantomRTTEntry{ok: false, expiresAt: now.Add(30 * time.Second)}
	v5PhantomRTTMu.Unlock()

	ordered := orderV5TransportsByRegionStrict([]V5TransportEntry{
		{ID: "dead", Carrier: "phantom-tls", Endpoint: "10.0.0.3:443"},
		{ID: "lossy", Carrier: "phantom-tls", Endpoint: "10.0.0.1:443"},
		{ID: "clean", Carrier: "phantom-tls", Endpoint: "10.0.0.2:443"},
	}, "auto", false)
	if ordered[0].ID != "clean" || ordered[1].ID != "lossy" || ordered[2].ID != "dead" {
		t.Fatalf("expected clean -> lossy -> dead ordering, got %+v", ordered)
	}

	invalidateV5PhantomRTTForHost("10.0.0.1")
	v5PhantomRTTMu.Lock()
	_, stillHasLossy := v5PhantomRTTCache["10.0.0.1:443"]
	_, stillHasClean := v5PhantomRTTCache["10.0.0.2:443"]
	v5PhantomRTTMu.Unlock()
	if stillHasLossy || !stillHasClean {
		t.Fatalf("invalidateV5PhantomRTTForHost should remove only 10.0.0.1:443 (lossy=%v clean=%v)", stillHasLossy, stillHasClean)
	}
}

func TestOrderV5TransportsLossyCountAndCleanPriority(t *testing.T) {
	v5PhantomRTTMu.Lock()
	orig := v5PhantomRTTCache
	v5PhantomRTTCache = make(map[string]v5PhantomRTTEntry)
	v5PhantomRTTMu.Unlock()
	defer func() {
		v5PhantomRTTMu.Lock()
		v5PhantomRTTCache = orig
		v5PhantomRTTMu.Unlock()
	}()

	now := time.Now()
	v5PhantomRTTMu.Lock()
	// 1/4 lossy fast (86ms + penalty) vs 3/4 lossy slower (220ms + penalty) vs 4/4 clean (180ms) vs 0/4 dead
	v5PhantomRTTCache["46.8.112.107:443"] = v5PhantomRTTEntry{rtt: 4586 * time.Millisecond, ok: true, lossy: true, succCount: 1, expiresAt: now.Add(30 * time.Second)}
	v5PhantomRTTCache["10.0.0.2:443"] = v5PhantomRTTEntry{rtt: 1720 * time.Millisecond, ok: true, lossy: true, succCount: 3, expiresAt: now.Add(30 * time.Second)}
	v5PhantomRTTCache["45.88.183.168:443"] = v5PhantomRTTEntry{rtt: 180 * time.Millisecond, ok: true, lossy: false, succCount: 4, expiresAt: now.Add(3 * time.Minute)}
	v5PhantomRTTCache["10.0.0.9:443"] = v5PhantomRTTEntry{ok: false, lossy: true, succCount: 0, expiresAt: now.Add(30 * time.Second)}
	// Also verify clean-slower (4/4 300ms) beats lossy-faster (2/4 where rtt was artificially smaller).
	v5PhantomRTTCache["10.0.0.4:443"] = v5PhantomRTTEntry{rtt: 300 * time.Millisecond, ok: true, lossy: false, succCount: 4, expiresAt: now.Add(3 * time.Minute)}
	v5PhantomRTTCache["10.0.0.5:443"] = v5PhantomRTTEntry{rtt: 100 * time.Millisecond, ok: true, lossy: true, succCount: 2, expiresAt: now.Add(30 * time.Second)}
	v5PhantomRTTMu.Unlock()

	ordered := orderV5TransportsByRegionStrict([]V5TransportEntry{
		{ID: "dead", Carrier: "phantom-tls", Endpoint: "10.0.0.9:443"},
		{ID: "lossy-1of4", Carrier: "phantom-tls", Endpoint: "46.8.112.107:443"},
		{ID: "lossy-3of4", Carrier: "phantom-tls", Endpoint: "10.0.0.2:443"},
		{ID: "clean-at", Carrier: "phantom-tls", Endpoint: "45.88.183.168:443"},
	}, "auto", false)
	if ordered[0].ID != "clean-at" || ordered[1].ID != "lossy-3of4" || ordered[2].ID != "lossy-1of4" || ordered[3].ID != "dead" {
		t.Fatalf("expected clean -> 3/4 -> 1/4 -> dead ordering, got %+v", ordered)
	}

	cleanVsLossy := orderV5TransportsByRegionStrict([]V5TransportEntry{
		{ID: "lossy-fast", Carrier: "phantom-tls", Endpoint: "10.0.0.5:443"},
		{ID: "clean-slow", Carrier: "phantom-tls", Endpoint: "10.0.0.4:443"},
	}, "auto", false)
	if cleanVsLossy[0].ID != "clean-slow" {
		t.Fatalf("expected clean 4/4 to beat lossy 2/4 even with higher RTT, got %+v", cleanVsLossy)
	}
}
