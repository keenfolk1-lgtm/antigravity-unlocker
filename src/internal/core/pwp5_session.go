package core

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	PWP5DefaultClientReplayBytes = 4 << 20 // 4 MiB client SACK replay ceiling
	PWP5DefaultServerReplayBytes = 2 << 20 // 2 MiB server SACK replay ceiling
	PWP5DefaultClientQueueBytes  = 2 << 20 // 2 MiB client TX QoS byte ceiling
	PWP5DefaultServerQueueBytes  = 1 << 20 // 1 MiB server TX QoS byte ceiling
	PWP5MaxControlQueueFrames    = 512     // hard anti-OOM/DoS ceiling on PrioControl lane
	PWP5MaxOutOfOrderFrames      = 512
	PWP5MaxOutOfOrderBytes       = 2 << 20
	PWP5DefaultInitialRTO        = 600 * time.Millisecond
)

var (
	ErrPWP5QueueClosed     = errors.New("pwp5 priority queue closed")
	ErrPWP5ControlOverflow = errors.New("pwp5 control lane exceeded 128-frame cap")
	ErrPWP5UnknownCarrier  = errors.New("pwp5 nil carrier")
)

func signalPWP5NonBlocking(ch chan struct{}) {
	if ch == nil {
		return
	}
	select {
	case ch <- struct{}{}:
	default:
	}
}

// IsPWP5AIDomain reports whether host (or host:port) belongs to a latency-sensitive AI API/IDE domain.
func IsPWP5AIDomain(hostPort string) bool {
	host := strings.TrimSpace(hostPort)
	if host == "" {
		return false
	}
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	if host == "" {
		return false
	}
	aiSuffixes := []string{
		"googleapis.com",
		"cloudcode-pa.googleapis.com",
		"generativelanguage.googleapis.com",
		"daily-cloudcode-pa.googleapis.com",
		"aistudio.google.com",
		"aistudio.google",
		"ai.studio",
		"gemini.google.com",
		"gemini.google",
		"makersuite.google.com",
		"accounts.google.com",
		"clients6.google.com",
		"usercontent.goog",
		"cloud.google",
		"notebooklm.google.com",
		"anthropic.com",
		"openai.com",
		"chatgpt.com",
		"oaistatic.com",
		"oaiusercontent.com",
		"claude.ai",
		"claude.com",
		"cursor.sh",
		"cursor.com",
		"cursorapi.com",
		"cursor-cdn.com",
		"codeium.com",
		"windsurf.com",
		"antigravity.dev",
		"antigravity.google",
		"antigravity-unleash.goog",
		"antigravity-unlocker.pages.dev",
		"githubcopilot.com",
		"copilot.microsoft.com",
		"perplexity.ai",
		"x.ai",
		"grok.com",
		"deepseek.com",
		"mistral.ai",
		"openrouter.ai",
		"groq.com",
		"together.ai",
		"cohere.com",
	}
	for _, suf := range aiSuffixes {
		if host == suf || strings.HasSuffix(host, "."+suf) {
			return true
		}
	}
	return false
}

// IsPWP5TelegramTarget reports whether hostPort targets Telegram domains or official MTProto DC IPs.
func IsPWP5TelegramTarget(hostPort string) bool {
	host := strings.TrimSpace(hostPort)
	if host == "" {
		return false
	}
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.Trim(strings.TrimSpace(host), "[]")
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	if host == "" {
		return false
	}
	if ip := net.ParseIP(host); ip != nil {
		return IsTelegramDCIP(ip)
	}
	tgSuffixes := []string{
		"telegram.org",
		"t.me",
		"tx.me",
		"tdesktop.com",
		"telegram-cdn.org",
		"cdn-telegram.org",
	}
	for _, suf := range tgSuffixes {
		if host == suf || strings.HasSuffix(host, "."+suf) {
			return true
		}
	}
	return false
}

// IsPWP5RealtimeTarget reports whether hostPort targets latency-sensitive AI or Telegram endpoints.
func IsPWP5RealtimeTarget(hostPort string) bool {
	return IsPWP5AIDomain(hostPort) || IsPWP5TelegramTarget(hostPort)
}

// PWP5PriorityClass orders outbound PWP-5 frames (Control > AI Realtime > Interactive > Bulk).
type PWP5PriorityClass int

const (
	PWP5PrioControl     PWP5PriorityClass = 0
	PWP5PrioRealtime    PWP5PriorityClass = 1
	PWP5PrioInteractive PWP5PriorityClass = 2
	PWP5PrioBulk        PWP5PriorityClass = 3
	pwp5NumPrioClasses                    = 4
)

func pwp5FrameWireFootprint(f PWP5Frame) int {
	return PWP5FrameHeaderSize + len(f.Payload) + f.PadLen
}

// ClassifyPWP5Frame returns the QoS lane for frame f, preserving strict per-stream FIFO ordering.
func ClassifyPWP5Frame(f PWP5Frame, isAIStream, isBulkStream bool) PWP5PriorityClass {
	switch f.Type {
	case PWP5FrameRekey, PWP5FrameMigrate, PWP5FrameAckOnly, PWP5FramePing, PWP5FramePong,
		PWP5FrameWinUpdate, PWP5FramePolicyUpdate, PWP5FrameSynAck, PWP5FrameRst:
		return PWP5PrioControl
	case PWP5FrameUDP, PWP5FrameSyn:
		return PWP5PrioRealtime
	case PWP5FrameData, PWP5FrameFin:
		if isAIStream {
			return PWP5PrioRealtime
		}
		if isBulkStream {
			return PWP5PrioBulk
		}
		return PWP5PrioInteractive
	default:
		return PWP5PrioBulk
	}
}

type pwp5QueuedFrame struct {
	frame PWP5Frame
	bytes int
}

// PWP5PriorityScheduler is a byte-bounded 4-lane async QoS queue with anti-starvation and control-plane DoS protection.
type PWP5PriorityScheduler struct {
	mu           sync.Mutex
	lanes        [pwp5NumPrioClasses][]pwp5QueuedFrame
	nonBulkCount map[uint32]int
	totalFrames  int
	totalBytes   int
	maxBytes     int
	maxControl   int
	closed       bool
	doneCh       chan struct{}
	notEmpty     chan struct{}
	notFullCh    chan struct{}
	burstCnt     int
}

func NewPWP5PriorityScheduler(maxBytes int) *PWP5PriorityScheduler {
	if maxBytes <= 0 {
		maxBytes = PWP5DefaultServerQueueBytes
	}
	return &PWP5PriorityScheduler{
		nonBulkCount: make(map[uint32]int),
		maxBytes:     maxBytes,
		maxControl:   PWP5MaxControlQueueFrames,
		doneCh:       make(chan struct{}),
		notEmpty:     make(chan struct{}, 1),
		notFullCh:    make(chan struct{}),
	}
}

func (ps *PWP5PriorityScheduler) Stats() (frames int, queuedBytes int, controlFrames int) {
	ps.mu.Lock()
	defer ps.mu.Unlock()
	return ps.totalFrames, ps.totalBytes, len(ps.lanes[PWP5PrioControl])
}

func (ps *PWP5PriorityScheduler) Enqueue(ctx context.Context, f PWP5Frame, isAI, isBulk bool) error {
	return ps.enqueueWith(ctx, nil, time.Time{}, ClassifyPWP5Frame(f, isAI, isBulk), f)
}

func (ps *PWP5PriorityScheduler) coalesceControlLocked(f PWP5Frame) bool {
	lane := ps.lanes[PWP5PrioControl]
	if len(lane) == 0 {
		return false
	}
	switch f.Type {
	case PWP5FrameAckOnly:
		for i := len(lane) - 1; i >= 0; i-- {
			if lane[i].frame.Type == PWP5FrameAckOnly {
				lane[i].frame = f
				return true
			}
		}
	case PWP5FrameWinUpdate:
		if f.ReliableSeq != 0 || len(f.Payload) < 4 {
			return false
		}
		add := uint64(binary.BigEndian.Uint32(f.Payload[0:4]))
		for i := len(lane) - 1; i >= 0; i-- {
			if lane[i].frame.ReliableSeq == 0 &&
				lane[i].frame.Type == PWP5FrameWinUpdate &&
				lane[i].frame.StreamID == f.StreamID &&
				len(lane[i].frame.Payload) >= 4 {
				cur := uint64(binary.BigEndian.Uint32(lane[i].frame.Payload[0:4]))
				sum := cur + add
				if sum > 0xffffffff {
					sum = 0xffffffff
				}
				merged := make([]byte, 4)
				binary.BigEndian.PutUint32(merged, uint32(sum))
				lane[i].frame.Payload = merged
				return true
			}
		}
	}
	return false
}

func (ps *PWP5PriorityScheduler) tryEnqueueNonBlocking(prio PWP5PriorityClass, f PWP5Frame) (ok bool, err error) {
	needBytes := pwp5FrameWireFootprint(f)
	ps.mu.Lock()
	if ps.closed {
		ps.mu.Unlock()
		return false, ErrPWP5QueueClosed
	}
	if prio == PWP5PrioControl {
		if ps.coalesceControlLocked(f) {
			ps.mu.Unlock()
			signalPWP5NonBlocking(ps.notEmpty)
			return true, nil
		}
		if len(ps.lanes[PWP5PrioControl]) >= ps.maxControl || ps.totalBytes+needBytes > ps.maxBytes+(256<<10) {
			ps.mu.Unlock()
			return false, ErrPWP5ControlOverflow
		}
		ps.pushLocked(PWP5PrioControl, pwp5QueuedFrame{frame: f, bytes: needBytes})
		ps.mu.Unlock()
		signalPWP5NonBlocking(ps.notEmpty)
		return true, nil
	}
	if ps.totalBytes+needBytes <= ps.maxBytes || ps.totalFrames == 0 {
		ps.pushLocked(prio, pwp5QueuedFrame{frame: f, bytes: needBytes})
		ps.mu.Unlock()
		signalPWP5NonBlocking(ps.notEmpty)
		return true, nil
	}
	ps.mu.Unlock()
	return false, nil
}

func (ps *PWP5PriorityScheduler) enqueueWith(
	ctx context.Context,
	abortCh <-chan struct{},
	deadline time.Time,
	prio PWP5PriorityClass,
	f PWP5Frame,
) error {
	needBytes := pwp5FrameWireFootprint(f)
	for {
		ps.mu.Lock()
		if ps.closed {
			ps.mu.Unlock()
			return ErrPWP5QueueClosed
		}
		if prio == PWP5PrioControl {
			if ps.coalesceControlLocked(f) {
				ps.mu.Unlock()
				signalPWP5NonBlocking(ps.notEmpty)
				return nil
			}
			if len(ps.lanes[PWP5PrioControl]) >= ps.maxControl {
				ps.mu.Unlock()
				return ErrPWP5ControlOverflow
			}
			// Hard-cap control frames with a bounded safety margin above maxBytes against huge payloads.
			if ps.totalBytes+needBytes > ps.maxBytes+(256<<10) {
				ps.mu.Unlock()
				return ErrPWP5ControlOverflow
			}
			ps.pushLocked(PWP5PrioControl, pwp5QueuedFrame{frame: f, bytes: needBytes})
			ps.mu.Unlock()
			signalPWP5NonBlocking(ps.notEmpty)
			return nil
		}

		// Allow queuing if budget permits OR queue is empty (prevents deadlock if single frame <= maxBytes).
		if ps.totalBytes+needBytes <= ps.maxBytes || ps.totalFrames == 0 {
			ps.pushLocked(prio, pwp5QueuedFrame{frame: f, bytes: needBytes})
			ps.mu.Unlock()
			signalPWP5NonBlocking(ps.notEmpty)
			return nil
		}
		waitCh := ps.notFullCh
		ps.mu.Unlock()

		if ctx != nil && ctx.Err() != nil {
			return ctx.Err()
		}
		if abortCh != nil {
			select {
			case <-abortCh:
				return ErrPWP5StreamClosed
			default:
			}
		}

		var timer *time.Timer
		var timerCh <-chan time.Time
		if !deadline.IsZero() {
			rem := time.Until(deadline)
			if rem <= 0 {
				return os.ErrDeadlineExceeded
			}
			timer = time.NewTimer(rem)
			timerCh = timer.C
		}

		var ctxDone <-chan struct{}
		if ctx != nil {
			ctxDone = ctx.Done()
		}
		select {
		case <-ctxDone:
			if timer != nil {
				timer.Stop()
			}
			return ctx.Err()
		case <-abortCh:
			if timer != nil {
				timer.Stop()
			}
			return ErrPWP5StreamClosed
		case <-timerCh:
			return os.ErrDeadlineExceeded
		case <-ps.doneCh:
			if timer != nil {
				timer.Stop()
			}
			return ErrPWP5QueueClosed
		case <-waitCh:
			if timer != nil {
				timer.Stop()
			}
		}
	}
}

func (ps *PWP5PriorityScheduler) pushLocked(prio PWP5PriorityClass, qf pwp5QueuedFrame) {
	ps.lanes[prio] = append(ps.lanes[prio], qf)
	ps.totalFrames++
	ps.totalBytes += qf.bytes
	if (prio == PWP5PrioRealtime || prio == PWP5PrioInteractive) && qf.frame.StreamID != 0 {
		ps.nonBulkCount[qf.frame.StreamID]++
	}
}

func (ps *PWP5PriorityScheduler) Dequeue(ctx context.Context) (PWP5Frame, error) {
	for {
		ps.mu.Lock()
		if ps.totalFrames > 0 {
			f := ps.popLocked()
			waitCh := ps.notFullCh
			ps.notFullCh = make(chan struct{})
			ps.mu.Unlock()
			close(waitCh)
			return f, nil
		}
		if ps.closed {
			ps.mu.Unlock()
			return PWP5Frame{}, ErrPWP5QueueClosed
		}
		ps.mu.Unlock()

		var ctxDone <-chan struct{}
		if ctx != nil {
			ctxDone = ctx.Done()
		}
		select {
		case <-ctxDone:
			return PWP5Frame{}, ctx.Err()
		case <-ps.doneCh:
			return PWP5Frame{}, ErrPWP5QueueClosed
		case <-ps.notEmpty:
		}
	}
}

func (ps *PWP5PriorityScheduler) popLocked() PWP5Frame {
	if len(ps.lanes[PWP5PrioControl]) > 0 {
		return ps.popFromLaneLocked(PWP5PrioControl, 0)
	}
	ps.burstCnt++
	// Anti-starvation: every 16 non-control dispatches check PrioBulk,
	// ONLY picking a stream with zero queued higher-priority frames to preserve per-stream FIFO.
	if ps.burstCnt%16 == 0 && len(ps.lanes[PWP5PrioBulk]) > 0 {
		for idx, qf := range ps.lanes[PWP5PrioBulk] {
			if qf.frame.StreamID == 0 || ps.nonBulkCount[qf.frame.StreamID] == 0 {
				return ps.popFromLaneLocked(PWP5PrioBulk, idx)
			}
		}
	}
	for p := PWP5PrioRealtime; p < pwp5NumPrioClasses; p++ {
		if len(ps.lanes[p]) > 0 {
			return ps.popFromLaneLocked(p, 0)
		}
	}
	return PWP5Frame{}
}

func (ps *PWP5PriorityScheduler) popFromLaneLocked(p PWP5PriorityClass, idx int) PWP5Frame {
	lane := ps.lanes[p]
	qf := lane[idx]
	if idx == 0 {
		lane[0] = pwp5QueuedFrame{}
		ps.lanes[p] = lane[1:]
	} else {
		copy(lane[idx:], lane[idx+1:])
		lane[len(lane)-1] = pwp5QueuedFrame{}
		ps.lanes[p] = lane[:len(lane)-1]
	}
	if len(ps.lanes[p]) == 0 {
		ps.lanes[p] = nil
	}
	ps.totalFrames--
	ps.totalBytes -= qf.bytes
	if ps.totalBytes < 0 {
		ps.totalBytes = 0
	}
	if (p == PWP5PrioRealtime || p == PWP5PrioInteractive) && qf.frame.StreamID != 0 {
		if cnt := ps.nonBulkCount[qf.frame.StreamID]; cnt <= 1 {
			delete(ps.nonBulkCount, qf.frame.StreamID)
		} else {
			ps.nonBulkCount[qf.frame.StreamID] = cnt - 1
		}
	}
	return qf.frame
}

func (ps *PWP5PriorityScheduler) Close() {
	ps.mu.Lock()
	wasClosed := ps.closed
	ps.closed = true
	ps.mu.Unlock()
	if !wasClosed {
		close(ps.doneCh)
	}
}

type pwp5InflightEntry struct {
	frame       PWP5Frame
	wireBytes   int
	firstSentAt time.Time
	sentAt      time.Time
	retransCnt  int
	fastRetrans bool
}

// PWP5ReliabilityMetrics summarizes live ARQ timing and byte buffer usage.
type PWP5ReliabilityMetrics struct {
	LossRate           float64
	SRTT               time.Duration
	RTO                time.Duration
	InFlightFrames     int
	InFlightBytes      int
	DeliveredTotal     uint64
	RetransTotal       uint64
	RxOutOfOrderLen    int
	OutOfOrderGapAgeMs int64
	OldestUnackedAgeMs int64
	Retransmits        uint64
}

// pwp5Reliability implements 64-bit SACK, out-of-order reassembly, RFC 6298 RTT/RTO,
// 3-SACK fast retransmission, and strict byte-bounded replay protection against OOM.
type pwp5Reliability struct {
	mu                sync.Mutex
	isServer          bool
	maxReplayBytes    int
	nextTxSeq         uint64
	unacked           map[uint64]*pwp5InflightEntry
	unackedBytes      int
	rxContiguous      uint64
	rxOutOfOrder      map[uint64]PWP5Frame
	rxOutOfOrderByte  int
	rxGapSince        time.Time
	rto               time.Duration
	minRTO            time.Duration
	maxRTO            time.Duration
	fastRetransMinAge time.Duration
	srtt              time.Duration
	rttvar            time.Duration
	lossEWMA          float64
	deliveredTotal    uint64
	retransTotal      uint64
	fastQueue         []uint64
	rxDirtyAck        bool
	rxDirtySince      time.Time
	lastAckProgress   time.Time
	notFullCh         chan struct{}
	wakeCh            chan struct{}
}

func newPWP5Reliability(isServer bool, maxReplayBytes int) *pwp5Reliability {
	if maxReplayBytes <= 0 {
		if isServer {
			maxReplayBytes = PWP5DefaultServerReplayBytes
		} else {
			maxReplayBytes = PWP5DefaultClientReplayBytes
		}
	}
	return &pwp5Reliability{
		isServer:          isServer,
		maxReplayBytes:    maxReplayBytes,
		nextTxSeq:         1,
		unacked:           make(map[uint64]*pwp5InflightEntry),
		rxOutOfOrder:      make(map[uint64]PWP5Frame),
		rto:               PWP5DefaultInitialRTO,
		minRTO:            250 * time.Millisecond,
		maxRTO:            2500 * time.Millisecond,
		fastRetransMinAge: 250 * time.Millisecond,
		notFullCh:         make(chan struct{}),
		wakeCh:            make(chan struct{}, 1),
	}
}

func (re *pwp5Reliability) signalWake() {
	if re != nil && re.wakeCh != nil {
		signalPWP5NonBlocking(re.wakeCh)
	}
}

func (re *pwp5Reliability) NextMaintenanceDelay(now time.Time, reliable bool) (time.Duration, bool) {
	re.mu.Lock()
	defer re.mu.Unlock()

	if reliable {
		if re.rxDirtyAck {
			return 0, true
		}
		return 0, false
	}

	var minDelay time.Duration
	hasWork := false
	consider := func(d time.Duration) {
		if d < 0 {
			d = 0
		}
		if !hasWork || d < minDelay {
			minDelay = d
			hasWork = true
		}
	}

	if re.rxDirtyAck {
		if len(re.rxOutOfOrder) > 0 {
			consider(0)
		} else if re.rxDirtySince.IsZero() {
			consider(120 * time.Millisecond)
		} else {
			rem := 120*time.Millisecond - now.Sub(re.rxDirtySince)
			consider(rem)
		}
	}
	if len(re.rxOutOfOrder) > 0 && !re.rxGapSince.IsZero() {
		gapRem := 4500*time.Millisecond - now.Sub(re.rxGapSince)
		if gapRem < 250*time.Millisecond {
			gapRem = 250 * time.Millisecond
		}
		consider(gapRem)
	}
	if len(re.fastQueue) > 0 {
		for _, seq := range re.fastQueue {
			if _, ok := re.unacked[seq]; ok {
				consider(20 * time.Millisecond)
				break
			}
		}
	}
	for _, ent := range re.unacked {
		backoff := re.rto * time.Duration(1<<min(ent.retransCnt, 4))
		rem := backoff - now.Sub(ent.sentAt)
		if rem < 20*time.Millisecond {
			rem = 20 * time.Millisecond
		}
		consider(rem)
	}
	return minDelay, hasWork
}

func (re *pwp5Reliability) SetUnreliableCarrier(unreliable bool) {
	re.mu.Lock()
	defer re.mu.Unlock()
	if unreliable {
		re.minRTO = 1200 * time.Millisecond
		re.maxRTO = 4000 * time.Millisecond
		re.fastRetransMinAge = 800 * time.Millisecond
		if re.rto < 1500*time.Millisecond {
			re.rto = 1500 * time.Millisecond
		}
		return
	}
	re.minRTO = 250 * time.Millisecond
	re.maxRTO = 2500 * time.Millisecond
	re.fastRetransMinAge = 250 * time.Millisecond
}

func (re *pwp5Reliability) UnackedBytes() int {
	re.mu.Lock()
	defer re.mu.Unlock()
	return re.unackedBytes
}

func (re *pwp5Reliability) UnackedCount() int {
	re.mu.Lock()
	defer re.mu.Unlock()
	return len(re.unacked)
}

func (re *pwp5Reliability) WaitReplaySpace(ctx context.Context, abortCh <-chan struct{}, deadline time.Time, needBytes int) error {
	for {
		re.mu.Lock()
		if re.unackedBytes+needBytes <= re.maxReplayBytes || len(re.unacked) == 0 {
			re.mu.Unlock()
			return nil
		}
		waitCh := re.notFullCh
		re.mu.Unlock()

		if ctx != nil && ctx.Err() != nil {
			return ctx.Err()
		}
		if abortCh != nil {
			select {
			case <-abortCh:
				return ErrPWP5StreamClosed
			default:
			}
		}

		var timer *time.Timer
		var timerCh <-chan time.Time
		if !deadline.IsZero() {
			rem := time.Until(deadline)
			if rem <= 0 {
				return os.ErrDeadlineExceeded
			}
			timer = time.NewTimer(rem)
			timerCh = timer.C
		}

		var ctxDone <-chan struct{}
		if ctx != nil {
			ctxDone = ctx.Done()
		}
		select {
		case <-ctxDone:
			if timer != nil {
				timer.Stop()
			}
			return ctx.Err()
		case <-abortCh:
			if timer != nil {
				timer.Stop()
			}
			return ErrPWP5StreamClosed
		case <-timerCh:
			return os.ErrDeadlineExceeded
		case <-waitCh:
			if timer != nil {
				timer.Stop()
			}
		}
	}
}

func (re *pwp5Reliability) PrepareOutbound(f PWP5Frame, now time.Time) PWP5Frame {
	re.mu.Lock()
	defer re.mu.Unlock()

	f.AckBase = re.rxContiguous
	f.SackMask = re.computeSackMaskLocked()
	re.rxDirtyAck = false
	re.rxDirtySince = time.Time{}

	if pwp5IsReliableType(f.Type) {
		seq := re.nextTxSeq
		re.nextTxSeq++
		f.ReliableSeq = seq
		f.Flags |= PWP5FlagReliable

		cp := f
		cp.Payload = slices.Clone(f.Payload)
		wb := pwp5FrameWireFootprint(cp)
		re.unacked[seq] = &pwp5InflightEntry{
			frame:       cp,
			wireBytes:   wb,
			firstSentAt: now,
			sentAt:      now,
		}
		re.unackedBytes += wb
		re.signalWake()
	}
	return f
}

func (re *pwp5Reliability) StampAckState(f PWP5Frame) PWP5Frame {
	re.mu.Lock()
	defer re.mu.Unlock()
	f.AckBase = re.rxContiguous
	f.SackMask = re.computeSackMaskLocked()
	re.rxDirtyAck = false
	re.rxDirtySince = time.Time{}
	return f
}

func (re *pwp5Reliability) AckState() (ackBase uint64, sackMask uint64, hadPendingAck bool) {
	re.mu.Lock()
	defer re.mu.Unlock()
	had := re.rxDirtyAck
	re.rxDirtyAck = false
	re.rxDirtySince = time.Time{}
	return re.rxContiguous, re.computeSackMaskLocked(), had
}

func (re *pwp5Reliability) PeekAckState() (ackBase uint64, sackMask uint64, hadPendingAck bool) {
	re.mu.Lock()
	defer re.mu.Unlock()
	return re.rxContiguous, re.computeSackMaskLocked(), re.rxDirtyAck
}

func (re *pwp5Reliability) PendingAckAge(now time.Time) (age time.Duration, hasGap bool, dirty bool) {
	re.mu.Lock()
	defer re.mu.Unlock()
	if !re.rxDirtyAck {
		return 0, len(re.rxOutOfOrder) > 0, false
	}
	if !re.rxDirtySince.IsZero() && now.After(re.rxDirtySince) {
		age = now.Sub(re.rxDirtySince)
	}
	return age, len(re.rxOutOfOrder) > 0, true
}

func (re *pwp5Reliability) OutOfOrderGapAge(now time.Time) time.Duration {
	re.mu.Lock()
	defer re.mu.Unlock()
	if len(re.rxOutOfOrder) == 0 || re.rxGapSince.IsZero() || now.Before(re.rxGapSince) {
		return 0
	}
	return now.Sub(re.rxGapSince)
}

func (re *pwp5Reliability) OutOfOrderLen() int {
	re.mu.Lock()
	defer re.mu.Unlock()
	return len(re.rxOutOfOrder)
}

func (re *pwp5Reliability) RxContiguous() uint64 {
	re.mu.Lock()
	defer re.mu.Unlock()
	return re.rxContiguous
}

func (re *pwp5Reliability) computeSackMaskLocked() uint64 {
	var mask uint64
	for i := uint64(0); i < 64; i++ {
		seq := re.rxContiguous + 1 + i
		if _, ok := re.rxOutOfOrder[seq]; ok {
			mask |= uint64(1) << i
		}
	}
	return mask
}

func pwp5Clamp01(v float64) float64 {
	if v < 0 {
		return 0
	}
	if v > 1 {
		return 1
	}
	return v
}

func (re *pwp5Reliability) ProcessPeerAckAt(peerAckBase, peerSackMask uint64, now time.Time) (ackedBytes int, rttSample time.Duration, lossRate float64) {
	re.mu.Lock()
	var notifyCh chan struct{}
	defer func() {
		re.mu.Unlock()
		if notifyCh != nil {
			close(notifyCh)
		}
	}()

	if len(re.unacked) == 0 {
		return 0, re.srtt, pwp5Clamp01(re.lossEWMA)
	}

	highestAcked := peerAckBase
	for i := uint64(0); i < 64; i++ {
		if (peerSackMask & (uint64(1) << i)) != 0 {
			cand := peerAckBase + 1 + i
			if cand > highestAcked {
				highestAcked = cand
			}
		}
	}

	var minBatchRTT time.Duration
	for seq, ent := range re.unacked {
		isAcked := seq <= peerAckBase
		if !isAcked && peerSackMask != 0 && seq > peerAckBase {
			offset := seq - peerAckBase - 1
			if offset < 64 && (peerSackMask&(uint64(1)<<offset)) != 0 {
				isAcked = true
			}
		}
		if isAcked {
			ackedBytes += PWP5FrameHeaderSize + len(ent.frame.Payload)
			re.unackedBytes -= ent.wireBytes
			if re.unackedBytes < 0 {
				re.unackedBytes = 0
			}
			if notifyCh == nil && re.notFullCh != nil {
				notifyCh = re.notFullCh
				re.notFullCh = make(chan struct{})
			}
			re.deliveredTotal++
			if ent.retransCnt == 0 {
				re.lossEWMA *= 0.95
				if !now.IsZero() && !ent.sentAt.IsZero() {
					if rtt := now.Sub(ent.sentAt); rtt > 0 && (minBatchRTT == 0 || rtt < minBatchRTT) {
						minBatchRTT = rtt
					}
				}
			}
			delete(re.unacked, seq)
			continue
		}

		fastMinAge := re.fastRetransMinAge
		if fastMinAge <= 0 {
			fastMinAge = 250 * time.Millisecond
		}
		if highestAcked > seq && highestAcked-seq >= 8 && !ent.fastRetrans &&
			(now.IsZero() || ent.sentAt.IsZero() || now.Sub(ent.sentAt) >= fastMinAge) {
			ent.fastRetrans = true
			re.fastQueue = append(re.fastQueue, seq)
		}
	}

	if ackedBytes > 0 {
		ackNow := now
		if ackNow.IsZero() {
			ackNow = time.Now()
		}
		re.lastAckProgress = ackNow
	}
	if minBatchRTT > 0 {
		re.updateRTTLocked(minBatchRTT)
		rttSample = minBatchRTT
	} else {
		rttSample = re.srtt
	}
	if len(re.fastQueue) > 0 {
		re.signalWake()
	}
	return ackedBytes, rttSample, pwp5Clamp01(re.lossEWMA)
}

func (re *pwp5Reliability) SRTT() time.Duration {
	re.mu.Lock()
	defer re.mu.Unlock()
	return re.srtt
}

func (re *pwp5Reliability) updateRTTLocked(rtt time.Duration) {
	if re.srtt == 0 {
		re.srtt = rtt
		re.rttvar = rtt / 2
	} else {
		diff := re.srtt - rtt
		if diff < 0 {
			diff = -diff
		}
		re.rttvar = (3*re.rttvar + diff) / 4
		re.srtt = (7*re.srtt + rtt) / 8
	}
	margin := 4 * re.rttvar
	if margin < 150*time.Millisecond {
		margin = 150 * time.Millisecond
	}
	minRTO := re.minRTO
	if minRTO <= 0 {
		minRTO = 250 * time.Millisecond
	}
	maxRTO := re.maxRTO
	if maxRTO < minRTO {
		maxRTO = 2500 * time.Millisecond
	}
	rto := re.srtt + margin
	if rto < minRTO {
		rto = minRTO
	}
	if rto > maxRTO {
		rto = maxRTO
	}
	re.rto = rto
}

func (re *pwp5Reliability) OnReceiveAt(f PWP5Frame, now time.Time) (ready []PWP5Frame, ackedBytes int, rttSample time.Duration, lossRate float64) {
	ackedBytes, rttSample, lossRate = re.ProcessPeerAckAt(f.AckBase, f.SackMask, now)

	if !pwp5IsReliableType(f.Type) || f.ReliableSeq == 0 {
		return []PWP5Frame{f}, ackedBytes, rttSample, lossRate
	}

	re.mu.Lock()
	defer re.mu.Unlock()

	if !re.rxDirtyAck {
		re.rxDirtySince = now
	}
	re.rxDirtyAck = true
	re.signalWake()
	if f.ReliableSeq <= re.rxContiguous {
		return nil, ackedBytes, rttSample, lossRate
	}
	if _, dup := re.rxOutOfOrder[f.ReliableSeq]; dup {
		return nil, ackedBytes, rttSample, lossRate
	}

	if f.ReliableSeq == re.rxContiguous+1 {
		ready = []PWP5Frame{f}
		re.rxContiguous = f.ReliableSeq
		for {
			next, ok := re.rxOutOfOrder[re.rxContiguous+1]
			if !ok {
				break
			}
			delete(re.rxOutOfOrder, re.rxContiguous+1)
			re.rxOutOfOrderByte -= pwp5FrameWireFootprint(next)
			if re.rxOutOfOrderByte < 0 {
				re.rxOutOfOrderByte = 0
			}
			re.rxContiguous++
			ready = append(ready, next)
		}
		if len(re.rxOutOfOrder) == 0 {
			re.rxGapSince = time.Time{}
		} else {
			re.rxGapSince = now
		}
		return ready, ackedBytes, rttSample, lossRate
	}

	fp := pwp5FrameWireFootprint(f)
	if len(re.rxOutOfOrder) < PWP5MaxOutOfOrderFrames && re.rxOutOfOrderByte+fp <= PWP5MaxOutOfOrderBytes {
		re.rxOutOfOrder[f.ReliableSeq] = f
		re.rxOutOfOrderByte += fp
		if re.rxGapSince.IsZero() {
			re.rxGapSince = now
		}
	}
	return nil, ackedBytes, rttSample, lossRate
}

func (re *pwp5Reliability) CollectDueRetransmissions(now time.Time) []PWP5Frame {
	return re.CollectDueRetransmissionsLimited(now, 0)
}

func (re *pwp5Reliability) CollectDueRetransmissionsLimited(now time.Time, maxCount int) []PWP5Frame {
	re.mu.Lock()
	defer re.mu.Unlock()

	if len(re.unacked) == 0 {
		re.fastQueue = re.fastQueue[:0]
		return nil
	}

	seen := make(map[uint64]struct{}, len(re.fastQueue)+8)
	var seqs []uint64
	for _, seq := range re.fastQueue {
		if _, dup := seen[seq]; dup {
			continue
		}
		if _, ok := re.unacked[seq]; ok {
			seen[seq] = struct{}{}
			seqs = append(seqs, seq)
		}
	}

	for seq, ent := range re.unacked {
		if _, already := seen[seq]; already {
			continue
		}
		backoff := re.rto * time.Duration(1<<min(ent.retransCnt, 4))
		if now.Sub(ent.sentAt) >= backoff {
			seen[seq] = struct{}{}
			seqs = append(seqs, seq)
		}
	}
	if len(seqs) == 0 {
		re.fastQueue = re.fastQueue[:0]
		return nil
	}
	slices.Sort(seqs)
	if maxCount > 0 && len(seqs) > maxCount {
		seqs = seqs[:maxCount]
	}

	emitted := make(map[uint64]struct{}, len(seqs))
	for _, seq := range seqs {
		emitted[seq] = struct{}{}
	}
	keptFast := re.fastQueue[:0]
	for _, seq := range re.fastQueue {
		if _, sent := emitted[seq]; sent {
			continue
		}
		if _, ok := re.unacked[seq]; ok {
			keptFast = append(keptFast, seq)
		}
	}
	re.fastQueue = keptFast

	ackBase := re.rxContiguous
	sack := re.computeSackMaskLocked()

	out := make([]PWP5Frame, 0, len(seqs))
	for _, seq := range seqs {
		ent := re.unacked[seq]
		ent.sentAt = now
		ent.retransCnt++
		re.retransTotal++
		re.lossEWMA = pwp5Clamp01(re.lossEWMA*0.95 + 0.05)

		cp := ent.frame
		cp.AckBase = ackBase
		cp.SackMask = sack
		cp.PadLen = 0
		cp.Payload = slices.Clone(ent.frame.Payload)
		out = append(out, cp)
	}
	return out
}

func (re *pwp5Reliability) SnapshotAllUnackedForMigration(now time.Time) []PWP5Frame {
	re.mu.Lock()
	defer re.mu.Unlock()

	if len(re.unacked) == 0 {
		return nil
	}
	seqs := make([]uint64, 0, len(re.unacked))
	for seq := range re.unacked {
		seqs = append(seqs, seq)
	}
	slices.Sort(seqs)
	ackBase := re.rxContiguous
	sack := re.computeSackMaskLocked()

	out := make([]PWP5Frame, 0, len(seqs))
	for _, seq := range seqs {
		ent := re.unacked[seq]
		ent.sentAt = now
		cp := ent.frame
		cp.AckBase = ackBase
		cp.SackMask = sack
		cp.PadLen = 0
		cp.Payload = slices.Clone(ent.frame.Payload)
		out = append(out, cp)
	}
	return out
}

func (re *pwp5Reliability) oldestUnackedAgeLocked(now time.Time) time.Duration {
	if len(re.unacked) == 0 {
		return 0
	}
	var oldest time.Time
	for _, ent := range re.unacked {
		t := ent.firstSentAt
		if t.IsZero() {
			t = ent.sentAt
		}
		if !t.IsZero() && (oldest.IsZero() || t.Before(oldest)) {
			oldest = t
		}
	}
	if oldest.IsZero() || now.Before(oldest) {
		return 0
	}
	return now.Sub(oldest)
}

func (re *pwp5Reliability) OldestUnackedAge(now time.Time) time.Duration {
	re.mu.Lock()
	defer re.mu.Unlock()
	return re.oldestUnackedAgeLocked(now)
}

func (re *pwp5Reliability) AckStallAge(now time.Time) time.Duration {
	re.mu.Lock()
	defer re.mu.Unlock()
	if len(re.unacked) == 0 {
		return 0
	}
	oldest := re.oldestUnackedAgeLocked(now)
	if !re.lastAckProgress.IsZero() && now.After(re.lastAckProgress) {
		if sinceAck := now.Sub(re.lastAckProgress); sinceAck < oldest {
			return sinceAck
		}
	}
	return oldest
}

func (re *pwp5Reliability) ResetAckProgress() {
	re.mu.Lock()
	re.lastAckProgress = time.Time{}
	re.mu.Unlock()
}

func (re *pwp5Reliability) Metrics() PWP5ReliabilityMetrics {
	now := time.Now()
	re.mu.Lock()
	defer re.mu.Unlock()
	var gapAge time.Duration
	if len(re.rxOutOfOrder) > 0 && !re.rxGapSince.IsZero() && now.After(re.rxGapSince) {
		gapAge = now.Sub(re.rxGapSince)
	}
	oldestAge := re.oldestUnackedAgeLocked(now)
	return PWP5ReliabilityMetrics{
		LossRate:           pwp5Clamp01(re.lossEWMA),
		SRTT:               re.srtt,
		RTO:                re.rto,
		InFlightFrames:     len(re.unacked),
		InFlightBytes:      re.unackedBytes,
		DeliveredTotal:     re.deliveredTotal,
		RetransTotal:       re.retransTotal,
		RxOutOfOrderLen:    len(re.rxOutOfOrder),
		OutOfOrderGapAgeMs: gapAge.Milliseconds(),
		OldestUnackedAgeMs: oldestAge.Milliseconds(),
		Retransmits:        re.retransTotal,
	}
}

type pwp5Addr string

func (a pwp5Addr) Network() string { return "pwp5" }
func (a pwp5Addr) String() string  { return string(a) }

// PWP5Stream is a bidirectional, shaped, flow-controlled stream inside a PWP5Session.
type PWP5Stream struct {
	id          uint32
	targetAddr  string
	isAI        atomic.Bool
	isTelegram  atomic.Bool
	bulkDemoted atomic.Bool
	txBytesSent atomic.Int64
	sess        *PWP5Session
	shaper      *StreamShaper

	rxMu       sync.Mutex
	rxChunks   [][]byte
	rxBuffered int
	rxConsumed int
	rxFIN      bool
	rxErr      error
	rxNotify   chan struct{}
	rxDeadline time.Time

	txMu        sync.Mutex
	sendWindow  int64
	txClosed    bool
	txReset     bool
	txWinNotify chan struct{}
	txDeadline  time.Time

	closeOnce sync.Once
	closedCh  chan struct{}
}

func newPWP5Stream(id uint32, targetAddr string, initialSendWin int64, sess *PWP5Session, dynShaper *DynamicShaper) *PWP5Stream {
	if initialSendWin < 0 {
		initialSendWin = 0
	}
	st := &PWP5Stream{
		id:          id,
		targetAddr:  targetAddr,
		sess:        sess,
		shaper:      NewStreamShaper(dynShaper),
		rxNotify:    make(chan struct{}, 1),
		sendWindow:  initialSendWin,
		txWinNotify: make(chan struct{}, 1),
		closedCh:    make(chan struct{}),
	}
	if IsPWP5AIDomain(targetAddr) {
		st.isAI.Store(true)
	}
	if IsPWP5TelegramTarget(targetAddr) {
		st.isTelegram.Store(true)
	}
	return st
}

func (s *PWP5Stream) prioFlags() (isRealtime bool, isBulk bool) {
	if s.IsAI() {
		return true, false
	}
	if s.isTelegram.Load() {
		if s.bulkDemoted.Load() {
			return false, true
		}
		return s.txBytesSent.Load() < 131072, false
	}
	return false, s.bulkDemoted.Load()
}

func (s *PWP5Stream) ID() uint32           { return s.id }
func (s *PWP5Stream) TargetAddr() string   { return s.targetAddr }
func (s *PWP5Stream) IsAI() bool           { return s.isAI.Load() }
func (s *PWP5Stream) SetAI(v bool)         { s.isAI.Store(v) }
func (s *PWP5Stream) LocalAddr() net.Addr  { return pwp5Addr("pwp5-local") }
func (s *PWP5Stream) RemoteAddr() net.Addr { return pwp5Addr(s.targetAddr) }

func (s *PWP5Stream) pushRxData(data []byte) bool {
	if len(data) == 0 {
		return true
	}
	s.rxMu.Lock()
	if s.rxFIN || s.rxErr != nil {
		s.rxMu.Unlock()
		return true
	}
	if s.rxBuffered+len(data) > PWP5MaxStreamRxBuffer {
		s.rxErr = errors.New("pwp5 stream receive window overflow")
		s.rxMu.Unlock()
		signalPWP5NonBlocking(s.rxNotify)
		return false
	}
	cp := make([]byte, len(data))
	copy(cp, data)
	s.rxChunks = append(s.rxChunks, cp)
	s.rxBuffered += len(cp)
	s.rxMu.Unlock()
	signalPWP5NonBlocking(s.rxNotify)
	return true
}

func (s *PWP5Stream) pushRxFIN() {
	s.rxMu.Lock()
	s.rxFIN = true
	s.rxMu.Unlock()
	signalPWP5NonBlocking(s.rxNotify)
}

func (s *PWP5Stream) pushRxRST(err error) {
	if err == nil {
		err = ErrPWP5StreamReset
	}
	s.rxMu.Lock()
	if s.rxErr == nil {
		s.rxErr = err
	}
	s.rxMu.Unlock()
	s.txMu.Lock()
	s.txReset = true
	s.txMu.Unlock()
	signalPWP5NonBlocking(s.rxNotify)
	signalPWP5NonBlocking(s.txWinNotify)
}

func (s *PWP5Stream) markTxReset() {
	s.txMu.Lock()
	s.txReset = true
	s.txMu.Unlock()
	signalPWP5NonBlocking(s.txWinNotify)
}

func (s *PWP5Stream) addSendWindow(delta uint32) {
	if delta == 0 {
		return
	}
	s.txMu.Lock()
	s.sendWindow += int64(delta)
	s.txMu.Unlock()
	signalPWP5NonBlocking(s.txWinNotify)
}

func (s *PWP5Stream) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	for {
		s.rxMu.Lock()
		if len(s.rxChunks) > 0 {
			front := s.rxChunks[0]
			n := copy(p, front)
			if n == len(front) {
				s.rxChunks[0] = nil
				s.rxChunks = s.rxChunks[1:]
				if len(s.rxChunks) == 0 {
					s.rxChunks = nil
				}
			} else {
				s.rxChunks[0] = front[n:]
			}
			s.rxBuffered -= n
			s.rxConsumed += n
			winDelta := 0
			if s.rxConsumed >= PWP5WindowUpdateStep && !s.rxFIN {
				winDelta = s.rxConsumed
				s.rxConsumed = 0
			}
			s.rxMu.Unlock()

			if winDelta > 0 {
				if err := s.sess.sendWindowUpdate(s.id, uint32(winDelta)); err != nil {
					s.rxMu.Lock()
					s.rxConsumed += winDelta
					s.rxMu.Unlock()
				}
			}
			return n, nil
		}
		if s.rxErr != nil {
			err := s.rxErr
			s.rxMu.Unlock()
			return 0, err
		}
		if s.rxFIN {
			s.rxMu.Unlock()
			return 0, io.EOF
		}
		deadline := s.rxDeadline
		s.rxMu.Unlock()

		select {
		case <-s.closedCh:
			return 0, ErrPWP5StreamClosed
		case <-s.sess.Done():
			return 0, io.ErrClosedPipe
		default:
		}

		if !deadline.IsZero() {
			rem := time.Until(deadline)
			if rem <= 0 {
				return 0, os.ErrDeadlineExceeded
			}
			timer := time.NewTimer(rem)
			select {
			case <-s.rxNotify:
				timer.Stop()
			case <-s.closedCh:
				timer.Stop()
				return 0, ErrPWP5StreamClosed
			case <-s.sess.Done():
				timer.Stop()
				return 0, io.ErrClosedPipe
			case <-timer.C:
				return 0, os.ErrDeadlineExceeded
			}
		} else {
			select {
			case <-s.rxNotify:
			case <-s.closedCh:
				return 0, ErrPWP5StreamClosed
			case <-s.sess.Done():
				return 0, io.ErrClosedPipe
			}
		}
	}
}

func (s *PWP5Stream) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	totalWritten := 0
	rem := p

	for len(rem) > 0 {
		maxChunk := PWP5MaxFramePayload
		switch s.sess.ActiveCarrierName() {
		case "hydra-16":
			maxChunk = 2400
		case "phantom-tls":
			if s.sess.cfg.HasHydra16Fallback {
				maxChunk = 3840
			} else {
				maxChunk = 6144
			}
		}
		chunkMax := min(len(rem), maxChunk)
		stepBuf := rem[:chunkMax]

		s.txMu.Lock()
		deadline := s.txDeadline
		s.txMu.Unlock()

		// Byte-bounded backpressure on the replay ring before pushing new reliable chunks.
		if err := s.sess.reliability.WaitReplaySpace(s.sess.ctx, s.closedCh, deadline, PWP5FrameHeaderSize+len(stepBuf)); err != nil {
			return totalWritten, err
		}

		allowed, err := s.acquireSendWindow(len(stepBuf))
		if err != nil {
			return totalWritten, err
		}

		s.txMu.Lock()
		deadline = s.txDeadline
		s.txMu.Unlock()

		isAI := s.IsAI()
		isTG := s.isTelegram.Load()
		toSend := stepBuf[:allowed]
		segments := s.shaper.ShapeNextWrite(toSend)
		queued := 0
		for _, seg := range segments {
			if seg.IsWaste {
				_ = s.sess.enqueueStreamFrame(s.closedCh, deadline, PWP5Frame{
					Type:     PWP5FrameWaste,
					StreamID: 0,
					PadLen:   seg.PadLen,
				}, isAI || isTG, false)
				continue
			}
			// Keep every segment <= PWP5MaxFramePayload.
			part := seg.Payload
			for len(part) > 0 || (len(seg.Payload) == 0 && seg.PadLen > 0) {
				take := min(len(part), maxChunk)
				pad := 0
				if take == len(part) {
					pad = seg.PadLen
				}
				isRT, isBulk := s.prioFlags()
				if err := s.sess.enqueueStreamFrame(s.closedCh, deadline, PWP5Frame{
					Type:     PWP5FrameData,
					StreamID: s.id,
					Payload:  bytes.Clone(part[:take]),
					PadLen:   pad,
				}, isRT, isBulk); err != nil {
					if refund := allowed - queued; refund > 0 {
						s.txMu.Lock()
						s.sendWindow += int64(refund)
						s.txMu.Unlock()
						signalPWP5NonBlocking(s.txWinNotify)
					}
					return totalWritten, err
				}
				queued += take
				if !isAI && !isBulk && take > 0 {
					demoteAt := int64(65536)
					if isTG {
						demoteAt = 262144
					}
					if s.txBytesSent.Add(int64(take)) >= demoteAt {
						s.bulkDemoted.Store(true)
					}
				}
				totalWritten += take
				part = part[take:]
				if len(part) == 0 {
					break
				}
			}
		}
		rem = rem[allowed:]
	}
	return totalWritten, nil
}

func (s *PWP5Stream) acquireSendWindow(want int) (int, error) {
	for {
		s.txMu.Lock()
		if s.txReset {
			s.txMu.Unlock()
			return 0, ErrPWP5StreamReset
		}
		if s.txClosed {
			s.txMu.Unlock()
			return 0, ErrPWP5StreamClosed
		}
		if s.sendWindow > 0 {
			grant := int(min(int64(want), s.sendWindow))
			s.sendWindow -= int64(grant)
			s.txMu.Unlock()
			return grant, nil
		}
		deadline := s.txDeadline
		s.txMu.Unlock()

		if !deadline.IsZero() {
			wait := time.Until(deadline)
			if wait <= 0 {
				return 0, os.ErrDeadlineExceeded
			}
			timer := time.NewTimer(wait)
			select {
			case <-s.txWinNotify:
				timer.Stop()
			case <-s.closedCh:
				timer.Stop()
				return 0, ErrPWP5StreamClosed
			case <-s.sess.Done():
				timer.Stop()
				return 0, io.ErrClosedPipe
			case <-timer.C:
				return 0, os.ErrDeadlineExceeded
			}
		} else {
			select {
			case <-s.txWinNotify:
			case <-s.closedCh:
				return 0, ErrPWP5StreamClosed
			case <-s.sess.Done():
				return 0, io.ErrClosedPipe
			}
		}
	}
}

func (s *PWP5Stream) CloseWrite() error {
	s.txMu.Lock()
	if s.txClosed || s.txReset {
		s.txMu.Unlock()
		return nil
	}
	s.txClosed = true
	deadline := s.txDeadline
	s.txMu.Unlock()
	signalPWP5NonBlocking(s.txWinNotify)
	isRT, isBulk := s.prioFlags()
	return s.sess.enqueueStreamFrame(s.closedCh, deadline, PWP5Frame{
		Type:     PWP5FrameFin,
		StreamID: s.id,
	}, isRT, isBulk)
}

func (s *PWP5Stream) Close() error {
	s.closeOnce.Do(func() {
		close(s.closedCh)
		s.txMu.Lock()
		needFin := !s.txClosed && !s.txReset
		s.txClosed = true
		s.txMu.Unlock()
		isRT, isBulk := s.prioFlags()
		if needFin {
			if err := s.sess.enqueueStreamFrame(nil, time.Now().Add(2*time.Second), PWP5Frame{
				Type:     PWP5FrameFin,
				StreamID: s.id,
			}, isRT, isBulk); err != nil {
				_ = s.sess.enqueueFrame(PWP5Frame{
					Type:     PWP5FrameRst,
					StreamID: s.id,
				}, false, false)
			}
		}
		s.sess.removeStream(s.id)
		signalPWP5NonBlocking(s.rxNotify)
		signalPWP5NonBlocking(s.txWinNotify)
	})
	return nil
}

func (s *PWP5Stream) SetDeadline(t time.Time) error {
	_ = s.SetReadDeadline(t)
	return s.SetWriteDeadline(t)
}

func (s *PWP5Stream) SetReadDeadline(t time.Time) error {
	s.rxMu.Lock()
	s.rxDeadline = t
	s.rxMu.Unlock()
	signalPWP5NonBlocking(s.rxNotify)
	return nil
}

func (s *PWP5Stream) SetWriteDeadline(t time.Time) error {
	s.txMu.Lock()
	s.txDeadline = t
	s.txMu.Unlock()
	signalPWP5NonBlocking(s.txWinNotify)
	return nil
}

// PWP5DatagramHandler processes incoming native PWP5FrameUDP payloads.
type PWP5DatagramHandler func(targetAddr string, payload []byte)

// PWP5SessionConfig configures a PWP-5 logical session.
type PWP5SessionConfig struct {
	SessionID      uint64
	IsServer       bool
	Role           string
	UUID           string
	HWID           string
	ResumeTicket   []byte
	MaxReplayBytes int
	MaxQueueBytes  int
	MaxStreams         int
	HasHydra16Fallback bool
	Shaper             *DynamicShaper
	OnDatagram     PWP5DatagramHandler
	OnCarrierErr   func(c PWP5Carrier, err error)
	OnMigration    func(oldCarrier, newCarrier string, unackedReplayed int)
}

// PWP5Session manages multiplexed shaped streams, SACK reliability, 4-lane QoS, and zero-drop carrier migration.
type PWP5Session struct {
	cfg       PWP5SessionConfig
	ctx       context.Context
	cancel    context.CancelFunc
	wg        sync.WaitGroup
	closeOnce sync.Once

	carrierMu  sync.RWMutex
	carrier    PWP5Carrier
	carrierGen uint64
	closed     bool
	draining   atomic.Bool
	lastErrGen atomic.Uint64

	scheduler   *PWP5PriorityScheduler
	reliability *pwp5Reliability
	shaper      *DynamicShaper

	streamsMu    sync.RWMutex
	streams      map[uint32]*PWP5Stream
	unknownRstAt map[uint32]time.Time
	nextStreamID atomic.Uint32
	acceptCh     chan *PWP5Stream

	lastRxNano            atomic.Int64
	carrierAttachedNano   atomic.Int64
	lastMigrateReplayNano atomic.Int64
	migrateReplayRunning  atomic.Bool
	txBytes               atomic.Uint64
	rxBytes               atomic.Uint64
	rttNanos              atomic.Int64
	pingRTTNanos          atomic.Int64
	lastPongNanos         atomic.Int64
	lastPongRawRTTNanos   atomic.Int64
	lastWatchdogPingNanos atomic.Int64
	pingWatchdogActive    atomic.Bool
	hydraCongestTicks     atomic.Int32
	phantomDegradeTicks   atomic.Int32
}

func NewPWP5Session(parentCtx context.Context, initialCarrier PWP5Carrier, cfg PWP5SessionConfig) *PWP5Session {
	if parentCtx == nil {
		parentCtx = context.Background()
	}
	if cfg.MaxReplayBytes <= 0 {
		if cfg.IsServer {
			cfg.MaxReplayBytes = PWP5DefaultServerReplayBytes
		} else {
			cfg.MaxReplayBytes = PWP5DefaultClientReplayBytes
		}
	}
	if cfg.MaxQueueBytes <= 0 {
		if cfg.IsServer {
			cfg.MaxQueueBytes = PWP5DefaultServerQueueBytes
		} else {
			cfg.MaxQueueBytes = PWP5DefaultClientQueueBytes
		}
	}
	if cfg.MaxStreams <= 0 {
		if cfg.IsServer {
			if strings.EqualFold(cfg.Role, "free") || cfg.Role == "" {
				cfg.MaxStreams = 96
			} else {
				cfg.MaxStreams = 256
			}
		} else {
			cfg.MaxStreams = 1024
		}
	}
	if cfg.Shaper == nil {
		cfg.Shaper = NewDynamicShaper(nil)
		if initialCarrier != nil && initialCarrier.Name() == "hydra-16" {
			cfg.Shaper.SetPassthrough(true)
		}
	}

	ctx, cancel := context.WithCancel(parentCtx)
	s := &PWP5Session{
		cfg:         cfg,
		ctx:         ctx,
		cancel:      cancel,
		carrier:     initialCarrier,
		scheduler:   NewPWP5PriorityScheduler(cfg.MaxQueueBytes),
		reliability: newPWP5Reliability(cfg.IsServer, cfg.MaxReplayBytes),
		shaper:      cfg.Shaper,
		streams:     make(map[uint32]*PWP5Stream),
		acceptCh:    make(chan *PWP5Stream, 256),
	}
	if cfg.IsServer {
		s.nextStreamID.Store(2)
	} else {
		s.nextStreamID.Store(1)
	}
	nowNs := time.Now().UnixNano()
	s.lastRxNano.Store(nowNs)
	s.carrierAttachedNano.Store(nowNs)
	s.reliability.SetUnreliableCarrier(initialCarrier != nil && !initialCarrier.IsReliableStream())

	s.wg.Add(2)
	go s.txLoop()
	go s.maintenanceLoop()
	if initialCarrier != nil {
		s.carrierGen = 1
		s.wg.Add(1)
		go s.runCarrierReader(initialCarrier, 1)
	}
	return s
}

func (s *PWP5Session) SessionID() uint64     { return s.cfg.SessionID }
func (s *PWP5Session) Role() string          { return s.cfg.Role }
func (s *PWP5Session) UUID() string          { return s.cfg.UUID }
func (s *PWP5Session) HWID() string          { return s.cfg.HWID }
func (s *PWP5Session) Done() <-chan struct{} { return s.ctx.Done() }
func (s *PWP5Session) Shaper() *DynamicShaper {
	return s.shaper
}

func (s *PWP5Session) Closed() bool {
	s.carrierMu.RLock()
	closed := s.closed
	s.carrierMu.RUnlock()
	return closed || s.ctx.Err() != nil
}

func (s *PWP5Session) ActiveCarrierName() string {
	s.carrierMu.RLock()
	c := s.carrier
	s.carrierMu.RUnlock()
	if c == nil {
		return ""
	}
	return c.Name()
}

// LastPongAge returns the elapsed time since the most recent valid PWP5FramePong was received,
// or -1 if no Pong has been received yet.
func (s *PWP5Session) LastPongAge() time.Duration {
	if s == nil {
		return -1
	}
	ns := s.lastPongNanos.Load()
	if ns <= 0 {
		return -1
	}
	d := time.Since(time.Unix(0, ns))
	if d < 0 {
		return 0
	}
	return d
}

// LastPongRawRTT returns the unsmoothed latest valid PWP5FramePong RTT and its age.
// If no Pong has been received yet, age is -1.
func (s *PWP5Session) LastPongRawRTT() (rtt time.Duration, age time.Duration) {
	if s == nil {
		return 0, -1
	}
	ts := s.lastPongNanos.Load()
	if ts <= 0 {
		return 0, -1
	}
	d := time.Since(time.Unix(0, ts))
	if d < 0 {
		d = 0
	}
	raw := s.lastPongRawRTTNanos.Load()
	if raw <= 0 {
		return 0, d
	}
	return time.Duration(raw), d
}

func (s *PWP5Session) Stats() (tx uint64, rx uint64, lastRx time.Time, rtt time.Duration) {
	rttNs := s.rttNanos.Load()
	if pingNs := s.pingRTTNanos.Load(); pingNs > 0 {
		if age := s.LastPongAge(); age >= 0 && age <= 60*time.Second {
			rttNs = pingNs
		}
	}
	return s.txBytes.Load(), s.rxBytes.Load(), time.Unix(0, s.lastRxNano.Load()), time.Duration(rttNs)
}

func (s *PWP5Session) CarrierAge(now time.Time) time.Duration {
	if s == nil {
		return 0
	}
	ns := s.carrierAttachedNano.Load()
	if ns <= 0 {
		return 0
	}
	if now.IsZero() {
		now = time.Now()
	}
	d := now.Sub(time.Unix(0, ns))
	if d < 0 {
		return 0
	}
	return d
}

func (s *PWP5Session) ReliabilityMetrics() PWP5ReliabilityMetrics {
	return s.reliability.Metrics()
}

func (s *PWP5Session) OldestUnackedAge(now time.Time) time.Duration {
	return s.reliability.OldestUnackedAge(now)
}

func (s *PWP5Session) AckStallAge(now time.Time) time.Duration {
	if s == nil {
		return 0
	}
	return s.reliability.AckStallAge(now)
}

func (s *PWP5Session) OutOfOrderGapAge(now time.Time) time.Duration {
	if s == nil {
		return 0
	}
	return s.reliability.OutOfOrderGapAge(now)
}

func (s *PWP5Session) RxOutOfOrderLen() int {
	if s == nil {
		return 0
	}
	return s.reliability.OutOfOrderLen()
}

func (s *PWP5Session) IsReliableStream() bool {
	if s == nil {
		return false
	}
	s.carrierMu.RLock()
	c := s.carrier
	s.carrierMu.RUnlock()
	return c != nil && c.IsReliableStream()
}

func (s *PWP5Session) TryBeginPingWatchdog() bool {
	if s == nil {
		return false
	}
	return s.pingWatchdogActive.CompareAndSwap(false, true)
}

func (s *PWP5Session) EndPingWatchdog() {
	if s == nil {
		return
	}
	s.pingWatchdogActive.Store(false)
}

// MarkDraining marks this session as Make-Before-Break draining so carrier error callbacks and watchdogs do not re-migrate it.
func (s *PWP5Session) MarkDraining() {
	if s != nil {
		s.draining.Store(true)
	}
}

// IsDraining reports whether this session is draining prior to close.
func (s *PWP5Session) IsDraining() bool {
	return s != nil && s.draining.Load()
}

func (s *PWP5Session) QueueStats() (frames int, queuedBytes int, controlFrames int) {
	return s.scheduler.Stats()
}

// SwitchCarrier atomically swaps the underlying carrier and replays unacked reliable frames without stream EOF.
func (s *PWP5Session) SwitchCarrier(newCarrier PWP5Carrier) error {
	return s.SwitchCarrierWithPeerAck(newCarrier, 0, 0, false)
}

// SwitchCarrierWithPeerAck swaps carriers, optionally prunes frames already ACKed by peerAckBase/SACK,
// and replays all remaining unacked reliable frames over newCarrier.
func (s *PWP5Session) SwitchCarrierWithPeerAck(newCarrier PWP5Carrier, peerAckBase, peerSackMask uint64, hasPeerAck bool) error {
	if newCarrier == nil {
		return ErrPWP5UnknownCarrier
	}

	s.carrierMu.Lock()
	if s.closed || s.draining.Load() || s.ctx.Err() != nil {
		s.carrierMu.Unlock()
		_ = newCarrier.Close()
		return context.Canceled
	}
	old := s.carrier
	oldName := ""
	if old != nil {
		oldName = old.Name()
	}
	s.carrierGen++
	gen := s.carrierGen
	s.carrier = newCarrier
	s.carrierAttachedNano.Store(time.Now().UnixNano())
	s.hydraCongestTicks.Store(0)
	s.phantomDegradeTicks.Store(0)
	s.pingRTTNanos.Store(0)
	s.lastPongNanos.Store(0)
	s.lastPongRawRTTNanos.Store(0)
	s.rttNanos.Store(0)
	s.wg.Add(1)
	s.carrierMu.Unlock()

	if old != nil && old != newCarrier {
		_ = old.Close()
	}
	if s.shaper != nil {
		s.shaper.SetPassthrough(newCarrier.Name() == "hydra-16")
	}
	s.reliability.SetUnreliableCarrier(!newCarrier.IsReliableStream())
	s.reliability.ResetAckProgress()
	s.reliability.signalWake()
	go s.runCarrierReader(newCarrier, gen)

	now := time.Now()
	if hasPeerAck {
		s.reliability.ProcessPeerAckAt(peerAckBase, peerSackMask, now)
	}

	ackBase, sackMask, _ := s.reliability.AckState()
	migPayload := make([]byte, 16+len(s.cfg.ResumeTicket))
	binary.BigEndian.PutUint64(migPayload[0:8], s.cfg.SessionID)
	binary.BigEndian.PutUint64(migPayload[8:16], ackBase)
	copy(migPayload[16:], s.cfg.ResumeTicket)
	if err := s.enqueueFrame(PWP5Frame{
		Type:     PWP5FrameMigrate,
		AckBase:  ackBase,
		SackMask: sackMask,
		Payload:  migPayload,
	}, false, false); err != nil {
		return err
	}

	unacked := s.reliability.SnapshotAllUnackedForMigration(now)
	sentNow := 0
	var queueErr error
	for sentNow < len(unacked) {
		f := unacked[sentNow]
		prio := ClassifyPWP5Frame(f, true, false)
		ok, qErr := s.scheduler.tryEnqueueNonBlocking(prio, f)
		if qErr != nil {
			queueErr = qErr
			if errors.Is(qErr, ErrPWP5ControlOverflow) {
				go func() {
					_ = s.Close()
				}()
			}
			break
		}
		if !ok {
			break
		}
		sentNow++
	}
	if queueErr == nil && sentNow < len(unacked) {
		s.carrierMu.RLock()
		if !s.closed && s.ctx.Err() == nil && s.carrierGen == gen {
			s.wg.Add(1)
			s.carrierMu.RUnlock()
			rem := unacked[sentNow:]
			go func(expectedGen uint64, frames []PWP5Frame) {
				defer s.wg.Done()
				for _, f := range frames {
					s.carrierMu.RLock()
					sameCarrier := !s.closed && s.carrierGen == expectedGen
					s.carrierMu.RUnlock()
					if !sameCarrier || s.ctx.Err() != nil {
						return
					}
					if err := s.enqueueFrame(f, true, false); err != nil {
						return
					}
				}
			}(gen, rem)
		} else {
			s.carrierMu.RUnlock()
		}
	}
	if s.cfg.OnMigration != nil {
		s.cfg.OnMigration(oldName, newCarrier.Name(), len(unacked))
	}
	return nil
}

func (s *PWP5Session) notifyCarrierErr(c PWP5Carrier, gen uint64, err error) {
	if err == nil || s.draining.Load() {
		return
	}
	s.carrierMu.RLock()
	stillCurrent := !s.closed && s.carrierGen == gen
	s.carrierMu.RUnlock()
	if !stillCurrent || s.ctx.Err() != nil {
		return
	}
	for {
		prev := s.lastErrGen.Load()
		if prev >= gen {
			return
		}
		if s.lastErrGen.CompareAndSwap(prev, gen) {
			if s.cfg.OnCarrierErr != nil {
				s.cfg.OnCarrierErr(c, err)
			}
			return
		}
	}
}

func (s *PWP5Session) runCarrierReader(c PWP5Carrier, gen uint64) {
	defer s.wg.Done()
	for {
		raw, err := c.RecvFrameRecord(s.ctx)
		if err != nil {
			s.notifyCarrierErr(c, gen, err)
			return
		}

		nowNs := time.Now().UnixNano()
		s.lastRxNano.Store(nowNs)
		s.rxBytes.Add(uint64(len(raw)))

		f, err := UnmarshalPWP5Frame(raw)
		if err != nil {
			continue
		}
		ready, _, rttSample, _ := s.reliability.OnReceiveAt(f, time.Now())
		if rttSample > 0 {
			age := s.LastPongAge()
			hasFreshPong := age >= 0 && age <= 60*time.Second && s.pingRTTNanos.Load() > 0
			if !hasFreshPong {
				if srtt := s.reliability.SRTT(); srtt > 0 {
					s.rttNanos.Store(int64(srtt))
				} else {
					s.rttNanos.Store(int64(rttSample))
				}
			}
		}
		for _, rf := range ready {
			s.dispatchFrame(rf)
		}
	}
}

func (s *PWP5Session) txLoop() {
	defer s.wg.Done()
	for {
		f, err := s.scheduler.Dequeue(s.ctx)
		if err != nil {
			return
		}

		// Assign ReliableSeq AT DEQUEUE time so PrioRealtime/AI frames never stall in rxOutOfOrder behind PrioBulk.
		// Retransmitted / migrated frames already carry ReliableSeq > 0.
		if pwp5IsReliableType(f.Type) && f.ReliableSeq == 0 {
			f = s.reliability.PrepareOutbound(f, time.Now())
		} else {
			f = s.reliability.StampAckState(f)
		}

		wire, err := f.Marshal()
		if err != nil {
			continue
		}

		s.carrierMu.RLock()
		c := s.carrier
		gen := s.carrierGen
		s.carrierMu.RUnlock()
		if c == nil {
			continue
		}

		if err := c.SendFrameRecord(s.ctx, wire); err == nil {
			s.txBytes.Add(uint64(len(wire)))
		} else {
			s.carrierMu.RLock()
			c2 := s.carrier
			gen2 := s.carrierGen
			isClosed := s.closed
			s.carrierMu.RUnlock()
			if !isClosed && c2 != nil && gen2 != gen {
				if err2 := c2.SendFrameRecord(s.ctx, wire); err2 == nil {
					s.txBytes.Add(uint64(len(wire)))
				}
			} else if !isClosed && c2 == c && gen2 == gen && (c.IsReliableStream() || errors.Is(err, io.ErrClosedPipe)) && s.ctx.Err() == nil {
				_ = c.Close()
				s.notifyCarrierErr(c, gen, err)
			}
		}
	}
}

func (s *PWP5Session) maintenanceLoop() {
	defer s.wg.Done()

	var lastGapMigrateAt time.Time
	var lastGapContig uint64
	gapMigrateCooldown := 5 * time.Second

	timer := time.NewTimer(time.Hour)
	if !timer.Stop() {
		select {
		case <-timer.C:
		default:
		}
	}
	defer timer.Stop()

	for {
		s.carrierMu.RLock()
		c := s.carrier
		s.carrierMu.RUnlock()

		var timerC <-chan time.Time
		if c != nil {
			delay, needed := s.reliability.NextMaintenanceDelay(time.Now(), c.IsReliableStream())
			if needed {
				if delay <= 0 {
					timer.Reset(1 * time.Millisecond)
				} else {
					timer.Reset(delay)
				}
				timerC = timer.C
			}
		}

		select {
		case <-s.ctx.Done():
			return
		case <-s.reliability.wakeCh:
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			continue
		case now := <-timerC:
			s.carrierMu.RLock()
			c = s.carrier
			s.carrierMu.RUnlock()
			if c == nil {
				continue
			}
			reliable := c.IsReliableStream()
			if !reliable {
				txBusy := false
				if tq, ok := c.(interface{ TxQueueBytes() int }); ok && tq.TxQueueBytes() >= 4096 {
					txBusy = true
				}
				if !txBusy {
					_, qBytes, _ := s.scheduler.Stats()
					headroom := min(12288, s.cfg.MaxQueueBytes/2)
					if qBytes+headroom <= s.cfg.MaxQueueBytes {
						due := s.reliability.CollectDueRetransmissionsLimited(now, 4)
						for _, f := range due {
							_, _ = s.scheduler.tryEnqueueNonBlocking(ClassifyPWP5Frame(f, true, false), f)
						}
					}
				}
				if !s.cfg.IsServer && !s.draining.Load() {
					contig := s.reliability.RxContiguous()
					if contig != lastGapContig {
						lastGapContig = contig
						gapMigrateCooldown = 5 * time.Second
					}
					_, queuedBytes, _ := s.scheduler.Stats()
					if queuedBytes <= s.cfg.MaxQueueBytes/2 {
						if gapAge := s.reliability.OutOfOrderGapAge(now); gapAge >= 4500*time.Millisecond &&
							(lastGapMigrateAt.IsZero() || now.Sub(lastGapMigrateAt) >= gapMigrateCooldown) {
							if ok, _ := s.scheduler.tryEnqueueNonBlocking(PWP5PrioControl, PWP5Frame{Type: PWP5FrameMigrate}); ok {
								lastGapMigrateAt = now
								gapMigrateCooldown *= 2
								if gapMigrateCooldown > 30*time.Second {
									gapMigrateCooldown = 30 * time.Second
								}
							}
						}
					}
				}
				ackAge, hasGap, dirty := s.reliability.PendingAckAge(now)
				if dirty && (hasGap || ackAge >= 120*time.Millisecond) {
					_, _, _ = s.reliability.AckState()
					_, _ = s.scheduler.tryEnqueueNonBlocking(PWP5PrioControl, PWP5Frame{Type: PWP5FrameAckOnly})
				}
			} else if _, _, dirty := s.reliability.AckState(); dirty {
				_, _ = s.scheduler.tryEnqueueNonBlocking(PWP5PrioControl, PWP5Frame{Type: PWP5FrameAckOnly})
			}
		}
	}
}

func (s *PWP5Session) dispatchFrame(f PWP5Frame) {
	switch f.Type {
	case PWP5FrameWaste, PWP5FrameAckOnly:
		return
	case PWP5FramePing:
		_ = s.enqueueFrame(PWP5Frame{Type: PWP5FramePong, Payload: f.Payload}, false, false)
	case PWP5FramePong:
		if len(f.Payload) >= 8 {
			sentNano := int64(binary.BigEndian.Uint64(f.Payload[0:8]))
			nowNs := time.Now().UnixNano()
			rtt := nowNs - sentNano
			if rtt > 0 && rtt < int64(15*time.Second) {
				var next int64
				for {
					old := s.pingRTTNanos.Load()
					if old <= 0 {
						next = rtt
					} else {
						next = (7*old + rtt) / 8
					}
					if s.pingRTTNanos.CompareAndSwap(old, next) {
						break
					}
				}
				s.lastPongNanos.Store(nowNs)
				s.lastPongRawRTTNanos.Store(rtt)
				s.rttNanos.Store(next)
			}
		}
	case PWP5FramePolicyUpdate:
		if !s.cfg.IsServer && s.shaper != nil {
			_ = s.shaper.UpdateFromSpec(string(f.Payload))
		}
	case PWP5FrameMigrate:
		if s.cfg.IsServer {
			s.triggerNonBlockingMigrateReplay()
		}
	case PWP5FrameUDP:
		if s.cfg.OnDatagram != nil {
			addr, data, err := DecodePWP5TargetAddr(f.Payload)
			if err == nil {
				s.cfg.OnDatagram(addr, data)
			}
		}
	case PWP5FrameSyn:
		if !s.cfg.IsServer {
			return
		}
		addr, initData, err := DecodePWP5TargetAddr(f.Payload)
		if err != nil {
			_ = s.enqueueFrame(PWP5Frame{Type: PWP5FrameRst, StreamID: f.StreamID}, false, false)
			return
		}
		st := newPWP5Stream(f.StreamID, addr, PWP5InitialStreamWindow, s, s.shaper)
		s.streamsMu.Lock()
		if _, exists := s.streams[f.StreamID]; exists {
			s.streamsMu.Unlock()
			return
		}
		if len(s.streams) >= s.cfg.MaxStreams {
			s.streamsMu.Unlock()
			_ = s.enqueueFrame(PWP5Frame{Type: PWP5FrameRst, StreamID: f.StreamID, Payload: []byte{0x02}}, false, false)
			return
		}
		s.streams[f.StreamID] = st
		s.streamsMu.Unlock()

		if len(initData) > 0 {
			if !st.pushRxData(initData) {
				s.removeStream(f.StreamID)
				_ = s.enqueueFrame(PWP5Frame{Type: PWP5FrameRst, StreamID: f.StreamID}, false, false)
				return
			}
		}
		_ = s.enqueueFrame(PWP5Frame{Type: PWP5FrameSynAck, StreamID: f.StreamID, Payload: []byte{0x00}}, false, false)
		select {
		case s.acceptCh <- st:
		case <-s.ctx.Done():
			_ = st.Close()
		default:
			_ = s.enqueueFrame(PWP5Frame{Type: PWP5FrameRst, StreamID: f.StreamID}, false, false)
			st.markTxReset()
			_ = st.Close()
		}
	case PWP5FrameSynAck:
		if len(f.Payload) > 0 && f.Payload[0] != 0x00 {
			s.streamsMu.RLock()
			st := s.streams[f.StreamID]
			s.streamsMu.RUnlock()
			if st != nil {
				st.pushRxRST(errors.New("remote rejected pwp5 stream open"))
			}
		}
	case PWP5FrameData:
		s.streamsMu.RLock()
		st := s.streams[f.StreamID]
		s.streamsMu.RUnlock()
		if st == nil {
			if s.cfg.IsServer && f.StreamID != 0 && (f.StreamID&1) == 1 {
				now := time.Now()
				sendRst := false
				s.streamsMu.Lock()
				if s.unknownRstAt == nil {
					s.unknownRstAt = make(map[uint32]time.Time)
				}
				if last, ok := s.unknownRstAt[f.StreamID]; !ok || now.Sub(last) >= 5*time.Second {
					if !ok && len(s.unknownRstAt) >= 256 {
						for k, v := range s.unknownRstAt {
							if now.Sub(v) >= 5*time.Second {
								delete(s.unknownRstAt, k)
							}
						}
						if len(s.unknownRstAt) >= 256 {
							for k := range s.unknownRstAt {
								delete(s.unknownRstAt, k)
								break
							}
						}
					}
					s.unknownRstAt[f.StreamID] = now
					sendRst = true
				}
				s.streamsMu.Unlock()
				if sendRst {
					_ = s.enqueueFrame(PWP5Frame{Type: PWP5FrameRst, StreamID: f.StreamID}, false, false)
				}
			}
			return
		}
		if !st.pushRxData(f.Payload) {
			_ = s.enqueueFrame(PWP5Frame{Type: PWP5FrameRst, StreamID: f.StreamID}, false, false)
			st.markTxReset()
			_ = st.Close()
		}
	case PWP5FrameFin:
		s.streamsMu.RLock()
		st := s.streams[f.StreamID]
		s.streamsMu.RUnlock()
		if st != nil {
			st.pushRxFIN()
		}
	case PWP5FrameRst:
		s.streamsMu.RLock()
		st := s.streams[f.StreamID]
		s.streamsMu.RUnlock()
		if st != nil {
			st.pushRxRST(ErrPWP5StreamReset)
			s.removeStream(f.StreamID)
		}
	case PWP5FrameWinUpdate:
		if len(f.Payload) >= 4 {
			delta := binary.BigEndian.Uint32(f.Payload[0:4])
			s.streamsMu.RLock()
			st := s.streams[f.StreamID]
			s.streamsMu.RUnlock()
			if st != nil {
				st.addSendWindow(delta)
			}
		}
	}
}

func (s *PWP5Session) OpenStream(ctx context.Context, targetAddr string, initialData []byte) (*PWP5Stream, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	select {
	case <-s.ctx.Done():
		return nil, io.ErrClosedPipe
	case <-ctx.Done():
		return nil, ctx.Err()
	default:
	}
	if len(initialData) > PWP5MaxFramePayload-512 {
		return nil, ErrPWP5PayloadTooLarge
	}
	synPayload, err := EncodePWP5TargetAddr(targetAddr, initialData)
	if err != nil {
		return nil, fmt.Errorf("encode pwp5 syn target: %w", err)
	}
	if len(synPayload) > PWP5MaxFramePayload {
		return nil, ErrPWP5PayloadTooLarge
	}

	if err := s.reliability.WaitReplaySpace(ctx, s.ctx.Done(), time.Time{}, PWP5FrameHeaderSize+len(synPayload)); err != nil {
		return nil, err
	}

	initWin := int64(PWP5InitialStreamWindow) - int64(len(initialData))
	id := s.nextStreamID.Add(2)
	st := newPWP5Stream(id, targetAddr, initWin, s, s.shaper)
	s.streamsMu.Lock()
	if len(s.streams) >= s.cfg.MaxStreams {
		s.streamsMu.Unlock()
		return nil, errors.New("pwp5 local max streams reached")
	}
	s.streams[id] = st
	s.streamsMu.Unlock()

	synFrame := PWP5Frame{
		Type:     PWP5FrameSyn,
		StreamID: id,
		Payload:  synPayload,
		PadLen:   24,
	}
	if err := s.scheduler.enqueueWith(ctx, s.ctx.Done(), time.Time{}, ClassifyPWP5Frame(synFrame, st.IsAI(), false), synFrame); err != nil {
		s.removeStream(id)
		return nil, err
	}
	return st, nil
}

func (s *PWP5Session) AcceptStream(ctx context.Context) (*PWP5Stream, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-s.ctx.Done():
		return nil, io.EOF
	case st := <-s.acceptCh:
		return st, nil
	}
}

func (s *PWP5Session) SendDatagram(targetAddr string, payload []byte) error {
	if len(payload) > PWP5MaxFramePayload-512 {
		return ErrPWP5PayloadTooLarge
	}
	body, err := EncodePWP5TargetAddr(targetAddr, payload)
	if err != nil {
		return err
	}
	return s.enqueueFrame(PWP5Frame{
		Type:    PWP5FrameUDP,
		Payload: body,
	}, false, false)
}

func (s *PWP5Session) SendPing() error {
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], uint64(time.Now().UnixNano()))
	return s.enqueueFrame(PWP5Frame{Type: PWP5FramePing, Payload: buf[:]}, false, false)
}

func (s *PWP5Session) PushPolicyUpdate(spec string) error {
	return s.enqueueFrame(PWP5Frame{Type: PWP5FramePolicyUpdate, Payload: []byte(spec)}, false, false)
}

func (s *PWP5Session) EnqueueControlFrame(f PWP5Frame) error {
	return s.enqueueFrame(f, false, false)
}

func (s *PWP5Session) triggerNonBlockingMigrateReplay() {
	now := time.Now()
	nowNano := now.UnixNano()
	last := s.lastMigrateReplayNano.Load()
	if last > 0 && nowNano-last < int64(250*time.Millisecond) {
		return
	}
	if !s.migrateReplayRunning.CompareAndSwap(false, true) {
		return
	}
	s.lastMigrateReplayNano.Store(nowNano)

	unacked := s.reliability.SnapshotAllUnackedForMigration(now)
	if len(unacked) == 0 {
		s.migrateReplayRunning.Store(false)
		return
	}

	sentNow := 0
	var queueErr error
	for sentNow < len(unacked) {
		f := unacked[sentNow]
		prio := ClassifyPWP5Frame(f, true, false)
		ok, qErr := s.scheduler.tryEnqueueNonBlocking(prio, f)
		if qErr != nil {
			queueErr = qErr
			if errors.Is(qErr, ErrPWP5ControlOverflow) {
				go func() {
					_ = s.Close()
				}()
			}
			break
		}
		if !ok {
			break
		}
		sentNow++
	}
	if queueErr != nil || sentNow >= len(unacked) {
		s.migrateReplayRunning.Store(false)
		return
	}

	s.carrierMu.RLock()
	if !s.closed && s.ctx.Err() == nil {
		gen := s.carrierGen
		s.wg.Add(1)
		s.carrierMu.RUnlock()
		rem := unacked[sentNow:]
		go func(expectedGen uint64, frames []PWP5Frame) {
			defer s.wg.Done()
			defer s.migrateReplayRunning.Store(false)
			for _, f := range frames {
				s.carrierMu.RLock()
				sameCarrier := !s.closed && s.carrierGen == expectedGen
				s.carrierMu.RUnlock()
				if !sameCarrier || s.ctx.Err() != nil {
					return
				}
				if err := s.enqueueFrame(f, true, false); err != nil {
					return
				}
			}
		}(gen, rem)
		return
	}
	s.carrierMu.RUnlock()
	s.migrateReplayRunning.Store(false)
}

func (s *PWP5Session) sendWindowUpdate(streamID, delta uint32) error {
	if delta == 0 || streamID == 0 {
		return nil
	}
	var buf [4]byte
	binary.BigEndian.PutUint32(buf[:], delta)
	return s.enqueueFrame(PWP5Frame{
		Type:     PWP5FrameWinUpdate,
		StreamID: streamID,
		Payload:  buf[:],
	}, false, false)
}

func (s *PWP5Session) enqueueFrame(f PWP5Frame, isAI, isBulk bool) error {
	return s.enqueueStreamFrame(nil, time.Time{}, f, isAI, isBulk)
}

func (s *PWP5Session) enqueueStreamFrame(abortCh <-chan struct{}, deadline time.Time, f PWP5Frame, isAI, isBulk bool) error {
	prio := ClassifyPWP5Frame(f, isAI, isBulk)
	err := s.scheduler.enqueueWith(s.ctx, abortCh, deadline, prio, f)
	if errors.Is(err, ErrPWP5ControlOverflow) && s.cfg.IsServer {
		go func() {
			_ = s.Close()
		}()
	}
	return err
}

func (s *PWP5Session) removeStream(id uint32) {
	s.streamsMu.Lock()
	delete(s.streams, id)
	s.streamsMu.Unlock()
}

func (s *PWP5Session) Close() error {
	s.closeOnce.Do(func() {
		s.cancel()
		s.scheduler.Close()
		s.carrierMu.Lock()
		s.closed = true
		c := s.carrier
		s.carrier = nil
		s.carrierMu.Unlock()
		if c != nil {
			_ = c.Close()
		}
		s.streamsMu.Lock()
		for _, st := range s.streams {
			st.pushRxRST(ErrPWP5StreamClosed)
		}
		s.streams = make(map[uint32]*PWP5Stream)
		s.streamsMu.Unlock()
		s.wg.Wait()
	})
	return nil
}
