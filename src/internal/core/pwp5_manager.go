package core

import (
	"bufio"
	"context"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

// XRayEvent represents a real-time transport/DPI/failover/healing telemetry event for Live X-Ray HUD (/events).
type XRayEvent struct {
	Seq        uint64 `json:"seq"`
	TimeUnixMs int64  `json:"time_unix_ms"`
	Kind       string `json:"kind"`
	Carrier    string `json:"carrier,omitempty"`
	Node       string `json:"node,omitempty"`
	Detail     string `json:"detail"`
	RTTMs      int64  `json:"rtt_ms,omitempty"`
	BytesUp    uint64 `json:"bytes_up,omitempty"`
	BytesDown  uint64 `json:"bytes_down,omitempty"`
	DidResume  bool   `json:"did_resume,omitempty"`
	Unclamped  bool   `json:"unclamped,omitempty"`
}

// XRayEventBus provides a bounded ring buffer + non-blocking pub/sub for Live X-Ray SSE streaming.
type XRayEventBus struct {
	mu   sync.RWMutex
	seq  atomic.Uint64
	ring []XRayEvent
	max  int
	subs map[uint64]chan XRayEvent
	subN uint64
}

func NewXRayEventBus(capacity int) *XRayEventBus {
	if capacity <= 0 {
		capacity = 128
	}
	return &XRayEventBus{
		max:  capacity,
		subs: make(map[uint64]chan XRayEvent),
	}
}

func (b *XRayEventBus) Publish(ev XRayEvent) {
	if b == nil {
		return
	}
	if ev.TimeUnixMs == 0 {
		ev.TimeUnixMs = time.Now().UnixMilli()
	}
	ev.Seq = b.seq.Add(1)

	b.mu.Lock()
	if len(b.ring) >= b.max {
		copy(b.ring, b.ring[1:])
		b.ring[len(b.ring)-1] = ev
	} else {
		b.ring = append(b.ring, ev)
	}
	for _, ch := range b.subs {
		select {
		case ch <- ev:
		default:
		}
	}
	b.mu.Unlock()
}

func (b *XRayEventBus) Recent() []XRayEvent {
	if b == nil {
		return nil
	}
	b.mu.RLock()
	out := append([]XRayEvent(nil), b.ring...)
	b.mu.RUnlock()
	return out
}

func (b *XRayEventBus) Subscribe() ([]XRayEvent, <-chan XRayEvent, func()) {
	ch := make(chan XRayEvent, 64)
	if b == nil {
		close(ch)
		return nil, ch, func() {}
	}
	b.mu.Lock()
	recent := append([]XRayEvent(nil), b.ring...)
	b.subN++
	id := b.subN
	b.subs[id] = ch
	b.mu.Unlock()

	cancel := func() {
		b.mu.Lock()
		if cur, ok := b.subs[id]; ok {
			delete(b.subs, id)
			close(cur)
		}
		b.mu.Unlock()
	}
	return recent, ch, cancel
}

func (s *PWP5Session) ActiveStreamCount() int {
	if s == nil {
		return 0
	}
	s.streamsMu.RLock()
	n := len(s.streams)
	s.streamsMu.RUnlock()
	return n
}

func (s *PWP5Session) AckState() (uint64, uint64) {
	if s == nil {
		return 0, 0
	}
	a, m, _ := s.reliability.AckState()
	return a, m
}

func (s *PWP5Session) PeekAckState() (uint64, uint64) {
	if s == nil {
		return 0, 0
	}
	a, m, _ := s.reliability.PeekAckState()
	return a, m
}

func (s *PWP5Session) ResumeTicket() []byte {
	if s == nil {
		return nil
	}
	return append([]byte(nil), s.cfg.ResumeTicket...)
}

type pwp5BufferedNetConn struct {
	net.Conn
	br *bufio.Reader
}

func (c *pwp5BufferedNetConn) Read(p []byte) (int, error) {
	return c.br.Read(p)
}

func decodeBase64Key32(raw string) [32]byte {
	k, _, err := ParseX25519PubB64(raw)
	if err != nil {
		return [32]byte{}
	}
	return k
}

func hasHydra16FallbackCandidate(cfg *EngineConfig) bool {
	if cfg == nil {
		return false
	}
	for _, vt := range cfg.V5Transports {
		if isHydra16Carrier(vt.Carrier) && strings.TrimSpace(vt.Endpoint) != "" {
			return true
		}
	}
	for _, n := range cfg.Nodes {
		if strings.TrimSpace(n.Hydra16) != "" {
			return true
		}
	}
	return false
}

func mapPWP5StatusErr(prefix string, status byte) error {
	switch status {
	case PWP5StatusDeviceLimit:
		return fmt.Errorf("%w: %s DEVICE_LIMIT (status=%d)", ErrLicenseRejected, prefix, status)
	case PWP5StatusKeyExpired:
		return fmt.Errorf("%w: %s KEY_EXPIRED (status=%d)", ErrLicenseRejected, prefix, status)
	case PWP5StatusAuthUnavailable:
		return fmt.Errorf("%s auth unavailable status=%d", prefix, status)
	case PWP5StatusRateLimited:
		return fmt.Errorf("%s rate limited / too many sessions (status=%d)", prefix, status)
	default:
		return fmt.Errorf("%s rejected status=%d", prefix, status)
	}
}

// DialPWP5DirectMux opens a direct TLS 1.3 + HTTP POST /api/v5/mux PWP-5 carrier (Priority 3 fallback).
func DialPWP5DirectMux(
	ctx context.Context,
	address, sni, utlsProfile, edgeSecret, uuid, hwid string,
	staticPub [32]byte,
	dpiProfile DPIProfile,
	enableSplit bool,
	pins []string,
	requirePin bool,
	rootCAs *x509.CertPool,
	insecure bool,
	dialControl func(network, address string, c syscall.RawConn) error,
) (PWP5Carrier, PWP5SessionRespFields, *PWP5SessionCipher, *PWP5SessionCipher, error) {
	return dialPWP5DirectMuxInternal(
		ctx, address, sni, utlsProfile, edgeSecret, uuid, hwid,
		staticPub, dpiProfile, enableSplit, pins, requirePin, rootCAs, insecure, dialControl,
		false, 0, 0, 0, nil,
	)
}

// DialPWP5DirectMuxResume attaches a direct /api/v5/mux carrier to an existing PWP5Session via X-Pixel-Resume: 1.
func DialPWP5DirectMuxResume(
	ctx context.Context,
	address, sni, utlsProfile, edgeSecret, uuid, hwid string,
	staticPub [32]byte,
	dpiProfile DPIProfile,
	enableSplit bool,
	pins []string,
	requirePin bool,
	rootCAs *x509.CertPool,
	insecure bool,
	dialControl func(network, address string, c syscall.RawConn) error,
	sessionID uint64,
	peerAckBase, peerSackMask uint64,
	resumeTicket []byte,
) (PWP5Carrier, PWP5SessionRespFields, *PWP5SessionCipher, *PWP5SessionCipher, error) {
	var zeroResp PWP5SessionRespFields
	if len(resumeTicket) != PWP5ResumeTicketWireLen {
		return nil, zeroResp, nil, nil, ErrPWP5InvalidTicket
	}
	return dialPWP5DirectMuxInternal(
		ctx, address, sni, utlsProfile, edgeSecret, uuid, hwid,
		staticPub, dpiProfile, enableSplit, pins, requirePin, rootCAs, insecure, dialControl,
		true, sessionID, peerAckBase, peerSackMask, resumeTicket,
	)
}

func dialPWP5DirectMuxInternal(
	ctx context.Context,
	address, sni, utlsProfile, edgeSecret, uuid, hwid string,
	staticPub [32]byte,
	dpiProfile DPIProfile,
	enableSplit bool,
	pins []string,
	requirePin bool,
	rootCAs *x509.CertPool,
	insecure bool,
	dialControl func(network, address string, c syscall.RawConn) error,
	isResume bool,
	sessionID uint64,
	peerAckBase, peerSackMask uint64,
	resumeTicket []byte,
) (PWP5Carrier, PWP5SessionRespFields, *PWP5SessionCipher, *PWP5SessionCipher, error) {
	var zeroResp PWP5SessionRespFields
	if ctx == nil {
		ctx = context.Background()
	}
	initWire, ephPriv, initKey, err := SealPWP5SessionInit(staticPub, edgeSecret, uuid, hwid, 0, time.Now())
	if err != nil {
		return nil, zeroResp, nil, nil, err
	}

	reqBody := initWire
	resumeHdr := ""
	if isResume {
		const prefix = 8 + 8 + 8 + PWP5ResumeTicketWireLen
		reqBody = make([]byte, prefix+len(initWire))
		binary.BigEndian.PutUint64(reqBody[0:8], sessionID)
		binary.BigEndian.PutUint64(reqBody[8:16], peerAckBase)
		binary.BigEndian.PutUint64(reqBody[16:24], peerSackMask)
		copy(reqBody[24:24+PWP5ResumeTicketWireLen], resumeTicket)
		copy(reqBody[prefix:], initWire)
		resumeHdr = "X-Pixel-Resume: 1\r\n"
	}

	dialRes, err := DialUTLS(ctx, UTLSDialOptions{
		Address:          address,
		SNI:              sni,
		Profile:          utlsProfile,
		DPIProfile:       dpiProfile,
		EnableSplit:      enableSplit,
		Pins:             pins,
		RequirePin:       requirePin,
		RootCAs:          rootCAs,
		ForceHTTP1ALPN:   true,
		InsecureTestOnly: insecure,
		ConnectTimeout:   4 * time.Second,
		DialControl:      dialControl,
	})
	if err != nil {
		return nil, zeroResp, nil, nil, err
	}
	conn := dialRes.Conn
	stopCancel := context.AfterFunc(ctx, func() {
		_ = conn.Close()
	})
	ok := false
	defer func() {
		if !ok {
			stopCancel()
			_ = conn.Close()
		}
	}()
	if err := ctx.Err(); err != nil {
		return nil, zeroResp, nil, nil, err
	}

	hostHdr := sni
	if hostHdr == "" {
		hostHdr = hostOnlyWithoutPort(address)
	}
	reqHdr := fmt.Sprintf(
		"POST /api/v5/mux HTTP/1.1\r\nHost: %s\r\nUser-Agent: Mozilla/5.0\r\nContent-Type: application/octet-stream\r\nContent-Length: %d\r\n%sConnection: keep-alive\r\n\r\n",
		hostHdr, len(reqBody), resumeHdr,
	)
	pkt := make([]byte, len(reqHdr)+len(reqBody))
	copy(pkt, reqHdr)
	copy(pkt[len(reqHdr):], reqBody)
	deadline := time.Now().Add(8 * time.Second)
	if ctxDeadline, hasDeadline := ctx.Deadline(); hasDeadline && ctxDeadline.Before(deadline) {
		deadline = ctxDeadline
	}
	_ = conn.SetDeadline(deadline)
	if err := pwp5WriteFull(conn, pkt); err != nil {
		return nil, zeroResp, nil, nil, err
	}

	br := bufio.NewReaderSize(conn, 8192)
	statusLine, err := br.ReadString('\n')
	if err != nil || !strings.Contains(statusLine, " 200 ") {
		return nil, zeroResp, nil, nil, fmt.Errorf("pwp5-mux unexpected HTTP status: %q (%v)", strings.TrimSpace(statusLine), err)
	}
	for i := 0; i < 64; i++ {
		line, lErr := br.ReadString('\n')
		if lErr != nil {
			return nil, zeroResp, nil, nil, lErr
		}
		if line == "\r\n" || line == "\n" {
			break
		}
	}

	var lenBuf [2]byte
	if _, err := io.ReadFull(br, lenBuf[:]); err != nil {
		return nil, zeroResp, nil, nil, err
	}
	respLen := int(binary.BigEndian.Uint16(lenBuf[:]))
	if respLen < 60 || respLen > 8192 {
		return nil, zeroResp, nil, nil, fmt.Errorf("pwp5-mux invalid resp length %d", respLen)
	}
	respWire := make([]byte, respLen)
	if _, err := io.ReadFull(br, respWire); err != nil {
		return nil, zeroResp, nil, nil, err
	}
	respFields, ikm, salt, err := OpenPWP5SessionResp(ephPriv, initKey, edgeSecret, respWire)
	if err != nil {
		return nil, zeroResp, nil, nil, err
	}
	if respFields.Status != PWP5StatusOK {
		return nil, respFields, nil, nil, mapPWP5StatusErr("pwp5-mux", respFields.Status)
	}
	rx, tx, err := DerivePWP5DirectionalCiphers(ikm, salt, false)
	if err != nil {
		return nil, respFields, nil, nil, err
	}
	_ = conn.SetDeadline(time.Time{})
	if !stopCancel() {
		if cErr := ctx.Err(); cErr != nil {
			return nil, respFields, nil, nil, cErr
		}
		return nil, respFields, nil, nil, context.Canceled
	}
	ok = true
	return NewPWP5EncryptedStreamCarrier("pwp5-mux", &pwp5BufferedNetConn{Conn: conn, br: br}, rx, tx), respFields, rx, tx, nil
}

// EventsBus returns the Live X-Ray event bus attached to MuxManager.
func (m *MuxManager) EventsBus() *XRayEventBus {
	if m == nil {
		return nil
	}
	m.mu.Lock()
	b := m.eventBus
	if b == nil {
		b = NewXRayEventBus(128)
		m.eventBus = b
	}
	m.mu.Unlock()
	return b
}

func (m *MuxManager) PublishXRayEvent(ev XRayEvent) {
	if m == nil {
		return
	}
	m.EventsBus().Publish(ev)
}

func hasPWP5Configured(cfg *EngineConfig) bool {
	if cfg == nil {
		return false
	}
	if len(cfg.V5Transports) > 0 {
		return true
	}
	if cfg.ActiveNode.PWP5 || strings.TrimSpace(cfg.ActiveNode.Hydra16) != "" {
		return true
	}
	for _, n := range cfg.Nodes {
		if n.PWP5 || strings.TrimSpace(n.Hydra16) != "" {
			return true
		}
	}
	return false
}

func isPhantomTLSCarrier(carrier string) bool {
	c := strings.ToLower(strings.TrimSpace(carrier))
	return c == "phantomtls" || c == "phantom-tls"
}

func isHydra16Carrier(carrier string) bool {
	c := strings.ToLower(strings.TrimSpace(carrier))
	return c == "hydra-16" || c == "hydra16" || c == "cdn-hydra" || c == "hydra16-cdn"
}

func phantomSNINegKey(vtID, sni string) string {
	s := strings.ToLower(strings.TrimSpace(sni))
	if s == "" {
		return strings.TrimSpace(vtID)
	}
	return strings.TrimSpace(vtID) + "|" + s
}

func (m *MuxManager) orderPhantomDonorSNIs(netFP string, vt V5TransportEntry) []string {
	snis := vt.DonorSNIs()
	if len(snis) == 0 {
		return []string{""}
	}
	if len(snis) == 1 || m == nil {
		return snis
	}
	healthy := make([]string, 0, len(snis))
	cached := make([]string, 0, len(snis))
	for _, s := range snis {
		if m.isPhantomNegCached(netFP, phantomSNINegKey(vt.ID, s)) {
			cached = append(cached, s)
		} else {
			healthy = append(healthy, s)
		}
	}
	return append(healthy, cached...)
}

func hasPhantomTLSConfigured(cfg *EngineConfig) bool {
	if cfg == nil {
		return false
	}
	for _, vt := range cfg.V5Transports {
		if isPhantomTLSCarrier(vt.Carrier) && strings.TrimSpace(vt.Endpoint) != "" {
			return true
		}
	}
	return false
}

func hasLegacyMuxConfigured(cfg *EngineConfig) bool {
	if cfg == nil {
		return false
	}
	if strings.TrimSpace(cfg.ActiveNode.Host) != "" && cfg.ActiveNode.Mux {
		return true
	}
	for _, n := range cfg.Nodes {
		if strings.TrimSpace(n.Host) != "" && n.Mux {
			return true
		}
	}
	return false
}

func (m *MuxManager) isNetwork16KBClampedLocked(netFP string) bool {
	if m == nil || m.cf16KBClamped == nil {
		return false
	}
	markedAt, ok := m.cf16KBClamped[netFP]
	if !ok {
		return false
	}
	if time.Since(markedAt) > cf16KBClampedTTL {
		delete(m.cf16KBClamped, netFP)
		return false
	}
	return true
}

func (m *MuxManager) isNetwork16KBClamped(netFP string) bool {
	if m == nil {
		return false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.isNetwork16KBClampedLocked(netFP)
}

// IsCurrentNetwork16KBClamped reports whether the active local interface fingerprint recently hit 16KB TSPU clamping.
func (m *MuxManager) IsCurrentNetwork16KBClamped() bool {
	if m == nil {
		return false
	}
	return m.isNetwork16KBClamped(m.currentNetFingerprint())
}

func (m *MuxManager) markNetwork16KBClamped(netFP, reason string) {
	if m == nil {
		return
	}
	m.mu.Lock()
	if m.cf16KBClamped == nil {
		m.cf16KBClamped = make(map[string]time.Time)
	}
	_, already := m.cf16KBClamped[netFP]
	m.cf16KBClamped[netFP] = time.Now()
	m.mu.Unlock()
	if !already {
		m.PublishXRayEvent(XRayEvent{
			Kind:    "tspu_16kb_fallback",
			Carrier: "hydra-16",
			Detail:  fmt.Sprintf("Full-duplex tunnel unavailable (%s); activating Hydra-16 anti-16KB mode", reason),
		})
	}
}

// ActivePWP5SessionOnlyCheck reports whether a live PWP-5 AI or bulk session is currently attached.
func (m *MuxManager) ActivePWP5SessionOnlyCheck() bool {
	ai, _ := m.ActivePWP5Session()
	if ai != nil {
		return true
	}
	bulk, _ := m.ActivePWP5BulkSession()
	return bulk != nil
}

// OnTUNStateChanged flushes pre-dialed Hydra-16 sockets so future sockets bind to the updated NIC routing.
func (m *MuxManager) OnTUNStateChanged() {
	if m == nil {
		return
	}
	m.pwp5Mu.Lock()
	h := m.pwp5Hydra
	hb := m.pwp5BulkHydra
	var ha *Hydra16ClientCarrier
	if m.pwp5Aux != nil {
		ha = m.pwp5Aux.hydra
	}
	m.pwp5Mu.Unlock()
	if h != nil {
		h.FlushPreDialPool()
		h.CloseIdleHTTPConnections()
	}
	if hb != nil {
		hb.FlushPreDialPool()
		hb.CloseIdleHTTPConnections()
	}
	if ha != nil {
		ha.FlushPreDialPool()
		ha.CloseIdleHTTPConnections()
	}
}

func (m *MuxManager) shouldPreferPWP5Primary(cfg *EngineConfig) bool {
	if m == nil || cfg == nil {
		return false
	}
	if s, _ := m.ActivePWP5Session(); s != nil {
		return true
	}
	if !hasPWP5Configured(cfg) {
		return false
	}
	if hasPhantomTLSConfigured(cfg) {
		return true
	}
	if !hasLegacyMuxConfigured(cfg) {
		return true
	}
	return m.isNetwork16KBClamped(m.currentNetFingerprint())
}

func (m *MuxManager) ActivePWP5Session() (*PWP5Session, string) {
	if m == nil {
		return nil, ""
	}
	m.pwp5Mu.Lock()
	s := m.pwp5Sess
	label := m.pwp5Label
	m.pwp5Mu.Unlock()
	if s != nil && !s.Closed() {
		return s, label
	}
	return nil, ""
}

// ActivePWP5OriginHost returns the origin host of the active primary PWP-5 session, if open.
func (m *MuxManager) ActivePWP5OriginHost() string {
	if m == nil {
		return ""
	}
	m.pwp5Mu.Lock()
	s := m.pwp5Sess
	origin := m.pwp5OriginHost
	m.pwp5Mu.Unlock()
	if s != nil && !s.Closed() {
		return strings.TrimSpace(origin)
	}
	return ""
}

// ActivePWP5BulkSession returns the isolated non-realtime media/web PWP-5 session if open.
func (m *MuxManager) ActivePWP5BulkSession() (*PWP5Session, string) {
	if m == nil {
		return nil, ""
	}
	m.pwp5Mu.Lock()
	s := m.pwp5BulkSess
	label := m.pwp5BulkLabel
	m.pwp5Mu.Unlock()
	if s != nil && !s.Closed() {
		return s, label
	}
	return nil, ""
}

func (m *MuxManager) addRetiredSessionBytes(s *PWP5Session) {
	if m == nil || s == nil {
		return
	}
	tx, rx, _, _ := s.Stats()
	if tx > 0 {
		m.retiredBytesUp.Add(tx)
	}
	if rx > 0 {
		m.retiredBytesDown.Add(rx)
	}
}

func (m *MuxManager) closePWP5BulkSession() {
	if m == nil {
		return
	}
	m.pwp5Mu.Lock()
	sb := m.pwp5BulkSess
	m.pwp5BulkSess = nil
	m.pwp5BulkHydra = nil
	m.pwp5BulkLabel = ""
	m.pwp5BulkOriginHost = ""
	m.pwp5Mu.Unlock()
	if sb != nil {
		m.addRetiredSessionBytes(sb)
		_ = sb.Close()
	}
}

func (m *MuxManager) closePWP5Session() {
	if m == nil {
		return
	}
	m.pwp5Mu.Lock()
	s := m.pwp5Sess
	m.pwp5Sess = nil
	m.pwp5Hydra = nil
	m.pwp5Label = ""
	m.pwp5OriginHost = ""
	sb := m.pwp5BulkSess
	m.pwp5BulkSess = nil
	m.pwp5BulkHydra = nil
	m.pwp5BulkLabel = ""
	m.pwp5BulkOriginHost = ""
	aux := m.pwp5Aux
	m.pwp5Aux = nil
	draining := m.drainingPWP5
	m.drainingPWP5 = nil
	m.pwp5Mu.Unlock()
	if s != nil {
		m.addRetiredSessionBytes(s)
		_ = s.Close()
	}
	if sb != nil {
		m.addRetiredSessionBytes(sb)
		_ = sb.Close()
	}
	if aux != nil && aux.sess != nil {
		m.addRetiredSessionBytes(aux.sess)
		_ = aux.sess.Close()
	}
	for _, ds := range draining {
		if ds != nil {
			m.addRetiredSessionBytes(ds)
			_ = ds.Close()
		}
	}
}

func (m *MuxManager) retireDrainingSession(oldSess *PWP5Session, hardCut bool) {
	if m == nil || oldSess == nil {
		return
	}
	oldSess.MarkDraining()
	if hardCut || oldSess.ActiveStreamCount() == 0 {
		m.addRetiredSessionBytes(oldSess)
		_ = oldSess.Close()
		return
	}
	if m.isStopped() {
		m.addRetiredSessionBytes(oldSess)
		_ = oldSess.Close()
		return
	}
	m.pwp5Mu.Lock()
	if m.isStopped() {
		m.pwp5Mu.Unlock()
		m.addRetiredSessionBytes(oldSess)
		_ = oldSess.Close()
		return
	}
	m.drainingPWP5 = append(m.drainingPWP5, oldSess)
	m.pwp5Mu.Unlock()

	go func() {
		deadline := time.NewTimer(20 * time.Second)
		poll := time.NewTicker(250 * time.Millisecond)
		defer deadline.Stop()
		defer poll.Stop()
	waitLoop:
		for {
			if oldSess.ActiveStreamCount() == 0 || oldSess.Closed() {
				break
			}
			select {
			case <-m.stopCh:
				break waitLoop
			case <-oldSess.Done():
				break waitLoop
			case <-deadline.C:
				break waitLoop
			case <-poll.C:
			}
		}
		removed := false
		m.pwp5Mu.Lock()
		for i, cand := range m.drainingPWP5 {
			if cand == oldSess {
				m.drainingPWP5 = append(m.drainingPWP5[:i], m.drainingPWP5[i+1:]...)
				removed = true
				break
			}
		}
		m.pwp5Mu.Unlock()
		if removed {
			m.addRetiredSessionBytes(oldSess)
			_ = oldSess.Close()
		}
	}()
}

func (m *MuxManager) openPWP5StreamIfEnabled(ctx context.Context, role, targetHost string, targetPort int, initialData []byte, allowHydra16 bool) (net.Conn, string, error, bool) {
	return m.openPWP5StreamIfEnabledWithOpts(ctx, role, targetHost, targetPort, initialData, allowHydra16, pwp5DialOpts{})
}

func (m *MuxManager) openPWP5StreamIfEnabledWithOpts(ctx context.Context, role, targetHost string, targetPort int, initialData []byte, allowHydra16 bool, opts pwp5DialOpts) (net.Conn, string, error, bool) {
	m.mu.Lock()
	cfg := m.cfg
	override := m.dialNodeOverride
	m.mu.Unlock()
	if override != nil || !hasPWP5Configured(cfg) {
		return nil, "", nil, false
	}
	targetAddr := net.JoinHostPort(targetHost, strconv.Itoa(targetPort))
	isBulk := (strings.EqualFold(role, "media") || strings.EqualFold(role, "bulk")) &&
		!IsPWP5RealtimeTarget(targetAddr) &&
		!strings.HasSuffix(strings.ToLower(strings.TrimSpace(targetHost)), ".internal.pixel")
	sess, label, err := m.selectPWP5SessionForTarget(ctx, role, targetHost, allowHydra16, isBulk, opts)
	if err != nil || sess == nil {
		if errors.Is(err, ErrLicenseRejected) || errors.Is(err, ErrRegionUnavailable) {
			return nil, "", err, true
		}
		// Fall back cleanly to legacy PWP-4/PWP-3 servers when PWP-5 is unreachable.
		return nil, "", err, false
	}
	if isBulk {
		m.pwp5BulkLastUsedNano.Store(time.Now().UnixNano())
	}
	// 0-RTT idle pre-check: coalesce non-blocking Ping alongside SYN if reliable stream sat idle > 30s.
	if sess.IsReliableStream() {
		if _, _, lastRx, _ := sess.Stats(); !lastRx.IsZero() && time.Since(lastRx) > 30*time.Second {
			_ = sess.SendPing()
		}
	}

	var synData, remData []byte
	maxSynInit := PWP5MaxFramePayload - 512
	if sess.ActiveCarrierName() == "hydra-16" {
		maxSynInit = 2400
	}
	if len(initialData) <= maxSynInit {
		synData = initialData
	} else {
		synData = initialData[:maxSynInit]
		remData = initialData[maxSynInit:]
	}

	st, err := sess.OpenStream(ctx, targetAddr, synData)
	if err != nil {
		handledErr := errors.Is(err, ErrPWP5StreamReset) || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)
		if handledErr && !sess.Closed() && ctx.Err() != nil {
			return nil, label, err, true
		}
		if errors.Is(err, ErrPWP5StreamReset) {
			return nil, label, err, true
		}
		return nil, "", err, false
	}
	if len(remData) > 0 {
		if _, wErr := st.Write(remData); wErr != nil {
			_ = st.Close()
			return nil, "", wErr, false
		}
	}
	m.PublishXRayEvent(XRayEvent{
		Kind:    "stream",
		Carrier: sess.ActiveCarrierName(),
		Node:    label,
		Detail:  fmt.Sprintf("0-RTT PWP-5 stream %s (%dB init)", targetAddr, len(synData)),
	})
	return st, label, nil, true
}

func normalizeWireUUID(raw string) string {
	s := strings.TrimSpace(raw)
	if strings.EqualFold(s, "free") {
		return ""
	}
	return s
}

func filterNodesByRegion(candidates []NodeConfig, preferredRegion string) []NodeConfig {
	pref := strings.TrimSpace(preferredRegion)
	if pref == "" || strings.EqualFold(pref, "auto") {
		return candidates
	}
	out := make([]NodeConfig, 0, len(candidates))
	for _, n := range candidates {
		if regionTokenMatch(n.Region, n.Name, pref) {
			out = append(out, n)
		}
	}
	return out
}

func collectAvailableRegionCodes(cfg *EngineConfig) []string {
	if cfg == nil {
		return nil
	}
	seen := make(map[string]bool)
	var out []string
	add := func(r string) {
		up := strings.ToUpper(strings.TrimSpace(r))
		if up == "" || up == "AUTO" || seen[up] {
			return
		}
		seen[up] = true
		out = append(out, up)
	}
	for _, vt := range cfg.V5Transports {
		add(vt.Region)
	}
	for _, n := range cfg.Nodes {
		add(n.Region)
	}
	sort.Strings(out)
	return out
}

func orderV5TransportsByRegion(transports []V5TransportEntry, preferredRegion string) []V5TransportEntry {
	return orderV5TransportsByRegionStrict(transports, preferredRegion, false)
}

const (
	v5PhantomRTTCacheTTL     = 3 * time.Minute
	v5PhantomFailCacheTTL    = 30 * time.Second
	v5PhantomPreRaceTimeout  = 550 * time.Millisecond
	v5PhantomLossPenaltyStep = 1500 * time.Millisecond
)

type v5PhantomRTTEntry struct {
	rtt       time.Duration
	ok        bool
	lossy     bool
	succCount int
	expiresAt time.Time
}

var (
	v5PhantomProbeMu  sync.Mutex
	v5PhantomRTTMu    sync.Mutex
	v5PhantomRTTCache = make(map[string]v5PhantomRTTEntry)
)

func clearV5PhantomRTTCache() {
	v5PhantomRTTMu.Lock()
	v5PhantomRTTCache = make(map[string]v5PhantomRTTEntry)
	v5PhantomRTTMu.Unlock()
}

func invalidateV5PhantomRTTForHost(host string) {
	target := strings.TrimSpace(host)
	if target == "" {
		return
	}
	v5PhantomRTTMu.Lock()
	for ep := range v5PhantomRTTCache {
		h, _ := parseV5EndpointHostPort(ep)
		if strings.EqualFold(h, target) {
			delete(v5PhantomRTTCache, ep)
		}
	}
	v5PhantomRTTMu.Unlock()
}

func probeV5PhantomEndpointsRTT(endpoints []string) map[string]v5PhantomRTTEntry {
	return probeV5PhantomEndpointsRTTWithCtrl(endpoints, nil)
}

func probeV5PhantomEndpointsRTTWithCtrl(endpoints []string, dialCtrl func(string, string, syscall.RawConn) error) map[string]v5PhantomRTTEntry {
	now := time.Now()
	out := make(map[string]v5PhantomRTTEntry, len(endpoints))
	var toProbe []string

	v5PhantomRTTMu.Lock()
	for _, ep := range endpoints {
		if _, dup := out[ep]; dup {
			continue
		}
		if ent, ok := v5PhantomRTTCache[ep]; ok && now.Before(ent.expiresAt) {
			out[ep] = ent
			continue
		}
		out[ep] = v5PhantomRTTEntry{}
		toProbe = append(toProbe, ep)
	}
	v5PhantomRTTMu.Unlock()

	if len(toProbe) == 0 {
		return out
	}

	v5PhantomProbeMu.Lock()
	defer v5PhantomProbeMu.Unlock()

	now2 := time.Now()
	var toProbe2 []string
	v5PhantomRTTMu.Lock()
	for _, ep := range toProbe {
		if ent, ok := v5PhantomRTTCache[ep]; ok && now2.Before(ent.expiresAt) {
			out[ep] = ent
			continue
		}
		toProbe2 = append(toProbe2, ep)
	}
	v5PhantomRTTMu.Unlock()
	if len(toProbe2) == 0 {
		return out
	}

	sandbox := os.Getenv("PIXEL_TEST_LOCAL_SANDBOX") == "1"
	var pending []string
	for _, ep := range toProbe2 {
		if sandbox {
			host, _ := parseV5EndpointHostPort(ep)
			if !isLoopbackHost(host) {
				ent := v5PhantomRTTEntry{ok: false, lossy: true, expiresAt: now2.Add(v5PhantomFailCacheTTL)}
				out[ep] = ent
				continue
			}
		}
		pending = append(pending, ep)
	}
	if len(pending) == 0 {
		return out
	}

	probeCtx, cancel := context.WithTimeout(context.Background(), v5PhantomPreRaceTimeout)
	defer cancel()

	const synAttempts = 4
	const synStagger = 30 * time.Millisecond
	type dialOutcome struct {
		ep  string
		ok  bool
		rtt time.Duration
	}
	totalDials := len(pending) * synAttempts
	resCh := make(chan dialOutcome, totalDials)
	var wg sync.WaitGroup
	for _, ep := range pending {
		for attempt := 0; attempt < synAttempts; attempt++ {
			wg.Add(1)
			go func(target string, attemptIdx int) {
				defer wg.Done()
				if attemptIdx > 0 {
					timer := time.NewTimer(time.Duration(attemptIdx) * synStagger)
					select {
					case <-probeCtx.Done():
						timer.Stop()
						resCh <- dialOutcome{ep: target, ok: false}
						return
					case <-timer.C:
					}
				}
				d := &net.Dialer{Timeout: v5PhantomPreRaceTimeout, Control: dialCtrl}
				t0 := time.Now()
				conn, err := d.DialContext(probeCtx, "tcp", target)
				if err != nil {
					resCh <- dialOutcome{ep: target, ok: false}
					return
				}
				rtt := time.Since(t0)
				if rtt <= 0 {
					rtt = time.Nanosecond
				}
				_ = conn.Close()
				resCh <- dialOutcome{ep: target, ok: true, rtt: rtt}
			}(ep, attempt)
		}
	}
	doneCh := make(chan struct{})
	go func() {
		wg.Wait()
		close(doneCh)
	}()

	type epAgg struct {
		succCount int
		maxRTT    time.Duration
	}
	aggs := make(map[string]*epAgg, len(pending))
	for _, ep := range pending {
		aggs[ep] = &epAgg{}
	}
	recordOutcome := func(r dialOutcome) {
		a := aggs[r.ep]
		if a == nil || !r.ok {
			return
		}
		a.succCount++
		if r.rtt > a.maxRTT {
			a.maxRTT = r.rtt
		}
	}

	received := 0
waitLoop:
	for received < totalDials {
		select {
		case r := <-resCh:
			received++
			recordOutcome(r)
		case <-doneCh:
			break waitLoop
		case <-probeCtx.Done():
			break waitLoop
		}
	}
drainLoop:
	for {
		select {
		case r := <-resCh:
			recordOutcome(r)
		default:
			break drainLoop
		}
	}

	nowDone := time.Now()
	v5PhantomRTTMu.Lock()
	for _, ep := range pending {
		a := aggs[ep]
		var ent v5PhantomRTTEntry
		switch {
		case a != nil && a.succCount >= synAttempts:
			ent = v5PhantomRTTEntry{
				rtt:       a.maxRTT,
				ok:        true,
				lossy:     false,
				succCount: a.succCount,
				expiresAt: nowDone.Add(v5PhantomRTTCacheTTL),
			}
		case a != nil && a.succCount > 0:
			losses := synAttempts - a.succCount
			ent = v5PhantomRTTEntry{
				rtt:       a.maxRTT + time.Duration(losses)*v5PhantomLossPenaltyStep,
				ok:        true,
				lossy:     true,
				succCount: a.succCount,
				expiresAt: nowDone.Add(v5PhantomFailCacheTTL),
			}
		default:
			ent = v5PhantomRTTEntry{
				ok:        false,
				lossy:     true,
				succCount: 0,
				expiresAt: nowDone.Add(v5PhantomFailCacheTTL),
			}
		}
		out[ep] = ent
		v5PhantomRTTCache[ep] = ent
	}
	v5PhantomRTTMu.Unlock()
	return out
}

func orderV5TransportsByRegionStrict(transports []V5TransportEntry, preferredRegion string, failClosed bool) []V5TransportEntry {
	return orderV5TransportsByRegionStrictWithCtrl(transports, preferredRegion, failClosed, nil)
}

func orderV5TransportsByRegionStrictWithCtrl(transports []V5TransportEntry, preferredRegion string, failClosed bool, dialCtrl func(string, string, syscall.RawConn) error) []V5TransportEntry {
	ordered, _ := orderV5TransportsByRegionWithRTT(transports, preferredRegion, failClosed, dialCtrl)
	return ordered
}

func orderV5TransportsByRegionWithRTT(transports []V5TransportEntry, preferredRegion string, failClosed bool, dialCtrl func(string, string, syscall.RawConn) error) ([]V5TransportEntry, map[string]v5PhantomRTTEntry) {
	pref := strings.TrimSpace(preferredRegion)
	if pref == "" || strings.EqualFold(pref, "auto") {
		var phantomSlots []int
		var endpoints []string
		for i, vt := range transports {
			ep := strings.TrimSpace(vt.Endpoint)
			if isPhantomTLSCarrier(vt.Carrier) && ep != "" {
				phantomSlots = append(phantomSlots, i)
				endpoints = append(endpoints, ep)
			}
		}
		if len(phantomSlots) < 2 {
			return transports, nil
		}
		rtts := probeV5PhantomEndpointsRTTWithCtrl(endpoints, dialCtrl)
		type rankedPhantom struct {
			vt  V5TransportEntry
			res v5PhantomRTTEntry
		}
		ranked := make([]rankedPhantom, len(phantomSlots))
		for k, slot := range phantomSlots {
			ep := strings.TrimSpace(transports[slot].Endpoint)
			ranked[k] = rankedPhantom{
				vt:  transports[slot],
				res: rtts[ep],
			}
		}
		sort.SliceStable(ranked, func(i, j int) bool {
			ri, rj := ranked[i].res, ranked[j].res
			if ri.ok != rj.ok {
				return ri.ok
			}
			if ri.lossy != rj.lossy {
				return !ri.lossy
			}
			if ri.succCount > 0 && rj.succCount > 0 && ri.succCount != rj.succCount {
				return ri.succCount > rj.succCount
			}
			if ri.ok && rj.ok && ri.rtt != rj.rtt {
				return ri.rtt < rj.rtt
			}
			return false
		})
		out := append([]V5TransportEntry(nil), transports...)
		for k, slot := range phantomSlots {
			out[slot] = ranked[k].vt
		}
		return out, rtts
	}
	matched := make([]V5TransportEntry, 0, len(transports))
	rest := make([]V5TransportEntry, 0, len(transports))
	for _, vt := range transports {
		if regionTokenMatch(vt.Region, vt.ID, pref) {
			matched = append(matched, vt)
		} else {
			rest = append(rest, vt)
		}
	}
	if failClosed {
		return matched, nil
	}
	return append(matched, rest...), nil
}

func orderHydra16Candidates(candidates []NodeConfig) []NodeConfig {
	return orderHydra16CandidatesForRegion(candidates, "")
}

func orderHydra16CandidatesForRegion(candidates []NodeConfig, preferredRegion string) []NodeConfig {
	return orderHydra16CandidatesForRegionStrict(candidates, preferredRegion, false)
}

func orderHydra16CandidatesForRegionStrict(candidates []NodeConfig, preferredRegion string, failClosed bool) []NodeConfig {
	pref := strings.TrimSpace(preferredRegion)
	hasPref := pref != "" && !strings.EqualFold(pref, "auto")
	if len(candidates) <= 1 && (!failClosed || !hasPref) {
		return candidates
	}
	regWithPath := make([]NodeConfig, 0, len(candidates))
	regFallback := make([]NodeConfig, 0, len(candidates))
	withPath := make([]NodeConfig, 0, len(candidates))
	fallback := make([]NodeConfig, 0, len(candidates))
	for _, n := range candidates {
		isReg := hasPref && regionTokenMatch(n.Region, n.Name, pref)
		hasPath := strings.TrimSpace(n.Hydra16) != ""
		switch {
		case isReg && hasPath:
			regWithPath = append(regWithPath, n)
		case isReg && n.PWP5:
			regFallback = append(regFallback, n)
		case failClosed && hasPref:
			continue
		case hasPath:
			withPath = append(withPath, n)
		case n.PWP5:
			fallback = append(fallback, n)
		}
	}
	out := make([]NodeConfig, 0, len(regWithPath)+len(regFallback)+len(withPath)+len(fallback))
	out = append(out, regWithPath...)
	out = append(out, regFallback...)
	if !failClosed || !hasPref {
		out = append(out, withPath...)
		out = append(out, fallback...)
	}
	return out
}

func (m *MuxManager) getOrConnectPWP5Session(ctx context.Context, role string) (*PWP5Session, string, error) {
	return m.getOrConnectPWP5SessionWithMode(ctx, role, true)
}

func resolvePWP5EdgeSecret(cfg *EngineConfig) string {
	if cfg == nil {
		return ""
	}
	if cfg.ActiveNode.Secret != "" {
		return cfg.ActiveNode.Secret
	}
	for _, n := range cfg.Nodes {
		if n.Secret != "" && !n.Emergency {
			return n.Secret
		}
	}
	for _, n := range cfg.Nodes {
		if n.Secret != "" {
			return n.Secret
		}
	}
	return ""
}

func resolveV5EdgeSecret(vt V5TransportEntry, fallback string) string {
	if s := strings.TrimSpace(vt.Secret); s != "" {
		return s
	}
	return fallback
}

func hasNonEmergencyV5OrNodes(v5 []V5TransportEntry, nodes []NodeConfig) bool {
	for _, vt := range v5 {
		if !vt.Emergency && strings.TrimSpace(vt.Endpoint) != "" {
			return true
		}
	}
	for _, n := range nodes {
		if !n.Emergency && strings.TrimSpace(n.Host) != "" {
			return true
		}
	}
	return false
}

func hasEmergencyFallbackConfigured(cfg *EngineConfig) bool {
	if cfg == nil {
		return false
	}
	for _, vt := range cfg.V5Transports {
		if vt.Emergency && strings.TrimSpace(vt.Endpoint) != "" {
			return true
		}
	}
	for _, n := range cfg.Nodes {
		if n.Emergency && strings.TrimSpace(n.Host) != "" {
			return true
		}
	}
	return false
}

func filterEmergencyV5(v5 []V5TransportEntry, emergencyOnly bool) []V5TransportEntry {
	out := make([]V5TransportEntry, 0, len(v5))
	for _, vt := range v5 {
		if vt.Emergency == emergencyOnly {
			out = append(out, vt)
		}
	}
	return out
}

func filterEmergencyNodes(nodes []NodeConfig, emergencyOnly bool) []NodeConfig {
	out := make([]NodeConfig, 0, len(nodes))
	for _, n := range nodes {
		if n.Emergency == emergencyOnly {
			out = append(out, n)
		}
	}
	return out
}

func isEmergencyOriginHost(cfg *EngineConfig, originHost string) bool {
	h := strings.TrimSpace(originHost)
	if cfg == nil || h == "" {
		return false
	}
	for _, vt := range cfg.V5Transports {
		if !vt.Emergency {
			continue
		}
		vtHost, _ := parseV5EndpointHostPort(vt.Endpoint)
		if strings.EqualFold(vtHost, h) {
			return true
		}
	}
	for _, n := range cfg.Nodes {
		if n.Emergency && strings.EqualFold(strings.TrimSpace(n.Host), h) {
			return true
		}
	}
	return false
}

const (
	phantomNegCacheTTL              = 10 * time.Minute
	phantomTransientNegTTL          = 90 * time.Second
	phantomTransientWindow          = 5 * time.Minute
	phantomTransientDebounce        = 10 * time.Second
	phantomHostDegradedTTL          = 5 * time.Minute
	phantomHostDegradedEscalatedTTL = 15 * time.Minute
	phantomHostDegradedWindow       = 30 * time.Minute
)

func phantomNegKey(netFP, vtID string) string {
	return strings.TrimSpace(netFP) + "|" + strings.TrimSpace(vtID)
}

func (m *MuxManager) isPhantomNegCached(netFP, vtID string) bool {
	if m == nil || strings.TrimSpace(vtID) == "" {
		return false
	}
	key := phantomNegKey(netFP, vtID)
	now := time.Now()
	m.phantomNegMu.Lock()
	defer m.phantomNegMu.Unlock()
	if m.phantomNegCache == nil {
		return false
	}
	until, ok := m.phantomNegCache[key]
	if !ok {
		return false
	}
	if !now.Before(until) {
		delete(m.phantomNegCache, key)
		return false
	}
	return true
}

func (m *MuxManager) recordPhantomNegCache(netFP, vtID string) {
	if m == nil || strings.TrimSpace(vtID) == "" {
		return
	}
	key := phantomNegKey(netFP, vtID)
	m.phantomNegMu.Lock()
	if m.phantomNegCache == nil {
		m.phantomNegCache = make(map[string]time.Time)
	}
	m.phantomNegCache[key] = time.Now().Add(phantomNegCacheTTL)
	m.phantomNegMu.Unlock()
}

func (m *MuxManager) recordPhantomNegCacheUntil(netFP, vtID string, until time.Time) {
	if m == nil || strings.TrimSpace(vtID) == "" || !until.After(time.Now()) {
		return
	}
	key := phantomNegKey(netFP, vtID)
	m.phantomNegMu.Lock()
	if m.phantomNegCache == nil {
		m.phantomNegCache = make(map[string]time.Time)
	}
	if cur, ok := m.phantomNegCache[key]; !ok || until.After(cur) {
		m.phantomNegCache[key] = until
	}
	m.phantomNegMu.Unlock()
}

// recordPhantomFailure applies immediate 10m+disk ban on genuine 16KB freezes and
// graduated 90s->10m backoff on transient donor/dial timeouts.
func (m *MuxManager) recordPhantomFailure(netFP, vtID string, err error) {
	if m == nil || strings.TrimSpace(vtID) == "" {
		return
	}
	if m.stopCtx != nil && m.stopCtx.Err() != nil {
		return
	}
	if errors.Is(err, context.Canceled) {
		return
	}
	if errors.Is(err, ErrTSPUFreeze16KB) {
		m.recordPhantomNegCache(netFP, vtID)
		if m.netProfiles != nil {
			m.netProfiles.RecordPhantomNeg(netFP, vtID, phantomNegCacheTTL)
		}
		return
	}
	key := phantomNegKey(netFP, vtID)
	now := time.Now()
	escalate := false
	m.phantomNegMu.Lock()
	if m.phantomNegCache != nil {
		if cur, ok := m.phantomNegCache[key]; ok && now.Before(cur) {
			m.phantomNegMu.Unlock()
			return
		}
	}
	if m.phantomTransientFails == nil {
		m.phantomTransientFails = make(map[string]phantomFailTrack)
	}
	ft := m.phantomTransientFails[key]
	if !ft.lastAt.IsZero() && now.Sub(ft.lastAt) < phantomTransientDebounce {
		m.phantomNegMu.Unlock()
		return
	}
	if ft.lastAt.IsZero() || now.Sub(ft.lastAt) > phantomTransientWindow {
		ft.count = 1
	} else {
		ft.count++
	}
	ft.lastAt = now
	m.phantomTransientFails[key] = ft
	if m.phantomNegCache == nil {
		m.phantomNegCache = make(map[string]time.Time)
	}
	if ft.count >= 2 {
		escalate = true
		m.phantomNegCache[key] = now.Add(phantomNegCacheTTL)
	} else {
		m.phantomNegCache[key] = now.Add(phantomTransientNegTTL)
	}
	m.phantomNegMu.Unlock()

	if escalate && m.netProfiles != nil {
		m.netProfiles.RecordPhantomNeg(netFP, vtID, phantomNegCacheTTL)
	}
}

func (m *MuxManager) recordPhantomSuccess(netFP, vtID string) {
	if m == nil || strings.TrimSpace(vtID) == "" {
		return
	}
	key := phantomNegKey(netFP, vtID)
	m.phantomNegMu.Lock()
	if m.phantomTransientFails != nil {
		delete(m.phantomTransientFails, key)
	}
	if m.phantomNegCache != nil {
		delete(m.phantomNegCache, key)
	}
	m.phantomNegMu.Unlock()
}

func (m *MuxManager) recordPhantomHostDegradedUntil(host string, until time.Time) {
	h := strings.ToLower(strings.TrimSpace(host))
	if m == nil || h == "" || strings.HasPrefix(h, "ws.") || !until.After(time.Now()) {
		return
	}
	m.phantomNegMu.Lock()
	if m.phantomDegradedHosts == nil {
		m.phantomDegradedHosts = make(map[string]time.Time)
	}
	if cur, ok := m.phantomDegradedHosts[h]; !ok || until.After(cur) {
		m.phantomDegradedHosts[h] = until
	}
	m.phantomNegMu.Unlock()
}

func (m *MuxManager) markPhantomHostDegraded(host string, ttl time.Duration) {
	h := strings.ToLower(strings.TrimSpace(host))
	if m == nil || h == "" || strings.HasPrefix(h, "ws.") || ttl <= 0 {
		return
	}
	now := time.Now()
	appliedTTL := ttl
	m.phantomNegMu.Lock()
	if m.phantomDegradedHosts == nil {
		m.phantomDegradedHosts = make(map[string]time.Time)
	}
	if cur, ok := m.phantomDegradedHosts[h]; ok && now.Before(cur) {
		candUntil := now.Add(ttl)
		if candUntil.After(cur) {
			m.phantomDegradedHosts[h] = candUntil
			cur = candUntil
		}
		appliedTTL = cur.Sub(now)
	} else {
		if m.phantomDegradeHistory == nil {
			m.phantomDegradeHistory = make(map[string]phantomFailTrack)
		}
		ft := m.phantomDegradeHistory[h]
		if ft.lastAt.IsZero() || now.Sub(ft.lastAt) > phantomHostDegradedWindow {
			ft.count = 1
		} else {
			ft.count++
		}
		ft.lastAt = now
		m.phantomDegradeHistory[h] = ft
		if ft.count >= 2 && appliedTTL < phantomHostDegradedEscalatedTTL {
			appliedTTL = phantomHostDegradedEscalatedTTL
		}
		m.phantomDegradedHosts[h] = now.Add(appliedTTL)
	}
	m.phantomNegMu.Unlock()
	invalidateV5PhantomRTTForHost(h)
	if m.netProfiles != nil && (m.stopCtx == nil || m.stopCtx.Err() == nil) {
		m.netProfiles.RecordDegradedHost(m.currentNetFingerprint(), h, appliedTTL)
	}
}

func (m *MuxManager) hydrateNetProfileHints(netFP string) *bool {
	if m == nil || m.netProfiles == nil {
		return nil
	}
	ent, ok := m.netProfiles.Get(netFP)
	if !ok {
		return nil
	}
	now := time.Now()
	nowUnix := now.Unix()
	for epID, untilUnix := range ent.PhantomNegUntil {
		if untilUnix > nowUnix {
			m.recordPhantomNegCacheUntil(netFP, epID, time.Unix(untilUnix, 0))
		}
	}
	for host, untilUnix := range ent.DegradedHosts {
		if untilUnix > nowUnix {
			m.recordPhantomHostDegradedUntil(host, time.Unix(untilUnix, 0))
		}
	}
	return ent.PQSupported
}

func (m *MuxManager) isPhantomHostDegraded(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	if m == nil || h == "" {
		return false
	}
	now := time.Now()
	m.phantomNegMu.Lock()
	defer m.phantomNegMu.Unlock()
	if m.phantomDegradedHosts == nil {
		return false
	}
	until, ok := m.phantomDegradedHosts[h]
	if !ok {
		return false
	}
	if !now.Before(until) {
		delete(m.phantomDegradedHosts, h)
		return false
	}
	return true
}

func (m *MuxManager) clearPhantomNegCache(includeDegraded bool) {
	if m == nil {
		return
	}
	m.phantomNegMu.Lock()
	m.phantomNegCache = make(map[string]time.Time)
	m.phantomTransientFails = make(map[string]phantomFailTrack)
	if includeDegraded {
		m.phantomDegradedHosts = make(map[string]time.Time)
		m.phantomDegradeHistory = make(map[string]phantomFailTrack)
	}
	m.phantomNegMu.Unlock()
}

func (m *MuxManager) activePhantomNegCachedIDs(netFP string) []string {
	if m == nil {
		return []string{}
	}
	prefix := strings.TrimSpace(netFP) + "|"
	now := time.Now()
	m.phantomNegMu.Lock()
	defer m.phantomNegMu.Unlock()
	out := make([]string, 0)
	for k, until := range m.phantomNegCache {
		if !now.Before(until) {
			delete(m.phantomNegCache, k)
			continue
		}
		if strings.HasPrefix(k, prefix) {
			if id := strings.TrimPrefix(k, prefix); id != "" {
				out = append(out, id)
			}
		}
	}
	sort.Strings(out)
	return out
}

const probe36KBPost10KStallWindow = 1200 * time.Millisecond

func probePWP5Session36KB(ctx context.Context, sess *PWP5Session, timeout time.Duration) error {
	if sess == nil || sess.Closed() {
		return io.ErrClosedPipe
	}
	if timeout <= 0 {
		timeout = 3000 * time.Millisecond
	}
	pCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	st, err := sess.OpenStream(pCtx, "probe.internal.pixel:36", nil)
	if err != nil {
		return fmt.Errorf("pwp5 36kb probe open: %w", err)
	}
	defer st.Close()
	stopAbort := context.AfterFunc(pCtx, func() { _ = st.Close() })
	defer stopAbort()

	overallDL := time.Now().Add(timeout)
	if cdl, ok := pCtx.Deadline(); ok && cdl.Before(overallDL) {
		overallDL = cdl
	}

	const wantBytes = 36 * 1024
	const fastStallThreshold = 10 * 1024
	buf := make([]byte, 4096)
	var n int64
	var rerr error
	for n < wantBytes {
		dl := overallDL
		// Once >=10KB arrived cleanly, a healthy server streams the remaining 26KB within ~1-2 RTTs.
		// Tighten the read deadline to 1200ms so a 16KB TSPU freeze triggers immediate failover.
		if n >= fastStallThreshold {
			stallDL := time.Now().Add(probe36KBPost10KStallWindow)
			if stallDL.Before(dl) {
				dl = stallDL
			}
		}
		_ = st.SetDeadline(dl)
		readN, err := st.Read(buf)
		if readN > 0 {
			n += int64(readN)
		}
		if err != nil {
			rerr = err
			break
		}
	}
	if n >= wantBytes {
		return nil
	}
	// Only classify genuine mid-stream stalls (partial bytes received before cutoff) as ErrTSPUFreeze16KB.
	if n > 0 && ctx.Err() == nil {
		if rerr != nil {
			return fmt.Errorf("%w: read %d/36864: %v", ErrTSPUFreeze16KB, n, rerr)
		}
		return fmt.Errorf("%w: short read %d/36864", ErrTSPUFreeze16KB, n)
	}
	if rerr != nil {
		return fmt.Errorf("pwp5 36kb probe failed (read %d/36864): %w", n, rerr)
	}
	return fmt.Errorf("pwp5 36kb probe failed: short read %d/36864", n)
}

func (m *MuxManager) resolveNodeHostIPs(ctx context.Context, host string) []string {
	trimmed := strings.TrimSpace(host)
	if trimmed == "" {
		return nil
	}
	if net.ParseIP(trimmed) != nil {
		return []string{trimmed}
	}
	if ctx != nil && ctx.Err() != nil {
		return nil
	}
	if m != nil && m.resolver != nil {
		rCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		ips, err := m.resolver.LookupHost(rCtx, trimmed)
		cancel()
		if err == nil && len(ips) > 0 {
			out := make([]string, 0, len(ips))
			for _, ip := range ips {
				if ip != nil {
					out = append(out, ip.String())
				}
			}
			if len(out) > 0 {
				return out
			}
		}
		// Never leak unresolvable managed cluster domains (e.g. legacy node.pixelstore.space)
		// into blocked/slow OS DNS when DoH lookup explicitly failed.
		if isClusterHost(trimmed) {
			return nil
		}
	}
	return []string{trimmed}
}

func filterCandidateIPs(ips []string, excludeOrigin string, isDegraded func(string) bool) []string {
	excl := strings.ToLower(strings.TrimSpace(excludeOrigin))
	out := make([]string, 0, len(ips))
	for _, raw := range ips {
		ip := strings.TrimSpace(raw)
		if ip == "" {
			continue
		}
		if excl != "" && strings.EqualFold(ip, excl) {
			continue
		}
		if isDegraded != nil && isDegraded(ip) {
			continue
		}
		out = append(out, ip)
	}
	return out
}

func (m *MuxManager) filterDialIPs(ips []string, excludeOrigin string, skipDegraded bool) []string {
	var degFn func(string) bool
	if skipDegraded && m != nil {
		degFn = m.isPhantomHostDegraded
	}
	return filterCandidateIPs(ips, excludeOrigin, degFn)
}

func (m *MuxManager) filterHydraAnycastAddrs(addrs []string, excludeOrigin string, skipDegraded bool) []string {
	excl := strings.ToLower(strings.TrimSpace(excludeOrigin))
	out := make([]string, 0, len(addrs))
	for _, a := range addrs {
		h := hostOnlyWithoutPort(a)
		if h == "" {
			continue
		}
		if excl != "" && strings.EqualFold(h, excl) {
			continue
		}
		if skipDegraded && m != nil && m.isPhantomHostDegraded(h) {
			continue
		}
		out = append(out, a)
	}
	return out
}

func nodeEffectivePins(n NodeConfig, cfg *EngineConfig) []string {
	if len(n.Pins) > 0 {
		return append([]string(nil), n.Pins...)
	}
	if cfg != nil && len(cfg.PinnedSPKI) > 0 {
		return append([]string(nil), cfg.PinnedSPKI...)
	}
	return nil
}

func nodeEffectiveSNI(n NodeConfig, fallback string) string {
	sni := strings.TrimSpace(n.SNI)
	if sni == "" {
		sni = strings.TrimSpace(fallback)
	}
	return sni
}

func nodeEffectiveSecret(n NodeConfig, fallback string) string {
	if sec := strings.TrimSpace(n.Secret); sec != "" {
		return sec
	}
	return fallback
}

func nodeRequirePin(n NodeConfig, pins []string, rootCAs *x509.CertPool, insecure bool, isWS bool) bool {
	if len(pins) == 0 || insecure || rootCAs != nil {
		return false
	}
	isDomain := net.ParseIP(strings.TrimSpace(n.Host)) == nil
	return !isDomain && !isWS
}

func (m *MuxManager) buildHydra16NodeParams(ctx context.Context, n NodeConfig, edgeSecret string, cfg *EngineConfig, rootCAs *x509.CertPool, insecure bool) (syncPath, sni, sec string, anycast []string, requirePin bool, port int) {
	syncPath = strings.TrimSpace(n.Hydra16)
	if syncPath == "" {
		syncPath = Hydra16DefaultPath
	}
	port = n.Port
	if port <= 0 {
		port = 443
	}
	if !isClusterHost(n.Host) && net.ParseIP(n.Host) != nil {
		anycast = []string{net.JoinHostPort(n.Host, strconv.Itoa(port))}
	} else if isWSHost(n) {
		anycast = Hydra16AnycastPool()
	} else {
		hosts := m.resolveNodeHostIPs(ctx, n.Host)
		for _, h := range hosts {
			anycast = append(anycast, net.JoinHostPort(h, strconv.Itoa(port)))
		}
		if len(anycast) == 0 {
			anycast = []string{net.JoinHostPort(n.Host, strconv.Itoa(port))}
		}
	}
	sni = nodeEffectiveSNI(n, n.Host)
	sec = nodeEffectiveSecret(n, edgeSecret)
	pins := nodeEffectivePins(n, cfg)
	requirePin = nodeRequirePin(n, pins, rootCAs, insecure, isWSHost(n))
	return
}

// buildHydra16V5Params derives CDN-agnostic Hydra-16 dial parameters strictly from a PTM3 v5_transports entry
// without assuming Cloudflare Anycast IPs or ws.pixelstore.space.
func (m *MuxManager) buildHydra16V5Params(
	ctx context.Context,
	vt V5TransportEntry,
	edgeSecret string,
	cfg *EngineConfig,
	rootCAs *x509.CertPool,
	insecure bool,
) (syncPath, sni, hostHeader, sec string, anycast, pins []string, requirePin bool, staticPub [32]byte, port int) {
	epHost, epPort := parseV5EndpointHostPort(vt.Endpoint)
	port = epPort
	if port <= 0 {
		port = 443
	}
	portStr := strconv.Itoa(port)

	syncPath = strings.TrimSpace(vt.SyncPath)
	if syncPath == "" {
		syncPath = Hydra16DefaultPath
	}
	hostHeader = strings.TrimSpace(vt.CDNHost)
	if hostHeader == "" {
		hostHeader = strings.TrimSpace(vt.SNI)
	}
	if hostHeader == "" {
		hostHeader = epHost
	}
	sni = strings.TrimSpace(vt.SNI)
	if sni == "" {
		sni = hostHeader
	}
	if sni == "" || net.ParseIP(strings.Trim(sni, "[]")) != nil {
		sni = DefaultSNI
	}
	sec = resolveV5EdgeSecret(vt, edgeSecret)
	staticPub = decodeBase64Key32(vt.Pub)

	seenAddr := make(map[string]struct{}, len(vt.AnycastIPs)+2)
	addAddr := func(raw string) {
		a := strings.TrimSpace(raw)
		if a == "" {
			return
		}
		if _, _, err := net.SplitHostPort(a); err != nil {
			a = net.JoinHostPort(strings.Trim(a, "[]"), portStr)
		}
		if _, ok := seenAddr[a]; !ok {
			seenAddr[a] = struct{}{}
			anycast = append(anycast, a)
		}
	}
	for _, rawIP := range vt.AnycastIPs {
		addAddr(rawIP)
	}
	if len(anycast) == 0 && epHost != "" {
		if net.ParseIP(epHost) != nil {
			addAddr(net.JoinHostPort(epHost, portStr))
		} else {
			for _, h := range m.resolveNodeHostIPs(ctx, epHost) {
				addAddr(net.JoinHostPort(h, portStr))
			}
			if len(anycast) == 0 {
				addAddr(net.JoinHostPort(epHost, portStr))
			}
		}
	}

	if len(vt.Pins) > 0 {
		pins = append([]string(nil), vt.Pins...)
	} else if cfg != nil && len(cfg.PinnedSPKI) > 0 {
		pins = append([]string(nil), cfg.PinnedSPKI...)
	}
	isDomain := epHost != "" && net.ParseIP(epHost) == nil
	isCDN := strings.TrimSpace(vt.CDNProvider) != "" || strings.TrimSpace(vt.CDNHost) != "" || len(vt.AnycastIPs) > 1
	requirePin = len(pins) > 0 && !insecure && rootCAs == nil && !isDomain && !isCDN
	return
}

func (m *MuxManager) buildHydra16CanaryFn(n NodeConfig, port int, sni, utlsProf, uuid, hwid string, insecure bool, pins []string, rootCAs *x509.CertPool, anycast []string, isBulk bool) func(context.Context) error {
	if insecure || rootCAs != nil || !n.Mux {
		return nil
	}
	probeNode := n
	probeSNI := sni
	probePort := port
	probeUTLS := utlsProf
	probePins := append([]string(nil), pins...)
	probeAnycast := append([]string(nil), anycast...)
	probeIsBulk := isBulk

	if !isWSHost(n) {
		return func(pCtx context.Context) error {
			m.mu.Lock()
			cfg := m.cfg
			probeOverride := m.directMux36KBProbeOverride
			m.mu.Unlock()
			edgeSecret := resolvePWP5EdgeSecret(cfg)
			sec := nodeEffectiveSecret(probeNode, edgeSecret)
			if sec == "" {
				return errors.New("no edge secret for direct hydra16 canary")
			}
			targetAddr := ""
			if len(probeAnycast) > 0 {
				targetAddr = strings.TrimSpace(probeAnycast[0])
			}
			if targetAddr == "" && strings.TrimSpace(probeNode.Host) != "" {
				p := probePort
				if p <= 0 {
					p = 443
				}
				targetAddr = net.JoinHostPort(strings.TrimSpace(probeNode.Host), strconv.Itoa(p))
			}
			if targetAddr == "" {
				return errors.New("no direct target addr for hydra16 canary")
			}
			dpiProf := DPIProfileStandardSplit
			if cfg != nil {
				dpiProf = DPIProfile(cfg.V2.DPIProfile)
			}
			extDesync := DetectExternalPacketDesyncTool() != ""
			dialCtrl := m.getDialControl()
			requirePin := nodeRequirePin(probeNode, probePins, rootCAs, insecure, false)

			probeFn := probePWP5DirectMux36KB
			if probeOverride != nil {
				probeFn = probeOverride
			}
			perr := probeFn(
				pCtx, targetAddr, probeSNI, probeUTLS, sec, uuid, hwid,
				dpiProf, probeNode.Frag && !extDesync,
				probePins, requirePin, rootCAs, insecure, dialCtrl,
			)
			if perr == nil {
				m.PublishXRayEvent(XRayEvent{
					Kind:      "canary",
					Carrier:   "hydra-16",
					Node:      probeNode.Name,
					Unclamped: true,
					Detail:    fmt.Sprintf("36KB canary clean on %s; upgrading Hydra-16 to pooled stream mode", targetAddr),
				})
				return nil
			}
			return perr
		}
	}
	return func(pCtx context.Context) error {
		var probeIP string
		m.pwp5Mu.Lock()
		h := m.pwp5Hydra
		if probeIsBulk {
			h = m.pwp5BulkHydra
		}
		m.pwp5Mu.Unlock()
		if h != nil {
			probeIP = hostOnlyWithoutPort(h.Stats().ActiveAnycastIP)
		}
		if probeIP == "" && len(probeAnycast) > 0 {
			probeIP = hostOnlyWithoutPort(probeAnycast[0])
		}
		if probeIP == "" {
			return errors.New("no anycast ip for canary probe")
		}
		m.mu.Lock()
		cfg := m.cfg
		m.mu.Unlock()
		dpiProf := DPIProfileStandardSplit
		if cfg != nil {
			dpiProf = DPIProfile(cfg.V2.DPIProfile)
		}
		tgt := wsDialTarget{
			ip:          probeIP,
			port:        probePort,
			sni:         probeSNI,
			utlsProfile: probeUTLS,
			dpiProfile:  dpiProf,
			enableSplit: probeNode.Frag,
			label:       "hydra16-canary",
		}
		s, _, perr := m.dialSingleWSTarget(pCtx, probeNode, tgt, uuid, hwid, insecure, probePins, rootCAs, func(cs *ClientMuxSession) error {
			return cs.RunAntiFreezeProbe(2200 * time.Millisecond)
		})
		if s != nil {
			_ = s.Close()
		}
		if perr == nil {
			m.PublishXRayEvent(XRayEvent{
				Kind:      "canary",
				Carrier:   "hydra-16",
				Node:      probeNode.Name,
				Unclamped: true,
				Detail:    fmt.Sprintf("36KB canary clean on %s; upgrading Hydra-16 to pooled stream mode", probeIP),
			})
		}
		return perr
	}
}

func (m *MuxManager) getOrConnectPWP5SessionWithMode(ctx context.Context, role string, allowHydra16 bool) (*PWP5Session, string, error) {
	return m.getOrConnectPWP5SessionForSlot(ctx, role, allowHydra16, false)
}

func (m *MuxManager) getOrConnectPWP5SessionForSlot(ctx context.Context, role string, allowHydra16 bool, isBulk bool) (*PWP5Session, string, error) {
	return m.getOrConnectPWP5SessionForSlotWithOpts(ctx, role, allowHydra16, isBulk, pwp5DialOpts{})
}

func (m *MuxManager) getOrConnectPWP5SessionForSlotWithOpts(ctx context.Context, role string, allowHydra16 bool, isBulk bool, opts pwp5DialOpts) (*PWP5Session, string, error) {
	activeSlot := func() (*PWP5Session, string) {
		if isBulk {
			return m.ActivePWP5BulkSession()
		}
		return m.ActivePWP5Session()
	}
	if s, label := activeSlot(); s != nil {
		return s, label, nil
	}

	if isBulk {
		m.pwp5BulkDialMu.Lock()
		defer m.pwp5BulkDialMu.Unlock()
	} else {
		m.pwp5DialMu.Lock()
		defer m.pwp5DialMu.Unlock()
	}

	if s, label := activeSlot(); s != nil {
		return s, label, nil
	}

	p5, hydra, label, originHost, carrierName, err := m.dialFreshPWP5SessionForSlotWithOpts(ctx, role, allowHydra16, isBulk, opts)
	if err != nil {
		return nil, "", err
	}
	if m.isStopped() {
		_ = p5.Close()
		return nil, "", errors.New("mux manager closed")
	}

	m.pwp5Mu.Lock()
	if isBulk {
		m.pwp5BulkSess = p5
		m.pwp5BulkHydra = hydra
		m.pwp5BulkLabel = label
		m.pwp5BulkOriginHost = originHost
		m.pwp5BulkLastUsedNano.Store(time.Now().UnixNano())
	} else {
		m.pwp5Sess = p5
		m.pwp5Hydra = hydra
		m.pwp5Label = label
		m.pwp5OriginHost = originHost
	}
	m.pwp5Mu.Unlock()

	if p5.Closed() {
		if !m.isStopped() {
			go m.migratePWP5SessionForSlot(p5, nil, role, isBulk, errors.New("pwp5 session closed during pre-publish"))
		}
		return nil, "", errors.New("pwp5 session closed during connect")
	}

	if !isBulk {
		m.mu.Lock()
		m.activeProto = "PWP-5/" + carrierName
		m.lastConnectErr = ""
		cfgSnap := m.cfg
		m.mu.Unlock()
		if m.selector != nil {
			m.selector.NotifyConnected("ai", nodeForPWP5Origin(cfgSnap, originHost, label))
			m.triggerInitialAIPulseAsync(p5, originHost, label, cfgSnap)
		}
	}

	slotName := "ai"
	if isBulk {
		slotName = "bulk"
	}
	m.PublishXRayEvent(XRayEvent{
		Kind:    "carrier",
		Carrier: carrierName,
		Node:    label,
		Detail:  fmt.Sprintf("PWP-5 1-RTT (%s) connected via %s (session=%x)", slotName, carrierName, p5.SessionID()),
	})
	return p5, label, nil
}

type pwp5DialOpts struct {
	excludeOriginHost  string
	excludeOriginHosts []string
	skipDegraded       bool
	emergencyOnly      bool
	forProvider        AIProvider
	isAux              bool
}

func (o pwp5DialOpts) isExcludedHost(host string) bool {
	h := strings.TrimSpace(host)
	if h == "" {
		return false
	}
	if o.excludeOriginHost != "" && strings.EqualFold(h, strings.TrimSpace(o.excludeOriginHost)) {
		return true
	}
	for _, ex := range o.excludeOriginHosts {
		if strings.TrimSpace(ex) != "" && strings.EqualFold(h, strings.TrimSpace(ex)) {
			return true
		}
	}
	return false
}

func (o pwp5DialOpts) hasExclusions() bool {
	if strings.TrimSpace(o.excludeOriginHost) != "" {
		return true
	}
	for _, ex := range o.excludeOriginHosts {
		if strings.TrimSpace(ex) != "" {
			return true
		}
	}
	return false
}

func (m *MuxManager) isHostDegradedForDialOpts(host string, opts pwp5DialOpts) bool {
	if m == nil || strings.TrimSpace(host) == "" {
		return false
	}
	if m.isPhantomHostDegraded(host) {
		return true
	}
	if m.selector == nil {
		return false
	}
	if opts.forProvider != "" && opts.forProvider != AIProviderDefault {
		return m.selector.IsHostProviderDegraded(host, opts.forProvider)
	}
	return m.selector.IsHostAIDegraded(host)
}

func (m *MuxManager) filterDialIPsWithOpts(ips []string, opts pwp5DialOpts) []string {
	out := make([]string, 0, len(ips))
	for _, raw := range ips {
		ip := strings.TrimSpace(raw)
		if ip == "" || opts.isExcludedHost(ip) {
			continue
		}
		if opts.skipDegraded && m.isHostDegradedForDialOpts(ip, opts) {
			continue
		}
		out = append(out, ip)
	}
	return out
}

func (m *MuxManager) filterHydraAnycastAddrsWithOpts(addrs []string, opts pwp5DialOpts) []string {
	out := make([]string, 0, len(addrs))
	for _, a := range addrs {
		h := hostOnlyWithoutPort(a)
		if h == "" || opts.isExcludedHost(h) {
			continue
		}
		if opts.skipDegraded && m.isHostDegradedForDialOpts(h, opts) {
			continue
		}
		out = append(out, a)
	}
	return out
}

func (m *MuxManager) dialFreshPWP5SessionForSlot(ctx context.Context, role string, allowHydra16 bool, isBulk bool) (
	p5 *PWP5Session,
	hydra *Hydra16ClientCarrier,
	label string,
	originHost string,
	carrierName string,
	err error,
) {
	return m.dialFreshPWP5SessionForSlotWithOpts(ctx, role, allowHydra16, isBulk, pwp5DialOpts{})
}

func (m *MuxManager) dialFreshPWP5SessionForSlotWithOpts(ctx context.Context, role string, allowHydra16 bool, isBulk bool, opts pwp5DialOpts) (
	p5 *PWP5Session,
	hydra *Hydra16ClientCarrier,
	label string,
	originHost string,
	carrierName string,
	err error,
) {
	m.mu.Lock()
	cfg := m.cfg
	rootCAs := m.rootCAs
	insecure := m.insecureTest
	candidates := m.selectCandidateNodesLocked(role)
	m.mu.Unlock()
	if !hasPWP5Configured(cfg) {
		return nil, nil, "", "", "", errors.New("pwp5 not configured")
	}

	pref := strings.TrimSpace(cfg.PreferredRegion)
	isAutoRegion := pref == "" || strings.EqualFold(pref, "auto")
	strictRegion := cfg.FailClosedRegion && !isAutoRegion
	profile := strings.ToLower(strings.TrimSpace(cfg.TransportProfile))
	if profile == "" {
		profile = "auto"
	}
	dialCtrl := m.getDialControl()
	netFP := m.currentNetFingerprint()
	pqHint := m.hydrateNetProfileHints(netFP)

	rawV5 := make([]V5TransportEntry, 0, len(cfg.V5Transports))
	for _, vt := range cfg.V5Transports {
		vtHost, _ := parseV5EndpointHostPort(vt.Endpoint)
		if opts.isExcludedHost(vtHost) {
			continue
		}
		if opts.skipDegraded && m.isHostDegradedForDialOpts(vtHost, opts) {
			continue
		}
		rawV5 = append(rawV5, vt)
	}
	if isAutoRegion {
		if opts.emergencyOnly {
			rawV5 = filterEmergencyV5(rawV5, true)
			candidates = filterEmergencyNodes(candidates, true)
			if len(rawV5) == 0 && len(candidates) == 0 {
				return nil, nil, "", "", "", errors.New("no pwp5 emergency candidates")
			}
		} else if hasNonEmergencyV5OrNodes(rawV5, candidates) {
			rawV5 = filterEmergencyV5(rawV5, false)
			candidates = filterEmergencyNodes(candidates, false)
		}
	}
	v5Transports, v5RTTs := orderV5TransportsByRegionWithRTT(rawV5, cfg.PreferredRegion, strictRegion, dialCtrl)
	hydraCandidates := orderHydra16CandidatesForRegionStrict(candidates, cfg.PreferredRegion, strictRegion)

	if (isAutoRegion || opts.forProvider != "") && len(v5Transports) > 1 {
		var provKnownHealthy, healthyV5, degradedV5 []V5TransportEntry
		for _, vt := range v5Transports {
			vtHost, _ := parseV5EndpointHostPort(vt.Endpoint)
			if m.isHostDegradedForDialOpts(vtHost, opts) {
				degradedV5 = append(degradedV5, vt)
			} else if opts.forProvider != "" && opts.forProvider != AIProviderDefault && m.selector != nil {
				if ps, ok := m.selector.ProviderStateForHost(vtHost, opts.forProvider); ok && !ps.Degraded {
					provKnownHealthy = append(provKnownHealthy, vt)
				} else {
					healthyV5 = append(healthyV5, vt)
				}
			} else {
				healthyV5 = append(healthyV5, vt)
			}
		}
		if len(provKnownHealthy) > 0 || len(degradedV5) > 0 {
			reordered := make([]V5TransportEntry, 0, len(v5Transports))
			reordered = append(reordered, provKnownHealthy...)
			reordered = append(reordered, healthyV5...)
			reordered = append(reordered, degradedV5...)
			v5Transports = reordered
		}
	}

	if strictRegion && len(v5Transports) == 0 && len(hydraCandidates) == 0 {
		regErr := &RegionUnavailableError{Region: strings.ToUpper(pref), Alternatives: collectAvailableRegionCodes(cfg)}
		m.lastRegionErr.Store(regErr.Error())
		return nil, nil, "", "", "", regErr
	}

	uuid := normalizeWireUUID(cfg.ClientUUID)
	hwid := cfg.DeviceHWID
	if hwid == "" {
		hwid = ComputeDeviceHWID()
	}
	edgeSecret := resolvePWP5EdgeSecret(cfg)

	utlsProf := "chrome"
	if cfg.V2.UTLSProfile != "" {
		utlsProf = cfg.V2.UTLSProfile
	}
	workers := 3
	var sessRef atomic.Pointer[PWP5Session]
	activeStreamsFn := func() int {
		if s := sessRef.Load(); s != nil {
			return s.ActiveStreamCount()
		}
		return 0
	}
	hasRxGapFn := func() bool {
		if s := sessRef.Load(); s != nil {
			return s.RxOutOfOrderLen() > 0
		}
		return false
	}

	var carrier PWP5Carrier
	var respFields PWP5SessionRespFields
	var shaperSpec string
	var dialErr error
	var preGateSession *PWP5Session
	var gatePassed atomic.Bool
	var labelVal atomic.Value
	sessIsBulk := isBulk

	makeSessCfg := func(rf PWP5SessionRespFields, spec string, isHydra bool) PWP5SessionConfig {
		scheme, _ := ParsePaddingScheme(spec)
		dynShaper := NewDynamicShaper(scheme)
		if isHydra {
			dynShaper.SetPassthrough(true)
		}
		return PWP5SessionConfig{
			SessionID:      rf.SessionID,
			IsServer:       false,
			Role:           rf.KeyType,
			UUID:           uuid,
			HWID:           hwid,
			ResumeTicket:   append([]byte(nil), rf.ResumeTicket[:]...),
			MaxReplayBytes:     PWP5DefaultClientReplayBytes,
			MaxQueueBytes:      PWP5DefaultClientQueueBytes,
			HasHydra16Fallback: hasHydra16FallbackCandidate(cfg),
			Shaper:             dynShaper,
			OnMigration: func(oldC, newC string, replayed int) {
				curLbl, _ := labelVal.Load().(string)
				m.PublishXRayEvent(XRayEvent{
					Kind:    "migration",
					Carrier: newC,
					Node:    curLbl,
					Detail:  fmt.Sprintf("Seamless carrier switch %s -> %s (%d unacked replayed, 0 EOF)", oldC, newC, replayed),
				})
			},
			OnCarrierErr: func(failedCarrier PWP5Carrier, cErr error) {
				cur := sessRef.Load()
				if !gatePassed.Load() || cur == nil || cur.Closed() || cur.IsDraining() || m.isStopped() {
					return
				}
				if opts.isAux {
					go m.handleAuxCarrierErr(cur, cErr)
					return
				}
				go m.migratePWP5SessionForSlot(cur, failedCarrier, role, sessIsBulk, cErr)
			},
		}
	}

	buildPhantomSession := func(c PWP5Carrier, rf PWP5SessionRespFields, spec string) (*PWP5Session, *atomic.Pointer[PWP5Session], *atomic.Bool) {
		candRef := &atomic.Pointer[PWP5Session]{}
		candGate := &atomic.Bool{}
		scheme, _ := ParsePaddingScheme(spec)
		dynShaper := NewDynamicShaper(scheme)
		cs := NewPWP5Session(m.stopCtx, c, PWP5SessionConfig{
			SessionID:      rf.SessionID,
			IsServer:       false,
			Role:           rf.KeyType,
			UUID:           uuid,
			HWID:           hwid,
			ResumeTicket:   append([]byte(nil), rf.ResumeTicket[:]...),
			MaxReplayBytes:     PWP5DefaultClientReplayBytes,
			MaxQueueBytes:      PWP5DefaultClientQueueBytes,
			HasHydra16Fallback: hasHydra16FallbackCandidate(cfg),
			Shaper:             dynShaper,
			OnMigration: func(oldC, newC string, replayed int) {
				curLbl := ""
				cur := candRef.Load()
				m.pwp5Mu.Lock()
				if cur != nil {
					if sessIsBulk && m.pwp5BulkSess == cur {
						curLbl = m.pwp5BulkLabel
					} else if !sessIsBulk && m.pwp5Sess == cur {
						curLbl = m.pwp5Label
					}
				}
				m.pwp5Mu.Unlock()
				m.PublishXRayEvent(XRayEvent{
					Kind:    "migration",
					Carrier: newC,
					Node:    curLbl,
					Detail:  fmt.Sprintf("Seamless carrier switch %s -> %s (%d unacked replayed, 0 EOF)", oldC, newC, replayed),
				})
			},
			OnCarrierErr: func(failedCarrier PWP5Carrier, cErr error) {
				cur := candRef.Load()
				if !candGate.Load() || cur == nil || cur.Closed() || cur.IsDraining() || m.isStopped() {
					return
				}
				if opts.isAux {
					go m.handleAuxCarrierErr(cur, cErr)
					return
				}
				go m.migratePWP5SessionForSlot(cur, failedCarrier, role, sessIsBulk, cErr)
			},
		})
		return cs, candRef, candGate
	}

	extDesync := DetectExternalPacketDesyncTool() != ""
	allowPhantom := profile == "auto"
	preferCFOnly := profile == "ip-bypass"
	if profile == "stealth" || profile == "ip-bypass" {
		allowHydra16 = true
	}

	isEndpointCleanInRTTs := func(ep string) bool {
		if len(v5RTTs) == 0 {
			return true
		}
		if ent, ok := v5RTTs[strings.TrimSpace(ep)]; ok {
			return ent.ok && !ent.lossy
		}
		return true
	}
	isHostLossyInRTTs := func(host string) bool {
		targetHost := strings.TrimSpace(host)
		if targetHost == "" || len(v5RTTs) == 0 {
			return false
		}
		for ep, ent := range v5RTTs {
			h, _ := parseV5EndpointHostPort(ep)
			if strings.EqualFold(h, targetHost) && (!ent.ok || ent.lossy) {
				return true
			}
		}
		return false
	}

	dialPhantomCandidate := func(attemptCtx context.Context, vt V5TransportEntry, vtHost string, skipProbe bool) (
		candSess *PWP5Session,
		res *PhantomTLSHandshakeResult,
		candGate *atomic.Bool,
		lbl string,
		err error,
	) {
		donorSNIs := m.orderPhantomDonorSNIs(netFP, vt)
		perSNITimeout := 6 * time.Second
		if len(donorSNIs) > 1 {
			perSNITimeout = 3500 * time.Millisecond
		}
		var lastErr error
		for sniIdx, candSNI := range donorSNIs {
			if attemptCtx.Err() != nil {
				return nil, nil, nil, "", attemptCtx.Err()
			}
			vtPub, _, pubErr := ParseX25519PubB64(vt.Pub)
			if pubErr != nil {
				return nil, nil, nil, "", fmt.Errorf("phantomtls v5 %s pub: %w", vt.ID, pubErr)
			}
			dCtx, cancel := context.WithTimeout(attemptCtx, perSNITimeout)
			res, dErr := DialPhantomTLS(dCtx, PhantomTLSClientConfig{
				Address:            vt.Endpoint,
				DonorSNI:           candSNI,
				UTLSProfile:        utlsProf,
				PreservePQ:         pqHint,
				DPIProfile:         DPIProfile(cfg.V2.DPIProfile),
				EnableSplit:        !extDesync,
				DonorRootCAs:       rootCAs,
				InsecureSkipVerify: insecure,
				EdgeSecret:         resolveV5EdgeSecret(vt, edgeSecret),
				ServerStaticPub:    vtPub,
				ProtoVer:           vt.ProtoVer,
				UUID:               uuid,
				HWID:               hwid,
				DialControl:        dialCtrl,
			})
			cancel()
			if dErr != nil || res == nil || res.Carrier == nil {
				if dErr == nil {
					dErr = errors.New("phantomtls returned nil carrier")
				}
				if errors.Is(dErr, ErrLicenseRejected) {
					return nil, nil, nil, "", dErr
				}
				lastErr = dErr
				if len(donorSNIs) > 1 && attemptCtx.Err() == nil {
					m.recordPhantomFailure(netFP, phantomSNINegKey(vt.ID, candSNI), dErr)
					if sniIdx+1 < len(donorSNIs) {
						m.PublishXRayEvent(XRayEvent{
							Kind:    "sni_failover",
							Carrier: "phantom-tls",
							Node:    "Phantom-TLS:" + vt.ID,
							Detail:  fmt.Sprintf("Donor SNI %s failed (%v); rotating to %s", candSNI, dErr, donorSNIs[sniIdx+1]),
						})
					}
				}
				continue
			}
			if attemptCtx.Err() != nil {
				_ = res.Carrier.Close()
				return nil, nil, nil, "", attemptCtx.Err()
			}
			rf := PWP5SessionRespFields{
				Status:        res.Status,
				KeyType:       res.KeyType,
				SessionID:     res.SessionID,
				ResumeTicket:  res.ResumeTicket,
				PaddingScheme: res.PaddingScheme,
			}
			lbl = "Phantom-TLS:" + vt.ID
			candSess, candRef, candGate := buildPhantomSession(res.Carrier, rf, res.PaddingScheme)
			candRef.Store(candSess)
			if !skipProbe {
				if pErr := probePWP5Session36KB(attemptCtx, candSess, 3000*time.Millisecond); pErr != nil {
					candRef.Store(nil)
					_ = candSess.Close()
					if errors.Is(pErr, ErrTSPUFreeze16KB) {
						// 16KB freeze is ASN/IP-level, not donor-SNI-specific; fail fast so Hydra-16 takes over.
						return nil, nil, nil, "", pErr
					}
					lastErr = pErr
					if len(donorSNIs) > 1 && attemptCtx.Err() == nil {
						m.recordPhantomFailure(netFP, phantomSNINegKey(vt.ID, candSNI), pErr)
					}
					continue
				}
			}
			if attemptCtx.Err() != nil {
				candRef.Store(nil)
				_ = candSess.Close()
				return nil, nil, nil, "", attemptCtx.Err()
			}
			if len(donorSNIs) > 1 {
				m.recordPhantomSuccess(netFP, phantomSNINegKey(vt.ID, candSNI))
			}
			return candSess, res, candGate, lbl, nil
		}
		if lastErr == nil {
			lastErr = errors.New("phantomtls: all donor SNIs failed")
		}
		return nil, nil, nil, "", lastErr
	}

	isEligibleV5 := func(vt V5TransportEntry, vtHost string) bool {
		if !isPhantomTLSCarrier(vt.Carrier) || strings.TrimSpace(vt.Endpoint) == "" {
			return false
		}
		if opts.isExcludedHost(vtHost) {
			return false
		}
		if opts.skipDegraded && m.isHostDegradedForDialOpts(vtHost, opts) {
			return false
		}
		if len(vt.Roles) > 0 && role != "" {
			matched := false
			for _, r := range vt.Roles {
				if strings.EqualFold(strings.TrimSpace(r), role) {
					matched = true
					break
				}
			}
			if !matched {
				return false
			}
		}
		return !m.isPhantomNegCached(netFP, vt.ID)
	}

	acceptPhantomWinner := func(vt V5TransportEntry, vtHost string, candSess *PWP5Session, res *PhantomTLSHandshakeResult, candGate *atomic.Bool, lbl string) {
		m.recordPhantomSuccess(netFP, vt.ID)
		if m.netProfiles != nil {
			pqVal := res.PreservePQ
			vtID := vt.ID
			m.netProfiles.Update(netFP, func(ent *NetProfileEntry) {
				ent.PreferredCarrier = "phantom-tls"
				ent.PQSupported = &pqVal
				if ent.PhantomNegUntil != nil {
					delete(ent.PhantomNegUntil, vtID)
				}
			})
		}
		candGate.Store(true)
		carrier = res.Carrier
		respFields = PWP5SessionRespFields{
			Status:        res.Status,
			KeyType:       res.KeyType,
			SessionID:     res.SessionID,
			ResumeTicket:  res.ResumeTicket,
			PaddingScheme: res.PaddingScheme,
		}
		shaperSpec = res.PaddingScheme
		label = lbl
		originHost = vtHost
		preGateSession = candSess
	}

	// Priority 1: v5_transports[] Phantom-TLS entries (36KB-gated, bulk AI-origin fast path + Wave 1 parallel clean-origin race).
	if allowPhantom {
		tried := make(map[int]bool, len(v5Transports))

		// Bulk alignment fast path: reuse healthy active AI origin when not degraded or lossy.
		if isBulk && isAutoRegion && !opts.hasExclusions() {
			if aiOrigin := m.ActivePWP5OriginHost(); aiOrigin != "" && !m.isPhantomHostDegraded(aiOrigin) {
				for i, vt := range v5Transports {
					vtHost, _ := parseV5EndpointHostPort(vt.Endpoint)
					if !strings.EqualFold(vtHost, aiOrigin) || !isEligibleV5(vt, vtHost) || !isEndpointCleanInRTTs(vt.Endpoint) {
						continue
					}
					tried[i] = true
					skipProbe := false
					if aiSess, aiLabel := m.ActivePWP5Session(); aiSess != nil && aiLabel == "Phantom-TLS:"+vt.ID {
						skipProbe = true
					}
					cs, res, gate, lbl, dErr := dialPhantomCandidate(ctx, vt, vtHost, skipProbe)
					if dErr == nil {
						acceptPhantomWinner(vt, vtHost, cs, res, gate, lbl)
						break
					}
					if errors.Is(dErr, ErrLicenseRejected) {
						m.recordDialFailure(dErr)
						return nil, nil, "", "", "", dErr
					}
					if ctx.Err() == nil {
						m.recordPhantomFailure(netFP, vt.ID, dErr)
					}
					if errors.Is(dErr, ErrTSPUFreeze16KB) {
						m.PublishXRayEvent(XRayEvent{
							Kind:    "tspu_16kb_fallback",
							Carrier: "phantom-tls",
							Node:    "Phantom-TLS:" + vt.ID,
							Detail:  fmt.Sprintf("Phantom-TLS 36KB gate failed (%v); negative-cached 10m", dErr),
						})
					}
					dialErr = dErr
				}
			}
		}

		// Wave 1: Parallel full 36KB-gated race across up to 4 distinct clean origins in AUTO mode.
		if carrier == nil && isAutoRegion && !strictRegion {
			type waveCand struct {
				idx  int
				vt   V5TransportEntry
				host string
			}
			var wave1 []waveCand
			seenHosts := make(map[string]bool, 4)
			for i, vt := range v5Transports {
				if tried[i] {
					continue
				}
				vtHost, _ := parseV5EndpointHostPort(vt.Endpoint)
				normHost := strings.ToLower(strings.TrimSpace(vtHost))
				if normHost == "" || seenHosts[normHost] || m.isPhantomHostDegraded(vtHost) || !isEligibleV5(vt, vtHost) || !isEndpointCleanInRTTs(vt.Endpoint) {
					continue
				}
				seenHosts[normHost] = true
				wave1 = append(wave1, waveCand{idx: i, vt: vt, host: vtHost})
				if len(wave1) >= 4 {
					break
				}
			}
			if len(wave1) >= 2 {
				for _, c := range wave1 {
					tried[c.idx] = true
				}
				raceCtx, raceCancel := context.WithTimeout(ctx, 6*time.Second)
				var stopRace func() bool
				if m.stopCtx != nil {
					stopRace = context.AfterFunc(m.stopCtx, raceCancel)
				}
				type waveWin struct {
					vt   V5TransportEntry
					host string
					sess *PWP5Session
					res  *PhantomTLSHandshakeResult
					gate *atomic.Bool
					lbl  string
				}
				winCh := make(chan waveWin, 1)
				licCh := make(chan error, 1)
				var won atomic.Bool
				var errMu sync.Mutex
				var lastWaveErr error
				var wg sync.WaitGroup
				for _, cand := range wave1 {
					wg.Add(1)
					go func(c waveCand) {
						defer wg.Done()
						cs, res, gate, lbl, dErr := dialPhantomCandidate(raceCtx, c.vt, c.host, false)
						if dErr == nil {
							if won.CompareAndSwap(false, true) {
								raceCancel()
								winCh <- waveWin{vt: c.vt, host: c.host, sess: cs, res: res, gate: gate, lbl: lbl}
							} else {
								_ = cs.Close()
							}
							return
						}
						if errors.Is(dErr, ErrLicenseRejected) {
							raceCancel()
							select {
							case licCh <- dErr:
							default:
							}
							return
						}
						if !won.Load() && raceCtx.Err() == nil && ctx.Err() == nil {
							m.recordPhantomFailure(netFP, c.vt.ID, dErr)
							if errors.Is(dErr, ErrTSPUFreeze16KB) {
								m.PublishXRayEvent(XRayEvent{
									Kind:    "tspu_16kb_fallback",
									Carrier: "phantom-tls",
									Node:    "Phantom-TLS:" + c.vt.ID,
									Detail:  fmt.Sprintf("Phantom-TLS 36KB gate failed (%v); negative-cached 10m", dErr),
								})
							}
							errMu.Lock()
							lastWaveErr = dErr
							errMu.Unlock()
						}
					}(cand)
				}
				doneCh := make(chan struct{})
				go func() {
					wg.Wait()
					close(doneCh)
				}()
				var winner *waveWin
				var licErr error
				select {
				case w := <-winCh:
					winner = &w
				case lErr := <-licCh:
					licErr = lErr
				case <-doneCh:
					select {
					case w := <-winCh:
						winner = &w
					default:
						select {
						case lErr := <-licCh:
							licErr = lErr
						default:
						}
					}
				}
				if stopRace != nil {
					stopRace()
				}
				raceCancel()
				if licErr != nil {
					if winner != nil && winner.sess != nil {
						_ = winner.sess.Close()
					}
					select {
					case extra := <-winCh:
						if extra.sess != nil {
							_ = extra.sess.Close()
						}
					default:
					}
					m.recordDialFailure(licErr)
					return nil, nil, "", "", "", licErr
				}
				if winner != nil {
					acceptPhantomWinner(winner.vt, winner.host, winner.sess, winner.res, winner.gate, winner.lbl)
				} else {
					errMu.Lock()
					if lastWaveErr != nil {
						dialErr = lastWaveErr
					}
					errMu.Unlock()
				}
			}
		}

		// Wave 2: Sequential fallback across any remaining entries (secondary SNIs, lossy/degraded origins).
		if carrier == nil {
			for i, vt := range v5Transports {
				if tried[i] {
					continue
				}
				vtHost, _ := parseV5EndpointHostPort(vt.Endpoint)
				if !isEligibleV5(vt, vtHost) {
					continue
				}
				skipProbe := false
				if isBulk {
					if aiSess, aiLabel := m.ActivePWP5Session(); aiSess != nil && aiLabel == "Phantom-TLS:"+vt.ID {
						skipProbe = true
					}
				}
				cs, res, gate, lbl, dErr := dialPhantomCandidate(ctx, vt, vtHost, skipProbe)
				if dErr == nil {
					acceptPhantomWinner(vt, vtHost, cs, res, gate, lbl)
					break
				}
				if errors.Is(dErr, ErrLicenseRejected) {
					m.recordDialFailure(dErr)
					return nil, nil, "", "", "", dErr
				}
				if ctx.Err() == nil {
					m.recordPhantomFailure(netFP, vt.ID, dErr)
				}
				if errors.Is(dErr, ErrTSPUFreeze16KB) {
					m.PublishXRayEvent(XRayEvent{
						Kind:    "tspu_16kb_fallback",
						Carrier: "phantom-tls",
						Node:    "Phantom-TLS:" + vt.ID,
						Detail:  fmt.Sprintf("Phantom-TLS 36KB gate failed (%v); negative-cached 10m", dErr),
					})
				}
				dialErr = dErr
			}
		}
	}

	// Priority 2a: CDN-agnostic Hydra-16 entries declared directly in PTM3 v5_transports[]
	// (enables hot-adding non-Cloudflare CDN providers such as Gcore/Fastly/CloudFront via manifest without releasing a new client).
	if carrier == nil && allowHydra16 {
		for _, vt := range v5Transports {
			if !isHydra16Carrier(vt.Carrier) || (strings.TrimSpace(vt.Endpoint) == "" && len(vt.AnycastIPs) == 0) {
				continue
			}
			vtHost, _ := parseV5EndpointHostPort(vt.Endpoint)
			if opts.isExcludedHost(vtHost) {
				continue
			}
			if opts.skipDegraded && vtHost != "" && m.isHostDegradedForDialOpts(vtHost, opts) {
				continue
			}
			if len(vt.Roles) > 0 && role != "" {
				matched := false
				for _, r := range vt.Roles {
					if strings.EqualFold(strings.TrimSpace(r), role) {
						matched = true
						break
					}
				}
				if !matched {
					continue
				}
			}
			dCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
			if _, _, pubErr := ParseX25519PubB64(vt.Pub); pubErr != nil {
				cancel()
				dialErr = fmt.Errorf("hydra16 v5 %s pub: %w", vt.ID, pubErr)
				continue
			}
			syncPath, sni, hostHdr, sec, anycast, pins, requirePin, staticPub, _ := m.buildHydra16V5Params(dCtx, vt, edgeSecret, cfg, rootCAs, insecure)
			if len(anycast) == 0 {
				cancel()
				continue
			}
			res, hErr := DialHydra16(dCtx, Hydra16ClientConfig{
				SNI:                 sni,
				HostHeader:          hostHdr,
				AnycastIPs:          anycast,
				SyncPath:            syncPath,
				UUID:                uuid,
				HWID:                hwid,
				EdgeSecret:          sec,
				ServerStaticPub:     staticPub,
				UTLSProfile:         utlsProf,
				DPIProfile:          DPIProfile(cfg.V2.DPIProfile),
				EnableSplit:         !extDesync,
				Pins:                pins,
				RequirePin:          requirePin,
				RootCAs:             rootCAs,
				InsecureTestOnly:    insecure,
				Workers:             workers,
				CanaryInterval:      3 * time.Minute,
				DialControl:         dialCtrl,
				DialControlProvider: m.getDialControl,
				ActiveStreamsFunc:   activeStreamsFn,
				HasRxGapFunc:        hasRxGapFn,
			})
			cancel()
			if hErr == nil && res != nil && res.Carrier != nil {
				carrier = res.Carrier
				hydra = res.Carrier
				respFields = PWP5SessionRespFields{
					Status:        res.Status,
					KeyType:       res.KeyType,
					SessionID:     res.SessionID,
					ResumeTicket:  res.ResumeTicket,
					PaddingScheme: res.PaddingScheme,
				}
				shaperSpec = res.PaddingScheme
				if vt.ID != "" {
					label = "Hydra-16:" + vt.ID
				} else {
					label = "Hydra-16:" + hostHdr
				}
				originHost = vtHost
				if originHost == "" {
					originHost = hostHdr
				}
				break
			}
			if hErr != nil {
				if errors.Is(hErr, ErrLicenseRejected) {
					m.recordDialFailure(hErr)
					return nil, nil, "", "", "", hErr
				}
				dialErr = hErr
			}
		}
	}

	// Priority 2b: Hydra-16 over Orange-Cloud / PWP-5 enabled node.
	// In ip-bypass profile, prioritize Cloudflare Anycast (isWSHost) candidates first.
	// Demote recently stalled/penalized non-WS Hydra-16 hosts behind healthy alternatives so failover never loops on a dead node.
	orderedHydra := hydraCandidates
	if preferCFOnly && len(orderedHydra) > 1 {
		var cfNodes, otherNodes []NodeConfig
		for _, n := range orderedHydra {
			if isWSHost(n) {
				cfNodes = append(cfNodes, n)
			} else {
				otherNodes = append(otherNodes, n)
			}
		}
		orderedHydra = append(cfNodes, otherNodes...)
	}
	if len(orderedHydra) > 1 {
		nowPen := time.Now()
		var healthyH, penalizedH []NodeConfig
		for _, n := range orderedHydra {
			pPort := n.Port
			if pPort <= 0 {
				pPort = 443
			}
			hostTrim := strings.TrimSpace(n.Host)
			penAddr := net.JoinHostPort(hostTrim, strconv.Itoa(pPort))
			isPenalized := !isWSHost(n) && (isHydra16AnycastPenalized(penAddr, nowPen) || isHydra16AnycastPenalized(hostTrim, nowPen) || (isAutoRegion && (m.isPhantomHostDegraded(hostTrim) || isHostLossyInRTTs(hostTrim))))
			if isPenalized {
				penalizedH = append(penalizedH, n)
			} else {
				healthyH = append(healthyH, n)
			}
		}
		if len(penalizedH) > 0 {
			orderedHydra = append(healthyH, penalizedH...)
		}
	}
	if carrier == nil && allowHydra16 {
		for _, n := range orderedHydra {
			if (!n.PWP5 && strings.TrimSpace(n.Hydra16) == "") || n.Port == 25443 {
				continue
			}
			if opts.isExcludedHost(n.Host) {
				continue
			}
			if opts.skipDegraded && !isWSHost(n) && m.isHostDegradedForDialOpts(n.Host, opts) {
				continue
			}
			dCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
			if !isWSHost(n) && net.ParseIP(strings.TrimSpace(n.Host)) == nil {
				ips := m.filterDialIPsWithOpts(m.resolveNodeHostIPs(dCtx, n.Host), opts)
				if len(ips) == 0 {
					cancel()
					continue
				}
			}
			nodePub, _, pubErr := ParseX25519PubB64(n.Pub)
			if pubErr != nil {
				cancel()
				dialErr = fmt.Errorf("hydra16 node %s pub: %w", n.Name, pubErr)
				continue
			}
			syncPath, sni, sec, anycast, requirePin, port := m.buildHydra16NodeParams(dCtx, n, edgeSecret, cfg, rootCAs, insecure)
			if !isWSHost(n) && (opts.hasExclusions() || opts.skipDegraded) {
				anycast = m.filterHydraAnycastAddrsWithOpts(anycast, opts)
				if len(anycast) == 0 {
					cancel()
					continue
				}
			}
			nPins := nodeEffectivePins(n, cfg)
			canaryFn := m.buildHydra16CanaryFn(n, port, sni, utlsProf, uuid, hwid, insecure, nPins, rootCAs, anycast, isBulk)
			res, hErr := DialHydra16(dCtx, Hydra16ClientConfig{
				SNI:                 sni,
				AnycastIPs:          anycast,
				SyncPath:            syncPath,
				UUID:                uuid,
				HWID:                hwid,
				EdgeSecret:          sec,
				ServerStaticPub:     nodePub,
				UTLSProfile:         utlsProf,
				DPIProfile:          DPIProfile(cfg.V2.DPIProfile),
				EnableSplit:         n.Frag && !extDesync,
				Pins:                nPins,
				RequirePin:          requirePin,
				RootCAs:             rootCAs,
				InsecureTestOnly:    insecure,
				Workers:             workers,
				CanaryInterval:      3 * time.Minute,
				CanaryProbeFunc:     canaryFn,
				DialControl:         dialCtrl,
				DialControlProvider: m.getDialControl,
				ActiveStreamsFunc:   activeStreamsFn,
				HasRxGapFunc:        hasRxGapFn,
			})
			cancel()
			if hErr == nil && res != nil && res.Carrier != nil {
				carrier = res.Carrier
				hydra = res.Carrier
				respFields = PWP5SessionRespFields{
					Status:        res.Status,
					KeyType:       res.KeyType,
					SessionID:     res.SessionID,
					ResumeTicket:  res.ResumeTicket,
					PaddingScheme: res.PaddingScheme,
				}
				shaperSpec = res.PaddingScheme
				label = "Hydra-16:" + n.Name
				originHost = strings.TrimSpace(n.Host)
				if m.netProfiles != nil && profile == "auto" {
					prefC := "hydra-16"
					if isWSHost(n) {
						prefC = "cf-hydra"
					}
					m.netProfiles.Update(netFP, func(ent *NetProfileEntry) {
						ent.PreferredCarrier = prefC
					})
				}
				break
			}
			if hErr != nil {
				if errors.Is(hErr, ErrLicenseRejected) {
					m.recordDialFailure(hErr)
					return nil, nil, "", "", "", hErr
				}
				dialErr = hErr
			}
		}
	}

	// Priority 3: Direct /api/v5/mux PWP-5 over TLS 1.3 (skipped when hard-pinned to CF/Hydra profiles).
	if carrier == nil && (allowHydra16 || opts.hasExclusions()) && profile == "auto" {
		directMuxOrdered := candidates
		if isAutoRegion && len(directMuxOrdered) > 1 {
			var healthyDM, degradedDM []NodeConfig
			for _, n := range directMuxOrdered {
				if m.isHostDegradedForDialOpts(n.Host, opts) || isHostLossyInRTTs(n.Host) {
					degradedDM = append(degradedDM, n)
				} else {
					healthyDM = append(healthyDM, n)
				}
			}
			if len(degradedDM) > 0 {
				directMuxOrdered = append(healthyDM, degradedDM...)
			}
		}
		for _, n := range directMuxOrdered {
			if !n.PWP5 || !n.Mux || isWSHost(n) || n.Port == 25443 {
				continue
			}
			if strictRegion && !regionTokenMatch(n.Region, n.Name, pref) {
				continue
			}
			if opts.isExcludedHost(n.Host) {
				continue
			}
			if opts.skipDegraded && m.isHostDegradedForDialOpts(n.Host, opts) {
				continue
			}
			port := n.Port
			if port <= 0 {
				port = 443
			}
			sni := strings.TrimSpace(n.SNI)
			if sni == "" {
				sni = strings.TrimSpace(n.Host)
			}
			sec := strings.TrimSpace(n.Secret)
			if sec == "" {
				sec = edgeSecret
			}
			hosts := m.filterDialIPsWithOpts(m.resolveNodeHostIPs(ctx, n.Host), opts)
			if len(hosts) == 0 {
				continue
			}
			dialIP := strings.TrimSpace(hosts[0])
			addr := net.JoinHostPort(dialIP, strconv.Itoa(port))
			nPins := nodeEffectivePins(n, cfg)
			isDomain := net.ParseIP(strings.TrimSpace(n.Host)) == nil
			reqPin := len(nPins) > 0 && !insecure && rootCAs == nil && !isDomain
			nodePub, _, pubErr := ParseX25519PubB64(n.Pub)
			if pubErr != nil {
				dialErr = fmt.Errorf("pwp5-mux node %s pub: %w", n.Name, pubErr)
				continue
			}
			dCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
			c, rf, _, _, dErr := DialPWP5DirectMux(dCtx, addr, sni, utlsProf, sec, uuid, hwid, nodePub, DPIProfile(cfg.V2.DPIProfile), n.Frag && !extDesync, nPins, reqPin, rootCAs, insecure, dialCtrl)
			if dErr == nil && c != nil {
				directOrigin := strings.TrimSpace(n.Host)
				if net.ParseIP(dialIP) != nil {
					directOrigin = dialIP
				}
				directLabel := "PWP5-Mux:" + n.Name
				if opts.hasExclusions() {
					candRef := &atomic.Pointer[PWP5Session]{}
					candGate := &atomic.Bool{}
					scheme, _ := ParsePaddingScheme(rf.PaddingScheme)
					dynShaper := NewDynamicShaper(scheme)
					candSess := NewPWP5Session(m.stopCtx, c, PWP5SessionConfig{
						SessionID:      rf.SessionID,
						IsServer:       false,
						Role:           rf.KeyType,
						UUID:           uuid,
						HWID:           hwid,
						ResumeTicket:   append([]byte(nil), rf.ResumeTicket[:]...),
						MaxReplayBytes: PWP5DefaultClientReplayBytes,
						MaxQueueBytes:  PWP5DefaultClientQueueBytes,
						Shaper:         dynShaper,
						OnMigration: func(oldC, newC string, replayed int) {
							curLbl := ""
							cur := candRef.Load()
							m.pwp5Mu.Lock()
							if cur != nil {
								if sessIsBulk && m.pwp5BulkSess == cur {
									curLbl = m.pwp5BulkLabel
								} else if !sessIsBulk && m.pwp5Sess == cur {
									curLbl = m.pwp5Label
								}
							}
							m.pwp5Mu.Unlock()
							m.PublishXRayEvent(XRayEvent{
								Kind:    "migration",
								Carrier: newC,
								Node:    curLbl,
								Detail:  fmt.Sprintf("Seamless carrier switch %s -> %s (%d unacked replayed, 0 EOF)", oldC, newC, replayed),
							})
						},
						OnCarrierErr: func(failedCarrier PWP5Carrier, cErr error) {
							cur := candRef.Load()
							if !candGate.Load() || cur == nil || cur.Closed() || cur.IsDraining() || m.isStopped() {
								return
							}
							if opts.isAux {
								go m.handleAuxCarrierErr(cur, cErr)
								return
							}
							go m.migratePWP5SessionForSlot(cur, failedCarrier, role, sessIsBulk, cErr)
						},
					})
					candRef.Store(candSess)
					pErr := probePWP5Session36KB(dCtx, candSess, 3000*time.Millisecond)
					cancel()
					if pErr != nil {
						candRef.Store(nil)
						_ = candSess.Close()
						dialErr = pErr
						continue
					}
					candGate.Store(true)
					preGateSession = candSess
				} else {
					cancel()
				}
				carrier = c
				respFields = rf
				shaperSpec = rf.PaddingScheme
				label = directLabel
				originHost = directOrigin
				break
			}
			cancel()
			if dErr != nil {
				if errors.Is(dErr, ErrLicenseRejected) {
					m.recordDialFailure(dErr)
					return nil, nil, "", "", "", dErr
				}
				dialErr = dErr
			}
		}
	}

	if carrier == nil {
		if strictRegion {
			regErr := &RegionUnavailableError{Region: strings.ToUpper(pref), Alternatives: collectAvailableRegionCodes(cfg)}
			m.lastRegionErr.Store(regErr.Error())
			return nil, nil, "", "", "", regErr
		}
		if dialErr == nil {
			dialErr = errors.New("no pwp5 carrier succeeded")
		}
		return nil, nil, "", "", "", dialErr
	}

	m.lastRegionErr.Store("")
	labelVal.Store(label)
	p5 = preGateSession
	if p5 == nil {
		gatePassed.Store(true)
		p5 = NewPWP5Session(m.stopCtx, carrier, makeSessCfg(respFields, shaperSpec, carrier.Name() == "hydra-16"))
		sessRef.Store(p5)
	}
	_ = p5.SendPing()
	return p5, hydra, label, originHost, carrier.Name(), nil
}

func probePhantomTLS36KB(ctx context.Context, cfg PhantomTLSClientConfig) error {
	pCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	res, err := DialPhantomTLS(pCtx, cfg)
	if err != nil {
		return err
	}
	if res == nil || res.Carrier == nil {
		return errors.New("phantomtls returned nil carrier")
	}
	probeSess := NewPWP5Session(pCtx, res.Carrier, PWP5SessionConfig{
		SessionID:      res.SessionID,
		IsServer:       false,
		MaxReplayBytes: PWP5DefaultClientReplayBytes,
		MaxQueueBytes:  PWP5DefaultClientQueueBytes,
	})
	defer probeSess.Close()
	return probePWP5Session36KB(pCtx, probeSess, 3000*time.Millisecond)
}

func probePWP5DirectMux36KB(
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
	pCtx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	c, rf, _, _, err := DialPWP5DirectMux(pCtx, address, sni, utlsProfile, edgeSecret, uuid, hwid, [32]byte{}, dpiProfile, enableSplit, pins, requirePin, rootCAs, insecure, dialControl)
	if err != nil {
		return err
	}
	if c == nil {
		return errors.New("pwp5-mux returned nil carrier")
	}
	probeSess := NewPWP5Session(pCtx, c, PWP5SessionConfig{
		SessionID:      rf.SessionID,
		IsServer:       false,
		MaxReplayBytes: PWP5DefaultClientReplayBytes,
		MaxQueueBytes:  PWP5DefaultClientQueueBytes,
	})
	defer probeSess.Close()
	return probePWP5Session36KB(pCtx, probeSess, 3000*time.Millisecond)
}

// TryUpgradeFromHydra16ToPhantomTLS opportunistically upgrades an active Hydra-16 session
// to a 36KB-gated Phantom-TLS transport (same-origin 0-drop resume when originHost matches,
// or 36KB-verified Make-Before-Break fresh session swap when originHost differs).
func (m *MuxManager) TryUpgradeFromHydra16ToPhantomTLS() {
	if m == nil || m.isStopped() {
		return
	}
	if !m.pwp5UpgradeRunning.CompareAndSwap(false, true) {
		return
	}
	defer m.pwp5UpgradeRunning.Store(false)

	sess, _ := m.ActivePWP5Session()
	if sess == nil || sess.Closed() || sess.IsDraining() || sess.ActiveCarrierName() != "hydra-16" {
		return
	}
	ticket := sess.ResumeTicket()

	m.mu.Lock()
	cfg := m.cfg
	rootCAs := m.rootCAs
	insecure := m.insecureTest
	m.mu.Unlock()
	if cfg == nil || !hasPhantomTLSConfigured(cfg) {
		return
	}
	profile := strings.ToLower(strings.TrimSpace(cfg.TransportProfile))
	if profile == "" {
		profile = "auto"
	}
	if profile != "auto" {
		return
	}
	m.pwp5Mu.Lock()
	originHost := m.pwp5OriginHost
	m.pwp5Mu.Unlock()

	netFP := m.currentNetFingerprint()
	pqHint := m.hydrateNetProfileHints(netFP)

	uuid := normalizeWireUUID(cfg.ClientUUID)
	hwid := sess.HWID()
	if hwid == "" {
		hwid = cfg.DeviceHWID
	}
	if hwid == "" {
		hwid = ComputeDeviceHWID()
	}
	edgeSecret := resolvePWP5EdgeSecret(cfg)
	utlsProf := "chrome"
	if cfg.V2.UTLSProfile != "" {
		utlsProf = cfg.V2.UTLSProfile
	}
	dialCtrl := m.getDialControl()
	extDesync := DetectExternalPacketDesyncTool() != ""
	sid := sess.SessionID()

	recordNegIfAlive := func(vtID string, err error) {
		m.recordPhantomFailure(netFP, vtID, err)
	}

	updateNetProfileSuccess := func(vtID string, preservePQ bool) {
		m.recordPhantomSuccess(netFP, vtID)
		if m.netProfiles != nil {
			pqVal := preservePQ
			m.netProfiles.Update(netFP, func(ent *NetProfileEntry) {
				ent.PreferredCarrier = "phantom-tls"
				ent.PQSupported = &pqVal
				if ent.PhantomNegUntil != nil {
					delete(ent.PhantomNegUntil, vtID)
				}
			})
		}
	}

	canCommitUpgrade := func(vt V5TransportEntry) bool {
		if m.isStopped() {
			return false
		}
		m.mu.Lock()
		curCfg := m.cfg
		m.mu.Unlock()
		if curCfg != nil {
			curProf := strings.ToLower(strings.TrimSpace(curCfg.TransportProfile))
			if curProf != "" && curProf != "auto" {
				return false
			}
			curPref := strings.TrimSpace(curCfg.PreferredRegion)
			if curPref != "" && !strings.EqualFold(curPref, "auto") {
				if curCfg.FailClosedRegion {
					if !regionTokenMatch(vt.Region, vt.ID, curPref) {
						return false
					}
				} else if !strings.EqualFold(curPref, strings.TrimSpace(cfg.PreferredRegion)) && !regionTokenMatch(vt.Region, vt.ID, curPref) {
					return false
				}
			}
		}
		return true
	}

	curIsAuto := true
	curPrefCheck := strings.TrimSpace(cfg.PreferredRegion)
	if curPrefCheck != "" && !strings.EqualFold(curPrefCheck, "auto") {
		curIsAuto = false
	}
	for _, vt := range orderV5TransportsByRegionStrictWithCtrl(cfg.V5Transports, cfg.PreferredRegion, cfg.FailClosedRegion, dialCtrl) {
		if !isPhantomTLSCarrier(vt.Carrier) || strings.TrimSpace(vt.Endpoint) == "" {
			continue
		}
		if curIsAuto && vt.Emergency && !isEmergencyOriginHost(cfg, originHost) {
			continue
		}
		if len(vt.Roles) > 0 {
			matched := false
			for _, r := range vt.Roles {
				if strings.EqualFold(strings.TrimSpace(r), "ai") {
					matched = true
					break
				}
			}
			if !matched {
				continue
			}
		}
		if m.isPhantomNegCached(netFP, vt.ID) {
			continue
		}
		if sess.Closed() || sess.IsDraining() || m.isStopped() || sess.ActiveCarrierName() != "hydra-16" {
			return
		}
		vtHost, _ := parseV5EndpointHostPort(vt.Endpoint)
		if m.isPhantomHostDegraded(vtHost) {
			continue
		}
		upgradeSNIs := m.orderPhantomDonorSNIs(netFP, vt)
		primaryUpgradeSNI := vt.SNI
		if len(upgradeSNIs) > 0 && upgradeSNIs[0] != "" {
			primaryUpgradeSNI = upgradeSNIs[0]
		}
		ptCfg := PhantomTLSClientConfig{
			Address:            vt.Endpoint,
			DonorSNI:           primaryUpgradeSNI,
			UTLSProfile:        utlsProf,
			PreservePQ:         pqHint,
			DPIProfile:         DPIProfile(cfg.V2.DPIProfile),
			EnableSplit:        !extDesync,
			DonorRootCAs:       rootCAs,
			InsecureSkipVerify: insecure,
			EdgeSecret:         resolveV5EdgeSecret(vt, edgeSecret),
			ServerStaticPub:    decodeBase64Key32(vt.Pub),
			ProtoVer:           vt.ProtoVer,
			UUID:               uuid,
			HWID:               hwid,
			DialControl:        dialCtrl,
		}

		// Same-origin fast path: 36KB probe + 0-drop carrier resume.
		if originHost != "" && strings.EqualFold(vtHost, originHost) && len(ticket) == PWP5ResumeTicketWireLen {
			if _, _, pubErr := ParseX25519PubB64(vt.Pub); pubErr != nil {
				recordNegIfAlive(vt.ID, pubErr)
				continue
			}
			probeCtx, probeCancel := context.WithTimeout(m.stopCtx, 8*time.Second)
			pErr := probePhantomTLS36KB(probeCtx, ptCfg)
			probeCancel()
			if pErr != nil {
				recordNegIfAlive(vt.ID, pErr)
				continue
			}
			ackBase, sackMask := sess.PeekAckState()
			resCtx, resCancel := context.WithTimeout(m.stopCtx, 6*time.Second)
			res, err := DialPhantomTLSResume(resCtx, ptCfg, sid, ackBase, sackMask, ticket)
			resCancel()
			if err == nil && res != nil && res.Carrier != nil {
				if !canCommitUpgrade(vt) {
					_ = res.Carrier.Close()
					return
				}
				m.pwp5Mu.Lock()
				stillActive := !m.isStopped() && m.pwp5Sess == sess && !sess.Closed() && !sess.IsDraining() && sess.ActiveCarrierName() == "hydra-16"
				m.pwp5Mu.Unlock()
				if !stillActive {
					_ = res.Carrier.Close()
					return
				}
				updateNetProfileSuccess(vt.ID, res.PreservePQ)
				if sErr := sess.SwitchCarrierWithPeerAck(res.Carrier, 0, 0, false); sErr == nil {
					updated := false
					m.pwp5Mu.Lock()
					if m.pwp5Sess == sess {
						m.pwp5Hydra = nil
						m.pwp5Label = "Phantom-TLS:" + vt.ID
						updated = true
					}
					m.pwp5Mu.Unlock()
					if updated {
						m.mu.Lock()
						m.activeProto = "PWP-5/phantom-tls"
						m.mu.Unlock()
					}
					m.PublishXRayEvent(XRayEvent{
						Kind:    "migration",
						Carrier: "phantom-tls",
						Node:    "Phantom-TLS:" + vt.ID,
						Detail:  "Upgraded Hydra-16 -> 36KB-verified Phantom-TLS (0-drop resume)",
					})
					return
				}
				_ = res.Carrier.Close()
				continue
			}
			// If same-origin resume failed (e.g. expired 6h ticket) after a clean 36KB probe,
			// fall through to Make-Before-Break fresh Phantom-TLS session swap below.
			if m.stopCtx.Err() != nil {
				return
			}
		}

		// Cross-origin (or expired-ticket) upgrade: 36KB-verified Make-Before-Break fresh Phantom-TLS swap.
		dialCtx, dialCancel := context.WithTimeout(m.stopCtx, 6*time.Second)
		res, dErr := DialPhantomTLS(dialCtx, ptCfg)
		dialCancel()
		if dErr != nil || res == nil || res.Carrier == nil {
			if dErr != nil {
				if errors.Is(dErr, ErrLicenseRejected) {
					m.recordDialFailure(dErr)
					return
				}
				recordNegIfAlive(vt.ID, dErr)
			}
			continue
		}

		lbl := "Phantom-TLS:" + vt.ID
		var candRef atomic.Pointer[PWP5Session]
		var gatePassed atomic.Bool
		scheme, _ := ParsePaddingScheme(res.PaddingScheme)
		dynShaper := NewDynamicShaper(scheme)
		candSess := NewPWP5Session(m.stopCtx, res.Carrier, PWP5SessionConfig{
			SessionID:      res.SessionID,
			IsServer:       false,
			Role:           res.KeyType,
			UUID:           uuid,
			HWID:           hwid,
			ResumeTicket:   append([]byte(nil), res.ResumeTicket[:]...),
			MaxReplayBytes:     PWP5DefaultClientReplayBytes,
			MaxQueueBytes:      PWP5DefaultClientQueueBytes,
			HasHydra16Fallback: hasHydra16FallbackCandidate(cfg),
			Shaper:             dynShaper,
			OnMigration: func(oldC, newC string, replayed int) {
				curLbl := lbl
				m.pwp5Mu.Lock()
				if cur := candRef.Load(); cur != nil && m.pwp5Sess == cur && m.pwp5Label != "" {
					curLbl = m.pwp5Label
				}
				m.pwp5Mu.Unlock()
				m.PublishXRayEvent(XRayEvent{
					Kind:    "migration",
					Carrier: newC,
					Node:    curLbl,
					Detail:  fmt.Sprintf("Seamless carrier switch %s -> %s (%d unacked replayed, 0 EOF)", oldC, newC, replayed),
				})
			},
			OnCarrierErr: func(failedCarrier PWP5Carrier, cErr error) {
				cur := candRef.Load()
				if !gatePassed.Load() || cur == nil || cur.Closed() || cur.IsDraining() || m.isStopped() {
					return
				}
				go m.migratePWP5SessionForSlot(cur, failedCarrier, "ai", false, cErr)
			},
		})
		candRef.Store(candSess)

		probeCtx, probeCancel := context.WithTimeout(m.stopCtx, 4*time.Second)
		pErr := probePWP5Session36KB(probeCtx, candSess, 3000*time.Millisecond)
		probeCancel()
		if pErr != nil {
			candRef.Store(nil)
			_ = candSess.Close()
			recordNegIfAlive(vt.ID, pErr)
			if errors.Is(pErr, ErrTSPUFreeze16KB) {
				m.PublishXRayEvent(XRayEvent{
					Kind:    "tspu_16kb_fallback",
					Carrier: "phantom-tls",
					Node:    lbl,
					Detail:  fmt.Sprintf("Phantom-TLS 36KB upgrade gate failed (%v); negative-cached 10m", pErr),
				})
			}
			continue
		}

		updateNetProfileSuccess(vt.ID, res.PreservePQ)
		gatePassed.Store(true)

		// Verify transport profile and region are still compatible before swapping.
		if !canCommitUpgrade(vt) || candSess.Closed() {
			_ = candSess.Close()
			return
		}

		var oldSess, oldBulk *PWP5Session
		swapped := false
		m.pwp5Mu.Lock()
		if !m.isStopped() && m.pwp5Sess == sess && !sess.Closed() && !sess.IsDraining() && !candSess.Closed() {
			oldSess = m.pwp5Sess
			oldBulk = m.pwp5BulkSess
			m.pwp5Sess = candSess
			m.pwp5Hydra = nil
			m.pwp5Label = lbl
			m.pwp5OriginHost = vtHost
			m.pwp5BulkSess = nil
			m.pwp5BulkHydra = nil
			m.pwp5BulkLabel = ""
			m.pwp5BulkOriginHost = ""
			swapped = true
		}
		m.pwp5Mu.Unlock()
		if !swapped {
			_ = candSess.Close()
			return
		}

		m.mu.Lock()
		m.activeProto = "PWP-5/phantom-tls"
		m.mu.Unlock()

		_ = candSess.SendPing()
		m.retireDrainingSession(oldSess, false)
		m.retireDrainingSession(oldBulk, false)
		m.PublishXRayEvent(XRayEvent{
			Kind:    "migration",
			Carrier: "phantom-tls",
			Node:    lbl,
			Detail:  "Upgraded Hydra-16 -> 36KB-verified Phantom-TLS (Make-Before-Break)",
		})
		return
	}
}

func (m *MuxManager) migratePWP5Session(sess *PWP5Session, failed PWP5Carrier, role string, cause error) {
	m.migratePWP5SessionForSlot(sess, failed, role, false, cause)
}

func (m *MuxManager) migratePWP5SessionForSlot(sess *PWP5Session, failed PWP5Carrier, role string, isBulk bool, cause error) {
	if sess == nil || sess.Closed() || sess.IsDraining() || m.isStopped() {
		return
	}
	migFlag := &m.pwp5Migrating
	if isBulk {
		migFlag = &m.pwp5BulkMigrating
	}
	if !migFlag.CompareAndSwap(false, true) {
		return
	}
	defer migFlag.Store(false)

	clearSlotIfSame := func(target *PWP5Session) {
		if target == nil {
			return
		}
		m.pwp5Mu.Lock()
		matched := false
		if isBulk {
			if m.pwp5BulkSess == target {
				m.pwp5BulkSess = nil
				m.pwp5BulkHydra = nil
				m.pwp5BulkLabel = ""
				m.pwp5BulkOriginHost = ""
				matched = true
			}
		} else {
			if m.pwp5Sess == target {
				m.pwp5Sess = nil
				m.pwp5Hydra = nil
				m.pwp5Label = ""
				m.pwp5OriginHost = ""
				matched = true
			}
		}
		m.pwp5Mu.Unlock()
		if matched {
			m.addRetiredSessionBytes(target)
		}
	}

	m.pwp5Mu.Lock()
	if (isBulk && m.pwp5BulkSess != sess) || (!isBulk && m.pwp5Sess != sess) {
		m.pwp5Mu.Unlock()
		return
	}
	failedLabel := m.pwp5Label
	originHost := m.pwp5OriginHost
	if isBulk {
		failedLabel = m.pwp5BulkLabel
		originHost = m.pwp5BulkOriginHost
	}
	m.pwp5Mu.Unlock()

	netFP := m.currentNetFingerprint()
	failedName := "watchdog"
	if failed != nil {
		failedName = failed.Name()
	}
	activeCarrier := sess.ActiveCarrierName()
	// Never poison Phantom-TLS negative cache on watchdog heuristics alone (failed == nil),
	// nor on routine ISP/NAT TCP resets of healthy long-lived sessions (>= 45s carrier age).
	if failed != nil && failedName == "phantom-tls" && strings.HasPrefix(failedLabel, "Phantom-TLS:") && sess.CarrierAge(time.Now()) < 45*time.Second {
		epID := strings.TrimPrefix(failedLabel, "Phantom-TLS:")
		m.recordPhantomFailure(netFP, epID, cause)
	}
	m.PublishXRayEvent(XRayEvent{
		Kind:    "carrier_err",
		Carrier: failedName,
		Node:    failedLabel,
		Detail:  fmt.Sprintf("Carrier %s interrupted (%v); migrating PWP-5 session...", failedName, cause),
	})

	m.mu.Lock()
	cfg := m.cfg
	rootCAs := m.rootCAs
	insecure := m.insecureTest
	var candidates []NodeConfig
	if cfg != nil {
		candidates = m.selectCandidateNodesLocked(role)
	}
	m.mu.Unlock()
	if cfg == nil || sess.Closed() || sess.IsDraining() {
		return
	}

	profile := strings.ToLower(strings.TrimSpace(cfg.TransportProfile))
	if profile == "" {
		profile = "auto"
	}
	pref := strings.TrimSpace(cfg.PreferredRegion)
	isAutoRegion := pref == "" || strings.EqualFold(pref, "auto")
	strictRegion := cfg.FailClosedRegion && !isAutoRegion

	isSoftDegrade := failed == nil && errors.Is(cause, errPWP5SoftDegradation)
	if failed == nil && originHost != "" && (activeCarrier == "phantom-tls" || activeCarrier == "pwp5-mux") {
		preUnacked := sess.OldestUnackedAge(time.Now())
		m.markPhantomHostDegraded(originHost, phantomHostDegradedTTL)
		if profile == "auto" && !strictRegion && isAutoRegion {
			mbbCtx, mbbCancel := context.WithTimeout(m.stopCtx, 9*time.Second)
			newSess, newHydra, newLabel, newOrigin, newCarrierName, mbbErr := m.dialFreshPWP5SessionForSlotWithOpts(
				mbbCtx,
				role,
				false,
				isBulk,
				pwp5DialOpts{excludeOriginHost: originHost, skipDegraded: true},
			)
			mbbCancel()
			if mbbErr == nil && newSess != nil {
				m.mu.Lock()
				curCfg := m.cfg
				m.mu.Unlock()
				stillAuto := curCfg != nil
				if stillAuto {
					curProf := strings.ToLower(strings.TrimSpace(curCfg.TransportProfile))
					curPref := strings.TrimSpace(curCfg.PreferredRegion)
					stillAuto = (curProf == "" || curProf == "auto") && (curPref == "" || strings.EqualFold(curPref, "auto"))
				}
				hardCut := errors.Is(cause, errPWP5ProactiveStall) ||
					errors.Is(cause, errPWP5PingWatchdog) ||
					preUnacked >= 4*time.Second ||
					sess.OldestUnackedAge(time.Now()) >= 4*time.Second
				var oldBulk *PWP5Session
				var oldBulkOrigin string
				committed := false
				m.pwp5Mu.Lock()
				if !m.isStopped() && stillAuto && !sess.Closed() && !sess.IsDraining() && !newSess.Closed() &&
					newOrigin != "" && !strings.EqualFold(newOrigin, originHost) {
					if isBulk {
						if m.pwp5BulkSess == sess {
							m.pwp5BulkSess = newSess
							m.pwp5BulkHydra = newHydra
							m.pwp5BulkLabel = newLabel
							m.pwp5BulkOriginHost = newOrigin
							m.pwp5BulkLastUsedNano.Store(time.Now().UnixNano())
							committed = true
						}
					} else if m.pwp5Sess == sess {
						m.pwp5Sess = newSess
						m.pwp5Hydra = newHydra
						m.pwp5Label = newLabel
						m.pwp5OriginHost = newOrigin
						if m.pwp5BulkSess != nil && !strings.EqualFold(m.pwp5BulkOriginHost, newOrigin) {
							oldBulk = m.pwp5BulkSess
							oldBulkOrigin = m.pwp5BulkOriginHost
							m.pwp5BulkSess = nil
							m.pwp5BulkHydra = nil
							m.pwp5BulkLabel = ""
							m.pwp5BulkOriginHost = ""
						}
						committed = true
					}
				}
				m.pwp5Mu.Unlock()
				if committed {
					if !isBulk {
						m.mu.Lock()
						m.activeProto = "PWP-5/" + newCarrierName
						m.lastConnectErr = ""
						m.mu.Unlock()
					}
					m.failoverCount.Add(1)
					m.retireDrainingSession(sess, hardCut)
					if !isBulk && oldBulk != nil {
						m.retireDrainingSession(oldBulk, hardCut && strings.EqualFold(oldBulkOrigin, originHost))
					}
					m.PublishXRayEvent(XRayEvent{
						Kind:    "migration",
						Carrier: newCarrierName,
						Node:    newLabel,
						Detail:  fmt.Sprintf("Cross-origin Make-Before-Break failover from degraded %s -> %s", failedLabel, newLabel),
					})
					return
				}
				_ = newSess.Close()
			}
		}
		if isSoftDegrade && !sess.Closed() && !sess.IsDraining() {
			m.PublishXRayEvent(XRayEvent{
				Kind:    "watchdog",
				Carrier: activeCarrier,
				Node:    failedLabel,
				Detail:  fmt.Sprintf("Soft degradation on %s; no healthier alternative origin reachable, keeping live session", failedLabel),
			})
			return
		}
	}

	var pqHint *bool
	if m.netProfiles != nil {
		if ent, ok := m.netProfiles.Get(netFP); ok {
			pqHint = ent.PQSupported
		}
	}

	ticket := sess.ResumeTicket()
	if len(ticket) != PWP5ResumeTicketWireLen {
		_ = sess.Close()
		clearSlotIfSame(sess)
		return
	}
	ackBase, sackMask := sess.PeekAckState()
	sid := sess.SessionID()
	uuid := normalizeWireUUID(cfg.ClientUUID)
	hwid := sess.HWID()
	edgeSecret := resolvePWP5EdgeSecret(cfg)
	utlsProf := "chrome"
	if cfg.V2.UTLSProfile != "" {
		utlsProf = cfg.V2.UTLSProfile
	}
	dialCtrl := m.getDialControl()
	workers := 3
	extDesync := DetectExternalPacketDesyncTool() != ""
	hasRxGapFn := func() bool {
		return sess.RxOutOfOrderLen() > 0
	}

	switchToCarrier := func(newCarrier PWP5Carrier, hydraCarrier *Hydra16ClientCarrier, newLabel, protoName string) bool {
		if newCarrier == nil {
			return false
		}
		if sess.Closed() || sess.IsDraining() {
			_ = newCarrier.Close()
			return false
		}
		if sErr := sess.SwitchCarrierWithPeerAck(newCarrier, 0, 0, false); sErr == nil {
			_ = sess.SendPing()
			updatedActive := false
			m.pwp5Mu.Lock()
			if isBulk {
				if m.pwp5BulkSess == sess {
					m.pwp5BulkHydra = hydraCarrier
					m.pwp5BulkLabel = newLabel
					updatedActive = true
				}
			} else {
				if m.pwp5Sess == sess {
					m.pwp5Hydra = hydraCarrier
					m.pwp5Label = newLabel
					updatedActive = true
				}
			}
			m.pwp5Mu.Unlock()
			if updatedActive && !isBulk {
				m.mu.Lock()
				m.activeProto = protoName
				m.mu.Unlock()
			}
			m.failoverCount.Add(1)
			return true
		}
		_ = newCarrier.Close()
		return false
	}

	tryPhantomVT := func(roundCtx context.Context, vt V5TransportEntry) bool {
		if m.isPhantomNegCached(netFP, vt.ID) {
			return false
		}
		donorSNIs := m.orderPhantomDonorSNIs(netFP, vt)
		var lastErr error
		for _, candSNI := range donorSNIs {
			if roundCtx.Err() != nil {
				return false
			}
				vtPub, _, pubErr := ParseX25519PubB64(vt.Pub)
				if pubErr != nil {
					lastErr = fmt.Errorf("phantomtls resume v5 %s pub: %w", vt.ID, pubErr)
					continue
				}
				ptCfg := PhantomTLSClientConfig{
				Address:            vt.Endpoint,
				DonorSNI:           candSNI,
				UTLSProfile:        utlsProf,
				PreservePQ:         pqHint,
				DPIProfile:         DPIProfile(cfg.V2.DPIProfile),
				EnableSplit:        !extDesync,
				DonorRootCAs:       rootCAs,
				InsecureSkipVerify: insecure,
				EdgeSecret:         resolveV5EdgeSecret(vt, edgeSecret),
				ServerStaticPub:    vtPub,
				ProtoVer:           vt.ProtoVer,
				UUID:               uuid,
				HWID:               hwid,
				DialControl:        dialCtrl,
			}
			// Single-Conn Speculative Resume (removes double 36KB+Resume dial latency during recovery).
			res, err := DialPhantomTLSResume(roundCtx, ptCfg, sid, ackBase, sackMask, ticket)
			if err == nil && res != nil && res.Carrier != nil {
				m.recordPhantomSuccess(netFP, vt.ID)
				if len(donorSNIs) > 1 {
					m.recordPhantomSuccess(netFP, phantomSNINegKey(vt.ID, candSNI))
				}
				return switchToCarrier(res.Carrier, nil, "Phantom-TLS:"+vt.ID, "PWP-5/phantom-tls")
			}
			if err != nil && roundCtx.Err() == nil {
				lastErr = err
				if len(donorSNIs) > 1 {
					m.recordPhantomFailure(netFP, phantomSNINegKey(vt.ID, candSNI), err)
				}
			}
		}
		if lastErr != nil && roundCtx.Err() == nil {
			m.recordPhantomFailure(netFP, vt.ID, lastErr)
		}
		return false
	}

	tryDirectMuxNode := func(roundCtx context.Context, n NodeConfig) bool {
		if strings.TrimSpace(n.Host) == "" {
			return false
		}
		port := n.Port
		if port <= 0 {
			port = 443
		}
		sni := nodeEffectiveSNI(n, n.Host)
		sec := nodeEffectiveSecret(n, edgeSecret)
		if sec == "" {
			return false
		}
		hosts := m.resolveNodeHostIPs(roundCtx, n.Host)
		if len(hosts) == 0 {
			return false
		}
		addr := net.JoinHostPort(hosts[0], strconv.Itoa(port))
		nPins := nodeEffectivePins(n, cfg)
		reqPin := nodeRequirePin(n, nPins, rootCAs, insecure, false)
		nodePub, _, pubErr := ParseX25519PubB64(n.Pub)
		if pubErr != nil {
			return false
		}
		c, _, _, _, err := DialPWP5DirectMuxResume(roundCtx, addr, sni, utlsProf, sec, uuid, hwid, nodePub, DPIProfile(cfg.V2.DPIProfile), n.Frag && !extDesync, nPins, reqPin, rootCAs, insecure, dialCtrl, sid, ackBase, sackMask, ticket)
		if err == nil && c != nil {
			return switchToCarrier(c, nil, "PWP5-Mux:"+n.Name, "PWP-5/pwp5-mux")
		}
		return false
	}

	tryHydraNode := func(roundCtx context.Context, n NodeConfig) bool {
		nodePub, _, pubErr := ParseX25519PubB64(n.Pub)
		if pubErr != nil {
			return false
		}
		syncPath, sni, sec, anycast, requirePin, port := m.buildHydra16NodeParams(roundCtx, n, edgeSecret, cfg, rootCAs, insecure)
		nPins := nodeEffectivePins(n, cfg)
		canaryFn := m.buildHydra16CanaryFn(n, port, sni, utlsProf, uuid, hwid, insecure, nPins, rootCAs, anycast, isBulk)
		res, err := DialHydra16Resume(roundCtx, Hydra16ClientConfig{
			SNI:                 sni,
			AnycastIPs:          anycast,
			SyncPath:            syncPath,
			UUID:                uuid,
			HWID:                hwid,
			EdgeSecret:          sec,
			ServerStaticPub:     nodePub,
			UTLSProfile:         utlsProf,
			DPIProfile:          DPIProfile(cfg.V2.DPIProfile),
			EnableSplit:         n.Frag && !extDesync,
			Pins:                nPins,
			RequirePin:          requirePin,
			RootCAs:             rootCAs,
			InsecureTestOnly:    insecure,
			Workers:             workers,
			CanaryInterval:      3 * time.Minute,
			CanaryProbeFunc:     canaryFn,
			DialControl:         dialCtrl,
			DialControlProvider: m.getDialControl,
			ActiveStreamsFunc:   sess.ActiveStreamCount,
			HasRxGapFunc:        hasRxGapFn,
		}, sid, ackBase, sackMask, ticket)
		if err == nil && res != nil && res.Carrier != nil {
			return switchToCarrier(res.Carrier, res.Carrier, "Hydra-16:"+n.Name, "PWP-5/hydra-16")
		}
		return false
	}

	orderedHydra := orderHydra16CandidatesForRegionStrict(candidates, cfg.PreferredRegion, strictRegion)
	v5ResumePool := cfg.V5Transports
	migAuto := strings.TrimSpace(cfg.PreferredRegion) == "" || strings.EqualFold(strings.TrimSpace(cfg.PreferredRegion), "auto")
	if migAuto && !isEmergencyOriginHost(cfg, originHost) && hasNonEmergencyV5OrNodes(v5ResumePool, candidates) {
		v5ResumePool = filterEmergencyV5(v5ResumePool, false)
		candidates = filterEmergencyNodes(candidates, false)
	}
	if originHost != "" {
		filteredOriginV5 := make([]V5TransportEntry, 0, len(v5ResumePool))
		for _, vt := range v5ResumePool {
			vtHost, _ := parseV5EndpointHostPort(vt.Endpoint)
			if strings.EqualFold(vtHost, originHost) {
				filteredOriginV5 = append(filteredOriginV5, vt)
			}
		}
		v5ResumePool = filteredOriginV5
	}
	orderedV5 := orderV5TransportsByRegionStrictWithCtrl(v5ResumePool, cfg.PreferredRegion, strictRegion, dialCtrl)
	var directMuxNodes, directHydraNodes, cfHydraNodes []NodeConfig
	for _, n := range candidates {
		if strings.TrimSpace(n.Host) == "" {
			continue
		}
		if !isWSHost(n) && n.PWP5 && n.Mux && n.Port != 25443 {
			if originHost == "" || strings.EqualFold(strings.TrimSpace(n.Host), originHost) {
				directMuxNodes = append(directMuxNodes, n)
			}
		}
	}
	for _, n := range orderedHydra {
		if n.Port == 25443 || (!n.PWP5 && strings.TrimSpace(n.Hydra16) == "") {
			continue
		}
		if isWSHost(n) {
			// Only send ResumeTicket to CF if CF points to same origin or no origin filter applies.
			if originHost == "" || strings.EqualFold(strings.TrimSpace(n.Host), originHost) {
				cfHydraNodes = append(cfHydraNodes, n)
			}
		} else if originHost == "" || strings.EqualFold(strings.TrimSpace(n.Host), originHost) {
			directHydraNodes = append(directHydraNodes, n)
		}
	}

	hasPhantomCand := false
	if profile == "auto" {
		for _, vt := range orderedV5 {
			if !isPhantomTLSCarrier(vt.Carrier) || strings.TrimSpace(vt.Endpoint) == "" {
				continue
			}
			vtHost, _ := parseV5EndpointHostPort(vt.Endpoint)
			if originHost != "" && !strings.EqualFold(vtHost, originHost) {
				continue
			}
			hasPhantomCand = true
			break
		}
	}
	hasDirectMuxCand := profile == "auto" && len(directMuxNodes) > 0
	hasAnyCandidate := hasPhantomCand || hasDirectMuxCand || len(directHydraNodes) > 0 || len(cfHydraNodes) > 0
	for round := 0; round < 2; round++ {
		if round > 0 {
			if !hasAnyCandidate {
				break
			}
			pause := time.Duration(round) * 600 * time.Millisecond
			select {
			case <-m.stopCh:
				return
			case <-sess.Done():
				return
			case <-time.After(pause):
			}
		}
		if sess.Closed() || sess.IsDraining() || m.isStopped() {
			return
		}
		roundCtx, roundCancel := context.WithTimeout(m.stopCtx, 6*time.Second)

		var deferredFailed []func() bool

		// Tier 1: Non-penalized Phantom-TLS (only in Auto profile).
		if profile == "auto" {
			for _, vt := range orderedV5 {
				if !isPhantomTLSCarrier(vt.Carrier) || strings.TrimSpace(vt.Endpoint) == "" {
					continue
				}
				vtHost, _ := parseV5EndpointHostPort(vt.Endpoint)
				if originHost != "" && !strings.EqualFold(vtHost, originHost) {
					continue
				}
				lbl := "Phantom-TLS:" + vt.ID
				if failedLabel != "" && lbl == failedLabel {
					vtCopy := vt
					deferredFailed = append(deferredFailed, func() bool { return tryPhantomVT(roundCtx, vtCopy) })
					continue
				}
				if tryPhantomVT(roundCtx, vt) {
					roundCancel()
					return
				}
			}
		}

		// Tier 2: Direct PWP5DirectMux (Auto only).
		if profile == "auto" {
			for _, n := range directMuxNodes {
				lbl := "PWP5-Mux:" + n.Name
				if failedLabel != "" && lbl == failedLabel {
					nCopy := n
					deferredFailed = append(deferredFailed, func() bool { return tryDirectMuxNode(roundCtx, nCopy) })
					continue
				}
				if tryDirectMuxNode(roundCtx, n) {
					roundCancel()
					return
				}
			}
		}

		tryHydraList := func(list []NodeConfig) bool {
			for _, n := range list {
				lbl := "Hydra-16:" + n.Name
				if failedLabel != "" && lbl == failedLabel {
					nCopy := n
					deferredFailed = append(deferredFailed, func() bool { return tryHydraNode(roundCtx, nCopy) })
					continue
				}
				if tryHydraNode(roundCtx, n) {
					return true
				}
			}
			return false
		}

		// Tier 3 & 4: When direct TCP/Phantom-TLS failed (e.g. ASN 16KB throttling), prefer Anycast/CDN Hydra-16
		// (manifest v5_transports hydra-16 first, then CF Hydra-16) ahead of 1-IP direct Hydra-16 unless CF itself is known clamped.
		tryV5Hydra := func() bool {
			for _, vt := range orderedV5 {
				if !isHydra16Carrier(vt.Carrier) || (strings.TrimSpace(vt.Endpoint) == "" && len(vt.AnycastIPs) == 0) {
					continue
				}
				vtHost, _ := parseV5EndpointHostPort(vt.Endpoint)
				if originHost != "" && vtHost != "" && !strings.EqualFold(vtHost, originHost) {
					continue
				}
				if _, _, pubErr := ParseX25519PubB64(vt.Pub); pubErr != nil {
					continue
				}
				syncPath, sni, hostHdr, sec, anycast, pins, requirePin, staticPub, _ := m.buildHydra16V5Params(roundCtx, vt, edgeSecret, cfg, rootCAs, insecure)
				if len(anycast) == 0 {
					continue
				}
				res, err := DialHydra16Resume(roundCtx, Hydra16ClientConfig{
					SNI:                 sni,
					HostHeader:          hostHdr,
					AnycastIPs:          anycast,
					SyncPath:            syncPath,
					UUID:                uuid,
					HWID:                hwid,
					EdgeSecret:          sec,
					ServerStaticPub:     staticPub,
					UTLSProfile:         utlsProf,
					DPIProfile:          DPIProfile(cfg.V2.DPIProfile),
					EnableSplit:         !extDesync,
					Pins:                pins,
					RequirePin:          requirePin,
					RootCAs:             rootCAs,
					InsecureTestOnly:    insecure,
					Workers:             workers,
					CanaryInterval:      3 * time.Minute,
					DialControl:         dialCtrl,
					DialControlProvider: m.getDialControl,
					ActiveStreamsFunc:   sess.ActiveStreamCount,
					HasRxGapFunc:        hasRxGapFn,
				}, sid, ackBase, sackMask, ticket)
				if err == nil && res != nil && res.Carrier != nil {
					lbl := "Hydra-16:" + vt.ID
					if vt.ID == "" {
						lbl = "Hydra-16:" + hostHdr
					}
					return switchToCarrier(res.Carrier, res.Carrier, lbl, "PWP-5/hydra-16")
				}
			}
			return false
		}
		if profile == "ip-bypass" || !m.isNetwork16KBClamped(netFP) {
			if tryV5Hydra() || tryHydraList(cfHydraNodes) || tryHydraList(directHydraNodes) {
				roundCancel()
				return
			}
		} else {
			if tryV5Hydra() || tryHydraList(directHydraNodes) || tryHydraList(cfHydraNodes) {
				roundCancel()
				return
			}
		}

		// Fallback: retry the demoted failed node only if all healthy alternatives failed.
		for _, fn := range deferredFailed {
			if fn() {
				roundCancel()
				return
			}
		}

		roundCancel()
	}

	// All resume attempts failed: penalize failed direct non-WS Hydra-16 origin so the fresh reconnect tries alternatives first,
	// then drop orphaned client handle cleanly so next OpenStream reconnects.
	if strings.HasPrefix(failedLabel, "Hydra-16:") && originHost != "" {
		originLower := strings.ToLower(strings.TrimSpace(originHost))
		failedIsWS := strings.HasPrefix(originLower, "ws.")
		penPort := 443
		failedNodeName := strings.TrimPrefix(failedLabel, "Hydra-16:")
		for _, n := range candidates {
			if n.Name == failedNodeName {
				if isWSHost(n) {
					failedIsWS = true
				}
				if n.Port > 0 {
					penPort = n.Port
				}
				break
			}
		}
		if !failedIsWS {
			RecordHydra16AnycastPenalty(net.JoinHostPort(strings.TrimSpace(originHost), strconv.Itoa(penPort)), time.Now())
		}
	}
	if !m.isStopped() && originHost != "" && !strings.HasPrefix(strings.ToLower(strings.TrimSpace(originHost)), "ws.") {
		m.markPhantomHostDegraded(originHost, phantomHostDegradedTTL)
	}
	_ = sess.Close()
	clearSlotIfSame(sess)
}

// SwitchRegion cleanly switches active exit region using Make-Before-Break draining (default)
// or Hard Cut (for OAuth / 403). When failClosed is true and target region is unreachable,
// existing wrong-region sessions are torn down and ErrRegionUnavailable is returned.
func (m *MuxManager) SwitchRegion(ctx context.Context, region string, failClosed bool, hardCut bool) error {
	if m == nil || m.isStopped() {
		return errors.New("mux manager closed")
	}
	norm := strings.TrimSpace(region)
	if norm == "" {
		norm = "auto"
	}

	m.mu.Lock()
	var cfgCopy *EngineConfig
	if m.cfg != nil {
		cfgCopy = m.cfg.Clone()
		cfgCopy.PreferredRegion = norm
		cfgCopy.FailClosedRegion = failClosed
		m.cfg = cfgCopy
	}
	m.mu.Unlock()

	aiSess, aiLabel := m.ActivePWP5Session()
	if aiSess == nil {
		m.pwp5Mu.Lock()
		oldBulk := m.pwp5BulkSess
		if oldBulk != nil {
			m.pwp5BulkSess = nil
			m.pwp5BulkHydra = nil
			m.pwp5BulkLabel = ""
			m.pwp5BulkOriginHost = ""
		}
		m.pwp5Mu.Unlock()
		if oldBulk != nil {
			m.retireDrainingSession(oldBulk, hardCut)
		}
		m.clearAuxSlot(hardCut)
		return nil
	}
	if !strings.EqualFold(norm, "auto") && regionTokenMatch("", aiLabel, norm) && !hardCut {
		// Clear/drain any cross-country or stale aux slot BEFORE returning early on pinned region switch.
		m.clearAuxSlot(hardCut)
		return nil
	}

	m.pwp5DialMu.Lock()
	defer m.pwp5DialMu.Unlock()

	dialCtx := ctx
	if dialCtx == nil {
		dialCtx = m.stopCtx
	}
	var cancel context.CancelFunc
	if _, hasDL := dialCtx.Deadline(); !hasDL {
		dialCtx, cancel = context.WithTimeout(dialCtx, 9*time.Second)
		defer cancel()
	}

	newSess, newHydra, newLabel, newOrigin, newCarrierName, err := m.dialFreshPWP5SessionForSlot(dialCtx, "ai", true, false)
	if err != nil {
		if failClosed {
			m.closePWP5Session()
			m.mu.Lock()
			for r, s := range m.sessions {
				if s != nil {
					_ = s.Close()
				}
				delete(m.sessions, r)
			}
			if m.standby != nil {
				_ = m.standby.Close()
				m.standby = nil
			}
			m.lastPingSess = nil
			m.lastPingMs = 0
			m.mu.Unlock()
			if m.mediaPool != nil {
				m.mediaPool.CloseAll()
			}
		}
		return err
	}
	if m.isStopped() {
		_ = newSess.Close()
		return errors.New("mux manager closed")
	}

	m.pwp5Mu.Lock()
	oldSess := m.pwp5Sess
	oldBulk := m.pwp5BulkSess
	m.pwp5Sess = newSess
	m.pwp5Hydra = newHydra
	m.pwp5Label = newLabel
	m.pwp5OriginHost = newOrigin
	m.pwp5BulkSess = nil
	m.pwp5BulkHydra = nil
	m.pwp5BulkLabel = ""
	m.pwp5BulkOriginHost = ""
	m.pwp5Mu.Unlock()

	m.mu.Lock()
	m.activeProto = "PWP-5/" + newCarrierName
	m.lastConnectErr = ""
	m.mu.Unlock()

	m.retireDrainingSession(oldSess, hardCut)
	m.retireDrainingSession(oldBulk, hardCut)
	m.clearAuxSlot(hardCut)

	m.PublishXRayEvent(XRayEvent{
		Kind:    "migration",
		Carrier: newCarrierName,
		Node:    newLabel,
		Detail:  fmt.Sprintf("Region switched to %s (%s, hardCut=%v)", norm, newLabel, hardCut),
	})
	return nil
}

// SwitchTransportProfile applies auto/stealth/ip-bypass live without restarting LocalProxy, WinINet, TUN, or DoH.
// SwitchTransportProfile applies auto/stealth/ip-bypass live without restarting LocalProxy, WinINet, TUN, or DoH.
func (m *MuxManager) SwitchTransportProfile(ctx context.Context, profile string, dpiProfile DPIProfile) error {
	return m.switchTransportProfileInternal(ctx, profile, dpiProfile, false)
}

// ForceReconnectProfile opens a brand-new Make-Before-Break PWP-5 session for profile without trying to resume a wedged session.
func (m *MuxManager) ForceReconnectProfile(ctx context.Context, profile string, dpiProfile DPIProfile) error {
	return m.switchTransportProfileInternal(ctx, profile, dpiProfile, true)
}

func (m *MuxManager) switchTransportProfileInternal(ctx context.Context, profile string, dpiProfile DPIProfile, forceFresh bool) error {
	if m == nil || m.isStopped() {
		return errors.New("mux manager closed")
	}
	norm := strings.ToLower(strings.TrimSpace(profile))
	if norm == "" {
		norm = "auto"
	}

	m.mu.Lock()
	var cfg *EngineConfig
	if m.cfg != nil {
		cfg = m.cfg.Clone()
		cfg.TransportProfile = norm
		cfg.V2.DPIProfile = int(dpiProfile)
		m.cfg = cfg
	}
	rootCAs := m.rootCAs
	insecure := m.insecureTest
	candidates := m.selectCandidateNodesLocked("ai")
	m.mu.Unlock()

	if cfg == nil {
		return nil
	}

	m.pwp5DialMu.Lock()
	defer m.pwp5DialMu.Unlock()

	sess, _ := m.ActivePWP5Session()

	baseCtx := ctx
	if baseCtx == nil {
		baseCtx = m.stopCtx
	}

	m.pwp5Mu.Lock()
	originHost := m.pwp5OriginHost
	m.pwp5Mu.Unlock()

	uuid := normalizeWireUUID(cfg.ClientUUID)
	edgeSecret := resolvePWP5EdgeSecret(cfg)
	utlsProf := "chrome"
	if cfg.V2.UTLSProfile != "" {
		utlsProf = cfg.V2.UTLSProfile
	}
	dialCtrl := m.getDialControl()
	extDesync := DetectExternalPacketDesyncTool() != ""
	netFP := m.currentNetFingerprint()
	pqHint := m.hydrateNetProfileHints(netFP)
	isAutoRegion := strings.TrimSpace(cfg.PreferredRegion) == "" || strings.EqualFold(strings.TrimSpace(cfg.PreferredRegion), "auto")

	tryHotSwap := func(newCarrier PWP5Carrier, hc *Hydra16ClientCarrier, newLabel, protoName string) bool {
		m.pwp5Mu.Lock()
		canSwap := sess != nil && m.pwp5Sess == sess && !sess.Closed() && !sess.IsDraining()
		m.pwp5Mu.Unlock()
		if !canSwap {
			_ = newCarrier.Close()
			return false
		}
		if sErr := sess.SwitchCarrierWithPeerAck(newCarrier, 0, 0, false); sErr != nil {
			_ = newCarrier.Close()
			return false
		}
		var oldBulk *PWP5Session
		updated := false
		m.pwp5Mu.Lock()
		if m.pwp5Sess == sess && !sess.Closed() && !sess.IsDraining() {
			m.pwp5Hydra = hc
			m.pwp5Label = newLabel
			oldBulk = m.pwp5BulkSess
			m.pwp5BulkSess = nil
			m.pwp5BulkHydra = nil
			m.pwp5BulkLabel = ""
			m.pwp5BulkOriginHost = ""
			updated = true
		}
		m.pwp5Mu.Unlock()
		if updated {
			m.mu.Lock()
			m.activeProto = protoName
			m.mu.Unlock()
			if oldBulk != nil {
				m.retireDrainingSession(oldBulk, false)
			}
			m.clearAuxSlot(false)
			return true
		}
		return false
	}

	// Try true 0-drop same-origin carrier hot-swap first (skipping degraded origins when returning to AUTO).
	if !forceFresh && sess != nil && originHost != "" && !(norm == "auto" && isAutoRegion && m.isPhantomHostDegraded(originHost)) {
		ticket := sess.ResumeTicket()
		if len(ticket) == PWP5ResumeTicketWireLen {
			ackBase, sackMask := sess.PeekAckState()
			sid := sess.SessionID()
			hwid := sess.HWID()
			resumeCtx, resumeCancel := context.WithTimeout(baseCtx, 5*time.Second)
			if norm == "stealth" {
				for _, n := range orderHydra16CandidatesForRegionStrict(candidates, cfg.PreferredRegion, cfg.FailClosedRegion) {
					if isWSHost(n) || !strings.EqualFold(strings.TrimSpace(n.Host), originHost) {
						continue
					}
					nodePub, _, pubErr := ParseX25519PubB64(n.Pub)
					if pubErr != nil {
						continue
					}
					syncPath, sni, sec, anycast, requirePin, port := m.buildHydra16NodeParams(resumeCtx, n, edgeSecret, cfg, rootCAs, insecure)
					nPins := nodeEffectivePins(n, cfg)
					canaryFn := m.buildHydra16CanaryFn(n, port, sni, utlsProf, uuid, hwid, insecure, nPins, rootCAs, anycast, false)
					res, err := DialHydra16Resume(resumeCtx, Hydra16ClientConfig{
						SNI:                 sni,
						AnycastIPs:          anycast,
						SyncPath:            syncPath,
						UUID:                uuid,
						HWID:                hwid,
						EdgeSecret:          sec,
						ServerStaticPub:     nodePub,
						UTLSProfile:         utlsProf,
						DPIProfile:          dpiProfile,
						EnableSplit:         n.Frag && !extDesync,
						Pins:                nPins,
						RequirePin:          requirePin,
						RootCAs:             rootCAs,
						InsecureTestOnly:    insecure,
						Workers:             3,
						CanaryInterval:      3 * time.Minute,
						CanaryProbeFunc:     canaryFn,
						DialControl:         dialCtrl,
						DialControlProvider: m.getDialControl,
						ActiveStreamsFunc:   sess.ActiveStreamCount,
						HasRxGapFunc:        func() bool { return sess.RxOutOfOrderLen() > 0 },
					}, sid, ackBase, sackMask, ticket)
					if err == nil && res != nil && res.Carrier != nil {
						if tryHotSwap(res.Carrier, res.Carrier, "Hydra-16:"+n.Name, "PWP-5/hydra-16") {
							resumeCancel()
							return nil
						}
					}
				}
			} else if norm == "auto" {
				sameOriginV5 := make([]V5TransportEntry, 0, len(cfg.V5Transports))
				for _, vt := range cfg.V5Transports {
					vtHost, _ := parseV5EndpointHostPort(vt.Endpoint)
					if isPhantomTLSCarrier(vt.Carrier) && strings.EqualFold(vtHost, originHost) {
						sameOriginV5 = append(sameOriginV5, vt)
					}
				}
				for _, vt := range orderV5TransportsByRegionStrictWithCtrl(sameOriginV5, cfg.PreferredRegion, cfg.FailClosedRegion, dialCtrl) {
					vtHost, _ := parseV5EndpointHostPort(vt.Endpoint)
					if !isPhantomTLSCarrier(vt.Carrier) || !strings.EqualFold(vtHost, originHost) {
						continue
					}
					if m.isPhantomNegCached(netFP, vt.ID) {
						continue
					}
					vtPub, _, pubErr := ParseX25519PubB64(vt.Pub)
					if pubErr != nil {
						continue
					}
					ptCfg := PhantomTLSClientConfig{
						Address:            vt.Endpoint,
						DonorSNI:           vt.SNI,
						UTLSProfile:        utlsProf,
						PreservePQ:         pqHint,
						DPIProfile:         dpiProfile,
						EnableSplit:        !extDesync,
						DonorRootCAs:       rootCAs,
						InsecureSkipVerify: insecure,
						EdgeSecret:         resolveV5EdgeSecret(vt, edgeSecret),
						ServerStaticPub:    vtPub,
						ProtoVer:           vt.ProtoVer,
						UUID:               uuid,
						HWID:               hwid,
						DialControl:        dialCtrl,
					}
					res, err := DialPhantomTLSResume(resumeCtx, ptCfg, sid, ackBase, sackMask, ticket)
					if err == nil && res != nil && res.Carrier != nil {
						m.recordPhantomSuccess(netFP, vt.ID)
						if tryHotSwap(res.Carrier, nil, "Phantom-TLS:"+vt.ID, "PWP-5/phantom-tls") {
							resumeCancel()
							return nil
						}
					}
				}
			}
			resumeCancel()
		}
	}

	// Cross-origin profile change, forceFresh reconnect, or resume refusal: Make-Before-Break fresh session swap with its own 10s budget.
	freshCtx, freshCancel := context.WithTimeout(baseCtx, 10*time.Second)
	defer freshCancel()
	newSess, newHydra, newLabel, newOrigin, newCarrierName, err := m.dialFreshPWP5SessionForSlot(freshCtx, "ai", true, false)
	if err != nil {
		return err
	}
	if m.isStopped() {
		_ = newSess.Close()
		return errors.New("mux manager closed")
	}
	m.pwp5Mu.Lock()
	oldSess := m.pwp5Sess
	oldBulk := m.pwp5BulkSess
	m.pwp5Sess = newSess
	m.pwp5Hydra = newHydra
	m.pwp5Label = newLabel
	m.pwp5OriginHost = newOrigin
	m.pwp5BulkSess = nil
	m.pwp5BulkHydra = nil
	m.pwp5BulkLabel = ""
	m.pwp5BulkOriginHost = ""
	m.pwp5Mu.Unlock()

	m.mu.Lock()
	m.activeProto = "PWP-5/" + newCarrierName
	m.mu.Unlock()

	m.retireDrainingSession(oldSess, forceFresh)
	m.retireDrainingSession(oldBulk, forceFresh)
	m.clearAuxSlot(forceFresh)
	return nil
}

func diffManifestOrigins(prevDoc, newDoc *ManifestDocument) (newV5 []V5TransportEntry, newOriginHosts map[string]bool, activeRemoved func(originHost string) bool) {
	oldSet := make(map[string]bool)
	if prevDoc != nil {
		for _, vt := range prevDoc.V5Transports {
			h, _ := parseV5EndpointHostPort(vt.Endpoint)
			if norm := strings.ToLower(strings.TrimSpace(h)); norm != "" {
				oldSet[norm] = true
			}
		}
		for _, n := range prevDoc.Nodes {
			if norm := strings.ToLower(strings.TrimSpace(n.Host)); norm != "" && !strings.HasPrefix(norm, "ws.") {
				oldSet[norm] = true
			}
		}
	}
	newSet := make(map[string]bool)
	newOriginHosts = make(map[string]bool)
	if newDoc != nil {
		for _, vt := range newDoc.V5Transports {
			h, _ := parseV5EndpointHostPort(vt.Endpoint)
			norm := strings.ToLower(strings.TrimSpace(h))
			if norm == "" {
				continue
			}
			newSet[norm] = true
			if prevDoc != nil && isPhantomTLSCarrier(vt.Carrier) && !oldSet[norm] {
				newV5 = append(newV5, vt)
				newOriginHosts[norm] = true
			}
		}
		for _, n := range newDoc.Nodes {
			norm := strings.ToLower(strings.TrimSpace(n.Host))
			if norm == "" || strings.HasPrefix(norm, "ws.") {
				continue
			}
			newSet[norm] = true
			if prevDoc != nil && !oldSet[norm] {
				newOriginHosts[norm] = true
			}
		}
	}
	activeRemoved = func(originHost string) bool {
		if prevDoc == nil || newDoc == nil {
			return false
		}
		norm := strings.ToLower(strings.TrimSpace(originHost))
		if norm == "" || strings.HasPrefix(norm, "ws.") || (isClusterHost(norm) && net.ParseIP(norm) == nil) {
			return false
		}
		return !newSet[norm]
	}
	return newV5, newOriginHosts, activeRemoved
}

func shouldAdoptNewOriginByRTT(curDegraded bool, curRTT v5PhantomRTTEntry, bestNewRTT v5PhantomRTTEntry) bool {
	if !bestNewRTT.ok || bestNewRTT.lossy {
		return false
	}
	if curDegraded || !curRTT.ok || curRTT.lossy {
		return true
	}
	return bestNewRTT.rtt+35*time.Millisecond < curRTT.rtt && bestNewRTT.rtt*10 < curRTT.rtt*7
}

func (m *MuxManager) commitAdoptedSessionMBB(oldSess *PWP5Session, newSess *PWP5Session, newHydra *Hydra16ClientCarrier, newLabel, newOrigin, newCarrierName, detail string) bool {
	if m == nil || oldSess == nil || newSess == nil || m.isStopped() || oldSess.Closed() || oldSess.IsDraining() || newSess.Closed() {
		return false
	}
	var oldBulk *PWP5Session
	var oldAux *PWP5Session
	committed := false
	m.pwp5Mu.Lock()
	if !m.isStopped() && m.pwp5Sess == oldSess && !oldSess.Closed() && !oldSess.IsDraining() && !newSess.Closed() {
		m.pwp5Sess = newSess
		m.pwp5Hydra = newHydra
		m.pwp5Label = newLabel
		m.pwp5OriginHost = newOrigin
		if m.pwp5BulkSess != nil && !strings.EqualFold(m.pwp5BulkOriginHost, newOrigin) {
			oldBulk = m.pwp5BulkSess
			m.pwp5BulkSess = nil
			m.pwp5BulkHydra = nil
			m.pwp5BulkLabel = ""
			m.pwp5BulkOriginHost = ""
		}
		if m.pwp5Aux != nil && (strings.EqualFold(m.pwp5Aux.originHost, newOrigin) || (m.selector != nil && !m.selector.IsHostProviderDegraded(newOrigin, m.pwp5Aux.provider))) {
			oldAux = m.pwp5Aux.sess
			m.pwp5Aux = nil
		}
		committed = true
	}
	m.pwp5Mu.Unlock()
	if !committed {
		return false
	}
	m.mu.Lock()
	m.activeProto = "PWP-5/" + newCarrierName
	m.lastConnectErr = ""
	cfgSnap := m.cfg
	m.mu.Unlock()
	if m.selector != nil {
		m.selector.NotifyConnected("ai", nodeForPWP5Origin(cfgSnap, newOrigin, newLabel))
	}
	m.failoverCount.Add(1)
	m.retireDrainingSession(oldSess, false)
	if oldBulk != nil {
		m.retireDrainingSession(oldBulk, false)
	}
	if oldAux != nil {
		m.retireDrainingSession(oldAux, false)
	}
	m.PublishXRayEvent(XRayEvent{
		Kind:    "migration",
		Carrier: newCarrierName,
		Node:    newLabel,
		Detail:  detail,
	})
	return true
}

func nodeForPWP5Origin(cfg *EngineConfig, originHost, label string) NodeConfig {
	host := strings.TrimSpace(originHost)
	if cfg != nil && host != "" {
		for _, n := range cfg.Nodes {
			if strings.EqualFold(strings.TrimSpace(n.Host), host) {
				cp := cloneNodeConfig(n)
				if cp.Port <= 0 {
					cp.Port = 443
				}
				if cp.Name == "" {
					cp.Name = label
				}
				return cp
			}
		}
		for _, vt := range cfg.V5Transports {
			vtHost, vtPort := parseV5EndpointHostPort(vt.Endpoint)
			if strings.EqualFold(vtHost, host) {
				p := vtPort
				if p <= 0 {
					p = 443
				}
				name := label
				if name == "" {
					name = vt.ID
				}
				return NodeConfig{
					Name:   name,
					Host:   vtHost,
					Port:   p,
					Region: vt.Region,
				}
			}
		}
	}
	if host == "" {
		host = strings.TrimSpace(label)
	}
	return NodeConfig{
		Name: label,
		Host: host,
		Port: 443,
	}
}

func pwp5CandidateNodesForAI(cfg *EngineConfig) []NodeConfig {
	if cfg == nil {
		return nil
	}
	pref := strings.TrimSpace(cfg.PreferredRegion)
	isAutoRegion := pref == "" || strings.EqualFold(pref, "auto")
	strictRegion := cfg.FailClosedRegion && !isAutoRegion

	seen := make(map[string]bool)
	out := make([]NodeConfig, 0, len(cfg.V5Transports)+len(cfg.Nodes))

	for _, vt := range cfg.V5Transports {
		vtHost, vtPort := parseV5EndpointHostPort(vt.Endpoint)
		if vtHost == "" {
			continue
		}
		if strictRegion && !regionTokenMatch(vt.Region, vt.ID, pref) {
			continue
		}
		p := vtPort
		if p <= 0 {
			p = 443
		}
		n := NodeConfig{
			Name:   vt.ID,
			Host:   vtHost,
			Port:   p,
			Region: vt.Region,
		}
		key := nodeEndpointKey(n)
		if key != "" && !seen[key] {
			seen[key] = true
			out = append(out, n)
		}
	}
	for _, n := range cfg.Nodes {
		if strings.TrimSpace(n.Host) == "" {
			continue
		}
		if strictRegion && !regionTokenMatch(n.Region, n.Name, pref) {
			continue
		}
		cp := cloneNodeConfig(n)
		if cp.Port <= 0 {
			cp.Port = 443
		}
		key := nodeEndpointKey(cp)
		if key != "" && !seen[key] {
			seen[key] = true
			out = append(out, cp)
		}
	}
	return out
}

// checkAndMigratePWP5AI queries in-band AI_PULSE over the active PWP-5 session, updates SmartNodeSelector,
// and seamlessly migrates via Make-Before-Break to a verified clean node when the current node is geo-blocked or degraded.
func (m *MuxManager) checkAndMigratePWP5AI(ctx context.Context) {
	if m == nil || m.selector == nil || m.isStopped() {
		return
	}
	aiSess, aiLabel := m.ActivePWP5Session()
	curOrigin := m.ActivePWP5OriginHost()
	if aiSess == nil || aiSess.Closed() || aiSess.IsDraining() {
		return
	}

	m.mu.Lock()
	cfg := m.cfg
	m.mu.Unlock()
	if cfg == nil {
		return
	}

	curNode := nodeForPWP5Origin(cfg, curOrigin, aiLabel)
	if m.selector.StickyAINode() == "" {
		m.selector.NotifyConnected("ai", curNode)
	}

	pCtx, pCancel := context.WithTimeout(ctx, 4*time.Second)
	_, pErr := m.selector.ProbePWP5SessionAIPulse(pCtx, aiSess, curNode)
	pCancel()
	if pErr != nil {
		return
	}

	// Probe active lazy aux slot if open: collapse back to 1 session if primary recovered,
	// or drop aux slot if aux itself degraded for its provider.
	m.pwp5Mu.Lock()
	auxSnap := m.pwp5Aux
	m.pwp5Mu.Unlock()
	auxHealthyForProvider := AIProviderDefault
	if auxSnap != nil && auxSnap.sess != nil && !auxSnap.sess.Closed() && !auxSnap.sess.IsDraining() {
		if !m.selector.IsHostProviderDegraded(curOrigin, auxSnap.provider) {
			m.clearAuxSlot(false)
		} else {
			aCtx, aCancel := context.WithTimeout(ctx, 4*time.Second)
			_, aErr := m.selector.ProbePWP5SessionAIPulse(aCtx, auxSnap.sess, nodeForPWP5Origin(cfg, auxSnap.originHost, auxSnap.label))
			aCancel()
			if aErr == nil && m.selector.IsHostProviderDegraded(auxSnap.originHost, auxSnap.provider) {
				m.clearAuxSlot(false)
				m.setAuxCooldown(auxSnap.provider, m.auxCooldownTTL())
			} else {
				auxHealthyForProvider = auxSnap.provider
			}
		}
	}

	// Never migrate primary exit IP mid-OAuth window.
	if m.oauthActive.Load() {
		return
	}

	// If primary is only degraded for 1 provider and a healthy aux slot already covers it,
	// preserve primary stability instead of churning active streams.
	degradedProvs, healthyProvs := m.selector.ProviderCountsForHost(curOrigin)
	if len(degradedProvs) == 1 && len(healthyProvs) >= 1 && auxHealthyForProvider == degradedProvs[0] {
		return
	}

	candidates := pwp5CandidateNodesForAIWithPolicy(cfg)
	if len(candidates) <= 1 || !m.selector.ShouldMigrateAI(candidates) {
		return
	}

	if !m.pwp5UpgradeRunning.CompareAndSwap(false, true) {
		return
	}
	defer m.pwp5UpgradeRunning.Store(false)

	m.pwp5Mu.Lock()
	stillSame := !m.isStopped() && m.pwp5Sess == aiSess && !aiSess.Closed() && !aiSess.IsDraining()
	m.pwp5Mu.Unlock()
	if !stillSame {
		return
	}

	mbbCtx, mbbCancel := context.WithTimeout(ctx, 9*time.Second)
	dialFn := m.dialFreshPWP5SessionForSlotWithOpts
	if m.pwp5DialFreshOverride != nil {
		dialFn = m.pwp5DialFreshOverride
	}
	newSess, newHydra, newLabel, newOrigin, newCarrierName, err := dialFn(
		mbbCtx,
		"ai",
		true,
		false,
		pwp5DialOpts{excludeOriginHost: curOrigin, excludeOriginHosts: []string{curOrigin}, skipDegraded: true},
	)
	mbbCancel()
	if err != nil || newSess == nil {
		return
	}

	newNode := nodeForPWP5Origin(cfg, newOrigin, newLabel)
	pCtx2, pCancel2 := context.WithTimeout(ctx, 4*time.Second)
	newPulse, pErr2 := m.selector.ProbePWP5SessionAIPulse(pCtx2, newSess, newNode)
	pCancel2()
	if pErr2 == nil && isAIPulseDegraded(newPulse) {
		_ = newSess.Close()
		return
	}

	if !m.commitAdoptedSessionMBB(aiSess, newSess, newHydra, newLabel, newOrigin, newCarrierName,
		fmt.Sprintf("AI-Pulse migration off degraded node %s -> %s", aiLabel, newLabel)) {
		_ = newSess.Close()
	}
}

// ReevaluateManifestUpdate evaluates newly added or removed servers from a refreshed manifest
// and smoothly adopts faster/healthy new servers or migrates away from removed ones via Make-Before-Break.
func (m *MuxManager) ReevaluateManifestUpdate(prevDoc, newDoc *ManifestDocument) {
	if m == nil || newDoc == nil || m.isStopped() {
		return
	}
	newV5, newOriginHosts, activeRemoved := diffManifestOrigins(prevDoc, newDoc)
	netFP := m.currentNetFingerprint()
	if len(newV5) > 0 {
		for _, vt := range newV5 {
			invalidateV5PhantomRTTForHost(vt.Endpoint)
			vtHost, _ := parseV5EndpointHostPort(vt.Endpoint)
			invalidateV5PhantomRTTForHost(vtHost)
			m.recordPhantomSuccess(netFP, vt.ID)
		}
		if len(newOriginHosts) > 0 {
			m.phantomNegMu.Lock()
			for h := range newOriginHosts {
				delete(m.phantomDegradedHosts, h)
				delete(m.phantomDegradeHistory, h)
			}
			m.phantomNegMu.Unlock()
		}
	}

	m.pwp5Mu.Lock()
	var auxOrigin string
	if m.pwp5Aux != nil && m.pwp5Aux.sess != nil && !m.pwp5Aux.sess.Closed() {
		auxOrigin = m.pwp5Aux.originHost
	}
	m.pwp5Mu.Unlock()
	if auxOrigin != "" && activeRemoved(auxOrigin) {
		m.clearAuxSlot(false)
	}

	aiSess, aiLabel := m.ActivePWP5Session()
	curOrigin := m.ActivePWP5OriginHost()
	if aiSess == nil || aiSess.Closed() || aiSess.IsDraining() {
		return
	}

	if activeRemoved(curOrigin) {
		if !m.pwp5UpgradeRunning.CompareAndSwap(false, true) {
			return
		}
		defer m.pwp5UpgradeRunning.Store(false)
		mbbCtx, mbbCancel := context.WithTimeout(m.stopCtx, 9*time.Second)
		newSess, newHydra, newLabel, newOrigin, newCarrierName, err := m.dialFreshPWP5SessionForSlotWithOpts(
			mbbCtx,
			"ai",
			true,
			false,
			pwp5DialOpts{excludeOriginHost: curOrigin, skipDegraded: true},
		)
		mbbCancel()
		if err == nil && newSess != nil {
			if m.commitAdoptedSessionMBB(aiSess, newSess, newHydra, newLabel, newOrigin, newCarrierName,
				fmt.Sprintf("Migrated off removed server %s -> %s", aiLabel, newLabel)) {
				return
			}
			_ = newSess.Close()
			return
		}
		m.retireDrainingSession(aiSess, false)
		return
	}

	if aiSess.ActiveCarrierName() == "hydra-16" {
		m.TryUpgradeFromHydra16ToPhantomTLS()
		return
	}

	if len(newV5) == 0 {
		return
	}

	m.mu.Lock()
	cfg := m.cfg
	dialCtrl := m.getDialControl()
	m.mu.Unlock()
	if cfg == nil {
		return
	}
	profile := strings.ToLower(strings.TrimSpace(cfg.TransportProfile))
	if profile == "" {
		profile = "auto"
	}
	pref := strings.TrimSpace(cfg.PreferredRegion)
	isAutoRegion := pref == "" || strings.EqualFold(pref, "auto")
	if profile != "auto" || !isAutoRegion || cfg.FailClosedRegion {
		return
	}

	curEndpoint := ""
	for _, vt := range cfg.V5Transports {
		if aiLabel == "Phantom-TLS:"+vt.ID {
			curEndpoint = strings.TrimSpace(vt.Endpoint)
			break
		}
	}
	if curEndpoint == "" && curOrigin != "" {
		curEndpoint = net.JoinHostPort(curOrigin, "443")
	}

	endpoints := make([]string, 0, len(newV5)+1)
	if curEndpoint != "" {
		endpoints = append(endpoints, curEndpoint)
	}
	for _, vt := range newV5 {
		if ep := strings.TrimSpace(vt.Endpoint); ep != "" {
			endpoints = append(endpoints, ep)
		}
	}
	if len(endpoints) == 0 {
		return
	}
	rtts := probeV5PhantomEndpointsRTTWithCtrl(endpoints, dialCtrl)
	var bestNewRTT v5PhantomRTTEntry
	for _, vt := range newV5 {
		ent, ok := rtts[strings.TrimSpace(vt.Endpoint)]
		if !ok || !ent.ok || ent.lossy {
			continue
		}
		if !bestNewRTT.ok || ent.rtt < bestNewRTT.rtt {
			bestNewRTT = ent
		}
	}
	curRTT := rtts[curEndpoint]
	if !shouldAdoptNewOriginByRTT(m.isPhantomHostDegraded(curOrigin), curRTT, bestNewRTT) {
		return
	}

	if !m.pwp5UpgradeRunning.CompareAndSwap(false, true) {
		return
	}
	defer m.pwp5UpgradeRunning.Store(false)

	m.pwp5Mu.Lock()
	stillSame := !m.isStopped() && m.pwp5Sess == aiSess && !aiSess.Closed() && !aiSess.IsDraining()
	m.pwp5Mu.Unlock()
	if !stillSame {
		return
	}

	mbbCtx, mbbCancel := context.WithTimeout(m.stopCtx, 9*time.Second)
	newSess, newHydra, newLabel, newOrigin, newCarrierName, err := m.dialFreshPWP5SessionForSlotWithOpts(
		mbbCtx,
		"ai",
		false,
		false,
		pwp5DialOpts{excludeOriginHost: curOrigin, skipDegraded: true},
	)
	mbbCancel()
	if err != nil || newSess == nil {
		return
	}
	normNewOrigin := strings.ToLower(strings.TrimSpace(newOrigin))
	if !newOriginHosts[normNewOrigin] && !m.isPhantomHostDegraded(curOrigin) {
		_ = newSess.Close()
		return
	}
	if !m.commitAdoptedSessionMBB(aiSess, newSess, newHydra, newLabel, newOrigin, newCarrierName,
		fmt.Sprintf("Adopted faster new server from manifest update: %s -> %s", aiLabel, newLabel)) {
		_ = newSess.Close()
	}
}

// PWP5DiagSnapshot holds the live Diagnostics 2.0 telemetry payload exposed as "pwp5_diag".
type PWP5DiagSnapshot struct {
	Carrier             string   `json:"carrier"`
	Node                string   `json:"node"`
	HydraActiveIP       string   `json:"hydra_active_ip"`
	HydraReqs           int64    `json:"hydra_reqs"`
	HydraBodyStalls     int64    `json:"hydra_body_stalls"`
	HydraDecoyHTML      int64    `json:"hydra_decoy_html"`
	HydraTLSHandshakes  int64    `json:"hydra_tls_handshakes"`
	HydraTLSResumptions int64    `json:"hydra_tls_resumptions"`
	HydraBudget         int      `json:"hydra_budget"`
	HydraTXQueueBytes   int      `json:"hydra_tx_queue_bytes"`
	RxOOOLen            int      `json:"rx_ooo_len"`
	RxOOOGapMs          int64    `json:"rx_ooo_gap_ms"`
	OldestUnackedMs     int64    `json:"oldest_unacked_ms"`
	LastRxAgeMs         int64    `json:"last_rx_age_ms"`
	Retransmits         uint64   `json:"retransmits"`
	AIStreams           int      `json:"ai_streams"`
	BulkStreams         int      `json:"bulk_streams"`
	DPITrace            []string `json:"dpi_trace"`
	PhantomNegCached    []string `json:"phantom_neg_cached"`
}

// DiagSnapshot collects live PWP-5, Hydra-16, DPIAutoTuner, and Phantom-TLS negative-cache telemetry.
func (m *MuxManager) DiagSnapshot() PWP5DiagSnapshot {
	out := PWP5DiagSnapshot{
		DPITrace:         []string{},
		PhantomNegCached: []string{},
	}
	if m == nil {
		return out
	}

	aiSess, aiLabel := m.ActivePWP5Session()
	bulkSess, bulkLabel := m.ActivePWP5BulkSession()

	dispSess := aiSess
	dispLabel := aiLabel
	if dispSess == nil {
		dispSess = bulkSess
		dispLabel = bulkLabel
	}
	if dispSess != nil {
		out.Carrier = dispSess.ActiveCarrierName()
		out.Node = dispLabel
		if _, _, lastRx, _ := dispSess.Stats(); !lastRx.IsZero() {
			if age := time.Since(lastRx).Milliseconds(); age > 0 {
				out.LastRxAgeMs = age
			}
		}
	} else {
		snap := m.Snapshot()
		out.Carrier = snap.Protocol
		out.Node = snap.ActiveNode
	}

	m.pwp5Mu.Lock()
	hydraAI := m.pwp5Hydra
	hydraBulk := m.pwp5BulkHydra
	m.pwp5Mu.Unlock()

	for idx, hc := range []*Hydra16ClientCarrier{hydraAI, hydraBulk} {
		if hc == nil {
			continue
		}
		st := hc.Stats()
		if out.HydraActiveIP == "" && st.ActiveAnycastIP != "" {
			out.HydraActiveIP = st.ActiveAnycastIP
		}
		if idx == 0 || out.HydraBudget == 0 {
			out.HydraBudget = st.SyncBudget
		}
		out.HydraReqs += st.Requests
		out.HydraBodyStalls += st.BodyStalls
		out.HydraDecoyHTML += st.DecoyHTMLs
		out.HydraTLSHandshakes += st.TLSHandshakes
		out.HydraTLSResumptions += st.TLSResumptions
		out.HydraTXQueueBytes += st.TXQueueBytes
	}

	if aiSess != nil {
		out.AIStreams = aiSess.ActiveStreamCount()
		rm := aiSess.ReliabilityMetrics()
		out.RxOOOLen += rm.RxOutOfOrderLen
		out.Retransmits += rm.Retransmits
		if rm.OutOfOrderGapAgeMs > out.RxOOOGapMs {
			out.RxOOOGapMs = rm.OutOfOrderGapAgeMs
		}
		if rm.OldestUnackedAgeMs > out.OldestUnackedMs {
			out.OldestUnackedMs = rm.OldestUnackedAgeMs
		}
	} else {
		m.mu.Lock()
		legacyAI := m.sessions["ai"]
		legacyMedia := m.sessions["media"]
		m.mu.Unlock()
		if legacyAI != nil && !legacyAI.IsClosed() {
			out.AIStreams = legacyAI.ActiveStreamCount()
		}
		if legacyMedia != nil && legacyMedia != legacyAI && !legacyMedia.IsClosed() {
			out.BulkStreams = legacyMedia.ActiveStreamCount()
		}
	}
	if bulkSess != nil {
		out.BulkStreams = bulkSess.ActiveStreamCount()
		rm := bulkSess.ReliabilityMetrics()
		out.RxOOOLen += rm.RxOutOfOrderLen
		out.Retransmits += rm.Retransmits
		if rm.OutOfOrderGapAgeMs > out.RxOOOGapMs {
			out.RxOOOGapMs = rm.OutOfOrderGapAgeMs
		}
		if rm.OldestUnackedAgeMs > out.OldestUnackedMs {
			out.OldestUnackedMs = rm.OldestUnackedAgeMs
		}
	}

	if tuner := m.getAutoTuner(); tuner != nil {
		out.DPITrace = tuner.Trace()
	}
	out.PhantomNegCached = m.activePhantomNegCachedIDs(m.currentNetFingerprint())
	return out
}

// DiagMatrixProbe holds the non-disruptive diagnostic probe result for one target.
type DiagMatrixProbe struct {
	Target            string `json:"target"`
	TCPMs             int64  `json:"tcp_ms"`
	TLSOK             bool   `json:"tls_ok"`
	PhantomOK         bool   `json:"phantom_ok"`
	Probe36KB         bool   `json:"probe36kb"`
	Probe36KBSkipped  bool   `json:"probe36kb_skipped,omitempty"`
	Probe36KBTimedOut bool   `json:"probe36kb_timed_out,omitempty"`
	PinMismatch       bool   `json:"pin_mismatch,omitempty"`
	MitmDetected      bool   `json:"mitm_detected,omitempty"`
	Hydra4KBMs        int64  `json:"hydra4kb_ms"`
	Detail            string `json:"detail"`
}

// DiagMatrixReport is the response contract for GET /__pixelcore/v4/diag-matrix.
type DiagMatrixReport struct {
	DurationMs     int64             `json:"duration_ms"`
	Classification string            `json:"classification"`
	SummaryRU      string            `json:"summary_ru"`
	Probes         []DiagMatrixProbe `json:"probes"`
}

const (
	diagMatrixDirectNLHost = "46.8.112.107"
	diagMatrixStandbyFI    = "78.17.144.143"
	diagMatrixCFHost       = "ws.pixelstore.space"
)

func classifyDiagMatrix(probes []DiagMatrixProbe) (string, string) {
	var (
		directTCP           bool
		directTLS           bool
		directPhantomOK     bool
		directProbe36       bool
		directProbe36Timed  bool
		directFailed        int
		cfTCP               bool
		cfTLS               bool
		cfProbe36           bool
		cfProbe36Skipped    bool
		cfProbe36TimedOut   bool
		cfHydraOK           bool
		anyPinMismatch      bool
		anyMitmDetected     bool
	)
	for _, p := range probes {
		if p.PinMismatch || strings.Contains(p.Detail, ErrCertPinMismatch.Error()) {
			anyPinMismatch = true
		}
		if p.MitmDetected || strings.Contains(p.Detail, ErrMitmDetected.Error()) {
			anyMitmDetected = true
		}
		lower := strings.ToLower(p.Target)
		isCF := strings.Contains(lower, "cloudflare") || strings.Contains(lower, diagMatrixCFHost)
		if isCF {
			if p.TCPMs > 0 {
				cfTCP = true
			}
			if p.TLSOK {
				cfTLS = true
			}
			if p.Probe36KB {
				cfProbe36 = true
			}
			if p.Probe36KBSkipped {
				cfProbe36Skipped = true
			}
			if p.Probe36KBTimedOut || strings.Contains(p.Detail, "probe_timeout") {
				cfProbe36TimedOut = true
			}
			if p.Hydra4KBMs > 0 {
				cfHydraOK = true
			}
			continue
		}
		if p.TCPMs > 0 {
			directTCP = true
		}
		if p.TLSOK {
			directTLS = true
		}
		if p.PhantomOK {
			directPhantomOK = true
		}
		if p.Probe36KB {
			directProbe36 = true
		} else if p.Detail != "sandbox_offline" {
			directFailed++
			if p.Probe36KBTimedOut || strings.Contains(p.Detail, "probe_timeout") {
				directProbe36Timed = true
			}
		}
	}

	if anyPinMismatch && !directProbe36 && !cfProbe36 {
		return "CERT_PIN_MISMATCH", "Не совпал SPKI-пин сертификата узла — обновите манифест или проверьте сеть."
	}
	if anyMitmDetected && !directProbe36 && !cfProbe36 {
		return "AV_SSL_MITM", "Обнаружена подмена TLS-сертификата (антивирус / корпоративный прокси)."
	}
	if !directTCP && !cfTCP {
		return "UNKNOWN", "Нет TCP-связности до диагностических узлов; проверьте интернет-соединение."
	}
	if directProbe36 {
		if cfTCP && !cfProbe36 && !cfProbe36Skipped && !cfProbe36TimedOut {
			if directFailed > 0 {
				return "CF_ONLY_16KB", "16KB-блокировка затронула Cloudflare; один из прямых узлов недоступен, трафик идёт через резервный прямой канал 36KB."
			}
			return "CF_ONLY_16KB", "16KB-блокировка затронула только Cloudflare; прямые каналы проходят 36KB."
		}
		if directFailed > 0 {
			return "HEALTHY", "Один из прямых узлов недоступен; резервный прямой канал 36KB работает стабильно."
		}
		return "HEALTHY", "Сеть в норме: прямой канал и проверка 36KB работают стабильно."
	}
	if (directTCP && !directTLS && !directPhantomOK) && (!cfTCP || !cfTLS) {
		return "SNI_ONLY_BLOCK", "TCP-подключение проходит, но TLS-рукопожатие сбрасывается (блокировка по SNI)."
	}
	if (directTCP && !directTLS && !directPhantomOK) && cfHydraOK {
		return "SNI_ONLY_BLOCK", "Прямой TLS сбрасывается по SNI, но Cloudflare Hydra-16 4KB работает."
	}
	if cfTCP && !cfHydraOK && !cfProbe36 && !cfProbe36TimedOut && (directTLS || directPhantomOK || cfTLS) {
		return "HYDRA_STALL", "Прямой 36KB-канал недоступен и Hydra-16 4KB через Cloudflare зависает."
	}
	if directTCP && (directTLS || directPhantomOK) && !directProbe36 && !directProbe36Timed {
		return "FOREIGN_ASN_16KB", "Прямой TCP+TLS соединяется, но поток обрывается до 36KB (16KB DPI на зарубежном ASN)."
	}
	return "UNKNOWN", "Состояние сети неопределено по результатам матрицы проверок."
}

// RunDiagMatrix executes non-disruptive parallel probes against Direct-NL, Standby-SE, and Cloudflare
// without touching active user streams or mutating session caches.
func (m *MuxManager) RunDiagMatrix(
	ctx context.Context,
	cfg *EngineConfig,
	resolver *DohResolver,
	dialCtrl func(string, string, syscall.RawConn) error,
) DiagMatrixReport {
	var rootCAs *x509.CertPool
	var insecure bool
	var activeStrat *DPIStrategy
	if m != nil {
		m.mu.Lock()
		if cfg == nil {
			cfg = m.cfg
		}
		rootCAs = m.rootCAs
		insecure = m.insecureTest
		m.mu.Unlock()
		if dialCtrl == nil {
			dialCtrl = m.getDialControl()
		}
		if tuner := m.getAutoTuner(); tuner != nil {
			if st, ok := tuner.ActiveStrategyStruct(); ok {
				sc := st
				activeStrat = &sc
			}
		}
	}
	return runDiagMatrixStandaloneWithStrategy(ctx, cfg, resolver, rootCAs, insecure, dialCtrl, activeStrat)
}

func runDiagMatrixStandalone(
	ctx context.Context,
	cfg *EngineConfig,
	resolver *DohResolver,
	rootCAs *x509.CertPool,
	insecure bool,
	dialCtrl func(string, string, syscall.RawConn) error,
) DiagMatrixReport {
	return runDiagMatrixStandaloneWithStrategy(ctx, cfg, resolver, rootCAs, insecure, dialCtrl, nil)
}

func resolveDiagPrimaryDirectTarget(cfg *EngineConfig) diagMatrixTargetSpec {
	if cfg != nil {
		// Derive slot 0 dynamically from non-emergency public fleet nodes first.
		if !cfg.ActiveNode.Emergency && cfg.ActiveNode.Host != "" && !isWSHost(cfg.ActiveNode) && cfg.ActiveNode.Port != 25443 && (net.ParseIP(cfg.ActiveNode.Host) != nil || !isClusterHost(cfg.ActiveNode.Host)) {
			h := strings.TrimSpace(cfg.ActiveNode.Host)
			p := cfg.ActiveNode.Port
			if p <= 0 {
				p = 443
			}
			reg := strings.ToUpper(strings.TrimSpace(cfg.ActiveNode.Region))
			lbl := fmt.Sprintf("Direct (%s:%d)", h, p)
			if reg != "" {
				lbl = fmt.Sprintf("Direct-%s (%s:%d)", reg, h, p)
			}
			spec := resolveDiagDirectTarget(cfg, h, lbl, strings.ToLower(reg))
			if spec.node == nil {
				spec.port = p
			}
			return spec
		}
		for _, allowEmergency := range []bool{false, true} {
			for _, vt := range cfg.V5Transports {
				if vt.Emergency != allowEmergency || !isPhantomTLSCarrier(vt.Carrier) || strings.TrimSpace(vt.Endpoint) == "" {
					continue
				}
				vtHost, vtPort := parseV5EndpointHostPort(vt.Endpoint)
				if vtHost == "" || strings.HasPrefix(strings.ToLower(vtHost), "ws.") {
					continue
				}
				if vtPort <= 0 {
					vtPort = 443
				}
				reg := strings.ToUpper(strings.TrimSpace(vt.Region))
				lbl := fmt.Sprintf("Direct (%s:%d)", vtHost, vtPort)
				if reg != "" {
					lbl = fmt.Sprintf("Direct-%s (%s:%d)", reg, vtHost, vtPort)
				}
				spec := resolveDiagDirectTarget(cfg, vtHost, lbl, strings.ToLower(reg))
				if spec.node == nil {
					spec.port = vtPort
				}
				return spec
			}
			for _, n := range cfg.Nodes {
				h := strings.TrimSpace(n.Host)
				if n.Emergency != allowEmergency || h == "" || isWSHost(n) || (net.ParseIP(h) == nil && isClusterHost(h)) || n.Port == 25443 || (!n.PWP5 && !n.Mux) {
					continue
				}
				p := n.Port
				if p <= 0 {
					p = 443
				}
				reg := strings.ToUpper(strings.TrimSpace(n.Region))
				lbl := fmt.Sprintf("Direct (%s:%d)", h, p)
				if reg != "" {
					lbl = fmt.Sprintf("Direct-%s (%s:%d)", reg, h, p)
				}
				spec := resolveDiagDirectTarget(cfg, h, lbl, strings.ToLower(reg))
				if spec.node == nil {
					spec.port = p
				}
				return spec
			}
		}
	}
	return resolveDiagDirectTarget(cfg, diagMatrixDirectNLHost, "Direct-NL (46.8.112.107:443)", "nl", "netherlands")
}

func runDiagMatrixStandaloneWithStrategy(
	ctx context.Context,
	cfg *EngineConfig,
	resolver *DohResolver,
	rootCAs *x509.CertPool,
	insecure bool,
	dialCtrl func(string, string, syscall.RawConn) error,
	activeStrat *DPIStrategy,
) DiagMatrixReport {
	start := time.Now()
	if ctx == nil {
		ctx = context.Background()
	}
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, 4800*time.Millisecond)
		defer cancel()
	}

	atTarget := resolveDiagPrimaryDirectTarget(cfg)
	seTarget := resolveDiagSecondaryDirectTarget(cfg, atTarget.host, atTarget.port)
	cfTarget := resolveDiagCFTarget(cfg)

	probes := []DiagMatrixProbe{
		{Target: atTarget.label, Detail: "probe_timeout", Probe36KBTimedOut: true},
		{Target: seTarget.label, Detail: "probe_timeout", Probe36KBTimedOut: true},
		{Target: cfTarget.label, Detail: "probe_timeout", Probe36KBTimedOut: true},
	}
	var probesMu sync.Mutex
	var wg sync.WaitGroup
	wg.Add(3)
	go func() {
		defer wg.Done()
		p := probeDiagDirectTargetWithStrategy(ctx, cfg, atTarget, rootCAs, insecure, dialCtrl, activeStrat)
		probesMu.Lock()
		probes[0] = p
		probesMu.Unlock()
	}()
	go func() {
		defer wg.Done()
		p := probeDiagDirectTargetWithStrategy(ctx, cfg, seTarget, rootCAs, insecure, dialCtrl, activeStrat)
		probesMu.Lock()
		probes[1] = p
		probesMu.Unlock()
	}()
	go func() {
		defer wg.Done()
		p := probeDiagCFTarget(ctx, cfg, cfTarget, resolver, rootCAs, insecure, dialCtrl)
		probesMu.Lock()
		probes[2] = p
		probesMu.Unlock()
	}()

	doneCh := make(chan struct{})
	go func() {
		wg.Wait()
		close(doneCh)
	}()
	select {
	case <-doneCh:
	case <-ctx.Done():
		select {
		case <-doneCh:
		case <-time.After(150 * time.Millisecond):
		}
	}

	probesMu.Lock()
	snapshot := make([]DiagMatrixProbe, len(probes))
	copy(snapshot, probes)
	probesMu.Unlock()

	class, summary := classifyDiagMatrix(snapshot)
	durMs := time.Since(start).Milliseconds()
	if durMs < 0 {
		durMs = 0
	}
	return DiagMatrixReport{
		DurationMs:     durMs,
		Classification: class,
		SummaryRU:      summary,
		Probes:         snapshot,
	}
}

type diagMatrixTargetSpec struct {
	label   string
	host    string
	port    int
	sni     string
	edgeSNI string
	node    *NodeConfig
	v5      *V5TransportEntry
	v5List  []V5TransportEntry
}

func parseV5EndpointHostPort(endpoint string) (string, int) {
	ep := strings.TrimSpace(endpoint)
	if ep == "" {
		return "", 0
	}
	if h, pStr, err := net.SplitHostPort(ep); err == nil {
		p, _ := strconv.Atoi(strings.TrimSpace(pStr))
		return strings.TrimSpace(h), p
	}
	return ep, 0
}

func resolveDiagSecondaryDirectTarget(cfg *EngineConfig, primaryHost string, primaryPort int) diagMatrixTargetSpec {
	if cfg != nil {
		for _, allowEmergency := range []bool{false, true} {
			for _, vt := range cfg.V5Transports {
				if vt.Emergency != allowEmergency || !isPhantomTLSCarrier(vt.Carrier) || strings.TrimSpace(vt.Endpoint) == "" {
					continue
				}
				vtHost, vtPort := parseV5EndpointHostPort(vt.Endpoint)
				if vtHost == "" || strings.HasPrefix(strings.ToLower(vtHost), "ws.") {
					continue
				}
				if vtPort <= 0 {
					vtPort = 443
				}
				if strings.EqualFold(vtHost, primaryHost) && (!isLoopbackHost(vtHost) || vtPort == primaryPort) {
					continue
				}
				reg := strings.ToUpper(strings.TrimSpace(vt.Region))
				lbl := fmt.Sprintf("Standby (%s:%d)", vtHost, vtPort)
				hints := []string{"standby"}
				if reg != "" {
					lbl = fmt.Sprintf("Standby-%s (%s:%d)", reg, vtHost, vtPort)
					hints = []string{strings.ToLower(reg), "standby"}
				}
				spec := resolveDiagDirectTarget(cfg, vtHost, lbl, hints...)
				if spec.node == nil {
					spec.port = vtPort
				}
				return spec
			}
			for _, n := range collectCfgNodes(cfg) {
				h := strings.TrimSpace(n.Host)
				if n.Emergency != allowEmergency || h == "" || isWSHost(n) || (net.ParseIP(h) == nil && isClusterHost(h)) || n.Port == 25443 || (!n.PWP5 && !n.Mux) {
					continue
				}
				p := n.Port
				if p <= 0 {
					p = 443
				}
				if strings.EqualFold(h, primaryHost) && (!isLoopbackHost(h) || p == primaryPort) {
					continue
				}
				reg := strings.ToUpper(strings.TrimSpace(n.Region))
				lbl := fmt.Sprintf("Standby (%s:%d)", h, p)
				hints := []string{"standby"}
				if reg != "" {
					lbl = fmt.Sprintf("Standby-%s (%s:%d)", reg, h, p)
					hints = []string{strings.ToLower(reg), "standby"}
				} else if strings.TrimSpace(n.Name) != "" {
					lbl = fmt.Sprintf("%s (%s:%d)", strings.TrimSpace(n.Name), h, p)
				}
				spec := resolveDiagDirectTarget(cfg, h, lbl, hints...)
				if spec.node == nil {
					spec.port = p
				}
				return spec
			}
		}
	}
	return resolveDiagDirectTarget(cfg, diagMatrixStandbyFI, "Standby-FI (78.17.144.143:443)", "fi", "finland", "standby")
}

func resolveDiagDirectTarget(cfg *EngineConfig, defaultHost, label string, hints ...string) diagMatrixTargetSpec {
	spec := diagMatrixTargetSpec{
		label:   label,
		host:    defaultHost,
		port:    443,
		sni:     DefaultSNI,
		edgeSNI: DefaultSNI,
	}
	if cfg == nil {
		return spec
	}
	candidates := collectCfgNodes(cfg)
	for i := range candidates {
		n := candidates[i]
		if isWSHost(n) {
			continue
		}
		if strings.EqualFold(strings.TrimSpace(n.Host), defaultHost) {
			nc := n
			spec.node = &nc
			break
		}
	}
	if spec.node == nil && len(hints) > 0 {
		for i := range candidates {
			n := candidates[i]
			if isWSHost(n) {
				continue
			}
			lowerName := strings.ToLower(n.Name + " " + n.Host)
			for _, h := range hints {
				if strings.Contains(lowerName, h) && isLoopbackHost(n.Host) {
					nc := n
					spec.node = &nc
					spec.host = nc.Host
					break
				}
			}
			if spec.node != nil {
				break
			}
		}
	}
	if spec.node != nil {
		if spec.node.Port > 0 && spec.node.Port != 25443 {
			spec.port = spec.node.Port
		}
		if strings.TrimSpace(spec.node.SNI) != "" {
			spec.sni = strings.TrimSpace(spec.node.SNI)
			spec.edgeSNI = spec.sni
		}
	}
	for i := range cfg.V5Transports {
		vt := cfg.V5Transports[i]
		if !isPhantomTLSCarrier(vt.Carrier) {
			continue
		}
		vtHost, _ := parseV5EndpointHostPort(vt.Endpoint)
		if strings.EqualFold(vtHost, spec.host) || strings.EqualFold(vtHost, defaultHost) {
			spec.v5List = append(spec.v5List, vt)
		}
	}
	if len(spec.v5List) > 0 {
		spec.v5 = &spec.v5List[0]
	}
	return spec
}

func resolveDiagCFTarget(cfg *EngineConfig) diagMatrixTargetSpec {
	spec := diagMatrixTargetSpec{
		label: "Cloudflare (ws.pixelstore.space)",
		host:  diagMatrixCFHost,
		port:  443,
		sni:   diagMatrixCFHost,
	}
	if cfg == nil {
		return spec
	}
	candidates := collectCfgNodes(cfg)
	for i := range candidates {
		n := candidates[i]
		if !isWSHost(n) {
			continue
		}
		if strings.EqualFold(strings.TrimSpace(n.Host), diagMatrixCFHost) || isLoopbackHost(n.Host) {
			nc := n
			spec.node = &nc
			if strings.TrimSpace(nc.Host) != "" {
				spec.host = strings.TrimSpace(nc.Host)
			}
			if nc.Port > 0 {
				spec.port = nc.Port
			}
			if strings.TrimSpace(nc.SNI) != "" {
				spec.sni = strings.TrimSpace(nc.SNI)
			} else {
				spec.sni = spec.host
			}
			break
		}
	}
	for i := range cfg.V5Transports {
		vt := cfg.V5Transports[i]
		if !strings.EqualFold(strings.TrimSpace(vt.Carrier), "hydra-16") {
			continue
		}
		vtHost, _ := parseV5EndpointHostPort(vt.Endpoint)
		if strings.EqualFold(vtHost, spec.host) || strings.EqualFold(vtHost, diagMatrixCFHost) {
			vtc := vt
			spec.v5 = &vtc
			break
		}
	}
	return spec
}

func collectCfgNodes(cfg *EngineConfig) []NodeConfig {
	if cfg == nil {
		return nil
	}
	out := make([]NodeConfig, 0, 1+len(cfg.Nodes))
	if cfg.ActiveNode.Host != "" {
		out = append(out, cfg.ActiveNode)
	}
	out = append(out, cfg.Nodes...)
	return out
}

func isLoopbackHost(host string) bool {
	h := strings.TrimSpace(strings.Trim(host, "[]"))
	if strings.EqualFold(h, "localhost") {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

func probeDiagTCP(ctx context.Context, dialAddr string, dialCtrl func(string, string, syscall.RawConn) error) (int64, error) {
	tStart := time.Now()
	d := net.Dialer{Timeout: 1000 * time.Millisecond, Control: dialCtrl}
	conn, err := d.DialContext(ctx, "tcp", dialAddr)
	if err != nil {
		return 0, err
	}
	_ = conn.Close()
	ms := time.Since(tStart).Milliseconds()
	if ms <= 0 {
		ms = 1
	}
	return ms, nil
}

func probeDiagDirectTarget(
	ctx context.Context,
	cfg *EngineConfig,
	spec diagMatrixTargetSpec,
	rootCAs *x509.CertPool,
	insecure bool,
	dialCtrl func(string, string, syscall.RawConn) error,
) DiagMatrixProbe {
	return probeDiagDirectTargetWithStrategy(ctx, cfg, spec, rootCAs, insecure, dialCtrl, nil)
}

func probeDiagDirectTargetWithStrategy(
	ctx context.Context,
	cfg *EngineConfig,
	spec diagMatrixTargetSpec,
	rootCAs *x509.CertPool,
	insecure bool,
	dialCtrl func(string, string, syscall.RawConn) error,
	activeStrat *DPIStrategy,
) DiagMatrixProbe {
	res := DiagMatrixProbe{Target: spec.label}
	if os.Getenv("PIXEL_TEST_LOCAL_SANDBOX") == "1" && !isLoopbackHost(spec.host) {
		res.Detail = "sandbox_offline"
		res.Probe36KBSkipped = true
		return res
	}
	dialAddr := net.JoinHostPort(spec.host, strconv.Itoa(spec.port))
	tcpMs, err := probeDiagTCP(ctx, dialAddr, dialCtrl)
	if err != nil {
		if ctx.Err() != nil || errors.Is(err, context.DeadlineExceeded) {
			res.Probe36KBTimedOut = true
		}
		res.Detail = "tcp_fail: " + err.Error()
		return res
	}
	res.TCPMs = tcpMs

	utlsProf := "chrome"
	dpiProf := DPIProfileStandardSplit
	enableSplit := DetectExternalPacketDesyncTool() == ""
	var pins []string
	if cfg != nil {
		if strings.TrimSpace(cfg.V2.UTLSProfile) != "" {
			utlsProf = strings.TrimSpace(cfg.V2.UTLSProfile)
		}
	}
	if activeStrat != nil {
		if strings.TrimSpace(activeStrat.UTLSProfile) != "" {
			utlsProf = strings.TrimSpace(activeStrat.UTLSProfile)
		}
		if activeStrat.DPIProfile != 0 {
			dpiProf = activeStrat.DPIProfile
		}
		if activeStrat.DisableSplit {
			enableSplit = false
		}
	}
	isDomain := net.ParseIP(spec.host) == nil
	var requirePin bool
	if spec.node != nil {
		pins = nodeEffectivePins(*spec.node, cfg)
		requirePin = nodeRequirePin(*spec.node, pins, rootCAs, insecure, false)
	} else {
		if spec.v5 != nil && len(spec.v5.Pins) > 0 {
			pins = append([]string(nil), spec.v5.Pins...)
		} else if cfg != nil && len(cfg.PinnedSPKI) > 0 {
			pins = append([]string(nil), cfg.PinnedSPKI...)
		}
		requirePin = len(pins) > 0 && !insecure && rootCAs == nil && !isDomain
	}
	edgeSNI := strings.TrimSpace(spec.edgeSNI)
	if edgeSNI == "" {
		edgeSNI = spec.sni
	}

	edgeSecret := resolvePWP5EdgeSecret(cfg)
	uuid := ""
	hwid := ComputeDeviceHWID()
	if cfg != nil {
		uuid = normalizeWireUUID(cfg.ClientUUID)
		if strings.TrimSpace(cfg.DeviceHWID) != "" {
			hwid = strings.TrimSpace(cfg.DeviceHWID)
		}
	}

	v5Entries := spec.v5List
	if len(v5Entries) == 0 && spec.v5 != nil {
		v5Entries = []V5TransportEntry{*spec.v5}
	}

	var (
		wg              sync.WaitGroup
		tlsOK           bool
		tlsDetail       string
		tlsPinMismatch  bool
		tlsMitmDetected bool
		phantomOK       bool
		phantom36OK     bool
		phantomDetail   string
		phantomTimedOut bool
	)

	wg.Add(1)
	go func() {
		defer wg.Done()
		tlsCtx, tlsCancel := context.WithTimeout(ctx, 1500*time.Millisecond)
		dRes, tlsErr := DialUTLS(tlsCtx, UTLSDialOptions{
			Address:                dialAddr,
			SNI:                    edgeSNI,
			Profile:                utlsProf,
			DPIProfile:             dpiProf,
			EnableSplit:            enableSplit,
			Pins:                   pins,
			RequirePin:             requirePin,
			RootCAs:                rootCAs,
			DisableProfileFallback: true,
			InsecureTestOnly:       insecure,
			ConnectTimeout:         1500 * time.Millisecond,
			DialControl:            dialCtrl,
		})
		tlsCancel()
		if tlsErr != nil {
			if errors.Is(tlsErr, ErrCertPinMismatch) {
				tlsPinMismatch = true
			}
			if errors.Is(tlsErr, ErrMitmDetected) {
				tlsMitmDetected = true
			}
			tlsDetail = "tls_fail: " + tlsErr.Error()
			return
		}
		tlsOK = true
		if dRes != nil && dRes.Conn != nil {
			_ = dRes.Conn.Close()
		}
	}()

	if len(v5Entries) > 0 && edgeSecret != "" {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for _, vt := range v5Entries {
				if ctx.Err() != nil {
					phantomTimedOut = true
					break
				}
				vtHost, vtPort := parseV5EndpointHostPort(vt.Endpoint)
				if vtHost == "" {
					vtHost = spec.host
				}
				if vtPort <= 0 {
					vtPort = spec.port
				}
				vtAddr := net.JoinHostPort(vtHost, strconv.Itoa(vtPort))
				donorSNI := strings.TrimSpace(vt.SNI)
				if donorSNI == "" {
					donorSNI = edgeSNI
				}
				vtPub, _, pubErr := ParseX25519PubB64(vt.Pub)
				if pubErr != nil {
					phantomDetail = "phantom_pub_invalid: " + pubErr.Error()
					return
				}
				ptCtx, ptCancel := context.WithTimeout(ctx, 1800*time.Millisecond)
				ptRes, ptErr := DialPhantomTLS(ptCtx, PhantomTLSClientConfig{
					Address:            vtAddr,
					DonorSNI:           donorSNI,
					UTLSProfile:        utlsProf,
					DPIProfile:         dpiProf,
					EnableSplit:        enableSplit,
					DonorRootCAs:       rootCAs,
					InsecureSkipVerify: insecure,
					EdgeSecret:         resolveV5EdgeSecret(vt, edgeSecret),
					ServerStaticPub:    vtPub,
					ProtoVer:           vt.ProtoVer,
					UUID:               uuid,
					HWID:               hwid,
					ConnectTimeout:     1500 * time.Millisecond,
					DialControl:        dialCtrl,
				})
				ptCancel()
				if ptErr == nil && ptRes != nil && ptRes.Carrier != nil {
					phantomOK = true
					sess := NewPWP5Session(ctx, ptRes.Carrier, PWP5SessionConfig{
						SessionID:      ptRes.SessionID,
						IsServer:       false,
						MaxReplayBytes: PWP5DefaultClientReplayBytes,
						MaxQueueBytes:  PWP5DefaultClientQueueBytes,
					})
					pErr := probePWP5Session36KB(ctx, sess, 1500*time.Millisecond)
					go func(s *PWP5Session) { _ = s.Close() }(sess)
					if pErr == nil {
						phantom36OK = true
						phantomDetail = "phantom_36kb_ok"
						return
					}
					if ctx.Err() != nil || errors.Is(pErr, context.DeadlineExceeded) {
						phantomTimedOut = true
					}
					phantomDetail = "phantom_36kb_fail: " + pErr.Error()
				} else if ptErr != nil && phantomDetail == "" {
					if ctx.Err() != nil || errors.Is(ptErr, context.DeadlineExceeded) {
						phantomTimedOut = true
					}
					phantomDetail = "phantom_fail: " + ptErr.Error()
				}
			}
		}()
	}

	wg.Wait()
	res.TLSOK = tlsOK
	res.PhantomOK = phantomOK
	res.Probe36KB = phantom36OK
	res.PinMismatch = tlsPinMismatch
	res.MitmDetected = tlsMitmDetected
	if phantomTimedOut && !phantom36OK {
		res.Probe36KBTimedOut = true
	}

	if res.Probe36KB {
		res.Detail = phantomDetail
		if tlsDetail != "" {
			res.Detail = phantomDetail + "; " + tlsDetail
		}
		return res
	}

	if res.TLSOK && edgeSecret != "" {
		dmCtx, dmCancel := context.WithTimeout(ctx, 1600*time.Millisecond)
		pErr := probePWP5DirectMux36KB(
			dmCtx, dialAddr, edgeSNI, utlsProf, edgeSecret, uuid, hwid,
			dpiProf, enableSplit,
			pins, requirePin, rootCAs, insecure, dialCtrl,
		)
		dmCancel()
		if pErr == nil {
			res.Probe36KB = true
			res.Probe36KBTimedOut = false
			res.Detail = "direct_36kb_ok"
			return res
		}
		if ctx.Err() != nil || errors.Is(pErr, context.DeadlineExceeded) {
			res.Probe36KBTimedOut = true
		}
		if phantomDetail != "" {
			res.Detail = phantomDetail + "; direct_36kb_fail: " + pErr.Error()
		} else {
			res.Detail = "direct_36kb_fail: " + pErr.Error()
		}
		return res
	}
	if edgeSecret == "" && len(v5Entries) == 0 {
		res.Probe36KBSkipped = true
	}

	var parts []string
	if tlsDetail != "" {
		parts = append(parts, tlsDetail)
	}
	if phantomDetail != "" {
		parts = append(parts, phantomDetail)
	}
	if len(parts) > 0 {
		res.Detail = strings.Join(parts, "; ")
	} else if edgeSecret == "" {
		res.Detail = "tls_ok_no_credentials"
	} else {
		res.Detail = "tls_ok"
	}
	return res
}

func probeDiagCFTarget(
	ctx context.Context,
	cfg *EngineConfig,
	spec diagMatrixTargetSpec,
	resolver *DohResolver,
	rootCAs *x509.CertPool,
	insecure bool,
	dialCtrl func(string, string, syscall.RawConn) error,
) DiagMatrixProbe {
	res := DiagMatrixProbe{Target: spec.label}
	if os.Getenv("PIXEL_TEST_LOCAL_SANDBOX") == "1" && !isLoopbackHost(spec.host) {
		res.Detail = "sandbox_offline"
		return res
	}

	portStr := strconv.Itoa(spec.port)
	now := time.Now()
	var anycastIPs []string
	if isLoopbackHost(spec.host) {
		anycastIPs = []string{spec.host}
	} else {
		var rawCandidates []string
		seenRaw := make(map[string]struct{})
		addCandidate := func(ipStr string) {
			ipStr = strings.TrimSpace(ipStr)
			if ipStr == "" {
				return
			}
			if _, ok := seenRaw[ipStr]; ok {
				return
			}
			seenRaw[ipStr] = struct{}{}
			rawCandidates = append(rawCandidates, ipStr)
		}
		if ip := net.ParseIP(spec.host); ip != nil {
			addCandidate(ip.String())
		} else if resolver != nil {
			rCtx, rCancel := context.WithTimeout(ctx, 500*time.Millisecond)
			if ips, err := resolver.LookupHost(rCtx, spec.host); err == nil && len(ips) > 0 {
				for _, rip := range ips {
					if v4 := rip.To4(); v4 != nil {
						addCandidate(v4.String())
					}
				}
				for _, rip := range ips {
					addCandidate(rip.String())
				}
			}
			rCancel()
		}
		for _, poolIP := range Hydra16AnycastPool() {
			addCandidate(poolIP)
		}
		for _, candIP := range rawCandidates {
			if !isHydra16AnycastPenalized(net.JoinHostPort(candIP, portStr), now) {
				anycastIPs = append(anycastIPs, candIP)
			}
		}
		if len(anycastIPs) == 0 {
			if len(rawCandidates) > 0 {
				anycastIPs = []string{rawCandidates[0]}
			} else {
				anycastIPs = []string{spec.host}
			}
		}
	}
	dialHost := anycastIPs[0]
	dialAddr := net.JoinHostPort(dialHost, portStr)
	tcpMs, err := probeDiagTCP(ctx, dialAddr, dialCtrl)
	if err != nil {
		res.Detail = "tcp_fail: " + err.Error()
		return res
	}
	res.TCPMs = tcpMs

	utlsProf := "chrome"
	var pins []string
	if cfg != nil {
		if strings.TrimSpace(cfg.V2.UTLSProfile) != "" {
			utlsProf = strings.TrimSpace(cfg.V2.UTLSProfile)
		}
		pins = cfg.PinnedSPKI
	}
	const requirePin = false

	tlsCtx, tlsCancel := context.WithTimeout(ctx, 1400*time.Millisecond)
	dRes, tlsErr := DialUTLS(tlsCtx, UTLSDialOptions{
		Address:                dialAddr,
		SNI:                    spec.sni,
		Profile:                utlsProf,
		DPIProfile:             DPIProfileComboMultiRecord,
		EnableSplit:            false,
		Pins:                   pins,
		RequirePin:             requirePin,
		RootCAs:                rootCAs,
		ForceHTTP1ALPN:         true,
		DisableProfileFallback: true,
		InsecureTestOnly:       insecure,
		ConnectTimeout:         1400 * time.Millisecond,
		DialControl:            dialCtrl,
	})
	tlsCancel()
	if tlsErr != nil {
		if errors.Is(tlsErr, ErrCertPinMismatch) {
			res.PinMismatch = true
		}
		if errors.Is(tlsErr, ErrMitmDetected) {
			res.MitmDetected = true
		}
		if ctx.Err() != nil || errors.Is(tlsErr, context.DeadlineExceeded) {
			res.Probe36KBTimedOut = true
		}
		res.Detail = "tls_fail: " + tlsErr.Error()
		return res
	}
	res.TLSOK = true

	edgeSecret := resolvePWP5EdgeSecret(cfg)
	uuid := ""
	hwid := ComputeDeviceHWID()
	if cfg != nil {
		uuid = normalizeWireUUID(cfg.ClientUUID)
		if strings.TrimSpace(cfg.DeviceHWID) != "" {
			hwid = strings.TrimSpace(cfg.DeviceHWID)
		}
	}

	var pwg sync.WaitGroup
	var p36OK bool
	var p36Skipped bool
	var p36TimedOut bool
	var p36Detail string
	var hydraMs int64
	var hydraDetail string

	// Build WS probe NodeConfig allowing empty/free ClientUUID and falling back to edgeSecret.
	var wsNode *NodeConfig
	if spec.node != nil {
		nc := *spec.node
		if strings.TrimSpace(nc.Secret) == "" {
			nc.Secret = edgeSecret
		}
		if strings.TrimSpace(nc.Secret) != "" {
			wsNode = &nc
		}
	} else if edgeSecret != "" {
		wsNode = &NodeConfig{
			Name:   spec.label,
			Host:   spec.host,
			Port:   spec.port,
			SNI:    spec.sni,
			Secret: edgeSecret,
			Mux:    true,
		}
	}

	if wsNode != nil && dRes != nil && dRes.Conn != nil {
		pwg.Add(1)
		go func(dr *UTLSDialResult, ncfg NodeConfig) {
			defer pwg.Done()
			wsCtx, wsCancel := context.WithTimeout(ctx, 2000*time.Millisecond)
			defer wsCancel()
			_ = dr.Conn.SetDeadline(time.Now().Add(2000 * time.Millisecond))
			stopWS := context.AfterFunc(wsCtx, func() { _ = dr.Conn.Close() })
			defer func() {
				stopWS()
				if dr != nil && dr.Conn != nil {
					_ = dr.Conn.Close()
				}
			}()
			var (
				mux  *ClientMuxSession
				mErr error
			)
			if isWSHost(ncfg) {
				mux, mErr = DialPWP3Mux(dr, ncfg, uuid, hwid, nil)
			} else {
				mux, mErr = DialPWP4Mux(dr, ncfg, uuid, hwid, nil)
			}
			if mErr != nil {
				if wsCtx.Err() == context.DeadlineExceeded || ctx.Err() != nil || errors.Is(mErr, context.DeadlineExceeded) {
					p36TimedOut = true
				}
				p36Detail = "ws_mux_fail: " + mErr.Error()
				return
			}
			defer mux.Close()
			if aErr := mux.RunAntiFreezeProbe(1500 * time.Millisecond); aErr != nil {
				if wsCtx.Err() == context.DeadlineExceeded || ctx.Err() != nil || errors.Is(aErr, context.DeadlineExceeded) {
					p36TimedOut = true
				}
				p36Detail = "ws_36kb_fail: " + aErr.Error()
				return
			}
			p36OK = true
			p36Detail = "ws_36kb_ok"
		}(dRes, *wsNode)
	} else {
		p36Skipped = true
		if dRes != nil && dRes.Conn != nil {
			_ = dRes.Conn.Close()
		}
	}

	if edgeSecret != "" {
		pwg.Add(1)
		go func() {
			defer pwg.Done()
			hStart := time.Now()
			hCtx, hCancel := context.WithTimeout(ctx, 2400*time.Millisecond)
			defer hCancel()
			var hydraPub [32]byte
			hSec := edgeSecret
			if spec.node != nil && strings.TrimSpace(spec.node.Secret) != "" {
				hSec = strings.TrimSpace(spec.node.Secret)
			}
			if spec.node != nil && strings.TrimSpace(spec.node.Pub) != "" {
				var pubErr error
				hydraPub, _, pubErr = ParseX25519PubB64(spec.node.Pub)
				if pubErr != nil {
					hydraDetail = "hydra_pub_invalid: " + pubErr.Error()
					return
				}
			}
			if spec.v5 != nil {
				var pubErr error
				hydraPub, _, pubErr = ParseX25519PubB64(spec.v5.Pub)
				if pubErr != nil {
					hydraDetail = "hydra_pub_invalid: " + pubErr.Error()
					return
				}
				if strings.TrimSpace(spec.v5.Secret) != "" {
					hSec = strings.TrimSpace(spec.v5.Secret)
				}
			}
			hRes, hErr := DialHydra16(hCtx, Hydra16ClientConfig{
				Address:          dialAddr,
				SNI:              spec.sni,
				HostHeader:       spec.sni,
				AnycastIPs:       anycastIPs,
				UTLSProfile:      utlsProf,
				EdgeSecret:       hSec,
				ServerStaticPub:  hydraPub,
				UUID:             uuid,
				HWID:             hwid,
				Workers:          2,
				Pins:             pins,
				RequirePin:       requirePin,
				RootCAs:          rootCAs,
				InsecureTestOnly: insecure,
				DialControl:      dialCtrl,
				SyncMaxWireBytes: Hydra16DefaultSyncWireBytes,
			})
			if hErr != nil || hRes == nil || hRes.Carrier == nil {
				if hErr != nil {
					hydraDetail = "hydra_fail: " + hErr.Error()
				} else {
					hydraDetail = "hydra_fail"
				}
				return
			}
			sess := NewPWP5Session(hCtx, hRes.Carrier, PWP5SessionConfig{
				SessionID:      hRes.SessionID,
				IsServer:       false,
				MaxReplayBytes: PWP5DefaultClientReplayBytes,
				MaxQueueBytes:  PWP5DefaultClientQueueBytes,
			})
			defer func(s *PWP5Session) {
				go func() { _ = s.Close() }()
			}(sess)
			st, oErr := sess.OpenStream(hCtx, "probe.internal.pixel:4", nil)
			if oErr != nil {
				hydraDetail = "hydra_4kb_open_fail: " + oErr.Error()
				return
			}
			_ = st.SetDeadline(time.Now().Add(2000 * time.Millisecond))
			stopSt := context.AfterFunc(hCtx, func() { _ = st.Close() })
			defer func() {
				stopSt()
				_ = st.Close()
			}()
			if err := probeReadExactBytes(st, 4096); err != nil {
				hydraDetail = "hydra_4kb_read_fail: " + err.Error()
				return
			}
			ms := time.Since(hStart).Milliseconds()
			if ms <= 0 {
				ms = 1
			}
			hydraMs = ms
			hydraDetail = "hydra_4kb_ok"
		}()
	}

	pwg.Wait()
	res.Probe36KB = p36OK
	res.Probe36KBSkipped = p36Skipped
	res.Probe36KBTimedOut = p36TimedOut && !p36OK
	res.Hydra4KBMs = hydraMs

	var parts []string
	if p36Detail != "" {
		parts = append(parts, p36Detail)
	}
	if hydraDetail != "" {
		parts = append(parts, hydraDetail)
	}
	if len(parts) == 0 {
		if edgeSecret == "" {
			res.Detail = "tls_ok_no_credentials"
		} else {
			res.Detail = "tls_ok"
		}
	} else {
		res.Detail = strings.Join(parts, "; ")
	}
	return res
}

func probeReadExactBytes(r io.Reader, n int) error {
	buf := make([]byte, 2048)
	total := 0
	for total < n {
		k, err := r.Read(buf)
		if k > 0 {
			total += k
		}
		if err != nil {
			if err == io.EOF && total >= n {
				return nil
			}
			return err
		}
	}
	return nil
}

var _ io.ReadWriteCloser = (*PWP5Stream)(nil)
