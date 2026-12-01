package main

import (
	"bufio"
	"context"
	"crypto/ecdh"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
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
	var out [32]byte
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return out
	}
	for _, dec := range []*base64.Encoding{
		base64.StdEncoding,
		base64.RawStdEncoding,
		base64.URLEncoding,
		base64.RawURLEncoding,
	} {
		if b, err := dec.DecodeString(raw); err == nil && len(b) == 32 {
			copy(out[:], b)
			return out
		}
	}
	_ = ecdh.X25519()
	return out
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
	var zeroResp PWP5SessionRespFields
	initWire, ephPriv, initKey, err := SealPWP5SessionInit(staticPub, edgeSecret, uuid, hwid, 0, time.Now())
	if err != nil {
		return nil, zeroResp, nil, nil, err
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
	ok := false
	defer func() {
		if !ok {
			_ = conn.Close()
		}
	}()

	hostHdr := sni
	if hostHdr == "" {
		hostHdr = hostOnlyWithoutPort(address)
	}
	reqHdr := fmt.Sprintf(
		"POST /api/v5/mux HTTP/1.1\r\nHost: %s\r\nUser-Agent: Mozilla/5.0\r\nContent-Type: application/octet-stream\r\nContent-Length: %d\r\nConnection: keep-alive\r\n\r\n",
		hostHdr, len(initWire),
	)
	pkt := make([]byte, len(reqHdr)+len(initWire))
	copy(pkt, reqHdr)
	copy(pkt[len(reqHdr):], initWire)
	_ = conn.SetDeadline(time.Now().Add(8 * time.Second))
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
		return nil, respFields, nil, nil, fmt.Errorf("pwp5-mux rejected status=%d", respFields.Status)
	}
	rx, tx, err := DerivePWP5DirectionalCiphers(ikm, salt, false)
	if err != nil {
		return nil, respFields, nil, nil, err
	}
	_ = conn.SetDeadline(time.Time{})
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

func hasPhantomTLSConfigured(cfg *EngineConfig) bool {
	if cfg == nil {
		return false
	}
	for _, vt := range cfg.V5Transports {
		if strings.EqualFold(vt.Carrier, "phantomtls") && strings.TrimSpace(vt.Endpoint) != "" {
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
	m.pwp5Mu.Unlock()
	if h != nil {
		h.FlushPreDialPool()
	}
	if hb != nil {
		hb.FlushPreDialPool()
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

func (m *MuxManager) closePWP5BulkSession() {
	if m == nil {
		return
	}
	m.pwp5Mu.Lock()
	sb := m.pwp5BulkSess
	m.pwp5BulkSess = nil
	m.pwp5BulkHydra = nil
	m.pwp5BulkLabel = ""
	m.pwp5Mu.Unlock()
	if sb != nil {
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
	sb := m.pwp5BulkSess
	m.pwp5BulkSess = nil
	m.pwp5BulkHydra = nil
	m.pwp5BulkLabel = ""
	m.pwp5Mu.Unlock()
	if s != nil {
		_ = s.Close()
	}
	if sb != nil {
		_ = sb.Close()
	}
}

func (m *MuxManager) openPWP5StreamIfEnabled(ctx context.Context, role, targetHost string, targetPort int, initialData []byte, allowHydra16 bool) (net.Conn, string, error, bool) {
	m.mu.Lock()
	cfg := m.cfg
	override := m.dialNodeOverride
	m.mu.Unlock()
	if override != nil || !hasPWP5Configured(cfg) {
		return nil, "", nil, false
	}
	targetAddr := net.JoinHostPort(targetHost, strconv.Itoa(targetPort))
	isBulk := strings.EqualFold(role, "media") && !IsPWP5RealtimeTarget(targetAddr)
	sess, label, err := m.getOrConnectPWP5SessionForSlot(ctx, role, allowHydra16, isBulk)
	if err != nil || sess == nil {
		// Fall back cleanly to legacy PWP-4/PWP-3 servers when PWP-5 is unreachable.
		return nil, "", err, false
	}
	if isBulk {
		m.pwp5BulkLastUsedNano.Store(time.Now().UnixNano())
	}

	var synData, remData []byte
	maxSynInit := PWP5MaxFramePayload - 512
	if sess.ActiveCarrierName() == "hydra-16" {
		maxSynInit = 3584
	}
	if len(initialData) <= maxSynInit {
		synData = initialData
	} else {
		synData = initialData[:maxSynInit]
		remData = initialData[maxSynInit:]
	}

	st, err := sess.OpenStream(ctx, targetAddr, synData)
	if err != nil {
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

func orderHydra16Candidates(candidates []NodeConfig) []NodeConfig {
	if len(candidates) <= 1 {
		return candidates
	}
	withPath := make([]NodeConfig, 0, len(candidates))
	fallback := make([]NodeConfig, 0, len(candidates))
	for _, n := range candidates {
		if strings.TrimSpace(n.Hydra16) != "" {
			withPath = append(withPath, n)
		} else if n.PWP5 {
			fallback = append(fallback, n)
		}
	}
	return append(withPath, fallback...)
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
		if n.Secret != "" {
			return n.Secret
		}
	}
	return ""
}

func buildHydra16NodeParams(n NodeConfig, edgeSecret string, cfg *EngineConfig, rootCAs *x509.CertPool, insecure bool) (syncPath, sni, sec string, anycast []string, requirePin bool, port int) {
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
		anycast = []string{net.JoinHostPort(n.Host, strconv.Itoa(port))}
	}
	sni = n.SNI
	if sni == "" {
		sni = n.Host
	}
	sec = n.Secret
	if sec == "" {
		sec = edgeSecret
	}
	isDomain := net.ParseIP(strings.TrimSpace(n.Host)) == nil
	requirePin = len(cfg.PinnedSPKI) > 0 && !insecure && rootCAs == nil && !isDomain && !isWSHost(n)
	return
}

func (m *MuxManager) buildHydra16CanaryFn(n NodeConfig, port int, sni, utlsProf, uuid, hwid string, insecure bool, pins []string, rootCAs *x509.CertPool, anycast []string, isBulk bool) func(context.Context) error {
	if !isWSHost(n) || !n.Mux || insecure || rootCAs != nil {
		return nil
	}
	probeNode := n
	probeSNI := sni
	probePort := port
	probeUTLS := utlsProf
	probePins := append([]string(nil), pins...)
	probeAnycast := append([]string(nil), anycast...)
	probeIsBulk := isBulk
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
		tgt := wsDialTarget{
			ip:          probeIP,
			port:        probePort,
			sni:         probeSNI,
			utlsProfile: probeUTLS,
			dpiProfile:  DPIProfileStandardSplit,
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

	m.mu.Lock()
	cfg := m.cfg
	rootCAs := m.rootCAs
	insecure := m.insecureTest
	candidates := m.selectCandidateNodesLocked(role)
	m.mu.Unlock()
	if !hasPWP5Configured(cfg) {
		return nil, "", errors.New("pwp5 not configured")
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
	dialCtrl := m.getDialControl()
	workers := 2
	if isBulk {
		workers = 3
	}
	var sessRef atomic.Pointer[PWP5Session]
	activeStreamsFn := func() int {
		if s := sessRef.Load(); s != nil {
			return s.ActiveStreamCount()
		}
		return 0
	}

	var carrier PWP5Carrier
	var hydra *Hydra16ClientCarrier
	var respFields PWP5SessionRespFields
	var shaperSpec string
	var label string
	var dialErr error

	// Priority 1: v5_transports[] Phantom-TLS entries.
	for _, vt := range cfg.V5Transports {
		if !strings.EqualFold(vt.Carrier, "phantomtls") || strings.TrimSpace(vt.Endpoint) == "" {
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
		dCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		res, err := DialPhantomTLS(dCtx, PhantomTLSClientConfig{
			Address:            vt.Endpoint,
			DonorSNI:           vt.SNI,
			UTLSProfile:        utlsProf,
			EnableSplit:        true,
			DonorRootCAs:       rootCAs,
			InsecureSkipVerify: insecure,
			EdgeSecret:         edgeSecret,
			ServerStaticPub:    decodeBase64Key32(vt.Pub),
			UUID:               uuid,
			HWID:               hwid,
			DialControl:        dialCtrl,
		})
		cancel()
		if err == nil && res != nil && res.Carrier != nil {
			carrier = res.Carrier
			respFields = PWP5SessionRespFields{
				Status:        res.Status,
				KeyType:       res.KeyType,
				SessionID:     res.SessionID,
				ResumeTicket:  res.ResumeTicket,
				PaddingScheme: res.PaddingScheme,
			}
			shaperSpec = res.PaddingScheme
			label = "Phantom-TLS:" + vt.ID
			break
		}
		if err != nil {
			dialErr = err
		}
	}

	// Priority 2: Hydra-16 over Orange-Cloud / PWP-5 enabled node (activated on 16KB clamping or Hydra-only configs).
	if carrier == nil && allowHydra16 {
		for _, n := range orderHydra16Candidates(candidates) {
			if !n.PWP5 && strings.TrimSpace(n.Hydra16) == "" {
				continue
			}
			dCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
			syncPath, sni, sec, anycast, requirePin, port := buildHydra16NodeParams(n, edgeSecret, cfg, rootCAs, insecure)
			canaryFn := m.buildHydra16CanaryFn(n, port, sni, utlsProf, uuid, hwid, insecure, cfg.PinnedSPKI, rootCAs, anycast, isBulk)
			res, err := DialHydra16(dCtx, Hydra16ClientConfig{
				SNI:                 sni,
				AnycastIPs:          anycast,
				SyncPath:            syncPath,
				UUID:                uuid,
				HWID:                hwid,
				EdgeSecret:          sec,
				UTLSProfile:         utlsProf,
				DPIProfile:          DPIProfile(cfg.V2.DPIProfile),
				EnableSplit:         n.Frag,
				Pins:                cfg.PinnedSPKI,
				RequirePin:          requirePin,
				RootCAs:             rootCAs,
				InsecureTestOnly:    insecure,
				Workers:             workers,
				CanaryInterval:      3 * time.Minute,
				CanaryProbeFunc:     canaryFn,
				DialControl:         dialCtrl,
				DialControlProvider: m.getDialControl,
				ActiveStreamsFunc:   activeStreamsFn,
			})
			cancel()
			if err == nil && res != nil && res.Carrier != nil {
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
				break
			}
			if err != nil {
				dialErr = err
			}
		}
	}

	// Priority 3: Direct /api/v5/mux PWP-5 over TLS 1.3.
	if carrier == nil && allowHydra16 {
		for _, n := range candidates {
			if !n.PWP5 || !n.Mux {
				continue
			}
			port := n.Port
			if port <= 0 {
				port = 443
			}
			sni := n.SNI
			if sni == "" {
				sni = n.Host
			}
			sec := n.Secret
			if sec == "" {
				sec = edgeSecret
			}
			addr := net.JoinHostPort(n.Host, strconv.Itoa(port))
			dCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
			c, rf, _, _, err := DialPWP5DirectMux(dCtx, addr, sni, utlsProf, sec, uuid, hwid, [32]byte{}, DPIProfile(cfg.V2.DPIProfile), n.Frag, cfg.PinnedSPKI, false, rootCAs, insecure, dialCtrl)
			cancel()
			if err == nil && c != nil {
				carrier = c
				respFields = rf
				shaperSpec = rf.PaddingScheme
				label = "PWP5-Mux:" + n.Name
				break
			}
			if err != nil {
				dialErr = err
			}
		}
	}

	if carrier == nil {
		if dialErr == nil {
			dialErr = errors.New("no pwp5 carrier succeeded")
		}
		return nil, "", dialErr
	}

	scheme, _ := ParsePaddingScheme(shaperSpec)
	dynShaper := NewDynamicShaper(scheme)
	if carrier.Name() == "hydra-16" {
		dynShaper.SetPassthrough(true)
	}
	sessCfg := PWP5SessionConfig{
		SessionID:      respFields.SessionID,
		IsServer:       false,
		Role:           respFields.KeyType,
		UUID:           uuid,
		HWID:           hwid,
		ResumeTicket:   append([]byte(nil), respFields.ResumeTicket[:]...),
		MaxReplayBytes: PWP5DefaultClientReplayBytes,
		MaxQueueBytes:  PWP5DefaultClientQueueBytes,
		Shaper:         dynShaper,
		OnMigration: func(oldC, newC string, replayed int) {
			m.PublishXRayEvent(XRayEvent{
				Kind:    "migration",
				Carrier: newC,
				Node:    label,
				Detail:  fmt.Sprintf("Seamless carrier switch %s -> %s (%d unacked replayed, 0 EOF)", oldC, newC, replayed),
			})
		},
	}

	var p5 *PWP5Session
	sessIsBulk := isBulk
	sessCfg.OnCarrierErr = func(failedCarrier PWP5Carrier, cErr error) {
		if p5 == nil || p5.Closed() || m.isStopped() {
			return
		}
		go m.migratePWP5SessionForSlot(p5, failedCarrier, role, sessIsBulk, cErr)
	}
	p5 = NewPWP5Session(m.stopCtx, carrier, sessCfg)
	sessRef.Store(p5)
	_ = p5.SendPing()

	m.pwp5Mu.Lock()
	if isBulk {
		m.pwp5BulkSess = p5
		m.pwp5BulkHydra = hydra
		m.pwp5BulkLabel = label
		m.pwp5BulkLastUsedNano.Store(time.Now().UnixNano())
	} else {
		m.pwp5Sess = p5
		m.pwp5Hydra = hydra
		m.pwp5Label = label
	}
	m.pwp5Mu.Unlock()

	if !isBulk {
		m.mu.Lock()
		m.activeProto = "PWP-5/" + carrier.Name()
		m.lastConnectErr = ""
		m.mu.Unlock()
	}

	slotName := "ai"
	if isBulk {
		slotName = "bulk"
	}
	m.PublishXRayEvent(XRayEvent{
		Kind:    "carrier",
		Carrier: carrier.Name(),
		Node:    label,
		Detail:  fmt.Sprintf("PWP-5 1-RTT (%s) connected via %s (session=%x)", slotName, carrier.Name(), respFields.SessionID),
	})
	return p5, label, nil
}

func (m *MuxManager) migratePWP5Session(sess *PWP5Session, failed PWP5Carrier, role string, cause error) {
	m.migratePWP5SessionForSlot(sess, failed, role, false, cause)
}

func (m *MuxManager) migratePWP5SessionForSlot(sess *PWP5Session, failed PWP5Carrier, role string, isBulk bool, cause error) {
	if sess == nil || sess.Closed() || m.isStopped() {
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
		if isBulk {
			if m.pwp5BulkSess == target {
				m.pwp5BulkSess = nil
				m.pwp5BulkHydra = nil
				m.pwp5BulkLabel = ""
			}
		} else {
			if m.pwp5Sess == target {
				m.pwp5Sess = nil
				m.pwp5Hydra = nil
				m.pwp5Label = ""
			}
		}
		m.pwp5Mu.Unlock()
	}

	failedName := "watchdog"
	if failed != nil {
		failedName = failed.Name()
	}
	m.PublishXRayEvent(XRayEvent{
		Kind:    "carrier_err",
		Carrier: failedName,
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
	if cfg == nil || sess.Closed() {
		return
	}

	ticket := sess.ResumeTicket()
	if len(ticket) != PWP5ResumeTicketWireLen {
		_ = sess.Close()
		clearSlotIfSame(sess)
		return
	}
	ackBase, sackMask := sess.AckState()
	sid := sess.SessionID()
	uuid := normalizeWireUUID(cfg.ClientUUID)
	hwid := sess.HWID()
	edgeSecret := resolvePWP5EdgeSecret(cfg)
	utlsProf := "chrome"
	if cfg.V2.UTLSProfile != "" {
		utlsProf = cfg.V2.UTLSProfile
	}
	dialCtrl := m.getDialControl()
	workers := 2
	if isBulk {
		workers = 3
	}

	for round := 0; round < 3; round++ {
		if round > 0 {
			pause := time.Duration(round) * time.Second
			select {
			case <-m.stopCh:
				return
			case <-time.After(pause):
			}
		}
		if sess.Closed() || m.isStopped() {
			return
		}
		roundCtx, roundCancel := context.WithTimeout(m.stopCtx, 10*time.Second)

		for _, n := range orderHydra16Candidates(candidates) {
			if !n.PWP5 && strings.TrimSpace(n.Hydra16) == "" {
				continue
			}
			syncPath, sni, sec, anycast, requirePin, port := buildHydra16NodeParams(n, edgeSecret, cfg, rootCAs, insecure)
			canaryFn := m.buildHydra16CanaryFn(n, port, sni, utlsProf, uuid, hwid, insecure, cfg.PinnedSPKI, rootCAs, anycast, isBulk)
			res, err := DialHydra16Resume(roundCtx, Hydra16ClientConfig{
				SNI:                 sni,
				AnycastIPs:          anycast,
				SyncPath:            syncPath,
				UUID:                uuid,
				HWID:                hwid,
				EdgeSecret:          sec,
				UTLSProfile:         utlsProf,
				DPIProfile:          DPIProfile(cfg.V2.DPIProfile),
				EnableSplit:         n.Frag,
				Pins:                cfg.PinnedSPKI,
				RequirePin:          requirePin,
				RootCAs:             rootCAs,
				InsecureTestOnly:    insecure,
				Workers:             workers,
				CanaryInterval:      3 * time.Minute,
				CanaryProbeFunc:     canaryFn,
				DialControl:         dialCtrl,
				DialControlProvider: m.getDialControl,
				ActiveStreamsFunc:   sess.ActiveStreamCount,
			}, sid, ackBase, sackMask, ticket)
			if err == nil && res != nil && res.Carrier != nil {
				if sErr := sess.SwitchCarrierWithPeerAck(res.Carrier, 0, 0, false); sErr == nil {
					m.pwp5Mu.Lock()
					if isBulk {
						m.pwp5BulkHydra = res.Carrier
						m.pwp5BulkLabel = "Hydra-16:" + n.Name
					} else {
						m.pwp5Hydra = res.Carrier
						m.pwp5Label = "Hydra-16:" + n.Name
					}
					m.pwp5Mu.Unlock()
					if !isBulk {
						m.mu.Lock()
						m.activeProto = "PWP-5/hydra-16"
						m.mu.Unlock()
					}
					m.failoverCount.Add(1)
					roundCancel()
					return
				}
				_ = res.Carrier.Close()
			}
		}

		for _, vt := range cfg.V5Transports {
			if !strings.EqualFold(vt.Carrier, "phantomtls") || strings.TrimSpace(vt.Endpoint) == "" {
				continue
			}
			res, err := DialPhantomTLSResume(roundCtx, PhantomTLSClientConfig{
				Address:            vt.Endpoint,
				DonorSNI:           vt.SNI,
				UTLSProfile:        utlsProf,
				EnableSplit:        true,
				DonorRootCAs:       rootCAs,
				InsecureSkipVerify: insecure,
				EdgeSecret:         edgeSecret,
				ServerStaticPub:    decodeBase64Key32(vt.Pub),
				UUID:               uuid,
				HWID:               hwid,
				DialControl:        dialCtrl,
			}, sid, ackBase, sackMask, ticket)
			if err == nil && res != nil && res.Carrier != nil {
				if sErr := sess.SwitchCarrierWithPeerAck(res.Carrier, 0, 0, false); sErr == nil {
					m.pwp5Mu.Lock()
					if isBulk {
						m.pwp5BulkHydra = nil
						m.pwp5BulkLabel = "Phantom-TLS:" + vt.ID
					} else {
						m.pwp5Hydra = nil
						m.pwp5Label = "Phantom-TLS:" + vt.ID
					}
					m.pwp5Mu.Unlock()
					if !isBulk {
						m.mu.Lock()
						m.activeProto = "PWP-5/phantom-tls"
						m.mu.Unlock()
					}
					m.failoverCount.Add(1)
					roundCancel()
					return
				}
				_ = res.Carrier.Close()
			}
		}
		roundCancel()
	}

	// All resume attempts failed: drop orphaned client handle cleanly so next OpenStream reconnects.
	_ = sess.Close()
	clearSlotIfSame(sess)
}

var _ io.ReadWriteCloser = (*PWP5Stream)(nil)
