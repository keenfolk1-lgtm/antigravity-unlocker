package core

import (
	"bufio"
	"context"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/hkdf"
)

const (
	FrameRekey byte = 0x0A
	FramePad   byte = 0x0B

	pwp4HeaderSize          = 7
	pwp4MaxPayload          = MaxMuxChunkSize
	pwp4MinEncLen           = pwp4HeaderSize + chacha20poly1305.Overhead
	pwp4MaxEncLen           = pwp4HeaderSize + pwp4MaxPayload + chacha20poly1305.Overhead
	pwp4InitialInfo         = "pixelcore-pwp4-v1"
	pwp4RekeyInfo           = "pixelcore-pwp4-rekey"
	pwp4RekeySaltLen        = 32
	PWP4RekeyFrameThreshold = uint64(1 << 28)
	PWP4RekeyByteThreshold  = uint64(4 * 1024 * 1024 * 1024)
	wsVerifiedCacheTTL      = 10 * time.Minute
	cf16KBClampedTTL        = 10 * time.Minute
)

var defaultCloudflareAnycastFallbackIPs = []string{
	"188.114.96.3",
	"188.114.97.7",
	"188.114.99.1",
	"104.18.2.2",
	"141.101.90.96",
	"162.159.192.1",
	"172.64.155.209",
	"104.19.192.102",
	"104.16.248.249",
	"104.20.1.1",
	"104.24.1.1",
	"104.26.1.1",
	"172.66.1.1",
	"162.159.135.42",
	"104.17.175.85",
}

type wsCleanEndpoint struct {
	ip          string
	port        int
	sni         string
	utlsProfile string
	dpiProfile  DPIProfile
	enableSplit bool
	forceTLS12  bool
	verifiedAt  time.Time
}

type wsDialTarget struct {
	ip          string
	port        int
	sni         string
	utlsProfile string
	dpiProfile  DPIProfile
	enableSplit bool
	forceTLS12  bool
	label       string
}

var (
	ErrPWP4FrameTooLarge    = errors.New("pwp4 frame payload exceeds 32768 bytes")
	ErrPWP4InvalidFrameLen  = errors.New("pwp4 encrypted frame length out of bounds")
	ErrPWP4AuthFailed       = errors.New("pwp4 aead authentication failed")
	ErrPWP4InvalidRekeySalt = errors.New("pwp4 rekey salt must be 32 bytes")
)

// PWP4Cipher implements ChaCha20-Poly1305 AEAD + 2B length mask with AEAD AD binding.
type PWP4Cipher struct {
	key             [32]byte
	maskKey         [16]byte
	aead            cipher.AEAD
	epoch           uint32
	seq             uint64
	bytesInEpoch    uint64
	rekeyFrameLimit uint64
	rekeyByteLimit  uint64
}

func newPWP4Cipher(keySlice, maskSlice []byte) (*PWP4Cipher, error) {
	if len(keySlice) != 32 || len(maskSlice) != 16 {
		return nil, errors.New("pwp4 invalid key material sizes")
	}
	aead, err := chacha20poly1305.New(keySlice)
	if err != nil {
		return nil, err
	}
	c := &PWP4Cipher{
		aead:            aead,
		rekeyFrameLimit: PWP4RekeyFrameThreshold,
		rekeyByteLimit:  PWP4RekeyByteThreshold,
	}
	copy(c.key[:], keySlice)
	copy(c.maskKey[:], maskSlice)
	return c, nil
}

// DerivePWP4KeyMaterial derives 96 bytes matching PixelCore_v3_Server aead.go 100%.
func DerivePWP4KeyMaterial(matchedSecret, clientNonceHex32, serverSaltHex32 string) ([96]byte, error) {
	var keyMat [96]byte
	salt := []byte(clientNonceHex32 + ":" + serverSaltHex32)
	r := hkdf.New(sha256.New, []byte(matchedSecret), salt, []byte(pwp4InitialInfo))
	if _, err := io.ReadFull(r, keyMat[:]); err != nil {
		return keyMat, err
	}
	return keyMat, nil
}

// NewPWP4ClientCiphers constructs client-side (rx=s2c, tx=c2s) AEAD ciphers.
func NewPWP4ClientCiphers(matchedSecret, clientNonceHex32, serverSaltHex32 string) (rx *PWP4Cipher, tx *PWP4Cipher, err error) {
	mat, err := DerivePWP4KeyMaterial(matchedSecret, clientNonceHex32, serverSaltHex32)
	if err != nil {
		return nil, nil, err
	}
	tx, err = newPWP4Cipher(mat[0:32], mat[64:80])
	if err != nil {
		return nil, nil, err
	}
	rx, err = newPWP4Cipher(mat[32:64], mat[80:96])
	if err != nil {
		return nil, nil, err
	}
	return rx, tx, nil
}

func (c *PWP4Cipher) Epoch() uint32        { return c.epoch }
func (c *PWP4Cipher) Seq() uint64          { return c.seq }
func (c *PWP4Cipher) BytesInEpoch() uint64 { return c.bytesInEpoch }

// SetRekeyLimits overrides frame/byte thresholds (used in unit tests).
func (c *PWP4Cipher) SetRekeyLimits(maxFrames, maxBytes uint64) {
	if maxFrames > 0 {
		c.rekeyFrameLimit = maxFrames
	}
	if maxBytes > 0 {
		c.rekeyByteLimit = maxBytes
	}
}

func (c *PWP4Cipher) NeedsRekey() bool {
	if c.seq >= ^uint64(0)-16 {
		return true
	}
	if c.rekeyFrameLimit > 0 && c.seq >= c.rekeyFrameLimit {
		return true
	}
	if c.rekeyByteLimit > 0 && c.bytesInEpoch >= c.rekeyByteLimit {
		return true
	}
	return false
}

func (c *PWP4Cipher) currentNonceAndMask() (nonce [12]byte, mask uint16) {
	binary.BigEndian.PutUint32(nonce[0:4], c.epoch)
	binary.BigEndian.PutUint64(nonce[4:12], c.seq)
	var maskInput [28]byte
	copy(maskInput[0:16], c.maskKey[:])
	copy(maskInput[16:28], nonce[:])
	h := sha256.Sum256(maskInput[:])
	return nonce, binary.BigEndian.Uint16(h[0:2])
}

// Rekey rotates curKey and maskKey using 32B random salt, increments epoch, resets seq=0.
func (c *PWP4Cipher) Rekey(newSalt []byte) error {
	if len(newSalt) != pwp4RekeySaltLen {
		return ErrPWP4InvalidRekeySalt
	}
	if c.epoch == ^uint32(0) {
		return errors.New("pwp4 epoch exhausted")
	}
	r := hkdf.New(sha256.New, c.key[:], newSalt, []byte(pwp4RekeyInfo))
	var nextMat [48]byte
	if _, err := io.ReadFull(r, nextMat[:]); err != nil {
		return err
	}
	aead, err := chacha20poly1305.New(nextMat[0:32])
	if err != nil {
		return err
	}
	copy(c.key[:], nextMat[0:32])
	copy(c.maskKey[:], nextMat[32:48])
	c.aead = aead
	c.epoch++
	c.seq = 0
	c.bytesInEpoch = 0
	return nil
}

// SealFrame encrypts one PWP-4 wire frame using wireLenBytes[0:2] as ChaCha20-Poly1305 AD.
func (c *PWP4Cipher) SealFrame(frameType byte, streamID uint32, payload []byte) ([]byte, error) {
	if len(payload) > pwp4MaxPayload {
		return nil, ErrPWP4FrameTooLarge
	}
	if c.seq == ^uint64(0) {
		return nil, errors.New("pwp4 nonce sequence exhausted")
	}
	inner := make([]byte, pwp4HeaderSize+len(payload))
	inner[0] = frameType
	binary.BigEndian.PutUint32(inner[1:5], streamID)
	binary.BigEndian.PutUint16(inner[5:7], uint16(len(payload)))
	if len(payload) > 0 {
		copy(inner[pwp4HeaderSize:], payload)
	}
	encLen := uint16(len(inner) + chacha20poly1305.Overhead)
	nonce, mask := c.currentNonceAndMask()
	wireLen := encLen ^ mask

	out := make([]byte, 2+int(encLen))
	binary.BigEndian.PutUint16(out[0:2], wireLen)
	c.aead.Seal(out[2:2], nonce[:], inner, out[0:2])
	c.seq++
	c.bytesInEpoch += uint64(len(payload))
	return out, nil
}

// OpenFrame reads, unmasks, authenticates, and decrypts one PWP-4 wire frame.
func (c *PWP4Cipher) OpenFrame(r io.Reader, scratch []byte) (byte, uint32, []byte, []byte, error) {
	if c.seq == ^uint64(0) {
		return 0, 0, nil, scratch, errors.New("pwp4 nonce sequence exhausted")
	}
	var wireLenBytes [2]byte
	if _, err := io.ReadFull(r, wireLenBytes[:]); err != nil {
		return 0, 0, nil, scratch, err
	}
	nonce, mask := c.currentNonceAndMask()
	encLen := int(binary.BigEndian.Uint16(wireLenBytes[:]) ^ mask)
	if encLen < pwp4MinEncLen || encLen > pwp4MaxEncLen {
		return 0, 0, nil, scratch, ErrPWP4InvalidFrameLen
	}
	if cap(scratch) < encLen {
		scratch = make([]byte, encLen)
	}
	ctBuf := scratch[:encLen]
	if _, err := io.ReadFull(r, ctBuf); err != nil {
		return 0, 0, nil, scratch, err
	}
	plain, err := c.aead.Open(ctBuf[:0], nonce[:], ctBuf, wireLenBytes[:])
	if err != nil {
		return 0, 0, nil, scratch, ErrPWP4AuthFailed
	}
	if len(plain) < pwp4HeaderSize {
		return 0, 0, nil, scratch, ErrPWP4AuthFailed
	}
	fType := plain[0]
	streamID := binary.BigEndian.Uint32(plain[1:5])
	pLen := int(binary.BigEndian.Uint16(plain[5:7]))
	if pLen != len(plain)-pwp4HeaderSize || pLen > pwp4MaxPayload {
		return 0, 0, nil, scratch, ErrPWP4AuthFailed
	}
	c.seq++
	c.bytesInEpoch += uint64(pLen)
	return fType, streamID, plain[pwp4HeaderSize : pwp4HeaderSize+pLen], scratch, nil
}

type pwp4ClientCodec struct {
	rx        *PWP4Cipher
	tx        *PWP4Cipher
	rxScratch []byte
}

func (c *pwp4ClientCodec) ProtocolName() string { return "PWP-4" }

func (c *pwp4ClientCodec) WriteFrame(w io.Writer, frameType byte, streamID uint32, _ byte, payload []byte, randomPadMax int) error {
	if c.tx.NeedsRekey() && frameType != FrameRekey {
		var salt [pwp4RekeySaltLen]byte
		if _, err := rand.Read(salt[:]); err != nil {
			return err
		}
		rekeyWire, err := c.tx.SealFrame(FrameRekey, 0, salt[:])
		if err != nil {
			return err
		}
		if err := writeFull(w, rekeyWire); err != nil {
			return err
		}
		if err := c.tx.Rekey(salt[:]); err != nil {
			return err
		}
	}

	wire, err := c.tx.SealFrame(frameType, streamID, payload)
	if err != nil {
		return err
	}
	if err := writeFull(w, wire); err != nil {
		return err
	}

	if randomPadMax > 0 && frameType != FrameRekey && frameType != FramePad {
		nBig, rErr := rand.Int(rand.Reader, big.NewInt(int64(randomPadMax+1)))
		if rErr == nil && nBig.Int64() > 0 {
			padBytes := make([]byte, int(nBig.Int64()))
			_, _ = rand.Read(padBytes)
			padWire, perr := c.tx.SealFrame(FramePad, 0, padBytes)
			if perr != nil {
				return perr
			}
			if werr := writeFull(w, padWire); werr != nil {
				return werr
			}
		}
	}
	return nil
}

func (c *pwp4ClientCodec) ReadFrame(r io.Reader) (byte, uint32, []byte, error) {
	fType, sid, payload, updated, err := c.rx.OpenFrame(r, c.rxScratch)
	c.rxScratch = updated
	if err != nil {
		return 0, 0, nil, err
	}
	cp := make([]byte, len(payload))
	copy(cp, payload)
	return fType, sid, cp, nil
}

// DialPWP4Mux performs POST <pwp4_path> with random 64..512B pad and Chrome-like cookies,
// returning ErrPWP4Unsupported if the remote server looks like a v1.9.0 node (no __cfruid=...m4).
func DialPWP4Mux(
	dialRes *UTLSDialResult,
	node NodeConfig,
	clientUUID, hwid string,
	clockOffset *atomic.Int64,
) (*ClientMuxSession, error) {
	if node.Secret == "" {
		return nil, fmt.Errorf("missing manifest secret for node %s", node.Name)
	}
	conn := dialRes.Conn
	sniHost := node.SNI
	if sniHost == "" {
		sniHost = DefaultSNI
	}

	offset := int64(0)
	if clockOffset != nil {
		offset = clockOffset.Load()
	}
	tsStr := strconv.FormatInt(time.Now().Unix()+offset, 10)

	var nonceRaw [16]byte
	_, _ = rand.Read(nonceRaw[:])
	clientNonceHex32 := hex.EncodeToString(nonceRaw[:])

	padLenBig, _ := rand.Int(rand.Reader, big.NewInt(449))
	padLen := 64 + int(padLenBig.Int64())
	padBody := make([]byte, padLen)
	_, _ = rand.Read(padBody)

	hmacMsg := fmt.Sprintf("pwp4:%s:%s:%s:%s:%d", tsStr, clientNonceHex32, clientUUID, hwid, padLen)
	mac := hmac.New(sha256.New, []byte(node.Secret))
	_, _ = mac.Write([]byte(hmacMsg))
	hmacHex32 := hex.EncodeToString(mac.Sum(nil)[:16])

	pwp4Path := node.EffectivePWP4Path()
	hdrsStr := fmt.Sprintf(
		"POST %s HTTP/1.1\r\n"+
			"Host: %s\r\n"+
			"User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/133.0.0.0 Safari/537.36\r\n"+
			"Content-Type: application/octet-stream\r\n"+
			"Content-Length: 107374182400\r\n"+
			"X-Pad-Len: %d\r\n"+
			"Accept: */*\r\n"+
			"Cookie: _cfuvid=%s.%s.%s; _px4=%s.%s\r\n"+
			"Connection: keep-alive\r\n\r\n",
		pwp4Path, sniHost, padLen, tsStr, hwid, clientUUID, clientNonceHex32, hmacHex32,
	)

	pkt := make([]byte, len(hdrsStr)+len(padBody))
	copy(pkt, hdrsStr)
	copy(pkt[len(hdrsStr):], padBody)

	_ = conn.SetDeadline(time.Now().Add(8 * time.Second))
	if err := writeFull(conn, pkt); err != nil {
		return nil, err
	}

	br := bufio.NewReaderSize(conn, 64*1024)
	statusLine, hdrs, err := readHTTPResponseHeaders(br)
	_ = conn.SetDeadline(time.Time{})
	if err != nil {
		return nil, fmt.Errorf("pwp4 read response: %w", err)
	}

	resynced := syncClockFromHTTPDate(hdrs.Get("Date"), offset, clockOffset)

	if strings.Contains(statusLine, " 403 ") {
		edgeStatus := strings.TrimSpace(hdrs.Get("X-Edge-Status"))
		if resynced && (edgeStatus == "" || strings.Contains(strings.ToUpper(edgeStatus), "TIME") || strings.Contains(strings.ToUpper(edgeStatus), "SIG")) {
			return nil, ErrClockResynced
		}
		return nil, fmt.Errorf("%w: %s", ErrLicenseRejected, edgeStatus)
	}

	// v1.9.0 nodes return 404/405 or 200 text/html decoy without __cfruid=<32hex>.m4
	if strings.Contains(statusLine, " 404 ") || strings.Contains(statusLine, " 405 ") || strings.Contains(statusLine, " 501 ") {
		return nil, ErrPWP4Unsupported
	}
	if !strings.Contains(statusLine, " 200 ") {
		if resynced {
			return nil, ErrClockResynced
		}
		return nil, fmt.Errorf("%w (%s)", ErrPWP4Unsupported, statusLine)
	}

	serverSaltHex32 := extractPWP4Salt(hdrs.Values("Set-Cookie"))
	if serverSaltHex32 == "" {
		// e.g. v1.9.0 returned 200 OK text/html decoy or mismatched secret HMAC decoy
		if resynced {
			return nil, ErrClockResynced
		}
		return nil, ErrPWP4Unsupported
	}

	srvPadLen := 0
	if srvPadStr := strings.TrimSpace(hdrs.Get("X-Pad-Len")); srvPadStr != "" {
		parsedPad, pErr := strconv.Atoi(srvPadStr)
		if pErr != nil || parsedPad < 0 || parsedPad > 4096 {
			return nil, errors.New("pwp4 unreasonable server pad length")
		}
		srvPadLen = parsedPad
	}
	if clStr := strings.TrimSpace(hdrs.Get("Content-Length")); clStr != "" {
		respCL, clErr := strconv.ParseInt(clStr, 10, 64)
		if clErr != nil || respCL <= 0 || respCL < int64(srvPadLen) {
			return nil, errors.New("pwp4 invalid response content-length")
		}
	}
	if srvPadLen > 0 {
		srvPad := make([]byte, srvPadLen)
		_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		_, rErr := io.ReadFull(br, srvPad)
		_ = conn.SetReadDeadline(time.Time{})
		if rErr != nil {
			return nil, rErr
		}
	}

	rx, tx, err := NewPWP4ClientCiphers(node.Secret, clientNonceHex32, serverSaltHex32)
	if err != nil {
		return nil, err
	}

	meta := parseEdgeTelemetryHeader(hdrs.Get("X-Edge-Telemetry"))
	meta.Proto = "PWP-4"
	codec := &pwp4ClientCodec{rx: rx, tx: tx}
	return NewClientMuxSession(conn, br, codec, node, meta), nil
}

func extractPWP4Salt(setCookies []string) string {
	for _, sc := range setCookies {
		for _, part := range strings.Split(sc, ";") {
			p := strings.TrimSpace(part)
			if !strings.HasPrefix(p, "__cfruid=") {
				continue
			}
			val := strings.TrimPrefix(p, "__cfruid=")
			if strings.HasSuffix(val, ".m4") && len(val) == 35 {
				salt := strings.TrimSuffix(val, ".m4")
				if _, err := hex.DecodeString(salt); err == nil {
					return strings.ToLower(salt)
				}
			}
		}
	}
	return ""
}

type roleDialCall struct {
	done chan struct{}
	sess *ClientMuxSession
	err  error
}

// MuxManager manages role-based active mux sessions (ai / media), pre-warmed standby,
// zero-drop hot failover (<150ms), v1.9 PWP-3 seamless fallback, and Instant Wake recovery.
type MuxManager struct {
	mu           sync.Mutex
	cfg          *EngineConfig
	resolver     *DohResolver
	autoTuner    *DPIAutoTuner
	rootCAs      *x509.CertPool
	insecureTest bool
	clockOffset  atomic.Int64
	netFP        atomic.Value

	sessions    map[string]*ClientMuxSession // role -> primary active session
	standby     *ClientMuxSession            // pre-warmed backup session
	standbyNode NodeConfig

	selector        *SmartNodeSelector
	mediaPool       *MediaSessionPool
	mediaScaleMu    sync.Mutex
	dialControlProv func() func(network, address string, c syscall.RawConn) error

	nodeStatuses map[string]NodeProbeStatus
	activeProto  string
	utlsProfile  string

	failoverCount    atomic.Int64
	instantWakeCount atomic.Int64
	lastPingSess     *ClientMuxSession
	lastPingMs       int64
	lastWakeReason   string
	lastWakeUnix     int64
	lastLicenseErr   string
	lastConnectErr   string
	connectGen       atomic.Uint64

	// Optional hook to customize dialing in unit tests without live network.
	dialNodeOverride           func(ctx context.Context, node NodeConfig, forcePWP3 bool) (*ClientMuxSession, string, error)
	pwp5FallbackOverride       func(ctx context.Context, role, targetHost string, targetPort int, initialData []byte) (net.Conn, string, error)
	wsAntiFreezeProbeOverride  func(*ClientMuxSession) error
	directMux36KBProbeOverride func(ctx context.Context, address, sni, utlsProfile, edgeSecret, uuid, hwid string, dpiProfile DPIProfile, enableSplit bool, pins []string, requirePin bool, rootCAs *x509.CertPool, insecure bool, dialControl func(network, address string, c syscall.RawConn) error) error
	wsFallbackIPsOverride      []string
	wsVerifiedIPs              map[string]wsCleanEndpoint
	cf16KBClamped              map[string]time.Time

	wakeMu           sync.Mutex
	wakeInFlight     atomic.Bool
	lastWakeAt       time.Time
	aiMigrateRunning atomic.Bool
	stopCtx          context.Context
	stopCancel       context.CancelFunc
	stopCh           chan struct{}
	stopOnce         sync.Once
	onWakeCb         func(reason string, failoverMs int64)

	// B3 fix: allNodesFailedCh is closed/replaced whenever all dial candidates
	// fail so the CLI background goroutine can trigger a manifest refresh.
	allNodesFailedMu sync.Mutex
	allNodesFailedCh chan struct{}

	// PWP-5 carrier-independent session lifecycle & Live X-Ray event stream (v3.0).
	eventBus               *XRayEventBus
	netProfiles            *NetProfileStore
	roleDialMu             sync.Mutex
	roleDialInflight       map[string]*roleDialCall
	pwp5DialMu             sync.Mutex
	pwp5Mu                 sync.Mutex
	pwp5Sess               *PWP5Session
	pwp5Hydra              *Hydra16ClientCarrier
	pwp5Label              string
	pwp5OriginHost         string
	pwp5Migrating          atomic.Bool
	pwp5BulkDialMu         sync.Mutex
	pwp5BulkSess           *PWP5Session
	pwp5BulkHydra          *Hydra16ClientCarrier
	pwp5BulkLabel          string
	pwp5BulkOriginHost         string
	pwp5BulkMigrating          atomic.Bool
	pwp5BulkLastUsedNano       atomic.Int64
	pwp5Aux                    *pwp5AuxSlot
	pwp5AuxSFMu                sync.Mutex
	pwp5AuxInflight            map[AIProvider]*auxDialCall
	pwp5AuxCooldown            map[AIProvider]time.Time
	oauthActive                atomic.Bool
	auxCooldownOverride        time.Duration
	auxIdleReapPhantomOverride time.Duration
	auxIdleReapHydraOverride   time.Duration
	pwp5StreamPingGrace        time.Duration
	pwp5UpgradeRunning      atomic.Bool
	pwp5LastUpgradeTryNano  atomic.Int64
	pwp5LastAIPulseCheckNs  atomic.Int64
	pwp5AIPulseInterval     time.Duration
	pwp5DialFreshOverride   func(ctx context.Context, role string, allowHydra16 bool, isBulk bool, opts pwp5DialOpts) (*PWP5Session, *Hydra16ClientCarrier, string, string, string, error)
	networkChangeHook       atomic.Value // func()
	drainingPWP5           []*PWP5Session
	retiredBytesUp         atomic.Uint64
	retiredBytesDown       atomic.Uint64
	lastRegionErr          atomic.Value
	phantomNegMu           sync.Mutex
	phantomNegCache        map[string]time.Time
	phantomDegradedHosts   map[string]time.Time
	phantomDegradeHistory  map[string]phantomFailTrack
	phantomTransientFails  map[string]phantomFailTrack
}

var (
	errPWP5ProactiveStall  = errors.New("proactive stall watchdog")
	errPWP5PingWatchdog    = errors.New("carrier ping watchdog")
	errPWP5SoftDegradation = errors.New("sustained carrier degradation")
)

type phantomFailTrack struct {
	count  int
	lastAt time.Time
}

// ErrRegionUnavailable indicates no healthy transport exists in the user's strict FailClosedRegion.
var ErrRegionUnavailable = errors.New("preferred region unavailable")

// RegionUnavailableError carries the failing region and available alternative country codes.
type RegionUnavailableError struct {
	Region       string
	Alternatives []string
}

func (e *RegionUnavailableError) Error() string {
	if len(e.Alternatives) > 0 {
		return fmt.Sprintf("region %s unavailable (alternatives: %s)", e.Region, strings.Join(e.Alternatives, ", "))
	}
	return fmt.Sprintf("region %s unavailable", e.Region)
}

func (e *RegionUnavailableError) Is(target error) bool {
	return target == ErrRegionUnavailable
}

// NodeProbeStatus reports cached status for /__pixelcore/telemetry and X-Ray.
type NodeProbeStatus struct {
	Name      string   `json:"name"`
	Region    string   `json:"region"`
	Host      string   `json:"host"`
	Port      int      `json:"port"`
	Mux       bool     `json:"mux"`
	Online    bool     `json:"online"`
	LatencyMs int64    `json:"latency_ms"`
	Roles     []string `json:"roles,omitempty"`
	PWP4Ready bool     `json:"pwp4_ready"`
}

// NewMuxManager creates a MuxManager and starts background Instant Wake + standby pre-warming if enabled.
func NewMuxManager(cfg *EngineConfig, resolver *DohResolver) *MuxManager {
	sel := NewSmartNodeSelector()
	stopCtx, stopCancel := context.WithCancel(context.Background())
	m := &MuxManager{
		cfg:              cfg,
		resolver:         resolver,
		autoTuner:        NewDPIAutoTuner(""),
		sessions:         make(map[string]*ClientMuxSession),
		roleDialInflight: make(map[string]*roleDialCall),
		nodeStatuses:     make(map[string]NodeProbeStatus),
		wsVerifiedIPs:    make(map[string]wsCleanEndpoint),
		cf16KBClamped:    make(map[string]time.Time),
		phantomNegCache:  make(map[string]time.Time),
		selector:         sel,
		mediaPool:        NewMediaSessionPool(),
		activeProto:      "PWP-4",
		utlsProfile:      "HelloChrome_Auto",
		stopCtx:          stopCtx,
		stopCancel:       stopCancel,
		stopCh:           make(chan struct{}),
		allNodesFailedCh: make(chan struct{}),
		eventBus:         NewXRayEventBus(128),
		netProfiles:      NewNetProfileStore(""),
	}
	sel.SetTransportDeps(resolver, nil, false, &m.clockOffset)
	fp := ComputeGatewayFingerprint()
	if fp == "" || fp == "none" {
		fp = computeLocalInterfaceFingerprint()
	}
	m.netFP.Store(fp)
	m.lastRegionErr.Store("")
	if m.resolver != nil && m.netProfiles != nil {
		if ent, ok := m.netProfiles.Get(fp); ok && ent.BestDoHUpstream != "" {
			m.resolver.SeedPreferredUpstream(ent.BestDoHUpstream)
		}
	}
	if cfg != nil && strings.EqualFold(cfg.V2.UTLSProfile, "firefox") {
		m.utlsProfile = "HelloFirefox_Auto"
	}
	return m
}

// AllNodesFailed returns a channel that is closed each time all dial candidates
// fail (B3 fix: lets the CLI goroutine trigger a manifest refresh with 60s cooldown).
// A new channel is installed before closing the previous one, so callers can
// range/select on it safely.
func (m *MuxManager) AllNodesFailed() <-chan struct{} {
	m.allNodesFailedMu.Lock()
	ch := m.allNodesFailedCh
	m.allNodesFailedMu.Unlock()
	return ch
}

// signalAllNodesFailed closes the current allNodesFailedCh and replaces it.
func (m *MuxManager) signalAllNodesFailed() {
	m.allNodesFailedMu.Lock()
	old := m.allNodesFailedCh
	m.allNodesFailedCh = make(chan struct{})
	m.allNodesFailedMu.Unlock()
	close(old)
}

// SetDialControlProvider registers a dynamic callback returning a socket Control hook while TUN is active.
func (m *MuxManager) SetDialControlProvider(fn func() func(network, address string, c syscall.RawConn) error) {
	m.mu.Lock()
	m.dialControlProv = fn
	m.mu.Unlock()
}

func (m *MuxManager) getDialControl() func(network, address string, c syscall.RawConn) error {
	m.mu.Lock()
	prov := m.dialControlProv
	m.mu.Unlock()
	if prov != nil {
		return prov()
	}
	return nil
}

// SetAutoTuner sets a custom DPIAutoTuner (useful in isolated tests).
func (m *MuxManager) SetAutoTuner(t *DPIAutoTuner) {
	m.mu.Lock()
	m.autoTuner = t
	m.mu.Unlock()
}

func (m *MuxManager) getAutoTuner() *DPIAutoTuner {
	m.mu.Lock()
	t := m.autoTuner
	m.mu.Unlock()
	return t
}

func (m *MuxManager) currentNetFingerprint() string {
	if v, ok := m.netFP.Load().(string); ok && v != "" && v != "none" {
		return v
	}
	fp := ComputeGatewayFingerprint()
	if fp == "" || fp == "none" {
		fp = computeLocalInterfaceFingerprint()
	}
	if fp != "" {
		m.netFP.Store(fp)
	}
	return fp
}

// LastRegionError returns the most recent FailClosedRegion error message, if any.
func (m *MuxManager) LastRegionError() string {
	if m == nil {
		return ""
	}
	if v, ok := m.lastRegionErr.Load().(string); ok {
		return v
	}
	return ""
}

// ClearNegativeCachesForNetFP drops negative caches for the active network fingerprint.
func (m *MuxManager) ClearNegativeCachesForNetFP() {
	if m == nil {
		return
	}
	netFP := m.currentNetFingerprint()
	m.clearPhantomNegCache(false)
	clearV5PhantomRTTCache()
	clearHydra16AnycastPenalties()
	m.mu.Lock()
	if m.cf16KBClamped != nil {
		delete(m.cf16KBClamped, netFP)
	}
	m.mu.Unlock()
	if m.netProfiles != nil {
		m.netProfiles.ClearNegativeHints(netFP)
	}
}

// StartMonitors launches OS network-change watcher, clock-jump Instant Wake detector and standby warm loop.
func (m *MuxManager) StartMonitors(onWake func(reason string, failoverMs int64)) {
	m.mu.Lock()
	m.onWakeCb = onWake
	m.mu.Unlock()
	go m.instantWakeWatchLoop()
	go m.standbyMaintenanceLoop()
}

// Close shuts down background monitors, active sessions, draining sessions, and standby session.
func (m *MuxManager) Close() {
	m.stopOnce.Do(func() {
		if m.stopCancel != nil {
			m.stopCancel()
		}
		close(m.stopCh)
	})
	m.closePWP5Session()
	if m.netProfiles != nil {
		m.netProfiles.Close()
	}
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

// UpdateConfig replaces the active config safely (e.g., after manifest refresh or activation).
func (m *MuxManager) UpdateConfig(cfg *EngineConfig) {
	m.mu.Lock()
	m.cfg = cfg
	m.mu.Unlock()
}

func (m *MuxManager) hasDirectNonCFNode() bool {
	if m == nil {
		return false
	}
	m.mu.Lock()
	cfg := m.cfg
	m.mu.Unlock()
	if cfg == nil {
		return false
	}
	if strings.TrimSpace(cfg.ActiveNode.Host) != "" && !isWSHost(cfg.ActiveNode) {
		return true
	}
	for _, n := range cfg.Nodes {
		if strings.TrimSpace(n.Host) != "" && !isWSHost(n) {
			return true
		}
	}
	return false
}

// WarmConnect initializes the primary session and pre-warms standby.
// On dual-capable nodes (full-duplex WS/PWP-4 + Hydra-16), full-duplex WS/PWP-4 is preferred first
// so unclamped ISPs get full line speed and low ping; Hydra-16 activates automatically on 16KB TSPU clamping.
func (m *MuxManager) WarmConnect(ctx context.Context) error {
	m.mu.Lock()
	cfg := m.cfg
	override := m.dialNodeOverride
	m.mu.Unlock()

	clamped16 := m.isNetwork16KBClamped(m.currentNetFingerprint())
	if override == nil && m.shouldPreferPWP5Primary(cfg) {
		allowHydra := clamped16 || !hasLegacyMuxConfigured(cfg) ||
			strings.EqualFold(cfg.TransportProfile, "stealth") || strings.EqualFold(cfg.TransportProfile, "ip-bypass")
		if _, _, p5Err := m.getOrConnectPWP5SessionWithMode(ctx, "ai", allowHydra); p5Err == nil {
			return nil
		} else if errors.Is(p5Err, ErrRegionUnavailable) || errors.Is(p5Err, ErrLicenseRejected) {
			return p5Err
		} else if allowHydra && clamped16 && !m.hasDirectNonCFNode() {
			if emErr := m.tryEmergencyWarmConnect(ctx, cfg); emErr == nil {
				return nil
			}
			return p5Err
		}
	}

	wsCtx := ctx
	var wsCancel context.CancelFunc
	if override == nil && hasPWP5Configured(cfg) {
		if dl, ok := ctx.Deadline(); !ok || time.Until(dl) > 9*time.Second {
			wsCtx, wsCancel = context.WithTimeout(ctx, 9*time.Second)
		}
	}
	_, err := m.getOrConnectRole(wsCtx, "ai")
	if wsCancel != nil {
		wsCancel()
	}
	if err == nil {
		if !m.isStopped() {
			go m.ensureStandby(context.Background())
		}
		return nil
	}

	if override == nil && hasPWP5Configured(cfg) && !clamped16 && !errors.Is(err, ErrLicenseRejected) && !errors.Is(ctx.Err(), context.Canceled) {
		m.markNetwork16KBClamped(m.currentNetFingerprint(), err.Error())
		fbCtx, fbCancel := m.deriveHydraFallbackContext(ctx)
		defer fbCancel()
		if _, _, p5Err := m.getOrConnectPWP5SessionWithMode(fbCtx, "ai", true); p5Err == nil {
			return nil
		}
	}
	if override == nil && !errors.Is(err, ErrLicenseRejected) && !errors.Is(err, ErrRegionUnavailable) {
		if emErr := m.tryEmergencyWarmConnect(ctx, cfg); emErr == nil {
			return nil
		}
	}
	return err
}

func isAutoRegionConfig(cfg *EngineConfig) bool {
	if cfg == nil {
		return true
	}
	pref := strings.TrimSpace(cfg.PreferredRegion)
	return pref == "" || strings.EqualFold(pref, "auto")
}

func (m *MuxManager) tryEmergencyWarmConnect(ctx context.Context, cfg *EngineConfig) error {
	if m == nil || cfg == nil || !isAutoRegionConfig(cfg) || !hasEmergencyFallbackConfigured(cfg) {
		return errors.New("emergency fallback unavailable")
	}
	if ctx != nil && ctx.Err() != nil {
		return ctx.Err()
	}
	emCtx := ctx
	var cancel context.CancelFunc
	if emCtx == nil || emCtx == context.Background() {
		emCtx, cancel = context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
	} else if dl, ok := emCtx.Deadline(); !ok || time.Until(dl) < 5*time.Second {
		base := m.stopCtx
		if base == nil {
			base = context.Background()
		}
		emCtx, cancel = context.WithTimeout(base, 8*time.Second)
		defer cancel()
	}
	if hasPWP5Configured(cfg) {
		if _, _, p5Err := m.getOrConnectPWP5SessionForSlotWithOpts(emCtx, "ai", true, false, pwp5DialOpts{emergencyOnly: true}); p5Err == nil {
			return nil
		}
	}
	if _, p4Err := m.dialEmergencyRole(emCtx, "ai"); p4Err == nil {
		return nil
	}
	return errors.New("emergency fallback failed")
}

func (m *MuxManager) dialEmergencyRole(ctx context.Context, role string) (*ClientMuxSession, error) {
	m.mu.Lock()
	cands := m.selectCandidateNodesLockedFiltered(role, true)
	gen := m.connectGen.Load()
	m.mu.Unlock()
	if len(cands) == 0 {
		return nil, errors.New("no emergency pwp4 nodes configured")
	}
	return m.dialRoleSlow(ctx, role, gen, cands)
}

// OpenStream opens a proxied TCP stream using role routing ("ai" / "media") with
// automatic zero-drop hot failover (<150ms on SynAck/Ping stall) to pre-warmed standby.
func (m *MuxManager) OpenStream(ctx context.Context, role, targetHost string, targetPort int) (*ClientMuxStream, string, error) {
	return m.openMuxClientStream(ctx, role, targetHost, targetPort, nil)
}

// SupportsPWP5ZeroRTT reports whether PWP-5 transport is active or selected as primary carrier.
func (m *MuxManager) SupportsPWP5ZeroRTT() bool {
	if m == nil {
		return false
	}
	if s, _ := m.ActivePWP5Session(); s != nil {
		return true
	}
	m.mu.Lock()
	cfg := m.cfg
	override := m.dialNodeOverride
	m.mu.Unlock()
	return override == nil && m.shouldPreferPWP5Primary(cfg)
}

func (m *MuxManager) deriveHydraFallbackContext(parent context.Context) (context.Context, context.CancelFunc) {
	if parent != nil && parent.Err() == nil {
		if dl, ok := parent.Deadline(); !ok || time.Until(dl) >= 5*time.Second {
			return parent, func() {}
		}
	}
	base := m.stopCtx
	if base == nil {
		base = context.Background()
	}
	return context.WithTimeout(base, 10*time.Second)
}

func openLegacyStreamWithInitialData(sess *ClientMuxSession, targetHost string, targetPort int, initialData []byte, timeout time.Duration) (*ClientMuxStream, error) {
	st, err := sess.OpenTCPStream(targetHost, targetPort, timeout)
	if err != nil {
		return nil, err
	}
	if len(initialData) > 0 {
		if _, werr := st.Write(initialData); werr != nil {
			_ = st.Close()
			return nil, werr
		}
	}
	return st, nil
}

// OpenStreamWithPayload opens a 0-RTT proxied stream carrying optional initialData inside SYN,
// preserving initialData locally until SynAck so standby failover or carrier migration can replay it losslessly.
// On dual-capable nodes, unclamped ISPs use full-duplex PWP-4/WS with automatic Hydra-16 fallback on 16KB TSPU clamping.
func (m *MuxManager) OpenStreamWithPayload(ctx context.Context, role, targetHost string, targetPort int, initialData []byte) (net.Conn, string, error) {
	m.mu.Lock()
	cfg := m.cfg
	override := m.dialNodeOverride
	pwp5Override := m.pwp5FallbackOverride
	m.mu.Unlock()

	clamped16 := m.isNetwork16KBClamped(m.currentNetFingerprint())
	preferPWP5 := m.shouldPreferPWP5Primary(cfg)
	if preferPWP5 {
		if pwp5Override != nil {
			if conn, nodeUsed, pErr := pwp5Override(ctx, role, targetHost, targetPort, initialData); pErr == nil && conn != nil {
				return conn, nodeUsed, nil
			}
		} else if override == nil {
			allowHydra := m.ActivePWP5SessionOnlyCheck() || clamped16 || !hasLegacyMuxConfigured(cfg) ||
				strings.EqualFold(cfg.TransportProfile, "stealth") || strings.EqualFold(cfg.TransportProfile, "ip-bypass")
			if conn, nodeUsed, p5Err, handled := m.openPWP5StreamIfEnabled(ctx, role, targetHost, targetPort, initialData, allowHydra); handled {
				return conn, nodeUsed, p5Err
			} else if p5Err != nil && errors.Is(p5Err, ErrRegionUnavailable) {
				return nil, nodeUsed, p5Err
			} else if clamped16 && !m.hasDirectNonCFNode() {
				if conn, fbNode, fbErr, handledEm := m.tryEmergencyOpenStream(ctx, cfg, role, targetHost, targetPort, initialData); handledEm && fbErr == nil && conn != nil {
					return conn, fbNode, nil
				}
				if p5Err == nil {
					p5Err = errors.New("hydra-16 stream unavailable on 16kb-clamped network")
				}
				return nil, nodeUsed, p5Err
			}
		}
	}

	canFallbackHydra := hasPWP5Configured(cfg) && (override == nil || pwp5Override != nil)
	wsCtx := ctx
	var wsCancel context.CancelFunc
	if canFallbackHydra && !m.hasLiveAISession() {
		if dl, ok := ctx.Deadline(); !ok || time.Until(dl) > 16*time.Second {
			wsCtx, wsCancel = context.WithTimeout(ctx, 16*time.Second)
		}
	}
	st, nodeUsed, err := m.openMuxClientStream(wsCtx, role, targetHost, targetPort, initialData)
	if wsCancel != nil {
		wsCancel()
	}
	if err == nil && st != nil {
		return st, nodeUsed, nil
	}

	if canFallbackHydra &&
		!clamped16 &&
		!errors.Is(err, ErrLicenseRejected) &&
		!errors.Is(err, ErrMuxStreamReset) &&
		!errors.Is(ctx.Err(), context.Canceled) {
		m.markNetwork16KBClamped(m.currentNetFingerprint(), err.Error())
		fbCtx, fbCancel := m.deriveHydraFallbackContext(ctx)
		defer fbCancel()
		if pwp5Override != nil {
			if conn, fbNode, pErr := pwp5Override(fbCtx, role, targetHost, targetPort, initialData); pErr == nil && conn != nil {
				return conn, fbNode, nil
			}
		} else if override == nil {
			if conn, fbNode, _, handled := m.openPWP5StreamIfEnabled(fbCtx, role, targetHost, targetPort, initialData, true); handled && conn != nil {
				return conn, fbNode, nil
			}
		}
	}
	if override == nil && pwp5Override == nil &&
		!errors.Is(err, ErrLicenseRejected) &&
		!errors.Is(err, ErrRegionUnavailable) &&
		!errors.Is(err, ErrMuxStreamReset) {
		if conn, fbNode, emErr, okEm := m.tryEmergencyOpenStream(ctx, cfg, role, targetHost, targetPort, initialData); okEm && emErr == nil && conn != nil {
			return conn, fbNode, nil
		}
	}
	return nil, nodeUsed, err
}

func (m *MuxManager) tryEmergencyOpenStream(ctx context.Context, cfg *EngineConfig, role, targetHost string, targetPort int, initialData []byte) (net.Conn, string, error, bool) {
	if m == nil || cfg == nil || !isAutoRegionConfig(cfg) || !hasEmergencyFallbackConfigured(cfg) {
		return nil, "", nil, false
	}
	if ctx != nil && ctx.Err() != nil {
		return nil, "", ctx.Err(), false
	}
	emCtx, cancel := m.deriveHydraFallbackContext(ctx)
	defer cancel()
	if hasPWP5Configured(cfg) {
		if conn, fbNode, pErr, handled := m.openPWP5StreamIfEnabledWithOpts(emCtx, role, targetHost, targetPort, initialData, true, pwp5DialOpts{emergencyOnly: true}); handled && pErr == nil && conn != nil {
			return conn, fbNode, nil, true
		}
	}
	sess, dErr := m.dialEmergencyRole(emCtx, role)
	if dErr != nil || sess == nil {
		return nil, "", dErr, false
	}
	st, serr := openLegacyStreamWithInitialData(sess, targetHost, targetPort, initialData, 4*time.Second)
	if serr != nil {
		return nil, "", serr, false
	}
	return st, sess.Node().Name, nil, true
}

func (m *MuxManager) openMuxClientStream(ctx context.Context, role, targetHost string, targetPort int, initialData []byte) (*ClientMuxStream, string, error) {
	if role == "" {
		role = "ai"
	}
	var sess *ClientMuxSession
	var err error
	if strings.EqualFold(role, "media") {
		sess, err = m.getOrConnectMediaSession(ctx)
	} else {
		sess, err = m.getOrConnectRole(ctx, role)
	}
	if err != nil {
		if sb := m.promoteStandby(role); sb != nil {
			m.failoverCount.Add(1)
			if strings.EqualFold(role, "media") && m.mediaPool != nil {
				m.mediaPool.Add(sb)
			}
			if st, serr := openLegacyStreamWithInitialData(sb, targetHost, targetPort, initialData, 3*time.Second); serr == nil {
				if !m.isStopped() {
					go m.ensureStandby(context.Background())
				}
				return st, sb.Node().Name, nil
			}
		}
		return nil, "", err
	}

	cfgMs := m.failoverTimeoutMs()
	if cfgMs <= 0 {
		cfgMs = 1200
	}
	synProbeWait := time.Duration(cfgMs/2) * time.Millisecond
	if synProbeWait < 30*time.Millisecond {
		synProbeWait = 30 * time.Millisecond
	}
	pingTimeout := synProbeWait
	if m.selector != nil {
		if rttMs := m.selector.NodeEWMA(sess.Node()); rttMs > 0 {
			minSyn := time.Duration(3*rttMs+250) * time.Millisecond
			if synProbeWait < minSyn {
				synProbeWait = minSyn
			}
			minPing := time.Duration(3*rttMs+300) * time.Millisecond
			if pingTimeout < minPing {
				pingTimeout = minPing
			}
		}
	}

	type openRes struct {
		st  *ClientMuxStream
		err error
	}
	resCh := make(chan openRes, 1)
	var resMu sync.Mutex
	var abandoned bool
	abandonOpen := func() {
		resMu.Lock()
		abandoned = true
		resMu.Unlock()
		select {
		case r := <-resCh:
			if r.st != nil {
				_ = r.st.Close()
			}
		default:
		}
	}
	go func() {
		st, oerr := openLegacyStreamWithInitialData(sess, targetHost, targetPort, initialData, 8*time.Second)
		resMu.Lock()
		wasAbandoned := abandoned
		resMu.Unlock()
		if wasAbandoned {
			if st != nil {
				_ = st.Close()
			}
			return
		}
		resCh <- openRes{st: st, err: oerr}
	}()

	var st *ClientMuxStream
	var serr error
	muxStalled := false
	timer := time.NewTimer(synProbeWait)
	select {
	case r := <-resCh:
		timer.Stop()
		st, serr = r.st, r.err
	case <-ctx.Done():
		timer.Stop()
		abandonOpen()
		return nil, "", ctx.Err()
	case <-m.stopCh:
		timer.Stop()
		abandonOpen()
		return nil, "", errors.New("mux manager closed")
	case <-timer.C:
		// If SynAck did not arrive in time, standby is ready, and no recent mux RX occurred, probe link with Ping.
		if m.hasStandby() && sess.TimeSinceLastRx() >= synProbeWait/2 {
			pingCh := make(chan error, 1)
			go func() {
				rtt, perr := sess.Ping(pingTimeout)
				if perr == nil {
					m.recordPrimaryPing(sess, rtt.Milliseconds())
				}
				pingCh <- perr
			}()
			select {
			case r := <-resCh:
				st, serr = r.st, r.err
			case <-ctx.Done():
				abandonOpen()
				return nil, "", ctx.Err()
			case <-m.stopCh:
				abandonOpen()
				return nil, "", errors.New("mux manager closed")
			case perr := <-pingCh:
				if perr != nil {
					muxStalled = true
					serr = fmt.Errorf("primary mux stalled (SynAck+Ping): %w", perr)
				} else {
					select {
					case r := <-resCh:
						st, serr = r.st, r.err
					case <-ctx.Done():
						abandonOpen()
						return nil, "", ctx.Err()
					case <-m.stopCh:
						abandonOpen()
						return nil, "", errors.New("mux manager closed")
					}
				}
			}
		} else {
			select {
			case r := <-resCh:
				st, serr = r.st, r.err
			case <-ctx.Done():
				abandonOpen()
				return nil, "", ctx.Err()
			case <-m.stopCh:
				abandonOpen()
				return nil, "", errors.New("mux manager closed")
			}
		}
	}

	if serr == nil && st != nil {
		return st, sess.Node().Name, nil
	}

	// Per-stream reset on a live mux session (e.g. target port closed or policy block) must NOT close the mux session.
	if !muxStalled && !sess.IsClosed() && errors.Is(serr, ErrMuxStreamReset) {
		return nil, sess.Node().Name, serr
	}

	// If session died / SynAck+Ping stalled, invalidate cached Cloudflare IP/DPI state and promote standby
	if muxStalled && isWSHost(sess.Node()) {
		m.invalidateWSVerifiedEndpoint(m.currentNetFingerprint(), sess.Node().Host)
		if tuner := m.getAutoTuner(); tuner != nil {
			if raddr := sess.RemoteAddrString(); raddr != "" {
				tuner.Invalidate(m.currentNetFingerprint(), raddr)
			}
		}
	}
	_ = sess.Close()
	if strings.EqualFold(role, "media") && m.mediaPool != nil {
		m.mediaPool.PruneClosed()
	}
	m.clearRoleSession(role, sess)
	if sb := m.promoteStandby(role); sb != nil {
		m.failoverCount.Add(1)
		if strings.EqualFold(role, "media") && m.mediaPool != nil {
			m.mediaPool.Add(sb)
		}
		st2, serr2 := openLegacyStreamWithInitialData(sb, targetHost, targetPort, initialData, 8*time.Second)
		if serr2 == nil {
			go m.ensureStandby(context.Background())
			return st2, sb.Node().Name, nil
		}
	}

	// Re-dial primary pool as final fallback
	var sess2 *ClientMuxSession
	var derr error
	if strings.EqualFold(role, "media") {
		sess2, derr = m.getOrConnectMediaSession(ctx)
	} else {
		sess2, derr = m.getOrConnectRole(ctx, role)
	}
	if derr != nil {
		return nil, "", derr
	}
	m.failoverCount.Add(1)
	st3, serr3 := openLegacyStreamWithInitialData(sess2, targetHost, targetPort, initialData, 8*time.Second)
	if serr3 != nil {
		return nil, "", serr3
	}
	return st3, sess2.Node().Name, nil
}

func (m *MuxManager) hasStandby() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.standby != nil && !m.standby.IsClosed()
}

// ActiveSession returns the live primary session for role if any.
func (m *MuxManager) ActiveSession(role string) *ClientMuxSession {
	if role == "" {
		role = "ai"
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	s := m.sessions[role]
	if s != nil && !s.IsClosed() {
		return s
	}
	return m.sessions["ai"]
}

// GetOrConnectSession returns a live session for role, dialing if necessary.
func (m *MuxManager) GetOrConnectSession(ctx context.Context, role string) (*ClientMuxSession, error) {
	if role == "" {
		role = "ai"
	}
	if strings.EqualFold(role, "media") {
		return m.getOrConnectMediaSession(ctx)
	}
	return m.getOrConnectRole(ctx, role)
}

func (m *MuxManager) getOrConnectMediaSession(ctx context.Context) (*ClientMuxSession, error) {
	if m.isStopped() {
		return nil, errors.New("mux manager closed")
	}
	if m.mediaPool == nil {
		return m.getOrConnectRole(ctx, "media")
	}
	best, shouldScale := m.mediaPool.PickBest()
	if best != nil && !shouldScale {
		return best, nil
	}
	if best == nil {
		sess, err := m.getOrConnectRole(ctx, "media")
		if err != nil {
			return nil, err
		}
		m.mediaPool.Add(sess)
		return sess, nil
	}
	if !m.mediaScaleMu.TryLock() {
		return best, nil
	}
	defer m.mediaScaleMu.Unlock()

	best2, shouldScale2 := m.mediaPool.PickBest()
	if best2 != nil && !shouldScale2 {
		return best2, nil
	}
	if best2 == nil {
		sess, err := m.getOrConnectRole(ctx, "media")
		if err != nil {
			return nil, err
		}
		m.mediaPool.Add(sess)
		return sess, nil
	}

	newSess, err := m.dialFreshMediaSession(ctx)
	if err != nil || newSess == nil {
		if !best2.IsClosed() {
			return best2, nil
		}
		return nil, err
	}
	m.mediaPool.Add(newSess)
	return newSess, nil
}

func (m *MuxManager) dialFreshMediaSession(ctx context.Context) (*ClientMuxSession, error) {
	m.mu.Lock()
	gen := m.connectGen.Load()
	candidates := m.selectCandidateNodesLocked("media")
	m.mu.Unlock()
	if len(candidates) == 0 {
		return nil, errors.New("no upstream nodes configured")
	}

	var lastErr error
	for _, node := range candidates {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if m.isStopped() {
			return nil, errors.New("mux manager closed")
		}
		if m.connectGen.Load() != gen {
			return nil, errors.New("mux connect superseded by wake")
		}
		t0 := time.Now()
		sess, utlsProf, err := m.dialSessionWithFallback(ctx, node)
		lat := time.Since(t0).Milliseconds()
		m.recordNodeProbe(node, err == nil, lat, sess)
		if err != nil {
			lastErr = err
			continue
		}
		if m.isStopped() || m.connectGen.Load() != gen {
			_ = sess.Close()
			return nil, errors.New("mux connect superseded by wake")
		}
		m.mu.Lock()
		if m.isStopped() || m.connectGen.Load() != gen {
			m.mu.Unlock()
			_ = sess.Close()
			return nil, errors.New("mux connect superseded by wake")
		}
		if m.sessions["media"] == nil || m.sessions["media"].IsClosed() {
			m.sessions["media"] = sess
		}
		if utlsProf != "" {
			m.utlsProfile = utlsProf
		}
		m.mu.Unlock()
		return sess, nil
	}
	if lastErr == nil {
		lastErr = errors.New("all media candidates failed")
	}
	return nil, lastErr
}

func (m *MuxManager) hasLiveAISession() bool {
	if s, _ := m.ActivePWP5Session(); s != nil {
		return true
	}
	m.mu.Lock()
	s := m.sessions["ai"]
	m.mu.Unlock()
	return s != nil && !s.IsClosed()
}

// TriggerInstantWake closes stale sessions immediately, resets cached state, promotes/re-dials
// fresh tunnel + standby so resume from sleep has zero hung sockets.
// Coalesced via wakeInFlight and deduplicated within a 2s window for simultaneous OS resume + clock jump signals.
func (m *MuxManager) TriggerInstantWake(reason string) (failoverMs int64, err error) {
	if m.isStopped() {
		return 0, errors.New("mux manager closed")
	}
	if reason != "key_activated" && !m.wakeInFlight.CompareAndSwap(false, true) {
		return 0, nil
	}
	if reason != "key_activated" {
		defer m.wakeInFlight.Store(false)
	}

	m.wakeMu.Lock()
	defer m.wakeMu.Unlock()

	if m.isStopped() {
		return 0, errors.New("mux manager closed")
	}
	if reason != "key_activated" && !m.lastWakeAt.IsZero() && time.Since(m.lastWakeAt) < 2*time.Second {
		return 0, nil
	}

	start := time.Now()
	if reason == "power_resume" {
		select {
		case <-m.stopCh:
			return 0, errors.New("mux manager closed")
		case <-time.After(300 * time.Millisecond):
		}
	}

	prevFP, _ := m.netFP.Load().(string)
	newFP := ComputeGatewayFingerprint()
	if newFP == "" || newFP == "none" {
		newFP = computeLocalInterfaceFingerprint()
	}
	if newFP != "" {
		m.netFP.Store(newFP)
	}
	netChanged := prevFP != "" && newFP != "" && prevFP != newFP

	m.connectGen.Add(1)
	m.instantWakeCount.Add(1)
	clearHydra16AnycastPenalties()
	if m.resolver != nil {
		m.resolver.CloseIdleConnections()
	}
	ResetUTLSSessionCache("")
	isRouteReset := reason == "key_activated" || reason == "network_change" || netChanged || reason == "power_resume" || reason == "clock_jump"
	if isRouteReset {
		m.clearPhantomNegCache(true)
		m.resetAuxCooldowns()
		clearV5PhantomRTTCache()
		if m.netProfiles != nil {
			curFP := m.currentNetFingerprint()
			m.netProfiles.ClearDegradedHosts(curFP)
			if reason == "key_activated" || reason == "network_change" || netChanged {
				m.netProfiles.ClearNegativeHints(curFP)
			}
		}
	}
	m.closePWP5Session()
	m.PublishXRayEvent(XRayEvent{
		Kind:   "wake",
		Detail: fmt.Sprintf("Instant Wake triggered (%s); refreshing carriers", reason),
	})

	m.mu.Lock()
	m.lastWakeReason = reason
	m.lastWakeUnix = time.Now().Unix()
	m.lastPingSess = nil
	m.lastPingMs = 0
	m.wsVerifiedIPs = make(map[string]wsCleanEndpoint)
	m.cf16KBClamped = make(map[string]time.Time)
	var toClose []*ClientMuxSession
	for k, s := range m.sessions {
		if s != nil {
			toClose = append(toClose, s)
		}
		delete(m.sessions, k)
	}
	if m.standby != nil {
		toClose = append(toClose, m.standby)
		m.standby = nil
	}
	cb := m.onWakeCb
	m.mu.Unlock()

	for _, s := range toClose {
		_ = s.Close()
	}
	if m.mediaPool != nil {
		m.mediaPool.CloseAll()
	}

	baseCtx := m.stopCtx
	if baseCtx == nil {
		baseCtx = context.Background()
	}
	wctx, cancel := context.WithTimeout(baseCtx, 12*time.Second)
	defer cancel()
	err = m.WarmConnect(wctx)
	m.lastWakeAt = time.Now()
	failoverMs = time.Since(start).Milliseconds()

	if cb != nil {
		cb(reason, failoverMs)
	}
	return failoverMs, err
}

func (m *MuxManager) failoverTimeoutMs() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.cfg != nil && m.cfg.V2.FailoverTimeoutMs > 0 {
		return m.cfg.V2.FailoverTimeoutMs
	}
	return 1200
}

func (m *MuxManager) clearRoleSession(_ string, target *ClientMuxSession) {
	if target == nil {
		return
	}
	m.mu.Lock()
	for r, cur := range m.sessions {
		if cur == target {
			delete(m.sessions, r)
		}
	}
	if m.lastPingSess == target {
		m.lastPingSess = nil
		m.lastPingMs = 0
	}
	m.mu.Unlock()
}

func (m *MuxManager) recordPrimaryPing(sess *ClientMuxSession, rttMs int64) {
	if m == nil || sess == nil {
		return
	}
	if rttMs <= 0 {
		rttMs = 1
	}
	m.mu.Lock()
	if m.sessions["ai"] == sess {
		m.lastPingSess = sess
		m.lastPingMs = rttMs
	}
	m.mu.Unlock()
}

// SessionLatencyMs returns the latest measured ping RTT (or selector EWMA fallback) for sess.
func (m *MuxManager) SessionLatencyMs(sess *ClientMuxSession) int64 {
	if m == nil || sess == nil {
		return 0
	}
	m.mu.Lock()
	if m.lastPingSess == sess && m.lastPingMs > 0 {
		ms := m.lastPingMs
		m.mu.Unlock()
		return ms
	}
	sel := m.selector
	m.mu.Unlock()
	if sel != nil {
		return sel.NodeEWMA(sess.Node())
	}
	return 0
}

func (m *MuxManager) promoteStandbyLocked(role string) *ClientMuxSession {
	if m.standby != nil && !m.standby.IsClosed() {
		sb := m.standby
		m.standby = nil
		m.standbyNode = NodeConfig{}
		m.sessions[role] = sb
		if role != "ai" && (m.sessions["ai"] == nil || m.sessions["ai"].IsClosed()) {
			m.sessions["ai"] = sb
		}
		m.activeProto = sb.Protocol()
		return sb
	}
	return nil
}

func (m *MuxManager) promoteStandby(role string) *ClientMuxSession {
	m.mu.Lock()
	sb := m.promoteStandbyLocked(role)
	m.mu.Unlock()
	if sb != nil && m.selector != nil {
		m.selector.NotifyConnected(role, sb.Node())
	}
	return sb
}

func (m *MuxManager) hasRoleDedicatedCandidateLocked(role string) bool {
	if m.cfg == nil || role == "" || role == "ai" {
		return false
	}
	if m.cfg.ActiveNode.Host != "" && len(m.cfg.ActiveNode.Roles) > 0 && m.cfg.ActiveNode.HasRole(role) {
		return true
	}
	for _, n := range m.cfg.Nodes {
		if n.Host != "" && len(n.Roles) > 0 && n.HasRole(role) {
			return true
		}
	}
	return false
}

const happyEyeballsStagger = 650 * time.Millisecond

type pwpDialOutcome struct {
	idx      int
	node     NodeConfig
	sess     *ClientMuxSession
	utlsProf string
	err      error
	durMs    int64
}

func (m *MuxManager) isStopped() bool {
	select {
	case <-m.stopCh:
		return true
	default:
		return false
	}
}

func isWSHost(node NodeConfig) bool {
	host := strings.ToLower(strings.TrimSpace(node.Host))
	sni := strings.ToLower(strings.TrimSpace(node.SNI))
	return strings.HasPrefix(host, "ws.") || strings.HasPrefix(sni, "ws.")
}

func findAlternateHostIndex(candidates []NodeConfig, primaryIdx int) int {
	primaryHost := strings.TrimSpace(candidates[primaryIdx].Host)
	for i := primaryIdx + 1; i < len(candidates); i++ {
		if !strings.EqualFold(strings.TrimSpace(candidates[i].Host), primaryHost) {
			return i
		}
	}
	if primaryIdx+1 < len(candidates) {
		return primaryIdx + 1
	}
	return -1
}

func extractLicenseErrorCode(err error) string {
	if err == nil || !errors.Is(err, ErrLicenseRejected) {
		return ""
	}
	up := strings.ToUpper(err.Error())
	switch {
	case strings.Contains(up, "DEVICE_LIMIT"):
		return "DEVICE_LIMIT"
	case strings.Contains(up, "KEY_EXPIRED"):
		return "KEY_EXPIRED"
	case strings.Contains(up, "RATE_LIMITED"):
		return "RATE_LIMITED"
	default:
		return "INVALID_KEY"
	}
}

func (m *MuxManager) recordDialFailure(err error) {
	if m == nil || err == nil {
		return
	}
	licCode := extractLicenseErrorCode(err)
	m.mu.Lock()
	m.lastConnectErr = err.Error()
	if licCode != "" {
		m.lastLicenseErr = licCode
	}
	m.mu.Unlock()
}

func (m *MuxManager) storeWinningSession(role string, gen uint64, sess *ClientMuxSession, utlsProf string) *ClientMuxSession {
	m.mu.Lock()
	if m.isStopped() {
		m.mu.Unlock()
		_ = sess.Close()
		return nil
	}
	// If Instant Wake bumped generation during dial, still keep an already healthy role session or replace cleanly
	if m.connectGen.Load() != gen && m.sessions[role] != nil && !m.sessions[role].IsClosed() {
		existing := m.sessions[role]
		m.lastLicenseErr = ""
		m.lastConnectErr = ""
		m.mu.Unlock()
		_ = sess.Close()
		return existing
	}
	m.sessions[role] = sess
	m.activeProto = sess.Protocol()
	if utlsProf != "" {
		m.utlsProfile = utlsProf
	}
	m.lastLicenseErr = ""
	m.lastConnectErr = ""
	hasOverride := m.dialNodeOverride != nil
	m.mu.Unlock()
	if m.selector != nil {
		m.selector.NotifyConnected(role, sess.Node())
	}
	if strings.EqualFold(role, "media") && m.mediaPool != nil {
		m.mediaPool.Add(sess)
	}
	if role == "ai" && !hasOverride && !m.isStopped() {
		go func(s *ClientMuxSession) {
			if rtt, perr := s.Ping(2 * time.Second); perr == nil {
				m.recordPrimaryPing(s, rtt.Milliseconds())
			}
		}(sess)
	}
	return sess
}

func (m *MuxManager) finishSecondRacer(resCh <-chan pwpDialOutcome, inflight int, gen uint64, finishWatcher func()) {
	defer finishWatcher()
	for i := 0; i < inflight; i++ {
		out := <-resCh
		m.recordNodeProbe(out.node, out.err == nil, out.durMs, out.sess)
		if out.err != nil || out.sess == nil {
			continue
		}
		stored := false
		m.mu.Lock()
		if !m.isStopped() && m.connectGen.Load() == gen && (m.standby == nil || m.standby.IsClosed()) {
			m.standby = out.sess
			m.standbyNode = out.node
			stored = true
		}
		m.mu.Unlock()
		if !stored {
			_ = out.sess.Close()
		}
	}
}

func (m *MuxManager) dialSequentialCandidates(ctx context.Context, role string, gen uint64, candidates []NodeConfig, tried []bool, lastErr error) (*ClientMuxSession, error) {
	if errors.Is(lastErr, ErrLicenseRejected) {
		m.recordDialFailure(lastErr)
		return nil, lastErr
	}
	for i, node := range candidates {
		if tried != nil && tried[i] {
			continue
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if m.isStopped() {
			return nil, errors.New("mux manager closed")
		}
		t0 := time.Now()
		sess, utlsProf, err := m.dialSessionWithFallback(ctx, node)
		lat := time.Since(t0).Milliseconds()
		m.recordNodeProbe(node, err == nil, lat, sess)
		if err != nil {
			lastErr = err
			m.recordDialFailure(err)
			if errors.Is(err, ErrLicenseRejected) {
				return nil, err
			}
			continue
		}
		stored := m.storeWinningSession(role, gen, sess, utlsProf)
		if stored == nil {
			return nil, errors.New("mux manager closed")
		}
		return stored, nil
	}
	// B3 fix: all sequential candidates failed — signal runtime manifest refresh.
	if !m.isStopped() {
		go m.signalAllNodesFailed()
	}
	return nil, lastErr
}

func (m *MuxManager) getOrConnectRole(ctx context.Context, role string) (*ClientMuxSession, error) {
	if m.isStopped() {
		return nil, errors.New("mux manager closed")
	}

	m.mu.Lock()
	if cur := m.sessions[role]; cur != nil && !cur.IsClosed() {
		m.mu.Unlock()
		return cur, nil
	}
	// Share primary session if role is media and only general/ai session exists on single-node setup
	if role != "ai" {
		if aiSess := m.sessions["ai"]; aiSess != nil && !aiSess.IsClosed() && aiSess.Node().HasRole(role) {
			m.sessions[role] = aiSess
			m.mu.Unlock()
			return aiSess, nil
		}
	}
	// Promote pre-warmed standby immediately before cold-dialing if primary died or closed.
	if m.standby != nil && !m.standby.IsClosed() && (m.standby.Node().HasRole(role) || !m.hasRoleDedicatedCandidateLocked(role)) {
		if sb := m.promoteStandbyLocked(role); sb != nil {
			m.failoverCount.Add(1)
			m.mu.Unlock()
			if m.selector != nil {
				m.selector.NotifyConnected(role, sb.Node())
			}
			go m.ensureStandby(context.Background())
			return sb, nil
		}
	}
	candidates := m.selectCandidateNodesLocked(role)
	gen := m.connectGen.Load()
	m.mu.Unlock()

	if len(candidates) == 0 {
		return nil, errors.New("no upstream nodes configured")
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}

	m.roleDialMu.Lock()
	m.mu.Lock()
	if cur := m.sessions[role]; cur != nil && !cur.IsClosed() {
		m.mu.Unlock()
		m.roleDialMu.Unlock()
		return cur, nil
	}
	if role != "ai" {
		if aiSess := m.sessions["ai"]; aiSess != nil && !aiSess.IsClosed() && aiSess.Node().HasRole(role) {
			m.sessions[role] = aiSess
			m.mu.Unlock()
			m.roleDialMu.Unlock()
			return aiSess, nil
		}
	}
	pwp5Conf := hasPWP5Configured(m.cfg)
	candidates = m.selectCandidateNodesLocked(role)
	if m.isNetwork16KBClampedLocked(m.currentNetFingerprint()) {
		var nonWS []NodeConfig
		for _, cn := range candidates {
			if !isWSHost(cn) {
				nonWS = append(nonWS, cn)
			}
		}
		if len(nonWS) > 0 {
			candidates = nonWS
		}
	}
	gen = m.connectGen.Load()
	m.mu.Unlock()

	if len(candidates) == 0 {
		m.roleDialMu.Unlock()
		return nil, errors.New("no upstream nodes configured")
	}

	call := m.roleDialInflight[role]
	if call == nil {
		call = &roleDialCall{done: make(chan struct{})}
		m.roleDialInflight[role] = call
		m.roleDialMu.Unlock()

		baseCtx := m.stopCtx
		if baseCtx == nil {
			baseCtx = context.Background()
		}
		dialTimeout := 16 * time.Second
		if pwp5Conf {
			dialTimeout = 9 * time.Second
		}
		dialCtx, dialCancel := context.WithTimeout(baseCtx, dialTimeout)
		go func(c *roleDialCall, cands []NodeConfig, g uint64) {
			defer dialCancel()
			defer func() {
				m.roleDialMu.Lock()
				if m.roleDialInflight[role] == c {
					delete(m.roleDialInflight, role)
				}
				m.roleDialMu.Unlock()
				close(c.done)
			}()
			c.sess, c.err = m.dialRoleSlow(dialCtx, role, g, cands)
		}(call, candidates, gen)
	} else {
		m.roleDialMu.Unlock()
	}

	select {
	case <-m.stopCh:
		return nil, errors.New("mux manager closed")
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-call.done:
		if call.err == nil && call.sess != nil {
			return call.sess, nil
		}
		if call.err != nil {
			return nil, call.err
		}
		return nil, errors.New("mux dial failed")
	}
}

func (m *MuxManager) dialRoleSlow(ctx context.Context, role string, gen uint64, candidates []NodeConfig) (*ClientMuxSession, error) {
	if len(candidates) == 1 {
		return m.dialSequentialCandidates(ctx, role, gen, candidates, nil, nil)
	}

	idx1 := findAlternateHostIndex(candidates, 0)
	tried := make([]bool, len(candidates))

	// Decouple racer lifetime after a winner is returned so a slow secondary racer can still finish
	// and populate m.standby even if the caller's ctx is deferred-canceled on return, while still canceling
	// everything immediately if ctx cancels before winning or on m.Close().
	raceCtx, raceCancel := context.WithTimeout(context.Background(), 15*time.Second)
	stopWatcherDone := make(chan struct{})
	callerDone := make(chan struct{})
	var closeStopOnce sync.Once
	finishWatcher := func() {
		closeStopOnce.Do(func() {
			close(stopWatcherDone)
			raceCancel()
		})
	}
	go func() {
		select {
		case <-m.stopCh:
			raceCancel()
		case <-callerDone:
			select {
			case <-m.stopCh:
				raceCancel()
			case <-stopWatcherDone:
			}
		case <-ctx.Done():
			raceCancel()
		case <-stopWatcherDone:
		}
	}()

	resCh := make(chan pwpDialOutcome, 2)
	inflight := 0
	launch := func(idx int) {
		tried[idx] = true
		inflight++
		node := candidates[idx]
		go func() {
			t0 := time.Now()
			sess, utlsProf, err := m.dialSessionWithFallback(raceCtx, node)
			resCh <- pwpDialOutcome{
				idx:      idx,
				node:     node,
				sess:     sess,
				utlsProf: utlsProf,
				err:      err,
				durMs:    time.Since(t0).Milliseconds(),
			}
		}()
	}

	launch(0)
	staggerTimer := time.NewTimer(happyEyeballsStagger)
	staggerPending := true

	drainAbandoned := func() {
		if inflight == 0 {
			finishWatcher()
			return
		}
		raceCancel()
		pending := inflight
		go func() {
			defer finishWatcher()
			for i := 0; i < pending; i++ {
				out := <-resCh
				if out.sess != nil {
					_ = out.sess.Close()
				}
			}
		}()
	}

	var lastErr error
	for inflight > 0 || staggerPending {
		var timerCh <-chan time.Time
		if staggerPending {
			timerCh = staggerTimer.C
		}
		select {
		case <-m.stopCh:
			if staggerPending {
				staggerTimer.Stop()
				staggerPending = false
			}
			drainAbandoned()
			return nil, errors.New("mux manager closed")

		case <-ctx.Done():
			if staggerPending {
				staggerTimer.Stop()
				staggerPending = false
			}
			drainAbandoned()
			return nil, ctx.Err()

		case <-timerCh:
			staggerPending = false
			if idx1 >= 0 && !tried[idx1] {
				launch(idx1)
			}

		case out := <-resCh:
			inflight--
			m.recordNodeProbe(out.node, out.err == nil, out.durMs, out.sess)
			if out.err == nil && out.sess != nil {
				if staggerPending {
					staggerTimer.Stop()
					staggerPending = false
				}
				if inflight > 0 {
					close(callerDone)
					go m.finishSecondRacer(resCh, inflight, gen, finishWatcher)
				} else {
					finishWatcher()
				}
				stored := m.storeWinningSession(role, gen, out.sess, out.utlsProf)
				if stored == nil {
					return nil, errors.New("mux manager closed")
				}
				return stored, nil
			}
			lastErr = out.err
			m.recordDialFailure(out.err)
			if errors.Is(out.err, ErrLicenseRejected) {
				if staggerPending {
					staggerTimer.Stop()
					staggerPending = false
				}
				drainAbandoned()
				return nil, out.err
			}
			if staggerPending {
				staggerTimer.Stop()
				staggerPending = false
				if idx1 >= 0 && !tried[idx1] {
					launch(idx1)
				}
			}
		}
	}

	finishWatcher()
	return m.dialSequentialCandidates(ctx, role, gen, candidates, tried, lastErr)
}

func (m *MuxManager) ensureStandby(ctx context.Context) {
	if m.isStopped() {
		return
	}
	if p5, _ := m.ActivePWP5Session(); p5 != nil {
		return
	}
	m.mu.Lock()
	if m.isStopped() {
		m.mu.Unlock()
		return
	}
	cfg := m.cfg
	if cfg != nil && !cfg.V2.StandbyEnabled {
		m.mu.Unlock()
		return
	}
	if m.standby != nil && !m.standby.IsClosed() {
		m.mu.Unlock()
		return
	}
	var primaryNode NodeConfig
	hasPrimary := false
	if primary := m.sessions["ai"]; primary != nil && !primary.IsClosed() {
		primaryNode = primary.Node()
		hasPrimary = true
	}
	candidates := m.selectCandidateNodesLocked("ai")
	m.mu.Unlock()

	if len(candidates) == 0 {
		return
	}
	var chosen NodeConfig
	foundAlt := false
	for _, c := range candidates {
		if !hasPrimary || !sameEndpoint(c, primaryNode) {
			chosen = c
			foundAlt = true
			break
		}
	}
	if !foundAlt {
		chosen = candidates[0]
	}

	dctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	doneDial := make(chan struct{})
	defer close(doneDial)
	go func() {
		select {
		case <-m.stopCh:
			cancel()
		case <-doneDial:
		}
	}()
	sess, _, err := m.dialSessionWithFallback(dctx, chosen)
	if err != nil {
		return
	}

	m.mu.Lock()
	if m.isStopped() || (m.standby != nil && !m.standby.IsClosed()) {
		m.mu.Unlock()
		_ = sess.Close()
		return
	}
	m.standby = sess
	m.standbyNode = chosen
	m.mu.Unlock()
}

func (m *MuxManager) selectCandidateNodesLocked(role string) []NodeConfig {
	return m.selectCandidateNodesLockedFiltered(role, false)
}

func (m *MuxManager) selectCandidateNodesLockedFiltered(role string, emergencyOnly bool) []NodeConfig {
	if m.cfg == nil {
		return nil
	}
	var roleMatched, general []NodeConfig
	addUnique := func(list *[]NodeConfig, n NodeConfig) {
		for _, ex := range *list {
			if sameEndpoint(ex, n) {
				return
			}
		}
		*list = append(*list, n)
	}

	if m.cfg.ActiveNode.Host != "" {
		if m.cfg.ActiveNode.HasRole(role) {
			addUnique(&roleMatched, m.cfg.ActiveNode)
		} else {
			addUnique(&general, m.cfg.ActiveNode)
		}
	}
	for _, n := range m.cfg.Nodes {
		if n.Host == "" {
			continue
		}
		if n.HasRole(role) {
			addUnique(&roleMatched, n)
		} else {
			addUnique(&general, n)
		}
	}
	if isAutoRegionConfig(m.cfg) {
		if emergencyOnly {
			roleMatched = filterEmergencyNodes(roleMatched, true)
			general = filterEmergencyNodes(general, true)
		} else if hasNonEmergencyV5OrNodes(nil, roleMatched) || hasNonEmergencyV5OrNodes(nil, general) {
			roleMatched = filterEmergencyNodes(roleMatched, false)
			general = filterEmergencyNodes(general, false)
		}
	}
	prefRegion := ""
	failClosed := false
	if m.cfg != nil {
		prefRegion = m.cfg.PreferredRegion
		failClosed = m.cfg.FailClosedRegion
	}
	if m.selector != nil {
		roleMatched = m.selector.RankCandidatesStrict(role, prefRegion, failClosed, roleMatched)
		general = m.selector.RankCandidatesStrict(role, prefRegion, failClosed, general)
	} else if failClosed && prefRegion != "" && !strings.EqualFold(prefRegion, "auto") {
		roleMatched = filterNodesByRegion(roleMatched, prefRegion)
		general = filterNodesByRegion(general, prefRegion)
	}
	return append(roleMatched, general...)
}

func (m *MuxManager) getWSVerifiedEndpoint(netFP, host string) (wsCleanEndpoint, bool) {
	key := netFP + "|" + strings.ToLower(strings.TrimSpace(host))
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.wsVerifiedIPs == nil {
		return wsCleanEndpoint{}, false
	}
	ent, ok := m.wsVerifiedIPs[key]
	if !ok || ent.ip == "" || time.Since(ent.verifiedAt) > wsVerifiedCacheTTL {
		delete(m.wsVerifiedIPs, key)
		return wsCleanEndpoint{}, false
	}
	return ent, true
}

func (m *MuxManager) setWSVerifiedEndpoint(netFP, host, ip string, forceTLS12 bool) {
	m.setWSVerifiedEndpointFull(netFP, host, wsCleanEndpoint{
		ip:         ip,
		forceTLS12: forceTLS12,
	})
}

func (m *MuxManager) setWSVerifiedEndpointFull(netFP, host string, ent wsCleanEndpoint) {
	key := netFP + "|" + strings.ToLower(strings.TrimSpace(host))
	ent.verifiedAt = time.Now()
	m.mu.Lock()
	if m.wsVerifiedIPs == nil {
		m.wsVerifiedIPs = make(map[string]wsCleanEndpoint)
	}
	m.wsVerifiedIPs[key] = ent
	m.mu.Unlock()
}

func (m *MuxManager) invalidateWSVerifiedEndpoint(netFP, host string) {
	key := netFP + "|" + strings.ToLower(strings.TrimSpace(host))
	m.mu.Lock()
	if m.wsVerifiedIPs != nil {
		delete(m.wsVerifiedIPs, key)
	}
	m.mu.Unlock()
}

func (m *MuxManager) collectWSCandidateIPs(
	ctx context.Context,
	dialHost, netFP string,
	hasCustomRoots, insecure bool,
	fallbackOverride []string,
) ([]string, wsCleanEndpoint, bool, error) {
	cachedEnt, hasCached := m.getWSVerifiedEndpoint(netFP, dialHost)
	var v4s, v6s []string
	var resolvedErr error
	hasLoopback := false

	if m.resolver != nil {
		ips, rerr := m.resolver.LookupHost(ctx, dialHost)
		if rerr != nil || len(ips) == 0 {
			if rerr == nil {
				rerr = errors.New("no DNS A/AAAA records")
			}
			resolvedErr = rerr
		} else {
			for _, ip := range ips {
				if ip == nil {
					continue
				}
				if ip.IsLoopback() {
					hasLoopback = true
				}
				if ip.To4() != nil {
					v4s = append(v4s, ip.String())
				} else {
					v6s = append(v6s, ip.String())
				}
			}
		}
	}

	if resolvedErr != nil && !hasCached && len(fallbackOverride) == 0 {
		return nil, wsCleanEndpoint{}, false, fmt.Errorf("doh lookup %s: %w", dialHost, resolvedErr)
	}

	const maxWSCandidates = 16
	candidates := make([]string, 0, maxWSCandidates)
	seen := make(map[string]struct{}, maxWSCandidates)
	addCand := func(raw string) {
		raw = strings.TrimSpace(raw)
		if raw == "" || len(candidates) >= maxWSCandidates {
			return
		}
		if _, exists := seen[raw]; exists {
			return
		}
		seen[raw] = struct{}{}
		candidates = append(candidates, raw)
	}

	if hasCached {
		addCand(cachedEnt.ip)
	}
	for _, ip := range v4s {
		addCand(ip)
	}
	for _, ip := range v6s {
		addCand(ip)
	}
	if len(fallbackOverride) > 0 {
		for _, ip := range fallbackOverride {
			addCand(ip)
		}
	} else if !insecure && !hasCustomRoots && !hasLoopback && os.Getenv("PIXEL_TEST_LOCAL_SANDBOX") != "1" {
		for _, ip := range defaultCloudflareAnycastFallbackIPs {
			addCand(ip)
		}
	}
	if len(candidates) == 0 {
		addCand(dialHost)
	}
	return candidates, cachedEnt, hasCached, nil
}

func hasAnyLoopback(candidates []string) bool {
	for _, c := range candidates {
		if isLoopbackHostOrIP(c) {
			return true
		}
	}
	return false
}

func buildCloudflareWSMatrix(candidates []string, basePort int, baseSNI, baseUTLS string) []wsDialTarget {
	return buildCloudflareWSMatrixForEnv(candidates, basePort, baseSNI, baseUTLS, false)
}

func buildCloudflareWSMatrixForEnv(candidates []string, basePort int, baseSNI, baseUTLS string, extDesync bool) []wsDialTarget {
	if basePort <= 0 {
		basePort = 443
	}
	if strings.TrimSpace(baseSNI) == "" {
		baseSNI = "ws.pixelstore.space"
	}
	primaryUTLS := "chrome"
	altUTLS := "firefox"
	if strings.EqualFold(strings.TrimSpace(baseUTLS), "firefox") {
		primaryUTLS = "firefox"
		altUTLS = "chrome"
	}
	altSNI := baseSNI
	if strings.EqualFold(strings.TrimSpace(baseSNI), "ws.pixelstore.space") {
		altSNI = "ai.pixelstore.space"
	}

	cleanCands := make([]string, 0, len(candidates))
	candSet := make(map[string]struct{}, len(candidates))
	for _, raw := range candidates {
		ip := strings.TrimSpace(raw)
		if ip == "" {
			continue
		}
		if _, ok := candSet[ip]; ok {
			continue
		}
		candSet[ip] = struct{}{}
		cleanCands = append(cleanCands, ip)
	}
	if len(cleanCands) == 0 {
		return nil
	}

	used := make(map[string]struct{}, len(cleanCands))
	pickIP := func(preferred string, fallbackIdx int) string {
		if preferred != "" {
			if _, exists := candSet[preferred]; exists {
				if _, taken := used[preferred]; !taken {
					used[preferred] = struct{}{}
					return preferred
				}
			}
		}
		for _, c := range cleanCands {
			if _, taken := used[c]; !taken {
				used[c] = struct{}{}
				return c
			}
		}
		return cleanCands[fallbackIdx%len(cleanCands)]
	}

	ip0 := pickIP(cleanCands[0], 0)
	ip1 := pickIP("188.114.96.3", 1)
	ip2 := pickIP("188.114.97.7", 2)
	ip3 := pickIP("172.64.155.209", 3)
	ip4 := pickIP("104.18.2.2", 4)
	ip5 := pickIP("141.101.90.96", 5)
	ip6 := pickIP("162.159.192.1", 6)
	ip7 := pickIP("104.19.192.102", 7)
	ip8 := pickIP("104.16.248.249", 8)
	ip9 := pickIP("104.20.1.1", 9)
	ip10 := pickIP("104.24.1.1", 10)
	ip11 := pickIP("188.114.99.1", 11)
	ip12 := pickIP("104.26.1.1", 12)
	ip13 := pickIP("172.66.1.1", 13)
	ip14 := pickIP("", 14)
	ip15 := pickIP("", 15)

	wave2Split := !extDesync

	rawTargets := []wsDialTarget{
		// Wave 1: Fast multi-port + alt-SNI + clean /16s, TLS 1.3 NoSplit Chrome
		{ip: ip0, port: basePort, sni: baseSNI, utlsProfile: primaryUTLS, dpiProfile: DPIProfileStandardSplit, enableSplit: false, forceTLS12: false, label: "w1-dns-443-nosplit"},
		{ip: ip1, port: 2087, sni: baseSNI, utlsProfile: primaryUTLS, dpiProfile: DPIProfileStandardSplit, enableSplit: false, forceTLS12: false, label: "w1-2087-nosplit"},
		{ip: ip2, port: 2083, sni: baseSNI, utlsProfile: primaryUTLS, dpiProfile: DPIProfileStandardSplit, enableSplit: false, forceTLS12: false, label: "w1-2083-nosplit"},
		{ip: ip3, port: 2087, sni: altSNI, utlsProfile: primaryUTLS, dpiProfile: DPIProfileStandardSplit, enableSplit: false, forceTLS12: false, label: "w1-ai2087-nosplit"},

		// Wave 2: Pure TCP ClientHello splits + Firefox + TLS 1.2 across fresh /16s and alt ports
		{ip: ip4, port: 2087, sni: baseSNI, utlsProfile: primaryUTLS, dpiProfile: DPIProfileFirstByteSniSplit, enableSplit: wave2Split, forceTLS12: false, label: "w2-2087-1byte"},
		{ip: ip5, port: basePort, sni: baseSNI, utlsProfile: altUTLS, dpiProfile: DPIProfileSniMicroChunk, enableSplit: wave2Split, forceTLS12: false, label: "w2-443-ff-micro"},
		{ip: ip6, port: 2083, sni: baseSNI, utlsProfile: primaryUTLS, dpiProfile: DPIProfileFirstByteSniSplit, enableSplit: wave2Split, forceTLS12: true, label: "w2-2083-tls12-1byte"},
		{ip: ip7, port: 2087, sni: altSNI, utlsProfile: altUTLS, dpiProfile: DPIProfileStandardSplit, enableSplit: false, forceTLS12: true, label: "w2-ai2087-ff-tls12"},

		// Wave 3: TLS record split / multi-record split + alt SNI across fresh /16s
		{ip: ip8, port: 2087, sni: baseSNI, utlsProfile: primaryUTLS, dpiProfile: DPIProfileTlsRecordSplit, enableSplit: true, forceTLS12: true, label: "w3-2087-tls12-rec"},
		{ip: ip9, port: basePort, sni: baseSNI, utlsProfile: primaryUTLS, dpiProfile: DPIProfileComboMultiRecord, enableSplit: true, forceTLS12: false, label: "w3-443-combo"},
		{ip: ip10, port: 2083, sni: baseSNI, utlsProfile: altUTLS, dpiProfile: DPIProfileTlsRecordSplit, enableSplit: true, forceTLS12: false, label: "w3-2083-ff-rec"},
		{ip: ip11, port: basePort, sni: altSNI, utlsProfile: primaryUTLS, dpiProfile: DPIProfileSniMicroChunk, enableSplit: true, forceTLS12: true, label: "w3-ai443-tls12-micro"},

		// Wave 4: Remaining /16s + DoH IPv6 candidates on :2087/:2083/:443 with FirstByteSniSplit
		{ip: ip12, port: 2087, sni: baseSNI, utlsProfile: primaryUTLS, dpiProfile: DPIProfileFirstByteSniSplit, enableSplit: true, forceTLS12: false, label: "w4-2087-1byte"},
		{ip: ip13, port: 2083, sni: baseSNI, utlsProfile: altUTLS, dpiProfile: DPIProfileFirstByteSniSplit, enableSplit: true, forceTLS12: true, label: "w4-2083-ff-tls12-1byte"},
		{ip: ip14, port: 2087, sni: altSNI, utlsProfile: primaryUTLS, dpiProfile: DPIProfileFirstByteSniSplit, enableSplit: true, forceTLS12: false, label: "w4-ai2087-1byte"},
		{ip: ip15, port: basePort, sni: baseSNI, utlsProfile: altUTLS, dpiProfile: DPIProfileFirstByteSniSplit, enableSplit: true, forceTLS12: true, label: "w4-443-ff-tls12-1byte"},
	}

	type targetKey struct {
		ip          string
		port        int
		sni         string
		utlsProfile string
		dpiProfile  DPIProfile
		enableSplit bool
		forceTLS12  bool
	}
	out := make([]wsDialTarget, 0, len(rawTargets))
	seenTarget := make(map[targetKey]struct{}, len(rawTargets))
	for _, t := range rawTargets {
		// Guard: ai.pixelstore.space:2083 returns 421 Misdirected Request on Cloudflare.
		if t.port == 2083 && strings.EqualFold(t.sni, "ai.pixelstore.space") {
			t.sni = "ws.pixelstore.space"
		}
		k := targetKey{
			ip:          t.ip,
			port:        t.port,
			sni:         strings.ToLower(t.sni),
			utlsProfile: strings.ToLower(t.utlsProfile),
			dpiProfile:  t.dpiProfile,
			enableSplit: t.enableSplit,
			forceTLS12:  t.forceTLS12,
		}
		if _, exists := seenTarget[k]; exists {
			continue
		}
		seenTarget[k] = struct{}{}
		out = append(out, t)
	}
	return out
}

func (m *MuxManager) dialSingleWSTarget(
	ctx context.Context,
	node NodeConfig,
	target wsDialTarget,
	uuid, hwid string,
	insecure bool,
	pins []string,
	rootCAs *x509.CertPool,
	runProbe func(*ClientMuxSession) error,
) (*ClientMuxSession, string, error) {
	nodeCopy := node
	nodeCopy.Port = target.port
	nodeCopy.SNI = target.sni
	targetAddr := net.JoinHostPort(target.ip, strconv.Itoa(target.port))

	opts := UTLSDialOptions{
		Address:          targetAddr,
		SNI:              target.sni,
		Profile:          target.utlsProfile,
		DPIProfile:       target.dpiProfile,
		EnableSplit:      target.enableSplit,
		Pins:             pins,
		RequirePin:       false,
		RootCAs:          rootCAs,
		ForceHTTP1ALPN:   true,
		ForceTLS12:       target.forceTLS12,
		InsecureTestOnly: insecure,
		ConnectTimeout:   3000 * time.Millisecond,
		DialControl:      m.getDialControl(),
	}

	var won atomic.Bool
	doneAttempt := make(chan struct{})
	var closeMu sync.Mutex
	var activeConn net.Conn
	var activeSess *ClientMuxSession
	go func() {
		select {
		case <-ctx.Done():
			closeMu.Lock()
			if !won.Load() {
				if activeSess != nil {
					_ = activeSess.Close()
				} else if activeConn != nil {
					_ = activeConn.Close()
				}
			}
			closeMu.Unlock()
		case <-doneAttempt:
		}
	}()
	defer close(doneAttempt)

	for attempt := 0; attempt < 2; attempt++ {
		if ctx.Err() != nil {
			return nil, "", ctx.Err()
		}
		dialCtx, dialCancel := context.WithTimeout(ctx, 3000*time.Millisecond)
		dRes, err := dialUTLSOnce(dialCtx, opts, target.utlsProfile, 3000*time.Millisecond)
		dialCancel()
		if err != nil {
			return nil, "", fmt.Errorf("Cloudflare %s:%d [%s]: %w", target.ip, target.port, target.label, err)
		}

		closeMu.Lock()
		if ctx.Err() != nil {
			closeMu.Unlock()
			_ = dRes.Conn.Close()
			return nil, "", ctx.Err()
		}
		activeConn = dRes.Conn
		closeMu.Unlock()

		sess, pErr := DialPWP3Mux(dRes, nodeCopy, uuid, hwid, &m.clockOffset)
		if pErr != nil {
			closeMu.Lock()
			activeConn = nil
			closeMu.Unlock()
			_ = dRes.Conn.Close()
			if errors.Is(pErr, ErrClockResynced) && attempt == 0 {
				continue
			}
			if errors.Is(pErr, ErrLicenseRejected) {
				return nil, "", pErr
			}
			return nil, "", fmt.Errorf("Cloudflare %s:%d [%s]: %w", target.ip, target.port, target.label, pErr)
		}

		closeMu.Lock()
		if ctx.Err() != nil {
			activeConn = nil
			closeMu.Unlock()
			_ = sess.Close()
			return nil, "", ctx.Err()
		}
		activeConn = nil
		activeSess = sess
		closeMu.Unlock()

		if runProbe != nil {
			if perr := runProbe(sess); perr != nil {
				closeMu.Lock()
				activeSess = nil
				closeMu.Unlock()
				_ = sess.Close()
				return nil, "", fmt.Errorf("Cloudflare %s:%d [%s]: %w", target.ip, target.port, target.label, perr)
			}
		}

		closeMu.Lock()
		if ctx.Err() != nil {
			activeSess = nil
			closeMu.Unlock()
			_ = sess.Close()
			return nil, "", ctx.Err()
		}
		won.Store(true)
		activeSess = nil
		closeMu.Unlock()
		return sess, dRes.Profile, nil
	}
	return nil, "", fmt.Errorf("Cloudflare %s:%d [%s]: clock resync attempts exhausted", target.ip, target.port, target.label)
}

func raceWSCandidates(
	ctx context.Context,
	targets []wsDialTarget,
	dialFn func(context.Context, wsDialTarget) (*ClientMuxSession, string, error),
) (*ClientMuxSession, string, wsDialTarget, error) {
	if len(targets) == 0 {
		return nil, "", wsDialTarget{}, errors.New("cloudflare ws endpoints exhausted")
	}

	const waveSize = 4
	const waveTimeout = 4200 * time.Millisecond

	type waveOutcome struct {
		target wsDialTarget
		sess   *ClientMuxSession
		prof   string
		err    error
	}

	freezeCount := 0
	totalTried := 0
	var lastErr error
	var lastFreezeErr error
	var lastTargetDesc string
	var lastFreezeTargetDesc string

	for start := 0; start < len(targets); start += waveSize {
		if ctx.Err() != nil {
			break
		}
		end := start + waveSize
		if end > len(targets) {
			end = len(targets)
		}
		wave := targets[start:end]

		waveCtx, waveCancel := context.WithTimeout(ctx, waveTimeout)
		resCh := make(chan waveOutcome, len(wave))
		for _, tgt := range wave {
			t := tgt
			go func() {
				sess, prof, err := dialFn(waveCtx, t)
				resCh <- waveOutcome{target: t, sess: sess, prof: prof, err: err}
			}()
		}

		drainRemaining := func(rem int) {
			if rem <= 0 {
				return
			}
			go func() {
				defer waveCancel()
				for i := 0; i < rem; i++ {
					out := <-resCh
					if out.sess != nil {
						_ = out.sess.Close()
					}
				}
			}()
		}

		for received := 0; received < len(wave); received++ {
			out := <-resCh
			if out.err == nil && out.sess != nil {
				waveCancel()
				drainRemaining(len(wave) - received - 1)
				return out.sess, out.prof, out.target, nil
			}
			if out.sess != nil {
				_ = out.sess.Close()
			}
			totalTried++
			desc := fmt.Sprintf("%s:%d [%s]", out.target.ip, out.target.port, out.target.label)
			lastErr = out.err
			lastTargetDesc = desc
			if errors.Is(out.err, ErrTSPUFreeze16KB) {
				freezeCount++
				lastFreezeErr = out.err
				lastFreezeTargetDesc = desc
			}
			if errors.Is(out.err, ErrLicenseRejected) {
				waveCancel()
				drainRemaining(len(wave) - received - 1)
				return nil, "", wsDialTarget{}, out.err
			}
		}
		waveCancel()
	}

	chosenErr := lastErr
	chosenDesc := lastTargetDesc
	if lastFreezeErr != nil {
		chosenErr = lastFreezeErr
		chosenDesc = lastFreezeTargetDesc
	}
	if chosenErr == nil {
		chosenErr = ctx.Err()
	}
	if chosenErr == nil {
		chosenErr = errors.New("cloudflare ws endpoints exhausted")
	}
	if chosenDesc == "" {
		chosenDesc = "none"
	}
	return nil, "", wsDialTarget{}, fmt.Errorf("Cloudflare matrix (%d/%d froze16kb, last %s): %w", freezeCount, totalTried, chosenDesc, chosenErr)
}

func (m *MuxManager) dialPWPOnEndpoint(
	ctx context.Context,
	node NodeConfig,
	targetAddr, sni, uuid, hwid, utlsProf string,
	dpiProf DPIProfile,
	preferPWP4, allowDecoy, requirePin, forceTLS12, insecure bool,
	pins, decoySNIs []string,
	rootCAs *x509.CertPool,
	tuner *DPIAutoTuner,
	netFP string,
) (*ClientMuxSession, string, error) {
	dialOnceTLS := func() (*UTLSDialResult, error) {
		if forceTLS12 {
			stepTimeout := 3500 * time.Millisecond
			stepCtx, stepCancel := context.WithTimeout(ctx, stepTimeout)
			defer stepCancel()
			return dialUTLSOnce(stepCtx, UTLSDialOptions{
				Address:          targetAddr,
				SNI:              sni,
				Profile:          utlsProf,
				DPIProfile:       DPIProfileTlsRecordSplit,
				EnableSplit:      true,
				Pins:             pins,
				RequirePin:       requirePin,
				RootCAs:          rootCAs,
				ForceHTTP1ALPN:   true,
				ForceTLS12:       true,
				InsecureTestOnly: insecure,
				ConnectTimeout:   stepTimeout,
				DialControl:      m.getDialControl(),
			}, utlsProf, stepTimeout)
		}
		res, _, derr := tuner.DialAdaptiveTLS(ctx, AdaptiveDialOptions{
			Address:            targetAddr,
			SNI:                sni,
			BaseUTLSProfile:    utlsProf,
			BaseDPIProfile:     dpiProf,
			EnableSplit:        node.Frag || node.EnableDpiSplit,
			ExternalDesyncTool: DetectExternalPacketDesyncTool(),
			DecoySNIs:          decoySNIs,
			AllowDecoySNI:      allowDecoy,
			Pins:               pins,
			RequirePin:         requirePin,
			RootCAs:            rootCAs,
			ForceHTTP1ALPN:     true,
			InsecureTestOnly:   insecure,
			StepTimeout:        2200 * time.Millisecond,
			NetFingerprint:     netFP,
			DialControl:        m.getDialControl(),
		})
		return res, derr
	}

	usePWP4 := preferPWP4 && node.Mux && !isWSHost(node)

	for attempt := 0; attempt < 2; attempt++ {
		if usePWP4 {
			dRes, err := dialOnceTLS()
			if err != nil {
				// Pre-HTTP TCP/TLS error cannot be recovered by switching PWP-4 -> PWP-3 on the same endpoint.
				return nil, "", err
			}
			sess, pErr := DialPWP4Mux(dRes, node, uuid, hwid, &m.clockOffset)
			if pErr == nil {
				return sess, dRes.Profile, nil
			}
			_ = dRes.Conn.Close()
			if errors.Is(pErr, ErrClockResynced) && attempt == 0 {
				continue
			}
			if !errors.Is(pErr, ErrPWP4Unsupported) {
				if !errors.Is(pErr, ErrLicenseRejected) && tuner != nil {
					tuner.Invalidate(netFP, targetAddr)
				}
				return nil, "", pErr
			}
			usePWP4 = false
		}

		dRes3, err := dialOnceTLS()
		if err != nil {
			return nil, "", err
		}
		sess3, pErr3 := DialPWP3Mux(dRes3, node, uuid, hwid, &m.clockOffset)
		if pErr3 == nil {
			return sess3, dRes3.Profile, nil
		}
		_ = dRes3.Conn.Close()
		if errors.Is(pErr3, ErrClockResynced) && attempt == 0 {
			continue
		}
		if !errors.Is(pErr3, ErrLicenseRejected) && tuner != nil {
			tuner.Invalidate(netFP, targetAddr)
		}
		return nil, "", pErr3
	}
	return nil, "", errors.New("mux connect attempts exhausted")
}

func (m *MuxManager) dialSessionWithFallback(ctx context.Context, node NodeConfig) (*ClientMuxSession, string, error) {
	m.mu.Lock()
	override := m.dialNodeOverride
	probeOverride := m.wsAntiFreezeProbeOverride
	fallbackOverride := append([]string(nil), m.wsFallbackIPsOverride...)
	cfg := m.cfg
	rootCAs := m.rootCAs
	insecure := m.insecureTest
	m.mu.Unlock()

	if override != nil {
		return override(ctx, node, isWSHost(node))
	}

	uuid := node.UUID
	if uuid == "" && cfg != nil {
		uuid = cfg.ClientUUID
	}
	uuid = normalizeWireUUID(uuid)
	hwid := ""
	if cfg != nil && cfg.DeviceHWID != "" {
		hwid = cfg.DeviceHWID
	} else {
		hwid = ComputeDeviceHWID()
	}
	preferPWP4 := true
	utlsProf := "chrome"
	dpiProf := DPIProfile(node.FragProfile)
	var pins []string
	var decoySNIs []string
	if cfg != nil {
		preferPWP4 = cfg.V2.PreferPWP4
		if cfg.V2.UTLSProfile != "" {
			utlsProf = cfg.V2.UTLSProfile
		}
		if cfg.V2.DPIProfile > 0 {
			dpiProf = DPIProfile(cfg.V2.DPIProfile)
		}
		decoySNIs = append(decoySNIs, cfg.DecoySNIs...)
	}
	pins = nodeEffectivePins(node, cfg)

	port := node.Port
	if port <= 0 {
		port = 443
	}
	sni := nodeEffectiveSNI(node, DefaultSNI)
	tuner := m.getAutoTuner()
	netFP := m.currentNetFingerprint()
	isDomainNode := net.ParseIP(strings.TrimSpace(node.Host)) == nil
	allowDecoy := !isWSHost(node) && len(pins) > 0 && !insecure
	// B2 fix: apply SPKI pinning for raw-IP and MaskedDecoySNI connections.
	requirePin := nodeRequirePin(node, pins, rootCAs, insecure, false)

	if isWSHost(node) && isDomainNode {
		candidates, cachedEnt, hasCached, cerr := m.collectWSCandidateIPs(ctx, node.Host, netFP, rootCAs != nil, insecure, fallbackOverride)
		if cerr != nil {
			return nil, "", cerr
		}
		runProbe := func(s *ClientMuxSession) error {
			if probeOverride != nil {
				return probeOverride(s)
			}
			return s.RunAntiFreezeProbe(2200 * time.Millisecond)
		}

		isSandboxOrOverride := insecure ||
			rootCAs != nil ||
			len(fallbackOverride) > 0 ||
			probeOverride != nil ||
			port != 443 ||
			os.Getenv("PIXEL_TEST_LOCAL_SANDBOX") == "1" ||
			hasAnyLoopback(candidates)

		if !isSandboxOrOverride {
			if hasCached {
				cPort := cachedEnt.port
				if cPort <= 0 {
					cPort = port
				}
				cSNI := cachedEnt.sni
				if strings.TrimSpace(cSNI) == "" {
					cSNI = sni
				}
				cUTLS := cachedEnt.utlsProfile
				if strings.TrimSpace(cUTLS) == "" {
					cUTLS = utlsProf
				}
				cachedTarget := wsDialTarget{
					ip:          cachedEnt.ip,
					port:        cPort,
					sni:         cSNI,
					utlsProfile: cUTLS,
					dpiProfile:  cachedEnt.dpiProfile,
					enableSplit: cachedEnt.enableSplit,
					forceTLS12:  cachedEnt.forceTLS12,
					label:       "cached",
				}
				sess, prof, err := m.dialSingleWSTarget(ctx, node, cachedTarget, uuid, hwid, insecure, pins, rootCAs, nil)
				if err == nil {
					return sess, prof, nil
				}
				if errors.Is(err, ErrLicenseRejected) {
					return nil, "", err
				}
				m.invalidateWSVerifiedEndpoint(netFP, node.Host)
			}

			extDesync := DetectExternalPacketDesyncTool() != ""
			targets := buildCloudflareWSMatrixForEnv(candidates, port, sni, utlsProf, extDesync)
			sess, prof, winner, err := raceWSCandidates(ctx, targets, func(wctx context.Context, tgt wsDialTarget) (*ClientMuxSession, string, error) {
				return m.dialSingleWSTarget(wctx, node, tgt, uuid, hwid, insecure, pins, rootCAs, func(s *ClientMuxSession) error {
					return s.RunAntiFreezeProbe(1900 * time.Millisecond)
				})
			})
			if err != nil {
				return nil, "", err
			}
			m.setWSVerifiedEndpointFull(netFP, node.Host, wsCleanEndpoint{
				ip:          winner.ip,
				port:        winner.port,
				sni:         winner.sni,
				utlsProfile: winner.utlsProfile,
				dpiProfile:  winner.dpiProfile,
				enableSplit: winner.enableSplit,
				forceTLS12:  winner.forceTLS12,
			})
			if tuner != nil {
				promoted := winner.enableSplit || winner.forceTLS12 || winner.port != port || !strings.EqualFold(winner.sni, sni)
				tuner.RecordSuccess(netFP, net.JoinHostPort(winner.ip, strconv.Itoa(winner.port)), DPIStrategy{
					DPIProfile:   winner.dpiProfile,
					UTLSProfile:  winner.utlsProfile,
					DisableSplit: !winner.enableSplit,
					ForceTLS12:   winner.forceTLS12,
				}, promoted)
			}
			return sess, prof, nil
		}

		var lastErr error
		for _, candIP := range candidates {
			if ctx.Err() != nil {
				if lastErr != nil {
					return nil, "", lastErr
				}
				return nil, "", ctx.Err()
			}
			targetAddr := net.JoinHostPort(candIP, strconv.Itoa(port))
			useCachedTLS12 := hasCached && candIP == cachedEnt.ip && cachedEnt.forceTLS12
			shouldProbe := probeOverride != nil || (!insecure && rootCAs == nil && !isLoopbackHostOrIP(candIP) && (!hasCached || candIP != cachedEnt.ip))

			sess, prof, err := m.dialPWPOnEndpoint(ctx, node, targetAddr, sni, uuid, hwid, utlsProf, dpiProf, false, false, false, useCachedTLS12, insecure, pins, decoySNIs, rootCAs, tuner, netFP)
			if err != nil {
				if errors.Is(err, ErrLicenseRejected) {
					return nil, "", err
				}
				if useCachedTLS12 {
					m.invalidateWSVerifiedEndpoint(netFP, node.Host)
				}
				lastErr = fmt.Errorf("Cloudflare %s: %w", candIP, err)
				continue
			}

			if !shouldProbe {
				return sess, prof, nil
			}
			perr := runProbe(sess)
			if perr == nil {
				m.setWSVerifiedEndpoint(netFP, node.Host, candIP, useCachedTLS12)
				return sess, prof, nil
			}
			_ = sess.Close()
			if useCachedTLS12 {
				m.invalidateWSVerifiedEndpoint(netFP, node.Host)
			}
			if errors.Is(perr, ErrTSPUFreeze16KB) && !useCachedTLS12 && ctx.Err() == nil {
				if tuner != nil {
					tuner.Invalidate(netFP, targetAddr)
				}
				sess12, prof12, err12 := m.dialPWPOnEndpoint(ctx, node, targetAddr, sni, uuid, hwid, utlsProf, dpiProf, false, false, false, true, insecure, pins, decoySNIs, rootCAs, tuner, netFP)
				if err12 != nil && errors.Is(err12, ErrLicenseRejected) {
					return nil, "", err12
				}
				if err12 == nil {
					perr12 := runProbe(sess12)
					if perr12 == nil {
						if tuner != nil {
							tuner.RecordSuccess(netFP, targetAddr, DPIStrategy{
								DPIProfile:   DPIProfileTlsRecordSplit,
								UTLSProfile:  utlsProf,
								DisableSplit: false,
								ForceTLS12:   true,
							}, true)
						}
						m.setWSVerifiedEndpoint(netFP, node.Host, candIP, true)
						return sess12, prof12, nil
					}
					_ = sess12.Close()
					perr = perr12
				}
				lastErr = fmt.Errorf("Cloudflare %s: %w", candIP, ErrTSPUFreeze16KB)
				continue
			}
			lastErr = fmt.Errorf("Cloudflare %s: %w", candIP, perr)
		}
		if lastErr != nil {
			return nil, "", lastErr
		}
		return nil, "", errors.New("cloudflare ws endpoints exhausted")
	}

	// Non-WS or explicit IP node: resolve host strictly over DoH when node.Host is a domain name.
	dialHost := node.Host
	if net.ParseIP(dialHost) == nil && m.resolver != nil {
		ips, rerr := m.resolver.LookupHost(ctx, dialHost)
		if rerr != nil || len(ips) == 0 {
			if rerr == nil {
				rerr = errors.New("no DNS A/AAAA records")
			}
			return nil, "", fmt.Errorf("doh lookup %s: %w", dialHost, rerr)
		}
		dialHost = ips[0].String()
	}
	targetAddr := net.JoinHostPort(dialHost, strconv.Itoa(port))
	return m.dialPWPOnEndpoint(ctx, node, targetAddr, sni, uuid, hwid, utlsProf, dpiProf, preferPWP4, allowDecoy, requirePin, false, insecure, pins, decoySNIs, rootCAs, tuner, netFP)
}

func (m *MuxManager) recordNodeProbe(node NodeConfig, online bool, latMs int64, sess *ClientMuxSession) {
	pwp4 := false
	if sess != nil && sess.Protocol() == "PWP-4" {
		pwp4 = true
	}
	m.mu.Lock()
	m.nodeStatuses[node.Name+"|"+node.Host] = NodeProbeStatus{
		Name:      node.Name,
		Region:    node.Region,
		Host:      node.Host,
		Port:      node.Port,
		Mux:       node.Mux,
		Online:    online,
		LatencyMs: latMs,
		Roles:     node.Roles,
		PWP4Ready: pwp4,
	}
	m.mu.Unlock()
	if m.selector != nil {
		m.selector.RecordProbe(node, online, latMs)
	}
}

// Snapshot returns current mux status metrics for telemetry and /__pixelcore/v4/status.
type MuxManagerSnapshot struct {
	Connected          bool
	Protocol           string
	UTLSProfile        string
	DPIStrategy        string
	AutoTunePromotions int64
	DoHUpstream        string
	ActiveNode         string
	StandbyNode        string
	StandbyReady       bool
	FailoverCount      int64
	InstantWakeCount   int64
	LastWakeReason     string
	LastWakeUnix       int64
	MuxStreams         int
	ClockOffsetSec     int64
	License            LicenseMetadata
	BytesUp            int64
	BytesDown          int64
	PingMs             int64
	StickyAINode       string
	AIMigrations       int64
	MediaPoolConns     int
	LastLicenseError   string
	LastConnectError   string
	Clamped16KB        bool
	Hydra16Resumptions int64
	Hydra16Handshakes  int64
	Hydra16PreDialHits int64
	Hydra16Errs        int64
	Hydra16Unclamped   bool
	ProviderRoutes     map[string]ProviderRouteSnapshot
	MultiExitActive    bool
	Nodes              []NodeProbeStatus
}

func (m *MuxManager) Snapshot() MuxManagerSnapshot {
	m.mu.Lock()
	defer m.mu.Unlock()

	snap := MuxManagerSnapshot{
		Protocol:         m.activeProto,
		UTLSProfile:      m.utlsProfile,
		FailoverCount:    m.failoverCount.Load(),
		InstantWakeCount: m.instantWakeCount.Load(),
		LastWakeReason:   m.lastWakeReason,
		LastWakeUnix:     m.lastWakeUnix,
		ClockOffsetSec:   m.clockOffset.Load(),
		LastLicenseError: m.lastLicenseErr,
		LastConnectError: m.lastConnectErr,
		Clamped16KB:      m.isNetwork16KBClampedLocked(m.currentNetFingerprint()),
	}
	if m.autoTuner != nil {
		snap.DPIStrategy = m.autoTuner.ActiveStrategy()
		snap.AutoTunePromotions = m.autoTuner.Promotions()
	}
	if m.resolver != nil {
		snap.DoHUpstream = m.resolver.ActiveUpstream()
	}
	m.pwp5Mu.Lock()
	hydraAI := m.pwp5Hydra
	hydraBulk := m.pwp5BulkHydra
	aiOrigin := m.pwp5OriginHost
	auxSnap := m.pwp5Aux
	var hydraAux *Hydra16ClientCarrier
	var auxSess *PWP5Session
	if auxSnap != nil && auxSnap.sess != nil && !auxSnap.sess.Closed() && !auxSnap.sess.IsDraining() {
		auxSess = auxSnap.sess
		hydraAux = auxSnap.hydra
	}
	draining := append([]*PWP5Session(nil), m.drainingPWP5...)
	m.pwp5Mu.Unlock()
	retiredUp := int64(m.retiredBytesUp.Load())
	retiredDown := int64(m.retiredBytesDown.Load())
	for _, hc := range []*Hydra16ClientCarrier{hydraAI, hydraBulk, hydraAux} {
		if hc == nil {
			continue
		}
		st := hc.Stats()
		snap.Hydra16Resumptions += st.TLSResumptions
		snap.Hydra16Handshakes += st.TLSHandshakes
		snap.Hydra16PreDialHits += st.PreDialHits
		snap.Hydra16Errs += st.ConsecutiveErrs
		if st.UnclampedH2Mode {
			snap.Hydra16Unclamped = true
		}
	}

	aiSess, aiLabel := m.ActivePWP5Session()
	bulkSess, bulkLabel := m.ActivePWP5BulkSession()
	if aiSess != nil || bulkSess != nil {
		snap.Connected = true
		dispSess := aiSess
		dispLabel := aiLabel
		if dispSess == nil {
			dispSess = bulkSess
			dispLabel = bulkLabel
		}
		snap.Protocol = "PWP-5/" + dispSess.ActiveCarrierName()
		snap.ActiveNode = dispLabel
		snap.License = LicenseMetadata{
			Proto:       "PWP-5",
			Tier:        dispSess.Role(),
			DaysLeft:    -1,
			HoursLeft:   -1,
			DevicesUsed: -1,
			DevicesMax:  -1,
		}
		for _, p5 := range []*PWP5Session{aiSess, bulkSess, auxSess} {
			if p5 == nil {
				continue
			}
			tx5, rx5, _, rtt5 := p5.Stats()
			snap.MuxStreams += p5.ActiveStreamCount()
			snap.BytesUp += int64(tx5)
			snap.BytesDown += int64(rx5)
			if snap.PingMs == 0 && rtt5 > 0 {
				snap.PingMs = rtt5.Milliseconds()
			}
		}
		for _, ds := range draining {
			if ds == nil {
				continue
			}
			txD, rxD, _, _ := ds.Stats()
			snap.MuxStreams += ds.ActiveStreamCount()
			snap.BytesUp += int64(txD)
			snap.BytesDown += int64(rxD)
		}
		snap.BytesUp += retiredUp
		snap.BytesDown += retiredDown
	} else if s := m.sessions["ai"]; s != nil && !s.IsClosed() {
		snap.Connected = true
		snap.Protocol = s.Protocol()
		snap.ActiveNode = s.Node().Name
		snap.MuxStreams = s.ActiveStreamCount()
		snap.License = s.LicenseMeta()
		snap.BytesUp = s.bytesUp.Load()
		snap.BytesDown = s.bytesDown.Load()
		if m.lastPingSess == s && m.lastPingMs > 0 {
			snap.PingMs = m.lastPingMs
		} else if m.selector != nil {
			snap.PingMs = m.selector.NodeEWMA(s.Node())
		}
	}
	snap.ProviderRoutes, snap.MultiExitActive = m.buildProviderRoutesSnapshot(m.cfg, aiSess, aiLabel, aiOrigin, auxSnap, m.sessions["ai"])
	if m.standby != nil && !m.standby.IsClosed() {
		snap.StandbyReady = true
		snap.StandbyNode = m.standby.Node().Name
	} else {
		snap.StandbyNode = m.standbyNode.Name
	}
	if m.selector != nil {
		snap.StickyAINode = m.selector.StickyAINode()
		snap.AIMigrations = m.selector.AIMigrations()
	}
	if m.mediaPool != nil {
		snap.MediaPoolConns = m.mediaPool.Size()
	}
	for _, ns := range m.nodeStatuses {
		snap.Nodes = append(snap.Nodes, ns)
	}
	return snap
}

// SetNetworkChangeHook registers a callback invoked on OS network transitions (e.g., TUN bypass route refresh).
func (m *MuxManager) SetNetworkChangeHook(fn func()) {
	if m == nil {
		return
	}
	m.networkChangeHook.Store(fn)
}

func (m *MuxManager) isInstantWakeEnabled() bool {
	m.mu.Lock()
	cfg := m.cfg
	m.mu.Unlock()
	return cfg.IsInstantWakeEnabled()
}

func (m *MuxManager) instantWakeWatchLoop() {
	netCh := make(chan struct{}, 1)
	go func() {
		_ = WatchNetworkChanges(m.stopCtx, func() {
			select {
			case netCh <- struct{}{}:
			default:
			}
		})
	}()

	// Coarse 15s clock-jump detector replaces 1s net.Interfaces() polling at 15x lower idle overhead.
	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()

	lastWall := time.Now()
	lastIfFingerprint := m.currentNetFingerprint()

	for {
		select {
		case <-m.stopCh:
			return
		case <-netCh:
			if hook, ok := m.networkChangeHook.Load().(func()); ok && hook != nil {
				go hook()
			}
			if !m.isInstantWakeEnabled() {
				continue
			}
			curFP := ComputeGatewayFingerprint()
			if curFP == "" || curFP == "none" {
				curFP = computeLocalInterfaceFingerprint()
			}
			if curFP != "" && lastIfFingerprint != "" && curFP != lastIfFingerprint {
				m.netFP.Store(curFP)
				lastIfFingerprint = curFP
				_, _ = m.TriggerInstantWake("network_change")
			} else if curFP != "" {
				m.netFP.Store(curFP)
				lastIfFingerprint = curFP
			}
		case now := <-ticker.C:
			if !m.isInstantWakeEnabled() {
				lastWall = now
				continue
			}
			delta := now.Sub(lastWall)
			lastWall = now
			if delta > 25*time.Second || delta < -10*time.Second {
				_, _ = m.TriggerInstantWake("clock_jump")
				lastIfFingerprint = m.currentNetFingerprint()
			}
		}
	}
}

func (m *MuxManager) pingSessionWithRetry(sess *ClientMuxSession, attempts int, timeout time.Duration) (time.Duration, error) {
	if attempts < 1 {
		attempts = 1
	}
	var lastErr error
	for i := 0; i < attempts; i++ {
		if sess == nil || sess.IsClosed() || m.isStopped() {
			return 0, io.ErrClosedPipe
		}
		rtt, err := sess.Ping(timeout)
		if err == nil {
			return rtt, nil
		}
		lastErr = err
		if i+1 < attempts && !sess.IsClosed() && !m.isStopped() {
			timer := time.NewTimer(250 * time.Millisecond)
			select {
			case <-m.stopCh:
				timer.Stop()
				return 0, io.ErrClosedPipe
			case <-sess.Done():
				timer.Stop()
				return 0, io.ErrClosedPipe
			case <-timer.C:
			}
		}
	}
	return 0, lastErr
}

func shouldClosePrimaryAfterPingFailure(sess *ClientMuxSession, activeRxGrace time.Duration) bool {
	if sess == nil || sess.IsClosed() {
		return true
	}
	return sess.TimeSinceLastRx() >= activeRxGrace
}

func (m *MuxManager) shouldTryAutoPhantomUpgrade() bool {
	if m == nil {
		return false
	}
	m.mu.Lock()
	cfg := m.cfg
	m.mu.Unlock()
	if cfg == nil || !hasPhantomTLSConfigured(cfg) {
		return false
	}
	profile := strings.ToLower(strings.TrimSpace(cfg.TransportProfile))
	return profile == "" || profile == "auto"
}

const pwp5WatchdogPingInterval = 18 * time.Second

func maybeSendPWP5WatchdogPing(sess *PWP5Session, now time.Time) bool {
	if sess == nil {
		return false
	}
	if age := sess.LastPongAge(); age >= 0 && age < pwp5WatchdogPingInterval {
		return false
	}
	nowNs := now.UnixNano()
	for {
		lastPingNs := sess.lastWatchdogPingNanos.Load()
		if lastPingNs > 0 && now.Sub(time.Unix(0, lastPingNs)) < pwp5WatchdogPingInterval {
			return false
		}
		if sess.lastWatchdogPingNanos.CompareAndSwap(lastPingNs, nowNs) {
			_ = sess.SendPing()
			return true
		}
	}
}

func (m *MuxManager) checkPWP5SessionWatchdog(sess *PWP5Session, role string, isBulk bool, now time.Time) {
	m.checkPWP5SessionWatchdogWithTick(sess, role, isBulk, now, true)
}

func (m *MuxManager) checkPWP5SessionWatchdogWithTick(sess *PWP5Session, role string, isBulk bool, now time.Time, allowSlowDegrade bool) {
	if m == nil || sess == nil || sess.Closed() || sess.IsDraining() {
		return
	}
	_, _, lastRx, srtt := sess.Stats()
	activeStreams := sess.ActiveStreamCount()
	queuedFrames, _, _ := sess.QueueStats()
	unackedAge := sess.OldestUnackedAge(now)
	gapAge := sess.OutOfOrderGapAge(now)
	if activeStreams == 0 && queuedFrames == 0 && unackedAge == 0 && gapAge == 0 {
		sess.hydraCongestTicks.Store(0)
		sess.phantomDegradeTicks.Store(0)
		canKeepalivePing := func() bool {
			lastPingNs := sess.lastWatchdogPingNanos.Load()
			return lastPingNs == 0 || now.Sub(time.Unix(0, lastPingNs)) >= pwp5WatchdogPingInterval
		}
		// Keep active primary sessions' Ping/Pong EWMA fresh every ~20s even when idle,
		// and keep idle reliable stream carriers alive across ISP/NAT 30-45m timeouts.
		if !isBulk {
			if !maybeSendPWP5WatchdogPing(sess, now) && sess.IsReliableStream() && !lastRx.IsZero() && now.Sub(lastRx) >= 40*time.Second && canKeepalivePing() {
				sess.lastWatchdogPingNanos.Store(now.UnixNano())
				_ = sess.SendPing()
			}
		} else if sess.IsReliableStream() && !lastRx.IsZero() && now.Sub(lastRx) >= 40*time.Second && canKeepalivePing() {
			sess.lastWatchdogPingNanos.Store(now.UnixNano())
			_ = sess.SendPing()
		}
		return
	}
	reliable := sess.IsReliableStream()
	stallThresh := 6 * time.Second
	if reliable {
		if isBulk {
			stallThresh = 5 * time.Second
			if srtt > 0 {
				if cand := 4*srtt + 2*time.Second; cand > stallThresh {
					stallThresh = cand
				}
				if stallThresh > 7*time.Second {
					stallThresh = 7 * time.Second
				}
			}
		} else {
			stallThresh = 4 * time.Second
			if srtt > 0 {
				if cand := 4*srtt + 2*time.Second; cand > stallThresh {
					stallThresh = cand
				}
				if stallThresh > 5*time.Second {
					stallThresh = 5 * time.Second
				}
			}
		}
	} else if srtt > 0 {
		if cand := 4*srtt + 3*time.Second; cand > stallThresh {
			stallThresh = cand
		}
		if stallThresh > 12*time.Second {
			stallThresh = 12 * time.Second
		}
	}
	unackedStalled := unackedAge > stallThresh
	if reliable && unackedStalled {
		ackStallAge := sess.AckStallAge(now)
		// Guard slow uplinks where the 256KB TCP send buffer drains continuously (peer ACKs flowing).
		if ackStallAge < 3*time.Second && unackedAge < 10*time.Second {
			unackedStalled = false
		}
	}
	if unackedStalled || gapAge > stallThresh {
		sess.hydraCongestTicks.Store(0)
		sess.phantomDegradeTicks.Store(0)
		go m.migratePWP5SessionForSlot(sess, nil, role, isBulk, fmt.Errorf("%w: unacked=%v gap=%v thresh=%v", errPWP5ProactiveStall, unackedAge.Round(time.Second), gapAge.Round(time.Second), stallThresh.Round(time.Second)))
		return
	}
	// Detect sustained Hydra-16 congestion collapse and soft Phantom/Mux degradation on 10s cadence
	// so brief 2.5s jitter spikes never trip migration in 5 seconds.
	if allowSlowDegrade {
		if sess.ActiveCarrierName() == "hydra-16" && activeStreams > 0 && unackedAge >= 2*time.Second {
			if sess.hydraCongestTicks.Add(1) >= 3 {
				sess.hydraCongestTicks.Store(0)
				if !isBulk && m.shouldTryAutoPhantomUpgrade() {
					go func(s *PWP5Session) {
						m.TryUpgradeFromHydra16ToPhantomTLS()
						if !s.Closed() && !s.IsDraining() && s.ActiveCarrierName() == "hydra-16" {
							m.migratePWP5SessionForSlot(s, nil, role, isBulk, fmt.Errorf("sustained hydra-16 congestion: streams=%d unacked=%v", activeStreams, unackedAge.Round(time.Millisecond)))
						}
					}(sess)
				} else {
					go m.migratePWP5SessionForSlot(sess, nil, role, isBulk, fmt.Errorf("sustained hydra-16 congestion: streams=%d unacked=%v", activeStreams, unackedAge.Round(time.Millisecond)))
				}
				return
			}
		} else {
			sess.hydraCongestTicks.Store(0)
		}

		cName := sess.ActiveCarrierName()
		if !isBulk && (cName == "phantom-tls" || cName == "pwp5-mux") && (activeStreams > 0 || unackedAge >= 1800*time.Millisecond) {
			rawRTT, pongAge := sess.LastPongRawRTT()
			ackStallAge := sess.AckStallAge(now)
			unackedBad := unackedAge >= 1800*time.Millisecond && ackStallAge >= 1500*time.Millisecond
			rttBad := activeStreams > 0 && pongAge >= 0 && pongAge <= 8*time.Second && rawRTT >= 1100*time.Millisecond
			if unackedBad || rttBad {
				if sess.phantomDegradeTicks.Add(1) >= 3 {
					sess.phantomDegradeTicks.Store(0)
					go m.migratePWP5SessionForSlot(sess, nil, role, isBulk, fmt.Errorf("%w (%s): streams=%d unacked=%v rtt=%v", errPWP5SoftDegradation, cName, activeStreams, unackedAge.Round(time.Millisecond), rawRTT.Round(time.Millisecond)))
					return
				}
				// Force a fresh Pong before the next tick so one stale spike cannot trip 3 ticks.
				sess.lastWatchdogPingNanos.Store(now.UnixNano())
				_ = sess.SendPing()
			} else {
				sess.phantomDegradeTicks.Store(0)
			}
		} else {
			sess.phantomDegradeTicks.Store(0)
		}
	}
	// Run active Ping + lastRx liveness verification for ALL carriers (both Phantom-TLS AND Hydra-16),
	// catching silent blackholes, one-way channels, and txLoop/scheduler backpressure stalls.
	pingIdleThresh := 15 * time.Second
	if reliable {
		pingIdleThresh = 8 * time.Second
	}
	if queuedFrames > 0 && stallThresh < pingIdleThresh {
		pingIdleThresh = stallThresh
	}
	if (activeStreams > 0 || queuedFrames > 0) && !lastRx.IsZero() && now.Sub(lastRx) > pingIdleThresh {
		if sess.TryBeginPingWatchdog() {
			sess.lastWatchdogPingNanos.Store(now.UnixNano())
			_ = sess.SendPing()
			grace := m.pwp5StreamPingGrace
			if grace <= 0 {
				if reliable {
					grace = 2500 * time.Millisecond
				} else {
					grace = 3 * time.Second
				}
			}
			go func(s *PWP5Session, baselineRx time.Time, wait time.Duration) {
				defer s.EndPingWatchdog()
				for probe := 0; probe < 2; probe++ {
					if probe == 1 {
						_ = s.SendPing()
					}
					timer := time.NewTimer(wait)
					select {
					case <-m.stopCh:
						timer.Stop()
						return
					case <-s.Done():
						timer.Stop()
						return
					case <-timer.C:
						timer.Stop()
					}
					if s.Closed() || s.IsDraining() || m.isStopped() {
						return
					}
					qFrames, _, _ := s.QueueStats()
					if s.ActiveStreamCount() == 0 && qFrames == 0 && s.OldestUnackedAge(time.Now()) == 0 {
						return
					}
					_, _, curRx, _ := s.Stats()
					if curRx.After(baselineRx) {
						return
					}
				}
				m.migratePWP5SessionForSlot(s, nil, role, isBulk, fmt.Errorf("%w (%s): 2 missed ping probes", errPWP5PingWatchdog, s.ActiveCarrierName()))
			}(sess, lastRx, grace)
		}
		return
	}
	if !isBulk {
		maybeSendPWP5WatchdogPing(sess, now)
	}
}

func (m *MuxManager) standbyMaintenanceLoop() {
	// Poll reliable PWP-5 carriers every 2.5s while keeping Hydra-16 congestion & legacy maintenance at 10s cadence.
	ticker := time.NewTicker(2500 * time.Millisecond)
	defer ticker.Stop()
	var tick uint64
	for {
		select {
		case <-m.stopCh:
			return
		case <-ticker.C:
			tick++
			is10sTick := tick%4 == 0
			aiSess, _ := m.ActivePWP5Session()
			bulkSess, _ := m.ActivePWP5BulkSession()
			auxSess, _, _, _ := m.ActivePWP5AuxSession()
			if aiSess != nil || bulkSess != nil || auxSess != nil {
				now := time.Now()
				m.maintainAuxSlot(now)
				if aiSess != nil && (aiSess.IsReliableStream() || is10sTick) {
					m.checkPWP5SessionWatchdogWithTick(aiSess, "ai", false, now, is10sTick)
				}
				// Periodically attempt to self-heal active Hydra-16 sessions back to Phantom-TLS in "auto" profile
				// (throttled to once every 2 minutes) so users recover once phantomNegCacheTTL expires.
				if is10sTick && aiSess != nil && !aiSess.Closed() && !aiSess.IsDraining() && aiSess.ActiveCarrierName() == "hydra-16" && m.shouldTryAutoPhantomUpgrade() {
					nowNs := now.UnixNano()
					lastTry := m.pwp5LastUpgradeTryNano.Load()
					if (lastTry == 0 || nowNs-lastTry >= int64(2*time.Minute)) && m.pwp5LastUpgradeTryNano.CompareAndSwap(lastTry, nowNs) {
						go m.TryUpgradeFromHydra16ToPhantomTLS()
					}
				}
				if bulkSess != nil {
					bulkActive := bulkSess.ActiveStreamCount() > 0
					if bulkActive {
						m.pwp5BulkLastUsedNano.Store(now.UnixNano())
					}
					bulkBusy := bulkActive || bulkSess.OldestUnackedAge(now) > 0 || bulkSess.OutOfOrderGapAge(now) > 0
					if bulkBusy {
						if bulkSess.IsReliableStream() || is10sTick {
							m.checkPWP5SessionWatchdogWithTick(bulkSess, "media", true, now, is10sTick)
						}
					} else if lastUsed := m.pwp5BulkLastUsedNano.Load(); lastUsed > 0 && now.Sub(time.Unix(0, lastUsed)) > 3*time.Minute {
						m.closePWP5BulkSession()
					}
				}
				if is10sTick && aiSess != nil && !aiSess.Closed() && !aiSess.IsDraining() && m.selector != nil {
					pulseEvery := m.pwp5AIPulseInterval
					if pulseEvery <= 0 {
						pulseEvery = 60 * time.Second
					}
					nowNs := now.UnixNano()
					lastCheck := m.pwp5LastAIPulseCheckNs.Load()
					if (lastCheck == 0 || nowNs-lastCheck >= int64(pulseEvery)) && m.aiMigrateRunning.CompareAndSwap(false, true) {
						m.pwp5LastAIPulseCheckNs.Store(nowNs)
						migCtx := m.stopCtx
						if migCtx == nil {
							migCtx = context.Background()
						}
						go func() {
							defer m.aiMigrateRunning.Store(false)
							m.checkAndMigratePWP5AI(migCtx)
						}()
					}
				}
				continue
			}
			if !is10sTick {
				continue
			}
			m.mu.Lock()
			sb := m.standby
			primary := m.sessions["ai"]
			m.mu.Unlock()

			if primary != nil && !primary.IsClosed() {
				tPing := time.Now()
				if rtt, err := m.pingSessionWithRetry(primary, 2, 3*time.Second); err != nil {
					if shouldClosePrimaryAfterPingFailure(primary, 3*time.Second) {
						m.recordNodeProbe(primary.Node(), false, time.Since(tPing).Milliseconds(), primary)
						_ = primary.Close()
						m.clearRoleSession("ai", primary)
						if newActive := m.promoteStandby("ai"); newActive != nil {
							m.failoverCount.Add(1)
						}
					}
				} else {
					rttMs := rtt.Milliseconds()
					if rttMs <= 0 {
						rttMs = 1
					}
					m.recordPrimaryPing(primary, rttMs)
					m.recordNodeProbe(primary.Node(), true, rttMs, primary)
					if m.aiMigrateRunning.CompareAndSwap(false, true) {
						migCtx := m.stopCtx
						if migCtx == nil {
							migCtx = context.Background()
						}
						go func() {
							defer m.aiMigrateRunning.Store(false)
							m.checkAndMigrateAI(migCtx)
						}()
					}
				}
			}

			m.mu.Lock()
			sb = m.standby
			m.mu.Unlock()
			if sb == nil || sb.IsClosed() {
				m.ensureStandby(context.Background())
			} else {
				tSb := time.Now()
				if _, err := sb.Ping(2 * time.Second); err != nil {
					m.recordNodeProbe(sb.Node(), false, time.Since(tSb).Milliseconds(), sb)
					_ = sb.Close()
					m.mu.Lock()
					if m.standby == sb {
						m.standby = nil
					}
					m.mu.Unlock()
					m.ensureStandby(context.Background())
				} else {
					m.recordNodeProbe(sb.Node(), true, time.Since(tSb).Milliseconds(), sb)
				}
			}
		}
	}
}

func (m *MuxManager) checkAndMigrateAI(ctx context.Context) {
	if m.selector == nil || m.isStopped() {
		return
	}
	m.mu.Lock()
	primary := m.sessions["ai"]
	sb := m.standby
	cfg := m.cfg
	rootCAs := m.rootCAs
	insecure := m.insecureTest
	candidates := m.selectCandidateNodesLocked("ai")
	gen := m.connectGen.Load()
	m.mu.Unlock()

	if primary == nil || primary.IsClosed() || len(candidates) <= 1 {
		return
	}
	m.selector.SetTransportDeps(m.resolver, rootCAs, insecure, &m.clockOffset)

	pctx, pcancel := context.WithTimeout(ctx, 4*time.Second)
	_, _ = m.selector.ProbeSessionAIPulse(pctx, primary, primary.Node(), cfg)
	pcancel()

	if !m.selector.ShouldMigrateAI(candidates) {
		return
	}

	if sb != nil && !sb.IsClosed() && !sameEndpoint(sb.Node(), primary.Node()) {
		sctx, scancel := context.WithTimeout(ctx, 4*time.Second)
		sbPulse, sbErr := m.selector.ProbeSessionAIPulse(sctx, sb, sb.Node(), cfg)
		scancel()
		if sbErr == nil && !isAIPulseDegraded(sbPulse) {
			var promoted *ClientMuxSession
			m.mu.Lock()
			if !m.isStopped() && m.connectGen.Load() == gen && m.sessions["ai"] == primary && m.standby == sb && !sb.IsClosed() {
				promoted = m.promoteStandbyLocked("ai")
			}
			m.mu.Unlock()
			if promoted != nil {
				m.selector.NotifyConnected("ai", promoted.Node())
				_ = primary.Close()
				if !m.isStopped() {
					go m.ensureStandby(context.Background())
				}
				return
			}
		}
	}

	prefRegion := ""
	if cfg != nil {
		prefRegion = cfg.PreferredRegion
	}
	ranked := m.selector.RankCandidates("ai", prefRegion, candidates)
	for _, cand := range ranked {
		if m.isStopped() || ctx.Err() != nil {
			return
		}
		if sameEndpoint(cand, primary.Node()) {
			continue
		}
		dctx, dcancel := context.WithTimeout(ctx, 6*time.Second)
		t0 := time.Now()
		newSess, utlsProf, err := m.dialSessionWithFallback(dctx, cand)
		dcancel()
		m.recordNodeProbe(cand, err == nil, time.Since(t0).Milliseconds(), newSess)
		if err != nil || newSess == nil {
			continue
		}
		pctx2, pcancel2 := context.WithTimeout(ctx, 4*time.Second)
		pulse2, perr2 := m.selector.ProbeSessionAIPulse(pctx2, newSess, cand, cfg)
		pcancel2()
		if perr2 == nil && isAIPulseDegraded(pulse2) {
			_ = newSess.Close()
			continue
		}

		var replaced bool
		m.mu.Lock()
		if !m.isStopped() && m.connectGen.Load() == gen && m.sessions["ai"] == primary {
			m.sessions["ai"] = newSess
			m.activeProto = newSess.Protocol()
			if utlsProf != "" {
				m.utlsProfile = utlsProf
			}
			replaced = true
		}
		m.mu.Unlock()
		if !replaced {
			_ = newSess.Close()
			return
		}
		m.selector.NotifyConnected("ai", newSess.Node())
		_ = primary.Close()
		if !m.isStopped() {
			go m.ensureStandby(context.Background())
		}
		return
	}
}

func isVirtualOrVolatileInterfaceName(name string) bool {
	low := strings.ToLower(strings.TrimSpace(name))
	if low == "" {
		return true
	}
	for _, pat := range []string{
		"vethernet", "wsl", "docker", "br-", "veth", "hyper-v",
		"virbr", "vmnet", "vboxnet", "pixeltun", "wintun", "utun",
		"tailscale", "wg", "teredo", "isatap",
	} {
		if strings.Contains(low, pat) {
			return true
		}
	}
	return false
}

func formatInterfaceFingerprint(entries []string) string {
	if len(entries) == 0 {
		return ""
	}
	cp := append([]string(nil), entries...)
	sort.Strings(cp)
	return strings.Join(cp, ";") + ";"
}

func computeLocalInterfaceFingerprint() string {
	ifaces, err := net.Interfaces()
	if err != nil {
		return ""
	}
	var entries []string
	for _, iface := range ifaces {
		if (iface.Flags&net.FlagUp) == 0 || (iface.Flags&net.FlagLoopback) != 0 {
			continue
		}
		if isVirtualOrVolatileInterfaceName(iface.Name) {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			if ipNet, ok := a.(*net.IPNet); ok && ipNet.IP != nil {
				ip4 := ipNet.IP.To4()
				if ip4 != nil && !ip4.IsLoopback() && !ip4.IsLinkLocalUnicast() {
					entries = append(entries, iface.Name+"="+ip4.String())
				}
			}
		}
	}
	return formatInterfaceFingerprint(entries)
}
