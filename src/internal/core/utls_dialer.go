package core

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"syscall"
	"time"

	utls "github.com/refraction-networking/utls"
)

// DPIProfile mirrors C# DpiFragmentingStream fragmentation modes.
type DPIProfile int

const (
	DPIProfileStandardSplit     DPIProfile = 0
	DPIProfileSniMicroChunk     DPIProfile = 1
	DPIProfileTlsRecordSplit    DPIProfile = 2
	DPIProfileComboMultiRecord  DPIProfile = 3
	DPIProfileFirstByteSniSplit DPIProfile = 4
)

// String returns the canonical snake_case name of the DPI fragmentation profile.
func (p DPIProfile) String() string {
	switch p {
	case DPIProfileSniMicroChunk:
		return "sni_micro_chunk"
	case DPIProfileTlsRecordSplit:
		return "tls_record_split"
	case DPIProfileComboMultiRecord:
		return "combo_multi_record"
	case DPIProfileFirstByteSniSplit:
		return "first_byte_sni_split"
	default:
		return "standard_split"
	}
}

var (
	ErrCertPinMismatch = errors.New("tls certificate SPKI / X.509 pin mismatch")
	ErrMitmDetected    = errors.New("ssl interception / invalid chain detected")
)

// RecordSplitConn wraps a TCP connection to chunk or split the initial TLS ClientHello
// across TCP segments or multiple TLS handshake records to defeat DPI SNI extractors.
type RecordSplitConn struct {
	net.Conn
	sni       string
	profile   DPIProfile
	active    bool
	mu        sync.Mutex
	sentFirst bool
}

// NewRecordSplitConn wraps raw with DPI ClientHello splitting disabled once first flight is sent.
func NewRecordSplitConn(raw net.Conn, sni string, profile DPIProfile, enabled bool) *RecordSplitConn {
	return &RecordSplitConn{
		Conn:    raw,
		sni:     sni,
		profile: profile,
		active:  enabled,
	}
}

func (c *RecordSplitConn) Write(b []byte) (int, error) {
	c.mu.Lock()
	shouldSplit := c.active && !c.sentFirst && len(b) >= 40 && b[0] == 0x16 && b[1] == 0x03
	if c.active && !c.sentFirst {
		c.sentFirst = true
		c.active = false
	}
	c.mu.Unlock()

	if !shouldSplit {
		return c.Conn.Write(b)
	}

	if tc, ok := c.Conn.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}

	switch c.profile {
	case DPIProfileComboMultiRecord:
		records := MultiRecordSplitClientHello(b, c.sni)
		segs := make([][]byte, 0, len(records)+1)
		for i, rec := range records {
			if i == 1 && len(rec) > 9 {
				segs = append(segs, rec[:7], rec[7:])
			} else {
				segs = append(segs, rec)
			}
		}
		if err := writeSegmentsJittered(c.Conn, segs); err != nil {
			return 0, err
		}
		return len(b), nil

	case DPIProfileTlsRecordSplit:
		splitRecords := SplitTLSClientHelloRecord(b, c.sni)
		if err := writeAllSegments(c.Conn, splitRecords, 2*time.Millisecond); err != nil {
			return 0, err
		}
		return len(b), nil

	case DPIProfileSniMicroChunk:
		chunks := MicroChunkClientHello(b, c.sni)
		if err := writeAllSegments(c.Conn, chunks, time.Millisecond); err != nil {
			return 0, err
		}
		return len(b), nil

	case DPIProfileFirstByteSniSplit:
		chunks := FirstByteSniSplitClientHello(b, c.sni)
		if err := writeAllSegments(c.Conn, chunks, time.Millisecond); err != nil {
			return 0, err
		}
		return len(b), nil

	default: // DPIProfileStandardSplit
		chunks := StandardSplitClientHello(b)
		if err := writeAllSegments(c.Conn, chunks, 2*time.Millisecond); err != nil {
			return 0, err
		}
		return len(b), nil
	}
}

func writeAllSegments(w net.Conn, segments [][]byte, gap time.Duration) error {
	for i, seg := range segments {
		if len(seg) == 0 {
			continue
		}
		if _, err := w.Write(seg); err != nil {
			return err
		}
		if i+1 < len(segments) && gap > 0 {
			time.Sleep(gap)
		}
	}
	return nil
}

func writeSegmentsJittered(w net.Conn, segments [][]byte) error {
	var rnd [1]byte
	for i, seg := range segments {
		if len(seg) == 0 {
			continue
		}
		if _, err := w.Write(seg); err != nil {
			return err
		}
		if i+1 < len(segments) {
			_, _ = rand.Read(rnd[:])
			gap := time.Duration(1+int(rnd[0]%3)) * time.Millisecond
			time.Sleep(gap)
		}
	}
	return nil
}

// StandardSplitClientHello splits the initial TLS flight into small header/SNI/tail TCP writes.
func StandardSplitClientHello(raw []byte) [][]byte {
	if len(raw) <= 28 {
		return [][]byte{raw}
	}
	p1 := 5 + 4 + 15 // cross into ClientHello body before SNI
	if p1 >= len(raw) {
		p1 = len(raw) / 3
	}
	p2 := p1 + 32
	if p2 >= len(raw) {
		p2 = len(raw) - 1
	}
	return [][]byte{
		raw[:p1],
		raw[p1:p2],
		raw[p2:],
	}
}

// FirstByteSniSplitClientHello performs pure TCP segmentation without TLS record rewriting:
// first a 1-byte write (0x16), then up to the middle of the SNI hostname, then the remainder.
func FirstByteSniSplitClientHello(raw []byte, sni string) [][]byte {
	if len(raw) < 16 {
		return [][]byte{raw}
	}
	mid := len(raw) / 3
	if sniOff, sniLen := findSNIOffset(raw, sni); sniOff > 1 && sniLen > 0 {
		mid = sniOff + sniLen/2
	}
	if mid < 2 {
		mid = 2
	}
	if mid >= len(raw) {
		mid = len(raw) - 1
	}
	return [][]byte{
		raw[:1],
		raw[1:mid],
		raw[mid:],
	}
}

// MicroChunkClientHello aggressively slices through the SNI extension region into 8-10 byte TCP chunks.
func MicroChunkClientHello(raw []byte, sni string) [][]byte {
	sniOff, sniLen := findSNIOffset(raw, sni)
	var out [][]byte
	out = append(out, raw[:5])
	pos := 5
	endSNI := len(raw)
	if sniOff > 0 {
		if sniOff > pos {
			out = append(out, raw[pos:sniOff])
			pos = sniOff
		}
		endSNI = sniOff + sniLen
		if endSNI > len(raw) {
			endSNI = len(raw)
		}
	}
	for pos < endSNI {
		step := 8
		if pos+step > endSNI {
			step = endSNI - pos
		}
		out = append(out, raw[pos:pos+step])
		pos += step
	}
	if pos < len(raw) {
		out = append(out, raw[pos:])
	}
	return out
}

// SplitTLSClientHelloRecord rewrites a single TLS 0x16 Handshake record into two valid
// TLS records split right across the middle of the SNI hostname bytes.
func SplitTLSClientHelloRecord(raw []byte, sni string) [][]byte {
	if len(raw) < 12 || raw[0] != 0x16 || raw[1] != 0x03 {
		return [][]byte{raw}
	}
	recLen := int(binary.BigEndian.Uint16(raw[3:5]))
	if recLen <= 0 || 5+recLen > len(raw) {
		return [][]byte{raw}
	}
	payload := raw[5 : 5+recLen]
	splitAt := len(payload) / 2
	if off, n := findSNIOffset(raw, sni); off >= 5 && n > 1 {
		mid := (off - 5) + n/2
		if mid > 8 && mid < len(payload)-4 {
			splitAt = mid
		}
	}
	if splitAt <= 4 || splitAt >= len(payload) {
		return [][]byte{raw}
	}

	verMajor, verMinor := raw[1], raw[2]
	rec1 := make([]byte, 5+splitAt)
	rec1[0], rec1[1], rec1[2] = 0x16, verMajor, verMinor
	binary.BigEndian.PutUint16(rec1[3:5], uint16(splitAt))
	copy(rec1[5:], payload[:splitAt])

	restLen := len(payload) - splitAt
	rec2 := make([]byte, 5+restLen)
	rec2[0], rec2[1], rec2[2] = 0x16, verMajor, verMinor
	binary.BigEndian.PutUint16(rec2[3:5], uint16(restLen))
	copy(rec2[5:], payload[splitAt:])

	var out [][]byte
	out = append(out, rec1, rec2)
	if 5+recLen < len(raw) {
		out = append(out, raw[5+recLen:])
	}
	return out
}

// MultiRecordSplitClientHello rewrites a single TLS 0x16 Handshake record into three valid
// TLS records slicing across the SNI hostname boundaries while preserving trailing flight data.
func MultiRecordSplitClientHello(raw []byte, sni string) [][]byte {
	if len(raw) < 16 || raw[0] != 0x16 || raw[1] != 0x03 {
		return [][]byte{raw}
	}
	recLen := int(binary.BigEndian.Uint16(raw[3:5]))
	if recLen < 12 || 5+recLen > len(raw) {
		return [][]byte{raw}
	}
	payload := raw[5 : 5+recLen]
	verMajor, verMinor := raw[1], raw[2]

	var cut1, cut2 int
	if off, n := findSNIOffset(raw, sni); off >= 5 {
		rel := off - 5
		if rel > 4 && n >= 4 && rel+n <= len(payload) {
			cut1 = rel + 1
			cut2 = rel + 1 + (n-1)/2
		}
	}
	if cut1 <= 0 || cut2 <= cut1 || cut2 >= len(payload) {
		cut1 = len(payload) / 4
		cut2 = len(payload) / 2
	}
	if cut1 < 1 {
		cut1 = 1
	}
	if cut2 <= cut1 {
		cut2 = cut1 + 1
	}
	if cut2 >= len(payload) {
		return SplitTLSClientHelloRecord(raw, sni)
	}

	makeRec := func(seg []byte) []byte {
		rec := make([]byte, 5+len(seg))
		rec[0], rec[1], rec[2] = 0x16, verMajor, verMinor
		binary.BigEndian.PutUint16(rec[3:5], uint16(len(seg)))
		copy(rec[5:], seg)
		return rec
	}

	out := [][]byte{
		makeRec(payload[:cut1]),
		makeRec(payload[cut1:cut2]),
		makeRec(payload[cut2:]),
	}
	if 5+recLen < len(raw) {
		out = append(out, raw[5+recLen:])
	}
	return out
}

func findSNIOffset(raw []byte, sni string) (int, int) {
	if sni == "" {
		return -1, 0
	}
	needle := []byte(strings.ToLower(sni))
	if len(needle) == 0 || len(needle) > len(raw) {
		return -1, 0
	}
	for i := 5; i <= len(raw)-len(needle); i++ {
		matched := true
		for j := 0; j < len(needle); j++ {
			b := raw[i+j]
			if b >= 'A' && b <= 'Z' {
				b += 'a' - 'A'
			}
			if b != needle[j] {
				matched = false
				break
			}
		}
		if matched {
			return i, len(needle)
		}
	}
	return -1, 0
}

// UTLSDialOptions configures Chrome/Firefox uTLS dialing, DPI chunking, and cert pinning.
type UTLSDialOptions struct {
	Address                string // host:port or ip:port to connect TCP
	SNI                    string // ClientHello SNI hostname
	ExpectedServerName     string // Expected certificate hostname when MaskedDecoySNI is true
	Profile                string // "chrome" (default) or "firefox"
	DPIProfile       DPIProfile
	EnableSplit      bool
	MaskedDecoySNI   bool           // true when dialing raw IP with non-pixelstore decoy SNI
	Pins             []string       // lowercase hex SHA-256 of SPKI or full X.509 cert
	RequirePin       bool           // enforce pin match even if OS/RootCAs validate chain
	RootCAs          *x509.CertPool // custom CA pool for sandbox tests; nil = system roots
	ForceHTTP1ALPN         bool           // rewrite uTLS ALPN to ["http/1.1"] while preserving browser JA3/JA4 shape
	ForceTLS12             bool           // cap handshake at TLS 1.2 without KeyShare/ECH/PQ to bypass 16KB TSPU filters
	PreservePQ             bool           // retain X25519MLKEM768 / PQ curves for direct/PhantomTLS paths (stripped on CF by default)
	DisableProfileFallback bool           // skip chrome->firefox retry loop on steady-state HTTP sync dials
	SessionCache           utls.ClientSessionCache
	InsecureTestOnly       bool
	ConnectTimeout         time.Duration
	DialControl            func(network, address string, c syscall.RawConn) error
}

// UTLSDialResult contains the connected TLS socket and inspected peer certificate summary.
type UTLSDialResult struct {
	Conn       net.Conn
	Profile    string
	SPKISHA256 string
	CertSHA256 string
	Issuer     string
	Subject    string
	PinMatched bool
	DidResume  bool
}

var (
	utlsSessionCacheMu  sync.Mutex
	utlsSessionCacheMap = make(map[string]utls.ClientSessionCache)

	sysCertPoolMu sync.Mutex
	sysCertPool   *x509.CertPool
	sysCertPoolAt time.Time
)

func cachedSystemCertPool() (*x509.CertPool, error) {
	sysCertPoolMu.Lock()
	if sysCertPool != nil && time.Since(sysCertPoolAt) < 10*time.Minute {
		pool := sysCertPool
		sysCertPoolMu.Unlock()
		return pool, nil
	}
	sysCertPoolMu.Unlock()

	pool, err := x509.SystemCertPool()
	if err != nil || pool == nil {
		sysCertPoolMu.Lock()
		fallback := sysCertPool
		sysCertPoolMu.Unlock()
		if fallback != nil {
			return fallback, nil
		}
		return nil, err
	}

	sysCertPoolMu.Lock()
	sysCertPool = pool
	sysCertPoolAt = time.Now()
	sysCertPoolMu.Unlock()
	return pool, nil
}

// GetOrCreateUTLSSessionCache returns a bounded per-endpoint TLS 1.3 ClientSessionCache.
func GetOrCreateUTLSSessionCache(cacheKey string) utls.ClientSessionCache {
	key := strings.TrimSpace(strings.ToLower(cacheKey))
	if key == "" {
		return utls.NewLRUClientSessionCache(16)
	}
	utlsSessionCacheMu.Lock()
	defer utlsSessionCacheMu.Unlock()
	if c, ok := utlsSessionCacheMap[key]; ok {
		return c
	}
	if len(utlsSessionCacheMap) >= 128 {
		for k := range utlsSessionCacheMap {
			delete(utlsSessionCacheMap, k)
			if len(utlsSessionCacheMap) < 96 {
				break
			}
		}
	}
	c := utls.NewLRUClientSessionCache(16)
	utlsSessionCacheMap[key] = c
	return c
}

// ResetUTLSSessionCache clears cached TLS session ticket caches matching prefix (or all caches if prefix is empty).
func ResetUTLSSessionCache(prefix string) {
	p := strings.TrimSpace(strings.ToLower(prefix))
	utlsSessionCacheMu.Lock()
	defer utlsSessionCacheMu.Unlock()
	if p == "" {
		utlsSessionCacheMap = make(map[string]utls.ClientSessionCache)
		return
	}
	for k := range utlsSessionCacheMap {
		if strings.HasPrefix(k, p) {
			delete(utlsSessionCacheMap, k)
		}
	}
}

const defaultUTLSDialTimeout = 2500 * time.Millisecond

// onUTLSDialAttempt is an optional test-only hook invoked once per dialUTLSOnce attempt.
var onUTLSDialAttempt func(profile string)

// tcpConnectError wraps raw TCP dial failures before any TLS handshake begins
// so callers do not retry alternate TLS fingerprints against unreachable sockets.
type tcpConnectError struct {
	err error
}

func (e *tcpConnectError) Error() string {
	if e == nil || e.err == nil {
		return "tcp connect failed"
	}
	return e.err.Error()
}

func (e *tcpConnectError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.err
}

func resolveUTLSDialTimeout(requested time.Duration) time.Duration {
	if requested <= 0 {
		return defaultUTLSDialTimeout
	}
	return requested
}

// DialUTLS establishes a TCP connection with optional ClientHello DPI splitting and
// wraps it with uTLS (HelloChrome_Auto, fallback HelloFirefox_Auto) + X.509/SPKI pinning.
func DialUTLS(ctx context.Context, opts UTLSDialOptions) (*UTLSDialResult, error) {
	timeout := resolveUTLSDialTimeout(opts.ConnectTimeout)

	profiles := []string{"chrome", "firefox"}
	if strings.EqualFold(opts.Profile, "firefox") {
		profiles = []string{"firefox", "chrome"}
	}
	if opts.DisableProfileFallback {
		profiles = profiles[:1]
	}

	var lastErr error
	for _, prof := range profiles {
		res, err := dialUTLSOnce(ctx, opts, prof, timeout)
		if err == nil {
			return res, nil
		}
		lastErr = err
		// Never fallback profile on cryptographic pinning mismatch or raw TCP connect failures
		var tcpErr *tcpConnectError
		if errors.Is(err, ErrCertPinMismatch) || errors.Is(err, ErrMitmDetected) || errors.As(err, &tcpErr) {
			return nil, err
		}
	}
	return nil, lastErr
}

func dialUTLSOnce(ctx context.Context, opts UTLSDialOptions, profileName string, timeout time.Duration) (*UTLSDialResult, error) {
	if onUTLSDialAttempt != nil {
		onUTLSDialAttempt(profileName)
	}
	dialer := &net.Dialer{Timeout: timeout, KeepAlive: 30 * time.Second, Control: opts.DialControl}
	rawConn, err := dialer.DialContext(ctx, "tcp", opts.Address)
	if err != nil {
		return nil, &tcpConnectError{err: err}
	}

	splitConn := NewRecordSplitConn(rawConn, opts.SNI, opts.DPIProfile, opts.EnableSplit)

	pinSet := make(map[string]struct{}, len(opts.Pins))
	for _, p := range opts.Pins {
		norm := normalizeHexPin(p)
		if norm != "" {
			pinSet[norm] = struct{}{}
		}
	}

	var meta struct {
		spkiHex string
		certHex string
		issuer  string
		subject string
		pinned  bool
	}

	utlsCfg := &utls.Config{
		ServerName:         opts.SNI,
		RootCAs:            opts.RootCAs,
		ClientSessionCache: opts.SessionCache,
		OmitEmptyPsk:       true,
		InsecureSkipVerify: true, // Custom verification performs full CA + SPKI/X.509 checks below
		VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			if len(rawCerts) == 0 {
				return errors.New("server presented empty certificate chain")
			}
			now := time.Now()
			isServerAuthCert := func(c *x509.Certificate) bool {
				if now.Before(c.NotBefore) || now.After(c.NotAfter) {
					return false
				}
				if len(c.ExtKeyUsage) == 0 {
					return true
				}
				for _, eku := range c.ExtKeyUsage {
					if eku == x509.ExtKeyUsageServerAuth || eku == x509.ExtKeyUsageAny {
						return true
					}
				}
				return false
			}
			matchesPin := func(c *x509.Certificate) bool {
				if len(pinSet) == 0 {
					return false
				}
				if _, ok := pinSet[HashSPKISHA256(c)]; ok {
					return true
				}
				if _, ok := pinSet[HashCertSHA256(c)]; ok {
					return true
				}
				return false
			}

			certs := make([]*x509.Certificate, 0, len(rawCerts))
			leafPinned := false
			for i, der := range rawCerts {
				c, perr := x509.ParseCertificate(der)
				if perr != nil {
					return fmt.Errorf("parse peer cert %d: %w", i, perr)
				}
				certs = append(certs, c)
				if i == 0 {
					meta.spkiHex = HashSPKISHA256(c)
					meta.certHex = HashCertSHA256(c)
					meta.issuer = c.Issuer.CommonName
					if meta.issuer == "" && len(c.Issuer.Organization) > 0 {
						meta.issuer = c.Issuer.Organization[0]
					}
					meta.subject = c.Subject.CommonName
					if isServerAuthCert(c) && matchesPin(c) {
						leafPinned = true
					}
				}
			}

			if opts.InsecureTestOnly {
				meta.pinned = leafPinned
				return nil
			}

			verifyDNSName := opts.SNI
			if opts.MaskedDecoySNI && opts.ExpectedServerName != "" {
				verifyDNSName = opts.ExpectedServerName
			}

			var verifyErr error
			chainPinned := false
			pool := opts.RootCAs
			if pool == nil {
				var sysErr error
				pool, sysErr = cachedSystemCertPool()
				if sysErr != nil || pool == nil {
					verifyErr = fmt.Errorf("system cert pool unavailable: %w", sysErr)
				}
			}
			if verifyErr == nil {
				intermediates := x509.NewCertPool()
				for _, ic := range certs[1:] {
					intermediates.AddCert(ic)
				}
				verifyOpts := x509.VerifyOptions{
					DNSName:       verifyDNSName,
					Roots:         pool,
					Intermediates: intermediates,
					CurrentTime:   now,
				}
				var verifiedChains [][]*x509.Certificate
				verifiedChains, verifyErr = certs[0].Verify(verifyOpts)
				if verifyErr == nil && len(pinSet) > 0 {
					for _, chain := range verifiedChains {
						for _, c := range chain {
							if matchesPin(c) {
								chainPinned = true
								break
							}
						}
						if chainPinned {
							break
						}
					}
				}
			}

			meta.pinned = leafPinned || chainPinned

			if opts.MaskedDecoySNI {
				if leafPinned || (verifyErr == nil && (chainPinned || !opts.RequirePin)) {
					return nil
				}
				if verifyErr != nil && opts.RequirePin && !leafPinned {
					return fmt.Errorf("%w: leaf spki=%s verify=%v", ErrCertPinMismatch, meta.spkiHex, verifyErr)
				}
				if verifyErr != nil {
					return fmt.Errorf("%w: %v", ErrMitmDetected, verifyErr)
				}
				return fmt.Errorf("%w: leaf spki=%s", ErrCertPinMismatch, meta.spkiHex)
			}

			if (leafPinned && opts.RootCAs == nil) || (verifyErr == nil && (!opts.RequirePin || chainPinned)) {
				return nil
			}
			if opts.RequirePin && len(pinSet) > 0 && !meta.pinned {
				return fmt.Errorf("%w: leaf spki=%s issuer=%q", ErrCertPinMismatch, meta.spkiHex, meta.issuer)
			}
			if verifyErr != nil {
				return fmt.Errorf("%w: %v", ErrMitmDetected, verifyErr)
			}
			return fmt.Errorf("%w: leaf spki=%s issuer=%q", ErrCertPinMismatch, meta.spkiHex, meta.issuer)
		},
	}

	helloID := utls.HelloChrome_Auto
	helloLabel := "HelloChrome_Auto"
	if profileName == "firefox" {
		helloID = utls.HelloFirefox_Auto
		helloLabel = "HelloFirefox_Auto"
	}

	var uconn *utls.UConn
	spec, serr := utls.UTLSIdToSpec(helloID)
	if serr == nil {
		sanitizeSpecForAntiDPIWithOptions(&spec, opts.ForceHTTP1ALPN, opts.ForceTLS12, opts.PreservePQ, opts.SessionCache != nil)
		if opts.ForceTLS12 {
			utlsCfg.MaxVersion = utls.VersionTLS12
		}
		uconn = utls.UClient(splitConn, utlsCfg, utls.HelloCustom)
		if aerr := uconn.ApplyPreset(&spec); aerr != nil {
			fallbackCfg := utlsCfg.Clone()
			fallbackCfg.ClientSessionCache = nil
			uconn = utls.UClient(splitConn, fallbackCfg, helloID)
		}
	} else {
		if opts.ForceTLS12 {
			utlsCfg.MaxVersion = utls.VersionTLS12
		}
		fallbackCfg := utlsCfg.Clone()
		fallbackCfg.ClientSessionCache = nil
		uconn = utls.UClient(splitConn, fallbackCfg, helloID)
	}

	handshakeCtx := ctx
	hsTimeout := timeout * 2
	if hsTimeout < 12*time.Second {
		hsTimeout = 12 * time.Second
	}
	if dl, hasDeadline := ctx.Deadline(); hasDeadline {
		rem := time.Until(dl)
		if !opts.DisableProfileFallback && rem > 6*time.Second {
			capDur := rem / 2
			if capDur < 3*time.Second {
				capDur = 3 * time.Second
			}
			var cancel context.CancelFunc
			handshakeCtx, cancel = context.WithTimeout(ctx, capDur)
			defer cancel()
		}
	} else {
		var cancel context.CancelFunc
		handshakeCtx, cancel = context.WithTimeout(ctx, hsTimeout)
		defer cancel()
	}
	if err := uconn.HandshakeContext(handshakeCtx); err != nil {
		_ = rawConn.Close()
		return nil, err
	}

	cs := uconn.ConnectionState()
	if meta.spkiHex == "" && len(cs.PeerCertificates) > 0 {
		leaf := cs.PeerCertificates[0]
		meta.spkiHex = HashSPKISHA256(leaf)
		meta.certHex = HashCertSHA256(leaf)
		meta.issuer = leaf.Issuer.CommonName
		if meta.issuer == "" && len(leaf.Issuer.Organization) > 0 {
			meta.issuer = leaf.Issuer.Organization[0]
		}
		meta.subject = leaf.Subject.CommonName
		if _, ok := pinSet[meta.spkiHex]; ok {
			meta.pinned = true
		}
		if _, ok := pinSet[meta.certHex]; ok {
			meta.pinned = true
		}
	}

	return &UTLSDialResult{
		Conn:       uconn,
		Profile:    helloLabel,
		SPKISHA256: meta.spkiHex,
		CertSHA256: meta.certHex,
		Issuer:     meta.issuer,
		Subject:    meta.subject,
		PinMatched: meta.pinned,
		DidResume:  cs.DidResume,
	}, nil
}

// DialUTLSOverConn runs a Chrome uTLS handshake over an already-connected net.Conn (e.g. a MuxStream).
func DialUTLSOverConn(ctx context.Context, rawConn net.Conn, serverName string) (net.Conn, error) {
	cfg := &utls.Config{
		ServerName: serverName,
	}
	spec, err := utls.UTLSIdToSpec(utls.HelloChrome_Auto)
	var uconn *utls.UConn
	if err == nil {
		patchSpecForHTTP1(&spec)
		uconn = utls.UClient(rawConn, cfg, utls.HelloCustom)
		if aerr := uconn.ApplyPreset(&spec); aerr != nil {
			uconn = utls.UClient(rawConn, cfg, utls.HelloChrome_Auto)
		}
	} else {
		uconn = utls.UClient(rawConn, cfg, utls.HelloChrome_Auto)
	}
	handshakeCtx := ctx
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		var cancel context.CancelFunc
		handshakeCtx, cancel = context.WithTimeout(ctx, 12*time.Second)
		defer cancel()
	}
	if err := uconn.HandshakeContext(handshakeCtx); err != nil {
		return nil, err
	}
	return uconn, nil
}

func isPostQuantumCurve(c utls.CurveID) bool {
	return c == utls.X25519MLKEM768 ||
		c == utls.X25519Kyber768Draft00 ||
		c == utls.FakeCurveX25519Kyber512Draft00 ||
		c == utls.FakeCurveX25519Kyber768Draft00Old
}

func isTLS13CipherSuite(cs uint16) bool {
	return cs >= 0x1301 && cs <= 0x1305
}

func sanitizeSpecForAntiDPI(spec *utls.ClientHelloSpec, forceHTTP1, forceTLS12 bool) {
	sanitizeSpecForAntiDPIWithOptions(spec, forceHTTP1, forceTLS12, false, false)
}

func sanitizeSpecForAntiDPIWithOptions(spec *utls.ClientHelloSpec, forceHTTP1, forceTLS12, preservePQ, enablePSK bool) {
	if spec == nil {
		return
	}
	if forceTLS12 {
		spec.TLSVersMax = utls.VersionTLS12
		if spec.TLSVersMin == 0 || spec.TLSVersMin > utls.VersionTLS12 {
			spec.TLSVersMin = utls.VersionTLS12
		}
		keptCiphers := make([]uint16, 0, len(spec.CipherSuites))
		for _, cs := range spec.CipherSuites {
			if !isTLS13CipherSuite(cs) {
				keptCiphers = append(keptCiphers, cs)
			}
		}
		if len(keptCiphers) > 0 {
			spec.CipherSuites = keptCiphers
		}
	}

	stripPQ := !preservePQ || forceTLS12
	var trailingPSK utls.PreSharedKeyExtension

	filtered := make([]utls.TLSExtension, 0, len(spec.Extensions)+1)
	for _, ext := range spec.Extensions {
		if _, isECH := ext.(utls.EncryptedClientHelloExtension); isECH {
			continue
		}
		switch e := ext.(type) {
		case *utls.GenericExtension:
			// Strip ECH (0xfe0d) even if represented as a generic extension.
			if e.Id == 0xfe0d {
				continue
			}
			filtered = append(filtered, e)
		case *utls.SupportedCurvesExtension:
			if stripPQ {
				kept := make([]utls.CurveID, 0, len(e.Curves))
				for _, c := range e.Curves {
					if !isPostQuantumCurve(c) {
						kept = append(kept, c)
					}
				}
				if len(kept) > 0 {
					e.Curves = kept
				}
			}
			filtered = append(filtered, e)
		case *utls.KeyShareExtension:
			if forceTLS12 {
				continue
			}
			if stripPQ {
				kept := make([]utls.KeyShare, 0, len(e.KeyShares))
				for _, ks := range e.KeyShares {
					if !isPostQuantumCurve(ks.Group) {
						kept = append(kept, ks)
					}
				}
				if len(kept) > 0 {
					e.KeyShares = kept
				}
			}
			filtered = append(filtered, e)
		case *utls.SupportedVersionsExtension:
			if forceTLS12 {
				e.Versions = []uint16{utls.VersionTLS12}
			}
			filtered = append(filtered, e)
		case *utls.PSKKeyExchangeModesExtension, *utls.UtlsCompressCertExtension:
			if forceTLS12 {
				continue
			}
			filtered = append(filtered, e)
		case *utls.FakePreSharedKeyExtension:
			if forceTLS12 || enablePSK {
				continue
			}
			filtered = append(filtered, e)
		case *utls.UtlsPreSharedKeyExtension:
			if forceTLS12 {
				continue
			}
			e.SetOmitEmptyPsk(true)
			trailingPSK = e
		case *utls.ALPNExtension:
			if forceHTTP1 {
				e.AlpnProtocols = []string{"http/1.1"}
			}
			filtered = append(filtered, e)
		case *utls.ApplicationSettingsExtension:
			if forceHTTP1 {
				continue
			}
			filtered = append(filtered, e)
		case *utls.ApplicationSettingsExtensionNew:
			// ALPS extension for h2 would otherwise fail if h2 is not in ALPN
			if forceHTTP1 {
				continue
			}
			filtered = append(filtered, e)
		default:
			filtered = append(filtered, ext)
		}
	}
	if enablePSK && !forceTLS12 {
		if trailingPSK == nil {
			trailingPSK = &utls.UtlsPreSharedKeyExtension{OmitEmptyPsk: true}
		}
		filtered = append(filtered, trailingPSK)
	} else if trailingPSK != nil {
		filtered = append(filtered, trailingPSK)
	}
	spec.Extensions = filtered
}

func patchSpecForHTTP1(spec *utls.ClientHelloSpec) {
	sanitizeSpecForAntiDPI(spec, true, false)
}

// HashSPKISHA256 computes lowercase SHA-256 hex over cert.RawSubjectPublicKeyInfo.
func HashSPKISHA256(cert *x509.Certificate) string {
	if cert == nil || len(cert.RawSubjectPublicKeyInfo) == 0 {
		return ""
	}
	sum := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	return hex.EncodeToString(sum[:])
}

// HashCertSHA256 computes lowercase SHA-256 hex over the full DER X.509 certificate.
func HashCertSHA256(cert *x509.Certificate) string {
	if cert == nil || len(cert.Raw) == 0 {
		return ""
	}
	sum := sha256.Sum256(cert.Raw)
	return hex.EncodeToString(sum[:])
}

func normalizeHexPin(pin string) string {
	clean := strings.TrimSpace(strings.ToLower(pin))
	clean = strings.TrimPrefix(clean, "sha256:")
	clean = strings.ReplaceAll(clean, ":", "")
	clean = strings.ReplaceAll(clean, "-", "")
	if len(clean) == 64 {
		if _, err := hex.DecodeString(clean); err == nil {
			return clean
		}
	}
	return ""
}

func utlsConnALPN(conn net.Conn) string {
	if uc, ok := conn.(*utls.UConn); ok {
		return uc.ConnectionState().NegotiatedProtocol
	}
	if tc, ok := conn.(interface{ ConnectionState() interface{ Get() string } }); ok {
		_ = tc
	}
	return ""
}
