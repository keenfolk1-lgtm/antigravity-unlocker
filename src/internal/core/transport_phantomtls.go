package core

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	utls "github.com/refraction-networking/utls"
	"golang.org/x/crypto/chacha20"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/hkdf"
)

const (
	PWP5ProtoVerECDH   byte = 0x51
	PWP5ProtoVerV2     byte = 0x52

	phantomClientRecordApp byte = 0x17
	phantomClientRecordCCS byte = 0x14
	phantomClientRecordHS  byte = 0x16
	phantomMaxRecordBytes       = 16384
)

var phantomClientHRRMagicRandom = [32]byte{
	0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11,
	0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
	0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E,
	0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
}

// SealPhantomSessionID constructs an indistinguishable 32B SessionID using EdgeSecret HMAC
// and optional X25519 ECDH binding against serverStaticPub.
func SealPhantomSessionID(
	edgeSecret string,
	staticPub [32]byte,
	clientEphPriv *ecdh.PrivateKey,
	clientRandom [32]byte,
	now time.Time,
) (sid [32]byte, sharedSS []byte, err error) {
	if now.IsZero() {
		now = time.Now()
	}
	protoVer := PWP5ProtoVer
	var zeroPub [32]byte
	if staticPub != zeroPub && clientEphPriv != nil {
		srvPub, err := ecdh.X25519().NewPublicKey(staticPub[:])
		if err != nil {
			return sid, nil, err
		}
		sharedSS, err = clientEphPriv.ECDH(srvPub)
		if err != nil {
			return sid, nil, err
		}
		protoVer = PWP5ProtoVerECDH
	}

	var salt [8]byte
	if _, err := rand.Read(salt[:]); err != nil {
		return sid, nil, err
	}
	sid[0] = protoVer
	binary.BigEndian.PutUint32(sid[4:8], uint32(now.Unix()))
	copy(sid[8:16], salt[:])

	macTag := hmac.New(sha256.New, []byte(edgeSecret))
	macTag.Write([]byte("pixel-phantom-sid-tag-v1"))
	macTag.Write(sid[0:1])
	macTag.Write(sid[4:16])
	tagSum := macTag.Sum(nil)
	copy(sid[1:4], tagSum[0:3])

	macFull := hmac.New(sha256.New, []byte(edgeSecret))
	macFull.Write([]byte("pixel-phantom-sid-full-v1"))
	macFull.Write(sid[0:16])
	macFull.Write(clientRandom[:])
	if len(sharedSS) > 0 {
		macFull.Write(sharedSS)
	}
	fullSum := macFull.Sum(nil)
	copy(sid[16:32], fullSum[0:16])
	return sid, sharedSS, nil
}

// SealPhantomSessionIDV2 constructs an indistinguishable masked 32B SessionID (version 0x52).
// Mask is derived strictly from (edgeSecret, clientRandom, sid[16:32]) WITHOUT sharedSS so the
// server can unmask sid[0:16] prior to computing ECDH.
func SealPhantomSessionIDV2(
	edgeSecret string,
	staticPub [32]byte,
	clientEphPriv *ecdh.PrivateKey,
	clientRandom [32]byte,
	now time.Time,
) (sid [32]byte, sharedSS []byte, err error) {
	if now.IsZero() {
		now = time.Now()
	}
	var zeroPub [32]byte
	if staticPub == zeroPub || clientEphPriv == nil {
		return sid, nil, errors.New("phantomtls v2 requires non-zero ServerStaticPub and client ephemeral key")
	}
	srvPub, err := ecdh.X25519().NewPublicKey(staticPub[:])
	if err != nil {
		return sid, nil, err
	}
	sharedSS, err = clientEphPriv.ECDH(srvPub)
	if err != nil {
		return sid, nil, err
	}

	var salt [8]byte
	if _, err := rand.Read(salt[:]); err != nil {
		return sid, nil, err
	}
	var sidPlain [16]byte
	sidPlain[0] = PWP5ProtoVerV2
	binary.BigEndian.PutUint32(sidPlain[4:8], uint32(now.Unix()))
	copy(sidPlain[8:16], salt[:])

	macTag := hmac.New(sha256.New, []byte(edgeSecret))
	macTag.Write([]byte("ptls-v2-tag"))
	macTag.Write(sidPlain[0:1])
	macTag.Write(sidPlain[4:16])
	copy(sidPlain[1:4], macTag.Sum(nil)[0:3])

	macFull := hmac.New(sha256.New, []byte(edgeSecret))
	macFull.Write([]byte("ptls-v2-full"))
	macFull.Write(sidPlain[0:16])
	macFull.Write(clientRandom[:])
	if len(sharedSS) > 0 {
		macFull.Write(sharedSS)
	}
	copy(sid[16:32], macFull.Sum(nil)[0:16])

	macMask := hmac.New(sha256.New, []byte(edgeSecret))
	macMask.Write([]byte("ptls-v2-mask"))
	macMask.Write(clientRandom[:])
	macMask.Write(sid[16:32])
	mask := macMask.Sum(nil)
	for i := 0; i < 16; i++ {
		sid[i] = sidPlain[i] ^ mask[i]
	}
	return sid, sharedSS, nil
}

// DerivePhantomV2HSKeys derives symmetric ChaCha20-Poly1305 keys for Phantom-TLS v2 0x17 handshake framing.
func DerivePhantomV2HSKeys(edgeSecret string, sharedSS []byte, clientRandom, serverRandom [32]byte) (c2sKey, s2cKey [32]byte, err error) {
	info := make([]byte, 0, len("ptls-v2-hs-keys-v1")+64)
	info = append(info, "ptls-v2-hs-keys-v1"...)
	info = append(info, clientRandom[:]...)
	info = append(info, serverRandom[:]...)
	var mat [64]byte
	r := hkdf.New(sha256.New, sharedSS, []byte(edgeSecret), info)
	if _, err := io.ReadFull(r, mat[:]); err != nil {
		return c2sKey, s2cKey, err
	}
	copy(c2sKey[:], mat[0:32])
	copy(s2cKey[:], mat[32:64])
	return c2sKey, s2cKey, nil
}

func phantomV2HSLenMask(hsKey [32]byte, mark [8]byte) uint16 {
	mac := hmac.New(sha256.New, hsKey[:])
	mac.Write([]byte("ptls-v2-hslen"))
	mac.Write(mark[:])
	sum := mac.Sum(nil)
	return binary.BigEndian.Uint16(sum[:2])
}

func sealPhantomV2HSRecord(hsKey [32]byte, mark [8]byte, innerPayload []byte) ([]byte, error) {
	var padB [1]byte
	if _, err := rand.Read(padB[:]); err != nil {
		return nil, err
	}
	padLen := 16 + int(padB[0]%113) // [16..128]
	pt := make([]byte, 2+padLen+len(innerPayload))
	binary.BigEndian.PutUint16(pt[0:2], uint16(padLen))
	if _, err := rand.Read(pt[2 : 2+padLen]); err != nil {
		return nil, err
	}
	copy(pt[2+padLen:], innerPayload)

	aead, err := chacha20poly1305.New(hsKey[:])
	if err != nil {
		return nil, err
	}
	ctLen := len(pt) + aead.Overhead()
	if ctLen > 65535 {
		return nil, fmt.Errorf("phantomtls v2 hs record too large: %d", ctLen)
	}
	maskedLen := uint16(ctLen) ^ phantomV2HSLenMask(hsKey, mark)

	out := make([]byte, 8+2+ctLen)
	copy(out[0:8], mark[:])
	binary.BigEndian.PutUint16(out[8:10], maskedLen)
	var nonce [chacha20poly1305.NonceSize]byte
	aead.Seal(out[10:10], nonce[:], pt, out[0:10])
	return out, nil
}

func openPhantomV2HSRecord(hsKey [32]byte, mark [8]byte, r io.Reader) ([]byte, error) {
	var maskedLenBuf [2]byte
	if _, err := io.ReadFull(r, maskedLenBuf[:]); err != nil {
		return nil, err
	}
	ctLen := int(binary.BigEndian.Uint16(maskedLenBuf[:]) ^ phantomV2HSLenMask(hsKey, mark))
	if ctLen < 2+chacha20poly1305.Overhead || ctLen > 8192 {
		return nil, fmt.Errorf("phantomtls v2 invalid hs ct length %d", ctLen)
	}
	ct := make([]byte, ctLen)
	if _, err := io.ReadFull(r, ct); err != nil {
		return nil, err
	}
	aead, err := chacha20poly1305.New(hsKey[:])
	if err != nil {
		return nil, err
	}
	var aad [10]byte
	copy(aad[0:8], mark[:])
	copy(aad[8:10], maskedLenBuf[:])
	var nonce [chacha20poly1305.NonceSize]byte
	pt, err := aead.Open(nil, nonce[:], ct, aad[:])
	if err != nil {
		return nil, fmt.Errorf("phantomtls v2 hs auth failed: %w", err)
	}
	if len(pt) < 2 {
		return nil, errors.New("phantomtls v2 hs plaintext truncated")
	}
	padLen := int(binary.BigEndian.Uint16(pt[0:2]))
	if 2+padLen > len(pt) {
		return nil, errors.New("phantomtls v2 hs padding out of bounds")
	}
	return pt[2+padLen:], nil
}

// DerivePhantomHelloMark computes the 8B XOR mark applied to ServerHello.Random[24:32].
func DerivePhantomHelloMark(edgeSecret string, sharedSS []byte, clientRandom, sessionID [32]byte) [8]byte {
	var ikm bytes.Buffer
	ikm.WriteString(edgeSecret)
	ikm.Write(sharedSS)
	var salt [64]byte
	copy(salt[0:32], clientRandom[:])
	copy(salt[32:64], sessionID[:])
	var out [8]byte
	r := hkdf.New(sha256.New, ikm.Bytes(), salt[:], []byte("pixel-ptls-sh-mark-v1"))
	_, _ = io.ReadFull(r, out[:])
	return out
}

// DerivePhantomRelayReadyMark computes 8B c2s/s2c markers inside TLS 0x17 ApplicationData records.
func DerivePhantomRelayReadyMark(edgeSecret string, sharedSS []byte, serverRandom [32]byte, label string) [8]byte {
	var ikm bytes.Buffer
	ikm.WriteString(edgeSecret)
	ikm.Write(sharedSS)
	var out [8]byte
	r := hkdf.New(sha256.New, ikm.Bytes(), serverRandom[:], []byte(label))
	_, _ = io.ReadFull(r, out[:])
	return out
}

// NewPhantomRelayMaskCipher creates the ChaCha20 keystream matching server donor-relay masking.
func NewPhantomRelayMaskCipher(edgeSecret string, sharedSS []byte, serverRandom [32]byte) (*chacha20.Cipher, error) {
	var ikm bytes.Buffer
	ikm.WriteString(edgeSecret)
	ikm.Write(sharedSS)
	var mat [44]byte
	r := hkdf.New(sha256.New, ikm.Bytes(), serverRandom[:], []byte("pixel-ptls-relay-xor-v1"))
	if _, err := io.ReadFull(r, mat[:]); err != nil {
		return nil, err
	}
	return chacha20.NewUnauthenticatedCipher(mat[0:32], mat[32:44])
}

func readPhantomClientTLSRecord(r io.Reader) (hdr [5]byte, body []byte, raw []byte, err error) {
	if _, err = io.ReadFull(r, hdr[:]); err != nil {
		return hdr, nil, nil, err
	}
	if hdr[1] != 0x03 {
		return hdr, nil, hdr[:], errors.New("non-tls record header")
	}
	recLen := int(binary.BigEndian.Uint16(hdr[3:5]))
	if recLen > phantomMaxRecordBytes+2048 {
		return hdr, nil, hdr[:], fmt.Errorf("oversized tls record: %d", recLen)
	}
	raw = make([]byte, 5+recLen)
	copy(raw[0:5], hdr[:])
	if recLen > 0 {
		n, err := io.ReadFull(r, raw[5:])
		if err != nil {
			return hdr, nil, raw[:5+n], err
		}
	}
	return hdr, raw[5:], raw, nil
}

func extractPhantomClientServerRandom(rec []byte) (srvRand [32]byte, isHRR bool, err error) {
	if len(rec) < 5+4+2+32 || rec[0] != phantomClientRecordHS || rec[5] != 0x02 {
		return srvRand, false, errors.New("not a tls serverhello record")
	}
	copy(srvRand[:], rec[11:43])
	return srvRand, srvRand == phantomClientHRRMagicRandom, nil
}

type clientPhantomTagConn struct {
	net.Conn
	edgeSecret     string
	sharedSS       []byte
	helloMark      [8]byte
	srvRandom      [32]byte
	maskCipher     *chacha20.Cipher
	rxDecodedQueue []byte
	sawServerHello bool
	handshakeDone  bool
}

func (c *clientPhantomTagConn) Read(p []byte) (int, error) {
	if c.handshakeDone {
		return c.Conn.Read(p)
	}
	for len(c.rxDecodedQueue) == 0 {
		hdr, body, raw, err := readPhantomClientTLSRecord(c.Conn)
		if err != nil {
			return 0, err
		}
		if hdr[0] == phantomClientRecordHS && len(body) >= 38 && body[0] == 0x02 {
			sr, isHRR, sErr := extractPhantomClientServerRandom(raw)
			if sErr == nil && !isHRR {
				// Restore authentic donor ServerRandom BEFORE uTLS verifies TLS 1.3 Finished / CertVerify.
				// A spoofed MITM socket directly to the donor lacks helloMark, corrupting transcript hash cleanly.
				unmarked := bytes.Clone(raw)
				for i := 0; i < 8; i++ {
					unmarked[35+i] ^= c.helloMark[i]
					sr[24+i] ^= c.helloMark[i]
				}
				c.srvRandom = sr
				c.sawServerHello = true
				mc, mErr := NewPhantomRelayMaskCipher(c.edgeSecret, c.sharedSS, sr)
				if mErr != nil {
					return 0, mErr
				}
				c.maskCipher = mc
				c.rxDecodedQueue = unmarked
				break
			}
			c.rxDecodedQueue = raw
			break
		}
		if hdr[0] == phantomClientRecordApp && c.maskCipher != nil {
			unmasked := make([]byte, len(raw))
			copy(unmasked[0:5], hdr[:])
			c.maskCipher.XORKeyStream(unmasked[5:], body)
			c.rxDecodedQueue = unmasked
			break
		}
		c.rxDecodedQueue = raw
	}
	n := copy(p, c.rxDecodedQueue)
	c.rxDecodedQueue = c.rxDecodedQueue[n:]
	if len(c.rxDecodedQueue) == 0 {
		c.rxDecodedQueue = nil
	}
	return n, nil
}

// PhantomClientAppDataFramer frames raw PWP-5 wire payloads inside TLS 1.3 0x17 records.
type PhantomClientAppDataFramer struct {
	conn    net.Conn
	rxRem   []byte
	writeMu sync.Mutex
	txBuf   []byte
}

func NewPhantomClientAppDataFramer(conn net.Conn) *PhantomClientAppDataFramer {
	return &PhantomClientAppDataFramer{
		conn:  conn,
		txBuf: make([]byte, 5+phantomMaxRecordBytes),
	}
}

func (f *PhantomClientAppDataFramer) Read(p []byte) (int, error) {
	for len(f.rxRem) == 0 {
		hdr, body, _, err := readPhantomClientTLSRecord(f.conn)
		if err != nil {
			return 0, err
		}
		if hdr[0] == phantomClientRecordCCS {
			continue
		}
		if hdr[0] != phantomClientRecordApp {
			return 0, fmt.Errorf("phantomtls unexpected tls record 0x%02x", hdr[0])
		}
		f.rxRem = body
	}
	n := copy(p, f.rxRem)
	f.rxRem = f.rxRem[n:]
	if len(f.rxRem) == 0 {
		f.rxRem = nil
	}
	return n, nil
}

func (f *PhantomClientAppDataFramer) Write(p []byte) (int, error) {
	f.writeMu.Lock()
	defer f.writeMu.Unlock()

	total := 0
	rem := p
	for len(rem) > 0 {
		chunk := rem
		if len(chunk) > phantomMaxRecordBytes {
			chunk = rem[:phantomMaxRecordBytes]
		}
		need := 5 + len(chunk)
		if cap(f.txBuf) < need {
			f.txBuf = make([]byte, 5+phantomMaxRecordBytes)
		}
		rec := f.txBuf[:need]
		rec[0] = phantomClientRecordApp
		rec[1] = 0x03
		rec[2] = 0x03
		binary.BigEndian.PutUint16(rec[3:5], uint16(len(chunk)))
		copy(rec[5:], chunk)
		if err := pwp5WriteFull(f.conn, rec); err != nil {
			return total, err
		}
		total += len(chunk)
		rem = rem[len(chunk):]
	}
	return total, nil
}

func (f *PhantomClientAppDataFramer) Close() error {
	return f.conn.Close()
}

func SyncToPhantomClientReadyMark(r io.Reader, want [8]byte) error {
	var win [8]byte
	if _, err := io.ReadFull(r, win[:]); err != nil {
		return err
	}
	for scanned := 0; scanned < 65536; scanned++ {
		if win == want {
			return nil
		}
		var b [1]byte
		if _, err := io.ReadFull(r, b[:]); err != nil {
			return err
		}
		copy(win[0:7], win[1:8])
		win[7] = b[0]
	}
	return errors.New("phantomtls s2c ready mark not found")
}

// PhantomTLSClientConfig configures client Phantom-TLS Donor Relay dialing.
type PhantomTLSClientConfig struct {
	Address            string
	DonorSNI           string
	UTLSProfile        string
	PreservePQ         *bool // nil = try PQ step 0 then fallback without PQ
	DPIProfile         DPIProfile
	EnableSplit        bool
	DonorRootCAs       *x509.CertPool
	InsecureSkipVerify bool
	EdgeSecret         string
	ServerStaticPub    [32]byte
	ProtoVer           int
	UUID               string
	HWID               string
	ConnectTimeout     time.Duration
	DialControl        func(network, address string, c syscall.RawConn) error
}

// PhantomTLSHandshakeResult holds the connected PWP5EncryptedStreamCarrier plus PWP-5 crypto state.
type PhantomTLSHandshakeResult struct {
	Carrier       *PWP5EncryptedStreamCarrier
	SessionID     uint64
	KeyType       string
	Status        byte
	ResumeTicket  [PWP5ResumeTicketWireLen]byte
	PaddingScheme string
	RXCipher      *PWP5SessionCipher
	TXCipher      *PWP5SessionCipher
	PreservePQ    bool
}

// DialPhantomTLS connects over Phantom-TLS Donor Relay (Chrome 133 PQ step 0 with automatic non-PQ fallback)
// and executes 1-RTT PWP-5 SessionInit.
func DialPhantomTLS(ctx context.Context, cfg PhantomTLSClientConfig) (*PhantomTLSHandshakeResult, error) {
	return dialPhantomTLSWithMode(ctx, cfg, false, 0, 0, 0, nil)
}

// DialPhantomTLSResume attaches a new Phantom-TLS carrier to an existing PWP5Session.
func DialPhantomTLSResume(
	ctx context.Context,
	cfg PhantomTLSClientConfig,
	sessionID uint64,
	peerAckBase, peerSackMask uint64,
	resumeTicket []byte,
) (*PhantomTLSHandshakeResult, error) {
	if len(resumeTicket) != PWP5ResumeTicketWireLen {
		return nil, ErrPWP5InvalidTicket
	}
	return dialPhantomTLSWithMode(ctx, cfg, true, sessionID, peerAckBase, peerSackMask, resumeTicket)
}

func dialPhantomTLSWithMode(
	ctx context.Context,
	cfg PhantomTLSClientConfig,
	isResume bool,
	sessionID uint64,
	peerAckBase, peerSackMask uint64,
	resumeTicket []byte,
) (*PhantomTLSHandshakeResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	attempts := []bool{true, false}
	if cfg.PreservePQ != nil {
		attempts = []bool{*cfg.PreservePQ}
	}
	var lastErr error
	for idx, pq := range attempts {
		if ctx.Err() != nil {
			if lastErr == nil {
				lastErr = ctx.Err()
			}
			break
		}
		attemptTimeout := 3500 * time.Millisecond
		if cfg.PreservePQ == nil {
			if idx == 0 {
				attemptTimeout = 2500 * time.Millisecond
			} else {
				attemptTimeout = 3000 * time.Millisecond
			}
		}
		if cfg.ConnectTimeout > 0 && cfg.ConnectTimeout < attemptTimeout {
			attemptTimeout = cfg.ConnectTimeout
		}
		attemptCtx, attemptCancel := context.WithTimeout(ctx, attemptTimeout)
		res, err := dialPhantomTLSOnce(attemptCtx, cfg, pq, isResume, sessionID, peerAckBase, peerSackMask, resumeTicket)
		attemptCancel()
		if err == nil {
			return res, nil
		}
		lastErr = err
		var tcpErr *tcpConnectError
		if errors.As(err, &tcpErr) || ctx.Err() != nil {
			break
		}
	}
	return nil, lastErr
}

func dialPhantomTLSOnce(
	ctx context.Context,
	cfg PhantomTLSClientConfig,
	preservePQ bool,
	isResume bool,
	sessionID uint64,
	peerAckBase, peerSackMask uint64,
	resumeTicket []byte,
) (*PhantomTLSHandshakeResult, error) {
	timeout := 2000 * time.Millisecond
	if cfg.ConnectTimeout > 0 && cfg.ConnectTimeout < timeout {
		timeout = cfg.ConnectTimeout
	}
	d := &net.Dialer{Timeout: timeout, Control: cfg.DialControl}
	rawConn, err := d.DialContext(ctx, "tcp", cfg.Address)
	if err != nil {
		return nil, &tcpConnectError{err: err}
	}
	if tc, ok := rawConn.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
		_ = tc.SetKeepAlive(true)
		_ = tc.SetKeepAlivePeriod(15 * time.Second)
		_ = tc.SetReadBuffer(256 * 1024)
		_ = tc.SetWriteBuffer(256 * 1024)
	}

	var succeeded atomic.Bool
	defer func() {
		if !succeeded.Load() {
			_ = rawConn.Close()
		}
	}()

	stopCancel := context.AfterFunc(ctx, func() {
		if !succeeded.Load() {
			_ = rawConn.Close()
		}
	})
	defer stopCancel()

	hsDeadline := time.Now().Add(12 * time.Second)
	if dl, ok := ctx.Deadline(); ok && dl.Before(hsDeadline) {
		hsDeadline = dl
	}
	_ = rawConn.SetDeadline(hsDeadline)

	wireConn := net.Conn(rawConn)
	if cfg.EnableSplit {
		wireConn = &RecordSplitConn{
			Conn:    rawConn,
			sni:     cfg.DonorSNI,
			profile: cfg.DPIProfile,
			active:  true,
		}
	}

	tagConn := &clientPhantomTagConn{
		Conn:       wireConn,
		edgeSecret: cfg.EdgeSecret,
	}

	helloID := utls.HelloChrome_Auto
	if strings.EqualFold(strings.TrimSpace(cfg.UTLSProfile), "firefox") {
		helloID = utls.HelloFirefox_Auto
	}
	tlsCfg := &utls.Config{
		ServerName:         cfg.DonorSNI,
		RootCAs:            cfg.DonorRootCAs,
		InsecureSkipVerify: cfg.InsecureSkipVerify,
		MinVersion:         utls.VersionTLS13,
		MaxVersion:         utls.VersionTLS13,
	}

	var uconn *utls.UConn
	spec, serr := utls.UTLSIdToSpec(helloID)
	if serr == nil {
		sanitizeSpecForAntiDPIWithOptions(&spec, false, false, preservePQ, false)
		uconn = utls.UClient(tagConn, tlsCfg, utls.HelloCustom)
		if aerr := uconn.ApplyPreset(&spec); aerr != nil {
			uconn = utls.UClient(tagConn, tlsCfg, helloID)
		}
	} else {
		uconn = utls.UClient(tagConn, tlsCfg, helloID)
	}

	if err := uconn.BuildHandshakeState(); err != nil {
		return nil, fmt.Errorf("phantomtls build utls state: %w", err)
	}

	var ecdhePriv *ecdh.PrivateKey
	if uconn.HandshakeState.State13.KeyShareKeys != nil {
		ecdhePriv = uconn.HandshakeState.State13.KeyShareKeys.Ecdhe
	}

	var cliRand [32]byte
	copy(cliRand[:], uconn.HandshakeState.Hello.Random)

	var zeroPub [32]byte
	hasStaticPub := cfg.ServerStaticPub != zeroPub
	useV2 := (cfg.ProtoVer >= 2 || os.Getenv("PIXEL_PHANTOM_V2") == "1") && hasStaticPub && ecdhePriv != nil
	var sid [32]byte
	var sharedSS []byte
	if useV2 {
		sid, sharedSS, err = SealPhantomSessionIDV2(cfg.EdgeSecret, cfg.ServerStaticPub, ecdhePriv, cliRand, time.Now())
	} else {
		sid, sharedSS, err = SealPhantomSessionID(cfg.EdgeSecret, cfg.ServerStaticPub, ecdhePriv, cliRand, time.Now())
	}
	if err != nil {
		return nil, err
	}
	tagConn.sharedSS = sharedSS
	tagConn.helloMark = DerivePhantomHelloMark(cfg.EdgeSecret, sharedSS, cliRand, sid)

	uconn.HandshakeState.Hello.SessionId = sid[:]
	if err := uconn.MarshalClientHello(); err != nil {
		return nil, fmt.Errorf("phantomtls marshal clienthello: %w", err)
	}

	if err := uconn.HandshakeContext(ctx); err != nil {
		return nil, fmt.Errorf("phantomtls donor handshake failed: %w", err)
	}
	if !tagConn.sawServerHello {
		return nil, errors.New("phantomtls server did not return TLS 1.3 ServerHello")
	}

	tagConn.handshakeDone = true
	framer := NewPhantomClientAppDataFramer(rawConn)
	c2sMark := DerivePhantomRelayReadyMark(cfg.EdgeSecret, sharedSS, tagConn.srvRandom, "pixel-ptls-c2s-ready-v1")
	s2cMark := DerivePhantomRelayReadyMark(cfg.EdgeSecret, sharedSS, tagConn.srvRandom, "pixel-ptls-s2c-ready-v1")

	initWire, ephPriv, initKey, err := SealPWP5SessionInit(
		cfg.ServerStaticPub,
		cfg.EdgeSecret,
		cfg.UUID,
		cfg.HWID,
		0,
		time.Now(),
	)
	if err != nil {
		return nil, err
	}

	innerPayload := initWire
	if isResume {
		const prefix = 1 + 8 + 8 + 8 + PWP5ResumeTicketWireLen
		innerPayload = make([]byte, prefix+len(initWire))
		innerPayload[0] = 0x01
		binary.BigEndian.PutUint64(innerPayload[1:9], sessionID)
		binary.BigEndian.PutUint64(innerPayload[9:17], peerAckBase)
		binary.BigEndian.PutUint64(innerPayload[17:25], peerSackMask)
		copy(innerPayload[25:25+PWP5ResumeTicketWireLen], resumeTicket)
		copy(innerPayload[prefix:], initWire)
	} else if useV2 {
		innerPayload = make([]byte, 1+len(initWire))
		innerPayload[0] = 0x00
		copy(innerPayload[1:], initWire)
	}

	var c2sHSKey, s2cHSKey [32]byte
	var out []byte
	if useV2 {
		c2sHSKey, s2cHSKey, err = DerivePhantomV2HSKeys(cfg.EdgeSecret, sharedSS, cliRand, tagConn.srvRandom)
		if err != nil {
			return nil, fmt.Errorf("phantomtls v2 derive hs keys: %w", err)
		}
		out, err = sealPhantomV2HSRecord(c2sHSKey, c2sMark, innerPayload)
		if err != nil {
			return nil, fmt.Errorf("phantomtls v2 seal inner SessionInit: %w", err)
		}
	} else {
		out = make([]byte, 8+2+len(innerPayload))
		copy(out[0:8], c2sMark[:])
		binary.BigEndian.PutUint16(out[8:10], uint16(len(innerPayload)))
		copy(out[10:], innerPayload)
	}
	if err := pwp5WriteFull(framer, out); err != nil {
		return nil, fmt.Errorf("phantomtls write inner SessionInit: %w", err)
	}

	if err := SyncToPhantomClientReadyMark(framer, s2cMark); err != nil {
		return nil, fmt.Errorf("phantomtls sync s2c ready mark: %w", err)
	}

	var respWire []byte
	if useV2 {
		respWire, err = openPhantomV2HSRecord(s2cHSKey, s2cMark, framer)
		if err != nil {
			return nil, fmt.Errorf("phantomtls v2 open resp: %w", err)
		}
	} else {
		var respLenBuf [2]byte
		if _, err := io.ReadFull(framer, respLenBuf[:]); err != nil {
			return nil, fmt.Errorf("phantomtls read resp length: %w", err)
		}
		respLen := int(binary.BigEndian.Uint16(respLenBuf[:]))
		if respLen < 60 || respLen > 8192 {
			return nil, fmt.Errorf("phantomtls invalid resp length %d", respLen)
		}
		respWire = make([]byte, respLen)
		if _, err := io.ReadFull(framer, respWire); err != nil {
			return nil, fmt.Errorf("phantomtls read resp wire: %w", err)
		}
	}

	respFields, ikm, salt, err := OpenPWP5SessionResp(ephPriv, initKey, cfg.EdgeSecret, respWire)
	if err != nil {
		return nil, fmt.Errorf("phantomtls decrypt SessionResp: %w", err)
	}
	if respFields.Status != PWP5StatusOK {
		return &PhantomTLSHandshakeResult{
			SessionID:     respFields.SessionID,
			KeyType:       respFields.KeyType,
			Status:        respFields.Status,
			ResumeTicket:  respFields.ResumeTicket,
			PaddingScheme: respFields.PaddingScheme,
			PreservePQ:    preservePQ,
		}, mapPWP5StatusErr("phantomtls auth", respFields.Status)
	}

	rxCipher, txCipher, err := DerivePWP5DirectionalCiphers(ikm, salt, false)
	if err != nil {
		return nil, err
	}

	_ = rawConn.SetDeadline(time.Time{})
	succeeded.Store(true)

	return &PhantomTLSHandshakeResult{
		Carrier:       NewPWP5EncryptedStreamCarrier("phantom-tls", framer, rxCipher, txCipher),
		SessionID:     respFields.SessionID,
		KeyType:       respFields.KeyType,
		Status:        respFields.Status,
		ResumeTicket:  respFields.ResumeTicket,
		PaddingScheme: respFields.PaddingScheme,
		RXCipher:      rxCipher,
		TXCipher:      txCipher,
		PreservePQ:    preservePQ,
	}, nil
}
