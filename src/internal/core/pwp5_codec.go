package core

import (
	"bytes"
	"context"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/chacha20"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/hkdf"
)

const (
	PWP5FrameSyn          byte = 0x01
	PWP5FrameSynAck       byte = 0x02
	PWP5FrameData         byte = 0x03
	PWP5FrameFin          byte = 0x04
	PWP5FrameRst          byte = 0x05
	PWP5FrameWinUpdate    byte = 0x06
	PWP5FrameUDP          byte = 0x07
	PWP5FramePing         byte = 0x08
	PWP5FramePong         byte = 0x09
	PWP5FrameRekey        byte = 0x0A
	PWP5FrameWaste        byte = 0x0B
	PWP5FramePolicyUpdate byte = 0x0C
	PWP5FrameMigrate      byte = 0x0D
	PWP5FrameAckOnly      byte = 0x0E

	PWP5FlagReliable byte = 0x01

	PWP5AddrIPv4   byte = 0x01
	PWP5AddrDomain byte = 0x03
	PWP5AddrIPv6   byte = 0x04

	PWP5FrameHeaderSize     = 34
	PWP5MaxFramePayload     = 10240 // 10 KiB cap guarantees lossless migration onto Hydra-16 sub-12KB chunks
	PWP5MaxFramePad         = 4096
	PWP5MaxRecordPlaintext  = 65535 - 16
	PWP5ProtoVer            = byte(0x50)
	PWP5ResumeTicketWireLen = 12 + 25 + 16 // 53 bytes
	PWP5ResumeTicketTTL     = 6 * time.Hour
	PWP5HandshakeWindowSec  = 90
	PWP5InitialStreamWindow = 512 * 1024
	PWP5WindowUpdateStep    = 128 * 1024
	PWP5MaxStreamRxBuffer   = 2 * PWP5InitialStreamWindow

	PWP5StatusOK              byte = 0x00
	PWP5StatusDeviceLimit     byte = 0x01
	PWP5StatusKeyExpired      byte = 0x02
	PWP5StatusAuthUnavailable byte = 0x03
	PWP5StatusRateLimited     byte = 0x04

	pwp5LabelInit    = "pixel-pwp5-init-v1"
	pwp5LabelResp    = "pixel-pwp5-resp-v1"
	pwp5LabelSession = "pixel-pwp5-session-v1"
	pwp5LabelRekey   = "pixel-pwp5-rekey-v1"
	pwp5LabelHTTP    = "pixel-pwp5-http-v1"
)

var (
	ErrPWP5FrameTruncated     = errors.New("pwp5 frame truncated")
	ErrPWP5PayloadTooLarge    = errors.New("pwp5 payload exceeds 10240-byte carrier migration cap")
	ErrPWP5BadTargetAddr      = errors.New("invalid pwp5 target address")
	ErrPWP5AuthFailed         = errors.New("pwp5 aead authentication failed")
	ErrPWP5HandshakeMalformed = errors.New("pwp5 handshake malformed")
	ErrPWP5HandshakeReplay    = errors.New("pwp5 handshake replay detected")
	ErrPWP5InvalidTicket      = errors.New("pwp5 invalid or expired resume ticket")
	ErrPWP5StreamClosed       = errors.New("pwp5 stream closed")
	ErrPWP5StreamReset        = errors.New("pwp5 stream reset by peer")
)

func pwp5IsReliableType(t byte) bool {
	switch t {
	case PWP5FrameSyn, PWP5FrameSynAck, PWP5FrameData, PWP5FrameFin, PWP5FrameRst, PWP5FrameWinUpdate:
		return true
	default:
		return false
	}
}

// PWP5Frame is a decoded PWP-5 logical session frame (isolated from PWP-3/4 frame IDs).
type PWP5Frame struct {
	Type        byte
	Flags       byte
	StreamID    uint32
	ReliableSeq uint64
	AckBase     uint64
	SackMask    uint64
	Payload     []byte
	PadLen      int
}

func (f PWP5Frame) Marshal() ([]byte, error) {
	if len(f.Payload) > PWP5MaxFramePayload {
		return nil, ErrPWP5PayloadTooLarge
	}
	padLen := f.PadLen
	if padLen < 0 {
		padLen = 0
	}
	if padLen > PWP5MaxFramePad {
		padLen = PWP5MaxFramePad
	}
	flags := f.Flags
	if pwp5IsReliableType(f.Type) {
		flags |= PWP5FlagReliable
	}

	total := PWP5FrameHeaderSize + len(f.Payload) + padLen
	buf := make([]byte, total)
	buf[0] = f.Type
	buf[1] = flags
	binary.BigEndian.PutUint32(buf[2:6], f.StreamID)
	binary.BigEndian.PutUint64(buf[6:14], f.ReliableSeq)
	binary.BigEndian.PutUint64(buf[14:22], f.AckBase)
	binary.BigEndian.PutUint64(buf[22:30], f.SackMask)
	binary.BigEndian.PutUint16(buf[30:32], uint16(len(f.Payload)))
	binary.BigEndian.PutUint16(buf[32:34], uint16(padLen))
	if len(f.Payload) > 0 {
		copy(buf[34:34+len(f.Payload)], f.Payload)
	}
	if padLen > 0 {
		_, _ = rand.Read(buf[34+len(f.Payload):])
	}
	return buf, nil
}

func UnmarshalPWP5Frame(raw []byte) (PWP5Frame, error) {
	var f PWP5Frame
	if len(raw) < PWP5FrameHeaderSize {
		return f, ErrPWP5FrameTruncated
	}
	f.Type = raw[0]
	f.Flags = raw[1]
	f.StreamID = binary.BigEndian.Uint32(raw[2:6])
	f.ReliableSeq = binary.BigEndian.Uint64(raw[6:14])
	f.AckBase = binary.BigEndian.Uint64(raw[14:22])
	f.SackMask = binary.BigEndian.Uint64(raw[22:30])
	pLen := int(binary.BigEndian.Uint16(raw[30:32]))
	padLen := int(binary.BigEndian.Uint16(raw[32:34]))
	if pLen > PWP5MaxFramePayload || padLen > PWP5MaxFramePad || len(raw) != PWP5FrameHeaderSize+pLen+padLen {
		return f, ErrPWP5FrameTruncated
	}
	f.PadLen = padLen
	if pLen > 0 {
		f.Payload = make([]byte, pLen)
		copy(f.Payload, raw[34:34+pLen])
	}
	return f, nil
}

func EncodePWP5TargetAddr(hostPort string, trailing []byte) ([]byte, error) {
	host, portStr, err := net.SplitHostPort(hostPort)
	if err != nil {
		return nil, fmt.Errorf("split host port %q: %w", hostPort, err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return nil, fmt.Errorf("invalid port %q", portStr)
	}
	var hdr []byte
	if ip := net.ParseIP(host); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			hdr = make([]byte, 1+4+2)
			hdr[0] = PWP5AddrIPv4
			copy(hdr[1:5], ip4)
			binary.BigEndian.PutUint16(hdr[5:7], uint16(port))
		} else {
			ip6 := ip.To16()
			hdr = make([]byte, 1+16+2)
			hdr[0] = PWP5AddrIPv6
			copy(hdr[1:17], ip6)
			binary.BigEndian.PutUint16(hdr[17:19], uint16(port))
		}
	} else {
		if len(host) == 0 || len(host) > 255 {
			return nil, ErrPWP5BadTargetAddr
		}
		hdr = make([]byte, 1+1+len(host)+2)
		hdr[0] = PWP5AddrDomain
		hdr[1] = byte(len(host))
		copy(hdr[2:2+len(host)], host)
		binary.BigEndian.PutUint16(hdr[2+len(host):], uint16(port))
	}
	if len(trailing) == 0 {
		return hdr, nil
	}
	out := make([]byte, len(hdr)+len(trailing))
	copy(out, hdr)
	copy(out[len(hdr):], trailing)
	return out, nil
}

func DecodePWP5TargetAddr(payload []byte) (hostPort string, trailing []byte, err error) {
	if len(payload) < 4 {
		return "", nil, ErrPWP5BadTargetAddr
	}
	switch payload[0] {
	case PWP5AddrIPv4:
		if len(payload) < 7 {
			return "", nil, ErrPWP5BadTargetAddr
		}
		ip := net.IP(payload[1:5]).String()
		port := binary.BigEndian.Uint16(payload[5:7])
		if port == 0 {
			return "", nil, ErrPWP5BadTargetAddr
		}
		return net.JoinHostPort(ip, strconv.Itoa(int(port))), payload[7:], nil
	case PWP5AddrIPv6:
		if len(payload) < 19 {
			return "", nil, ErrPWP5BadTargetAddr
		}
		ip := net.IP(payload[1:17]).String()
		port := binary.BigEndian.Uint16(payload[17:19])
		if port == 0 {
			return "", nil, ErrPWP5BadTargetAddr
		}
		return net.JoinHostPort(ip, strconv.Itoa(int(port))), payload[19:], nil
	case PWP5AddrDomain:
		dLen := int(payload[1])
		if dLen <= 0 || len(payload) < 2+dLen+2 {
			return "", nil, ErrPWP5BadTargetAddr
		}
		host := string(payload[2 : 2+dLen])
		port := binary.BigEndian.Uint16(payload[2+dLen : 4+dLen])
		if port == 0 {
			return "", nil, ErrPWP5BadTargetAddr
		}
		return net.JoinHostPort(host, strconv.Itoa(int(port))), payload[4+dLen:], nil
	default:
		return "", nil, ErrPWP5BadTargetAddr
	}
}

// PWP5NonceReplayCache prevents replay of 1-RTT SessionInit handshakes and Hydra-16 handshakes.
type PWP5NonceReplayCache struct {
	mu         sync.Mutex
	entries    map[[32]byte]int64
	maxEntries int
	ttlMillis  int64
}

func NewPWP5NonceReplayCache(maxEntries int, ttl time.Duration) *PWP5NonceReplayCache {
	if maxEntries <= 0 {
		maxEntries = 16384
	}
	if ttl <= 0 {
		ttl = 120 * time.Second
	}
	return &PWP5NonceReplayCache{
		entries:    make(map[[32]byte]int64),
		maxEntries: maxEntries,
		ttlMillis:  ttl.Milliseconds(),
	}
}

func (c *PWP5NonceReplayCache) CheckAndRemember(digest [32]byte, now time.Time) bool {
	if c == nil {
		return true
	}
	if now.IsZero() {
		now = time.Now()
	}
	nowMs := now.UnixMilli()
	cutoff := nowMs - c.ttlMillis

	c.mu.Lock()
	defer c.mu.Unlock()
	if exp, ok := c.entries[digest]; ok && exp > nowMs {
		return false
	}
	if len(c.entries) >= c.maxEntries {
		for k, exp := range c.entries {
			if exp <= nowMs || exp <= cutoff {
				delete(c.entries, k)
			}
		}
		if len(c.entries) >= c.maxEntries {
			for k := range c.entries {
				delete(c.entries, k)
				break
			}
		}
	}
	c.entries[digest] = nowMs + c.ttlMillis
	return true
}

// PWP5SessionCipher provides directional, ordered ChaCha20-Poly1305 AEAD + 2B length masking.
type PWP5SessionCipher struct {
	mu              sync.Mutex
	key             [32]byte
	maskKey         [16]byte
	aead            cipher.AEAD
	epoch           uint32
	seq             uint64
	bytesInEpoch    uint64
	rekeyFrameLimit uint64
	rekeyByteLimit  uint64
}

func NewPWP5SessionCipher(key, maskKey []byte) (*PWP5SessionCipher, error) {
	if len(key) != 32 || len(maskKey) != 16 {
		return nil, errors.New("pwp5 invalid session cipher key sizes")
	}
	aead, err := chacha20poly1305.New(key)
	if err != nil {
		return nil, err
	}
	c := &PWP5SessionCipher{
		aead:            aead,
		rekeyFrameLimit: uint64(1 << 28),
		rekeyByteLimit:  uint64(4) * 1024 * 1024 * 1024,
	}
	copy(c.key[:], key)
	copy(c.maskKey[:], maskKey)
	return c, nil
}

func DerivePWP5DirectionalCiphers(ikm, salt []byte, isServer bool) (rx, tx *PWP5SessionCipher, err error) {
	var mat [96]byte
	r := hkdf.New(sha256.New, ikm, salt, []byte(pwp5LabelSession))
	if _, err := io.ReadFull(r, mat[:]); err != nil {
		return nil, nil, err
	}
	c2s, err := NewPWP5SessionCipher(mat[0:32], mat[64:80])
	if err != nil {
		return nil, nil, err
	}
	s2c, err := NewPWP5SessionCipher(mat[32:64], mat[80:96])
	if err != nil {
		return nil, nil, err
	}
	if isServer {
		return c2s, s2c, nil
	}
	return s2c, c2s, nil
}

func pwp5NonceAndMask(maskKey [16]byte, epoch uint32, seq uint64) (nonce [12]byte, mask uint16) {
	binary.BigEndian.PutUint32(nonce[0:4], epoch)
	binary.BigEndian.PutUint64(nonce[4:12], seq)
	var buf [28]byte
	copy(buf[0:16], maskKey[:])
	copy(buf[16:28], nonce[:])
	sum := sha256.Sum256(buf[:])
	return nonce, binary.BigEndian.Uint16(sum[0:2])
}

func (c *PWP5SessionCipher) NeedsRekey() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.seq >= c.rekeyFrameLimit || c.bytesInEpoch >= c.rekeyByteLimit
}

func (c *PWP5SessionCipher) Rekey(salt32 []byte) error {
	if len(salt32) != 32 {
		return errors.New("pwp5 rekey salt must be 32 bytes")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.epoch == ^uint32(0) {
		return errors.New("pwp5 epoch exhausted")
	}
	var mat [48]byte
	r := hkdf.New(sha256.New, c.key[:], salt32, []byte(pwp5LabelRekey))
	if _, err := io.ReadFull(r, mat[:]); err != nil {
		return err
	}
	aead, err := chacha20poly1305.New(mat[0:32])
	if err != nil {
		return err
	}
	copy(c.key[:], mat[0:32])
	copy(c.maskKey[:], mat[32:48])
	c.aead = aead
	c.epoch++
	c.seq = 0
	c.bytesInEpoch = 0
	return nil
}

func (c *PWP5SessionCipher) SealRecord(plain []byte) ([]byte, error) {
	if len(plain) > PWP5MaxRecordPlaintext {
		return nil, ErrPWP5PayloadTooLarge
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.seq == ^uint64(0) {
		return nil, errors.New("pwp5 nonce exhausted")
	}
	nonce, mask := pwp5NonceAndMask(c.maskKey, c.epoch, c.seq)
	ctLen := len(plain) + chacha20poly1305.Overhead
	var maskedHdr [2]byte
	binary.BigEndian.PutUint16(maskedHdr[:], uint16(ctLen)^mask)

	out := make([]byte, 2+ctLen)
	copy(out[0:2], maskedHdr[:])
	c.aead.Seal(out[2:2], nonce[:], plain, maskedHdr[:])
	c.seq++
	c.bytesInEpoch += uint64(len(plain))
	return out, nil
}

func (c *PWP5SessionCipher) UnmaskNextLength(maskedHdr [2]byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.seq == ^uint64(0) {
		return 0, errors.New("pwp5 nonce exhausted")
	}
	_, mask := pwp5NonceAndMask(c.maskKey, c.epoch, c.seq)
	n := int(binary.BigEndian.Uint16(maskedHdr[:]) ^ mask)
	if n < chacha20poly1305.Overhead || n > 65535 {
		return 0, ErrPWP5AuthFailed
	}
	return n, nil
}

func (c *PWP5SessionCipher) OpenRecord(maskedHdr [2]byte, ciphertext []byte) ([]byte, error) {
	if len(ciphertext) < chacha20poly1305.Overhead {
		return nil, ErrPWP5AuthFailed
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	nonce, mask := pwp5NonceAndMask(c.maskKey, c.epoch, c.seq)
	expectedLen := int(binary.BigEndian.Uint16(maskedHdr[:]) ^ mask)
	if expectedLen != len(ciphertext) {
		return nil, ErrPWP5AuthFailed
	}
	plain, err := c.aead.Open(nil, nonce[:], ciphertext, maskedHdr[:])
	if err != nil {
		return nil, ErrPWP5AuthFailed
	}
	c.seq++
	c.bytesInEpoch += uint64(len(plain))
	return plain, nil
}

// PWP5HTTPCodecKeys holds derived symmetric keys for a Hydra-16 HTTP carrier channel.
type PWP5HTTPCodecKeys struct {
	ChannelID        [16]byte
	ChannelCookieKey [32]byte
	C2SHeaderMaskKey [32]byte
	S2CHeaderMaskKey [32]byte
	C2SDataKey       [32]byte
	S2CDataKey       [32]byte
}

func DerivePWP5HTTPKeys(ikm, salt []byte) (PWP5HTTPCodecKeys, error) {
	var out PWP5HTTPCodecKeys
	var mat [176]byte
	r := hkdf.New(sha256.New, ikm, salt, []byte(pwp5LabelHTTP))
	if _, err := io.ReadFull(r, mat[:]); err != nil {
		return out, err
	}
	copy(out.ChannelID[:], mat[0:16])
	copy(out.ChannelCookieKey[:], mat[16:48])
	copy(out.C2SHeaderMaskKey[:], mat[48:80])
	copy(out.S2CHeaderMaskKey[:], mat[80:112])
	copy(out.C2SDataKey[:], mat[112:144])
	copy(out.S2CDataKey[:], mat[144:176])
	return out, nil
}

// SealPWP5HTTPBody encodes 0..N complete PWP-5 wire frames into a non-circular per-request ChaCha20-masked body:
// For each frame: [MaskedHdr(10B = ctLen(2B) | Salt4 | PktSeq4)] [AEAD(Nonce=0000|Salt4|PktSeq4, AD=PlainHdr10)].
// Mask stream = ChaCha20(headerMaskKey, reqCookieNonce12) so length is always decoded BEFORE sampling ciphertext.
func SealPWP5HTTPBody(
	headerMaskKey [32]byte,
	txKey [32]byte,
	reqCookieNonce [12]byte,
	txSeq *atomic.Uint64,
	frames [][]byte,
	maxWireBytes int,
) (body []byte, count int, err error) {
	aead, err := chacha20poly1305.New(txKey[:])
	if err != nil {
		return nil, 0, err
	}
	maskStream, err := chacha20.NewUnauthenticatedCipher(headerMaskKey[:], reqCookieNonce[:])
	if err != nil {
		return nil, 0, err
	}
	var out bytes.Buffer
	for _, plainFrame := range frames {
		recWireLen := 10 + len(plainFrame) + chacha20poly1305.Overhead
		if maxWireBytes > 0 && count > 0 && out.Len()+recWireLen > maxWireBytes {
			break
		}
		if len(plainFrame) > 65535-chacha20poly1305.Overhead {
			return nil, 0, ErrPWP5PayloadTooLarge
		}
		var salt4 [4]byte
		_, _ = rand.Read(salt4[:])
		seq32 := uint32(txSeq.Add(1))
		var explicitNonce8 [8]byte
		copy(explicitNonce8[0:4], salt4[:])
		binary.BigEndian.PutUint32(explicitNonce8[4:8], seq32)

		var aeadNonce [12]byte
		copy(aeadNonce[4:12], explicitNonce8[:])

		ctLen := uint16(len(plainFrame) + chacha20poly1305.Overhead)
		var plainHdr [10]byte
		binary.BigEndian.PutUint16(plainHdr[0:2], ctLen)
		copy(plainHdr[2:10], explicitNonce8[:])

		ct := aead.Seal(nil, aeadNonce[:], plainFrame, plainHdr[:])
		var maskedHdr [10]byte
		maskStream.XORKeyStream(maskedHdr[:], plainHdr[:])

		out.Write(maskedHdr[:])
		out.Write(ct)
		count++
	}
	return out.Bytes(), count, nil
}

// OpenPWP5HTTPBody decodes and authenticates every complete PWP-5 frame in a Hydra-16 HTTP body.
func OpenPWP5HTTPBody(
	headerMaskKey [32]byte,
	rxKey [32]byte,
	reqCookieNonce [12]byte,
	body []byte,
) ([][]byte, error) {
	if len(body) == 0 {
		return nil, nil
	}
	aead, err := chacha20poly1305.New(rxKey[:])
	if err != nil {
		return nil, err
	}
	maskStream, err := chacha20.NewUnauthenticatedCipher(headerMaskKey[:], reqCookieNonce[:])
	if err != nil {
		return nil, err
	}
	var frames [][]byte
	pos := 0
	for pos < len(body) {
		if pos+10 > len(body) {
			return nil, ErrPWP5AuthFailed
		}
		var plainHdr [10]byte
		maskStream.XORKeyStream(plainHdr[:], body[pos:pos+10])
		pos += 10

		ctLen := int(binary.BigEndian.Uint16(plainHdr[0:2]))
		if ctLen < chacha20poly1305.Overhead || pos+ctLen > len(body) {
			return nil, ErrPWP5AuthFailed
		}
		var aeadNonce [12]byte
		copy(aeadNonce[4:12], plainHdr[2:10])
		plain, err := aead.Open(nil, aeadNonce[:], body[pos:pos+ctLen], plainHdr[:])
		if err != nil {
			return nil, ErrPWP5AuthFailed
		}
		pos += ctLen
		frames = append(frames, plain)
	}
	return frames, nil
}

// PWP5SessionInitFields holds decrypted client credentials from 1-RTT SessionInit.
type PWP5SessionInitFields struct {
	ProtoVer      byte
	Flags         byte
	UUID          string
	HWID          string
	ClientEphPub  [32]byte
	TimestampUnix int64
}

// PWP5SessionRespFields holds decrypted server parameters from 1-RTT SessionResp.
type PWP5SessionRespFields struct {
	Status        byte
	KeyType       string
	SessionID     uint64
	ResumeTicket  [PWP5ResumeTicketWireLen]byte
	PaddingScheme string
	ServerEphPub  [32]byte
}

func pwp5DeriveInitKeyAndNonce(sharedSS []byte, edgeSecret string, clientEphPub [32]byte, tsBytes [8]byte) ([32]byte, [12]byte, [16]byte) {
	var ikm bytes.Buffer
	if len(sharedSS) > 0 {
		ikm.Write(sharedSS)
	}
	ikm.WriteString(edgeSecret)

	var salt [40]byte
	copy(salt[0:32], clientEphPub[:])
	copy(salt[32:40], tsBytes[:])

	var mat [60]byte // key(32) + nonce(12) + binder(16)
	r := hkdf.New(sha256.New, ikm.Bytes(), salt[:], []byte(pwp5LabelInit))
	_, _ = io.ReadFull(r, mat[:])

	var key [32]byte
	var nonce [12]byte
	var binder [16]byte
	copy(key[:], mat[0:32])
	copy(nonce[:], mat[32:44])
	copy(binder[:], mat[44:60])
	return key, nonce, binder
}

// SealPWP5SessionInit builds the client 1-RTT SessionInit message:
// [ClientEphX25519(32B) | Timestamp8 | Binder16 | AEAD(InitKey, InitNonce, ProtoVer|Flags|UUIDLen|UUID|HWIDLen|HWID, AD=Header56)].
// If serverStaticPub is zero, sharedSS is empty and EdgeSecret seals msg1 while ServerEphX25519 provides Forward Secrecy.
func SealPWP5SessionInit(
	serverStaticPub [32]byte,
	edgeSecret string,
	uuid string,
	hwid string,
	flags byte,
	now time.Time,
) (wire []byte, clientEphPriv *ecdh.PrivateKey, initKey [32]byte, err error) {
	if now.IsZero() {
		now = time.Now()
	}
	if len(uuid) > 64 {
		uuid = uuid[:64]
	}
	if len(hwid) > 64 {
		hwid = hwid[:64]
	}
	curve := ecdh.X25519()
	clientEphPriv, err = curve.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, initKey, err
	}
	var clientPub [32]byte
	copy(clientPub[:], clientEphPriv.PublicKey().Bytes())

	var sharedSS []byte
	var zeroPub [32]byte
	if serverStaticPub != zeroPub {
		srvPub, err := curve.NewPublicKey(serverStaticPub[:])
		if err != nil {
			return nil, nil, initKey, err
		}
		sharedSS, err = clientEphPriv.ECDH(srvPub)
		if err != nil {
			return nil, nil, initKey, err
		}
	}

	var tsBytes [8]byte
	binary.BigEndian.PutUint64(tsBytes[:], uint64(now.Unix()))
	key, nonce, expectedBinder := pwp5DeriveInitKeyAndNonce(sharedSS, edgeSecret, clientPub, tsBytes)

	hdr := make([]byte, 56)
	copy(hdr[0:32], clientPub[:])
	copy(hdr[32:40], tsBytes[:])
	copy(hdr[40:56], expectedBinder[:])

	plain := make([]byte, 4+len(uuid)+len(hwid))
	plain[0] = PWP5ProtoVer
	plain[1] = flags
	plain[2] = byte(len(uuid))
	copy(plain[3:3+len(uuid)], uuid)
	plain[3+len(uuid)] = byte(len(hwid))
	copy(plain[4+len(uuid):], hwid)

	aead, err := chacha20poly1305.New(key[:])
	if err != nil {
		return nil, nil, initKey, err
	}
	ct := aead.Seal(nil, nonce[:], plain, hdr)
	wire = make([]byte, 56+len(ct))
	copy(wire[0:56], hdr)
	copy(wire[56:], ct)
	return wire, clientEphPriv, key, nil
}

// OpenPWP5SessionInit verifies and decrypts client 1-RTT SessionInit on the server.
// Tries each candidate edgeSecret in order (supporting primary + legacy EdgeSecret rollover).
func OpenPWP5SessionInit(
	serverStaticPriv *ecdh.PrivateKey,
	edgeSecrets []string,
	replay *PWP5NonceReplayCache,
	wire []byte,
	now time.Time,
) (fields PWP5SessionInitFields, clientEphPub *ecdh.PublicKey, initKey [32]byte, matchedSecret string, err error) {
	if now.IsZero() {
		now = time.Now()
	}
	if len(wire) < 56+4+chacha20poly1305.Overhead {
		return fields, nil, initKey, "", ErrPWP5HandshakeMalformed
	}
	var clientPubBytes [32]byte
	copy(clientPubBytes[:], wire[0:32])
	clientEphPub, err = ecdh.X25519().NewPublicKey(clientPubBytes[:])
	if err != nil {
		return fields, nil, initKey, "", ErrPWP5HandshakeMalformed
	}
	var tsBytes [8]byte
	copy(tsBytes[:], wire[32:40])
	tsUnix := int64(binary.BigEndian.Uint64(tsBytes[:]))
	diff := now.Unix() - tsUnix
	if diff < 0 {
		diff = -diff
	}
	if diff > PWP5HandshakeWindowSec {
		return fields, nil, initKey, "", ErrPWP5HandshakeMalformed
	}

	var sharedSS []byte
	if serverStaticPriv != nil {
		sharedSS, err = serverStaticPriv.ECDH(clientEphPub)
		if err != nil {
			return fields, nil, initKey, "", ErrPWP5HandshakeMalformed
		}
	}

	var gotBinder [16]byte
	copy(gotBinder[:], wire[40:56])

	ssCandidates := [][]byte{sharedSS}
	if len(sharedSS) > 0 {
		ssCandidates = append(ssCandidates, nil)
	}

	for _, sec := range edgeSecrets {
		if sec == "" {
			continue
		}
		for _, ss := range ssCandidates {
			key, nonce, expBinder := pwp5DeriveInitKeyAndNonce(ss, sec, clientPubBytes, tsBytes)
			if !hmac.Equal(gotBinder[:], expBinder[:]) {
				continue
			}
			aead, aErr := chacha20poly1305.New(key[:])
			if aErr != nil {
				continue
			}
			plain, oErr := aead.Open(nil, nonce[:], wire[56:], wire[0:56])
			if oErr != nil || len(plain) < 4 {
				continue
			}
			uLen := int(plain[2])
			if 4+uLen > len(plain) {
				continue
			}
			hLen := int(plain[3+uLen])
			if 4+uLen+hLen != len(plain) {
				continue
			}
			digest := sha256.Sum256(wire[0:56])
			if !replay.CheckAndRemember(digest, now) {
				return fields, nil, initKey, "", ErrPWP5HandshakeReplay
			}
			fields = PWP5SessionInitFields{
				ProtoVer:      plain[0],
				Flags:         plain[1],
				UUID:          string(plain[3 : 3+uLen]),
				HWID:          string(plain[4+uLen:]),
				ClientEphPub:  clientPubBytes,
				TimestampUnix: tsUnix,
			}
			return fields, clientEphPub, key, sec, nil
		}
	}
	return fields, nil, initKey, "", ErrPWP5AuthFailed
}

// SealPWP5SessionResp builds ServerEphX25519(32B) + encrypted SessionResp and returns the Forward-Secret IKM+Salt.
func SealPWP5SessionResp(
	clientEphPub *ecdh.PublicKey,
	initKey [32]byte,
	edgeSecret string,
	resp PWP5SessionRespFields,
) (wire []byte, sessionIKM []byte, sessionSalt []byte, err error) {
	srvEph, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, nil, err
	}
	ephSS, err := srvEph.ECDH(clientEphPub)
	if err != nil {
		return nil, nil, nil, err
	}
	var srvPub [32]byte
	copy(srvPub[:], srvEph.PublicKey().Bytes())

	var mat [44]byte
	var saltBuf [64]byte
	copy(saltBuf[0:32], clientEphPub.Bytes())
	copy(saltBuf[32:64], srvPub[:])
	r := hkdf.New(sha256.New, append(append([]byte{}, ephSS...), initKey[:]...), saltBuf[:], []byte(pwp5LabelResp))
	_, _ = io.ReadFull(r, mat[:])

	kt := resp.KeyType
	if len(kt) > 32 {
		kt = kt[:32]
	}
	padBytes := []byte(resp.PaddingScheme)
	if len(padBytes) > 4096 {
		padBytes = padBytes[:4096]
	}
	plain := make([]byte, 1+1+len(kt)+8+PWP5ResumeTicketWireLen+2+len(padBytes))
	pos := 0
	plain[pos] = resp.Status
	pos++
	plain[pos] = byte(len(kt))
	pos++
	copy(plain[pos:pos+len(kt)], kt)
	pos += len(kt)
	binary.BigEndian.PutUint64(plain[pos:pos+8], resp.SessionID)
	pos += 8
	copy(plain[pos:pos+PWP5ResumeTicketWireLen], resp.ResumeTicket[:])
	pos += PWP5ResumeTicketWireLen
	binary.BigEndian.PutUint16(plain[pos:pos+2], uint16(len(padBytes)))
	pos += 2
	copy(plain[pos:], padBytes)

	aead, err := chacha20poly1305.New(mat[0:32])
	if err != nil {
		return nil, nil, nil, err
	}
	ct := aead.Seal(nil, mat[32:44], plain, srvPub[:])
	wire = make([]byte, 32+len(ct))
	copy(wire[0:32], srvPub[:])
	copy(wire[32:], ct)

	var ikmBuf bytes.Buffer
	ikmBuf.Write(ephSS)
	ikmBuf.Write(initKey[:])
	ikmBuf.WriteString(edgeSecret)
	return wire, ikmBuf.Bytes(), saltBuf[:], nil
}

// OpenPWP5SessionResp verifies and decrypts SessionResp on the client and derives Forward-Secret IKM+Salt.
func OpenPWP5SessionResp(
	clientEphPriv *ecdh.PrivateKey,
	initKey [32]byte,
	edgeSecret string,
	wire []byte,
) (resp PWP5SessionRespFields, sessionIKM []byte, sessionSalt []byte, err error) {
	if len(wire) < 32+1+1+8+PWP5ResumeTicketWireLen+2+chacha20poly1305.Overhead {
		return resp, nil, nil, ErrPWP5HandshakeMalformed
	}
	var srvPubBytes [32]byte
	copy(srvPubBytes[:], wire[0:32])
	srvPub, err := ecdh.X25519().NewPublicKey(srvPubBytes[:])
	if err != nil {
		return resp, nil, nil, ErrPWP5HandshakeMalformed
	}
	ephSS, err := clientEphPriv.ECDH(srvPub)
	if err != nil {
		return resp, nil, nil, ErrPWP5HandshakeMalformed
	}

	var saltBuf [64]byte
	copy(saltBuf[0:32], clientEphPriv.PublicKey().Bytes())
	copy(saltBuf[32:64], srvPubBytes[:])
	var mat [44]byte
	r := hkdf.New(sha256.New, append(append([]byte{}, ephSS...), initKey[:]...), saltBuf[:], []byte(pwp5LabelResp))
	_, _ = io.ReadFull(r, mat[:])

	aead, err := chacha20poly1305.New(mat[0:32])
	if err != nil {
		return resp, nil, nil, err
	}
	plain, err := aead.Open(nil, mat[32:44], wire[32:], srvPubBytes[:])
	if err != nil || len(plain) < 1+1+8+PWP5ResumeTicketWireLen+2 {
		return resp, nil, nil, ErrPWP5AuthFailed
	}

	pos := 0
	resp.Status = plain[pos]
	pos++
	ktLen := int(plain[pos])
	pos++
	if pos+ktLen+8+PWP5ResumeTicketWireLen+2 > len(plain) {
		return resp, nil, nil, ErrPWP5HandshakeMalformed
	}
	resp.KeyType = string(plain[pos : pos+ktLen])
	pos += ktLen
	resp.SessionID = binary.BigEndian.Uint64(plain[pos : pos+8])
	pos += 8
	copy(resp.ResumeTicket[:], plain[pos:pos+PWP5ResumeTicketWireLen])
	pos += PWP5ResumeTicketWireLen
	padLen := int(binary.BigEndian.Uint16(plain[pos : pos+2]))
	pos += 2
	if pos+padLen != len(plain) {
		return resp, nil, nil, ErrPWP5HandshakeMalformed
	}
	resp.PaddingScheme = string(plain[pos:])
	resp.ServerEphPub = srvPubBytes

	var ikmBuf bytes.Buffer
	ikmBuf.Write(ephSS)
	ikmBuf.Write(initKey[:])
	ikmBuf.WriteString(edgeSecret)
	return resp, ikmBuf.Bytes(), saltBuf[:], nil
}

// IssuePWP5ResumeTicket seals [SessionID(8) | HWIDHash(8) | Tier(1) | ExpUnix(8)] -> 53B wire ticket.
func IssuePWP5ResumeTicket(ticketKey [32]byte, sessionID uint64, hwid string, tierByte byte, now time.Time) ([PWP5ResumeTicketWireLen]byte, error) {
	var out [PWP5ResumeTicketWireLen]byte
	if now.IsZero() {
		now = time.Now()
	}
	aead, err := chacha20poly1305.New(ticketKey[:])
	if err != nil {
		return out, err
	}
	var nonce [12]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return out, err
	}
	hwidSum := sha256.Sum256([]byte(hwid))
	var plain [25]byte
	binary.BigEndian.PutUint64(plain[0:8], sessionID)
	copy(plain[8:16], hwidSum[0:8])
	plain[16] = tierByte
	binary.BigEndian.PutUint64(plain[17:25], uint64(now.Add(PWP5ResumeTicketTTL).Unix()))

	ct := aead.Seal(nil, nonce[:], plain[:], nil)
	copy(out[0:12], nonce[:])
	copy(out[12:], ct)
	return out, nil
}

func OpenPWP5ResumeTicket(ticketKey [32]byte, wire []byte, now time.Time) (sessionID uint64, hwidHash [8]byte, tierByte byte, err error) {
	if now.IsZero() {
		now = time.Now()
	}
	if len(wire) != PWP5ResumeTicketWireLen {
		return 0, hwidHash, 0, ErrPWP5InvalidTicket
	}
	aead, err := chacha20poly1305.New(ticketKey[:])
	if err != nil {
		return 0, hwidHash, 0, err
	}
	plain, err := aead.Open(nil, wire[0:12], wire[12:], nil)
	if err != nil || len(plain) != 25 {
		return 0, hwidHash, 0, ErrPWP5InvalidTicket
	}
	sessionID = binary.BigEndian.Uint64(plain[0:8])
	copy(hwidHash[:], plain[8:16])
	tierByte = plain[16]
	exp := int64(binary.BigEndian.Uint64(plain[17:25]))
	if now.Unix() > exp {
		return 0, hwidHash, 0, ErrPWP5InvalidTicket
	}
	return sessionID, hwidHash, tierByte, nil
}

// PWP5Carrier abstracts any Layer-1 transport (Phantom-TLS, Hydra-16, RU Reverse-Bridge).
type PWP5Carrier interface {
	SendFrameRecord(ctx context.Context, plainFrame []byte) error
	RecvFrameRecord(ctx context.Context) ([]byte, error)
	IsReliableStream() bool
	Name() string
	Close() error
}

// PWP5EncryptedStreamCarrier wraps any ordered byte stream + PWP5SessionCiphers into a PWP5Carrier.
type PWP5EncryptedStreamCarrier struct {
	name   string
	rwc    io.ReadWriteCloser
	rx     *PWP5SessionCipher
	tx     *PWP5SessionCipher
	writeM sync.Mutex
	readM  sync.Mutex
}

func NewPWP5EncryptedStreamCarrier(name string, rwc io.ReadWriteCloser, rx, tx *PWP5SessionCipher) *PWP5EncryptedStreamCarrier {
	return &PWP5EncryptedStreamCarrier{
		name: name,
		rwc:  rwc,
		rx:   rx,
		tx:   tx,
	}
}

func (c *PWP5EncryptedStreamCarrier) Name() string           { return c.name }
func (c *PWP5EncryptedStreamCarrier) IsReliableStream() bool { return true }
func (c *PWP5EncryptedStreamCarrier) Close() error           { return c.rwc.Close() }

func pwp5WriteFull(w io.Writer, b []byte) error {
	for len(b) > 0 {
		n, err := w.Write(b)
		if n > 0 {
			b = b[n:]
		}
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
	}
	return nil
}

func (c *PWP5EncryptedStreamCarrier) SendFrameRecord(_ context.Context, plainFrame []byte) error {
	c.writeM.Lock()
	defer c.writeM.Unlock()

	if c.tx.NeedsRekey() {
		var salt [32]byte
		if _, err := rand.Read(salt[:]); err == nil {
			rekeyWire, mErr := (PWP5Frame{Type: PWP5FrameRekey, Payload: salt[:]}).Marshal()
			if mErr == nil {
				rec, sErr := c.tx.SealRecord(rekeyWire)
				if sErr == nil {
					if err := pwp5WriteFull(c.rwc, rec); err != nil {
						return err
					}
					if err := c.tx.Rekey(salt[:]); err != nil {
						return err
					}
				}
			}
		}
	}

	rec, err := c.tx.SealRecord(plainFrame)
	if err != nil {
		return err
	}
	return pwp5WriteFull(c.rwc, rec)
}

func (c *PWP5EncryptedStreamCarrier) RecvFrameRecord(_ context.Context) ([]byte, error) {
	c.readM.Lock()
	defer c.readM.Unlock()

	for {
		var hdr [2]byte
		if _, err := io.ReadFull(c.rwc, hdr[:]); err != nil {
			return nil, err
		}
		bodyLen, err := c.rx.UnmaskNextLength(hdr)
		if err != nil {
			return nil, err
		}
		body := make([]byte, bodyLen)
		if _, err := io.ReadFull(c.rwc, body); err != nil {
			return nil, err
		}
		plain, err := c.rx.OpenRecord(hdr, body)
		if err != nil {
			return nil, err
		}
		if len(plain) >= PWP5FrameHeaderSize && plain[0] == PWP5FrameRekey {
			f, uErr := UnmarshalPWP5Frame(plain)
			if uErr != nil || len(f.Payload) < 32 {
				return nil, errors.New("pwp5 malformed rekey frame")
			}
			if err := c.rx.Rekey(f.Payload[:32]); err != nil {
				return nil, err
			}
			continue
		}
		return plain, nil
	}
}
