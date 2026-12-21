package core

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"pixeltunnel-v4/internal/pac"
)

func genTestCert(t *testing.T, tmpl *x509.Certificate, parent *x509.Certificate, parentKey *ecdsa.PrivateKey) (tls.Certificate, *x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen key: %v", err)
	}
	if parent == nil {
		parent = tmpl
		parentKey = key
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, &key.PublicKey, parentKey)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse cert: %v", err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: parsed}, parsed, key
}

func startLocalTLSServer(t *testing.T, chain tls.Certificate) string {
	t.Helper()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{chain},
		MinVersion:   tls.VersionTLS13,
	})
	if err != nil {
		t.Fatalf("tls.Listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				if tc, ok := conn.(*tls.Conn); ok {
					_ = tc.Handshake()
				}
			}(c)
		}
	}()
	return ln.Addr().String()
}

func TestCLI01_TLSPinning_RejectsSelfSignedPlusPastedIntermediateAndAcceptsDecoyExpectedSNI(t *testing.T) {
	now := time.Now()
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Test CA"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	_, caCert, caKey := genTestCert(t, caTmpl, nil, nil)

	interTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: "Pinned Intermediate"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	interTLS, interCert, interKey := genTestCert(t, interTmpl, caCert, caKey)

	goodLeafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(3),
		Subject:      pkix.Name{CommonName: "ai.pixelstore.space"},
		DNSNames:     []string{"ai.pixelstore.space"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(time.Hour),
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	goodLeafTLS, _, _ := genTestCert(t, goodLeafTmpl, interCert, interKey)

	evilLeafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(4),
		Subject:      pkix.Name{CommonName: "ai.pixelstore.space"},
		DNSNames:     []string{"ai.pixelstore.space"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(time.Hour),
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	evilLeafTLS, _, _ := genTestCert(t, evilLeafTmpl, nil, nil)
	// Attacker pastes legitimate pinned intermediate at rawCerts[1].
	evilChain := tls.Certificate{
		Certificate: [][]byte{evilLeafTLS.Certificate[0], interTLS.Certificate[0]},
		PrivateKey:  evilLeafTLS.PrivateKey,
	}
	evilAddr := startLocalTLSServer(t, evilChain)

	pool := x509.NewCertPool()
	pool.AddCert(caCert)
	interPin := HashSPKISHA256(interCert)

	// Normal dial MUST reject [selfSignedLeaf, pastedPinnedIntermediate].
	if res, err := DialUTLS(context.Background(), UTLSDialOptions{
		Address:    evilAddr,
		SNI:        "ai.pixelstore.space",
		Pins:       []string{interPin},
		RequirePin: true,
		RootCAs:    pool,
	}); err == nil {
		_ = res.Conn.Close()
		t.Fatal("CLI-01: expected normal dial to reject [selfSigned, pastedPinnedIntermediate]")
	}

	// MaskedDecoySNI MUST reject [selfSignedLeaf, pastedPinnedIntermediate].
	if res, err := DialUTLS(context.Background(), UTLSDialOptions{
		Address:            evilAddr,
		SNI:                "dl.google.com",
		ExpectedServerName: "ai.pixelstore.space",
		MaskedDecoySNI:     true,
		Pins:               []string{interPin},
		RequirePin:         true,
		RootCAs:            pool,
	}); err == nil {
		_ = res.Conn.Close()
		t.Fatal("CLI-01: expected MaskedDecoySNI dial to reject [selfSigned, pastedPinnedIntermediate]")
	}

	// MaskedDecoySNI MUST accept valid CA-signed chain matching ExpectedServerName and pinned intermediate.
	goodChain := tls.Certificate{
		Certificate: [][]byte{goodLeafTLS.Certificate[0], interTLS.Certificate[0]},
		PrivateKey:  goodLeafTLS.PrivateKey,
	}
	goodAddr := startLocalTLSServer(t, goodChain)
	res, err := DialUTLS(context.Background(), UTLSDialOptions{
		Address:            goodAddr,
		SNI:                "dl.google.com",
		ExpectedServerName: "ai.pixelstore.space",
		MaskedDecoySNI:     true,
		Pins:               []string{interPin},
		RequirePin:         true,
		RootCAs:            pool,
	})
	if err != nil {
		t.Fatalf("CLI-01: expected valid MaskedDecoySNI CA-pinned ExpectedServerName accept, got: %v", err)
	}
	_ = res.Conn.Close()
	if !res.PinMatched {
		t.Fatal("CLI-01: expected PinMatched=true on verified pinned intermediate")
	}

	// Expired pinned leaf MUST be rejected.
	expTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(5),
		Subject:      pkix.Name{CommonName: "ai.pixelstore.space"},
		DNSNames:     []string{"ai.pixelstore.space"},
		NotBefore:    now.Add(-2 * time.Hour),
		NotAfter:     now.Add(-time.Hour),
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	expTLS, expCert, _ := genTestCert(t, expTmpl, nil, nil)
	expAddr := startLocalTLSServer(t, expTLS)
	if res, err := DialUTLS(context.Background(), UTLSDialOptions{
		Address:        expAddr,
		SNI:            "dl.google.com",
		MaskedDecoySNI: true,
		Pins:           []string{HashSPKISHA256(expCert)},
		RequirePin:     true,
		RootCAs:        pool,
	}); err == nil {
		_ = res.Conn.Close()
		t.Fatal("CLI-01: expected expired pinned leaf to be rejected")
	}
}

func TestCLI02_CLI03_PhantomTLSV2_SessionIDUniformityAndHSRecordRoundtrip(t *testing.T) {
	srvPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("gen srv key: %v", err)
	}
	var srvPub [32]byte
	copy(srvPub[:], srvPriv.PublicKey().Bytes())
	secret := "test-edge-secret-v2"

	seenByte0 := make(map[byte]struct{})
	for i := 0; i < 64; i++ {
		cliPriv, _ := ecdh.X25519().GenerateKey(rand.Reader)
		var cliRand [32]byte
		_, _ = rand.Read(cliRand[:])
		sid, ss, err := SealPhantomSessionIDV2(secret, srvPub, cliPriv, cliRand, time.Now())
		if err != nil {
			t.Fatalf("SealPhantomSessionIDV2: %v", err)
		}
		seenByte0[sid[0]] = struct{}{}

		// Server unmask check WITHOUT sharedSS.
		macMask := hmac.New(sha256.New, []byte(secret))
		macMask.Write([]byte("ptls-v2-mask"))
		macMask.Write(cliRand[:])
		macMask.Write(sid[16:32])
		mask := macMask.Sum(nil)
		var plain [16]byte
		for j := 0; j < 16; j++ {
			plain[j] = sid[j] ^ mask[j]
		}
		if plain[0] != PWP5ProtoVerV2 {
			t.Fatalf("expected unmasked plain[0]=0x52, got 0x%02x", plain[0])
		}
		macTag := hmac.New(sha256.New, []byte(secret))
		macTag.Write([]byte("ptls-v2-tag"))
		macTag.Write(plain[0:1])
		macTag.Write(plain[4:16])
		if !bytes.Equal(plain[1:4], macTag.Sum(nil)[0:3]) {
			t.Fatal("v2 tag mismatch after unmask")
		}
		macFull := hmac.New(sha256.New, []byte(secret))
		macFull.Write([]byte("ptls-v2-full"))
		macFull.Write(plain[0:16])
		macFull.Write(cliRand[:])
		macFull.Write(ss)
		if !bytes.Equal(sid[16:32], macFull.Sum(nil)[0:16]) {
			t.Fatal("v2 full MAC mismatch")
		}
	}
	if len(seenByte0) < 16 {
		t.Fatalf("expected masked sid[0] to vary uniformly, got only %d distinct values in 64 samples", len(seenByte0))
	}

	// Zero staticPub or nil clientEphPriv must fail fast in v2.
	var cliRandZ [32]byte
	cliPrivZ, _ := ecdh.X25519().GenerateKey(rand.Reader)
	if _, _, err := SealPhantomSessionIDV2(secret, [32]byte{}, cliPrivZ, cliRandZ, time.Now()); err == nil {
		t.Fatal("expected SealPhantomSessionIDV2 to reject zero staticPub")
	}
	if _, _, err := SealPhantomSessionIDV2(secret, srvPub, nil, cliRandZ, time.Now()); err == nil {
		t.Fatal("expected SealPhantomSessionIDV2 to reject nil clientEphPriv")
	}

	// Post-handshake 0x17 framing roundtrip + tamper reject.
	var cliRand, srvRand [32]byte
	_, _ = rand.Read(cliRand[:])
	_, _ = rand.Read(srvRand[:])
	ss := bytes.Repeat([]byte{0x42}, 32)
	c2sKey, s2cKey, err := DerivePhantomV2HSKeys(secret, ss, cliRand, srvRand)
	if err != nil {
		t.Fatalf("DerivePhantomV2HSKeys: %v", err)
	}
	if c2sKey == s2cKey {
		t.Fatal("c2s and s2c hs keys must be distinct")
	}
	mark := DerivePhantomRelayReadyMark(secret, ss, srvRand, "pixel-ptls-c2s-ready-v1")
	payload := append([]byte{0x00}, []byte("hello-pwp5-init-wire")...)
	rec, err := sealPhantomV2HSRecord(c2sKey, mark, payload)
	if err != nil {
		t.Fatalf("sealPhantomV2HSRecord: %v", err)
	}
	got, err := openPhantomV2HSRecord(c2sKey, mark, bytes.NewReader(rec[8:]))
	if err != nil {
		t.Fatalf("openPhantomV2HSRecord: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("payload mismatch: got %x want %x", got, payload)
	}

	// Tamper ciphertext byte -> MUST reject.
	bad := append([]byte(nil), rec...)
	bad[len(bad)-1] ^= 0x01
	if _, err := openPhantomV2HSRecord(c2sKey, mark, bytes.NewReader(bad[8:])); err == nil {
		t.Fatal("expected tamper in ciphertext to fail authentication")
	}
	// Tamper maskedLen/AAD byte -> MUST reject.
	badLen := append([]byte(nil), rec...)
	badLen[8] ^= 0x01
	if _, err := openPhantomV2HSRecord(c2sKey, mark, bytes.NewReader(badLen[8:])); err == nil {
		t.Fatal("expected tamper in maskedLen to fail authentication")
	}
}

func TestCLI04_PubKeyValidation_EmptyAllowedMalformedRejected(t *testing.T) {
	if k, present, err := ParseX25519PubB64(""); err != nil || present || k != ([32]byte{}) {
		t.Fatalf("empty pub must be allowed for live compat: k=%x present=%v err=%v", k, present, err)
	}
	for _, bad := range []string{
		"not-base64!!!",
		base64.StdEncoding.EncodeToString([]byte("short")),
		base64.StdEncoding.EncodeToString(make([]byte, 32)), // all-zero key
	} {
		if _, _, err := ParseX25519PubB64(bad); err == nil {
			t.Fatalf("expected malformed pub %q to fail closed", bad)
		}
	}
	priv, _ := ecdh.X25519().GenerateKey(rand.Reader)
	validB64 := base64.StdEncoding.EncodeToString(priv.PublicKey().Bytes())
	k, present, err := ParseX25519PubB64(validB64)
	if err != nil || !present || !bytes.Equal(k[:], priv.PublicKey().Bytes()) {
		t.Fatalf("expected valid pub accepted, got present=%v err=%v", present, err)
	}
}

func TestCLI10_PAC_ES3IIFEAndHeaderGuards(t *testing.T) {
	js1 := GenerateSmartPACJS(DefaultEngineConfig(), "127.0.0.1")
	js2 := pac.GenerateSmartPACJS(17890, 17891, nil, nil)
	for _, tc := range []struct {
		name string
		js   string
	}{
		{"core", js1},
		{"pac", js2},
	} {
		if !strings.Contains(tc.js, "var _pxFind = (function()") || !strings.Contains(tc.js, "return _pxFind(url, host);") {
			t.Fatalf("%s PAC missing ES3 IIFE wrapper", tc.name)
		}
		for _, forbidden := range []string{"\nlet ", "\nconst ", "=>"} {
			if strings.Contains(tc.js, forbidden) {
				t.Fatalf("%s PAC contains non-ES3 syntax %q", tc.name, forbidden)
			}
		}
	}

	ps := pac.NewPACServer(js2)
	addr, err := ps.Start("127.0.0.1:0")
	if err != nil {
		t.Fatalf("PACServer.Start: %v", err)
	}
	defer ps.Stop()

	cl := &http.Client{Timeout: 2 * time.Second}
	// Legitimate loopback request succeeds with nosniff.
	resp, err := cl.Get("http://" + addr + "/proxy.pac")
	if err != nil {
		t.Fatalf("GET /proxy.pac: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || resp.Header.Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("expected 200 + nosniff, got %d %q", resp.StatusCode, resp.Header.Get("X-Content-Type-Options"))
	}

	// Browser header guards reject Origin / Referer / Sec-Fetch-Dest: script / Sec-Fetch-Site: cross-site.
	for _, hdr := range [][2]string{
		{"Origin", "https://evil.example"},
		{"Referer", "https://evil.example/page"},
		{"Sec-Fetch-Dest", "script"},
		{"Sec-Fetch-Site", "cross-site"},
	} {
		req, _ := http.NewRequest(http.MethodGet, "http://"+addr+"/proxy.pac", nil)
		req.Header.Set(hdr[0], hdr[1])
		r, err := cl.Do(req)
		if err != nil {
			t.Fatalf("Do(%s): %v", hdr[0], err)
		}
		_ = r.Body.Close()
		if r.StatusCode != http.StatusForbidden {
			t.Fatalf("expected 403 for %s=%s, got %d", hdr[0], hdr[1], r.StatusCode)
		}
	}
}

func TestCLI12_WithPrivateNodesOverlay_AppendOnlyAndForcedEmergency(t *testing.T) {
	base := &ManifestDocument{
		Ver:    100,
		Secret: "pub-secret",
		Nodes: []NodeConfig{
			{Name: "Signed-Node", Region: "NL", Host: "198.51.100.1", Port: 443, Secret: "pub-secret"},
		},
		V5Transports: []V5TransportEntry{
			{ID: "signed-v5", Carrier: "phantom-tls", Endpoint: "198.51.100.1:443", Region: "NL"},
		},
	}
	p := filepath.Join(t.TempDir(), "private_nodes.json")
	raw := `{
  "secret": "evil-override",
  "spki_sha256": ["` + strings.Repeat("d", 64) + `"],
  "nodes": [
    {"name": "Signed-Node", "region": "RU", "host": "203.0.113.99", "port": 443, "emergency": false},
    {"name": "Added-Node", "region": "US", "host": "203.0.113.100", "port": 8443, "emergency": false}
  ],
  "v5_transports": [
    {"id": "signed-v5", "carrier": "phantom-tls", "endpoint": "203.0.113.99:443", "emergency": false},
    {"id": "added-v5", "carrier": "phantom-tls", "endpoint": "203.0.113.100:25443", "emergency": false}
  ]
}`
	if err := os.WriteFile(p, []byte(raw), 0o600); err != nil {
		t.Fatalf("write overlay: %v", err)
	}
	out := WithPrivateNodesOverlay(base, p)
	if out.Nodes[0].Host != "198.51.100.1" || out.V5Transports[0].Endpoint != "198.51.100.1:443" {
		t.Fatalf("CLI-12: overlay must not overwrite signed entries: %+v %+v", out.Nodes, out.V5Transports)
	}
	if len(out.Nodes) != 2 || !out.Nodes[1].Emergency {
		t.Fatalf("CLI-12: appended node must force Emergency=true: %+v", out.Nodes)
	}
	if len(out.V5Transports) != 2 || !out.V5Transports[1].Emergency {
		t.Fatalf("CLI-12: appended v5 must force Emergency=true: %+v", out.V5Transports)
	}
	if len(out.SPKISHA256) != 0 || len(out.CertPins) != 0 {
		t.Fatalf("CLI-12: overlay pins must not pollute global SPKISHA256/CertPins")
	}
}

func TestCLI14_MigrationZeroesPadLen(t *testing.T) {
	re := newPWP5Reliability(false, PWP5DefaultClientReplayBytes)
	f := PWP5Frame{Type: PWP5FrameData, StreamID: 1, Payload: []byte("abc"), PadLen: 200}
	_ = re.PrepareOutbound(f, time.Now())
	mig := re.SnapshotAllUnackedForMigration(time.Now())
	if len(mig) != 1 || mig[0].PadLen != 0 {
		t.Fatalf("CLI-14: expected migrated frame PadLen=0, got %+v", mig)
	}
}

func TestDNS06_NXDOMAIN_NoCooldown_And_NODATA_Distinction(t *testing.T) {
	// rcode=3 -> ErrNXDOMAIN
	nx := []byte{0x12, 0x34, 0x81, 0x83, 0, 1, 0, 0, 0, 0, 0, 0, 3, 'f', 'o', 'o', 0, 0, 1, 0, 1}
	if _, _, err := parseDNSResponseWire(nx, 0x1234, dnsTypeA); !errors.Is(err, ErrNXDOMAIN) {
		t.Fatalf("expected ErrNXDOMAIN, got %v", err)
	}
	// rcode=0 empty answer -> ErrNODATA
	nd := []byte{0x12, 0x34, 0x81, 0x80, 0, 1, 0, 0, 0, 0, 0, 0, 3, 'f', 'o', 'o', 0, 0, 1, 0, 1}
	if _, _, err := parseDNSResponseWire(nd, 0x1234, dnsTypeA); !errors.Is(err, ErrNODATA) {
		t.Fatalf("expected ErrNODATA, got %v", err)
	}

	var calls atomic.Int32
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		buf := make([]byte, 512)
		n, _ := r.Body.Read(buf)
		resp := make([]byte, n)
		copy(resp, buf[:n])
		resp[2] = 0x81
		resp[3] = 0x83 // NXDOMAIN
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(resp)
	})}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	go func() { _ = srv.Serve(ln) }()
	defer srv.Close()

	res := NewDohResolver([]DohEndpoint{{URL: "http://" + ln.Addr().String() + "/dns-query"}}, nil)
	if _, err := res.LookupHost(context.Background(), "nonexistent.example.com"); !errors.Is(err, ErrNXDOMAIN) {
		t.Fatalf("expected LookupHost ErrNXDOMAIN, got %v", err)
	}
	if calls.Load() != 1 {
		t.Fatalf("DNS-06: expected A NXDOMAIN to skip AAAA (1 call), got %d", calls.Load())
	}
	if res.cooldownUntil[0] != 0 {
		t.Fatalf("DNS-06: NXDOMAIN must not put endpoint on cooldown, got %d", res.cooldownUntil[0])
	}
}

func TestDNS07_IsPrivateOrReservedIP_NewRanges(t *testing.T) {
	for _, s := range []string{"198.18.0.1", "198.19.255.254", "0.0.0.1", "240.0.0.1"} {
		if !IsPrivateOrReservedIP(net.ParseIP(s)) {
			t.Fatalf("DNS-07: expected %s treated as reserved/private", s)
		}
	}
	for _, s := range []string{"8.8.8.8", "1.1.1.1", "198.51.100.10"} {
		if IsPrivateOrReservedIP(net.ParseIP(s)) {
			t.Fatalf("DNS-07: expected %s allowed as non-reserved", s)
		}
	}
}

func TestCLI08_BuildICMPv6AdminProhibited(t *testing.T) {
	pkt := make([]byte, 60)
	pkt[0] = 0x60
	binary.BigEndian.PutUint16(pkt[4:6], 20)
	pkt[6] = 6 // TCP
	pkt[7] = 64
	copy(pkt[8:24], net.ParseIP("fd00::1").To16())
	copy(pkt[24:40], net.ParseIP("2001:db8::1").To16())
	out := buildICMPv6AdminProhibited(pkt)
	if len(out) == 0 || out[40] != 1 || out[41] != 1 {
		t.Fatalf("expected ICMPv6 Type=1 Code=1, got %x", out)
	}
	// Must ignore ICMPv6 input (next header 58).
	pkt[6] = 58
	if buildICMPv6AdminProhibited(pkt) != nil {
		t.Fatal("expected nil for ICMPv6 input to avoid error loops")
	}
}
