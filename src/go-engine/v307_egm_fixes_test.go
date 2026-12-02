package main

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestV307SmartPACNoFalseIPv6ForFcFdDomains(t *testing.T) {
	cfg := DefaultEngineConfig()
	cfg.ActiveNode = NodeConfig{Name: "NL", Host: "46.8.112.107", Port: 443, SNI: "fc2.com"}
	cfg.Nodes = []NodeConfig{
		{Name: "NL", Host: "46.8.112.107", Port: 443, SNI: "fd.nl"},
		{Name: "CF", Host: "ws.pixelstore.space", Port: 443, SNI: "ws.pixelstore.space"},
	}

	pac := GenerateSmartPACJS(cfg, "127.0.0.1")
	if !strings.Contains(pac, "raw6.indexOf(':') >= 0") {
		t.Fatalf("expected Smart PAC _isPrivateIPLiteral to require ':' for fc/fd/fe80 IPv6 check")
	}
	if strings.Contains(pac, `"fc2.com"`) || strings.Contains(pac, `"fd.nl"`) {
		t.Fatalf("unexpected non-pixelstore SNI in Smart PAC TIER0_BYPASS:\n%s", pac)
	}
	if !strings.Contains(pac, `"ws.pixelstore.space"`) {
		t.Fatalf("expected ws.pixelstore.space in Smart PAC TIER0_BYPASS")
	}

	matcher := NewDomainRuleMatcher(cfg)
	for _, dom := range []string{"fc2.com", "fd.nl"} {
		if act := matcher.Classify(dom); strings.EqualFold(act.Action, "DIRECT") && strings.Contains(strings.ToLower(act.Rule), "bypass") {
			t.Fatalf("non-pixelstore SNI %q must not be forced into Tier 0 bypass (%+v)", dom, act)
		}
	}
}

func TestV307DiagMatrixDirectPhantomAndCFTimeout(t *testing.T) {
	t.Setenv("PIXEL_TEST_LOCAL_SANDBOX", "1")

	cls, _ := classifyDiagMatrix([]DiagMatrixProbe{
		{Target: "Direct-NL (46.8.112.107:443)", TCPMs: 25, TLSOK: false, PhantomOK: true, Probe36KB: false},
		{Target: "Cloudflare (ws.pixelstore.space)", TCPMs: 20, TLSOK: true, Hydra4KBMs: 80},
	})
	if cls != "FOREIGN_ASN_16KB" {
		t.Fatalf("classification with PhantomOK=true = %q, want FOREIGN_ASN_16KB (not SNI_ONLY_BLOCK)", cls)
	}

	clsSNI, _ := classifyDiagMatrix([]DiagMatrixProbe{
		{Target: "Direct-NL (46.8.112.107:443)", TCPMs: 25, TLSOK: false, PhantomOK: false, Probe36KB: false},
		{Target: "Cloudflare (ws.pixelstore.space)", TCPMs: 20, TLSOK: true, Hydra4KBMs: 80},
	})
	if clsSNI != "SNI_ONLY_BLOCK" {
		t.Fatalf("classification with TLSOK=false && PhantomOK=false = %q, want SNI_ONLY_BLOCK", clsSNI)
	}

	cfg := DefaultEngineConfig()
	cfg.ClientUUID = "550e8400-e29b-41d4-a716-446655440307"
	cfg.Nodes = []NodeConfig{{Name: "NL", Host: "46.8.112.107", Port: 443, SNI: "nl-edge.pixelstore.space", Secret: "sec", PWP5: true}}
	cfg.V5Transports = []V5TransportEntry{
		{ID: "pt-nl-1", Carrier: "phantom-tls", Endpoint: "46.8.112.107:443", SNI: "dl.google.com", Pub: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="},
		{ID: "pt-nl-2", Carrier: "phantom-tls", Endpoint: "46.8.112.107:443", SNI: "ajax.googleapis.com", Pub: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="},
	}
	spec := resolveDiagDirectTarget(cfg, "46.8.112.107", "Direct-NL (46.8.112.107:443)", "nl")
	if spec.edgeSNI != "nl-edge.pixelstore.space" {
		t.Fatalf("resolveDiagDirectTarget overwrote edgeSNI with donor SNI: got %q", spec.edgeSNI)
	}
	if len(spec.v5List) != 2 {
		t.Fatalf("expected 2 v5List entries, got %d", len(spec.v5List))
	}

	// Verify stalled CF WS probe completes promptly via deadline/AfterFunc.
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	tlsLn, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: priv}},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer tlsLn.Close()

	acceptedStop := make(chan struct{})
	defer close(acceptedStop)
	go func() {
		for {
			c, aErr := tlsLn.Accept()
			if aErr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				// Consume ClientHello / HTTP bytes silently without replying to simulate stalled WS probe.
				go func() {
					_, _ = io.Copy(io.Discard, conn)
				}()
				<-acceptedStop
			}(c)
		}
	}()

	_, portStr, _ := net.SplitHostPort(tlsLn.Addr().String())
	var cfPort int
	_, _ = net.LookupPort("tcp", portStr)
	for i := 0; i < len(portStr); i++ {
		cfPort = cfPort*10 + int(portStr[i]-'0')
	}

	cfNode := NodeConfig{Name: "Cloudflare-CDN-WS", Host: "ws.pixelstore.space", Port: cfPort, SNI: "ws.pixelstore.space", Secret: "test-sec"}
	cfSpec := diagMatrixTargetSpec{
		label:   "Cloudflare (127.0.0.1)",
		host:    "127.0.0.1",
		port:    cfPort,
		sni:     "127.0.0.1",
		edgeSNI: "127.0.0.1",
		node:    &cfNode,
	}
	pCtx, pCancel := context.WithTimeout(context.Background(), 3500*time.Millisecond)
	defer pCancel()
	t0 := time.Now()
	cfProbe := probeDiagCFTarget(pCtx, cfg, cfSpec, nil, nil, true, nil)
	elapsed := time.Since(t0)
	if !cfProbe.TLSOK {
		t.Fatalf("expected stalled CF loopback TLS probe TLSOK=true, got %+v", cfProbe)
	}
	if cfProbe.Probe36KB {
		t.Fatalf("expected stalled CF probe Probe36KB=false")
	}
	if elapsed > 3800*time.Millisecond {
		t.Fatalf("probeDiagCFTarget hung too long on stalled WS peer: %v", elapsed)
	}
}

func TestV307PWP5LicenseErrorWrapAndPaidNormalization(t *testing.T) {
	t.Setenv("PIXEL_TEST_LOCAL_SANDBOX", "1")

	for _, tc := range []struct {
		prefix   string
		status   byte
		wantWrap bool
		wantCode string
	}{
		{"phantomtls auth", PWP5StatusDeviceLimit, true, "DEVICE_LIMIT"},
		{"hydra16 auth", PWP5StatusKeyExpired, true, "KEY_EXPIRED"},
		{"pwp5-mux", PWP5StatusKeyExpired, true, "KEY_EXPIRED"},
		{"pwp5-mux", PWP5StatusAuthUnavailable, false, ""},
	} {
		err := mapPWP5StatusErr(tc.prefix, tc.status)
		if errors.Is(err, ErrLicenseRejected) != tc.wantWrap {
			t.Fatalf("mapPWP5StatusErr(%q, %d) wrapped=%v, want %v (%v)", tc.prefix, tc.status, errors.Is(err, ErrLicenseRejected), tc.wantWrap, err)
		}
		if code := extractLicenseErrorCode(err); code != tc.wantCode {
			t.Fatalf("extractLicenseErrorCode(%v) = %q, want %q", err, code, tc.wantCode)
		}
	}

	cfg := DefaultEngineConfig()
	cfg.HTTPPort = 0
	cfg.SOCKSPort = 0
	cfg.ActiveNode = NodeConfig{Name: "NL", Host: "46.8.112.107", Port: 443, PWP5: true}
	mux := NewMuxManager(cfg, nil)
	defer mux.Close()
	p5 := NewPWP5Session(context.Background(), newV305HydraProbeCarrier(), PWP5SessionConfig{
		SessionID: 9001,
		Role:      "paid",
	})
	defer p5.Close()
	mux.pwp5Mu.Lock()
	mux.pwp5Sess = p5
	mux.pwp5Label = "Phantom-TLS:pt-nl"
	mux.pwp5Mu.Unlock()

	srv := NewLocalProxyServer(LocalProxyOptions{Config: cfg, Mux: mux, LocalToken: "v307-tok"})
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	for _, hostHdr := range []string{"localhost:" + strings.Split(srv.HTTPAddr(), ":")[1], srv.HTTPAddr()} {
		req, _ := http.NewRequest(http.MethodGet, "http://"+srv.HTTPAddr()+"/__pixelcore/v4/status", nil)
		req.Host = hostHdr
		req.Header.Set("X-Pixel-Local-Token", "v307-tok")
		resp, err := (&http.Client{Timeout: 2 * time.Second}).Do(req)
		if err != nil {
			t.Fatalf("Host %q GET status err: %v", hostHdr, err)
		}
		var doc map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&doc)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("Host %q status=%d", hostHdr, resp.StatusCode)
		}
		if doc["license_tier"] != "PRO" {
			t.Fatalf("license_tier = %v, want PRO", doc["license_tier"])
		}
	}

	badReq, _ := http.NewRequest(http.MethodGet, "http://"+srv.HTTPAddr()+"/__pixelcore/v4/status", nil)
	badReq.Host = "evil.com:17890"
	badReq.Header.Set("X-Pixel-Local-Token", "v307-tok")
	badResp, err := (&http.Client{Timeout: 2 * time.Second}).Do(badReq)
	if err == nil {
		_ = badResp.Body.Close()
		if badResp.StatusCode == http.StatusOK {
			t.Fatalf("expected non-loopback Host header to be rejected")
		}
	}
}

func TestV307DiscoverDepsFiltersDirectAndAlreadyProxied(t *testing.T) {
	t.Setenv("PIXEL_TEST_LOCAL_SANDBOX", "1")

	cfg := DefaultEngineConfig()
	cfg.HTTPPort = 0
	cfg.SOCKSPort = 0
	cfg.CustomProxy = []string{"nicnames.com", "already-proxied.net"}
	cfg.Categories["media"] = true

	srv := NewLocalProxyServer(LocalProxyOptions{Config: cfg, LocalToken: "v307-deps-tok"})
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	prevClient := discoverDepsTestClient
	discoverDepsTestClient = &http.Client{
		Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			html := `<html><head>
				<script src="https://cdn96615.cdn.mn/app.js"></script>
				<link rel="stylesheet" href="//assets.nicnames.com/site.css">
				<link rel="stylesheet" href="https://static.fonts-hub.org/font.css">
				<script src="https://www.googletagmanager.com/gtm.js"></script>
				<script src="https://mc.yandex.ru/metrika/tag.js"></script>
				<img src="https://cdn.example.ru/logo.png">
				<img src="http://198.51.100.2/raw.png">
				<script src="https://already-proxied.net/bundle.js"></script>
				<iframe src="https://www.youtube.com/embed/abc"></iframe>
			</head><body style="background:url('https://media-assets.org/bg.png')"></body></html>`
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     make(http.Header),
				Body:       io.NopCloser(strings.NewReader(html)),
				Request:    req,
			}, nil
		}),
	}
	t.Cleanup(func() { discoverDepsTestClient = prevClient })

	req := httptest.NewRequest(http.MethodGet, "http://"+srv.HTTPAddr()+"/__pixelcore/v4/discover-deps?domain=nicnames.com", nil)
	req.Host = srv.HTTPAddr()
	req.Header.Set("X-Pixel-Local-Token", "v307-deps-tok")
	rec := httptest.NewRecorder()
	srv.handleV4API(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("discover-deps status = %d: %s", rec.Code, rec.Body.String())
	}
	var out struct {
		OK     bool     `json:"ok"`
		Domain string   `json:"domain"`
		Deps   []string `json:"deps"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode discover-deps: %v", err)
	}
	if !out.OK || out.Domain != "nicnames.com" {
		t.Fatalf("unexpected envelope: %+v", out)
	}
	got := strings.Join(out.Deps, ",")
	want := "cdn96615.cdn.mn,static.fonts-hub.org,media-assets.org"
	if got != want {
		t.Fatalf("deps = %q, want %q", got, want)
	}
}
