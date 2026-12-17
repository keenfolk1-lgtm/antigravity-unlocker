package core

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"net"
	"strings"
	"testing"
)

// startMockPWP5PulsePair spins up an in-process client/server PWP5Session pair over net.Pipe
// whose server responds to diag.internal.pixel:443 AI_PULSE queries with pulseResp.
func startMockPWP5PulsePair(t *testing.T, sid uint64, pulseResp AIPulseResponse) (*PWP5Session, func()) {
	t.Helper()
	cConn, sConn := net.Pipe()
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 1)
	}
	cRx, cTx, err := DerivePWP5DirectionalCiphers(key, []byte("salt-v43-test"), false)
	if err != nil {
		t.Fatalf("client ciphers: %v", err)
	}
	sRx, sTx, err := DerivePWP5DirectionalCiphers(key, []byte("salt-v43-test"), true)
	if err != nil {
		t.Fatalf("server ciphers: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cCarrier := NewPWP5EncryptedStreamCarrier("phantom-tls", cConn, cRx, cTx)
	sCarrier := NewPWP5EncryptedStreamCarrier("phantom-tls", sConn, sRx, sTx)

	cSess := NewPWP5Session(ctx, cCarrier, PWP5SessionConfig{
		SessionID: sid,
		IsServer:  false,
	})
	sSess := NewPWP5Session(ctx, sCarrier, PWP5SessionConfig{
		SessionID: sid,
		IsServer:  true,
	})

	go func() {
		for {
			st, aErr := sSess.AcceptStream(ctx)
			if aErr != nil {
				return
			}
			go func(st *PWP5Stream) {
				defer st.Close()
				if strings.EqualFold(st.TargetAddr(), "diag.internal.pixel:443") {
					br := bufio.NewReader(st)
					line, _ := br.ReadString('\n')
					if strings.TrimSpace(line) == "AI_PULSE" {
						raw, _ := json.Marshal(pulseResp)
						raw = append(raw, '\n')
						_, _ = st.Write(raw)
					}
				}
				_ = st.CloseWrite()
			}(st)
		}
	}()

	cleanup := func() {
		cancel()
		_ = cSess.Close()
		_ = sSess.Close()
		_ = cConn.Close()
		_ = sConn.Close()
	}
	return cSess, cleanup
}

func TestV43IsAIPulseDegradedGeoBlockedAndChallenge(t *testing.T) {
	cases := []struct {
		name string
		resp AIPulseResponse
		want bool
	}{
		{
			name: "all_ok",
			resp: AIPulseResponse{OK: true, Providers: map[string]AIProviderPulse{
				"gemini": {Status: "ok", HTTPCode: 404},
				"claude": {Status: "ok", HTTPCode: 401},
				"openai": {Status: "ok", HTTPCode: 200},
			}},
			want: false,
		},
		{
			name: "geo_blocked_status",
			resp: AIPulseResponse{OK: true, Providers: map[string]AIProviderPulse{
				"gemini": {Status: "geo_blocked", HTTPCode: 451},
			}},
			want: true,
		},
		{
			name: "challenge_status",
			resp: AIPulseResponse{OK: true, Providers: map[string]AIProviderPulse{
				"claude": {Status: "challenge", HTTPCode: 403},
			}},
			want: true,
		},
		{
			name: "http_451_even_if_legacy_status_ok",
			resp: AIPulseResponse{OK: true, Providers: map[string]AIProviderPulse{
				"openai": {Status: "ok", HTTPCode: 451},
			}},
			want: true,
		},
	}
	for _, tc := range cases {
		if got := isAIPulseDegraded(tc.resp); got != tc.want {
			t.Errorf("%s: isAIPulseDegraded = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestV43PWP5SmartNodeSelectorMigratesOffGeoBlockedNode(t *testing.T) {
	dirtyPulse := AIPulseResponse{
		OK:   true,
		Node: "Dirty-FI",
		Providers: map[string]AIProviderPulse{
			"gemini": {Status: "geo_blocked", HTTPCode: 403},
			"claude": {Status: "ok", HTTPCode: 401},
		},
	}
	cleanPulse := AIPulseResponse{
		OK:   true,
		Node: "Clean-NL",
		Providers: map[string]AIProviderPulse{
			"gemini": {Status: "ok", HTTPCode: 404},
			"claude": {Status: "ok", HTTPCode: 401},
			"openai": {Status: "ok", HTTPCode: 200},
		},
	}

	dirtySess, stopDirty := startMockPWP5PulsePair(t, 101, dirtyPulse)
	defer stopDirty()
	cleanSess, stopClean := startMockPWP5PulsePair(t, 202, cleanPulse)
	defer stopClean()

	cfg := &EngineConfig{
		PreferredRegion: "auto",
		V5Transports: []V5TransportEntry{
			{ID: "fi-dirty", Carrier: "phantom-tls", Endpoint: "78.17.144.143:443", Region: "FI"},
			{ID: "nl-clean", Carrier: "phantom-tls", Endpoint: "46.8.112.107:443", Region: "NL"},
		},
	}
	m := NewMuxManager(cfg, nil)
	defer m.Close()

	m.pwp5Mu.Lock()
	m.pwp5Sess = dirtySess
	m.pwp5Label = "Phantom-TLS:fi-dirty"
	m.pwp5OriginHost = "78.17.144.143"
	m.pwp5Mu.Unlock()
	m.selector.NotifyConnected("ai", nodeForPWP5Origin(cfg, "78.17.144.143", "Phantom-TLS:fi-dirty"))

	var dialedExclude string
	var dialedSkipDegraded bool
	m.pwp5DialFreshOverride = func(_ context.Context, _ string, _ bool, _ bool, opts pwp5DialOpts) (*PWP5Session, *Hydra16ClientCarrier, string, string, string, error) {
		dialedExclude = opts.excludeOriginHost
		dialedSkipDegraded = opts.skipDegraded
		return cleanSess, nil, "Phantom-TLS:nl-clean", "46.8.112.107", "phantom-tls", nil
	}

	m.checkAndMigratePWP5AI(context.Background())

	if dialedExclude != "78.17.144.143" || !dialedSkipDegraded {
		t.Fatalf("expected alternate dial excluding 78.17.144.143 with skipDegraded=true, got exclude=%q skip=%v", dialedExclude, dialedSkipDegraded)
	}
	gotSess, gotLabel := m.ActivePWP5Session()
	if gotSess != cleanSess || gotLabel != "Phantom-TLS:nl-clean" {
		t.Fatalf("expected PWP-5 session migrated to Phantom-TLS:nl-clean, got label=%q sameSess=%v", gotLabel, gotSess == cleanSess)
	}
	if !m.selector.IsHostAIDegraded("78.17.144.143") {
		t.Fatal("expected dirty origin 78.17.144.143 to be marked AI-degraded in SmartNodeSelector")
	}
	if m.selector.IsHostAIDegraded("46.8.112.107") {
		t.Fatal("expected clean origin 46.8.112.107 not to be marked AI-degraded")
	}
	if m.selector.AIMigrations() < 1 {
		t.Fatalf("expected SmartNodeSelector.AIMigrations >= 1, got %d", m.selector.AIMigrations())
	}
}

func TestV43PWP5SmartNodeSelectorDoesNotSwapToDirtyAlternate(t *testing.T) {
	dirtyPulse := AIPulseResponse{
		OK:   true,
		Node: "Dirty-A",
		Providers: map[string]AIProviderPulse{
			"openai": {Status: "geo_blocked", HTTPCode: 451},
		},
	}
	dirtySessA, stopA := startMockPWP5PulsePair(t, 301, dirtyPulse)
	defer stopA()
	dirtySessB, stopB := startMockPWP5PulsePair(t, 302, dirtyPulse)
	defer stopB()

	cfg := &EngineConfig{
		PreferredRegion: "auto",
		V5Transports: []V5TransportEntry{
			{ID: "node-a", Carrier: "phantom-tls", Endpoint: "198.51.100.1:443", Region: "FI"},
			{ID: "node-b", Carrier: "phantom-tls", Endpoint: "198.51.100.2:443", Region: "NL"},
		},
	}
	m := NewMuxManager(cfg, nil)
	defer m.Close()

	m.pwp5Mu.Lock()
	m.pwp5Sess = dirtySessA
	m.pwp5Label = "Phantom-TLS:node-a"
	m.pwp5OriginHost = "198.51.100.1"
	m.pwp5Mu.Unlock()
	m.selector.NotifyConnected("ai", nodeForPWP5Origin(cfg, "198.51.100.1", "Phantom-TLS:node-a"))

	m.pwp5DialFreshOverride = func(_ context.Context, _ string, _ bool, _ bool, _ pwp5DialOpts) (*PWP5Session, *Hydra16ClientCarrier, string, string, string, error) {
		return dirtySessB, nil, "Phantom-TLS:node-b", "198.51.100.2", "phantom-tls", nil
	}

	m.checkAndMigratePWP5AI(context.Background())

	gotSess, gotLabel := m.ActivePWP5Session()
	if gotSess != dirtySessA || gotLabel != "Phantom-TLS:node-a" {
		t.Fatalf("must keep existing session when alternate is also geo-blocked, got label=%q", gotLabel)
	}
	if !dirtySessB.Closed() {
		t.Fatal("expected rejected dirty alternate session to be closed")
	}

	// Verify PWP5StatusRateLimited does not trigger ErrLicenseRejected
	rateErr := mapPWP5StatusErr("pwp5-mux", PWP5StatusRateLimited)
	if errors.Is(rateErr, ErrLicenseRejected) {
		t.Fatalf("PWP5StatusRateLimited must not wrap ErrLicenseRejected: %v", rateErr)
	}
}
