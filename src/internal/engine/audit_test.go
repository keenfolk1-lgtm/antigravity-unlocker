package engine

import (
	"testing"
)

func TestCLI09_TUNFailureNeverShowsLive(t *testing.T) {
	got := computePrismState("connected", "tun", "auto", "PWP-5/phantom-tls", false, "admin_required", "", nil)
	if got == "live" {
		t.Fatalf("CLI-09: computePrismState returned %q when mode=tun failed", got)
	}
}

func TestCLI17_ConfigureAndRollbackSystemProxyGuarded(t *testing.T) {
	store := newTestUpdateStore(t)
	mgr := NewManager(store)
	mgr.SetSandboxMode(false)
	mgr.mu.Lock()
	mgr.running = true
	mgr.mu.Unlock()
	mgr.lifecycleGen.Store(7)

	mgr.configureSysProxyFn = func(string, int, bool) error { return nil }
	mgr.rollbackSysProxyFn = func(bool) error { return nil }
	var lastEnv string
	mgr.setAGProxyEnvFn = func(v string) error {
		lastEnv = v
		return nil
	}

	applied, err := mgr.configureSystemProxyGuarded(7, "http://127.0.0.1:17890/proxy.pac", 17890)
	if err != nil || !applied || !mgr.systemProxyApplied || lastEnv == "" {
		t.Fatalf("expected systemProxyApplied=true and AG_LS_PROXY set, got applied=%v flag=%v env=%q err=%v", applied, mgr.systemProxyApplied, lastEnv, err)
	}

	// Stale generation rollback must be ignored.
	mgr.rollbackSystemProxyGuarded(6)
	if !mgr.systemProxyApplied || lastEnv == "" {
		t.Fatalf("CLI-17: stale generation rollback must not clear active state")
	}

	// Matching generation rollback clears both flag and AG_LS_PROXY.
	mgr.rollbackSystemProxyGuarded(7)
	if mgr.systemProxyApplied || lastEnv != "" {
		t.Fatalf("CLI-17: matching rollback must clear state and AG_LS_PROXY, got flag=%v env=%q", mgr.systemProxyApplied, lastEnv)
	}
}
